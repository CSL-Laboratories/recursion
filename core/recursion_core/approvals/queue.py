"""The approval queue: one request, drawn after it commits, answered once, denied at its deadline.

``ApprovalQueue`` is lane APPROVALS' service (``name``, ``start``, ``stop``, ``ready``; S13):
* ``request(source, effect, ...)`` binds the effect (``effects.bind``) and in one transaction writes the
  record, engine binding and ``approval.requested``. Only after commit are deadline workers woken across
  queues attached to the same store and subscribers told; uncommitted requests are never drawn. Refusals
  raise ``ApprovalRefused`` without writing; other insert exceptions become ``store_unavailable``;
  interruptions and ``CommitUnknown`` propagate (a written request that no surface took is re-offered on
  the next start). ``ask(effect, binding)`` wraps ``request`` for engine drivers.
* A request counts as shown once a subscriber takes it without raising; unshown requests are offered again
  by the next start once its worker runs.
* ``wait(approval_id, timeout=None)`` registers before reading and blocks until resolved (approved, denied
  or expired) across restarts and any writer on the same store in this process; ``timeout`` is finite and
  at most ``threading.TIMEOUT_MAX`` (otherwise ``ApprovalRefused("timeout")``).
* ``sweep()`` expires due pending requests and sets aside unreadable rows. Worker failures withdraw
  ``ready`` and retry; abnormal worker termination clears ``ready`` without stopping the queue.
* ``recover()`` retires dead driver bindings and expires pending engine requests only while stopped; a
  running queue keeps its drivers live even if its worker restarted.
* Start failure and interruption: surfaces subscribed before or during ``start`` are offered backlog only
  once the worker runs. A failed or interrupted start releases them for new requests and withdraws any
  worker it published (retaining it for ``stop`` to join). With no event store (``ServiceContext.store is
  None``), ``start()`` leaves ``ready=False``, returns ``store_absent`` without raising, and store-backed
  methods refuse ``ApprovalRefused("store_absent")``.
* Each worker owns its own wake/closing events; replacement signals both events of its predecessor and
  ``stop`` joins every launched worker. ``start``, ``stop`` and ``recover`` serialize under re-entrant
  ``_lifecycle`` outside store transactions (never call from a signal handler): a subscriber's ``stop``
  stands (a start observing a stop on its own thread ends stopped without publishing or offering); a
  ``start`` inside ``start``/``stop`` on the same thread or ``start``/``stop`` on a deadline worker's
  thread raises ``RuntimeError``.
* ``open_in`` / ``answer_in`` validate principals and parameters inside the dispatcher's transaction;
  ``list_page`` serves summaries. Two concurrent answers serialize to ``conflict``/``already_resolved`` on
  a single-writer store, or fail the second write ``unavailable`` with retry returning ``already_resolved``.
* ``consume(...)`` executes once via ``store.consume_in`` (checking ``store.end_of`` expiry to write
  ``expired``/refuse ``approval_expired`` and veto checks to refuse ``approval_vetoed``) with bounded retry
  yielding ``store_busy``.

Deadlines, PROVISIONAL (recommended, not decided; pending owner policy on option (b), non-normative until
ratified per AGENTS.md; configurable at ``DEADLINE_SECONDS``): 15 minutes for ``engine_tool``, 300 seconds
for ``plugin_effect``.
"""

from __future__ import annotations

import copy
import math
import os
import sqlite3
import threading
import time
import weakref

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Callable

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.approvals import model
from recursion_core.approvals import store as rows
from recursion_core.approvals.model import ApprovalRefused
from recursion_core.approvals.record import APPROVAL_DEADLINE_SECONDS, SURFACES, binding_problem, milliseconds

try:  # EVENTS' store: a COMMIT that raised may or may not have been made durable
    from recursion_core.events.db import CommitUnknown as _CommitUnknown, require_no_transaction
    _OUTCOME_UNKNOWN: tuple = (_CommitUnknown,)
except ImportError:  # pragma: no cover - a tree without EVENTS' store
    _OUTCOME_UNKNOWN = ()
    require_no_transaction = None

__all__ = ["DEADLINE_SECONDS", "START_SAYS", "ApprovalQueue", "timestamp_of"]

log = lazy_logger(__name__)

# Provisional owner policy.
DEADLINE_SECONDS = {"engine_tool": 15 * 60, "plugin_effect": APPROVAL_DEADLINE_SECONDS}
RETRY_SECONDS = 1.0  # the deadline worker's pause after a failure before it tries again
_CONSUME_ATTEMPTS = 12  # a consumption refused by a concurrent writer is read again this many times (about 0.4 s)

# What a start answers: what happened, and the one thing a person can do next.
START_SAYS = {
    "started": "The approval queue started: what a stopped daemon left was recovered, and its deadline worker runs.",
    "already_running": "The approval queue was already running, so nothing it holds was ended: no request was "
                       "expired and no approval lost its binding. Its deadline worker was started again. Stop the "
                       "queue first if you meant to recover what a stopped daemon left.",
    "worker_restarted": "The approval queue was running, but its deadline worker had ended without a stop, so it "
                        "was started again. Nothing the queue holds was ended: no request was expired and no "
                        "approval lost its binding. There is nothing you need to do; the log notes when it happened.",
    "store_absent": "The approval queue did not start, because no event store is composed, and it refuses every "
                    "request. Compose an event store, then start it again.",
    "stopped": "The approval queue was stopped while it started, so it is left stopped. Start it again if you "
               "want it running.",
}


def _tell(fn, *args) -> bool:
    """A subscriber, after a commit. Its failure is logged by type only (its message could carry what it
    was given) and never reaches the code that committed. True when it took the call."""
    try:
        fn(*args)
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException as exc:  # noqa: BLE001 - a subscriber cannot undo or fail a committed change
        log.error("an approval subscriber failed: %s", type(exc).__name__)
        return False
    return True


# Every queue attached to an event store in this process, so that a write which settles an approval through
# another writer on the same store (the plugin gate, or a second queue) wakes this queue's waiters of it.
_ATTACHED: weakref.WeakSet = weakref.WeakSet()
_ATTACHED_LOCK = threading.Lock()


def _wake_waiters_of(store, approval_ids) -> None:
    """After a commit that settled these approvals on ``store``: wake waiters across attached queues."""
    with _ATTACHED_LOCK:
        queues = [queue for queue in _ATTACHED if queue._store is store]
    for queue in queues:
        queue._wake_waiters(approval_ids)


def _wake_deadlines_of(store) -> None:
    """After a commit that inserted a pending approval on ``store``: wake deadline workers on attached queues."""
    with _ATTACHED_LOCK:
        queues = [queue for queue in _ATTACHED if queue._store is store]
    for queue in queues:
        queue._wake.set()


def timestamp_of(seconds: float) -> str:
    """Epoch seconds as a record timestamp (UTC, milliseconds)."""
    import datetime

    moment = datetime.datetime.fromtimestamp(int(seconds * 1000) / 1000, datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + "%03d" % (moment.microsecond // 1000) + "Z"


class _Generation:
    def __init__(self):
        self.wake = threading.Event()
        self.closing = threading.Event()


class _WorkerEvent:
    """Workers wait on and clear only their own events. Writers always signal the published generation."""

    def __init__(self, queue, name):
        self._queue, self._name = weakref.proxy(queue), name

    def _event(self):
        signals = getattr(self._queue._on_a_worker, "signals", self._queue._signals)
        return getattr(signals, self._name)

    def set(self):
        getattr(self._queue._signals, self._name).set()

    def is_set(self):
        return self._event().is_set()

    def clear(self):
        self._event().clear()

    def wait(self, timeout=None):
        return self._event().wait(timeout)


class ApprovalQueue:
    name = "approvals"

    def __init__(self, *, clock: Callable[[], float] = time.time, deadlines: dict | None = None,
                 mint: Callable[[], str] | None = None, retry_seconds: float = RETRY_SECONDS) -> None:
        self._clock = clock
        self._deadlines = dict(DEADLINE_SECONDS if deadlines is None else deadlines)
        self._mint = mint or (lambda: "apr-" + os.urandom(16).hex())
        self._retry = retry_seconds
        self._store = None
        self._lock = threading.Lock()  # guards the fields below; never held across a store transaction
        self._done: dict = {}          # approval id -> Event set once its request is resolved
        self._done_waiters: dict[int, int] = {}  # id(Event) -> active wait() registrations
        self._requested: list = []     # subscribers told after a request commits
        self._answered: list = []      # subscribers told after a request is resolved
        self._signals = _Generation()
        self._wake = _WorkerEvent(self, "wake")
        self._closing = _WorkerEvent(self, "closing")
        self._worker: threading.Thread | None = None
        self._workers: list = []       # every worker a start launched and no stop has joined yet
        self._lifecycle = threading.RLock()  # serializes start, stop and recovery
        self._lifecycle_owner = None   # the thread inside start or stop, once recorded: a start it calls is refused
        self._stopped_here = threading.local()  # each thread's count of its stops, which a start reads first
        self._on_a_worker = threading.local()  # marked on each deadline worker's own thread
        self._generation = None        # the running worker's token; a worker whose token is gone returns
        self._running = False          # started and not stopped: a surface that subscribes now is offered
        self._late = None              # while a start runs: (token, fn) of surfaces that subscribed during it
        self.ready = False

    # -- composition -------------------------------------------------------------------------------------

    def attach(self, store, *, declare_tables: bool = True) -> None:
        """Use this event store. Its tables are declared once per process (``register_tables``); a second
        queue on the same store in one process (a restart in a test) passes ``declare_tables=False``."""
        if declare_tables:
            store.register_tables(rows.LANE, rows.VERSION, rows.DDL)
        self._store = store
        with _ATTACHED_LOCK:
            _ATTACHED.add(self)  # a write another writer on this store settles wakes this queue's waiters

    @property
    def store(self):
        """The event store this queue writes to, or ``None`` before one is attached."""
        return self._store

    def _require_store(self):
        if self._store is None:
            raise ApprovalRefused("store_absent")
        return self._store

    def start(self, context) -> None:
        """Recover, launch the deadline worker and let the surfaces through (the module text says how a start
        that fails or is interrupted leaves the queue). One at a time with ``stop``: under ``_lifecycle``.
        Refused with ``RuntimeError``, nothing changed, inside a start or stop on this thread (a subscriber it
        calls) and on a deadline worker's thread. A stop this thread makes from the moment of the call stands."""
        stops = self._stops_here()  # first: a stop on this thread from here on is one this start must not undo
        self._check_lifecycle("started")
        with self._lifecycle:
            if self._lifecycle_owner == threading.get_ident():
                raise RuntimeError("the approval queue cannot be started inside its own start or stop")
            self._lifecycle_owner = threading.get_ident()
            try:
                code = self._start(context, stops)
            finally:
                self._lifecycle_owner = None
        return {"code": code, "says": START_SAYS[code]}

    def _worker_alive(self) -> bool:
        """Whether a deadline worker this queue published still runs. It does not say whether the queue runs (its
        record of started and not stopped does): a worker can end without a stop."""
        with self._lock:
            worker = self._worker
            return self._generation is not None and worker is not None and worker.is_alive()

    def _stops_here(self) -> int:
        """How many stops this thread has made on this queue."""
        return getattr(self._stopped_here, "count", 0)

    def _start(self, context, stops: int) -> None:
        if self._store is None:
            if context.store is None:
                return "store_absent"  # no event store is composed: nothing to recover or run; not ready
            self.attach(context.store)
        elif self._store is not context.store:
            raise RuntimeError("the approval queue is attached to another store")
        with self._lock:
            running = self._running  # started and not stopped: a start now recovers nothing (see ``recover``)
        restarted = running and not self._worker_alive()
        if restarted:
            # Its worker ended without a stop (an interruption raised inside a sweep): the queue still counts as
            # started, so its drivers count as alive and nothing is recovered; the worker is started again below.
            log.warning("the approval deadline worker had ended without a stop; it is started again, and nothing "
                        "the queue holds was ended")
        generation = _Generation()
        try:
            with self._lock:
                # Held back until the worker runs: every surface subscribed now, and each one that subscribes while
                # this start runs (subscribe_requested adds it), so no surface is offered anything during the
                # start. Inside the guarded region, so a start interrupted even as this is taken lets them go.
                self._late = list(self._requested)
            self._empty_at = None
            self.recover()
            worker = threading.Thread(target=self._run, args=(generation,), name="approvals-deadlines",
                                      daemon=True)
            with self._lock:
                if self._stops_here() != stops:
                    # A stop ran on this thread since this start was called (a subscriber that recovery told, or a
                    # signal handler). It stands: no worker is published or launched, the surfaces are let
                    # through, and the queue is left stopped.
                    self._late = None
                    return "stopped"
                # Only the published generation can change readiness after this point.
                self._generation = generation
                if self._worker is not None:  # includes an interrupted launch or stop
                    self._closing.set()  # interrupt a retry pause as well as a deadline wait
                    self._wake.set()
                if running or self._wake.is_set():
                    generation.wake.set()  # include a request committed before launch
                self._signals = generation
                self._closing.clear()
                self._worker = worker
                self._workers.append(worker)  # stop joins it, whatever start comes after
                self.ready = True
            worker.start()
            # Recovery has retired what a dead driver left, and the worker runs: the surfaces are let through here,
            # INSIDE the guarded region, so a start interrupted before or as they are is withdrawn below, never
            # left running with every surface held back.
            with self._lock:
                self._late = None
                self._running = self._stops_here() == stops  # a stop since the publication left it stopped
        except BaseException:
            # Let subscribers through. Withdraw only this start's worker and keep it for stop to join.
            with self._lock:
                self._late = None
                if self._generation is generation:
                    self.ready = False
                    self._running = False
                    self._closing.set()
                    self._generation = None
            self._wake.set()
            raise
        # Every surface subscribed now (before the start or during it, unless it unsubscribed) is offered what no
        # surface took, once, here; from here a surface that subscribes is offered it when it subscribes. The queue
        # has started: an interruption while this offers leaves it started, and what was not offered stays unshown.
        # After a stop on this thread since the publication, nothing is offered: the queue is stopped. A stop a
        # subscriber makes while this offers ends the offering, and the start then says it is stopped.
        if self._stops_here() != stops:
            return "stopped"
        if self._empty_at is not rows.insert_generation or not _standard_recovery(self):
            self._offer_backlog()
        if self._stops_here() != stops:
            return "stopped"
        if restarted:
            return "worker_restarted"
        return "already_running" if running else "started"

    def stop(self, context=None) -> None:
        """Withdraw the worker and join all launches. An interrupted join is retried by the next stop."""
        self._check_lifecycle("stopped")
        with self._lifecycle:
            outer = self._lifecycle_owner  # this thread's own start or stop, if this call is inside one
            self._lifecycle_owner = threading.get_ident()
            try:
                self._stop()
            finally:
                self._lifecycle_owner = outer  # a start the outer call makes after this is still refused

    def _check_lifecycle(self, what: str) -> None:
        """A lifecycle owner can wait for the store or join its worker. Refuse both inversions first."""
        if require_no_transaction is not None:
            require_no_transaction("approvals.lifecycle")
        if getattr(self._on_a_worker, "marked", False):
            raise RuntimeError("the approval queue cannot be %s on its own deadline worker's thread" % what)

    def _stop(self) -> None:
        self._withdraw()
        while True:
            with self._lock:
                pending = list(self._workers)
                if self._worker is not None and self._worker not in pending:
                    pending.append(self._worker)
            if not pending:
                return
            worker = pending[0]
            if worker.ident is not None or worker.is_alive():
                worker.join()
            with self._lock:
                self._workers = [kept for kept in self._workers if kept is not worker]
                if self._worker is worker:
                    self._worker = None

    def _withdraw(self) -> None:
        """Revoke the generation and readiness together so a finishing sweep cannot restore readiness."""
        with self._lock:
            self.ready = False
            self._running = False
            self._closing.set()
            self._generation = None
        self._stopped_here.count = self._stops_here() + 1
        self._wake.set()

    def subscribe_requested(self, fn: Callable[[dict], None]) -> Callable[[], None]:
        """``fn(record)`` after a request commits. A start offers every pending request no surface took to each
        surface subscribed before it or during it, once its worker has launched (nothing before, and nothing at
        all if the start fails); a surface that subscribes once the queue has started is offered those at once,
        unless a start is running then (a second one, still recovering): that start's own offering reaches it.
        So a surface can be offered one request more than once, always under the same approval id."""
        token = object()
        with self._lock:
            self._requested.append((token, fn))
            running = self._running and self._late is None  # during a start, only its own offering is made
            if self._late is not None:
                self._late.append((token, fn))
        if running:
            self._offer_backlog(fn)
        return self._unsubscriber(self._requested, token)

    def _offer_backlog(self, only=None) -> None:
        """Offer what no surface took, to every subscriber or only to ``only``. A failure is logged and changes
        no subscription; the next start offers it again."""
        try:
            self._offer_unshown(only=only)
        except Exception as exc:  # noqa: BLE001 - the subscriptions stand; the next start offers them
            log.error("pending approvals could not be offered: %s", type(exc).__name__)

    def subscribe_answered(self, fn: Callable[[dict, object], None]) -> Callable[[], None]:
        """``fn(record, binding)`` after a request is resolved: a driver answers its engine from this."""
        return self._subscribe(self._answered, fn)

    def _subscribe(self, where: list, fn) -> Callable[[], None]:
        token = object()
        with self._lock:
            where.append((token, fn))
        return self._unsubscriber(where, token)

    def _unsubscriber(self, where: list, token) -> Callable[[], None]:
        def unsubscribe() -> None:
            with self._lock:
                where[:] = [item for item in where if item[0] is not token]
        return unsubscribe

    def now(self) -> str:
        return timestamp_of(self._clock())

    # -- requests ----------------------------------------------------------------------------------------

    def request(self, source: str, effect: dict, *, session_id=None, run_id=None, turn_id=None,
                engine_request_id: str | None = None, display: list = ()) -> str:
        """A new request; refused with ``ApprovalRefused`` (a typed code) and nothing written if it cannot be
        made whole. An engine's request names the driver's pending request (``engine_request_id``)."""
        store = self._require_store()
        now = self._clock()
        approval_id = self._mint()
        if type(source) is not str or source not in self._deadlines:
            raise ApprovalRefused("source")
        if type(display) not in (list, tuple) or any(type(item) is not dict for item in display):
            raise ApprovalRefused("display")
        record = model.new_request(approval_id=approval_id, source=source, effect=effect, session_id=session_id,
                                   run_id=run_id, turn_id=turn_id, requested_at=timestamp_of(now),
                                   expires_at=timestamp_of(now + self._deadlines[source]), display=list(display))
        binding = None
        if source == "engine_tool":
            binding = {"approval_id": approval_id, "run_id": record["effect"]["run_id"],
                       "engine": record["effect"]["engine"], "engine_request_id": engine_request_id,
                       "bound_at": record["requested_at"]}
            if binding_problem(binding) is not None:
                raise ApprovalRefused("binding_mismatch")
        elif engine_request_id is not None:
            raise ApprovalRefused("binding_mismatch")  # a plugin's effect has no engine request to bind
        try:
            with store.transaction() as tx:
                rows.insert(tx, record, binding)
        except BaseException as exc:
            if isinstance(exc, Exception) and not isinstance(exc, (ApprovalRefused, *_OUTCOME_UNKNOWN)):
                raise ApprovalRefused("store_unavailable") from exc  # nothing was written
            raise  # an interruption, a refusal, or a COMMIT whose outcome is unknown, as it is
        # Committed. Nothing below can fail this request: wake deadline workers on this store, then tell.
        _wake_deadlines_of(store)
        self._offer(record)
        return approval_id

    def ask(self, effect: dict, binding: dict, *, turn_id=None) -> str:
        """A driver's tool call (the brief's ``request(effect, binding)``): an engine-tool effect, and the
        driver's side of the binding, ``{"engine_request_id": ...}``. Returns the approval id."""
        if type(effect) is not dict or type(binding) is not dict or set(binding) != {"engine_request_id"}:
            raise ApprovalRefused("binding_mismatch")
        return self.request("engine_tool", effect, session_id=effect.get("session_id"), run_id=effect.get("run_id"),
                            turn_id=turn_id, engine_request_id=binding["engine_request_id"])

    def _offer(self, record: dict, *, only=None) -> bool:
        """Tell the subscribers of a committed request (or only ``only``); remember it as shown only if one
        took it. While a start runs every surface is held back (those subscribed when it began and each one
        that subscribes during it): recovery's own offering, and a request committed meanwhile, reach none of
        them, and ``start`` offers them what no surface took once its worker runs."""
        with self._lock:
            if only is None:
                waiting = {token for token, _ in self._late or ()}
                listeners = [fn for token, fn in self._requested if token not in waiting]
            else:
                listeners = [only]
        taken = False
        for fn in listeners:
            taken = _tell(fn, copy.deepcopy(record)) or taken
        if taken:
            try:
                with self._store.transaction() as tx:
                    rows.mark_shown(tx, record["approval_id"])
            except Exception as exc:  # noqa: BLE001 - the request committed; it is offered again at restart
                log.error("an approval was shown but could not be marked shown: %s", type(exc).__name__)
        return taken

    def wait(self, approval_id: str, timeout: float | None = None):
        """The record once it is resolved, or ``None`` if ``timeout`` passed first, the id is unknown, or its row
        could not be read once it was woken (the sweep set it aside).

        The waiter is registered BEFORE the record is read, so a resolution that commits in between still
        wakes it. A request made before a restart can be waited for too. The deadline is the worker's: a
        pending request is resolved by an answer or by the deadline worker of a started queue, so with none
        running only ``timeout`` ends the wait: ``None``, or a number of seconds ``threading.Event.wait`` takes
        (finite and at most ``threading.TIMEOUT_MAX``; zero or less returns at once). Anything else is refused
        ``timeout`` before anything is read.
        """
        if timeout is not None and (type(timeout) not in (int, float)
                                    or not -math.inf < timeout <= threading.TIMEOUT_MAX):
            raise ApprovalRefused("timeout")  # compared, never converted: a huge int is refused, not overflowed
        store = self._require_store()
        with self._lock:
            done = self._done.setdefault(approval_id, threading.Event())
            token = id(done)
            self._done_waiters[token] = self._done_waiters.get(token, 0) + 1
        try:
            with store.transaction() as tx:
                held = rows.load(tx, approval_id)
            if held is None:
                return None
            if held["state"] != "pending":
                # Already settled: this registration will never be signaled again, so it goes now; a waiter
                # sharing it is woken and reads the same settled record.
                with self._lock:
                    if self._done.get(approval_id) is done:
                        del self._done[approval_id]
                done.set()
                return held
            if not done.wait(timeout):
                return None
            try:
                with store.transaction() as tx:
                    return rows.load(tx, approval_id)
            except ApprovalRefused:
                return None  # a row that cannot be read (set aside) is not an approval any more: nothing to wait for
        finally:
            with self._lock:
                remaining = self._done_waiters.get(token, 0) - 1
                if remaining > 0:
                    self._done_waiters[token] = remaining
                else:
                    self._done_waiters.pop(token, None)
                    if self._done.get(approval_id) is done and not done.is_set():
                        self._done.pop(approval_id, None)

    def _resolved(self, record: dict, binding) -> None:
        """After the commit that resolved a request: wake its waiters (and those another queue on the same store
        holds), then tell the subscribers."""
        with self._lock:
            done = self._done.pop(record["approval_id"], None)
            listeners = [fn for _, fn in self._answered]
        if done is not None:
            done.set()
        _wake_waiters_of(self._store, (record["approval_id"],))
        for fn in listeners:
            _tell(fn, copy.deepcopy(record), copy.deepcopy(binding))

    def _wake_waiters(self, approval_ids) -> None:
        """Wake this queue's waiters of approvals that a writer on its store settled (committed, not pending)."""
        with self._lock:
            done = [self._done.pop(approval_id, None) for approval_id in approval_ids]
        for event in done:
            if event is not None:
                event.set()

    # -- the deadline --------------------------------------------------------------------------------------

    def sweep(self) -> list:
        """Write every expiry that is due now; return the records that expired. A row that cannot be read
        is set aside (it is not an approval any more) rather than tried again at every turn. Any other
        failure of one row holds back no other row: the rest are expired, then the first failure is raised
        (the worker withdraws ``ready``, pauses and tries again)."""
        store = self._require_store()
        now = self.now()
        expired = []
        failure = None
        with store.transaction() as tx:
            due = rows.due(tx, milliseconds(now))
        for approval_id in due:
            try:
                with self._store.transaction() as tx:
                    held = rows.load(tx, approval_id)
                    if held is None:
                        continue
                    changed = model.expire_if_due(held, now)
                    if changed is None:
                        continue
                    rows.save(tx, changed, answered=True)
                    binding = rows.binding_of(tx, approval_id)
            except ApprovalRefused as refused:
                log.error("approval %s cannot be read (%s); set aside", approval_id, refused.code)
                try:
                    with self._store.transaction() as tx:
                        rows.set_aside(tx, approval_id)
                except Exception as exc:  # noqa: BLE001 - tried again at the next turn; the others go on
                    log.error("approval %s could not be set aside (%s)", approval_id, type(exc).__name__)
                    failure = failure or exc
                    continue
                _wake_waiters_of(self._store, (approval_id,))
                continue
            except Exception as exc:  # noqa: BLE001 - one row's failure holds back no other deadline
                log.error("approval %s could not be expired (%s)", approval_id, type(exc).__name__)
                failure = failure or exc
                continue
            expired.append(changed)
            self._resolved(changed, binding)
        if failure is not None:
            raise failure
        return expired

    def _run(self, generation=None) -> None:
        """Sweep at each deadline. After a failure, withdraw readiness and retry after a pause."""
        self._on_a_worker.marked = True  # its start or stop calls are refused (see ``stop``)
        self._on_a_worker.signals = generation if generation is not None else self._signals
        failed = False
        try:
            while self._generation is generation and not self._closing.is_set():
                try:
                    with self._store.transaction() as tx:
                        deadline = rows.next_deadline(tx)
                    wait = None if deadline is None else max(0.0, deadline / 1000 - self._clock())
                    if failed:
                        wait = 0.0
                    if self._generation is not generation:
                        break
                    self._wake.wait(None if wait is None else min(wait, threading.TIMEOUT_MAX))
                    self._wake.clear()
                    if self._closing.is_set() or self._generation is not generation:
                        break
                    self.sweep()
                    failed = False
                    with self._lock:
                        if not self._closing.is_set() and self._generation is generation:
                            self.ready = True
                except Exception as exc:  # noqa: BLE001 - the worker must outlive a failed transaction
                    failed = True
                    with self._lock:
                        if self._generation is generation:  # a worker whose generation has ended changes nothing
                            self.ready = False
                    log.error("the approval deadline worker failed (%s); trying again", type(exc).__name__)
                    self._closing.wait(self._retry)
        finally:
            with self._lock:
                if self._generation is generation:
                    self.ready = False

    def _offer_unshown(self, *, only=None) -> list:
        """Offer again each pending request no surface has taken, to every subscriber or only to ``only``."""
        offered = []
        stops = self._stops_here()  # a stop this thread makes while it offers (a subscriber's) ends the offering
        with self._store.transaction() as tx:
            never_shown = rows.unshown(tx)
        for approval_id in never_shown:
            if self._stops_here() != stops:
                break
            try:
                with self._store.transaction() as tx:
                    held = rows.load(tx, approval_id)
            except ApprovalRefused:
                continue
            if held is not None and held["state"] == "pending":
                self._offer(held, only=only)
                offered.append(approval_id)
        return offered

    def recover(self) -> dict:
        """Recover dead drivers, due expiries and unshown requests only while stopped."""
        self._check_lifecycle("recovered")
        with self._lifecycle:
            return self._recover()

    def _recover(self) -> dict:
        closed, retired = [], []
        now = self.now()
        with self._lock:
            running = self._running
        if running:
            return {"closed": closed, "retired": retired, "expired": [], "told": [], "at": now, "running": True}
        store = self._require_store()
        with store.transaction() as tx:
            if _standard_recovery(self) and not tx.execute(
                "SELECT 1 FROM approvals_records WHERE state IN ('pending', 'approved') LIMIT 1"
            ):
                self._empty_at = rows.insert_generation
                return {"closed": [], "retired": [], "expired": [], "told": [], "at": now, "running": False}
            engine = rows.unresolved_engine(tx)
        for approval_id in engine:
            try:
                with self._store.transaction() as tx:
                    held = rows.load(tx, approval_id)
                    binding = rows.binding_of(tx, approval_id)
                    if held is None:
                        continue
                    if held["state"] == "pending":
                        held = dict(held, state="expired")  # never approved: its engine request is gone
                        rows.save(tx, held, answered=True)
                        closed.append(approval_id)
                    elif held["state"] == "approved":
                        rows.retire_binding(tx, approval_id)  # its driver died: nothing carries it out now
                        retired.append(approval_id)
                        continue
                    else:
                        continue
            except ApprovalRefused as refused:
                log.error("approval %s cannot be read at start (%s); set aside", approval_id, refused.code)
                with self._store.transaction() as tx:
                    rows.set_aside(tx, approval_id)
                _wake_waiters_of(self._store, (approval_id,))
                continue
            self._resolved(held, binding)
        expired = self.sweep()
        offered = self._offer_unshown()
        return {"closed": closed, "retired": retired, "expired": [r["approval_id"] for r in expired],
                "told": offered, "at": now, "running": False}

    # -- the methods ---------------------------------------------------------------------------------------

    def open_in(self, tx, principal: dict, params: dict) -> dict:
        """approval.open inside the dispatcher's transaction. Whoever calls it, what it would write is held to
        the record's own shape first: a principal that is not an approver exactly as a record keeps one is
        refused (``scope_refused``), and a surface that is not one of ``SURFACES`` is ``request_invalid``."""
        refusal = model.principal_refusal(principal)
        if refusal is not None:
            return refusal
        if type(params) is not dict or type(params.get("surface")) is not str or params["surface"] not in SURFACES:
            return {"code": "request_invalid", "detail": "surface"}
        if type(params.get("approval_id")) is not str:
            return {"code": "request_invalid", "detail": "approval_id"}
        held = rows.load(tx, params["approval_id"])
        if held is None:
            return {"code": "approval_unknown", "approval_id": params["approval_id"]}
        changed, answer = model.open_prompt(held, principal, params, self.now())
        if changed["opened_by"] != held["opened_by"]:
            rows.save(tx, changed)
        return answer

    def answer_in(self, tx, principal: dict, params: dict, after_commit: Callable) -> dict:
        """approval.answer inside the dispatcher's transaction; waiters and drivers are told after commit."""
        refusal = model.principal_refusal(principal)
        if refusal is not None:
            return refusal
        if type(params) is not dict or type(params.get("approval_id")) is not str:
            return {"code": "request_invalid", "detail": "approval_id"}
        if type(params.get("surface")) is not str or params["surface"] not in SURFACES:
            return {"code": "request_invalid", "detail": "surface"}
        if type(params.get("expected_revision")) is not int or params["expected_revision"] < 1:
            return {"code": "request_invalid", "detail": "expected_revision"}
        if type(params.get("digest")) is not str or not params["digest"]:
            return {"code": "request_invalid", "detail": "digest"}
        if type(params.get("answer")) is not str or params["answer"] not in ("approve", "deny"):
            return {"code": "request_invalid", "detail": "answer"}
        held = rows.load(tx, params["approval_id"])
        if held is None:
            return {"code": "approval_unknown", "approval_id": params["approval_id"]}
        changed, answer = model.answer_prompt(held, principal, params, self.now())
        if (held["state"] == "pending" and changed["state"] == "approved"
                and changed.get("source") == "plugin_effect" and rows.vetoed(tx, changed["digest"])):
            # A refusal of the same intent is final (plugin_security/approval.py, CSL-743): nothing is written.
            return {"code": "conflict", "detail": "approval_vetoed", "approval_id": changed["approval_id"]}
        if changed["state"] != held["state"]:
            rows.save(tx, changed, answered=True)
            binding = rows.binding_of(tx, changed["approval_id"])
            after_commit(lambda: self._resolved(changed, binding))
        return answer

    def list_page(self, params: dict) -> dict:
        """approval.list: summaries only; it counts as showing nothing."""
        with self._require_store().transaction() as tx:
            summaries, next_after = rows.list_summaries(
                tx, session_id=params.get("session_id"), state=params.get("state"),
                limit=params.get("limit", 100), after=params.get("after"))
        answer = {"code": "ok", "approvals": summaries}
        if next_after is not None:
            answer["next_after"] = next_after
        return answer

    def consume(self, approval_id: str, revision: int, digest: str, binding) -> dict:
        """Carry an approved effect out once through ``store.consume_in`` with bounded retry."""
        store = self._require_store()
        for attempt in range(_CONSUME_ATTEMPTS):
            try:
                with store.transaction() as tx:
                    held = rows.load(tx, approval_id)
                    if held is None:
                        raise ApprovalRefused("approval_unknown")
                    kept = rows.binding_of(tx, approval_id)
                    refusal, record = rows.consume_in(tx, held, kept, revision, digest, binding,
                                                      milliseconds(self.now()), store=store)
            except sqlite3.OperationalError:
                time.sleep(min(0.001 * 2 ** attempt, 0.05))
                continue
            if refusal is not None:
                raise ApprovalRefused(refusal)  # after the commit, so an expiry that was due is kept
            return record
        raise ApprovalRefused("store_busy")


_READS = (rows.unresolved_engine, rows.due, rows.unshown)
_STEPS = (ApprovalQueue.sweep, ApprovalQueue._offer_unshown, ApprovalQueue._offer_backlog)


def _standard_recovery(queue):
    """A custom recovery step may have work even with no pending or approved rows."""
    return (all(getattr(rows, fn.__name__) is fn for fn in _READS)
            and all(getattr(getattr(queue, fn.__name__), "__func__", None) is fn for fn in _STEPS))
