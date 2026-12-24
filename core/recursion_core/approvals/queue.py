"""The approval queue: one request, drawn after it commits, answered once, denied at its deadline.

``ApprovalQueue`` is lane APPROVALS' service (``name``, ``start``, ``stop``, ``ready``; S13 of SPINE's seams)
and the object the method handlers and the engine drivers call:

* ``request(source, effect, ...)`` binds the effect (``effects.bind``) and in ONE transaction writes the
  record, the private binding of an engine's request and ``approval.requested``. After the commit, and only
  then, the deadline worker is woken and the subscribers are told (so a surface draws it). A request that
  does not commit is never drawn. Returns the core-minted approval id; nothing after the commit can make it
  fail. A request that cannot be made whole is refused with ``ApprovalRefused`` and nothing is written; any
  other ``Exception`` of the insert's transaction is ``store_unavailable`` with its cause chained, a store
  that fails and a caller's own misuse alike (a request made inside another transaction); an interruption
  passes as it is. So does EVENTS' ``CommitUnknown`` (its COMMIT raised): the request may or may not have been
  written, so it is no refusal; its approval id was never returned, and a request that was written and no
  surface took is offered again by the next start. ``ask(effect, binding)`` is the same for a driver's tool
  call (the brief's ``request(effect, binding)``).
* A request counts as SHOWN only once a subscriber took it without raising. One that no subscriber took
  (none was subscribed, or each one failed) is offered again by the next start, once its worker runs.
* ``wait(approval_id)`` blocks until the request is no longer pending and returns its record: approved,
  denied or expired (expired means denied). It works for a request made before a restart too. The expiry is
  written by the deadline worker of a started queue (or an answer resolves it); on a queue that is attached
  but not started a pending request stays pending, so a caller that must not wait past a moment passes
  ``timeout`` (seconds, at most ``threading.TIMEOUT_MAX``; anything else is refused ``timeout``). Every write
  that settles a request wakes its waiters once it commits, whoever made it on the same store in this process:
  this queue (an answer, the deadline worker, recovery), another queue attached to that store, or the plugin
  gate given that store (its decision, its veto, an expiry it writes). A writer in another process is not heard.
* ``sweep()`` writes ``expired`` and ``approval.answered`` for every pending request whose deadline has come.
  The worker started by ``start`` calls it at each deadline. A failure of the worker withdraws ``ready``
  and the worker tries again; a row that cannot be read is set aside, never retried for ever.
* ``recover()`` at a start of a queue that is not started (the first start, or one after a stop): an engine's
  request still pending belonged to a driver that died with the daemon, so it ends as expired, never approved;
  an engine's request approved but not carried out loses its binding, so nothing can carry it out through the
  dead driver; deadlines that passed while the daemon was down are written. Whether the queue runs is its own
  record that it was started and not stopped, not the life of its worker thread: while it runs its drivers
  count as alive, so recovery does nothing there. A second start while the queue runs ends no request and
  retires no binding, and its answer says so (``already_running``); one that finds its deadline worker ended
  without a stop (an interruption raised inside a sweep) starts it again, recovers nothing, and says so in its
  answer (``worker_restarted``) and in the log. ``start`` answers ``{"code", "says"}``: ``started``,
  ``already_running``, ``worker_restarted``, ``store_absent`` or ``stopped``, each with its sentence in
  ``START_SAYS``. While a start runs no surface is offered anything: the start offers what no surface
  took to every surface subscribed then, once its worker runs, and nothing at all if it fails. A start that
  raises before it lets the surfaces through (a failure, or an interruption anywhere from the moment it holds
  the surfaces back) lets them through all the same, so each new request is offered to every surface at once.
  If it had published its own worker, that worker is withdrawn (``ready`` too) and kept for ``stop`` to join,
  and the queue is left not started; if not, a worker an earlier start left running is left as it was, and so
  is ``ready``. One interrupted while it offers the backlog leaves the queue started; what it had not offered
  stays unshown. (A second interruption that lands inside that withdrawal itself is not covered.) A second
  start while the queue runs holds the surfaces back the same way: one that subscribes during it is offered
  nothing until that start's own offering, and nothing at all if it fails.
* With no event store composed (S13's ``ServiceContext.store`` is None, which the seams allow: "or None when no
  event store is composed"), a start attaches nothing and starts nothing, and returns: the queue stays not
  ``ready`` (S13: ready "only when the initialisation the service needs has succeeded"), so the other services
  of the composition start, and a request is refused ``store_absent``. A start does not raise there, since S13
  makes a service whose start raises fail the whole composition.
* ``stop`` wakes and joins every worker a start launched and no stop has joined yet: the current one, one a
  later start replaced, one an interrupted launch kept. Those workers share one wake signal, and a worker that
  wakes to find the queue closing, or its generation gone, sets it again before it returns, so none takes the
  signal another is waiting on.
* ``start`` and ``stop`` run one at a time, whoever calls them: a start that comes while a stop runs waits until
  that stop has joined its workers, and a stop waits for a start in progress. So no worker is published or
  launched while a stop withdraws and joins, none a stop has read is forgotten, and no start clears the wake
  a stop's worker is still waiting on. The lock is re-entrant, so a call on the thread that is inside a start or
  a stop never waits for itself, wherever it lands: a subscriber the start calls (recovery tells the answered
  ones, the start's offering the requested ones), which is told with ``_lock`` released and no store transaction
  open. A signal handler is not covered: ``start`` and ``stop`` must not be called from one. It can land while
  this thread holds ``_lock``, an Event's own lock or a store transaction a worker is waiting for, and the call
  then waits for ever.
  - A ``stop`` there runs at once, joins every worker and stands: a start counts the stops its own thread makes
    from the moment it is called, and one that sees a stop publishes no worker after it (one that had published
    ends stopped). A stop another thread made while this start waited for it is not this start's to undo.
  - A ``start`` inside a start or a stop on its thread is refused with ``RuntimeError`` and changes nothing. One
    that lands before the outer call has recorded its thread runs whole first, as if called just before it.
  - ``start`` and ``stop`` on a deadline worker's own thread (its sweep tells the answered subscribers) are
    refused with ``RuntimeError`` at once and change nothing: a worker cannot join itself, and one that waited
    there could be waiting on a stop that is joining it. The refusal is this queue's own: a worker of one queue
    may start or stop another queue, waiting for it as any caller does, so two queues whose workers stop each
    other would join each other for ever (the daemon runs one queue).
* ``open_in`` / ``answer_in`` run inside the dispatcher's transaction for approval.open and approval.answer;
  ``list_page`` serves approval.list (summaries only).
* ``consume(...)`` carries an approved effect out once, against the private binding; every refusal is a
  typed ``ApprovalRefused``. It consumes through ``store.consume_in``, the one place the plugin gate's ``take``
  goes through too: an approved record whose end has come (its deadline, or the shorter end a plugin gate on the
  same store declared: ``store.end_of``) is written ``expired`` and refused ``approval_expired``
  (that expiry is the one thing a refusal changes, and it was already due), and one whose effect was vetoed or
  denied on the store is refused ``approval_vetoed``, both read inside the transaction that would mark it
  consumed.

Two answers at once: with EVENTS' store (one transaction at a time) the second waits, reads the resolved
record and is answered ``conflict``/``already_resolved``. A store that lets two transactions run at once
refuses the second one's write instead; the dispatcher then answers ``unavailable``, keeps no receipt, and
the same command retried is ``already_resolved``. In both, one answer wins and none is taken twice.

Deadlines, PROVISIONAL (recommended, not decided; pending owner policy on option (b), non-normative until
ratified per AGENTS.md; configurable at ``DEADLINE_SECONDS`` below so one line changes): 15 minutes for
an engine's tool call, 300 seconds for a plugin's effect.
"""

from __future__ import annotations

import copy
import datetime
import math
import secrets
import sqlite3
import threading
import time
import weakref
from typing import Callable

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.approvals import model
from recursion_core.approvals import store as rows
from recursion_core.approvals.model import ApprovalRefused
from recursion_core.approvals.record import SURFACES, binding_problem, milliseconds
from recursion_core.plugin_security.approval import APPROVAL_DEADLINE_SECONDS

try:  # EVENTS' store: a COMMIT that raised may or may not have been made durable
    from recursion_core.events.db import CommitUnknown as _CommitUnknown
    _OUTCOME_UNKNOWN: tuple = (_CommitUnknown,)
except ImportError:  # pragma: no cover - a tree without EVENTS' store
    _OUTCOME_UNKNOWN = ()

__all__ = ["DEADLINE_SECONDS", "START_SAYS", "ApprovalQueue", "timestamp_of"]

log = lazy_logger(__name__)

# PROVISIONAL (recommended, not decided; pending owner policy on option (b), per AGENTS.md). A plugin
# effect's deadline is the gate's one named value, so the gate and the queue cannot disagree on it.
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
    """After a commit that settled these approvals on ``store`` (none of them is pending any more): wake the
    waiters that each queue attached to that store holds for them. Called with no store transaction open."""
    with _ATTACHED_LOCK:
        queues = [queue for queue in _ATTACHED if queue._store is store]
    for queue in queues:
        queue._wake_waiters(approval_ids)


def timestamp_of(seconds: float) -> str:
    """Epoch seconds as a record timestamp (UTC, milliseconds)."""
    moment = datetime.datetime.fromtimestamp(int(seconds * 1000) / 1000, datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + "%03d" % (moment.microsecond // 1000) + "Z"


class ApprovalQueue:
    name = "approvals"

    def __init__(self, *, clock: Callable[[], float] = time.time, deadlines: dict | None = None,
                 mint: Callable[[], str] | None = None, retry_seconds: float = RETRY_SECONDS) -> None:
        self._clock = clock
        self._deadlines = dict(DEADLINE_SECONDS if deadlines is None else deadlines)
        self._mint = mint or (lambda: "apr-" + secrets.token_hex(16))
        self._retry = retry_seconds
        self._store = None
        self._lock = threading.Lock()  # guards the fields below; never held across a store transaction
        self._done: dict = {}          # approval id -> Event set once its request is resolved
        self._done_waiters: dict[int, int] = {}  # id(Event) -> active wait() registrations
        self._requested: list = []     # subscribers told after a request commits
        self._answered: list = []      # subscribers told after a request is resolved
        self._wake = threading.Event()
        self._closing = threading.Event()
        self._worker: threading.Thread | None = None
        self._workers: list = []       # every worker a start launched and no stop has joined yet
        self._lifecycle = threading.RLock()  # held across all of start and all of stop: one at a time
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

    def start(self, context) -> None:
        """Recover, launch the deadline worker and let the surfaces through (the module text says how a start
        that fails or is interrupted leaves the queue). One at a time with ``stop``: under ``_lifecycle``.
        Refused with ``RuntimeError``, nothing changed, inside a start or stop on this thread (a subscriber it
        calls) and on a deadline worker's thread. A stop this thread makes from the moment of the call stands."""
        stops = self._stops_here()  # first: a stop on this thread from here on is one this start must not undo
        self._refuse_on_a_worker("started")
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
        generation = object()
        try:
            with self._lock:
                # Held back until the worker runs: every surface subscribed now, and each one that subscribes while
                # this start runs (subscribe_requested adds it), so no surface is offered anything during the
                # start. Inside the guarded region, so a start interrupted even as this is taken lets them go.
                self._late = list(self._requested)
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
                # Ready before the worker runs, in one step with its generation: from here only this worker
                # withdraws ready (on a failure) and restores it (after a sweep), so start never overwrites a
                # failure the worker has already reported, and a worker whose generation has ended changes
                # nothing.
                self._closing.clear()
                self._generation = generation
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
            # Failed or interrupted anywhere above: the surfaces are let through, so a request after this is
            # offered to every surface at once. If this start published its worker (the thread may have launched
            # all the same, by an interruption that lands once it has), that worker is withdrawn as stop withdraws
            # it, in the same step: it can never publish ready, and it is kept for stop to join, and the queue is
            # left not started. If it had not, a worker of an earlier start that still runs is not this start's
            # to withdraw: it and ``ready`` are left as they were.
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
        self._offer_backlog()
        if self._stops_here() != stops:
            return "stopped"
        if restarted:
            return "worker_restarted"
        return "already_running" if running else "started"

    def stop(self, context=None) -> None:
        """Signal every worker and return only once each has joined: the current one, one a later start replaced
        and one an interrupted launch kept (a start never joins one: it only publishes its own). Interrupted,
        the workers not yet joined are kept, and a second ``stop`` joins them. A worker whose thread never
        launched (its start failed) has nothing to join and is let go; were it to launch late, its generation is
        gone and it returns at once. One at a time with ``start`` (under ``_lifecycle``), so no start publishes
        or launches a worker while this withdraws and joins. Called on a thread already inside a start or stop (a
        subscriber), which holds the re-entrant ``_lifecycle``, it runs at once, and a start it
        ran inside publishes nothing after it. Called on a deadline worker's thread it is refused with
        ``RuntimeError`` and changes nothing: a worker cannot join itself, and one waiting there for
        ``_lifecycle`` could be waiting on a stop joining it."""
        self._refuse_on_a_worker("stopped")
        with self._lifecycle:
            outer = self._lifecycle_owner  # this thread's own start or stop, if this call is inside one
            self._lifecycle_owner = threading.get_ident()
            try:
                self._stop()
            finally:
                self._lifecycle_owner = outer  # a start the outer call makes after this is still refused

    def _refuse_on_a_worker(self, what: str) -> None:
        """A deadline worker's own thread (its sweep tells the answered subscribers) neither starts nor stops
        the queue: it is refused at once, before it could wait for ``_lifecycle``. The thread's own mark is read,
        so no lock is taken."""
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
        """Withdraw ``ready`` and signal the worker to return. ``ready`` and the closing signal change together
        under the lock, so a sweep that ends now cannot publish ready again (publishing needs the signal clear)
        and its worker returns at its loop head; then it is woken. The generation is cleared in the same step
        for tidiness only: nothing tells it apart, since a failing sweep of that worker can only write
        ``ready = False`` over a ``False``, and the next start replaces the generation as it clears the signal."""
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
        if self._store is None:
            raise ApprovalRefused("store_absent")
        now = self._clock()
        approval_id = self._mint()
        if source not in self._deadlines:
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
            with self._store.transaction() as tx:
                rows.insert(tx, record, binding)
        except BaseException as exc:
            if isinstance(exc, Exception) and not isinstance(exc, (ApprovalRefused, *_OUTCOME_UNKNOWN)):
                raise ApprovalRefused("store_unavailable") from exc  # nothing was written
            raise  # an interruption, a refusal, or a COMMIT whose outcome is unknown, as it is
        # Committed. Nothing below can fail this request: wake the deadline worker first, then tell.
        self._wake.set()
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
        with self._lock:
            done = self._done.setdefault(approval_id, threading.Event())
            token = id(done)
            self._done_waiters[token] = self._done_waiters.get(token, 0) + 1
        try:
            with self._store.transaction() as tx:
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
                with self._store.transaction() as tx:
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
        now = self.now()
        expired = []
        failure = None
        with self._store.transaction() as tx:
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
        """The deadline worker: sweep at each deadline; on a failure, withdraw ``ready``, pause, and sweep again
        at once (not at the next deadline, which an empty queue does not have): ``ready`` comes back with the
        first sweep that succeeds.
        It returns once the queue closes or its generation is no longer the queue's; a sweep it is in when that
        happens is finished, and from then on it changes ``ready`` no more. The wake signal is shared with any
        other worker still alive (one a later start replaced, or one an interrupted launch kept): a worker that
        wakes to find the queue closing, or its generation gone, sets it again before it returns, so its own
        clear never takes the wake another worker waits on, a stop's above all."""
        self._on_a_worker.marked = True  # its start or stop calls are refused (see ``stop``)
        failed = False
        while not self._closing.is_set() and self._generation is generation:
            try:
                with self._store.transaction() as tx:
                    deadline = rows.next_deadline(tx)
                wait = None if deadline is None else max(0.0, deadline / 1000 - self._clock())
                if failed:
                    wait = 0.0  # after a failure, sweep at once: only a sweep that succeeds restores ready
                self._wake.wait(None if wait is None else min(wait, threading.TIMEOUT_MAX))
                self._wake.clear()
                if self._closing.is_set() or self._generation is not generation:
                    self._wake.set()  # passed on: the clear above may have taken another worker's wake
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
        """At start: end engine requests whose driver died, retire the bindings of approved ones not yet
        carried out, write due expiries, offer again the requests never shown (during a start that offering
        reaches no surface: the start makes it once its worker runs). While the queue counts as started and not
        stopped (a second start, or a call made while it runs, even after its deadline worker ended without a
        stop) its drivers count as alive, so it does nothing and reports ``running``: no request is ended and no
        binding retired."""
        closed, retired = [], []
        now = self.now()
        with self._lock:
            running = self._running
        if running:
            return {"closed": closed, "retired": retired, "expired": [], "told": [], "at": now, "running": True}
        with self._store.transaction() as tx:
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
        if type(params) is not dict or params.get("surface") not in SURFACES:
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
        """approval.answer inside the dispatcher's transaction; waiters and drivers are told after commit. A
        principal that is not an approver exactly as a record keeps one is refused here too (``scope_refused``),
        whoever calls it."""
        refusal = model.principal_refusal(principal)
        if refusal is not None:
            return refusal
        if type(params) is not dict or type(params.get("approval_id")) is not str:
            return {"code": "request_invalid", "detail": "approval_id"}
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
        with self._store.transaction() as tx:
            summaries, next_after = rows.list_summaries(
                tx, session_id=params.get("session_id"), state=params.get("state"),
                limit=params.get("limit", 100), after=params.get("after"))
        answer = {"code": "ok", "approvals": summaries}
        if next_after is not None:
            answer["next_after"] = next_after
        return answer

    def consume(self, approval_id: str, revision: int, digest: str, binding) -> dict:
        """Carry an approved effect out once; ``ApprovalRefused`` (a typed code) otherwise, and nothing changed
        except an expiry that was already due (``store.consume_in``: an approved record at or past its end, its
        deadline or the shorter end a plugin gate on the store declared, is written ``expired`` and refused
        ``approval_expired``; one whose effect was vetoed is ``approval_vetoed``).

        A store that runs two transactions at once refuses the second one's write; the consumption is then
        tried again from a fresh read (a short, bounded backoff), which finds it consumed and refuses
        ``already_consumed``. A store still refusing after that is ``store_busy``, never a raw store error.
        """
        for attempt in range(_CONSUME_ATTEMPTS):
            try:
                with self._store.transaction() as tx:
                    held = rows.load(tx, approval_id)
                    if held is None:
                        raise ApprovalRefused("approval_unknown")
                    kept = rows.binding_of(tx, approval_id)
                    refusal, record = rows.consume_in(tx, held, kept, revision, digest, binding,
                                                      milliseconds(self.now()), store=self._store)
            except sqlite3.OperationalError:
                time.sleep(min(0.001 * 2 ** attempt, 0.05))
                continue
            if refusal is not None:
                raise ApprovalRefused(refusal)  # after the commit, so an expiry that was due is kept
            return record
        raise ApprovalRefused("store_busy")
