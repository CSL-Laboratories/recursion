"""Control API: the one path every surface uses to start, read and stop runs (CSL-798, candidate).

PRODUCT.md 055cc7a5 (CSLR-D-011), 3.4 S6 and 11.3/11.8: Stop follows the #916 procedure on every surface, and a Stop
that has not been confirmed answers "pending", never "stopped". Surfaces (the CLI now, the GUI and the
Control MCP later) call ``ControlAPI.call(method, params)`` with plain dicts and print what it returns;
none has its own Stop path.

Methods and typed result codes::

    run.start  {"tenant", "engine", "prompt", "client_key"?} -> started | request_invalid | start_failed
                                                                | start_unconfirmed | registry_unavailable
    run.status {"run_id"}                                    -> ok | run_unknown | request_invalid
                                                                | registry_unavailable
    run.list   {"limit"?, "after"?}                          -> ok | request_invalid | registry_unavailable
    run.stop   {"run_id"}                                    -> stopped | pending | run_unknown | request_invalid
                                                                | registry_unavailable

``run.list`` pages (ADV1-5; PRODUCT.md d84cdd26, CSLR-D-012, section 3.6: the CLI, TUI and GUI are clients
of the same control API). Runs are listed in ``run_id`` order. ``limit`` (an int, 1 to ``LIST_LIMIT_MAX``)
caps the page; ``after`` (a ``run_id`` from an earlier answer) starts the page after that run. A page that
stops before the last run carries ``next_after`` (the last listed ``run_id``); the last page has none.
``limit`` that is not an int in range answers ``request_invalid`` / ``limit``; ``after`` that is not a
non-empty string answers ``request_invalid`` / ``after``, and one that names no listed run answers
``request_invalid`` / ``after_unknown`` (records are never deleted, so a cursor from an earlier page always
names a run; an unknown one is refused, never answered with an empty page). With neither parameter the
answer is every run, as before; a surface that cuts the page to fit its transport adds ``next_after``
itself (``daemon.control_adapter``). ``tui.protocol.list_all_runs`` follows ``next_after`` for the CLI
and the TUI.

A registry error never escapes ``call``: a read or a start that cannot reach the registry answers
``registry_unavailable`` and launches nothing. Once the cleanup layer has answered, Stop returns that
answer even if writing it back fails, with ``"recorded": false``. A write refused as stale is different:
the record moved under the Stop, so the decision is applied to a fresh read, at most ``STALE_RETRIES``
times, and from that stale write until a write of the run lands an empty result answers ``pending``,
never ``stopped``.

Start writes a launch intent first: the API picks the run id, records the run as ``starting`` (with its
``start_key``), and only then calls the starter with that id. So a launched run is always listed, Stop
always finds it, and a same-key retry always sees it. If the write after launch fails
(``start_unconfirmed``), the API keeps the starter's cgroup in memory: Stop aims cleanup at it, and a
same-key retry records it once the registry answers. That launch stays stoppable while the registry
cannot even be read: Stop then aims at the record this process kept and answers ``"recorded": false``. A Stop that arrives before the launch is recorded
answers ``pending`` / ``cgroup_unknown`` and is kept as a stop intent (in the record and in memory); the
start acts on it once the launch is recorded, and its answer carries that stop result. A same-key retry
repeats an unconfirmed or failed answer and never upgrades it to ``started``: a starter that raised is
relaunched under the same run id (unless a Stop was asked for it), and a ``starting`` record with no
known cgroup (the handle had none, or a restart lost it) answers ``start_unconfirmed``. Reconciling such a
record against the host after a restart is the CSL-738 startup sweep.

Stop: the first call asks the cleanup layer to stop the run's tree, then asks it to confirm. Only a
confirmed empty cgroup yields ``stopped``; a populated cgroup, a confirm timeout, an unknown answer or a
cleanup error yields ``pending`` with that reason. A repeat stop on a stopped run sends nothing; on a
pending run it only re-checks, unless the earlier cleanup request was never sent (``stop.requested`` is
false: it raised, or it is a stop intent from before the launch was recorded), in which case it sends it
(``cgroup.kill`` and pidfd signals are safe to repeat).
Reads never change state and never call the cleanup layer.

``client_key`` dedupes a retried start per tenant and is bound to that start's engine and prompt (the
prompt is kept only as a SHA-256 digest of its UTF-8 bytes). A prompt that is not strict UTF-8 (an
unpaired surrogate, which JSON can carry) is ``request_invalid`` / ``prompt`` and nothing is launched,
with or without a key (bot review 4508015577). Another tenant may use the same key; the same tenant
reusing a key for a different request gets ``request_invalid`` / ``client_key_reused`` and nothing is
launched. The key and digest live in the run record (``start_key``) and are looked up through the
registry, so a ``ControlAPI`` rebuilt over the same durable registry after a restart still answers the
retried start with the original run (11.3, B-17).

Where a run came from (``origin``). ``call("run.start", params, origin=...)`` is the same start with one
more field in the record: ``origin``, a mapping the in-process caller builds (the daemon's end of a plugin
host's channel, answering ``run.request``). It is never read from ``params``: a client's ``run.start`` that
carries an ``origin`` key is answered as today (the key is ignored and never stored). A keyed start whose
record carries another origin than the one asked with (a client's start against a key the daemon derived,
or the other way round) is ``request_invalid`` / ``client_key_reused``, as any reuse of a key for another
request. ``start_params_problem`` is the check of ``tenant``, ``engine`` and ``prompt`` that ``run.start``
makes, for a caller that must refuse the same values before it starts anything. ``start`` refuses an
origin that is not a mapping with a ``ValueError``. An origin whose ``kind`` is not in
``RUN_ORIGIN_KEYS`` and on the allow-list below, or whose keys are not exactly that kind's, is refused
``request_invalid`` / ``origin_not_admitted`` with its sentence before anything is written or charged,
so the refusal crosses a channel as an answer with words. ``trigger`` is the one kind written today.

A check taken in one step with the start (``admit``). ``call("run.start", params, origin=..., admit=...)``
takes ``admit``, a callable that returns a context manager whose value says whether the start may go on
(the daemon's end of a plugin host's channel gives one that reads the plugin's ``schedule`` permission).
It is entered under the start's own locks, after the key lookup, and held until the launch intent is
written, so whatever it reads cannot change between its answer and the record. A ``False`` answer is
``start_refused`` / ``not_admitted``: nothing is written, the starter is not called, a keyed retry of a
run already recorded is refused the same way, and nothing is counted. A change that lands after the
launch intent is written stops nothing already started: Stop is the way to end that run.

The hold first, the charge inside it. With the routine store a fresh start from a record is charged
(``admit_start`` with ``reread``, which rereads the record's values and charges in one transaction)
only once ``admit`` has answered yes, and inside that same hold, before the launch intent is written:
a start refused ``not_admitted`` is charged nothing. The run id of such a start is made in that
charging transaction (or is the one of a charge its key still holds) and its run lock is taken after
it, since no other call knows a new run id; a relaunch of a run already recorded takes its run lock
before the hold.

Which origins are admitted. ``ADMITTED_RUN_ORIGINS`` is an allow-list of origin kinds: a start whose
origin's ``kind`` is not on it is refused ``request_invalid`` / ``origin_not_admitted`` before anything is
written, and a start with no origin is admitted as before. A run asked from a routine record. When the
API is given the core's routine store (``routines``, ``control/routines.py``), a fresh start whose origin
is a trigger is first asked of that store (``admit_start``): it is refused ``request_invalid`` with the
store's code as its detail (``routine_unknown``, ``routine_lease_ended``, ``routine_budget_spent``) and the
sentence of the one table of words (``text``), or it is charged to the record's budget and goes on. A
retried start (the same key) is answered as before and charged nothing. A charge is for a run that
exists: the charge is held with the run id until the launch record is stored (``recorded``); when that
record is not stored (the put meets a newer generation, or raises and the record read back is not there)
the charge is given back before the answer (``give_back``), which says the run was not started and nothing
was charged. A put that raises may have stored the record all the same, so the record is read back: a
record that is there is the start made, and its charge stands; when the read fails too, the charge stays
held and the answer says so (``start_record_unknown``), since a charge that may be one too many is given
back at the daemon's next start while a run for nothing could not be taken back. A same-key start sent
while the charge is still held takes it; and when the API is built over the store, a charge whose run the
registry does not hold is given back (``settle``, ``control/routines.py``). With no routine store there is
no record to run from, so a trigger start is refused ``request_invalid`` / ``routine_store_absent`` before
anything is written or charged, its sentence saying what is missing and what the person can do; the
daemon says once in its start lines that plugins cannot start runs until a routine store is configured.

What a trigger start runs, when the API is given the routine store: what the record says, never what the
caller sends. A start from a record names the routine only: one that still carries ``tenant``, ``engine``
or ``prompt``, whatever their values, is refused ``request_invalid`` / ``routine_values_not_taken`` (``sent``
names which of the three came, never the prompt's text, and ``text`` says what to send instead) before the
store is asked for the start and before anything is charged, and the refusal is kept on the record
(``keep_refusal``, ``control/routines.py``) where the person reads which plugin still sends the old form.
Before the start lock is taken, the store is asked (charging nothing) for the record's ``tenant``,
``engine`` and ``prompt``, and the start goes on with those three values. A start with no origin
(``run.start`` from the person's own surfaces) keeps its three values as before: it is the person writing
them. Every way to the one launch call reads them again from the
record inside the start lock: a fresh start in the transaction that charges it, and the relaunch of a
same-key start whose launch failed (charged once already) in a check that charges nothing. A same-key
retry answered from the run it already has launches nothing.

What travels with a start from a record: only what the record binds. A key of the caller's other than
``tenant``, ``engine``, ``prompt`` and ``client_key`` (``RECORD_START_KEYS``) is refused ``request_invalid``
/ ``routine_unbound_values`` before the store is asked, never handed to the starter. While a start the
store admitted is being launched the store holds its run id (``admit_start``'s ``launching``, given back
with ``launched`` once that start answers, before its start lock is let go), so a person's change or
removal of the record in that moment answers which runs may still start with the values the record had
before (``control/routines.py``).

Stop decisions and launch records are serialised per run, so a slow or hung cleanup on one run never
queues another run's Stop (11.3, D2-55 / B-19), and a launch never overwrites a Stop that landed during it.
The registry write is a compare-and-swap on the record's generation, so a stop is also not overwritten by
a writer that does not hold that lock. ``stopped`` carries an attestation that the member set was empty.
Starts are serialised only per ``(tenant, client_key)``: a slow or hung starter delays only a retry of the
same start, never another start. The lock is dropped once that start, and any same-key start waiting on
it, have returned, so distinct keys do not keep locks for the life of the process (bot review 4517611266).
"""

from __future__ import annotations

import hashlib
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext

from recursion_core.control.routines import RUN_VALUES
from recursion_core.control.routines import TEXT as WORDS
from recursion_core.control.registry import (
    EMPTY, POPULATED, TIMEOUT, KillTree, OwnerLockTable, RunRegistry, StaleGeneration,
)

STARTED, OK, STOPPED, PENDING = "started", "ok", "stopped", "pending"
RUN_UNKNOWN, REQUEST_INVALID, START_FAILED, METHOD_UNKNOWN = (
    "run_unknown", "request_invalid", "start_failed", "method_unknown")
START_UNCONFIRMED, REGISTRY_UNAVAILABLE = "start_unconfirmed", "registry_unavailable"
START_REFUSED = "start_refused"  # the start's own ``admit`` check answered no; nothing was written
CODES = frozenset({STARTED, OK, STOPPED, PENDING, RUN_UNKNOWN, REQUEST_INVALID, START_FAILED, METHOD_UNKNOWN,
                   START_UNCONFIRMED, REGISTRY_UNAVAILABLE, START_REFUSED})
# The origin kinds a start may be recorded with, each with exactly its keys (host.v1.json x-run-request
# origin). Part of the run record's format, not a setting.
RUN_ORIGIN_KEYS = {"trigger": frozenset({"kind", "plugin", "record_kind", "record_id", "revision", "occurrence"})}
# admit() -> a context manager whose value is True when the start may go on (see the module text).
Admit = Callable[[], AbstractContextManager]
SUCCESS_CODES = frozenset({STARTED, OK, STOPPED})
_PENDING_REASON = {POPULATED: "cgroup_populated", TIMEOUT: "confirm_timeout"}
LIST_LIMIT_MAX = 1000  # the most runs one run.list page may ask for
# How many times a Stop decision whose write came back stale is applied to a fresh read of the record.
# An empty result that has not landed after the last one answers pending, never stopped.
STALE_RETRIES = 3
# The kinds of run origin the one admission path takes. Every other kind is refused (see the module text).
ADMITTED_RUN_ORIGINS = ("trigger",)
ORIGIN_NOT_ADMITTED = "origin_not_admitted"
ROUTINE_STORE_ABSENT = "routine_store_absent"      # a trigger start where no routine store is given
ROUTINE_UNBOUND_VALUES = "routine_unbound_values"  # a start from a record that carries what it does not bind
ROUTINE_VALUES_NOT_TAKEN = "routine_values_not_taken"  # a start from a record that carries its tenant, engine or prompt
# What a start from a record carries: the record's values (each checked against it) and the caller's key.
RECORD_START_KEYS = RUN_VALUES + ("client_key",)

# starter(params) -> {"cgroup"}: the daemon's launch path (route service + cgroup leaf), injected. params
# carries the API-chosen "run_id", which the starter must launch under.
Starter = Callable[[dict], Mapping[str, str]]


class _RegistryError(Exception):
    pass


def _new_run_id() -> str:
    return f"run-{uuid.uuid4().hex}"


def start_params_problem(params: Mapping) -> str | None:
    """The first of ``tenant``, ``engine`` and ``prompt`` that ``run.start`` refuses, or None.

    Each must be a non-empty string; the prompt must also be strict UTF-8 (JSON can carry an unpaired
    surrogate). ``run.start`` answers ``request_invalid`` with this name as its detail.
    """
    for name in ("tenant", "engine", "prompt"):
        if not isinstance(params.get(name), str) or not params[name]:
            return name
    try:
        params["prompt"].encode("utf-8")  # JSON can carry an unpaired surrogate; reject it before launch
    except UnicodeEncodeError:
        return "prompt"
    return None


class ControlAPI:
    def __init__(self, registry: RunRegistry, kill_tree: KillTree, starter: Starter, clock: Callable[[], float],
                 *, confirm_timeout_s: float = 5.0, new_run_id: Callable[[], str] = _new_run_id,
                 routines: object | None = None) -> None:
        self._registry, self._kill, self._starter, self._clock = registry, kill_tree, starter, clock
        self._routines = routines  # the core's routine store, asked before a trigger start (module text)
        self._new_run_id = new_run_id
        self._confirm_timeout_s = confirm_timeout_s
        self._locks_lock = threading.Lock()
        # Exclusion is the registry's owner lock table when it has one, so two ControlAPIs over the same
        # registry take the same locks. The owner is a token minted for the in-flight call, not a thread
        # id (thread ids are reused). Start keys sort before run keys, and each acquire sorts its keys,
        # so a start that also takes the run lock cannot deadlock with a stop that takes only the run lock.
        self._locks: OwnerLockTable = getattr(registry, "locks", None) or OwnerLockTable()
        self._local = threading.local()
        # A retried start with the same (tenant, client_key) launches once; other starts never wait on it.
        # Value is [owner token, in_flight]. The entry is removed when the count hits zero (bot review
        # 4517611266). The token is not the lock; exclusion is ``self._locks``.
        self._start_locks: dict[tuple[str, str], list] = {}
        # In-memory only (a restart loses them; reconciling then is the CSL-738 startup sweep):
        self._launched: dict[str, dict] = {}  # run_id -> record (with cgroup) of a launch whose write failed
        # Runs whose Stop write-back came back stale and has not landed since: this process's copy of
        # the record (a kept launch included) may be behind, so it is not enough to answer stopped.
        self._stale_stops: set[str] = set()
        self._stop_wanted: set[str] = set()  # Stops that arrived before the launch was recorded
        self._failed: set[str] = set()  # starts that raised but whose start_failed write failed
        if routines is not None:  # the daemon starts: a charge whose run is not in the run list goes back
            routines.settle(self._run_recorded)

    def _run_recorded(self, run_id: str) -> bool:
        return self._registry.get(run_id) is not None

    def call(self, method: str, params: Mapping | None = None, *, origin: Mapping | None = None,
             admit: Admit | None = None) -> dict:
        """One method. ``origin`` and ``admit`` are for an in-process ``run.start`` only (see the module
        text); a surface's request never reaches them."""
        if (origin is not None or admit is not None) and method != "run.start":
            raise ValueError("origin and admit are given only with run.start")
        try:
            return self._call(method, dict(params or {}), origin, admit)
        except _RegistryError as err:  # every method answers with a typed code (red-team r2 finding 1)
            return {"code": REGISTRY_UNAVAILABLE, "detail": str(err)}

    def _reg(self, op: str, *args):
        try:
            return getattr(self._registry, op)(*args)
        except Exception as err:
            raise _RegistryError(f"{op}:{type(err).__name__}") from err

    def _call(self, method: str, params: dict, origin: Mapping | None = None, admit: Admit | None = None) -> dict:
        if method == "run.list":
            return self.list_runs(params)
        if method == "run.start":
            return self.start(params, origin=origin, admit=admit)
        handler = {"run.status": self.status, "run.stop": self.stop}.get(method)
        if handler is None:
            return {"code": METHOD_UNKNOWN, "detail": str(method)}
        run_id = params.get("run_id")
        if not isinstance(run_id, str) or not run_id:
            return {"code": REQUEST_INVALID, "detail": "run_id"}
        return handler(run_id)

    # -- reads --------------------------------------------------------------------------------
    def status(self, run_id: str) -> dict:
        rec = self._reg("get", run_id)
        if rec is None:
            return {"code": RUN_UNKNOWN, "run_id": run_id}
        return {"code": OK, "run": rec}

    def list_runs(self, params: Mapping | None = None) -> dict:
        params = params or {}
        limit, after = params.get("limit"), params.get("after")
        if limit is not None and (type(limit) is not int or not 1 <= limit <= LIST_LIMIT_MAX):
            return {"code": REQUEST_INVALID, "detail": "limit"}
        if after is not None and (not isinstance(after, str) or not after):
            return {"code": REQUEST_INVALID, "detail": "after"}
        runs = self._reg("list")
        if after is not None:
            at = next((i for i, rec in enumerate(runs) if rec.get("run_id") == after), None)
            if at is None:
                return {"code": REQUEST_INVALID, "detail": "after_unknown"}
            runs = runs[at + 1:]
        if limit is not None and len(runs) > limit:
            runs = runs[:limit]
            return {"code": OK, "runs": runs, "next_after": runs[-1]["run_id"]}
        return {"code": OK, "runs": runs}

    # -- start --------------------------------------------------------------------------------
    def start(self, params: Mapping, *, origin: Mapping | None = None, admit: Admit | None = None) -> dict:
        if origin is not None and not isinstance(origin, Mapping):
            raise ValueError("origin: a mapping with exactly the keys of its kind")
        if admit is not None and not callable(admit):
            raise ValueError("admit: a callable that returns a context manager")
        origin = dict(origin) if origin is not None else None
        # An origin is admitted only when its kind is on the allow-list and it has exactly that kind's keys.
        kind = origin.get("kind") if origin is not None else None
        admitted_origin = (origin is None or (type(kind) is str and kind in ADMITTED_RUN_ORIGINS
                                              and set(origin) == RUN_ORIGIN_KEYS.get(kind)))
        # The origin rule is checked first, before the store, the values, the permission or the charge.
        if not admitted_origin:
            return {"code": REQUEST_INVALID, "detail": ORIGIN_NOT_ADMITTED, "text": WORDS[ORIGIN_NOT_ADMITTED]}
        if origin is not None and origin.get("kind") in ADMITTED_RUN_ORIGINS and self._routines is None:
            # No routine store: there is no record to run from, so nothing a plugin sends is run (module text).
            return {"code": REQUEST_INVALID, "detail": ROUTINE_STORE_ABSENT, "text": WORDS[ROUTINE_STORE_ABSENT]}
        # A trigger start with the routine store runs the record's values: the caller may leave them out.
        from_record = (origin is not None and self._routines is not None
                       and origin.get("kind") in ADMITTED_RUN_ORIGINS)
        sent = [name for name in RUN_VALUES if name in params]
        if from_record and sent:  # a start from a record names the routine only (module text)
            self._routines.keep_refusal(origin, ROUTINE_VALUES_NOT_TAKEN)
            return {"code": REQUEST_INVALID, "detail": ROUTINE_VALUES_NOT_TAKEN, "sent": sent,
                    "text": WORDS[ROUTINE_VALUES_NOT_TAKEN]}
        problem = None if from_record else start_params_problem(params)
        if problem is not None:
            return {"code": REQUEST_INVALID, "detail": problem}
        if from_record and set(params) - set(RECORD_START_KEYS):  # what the record does not bind does not travel
            return {"code": REQUEST_INVALID, "detail": ROUTINE_UNBOUND_VALUES, "text": WORDS[ROUTINE_UNBOUND_VALUES]}
        if from_record:  # what the record says, read before the start lock (its tenant names the lock)
            read = self._routines.admit_start(origin, {}, charge=False)
            if read["code"] != OK:
                return {"code": REQUEST_INVALID, "detail": read["code"], "text": read["text"]}
            params = {**params, **read["start"]}
        key = params.get("client_key")
        held = []  # the run ids the routine store holds while this start launches them (module text)
        self._enter_owner()
        try:
            if not isinstance(key, str):
                return self._start(params, origin, held, admit)  # no key: a fresh run id, nothing to dedupe
            slot_key = (params["tenant"], key)
            with self._locks_lock:
                slot = self._start_locks.get(slot_key)
                if slot is None:
                    slot = [self._local.owner, 0]
                    self._start_locks[slot_key] = slot
                slot[1] += 1
            lock_key = _start_lock_key(slot_key)
            self._locks.acquire(self._local.owner, [lock_key])
            try:
                return self._start(params, origin, held, admit)
            finally:
                self._let_go(origin, held)  # before the start lock: a same-key retry is held after this (module text)
                self._locks.release(self._local.owner, [lock_key])
                with self._locks_lock:
                    slot[1] -= 1
                    if slot[1] == 0 and self._start_locks.get(slot_key) is slot:
                        del self._start_locks[slot_key]
        finally:
            self._let_go(origin, held)
            self._exit_owner()

    def _let_go(self, origin: dict | None, held: list) -> None:
        while held:  # this start has answered: its launch call returned or never came
            self._routines.launched(origin, held.pop())

    def _start(self, params: Mapping, origin: dict | None = None, held: list | None = None,
               admit: Admit | None = None) -> dict:
        held = [] if held is None else held
        key = params.get("client_key")
        start_key = None
        if isinstance(key, str):
            start_key = {"client_key": key, "engine": params["engine"],
                         "prompt_sha256": hashlib.sha256(params["prompt"].encode("utf-8")).hexdigest()}
        prior = self._reg("find_start", params["tenant"], key) if start_key is not None else None
        if prior is not None and (prior.get("start_key") != start_key or prior.get("origin") != origin):
            return {"code": REQUEST_INVALID, "detail": "client_key_reused"}
        # ``admit`` is entered after the key lookup and held until the launch intent is written: what it
        # reads cannot change between its answer and the record (the module text). The permission is held
        # FIRST and the routine's charge is made inside that hold, so a start refused there is never charged.
        with ExitStack() as hold:
            run_id = prior["run_id"] if prior is not None else None
            if run_id is not None:  # a run already recorded: its run lock first, then the hold
                hold.enter_context(self._run_lock(run_id))
            admitted = hold.enter_context(nullcontext(True) if admit is None else admit())
            if admitted is not True:
                return {"code": START_REFUSED, "detail": "not_admitted"}
            if prior is None and origin is not None and self._routines is not None:
                # The record as it is now, in the transaction that charges it: still the values read above.
                # Its run id is made in that transaction and held there until this start answers.
                refusal = self._routines.admit_start(origin, {name: params[name] for name in RUN_VALUES}, reread=True,
                                                     launching=self._new_run_id,
                                                     key=(params["tenant"], key) if isinstance(key, str) else None)
                if refusal["code"] != OK:
                    return {"code": REQUEST_INVALID, "detail": refusal["code"], "text": refusal["text"]}
                held.append(refusal["run_id"])
            if run_id is None:  # a new run id: no other call knows it yet, so its run lock never waits
                run_id = held[0] if held else self._new_run_id()
                hold.enter_context(self._run_lock(run_id))
            rec = {"run_id": run_id, "tenant": params["tenant"], "engine": params["engine"], "state": "starting",
                   "cgroup": None, "started_at": self._clock(), "stop": None, "start_key": start_key}
            if origin is not None:
                rec["origin"] = origin
            if prior is not None:  # a retried start is not run twice, across restarts too (11.3, 11.8)
                answer = self._retry(self._current(prior))
                if answer is not None:
                    return answer
                if origin is not None and self._routines is not None:
                    # A relaunch runs again: the record must still say what it runs (charged once already).
                    refusal = self._routines.admit_start(origin, {name: params[name] for name in RUN_VALUES},
                                                         charge=False, reread=True, launching=lambda: run_id)
                    if refusal["code"] != OK:
                        return {"code": REQUEST_INVALID, "detail": refusal["code"], "text": refusal["text"]}
                    held.append(run_id)
                # The run already has a generation. A relaunch has to CAS that generation; a blind put
                # would be a stale write and is refused.
                current = self._current(prior)
                if current is not None and "generation" in current:
                    current.update(state="starting", cgroup=None, engine=params["engine"], start_key=start_key,
                                   started_at=self._clock())
                    rec = current
            # Launch intent, then keep the committed snapshot (its generation) on this record. A later
            # outage must not leave Stop holding a copy that has no generation.
            charged = prior is None and bool(held)  # charged here, with no run record yet (module text)
            try:
                failure = None if self._commit(rec) == "ok" else "put:StaleGeneration"
            except _RegistryError as err:
                if not charged:
                    raise
                failure = str(err)
                # A put that raised may have stored the record all the same: only a record proven absent
                # gives its charge back (module text).
                try:
                    stored = self._reg("get", run_id)
                except _RegistryError as unread:
                    return self._unknown(run_id, f"{failure}, {unread}")
                if stored is not None:  # it is there: the start is made and its charge stands
                    rec.clear()
                    rec.update(stored)
                    failure = None
            if failure is not None:
                if charged:
                    return self._unrecorded(origin, held, run_id, failure)
                raise _RegistryError(failure)
            if held:  # the record is stored: the charge stands for it (a relaunch drops a row it left too)
                self._routines.recorded(origin, run_id)
            self._failed.discard(run_id)
        try:
            handle = self._starter({**params, "run_id": run_id})
        except Exception as err:  # the launch path refused or failed; the API answers with a code
            with self._run_lock(run_id):
                # Re-read first: a Stop may have written its intent while the starter ran. If the read fails,
                # write nothing rather than overwrite that intent with the launch-intent copy (t1430u X1c).
                try:
                    current = self._reg("get", run_id)
                except _RegistryError:
                    current = None
                recorded = False
                if current is not None:
                    current["state"] = "start_failed"
                    recorded = self._try_put(current)
                if not recorded:  # the record still says starting; a same-key retry must still relaunch
                    self._failed.add(run_id)
            return {"code": START_FAILED, "run_id": run_id, "detail": type(err).__name__, "recorded": recorded}
        cgroup = handle.get("cgroup") if isinstance(handle, Mapping) else None
        if not isinstance(cgroup, str) or not cgroup:
            return {"code": START_UNCONFIRMED, "run": rec, "detail": "starter_handle_invalid"}
        with self._run_lock(run_id):
            # Known to this process even if the write below fails, so Stop and a retry can still aim at it
            # (red-team r3 finding 1).
            current = self._current(rec)  # re-read: keeps a stop intent written while the starter ran
            current.update(state="running", cgroup=cgroup)
            self._launched[run_id] = dict(current)
            if current.get("stop") is not None or run_id in self._stop_wanted:
                # A Stop arrived during the launch and answered pending; act on it now (red-team r3 finding 2).
                stop = self._stop(current)
                code = START_UNCONFIRMED if stop.get("recorded") is False else STARTED
                return {"code": code, "run": current, "duplicate": False, "stop": stop}
            if not self._put_running(current, cgroup):
                return {"code": START_UNCONFIRMED, "run_id": run_id, "detail": "registry_unavailable"}
            return {"code": STARTED, "run": current, "duplicate": False}

    def _unrecorded(self, origin: dict, held: list, run_id: str, detail: str) -> dict:
        """The launch record of a start charged here could not be stored: give the charge back, then answer."""
        given = self._routines.give_back(origin, run_id)
        if given:
            held.remove(run_id)  # its hold went with the charge
        words = WORDS["start_unrecorded" if given else "start_unrecorded_held"].format(detail=detail)
        return {"code": REGISTRY_UNAVAILABLE, "detail": detail, "charged": not given, "text": words}

    def _unknown(self, run_id: str, detail: str) -> dict:
        """The put of a start charged here raised and its record cannot be read back: the charge stays held.

        Nothing launched the run, so a same-key retry launches it, under the same run id if the record is
        there and taking the held charge if it is not: once, and charged nothing more."""
        self._failed.add(run_id)
        return {"code": REGISTRY_UNAVAILABLE, "detail": detail, "charged": True,
                "text": WORDS["start_record_unknown"].format(detail=detail)}

    def _retry(self, prior: dict) -> dict | None:
        """Answer a same-key retry from the existing record, or None to relaunch it. Caller holds the run lock.

        A retry repeats an unconfirmed or failed answer; it never upgrades it to ``started`` (red-team r3
        finding 3)."""
        run_id, state = prior["run_id"], prior.get("state")
        if state == "start_failed" or (state == "starting" and run_id in self._failed):
            if prior.get("stop") is not None or run_id in self._stop_wanted:
                return {"code": START_FAILED, "run_id": run_id, "detail": "stop_requested", "duplicate": True}
            return None  # the starter refused: relaunch under the same run id
        if state != "starting" or prior.get("cgroup"):
            return {"code": STARTED, "run": prior, "duplicate": True}
        launched = self._launched.get(run_id)
        if launched is None:  # starter handle had no cgroup, or a restart lost it: nothing confirms the launch
            return {"code": START_UNCONFIRMED, "run": prior, "duplicate": True, "detail": "launch_unconfirmed"}
        # Launched here, but the write after launch failed. The kept record carries any Stop decided since
        # (its write-back failed too): carry it out or record it, never record a bare "running" over it.
        prior = dict(launched)
        if prior.get("stop") is not None:
            stop = self._stop(prior)  # a kept "stopped" is written back; anything else is continued
            code = START_UNCONFIRMED if stop.get("recorded") is False else STARTED
            return {"code": code, "run": prior, "duplicate": True, "stop": stop}
        if not self._put_running(prior, prior.get("cgroup")):
            return {"code": START_UNCONFIRMED, "run": prior, "duplicate": True, "detail": "registry_unavailable"}
        return {"code": STARTED, "run": prior, "duplicate": True}

    def _current(self, rec: dict) -> dict:
        """The registry's copy of ``rec``, or ``rec`` itself if the registry cannot answer."""
        try:
            current = self._reg("get", rec["run_id"])
        except _RegistryError:
            current = None
        return current if current is not None else dict(rec)

    def _try_put(self, rec: dict) -> bool:
        """Write ``rec`` if its generation is still current. A stale generation is not a successful write."""
        try:
            return self._commit(rec) == "ok"
        except _RegistryError:
            return False

    def _commit(self, rec: dict) -> str:
        """``ok``, ``stale``, or raise ``_RegistryError``. A stale write leaves the registry untouched.

        On success ``rec`` becomes the snapshot this put stored, not a later read. A registry that does
        not return that snapshot is refreshed in full, so a newer generation is never paired with an
        older payload.
        """
        try:
            stored = self._registry.put(dict(rec))
        except StaleGeneration:
            return "stale"
        except Exception as err:
            raise _RegistryError(f"put:{type(err).__name__}") from err
        if isinstance(stored, dict):
            rec.clear()
            rec.update(stored)
            return "ok"
        self._refresh(rec)
        return "ok"

    def _refresh(self, rec: dict) -> None:
        try:
            fresh = self._registry.get(rec["run_id"])
        except Exception:
            return
        if fresh is None:
            return
        rec.clear()
        rec.update(fresh)

    def _reread(self, rec: dict) -> dict | None:
        try:
            return self._reg("get", rec["run_id"])
        except _RegistryError:
            return None

    def _put_running(self, rec: dict, cgroup: str | None) -> bool:
        """CAS ``rec`` as running. A stale generation is retried once from a fresh read.

        If that read already carries a Stop, this does not write ``running`` over it: it continues the
        Stop and reports success only when that continuation was recorded. Returns False when the
        registry did not accept a running record and no Stop was carried out.
        """
        try:
            outcome = self._commit(rec)
        except _RegistryError:
            return False
        if outcome == "ok":
            self._launched.pop(rec["run_id"], None)
            return True
        if outcome != "stale":
            return False
        fresh = self._reread(rec)
        if fresh is None:
            return False
        if fresh.get("state") == "stopped" or fresh.get("stop") is not None or rec["run_id"] in self._stop_wanted:
            fresh["cgroup"] = fresh.get("cgroup") or cgroup
            self._launched[rec["run_id"]] = dict(fresh)
            if fresh.get("state") == "stopped":
                rec.clear()
                rec.update(fresh)
                return True
            stop = self._stop(fresh)
            rec.clear()
            rec.update(fresh)
            # A local "stopped" is not persistence. The stop's recorded flag is the only success signal.
            return stop.get("recorded") is not False
        fresh.update(state="running", cgroup=cgroup or fresh.get("cgroup"))
        self._launched[rec["run_id"]] = dict(fresh)
        try:
            outcome = self._commit(fresh)
        except _RegistryError:
            outcome = "down"
        rec.clear()
        rec.update(fresh)
        if outcome != "ok":
            return False
        self._launched.pop(rec["run_id"], None)
        return True

    def _process_alive(self, pid: int | None) -> bool:
        checker = getattr(self._registry, "process_alive", None)
        if checker is None or pid is None:
            return False
        return bool(checker(pid))

    def _block_stop(self, rec: dict) -> str | None:
        """A stop is not attested while a member's process is still alive.

        An error from the process table is not proof the member is gone, so it stays a pending reason
        instead of escaping ``call``.
        """
        try:
            for member in rec.get("members") or []:
                if self._process_alive(member.get("pid")):
                    return "member_alive"
        except Exception as err:
            return f"cleanup_error:{type(err).__name__}"
        return None

    def _attestation(self, rec: dict) -> dict | None:
        """Proof for the cgroup identity on ``rec``. None when that record has no generation to bind."""
        if "generation" not in rec:
            return None
        members = rec.get("members") or []
        return {"proof": "empty", "cgroup": rec.get("cgroup"), "cgroup_marker": rec.get("cgroup_marker"),
                "member_ids": sorted(member["member_id"] for member in members),
                "generation": rec["generation"]}

    def _enter_owner(self) -> None:
        depth = getattr(self._local, "depth", 0)
        if depth == 0:
            self._local.owner = uuid.uuid4().hex
        self._local.depth = depth + 1

    def _exit_owner(self) -> None:
        self._local.depth -= 1
        if self._local.depth == 0:
            self._local.owner = None

    @contextmanager
    def _run_lock(self, run_id: str) -> Iterator[None]:
        key = _run_lock_key(run_id)
        owner = self._local.owner
        self._locks.acquire(owner, [key])
        try:
            yield
        finally:
            self._locks.release(owner, [key])

    # -- stop ---------------------------------------------------------------------------------
    def stop(self, run_id: str) -> dict:
        self._enter_owner()
        try:
            if self._stop_target(run_id) is None:  # no lock is kept for ids that name no run
                return {"code": RUN_UNKNOWN, "run_id": run_id}
            with self._run_lock(run_id):
                rec = self._stop_target(run_id)
                if rec is None:
                    return {"code": RUN_UNKNOWN, "run_id": run_id}
                return self._stop(rec)
        finally:
            self._exit_owner()

    def _stop_target(self, run_id: str) -> dict | None:
        """The registry's record, or, when the registry cannot be read, the record this process kept for a
        launch whose write failed: that run is live and its cgroup is known, so Stop still reaches cleanup
        (S6). Any other read failure answers ``registry_unavailable``."""
        try:
            return self._reg("get", run_id)
        except _RegistryError:
            launched = self._launched.get(run_id)
            if launched is None:
                raise
            return dict(launched)

    def _cgroup_identity(self, rec: dict) -> tuple:
        return (rec.get("cgroup"), rec.get("cgroup_marker"))

    def _carry_stop(self, stop: dict | None, source: dict, dest: dict) -> dict:
        """Copy ``stop`` onto ``dest``. ``requested`` is true only for the cgroup identity it was sent to."""
        if isinstance(stop, dict):
            carried = dict(stop)
        elif isinstance(dest.get("stop"), dict):
            carried = dict(dest["stop"])
        else:
            carried = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        if self._cgroup_identity(source) != self._cgroup_identity(dest):
            carried["requested"] = False
        return carried

    def _adopt_unrecorded_launch(self, rec: dict) -> dict | None:
        """Point a cgroup-less registry row at the launch this process kept.

        The row stays the base. The handle contributes its cgroup and any unwritten cleanup, and the
        row's generation is copied back onto the handle. A handle that already says stopped is not
        written as-is: the caller confirms that cgroup and builds a new proof. Returns a finished
        answer, or None when ``rec`` is ready for cleanup.
        """
        if rec.get("cgroup"):
            return None
        run_id = rec["run_id"]
        launched = self._launched.get(run_id)
        if launched is None:  # launch not confirmed yet: keep the Stop as intent
            return self._stop_intent(rec)
        # The registry row is newer than the handle (its engine, generation, and anything else written
        # after the launch). Keep that row and take only the cgroup the handle saw, plus a cleanup
        # decision that never landed. A handle that already says stopped is confirmed again so the
        # proof is rebuilt for this generation instead of replayed.
        if launched.get("cgroup"):
            rec["cgroup"] = launched["cgroup"]
        if launched.get("cgroup_marker"):
            rec["cgroup_marker"] = launched["cgroup_marker"]
        if isinstance(launched.get("stop"), dict):
            rec["stop"] = dict(launched["stop"])
        rec.pop("stop_attestation", None)
        if rec.get("generation") is not None:
            self._launched[run_id]["generation"] = rec["generation"]
        return None

    def _stop(self, rec: dict) -> dict:
        """One stop decision on ``rec``. Caller holds the run lock.

        A changed cgroup is cleaned up once more. That budget stays in this frame, so falling back to
        the retained launch cannot open another attempt.
        """
        reconfirms_left = 1
        while True:
            adopted = self._adopt_unrecorded_launch(rec)
            if adopted is not None:
                return adopted
            run_id = rec["run_id"]
            if rec["state"] == "stopped":
                res = {"code": STOPPED, "run_id": run_id, "state": "stopped", "repeat": True}
                # A stopped launch this process still holds was never written: try again now.
                return self._recorded(res, rec) if run_id in self._launched else res
            result = self._stop_attempt(rec, reconfirm=reconfirms_left > 0)
            if not result.pop("_reconfirm", False):
                return result
            reconfirms_left -= 1
            if reconfirms_left < 0:  # the attempt above already consumed the one reconfirm
                return {"code": PENDING, "run_id": run_id, "state": "pending", "reason": "cgroup_changed",
                        "recorded": False}

    def _stop_attempt(self, rec: dict, *, reconfirm: bool) -> dict:
        """Request and confirm the cgroup on ``rec``, then record that decision. No recursion."""
        run_id = rec["run_id"]
        self._stop_wanted.discard(run_id)
        first = rec["state"] != "stop_pending"
        if rec.get("stop") is None:
            rec["stop"] = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        # ``requested`` is only true for the cgroup path and marker stored on the stop itself.
        # A later edit that points the run at another cgroup has not been requested.
        sent = (rec["stop"].get("cgroup"), rec["stop"].get("cgroup_marker"))
        if rec["stop"].get("requested") and sent != self._cgroup_identity(rec):
            rec["stop"]["requested"] = False
        if not rec["stop"].get("requested", True):
            # First stop, a stop intent left during launch, or an earlier request raised before it was known
            # to be sent: (re)send it. A request is not reused for a different cgroup identity.
            try:
                self._kill.request_stop(rec["cgroup"])
            except Exception as err:
                return self._pending(rec, f"cleanup_error:{type(err).__name__}")
            rec["stop"]["requested"] = True
            rec["stop"]["cgroup"] = rec.get("cgroup")
            rec["stop"]["cgroup_marker"] = rec.get("cgroup_marker")
        try:
            answer = self._kill.confirm(rec["cgroup"], self._confirm_timeout_s)
        except Exception as err:
            return self._pending(rec, f"cleanup_error:{type(err).__name__}")
        if answer != EMPTY:
            return self._pending(rec, _PENDING_REASON.get(answer, "confirm_unknown"))
        blocked = self._block_stop(rec)
        if blocked:  # confirm said empty, but a member is still alive: that is not an attested stop
            return self._pending(rec, blocked)
        proof = self._attestation(rec)
        if proof is None:  # cleanup ran, but this copy cannot name a generation: typed, not KeyError
            if run_id in self._stale_stops:
                # An earlier write of this run's Stop came back stale and none has landed since, so
                # this copy may be behind the record: its empty result is not answered as stopped.
                res = self._held(rec, "cgroup_changed")
                res["recorded"] = False
                if run_id in self._launched:
                    self._launched[run_id] = dict(rec, stop=dict(rec["stop"]))
                return res
            res = {"code": STOPPED, "run_id": run_id, "state": "stopped", "repeat": not first, "recorded": False}
            if run_id in self._launched:
                self._launched[run_id] = dict(rec, state="stopped")
            return res
        rec["state"] = "stopped"
        rec["stop_attestation"] = proof
        rec["stop"].update(checks=rec["stop"]["checks"] + 1, reason=None)
        res = {"code": STOPPED, "run_id": run_id, "state": "stopped", "repeat": not first}
        return self._recorded(res, rec, reconfirm=reconfirm)

    def _stop_intent(self, rec: dict) -> dict:
        # Red-team r3 finding 2: the Stop is kept (in the record and in memory), and the start that is
        # still launching acts on it once the launch is recorded. The record keeps its launch state.
        self._stop_wanted.add(rec["run_id"])
        if rec.get("stop") is None:
            rec["stop"] = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        rec["stop"].update(checks=rec["stop"]["checks"] + 1, reason="cgroup_unknown")
        res = {"code": PENDING, "run_id": rec["run_id"], "state": "pending", "reason": "cgroup_unknown"}
        if not self._try_put(rec):
            res["recorded"] = False
        return res

    def _pending(self, rec: dict, reason: str) -> dict:
        rec["state"] = "stop_pending"
        rec["stop"].update(checks=rec["stop"]["checks"] + 1, reason=reason)
        return self._recorded({"code": PENDING, "run_id": rec["run_id"], "state": "pending", "reason": reason}, rec)

    def _held(self, rec: dict, reason: str, *, checked: bool = True) -> dict:
        """Put ``rec`` in the pending shape for ``reason`` and return that answer. Nothing is written.
        ``checked`` counts the look that led here; pass False when this Stop already counted it."""
        rec["state"] = "stop_pending"
        if rec.get("stop") is None:
            rec["stop"] = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        rec["stop"].update(checks=rec["stop"].get("checks", 0) + (1 if checked else 0), reason=reason)
        rec["stop_attestation"] = None
        return {"code": PENDING, "run_id": rec["run_id"], "state": "pending", "reason": reason}

    def _recorded(self, res: dict, rec: dict, *, reconfirm: bool = False) -> dict:
        # The cleanup layer's answer is the truth; a failed write-back is reported, not raised. The next
        # stop then sees the old state and asks again, which is safe (cgroup.kill and pidfds repeat).
        #
        # A stale generation is not a failed disk: the record moved under us. The decision is then applied
        # to a fresh read, at most ``STALE_RETRIES`` times, and a member that joined in that window keeps
        # the stop pending. From the first stale write until a write of this run lands, what this process
        # holds of the record is not known to be current, so ``stopped`` is not answered from it: an
        # empty result that did not land answers ``pending`` (``member_alive`` when a member is seen
        # alive on the record now, else ``cgroup_changed``). That holds for a later Stop too, which may
        # be working from the launch record this process kept while the registry cannot be read.
        run_id = rec["run_id"]
        moved = run_id in self._stale_stops
        try:
            outcome = self._commit(rec)
        except _RegistryError:
            outcome = "down"
        if outcome == "stale":
            moved = True
            # What the cleanup layer said, and the record it said it of. Every retry starts from these.
            decided, confirmed = dict(res), dict(rec)
            empty = decided.get("code") == STOPPED
            for _ in range(STALE_RETRIES):
                fresh = self._reread(rec)
                if fresh is None:
                    outcome = "down"
                    break
                if fresh.get("state") == "stopped":
                    # An older pending or populated result must not demote a stop that already committed.
                    rec.clear()
                    rec.update(fresh)
                    res = {"code": STOPPED, "run_id": fresh["run_id"], "state": "stopped", "repeat": True}
                    outcome = "ok"
                    break
                res = dict(decided)
                fresh["stop"] = self._carry_stop(confirmed.get("stop"), confirmed, fresh)
                if not empty:
                    fresh["state"] = confirmed.get("state", fresh.get("state"))
                    fresh["stop_attestation"] = None
                elif self._cgroup_identity(fresh) != self._cgroup_identity(confirmed):
                    # The empty result belongs to the cgroup we confirmed, not to the one stored now.
                    if reconfirm:
                        # The cleanup of the new cgroup starts from a stale write too: until one of
                        # its writes lands, it answers pending like any other unlanded stale Stop.
                        self._stale_stops.add(run_id)
                        rec.clear()
                        rec.update(fresh)
                        return {"_reconfirm": True}
                    res = self._held(fresh, "cgroup_changed")
                else:
                    reason = self._block_stop(fresh) or (None if fresh.get("cgroup") else "cgroup_unknown")
                    if reason:
                        res = self._held(fresh, reason)
                    else:
                        fresh["state"] = "stopped"
                        fresh["stop_attestation"] = self._attestation(fresh)
                try:
                    outcome = self._commit(fresh)
                except _RegistryError:
                    outcome = "down"
                rec.clear()
                rec.update(fresh)
                if outcome != "stale":
                    break
        if outcome == "ok":
            self._stale_stops.discard(run_id)
        elif moved:
            self._stale_stops.add(run_id)
            if res.get("code") == STOPPED or (res.get("code") == PENDING and
                                              res.get("reason") == "cgroup_changed"):
                # One read, for the reason only: a member seen alive now is named; anything else, an
                # unreadable record included, is a record that changed. A retry already held as
                # ``cgroup_changed`` gets this read too: a member may have joined after that retry read
                # the record. One held as ``member_alive`` is left as it is, so a read that fails here
                # does not un-name a member this Stop saw.
                latest = self._reread(rec)
                joined = latest is not None and self._block_stop(latest) == "member_alive"
                res = self._held(rec, "member_alive" if joined else "cgroup_changed", checked=False)
        if outcome != "ok":
            res["recorded"] = False
            if run_id in self._launched:  # keep the decision with the launch until a write lands
                self._launched[run_id] = dict(rec, stop=dict(rec["stop"]) if rec.get("stop") else None)
        else:
            self._launched.pop(run_id, None)  # the cgroup is in the registry now
        return res


def _start_lock_key(slot: tuple[str, str]) -> str:
    return f"a-start:{slot[0]}\0{slot[1]}"


def _run_lock_key(run_id: str) -> str:
    return f"b-run:{run_id}"
