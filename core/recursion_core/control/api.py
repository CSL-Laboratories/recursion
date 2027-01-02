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
never ``stopped``. A write refused as unattested is different again: the registry rejected the stopped
row. The pending reason is the one that refusal carries (a live member, a process-table ``Exception``,
or an attestation mismatch). It is not a second look at the process table. That Stop answers
``pending``, never ``stopped``, and the refused row is not what the registry keeps.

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

Stop decisions and launch records are serialised per run, so a slow or hung cleanup on one run never
queues another run's Stop (11.3, D2-55 / B-19), and a launch never overwrites a Stop that landed during it.
The registry write is a compare-and-swap on the record's generation, so a stop is also not overwritten by
a writer that does not hold that lock. ``stopped`` carries an attestation that the member set was empty.
Starts are serialised only per ``(tenant, client_key)``: a slow or hung starter delays only a retry of the
same start, never another start. The lock is dropped once that start, and any same-key start waiting on
it, have returned, so distinct keys do not keep locks for the life of the process (bot review 4517611266).
"""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
import re
import stat
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from functools import cache as _cache

from recursion_core.control.registry import (
    EMPTY, POPULATED, REMOVED, TIMEOUT, KillTree, OwnerLockTable, RunRegistry, StaleGeneration,
    StopUnattested,
)

STARTED, OK, STOPPED, PENDING = "started", "ok", "stopped", "pending"
RUN_UNKNOWN, REQUEST_INVALID, START_FAILED, METHOD_UNKNOWN = (
    "run_unknown", "request_invalid", "start_failed", "method_unknown")
START_UNCONFIRMED, REGISTRY_UNAVAILABLE = "start_unconfirmed", "registry_unavailable"
CODES = frozenset({STARTED, OK, STOPPED, PENDING, RUN_UNKNOWN, REQUEST_INVALID, START_FAILED, METHOD_UNKNOWN,
                   START_UNCONFIRMED, REGISTRY_UNAVAILABLE})
SUCCESS_CODES = frozenset({STARTED, OK, STOPPED})
_PENDING_REASON = {POPULATED: "cgroup_populated", TIMEOUT: "confirm_timeout"}
LIST_LIMIT_MAX = 1000  # the most runs one run.list page may ask for
# How many times a Stop decision whose write came back stale is applied to a fresh read of the record.
# An empty result that has not landed after the last one answers pending, never stopped.
STALE_RETRIES = 3
# A user service launched with no Slice= property lands in app.slice. A removal that
# cannot show that parent is not this run's supervised cgroup.
_RUN_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_UNIT = re.compile(r"recursion-run-[a-zA-Z0-9_-]{1,64}\.service")
_SUPERVISED_SLICE = "app.slice"

# starter(params) -> {"cgroup"}: the daemon's launch path (route service + cgroup leaf), injected. params
# carries the API-chosen "run_id", which the starter must launch under.
Starter = Callable[[dict], Mapping[str, str]]


class _RegistryError(Exception):
    pass


class ArgumentError(ValueError):
    """One refused argument of a built-in method: ``str(err)`` is the field's name, or ``arguments_invalid``."""


ARGUMENTS_INVALID = "arguments_invalid"
# method -> (required fields in the order the method checks them, optional fields in the same order)
_FIELDS = {
    "run.start": (("tenant", "engine", "prompt"), ("client_key",)),
    "run.stop": (("run_id",), ()),
    "run.status": (("run_id",), ()),
    "run.list": ((), ("limit", "after")),
}
_RUN_HANDLERS = {"run.status": "status", "run.stop": "stop"}


def _text(value, *, empty: bool = False) -> bool:
    if type(value) is not str or not (value or empty):
        return False
    if value.isascii():
        return True
    try:
        value.encode("utf-8")  # JSON can carry an unpaired surrogate
    except UnicodeEncodeError:
        return False
    return True


def control_params(method: str, params: Mapping | None) -> dict:
    """A fresh ``dict`` of ``params`` for ``method`` once every field is checked, or ArgumentError naming the first
    field refused, in the words the method gives when it checks that field itself (``tenant``, ``limit``, ...).

    Nothing is coerced: the container is a mapping with text keys (never a list of pairs made into one), every name
    is the method's own, and every value has its type. None is no arguments, and an optional field given as None is
    the same as one left out. An empty ``client_key`` is a key like any other (the start path dedupes on any text),
    so it goes through; every other text field must be non-empty. A method this table does not name is passed
    through as a copy, for it to answer."""
    if params is None:
        params = {}
    else:
        if not isinstance(params, Mapping):
            raise ArgumentError(ARGUMENTS_INVALID)
        for key in params:
            if type(key) is not str:
                raise ArgumentError(ARGUMENTS_INVALID)
        params = params.copy() if type(params) is dict else dict(params)
    fields = _FIELDS.get(method)
    if fields is None:
        return params
    required, optional = fields
    for name in required:
        if not _text(params.get(name)):
            raise ArgumentError(name)
    for name in optional:
        value = params.get(name)
        if value is None:
            continue
        if name == "limit":
            if type(value) is not int or not 1 <= value <= LIST_LIMIT_MAX:
                raise ArgumentError(name)
        elif not _text(value, empty=name == "client_key"):
            raise ArgumentError(name)
    for key in params:
        if key not in required and key not in optional:
            raise ArgumentError(ARGUMENTS_INVALID)
    return params


def _new_run_id() -> str:
    return f"run-{uuid.uuid4().hex}"


@_cache
def _stop_ops():
    """Load Stop operations only when needed, keeping package and CLI imports lean."""
    from recursion_core.control import _api_stop
    return _api_stop


class ControlAPI:
    def __init__(self, registry: RunRegistry, kill_tree: KillTree, starter: Starter, clock: Callable[[], float],
                 *, confirm_timeout_s: float = 5.0, new_run_id: Callable[[], str] = _new_run_id) -> None:
        self._registry, self._kill, self._starter, self._clock = registry, kill_tree, starter, clock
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
        self._failed: dict[str, int | None] = {}  # launch generations whose start_failed write failed

    def call(self, method: str, params: Mapping | None = None) -> dict:
        try:  # every argument is checked before anything acts on any of them
            params = control_params(method, params)
        except ArgumentError as err:
            return {"code": REQUEST_INVALID, "detail": str(err)}
        try:
            return self._call(method, params)
        except _RegistryError as err:  # every method answers with a typed code (red-team r2 finding 1)
            return {"code": REGISTRY_UNAVAILABLE, "detail": str(err)}

    def _reg(self, op: str, *args):
        try:
            return getattr(self._registry, op)(*args)
        except Exception as err:
            raise _RegistryError(f"{op}:{type(err).__name__}") from err

    def _call(self, method: str, params: dict) -> dict:
        if method == "run.list":
            return self.list_runs(params)
        if method == "run.start":
            return self.start(params)
        name = _RUN_HANDLERS.get(method)
        handler = getattr(self, name) if name is not None else None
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
        if params:
            limit, after = params.get("limit"), params.get("after")
        else:
            limit = after = None
        if limit is not None and (type(limit) is not int or not 1 <= limit <= LIST_LIMIT_MAX):
            return {"code": REQUEST_INVALID, "detail": "limit"}
        if after is not None and (not isinstance(after, str) or not after):
            return {"code": REQUEST_INVALID, "detail": "after"}
        page = self._page(after, limit)
        start = 0
        if page is not None:
            known, runs = page
            if not known:
                return {"code": REQUEST_INVALID, "detail": "after_unknown"}
        else:
            runs = self._reg("list")
            if after is not None:
                for start, rec in enumerate(runs, 1):
                    if rec.get("run_id") == after:
                        break
                else:
                    return {"code": REQUEST_INVALID, "detail": "after_unknown"}
        if limit is not None and len(runs) > start + limit:
            runs = runs[start:start + limit]
            return {"code": OK, "runs": runs, "next_after": runs[-1]["run_id"]}
        if start:
            runs = runs[start:]
        return {"code": OK, "runs": runs}

    def _page(self, after, limit):
        """``(after_known, runs)`` from a registry that pages itself (``list_page``): at most ``limit + 1`` runs,
        so one more than ``limit`` still means a next page. None with no limit, or when the registry does not page
        itself (it has only ``list``, or answers None): the caller pages ``list()`` as before. A failure is reported
        as a failure of ``list``, the read this call stands for."""
        pager = getattr(self._registry, "list_page", None) if limit is not None else None
        if not callable(pager):
            return None
        try:
            page = pager(after, limit)
        except Exception as err:
            raise _RegistryError(f"list:{type(err).__name__}") from err
        if type(page) is not tuple or len(page) != 2 or type(page[1]) is not list:
            return None
        return page

    # -- start --------------------------------------------------------------------------------
    def start(self, params: Mapping) -> dict:
        for name in ("tenant", "engine", "prompt"):
            if not isinstance(params.get(name), str) or not params[name]:
                return {"code": REQUEST_INVALID, "detail": name}
        try:
            prompt = params["prompt"]
            if type(prompt) is not str or not prompt.isascii():
                prompt.encode("utf-8")
        except UnicodeEncodeError:
            return {"code": REQUEST_INVALID, "detail": "prompt"}
        key = params.get("client_key")
        self._enter_owner()
        try:
            if not isinstance(key, str):
                return self._start(params)  # no key: a fresh run id, nothing to dedupe
            slot_key = (params["tenant"], key)
            with self._locks_lock:
                slot = self._start_locks.get(slot_key)
                if slot is None:
                    slot = [self._local.owner, 0]
                    self._start_locks[slot_key] = slot
                slot[1] += 1
            lock_key = _start_lock_key(slot_key)
            try:  # the count is dropped even when the wait for the lock is interrupted
                self._locks.acquire(self._local.owner, [lock_key])
                try:
                    return self._start(params)
                finally:
                    self._locks.release(self._local.owner, [lock_key])
            finally:
                with self._locks_lock:
                    slot[1] -= 1
                    if slot[1] == 0 and self._start_locks.get(slot_key) is slot:
                        del self._start_locks[slot_key]
        finally:
            self._exit_owner()

    def _start(self, params: Mapping) -> dict:
        key = params.get("client_key")
        start_key = None
        if isinstance(key, str):
            start_key = {"client_key": key, "engine": params["engine"],
                         "prompt_sha256": hashlib.sha256(params["prompt"].encode("utf-8")).hexdigest()}
        prior = self._reg("find_start", params["tenant"], key) if start_key is not None else None
        if prior is not None and prior.get("start_key") != start_key:
            return {"code": REQUEST_INVALID, "detail": "client_key_reused"}
        run_id = prior["run_id"] if prior is not None else self._new_run_id()
        rec = {"run_id": run_id, "tenant": params["tenant"], "engine": params["engine"], "state": "starting",
               "cgroup": None, "started_at": self._clock(), "stop": None, "start_key": start_key}
        with self._run_lock(run_id):
            # Decide and CAS the same snapshot. A concurrent launch or Stop can change the answer.
            for attempt in range(STALE_RETRIES + 1):
                if prior is not None:
                    current = self._current(prior)
                    if current.get("start_key") != start_key or current.get("tenant") != params["tenant"]:
                        return {"code": REQUEST_INVALID, "detail": "client_key_reused"}
                    answer = self._retry(current)
                    if answer is not None:
                        return answer
                    rec = dict(current, state="starting", cgroup=None, engine=params["engine"],
                               start_key=start_key, started_at=self._clock())
                result = self._commit(rec)
                if result == "ok":
                    break
                if prior is None or result != "stale" or attempt == STALE_RETRIES:
                    raise _RegistryError("put:StaleGeneration")
            self._failed.pop(run_id, None)
        try:
            handle = self._starter({**params, "run_id": run_id})
        except Exception as err:  # the launch path refused or failed; the API answers with a code
            with self._run_lock(run_id):
                # Stop can advance the generation. Only update a fresh snapshot of this launch.
                current = self._reread(rec)
                identity = ("tenant", "engine", "start_key", "started_at")
                same_launch = (current is not None and current.get("state") == "starting" and not current.get("cgroup")
                               and all(current.get(field) == rec.get(field) for field in identity))
                recorded = False
                if same_launch:
                    current["state"] = "start_failed"
                    recorded = self._try_put(current)
                if not recorded and (current is None or same_launch):
                    self._failed[run_id] = (current if same_launch else rec).get("generation")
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

    def _retry(self, prior: dict) -> dict | None:
        """Answer a same-key retry from the existing record, or None to relaunch it. Caller holds the run lock.

        A retry repeats an unconfirmed or failed answer; it never upgrades it to ``started`` (red-team r3
        finding 3)."""
        run_id, state = prior["run_id"], prior.get("state")
        failed_here = run_id in self._failed and self._failed[run_id] == prior.get("generation")
        if state == "start_failed" or (state == "starting" and failed_here):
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
        """``ok``, ``stale``, ``unattested``, or raise ``_RegistryError``.

        A stale write leaves the registry untouched. ``unattested`` is a stopped row the registry
        refused (``StopUnattested``). The reason is the one the refusal carries, not a second look
        at the process table. That is not a failed disk, and the row was not stored.

        On success ``rec`` becomes the snapshot this put stored, not a later read. A registry that does
        not return that snapshot is refreshed in full, so a newer generation is never paired with an
        older payload.
        """
        try:
            stored = self._registry.put(dict(rec))
        except StaleGeneration:
            return "stale"
        except StopUnattested as err:
            reason = getattr(err, "reason", None)
            self._local.unattested_reason = reason if isinstance(reason, str) and reason else None
            return "unattested"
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
        return _stop_ops().block_stop(self, rec)

    def _attestation(self, rec: dict, *, proof: str = "empty") -> dict | None:
        return _stop_ops().attestation(rec, proof=proof)

    def _known_cgroup_root(self) -> Path | None:
        return _stop_ops().known_cgroup_root(self)

    def _identity_matches(self, info: os.stat_result, identity: object) -> bool:
        return _stop_ops().identity_matches(info, identity)

    def _listed_pid_alive(self, pid: int) -> bool | None:
        return _stop_ops().listed_pid_alive(pid)

    def _held_subtree_populated(self, parent_fd: int, name: str, info: os.stat_result) -> bool | None:
        return _stop_ops().held_subtree_populated(self, parent_fd, name, info)

    def _proved_cgroup_directory(self, rec: dict) -> Path | str | None:
        return _stop_ops().proved_cgroup_directory(self, rec)

    def _open_nofollow(self, root: Path, parts: tuple[str, ...]) -> int:
        return _stop_ops().open_nofollow(root, parts)

    def _opened_parent_matches(self, root: Path, parts: tuple[str, ...], parent_fd: int) -> bool:
        return _stop_ops().opened_parent_matches(root, parts, parent_fd)

    def _root_on_cgroup2(self) -> bool:
        """True when the known cgroup root, opened without following a link, is on a cgroup2 mount.

        A parent missing under a root that exists is ``absent`` only then: elsewhere the parent
        may have been moved away with the run's leaf in it.
        """
        root = self._known_cgroup_root()
        if root is None:
            return False
        try:
            fd = self._open_nofollow(root, ())
        except OSError:
            return False
        try:
            from recursion_core.daemon import held_cgroup2_mount
            return held_cgroup2_mount(fd)
        finally:
            os.close(fd)

    def _remove_recorded_cgroup(self, rec: dict) -> str:
        return _stop_ops().remove_recorded_cgroup(self, rec)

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
        return _stop_ops().carry_stop(self, stop, source, dest)

    def _adopt_unrecorded_launch(self, rec: dict) -> dict | None:
        return _stop_ops().adopt_unrecorded_launch(self, rec)

    def _stop(self, rec: dict) -> dict:
        return _stop_ops().stop(self, rec)

    def _stop_attempt(self, rec: dict, *, reconfirm: bool) -> dict:
        return _stop_ops().stop_attempt(self, rec, reconfirm=reconfirm)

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

    def _refused_attestation(self, rec: dict) -> dict:
        """Answer pending after the registry refused a stopped row.

        The check this attempt already counted stays. The reason is the one the refusal
        carries. It is not a second look at the process table, and a refusal that names
        nothing is not reported as a live member. The pending row is what gets written; the
        refused stopped row is not. ``stop`` is filled in when the row has none: the Stop
        path sets it, and this only keeps a bare row from raising.
        """
        reason = getattr(self._local, "unattested_reason", None)
        if not isinstance(reason, str) or not reason:
            reason = "cgroup_changed"
        rec["state"] = "stop_pending"
        rec["stop_attestation"] = None
        if not isinstance(rec.get("stop"), dict):
            rec["stop"] = {"requested_at": self._clock(), "checks": 0, "reason": None, "requested": False}
        rec["stop"]["reason"] = reason
        return self._recorded(
            {"code": PENDING, "run_id": rec["run_id"], "state": "pending", "reason": reason}, rec)

    def _recorded(self, res: dict, rec: dict, *, reconfirm: bool = False) -> dict:
        return _stop_ops().recorded(self, res, rec, reconfirm=reconfirm)


def _start_lock_key(slot: tuple[str, str]) -> str:
    return f"a-start:{len(slot[0])}:{slot[0]}{slot[1]}"


def _run_lock_key(run_id: str) -> str:
    return f"b-run:{run_id}"


def load_operator_reads_socket():
    """Import the operator-read socket client and server on first use."""
    from recursion_core.control import operator_reads_socket
    return operator_reads_socket
