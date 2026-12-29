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


def _text(value, *, empty: bool = False) -> bool:
    if type(value) is not str or not (value or empty):
        return False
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
    if not isinstance(params, Mapping) or any(type(key) is not str for key in params):
        raise ArgumentError(ARGUMENTS_INVALID)
    params = dict(params)
    if method not in _FIELDS:
        return params
    required, optional = _FIELDS[method]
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
    if not params.keys() <= set(required + optional):
        raise ArgumentError(ARGUMENTS_INVALID)
    return params


def _new_run_id() -> str:
    return f"run-{uuid.uuid4().hex}"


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
        page = self._page(after, limit)
        if page is not None:
            known, runs = page
            if not known:
                return {"code": REQUEST_INVALID, "detail": "after_unknown"}
        else:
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
            params["prompt"].encode("utf-8")  # JSON can carry an unpaired surrogate; reject it before launch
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

    def _attestation(self, rec: dict, *, proof: str = "empty") -> dict | None:
        """Proof for the cgroup identity on ``rec``. None when that record has no generation to bind.

        ``proof`` is ``removed`` only when this Stop removed the cgroup directory, and ``empty`` when
        the directory was already absent or is still on disk with no live process.
        """
        if "generation" not in rec:
            return None
        members = rec.get("members") or []
        return {"proof": proof, "cgroup": rec.get("cgroup"), "cgroup_marker": rec.get("cgroup_marker"),
                "member_ids": sorted(member["member_id"] for member in members),
                "generation": rec["generation"]}

    def _known_cgroup_root(self) -> Path | None:
        """The cgroup root the cleanup layer names, or None when this Stop cannot prove one."""
        kill = self._kill
        root = getattr(kill, "cgroup_root", None)
        if root is None:
            daemon = getattr(kill, "_daemon", None)
            manager = getattr(daemon, "manager", None) if daemon is not None else None
            root = getattr(manager, "cgroup_root", None)
        if isinstance(root, Path):
            return root
        if isinstance(root, str) and root:
            return Path(root)
        return None

    def _identity_matches(self, info: os.stat_result, identity: object) -> bool:
        """True when no inode was recorded, or the directory is that inode.

        A recorded identity that is not this directory is doubt. An absent identity is
        the record shape this tree stores today (a minted ``cgroup_marker`` and no
        ``cgroup_identity``); the marker string is required separately.
        """
        if identity is None:
            return True
        if not isinstance(identity, dict):
            return False
        dev, ino = identity.get("st_dev"), identity.get("st_ino")
        if type(dev) is not int or type(ino) is not int or dev < 0 or ino < 0:
            return False
        return info.st_dev == dev and info.st_ino == ino

    def _listed_pid_alive(self, pid: int) -> bool | None:
        """True when alive, False when gone, None when the read did not say.

        Same answers as the daemon walk's ``pid_alive``. Only ENOENT and ESRCH mean the
        process is gone. A zombie is gone. Any other error is unknown and is not death.
        """
        try:
            text = Path(f"/proc/{pid}/stat").read_text()
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                return False
            return None
        try:
            state = text[text.rindex(")") + 2:].split()[0]
        except (ValueError, IndexError):
            return True
        return state not in ("Z", "X")

    def _held_subtree_populated(self, parent_fd: int, name: str, info: os.stat_result) -> bool | None:
        """The re-read after a refused rmdir, through the held parent fd, never by a path.

        True when a level says populated or a listed pid is alive. False when the subtree was
        read clear. None on doubt: the read could not be made, the leaf is gone from the held
        parent, a pid is not positive, or a pid's read did not say. The walk bounds are the
        daemon walk's two constants, read at the call, so a second copy cannot drift.
        """
        from recursion_core.daemon import read_held_cgroup
        walked = read_held_cgroup(parent_fd, name, (info.st_dev, info.st_ino))
        if walked is None or walked == "absent":
            return None
        pids, populated = walked
        if populated:
            return True
        unknown = False
        for pid in pids:
            if pid <= 0:
                return None
            alive = self._listed_pid_alive(pid)
            if alive is True:
                return True
            if alive is None:
                unknown = True
        if unknown:
            return None
        return False

    def _proved_cgroup_directory(self, rec: dict) -> Path | str | None:
        """The leaf to remove, ``absent`` when that leaf is already gone, or None on any doubt.

        Doubt includes: no known cgroup root, a path that is not under that root, a path
        outside the supervised slice, a leaf that is not this run's unit, a missing marker,
        a symlink at any component, or a path that climbs out of the root.
        """
        root = self._known_cgroup_root()
        group = rec.get("cgroup")
        run_id = rec.get("run_id")
        marker = rec.get("cgroup_marker")
        if root is None or not isinstance(marker, str) or not marker:
            return None
        if not isinstance(run_id, str) or _RUN_ID.fullmatch(run_id) is None:
            return None
        unit = f"recursion-run-{run_id}.service"
        if not root.is_absolute():
            return None
        try:
            root_info = root.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            return None
        if (not isinstance(group, str) or not group.startswith("/") or "\x00" in group
                or ".." in Path(group).parts or not _UNIT.fullmatch(unit)
                or Path(group).name != unit):
            return None
        parts = [part for part in group.split("/") if part]
        if not parts or any(part in (".", "..") for part in parts):
            return None
        if _SUPERVISED_SLICE not in parts[:-1]:
            return None
        directory = root
        try:
            for part in parts[:-1]:
                directory = directory / part
                info = directory.lstat()
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                    return None
            directory = directory / parts[-1]
            directory.relative_to(root)
        except OSError as exc:
            return "absent" if exc.errno == errno.ENOENT else None
        except ValueError:
            return None
        return directory

    def _open_nofollow(self, root: Path, parts: tuple[str, ...]) -> int:
        """An fd for ``root / parts``. Each component is opened with ``O_DIRECTORY|O_NOFOLLOW``.

        The caller releases the fd. A symlink at any component raises ``OSError`` and every fd
        opened on the way is released here.
        """
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        directory_flag = getattr(os, "O_DIRECTORY", 0)
        if not nofollow or not directory_flag:
            raise OSError(errno.ELOOP, "directory open would follow a link")
        flags = os.O_RDONLY | directory_flag | nofollow | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(root, flags)
        try:
            for part in parts:
                nxt = os.open(part, flags, dir_fd=fd)
                prev, fd = fd, nxt
                os.close(prev)
            held, fd = fd, -1
            return held
        finally:
            if fd >= 0:
                os.close(fd)

    def _opened_parent_matches(self, root: Path, parts: tuple[str, ...], parent_fd: int) -> bool:
        """True when the path still names the directory the fd has open."""
        try:
            info = root.lstat() if not parts else root.joinpath(*parts).lstat()
        except OSError:
            return False
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return False
        opened = os.fstat(parent_fd)
        return info.st_dev == opened.st_dev and info.st_ino == opened.st_ino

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
        """Remove this run's cgroup directory only when the path is proved.

        ``removed``: this call's ``rmdir`` of the leaf name relative to the held parent
        succeeded, the held parent no longer holds the leaf name, and the recorded path still
        names that parent. The rmdir removes the name, not the checked inode: a leaf renamed
        in its parent and replaced by an empty folder between the identity stat and the rmdir
        is not told apart.
        ``absent``: the proved directory was already gone. This call did not remove it.
        ``populated``: a re-read shows a process, the re-read could not be made, or after the
        removal call the held parent still holds the leaf name or the recorded path no longer
        names the held parent.
        ``empty``: the directory stays. Every doubt is this word, and so is a clear re-read
        after ``rmdir`` answers anything other than ``ENOENT``.
        ``unproven``: the leaf is gone from the held parent, or was removed, or a parent is
        missing, but the held folder is not shown to lie on a cgroup2 mount. Only that kernel
        keeps a cgroup from being moved out of its parent, so a gone leaf proves nothing and
        the Stop stays pending.
        The parent is opened with ``O_DIRECTORY|O_NOFOLLOW`` and the leaf name is removed
        relative to that fd, so a symlink swapped in for a parent is not followed. The re-read
        after a refused rmdir and the check after a done one go through that same fd.
        A symlink is not removed. Entries inside the directory are not unlinked.
        """
        found = self._proved_cgroup_directory(rec)
        if found is None:
            return "empty"
        if found == "absent":
            return "absent" if self._root_on_cgroup2() else "unproven"
        directory = found
        root = self._known_cgroup_root()
        if root is None:
            return "empty"
        try:
            parents = directory.relative_to(root).parts[:-1]
        except ValueError:
            return "empty"
        parent_fd: int | None = None
        try:
            try:
                parent_fd = self._open_nofollow(root, parents)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return "absent" if self._root_on_cgroup2() else "unproven"
                return "empty"
            if not self._opened_parent_matches(root, parents, parent_fd):
                return "empty"
            from recursion_core.daemon import held_cgroup2_mount
            try:
                info = os.stat(directory.name, dir_fd=parent_fd, follow_symlinks=False)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return "absent" if held_cgroup2_mount(parent_fd) else "unproven"
                return "empty"
            except (ValueError, TypeError):
                return "empty"
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                return "empty"
            if not self._identity_matches(info, rec.get("cgroup_identity")):
                return "empty"
            try:
                os.rmdir(directory.name, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == errno.ENOENT:
                    return "absent" if held_cgroup2_mount(parent_fd) else "unproven"
                # ENOENT is the only rmdir error that means the directory is gone.
                # Every other error, including EBUSY and ENOTEMPTY, is re-read through the
                # held parent fd, never by a path built again.
                # Only a finished clear re-read is empty. Anything else is not proved.
                live = self._held_subtree_populated(parent_fd, directory.name, info)
                if live is False:
                    return "empty"
                return "populated"
            except (ValueError, TypeError):
                return "empty"
            from recursion_core.daemon import held_leaf_gone
            if not held_leaf_gone(parent_fd, directory.name):
                return "populated"
            if not self._opened_parent_matches(root, parents, parent_fd):
                return "populated"  # the removed leaf's parent is no longer at the recorded path
            if not held_cgroup2_mount(parent_fd):
                return "unproven"
            return "removed"
        finally:
            if parent_fd is not None:
                os.close(parent_fd)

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
        if answer not in (EMPTY, REMOVED):
            return self._pending(rec, _PENDING_REASON.get(answer, "confirm_unknown"))
        blocked = self._block_stop(rec)
        if blocked:  # confirm said empty, but a member is still alive: that is not an attested stop
            return self._pending(rec, blocked)
        if answer == REMOVED:
            proof_name = "removed"
        else:
            # The kill tree reported an empty cgroup and did not remove it. This Stop removes the
            # leaf only when the path is under the known cgroup root, inside the supervised slice,
            # named for this run and carrying this run's marker. Any doubt leaves the directory
            # and stores proof empty. ``absent`` is the word for a directory already gone.
            removed = self._remove_recorded_cgroup(rec)
            if removed == "populated":
                return self._pending(rec, "cgroup_populated")
            if removed == "unproven":
                # The root was not shown to be a cgroup2 mount: the cleanup is not confirmed.
                return self._pending(rec, "confirm_unknown")
            proof_name = "removed" if removed == "removed" else "empty"
        proof = self._attestation(rec, proof=proof_name)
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
                        # Keep the proof this Stop already earned. Rebuilding from the default
                        # would drop ``removed`` on the stale-write retry.
                        prior = confirmed.get("stop_attestation")
                        proof_name = prior.get("proof") if isinstance(prior, dict) else "empty"
                        if proof_name not in ("empty", "removed"):
                            proof_name = "empty"
                        fresh["stop_attestation"] = self._attestation(fresh, proof=proof_name)
                try:
                    outcome = self._commit(fresh)
                except _RegistryError:
                    outcome = "down"
                rec.clear()
                rec.update(fresh)
                if outcome != "stale":
                    break
        if outcome == "unattested" and rec.get("state") == "stopped":
            # A refused proof is not a failed disk. Pending, never stopped.
            if moved:
                self._stale_stops.add(run_id)
            return self._refused_attestation(rec)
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
    return f"a-start:{len(slot[0])}:{slot[0]}{slot[1]}"


def _run_lock_key(run_id: str) -> str:
    return f"b-run:{run_id}"
