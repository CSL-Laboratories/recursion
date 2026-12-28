"""Run registry and cleanup interfaces the control API depends on (CSL-798, candidate). See README.md.

The durable registry (B8/B9) and the cgroup v2 + pidfd cleanup layer (B6) are other build items; the
control API only sees these two interfaces, and tests fake them. A run record is a plain dict::

    {"run_id", "tenant", "engine",
     "state": "starting" | "start_failed" | "running" | "stop_pending" | "stopped",
     "cgroup": None | "<cgroup path or handle id>", "started_at",
     "stop": None | {"requested_at", "checks", "reason", "requested"},
     "start_key": None | {"client_key", "engine", "prompt_sha256"},
     "generation": <int>,
     "cgroup_marker": None | "<inode-like identity of that cgroup>",
     "members": [{"member_id", "pid"}],
     "stop_attestation": None | {"proof": "empty" | "removed", "cgroup", "cgroup_marker", "member_ids", "generation"}}

``start_key`` is stored with the record so start dedupe survives a daemon restart: a durable registry
must persist it and answer ``find_start`` from what it persisted. A ``starting`` record is the launch
intent the control API writes before it calls the starter; ``cgroup`` is None until the launch is recorded.

Updates are a compare-and-swap on ``(generation, state)``. ``put`` of an existing run stores the record
only when ``record["generation"]`` is the generation ``get`` returned and the write does not leave
``stopped``; the stored generation becomes that value plus one. A writer that read an older generation,
or that would reopen a stopped run, raises ``StaleGeneration`` and does not overwrite the stop.
``state == "stopped"`` is terminal. It is stored only with an attestation that names this generation,
the cgroup path and its marker, and the current member ids, and only when none of those members is
still alive. A later update that changes that cgroup identity is refused. A member join after that
stop is refused.
"""

from __future__ import annotations

import bisect
import copy
import threading
from collections.abc import Callable

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Protocol
else:
    Protocol = object

# Answers from KillTree.confirm. EMPTY: the cgroup holds no process and this Stop did not remove
# its directory. REMOVED: this Stop removed that directory after the empty walk. Only those two
# attest a stop. POPULATED, TIMEOUT and UNKNOWN do not.
EMPTY, POPULATED, TIMEOUT, UNKNOWN = "empty", "populated", "timeout", "unknown"
REMOVED = "removed"
ATTESTED_PROOFS = (EMPTY, REMOVED)


class StaleGeneration(Exception):
    """A compare-and-swap named a generation that is no longer the stored one."""

    def __init__(self, run_id: str, expected: int | None, actual: int | None) -> None:
        self.run_id, self.expected, self.actual = run_id, expected, actual
        super().__init__(f"{run_id}: expected generation {expected}, have {actual}")


class StopUnattested(Exception):
    """``stopped`` was written without proof that every current member is gone.

    ``reason``, when the registry knows it, is the pending reason for that refusal:
    ``member_alive``, ``cleanup_error:<type>`` for a process-table ``Exception``, or
    ``cgroup_changed`` for an attestation mismatch. Callers that omit it leave ``None``.
    """

    def __init__(self, run_id: str, reason: str | None = None) -> None:
        self.run_id = run_id
        self.reason = reason
        super().__init__(run_id)


class JoinRefused(Exception):
    """A member join onto a stopped run, an unknown run, or a conflicting member id."""

    def __init__(self, run_id: str, detail: str = "stopped") -> None:
        self.run_id, self.detail = run_id, detail
        super().__init__(f"{run_id}: {detail}")


class LockNotHeld(Exception):
    """``release`` named a key this owner does not hold."""


class LockOrderError(Exception):
    """A nested acquire asked for a key that sorts before a key this owner already holds.

    Callers pass the whole set to one ``acquire`` (order does not matter; it is sorted) or nest
    only toward keys that sort later. Either way two acquires cannot wait on each other.
    """

    def __init__(self, needed: str, held: str) -> None:
        self.needed, self.held = needed, held
        super().__init__(f"lock {needed} sorts before held lock {held}")


class OwnerLockTable:
    """Locks named by stable keys and owned by a caller-minted identity, not by a thread id.

    ``acquire`` sorts its keys and takes them under one condition, so two callers that pass the
    same keys in opposite orders cannot deadlock. A nested acquire of a key that sorts before a
    key this owner already holds raises ``LockOrderError`` instead of waiting. ``release`` checks
    the owner token, so a different thread, or a thread whose id was reused, cannot drop the lock.
    A key with no holder and no waiter is deleted.
    """

    def __init__(self) -> None:
        self._cv = threading.Condition()
        self._owner: dict[str, str] = {}
        self._count: dict[str, int] = {}
        self._held_by_owner: dict[str, set[str]] | None = {}

    def acquire(self, owner: str, keys: list[str]) -> None:
        if not isinstance(owner, str) or not owner:
            raise ValueError("owner")
        ordered = sorted(set(keys))
        if not ordered:
            return
        with self._cv:
            # Exact strings have stable equality and hashes. Preserve the original comparison
            # behavior for subclasses and other key types by falling back to the scan.
            if type(owner) is not str or any(type(key) is not str for key in ordered):
                self._held_by_owner = None
            while True:
                # A sibling using this owner may have acquired higher keys while we waited.
                held = (self._held_by_owner.get(owner, ()) if self._held_by_owner is not None
                        else [key for key, who in self._owner.items() if who == owner])
                fresh = [key for key in ordered if self._owner.get(key) != owner]
                if held and fresh and min(fresh) < max(held):
                    raise LockOrderError(min(fresh), max(held))
                if all(self._owner.get(key) is None for key in fresh):
                    break
                self._cv.wait()
            for key in ordered:
                if self._owner.get(key) == owner:
                    self._count[key] += 1
                else:
                    self._owner[key] = owner
                    self._count[key] = 1
                    if self._held_by_owner is not None:
                        held = self._held_by_owner.get(owner)
                        if held is None:
                            held = self._held_by_owner[owner] = set()
                        held.add(key)
            if fresh:
                self._cv.notify_all()  # A sibling's pending request may now violate lock order.

    def release(self, owner: str, keys: list[str]) -> None:
        with self._cv:
            ordered = sorted(set(keys))
            for key in ordered:  # the whole set must be owned before any key is dropped
                if self._owner.get(key) != owner:
                    raise LockNotHeld(key)
            for key in ordered:
                self._count[key] -= 1
                if self._count[key] == 0:
                    del self._count[key]
                    actual_owner = self._owner[key]
                    del self._owner[key]
                    if self._held_by_owner is not None:
                        held = self._held_by_owner[actual_owner]
                        held.remove(key)
                        if not held:
                            del self._held_by_owner[actual_owner]
            self._cv.notify_all()

    def held_keys(self) -> list[str]:
        with self._cv:
            return sorted(self._owner)

    def owner_of(self, key: str) -> str | None:
        with self._cv:
            return self._owner.get(key)


_PLAIN_COPY_DEPTH = 64  # past this nesting a record is copied by copy.deepcopy, as before
_ORIG_DEEPCOPY = copy.deepcopy
_SCALAR_TYPES = frozenset((str, int, float, bool, type(None)))


class _NotPlain(Exception):
    """A value ``_copy_record`` leaves to ``copy.deepcopy``."""


def _plain_copy(value, depth: int, seen: set[int]):
    kind = type(value)
    if kind in _SCALAR_TYPES:
        return value
    if depth >= _PLAIN_COPY_DEPTH or kind not in (dict, list):
        raise _NotPlain
    ident = id(value)
    if ident in seen:
        raise _NotPlain
    seen.add(ident)
    scalars, next_depth = _SCALAR_TYPES, depth + 1
    if kind is dict:
        copied = {}
        for key, item in value.items():
            if type(key) is not str:
                raise _NotPlain
            copied[key] = item if type(item) in scalars else _plain_copy(item, next_depth, seen)
        return copied
    return [item if type(item) in scalars else _plain_copy(item, next_depth, seen) for item in value]


def _copy_record(rec: dict) -> dict:
    """``copy.deepcopy(rec)`` for a record of plain JSON values (an exact dict with str keys, list, str, int, float,
    bool or None), built without deepcopy's memo. Any other value anywhere in it, a repeated container, or a nesting
    past ``_PLAIN_COPY_DEPTH``, is copied by ``copy.deepcopy`` itself."""
    if type(rec) is not dict:
        try:
            return _plain_copy(rec, 0, set())
        except _NotPlain:
            return copy.deepcopy(rec)
    try:
        seen: set[int] | None = None
        copied, scalars = {}, _SCALAR_TYPES
        for key, item in rec.items():
            if type(key) is not str:
                raise _NotPlain
            kind = type(item)
            if kind in scalars:
                copied[key] = item
                continue
            if kind not in (dict, list):
                raise _NotPlain
            if seen is None:
                seen = {id(rec)}
            ident = id(item)
            if ident in seen:
                raise _NotPlain
            seen.add(ident)
            if kind is dict:
                sub = {}
                for sk, sv in item.items():
                    if type(sk) is not str:
                        raise _NotPlain
                    sub[sk] = sv if type(sv) in scalars else _plain_copy(sv, 2, seen)
                copied[key] = sub
            else:
                out = []
                for elem in item:
                    ek = type(elem)
                    if ek in scalars:
                        out.append(elem)
                    elif ek is dict:
                        ei = id(elem)
                        if ei in seen:
                            raise _NotPlain
                        seen.add(ei)
                        ed = {}
                        for dk, dv in elem.items():
                            if type(dk) is not str:
                                raise _NotPlain
                            ed[dk] = dv if type(dv) in scalars else _plain_copy(dv, 3, seen)
                        out.append(ed)
                    else:
                        out.append(_plain_copy(elem, 2, seen))
                copied[key] = out
        return copied
    except _NotPlain:
        return copy.deepcopy(rec)


def _copy_rec(rec: dict) -> dict:
    """Fast plain-record copy for paths upgraded from ``copy.deepcopy``; honors a patched hook."""
    return _copy_record(rec) if copy.deepcopy is _ORIG_DEEPCOPY else copy.deepcopy(rec)


def _dirty_method(fn):
    def wrapped(self, *args, **kwargs):
        self.dirty = True
        return fn(self, *args, **kwargs)
    return wrapped


class _TrackedRuns(dict):
    """``dict`` backing ``InMemoryRunRegistry._runs`` that flags external key mutations."""
    __slots__ = ("dirty",)

    def __init__(self) -> None:
        super().__init__()
        self.dirty = False

    _put_tracked = dict.__setitem__
    __setitem__, __delitem__ = _dirty_method(dict.__setitem__), _dirty_method(dict.__delitem__)
    pop, popitem, clear = _dirty_method(dict.pop), _dirty_method(dict.popitem), _dirty_method(dict.clear)
    update, setdefault, __ior__ = _dirty_method(dict.update), _dirty_method(dict.setdefault), _dirty_method(dict.__ior__)


class RunRegistry(Protocol):
    def get(self, run_id: str) -> dict | None: ...  # a copy; mutating it changes nothing

    def list(self) -> list[dict]: ...  # copies

    def put(self, record: dict) -> dict | None: ...  # the stored copy, when the registry returns one

    def find_start(self, tenant: str, client_key: str) -> dict | None: ...  # a copy of the run started with it


class KillTree(Protocol):
    """cgroup + pidfd cleanup. ``request_stop`` runs the #916 procedure (SIGINT to the run, drain, SIGKILL
    whatever is left after the grace period, via ``cgroup.kill`` and pidfds); ``confirm`` is not a
    read-only check: it may end what is still in the run's cgroup before it answers (the daemon's
    ``UnitKillTree`` does so through ``cgroup_clear``), with ``timeout_s`` as its deadline, and then
    answers whether the cgroup is empty, or whether this Stop removed it. Never ``PR_SET_PDEATHSIG`` or ``preexec_fn``."""

    def request_stop(self, cgroup: str) -> None: ...

    def confirm(self, cgroup: str, timeout_s: float) -> str: ...  # EMPTY | REMOVED | POPULATED | TIMEOUT | UNKNOWN


class InMemoryRunRegistry:
    """Thread-safe in-memory registry for tests and the candidate CLI; not durable.

    ``find_start`` is an indexed lookup on ``(tenant, client_key)``, so keyed starts do not slow down as
    runs accumulate (a durable registry should index it too). The index keeps every run id for a key, in
    first-seen order. Changing or clearing the first record's key leaves the next record that still
    carries that key (bot review 4517642164).

    ``processes`` is ``pid -> bool`` (alive). With no table, a member that has a pid cannot be proved
    gone, so a stop that still lists that member is refused. ``commit_gate``, when set, is called with
    a snapshot after the generation check and before the store, and the check is repeated afterwards,
    so tests can park two writers on one generation.
    """

    def __init__(self, records: list[dict] | None = None, *,
                 processes: Callable[[int], bool] | None = None) -> None:
        self._lock = threading.Lock()
        self.locks = OwnerLockTable()
        self._processes = processes
        self._marker = 0
        self._member_refusal: str | None = None
        self.commit_gate: Callable[[dict], None] | None = None
        self._runs: dict[str, dict] = _TrackedRuns()
        self._sorted_keys: list[str] | None = []
        self._exact_str_keys = True
        self._starts: dict[tuple[str, str], list[str]] = {}  # (tenant, client_key) -> run ids, first seen first
        if records:
            self._sorted_keys = None
            for raw in records:
                rec = _copy_rec(raw)
                self._load_record(rec)
                self._store(rec)

    def _load_record(self, rec: dict) -> None:
        """Accept a snapshot from an older process.

        A cgroup without a marker is given one. A stopped snapshot is rejected when its attestation
        names another cgroup, a generation newer than the record, or a membership that still lists
        someone the proof does not cover or who is still alive. A process-table ``Exception`` is not
        proof a member is gone: that snapshot is refused with ``StopUnattested`` too, and the
        exception does not leave ``__init__``. A proof older than the record, naming members the row
        has already dropped, is kept.
        """
        rec.setdefault("generation", 1)
        rec.setdefault("members", [])
        rec.setdefault("stop_attestation", None)
        attestation = rec.get("stop_attestation") if rec.get("state") == "stopped" else None
        attested_marker = attestation.get("cgroup_marker") if isinstance(attestation, dict) else None
        path = rec.get("cgroup")
        if isinstance(path, str) and path and not rec.get("cgroup_marker"):
            rec["cgroup_marker"] = attested_marker or self._new_marker()
        if rec.get("state") != "stopped":
            if type(rec["generation"]) is not int or rec["generation"] < 1:
                raise StaleGeneration(rec["run_id"], None, None)
            _check_pids(rec)
            return
        run_id = str(rec.get("run_id") or "")
        if (not isinstance(attestation, dict) or attestation.get("proof") not in ATTESTED_PROOFS
                or attestation.get("cgroup") != rec.get("cgroup")):
            raise StopUnattested(run_id, "cgroup_changed")
        marker = attestation.get("cgroup_marker")
        if marker is None:
            attestation["cgroup_marker"] = rec.get("cgroup_marker")
        elif marker != rec.get("cgroup_marker"):
            raise StopUnattested(run_id, "cgroup_changed")
        proof_gen = attestation.get("generation")
        record_gen = rec.get("generation")
        if type(proof_gen) is not int or type(record_gen) is not int or not 1 <= proof_gen <= record_gen:
            raise StopUnattested(run_id, "cgroup_changed")
        member_ids = attestation.get("member_ids")
        if not isinstance(member_ids, list):
            raise StopUnattested(run_id, "cgroup_changed")
        proved = set(member_ids)
        checked: list[dict] = []
        for member in rec.get("members") or []:
            # A member still on the row must be one the proof named. A proof may name members the
            # row has already dropped; that history stays valid. Liveness goes through the same
            # proof ``put`` uses, so a process-table Exception is a refusal, not an escape.
            if (not isinstance(member, dict) or type(member.get("pid")) is not int
                    or member.get("member_id") not in proved):
                raise StopUnattested(run_id, "cgroup_changed")
            checked.append(member)
        if not self._members_proved_gone(checked):
            raise StopUnattested(run_id, self._member_refusal or "cgroup_changed")

    def process_alive(self, pid: int | None) -> bool:
        """True when ``pid`` is a member we cannot show is gone."""
        if pid is None:
            return False
        if type(pid) is not int:
            raise ValueError("pid")
        if self._processes is None:
            return True
        return bool(self._processes(pid))

    def _store(self, rec: dict) -> None:
        run_id = rec["run_id"]
        runs = self._runs
        old = runs.get(run_id)
        old_key = _start_index_key(old) if old is not None else None
        new_key = _start_index_key(rec)
        if old_key is not None and old_key != new_key:
            self._unlink_start(old_key, run_id)
        if type(runs) is _TrackedRuns:
            runs._put_tracked(run_id, rec)
        else:
            runs[run_id] = rec
        if old is None:
            if type(run_id) is not str:
                self._exact_str_keys = False
                self._sorted_keys = None
            elif type(runs) is not _TrackedRuns or runs.dirty:
                self._sorted_keys = None
            elif self._sorted_keys is not None:
                keys = self._sorted_keys
                if not keys or run_id > keys[-1]:
                    keys.append(run_id)
                else:
                    bisect.insort(keys, run_id)
        if new_key is None:
            return
        ids = self._starts.setdefault(new_key, [])
        if run_id not in ids:  # same key on update keeps its place; a new duplicate is appended
            ids.append(run_id)

    def _ordered_keys(self) -> list[str]:
        """Return run ids in sorted order, rebuilding if direct ``_runs`` mutations drifted."""
        runs = self._runs
        if type(runs) is not _TrackedRuns:
            self._sorted_keys = None
            return sorted(runs)
        if not self._exact_str_keys:
            runs.dirty = False
            return sorted(runs)
        keys = self._sorted_keys
        if runs.dirty or keys is None or len(keys) != len(runs):
            runs.dirty = False
            if not all(type(k) is str for k in runs):
                self._exact_str_keys, self._sorted_keys = False, None
                return sorted(runs)
            keys = self._sorted_keys = sorted(runs)
        return keys

    def _unlink_start(self, key: tuple[str, str], run_id: str) -> None:
        ids = self._starts.get(key)
        if not ids or run_id not in ids:
            return
        ids.remove(run_id)
        if not ids:
            del self._starts[key]

    def _drop_dangling_index(self) -> list[dict]:
        """Drop index ids whose run is gone. Caller holds ``_lock``."""
        dropped: list[dict] = []
        for key, ids in list(self._starts.items()):
            kept = [run_id for run_id in ids if run_id in self._runs]
            for run_id in ids:
                if run_id not in self._runs:
                    dropped.append({"index_key": key, "run_id": run_id})
            if kept:
                self._starts[key] = kept
            else:
                del self._starts[key]
        return dropped

    def get(self, run_id: str) -> dict | None:
        with self._lock:
            rec = self._runs.get(run_id)
            return _copy_record(rec) if rec is not None else None

    def list(self) -> list[dict]:
        with self._lock:
            runs = self._runs
            try:
                recs = [runs[k] for k in self._ordered_keys()]
            except KeyError:
                self._sorted_keys = None
                recs = [runs[k] for k in self._ordered_keys()]
            return [_copy_record(r) for r in recs]

    def list_page(self, after: str | None, limit: int):
        """One ``run.list`` page without copying every run. Optional: ``RunRegistry`` does not name it, and the
        API pages ``list()`` where it is absent.

        ``(True, runs)``: copies of at most ``limit + 1`` runs after ``after`` (from the first when None), in
        ``list()`` order; a run past ``limit`` tells the caller a next page exists. ``(False, [])`` when
        ``after`` is not a stored run. None from a subclass, or an instance, that replaces ``list``: it reads
        its runs its own way, so the caller pages that ``list()``.
        """
        if type(self).list is not InMemoryRunRegistry.list or "list" in vars(self):
            return None
        copier = _copy_record if copy.deepcopy is _ORIG_DEEPCOPY else copy.deepcopy
        with self._lock:
            runs = self._runs
            if after is not None and after not in runs:
                return False, []
            for attempt in range(2):
                keys = self._ordered_keys()
                if after is None:
                    start = 0
                elif self._exact_str_keys and type(after) is str:
                    idx = bisect.bisect_left(keys, after)
                    if idx >= len(keys) or keys[idx] != after:
                        if attempt:
                            raise KeyError(after)
                        self._sorted_keys = None
                        continue
                    start = idx + 1
                else:
                    start = keys.index(after) + 1
                try:
                    recs = [runs[k] for k in keys[start:start + limit + 1]]
                    break
                except KeyError:
                    if attempt:
                        raise
                    self._sorted_keys = None
            return True, [copier(r) for r in recs]

    def put(self, record: dict) -> dict:
        """Insert a new run, or replace one when ``(generation, state)`` is still current.

        An update that omits ``generation``, carries an older one, or would leave ``stopped``,
        raises ``StaleGeneration`` and leaves the stored record unchanged. A transition to
        ``stopped`` raises ``StopUnattested`` unless the attestation names this generation, the
        cgroup path and its marker, and every current member is gone. An ``Exception`` from the
        process table is not proof a member is gone, on ``put`` or when a stopped snapshot is
        loaded. Returns the stored copy.
        """
        if self.commit_gate is None:
            with self._lock:
                return self._commit_locked(record)
        with self._lock:
            self._commit_locked(record, store=False)
            snapshot = {"op": "put", "run_id": record["run_id"], "generation": record.get("generation")}
        self.commit_gate(snapshot)
        with self._lock:
            return self._commit_locked(record)

    def compare_and_swap(self, run_id: str, expected_generation: int, record: dict) -> dict:
        """Store ``record`` only when the run's generation is still ``expected_generation``.

        ``expected_generation`` 0 inserts. On success the stored generation is one higher, and the
        returned value is a copy of what was stored. ``stopped`` is terminal: a write that keeps the
        generation but changes the state back to running is a stale compare.
        """
        rec = _copy_record(record)
        rec["run_id"] = run_id
        rec["generation"] = expected_generation
        stored = self.put(rec)
        if not isinstance(stored, dict):  # a subclass that does not return the snapshot
            stored = self.get(run_id)
        if stored is None:  # a gate or a subclass refused the write after a passing check
            raise StaleGeneration(run_id, expected_generation, None)
        return stored

    def join_member(self, run_id: str, expected_generation: int, member_id: str, pid: int) -> dict:
        """Add a member if the generation still matches and the run is not stopped.

        The same ``(member_id, pid)`` is idempotent and does not bump the generation. A new member
        bumps it, so a stop attestation built from the previous generation cannot commit over the join.
        """
        if not isinstance(member_id, str) or not member_id or type(pid) is not int:
            raise JoinRefused(run_id, "member")

        def attempt() -> dict:
            with self._lock:
                return self._join_locked(run_id, expected_generation, member_id, pid)

        if self.commit_gate is None:
            return attempt()
        with self._lock:
            self._join_locked(run_id, expected_generation, member_id, pid, store=False)
            snapshot = {"op": "join", "run_id": run_id, "generation": expected_generation,
                        "member_id": member_id}
        self.commit_gate(snapshot)
        return attempt()

    def reap_orphans(self, is_alive: Callable[[int], bool]) -> list[dict]:
        """Drop members whose process is gone, and index ids that name no run.

        A reaped member bumps that run's generation and clears a stop attestation, so an in-flight
        stop has to be proved again. Reaping does not itself record ``stopped``.
        """
        reaped: list[dict] = []
        with self._lock:
            snapshot = list(self._runs.items())
        for run_id, rec in snapshot:
            live, dead = [], []
            for member in rec.get("members") or []:
                (live if is_alive(member["pid"]) else dead).append(member)
            if not dead:
                continue
            with self._lock:
                if self._runs.get(run_id) is not rec:
                    continue
                updated = _copy_rec(rec)
                updated["members"] = live
                updated["generation"] = rec["generation"] + 1
                updated["stop_attestation"] = None
                self._store(updated)
                reaped.extend({"run_id": run_id, "member_id": member["member_id"], "pid": member["pid"]}
                              for member in dead)
        with self._lock:
            reaped.extend(self._drop_dangling_index())
        return reaped

    def _commit_locked(self, record: dict, *, store: bool = True) -> dict:
        run_id = record["run_id"]
        current = self._runs.get(run_id)
        expected = record.get("generation")
        if current is None:
            if expected is not None and (type(expected) is not int or expected != 0):
                raise StaleGeneration(run_id, expected, None)
            stored = self._apply(None, 0, record)
        else:
            if type(expected) is not int or expected != current["generation"]:
                raise StaleGeneration(run_id, expected if type(expected) is int else None, current["generation"])
            # The generation matches a stopped record. A payload that is not itself stopped is a
            # different state, so the compare fails and the stop stays terminal.
            if current.get("state") == "stopped" and record.get("state") != "stopped":
                raise StaleGeneration(run_id, expected, current["generation"])
            stored = self._apply(current, expected, record)
        if store:
            self._store(stored)
        return _copy_record(stored)

    def _new_marker(self) -> str:
        self._marker += 1
        return f"cg-{self._marker}"

    def _bind_cgroup(self, current: dict | None, stored: dict) -> None:
        """Give ``stored`` a cgroup marker. A new path does not keep the previous path's marker."""
        path = stored.get("cgroup")
        if not isinstance(path, str) or not path:
            stored["cgroup_marker"] = None
            return
        previous_path = current.get("cgroup") if current else None
        previous_marker = current.get("cgroup_marker") if current else None
        supplied = stored.get("cgroup_marker")
        if path == previous_path and previous_marker:
            stored["cgroup_marker"] = supplied or previous_marker
            return
        if isinstance(supplied, str) and supplied and supplied != previous_marker:
            stored["cgroup_marker"] = supplied
            return
        stored["cgroup_marker"] = self._new_marker()

    def _apply(self, current: dict | None, expected: int, record: dict) -> dict:
        stored = _copy_record(record)
        stored.pop("generation", None)
        if current is not None and current.get("state") == "stopped":
            if stored.get("cgroup") != current.get("cgroup"):
                raise StopUnattested(stored["run_id"], "cgroup_changed")
            supplied = stored.get("cgroup_marker")
            if supplied not in (None, current.get("cgroup_marker")):
                raise StopUnattested(stored["run_id"], "cgroup_changed")
            attestation = current.get("stop_attestation")
            if (not isinstance(attestation, dict) or attestation.get("proof") not in ATTESTED_PROOFS
                    or attestation.get("cgroup") != current.get("cgroup")
                    or attestation.get("cgroup_marker") != current.get("cgroup_marker")):
                raise StopUnattested(stored["run_id"], "cgroup_changed")
            stored["cgroup"] = current["cgroup"]
            stored["cgroup_marker"] = current["cgroup_marker"]
            stored["stop_attestation"] = _copy_record(attestation)
            stored["members"] = []
            stored["generation"] = expected + 1
            return stored
        self._bind_cgroup(current, stored)
        if current is None:
            _check_pids(stored)
            members = [_member(m) for m in stored.get("members") or []]
        else:
            members = [_member(m) for m in current.get("members") or []]
        if stored.get("state") == "stopped":
            attestation = stored.get("stop_attestation")
            minted = current is None or current.get("cgroup") != stored.get("cgroup") or not current.get("cgroup_marker")
            if (minted and isinstance(attestation, dict) and attestation.get("cgroup_marker") is None
                    and attestation.get("cgroup") == stored.get("cgroup")):
                attestation["cgroup_marker"] = stored.get("cgroup_marker")
                stored["stop_attestation"] = attestation
            if not self._attestation_ok(stored, members, expected):
                raise StopUnattested(stored.get("run_id", ""), self._member_refusal or "cgroup_changed")
            stored["members"] = []  # proved gone; a stopped run does not keep member rows
        else:
            stored["members"] = members
            stored["stop_attestation"] = None
        stored["generation"] = expected + 1
        return stored

    def _attestation_ok(self, record: dict, members: list[dict], expected: int) -> bool:
        self._member_refusal = None
        attestation = record.get("stop_attestation")
        if not isinstance(attestation, dict) or attestation.get("proof") not in ATTESTED_PROOFS:
            return False
        if (expected < 1 or type(attestation.get("generation")) is not int or attestation["generation"] != expected
                or attestation.get("cgroup") != record.get("cgroup")):
            return False
        if not record.get("cgroup") or attestation.get("cgroup_marker") != record.get("cgroup_marker"):
            return False
        member_ids = attestation.get("member_ids")
        if member_ids != sorted(member["member_id"] for member in members):
            return False
        return self._members_proved_gone(members)

    def _members_proved_gone(self, members: list[dict]) -> bool:
        """True when every member's process is shown to be gone.

        A process-table ``Exception`` is not that proof. ``put`` and ``_load_record`` then
        refuse with ``StopUnattested`` instead of letting that exception leave. The pending
        reason is left on ``_member_refusal``: ``member_alive``, or ``cleanup_error:<type>``
        when the table raised. An interruption still propagates.
        """
        self._member_refusal = None
        for member in members:
            try:
                alive = self.process_alive(member.get("pid"))
            except Exception as err:
                self._member_refusal = f"cleanup_error:{type(err).__name__}"
                return False
            if alive:
                self._member_refusal = "member_alive"
                return False
        return True

    def _join_locked(self, run_id: str, expected_generation: int, member_id: str, pid: int,
                     *, store: bool = True) -> dict:
        current = self._runs.get(run_id)
        if current is None:
            raise JoinRefused(run_id, "unknown")
        if type(expected_generation) is not int or current["generation"] != expected_generation:
            raise StaleGeneration(run_id, expected_generation, current["generation"])
        if current.get("state") == "stopped":
            raise JoinRefused(run_id, "stopped")
        members = [_member(m) for m in current.get("members") or []]
        for member in members:
            if member["member_id"] == member_id:
                if member["pid"] == pid:
                    return _copy_rec(current)
                raise JoinRefused(run_id, "member_id")
        if not store:
            return _copy_rec(current)
        updated = _copy_rec(current)
        updated["members"] = sorted([*members, {"member_id": member_id, "pid": pid}],
                                    key=lambda item: item["member_id"])
        updated["generation"] = expected_generation + 1
        updated["stop_attestation"] = None
        self._store(updated)
        return _copy_rec(updated)

    def find_start(self, tenant: str, client_key: str) -> dict | None:
        with self._lock:
            ids = self._starts.get((tenant, client_key))
            if not ids:
                return None
            for run_id in ids:  # a dangling index id is skipped; reap_orphans drops it
                rec = self._runs.get(run_id)
                if rec is not None:
                    return _copy_record(rec)
            return None


def _check_pids(record: dict) -> None:
    for member in record.get("members") or []:
        if not isinstance(member, dict) or type(member.get("pid")) is not int:
            raise JoinRefused(record["run_id"], "member")


def _member(member: dict) -> dict:
    return {"member_id": member["member_id"], "pid": member["pid"]}


def _start_index_key(rec: dict) -> tuple[str, str] | None:
    key = rec.get("start_key")
    if not isinstance(key, dict) or not isinstance(key.get("client_key"), str):
        return None
    return (rec.get("tenant"), key["client_key"])
