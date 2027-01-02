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

import copy
import threading
from bisect import bisect_right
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
_PID_MAX = 0xFFFFFFFF  # the widest pid of any platform (a Windows DWORD); 0 and below name no one process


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
        if isinstance(keys, (str, bytes)):  # its letters would be locked, and the key it names left free
            raise ValueError("keys")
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
        if isinstance(keys, (str, bytes)):  # as in ``acquire``: its letters are not the key it names
            raise ValueError("keys")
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


class _NotPlain(Exception):
    """A value ``_copy_record`` leaves to ``copy.deepcopy``."""


def _plain_copy(value, depth: int, seen: set[int]):
    kind = type(value)
    if kind is str or kind is int or kind is float or kind is bool or value is None:
        return value
    if depth >= _PLAIN_COPY_DEPTH:
        raise _NotPlain
    if kind is dict:
        ident = id(value)
        if ident in seen:
            raise _NotPlain
        seen.add(ident)
        copied = {}
        for key, item in value.items():
            if type(key) is not str:
                raise _NotPlain
            kind = type(item)  # most fields: answered here as the call below would, without the call
            copied[key] = (item if kind is str or item is None or kind is int or kind is float
                           else _plain_copy(item, depth + 1, seen))
        return copied
    if kind is list:
        ident = id(value)
        if ident in seen:
            raise _NotPlain
        seen.add(ident)
        return [_plain_copy(item, depth + 1, seen) for item in value]
    raise _NotPlain


def _copy_record(rec: dict) -> dict:
    """``copy.deepcopy(rec)`` for a record of plain JSON values (an exact dict with str keys, list, str, int, float,
    bool or None), built without deepcopy's memo. Any other value anywhere in it, a repeated container, or a nesting
    past ``_PLAIN_COPY_DEPTH``, is copied by ``copy.deepcopy`` itself."""
    try:
        return _plain_copy(rec, 0, set())
    except _NotPlain:
        return copy.deepcopy(rec)


class _PageRow:
    """One stored record on its way into a page: ``copy.deepcopy`` of it is ``_copy_record`` of the record.

    ``list_page`` keeps its one ``copy.deepcopy`` call per row (test_list_page.py counts them to hold a page to
    ``limit + 1`` copies), and each such call costs a plain copy."""

    __slots__ = ("_rec",)

    def __init__(self, rec: dict) -> None:
        self._rec = rec

    def __deepcopy__(self, memo: dict) -> dict:
        return _copy_record(self._rec)


class _ProofNeeded(Exception):
    """A stop passed every check but its members' liveness, which is asked for with the registry lock released."""

    def __init__(self, current: dict, members: list[dict]) -> None:
        super().__init__("proof")
        self.current, self.members = current, members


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

    ``processes`` is ``pid -> bool`` (alive). Only exactly ``False`` shows a process is gone: ``None`` and any
    other answer do not. It is called without the registry lock, so it may read the registry. With no table, a
    member that has a pid cannot be proved gone, so a stop that still lists that member is refused.
    ``commit_gate``, when set, is called with
    a snapshot after the generation check and before the store, and the check is repeated afterwards,
    so tests can park two writers on one generation.

    A stored record is never changed in place: every write stores a new dict. So ``list`` and ``list_page``
    take the records they answer with under ``_lock`` and copy them after it is released, and a long listing
    does not hold up a Stop.
    """

    def __init__(self, records: list[dict] | None = None, *,
                 processes: Callable[[int], bool] | None = None) -> None:
        self._lock = threading.Lock()
        self.locks = OwnerLockTable()
        self._processes = processes
        self._marker = 0
        self.commit_gate: Callable[[dict], None] | None = None
        self._runs: dict[str, dict] = {}
        self._order: list[str] = []  # the run ids, as the last listing sorted them
        self._order_stale = False  # an id was stored since then
        self._order_exact_str = True  # every id ever stored is exactly a ``str``, so ``_order`` can be bisected
        self._starts: dict[tuple[str, str], list[str]] = {}  # (tenant, client_key) -> run ids, first seen first
        loaded = [copy.deepcopy(raw) for raw in records or []]
        for rec in loaded:  # all of them first: a marker given to one must not be another's
            proof = rec.get("stop_attestation")
            for holder in (rec, proof if isinstance(proof, dict) else {}):  # a row without one takes its proof's
                self._reserve_marker(holder.get("cgroup_marker"))
        for rec in loaded:
            self._load_record(rec)
            if rec["run_id"] in self._runs:  # the later row would replace the first, a stopped one included
                raise ValueError("run_id")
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
        _check_run_id(rec)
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
        if not _attests(attestation, rec):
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
        if not isinstance(member_ids, list) or not all(isinstance(member_id, str) for member_id in member_ids):
            raise StopUnattested(run_id, "cgroup_changed")
        proved = set(member_ids)
        checked: list[dict] = []
        for member in rec.get("members") or []:
            # A member still on the row must be one the proof named. A proof may name members the
            # row has already dropped; that history stays valid. Liveness goes through the same
            # proof ``put`` uses, so a process-table Exception is a refusal, not an escape.
            if (not isinstance(member, dict) or type(member.get("pid")) is not int
                    or not isinstance(member.get("member_id"), str) or member["member_id"] not in proved):
                raise StopUnattested(run_id, "cgroup_changed")
            checked.append(member)
        refusal = self._member_refusal(checked)
        if refusal is not None:
            raise StopUnattested(run_id, refusal)

    def process_alive(self, pid: int | None) -> bool:
        """True when ``pid`` is a member we cannot show is gone."""
        if pid is None:
            return False
        if type(pid) is not int:
            raise ValueError("pid")
        if self._processes is None:
            return True
        return self._processes(pid) is not False

    def _store(self, rec: dict) -> None:
        old = self._runs.get(rec["run_id"])
        old_key = _start_index_key(old) if old is not None else None
        new_key = _start_index_key(rec)
        if old_key is not None and old_key != new_key:
            self._unlink_start(old_key, rec["run_id"])
        self._runs[rec["run_id"]] = rec
        if old is None:
            # Only the flag: freeing a list of 40,000 ids here would cost this write more than the write itself.
            self._order_stale = True
            if type(rec["run_id"]) is not str:
                self._order_exact_str = False
        if new_key is None:
            return
        ids = self._starts.setdefault(new_key, [])
        if rec["run_id"] not in ids:  # same key on update keeps its place; a new duplicate is appended
            ids.append(rec["run_id"])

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

    def _sorted_ids(self) -> list[str]:
        """Every run id in order. The caller holds ``_lock``, does not keep the answer, and holds the old ``_order``
        until it has released the lock, so a list replaced here is not freed under it.

        Exact strings are sorted once per change of the id set. A subclass may order itself by anything, so a set
        that ever held any other id is sorted on every call.
        """
        # The length: ids dropped other than by ``_store``.
        if self._order_stale or not self._order_exact_str or len(self._order) != len(self._runs):
            self._order = sorted(self._runs)
            self._order_stale = False
        return self._order

    def list(self) -> list[dict]:
        with self._lock:
            if not self._runs:
                return []
            replaced = self._order
            runs = [self._runs[k] for k in self._sorted_ids()]
        del replaced
        return [_copy_record(rec) for rec in runs]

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
        if type(limit) is not int or limit < -1:  # below -1 the slice would count from the end: nearly every run
            raise ValueError("limit")
        with self._lock:
            if after is not None and after not in self._runs:
                return False, []
            replaced = self._order
            keys = self._sorted_ids()
            if after is None:
                start = 0
            elif self._order_exact_str and type(after) is str:
                start = bisect_right(keys, after)
            else:  # an id or a cursor that may order itself its own way: only equality finds its place
                start = keys.index(after) + 1
            runs = [self._runs[k] for k in keys[start:start + limit + 1]]
        del replaced
        return True, [copy.deepcopy(_PageRow(rec)) for rec in runs]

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
            return self._commit(record)
        self._commit(record, store=False)
        self.commit_gate({"op": "put", "run_id": record["run_id"], "generation": record.get("generation")})
        return self._commit(record)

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
        if not isinstance(member_id, str) or not member_id or not _is_pid(pid):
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
        """Drop members whose process is gone (``is_alive`` answered exactly False), and index ids that name no run.

        A reaped member bumps that run's generation and clears a stop attestation, so an in-flight
        stop has to be proved again. Reaping does not itself record ``stopped``, and a run already
        stopped keeps its proof: without it the row could not be updated, or loaded again.
        """
        reaped: list[dict] = []
        with self._lock:
            snapshot = list(self._runs.items())
        for run_id, rec in snapshot:
            live, dead = [], []
            for member in rec.get("members") or []:
                (live if is_alive(member["pid"]) is not False else dead).append(member)
            if not dead:
                continue
            with self._lock:
                if self._runs.get(run_id) is not rec:
                    continue
                updated = copy.deepcopy(rec)
                updated["members"] = live
                updated["generation"] = rec["generation"] + 1
                if rec.get("state") != "stopped":
                    updated["stop_attestation"] = None
                self._store(updated)
                reaped.extend({"run_id": run_id, "member_id": member["member_id"], "pid": member["pid"]}
                              for member in dead)
        with self._lock:
            reaped.extend(self._drop_dangling_index())
        return reaped

    def _commit(self, record: dict, *, store: bool = True) -> dict:
        """One checked write. The record is copied once, before any check: a caller that changes its dict meanwhile
        cannot have one state checked and another stored. Liveness is asked for between two holds of the lock;
        an answer counts only while the stored record it was asked for is still the current one."""
        record = _copy_record(record)
        _check_run_id(record)
        proved: tuple[dict, str | None] | None = None
        while True:
            with self._lock:
                try:
                    return self._commit_locked(record, proved, store=store)
                except _ProofNeeded as exc:
                    current, members = exc.current, exc.members
            proved = (current, self._member_refusal(members))

    def _commit_locked(self, record: dict, proved: tuple[dict, str | None] | None, *, store: bool = True) -> dict:
        run_id = record["run_id"]
        current = self._runs.get(run_id)
        expected = record.get("generation")
        if current is None:
            if expected is not None and (type(expected) is not int or expected != 0):
                raise StaleGeneration(run_id, expected, None)
            stored = self._apply(None, 0, record, proved)
        else:
            if type(expected) is not int or expected != current["generation"]:
                raise StaleGeneration(run_id, expected if type(expected) is int else None, current["generation"])
            # The generation matches a stopped record. A payload that is not itself stopped is a
            # different state, so the compare fails and the stop stays terminal.
            if current.get("state") == "stopped" and record.get("state") != "stopped":
                raise StaleGeneration(run_id, expected, current["generation"])
            stored = self._apply(current, expected, record, proved)
        if store:
            self._store(stored)
        return _copy_record(stored)

    def _new_marker(self) -> str:
        self._marker += 1
        return f"cg-{self._marker}"

    def _reserve_marker(self, marker: object) -> None:
        """Count past a marker this counter could hand out again: it names one cgroup, never a later one too."""
        if isinstance(marker, str) and marker.startswith("cg-") and len(marker) <= 18:
            number = marker[3:]
            if number.isascii() and number.isdigit():
                self._marker = max(self._marker, int(number))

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
            stored["cgroup_marker"] = supplied if isinstance(supplied, str) and supplied else previous_marker
            self._reserve_marker(stored["cgroup_marker"])
            return
        if isinstance(supplied, str) and supplied and supplied != previous_marker:
            stored["cgroup_marker"] = supplied
            self._reserve_marker(supplied)
            return
        stored["cgroup_marker"] = self._new_marker()

    def _apply(self, current: dict | None, expected: int, record: dict,
               proved: tuple[dict, str | None] | None) -> dict:
        stored = dict(record)  # ``_commit``'s own copy: what it holds is replaced below, never changed in place
        stored.pop("generation", None)
        if current is not None and current.get("state") == "stopped":
            if stored.get("cgroup") != current.get("cgroup"):
                raise StopUnattested(stored["run_id"], "cgroup_changed")
            supplied = stored.get("cgroup_marker")
            if supplied not in (None, current.get("cgroup_marker")):
                raise StopUnattested(stored["run_id"], "cgroup_changed")
            attestation = current.get("stop_attestation")
            if (not _attests(attestation, current)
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
                stored["stop_attestation"] = {**attestation, "cgroup_marker": stored.get("cgroup_marker")}
            if not self._attestation_ok(stored, members, expected):
                raise StopUnattested(stored["run_id"], "cgroup_changed")
            if proved is None or proved[0] is not current:
                raise _ProofNeeded(current, members)
            if proved[1] is not None:
                raise StopUnattested(stored["run_id"], proved[1])
            stored["members"] = []  # proved gone; a stopped run does not keep member rows
        else:
            stored["members"] = members
            stored["stop_attestation"] = None
        stored["generation"] = expected + 1
        return stored

    def _attestation_ok(self, record: dict, members: list[dict], expected: int) -> bool:
        """Whether the record's attestation covers this generation, cgroup and member set. Not their liveness."""
        attestation, cgroup = record.get("stop_attestation"), record.get("cgroup")
        if not _attests(attestation, record) or not isinstance(cgroup, str) or not cgroup:
            return False
        if expected < 1 or type(attestation.get("generation")) is not int or attestation["generation"] != expected:
            return False
        if attestation.get("cgroup_marker") != record.get("cgroup_marker"):
            return False
        ids = attestation.get("member_ids")
        return type(ids) is list and ids == sorted(member["member_id"] for member in members)

    def _member_refusal(self, members: list[dict]) -> str | None:
        """None when every member's process is shown to be gone, else the pending reason.

        A process-table ``Exception`` is not that proof. ``put`` and ``_load_record`` then
        refuse with ``StopUnattested`` instead of letting that exception leave. The reason
        is ``member_alive``, or ``cleanup_error:<type>`` when the table raised. An
        interruption still propagates.
        """
        for member in members:
            try:
                alive = self.process_alive(member.get("pid"))
            except Exception as err:
                return f"cleanup_error:{type(err).__name__}"
            if alive:
                return "member_alive"
        return None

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
                    return copy.deepcopy(current)
                raise JoinRefused(run_id, "member_id")
        if not store:
            return copy.deepcopy(current)
        updated = copy.deepcopy(current)
        updated["members"] = sorted([*members, {"member_id": member_id, "pid": pid}],
                                    key=lambda item: item["member_id"])
        updated["generation"] = expected_generation + 1
        updated["stop_attestation"] = None
        self._store(updated)
        return copy.deepcopy(updated)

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


def _is_pid(pid: object) -> bool:
    return type(pid) is int and 0 < pid <= _PID_MAX


def _check_run_id(record: dict) -> None:
    """One id that is not a str cannot be ordered with the others, and every later listing would raise. The words a
    stop is decided by are exact text: a ``str`` subclass could compare as one state or cgroup and be written out as
    another, so a run read as stopped with no proof, or a stopped one as running."""
    if not isinstance(record["run_id"], str):
        raise ValueError("run_id")
    state = record.get("state")
    if state is not None and type(state) is not str:
        raise ValueError("state")
    for name in ("cgroup", "cgroup_marker"):
        if not _plain_text(record.get(name)):
            raise ValueError(name)


def _plain_text(value: object) -> bool:
    """False for a ``str`` subclass, which may compare equal to any text."""
    return type(value) is str or not isinstance(value, str)


def _attests(attestation: object, record: dict) -> bool:
    """An attestation whose proof is one of ``ATTESTED_PROOFS`` (exactly a str) and which names the record's cgroup."""
    return (isinstance(attestation, dict) and type(attestation.get("proof")) is str
            and attestation["proof"] in ATTESTED_PROOFS and _plain_text(attestation.get("cgroup"))
            and _plain_text(attestation.get("cgroup_marker")) and attestation.get("cgroup") == record.get("cgroup"))


def _check_pids(record: dict) -> None:
    """Every member has a named id and a pid; one stored without either could never be stopped or updated again."""
    members = record.get("members") or []
    if not isinstance(members, (list, tuple)):
        raise JoinRefused(record["run_id"], "member")
    for member in members:
        if (not isinstance(member, dict) or not _is_pid(member.get("pid"))
                or not isinstance(member.get("member_id"), str) or not member["member_id"]):
            raise JoinRefused(record["run_id"], "member")


def _member(member: dict) -> dict:
    return {"member_id": member["member_id"], "pid": member["pid"]}


def _start_index_key(rec: dict) -> tuple[str, str] | None:
    key = rec.get("start_key")
    tenant = rec.get("tenant")
    if not isinstance(key, dict) or not isinstance(key.get("client_key"), str):
        return None
    if tenant is not None and not isinstance(tenant, str):
        return None  # one that cannot be hashed would raise with the record already half stored; 1 and True are one key
    return (tenant, key["client_key"])
