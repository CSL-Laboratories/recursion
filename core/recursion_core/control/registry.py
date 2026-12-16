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
from collections.abc import Callable
from typing import Protocol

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


class RegistryFailed(OSError):
    """A durable registry's memory may no longer mirror its file (D45 A.3 poison): every write and every wait on an
    in-flight write refuses, and the daemon restarts, which reloads memory from the file."""


class PersistOutcomeUnknown(OSError):
    """A durable write may or may not have reached the file. The registry is poisoned, never unreserved."""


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

    def acquire(self, owner: str, keys: list[str]) -> None:
        if not isinstance(owner, str) or not owner:
            raise ValueError("owner")
        ordered = sorted(set(keys))
        if not ordered:
            return
        with self._cv:
            held = [key for key, who in self._owner.items() if who == owner]
            fresh = [key for key in ordered if self._owner.get(key) != owner]
            if held and fresh and min(fresh) < max(held):
                raise LockOrderError(min(fresh), max(held))
            while any(self._owner.get(key) not in (None, owner) for key in ordered):
                self._cv.wait()
            for key in ordered:
                if self._owner.get(key) == owner:
                    self._count[key] += 1
                else:
                    self._owner[key] = owner
                    self._count[key] = 1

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
                    del self._owner[key]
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
            copied[key] = _plain_copy(item, depth + 1, seen)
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
    # D45 A.3: True on a registry whose ``_persist`` makes a write durable. Such a registry stages a write under
    # ``_lock``, persists it with ``_lock`` released and then installs it, so no durable I/O runs under ``_lock``;
    # every other registry runs the bodies below as they are.
    _persists = False

    def __init__(self, records: list[dict] | None = None, *,
                 processes: Callable[[int], bool] | None = None) -> None:
        self._lock = threading.Lock()
        self.locks = OwnerLockTable()
        self._processes = processes
        self._marker = 0
        self._member_refusal: str | None = None
        self.commit_gate: Callable[[dict], None] | None = None
        self._runs: dict[str, dict] = {}
        self._starts: dict[tuple[str, str], list[str]] = {}  # (tenant, client_key) -> run ids, first seen first
        for raw in records or []:
            rec = copy.deepcopy(raw)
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
        if not isinstance(proof_gen, int) or not isinstance(record_gen, int) or proof_gen > record_gen:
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
            if not isinstance(member, dict) or member.get("member_id") not in proved:
                raise StopUnattested(run_id, "cgroup_changed")
            checked.append(member)
        if not self._members_proved_gone(checked):
            raise StopUnattested(run_id, self._member_refusal or "cgroup_changed")

    def process_alive(self, pid: int | None) -> bool:
        """True when ``pid`` is a member we cannot show is gone."""
        if pid is None:
            return False
        if self._processes is None:
            return True
        return bool(self._processes(pid))

    def _store(self, rec: dict) -> None:
        old = self._runs.get(rec["run_id"])
        old_key = _start_index_key(old) if old is not None else None
        new_key = _start_index_key(rec)
        if old_key is not None and old_key != new_key:
            self._unlink_start(old_key, rec["run_id"])
        self._runs[rec["run_id"]] = rec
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

    def list(self) -> list[dict]:
        with self._lock:
            return [copy.deepcopy(self._runs[k]) for k in sorted(self._runs)]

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
        with self._lock:
            if after is not None and after not in self._runs:
                return False, []
            keys = sorted(self._runs)
            start = 0 if after is None else keys.index(after) + 1
            return True, [copy.deepcopy(self._runs[k]) for k in keys[start:start + limit + 1]]

    def put(self, record: dict) -> dict:
        """Insert a new run, or replace one when ``(generation, state)`` is still current.

        An update that omits ``generation``, carries an older one, or would leave ``stopped``,
        raises ``StaleGeneration`` and leaves the stored record unchanged. A transition to
        ``stopped`` raises ``StopUnattested`` unless the attestation names this generation, the
        cgroup path and its marker, and every current member is gone. An ``Exception`` from the
        process table is not proof a member is gone, on ``put`` or when a stopped snapshot is
        loaded. Returns the stored copy.
        """
        if self._persists:
            return self._put_durable(record)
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
        rec = copy.deepcopy(record)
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
        if not isinstance(member_id, str) or not member_id or not isinstance(pid, int):
            raise JoinRefused(run_id, "member")
        if self._persists:
            return self._join_durable(run_id, expected_generation, member_id, pid)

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
        if self._persists:
            return self._reap_durable(is_alive)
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
                updated = copy.deepcopy(rec)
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
        if current is None:
            if record.get("generation") not in (None, 0):
                raise StaleGeneration(run_id, record.get("generation"), None)
            stored = self._apply(None, 0, record)
        else:
            expected = record.get("generation", None)
            if not isinstance(expected, int) or expected != current["generation"]:
                raise StaleGeneration(run_id, expected if isinstance(expected, int) else None, current["generation"])
            # The generation matches a stopped record. A payload that is not itself stopped is a
            # different state, so the compare fails and the stop stays terminal.
            if current.get("state") == "stopped" and record.get("state") != "stopped":
                raise StaleGeneration(run_id, expected, current["generation"])
            stored = self._apply(current, expected, record)
        if store:
            self._store(stored)
        return copy.deepcopy(stored)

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
        stored = copy.deepcopy(record)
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
            stored["stop_attestation"] = copy.deepcopy(attestation)
            stored["members"] = []
            stored["generation"] = expected + 1
            return stored
        self._bind_cgroup(current, stored)
        if current is None:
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
        if attestation.get("generation") != expected or attestation.get("cgroup") != record.get("cgroup"):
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
        if current["generation"] != expected_generation:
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
        if self._persists:
            return self._find_start_durable(tenant, client_key)
        with self._lock:
            ids = self._starts.get((tenant, client_key))
            if not ids:
                return None
            for run_id in ids:  # a dangling index id is skipped; reap_orphans drops it
                rec = self._runs.get(run_id)
                if rec is not None:
                    return copy.deepcopy(rec)
            return None

    # -- durable writes (D45 A.3) ---------------------------------------------------------------------------------
    def _init_reservations(self) -> None:
        """The state of in-flight durable writes. A registry whose ``_persists`` is True calls this at the end of its
        ``__init__`` (the load loop stores straight into memory and needs none)."""
        self._reserved: dict[str, tuple] = {}                   # run_id -> the token of its in-flight write
        self._reserved_starts: dict[tuple[str, str], str] = {}  # (tenant, client_key) -> run_id of an in-flight insert
        self._poisoned = False                                  # memory may no longer mirror the file
        self._settled = threading.Condition(self._lock)         # notified on every install, unreserve and poison

    def _persist(self, record: dict) -> None:
        """Make ``record`` durable, with ``_lock`` released; a registry whose ``_persists`` is True implements it. An
        outcome that may or may not be durable raises ``PersistOutcomeUnknown``; any other exception means not written."""
        raise NotImplementedError

    def _on_poisoned(self) -> None:
        """Called once, under ``_lock``, when memory may no longer mirror the file."""

    def _await_settled_locked(self, *, run_id: str | None = None, start_key: tuple | None = None) -> None:
        """Wait while ``run_id`` or ``start_key`` has a write in flight: writers of one run stay one at a time, as they
        were when each held ``_lock`` for its whole publish. Refuses once poisoned."""
        while True:
            if self._poisoned:
                raise RegistryFailed("registry_failed")
            if run_id is not None and run_id in self._reserved:
                self._settled.wait()
                continue
            if start_key is not None and start_key in self._reserved_starts:
                self._settled.wait()
                continue
            return

    def _reserve_locked(self, staged: dict) -> tuple:
        run_id = staged["run_id"]
        key = _start_index_key(staged) if run_id not in self._runs else None   # a new start reserves its key too
        token = (object(), key)
        self._reserved[run_id] = token
        if key is not None:
            self._reserved_starts[key] = run_id
        return token

    def _unreserve_locked(self, run_id: str, token: tuple) -> None:
        if self._reserved.get(run_id) is token:
            del self._reserved[run_id]
            if token[1] is not None and self._reserved_starts.get(token[1]) == run_id:
                del self._reserved_starts[token[1]]
        self._settled.notify_all()

    def _install_locked(self, run_id: str, token: tuple, staged: dict) -> dict:
        """Dict operations only: the durable record goes into memory (not through ``self._store``, which would persist
        it again), the reservation is dropped and the waiters are woken."""
        if self._reserved.get(run_id) is not token:
            raise RegistryFailed("registry_failed")
        InMemoryRunRegistry._store(self, staged)
        self._unreserve_locked(run_id, token)
        return copy.deepcopy(staged)

    def _poison_locked(self) -> None:
        first = not self._poisoned
        self._poisoned = True
        self._settled.notify_all()
        if first:
            self._on_poisoned()

    def _persist_then_install(self, run_id: str, token: tuple, staged: dict, snapshot: dict | None) -> dict:
        """Persist with ``_lock`` released, then install. A definite failure unreserves (memory as it was, the next
        call retries); a write that persisted and was not installed, or whose outcome is unknown, poisons: unreserving
        then would let a later compare-and-swap against stale memory overwrite a newer durable record."""
        persisted = installed = unknown = False
        try:
            if snapshot is not None and self.commit_gate is not None:
                self.commit_gate(snapshot)                 # the same seam position as the in-memory path
            try:
                self._persist(staged)
            except PersistOutcomeUnknown:
                unknown = True
                raise
            persisted = True
            with self._lock:
                result = self._install_locked(run_id, token, staged)
                installed = True
            return result
        finally:
            if not installed:
                with self._lock:
                    if persisted or unknown:
                        self._poison_locked()
                    else:
                        self._unreserve_locked(run_id, token)

    def _put_durable(self, record: dict) -> dict:
        run_id = record["run_id"]
        with self._lock:
            while True:
                # a new start waits on its (tenant, client_key) as well: a second run of one key never takes the
                # first one's reservation, so find_start waits for the first run instead of answering None early
                start_key = _start_index_key(record) if run_id not in self._runs else None
                self._await_settled_locked(run_id=run_id, start_key=start_key)
                if run_id in self._reserved or (start_key is not None and start_key in self._reserved_starts):
                    continue
                break
            staged = self._commit_locked(record, store=False)   # the compare-and-swap and attestation; a staged copy
            token = self._reserve_locked(staged)
        return self._persist_then_install(run_id, token, staged,
                                          {"op": "put", "run_id": run_id,
                                           "generation": record.get("generation")})

    def _join_durable(self, run_id: str, expected_generation: int, member_id: str, pid: int) -> dict:
        with self._lock:
            self._await_settled_locked(run_id=run_id)
            current = self._join_locked(run_id, expected_generation, member_id, pid, store=False)   # every check
            members = [_member(m) for m in current.get("members") or []]
            if any(member["member_id"] == member_id for member in members):
                return current                              # the same (member_id, pid): nothing is written
            updated = copy.deepcopy(current)
            updated["members"] = sorted([*members, {"member_id": member_id, "pid": pid}],
                                        key=lambda item: item["member_id"])
            updated["generation"] = expected_generation + 1
            updated["stop_attestation"] = None
            token = self._reserve_locked(updated)
        return self._persist_then_install(run_id, token, updated,
                                          {"op": "join", "run_id": run_id, "generation": expected_generation,
                                           "member_id": member_id})

    def _reap_durable(self, is_alive: Callable[[int], bool]) -> list[dict]:
        """``reap_orphans`` for a durable registry: a run with a write in flight is skipped (the next pass reaps it),
        each reap is persisted with ``_lock`` released, and a reap that fails gives back the reservations of the ones
        after it before it raises; the reaps already installed stay, each durable."""
        staged = []
        with self._lock:
            self._await_settled_locked()
            for run_id, rec in list(self._runs.items()):
                if run_id in self._reserved:
                    continue
                live, dead = [], []
                for member in rec.get("members") or []:  # one sample per pid; the receipt is that partition
                    (dead if not is_alive(member["pid"]) else live).append(member)
                if not dead:
                    continue
                updated = copy.deepcopy(rec)
                updated["members"] = live
                updated["generation"] = rec["generation"] + 1
                updated["stop_attestation"] = None
                staged.append((run_id, self._reserve_locked(updated), updated, dead))
            dropped = self._drop_dangling_index()
        reaped: list[dict] = []
        for position, (run_id, token, updated, dead) in enumerate(staged):
            try:
                self._persist_then_install(run_id, token, updated, None)
            except BaseException:
                with self._lock:
                    for later_id, later_token, _updated, _dead in staged[position + 1:]:
                        self._unreserve_locked(later_id, later_token)
                raise
            reaped.extend({"run_id": run_id, "member_id": member["member_id"], "pid": member["pid"]}
                          for member in dead)
        return reaped + dropped

    def _find_start_durable(self, tenant: str, client_key: str) -> dict | None:
        """``find_start`` that waits while a start with this key is persisting: it then answers that run once it is
        installed, or None once it failed, as it did when it queued on ``_lock`` behind the publish."""
        with self._lock:
            self._await_settled_locked(start_key=(tenant, client_key))
            ids = self._starts.get((tenant, client_key))
            if not ids:
                return None
            for run_id in ids:  # a dangling index id is skipped; reap_orphans drops it
                rec = self._runs.get(run_id)
                if rec is not None:
                    return copy.deepcopy(rec)
            return None


def _member(member: dict) -> dict:
    return {"member_id": member["member_id"], "pid": member["pid"]}


def _start_index_key(rec: dict) -> tuple[str, str] | None:
    key = rec.get("start_key")
    if not isinstance(key, dict) or not isinstance(key.get("client_key"), str):
        return None
    return (rec.get("tenant"), key["client_key"])
