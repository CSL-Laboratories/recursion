"""Advisory STORM contracts, pre-push Git checks and strict ref updates.

The RSL digest is a fixed-width wire format, independent of Git's object
format. An injected CAS client owns the authenticated etcd transaction.
"""
from __future__ import annotations

import contextvars, hashlib, math, os, posixpath, re, shutil, subprocess, sys, threading, time
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Never

from recursion_core.mesh import (
    E_CACHE_POISON_REFUSED, E_MESH_OFFLINE_EGRESS, E_RSL_FENCE_STALE, E_STORM_MERGE_TREE_CONFLICT, MeshError,
)

RSL_DOMAIN_PREFIX = b"csl.rsl.v1\x00"
_U64_MAX = (1 << 64) - 1
# The wheel bounds one call to a 1 MiB frame of 112-byte rows.
_MAX_NATIVE_RSL_ENTRIES, _MIN_NATIVE_RSL_ENTRIES = 1_048_576 // 112, 16
_IN_REFERENCE = contextvars.ContextVar("_IN_REFERENCE", default=False)
ALLOWED_INVARIANTS = frozenset({"api_stable", "schema_stable", "tests_monotone", "no_new_deps"})
_CONTRACT_FIELDS = frozenset({
    "contract_id", "agent_principal", "base_commit", "paths", "symbols", "invariants", "expires_at_ms",
})
_CONTRACT_PATTERNS = {
    "contract_id": re.compile(r"sc_[0-9a-f]{16}"),
    "agent_principal": re.compile(r"agent:[a-z0-9_.-]{1,64}"),
    "base_commit": re.compile(r"[0-9a-f]{40}"),
}


def probe_storm_engines(which=None) -> dict[str, bool]:
    """Check local availability on demand, without invoking any engine."""
    lookup = shutil.which if which is None else which
    return {name: bool(lookup(name)) for name in ("git", "gittuf", "etcdctl")}


def _emit(sink, event: str, code: str = "", **fields) -> None:
    if sink is not None:
        send = sink if callable(sink) else sink.append
        send({"event": event, "code": code, "ok": not code, **fields})


def _check_offline(egress_guard, sink, event: str) -> None:
    if egress_guard is None: return
    try:
        if not egress_guard(): return
    except Exception:
        # An unavailable monitor cannot certify an offline verification.
        pass
    _emit(sink, event, E_MESH_OFFLINE_EGRESS)
    raise MeshError(E_MESH_OFFLINE_EGRESS)


@dataclass(frozen=True)
class RslEntry:
    seq: int
    epoch: int
    ref_name_hash: bytes
    target_oid: bytes
    prev_digest: bytes


def rsl_entry_digest(entry: RslEntry) -> bytes:
    """Hash the Rust RSL v1 preimage. Genesis rules belong to the chain."""
    if not isinstance(entry, RslEntry): raise ValueError("invalid RSL entry")
    if any(type(v) is not int or not 0 <= v <= _U64_MAX for v in (entry.seq, entry.epoch)):
        raise ValueError("RSL counters must be unsigned 64-bit integers")
    if any(type(v) is not bytes or len(v) != 32 for v in (entry.ref_name_hash, entry.target_oid, entry.prev_digest)):
        raise ValueError("RSL hashes must be 32 bytes")
    return hashlib.sha256(
        RSL_DOMAIN_PREFIX + entry.seq.to_bytes(8, "big") + entry.epoch.to_bytes(8, "big")
        + entry.ref_name_hash + entry.target_oid + entry.prev_digest).digest()


_ORIG_SHA256, _ORIG_DIGEST = hashlib.sha256, rsl_entry_digest


def _in_reference() -> bool:
    # The shadow oracle sets the flag in two_store_sync. Never import that module here.
    # Another thread may still be importing it, so the flag itself can be missing.
    flag = getattr(sys.modules.get("recursion_core.mesh.two_store_sync"), "_REFERENCE_ONLY", None)
    return _IN_REFERENCE.get() or (flag is not None and flag.get())


def _native_switch() -> str: return os.environ.get("RECURSION_NATIVE", "").strip()


def _native_rsl_op(name: str, entries: tuple):
    """Resolve one admitted export, or None for the Python path. Admission faults propagate."""
    if (_in_reference() or _native_switch() == "0" or not all([isinstance(e, RslEntry) for e in entries])
            or hashlib.sha256 is not _ORIG_SHA256 or rsl_entry_digest is not _ORIG_DIGEST): return None
    from recursion_core.plugin_security import _native_dispatch as nd
    raw, mode = nd._raw_and_mode()
    op = nd._native_or_none(name, mode, raw)
    return None if op is nd._PURE[name] else op


# The wheel borrows an exact tuple, but copies a list.
def _rsl_rows(entries): return tuple([(e.seq, e.epoch, e.ref_name_hash, e.target_oid, e.prev_digest) for e in entries])


def _run_native(op, rows, sink, verify, *args) -> bytes:
    """On a stale refusal, let the Python reference supply the exact detail and event."""
    try: return op(*rows)
    except (RuntimeError, ValueError) as exc:
        if getattr(exc, "code", None) != E_RSL_FENCE_STALE: raise
    token = _IN_REFERENCE.set(True)
    try: verify(*args, plane_b_sink=sink)
    finally: _IN_REFERENCE.reset(token)
    _stale(sink, "native stale refusal")


def _stale(sink, detail: str) -> Never:
    _emit(sink, "rsl_fence", E_RSL_FENCE_STALE)
    raise MeshError(E_RSL_FENCE_STALE, detail)


def _genesis_digest(entry: RslEntry, sink) -> bytes:
    try: digest = rsl_entry_digest(entry)
    except ValueError: _stale(sink, "invalid genesis fields")
    if entry.seq != 1 or entry.prev_digest != bytes(32): _stale(sink, "invalid genesis link")
    return digest


def _rsl_step(prev: RslEntry, nxt: RslEntry, previous: bytes, sink) -> bytes:
    try: digest = rsl_entry_digest(nxt)
    except ValueError: _stale(sink, "invalid entry fields")
    if prev.seq in (0, _U64_MAX) or nxt.seq != prev.seq + 1: _stale(sink, "sequence discontinuity")
    if nxt.epoch < prev.epoch: _stale(sink, "epoch rollback")
    if nxt.ref_name_hash != prev.ref_name_hash or nxt.prev_digest != previous:
        _stale(sink, "ref or predecessor mismatch")
    return digest


def rsl_fence_check(prev: RslEntry, nxt: RslEntry, *, plane_b_sink=None) -> bytes:
    """Validate both wire entries and the monotonic link between them."""
    # Dispatch alone costs more than hashing one link, so auto mode stays in Python.
    if ((_native_switch() == "1" or os.environ.get("RECURSION_NATIVE_SHADOW") == "1")
            and (op := _native_rsl_op("rsl_fence_check", (prev, nxt))) is not None):
        return _run_native(op, _rsl_rows((prev, nxt)), plane_b_sink, rsl_fence_check, prev, nxt)
    try: previous = rsl_entry_digest(prev)
    except ValueError: _stale(plane_b_sink, "invalid entry fields")
    return _rsl_step(prev, nxt, previous, plane_b_sink)


def verify_rsl_chain_offline(entries: Sequence[RslEntry], *, egress_guard=None, plane_b_sink=None) -> bytes:
    _check_offline(egress_guard, plane_b_sink, "rsl_verify")
    if type(entries) in (list, tuple):
        # Size and judge one snapshot, because another thread may resize the list.
        entries = tuple(entries)
        if ((0 if _native_switch() == "1" else _MIN_NATIVE_RSL_ENTRIES) <= len(entries) <= _MAX_NATIVE_RSL_ENTRIES
                and (op := _native_rsl_op("rsl_verify_chain", entries)) is not None):
            return _run_native(op, (_rsl_rows(entries),), plane_b_sink, verify_rsl_chain_offline, entries)
    it = iter(entries)
    first = next(it, None)
    if first is None: _stale(plane_b_sink, "missing genesis")
    prev, digest = first, _genesis_digest(first, plane_b_sink)
    for nxt in it:
        prev, digest = nxt, _rsl_step(prev, nxt, digest, plane_b_sink)
    return digest


def validate_storm_contract(doc: Mapping[str, object]) -> dict[str, object]:
    """Validate storm-contract.v1 and take a private copy of its arrays."""
    if not isinstance(doc, Mapping) or set(doc) != _CONTRACT_FIELDS:
        raise ValueError("unexpected STORM contract fields")
    result = dict(doc)
    for name, pattern in _CONTRACT_PATTERNS.items():
        value = result[name]
        if type(value) is not str or not pattern.fullmatch(value):
            raise ValueError("invalid contract identifier, principal or base")
    expiry = result["expires_at_ms"]
    if type(expiry) is not int or not 1 <= expiry <= 9007199254740991: raise ValueError("invalid contract expiry")
    for name, minimum, maximum, width in (("paths", 1, 64, 512), ("symbols", 0, 128, 256)):
        items = result[name]
        if type(items) is not list or not minimum <= len(items) <= maximum: raise ValueError("invalid contract array")
        if not all(type(item) is str and 1 <= len(item) <= width for item in items):
            raise ValueError("invalid contract member")
        result[name] = items.copy()
    invariants = result["invariants"]
    if (type(invariants) is not list or len(invariants) > 16
            or not all(type(item) is str and item in ALLOWED_INVARIANTS for item in invariants)
            or len(set(invariants)) != len(invariants)):
        raise ValueError("unknown or duplicate invariant")
    result["invariants"] = invariants.copy()
    return result


_OID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def _merge_tree_result(result) -> str | None:
    """Accept a CompletedProcess or (exit status, output[, diagnostics])."""
    if isinstance(result, tuple):
        if len(result) not in (2, 3): return None
        status, out = result[:2]
        diagnostics = result[2] if len(result) == 3 else ""
    else:
        if getattr(result, "conflict", False) or getattr(result, "conflicts", False): return None
        status, out = result.returncode, result.stdout
        diagnostics = getattr(result, "stderr", "")
    if type(status) is not int or status != 0 or diagnostics is True: return None
    if isinstance(out, bytes): out = out.decode("utf-8", "replace")
    if not isinstance(out, str) or not out.strip(): return None
    if "CONFLICT" in out.upper() or "CONFLICT" in str(diagnostics).upper(): return None
    tree = out.removesuffix("\n").removesuffix("\r")
    return tree if _OID.fullmatch(tree) else None


def _norm_path(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/")).lstrip("/") or "/"


class StormCoordinator:
    """Report overlaps at write time and refuse conflicting merges before push."""

    def __init__(self):
        self._active = {}
        self._lock = threading.Lock()

    def acquire_hard_lock(self, *args, **kwargs):
        raise ValueError("STORM contracts are advisory")

    def declare_contract(
        self, contract: Mapping[str, object], *, now_ms: int | None = None, plane_b_sink=None,
    ) -> dict[str, object]:
        doc = validate_storm_contract(contract)
        if now_ms is not None and not (type(now_ms) is int or (type(now_ms) is float and math.isfinite(now_ms))):
            raise ValueError("invalid now_ms")
        principal, contract_id = doc["agent_principal"], doc["contract_id"]
        paths, symbols = {_norm_path(p) for p in doc["paths"]}, set(doc["symbols"])
        hits, shared_paths, shared_symbols = set(), set(), set()
        with self._lock:
            now = time.time_ns() // 1_000_000 if now_ms is None else now_ms
            if doc["expires_at_ms"] <= now:
                return {"accepted": False, "expired": True, "overlap": False, "conflict_overlap_decision": None}
            for key, other in list(self._active.items()):
                if other["expires_at_ms"] <= now:
                    del self._active[key]
                    continue
                if other["agent_principal"] == principal:
                    continue
                common_paths = paths.intersection(_norm_path(p) for p in other["paths"])
                common_symbols = symbols.intersection(other["symbols"])
                if common_paths or common_symbols:
                    hits.add(other["contract_id"])
                    shared_paths.update(common_paths)
                    shared_symbols.update(common_symbols)
            self._active[principal, contract_id] = doc

        decision = None
        if hits:
            decision = {
                "schema": "csl.conflict-overlap-decision/v1",
                "contract_id": contract_id,
                "overlapping_contracts": sorted(hits),
                "overlapping_paths": sorted(shared_paths),
                "overlapping_symbols": sorted(shared_symbols),
                "overlay": os.environ.get("WAVE3B_CONTRACT_OVERLAY") == "1",
            }
            _emit(plane_b_sink, "storm_overlap", conflict_overlap_decision=decision)
        return {"accepted": True, "overlap": bool(hits), "conflict_overlap_decision": decision}

    def preflight_merge_tree(
        self, base_oid: str, target_oid: str, head_oid: str, *, merge_tree_runner=None,
        plane_b_sink=None, timeout_s: float = 30.0,
    ) -> str:
        """An injected runner takes the three OIDs and returns the Git result."""
        try:
            if any(type(oid) is not str or not _OID.fullmatch(oid) for oid in (base_oid, target_oid, head_oid)):
                raise ValueError("invalid Git object id")
            if merge_tree_runner is None:
                result = subprocess.run(
                    ["git", "merge-tree", "--write-tree", f"--merge-base={base_oid}", "--", target_oid, head_oid],
                    timeout=timeout_s, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
                )
            else:
                result = merge_tree_runner(base_oid, target_oid, head_oid)
            tree = _merge_tree_result(result)
            if tree is not None:
                return tree
        except (OSError, subprocess.SubprocessError, ValueError, TypeError, AttributeError):
            pass
        _emit(plane_b_sink, "storm_merge_tree", E_STORM_MERGE_TREE_CONFLICT)
        raise MeshError(E_STORM_MERGE_TREE_CONFLICT, "merge-tree preflight failed")


class InMemoryEtcdCas:
    """A single transaction compares mod_revision and returns the new store revision."""

    def __init__(self, *, mtls_verified: bool = True):
        self.mtls_verified = mtls_verified
        self._lock = threading.Lock()
        self._revision = 0
        self._refs = {}

    def read(self, ref_key: str) -> tuple[int, bytes | None]:
        with self._lock:
            return self._refs.get(ref_key, (0, None))

    def mod_revision(self, ref_key: str) -> int:
        return self.read(ref_key)[0]

    def compare_and_swap(self, ref_key: str, seen_rev: int, value: bytes,
                         expected_prev_value: bytes | None = None) -> int | bool:
        with self._lock:
            if self.mtls_verified is not True or type(seen_rev) is not int or type(ref_key) is not str:
                return False
            current = self._refs.get(ref_key)
            if current is None:
                if seen_rev != 0 or expected_prev_value is not None:
                    return False
            elif current != (seen_rev, expected_prev_value):
                return False
            self._revision += 1
            self._refs[ref_key] = (self._revision, value)
            return self._revision


def _ref_hash(ref_key: str) -> bytes:
    if type(ref_key) is not str or not ref_key:
        _stale(None, "invalid ref key")
    try:
        return hashlib.sha256(ref_key.encode("utf-8")).digest()
    except UnicodeError:
        _stale(None, "invalid ref encoding")


class RslRefFence:
    """Serialize validation, CAS and append for one ref's local RSL mirror."""

    def __init__(self, cas_store, rsl_entries: Sequence[RslEntry] | None = None, plane_b_sink=None,
                 ref_key: str | None = None):
        self.cas_store, self.plane_b_sink = cas_store, plane_b_sink
        self._lock, self._in_flight = threading.Lock(), False
        self._rsl_entries: list[RslEntry] = [] if rsl_entries is None else list(rsl_entries)
        self._bound_ref_key, self._sink_errors = ref_key, deque(maxlen=64)
        if self._rsl_entries:
            verify_rsl_chain_offline(self._rsl_entries)
        if ref_key is not None:
            expected = _ref_hash(ref_key)
            if self._rsl_entries and self._rsl_entries[-1].ref_name_hash != expected:
                _stale(None, "wrong initial ref")

    @property
    def rsl_entries(self) -> tuple[RslEntry, ...]:
        with self._lock:
            return tuple(self._rsl_entries)

    @property
    def sink_errors(self) -> tuple[tuple[str, Exception], ...]:
        with self._lock:
            return tuple(self._sink_errors)

    def append_ref_update(
        self, ref_key: str, seen_rev: int, next_entry: RslEntry, *, mtls_verified: bool = True,
    ) -> tuple[int, bytes]:
        try:
            with self._lock:
                if self._in_flight:
                    _stale(None, "append in flight")
                self._in_flight = True
                bound, last = self._bound_ref_key, (self._rsl_entries[-1] if self._rsl_entries else None)
            try:
                if mtls_verified is not True or getattr(self.cas_store, "mtls_verified", True) is not True:
                    _stale(None, "unverified transport")
                if type(seen_rev) is not int or seen_rev < 0 or type(ref_key) is not str:
                    _stale(None, "invalid revision or ref")
                if bound is not None and ref_key != bound:
                    _stale(None, "ref changed")
                if last is not None:
                    previous = rsl_entry_digest(last)
                    digest = _rsl_step(last, next_entry, previous, None)
                else:
                    previous, digest = None, _genesis_digest(next_entry, None)
                if _ref_hash(ref_key) != next_entry.ref_name_hash:
                    _stale(None, "wrong ref hash")
                read = getattr(self.cas_store, "read", None)
                if callable(read) and read(ref_key) != (seen_rev, previous):
                    _stale(None, "stored predecessor mismatch")
                revision = self.cas_store.compare_and_swap(ref_key, seen_rev, digest, expected_prev_value=previous)
                # Boolean-only stores use consecutive per-key revisions.
                if revision is True:
                    revision = seen_rev + 1
                if type(revision) is not int or revision <= seen_rev:
                    _stale(None, "stale CAS revision")
                with self._lock:
                    self._bound_ref_key = ref_key
                    self._rsl_entries.append(next_entry)
            finally:
                with self._lock:
                    self._in_flight = False
        except MeshError as exc:
            _emit(self.plane_b_sink, "rsl_append", exc.code)
            raise
        try:
            _emit(self.plane_b_sink, "rsl_append", seq=next_entry.seq, revision=revision, digest=digest.hex())
        except Exception as exc:
            with self._lock:
                self._sink_errors.append(("rsl_append", exc))
        return revision, digest


class ActionCacheStore:
    """All refs can read. Only the trusted build can publish immutable bytes."""

    TRUSTED_WRITER_REF = "trusted-main"

    def __init__(self):
        self._values = {}
        self._lock = threading.Lock()

    def put(self, key: str, value: bytes, *, caller_ref: str, plane_b_sink=None) -> None:
        if type(caller_ref) is not str or caller_ref != self.TRUSTED_WRITER_REF:
            _emit(plane_b_sink, "action_cache_put", E_CACHE_POISON_REFUSED)
            raise MeshError(E_CACHE_POISON_REFUSED, "untrusted cache writer")
        if type(value) is not bytes:
            raise ValueError("cache content must be bytes")
        with self._lock:
            self._values[key] = value
        _emit(plane_b_sink, "action_cache_put", sha256=hashlib.sha256(value).hexdigest())

    def get(self, key: str, *, caller_ref: str) -> bytes | None:
        with self._lock:
            return self._values.get(key)
