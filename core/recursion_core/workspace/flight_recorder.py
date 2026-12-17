"""Causal flight recorder over CoW VFS overlays and TBW1 turn logs.

Captures lazy O(|ReadSet| + |WriteSet|) pre/post boundary state from immutable
``vfs.overlay`` heads alongside explicit ambient boundaries (permissions,
feature flags, environment, and target constraints). In-flight and recent runs
stay inside a bounded RAM ring buffer; only stratified promoted runs (100%
failures, 100% fail-to-recover runs, and a deterministic 5%-10% hash sample of
hard passing runs) spill to a local TBW1 ``TurnLog`` subject to a strict
per-day SSD write budget (< 0.01 DWPD). Tool outputs and nested subagent spans
are stored with zero truncation via TBW1 SHA-256 side-blob deduplication.

Python standard library only; zero external network calls (local ZDR boundary).
"""

from __future__ import annotations

import base64
import collections
import hashlib
import json
import re
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Callable, NamedTuple

from recursion_core.events import hooks as events_hooks
from recursion_core.events.turnlog import TurnLog
from recursion_core.vfs import names as vfs_names
from recursion_core.vfs import ops as vfs_ops
from recursion_core.vfs.capture import BlobRef, make_blob
from recursion_core.vfs.overlay import Branch, Head, Mount, View

__all__ = [
    "AmbientBoundary", "BUNDLE_SCHEMA", "BoundarySnapshot", "CausalFlightRecorder",
    "DEFAULT_MAX_DWPD", "DEFAULT_MAX_RAM_BYTES", "DEFAULT_SSD_CAPACITY_BYTES",
    "FlightBundle", "MAX_ALLOWED_DWPD", "PromotionPolicy", "PromotionReceipt",
    "RecordedSession", "RecorderStats", "ToolStep", "export_zdr_bundle",
    "load_persisted_steps", "sanitize_turn_id",
]

BUNDLE_SCHEMA = "causal_flight_bundle.v1"
DEFAULT_MAX_RAM_BYTES = 32 * 1024 * 1024
DEFAULT_SSD_CAPACITY_BYTES = 512 * 1024 * 1024 * 1024
MAX_ALLOWED_DWPD = 0.01
DEFAULT_MAX_DWPD = 0.005
DEFAULT_MAX_SSD_BYTES_PER_DAY = 256 * 1024 * 1024  # 0.000488 DWPD on 512 GiB SSD
_SAFE_TURN_CHAR = re.compile(r"[^A-Za-z0-9_-]+")
_SECRET_KEY_TOKENS = ("TOKEN", "SECRET", "KEY", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH")
_OUTCOMES = frozenset({"fail", "fail_to_recover", "pass"})


def _canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def sanitize_turn_id(run_id: str, suffix: str) -> str:
    """Build a valid TBW1 turn_id matching ``turn-[A-Za-z0-9_-]{1,59}``."""
    raw = _SAFE_TURN_CHAR.sub("-", f"{run_id}-{suffix}").strip("-") or "step"
    if len(raw) > 59:
        digest = hashlib.sha256(f"{run_id}:{suffix}".encode("utf-8")).hexdigest()[:12]
        raw = f"{raw[:46]}-{digest}"
    return f"turn-{raw}"


def _is_secret_env_key(key: str) -> bool:
    upper = key.upper()
    return any(tok in upper for tok in _SECRET_KEY_TOKENS)


@dataclass(frozen=True)
class AmbientBoundary:
    """Explicit non-filesystem boundary state at run start (permissions, flags, env, constraints)."""

    permissions: tuple[str, ...] = ()
    feature_flags: tuple[tuple[str, bool], ...] = ()
    env_boundary: tuple[tuple[str, str], ...] = ()
    target_constraints: tuple[tuple[str, str], ...] = ()

    @classmethod
    def create(cls, *, permissions=(), feature_flags=None, env_boundary=None, target_constraints=None) -> "AmbientBoundary":
        return cls(
            permissions=tuple(sorted({str(p) for p in permissions})),
            feature_flags=tuple(sorted((str(k), bool(v)) for k, v in (feature_flags or {}).items())),
            env_boundary=tuple(sorted((str(k), str(v)) for k, v in (env_boundary or {}).items())),
            target_constraints=tuple(sorted((str(k), str(v)) for k, v in (target_constraints or {}).items())),
        )

    def flags_dict(self) -> dict[str, bool]:
        return dict(self.feature_flags)

    def env_dict(self) -> dict[str, str]:
        return dict(self.env_boundary)

    def constraints_dict(self) -> dict[str, str]:
        return dict(self.target_constraints)

    def with_updates(self, *, permissions=None, feature_flags=None, env_boundary=None, target_constraints=None) -> "AmbientBoundary":
        new_flags = {**self.flags_dict(), **{str(k): bool(v) for k, v in (feature_flags or {}).items()}}
        new_env = {**self.env_dict(), **{str(k): str(v) for k, v in (env_boundary or {}).items()}}
        new_cons = {**self.constraints_dict(), **{str(k): str(v) for k, v in (target_constraints or {}).items()}}
        return AmbientBoundary.create(
            permissions=self.permissions if permissions is None else permissions,
            feature_flags=new_flags, env_boundary=new_env, target_constraints=new_cons,
        )

    def to_dict(self, *, redact_env_secrets: bool = False) -> dict:
        env_map = {k: ("<redacted>" if (redact_env_secrets and _is_secret_env_key(k)) else v) for k, v in self.env_boundary}
        return {
            "permissions": list(self.permissions), "feature_flags": dict(self.feature_flags),
            "env_boundary": env_map, "target_constraints": dict(self.target_constraints),
        }

    def digest(self) -> str:
        return hashlib.sha256(_canonical_json(self.to_dict(redact_env_secrets=False)).encode("ascii")).hexdigest()


class ToolStep(NamedTuple):
    """One recorded tool or nested subagent step with zero output truncation."""
    step_index: int
    turn_id: str
    tool: str
    path: str | None
    args: dict
    output: str
    exit_code: int = 0
    span_id: str = "span-root"
    parent_span_id: str | None = None
    pre_blob_sha256: str | None = None
    post_blob_sha256: str | None = None

    def to_turn_payload(self, run_id: str) -> dict:
        """Closed TBW1 payload (keys match ``[a-z][a-z0-9_]{0,31}``; large ``output`` becomes a SHA-256 blob)."""
        return {
            "run_id": run_id, "step_index": self.step_index, "tool": self.tool, "path": self.path or "",
            "args_json": _canonical_json(self.args), "output": self.output, "exit_code": self.exit_code,
            "span_id": self.span_id, "parent_span_id": self.parent_span_id or "",
            "pre_sha256": self.pre_blob_sha256 or "", "post_sha256": self.post_blob_sha256 or "",
        }

    def to_dict(self) -> dict:
        out = self._asdict()
        out["args"] = json.loads(_canonical_json(self.args))
        return out


class BoundarySnapshot(NamedTuple):
    """Lazy O(|ReadSet| + |WriteSet|) boundary state for one causal run."""
    pre_state_hash: str
    post_state_hash: str
    pre_generation: int
    post_generation: int
    total_workspace_files: int
    read_set: tuple[str, ...]
    write_set: tuple[str, ...]
    read_pre_values: dict[str, str | None]
    write_pre_values: dict[str, str | None]
    write_post_values: dict[str, str | None]
    content_blobs: dict[str, bytes]

    @property
    def touched_paths(self) -> tuple[str, ...]:
        return tuple(sorted(set(self.read_set) | set(self.write_set)))

    @property
    def captured_blob_bytes(self) -> int:
        return sum(len(data) for data in self.content_blobs.values())

    def modified_paths(self) -> tuple[str, ...]:
        return tuple(sorted(p for p in self.write_set if self.write_pre_values.get(p) != self.write_post_values.get(p)))


@dataclass(frozen=True)
class FlightBundle:
    """Complete causal flight-recorder bundle for one run."""

    schema: str
    run_id: str
    outcome: str
    hard_task: bool
    ambient_boundary: AmbientBoundary
    boundary: BoundarySnapshot
    steps: tuple[ToolStep, ...]
    assistant_claim: str = ""
    cot_trace: str = ""
    t0_mount: Mount | None = field(default=None, repr=False, compare=False)
    t0_head: Head | None = field(default=None, repr=False, compare=False)
    post_head: Head | None = field(default=None, repr=False, compare=False)
    persisted_turn_seqs: tuple[int, ...] = ()

    def approx_ram_bytes(self) -> int:
        steps_bytes = sum(len(s.output.encode("utf-8")) + 256 for s in self.steps)
        prose_bytes = len(self.assistant_claim.encode("utf-8")) + len(self.cot_trace.encode("utf-8"))
        return max(self.boundary.captured_blob_bytes + prose_bytes + steps_bytes, 512)

    def t0_view(self) -> View | None:
        return None if (self.t0_mount is None or self.t0_head is None) else View(self.t0_mount.base, self.t0_head)

    def post_view(self) -> View | None:
        return None if (self.t0_mount is None or self.post_head is None) else View(self.t0_mount.base, self.post_head)

    def with_persisted_seqs(self, seqs: tuple[int, ...]) -> "FlightBundle":
        return replace(self, persisted_turn_seqs=tuple(seqs))


@dataclass(frozen=True)
class PromotionPolicy:
    """Stratified promotion policy: 100% fails, 100% fail-to-recover, 5%-10% hard passes."""

    promote_failed: bool = True
    promote_fail_to_recover: bool = True
    hard_pass_sample_rate: float = 0.08
    salt: str = "recursion.causal_flight.v1"

    def __post_init__(self) -> None:
        r = self.hard_pass_sample_rate
        if not isinstance(r, (int, float)) or isinstance(r, bool) or not 0.0 <= float(r) <= 1.0:
            raise ValueError("hard_pass_sample_rate must be a float in [0.0, 1.0]")

    def sample_bucket(self, run_id: str) -> float:
        return int.from_bytes(hashlib.sha256(f"{self.salt}:{run_id}".encode("utf-8")).digest()[:8], "big") / float(1 << 64)

    def decide(self, bundle: FlightBundle) -> tuple[bool, str]:
        if bundle.outcome == "fail":
            return (True, "failed_run_100pct") if self.promote_failed else (False, "failed_policy_off")
        if bundle.outcome == "fail_to_recover":
            return (True, "fail_to_recover_100pct") if self.promote_fail_to_recover else (False, "recover_policy_off")
        if bundle.hard_task:
            picked = self.sample_bucket(bundle.run_id) < float(self.hard_pass_sample_rate)
            return (True, "hard_pass_sampled") if picked else (False, "hard_pass_not_sampled")
        return False, "trivial_pass_dropped"


class PromotionReceipt(NamedTuple):
    """Result of submitting a completed run to ``CausalFlightRecorder``."""
    run_id: str
    outcome: str
    promoted: bool
    reason: str
    ssd_bytes_written: int
    turn_seqs: tuple[int, ...]
    ram_evicted: int
    zdr_local_only: bool = True


class RecorderStats(NamedTuple):
    """Snapshot of recorder RAM ring, promotion, and SSD write-budget telemetry."""
    ram_entries: int
    ram_bytes_used: int
    max_ram_bytes: int
    ram_evicted_count: int
    trivial_dropped_count: int
    promoted_count: int
    ssd_bytes_written_today: int
    max_ssd_bytes_per_day: int
    ssd_budget_deferred_count: int
    dwpd_ceiling: float
    dwpd_used_today: float


class RecordedSession:
    """Tracing proxy over a ``vfs.overlay.Branch`` capturing lazy O(|ReadSet|+|WriteSet|) state."""

    def __init__(self, recorder: "CausalFlightRecorder", run_id: str, mount: Mount, branch: Branch,
                 *, ambient_boundary: AmbientBoundary | None = None) -> None:
        if type(mount) is not Mount or type(branch) is not Branch or branch.mount is not mount:
            raise TypeError("RecordedSession requires a vfs Mount and one of its Branches")
        self._recorder, self.run_id, self.mount, self.branch = recorder, str(run_id), mount, branch
        self.ambient_boundary = ambient_boundary or AmbientBoundary.create()
        self.t0_head = branch.head
        self._t0_view = View(mount.base, self.t0_head)
        self.pre_state_hash, self.pre_generation = self._t0_view.tree_digest(), self.t0_head.generation
        self._total_workspace_files = sum(1 for _ in self._t0_view.items())
        self._read_set: set[str] = set()
        self._write_set: set[str] = set()
        self._read_pre, self._write_pre, self._content_blobs = {}, {}, {}
        self._steps, self._assistant_claims, self._cot_chunks = [], [], []
        self._had_error = self._finished = False
        self._lock = threading.RLock()

    def _capture_t0_path(self, path: str, target_map: dict[str, str | None]) -> str | None:
        if path in target_map:
            return target_map[path]
        blob = self._t0_view.lookup(path)
        sha = self._capture_blob(blob)
        target_map[path] = sha
        return sha

    def _capture_blob(self, blob: BlobRef | None) -> str | None:
        if blob is None:
            return None
        self._content_blobs.setdefault(blob.sha256, blob.data)
        return blob.sha256

    def _next_step(self, *, tool: str, path: str | None, args: dict, output: str, exit_code: int = 0,
                   span_id: str = "span-root", parent_span_id: str | None = None,
                   pre_sha: str | None = None, post_sha: str | None = None) -> ToolStep:
        idx = len(self._steps) + 1
        if exit_code != 0:
            self._had_error = True
        step = ToolStep(
            step_index=idx, turn_id=sanitize_turn_id(self.run_id, f"s{idx}"), tool=tool, path=path,
            args=json.loads(_canonical_json(args)), output=output, exit_code=exit_code,
            span_id=span_id, parent_span_id=parent_span_id, pre_blob_sha256=pre_sha, post_blob_sha256=post_sha,
        )
        self._steps.append(step)
        return step

    def read_file(self, path: str, *, span_id: str = "span-root", parent_span_id: str | None = None) -> bytes:
        with self._lock:
            canon = vfs_names.canonical(path)
            self._read_set.add(canon)
            pre_sha = self._capture_t0_path(canon, self._read_pre)
            data = vfs_ops.cat(self.branch, canon)
            self._next_step(tool="vfs.cat", path=canon, args={"path": canon}, output=data.decode("utf-8", "replace"),
                            span_id=span_id, parent_span_id=parent_span_id, pre_sha=pre_sha,
                            post_sha=self._capture_blob(make_blob(data)))
            return data

    def list_dir(self, path: str = "/", *, span_id: str = "span-root", parent_span_id: str | None = None) -> tuple:
        with self._lock:
            canon = vfs_names.canonical(path)
            entries = vfs_ops.ls(self.branch, canon)
            self._next_step(tool="vfs.ls", path=canon, args={"path": canon},
                            output=_canonical_json([[n, k] for n, k in entries]),
                            span_id=span_id, parent_span_id=parent_span_id)
            return entries

    def search_files(self, pattern: str, *, prefix: str = "/", span_id: str = "span-root",
                     parent_span_id: str | None = None) -> vfs_ops.SearchResult:
        with self._lock:
            canon_prefix = vfs_names.canonical(prefix)
            result = vfs_ops.search(self.branch, pattern, prefix=canon_prefix)
            for match in result.matches:
                self._read_set.add(match.name)
                self._capture_t0_path(match.name, self._read_pre)
            out = _canonical_json([{"name": m.name, "line": m.line, "text": m.text} for m in result.matches])
            self._next_step(tool="vfs.search", path=canon_prefix, args={"pattern": pattern, "prefix": canon_prefix},
                            output=out, span_id=span_id, parent_span_id=parent_span_id)
            return result

    def _commit_single(self, path: str, raw: bytes | None, *, span_id: str, parent_span_id: str | None) -> int:
        with self._lock:
            canon = vfs_names.canonical(path)
            self._write_set.add(canon)
            pre_sha = self._capture_t0_path(canon, self._write_pre)
            gen = self.branch.commit({canon: raw}, self.branch.generation)
            if raw is None:
                self._next_step(tool="vfs.delete", path=canon, args={"path": canon},
                                output=_canonical_json({"deleted": canon, "generation": gen}),
                                span_id=span_id, parent_span_id=parent_span_id, pre_sha=pre_sha, post_sha=None)
            else:
                post_sha = self._capture_blob(make_blob(raw))
                self._next_step(tool="vfs.write", path=canon,
                                args={"path": canon, "content_utf8": raw.decode("utf-8", "replace")},
                                output=_canonical_json({"written": canon, "bytes": len(raw), "sha256": post_sha, "generation": gen}),
                                span_id=span_id, parent_span_id=parent_span_id, pre_sha=pre_sha, post_sha=post_sha)
            return gen

    def write_file(self, path: str, content: bytes | str, *, span_id: str = "span-root",
                   parent_span_id: str | None = None) -> int:
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        return self._commit_single(path, raw, span_id=span_id, parent_span_id=parent_span_id)

    def delete_file(self, path: str, *, span_id: str = "span-root", parent_span_id: str | None = None) -> int:
        return self._commit_single(path, None, span_id=span_id, parent_span_id=parent_span_id)

    def apply_patch(self, patch_text: str, *, span_id: str = "span-root",
                    parent_span_id: str | None = None) -> vfs_ops.PatchResult:
        with self._lock:
            touched = []
            for old_name, new_name, _hunks in vfs_ops.parse_patch(patch_text):
                target = new_name if new_name is not None else old_name
                if target is not None:
                    touched.append(target)
                    self._read_set.add(target)
                    self._write_set.add(target)
                    self._capture_t0_path(target, self._read_pre)
                    self._capture_t0_path(target, self._write_pre)
            result = vfs_ops.apply_patch(self.branch, patch_text, expected_generation=self.branch.generation)
            post_view = self.branch.view()
            post_shas = {target: self._capture_blob(post_view.lookup(target)) for target in touched}
            primary = touched[0] if len(touched) == 1 else None
            self._next_step(tool="vfs.apply_patch", path=primary, args={"patch": patch_text},
                            output=_canonical_json({"generation": result.generation, "files": list(result.files)}),
                            span_id=span_id, parent_span_id=parent_span_id,
                            pre_sha=self._write_pre.get(primary) if primary else None,
                            post_sha=post_shas.get(primary) if primary else None)
            return result

    def record_tool_output(self, tool: str, output: str, *, path: str | None = None, args: dict | None = None,
                           exit_code: int = 0, span_id: str = "span-root", parent_span_id: str | None = None) -> ToolStep:
        """Record an arbitrary tool or nested subagent span verbatim (zero truncation)."""
        with self._lock:
            canon = vfs_names.canonical(path) if path is not None else None
            return self._next_step(tool=str(tool), path=canon, args=dict(args or {}), output=str(output),
                                   exit_code=int(exit_code), span_id=str(span_id), parent_span_id=parent_span_id)

    def record_cot(self, text: str) -> None:
        with self._lock:
            self._cot_chunks.append(str(text))

    def record_assistant_claim(self, text: str) -> None:
        with self._lock:
            self._assistant_claims.append(str(text))

    def finish(self, *, failed: bool = False, recovered: bool = False, hard_task: bool = False,
               assistant_claim: str = "", cot_trace: str = "") -> tuple[FlightBundle, PromotionReceipt]:
        """Freeze O(|ReadSet|+|WriteSet|) boundary snapshot and commit to recorder."""
        with self._lock:
            if self._finished:
                raise RuntimeError("session already finalized")
            self._finished = True
            post_head = self.branch.head
            post_view = View(self.mount.base, post_head)
            write_post = {p: self._capture_blob(post_view.lookup(p)) for p in sorted(self._write_set)}
            boundary = BoundarySnapshot(
                self.pre_state_hash, post_view.tree_digest(), self.pre_generation, post_head.generation,
                self._total_workspace_files, tuple(sorted(self._read_set)), tuple(sorted(self._write_set)),
                dict(self._read_pre), dict(self._write_pre), write_post, dict(self._content_blobs),
            )
            outcome = "fail" if failed else ("fail_to_recover" if (recovered or self._had_error) else "pass")
            claim = "\n".join([*self._assistant_claims, *([assistant_claim] if assistant_claim else [])])
            cot = "\n".join([*self._cot_chunks, *([cot_trace] if cot_trace else [])])
            bundle = FlightBundle(
                BUNDLE_SCHEMA, self.run_id, outcome, bool(hard_task), self.ambient_boundary, boundary,
                tuple(self._steps), claim, cot, self.mount, self.t0_head, post_head,
            )
        return self._recorder.submit(bundle)


class _RamSlot(NamedTuple):
    bundle: FlightBundle
    approx_bytes: int
    promoted: bool


class CausalFlightRecorder:
    """RAM-staged, SSD-budgeted causal flight recorder backed by TBW1 ``TurnLog``."""

    def __init__(self, *, turnlog_dir=None, turnlog_filename: str = events_hooks.TURNLOG_FILE,
                 inline_threshold: int = 4096, max_ram_bytes: int = DEFAULT_MAX_RAM_BYTES,
                 max_ssd_bytes_per_day: int | None = None, ssd_capacity_bytes: int = DEFAULT_SSD_CAPACITY_BYTES,
                 max_dwpd: float = DEFAULT_MAX_DWPD, policy: PromotionPolicy | None = None,
                 clock: Callable[[], float] | None = None) -> None:
        if not (type(max_ram_bytes) is int and max_ram_bytes >= 512 and type(ssd_capacity_bytes) is int and ssd_capacity_bytes > 0):
            raise ValueError("max_ram_bytes >= 512 and ssd_capacity_bytes > 0 required")
        if max_ssd_bytes_per_day is None:
            if not 0.0 < float(max_dwpd) < MAX_ALLOWED_DWPD:
                raise ValueError("max_dwpd must satisfy 0 < max_dwpd < 0.01")
            max_ssd_bytes_per_day = min(DEFAULT_MAX_SSD_BYTES_PER_DAY, max(1024, int(ssd_capacity_bytes * float(max_dwpd))))
        elif type(max_ssd_bytes_per_day) is not int or max_ssd_bytes_per_day <= 0:
            raise ValueError("max_ssd_bytes_per_day must be a positive int")
        self._lock = threading.RLock()
        self._clock = clock if clock is not None else time.time
        self._policy = policy or PromotionPolicy()
        self._max_ram_bytes, self._max_ssd_bytes_per_day = max_ram_bytes, max_ssd_bytes_per_day
        self._ssd_capacity_bytes = ssd_capacity_bytes
        self._turnlog_dir, self._turnlog_filename, self._inline_threshold = turnlog_dir, turnlog_filename, inline_threshold
        self._turnlog: TurnLog | None = None
        self._ring: collections.deque[_RamSlot] = collections.deque()
        self._ram_bytes_used = self._ram_evicted_count = self._trivial_dropped_count = 0
        self._promoted_count = self._ssd_bytes_written_today = self._ssd_budget_deferred_count = 0
        self._ssd_day_ordinal = self._current_day()
        self._persisted_blobs, self._promoted_receipts, self._stopped = set(), {}, False

    def __enter__(self) -> "CausalFlightRecorder":
        return self

    def __exit__(self, *args) -> None:
        self.shutdown()

    def _current_day(self) -> int:
        return int(self._clock() // 86400)

    def _roll_day_locked(self) -> None:
        today = self._current_day()
        if today != self._ssd_day_ordinal:
            self._ssd_day_ordinal, self._ssd_bytes_written_today = today, 0

    def _ensure_turnlog_locked(self) -> TurnLog | None:
        if self._turnlog is None and self._turnlog_dir is not None:
            self._turnlog = events_hooks.open_turnlog(
                self._turnlog_dir, filename=self._turnlog_filename,
                inline_threshold=self._inline_threshold, clock=self._clock,
            )
        return self._turnlog

    @property
    def turnlog(self) -> TurnLog | None:
        with self._lock:
            return self._turnlog

    def start_session(self, run_id: str, mount: Mount, branch: Branch,
                      *, ambient_boundary: AmbientBoundary | None = None) -> RecordedSession:
        return RecordedSession(self, run_id, mount, branch, ambient_boundary=ambient_boundary)

    def _estimate_tbw1_bytes_locked(self, turns: list[dict]) -> tuple[int, set[str]]:
        total, new_blobs = 0, set()
        for turn in turns:
            payload = turn["payload"]
            inline_bytes = 96 + len(turn["turn_id"]) + len(turn["kind"])
            for key, value in payload.items():
                if isinstance(value, str):
                    encoded = value.encode("utf-8")
                    if len(encoded) >= self._inline_threshold:
                        digest = hashlib.sha256(encoded).hexdigest()
                        if digest not in self._persisted_blobs and digest not in new_blobs:
                            new_blobs.add(digest)
                            total += len(encoded) + 64
                        inline_bytes += len(key) + 96
                        continue
                inline_bytes += len(key) + len(_canonical_json(value))
            total += inline_bytes
        return total, new_blobs

    def _build_turns(self, bundle: FlightBundle) -> list[dict]:
        turns = [{"turn_id": step.turn_id, "kind": "turn", "payload": step.to_turn_payload(bundle.run_id)}
                 for step in bundle.steps]
        turns.append({
            "turn_id": sanitize_turn_id(bundle.run_id, "boundary"),
            "kind": "effect",
            "payload": {
                "run_id": bundle.run_id, "outcome": bundle.outcome, "hard_task": bundle.hard_task,
                "pre_state_hash": bundle.boundary.pre_state_hash, "post_state_hash": bundle.boundary.post_state_hash,
                "ambient_digest": bundle.ambient_boundary.digest(), "read_set": list(bundle.boundary.read_set),
                "write_set": list(bundle.boundary.write_set), "blob_count": len(bundle.boundary.content_blobs),
                "step_count": len(bundle.steps),
            },
        })
        return turns

    def _evict_ram_for_locked(self, incoming_bytes: int) -> int:
        evicted = 0
        while self._ring and self._ram_bytes_used + incoming_bytes > self._max_ram_bytes:
            oldest = self._ring.popleft()
            self._ram_bytes_used = max(0, self._ram_bytes_used - oldest.approx_bytes)
            evicted += 1
            self._ram_evicted_count += 1
            self._trivial_dropped_count += int(not oldest.promoted)
        return evicted

    def submit(self, bundle: FlightBundle) -> tuple[FlightBundle, PromotionReceipt]:
        """Stage bundle in bounded RAM ring and persist only if promoted within SSD budget."""
        if bundle.outcome not in _OUTCOMES:
            raise ValueError(f"unknown outcome: {bundle.outcome!r}")
        with self._lock:
            if self._stopped:
                raise RuntimeError("recorder has been shut down")
            self._roll_day_locked()
            want_promote, reason = self._policy.decide(bundle)
            ssd_written, turn_seqs, promoted = 0, (), False
            if want_promote:
                turns = self._build_turns(bundle)
                est_bytes, new_blobs = self._estimate_tbw1_bytes_locked(turns)
                if self._ssd_bytes_written_today + est_bytes > self._max_ssd_bytes_per_day:
                    self._ssd_budget_deferred_count += 1
                    reason = "ssd_budget_exhausted"
                else:
                    log_handle = self._ensure_turnlog_locked()
                    if log_handle is not None:
                        turn_seqs = tuple(log_handle.append_turns(turns))
                    self._persisted_blobs.update(new_blobs)
                    self._ssd_bytes_written_today += est_bytes
                    ssd_written, promoted = est_bytes, True
                    self._promoted_count += 1
            final_bundle = bundle.with_persisted_seqs(turn_seqs)
            approx = final_bundle.approx_ram_bytes()
            evicted = self._evict_ram_for_locked(approx)
            if approx <= self._max_ram_bytes:
                self._ring.append(_RamSlot(final_bundle, approx, promoted))
                self._ram_bytes_used += approx
            elif not promoted:
                self._ram_evicted_count += 1
                self._trivial_dropped_count += 1
                evicted += 1
            receipt = PromotionReceipt(final_bundle.run_id, final_bundle.outcome, promoted, reason,
                                       ssd_written, turn_seqs, evicted, True)
            if promoted:
                self._promoted_receipts[final_bundle.run_id] = receipt
            return final_bundle, receipt

    def drain_ram(self) -> tuple[int, int]:
        """Self-drain all non-promoted entries from the RAM ring buffer."""
        with self._lock:
            kept = collections.deque(slot for slot in self._ring if slot.promoted)
            dropped = [slot for slot in self._ring if not slot.promoted]
            evicted, freed = len(dropped), sum(slot.approx_bytes for slot in dropped)
            self._ram_evicted_count += evicted
            self._trivial_dropped_count += evicted
            self._ring, self._ram_bytes_used = kept, sum(slot.approx_bytes for slot in kept)
            return evicted, freed

    def recent_bundles(self) -> tuple[FlightBundle, ...]:
        with self._lock:
            return tuple(slot.bundle for slot in self._ring)

    def promoted_receipt(self, run_id: str) -> PromotionReceipt | None:
        with self._lock:
            return self._promoted_receipts.get(run_id)

    def stats(self) -> RecorderStats:
        with self._lock:
            self._roll_day_locked()
            cap = float(self._ssd_capacity_bytes)
            return RecorderStats(
                len(self._ring), self._ram_bytes_used, self._max_ram_bytes, self._ram_evicted_count,
                self._trivial_dropped_count, self._promoted_count, self._ssd_bytes_written_today,
                self._max_ssd_bytes_per_day, self._ssd_budget_deferred_count,
                round(self._max_ssd_bytes_per_day / cap, 9), round(self._ssd_bytes_written_today / cap, 9),
            )

    def shutdown(self) -> None:
        """Flush and release any open TBW1 TurnLog handle cleanly (idempotent)."""
        with self._lock:
            self._stopped = True
            handle, self._turnlog = self._turnlog, None
        if handle is not None:
            handle.close()


def load_persisted_steps(log_handle: TurnLog, turn_seqs: tuple[int, ...]) -> list[dict]:
    """Read back promoted TBW1 turn records with side-blobs restored verbatim."""
    return [log_handle.read_turn(seq) for seq in turn_seqs]


def export_zdr_bundle(bundle: FlightBundle, *, redact_env_secrets: bool = True) -> dict:
    """Build a self-contained local-only ZDR JSON bundle (zero network calls)."""
    b = bundle.boundary
    return {
        "schema": bundle.schema, "zdr_local_only": True, "network_calls": 0,
        "run_id": bundle.run_id, "outcome": bundle.outcome, "hard_task": bundle.hard_task,
        "ambient_boundary": bundle.ambient_boundary.to_dict(redact_env_secrets=redact_env_secrets),
        "ambient_digest": bundle.ambient_boundary.digest(),
        "boundary": {
            "pre_state_hash": b.pre_state_hash, "post_state_hash": b.post_state_hash,
            "pre_generation": b.pre_generation, "post_generation": b.post_generation,
            "total_workspace_files": b.total_workspace_files, "read_set": list(b.read_set),
            "write_set": list(b.write_set), "read_pre_values": dict(b.read_pre_values),
            "write_pre_values": dict(b.write_pre_values), "write_post_values": dict(b.write_post_values),
            "blobs_b64": {sha: base64.b64encode(d).decode("ascii") for sha, d in sorted(b.content_blobs.items())},
        },
        "steps": [step.to_dict() for step in bundle.steps], "persisted_turn_seqs": list(bundle.persisted_turn_seqs),
    }
