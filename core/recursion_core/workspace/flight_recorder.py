"""Causal flight recorder over CoW VFS overlays and TBW1 turn logs.

Captures lazy O(|ReadSet| + |WriteSet|) pre/post boundary state from immutable
``vfs.overlay`` heads alongside explicit ambient boundaries (permissions,
feature flags, environment, and target constraints). All turn bytes (including
``tool_args`` and captured blobs) are accounted live against ``max_ram_bytes``
during active recording as well as in the completed RAM ring buffer. Promoted
runs persist lossless binary-safe blobs, boundary maps, and ambient constraints
to a local TBW1 ``TurnLog`` under a hard < 0.01 DWPD physical-byte ceiling
backed by an atomic UTC-day ledger surviving recorder restarts.

Python standard library only; zero external network calls (local ZDR boundary).
"""

from __future__ import annotations

import collections
import json
import math
import os
import threading
import time
from pathlib import Path
from typing import Callable, NamedTuple

from recursion_core.events import hooks as events_hooks
from recursion_core.events.turnlog import TurnLog
from recursion_core.vfs import names as vfs_names
from recursion_core.vfs import ops as vfs_ops
from recursion_core.vfs.capture import BlobRef, make_blob
from recursion_core.vfs.overlay import Branch, Mount, View
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace._persistence import (
    encode_file_payload as _encode_file_payload,
    export_zdr_bundle,
    sanitize_turn_id,
)
from recursion_core.workspace._types import (
    BUNDLE_SCHEMA, DEFAULT_MAX_DWPD, DEFAULT_MAX_RAM_BYTES, DEFAULT_MAX_SSD_BYTES_PER_DAY,
    DEFAULT_SSD_CAPACITY_BYTES, MAX_ALLOWED_DWPD, AmbientBoundary, BoundarySnapshot,
    FlightBundle, PromotionPolicy, PromotionReceipt, RamBudgetExceeded, RecorderStats, ToolStep,
    canonical_json as _canonical_json,
)

__all__ = [
    "AmbientBoundary", "BUNDLE_SCHEMA", "BoundarySnapshot", "CausalFlightRecorder",
    "DEFAULT_MAX_DWPD", "DEFAULT_MAX_RAM_BYTES", "DEFAULT_SSD_CAPACITY_BYTES",
    "FlightBundle", "MAX_ALLOWED_DWPD", "PromotionPolicy", "PromotionReceipt",
    "RamBudgetExceeded", "RecordedSession", "RecorderStats", "ToolStep",
    "export_zdr_bundle", "load_bundle_from_turnlog", "load_persisted_steps", "sanitize_turn_id",
]

_OUTCOMES = frozenset({"fail", "fail_to_recover", "pass"})


class RecordedSession:
    """Tracing proxy over a ``vfs.overlay.Branch`` with live RAM-budget checks and lossless binary capture."""

    def __init__(self, recorder: "CausalFlightRecorder", run_id: str, mount: Mount, branch: Branch,
                 *, ambient_boundary: AmbientBoundary | None = None) -> None:
        if type(mount) is not Mount or type(branch) is not Branch or branch.mount is not mount:
            raise TypeError("RecordedSession requires a vfs Mount and one of its Branches")
        self._recorder, self.run_id, self.mount, self.branch = recorder, str(run_id), mount, branch
        self._session_key = recorder._next_session_key()
        self.ambient_boundary = ambient_boundary or AmbientBoundary.create()
        self.t0_head = branch.head
        self._t0_view = View(mount.base, self.t0_head)
        self.pre_state_hash, self.pre_generation = self._t0_view.tree_digest(), self.t0_head.generation
        self._total_workspace_files = sum(1 for _ in self._t0_view.items())
        self._read_set: set[str] = set()
        self._write_set: set[str] = set()
        self._read_pre: dict[str, str | None] = {}
        self._write_pre: dict[str, str | None] = {}
        self._content_blobs: dict[str, bytes] = {}
        self._steps: list[ToolStep] = []
        self._assistant_claims: list[str] = []
        self._cot_chunks: list[str] = []
        self._had_error = self._finished = False
        self._live_ram = len(_canonical_json(self.ambient_boundary.to_dict()).encode("utf-8"))
        self._lock = threading.RLock()
        self._recorder._reserve_active_ram(self._session_key, self.run_id, self._live_ram)

    def __enter__(self) -> "RecordedSession":
        return self

    def __exit__(self, *args) -> None:
        if not self._finished:
            self.abort()

    def _check_ram_locked(self, delta_bytes: int) -> None:
        projected = self._live_ram + max(0, delta_bytes)
        self._recorder._reserve_active_ram(self._session_key, self.run_id, projected)
        self._live_ram = projected

    def _new_blobs_bytes_locked(self, blobs: tuple[BlobRef | None, ...]) -> int:
        seen: set[str] = set()
        extra = 0
        for blob in blobs:
            if blob is not None and blob.sha256 not in self._content_blobs and blob.sha256 not in seen:
                seen.add(blob.sha256)
                extra += len(blob.data)
        return extra

    def _store_blob_locked(self, blob: BlobRef | None) -> str | None:
        if blob is None:
            return None
        self._content_blobs.setdefault(blob.sha256, blob.data)
        return blob.sha256

    def _build_step(self, *, tool: str, path: str | None, args: dict, output: str, exit_code: int = 0,
                    span_id: str = "span-root", parent_span_id: str | None = None,
                    pre_sha: str | None = None, post_sha: str | None = None) -> ToolStep:
        idx = len(self._steps) + 1
        return ToolStep(
            idx, sanitize_turn_id(self.run_id, f"s{idx}"), tool, path,
            json.loads(_canonical_json(args)), output, exit_code, span_id, parent_span_id, pre_sha, post_sha,
        )

    def _append_checked_step(self, step: ToolStep, extra_blobs: tuple[BlobRef | None, ...] = ()) -> ToolStep:
        self._check_ram_locked(step.approx_bytes() + self._new_blobs_bytes_locked(extra_blobs))
        for blob in extra_blobs:
            self._store_blob_locked(blob)
        if step.exit_code != 0:
            self._had_error = True
        self._steps.append(step)
        return step

    def read_file(self, path: str, *, span_id: str = "span-root", parent_span_id: str | None = None) -> bytes:
        with self._lock:
            canon = vfs_names.canonical(path)
            data = vfs_ops.cat(self.branch, canon)
            is_bin, encoded = _encode_file_payload(data)
            t0_blob, cur_blob = self._t0_view.lookup(canon), make_blob(data)
            pre_sha = t0_blob.sha256 if t0_blob is not None else None
            step = self._build_step(tool="vfs.cat", path=canon, args={"path": canon, "is_binary": is_bin},
                                    output=encoded, span_id=span_id, parent_span_id=parent_span_id,
                                    pre_sha=pre_sha, post_sha=cur_blob.sha256)
            self._append_checked_step(step, (t0_blob, cur_blob))
            self._read_pre.setdefault(canon, pre_sha)
            self._read_set.add(canon)
            return data

    def list_dir(self, path: str = "/", *, span_id: str = "span-root", parent_span_id: str | None = None) -> tuple:
        with self._lock:
            canon = vfs_names.canonical(path)
            entries = vfs_ops.ls(self.branch, canon)
            step = self._build_step(tool="vfs.ls", path=canon, args={"path": canon},
                                    output=_canonical_json([[n, k] for n, k in entries]),
                                    span_id=span_id, parent_span_id=parent_span_id)
            self._append_checked_step(step)
            return entries

    def search_files(self, pattern: str, *, prefix: str = "/", span_id: str = "span-root",
                     parent_span_id: str | None = None) -> vfs_ops.SearchResult:
        with self._lock:
            canon_prefix = vfs_names.canonical(prefix)
            result = vfs_ops.search(self.branch, pattern, prefix=canon_prefix)
            t0_blobs = [(name, self._t0_view.lookup(name)) for name in sorted({m.name for m in result.matches})]
            out = _canonical_json([{"name": m.name, "line": m.line, "text": m.text} for m in result.matches])
            step = self._build_step(tool="vfs.search", path=canon_prefix, args={"pattern": pattern, "prefix": canon_prefix},
                                    output=out, span_id=span_id, parent_span_id=parent_span_id)
            self._append_checked_step(step, tuple(b for _, b in t0_blobs))
            for name, blob in t0_blobs:
                self._read_pre.setdefault(name, blob.sha256 if blob is not None else None)
                self._read_set.add(name)
            return result

    def _commit_single(self, path: str, raw: bytes | None, *, span_id: str, parent_span_id: str | None) -> int:
        with self._lock:
            canon = vfs_names.canonical(path)
            t0_blob = self._t0_view.lookup(canon)
            pre_sha = t0_blob.sha256 if t0_blob is not None else None
            if raw is None:
                step_tool, step_args, post_blob, post_sha = "vfs.delete", {"path": canon}, None, None
                probe_out = _canonical_json({"deleted": canon, "generation": self.branch.generation + 1})
            else:
                post_blob = make_blob(raw)
                post_sha = post_blob.sha256
                is_bin, encoded = _encode_file_payload(raw)
                step_tool = "vfs.write"
                step_args = ({"path": canon, "is_binary": True, "content_b64": encoded} if is_bin
                             else {"path": canon, "is_binary": False, "content_utf8": encoded})
                probe_out = _canonical_json({"written": canon, "bytes": len(raw), "sha256": post_sha,
                                             "generation": self.branch.generation + 1})
            probe = self._build_step(tool=step_tool, path=canon, args=step_args, output=probe_out,
                                     span_id=span_id, parent_span_id=parent_span_id, pre_sha=pre_sha, post_sha=post_sha)
            self._check_ram_locked(probe.approx_bytes() + self._new_blobs_bytes_locked((t0_blob, post_blob)))
            gen = self.branch.commit({canon: raw}, self.branch.generation)
            self._store_blob_locked(t0_blob)
            self._store_blob_locked(post_blob)
            self._write_pre.setdefault(canon, pre_sha)
            self._write_set.add(canon)
            actual_out = _canonical_json({"deleted": canon, "generation": gen} if raw is None
                                         else {"written": canon, "bytes": len(raw), "sha256": post_sha, "generation": gen})
            self._steps.append(probe._replace(output=actual_out))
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
            touched = [t for old_n, new_n, _ in vfs_ops.parse_patch(patch_text)
                       for t in ((new_n if new_n is not None else old_n),) if t is not None]
            t0_blobs = [(t, self._t0_view.lookup(t)) for t in touched]
            primary = touched[0] if len(touched) == 1 else None
            probe = self._build_step(tool="vfs.apply_patch", path=primary, args={"patch": patch_text},
                                     output=_canonical_json({"generation": self.branch.generation + 1, "files": touched}),
                                     span_id=span_id, parent_span_id=parent_span_id)
            self._check_ram_locked(probe.approx_bytes() + self._new_blobs_bytes_locked(tuple(b for _, b in t0_blobs)))
            result = vfs_ops.apply_patch(self.branch, patch_text, expected_generation=self.branch.generation)
            post_view = self.branch.view()
            post_blobs = [(t, post_view.lookup(t)) for t in touched]
            post_extra = self._new_blobs_bytes_locked(tuple(b for _, b in post_blobs))
            if post_extra:
                self._check_ram_locked(post_extra)
            for t, blob in t0_blobs:
                sha = self._store_blob_locked(blob)
                self._read_pre.setdefault(t, sha)
                self._write_pre.setdefault(t, sha)
                self._read_set.add(t)
                self._write_set.add(t)
            post_shas = {t: self._store_blob_locked(b) for t, b in post_blobs}
            self._steps.append(probe._replace(
                output=_canonical_json({"generation": result.generation, "files": list(result.files)}),
                pre_blob_sha256=self._write_pre.get(primary) if primary else None,
                post_blob_sha256=post_shas.get(primary) if primary else None,
            ))
            return result

    def record_tool_output(self, tool: str, output: str, *, path: str | None = None, args: dict | None = None,
                           exit_code: int = 0, span_id: str = "span-root", parent_span_id: str | None = None) -> ToolStep:
        """Record an arbitrary tool or nested subagent span verbatim (zero truncation)."""
        with self._lock:
            canon = vfs_names.canonical(path) if path is not None else None
            step = self._build_step(tool=str(tool), path=canon, args=dict(args or {}), output=str(output),
                                    exit_code=int(exit_code), span_id=str(span_id), parent_span_id=parent_span_id)
            return self._append_checked_step(step)

    def record_cot(self, text: str) -> None:
        with self._lock:
            s = str(text)
            self._check_ram_locked(len(s.encode("utf-8")))
            self._cot_chunks.append(s)

    def record_assistant_claim(self, text: str) -> None:
        with self._lock:
            s = str(text)
            self._check_ram_locked(len(s.encode("utf-8")))
            self._assistant_claims.append(s)

    def abort(self) -> None:
        """Release this active session's RAM reservation without submitting a bundle."""
        with self._lock:
            self._finished = True
            self._recorder._release_active_ram(self._session_key)

    def finish(self, *, failed: bool = False, recovered: bool = False, hard_task: bool = False,
               assistant_claim: str = "", cot_trace: str = "") -> tuple[FlightBundle, PromotionReceipt]:
        """Freeze O(|ReadSet|+|WriteSet|) boundary snapshot and commit to recorder."""
        with self._lock:
            if self._finished:
                raise RuntimeError("session already finalized")
            extra_prose = len(assistant_claim.encode("utf-8")) + len(cot_trace.encode("utf-8"))
            if extra_prose:
                self._check_ram_locked(extra_prose)
            self._finished = True
            post_head = self.branch.head
            post_view = View(self.mount.base, post_head)
            write_post = {p: self._store_blob_locked(post_view.lookup(p)) for p in sorted(self._write_set)}
            b_pre = persist.compute_touched_tree_digest({**self._read_pre, **self._write_pre}, self._content_blobs)
            b_post = persist.compute_touched_tree_digest({**self._read_pre, **write_post}, self._content_blobs)
            boundary = BoundarySnapshot(
                self.pre_state_hash, post_view.tree_digest(), b_pre, b_post, self.pre_generation, post_head.generation,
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
        return self._recorder.submit(bundle, _session_key=self._session_key)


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
        if isinstance(max_dwpd, bool) or not isinstance(max_dwpd, (int, float)) or not math.isfinite(float(max_dwpd)):
            raise ValueError("max_dwpd must be a finite float")
        hard_dwpd_bytes = int(ssd_capacity_bytes * MAX_ALLOWED_DWPD)
        if max_ssd_bytes_per_day is None:
            if not 0.0 < float(max_dwpd) < MAX_ALLOWED_DWPD:
                raise ValueError("max_dwpd must satisfy 0 < max_dwpd < 0.01")
            max_ssd_bytes_per_day = min(DEFAULT_MAX_SSD_BYTES_PER_DAY, max(1024, int(ssd_capacity_bytes * float(max_dwpd))))
        else:
            if type(max_ssd_bytes_per_day) is not int or max_ssd_bytes_per_day <= 0:
                raise ValueError("max_ssd_bytes_per_day must be a positive int")
            if max_ssd_bytes_per_day > hard_dwpd_bytes:
                raise ValueError(f"max_ssd_bytes_per_day ({max_ssd_bytes_per_day}) exceeds 0.01 DWPD cap ({hard_dwpd_bytes})")
        self._lock = threading.RLock()
        self._clock = clock if clock is not None else time.time
        self._policy = policy or PromotionPolicy()
        self._max_ram_bytes, self._max_ssd_bytes_per_day = max_ram_bytes, max_ssd_bytes_per_day
        self._ssd_capacity_bytes = ssd_capacity_bytes
        self._turnlog_dir, self._turnlog_filename, self._inline_threshold = turnlog_dir, turnlog_filename, inline_threshold
        self._turnlog_target_path = (Path(os.path.abspath(os.fspath(turnlog_dir))) / turnlog_filename
                                     if turnlog_dir is not None else None)
        self._turnlog: TurnLog | None = None
        self._ring: collections.deque[_RamSlot] = collections.deque()
        self._active_ram_bytes: dict[int, int] = {}
        self._session_counter = self._ram_bytes_used = self._ram_evicted_count = 0
        self._trivial_dropped_count = self._promoted_count = self._ssd_budget_deferred_count = 0
        self._ssd_day_ordinal = self._current_day()
        self._ssd_bytes_written_today = (persist.load_dwpd_ledger(self._turnlog_target_path, self._ssd_day_ordinal)
                                         if self._turnlog_target_path is not None else 0)
        self._persisted_blobs: set[str] = set()
        self._promoted_receipts: dict[str, PromotionReceipt] = {}
        self._stopped = False

    def __enter__(self) -> "CausalFlightRecorder":
        return self

    def __exit__(self, *args) -> None:
        self.shutdown()

    def _current_day(self) -> int:
        return int(self._clock() // 86400)

    def _next_session_key(self) -> int:
        with self._lock:
            self._session_counter += 1
            return self._session_counter

    def _roll_day_locked(self) -> None:
        today = self._current_day()
        if today != self._ssd_day_ordinal:
            self._ssd_day_ordinal = today
            self._ssd_bytes_written_today = (persist.load_dwpd_ledger(self._turnlog_target_path, today)
                                             if self._turnlog_target_path is not None else 0)

    def _reserve_active_ram(self, session_key: int, run_id: str, needed_bytes: int) -> None:
        with self._lock:
            other_active = sum(v for k, v in self._active_ram_bytes.items() if k != session_key)
            self._evict_ram_for_locked(other_active + needed_bytes)
            if self._ram_bytes_used + other_active + needed_bytes > self._max_ram_bytes:
                raise RamBudgetExceeded(f"session {run_id!r} needs {needed_bytes} bytes > max_ram_bytes {self._max_ram_bytes}")
            self._active_ram_bytes[session_key] = needed_bytes

    def _release_active_ram(self, session_key: int) -> None:
        with self._lock:
            self._active_ram_bytes.pop(session_key, None)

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

    @property
    def turnlog_path(self) -> Path | None:
        return self._turnlog_target_path

    def start_session(self, run_id: str, mount: Mount, branch: Branch,
                      *, ambient_boundary: AmbientBoundary | None = None) -> RecordedSession:
        return RecordedSession(self, run_id, mount, branch, ambient_boundary=ambient_boundary)

    def _evict_ram_for_locked(self, incoming_bytes: int) -> int:
        evicted = 0
        while self._ring and self._ram_bytes_used + incoming_bytes > self._max_ram_bytes:
            oldest = self._ring.popleft()
            self._ram_bytes_used = max(0, self._ram_bytes_used - oldest.approx_bytes)
            evicted += 1
            self._ram_evicted_count += 1
            self._trivial_dropped_count += int(not oldest.promoted)
        return evicted

    def _preflight_ssd_bytes_locked(self, logical_est: int) -> int:
        if self._turnlog_target_path is None:
            return logical_est
        overhead = 16384 if self._turnlog is not None else (49152 if self._turnlog_target_path.exists() else 81920)
        return logical_est + (logical_est // 8) + overhead

    def submit(self, bundle: FlightBundle, *, _session_key: int | None = None) -> tuple[FlightBundle, PromotionReceipt]:
        """Stage bundle in bounded RAM ring and persist promoted runs under the physical DWPD cap."""
        if bundle.outcome not in _OUTCOMES:
            raise ValueError(f"unknown outcome: {bundle.outcome!r}")
        with self._lock:
            if self._stopped:
                raise RuntimeError("recorder has been shut down")
            if _session_key is not None:
                self._active_ram_bytes.pop(_session_key, None)
            self._roll_day_locked()
            want_promote, reason = self._policy.decide(bundle)
            ssd_written, turn_seqs, promoted = 0, (), False
            if want_promote:
                turns = persist.build_tbw1_turns(bundle)
                logical_est, new_blobs = persist.estimate_tbw1_bytes(turns, self._inline_threshold, self._persisted_blobs)
                if self._ssd_bytes_written_today + self._preflight_ssd_bytes_locked(logical_est) > self._max_ssd_bytes_per_day:
                    self._ssd_budget_deferred_count += 1
                    reason = "ssd_budget_exhausted"
                else:
                    before_sizes = (persist.physical_turnlog_sizes(self._turnlog_target_path)
                                    if self._turnlog_target_path is not None else {})
                    log_handle = self._ensure_turnlog_locked()
                    if log_handle is not None:
                        turn_seqs = tuple(log_handle.append_turns(turns))
                        after_sizes = persist.physical_turnlog_sizes(log_handle.path)
                        charged = max(logical_est, persist.physical_write_delta(before_sizes, after_sizes))
                        self._ssd_bytes_written_today += charged
                        persist.save_dwpd_ledger(log_handle.path, self._ssd_day_ordinal, self._ssd_bytes_written_today)
                    else:
                        charged = logical_est
                        self._ssd_bytes_written_today += charged
                    self._persisted_blobs.update(new_blobs)
                    ssd_written, promoted = charged, True
                    self._promoted_count += 1
            final_bundle = bundle.with_persisted_seqs(turn_seqs)
            approx = final_bundle.approx_ram_bytes()
            active_total = sum(self._active_ram_bytes.values())
            evicted = self._evict_ram_for_locked(approx + active_total)
            if approx + active_total <= self._max_ram_bytes:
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
            ram_total = self._ram_bytes_used + sum(self._active_ram_bytes.values())
            return RecorderStats(
                len(self._ring), ram_total, self._max_ram_bytes, self._ram_evicted_count,
                self._trivial_dropped_count, self._promoted_count, self._ssd_bytes_written_today,
                self._max_ssd_bytes_per_day, self._ssd_budget_deferred_count,
                round(self._max_ssd_bytes_per_day / cap, 9), round(self._ssd_bytes_written_today / cap, 9),
            )

    def shutdown(self) -> None:
        """Flush and release any open TBW1 TurnLog handle cleanly (idempotent)."""
        with self._lock:
            self._stopped = True
            self._active_ram_bytes.clear()
            handle, self._turnlog = self._turnlog, None
        if handle is not None:
            handle.close()


def load_persisted_steps(log_handle: TurnLog, turn_seqs: tuple[int, ...]) -> list[dict]:
    """Read back promoted TBW1 turn records with side-blobs restored verbatim."""
    return [log_handle.read_turn(seq) for seq in turn_seqs]


def load_bundle_from_turnlog(source: str | Path | TurnLog, run_id: str,
                             *, inline_threshold: int = 4096, k: int = 9) -> FlightBundle:
    """Cold-start reconstruct a verified ``FlightBundle`` strictly from TBW1 on disk."""
    return persist.reconstruct_bundle_from_turns(source, run_id, inline_threshold=inline_threshold, k=k)
