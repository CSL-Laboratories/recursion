"""Causal flight recorder over CoW VFS overlays and TBW1 turn logs.

Captures lazy O(|ReadSet| + |WriteSet|) pre/post boundary state plus observed
directory-listing boundaries from immutable ``vfs.overlay`` heads alongside
explicit ambient boundaries. All turn bytes (including ``tool_args``, captured
blobs, and touched-set maps) are accounted live against ``max_ram_bytes`` before
any branch mutation. Promoted runs persist lossless binary-safe blobs, boundary
maps, and ambient constraints to a local TBW1 ``TurnLog`` under a hard < 0.01
DWPD physical-byte ceiling backed by a crash-atomic write-ahead UTC-day ledger.

Python standard library only; zero external network calls (local ZDR boundary).
"""

from __future__ import annotations

import collections
from dataclasses import replace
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
from recursion_core.vfs.overlay import Branch, Head, Mount, StaleGeneration, VfsError, View, _HeadCell
from recursion_core.workspace import _dwpd_retry as dwpd_retry
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace import _types as _wt
from recursion_core.workspace._persistence import encode_file_payload as _encode_file_payload, export_zdr_bundle, sanitize_turn_id
from recursion_core.workspace._types import (
    BUNDLE_SCHEMA, DEFAULT_MAX_DWPD, DEFAULT_MAX_RAM_BYTES, DEFAULT_SSD_CAPACITY_BYTES, MAX_ALLOWED_DWPD,
    AmbientBoundary, BoundarySnapshot, EvidenceProvenance, FlightBundle, PromotionPolicy, PromotionReceipt,
    RamBudgetExceeded, RecorderStats, ToolStep, boundary_maps_ram_bytes, canonical_json as _canonical_json,
    clone_json_value as _clone_json_value,
)

__all__ = [
    "AmbientBoundary", "BUNDLE_SCHEMA", "BoundarySnapshot", "CausalFlightRecorder",
    "DEFAULT_MAX_DWPD", "DEFAULT_MAX_RAM_BYTES", "DEFAULT_SSD_CAPACITY_BYTES",
    "FlightBundle", "MAX_ALLOWED_DWPD", "PromotionPolicy", "PromotionReceipt",
    "RamBudgetExceeded", "RecordedSession", "RecorderStats", "RecorderStoppedError",
    "ToolStep", "export_zdr_bundle", "load_bundle_from_turnlog", "load_persisted_steps",
    "sanitize_turn_id",
]

_OUTCOMES = frozenset({"fail", "fail_to_recover", "pass"})

class RecorderStoppedError(RuntimeError):
    """Raised when submitting to a ``CausalFlightRecorder`` after ``shutdown()``."""

class RecordedSession:
    """Tracing proxy over ``vfs.overlay.Branch`` with atomic live RAM checks and lossless binary capture."""

    def __init__(self, recorder: "CausalFlightRecorder", run_id: str, mount: Mount, branch: Branch, *,
                 ambient_boundary: AmbientBoundary | None = None,
                 partial_dir_listings: dict[str, tuple[tuple[str, str], ...]] | None = None,
                 partial_workspace: bool = False, evidence_provenance: EvidenceProvenance | None = None) -> None:
        if type(mount) is not Mount or type(branch) is not Branch or branch.mount is not mount:
            raise TypeError("RecordedSession requires a vfs Mount and one of its Branches")
        self._recorder, self.run_id, self.mount, self.branch = recorder, str(run_id), mount, branch
        self._session_key = recorder._next_session_key()
        self.ambient_boundary = ambient_boundary or AmbientBoundary.create()
        self._partial_workspace, self._evidence_provenance = bool(partial_workspace), evidence_provenance
        self._partial_dir_listings: dict[str, tuple[tuple[str, str], ...]] | None = (
            dict(partial_dir_listings) if partial_dir_listings is not None
            else (dict(evidence_provenance.known_dirs) if self._partial_workspace and evidence_provenance is not None else None)
        )
        head = branch.head
        self.t0_head, self._recorded_head, self._t0_view = head, head, View(mount.base, head)
        self.pre_state_hash, self.pre_generation = self._t0_view.tree_digest(), self.t0_head.generation
        self._total_workspace_files = (len(self._t0_view.base.names) if self._t0_view.head.root is None
                                       else sum(1 for _ in self._t0_view.items()))
        self._read_set, self._write_set = set(), set()
        self._read_pre, self._write_pre, self._write_post = {}, {}, {}
        self._dir_listings, self._content_blobs = {}, {}
        self._steps, self._assistant_claims, self._cot_chunks = [], [], []
        self._had_error = self._finished = False
        self._prov_blob_shas = frozenset(sha for sha, _ in evidence_provenance.known_blobs) if evidence_provenance else frozenset()
        self._prov_known_absent = frozenset(evidence_provenance.known_absent) if evidence_provenance else frozenset()
        self._ambient_ram = len(_canonical_json(self.ambient_boundary.to_dict())) + (evidence_provenance.approx_bytes() if evidence_provenance is not None else 0)
        self._steps_ram = self._blobs_ram = self._prose_ram = self._live_ram = 0
        self._maps_ram: int | None = 12  # empty read/write sets, pre/post maps, and dir listings
        self._pending_maps_ram: int = 12
        self._last_evicted: tuple[_RamSlot, ...] = ()
        self._lock = threading.RLock()
        try:
            self._reserve_projected_locked()
        except RecorderStoppedError:
            pass

    def __enter__(self) -> "RecordedSession": return self
    def __exit__(self, *args) -> None:
        if not self._finished:
            self.abort()

    def _new_blobs_bytes_locked(self, blobs: tuple[BlobRef | None, ...]) -> int:
        seen: set[str] = set()
        extra = 0
        for blob in blobs:
            if blob is not None and blob.sha256 not in self._content_blobs and blob.sha256 not in self._prov_blob_shas and blob.sha256 not in seen:
                seen.add(blob.sha256)
                extra += len(blob.data)
        return extra

    def _require_open_locked(self) -> None:
        if self._finished:
            raise RuntimeError("session already finalized")
        if self._recorder._stopped:
            raise RecorderStoppedError("recorder has been shut down")

    def _reserve_projected_locked(
        self, *, extra_step_bytes: int = 0, extra_blobs: tuple[BlobRef | None, ...] = (), extra_prose_bytes: int = 0,
        add_read_pre: dict[str, str | None] | None = None, add_write_pre: dict[str, str | None] | None = None,
        add_write_post: dict[str, str | None] | None = None, add_dir_listings: dict | None = None,
        track_evicted: bool = False,
    ) -> int:
        self._require_open_locked()
        if add_read_pre or add_write_pre or add_write_post or add_dir_listings:
            p_rp = {**self._read_pre, **add_read_pre} if add_read_pre else self._read_pre
            p_wp = {**self._write_pre, **add_write_pre} if add_write_pre else self._write_pre
            p_wpo = {**self._write_post, **add_write_post} if add_write_post else self._write_post
            p_rs = (self._read_set | set(add_read_pre)) if add_read_pre else self._read_set
            p_ws = (self._write_set | set(add_write_pre or ()) | set(add_write_post or ())) if (add_write_pre or add_write_post) else self._write_set
            p_dl = {**self._dir_listings, **add_dir_listings} if add_dir_listings else self._dir_listings
            maps_bytes = boundary_maps_ram_bytes(p_rs, p_ws, p_rp, p_wp, p_wpo, p_dl)
        else:
            if self._maps_ram is None:
                self._maps_ram = boundary_maps_ram_bytes(
                    self._read_set, self._write_set, self._read_pre, self._write_pre,
                    self._write_post, self._dir_listings,
                )
            maps_bytes = self._maps_ram
        projected = (self._ambient_ram + self._steps_ram + extra_step_bytes + self._blobs_ram
                     + self._new_blobs_bytes_locked(extra_blobs) + self._prose_ram + extra_prose_bytes + maps_bytes)
        evicted = self._recorder._reserve_active_ram(
            self._session_key, self.run_id, projected, atomic_budget=track_evicted,
        )
        self._last_evicted = evicted if track_evicted else ()
        self._pending_maps_ram = maps_bytes
        self._live_ram = projected
        return projected

    def _store_blob_locked(self, blob: BlobRef | None) -> str | None:
        if blob is None:
            return None
        if blob.sha256 not in self._content_blobs:
            self._content_blobs[blob.sha256] = blob.data
            self._blobs_ram += 0 if blob.sha256 in self._prov_blob_shas else len(blob.data)
        return blob.sha256

    def _commit_step_locked(self, step: ToolStep, *, step_bytes: int | None = None) -> None:
        self._had_error = self._had_error or (step.exit_code != 0)
        self._steps.append(step)
        self._steps_ram += step.approx_bytes() if step_bytes is None else step_bytes

    def _build_step(self, *, tool: str, path: str | None, args: dict, output: str, exit_code: int = 0,
                    span_id: str = "span-root", parent_span_id: str | None = None,
                    pre_sha: str | None = None, post_sha: str | None = None) -> ToolStep:
        idx = len(self._steps) + 1
        return ToolStep(idx, sanitize_turn_id(self.run_id, f"s{idx}"), tool, path, _clone_json_value(args),
                        output, exit_code, span_id, parent_span_id, pre_sha, post_sha)

    def _checked_view_locked(self) -> View:
        view = self.branch.view()
        if view.generation != self._recorded_head.generation:
            raise StaleGeneration(self._recorded_head.generation, view.generation)
        return view

    def read_file(self, path: str, *, span_id: str = "span-root", parent_span_id: str | None = None) -> bytes:
        with self._lock:
            canon, cur_view = vfs_names.canonical(path), self._checked_view_locked()
            if (self._partial_dir_listings is not None and cur_view.lookup(canon) is None
                    and self._write_post.get(canon, "UNTOUCHED") is not None and _wt.is_dir_listed_file(canon, self._partial_dir_listings)):
                raise VfsError("uncaptured_content", f"{canon} content was not captured in partial boundary")
            data = vfs_ops.cat(cur_view, canon)
            is_bin, encoded = _encode_file_payload(data)
            t0_blob, cur_blob = self._t0_view.lookup(canon), make_blob(data)
            pre_sha = t0_blob.sha256 if t0_blob is not None else None
            step = self._build_step(tool="vfs.cat", path=canon, args={"path": canon, "is_binary": is_bin},
                                    output=encoded, span_id=span_id, parent_span_id=parent_span_id,
                                    pre_sha=pre_sha, post_sha=cur_blob.sha256)
            self._commit_reads_locked(step, [(canon, t0_blob)], cur_blob)
            return data

    def list_dir(self, path: str = "/", *, span_id: str = "span-root", parent_span_id: str | None = None) -> tuple:
        with self._lock:
            canon, cur_view = vfs_names.canonical(path), self._checked_view_locked()
            if self._partial_workspace and canon != vfs_names.ROOT and (
                cur_view.lookup(canon) is not None
                or (self._partial_dir_listings is not None and self._write_post.get(canon, "UNTOUCHED") is not None
                    and _wt.is_dir_listed_file(canon, self._partial_dir_listings))
            ):
                raise VfsError("not_a_directory", f"{canon} is a file")
            if self._partial_dir_listings is not None and canon in self._partial_dir_listings:
                t0_base = self._partial_dir_listings[canon]
                entries = _wt.overlay_partial_dir_listing(canon, self._partial_dir_listings, self._write_post)
                if not entries and canon != vfs_names.ROOT:
                    raise VfsError("not_found", f"{canon} is not in this view")
                add_dl = None if canon in self._dir_listings else {canon: t0_base}
            else:
                if self._partial_workspace and not _wt.partial_dir_absent_at_t0(
                    canon, self._partial_dir_listings, self._t0_view, self._prov_known_absent,
                ):
                    raise VfsError("uncaptured_listing", f"{canon} listing was not captured in partial boundary")
                entries = vfs_ops.ls(cur_view, canon)
                if canon not in self._dir_listings:
                    try:
                        t0_entries = tuple((str(n), str(k)) for n, k in vfs_ops.ls(self._t0_view, canon))
                    except VfsError:
                        t0_entries = ()
                    add_dl = {canon: t0_entries}
                else:
                    add_dl = None
            step = self._build_step(tool="vfs.ls", path=canon, args={"path": canon},
                                    output=_canonical_json([[n, k] for n, k in entries]),
                                    span_id=span_id, parent_span_id=parent_span_id)
            step_bytes = step.approx_bytes()
            self._reserve_projected_locked(extra_step_bytes=step_bytes, add_dir_listings=add_dl)
            if add_dl is not None:
                self._dir_listings.update(add_dl)
                self._maps_ram = self._pending_maps_ram
            self._commit_step_locked(step, step_bytes=step_bytes)
            return entries

    def search_files(self, pattern: str, *, prefix: str = "/", span_id: str = "span-root",
                     parent_span_id: str | None = None) -> vfs_ops.SearchResult:
        with self._lock:
            canon_prefix = vfs_names.canonical(prefix)
            cur_view = self._checked_view_locked()
            if self._partial_workspace and _wt.has_uncaptured_search_scope(canon_prefix, cur_view, self._partial_dir_listings, self._write_post):
                raise VfsError("uncaptured_search_scope", f"{canon_prefix} contains uncaptured entries")
            result = vfs_ops.search(cur_view, pattern, prefix=canon_prefix)
            paths = (_wt.scanned_search_paths(cur_view, canon_prefix) if not self._partial_workspace
                     else sorted({m.name for m in result.matches}))
            t0_blobs = [(name, self._t0_view.lookup(name)) for name in paths]
            out = _canonical_json([{"name": m.name, "line": m.line, "text": m.text} for m in result.matches])
            step = self._build_step(tool="vfs.search", path=canon_prefix, args={"pattern": pattern, "prefix": canon_prefix},
                                    output=out, span_id=span_id, parent_span_id=parent_span_id)
            self._commit_reads_locked(step, t0_blobs)
            return result

    def _commit_reads_locked(self, step: ToolStep, pairs: list[tuple[str, BlobRef | None]], current: BlobRef | None = None) -> None:
        step_bytes = step.approx_bytes()
        add_r = {n: (b.sha256 if b is not None else None) for n, b in pairs if n not in self._read_pre}
        self._reserve_projected_locked(extra_step_bytes=step_bytes, add_read_pre=add_r,
                                       extra_blobs=tuple(b for _, b in pairs) + (current,))
        for name, blob in pairs:
            self._read_pre.setdefault(name, self._store_blob_locked(blob))
            self._read_set.add(name)
        self._store_blob_locked(current)
        self._maps_ram = self._pending_maps_ram
        self._commit_step_locked(step, step_bytes=step_bytes)

    def _capture_head_locked(self, expected_gen: int, base_head: Head, changes: dict) -> None:
        cur = self.branch.head
        if cur.generation == expected_gen:
            self._recorded_head = cur
            return
        snap = Branch(self.mount, self.branch.id, _HeadCell(base_head))
        snap.commit(changes, base_head.generation)
        self._recorded_head = snap.head

    def _commit_reserved_locked(self, commit: Callable, **projection):
        prev_ram, prev_pending = self._live_ram, self._pending_maps_ram
        self._reserve_projected_locked(track_evicted=True, **projection)
        try:
            return commit()
        except BaseException:
            self._live_ram, self._pending_maps_ram = prev_ram, prev_pending
            self._recorder._restore_active_ram(self._session_key, prev_ram, self._last_evicted)
            raise
        finally:
            self._last_evicted = ()

    def _commit_single(self, path: str, raw: bytes | None, *, span_id: str, parent_span_id: str | None) -> int:
        with self._lock:
            self._require_open_locked()
            canon = vfs_names.canonical(path)
            cur_view = View(self.mount.base, self._recorded_head)
            t0_blob = self._t0_view.lookup(canon)
            pre_sha = t0_blob.sha256 if t0_blob is not None else None
            rel_gen = (cur_view.generation + 1) - self.pre_generation
            if raw is None:
                step_tool, step_args, post_blob, post_sha = "vfs.delete", {"path": canon}, None, None
                probe_out = _canonical_json({"deleted": canon, "delta_generation": rel_gen})
            else:
                if self._partial_workspace and self._partial_dir_listings is not None:
                    _wt.check_partial_write_conflicts(canon, self._partial_dir_listings, self._write_post)
                post_blob = make_blob(raw)
                post_sha = post_blob.sha256
                is_bin, encoded = _encode_file_payload(raw)
                step_tool = "vfs.write"
                step_args = ({"path": canon, "is_binary": True, "content_b64": encoded} if is_bin
                             else {"path": canon, "is_binary": False, "content_utf8": encoded})
                probe_out = _canonical_json({"written": canon, "bytes": len(raw), "sha256": post_sha,
                                             "delta_generation": rel_gen})
            probe = self._build_step(tool=step_tool, path=canon, args=step_args, output=probe_out,
                                     span_id=span_id, parent_span_id=parent_span_id, pre_sha=pre_sha, post_sha=post_sha)
            probe_bytes = probe.approx_bytes()
            add_wp = None if canon in self._write_pre else {canon: pre_sha}
            add_wpo = None if (canon in self._write_post and self._write_post[canon] == post_sha) else {canon: post_sha}
            emptied_dirs = (_wt.emptied_ancestor_dir_listings(self._t0_view, cur_view, (canon,), self._dir_listings)
                            if raw is None and not self._partial_workspace else None)
            with self._recorder._lock:
                gen = self._commit_reserved_locked(
                    lambda: self.branch.commit({canon: raw}, cur_view.generation),
                    extra_step_bytes=probe_bytes, extra_blobs=(t0_blob, post_blob),
                    add_write_pre=add_wp, add_write_post=add_wpo, add_dir_listings=emptied_dirs or None)
                self._capture_head_locked(gen, cur_view.head, {canon: raw})
                if emptied_dirs:
                    self._dir_listings.update(emptied_dirs)
                self._store_blob_locked(t0_blob)
                self._store_blob_locked(post_blob)
                self._write_pre.setdefault(canon, pre_sha)
                self._write_post[canon] = post_sha
                self._write_set.add(canon)
                self._maps_ram = self._pending_maps_ram
                self._commit_step_locked(probe, step_bytes=probe_bytes)
                return gen

    def write_file(self, path: str, content: str | bytes | bytearray | memoryview, *, span_id: str = "span-root",
                   parent_span_id: str | None = None) -> int:
        if not isinstance(content, (str, bytes, bytearray, memoryview)):
            raise TypeError("content must be text or bytes-like data")
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        return self._commit_single(path, raw, span_id=span_id, parent_span_id=parent_span_id)

    def delete_file(self, path: str, *, span_id: str = "span-root", parent_span_id: str | None = None) -> int:
        return self._commit_single(path, None, span_id=span_id, parent_span_id=parent_span_id)

    def apply_patch(self, patch_text: str, *, span_id: str = "span-root",
                    parent_span_id: str | None = None) -> vfs_ops.PatchResult:
        with self._lock:
            self._require_open_locked()
            cur_view = View(self.mount.base, self._recorded_head)
            touched, post_preview = _wt.preview_patch_files(cur_view, patch_text)
            t0_blobs = [(t, self._t0_view.lookup(t)) for t in touched]
            primary = touched[0] if len(touched) == 1 else None
            rel_gen = (cur_view.generation + 1) - self.pre_generation
            summary_preview = [
                [t, "delete" if b is None else ("add" if cur_view.lookup(t) is None else "modify")]
                for t, b in post_preview
            ]
            probe = self._build_step(
                tool="vfs.apply_patch", path=primary, args={"patch": patch_text},
                output=_canonical_json({"delta_generation": rel_gen, "files": summary_preview}),
                span_id=span_id, parent_span_id=parent_span_id,
            )
            add_r = {t: (b.sha256 if b is not None else None) for t, b in t0_blobs if t not in self._read_pre}
            add_wp = {t: (b.sha256 if b is not None else None) for t, b in t0_blobs if t not in self._write_pre}
            add_wpost = {t: (b.sha256 if b is not None else None) for t, b in post_preview}
            all_blobs = tuple(b for _, b in t0_blobs) + tuple(b for _, b in post_preview)
            del_paths = [t for t, b in post_preview if b is None]
            live_paths = [t for t, b in post_preview if b is not None]
            if live_paths and self._partial_workspace and self._partial_dir_listings is not None:
                _wt.check_partial_write_conflicts(live_paths, self._partial_dir_listings, self._write_post, del_paths, patch_text)
            emptied_dirs = (_wt.emptied_ancestor_dir_listings(self._t0_view, cur_view, del_paths, self._dir_listings, live_paths=live_paths)
                            if del_paths and not self._partial_workspace else None)
            with self._recorder._lock:
                result = self._commit_reserved_locked(
                    lambda: vfs_ops.apply_patch(self.branch, patch_text, expected_generation=cur_view.generation),
                    extra_step_bytes=probe.approx_bytes(), extra_blobs=all_blobs, add_read_pre=add_r,
                    add_write_pre=add_wp, add_write_post=add_wpost, add_dir_listings=emptied_dirs)
                self._capture_head_locked(result.generation, cur_view.head, {t: (None if b is None else b.data) for t, b in post_preview})
                if emptied_dirs:
                    self._dir_listings.update(emptied_dirs)
                for t, blob in t0_blobs:
                    sha = self._store_blob_locked(blob)
                    self._read_pre.setdefault(t, sha)
                    self._write_pre.setdefault(t, sha)
                    self._read_set.add(t)
                    self._write_set.add(t)
                post_shas = {t: self._store_blob_locked(blob) for t, blob in post_preview}
                self._write_post.update(post_shas)
                self._maps_ram = None
                actual = probe._replace(
                    output=_canonical_json({"delta_generation": result.generation - self.pre_generation,
                                            "files": [list(item) for item in result.files]}),
                    pre_blob_sha256=self._write_pre.get(primary) if primary else None,
                    post_blob_sha256=post_shas.get(primary) if primary else None,
                )
                self._commit_step_locked(actual)
                return result

    def record_tool_output(self, tool: str, output: str, *, path: str | None = None, args: dict | None = None,
                           exit_code: int = 0, span_id: str = "span-root", parent_span_id: str | None = None) -> ToolStep:
        """Record an arbitrary tool or nested subagent span verbatim (zero truncation)."""
        if type(exit_code) is not int:
            raise TypeError("exit_code must be an integer")
        with self._lock:
            canon = vfs_names.canonical(path) if path is not None else None
            step_args = dict(args) if args is not None else {}
            step = self._build_step(tool=str(tool), path=canon, args=step_args, output=str(output),
                                    exit_code=exit_code, span_id=str(span_id), parent_span_id=parent_span_id)
            reqs = (_wt.failed_vfs_prerequisite_paths(self._t0_view, step.tool, canon, step.args,
                                                      cur_view=self.branch.view(), output=step.output)
                    if step.exit_code != 0 and not self._partial_workspace else ())
            self._commit_reads_locked(step, [(p, self._t0_view.lookup(p)) for p in reqs if p not in self._read_pre])
            return step._replace(args=_clone_json_value(step.args))

    def _record_prose(self, target: list[str], text: str) -> None:
        with self._lock:
            s = str(text)
            n = len(s.encode("utf-8")) + bool(target)
            self._reserve_projected_locked(extra_prose_bytes=n)
            self._prose_ram += n
            target.append(s)

    def record_cot(self, text: str) -> None: self._record_prose(self._cot_chunks, text)
    def record_assistant_claim(self, text: str) -> None: self._record_prose(self._assistant_claims, text)

    def abort(self) -> None:
        """Release this active session's RAM reservation without submitting a bundle."""
        with self._lock:
            self._finished = True
            self._recorder._release_active_ram(self._session_key)

    def finish(self, *, failed: bool = False, recovered: bool = False, hard_task: bool = False,
               assistant_claim: str = "", cot_trace: str = "",
               retain_mount_in_ring: bool = True) -> tuple[FlightBundle, PromotionReceipt]:
        """Freeze O(|ReadSet|+|WriteSet|) boundary snapshot and commit to recorder."""
        with self._lock:
            if self._finished:
                raise RuntimeError("session already finalized")
            extra_prose = sum(len(text.encode("utf-8")) + bool(chunks) for text, chunks in
                              ((assistant_claim, self._assistant_claims), (cot_trace, self._cot_chunks)) if text)
            if extra_prose:
                self._reserve_projected_locked(extra_prose_bytes=extra_prose)
                self._prose_ram += extra_prose
            self._finished = True
            try:
                post_head = self._recorded_head
                write_post = {p: self._write_post[p] for p in sorted(self._write_set)}
                dl_tuple = tuple(sorted(self._dir_listings.items()))
                pre_map, post_map = {**self._read_pre, **self._write_pre}, {**self._read_pre, **write_post}
                prov_for_hash = self._evidence_provenance if self._partial_workspace else None
                b_pre = persist.compute_touched_tree_digest(pre_map, self._content_blobs, dl_tuple, provenance=prov_for_hash)
                b_post = (b_pre if post_map == pre_map else
                          persist.compute_touched_tree_digest(post_map, self._content_blobs, dl_tuple, provenance=prov_for_hash))
                boundary = BoundarySnapshot(
                    self.pre_state_hash, View(self.mount.base, post_head).tree_digest(), b_pre, b_post, self.pre_generation, post_head.generation,
                    self._total_workspace_files, tuple(sorted(self._read_set)), tuple(sorted(self._write_set)),
                    dict(self._read_pre), dict(self._write_pre), write_post, dict(self._content_blobs), dl_tuple,
                )
                outcome = "fail" if failed else ("fail_to_recover" if (recovered or self._had_error) else "pass")
                claim = "\n".join([*self._assistant_claims, *([assistant_claim] if assistant_claim else [])])
                cot = "\n".join([*self._cot_chunks, *([cot_trace] if cot_trace else [])])
                bundle = FlightBundle(
                    BUNDLE_SCHEMA, self.run_id, outcome, bool(hard_task), self.ambient_boundary, boundary,
                    tuple(self._steps), claim, cot, self.mount, self.t0_head, post_head,
                    partial_workspace=self._partial_workspace, evidence_provenance=self._evidence_provenance,
                )
            except BaseException:
                self.abort()
                raise
        return self._recorder.submit(bundle, _session_key=self._session_key, retain_mount_in_ring=retain_mount_in_ring)

def _copy_bundle(bundle: FlightBundle) -> FlightBundle:
    b = bundle.boundary
    boundary = b._replace(read_pre_values=dict(b.read_pre_values), write_pre_values=dict(b.write_pre_values),
                          write_post_values=dict(b.write_post_values), content_blobs=dict(b.content_blobs))
    steps = tuple(step._replace(args=_clone_json_value(step.args)) for step in bundle.steps)
    return replace(bundle, steps=steps, boundary=boundary)

class _RamSlot(NamedTuple):
    bundle: FlightBundle; approx_bytes: int; promoted: bool

class CausalFlightRecorder:
    """RAM-staged, crash-atomic SSD-budgeted causal flight recorder backed by TBW1 ``TurnLog``."""

    def __init__(self, *, turnlog_dir=None, turnlog_filename: str = events_hooks.TURNLOG_FILE,
                 inline_threshold: int = 4096, max_ram_bytes: int = DEFAULT_MAX_RAM_BYTES,
                 max_ssd_bytes_per_day: int | None = None, ssd_capacity_bytes: int = DEFAULT_SSD_CAPACITY_BYTES,
                 max_dwpd: float = DEFAULT_MAX_DWPD, policy: PromotionPolicy | None = None,
                 clock: Callable[[], float] | None = None) -> None:
        if type(inline_threshold) is not int or inline_threshold < 0:
            raise ValueError("inline_threshold must be a non-negative integer")
        if turnlog_dir is not None and (type(turnlog_filename) is not str or
                                        not events_hooks._SAFE_TURNLOG_NAME.fullmatch(turnlog_filename)):
            raise ValueError("invalid turnlog filename")
        max_ssd = persist.validate_dwpd_budget(max_ram_bytes, ssd_capacity_bytes, max_dwpd, max_ssd_bytes_per_day)
        self._lock, self._clock = threading.RLock(), (clock if clock is not None else time.time)
        self._shutting_down = False
        self._pending_clean_ledger: tuple[Path, int, int, dict[str, int], persist.WalState] | None = None
        self._policy = policy or PromotionPolicy()
        self._max_ram_bytes, self._max_ssd_bytes_per_day, self._ssd_capacity_bytes = max_ram_bytes, max_ssd, ssd_capacity_bytes
        self._turnlog_dir, self._turnlog_filename, self._inline_threshold = turnlog_dir, turnlog_filename, inline_threshold
        self._turnlog_target_path = (Path(os.path.abspath(os.fspath(turnlog_dir))) / turnlog_filename
                                     if turnlog_dir is not None else None)
        self._turnlog: TurnLog | None = None
        self._ring, self._active_ram_bytes = collections.deque(), {}
        self._session_counter = self._ram_bytes_used = self._ram_evicted_count = 0
        self._trivial_dropped_count = self._promoted_count = self._ssd_budget_deferred_count = 0
        self._ssd_day_ordinal = self._current_day()
        self._reload_dwpd_locked(self._ssd_day_ordinal)
        self._persisted_blobs, self._promoted_receipts, self._stopped = set(), {}, False

    def __enter__(self) -> "CausalFlightRecorder": return self
    def __exit__(self, *args) -> None: self.shutdown()
    def _current_day(self) -> int:
        now = self._clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            raise ValueError("invalid recorder clock")
        return int(now // 86400)

    def _next_session_key(self) -> int:
        with self._lock:
            self._session_counter += 1
            return self._session_counter

    def _reload_dwpd_locked(self, day: int) -> None:
        if self._turnlog_target_path is not None:
            with dwpd_retry.sidecar_lock(self._turnlog_target_path):
                spent, wal = persist.load_dwpd_state(self._turnlog_target_path, day)
                self._last_file_sizes = persist.physical_turnlog_sizes(self._turnlog_target_path)
                self._ssd_bytes_written_today, self._last_wal_state = spent, wal
        else:
            self._ssd_bytes_written_today, self._last_wal_state = 0, persist.WalState()
            self._last_file_sizes = {"db": 0, "wal": 0, "shm": 0}

    def _roll_day_locked(self) -> None:
        today = self._current_day()
        if today != self._ssd_day_ordinal:
            self._reload_dwpd_locked(today)
            self._ssd_day_ordinal = today

    def _read_wal_carried_locked(self, target: str | Path) -> persist.WalState:
        cur = persist.read_wal_state(target)
        prev = self._last_wal_state
        if (cur.page_size > 0 and prev.mid_ckpt_charged and cur.page_size == prev.page_size
                and cur.salt1 == prev.salt1 and cur.salt2 == prev.salt2):
            return cur._replace(mid_ckpt_charged=prev.mid_ckpt_charged)
        return cur

    def _reserve_active_ram(self, session_key: int, run_id: str, needed_bytes: int, *,
                            atomic_budget: bool = False) -> tuple[_RamSlot, ...]:
        with self._lock:
            if self._stopped:
                raise RecorderStoppedError("recorder has been shut down")
            other_active = sum(v for k, v in self._active_ram_bytes.items() if k != session_key)
            if atomic_budget and other_active + needed_bytes > self._max_ram_bytes:
                raise RamBudgetExceeded(f"session {run_id!r} needs {needed_bytes} bytes > max_ram_bytes {self._max_ram_bytes}")
            evicted = self._evict_ram_slots_locked(other_active + needed_bytes)
            if self._ram_bytes_used + other_active + needed_bytes > self._max_ram_bytes:
                raise RamBudgetExceeded(f"session {run_id!r} needs {needed_bytes} bytes > max_ram_bytes {self._max_ram_bytes}")
            self._active_ram_bytes[session_key] = needed_bytes
            return tuple(evicted)

    def _release_active_ram(self, session_key: int) -> None:
        with self._lock:
            self._active_ram_bytes.pop(session_key, None)

    def _restore_active_ram(self, session_key: int, prev_bytes: int,
                            evicted_slots: tuple[_RamSlot, ...] = ()) -> None:
        with self._lock:
            if not self._stopped and session_key in self._active_ram_bytes:
                self._active_ram_bytes[session_key] = prev_bytes
            for slot in reversed(evicted_slots):
                self._ring.appendleft(slot)
                self._ram_bytes_used += slot.approx_bytes
                self._ram_evicted_count = max(0, self._ram_evicted_count - 1)
                self._trivial_dropped_count = max(0, self._trivial_dropped_count - int(not slot.promoted))

    def _ensure_turnlog_locked(self) -> TurnLog | None:
        if self._turnlog is None and self._turnlog_dir is not None:
            self._turnlog = events_hooks.open_turnlog(self._turnlog_dir, filename=self._turnlog_filename,
                                                      inline_threshold=self._inline_threshold, clock=self._clock)
        return self._turnlog

    @property
    def turnlog(self) -> TurnLog | None:
        with self._lock: return self._turnlog

    @property
    def turnlog_path(self) -> Path | None: return self._turnlog_target_path

    def start_session(self, run_id: str, mount: Mount, branch: Branch, *, ambient_boundary: AmbientBoundary | None = None,
                      partial_dir_listings: dict[str, tuple[tuple[str, str], ...]] | None = None,
                      partial_workspace: bool = False, evidence_provenance: EvidenceProvenance | None = None) -> RecordedSession:
        return RecordedSession(self, run_id, mount, branch, ambient_boundary=ambient_boundary,
                               partial_dir_listings=partial_dir_listings, partial_workspace=partial_workspace,
                               evidence_provenance=evidence_provenance)

    def _evict_ram_slots_locked(self, incoming_bytes: int) -> list[_RamSlot]:
        evicted: list[_RamSlot] = []
        while self._ring and self._ram_bytes_used + incoming_bytes > self._max_ram_bytes:
            oldest = self._ring.popleft()
            self._ram_bytes_used = max(0, self._ram_bytes_used - oldest.approx_bytes)
            evicted.append(oldest)
            self._ram_evicted_count += 1
            self._trivial_dropped_count += int(not oldest.promoted)
        return evicted

    def _evict_ram_for_locked(self, incoming_bytes: int) -> int: return len(self._evict_ram_slots_locked(incoming_bytes))

    def _save_clean_ledger_locked(self, target: str | Path, files: dict[str, int], wal: persist.WalState, delta: int = 0) -> None:
        spent = self._ssd_bytes_written_today + delta
        with dwpd_retry.sidecar_lock(target):
            persist.save_dwpd_ledger(target, self._ssd_day_ordinal, spent, pending_bytes=0,
                                     last_observed_files=files, last_observed_wal=wal)
        self._ssd_bytes_written_today, self._last_file_sizes, self._last_wal_state = spent, files, wal

    def _flush_pending_clean_ledger_locked(self, *, retrying: bool = False) -> None:
        if self._pending_clean_ledger is None:
            return
        cleared, obs = dwpd_retry.flush_pending_clean_ledger(
            self._pending_clean_ledger, cur_day_ordinal=self._ssd_day_ordinal, retrying=retrying,
        )
        if obs is not None:
            self._ssd_bytes_written_today = max(self._ssd_bytes_written_today, obs)
        if cleared:
            self._pending_clean_ledger = None

    def _sync_wal_backfill_locked(self) -> int:
        if self._turnlog_target_path is None:
            return 0
        self._roll_day_locked()
        cur_files = persist.physical_turnlog_sizes(self._turnlog_target_path)
        cur_wal = self._read_wal_carried_locked(self._turnlog_target_path)
        delta = persist.combined_physical_writes(self._last_file_sizes, cur_files, self._last_wal_state, cur_wal)
        if delta > 0 or cur_wal != self._last_wal_state or cur_files != self._last_file_sizes:
            self._save_clean_ledger_locked(self._turnlog_target_path, cur_files, cur_wal, delta)
        return delta

    def _preflight_ssd_bytes_locked(self, logical_est: int, turn_count: int = 0) -> tuple[int, int]:
        if self._turnlog_target_path is None:
            return logical_est, 0
        if self._turnlog is None:
            self._reload_dwpd_locked(self._ssd_day_ordinal)
        self._sync_wal_backfill_locked()
        cur_wal_state = self._read_wal_carried_locked(self._turnlog_target_path)
        cur_wal = max(persist.physical_turnlog_sizes(self._turnlog_target_path)["wal"], cur_wal_state.unbackfilled_unique_bytes)
        wal_write = logical_est + (logical_est // 8) + max(16384, 2048 * turn_count)
        open_overhead = 0 if self._turnlog is not None else (32768 if self._turnlog_target_path.exists() else 65536)
        return wal_write + open_overhead, cur_wal + wal_write

    def _persist_to_turnlog_locked(self, turns: list[dict], logical_est: int, reserved: int) -> tuple[tuple[int, ...], int]:
        target = self._turnlog_target_path
        if target is None:
            self._ssd_bytes_written_today += logical_est
            return (), logical_est
        before_sizes, before_wal = persist.physical_turnlog_sizes(target), self._read_wal_carried_locked(target)
        with dwpd_retry.sidecar_lock(target):
            persist.save_dwpd_ledger(target, self._ssd_day_ordinal, self._ssd_bytes_written_today, pending_bytes=reserved,
                                     pending_kind="append", last_observed_files=before_sizes, last_observed_wal=before_wal)
        try:
            log_handle = self._ensure_turnlog_locked()
            turn_seqs = tuple(log_handle.append_turns(turns))
        except BaseException:
            after_err, after_err_wal = persist.physical_turnlog_sizes(target), self._read_wal_carried_locked(target)
            delta = persist.combined_physical_writes(before_sizes, after_err, before_wal, after_err_wal)
            self._save_clean_ledger_locked(target, after_err, after_err_wal, delta)
            raise
        after_sizes, after_wal = persist.physical_turnlog_sizes(log_handle.path), self._read_wal_carried_locked(log_handle.path)
        charged = max(logical_est, persist.combined_physical_writes(before_sizes, after_sizes, before_wal, after_wal))
        self._save_clean_ledger_locked(log_handle.path, after_sizes, after_wal, charged)
        return turn_seqs, charged

    def _guard_writer_thread(self) -> None:
        handle_now = self._turnlog
        if handle_now is not None and getattr(handle_now, "_writer", None) is threading.current_thread():
            raise events_hooks.TurnLogRefusal("writer_thread_reentry")

    def submit(self, bundle: FlightBundle, *, _session_key: int | None = None,
               retain_mount_in_ring: bool = True) -> tuple[FlightBundle, PromotionReceipt]:
        """Stage bundle in bounded RAM ring and persist promoted runs under the crash-atomic DWPD cap."""
        self._guard_writer_thread()
        if type(bundle.outcome) is not str or bundle.outcome not in _OUTCOMES:
            raise ValueError(f"unknown outcome: {bundle.outcome!r}")
        with self._lock:
            if self._stopped:
                raise RecorderStoppedError("recorder has been shut down")
            if _session_key is not None:
                self._active_ram_bytes.pop(_session_key, None)
            else:
                bundle = _copy_bundle(bundle)
            self._roll_day_locked()
            want_promote, reason = self._policy.decide(bundle)
            ssd_written, turn_seqs, promoted = 0, (), False
            if want_promote:
                turns = persist.build_tbw1_turns(bundle)
                logical_est, new_blobs = persist.estimate_tbw1_bytes(turns, self._inline_threshold, self._persisted_blobs)
                write_res, ckpt_res = self._preflight_ssd_bytes_locked(logical_est, len(turns))
                if self._ssd_bytes_written_today + write_res + ckpt_res > self._max_ssd_bytes_per_day:
                    self._ssd_budget_deferred_count += 1
                    reason = "ssd_budget_exhausted"
                else:
                    turn_seqs, charged = self._persist_to_turnlog_locked(turns, logical_est, write_res)
                    self._persisted_blobs.update(new_blobs)
                    ssd_written, promoted = charged, True
                    self._promoted_count += 1
            final_bundle = bundle.with_persisted_seqs(turn_seqs)
            ring_bundle = (final_bundle if retain_mount_in_ring
                           else replace(final_bundle, t0_mount=None, t0_head=None, post_head=None, partial_workspace=True))
            approx = ring_bundle.approx_ram_bytes()
            active_total = sum(self._active_ram_bytes.values())
            evicted = 0
            if approx + active_total <= self._max_ram_bytes:
                retained = _copy_bundle(ring_bundle)
                evicted = self._evict_ram_for_locked(approx + active_total)
                self._ring.append(_RamSlot(retained, approx, promoted))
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
        with self._lock: return tuple(_copy_bundle(slot.bundle) for slot in self._ring)

    def promoted_receipt(self, run_id: str) -> PromotionReceipt | None:
        if type(run_id) is not str:
            return None
        with self._lock: return self._promoted_receipts.get(run_id)

    def stats(self) -> RecorderStats:
        self._guard_writer_thread()
        with self._lock:
            self._roll_day_locked()
            if not self._stopped:
                self._sync_wal_backfill_locked()
            cap = float(self._ssd_capacity_bytes)
            ram_total = self._ram_bytes_used + sum(self._active_ram_bytes.values())
            return RecorderStats(
                len(self._ring), ram_total, self._max_ram_bytes, self._ram_evicted_count,
                self._trivial_dropped_count, self._promoted_count, self._ssd_bytes_written_today,
                self._max_ssd_bytes_per_day, self._ssd_budget_deferred_count,
                round(self._max_ssd_bytes_per_day / cap, 9), round(self._ssd_bytes_written_today / cap, 9),
            )

    def shutdown(self) -> None:
        """Write-ahead reserve WAL checkpoint bytes and candidate page hashes, release TurnLog, and persist exact delta."""
        handle_now = self._turnlog
        if handle_now is not None and getattr(handle_now, "_writer", None) is threading.current_thread():
            handle_now.close()
        with self._lock:
            self._stopped = True
            self._active_ram_bytes.clear()
            if self._shutting_down:
                return
            handle = self._turnlog
            if handle is None:
                self._flush_pending_clean_ledger_locked(retrying=True)
                return
            self._roll_day_locked()
            self._sync_wal_backfill_locked()
            day_ord, spent_now = self._ssd_day_ordinal, self._ssd_bytes_written_today
            before_wal = self._read_wal_carried_locked(handle.path)
            self._shutting_down = True
        try:
            before_sizes = persist.physical_turnlog_sizes(handle.path)
            wal_reserve = before_wal.unbackfilled_unique_bytes or (before_sizes["wal"] if before_wal.page_size == 0 else 0)
            page_hashes = persist.snapshot_db_page_hashes(handle.path, before_wal)
            if wal_reserve > 0 or page_hashes:
                with dwpd_retry.sidecar_lock(handle.path):
                    persist.save_dwpd_ledger(handle.path, day_ord, spent_now, pending_bytes=wal_reserve,
                                             pending_kind="checkpoint", last_observed_files=before_sizes,
                                             last_observed_wal=before_wal, pending_page_hashes=page_hashes)
            handle.close()
            after_sizes = persist.physical_turnlog_sizes(handle.path)
            with self._lock:
                self._turnlog = None
                after_wal = self._read_wal_carried_locked(handle.path)
                checkpoint_delta = persist.combined_physical_writes(before_sizes, after_sizes, before_wal, after_wal)
                self._roll_day_locked()
                self._ssd_bytes_written_today += checkpoint_delta
                self._last_file_sizes, self._last_wal_state = after_sizes, after_wal
                self._pending_clean_ledger = (handle.path, self._ssd_day_ordinal,
                                              self._ssd_bytes_written_today, after_sizes, after_wal)
                self._flush_pending_clean_ledger_locked()
        finally:
            with self._lock:
                self._shutting_down = False

def load_persisted_steps(log_handle: TurnLog, turn_seqs: tuple[int, ...]) -> list[dict]:
    return [log_handle.read_turn(seq) for seq in turn_seqs]

def load_bundle_from_turnlog(source: str | Path | TurnLog, run_id: str, *, inline_threshold: int = 4096, k: int = 9) -> FlightBundle:
    return persist.reconstruct_bundle_from_turns(source, run_id, inline_threshold=inline_threshold, k=k)
