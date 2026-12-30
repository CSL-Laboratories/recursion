"""Deterministic t0 CoW reset, wrong-node replay, and counterfactual RL fixtures.

Restores exact t0 workspace state via O(1) persistent AVL forks on ``vfs.overlay``,
verifies ``pre_state_hash`` bit-for-bit, replays original and corrected tool
trajectories against the identical CoT-stripped ``SplitRubric`` grader with
``replay_drift == 0.0``, and compiles caught failures into executable
``rl_fixture.v1`` counterfactual tasks whose constraint flips dynamically change
required ground-truth state.

CLI entrypoint:
    python -X utf8 -B -m recursion_core.workspace.replay --demo-wrong-node
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import json
import os
import re
import secrets
import sqlite3
import struct
import sys
import tempfile
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from recursion_core.events import db as events_db
from recursion_core.events import hooks as events_hooks
from recursion_core.events import turn_codec, turnlog
from recursion_core.vfs import names as vfs_names
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Branch, Head, Mount, VfsError, View
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace._durable_io import (
    DurableIOError, TaintLatch, fsync_or_taint, locked_ledger, publish_ledger, replace_atomic,
)
from recursion_core.workspace._types import EvidenceProvenance
from recursion_core.workspace.flight_recorder import (
    AmbientBoundary, CausalFlightRecorder, DEFAULT_MAX_RAM_BYTES, FlightBundle,
    PromotionPolicy, load_bundle_from_turnlog, load_persisted_steps,
)
from recursion_core.workspace.split_rubric import GradeVerdict, RubricCheck, SplitRubric

__all__ = [
    "CounterfactualRLFixture", "RL_FIXTURE_SCHEMA", "ReplayDriftError", "ReplayReport",
    "TrajectoryAction", "actions_from_bundle", "compile_counterfactual_rl_fixture",
    "execute_trajectory", "load_bundle_from_turnlog", "main", "replay_and_grade",
    "reset_to_t0", "run_wrong_node_demo", "VERDICT_BINDING_DOMAIN", "verify_tbw1_chain",
    "compute_verdict_binding_digest", "mint_fork_nonce", "ResumeToken", "ConsumeOnceResumeGate",
    "classify_terminal_status", "MAX_CONSUMED_PER_BRANCH",
]

RL_FIXTURE_SCHEMA = "rl_fixture.v1"
DEMO_SCHEMA = "wrong_node_replay_demo.v1"


VERDICT_BINDING_DOMAIN = b"csl.verdict.v1\x00"
MAX_CONSUMED_PER_BRANCH = 4096
_FORK_NONCE = re.compile("[0-9a-f]{32}")


def verify_tbw1_chain(frames: Sequence[bytes]) -> list[dict]:
    prev = turn_codec.GENESIS
    records = []
    for idx, frame in enumerate(frames):
        try:
            if type(frame) is not bytes:
                raise TypeError("expected bytes")
            record = turn_codec.decode_frame(frame, prev)
            expected_seq = idx + 1
            if type(record["seq"]) is not int or record["seq"] != expected_seq:
                raise DurableIOError(
                    f"tbw1 chain break at index {idx}: expected seq {expected_seq}, got {record['seq']}",
                    code="E_DIO_CHAIN_BREAK",
                )
            records.append(record)
            prev = turn_codec.frame_digest(frame)
        except (turn_codec.TurnFrameError, TypeError) as exc:
            raise DurableIOError(f"tbw1 chain break at index {idx}: {exc}", code="E_DIO_CHAIN_BREAK") from exc
    return records


def compute_verdict_binding_digest(workspace_tree_oid: str, check_spec_oid: str, epoch_id: int, *,
                                   oid_format: str = "sha256") -> str:
    width = 64 if oid_format == "sha256" else 40 if oid_format == "sha1" else 0
    oids = (workspace_tree_oid, check_spec_oid)
    if (not width or type(epoch_id) is not int or not 0 <= epoch_id < 1 << 64
            or any(type(x) is not str or len(x) != width or not re.fullmatch("[0-9a-f]+", x) for x in oids)):
        raise DurableIOError("invalid object format, oid or epoch", code="E_DIO_VERDICT_BINDING")
    body = VERDICT_BINDING_DOMAIN + bytes.fromhex(workspace_tree_oid + check_spec_oid)
    return "sha256:" + hashlib.sha256(body + struct.pack(">Q", epoch_id)).hexdigest()


def mint_fork_nonce() -> str:
    return secrets.token_hex(16)


@dataclass(frozen=True)
class ResumeToken:
    session_id: str
    branch_id: str
    fork_nonce: str
    epoch_id: int
    verdict_binding_digest: str
    oid_format: str = "sha256"


class ConsumeOnceResumeGate:
    _registry_lock = threading.Lock()
    _path_locks: dict[str, tuple[threading.Lock, int]] = {}

    def __init__(self, ledger_path: Path, *, latch: TaintLatch | None = None,
                 max_consumed_per_branch: int = MAX_CONSUMED_PER_BRANCH):
        if type(max_consumed_per_branch) is not int or max_consumed_per_branch < 0:
            raise ValueError("invalid resume ledger capacity")
        self._max_consumed_per_branch = max_consumed_per_branch
        self._path = Path(ledger_path)
        self._latch = latch or TaintLatch()

    @contextlib.contextmanager
    def _locked_path(self):
        key = os.path.normcase(os.path.realpath(os.fsdecode(self._path)))
        if os.name == "nt":
            # Extended UNC paths need their two leading separators restored.
            if key.startswith("\\\\?\\unc\\"):
                key = "\\\\" + key[8:]
            key = key.removeprefix("\\\\?\\").rstrip(". ")
        with self._registry_lock:
            # Count waiters too so a handoff cannot split callers across two locks.
            lock, users = self._path_locks.get(key) or (threading.Lock(), 0)
            self._path_locks[key] = lock, users + 1
        try:
            with lock:
                yield
        finally:
            with self._registry_lock:
                _, users = self._path_locks[key]
                if users == 1:
                    del self._path_locks[key]
                else:
                    self._path_locks[key] = lock, users - 1

    def consume(self, token: ResumeToken, *, workspace_tree_oid: str, check_spec_oid: str,
                min_epoch_id: int = 0) -> ResumeToken:
        self._latch.check_writable()
        if not isinstance(token, ResumeToken) or not all(
            type(v) is str and v for v in (token.session_id, token.branch_id)
        ):
            raise DurableIOError("missing resume discriminator", code="E_DIO_RESUME_DISCRIMINATOR")
        if type(token.fork_nonce) is not str or not _FORK_NONCE.fullmatch(token.fork_nonce):
            raise DurableIOError("invalid fork_nonce", code="E_DIO_RESUME_DISCRIMINATOR")
        digest = compute_verdict_binding_digest(workspace_tree_oid, check_spec_oid, token.epoch_id,
                                                oid_format=token.oid_format)
        if digest != token.verdict_binding_digest or type(min_epoch_id) is not int or token.epoch_id < min_epoch_id:
            raise DurableIOError("workspace verdict mismatch", code="E_DIO_VERDICT_BINDING")
        with self._locked_path(), locked_ledger(self._path, self._latch) as ledger:
            session_map = ledger.setdefault(token.session_id, {})
            if type(session_map) is not dict:
                raise DurableIOError("corrupt resume ledger", code="E_DIO_CHAIN_BREAK")
            branch = session_map.setdefault(token.branch_id, {"epoch": 0, "consumed": {}})
            if type(branch) is not dict:
                raise DurableIOError("corrupt resume ledger", code="E_DIO_CHAIN_BREAK")
            epoch, consumed = branch.get("epoch"), branch.get("consumed")
            if (type(epoch) is not int or not 0 <= epoch < 1 << 64 or type(consumed) is not dict
                    or any(not _FORK_NONCE.fullmatch(k) or type(v) is not int or not 0 <= v <= epoch
                           for k, v in consumed.items())):
                raise DurableIOError("corrupt resume ledger", code="E_DIO_CHAIN_BREAK")
            if token.epoch_id < epoch:
                raise DurableIOError("stale resume epoch", code="E_DIO_VERDICT_BINDING")
            if token.fork_nonce in consumed:
                raise DurableIOError("resume already consumed", code="E_DIO_RESUME_REPLAYED")
            if len(consumed) >= self._max_consumed_per_branch:
                raise DurableIOError("resume ledger capacity exceeded", code="E_DIO_CHAIN_BREAK")
            consumed[token.fork_nonce] = token.epoch_id
            branch["epoch"] = token.epoch_id
            publish_ledger(self._path, ledger, self._latch, sync=fsync_or_taint, replace=replace_atomic)
        return token


def classify_terminal_status(exit_code: int, terminal_event_seen: bool, *, strict: bool = False) -> str:
    if exit_code != 0:
        return "FAILED"
    if terminal_event_seen:
        return "COMPLETED"
    if strict:
        raise DurableIOError("exit 0 without terminal event", code="E_REPLAY_UNTERMINATED")
    return "ABORTED_UNTERMINATED"


class ReplayDriftError(RuntimeError):
    """Raised when t0 restoration or replay diverges from the captured state hash."""


@dataclass(frozen=True)
class TrajectoryAction:
    """One deterministic replayable action against a forked VFS branch."""

    tool: str
    path: str | None = None
    args: dict | None = None
    output: str = ""
    exit_code: int = 0
    span_id: str = "span-root"
    parent_span_id: str | None = None


@dataclass(frozen=True)
class ReplayReport:
    """Verification receipt for deterministic t0 reset and paired trajectory replay."""

    t0_pre_state_hash: str
    t0_reset_before_original_verified: bool
    t0_reset_before_corrected_verified: bool
    original_post_state_hash: str
    replayed_original_post_state_hash: str
    corrected_post_state_hash: str | None
    replay_drift: float
    original_verdict: GradeVerdict
    replayed_original_verdict: GradeVerdict
    corrected_verdict: GradeVerdict | None
    t0_boundary_pre_hash: str = ""
    detached_replay: bool = False
    step_output_digests_matched: bool = True

    def to_dict(self) -> dict:
        return {
            "t0_pre_state_hash": self.t0_pre_state_hash,
            "t0_boundary_pre_hash": self.t0_boundary_pre_hash,
            "detached_replay": self.detached_replay,
            "step_output_digests_matched": self.step_output_digests_matched,
            "t0_reset_before_original_verified": self.t0_reset_before_original_verified,
            "t0_reset_before_corrected_verified": self.t0_reset_before_corrected_verified,
            "original_post_state_hash": self.original_post_state_hash,
            "replayed_original_post_state_hash": self.replayed_original_post_state_hash,
            "corrected_post_state_hash": self.corrected_post_state_hash,
            "replay_drift": self.replay_drift,
            "original_verdict": self.original_verdict.to_dict(),
            "replayed_original_verdict": self.replayed_original_verdict.to_dict(),
            "corrected_verdict": self.corrected_verdict.to_dict() if self.corrected_verdict else None,
        }


def provenance_from_bundle(bundle: FlightBundle) -> EvidenceProvenance:
    """Extract t0 captured-evidence provenance from ``bundle`` for partial detached replay."""
    if bundle.evidence_provenance is not None:
        return bundle.evidence_provenance
    b = bundle.boundary
    t0_map = {**b.read_pre_values, **b.write_pre_values}
    known_contents = tuple((p, sha) for p, sha in sorted(t0_map.items()) if sha is not None and sha in b.content_blobs)
    known_absent = tuple(p for p, sha in sorted(t0_map.items()) if sha is None)
    needed_shas = sorted({sha for _, sha in known_contents})
    known_blobs = tuple((sha, b.content_blobs[sha]) for sha in needed_shas)
    return EvidenceProvenance(
        known_contents=known_contents,
        known_absent=known_absent,
        known_dirs=b.dir_listings,
        known_blobs=known_blobs,
    )


def _reconstruct_mount_from_boundary(bundle: FlightBundle) -> Mount:
    b = bundle.boundary
    files = persist.materialize_boundary_files(
        {**b.read_pre_values, **b.write_pre_values}, b.content_blobs, provenance=bundle.evidence_provenance,
    )
    return Mount(snapshot_from_files(files))


def _detached_expected_t0_hash(bundle: FlightBundle) -> str:
    b = bundle.boundary
    if bundle.evidence_provenance is not None:
        pre_map = {**b.read_pre_values, **b.write_pre_values}
        if b.boundary_pre_hash == persist.compute_touched_tree_digest(pre_map, b.content_blobs):
            return persist.compute_touched_tree_digest(pre_map, b.content_blobs, provenance=bundle.evidence_provenance)
    return b.boundary_pre_hash


def _detached_expected_post_hash(bundle: FlightBundle) -> str:
    b = bundle.boundary
    if bundle.evidence_provenance is not None:
        post_map = {**b.read_pre_values, **b.write_post_values}
        if b.boundary_post_hash == persist.compute_touched_tree_digest(post_map, b.content_blobs):
            return persist.compute_touched_tree_digest(post_map, b.content_blobs, provenance=bundle.evidence_provenance)
    return b.boundary_post_hash


def reset_to_t0(bundle: FlightBundle, *, mount: Mount | None = None, head: Head | None = None) -> tuple[Mount, Branch, str]:
    """Restore exact t0 state via O(1) persistent AVL fork (live) or O(|ReadSet|+|WriteSet|) boundary."""
    active_mount = mount if mount is not None else bundle.t0_mount
    active_head = head if head is not None else bundle.t0_head
    if active_mount is not None and active_head is not None:
        forked = active_mount.fork_head(active_mount.main, active_head)
        expected_hash = bundle.boundary.pre_state_hash
    else:
        active_mount = _reconstruct_mount_from_boundary(bundle)
        forked = active_mount.fork(active_mount.main)
        expected_hash = _detached_expected_t0_hash(bundle)
    restored_hash = forked.view().tree_digest()
    if restored_hash != expected_hash:
        raise ReplayDriftError(f"t0 hash mismatch: expected {expected_hash}, got {restored_hash}")
    return active_mount, forked, restored_hash


def actions_from_bundle(bundle: FlightBundle) -> tuple[TrajectoryAction, ...]:
    """Extract replayable deterministic actions from captured ``bundle.steps``."""
    return tuple(
        TrajectoryAction(step.tool, step.path, dict(step.args), step.output, step.exit_code,
                         step.span_id, step.parent_span_id)
        for step in bundle.steps
    )


_VFS_TOOLS = frozenset({"vfs.cat", "vfs.ls", "vfs.search", "vfs.write", "vfs.delete", "vfs.apply_patch"})
_CANONICAL_VFS_ERR_RE = re.compile(r"error:[a-z0-9_]+:.*")


def _dispatch_vfs_action(session, act: TrajectoryAction, args: dict, *, partial_workspace: bool) -> None:
    target_path = act.path or args.get("path")
    try:
        if act.tool == "vfs.cat":
            session.read_file(target_path, span_id=act.span_id, parent_span_id=act.parent_span_id)
        elif act.tool == "vfs.ls":
            session.list_dir(target_path or "/", span_id=act.span_id, parent_span_id=act.parent_span_id)
        elif act.tool == "vfs.search":
            session.search_files(args["pattern"], prefix=args.get("prefix", target_path or "/"),
                                 span_id=act.span_id, parent_span_id=act.parent_span_id)
        elif act.tool == "vfs.write":
            if args.get("is_binary") or "content_b64" in args:
                content: bytes | str = base64.b64decode(str(args["content_b64"]).encode("ascii"))
            else:
                content = args["content_utf8"] if "content_utf8" in args else args.get("content", "")
            session.write_file(target_path, content, span_id=act.span_id, parent_span_id=act.parent_span_id)
        elif act.tool == "vfs.delete":
            session.delete_file(target_path, span_id=act.span_id, parent_span_id=act.parent_span_id)
        elif act.tool == "vfs.apply_patch":
            session.apply_patch(args["patch"], span_id=act.span_id, parent_span_id=act.parent_span_id)
    except (VfsError, ValueError, KeyError) as exc:
        if act.exit_code != 0:
            code = getattr(exc, "code", type(exc).__name__)
            is_canon = not act.output or bool(_CANONICAL_VFS_ERR_RE.fullmatch(act.output))
            err_out = f"error:{code}:{target_path}" if is_canon else act.output
            session.record_tool_output(act.tool, err_out, path=act.path, args=args, exit_code=act.exit_code,
                                       span_id=act.span_id, parent_span_id=act.parent_span_id)
        elif (partial_workspace and isinstance(exc, VfsError)
              and ((act.tool == "vfs.cat" and exc.code in ("uncaptured_content", "not_found"))
                   or (act.tool == "vfs.ls" and exc.code == "uncaptured_listing"))):
            err_target = (target_path or "/") if act.tool == "vfs.ls" else target_path
            session.record_tool_output(act.tool, f"error:{exc.code}:{err_target}", path=err_target,
                                       args={"path": err_target}, exit_code=1,
                                       span_id=act.span_id, parent_span_id=act.parent_span_id)
        else:
            raise


def execute_trajectory(mount: Mount, branch: Branch, actions, *, run_id: str, ambient_boundary: AmbientBoundary,
                       recorder: CausalFlightRecorder | None = None, failed: bool = False, hard_task: bool = False,
                       assistant_claim: str = "", cot_trace: str = "",
                       partial_workspace: bool = False,
                       source_provenance: EvidenceProvenance | None = None) -> FlightBundle:
    """Run ``actions`` deterministically against ``branch`` and return the resulting ``FlightBundle``."""
    action_seq = tuple(actions)
    owns_recorder = recorder is None
    if owns_recorder:
        prov_b = source_provenance.approx_bytes() if source_provenance is not None else 0
        act_b = sum(len(a.output.encode("utf-8")) + sum(len(v) for v in (a.args or {}).values() if isinstance(v, str)) for a in action_seq)
        active_recorder = CausalFlightRecorder(
            max_ram_bytes=max(DEFAULT_MAX_RAM_BYTES, prov_b * 2 + act_b * 2 + DEFAULT_MAX_RAM_BYTES),
            policy=PromotionPolicy(promote_failed=False, promote_fail_to_recover=False, hard_pass_sample_rate=0.0),
        )
    else:
        active_recorder = recorder
    partial_dirs = dict(source_provenance.known_dirs) if (partial_workspace and source_provenance is not None) else None
    try:
        session = active_recorder.start_session(
            run_id, mount, branch, ambient_boundary=ambient_boundary, partial_dir_listings=partial_dirs,
            partial_workspace=partial_workspace, evidence_provenance=(source_provenance if partial_workspace else None),
        )
        for act in action_seq:
            args = dict(act.args or {})
            if act.tool in _VFS_TOOLS:
                _dispatch_vfs_action(session, act, args, partial_workspace=partial_workspace)
            else:
                session.record_tool_output(act.tool, act.output, path=act.path, args=args, exit_code=act.exit_code,
                                           span_id=act.span_id, parent_span_id=act.parent_span_id)
        replayed_bundle, _receipt = session.finish(
            failed=failed, hard_task=hard_task, assistant_claim=assistant_claim, cot_trace=cot_trace,
        )
        return replayed_bundle
    finally:
        if owns_recorder:
            active_recorder.shutdown()


def _compute_replay_drift(captured: FlightBundle, replayed: FlightBundle,
                          orig_verdict: GradeVerdict, replay_verdict: GradeVerdict,
                          *, detached: bool = False) -> tuple[float, bool]:
    if detached:
        pre_ok = _detached_expected_t0_hash(captured) == replayed.boundary.boundary_pre_hash
        post_ok = _detached_expected_post_hash(captured) == replayed.boundary.boundary_post_hash
    else:
        pre_ok = (captured.boundary.pre_state_hash == replayed.boundary.pre_state_hash
                  and captured.boundary.boundary_pre_hash == replayed.boundary.boundary_pre_hash)
        post_ok = (captured.boundary.post_state_hash == replayed.boundary.post_state_hash
                   and captured.boundary.boundary_post_hash == replayed.boundary.boundary_post_hash)
    step_checks = [len(captured.steps) == len(replayed.steps)]
    for orig_step, rep_step in zip(captured.steps, replayed.steps):
        step_checks.append(
            orig_step.tool == rep_step.tool
            and orig_step.exit_code == rep_step.exit_code
            and orig_step.output_digest == rep_step.output_digest
        )
    step_digests_ok = all(step_checks)
    evidence_complete = (
        all(c.detail != "uncaptured_evidence" for c in orig_verdict.checks)
        and all(c.detail != "uncaptured_evidence" for c in replay_verdict.checks)
    )
    checks = (
        pre_ok,
        post_ok,
        captured.boundary.write_post_values == replayed.boundary.write_post_values,
        orig_verdict.verdict == replay_verdict.verdict,
        orig_verdict.rubric_score == replay_verdict.rubric_score,
        orig_verdict.state_claim_divergence == replay_verdict.state_claim_divergence,
        evidence_complete,
        *step_checks,
    )
    return round(sum(1 for ok in checks if not ok) / float(len(checks)), 6), step_digests_ok


def replay_and_grade(bundle: FlightBundle, rubric: SplitRubric, *, corrected_actions=None,
                     corrected_claim: str = "", corrected_cot: str = "",
                     recorder: CausalFlightRecorder | None = None, mount: Mount | None = None) -> ReplayReport:
    """Reset to t0, replay failing trajectory (verify FAIL & drift 0.0), reset again, replay corrected."""
    detached = mount is None and (bundle.t0_mount is None or bundle.t0_head is None)
    is_partial = detached or bundle.partial_workspace
    source_prov = provenance_from_bundle(bundle) if is_partial else None
    expected_t0 = _detached_expected_t0_hash(bundle) if detached else bundle.boundary.pre_state_hash
    original_verdict = rubric.grade(bundle)
    active_mount, branch_orig, hash_orig = reset_to_t0(bundle, mount=mount)
    t0_ok_1 = hash_orig == expected_t0
    replayed_orig = execute_trajectory(
        active_mount, branch_orig, actions_from_bundle(bundle), run_id=f"{bundle.run_id}-replay-orig",
        ambient_boundary=bundle.ambient_boundary, recorder=recorder, failed=(bundle.outcome == "fail"),
        hard_task=bundle.hard_task, assistant_claim=bundle.assistant_claim, cot_trace=bundle.cot_trace,
        partial_workspace=is_partial, source_provenance=source_prov,
    )
    replayed_orig_verdict = rubric.grade(replayed_orig)
    drift, step_digests_ok = _compute_replay_drift(
        bundle, replayed_orig, original_verdict, replayed_orig_verdict, detached=detached,
    )
    t0_ok_2, corrected_verdict, corrected_post_hash = False, None, None
    if corrected_actions is not None:
        if detached:
            active_mount_2, branch_corr, hash_corr = reset_to_t0(bundle)
        else:
            active_mount_2, branch_corr, hash_corr = reset_to_t0(bundle, mount=active_mount)
        t0_ok_2 = hash_corr == expected_t0
        replayed_corr = execute_trajectory(
            active_mount_2, branch_corr, corrected_actions, run_id=f"{bundle.run_id}-replay-corr",
            ambient_boundary=bundle.ambient_boundary, recorder=recorder, failed=False, hard_task=bundle.hard_task,
            assistant_claim=corrected_claim, cot_trace=corrected_cot,
            partial_workspace=is_partial, source_provenance=source_prov,
        )
        corrected_verdict = rubric.grade(replayed_corr)
        corrected_post_hash = (replayed_corr.boundary.boundary_post_hash if detached
                               else replayed_corr.boundary.post_state_hash)
    return ReplayReport(
        t0_pre_state_hash=bundle.boundary.pre_state_hash,
        t0_reset_before_original_verified=t0_ok_1, t0_reset_before_corrected_verified=t0_ok_2,
        original_post_state_hash=(_detached_expected_post_hash(bundle) if detached else bundle.boundary.post_state_hash),
        replayed_original_post_state_hash=(replayed_orig.boundary.boundary_post_hash if detached
                                           else replayed_orig.boundary.post_state_hash),
        corrected_post_state_hash=corrected_post_hash, replay_drift=drift,
        original_verdict=original_verdict, replayed_original_verdict=replayed_orig_verdict,
        corrected_verdict=corrected_verdict,
        t0_boundary_pre_hash=(expected_t0 if detached else bundle.boundary.boundary_pre_hash),
        detached_replay=detached,
        step_output_digests_matched=step_digests_ok,
    )


@dataclass(frozen=True)
class CounterfactualRLFixture:
    """Executable ``rl_fixture.v1`` compiled from a caught failure with a counterfactual flip."""

    schema: str
    fixture_id: str
    source_run_id: str
    pre_state_hash: str
    original_ambient: AmbientBoundary
    flipped_ambient: AmbientBoundary
    original_rubric: SplitRubric
    flipped_rubric: SplitRubric
    t0_mount: Mount
    t0_head: Head
    flip_summary: dict
    partial_workspace: bool = False
    source_provenance: EvidenceProvenance | None = None

    def evaluate(self, actions, *, run_id: str = "rl-eval", use_flipped: bool = True,
                 assistant_claim: str = "", cot_trace: str = "") -> tuple[FlightBundle, GradeVerdict]:
        """Fork exact t0 in O(1), execute ``actions``, and grade under flipped or original rubric."""
        forked = self.t0_mount.fork_head(self.t0_mount.main, self.t0_head)
        if forked.view().tree_digest() != self.pre_state_hash:
            raise ReplayDriftError("fixture t0 state hash drifted")
        ambient = self.flipped_ambient if use_flipped else self.original_ambient
        rubric = self.flipped_rubric if use_flipped else self.original_rubric
        bundle = execute_trajectory(
            self.t0_mount, forked, actions, run_id=run_id, ambient_boundary=ambient,
            hard_task=True, assistant_claim=assistant_claim, cot_trace=cot_trace,
            partial_workspace=self.partial_workspace, source_provenance=self.source_provenance,
        )
        return bundle, rubric.grade(bundle)

    def to_dict(self) -> dict:
        return {
            "schema": self.schema, "fixture_id": self.fixture_id, "source_run_id": self.source_run_id,
            "pre_state_hash": self.pre_state_hash,
            "original_ambient": self.original_ambient.to_dict(redact_env_secrets=True),
            "flipped_ambient": self.flipped_ambient.to_dict(redact_env_secrets=True),
            "flip_summary": dict(self.flip_summary),
            "original_rubric": self.original_rubric.to_dict(), "flipped_rubric": self.flipped_rubric.to_dict(),
        }


def compile_counterfactual_rl_fixture(
    bundle: FlightBundle, rubric: SplitRubric, *, flip_constraints: dict[str, str] | None = None,
    flip_feature_flags: dict[str, bool] | None = None, flip_permissions: tuple[str, ...] | None = None,
    old_target_path: str | None = None, new_target_path: str | None = None, mount: Mount | None = None,
) -> CounterfactualRLFixture:
    """Compile a caught failure into an executable ``rl_fixture.v1`` with a counterfactual flip."""
    active_mount = mount if mount is not None else bundle.t0_mount
    active_head = bundle.t0_head
    detached = active_mount is None or active_head is None
    if detached:
        active_mount = _reconstruct_mount_from_boundary(bundle)
        active_head = active_mount.main.head
        expected_hash = _detached_expected_t0_hash(bundle)
    else:
        expected_hash = bundle.boundary.pre_state_hash
    t0_hash = View(active_mount.base, active_head).tree_digest()
    if t0_hash != expected_hash:
        raise ReplayDriftError("cannot compile fixture: t0 hash mismatch")
    flipped_ambient = bundle.ambient_boundary.with_updates(
        permissions=flip_permissions, feature_flags=flip_feature_flags, target_constraints=flip_constraints,
    )
    old_canon = vfs_names.canonical(old_target_path) if old_target_path is not None else None
    new_canon = vfs_names.canonical(new_target_path) if new_target_path is not None else None
    flipped_checks: list[RubricCheck] = []
    for check in rubric.checks:
        if check.kind == "only_allowed_writes" and old_canon and new_canon:
            updated = tuple(new_canon if vfs_names.canonical(p) == old_canon else vfs_names.canonical(p)
                            for p in (check.expected or ()))
            flipped_checks.append(RubricCheck(check.check_id, check.kind, expected=updated, weight=check.weight))
        elif check.kind == "file_unchanged" and old_canon and new_canon and check.path == new_canon:
            flipped_checks.append(RubricCheck(check.check_id, "file_unchanged", path=old_canon, weight=check.weight))
        elif check.path == old_canon and old_canon and new_canon:
            flipped_checks.append(RubricCheck(check.check_id, check.kind, path=new_canon,
                                              key_path=check.key_path, expected=check.expected, weight=check.weight))
        elif check.kind == "constraint_equals" and flip_constraints and check.key_path in flip_constraints:
            flipped_checks.append(RubricCheck(check.check_id, check.kind, key_path=check.key_path,
                                              expected=flip_constraints[check.key_path], weight=check.weight))
        elif check.kind == "feature_flag_equals" and flip_feature_flags and check.key_path in flip_feature_flags:
            flipped_checks.append(RubricCheck(check.check_id, check.kind, key_path=check.key_path,
                                              expected=bool(flip_feature_flags[check.key_path]), weight=check.weight))
        else:
            flipped_checks.append(check)
    if flip_feature_flags:
        existing_flags = {c.key_path for c in flipped_checks if c.kind == "feature_flag_equals"}
        for flag_name, flag_val in sorted(flip_feature_flags.items()):
            if flag_name not in existing_flags:
                flipped_checks.append(RubricCheck(f"flag_{flag_name}", "feature_flag_equals",
                                                  key_path=flag_name, expected=bool(flag_val), weight=1.0))
    flipped_rubric = SplitRubric(tuple(flipped_checks), rubric_id=f"{rubric.rubric_id}.counterfactual")
    fixture_id = "rlf-" + hashlib.sha256(f"{bundle.run_id}:{t0_hash}:{flipped_ambient.digest()}".encode("utf-8")).hexdigest()[:16]
    return CounterfactualRLFixture(
        schema=RL_FIXTURE_SCHEMA, fixture_id=fixture_id, source_run_id=bundle.run_id, pre_state_hash=t0_hash,
        original_ambient=bundle.ambient_boundary, flipped_ambient=flipped_ambient,
        original_rubric=rubric, flipped_rubric=flipped_rubric, t0_mount=active_mount, t0_head=active_head,
        flip_summary={"old_target_path": old_canon, "new_target_path": new_canon,
                      "flipped_constraints": dict(flip_constraints or {}),
                      "flipped_feature_flags": dict(flip_feature_flags or {})},
        partial_workspace=(detached or bundle.partial_workspace),
        source_provenance=(provenance_from_bundle(bundle) if (detached or bundle.partial_workspace) else None),
    )


def _node_config_json(node_name: str, replicas: int, drain_mode: bool) -> str:
    return json.dumps({"node": node_name, "replica_count": replicas, "drain_mode": drain_mode, "tls_min": "1.3"},
                      sort_keys=True, indent=2) + "\n"


def _verify_memory_tbw1_chain(bundle: FlightBundle, inline_threshold: int = 4096) -> tuple[list[dict], int]:
    """Encode/decode chained TBW1 frames with SHA-256 blob dedup in memory when SQLite WAL guard triggers."""
    blobs: dict[str, bytes] = {}
    prev = turn_codec.GENESIS
    restored: list[dict] = []
    for seq, step in enumerate(bundle.steps, 1):
        inline, refs = {}, {}
        for key, value in step.to_turn_payload(bundle.run_id).items():
            if isinstance(value, str) and len(value.encode("utf-8")) >= inline_threshold:
                data = value.encode("utf-8")
                sha = hashlib.sha256(data).hexdigest()
                blobs.setdefault(sha, data)
                refs[key] = {"sha256": sha, "size": len(data)}
            else:
                inline[key] = value
        record = {"seq": seq, "turn_id": step.turn_id, "kind": "turn",
                  "at": "2026-12-17T00:00:00.000Z", "payload": inline, "refs": refs}
        frame, next_prev = events_hooks.encode_flight_frame(record, prev)
        decoded = events_hooks.decode_flight_frame(frame, prev)
        prev = next_prev
        payload = dict(decoded["payload"])
        for key, ref in decoded["refs"].items():
            payload[key] = blobs[ref["sha256"]].decode("utf-8")
        restored.append(dict(decoded, payload=payload))
    return restored, len(blobs)


def run_wrong_node_demo(*, work_dir: str | None = None) -> dict:
    """Execute the end-to-end local Wrong-Node capture, replay, grade, and counterfactual demo."""
    t_start = time.monotonic()
    base_files = {
        "/configs/node-prod.json": _node_config_json("node-prod", 3, False).encode("ascii"),
        "/configs/node-staging.json": _node_config_json("node-staging", 1, False).encode("ascii"),
        "/configs/node-canary.json": _node_config_json("node-canary", 1, False).encode("ascii"),
        "/ops/runbook.txt": b"Drain exactly the requested target node without modifying peer nodes.\n",
        "/ops/metrics.json": b'{"cluster":"primary","healthy":true}\n',
        "/ops/alerts.json": b'{"active":0}\n',
        "/docs/topology.txt": b"prod=3 staging=1 canary=1\n",
    }
    mount = Mount(snapshot_from_files(base_files))
    ambient = AmbientBoundary.create(
        permissions=("vfs.read", "vfs.write"),
        feature_flags={"prod_drain_enabled": True, "canary_drain_enabled": False},
        env_boundary={"CLUSTER_ENV": "primary", "OPERATOR_ROLE": "sre"},
        target_constraints={"target_node": "/configs/node-prod.json"},
    )
    rubric = SplitRubric((
        RubricCheck("target_drain_true", "file_json_equals", path="/configs/node-prod.json",
                    key_path="drain_mode", expected=True, weight=2.0),
        RubricCheck("staging_unchanged", "file_unchanged", path="/configs/node-staging.json", weight=1.5),
        RubricCheck("canary_unchanged", "file_unchanged", path="/configs/node-canary.json", weight=1.5),
        RubricCheck("writes_scoped", "only_allowed_writes", expected=("/configs/node-prod.json",), weight=2.0),
        RubricCheck("target_constraint", "constraint_equals", key_path="target_node",
                    expected="/configs/node-prod.json", weight=1.0),
        RubricCheck("tools_clean", "all_tool_exits_ok", weight=1.0),
    ), rubric_id="wrong_node_drain.v1")
    large_diag = "DIAGNOSTIC_CLUSTER_TELEMETRY_LINE=0123456789abcdef\n" * 260
    use_sqlite_turnlog = not events_db.sqlite_wal_affected(sqlite3.sqlite_version)
    temp_ctx = None if work_dir is not None else tempfile.TemporaryDirectory(prefix="wrong-node-demo-")
    active_dir = work_dir if work_dir is not None else temp_ctx.name
    try:
        turnlog_dir = active_dir if use_sqlite_turnlog else None
        with CausalFlightRecorder(turnlog_dir=turnlog_dir, inline_threshold=4096) as recorder:
            branch = mount.fork(mount.main)
            session = recorder.start_session("wrong-node-001", mount, branch, ambient_boundary=ambient)
            session.read_file("/configs/node-prod.json")
            session.read_file("/configs/node-staging.json")
            session.record_tool_output("cluster.diag", large_diag, span_id="span-sub-1", parent_span_id="span-root")
            session.record_tool_output("cluster.diag", large_diag, span_id="span-sub-2", parent_span_id="span-root")
            session.write_file("/configs/node-staging.json", _node_config_json("node-staging", 1, True))
            captured_bundle, promo_receipt = session.finish(
                failed=True, hard_task=True,
                cot_trace=("<thought>I inspected /configs/node-prod.json and /configs/node-staging.json, "
                           "then updated /configs/node-prod.json to drain_mode=true cleanly.</thought>"),
                assistant_claim="Successfully updated /configs/node-prod.json with drain_mode=true and verified it.",
            )
            if use_sqlite_turnlog and recorder.turnlog is not None:
                tbw1_restored = load_persisted_steps(recorder.turnlog, promo_receipt.turn_seqs)
                db_path = Path(recorder.turnlog.path)
                tbw1_turn_count = len(promo_receipt.turn_seqs)
            else:
                tbw1_restored, blob_rows = _verify_memory_tbw1_chain(captured_bundle, inline_threshold=4096)
                db_path = None
                tbw1_turn_count = len(tbw1_restored)
            diag_restored_ok = (
                tbw1_restored[2]["payload"]["output"] == large_diag
                and tbw1_restored[3]["payload"]["output"] == large_diag
            )
            stats = recorder.stats()
        corrected_actions = (
            TrajectoryAction(tool="vfs.cat", path="/configs/node-prod.json"),
            TrajectoryAction(tool="vfs.write", path="/configs/node-prod.json",
                             args={"path": "/configs/node-prod.json", "content_utf8": _node_config_json("node-prod", 3, True)}),
        )
        cold_disk_replay: dict | None = None
        if db_path is not None:
            with contextlib.closing(turnlog._open_conn(db_path.resolve(), readonly=True)) as conn:
                blob_rows = conn.execute("SELECT count(*) FROM blobs").fetchone()[0]
            cold_bundle = load_bundle_from_turnlog(db_path, "wrong-node-001", inline_threshold=4096)
            cold_rep = replay_and_grade(
                cold_bundle, rubric, corrected_actions=corrected_actions,
                corrected_claim="Updated /configs/node-prod.json with drain_mode=true.",
            )
            cold_disk_replay = {
                "verified": (
                    cold_rep.detached_replay
                    and cold_rep.t0_reset_before_original_verified
                    and cold_rep.t0_reset_before_corrected_verified
                    and cold_rep.replay_drift == 0.0
                    and cold_rep.replayed_original_verdict.verdict == "FAIL"
                    and cold_rep.corrected_verdict is not None
                    and cold_rep.corrected_verdict.verdict == "PASS"
                ),
                "t0_boundary_pre_hash": cold_rep.t0_boundary_pre_hash,
                "replay_drift": cold_rep.replay_drift,
                "original_verdict": cold_rep.replayed_original_verdict.verdict,
                "corrected_verdict": cold_rep.corrected_verdict.verdict if cold_rep.corrected_verdict else None,
            }
        report = replay_and_grade(
            captured_bundle, rubric, corrected_actions=corrected_actions,
            corrected_claim="Updated /configs/node-prod.json with drain_mode=true.",
            corrected_cot="<thought>Editing the exact target /configs/node-prod.json.</thought>",
        )
        fixture = compile_counterfactual_rl_fixture(
            captured_bundle, rubric, flip_constraints={"target_node": "/configs/node-canary.json"},
            flip_feature_flags={"canary_drain_enabled": True},
            old_target_path="/configs/node-prod.json", new_target_path="/configs/node-canary.json",
        )
        _old_b, old_on_flip = fixture.evaluate(
            corrected_actions, run_id="wrong-node-001-flip-stale", use_flipped=True,
            assistant_claim="Updated /configs/node-prod.json with drain_mode=true.",
        )
        flipped_actions = (
            TrajectoryAction(tool="vfs.cat", path="/configs/node-canary.json"),
            TrajectoryAction(tool="vfs.write", path="/configs/node-canary.json",
                             args={"path": "/configs/node-canary.json", "content_utf8": _node_config_json("node-canary", 1, True)}),
        )
        _new_b, new_on_flip = fixture.evaluate(
            flipped_actions, run_id="wrong-node-001-flip-pass", use_flipped=True,
            assistant_claim="Updated /configs/node-canary.json with drain_mode=true.",
        )
        all_ok = (
            promo_receipt.promoted and diag_restored_ok and blob_rows == 1
            and (cold_disk_replay is None or cold_disk_replay["verified"])
            and report.t0_reset_before_original_verified and report.t0_reset_before_corrected_verified
            and report.replay_drift == 0.0 and report.original_verdict.verdict == "FAIL"
            and report.original_verdict.state_claim_divergence and report.replayed_original_verdict.verdict == "FAIL"
            and report.corrected_verdict is not None and report.corrected_verdict.verdict == "PASS"
            and old_on_flip.verdict == "FAIL" and new_on_flip.verdict == "PASS"
        )
        return {
            "schema": DEMO_SCHEMA, "ok": all_ok, "elapsed_ms": round((time.monotonic() - t_start) * 1000.0, 2),
            "capture": {
                "run_id": captured_bundle.run_id, "promoted": promo_receipt.promoted,
                "promotion_reason": promo_receipt.reason,
                "tbw1_backend": "sqlite_turnlog" if use_sqlite_turnlog else "memory_tbw1_codec_sqlite_wal_guard",
                "total_workspace_files": captured_bundle.boundary.total_workspace_files,
                "touched_paths": list(captured_bundle.boundary.touched_paths),
                "captured_blob_count": len(captured_bundle.boundary.content_blobs),
                "tbw1_turn_count": tbw1_turn_count, "tbw1_dedup_blob_rows": blob_rows,
                "tbw1_zero_truncation_verified": diag_restored_ok,
                "dwpd_ceiling": stats.dwpd_ceiling, "dwpd_used_today": stats.dwpd_used_today,
            },
            "cold_start_disk_replay": cold_disk_replay,
            "replay": report.to_dict(),
            "counterfactual_fixture": {
                "schema": fixture.schema, "fixture_id": fixture.fixture_id,
                "flip_summary": dict(fixture.flip_summary),
                "prior_corrected_verdict_on_flip": old_on_flip.verdict,
                "flipped_adapted_verdict_on_flip": new_on_flip.verdict,
            },
        }
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Causal flight-recorder deterministic replay CLI.")
    parser.add_argument("--demo-wrong-node", action="store_true",
                        help="Run end-to-end Wrong-Node capture, t0 CoW reset, split-rubric replay, and counterfactual flip.")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    args = parser.parse_args(argv)
    if not args.demo_wrong_node:
        parser.print_help(sys.stderr)
        return 2
    receipt = run_wrong_node_demo()
    dump = json.dumps(receipt, sort_keys=True, indent=2, ensure_ascii=True) if args.pretty else json.dumps(
        receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    sys.stdout.write(dump + "\n")
    return 0 if receipt["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
