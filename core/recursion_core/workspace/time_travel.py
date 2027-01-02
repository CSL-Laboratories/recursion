"""In-memory checkpoint history for one copy-on-write workspace mount.

Checkpoint branches remain writable. History retains their original immutable
heads separately, so even a write to the checkpoint branch cannot change a
restore. Forks share both AVL roots in constant time. Digesting an overlay
still visits its visible files.
"""

from __future__ import annotations

import json
import threading
from bisect import bisect_left
from dataclasses import asdict, dataclass, replace
from typing import TYPE_CHECKING

from recursion_core.vfs.overlay import Branch, Head, Mount, VfsError, View

if TYPE_CHECKING:
    from recursion_core.workspace.flight_recorder import FlightBundle
    from recursion_core.workspace.split_rubric import GradeVerdict, SplitRubric


class TimeTravelError(ValueError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class CheckpointNode:
    checkpoint_id: str
    mount_id: str
    branch_id: int
    parent_branch_id: int
    parent_checkpoint_id: str | None
    generation: int
    tree_digest: str
    revision: int
    label: str = ""
    bundle_id: str | None = None
    grade_passed: bool | None = None
    state_claim_divergence: bool | None = None
    is_safety: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


def _grade_fields(verdict: GradeVerdict, digest: str) -> tuple[bool, bool]:
    from recursion_core.workspace.split_rubric import GradeVerdict

    if (not isinstance(verdict, GradeVerdict) or verdict.cot_stripped is not True
            or type(verdict.passed) is not bool or type(verdict.state_claim_divergence) is not bool
            or verdict.post_state_hash != digest):
        raise TimeTravelError("request_invalid", "checkpoint_verdict")
    return verdict.passed, verdict.state_claim_divergence


def _with_verdict(node: CheckpointNode, verdict: GradeVerdict, bundle_id: str | None) -> CheckpointNode:
    if bundle_id is not None and type(bundle_id) is not str:
        raise TimeTravelError("request_invalid", "bundle_id")
    passed, divergent = _grade_fields(verdict, node.tree_digest)
    return replace(node, grade_passed=passed, state_claim_divergence=divergent,
                   bundle_id=node.bundle_id if bundle_id is None else bundle_id)


def _regrade(node: CheckpointNode, view: View, rubric: SplitRubric | None,
             bundle: FlightBundle | None) -> tuple[CheckpointNode, dict]:
    from recursion_core.workspace.flight_recorder import FlightBundle
    from recursion_core.workspace.split_rubric import SplitRubric

    # Partial bundles grade their boundary instead of the supplied post-view.
    if (not isinstance(rubric, SplitRubric) or not isinstance(bundle, FlightBundle)
            or bundle.partial_workspace or type(bundle.run_id) is not str):
        raise TimeTravelError("request_invalid", "restore_grade")
    verdict = rubric.grade(bundle, post_view=view)
    return _with_verdict(node, verdict, node.bundle_id or bundle.run_id), verdict.to_dict()


def _branch(mount: Mount, branch_id: int) -> Branch:
    if type(branch_id) is not int:
        raise TimeTravelError("request_invalid", "branch_id")
    try:
        return mount.branch(branch_id)
    except VfsError as exc:
        raise TimeTravelError("not_found", "branch_id") from exc


def _verify(view: View, node: CheckpointNode) -> None:
    if view.tree_digest() != node.tree_digest:
        raise TimeTravelError("E_TIMETRAVEL_DIGEST_MISMATCH", "tree_digest")


class WorkspaceTimeline:
    """One revision order, with a distinct causal tip on each working branch."""

    def __init__(self, mount_id: str = "default") -> None:
        self.mount_id = str(mount_id)
        self._lock = threading.RLock()
        self._mount: Mount | None = None
        self._revision = 0
        self._suffix = ""
        self._nodes: dict[str, CheckpointNode] = {}
        self._heads: dict[str, Head] = {}
        self._tips: dict[int, str] = {}
        # Every tip a branch has held, as (branch id allocated by that change, tip).
        # Ids only grow, so a fork's own id tells which tip its parent held then.
        self._tip_log: dict[int, list[tuple[int, str]]] = {}
        self._active = 0

    @property
    def revision(self) -> int:
        with self._lock:
            return self._revision

    def remount(self, mount: Mount) -> None:
        """Invalidate pending restores and old ids when branch numbering restarts."""
        with self._lock:
            self._mount = mount
            self._revision += 1
            self._suffix = f"-r{self._revision}"
            self._nodes.clear()
            self._heads.clear()
            self._tips.clear()
            self._tip_log.clear()
            self._active = 0

    def _check_mount(self, mount: Mount) -> None:
        if self._mount is not None and self._mount is not mount:
            raise TimeTravelError("conflict", "mount_mismatch")

    def _expect(self, expected_revision: int) -> None:
        if type(expected_revision) is not int or expected_revision != self._revision:
            raise TimeTravelError("conflict", "revision_mismatch")

    def get(self, checkpoint_id: str) -> CheckpointNode:
        with self._lock:
            if type(checkpoint_id) is not str or checkpoint_id not in self._nodes:
                raise TimeTravelError("not_found", "checkpoint_id")
            return self._nodes[checkpoint_id]

    def snapshot(self) -> dict:
        """Return detached metadata in causal insertion order, excluding heads and prose."""
        with self._lock:
            return {
                "mount_id": self.mount_id,
                "revision": self._revision,
                "head_checkpoint_id": self._tips.get(self._active),
                "active_branch_id": self._active,
                "nodes": [node.to_dict() for node in self._nodes.values()],
            }

    def _set_tip(self, branch_id: int, checkpoint_id: str, allocated_id: int) -> None:
        self._tips[branch_id] = checkpoint_id
        self._tip_log.setdefault(branch_id, []).append((allocated_id, checkpoint_id))

    def _inherited_tip(self, branch: Branch) -> str | None:
        """Return the nearest ancestor's tip as of the fork, or None if it had no history then."""
        forked_id, parent_id = branch.id, branch.parent
        # A parent always has a smaller id, so requiring that also rules out cycles.
        while parent_id is not None and parent_id < forked_id:
            log = self._tip_log.get(parent_id, [])
            held = bisect_left(log, (forked_id,))
            if held:
                return log[held - 1][1]
            try:
                parent = branch.mount.branch(parent_id)
            except VfsError:
                return None
            forked_id, parent_id = parent.id, parent.parent
        return None

    def _record(self, branch: Branch, *, label: str, parent_checkpoint_id: str | None = None,
                bundle_id: str | None = None, verdict: GradeVerdict | None = None,
                is_safety: bool = False) -> CheckpointNode:
        if parent_checkpoint_id is None:
            parent_checkpoint_id = (self._tips[branch.id] if branch.id in self._tips
                                    else self._inherited_tip(branch))
        else:
            self.get(parent_checkpoint_id)
        if bundle_id is not None and type(bundle_id) is not str:
            raise TimeTravelError("request_invalid", "bundle_id")
        # One head read binds the digest, the saved snapshot and the writable
        # fork even if another thread commits while the digest is computed.
        view = branch.view()
        digest = view.tree_digest()
        passed, divergent = _grade_fields(verdict, digest) if verdict is not None else (None, None)
        child = branch.mount.fork_head(branch, view.head)
        node = CheckpointNode(
            checkpoint_id=f"cp-{self.mount_id}-{child.id}{self._suffix}", mount_id=self.mount_id,
            branch_id=child.id, parent_branch_id=branch.id, parent_checkpoint_id=parent_checkpoint_id,
            generation=0, tree_digest=digest, revision=self._revision + 1, label=label,
            bundle_id=bundle_id, grade_passed=passed, state_claim_divergence=divergent, is_safety=is_safety,
        )
        self._mount = branch.mount
        self._heads[node.checkpoint_id] = view.head
        self._nodes[node.checkpoint_id] = node
        for branch_id in (branch.id, child.id):
            self._set_tip(branch_id, node.checkpoint_id, child.id)
        self._active = branch.id
        self._revision = node.revision
        return node

    def _publish_grade(self, node: CheckpointNode) -> CheckpointNode:
        updated = replace(node, revision=self._revision)
        self._nodes[node.checkpoint_id] = updated
        return updated


class TimeTravelEngine:
    """Serialize checkpoint, grade and restore operations on one mount."""

    def __init__(self, mount_id: str = "default") -> None:
        self.timeline = WorkspaceTimeline(mount_id)
        self._lock = self.timeline._lock

    @property
    def revision(self) -> int:
        return self.timeline.revision

    def timeline_snapshot(self, mount_id: str) -> str:
        if mount_id != self.timeline.mount_id:
            raise TimeTravelError("not_found", "mount_id")
        return json.dumps(self.timeline.snapshot(), sort_keys=True, separators=(",", ":"), ensure_ascii=True)

    def record_checkpoint(self, mount: Mount, branch_id: int, *, label: str = "",
                          parent_checkpoint_id: str | None = None, bundle_id: str | None = None,
                          verdict: GradeVerdict | None = None) -> CheckpointNode:
        label = str(label)
        with self._lock:
            self.timeline._check_mount(mount)
            return self.timeline._record(_branch(mount, branch_id), label=label,
                                         parent_checkpoint_id=parent_checkpoint_id,
                                         bundle_id=bundle_id, verdict=verdict)

    def link_checkpoint_verdict(self, checkpoint_id: str, verdict: GradeVerdict, *,
                                bundle_id: str | None = None) -> CheckpointNode:
        """Retain only a state-bound verdict summary and the optional bundle reference."""
        with self._lock:
            node = _with_verdict(self.timeline.get(checkpoint_id), verdict, bundle_id)
            self.timeline._revision += 1
            return self.timeline._publish_grade(node)

    def restore_checkpoint(self, mount: Mount, checkpoint_id: str, *, expected_revision: int,
                           mode: str = "fork", target_branch_id: int | None = None,
                           rubric: SplitRubric | None = None, bundle: FlightBundle | None = None) -> dict:
        """Fork by default. A rewind replaces the active or explicitly named working branch."""
        history = self.timeline
        with self._lock:
            history._expect(expected_revision)
            history._check_mount(mount)
            node = history.get(checkpoint_id)
            if mode not in ("fork", "rewind") or (mode == "fork" and target_branch_id is not None):
                raise TimeTravelError("request_invalid", "restore_mode")
            saved = history._heads[checkpoint_id]

        # The saved head is immutable. Finish all grading and serialization
        # before publication, then check that the history is still current.
        view = View(mount.base, saved)
        _verify(view, node)
        verdict = None
        if rubric is not None or bundle is not None:
            node, verdict = _regrade(node, view, rubric, bundle)
        with self._lock:
            history._expect(expected_revision)
            safety_id = None
            if mode == "fork":
                target = self._fork(mount, node, saved)
                allocated_id, generation = target.id, 0
            else:
                branch_id = history._active if target_branch_id is None else target_branch_id
                target = _branch(mount, branch_id)
                safety_id, generation = self._rewind(target, node, saved)
                allocated_id = history.get(safety_id).branch_id

            history._set_tip(target.id, checkpoint_id, allocated_id)
            history._active = target.id
            history._revision += 1
            result = {
                "mount_id": node.mount_id, "checkpoint_id": checkpoint_id, "mode": mode,
                "branch_id": target.id, "generation": generation, "tree_digest": node.tree_digest,
                "safety_checkpoint_id": safety_id, "revision": history._revision,
            }
            if verdict is not None:
                history._publish_grade(node)
                result["verdict"] = verdict
            return result

    @staticmethod
    def _fork(mount: Mount, node: CheckpointNode, saved: Head) -> Branch:
        # As in Mount._fork_with_changes, keep lookups out until validation passes.
        with mount._id_lock:
            child = mount.fork_head(mount.branch(node.branch_id), saved)
            try:
                _verify(child.view(), node)
            except BaseException:
                del mount._branches[child.id]
                raise
            return child

    def _rewind(self, target: Branch, node: CheckpointNode, saved: Head) -> tuple[str, int]:
        # Branch.commit only applies bounded file batches. Restore both persistent
        # roots as one head under its writer lock, advancing the generation so an
        # outstanding writer cannot mistake the restored tree for its old base.
        with target.mount._id_lock, target._lock:
            head = Head(saved.root, saved.case_root, target.generation + 1)
            _verify(View(target.mount.base, head), node)
            safety = self.timeline._record(target, label="pre-rewind", is_safety=True)
            target._cell.head = head
            return safety.checkpoint_id, head.generation

    def rewind_to_last_passing(self, mount: Mount, *, from_checkpoint_id: str | None = None,
                               expected_revision: int) -> dict:
        """Follow only causal parents, including the starting node if it passed."""
        with self._lock:
            history = self.timeline
            history._expect(expected_revision)
            history._check_mount(mount)
            # A restored fork shares its initial tip with the source. Naming
            # that tip explicitly must keep the operation on the active fork.
            target = history._active
            current = history._tips.get(target)
            if from_checkpoint_id is not None and from_checkpoint_id != current:
                target = history.get(from_checkpoint_id).parent_branch_id
                current = from_checkpoint_id
            while current is not None:
                node = history.get(current)
                if node.grade_passed is True and node.state_claim_divergence is False:
                    return self.restore_checkpoint(mount, node.checkpoint_id, expected_revision=expected_revision,
                                                   mode="rewind", target_branch_id=target)
                current = node.parent_checkpoint_id
            raise TimeTravelError("E_TIMETRAVEL_NO_PASSING_ANCESTOR", "no_passing_ancestor")
