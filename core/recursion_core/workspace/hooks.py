"""Lane WORKSPACE's registrant (``recursion_core.workspace.hooks``, in ``control/hooks.py``).

``register(hooks)`` registers ``WorkspaceFlightService`` as a live S13 service
on the composition and binds it weakly to ``hooks`` (retrieved via
``service_of(hooks)``). In accordance with ``control/hooks.py`` rules,
``register(hooks)`` opens no files, starts no threads, reads no state, and does
not claim unregistered control methods or enable the versioned start path.

``WorkspaceFlightService`` wires the full ``vfs`` subsystem (``capture``,
``classify``, ``escalate``, ``names``, ``ops``, ``overlay``, ``publish``), the
``events.hooks`` TBW1 turn-log binder, and the causal flight-recorder,
CoT-stripped split-rubric grader, and deterministic ``t0`` replay engine into
live daemon composition, backing ``workspace.checkpoint``, ``workspace.diff``,
and causal replay operations cleanly under both GIL and free-threaded runtimes.
"""

from __future__ import annotations

import os
import threading
import weakref
from pathlib import Path

from recursion_core.events import hooks as events_hooks
from recursion_core.vfs import capture as vfs_capture
from recursion_core.vfs import classify as vfs_classify
from recursion_core.vfs import escalate as vfs_escalate
from recursion_core.vfs import names as vfs_names
from recursion_core.vfs import ops as vfs_ops
from recursion_core.vfs import overlay as vfs_overlay
from recursion_core.vfs import publish as vfs_publish
from recursion_core.workspace import flight_recorder, replay, split_rubric

__all__ = [
    "WorkspaceFlightService",
    "install",
    "register",
    "service_of",
]

_SERVICES: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


class WorkspaceFlightService:
    """S13 workspace service backing CoW checkpoints, diffs, VFS escalation/publish, and causal replay."""

    name = "workspace"

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._ready = False
        self._state_dir: Path | None = None
        self._mounts: dict[str, vfs_overlay.Mount] = {}
        self._checkpoints: dict[tuple[str, str], dict] = {}
        self._recorders: dict[str, flight_recorder.CausalFlightRecorder] = {}

    @property
    def ready(self) -> bool:
        with self._lock:
            return self._ready

    def start(self, context) -> None:
        """Bind daemon state directory lazily; opens no files and spawns no background thread."""
        with self._lock:
            raw_dir = getattr(context, "state_dir", None)
            self._state_dir = Path(os.fspath(raw_dir)) if raw_dir is not None else None
            self._ready = True

    def stop(self, context=None) -> None:
        """Drain and shut down any active flight recorders cleanly (idempotent)."""
        with self._lock:
            recorders = list(self._recorders.values())
            self._recorders.clear()
            self._ready = False
        for rec in recorders:
            rec.shutdown()

    # -- CoW VFS mounts, checkpoints (workspace.checkpoint), and diffs (workspace.diff) ----------

    def mount_directory(
        self,
        mount_id: str,
        root: str,
        *,
        exclude=vfs_capture.DEFAULT_EXCLUDE,
    ) -> vfs_overlay.Mount:
        base = vfs_capture.capture_tree(root, exclude=exclude)
        mount = vfs_overlay.Mount(base)
        with self._lock:
            self._mounts[str(mount_id)] = mount
        return mount

    def mount_files(self, mount_id: str, files: dict[str, bytes], *, root: str | None = None) -> vfs_overlay.Mount:
        base = vfs_capture.snapshot_from_files(files, root=root)
        mount = vfs_overlay.Mount(base)
        with self._lock:
            self._mounts[str(mount_id)] = mount
        return mount

    def get_mount(self, mount_id: str) -> vfs_overlay.Mount:
        with self._lock:
            mount = self._mounts.get(str(mount_id))
        if mount is None:
            raise KeyError(f"unknown workspace mount: {mount_id!r}")
        return mount

    def checkpoint(self, mount_id: str, branch_id: int = 0, *, label: str = "") -> dict:
        """Create an O(1) CoW overlay fork checkpoint backing ``workspace.checkpoint``."""
        mount = self.get_mount(mount_id)
        branch = mount.branch(branch_id)
        forked = mount.fork(branch)
        view = forked.view()
        cp_id = f"cp-{mount_id}-{forked.id}"
        record = {
            "checkpoint_id": cp_id,
            "mount_id": str(mount_id),
            "parent_branch_id": branch.id,
            "branch_id": forked.id,
            "generation": view.generation,
            "tree_digest": view.tree_digest(),
            "label": str(label),
        }
        with self._lock:
            self._checkpoints[(str(mount_id), cp_id)] = record
        return dict(record)

    def diff(
        self,
        mount_id: str,
        *,
        base_branch_id: int = 0,
        target_branch_id: int = 0,
    ) -> dict:
        """Compute deterministic file diff between two branches backing ``workspace.diff``."""
        mount = self.get_mount(mount_id)
        base_view = mount.branch(base_branch_id).view()
        target_view = mount.branch(target_branch_id).view()
        base_map = dict(base_view.items())
        target_map = dict(target_view.items())
        changes = []
        for name in sorted(set(base_map) | set(target_map)):
            canon = vfs_names.canonical(name)
            old_blob = base_map.get(canon)
            new_blob = target_map.get(canon)
            if old_blob is not None and new_blob is not None and old_blob.sha256 == new_blob.sha256:
                continue
            action = "add" if old_blob is None else ("delete" if new_blob is None else "modify")
            changes.append({
                "path": canon,
                "action": action,
                "old_sha256": old_blob.sha256 if old_blob else None,
                "new_sha256": new_blob.sha256 if new_blob else None,
                "old_size": old_blob.size if old_blob else 0,
                "new_size": new_blob.size if new_blob else 0,
            })
        return {
            "mount_id": str(mount_id),
            "base_branch_id": base_branch_id,
            "target_branch_id": target_branch_id,
            "base_tree_digest": base_view.tree_digest(),
            "target_tree_digest": target_view.tree_digest(),
            "changes": changes,
        }

    def read_file(self, mount_id: str, path: str, *, branch_id: int = 0) -> bytes:
        return vfs_ops.cat(self.get_mount(mount_id).branch(branch_id), path)

    def classify_plan(self, plan: dict) -> tuple[str, str]:
        return vfs_classify.classify(plan)

    def build_escalation(
        self,
        mount_id: str,
        branch_id: int,
        plan: dict,
        *,
        grants,
        expected_writes=(),
    ) -> dict:
        branch = self.get_mount(mount_id).branch(branch_id)
        return vfs_escalate.build_record(branch, plan, grants=grants, expected_writes=expected_writes)

    def import_escalation(
        self,
        mount_id: str,
        parent_branch_id: int,
        result_files: dict,
        *,
        record: dict | None = None,
    ) -> vfs_overlay.Branch:
        mount = self.get_mount(mount_id)
        parent = mount.branch(parent_branch_id)
        return vfs_escalate.import_result(mount, parent, result_files, record=record)

    def prepare_publish(self, mount_id: str, branch_id: int, root: str) -> vfs_publish.PublishPlan:
        mount = self.get_mount(mount_id)
        return vfs_publish.prepare_publish(mount, mount.branch(branch_id), root)

    def publish(self, plan: vfs_publish.PublishPlan, *, approved: bool) -> vfs_publish.PublishResult:
        token = vfs_publish.issue_approval(plan, approved=approved)
        return vfs_publish.materialize(plan, token)

    # -- Live causal flight recorder, split-rubric grader, and deterministic replay --------------

    def recorder(
        self,
        session_id: str = "default",
        *,
        turnlog_dir=None,
        **kwargs,
    ) -> flight_recorder.CausalFlightRecorder:
        """Return or lazily construct a named ``CausalFlightRecorder``."""
        key = str(session_id)
        with self._lock:
            existing = self._recorders.get(key)
            if existing is not None:
                return existing
            chosen_dir = turnlog_dir if turnlog_dir is not None else self._state_dir
            filename = kwargs.pop("turnlog_filename", f"{key}-{events_hooks.TURNLOG_FILE}")
            created = flight_recorder.CausalFlightRecorder(
                turnlog_dir=chosen_dir,
                turnlog_filename=filename,
                **kwargs,
            )
            self._recorders[key] = created
            return created

    def grade_bundle(
        self,
        bundle: flight_recorder.FlightBundle,
        rubric: split_rubric.SplitRubric,
    ) -> split_rubric.GradeVerdict:
        return rubric.grade(bundle)

    def replay_bundle(
        self,
        bundle: flight_recorder.FlightBundle,
        rubric: split_rubric.SplitRubric,
        *,
        corrected_actions=None,
        corrected_claim: str = "",
        corrected_cot: str = "",
    ) -> replay.ReplayReport:
        return replay.replay_and_grade(
            bundle,
            rubric,
            corrected_actions=corrected_actions,
            corrected_claim=corrected_claim,
            corrected_cot=corrected_cot,
        )

    def compile_rl_fixture(
        self,
        bundle: flight_recorder.FlightBundle,
        rubric: split_rubric.SplitRubric,
        **kwargs,
    ) -> replay.CounterfactualRLFixture:
        return replay.compile_counterfactual_rl_fixture(bundle, rubric, **kwargs)

    def load_bundle_from_turnlog(
        self,
        source,
        run_id: str,
        *,
        inline_threshold: int = 4096,
        k: int = 9,
    ) -> flight_recorder.FlightBundle:
        return flight_recorder.load_bundle_from_turnlog(
            source,
            run_id,
            inline_threshold=inline_threshold,
            k=k,
        )


def install(hooks, service: WorkspaceFlightService) -> WorkspaceFlightService:
    """Register ``service`` on ``hooks`` and retain a weak composition binding."""
    if not callable(getattr(hooks, "service", None)):
        raise TypeError("hooks")
    hooks.service(service)
    _SERVICES[hooks] = service
    return service


def service_of(hooks) -> WorkspaceFlightService:
    """Return the ``WorkspaceFlightService`` registered on ``hooks`` (``KeyError`` if absent)."""
    return _SERVICES[hooks]


def register(hooks) -> None:
    """Register the workspace flight-recorder service. Called once by ``hooks.compose()``."""
    install(hooks, WorkspaceFlightService())
