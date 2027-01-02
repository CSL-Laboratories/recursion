"""Workspace flight recording, replay and CoW mounts for daemon composition.

Registration only binds the service. Control methods attach at start, and
the first flight operation builds the controller and replays buffered starts.
"""

from __future__ import annotations

import os
import threading
import weakref
from collections.abc import Mapping
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
    from recursion_core.vfs import overlay as vfs_overlay
    from recursion_core.vfs import publish as vfs_publish
    from recursion_core.workspace import flight_recorder, replay, split_rubric, time_travel

from recursion_core.control._lazy_log import lazy_logger
log = lazy_logger(__name__)

# Mirrors ``_flight_schema`` / ``_types`` so importing the registrant loads no flight or VFS modules.
MAX_FLIGHT_BUDGET_BYTES = 500_000_000
DEFAULT_FLIGHT_BUDGET_BYTES = MAX_FLIGHT_BUDGET_BYTES
_MIN_FLIGHT_BUDGET_BYTES = 1024
_DEFAULT_MAX_RAM_BYTES = 32 * 1024 * 1024
_FLIGHT_DEFER_FLUSH_S = 1.0
_MAX_PENDING_FLIGHT_EVENTS = 256
_MAX_PENDING_FLIGHT_BYTES = 4 * 1024 * 1024
FLIGHT_METHODS = frozenset({"flight.status", "flight.list", "flight.record", "flight.replay", "flight.grade"})
MUTATING_FLIGHT_METHODS = frozenset({"flight.record"})

__all__ = [
    "DEFAULT_FLIGHT_BUDGET_BYTES", "FLIGHT_METHODS", "MAX_FLIGHT_BUDGET_BYTES", "MUTATING_FLIGHT_METHODS",
    "WorkspaceFlightService", "install", "register", "service_of",
]

_SERVICES: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
_UNSET = object()


def _approx_payload_bytes(obj, *, limit):
    """Charge payloads without serializing them. Deep or cyclic inputs bypass buffering."""
    return _measure_payload(obj, limit, 0)


def _measure_payload(value, remaining, depth):
    if isinstance(value, str):
        return 8 + len(value) * (1 if value.isascii() else 4)
    kind = type(value)
    if kind is dict:
        mapping = True
    elif kind is list or kind is tuple:
        mapping = False
    elif value is None or kind is int or kind is bool or kind is float:
        return 16
    elif isinstance(value, (bytes, bytearray)):
        return 8 + len(value)
    else:
        mapping = isinstance(value, Mapping)
        if not mapping and not isinstance(value, (list, tuple)):
            return 16
    if depth >= 32 or len(value) * 8 > remaining:
        return remaining + 1
    size = 16
    # Mapping entries count as two-element tuples, including their depth and overhead.
    for item in value.items() if mapping else value:
        size += _measure_payload(item, remaining - size, depth + 1)
        if size > remaining:
            break
    return size


def _is_mapping(value):
    return type(value) is dict or isinstance(value, Mapping)


def _file_pairs(before, after):
    """Merge the two immutable views' name-ordered items with one lookahead."""
    after = iter(after)
    new = next(after, None)
    for name, old_blob in before:
        while new is not None and new[0] < name:
            yield new[0], None, new[1]
            new = next(after, None)
        if new is not None and new[0] == name:
            yield name, old_blob, new[1]
            new = next(after, None)
        else:
            yield name, old_blob, None
    while new is not None:
        yield new[0], None, new[1]
        new = next(after, None)


class WorkspaceFlightService:
    """S13 workspace service backing CoW checkpoints, diffs, VFS escalation/publish, and causal replay."""

    name = "workspace"
    control_methods = FLIGHT_METHODS

    def __init__(
        self,
        *,
        flight_budget_bytes: int = DEFAULT_FLIGHT_BUDGET_BYTES,
        workspace_roots: tuple[str | Path, ...] = (),
        max_cache_ram_bytes: int | None = None,
    ) -> None:
        # Same checks and messages as ``DaemonFlightController.__init__``, applied before it is built.
        if type(flight_budget_bytes) is not int or not (
            _MIN_FLIGHT_BUDGET_BYTES <= flight_budget_bytes <= MAX_FLIGHT_BUDGET_BYTES
        ):
            raise ValueError(
                f"flight_budget_bytes must be an int in [{_MIN_FLIGHT_BUDGET_BYTES}, {MAX_FLIGHT_BUDGET_BYTES}]"
            )
        if max_cache_ram_bytes is not None and (
            type(max_cache_ram_bytes) is not int
            or not (_MIN_FLIGHT_BUDGET_BYTES <= max_cache_ram_bytes <= _DEFAULT_MAX_RAM_BYTES)
        ):
            raise ValueError(
                f"max_cache_ram_bytes must be an int in [{_MIN_FLIGHT_BUDGET_BYTES}, {_DEFAULT_MAX_RAM_BYTES}]"
            )
        self._build_lock = threading.Lock()
        self._lock = threading.RLock()
        self._inflight_cond = threading.Condition(self._lock)
        self._inflight_ops = 0
        self._stopping = False
        self._ready = False
        self._state_dir: Path | None = None
        self._mounts: dict[str, vfs_overlay.Mount] = {}
        self._histories: dict[str, time_travel.TimeTravelEngine] = {}
        self._recorders: dict[str, flight_recorder.CausalFlightRecorder] = {}
        self._flight_budget_bytes = flight_budget_bytes
        self._workspace_roots = tuple(workspace_roots)
        self._max_cache_ram_bytes = max_cache_ram_bytes
        # The DaemonFlightController is built on first flight use; the service owns control wiring.
        self._flight_ctrl: Any = None
        self._pending_flight_events: list[tuple[str, Any, Any]] = []
        self._pending_flight_bytes = 0
        self._pending_byte_cap = min(
            _MAX_PENDING_FLIGHT_BYTES, max(1, (self._max_cache_ram_bytes or _DEFAULT_MAX_RAM_BYTES) // 2)
        )
        self._replaying_flight_events = False
        self._interrupted_flight: Any = None
        self._defer_start_lock = threading.Lock()
        self._defer_cancel: threading.Event | None = None
        self._defer_thread: threading.Thread | None = None
        self._attached_control: Any = None
        self._attached_starter: Any = None
        self._start_context: Any = None
        self._started = False

    @property
    def _flight(self) -> Any:
        return self._ensure_flight()

    @_flight.setter
    def _flight(self, value: Any) -> None:
        with self._build_lock, self._lock:
            self._flight_ctrl = value
            if self._defer_cancel is not None:
                self._defer_cancel.set()
                self._defer_cancel = None

    def _build_flight(self) -> Any:
        from recursion_core.workspace import _flight_control as flight_control

        ctrl = flight_control.DaemonFlightController(
            self,
            budget_bytes=self._flight_budget_bytes,
            workspace_roots=self._workspace_roots,
            max_cache_ram_bytes=self._max_cache_ram_bytes,
        )
        with self._lock:
            started, start_ctx = self._started, self._start_context
        if started:
            ctrl.prepare(start_ctx)
        return ctrl

    def _ensure_flight(self) -> Any:
        existing = self._flight_ctrl
        if existing is not None:
            return existing
        # Always take the build lock first. The serving thread can still enqueue
        # starts while imports, preparation and observer callbacks run.
        with self._build_lock:
            if self._flight_ctrl is not None:
                return self._flight_ctrl
            # Resume the same controller so completed starts keep their live run state.
            ctrl = self._interrupted_flight
            if ctrl is None:
                ctrl = self._build_flight()
            while True:
                with self._lock:
                    if not self._pending_flight_events:
                        self._replaying_flight_events = False
                        self._interrupted_flight = None
                        self._flight_ctrl = ctrl
                        if self._defer_cancel is not None:
                            self._defer_cancel.set()
                            self._defer_cancel = None
                        return ctrl
                    # Keep this prefix charged against both caps while new starts append.
                    self._replaying_flight_events = True
                    pending = list(self._pending_flight_events)
                    batch_bytes = self._pending_flight_bytes
                completed = 0
                try:
                    for idx, (method, params, answer) in enumerate(pending):
                        ctrl.on_run_event(method, params, answer)
                        completed = idx + 1
                finally:
                    with self._lock:
                        # On interruption pending[idx:] stays ahead of concurrent arrivals.
                        del self._pending_flight_events[:completed]
                        self._pending_flight_bytes -= batch_bytes
                        if completed < len(pending):
                            self._interrupted_flight = ctrl
                            self._replaying_flight_events = False
                            self._pending_flight_bytes = sum(
                                _approx_payload_bytes(event, limit=self._pending_byte_cap)
                                for event in self._pending_flight_events
                            )
                    if completed < len(pending):
                        ctrl._prelim.drain()  # successful writes still need a ready recorder

    @property
    def ready(self) -> bool:
        with self._lock:
            return self._ready and not self._stopping

    def enter_flight_op(self) -> bool:
        """Admit an in-flight flight observer/control op; returns False once stop begins."""
        with self._lock:
            if not self._ready or self._stopping:
                return False
            self._inflight_ops += 1
            return True

    def leave_flight_op(self) -> None:
        """Release an admitted in-flight op and wake teardown when drained."""
        with self._lock:
            if self._inflight_ops <= 1:
                self._inflight_ops = 0
                self._inflight_cond.notify_all()
            else:
                self._inflight_ops -= 1

    @property
    def flight_dir(self) -> Path | None:
        existing = self._flight_ctrl
        if existing is not None:
            return existing.flight_dir
        with self._lock:
            if not self._started or self._state_dir is None:
                return None
            return self._state_dir / "flight"

    @property
    def flight_budget_bytes(self) -> int:
        existing = self._flight_ctrl
        if existing is not None:
            return existing.budget_bytes
        return self._flight_budget_bytes

    def _attach_control_wiring(self, context: Any) -> None:
        control = getattr(context, "control", None) if context is not None else None
        starter = getattr(control, "starter", None) if control is not None else None
        with self._lock:
            self._attached_control = control
            self._attached_starter = starter
        if control is not None:
            reg = getattr(control, "register_control_method", None)
            if callable(reg):
                for method in sorted(FLIGHT_METHODS):
                    reg(method, self.dispatch, mutating=(method in MUTATING_FLIGHT_METHODS))
            adder = getattr(control, "add_flight_observer", None)
            if callable(adder):
                adder(self._on_run_event)
            pre_adder = getattr(control, "add_flight_pre_start_observer", None)
            if callable(pre_adder):
                pre_adder(self._on_run_pre_start)
        if starter is not None:
            add_res = getattr(starter, "add_result_observer", None)
            if callable(add_res):
                add_res(self._on_run_result)

    def _detach_control_wiring(self) -> None:
        with self._lock:
            control, self._attached_control = self._attached_control, None
            starter, self._attached_starter = self._attached_starter, None
        if starter is not None:
            rem_res = getattr(starter, "remove_result_observer", None)
            if callable(rem_res):
                try:
                    rem_res(self._on_run_result)
                except Exception:  # noqa: BLE001 - teardown stays idempotent
                    log.debug("failed to detach flight result observer", exc_info=True)
        if control is not None:
            for attr, cb in (("remove_flight_pre_start_observer", self._on_run_pre_start),
                             ("remove_flight_observer", self._on_run_event)):
                fn = getattr(control, attr, None)
                if callable(fn):
                    try:
                        fn(cb)
                    except Exception:  # noqa: BLE001 - teardown stays idempotent
                        log.debug("failed to detach %s", attr, exc_info=True)
            unreg = getattr(control, "unregister_control_method", None)
            if callable(unreg):
                for method in sorted(FLIGHT_METHODS):
                    try:
                        unreg(method, self.dispatch)
                    except Exception:  # noqa: BLE001 - teardown stays idempotent
                        log.debug("failed to unregister flight method %s", method, exc_info=True)

    def start(self, context) -> None:
        """Bind daemon state directory, register live flight control methods, and attach run observer."""
        self._detach_control_wiring()
        self._cancel_and_join_defer()
        with self._build_lock:
            with self._lock:
                raw_dir = getattr(context, "state_dir", None)
                self._state_dir = Path(os.fspath(raw_dir)) if raw_dir is not None else None
                self._stopping = False
                self._start_context = context
                self._started = True
                self._pending_flight_events.clear()
                self._pending_flight_bytes = 0
                self._replaying_flight_events = False
                existing = self._flight_ctrl
                interrupted, self._interrupted_flight = self._interrupted_flight, None
            if interrupted is not None:
                interrupted.stop(context)
            if existing is not None:
                existing.prepare(context)
            with self._lock:
                self._ready = True
        self._attach_control_wiring(context)

    def stop(self, context=None) -> None:
        """Detach live control wiring, drain in-flight ops, and shut down all flight recorders (idempotent)."""
        with self._lock:
            if self._defer_cancel is not None:
                self._defer_cancel.set()
            defer_thread = self._defer_thread
        try:
            self._detach_control_wiring()
            existing = self._drain_flight()
            if existing is not None:
                existing.stop(context)
        finally:
            with self._build_lock, self._lock:
                self._ready = False
                self._stopping = True
                self._started = False
                self._start_context = None
                self._pending_flight_events.clear()
                self._pending_flight_bytes = 0
                self._replaying_flight_events = False
                interrupted, self._interrupted_flight = self._interrupted_flight, None
                recorders = list(self._recorders.values())
                self._recorders.clear()
            self._cancel_and_join_defer(defer_thread)
            if interrupted is not None or recorders:
                from contextlib import ExitStack

                with ExitStack() as cleanup:
                    for rec in reversed(recorders):
                        cleanup.callback(rec.shutdown)
                    if interrupted is not None:
                        interrupted.stop(context)

    def _drain_flight(self) -> Any:
        while True:
            with self._build_lock, self._lock:
                existing = self._flight_ctrl
                pending = existing is None and bool(self._pending_flight_events)
                if not pending and not self._inflight_ops:
                    self._stopping = True  # close admission atomically with the last check
                    return existing
            if pending:
                self._ensure_flight()
                continue
            # Queued writes own an in-flight op and require a ready recorder.
            # close() alone may discard preliminary bundles without a result.
            if existing is not None:
                existing._prelim.drain()
            with self._lock:
                while self._inflight_ops:
                    self._inflight_cond.wait()

    def _cancel_and_join_defer(self, prior: threading.Thread | None = None) -> None:
        # Serialize with Thread.start() so we never join an unstarted worker.
        with self._defer_start_lock, self._lock:
            if self._defer_cancel is not None:
                self._defer_cancel.set()
            self._defer_cancel = None
            thread, self._defer_thread = self._defer_thread or prior, None
        if thread is not None and thread.ident is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def _start_defer_thread(self, cancel_ev: threading.Event, delay: float) -> None:
        with self._defer_start_lock:
            thread = threading.Thread(target=self._deferred_flight_flush, args=(cancel_ev, delay),
                                      name="workspace-flight-defer", daemon=True)
            with self._lock:
                if cancel_ev.is_set() or self._defer_cancel is not cancel_ev or self._defer_thread is not None:
                    return
                self._defer_thread = thread
            try:
                thread.start()
                return
            except RuntimeError:
                with self._lock:
                    self._defer_thread = None
        self._deferred_flight_flush(cancel_ev, 0, allow_retry=False)  # no worker available, flush synchronously

    def _deferred_flight_flush(self, cancel_ev: threading.Event, delay: float, *, allow_retry=True) -> None:
        admitted = failed = False
        retry = None
        try:
            if cancel_ev.wait(delay):
                return
            admitted = self.enter_flight_op()
            if not admitted:
                return
            with self._lock:
                if cancel_ev.is_set() or self._flight_ctrl is not None or not self._pending_flight_events:
                    return
            ctrl = self._ensure_flight()
            ctrl._prelim.drain()
        except Exception:  # noqa: BLE001 - background observer
            failed = True
            log.debug("deferred flight flush failed", exc_info=True)
        finally:
            with self._lock:
                if self._defer_thread is threading.current_thread():
                    self._defer_thread = None
                if self._defer_cancel is cancel_ev:
                    self._defer_cancel = None
                # Thread.start failure falls back to a synchronous flush. Never recurse from it.
                if (failed and allow_retry and not cancel_ev.is_set() and self._defer_cancel is None
                        and self._flight_ctrl is None and self._pending_flight_events
                        and self._ready and not self._stopping):
                    self._defer_cancel = retry = threading.Event()
            if admitted:
                self.leave_flight_op()
        if retry is not None:
            self._start_defer_thread(retry, max(0.05, _FLIGHT_DEFER_FLUSH_S))

    # -- Run lifecycle observers: build the flight controller only when there is work for it ------

    def _buffer_start_locked(self, params: Any, answer: Mapping) -> bool:
        if not (
            answer.get("code") in ("started", "start_unconfirmed")
            and answer.get("duplicate") is not True
            and _is_mapping(params)
            and params.get("engine") == "recursion_loop"
            and "workspace_dir" not in params and "cwd" not in params
            and len(self._pending_flight_events) < _MAX_PENDING_FLIGHT_EVENTS
        ):
            return False
        run = answer.get("run")
        has_run = _is_mapping(run)
        observed = run.get("observed") if has_run else None
        has_observed = _is_mapping(observed)
        if has_observed and observed.get("detail") == "result_publish_failed":
            return False
        snapshot = dict(answer)
        if has_run:
            snapshot["run"] = dict(run)
            if has_observed:
                snapshot["run"]["observed"] = dict(observed)
        event = ("run.start", dict(params), snapshot)
        remaining = self._pending_byte_cap - self._pending_flight_bytes
        size = _approx_payload_bytes(event, limit=remaining)
        if size > remaining:
            return False
        self._pending_flight_events.append(event)
        self._pending_flight_bytes += size
        return True

    def _on_run_event(self, method: str, params: Any = None, answer: Any = None) -> None:
        if not _is_mapping(answer) or not self.ready:
            return
        existing = self._flight_ctrl
        if existing is not None:
            existing.on_run_event(method, params, answer)
            return
        cancel_ev = None
        with self._lock:
            if not self._ready or self._stopping:
                return
            if self._flight_ctrl is None:
                if method in ("run.status", "run.stop") and not (
                    self._pending_flight_events or self._replaying_flight_events
                ):
                    return
                if method == "run.start" and self._buffer_start_locked(params, answer):
                    if len(self._pending_flight_events) != 1 or self._defer_cancel is not None:
                        return
                    self._defer_cancel = cancel_ev = threading.Event()
            if cancel_ev is None:
                # Keep shutdown from overtaking an event waiting for the builder.
                self._inflight_ops += 1
        if cancel_ev is not None:
            self._start_defer_thread(cancel_ev, _FLIGHT_DEFER_FLUSH_S)
            return
        try:
            self._ensure_flight().on_run_event(method, params, answer)
        finally:
            self.leave_flight_op()

    def _on_run_pre_start(self, stage: str, token: str, params: Any = None) -> None:
        if not self.ready:
            return
        if self._flight_ctrl is None and (
            stage != "before"
            or not _is_mapping(params)
            or ("workspace_dir" not in params and "cwd" not in params)
        ):
            return  # nothing to capture and no snapshot to release
        self._ensure_flight().on_run_pre_start(stage, token, params)

    def _on_run_result(self, run_id: str, result: Any = None) -> None:
        # Admission must span the gap between publishing the controller and
        # handing it the result, or shutdown can persist only the start.
        if type(run_id) is not str or not self.enter_flight_op():
            return
        try:
            self._ensure_flight().on_run_result(run_id, result)
        finally:
            self.leave_flight_op()

    def dispatch(self, method: str, params=None) -> dict:
        """Dispatch one live causal flight control method (``flight.status/list/record/replay/grade``)."""
        if not self.ready:
            detail = "daemon_closing" if self._stopping else "service_starting"
            return {"code": "unavailable", "detail": detail}
        return self._ensure_flight().dispatch(method, params)

    # -- CoW VFS mounts, checkpoints (workspace.checkpoint), and diffs (workspace.diff) ----------

    def mount_directory(self, mount_id: str, root: str, *, exclude=_UNSET) -> vfs_overlay.Mount:
        from recursion_core.vfs import capture as vfs_capture
        from recursion_core.vfs import overlay as vfs_overlay

        if exclude is _UNSET:
            exclude = vfs_capture.DEFAULT_EXCLUDE
        base = vfs_capture.capture_tree(root, exclude=exclude)
        return self._set_mount(str(mount_id), vfs_overlay.Mount(base))

    def mount_files(self, mount_id: str, files: dict[str, bytes], *, root: str | None = None) -> vfs_overlay.Mount:
        from recursion_core.vfs import capture as vfs_capture
        from recursion_core.vfs import overlay as vfs_overlay

        base = vfs_capture.snapshot_from_files(files, root=root)
        return self._set_mount(str(mount_id), vfs_overlay.Mount(base))

    def _set_mount(self, mount_id: str, mount: vfs_overlay.Mount) -> vfs_overlay.Mount:
        with self._lock:
            engine = self._histories.get(mount_id)
            if engine is not None:
                engine.timeline.remount(mount)
            self._mounts[mount_id] = mount
        return mount

    def get_mount(self, mount_id: str) -> vfs_overlay.Mount:
        with self._lock:
            mount = self._mounts.get(str(mount_id))
        if mount is None:
            raise KeyError(f"unknown workspace mount: {mount_id!r}")
        return mount

    def _history(self, mount_id: str) -> tuple[vfs_overlay.Mount, time_travel.TimeTravelEngine]:
        from recursion_core.workspace.time_travel import TimeTravelEngine

        key = str(mount_id)
        with self._lock:
            mount = self.get_mount(key)
            engine = self._histories.get(key)
            if engine is None:
                self._histories[key] = engine = TimeTravelEngine(key)
            return mount, engine

    def checkpoint(self, mount_id: str, branch_id: int = 0, *, label: str = "",
                   parent_checkpoint_id: str | None = None, bundle_id: str | None = None,
                   verdict: split_rubric.GradeVerdict | None = None) -> dict:
        """Save an immutable checkpoint and return its writable CoW branch."""
        mount, engine = self._history(mount_id)
        return engine.record_checkpoint(mount, branch_id, label=label, parent_checkpoint_id=parent_checkpoint_id,
                                        bundle_id=bundle_id, verdict=verdict).to_dict()

    def restore(self, mount_id: str, checkpoint_id: str, *, expected_revision: int,
                mode: str = "fork", target_branch_id: int | None = None,
                rubric: split_rubric.SplitRubric | None = None,
                bundle: flight_recorder.FlightBundle | None = None) -> dict:
        mount, engine = self._history(mount_id)
        return engine.restore_checkpoint(mount, checkpoint_id, expected_revision=expected_revision, mode=mode,
                                         target_branch_id=target_branch_id, rubric=rubric, bundle=bundle)

    def timeline(self, mount_id: str) -> dict:
        _, engine = self._history(mount_id)
        return engine.timeline.snapshot()

    def link_checkpoint_verdict(self, mount_id: str, checkpoint_id: str, verdict: split_rubric.GradeVerdict,
                                *, bundle_id: str | None = None) -> dict:
        _, engine = self._history(mount_id)
        return engine.link_checkpoint_verdict(checkpoint_id, verdict, bundle_id=bundle_id).to_dict()

    def rewind_to_last_passing(self, mount_id: str, *, from_checkpoint_id: str | None = None,
                               expected_revision: int) -> dict:
        mount, engine = self._history(mount_id)
        return engine.rewind_to_last_passing(mount, from_checkpoint_id=from_checkpoint_id,
                                             expected_revision=expected_revision)

    def diff(self, mount_id: str, *, base_branch_id: int = 0, target_branch_id: int = 0) -> dict:
        """Compute deterministic file diff between two branches backing ``workspace.diff``."""
        from recursion_core.vfs import names as vfs_names

        mount = self.get_mount(mount_id)
        base_view = mount.branch(base_branch_id).view()
        target_view = mount.branch(target_branch_id).view()
        changes = []
        for name, old_blob, new_blob in _file_pairs(base_view.items(), target_view.items()):
            canon = vfs_names.canonical(name)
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
        from recursion_core.vfs import ops as vfs_ops

        return vfs_ops.cat(self.get_mount(mount_id).branch(branch_id), path)

    def classify_plan(self, plan: dict) -> tuple[str, str]:
        from recursion_core.vfs import classify as vfs_classify

        return vfs_classify.classify(plan)

    def build_escalation(self, mount_id: str, branch_id: int, plan: dict, *, grants, expected_writes=()) -> dict:
        from recursion_core.vfs import escalate as vfs_escalate

        branch = self.get_mount(mount_id).branch(branch_id)
        return vfs_escalate.build_record(branch, plan, grants=grants, expected_writes=expected_writes)

    def import_escalation(self, mount_id: str, parent_branch_id: int, result_files: dict, *,
                          record: dict | None = None) -> vfs_overlay.Branch:
        from recursion_core.vfs import escalate as vfs_escalate

        mount, engine = self._history(mount_id)
        # The timeline derives ancestry from fork order, so no checkpoint may land
        # between the parent read and the fork.
        with engine.timeline._lock:
            parent = mount.branch(parent_branch_id)
            return vfs_escalate.import_result(mount, parent, result_files, record=record)

    def prepare_publish(self, mount_id: str, branch_id: int, root: str) -> vfs_publish.PublishPlan:
        from recursion_core.vfs import publish as vfs_publish

        mount = self.get_mount(mount_id)
        return vfs_publish.prepare_publish(mount, mount.branch(branch_id), root)

    def publish(self, plan: vfs_publish.PublishPlan, *, approved: bool) -> vfs_publish.PublishResult:
        from recursion_core.vfs import publish as vfs_publish

        token = vfs_publish.issue_approval(plan, approved=approved)
        return vfs_publish.materialize(plan, token)

    # -- Live causal flight recorder, split-rubric grader, and deterministic replay --------------

    def recorder(self, session_id: str = "default", *, turnlog_dir=_UNSET, require_ready: bool = False,
                 **kwargs) -> flight_recorder.CausalFlightRecorder:
        """Return or lazily construct a named ``CausalFlightRecorder``."""
        from recursion_core.events import hooks as events_hooks
        from recursion_core.workspace import flight_recorder

        key = str(session_id)
        with self._lock:
            if require_ready and (not self._ready or self._stopping):
                raise RuntimeError("workspace service not ready")
            existing = self._recorders.get(key)
            if existing is not None:
                return existing
            chosen_dir = self._state_dir if turnlog_dir is _UNSET else turnlog_dir
            filename = kwargs.pop("turnlog_filename", f"{key}-{events_hooks.TURNLOG_FILE}")
            created = flight_recorder.CausalFlightRecorder(turnlog_dir=chosen_dir, turnlog_filename=filename, **kwargs)
            self._recorders[key] = created
            return created

    def reset_recorder(self, session_id: str) -> None:
        """Remove and cleanly shut down a single named recorder (used on TBW1 ring rotation)."""
        key = str(session_id)
        with self._lock:
            existing = self._recorders.pop(key, None)
        if existing is not None:
            existing.shutdown()

    def grade_bundle(self, bundle: flight_recorder.FlightBundle,
                     rubric: split_rubric.SplitRubric) -> split_rubric.GradeVerdict:
        return rubric.grade(bundle)

    def replay_bundle(self, bundle: flight_recorder.FlightBundle, rubric: split_rubric.SplitRubric, *,
                      corrected_actions=None, corrected_claim: str = "", corrected_cot: str = "") -> replay.ReplayReport:
        from recursion_core.workspace import replay

        return replay.replay_and_grade(
            bundle, rubric, corrected_actions=corrected_actions, corrected_claim=corrected_claim,
            corrected_cot=corrected_cot,
        )

    def compile_rl_fixture(self, bundle: flight_recorder.FlightBundle, rubric: split_rubric.SplitRubric,
                           **kwargs) -> replay.CounterfactualRLFixture:
        from recursion_core.workspace import replay

        return replay.compile_counterfactual_rl_fixture(bundle, rubric, **kwargs)

    def load_bundle_from_turnlog(self, source, run_id: str, *, inline_threshold: int = 4096,
                                 k: int = 9) -> flight_recorder.FlightBundle:
        from recursion_core.workspace import flight_recorder

        return flight_recorder.load_bundle_from_turnlog(source, run_id, inline_threshold=inline_threshold, k=k)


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
