"""Control-plane method handlers backing ``flight.status/list/record/replay/grade``.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import collections
import os
import threading
import time
import uuid
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.events import turnlog
from recursion_core.vfs import capture as vfs_capture
from recursion_core.vfs.overlay import Mount, VfsError
from recursion_core.workspace import _flight_workspace_capture as ws_capture
from recursion_core.workspace import flight_recorder
from recursion_core.workspace._flight_schema import (
    DEFAULT_LIST_LIMIT,
    MAX_BASE_FILE_BYTES,
    MAX_BASE_TOTAL_BYTES,
    MAX_LIST_LIMIT,
    MAX_PROSE_BYTES,
    MAX_WORKSPACE_CAPTURE_FILES,
    _GRADE_KEYS,
    _LIST_KEYS,
    _RECORD_KEYS,
    _REPLAY_KEYS,
    _VALID_OUTCOMES,
    _VFS_TOOLS,
    _default_rubric_for_bundle,
    _parse_actions,
    _parse_ambient,
    _parse_base_files,
    _parse_rubric,
    _redact_ambient,
    _summary_from_bundle,
    _valid_utf8_str,
    _validate_params_mapping,
    validate_bundle_id,
    validate_contained_workspace_dir,
)
from recursion_core.workspace._types import FlightBundle, canonical_json, clone_json_value

__all__ = [
    "PrelimBundleQueue",
    "handle_grade",
    "handle_list",
    "handle_record",
    "handle_replay",
    "handle_status",
]

_log = lazy_logger(__name__)
_MAX_WAIT_S = 86_400.0


def _wait_seconds(value: Any, field: str) -> float:
    """A wait that ``Condition.wait`` accepts. NaN, infinity or a very long one would end the worker thread."""
    if (type(value) is not int and type(value) is not float) or not 0 <= value <= _MAX_WAIT_S:
        raise ValueError(field)
    return float(value)


class PrelimBundleQueue:
    """Bounded async writer for non-terminal in-process ``run.start`` preliminary bundles.

    Skips preliminary disk writes whenever ``on_run_result`` has already finalized ``run_id``,
    drains deterministically on flight queries, and closes cleanly with balanced flight ops.
    """

    def __init__(
        self, ctrl: Any, *, max_pending: int = 256, coalesce_s: float = 0.25, max_defer_s: float = 1.0,
    ) -> None:
        if type(max_pending) is not int or max_pending < 1:
            raise ValueError("max_pending")
        self._ctrl = ctrl
        self._max_pending = max_pending
        self._coalesce_s = _wait_seconds(coalesce_s, "coalesce_s")
        self._max_defer_s = max(self._coalesce_s, _wait_seconds(max_defer_s, "max_defer_s"))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._queue: collections.deque[tuple[str, dict[str, Any], bool, float, bool]] = collections.deque()
        self._prelim_counts: dict[str, int] = {}
        self._superseded: set[str] = set()
        self._superseded_counts: dict[str, int] = {}
        self._live_queued: int = 0
        self._finalized_queued: int = 0
        self._pending = 0
        self._next_flush_at = 0.0
        self._draining = False
        self._closed = False
        self._worker: threading.Thread | None = None

    def has_pending(self) -> bool:
        with self._lock:
            return self._pending > 0

    def reset(self) -> None:
        with self._lock:
            dropped, finals = self._clear_queued_locked()
            self._closed = False
            self._draining = False
            self._next_flush_at = 0.0
        self._release_dropped(dropped, finals)

    def _clear_queued_locked(self) -> tuple[int, list[str]]:
        dropped = self._live_queued
        finals = [item[0] for item in self._queue if item[4]] if self._finalized_queued else []
        self._queue.clear()
        self._prelim_counts.clear()
        self._superseded.clear()
        self._superseded_counts.clear()
        self._live_queued = self._finalized_queued = 0
        self._pending -= dropped
        self._cond.notify_all()
        return dropped, finals

    def _release_dropped(self, count: int, finals: list[str] | None = None) -> None:
        if finals:
            with self._ctrl._lock:
                self._ctrl._finalizing_runs.difference_update(finals)
        for _ in range(count):
            self._ctrl._service.leave_flight_op()

    def _supersede_finalized_locked(self, valid_id: str) -> int:
        count = self._prelim_counts.pop(valid_id, 0)
        if count:
            self._superseded.add(valid_id)
            self._superseded_counts[valid_id] = self._superseded_counts.get(valid_id, 0) + count
            self._live_queued -= count
            self._pending -= count
        return count

    def supersede_finalized(self, valid_id: str) -> int:
        with self._lock:
            count = self._supersede_finalized_locked(valid_id)
            if count:
                if not self._pending:
                    self._draining = False
                self._cond.notify_all()
        self._release_dropped(count)
        return count

    def _consume_superseded_locked(self, valid_id: str, finalized: bool) -> bool:
        # FIFO order means only the first N preliminaries for this id are dead.
        if finalized or valid_id not in self._superseded:
            return False
        self._superseded_counts[valid_id] -= 1
        if not self._superseded_counts[valid_id]:
            del self._superseded_counts[valid_id]
            self._superseded.discard(valid_id)
        return True

    def _remove_live_locked(self, valid_id: str, finalized: bool) -> None:
        self._live_queued -= 1
        if finalized:
            self._finalized_queued -= 1
        else:
            self._prelim_counts[valid_id] -= 1
            if not self._prelim_counts[valid_id]:
                del self._prelim_counts[valid_id]

    def submit(self, valid_id: str, snapshot: dict[str, Any], failed: bool, *, finalized: bool = False) -> bool:
        # Only metadata-only runs enter this queue. The caller may reuse its event dictionaries.
        snapshot = clone_json_value(snapshot)
        now = time.monotonic()
        max_at = now + self._max_defer_s
        if not self._ctrl._service.enter_flight_op():
            return False
        ok = False
        interrupted: BaseException | None = None
        with self._lock:
            dropped = self._supersede_finalized_locked(valid_id) if finalized and not self._closed else 0
            if not self._closed and self._live_queued < self._max_pending:
                if len(self._queue) >= self._max_pending * 2:
                    self._queue = collections.deque(
                        item for item in self._queue if not self._consume_superseded_locked(item[0], item[4])
                    )
                self._queue.append((valid_id, snapshot, failed, max_at, finalized))
                self._live_queued += 1
                if finalized:
                    self._finalized_queued += 1
                else:
                    self._prelim_counts[valid_id] = self._prelim_counts.get(valid_id, 0) + 1
                self._pending += 1
                self._next_flush_at = now + self._coalesce_s
                ok = True
                if self._worker is None or not self._worker.is_alive():
                    t = None
                    try:
                        t = threading.Thread(target=self._run, name="flight-prelim-writer", daemon=True)
                        self._worker = t
                        t.start()
                    except BaseException as exc:  # noqa: BLE001 - an item no worker takes holds its flight op open
                        interrupted = None if isinstance(exc, Exception) else exc
                        if t is None or not t.is_alive():  # an interrupt can arrive after the thread began; it then takes the item
                            self._queue.pop()
                            self._remove_live_locked(valid_id, finalized)
                            self._pending -= 1
                            self._worker = None
                            ok = False
                if self._draining or self._live_queued == 1 or self._live_queued >= self._max_pending // 2:
                    self._cond.notify_all()
            if dropped and not ok:
                if not self._pending:
                    self._draining = False
                self._cond.notify_all()
        if dropped or not ok:
            self._release_dropped(dropped + int(not ok))
        if interrupted is not None:
            raise interrupted
        return ok

    def _run(self) -> None:
        ctrl = self._ctrl
        while True:
            with self._lock:
                if self._worker is not threading.current_thread():
                    return  # ``submit`` gave this thread up and took its item back
                while self._queue and self._consume_superseded_locked(self._queue[0][0], self._queue[0][4]):
                    self._queue.popleft()
                if not self._queue:
                    if self._closed:
                        self._worker = None
                        return
                    self._cond.wait()
                    continue
                if not self._closed and not self._draining and self._live_queued < (self._max_pending // 2):
                    wait_s = min(self._next_flush_at, self._queue[0][3]) - time.monotonic()
                    if wait_s > 0:
                        self._cond.wait(wait_s)
                        continue
                valid_id, snapshot, failed, _max_at, finalized = self._queue.popleft()
                self._remove_live_locked(valid_id, finalized)
            try:
                if finalized:
                    ctrl._build_run_bundle(valid_id, snapshot, failed=failed, skip_if_finalized=False)
                else:
                    with ctrl._lock:
                        already_final = valid_id in ctrl._finalized_runs
                    if not already_final:
                        ctrl._build_run_bundle(valid_id, snapshot, failed=failed, skip_if_finalized=True)
            except BaseException:  # noqa: BLE001 - fail-safe background commit; the items behind it need this worker
                _log.debug("async prelim flight bundle skipped for %s", valid_id, exc_info=True)
            finally:
                if finalized:
                    with ctrl._lock:
                        ctrl._finalizing_runs.discard(valid_id)
                ctrl._service.leave_flight_op()
                with self._lock:
                    self._pending -= 1
                    if self._pending == 0:
                        self._draining = False
                        self._cond.notify_all()

    def drain(self, timeout_s: float = 2.0) -> bool:
        deadline = time.monotonic() + _wait_seconds(timeout_s, "timeout_s")
        with self._lock:
            return self._drain_locked(deadline)

    def _drain_locked(self, deadline: float) -> bool:
        if self._pending > 0:
            self._draining = True
            self._cond.notify_all()
        while self._pending > 0:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return False
            self._cond.wait(rem)
        return True

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._finalized_queued > 0:
                self._drain_locked(time.monotonic() + 2.0)
            dropped, finals = self._clear_queued_locked()
            worker = self._worker
        self._release_dropped(dropped, finals)
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=2.0)


def handle_status(ctrl: Any, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
    _clean, err = _validate_params_mapping(params, frozenset())
    if err is not None:
        return err
    with ctrl._tbw1_lock:
        rec = ctrl._daemon_recorder(ensure_disk=False)
        stats = rec.stats()
    with ctrl._store_lock, ctrl._lock:
        flight_dir = ctrl._store.flight_dir
        state_dir = getattr(ctrl._service, "_state_dir", None)
        if flight_dir is not None and state_dir is not None and state_dir.is_dir():
            used_bytes = ctrl._store.total_flight_bytes()
            bundle_count = ctrl._store.bundle_count()
            evicted = ctrl._store.evicted_count
        else:
            used_bytes = sum(m.get("size_bytes", 0) for _, _, m, _ in ctrl._bundles.values())
            bundle_count = len(ctrl._bundles)
            evicted = ctrl._in_memory_evicted
        active_sessions = len(ctrl._live_runs) + len(getattr(ctrl, "_finalizing_runs", ()))
        backend = "sqlite_turnlog" if ctrl._disk_tbw1_eligible_locked() else "memory_only"
        tbw1_rotations = ctrl._tbw1_rotations
        cache_ram_bytes = ctrl._cache_ram_bytes + ctrl._store.summary_cache_bytes
        live_snapshot_ram_bytes = getattr(ctrl, "_live_snapshot_ram_bytes", 0)
    return {
        "code": "ok",
        "enabled": bool(ctrl._service.ready),
        "flight_dir": os.fspath(flight_dir) if flight_dir is not None else None,
        "state_dir": os.fspath(state_dir) if state_dir is not None else None,
        "budget_bytes": ctrl._budget_bytes,
        "tbw1_budget_bytes": ctrl._tbw1_budget_bytes,
        "used_bytes": used_bytes,
        "cache_ram_bytes": cache_ram_bytes,
        "max_cache_ram_bytes": ctrl._max_cache_ram_bytes,
        "live_snapshot_ram_bytes": live_snapshot_ram_bytes,
        "bundle_count": bundle_count,
        "active_sessions": active_sessions,
        "evicted_count": evicted,
        "tbw1_rotations": tbw1_rotations,
        "tbw1_backend": backend,
        "recorder_stats": {
            "ram_entries": stats.ram_entries,
            "ram_bytes_used": stats.ram_bytes_used,
            "max_ram_bytes": stats.max_ram_bytes,
            "ram_evicted_count": stats.ram_evicted_count,
            "trivial_dropped_count": stats.trivial_dropped_count,
            "promoted_count": stats.promoted_count,
            "ssd_bytes_written_today": stats.ssd_bytes_written_today,
            "max_ssd_bytes_per_day": stats.max_ssd_bytes_per_day,
            "ssd_budget_deferred_count": stats.ssd_budget_deferred_count,
            "dwpd_ceiling": stats.dwpd_ceiling,
            "dwpd_used_today": stats.dwpd_used_today,
        },
    }


def handle_list(ctrl: Any, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
    clean, err = _validate_params_mapping(params, _LIST_KEYS)
    if err is not None or clean is None:
        return err or {"code": "request_invalid", "detail": "params"}
    limit = clean.get("limit", DEFAULT_LIST_LIMIT)
    if limit is None:
        limit = DEFAULT_LIST_LIMIT
    if type(limit) is not int or not (1 <= limit <= MAX_LIST_LIMIT):
        return {"code": "request_invalid", "detail": "limit"}
    after = clean.get("after")
    if after is not None:
        after, a_err = validate_bundle_id(after, "after")
        if a_err is not None:
            return a_err
    outcome = clean.get("outcome")
    if outcome is not None and (type(outcome) is not str or outcome not in _VALID_OUTCOMES):
        return {"code": "request_invalid", "detail": "outcome"}

    with ctrl._lock:
        store = ctrl._store
        state_dir = getattr(ctrl._service, "_state_dir", None)
        use_disk = store.flight_dir is not None and state_dir is not None and state_dir.is_dir()
        mem_snapshot = list(ctrl._bundles.items())
    if use_disk:
        with ctrl._store_lock:
            with ctrl._lock:
                store = ctrl._store
                summary_budget = max(0, ctrl._max_cache_ram_bytes - ctrl._cache_ram_bytes)
            page, total_count, next_after, list_err = store.list_summaries_page(
                limit=limit, after=after, outcome=outcome, max_cache_bytes=summary_budget,
            )
        if list_err is not None:
            return {"code": "request_invalid", "detail": list_err}
        result: dict[str, Any] = {"code": "ok", "total_count": total_count, "bundles": page}
        if next_after is not None:
            result["next_after"] = next_after
        return result
    rows = sorted(
        (_summary_from_bundle(bid, b, m) for bid, (b, _r, m, _ram) in mem_snapshot),
        key=lambda item: item["bundle_id"],
    )
    if outcome is not None:
        rows = [row for row in rows if row["outcome"] == outcome]
    total_count = len(rows)
    if after is not None:
        pos = next((idx for idx, row in enumerate(rows) if row["bundle_id"] == after), None)
        if pos is None:
            return {"code": "request_invalid", "detail": "after_unknown"}
        rows = rows[pos + 1:]
    result: dict[str, Any] = {"code": "ok", "total_count": total_count}
    if len(rows) > limit:
        page = rows[:limit]
        result["bundles"] = page
        result["next_after"] = page[-1]["bundle_id"]
    else:
        result["bundles"] = rows
    return result


def handle_record(ctrl: Any, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
    clean, err = _validate_params_mapping(params, _RECORD_KEYS)
    if err is not None or clean is None:
        return err or {"code": "request_invalid", "detail": "params"}
    mode = clean.get("mode", "commit")
    if mode is None:
        mode = "commit"
    if type(mode) is not str or mode not in ("commit", "query"):
        return {"code": "request_invalid", "detail": "mode"}

    if mode == "query":
        target_raw = clean.get("run_id") if clean.get("run_id") is not None else clean.get("bundle_id")
        if target_raw is None:
            return {"code": "request_invalid", "detail": "run_id"}
        target_id, id_err = validate_bundle_id(target_raw, "run_id")
        if id_err is not None or target_id is None:
            return id_err or {"code": "request_invalid", "detail": "run_id"}
        with ctrl._lock:
            live = ctrl._live_runs.get(target_id)
            live_copy = dict(live) if live is not None else None
        loaded_b, _r, loaded_m, _load_err = ctrl._load_bundle(target_id, cold_reload=False)
        if loaded_b is None and _load_err is not None and _load_err.get("detail") == "flight_drain_timeout":
            return _load_err
        if live_copy is None and loaded_b is None:
            return _load_err or {"code": "bundle_unknown", "bundle_id": target_id}
        return {
            "code": "ok",
            "mode": "query",
            "bundle_id": target_id,
            "active": live_copy is not None,
            "live_state": live_copy["state"] if live_copy is not None else None,
            "recorded": loaded_b is not None,
            "summary": _summary_from_bundle(target_id, loaded_b, loaded_m or {}) if loaded_b is not None else None,
        }

    from recursion_core.workspace import replay

    raw_bid = clean.get("bundle_id")
    raw_rid = clean.get("run_id")
    if raw_bid is None and raw_rid is None:
        bundle_id = f"flight-{uuid.uuid4().hex[:16]}"
        run_id = bundle_id
    else:
        if raw_bid is not None:
            bundle_id, b_err = validate_bundle_id(raw_bid, "bundle_id")
            if b_err is not None or bundle_id is None:
                return b_err or {"code": "request_invalid", "detail": "bundle_id"}
        else:
            bundle_id = None
        if raw_rid is not None:
            run_id, r_err = validate_bundle_id(raw_rid, "run_id")
            if r_err is not None or run_id is None:
                return r_err or {"code": "request_invalid", "detail": "run_id"}
        else:
            run_id = bundle_id
        if bundle_id is None:
            bundle_id = run_id
    assert bundle_id is not None and run_id is not None

    if clean.get("workspace_dir") is not None and clean.get("cwd") is not None:
        return {"code": "request_invalid", "detail": "workspace_dir_and_cwd_mutually_exclusive"}
    raw_ws = clean.get("workspace_dir") if clean.get("workspace_dir") is not None else clean.get("cwd")
    if raw_ws is not None and clean.get("base_files") is not None:
        return {"code": "request_invalid", "detail": "workspace_dir_and_base_files_mutually_exclusive"}

    for flag_name in ("failed", "recovered", "hard_task"):
        val = clean.get(flag_name, False)
        if val is not None and type(val) is not bool:
            return {"code": "request_invalid", "detail": flag_name}
    failed = bool(clean.get("failed", False))
    recovered = bool(clean.get("recovered", False))
    hard_task = bool(clean.get("hard_task", False))

    claim = clean.get("assistant_claim", "")
    if claim is None:
        claim = ""
    if not _valid_utf8_str(claim, allow_empty=True, max_bytes=MAX_PROSE_BYTES):
        return {"code": "request_invalid", "detail": "assistant_claim"}
    cot = clean.get("cot_trace", "")
    if cot is None:
        cot = ""
    if not _valid_utf8_str(cot, allow_empty=True, max_bytes=MAX_PROSE_BYTES):
        return {"code": "request_invalid", "detail": "cot_trace"}

    ambient_raw, amb_err = _parse_ambient(clean.get("ambient"))
    if amb_err is not None or ambient_raw is None:
        return amb_err or {"code": "request_invalid", "detail": "ambient"}
    ambient = _redact_ambient(ambient_raw)

    rubric_dict: dict[str, Any] | None = None
    if clean.get("rubric") is not None:
        parsed_rubric, rub_err = _parse_rubric(clean.get("rubric"))
        if rub_err is not None or parsed_rubric is None:
            return rub_err or {"code": "request_invalid", "detail": "rubric"}
        rubric_dict = parsed_rubric.to_dict()

    raw_steps = clean.get("steps", [])
    if raw_steps is None:
        raw_steps = []
    actions, act_err = _parse_actions(raw_steps, "steps")
    if act_err is not None or actions is None:
        return act_err or {"code": "request_invalid", "detail": "steps"}

    ws_summary: dict[str, Any] | None = None
    if raw_ws is not None:
        ws_dir, ws_err = validate_contained_workspace_dir(
            raw_ws,
            ctrl.allowed_workspace_roots(),
            state_dir=getattr(ctrl._service, "_state_dir", None),
            flight_dir=ctrl.flight_dir,
        )
        if ws_err is not None or ws_dir is None:
            return ws_err or {"code": "scope_refused", "detail": "workspace_path_outside_root"}
        try:
            ws_snap = ws_capture.capture_workspace_snapshot(
                os.fspath(ws_dir),
                vfs_prefix="/",
                max_files=min(MAX_WORKSPACE_CAPTURE_FILES, ws_capture.DEFAULT_MAX_FILES),
                max_file_bytes=min(MAX_BASE_FILE_BYTES, ws_capture.DEFAULT_MAX_FILE_BYTES),
                max_total_bytes=min(MAX_BASE_TOTAL_BYTES, ctrl._budget_bytes),
            )
            base = vfs_capture.snapshot_from_files(ws_snap.to_base_file_map(), root=os.fspath(ws_dir))
        except (ws_capture.WorkspaceCaptureRefused, vfs_capture.CaptureRefused) as exc:
            return {"code": "scope_refused", "detail": f"workspace_capture:{exc.code}"}
        ws_summary = ws_snap.summary_dict()
        mount = Mount(base)
    elif clean.get("base_files") is not None:
        files_map, files_err = _parse_base_files(clean["base_files"], ctrl._budget_bytes)
        if files_err is not None or files_map is None:
            return files_err or {"code": "request_invalid", "detail": "base_files"}
        try:
            mount = Mount(vfs_capture.snapshot_from_files(files_map))
        except vfs_capture.CaptureRefused as exc:
            return {"code": "request_invalid", "detail": f"base_files:{exc.code}"}
    else:
        mount = Mount(vfs_capture.snapshot_from_files({}))

    est_reserve = 65536 + sum(
        len(a.output.encode("utf-8")) + len(canonical_json(a.args or {}).encode("utf-8"))
        for a in actions
    )
    may_promote = failed or recovered or hard_task or any(a.exit_code != 0 for a in actions)
    with ctrl._tbw1_lock:
        rec = ctrl._daemon_recorder(
            ensure_disk=may_promote,
            reserve_bytes=est_reserve,
        )
        branch = mount.fork(mount.main)
        session = rec.start_session(run_id, mount, branch, ambient_boundary=ambient)
        try:
            for act in actions:
                args = dict(act.args or {})
                if act.tool in _VFS_TOOLS:
                    replay._dispatch_vfs_action(session, act, args, partial_workspace=False)
                else:
                    session.record_tool_output(
                        act.tool,
                        act.output,
                        path=act.path,
                        args=args,
                        exit_code=act.exit_code,
                        span_id=act.span_id,
                        parent_span_id=act.parent_span_id,
                    )
            bundle, receipt = session.finish(
                failed=failed,
                recovered=recovered,
                hard_task=hard_task,
                assistant_claim=claim,
                cot_trace=cot,
                retain_mount_in_ring=False,
            )
            if receipt.promoted and receipt.ssd_bytes_written > 0:
                ctrl._rotate_tbw1_if_needed(reserve_bytes=0)
        except (VfsError, ValueError, KeyError, RecursionError) as exc:
            session.abort()
            return {"code": "request_invalid", "detail": f"step_failed:{type(exc).__name__}"}
        except flight_recorder.RamBudgetExceeded:
            session.abort()
            return {"code": "budget_exceeded", "detail": "ram_budget_exceeded"}
        except turnlog.TurnConflict:
            session.abort()
            return {"code": "conflict", "detail": "bundle_already_promoted", "bundle_id": bundle_id}
        except (turnlog.TurnLogRefusal, OSError) as exc:
            session.abort()
            return {"code": "unavailable", "detail": f"flight_recorder_io:{type(exc).__name__}"}
        except BaseException:
            session.abort()
            raise

    try:
        ok, reason, meta = ctrl._commit_bundle(
            bundle_id,
            bundle,
            receipt,
            source="control_record",
            rubric_dict=rubric_dict,
        )
    except OSError as exc:
        return {"code": "unavailable", "detail": f"flight_store_io:{type(exc).__name__}"}
    if not ok:
        err_code = "unavailable" if reason == "bundle_target_refused" else "budget_exceeded"
        return {"code": err_code, "detail": reason, "bundle_id": bundle_id}
    b = bundle.boundary
    resp: dict[str, Any] = {
        "code": "ok",
        "bundle_id": bundle_id,
        "run_id": bundle.run_id,
        "outcome": bundle.outcome,
        "promoted": receipt.promoted,
        "promotion_reason": receipt.reason,
        "t0_hash": b.pre_state_hash,
        "post_hash": b.post_state_hash,
        "boundary_pre_hash": b.boundary_pre_hash,
        "boundary_post_hash": b.boundary_post_hash,
        "step_count": len(bundle.steps),
        "touched_paths": list(b.touched_paths),
        "size_bytes": meta["size_bytes"],
        "zdr_local_only": True,
    }
    if ws_summary is not None:
        resp["workspace_capture"] = ws_summary
    return resp


def _isolated_replay_bundle(bundle: FlightBundle) -> FlightBundle:
    """Wrap a cached bundle's immutable ``BaseSnapshot`` in a throwaway ``Mount`` per request."""
    if bundle.t0_mount is None:
        return bundle
    return replace(bundle, t0_mount=Mount(bundle.t0_mount.base))


def _parse_replay_grade_common(
    ctrl: Any,
    params: Mapping[str, Any] | None,
    allowed_keys: frozenset[str],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    clean, err = _validate_params_mapping(params, allowed_keys)
    if err is not None or clean is None:
        return None, err or {"code": "request_invalid", "detail": "params"}
    bid, bid_err = validate_bundle_id(clean.get("bundle_id"), "bundle_id")
    if bid_err is not None or bid is None:
        return None, bid_err or {"code": "request_invalid", "detail": "bundle_id"}
    cold_reload = clean.get("cold_reload", False)
    if cold_reload is None:
        cold_reload = False
    if type(cold_reload) is not bool:
        return None, {"code": "request_invalid", "detail": "cold_reload"}
    corrected_claim = clean.get("corrected_claim", "")
    if corrected_claim is None:
        corrected_claim = ""
    if not _valid_utf8_str(corrected_claim, allow_empty=True, max_bytes=MAX_PROSE_BYTES):
        return None, {"code": "request_invalid", "detail": "corrected_claim"}
    corrected_cot = clean.get("corrected_cot", "")
    if corrected_cot is None:
        corrected_cot = ""
    if not _valid_utf8_str(corrected_cot, allow_empty=True, max_bytes=MAX_PROSE_BYTES):
        return None, {"code": "request_invalid", "detail": "corrected_cot"}
    corrected_actions = None
    if clean.get("corrected_actions") is not None:
        corrected_actions, act_err = _parse_actions(clean["corrected_actions"], "corrected_actions")
        if act_err is not None:
            return None, act_err
    explicit_rubric = None
    if clean.get("rubric") is not None:
        explicit_rubric, rub_err = _parse_rubric(clean["rubric"])
        if rub_err is not None:
            return None, rub_err
    bundle, stored_rubric_dict, _meta, load_err = ctrl._load_bundle(bid, cold_reload=cold_reload)
    if load_err is not None or bundle is None:
        return None, load_err or {"code": "bundle_unknown", "bundle_id": bid}
    bundle = _isolated_replay_bundle(bundle)
    if explicit_rubric is not None:
        rubric = explicit_rubric
    elif stored_rubric_dict is not None:
        rubric, rub_err = _parse_rubric(stored_rubric_dict)
        if rub_err is not None or rubric is None:
            return None, {"code": "bundle_corrupt", "detail": "stored_rubric_invalid", "bundle_id": bid}
    else:
        rubric = _default_rubric_for_bundle(bundle)
    return {
        "bundle_id": bid,
        "bundle": bundle,
        "rubric": rubric,
        "corrected_actions": corrected_actions,
        "corrected_claim": corrected_claim,
        "corrected_cot": corrected_cot,
    }, None


def handle_replay(ctrl: Any, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
    from recursion_core.workspace import replay

    parsed, err = _parse_replay_grade_common(ctrl, params, _REPLAY_KEYS)
    if err is not None or parsed is None:
        return err or {"code": "request_invalid", "detail": "params"}
    bundle = parsed["bundle"]
    rubric = parsed["rubric"]
    try:
        report = ctrl._service.replay_bundle(
            bundle,
            rubric,
            corrected_actions=parsed["corrected_actions"],
            corrected_claim=parsed["corrected_claim"],
            corrected_cot=parsed["corrected_cot"],
        )
    except replay.ReplayDriftError as exc:
        return {"code": "replay_drift", "detail": str(exc), "bundle_id": parsed["bundle_id"]}
    except (VfsError, ValueError, KeyError, RecursionError) as exc:
        return {"code": "request_invalid", "detail": f"replay_failed:{type(exc).__name__}"}
    t0_hash = report.t0_boundary_pre_hash if report.detached_replay else report.t0_pre_state_hash
    post_hash = report.replayed_original_post_state_hash
    verified = (
        report.t0_reset_before_original_verified
        and report.replay_drift == 0.0
        and report.step_output_digests_matched
    )
    return {
        "code": "ok",
        "bundle_id": parsed["bundle_id"],
        "run_id": bundle.run_id,
        "t0_hash": t0_hash,
        "post_hash": post_hash,
        "drift": report.replay_drift,
        "exit_code": 0 if verified else 1,
        "detached_replay": report.detached_replay,
        "trajectory_exit_codes": [step.exit_code for step in bundle.steps],
        "report": report.to_dict(),
    }


def handle_grade(ctrl: Any, params: Mapping[str, Any] | None = None) -> dict[str, Any]:
    from recursion_core.workspace import replay

    parsed, err = _parse_replay_grade_common(ctrl, params, _GRADE_KEYS)
    if err is not None or parsed is None:
        return err or {"code": "request_invalid", "detail": "params"}
    bundle = parsed["bundle"]
    rubric = parsed["rubric"]
    try:
        original_verdict = ctrl._service.grade_bundle(bundle, rubric)
        report = ctrl._service.replay_bundle(
            bundle,
            rubric,
            corrected_actions=parsed["corrected_actions"],
            corrected_claim=parsed["corrected_claim"],
            corrected_cot=parsed["corrected_cot"],
        )
    except replay.ReplayDriftError as exc:
        return {"code": "replay_drift", "detail": str(exc), "bundle_id": parsed["bundle_id"]}
    except (VfsError, ValueError, KeyError, RecursionError) as exc:
        return {"code": "request_invalid", "detail": f"grade_replay_failed:{type(exc).__name__}"}
    corr = report.corrected_verdict
    return {
        "code": "ok",
        "bundle_id": parsed["bundle_id"],
        "run_id": bundle.run_id,
        "rubric_id": rubric.rubric_id,
        "original_failed": not original_verdict.passed,
        "corrected_passed": None if corr is None else bool(corr.passed),
        "drift": report.replay_drift,
        "cot_stripped": original_verdict.cot_stripped,
        "state_claim_divergence": original_verdict.state_claim_divergence,
        "triage_priority_score": original_verdict.triage_priority_score,
        "original_verdict": original_verdict.to_dict(),
        "corrected_verdict": None if corr is None else corr.to_dict(),
    }
