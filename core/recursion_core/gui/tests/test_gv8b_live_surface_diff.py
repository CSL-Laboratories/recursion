"""GV-8b verification: production GUI incremental render-plan diffing, 120 Hz pacing, and live FPS gate.

Uses only shipped wheel modules (no test-only ``evidence_ui_harness`` import):
* ``WorkspaceWidgets`` bounded LRU per-session ``RenderPlan`` tracking, ``diff_render_plans``,
  and ``FrameScheduler`` (``SLOT_NS_120HZ``) coalescing, per-slot op-budget enforcement
  (``FRAME_BUDGET_EXHAUSTED``), and stop-epoch fence (``STOPPED`` until explicit resume);
* Fixed-length SHA-256 namespaced keys preventing truncation/collision for 128-char run IDs
  and separating ``surface.compile`` from ``run.status`` slots;
* Concurrent free-threaded Python 3.14t (``-X gil=0``) thread-safety across shared & distinct sessions;
* Live ``LoopbackGUI`` HTTP ``POST /api/workspace/dispatch`` ``surface.compile``, ``run.status``
  incremental widget diffing + stream coalescing, and ``POST /api/workspace/stop`` stop-fence refusal;
* Live Node.js execution of ``workspace_render.RENDER_JS`` ``widgetSet(compiled, prevSet)`` and
  ``paintPlan(plan, canvas, patch)`` verifying real ``<canvas>`` reuse, clipped dirty-region painting,
  no-op skipping, and fail-safe full fallback;
* Literal ``npm run test:ui -- --ci`` and standalone ``tools/run_root_test_ui.mjs`` FPS JSON emission
  and fail-closed rejection when ``fps < 120.0``, ``passed: false``, or probe missing.
"""

from __future__ import annotations

import hmac
import http.client
import json
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from recursion_core.control import hooks as control_hooks
from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.gui import hooks as gui_hooks
from recursion_core.gui import surface_render_plan as srp
from recursion_core.gui import workspace_render
from recursion_core.gui.client import ControlClient
from recursion_core.gui.workspace_widgets import (
    MAX_PLAN_SESSIONS,
    WorkspaceWidgets,
    compile_widgets,
)
from recursion_core.tui import frame_budget as fb

REPO_ROOT = Path(__file__).resolve().parents[4]
SECRET = "gv8b-live-surface-token"


def _doc(step: int, *, title: str = "Live telemetry", added: int = 2) -> dict:
    target = {"width": 44, "height": 44}
    return {
        "version": "s1.widgets/1",
        "scope": "#workspace",
        "theme": {
            "background": "#ffffff",
            "text": "#1a1a1a",
            "large_text": "#595959",
            "ui": "#767676",
            "large_pt": 18,
            "large_bold": False,
        },
        "widgets": [
            {
                "type": "ComparisonTable",
                "id": "metrics",
                "title": title,
                "live": "off",
                "columns": [
                    {"id": "metric", "label": "Metric", "kind": "text", "action_id": "sort_m", "target": target},
                    {"id": "val", "label": "Value", "kind": "number", "action_id": "sort_v", "target": target},
                ],
                "sort_key": "val",
                "direction": "asc",
                "rows": [
                    {"id": "r1", "cells": ["Frame", step], "provenance": "https://example.org/frame"},
                ],
            },
            {
                "type": "DiffAndFormCard",
                "id": "change",
                "title": "Delta",
                "live": "polite",
                "added_lines": added,
                "removed_lines": 1,
                "reversibility": "reversible",
                "controls": [],
                "actions": [{"type": "ActionButton", "label": "Apply", "action_id": "apply", "target": target}],
            },
        ],
    }


def _door(env: dict) -> bool:
    offered = env.get("HTTP_AUTHORIZATION")
    return type(offered) is str and hmac.compare_digest(
        offered.encode("ascii"), f"Bearer {SECRET}".encode("ascii"),
    )


class _FakeDaemon:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.runs: dict[str, dict] = {}
        self.results: dict[str, dict] = {}
        self.outputs: dict[str, dict] = {}
        self.stops: list[str] = []

    def transport(self, method: str, path: str, body: bytes | None):
        if (method, path) == ("GET", "/v1/routes"):
            return 200, json.dumps({"routes": []}).encode("utf-8")
        if (method, path) == ("POST", "/v1/runs/stop"):
            run_id = json.loads(body or b"{}").get("run_id", "")
            with self._lock:
                self.stops.append(run_id)
                if run_id in self.runs:
                    self.runs[run_id]["state"] = "stopped"
            return 200, json.dumps({"code": "stopped", "run_id": run_id, "state": "stopped"}).encode("utf-8")
        return 404, b'{"error":"not_found"}'

    def call(self, method: str, params: dict | None = None) -> dict:
        params = params or {}
        with self._lock:
            if method == "run.start":
                run_id = f"run-{len(self.runs) + 1:04d}"
                self.runs[run_id] = {
                    "run_id": run_id,
                    "engine": params.get("engine", "codex"),
                    "state": "running",
                    "tenant": params.get("tenant", "workspace"),
                }
                return {"code": "started", "run_id": run_id, "run": dict(self.runs[run_id])}
            if method == "run.status":
                run_id = params.get("run_id", "")
                run = self.runs.get(run_id)
                if run is None:
                    return {"code": "run_unknown", "run_id": run_id}
                out = dict(run)
                if run_id in self.results:
                    out["result"] = self.results[run_id]
                out["output"] = self.outputs.get(run_id, {"lines": [], "complete": False, "bytes": 0})
                return {"code": "ok", "run": out}
            if method == "run.list":
                return {"code": "ok", "runs": [dict(r) for r in self.runs.values()]}
            return {"code": "method_unknown", "detail": method}

    def set_widget_result(self, run_id: str, doc: dict, *, text: str = "Live frame") -> None:
        with self._lock:
            self.results[run_id] = {
                "status": "ok",
                "code": None,
                "text": text,
                "detail": "",
                "surface": doc,
            }

    def set_stream_lines(self, run_id: str, lines: list[str]) -> None:
        with self._lock:
            self.outputs[run_id] = {"lines": list(lines), "complete": False, "bytes": sum(len(x) for x in lines)}


def _json_lines(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            out.append(json.loads(stripped))
    return out


class WorkspaceWidgetsUnitTests(unittest.TestCase):
    def test_workspace_widgets_incremental_diff_lifecycle_and_stop_fence(self) -> None:
        clock = fb.VirtualClock(start_ns=0)
        tracker = WorkspaceWidgets(max_sessions=8, clock=clock)
        self.assertIs(gui_hooks.WIDGET_TRACKER, WorkspaceWidgets)

        # Frame 1: initial full repaint.
        f1 = tracker.compile(_doc(1), session_id="ses-alpha")
        self.assertEqual(f1["code"], "ok")
        self.assertEqual(f1["plan"]["target"], "canvas2d")
        self.assertTrue(f1["render_patch"]["full"])
        self.assertEqual(f1["render_patch"]["reason"], "initial")
        self.assertIsNone(f1["render_patch"]["prev_digest"])
        self.assertEqual(f1["render_patch"]["curr_digest"], f1["plan"]["digest"])
        self.assertEqual(f1["render_patch"]["region_count"], 1)
        self.assertEqual(f1["frame_budget"]["hz"], 120)
        self.assertEqual(f1["frame_budget"]["slot_ns"], fb.SLOT_NS_120HZ)
        self.assertTrue(f1["frame_budget"]["fits_120hz_budget"])
        self.assertTrue(f1["frame_budget"]["scheduled"])
        self.assertEqual(f1["frame_budget"]["epoch"], 1)

        # Frame 2: minor cell update -> incremental damage patch.
        clock.advance(fb.SLOT_NS_120HZ)
        f2 = tracker.compile(_doc(2), session_id="ses-alpha")
        self.assertEqual(f2["code"], "ok")
        self.assertFalse(f2["render_patch"]["full"])
        self.assertEqual(f2["render_patch"]["reason"], "damage")
        self.assertEqual(f2["render_patch"]["prev_digest"], f1["plan"]["digest"])
        self.assertEqual(f2["render_patch"]["curr_digest"], f2["plan"]["digest"])
        self.assertGreaterEqual(f2["render_patch"]["region_count"], 1)
        self.assertLessEqual(f2["render_patch"]["region_count"], srp.MAX_SCISSOR_REGIONS)

        # Frame 3: identical document -> zero dirty regions.
        clock.advance(fb.SLOT_NS_120HZ)
        f3 = tracker.compile(_doc(2), session_id="ses-alpha")
        self.assertFalse(f3["render_patch"]["full"])
        self.assertEqual(f3["render_patch"]["reason"], "none")
        self.assertEqual(f3["render_patch"]["region_count"], 0)
        self.assertEqual(f3["render_patch"]["regions"], [])

        # Frame 4: viewport change -> full repaint with reason "viewport".
        clock.advance(fb.SLOT_NS_120HZ)
        f4 = tracker.compile(_doc(2), viewport={"width": 960, "height": 720, "dpr_milli": 1000}, session_id="ses-alpha")
        self.assertTrue(f4["render_patch"]["full"])
        self.assertEqual(f4["render_patch"]["reason"], "viewport")

        # Frame 5: target switch to webgpu -> full repaint with reason "target".
        clock.advance(fb.SLOT_NS_120HZ)
        f5 = tracker.compile(
            _doc(2), viewport={"width": 960, "height": 720, "dpr_milli": 1000}, target="webgpu", session_id="ses-alpha",
        )
        self.assertEqual(f5["plan"]["target"], "webgpu")
        self.assertTrue(f5["render_patch"]["full"])
        self.assertEqual(f5["render_patch"]["reason"], "target")

        # Frame 6: incremental webgpu frame with coalesced token updates.
        clock.advance(fb.SLOT_NS_120HZ)
        self.assertTrue(tracker.note_update("ses-alpha", count=10))
        f6 = tracker.compile(
            _doc(3), viewport={"width": 960, "height": 720, "dpr_milli": 1000}, target="webgpu", session_id="ses-alpha",
        )
        self.assertEqual(f6["plan"]["target"], "webgpu")
        self.assertFalse(f6["render_patch"]["full"])
        self.assertEqual(f6["render_patch"]["reason"], "damage")
        self.assertEqual(f6["frame_budget"]["coalesced"], 10)
        self.assertEqual(f6["frame_budget"]["patches"], 6)

        # Stop fence retires epoch 1 and REFUSES compiles until explicit resume!
        retired = tracker.stop_session("ses-alpha")
        self.assertEqual(retired, 1)
        clock.advance(fb.SLOT_NS_120HZ)
        refused = tracker.compile(
            _doc(3), viewport={"width": 960, "height": 720, "dpr_milli": 1000}, target="webgpu", session_id="ses-alpha",
        )
        self.assertEqual((refused["code"], refused["stage"], refused["detail"]), ("refused", "stop_fence", "STOPPED"))
        self.assertFalse(refused["frame_budget"]["scheduled"])
        self.assertGreaterEqual(refused["frame_budget"]["refused"], 1)

        # Explicit resume opens epoch 2 and forces a full repaint.
        f7 = tracker.compile(
            _doc(3), viewport={"width": 960, "height": 720, "dpr_milli": 1000},
            target="webgpu", session_id="ses-alpha", resume=True,
        )
        self.assertEqual(f7["code"], "ok")
        self.assertTrue(f7["render_patch"]["full"])
        self.assertEqual(f7["render_patch"]["reason"], "initial")
        self.assertIsNone(f7["render_patch"]["prev_digest"])
        self.assertEqual(f7["frame_budget"]["epoch"], 2)

        # Stateless compile_widgets also emits render_patch and frame_budget.
        direct = compile_widgets(_doc(4))
        self.assertEqual(direct["code"], "ok")
        self.assertTrue(direct["render_patch"]["full"])
        self.assertEqual(direct["frame_budget"]["slot_ns"], fb.SLOT_NS_120HZ)

    def test_frame_scheduler_enforces_per_slot_op_budget_and_recovers_next_slot(self) -> None:
        clock = fb.VirtualClock(start_ns=0)
        # Tight op budget so one compile consumes almost the entire slot, proving FrameScheduler enforces it.
        first_plan = srp.compile_surface_plan(_doc(1), srp.Viewport(720, 900, 1000), target="canvas2d")
        tight_budget = first_plan.estimated_ops + 1
        tracker = WorkspaceWidgets(max_sessions=4, budget_ops=tight_budget, clock=clock)

        f1 = tracker.compile(_doc(1), session_id="ses-budget")
        self.assertEqual(f1["code"], "ok")
        self.assertTrue(f1["render_patch"]["full"])

        # Same 8.333ms slot now has 0 ops left: FrameScheduler must refuse rather than silently bypassing!
        blocked = tracker.compile(_doc(2), session_id="ses-budget")
        self.assertEqual(
            (blocked["code"], blocked["stage"], blocked["detail"]),
            ("refused", "frame_budget", "FRAME_BUDGET_EXHAUSTED"),
        )
        self.assertFalse(blocked["frame_budget"]["scheduled"])

        # Advance to the next 120 Hz slot: budget resets and diff still chains from f1 (never corrupted!).
        clock.advance(fb.SLOT_NS_120HZ)
        f2 = tracker.compile(_doc(2), session_id="ses-budget")
        self.assertEqual(f2["code"], "ok")
        self.assertFalse(f2["render_patch"]["full"])
        self.assertEqual(f2["render_patch"]["reason"], "damage")
        self.assertEqual(f2["render_patch"]["prev_digest"], f1["plan"]["digest"])

    def test_budget_ops_100_reserves_complete_draw_charge_before_publishing(self) -> None:
        clock = fb.VirtualClock(start_ns=0)
        sample = srp.compile_surface_plan(_doc(1), srp.Viewport(720, 900, 1000), target="canvas2d")
        self.assertEqual(sample.estimated_ops, 38)
        # Three 38-op plans require 3 * (1 + 38) = 117 ops, which exceeds budget_ops=100 in a single slot.
        tracker = WorkspaceWidgets(max_sessions=4, budget_ops=100, clock=clock)

        c1 = tracker.compile(_doc(1), session_id="ses-100")
        c2 = tracker.compile(_doc(2), session_id="ses-100")
        c3 = tracker.compile(_doc(3), session_id="ses-100")
        self.assertEqual((c1["code"], c1["render_patch"]["full"]), ("ok", True))
        self.assertEqual((c2["code"], c2["render_patch"]["full"]), ("ok", False))
        self.assertEqual(c2["render_patch"]["prev_digest"], c1["plan"]["digest"])
        self.assertEqual(
            (c3["code"], c3["stage"], c3["detail"], c3["frame_budget"]["scheduled"]),
            ("refused", "frame_budget", "FRAME_BUDGET_EXHAUSTED", False),
        )
        # Only two frames were published in slot 0; total frame_ops stayed within 100.
        stats = tracker.session_stats("ses-100")
        self.assertIsNotNone(stats)
        self.assertEqual(stats["patches"], 2)
        self.assertLessEqual(sum(stats["frame_ops"]), 100)

        # Next 120 Hz slot resets budget cleanly and chains from c2 (not the refused c3).
        clock.advance(fb.SLOT_NS_120HZ)
        c4 = tracker.compile(_doc(4), session_id="ses-100")
        self.assertEqual((c4["code"], c4["render_patch"]["full"]), ("ok", False))
        self.assertEqual(c4["render_patch"]["prev_digest"], c2["plan"]["digest"])

        # Caller-supplied scheduler with 70 ops queued ahead in INPUT_ECHO and budget_ops=100:
        # 30 ops remaining < 39 required -> must refuse without draining INPUT_ECHO or leaking plan_ops.
        sched = fb.FrameScheduler(period_ns=fb.SLOT_NS_120HZ, budget_ops=100, quantum=100, clock=clock)
        self.assertTrue(sched.offer(fb.INPUT_ECHO, "echo", 70, lambda _o, _c: None))
        refused = compile_widgets(_doc(1), scheduler=sched)
        self.assertEqual(
            (refused["code"], refused["stage"], refused["detail"], refused["frame_budget"]["scheduled"]),
            ("refused", "frame_budget", "FRAME_BUDGET_EXHAUSTED", False),
        )
        # Drain slot 0's 70 INPUT_ECHO ops cleanly, advance to slot 1, and verify next compile succeeds!
        sched.run_frame()
        clock.advance(fb.SLOT_NS_120HZ)
        ok_after = compile_widgets(_doc(1), scheduler=sched)
        self.assertEqual((ok_after["code"], ok_after["render_patch"]["full"]), ("ok", True))

    def test_atomic_stop_fence_blocks_in_flight_first_compile_and_post_eviction_race(self) -> None:
        from recursion_core.gui import workspace_widgets as ww

        def _run_worker(fn) -> tuple[threading.Thread, list[BaseException]]:
            errors: list[BaseException] = []

            def _wrapped() -> None:
                try:
                    fn()
                except BaseException as exc:  # noqa: BLE001 - asserted on main thread
                    errors.append(exc)

            t = threading.Thread(target=_wrapped)
            t.start()
            return t, errors

        # 1. Pause a first run widget compile right before entry acquisition AND right after entry
        # acquisition while another thread completes stop_run_surfaces(); neither may return ok.
        for pause_point in ("before_acquire", "after_acquire"):
            with self.subTest(case="run_first_compile", pause_point=pause_point):
                tracker = WorkspaceWidgets(max_sessions=4)
                paused = threading.Event()
                release = threading.Event()
                orig_acquire = tracker._acquire_surface
                results: list[dict] = []

                def hooked_acquire(*args, **kwargs):
                    if pause_point == "before_acquire":
                        paused.set()
                        if not release.wait(timeout=10):
                            raise TimeoutError("release event timed out")
                        return orig_acquire(*args, **kwargs)
                    res = orig_acquire(*args, **kwargs)
                    paused.set()
                    if not release.wait(timeout=10):
                        raise TimeoutError("release event timed out")
                    return res

                tracker._acquire_surface = hooked_acquire  # type: ignore[method-assign]
                worker, errors = _run_worker(
                    lambda: results.extend(tracker.widgets_for({"surface": _doc(1)}, session_id="run-race")[1]),
                )
                self.assertTrue(paused.wait(timeout=10))
                self.assertGreaterEqual(tracker.stop_run_surfaces("run-race"), 1)
                release.set()
                worker.join(timeout=10)
                self.assertFalse(worker.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(len(results), 1)
                self.assertEqual((results[0]["code"], results[0]["stage"], results[0]["detail"]),
                                 ("refused", "stop_fence", "STOPPED"))
                _, follow = tracker.widgets_for({"surface": _doc(2)}, session_id="run-race")
                self.assertEqual((follow[0]["code"], follow[0]["detail"]), ("refused", "STOPPED"))

        # 2. Same race on stop_session() after a session was evicted from a 1-slot LRU.
        for pause_point in ("before_acquire", "after_acquire"):
            with self.subTest(case="session_post_eviction", pause_point=pause_point):
                tracker = WorkspaceWidgets(max_sessions=1)
                self.assertEqual(tracker.compile(_doc(1), session_id="ses-race")["code"], "ok")
                self.assertEqual(tracker.compile(_doc(1), session_id="ses-evictor")["code"], "ok")
                self.assertIsNone(tracker.session_stats("ses-race"))

                paused = threading.Event()
                release = threading.Event()
                orig_acquire = tracker._acquire_surface
                out: list[dict] = []

                def hooked_session_acquire(*args, **kwargs):
                    if pause_point == "before_acquire":
                        paused.set()
                        if not release.wait(timeout=10):
                            raise TimeoutError("release event timed out")
                        return orig_acquire(*args, **kwargs)
                    res = orig_acquire(*args, **kwargs)
                    paused.set()
                    if not release.wait(timeout=10):
                        raise TimeoutError("release event timed out")
                    return res

                tracker._acquire_surface = hooked_session_acquire  # type: ignore[method-assign]
                worker, errors = _run_worker(lambda: out.append(tracker.compile(_doc(2), session_id="ses-race")))
                self.assertTrue(paused.wait(timeout=10))
                self.assertIsNotNone(tracker.stop_session("ses-race"))
                release.set()
                worker.join(timeout=10)
                self.assertFalse(worker.is_alive())
                self.assertEqual(errors, [])
                self.assertEqual(len(out), 1)
                self.assertEqual((out[0]["code"], out[0]["stage"], out[0]["detail"]),
                                 ("refused", "stop_fence", "STOPPED"))

        # 3. Orphaned entry race: entry evicted between _acquire_surface and entry.lock while Stop runs.
        with self.subTest(case="orphaned_entry_evicted_before_stop"):
            tracker = WorkspaceWidgets(max_sessions=1)
            paused = threading.Event()
            release = threading.Event()
            orig_acquire = tracker._acquire_surface
            out_orphan: list[dict] = []

            def hooked_orphan_acquire(*args, **kwargs):
                res = orig_acquire(*args, **kwargs)
                if args and not paused.is_set():
                    paused.set()
                    if not release.wait(timeout=10):
                        raise TimeoutError("release event timed out")
                return res

            tracker._acquire_surface = hooked_orphan_acquire  # type: ignore[method-assign]
            worker, errors = _run_worker(lambda: out_orphan.append(tracker.compile(_doc(1), session_id="ses-orphan")))
            self.assertTrue(paused.wait(timeout=10))
            tracker._acquire_surface = orig_acquire  # type: ignore[method-assign]
            self.assertEqual(tracker.compile(_doc(9), session_id="ses-other")["code"], "ok")
            self.assertIsNotNone(tracker.stop_session("ses-orphan"))
            release.set()
            worker.join(timeout=10)
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(len(out_orphan), 1)
            self.assertEqual((out_orphan[0]["code"], out_orphan[0]["stage"], out_orphan[0]["detail"]),
                             ("refused", "stop_fence", "STOPPED"))

        # 4. Refusal-vs-resume race: a refused compile paused after _acquire_surface must NEVER undo a
        # resume_session() that completed before the refused compile enters entry.lock.
        with self.subTest(case="refusal_cannot_undo_completed_resume"):
            tracker = WorkspaceWidgets(max_sessions=4)
            self.assertEqual(tracker.compile(_doc(1), session_id="ses-res")["code"], "ok")
            self.assertEqual(tracker.stop_session("ses-res"), 1)

            paused = threading.Event()
            release = threading.Event()
            orig_acquire = tracker._acquire_surface
            out_ref: list[dict] = []

            def hooked_ref_acquire(*args, **kwargs):
                res = orig_acquire(*args, **kwargs)
                paused.set()
                if not release.wait(timeout=10):
                    raise TimeoutError("release event timed out")
                return res

            tracker._acquire_surface = hooked_ref_acquire  # type: ignore[method-assign]
            worker, errors = _run_worker(lambda: out_ref.append(tracker.compile(_doc(2), session_id="ses-res")))
            self.assertTrue(paused.wait(timeout=10))
            tracker._acquire_surface = orig_acquire  # type: ignore[method-assign]
            resumed_epoch = tracker.resume_session("ses-res")
            self.assertEqual(resumed_epoch, 2)
            release.set()
            worker.join(timeout=10)
            self.assertFalse(worker.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual((out_ref[0]["code"], out_ref[0]["detail"]), ("refused", "STOPPED"))
            # Session MUST still be active in epoch 2 with no fence!
            after_resume = tracker.compile(_doc(3), session_id="ses-res")
            self.assertEqual((after_resume["code"], after_resume["frame_budget"]["epoch"]), ("ok", 2))
            self.assertTrue(after_resume["render_patch"]["full"])

        # 5. Post-schedule fence revalidation: stop arriving DURING diff_render_plans refuses commit,
        # clears prev_plan, and next compile after resume is a full repaint in epoch 2.
        with self.subTest(case="stop_during_diff_render_plans"):
            tracker = WorkspaceWidgets(max_sessions=4)
            self.assertEqual(tracker.compile(_doc(1), session_id="ses-mid")["code"], "ok")
            stop_entered = threading.Event()
            stop_done = threading.Event()
            stop_out: list[int | None] = []
            orig_diff = ww.diff_render_plans

            def hooked_diff(prev, curr, **kw):
                out_patch = orig_diff(prev, curr, **kw)
                stop_entered.set()
                # Wait briefly until stop_session has inserted the fence into _stopped_sessions.
                deadline = threading.Event()
                for _ in range(200):
                    with tracker._lock:
                        if ww._namespaced_key("s", "ses-mid") in tracker._stopped_sessions:
                            break
                    deadline.wait(0.005)
                return out_patch

            ww.diff_render_plans = hooked_diff  # type: ignore[assignment]
            try:
                stop_worker, stop_errs = _run_worker(
                    lambda: (stop_entered.wait(timeout=10), stop_out.append(tracker.stop_session("ses-mid")),
                             stop_done.set()),
                )
                mid_reply = tracker.compile(_doc(2), session_id="ses-mid")
                self.assertTrue(stop_done.wait(timeout=10))
                stop_worker.join(timeout=10)
                self.assertFalse(stop_worker.is_alive())
                self.assertEqual(stop_errs, [])
            finally:
                ww.diff_render_plans = orig_diff  # type: ignore[assignment]

            self.assertEqual((mid_reply["code"], mid_reply["stage"], mid_reply["detail"]),
                             ("refused", "stop_fence", "STOPPED"))
            self.assertEqual(stop_out, [1])
            after = tracker.compile(_doc(3), session_id="ses-mid", resume=True)
            self.assertEqual((after["code"], after["frame_budget"]["epoch"]), ("ok", 2))
            self.assertTrue(after["render_patch"]["full"])

        # 6. Standalone compile_widgets preserves _force_full when caller's scheduler stops mid-diff.
        with self.subTest(case="compile_widgets_preserves_force_full_on_concurrent_stop"):
            sched = fb.FrameScheduler(period_ns=fb.SLOT_NS_120HZ, budget_ops=srp.OPS_BUDGET_120HZ)
            orig_diff = ww.diff_render_plans

            def stop_during_diff(prev, curr, **kw):
                res = orig_diff(prev, curr, **kw)
                sched.stop()
                return res

            ww.diff_render_plans = stop_during_diff  # type: ignore[assignment]
            try:
                res = compile_widgets(_doc(1), scheduler=sched)
            finally:
                ww.diff_render_plans = orig_diff  # type: ignore[assignment]
            self.assertEqual((res["code"], res["stage"], res["detail"]), ("refused", "stop_fence", "STOPPED"))
            self.assertTrue(sched.take_full_repaint())

        # 7. STOP_CONFIRM lane calling stop() ahead of VIEWPORT must report STOPPED (not FRAME_BUDGET_EXHAUSTED).
        with self.subTest(case="stop_confirm_lane_reports_stopped"):
            sched = fb.FrameScheduler(period_ns=fb.SLOT_NS_120HZ, budget_ops=2048, clock=fb.VirtualClock(0))
            self.assertTrue(sched.offer(fb.STOP_CONFIRM, "approve", 1, lambda _o, _c: sched.stop()))
            res = compile_widgets(_doc(1), scheduler=sched)
            self.assertEqual((res["code"], res["stage"], res["detail"]), ("refused", "stop_fence", "STOPPED"))
            self.assertIsNone(sched.active)

        # 8. stop_session preserves the true retired epoch even after fence-table eviction.
        with self.subTest(case="stop_session_preserves_retired_epoch_after_fence_eviction"):
            tracker = WorkspaceWidgets(max_sessions=4, max_stopped=1)
            self.assertEqual(tracker.compile(_doc(1), session_id="a")["code"], "ok")
            self.assertEqual(tracker.stop_session("a"), 1)
            self.assertEqual(tracker.resume_session("a"), 2)
            self.assertEqual(tracker.stop_session("a"), 2)
            # Evict "a" from the 1-entry fence table while "a"'s surface stays cached.
            self.assertEqual(tracker.stop_session("b"), 1)
            # Re-stopping "a" must report true retired epoch 2 (never placeholder 1).
            self.assertEqual(tracker.stop_session("a"), 2)
            # Even after evicting "a"'s surface entry, resume must advance past epoch 2 -> epoch 3!
            for idx in range(5):
                self.assertEqual(tracker.compile(_doc(idx), session_id=f"fill-{idx}")["code"], "ok")
            self.assertEqual(tracker.resume_session("a"), 3)

    def test_long_run_ids_and_namespace_isolation_never_collide_or_miss_stop_fence(self) -> None:
        clock = fb.VirtualClock(start_ns=0)
        tracker = WorkspaceWidgets(max_sessions=16, clock=clock)

        # Two max-length 128-char run IDs sharing the first 127 characters.
        prefix = "r" * 127
        run_a = prefix + "a"
        run_b = prefix + "b"
        self.assertEqual((len(run_a), len(run_b)), (128, 128))

        _, wa1 = tracker.widgets_for({"surface": _doc(1)}, session_id=run_a)
        _, wb1 = tracker.widgets_for({"surface": _doc(100)}, session_id=run_b)
        self.assertTrue(wa1[0]["render_patch"]["full"])
        self.assertTrue(wb1[0]["render_patch"]["full"])

        # Default surface.compile and run_a/run_b must live in separate namespaces and never collide.
        d1 = tracker.compile(_doc(50))
        self.assertTrue(d1["render_patch"]["full"])
        clock.advance(fb.SLOT_NS_120HZ)
        _, wa2 = tracker.widgets_for({"surface": _doc(2)}, session_id=run_a)
        _, wb2 = tracker.widgets_for({"surface": _doc(101)}, session_id=run_b)
        self.assertEqual(wa2[0]["render_patch"]["prev_digest"], wa1[0]["plan"]["digest"])
        self.assertEqual(wb2[0]["render_patch"]["prev_digest"], wb1[0]["plan"]["digest"])

        # Stopping run_a must refuse subsequent compiles for run_a ONLY, leaving run_b and default unaffected!
        stopped_count = tracker.stop_run_surfaces(run_a)
        self.assertEqual(stopped_count, 1)
        clock.advance(fb.SLOT_NS_120HZ)
        _, wa3 = tracker.widgets_for({"surface": _doc(3)}, session_id=run_a)
        _, wb3 = tracker.widgets_for({"surface": _doc(102)}, session_id=run_b)
        d2 = tracker.compile(_doc(51))
        self.assertEqual((wa3[0]["code"], wa3[0]["detail"]), ("refused", "STOPPED"))
        self.assertEqual((wb3[0]["code"], wb3[0]["render_patch"]["full"]), ("ok", False))
        self.assertEqual(wb3[0]["render_patch"]["prev_digest"], wb2[0]["plan"]["digest"])
        self.assertEqual((d2["code"], d2["render_patch"]["full"]), ("ok", False))
        self.assertEqual(d2["render_patch"]["prev_digest"], d1["plan"]["digest"])

        # External surface.compile naming the same string as run_b cannot touch run_b's run slot!
        ext = tracker.compile(_doc(999), session_id=run_b)
        self.assertTrue(ext["render_patch"]["full"])
        clock.advance(fb.SLOT_NS_120HZ)
        _, wb4 = tracker.widgets_for({"surface": _doc(103)}, session_id=run_b)
        self.assertEqual(wb4[0]["render_patch"]["prev_digest"], wb3[0]["plan"]["digest"])

    def test_durable_stop_fence_survives_lru_eviction_and_bounds_scheduler_history(self) -> None:
        clock = fb.VirtualClock(start_ns=0)
        tracker = WorkspaceWidgets(max_sessions=2, clock=clock)

        # 1. Stop a run BEFORE it has ever produced a widget -> later widget compile is still fenced!
        self.assertEqual(tracker.stop_run_surfaces("run-stopped-early"), 1)
        _, early_out = tracker.widgets_for({"surface": _doc(1)}, session_id="run-stopped-early")
        self.assertEqual((early_out[0]["code"], early_out[0]["stage"], early_out[0]["detail"]),
                         ("refused", "stop_fence", "STOPPED"))

        # 2. Stop an active run and an active session, then churn LRU past max_sessions=2.
        _, w1 = tracker.widgets_for({"surface": _doc(1)}, session_id="run-evicted")
        self.assertEqual(w1[0]["code"], "ok")
        tracker.stop_run_surfaces("run-evicted")
        s1 = tracker.compile(_doc(1), session_id="ses-evicted")
        self.assertEqual(s1["code"], "ok")
        tracker.stop_session("ses-evicted")

        # Churn 6 other sessions so both stopped entries are guaranteed evicted from the 2-entry LRU.
        for i in range(6):
            clock.advance(fb.SLOT_NS_120HZ)
            self.assertEqual(tracker.compile(_doc(10 + i), session_id=f"churn-{i}")["code"], "ok")
        self.assertEqual(tracker.session_count(), 2)
        self.assertIsNone(tracker.run_slot_stats("run-evicted", 0))
        self.assertIsNone(tracker.session_stats("ses-evicted"))

        # Both stopped surfaces MUST remain fenced even after complete LRU eviction!
        _, evicted_run = tracker.widgets_for({"surface": _doc(2)}, session_id="run-evicted")
        self.assertEqual((evicted_run[0]["code"], evicted_run[0]["detail"]), ("refused", "STOPPED"))
        evicted_ses = tracker.compile(_doc(2), session_id="ses-evicted")
        self.assertEqual((evicted_ses["code"], evicted_ses["detail"]), ("refused", "STOPPED"))
        self.assertFalse(tracker.note_update("ses-evicted"))

        # Explicit resume after LRU eviction opens a strictly newer epoch (> 1) with full repaint.
        resumed = tracker.compile(_doc(3), session_id="ses-evicted", resume=True)
        self.assertEqual(resumed["code"], "ok")
        self.assertTrue(resumed["render_patch"]["full"])
        self.assertGreaterEqual(resumed["frame_budget"]["epoch"], 2)

        # 3. Scheduler history deques stay bounded (<= 64) even after 150 frames!
        for step in range(150):
            clock.advance(fb.SLOT_NS_120HZ)
            self.assertEqual(tracker.compile(_doc(step), session_id="ses-mem")["code"], "ok")
        mem_stats = tracker.session_stats("ses-mem")
        self.assertIsNotNone(mem_stats)
        self.assertEqual(mem_stats["attempts"], 150)
        self.assertLessEqual(len(mem_stats["frame_ops"]), 64)

    def test_workspace_widgets_bounded_lru_and_refusals_do_not_pollute_state(self) -> None:
        tracker = WorkspaceWidgets(max_sessions=3)
        self.assertEqual(MAX_PLAN_SESSIONS, 64)
        s1_first = tracker.compile(_doc(1), session_id="s1")
        tracker.compile(_doc(1), session_id="s2")
        tracker.compile(_doc(1), session_id="s3")
        s1_second = tracker.compile(_doc(2), session_id="s1")
        self.assertFalse(s1_second["render_patch"]["full"])
        self.assertEqual(s1_second["render_patch"]["prev_digest"], s1_first["plan"]["digest"])

        # Adding s4 must evict s2, keeping bound at 3.
        tracker.compile(_doc(1), session_id="s4")
        self.assertEqual(tracker.session_count(), 3)
        self.assertIsNone(tracker.session_stats("s2"))
        self.assertIsNotNone(tracker.session_stats("s1"))

        # Hostile/invalid compiles must refuse without evicting or mutating existing sessions.
        bad_doc = tracker.compile(_doc(3, title="<script>alert(1)</script>"), session_id="s-evil")
        self.assertEqual((bad_doc["code"], bad_doc["stage"]), ("refused", "admission"))
        bad_target = tracker.compile(_doc(3), target="opengl", session_id="s-evil")
        self.assertEqual((bad_target["code"], bad_target["detail"]), ("refused", "UNKNOWN_TARGET"))
        bad_session = tracker.compile(_doc(3), session_id="../escape")
        self.assertEqual((bad_session["code"], bad_session["detail"]), ("refused", "INVALID_SESSION_ID"))
        bad_scroll = tracker.compile(_doc(3), scroll_y=-1, session_id="s1")
        self.assertEqual((bad_scroll["code"], bad_scroll["detail"]), ("refused", "INVALID_ARGUMENT"))
        self.assertEqual(tracker.session_count(), 3)
        self.assertIsNone(tracker.session_stats("s-evil"))

        s1_third = tracker.compile(_doc(3), session_id="s1")
        self.assertFalse(s1_third["render_patch"]["full"])
        self.assertEqual(s1_third["render_patch"]["prev_digest"], s1_second["plan"]["digest"])

    def test_workspace_widgets_concurrent_314t_thread_safety(self) -> None:
        workers = 8
        iters = 25
        tracker = WorkspaceWidgets(max_sessions=16)
        barrier = threading.Barrier(workers)
        errors: list[Exception] = []
        shared_replies: list[dict] = []
        shared_lock = threading.Lock()

        def _worker(tid: int) -> None:
            try:
                barrier.wait(timeout=10)
                own_session = f"worker-{tid}"
                own_prev: str | None = None
                for step in range(iters):
                    own = tracker.compile(_doc(tid * 1000 + step), session_id=own_session)
                    if own["code"] != "ok":
                        raise AssertionError(f"own compile failed: {own}")
                    if step == 0:
                        if not own["render_patch"]["full"]:
                            raise AssertionError("expected initial full patch for own session")
                    else:
                        if own["render_patch"]["full"] or own["render_patch"]["prev_digest"] != own_prev:
                            raise AssertionError(f"broken own digest chain on {own_session}:{step}")
                    own_prev = own["plan"]["digest"]

                    shared = tracker.compile(_doc(tid * 10000 + step), session_id="shared-hot")
                    if shared["code"] != "ok":
                        raise AssertionError(f"shared compile failed: {shared}")
                    with shared_lock:
                        shared_replies.append(shared)
            except Exception as exc:  # noqa: BLE001 - reported in assertion below
                with shared_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        self.assertEqual(errors, [])
        self.assertEqual(len(shared_replies), workers * iters)
        self.assertLessEqual(tracker.session_count(), 16)
        initial_count = sum(1 for r in shared_replies if r["render_patch"]["full"])
        incremental_count = sum(1 for r in shared_replies if not r["render_patch"]["full"])
        self.assertEqual(initial_count, 1)
        self.assertEqual(incremental_count, workers * iters - 1)
        stats = tracker.session_stats("shared-hot")
        self.assertIsNotNone(stats)
        self.assertEqual(stats["attempts"], workers * iters)
        self.assertEqual(stats["patches"], workers * iters)


class LiveLoopbackAndJsPaintTests(unittest.TestCase):
    def _post_json(self, port: int, path: str, body: dict) -> tuple[int, dict]:
        host = f"127.0.0.1:{port}"
        payload = json.dumps(body).encode("utf-8")
        req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Authorization: Bearer {SECRET}\r\n"
            f"Origin: http://{host}\r\n"
            "Sec-Fetch-Site: same-origin\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + payload
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.connect(("127.0.0.1", port))
            sock.settimeout(10.0)
            sock.sendall(req)
            resp = http.client.HTTPResponse(sock, method="POST")
            resp.begin()
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8"))
        finally:
            sock.close()

    def test_loopback_gui_bridge_surface_compile_run_status_coalescing_and_stop_fence(self) -> None:
        hooks = control_hooks.Hooks()
        gui_hooks.register(hooks)
        hooks.freeze()
        daemon = _FakeDaemon()
        client = ControlClient(daemon.transport)
        gui_hooks.bind_page(client, daemon, hooks)

        with LoopbackGUI(client, _door, port=0) as gui:
            port = gui.address[1]

            # 1. surface.compile incremental diff over real LoopbackGUI HTTP.
            st1, c1 = self._post_json(port, "/api/workspace/dispatch", {
                "op": "surface.compile", "params": {"doc": _doc(10), "session_id": "ses-http"},
            })
            st2, c2 = self._post_json(port, "/api/workspace/dispatch", {
                "op": "surface.compile", "params": {"doc": _doc(11), "session_id": "ses-http"},
            })
            self.assertEqual((st1, c1["code"], c1["render_patch"]["full"]), (200, "ok", True))
            self.assertEqual((st2, c2["code"], c2["render_patch"]["full"]), (200, "ok", False))
            self.assertEqual(c2["render_patch"]["reason"], "damage")
            self.assertEqual(c2["render_patch"]["prev_digest"], c1["plan"]["digest"])

            # Bad session_id fails closed with HTTP 400.
            st_bad, bad = self._post_json(port, "/api/workspace/dispatch", {
                "op": "surface.compile", "params": {"doc": _doc(12), "session_id": "../bad"},
            })
            self.assertEqual((st_bad, bad["code"], bad["detail"]), (400, "request_invalid", "session_id"))

            # 2. run.status incremental widget diff + stream-line coalescing + no double-compile clobber.
            _, started = self._post_json(port, "/api/workspace/dispatch", {
                "op": "run.start", "params": {"engine": "codex", "prompt": "stream widgets"},
            })
            run_id = started["run_id"]
            # Empty result text with a surface + streamed fenced text must NOT clobber the surface slot!
            daemon.set_widget_result(run_id, _doc(1), text="")
            daemon.set_stream_lines(run_id, [
                json.dumps({"type": "text", "text": "streamed text"}),
            ])
            _, r1 = self._post_json(port, "/api/workspace/dispatch", {
                "op": "run.status", "params": {"run_id": run_id},
            })
            self.assertTrue(r1["widgets"][0]["render_patch"]["full"])
            self.assertEqual(r1["text"], "streamed text")

            # Incoming stream lines coalesce inside FrameScheduler before poll 2 compiles!
            daemon.set_widget_result(run_id, _doc(2), text="")
            daemon.set_stream_lines(run_id, [
                json.dumps({"type": "text", "text": "streamed text"}),
                json.dumps({"type": "text", "text": " chunk 1"}),
                json.dumps({"type": "text", "text": " chunk 2"}),
                json.dumps({"type": "text", "text": " chunk 3"}),
            ])
            _, r2 = self._post_json(port, "/api/workspace/dispatch", {
                "op": "run.status", "params": {"run_id": run_id},
            })
            self.assertFalse(r2["widgets"][0]["render_patch"]["full"])
            self.assertEqual(r2["widgets"][0]["render_patch"]["reason"], "damage")
            self.assertEqual(r2["widgets"][0]["render_patch"]["prev_digest"], r1["widgets"][0]["plan"]["digest"])
            self.assertGreaterEqual(r2["widgets"][0]["frame_budget"]["coalesced"], 3)

            # 3. Stop engages the stop fence: subsequent compiles for the stopped run are REFUSED ("STOPPED")!
            st_stop, stopped = self._post_json(port, "/api/workspace/stop", {
                "run_id": run_id, "confirm": "explicit",
            })
            self.assertEqual((st_stop, stopped["sent"], stopped["state"]), (200, True, "stopped"))

            daemon.set_widget_result(run_id, _doc(3))
            _, r3 = self._post_json(port, "/api/workspace/dispatch", {
                "op": "run.status", "params": {"run_id": run_id},
            })
            self.assertEqual(
                (r3["widgets"][0]["code"], r3["widgets"][0]["stage"], r3["widgets"][0]["detail"]),
                ("refused", "stop_fence", "STOPPED"),
            )

    def test_render_js_widget_set_reuses_canvas_and_patches_incrementally_in_node(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node runtime unavailable")

        js = workspace_render.RENDER_JS
        self.assertTrue(js.isascii())
        self.assertNotIn("\r", js)
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(forbidden, js)

        tracker = WorkspaceWidgets()
        f1 = tracker.compile(_doc(1), session_id="ses-paint")
        f2 = tracker.compile(_doc(2), session_id="ses-paint")
        f3 = tracker.compile(_doc(2), session_id="ses-paint")

        with tempfile.TemporaryDirectory(prefix="gv8b-paint-") as tmp:
            tmp_dir = Path(tmp)
            render_mod = tmp_dir / "render.mjs"
            render_mod.write_text(js, encoding="ascii", newline="\n")
            driver = tmp_dir / "driver.mjs"
            driver.write_text(
                "\n".join([
                    f"const frames = {json.dumps([f1, f2, f3])};",
                    "class StubNode {",
                    "  constructor(tag) {",
                    "    this.tagName = tag.toUpperCase(); this.attributes = new Map(); this.dataset = {};",
                    "    this.childNodes = []; this.listeners = new Map(); this.className = ''; this.textContent = '';",
                    "    this.width = 300; this.height = 150; this.ops = [];",
                    "    this._ctx = tag === 'canvas' ? {",
                    "      save: () => this.ops.push('save'), restore: () => this.ops.push('restore'),",
                    "      beginPath: () => {}, rect: () => {}, clip: () => {},",
                    "      fillRect: () => this.ops.push('fillRect'), strokeRect: () => this.ops.push('strokeRect'),",
                    "      fillText: () => this.ops.push('fillText'),",
                    "    } : null;",
                    "  }",
                    "  get open() { return this.attributes.has('open'); }",
                    "  set open(v) { if (v) this.attributes.set('open', ''); else this.attributes.delete('open'); }",
                    "  setAttribute(k, v) { this.attributes.set(k, String(v)); }",
                    "  getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }",
                    "  append(...xs) { this.childNodes.push(...xs); }",
                    "  addEventListener(ev, fn) { (this.listeners.get(ev) || (this.listeners.set(ev, []), this.listeners.get(ev))).push(fn); }",
                    "  dispatchToggle() { for (const fn of this.listeners.get('toggle') || []) fn(); }",
                    "  getContext(k) { return k === '2d' ? this._ctx : null; }",
                    "  _walk(out = []) { out.push(this); for (const c of this.childNodes) if (c instanceof StubNode) c._walk(out); return out; }",
                    "  querySelectorAll(s) {",
                    "    const all = this._walk();",
                    "    if (s === 'details.plan[data-widget-slot]') return all.filter((n) => n.tagName === 'DETAILS' && n.className.split(' ').includes('plan') && n.attributes.has('data-widget-slot'));",
                    "    if (s === 'canvas') return all.filter((n) => n.tagName === 'CANVAS');",
                    "    return [];",
                    "  }",
                    "  querySelector(s) { return this.querySelectorAll(s)[0] || null; }",
                    "}",
                    "globalThis.Node = StubNode;",
                    "globalThis.document = { createElement: (t) => new StubNode(t), createTextNode: (t) => String(t), getElementById: () => null };",
                    f"const mod = await import({json.dumps(render_mod.as_uri())});",
                    "// Simulate real production widgetSet(compiled, prevSet) across 3 live polls.",
                    "const set1 = mod.widgetSet([frames[0]], null);",
                    "const det1 = set1.querySelector('details.plan[data-widget-slot]');",
                    "const cv1 = set1.querySelector('canvas');",
                    "det1.open = true; det1.dispatchToggle();",
                    "const ops1 = cv1.ops.filter((o) => o === 'fillRect' || o === 'strokeRect' || o === 'fillText').length;",
                    "const mode1 = cv1.dataset.paintMode;",
                    "cv1.ops.length = 0;",
                    "const set2 = mod.widgetSet([frames[1]], set1);",
                    "const cv2 = set2.querySelector('canvas');",
                    "const ops2 = cv2.ops.filter((o) => o === 'fillRect' || o === 'strokeRect' || o === 'fillText').length;",
                    "const mode2 = cv2.dataset.paintMode;",
                    "cv2.ops.length = 0;",
                    "const set3 = mod.widgetSet([frames[2]], set2);",
                    "const cv3 = set3.querySelector('canvas');",
                    "const ops3 = cv3.ops.filter((o) => o === 'fillRect' || o === 'strokeRect' || o === 'fillText').length;",
                    "const mode3 = cv3.dataset.paintMode;",
                    "// Fallback checks: fresh canvas & malformed region.",
                    "const fresh = new StubNode('canvas');",
                    "const rFresh = mod.paintPlan(frames[1].plan, fresh, frames[1].render_patch);",
                    "const badPatch = { ...frames[1].render_patch, regions: [[0, 0, -5, 10]] };",
                    "const rBad = mod.paintPlan(frames[1].plan, cv3, badPatch);",
                    "process.stdout.write(JSON.stringify({",
                    "  sameCanvas2: cv2 === cv1, sameCanvas3: cv3 === cv1,",
                    "  mode1, ops1, mode2, ops2, mode3, ops3, rFresh, rBad, digest: cv3.dataset.planDigest,",
                    "}));",
                    "",
                ]),
                encoding="ascii",
                newline="\n",
            )
            done = subprocess.run([node, str(driver)], capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(done.returncode, 0, done.stderr)
            out = json.loads(done.stdout)

        self.assertTrue(out["sameCanvas2"])
        self.assertTrue(out["sameCanvas3"])
        self.assertEqual(out["mode1"], "full")
        self.assertEqual(out["mode2"], "patch")
        self.assertGreater(out["ops2"], 0)
        self.assertLess(out["ops2"], out["ops1"])
        self.assertEqual((out["mode3"], out["ops3"]), ("noop", 0))
        self.assertEqual(out["rFresh"]["mode"], "full")
        self.assertEqual(out["rBad"]["mode"], "full")
        self.assertEqual(out["digest"], f2["plan"]["digest"])

    def test_npm_test_ui_ci_and_standalone_runner_emit_fps_and_fail_closed(self) -> None:
        node = shutil.which("node")
        npm = shutil.which("npm")
        if not node or not npm:
            self.skipTest("node/npm runtime unavailable")

        # 1. Literal repo-root `npm run test:ui -- --ci` emits FPS metrics line before exact summary line.
        npm_run = subprocess.run(
            [npm, "run", "test:ui", "--", "--ci"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(npm_run.returncode, 0, npm_run.stdout + npm_run.stderr)
        lines = _json_lines(npm_run.stdout)
        self.assertGreaterEqual(len(lines), 2, npm_run.stdout)
        fps_line, summary_line = lines[-2], lines[-1]
        self.assertEqual(fps_line["probe"], "interactive_agent_human_surface")
        self.assertEqual(fps_line["metric"], "fps")
        self.assertEqual(fps_line["value"], fps_line["fps"])
        self.assertGreaterEqual(fps_line["fps"], 120.0)
        self.assertGreaterEqual(fps_line["frame_p99_ms"], 0.0)
        self.assertEqual(fps_line["limit"], 120)
        self.assertEqual(fps_line["fps_limit"], 120)
        self.assertEqual(fps_line["unit"], "hz")
        self.assertEqual(fps_line["fps_unit"], "hz")
        self.assertGreaterEqual(fps_line["frames"], 120)
        if fps_line.get("surface_mode") == "real_browser_cdp":
            self.assertGreaterEqual(fps_line["reused_dom_nodes"], fps_line["frames"])
            self.assertGreaterEqual(fps_line["tail_append_frames"], fps_line["frames"] // 2)
            self.assertGreaterEqual(fps_line["canvas_patch_frames"], fps_line["frames"] - 1)
        else:
            self.assertEqual(fps_line.get("surface_mode"), "live_loopback_http")
            self.assertEqual(fps_line["reused_dom_nodes"], 0)
            self.assertEqual(fps_line["tail_append_frames"], 0)
            self.assertEqual(fps_line["canvas_patch_frames"], 0)
            self.assertGreaterEqual(fps_line.get("http_patch_frames", 0), fps_line["frames"])
        self.assertTrue(fps_line["passed"])
        self.assertEqual(summary_line, {
            "probe": "interactive_agent_human_surface",
            "mode": "ci",
            "e2e_checked": 4,
            "js_suites": 12,
            "passed": True,
        })

        # 2. Verify fail-closed enforcement (< 120 Hz, forged passed=true, passed=false with high fps, missing probe).
        run_test_ui = (REPO_ROOT / "desktop" / "tests" / "run_test_ui.mjs").as_uri()
        root_runner = (REPO_ROOT / "tools" / "run_root_test_ui.mjs").as_uri()
        driver_script = "\n".join([
            f"import * as desk from {json.dumps(run_test_ui)};",
            f"import * as root from {json.dumps(root_runner)};",
            "const low = () => ({",
            "  probe: 'interactive_agent_human_surface', metric: 'fps', value: 95.5, fps: 95.5,",
            "  frame_p99_ms: 10.47, limit: 120, fps_limit: 120, unit: 'hz', fps_unit: 'hz',",
            "  frames: 180, passed: false,",
            "});",
            "const forgedTrue = () => ({ ...low(), passed: true });",
            "const failedHigh = () => ({ ...low(), value: 240.0, fps: 240.0, passed: false });",
            "const deskLow = desk.runOfflineMode(['--ci'], { quiet: true, stdio: 'pipe', measureFps: low });",
            "const deskForged = desk.runOfflineMode(['--ci'], { quiet: true, stdio: 'pipe', measureFps: forgedTrue });",
            "const deskFailedHigh = desk.runOfflineMode(['--ci'], { quiet: true, stdio: 'pipe', measureFps: failedHigh });",
            "const deskMissing = desk.runOfflineMode(['--ci'], { quiet: true, stdio: 'pipe', fpsScript: '/no/such/fps.mjs' });",
            "const makeStream = () => { let buf = ''; return { write(s) { buf += s; }, text: () => buf }; };",
            "const sOk = makeStream(); const eOk = makeStream();",
            f"const rootOkRc = root.runOfflineCi({json.dumps(str(REPO_ROOT))}, sOk, eOk);",
            "const sLow = makeStream(); const eLow = makeStream();",
            f"const rootLowRc = root.runOfflineCi({json.dumps(str(REPO_ROOT))}, sLow, eLow, {{ measureFps: low }});",
            "const sForged = makeStream(); const eForged = makeStream();",
            f"const rootForgedRc = root.runOfflineCi({json.dumps(str(REPO_ROOT))}, sForged, eForged, {{ measureFps: forgedTrue }});",
            "const sFailedHigh = makeStream(); const eFailedHigh = makeStream();",
            f"const rootFailedHighRc = root.runOfflineCi({json.dumps(str(REPO_ROOT))}, sFailedHigh, eFailedHigh, {{ measureFps: failedHigh }});",
            "process.stdout.write(JSON.stringify({",
            "  deskLow, deskForged, deskFailedHigh, deskMissing,",
            "  rootOkRc, rootOkOut: sOk.text(),",
            "  rootLowRc, rootLowOut: sLow.text(),",
            "  rootForgedRc, rootForgedOut: sForged.text(),",
            "  rootFailedHighRc, rootFailedHighOut: sFailedHigh.text(),",
            "}));",
        ])
        done = subprocess.run(
            [node, "--input-type=module", "-e", driver_script],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        res = json.loads(done.stdout)

        self.assertEqual(res["deskLow"]["exitCode"], 1)
        self.assertFalse(res["deskLow"]["report"]["passed"])
        self.assertEqual(res["deskLow"]["report"]["reason"], "fps_below_budget")

        self.assertEqual(res["deskForged"]["exitCode"], 1)
        self.assertFalse(res["deskForged"]["report"]["passed"])
        self.assertFalse(res["deskForged"]["fps"]["passed"])

        self.assertEqual(res["deskFailedHigh"]["exitCode"], 1)
        self.assertFalse(res["deskFailedHigh"]["report"]["passed"])
        self.assertEqual(res["deskFailedHigh"]["report"]["reason"], "fps_probe_failed")

        self.assertEqual(res["deskMissing"]["exitCode"], 1)
        self.assertFalse(res["deskMissing"]["report"]["passed"])
        self.assertEqual(res["deskMissing"]["report"]["reason"], "fps_probe_missing")

        # Standalone fallback runOfflineCi passes and emits FPS line before exact summary line.
        self.assertEqual(res["rootOkRc"], 0)
        root_ok_lines = _json_lines(res["rootOkOut"])
        self.assertEqual(len(root_ok_lines), 2)
        self.assertGreaterEqual(root_ok_lines[0]["fps"], 120.0)
        self.assertTrue(root_ok_lines[0]["passed"])
        self.assertEqual(root_ok_lines[1], {
            "probe": "interactive_agent_human_surface",
            "mode": "ci",
            "e2e_checked": 4,
            "js_suites": 12,
            "passed": True,
        })

        # Standalone fallback fails closed on low FPS, forged passed=true, and high-fps passed=false.
        self.assertEqual(res["rootLowRc"], 1)
        root_low_lines = _json_lines(res["rootLowOut"])
        self.assertFalse(root_low_lines[0]["passed"])
        self.assertFalse(root_low_lines[1]["passed"])
        self.assertEqual(root_low_lines[1]["failures"][0]["reason"], "fps_below_budget")

        self.assertEqual(res["rootForgedRc"], 1)
        root_forged_lines = _json_lines(res["rootForgedOut"])
        self.assertFalse(root_forged_lines[0]["passed"])
        self.assertFalse(root_forged_lines[1]["passed"])

        self.assertEqual(res["rootFailedHighRc"], 1)
        root_fh_lines = _json_lines(res["rootFailedHighOut"])
        self.assertFalse(root_fh_lines[0]["passed"])
        self.assertFalse(root_fh_lines[1]["passed"])
        self.assertEqual(root_fh_lines[1]["failures"][0]["reason"], "fps_probe_failed")


if __name__ == "__main__":
    unittest.main()
