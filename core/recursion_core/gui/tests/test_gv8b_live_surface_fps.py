"""GV-8b verification: live LoopbackGUI bridge, Node widgetSet/paintPlan, and 120 Hz FPS gate."""

from __future__ import annotations

import hmac
import http.client
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
_CORE_ROOT = str(REPO_ROOT / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.control import hooks as control_hooks
from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.events import db as events_db
from recursion_core.gui import hooks as gui_hooks
from recursion_core.gui import workspace_render
from recursion_core.gui.client import ControlClient
from recursion_core.gui.workspace_widgets import WorkspaceWidgets

SECRET = "gv8b-live-surface-token"


def _expected_js_suites() -> int:
    js_dir = REPO_ROOT / "desktop" / "tests" / "js"
    return sum(1 for p in js_dir.glob("check_*.mjs") if p.is_file())


def _ui_child_env(*, allow_wal_stub: bool = False) -> tuple[dict[str, str], bool]:
    env = dict(os.environ)
    env["PYTHON"] = sys.executable
    env.pop("RECURSION_ALLOW_SQLITE_WAL_STUB", None)
    native_sqlite = ".".join(str(part) for part in sqlite3.sqlite_version_info)
    needs_wal_stub = (
        events_db.sqlite_wal_refusal() is not None
        or events_db.sqlite_wal_affected(native_sqlite)
    )
    if allow_wal_stub and needs_wal_stub:
        env["RECURSION_ALLOW_SQLITE_WAL_STUB"] = "1"
    return env, needs_wal_stub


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

        strict_env, needs_wal_stub = _ui_child_env(allow_wal_stub=False)
        run_env, _ = _ui_child_env(allow_wal_stub=True)
        measure_script = REPO_ROOT / "desktop" / "tests" / "measure_surface_fps.mjs"
        if needs_wal_stub:
            # Default invocation on legacy WAL-bug SQLite MUST fail closed without silent stubbing.
            probe_strict = subprocess.run(
                [node, str(measure_script)],
                cwd=str(REPO_ROOT),
                env=strict_env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertNotEqual(probe_strict.returncode, 0, probe_strict.stdout + probe_strict.stderr)
            probe_lines = _json_lines(probe_strict.stdout)
            self.assertTrue(probe_lines, probe_strict.stdout + probe_strict.stderr)
            self.assertIs(probe_lines[-1]["passed"], False)
            self.assertIs(probe_lines[-1]["sqlite_stubbed"], False)
            self.assertEqual(probe_lines[-1]["reason"], "store_sqlite_wal_bug")

            npm_strict = subprocess.run(
                [npm, "run", "test:ui", "--", "--ci"],
                cwd=str(REPO_ROOT),
                env=strict_env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertNotEqual(npm_strict.returncode, 0, npm_strict.stdout + npm_strict.stderr)
            strict_lines = _json_lines(npm_strict.stdout)
            self.assertGreaterEqual(len(strict_lines), 2, npm_strict.stdout)
            self.assertIs(strict_lines[-2]["passed"], False)
            self.assertFalse(strict_lines[-2].get("sqlite_stubbed", False))
            self.assertEqual(strict_lines[-2]["reason"], "store_sqlite_wal_bug")
            self.assertIs(strict_lines[-1]["passed"], False)
            self.assertEqual(strict_lines[-1]["reason"], "store_sqlite_wal_bug")

            req_browser_stub = subprocess.run(
                [node, str(measure_script), "--require-browser"],
                cwd=str(REPO_ROOT),
                env=run_env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertNotEqual(req_browser_stub.returncode, 0, req_browser_stub.stdout + req_browser_stub.stderr)
            req_lines = _json_lines(req_browser_stub.stdout)
            self.assertTrue(req_lines, req_browser_stub.stdout + req_browser_stub.stderr)
            self.assertIs(req_lines[-1]["passed"], False)
            self.assertIs(req_lines[-1]["sqlite_stubbed"], False)

        # 1. Literal repo-root `npm run test:ui -- --ci` emits FPS metrics line before exact summary line.
        npm_run = subprocess.run(
            [npm, "run", "test:ui", "--", "--ci"],
            cwd=str(REPO_ROOT),
            env=run_env,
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
        self.assertIs(fps_line["sqlite_stubbed"], needs_wal_stub)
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
        expected_js = _expected_js_suites()
        self.assertGreaterEqual(expected_js, 12)
        expected_npm_summary = {
            "probe": "interactive_agent_human_surface",
            "mode": "ci",
            "e2e_checked": 4,
            "js_suites": expected_js,
            "passed": True,
        }
        if needs_wal_stub:
            expected_npm_summary["sqlite_stubbed"] = True
        self.assertEqual(summary_line, expected_npm_summary)

        # 2. Verify fail-closed enforcement (< 120 Hz, forged passed=true, passed=false with high fps, stubbed without opt-in, missing probe).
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
            "const stubbedHigh = () => ({ ...low(), value: 240.0, fps: 240.0, passed: true, sqlite_stubbed: true });",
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
            "const prevStub = process.env.RECURSION_ALLOW_SQLITE_WAL_STUB;",
            "delete process.env.RECURSION_ALLOW_SQLITE_WAL_STUB;",
            "const sStubRefused = makeStream(); const eStubRefused = makeStream();",
            f"const rootStubRefusedRc = root.runOfflineCi({json.dumps(str(REPO_ROOT))}, sStubRefused, eStubRefused, {{ measureFps: stubbedHigh }});",
            "if (prevStub !== undefined) process.env.RECURSION_ALLOW_SQLITE_WAL_STUB = prevStub;",
            "process.stdout.write(JSON.stringify({",
            "  deskLow, deskForged, deskFailedHigh, deskMissing,",
            "  rootOkRc, rootOkOut: sOk.text(),",
            "  rootLowRc, rootLowOut: sLow.text(),",
            "  rootForgedRc, rootForgedOut: sForged.text(),",
            "  rootFailedHighRc, rootFailedHighOut: sFailedHigh.text(),",
            "  rootStubRefusedRc, rootStubRefusedOut: sStubRefused.text(),",
            "}));",
        ])
        done = subprocess.run(
            [node, "--input-type=module", "-e", driver_script],
            cwd=str(REPO_ROOT),
            env=run_env,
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
        self.assertIs(root_ok_lines[0]["sqlite_stubbed"], needs_wal_stub)
        expected_root_summary = {
            "probe": "interactive_agent_human_surface",
            "mode": "ci",
            "e2e_checked": 4,
            "js_suites": expected_js,
            "passed": True,
        }
        if needs_wal_stub:
            expected_root_summary["sqlite_stubbed"] = True
        self.assertEqual(root_ok_lines[1], expected_root_summary)

        # Standalone fallback fails closed on low FPS, forged passed=true, high-fps passed=false, and unopted stub.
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

        self.assertEqual(res["rootStubRefusedRc"], 1)
        root_stub_lines = _json_lines(res["rootStubRefusedOut"])
        self.assertIs(root_stub_lines[0]["passed"], False)
        self.assertEqual(root_stub_lines[0]["reason"], "fps_probe_sqlite_stubbed")
        self.assertIs(root_stub_lines[1]["passed"], False)
        self.assertIs(root_stub_lines[1]["sqlite_stubbed"], True)
        self.assertEqual(root_stub_lines[1]["failures"][0]["reason"], "fps_probe_sqlite_stubbed")


if __name__ == "__main__":
    unittest.main()
