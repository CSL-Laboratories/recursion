"""GV-7 executable probe: interactive UI surface, package.json test:ui, and 120 Hz fps bound."""

from __future__ import annotations

import hmac
import http.client
import json
import math
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CORE_ROOT = str(_REPO_ROOT / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.control import hooks as control_hooks
from recursion_core.daemon import evidence_ui_harness
from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.gui import hooks as gui_hooks
from recursion_core.gui import surface_render_plan as srp
from recursion_core.gui import workspace_render
from recursion_core.gui.client import ControlClient
from recursion_core.gui.workspace import CSP_PAGE
from recursion_core.tui import frame_budget as fb

_SECRET = "gv7-ui-surface-token"


def _s1_widget_doc(step: int) -> dict:
    target = {"width": 44, "height": 44}
    return {
        "version": "s1.widgets/1",
        "scope": "#workspace",
        "theme": {
            "background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959",
            "ui": "#767676", "large_pt": 18, "large_bold": False,
        },
        "widgets": [
            {
                "type": "ComparisonTable", "id": "metrics", "title": "Live metrics", "live": "off",
                "columns": [
                    {"id": "metric", "label": "Metric", "kind": "text", "action_id": "sort_m", "target": target},
                    {"id": "val", "label": "Value", "kind": "number", "action_id": "sort_v", "target": target},
                ],
                "sort_key": "val", "direction": "asc",
                "rows": [
                    {"id": "r1", "cells": ["Frame", step], "provenance": "https://example.org/frame"},
                ],
            },
            {
                "type": "DiffAndFormCard", "id": "change", "title": "Delta", "live": "polite",
                "added_lines": 2, "removed_lines": 1, "reversibility": "reversible", "controls": [],
                "actions": [{"type": "ActionButton", "label": "Apply", "action_id": "apply", "target": target}],
            },
        ],
    }


class _MiniGuiDaemon:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.runs: dict[str, dict] = {}

    def transport(self, method: str, path: str, body: bytes | None):
        if (method, path) == ("GET", "/v1/routes"):
            return 200, json.dumps({"routes": []}).encode("utf-8")
        if (method, path) == ("POST", "/v1/runs/stop"):
            run_id = json.loads(body or b"{}").get("run_id", "")
            return 200, json.dumps({"code": "pending", "run_id": run_id, "state": "pending"}).encode("utf-8")
        return 404, b'{"error":"not_found"}'

    def call(self, method: str, params: dict | None = None) -> dict:
        with self._lock:
            if method == "run.list":
                return {"code": "ok", "runs": list(self.runs.values())}
            return {"code": "method_unknown", "detail": method}


def _door(env: dict) -> bool:
    offered = env.get("HTTP_AUTHORIZATION")
    return type(offered) is str and hmac.compare_digest(offered.encode("ascii"), f"Bearer {_SECRET}".encode("ascii"))


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(p * len(sorted_vals)) - 1))
    return sorted_vals[idx]


class InteractiveSurfaceProbe(unittest.TestCase):
    def test_desktop_e2e_package_json_exposes_test_ui_and_ascii_lf(self) -> None:
        pkg_path = _REPO_ROOT / "desktop" / "tests" / "e2e" / "package.json"
        raw = pkg_path.read_bytes()
        self.assertTrue(all(b < 128 for b in raw))
        self.assertNotIn(b"\r", raw)
        pkg = json.loads(raw.decode("ascii"))
        self.assertIn("check", pkg["scripts"])
        self.assertIn("test:ui", pkg["scripts"])
        self.assertIn("run_test_ui.mjs", pkg["scripts"]["test:ui"])

        entry_path = _REPO_ROOT / "desktop" / "tests" / "run_test_ui.mjs"
        self.assertTrue(entry_path.is_file())
        entry_raw = entry_path.read_bytes()
        self.assertTrue(all(b < 128 for b in entry_raw))

        node = shutil.which("node")
        if node:
            e2e_dir = pkg_path.parent
            for script in (
                entry_path,
                e2e_dir / "run_ui_e2e.mjs",
                e2e_dir / "check_e2e_gui.mjs",
                e2e_dir / "check_e2e_desktop.mjs",
                e2e_dir / "check_e2e_a11y.mjs",
            ):
                done = subprocess.run([node, "--check", str(script)], capture_output=True, text=True, timeout=30)
                self.assertEqual(done.returncode, 0, done.stderr)

    def test_test_ui_browser_result_evaluator_fails_closed(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node runtime unavailable")

        entry_path = _REPO_ROOT / "desktop" / "tests" / "run_test_ui.mjs"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            stub_runner = tmp_dir / "stub_runner.mjs"
            stub_runner.write_text(
                "\n".join([
                    'import { appendFileSync, mkdirSync } from "node:fs";',
                    'import { dirname } from "node:path";',
                    "const argv = process.argv.slice(2);",
                    "const val = (flag) => { const i = argv.lastIndexOf(flag); return i >= 0 ? argv[i + 1] : null; };",
                    "const results = val('--results');",
                    "const outDir = val('--out');",
                    "const exitCode = Number(process.env.STUB_EXIT || '0');",
                    "const payload = process.env.STUB_PAYLOAD || '';",
                    "if (outDir) mkdirSync(outDir, { recursive: true });",
                    "if (results && process.env.STUB_TOUCH_EMPTY === '1') {",
                    "  mkdirSync(dirname(results), { recursive: true });",
                    "  appendFileSync(results, '');",
                    "}",
                    "if (results && payload) {",
                    "  mkdirSync(dirname(results), { recursive: true });",
                    "  appendFileSync(results, payload);",
                    "}",
                    "process.exit(exitCode);",
                    "",
                ]),
                encoding="ascii",
                newline="\n",
            )

            driver = tmp_dir / "driver.mjs"
            driver.write_text(
                "\n".join([
                    'import { readFileSync, writeFileSync } from "node:fs";',
                    'import { join } from "node:path";',
                    'import { pathToFileURL } from "node:url";',
                    "const mod = await import(pathToFileURL(process.env.ENTRY_PATH).href);",
                    "const runner = process.env.STUB_RUNNER;",
                    "const root = process.env.TMP_ROOT;",
                    "const zeroCounters = Object.fromEntries(",
                    "  ['console_errors','page_errors','unhandled_rejections','csp_violations',",
                    "   'd48_blocked_requests','axe_critical_serious'].map((k) => [k, 0])",
                    ");",
                    "const makePass = (engines, overrides = {}, extraCounters = {}, latency = null) => {",
                    "  const lines = [];",
                    "  for (const engine of engines) {",
                    "    for (const id of mod.EXPECTED_CHECKS) {",
                    "      const ov = overrides[`${engine}:${id}`] || {};",
                    "      lines.push(JSON.stringify({ id, engine, verdict: ov.verdict || 'PASS', word: ov.word || 'ok', ms: 1 }));",
                    "    }",
                    "    lines.push(JSON.stringify({ engine, counters: { ...zeroCounters, ...(extraCounters[engine] || {}) } }));",
                    "    if (latency) lines.push(JSON.stringify({ engine, latency }));",
                    "  }",
                    "  return lines.join('\\n') + '\\n';",
                    "};",
                    "const invoke = (args, envExtra = {}, opts = {}) => {",
                    "  const prev = {};",
                    "  for (const k of ['STUB_EXIT', 'STUB_PAYLOAD', 'STUB_TOUCH_EMPTY']) {",
                    "    prev[k] = process.env[k];",
                    "    if (envExtra[k] === undefined) delete process.env[k];",
                    "    else process.env[k] = envExtra[k];",
                    "  }",
                    "  try { return mod.runBrowserMode(args, { runner, cwd: root, quiet: true, stdio: 'pipe', ...opts }); }",
                    "  finally {",
                    "    for (const k of ['STUB_EXIT', 'STUB_PAYLOAD', 'STUB_TOUCH_EMPTY']) {",
                    "      if (prev[k] === undefined) delete process.env[k]; else process.env[k] = prev[k];",
                    "    }",
                    "  }",
                    "};",
                    "const cases = { ui_platform_caps: mod.UI_PLATFORM_CAPS };",
                    "const win32GuiNa = Object.fromEntries(",
                    "  Array.from({ length: 8 }, (_, idx) => [`chromium:U1.${idx + 1}`, { verdict: 'NOT_APPLICABLE', word: 'no_device_door_on_win32' }])",
                    ");",
                    "cases.all_pass = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o1'), '--results', join(root, 'o1', 'r.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium']) }",
                    ");",
                    "cases.equals_pass = invoke(",
                    "  [`--python=py`, `--out=${join(root, 'o2')}`, `--results=${join(root, 'o2', 'r.jsonl')}`, '--browsers=chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium']) }",
                    ");",
                    "cases.fail_record = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o3'), '--results', join(root, 'o3', 'r.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium'], { 'chromium:U2.1': { verdict: 'FAIL', word: 'desktop_inert_boot_failed' } }) }",
                    ");",
                    "cases.not_run_record = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o4'), '--results', join(root, 'o4', 'r.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium'], { 'chromium:U2.2': { verdict: 'NOT_RUN', word: 'browser_absent' } }) }",
                    ");",
                    "cases.win32_pinned_na_pass = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o4a'), '--results', join(root, 'o4a', 'r.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium'], win32GuiNa) },",
                    "  { platform: 'win32' }",
                    ");",
                    "cases.linux_same_na_fails = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o4b'), '--results', join(root, 'o4b', 'r.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium'], win32GuiNa) },",
                    "  { platform: 'linux' }",
                    ");",
                    "cases.win32_wrong_word_na_fails = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o4c'), '--results', join(root, 'o4c', 'r.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium'], { 'chromium:U1.1': { verdict: 'NOT_APPLICABLE', word: 'wrong_reason' } }) },",
                    "  { platform: 'win32' }",
                    ");",
                    "cases.win32_unpinned_id_na_fails = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o4d'), '--results', join(root, 'o4d', 'r.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium'], { 'chromium:U2.1': { verdict: 'NOT_APPLICABLE', word: 'no_device_door_on_win32' } }) },",
                    "  { platform: 'win32' }",
                    ");",
                    "cases.missing_file = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o5'), '--results', join(root, 'o5', 'missing.jsonl'), '--browsers', 'chromium']",
                    ");",
                    "cases.empty_file = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o6'), '--results', join(root, 'o6', 'empty.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_TOUCH_EMPTY: '1' }",
                    ");",
                    "const stalePath = join(root, 'stale.jsonl');",
                    "const staleOriginal = makePass(['chromium']);",
                    "writeFileSync(stalePath, staleOriginal, 'utf8');",
                    "cases.stale_no_new_lines = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o7'), '--results', stalePath, '--browsers', 'chromium']",
                    ");",
                    "cases.stale_preserved = readFileSync(stalePath, 'utf8') === staleOriginal;",
                    "const priorFailPath = join(root, 'prior_fail.jsonl');",
                    "const priorFail = JSON.stringify({ id: 'U2.1', engine: 'chromium', verdict: 'FAIL', word: 'old', ms: 1 }) + '\\n';",
                    "writeFileSync(priorFailPath, priorFail, 'utf8');",
                    "cases.append_pass_after_prior_fail = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o8'), '--results', priorFailPath, '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium']) }",
                    ");",
                    "cases.prior_fail_kept = readFileSync(priorFailPath, 'utf8').startsWith(priorFail);",
                    "cases.malformed_json = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o9'), '--results', join(root, 'o9', 'bad.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: '{broken-json\\n' }",
                    ");",
                    "cases.partial_checks = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o10'), '--results', join(root, 'o10', 'part.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: JSON.stringify({ id: 'U1.1', engine: 'chromium', verdict: 'PASS', word: 'ok', ms: 1 }) + '\\n' }",
                    ");",
                    "cases.nonzero_counter = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o11'), '--results', join(root, 'o11', 'cnt.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium'], {}, { chromium: { console_errors: 1 } }) }",
                    ");",
                    "cases.ga_latency_fail = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o12'), '--results', join(root, 'o12', 'lat.jsonl'), '--browsers', 'chromium', '--gate=ga'],",
                    "  { STUB_PAYLOAD: makePass(['chromium'], {}, {}, { desktop_stop_confirm_p95: 80 }) }",
                    ");",
                    "cases.injected_results_pass = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o13'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: makePass(['chromium']) }",
                    ");",
                    "cases.runner_exit_3 = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o14'), '--results', join(root, 'o14', 'r.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_EXIT: '3' }",
                    ");",
                    "cases.hybrid_record = invoke(",
                    "  ['--python', 'py', '--out', join(root, 'o15'), '--results', join(root, 'o15', 'h.jsonl'), '--browsers', 'chromium'],",
                    "  { STUB_PAYLOAD: JSON.stringify({ id: 'U1.1', engine: 'chromium', verdict: 'PASS', counters: zeroCounters }) + '\\n' }",
                    ");",
                    "process.stdout.write(JSON.stringify(cases));",
                    "",
                ]),
                encoding="ascii",
                newline="\n",
            )

            env = {
                **os.environ,
                "ENTRY_PATH": str(entry_path),
                "STUB_RUNNER": str(stub_runner),
                "TMP_ROOT": str(tmp_dir),
            }
            done = subprocess.run([node, str(driver)], capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(done.returncode, 0, done.stderr)
            out = json.loads(done.stdout)

        self.assertEqual(out["all_pass"]["exitCode"], 0, out["all_pass"])
        self.assertTrue(out["all_pass"]["report"]["passed"])
        self.assertEqual(out["all_pass"]["report"]["checks_passed"], 26)
        self.assertFalse(out["all_pass"]["normalized"]["injectedResults"])

        self.assertEqual(out["equals_pass"]["exitCode"], 0, out["equals_pass"])
        self.assertEqual(out["equals_pass"]["normalized"]["forwarded"].count("--results"), 1)
        self.assertFalse(out["equals_pass"]["normalized"]["injectedResults"])

        self.assertEqual(out["fail_record"]["exitCode"], 1)
        self.assertEqual(out["fail_record"]["report"]["reason"], "check_not_passed")

        self.assertEqual(out["not_run_record"]["exitCode"], 1)
        self.assertEqual(out["not_run_record"]["report"]["reason"], "check_not_passed")

        expected_caps = {
            f"{check_id}:{plat}": word
            for (check_id, plat), word in evidence_ui_harness.UI_PLATFORM_CAPS.items()
        }
        self.assertEqual(out["ui_platform_caps"], expected_caps)

        self.assertEqual(out["win32_pinned_na_pass"]["exitCode"], 0, out["win32_pinned_na_pass"])
        self.assertTrue(out["win32_pinned_na_pass"]["report"]["passed"])
        self.assertEqual(out["win32_pinned_na_pass"]["report"]["checks_passed"], 18)
        self.assertEqual(out["win32_pinned_na_pass"]["report"]["checks_not_applicable"], 8)
        self.assertEqual(out["win32_pinned_na_pass"]["report"]["expected_checks"], 26)

        self.assertEqual(out["linux_same_na_fails"]["exitCode"], 1)
        self.assertEqual(out["linux_same_na_fails"]["report"]["reason"], "check_not_passed")

        self.assertEqual(out["win32_wrong_word_na_fails"]["exitCode"], 1)
        self.assertEqual(out["win32_wrong_word_na_fails"]["report"]["reason"], "check_not_passed")

        self.assertEqual(out["win32_unpinned_id_na_fails"]["exitCode"], 1)
        self.assertEqual(out["win32_unpinned_id_na_fails"]["report"]["reason"], "check_not_passed")

        self.assertEqual(out["missing_file"]["exitCode"], 1)
        self.assertEqual(out["missing_file"]["report"]["reason"], "missing_results_file")

        self.assertEqual(out["empty_file"]["exitCode"], 1)
        self.assertEqual(out["empty_file"]["report"]["reason"], "empty_results")

        self.assertEqual(out["stale_no_new_lines"]["exitCode"], 1)
        self.assertEqual(out["stale_no_new_lines"]["report"]["reason"], "empty_results")
        self.assertTrue(out["stale_preserved"])

        self.assertEqual(out["append_pass_after_prior_fail"]["exitCode"], 0)
        self.assertTrue(out["prior_fail_kept"])

        self.assertEqual(out["malformed_json"]["exitCode"], 1)
        self.assertEqual(out["malformed_json"]["report"]["reason"], "malformed_json")

        self.assertEqual(out["partial_checks"]["exitCode"], 1)
        self.assertEqual(out["partial_checks"]["report"]["reason"], "missing_expected_checks")

        self.assertEqual(out["nonzero_counter"]["exitCode"], 1)
        self.assertEqual(out["nonzero_counter"]["report"]["reason"], "nonzero_runtime_counter")

        self.assertEqual(out["ga_latency_fail"]["exitCode"], 1)
        self.assertEqual(out["ga_latency_fail"]["report"]["reason"], "ga_latency_budget_exceeded")

        self.assertEqual(out["injected_results_pass"]["exitCode"], 0)
        self.assertTrue(out["injected_results_pass"]["normalized"]["injectedResults"])
        self.assertEqual(out["injected_results_pass"]["normalized"]["forwarded"].count("--results"), 1)

        self.assertEqual(out["runner_exit_3"]["exitCode"], 3)
        self.assertEqual(out["runner_exit_3"]["report"]["reason"], "runner_nonzero_exit")

        self.assertEqual(out["hybrid_record"]["exitCode"], 1)
        self.assertEqual(out["hybrid_record"]["report"]["reason"], "unexpected_record")

    def test_workspace_render_and_loopback_gui_strict_csp(self) -> None:
        js = workspace_render.RENDER_JS
        self.assertTrue(js.isascii())
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(sink, js)

        hooks = control_hooks.Hooks()
        gui_hooks.register(hooks)
        hooks.freeze()
        daemon = _MiniGuiDaemon()
        client = ControlClient(daemon.transport)
        gui_hooks.bind_page(client, daemon, hooks)

        with LoopbackGUI(client, _door, port=0) as gui:
            port = gui.address[1]
            host = f"127.0.0.1:{port}"
            origin = f"http://{host}"

            def _req(method: str, path: str, body: dict | None = None, extra_headers: dict | None = None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
                    hdrs = {"Host": host, "Authorization": f"Bearer {_SECRET}"}
                    if method == "POST":
                        hdrs.update({"Origin": origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"})
                    if extra_headers:
                        hdrs.update(extra_headers)
                    data = b"" if body is None else json.dumps(body).encode("utf-8")
                    if method == "POST":
                        hdrs["Content-Length"] = str(len(data))
                    for k, v in hdrs.items():
                        conn.putheader(k, v)
                    conn.endheaders(data if method == "POST" else None)
                    resp = conn.getresponse()
                    return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
                finally:
                    conn.close()

            status, headers, _html = _req("GET", "/workspace", extra_headers={"Sec-Fetch-Site": "none"})
            self.assertEqual(status, 200)
            self.assertEqual(headers["content-security-policy"], CSP_PAGE)

            js_status, js_headers, js_body = _req(
                "GET", "/workspace/app.js", extra_headers={"Origin": origin, "Sec-Fetch-Site": "same-origin"},
            )
            self.assertEqual(js_status, 200)
            self.assertIn("text/javascript", js_headers["content-type"])
            self.assertIn(b"export function paintPlan", js_body)

            post_status, _hdrs, raw = _req(
                "POST",
                "/api/workspace/dispatch",
                {"op": "surface.compile", "params": {"doc": _s1_widget_doc(1)}},
            )
            self.assertEqual(post_status, 200)
            compiled = json.loads(raw.decode("utf-8"))
            self.assertEqual(compiled["code"], "ok", compiled)
            self.assertTrue(compiled["plan"]["fits_120hz_budget"])

            # Verify HTTP/1.1 persistent keep-alive reuses a single socket across sequential POSTs and closes on 401.
            ka = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                ka_hdrs = {"Host": host, "Authorization": f"Bearer {_SECRET}", "Origin": origin,
                           "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json", "Connection": "keep-alive"}
                first_sock = None
                for step in (2, 3):
                    body = json.dumps({"op": "surface.compile", "params": {"doc": _s1_widget_doc(step)}})
                    ka.request("POST", "/api/workspace/dispatch", body=body, headers=ka_hdrs)
                    r = ka.getresponse()
                    self.assertEqual((r.status, r.version, (r.getheader("Connection") or "").lower()), (200, 11, "keep-alive"))
                    self.assertEqual(json.loads(r.read().decode("utf-8"))["code"], "ok")
                    if first_sock is None:
                        first_sock = ka.sock
                        self.assertIsNotNone(first_sock)
                    else:
                        self.assertIs(ka.sock, first_sock)
                ka.request("GET", "/workspace", headers={"Host": host, "Connection": "keep-alive", "Sec-Fetch-Site": "none"})
                r401 = ka.getresponse()
                self.assertEqual((r401.status, (r401.getheader("Connection") or "").lower()), (401, "close"))
                r401.read()
                self.assertIsNone(ka.sock)
            finally:
                ka.close()

    def test_frame_budget_120hz_priority_coalescing_and_stop_fence(self) -> None:
        self.assertEqual(fb.SLOT_NS_120HZ, 8_333_333)
        self.assertEqual(fb.FRAME_HZ, 120)
        clock = fb.VirtualClock()
        sched = fb.FrameScheduler(period_ns=fb.SLOT_NS_120HZ, cost_ns_per_op=1000, clock=clock)
        order: list[str] = []
        for lane in reversed(fb.LANES):
            self.assertTrue(sched.offer(lane, lane, 1, lambda _o, _c, ln=lane: order.append(ln)))
        sched.run_frame()
        self.assertEqual(order, list(fb.LANES))

        patches: list[int] = []
        sched.on_patch = lambda: patches.append(1)
        clock.advance(fb.SLOT_NS_120HZ)
        for _ in range(32):
            self.assertTrue(sched.note_token())
        sched.run_frame()
        self.assertEqual(len(patches), 1)
        self.assertEqual(sched.coalesced, 31)

        retired = sched.stop()
        self.assertEqual(retired, 1)
        self.assertFalse(sched.offer(fb.VIEWPORT, "stale", 1, lambda _o, _c: None, epoch=retired))
        self.assertEqual(sched.resume(), 2)

    def test_hyperopt_interactive_surface_120hz_fps_bound(self) -> None:
        viewport = srp.Viewport(1280, 800, 1000)
        sched = fb.FrameScheduler(period_ns=fb.SLOT_NS_120HZ, clock=time.perf_counter_ns)
        state: dict[str, object] = {"step": 0, "prev": srp.compile_surface_plan(_s1_widget_doc(0), viewport, target="webgpu")}
        damage_counts: list[int] = []

        def _render_patch() -> None:
            step = int(state["step"]) + 1
            state["step"] = step
            curr = srp.compile_surface_plan(_s1_widget_doc(step), viewport, target="webgpu")
            self.assertTrue(curr.fits_120hz_budget)
            prev = state["prev"]
            patch = srp.diff_render_plans(prev, curr)
            self.assertFalse(patch.full)
            self.assertGreaterEqual(len(patch.regions), 1)
            self.assertLessEqual(len(patch.regions), srp.MAX_SCISSOR_REGIONS)
            damage_counts.append(len(patch.regions))
            state["prev"] = curr

        sched.on_patch = _render_patch

        def _run_one_frame() -> float:
            t0 = time.perf_counter()
            sched.offer(fb.INPUT_ECHO, "key", 1, lambda _o, _c: None)
            for _ in range(8):
                sched.note_token()
            sched.run_frame()
            return (time.perf_counter() - t0) * 1000.0

        for _ in range(12):
            _run_one_frame()
        damage_counts.clear()
        frame_count, rounds = 150, 1
        frame_times_ms = [_run_one_frame() for _ in range(frame_count)]
        self.assertEqual(len(damage_counts), frame_count)
        frame_mean_ms = sum(frame_times_ms) / frame_count
        fps = 1000.0 / max(frame_mean_ms, 1e-6)
        sorted_ms = sorted(frame_times_ms)
        frame_p50_ms = _percentile(sorted_ms, 0.50)
        frame_p95_ms = _percentile(sorted_ms, 0.95)
        frame_p99_ms = _percentile(sorted_ms, 0.99)

        limit_hz = 120.0
        slot_ms = fb.SLOT_NS_120HZ / 1e6
        metrics = {
            "probe": "interactive_agent_human_surface",
            "metric": "fps",
            "value": round(fps, 2),
            "frame_mean_ms": round(frame_mean_ms, 3),
            "frame_p50_ms": round(frame_p50_ms, 3),
            "frame_p95_ms": round(frame_p95_ms, 3),
            "frame_p99_ms": round(frame_p99_ms, 3),
            "limit": limit_hz,
            "unit": "hz",
            "samples": frame_count,
            "frames": frame_count,
            "rounds": rounds,
            "passed": fps >= limit_hz and frame_p95_ms <= slot_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertGreaterEqual(fps, limit_hz, f"fps={fps:.2f}hz below {limit_hz}hz")
        self.assertLessEqual(frame_p95_ms, slot_ms, f"frame_p95_ms={frame_p95_ms:.3f}ms")
        self.assertLessEqual(frame_p99_ms, slot_ms, f"frame_p99_ms={frame_p99_ms:.3f}ms")

    def test_production_loopback_gui_incremental_diff_and_120hz_throughput(self) -> None:
        import socket

        hooks = control_hooks.Hooks()
        gui_hooks.register(hooks)
        hooks.freeze()
        daemon = _MiniGuiDaemon()
        client = ControlClient(daemon.transport)
        gui_hooks.bind_page(client, daemon, hooks)

        with LoopbackGUI(client, _door, port=0) as gui:
            port = gui.address[1]
            host = f"127.0.0.1:{port}"
            origin = f"http://{host}"
            session_id = "ses-live-http-120hz"
            header_prefix = (
                "POST /api/workspace/dispatch HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Authorization: Bearer {_SECRET}\r\n"
                f"Origin: {origin}\r\n"
                "Sec-Fetch-Site: same-origin\r\n"
                "Content-Type: application/json\r\n"
                "Connection: close\r\n"
            )

            def _compile_http(step: int, *, target: str = "canvas2d") -> dict:
                payload = json.dumps({
                    "op": "surface.compile",
                    "params": {
                        "doc": _s1_widget_doc(step),
                        "session_id": session_id,
                        "target": target,
                    },
                }).encode("utf-8")
                req_bytes = f"{header_prefix}Content-Length: {len(payload)}\r\n\r\n".encode("ascii") + payload
                # Connect before setting recv/send timeout so Winsock does not stall on non-blocking connect().
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    sock.connect(("127.0.0.1", port))
                    sock.settimeout(10.0)
                    sock.sendall(req_bytes)
                    resp = http.client.HTTPResponse(sock, method="POST")
                    resp.begin()
                    raw = resp.read()
                    self.assertEqual(resp.status, 200, raw)
                    return json.loads(raw.decode("utf-8"))
                finally:
                    sock.close()

            first = _compile_http(0, target="canvas2d")
            self.assertEqual(first["code"], "ok", first)
            self.assertTrue(first["render_patch"]["full"])
            self.assertEqual(first["render_patch"]["reason"], "initial")
            self.assertEqual(first["frame_budget"]["slot_ns"], fb.SLOT_NS_120HZ)
            self.assertTrue(first["frame_budget"]["fits_120hz_budget"])
            self.assertTrue(first["frame_budget"]["scheduled"])
            prev_digest = first["plan"]["digest"]

            for warm in range(1, 7):
                warmed = _compile_http(warm, target="canvas2d")
                self.assertEqual(warmed["code"], "ok")
                self.assertFalse(warmed["render_patch"]["full"])
                self.assertEqual(warmed["render_patch"]["prev_digest"], prev_digest)
                prev_digest = warmed["plan"]["digest"]

            frame_count = 150
            rounds = 1
            frame_times_ms: list[float] = []
            t_start = time.perf_counter()
            for idx in range(frame_count):
                step = 100 + idx
                t0 = time.perf_counter()
                compiled = _compile_http(step, target="canvas2d")
                self.assertEqual(compiled["code"], "ok")
                patch = compiled["render_patch"]
                budget = compiled["frame_budget"]
                self.assertFalse(patch["full"])
                self.assertEqual(patch["reason"], "damage")
                self.assertEqual(patch["prev_digest"], prev_digest)
                self.assertEqual(patch["curr_digest"], compiled["plan"]["digest"])
                self.assertGreaterEqual(patch["region_count"], 1)
                self.assertLessEqual(patch["region_count"], srp.MAX_SCISSOR_REGIONS)
                self.assertEqual(len(patch["regions"]), patch["region_count"])
                self.assertEqual(budget["slot_ns"], fb.SLOT_NS_120HZ)
                self.assertTrue(budget["fits_120hz_budget"])
                self.assertTrue(budget["scheduled"])
                prev_digest = compiled["plan"]["digest"]
                frame_times_ms.append((time.perf_counter() - t0) * 1000.0)
            total_s = max(time.perf_counter() - t_start, 1e-9)

            # Verify optional webgpu target works end-to-end with target-switch full repaint then incremental diff.
            switched = _compile_http(5000, target="webgpu")
            self.assertEqual(switched["code"], "ok")
            self.assertEqual(switched["plan"]["target"], "webgpu")
            self.assertTrue(switched["render_patch"]["full"])
            self.assertEqual(switched["render_patch"]["reason"], "target")
            next_webgpu = _compile_http(5001, target="webgpu")
            self.assertEqual(next_webgpu["code"], "ok")
            self.assertEqual(next_webgpu["plan"]["target"], "webgpu")
            self.assertFalse(next_webgpu["render_patch"]["full"])
            self.assertEqual(next_webgpu["render_patch"]["reason"], "damage")
            self.assertEqual(next_webgpu["render_patch"]["prev_digest"], switched["plan"]["digest"])

        fps = frame_count / total_s
        frame_mean_ms = (total_s * 1000.0) / frame_count
        sorted_ms = sorted(frame_times_ms)
        frame_p50_ms = _percentile(sorted_ms, 0.50)
        frame_p95_ms = _percentile(sorted_ms, 0.95)
        frame_p99_ms = _percentile(sorted_ms, 0.99)
        limit_hz = 120.0
        slot_ms = fb.SLOT_NS_120HZ / 1e6
        metrics = {
            "probe": "interactive_agent_human_surface",
            "metric": "fps",
            "path": "loopback_http_surface_compile",
            "value": round(fps, 2),
            "frame_mean_ms": round(frame_mean_ms, 3),
            "frame_p50_ms": round(frame_p50_ms, 3),
            "frame_p95_ms": round(frame_p95_ms, 3),
            "frame_p99_ms": round(frame_p99_ms, 3),
            "limit": limit_hz,
            "unit": "hz",
            "samples": frame_count,
            "frames": frame_count,
            "rounds": rounds,
            "passed": fps >= limit_hz and frame_p95_ms <= slot_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertGreaterEqual(fps, limit_hz, f"loopback http fps={fps:.2f}hz below {limit_hz}hz")
        self.assertLessEqual(frame_p95_ms, slot_ms, f"loopback http frame_p95_ms={frame_p95_ms:.3f}ms")

    def test_live_surface_fps_probe_and_fallback_contract(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node runtime unavailable")

        measure_path = _REPO_ROOT / "desktop" / "tests" / "measure_surface_fps.mjs"
        cdp_path = _REPO_ROOT / "desktop" / "tests" / "_cdp_driver.mjs"
        srv_path = _REPO_ROOT / "desktop" / "tests" / "_live_gui_server.py"
        has_git = (_REPO_ROOT / ".git").exists()
        for rel, p in (("desktop/tests/measure_surface_fps.mjs", measure_path),
                       ("desktop/tests/_cdp_driver.mjs", cdp_path), ("desktop/tests/_live_gui_server.py", srv_path)):
            self.assertTrue(p.is_file(), f"missing {rel}")
            raw = p.read_bytes()
            self.assertTrue(raw.isascii(), f"{rel} must be 7-bit ASCII")
            g = subprocess.run(["git", "-C", str(_REPO_ROOT), "show", f"HEAD:{rel}"], capture_output=True, timeout=15) if has_git else None
            blob = g.stdout if (g is not None and g.returncode == 0) else None
            if blob is not None:
                self.assertNotIn(b"\r", blob, f"committed {rel} contains CR")
            if os.name != "nt" or blob is None:
                self.assertNotIn(b"\r", raw, f"{rel} contains CR")
        for script in (measure_path, cdp_path):
            chk = subprocess.run([node, "--check", str(script)], capture_output=True, text=True, timeout=30)
            self.assertEqual(chk.returncode, 0, chk.stderr)

        def _parse_json(stdout: str) -> dict:
            for line in reversed(stdout.splitlines()):
                s = line.strip()
                if s.startswith("{") and s.endswith("}"):
                    return json.loads(s)
            raise AssertionError(f"no JSON output:\n{stdout}")

        def _assert_common(m: dict) -> None:
            self.assertEqual((m["probe"], m["metric"], m["limit"], m["unit"], m["rounds"]),
                             ("interactive_agent_human_surface", "fps", 120, "hz", 1))
            self.assertTrue(m["live_server"] and m["live_http_verified"] and m["passed"])
            self.assertGreaterEqual(m["samples"], 120)
            self.assertEqual(m["samples"], m["frames"])
            self.assertGreaterEqual(m["value"], 120.0)
            min_http = 20.0 if m["surface_mode"] == "real_browser_cdp" else 120.0
            max_http_p95 = 100.0 if m["surface_mode"] == "real_browser_cdp" else 8.333
            self.assertGreaterEqual(m["server_fetch_fps"], min_http)
            self.assertLessEqual(m["server_fetch_p95_ms"], max_http_p95)
            self.assertGreaterEqual(m["end_to_end_fps"], min_http)
            self.assertLessEqual(m["frame_p50_ms"], m["frame_p95_ms"])
            self.assertLessEqual(m["frame_p95_ms"], m["frame_p99_ms"])
            self.assertLessEqual(m["frame_p95_ms"], 8.333)

        base_env = {**os.environ, "PYTHON": sys.executable}
        for k in ("RECURSION_UI_NO_BROWSER", "RECURSION_UI_BROWSER", "CHROME_BIN"):
            base_env.pop(k, None)
        primary = subprocess.run([node, str(measure_path)], cwd=str(_REPO_ROOT), capture_output=True, text=True, env=base_env, timeout=90)
        self.assertEqual(primary.returncode, 0, primary.stdout + primary.stderr)
        m_primary = _parse_json(primary.stdout)
        _assert_common(m_primary)
        self.assertIn(m_primary["surface_mode"], ("real_browser_cdp", "live_loopback_http"))
        self.assertEqual(m_primary["surface_mode"] == "real_browser_cdp", m_primary["browser_available"])
        if m_primary["surface_mode"] == "real_browser_cdp":
            self.assertEqual(m_primary["metric_scope"], "browser_render")
            self.assertTrue(m_primary["live_dom_verified"] and m_primary["pixels_verified"] and m_primary["dirty_pixels_changed"])
            self.assertGreater(m_primary["ink_pixels"], 100)
            self.assertEqual(m_primary["cdp_errors"], 0)

        fallback = subprocess.run([node, str(measure_path)], cwd=str(_REPO_ROOT), capture_output=True, text=True,
                                  env={**base_env, "RECURSION_UI_NO_BROWSER": "1"}, timeout=90)
        self.assertEqual(fallback.returncode, 0, fallback.stdout + fallback.stderr)
        m_fb = _parse_json(fallback.stdout)
        _assert_common(m_fb)
        self.assertEqual((m_fb["surface_mode"], m_fb["metric_scope"]), ("live_loopback_http", "loopback_http_compile"))
        self.assertFalse(m_fb["browser_available"] or m_fb["live_dom_verified"] or m_fb["pixels_verified"])

        # Explicit missing RECURSION_UI_BROWSER must fail closed (never silently fall back).
        bad_browser = subprocess.run([node, str(measure_path)], cwd=str(_REPO_ROOT), capture_output=True, text=True,
                                     env={**base_env, "RECURSION_UI_BROWSER": "/nonexistent/recursion-missing-chrome"}, timeout=30)
        self.assertNotEqual(bad_browser.returncode, 0, bad_browser.stdout + bad_browser.stderr)
        self.assertFalse(_parse_json(bad_browser.stdout)["passed"])

        # Verify run_test_ui.mjs validateFpsMetrics fails closed on live-contract violations.
        run_ui_uri = (_REPO_ROOT / "desktop" / "tests" / "run_test_ui.mjs").as_uri()
        check_js = "\n".join([
            f"import {{ validateFpsMetrics }} from {json.dumps(run_ui_uri)};",
            "const good = { probe: 'interactive_agent_human_surface', metric: 'fps', value: 240, fps: 240,",
            "  frame_mean_ms: 4.167, frame_p50_ms: 4.0, frame_p95_ms: 5.0, frame_p99_ms: 6.0,",
            "  server_fetch_fps: 180, server_fetch_p95_ms: 6.5, end_to_end_fps: 140,",
            "  limit: 120, fps_limit: 120, unit: 'hz', fps_unit: 'hz',",
            "  samples: 150, frames: 150, rounds: 1, surface_mode: 'real_browser_cdp', browser_available: true,",
            "  live_server: true, live_http_verified: true, live_dom_verified: true, pixels_verified: true, cdp_errors: 0, passed: true };",
            "const httpGood = { ...good, surface_mode: 'live_loopback_http', browser_available: false, live_dom_verified: false, pixels_verified: false };",
            "const chk = (o) => validateFpsMetrics(o, { requireLiveContract: true });",
            "process.stdout.write(JSON.stringify({ ok: chk(good), httpOk: chk(httpGood), badRounds: chk({ ...good, rounds: 3 }),",
            "  noServer: chk({ ...good, live_server: false }), highP95: chk({ ...good, frame_p95_ms: 9.5, frame_p99_ms: 10.0 }),",
            "  slowFetch: chk({ ...good, server_fetch_fps: 15 }), slowFetchP95: chk({ ...good, server_fetch_p95_ms: 120.0 }),",
            "  slowE2e: chk({ ...good, end_to_end_fps: 15 }),",
            "  noPixels: chk({ ...good, pixels_verified: false }), httpFakePixels: chk({ ...httpGood, pixels_verified: true }),",
            "  httpFakeDom: chk({ ...httpGood, live_dom_verified: true }) }));",
        ])
        checked = subprocess.run([node, "--input-type=module", "-e", check_js], capture_output=True, text=True, timeout=30)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        res = json.loads(checked.stdout)
        self.assertTrue(res["ok"]["ok"] and res["httpOk"]["ok"])
        self.assertEqual(res["highP95"]["reason"], "frame_p95_above_budget")
        self.assertEqual(res["slowFetch"]["reason"], "server_fetch_fps_below_budget")
        self.assertEqual(res["slowFetchP95"]["reason"], "server_fetch_p95_above_budget")
        self.assertEqual(res["slowE2e"]["reason"], "end_to_end_fps_below_budget")
        for bad_key in ("badRounds", "noServer", "highP95", "slowFetch", "slowFetchP95", "slowE2e", "noPixels", "httpFakePixels", "httpFakeDom"):
            self.assertFalse(res[bad_key]["ok"], bad_key)


if __name__ == "__main__":
    unittest.main()
