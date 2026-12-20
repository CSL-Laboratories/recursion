"""Stage-2 executable probe: live interactive UI surface, package.json test:ui, and 120 Hz fps bound."""

from __future__ import annotations

import http.client
import json
import math
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CORE_ROOT = str(_REPO_ROOT / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.daemon import evidence_ui_harness
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.gui import surface_render_plan as srp
from recursion_core.gui import workspace_render
from recursion_core.gui.workspace import CSP_PAGE
from recursion_core.tui import frame_budget as fb


def _sqlite_runtime_meta() -> tuple[str, bool]:
    native = ".".join(str(part) for part in sqlite3.sqlite_version_info)
    stub_mod = sys.modules.get("recursion_core.events.tests.sqlite_wal_stub")
    if stub_mod is not None and isinstance(getattr(stub_mod, "FOUND", None), str):
        native = stub_mod.FOUND
    return native, sqlite3.sqlite_version != native


def setUpModule() -> None:
    if events_db.sqlite_wal_refusal() is not None and os.environ.get("RECURSION_ALLOW_SQLITE_WAL_STUB") == "1":
        from recursion_core.events.tests import sqlite_wal_stub

        sqlite_wal_stub.setUpModule()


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


def _rmtree_strict(path: str) -> None:
    if not os.path.exists(path):
        return
    deadline = time.monotonic() + 3.0
    while True:
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil(p * len(sorted_vals)) - 1))
    return sorted_vals[idx]


class InteractiveSurfaceProbe(unittest.TestCase):
    def setUp(self) -> None:
        if events_db.sqlite_wal_refusal() is not None and os.environ.get("RECURSION_ALLOW_SQLITE_WAL_STUB") != "1":
            self.skipTest(f"native SQLite {sqlite3.sqlite_version} refused WAL; set RECURSION_ALLOW_SQLITE_WAL_STUB=1 to opt in")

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

        self.assertEqual((out["fail_record"]["exitCode"], out["fail_record"]["report"]["reason"]), (1, "check_not_passed"))
        self.assertEqual((out["not_run_record"]["exitCode"], out["not_run_record"]["report"]["reason"]), (1, "check_not_passed"))

        expected_caps = {f"{cid}:{plat}": word for (cid, plat), word in evidence_ui_harness.UI_PLATFORM_CAPS.items()}
        self.assertEqual(out["ui_platform_caps"], expected_caps)

        self.assertEqual(out["win32_pinned_na_pass"]["exitCode"], 0, out["win32_pinned_na_pass"])
        r_na = out["win32_pinned_na_pass"]["report"]
        self.assertTrue(r_na["passed"])
        self.assertEqual((r_na["checks_passed"], r_na["checks_not_applicable"], r_na["expected_checks"]), (18, 8, 26))

        for k in ("linux_same_na_fails", "win32_wrong_word_na_fails", "win32_unpinned_id_na_fails"):
            self.assertEqual((out[k]["exitCode"], out[k]["report"]["reason"]), (1, "check_not_passed"), k)
        for k, reason in (
            ("missing_file", "missing_results_file"), ("empty_file", "empty_results"),
            ("stale_no_new_lines", "empty_results"), ("malformed_json", "malformed_json"),
            ("partial_checks", "missing_expected_checks"), ("nonzero_counter", "nonzero_runtime_counter"),
            ("ga_latency_fail", "ga_latency_budget_exceeded"), ("hybrid_record", "unexpected_record"),
        ):
            self.assertEqual((out[k]["exitCode"], out[k]["report"]["reason"]), (1, reason), k)
        self.assertTrue(out["stale_preserved"] and out["prior_fail_kept"])
        self.assertEqual(out["append_pass_after_prior_fail"]["exitCode"], 0)
        self.assertEqual(out["injected_results_pass"]["exitCode"], 0)
        self.assertTrue(out["injected_results_pass"]["normalized"]["injectedResults"])
        self.assertEqual(out["injected_results_pass"]["normalized"]["forwarded"].count("--results"), 1)
        self.assertEqual((out["runner_exit_3"]["exitCode"], out["runner_exit_3"]["report"]["reason"]), (3, "runner_nonzero_exit"))

    def test_workspace_render_and_loopback_gui_strict_csp(self) -> None:
        js = workspace_render.RENDER_JS
        self.assertTrue(js.isascii())
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(sink, js)

        tmp_dir = tempfile.mkdtemp(prefix="gv10b-ui-csp-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        with compose_local_runtime(Path(tmp_dir) / "state", Path(tmp_dir) / "runtime", with_gui=True) as rt:
            assert rt.gui_address is not None and rt.gui_token is not None
            port = rt.gui_address[1]
            token = rt.gui_token
            host = f"127.0.0.1:{port}"
            origin = f"http://{host}"

            def _req(method: str, path: str, body: dict | None = None, extra_headers: dict | None = None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
                    hdrs = {"Host": host, "Authorization": f"Bearer {token}"}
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

            same_origin = {"Origin": origin, "Sec-Fetch-Site": "same-origin"}
            js_status, js_headers, js_body = _req("GET", "/workspace/app.js", extra_headers=same_origin)
            self.assertEqual(js_status, 200)
            self.assertIn("text/javascript", js_headers["content-type"])
            self.assertIn(b"export function paintPlan", js_body)
            self.assertIn(b'export { renderTranscript } from "/workspace/views.js";', js_body)
            for mod_path, marker in (
                ("/workspace/sanitize.js", b"export function sanitize"),
                ("/workspace/model.js", b"export function conditionsFor"),
                ("/workspace/views.js", b"export function renderTranscript"),
            ):
                m_st, m_hdrs, m_body = _req("GET", mod_path, extra_headers=same_origin)
                self.assertEqual(m_st, 200, mod_path)
                self.assertIn("text/javascript", m_hdrs["content-type"])
                self.assertIn(marker, m_body)

            post_status, _hdrs, raw = _req(
                "POST", "/api/workspace/dispatch", {"op": "surface.compile", "params": {"doc": _s1_widget_doc(1)}},
            )
            self.assertEqual(post_status, 200)
            compiled = json.loads(raw.decode("utf-8"))
            self.assertEqual(compiled["code"], "ok", compiled)
            self.assertTrue(compiled["plan"]["fits_120hz_budget"])

            # Verify HTTP/1.1 persistent keep-alive reuses a single socket across sequential POSTs and closes on 401.
            ka = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            try:
                ka_hdrs = {"Host": host, "Authorization": f"Bearer {token}", "Origin": origin,
                           "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"}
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
                ka.request("GET", "/workspace", headers={"Host": host, "Sec-Fetch-Site": "none"})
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

        limit_hz, slot_ms = 120.0, fb.SLOT_NS_120HZ / 1e6
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        metrics = {
            "probe": "interactive_agent_human_surface", "metric": "fps", "value": round(fps, 2),
            "frame_mean_ms": round(frame_mean_ms, 3), "frame_p50_ms": round(frame_p50_ms, 3),
            "frame_p95_ms": round(frame_p95_ms, 3), "frame_p99_ms": round(frame_p99_ms, 3),
            "limit": limit_hz, "unit": "hz", "samples": frame_count, "frames": frame_count, "rounds": rounds,
            "sqlite_version": sqlite_ver, "sqlite_stubbed": sqlite_stubbed,
            "passed": fps >= limit_hz and frame_p95_ms <= slot_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertGreaterEqual(fps, limit_hz, f"fps={fps:.2f}hz below {limit_hz}hz")
        self.assertLessEqual(frame_p95_ms, slot_ms, f"frame_p95_ms={frame_p95_ms:.3f}ms")
        self.assertLessEqual(frame_p99_ms, slot_ms, f"frame_p99_ms={frame_p99_ms:.3f}ms")

    def test_production_loopback_gui_incremental_diff_and_120hz_throughput(self) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="gv10b-ui-120hz-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        with compose_local_runtime(Path(tmp_dir) / "state", Path(tmp_dir) / "runtime", with_gui=True) as rt:
            assert rt.gui_address is not None and rt.gui_token is not None
            port = rt.gui_address[1]
            token = rt.gui_token
            host = f"127.0.0.1:{port}"
            origin = f"http://{host}"
            session_id = "ses-live-http-120hz"
            ka_hdrs = {
                "Host": host, "Authorization": f"Bearer {token}", "Origin": origin,
                "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json",
            }
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.connect()
            assert conn.sock is not None
            conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.addCleanup(conn.close)

            def _compile_http(step: int, *, target: str = "canvas2d") -> dict:
                payload = json.dumps({
                    "op": "surface.compile",
                    "params": {"doc": _s1_widget_doc(step), "session_id": session_id, "target": target},
                }).encode("utf-8")
                conn.request("POST", "/api/workspace/dispatch", body=payload, headers=ka_hdrs)
                resp = conn.getresponse()
                raw = resp.read()
                self.assertEqual(resp.status, 200, raw)
                return json.loads(raw.decode("utf-8"))

            first = _compile_http(0, target="canvas2d")
            self.assertEqual(first["code"], "ok", first)
            self.assertTrue(first["render_patch"]["full"])
            self.assertEqual(first["render_patch"]["reason"], "initial")
            self.assertEqual(first["frame_budget"]["slot_ns"], fb.SLOT_NS_120HZ)
            self.assertTrue(first["frame_budget"]["fits_120hz_budget"] and first["frame_budget"]["scheduled"])
            prev_digest = first["plan"]["digest"]
            first_sock = conn.sock
            self.assertIsNotNone(first_sock)

            for warm in range(1, 7):
                warmed = _compile_http(warm, target="canvas2d")
                self.assertEqual(warmed["code"], "ok")
                self.assertFalse(warmed["render_patch"]["full"])
                self.assertEqual(warmed["render_patch"]["prev_digest"], prev_digest)
                prev_digest = warmed["plan"]["digest"]

            frame_count, rounds = 150, 1
            frame_times_ms: list[float] = []
            t_start = time.perf_counter()
            for idx in range(frame_count):
                t0 = time.perf_counter()
                compiled = _compile_http(100 + idx, target="canvas2d")
                self.assertEqual(compiled["code"], "ok")
                patch, budget = compiled["render_patch"], compiled["frame_budget"]
                self.assertFalse(patch["full"])
                self.assertEqual((patch["reason"], patch["prev_digest"], patch["curr_digest"]),
                                 ("damage", prev_digest, compiled["plan"]["digest"]))
                self.assertGreaterEqual(patch["region_count"], 1)
                self.assertLessEqual(patch["region_count"], srp.MAX_SCISSOR_REGIONS)
                self.assertEqual(len(patch["regions"]), patch["region_count"])
                self.assertEqual(budget["slot_ns"], fb.SLOT_NS_120HZ)
                self.assertTrue(budget["fits_120hz_budget"] and budget["scheduled"])
                prev_digest = compiled["plan"]["digest"]
                frame_times_ms.append((time.perf_counter() - t0) * 1000.0)
            total_s = max(time.perf_counter() - t_start, 1e-9)
            self.assertIs(conn.sock, first_sock)

            # Verify optional webgpu target works end-to-end with target-switch full repaint then incremental diff.
            switched = _compile_http(5000, target="webgpu")
            self.assertEqual((switched["code"], switched["plan"]["target"], switched["render_patch"]["reason"]),
                             ("ok", "webgpu", "target"))
            self.assertTrue(switched["render_patch"]["full"])
            next_webgpu = _compile_http(5001, target="webgpu")
            self.assertEqual(
                (next_webgpu["code"], next_webgpu["plan"]["target"],
                 next_webgpu["render_patch"]["reason"], next_webgpu["render_patch"]["prev_digest"]),
                ("ok", "webgpu", "damage", switched["plan"]["digest"]),
            )
            self.assertFalse(next_webgpu["render_patch"]["full"])

        fps, frame_mean_ms = frame_count / total_s, (total_s * 1000.0) / frame_count
        sorted_ms = sorted(frame_times_ms)
        frame_p50_ms, frame_p95_ms, frame_p99_ms = (
            _percentile(sorted_ms, 0.50), _percentile(sorted_ms, 0.95), _percentile(sorted_ms, 0.99),
        )
        limit_hz, slot_ms = 120.0, fb.SLOT_NS_120HZ / 1e6
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        metrics = {
            "probe": "interactive_agent_human_surface", "metric": "fps",
            "path": "loopback_http_surface_compile", "value": round(fps, 2),
            "frame_mean_ms": round(frame_mean_ms, 3), "frame_p50_ms": round(frame_p50_ms, 3),
            "frame_p95_ms": round(frame_p95_ms, 3), "frame_p99_ms": round(frame_p99_ms, 3),
            "limit": limit_hz, "unit": "hz", "samples": frame_count, "frames": frame_count, "rounds": rounds,
            "sqlite_version": sqlite_ver, "sqlite_stubbed": sqlite_stubbed,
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
        browser_path = _REPO_ROOT / "desktop" / "tests" / "_surface_fps_browser.mjs"
        cdp_path = _REPO_ROOT / "desktop" / "tests" / "_cdp_driver.mjs"
        srv_path = _REPO_ROOT / "desktop" / "tests" / "_live_gui_server.py"
        has_git = (_REPO_ROOT / ".git").exists()
        for rel, p in (("desktop/tests/measure_surface_fps.mjs", measure_path),
                       ("desktop/tests/_surface_fps_browser.mjs", browser_path),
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
        for script in (measure_path, browser_path, cdp_path):
            chk = subprocess.run([node, "--check", str(script)], capture_output=True, text=True, timeout=30)
            self.assertEqual(chk.returncode, 0, chk.stderr)

        def _parse_json(stdout: str) -> dict:
            for line in reversed(stdout.splitlines()):
                s = line.strip()
                if s.startswith("{") and s.endswith("}"):
                    return json.loads(s)
            raise AssertionError(f"no JSON output:\n{stdout}")

        def _assert_common(m: dict) -> None:
            sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
            self.assertEqual((m["probe"], m["metric"], m["limit"], m["unit"], m["rounds"]),
                             ("interactive_agent_human_surface", "fps", 120, "hz", 1))
            self.assertTrue(m["live_server"] and m["live_http_verified"] and m["native_views_served"] and m["passed"])
            self.assertEqual(m["runtime_mode"], "compose_local_runtime")
            self.assertEqual((m["sqlite_version"], m["sqlite_stubbed"]), (sqlite_ver, sqlite_stubbed))
            self.assertGreaterEqual(m["samples"], 120)
            self.assertEqual(m["samples"], m["frames"])
            self.assertGreaterEqual(m["value"], 120.0)
            self.assertAlmostEqual(m["value"], m["end_to_end_fps"], places=2)
            self.assertGreaterEqual(m["server_fetch_fps"], 120.0)
            self.assertGreaterEqual(m["end_to_end_fps"], 120.0)
            max_p95 = 16.667 if m["surface_mode"] == "real_browser_cdp" else 8.333
            self.assertLessEqual(m["frame_p50_ms"], 8.333)
            self.assertLessEqual(m["server_fetch_p50_ms"], 8.333)
            self.assertLessEqual(m["server_fetch_p50_ms"], m["server_fetch_p95_ms"])
            self.assertLessEqual(m["server_fetch_p95_ms"], max_p95)
            self.assertLessEqual(m["frame_p50_ms"], m["frame_p95_ms"])
            self.assertLessEqual(m["frame_p95_ms"], m["frame_p99_ms"])
            self.assertLessEqual(m["frame_p95_ms"], max_p95)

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
            self.assertEqual(m_primary["metric_scope"], "browser_end_to_end")
            self.assertGreaterEqual(m_primary["browser_render_fps"], 120.0)
            self.assertTrue(
                m_primary["live_dom_verified"] and m_primary["pixels_verified"] and m_primary["dirty_pixels_changed"]
                and m_primary["browser_presented"] and m_primary["browser_presented_verified"]
                and m_primary["production_transcript_verified"] and m_primary["native_views_served"]
            )
            if not _sqlite_runtime_meta()[1]:
                self.assertFalse(m_primary["sqlite_stubbed"])
            self.assertGreater(m_primary["ink_pixels"], 100)
            self.assertGreaterEqual(m_primary["reused_dom_nodes"], m_primary["frames"])
            self.assertGreaterEqual(m_primary["canvas_patch_frames"], m_primary["frames"] - 1)
            self.assertEqual(m_primary["cdp_errors"], 0)
        else:
            self.assertEqual(m_primary["metric_scope"], "http_server_only")
            self.assertFalse(m_primary["browser_presented"] or m_primary["browser_presented_verified"])
            self.assertEqual((m_primary["reused_dom_nodes"], m_primary["tail_append_frames"], m_primary["canvas_patch_frames"]), (0, 0, 0))

        fallback = subprocess.run([node, str(measure_path)], cwd=str(_REPO_ROOT), capture_output=True, text=True,
                                  env={**base_env, "RECURSION_UI_NO_BROWSER": "1"}, timeout=90)
        self.assertEqual(fallback.returncode, 0, fallback.stdout + fallback.stderr)
        m_fb = _parse_json(fallback.stdout)
        _assert_common(m_fb)
        self.assertEqual((m_fb["surface_mode"], m_fb["metric_scope"]), ("live_loopback_http", "http_server_only"))
        self.assertFalse(
            m_fb["browser_available"] or m_fb["browser_presented"] or m_fb["browser_presented_verified"]
            or m_fb["production_transcript_verified"] or m_fb["live_dom_verified"] or m_fb["pixels_verified"]
        )
        self.assertEqual((m_fb["reused_dom_nodes"], m_fb["tail_append_frames"], m_fb["canvas_patch_frames"]), (0, 0, 0))

        # --require-browser must fail closed when browser execution is disabled or absent.
        req_browser = subprocess.run(
            [node, str(measure_path), "--require-browser"], cwd=str(_REPO_ROOT), capture_output=True, text=True,
            env={**base_env, "RECURSION_UI_NO_BROWSER": "1"}, timeout=30,
        )
        self.assertNotEqual(req_browser.returncode, 0, req_browser.stdout + req_browser.stderr)
        m_req = _parse_json(req_browser.stdout)
        self.assertFalse(m_req["passed"])
        self.assertEqual(m_req["reason"], "browser_required_but_unavailable")

        # Explicit missing RECURSION_UI_BROWSER must fail closed (never silently fall back).
        bad_browser = subprocess.run([node, str(measure_path)], cwd=str(_REPO_ROOT), capture_output=True, text=True,
                                     env={**base_env, "RECURSION_UI_BROWSER": "/nonexistent/recursion-missing-chrome"}, timeout=30)
        self.assertNotEqual(bad_browser.returncode, 0, bad_browser.stdout + bad_browser.stderr)
        self.assertFalse(_parse_json(bad_browser.stdout)["passed"])

        # Verify run_test_ui.mjs validateFpsMetrics + measure_surface_fps evaluateSurfaceFps fail closed.
        run_ui_uri = (_REPO_ROOT / "desktop" / "tests" / "run_test_ui.mjs").as_uri()
        measure_uri = measure_path.as_uri()
        check_js = "\n".join([
            f"import {{ validateFpsMetrics }} from {json.dumps(run_ui_uri)};",
            f"import {{ evaluateSurfaceFps }} from {json.dumps(measure_uri)};",
            "const good = { probe: 'interactive_agent_human_surface', metric: 'fps', metric_scope: 'browser_end_to_end',",
            "  value: 240, fps: 240, frame_mean_ms: 4.167, frame_p50_ms: 4.0, frame_p95_ms: 5.0, frame_p99_ms: 6.0,",
            "  server_fetch_fps: 260, server_fetch_p50_ms: 3.5, server_fetch_p95_ms: 4.5, end_to_end_fps: 240,",
            "  limit: 120, fps_limit: 120, unit: 'hz', fps_unit: 'hz', samples: 150, frames: 150, rounds: 1,",
            "  surface_mode: 'real_browser_cdp', browser_available: true, browser_presented: true,",
            "  browser_presented_verified: true, production_transcript_verified: true, native_views_served: true,",
            "  runtime_mode: 'compose_local_runtime', sqlite_version: '3.53.1', sqlite_stubbed: false,",
            "  browser_render_fps: 300, tail_append_frames: 150, live_server: true,",
            "  live_http_verified: true, live_dom_verified: true, pixels_verified: true, reused_dom_nodes: 2000,",
            "  canvas_patch_frames: 150, cdp_errors: 0, passed: true };",
            "const httpGood = { ...good, surface_mode: 'live_loopback_http', metric_scope: 'http_server_only',",
            "  browser_available: false, browser_presented: false, browser_presented_verified: false,",
            "  production_transcript_verified: false, live_dom_verified: false, pixels_verified: false,",
            "  reused_dom_nodes: 0, tail_append_frames: 0, canvas_patch_frames: 0 };",
            "const chk = (o, opts = {}) => validateFpsMetrics(o, { requireLiveContract: true, ...opts });",
            "process.stdout.write(JSON.stringify({ ok: chk(good), httpOk: chk(httpGood), badRounds: chk({ ...good, rounds: 3 }),",
            "  evalFakeRuntime: evaluateSurfaceFps({ ...good, runtime_mode: 'loopback_gui_no_store' }),",
            "  evalStubRefused: evaluateSurfaceFps({ ...good, sqlite_stubbed: true }, 120, { requireUnstubbed: true }),",
            "  noServer: chk({ ...good, live_server: false }), highP50: chk({ ...good, frame_p50_ms: 8.5, frame_p95_ms: 9.0, frame_p99_ms: 10.0 }),",
            "  slowFetchP50: chk({ ...good, server_fetch_p50_ms: 8.5, server_fetch_p95_ms: 9.0 }),",
            "  highP95: chk({ ...good, frame_p95_ms: 17.0, frame_p99_ms: 18.0 }), slowFetch: chk({ ...good, server_fetch_fps: 80 }),",
            "  slowFetchP95: chk({ ...good, server_fetch_p95_ms: 17.0 }), httpHighP95: chk({ ...httpGood, frame_p95_ms: 9.5, frame_p99_ms: 10.0 }),",
            "  httpSlowFetchP95: chk({ ...httpGood, server_fetch_p95_ms: 9.5 }), slowE2e: chk({ ...good, end_to_end_fps: 80 }),",
            "  headlineDrift: chk({ ...good, value: 300, fps: 300, end_to_end_fps: 180 }), noPixels: chk({ ...good, pixels_verified: false }),",
            "  noPresented: chk({ ...good, browser_presented_verified: false }), noProdTranscript: chk({ ...good, production_transcript_verified: false }),",
            "  browserFallback: chk(httpGood, { browserDetected: true }), reqBrowser: chk(httpGood, { requireBrowser: true }),",
            "  httpFakePixels: chk({ ...httpGood, pixels_verified: true }), httpFakePresented: chk({ ...httpGood, browser_presented: true }),",
            "  httpFakeDom: chk({ ...httpGood, live_dom_verified: true }), httpFakeNodes: chk({ ...httpGood, reused_dom_nodes: 200 }),",
            "  httpFakeCanvas: chk({ ...httpGood, canvas_patch_frames: 150 }) }));",
        ])
        checked = subprocess.run([node, "--input-type=module", "-e", check_js], capture_output=True, text=True, timeout=30)
        self.assertEqual(checked.returncode, 0, checked.stderr)
        res = json.loads(checked.stdout)
        self.assertTrue(res["ok"]["ok"] and res["httpOk"]["ok"])
        self.assertFalse(res["evalFakeRuntime"]["passed"] or res["evalStubRefused"]["passed"])
        expected_reasons = {
            "highP50": "frame_p50_above_budget", "slowFetchP50": "server_fetch_p50_above_budget",
            "highP95": "frame_p95_above_budget", "httpHighP95": "frame_p95_above_budget",
            "slowFetch": "server_fetch_fps_below_budget", "slowFetchP95": "server_fetch_p95_above_budget",
            "httpSlowFetchP95": "server_fetch_p95_above_budget", "slowE2e": "end_to_end_fps_below_budget",
            "headlineDrift": "headline_fps_exceeds_end_to_end",
            "browserFallback": "browser_present_but_fallback_used", "reqBrowser": "browser_required_but_unavailable",
        }
        for key, want in expected_reasons.items():
            self.assertEqual(res[key]["reason"], want, key)
        for bad_key in ("badRounds", "noServer", "highP50", "slowFetchP50", "highP95", "httpHighP95",
                        "slowFetch", "slowFetchP95", "httpSlowFetchP95", "slowE2e", "headlineDrift",
                        "noPixels", "noPresented", "noProdTranscript", "browserFallback", "reqBrowser",
                        "httpFakePixels", "httpFakePresented", "httpFakeDom", "httpFakeNodes", "httpFakeCanvas"):
            self.assertFalse(res[bad_key]["ok"], bad_key)


if __name__ == "__main__":
    unittest.main()
