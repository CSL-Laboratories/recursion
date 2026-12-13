"""UI-TEST-1: the contract of the UI end-to-end harness (``daemon/evidence_ui_harness.py``), with no browser, no
terminal and no daemon.

It pins the receipt schema by digest, runs receipts and twelve mutants through the checkout's own
``conformance/rules.py``, pins the NOT_APPLICABLE pairs (UH-2) and the pillar rules (UH-3), the verdict (UH-1), the
latency gate (UH-6), the D48 address filter (UH-5), the folder rule (UI-11), the wheel and sdist exclusion of the
module, and the two source rules: no POSIX-only module at module scope (UI-1) and no failure word written beside a
``code`` key (UI-5). It also pins that a run reads only what its own legs wrote (a reused ``--out``), that an absent
GUI on darwin waits on its pillar, that ``--gate ga`` asks the PTY leg for its strict budgets, and that the live page
is the shipped index.html byte for byte. It also pins the darwin GUI at both gates, the resize budget of U3.2 at
GA, a U3.7 that no pipe or --plain run can turn PASS, and a relative --out made absolute before anything uses
it. It also pins that a CSP violation or an unhandled rejection outlives the navigation that replaced its
document, counted once, and that every .mjs of the browser leg passes node --check. Standard library only.
"""
from __future__ import annotations

import ast
import copy
import fnmatch
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon import evidence_ui_harness as h
from recursion_core.tui.tests import test_pty_e2e_harness as pty_leg

REPO = Path(__file__).resolve().parents[4]
HARNESS = REPO / "core" / "recursion_core" / "daemon" / "evidence_ui_harness.py"
PTY_TEST = REPO / "core" / "recursion_core" / "tui" / "tests" / "test_pty_e2e_harness.py"
E2E = REPO / "desktop" / "tests" / "e2e"
SCHEMA_SHA256 = "9b7cbffeb0bc3b3bde70d86dde523e154abcc1365c6c852982ca57948f8ac6f3"
COMMIT = "5b707cd5f6af719b83bbd07f1646944824c2675b"
POSIX_ONLY = {"fcntl", "grp", "posix", "pty", "pwd", "resource", "termios", "tty"}


def receipt(checks=None, *, gate="progress", counters=None, latency=None, platform="linux"):
    if checks is None:
        checks = [h._check_record("U3.6", "tui", "plain", "PASS", 12)]
    return h.build_receipt(checks, commit=COMMIT, gate=gate, browsers=["chromium"], counters=counters or {},
                           latency=latency or {}, started=1_765_400_000.0, ended=1_765_400_001.5,
                           platform=platform, tag="cp312")


class TheSchemaAndItsReader(unittest.TestCase):
    def setUp(self):
        self.rules = h.load_rules(REPO)

    def fits(self, value):
        return self.rules.fits(h.SCHEMA_ID, value, {h.SCHEMA_ID: h.UI_E2E_RECEIPT_SCHEMA})

    def test_the_schema_is_pinned_by_digest(self):
        self.assertEqual(h.SCHEMA_SHA256, SCHEMA_SHA256)

    def test_a_green_and_an_incomplete_receipt_fit(self):
        green = receipt()
        self.assertEqual(green["verdict"], "green")
        self.assertTrue(self.fits(green))
        absent = h.fill_missing([], [("U3.1", "pty")], "linux")
        incomplete = receipt(absent)
        self.assertEqual(incomplete["verdict"], "incomplete")
        self.assertTrue(self.fits(incomplete))
        h.validate(green, self.rules)

    def test_twelve_mutants_are_refused(self):
        good = receipt()

        def mutant(change):
            value = copy.deepcopy(good)
            change(value)
            return value

        def check(field, value):
            return lambda r: r["checks"][0].__setitem__(field, value)

        mutants = {
            "fail with green": lambda r: r["totals"].__setitem__("fail", 1),
            "egress with green": lambda r: r["runtime_counters"].__setitem__("d48_blocked_requests", 1),
            "console error with green": lambda r: r["runtime_counters"].__setitem__("console_errors", 2),
            "not run with green": lambda r: r["totals"].__setitem__("not_run", 1),
            "ga incomplete": lambda r: r.update(gate="ga", verdict="incomplete"),
            "free text code": check("code", "Gui auth bypass!"),
            "unknown check id": check("id", "U9.1"),
            "unknown engine": check("engine", "firefox"),
            "negative ms": check("ms", -1),
            "extra member": lambda r: r.__setitem__("note", "free text"),
            "short commit": lambda r: r.__setitem__("recursion_commit", COMMIT[:12]),
            "not an instant": lambda r: r.__setitem__("ended_at_utc", "2026-12-11T25:00:00.000Z"),
        }
        self.assertEqual(len(mutants), 12)
        for name, change in mutants.items():
            with self.subTest(mutant=name):
                value = mutant(change)
                self.assertFalse(self.fits(value))
                with self.assertRaises(h.ReceiptRefused):
                    h.validate(value, self.rules)

    def test_the_reader_refuses_a_keyword_it_does_not_know(self):
        schema = dict(h.UI_E2E_RECEIPT_SCHEMA, properties=dict(h.UI_E2E_RECEIPT_SCHEMA["properties"],
                                                                schema={"const": "ui_e2e_receipt.v1",
                                                                        "format": "uri"}))
        with self.assertRaises(ValueError):
            self.rules.fits(h.SCHEMA_ID, receipt(), {h.SCHEMA_ID: schema})


class TheRulesOfAnHonestReceipt(unittest.TestCase):
    def test_not_applicable_holds_only_for_a_pinned_pair(self):
        self.assertEqual(sorted(h.UI_PLATFORM_CAPS), sorted(
            [(f"U3.{n}", "win32") for n in range(1, 6)] + [(f"U1.{n}", "win32") for n in range(1, 9)]
            + [("U3.4", "darwin"), ("U3.5", "darwin"), ("U3.7", "linux"), ("U3.7", "darwin")]))
        pinned = h.normalize([{"id": "U3.1", "engine": "pty", "verdict": "NOT_APPLICABLE", "ms": 0}], "win32")
        self.assertEqual((pinned[0]["verdict"], pinned[0]["code"]), ("NOT_APPLICABLE", "no_posix_pty_on_win32"))
        unlisted = h.normalize([{"id": "U3.1", "engine": "pty", "verdict": "NOT_APPLICABLE", "ms": 0}], "linux")
        self.assertEqual((unlisted[0]["verdict"], unlisted[0]["code"]), ("FAIL", h.NOT_APPLICABLE_UNLISTED))

    def test_a_check_of_a_pillar_not_on_master_does_not_run_and_a_declared_one_must_answer(self):
        result = {"id": "U2.3", "engine": "chromium", "verdict": "PASS", "ms": 5}
        off = h.normalize([result], "linux", {"RT7B_desktop_guards": False})
        self.assertEqual((off[0]["verdict"], off[0]["code"]), ("NOT_RUN", h.PILLAR_ABSENT))
        on = h.normalize([dict(result, verdict="NOT_RUN", word=h.PILLAR_ABSENT)], "linux",
                         {"RT7B_desktop_guards": True})
        self.assertEqual((on[0]["verdict"], on[0]["code"]), ("FAIL", h.PILLAR_DECLARED_BUT_ABSENT))
        self.assertTrue(all(type(flag) is bool for flag in h.UI_STAGE_CAPS.values()))
        self.assertTrue(set(h.CHECK_STAGES.values()) <= set(h.UI_STAGE_CAPS))

    def test_a_check_the_run_did_not_give_is_absent_or_pinned_never_silent(self):
        filled = h.fill_missing([], [("U3.7", "conpty"), ("U2.1", "webkit")], "linux")
        self.assertEqual([(c["id"], c["verdict"], c["code"]) for c in filled],
                         [("U3.7", "NOT_APPLICABLE", "conpty_is_win32_only"), ("U2.1", "NOT_RUN", h.RESULT_ABSENT)])
        every = h.expected_checks(["chromium", "webkit"])
        self.assertEqual(len(every), 2 * (8 + 11 + 7) + 7)

    def test_the_verdict(self):
        passed = [h._check_record("U3.6", "tui", "plain", "PASS", 1)]
        failed = passed + [h._check_record("U3.1", "tui", "pty", "FAIL", 1)]
        absent = passed + h.fill_missing([], [("U3.1", "pty")], "linux")
        self.assertEqual(h.verdict_of(passed, {}, "progress"), "green")
        self.assertEqual(h.verdict_of(failed, {}, "progress"), "red")
        self.assertEqual(h.verdict_of(absent, {}, "progress"), "incomplete")
        self.assertEqual(h.verdict_of(absent, {}, "ga"), "red")
        for name in h.COUNTERS:
            with self.subTest(counter=name):
                self.assertEqual(h.verdict_of(passed, {name: 1}, "progress"), "red")

    def test_a_failure_carries_the_checks_own_word_and_a_word_is_a_code(self):
        failed = h.normalize([{"id": "U1.6", "engine": "webkit", "verdict": "FAIL", "word": "Free Text!"}], "linux")
        self.assertEqual(failed[0]["code"], "gui_csrf_accepted")
        narrower = h._check_record("U2.6", "desktop", "chromium", "FAIL", 3, "desktop_stop_flood_slow")
        self.assertEqual(narrower["code"], "desktop_stop_flood_slow")
        other = h._check_record("U2.6", "desktop", "chromium", "FAIL", 3, "anything_else")
        self.assertEqual(other["code"], "desktop_stop_contract_broken")
        self.assertEqual(set(h.UI_FAIL_CODES), set(h.CHECK_SURFACE))
        self.assertTrue(all(h.CODE_RE.match(word) for word in h.UI_FAIL_CODES.values()))

    def test_the_latency_budgets_are_constants_enforced_only_at_ga(self):
        self.assertEqual(h.LATENCY_BUDGETS, {"desktop_stop_confirm_p95": 50, "gui_stop_under_load_max": 2000,
                                             "pty_resize_max": 500, "pty_stop_prompt_p95": 100})
        self.assertEqual(set(h.LATENCY_OWNERS), set(h.LATENCY_BUDGETS))
        checks = [h._check_record("U3.4", "tui", "pty", "PASS", 900)]
        slow = {"pty_stop_prompt_p95": 101}
        self.assertEqual(receipt(checks, latency=slow)["verdict"], "green")
        at_ga = receipt(checks, latency=slow, gate="ga")
        self.assertEqual((at_ga["verdict"], at_ga["checks"][0]["code"]), ("red", "pty_flood_stop_frozen"))
        self.assertEqual(at_ga["latency_ms"]["pty_stop_prompt_p95"], 101)

    def test_only_the_harness_ports_on_the_loopback_address_are_reachable(self):
        ports = (40123, 40124)
        allowed = ["http://127.0.0.1:40123/", "http://127.0.0.1:40124/ui/index.html?x=1"]
        refused = ["https://127.0.0.1:40123/", "http://127.0.0.1:40125/", "http://localhost:40123/",
                   "ws://127.0.0.1:40123/", "data:text/html,x", "blob:http://127.0.0.1:40123/x",
                   "file:///etc/passwd", "http://user@127.0.0.1:40123/", "http://127.0.0.1/",
                   "https://example.invalid/ping", "http://127.0.0.1:99999/", "http://127.0.0.1:040123/"]
        for url in allowed:
            with self.subTest(url=url):
                self.assertTrue(h.d48_allowed(url, ports))
        for url in refused:
            with self.subTest(url=url):
                self.assertFalse(h.d48_allowed(url, ports))

    def test_the_receipt_is_written_outside_the_checkout_only(self):
        self.assertFalse(h.outside_checkout(REPO))
        self.assertFalse(h.outside_checkout(REPO / "out"))
        with tempfile.TemporaryDirectory() as outside:
            self.assertTrue(h.outside_checkout(Path(outside)))
        self.assertEqual(h.main(["--out", str(REPO / "ui-e2e-out"), "--commit", COMMIT, "--legs", "pty"]), 2)
        self.assertFalse((REPO / "ui-e2e-out").exists())

    def test_a_bad_commit_or_browser_is_refused_before_anything_runs(self):
        with tempfile.TemporaryDirectory() as outside:
            self.assertEqual(h.main(["--out", outside, "--commit", "HEAD", "--legs", "pty"]), 2)
            self.assertEqual(h.main(["--out", outside, "--commit", COMMIT, "--browsers", "firefox"]), 2)
            self.assertEqual(h.main(["--out", outside, "--commit", COMMIT, "--legs", "gui"]), 2)
            self.assertEqual(list(Path(outside).iterdir()), [])


class TheModuleShipsNowhereAndKeepsItsSourceRules(unittest.TestCase):
    def test_the_wheel_and_the_sdist_leave_the_module_out(self):
        project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
        text = repr(project)
        rel = HARNESS.relative_to(REPO).as_posix()
        self.assertTrue(any(fnmatch.fnmatch(rel, pattern) for pattern in _strings(project)
                            if pattern.startswith("core/")), text[:300])
        self.assertTrue(any(fnmatch.fnmatch(rel[len("core/"):], pattern) for pattern in _strings(project)
                            if pattern.startswith("recursion_core/")), text[:300])

    def test_no_posix_only_module_is_imported_at_module_scope(self):
        for path in (HARNESS, PTY_TEST, Path(__file__)):
            with self.subTest(path=path.name):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                top = set()
                for node in tree.body:
                    if isinstance(node, ast.Import):
                        top.update(alias.name.partition(".")[0] for alias in node.names)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top.add(node.module.partition(".")[0])
                self.assertEqual(top & POSIX_ONLY, set())

    def test_no_failure_word_is_written_beside_a_code_key(self):
        # What a scan of the daemon's codes would read as one (UI-5): a string, or an UPPER_CASE name it resolves,
        # beside a "code" key, as a code= argument, or assigned to a name code.
        def word(value):
            return (isinstance(value, ast.Constant) and isinstance(value.value, str)) or (
                isinstance(value, ast.Name) and value.id.isupper())

        tree = ast.parse(HARNESS.read_text(encoding="utf-8"))
        found = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Dict):
                found += [node.lineno for key, value in zip(node.keys, node.values)
                          if isinstance(key, ast.Constant) and key.value == "code" and word(value)]
            elif isinstance(node, ast.keyword) and node.arg == "code" and word(node.value):
                found.append(node.value.lineno)
            elif isinstance(node, ast.Assign) and word(node.value):
                if any(isinstance(target, ast.Name) and target.id == "code" for target in node.targets):
                    found.append(node.lineno)
        self.assertEqual(found, [])

    def test_the_browser_leg_holds_no_test_file_and_only_ascii_lf_files(self):
        self.assertTrue(E2E.is_dir())
        # npm's own lock file of a local install is not one of the leg's files (node_modules is a folder).
        names = sorted(p.name for p in E2E.iterdir() if p.is_file() and p.name != "package-lock.json")
        self.assertEqual(names, ["check_e2e_a11y.mjs", "check_e2e_desktop.mjs", "check_e2e_gui.mjs",
                                 "harness_bridge.py", "package.json", "run_ui_e2e.mjs"])
        for name in names:
            with self.subTest(name=name):
                self.assertFalse(name.startswith("test_") or name.endswith(("_test.py", "_tests.py", ".test.py")))
                data = (E2E / name).read_bytes()
                self.assertTrue(all(byte < 128 for byte in data))
                self.assertNotIn(b"\r", data)
        spec = importlib.util.spec_from_file_location("ui_e2e_bridge_contract", E2E / "harness_bridge.py")
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)  # loads on every system: its GUI imports wait for Linux and a start
        index = (REPO / "desktop" / "ui" / "index.html").read_bytes()
        page = bridge.live_page()
        csp = [line for line in index.split(b"\n") if b"Content-Security-Policy" in line]
        self.assertEqual(len(csp), 1)
        self.assertIn(csp[0], page.split(b"\n"))  # the shipped CSP, connect-src 'none' and all
        self.assertEqual(page.replace(b'\n<script type="module" src="__harness_live.js"></script>', b""), index)


class EachRunReadsOnlyItsOwnLegs(unittest.TestCase):
    """A reused --out, the GUI of a darwin run, the GA budgets of the PTY leg and a CRLF checkout."""

    @staticmethod
    def timed_out(args, **kwargs):
        raise subprocess.TimeoutExpired(args, kwargs.get("timeout"))

    def test_a_stale_pass_in_a_reused_out_cannot_make_a_ga_receipt_green_when_the_leg_times_out(self):
        stale = "".join(json.dumps({"id": check_id, "engine": engine, "verdict": "PASS", "ms": 1, "word": "ok"}) + "\n"
                        for check_id, engine in h.PTY_ENGINE.items())
        with tempfile.TemporaryDirectory() as outside:
            out = Path(outside)
            (out / "pty-results.jsonl").write_text(stale, encoding="utf-8")
            with mock.patch.object(h.subprocess, "run", side_effect=self.timed_out):
                code = h.main(["--out", outside, "--commit", COMMIT, "--legs", "pty", "--gate", "ga"])
            written = json.loads((out / h.RECEIPT_NAME).read_text(encoding="ascii"))
            self.assertFalse((out / "pty-results.jsonl").exists())
        self.assertEqual(code, 1)
        self.assertEqual(written["verdict"], "red")
        self.assertEqual(written["totals"]["pass"], 0)
        self.assertGreaterEqual(written["totals"]["not_run"], 1)

    def test_the_browser_leg_starts_from_no_results_file_too(self):
        with tempfile.TemporaryDirectory() as outside:
            out = Path(outside)
            (out / "browser-results.jsonl").write_text(
                json.dumps({"id": "U2.1", "engine": "chromium", "verdict": "PASS", "ms": 1}) + "\n", encoding="utf-8")
            with mock.patch.object(h.subprocess, "run", side_effect=self.timed_out):
                path, absent = h.run_browser_leg(out, ["chromium"], screenshots=False, gate="ga", node="node")
            self.assertIsNone(absent)
            self.assertEqual(h.read_results(path), ([], {}, {}))

    def test_the_ga_gate_asks_the_pty_leg_for_its_strict_budgets(self):
        seen = []

        def child(args, **kwargs):
            seen.append(kwargs["env"].get(h.PERF_ENV))
            return subprocess.CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as outside, mock.patch.dict(os.environ, {h.PERF_ENV: "1"}), \
                mock.patch.object(h.subprocess, "run", side_effect=child):
            h.run_pty_leg(Path(outside), gate="ga")
            h.run_pty_leg(Path(outside), gate="progress")
            h.main(["--out", outside, "--commit", COMMIT, "--legs", "pty", "--gate", "ga"])
            h.main(["--out", outside, "--commit", COMMIT, "--legs", "pty", "--gate", "progress"])
        self.assertEqual(seen, ["1", None, "1", None])
        # The PTY leg holds its resize repaint to PTY_RESIZE_MS (and its Stop prompt p95) under that variable.
        source = PTY_TEST.read_text(encoding="utf-8")
        self.assertEqual(h.PERF_ENV, "RECURSION_UI_PERF_BUDGET")
        self.assertIn('PERF = os.environ.get("RECURSION_UI_PERF_BUDGET") == "1"', source)
        self.assertIn(f"PTY_RESIZE_MS = {h.PTY_RESIZE_MS}", source)
        self.assertIn("self.assertLessEqual(max(took), PTY_RESIZE_MS, took)", source)

    def test_an_absent_gui_on_darwin_waits_on_its_pillar_and_is_never_a_win32_pin(self):
        source = (E2E / "check_e2e_gui.mjs").read_text(encoding="utf-8")
        said = {platform: (verdict, word) for platform, verdict, word in re.findall(
            r'if \(platform === "(\w+)"\) return \{ verdict: "(\w+)", word: "(\w+)" \};', source)}
        said["linux"] = re.search(r'\n  return \{ verdict: "(\w+)", word: "(\w+)" \};\n\}', source).groups()
        self.assertEqual(said, {"win32": ("NOT_APPLICABLE", "no_device_door_on_win32"),
                                "darwin": ("NOT_RUN", h.PILLAR_ABSENT), "linux": ("FAIL", "gui_not_started")})
        node = shutil.which("node")
        if node:  # the same table, as node runs it
            url = (E2E / "check_e2e_gui.mjs").as_uri()
            script = (f'import {{ guiAbsent }} from "{url}";\n'
                      'const out = {};\n'
                      'for (const p of ["win32", "darwin", "linux"]) {\n'
                      '  const a = guiAbsent(p);\n'
                      '  out[p] = [a.verdict, a.word];\n'
                      '}\n'
                      'process.stdout.write(JSON.stringify(out));\n')
            done = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True,
                                  timeout=60, check=True)
            self.assertEqual({k: tuple(v) for k, v in json.loads(done.stdout).items()}, said)

        def gui(platform, stages=None):
            verdict, word = said[platform]
            results = [{"id": check_id, "engine": "webkit", "verdict": verdict, "word": word, "ms": 0}
                       for check_id in sorted(c for c in h.CHECK_SURFACE if c.startswith("U1."))]
            return {(c["verdict"], c["code"]) for c in h.normalize(results, platform, stages)}

        self.assertFalse(h.UI_STAGE_CAPS["CHECK4_darwin_daemon"])
        self.assertEqual(gui("darwin"), {("NOT_RUN", h.PILLAR_ABSENT)})
        self.assertEqual(gui("darwin", {"CHECK4_darwin_daemon": True}), {("FAIL", h.PILLAR_DECLARED_BUT_ABSENT)})
        self.assertEqual(gui("win32"), {("NOT_APPLICABLE", "no_device_door_on_win32")})
        self.assertEqual(gui("linux"), {("FAIL", "gui_overview_failed"), ("FAIL", "gui_auth_bypass"),
                                        ("FAIL", "gui_o7_read_failed"), ("FAIL", "gui_action_failed"),
                                        ("FAIL", "gui_stop_starved"), ("FAIL", "gui_csrf_accepted"),
                                        ("FAIL", "gui_offline_dishonest"), ("FAIL", "gui_xss_or_crash")})
        # The words the leg gave before (a win32 pin on every platform) still never turn a darwin run red.
        pinned = [{"id": f"U1.{n}", "engine": "chromium", "verdict": "NOT_APPLICABLE",
                   "word": "no_device_door_on_win32", "ms": 0} for n in range(1, 9)]
        darwin = h.normalize(pinned, "darwin")
        self.assertEqual({(c["verdict"], c["code"]) for c in darwin}, {("NOT_RUN", h.PILLAR_ABSENT)})
        self.assertEqual(h.verdict_of(darwin, {}, "progress"), "incomplete")
        self.assertEqual(set(h.PLATFORM_STAGES.values()) - set(h.UI_STAGE_CAPS), set())

    def test_the_live_page_is_the_shipped_index_byte_for_byte_with_crlf_line_ends_too(self):
        spec = importlib.util.spec_from_file_location("ui_e2e_bridge_crlf", E2E / "harness_bridge.py")
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)
        shipped = (REPO / "desktop" / "ui" / "index.html").read_bytes().replace(b"\r\n", b"\n")
        for index in (shipped, shipped.replace(b"\n", b"\r\n")):
            with self.subTest(crlf=b"\r\n" in index), tempfile.TemporaryDirectory() as folder:
                (Path(folder) / "index.html").write_bytes(index)
                with mock.patch.object(bridge, "UI", Path(folder)):
                    page = bridge.live_page()
                self.assertEqual(page.replace(b'\n<script type="module" src="__harness_live.js"></script>', b""),
                                 index)
        rules = (REPO / ".gitattributes").read_text(encoding="utf-8").splitlines()
        self.assertIn("desktop/tests/e2e/** text eol=lf", rules)


class TheDarwinGuiAtEachGate(unittest.TestCase):
    """An absent GUI on darwin is NOT_RUN pillar_absent: never red at progress, never green at GA, and the win32 and
    Linux rules stay as strict as they were."""

    def gui_checks(self, platform, verdict, word, stages=None):
        results = [{"id": f"U1.{n}", "engine": engine, "verdict": verdict, "word": word, "ms": 0}
                   for engine in h.BROWSER_ENGINES for n in range(1, 9)]
        return h.normalize(results, platform, stages)

    def test_darwin_is_incomplete_at_progress_and_red_at_ga_with_no_failure(self):
        checks = self.gui_checks("darwin", "NOT_RUN", h.PILLAR_ABSENT)
        progress = receipt(checks, platform="darwin")
        at_ga = receipt(checks, platform="darwin", gate="ga")
        self.assertEqual((progress["verdict"], progress["totals"]["fail"], progress["totals"]["not_run"]),
                         ("incomplete", 0, 16))
        self.assertEqual((at_ga["verdict"], at_ga["totals"]["fail"], at_ga["totals"]["not_run"]), ("red", 0, 16))
        rules = h.load_rules(REPO)
        h.validate(progress, rules)
        h.validate(at_ga, rules)
        # A GUI check darwin never reported waits on the same pillar.
        missing = h.fill_missing([], [("U1.1", "webkit")], "darwin")
        self.assertEqual((missing[0]["verdict"], missing[0]["code"]), ("NOT_RUN", h.PILLAR_ABSENT))
        self.assertEqual(h.fill_missing([], [("U1.1", "webkit")], "darwin", {"CHECK4_darwin_daemon": True})[0]["code"],
                         h.RESULT_ABSENT)

    def test_win32_keeps_its_pin_and_linux_keeps_its_failure_at_ga(self):
        win32 = receipt(self.gui_checks("win32", "NOT_APPLICABLE", "no_device_door_on_win32"), platform="win32",
                        gate="ga")
        self.assertEqual((win32["verdict"], win32["totals"]["not_applicable"]), ("green", 16))
        linux = receipt(self.gui_checks("linux", "FAIL", "gui_not_started"), gate="ga")
        self.assertEqual((linux["verdict"], linux["totals"]["fail"]), ("red", 16))
        # The win32 pin word on another platform buys nothing: an unlisted NOT_APPLICABLE is a FAIL.
        stray = receipt(self.gui_checks("linux", "NOT_APPLICABLE", "no_device_door_on_win32"))
        self.assertEqual((stray["verdict"], stray["totals"]["fail"]), ("red", 16))


class AMeasuredResizeIsHeldToItsBudgetAtGa(unittest.TestCase):
    """U3.2 records its slowest repaint (pty_resize_max); GA fails it over PTY_RESIZE_MS whatever the child said."""

    @staticmethod
    def slow_leg(perf):
        def child(args, **kwargs):
            perf.append(kwargs["env"].get(h.PERF_ENV))
            with mock.patch.dict(os.environ, {h.RESULTS_ENV: kwargs["env"][h.RESULTS_ENV]}):
                pty_leg.record("U3.2", "pty", "PASS", 700)  # the child's own line writers, as the leg writes them
                pty_leg.record_latency("pty_resize_max", 600)
            return subprocess.CompletedProcess(args, 0)
        return child

    def test_a_600_ms_repaint_passes_progress_and_fails_ga(self):
        self.assertEqual((h.LATENCY_BUDGETS["pty_resize_max"], h.LATENCY_OWNERS["pty_resize_max"]),
                         (h.PTY_RESIZE_MS, "U3.2"))
        checks = [h._check_record("U3.2", "tui", "pty", "PASS", 700)]
        progress = receipt(checks, latency={"pty_resize_max": 600})
        self.assertEqual((progress["verdict"], progress["checks"][0]["verdict"]), ("green", "PASS"))
        self.assertEqual(progress["latency_ms"]["pty_resize_max"], 600)
        at_ga = receipt(checks, latency={"pty_resize_max": 600}, gate="ga")
        self.assertEqual((at_ga["verdict"], at_ga["checks"][0]["verdict"], at_ga["checks"][0]["code"]),
                         ("red", "FAIL", "pty_resize_broken"))
        self.assertEqual(receipt(checks, latency={"pty_resize_max": 500}, gate="ga")["verdict"], "green")
        rules = h.load_rules(REPO)
        h.validate(progress, rules)
        h.validate(at_ga, rules)

    def test_the_legs_own_resize_line_reaches_the_receipt_through_main(self):
        perf, written = [], {}
        for gate in ("progress", "ga"):
            with tempfile.TemporaryDirectory() as outside, mock.patch.dict(os.environ, {h.PERF_ENV: ""}), \
                    mock.patch.object(h.subprocess, "run", side_effect=self.slow_leg(perf)):
                code = h.main(["--out", outside, "--commit", COMMIT, "--legs", "pty", "--gate", gate])
                written[gate] = (code, json.loads((Path(outside) / h.RECEIPT_NAME).read_text(encoding="ascii")))
        self.assertEqual(perf, [None, "1"])
        for gate, (code, value) in written.items():
            with self.subTest(gate=gate):
                u32 = [c for c in value["checks"] if c["id"] == "U3.2"]
                self.assertEqual(value["latency_ms"]["pty_resize_max"], 600)
                if gate == "ga":
                    self.assertEqual((code, value["verdict"]), (1, "red"))
                    self.assertEqual([(c["verdict"], c["code"]) for c in u32], [("FAIL", "pty_resize_broken")])
                else:
                    self.assertEqual((code, value["verdict"]), (0, "incomplete"))
                    self.assertEqual([(c["verdict"], c["code"]) for c in u32], [("PASS", "ok")])

    def test_u32_records_its_slowest_repaint_before_its_own_assert(self):
        source = PTY_TEST.read_text(encoding="utf-8")
        line = 'record_latency("pty_resize_max", int(max(took)))'
        self.assertEqual(source.count(line), 1)
        self.assertLess(source.index(line), source.index("self.assertLessEqual(max(took), PTY_RESIZE_MS, took)"))


class TheConPtyCheckHasNoPipeStandIn(unittest.TestCase):
    """U3.7 on win32 is NOT_RUN pillar_absent until a real pseudoconsole lane exists; a pipe or --plain PASS cannot
    count, at progress or at GA."""

    reported = [{"id": "U3.7", "engine": "conpty", "verdict": "PASS", "word": "ok", "ms": 40}]

    def test_a_reported_conpty_pass_on_win32_waits_on_its_pillar(self):
        self.assertFalse(h.UI_STAGE_CAPS["TUI_win32_conpty_driver"])
        self.assertEqual(h.PLATFORM_STAGES[("U3.7", "win32")], "TUI_win32_conpty_driver")
        held = h.normalize(self.reported, "win32")
        self.assertEqual([(c["verdict"], c["code"]) for c in held], [("NOT_RUN", h.PILLAR_ABSENT)])
        self.assertEqual(receipt(held, platform="win32", gate="ga")["verdict"], "red")
        self.assertEqual(receipt(held, platform="win32")["totals"]["pass"], 0)
        missing = h.fill_missing([], [("U3.7", "conpty")], "win32")
        self.assertEqual([(c["verdict"], c["code"]) for c in missing], [("NOT_RUN", h.PILLAR_ABSENT)])
        on = {"TUI_win32_conpty_driver": True}  # once the lane is real, its own PASS and FAIL count
        self.assertEqual(h.normalize(self.reported, "win32", on)[0]["verdict"], "PASS")
        pinned = [dict(self.reported[0], verdict="NOT_APPLICABLE", word="conpty_is_win32_only")]
        self.assertEqual(h.normalize(pinned, "win32", on)[0]["code"], h.PILLAR_DECLARED_BUT_ABSENT)
        for platform in ("linux", "darwin"):
            with self.subTest(platform=platform):
                self.assertEqual(h.fill_missing([], [("U3.7", "conpty")], platform)[0]["code"],
                                 "conpty_is_win32_only")

    def test_a_pipe_lane_pass_through_main_on_win32_is_never_a_pass(self):
        def child(args, **kwargs):
            with mock.patch.dict(os.environ, {h.RESULTS_ENV: kwargs["env"][h.RESULTS_ENV]}):
                pty_leg.record("U3.7", "conpty", "PASS", 40)  # what the earlier CREATE_NEW_CONSOLE pipe lane wrote
            return subprocess.CompletedProcess(args, 0)

        for gate in ("progress", "ga"):
            with self.subTest(gate=gate), tempfile.TemporaryDirectory() as outside, \
                    mock.patch.object(h, "platform_word", return_value="win32"), \
                    mock.patch.object(h.subprocess, "run", side_effect=child):
                code = h.main(["--out", outside, "--commit", COMMIT, "--legs", "pty", "--gate", gate])
                value = json.loads((Path(outside) / h.RECEIPT_NAME).read_text(encoding="ascii"))
                u37 = [(c["verdict"], c["code"]) for c in value["checks"] if c["id"] == "U3.7"]
                self.assertEqual(u37, [("NOT_RUN", h.PILLAR_ABSENT)])
                self.assertEqual((code, value["verdict"]), (1, "red") if gate == "ga" else (0, "incomplete"))

    def test_the_pty_leg_writes_no_u37_line_and_runs_no_console_stand_in(self):
        source = PTY_TEST.read_text(encoding="utf-8")
        tree = ast.parse(source)
        said, plain = {}, []
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            for item in node.body:
                if isinstance(item, ast.Assign) and isinstance(item.value, ast.Tuple) \
                        and isinstance(item.targets[0], ast.Tuple):
                    names = [t.id for t in item.targets[0].elts if isinstance(t, ast.Name)]
                    values = [v.value for v in item.value.elts if isinstance(v, ast.Constant)]
                    said[node.name] = dict(zip(names, values))
            if any(isinstance(n, ast.Constant) and n.value == "--plain" for n in ast.walk(node)):
                plain.append(node.name)
        self.assertNotIn("U3.7", [fields.get("CHECK") for fields in said.values()])
        self.assertNotIn("conpty", [fields.get("ENGINE") for fields in said.values()])
        self.assertEqual(plain, ["U36PlainCrossOs"])
        for word in ("CREATE_NEW_CONSOLE", "RECURSION_CONPTY_TEST", "creationflags"):
            self.assertNotIn(word, source)


class ARelativeOutIsMadeAbsoluteFirst(unittest.TestCase):
    """--out ../ui-e2e from the checkout's root: checked, and given to both legs, as the one absolute folder."""

    def setUp(self):
        base = tempfile.TemporaryDirectory()
        self.addCleanup(base.cleanup)
        self.base = Path(os.path.realpath(base.name))
        self.checkout = self.base / "checkout"
        self.e2e = self.checkout / "desktop" / "tests" / "e2e"
        self.e2e.mkdir(parents=True)
        self.addCleanup(os.chdir, os.getcwd())  # runs before the folder above is taken away
        self.calls = []

    def child(self, args, **kwargs):
        self.calls.append((list(args), kwargs.get("cwd"), dict(kwargs.get("env") or {})))
        return subprocess.CompletedProcess(args, 0)

    def run_main(self, where, out):
        os.chdir(where)
        with mock.patch.object(h, "REPO_ROOT", self.checkout), mock.patch.object(h, "E2E_DIR", self.e2e), \
                mock.patch.object(h.subprocess, "run", side_effect=self.child), \
                mock.patch.object(h.shutil, "which", return_value="node"), \
                mock.patch.object(h, "outside_checkout", wraps=h.outside_checkout) as rule:
            code = h.main(["--out", out, "--commit", COMMIT])
        return code, rule

    def test_both_legs_and_the_folder_rule_see_the_same_absolute_folder(self):
        code, rule = self.run_main(self.checkout, os.path.join("..", "ui-e2e"))
        want = self.base / "ui-e2e"
        self.assertEqual(code, 0)
        checked = rule.call_args.args[0]
        self.assertTrue(checked.is_absolute())
        self.assertEqual(checked, want)
        (pty_args, pty_cwd, pty_env), (node_args, node_cwd, _) = self.calls
        self.assertEqual(pty_env[h.RESULTS_ENV], str(want / "pty-results.jsonl"))
        self.assertEqual(node_cwd, str(self.e2e))
        self.assertEqual(node_args[node_args.index("--out") + 1], str(want))
        self.assertEqual(node_args[node_args.index("--results") + 1], str(want / "browser-results.jsonl"))
        self.assertTrue((want / h.RECEIPT_NAME).is_file())
        self.assertFalse((self.e2e.parent / "ui-e2e").exists())

    def test_a_relative_out_that_lands_inside_the_checkout_is_refused_before_anything_runs(self):
        code, rule = self.run_main(self.e2e, os.path.join("..", "ui-e2e"))
        self.assertEqual(code, 2)
        self.assertEqual(rule.call_args.args[0], self.e2e.parent / "ui-e2e")
        self.assertEqual(self.calls, [])
        self.assertFalse((self.e2e.parent / "ui-e2e").exists())

    def test_each_leg_makes_its_folder_absolute_too(self):
        os.chdir(self.base)
        (self.base / "rel").mkdir()
        with mock.patch.object(h.subprocess, "run", side_effect=self.child):
            pty_results = h.run_pty_leg(Path("rel"))
            node_results, absent = h.run_browser_leg(Path("rel"), ["chromium"], screenshots=True, gate="progress",
                                                     node="node")
        self.assertIsNone(absent)
        self.assertEqual((pty_results, node_results),
                         (self.base / "rel" / "pty-results.jsonl", self.base / "rel" / "browser-results.jsonl"))
        node_args = self.calls[1][0]
        self.assertEqual(node_args[node_args.index("--out") + 1], str(self.base / "rel"))


class ATrappedEventOutlivesItsDocument(unittest.TestCase):
    """UH-1 across documents: a CSP violation or an unhandled rejection seen by a document that a navigation or a
    reload replaced, or by a page no longer open, still reaches the run's counters, and no event counts twice. Node
    runs the leg's own environment().open() and TRAPS against a stand-in browser whose documents are node:vm realms;
    each "n" is a new document whose init script runs again, as in a real navigation."""

    # c: a CSP violation, r: an unhandled rejection, n: a new document, q: a new document whose reports never
    # arrive (done() must read it), g: the page leaves context.pages() before done().
    STEPS = {"navigated": "c n", "both": "c c r n c c c r", "unreported": "q c c r", "gone": "c r g",
             "reloads": "c n c n n"}
    WANT = {"navigated": [1, 0], "both": [5, 2], "unreported": [2, 1], "gone": [1, 1], "reloads": [2, 0]}
    SCRIPT = """import vm from "node:vm";
import { environment } from "MODULE_URL";

const stub = (target) => new Proxy(target, {
  get: (t, k) => (k in t || k === "then" ? t[k] : async () => {}),
});

class Page {
  constructor(context) { this.context = context; this.doc = null; }
  on() {}
  navigate(reporting = true) {
    const target = new EventTarget();
    const realm = { addEventListener: (...a) => target.addEventListener(...a) };
    const binding = this.context.bindings.get("__uiE2eReport");
    if (binding && reporting) {
      realm.__uiE2eReport = (...a) => {
        binding({ context: this.context, page: this }, ...a);
        return Promise.reject(new Error("the reply finds no document"));
      };
    }
    vm.createContext(realm);
    for (const script of this.context.scripts) vm.runInContext(`(${script})()`, realm);
    this.doc = { realm, fire: (type) => target.dispatchEvent(new Event(type)) };
  }
  async evaluate(fn) { return vm.runInContext(`(${fn})()`, this.doc.realm); }
}

class Context {
  constructor() { this.bindings = new Map(); this.scripts = []; this.live = []; }
  async exposeBinding(name, callback) { this.bindings.set(name, callback); }
  async addInitScript(script) { this.scripts.push(String(script)); }
  async newPage() { const page = stub(new Page(this)); page.navigate(); this.live.push(page); return page; }
  pages() { return this.live; }
}

async function run(steps) {
  const made = [];
  const browser = { newContext: async () => { const c = stub(new Context()); made.push(c); return c; } };
  const env = environment(browser, "chromium", { screenshots: false, stages: {} }, { ui_port: 1, gui_port: 2 });
  const opened = await env.open();
  for (const step of steps.split(" ")) {
    if (step === "c") opened.page.doc.fire("securitypolicyviolation");
    else if (step === "r") opened.page.doc.fire("unhandledrejection");
    else if (step === "n") opened.page.navigate();
    else if (step === "q") opened.page.navigate(false);
    else if (step === "g") made[0].live.length = 0;
  }
  await opened.done(null);
  return env.counters;
}

const out = {};
for (const [name, steps] of Object.entries(STEPS_JSON)) out[name] = await run(steps);
process.stdout.write(JSON.stringify(out));
"""

    def node(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not on PATH")
        return node

    def test_every_mjs_of_the_leg_passes_node_check_and_stays_ascii_lf(self):
        node = self.node()
        names = sorted(p.name for p in E2E.glob("*.mjs"))
        self.assertEqual(names, ["check_e2e_a11y.mjs", "check_e2e_desktop.mjs", "check_e2e_gui.mjs",
                                 "run_ui_e2e.mjs"])
        for name in names:
            with self.subTest(name=name):
                data = (E2E / name).read_bytes()
                self.assertTrue(all(byte < 128 for byte in data))
                self.assertNotIn(b"\r", data)
                done = subprocess.run([node, "--check", str(E2E / name)], capture_output=True, text=True,
                                      timeout=60)
                self.assertEqual(done.returncode, 0, done.stderr)

    def test_an_event_before_a_navigation_is_kept_and_none_counts_twice(self):
        node = self.node()
        script = self.SCRIPT.replace("MODULE_URL", (E2E / "run_ui_e2e.mjs").as_uri())
        script = script.replace("STEPS_JSON", json.dumps(self.STEPS))
        done = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True,
                              timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)  # an unhandled reply rejection would end node non-zero
        counted = json.loads(done.stdout)
        got = {name: [c["csp_violations"], c["unhandled_rejections"]] for name, c in counted.items()}
        self.assertEqual(got, self.WANT)
        for name, c in counted.items():
            with self.subTest(name=name):
                self.assertEqual({k: v for k, v in c.items() if k not in ("csp_violations", "unhandled_rejections")},
                                 {"console_errors": 0, "page_errors": 0, "d48_blocked_requests": 0,
                                  "axe_critical_serious": 0})


class AnOmittedLegStaysInTheReceipt(unittest.TestCase):
    """A run of one leg (--legs pty or --legs browser): every check of the leg left out stays in the receipt as
    NOT_RUN leg_omitted, so the run is never green, --gate ga turns it red, and each browser the receipt names has
    its checks there. The legs that ran keep what they gave; a run of both legs gives no leg_omitted at all."""

    def child(self, args, **kwargs):
        if "--results" in args:  # the browser leg: every check of every engine asked, PASS, and zero counters
            engines = args[args.index("--browsers") + 1].split(",")
            lines = [{"id": check_id, "engine": engine, "verdict": "PASS", "word": "ok", "ms": 5}
                     for check_id, engine in h.expected_checks(engines) if engine in h.BROWSER_ENGINES]
            lines += [{"engine": engine, "counters": dict.fromkeys(h.COUNTERS, 0)} for engine in engines]
            Path(args[args.index("--results") + 1]).write_text("".join(json.dumps(line) + "\n" for line in lines),
                                                               encoding="utf-8")
        else:  # the TUI leg passes every check it gives on Linux (it writes no U3.7 line)
            with mock.patch.dict(os.environ, {h.RESULTS_ENV: kwargs["env"][h.RESULTS_ENV]}):
                for check_id, engine in h.PTY_ENGINE.items():
                    if check_id != "U3.7":
                        pty_leg.record(check_id, engine, "PASS", 5)
        return subprocess.CompletedProcess(args, 0)

    def run_main(self, legs, gate, browsers="chromium,webkit", stages=None):
        with tempfile.TemporaryDirectory() as outside, \
                mock.patch.object(h, "platform_word", return_value="linux"), \
                mock.patch.object(h.shutil, "which", return_value="node"), \
                mock.patch.dict(h.UI_STAGE_CAPS, stages or {}), \
                mock.patch.object(h.subprocess, "run", side_effect=self.child):
            code = h.main(["--out", outside, "--commit", COMMIT, "--legs", legs, "--gate", gate,
                           "--browsers", browsers])
            value = json.loads((Path(outside) / h.RECEIPT_NAME).read_text(encoding="ascii"))
        h.validate(value, h.load_rules(REPO))
        return code, value

    def omitted(self, value):
        return sorted((c["id"], c["engine"]) for c in value["checks"] if c["code"] == h.LEG_OMITTED)

    def test_a_pty_run_at_ga_is_red_and_keeps_every_browser_check_as_not_run(self):
        code, value = self.run_main("pty", "ga")
        self.assertEqual((code, value["verdict"]), (1, "red"))
        browser = [c for c in value["checks"] if c["engine"] in h.BROWSER_ENGINES]
        self.assertEqual({(c["verdict"], c["code"]) for c in browser}, {("NOT_RUN", h.LEG_OMITTED)})
        self.assertEqual(self.omitted(value), sorted(
            pair for pair in h.expected_checks(["chromium", "webkit"]) if pair[1] in h.BROWSER_ENGINES))
        self.assertEqual({c["surface"] for c in browser}, {"gui", "desktop", "cross"})
        self.assertEqual(value["totals"], {"pass": 6, "fail": 0, "not_run": 52, "not_applicable": 1})
        tui = sorted((c["id"], c["verdict"], c["code"]) for c in value["checks"] if c["surface"] == "tui")
        self.assertEqual(tui, [(f"U3.{n}", "PASS", "ok") for n in range(1, 7)]
                         + [("U3.7", "NOT_APPLICABLE", "conpty_is_win32_only")])
        # The browsers the receipt names are the ones asked, and each has all its checks there, none of them run.
        self.assertEqual(value["browsers"], ["chromium", "webkit"])
        for engine in value["browsers"]:
            with self.subTest(engine=engine):
                self.assertEqual(sum(1 for c in browser if c["engine"] == engine), 8 + 11 + 7)

    def test_a_pty_run_at_progress_is_incomplete_never_green(self):
        code, value = self.run_main("pty", "progress")
        self.assertEqual((code, value["verdict"]), (0, "incomplete"))
        self.assertEqual(value["totals"], {"pass": 6, "fail": 0, "not_run": 52, "not_applicable": 1})
        self.assertEqual(len(self.omitted(value)), 52)
        self.assertEqual(value["browsers"], ["chromium", "webkit"])

    def test_a_browser_run_at_ga_is_red_and_keeps_every_tui_check_as_not_run(self):
        built = dict.fromkeys(h.UI_STAGE_CAPS, True)  # every pillar on, so each browser PASS stays a PASS
        code, value = self.run_main("browser", "ga", browsers="chromium", stages=built)
        self.assertEqual((code, value["verdict"]), (1, "red"))
        tui = sorted((c["id"], c["engine"], c["verdict"], c["code"]) for c in value["checks"] if c["surface"] == "tui")
        self.assertEqual(tui, sorted((check_id, engine, "NOT_RUN", h.LEG_OMITTED)
                                     for check_id, engine in h.PTY_ENGINE.items()))
        self.assertEqual(value["totals"], {"pass": 26, "fail": 0, "not_run": 7, "not_applicable": 0})
        self.assertEqual(value["browsers"], ["chromium"])
        # "gui" is no leg name: it is still refused before anything runs.
        with tempfile.TemporaryDirectory() as outside:
            self.assertEqual(h.main(["--out", outside, "--commit", COMMIT, "--legs", "gui", "--gate", "ga"]), 2)
            self.assertEqual(list(Path(outside).iterdir()), [])

    def test_a_browser_run_at_progress_is_incomplete_never_green(self):
        built = dict.fromkeys(h.UI_STAGE_CAPS, True)
        code, value = self.run_main("browser", "progress", browsers="chromium", stages=built)
        self.assertEqual((code, value["verdict"]), (0, "incomplete"))
        self.assertEqual(self.omitted(value), sorted(h.PTY_ENGINE.items()))

    def test_a_run_of_both_legs_gives_no_leg_omitted_and_can_be_green_at_ga(self):
        built = dict.fromkeys(h.UI_STAGE_CAPS, True)
        code, value = self.run_main("pty,browser", "ga", stages=built)
        self.assertEqual((code, value["verdict"]), (0, "green"))
        self.assertEqual(self.omitted(value), [])
        self.assertEqual(value["totals"], {"pass": 58, "fail": 0, "not_run": 0, "not_applicable": 1})


class TheGuiStopBudgetIsHeldAtGaOnly(unittest.TestCase):
    """U1.5 measures its Stop under load at every gate and holds it to GUI_PAGE_MS at GA only, as enforce_latency
    does in the harness (UH-6); its status, the Stop shown and the Stop counted once stay asserted at every gate.
    The harness hands the leg its --gate; the leg's own default is progress."""

    SCRIPT = """import net from "node:net";

let clock = 0;
Object.defineProperty(globalThis, "performance", { value: { now: () => clock }, configurable: true, writable: true });
const { run } = await import("GUI_URL");
const { environment, parseArgs } = await import("RUN_URL");

const server = net.createServer((socket) => { socket.on("error", () => {}); socket.unref(); });
await new Promise((go) => server.listen(0, "127.0.0.1", go));
server.unref();

async function leg(gate, stopMs, status) {
  const stops = [];
  const waits = [];
  const records = [];
  const latency = {};
  const answer = { status: () => status, headers: () => ({}) };
  const page = new Proxy({
    goto: async () => answer,
    waitForNavigation: async (options) => { waits.push(options?.timeout ?? null); return answer; },
    click: async (selector) => { if (selector.startsWith("#stop-h")) { clock += stopMs; stops.push(gate); } },
    textContent: async (selector) => (selector === '[role="status"]' ? "Stop state: stopped" : ""),
  }, { get: (t, k) => (k in t || k === "then" ? t[k] : async () => {}) });
  const env = {
    engine: "chromium", args: { gate }, records,
    info: { gui_port: server.address().port, platform: "linux", token: "t" },
    gui: (path) => path, ui: (path) => path,
    mode: async () => {}, state: async () => ({ stops: [...stops] }),
    open: async () => ({ page, done: async () => {} }),
    record: (id, verdict, word, ms) => { records.push({ id, verdict, word, ms: Math.round(ms) }); },
    measure: (name, value) => { latency[name] = Math.max(latency[name] ?? 0, Math.round(value)); },
  };
  await run(env);
  return { u15: records.filter((r) => r.id === "U1.5"), latency, waits: waits.filter((w) => w !== null) };
}

const base = ["--python", "p", "--out", "o", "--results", "r"];
const out = {
  progress_slow: await leg("progress", 2500, 200),
  ga_slow: await leg("ga", 2500, 200),
  ga_quick: await leg("ga", 1500, 200),
  progress_refused: await leg("progress", 2500, 503),
  default_gate: environment({}, "chromium", parseArgs(base), { ui_port: 1 }).args.gate,
  ga_gate: environment({}, "chromium", parseArgs([...base, "--gate", "ga"]), { ui_port: 1 }).args.gate,
};
process.stdout.write(JSON.stringify(out));
"""

    def test_the_budget_assert_waits_for_ga_in_the_source(self):
        source = (E2E / "check_e2e_gui.mjs").read_text(encoding="utf-8")
        held = 'if (env.args.gate === "ga") need(took <= STOP_UNDER_LOAD_MS, "gui_stop_starved", '
        self.assertEqual(source.count("need(took <= STOP_UNDER_LOAD_MS"), 1)
        self.assertEqual(source.count(held), 1)
        self.assertLess(source.index('env.measure("gui_stop_under_load_max", took);'), source.index(held))
        for kept in ("timeout: STOP_UNDER_LOAD_MS * 3", 'need(answer.status() === 200, "gui_stop_starved"',
                     '"Stop not counted once"', "const STOP_UNDER_LOAD_MS = 2000; // GUI_PAGE_MS"):
            with self.subTest(kept=kept):
                self.assertEqual(source.count(kept), 1)
        self.assertEqual((h.GUI_PAGE_MS, h.LATENCY_OWNERS["gui_stop_under_load_max"]), (2000, "U1.5"))
        # The other latency asserts of the legs already wait for GA: U2.6 here, U3.2 and U3.4 under PERF.
        desktop = (E2E / "check_e2e_desktop.mjs").read_text(encoding="utf-8")
        self.assertIn('if (env.args.gate === "ga" && p95 > STOP_CONFIRM_P95_MS) {', desktop)
        pty = PTY_TEST.read_text(encoding="utf-8")
        self.assertEqual(pty.count("        if PERF:\n            self.assertLessEqual("), 2)

    def test_the_harness_hands_its_gate_to_the_browser_leg(self):
        seen = []

        def child(args, **kwargs):
            seen.append(args[args.index("--gate") + 1])
            return subprocess.CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as outside, mock.patch.object(h.subprocess, "run", side_effect=child):
            for gate in ("progress", "ga"):
                h.run_browser_leg(Path(outside), ["chromium"], screenshots=False, gate=gate, node="node")
        self.assertEqual(seen, ["progress", "ga"])

    def test_a_slow_stop_passes_progress_and_fails_ga_as_node_runs_it(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not on PATH")
        script = self.SCRIPT.replace("GUI_URL", (E2E / "check_e2e_gui.mjs").as_uri())
        script = script.replace("RUN_URL", (E2E / "run_ui_e2e.mjs").as_uri())
        done = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True,
                              timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        said = json.loads(done.stdout)

        def u15(verdict, word, ms):
            return {"u15": [{"id": "U1.5", "verdict": verdict, "word": word, "ms": ms}],
                    "latency": {"gui_stop_under_load_max": ms}, "waits": [6000]}

        self.assertEqual(said["progress_slow"], u15("PASS", "ok", 2500))
        self.assertEqual(said["ga_slow"], u15("FAIL", "gui_stop_starved", 2500))
        self.assertEqual(said["ga_quick"], u15("PASS", "ok", 1500))
        self.assertEqual(said["progress_refused"], u15("FAIL", "gui_stop_starved", 2500))
        self.assertEqual((said["default_gate"], said["ga_gate"]), ("progress", "ga"))
        # The parent reads the same lines: green at progress, and the measured 2500 ms fails U1.5 at GA.
        checks = h.normalize([dict(r, engine="chromium") for r in said["progress_slow"]["u15"]], "linux")
        latency = said["progress_slow"]["latency"]
        progress = receipt(checks, latency=latency)
        at_ga = receipt(checks, latency=latency, gate="ga")
        self.assertEqual((progress["verdict"], progress["checks"][0]["verdict"]), ("green", "PASS"))
        self.assertEqual((at_ga["verdict"], at_ga["checks"][0]["verdict"], at_ga["checks"][0]["code"]),
                         ("red", "FAIL", "gui_stop_starved"))
        self.assertEqual(progress["latency_ms"]["gui_stop_under_load_max"], 2500)


# The checkout's HEAD as the tests above see it. They run main() on the synthetic COMMIT, so for the length of this
# module the harness reads COMMIT as the HEAD; TheReceiptCommitIsTheCheckoutsHead puts the real reader back and
# runs it against checkouts it makes.
REAL_CHECKOUT_HEAD = h.checkout_head
_HEAD_PIN = []


def setUpModule():
    pin = mock.patch.object(h, "checkout_head", return_value=COMMIT)
    pin.start()
    _HEAD_PIN.append(pin)


def tearDownModule():
    _HEAD_PIN.pop().stop()


class TheReceiptCommitIsTheCheckoutsHead(unittest.TestCase):
    """--commit (or RECURSION_COMMIT) is read against the checkout's own HEAD (git rev-parse HEAD) before either leg
    runs. A well formed commit of another candidate, or one left in RECURSION_COMMIT by an earlier run, is refused
    with exit 2, no leg started and nothing written; a HEAD that cannot be read refuses every commit, the true one
    too. Each test makes its own checkout, so it holds on an exported tree with no .git as well."""

    STALE = "0" * 40

    def git(self, folder, *args):
        env = {name: value for name, value in os.environ.items() if not name.upper().startswith("GIT_")}
        done = subprocess.run(["git", "-C", str(folder), "-c", "user.name=ui", "-c", "user.email=ui", "-c",
                               "commit.gpgsign=false", *args], env=env, capture_output=True, text=True, check=True,
                              timeout=60)
        return done.stdout.strip()

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.checkout = self.work / "checkout"
        self.checkout.mkdir()
        self.git(self.checkout, "init", "-q")
        self.git(self.checkout, "commit", "-q", "--allow-empty", "--no-verify", "-m", "earlier")
        self.earlier = self.git(self.checkout, "rev-parse", "HEAD")
        self.git(self.checkout, "commit", "-q", "--allow-empty", "--no-verify", "-m", "candidate")
        self.head = self.git(self.checkout, "rev-parse", "HEAD")
        self.assertRegex(self.head, r"^[0-9a-f]{40}$")
        self.assertNotEqual(self.head, self.earlier)
        self.out = self.work / "out"
        self.out.mkdir()
        self.legs = []
        for patcher in (mock.patch.object(h, "checkout_head", REAL_CHECKOUT_HEAD),
                        mock.patch.object(h, "REPO_ROOT", self.checkout),
                        mock.patch.object(h, "platform_word", return_value="linux"),
                        mock.patch.object(h, "run_pty_leg", side_effect=self.pty_leg),
                        mock.patch.object(h, "run_browser_leg", side_effect=self.browser_leg),
                        mock.patch.dict(os.environ, {"RECURSION_COMMIT": ""})):
            patcher.start()
            self.addCleanup(patcher.stop)

    def pty_leg(self, out, **kwargs):
        self.legs.append("pty")
        return Path(out) / "pty-results.jsonl"

    def browser_leg(self, out, browsers, **kwargs):
        self.legs.append("browser")
        return Path(out) / "browser-results.jsonl", None

    def run_main(self, *extra):
        import io

        said = io.StringIO()
        with mock.patch.object(h.sys, "stderr", said):
            code = h.main(["--out", str(self.out), *extra])
        return code, said.getvalue()

    def assert_refused(self, code, said, commit):
        self.assertEqual(code, 2)
        self.assertEqual(self.legs, [])
        self.assertEqual(list(self.out.iterdir()), [])
        self.assertIn("refused: --commit (or RECURSION_COMMIT) " + commit, said)
        self.assertIn("nothing was run", said)

    def test_the_reader_gives_the_checkouts_own_head(self):
        self.assertEqual(h.checkout_head(self.checkout), self.head)
        # A GIT_DIR left in the environment does not point the read at another repository.
        other = self.work / "other"
        other.mkdir()
        self.git(other, "init", "-q")
        self.git(other, "commit", "-q", "--allow-empty", "--no-verify", "-m", "other")
        with mock.patch.dict(os.environ, {"GIT_DIR": str(other / ".git")}):
            self.assertEqual(h.checkout_head(self.checkout), self.head)

    def test_the_head_given_by_commit_runs_both_legs_and_is_the_receipts_commit(self):
        code, said = self.run_main("--commit", self.head)
        self.assertEqual((code, said), (0, ""))
        self.assertEqual(self.legs, ["pty", "browser"])
        value = json.loads((self.out / h.RECEIPT_NAME).read_text(encoding="ascii"))
        self.assertEqual(value["recursion_commit"], self.head)
        self.assertEqual(value["verdict"], "incomplete")

    def test_the_head_given_by_recursion_commit_runs_both_legs_and_is_the_receipts_commit(self):
        with mock.patch.dict(os.environ, {"RECURSION_COMMIT": self.head}):
            code, said = self.run_main()
        self.assertEqual((code, said), (0, ""))
        self.assertEqual(self.legs, ["pty", "browser"])
        value = json.loads((self.out / h.RECEIPT_NAME).read_text(encoding="ascii"))
        self.assertEqual(value["recursion_commit"], self.head)

    def test_a_commit_flag_that_is_not_the_head_is_refused_before_either_leg(self):
        for commit in (self.STALE, self.earlier, COMMIT):
            for legs in ("pty,browser", "pty", "browser"):
                with self.subTest(commit=commit, legs=legs):
                    code, said = self.run_main("--commit", commit, "--legs", legs, "--gate", "ga")
                    self.assert_refused(code, said, commit)
                    self.assertIn("is " + self.head, said)

    def test_a_stale_recursion_commit_is_refused_before_either_leg(self):
        for commit in (self.STALE, self.earlier):
            with self.subTest(commit=commit), mock.patch.dict(os.environ, {"RECURSION_COMMIT": commit}):
                code, said = self.run_main()
                self.assert_refused(code, said, commit)
                self.assertIn("is " + self.head, said)

    def test_a_head_that_cannot_be_read_refuses_every_commit_before_either_leg(self):
        unborn = self.work / "unborn"
        unborn.mkdir()
        self.git(unborn, "init", "-q")
        bare_folder = self.work / "no-repository"
        bare_folder.mkdir()
        inside = self.checkout / "tree"  # a tree inside another checkout: its HEAD is not this tree's
        inside.mkdir()
        roots = {"unborn": unborn, "no_repository": bare_folder, "inside_another_checkout": inside}
        for name, root in roots.items():
            with self.subTest(case=name), mock.patch.object(h, "REPO_ROOT", root):
                self.assertIsNone(h.checkout_head(root))
                for commit in (self.head, self.STALE):
                    code, said = self.run_main("--commit", commit)
                    self.assert_refused(code, said, commit)
                    self.assertIn("could not be read (git rev-parse HEAD)", said)
        failing = {"git_missing": FileNotFoundError("git"),
                   "git_timed_out": subprocess.TimeoutExpired(["git"], 60),
                   "git_failed": subprocess.CompletedProcess(["git"], 128, "", "fatal"),
                   "git_short_commit": subprocess.CompletedProcess(["git"], 0, f"{self.checkout}\n{self.head[:12]}\n")}
        for name, effect in failing.items():
            with self.subTest(case=name), mock.patch.object(h.subprocess, "run", side_effect=[effect]):
                code, said = self.run_main("--commit", self.head)
                self.assert_refused(code, said, self.head)
                self.assertIn("could not be read (git rev-parse HEAD)", said)


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


if __name__ == "__main__":
    unittest.main()
