"""UI-TEST-1: the contract of the UI end-to-end harness (``daemon/evidence_ui_harness.py``), with no browser, no
terminal and no daemon.

It pins the receipt schema by digest, runs receipts and twelve mutants through the checkout's own
``conformance/rules.py``, pins the NOT_APPLICABLE pairs (UH-2) and the pillar rules (UH-3), the verdict (UH-1), the
latency gate (UH-6), the D48 address filter (UH-5), the folder rule (UI-11), the wheel and sdist exclusion of the
module, and the two source rules: no POSIX-only module at module scope (UI-1) and no failure word written beside a
``code`` key (UI-5). Standard library only.
"""
from __future__ import annotations

import ast
import copy
import fnmatch
import importlib.util
import tempfile
import tomllib
import unittest
from pathlib import Path

from recursion_core.daemon import evidence_ui_harness as h

REPO = Path(__file__).resolve().parents[4]
HARNESS = REPO / "core" / "recursion_core" / "daemon" / "evidence_ui_harness.py"
PTY_TEST = REPO / "core" / "recursion_core" / "tui" / "tests" / "test_pty_e2e_harness.py"
E2E = REPO / "desktop" / "tests" / "e2e"
SCHEMA_SHA256 = "1245fad7c0b5b9d34b9bad507e1cc951728e9adadb4971c0b7301e19d7779132"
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
                                             "pty_stop_prompt_p95": 100})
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
                   "https://example.invalid/ping", "http://127.0.0.1:99999/"]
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
