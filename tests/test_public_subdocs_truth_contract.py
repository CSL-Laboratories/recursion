"""Offline code, lockfile, and workflow parity tests for public subsystem docs."""

from __future__ import annotations

import json
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

TARGET_DOCS = (
    "desktop/README.md",
    "docs/scheduled-runs.md",
    "docs/several-machines.md",
    "core/recursion_core/daemon/README.md",
    "docs/ci-event-contract.md",
    "eval/README.md",
    "native/README.md",
)


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


class PublicSubdocsTruthContractTests(unittest.TestCase):
    def test_desktop_readme_matches_live_fps_gate_and_counts(self) -> None:
        doc = _read("desktop/README.md")
        probe = _read("desktop/tests/measure_surface_fps.mjs")
        runner = _read("desktop/tests/run_test_ui.mjs")
        pyproject = tomllib.loads(_read("pyproject.toml"))

        for scope in ("browser_end_to_end", "http_server_only"):
            self.assertIn(f'"{scope}"', probe)
            self.assertIn(f'"{scope}"', runner)
            self.assertIn(f'"{scope}"', doc)
        for stale_scope in ('"browser_render"', '"loopback_http_compile"'):
            self.assertNotIn(stale_scope, doc)

        self.assertIn("export const MIN_FPS = 120;", probe)
        self.assertIn("export const MAX_FRAME_P50_MS = 8.333;", probe)
        self.assertIn("export const MAX_CDP_TAIL_P95_MS = 16.667;", probe)
        self.assertIn("server_fetch_fps >= 120.0 Hz", doc)
        self.assertIn("browser_render_fps >= 120.0 Hz", doc)
        self.assertIn("frame_p50_ms <= 8.333 ms", doc)
        self.assertIn("frame_p95_ms <= 16.667 ms", doc)
        self.assertNotIn("server_fetch_fps >= 20.0 Hz", doc)
        self.assertNotIn("end_to_end_fps >= 20.0 Hz", doc)
        self.assertNotIn("server_fetch_p95_ms <= 100.0 ms", doc)

        self.assertEqual(pyproject["project"]["requires-python"], ">=3.12")
        self.assertIn("Python >= 3.12", doc)
        self.assertNotIn("Python >= 3.11", doc)

        js_suites = sorted((ROOT / "desktop/tests/js").glob("check_*.mjs"))
        self.assertGreaterEqual(len(js_suites), 1)
        self.assertIn("desktop/tests/js/check_*.mjs", doc)
        self.assertIn("draft control schemas at `spine_head`", doc)
        self.assertIn("--require-browser", probe)
        self.assertIn("RECURSION_UI_REQUIRE_BROWSER", probe)
        self.assertIn("browser_required_but_unavailable", probe)
        self.assertIn("--require-browser", doc)
        self.assertIn("RECURSION_UI_REQUIRE_BROWSER=1", doc)
        self.assertIn("browser_required_but_unavailable", doc)
        for stale_count in (
            "12 JavaScript contract suites",
            "85 tests",
            "12 JS contract suites",
            "all 12 JS suites",
            "#368",
        ):
            self.assertNotIn(stale_count, doc)

    def test_daemon_readme_matches_live_product_pin_and_install_layout(self) -> None:
        pin = json.loads(_read("contract/PRODUCT.pin.json"))
        commit = pin["commit"]
        short = commit[:8]
        doc = _read("core/recursion_core/daemon/README.md")

        self.assertIn(short, doc)
        self.assertIn(commit, doc)
        self.assertIn("055cc7a5c793b7135e5d0565dc4198cf96230531", doc)
        self.assertIn("055cc7a5", pin["limitations"])
        self.assertIn("d84cdd26", pin["limitations"])
        self.assertNotIn("the pinned one is `d84cdd26`", doc)
        self.assertNotIn("PRODUCT.md d84cdd26", doc)
        self.assertIn("~/.local/share/recursion/venv", doc)
        self.assertIn('export PATH="$HOME/.local/share/recursion/venv/bin:$PATH"', doc)
        self.assertIn("recursiond install", doc)
        self.assertIn("gui-device-token", doc)
        self.assertIn("core/recursion_core/setup/signin_stores.py", doc)
        self.assertIn("observe_many", doc)
        self.assertIn("def _write_all(", _read("core/recursion_core/daemon/launcher.py"))
        self.assertNotIn("A short write of the environment is not noticed", doc)
        self.assertNotIn("#330", doc)
        self.assertNotIn("# Linux user daemon (CSL-738)", doc)

    def test_scheduled_runs_and_several_machines_cover_package_install_and_ping(self) -> None:
        sched = _read("docs/scheduled-runs.md")
        machines = _read("docs/several-machines.md")
        lean = _read("core/recursion_core/control/_lean.py")

        for doc in (sched, machines):
            self.assertIn("~/.local/share/recursion/venv", doc)
            self.assertIn("recursiond install", doc)
            self.assertIn("recursiond local-serve", doc)
            self.assertIn("platform_unsupported", doc)
        mac_sec = sched.split("## macOS:")[1].split("## Windows:")[0]
        win_sec = sched.split("## Windows:")[1].split("## What this does not do")[0]
        for section in (mac_sec, win_sec):
            self.assertIn("standard package install", section)
            self.assertIn("no `PYTHONPATH` needed", section)

        self.assertIn('"ping"', lean)
        self.assertIn('{"code": "ok", "op": "pong"}', lean)
        self.assertIn("recursion-control ping", machines)
        self.assertIn('{"code": "ok", "op": "pong"}', machines)

    def test_ci_event_contract_matches_live_workflows_and_line_citations(self) -> None:
        doc = _read("docs/ci-event-contract.md")
        workflows = sorted((ROOT / ".github/workflows").glob("*.yml"))
        merge_group_wfs = [
            wf.name for wf in workflows
            if re.search(r"(?m)^\s*merge_group:", wf.read_text(encoding="utf-8"))
        ]
        self.assertEqual(len(merge_group_wfs), 10)
        self.assertTrue(all(name.startswith("wave3") for name in merge_group_wfs))
        self.assertNotIn("ci.yml", merge_group_wfs)
        linux_named_wfs = [
            wf.name for wf in workflows
            if re.search(r"(?m)^\s{2}linux:\s*$|\bname:\s*linux\s*$", wf.read_text(encoding="utf-8"))
        ]
        self.assertEqual(linux_named_wfs, ["ci.yml"])

        self.assertIn(f"the {len(merge_group_wfs)} `wave3a-*.yml`/`wave3b-*.yml` workflows", doc)
        self.assertIn(
            f"({len(merge_group_wfs)} `wave3a-*.yml`/`wave3b-*.yml` workflows listen for `merge_group`)",
            doc,
        )
        self.assertNotIn("Wave 3 verification workflows", doc)
        self.assertNotIn("no workflow listens for `merge_group`", doc)
        self.assertNotIn("absent everywhere", doc)
        self.assertNotIn("AGENTS.md:351-356", doc)
        self.assertIsNone(
            re.search(r"(?i)(?:rulesets?/|ruleset\s*(?:id|#)?|required-ci|protect-main)[^\n|]*\b\d{6,}\b", doc),
            "numeric ruleset identifier leaked into docs/ci-event-contract.md",
        )
        self.assertNotIn("tools/ci_gate.py:391-395", doc)
        self.assertNotIn("asserted by `tools/test_perf_bench.py:217`", doc)

        ci_lines = _read(".github/workflows/ci.yml").splitlines()
        ci_checks = (
            ("`ci.yml:58-63`", 58, "on:"),
            ("`ci.yml:63`", 63, "workflow_dispatch:"),
            ("`ci.yml:65-67`", 65, "concurrency:"),
            ("`ci.yml:65-67`", 67, "cancel-in-progress: true"),
            ("`109-110`", 109, "EVENT_NAME:"),
            ("`ci.yml:153-210`", 153, "linux-tests:"),
            ("`ci.yml:164`", 164, "runs-on: ubuntu-24.04"),
            ("`ci.yml:195`", 195, "github.event_name == 'pull_request' || github.event_name == 'push'"),
            ("`ci.yml:212-217`", 212, "linux:"),
            ("`ci.yml:216`", 216, "runs-on: ubuntu-latest"),
            ("`ci.yml:222`", 222, "!cancelled()"),
            ("`224-226`", 224, "EVENT_NAME:"),
            ("`ci.yml:240-246`", 240, 'case "$PR_DRAFT"'),
            ("`:247-250`", 247, "push|workflow_dispatch)"),
            ("`308`", 308, "workflow_dispatch"),
            ("`ci.yml:310`", 310, "runs-on: windows-2025"),
            ("`348`", 348, "workflow_dispatch"),
        )
        for citation, line_no, token in ci_checks:
            with self.subTest(citation=citation, line_no=line_no):
                self.assertIn(citation, doc)
                self.assertIn(token, ci_lines[line_no - 1])

        ci_gate_lines = _read("tools/ci_gate.py").splitlines()
        self.assertIn("`tools/ci_gate.py:840-844`", doc)
        self.assertIn("def whitespace_check", ci_gate_lines[839])

        perf_lines = _read("tools/test_perf_bench.py").splitlines()
        self.assertIn("`tools/test_perf_bench.py:321`", doc)
        self.assertIn("def test_unrelated_label_events_do_not_post_linux", perf_lines[320])

    def test_eval_and_native_readmes_match_live_subsystems_and_workflows(self) -> None:
        eval_doc = _read("eval/README.md")
        ci_gate = _read("tools/ci_gate.py")
        for subdir in ("competition", "scorecard", "flywheel"):
            self.assertTrue((ROOT / "eval" / subdir).is_dir())
            self.assertIn(f"`{subdir}/`", eval_doc)
        self.assertNotIn("eval/", ci_gate.split("TEST_GLOBS = (")[1].split(")")[0])
        self.assertIn("TEST_GLOBS", eval_doc)
        self.assertNotIn("Lane EVAL", eval_doc)

        native_doc = _read("native/README.md")
        native_wf = _read(".github/workflows/wave3a-w31a-native.yml")
        native_rs = _read("native/crates/csl-recursion-native/src/lib.rs")
        self.assertIn("CSL_BUILD_TAG", native_wf)
        self.assertIn("FREE_THREADED_ABI", native_rs)
        self.assertIn("FREE_THREADED_ABI", native_doc)
        self.assertIn("Py_GIL_DISABLED", native_doc)
        self.assertIn("NATIVE_VERSION", native_doc)
        self.assertIn("core/recursion_core/plugin_security/_native_dispatch.py", native_doc)
        self.assertNotIn("does not inspect the\ntarget Python interpreter at compile time", native_doc)
        self.assertIn("$env:CARGO_TARGET_DIR", native_doc)
        self.assertIn("$env:CSL_BUILD_TAG", native_doc)

    def test_target_docs_and_this_test_are_printable_ascii_without_trailing_space(self) -> None:
        paths = (*TARGET_DOCS, "tests/test_public_subdocs_truth_contract.py")
        for rel in paths:
            with self.subTest(path=rel):
                text = _read(rel)
                invalid = re.search(r"[^\n -~]| +$", text, re.M)
                self.assertIsNone(invalid, f"{rel} has non-ASCII, control char, or trailing space")


if __name__ == "__main__":
    unittest.main()
