#!/usr/bin/env python3
"""Tests for tools/check_a53_dual_runtime.py: the lane rules, the parity rule, the pin gate and live probes.

The live lane test runs this interpreter in its own lane (GIL, or free-threaded with -X gil=0). The live
two-lane test runs when RECURSION_A53_GIL and RECURSION_A53_FREE_THREADED name the two interpreters; it
also runs them swapped, which must fail.
"""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(os.path.abspath(__file__)).parent.parent
SCRIPT = ROOT / "tools" / "check_a53_dual_runtime.py"
SPEC = importlib.util.spec_from_file_location("check_a53_dual_runtime", SCRIPT)
a53 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(a53)

FLOOR = (3, 12)
FREE_THREADED_BUILD = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
LANE = a53.FREE_THREADED if FREE_THREADED_BUILD else a53.GIL
LANE_OK = (sys.implementation.name == "cpython"
           and (sys.version_info[:2] == (3, 14) if FREE_THREADED_BUILD else (3, 12) <= sys.version_info[:2] <= (3, 14)))
TWO_LANES = (os.environ.get("RECURSION_A53_GIL", ""), os.environ.get("RECURSION_A53_FREE_THREADED", ""))


def runtime(version=(3, 12, 16), *, free_threaded=False, xoption=None, gil=True, implementation="cpython"):
    return {"implementation": implementation, "version": list(version), "free_threaded_build": free_threaded,
            "gil_xoption": xoption, "gil_enabled": gil}


def report(before, after=None, modules=None):
    return {"before": before, "after": before if after is None else after, "pin_sha256": "c" * 64,
            "modules": {"recursion_core": "ok", "recursion_core.hostos": "ok"} if modules is None else modules}


GIL_REPORT = report(runtime())
FREE_REPORT = report(runtime((3, 14, 10), free_threaded=True, xoption="0", gil=False))


class FloorTests(unittest.TestCase):
    def test_reads_one_floor(self) -> None:
        self.assertEqual(a53.requires_python_floor(">=3.12"), (3, 12))
        self.assertEqual(a53.requires_python_floor(" >= 3.12.1 "), (3, 12, 1))

    def test_refuses_any_other_form(self) -> None:
        for text in ("~=3.12", ">=3", ">=3.12,<4", "", "3.12", None, 312):
            with self.subTest(text=text):
                self.assertIsNone(a53.requires_python_floor(text))

    def test_the_committed_floor_is_read(self) -> None:
        import tomllib
        with open(ROOT / "pyproject.toml", "rb") as handle:
            requires = tomllib.load(handle)["project"]["requires-python"]
        self.assertEqual(a53.requires_python_floor(requires), FLOOR)


class ShippedModuleTests(unittest.TestCase):
    GLOBS = ["**/tests", "**/test_*.py", "**/*.md", "recursion_core/daemon/evidence_*", "recursion_core/routes/tools"]

    def test_a_glob_takes_a_file_or_a_whole_folder(self) -> None:
        cases = {
            "recursion_core/daemon/tests/helper.py": True,
            "recursion_core/test_top.py": True,
            "recursion_core/a/b/test_deep.py": True,
            "recursion_core/daemon/evidence_e2e.py": True,
            "recursion_core/routes/tools/attended.py": True,
            "recursion_core/routes/toolsmith.py": False,
            "recursion_core/daemon/plugins.py": False,
            "recursion_core/daemon/latest_tests.py": False,
            "recursion_core/contest_x.py": False,
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertIs(a53.excluded(path, self.GLOBS), expected)

    def test_the_committed_wheel_rules_keep_runtime_modules_only(self) -> None:
        names = a53.shipped_modules()
        self.assertEqual(names, sorted(set(names)))
        for name in ("recursion_core", "recursion_core._entrypoints", "recursion_core.plugin_security.runtime",
                     "recursion_core.daemon.engine_exec"):
            self.assertIn(name, names)
        for name in names:
            with self.subTest(name=name):
                parts = name.split(".")
                self.assertNotIn("tests", parts)
                self.assertNotIn("__main__", parts)
                self.assertFalse(parts[-1].startswith(("test_", "evidence_")), name)
                self.assertFalse(name.startswith("recursion_core.routes.tools"), name)

    def test_every_kept_module_is_a_file_of_the_package(self) -> None:
        for name in a53.shipped_modules():
            with self.subTest(name=name):
                base = a53.CORE.joinpath(*name.split("."))
                self.assertTrue(base.with_suffix(".py").is_file() or (base / "__init__.py").is_file(), name)


class LaneRuleTests(unittest.TestCase):
    def test_the_two_named_lanes_pass(self) -> None:
        self.assertEqual(a53.lane_errors(a53.GIL, GIL_REPORT, FLOOR), [])
        self.assertEqual(a53.lane_errors(a53.GIL, report(runtime((3, 14, 2))), FLOOR), [])
        self.assertEqual(a53.lane_errors(a53.FREE_THREADED, FREE_REPORT, FLOOR), [])

    def test_the_gil_lane_refuses_a_free_threaded_build_and_other_versions(self) -> None:
        self.assertIn("GIL lane: a free-threaded build; this lane is a GIL build",
                      a53.lane_errors(a53.GIL, FREE_REPORT, FLOOR))
        self.assertIn("GIL lane: 3.15.0 is outside 3.12 to 3.14", a53.lane_errors(a53.GIL, report(runtime((3, 15, 0))), FLOOR))
        self.assertIn("GIL lane: 3.11.9 is below requires-python >=3.12",
                      a53.lane_errors(a53.GIL, report(runtime((3, 11, 9))), FLOOR))
        self.assertIn("GIL lane: pypy is not CPython",
                      a53.lane_errors(a53.GIL, report(runtime(implementation="pypy")), FLOOR))

    def test_the_free_threaded_lane_needs_314t_gil_0_and_the_gil_off_throughout(self) -> None:
        good = FREE_REPORT["before"]
        cases = {
            "free-threaded lane: 3.13.5 is not 3.14": report({**good, "version": [3, 13, 5]}),
            "free-threaded lane: not a free-threaded build": report({**good, "free_threaded_build": False}),
            "free-threaded lane: not started with -X gil=0": report({**good, "gil_xoption": None}),
            "free-threaded lane: the GIL is on before the imports": report({**good, "gil_enabled": True}, good),
            "free-threaded lane: the GIL is on after the imports": report(good, {**good, "gil_enabled": True}),
        }
        for expected, case in cases.items():
            with self.subTest(expected=expected):
                self.assertEqual(a53.lane_errors(a53.FREE_THREADED, case, FLOOR), [expected])

    def test_a_lane_that_imported_nothing_fails(self) -> None:
        self.assertEqual(a53.lane_errors(a53.GIL, report(runtime(), modules={}), FLOOR),
                         ["GIL lane: the probe imported no module"])

    def test_a_malformed_report_fails_in_words(self) -> None:
        broken = copy.deepcopy(GIL_REPORT)
        del broken["before"]["version"]
        for case in (None, [], {}, broken, {**GIL_REPORT, "modules": []}, {**GIL_REPORT, "pin_sha256": None}):
            with self.subTest(case=case):
                self.assertEqual(a53.lane_errors(a53.GIL, case, FLOOR), ["GIL lane: the probe report is malformed"])


class ParityTests(unittest.TestCase):
    def test_equal_outcomes_agree(self) -> None:
        alike = {"recursion_core": "ok", "recursion_core.hostos.posix_only": "ModuleNotFoundError"}
        self.assertEqual(a53.parity_errors(report(runtime(), modules=alike), report(runtime(), modules=dict(alike))), [])

    def test_every_disagreement_is_named(self) -> None:
        left = report(runtime(), modules={"a": "ok", "b": "ImportError", "c": "ok"})
        right = report(runtime(), modules={"a": "ok", "b": "OSError", "d": "ok"})
        right["pin_sha256"] = "d" * 64
        self.assertEqual(a53.parity_errors(left, right), [
            "the lanes read different product pin bytes",
            "b: ImportError in the GIL lane, OSError in the free-threaded lane",
            "c: ok in the GIL lane, absent in the free-threaded lane",
            "d: absent in the GIL lane, ok in the free-threaded lane",
        ])


class PinGateTests(unittest.TestCase):
    def write(self, text: str) -> Path:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "PRODUCT.pin.json"
        path.write_text(text, encoding="utf-8")
        return path

    def run_main(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(a53, "run_lane") as lane:
            code = a53.main(["--gil", "unused", "--free-threaded", "unused", *argv])
        self.assertEqual(lane.call_count, 0)  # a pin that is not pinned stops the check before any lane starts
        return code, out.getvalue()

    def test_an_awaiting_pin_fails_before_any_lane(self) -> None:
        pin = json.loads(a53.PIN.read_text(encoding="utf-8"))
        awaiting = {**pin, "status": "awaiting", "path": None, "commit": None, "sha256": None, "claim": None}
        code, out = self.run_main("--pin", str(self.write(json.dumps(awaiting))))
        self.assertEqual(code, 1)
        self.assertEqual(out.splitlines(), ["FAIL: product pin: the product pin is awaiting: no pinned contract names the runtimes"])

    def test_a_malformed_or_unreadable_pin_fails(self) -> None:
        code, out = self.run_main("--pin", str(self.write(json.dumps({"status": "pinned"}))))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("FAIL: product pin: missing keys:"), out)
        code, out = self.run_main("--pin", str(self.write("{not json")))
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("FAIL: cannot read"), out)


class ProbeFailureTests(unittest.TestCase):
    def test_a_timeout_or_a_missing_interpreter_fails_in_words(self) -> None:
        expired = subprocess.TimeoutExpired(["python"], a53.PROBE_TIMEOUT_SECONDS)
        with mock.patch.object(a53.subprocess, "run", side_effect=expired):
            self.assertEqual(a53.run_lane("python", a53.GIL, ["recursion_core"]),
                             (None, f"GIL lane: the probe ran past {a53.PROBE_TIMEOUT_SECONDS} seconds"))
        report_, problem = a53.run_lane(str(ROOT / "no-such-python"), a53.GIL, ["recursion_core"])
        self.assertIsNone(report_)
        self.assertTrue(problem.startswith("GIL lane: cannot start"), problem)

    def test_only_the_free_threaded_lane_adds_gil_0(self) -> None:
        self.assertNotIn("gil=0", a53.lane_argv("python", a53.GIL))
        argv = a53.lane_argv("python", a53.FREE_THREADED)
        self.assertEqual(argv[:7], ["python", "-I", "-X", "utf8", "-B", "-X", "gil=0"])

    def test_the_script_fails_without_a_traceback(self) -> None:
        missing = str(ROOT / "no-such-python")
        done = subprocess.run([sys.executable, "-X", "utf8", "-B", str(SCRIPT), "--gil", missing,
                               "--free-threaded", missing], capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertNotIn("Traceback", done.stdout + done.stderr)
        self.assertTrue(done.stdout.startswith("FAIL: GIL lane: cannot start"), done.stdout)


class LiveLaneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not LANE_OK:
            raise unittest.SkipTest("this interpreter is in neither A53 lane")

    def test_this_interpreter_passes_its_own_lane(self) -> None:
        modules = a53.shipped_modules()
        found, problem = a53.run_lane(sys.executable, LANE, modules)
        self.assertIsNone(problem)
        self.assertEqual(a53.lane_errors(LANE, found, FLOOR), [])
        self.assertEqual(sorted(found["modules"]), modules)
        self.assertEqual(found["before"]["gil_enabled"], LANE == a53.GIL)

    def test_this_interpreter_fails_the_other_lane(self) -> None:
        other = a53.GIL if LANE == a53.FREE_THREADED else a53.FREE_THREADED
        found, problem = a53.run_lane(sys.executable, other, ["recursion_core"])
        self.assertTrue(problem or a53.lane_errors(other, found, FLOOR))


class LiveTwoLaneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not (all(TWO_LANES) and all(map(os.path.isfile, TWO_LANES))):
            raise unittest.SkipTest("set RECURSION_A53_GIL and RECURSION_A53_FREE_THREADED to the two interpreters")

    def run_script(self, gil: str, free_threaded: str) -> subprocess.CompletedProcess:
        return subprocess.run([sys.executable, "-X", "utf8", "-B", str(SCRIPT), "--gil", gil,
                               "--free-threaded", free_threaded], capture_output=True, text=True, timeout=900)

    def test_the_two_lanes_agree(self) -> None:
        done = self.run_script(*TWO_LANES)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(done.stdout.splitlines()[-1].startswith("PASS: A53 lanes agree on "), done.stdout)

    def test_the_lanes_swapped_fail(self) -> None:
        done = self.run_script(*reversed(TWO_LANES))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("FAIL: GIL lane: a free-threaded build; this lane is a GIL build", done.stdout.splitlines())


if __name__ == "__main__":
    unittest.main()
