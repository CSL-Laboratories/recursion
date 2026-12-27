#!/usr/bin/env python3
"""Deterministic contract checks for the performance comparison and CI wrapper."""
from __future__ import annotations

import io
import json
import math
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
with mock.patch.object(sys, "path", [str(HERE), *sys.path]):
    import perf_ci as ci
    import perf_compare as compare

SHA = "abcd0123" * 5


def report(seconds=1.0, name="measure"):
    return {
        "schema": compare.SCHEMA,
        "benchmarks": [{
            "name": name, "median_s": seconds, "unit": "s/op",
            "rounds": 2, "iterations_per_round": 1,
        }],
    }


class ComparisonTests(unittest.TestCase):
    def test_bad_limit_types_raise_compare_error(self):
        for limit in (None, "1.2", [], True, False):
            with self.subTest(limit=limit), self.assertRaises(compare.CompareError):
                compare.compare_reports(report(), report(), ratio_limit=limit)

    def test_unrepresentable_integers_raise_compare_error(self):
        huge = 10 ** 400
        for field in ("median_s", "ratio_limit", "absolute_floor_s"):
            with self.subTest(field=field), self.assertRaises(compare.CompareError):
                if field == "median_s":
                    compare.compare_reports(report(huge), report())
                else:
                    compare.compare_reports(report(), report(), **{field: huge})

    def test_excessive_threshold_percentage(self):
        with self.assertRaises(compare.CompareError):
            compare.compare_reports(report(), report(), ratio_limit=1e308)

    def test_derived_values_must_be_representable(self):
        for base, head in ((1e-300, 1e300), (1e300, 1e-300), (1.0, 1e307)):
            with self.subTest(base=base, head=head), self.assertRaises(compare.CompareError):
                compare.compare_reports(report(base), report(head))
        good = compare.compare_reports(report(1e-300), report(1.0))
        json.dumps(good, allow_nan=False)
        self.assertTrue(good["flagged"])

    def test_durations_must_be_finite_nonnegative_numbers(self):
        for seconds in (-1, math.inf, -math.inf, math.nan, True, "1", 10 ** 400):
            with self.subTest(seconds=seconds), self.assertRaises(compare.CompareError):
                compare.format_seconds(seconds)
        self.assertEqual(compare.format_seconds(0), "0.0 us")

    def test_comparison_requires_a_shared_benchmark(self):
        with self.assertRaises(compare.CompareError):
            compare.compare_reports(report(name="old"), report(name="new"))
        with self.assertRaises(compare.CompareError):
            compare.compare_reports(report(), {"schema": compare.SCHEMA, "benchmarks": []})

    def test_declared_units_must_agree_with_seconds(self):
        candidate = report(1000)
        candidate["benchmarks"][0]["unit"] = "ms/op"
        with self.assertRaises(compare.CompareError):
            compare.compare_reports(report(), candidate)
        del candidate["benchmarks"][0]["unit"]
        self.assertTrue(compare.compare_reports(report(), candidate)["flagged"])


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.name = "group::a|b" + chr(96) + "c\r\nd\u03bc"
        self.base = report(name=self.name)
        self.base["benchmarks"].extend(report(name="old|case")["benchmarks"])
        self.result = compare.compare_reports(self.base, report(2, self.name))

    def test_markdown_preserves_columns_and_single_line_labels(self):
        text = compare.render_markdown(
            self.result, baseline_label="v1|rc", candidate_label="v2\ntrial",
        )
        self.assertEqual(self.result["rows"][0]["name"], self.name)
        self.assertTrue(text.isascii())
        self.assertNotIn("\r", text)
        self.assertNotIn("::", text)
        self.assertNotIn("\ntrial", text)
        table = [line for line in text.splitlines() if line.startswith("|")]
        self.assertEqual([line.count("|") for line in table], [6] * 4)
        self.assertEqual(text.count(chr(96)), 6)

    def test_plain_warnings_are_single_line(self):
        lines = compare.warning_lines(self.result)
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertEqual(line.splitlines(), [line])
            self.assertTrue(line.isascii())
            self.assertNotIn("::", line)
            self.assertNotIn("|", line)

    def test_ci_log_and_summary_agree(self):
        for actions in ("true", "false"):
            env = {"GITHUB_ACTIONS": actions, "GITHUB_STEP_SUMMARY": "summary"}
            out = io.StringIO()
            opened = mock.mock_open()
            with self.subTest(actions=actions), mock.patch.dict(os.environ, env), \
                    mock.patch("builtins.open", opened), redirect_stdout(out):
                ci._print_side("base", self.base)
                ci._emit(self.result, baseline_label="base", candidate_label="head")
                log = out.getvalue()
                self.assertTrue(log.isascii())
                self.assertNotIn("\r", log)
                self.assertNotIn("group::", log)
                self.assertEqual(log.splitlines()[2], "## Performance vs master")
                prefix = "::warning title=Performance regression::" if actions == "true" else "WARNING: "
                self.assertEqual(sum(s.startswith(prefix) for s in log.splitlines()), 2)
                if actions == "true":
                    self.assertIn("100.0%25 slower", log)
                opened.assert_called_once()
                opened.return_value.write.assert_called_once()
                self.assertEqual(opened.call_args.args[1], "a")
                self.assertIn(opened.return_value.write.call_args.args[0], log)


class CITests(unittest.TestCase):
    def setUp(self):
        env = {
            "CI_BASE_SHA": SHA, "PERF_REGRESSION_RATIO": "",
            "PERF_ABSOLUTE_FLOOR_S": "", "GITHUB_STEP_SUMMARY": "",
            "GITHUB_ACTIONS": "",
        }
        self.enterContext(mock.patch.dict(os.environ, env))
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.pair = self.enterContext(mock.patch.object(ci, "run_paired", return_value=(
            report(), report(2),
        )))
        self.suite = self.enterContext(mock.patch.object(ci, "run_suite", return_value=report()))
        # Keep all test directories private to this test. No real Git writes.
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=HERE)))
        self.enterContext(mock.patch.object(tempfile, "tempdir", str(self.root)))
        self.git = self.enterContext(mock.patch.object(ci.subprocess, "run", side_effect=self._git))

    def _git(self, cmd, **kwargs):
        if "remove" in cmd:
            path = Path(cmd[-1])
            self.assertEqual(path.parent, self.root)
            if path.exists():
                path.rmdir()
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def assert_failed(self):
        self.assertEqual(ci.main(), 1)
        self.assertIn("PERF_CI_FAIL:", self.err.getvalue())

    def test_base_must_identify_a_specific_commit(self):
        for ref in ("HEAD", "abcd0123", "g" * 40, SHA + "0"):
            with self.subTest(ref=ref):
                os.environ["CI_BASE_SHA"] = ref
                self.assert_failed()
                self.git.assert_not_called()

    def test_git_operands_are_separate_from_options(self):
        self.assertEqual(ci.main(), 0)
        commands = [call.args[0] for call in self.git.call_args_list]
        path = str(self.pair.call_args.args[0])
        self.assertEqual([cmd[len(ci.GIT):] for cmd in commands], [
            ["cat-file", "-e", "--", SHA + "^{commit}"],
            ["worktree", "add", "--detach", "--", path, SHA],
            ["worktree", "remove", "--force", "--", path],
        ])
        self.assertIn("PERF_REGRESSIONS=1", self.out.getvalue())

    def test_git_operations_have_timeouts(self):
        self.assertEqual(ci.main(), 0)
        self.assertEqual(len(self.git.call_args_list), 3)
        for call in self.git.call_args_list:
            with self.subTest(cmd=call.args[0][len(ci.GIT):]):
                self.assertGreater(call.kwargs.get("timeout") or 0, 0)
                self.assertLess(call.kwargs["timeout"], 55)

    def test_add_uses_the_reserved_empty_directory(self):
        def check(cmd, **kwargs):
            if "add" in cmd:
                path = Path(cmd[-2])
                self.assertTrue(path.is_dir())
                self.assertEqual(list(path.iterdir()), [])
            return self._git(cmd, **kwargs)

        self.git.side_effect = check
        self.assertEqual(ci.main(), 0)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_partial_add_is_cleaned_up(self):
        def fail(cmd, **kwargs):
            if "add" in cmd:
                path = Path(cmd[-2])
                path.mkdir(exist_ok=True)
                (path / "partial").mkdir()
                return subprocess.CompletedProcess(cmd, 1, "", "incomplete")
            if "remove" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "unregistered")
            return self._git(cmd, **kwargs)

        self.git.side_effect = fail
        self.assert_failed()
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertIn("remove", self.git.call_args.args[0])
        self.pair.assert_not_called()

    def test_timeout_is_a_ci_failure_and_releases_the_tree(self):
        for operation in ("cat-file", "add", "remove"):
            def timeout(cmd, **kwargs):
                if operation in cmd:
                    raise subprocess.TimeoutExpired(cmd, 1)
                return self._git(cmd, **kwargs)

            with self.subTest(operation=operation):
                self.git.side_effect = timeout
                self.assert_failed()
                self.assertEqual(list(self.root.iterdir()), [])
                if operation == "add":
                    self.assertIn("remove", self.git.call_args.args[0])

    def test_failed_removal_is_reported(self):
        def fail(cmd, **kwargs):
            if "remove" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "busy")
            return self._git(cmd, **kwargs)

        self.git.side_effect = fail
        self.assert_failed()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_bad_comparison_returns_one_and_cleans_up(self):
        self.pair.return_value = (report(), report(0))
        self.assert_failed()
        self.assertIn("remove", self.git.call_args.args[0])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_malformed_pair_rejected_before_printing(self):
        self.pair.return_value = (report(), report(None))
        self.assert_failed()
        self.assertNotIn("PERF_BENCH", self.out.getvalue())

    def test_head_only_also_requires_a_valid_report(self):
        for missing in ("", "0" * 40):
            with self.subTest(missing=missing):
                os.environ["CI_BASE_SHA"] = missing
                self.suite.return_value = report(math.nan)
                self.assert_failed()
                self.suite.return_value = report()
                self.assertEqual(ci.main(), 0)
                self.git.assert_not_called()

    def test_missing_or_invalid_round_counts_fail_cleanly(self):
        for key, value in (("rounds", None), ("iterations_per_round", 0), ("repeats", True)):
            with self.subTest(key=key):
                head = report()
                if value is None:
                    del head["benchmarks"][0][key]
                else:
                    head["benchmarks"][0][key] = value
                self.pair.return_value = (report(), head)
                self.assert_failed()

    def test_summary_io_error_returns_one(self):
        os.environ["GITHUB_STEP_SUMMARY"] = str(self.root / "summary")
        with mock.patch("builtins.open", side_effect=PermissionError("unwritable")):
            self.assert_failed()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_summary_must_be_a_regular_file(self):
        os.environ["GITHUB_STEP_SUMMARY"] = str(self.root)
        with mock.patch("builtins.open", mock.mock_open()) as opened:
            self.assert_failed()
            opened.assert_not_called()


if __name__ == "__main__":
    unittest.main()
