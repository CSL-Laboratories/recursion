"""Whole-report and child-output rejection regressions."""

import importlib.util
import subprocess
import unittest
from pathlib import Path
from unittest import mock


def checker():
    path = Path(__file__).resolve().parents[5] / "tools" / "check_c_w1_2_120hz.py"
    spec = importlib.util.spec_from_file_location("check_c_review", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ClassifierReviewTests(unittest.TestCase):
    def setUp(self):
        self.c = checker()
        self.test_id = self.c.MUTANTS[0].test
        self.report = self.c._sample(self.test_id)
        self.ok = "x ... ok\n\n" + self.c.RULE + "\nRan 1 test in 0.001s\n\nOK\n"

    def test_groups_and_background_tracebacks_never_count(self):
        for prefix in ("  + ExceptionGroup Traceback (most recent call last):\n",
                       "BaseExceptionGroup: failure\n", "Exception in thread worker:\n",
                       "  Traceback (most recent call last):\n", "unexplained output\n", "x\n"):
            for code, report in ((1, self.report), (0, self.ok)):
                with self.subTest(prefix=prefix, code=code):
                    self.assertEqual(self.c.classify(code, prefix + report, self.test_id)[0], "INVALID")

    def test_failure_tail_must_be_empty_or_a_diff(self):
        for tail in ("trailing non-diff text", "  unexplained output", "ValueError: later failure"):
            report = self.report.replace("AssertionError: 1 != 2", "AssertionError: 1 != 2\n" + tail)
            self.assertEqual(self.c.classify(1, report, self.test_id)[0], "INVALID")
        diff = self.report.replace("AssertionError: 1 != 2", "AssertionError: 1 != 2\n- [1]\n+ [2]")
        self.assertEqual(self.c.classify(1, diff, self.test_id)[0], "KILLED")

    def test_nonempty_stdout_is_invalid_even_with_clean_stderr(self):
        for stdout in (" ", "\n", "Traceback (most recent call last):\n"):
            self.assertEqual(self.c.classify(0, self.ok, self.test_id, stdout)[0], "INVALID")
            self.assertEqual(self.c.classify(1, self.report, self.test_id, stdout)[0], "INVALID")

    def test_runner_preserves_stdout_for_classification(self):
        child = subprocess.CompletedProcess([], 0, stdout="child traceback", stderr=self.ok)
        with mock.patch.object(subprocess, "run", return_value=child):
            code, report, stdout = self.c.run_tests(Path.cwd(), [self.test_id])
        self.assertEqual(stdout, "child traceback")
        self.assertEqual(self.c.classify(code, report, self.test_id, stdout)[0], "INVALID")

    def test_original_classifier_controls_still_hold(self):
        self.assertEqual(self.c.classifier_faults(), [])

    def test_sequence_diagnostics_are_consumed_completely(self):
        diagnostic = ("\nFirst differing element 0:\n1\n2\n\n"
                      "Second list contains 1 additional elements.\nFirst extra element 1:\n3\n\n"
                      "- [1]\n+ [2, 3]\n")
        report = self.report.replace("AssertionError: 1 != 2", "AssertionError: Lists differ" + diagnostic)
        self.assertEqual(self.c.classify(1, report, self.test_id)[0], "KILLED")
        for text in ("unexpected\n", "ExceptionGroup: nested\n"):
            broken = report.replace("+ [2, 3]\n", "+ [2, 3]\n" + text)
            self.assertEqual(self.c.classify(1, broken, self.test_id)[0], "INVALID")
