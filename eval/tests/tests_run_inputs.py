"""Regression tests for run settings and record values."""

import unittest
from types import SimpleNamespace

from eval import arms, record, runner


class RunInputTests(unittest.TestCase):
    def test_one_shot_arguments_reach_the_record(self):
        args = ["--verbose", "--debug"]
        arm = arms.RecursionArm("claude_code", extra_args=iter(args))
        self.assertEqual(arm.settings()["extra_args"], args)
        with self.assertRaises(arms.ArmRefused):
            arms.RecursionArm("claude_code", extra_args=iter(["--effort=high"]))

    def test_empty_error_text_becomes_null(self):
        line = b'{"type":"result","subtype":"error_during_execution","error":""}'
        parsed = arms.parse_stream_json(line, cost_basis="reported_not_billed")
        self.assertEqual(parsed["failure"], "engine_error")
        self.assertIsNone(parsed["detail"])

    def test_a_run_needs_an_arm(self):
        with self.assertRaisesRegex(runner.RunRefused, "at least one arm"):
            runner.check_plan(SimpleNamespace(split="dev"), [], k=1, attempts=1,
                              replacements=0, label="dev", artifacts=None)

    def test_json_exponent_must_fit_a_float(self):
        self.assertEqual(record.loads("[1e2, 7]"), [100.0, 7])
        with self.assertRaises(ValueError):
            record.loads('{"cost": 1e400}')
