"""Regression tests for task selection and grading."""

import unittest
from unittest.mock import Mock, patch

from eval import tasks, validate


class TaskSelectionTests(unittest.TestCase):
    def test_empty_module_list_cannot_start_discovery(self):
        command = ["{python}", "-m", "unittest", "{hidden_modules}"]
        task = tasks.Task("sample", "prompt", command, {"data.csv": b""}, {}, "digest")
        with self.assertRaisesRegex(tasks.TaskError, "no hidden Python modules"):
            task.command()
        task.hidden["checks/case.py"] = b""
        self.assertEqual(task.command()[1:], ["-m", "unittest", "checks.case"])

    def test_a_signal_is_not_a_failing_parent_test(self):
        task = Mock(parent_tree=None, commit_tree=None)
        parent = ("base", None, False, b"")
        commit = ("next", 0, False, b"")
        with patch.object(validate, "_run", side_effect=[parent, commit]) as run:
            result = validate.validate(task, reruns=1)
        self.assertFalse(result.ok)
        self.assertIn("exit code", result.reason)
        self.assertEqual(run.call_count, 1)
