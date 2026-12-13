import io
import unittest
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from eval import arms, harvest, record, runner, tasks


class HarvestTests(unittest.TestCase):
    def test_walk_uses_recorded_head(self):
        head = "a" * 40
        repo = {"name": "demo", "path": "repo", "branch": "main"}
        with (
            patch.object(harvest.scratch_mod, "check_bases"),
            patch.object(harvest.heldout, "check_path"),
            patch.object(harvest, "load_repos", return_value=([repo], "b" * 64)),
            patch.object(harvest, "_git", return_value=head.encode()),
            patch.object(harvest, "candidate_commits", return_value=[]) as walk,
            patch.object(Path, "exists", return_value=False),
            patch.object(Path, "mkdir"),
            patch.object(Path, "write_text"),
        ):
            report = harvest.harvest(Path("repos"), "2026-01-01", Path("out"), suite_id="dev")
        self.assertEqual(walk.call_args.args[1], report["repos"][0]["head"])

    def test_task_bytes_are_independent_of_host_newlines(self):
        streams = {}

        def opened(path, mode="r", *, newline=None, **kwargs):
            ending = "\r\n" if newline is None else newline
            stream = io.BytesIO() if "b" in mode else io.StringIO(newline=ending)
            streams[path.name] = stream
            return nullcontext(stream)

        candidate = {"meta": {}, "prompt": "one\ntwo\r\n", "start": {}, "hidden": {}, "solution": {}}
        with patch.object(Path, "mkdir"), patch.object(Path, "open", autospec=True, side_effect=opened):
            harvest.write_task(Path("task"), candidate)
        self.assertEqual(streams["task.json"].getvalue(), "{}\n")
        self.assertEqual(streams["prompt.md"].getvalue(), candidate["prompt"])


class InputTests(unittest.TestCase):
    def test_deletes_are_file_names(self):
        data = (b'-- task.json --\n{"id":"t","test_command":["run"],"solution_deletes":"ab"}\n'
                b'-- prompt.md --\nrun\n-- hidden/check --\nok\n')
        with patch.object(Path, "read_bytes", return_value=data), self.assertRaises(tasks.TaskError):
            tasks.load_txtar(Path("task.txtar"))

    def test_numeric_route_is_invalid_before_trials(self):
        arm = arms.DirectArm("claude_code", model="m", route=7, effort="high",
                             claude=arms.ClaudeCodeSettings(permission_mode="plan"))
        pins = arm.settings()
        del pins["engine"]
        suite = SimpleNamespace(arms={arm.engine: pins})
        self.assertIsNotNone(runner._pinned_settings_problem(suite, arm))

    def test_empty_arm_list_is_refused(self):
        suite = SimpleNamespace(arms={}, frozen=False, split="dev", runner=None)
        with patch.object(runner, "load_suite", return_value=suite), patch.object(runner.scratch_mod, "check_bases"):
            self.assertEqual(runner.main(["--suite", "dev", "--arms", " , "]), 2)


class RecordTests(unittest.TestCase):
    def test_empty_error_detail_is_unknown(self):
        trial = runner.blank_trial("t.1", "t", 1, True, None)
        runner._set_error(trial, "engine_missing", "")
        errors = record._Errors()
        record._trial(errors, "trial", trial)
        self.assertEqual(errors.items, [])
        self.assertIsNone(trial["error"]["detail"])

    def test_array_verdict_reports_a_field_error(self):
        trial = runner.blank_trial("t.1", "t", 1, True, None)
        trial["grade"]["verdict"] = []
        errors = record._Errors()
        record._trial(errors, "trial", trial)
        self.assertTrue(any(e.startswith("trial.grade.verdict:") for e in errors.items))
