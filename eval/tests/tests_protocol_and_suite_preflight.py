"""A run must be scorable before the first job is scheduled."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))

from eval import analyze, arms, record, runner, suite, txtar
from eval.tests import trial


def passing_attempt(ctx, arm, task, index):
    return trial(task.id, index, "pass", record_id=ctx.record_id)


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.out = self.root / "out"
        self.arm = arms.DirectArm("standin")

    def manifest(self, *, metadata=None, **entry):
        task = {"id": "tiny", "test_command": ["run"], **(metadata or {})}
        data = txtar.format("", {"task.json": json.dumps(task), "prompt.md": "Go", "hidden/check": "ok"})
        raw = data.encode("utf-8")
        (self.root / "tiny.txtar").write_bytes(raw)
        item = {"id": "tiny", "file": "tiny.txtar", "sha256": hashlib.sha256(raw).hexdigest(),
                "parent_tree": "a" * 40, "parent_commit": "b" * 40, "commit": "c" * 40, **entry}
        manifest = {"schema": suite.SCHEMA_ID, "id": "sample", "version": "1", "split": "dev",
                    "frozen": False, "tasks": [item]}
        path = self.root / "suite.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        return path

    def run_one(self, loaded):
        # No platform-specific scratch directories or engine processes are needed.
        with patch.object(runner.scratch_mod, "check_bases"):
            return runner.run(loaded, [self.arm], k=1, out_dir=self.out, log=lambda _: None)

    def test_either_digest_mismatch_stops_before_arm_or_schedule(self):
        loaded = suite.load_dev(self.manifest())
        expected = runner.protocol_block()
        for key in ("protocol_sha256", "analysis_sha256"):
            changed = dict(expected, **{key: "0" * 64})
            self.assertNotEqual(changed, expected)
            with (
                self.subTest(key=key),
                patch.object(analyze, "implemented_protocol", return_value=changed),
                patch.object(self.arm, "preflight") as preflight,
                patch.object(self.arm, "run") as execute,
                patch.object(runner, "schedule", wraps=runner.schedule) as schedule,
                patch.object(runner, "run_attempt", side_effect=passing_attempt) as worker,
            ):
                with self.assertRaisesRegex(runner.RunRefused, "protocol mismatch.*FROZEN.sha256.*LF"):
                    self.run_one(loaded)
                preflight.assert_not_called()
                schedule.assert_not_called()
                worker.assert_not_called()
                execute.assert_not_called()
                self.assertFalse(self.out.exists())

    def test_missing_frozen_input_is_a_run_refusal(self):
        loaded = suite.load_dev(self.manifest())
        with (
            patch.object(analyze, "implemented_protocol", side_effect=FileNotFoundError("PROTOCOL.md")),
            patch.object(self.arm, "preflight") as preflight,
            self.assertRaisesRegex(runner.RunRefused, "protocol.*PROTOCOL.md"),
        ):
            self.run_one(loaded)
        preflight.assert_not_called()

    def test_matching_protocol_schedules_one_trial_and_writes_supported_record(self):
        loaded = suite.load_dev(self.manifest(cluster="group"))
        with (
            patch.object(runner, "protocol_block", wraps=runner.protocol_block) as pinned,
            patch.object(runner, "run_attempt", side_effect=passing_attempt) as worker,
        ):
            outcome = self.run_one(loaded)
        worker.assert_called_once()
        pinned.assert_called_once_with()
        saved = record.loads(outcome.records["direct"].read_bytes())
        self.assertEqual(saved["protocol"], runner.protocol_block())
        analyze.require_supported(saved)
        self.assertEqual(len(saved["trials"]), 1)
        self.assertEqual(saved["plan"]["tasks"][0]["cluster"], "group")

    def test_bad_manifest_cluster_fails_at_load(self):
        for value in ([], "", 123, True, {}):
            with self.subTest(value=value):
                path = self.manifest(metadata={"cluster": "source"}, cluster=value)
                with self.assertRaisesRegex(suite.SuiteError, "tiny.*cluster.*non-empty string or null"):
                    suite.load_dev(path)

    def test_bad_task_metadata_fails_at_load_without_manifest_override(self):
        for key in ("cluster", "created_at"):
            for value in ([], "", 123, True, {}):
                with self.subTest(key=key, value=value):
                    path = self.manifest(metadata={key: value})
                    with self.assertRaisesRegex(suite.SuiteError, f"tiny.*{key}.*non-empty string or null"):
                        suite.load_dev(path)

    def test_nullable_fields_and_manifest_cluster_precedence(self):
        for value in ("group", None):
            with self.subTest(value=value):
                path = self.manifest(metadata={"cluster": "source", "created_at": value}, cluster=value)
                task = suite.load_dev(path).tasks[0]
                self.assertEqual(task.cluster, value)
                self.assertEqual(task.created_at, value)


if __name__ == "__main__":
    unittest.main()
