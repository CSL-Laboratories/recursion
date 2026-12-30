"""Failed harvests release staging while keeping tasks already published by rename."""

from contextlib import redirect_stderr
import io
import json
import os
import unittest
from unittest.mock import patch

from eval import arms, gitutil, harvest, validate
from eval.tests import outside_folder, scratch_bases
from eval.tests.tests_round_6 import repo_cfg, transitions


@unittest.skipUnless(hasattr(os, "getuid"), "harvest requires POSIX getuid")
class HarvestStagingTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(outside_folder())
        self.tmp, self.xdg = self.enterContext(scratch_bases())
        self.repos = folder / "repos.json"
        self.out = folder / "held-out"
        self.cfg = repo_cfg(folder / "upstream")
        self.commits = transitions(folder / "upstream")

    def harvest(self, **overrides):
        config = {"schema": harvest.REPOS_SCHEMA, "repos": [dict(self.cfg, **overrides)]}
        self.repos.write_text(json.dumps(config), encoding="utf-8")
        return harvest.harvest(self.repos, "2026-02-01", self.out, suite_id="retry", reruns=1,
                               tmp_base=self.tmp, xdg_base=self.xdg, log=lambda _: None)

    def assert_clean_retry(self):
        self.assertEqual(list(self.out.iterdir()), [])
        self.assertEqual(self.harvest()["kept"], 2)
        self.assertTrue((self.out / "suite.json").is_file())
        self.assertFalse((self.out / ".staging").exists())

    def test_missing_grader_allows_retry_with_working_grader(self):
        with self.assertRaises(arms.EngineMissing):
            self.harvest(test_command=[str(self.repos.parent / "missing-grader")])
        self.assert_clean_retry()

    def test_partial_task_write_allows_retry(self):
        failure = OSError("write failed")

        def partial_write(folder, candidate):
            folder.mkdir(parents=True)
            (folder / "task.json").write_bytes(b"{")
            raise failure

        with patch.object(harvest, "write_task", partial_write):
            with self.assertRaises(OSError) as caught:
                self.harvest()
        self.assertIs(caught.exception, failure)
        self.assert_clean_retry()

    def test_second_failure_leaves_first_published_task_intact(self):
        failure = RuntimeError("second validation failed")
        with patch.object(validate, "validate", side_effect=[validate.Validation(True, None), failure]):
            with self.assertRaises(RuntimeError) as caught:
                self.harvest()
        self.assertIs(caught.exception, failure)
        self.assertFalse((self.out / ".staging").exists())
        published, = self.out.iterdir()
        meta = json.loads((published / "task.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["source"]["commit"], self.commits["to_dir"])
        self.assertEqual(published.name, meta["id"])

    def test_cleanup_error_does_not_replace_validation_error(self):
        failure = arms.EngineMissing("missing grader")
        with patch.object(validate, "validate", side_effect=failure), patch.object(harvest, "shutil") as fs:
            fs.rmtree.side_effect = PermissionError("cleanup denied")
            with self.assertRaises(arms.EngineMissing) as caught:
                self.harvest()
        self.assertIs(caught.exception, failure)
        fs.rmtree.assert_called_once_with(self.out / ".staging")
        self.assertIn("cleanup denied", caught.exception.__notes__[0])

    def test_cli_reports_cleanup_failure_after_git_error(self):
        config = {"schema": harvest.REPOS_SCHEMA, "repos": [self.cfg]}
        self.repos.write_text(json.dumps(config), encoding="utf-8")
        with (
            patch.object(harvest, "_git", side_effect=gitutil.GitError("git failed")),
            patch.object(harvest, "shutil") as fs,
            redirect_stderr(io.StringIO()) as stderr,
        ):
            fs.rmtree.side_effect = PermissionError("cleanup denied")
            code = harvest.main(["run", "--repos", str(self.repos), "--not-before", "2026-02-01",
                                 "--suite", "retry", "--out", str(self.out),
                                 "--tmp-base", str(self.tmp), "--xdg-base", str(self.xdg)])
        self.assertEqual(code, 2)
        self.assertEqual(stderr.getvalue().splitlines(), [
            "refused: git failed",
            f"Could not remove {self.out / '.staging'}: cleanup denied",
        ])


if __name__ == "__main__":
    unittest.main()
