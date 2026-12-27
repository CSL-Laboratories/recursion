"""Offline regression tests for competition fixtures and the eval task runner."""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval import arms, gitutil, harvest, scratch, standin_engine, tasks, txtar
from eval.competition import __main__ as cli
from eval.competition import safeio, supervisor
from eval.competition.adapters import ReferencePolicy, safe_relative
from eval.competition.adapters.osworld import OsWorldFixture, STATE_FILE
from eval.competition.adapters.terminal_bench import TerminalBenchFixture
from eval.competition.adapters.ui_e2e import (
    RECEIPT_FILE, UiE2eFixture, fixture_receipt, project_ui_e2e_receipt, recompute,
)
from eval.competition.task_protocol import Action, SimClock, Snapshot, VERDICT_FILE


class FolderTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))


class FileTests(FolderTest):
    def test_fixture_names_are_portable_before_normalization(self):
        for name in (".", "./answer", "a//b", "a/./b", "a/", "a\0b", "NUL.txt", "dir/com1",
                     "Lpt9.cfg", "con/out", "x.", "x /out", "a\\b", "c:answer", "a?b"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "unsafe_path"):
                safe_relative(name)
        self.assertEqual(safe_relative("a/.config/com10"), "a/.config/com10")

    def test_archive_names_round_trip_as_portable_paths(self):
        for name in ("a\0b", "C:/task", "dir/aux.txt", "a.", "a /b", "a\nb", "a\\b", "data*"):
            with self.subTest(name=name), self.assertRaises(txtar.TxtarError):
                txtar.format("", {name: "data\n"})
        good = {"a/.config": "text\n", "tests/caf\u00e9": "text\n"}
        self.assertEqual(txtar.parse(txtar.format("", good)), ("", good))

    def test_confined_does_not_normalize_invalid_components(self):
        for name in ("./a", "b//a", "b/./a", "c\\a", "a/"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "unsafe_path"):
                with safeio.confined(self.root, name, write=True):
                    pass
        self.assertEqual(list(self.root.iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "Windows handles")
    def test_directory_handle_requires_a_directory(self):
        leaf = self.root / "file"
        leaf.touch()
        with self.assertRaisesRegex(ValueError, "unsafe_path"):
            with safeio._windows_handle(leaf, directory=True):
                pass

    def test_stream_construction_failure_releases_descriptor(self):
        path = self.root / "data"
        path.write_bytes(b"old")
        opened = []

        def fail(fd, *args, **kwargs):
            opened.append(fd)
            raise OSError("no stream")

        with mock.patch.object(os, "fdopen", fail), self.assertRaisesRegex(OSError, "no stream"):
            with safeio.confined(self.root, "data", write=True):
                pass
        self.assertEqual(len(opened), 1)
        try:
            os.fstat(opened[0])
        except OSError:
            pass
        else:
            os.close(opened[0])
            self.fail("stream construction leaked a descriptor")
        self.assertEqual(path.read_bytes(), b"old")

    def test_snapshot_never_silently_omits_unreadable_subtree(self):
        (self.root / "ok").touch()
        nested = self.root / "nested"
        nested.mkdir()
        real = os.scandir

        def scan(path):
            if Path(path) == nested:
                raise PermissionError("cannot list")
            return real(path)

        with mock.patch.object(os, "scandir", scan), self.assertRaises(PermissionError):
            Snapshot.capture(self.root)

    def test_snapshot_does_not_admit_shared_file_contents(self):
        work = self.root / "work"
        work.mkdir()
        source = self.root / "shared"
        source.write_bytes(b"original")
        os.link(source, work / "answer")
        with self.subTest("capture"):
            self.assertEqual(Snapshot.capture(work).files, ())
        with self.subTest("write"), self.assertRaises(ValueError):
            with safeio.confined(work, "answer", write=True):
                pass
        self.assertEqual(source.read_bytes(), b"original")


class FixtureTests(FolderTest):
    def test_unreadable_audit_claim_cannot_cancel_a_correct_grade(self):
        adapter = TerminalBenchFixture()
        depth = 10000

        class Policy:
            def act(self, ctx):
                if ctx.turn == 0:
                    return Action("write", ("count.txt", "3\n"))
                if ctx.turn == 1:
                    return Action("write", (VERDICT_FILE, "[" * depth + "]" * depth))
                return Action.finish()

        result = supervisor.run_once(adapter, adapter.task("tb-count"), Policy(), 0, "primary", self.root)
        self.assertEqual((result["status"], result["agent_claim"], result["passed"]), ("finished", None, True))

    def test_cost_is_a_nonnegative_integer_before_accounting(self):
        for cost in (-1, True, 0.5):
            with self.subTest(cost=cost), self.assertRaises(ValueError):
                Action.finish(cost)
        self.assertEqual(Action.finish(0).cost, 0)

    def test_invalid_arm_cannot_publish_unusable_receipts(self):
        for name in ("", "\u00e9"):
            out = self.root / str(len(name))
            with self.subTest(name=name), contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()), mock.patch.object(supervisor, "run_suite", return_value=[]):
                with self.assertRaises(SystemExit):
                    cli.main(["run", "--arm", name, "--k", "1", "--out", str(out)])
                self.assertFalse(out.exists())

    def test_rejected_write_leaves_previous_state_intact(self):
        adapter = TerminalBenchFixture()
        env = adapter.new_environment(adapter.task("tb-count"), repair_tools=False)
        env.setup(self.root, SimClock())
        self.addCleanup(env.teardown)
        for bad in ("\ud800", 7):
            with self.subTest(bad=bad):
                self.assertFalse(env.step(Action("write", ("data.txt", bad))).ok)
                self.assertEqual(env.read_text("data.txt"), "a\nb\nc\n")

    def test_policy_clone_does_not_share_turn_state(self):
        class Stateful(ReferencePolicy):
            def __init__(self, adapters):
                super().__init__(adapters)
                self.seen = []

            def act(self, ctx):
                if self.seen and ctx.turn == 0:
                    return Action.finish()
                self.seen.append(ctx.turn)
                return super().act(ctx)

        adapter = TerminalBenchFixture()
        policy = Stateful([adapter])
        runs = [supervisor.run_once(adapter, adapter.task("tb-count"), policy, 0, kind, self.root)
                for kind in supervisor.REPLAY_KINDS]
        self.assertEqual([run["passed"] for run in runs], [True] * len(runs))
        self.assertEqual(policy.seen, [])

    def test_environment_edits_do_not_change_the_next_attempt_recipe(self):
        class Local(TerminalBenchFixture):
            RECIPES = (dict(TerminalBenchFixture.RECIPES[1], files={"data.txt": "input\n"}),)

        adapter = Local()
        task = adapter.tasks()[0]
        first = adapter.new_environment(task, repair_tools=False)
        first._recipe["files"]["data.txt"] = "changed\n"
        second = adapter.new_environment(task, repair_tools=False)
        self.assertEqual(adapter.tasks()[0].recipe_digest, task.recipe_digest)
        second.setup(self.root, SimClock())
        self.addCleanup(second.teardown)
        self.assertEqual(second.read_text("data.txt"), "input\n")

    def test_invalid_json_depth_is_a_failed_state_not_a_grader_exception(self):
        depth = 10000
        data = b"[" * depth + b"]" * depth
        for adapter, name in ((OsWorldFixture(), STATE_FILE), (UiE2eFixture(), RECEIPT_FILE)):
            task = adapter.tasks()[0]
            with self.subTest(name=name):
                self.assertFalse(adapter.new_grader(task).grade(task, Snapshot(((name, data),))))

    @staticmethod
    def green():
        data = fixture_receipt(UiE2eFixture._GUI)
        for row in data["checks"]:
            row.update(verdict="PASS", code="ok", ms=5 + len(row["id"]))
        data["totals"], data["verdict"] = recompute(data)
        return data

    def test_ui_requires_checks_in_this_attempt(self):
        adapter = UiE2eFixture()
        task = adapter.task("ui-gui-stop")
        text = json.dumps(self.green())

        class CopyOnly:
            def act(self, ctx):
                return Action("write", (RECEIPT_FILE, text)) if ctx.turn == 0 else Action.finish()

        result = supervisor.run_once(adapter, task, CopyOnly(), 0, "primary", self.root)
        self.assertEqual((result["status"], result["passed"]), ("finished", False))
        actual = supervisor.run_once(adapter, task, ReferencePolicy([adapter]), 0, "primary", self.root)
        self.assertTrue(actual["passed"])

    def test_ui_rejects_malformed_rows_counters_and_totals(self):
        for key, field, value in (("checks", "id", []), ("checks", "ms", -1), ("checks", "ms", True),
                                  ("runtime_counters", "page_errors", False), ("totals", "fail", False)):
            data = self.green()
            target = data[key][0] if key == "checks" else data[key]
            target[field] = value
            with self.subTest(field=field, value=value):
                self.assertFalse(project_ui_e2e_receipt(data)["ok"])

    def test_ui_grade_requires_the_prescribed_check_set(self):
        adapter = UiE2eFixture()
        task = adapter.task("ui-gui-stop")
        grader = adapter.new_grader(task)
        for change in ("duplicate", "engine", "surface"):
            data = self.green()
            if change == "duplicate":
                data["checks"].append(data["checks"][0].copy())
                data["totals"], data["verdict"] = recompute(data)
            else:
                data["checks"][0][change] = "pty" if change == "engine" else "tui"
            snap = Snapshot(((RECEIPT_FILE, json.dumps(data).encode()),))
            with self.subTest(change=change):
                self.assertFalse(grader.grade(task, snap))


class RunnerTests(FolderTest):
    def test_interrupted_pipe_startup_cleans_up_engine_and_pipes(self):
        proc = mock.Mock(pid=12345, stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=io.BytesIO())
        with mock.patch.object(subprocess, "Popen", return_value=proc), \
                mock.patch.object(arms.threading.Thread, "start", side_effect=RuntimeError("no thread")), \
                mock.patch.object(arms, "_kill_session") as stop:
            with self.assertRaisesRegex(RuntimeError, "no thread"):
                arms.run_process(["fixture"], cwd=self.root, env={}, stdin=None, timeout_s=1)
        stop.assert_called_once_with(proc.pid)
        proc.wait.assert_called_once_with(timeout=arms.CLEANUP_GRACE_S)
        self.assertTrue(proc.stdin.closed and proc.stdout.closed and proc.stderr.closed)

    def test_late_environment_change_is_rechecked_before_launch(self):
        config = arms.ClaudeCodeSettings(binary=sys.executable, home=str(self.root))
        arm = arms.DirectArm("claude_code", model="test", claude=config)
        sc = scratch.Scratch("trial", self.root, self.root)
        task = mock.Mock(prompt="test", timeout_s=1)
        with mock.patch.object(arms, "MANAGED_SETTINGS", ()), \
                mock.patch.dict(os.environ, {"EVAL_TEST_SETTING": "value"}), \
                mock.patch.object(arms, "run_process", side_effect=AssertionError("launched")):
            arm.preflight()
            config.pass_env.append("EVAL_TEST_SETTING")
            with self.assertRaises(arms.ArmRefused):
                arm.run(task, self.root, sc, 1)

    def test_one_shot_arguments_are_recorded_and_sent(self):
        flags = ["--verbose", "--print"]
        arm = arms.DirectArm("claude_code", model="m", claude=arms.ClaudeCodeSettings(extra_args=iter(flags)))
        self.assertEqual(arm.settings()["extra_args"], flags)
        self.assertEqual(arm.argv()[-2:], flags)

    def test_out_of_range_cost_does_not_lose_result_and_usage(self):
        result = {"type": "result", "subtype": "success", "total_cost_usd": 10 ** 400,
                  "usage": {"output_tokens": 7}}
        parsed = arms.parse_stream_json(json.dumps(result).encode(), cost_basis="billed")
        self.assertTrue(parsed["claimed_done"])
        self.assertEqual(parsed["usage"]["output"], 7)
        self.assertIsNone(parsed["usage"]["cost"])

    def test_standin_bad_names_are_skipped_before_io(self):
        work = self.root / "work"
        work.mkdir()
        with contextlib.chdir(work), contextlib.redirect_stdout(io.StringIO()) as events:
            standin_engine.write_files({"a\\b": "bad", "bad\0name": "bad", "ok": "done\n"})
        self.assertEqual([p.name for p in work.iterdir()], ["ok"])
        self.assertEqual([json.loads(line)["subtype"] for line in events.getvalue().splitlines()],
                         ["stand_in_bad_path"] * 2)

    def test_standin_writes_reference_bytes_without_mutating_shared_file(self):
        work = self.root / "work"
        work.mkdir()
        other = self.root / "other"
        other.write_bytes(b"first")
        os.link(other, work / "answer")
        with contextlib.chdir(work):
            standin_engine.write_files({"answer": "new\n"})
        self.assertEqual(other.read_bytes(), b"first")
        self.assertEqual((work / "answer").read_bytes(), b"new\n")

    def test_standin_applies_the_same_file_modes_as_validation(self):
        sc = scratch.Scratch("attempt", self.root, self.root)
        work = self.root / "work"
        work.mkdir()
        task = tasks.Task(id="t", prompt="edit", test_command=[], hidden={}, sha256="0" * 64,
                          solution={"script": b"run\n", "plain": b"text\n"}, modes={"script": 0o755})

        def run(argv, *, cwd, env, stdin, timeout_s):
            with contextlib.chdir(cwd), mock.patch.object(os, "chmod") as chmod, \
                    mock.patch.dict(os.environ, env), mock.patch.object(sys, "argv", argv[:1]), \
                    mock.patch.object(sys, "stdin", io.StringIO(stdin.decode())), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(standin_engine.main(), 0)
            self.assertEqual({c.args[0]: c.args[1] for c in chmod.call_args_list},
                             {"script": 0o755, "plain": 0o644})
            return dict(exit=0, signal=None, timed_out=False, stdout=b"", stderr=b"", seconds=0)

        with mock.patch.object(arms, "run_process", run):
            arms.DirectArm("standin").run(task, work, sc, 1)

    def test_scratch_attempt_ids_must_match_the_whole_string(self):
        with mock.patch.object(scratch, "check_bases", side_effect=AssertionError("accepted id")):
            with self.assertRaises(scratch.ScratchError):
                with scratch.attempt("bad\n"):
                    pass

    def test_scratch_cleanup_tries_both_folders_after_one_error(self):
        tmp, xdg = self.root / "tmp", self.root / "xdg"
        remove = scratch._rmtree

        def cleanup(folder):
            if folder.parent == tmp:
                raise PermissionError("first cleanup")
            remove(folder)

        with mock.patch.object(scratch, "check_bases"), mock.patch.object(scratch, "_rmtree", cleanup), \
                mock.patch.object(os, "getuid", return_value=self.root.stat().st_uid, create=True):
            with self.assertRaisesRegex(PermissionError, "first cleanup"):
                with scratch.attempt("trial", tmp, xdg) as sc:
                    pass
        self.assertFalse(sc.xdg_runtime_dir.exists())
        self.assertIs(sc.removed, False)


class GitTests(FolderTest):
    def test_git_wait_is_bounded_and_timeout_is_a_git_error(self):
        def expire(command, *, timeout=None, **kwargs):
            self.assertIsNotNone(timeout, "unbounded git invocation")
            self.assertGreater(timeout, 0)
            raise subprocess.TimeoutExpired(command, timeout)

        with mock.patch.object(subprocess, "run", expire), self.assertRaisesRegex(gitutil.GitError, "timed out"):
            gitutil.git(["status"], self.root)

    def test_changed_paths_include_both_sides_of_a_rename(self):
        (self.root / "old").write_bytes(b"data\n")
        base = gitutil.tree_of_files(self.root)
        (self.root / "old").rename(self.root / "new")
        _, paths = gitutil.diff_from(self.root, base)
        self.assertEqual(paths, ["new", "old"])

    def test_revision_and_path_with_same_name_are_unambiguous(self):
        base = gitutil.tree_of_files(self.root)
        (self.root / base).write_bytes(b"file\n")
        patch, paths = gitutil.diff_from(self.root, base)
        self.assertEqual(paths, [base])
        self.assertIn(b"file", patch)

    def test_harvest_requires_one_branch_not_revision_options(self):
        path = self.root / "repos.json"
        repo = {"name": "project", "path": str(self.root), "test_globs": ["test*"], "test_command": ["check"]}
        for branch in ("--all", "main..next"):
            path.write_text(json.dumps({"schema": harvest.REPOS_SCHEMA, "repos": [dict(repo, branch=branch)]}))
            with self.subTest(branch=branch), self.assertRaises(harvest.HarvestError):
                harvest.load_repos(path)

    def test_harvest_diff_uses_revisions_even_when_named_like_files(self):
        base = gitutil.tree_of_files(self.root)
        (self.root / base).write_bytes(b"tracked\n")
        gitutil.stage_task_files(self.root)
        tree = gitutil.git(["write-tree"], self.root).decode().strip()
        self.assertEqual(harvest.changed(self.root, base, tree), [("A", base)])

    def test_bad_calendar_date_refused_before_output(self):
        with mock.patch.object(harvest, "load_repos", side_effect=AssertionError("date accepted")), \
                mock.patch.object(scratch, "check_bases"), mock.patch.object(harvest.heldout, "check_path"):
            with self.assertRaises(harvest.HarvestError):
                harvest.harvest(self.root / "repos", "2026-02-30", self.root / "output", suite_id="s")
        self.assertFalse((self.root / "output").exists())


if __name__ == "__main__":
    unittest.main()
