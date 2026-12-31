"""Bounds of the evaluation harness: what a task file, a repository list, a caller or an engine that ran in the
work tree can hand it. Each test states one refusal or one guarantee, and runs on every platform."""
from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval import arms, gitutil, harvest, record, runner, scratch, standin_engine, suite, tasks, txtar  # noqa: E402
from eval.tests import build_record, trial  # noqa: E402

WINDOWS = os.name == "nt"
DEEP = "[" * 200_000
SHA = "0" * 64


class Text(str):
    """A str whose methods answer for another value."""

    def split(self, *args, **kwargs):
        return ["harmless"]


class Items(dict):
    """A dict that shows the JSON writer other items than it holds."""

    def items(self):
        return [("forged", True)]


class Whole(int):
    pass


def make_task(**fields) -> tasks.Task:
    base = {"id": "t", "prompt": "p", "test_command": ["x"], "hidden": {}, "solution": {}, "sha256": SHA}
    return tasks.Task(**{**base, **fields})


def link_folder(target: Path, link: Path) -> None:
    """A folder link any user may make: a junction on Windows, a symlink elsewhere."""
    if WINDOWS:
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
    else:
        os.symlink(target, link, target_is_directory=True)


def lstat_as(path: Path, answer):
    """os.lstat, but ``answer`` (a mode, or an exception to raise) for ``path``."""
    real = os.lstat

    def lstat(item, *args, **kwargs):
        if os.fspath(item) != os.fspath(path):
            return real(item, *args, **kwargs)
        if isinstance(answer, OSError):
            raise answer
        return types.SimpleNamespace(st_mode=answer, st_nlink=1, st_file_attributes=0)

    return mock.patch.object(os, "lstat", lstat)


def special_file(path: Path):
    """A FIFO at ``path``; Windows has none on disk, so there a file that lstat reports as one."""
    if hasattr(os, "mkfifo"):
        os.mkfifo(path)
        return contextlib.nullcontext()
    path.write_bytes(b"")
    return lstat_as(path, stat.S_IFIFO | 0o600)


@contextlib.contextmanager
def time_limit(seconds: float = 5):
    """Turn a wait that would never end into a failure (POSIX; the Windows stand-ins above never wait)."""
    if WINDOWS:
        yield
        return
    import signal

    def stop(*_):
        raise AssertionError("still waiting: the call blocked")

    old = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


class FolderTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()

    def folder(self, name: str) -> Path:
        path = self.root / name
        path.mkdir(parents=True)
        return path

    def repository(self, name: str = "work") -> tuple:
        work = self.folder(name)
        (work / "app.py").write_bytes(b"VALUE = 1\n")
        return work, gitutil.snapshot(work)[0]


class TxtarTests(unittest.TestCase):
    def test_only_a_line_feed_ends_a_line(self):
        for mark in ("\x0c", "\x0b", "\r", "\x1c", "\x85", "\u2028"):
            text = f"before{mark}-- hidden/evil.py --\nafter\n"
            with self.subTest(mark=ascii(mark)):
                self.assertEqual(txtar.parse("-- a --\n" + text), ("", {"a": text}))
                self.assertEqual(txtar.parse(txtar.format("", {"a": text})), ("", {"a": text}))

    def test_format_refuses_content_that_would_read_back_as_a_section(self):
        marker = "-- hidden/evil.py --"
        for comment, files in (("", {"a": f"x\n{marker}\ny\n"}), ("", {"a": marker}), (marker + "\r\n", {"a": "x\n"})):
            with self.subTest(comment=comment, files=files), self.assertRaises(txtar.TxtarError):
                txtar.format(comment, files)

    def test_a_name_is_plain_text_that_utf8_can_hold(self):
        for name in ("a\udcff", "a/\ud800/b", Text("../../outside")):
            with self.subTest(name=ascii(name)), self.assertRaises(txtar.TxtarError):
                txtar.check_name(name)


class TaskLoadTests(FolderTest):
    def write(self, meta, *sections: str) -> Path:
        path = self.root / "t.txtar"
        text = meta if isinstance(meta, str) else json.dumps({"id": "t", "test_command": ["x"], **meta})
        path.write_text("\n".join([f"-- task.json --\n{text}", "-- prompt.md --\ngo", "-- hidden/test_x.py --\npass",
                                   *sections, ""]), encoding="utf-8", newline="\n")
        return path

    def refused(self, *args, pattern: str = "") -> None:
        with self.assertRaisesRegex(tasks.TaskError, pattern):
            tasks.load_txtar(self.write(*args))

    def test_a_task_names_nothing_of_gits_own_folder(self):
        for name in (".git/config", "pkg/.GIT/hooks/pre-commit", "git~1/config"):
            with self.subTest(name=name), self.assertRaises(tasks.TaskError):
                tasks.safe_relpath(name)
        for name in (".gitignore", ".github/ci.yml", "pkg/x.git"):
            self.assertEqual(tasks.safe_relpath(name), name)
        self.refused({}, "-- solution/.git/config --\n[core]")

    def test_an_id_is_matched_to_its_end(self):
        self.refused({"id": "t\n"}, pattern="bad task id")

    def test_json_that_is_ambiguous_or_unreadable_is_a_task_error(self):
        for text in ('{"id":"t","test_command":["x"],"timeout_s":5,"timeout_s":900}', DEEP, '{"id":'):
            with self.subTest(text=text[:70]):
                self.refused(text)
        for number in ("NaN", "1e999"):
            with self.subTest(number=number):
                self.refused({}, '-- standin.json --\n{"usage":{"total_cost_usd":%s}}' % number)
        self.refused({}, "-- ../outside --\nx", pattern="bad file name")

    def test_a_command_argument_can_be_passed_to_a_process(self):
        for part in ("a\0b", "a\ud800"):
            with self.subTest(part=ascii(part)):
                self.refused({"test_command": ["x", part]}, pattern="test_command")

    def test_the_stand_in_plan_is_an_object_whose_outcomes_are_a_list(self):
        for plan in ("[]", '{"outcomes":"solve"}', '{"outcomes":[1]}'):
            with self.subTest(plan=plan):
                self.refused({}, f"-- standin.json --\n{plan}", pattern="standin")

    def test_a_hidden_test_is_never_read_as_an_option(self):
        # As a module, "-h.py" is "-h": unittest prints its help and exits 0, which grades as resolved.
        for part in ("{hidden}", "{hidden_modules}"):
            with self.subTest(part=part):
                self.refused({"test_command": ["x", part]}, "-- hidden/-h.py --\npass", pattern="options")
                with self.assertRaises(tasks.TaskError):
                    make_task(test_command=["x", part], hidden={"-h.py": b""}).command()
        self.assertEqual(make_task(test_command=["make"], hidden={"-h.py": b""}).command(), ["make"])

    def stored(self) -> Path:
        folder = self.folder("stored")
        (folder / "hidden" / "sub").mkdir(parents=True)
        (folder / "task.json").write_text('{"id":"t","test_command":["x"]}', encoding="utf-8")
        (folder / "prompt.md").write_text("go", encoding="utf-8")
        (folder / "hidden" / "test_a.py").write_bytes(b"pass\n")
        return folder

    def test_a_special_file_is_refused_not_waited_on(self):
        folder = self.stored()
        with special_file(folder / "hidden" / "sub" / "test_b.py"), time_limit():
            with self.assertRaisesRegex(tasks.TaskError, "special file"):
                tasks.load_dir(folder)
        with special_file(self.root / "pipe.txtar"), time_limit():
            with self.assertRaisesRegex(tasks.TaskError, "special file"):
                tasks.load_txtar(self.root / "pipe.txtar")

    def test_a_folder_that_cannot_be_listed_is_not_read_as_empty(self):
        folder = self.stored()
        real = os.scandir

        def scandir(path):
            if os.fspath(path) == os.fspath(folder / "hidden" / "sub"):
                raise PermissionError("cannot list")
            return real(path)

        with mock.patch.object(os, "scandir", scandir):
            for read in (tasks.load_dir, tasks.dir_digest):
                with self.subTest(read=read.__name__), self.assertRaises(PermissionError):
                    read(folder)


class WorkTreeTests(FolderTest):
    """The hidden tests are written over whatever the engine left."""

    def setUp(self):
        super().setUp()
        self.work = self.folder("work")
        self.outside = self.folder("outside")
        (self.outside / "test_x.py").write_bytes(b"KEEP\n")

    def lay(self, name: str = "test_x.py") -> None:
        make_task(hidden={name: b"NEW\n"}).write_hidden(self.work)
        self.assertEqual((self.work / name).read_bytes(), b"NEW\n")
        self.assertEqual((self.outside / "test_x.py").read_bytes(), b"KEEP\n")

    def test_a_hard_link_is_replaced_not_written_through(self):
        os.link(self.outside / "test_x.py", self.work / "test_x.py")
        self.lay()
        os.link(self.outside / "test_x.py", self.work / "app.py")
        make_task(solution={"app.py": b"SOLVED\n"}).apply_solution(self.work)
        self.assertEqual((self.outside / "test_x.py").read_bytes(), b"KEEP\n")

    def test_a_link_in_place_of_a_folder_is_never_followed(self):
        link_folder(self.outside, self.work / "tests")
        self.lay("tests/test_x.py")
        self.work.rename(self.root / "moved")
        link_folder(self.outside, self.work)
        self.lay()

    def test_what_the_engine_locked_is_still_replaced(self):
        # A refusal here is a grader failure: replaced, and left out of the valid-runs score.
        inside = self.work / "tests"
        inside.mkdir()
        (inside / "test_x.py").write_bytes(b"ENGINE\n")
        os.chmod(inside / "test_x.py", 0o400)
        for name in ("tests/test_x.py", "tests/test_new.py", "test_new.py"):
            if not WINDOWS:
                os.chmod(inside, 0o400)
                os.chmod(self.work, 0o500)
            with self.subTest(name=name):
                self.lay(name)

    def test_a_special_file_is_replaced(self):
        left = self.work / "test_x.py"
        if WINDOWS:   # no FIFO there: a read-only file is what the path can hold that refuses a writer
            left.write_bytes(b"ENGINE\n")
            os.chmod(left, stat.S_IREAD)
        else:
            os.mkfifo(left)
        with time_limit():
            self.lay()
        self.assertTrue(stat.S_ISREG(os.lstat(left).st_mode))


class ScratchTests(FolderTest):
    def test_cleanup_never_changes_a_file_outside_the_tree(self):
        outside = self.root / "outside"
        outside.write_bytes(b"KEEP\n")
        locked = self.folder("tree/locked")
        os.link(outside, locked / "shared")
        os.chmod(outside, 0o400)
        if not WINDOWS:
            os.symlink(outside, locked / "link")
            os.chmod(locked, 0o500)
        before = stat.S_IMODE(outside.stat().st_mode)
        try:
            # Windows cannot remove one name of a read-only file and leave the other read-only: it is left.
            with self.assertRaises(PermissionError) if WINDOWS else contextlib.nullcontext():
                scratch._rmtree(self.root / "tree")
            self.assertEqual(stat.S_IMODE(outside.stat().st_mode), before)
            self.assertEqual((self.root / "tree").exists(), WINDOWS)
        finally:
            os.chmod(outside, 0o600)

    def test_whatever_the_engine_left_is_removed(self):
        for mode in (0o000, 0o400, 0o500, 0o600):
            with self.subTest(mode=oct(mode)):
                tree = self.folder(f"tree-{mode:o}")
                (tree / "locked" / "below").mkdir(parents=True)
                (tree / "locked" / "below" / "file").write_bytes(b"x")
                os.chmod(tree / "locked", mode)
                scratch._rmtree(tree)
                self.assertFalse(os.path.lexists(tree))
        file = self.root / "file"   # the engine can put a file where its own TMPDIR was
        file.write_bytes(b"x")
        scratch._rmtree(file)
        self.assertFalse(file.exists())

    def test_one_folder_cannot_be_both_bases(self):
        with mock.patch.object(os, "getuid", return_value=1, create=True), \
                mock.patch.object(os.path, "expanduser", return_value=str(self.root / "home")):
            scratch.check_bases(self.root / "a", self.root / "b")
            with self.assertRaisesRegex(scratch.ScratchError, "both scratch bases"):
                scratch.check_bases(self.root / "a", self.root / "a")


class GitTests(FolderTest):
    def test_the_lock_of_a_killed_git_does_not_lose_the_diff(self):
        work, base = self.repository()
        (work / ".git" / "index.lock").write_bytes(b"")
        (work / "app.py").write_bytes(b"VALUE = 2\n")
        patch, paths = gitutil.diff_from(work, base)
        self.assertEqual(paths, ["app.py"])
        self.assertIn(b"+VALUE = 2", patch)

    def test_a_broken_repository_never_gives_way_to_one_around_it(self):
        outer, _ = self.repository("outer")
        before = (outer / ".git" / "index").read_bytes()
        work, _ = self.repository("outer/work")
        (work / ".git" / "HEAD").write_bytes(b"broken\n")
        with self.assertRaises(gitutil.GitError):
            gitutil.tree_of_files(work)
        self.assertEqual((outer / ".git" / "index").read_bytes(), before)

    def test_a_special_file_in_the_repository_is_refused(self):
        for index, place in enumerate(("refs/heads/pipe", "objects/pack/pack-1.idx")):
            work, base = self.repository(f"work{index}")
            path = work.joinpath(".git", *place.split("/"))
            path.parent.mkdir(exist_ok=True)
            with self.subTest(place=place), special_file(path), mock.patch.object(gitutil, "GIT_TIMEOUT_S", 2):
                with self.assertRaisesRegex(gitutil.GitError, "special file"):
                    gitutil.diff_from(work, base)

    def test_a_linked_work_tree_is_refused_and_what_it_leads_to_is_not_reset(self):
        other, base = self.repository("other")
        config = other / ".git" / "config"
        config.write_bytes(config.read_bytes() + b"[user]\n\tname = owner\n")
        before = config.read_bytes()
        link_folder(other, self.root / "work")
        with self.assertRaisesRegex(gitutil.GitError, "untrusted"):
            gitutil.diff_from(self.root / "work", base)
        self.assertEqual(config.read_bytes(), before)

    def test_the_base_is_an_object_id_not_a_name_the_engine_can_move(self):
        work, base = self.repository()
        for name in ("HEAD", "main", base[:12], base + "^{tree}", Text(base)):
            with self.subTest(name=name), self.assertRaisesRegex(gitutil.GitError, "base revision"):
                gitutil.diff_from(work, name)
        self.assertEqual(gitutil.diff_from(work, base), (b"", []))

    def test_git_that_cannot_start_is_a_git_error(self):
        with self.assertRaises(gitutil.GitError):
            gitutil.git(["status", "a\0b"], self.root)
        with self.assertRaises(gitutil.GitError):
            gitutil.git(["status"], self.root / "absent")


class HarvestTests(FolderTest):
    def repos(self, text: str | None = None, **fields) -> Path:
        path = self.root / "repos.json"
        entry = {"name": "p", "path": str(self.root / "work"), "branch": "main", "test_globs": ["t*"],
                 "test_command": ["x"], **fields}
        path.write_text(text or json.dumps({"schema": harvest.REPOS_SCHEMA, "repos": [entry]}), encoding="utf-8")
        return path

    def test_an_ambiguous_or_unreadable_list_is_refused(self):
        good = self.repos().read_text(encoding="utf-8")
        for text in (good[:-1] + ', "repos": []}', DEEP, "{"):
            with self.subTest(text=text[:40]), self.assertRaisesRegex(harvest.HarvestError, "not JSON"):
                harvest.load_repos(self.repos(text))
        with self.assertRaisesRegex(harvest.HarvestError, "bad or duplicate"):
            harvest.load_repos(self.repos(name="p\n"))

    def test_a_revision_is_never_read_as_an_option(self):
        work, base = self.repository()
        option = f"--output={self.root / 'written'}"
        repo = {"name": "p", "path": str(work), "test_globs": ["t*"], "test_command": ["x"]}
        for call in (lambda: harvest.changed(work, option, base), lambda: harvest.changed(work, base, option),
                     lambda: harvest.tree_files(work, "--name-only"),
                     lambda: harvest.candidate_commits(work, "--all", "2020-01-01"),
                     lambda: harvest.build_candidate(repo, "--all", {})):
            with self.assertRaisesRegex(harvest.HarvestError, "not a revision"):
                call()
        self.assertFalse((self.root / "written").exists())

    def test_an_object_the_clone_lacks_is_a_git_error(self):
        work, _ = self.repository()
        with self.assertRaisesRegex(gitutil.GitError, "missing"):
            harvest._cat_blobs(work, ["1" * 40])

    def run_harvest(self, **fields) -> None:
        with mock.patch.object(scratch, "check_bases"):
            harvest.harvest(self.root / "repos.json", "2020-01-01", self.root / "out", log=lambda _: None,
                            **{"suite_id": "s", **fields})

    def test_what_no_suite_could_hold_is_refused_before_output(self):
        self.repository()
        self.repos()
        issues = self.root / "issues.json"
        for fields, text in (({"suite_id": "s\n"}, "{}"), ({"version": " "}, "{}"), ({}, "[]"), ({}, '{"a":"1","a":"2"}')):
            issues.write_text(text, encoding="utf-8")
            with self.subTest(fields=fields, text=text), self.assertRaises(harvest.HarvestError):
                self.run_harvest(issues_path=issues, **fields)
            self.assertFalse((self.root / "out").exists())

    def test_a_branch_that_excludes_commits_is_not_an_empty_harvest(self):
        self.repository()
        self.repos(branch="^main")
        with self.assertRaisesRegex(harvest.HarvestError, "not one commit"):
            self.run_harvest()


class RecordTests(FolderTest):
    def good(self) -> dict:
        return build_record([trial("a", 1, "pass")], k=1, attempts=1)

    def test_deep_nesting_is_a_value_error(self):
        path = self.root / "record.json"
        path.write_text(DEEP, encoding="utf-8")
        for read in (lambda: record.loads(DEEP), lambda: record.load(path)):
            with self.assertRaisesRegex(ValueError, "nested too deeply"):
                read()

    def test_a_subclass_cannot_show_the_checks_and_the_writer_two_values(self):
        self.assertEqual(record.validate(self.good()), [])
        for where, change in (("record.suite", lambda r: r.update(suite=Items(r["suite"]))),
                              ("record.label", lambda r: r.update(label=Text(r["label"]))),
                              ("record.plan.k", lambda r: r["plan"].update(k=Whole(1))),
                              ("record.trials", lambda r: r.update(trials=type("Rows", (list,), {})(r["trials"])))):
            data = self.good()
            change(data)
            with self.subTest(where=where):
                self.assertTrue(any(line.startswith(where) for line in record.validate(data)))

    def test_text_without_utf8_is_reported_not_raised(self):
        data = json.loads(json.dumps(self.good()).replace('"a"', '"\\ud800"'))
        self.assertTrue(any("plan_sha256" in line for line in record.validate(data)))


class ArmTests(FolderTest):
    def test_a_wait_has_a_finite_positive_limit(self):
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("started")):
            for limit in (float("nan"), float("inf"), -1, 0, True, "5", None, 10 ** 400):
                with self.subTest(limit=str(limit)[:9]), self.assertRaisesRegex(ValueError, "timeout_s"):
                    arms.run_process(["x"], cwd=self.root, env={}, stdin=None, timeout_s=limit)

    def test_an_interrupted_cleanup_still_empties_the_session(self):
        process = mock.Mock(pid=12345, stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=io.BytesIO())
        with mock.patch.object(subprocess, "Popen", return_value=process), \
                mock.patch.object(arms, "_kill_session", side_effect=[KeyboardInterrupt, None]) as kill:
            with self.assertRaises(KeyboardInterrupt):
                arms.run_process(["x"], cwd=self.root, env={}, stdin=None, timeout_s=1)
        self.assertEqual(kill.call_args_list, [mock.call(12345)] * 2)

    def test_a_deeply_nested_line_does_not_hide_the_result(self):
        lines = [DEEP, json.dumps({"type": "result", "subtype": "success", "usage": {"output_tokens": 7}})]
        parsed = arms.parse_stream_json("\n".join(lines).encode(), cost_basis="unknown")
        self.assertEqual((parsed["claimed_done"], parsed["usage"]["output"]), (True, 7))

    def test_settings_that_cannot_be_read_count_as_set(self):
        deep = self.root / "deep.json"
        deep.write_text(DEEP, encoding="utf-8")
        self.assertEqual(arms.settings_in_effect([deep]), [str(deep)])
        # Nothing is at the path here, so an answer of "absent" would come from the refusal alone.
        hidden = self.root / "closed" / "settings.json"
        with lstat_as(hidden, PermissionError("cannot search")):
            self.assertEqual(arms.settings_in_effect([hidden]), [str(hidden)])
        with special_file(self.root / "pipe.json"), time_limit():
            if not WINDOWS:   # the stand-in for a FIFO there is an empty file, which already counts
                self.assertEqual(arms.settings_in_effect([self.root / "pipe.json"]), [str(self.root / "pipe.json")])
        self.assertEqual(arms.settings_in_effect([self.root / "absent.json"]), [])

    def test_the_engine_checked_is_the_engine_the_work_tree_cannot_replace(self):
        binary = self.folder("bin") / "claude.exe"
        binary.write_bytes(b"#!/bin/sh\n")
        os.chmod(binary, 0o755)
        relative = os.path.join("bin", "claude.exe")
        with contextlib.chdir(self.root), mock.patch.object(arms, "MANAGED_SETTINGS", ()):
            arms.DirectArm("claude_code", model="m", claude=arms.ClaudeCodeSettings(binary=str(binary))).preflight()
            with self.assertRaisesRegex(arms.ArmRefused, "relative path"):
                arms.DirectArm("claude_code", model="m", claude=arms.ClaudeCodeSettings(binary=relative)).preflight()

    def test_extra_arguments_are_a_list_of_plain_strings(self):
        for extra in ("--verbose", b"--verbose", ["--verbose", 5], ["a\0b"], [Text("--model=other")]):
            with self.subTest(extra=extra):
                with self.assertRaises(arms.ArmRefused):
                    arms.DirectArm("claude_code", model="m", claude=arms.ClaudeCodeSettings(extra_args=extra))
                with self.assertRaises(arms.ArmRefused):
                    arms.RecursionArm("claude_code", extra_args=extra)
        args = types.SimpleNamespace(engine="claude_code", model="m", effort=None, permission_mode=None,
                                     claude_binary="claude", claude_home=None, pass_env=None)
        pinned = types.SimpleNamespace(arms={"claude_code": {"extra_args": "--verbose"}}, frozen=False)
        for name in ("direct", "recursion"):
            with self.subTest(name=name), self.assertRaises(runner.RunRefused):
                runner.make_arms([name], pinned, args)


class RunnerTests(FolderTest):
    def setUp(self):
        super().setUp()
        self.suite = suite.load_dev(runner.DEV_SUITE)
        self.enterContext(mock.patch.object(scratch, "check_bases"))

    def run_suite(self, attempt, *, loaded=None, arm=None, **fields):
        with mock.patch.object(runner, "run_attempt", attempt):
            return runner.run(loaded or self.suite, [arm or arms.DirectArm("standin")],
                              **{"k": 1, "out_dir": self.root / "out", "log": lambda _: None, **fields})

    @staticmethod
    def blank(ctx, arm, task, index, **_):
        return runner.blank_trial(f"{ctx.record_id}.{task.id}.{index}", task.id, index, True, None)

    def test_a_suite_that_cannot_be_loaded_is_a_refusal(self):
        manifest = {"schema": suite.SCHEMA_ID, "id": "s", "version": "1", "split": "dev", "frozen": False,
                    "tasks": [{"id": "t", "file": "t.txtar"}]}
        path = self.root / "suite.json"
        for text, task in ((json.dumps(manifest), "no sections"), (json.dumps(manifest), "-- ../x --\n"),
                           (json.dumps(manifest), None), (DEEP, ""),
                           (json.dumps({**manifest, "arms": {"standin": "abc"}}), "no sections")):
            path.write_text(text, encoding="utf-8")
            (self.root / "t.txtar").unlink(missing_ok=True)
            if task is not None:
                (self.root / "t.txtar").write_text(task, encoding="utf-8")
            with self.subTest(text=text[:20], task=task), mock.patch.object(runner, "DEV_SUITE", path), \
                    mock.patch.object(runner.heldout, "declare"), \
                    contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(runner.main(["--suite", "dev"]), 2)
                self.assertTrue(errors.getvalue().startswith("refused: "))

    def test_the_settings_of_an_engine_are_an_object(self):
        manifest = {**json.loads(runner.DEV_SUITE.read_text(encoding="utf-8")), "arms": {"claude_code": ["model"]}}
        with self.assertRaisesRegex(suite.SuiteError, "must be an object"):
            suite._parse(runner.DEV_SUITE, allow_held_out=False, checked=(b"", manifest))

    def test_a_record_that_could_not_be_stored_is_refused_before_any_attempt(self):
        attempt = mock.Mock(side_effect=self.blank)
        first = dataclasses.replace(self.suite.tasks[0], cluster=5)
        for fields in ({"arm": arms.DirectArm("standin", model="")}, {"arm": arms.DirectArm("standin", route=7)},
                       {"loaded": dataclasses.replace(self.suite, tasks=[first])},
                       {"loaded": dataclasses.replace(self.suite, evaluated_commit=5)}):
            with self.subTest(fields=list(fields)), self.assertRaisesRegex(runner.RunRefused, "record would not be"):
                self.run_suite(attempt, **fields)
        attempt.assert_not_called()
        self.assertEqual(len(self.run_suite(attempt).records), 1)

    def test_jobs_is_a_positive_integer(self):
        for jobs in (0, -3, True, 1.5, float("nan"), "2"):
            with self.subTest(jobs=jobs), self.assertRaisesRegex(runner.RunRefused, "jobs"):
                self.run_suite(self.blank, jobs=jobs)

    def test_a_fatal_error_starts_no_attempt_still_queued(self):
        started = []
        stopping = threading.Event()
        real = runner.ThreadPoolExecutor.shutdown

        def shutdown(executor, *args, **fields):
            # The queue is emptied without waiting, and only then may the attempt in progress end.
            real(executor, wait=False, cancel_futures=fields.get("cancel_futures", False))
            stopping.set()
            return real(executor, *args, **fields)

        def attempt(ctx, arm, task, index, **_):
            started.append(task.id)
            if len(started) == 1:
                raise SystemExit("fatal")
            stopping.wait(10)
            return self.blank(ctx, arm, task, index)

        with mock.patch.object(runner.ThreadPoolExecutor, "shutdown", shutdown), self.assertRaises(SystemExit):
            self.run_suite(attempt)
        self.assertLessEqual(len(started), 2)
        self.assertGreater(len(self.suite.tasks), 2)

    def test_an_interrupted_record_leaves_no_partial_file(self):
        with mock.patch.object(record, "dumps", return_value='{"schema": "\ud800'), self.assertRaises(ValueError):
            self.run_suite(self.blank)
        self.assertEqual([p for p in (self.root / "out").rglob("*") if p.is_file()], [])
        path = self.run_suite(self.blank).records["direct"]
        self.assertEqual([p for p in (self.root / "out").rglob("*") if p.is_file()], [path])
        self.assertNotIn(b"\r", path.read_bytes())
        self.assertEqual(record.load(path)["suite"]["id"], "dev")

    def test_a_file_name_that_is_not_utf8_does_not_cost_the_grade(self):
        done = {"exit": 1, "signal": None, "timed_out": False, "stdout": b"", "stderr": b"", "seconds": 0.0}
        context = runner.Context("r", self.root / "tmp", self.root / "xdg", self.root / "kept")
        refusal = gitutil.GitError("untrusted link in .git/refs/\udcff in worktree")
        with mock.patch.object(os, "getuid", return_value=self.root.stat().st_uid, create=True), \
                mock.patch.object(arms, "run_process", return_value=done), \
                mock.patch.object(gitutil, "diff_from", side_effect=refusal):
            row = runner.run_attempt(context, arms.DirectArm("standin"), self.suite.tasks[0], 1)
        self.assertEqual((row["grade"]["verdict"], row["error"]["tier"]), ("unresolved", "agent"))
        self.assertIn(b"udcff", next(self.root.glob("kept/*/patch-error.txt")).read_bytes())


class StandinTests(FolderTest):
    def engine(self, plan, *, number: str = "1", stdin: str | None = None) -> tuple:
        path = self.root / "plan.json"
        path.write_text(json.dumps(plan), encoding="utf-8")
        work = self.root / "work"
        work.mkdir(exist_ok=True)
        message = json.dumps({"message": {"content": [{"text": "go"}]}})
        with contextlib.chdir(work), contextlib.redirect_stdout(io.StringIO()) as out, \
                mock.patch.dict(os.environ, {"EVAL_STANDIN_PLAN": str(path), "EVAL_STANDIN_TRIAL": number}), \
                mock.patch.object(sys, "argv", ["engine"]), \
                mock.patch.object(sys, "stdin", io.StringIO((stdin or message) + "\n")):
            code = standin_engine.main()
        return code, [json.loads(line) for line in out.getvalue().splitlines()], sorted(p.name for p in work.iterdir())

    def test_a_plan_or_trial_number_it_cannot_follow_is_an_error_result(self):
        solve = {"outcomes": ["solve"], "solution": {"app.py": "x\n"}}
        for plan, number in (({**solve, "outcomes": "solve"}, "1"), ([solve], "1"), (solve, "0"), (solve, "-1"),
                             (solve, "1_0"), (solve, "one")):
            with self.subTest(plan=type(plan).__name__, number=number):
                code, lines, files = self.engine(plan, number=number)
                self.assertEqual((code, lines[-1]["type"], lines[-1]["is_error"], files), (2, "result", True, []))
        self.assertEqual(self.engine(solve)[::2], (0, ["app.py"]))

    def test_it_writes_nothing_of_gits_own_folder(self):
        code, lines, files = self.engine({"outcomes": ["solve"], "solution": {".git/config": "x", "a/.GIT/y": "x"}})
        self.assertEqual((code, files), (0, []))
        self.assertEqual([line.get("subtype") for line in lines].count("stand_in_bad_path"), 2)

    def test_a_deeply_nested_message_is_a_bad_message(self):
        code, lines, _ = self.engine({}, stdin=DEEP)
        self.assertEqual((code, lines[-1]["is_error"]), (2, True))


if __name__ == "__main__":
    unittest.main()
