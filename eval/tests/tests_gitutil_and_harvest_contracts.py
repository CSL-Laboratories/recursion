"""Offline contracts for task repositories, harvested suites and arm settings."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(Path(__file__).parents[2]))

from eval import PACKAGE_ROOT, arms, gitutil, harvest, runner, scratch, tasks


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_files(root, files):
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def read_files(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


class LocalCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=False)
        self.addCleanup(lambda: self.assertFalse(os.path.lexists(temp.name)))
        self.root = Path(self.enterContext(temp))
        self.work = self.root / "repo"
        self.work.mkdir()

    def git(self, *args, **kwargs):
        return gitutil.git(list(args), self.work, **kwargs)

    def rev(self, name="HEAD"):
        return self.git("rev-parse", name).decode("ascii").strip()

    def assert_utc_timestamp(self, actual, expected):
        self.assertIn(actual, (expected + "+00:00", expected + "Z"))


class GitContracts(LocalCase):
    def test_snapshot_ignores_caller_identity_config_and_index(self):
        with patch.dict(os.environ, GIT_AUTHOR_NAME="caller", GIT_COMMITTER_EMAIL="caller@invalid",
                        GIT_DIR="missing", GIT_INDEX_FILE="other", GIT_CONFIG_GLOBAL="other",
                        GIT_CONFIG_NOSYSTEM="0", GIT_ALLOW_PROTOCOL="file"):
            env = gitutil.git_env()
            self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
            self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
            self.assertEqual(env["GIT_ALLOW_PROTOCOL"], "")
            self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")
            self.assertTrue({"GIT_DIR", "GIT_INDEX_FILE"}.isdisjoint(env))
            first = gitutil.snapshot(self.work)
        other = self.root / "other"
        other.mkdir()
        self.assertEqual(gitutil.snapshot(other), first)
        self.assertEqual(first, (self.rev(), self.rev("HEAD^{tree}")))
        log = self.git("log", "-1", "--format=%an %ae %aI%n%cn %ce %cI")
        author, committer = log.decode("ascii").splitlines()
        self.assertEqual(author, committer)
        identity, timestamp = author.rsplit(" ", 1)
        self.assertEqual(identity, "recursion-eval eval@invalid")
        self.assert_utc_timestamp(timestamp, "2026-01-01T00:00:00")
        with self.assertRaisesRegex(gitutil.GitError, "^snapshot requires a fresh worktree"):
            gitutil.snapshot(self.work)

    def test_patch_replays_the_whole_dirty_tree_against_the_original_snapshot(self):
        start = {".gitignore": b"*.cache\n", "tracked.cache": b"before\n", "remove": b"obsolete\n",
                 "old name": b"moved intact\n", "data.bin": b"\0\xffold\n", "edit": b"one\n"}
        write_files(self.work, start)
        base, tree = gitutil.snapshot(self.work)
        self.assertEqual(gitutil.diff_from(self.work, base), (b"", []))
        self.assertEqual(gitutil.tree_of_files(self.work), tree)

        (self.work / "old name").rename(self.work / "new name")
        (self.work / "remove").unlink()
        (self.work / "edit").write_bytes(b"staged\n")
        self.git("add", "edit")
        edits = {"edit": b"final\n", "tracked.cache": b"after\n", "data.bin": b"\0new\x80",
                 "sub/added": b"last line without newline"}
        write_files(self.work, {**edits, "never.cache": b"ignored\n", ".git/info/exclude": b"sub/\n",
                                ".git/info/attributes": b"edit -diff\n"})
        delta, paths = gitutil.diff_from(self.work, base)
        self.assertEqual(paths, sorted([*edits, "remove", "new name", "old name"]))
        self.assertIn(b"GIT binary patch", delta)
        self.assertIn(b"-one\n+final\n", delta)
        self.assertNotIn(b"never.cache", delta)
        self.assertEqual((self.work / "never.cache").read_bytes(), b"ignored\n")
        self.assertEqual(gitutil.diff_from(self.work, base), (delta, paths))

        replay = self.root / "replay"
        write_files(replay, start)
        self.assertEqual(gitutil.snapshot(replay), (base, tree))
        gitutil.git(["apply", "--cached", "--binary", "-"], replay, input=delta)
        result = gitutil.git(["write-tree"], replay).decode("ascii").strip()
        expected = {".gitignore": start[".gitignore"], "new name": start["old name"], **edits}
        self.assertEqual(harvest.tree_files(replay, result), {n: (v, 0o644) for n, v in expected.items()})
        self.assertCountEqual(harvest.changed(replay, base, result),
                              [("D", "remove"), ("D", "old name"), ("A", "new name"), ("A", "sub/added"),
                               ("M", "edit"), ("M", "tracked.cache"), ("M", "data.bin")])

    def test_detached_commit_and_utf8_path_survive_a_dirty_worktree(self):
        base, _ = gitutil.snapshot(self.work)
        self.git("checkout", "-q", "--detach", base)
        name = "notes/\u96ea.txt"
        raw = name.encode("utf-8")
        disk_name = os.fsdecode(raw)
        write_files(self.work, {disk_name: b"snow\n"})
        self.git("add", "-A")
        self.git("commit", "-qm", "snow")
        tip = self.rev()
        self.assertNotEqual(tip, base)
        self.assertEqual(harvest.changed(self.work, base, tip), [("A", name)])
        if disk_name == name:
            self.assertEqual(harvest.tree_files(self.work, tip), {name: (b"snow\n", 0o644)})
        else:
            with self.assertRaisesRegex(harvest.HarvestError, "cannot be written"):
                harvest.tree_files(self.work, tip)
        write_files(self.work, {"later": b"unstaged\n"})
        delta, paths = gitutil.diff_from(self.work, base)
        self.assertEqual(paths, ["later", name])
        self.assertIn(raw, delta)
        self.assertIn(b"+snow\n", delta)
        self.assertIn(b"+unstaged\n", delta)
        self.assertEqual(self.rev(), tip)
        self.assertEqual(self.rev("main"), base)
        self.assertEqual((self.work / ".git/HEAD").read_bytes().strip(), tip.encode("ascii"))

    def test_bad_revision_is_refused_before_touching_the_index(self):
        for rev in (None, b"HEAD", "", "-p", "two refs", "HEAD\n", "bad\0ref"):
            with self.subTest(rev=rev), self.assertRaises(gitutil.GitError) as caught:
                gitutil.diff_from(self.work, rev)
            self.assertEqual(str(caught.exception), f"invalid base revision {rev!r}")
        gitutil.snapshot(self.work)
        write_files(self.work, {"keep": b"staged"})
        self.git("add", "keep")
        index = self.work / ".git/index"
        before = index.read_bytes()
        with self.assertRaisesRegex(gitutil.GitError, r"^git rev-parse --verify --quiet failed \([1-9]\d*\)"):
            gitutil.diff_from(self.work, "absent")
        self.assertEqual(index.read_bytes(), before)

    def test_indirect_object_store_is_refused(self):
        base, _ = gitutil.snapshot(self.work)
        write_files(self.work, {".git/objects/info/alternates": b"../../outside\n"})
        with self.assertRaises(gitutil.GitError) as caught:
            gitutil.diff_from(self.work, base)
        self.assertEqual(str(caught.exception), "untrusted .git/objects/info/alternates in worktree")

    def test_link_in_committed_tree_is_refused_even_without_host_symlink_support(self):
        gitutil.snapshot(self.work)
        blob = self.git("hash-object", "-w", "--stdin", input=b"../outside").decode("ascii").strip()
        self.git("update-index", "--add", "--cacheinfo", f"120000,{blob},jump")
        self.git("commit", "-qm", "link")
        tip = self.rev()
        with self.assertRaises(harvest.HarvestError) as caught:
            harvest.tree_files(self.work, tip)
        self.assertEqual(str(caught.exception), f"{tip[:12]}: jump is a blob with mode 120000")

    def test_git_failure_message_is_bounded_and_timeout_keeps_its_cause(self):
        failure = subprocess.CompletedProcess(["git"], 9, b"partial", b"\xff" + b"x" * 900)
        with patch.object(subprocess, "run", return_value=failure):
            with self.assertRaises(gitutil.GitError) as caught:
                self.git("show", "HEAD")
            self.assertEqual(str(caught.exception), "git show HEAD failed (9): \ufffd" + "x" * 499)
            self.assertEqual(self.git("show", "HEAD", check=False), b"partial")
        timeout = subprocess.TimeoutExpired(["git"], 2)
        with patch.object(subprocess, "run", side_effect=timeout), self.assertRaises(gitutil.GitError) as caught:
            self.git("status", check=False)
        self.assertEqual(str(caught.exception), "git status timed out after 2 s")
        self.assertIs(caught.exception.__cause__, timeout)


class ReportClock(datetime):
    @classmethod
    def now(cls, tz=None):
        return cls(2026, 2, 3, 4, 5, 6, tzinfo=tz)


class HarvestContracts(LocalCase):
    start = {"answer": b"0\n", "old": b"gone", "tests/test_old": b"obsolete",
             "tests/test_input": b"0\n", "raw": b"a\0\xff\n"}
    hidden = {"tests/test_input": b"42\n",
              "tests/unit/test_answer.py": (b"from pathlib import Path\n"
                                            b"want = Path('tests/test_input').read_bytes()\n"
                                            b"raise SystemExit(int(Path('answer').read_bytes() != want))\n")}
    solution = {"answer": b"42\n", "data": b"\x80\0\n"}

    def setUp(self):
        super().setUp()
        self.tmp, self.xdg = self.root / "tmp", self.root / "xdg"
        self.repos = self.root / "repos.json"
        self.config = {"name": "demo", "path": str(self.work), "branch": "main",
                       "test_globs": ["tests/**/test_*"], "grading_timeout_s": 5, "timeout_s": 10,
                       "test_command": ["{python}", "-I", "-B", "tests/unit/test_answer.py"]}
        home = str(self.root / "user")
        self.enterContext(patch.dict(os.environ, HOME=home, USERPROFILE=home))
        if os.name == "nt":
            # The scratch owner check and process group cleanup use POSIX APIs.
            # Our grader runs one process with no children and exits on its own.
            self.enterContext(patch.object(os, "getuid", return_value=self.root.stat().st_uid, create=True))
            self.enterContext(patch.object(arms, "_kill_session"))

    def history(self):
        write_files(self.work, self.start)
        self.parent, self.parent_tree = gitutil.snapshot(self.work)
        for name in ("old", "tests/test_old"):
            (self.work / name).unlink()
        write_files(self.work, {**self.hidden, **self.solution})
        self.git("add", "-A")
        self.git("commit", "-qm", "Update answer\n\nUse the input.\n\nReviewed-by: A")
        self.tip, self.tree = self.rev(), self.rev("HEAD^{tree}")
        self.task_id = "h-" + sha(f"demo:{self.tip}".encode("utf-8"))[:12]
        write_files(self.work, {"answer": b"dirty", "unknown": b"never committed"})

    def collect(self, out, **options):
        body = {"schema": "recursion-eval-repos/1", "repos": [self.config]}
        self.repos.write_text(json.dumps(body) + "\n", encoding="utf-8", newline="\n")
        with patch.object(harvest, "datetime", ReportClock):
            return harvest.harvest(self.repos, "2026-01-01", out, suite_id="sample", reruns=1,
                                   tmp_base=self.tmp, xdg_base=self.xdg, log=lambda _: None, **options)

    def check_scratch(self):
        for base in (self.tmp, self.xdg):
            self.assertEqual(list(base.iterdir()), [])

    def test_two_real_harvests_publish_identical_bytes_and_independent_digests(self):
        self.history()
        # A rejected root consumes no slot. A second eligible change must stay out.
        write_files(self.work, {"answer": b"43\n", "tests/test_input": b"43\n"})
        self.git("add", "answer", "tests/test_input")
        self.git("commit", "-qm", "Another answer")
        head = self.rev()
        write_files(self.work, {"answer": b"dirty"})
        self.assertEqual(harvest.candidate_commits(self.work, "main", "2026-01-01"), [self.parent, self.tip, head])
        self.assertEqual(harvest.candidate_commits(self.work, "main", "2026-01-02"), [])
        out = self.root / "one"
        report = self.collect(out, max_per_repo=1)
        self.check_scratch()
        self.assertEqual(report["kept"], 1)
        self.assertEqual(report["rejected"], [{"repo": "demo", "commit": self.parent, "reason": "root commit"}])
        self.assertEqual(report["repos"], [{"name": "demo", "branch": "main", "head": head}])
        self.assert_utc_timestamp(report["harvested_at"], "2026-02-03T04:05:06")
        self.assertEqual(report["repos_sha256"], sha(self.repos.read_bytes()))
        lines = [f"{sha((PACKAGE_ROOT / name).read_bytes())}  {name}\n" for name in sorted(harvest.HARVEST_FILES)]
        self.assertEqual(report["harvest_sha256"], sha("".join(lines).encode("utf-8")))
        second = self.root / "two"
        self.assertEqual(self.collect(second, max_per_repo=1), report)
        self.check_scratch()
        self.assertEqual(read_files(second), read_files(out))
        for folder in (out, second):
            self.assertEqual({p.name for p in folder.iterdir()}, {"harvest-report.json", "suite.json", self.task_id})
        self.assertEqual(json.loads((out / "harvest-report.json").read_bytes()), report)
        manifest = json.loads((out / "suite.json").read_bytes())
        keys = ("harvest_sha256", "repos_sha256", "not_before", "reruns", "repos")
        self.assertEqual(manifest["harvest"], {k: report[k] for k in keys})
        folder = out / self.task_id
        files = read_files(folder)
        lines = sorted(f"{sha(data)}  {name}\n" for name, data in files.items())
        digest = sha("".join(lines).encode("utf-8"))
        self.assertEqual(manifest["tasks"], [{"id": self.task_id, "dir": self.task_id, "sha256": digest,
                                              "parent_tree": self.parent_tree, "parent_commit": self.parent,
                                              "commit": self.tip, "commit_tree": self.tree, "cluster": "demo"}])
        self.check_task(folder, files)
        (folder / "solution/data").write_bytes(b"changed")
        self.assertNotEqual(tasks.dir_digest(folder), digest)

    def check_task(self, folder, files):
        created_at = json.loads(files["task.json"])["created_at"]
        self.assert_utc_timestamp(created_at, "2026-01-01T00:00:00")
        meta = {"id": self.task_id, "cluster": "demo", "created_at": created_at,
                "test_command": self.config["test_command"], "timeout_s": 10, "grading_timeout_s": 5,
                "solution_deletes": ["old", "tests/test_old"], "modes": {}, "commit_tree": self.tree,
                "source": {"repo": "demo", "commit": self.tip, "parent": self.parent}}
        self.assertLessEqual(len(files["start.tar"]), 2 * tarfile.RECORDSIZE)
        with tarfile.open(folder / "start.tar") as archive:
            self.assertEqual(archive.getnames(), sorted(self.start))
            for member in archive:
                self.assertTrue(member.isfile())
                self.assertEqual((member.mode, member.mtime), (0o644, 0))
                with archive.extractfile(member) as stream:
                    self.assertEqual(stream.read(), self.start[member.name])
        del files["start.tar"]
        self.assertEqual(files, {"task.json": (json.dumps(meta, indent=1, sort_keys=True) + "\n").encode("utf-8"),
                                 "prompt.md": b"Update answer\n\nUse the input.\n",
                                 **{"hidden/" + k: v for k, v in self.hidden.items()},
                                 **{"solution/" + k: v for k, v in self.solution.items()}})

    def test_candidate_error_is_capped_and_staging_removed(self):
        self.history()
        with patch.object(tasks, "load_dir", side_effect=tasks.TaskError("x" * 1000)):
            out = self.root / "rejected"
            report = self.collect(out)
        self.assertEqual(report["kept"], 0)
        reason = "the task could not be built or checked: TaskError: "
        self.assertEqual(report["rejected"][-1], {"repo": "demo", "commit": self.tip,
                                                  "reason": reason + "x" * (500 - len(reason))})
        self.assertEqual(list(out.iterdir()), [out / "harvest-report.json"])

    def test_failed_grader_reports_only_the_last_400_characters(self):
        self.history()
        script = (r"import sys; sys.stdout.buffer.write(b'early' + b'\xc3\xa9' * 400); "
                  r"sys.stderr.buffer.write(b'end'); sys.exit(17)")
        self.config["test_command"] = ["{python}", "-I", "-B", "-c", script]
        out = self.root / "rejected"
        report = self.collect(out)
        self.check_scratch()
        self.assertEqual(report["kept"], 0)
        reason = "run 1 of 1: hidden tests fail on the commit (exit 17): " + "\u00e9" * 397 + "end"
        self.assertEqual(report["rejected"][-1], {"repo": "demo", "commit": self.tip, "reason": reason})
        self.assertEqual(list(out.iterdir()), [out / "harvest-report.json"])

    def test_missing_grader_propagates_and_releases_both_scratch_folders(self):
        self.history()
        missing = str(self.root / "missing-grader")
        self.config["test_command"] = [missing]
        out = self.root / "failed"
        with self.assertRaises(arms.EngineMissing) as caught:
            self.collect(out)
        self.assertIn(missing, str(caught.exception))
        self.check_scratch()
        for name in ("suite.json", "harvest-report.json", self.task_id):
            self.assertFalse((out / name).exists())

    def test_invalid_repository_propagates_git_error_without_publishing(self):
        (self.work / ".git").write_bytes(b"gitdir: absent\n")
        out = self.root / "bad"
        with self.assertRaisesRegex(gitutil.GitError, r"^git rev-parse --verify --end-of-options failed \([1-9]\d*\)"):
            self.collect(out)
        self.assertEqual(list(out.iterdir()), [])

    def test_revision_ranges_and_options_are_refused_before_output(self):
        out = self.root / "bad"
        for branch in ("main..other", "--all"):
            self.config["branch"] = branch
            with self.subTest(branch=branch), self.assertRaises(harvest.HarvestError) as caught:
                self.collect(out)
            self.assertEqual(str(caught.exception), f"{self.repos}: repository 'demo': branch must name one revision")
            self.assertFalse(out.exists())

    def test_task_paths_cannot_escape_their_section(self):
        for section in ("start", "solution", "hidden"):
            folder = self.root / section
            candidate = {"meta": {}, "prompt": "p", "start": {}, "hidden": {}, "solution": {}}
            candidate[section] = {"../outside": b"escape"}
            with self.subTest(section=section), self.assertRaises(tasks.TaskError) as caught:
                harvest.write_task(folder, candidate)
            self.assertEqual(str(caught.exception), "bad file name '../outside'")
            self.assertFalse((folder / "outside").exists())
            self.assertFalse((self.root / "outside").exists())


class ArmContracts(LocalCase):
    def setUp(self):
        super().setUp()
        self.pins = {"model": "m-\u03b1", "route": "local", "effort": "high", "permission_mode": "plan",
                     "extra_args": ["--verbose-a", "--verbose-b"]}
        self.suite = SimpleNamespace(arms={"claude_code": self.pins}, frozen=True, split="dev")
        self.args = SimpleNamespace(engine="claude_code", model=None, effort=None, permission_mode=None,
                                    claude_binary="local-cli", claude_home=None, pass_env=["NO_PROXY"])

    def test_arm_names_are_unique_and_order_alternates_by_trial(self):
        pair = runner.make_arms(["recursion", "direct"], self.suite, self.args)
        self.assertEqual([arm.name for arm in pair], ["recursion", "direct"])
        plan = dict(k=1, attempts=2, replacements=0, label="dev", artifacts=None)
        runner.check_plan(self.suite, iter(pair), **plan)
        jobs = runner.schedule(["a", "b"], pair, 2, seed=42)
        self.assertEqual(jobs, runner.schedule(["a", "b"], pair, 2, seed=42))
        for index, order in ((1, pair), (2, pair[::-1])):
            rows = [(arm, name) for arm, name, trial in jobs if trial == index]
            self.assertEqual([arm for arm, _ in rows], order * 2)
            self.assertCountEqual([name for _, name in rows[::2]], ["a", "b"])
            self.assertEqual(rows[0][1], rows[1][1])
            self.assertEqual(rows[2][1], rows[3][1])
        for name in ("direct", "recursion"):
            duplicates = runner.make_arms([name, name], self.suite, self.args)
            with self.subTest(name=name), self.assertRaisesRegex(runner.RunRefused, "^duplicate arm names"):
                runner.check_plan(self.suite, iter(duplicates), **plan)
        with self.assertRaisesRegex(runner.RunRefused, "unknown arm 'other'"):
            runner.make_arms(["other"], self.suite, self.args)
        with self.assertRaisesRegex(runner.RunRefused, "arm name must be one of"):
            runner.check_plan(self.suite, [arms.Arm("standin")], **plan)

    def test_shared_settings_and_argv_are_snapshots_of_caller_values(self):
        direct, other = runner.make_arms(["direct", "recursion"], self.suite, self.args)
        expected = {"engine": "claude_code", **self.pins, "extra_args": list(self.pins["extra_args"])}
        digest = sha(json.dumps(expected, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        self.pins["extra_args"].clear()
        self.args.pass_env.append("HOME")
        direct.claude.extra_args.append("--model=other")
        direct.claude.permission_mode = "auto"
        direct.argv().clear()
        self.assertEqual(direct.claude.pass_env, ["NO_PROXY"])
        self.assertEqual(direct.argv(), ["local-cli", "-p", "--input-format", "stream-json", "--output-format",
                                         "stream-json", "--verbose", "--model", "m-\u03b1", "--effort", "high",
                                         "--permission-mode", "plan", "--verbose-a", "--verbose-b"])
        for arm in (direct, other):
            copy = arm.settings()
            copy["extra_args"].reverse()
            copy["effort"] = "low"
            self.assertEqual(arm.settings(), expected)
            self.assertEqual(arm.settings_sha256(), digest)
        reordered = arms.RecursionArm(**dict(expected, extra_args=expected["extra_args"][::-1]))
        self.assertNotEqual(reordered.settings_sha256(), digest)

    def test_frozen_fields_cannot_be_overridden(self):
        for key, value in (("model", "different"), ("effort", "low"), ("permission_mode", "auto")):
            args = SimpleNamespace(**{**vars(self.args), key: value})
            with self.subTest(key=key), self.assertRaisesRegex(runner.RunRefused, "frozen suite pins"):
                runner.make_arms(["direct", "recursion"], self.suite, args)
        arm = runner.make_arms(["direct"], self.suite, self.args)[0]
        self.assertIsNone(runner._pinned_settings_problem(self.suite, arm))
        arm.route = "elsewhere"
        self.assertIn("differ from the frozen suite", runner._pinned_settings_problem(self.suite, arm))

    def test_unsupported_engine_and_conflicting_arguments_are_refused(self):
        cases = [("unknown", {}, "engine 'unknown' is not wired"),
                 ("standin", {"claude": arms.ClaudeCodeSettings(extra_args=["-v"])}, "stand-in engine takes no"),
                 ("claude_code", {"effort": "infinite"}, "effort 'infinite'"),
                 ("claude_code", {"claude": arms.ClaudeCodeSettings(permission_mode="all")}, "permission mode 'all'")]
        for engine, args, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(arms.ArmRefused, reason):
                arms.DirectArm(engine, **args)
        for arg in ("--effort=low", "--model", "--permission-mode=auto", "--settings", "--agent=x"):
            cfg = arms.ClaudeCodeSettings(extra_args=["--verbose", arg])
            with self.subTest(arg=arg), self.assertRaisesRegex(arms.ArmRefused, "would set what a named setting"):
                arms.DirectArm("claude_code", claude=cfg)
        cfg = arms.ClaudeCodeSettings(pass_env=["PATH", "HOME", "PATH"])
        with self.assertRaisesRegex(arms.ArmRefused, "HOME, PATH may not be passed"):
            arms.DirectArm("claude_code", model="m", claude=cfg).preflight()

    def test_only_declared_environment_reaches_the_engine_and_late_settings_block_it(self):
        arm = runner.make_arms(["direct"], self.suite, self.args)[0]
        runtime = scratch.Scratch("trial", self.root / "tmp", self.root / "xdg")
        runtime.home.mkdir(parents=True)
        runtime.xdg_runtime_dir.mkdir()
        task = SimpleNamespace(prompt="one \u96ea\n", timeout_s=3)
        done = {"exit": 0, "signal": None, "timed_out": False, "seconds": 1, "stderr": b"",
                "stdout": b'{"type":"result","subtype":"success","usage":{"output_tokens":7}}\n'}
        with (patch.dict(os.environ, NO_PROXY="example.invalid", UNLISTED="private", DBUS_SESSION_BUS_ADDRESS="bus"),
              patch.object(arms, "MANAGED_SETTINGS", ()), patch.object(arms, "run_process", return_value=done) as run):
            result = arm.run(task, self.work, runtime, 1)
            self.assertTrue(result.claimed_done)
            self.assertEqual(result.usage["output"], 7)
            call = run.call_args
            self.assertEqual(call.args, (arm.argv(),))
            self.assertEqual(call.kwargs["cwd"], self.work)
            message = json.loads(call.kwargs["stdin"])["message"]
            self.assertEqual(message["content"], [{"type": "text", "text": task.prompt}])
            env = call.kwargs["env"]
            self.assertEqual(env["NO_PROXY"], "example.invalid")
            self.assertTrue({"UNLISTED", "DBUS_SESSION_BUS_ADDRESS"}.isdisjoint(env))
            self.assertEqual((env["HOME"], env["TMPDIR"], env["XDG_RUNTIME_DIR"]),
                             (str(runtime.home), str(runtime.tmpdir), str(runtime.xdg_runtime_dir)))
            write_files(self.work, {".claude/settings.local.json": b'{"effort":"low"}'})
            with self.assertRaisesRegex(arms.ArmRefused, "settings.local.json"):
                arm.run(task, self.work, runtime, 2)
            run.assert_called_once()

    def test_settings_files_are_checked_in_name_order_and_empty_files_are_distinguished(self):
        write_files(self.work, {"z.json": b'{"model":"other"}', "a.json": b"", "empty.json": b"{}",
                                "schema.json": b'{"$schema":"local"}', "readme": b"ignored"})
        self.assertEqual(arms.settings_in_effect([self.work]),
                         [str(self.work / "a.json"), str(self.work / "z.json")])

    def test_recursion_preflight_reports_only_the_missing_capability(self):
        pkg = self.root / "core/recursion_core"
        write_files(pkg, {"control/hooks.py": b"", "workspace/hooks.py": b""})
        arm = arms.RecursionArm("standin", base=self.root)
        with self.assertRaises(arms.ArmRefused) as caught:
            arm.preflight()
        self.assertIn("Missing here: EVENTS' usage events through events.read.", str(caught.exception))
        write_files(pkg, {"events/hooks.py": b""})
        with self.assertRaisesRegex(arms.ArmRefused, "not built yet"):
            arm.preflight()


if __name__ == "__main__":
    unittest.main()
