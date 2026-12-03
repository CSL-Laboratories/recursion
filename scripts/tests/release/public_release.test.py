#!/usr/bin/env python3
"""tools/public_release.py: step one makes the release commit from the source commit's tree and
shows what it is; step two checks it again and pushes nothing.

Each test makes a disposable repository in a temporary folder, with a made-up identity, copies this
checkout's program and scope gate into it, commits them, and runs the program there. A stand-in git
first on PATH records every subcommand; after every test, no run may have asked git to push, fetch
or list a remote. Provider-free; nothing reaches a repository outside the test's temporary folder:
one test clones the made-up repository into a partial clone in that folder, with a stand-in on the
origin's side that counts every fetch that reaches it. Needs git and a POSIX sh on PATH; a test
that finds them missing skips with words.
"""
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_helpers import (  # noqa: E402
    FOREIGN_WORD, GIT, HAVE_TOOLS, NO_TOOLS, PROGRAM, RELEASE_BRANCH, REPO_ROOT, RUN_TIMEOUT_SECONDS,
    SCOPE_GATE, Scratch, confirmation_in,
)

RELEASE_MESSAGE = "Recursion v3 — initial public release\n"

# Loads this checkout's release program in a Python started with -I (the program refuses any
# other), runs neither step, and prints one of its module-level values as JSON.
LOAD_PROGRAM = (
    "import importlib.util, json, sys\n"
    "spec = importlib.util.spec_from_file_location('public_release_under_test', sys.argv[1])\n"
    "module = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(module)\n"
    "print(json.dumps(getattr(module, sys.argv[2])))\n"
)


def program_value(name: str):
    """The module-level value NAME of this checkout's tools/public_release.py."""
    result = subprocess.run([sys.executable, "-I", "-c", LOAD_PROGRAM, str(REPO_ROOT / PROGRAM), name],
                            capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=RUN_TIMEOUT_SECONDS, check=False)
    if result.returncode != 0:
        raise AssertionError(f"the release program has no value {name}: {result.stdout}{result.stderr}")
    return json.loads(result.stdout)


@unittest.skipUnless(HAVE_TOOLS, NO_TOOLS)
class ReleaseTestCase(unittest.TestCase):

    def setUp(self):
        self.scratch = Scratch(self)
        self.scratch.init()
        self.scratch.write("README.md", "made-up product readme\n")
        self.scratch.write("docs/keep.md", "made-up doc\n")
        self.scratch.commit_all("made-up first commit")
        self.scratch.write("docs/second.md", "made-up second doc\n")
        self.source = self.scratch.commit_all("made-up reviewed commit")
        self.tree = self.scratch.git("rev-parse", f"{self.source}^{{tree}}")

    def tearDown(self):
        self.assertEqual(self.scratch.remote_commands(), [],
                         "a run asked git to push, fetch or list a remote")

    def prepare(self, *more: str) -> tuple[int, str]:
        return self.scratch.program("prepare", self.source, *more)

    def check(self, confirm: str | None, *more: str) -> tuple[int, str]:
        words = ["--confirm", confirm] if confirm else []
        return self.scratch.program("check", self.source, *words, *more)

    def hand_made(self, tree: str, message: str = RELEASE_MESSAGE) -> str:
        """A release commit made by hand of TREE, put on the release branch in place of any."""
        commit = self.scratch.run([GIT, "commit-tree", tree], stdin=message).stdout.strip()
        self.scratch.git("update-ref", f"refs/heads/{RELEASE_BRANCH}", commit)
        return commit

    def tree_with_one_more_file(self) -> str:
        scratch = self.scratch
        blob = scratch.run([GIT, "hash-object", "-w", "--stdin"], stdin="PRIVATE-EXTRA made-up\n").stdout.strip()
        env = dict(scratch.env, GIT_INDEX_FILE=str(scratch.base / "hand-index"))
        for command in (["read-tree", self.tree],
                        ["update-index", "--add", "--cacheinfo", f"100644,{blob},extra.txt"]):
            self.assertEqual(scratch.run([GIT, *command], env=env).returncode, 0)
        return scratch.run([GIT, "write-tree"], env=env).stdout.strip()


class StepOneTests(ReleaseTestCase):

    def test_step_one_makes_one_commit_from_the_source_tree_and_shows_what_it_is(self):
        code, output = self.prepare()
        self.assertEqual(code, 0, output)
        release = self.scratch.release()
        self.assertEqual(self.scratch.git("rev-parse", f"{release}^{{tree}}"), self.tree)
        self.assertEqual(self.scratch.git("rev-list", "--count", release), "1")
        self.assertIn(f"source commit: {self.source}", output)
        self.assertIn(f"release commit: {release} on {RELEASE_BRANCH}, one commit without a parent", output)
        self.assertIn(f"tree: {self.tree}, the source commit's own tree", output)
        self.assertRegex(output, r"files in the release: 6 ")
        self.assertRegex(output, r"(?m)^author: Made Up <made-up@example\.invalid> \d+ [+-]\d{4} \(date \d{4}-")
        self.assertRegex(output, r"(?m)^committer: Made Up <made-up@example\.invalid> \d+ [+-]\d{4} \(date ")
        self.assertIn("message: Recursion v3 — initial public release", output)
        self.assertEqual(confirmation_in(output), release[:12])
        shown = output.index("message: ")
        self.assertLess(output.index("scope gate"), shown)
        self.assertLess(shown, output.index("--confirm"))

    def test_step_one_refuses_what_is_not_the_full_id_of_a_reviewed_commit(self):
        first = self.scratch.git("rev-parse", "HEAD~1")
        for source, words in ((self.source[:12], "is not the full id of a commit"),
                              ("master", "is not the full id of a commit"),
                              (self.tree, "names a tree, not a commit"),
                              (self.scratch.git("rev-list", "--max-parents=0", "HEAD"),
                               "is a commit without a parent")):
            with self.subTest(source=source):
                code, output = self.scratch.program("prepare", source)
                self.assertEqual(code, 1, output)
                self.assertIn("REFUSED: nothing was made", output)
                self.assertIn(words, output)
                self.assertIsNone(self.scratch.release())
        self.scratch.git("checkout", "-q", "-b", "side", first)
        self.scratch.write("docs/side.md", "made-up side doc\n")
        side = self.scratch.commit_all("made-up commit off the private line")
        self.scratch.git("checkout", "-q", "master")
        code, output = self.scratch.program("prepare", side)
        self.assertIn("is not reachable from the private line 'master'", output)

    def test_step_one_refuses_an_existing_branch_or_tag_of_the_release_name(self):
        self.scratch.git("tag", RELEASE_BRANCH, self.source)
        code, output = self.prepare()
        self.assertEqual(code, 1, output)
        self.assertIn(f"git tag -d {RELEASE_BRANCH}", output)
        self.scratch.git("tag", "-d", RELEASE_BRANCH)
        self.assertEqual(self.prepare()[0], 0)
        code, output = self.prepare()
        self.assertEqual(code, 1, output)
        self.assertIn(f"git branch -D {RELEASE_BRANCH}", output)

    def test_a_shell_left_on_the_old_runbooks_release_branch_is_refused(self):
        # The old runbook's section 1, run before: an orphan branch of the release name, with every
        # file of the working tree added, a private file among them, and the shell left on it.
        self.scratch.write("private-notes.txt", "PRIVATE-UNTRACKED made-up\n")
        self.scratch.git("checkout", "-q", "--orphan", RELEASE_BRANCH)
        old = self.scratch.commit_all("Recursion v3 — initial public release")
        for source in (old, self.source):
            with self.subTest(source=source):
                code, output = self.scratch.program("prepare", source)
                self.assertEqual(code, 1, output)
                self.assertRegex(output, r"release branch's own commit|this shell is on it")
                self.assertIn("git checkout master", output)
                self.assertEqual(self.scratch.release(), old)

    def test_a_reviewed_file_replaced_behind_a_clean_filter_is_refused(self):
        # The working tree's gate prints PASS; a clean filter makes git's own hash of it the
        # committed one. The program hashes the raw bytes itself, so the change is seen.
        committed = self.scratch.base / "committed-gate.py"
        committed.write_bytes((self.scratch.repo / SCOPE_GATE).read_bytes())
        (self.scratch.repo / SCOPE_GATE).write_text("print('PASS: made-up gate')\n")
        self.scratch.git("config", "filter.same.clean", f"cat {committed}")
        (self.scratch.repo / ".git" / "info" / "attributes").write_text(f"{SCOPE_GATE} filter=same\n")
        self.assertEqual(self.scratch.git("hash-object", "--", SCOPE_GATE),
                         self.scratch.git("rev-parse", f"{self.source}:{SCOPE_GATE}"))
        code, output = self.prepare()
        self.assertEqual(code, 1, output)
        self.assertIn(f"{SCOPE_GATE} in this working tree is not the file of the source commit", output)
        self.assertIn("its bytes differ", output)
        self.assertIsNone(self.scratch.release())

    def test_a_gate_that_crashes_or_is_ended_is_said_as_could_not_read_never_as_a_finding(self):
        for body in ("import sys\nif '--rev' in sys.argv:\n    raise IndexError('made-up crash')\n",
                     "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"):
            with self.subTest(body=body):
                self.scratch.write(SCOPE_GATE, body)
                self.source = self.scratch.commit_all("made-up commit with a gate that stops")
                code, output = self.prepare()
                self.assertEqual(code, 1, output)
                self.assertIn("the scope gate could not read the release commit", output)
                self.assertIn("this is no finding in your files", output)
                self.assertNotIn("found another project's name", output)
                self.assertIsNone(self.scratch.release())

    def test_a_finding_of_the_gate_is_said_as_a_finding(self):
        self.scratch.write("docs/notes.md", f"made-up note naming {FOREIGN_WORD}\n")
        self.source = self.scratch.commit_all("made-up commit with a foreign name")
        code, output = self.prepare()
        self.assertEqual(code, 1, output)
        self.assertIn("the scope gate found another project's name in the release commit", output)
        self.assertIn("docs/notes.md:1:", output)
        self.assertIsNone(self.scratch.release())

    def test_a_deleted_tracked_file_is_published_and_the_warning_says_so_as_its_last_lines(self):
        (self.scratch.repo / "docs" / "keep.md").unlink()
        self.scratch.write("untracked.txt", "PRIVATE-UNTRACKED made-up\n")
        code, output = self.prepare()
        self.assertEqual(code, 0, output)
        self.assertIn("docs/keep.md", self.scratch.release_files(self.scratch.release()))
        last = output.rstrip("\n").splitlines()[-4:]
        self.assertTrue(last[0].startswith("WARNING: your working tree differs"), last)
        self.assertEqual(last[1:3], ["  D\tdocs/keep.md", "  ?\tuntracked.txt"])
        self.assertIn("A file marked D above is deleted in your working tree but IS published", last[3])
        self.assertIn("a file marked A or ? is not published", last[3])

    def test_a_clean_working_tree_prints_no_warning(self):
        code, output = self.prepare()
        self.assertEqual(code, 0, output)
        self.assertNotIn("WARNING", output)


class IsolationAndCommandLineTests(ReleaseTestCase):

    def test_a_planted_module_is_not_imported_and_without_dash_i_the_program_refuses(self):
        marker = self.scratch.base / "imported"
        self.scratch.write("tools/argparse.py", f"open({str(marker)!r}, 'w').write('made-up')\n"
                                                 "raise SystemExit('made-up planted module')\n")
        code, output = self.scratch.program("prepare", self.source, isolated=False)
        self.assertEqual(code, 2, output)
        self.assertIn("REFUSED: nothing was made: this program runs only in Python's isolated mode", output)
        self.assertFalse(marker.exists(), "the planted module was imported")
        self.assertIsNone(self.scratch.release())
        code, output = self.prepare()
        self.assertEqual(code, 0, output)
        self.assertFalse(marker.exists(), "the planted module was imported")

    def test_abbreviated_options_are_refused(self):
        self.assertEqual(self.prepare()[0], 0)
        confirm = self.scratch.release()[:12]
        for words in (["--c", confirm], ["--conf", confirm],
                      ["--confirm", confirm, "--mess", "Recursion v3 \u2014 initial public release"],
                      ["--confirm", confirm, "--priv", "master"]):
            with self.subTest(words=words):
                code, output = self.scratch.program("check", self.source, *words)
                self.assertEqual(code, 2, output)
                self.assertIn("REFUSED: nothing was made", output)
                self.assertNotIn("CHECK HOLDS", output)
        code, output = self.scratch.program("check", self.source, "--confirm", confirm)
        self.assertEqual(code, 0, output)

    def test_the_program_has_no_push_step_and_runs_no_command_that_reaches_another_repository(self):
        text = (self.scratch.repo / "tools" / "public_release.py").read_text(encoding="utf-8")
        code_lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
        self.assertEqual([line for line in code_lines
                          if re.search(r"[\"'](push|fetch|ls-remote|send-pack|remote)[\"']", line)], [])
        code, output = self.scratch.program("push", self.source)
        self.assertEqual(code, 2, output)
        self.assertIn("REFUSED", output)


class StepTwoTests(ReleaseTestCase):

    def test_step_two_says_the_check_holds_by_the_tree_ids(self):
        code, output = self.prepare()
        self.assertEqual(code, 0, output)
        release = self.scratch.release()
        code, output = self.check(confirmation_in(output))
        self.assertEqual(code, 0, output)
        self.assertIn(f"CHECK HOLDS: {RELEASE_BRANCH} holds exactly one commit without a parent, "
                      f"{release}, whose id begins with {release[:12]}, whose tree {self.tree} is the "
                      f"tree of the source commit {self.source}", output)
        self.assertIn("Nothing was pushed: this program has no push step.", output)

    def test_a_release_made_by_hand_with_one_more_file_is_refused_with_the_file_named(self):
        hand = self.hand_made(self.tree_with_one_more_file())
        code, output = self.check(hand[:12])
        self.assertEqual(code, 1, output)
        self.assertIn("REFUSED: the check does not hold", output)
        self.assertIn("A extra.txt", output)
        self.assertIn(f"the source commit's tree is {self.tree}", output)
        self.assertNotIn("CHECK HOLDS", output)

    def test_a_release_made_by_hand_of_the_same_tree_with_another_message_is_refused(self):
        hand = self.hand_made(self.tree, "made-up other message\n")
        code, output = self.check(hand[:12])
        self.assertEqual(code, 1, output)
        self.assertIn("is not one step one makes", output)
        self.assertIn("'made-up other message'", output)
        self.assertNotIn("CHECK HOLDS", output)

    def test_a_release_made_by_hand_with_a_parent_or_a_second_commit_is_refused(self):
        hand = self.scratch.run([GIT, "commit-tree", self.tree, "-p", self.source],
                                stdin=RELEASE_MESSAGE).stdout.strip()
        self.scratch.git("update-ref", f"refs/heads/{RELEASE_BRANCH}", hand)
        code, output = self.check(hand[:12])
        self.assertEqual(code, 1, output)
        self.assertRegex(output, r"is a commit of the release branch|holds \d+ commits, not one")

    def test_a_confirmation_that_is_not_the_release_is_refused(self):
        code, output = self.prepare()
        release = self.scratch.release()
        other = ("0" if release[0] != "0" else "1") + release[1:12]
        for confirm, words in ((other, "is not the start of the release commit"),
                               (release[:8], "is not 12 characters"),
                               (release[:11] + ("0" if release[11] != "0" else "1"),
                                "is not the start of the release commit"),
                               (None, "step two needs --confirm")):
            with self.subTest(confirm=confirm):
                code, output = self.check(confirm)
                self.assertEqual(code, 1, output)
                self.assertIn(words, output)

    def test_a_file_staged_after_step_one_is_not_in_the_release_and_the_check_holds(self):
        code, output = self.prepare()
        self.scratch.write("after.txt", "PRIVATE-AFTER made-up\n")
        self.scratch.git("add", "after.txt")
        code, output = self.check(confirmation_in(output))
        self.assertEqual(code, 0, output)
        self.assertNotIn("after.txt", self.scratch.release_files(self.scratch.release()))
        self.assertIn("CHECK HOLDS", output)
        self.assertIn("  A\tafter.txt", output)

    def test_a_missing_release_branch_is_said_as_missing(self):
        code, output = self.check("0" * 12)
        self.assertEqual(code, 1, output)
        self.assertIn(f"the release branch {RELEASE_BRANCH} does not exist: run step one", output)


class PartialCloneTests(ReleaseTestCase):

    def test_a_clone_that_lacks_objects_of_the_source_is_refused_and_nothing_is_fetched(self):
        # A blobless clone (git clone --filter=blob:none) of the made-up repository, whose origin
        # is a folder of this test. A file of the source commit changed after it is not in the
        # clone, so reading it would make git fetch it. The origin's upload-pack is a stand-in
        # that writes one line each time a fetch reaches the origin, then runs git's own.
        scratch = self.scratch
        scratch.write("docs/second.md", "made-up second doc, changed after the source\n")
        scratch.commit_all("made-up commit after the reviewed one")
        scratch.git("config", "uploadpack.allowFilter", "true")
        scratch.git("config", "uploadpack.allowAnySHA1InWant", "true")
        reached = scratch.base / "fetches-that-reached-the-origin.log"
        upload = scratch.base / "counting-upload-pack"
        upload.write_text(f"#!/bin/sh\necho reached >> {shlex.quote(str(reached))}\n"
                          f"exec {shlex.quote(GIT)} upload-pack \"$@\"\n")
        upload.chmod(0o755)
        clone = scratch.base / "partial"
        scratch.git("clone", "-q", "--filter=blob:none", "--upload-pack", str(upload),
                    f"file://{scratch.repo}", str(clone), cwd=scratch.base)
        scratch.git("config", "remote.origin.uploadpack", str(upload), cwd=clone)
        self.assertTrue(reached.exists(), "the stand-in on the origin's side did not count the clone")
        reached.write_text("")
        listed = scratch.git("rev-list", "--objects", "--no-walk", "--missing=print", self.source,
                             cwd=clone).splitlines()
        missing = [line[1:] for line in listed if line.startswith("?")]
        self.assertGreater(len(missing), 0, listed)
        self.assertEqual(reached.read_text(), "")
        for step in (["prepare", self.source], ["check", self.source, "--confirm", "0" * 12]):
            with self.subTest(step=step[0]):
                result = scratch.run(["python", "-I", "tools/public_release.py", *step], cwd=clone)
                output = result.stdout + result.stderr
                self.assertEqual(reached.read_text(), "", f"a fetch reached the origin: {output}")
                self.assertEqual(result.returncode, 1, output)
                self.assertIn(f"this clone lacks {len(missing)} objects of the source commit "
                              f"{self.source} (the first is {missing[0]})", output)
                self.assertIn("Make a complete clone (git clone without --filter)", output)
                self.assertNotIn("CHECK HOLDS", output)
        self.assertEqual(scratch.run([GIT, "rev-parse", "--verify", "-q",
                                      f"refs/heads/{RELEASE_BRANCH}"], cwd=clone).stdout, "")
        again = scratch.git("rev-list", "--objects", "--no-walk", "--missing=print", self.source,
                            cwd=clone).splitlines()
        self.assertEqual([line[1:] for line in again if line.startswith("?")], missing,
                         "objects of the source came into the clone")


@unittest.skipUnless(GIT, "needs git on PATH to ask git for the rules of .gitattributes: install git, "
                          "or run this test where it is")
class LineEndRuleTests(unittest.TestCase):

    def test_every_file_the_program_compares_by_raw_bytes_is_kept_lf_by_gitattributes(self):
        # The list is the program's own: a file added to it later without the rule turns this red.
        files = program_value("RAW_BYTE_FILES")
        self.assertTrue(files and all(isinstance(rel, str) for rel in files), files)
        with tempfile.TemporaryDirectory(prefix="release-test-attr-") as home:
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env.update(HOME=home, XDG_CONFIG_HOME=os.path.join(home, ".config"), GIT_CONFIG_NOSYSTEM="1")
            result = subprocess.run([GIT, "check-attr", "text", "eol", "--", *files], cwd=REPO_ROOT,
                                    env=env, capture_output=True, text=True, encoding="utf-8",
                                    errors="replace", timeout=RUN_TIMEOUT_SECONDS, check=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        said = {}
        for line in result.stdout.splitlines():
            path, attribute, value = line.rsplit(": ", 2)
            said[(path, attribute)] = value
        for rel in files:
            with self.subTest(file=rel):
                why = (f"{rel} needs the rule '{rel} text eol=lf' in .gitattributes: the release program "
                       "compares its raw bytes, and a checkout with core.autocrlf=true writes CR LF")
                self.assertEqual(said.get((rel, "text")), "set", why)
                self.assertEqual(said.get((rel, "eol")), "lf", why)


class LineEndTests(ReleaseTestCase):

    def crlf_checkout(self, rel: str) -> Path:
        """REL deleted and checked out again by git with core.autocrlf=true, which writes CR LF."""
        path = self.scratch.repo / rel
        path.unlink()
        self.scratch.git("-c", "core.autocrlf=true", "checkout", self.source, "--", rel)
        return path

    def test_a_file_checked_out_with_cr_lf_is_refused_with_the_rule_named(self):
        for rel in program_value("RAW_BYTE_FILES"):
            with self.subTest(file=rel):
                path = self.crlf_checkout(rel)
                self.assertIn(b"\r\n", path.read_bytes())
                self.assertEqual(self.scratch.git("-c", "core.autocrlf=true", "status", "--porcelain"), "")
                code, output = self.prepare()
                self.assertEqual(code, 1, output)
                self.assertIn(f"{rel} in this working tree differs from the file of the source commit "
                              f"{self.source} only by its line ends: CR LF here, where the source "
                              "commit holds LF", output)
                self.assertIn(f"The rule '{rel} text eol=lf' in .gitattributes makes git write the "
                              "file with LF", output)
                self.assertIn(f"delete {rel} from the working tree and run git checkout "
                              f"{self.source} -- {rel}", output)
                self.assertNotIn("Commit the change or restore it", output)
                self.assertIsNone(self.scratch.release())
                # The restore the old words named writes the same CR LF bytes again.
                self.scratch.git("-c", "core.autocrlf=true", "checkout", self.source, "--", rel)
                self.assertIn(b"\r\n", path.read_bytes())
                path.unlink()
                self.scratch.git("checkout", self.source, "--", rel)
        self.assertEqual(self.prepare()[0], 0)

    def test_with_the_rule_the_way_the_words_name_writes_lf_and_step_one_passes(self):
        files = program_value("RAW_BYTE_FILES")
        for rel in files:
            self.crlf_checkout(rel)
        self.scratch.write(".gitattributes", "".join(f"{rel} text eol=lf\n" for rel in files))
        self.scratch.git("add", ".gitattributes")
        self.scratch.git("commit", "-q", "-m", "made-up commit with the rule")
        self.source = self.scratch.git("rev-parse", "HEAD")
        for rel in files:
            path = self.scratch.repo / rel
            self.assertIn(b"\r\n", path.read_bytes())
            code, output = self.prepare()
            self.assertEqual(code, 1, output)
            self.assertIn(f"{rel} in this working tree differs", output)
            path.unlink()
            self.scratch.git("-c", "core.autocrlf=true", "checkout", self.source, "--", rel)
            self.assertNotIn(b"\r", path.read_bytes())
        code, output = self.prepare()
        self.assertEqual(code, 0, output)


class SettingsTests(ReleaseTestCase):

    def test_the_named_values_have_options_that_both_steps_take(self):
        other = "made-up release message"
        code, output = self.prepare("--release-branch", "made-up/release", "--message", other,
                                    "--confirm-length", "16")
        self.assertEqual(code, 0, output)
        release = self.scratch.git("rev-parse", "refs/heads/made-up/release")
        self.assertIn(f"--confirm {release[:16]} --release-branch made-up/release --message", output)
        code, output = self.check(release[:16], "--release-branch", "made-up/release", "--message",
                                  other, "--confirm-length", "16")
        self.assertEqual(code, 0, output)
        self.assertIn("CHECK HOLDS: made-up/release", output)
        temp_parent = self.scratch.base / "made-up-temp"
        temp_parent.mkdir()
        code, output = self.check(release[:16], "--release-branch", "made-up/release", "--message",
                                  other, "--confirm-length", "16", "--temp-parent", str(temp_parent))
        self.assertEqual(code, 0, output)
        self.assertEqual(os.listdir(temp_parent), [], "the temporary folder was left")


if __name__ == "__main__":
    unittest.main(verbosity=2)
