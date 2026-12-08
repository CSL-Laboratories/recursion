#!/usr/bin/env python3
"""The public release runbook, run as a person runs it, makes a release commit that holds exactly
the files of the reviewed commit, and its check says so by the tree ids.

PUBLIC-RELEASE.md is read at run time. The bash blocks of its section 1 (make the release) and its
section 2 (check it) are fed to a plain sh in a disposable repository, with SOURCE and ID filled in
as a person fills them. Before the blocks run, the working folder holds a private file of one kind
(untracked, ignored, staged and not committed, a tracked file changed and not committed, a file
behind a clean filter, a submodule with a commit of its own, or a file added between the two
sections). Each value of such a file carries the marker PRIVATE- and is made up.

A stand-in git first on PATH records every subcommand; no run may push, fetch or list a remote, and
no line of the document may. Provider-free; nothing reaches another repository. Needs git and a
POSIX sh on PATH; a test that finds them missing skips with words.
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_helpers import (  # noqa: E402
    BASH, GIT, HAVE_TOOLS, NO_TOOLS, RELEASE_BRANCH, SH, Scratch, confirmation_in, fill,
    runbook_sections, runbook_text,
)

# A line of the document that could reach another repository: git's push, fetch or listing of a
# remote in any spelling, or git's lower commands for them.
REMOTE_WORDS = re.compile(
    r"\bgit\b.*\b(push|fetch|ls-remote|pull|clone|remote)\b|\bsend-pack\b|\breceive-pack\b|"
    r"\bhttp-push\b|\bupload-pack\b", re.IGNORECASE)
# Staging from the working tree in any form, or committing all tracked changes.
STAGES_FROM_WORKING_TREE = re.compile(
    r"\bgit\s+add\b|\bgit\s+commit\b[^\n#]*\s(?:-[A-Za-z]*a[A-Za-z]*|--all)\b")
# The longest a line of the document's commands may be, so that no terminal or mail wraps it.
COMMAND_COLUMNS = 60
# The release message the runbook gave before; a hand-made release in a test carries it.
RELEASE_MESSAGE = "Recursion v3 — initial public release\n"

KINDS = ("untracked", "ignored", "staged", "changed", "filtered", "submodule", "added between")


def make_source(test) -> tuple[Scratch, str, str]:
    """A made-up repository on master with two commits (the second adds a submodule); the source
    commit's id and tree id."""
    scratch = Scratch(test)
    sub_bare = scratch.base / "sub.git"
    scratch.git("init", "-q", "--bare", "-b", "master", str(sub_bare), cwd=scratch.base)
    sub_work = scratch.base / "subwork"
    scratch.git("clone", "-q", str(sub_bare), str(sub_work), cwd=scratch.base)
    (sub_work / "s.txt").write_text("made-up submodule file\n")
    scratch.git("add", "s.txt", cwd=sub_work)
    scratch.git("commit", "-q", "-m", "made-up submodule commit", cwd=sub_work)
    scratch.git("push", "-q", "origin", "HEAD:master", cwd=sub_work)
    scratch.init()
    scratch.write("README.md", "made-up product readme\n")
    scratch.write(".gitignore", "ignored.env\n")
    scratch.write("filtered.txt", "public line\n")
    scratch.write("docs/keep.md", "made-up doc\n")
    scratch.commit_all("made-up first commit")
    scratch.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub_bare), "sub")
    scratch.git("commit", "-q", "-m", "made-up reviewed commit with a submodule")
    source = scratch.git("rev-parse", "HEAD")
    return scratch, source, scratch.git("rev-parse", f"{source}^{{tree}}")


def put_private(scratch: Scratch, kind: str) -> None:
    """The working-folder state of one kind, made after the source commit."""
    if kind == "untracked":
        scratch.write("private-notes.txt", "PRIVATE-UNTRACKED made-up\n")
    elif kind == "ignored":
        scratch.write("ignored.env", "PRIVATE-IGNORED made-up\n")
    elif kind == "staged":
        scratch.write("staged.txt", "PRIVATE-STAGED made-up\n")
        scratch.git("add", "staged.txt")
    elif kind == "changed":
        with open(scratch.repo / "README.md", "a", encoding="utf-8") as readme:
            readme.write("PRIVATE-CHANGED made-up\n")
    elif kind == "filtered":
        scratch.git("config", "filter.mark.clean", "sed s/public/PRIVATE-FILTER-public/")
        scratch.git("config", "filter.mark.smudge", "cat")
        (scratch.repo / ".git" / "info" / "attributes").write_text("filtered.txt filter=mark\n")
        with open(scratch.repo / "filtered.txt", "a", encoding="utf-8") as filtered:
            filtered.write("public line two\n")
    elif kind == "submodule":
        sub = scratch.repo / "sub"
        (sub / "s2.txt").write_text("PRIVATE-SUB made-up\n")
        scratch.git("add", "s2.txt", cwd=sub)
        scratch.git("commit", "-q", "-m", "made-up private submodule commit", cwd=sub)


def run_section(scratch: Scratch, number: str, source: str, confirm: str | None) -> str:
    blocks = runbook_sections(runbook_text()).get(number, [])
    text = "".join(fill(block, source, confirm) for block in blocks)
    result = scratch.run([SH], stdin=text)
    return result.stdout + result.stderr


@unittest.skipUnless(HAVE_TOOLS, NO_TOOLS)
class TheRunbookReleasesTheSourceCommitAsCommittedTests(unittest.TestCase):

    def assertNothingReachedAnotherRepository(self, scratch: Scratch) -> None:
        self.assertNotEqual(scratch.recorded(), [], "the stand-in git recorded nothing")
        self.assertEqual(scratch.remote_commands(), [])

    def test_a_private_file_of_each_kind_is_not_in_the_release_and_the_check_says_the_trees_are_equal(self):
        for kind in KINDS:
            with self.subTest(kind=kind):
                scratch, source, tree = make_source(self)
                put_private(scratch, kind)
                one = run_section(scratch, "1", source, None)
                if kind == "added between":
                    scratch.write("after.txt", "PRIVATE-AFTER made-up\n")
                    scratch.git("add", "after.txt")
                two = run_section(scratch, "2", source, confirmation_in(one))
                said = f"section 1:\n{one}\nsection 2:\n{two}"
                release = scratch.release()
                self.assertIsNotNone(release, said)
                self.assertEqual(scratch.git("rev-parse", f"{release}^{{tree}}"), tree, said)
                self.assertEqual(scratch.markers_in(release), "", said)
                self.assertEqual(scratch.git("rev-parse", f"{release}:sub"),
                                 scratch.git("rev-parse", f"{source}:sub"), said)
                self.assertEqual(scratch.git("rev-parse", f"{release}:filtered.txt"),
                                 scratch.git("rev-parse", f"{source}:filtered.txt"), said)
                self.assertIn(f"whose tree {tree} is the tree of the source commit {source}", two)
                self.assertRegex(two, r"(?m)^CHECK HOLDS: ", said)
                self.assertNothingReachedAnotherRepository(scratch)

    def test_a_release_made_by_hand_with_one_more_file_is_refused_by_the_check_with_the_file_named(self):
        scratch, source, tree = make_source(self)
        blob = scratch.run([GIT, "hash-object", "-w", "--stdin"], stdin="PRIVATE-EXTRA made-up\n").stdout.strip()
        index = scratch.base / "hand-index"
        env = dict(scratch.env, GIT_INDEX_FILE=str(index))
        for command in (["read-tree", tree], ["update-index", "--add", "--cacheinfo", f"100644,{blob},extra.txt"]):
            self.assertEqual(scratch.run([GIT, *command], env=env).returncode, 0)
        hand_tree = scratch.run([GIT, "write-tree"], env=env).stdout.strip()
        hand = scratch.run([GIT, "commit-tree", hand_tree], stdin=RELEASE_MESSAGE).stdout.strip()
        scratch.git("update-ref", f"refs/heads/{RELEASE_BRANCH}", hand)
        two = run_section(scratch, "2", source, hand[:12])
        self.assertRegex(two, r"(?m)^REFUSED: ", two)
        self.assertIn("extra.txt", two)
        self.assertNotIn("CHECK HOLDS", two)
        self.assertEqual(scratch.remote_commands(), [])

    def test_the_whole_document_run_as_written_reaches_no_other_repository(self):
        scratch, source, _ = make_source(self)
        put_private(scratch, "untracked")
        blocks = re.findall(r"```bash\n(.*?)```", runbook_text(), re.S)
        output = ""
        confirm = None
        for block in blocks:
            result = scratch.run([SH], stdin=fill(block, source, confirm))
            output += result.stdout + result.stderr
            confirm = confirm or confirmation_in(output)
        self.assertNothingReachedAnotherRepository(scratch)


@unittest.skipUnless(HAVE_TOOLS and BASH, NO_TOOLS + " (and bash)")
class NoFeedOfTheDocumentReachesAnotherRepositoryTests(unittest.TestCase):
    """The document's command lines fed to bash as a person may feed them: each line alone, twice,
    and with every line cut at every column from 40 to 100 (a viewer that copies its wraps as line
    breaks). The stand-in git records no push, fetch or listing of a remote in any feed."""

    def test_each_line_alone_and_every_cut_reaches_no_other_repository(self):
        scratch, source, _ = make_source(self)
        lines = [line for block in re.findall(r"```bash\n(.*?)```", runbook_text(), re.S)
                 for line in block.splitlines() if line.strip()]
        texts = {line + "\n" for line in lines} | {"\n".join(lines) * 2 + "\n"}
        for width in range(40, 101):
            texts.add("".join("\n".join(fill(line, source, None)[i:i + width]
                                        for i in range(0, len(fill(line, source, None)), width)) + "\n"
                              for line in lines))
        for text in sorted(texts):
            scratch.run([BASH], stdin=text)
        self.assertEqual(scratch.remote_commands(), [])


class RunbookTextTests(unittest.TestCase):

    def test_no_line_of_the_document_reaches_another_repository(self):
        found = [f"{n}: {line}" for n, line in enumerate(runbook_text().splitlines(), 1)
                 if REMOTE_WORDS.search(line)]
        self.assertEqual(found, [], "PUBLIC-RELEASE.md holds a line that pushes, fetches or lists a remote")

    def test_the_pattern_sees_each_form(self):
        for line in ("git push public x:main", "git -C . push origin", "GIT PUSH", "git fetch x",
                     "git ls-remote x", "git remote add public x", "git send-pack x"):
            self.assertTrue(REMOTE_WORDS.search(line), line)
        for line in ("python -I tools/public_release.py check SOURCE --confirm ID",
                     "The push is irreversible for the destination repository; do it deliberately."):
            self.assertFalse(REMOTE_WORDS.search(line), line)

    def test_the_two_commands_are_one_short_line_each(self):
        sections = runbook_sections(runbook_text())
        self.assertEqual(sorted(sections), ["1", "2", "3"], sections)
        self.assertEqual(sections["3"], [], "section 3 holds a command")
        for number, step in (("1", "prepare"), ("2", "check")):
            blocks = sections[number]
            self.assertEqual(len(blocks), 1, blocks)
            lines = blocks[0].rstrip("\n").split("\n")
            self.assertEqual(len(lines), 1, blocks)
            line = lines[0]
            self.assertLessEqual(len(line), COMMAND_COLUMNS, line)
            self.assertIsNone(re.search(r"[;'\"`]|\bif\b", line), line)
            self.assertTrue(line.startswith(f"python -I tools/public_release.py {step} SOURCE"), line)

    def test_no_block_stages_from_the_working_tree(self):
        found = [line.strip() for block in re.findall(r"```bash\n(.*?)```", runbook_text(), re.S)
                 for line in block.splitlines()
                 if STAGES_FROM_WORKING_TREE.search(line.split("#", 1)[0])]
        self.assertEqual(found, [], "PUBLIC-RELEASE.md stages or commits from the working tree")

    def test_the_document_says_what_is_published_and_that_nothing_is_pushed(self):
        text = runbook_text()
        self.assertNotIn("whatever is in the working tree", text)
        self.assertRegex(text, r"deleted in the working tree but not committed\s+IS published")
        self.assertRegex(text, r"Commit every edit and every deletion")
        self.assertIn("WARNING", text)
        self.assertRegex(text, r"does not push the release")
        self.assertRegex(text, r"Do not push\s+the branch `public/recursion-v3` by hand")
        for word in ("remote", "address", "URL"):
            self.assertNotIn(word, text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
