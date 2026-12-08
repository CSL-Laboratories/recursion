#!/usr/bin/env python3
"""tools/check_public_scope.py --rev reads exactly the files of a commit, not the working tree.

Each test makes a disposable repository in a temporary folder, with a made-up identity, and runs the
gate of this checkout in it. With no option the gate still walks the working tree, with the words it
always printed. Provider-free; nothing reaches another repository. Needs git and a POSIX sh on
PATH; a test that finds neither skips with words.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_helpers import FOREIGN_WORD, HAVE_TOOLS, NO_TOOLS, Scratch  # noqa: E402


@unittest.skipUnless(HAVE_TOOLS, NO_TOOLS)
class ScopeGateReadsACommitTests(unittest.TestCase):

    def setUp(self):
        self.scratch = Scratch(self)
        self.scratch.init()
        self.scratch.write("README.md", "made-up product readme\n")
        self.commit = self.scratch.commit_all("made-up reviewed commit")

    def test_a_foreign_word_in_an_untracked_file_is_not_in_the_commit(self):
        self.scratch.write("notes.txt", f"made-up note naming {FOREIGN_WORD}\n")
        code, output = self.scratch.gate("--rev", "HEAD")
        self.assertEqual(code, 0, output)
        self.assertIn(self.commit, output, "the gate did not say which commit it read")
        self.assertIn("PASS:", output)

    def test_the_same_file_committed_is_reported(self):
        self.scratch.write("notes.txt", f"made-up note naming {FOREIGN_WORD}\n")
        commit = self.scratch.commit_all("made-up commit with the note")
        code, output = self.scratch.gate("--rev", commit)
        self.assertEqual(code, 1, output)
        self.assertIn(f"notes.txt:1: '{FOREIGN_WORD}'", output)
        self.assertIn(f"FAIL: other-project identifiers present in commit {commit}", output)

    def test_skip_rules_are_the_working_tree_walks(self):
        self.scratch.write("docs/logo.png", f"made-up {FOREIGN_WORD}\n")
        self.scratch.write("pkg/__pycache__/mod.txt", f"made-up {FOREIGN_WORD}\n")
        self.scratch.commit_all("made-up commit with skipped files")
        code, output = self.scratch.gate("--rev", "HEAD")
        self.assertEqual(code, 0, output)

    def test_a_name_that_is_no_commit_stops_with_words(self):
        tree = self.scratch.git("rev-parse", "HEAD^{tree}")
        for name in ("no-such-commit", tree):
            with self.subTest(name=name):
                code, output = self.scratch.gate("--rev", name)
                self.assertEqual(code, 2, output)
                self.assertIn("STOP:", output)
                self.assertIn(f"'{name}' names no commit of this repository", output)

    def test_without_rev_the_gate_still_walks_the_working_tree_with_its_words(self):
        code, output = self.scratch.gate()
        self.assertEqual((code, output),
                         (0, "PASS: no other-project identifiers found in repository text files\n"))
        self.scratch.write("notes.txt", f"made-up note naming {FOREIGN_WORD}\n")
        code, output = self.scratch.gate()
        self.assertEqual(code, 1, output)
        self.assertEqual(output.splitlines()[:2], [
            "FAIL: other-project identifiers present in the public repository",
            f" - notes.txt:1: '{FOREIGN_WORD}': made-up note naming {FOREIGN_WORD}",
        ])


if __name__ == "__main__":
    unittest.main(verbosity=2)
