"""setup.deny scope: one file's checks read the denied entries once, and no scope outlives its file (Rex-4).

Fable's blocker: ``observe`` runs login CLIs between sources, and those can create or retarget a sign-in store,
so a memo per command would answer later files from a stale read. The scope is one ``_inspect`` call.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
import unittest
from unittest import mock

import recursion_core.setup.deny as deny
import recursion_core.setup.observe as observe


class DenyScopeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = os.path.join(os.path.realpath(folder.name), "home")
        os.makedirs(os.path.join(self.home, ".claude"))
        os.makedirs(os.path.join(self.home, ".pi", "agent"))
        self.inside = os.path.join(self.home, ".pi", "agent", "auth.json")
        self.notes = os.path.join(self.home, "notes.txt")
        for path in (self.inside, self.notes):
            with open(path, "w", encoding="ascii") as handle:
                handle.write("x")

    def candidates(self):
        return [self.inside, self.notes, os.path.join(self.home, ".pi"), os.path.join(self.home, ".codex", "auth.json"),
                os.path.join(self.home, "missing", "file"), self.home, os.path.join(self.home + "-other", ".pi")]

    def test_answers_inside_a_scope_equal_answers_outside(self):
        outside = [deny.is_denied(path, self.home) for path in self.candidates()]
        with deny.scope():
            inside = [deny.is_denied(path, self.home) for path in self.candidates()]
        self.assertEqual(inside, outside)
        self.assertEqual(outside[:2], [True, False])

    def test_a_scope_reads_each_entry_once_and_the_checked_path_every_time(self):
        entries = deny.denied_paths(self.home)
        with mock.patch.object(deny.os.path, "realpath", wraps=os.path.realpath) as real:
            with deny.scope():
                for _ in range(4):
                    deny.is_denied(self.notes, self.home)
        asked = [call.args[0] for call in real.call_args_list]
        self.assertEqual(asked.count(self.notes), 4)
        for entry in entries:
            self.assertEqual(asked.count(entry), 1, entry)

    def test_nothing_is_kept_after_its_scope(self):
        entry = os.path.join(self.home, ".claude", ".credentials.json")
        self.assertIn(os.path.abspath(entry), deny.denied_paths(self.home))
        with deny.scope():
            self.assertFalse(deny.is_denied(self.notes, self.home))
            os.link(self.notes, entry)  # the denied store appears, as a login CLI could make it
            self.assertFalse(deny.is_denied(self.notes, self.home))  # this file's scope keeps what it read
        self.assertIsNone(deny._SCOPE.get())
        self.assertTrue(deny.is_denied(self.notes, self.home))  # no scope: read afresh
        with deny.scope():
            self.assertTrue(deny.is_denied(self.notes, self.home))  # the next file's scope reads afresh

    def test_observe_opens_one_scope_per_file(self):
        entered = []

        @contextlib.contextmanager
        def recording():
            entered.append("enter")
            with deny.scope():
                yield
            entered.append("exit")

        with mock.patch.object(observe, "deny_scope", recording):
            for path in (self.notes, self.inside, os.path.join(self.home, "absent")):
                observe._inspect(path, "hash", self.home, self.home, set())
        self.assertEqual(entered, ["enter", "exit"] * 3)


if __name__ == "__main__":
    unittest.main()
