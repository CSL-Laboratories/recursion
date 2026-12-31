"""Boundary defects of the setup guards: deny, open_guard, import and adapter posture.

Each test fails on the code before the fix it names. All values are fake; no CLI is run.
"""

from __future__ import annotations

import contextvars
import io
import json
import os
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.setup import adapter_posture, deny, import_ as setup_import, open_guard

_UNNAMEABLE = ["\0"] + ([] if os.name == "nt" else ["\ud800"])  # Windows names may hold a lone surrogate


class _LyingBytes(bytes):
    def decode(self, *_args, **_kwargs):
        return os.path.join(os.sep, "harmless")


class _HomeCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = os.path.join(os.path.realpath(folder.name), "home")
        os.makedirs(os.path.join(self.home, ".claude"))
        self.store = os.path.join(self.home, ".claude", ".credentials.json")

    def write(self, *parts: str, text: str = "x") -> str:
        path = os.path.join(self.home, *parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.chmod(path, 0o600)
        return path


class DenyTests(_HomeCase):
    def test_a_bytes_subclass_cannot_answer_with_another_path(self) -> None:
        self.assertTrue(deny.is_denied(os.fsencode(self.store), self.home))
        self.assertTrue(deny.is_denied(_LyingBytes(os.fsencode(self.store)), self.home))

    def test_a_stream_spelling_of_an_absent_store_is_denied_on_windows(self) -> None:
        spellings = (
            (".claude", ".credentials.json::$DATA"),
            (".claude", ".credentials.json:note"),
            (".codex", "auth.json::$DATA"),
            (".codex:$I30:$INDEX_ALLOCATION", "auth.json"),
        )
        with mock.patch.object(deny.os, "name", "nt"):
            for parts in spellings:
                with self.subTest(parts=parts):
                    self.assertTrue(deny._within(os.path.join(self.home, *parts),
                                                 os.path.join(self.home, parts[0].split(":")[0],
                                                              parts[1].split(":")[0])))
            self.assertFalse(deny._within(os.path.join(self.home, ".claude", "notes:x"), self.store))
        if os.name == "nt":
            for parts in spellings:
                with self.subTest(parts=parts, check="is_denied"):
                    self.assertTrue(deny.is_denied(os.path.join(self.home, *parts), self.home))

    def _answer_in_copied_context(self, *, after_scope: bool) -> bool:
        """Is ``notes`` denied, asked by a thread holding a copy of a scope's context, once it became the store?"""

        notes = self.write("notes.txt")
        answers: list[bool] = []
        ask = threading.Event()

        def later() -> None:
            ask.wait(30)
            answers.append(deny.is_denied(notes, self.home))

        with deny.scope():
            self.assertFalse(deny.is_denied(notes, self.home))
            worker = threading.Thread(target=contextvars.copy_context().run, args=(later,))
            worker.start()
            try:
                os.link(notes, self.store)
            finally:
                if not after_scope:
                    ask.set()
                    worker.join(30)
        ask.set()
        worker.join(30)
        self.assertEqual(len(answers), 1)
        return answers[0]

    def test_a_scope_copied_into_a_thread_does_not_outlive_its_file(self) -> None:
        self.assertTrue(self._answer_in_copied_context(after_scope=True))

    def test_an_open_scope_answers_only_its_own_thread(self) -> None:
        self.assertTrue(self._answer_in_copied_context(after_scope=False))

    def test_a_context_copied_in_the_same_thread_reads_afresh_after_the_scope(self) -> None:
        notes = self.write("notes.txt")
        with deny.scope():
            self.assertFalse(deny.is_denied(notes, self.home))
            copied = contextvars.copy_context()
        os.link(notes, self.store)
        self.assertTrue(copied.run(deny.is_denied, notes, self.home))


class OpenGuardTests(_HomeCase):
    """The checks before the open. The walk is replaced, so they run on a host without ``dir_fd`` too."""

    def setUp(self) -> None:
        super().setUp()
        for name, value in (("_walk_flags", lambda: (0, 0)), ("_foreign", lambda _info: None),
                            ("_open_walk", lambda real, *_flags: os.open(real, os.O_RDONLY))):
            patched = mock.patch.object(open_guard, name, value)
            patched.start()
            self.addCleanup(patched.stop)

    def refusal(self, path: str, **changed) -> str:
        given = {"root": self.home, "home": self.home, "max_bytes": 1000, **changed}
        with self.assertRaises(open_guard.GateRefused) as caught:
            open_guard.read_regular_file(path, **given)
        return caught.exception.reason

    def test_a_size_cap_that_is_not_an_exact_int_reads_nothing(self) -> None:
        path = self.write("notes.txt", text="x" * 100)
        self.assertEqual(open_guard.read_regular_file(path, root=self.home, home=self.home, max_bytes=100), b"x" * 100)
        for cap in (float("nan"), float("inf"), 1000.0, None, "1000", type("Cap", (int,), {})(1000)):
            with self.subTest(cap=cap):
                self.assertEqual(self.refusal(path, max_bytes=cap), "unreadable")
        one = self.write("one.txt", text="x")
        self.assertEqual(self.refusal(one, max_bytes=True), "unreadable")

    def test_a_path_the_system_cannot_name_is_refused_not_raised(self) -> None:
        for mark in _UNNAMEABLE:
            with self.subTest(mark=ascii(mark)):
                self.assertEqual(self.refusal(os.path.join(self.home, "a" + mark)), "unreadable")

    def test_a_home_the_system_cannot_name_does_not_switch_the_deny_check_off(self) -> None:
        store = self.write(".claude", ".credentials.json", text="fake")
        self.assertEqual(self.refusal(store), "denied")
        for mark in _UNNAMEABLE:
            with self.subTest(mark=ascii(mark)):
                self.assertEqual(self.refusal(store, home=self.home + mark), "denied")


class ImportTests(_HomeCase):
    def test_a_home_the_system_cannot_name_is_a_catalogued_refusal(self) -> None:
        for mark in _UNNAMEABLE:
            for source in ("claude", "codex", "cursor"):
                with self.subTest(mark=ascii(mark), source=source):
                    out = io.StringIO()
                    code = setup_import.command(out, source=source, dry_run=True, home=self.home + mark)
                    self.assertEqual(code, 1)
                    self.assertEqual(json.loads(out.getvalue())["code"], "home_unknown")

    def test_a_repeated_key_cannot_hide_a_secret_from_the_value_rule(self) -> None:
        once = b'{"env": {"TOKEN": "hunter-two"}, "model": "hunter-two"}'
        self.assertEqual(setup_import._parse(once, "json"), {})
        for text in (
            b'{"env": {"TOKEN": "hunter-two"}, "env": {}, "model": "hunter-two"}',
            b'{"env": {"TOKEN": "hunter-two", "TOKEN": ""}, "model": "hunter-two"}',
            b'{"env": {"TOKEN": "/hunter-two"}, "env": {}, "projects": {"/hunter-two": {}}}',
        ):
            with self.subTest(text=text):
                self.assertIsNone(setup_import._parse(text, "json"))

    def test_a_folder_path_with_a_control_character_or_surrogate_is_not_proposed(self) -> None:
        marks = ("\x01", "\t", "\x1b[2J", "\x7f", "\x85", "\x9b", "\u2028", "\u2029", "\ud800", "\udcff")
        projects = {f"/work{mark}/a": {} for mark in marks}
        projects["/work/caf\u00e9 b"] = {}
        found = setup_import._parse(json.dumps({"projects": projects}).encode("ascii"), "json")
        self.assertEqual([row["path"] for row in found["folders"]], ["/work/caf\u00e9 b"])


class PostureTests(_HomeCase):
    QUIET = "[analytics]\nenabled = false\n[feedback]\nenabled = false\n"

    def codex(self, folder: str) -> tuple[dict, list[str]]:
        asked: list[str] = []

        def read(path: str, _root: str, _home: str) -> bytes:
            asked.append(path)
            with open(path, "rb") as handle:
                return handle.read()

        rows = adapter_posture.inspect(self.home, {"CODEX_HOME": folder}, lambda _name: None, read)
        return next(row for row in rows if row["adapter"] == "codex"), asked

    def test_codex_home_is_read_as_given_not_folded_by_text(self) -> None:
        self.write("cfg", "config.toml", text=self.QUIET)
        os.makedirs(os.path.join(self.home, "sub"))
        given = os.path.join(self.home, "sub", os.pardir, "cfg")
        row, asked = self.codex(given)
        self.assertEqual(row["status"], "hardened")
        self.assertEqual(asked, [os.path.join(given, "config.toml")])

    def test_codex_home_through_a_symlink_reports_the_file_codex_reads(self) -> None:
        # link/.. is the parent of the link's target to the kernel; folded by text it is the link's own folder.
        self.write("cfg", "config.toml", text=self.QUIET)
        self.write("real", "cfg", "config.toml", text="[analytics]\nenabled = true\n")
        os.makedirs(os.path.join(self.home, "real", "deep"))
        given = os.path.join(self.home, "link", os.pardir, "cfg")
        try:
            os.symlink(os.path.join(self.home, "real", "deep"), os.path.join(self.home, "link"),
                       target_is_directory=True)
        except OSError:  # a Windows account without the symlink right: the spelling is still kept
            os.makedirs(os.path.join(self.home, "link"))
        _row, asked = self.codex(given)
        self.assertEqual(asked, [os.path.join(given, "config.toml")])
        with open(os.path.join(given, "config.toml"), "rb") as handle:
            read_by_codex = handle.read()
        self.assertEqual(_row["status"], "hardened" if b"false" in read_by_codex else "default_enabled")

    def test_a_home_the_system_cannot_name_is_not_called_a_sign_in_path(self) -> None:
        for mark in _UNNAMEABLE:
            with self.subTest(mark=ascii(mark)):
                rows = adapter_posture.inspect(self.home + mark, {}, lambda _name: None)
                self.assertEqual({row["note"] for row in rows}, {"the home folder could not be named"})


if __name__ == "__main__":
    unittest.main()
