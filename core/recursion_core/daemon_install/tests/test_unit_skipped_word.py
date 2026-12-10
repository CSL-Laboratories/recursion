"""A word skipped for a ``\\u`` noncharacter, then an escape systemd refuses in that word. No systemctl; files under
a temporary home.

systemd reads the whole word before it drops it: ``cunescape_one`` decodes ``\\u`` without ``unichar_is_valid``,
so a ``\\u`` noncharacter or surrogate later in the word is read on, but any other escape it refuses (an unknown
one, short hex digits, a ``\\U`` noncharacter, a NUL) ends the line there. The words read before the skipped word
stay and nothing after the refused escape is read. Reading on past it let a later default-folder assignment win,
and ``upgrade`` then moved the state folder away from the daemon's live state.
"""

from __future__ import annotations

import os
import stat
import tempfile
import unittest

from recursion_core.daemon_install import (
    UNIT_NAME,
    InstallRefused,
    Roots,
    daemon_exec_args,
    upgrade,
)
from recursion_core.daemon_install.unit import _kept_words, state_elsewhere
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401

PY = "/opt/recursion/venv/bin/python3.14t"
POSIX_PATHS = os.path.isabs(PY)
EXEC = daemon_exec_args(PY) if POSIX_PATHS else ()

# The noncharacter that makes a word skipped (a \u one: a \U one stops the line by itself), and the
# escapes systemd refuses after it in the same word.
_SKIPPED = ("\\uFFFF", "\\uFDD0", "\\uFFFE")
_REFUSED = ("\\q", "\\x4", "\\u12", "\\U0000FFFF", "\\U0010FFFE", "\\U00110000", "\\u0000", "\\x00", "\\8")


def _line(first: str, skipped: str, refused: str, last: str) -> str:
    return f"XDG_STATE_HOME={first} XDG_STATE_HOME=/x/{skipped}{refused} XDG_STATE_HOME={last}"


def _tree(root: str) -> dict[str, tuple]:
    found = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                found[path] = ("link", os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                found[path] = ("dir", stat.S_IMODE(info.st_mode))
            else:
                with open(path, "rb") as handle:
                    found[path] = ("file", stat.S_IMODE(info.st_mode), handle.read())
    return found


class SkippedWordWordsTests(unittest.TestCase):
    def test_a_refused_escape_after_a_u_noncharacter_ends_the_line_and_keeps_the_words_before(self) -> None:
        for skipped in _SKIPPED:
            for refused in _REFUSED:
                value = _line("/srv/old", skipped, refused, "%h/.local/state")
                with self.subTest(value=value):
                    self.assertEqual(_kept_words(value), ["XDG_STATE_HOME=/srv/old"])

    def test_a_u_noncharacter_word_itself_stops_the_line_as_before(self) -> None:
        # The \U form of the noncharacter starts no skip: the line stops at it, with or without a refused escape.
        for refused in ("", "\\q"):
            value = _line("/srv/old", "\\U0000FFFF", refused, "%h/.local/state")
            with self.subTest(value=value):
                self.assertEqual(_kept_words(value), ["XDG_STATE_HOME=/srv/old"])

    def test_nothing_read_before_the_skipped_word_leaves_a_value_that_cannot_be_read(self) -> None:
        self.assertIsNone(_kept_words("XDG_STATE_HOME=/x/\\uFFFF\\q XDG_STATE_HOME=%h/.local/state"))

    def test_a_skipped_word_with_only_escapes_systemd_reads_still_reads_on(self) -> None:
        # Valid escapes, a later \u noncharacter and a \u surrogate are all decoded by systemd, so the word is
        # dropped and the line goes on to the last assignment, as before.
        for rest in ("\\x41\\n\\t\\\\", "\\u0041\\U00000042\\101", "\\uFFFE", "\\uD800", '"a b"\\s', ""):
            value = _line("/srv/old", "\\uFFFF", rest, "/srv/new")
            with self.subTest(value=value):
                self.assertEqual(_kept_words(value), ["XDG_STATE_HOME=/srv/old", "XDG_STATE_HOME=/srv/new"])


@unittest.skipUnless(os.name == "posix", "the installer is Linux-only")
@unittest.skipUnless(POSIX_PATHS, "this host does not take the unit's interpreter path as absolute")
class SkippedWordUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="install-")
        self.addCleanup(self._tmp.cleanup)
        self.home = os.path.join(self._tmp.name, "home")
        os.mkdir(self.home, 0o700)
        self.roots = Roots(home=self.home)
        self.unit_dir = os.path.join(self.home, ".config", "systemd", "user")
        self.unit = os.path.join(self.unit_dir, UNIT_NAME)
        self.state = os.path.join(self.home, ".local", "state", "recursion")
        os.makedirs(self.state, 0o700)
        with open(os.path.join(self.state, "runs.sqlite3"), "wb") as handle:
            handle.write(b"rows-v1")
        # The daemon's live state, where the first assignment put it.
        self.custom = os.path.join(self._tmp.name, "old-state")
        os.makedirs(os.path.join(self.custom, "recursion"), 0o700)
        with open(os.path.join(self.custom, "recursion", "runs.sqlite3"), "wb") as handle:
            handle.write(b"live-rows")

    def test_the_unit_is_refused_as_elsewhere_and_nothing_is_written(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        for skipped in _SKIPPED:
            for refused in ("\\q", "\\U0000FFFF"):
                text = (f"[Service]\nEnvironment={_line(self.custom, skipped, refused, '%h/.local/state')}\n"
                        "ExecStart=/old\n")
                with self.subTest(text=text):
                    with open(self.unit, "w", encoding="utf-8") as handle:
                        handle.write(text)
                    why = state_elsewhere(text.encode(), self.home)
                    self.assertIsNotNone(why)
                    self.assertIn(f"sets XDG_STATE_HOME={self.custom}", why)
                    home_before, custom_before = _tree(self.home), _tree(self.custom)
                    with open(self.unit, "rb") as handle:
                        unit_before = handle.read()
                    with self.assertRaises(InstallRefused) as caught:
                        upgrade(self.roots, EXEC)
                    self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                    self.assertIn(f"sets XDG_STATE_HOME={self.custom}", caught.exception.detail)
                    self.assertNotIn("\n", str(caught.exception))
                    with open(self.unit, "rb") as handle:
                        self.assertEqual(handle.read(), unit_before)
                    self.assertEqual(_tree(self.home), home_before)
                    self.assertEqual(_tree(self.custom), custom_before)


if __name__ == "__main__":
    unittest.main()
