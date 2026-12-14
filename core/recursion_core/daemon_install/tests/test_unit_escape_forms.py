"""Each escape form of systemd's unit-file quoting, in a word skipped for a ``\\u`` noncharacter. No systemctl;
files under a temporary home.

systemd.syntax(7), section "Quoting", lists the escapes a unit file may hold. systemd reads the whole word before
it drops it, so whether the line goes on after the skipped word depends on each escape in that word: one that
systemd's ``cunescape_one`` refuses stops the line there, and one it takes is decoded and the line goes on.
``ROWS`` holds a row for each form of that table; rows for the bounds that function draws in the forms with digits
(a zero, too few digits or a wrong one, a byte above 0o377, a ``\\U`` code point ``unichar_is_valid`` refuses) and
for the bytes on each side of 0x80; and four escapes the table does not have. Each row says what systemd reads for
the line.
``SystemdReadsTheRowsTests`` gives each row's line to this host's own ``systemd-analyze --user verify`` (offline: a
throwaway unit and home; no manager is contacted and nothing is started) and checks the row against it. The rows
were compared with systemd 255 (255.4-1ubuntu8.18, Ubuntu 24.04); other versions are not verified here, and that
class is skipped where ``systemd-analyze`` is absent or does not report the assignments it ignores.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest

from recursion_core.daemon_install import (
    UNIT_NAME,
    InstallRefused,
    Roots,
    daemon_exec_args,
    upgrade,
)
from recursion_core.daemon_install.tests.test_unit_skipped_word import _tree
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401
from recursion_core.daemon_install.unit import _escape_end, _kept_words, state_elsewhere

PY = "/opt/recursion/venv/bin/python3.14t"
POSIX_PATHS = os.path.isabs(PY)
EXEC = daemon_exec_args(PY) if POSIX_PATHS else ()

# The table of systemd.syntax(7), in its own spellings, and the name of the rows for escapes it does not have.
DOCUMENTED = ("\\a", "\\b", "\\f", "\\n", "\\r", "\\t", "\\v", "\\\\", "\\\"", "\\'", "\\s",
              "\\xxx", "\\nnn", "\\unnnn", "\\Unnnnnnnn")
UNKNOWN = "not in the table"

# (the form, the escape as written in the unit, whether systemd reads on after the skipped word)
ROWS = (
    ("\\a", "\\a", True),
    ("\\b", "\\b", True),
    ("\\f", "\\f", True),
    ("\\n", "\\n", True),
    ("\\r", "\\r", True),
    ("\\t", "\\t", True),
    ("\\v", "\\v", True),
    ("\\\\", "\\\\", True),
    ("\\\"", "\\\"", True),
    ("\\'", "\\'", True),
    ("\\s", "\\s", True),
    ("\\xxx", "\\x41", True),
    ("\\xxx", "\\x7f", True),
    ("\\xxx", "\\x80", True),
    ("\\xxx", "\\xff", True),
    ("\\xxx", "\\x00", False),
    ("\\xxx", "\\x4", False),
    ("\\xxx", "\\xg0", False),
    ("\\nnn", "\\101", True),
    ("\\nnn", "\\177", True),
    ("\\nnn", "\\200", True),
    ("\\nnn", "\\377", True),
    ("\\nnn", "\\000", False),
    ("\\nnn", "\\400", False),
    ("\\nnn", "\\12", False),
    ("\\nnn", "\\08", False),
    ("\\nnn", "\\18x", False),
    ("\\nnn", "\\1", False),
    ("\\unnnn", "\\u0041", True),
    ("\\unnnn", "\\u00e9", True),
    ("\\unnnn", "\\uFFFE", True),
    ("\\unnnn", "\\uD800", True),
    ("\\unnnn", "\\u0000", False),
    ("\\unnnn", "\\u12", False),
    ("\\unnnn", "\\u004g", False),
    ("\\Unnnnnnnn", "\\U00000042", True),
    ("\\Unnnnnnnn", "\\U0010FFFD", True),
    ("\\Unnnnnnnn", "\\U0001F600", True),
    ("\\Unnnnnnnn", "\\U00000000", False),
    ("\\Unnnnnnnn", "\\U0000FFFF", False),
    ("\\Unnnnnnnn", "\\U0000D800", False),
    ("\\Unnnnnnnn", "\\U00110000", False),
    ("\\Unnnnnnnn", "\\U0010FFFE", False),
    ("\\Unnnnnnnn", "\\U0000004", False),
    ("\\Unnnnnnnn", "\\U0000004g", False),
    (UNKNOWN, "\\q", False),
    (UNKNOWN, "\\e", False),
    (UNKNOWN, "\\8", False),
    (UNKNOWN, "\\ ", False),
)

DEFAULT = "XDG_STATE_HOME=%h/.local/state"


def _line(escape: str, last: str) -> str:
    """The default first, then the word skipped for ``\\uFFFF`` with ``escape`` in it, then ``last``."""

    return f"{DEFAULT} XDG_STATE_HOME=/x/\\uFFFF{escape} XDG_STATE_HOME={last}"


class RowTableTests(unittest.TestCase):
    def test_every_form_of_the_table_has_a_row(self) -> None:
        self.assertEqual({form for form, _, _ in ROWS}, set(DOCUMENTED) | {UNKNOWN})
        self.assertEqual(len({written for _, written, _ in ROWS}), len(ROWS))

    def test_the_reader_reads_on_after_the_skipped_word_where_systemd_does(self) -> None:
        for form, written, reads_on in ROWS:
            value = _line(written, "/srv/custom")
            with self.subTest(form=form, value=value):
                kept = [DEFAULT, "XDG_STATE_HOME=/srv/custom"] if reads_on else [DEFAULT]
                self.assertEqual(_kept_words(value), kept)

    def test_a_backslash_at_the_values_very_end_is_refused(self) -> None:
        # Not reached through a unit (an odd run of backslashes at a line's end continues the line); held directly.
        self.assertIsNone(_escape_end("a\\", 1))


@unittest.skipUnless(os.name == "posix", "the installer is Linux-only")
@unittest.skipUnless(POSIX_PATHS, "this host does not take the unit's interpreter path as absolute")
class RowUnitTests(unittest.TestCase):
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
        # The daemon's live state, where the last assignment puts it when systemd reads on.
        self.custom = os.path.join(self._tmp.name, "custom-state")
        os.makedirs(os.path.join(self.custom, "recursion"), 0o700)
        with open(os.path.join(self.custom, "recursion", "runs.sqlite3"), "wb") as handle:
            handle.write(b"live-rows")

    def test_the_unit_names_the_folder_systemd_applies(self) -> None:
        for form, written, reads_on in ROWS:
            text = f"[Service]\nEnvironment={_line(written, '/srv/custom')}\nExecStart=/old\n"
            with self.subTest(form=form, text=text):
                why = state_elsewhere(text.encode(), self.home)
                if reads_on:
                    self.assertEqual(why, "sets XDG_STATE_HOME=/srv/custom")
                else:
                    self.assertIsNone(why)

    def test_upgrade_refuses_where_systemd_reads_on_to_another_folder_and_writes_nothing(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        for form, written, reads_on in ROWS:
            if not reads_on:
                continue
            text = f"[Service]\nEnvironment={_line(written, self.custom)}\nExecStart=/old\n"
            with self.subTest(form=form, text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                home_before, custom_before = _tree(self.home), _tree(self.custom)
                with open(self.unit, "rb") as handle:
                    unit_before = handle.read()
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(f"sets XDG_STATE_HOME={self.custom}", caught.exception.detail)
                with open(self.unit, "rb") as handle:
                    self.assertEqual(handle.read(), unit_before)
                self.assertEqual(_tree(self.home), home_before)
                self.assertEqual(_tree(self.custom), custom_before)


@unittest.skipUnless(os.name == "posix", "systemd is Linux-only")
@unittest.skipUnless(shutil.which("systemd-analyze"), "needs systemd-analyze")
class SystemdReadsTheRowsTests(unittest.TestCase):
    """systemd's own unit reader, offline: ``Invalid syntax`` is the line stopped; the skipped word reported as an
    invalid assignment, with no ``Invalid syntax``, is the word dropped and the line read on."""

    def test_each_row_is_what_systemd_reads(self) -> None:
        with tempfile.TemporaryDirectory(prefix="unit-escapes-") as root:
            home, run, units = (os.path.join(root, name) for name in ("home", "run", "units"))
            for folder in (home, run, units):
                os.makedirs(folder, 0o700)
            for name in ("basic.target", "shutdown.target", "exit.target"):
                with open(os.path.join(units, name), "w", encoding="utf-8") as handle:
                    handle.write("[Unit]\nDescription=offline verify\nDefaultDependencies=no\n")
            env = {"PATH": os.environ.get("PATH") or "/usr/bin:/bin", "HOME": home, "XDG_RUNTIME_DIR": run,
                   "XDG_CONFIG_HOME": os.path.join(home, ".config"),
                   "XDG_DATA_HOME": os.path.join(home, ".local", "share"),
                   "XDG_STATE_HOME": os.path.join(home, ".local", "state"),
                   "SYSTEMD_UNIT_PATH": units, "SYSTEMD_LOG_COLOR": "0", "LANG": "C.UTF-8"}
            unit = os.path.join(units, "escape-probe.service")

            def read(line: str) -> bytes:
                with open(unit, "w", encoding="utf-8") as handle:
                    handle.write("[Unit]\nDescription=escape probe\nDefaultDependencies=no\n[Service]\nType=oneshot\n"
                                 f"ExecStart=/bin/true\nEnvironment={line}\n")
                done = subprocess.run(["systemd-analyze", "--user", "--man=no", "verify", unit], env=env, cwd=root,
                                      capture_output=True, timeout=60, check=False)
                return done.stdout + done.stderr

            dropped_mark = b"Invalid environment assignment, ignoring: XDG_STATE_HOME=/x/"
            if dropped_mark not in read("XDG_STATE_HOME=/x/\\uFFFF"):
                self.skipTest("systemd-analyze does not report an ignored assignment here")
            for form, written, reads_on in ROWS:
                out = read(_line(written, "/srv/custom"))
                stopped, dropped = b"Invalid syntax" in out, dropped_mark in out
                with self.subTest(form=form, written=written):
                    self.assertNotEqual(stopped, dropped, out.decode("utf-8", "backslashreplace"))
                    self.assertEqual(dropped, reads_on)


if __name__ == "__main__":
    unittest.main()
