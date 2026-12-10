"""Bytes written ``\\x`` or in octal in an ``Environment=`` word, read as systemd 255 reads them. No systemctl;
files under a temporary home.

systemd's ``cunescape_one`` puts an escaped byte itself into the word, and ``config_parse_environ`` then keeps the word
when its bytes are valid UTF-8 (``utf8_is_valid``: strict, no noncharacter) and drops only that word when they are
not, reading on. So ``FOO=\\xc3\\xa9`` is ``FOO`` set to e-acute, and an assignment after it takes effect. Reading the
first such byte as the end of the line kept only the words before it: a later ``XDG_STATE_HOME`` was lost and
``upgrade`` rewrote a unit whose daemon keeps its state elsewhere.

A word whose bytes do not form valid UTF-8 is not read by this check: the line's answer is that where the unit keeps
the state cannot be told, so ``upgrade`` refuses and writes nothing, and ``recursiond upgrade`` prints that refusal as
one JSON line. ``install`` never reads the line (any unit but its own bytes is refused ``unit_differs``), and
``uninstall`` reads only the unit's first line.

``SystemdReadsTheRowsTests`` gives each row's line to this host's own ``systemd-analyze --user verify`` (offline: a
throwaway unit and home; no manager is contacted and nothing is started) and checks the row against it. The rows
were compared with systemd 255 (255.4-1ubuntu8.18, Ubuntu 24.04); other versions are not verified here, and that
class is skipped where ``systemd-analyze`` is absent or does not report the assignments it ignores.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from recursion_core.control.commands import setup
from recursion_core.daemon_install import (
    UNIT_NAME,
    InstallRefused,
    Roots,
    daemon_exec_args,
    install,
    upgrade,
)
from recursion_core.daemon_install.tests.test_unit_skipped_word import _tree
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401
from recursion_core.daemon_install.unit import _kept_words, _words, state_elsewhere
from recursion_core.setup.tests.test_setup_commands import PACKAGE, _probe
from recursion_core.setup.tests.test_setup_commands import PY as SETUP_PY

PY = "/opt/recursion/venv/bin/python3.14t"
POSIX_PATHS = os.path.isabs(PY)
EXEC = daemon_exec_args(PY) if POSIX_PATHS else ()

DEFAULT = "XDG_STATE_HOME=%h/.local/state"

# (the name, the escapes as written in the unit, the word systemd keeps for FOO, or None where it drops that word)
ROWS = (
    ("two bytes by \\x", "\\xc3\\xa9", "\u00e9"),
    ("two bytes by \\x, another", "\\xc2\\xa9", "\u00a9"),
    ("three bytes by \\x", "\\xe2\\x82\\xac", "\u20ac"),
    ("four bytes by \\x", "\\xf0\\x9f\\x98\\x80", "\U0001f600"),
    ("two bytes in octal", "\\303\\251", "\u00e9"),
    ("three bytes in octal", "\\342\\202\\254", "\u20ac"),
    ("\\x and octal mixed", "\\xe2\\202\\xac", "\u20ac"),
    ("bytes between letters", "a\\xc3\\xa9b", "a\u00e9b"),
    ("a \\u form", "\\u00e9", "\u00e9"),
    ("a \\U form", "\\U000020ac", "\u20ac"),
    ("one byte above 0x7f", "\\xff", None),
    ("a lead byte alone", "\\xc3", None),
    ("a lead byte then ASCII", "\\xc3(", None),
    ("an overlong form", "\\xc0\\xaf", None),
    ("a surrogate by bytes", "\\xed\\xa0\\x80", None),
    ("a noncharacter by bytes", "\\xef\\xbf\\xbf", None),
    ("one byte in octal", "\\377", None),
    ("a lead byte then a \\u form", "\\xc3\\u00a9", None),
)


def _line(escapes: str, last: str) -> str:
    """The default first, then ``FOO`` with ``escapes``, then a later assignment of ``XDG_STATE_HOME``."""

    return f"{DEFAULT} FOO={escapes} XDG_STATE_HOME={last}"


# Each variable the reader looks for, assigned after a valid run of bytes: (the name, the [Service] lines, the answer)
LATER = (
    ("HOME", ("Environment=HOME=%h FOO=\\xc3\\xa9 HOME=/srv/home",),
     "sets HOME=/srv/home, so the daemon's default state folder is under it"),
    ("UnsetEnvironment", ("Environment=XDG_STATE_HOME=/srv/custom", "UnsetEnvironment=FOO=\\xc3\\xa9 XDG_STATE_HOME"),
     None),
    ("PassEnvironment", ("PassEnvironment=FOO\\xc3\\xa9 XDG_STATE_HOME",),
     "passes the user manager's own XDG_STATE_HOME to the daemon (PassEnvironment)"),
)


class ByteRunWordsTests(unittest.TestCase):
    def test_a_valid_run_of_bytes_is_one_character_and_the_line_reads_on(self) -> None:
        for name, escapes, text in ROWS:
            if text is None:
                continue
            value = _line(escapes, "/srv/custom")
            with self.subTest(row=name, value=value):
                self.assertEqual(_words(value), [DEFAULT, f"FOO={text}", "XDG_STATE_HOME=/srv/custom"])

    def test_a_run_of_bytes_that_is_not_valid_utf8_is_never_the_end_of_the_line(self) -> None:
        for name, escapes, text in ROWS:
            if text is not None:
                continue
            value = _line(escapes, "/srv/custom")
            with self.subTest(row=name, value=value):
                self.assertIsNone(_words(value))
                kept = _kept_words(value)  # neither the words before it nor a refusal of a value that stored nothing
                self.assertFalse(isinstance(kept, list) or kept is None, kept)


@unittest.skipUnless(os.name == "posix", "the installer is Linux-only")
@unittest.skipUnless(POSIX_PATHS, "this host does not take the unit's interpreter path as absolute")
class ByteRunUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="install-")
        self.addCleanup(self._tmp.cleanup)
        self.home = os.path.join(self._tmp.name, "home")
        os.mkdir(self.home, 0o700)
        self.roots = Roots(home=self.home)
        self.unit_dir = os.path.join(self.home, ".config", "systemd", "user")
        self.unit = os.path.join(self.unit_dir, UNIT_NAME)
        os.makedirs(self.unit_dir, 0o700)
        state = os.path.join(self.home, ".local", "state", "recursion")
        os.makedirs(state, 0o700)
        with open(os.path.join(state, "runs.sqlite3"), "wb") as handle:
            handle.write(b"rows-v1")
        # The daemon's live state, where the last assignment puts it: systemd reads on past each row's word.
        self.custom = os.path.join(self._tmp.name, "custom-state")
        os.makedirs(os.path.join(self.custom, "recursion"), 0o700)
        with open(os.path.join(self.custom, "recursion", "runs.sqlite3"), "wb") as handle:
            handle.write(b"live-rows")

    def _write(self, text: str) -> bytes:
        with open(self.unit, "w", encoding="utf-8") as handle:
            handle.write(text)
        with open(self.unit, "rb") as handle:
            return handle.read()

    def _unit_bytes(self) -> bytes:
        with open(self.unit, "rb") as handle:
            return handle.read()

    def test_state_elsewhere_names_the_folder_systemd_applies_or_says_the_line_cannot_be_read(self) -> None:
        for name, escapes, text in ROWS:
            unit = f"[Service]\nEnvironment={_line(escapes, '/srv/custom')}\nExecStart=/old\n"
            with self.subTest(row=name, unit=unit):
                why = state_elsewhere(unit.encode(), self.home)
                if text is not None:
                    self.assertEqual(why, "sets XDG_STATE_HOME=/srv/custom")
                else:
                    self.assertIsNotNone(why)
                    self.assertTrue(why.startswith(f"has Environment={_line(escapes, '/srv/custom')} on line 2, "),
                                    why)
                    self.assertIn("holds escaped bytes that do not form valid UTF-8", why)
                    self.assertIn("cannot be told", why)

    def test_each_variable_the_reader_looks_for_is_read_after_a_valid_run_of_bytes(self) -> None:
        for name, lines, answer in LATER:
            unit = "[Service]\n" + "".join(line + "\n" for line in lines) + "ExecStart=/old\n"
            with self.subTest(variable=name, unit=unit):
                self.assertEqual(state_elsewhere(unit.encode(), self.home), answer)

    def test_upgrade_refuses_a_line_systemd_reads_on_or_this_check_cannot_read_and_writes_nothing(self) -> None:
        for name, escapes, text in ROWS:
            unit = f"[Service]\nEnvironment={_line(escapes, self.custom)}\nExecStart=/old\n"
            with self.subTest(row=name, unit=unit):
                before = self._write(unit)
                home_before, custom_before = _tree(self.home), _tree(self.custom)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                if text is not None:
                    self.assertIn(f"sets XDG_STATE_HOME={self.custom}", caught.exception.detail)
                else:
                    self.assertIn(f"{self.unit} has Environment=", caught.exception.detail)
                    self.assertIn("on line 2", caught.exception.detail)
                self.assertNotIn("\n", str(caught.exception))
                self.assertEqual(self._unit_bytes(), before)
                self.assertEqual(_tree(self.home), home_before)
                self.assertEqual(_tree(self.custom), custom_before)

    def test_recursiond_upgrade_prints_one_json_refusal_for_a_line_this_check_cannot_read(self) -> None:
        for name, escapes, text in ROWS:
            if text is not None:
                continue
            line = _line(escapes, self.custom)
            with self.subTest(row=name, line=line):
                before = self._write(f"[Service]\nEnvironment={line}\nExecStart=/old\n")
                out = io.StringIO()
                code = setup.run("upgrade", out=out, roots=self.roots, interpreter=SETUP_PY, package=PACKAGE,
                                 probe=_probe(), environ={})
                lines = out.getvalue().splitlines()
                self.assertEqual(len(lines), 1, lines)
                answer = json.loads(lines[0])
                self.assertEqual((code, answer["code"], answer["action"]), (1, "unit_state_elsewhere", "upgrade"))
                self.assertIn(f"has Environment={line} on line 2, which cannot be read: its word FOO=",
                              answer["detail"])
                self.assertIn("do not form valid UTF-8", answer["detail"])
                self.assertEqual(self._unit_bytes(), before)

    def test_install_never_reads_the_line_and_refuses_any_other_unit(self) -> None:
        for name, escapes, _text in ROWS:
            with self.subTest(row=name):
                before = self._write(f"[Service]\nEnvironment={_line(escapes, self.custom)}\nExecStart=/old\n")
                with self.assertRaises(InstallRefused) as caught:
                    install(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_differs")
                self.assertEqual(self._unit_bytes(), before)


@unittest.skipUnless(os.name == "posix", "systemd is Linux-only")
@unittest.skipUnless(shutil.which("systemd-analyze"), "needs systemd-analyze")
class SystemdReadsTheRowsTests(unittest.TestCase):
    """systemd's own unit reader, offline: ``Invalid syntax`` is the line stopped; an assignment reported as invalid is
    that word dropped; the last word ``=bad`` reported as invalid is the line read to its end."""

    def test_each_row_is_what_systemd_reads(self) -> None:
        with tempfile.TemporaryDirectory(prefix="unit-bytes-") as root:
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
            unit = os.path.join(units, "byte-probe.service")

            def read(lines: tuple[str, ...]) -> bytes:
                with open(unit, "w", encoding="utf-8") as handle:
                    handle.write("[Unit]\nDescription=byte probe\nDefaultDependencies=no\n[Service]\nType=oneshot\n"
                                 "ExecStart=/bin/true\n" + "".join(line + "\n" for line in lines))
                done = subprocess.run(["systemd-analyze", "--user", "--man=no", "verify", unit], env=env, cwd=root,
                                      capture_output=True, timeout=60, check=False)
                return done.stdout + done.stderr

            dropped_mark = b"Invalid environment assignment, ignoring: FOO="
            end_mark = b"Invalid environment assignment, ignoring: =bad"
            if dropped_mark not in read(("Environment=FOO=\\uFFFF",)):
                self.skipTest("systemd-analyze does not report an ignored assignment here")
            for name, escapes, text in ROWS:
                out = read((f"Environment={_line(escapes, '/srv/custom')} =bad",))
                with self.subTest(row=name, escapes=escapes):
                    shown = out.decode("utf-8", "backslashreplace")
                    self.assertNotIn(b"Invalid syntax", out, shown)
                    self.assertIn(end_mark, out, shown)
                    self.assertEqual(dropped_mark in out, text is None, shown)
            for name, lines, _answer in LATER:
                out = read(lines)
                with self.subTest(variable=name):
                    shown = out.decode("utf-8", "backslashreplace")
                    self.assertNotIn(b"Invalid syntax", out, shown)
                    self.assertNotIn(dropped_mark, out, shown)


if __name__ == "__main__":
    unittest.main()
