"""Diagnostic hardening for ``accept_risk.read_policy`` on Windows and no-uid systems (BC77-1).

On live master, Windows cannot hold or activate any ``accept_risk`` state (``LIVE_ROWS`` is empty,
``_locked()`` refuses without ``fcntl``, and ``_read_owned()`` reads zero bytes without ``os.geteuid``),
so ``BC77-1`` is not a live policy bypass. This suite proves the residual silent-ignore gap is closed
without widening any Windows file-read surface and without changing ``POLICY_PATHS["win32"]``:
1. ``POLICY_PATHS["win32"]`` stays the literal ``%ProgramData%\\Recursion\\policy.toml`` template.
2. When ``%ProgramData%`` is unset or the policy file is absent, ``read_policy`` returns an unhonoured
   ``Policy`` with zero notes and zero exceptions.
3. When a file or directory exists at a Windows or no-uid policy path, ``read_policy`` reads zero bytes,
   keeps ``honoured=False``, and emits one operator warning note explaining why it is ignored (never silent).
4. ``%ProgramData%`` expands case-insensitively before ``os.lstat`` without mutating ``POLICY_PATHS["win32"]``.
5. ``start_lines`` surfaces that policy warning note to operators.
6. On a real Windows host, real ``%ProgramData%\\Recursion\\policy.toml`` files and NTFS junctions are
   never opened and produce the expected diagnostic notes.
"""
from __future__ import annotations

import datetime as dt
import ntpath
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import settings
from recursion_core.control import accept_risk

NATIVE = sys.platform == "win32" and os.name == "nt" and os.sep == "\\" and os.path is ntpath
T0 = dt.datetime(2026, 12, 10, 12, 0, tzinfo=dt.timezone.utc)


class _FakeStat:
    def __init__(self, mode: int) -> None:
        self.st_mode = mode


class WindowsPolicyDiagnosticTests(unittest.TestCase):
    """Cross-platform tests of ``read_policy`` diagnostic behaviour on Windows / no-uid hosts."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def test_policy_paths_win32_template_remains_unchanged(self) -> None:
        self.assertEqual("%ProgramData%\\Recursion\\policy.toml", accept_risk.POLICY_PATHS["win32"])

    def test_direct_path_without_geteuid_emits_note_instead_of_silent_ignore(self) -> None:
        pol = self.root / "policy.toml"
        pol.write_text("[accept_risk]\nlongest_hours = 1\n", encoding="utf-8")
        if hasattr(os, "geteuid"):
            real = os.geteuid
            del os.geteuid
            self.addCleanup(setattr, os, "geteuid", real)
        with mock.patch("builtins.open", side_effect=AssertionError("read_policy must read zero bytes without uid")):
            policy = accept_risk.read_policy(str(pol))
        self.assertEqual(str(pol), policy.path)
        self.assertFalse(policy.honoured)
        self.assertEqual(frozenset(), policy.locked)
        self.assertIsNone(policy.longest_hours)
        self.assertEqual(1, len(policy.notes))
        self.assertIn(accept_risk.NO_OWNER_CHECK, policy.notes[0])
        self.assertIn("is ignored:", policy.notes[0])

    def test_missing_windows_policy_file_is_honest_no_policy(self) -> None:
        missing = self.root / "absent" / "policy.toml"
        policy = accept_risk.read_policy(str(missing), platform="win32")
        self.assertEqual(str(missing), policy.path)
        self.assertFalse(policy.honoured)
        self.assertEqual(frozenset(), policy.locked)
        self.assertIsNone(policy.longest_hours)
        self.assertEqual((), policy.notes)

    def test_unset_programdata_returns_no_policy_without_raising(self) -> None:
        policy = accept_risk.read_policy(platform="win32", environ={})
        self.assertEqual(accept_risk.POLICY_PATHS["win32"], policy.path)
        self.assertFalse(policy.honoured)
        self.assertEqual(frozenset(), policy.locked)
        self.assertIsNone(policy.longest_hours)
        self.assertEqual((), policy.notes)

    def test_programdata_expands_case_insensitively_before_lstat(self) -> None:
        expected = r"C:\ProgramData\Recursion\policy.toml"
        seen: list[str] = []

        def fake_lstat(target: str) -> _FakeStat:
            seen.append(target)
            return _FakeStat(stat.S_IFREG | 0o644)

        with mock.patch.object(os, "lstat", side_effect=fake_lstat), \
             mock.patch("builtins.open", side_effect=AssertionError("read_policy must read zero bytes on Windows")):
            p1 = accept_risk.read_policy(platform="win32", environ={"PROGRAMDATA": r"C:\ProgramData"})
            p2 = accept_risk.read_policy("%ProgramData%\\Recursion\\policy.toml", platform="win32",
                                         environ={"ProgramData": r"C:\ProgramData\\"})
        self.assertEqual([expected, expected], seen)
        for pol in (p1, p2):
            self.assertEqual(expected, pol.path)
            self.assertFalse(pol.honoured)
            self.assertEqual(frozenset(), pol.locked)
            self.assertIsNone(pol.longest_hours)
            self.assertEqual(1, len(pol.notes))
            self.assertIn(expected, pol.notes[0])
            self.assertIn(accept_risk.NO_OWNER_CHECK, pol.notes[0])

    def test_present_file_and_directory_on_win32_platform_emit_diagnostic_notes(self) -> None:
        pol = self.root / "policy.toml"
        pol.write_text("[accept_risk]\n", encoding="utf-8")
        with mock.patch("builtins.open", side_effect=AssertionError("read_policy must read zero bytes on Windows")):
            file_pol = accept_risk.read_policy(str(pol), platform="win32")
        self.assertFalse(file_pol.honoured)
        self.assertEqual(1, len(file_pol.notes))
        self.assertIn(accept_risk.NO_OWNER_CHECK, file_pol.notes[0])

        pol_dir = self.root / "policy_dir"
        pol_dir.mkdir()
        dir_pol = accept_risk.read_policy(str(pol_dir), platform="win32")
        self.assertFalse(dir_pol.honoured)
        self.assertEqual(1, len(dir_pol.notes))
        self.assertIn("it is not a plain file", dir_pol.notes[0])

    def test_start_lines_surfaces_windows_policy_diagnostic_warning(self) -> None:
        pol = self.root / "policy.toml"
        pol.write_text("[accept_risk]\n", encoding="utf-8")
        policy = accept_risk.read_policy(str(pol), platform="win32")
        environ = {
            "XDG_CONFIG_HOME": str(self.root / "config"),
            "XDG_STATE_HOME": str(self.root / "state"),
            "HOME": str(self.root),
        }
        loaded = settings.load(environ)
        lines = accept_risk.start_lines(loaded, environ, policy=policy, now=T0)
        self.assertEqual([settings.WARNED + policy.notes[0]], lines)

    @unittest.skipUnless(NATIVE, "Native Windows ProgramData and NTFS junction check")
    def test_native_windows_programdata_file_and_ntfs_junction_are_never_opened(self) -> None:
        import _winapi

        prog = self.root / "ProgramData"
        prog.mkdir()
        absent = accept_risk.read_policy(platform="win32", environ={"ProgramData": str(prog)})
        self.assertEqual(str(prog) + "\\Recursion\\policy.toml", absent.path)
        self.assertFalse(absent.honoured)
        self.assertEqual((), absent.notes)

        rec = prog / "Recursion"
        rec.mkdir()
        pol = rec / "policy.toml"
        pol.write_text('[accept_risk]\nlongest_hours = 1\n', encoding="utf-8")
        with mock.patch("builtins.open", side_effect=AssertionError("must never open Windows policy file")):
            present = accept_risk.read_policy(platform="win32", environ={"PROGRAMDATA": str(prog)})
        self.assertFalse(present.honoured)
        self.assertEqual(1, len(present.notes))
        self.assertIn(accept_risk.NO_OWNER_CHECK, present.notes[0])

        target_dir = self.root / "target"
        target_dir.mkdir()
        j_prog = self.root / "JunctionProgramData"
        j_rec = j_prog / "Recursion"
        j_rec.mkdir(parents=True)
        junc = j_rec / "policy.toml"
        _winapi.CreateJunction(str(target_dir), str(junc))
        with mock.patch("builtins.open", side_effect=AssertionError("must never open NTFS junction")):
            j_pol = accept_risk.read_policy(platform="win32", environ={"ProgramData": str(j_prog)})
        self.assertFalse(j_pol.honoured)
        self.assertEqual(1, len(j_pol.notes))
        self.assertIn("it is not a plain file", j_pol.notes[0])


if __name__ == "__main__":
    unittest.main()
