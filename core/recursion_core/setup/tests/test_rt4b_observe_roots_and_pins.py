"""RT4-B tests for observe root binding, pinned dir checks, temp cleanup, and Windows drive walk."""

from __future__ import annotations

import io
import json
import ntpath
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.setup import observe


class ObserveRootsAndPinsTests(unittest.TestCase):
    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX symlink test")
    def test_home_files_stay_home_rooted_when_the_project_is_an_ancestor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "h"
            home.mkdir(parents=True, mode=0o700)
            elsewhere_dir = Path(tmp) / "elsewhere"
            elsewhere_dir.mkdir(mode=0o700)
            target = elsewhere_dir / "settings.json"
            target.write_text('{"permissions": {"allow": ["Bash(ls)"]}}', encoding="utf-8")
            os.chmod(target, 0o600)
            claude_dir = home / ".claude"
            os.symlink(str(elsewhere_dir), str(claude_dir))
            report = observe.run(home=str(home), project=tmp, runner=lambda argv: 1)
            claude_src = next(s for s in report["sources"] if s["id"] == "claude")
            home_row = next(f for f in claude_src["files"] if f["path"] == str(claude_dir / "settings.json"))
            self.assertEqual(home_row["state"], "unknown")
            self.assertEqual(home_row["detail"], "not_opened")

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() != 0, "POSIX non-root test")
    def test_an_untrusted_folder_above_an_outside_state_home_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir(mode=0o700)
            project = Path(tmp) / "proj"
            project.mkdir(mode=0o700)
            untrusted = Path(tmp) / "world_writable"
            untrusted.mkdir()
            os.chmod(untrusted, 0o777)
            state_home = untrusted / "state"
            out = io.StringIO()
            rc = observe.command(
                out, home=str(home), project=str(project),
                state_home=str(state_home), runner=lambda argv: 1,
            )
            self.assertEqual(rc, 1)
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["code"], "filesystem_error")
            self.assertFalse((state_home / "recursion" / "observe" / "record.json").exists())

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX fstat ownership check")
    def test_a_foreign_owned_existing_observe_dir_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir(mode=0o700)
            project = Path(tmp) / "proj"
            project.mkdir(mode=0o700)
            state_home = home / ".local" / "state"
            obs_dir = state_home / "recursion" / "observe"
            obs_dir.mkdir(parents=True, mode=0o700)
            real_fstat = os.fstat
            obs_ino = os.stat(obs_dir).st_ino

            class _FakeStat:
                def __init__(self, st):
                    self._st = st
                    self.st_uid = 65534

                def __getattr__(self, name):
                    return getattr(self._st, name)

            def fake_fstat(fd):
                st = real_fstat(fd)
                if st.st_ino == obs_ino:
                    return _FakeStat(st)
                return st

            out = io.StringIO()
            with mock.patch.object(observe.os, "fstat", side_effect=fake_fstat):
                rc = observe.command(
                    out, home=str(home), project=str(project),
                    state_home=str(state_home), runner=lambda argv: 1,
                )
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out.getvalue())["code"], "filesystem_error")

    @unittest.skipUnless(hasattr(os, "geteuid"), "POSIX write test")
    def test_write_bytes_removes_its_temp_on_keyboardinterrupt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir(mode=0o700)
            project = Path(tmp) / "proj"
            project.mkdir(mode=0o700)
            state_home = home / ".local" / "state"
            obs_dir = state_home / "recursion" / "observe"
            out = io.StringIO()
            with mock.patch.object(observe.os, "fsync", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    observe.command(
                        out, home=str(home), project=str(project),
                        state_home=str(state_home), runner=lambda argv: 1,
                    )
            leftovers = [n for n in os.listdir(obs_dir) if n.startswith(".record.json.")]
            self.assertEqual(leftovers, [])

    def test_windows_drive_paths_are_walked(self) -> None:
        seen: list[str] = []

        def rec_islink(p):
            seen.append(p)
            return False

        with mock.patch.object(observe.os, "path", ntpath), \
                mock.patch.object(observe.os, "sep", "\\"), \
                mock.patch.object(ntpath, "islink", side_effect=rec_islink), \
                mock.patch.object(ntpath, "lexists", return_value=True):
            observe._refuse_linked_component(r"C:\x\y")
        self.assertIn(r"C:\x", seen)
        self.assertIn(r"C:\x\y", seen)


if __name__ == "__main__":
    unittest.main()
