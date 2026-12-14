"""Negative tests for Windows CWD binary lookup, case-folded dotfiles, and ADS handling."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import posixpath
import sys
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.setup import deny, doctor, import_ as setup_import, open_guard


class DoctorPathHijackTests(unittest.TestCase):
    def test_absolute_path_drops_relative_empty_and_drive_relative_entries(self) -> None:
        if os.name == "nt" and os.sep == "\\":
            raw = os.pathsep.join(["", ".", "..", r"\evil", "/evil", r"C:\Windows\System32"])
            self.assertEqual(doctor._absolute_path(raw), r"C:\Windows\System32")
        else:
            raw = os.pathsep.join(["", ".", "rel/bin", "/usr/bin"])
            self.assertEqual(doctor._absolute_path(raw), "/usr/bin")

    def test_posix_paths_stay_trusted_when_os_name_is_nt_on_a_posix_host(self) -> None:
        posix_path = types.SimpleNamespace(
            isabs=posixpath.isabs, splitdrive=posixpath.splitdrive, dirname=posixpath.dirname,
            join=posixpath.join, isfile=lambda candidate: candidate == "/opt/tool/bin/claude",
        )
        posix_host = types.SimpleNamespace(
            name="nt", sep="/", pathsep=":", path=posix_path, environ={},
            F_OK=os.F_OK, X_OK=os.X_OK, access=lambda candidate, mode: True,
        )
        raw = ":".join(["", ".", "rel/bin", "/usr/bin", "/opt/tool/bin"])
        with mock.patch.object(doctor, "os", posix_host):
            self.assertEqual(doctor._absolute_path(raw), "/usr/bin:/opt/tool/bin")
            self.assertTrue(doctor._is_trusted_path_entry("/usr/bin"))
            self.assertFalse(doctor._is_trusted_path_entry("rel/bin"))
            self.assertEqual(doctor._which_no_cwd("claude", "/usr/bin:/opt/tool/bin"), "/opt/tool/bin/claude")

    def test_probe_engines_ignores_cwd_decoy_and_runs_trusted_path_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd_dir = pathlib.Path(tmp) / "untrusted-repo"
            trusted_dir = pathlib.Path(tmp) / "trusted-bin"
            cwd_dir.mkdir()
            trusted_dir.mkdir()
            sentinel = pathlib.Path(tmp) / "decoy-ran"

            if os.name == "nt" and os.sep == "\\":
                (cwd_dir / "claude.cmd").write_text(
                    f"@echo off\r\necho bad> \"{sentinel}\"\r\necho HIJACKED\r\n", encoding="ascii",
                )
                (trusted_dir / "claude.cmd").write_text(
                    "@echo off\r\necho TRUSTED 1.0\r\n", encoding="ascii",
                )
                env = {
                    "PATH": str(trusted_dir),
                    "PATHEXT": ".CMD;.BAT;.EXE",
                }
                with mock.patch.dict(os.environ, env), contextlib.chdir(str(cwd_dir)):
                    os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
                    rows = {row["subject"]: row for row in doctor._probe_engines()}
                self.assertFalse(sentinel.exists(), "decoy binary in CWD ran")
                self.assertEqual(rows["claude_code"]["state"], "ok")
                self.assertIn("TRUSTED 1.0", rows["claude_code"]["detail"])
            else:
                decoy = cwd_dir / "claude"
                decoy.write_text(f"#!/bin/sh\necho bad > \"{sentinel}\"\necho HIJACKED\n", encoding="ascii")
                decoy.chmod(0o700)
                real = trusted_dir / "claude"
                real.write_text("#!/bin/sh\necho TRUSTED 1.0\n", encoding="ascii")
                real.chmod(0o700)
                with mock.patch.dict(os.environ, {"PATH": str(trusted_dir)}), contextlib.chdir(str(cwd_dir)):
                    rows = {row["subject"]: row for row in doctor._probe_engines()}
                    located = doctor._which_no_cwd("claude", str(trusted_dir))
                self.assertFalse(sentinel.exists())
                self.assertEqual(located, str(real))
                self.assertEqual(rows["claude_code"]["state"], "ok")
                self.assertIn("TRUSTED 1.0", rows["claude_code"]["detail"])

    def test_version_uses_scratch_cwd_and_blocks_windows_helper_hijack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cwd_dir = pathlib.Path(tmp) / "untrusted-repo"
            trusted_dir = pathlib.Path(tmp) / "trusted-bin"
            cwd_dir.mkdir()
            trusted_dir.mkdir()
            sentinel = pathlib.Path(tmp) / "helper-hijacked"

            if os.name == "nt" and os.sep == "\\":
                (cwd_dir / "helper_probe.cmd").write_text(
                    f"@echo off\r\necho bad> \"{sentinel}\"\r\necho HIJACKED\r\n", encoding="ascii",
                )
                (trusted_dir / "helper_probe.cmd").write_text(
                    "@echo off\r\necho HELPER-OK 2.0 %CD%\r\n", encoding="ascii",
                )
                wrapper = trusted_dir / "claude.cmd"
                wrapper.write_text("@echo off\r\ncall helper_probe\r\n", encoding="ascii")
                env = {"PATH": str(trusted_dir), "PATHEXT": ".CMD;.BAT;.EXE"}
                with mock.patch.dict(os.environ, env), contextlib.chdir(str(cwd_dir)):
                    os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)
                    row = doctor._version("claude_code", str(wrapper))
                self.assertFalse(sentinel.exists(), "helper decoy in CWD was invoked by wrapper")
                self.assertEqual(row["state"], "ok")
                self.assertIn("HELPER-OK 2.0", row["detail"])
                self.assertNotIn(str(cwd_dir).casefold(), row["detail"].casefold())
            else:
                wrapper = trusted_dir / "claude"
                wrapper.write_text("#!/bin/sh\npwd\n", encoding="ascii")
                wrapper.chmod(0o700)
                with mock.patch.dict(os.environ, {"PATH": str(trusted_dir)}), contextlib.chdir(str(cwd_dir)):
                    row = doctor._version("claude_code", str(wrapper))
                self.assertEqual(row["state"], "ok")
                self.assertNotEqual(os.path.realpath(row["detail"]), os.path.realpath(str(cwd_dir)))


class DotfileCaseAndAdsBoundaryTests(unittest.TestCase):
    def test_import_blocks_case_folded_ads_and_trailing_dot_claude_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            if os.name == "nt":
                for name in (".CLAUDE.JSON", ".Claude.Json", ".claude.json::$DATA",
                             ".claude.json:stream", ".claude.json.", ".claude.json "):
                    with self.subTest(name=name):
                        self.assertTrue(setup_import._blocked(os.path.join(tmp, name), tmp, set()))
            else:
                with mock.patch.object(sys, "platform", "darwin"):
                    for name in (".CLAUDE.JSON", ".Claude.Json"):
                        with self.subTest(platform="darwin", name=name):
                            self.assertTrue(setup_import._blocked(os.path.join(tmp, name), tmp, set()))
                with mock.patch.object(setup_import.os, "name", "nt"):
                    for name in (".CLAUDE.JSON", ".claude.json::$DATA", ".claude.json:stream", ".claude.json."):
                        with self.subTest(platform="nt", name=name):
                            self.assertTrue(setup_import._blocked(os.path.join(tmp, name), tmp, set()))

    def test_import_command_ignores_sealed_claude_json_and_reads_no_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sealed = pathlib.Path(tmp) / ".claude.json"
            sealed.write_text('{"oauthAccount": {"token": "secret-token"}}\n', encoding="utf-8")
            buf = io.StringIO()
            rc = setup_import.command(buf, source="claude", dry_run=True, environ={"HOME": tmp})
            self.assertEqual(rc, 0)
            payload = buf.getvalue()
            self.assertNotIn("secret-token", payload)
            answer = json.loads(payload)
            self.assertEqual(answer["from"], "claude")
            self.assertFalse(answer["wrote"])

    def test_open_guard_nested_folds_deny_side_while_inside_real_stays_case_exact(self) -> None:
        if os.name == "nt" and os.sep == "\\":
            self.assertTrue(open_guard._nested(r"C:\Home\Secret\auth.json", r"c:\home\secret"))
            self.assertTrue(open_guard._nested(r"C:\Home\Secret\auth.json::$DATA", r"c:\home\secret"))
            self.assertTrue(open_guard._nested(r"C:\Home\Secret.:stream", r"c:\home\secret"))
            self.assertFalse(open_guard._nested(r"C:\Home\SecretOther\auth.json", r"c:\home\secret"))
        else:
            with mock.patch.object(sys, "platform", "darwin"):
                self.assertTrue(open_guard._nested("/Opt/Home/Secret/auth.json", "/opt/home/secret"))
                self.assertFalse(open_guard._nested("/Opt/Home/SecretOther/auth.json", "/opt/home/secret"))
        with tempfile.TemporaryDirectory() as tmp:
            for root_name, sibling_name in (("Ma\u00dfe", "Masse"), ("\u212aroot", "kroot")):
                root_dir = pathlib.Path(tmp) / root_name
                sibling_dir = pathlib.Path(tmp) / sibling_name
                with self.subTest(root=root_name, sibling=sibling_name):
                    root_dir.mkdir()
                    if sibling_dir.exists():
                        self.skipTest("this file system folds both names into one entry")
                    sibling_dir.mkdir()
                    self.assertFalse(os.path.samefile(root_dir, sibling_dir))
                    outside = sibling_dir / "a.json"
                    outside.write_text("{}", encoding="ascii")
                    self.assertFalse(open_guard._inside_real(os.path.realpath(str(outside)), str(root_dir)))
                    self.assertFalse(open_guard.inside_root(str(outside), str(root_dir)))
            mixed = pathlib.Path(tmp) / "MixedProj"
            mixed.mkdir()
            inside = mixed / "a.json"
            inside.write_text("{}", encoding="ascii")
            if os.name == "nt" and os.sep == "\\":
                self.assertTrue(open_guard.inside_root(
                    os.path.join(tmp, "mixedproj", "a.json"), os.path.join(tmp, "MIXEDPROJ")
                ))
            else:
                self.assertTrue(open_guard.inside_root(str(inside), str(mixed)))

    def test_deny_blocks_absent_and_case_folded_dotfiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            candidates = [
                os.path.join(tmp, ".claude", ".credentials.json"),
                os.path.join(tmp, ".hermes", "new-config.yaml"),
                os.path.join(tmp, ".pi", "agent", "auth.json"),
                os.path.join(tmp, ".config", "opencode", "settings.json"),
            ]
            for path in candidates:
                with self.subTest(path=path):
                    self.assertTrue(deny.is_denied(path, tmp))
            if os.name == "nt" or sys.platform == "darwin":
                folded = [
                    os.path.join(tmp, ".CLAUDE", ".CREDENTIALS.JSON"),
                    os.path.join(tmp, ".HERMES", "New.yaml"),
                    os.path.join(tmp, ".PI", "Agent", "Auth.json"),
                ]
                for path in folded:
                    with self.subTest(folded=path):
                        self.assertTrue(deny.is_denied(path, tmp))


if __name__ == "__main__":
    unittest.main()
