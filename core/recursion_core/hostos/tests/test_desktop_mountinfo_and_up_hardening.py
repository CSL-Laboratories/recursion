"""Hardening regressions for host desktop backends, Win32 input, mountinfo, and setup up."""

from __future__ import annotations

import io
import json
import os
import posixpath
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon_install import mountinfo
from recursion_core.hostos import _desktop_win32 as desktop_win32
from recursion_core.hostos._computer_use_host import HostDesktopBackend, _minimal_desktop_env
from recursion_core.hostos.computer_use import MAX_CLICKS, ComputerUseError
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.setup import up


def _healthy_report(*, extra: list[dict] | None = None) -> dict:
    checks = [
        {"id": "platform.linux", "state": "ok"},
        {"id": "daemon.unit", "state": "ok"},
        {"id": "daemon.socket", "state": "fail"},
    ]
    if extra:
        checks.extend(extra)
    return {"checks": checks}


class _FakeWin32Api:
    def __init__(self, *, size=(1280, 720), screen_err=None, mouse_side_effect=None, cursor_side_effect=None):
        self._size = size
        self._screen_err = screen_err
        self._mouse_side_effect = mouse_side_effect
        self._cursor_side_effect = cursor_side_effect
        self.mouse_calls: list[list[tuple[int, int]]] = []
        self.keyboard_calls: list[list[tuple[int, int, int]]] = []
        self.cursor_calls: list[tuple[int, int]] = []

    def is_interactive_station(self) -> bool:
        return True

    def screen_size(self) -> tuple[int, int]:
        if self._screen_err is not None:
            raise self._screen_err
        return self._size

    def set_cursor_pos(self, x: int, y: int) -> bool:
        self.cursor_calls.append((x, y))
        return self._cursor_side_effect(x, y) if self._cursor_side_effect is not None else True

    def send_mouse(self, events: list[tuple[int, int]]) -> int:
        self.mouse_calls.append(list(events))
        return self._mouse_side_effect(events, len(self.mouse_calls)) if self._mouse_side_effect is not None else len(events)

    def send_keyboard(self, events: list[tuple[int, int, int]]) -> int:
        self.keyboard_calls.append(list(events))
        return len(events)


class HostDesktopHardeningTests(unittest.TestCase):
    def test_run_pinned_scrubs_secrets_and_preserves_display_env(self) -> None:
        backend = HostDesktopBackend(timeout_s=5.0)
        probe = "import json, os; print(json.dumps(dict(os.environ)))"
        injected = {
            "LD_PRELOAD": "/tmp/evil.so",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
            "PYTHONPATH": "/tmp/evil-py",
            "REC_TEST_SECRET": "top-secret-token",
            "DISPLAY": ":99",
            "XAUTHORITY": "/run/user/1000/xauth",
            "WAYLAND_DISPLAY": "wayland-1",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "PATH": os.pathsep.join(["/tmp/untrusted-bin", os.environ.get("PATH", "")]),
        }
        with mock.patch.dict(os.environ, injected, clear=False):
            raw = backend._run_pinned([sys.executable, "-c", probe], max_bytes=65536)
            with mock.patch.object(os, "name", "posix"):
                posix_env = _minimal_desktop_env()
        child_env = json.loads(raw.decode("utf-8"))
        for key in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "PYTHONPATH", "REC_TEST_SECRET"):
            self.assertNotIn(key, child_env)
            self.assertNotIn(key, posix_env)
        self.assertNotIn("/tmp/untrusted-bin", child_env.get("PATH", ""))
        for keep in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR"):
            self.assertEqual(posix_env.get(keep), injected[keep])

    @unittest.skipUnless(os.name == "nt", "Windows NTFS junction and UNC regression")
    def test_resolve_binary_rejects_windows_junction_and_unc_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cu-junc-") as td:
            real_dir = os.path.join(td, "real_bin")
            os.mkdir(real_dir)
            sub_dir = os.path.join(real_dir, "nested")
            os.mkdir(sub_dir)
            for folder in (real_dir, sub_dir):
                Path(folder, "tool.exe").write_bytes(b"stub")
            if is_native_win32() and shutil.which("cmd") is not None:
                junc_dir = os.path.join(td, "junc_bin")
                subprocess.check_call(
                    ["cmd", "/c", "mklink", "/J", junc_dir, real_dir],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                self.assertIsNone(HostDesktopBackend(trusted_bin_dirs=(junc_dir,))._resolve_binary("tool.exe"))
                self.assertIsNone(HostDesktopBackend(trusted_bin_dirs=(os.path.join(junc_dir, "nested"),))._resolve_binary("tool.exe"))
            elif not is_native_win32():
                sym_dir = os.path.join(td, "sym_bin")
                os.symlink(real_dir, sym_dir)
                self.assertIsNone(HostDesktopBackend(trusted_bin_dirs=(sym_dir,))._resolve_binary("tool.exe"))
            self.assertEqual(HostDesktopBackend(trusted_bin_dirs=(real_dir,))._resolve_binary("tool.exe"),
                             os.path.join(real_dir, "tool.exe"))
            reparse_st = types.SimpleNamespace(
                st_mode=stat.S_IFREG | 0o755,
                st_file_attributes=getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400),
            )
            with mock.patch("os.lstat", return_value=reparse_st):
                self.assertIsNone(HostDesktopBackend(trusted_bin_dirs=(real_dir,))._resolve_binary("tool.exe"))
        for unc in (r"\\server\share\bin", "//server/share/bin"):
            with (
                self.subTest(unc=unc),
                mock.patch("os.stat", return_value=types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)),
                mock.patch("os.lstat", return_value=types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755)),
            ):
                self.assertIsNone(HostDesktopBackend(trusted_bin_dirs=(unc,))._resolve_binary("tool.exe"))

    def _run_case(self, backend, label, file_st, expected):
        dir_ok = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        with (
            self.subTest(case=label),
            mock.patch.object(os, "name", "posix"),
            mock.patch.object(os, "geteuid", return_value=1000, create=True),
            mock.patch("os.path.realpath", side_effect=lambda p: p),
            mock.patch("os.path.commonpath", return_value="/trusted"),
            mock.patch("os.access", return_value=True),
            mock.patch("os.lstat", side_effect=lambda p: dir_ok if p == "/trusted" else file_st),
            mock.patch("os.stat", side_effect=lambda p: dir_ok if p == "/trusted" else file_st),
        ):
            self.assertEqual(backend._resolve_binary("xdotool"), expected)

    def test_resolve_binary_rejects_posix_group_writable_and_foreign_owner(self) -> None:
        if os.name == "posix":
            with tempfile.TemporaryDirectory(prefix="cu-posix-") as td:
                os.chmod(td, 0o755)
                tool = os.path.join(td, "xdotool")
                Path(tool).write_bytes(b"#!/bin/sh\nexit 0\n")
                os.chmod(tool, 0o755)
                backend = HostDesktopBackend(trusted_bin_dirs=(td,))
                self.assertEqual(backend._resolve_binary("xdotool"), tool)
                os.chmod(tool, 0o775)
                self.assertIsNone(backend._resolve_binary("xdotool"))
                os.chmod(tool, 0o755)
                os.chmod(td, 0o775)
                self.assertIsNone(backend._resolve_binary("xdotool"))
                os.chmod(td, 0o755)
                real_stat, foreign_uid = os.stat, os.geteuid() + 10000
                def _foreign(path, *a, **kw):
                    st = real_stat(path, *a, **kw)
                    return types.SimpleNamespace(st_mode=st.st_mode, st_uid=foreign_uid) if os.fspath(path) == tool else st
                with mock.patch("os.stat", side_effect=_foreign):
                    self.assertIsNone(backend._resolve_binary("xdotool"))
            return
        backend = HostDesktopBackend(trusted_bin_dirs=("/trusted",))
        self._run_case(backend, "group_writable", types.SimpleNamespace(st_mode=stat.S_IFREG | 0o775, st_uid=0), None)
        self._run_case(backend, "foreign_owner", types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=65534), None)
        self._run_case(backend, "root_0755", types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0),
                       os.path.join("/trusted", "xdotool"))

    def test_linux_screen_bounds_triggers_xdotool_probe_first(self) -> None:
        backend = HostDesktopBackend(platform="linux", native_desktop=True)
        with (
            mock.patch.dict(os.environ, {"DISPLAY": ":1"}, clear=False),
            mock.patch.object(backend, "_resolve_binary", return_value="/usr/bin/xdotool"),
            mock.patch.object(backend, "_run_pinned", return_value=b"2560 1440\n") as run_pinned,
        ):
            self.assertEqual(backend.screen_bounds(), (2560, 1440))
            self.assertEqual(backend.screen_bounds(), (2560, 1440))
        run_pinned.assert_called_once_with(["/usr/bin/xdotool", "getdisplaygeometry"], max_bytes=256)


class Win32DesktopHardeningTests(unittest.TestCase):
    def test_win32_display_available_catches_computer_use_error(self) -> None:
        api = _FakeWin32Api(screen_err=ComputerUseError("unavailable", "host_desktop_unavailable", "dpi failed"))
        self.assertFalse(desktop_win32.win32_display_available(api))

    def test_drag_compensates_on_down_exception_and_skips_on_clean_zero(self) -> None:
        up_event = [(desktop_win32._Win32NativeApi.MOUSEEVENTF_LEFTUP, 0)]
        for err_cls in (
            lambda: ComputerUseError("unavailable", "host_desktop_unavailable", "dpi restore failed"),
            lambda: KeyboardInterrupt(),
        ):
            with self.subTest(err=type(err_cls()).__name__):
                def _raise_first(_events, call_no, make_err=err_cls):
                    if call_no == 1:
                        raise make_err()
                    return len(_events)
                api_raise = _FakeWin32Api(mouse_side_effect=_raise_first)
                with self.assertRaises(type(err_cls())):
                    desktop_win32.win32_execute_input("drag", {"x": 10, "y": 20, "to_x": 50, "to_y": 60, "button": "left"}, api=api_raise)
                self.assertEqual(len(api_raise.mouse_calls), 2)
                self.assertEqual(api_raise.mouse_calls[1], up_event)

        api_block = _FakeWin32Api(mouse_side_effect=lambda _events, _n: 0)
        with self.assertRaises(ComputerUseError):
            desktop_win32.win32_execute_input("drag", {"x": 10, "y": 20, "to_x": 50, "to_y": 60, "button": "left"}, api=api_block)
        self.assertEqual(len(api_block.mouse_calls), 1)

        calls = {"cursor": 0}
        def _fail_second_cursor(_x, _y):
            calls["cursor"] += 1
            return calls["cursor"] == 1
        api_mid = _FakeWin32Api(cursor_side_effect=_fail_second_cursor)
        with self.assertRaises(ComputerUseError):
            desktop_win32.win32_execute_input("drag", {"x": 10, "y": 20, "to_x": 50, "to_y": 60, "button": "left"}, api=api_mid)
        self.assertEqual(api_mid.mouse_calls[1], up_event)

    def test_win32_execute_input_validates_clicks_modifiers_text_and_missing_args(self) -> None:
        api = _FakeWin32Api()
        cases = (
            ("click", {"x": 10, "y": 20, "button": "left", "clicks": MAX_CLICKS + 1}, "invalid_argument"),
            ("click", {"x": 10, "y": 20, "button": "left", "clicks": 100000}, "invalid_argument"),
            ("key_press", {"key": "c", "modifiers": ["a"]}, "disallowed_modifier"),
            ("key_press", {"key": "c", "modifiers": ["delete"]}, "disallowed_modifier"),
            ("key_press", {"key": "c", "modifiers": ["ctrl", "ctrl"]}, "invalid_argument"),
            ("key_press", {"key": "c", "modifiers": ["meta", "cmd"]}, "invalid_argument"),
            ("key_press", {"key": "ctrl", "modifiers": []}, "disallowed_key"),
            ("type_text", {"text": "abc\x00def"}, "control_char_refused"),
            ("type_text", {"text": "esc\x1b[31m"}, "control_char_refused"),
            ("type_text", {"text": "bidi\u202etest"}, "control_char_refused"),
            ("move", {"x": 10}, "invalid_argument"),
            ("click", {"y": 10, "button": "left", "clicks": 1}, "invalid_argument"),
            ("drag", {"x": 1, "y": 2, "to_x": 3, "button": "left"}, "invalid_argument"),
            ("scroll", {"dx": 0, "dy": 120, "x": 10}, "invalid_argument"),
        )
        for action, args, expected_reason in cases:
            with self.subTest(action=action, args=args):
                with self.assertRaises(ComputerUseError) as caught:
                    desktop_win32.win32_execute_input(action, args, api=api)
                self.assertEqual((caught.exception.code, caught.exception.reason), ("request_invalid", expected_reason))
        self.assertEqual((api.mouse_calls, api.keyboard_calls), ([], []))


class MountinfoHardeningTests(unittest.TestCase):
    def test_read_mountinfo_enforces_size_cap_without_truncation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mi-cap-") as td:
            path = Path(td) / "mountinfo"
            payload = b"29 1 8:1 / / rw - ext4 /dev/sda1 rw\n" * 8
            path.write_bytes(payload)
            self.assertEqual(mountinfo.read_mountinfo(path, max_bytes=len(payload)), payload)
            with self.assertRaises(OSError):
                mountinfo.read_mountinfo(path, max_bytes=len(payload) - 1)
            for bad in (0, -1, True, "10"):
                with self.subTest(max_bytes=bad), self.assertRaises(ValueError):
                    mountinfo.read_mountinfo(path, max_bytes=bad)

    def test_read_mountinfo_rejects_non_regular_and_link_targets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mi-kind-") as td:
            with self.assertRaises(OSError):
                mountinfo.read_mountinfo(td)
            real_file = Path(td) / "real"
            real_file.write_bytes(b"29 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
            if os.name == "posix":
                link = Path(td) / "link"
                os.symlink(real_file, link)
                with self.assertRaises(OSError):
                    mountinfo.read_mountinfo(link)
                fifo = Path(td) / "pipe"
                os.mkfifo(fifo)
                with self.assertRaises(OSError):
                    mountinfo.read_mountinfo(fifo)
            elif os.name == "nt":
                reparse_st = types.SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o644,
                    st_file_attributes=getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400),
                )
                with mock.patch("os.lstat", return_value=reparse_st), self.assertRaises(OSError):
                    mountinfo.read_mountinfo(real_file)
                fifo_st = types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600)
                with mock.patch("os.fstat", return_value=fifo_st), self.assertRaises(OSError):
                    mountinfo.read_mountinfo(real_file)

    def test_read_mountinfo_win32_isjunction_handles_stub_lstat_without_reparse_tag(self) -> None:
        mount_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
        reparse_bit = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

        def _py312_isjunction(path: object) -> bool:
            return bool(os.lstat(path).st_reparse_tag == mount_tag)

        with tempfile.TemporaryDirectory(prefix="mi-ntstub-") as td:
            real_file = Path(td) / "real"
            payload = b"29 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
            real_file.write_bytes(payload)
            with (
                mock.patch.object(os, "name", "nt"),
                mock.patch.object(os.path, "isjunction", _py312_isjunction, create=True),
            ):
                reparse_only = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_file_attributes=reparse_bit)
                with mock.patch("os.lstat", return_value=reparse_only), self.assertRaises(OSError):
                    mountinfo.read_mountinfo(real_file)
                tag_only = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_reparse_tag=mount_tag)
                with mock.patch("os.lstat", return_value=tag_only), self.assertRaises(OSError):
                    mountinfo.read_mountinfo(real_file)
                plain_stub = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644)
                with mock.patch("os.lstat", return_value=plain_stub):
                    self.assertEqual(mountinfo.read_mountinfo(real_file), payload)

    def test_mount_lines_preserves_options_optional_source_and_super_options(self) -> None:
        raw = (
            b"30 29 0:26 / /sys/fs/cgroup ro,nosuid,nodev shared:4 master:2 - cgroup2 cgroup2 rw,nsdelegate\n"
            b"31 29 8:1 / /data rw - ext4 /dev/sda1 rw,errors=remount-ro\n"
        )
        rows = list(mountinfo.mount_lines(raw))
        self.assertEqual(len(rows), 2)
        self.assertEqual((rows[0].mount_options, rows[0].optional_fields, rows[0].mount_source, rows[0].super_options),
                         (b"ro,nosuid,nodev", (b"shared:4", b"master:2"), b"cgroup2", b"rw,nsdelegate"))
        self.assertEqual((rows[1].optional_fields, rows[1].mount_source, rows[1].super_options),
                         ((), b"/dev/sda1", b"rw,errors=remount-ro"))


class SetupUpHardeningTests(unittest.TestCase):
    @mock.patch.object(up.sys, "platform", "linux")
    def test_runner_false_and_malformed_reports_refuse(self) -> None:
        out = io.StringIO()
        code = up.command(out=out, runner=lambda _a: False, report=_healthy_report(),
                          socket_wait=lambda *_: True, environ={"XDG_RUNTIME_DIR": "/tmp"})
        self.assertEqual((code, json.loads(out.getvalue())["code"]), (up.EXIT_REFUSED, "systemctl_failed"))
        self.assertIsNone(up.blocking_fails({"checks": []}))
        self.assertIsNone(up.blocking_fails({"checks": [{"id": "", "state": "ok"}]}))
        self.assertIsNone(up.blocking_fails({"checks": [{"id": "daemon.unit", "state": "bogus"}]}))
        self.assertEqual(up.blocking_fails({"checks": [{"id": "daemon.unit", "state": "FAIL"}]}), ["daemon.unit"])
        for bad_report in ({"checks": []}, {"checks": [{"id": "daemon.unit", "state": "FAIL"}]}):
            calls, buf = [], io.StringIO()
            rc = up.command(out=buf, runner=lambda a: calls.append(a) or 0, report=bad_report,
                            socket_wait=lambda *_: True, environ={"XDG_RUNTIME_DIR": "/tmp"})
            self.assertEqual((rc, json.loads(buf.getvalue())["code"], calls), (up.EXIT_REFUSED, "doctor_failed", []))

    def test_systemctl_trusts_symlinked_and_nixos_chains_and_blocks_hijack(self) -> None:
        fake_done = types.SimpleNamespace(returncode=0)
        custom_env = {"XDG_RUNTIME_DIR": "/run/user/1000", "LD_PRELOAD": "/tmp/evil.so",
                      "REC_SECRET": "do-not-leak", "PATH": "/nonexistent-abs-dir"}
        with mock.patch.object(up.subprocess, "run", return_value=fake_done) as run_mock:
            self.assertEqual(up.run_systemctl(up.RELOAD, environ=custom_env), 0)
        passed_env = run_mock.call_args.kwargs["env"]
        self.assertNotIn("LD_PRELOAD", passed_env)
        self.assertNotIn("REC_SECRET", passed_env)

        root_dir = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        root_lnk = types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
        root_bin = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o555, st_uid=0)
        nix_store = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o1775, st_uid=0)
        nix_real = "/nix/store/abc-systemd/bin/systemctl"
        merged_real = "/usr/bin/systemctl"
        for label, entry_dir, cand, real_target, lstat_map, stat_map in (
            ("merged_usr_symlink", "/bin", "/bin/systemctl", merged_real,
             {"/bin": root_lnk, "/bin/systemctl": root_bin}, {}),
            ("nixos_store_chain", "/run/current-system/sw/bin", "/run/current-system/sw/bin/systemctl", nix_real,
             {"/run/current-system": root_lnk, "/run/current-system/sw": root_lnk,
              "/run/current-system/sw/bin/systemctl": root_lnk},
             {"/nix/store": nix_store}),
        ):
            with (
                self.subTest(case=label),
                mock.patch.object(os, "name", "posix"),
                mock.patch.object(os, "path", posixpath),
                mock.patch.object(posixpath, "realpath", side_effect=lambda p, rt=real_target, c=cand: rt if p == c else p),
                mock.patch.object(posixpath, "lexists", side_effect=lambda p, c=cand: p == c),
                mock.patch("os.access", return_value=True),
                mock.patch("os.lstat", side_effect=lambda p, lm=lstat_map, rt=real_target: lm.get(p, root_bin if p == rt else root_dir)),
                mock.patch("os.stat", side_effect=lambda p, sm=stat_map, c=cand, rt=real_target: sm.get(p, root_bin if p in (c, rt) else root_dir)),
            ):
                pinned_dir, resolved_exe = up._resolve_systemctl(entry_dir)
                self.assertEqual((pinned_dir, resolved_exe), (posixpath.dirname(real_target), real_target))

        user_dir = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=1000)
        user_bin = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=1000)
        with (
            mock.patch.object(os, "name", "posix"),
            mock.patch.object(os, "path", posixpath),
            mock.patch.object(posixpath, "realpath", side_effect=lambda p: p),
            mock.patch.object(posixpath, "lexists", side_effect=lambda p: p == "/home/u/bin/systemctl"),
            mock.patch("os.access", return_value=True),
            mock.patch("os.lstat", side_effect=lambda p: user_bin if p.endswith("systemctl") else user_dir),
            mock.patch("os.stat", side_effect=lambda p: user_bin if p.endswith("systemctl") else user_dir),
            mock.patch.object(up.subprocess, "run") as run_mock,
        ):
            with self.assertRaises(PermissionError):
                up.run_systemctl(up.RELOAD, environ={"PATH": os.pathsep.join(["/home/u/bin", "/usr/bin"])})
            run_mock.assert_not_called()

        if os.name == "posix":
            with tempfile.TemporaryDirectory(prefix="up-hijack-") as td:
                fake_bin = Path(td) / "systemctl"
                fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(fake_bin, 0o755)
                with mock.patch.object(up.subprocess, "run") as run_mock:
                    with self.assertRaises(PermissionError):
                        up.run_systemctl(up.RELOAD, environ={"PATH": os.pathsep.join([td, "/usr/bin", "/bin"])})
                    run_mock.assert_not_called()

    def test_socket_verification_and_high_uid_peercred_checks(self) -> None:
        fake_sock_mod = types.SimpleNamespace(SOL_SOCKET=1, SO_PEERCRED=17)
        for own_uid in (os.geteuid() if hasattr(os, "geteuid") else 1000, 0x80000001):
            good_sock, bad_sock = mock.Mock(), mock.Mock()
            good_sock.getsockopt.return_value = struct.pack("iII", 123, own_uid, own_uid)
            bad_sock.getsockopt.return_value = struct.pack("iII", 123, own_uid + 1, own_uid + 1)
            with mock.patch.object(os, "geteuid", return_value=own_uid, create=True):
                self.assertTrue(up._verify_peer_cred(fake_sock_mod, good_sock))
                self.assertFalse(up._verify_peer_cred(fake_sock_mod, bad_sock))

        uid = 1000
        dir_ok = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=uid)
        dir_wide = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=uid)
        sock_ok = types.SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600, st_uid=uid)
        sock_link = types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=uid)
        for pst, sst, expected in ((dir_ok, sock_ok, True), (dir_wide, sock_ok, False), (dir_ok, sock_link, False)):
            with mock.patch.object(os, "geteuid", return_value=uid, create=True), mock.patch("os.lstat", side_effect=[pst, sst]):
                self.assertEqual(up._verify_socket_path("/run/user/1000/recursion/control.sock"), expected)

        if sys.platform.startswith("linux"):
            with tempfile.TemporaryDirectory(prefix="up-peer-") as td:
                for name, mode, expected in (("wide", 0o755, False), ("priv", 0o700, True)):
                    d = os.path.join(td, name)
                    os.mkdir(d, mode)
                    os.chmod(d, mode)
                    sock_p = os.path.join(d, "control.sock")
                    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    self.addCleanup(srv.close)
                    srv.bind(sock_p)
                    srv.listen(1)
                    self.assertEqual(up._try_connect(socket, sock_p, 0.2), expected)

    @mock.patch.object(up.sys, "platform", "linux")
    def test_unconfirmed_rollback_is_opt_in_and_handles_failures(self) -> None:
        calls, out = [], io.StringIO()
        code = up.command(out=out, runner=lambda a: calls.append(list(a)) or 0, report=_healthy_report(),
                          socket_wait=lambda *_: False, environ={"XDG_RUNTIME_DIR": "/tmp"})
        ans = json.loads(out.getvalue())
        self.assertEqual((code, ans["code"], calls), (up.EXIT_REFUSED, "unconfirmed", [list(up.RELOAD), list(up.ENABLE)]))
        self.assertNotIn("rollback", ans)

        opt_calls, out2 = [], io.StringIO()
        code2 = up.command(out=out2, runner=lambda a: opt_calls.append(list(a)) or 0, report=_healthy_report(),
                           socket_wait=lambda *_: False, environ={"XDG_RUNTIME_DIR": "/tmp"},
                           rollback_on_unconfirmed=True)
        ans2 = json.loads(out2.getvalue())
        self.assertEqual((code2, ans2["code"], ans2["rollback"]), (up.EXIT_REFUSED, "unconfirmed", "ok"))
        self.assertEqual(opt_calls, [list(up.RELOAD), list(up.ENABLE), list(up.DISABLE)])

        def _boom_on_disable(args):
            if list(args) == list(up.DISABLE):
                raise RuntimeError("injected rollback failure")
            return 0
        out3 = io.StringIO()
        code3 = up.command(out=out3, runner=_boom_on_disable, report=_healthy_report(),
                           socket_wait=lambda *_: False, environ={"XDG_RUNTIME_DIR": "/tmp"},
                           rollback_on_unconfirmed=True)
        ans3 = json.loads(out3.getvalue())
        self.assertEqual((code3, ans3["code"], ans3["rollback"]), (up.EXIT_REFUSED, "unconfirmed", "failed"))

        sock_calls, out4 = [], io.StringIO()
        with mock.patch.object(up, "socket_path", side_effect=OSError("bad runtime dir")):
            code4 = up.command(out=out4, runner=lambda a: sock_calls.append(list(a)) or 0, report=_healthy_report(),
                               rollback_on_unconfirmed=True)
        ans4 = json.loads(out4.getvalue())
        self.assertEqual((code4, ans4["code"], ans4["rollback"]), (up.EXIT_REFUSED, "unconfirmed", "ok"))
        self.assertEqual(sock_calls, [list(up.RELOAD), list(up.ENABLE), list(up.DISABLE)])


if __name__ == "__main__":
    unittest.main()
