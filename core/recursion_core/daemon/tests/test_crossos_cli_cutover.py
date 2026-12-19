"""Tests for Stage-2 GV-9d-2 cross-OS CLI and Control MCP default cutover."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import _entrypoints as entry
from recursion_core.control.mcp import __main__ as mcp_main
from recursion_core.control.mcp import _local_client
from recursion_core.control.mcp import socket_check
from recursion_core.control.mcp.socket_check import SocketCheckFailed
from recursion_core.daemon import _crossos_cli as cli_mod
from recursion_core.daemon import _local_endpoint as ep_mod
from recursion_core.daemon.crossos_runtime import DOCTOR_SCHEMA, compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

_CORE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(entry.__file__)))
_NATIVE_WIN32 = ep_mod.is_native_win32()
_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and events_db.fcntl is not None
_HAS_REAL_OS_LOCK = _NATIVE_WIN32 or _POSIX_HOST
_LOCK_SKIP_REASON = "requires native Win32 or POSIX OS lock backend"


def _run_entry(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = entry.main(argv)
    return code, out.getvalue(), err.getvalue()


def _mcp_call(argv: list[str], environ: dict[str, str], requests: list[dict]) -> tuple[int, list[dict], list[dict]]:
    stdin = io.BytesIO("".join(json.dumps(r) + "\n" for r in requests).encode("utf-8"))
    stdout, stderr = io.BytesIO(), io.StringIO()
    rc = mcp_main.main(argv, environ=environ, stdin=stdin, stdout=stdout, stderr=stderr)
    replies = [json.loads(line) for line in stdout.getvalue().decode("utf-8").splitlines() if line.strip()]
    events = [json.loads(line) for line in stderr.getvalue().splitlines() if line.strip()]
    return rc, replies, events


def _standard_mcp_requests() -> list[dict]:
    return [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "cutover-test", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "recursion_run_list", "arguments": {"limit": 5}}},
    ]


class _UntouchableStream(io.RawIOBase):
    def readable(self) -> bool: return True
    def writable(self) -> bool: return True
    def readinto(self, _buf) -> int: raise AssertionError("stdin was read")
    def readline(self, _size: int = -1) -> bytes: raise AssertionError("stdin was read")
    def write(self, _data) -> int: raise AssertionError("stdout was written")


class TestOffLinuxCliCutover(unittest.TestCase):
    def test_doctor_and_human_doctor_dispatch_crossos_off_linux(self) -> None:
        import recursion_core.setup.doctor as linux_doctor

        with (
            mock.patch.object(entry, "_linux", return_value=False),
            mock.patch.object(linux_doctor, "run", side_effect=AssertionError("Linux doctor ran")),
        ):
            rc_json, out_json, err_json = _run_entry(["doctor", "--json"])
            rc_txt, out_txt, err_txt = _run_entry(["doctor"])
            rc_hum, out_hum, err_hum = _run_entry(["--human", "doctor"])
            rc_hum_json, out_hum_json, err_hum_json = _run_entry(["--human", "doctor", "--json"])
            rc_help, out_help, err_help = _run_entry(["doctor", "--help"])
            rc_bad, out_bad, err_bad = _run_entry(["doctor", "--no-such-flag"])

        self.assertEqual(err_json, "")
        report = json.loads(out_json)
        self.assertEqual(report["schema"], DOCTOR_SCHEMA)
        self.assertEqual(rc_json, 0 if report["ok"] else 1)

        self.assertEqual((rc_txt, err_txt), (rc_json, ""))
        self.assertIn("platform.host:", out_txt)
        self.assertIn("transport.local_control:", out_txt)

        self.assertEqual((rc_hum, err_hum), (rc_json, ""))
        self.assertIn("platform.host:", out_hum)
        self.assertTrue(out_hum.isascii())

        self.assertEqual((rc_hum_json, err_hum_json), (rc_json, ""))
        self.assertFalse(out_hum_json.lstrip().startswith("{"), out_hum_json)
        self.assertIn("platform.host:", out_hum_json)

        self.assertEqual((rc_help, err_help), (0, ""))
        self.assertTrue(out_help.startswith("usage: recursiond doctor"), out_help)
        self.assertIn("--state-dir", out_help)
        self.assertIn("--runtime-dir", out_help)

        self.assertEqual((rc_bad, out_bad), (2, ""))
        self.assertIn("usage error:", err_bad)

    def test_serve_help_bad_flags_and_dispatch_off_linux(self) -> None:
        with (
            mock.patch.object(entry, "_linux", return_value=False),
            mock.patch("os.execv", side_effect=AssertionError("execv ran")),
        ):
            for flag in ("--help", "-h"):
                rc, out, err = _run_entry(["serve", flag])
                self.assertEqual((rc, err), (0, ""))
                self.assertTrue(out.startswith("usage: recursiond serve"), out)
                self.assertIn("on Linux", out)
                self.assertIn("Windows and macOS", out)

            for bad_argv in (["serve", "--help", "x"], ["serve", "-h", "x"], ["serve", "--bogus-flag"]):
                with self.subTest(argv=bad_argv):
                    rc, out, err = _run_entry(bad_argv)
                    self.assertEqual((rc, out), (2, ""))
                    self.assertIn("usage error:", err)

            rc_h, out_h, err_h = _run_entry(["--human", "serve"])
            self.assertEqual((rc_h, out_h), (2, ""))
            self.assertIn("--human does not apply to serve", err_h)

            with mock.patch.object(entry, "_local_serve", return_value=0) as local_serve:
                rc_s, _, _ = _run_entry(["serve", "--once", "--transport", "auto"])
            self.assertEqual(rc_s, 0)
            local_serve.assert_called_once_with(["--once", "--transport", "auto"], prog="recursiond serve")

    def test_systemd_and_posix_only_commands_still_refuse_off_linux(self) -> None:
        with mock.patch.object(entry, "_linux", return_value=False):
            for argv in (
                ["install"], ["upgrade"], ["uninstall"], ["provision"], ["up"],
                ["observe"], ["import", "--from", "codex", "--dry-run"],
                ["tui"], ["config-view"], ["explain", "platform_unsupported"],
            ):
                with self.subTest(argv=argv):
                    rc, out, err = _run_entry(argv)
                    self.assertEqual((rc, err), (1, ""))
                    self.assertEqual(json.loads(out)["code"], "platform_unsupported")

    def test_linux_doctor_and_serve_paths_stay_unchanged(self) -> None:
        fake_report = {
            "generated_at": "2026-12-19T00:00:00.000Z",
            "checks": [{"id": "platform.linux", "subject": None, "state": "ok", "detail": "ok", "fix": None}],
        }
        with (
            mock.patch.object(entry, "_linux", return_value=True),
            mock.patch("recursion_core.setup.doctor.run", return_value=fake_report) as linux_run,
            mock.patch.object(entry, "_local_doctor", side_effect=AssertionError("local_doctor ran on Linux")),
            mock.patch.object(entry, "_local_serve", side_effect=AssertionError("local_serve ran on Linux")),
            mock.patch.object(entry, "_daemon_build", return_value=True),
            mock.patch("os.execv") as execv,
        ):
            rc_doc, out_doc, err_doc = _run_entry(["doctor", "--json"])
            self.assertEqual((rc_doc, err_doc), (0, ""))
            self.assertEqual(json.loads(out_doc)["checks"][0]["id"], "platform.linux")
            linux_run.assert_called_once()

            entry.main(["serve", "--gui-port", "8765"])
            execv.assert_called_once_with(
                sys.executable,
                [sys.executable, "-X", "gil=0", "-m", "recursion_core.daemon", "--gui-port", "8765"],
            )


class TestDefaultEndpointResolutionAndHermeticity(unittest.TestCase):
    def test_windows_priority_and_cli_dir_agreement(self) -> None:
        win_sys = types.SimpleNamespace(platform="win32")
        with (
            mock.patch.object(os, "name", "nt"),
            mock.patch.object(_local_client, "sys", win_sys),
            mock.patch.object(cli_mod, "sys", win_sys),
        ):
            la = r"C:\Users\alice\AppData\Local"
            rt = r"C:\Users\alice\CustomRuntime"
            sock = r"C:\Users\alice\CustomSock\control.endpoint.json"
            ep = r"C:\Users\alice\Explicit\control.endpoint.json"

            # Priority 1: RECURSION_LOCAL_ENDPOINT
            self.assertEqual(
                _local_client.default_local_endpoint({
                    "RECURSION_LOCAL_ENDPOINT": ep,
                    "RECURSION_CONTROL_SOCKET": sock,
                    "RECURSION_RUNTIME_DIR": rt,
                    "LOCALAPPDATA": la,
                }),
                ep,
            )
            # Priority 2: RECURSION_CONTROL_SOCKET
            self.assertEqual(
                _local_client.default_local_endpoint({
                    "RECURSION_CONTROL_SOCKET": sock,
                    "RECURSION_RUNTIME_DIR": rt,
                    "LOCALAPPDATA": la,
                }),
                sock,
            )
            # Priority 3: RECURSION_RUNTIME_DIR matches default_local_dirs
            _, cli_rt = cli_mod.default_local_dirs({"RECURSION_RUNTIME_DIR": rt, "LOCALAPPDATA": la})
            self.assertEqual(
                _local_client.default_local_endpoint({"RECURSION_RUNTIME_DIR": rt, "LOCALAPPDATA": la}),
                r"C:\Users\alice\CustomRuntime\control.endpoint.json",
            )
            self.assertEqual(cli_rt, rt)
            # Priority 4: LOCALAPPDATA matches default_local_dirs
            _, cli_def_rt = cli_mod.default_local_dirs({"LOCALAPPDATA": la})
            resolved = _local_client.default_local_endpoint({"LOCALAPPDATA": la})
            self.assertEqual(resolved, r"C:\Users\alice\AppData\Local\Recursion\runtime\control.endpoint.json")
            self.assertTrue(resolved.startswith(cli_def_rt.replace("/", "\\")))

            # Strict environ={} hermeticity even when host os.environ is populated!
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": la, "RECURSION_LOCAL_ENDPOINT": ep}):
                self.assertIsNone(_local_client.default_local_endpoint({}))
                with self.assertRaises(SocketCheckFailed) as caught:
                    _local_client.check_local({})
                self.assertEqual(caught.exception.reason, "endpoint_unavailable")

            # Missing, empty, relative, drive-relative, UNC, traversal, control/surrogate, and relative RUNTIME_DIR fail closed.
            bad_win_envs = [
                {"LOCALAPPDATA": ""},
                {"LOCALAPPDATA": "   "},
                {"LOCALAPPDATA": r"relative\local"},
                {"LOCALAPPDATA": r"C:drive_rel"},
                {"LOCALAPPDATA": r"\\server\share\local"},
                {"LOCALAPPDATA": "\\\\?\\UNC\\server\\share\\local"},
                {"LOCALAPPDATA": r"C:\Users\alice\..\bob"},
                {"LOCALAPPDATA": "C:\\Users\\alice\nbad"},
                {"LOCALAPPDATA": "C:\\Users\\alice\ud800bad"},
                {"RECURSION_RUNTIME_DIR": r"relative\rt", "LOCALAPPDATA": la},
            ]
            if os.path.__name__ == "ntpath":
                bad_win_envs.append({"LOCALAPPDATA": r"\drive_rel_root"})
            for bad_env in bad_win_envs:
                with self.subTest(bad_env=bad_env):
                    self.assertIsNone(_local_client.default_local_endpoint(bad_env))
                    with self.assertRaises(SocketCheckFailed) as caught:
                        _local_client.check_local(bad_env)
                    self.assertEqual(caught.exception.reason, "endpoint_unavailable")

            # Explicit relative endpoint -> endpoint_path_not_absolute; UNC / extended UNC -> remote_bind_refused.
            with self.assertRaises(SocketCheckFailed) as rel_exc:
                _local_client.check_local({"RECURSION_LOCAL_ENDPOINT": r"relative\control.endpoint.json"})
            self.assertEqual(rel_exc.exception.reason, "endpoint_path_not_absolute")
            for bad_unc in (r"\\server\share\control.endpoint.json", "\\\\?\\UNC\\server\\share\\control.endpoint.json"):
                with self.assertRaises(SocketCheckFailed) as unc_exc:
                    _local_client.check_local({"RECURSION_LOCAL_ENDPOINT": bad_unc})
                self.assertEqual(unc_exc.exception.reason, "remote_bind_refused")

    def test_darwin_priority_hermeticity_and_cli_dir_agreement(self) -> None:
        darwin_sys = types.SimpleNamespace(platform="darwin")
        with (
            mock.patch.object(os, "name", "posix"),
            mock.patch.object(_local_client, "sys", darwin_sys),
            mock.patch.object(cli_mod, "sys", darwin_sys),
        ):
            home = "/Users/alice"
            xdg = "/tmp/xdg-rt"
            rt = "/tmp/custom-rt"
            sock = "/tmp/explicit/control.sock"
            ep = "/tmp/ep/control.sock"

            self.assertEqual(
                _local_client.default_local_endpoint({
                    "RECURSION_LOCAL_ENDPOINT": ep,
                    "RECURSION_CONTROL_SOCKET": sock,
                    "RECURSION_RUNTIME_DIR": rt,
                    "XDG_RUNTIME_DIR": xdg,
                    "HOME": home,
                }),
                ep,
            )
            self.assertEqual(
                _local_client.default_local_endpoint({
                    "RECURSION_CONTROL_SOCKET": sock,
                    "XDG_RUNTIME_DIR": xdg,
                    "HOME": home,
                }),
                sock,
            )
            self.assertEqual(
                _local_client.default_local_endpoint({"RECURSION_RUNTIME_DIR": rt, "XDG_RUNTIME_DIR": xdg, "HOME": home}),
                "/tmp/custom-rt/control.sock",
            )
            _, cli_xdg_rt = cli_mod.default_local_dirs({"XDG_RUNTIME_DIR": xdg, "HOME": home})
            self.assertEqual(
                _local_client.default_local_endpoint({"XDG_RUNTIME_DIR": xdg, "HOME": home}),
                f"{cli_xdg_rt}/control.sock",
            )
            _, cli_home_rt = cli_mod.default_local_dirs({"HOME": home})
            self.assertEqual(
                _local_client.default_local_endpoint({"HOME": home}),
                f"{cli_home_rt}/control.sock",
            )
            self.assertEqual(
                cli_home_rt,
                "/Users/alice/Library/Application Support/Recursion/runtime",
            )

            # Strict environ={} hermeticity and relative-path refusal on macOS (never falls back!).
            with mock.patch.dict(os.environ, {"HOME": home, "XDG_RUNTIME_DIR": xdg}):
                self.assertIsNone(_local_client.default_local_endpoint({}))
                err = io.StringIO()
                with mock.patch.object(mcp_main, "sys", darwin_sys):
                    rc = mcp_main.main([], environ={}, stdin=_UntouchableStream(), stdout=_UntouchableStream(), stderr=err)
                self.assertEqual(rc, 1)
                self.assertEqual(json.loads(err.getvalue().strip())["reason"], "endpoint_unavailable")

            for bad_env in (
                {"HOME": ""},
                {"HOME": "relative/home"},
                {"HOME": r"C:\Users\alice"},
                {"HOME": "/Users/alice\nbad"},
                {"HOME": "/Users/alice\ud800bad"},
                {"XDG_RUNTIME_DIR": "relative/rt", "HOME": home},
                {"RECURSION_RUNTIME_DIR": "relative/rt", "XDG_RUNTIME_DIR": xdg, "HOME": home},
            ):
                with self.subTest(bad_env=bad_env):
                    self.assertIsNone(_local_client.default_local_endpoint(bad_env))
                    with self.assertRaises(SocketCheckFailed) as caught:
                        _local_client.check_local(bad_env)
                    self.assertEqual(caught.exception.reason, "endpoint_unavailable")

    def test_linux_without_local_endpoint_env_keeps_socket_check(self) -> None:
        linux_sys = types.SimpleNamespace(platform="linux")
        with (
            mock.patch.object(os, "name", "posix"),
            mock.patch.object(_local_client, "sys", linux_sys),
            mock.patch.object(mcp_main, "sys", linux_sys),
            mock.patch.object(
                socket_check, "locate", side_effect=SocketCheckFailed("socket_dir_missing", "/run/x"),
            ) as locate_mock,
            mock.patch.object(_local_client, "check_local", side_effect=AssertionError("check_local ran on Linux")),
        ):
            self.assertIsNone(_local_client.default_local_endpoint({"HOME": "/home/alice"}))
            err = io.StringIO()
            rc = mcp_main.main(
                [],
                environ={"XDG_RUNTIME_DIR": "/run/x"},
                stdin=_UntouchableStream(),
                stdout=_UntouchableStream(),
                stderr=err,
            )
        self.assertEqual(rc, 1)
        locate_mock.assert_called_once_with({"XDG_RUNTIME_DIR": "/run/x"})
        self.assertEqual(json.loads(err.getvalue().strip())["reason"], "socket_dir_missing")


class TestLiveCrossOSCliAndDefaultMcpCutover(unittest.TestCase):
    def setUp(self) -> None:
        base = "/tmp" if _POSIX_HOST and os.path.isdir("/tmp") else None
        self._tmp = tempfile.TemporaryDirectory(prefix="rec-cut-", dir=base)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
    def test_live_serve_once_and_doctor_via_default_cli_off_linux(self) -> None:
        state_dir = os.path.join(self._tmp.name, "state")
        runtime_dir = os.path.join(self._tmp.name, "runtime")
        with mock.patch.object(entry, "_linux", return_value=False):
            rc, out, err = _run_entry([
                "serve", "--state-dir", state_dir, "--runtime-dir", runtime_dir, "--once",
            ])
        self.assertEqual((rc, err), (0, ""), out + err)
        doc = json.loads(out.strip())
        self.assertEqual(doc["code"], "ok")
        self.assertIn(doc["transport"], ("unix", "loopback_auth"))
        self.assertFalse(os.path.exists(doc["endpoint_path"]))

        with compose_local_runtime(state_dir, runtime_dir) as _rt:
            with mock.patch.object(entry, "_linux", return_value=False):
                rc_doc, out_doc, err_doc = _run_entry([
                    "doctor", "--json", "--state-dir", state_dir, "--runtime-dir", runtime_dir,
                ])
            self.assertEqual((rc_doc, err_doc), (0, ""), out_doc + err_doc)
            report = json.loads(out_doc)
            self.assertEqual(report["schema"], DOCTOR_SCHEMA)
            self.assertTrue(report["ok"])
            by_id = {c["id"]: c for c in report["checks"]}
            self.assertEqual(by_id["transport.local_control"]["state"], "ok")
            self.assertTrue(by_id["transport.local_control"]["data"]["endpoint_verified"])

    @unittest.skipUnless(_NATIVE_WIN32, "native Windows default LOCALAPPDATA cutover round-trip")
    def test_windows_default_localappdata_mcp_roundtrip_without_local_endpoint_env(self) -> None:
        local_app = self._tmp.name
        state_dir = os.path.join(local_app, "Recursion", "state")
        runtime_dir = os.path.join(local_app, "Recursion", "runtime")
        os.makedirs(os.path.join(local_app, "Recursion"), exist_ok=True)

        # 1. Subprocess `recursiond serve --once` with ONLY LOCALAPPDATA (zero --state-dir / --runtime-dir).
        stub = Path(local_app) / "sqlite_stub"
        stub.mkdir()
        (stub / "sitecustomize.py").write_text('import sqlite3\nsqlite3.sqlite_version = "3.53.1"\n', encoding="ascii")
        cenv = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        cenv["PYTHONPATH"] = f"{stub}{os.pathsep}{_CORE_DIR}"
        cenv["LOCALAPPDATA"] = local_app
        for key in ("RECURSION_LOCAL_ENDPOINT", "RECURSION_CONTROL_SOCKET", "RECURSION_STATE_DIR", "RECURSION_RUNTIME_DIR"):
            cenv.pop(key, None)

        once = subprocess.run(
            [sys.executable, "-B", "-m", "recursion_core._entrypoints", "serve", "--once"],
            capture_output=True, text=True, env=cenv, timeout=20.0,
        )
        self.assertEqual(once.returncode, 0, once.stdout + once.stderr)
        once_doc = json.loads(once.stdout.strip())
        self.assertEqual(once_doc["code"], "ok")
        self.assertEqual(
            os.path.normcase(once_doc["endpoint_path"]),
            os.path.normcase(os.path.join(runtime_dir, "control.endpoint.json")),
        )

        # 2. Boot live daemon at default LOCALAPPDATA paths; connect Control MCP WITHOUT RECURSION_LOCAL_ENDPOINT!
        with compose_local_runtime(state_dir, runtime_dir) as rt:
            rc, replies, events = _mcp_call([], {"LOCALAPPDATA": local_app}, _standard_mcp_requests())
            self.assertEqual(rc, 0, events)
            by_id = {m["id"]: m for m in replies if "id" in m}
            self.assertEqual(set(by_id), {1, 2, 3})
            self.assertIn("recursion_run_list", [t["name"] for t in by_id[2]["result"]["tools"]])
            self.assertEqual(by_id[3]["result"]["structuredContent"], {"code": "ok", "runs": []})

            # 3. `--socket <path>` overrides stale RECURSION_LOCAL_ENDPOINT and RECURSION_CONTROL_SOCKET!
            rc_sock, replies_sock, events_sock = _mcp_call(
                ["--socket", rt.endpoint_path],
                {
                    "RECURSION_LOCAL_ENDPOINT": os.path.join(local_app, "missing", "control.endpoint.json"),
                    "RECURSION_CONTROL_SOCKET": os.path.join(local_app, "stale", "control.endpoint.json"),
                },
                _standard_mcp_requests(),
            )
            self.assertEqual(rc_sock, 0, events_sock)
            by_id_sock = {m["id"]: m for m in replies_sock if "id" in m}
            self.assertEqual(by_id_sock[3]["result"]["structuredContent"], {"code": "ok", "runs": []})

        # 4. After daemon shuts down, default LOCALAPPDATA check fails closed with endpoint_unavailable.
        rc_down, replies_down, events_down = _mcp_call([], {"LOCALAPPDATA": local_app}, _standard_mcp_requests())
        self.assertEqual(rc_down, 1)
        self.assertEqual(replies_down, [])
        self.assertEqual(events_down[0]["reason"], "endpoint_unavailable")

    @unittest.skipUnless(_POSIX_HOST, "POSIX/macOS default-path AF_UNIX MCP round-trip")
    def test_darwin_default_home_and_xdg_mcp_roundtrip_without_local_endpoint_env(self) -> None:
        os.chmod(self._tmp.name, 0o700)
        home_dir = os.path.join(self._tmp.name, "h")
        xdg_dir = os.path.join(self._tmp.name, "x")
        os.mkdir(home_dir, 0o700)
        os.mkdir(xdg_dir, 0o700)

        # Create every parent dir 0o700 explicitly so Ubuntu umask 0002 never causes group-writable ancestor refusals.
        cur = home_dir
        for part in ("Library", "Application Support", "Recursion"):
            cur = os.path.join(cur, part)
            os.mkdir(cur, 0o700)
            os.chmod(cur, 0o700)

        cases = [
            (
                {"HOME": home_dir},
                os.path.join(home_dir, "Library", "Application Support", "Recursion", "state"),
                os.path.join(home_dir, "Library", "Application Support", "Recursion", "runtime"),
            ),
            (
                {"XDG_RUNTIME_DIR": xdg_dir},
                os.path.join(xdg_dir, "state"),
                os.path.join(xdg_dir, "recursion"),
            ),
        ]
        for env, sdir, rdir in cases:
            with self.subTest(env=env):
                with compose_local_runtime(sdir, rdir) as _rt:
                    darwin_sys = types.SimpleNamespace(platform="darwin")
                    ctx = (
                        contextlib.nullcontext()
                        if sys.platform == "darwin"
                        else contextlib.ExitStack()
                    )
                    with ctx:
                        if isinstance(ctx, contextlib.ExitStack):
                            ctx.enter_context(mock.patch.object(_local_client, "sys", darwin_sys))
                            ctx.enter_context(mock.patch.object(mcp_main, "sys", darwin_sys))
                        rc, replies, events = _mcp_call([], env, _standard_mcp_requests())
                    self.assertEqual(rc, 0, events)
                    by_id = {m["id"]: m for m in replies if "id" in m}
                    self.assertEqual(set(by_id), {1, 2, 3})
                    self.assertIn("recursion_run_list", [t["name"] for t in by_id[2]["result"]["tools"]])
                    self.assertEqual(by_id[3]["result"]["structuredContent"], {"code": "ok", "runs": []})


if __name__ == "__main__":
    unittest.main()
