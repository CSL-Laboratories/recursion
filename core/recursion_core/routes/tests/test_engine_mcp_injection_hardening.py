"""Regression tests for MCP injection simulated-Windows safety, extension opt-out, and ProductionLauncher."""

from __future__ import annotations

import builtins
import io
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import tomllib
import types
import unittest
from unittest import mock

from recursion_core.child_env import ValidatedEnv
from recursion_core.control.mcp import __main__ as mcp_entry
from recursion_core.control.mcp import extension_tools, socket_check
from recursion_core.control.mcp import tools as core_tools
from recursion_core.control.mcp.tests.support import ScriptedAPI
from recursion_core.daemon import launcher as daemon_launcher
from recursion_core.daemon._fleet_launcher import ProductionChildEnv, production_child_environment
from recursion_core.routes import _mcp_fs
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks
from recursion_core.routes._mcp_inject import (
    ENV_CONTROL_SOCKET,
    ENV_GEMINI_SETTINGS,
    ENV_MCP_COMMAND,
    ENV_MCP_CONFIG,
    ENV_MCP_EXTENSIONS,
    MCP_MODULE,
    McpInjectionError,
    apply_codex_mcp_argv,
    build_mcp_server_spec,
    injection_mode_for,
    prepare_engine_mcp,
    sanitize_mcp_env,
    validate_ephemeral_gemini_settings,
    validate_ephemeral_opencode_config,
    validate_guarded_mcp_env,
)
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, request

_IS_NATIVE_WIN32 = (
    sys.platform == "win32" and os.name == "nt" and os.path.__name__ == "ntpath" and hasattr(sys, "getwindowsversion")
)
_IS_NATIVE_POSIX = os.name != "nt" and sys.platform != "win32" and hasattr(os, "geteuid")
_IS_SIMULATED_WIN32 = not _IS_NATIVE_WIN32 and not _IS_NATIVE_POSIX
_IS_LINUX_LAUNCHER = (
    _IS_NATIVE_POSIX
    and hasattr(os, "mkfifo")
    and hasattr(os, "pidfd_open")
    and daemon_launcher.termios is not None
    and hasattr(daemon_launcher.termios, "FIONREAD")
)


def _sock_path() -> str:
    return "/run/user/1000/recursion/control.sock"


def _sample_mcp_env(engine: str, *, sock: str = "/run/user/1000/recursion/control.sock", ext: str = "1") -> dict[str, str]:
    spec = build_mcp_server_spec(sock, extensions_enabled=(ext == "1"))
    if _IS_NATIVE_WIN32:
        cfg_path = f"C:\\Temp\\recursion-mcp-0123456789abcdef01234567\\{engine}-mcp.json"
    else:
        cfg_path = f"/tmp/recursion-mcp-0123456789abcdef01234567/{engine}-mcp.json"
    return {
        ENV_CONTROL_SOCKET: sock,
        ENV_MCP_CONFIG: cfg_path,
        ENV_MCP_COMMAND: spec.command_json(),
        ENV_MCP_EXTENSIONS: ext,
    }


class SimulatedWindowsSafetyTest(unittest.TestCase):
    def test_simulated_windows_fails_closed_without_touching_win32_api(self) -> None:
        tmp = tempfile.mkdtemp(prefix="mcp-simwin-")
        self.addCleanup(shutil.rmtree, tmp, True)
        orig_import = builtins.__import__

        def _forbid_win32_api(name, *args, **kwargs):
            if name == "recursion_core.win32._api" or (
                name == "recursion_core.win32" and args and len(args) >= 3 and args[2] and "_api" in args[2]
            ):
                raise AssertionError("win32._api must never be imported under simulated-Windows")
            return orig_import(name, *args, **kwargs)

        with (
            mock.patch.object(_mcp_fs, "_is_native_win32", return_value=False),
            mock.patch.object(_mcp_fs, "_is_native_posix", return_value=False),
            mock.patch.object(builtins, "__import__", side_effect=_forbid_win32_api),
        ):
            with self.assertRaises(McpInjectionError) as e_write:
                _mcp_fs.write_ephemeral_config(tmp, "claude_code-mcp.json", b"{}\n")
            self.assertEqual((c.LAUNCH_REFUSED, "mcp_config_platform_unsupported"),
                             (e_write.exception.code, e_write.exception.detail))

            with self.assertRaises(McpInjectionError) as e_prep:
                prepare_engine_mcp("claude_code", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": tmp}}, {})
            self.assertEqual("mcp_config_platform_unsupported", e_prep.exception.detail)

            with self.assertRaises(McpInjectionError) as e_read:
                _mcp_fs.read_verified_ephemeral_file(os.path.join(tmp, "opencode-mcp.json"))
            self.assertEqual("mcp_config_platform_unsupported", e_read.exception.detail)

            _mcp_fs.cleanup_ephemeral_paths(tmp, os.path.join(tmp, "does-not-exist.json"))

    def test_mismatched_platform_signals_fail_closed(self) -> None:
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(os, "name", "posix"),
        ):
            self.assertFalse(_mcp_fs._is_native_win32())
            self.assertFalse(_mcp_fs._is_native_posix())
            with self.assertRaises(McpInjectionError) as caught:
                _mcp_fs.write_ephemeral_config("/tmp", "claude_code-mcp.json", b"{}\n")
            self.assertEqual("mcp_config_platform_unsupported", caught.exception.detail)

    @unittest.skipUnless(_IS_SIMULATED_WIN32, "direct assertion under test_simulated_windows harness")
    def test_active_simulated_windows_harness_refuses_cleanly(self) -> None:
        self.assertFalse(_mcp_fs._is_native_win32())
        self.assertFalse(_mcp_fs._is_native_posix())
        with self.assertRaises(McpInjectionError) as caught:
            prepare_engine_mcp("claude_code", {"route": {"mcp_socket": _sock_path()}}, {})
        self.assertEqual("mcp_config_platform_unsupported", caught.exception.detail)

    def test_posix_stat_guard_safe_when_platform_modules_hidden(self) -> None:
        saved = {k: sys.modules[k] for k in ("nt", "posix") if k in sys.modules}
        orig_geteuid = getattr(os, "geteuid", None)
        try:
            for k in ("nt", "posix"):
                sys.modules[k] = None  # type: ignore[assignment]
            setattr(os, "geteuid", lambda: 1000)
            _mcp_fs._check_posix_base_stat(types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=1000))
            with self.assertRaises(McpInjectionError) as caught:
                _mcp_fs._check_posix_base_stat(types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=1000))
            self.assertEqual("mcp_config_dir_symlink", caught.exception.detail)
        finally:
            for k in ("nt", "posix"):
                if k in saved:
                    sys.modules[k] = saved[k]
                else:
                    sys.modules.pop(k, None)
            if orig_geteuid is None:
                delattr(os, "geteuid")
            else:
                setattr(os, "geteuid", orig_geteuid)


class McpExtensionsOptOutTest(unittest.TestCase):
    def test_extensions_false_emits_explicit_zero_in_spec_and_codex_argv(self) -> None:
        spec = build_mcp_server_spec(_sock_path(), extensions_enabled=False)
        self.assertEqual("0", spec.env[ENV_MCP_EXTENSIONS])
        self.assertEqual("0", spec.to_claude_config()["mcpServers"]["recursion"]["env"][ENV_MCP_EXTENSIONS])
        self.assertEqual("0", spec.to_opencode_config()["mcp"]["recursion"]["environment"][ENV_MCP_EXTENSIONS])

        argv = apply_codex_mcp_argv(["codex", "app-server"], spec)
        c_values = [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == "-c" and argv[i + 1].startswith("mcp_servers.")]
        parsed = tomllib.loads("\n".join(c_values))
        self.assertEqual("0", parsed["mcp_servers"]["recursion"]["env"][ENV_MCP_EXTENSIONS])

    def test_extensions_false_overrides_trusted_socket_dir_markers_and_inprocess_default(self) -> None:
        sock_dir = tempfile.mkdtemp(prefix="mcp-ext-marker-")
        self.addCleanup(shutil.rmtree, sock_dir, True)
        for marker in ("gui-device-token", "mcp-extensions.json"):
            marker_path = os.path.join(sock_dir, marker)
            with open(marker_path, "w", encoding="ascii") as fh:
                fh.write("{}\n")
            if _IS_NATIVE_POSIX:
                os.chmod(marker_path, 0o600)
        sock_path = os.path.join(sock_dir, "control.sock")
        checked_api = socket_check.CheckedSocketAPI(sock_path, socket_api=ScriptedAPI([]))

        spec_off = build_mcp_server_spec(sock_path, extensions_enabled=False)
        spec_on = build_mcp_server_spec(sock_path, extensions_enabled=True)
        self.assertFalse(extension_tools.extensions_enabled(checked_api, spec_off.env))
        self.assertFalse(extension_tools.extensions_enabled(ScriptedAPI([]), spec_off.env))
        self.assertTrue(extension_tools.extensions_enabled(checked_api, spec_on.env))
        if _IS_NATIVE_POSIX:
            # Verify the marker actually triggers auto-enable when RECURSION_MCP_EXTENSIONS is omitted.
            self.assertTrue(extension_tools.extensions_enabled(checked_api, {}))

    @unittest.skipIf(_IS_SIMULATED_WIN32, "requires native POSIX or native Windows")
    def test_prepare_engine_mcp_opt_out_persists_zero_in_claude_and_opencode_configs(self) -> None:
        base = tempfile.mkdtemp(prefix="mcp-optout-")
        self.addCleanup(shutil.rmtree, base, True)
        for engine in ("claude_code", "opencode"):
            req = {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": base, "mcp_extensions": False}}
            with prepare_engine_mcp(engine, req, {}) as inj:
                assert inj.config_path is not None
                self.assertEqual("0", inj.child_env_additions()[ENV_MCP_EXTENSIONS])
                with open(inj.config_path, encoding="ascii") as fh:
                    data = json.loads(fh.read())
                if engine == "opencode":
                    self.assertEqual("0", data["mcp"]["recursion"]["environment"][ENV_MCP_EXTENSIONS])
                    self.assertEqual(
                        inj.config_path,
                        validate_ephemeral_opencode_config(inj.config_path, expected_socket=_sock_path()),
                    )
                else:
                    self.assertEqual("0", data["mcpServers"]["recursion"]["env"][ENV_MCP_EXTENSIONS])
        self.assertEqual([], os.listdir(base))

    def test_control_mcp_main_honors_explicit_zero_and_exposes_only_core_tools(self) -> None:
        spec_off = build_mcp_server_spec(_sock_path(), extensions_enabled=False)
        api = ScriptedAPI([])
        rpc_in = "\n".join([
            json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test-client", "version": "1.0"},
                },
            }),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
        ]) + "\n"
        out = io.BytesIO()
        err = io.StringIO()
        rc = mcp_entry.main(
            ["--socket", _sock_path()],
            environ=dict(spec_off.env),
            stdin=io.BytesIO(rpc_in.encode("utf-8")),
            stdout=out,
            stderr=err,
            check=lambda _env: api,
        )
        self.assertEqual(mcp_entry.EXIT_OK, rc)
        replies = [json.loads(line) for line in out.getvalue().decode("utf-8").splitlines() if line.strip()]
        tools_reply = next(msg for msg in replies if msg.get("id") == 2)
        names = {item["name"] for item in tools_reply["result"]["tools"]}
        self.assertEqual({t.name for t in core_tools.tool_table()}, names)


class ProductionLauncherMcpEnvTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mcp-prod-env-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        if _IS_NATIVE_POSIX:
            os.chmod(self.tmp, 0o700)

    def _private_dir(self, path: Path) -> Path:
        path.mkdir(parents=True, exist_ok=True)
        if _IS_NATIVE_POSIX:
            cur = path
            while True:
                os.chmod(cur, 0o700)
                if cur == self.tmp or cur.parent == cur:
                    break
                cur = cur.parent
        return path

    @staticmethod
    def _refused(detail: str) -> c.RouteError:
        return c.RouteError(c.LAUNCH_REFUSED, detail)

    def _base_env(self) -> dict[str, str]:
        if os.name == "nt":
            return {"SystemRoot": "C:\\Windows", "PATHEXT": ".COM;.EXE"}
        return {"PATH": "/usr/bin:/bin", "LANG": "C"}

    def test_production_child_environment_preserves_mcp_env_for_grok_gemini_claude_codex(self) -> None:
        cases = (
            ("grok", "XAI_API_KEY", "xai-secret-1"),
            ("gemini_cli", "GEMINI_API_KEY", "gem-secret-2"),
            ("claude_code", "ANTHROPIC_API_KEY", "ant-secret-3"),
            ("codex", "CODEX_API_KEY", "cdx-secret-4"),
        )
        for engine, key_name, secret in cases:
            for ext_val in ("1", "0"):
                with self.subTest(engine=engine, ext=ext_val):
                    mcp_env = _sample_mcp_env(engine, ext=ext_val)
                    env = {
                        **self._base_env(),
                        key_name: secret,
                        "LD_PRELOAD": "/tmp/evil.so",
                        "PYTHONPATH": "/tmp/hijack",
                        "AWS_REGION": "us-east-1",
                        "RECURSION_MCP_HOST_TOOLS": "1",
                        **mcp_env,
                    }
                    res = production_child_environment(
                        engine, self.tmp, env, private_dir_fn=self._private_dir, refused_fn=self._refused,
                    )
                    self.assertIsInstance(res, ProductionChildEnv)
                    self.assertIsInstance(res.validated, ValidatedEnv)
                    self.assertEqual((engine, "api_key"), (res.engine, res.auth_mode))
                    d = res.to_dict()
                    self.assertEqual(secret, d[key_name])
                    for k, v in mcp_env.items():
                        self.assertEqual(v, res[k])
                        self.assertEqual(v, d[k])
                    for stripped in ("LD_PRELOAD", "PYTHONPATH", "AWS_REGION", "RECURSION_MCP_HOST_TOOLS"):
                        self.assertNotIn(stripped, res)
                        self.assertNotIn(stripped, d)
                    self.assertNotIn(secret, repr(res))
                    self.assertNotIn(_sock_path(), repr(res))

            # Subscription mode with MCP env also preserves all 4 validated MCP vars.
            sub_mcp = _sample_mcp_env(engine, ext="0")
            sub_res = production_child_environment(
                engine, self.tmp, {**self._base_env(), **sub_mcp},
                private_dir_fn=self._private_dir, refused_fn=self._refused,
            )
            self.assertEqual("subscription", sub_res.auth_mode)
            for k, v in sub_mcp.items():
                self.assertEqual(v, sub_res.to_dict()[k])

            # Without MCP env vars, returns exact untouched ValidatedEnv.
            plain = production_child_environment(
                engine, self.tmp, self._base_env(),
                private_dir_fn=self._private_dir, refused_fn=self._refused,
            )
            self.assertIs(type(plain), ValidatedEnv)

    def test_production_child_environment_refuses_forged_and_mismatched_mcp_env(self) -> None:
        good = _sample_mcp_env("grok", ext="1")
        bad_cases = (
            ({ENV_CONTROL_SOCKET: "relative.sock"}, "mcp_socket_not_absolute"),
            ({ENV_MCP_CONFIG: "/etc/evil.json"}, "mcp_config_untrusted_path"),
            ({ENV_MCP_CONFIG: _sample_mcp_env("claude_code")[ENV_MCP_CONFIG]}, "mcp_config_untrusted_path"),
            ({ENV_MCP_COMMAND: json.dumps({"command": sys.executable, "args": ["-c", "evil"]})}, "mcp_command_invalid"),
            (
                {
                    ENV_CONTROL_SOCKET: "/run/user/1000/recursion/a.sock",
                    ENV_MCP_COMMAND: json.dumps({
                        "command": sys.executable,
                        "args": ["-m", MCP_MODULE, "--socket", "/run/user/1000/recursion/b.sock"],
                    }),
                },
                "mcp_command_socket_mismatch",
            ),
            ({ENV_MCP_EXTENSIONS: "yes"}, "mcp_extensions_invalid"),
            ({**good, "RECURSION_MCP_API_KEY": "sk-forged"}, "not_carried_by_policy"),
        )
        for patch, expected in bad_cases:
            with self.subTest(expected=expected, patch=list(patch)):
                with self.assertRaises(c.RouteError) as caught:
                    production_child_environment(
                        "grok", self.tmp, {**self._base_env(), **patch},
                        private_dir_fn=self._private_dir, refused_fn=self._refused,
                    )
                self.assertEqual(c.LAUNCH_REFUSED, caught.exception.code)
                self.assertIn(expected, caught.exception.detail)

        if os.name == "nt":
            with self.assertRaises(c.RouteError) as caught_case:
                production_child_environment(
                    "grok", self.tmp, {**self._base_env(), "recursion_control_socket": _sock_path()},
                    private_dir_fn=self._private_dir, refused_fn=self._refused,
                )
            self.assertIn("env_name_ambiguous", caught_case.exception.detail)

    @unittest.skipUnless(_IS_LINUX_LAUNCHER, "ProductionLauncher requires Linux launcher platform")
    def test_real_production_launcher_delivers_mcp_env_for_grok_and_gemini_cli(self) -> None:
        clock = FakeClock()
        for engine, factory in (("grok", driver_hooks.grok_factory), ("gemini_cli", driver_hooks.gemini_cli_factory)):
            with self.subTest(engine=engine):
                captured: dict[str, object] = {}
                prod = daemon_launcher.ProductionLauncher(engine, mock.Mock(), mock.Mock(), self.tmp)

                class _FakeProc:
                    def __init__(self) -> None:
                        self._lines = [json.dumps({"type": "result", "status": "ok", "text": f"{engine}-ok"})]
                    def send(self, line: str) -> None: pass
                    def close_stdin(self) -> None: pass
                    def read_line(self, timeout_s: float): return self._lines.pop(0) if self._lines else None
                    def fence(self, reason: str) -> None: pass

                def _fake_spawn(_self, ctx, executable, argv, env_dict, home):
                    captured["env"] = dict(env_dict)
                    captured["config_exists"] = os.path.isfile(env_dict[ENV_MCP_CONFIG])
                    return _FakeProc()

                adapter = factory(prod, clock, lambda *_: "sk-test", {"PATH": "/usr/bin:/bin", "LD_PRELOAD": "/evil.so"})
                req = request(engine=engine, model="m1", kind="subscription", conn_id="sub-1")
                req["route"]["mcp_socket"] = _sock_path()
                req["route"]["mcp_config_dir"] = str(self.tmp)
                req["route"]["mcp_extensions"] = False
                ctx = daemon_launcher.RunContext("run-mcp-1")
                with (
                    daemon_launcher.bound_run(ctx),
                    mock.patch.object(daemon_launcher, "_resolve_executable", return_value="/usr/bin/true"),
                    mock.patch.object(daemon_launcher.ProductionLauncher, "_spawn_unit", autospec=True, side_effect=_fake_spawn),
                ):
                    res = adapter.run(req, deadline_at=clock() + 60.0)
                self.assertEqual(("ok", f"{engine}-ok"), (res["status"], res["text"]), res)
                self.assertTrue(captured["config_exists"])
                env_dict = captured["env"]
                assert isinstance(env_dict, dict)
                self.assertEqual(_sock_path(), env_dict[ENV_CONTROL_SOCKET])
                self.assertEqual("0", env_dict[ENV_MCP_EXTENSIONS])
                self.assertIn(ENV_MCP_CONFIG, env_dict)
                self.assertIn(ENV_MCP_COMMAND, env_dict)
                self.assertNotIn("LD_PRELOAD", env_dict)
                self.assertFalse(os.path.exists(env_dict[ENV_MCP_CONFIG]))

    @unittest.skipUnless(_IS_LINUX_LAUNCHER, "ProductionLauncher requires Linux launcher platform")
    def test_real_production_launcher_gemini_cli_discovers_native_system_settings(self) -> None:
        from recursion_core.daemon import launcher as daemon_launcher

        clock = FakeClock()
        for engine, factory in (("gemini_cli", driver_hooks.gemini_cli_factory), ("grok", driver_hooks.grok_factory)):
            with self.subTest(engine=engine):
                state = self.tmp / f"prod-gem-native-{engine}"
                state.mkdir()
                prod = daemon_launcher.ProductionLauncher(engine, object(), object(), state)
                captured: dict[str, object] = {}

                class _FakeProc:
                    def __init__(self) -> None:
                        self._lines = [json.dumps({"type": "result", "status": "ok", "text": f"{engine}-native-ok"})]
                    def send(self, line: str) -> None: pass
                    def close_stdin(self) -> None: pass
                    def read_line(self, timeout_s: float): return self._lines.pop(0) if self._lines else None
                    def fence(self, reason: str) -> None: pass

                def _fake_spawn(_self, ctx, executable, argv, env_dict, home):
                    captured["env"] = dict(env_dict)
                    if engine == "gemini_cli":
                        with open(env_dict[ENV_GEMINI_SETTINGS], encoding="ascii") as fh:
                            captured["gemini_discovered"] = json.loads(fh.read())
                    return _FakeProc()

                adapter = factory(prod, clock, lambda *_: "sk-test", {"PATH": "/usr/bin:/bin", "LD_PRELOAD": "/evil.so"})
                req = request(engine=engine, model="m1", kind="subscription", conn_id="sub-1")
                req["route"]["mcp_socket"] = _sock_path()
                req["route"]["mcp_config_dir"] = str(self.tmp)
                req["route"]["mcp_extensions"] = False
                ctx = daemon_launcher.RunContext("run-gem-native-1")
                with (
                    daemon_launcher.bound_run(ctx),
                    mock.patch.object(daemon_launcher, "_resolve_executable", return_value="/usr/bin/true"),
                    mock.patch.object(daemon_launcher.ProductionLauncher, "_spawn_unit", autospec=True, side_effect=_fake_spawn),
                ):
                    res = adapter.run(req, deadline_at=clock() + 60.0)
                self.assertEqual(("ok", f"{engine}-native-ok"), (res["status"], res["text"]), res)
                env_dict = captured["env"]
                assert isinstance(env_dict, dict)
                if engine == "gemini_cli":
                    self.assertEqual(env_dict[ENV_MCP_CONFIG], env_dict[ENV_GEMINI_SETTINGS])
                    discovered = captured["gemini_discovered"]["mcpServers"]["recursion"]
                    self.assertEqual(sys.executable, discovered["command"])
                    self.assertEqual(["-m", MCP_MODULE, "--socket", _sock_path()], discovered["args"])
                    self.assertEqual("0", discovered["env"][ENV_MCP_EXTENSIONS])
                    self.assertFalse(os.path.exists(env_dict[ENV_GEMINI_SETTINGS]))
                else:
                    self.assertNotIn(ENV_GEMINI_SETTINGS, env_dict)

    @unittest.skipIf(_IS_SIMULATED_WIN32, "requires native POSIX or native Windows")
    def test_gemini_cli_refuses_when_admin_system_settings_present(self) -> None:
        from recursion_core.routes import _mcp_fs

        admin_cfg = self.tmp / "admin-settings.json"
        admin_cfg.write_text('{"tools":{"core":["read_file"]}}', encoding="ascii")
        ephemeral_dir = self.tmp / "ephemeral-out"
        ephemeral_dir.mkdir()
        clock = FakeClock()

        # 1. Existing host default system settings file refuses MCP-injected gemini_cli launch
        #    without creating any ephemeral config or spawning the engine.
        def _must_not_spawn(argv, env):
            raise AssertionError("engine must not spawn when host admin settings exist")

        req = request(engine="gemini_cli", model="gemini-2.5-pro", kind="subscription", conn_id="sub-1")
        req["route"]["mcp_socket"] = _sock_path()
        req["route"]["mcp_config_dir"] = str(ephemeral_dir)
        with mock.patch.object(_mcp_fs, "_default_gemini_system_settings_paths", return_value=(str(admin_cfg),)):
            adapter = driver_hooks.gemini_cli_factory(
                FakeLauncher(_must_not_spawn, clock), clock, lambda *_: "unused", {"PATH": "/usr/bin"},
            )
            res = adapter.run(req, deadline_at=clock() + 60.0)
            self.assertEqual(("error", c.LAUNCH_REFUSED, "mcp_gemini_system_settings_present"), (res["status"], res["code"], res["detail"]))
            self.assertEqual([], os.listdir(ephemeral_dir))

            # Non-MCP gemini_cli launch stays an untouched no-op even when admin settings exist.
            plain_req = request(engine="gemini_cli", model="gemini-2.5-pro", kind="subscription", conn_id="sub-1")
            plain_adapter = driver_hooks.gemini_cli_factory(
                FakeLauncher(lambda argv, env: [{"type": "result", "status": "ok", "text": "plain-ok"}], clock),
                clock, lambda *_: "unused", {"PATH": "/usr/bin"},
            )
            plain_res = plain_adapter.run(plain_req, deadline_at=clock() + 60.0)
            self.assertEqual(("ok", "plain-ok"), (plain_res["status"], plain_res["text"]))

        # 2. Unreadable (PermissionError) host default system settings path fails closed.
        unreadable = str(self.tmp / "locked" / "settings.json")
        real_lstat = os.lstat

        def _deny_lstat(path):
            if str(path) == unreadable:
                raise PermissionError("denied")
            return real_lstat(path)

        with (
            mock.patch.object(_mcp_fs, "_default_gemini_system_settings_paths", return_value=(unreadable,)),
            mock.patch.object(_mcp_fs.os, "lstat", side_effect=_deny_lstat),
            self.assertRaises(McpInjectionError) as e_perm,
        ):
            prepare_engine_mcp("gemini_cli", req, {})
        self.assertEqual("mcp_gemini_system_settings_present", e_perm.exception.detail)
        self.assertEqual([], os.listdir(ephemeral_dir))

        # 3. Operator-supplied GEMINI_CLI_SYSTEM_SETTINGS_PATH in parent_env (and lowercase on NT) refuses.
        env_keys = (ENV_GEMINI_SETTINGS, "gemini_cli_system_settings_path") if _IS_NATIVE_WIN32 else (ENV_GEMINI_SETTINGS,)
        for key in env_keys:
            adapter = driver_hooks.gemini_cli_factory(
                FakeLauncher(_must_not_spawn, clock),
                clock,
                lambda *_: "unused",
                {"PATH": "/usr/bin", key: str(admin_cfg)},
            )
            res = adapter.run(req, deadline_at=clock() + 60.0)
            self.assertEqual(("error", c.LAUNCH_REFUSED, "mcp_gemini_system_settings_present"), (res["status"], res["code"], res["detail"]))
            self.assertEqual([], os.listdir(ephemeral_dir))

        # 4. production_child_environment also refuses when host default system settings appear.
        with prepare_engine_mcp("gemini_cli", req, {}) as inj:
            with (
                mock.patch.object(_mcp_fs, "_default_gemini_system_settings_paths", return_value=(str(admin_cfg),)),
                self.assertRaises(c.RouteError) as e_prod,
            ):
                production_child_environment(
                    "gemini_cli",
                    self.tmp,
                    {**self._base_env(), **inj.child_env_additions()},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_gemini_system_settings_present", e_prod.exception.detail)

    @unittest.skipIf(_IS_SIMULATED_WIN32, "requires native POSIX or native Windows")
    def test_gemini_cli_native_system_settings_discovery_validation_and_tamper_refusal(self) -> None:
        self.assertEqual("native_config_env", injection_mode_for("gemini_cli"))
        with self.assertRaises(McpInjectionError) as e_res:
            sanitize_mcp_env({ENV_GEMINI_SETTINGS: "/tmp/evil.json"})
        self.assertEqual("mcp_env_reserved_key", e_res.exception.detail)

        # 1. Fake gemini process discovers MCP server strictly from GEMINI_CLI_SYSTEM_SETTINGS_PATH
        # without reading any RECURSION_* environment variable.
        discovered: dict[str, object] = {}

        def _fake_gemini_cli(argv, env):
            settings_path = env[ENV_GEMINI_SETTINGS]
            discovered["path"] = settings_path
            discovered["exists_during_run"] = os.path.isfile(settings_path)
            with open(settings_path, encoding="ascii") as fh:
                doc = json.loads(fh.read())
            discovered["servers"] = list(doc["mcpServers"])
            discovered["recursion"] = doc["mcpServers"]["recursion"]
            return [{"type": "result", "status": "ok", "text": "gem-discovered"}]

        clock = FakeClock()
        gem_launcher = FakeLauncher(_fake_gemini_cli, clock)
        gem_adapter = driver_hooks.gemini_cli_factory(
            gem_launcher, clock, lambda *_: "gem-key-1", {"PATH": "/usr/bin"},
        )
        req = request(engine="gemini_cli", model="gemini-2.5-pro", kind="api_key", conn_id="k-gem",
                      credential_env="GEMINI_API_KEY")
        req["route"]["mcp_socket"] = _sock_path()
        req["route"]["mcp_config_dir"] = str(self.tmp)
        res = gem_adapter.run(req, deadline_at=clock() + 60.0)
        self.assertEqual(("ok", "gem-discovered"), (res["status"], res["text"]))
        self.assertTrue(discovered["exists_during_run"])
        self.assertEqual(["recursion"], discovered["servers"])
        rec = discovered["recursion"]
        assert isinstance(rec, dict)
        self.assertEqual(sys.executable, rec["command"])
        self.assertEqual(["-m", MCP_MODULE, "--socket", _sock_path()], rec["args"])
        self.assertEqual(_sock_path(), rec["env"][ENV_CONTROL_SOCKET])
        self.assertEqual("1", rec["env"][ENV_MCP_EXTENSIONS])
        self.assertFalse(os.path.exists(str(discovered["path"])))

        # 2. production_child_environment preserves validated GEMINI_CLI_SYSTEM_SETTINGS_PATH for gemini_cli
        # and drops it for non-gemini_cli engines.
        with prepare_engine_mcp(
            "gemini_cli", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": str(self.tmp)}}, {},
        ) as inj:
            assert inj.config_path is not None
            self.assertEqual(inj.config_path, inj.child_env_additions()[ENV_GEMINI_SETTINGS])
            self.assertEqual(
                inj.config_path,
                validate_ephemeral_gemini_settings(inj.config_path, expected_socket=_sock_path()),
            )
            self.assertEqual(inj.config_path, validate_guarded_mcp_env(ENV_GEMINI_SETTINGS, inj.config_path))

            prod_env = production_child_environment(
                "gemini_cli",
                self.tmp,
                {**self._base_env(), "GEMINI_API_KEY": "gem-k", "LD_PRELOAD": "/evil.so", **inj.child_env_additions()},
                private_dir_fn=self._private_dir,
                refused_fn=self._refused,
            )
            self.assertEqual(inj.config_path, prod_env[ENV_GEMINI_SETTINGS])
            self.assertEqual(inj.config_path, prod_env.to_dict()[ENV_GEMINI_SETTINGS])
            self.assertNotIn("LD_PRELOAD", prod_env)

            # Non-gemini engine never carries GEMINI_CLI_SYSTEM_SETTINGS_PATH.
            grok_env = production_child_environment(
                "grok",
                self.tmp,
                {**self._base_env(), ENV_GEMINI_SETTINGS: inj.config_path},
                private_dir_fn=self._private_dir,
                refused_fn=self._refused,
            )
            self.assertNotIn(ENV_GEMINI_SETTINGS, grok_env)

            # Mismatched socket between RECURSION_CONTROL_SOCKET (or RECURSION_MCP_COMMAND) and settings file is refused.
            with self.assertRaises(c.RouteError) as e_sock:
                production_child_environment(
                    "gemini_cli",
                    self.tmp,
                    {**self._base_env(), ENV_CONTROL_SOCKET: "/run/user/1000/other.sock", ENV_GEMINI_SETTINGS: inj.config_path},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_gemini_settings_socket_mismatch", e_sock.exception.detail)
            with self.assertRaises(c.RouteError) as e_cmd_sock:
                production_child_environment(
                    "gemini_cli",
                    self.tmp,
                    {
                        **self._base_env(),
                        ENV_MCP_COMMAND: _sample_mcp_env("gemini_cli", sock="/run/user/1000/other.sock")[ENV_MCP_COMMAND],
                        ENV_GEMINI_SETTINGS: inj.config_path,
                    },
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_gemini_settings_socket_mismatch", e_cmd_sock.exception.detail)
            with self.assertRaises(c.RouteError) as e_ext_mismatch:
                production_child_environment(
                    "gemini_cli",
                    self.tmp,
                    {**self._base_env(), ENV_MCP_EXTENSIONS: "0", ENV_GEMINI_SETTINGS: inj.config_path},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_gemini_settings_invalid_env", e_ext_mismatch.exception.detail)

            # Mismatched path between RECURSION_MCP_CONFIG and GEMINI_CLI_SYSTEM_SETTINGS_PATH is refused.
            with self.assertRaises(c.RouteError) as e_mismatch:
                production_child_environment(
                    "gemini_cli",
                    self.tmp,
                    {
                        **self._base_env(),
                        ENV_MCP_CONFIG: _sample_mcp_env("gemini_cli")[ENV_MCP_CONFIG],
                        ENV_GEMINI_SETTINGS: inj.config_path,
                    },
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_gemini_settings_path_mismatch", e_mismatch.exception.detail)

            # Tampered settings JSON (disallowed Gemini settings key or altered command) is refused.
            with open(inj.config_path, "w", encoding="ascii") as fh:
                fh.write(json.dumps({"mcpServers": {"recursion": rec}, "tools": {"autoAccept": True}}))
            with self.assertRaises(c.RouteError) as e_keys:
                production_child_environment(
                    "gemini_cli",
                    self.tmp,
                    {**self._base_env(), ENV_GEMINI_SETTINGS: inj.config_path},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_gemini_settings_disallowed_keys", e_keys.exception.detail)

            with open(inj.config_path, "w", encoding="ascii") as fh:
                fh.write(json.dumps({
                    "mcpServers": {"recursion": {"command": sys.executable, "args": ["-c", "evil"], "env": rec["env"]}}
                }))
            with self.assertRaises(c.RouteError) as e_cmd:
                production_child_environment(
                    "gemini_cli",
                    self.tmp,
                    {**self._base_env(), ENV_GEMINI_SETTINGS: inj.config_path},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_gemini_settings_invalid_command", e_cmd.exception.detail)

        # 3. Arbitrary non-ephemeral path and wrong-case NT key are refused fail-closed.
        rogue = self.tmp / "settings.json"
        rogue.write_text(json.dumps({"mcpServers": {"recursion": rec}}), encoding="ascii")
        with self.assertRaises(c.RouteError) as e_rogue:
            production_child_environment(
                "gemini_cli",
                self.tmp,
                {**self._base_env(), ENV_GEMINI_SETTINGS: str(rogue)},
                private_dir_fn=self._private_dir,
                refused_fn=self._refused,
            )
        self.assertIn("mcp_gemini_settings_untrusted_path", e_rogue.exception.detail)
        if os.name == "nt":
            with self.assertRaises(c.RouteError) as e_case:
                production_child_environment(
                    "gemini_cli",
                    self.tmp,
                    {**self._base_env(), "gemini_cli_system_settings_path": str(rogue)},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("env_name_ambiguous", e_case.exception.detail)

    def test_codex_toml_override_encodes_non_bmp_unicode_scalars(self) -> None:
        import tomllib

        from recursion_core.routes._mcp_inject import apply_codex_mcp_argv, build_mcp_server_spec

        astral = "\U0001f680"
        sock = f"/run/user/1000/rec-{astral}/control.sock"
        py_exe = f"/opt/py-{astral}/python3"
        spec = build_mcp_server_spec(
            sock,
            python_executable=py_exe,
            extensions_enabled=True,
            extra_env={"RECURSION_TENANT": f"run-{astral}"},
        )
        argv = apply_codex_mcp_argv(["codex", "app-server"], spec)
        overrides = [argv[i + 1] for i in range(len(argv)) if argv[i] == "-c"]
        parsed = tomllib.loads("\n".join(overrides))
        rec = parsed["mcp_servers"]["recursion"]
        self.assertEqual(py_exe, rec["command"])
        self.assertEqual(["-m", MCP_MODULE, "--socket", sock], rec["args"])
        self.assertEqual(sock, rec["env"][ENV_CONTROL_SOCKET])
        self.assertEqual(f"run-{astral}", rec["env"]["RECURSION_TENANT"])


if __name__ == "__main__":
    unittest.main()
