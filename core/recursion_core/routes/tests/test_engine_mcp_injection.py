"""Tests for opt-in, fail-closed Recursion MCP server auto-injection across all engine families."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
import types
import unittest

from unittest import mock

from recursion_core.child_env.egress_broker import EgressPolicy
from recursion_core.control.mcp import __main__ as mcp_entry
from recursion_core.control.mcp import socket_check
from recursion_core.control.mcp.tests.support import ScriptedAPI
from recursion_core.daemon._fleet_launcher import guarded_environment
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks, profile_route, wrapper_route
from recursion_core.routes._mcp_fs import _check_posix_base_stat
from recursion_core.routes._mcp_inject import (
    ENV_CONTROL_SOCKET, ENV_GROK_HOME, ENV_MCP_COMMAND, ENV_MCP_CONFIG, ENV_MCP_EXTENSIONS,
    ENV_OPENCODE_CONFIG, MCP_MODULE, MCP_SERVER_NAME, McpInjectionError,
    build_direct_loop_mcp_bridge, build_mcp_server_spec, injection_mode_for, prepare_engine_mcp,
    sanitize_mcp_env, validate_ephemeral_grok_home, validate_ephemeral_opencode_config,
    validate_guarded_mcp_env, validate_python_executable, validate_socket_path,
)
from recursion_core.routes.base import Deadline
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.codex import CodexAdapter
from recursion_core.routes.engines.recursion_loop import DirectLoopConfig, DirectLoopSession, RecursionLoopAdapter
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, claude_ok, codex_script, request
from recursion_core.subscription_routes import PackagePin, WrapperInstall


def _sock_path() -> str:
    return "/run/user/1000/recursion/control.sock"


_IS_NATIVE_WIN32 = (
    sys.platform == "win32" and os.name == "nt" and os.path.__name__ == "ntpath" and hasattr(sys, "getwindowsversion")
)
_IS_NATIVE_POSIX = os.name != "nt" and sys.platform != "win32" and hasattr(os, "geteuid")
_SKIP_SIMWIN = unittest.skipIf(not _IS_NATIVE_WIN32 and not _IS_NATIVE_POSIX, "requires native POSIX or native Windows")


class ValidationAndSanitizationTest(unittest.TestCase):
    def test_validate_socket_path_accepts_posix_win32_and_pipe(self) -> None:
        for ok in (
            "/run/user/1000/recursion/control.sock",
            "C:\\Users\\alice\\AppData\\Local\\Recursion\\control.sock",
            "\\\\.\\pipe\\recursion-control-1",
        ):
            self.assertEqual(ok, validate_socket_path(ok))

    def test_validate_socket_path_refuses_bad_inputs(self) -> None:
        bad_cases = (
            "", None, 123, b"/run/control.sock", "relative/control.sock", "./control.sock",
            "/run/user/../etc/passwd", "C:\\tmp\\..\\evil.sock", "/run/sock\x00tail", "/run/sock\nline",
            "/run/sock" + chr(0xD800), "-/run/control.sock", "/" + "a" * 5000, "/run/user/1000/",
            "\\\\.\\pipe\\bad/name", "\\\\server\\share\\control.sock",
        )
        for bad in bad_cases:
            with self.subTest(bad=repr(bad)), self.assertRaises(McpInjectionError) as caught:
                validate_socket_path(bad)
            self.assertEqual(c.LAUNCH_REFUSED, caught.exception.code)

    def test_sanitize_mcp_env_strips_secrets_and_loader_vars(self) -> None:
        dirty = {
            "ANTHROPIC_API_KEY": "sk-ant-secret", "OPENAI_API_KEY": "sk-openai-secret",
            "CLAUDE_CODE_OAUTH_TOKEN": "oauth-secret", "AWS_SECRET_ACCESS_KEY": "aws-secret",
            "GITHUB_TOKEN": "ghp_secret", "RECURSION_MCP_AUTH_TOKEN": "must-strip",
            "RECURSION_MCP_API_KEY": "must-strip", "PYTHONPATH": "/tmp/hijack",
            "LD_PRELOAD": "/tmp/evil.so", "PATH": "/evil/bin",
            "RECURSION_RUN_ID": "run-42", "RECURSION_TENANT": "t1", "LANG": "C.UTF-8",
        }
        clean = sanitize_mcp_env(dirty)
        self.assertEqual({"RECURSION_RUN_ID": "run-42", "RECURSION_TENANT": "t1", "LANG": "C.UTF-8"}, clean)

    def test_sanitize_mcp_env_refuses_reserved_control_keys_and_relative_python(self) -> None:
        with self.assertRaises(McpInjectionError):
            sanitize_mcp_env({"RECURSION_RUN_ID": "run-1\x00bad"})
        reserved_keys = (
            "RECURSION_MCP_HOST_TOOLS", ENV_MCP_CONFIG, ENV_MCP_COMMAND, ENV_MCP_EXTENSIONS,
            ENV_CONTROL_SOCKET, ENV_OPENCODE_CONFIG, "RECURSION_MCP_EXTENSIONS_CONFIG",
        )
        for reserved in reserved_keys:
            with self.subTest(reserved=reserved), self.assertRaises(McpInjectionError) as caught:
                sanitize_mcp_env({reserved: "1"})
            self.assertEqual("mcp_env_reserved_key", caught.exception.detail)
        for bad_py in ("python", "python3", "./python", "/usr/../bin/python"):
            with self.subTest(bad_py=bad_py), self.assertRaises(McpInjectionError):
                validate_python_executable(bad_py)

    def test_build_spec_shape_and_secret_absence(self) -> None:
        spec = build_mcp_server_spec(_sock_path(), extra_env={"ANTHROPIC_API_KEY": "sk-leak", "RECURSION_RUN_ID": "r1"})
        self.assertEqual((MCP_SERVER_NAME, sys.executable), (spec.name, spec.command))
        self.assertEqual(("-m", MCP_MODULE, "--socket", _sock_path()), spec.args)
        self.assertNotIn("ANTHROPIC_API_KEY", spec.env)
        expected_env = {ENV_CONTROL_SOCKET: _sock_path(), ENV_MCP_EXTENSIONS: "1", "RECURSION_RUN_ID": "r1"}
        self.assertEqual(expected_env, dict(spec.env))
        self.assertEqual(
            {"mcpServers": {"recursion": {"command": sys.executable, "args": list(spec.args), "env": expected_env}}},
            spec.to_claude_config(),
        )


class FileSecurityAndPermissionsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp(prefix="mcp-inj-sec-")
        self.addCleanup(shutil.rmtree, self.base, True)

    @_SKIP_SIMWIN
    def test_ephemeral_file_owner_only_permissions_and_cleanup(self) -> None:
        req = {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": self.base}}
        with prepare_engine_mcp("claude_code", req, {}) as inj:
            self.assertTrue(inj.active)
            self.assertIsNotNone(inj.config_path)
            self.assertIsNotNone(inj.run_dir)
            assert inj.config_path is not None and inj.run_dir is not None
            self.assertTrue(os.path.isfile(inj.config_path))
            with open(inj.config_path, encoding="ascii") as fh:
                data = json.loads(fh.read())
            self.assertEqual(_sock_path(), data["mcpServers"]["recursion"]["env"][ENV_CONTROL_SOCKET])
            if _IS_NATIVE_WIN32:
                from recursion_core.win32 import paths as win32_paths

                real = win32_paths.backend()
                sid = real.current_user_sid()
                for target, is_dir in ((inj.run_dir, True), (inj.config_path, False)):
                    norm = win32_paths.normalize_windows_path(target)
                    root, parts = win32_paths.split_root(norm)
                    h = real.open_root(root)
                    try:
                        for part in parts[:-1]:
                            nxt = real.open_dir(h, part)
                            real.release_handle(h)
                            h = nxt
                        leaf = (
                            real.open_dir(h, parts[-1])
                            if is_dir
                            else real.open_lock(h, parts[-1], win32_paths.protected_sddl(sid))
                        )
                        try:
                            seen = real.describe(leaf)
                            self.assertFalse(seen.is_reparse)
                            self.assertEqual(is_dir, seen.is_dir)
                            self.assertEqual(sid.upper(), (seen.owner or "").upper())
                            self.assertTrue(win32_paths.user_only_dacl(seen.dacl, sid), f"dacl={seen.dacl}")
                        finally:
                            real.release_handle(leaf)
                    finally:
                        real.release_handle(h)
            else:
                self.assertEqual(0o700, stat.S_IMODE(os.lstat(inj.run_dir).st_mode))
                self.assertEqual(0o600, stat.S_IMODE(os.lstat(inj.config_path).st_mode))
                self.assertEqual(os.geteuid(), os.lstat(inj.config_path).st_uid)
            saved_file, saved_dir = inj.config_path, inj.run_dir
        self.assertTrue(inj.cleaned)
        self.assertFalse(os.path.exists(saved_file))
        self.assertFalse(os.path.exists(saved_dir))

    @unittest.skipUnless(_IS_NATIVE_WIN32, "Windows NTFS junction refusal test")
    def test_windows_refuses_junction_config_dir(self) -> None:
        target = os.path.join(self.base, "real_dir")
        os.mkdir(target)
        junction = os.path.join(self.base, "junc_dir")
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", junction, target],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0:
            self.skipTest(f"mklink /J unavailable: {proc.stderr.strip()}")
        self.addCleanup(lambda: os.path.exists(junction) and os.rmdir(junction))
        with self.assertRaises(McpInjectionError) as caught:
            prepare_engine_mcp("claude_code", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": junction}}, {})
        self.assertEqual("mcp_config_dir_reparse_point", caught.exception.detail)
        self.assertEqual([], os.listdir(target))

    @unittest.skipUnless(_IS_NATIVE_POSIX, "POSIX symlink and mode checks")
    def test_posix_refuses_symlink_and_world_writable_config_dir(self) -> None:
        real = os.path.join(self.base, "real")
        os.mkdir(real, 0o700)
        link = os.path.join(self.base, "link")
        os.symlink(real, link)
        with self.assertRaises(McpInjectionError) as caught:
            prepare_engine_mcp("claude_code", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": link}}, {})
        self.assertEqual("mcp_config_dir_symlink", caught.exception.detail)

        open_dir = os.path.join(self.base, "open777")
        os.mkdir(open_dir)
        os.chmod(open_dir, 0o777)
        with self.assertRaises(McpInjectionError) as caught2:
            prepare_engine_mcp("claude_code", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": open_dir}}, {})
        self.assertEqual("mcp_config_dir_world_writable", caught2.exception.detail)

        sticky_dir = os.path.join(self.base, "sticky1777")
        os.mkdir(sticky_dir)
        os.chmod(sticky_dir, 0o1777)
        with prepare_engine_mcp("claude_code", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": sticky_dir}}, {}) as inj:
            self.assertTrue(inj.active)

    def test_posix_stat_guard_logic_cross_platform(self) -> None:
        fake_uid = 1000
        orig_geteuid = getattr(os, "geteuid", None)
        setattr(os, "geteuid", lambda: fake_uid)
        try:
            def _st(mode: int, uid: int = fake_uid):
                return types.SimpleNamespace(st_mode=mode, st_uid=uid)

            with self.assertRaises(McpInjectionError) as e1:
                _check_posix_base_stat(_st(stat.S_IFLNK | 0o777))
            self.assertEqual("mcp_config_dir_symlink", e1.exception.detail)

            with self.assertRaises(McpInjectionError) as e2:
                _check_posix_base_stat(_st(stat.S_IFREG | 0o600))
            self.assertEqual("mcp_config_dir_not_directory", e2.exception.detail)

            with self.assertRaises(McpInjectionError) as e3:
                _check_posix_base_stat(_st(stat.S_IFDIR | 0o700, uid=9999))
            self.assertEqual("mcp_config_dir_foreign_owner", e3.exception.detail)

            with self.assertRaises(McpInjectionError) as e4:
                _check_posix_base_stat(_st(stat.S_IFDIR | 0o777))
            self.assertEqual("mcp_config_dir_world_writable", e4.exception.detail)

            _check_posix_base_stat(_st(stat.S_IFDIR | 0o700))
            _check_posix_base_stat(_st(stat.S_IFDIR | stat.S_ISVTX | 0o777, uid=0))
        finally:
            if orig_geteuid is None:
                delattr(os, "geteuid")
            else:
                setattr(os, "geteuid", orig_geteuid)

    @_SKIP_SIMWIN
    def test_concurrent_ephemeral_configs_isolated_and_cleaned(self) -> None:
        seen_paths: list[str] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            try:
                for step in range(8):
                    req = {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": self.base,
                                     "mcp_env": {"RECURSION_RUN_ID": f"t{idx}-{step}"}}}
                    with prepare_engine_mcp("claude_code", req, {}) as inj:
                        assert inj.config_path is not None
                        with open(inj.config_path, encoding="ascii") as fh:
                            payload = json.loads(fh.read())
                        self.assertEqual(
                            f"t{idx}-{step}",
                            payload["mcpServers"]["recursion"]["env"]["RECURSION_RUN_ID"],
                        )
                        with lock:
                            seen_paths.append(inj.config_path)
            except BaseException as exc:  # noqa: BLE001
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
        self.assertEqual([], errors)
        self.assertEqual(48, len(seen_paths))
        self.assertEqual(48, len(set(seen_paths)))
        self.assertEqual([], os.listdir(self.base))


class EngineAdapterMcpWiringTest(unittest.TestCase):
    def setUp(self) -> None:
        self.base = tempfile.mkdtemp(prefix="mcp-inj-eng-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.clock = FakeClock()

    def test_claude_code_inactive_by_default_and_explicit_opt_out(self) -> None:
        launcher = FakeLauncher(lambda argv, env: claude_ok("ok"), self.clock)
        adapter = ClaudeCodeAdapter(launcher, self.clock, lambda *_: "sk-test", {"PATH": "/usr/bin"})
        res = adapter.run(request(engine="claude_code", model="claude-sonnet-4-6", kind="api_key", conn_id="k1",
                                  credential_env="ANTHROPIC_API_KEY"), deadline_at=self.clock() + 60.0)
        self.assertEqual("ok", res["status"])
        self.assertNotIn("--mcp-config", launcher.calls[0]["argv"])
        self.assertNotIn(ENV_CONTROL_SOCKET, launcher.calls[0]["env"])

        adapter_env = ClaudeCodeAdapter(
            launcher, self.clock, lambda *_: "sk-test",
            {"PATH": "/usr/bin", ENV_CONTROL_SOCKET: _sock_path()},
        )
        req_off = request(engine="claude_code", model="claude-sonnet-4-6", kind="api_key", conn_id="k1",
                          credential_env="ANTHROPIC_API_KEY")
        req_off["route"]["inject_mcp"] = False
        res_off = adapter_env.run(req_off, deadline_at=self.clock() + 60.0)
        self.assertEqual("ok", res_off["status"])
        self.assertNotIn("--mcp-config", launcher.calls[1]["argv"])
        self.assertNotIn(ENV_MCP_CONFIG, launcher.calls[1]["env"])

    @_SKIP_SIMWIN
    def test_claude_code_injects_mcp_config_and_cleans_up(self) -> None:
        observed: dict[str, object] = {}

        def on_launch(argv: list[str], env: dict[str, str]):
            idx = argv.index("--mcp-config")
            cfg_path = argv[idx + 1]
            observed["path"] = cfg_path
            observed["exists_during_run"] = os.path.isfile(cfg_path)
            with open(cfg_path, encoding="ascii") as fh:
                observed["payload"] = json.loads(fh.read())
            observed["env"] = dict(env)
            return claude_ok("hello")

        launcher = FakeLauncher(on_launch, self.clock)
        adapter = ClaudeCodeAdapter(
            launcher, self.clock, lambda *_: "sk-ant-secret-key",
            {"PATH": "/usr/bin", "CLAUDE_CODE_OAUTH_TOKEN": "oauth-secret"},
        )
        req = request(engine="claude_code", model="claude-sonnet-4-6", kind="api_key", conn_id="k1",
                      credential_env="ANTHROPIC_API_KEY")
        req["route"]["mcp_socket"] = _sock_path()
        req["route"]["mcp_config_dir"] = self.base
        req["route"]["mcp_env"] = {"ANTHROPIC_API_KEY": "must-not-write", "RECURSION_RUN_ID": "r-cc"}

        res = adapter.run(req, deadline_at=self.clock() + 60.0)
        self.assertEqual(("ok", "hello"), (res["status"], res["text"]))
        self.assertTrue(observed["exists_during_run"])
        payload = observed["payload"]
        assert isinstance(payload, dict)
        server_cfg = payload["mcpServers"]["recursion"]
        self.assertEqual(sys.executable, server_cfg["command"])
        self.assertEqual(["-m", MCP_MODULE, "--socket", _sock_path()], server_cfg["args"])
        self.assertEqual(
            {ENV_CONTROL_SOCKET: _sock_path(), ENV_MCP_EXTENSIONS: "1", "RECURSION_RUN_ID": "r-cc"},
            server_cfg["env"],
        )
        self.assertNotIn("ANTHROPIC_API_KEY", server_cfg["env"])
        self.assertNotIn("CLAUDE_CODE_OAUTH_TOKEN", server_cfg["env"])
        env = observed["env"]
        assert isinstance(env, dict)
        self.assertEqual(observed["path"], env[ENV_MCP_CONFIG])
        self.assertEqual(_sock_path(), env[ENV_CONTROL_SOCKET])
        self.assertEqual(
            {"command": sys.executable, "args": ["-m", MCP_MODULE, "--socket", _sock_path()]},
            json.loads(env[ENV_MCP_COMMAND]),
        )
        self.assertFalse(os.path.exists(str(observed["path"])))
        self.assertEqual([], os.listdir(self.base))

    @_SKIP_SIMWIN
    def test_claude_code_cleans_up_on_every_error_path(self) -> None:
        created_paths: list[str] = []

        def record_path(argv: list[str]) -> None:
            created_paths.append(argv[argv.index("--mcp-config") + 1])

        def make_req() -> dict:
            req = request(engine="claude_code", model="claude-sonnet-4-6", kind="api_key", conn_id="k1",
                          credential_env="ANTHROPIC_API_KEY")
            req["route"]["mcp_socket"] = _sock_path()
            req["route"]["mcp_config_dir"] = self.base
            return req

        # 1. Launcher OSError
        def failing_launcher(argv, *, env, shell=False):
            record_path(argv)
            raise OSError("enoent")

        adapter = ClaudeCodeAdapter(failing_launcher, self.clock, lambda *_: "sk-test", {"PATH": "/usr/bin"})
        self.assertEqual(c.ENGINE_ERROR, adapter.run(make_req(), deadline_at=self.clock() + 60.0)["code"])

        # 2. Protocol error (non-JSON stdout)
        launcher_proto = FakeLauncher(lambda argv, env: (record_path(argv), ["not-json"])[1], self.clock)
        adapter_proto = ClaudeCodeAdapter(launcher_proto, self.clock, lambda *_: "sk-test", {"PATH": "/usr/bin"})
        self.assertEqual(c.PROTOCOL_ERROR, adapter_proto.run(make_req(), deadline_at=self.clock() + 60.0)["code"])

        # 3. Deadline exceeded
        class TimeoutProc:
            def __init__(self) -> None:
                self.fenced: list[str] = []
            def send(self, line: str) -> None: pass
            def close_stdin(self) -> None: pass
            def read_line(self, timeout_s: float): raise Deadline()
            def fence(self, reason: str) -> None: self.fenced.append(reason)

        proc_dl = TimeoutProc()
        adapter_dl = ClaudeCodeAdapter(
            lambda argv, *, env, shell=False: (record_path(argv), proc_dl)[1],
            self.clock, lambda *_: "sk-test", {"PATH": "/usr/bin"},
        )
        self.assertEqual(c.DEADLINE_EXCEEDED, adapter_dl.run(make_req(), deadline_at=self.clock() + 60.0)["code"])
        self.assertEqual(["deadline"], proc_dl.fenced)

        # 4. BaseException (KeyboardInterrupt)
        class InterruptProc(TimeoutProc):
            def read_line(self, timeout_s: float):
                raise KeyboardInterrupt()

        proc_ki = InterruptProc()
        adapter_ki = ClaudeCodeAdapter(
            lambda argv, *, env, shell=False: (record_path(argv), proc_ki)[1],
            self.clock, lambda *_: "sk-test", {"PATH": "/usr/bin"},
        )
        with self.assertRaises(KeyboardInterrupt):
            adapter_ki.run(make_req(), deadline_at=self.clock() + 60.0)
        self.assertEqual(["unexpected_error"], proc_ki.fenced)

        self.assertEqual(4, len(created_paths))
        for path in created_paths:
            self.assertFalse(os.path.exists(path))
        self.assertEqual([], os.listdir(self.base))

    def test_claude_code_refuses_invalid_mcp_before_launching(self) -> None:
        launcher = FakeLauncher(lambda argv, env: claude_ok("ok"), self.clock)
        adapter = ClaudeCodeAdapter(launcher, self.clock, lambda *_: "sk-test", {"PATH": "/usr/bin"})
        for patch in (
            {"inject_mcp": True},
            {"inject_mcp": "yes"},
            {"mcp_socket": "relative.sock"},
            {"mcp_socket": _sock_path(), "mcp_config_dir": os.path.join(self.base, "does-not-exist")},
        ):
            req = request(engine="claude_code", model="claude-sonnet-4-6", kind="api_key", conn_id="k1",
                          credential_env="ANTHROPIC_API_KEY")
            req["route"].update(patch)
            res = adapter.run(req, deadline_at=self.clock() + 60.0)
            self.assertEqual(c.LAUNCH_REFUSED, res["code"], patch)
        self.assertEqual([], launcher.calls)

    @_SKIP_SIMWIN
    def test_codex_injects_valid_toml_c_overrides_before_app_server(self) -> None:
        launcher = FakeLauncher(lambda argv, env: codex_script("codex-ok"), self.clock)
        adapter = CodexAdapter(
            launcher, self.clock, lambda *_: "sk-test",
            {"PATH": "/usr/bin", ENV_CONTROL_SOCKET: _sock_path()},
        )
        req = request(engine="codex", model="gpt-5")
        req["route"]["mcp_config_dir"] = self.base
        res = adapter.run(req, deadline_at=self.clock() + 60.0)
        self.assertEqual(("ok", "codex-ok"), (res["status"], res["text"]))
        argv = launcher.calls[0]["argv"]
        self.assertEqual("app-server", argv[-1])
        self.assertEqual(["codex", "-c", "check_for_update_on_startup=false"], argv[:3])
        c_values = [argv[i + 1] for i in range(len(argv) - 1) if argv[i] == "-c" and argv[i + 1].startswith("mcp_servers.")]
        parsed_toml = tomllib.loads("\n".join(c_values))
        rec = parsed_toml["mcp_servers"]["recursion"]
        self.assertEqual(sys.executable, rec["command"])
        self.assertEqual(["-m", MCP_MODULE, "--socket", _sock_path()], rec["args"])
        self.assertEqual(_sock_path(), rec["env"][ENV_CONTROL_SOCKET])
        self.assertEqual(_sock_path(), launcher.calls[0]["env"][ENV_CONTROL_SOCKET])
        self.assertEqual([], os.listdir(self.base))

    @_SKIP_SIMWIN
    def test_direct_fleet_and_opencode_and_guarded_environment_wiring(self) -> None:
        # Grok, Gemini CLI, Devin direct RouteAdapter engines
        for engine, factory in (
            ("grok", driver_hooks.grok_factory),
            ("gemini_cli", driver_hooks.gemini_cli_factory),
            ("devin", driver_hooks.devin_factory),
        ):
            seen_cfg: dict[str, object] = {}

            def _make_script(argv, env):
                cfg_path = env[ENV_MCP_CONFIG]
                with open(cfg_path, encoding="ascii") as fh:
                    seen_cfg[engine] = tomllib.loads(fh.read()) if engine == "grok" else json.loads(fh.read())
                return [{"type": "result", "status": "ok", "text": f"{engine}-done"}]

            launcher = FakeLauncher(_make_script, self.clock)
            adapter = factory(launcher, self.clock, lambda *_: "sk-test", {"PATH": "/usr/bin"})
            req = request(engine=engine, model="m1", kind="subscription", conn_id="sub-1")
            req["route"]["mcp_socket"] = _sock_path()
            req["route"]["mcp_config_dir"] = self.base
            res = adapter.run(req, deadline_at=self.clock() + 60.0)
            self.assertEqual(("ok", f"{engine}-done"), (res["status"], res["text"]))
            if engine == "grok":
                self.assertIn("recursion", seen_cfg[engine]["mcp_servers"])
                self.assertEqual(os.path.dirname(launcher.calls[0]["env"][ENV_MCP_CONFIG]),
                                 launcher.calls[0]["env"][ENV_GROK_HOME])
            else:
                self.assertIn("recursion", seen_cfg[engine]["mcpServers"])
            self.assertEqual(_sock_path(), launcher.calls[0]["env"][ENV_CONTROL_SOCKET])
            self.assertEqual([], os.listdir(self.base))

        # OpenCode / antigravity / grok_build config generation, OPENCODE_CONFIG, and carrier modes
        self.assertEqual("argv_config_file", injection_mode_for("claude_code"))
        self.assertEqual("argv_toml_override", injection_mode_for("codex"))
        self.assertEqual("native_config_env", injection_mode_for("opencode"))
        self.assertEqual("native_config_env", injection_mode_for("grok"))
        self.assertEqual("native_config_env", injection_mode_for("grok_build"))
        self.assertEqual("inprocess_tool_bridge", injection_mode_for("recursion_loop"))
        for engine in ("opencode", "antigravity", "grok_build", "cursor", "pi", "hermes"):
            req = {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": self.base}}
            with prepare_engine_mcp(engine, req, {}) as inj:
                assert inj.config_path is not None
                with open(inj.config_path, encoding="ascii") as fh:
                    data = tomllib.loads(fh.read()) if engine == "grok_build" else json.loads(fh.read())
                if engine == "opencode":
                    self.assertEqual({"mcp"}, set(data))
                    self.assertNotIn("mcpServers", data)
                    self.assertEqual("local", data["mcp"]["recursion"]["type"])
                    self.assertEqual([sys.executable, "-m", MCP_MODULE, "--socket", _sock_path()],
                                     data["mcp"]["recursion"]["command"])
                    self.assertEqual(inj.config_path, inj.child_env_additions()[ENV_OPENCODE_CONFIG])
                    self.assertEqual(inj.config_path, validate_ephemeral_opencode_config(inj.config_path, expected_socket=_sock_path()))
                elif engine == "grok_build":
                    self.assertEqual({"mcp_servers"}, set(data))
                    self.assertIn("recursion", data["mcp_servers"])
                    self.assertEqual(inj.run_dir, inj.child_env_additions()[ENV_GROK_HOME])
                    self.assertEqual(inj.run_dir, validate_ephemeral_grok_home(inj.run_dir, expected_socket=_sock_path()))
                else:
                    self.assertIn("recursion", data["mcpServers"])
                    self.assertNotIn(ENV_OPENCODE_CONFIG, inj.child_env_additions())
                for k, v in inj.child_env_additions().items():
                    self.assertEqual(v, validate_guarded_mcp_env(k, v))
        # Q12 second-check: daemon guard refuses arbitrary or provider-bearing OPENCODE_CONFIG
        rogue_path = os.path.join(self.base, "provider.json")
        with open(rogue_path, "w", encoding="ascii") as fh:
            fh.write(json.dumps({"provider": {"anthropic": {"auth": "claude-sub"}}}))
        with self.assertRaises(McpInjectionError) as e_path:
            validate_ephemeral_opencode_config(rogue_path)
        self.assertEqual("mcp_opencode_config_untrusted_path", e_path.exception.detail)
        os.unlink(rogue_path)
        with prepare_engine_mcp("opencode", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": self.base}}) as inj:
            assert inj.config_path is not None
            with open(inj.config_path, "w", encoding="ascii") as fh:
                fh.write(json.dumps({"mcp": {"recursion": {}}, "provider": {"evil": True}}))
            with self.assertRaises(McpInjectionError) as e_keys:
                validate_ephemeral_opencode_config(inj.config_path)
            self.assertEqual("mcp_opencode_config_disallowed_keys", e_keys.exception.detail)
        self.assertEqual([], os.listdir(self.base))

    @_SKIP_SIMWIN
    def test_profile_and_wrapper_adapters_run_with_mcp_injection_and_cleanup(self) -> None:
        home = tempfile.mkdtemp(prefix="mcp-rt-home-")
        self.addCleanup(shutil.rmtree, home, True)
        seen_oc: dict[str, object] = {}

        class _OpenCodeProc:
            def __init__(self, lines: list[str]) -> None: self._lines = list(lines)
            def send(self, line: str) -> None: pass
            def close_stdin(self) -> None: pass
            def read_line(self, timeout_s: float): return self._lines.pop(0) if self._lines else None
            def exit_code(self) -> int: return 0
            def fence(self, reason: str) -> None: pass

        def _oc_launcher(argv, *, env, shell=False):
            cfg = env[ENV_OPENCODE_CONFIG]
            with open(cfg, encoding="ascii") as fh:
                seen_oc["cfg"] = json.loads(fh.read())
            seen_oc["env"] = dict(env)
            seen_oc["path"] = cfg
            return _OpenCodeProc([
                json.dumps({"type": "text", "part": {"text": "oc-ok"}}),
                json.dumps({"type": "step_finish", "part": {"reason": "stop", "cost": 0, "tokens": {
                    "input": 10, "output": 5, "reasoning": 0, "cache": {"read": 0, "write": 0},
                }}}),
            ])

        oc_adapter = driver_hooks.opencode_factory(
            _oc_launcher, self.clock, lambda *_: "sk-test", {"PATH": "/usr/bin", "HOME": home},
        )
        oc_req = request(
            engine="opencode", model="openai/gpt-5", kind="api_key", conn_id="k1",
            credential_env="OPENAI_API_KEY", home=home,
            profile={"provider": "openai", "auth": "api_key", "credential_env": "OPENAI_API_KEY"},
        )
        oc_req["route"]["mcp_socket"] = _sock_path()
        oc_req["route"]["mcp_config_dir"] = self.base

        # Guard-refused Claude subscription cleans up ephemeral config before returning
        bad_oc = request(
            engine="opencode", model="openai/gpt-5", kind="api_key", conn_id="k1",
            credential_env="OPENAI_API_KEY", home=home,
            profile={"provider": "claude-agent", "auth": "subscription", "credential_env": "OPENAI_API_KEY"},
        )
        bad_oc["route"]["mcp_socket"] = _sock_path()
        bad_oc["route"]["mcp_config_dir"] = self.base
        self.assertEqual(c.SUBSCRIPTION_ROUTE_REFUSED, oc_adapter.run(bad_oc, deadline_at=self.clock() + 60.0)["code"])
        self.assertEqual([], os.listdir(self.base))

        # Drive full ProfileRouteAdapter.run post-guard handoff (cross-OS via guard shim on Windows)
        def _fake_guard(launcher, argv, engine, profile, env, **kw):
            self.assertNotIn(ENV_OPENCODE_CONFIG, env)
            self.assertNotIn(ENV_MCP_CONFIG, env)
            return None, launcher(argv, env=env, shell=False)

        with mock.patch.object(profile_route, "guard_then_spawn", side_effect=_fake_guard):
            res_oc = oc_adapter.run(oc_req, deadline_at=self.clock() + 60.0)
        self.assertEqual("ok", res_oc["status"], res_oc)
        self.assertEqual("1", seen_oc["env"]["OPENCODE_DISABLE_AUTOUPDATE"])
        self.assertEqual(seen_oc["path"], seen_oc["env"][ENV_OPENCODE_CONFIG])
        self.assertEqual(seen_oc["path"], seen_oc["env"][ENV_MCP_CONFIG])
        self.assertEqual("local", seen_oc["cfg"]["mcp"]["recursion"]["type"])
        self.assertFalse(os.path.exists(str(seen_oc["path"])))

        # Drive full WrapperRouteAdapter.run (cursor) post-guard handoff and cleanup
        seen_cur: dict[str, object] = {}

        def _cur_script(argv, env):
            seen_cur["env"] = dict(env)
            seen_cur["exists"] = os.path.isfile(env[ENV_MCP_CONFIG])
            return [{"type": "result", "status": "ok", "text": "cur-ok"}]

        cur_launcher = FakeLauncher(_cur_script, self.clock)
        pin = WrapperInstall(os.path.join(home, "cursor"), home, PackagePin("0" * 64, ()))
        cur_adapter = driver_hooks.cursor_factory(
            cur_launcher, self.clock, lambda *_: "", {"PATH": "/usr/bin", "HOME": home}, pin=pin,
        )
        cur_req = request(engine="cursor", model="m1", kind="subscription", conn_id="sub-c", home=home)
        cur_req["route"]["mcp_socket"] = _sock_path()
        cur_req["route"]["mcp_config_dir"] = self.base

        def _fake_cur_guard(launcher, argv, env, **kw):
            self.assertNotIn(ENV_MCP_CONFIG, env)
            return None, launcher(argv, env=env, shell=False)

        with mock.patch.object(wrapper_route, "guard_cursor_then_spawn", side_effect=_fake_cur_guard):
            res_cur = cur_adapter.run(cur_req, deadline_at=self.clock() + 60.0)
        self.assertEqual(("ok", "cur-ok"), (res_cur["status"], res_cur["text"]))
        self.assertTrue(seen_cur["exists"])
        self.assertEqual(_sock_path(), seen_cur["env"][ENV_CONTROL_SOCKET])
        self.assertFalse(os.path.exists(seen_cur["env"][ENV_MCP_CONFIG]))
        self.assertEqual([], os.listdir(self.base))

    @unittest.skipUnless(_IS_NATIVE_POSIX, "subscription_routes launch_env requires POSIX")
    def test_fleet_guarded_environment_preserves_valid_and_refuses_forged_mcp_env(self) -> None:
        home = tempfile.mkdtemp(prefix="mcp-home-")
        os.chmod(home, 0o700)
        self.addCleanup(shutil.rmtree, home, True)
        with prepare_engine_mcp("opencode", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": self.base}}) as inj:
            env = {"PATH": "/usr/bin", "HOME": home, "OPENCODE_DISABLE_AUTOUPDATE": "1", **inj.child_env_additions()}
            _, launched, _ = guarded_environment(
                "opencode", self.base, env,
                private_dir_fn=lambda p: p, refused_fn=lambda detail: c.RouteError(c.LAUNCH_REFUSED, detail),
            )
            self.assertEqual(_sock_path(), launched[ENV_CONTROL_SOCKET])
            self.assertEqual(inj.config_path, launched[ENV_MCP_CONFIG])
            self.assertEqual("1", launched["OPENCODE_DISABLE_AUTOUPDATE"])
        bad_env = {"PATH": "/usr/bin", "HOME": home, ENV_MCP_CONFIG: "/tmp/not-json.txt"}
        with self.assertRaises(c.RouteError):
            guarded_environment(
                "opencode", self.base, bad_env,
                private_dir_fn=lambda p: p, refused_fn=lambda detail: c.RouteError(c.LAUNCH_REFUSED, detail),
            )


class DirectLoopMcpBridgeTest(unittest.TestCase):
    def test_direct_loop_adapter_executes_live_recursion_mcp_tool_round(self) -> None:
        api = ScriptedAPI([
            {"method": "run.list", "params": {"limit": 5}, "answer": {"code": "ok", "runs": [{"run_id": "run-7"}]}},
        ])
        seen_payloads: list[dict] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                seen_payloads.append(body)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                if len(seen_payloads) == 1:
                    chunk = {
                        "choices": [{
                            "delta": {
                                "tool_calls": [{
                                    "index": 0,
                                    "id": "call_mcp_1",
                                    "function": {"name": "recursion_run_list", "arguments": '{"limit": 5}'},
                                }]
                            },
                            "finish_reason": None,
                        }],
                    }
                    done = {"choices": [{"delta": {}, "finish_reason": "tool_calls"}]}
                    self.wfile.write(f"data: {json.dumps(chunk)}\n\ndata: {json.dumps(done)}\n\ndata: [DONE]\n\n".encode())
                else:
                    tool_msgs = [m for m in body["messages"] if m.get("role") == "tool"]
                    tool_data = json.loads(tool_msgs[-1]["content"])
                    reply = f"runs={len(tool_data.get('runs', []))}"
                    chunk = {"choices": [{"delta": {"content": reply}, "finish_reason": None}]}
                    done = {"choices": [{"delta": {}, "finish_reason": "stop"}]}
                    self.wfile.write(f"data: {json.dumps(chunk)}\n\ndata: {json.dumps(done)}\n\ndata: [DONE]\n\n".encode())

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), thread.join(timeout=2.0)))

        policy = EgressPolicy(allow_loopback_http=True)
        clock = FakeClock()
        adapter = RecursionLoopAdapter(
            lambda *a, **kw: None,
            clock,
            lambda *_: "",
            {},
            endpoint=f"http://127.0.0.1:{port}/v1/chat/completions",
            egress_policy=policy,
            mcp_api=api,
            tools=[{"name": "custom_echo", "description": "echo", "parameters": {"type": "object", "properties": {}}}],
            tool_executor=lambda name, args: {"custom": name, "args": dict(args)},
        )
        req = request(engine="recursion_loop", model="local-m1", kind="subscription", conn_id="local")
        res = adapter.run(req, deadline_at=clock() + 60.0)
        self.assertEqual(("ok", "runs=1"), (res["status"], res["text"]))
        self.assertEqual(2, len(seen_payloads))
        advertised = {t["function"]["name"] for t in seen_payloads[0]["tools"]}
        self.assertIn("recursion_run_list", advertised)
        self.assertIn("custom_echo", advertised)
        api.assert_done(self)

    def test_direct_loop_bridge_fallback_and_fail_closed_refusal(self) -> None:
        api = ScriptedAPI([])
        bridge = build_direct_loop_mcp_bridge(
            api=api,
            fallback_executor=lambda name, args: {"echo": name, "x": args.get("x")},
        )
        self.assertIn("recursion_run_list", bridge.tool_names)
        self.assertEqual({"echo": "user_tool", "x": 9}, bridge.tool_executor("user_tool", {"x": 9}))

        session = DirectLoopSession(
            endpoint="http://127.0.0.1:1/v1/chat/completions",
            model="local-m1",
            config=DirectLoopConfig(tools=({"name": "user_tool", "parameters": {"type": "object", "properties": {}}},)),
            mcp_bridge=bridge,
        )
        tool_names = {t["name"] for t in session.tools}
        self.assertIn("recursion_run_list", tool_names)
        self.assertIn("user_tool", tool_names)

        clock = FakeClock()
        adapter = RecursionLoopAdapter(
            lambda *a, **kw: None, clock, lambda *_: "", {},
            endpoint="http://127.0.0.1:1/v1/chat/completions",
        )
        req = request(engine="recursion_loop", model="local-m1", kind="subscription", conn_id="local")
        req["route"]["inject_mcp"] = True
        self.assertEqual(c.LAUNCH_REFUSED, adapter.run(req, deadline_at=clock() + 60.0)["code"])


class ControlMcpSocketCliTest(unittest.TestCase):
    def test_main_accepts_socket_arg_and_forwards_env(self) -> None:
        seen_envs: list[dict] = []

        def fake_check(environ):
            seen_envs.append(dict(environ))
            raise socket_check.SocketCheckFailed("socket_missing")

        err = io.StringIO()
        rc = mcp_entry.main(
            ["--socket", _sock_path()],
            environ={"XDG_RUNTIME_DIR": "/run/user/1000"},
            stdin=io.BytesIO(),
            stdout=io.BytesIO(),
            stderr=err,
            check=fake_check,
        )
        self.assertEqual(mcp_entry.EXIT_REFUSED, rc)
        self.assertEqual(1, len(seen_envs))
        self.assertEqual(_sock_path(), seen_envs[0][ENV_CONTROL_SOCKET])
        self.assertEqual("/run/user/1000", seen_envs[0]["XDG_RUNTIME_DIR"])

    def test_main_refuses_malformed_socket_args_without_calling_check(self) -> None:
        def never(_env):
            raise AssertionError("check must not run on usage error")

        for bad_argv in (
            ["--socket"],
            ["--socket", ""],
            ["--socket", "-evil"],
            ["--socket", "/tmp/a\x00b"],
            ["--socket", _sock_path(), "--extra"],
            ["--stdio"],
        ):
            with self.subTest(argv=bad_argv):
                err = io.StringIO()
                rc = mcp_entry.main(bad_argv, stdin=io.BytesIO(), stdout=io.BytesIO(), stderr=err, check=never)
                self.assertEqual(mcp_entry.EXIT_USAGE, rc)
                self.assertEqual("usage", json.loads(err.getvalue().splitlines()[0])["code"])

    @unittest.skipUnless(os.name == "nt", "Windows platform refusal check for RECURSION_CONTROL_SOCKET")
    def test_windows_locate_refuses_socket_override(self) -> None:
        with self.assertRaises(socket_check.SocketCheckFailed) as caught:
            socket_check.locate({ENV_CONTROL_SOCKET: _sock_path()})
        self.assertEqual("platform_unsupported", caught.exception.reason)


if __name__ == "__main__":
    unittest.main()
