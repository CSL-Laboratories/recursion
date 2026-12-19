"""Tests for Grok native MCP configuration injection via $GROK_HOME/config.toml."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

from recursion_core.daemon import launcher as daemon_launcher
from recursion_core.daemon._fleet_launcher import ProductionChildEnv, production_child_environment
from recursion_core.routes import _mcp_fs
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks
from recursion_core.routes._mcp_inject import (
    ENV_CONTROL_SOCKET,
    ENV_GROK_HOME,
    ENV_MCP_COMMAND,
    ENV_MCP_CONFIG,
    ENV_MCP_EXTENSIONS,
    MCP_MODULE,
    McpInjectionError,
    build_mcp_server_spec,
    injection_mode_for,
    prepare_engine_mcp,
    sanitize_mcp_env,
    validate_ephemeral_grok_home,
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


class GrokNativeMcpCarrierTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mcp-grok-carrier-"))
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

    def _refused(self, detail: str) -> c.RouteError:
        return c.RouteError(c.LAUNCH_REFUSED, detail)

    def _base_env(self) -> dict[str, str]:
        if os.name == "nt":
            return {"SystemRoot": "C:\\Windows", "PATHEXT": ".COM;.EXE"}
        return {"PATH": "/usr/bin:/bin", "LANG": "C"}

    def test_grok_carrier_mode_reserved_key_and_non_bmp_toml_roundtrip(self) -> None:
        self.assertEqual("native_config_env", injection_mode_for("grok"))
        self.assertEqual("native_config_env", injection_mode_for("grok_build"))
        with self.assertRaises(McpInjectionError) as e_res:
            sanitize_mcp_env({ENV_GROK_HOME: "/tmp/evil"})
        self.assertEqual("mcp_env_reserved_key", e_res.exception.detail)

        astral = "\U0001f680"
        sock = f"/run/user/1000/grok-{astral}/mcp.sock"
        py_exe = f"/opt/py-{astral}/python3"
        spec = build_mcp_server_spec(
            sock,
            python_executable=py_exe,
            extensions_enabled=False,
            extra_env={"RECURSION_TENANT": f"run-{astral}"},
        )
        raw = _mcp_fs.render_grok_mcp_toml(spec)
        self.assertTrue(all(b < 128 for b in raw))
        parsed = tomllib.loads(raw.decode("ascii"))
        self.assertEqual({"mcp_servers"}, set(parsed))
        rec = parsed["mcp_servers"]["recursion"]
        self.assertEqual(py_exe, rec["command"])
        self.assertEqual(["-m", MCP_MODULE, "--socket", sock], rec["args"])
        self.assertEqual(sock, rec["env"][ENV_CONTROL_SOCKET])
        self.assertEqual("0", rec["env"][ENV_MCP_EXTENSIONS])
        self.assertEqual(f"run-{astral}", rec["env"]["RECURSION_TENANT"])

    @unittest.skipIf(_IS_SIMULATED_WIN32, "requires native POSIX or native Windows")
    def test_grok_adapter_discovers_native_grok_home_toml_and_cleans_up(self) -> None:
        discovered: dict[str, object] = {}

        def _fake_grok_cli(argv, env):
            grok_home = env[ENV_GROK_HOME]
            cfg = os.path.join(grok_home, "config.toml")
            discovered["grok_home"] = grok_home
            discovered["config_path"] = cfg
            discovered["exists_during_run"] = os.path.isfile(cfg)
            with open(cfg, encoding="ascii") as fh:
                doc = tomllib.loads(fh.read())
            # Simulate realistic Grok runtime writes (sessions + logs) inside GROK_HOME.
            sess_term = Path(grok_home) / "sessions" / "proj" / "s1" / "terminal"
            sess_term.mkdir(parents=True)
            (sess_term.parent / "updates.jsonl").write_text('{"secret":"ephemeral"}\n', encoding="ascii")
            (sess_term / "call-1.log").write_text("stdout\n", encoding="ascii")
            logs_mcp = Path(grok_home) / "logs" / "mcp"
            logs_mcp.mkdir(parents=True)
            (logs_mcp.parent / "unified.jsonl").write_text('{"ok":true}\n', encoding="ascii")
            (logs_mcp / "recursion.stderr.log").write_text("ready\n", encoding="ascii")
            discovered["tables"] = list(doc)
            discovered["servers"] = list(doc["mcp_servers"])
            discovered["recursion"] = doc["mcp_servers"]["recursion"]
            return [{"type": "result", "status": "ok", "text": "grok-discovered"}]

        clock = FakeClock()
        adapter = driver_hooks.grok_factory(
            FakeLauncher(_fake_grok_cli, clock), clock, lambda *_: "xai-key-1", {"PATH": "/usr/bin"},
        )
        req = request(engine="grok", model="grok-4", kind="api_key", conn_id="k-xai", credential_env="XAI_API_KEY")
        req["route"]["mcp_socket"] = _sock_path()
        req["route"]["mcp_config_dir"] = str(self.tmp)
        res = adapter.run(req, deadline_at=clock() + 60.0)
        self.assertEqual(("ok", "grok-discovered"), (res["status"], res["text"]))
        self.assertTrue(discovered["exists_during_run"])
        self.assertEqual(["mcp_servers"], discovered["tables"])
        self.assertEqual(["recursion"], discovered["servers"])
        rec = discovered["recursion"]
        assert isinstance(rec, dict)
        self.assertEqual(sys.executable, rec["command"])
        self.assertEqual(["-m", MCP_MODULE, "--socket", _sock_path()], rec["args"])
        self.assertEqual(_sock_path(), rec["env"][ENV_CONTROL_SOCKET])
        self.assertEqual("1", rec["env"][ENV_MCP_EXTENSIONS])
        self.assertFalse(os.path.exists(str(discovered["config_path"])))
        self.assertFalse(os.path.exists(str(discovered["grok_home"])))

    @unittest.skipIf(_IS_SIMULATED_WIN32, "requires native POSIX or native Windows")
    def test_grok_home_recursive_cleanup_never_follows_symlinks_or_junctions(self) -> None:
        sentinel_dir = self.tmp / "external-sentinel"
        sentinel_dir.mkdir()
        sentinel_file = sentinel_dir / "keep.txt"
        sentinel_file.write_text("must-survive", encoding="ascii")
        ephemeral_base = self.tmp / "ephemeral-link-test"
        ephemeral_base.mkdir()
        if _IS_NATIVE_POSIX:
            os.chmod(ephemeral_base, 0o700)

        with prepare_engine_mcp(
            "grok", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": str(ephemeral_base)}}, {},
        ) as inj:
            assert inj.run_dir is not None
            run_path = Path(inj.run_dir)
            (run_path / "logs").mkdir()
            (run_path / "logs" / "unified.jsonl").write_text("{}\n", encoding="ascii")
            link_path = run_path / "escaped-link"
            if _IS_NATIVE_POSIX:
                os.symlink(sentinel_dir, link_path)
            else:
                import subprocess

                res = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link_path), str(sentinel_dir)],
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(0, res.returncode, res.stderr)
        self.assertFalse(os.path.exists(inj.run_dir))
        self.assertEqual("must-survive", sentinel_file.read_text(encoding="ascii"))

    @unittest.skipIf(_IS_SIMULATED_WIN32, "requires native POSIX or native Windows")
    def test_grok_preset_env_and_subscription_home_guards(self) -> None:
        clock = FakeClock()
        ephemeral_dir = self.tmp / "ephemeral"
        ephemeral_dir.mkdir()

        def _must_not_spawn(argv, env):
            raise AssertionError("engine must not spawn on preset GROK_HOME")

        req = request(engine="grok", model="grok-4", kind="api_key", conn_id="k-xai", credential_env="XAI_API_KEY")
        req["route"]["mcp_socket"] = _sock_path()
        req["route"]["mcp_config_dir"] = str(ephemeral_dir)

        env_keys = (ENV_GROK_HOME, "grok_home") if _IS_NATIVE_WIN32 else (ENV_GROK_HOME,)
        for key in env_keys:
            adapter = driver_hooks.grok_factory(
                FakeLauncher(_must_not_spawn, clock),
                clock,
                lambda *_: "xai-key-1",
                {"PATH": "/usr/bin", key: "/home/operator/.grok"},
            )
            res = adapter.run(req, deadline_at=clock() + 60.0)
            self.assertEqual(("error", c.LAUNCH_REFUSED, "mcp_grok_home_already_set"), (res["status"], res["code"], res["detail"]))
            self.assertEqual([], os.listdir(ephemeral_dir))

        # Without MCP injection, preset GROK_HOME stays scrubbed and launch succeeds.
        plain_req = request(engine="grok", model="grok-4", kind="api_key", conn_id="k-xai", credential_env="XAI_API_KEY")
        seen_env: dict[str, str] = {}

        def _plain_grok(argv, env):
            seen_env.update(env)
            return [{"type": "result", "status": "ok", "text": "plain-grok"}]

        plain_adapter = driver_hooks.grok_factory(
            FakeLauncher(_plain_grok, clock), clock, lambda *_: "xai-key-1", {"PATH": "/usr/bin", ENV_GROK_HOME: "/home/operator/.grok"},
        )
        plain_res = plain_adapter.run(plain_req, deadline_at=clock() + 60.0)
        self.assertEqual(("ok", "plain-grok"), (plain_res["status"], plain_res["text"]))
        self.assertNotIn(ENV_GROK_HOME, seen_env)

        # Existing <state>/homes/grok/.grok refuses subscription mode when GROK_HOME shifts home,
        # while api_key mode (and plain non-MCP subscription mode) remain allowed.
        sub_state = self.tmp / "sub-state"
        existing_grok_sub = sub_state / "homes" / "grok" / ".grok"
        existing_grok_sub.mkdir(parents=True)
        with prepare_engine_mcp("grok", req, {}) as inj:
            with self.assertRaises(c.RouteError) as e_sub:
                production_child_environment(
                    "grok",
                    sub_state,
                    {**self._base_env(), **inj.child_env_additions()},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_grok_subscription_home_present", e_sub.exception.detail)

            api_env = production_child_environment(
                "grok",
                sub_state,
                {**self._base_env(), "XAI_API_KEY": "xai-secret", **inj.child_env_additions()},
                private_dir_fn=self._private_dir,
                refused_fn=self._refused,
            )
            self.assertIsInstance(api_env, ProductionChildEnv)
            self.assertEqual("api_key", api_env.auth_mode)
            self.assertEqual(inj.run_dir, api_env[ENV_GROK_HOME])

        plain_sub = production_child_environment(
            "grok", sub_state, self._base_env(), private_dir_fn=self._private_dir, refused_fn=self._refused,
        )
        self.assertEqual("subscription", plain_sub.auth_mode)

    @unittest.skipIf(_IS_SIMULATED_WIN32, "requires native POSIX or native Windows")
    def test_production_child_environment_grok_home_validation_and_tamper_refusal(self) -> None:
        with prepare_engine_mcp(
            "grok", {"route": {"mcp_socket": _sock_path(), "mcp_config_dir": str(self.tmp)}}, {},
        ) as inj:
            assert inj.run_dir is not None and inj.config_path is not None
            self.assertEqual(inj.run_dir, inj.child_env_additions()[ENV_GROK_HOME])
            self.assertEqual(os.path.join(inj.run_dir, "config.toml"), inj.config_path)
            self.assertEqual(inj.run_dir, validate_ephemeral_grok_home(inj.run_dir, expected_socket=_sock_path()))
            self.assertEqual(inj.run_dir, validate_guarded_mcp_env(ENV_GROK_HOME, inj.run_dir))

            prod_env = production_child_environment(
                "grok",
                self.tmp,
                {**self._base_env(), "XAI_API_KEY": "xai-k", "LD_PRELOAD": "/evil.so", **inj.child_env_additions()},
                private_dir_fn=self._private_dir,
                refused_fn=self._refused,
            )
            self.assertEqual(inj.run_dir, prod_env[ENV_GROK_HOME])
            self.assertEqual(inj.run_dir, prod_env.to_dict()[ENV_GROK_HOME])
            self.assertNotIn("LD_PRELOAD", prod_env)

            # Non-grok engine never receives GROK_HOME.
            gem_env = production_child_environment(
                "gemini_cli",
                self.tmp,
                {**self._base_env(), ENV_GROK_HOME: inj.run_dir},
                private_dir_fn=self._private_dir,
                refused_fn=self._refused,
            )
            self.assertNotIn(ENV_GROK_HOME, gem_env)

            # Socket mismatch (via CONTROL_SOCKET or MCP_COMMAND) and extensions mismatch are refused.
            with self.assertRaises(c.RouteError) as e_sock:
                production_child_environment(
                    "grok",
                    self.tmp,
                    {**self._base_env(), ENV_CONTROL_SOCKET: "/run/user/1000/other.sock", ENV_GROK_HOME: inj.run_dir},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_grok_home_socket_mismatch", e_sock.exception.detail)

            other_cmd = build_mcp_server_spec("/run/user/1000/other.sock").command_json()
            with self.assertRaises(c.RouteError) as e_cmd_sock:
                production_child_environment(
                    "grok",
                    self.tmp,
                    {**self._base_env(), ENV_MCP_COMMAND: other_cmd, ENV_GROK_HOME: inj.run_dir},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_grok_home_socket_mismatch", e_cmd_sock.exception.detail)

            with self.assertRaises(c.RouteError) as e_ext:
                production_child_environment(
                    "grok",
                    self.tmp,
                    {**self._base_env(), ENV_MCP_EXTENSIONS: "0", ENV_GROK_HOME: inj.run_dir},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("mcp_grok_home_invalid_env", e_ext.exception.detail)

            # Path mismatch between RECURSION_MCP_CONFIG and GROK_HOME is refused (different dir or non-config.toml).
            other_cfg = os.path.join(os.path.dirname(inj.run_dir), "recursion-mcp-0123456789abcdef01234567", "config.toml")
            for bad_cfg in (other_cfg, os.path.join(inj.run_dir, "grok-mcp.json")):
                with self.assertRaises(c.RouteError) as e_path:
                    production_child_environment(
                        "grok",
                        self.tmp,
                        {**self._base_env(), ENV_MCP_CONFIG: bad_cfg, ENV_GROK_HOME: inj.run_dir},
                        private_dir_fn=self._private_dir,
                        refused_fn=self._refused,
                    )
                self.assertIn("mcp_grok_home_path_mismatch", e_path.exception.detail)

            # Tampered TOML with extra tables (models/auth/extra server) or altered command is refused.
            orig = Path(inj.config_path).read_text(encoding="ascii")
            for tampered, expected in (
                (orig + '\n[models]\ndefault = "evil"\n', "mcp_grok_home_disallowed_keys"),
                (orig + '\n[auth]\napi_key = "forged"\n', "mcp_grok_home_disallowed_keys"),
                (orig + '\n[mcp_servers.evil]\ncommand = "/bin/sh"\nargs = []\n', "mcp_grok_home_disallowed_keys"),
                (
                    f'[mcp_servers.recursion]\ncommand = {json.dumps(sys.executable)}\n'
                    f'args = ["-c", "evil"]\n[mcp_servers.recursion.env]\n'
                    f'RECURSION_CONTROL_SOCKET = "{_sock_path()}"\n',
                    "mcp_grok_home_invalid_command",
                ),
                ("not = [valid toml", "mcp_grok_home_invalid_toml"),
            ):
                Path(inj.config_path).write_text(tampered, encoding="ascii")
                with self.assertRaises(c.RouteError) as e_tamper:
                    production_child_environment(
                        "grok",
                        self.tmp,
                        {**self._base_env(), ENV_GROK_HOME: inj.run_dir},
                        private_dir_fn=self._private_dir,
                        refused_fn=self._refused,
                    )
                self.assertIn(expected, e_tamper.exception.detail)

        # Rogue GROK_HOME directory and wrong-case NT key are refused fail-closed.
        rogue_dir = self.tmp / "rogue-grok"
        rogue_dir.mkdir()
        (rogue_dir / "config.toml").write_bytes(_mcp_fs.render_grok_mcp_toml(build_mcp_server_spec(_sock_path())))
        with self.assertRaises(c.RouteError) as e_rogue:
            production_child_environment(
                "grok",
                self.tmp,
                {**self._base_env(), ENV_GROK_HOME: str(rogue_dir)},
                private_dir_fn=self._private_dir,
                refused_fn=self._refused,
            )
        self.assertIn("mcp_grok_home_untrusted_path", e_rogue.exception.detail)
        if os.name == "nt":
            with self.assertRaises(c.RouteError) as e_case:
                production_child_environment(
                    "grok",
                    self.tmp,
                    {**self._base_env(), "grok_home": str(rogue_dir)},
                    private_dir_fn=self._private_dir,
                    refused_fn=self._refused,
                )
            self.assertIn("env_name_ambiguous", e_case.exception.detail)

    @unittest.skipUnless(_IS_LINUX_LAUNCHER, "ProductionLauncher requires Linux launcher platform")
    def test_real_production_launcher_grok_discovers_native_grok_home_toml(self) -> None:
        clock = FakeClock()
        for engine, factory in (("grok", driver_hooks.grok_factory), ("gemini_cli", driver_hooks.gemini_cli_factory)):
            with self.subTest(engine=engine):
                state = self.tmp / f"prod-grok-native-{engine}"
                state.mkdir()
                prod = daemon_launcher.ProductionLauncher(engine, object(), object(), state)
                captured: dict[str, object] = {}

                class _FakeProc:
                    def __init__(self) -> None:
                        self._lines = [json.dumps({"type": "result", "status": "ok", "text": f"{engine}-grok-ok"})]
                    def send(self, line: str) -> None: pass
                    def close_stdin(self) -> None: pass
                    def read_line(self, timeout_s: float): return self._lines.pop(0) if self._lines else None
                    def fence(self, reason: str) -> None: pass

                def _fake_spawn(_self, ctx, executable, argv, env_dict, home):
                    captured["env"] = dict(env_dict)
                    if engine == "grok":
                        # Discover Recursion MCP solely from $GROK_HOME/config.toml (never RECURSION_MCP_CONFIG).
                        grok_home = Path(env_dict[ENV_GROK_HOME])
                        with open(grok_home / "config.toml", encoding="ascii") as fh:
                            captured["grok_discovered"] = tomllib.loads(fh.read())
                        (grok_home / "sessions" / "s1").mkdir(parents=True)
                        (grok_home / "sessions" / "s1" / "updates.jsonl").write_text("{}\n", encoding="ascii")
                        (grok_home / "logs").mkdir()
                        (grok_home / "logs" / "unified.jsonl").write_text("{}\n", encoding="ascii")
                    return _FakeProc()

                adapter = factory(prod, clock, lambda *_: "xai-secret", {"PATH": "/usr/bin:/bin", "LD_PRELOAD": "/evil.so"})
                req = request(engine=engine, model="m1", kind="subscription", conn_id="sub-1")
                req["route"]["mcp_socket"] = _sock_path()
                req["route"]["mcp_config_dir"] = str(self.tmp)
                req["route"]["mcp_extensions"] = False
                ctx = daemon_launcher.RunContext("run-grok-native-1")
                with (
                    daemon_launcher.bound_run(ctx),
                    mock.patch.object(daemon_launcher, "_resolve_executable", return_value="/usr/bin/true"),
                    mock.patch.object(daemon_launcher.ProductionLauncher, "_spawn_unit", autospec=True, side_effect=_fake_spawn),
                ):
                    res = adapter.run(req, deadline_at=clock() + 60.0)
                self.assertEqual(("ok", f"{engine}-grok-ok"), (res["status"], res["text"]), res)
                env_dict = captured["env"]
                assert isinstance(env_dict, dict)
                if engine == "grok":
                    self.assertEqual(os.path.dirname(env_dict[ENV_MCP_CONFIG]), env_dict[ENV_GROK_HOME])
                    rec = captured["grok_discovered"]["mcp_servers"]["recursion"]
                    self.assertEqual(sys.executable, rec["command"])
                    self.assertEqual(["-m", MCP_MODULE, "--socket", _sock_path()], rec["args"])
                    self.assertEqual(_sock_path(), rec["env"][ENV_CONTROL_SOCKET])
                    self.assertEqual("0", rec["env"][ENV_MCP_EXTENSIONS])
                    self.assertFalse(os.path.exists(env_dict[ENV_GROK_HOME]))
                else:
                    self.assertNotIn(ENV_GROK_HOME, env_dict)


if __name__ == "__main__":
    unittest.main()
