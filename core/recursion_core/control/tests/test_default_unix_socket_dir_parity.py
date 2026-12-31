"""Exercise the LaunchAgent and local-serve socket choices on any test host."""

import io
import json
import os
import plistlib
import posixpath
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core import hostos
from recursion_core.control import _lean, client
from recursion_core.control.tests.test_lean_parity import FakeHost, TABLE, daemon_for
from recursion_core.daemon import _crossos_cli, control_adapter
from recursion_core.daemon_install import launchd


HOME = "/Users/alice"
LOCAL = HOME + "/Library/Application Support/Recursion/runtime"
RUNTIME = "/tmp/recursion-1000"
INSTALLED = RUNTIME + "/recursion"


class UnixSocketDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.paths = set()
        self.platform = SimpleNamespace(platform="darwin")
        self.posix = SimpleNamespace(
            name="posix", getuid=lambda: 1000, geteuid=lambda: 1000, fsencode=os.fsencode, fspath=os.fspath,
            path=SimpleNamespace(join=posixpath.join, exists=self.paths.__contains__, expanduser=lambda _: HOME),
            O_RDONLY=0, O_DIRECTORY=1, O_NOFOLLOW=2, O_CLOEXEC=4,
            open=self.open_directory, close=lambda fd: None,
            fstat=lambda fd: SimpleNamespace(st_uid=1000, st_mode=0o40700),
        )
        for module in (_lean, client, hostos, _crossos_cli):
            self.enterContext(patch.object(module, "os", self.posix))
        for module in (_lean, hostos, _crossos_cli):
            self.enterContext(patch.object(module, "sys", self.platform))

    def open_directory(self, path, flags):
        if path not in self.paths:
            raise FileNotFoundError(path)
        return 3

    def test_lean_commands_reach_the_installed_launch_agent(self):
        args = ("/opt/recursion/bin/python", "-I", "-X", "gil=0", "-m", "recursion_core.daemon")
        plist = plistlib.loads(launchd.render_plist(args, launchd.LABEL))
        env = {"HOME": HOME, **plist["EnvironmentVariables"]}
        self.assertNotIn("XDG_RUNTIME_DIR", env)
        # daemon.__main__ prepares the private runtime before compose_control binds.
        self.paths.add(RUNTIME)
        directory = control_adapter.socket_directory(env)
        self.assertEqual(directory, INSTALLED)
        endpoint = directory + "/control.sock"
        self.paths.update((directory, endpoint))
        self.assertEqual(client.socket_path({"HOME": HOME}), endpoint)
        daemon = daemon_for(TABLE)

        def connect(path, timeout_s):
            if path != endpoint:
                raise FileNotFoundError(path)
            return daemon.connect(path, timeout_s=timeout_s)

        host = FakeHost(daemon, environ={"HOME": HOME}, platform="darwin")
        host.connect = connect
        for argv, code in ((["ping"], "ok"), (["status", "r1"], "ok"), (["stop", "r1"], "stopped")):
            with self.subTest(argv=argv):
                out = io.StringIO()
                status = _lean.try_run(argv, host=host, out=out)
                self.assertEqual((status, json.loads(out.getvalue())["code"]), (0, code))

    def test_clients_find_local_serve(self):
        for platform, default in (("linux", "/run/user/1000/recursion"), ("darwin", LOCAL)):
            self.platform.platform = platform
            for value in (None, "", "  ", "/private/run", " /private/run/ "):
                with self.subTest(platform=platform, xdg=value):
                    self.paths.clear()
                    env = {"HOME": HOME}
                    if value is not None:
                        env["XDG_RUNTIME_DIR"] = value
                    expected = "/private/run/recursion" if value and value.strip() else default
                    _, directory = _crossos_cli.default_local_dirs(env)
                    self.assertEqual(directory, expected)
                    endpoint = directory + "/control.sock"
                    self.paths.update((directory, endpoint))
                    bind = INSTALLED if directory == LOCAL else directory
                    self.assertEqual(control_adapter.socket_directory(env), bind)
                    self.assertEqual(client.socket_path(env), endpoint)
                    self.assertEqual(_lean.socket_path(_lean.Host(env)), endpoint)

    def test_launch_agent_binds_its_own_directory_while_local_serve_is_running(self):
        env = {"HOME": HOME}
        self.paths.update((RUNTIME, LOCAL, LOCAL + "/control.sock"))
        self.assertEqual(client.socket_path(env), LOCAL + "/control.sock")
        self.assertEqual(_lean.socket_path(_lean.Host(env)), LOCAL + "/control.sock")
        self.assertEqual(control_adapter.socket_directory(env), INSTALLED)

    def test_darwin_socket_precedence(self):
        self.paths.update((RUNTIME, INSTALLED, INSTALLED + "/control.sock", LOCAL, LOCAL + "/control.sock"))
        for env, expected in (({"HOME": HOME}, INSTALLED),
                              ({"HOME": HOME, "XDG_RUNTIME_DIR": "/private/run"}, "/private/run/recursion")):
            with self.subTest(env=env):
                endpoint = expected + "/control.sock"
                self.assertEqual(client.socket_path(env), endpoint)
                self.assertEqual(_lean.socket_path(_lean.Host(env)), endpoint)

    def test_darwin_refuses_a_nonprivate_selected_directory(self):
        self.posix.fstat = lambda fd: SimpleNamespace(st_uid=1000, st_mode=0o40755)
        env = {"HOME": HOME}
        for directory in (LOCAL, RUNTIME):
            with self.subTest(directory=directory):
                self.paths.add(directory)
                with self.assertRaises(hostos.RuntimeDirRefused):
                    client.socket_path(env)
                self.assertEqual(_lean.call("ping", None, host=_lean.Host(env)), {
                    "code": "control_api_unavailable", "delivered": False, "detail": "runtime_dir_refused",
                })

    def test_no_home_keeps_the_installed_default(self):
        for env in ({}, {"XDG_RUNTIME_DIR": ""}):
            with self.subTest(env=env):
                self.assertEqual(client.socket_path(env), INSTALLED + "/control.sock")
                self.assertEqual(_lean.socket_path(_lean.Host(env)), INSTALLED + "/control.sock")


if __name__ == "__main__":
    unittest.main()
