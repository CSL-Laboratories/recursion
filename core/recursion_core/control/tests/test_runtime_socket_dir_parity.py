"""The local daemon and lean control verbs must address the same Unix socket."""

import ntpath
import os
import posixpath
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import _lean
from recursion_core.daemon import _crossos_cli as cli


class RuntimeSocketDirParityTests(unittest.TestCase):
    def setUp(self):
        # Supply POSIX path and ownership primitives even under simulated Windows.
        posix = SimpleNamespace(
            name="posix", path=posixpath, getuid=lambda: 501, geteuid=lambda: 501,
            fsencode=os.fsencode, fspath=os.fspath, O_NOFOLLOW=1, O_DIRECTORY=2,
        )
        self.enterContext(mock.patch.object(cli, "os", posix))
        self.enterContext(mock.patch.object(_lean, "os", posix))
        self.private = mock.Mock(return_value=(True, True, True))

    def assertSocket(self, platform, env, expected):
        with mock.patch.object(cli, "sys", SimpleNamespace(platform=platform)):
            _, directory = cli.default_local_dirs(env)
        host = _lean.Host(environ=env, platform=platform)
        host.private_dir_state = self.private
        self.assertEqual(_lean.socket_path(host), posixpath.join(directory, "control.sock"))
        self.assertEqual(directory, expected)

    def test_linux_without_xdg(self):
        for env in ({}, {"XDG_RUNTIME_DIR": ""}, {"XDG_RUNTIME_DIR": "  "}):
            with self.subTest(env=env):
                self.assertSocket("linux", env, "/run/user/501/recursion")

    def test_darwin_without_xdg(self):
        directory = "/Users/alice/Library/Application Support/Recursion/runtime"
        for env in ({}, {"XDG_RUNTIME_DIR": ""}, {"XDG_RUNTIME_DIR": "  "}):
            with self.subTest(env=env):
                self.assertSocket("darwin", {"HOME": "/Users/alice", **env}, directory)
                self.private.assert_called_with(directory)

    def test_xdg_is_the_parent_on_both_platforms(self):
        for platform in ("darwin", "linux"):
            with self.subTest(platform=platform):
                env = {"HOME": "/home/user", "XDG_RUNTIME_DIR": "/private/run/"}
                self.assertSocket(platform, env, "/private/run/recursion")

    def test_darwin_refuses_nonprivate_default(self):
        self.private.return_value = (True, True, False)
        host = _lean.Host(environ={"HOME": "/Users/alice"}, platform="darwin")
        host.private_dir_state = self.private
        with self.assertRaises(_lean._Unavailable) as caught:
            _lean.socket_path(host)
        self.assertEqual(caught.exception.answer["detail"], "runtime_dir_refused")
        self.private.assert_called_once_with("/Users/alice/Library/Application Support/Recursion/runtime")

    def test_windows_keeps_loopback(self):
        windows = SimpleNamespace(name="nt", path=ntpath)
        env = {"LOCALAPPDATA": r"C:\Local", "XDG_RUNTIME_DIR": "/private/run"}
        with mock.patch.object(cli, "os", windows), mock.patch.object(_lean, "os", windows):
            _, directory = cli.default_local_dirs(env)
            self.assertEqual(directory, r"C:\Local\Recursion\runtime")
            self.assertEqual(cli.select_transport_kind("auto", platform="win32"), "loopback_auth")
            with self.assertRaises(_lean._Unavailable) as caught:
                _lean.socket_path(_lean.Host(environ=env, platform="win32"))
            self.assertEqual(caught.exception.answer["detail"], "platform_unsupported")


if __name__ == "__main__":
    unittest.main()
