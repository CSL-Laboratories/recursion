"""Contracts proving LoopbackGUI enforces SO_EXCLUSIVEADDRUSE on Windows binds."""

from __future__ import annotations

import errno
import os
import socket
import types
import unittest
from unittest import mock

from recursion_core.daemon import gui as gui_mod

_WIN32_EXCLUSIVE = os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE")


class GuiWindowsExclusiveBindTests(unittest.TestCase):
    @unittest.skipUnless(_WIN32_EXCLUSIVE, "Windows SO_EXCLUSIVEADDRUSE live bind check")
    def test_win32_gui_bind_blocks_so_reuseaddr_port_hijack(self) -> None:
        with gui_mod.LoopbackGUI(port=0) as gui:
            host, port = gui.address
            self.assertEqual(host, "127.0.0.1")
            self.assertFalse(gui.server.allow_reuse_address)
            self.assertNotEqual(
                gui.server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE),
                0,
            )
            self.assertEqual(
                gui.server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR),
                0,
            )

            # A local hijacker using SO_REUSEADDR must be refused by Windows.
            hijack = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                hijack.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                with self.assertRaises(OSError) as caught:
                    hijack.bind((host, port))
                err = caught.exception
                self.assertTrue(
                    isinstance(err, PermissionError)
                    or getattr(err, "winerror", None) in (10013, 10048)
                    or err.errno in (errno.EACCES, errno.EADDRINUSE),
                    f"unexpected bind error: {err!r}",
                )
            finally:
                hijack.close()

            # A plain competing bind must also be refused.
            plain = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                with self.assertRaises(OSError):
                    plain.bind((host, port))
            finally:
                plain.close()

        # Sequential restarts on the same port succeed cleanly after close.
        for _ in range(3):
            with gui_mod.LoopbackGUI(port=port) as restarted:
                self.assertEqual(restarted.address, ("127.0.0.1", port))
                self.assertFalse(restarted.server.allow_reuse_address)
                self.assertNotEqual(
                    restarted.server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE),
                    0,
                )

    def test_server_bind_sets_exclusive_option_when_available_and_keeps_reuse_on_posix(self) -> None:
        server_cls = gui_mod._Server

        # 1. Windows path (SO_EXCLUSIVEADDRUSE present): disable reuse, set exclusive before bind.
        win_events: list[tuple] = []

        class _FakeSock:
            def setsockopt(self, level: int, optname: int, value: int) -> None:
                win_events.append(("setsockopt", level, optname, value))

        srv = server_cls.__new__(server_cls)
        srv.socket = _FakeSock()
        srv.server_address = ("127.0.0.1", 18765)
        srv.allow_reuse_address = True
        srv.setup_environ = lambda: win_events.append(("setup_environ",))

        def fake_tcp_bind(self_obj) -> None:
            win_events.append(("tcp_bind", self_obj.allow_reuse_address))

        win_sock_mod = types.SimpleNamespace(SOL_SOCKET=socket.SOL_SOCKET, SO_EXCLUSIVEADDRUSE=-5)
        with (
            mock.patch.object(gui_mod, "socket", win_sock_mod),
            mock.patch.object(gui_mod.TCPServer, "server_bind", fake_tcp_bind),
        ):
            srv.server_bind()

        self.assertFalse(srv.allow_reuse_address)
        self.assertEqual(
            win_events,
            [
                ("setsockopt", socket.SOL_SOCKET, -5, 1),
                ("tcp_bind", False),
                ("setup_environ",),
            ],
        )

        # 2. Fail-closed: if setsockopt raises OSError, bind must not proceed.
        fail_events: list[tuple] = []

        class _FailingSock:
            def setsockopt(self, level: int, optname: int, value: int) -> None:
                fail_events.append(("setsockopt", level, optname, value))
                raise OSError(errno.EACCES, "exclusive bind denied")

        fail_srv = server_cls.__new__(server_cls)
        fail_srv.socket = _FailingSock()
        fail_srv.server_address = ("127.0.0.1", 18766)
        fail_srv.allow_reuse_address = True
        fail_srv.setup_environ = lambda: fail_events.append(("setup_environ",))
        with (
            mock.patch.object(gui_mod, "socket", win_sock_mod),
            mock.patch.object(gui_mod.TCPServer, "server_bind", lambda _s: fail_events.append(("tcp_bind",))),
            self.assertRaises(OSError),
        ):
            fail_srv.server_bind()
        self.assertEqual(fail_events, [("setsockopt", socket.SOL_SOCKET, -5, 1)])

        # 3. POSIX path (no SO_EXCLUSIVEADDRUSE): preserve allow_reuse_address=True and skip setsockopt.
        posix_events: list[tuple] = []

        class _PosixSock:
            def setsockopt(self, level: int, optname: int, value: int) -> None:
                posix_events.append(("setsockopt", level, optname, value))

        posix_srv = server_cls.__new__(server_cls)
        posix_srv.socket = _PosixSock()
        posix_srv.server_address = ("127.0.0.1", 18767)
        posix_srv.allow_reuse_address = False
        posix_srv.setup_environ = lambda: posix_events.append(("setup_environ",))

        def fake_posix_bind(self_obj) -> None:
            posix_events.append(("tcp_bind", self_obj.allow_reuse_address))

        posix_sock_mod = types.SimpleNamespace(SOL_SOCKET=socket.SOL_SOCKET)
        with (
            mock.patch.object(gui_mod, "socket", posix_sock_mod),
            mock.patch.object(gui_mod.TCPServer, "server_bind", fake_posix_bind),
        ):
            posix_srv.server_bind()

        self.assertTrue(posix_srv.allow_reuse_address)
        self.assertEqual(posix_events, [("tcp_bind", True), ("setup_environ",)])


if __name__ == "__main__":
    unittest.main()
