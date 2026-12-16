"""The TUI is launchable as a command: ``recursiond tui`` and the entry's own ``--help`` / ``--version``.

``--help``, ``-h`` and ``--version`` as the first argument are answered before the settings file, the API factory
and the terminal are touched. ``recursiond tui`` hands everything after ``tui`` to the TUI entry, on Linux only,
like every other ``recursiond`` command. No daemon, engine or network is started.
"""

from __future__ import annotations

import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import recursion_core
from recursion_core import _entrypoints as entry
from recursion_core.control import tui as tui_entry

CORE = pathlib.Path(__file__).resolve().parents[3]
POSIX = os.name == "posix" and hasattr(os, "getuid")
LINUX = sys.platform.startswith("linux")


def _child_env(**extra):
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env["PYTHONPATH"] = str(CORE)
    env.update(extra)
    return env


class TuiHelpAndVersionTests(unittest.TestCase):
    def _quiet(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(tui_entry, "SocketAPI", side_effect=AssertionError("factory called")) as factory, \
                mock.patch.object(tui_entry.settings_file, "load", side_effect=AssertionError("settings read")), \
                mock.patch.object(tui_entry.term, "main", side_effect=AssertionError("terminal touched")):
            code = tui_entry.main(argv, stdout=out, stderr=err)
        self.assertFalse(factory.called)
        return code, out.getvalue(), err.getvalue()

    def test_help_prints_usage_and_touches_nothing(self):  # T-W2-1
        code, out, err = self._quiet(["--help"])
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("usage: recursion-tui"), out)
        self.assertIn("UNAVAILABLE", out)

    def test_short_help_is_the_same(self):  # T-W2-2
        self.assertEqual(self._quiet(["-h"]), self._quiet(["--help"]))

    def test_version_prints_the_installed_version_and_reads_no_settings(self):  # T-W2-3
        code, out, err = self._quiet(["--version"])
        self.assertEqual((code, out, err), (0, recursion_core.__version__ + "\n", ""))

    def test_help_after_another_argument_is_still_the_tuis_own_parse(self):
        with mock.patch.object(tui_entry.term, "main", return_value=2) as term_main:
            self.assertEqual(tui_entry.main(["--plain", "--help"], stdout=io.StringIO(), close_stop_wait_ms=0), 2)
        self.assertEqual(term_main.call_args.args[0], ["--plain", "--help"])

    def test_resident_flag_wires_resident_api_and_closes_on_exit(self):
        from recursion_core.control import resident as resident_mod

        created = []

        class _FakeResident:
            def __init__(self):
                self.closed = False
                self.calls = []
                created.append(self)

            def call(self, method, params=None):
                self.calls.append(method)
                return {"code": "ok"}

            def abort(self):
                self.closed = True

        def fake_term_main(argv, api_factory, **_streams):
            api = api_factory()
            api.call("run.list", {})
            api.call("run.stop", {"run_id": "r1"})
            return 0

        with mock.patch.object(resident_mod, "ResidentAPI", _FakeResident), \
                mock.patch.object(tui_entry.term, "main", side_effect=fake_term_main) as term_main:
            code = tui_entry.main(["--resident", "--plain"], stdout=io.StringIO(), close_stop_wait_ms=0)
        self.assertEqual(code, 0)
        self.assertEqual(term_main.call_args.args[0], ["--plain"])
        self.assertEqual(len(created), 2)
        self.assertEqual(created[0].calls, ["run.list"])
        self.assertEqual(created[1].calls, ["run.stop"])
        self.assertTrue(all(client.closed for client in created))
        # --keys value named '--resident' is preserved as the key file path, not stripped as a flag.
        with mock.patch.object(tui_entry.term, "main", return_value=0) as term_main:
            tui_entry.main(["--keys", "--resident", "--plain"], stdout=io.StringIO(), close_stop_wait_ms=0)
        self.assertEqual(term_main.call_args.args[0], ["--keys", "--resident", "--plain"])

    def test_resident_stop_and_quit_do_not_block_behind_stalled_ordinary_request(self):
        import threading
        import time
        from types import SimpleNamespace
        from recursion_core.control import resident as resident_mod
        from recursion_core.control_transport.framing import HEADER, encode_frame

        entered_stall = threading.Event()
        release_stall = threading.Event()
        shutdown_called = threading.Event()
        stop_answered = threading.Event()

        class _StallingSock:
            def __init__(self, stall_ordinary: bool) -> None:
                self.stall_ordinary = stall_ordinary
                self._buf = bytearray()
                self.closed = False

            def settimeout(self, _value) -> None:
                pass

            def send(self, data) -> int:
                self._buf.extend(data)
                return len(data)

            def recv(self, n: int) -> bytes:
                if self.stall_ordinary:
                    entered_stall.set()
                    release_stall.wait(10.0)
                    raise OSError("aborted")
                if not hasattr(self, "_out"):
                    length = HEADER.unpack(bytes(self._buf[:HEADER.size]))[0]
                    req = __import__("json").loads(bytes(self._buf[HEADER.size:HEADER.size + length]).decode("utf-8"))
                    self._buf.clear()
                    self._out = bytearray(encode_frame({"ok": True, "id": req["id"], "result": {"code": "stopped"}}))
                chunk = bytes(self._out[:n])
                del self._out[:n]
                return chunk

            def shutdown(self, _how: int) -> None:
                shutdown_called.set()
                release_stall.set()

            def close(self) -> None:
                self.closed = True

        real_resident = resident_mod.ResidentAPI
        sockets = []
        made = [0]

        def make_resident():
            stall = made[0] == 0
            made[0] += 1

            def fake_connect(_path, *, timeout_s):
                sock = _StallingSock(stall)
                sockets.append(sock)
                return sock

            return real_resident(
                "/tmp/fake.sock",
                timeout_s=60.0,
                connect=fake_connect,
                peer_uid_check=lambda _s: SimpleNamespace(uid=1000, pid=1),
                expected_uid=1000,
                epoch_of=lambda _p: (1, 1, 1),
            )

        stalled_thread: list[threading.Thread] = []
        stop_result: list[dict] = []

        def fake_term_main(_argv, api_factory, **_streams):
            api = api_factory()
            t = threading.Thread(target=lambda: api.call("run.status", {"run_id": "r1"}), daemon=True)
            t.start()
            stalled_thread.append(t)
            self.assertTrue(entered_stall.wait(2.0))
            t0 = time.monotonic()
            ans = api.call("run.stop", {"run_id": "r1"})
            self.assertLess(time.monotonic() - t0, 1.0)
            stop_result.append(ans)
            stop_answered.set()
            return 0

        t_quit = time.monotonic()
        with mock.patch.object(resident_mod, "ResidentAPI", side_effect=make_resident), \
                mock.patch.object(tui_entry.term, "main", side_effect=fake_term_main):
            code = tui_entry.main(["--resident", "--plain"], stdout=io.StringIO(), close_stop_wait_ms=0)
        elapsed = time.monotonic() - t_quit
        release_stall.set()
        stalled_thread[0].join(2.0)
        self.assertEqual(code, 0)
        self.assertTrue(stop_answered.is_set())
        self.assertEqual(stop_result, [{"code": "stopped"}])
        self.assertTrue(shutdown_called.is_set())
        self.assertLess(elapsed, 2.0)
        self.assertTrue(all(sock.closed for sock in sockets))

    def test_abort_during_connect_sends_nothing_and_closes_socket(self):
        import socket
        import threading
        from types import SimpleNamespace
        from recursion_core.control import resident as resident_mod

        client_sock, server_sock = socket.socketpair()
        self.addCleanup(client_sock.close)
        self.addCleanup(server_sock.close)
        connecting = threading.Event()
        proceed = threading.Event()

        def slow_connect(_path, *, timeout_s):
            connecting.set()
            proceed.wait(5.0)
            return client_sock

        api = resident_mod.ResidentAPI(
            "/tmp/fake.sock",
            timeout_s=5.0,
            connect=slow_connect,
            peer_uid_check=lambda _s: SimpleNamespace(uid=1, pid=1),
            expected_uid=1,
            epoch_of=lambda _p: (1, 1, 1),
        )
        out: list[dict] = []
        worker = threading.Thread(target=lambda: out.append(api.call("run.list", {})))
        worker.start()
        self.assertTrue(connecting.wait(2.0))
        api.abort()
        proceed.set()
        worker.join(2.0)
        self.assertFalse(worker.is_alive())
        self.assertEqual(client_sock.fileno(), -1)
        self.assertEqual(out, [{"code": "control_api_unavailable", "delivered": False, "detail": "client_closed"}])
        server_sock.settimeout(0.5)
        self.assertEqual(server_sock.recv(64), b"")

    @unittest.skipUnless(POSIX, "the daemon-down case needs a runtime folder to look for the socket in")
    def test_a_non_tty_run_still_reads_unavailable(self):  # T-W2-9
        with tempfile.TemporaryDirectory(prefix="rc-tui-launch-") as runtime:
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": runtime}):
                code = tui_entry.main([], stdin=io.StringIO("q\n"), stdout=out, stderr=err,
                                      environ={"XDG_RUNTIME_DIR": runtime})
        self.assertEqual((code, err.getvalue()), (0, ""))
        self.assertIn("UNAVAILABLE", out.getvalue())


class RecursiondTuiTests(unittest.TestCase):
    def test_recursiond_tui_hands_the_rest_to_the_tui_entry(self):  # T-W2-4
        with mock.patch.object(entry, "_linux", return_value=True), \
                mock.patch.object(tui_entry, "main", return_value=7) as tui_main:
            self.assertEqual(entry.main(["tui", "--plain"]), 7)
        tui_main.assert_called_once_with(["--plain"])

    def test_recursiond_tui_is_refused_off_linux_before_the_entry_runs(self):  # T-W2-5
        out = io.StringIO()
        with mock.patch.object(entry, "_linux", return_value=False), \
                mock.patch.object(tui_entry, "main", side_effect=AssertionError("tui entry called")) as tui_main, \
                redirect_stdout(out):
            self.assertEqual(entry.main(["tui"]), 1)
        self.assertFalse(tui_main.called)
        self.assertIn('"code": "platform_unsupported"', out.getvalue())

    def test_recursiond_help_lists_tui(self):  # T-W2-8
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(entry.main(["--help"]), 0)
        self.assertIn("tui", out.getvalue().split("command", 1)[-1])
        self.assertIn("open the terminal UI against the running daemon", out.getvalue())

    @unittest.skipUnless(LINUX and POSIX, "recursiond is Linux only")
    def test_recursiond_tui_in_a_child_process_with_the_daemon_down(self):  # T-W2-6
        with tempfile.TemporaryDirectory(prefix="rc-tui-launch-") as runtime, tempfile.TemporaryDirectory() as cwd:
            done = subprocess.run([sys.executable, "-B", "-m", "recursion_core._entrypoints", "tui", "--plain"],
                                  input="list\nq\n", text=True, capture_output=True, timeout=60, check=False, cwd=cwd,
                                  env=_child_env(XDG_RUNTIME_DIR=runtime))
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertIn("status=control_api_unavailable", done.stdout)
        self.assertNotIn("Traceback", done.stdout)

    def test_the_tui_entry_answers_version_in_a_child_process(self):  # T-W2-7
        with tempfile.TemporaryDirectory() as cwd:
            done = subprocess.run([sys.executable, "-B", "-m", "recursion_core.control.tui", "--version"], cwd=cwd,
                                  env=_child_env(), capture_output=True, text=True, timeout=60)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertRegex(done.stdout, r"\A[0-9][0-9A-Za-z.+!-]*\n\Z")


if __name__ == "__main__":
    unittest.main()
