"""No connection holds anything a Stop needs before its whole first request is read.

Every case runs the control socket as the daemon serves it (``control_adapter.control_server`` over
``UnixControlServer``) in a temporary folder of its own, its rows read by the one settings reader from a file in
that folder, with a stand-in handler that answers every request at once (a Stop: stopped) unless a case holds it.
The other clients are processes of the test (``read_before_count_peer.py``), at most ``LIMIT_PROCESSES`` in this
module, each stopping by itself after its own seconds and ended by the case's cleanup if it has not: silent ones,
ones that send half a request, ones that drip a byte at a time, and the client whose Stops are counted. A Stop is
"answered" when a reply other than busy comes back within ``BOUND_S``.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

if sys.platform.startswith("linux"):
    from recursion_core import settings
    from recursion_core.control.client import SocketAPI
    from recursion_core.control_transport import TransportBusy, UnixControlClient
    from recursion_core.control_transport.framing import encode_frame, read_frame
    from recursion_core.daemon import control_adapter

LINUX_ONLY = "the control socket and its peer check run on Linux"
PEER = str(Path(__file__).with_name("read_before_count_peer.py"))
LIMIT_PROCESSES = 24     # the most client processes this module starts in all (a hard count)
BOUND_S = 1.0            # the named bound: a Stop is answered within one second of being sent
PROCESS_WAIT_S = 30.0    # a watchdog only: the most a case waits for a client process to report
STARTED = [0]


def _interpreter():
    """This interpreter with this run's flags, so a client process runs as the test does."""
    flags = [sys.executable, "-X", "utf8", "-B"]
    if hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled():
        flags += ["-X", "gil=0"]
    return flags


class _Answer:
    """The stand-in handler: answers every request at once; a Stop whose run id begins with ``hold`` waits until
    the case lets it go, so the slot it holds stays held while the case looks."""

    def __init__(self):
        self.lock = threading.Condition()
        self.held = 0
        self.go = threading.Event()

    def __call__(self, request, conn):
        run_id = str((request.get("params") or {}).get("run_id", ""))
        if run_id.startswith("hold"):
            with self.lock:
                self.held += 1
                self.lock.notify_all()
            self.go.wait(PROCESS_WAIT_S)
            return {"ok": True, "result": {"code": "pending"}}
        return {"ok": True, "result": {"code": "stopped"}}

    def until(self, count):
        deadline = time.monotonic() + PROCESS_WAIT_S
        with self.lock:
            while self.held < count:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise AssertionError(f"the stand-in holds {self.held} Stops, not {count}")
                self.lock.wait(min(left, 0.2))


def _stop(run_id, key=None, **extra):
    message = {"op": "control", "method": "run.stop", "params": {"run_id": run_id}, "id": f"q-{run_id}", **extra}
    if key is not None:
        message["relayed_for"] = key
    return message


@unittest.skipUnless(sys.platform.startswith("linux"), LINUX_ONLY)
class _Case(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rbc-", dir="/tmp" if os.path.isdir("/tmp") else None))
        self.addCleanup(self._remove, self.tmp)
        self.environ = {"XDG_CONFIG_HOME": str(self.tmp / "config"), "HOME": str(self.tmp)}
        self.handler = _Answer()
        self.procs = []
        self.addCleanup(self._end_processes)
        self.n = 0

    @staticmethod
    def _remove(path):
        for root, dirs, files in os.walk(path, topdown=False):
            for name in files:
                os.unlink(os.path.join(root, name))
            for name in dirs:
                os.rmdir(os.path.join(root, name))
        os.rmdir(path)

    def _end_processes(self):
        for proc in self.procs:
            if proc.poll() is None:
                proc.kill()
            proc.wait(PROCESS_WAIT_S)
            if proc.stdout is not None:
                proc.stdout.close()

    def rows(self, text=""):
        folder = self.tmp / "config" / "recursion"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "settings.toml"
        path.write_text("version = 1\n\n[daemon]\n" + text, encoding="utf-8")
        os.chmod(path, 0o600)
        return settings.load(self.environ)

    def serve(self, text=""):
        server = control_adapter.control_server(str(self.tmp / "s"), self.handler, self.rows(text))
        server.start()
        self.addCleanup(server.close)
        self.addCleanup(self.handler.go.set)   # runs first: a held Stop is let go before the socket closes
        return server

    def peer(self, server, role, **params):
        """Start one client process; returns it once it says it is ready (its connections are open)."""
        self.assertLess(STARTED[0], LIMIT_PROCESSES, "this module would start more client processes than its count")
        STARTED[0] += 1
        self.n += 1
        ready, end = self.tmp / f"ready.{self.n}", self.tmp / f"end.{self.n}"
        proc = subprocess.Popen(_interpreter() + [PEER, role, server.path, str(ready), str(end), json.dumps(params)],
                                stdout=subprocess.PIPE, text=True)
        self.procs.append(proc)
        deadline = time.monotonic() + PROCESS_WAIT_S
        while not ready.exists():
            self.assertIsNone(proc.poll(), f"the {role} client ended before it was ready")
            self.assertLess(time.monotonic(), deadline, f"the {role} client was not ready")
            time.sleep(0.01)
        proc.end_file = end
        return proc

    def report(self, proc):
        """End the process (if its own seconds have not) and return its one JSON line."""
        proc.end_file.write_text("end")
        out, _ = proc.communicate(timeout=PROCESS_WAIT_S)
        return json.loads([line for line in out.splitlines() if line.strip()][-1])

    def probe(self, server, seconds, key=None, **holders):
        """Run the holders' processes and the counted client together; the counted client's outcomes."""
        held = [self.peer(server, role, **params) for role, params in holders.items()]
        counted = self.peer(server, "probe", seconds=seconds, every=0.05, key=key)
        counted.wait(seconds + PROCESS_WAIT_S)
        result = self.report(counted)
        ends = [self.report(proc) for proc in held]
        return result["outcomes"], ends

    def assert_every_stop_answered(self, outcomes, least):
        self.assertGreaterEqual(len(outcomes), least, outcomes[:5])
        refused = [o for o in outcomes if o[0] != "ok"]
        late = [o for o in outcomes if o[0] == "ok" and o[1] > BOUND_S * 1000]
        self.assertEqual(([], []), (refused[:3], late[:3]),
                         f"{len(refused)} of {len(outcomes)} Stops refused, {len(late)} answered after {BOUND_S} s")


class SilentConnectionsHoldNoSlot(_Case):
    def test_t1_sixteen_silent_and_four_opened_again_every_1_9_s_keep_no_stop_out(self):
        """16 silent connections held, 4 more opened again every 1.9 s, for 8 s; another client sends a Stop
        every 50 ms, as this machine and as a paired key: every Stop is answered within the bound."""
        server = self.serve()
        for key in (None, "device-b"):
            with self.subTest(key=key):
                outcomes, _ = self.probe(server, 8.0, key=key,
                                         silent={"held": 16, "reopen": 4, "every": 1.9, "seconds": 12})
                self.assert_every_stop_answered(outcomes, 40)

    def test_t2_twenty_silent_opened_once_keep_no_stop_out(self):
        server = self.serve()
        outcomes, _ = self.probe(server, 3.0, silent={"held": 20, "seconds": 8})
        self.assert_every_stop_answered(outcomes, 15)


class HalfAndSlowRequestsHoldNoSlot(_Case):
    def test_t3_sixty_four_connections_holding_half_a_request_keep_no_stop_out(self):
        server = self.serve()
        outcomes, ends = self.probe(server, 3.0, half={"n": 64, "announce": 200, "send": 199, "seconds": 8})
        self.assert_every_stop_answered(outcomes, 15)

    def test_t4_sixty_four_connections_dripping_a_byte_every_100_ms_keep_no_stop_out(self):
        server = self.serve()
        outcomes, ends = self.probe(server, 3.0, drip={"n": 64, "every": 0.1, "pad": 200, "seconds": 8})
        self.assert_every_stop_answered(outcomes, 15)


class TheFirstRequestsDeadlineIsTheRow(_Case):
    def test_t7_an_ordinary_connection_that_sends_nothing_is_closed_after_the_silent_row(self):
        server = self.serve("stop_reserved_silent_ms = 300\n")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as idle:
            idle.settimeout(0.3 + BOUND_S)
            idle.connect(server.path)
            began = time.monotonic()
            try:
                self.assertEqual(b"", idle.recv(1))    # closed, no frame
            except TimeoutError:
                self.fail("a silent connection with every slot free was kept past the silent row")
            self.assertLess(time.monotonic() - began, 0.3 + BOUND_S)
        self.assertEqual(0, server.reading)

    def test_t7_between_requests_the_idle_row_is_the_deadline(self):
        server = self.serve("control_idle_ms = 500\n")
        self.assertEqual(500, self.rows("control_idle_ms = 500\n")["daemon.control_idle_ms"])
        with UnixControlClient(server.path, timeout_s=5.0) as client:
            self.assertTrue(client.request(_stop("r1"))["ok"])
            time.sleep(1.0)
            with self.assertRaises((ConnectionError, OSError)):
                client.request(_stop("r2"))

    def test_the_rows_are_read_with_their_first_values(self):
        loaded = self.rows()
        for name, first in (("daemon.stop_reserved_silent_ms", 2000), ("daemon.control_idle_ms", 30000),
                            ("daemon.control_reading_frame_bytes", 65536)):
            self.assertEqual((first, settings.SOURCE_DEFAULT), (loaded[name], loaded.values[name].source), name)
        for text, name, kept in (("stop_reserved_silent_ms = 30001\n", "daemon.stop_reserved_silent_ms", 2000),
                                 ("control_idle_ms = 99\n", "daemon.control_idle_ms", 30000),
                                 ("control_reading_frame_bytes = 4095\n", "daemon.control_reading_frame_bytes", 65536)):
            self.assertEqual(kept, self.rows(text)[name], text)


class AFirstRequestLargerThanTheStageReadsTakesAnOrdinarySlot(_Case):
    def _send(self, server, message):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(PROCESS_WAIT_S)
            sock.connect(server.path)
            sock.sendall(encode_frame(message))
            return read_frame(sock)

    def test_a_large_first_request_is_served_on_an_ordinary_slot_and_busy_when_none_is_free(self):
        server = self.serve("control_reading_frame_bytes = 4096\n")
        large = _stop("big", pad="x" * 5000)
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "q-big"}, self._send(server, large))
        holders = []
        for i in range(16):   # every ordinary slot held by a Stop the handler holds
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(sock.close)
            sock.connect(server.path)
            sock.sendall(encode_frame(_stop(f"hold-{i}")))
            holders.append(sock)
        self.handler.until(16)
        reply = self._send(server, large)
        self.assertEqual(("busy", False), (reply["error"]["code"], reply["error"]["delivered"]), reply)
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "q-small"},
                         self._send(server, _stop("small")))   # a Stop the stage reads finds its reserved slot


class AFullStageLetsGoTheOldestOfTheProcessHoldingTheMost(_Case):
    def test_t5_the_oldest_of_the_process_holding_the_most_go_first_and_no_stop_is_kept_out(self):
        """The stage at 32 by the row; one process holds one older silent connection, a second keeps opening 64
        silent ones; another client sends a Stop every 50 ms. Every Stop is answered; the connections let go are
        the second process's oldest, each told reading_full; the first process's one is kept."""
        server = self.serve("control_reading_max = 32\nstop_reserved_silent_ms = 20000\n")
        older = self.peer(server, "silent", held=1, seconds=10)
        counted = self.peer(server, "probe", seconds=3.0, every=0.05)
        many = self.peer(server, "silent", held=64, gap=0.02, seconds=10)
        counted.wait(3.0 + PROCESS_WAIT_S)
        self.assert_every_stop_answered(self.report(counted)["outcomes"], 15)
        self.assertLessEqual(server.reading, 32)
        ends = self.report(many)["ends"]
        let_go = len(ends) - ends[::-1].index("busy:reading_full") if "busy:reading_full" in ends else 0
        self.assertGreaterEqual(let_go, 64 + 1 - 32, ends)
        self.assertEqual((["busy:reading_full"] * let_go, ["open"] * (64 - let_go)), (ends[:let_go], ends[let_go:]),
                         "the connections let go are not the oldest of the process holding the most")
        self.assertEqual(["open"], self.report(older)["ends"], "the other process's older connection was let go")

    def test_a_client_let_go_reads_the_words_and_the_stop_is_not_delivered(self):
        server = self.serve("control_reading_max = 16\nstop_reserved_silent_ms = 20000\n")
        first = UnixControlClient(server.path, timeout_s=5.0)      # this process's two oldest connections
        self.addCleanup(first.close)
        second = UnixControlClient(server.path, timeout_s=5.0)
        self.addCleanup(second.close)
        others = []
        for _ in range(16):
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.addCleanup(sock.close)
            sock.connect(server.path)
            others.append(sock)
        deadline = time.monotonic() + PROCESS_WAIT_S
        while server.refused.count("reading_full") < 2:
            self.assertLess(time.monotonic(), deadline, f"no connection was let go: {server.refused}")
            time.sleep(0.01)
        with self.assertRaises(TransportBusy) as caught:
            first.request(_stop("r1"))
        words = str(caught.exception)
        for part in ("closed to make room", "daemon.control_reading_max = 16", "request not delivered",
                     "a Stop sent whole is not affected"):
            self.assertIn(part, words)
        self.assertNotIn("stopped", words)
        receipt = SocketAPI(server.path, connect=lambda path, timeout_s: second).call("run.stop", {"run_id": "r2"})
        self.assertEqual((False, "busy"), (receipt["delivered"], receipt["detail"]), receipt)

    def test_the_row_above_the_soft_descriptor_limit_less_64_is_refused_at_start_with_words(self):
        self.assertEqual(512, self.rows()["daemon.control_reading_max"])
        loaded = self.rows("control_reading_max = 100\n")
        with mock.patch("resource.getrlimit", return_value=(150, 4096)):
            with self.assertRaises(ValueError) as caught:
                control_adapter.control_server(str(self.tmp / "s"), self.handler, loaded)
        words = str(caught.exception)
        for part in ("daemon.control_reading_max = 100", "150", "set daemon.control_reading_max to 86 or less",
                     "the daemon does not start"):
            self.assertIn(part, words)
        with mock.patch("resource.getrlimit", return_value=(164, 4096)):
            control_adapter.control_server(str(self.tmp / "s"), self.handler, loaded)   # 100 = 164 less 64: taken
        self.assertEqual(512, self.rows("control_reading_max = 15\n")["daemon.control_reading_max"])


class TheListenQueueIsTheRow(_Case):
    def test_t6_512_connections_at_once_from_one_thread_are_none_refused_at_connect(self):
        server = self.serve()
        burst = self.peer(server, "burst", n=512, seconds=20, wait=15.0)
        burst.wait(20 + PROCESS_WAIT_S)
        result = self.report(burst)
        self.assertEqual((0, 512), (result["refused_at_connect"], result["connected"]), result)
        self.assertEqual(512, sum(result["answers"].values()), result)
        self.assertLessEqual(set(result["answers"]), {"ok", "busy:-"}, result)   # each read and answered
        self.assertEqual(4096, self.rows()["daemon.control_listen_backlog"])

    def test_the_listen_call_reads_the_row(self):
        recorded = []
        real = socket.socket.listen

        def listen(sock, *args):
            recorded.append(args)
            return real(sock, *args)

        with mock.patch.object(socket.socket, "listen", listen):
            self.serve("control_listen_backlog = 1000\n")
        self.assertEqual([(1000,)], recorded)
        self.assertEqual(4096, self.rows("control_listen_backlog = 15\n")["daemon.control_listen_backlog"])


if __name__ == "__main__":
    unittest.main()
