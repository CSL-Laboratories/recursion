"""Live control-API streaming output channel tests for native ``recursion_loop`` runs."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.daemon import _fleet_launcher, control_adapter, launcher as daemon_launcher
from recursion_core.gui.workspace_stream import read_stream
from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes.engines import recursion_loop as rl
from recursion_core.routes.tests.test_recursion_loop_live import (
    _MockStreamingServer,
    _route_req,
    _sse_frame,
)
from recursion_core.routes.tests.test_recursion_loop_r3_cures import _make_daemon


def _chunk_wire(part: bytes) -> bytes:
    return f"{len(part):x}\r\n".encode("ascii") + part + b"\r\n"


class NativeLoopControlOutputChannelTests(unittest.TestCase):
    """Verify production ControlAPI / DaemonControl observes native-loop deltas live and bounded."""

    def test_live_control_api_streaming_output_visible_before_completion_and_parsed_by_gui_stream(self) -> None:
        chunk1_sent = threading.Event()
        release_chunk2 = threading.Event()
        self.addCleanup(release_chunk2.set)

        def staged_sse_handler(conn, _req, _idx, _stop) -> None:
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            )
            conn.sendall(_chunk_wire(_sse_frame(
                {"choices": [{"index": 0, "delta": {"content": "hello "}, "finish_reason": None}]}
            )))
            chunk1_sent.set()
            release_chunk2.wait(5.0)
            conn.sendall(_chunk_wire(_sse_frame(
                {"choices": [{"index": 0, "delta": {"content": "world"}, "finish_reason": "stop"}]}
            )))
            conn.sendall(_chunk_wire(b"data: [DONE]\n\n"))
            conn.sendall(b"0\r\n\r\n")

        srv = _MockStreamingServer(staged_sse_handler)
        self.addCleanup(srv.close)

        tmp = Path(tempfile.mkdtemp(prefix="gv5-live-out-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        daemon = _make_daemon(tmp)
        if hasattr(daemon.registry, "close"):
            self.addCleanup(daemon.registry.close)

        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", daemon=daemon, state_dir=tmp)
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})
        routes = {
            rl.ENGINE: {
                "deadline_s": 15.0,
                "binary": None,
                "route": {
                    "engine": rl.ENGINE,
                    "model": "local-qwen",
                    "endpoint": srv.endpoint,
                    "connection": {"kind": "subscription", "id": "local-sub"},
                },
            }
        }
        service = RouteService({rl.ENGINE: adapter}, ConnectionBreaker(time.monotonic), time.monotonic)
        starter = control_adapter.RouteStarter(service, routes, daemon, tmp, start_timeout_s=5.0, exit_grace_s=0.1)
        if not hasattr(os, "O_NOFOLLOW"):
            starter._record_result = lambda rid, res: starter.results.__setitem__(rid, res)

        ctrl_reg = InMemoryRunRegistry()
        with mock.patch.object(daemon_launcher, "require_launcher_platform", lambda: None):
            kill_tree = daemon_launcher.UnitKillTree(daemon)
        api = ControlAPI(ctrl_reg, kill_tree, starter, time.time, confirm_timeout_s=2.0,
                         new_run_id=lambda: "run-live-out")
        control = control_adapter.DaemonControl(
            api, ctrl_reg, daemon, starter, tmp, routes=routes, wired_engines=control_hooks.compose().engines.names(),
        )

        started = control.call("run.start", {"tenant": "t1", "engine": rl.ENGINE, "prompt": "greet"})
        self.assertEqual(started["code"], "started", started)
        self.assertTrue(chunk1_sent.wait(2.0))

        # Poll run.status WHILE the run is still active (chunk 2 is still gated).
        live_status = None
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            ans = control.call("run.status", {"run_id": "run-live-out"})
            out = (ans.get("run") or {}).get("output") or {}
            if out.get("lines"):
                live_status = ans["run"]
                break
            time.sleep(0.01)
        self.assertIsNotNone(live_status, "expected live delta in run.output while run is still running")
        self.assertEqual(live_status["state"], "running")
        self.assertEqual(live_status["observed"]["state"], "running")
        self.assertFalse(live_status["output"]["complete"])
        self.assertGreater(live_status["output"]["bytes"], 0)
        parsed_live = read_stream(live_status["output"])
        self.assertEqual(parsed_live["text"], "hello ")
        self.assertFalse(parsed_live["complete"])

        # Release chunk 2 and wait for completion.
        release_chunk2.set()
        end_by = time.monotonic() + 3.0
        while starter.active("run-live-out") and time.monotonic() < end_by:
            time.sleep(0.01)
        self.assertFalse(starter.active("run-live-out"))

        final_status = control.call("run.status", {"run_id": "run-live-out"})["run"]
        self.assertEqual(final_status["observed"]["state"], "terminated")
        self.assertTrue(final_status["output"]["complete"])
        parsed_final = read_stream(final_status["output"])
        self.assertEqual(parsed_final["text"], "hello world")
        self.assertTrue(parsed_final["complete"])
        self.assertEqual(final_status["result"]["status"], "ok")
        self.assertEqual(final_status["result"]["text"], "hello world")

        out_file = tmp / "runs" / "run-live-out" / "stdout.jsonl"
        self.assertTrue(out_file.is_file())
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)

    def test_bounded_output_byte_cap_stops_appending_cleanly_without_truncating_jsonl(self) -> None:
        def flood_handler(conn, _req, _idx, _stop) -> None:
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            )
            for i in range(20):
                piece = f"chunk-{i:02d}-" + ("x" * 32)
                conn.sendall(_chunk_wire(_sse_frame(
                    {"choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}]}
                )))
            conn.sendall(_chunk_wire(_sse_frame(
                {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
            )))
            conn.sendall(_chunk_wire(b"data: [DONE]\n\n"))
            conn.sendall(b"0\r\n\r\n")

        srv = _MockStreamingServer(flood_handler)
        self.addCleanup(srv.close)

        tmp = Path(tempfile.mkdtemp(prefix="gv5-cap-out-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        cap_bytes = 240
        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", state_dir=tmp, max_output_bytes=cap_bytes)
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})
        res = adapter.run(
            _route_req(srv.endpoint, rid="run-cap-out", kind="subscription", conn_id="s"),
            time.monotonic() + 10.0,
        )
        self.assertEqual((res["status"], res["code"]), ("ok", None), res)
        self.assertEqual(len(res["text"]), 20 * 41)

        out_file = tmp / "runs" / "run-cap-out" / "stdout.jsonl"
        raw = out_file.read_bytes()
        self.assertGreater(len(raw), 0)
        self.assertLessEqual(len(raw), cap_bytes)
        lines = raw.decode("utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 1)
        self.assertLess(len(lines), 20)
        for line in lines:
            parsed = json.loads(line)
            self.assertEqual(parsed["method"], "item/agentMessage/delta")

    def test_output_io_error_and_symlink_refusal_fail_safely_without_leaking_fds(self) -> None:
        def two_delta_handler(conn, _req, _idx, _stop) -> None:
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
                b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            )
            conn.sendall(_chunk_wire(_sse_frame(
                {"choices": [{"index": 0, "delta": {"content": "part1 "}, "finish_reason": None}]}
            )))
            conn.sendall(_chunk_wire(_sse_frame(
                {"choices": [{"index": 0, "delta": {"content": "part2"}, "finish_reason": "stop"}]}
            )))
            conn.sendall(_chunk_wire(b"data: [DONE]\n\n"))
            conn.sendall(b"0\r\n\r\n")

        srv = _MockStreamingServer(two_delta_handler)
        self.addCleanup(srv.close)
        tmp = Path(tempfile.mkdtemp(prefix="gv5-ioerr-out-"))
        self.addCleanup(shutil.rmtree, tmp, True)

        # (a) OSError during os.write stops output appending cleanly without crashing the turn or leaking fd.
        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", state_dir=tmp)
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})
        caller_seen: list[str] = []
        with (
            mock.patch.object(os, "write", side_effect=OSError(errno.ENOSPC, "disk full")),
            self.assertLogs("recursion_core.daemon.launcher", "WARNING"),
        ):
            req = {**_route_req(srv.endpoint, rid="run-enospc", kind="subscription", conn_id="s"),
                   "on_delta": caller_seen.append}
            res = adapter.run(req, time.monotonic() + 5.0)
        self.assertEqual((res["status"], res["text"]), ("ok", "part1 part2"))
        self.assertEqual(caller_seen, ["part1 ", "part2"])
        self.assertEqual(ln.active_run_ids(), ())

        # (b) Symlink planted at stdout.jsonl is refused (target stays untouched) on POSIX.
        if sys.platform != "win32":
            victim = tmp / "outside.txt"
            victim.write_text("KEEP", encoding="ascii")
            run_dir = tmp / "runs" / "run-symlink"
            run_dir.mkdir(parents=True, mode=0o700)
            os.symlink(victim, run_dir / "stdout.jsonl")
            res_sym = adapter.run(
                _route_req(srv.endpoint, rid="run-symlink", kind="subscription", conn_id="s"),
                time.monotonic() + 5.0,
            )
            self.assertEqual((res_sym["status"], res_sym["text"]), ("ok", "part1 part2"))
            self.assertEqual(victim.read_text(encoding="ascii"), "KEEP")


if __name__ == "__main__":
    unittest.main()
