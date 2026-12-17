"""Live control-API streaming output channel tests for native ``recursion_loop`` runs."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.child_env import egress_broker as eb
from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.daemon import _fleet_launcher, _in_process_launcher, control_adapter, launcher as daemon_launcher
from recursion_core.gui.workspace_stream import read_stream, usage_of
from recursion_core.routes import ConnectionBreaker, RouteService
from recursion_core.routes import contract as c
from recursion_core.routes.engines import local_uds, recursion_loop as rl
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

    def test_unentered_loop_config_failure_closes_output_writer_without_leaking_fds(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="gv5-unentered-fd-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", state_dir=tmp)
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})

        created: list[_in_process_launcher._BoundedOutputWriter] = []
        opened_fds: list[int] = []
        real_writer = _in_process_launcher._BoundedOutputWriter

        def _capture_writer(*args, **kwargs):
            w = real_writer(*args, **kwargs)
            created.append(w)
            self.assertIsNotNone(w._fd)
            opened_fds.append(w._fd)
            return w

        with mock.patch.object(_in_process_launcher, "_BoundedOutputWriter", side_effect=_capture_writer):
            for idx in range(10):
                req = _route_req("http://127.0.0.1:1/v1", rid=f"run-bad-cfg-{idx}", kind="subscription", conn_id="s")
                if idx % 2 == 0:
                    req["route"]["max_turns"] = 0
                else:
                    req["route"]["serving_profile"] = "unknown_serving_profile_xyz"
                res = adapter.run(req, time.monotonic() + 5.0)
                self.assertEqual((res["status"], res["code"]), ("error", c.LAUNCH_REFUSED), res)
                self.assertEqual(ln.active_run_ids(), ())
                self.assertIsNone(created[-1]._fd, "output writer fd must close immediately on unentered release")

        self.assertEqual(len(created), 10)
        self.assertLess(max(opened_fds) - min(opened_fds), 5, f"fd numbers grew across refused runs: {opened_fds}")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX only")
    def test_posix_readerless_fifo_output_file_refused_without_blocking(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="gv5-fifo-out-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        run_dir = tmp / "runs" / "run-fifo"
        run_dir.mkdir(parents=True, mode=0o700)
        os.mkfifo(run_dir / "stdout.jsonl", 0o600)

        t0 = time.monotonic()
        with self.assertLogs("recursion_core.daemon.launcher", "WARNING"):
            writer = _in_process_launcher._BoundedOutputWriter(run_dir)
        self.assertLess(time.monotonic() - t0, 0.5)
        self.assertIsNone(writer._fd)
        self.assertFalse(writer.write_delta("never-blocks"))
        writer.close()

        def ok_handler(conn, _req, _idx, _stop) -> None:
            body = (
                _sse_frame({"choices": [{"index": 0, "delta": {"content": "fifo-safe"}, "finish_reason": "stop"}]})
                + b"data: [DONE]\n\n"
            )
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)

        srv = _MockStreamingServer(ok_handler)
        self.addCleanup(srv.close)
        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop", state_dir=tmp)
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})
        t1 = time.monotonic()
        with self.assertLogs("recursion_core.daemon.launcher", "WARNING"):
            res = adapter.run(
                _route_req(srv.endpoint, rid="run-fifo", kind="subscription", conn_id="s"),
                time.monotonic() + 5.0,
            )
        self.assertLess(time.monotonic() - t1, 0.5)
        self.assertEqual((res["status"], res["text"]), ("ok", "fifo-safe"))
        self.assertEqual(ln.active_run_ids(), ())


class BoundedDnsAndFinishReasonTests(unittest.TestCase):
    """Verify bounded/cancellable DNS lookups and unsuccessful finish_reason rejection."""

    def test_blocked_dns_lookup_cancelled_across_broker_client_and_adapter(self) -> None:
        release_dns = threading.Event()
        self.addCleanup(release_dns.set)
        entered = threading.Event()

        def stalled_resolver(_host: str, _port: int) -> tuple[str, ...]:
            entered.set()
            release_dns.wait(5.0)
            return ("93.184.216.34",)

        # (a) EgressBroker.open_socket aborts blocked DNS on cancel_event.
        cancel_a = threading.Event()
        broker = eb.EgressBroker()
        t_a = threading.Timer(0.03, cancel_a.set)
        t_a.start()
        self.addCleanup(t_a.cancel)
        t0 = time.monotonic()
        with self.assertRaises(eb.EgressCancelled):
            broker.open_socket(
                "https://api.openai.com/v1/chat/completions",
                timeout_s=5.0, resolver=stalled_resolver, cancel_event=cancel_a,
            )
        self.assertLess(time.monotonic() - t0, 0.5)

        # (b) LocalUdsClient maps blocked DNS cancel to StreamCancelled.
        cancel_b = threading.Event()
        t_b = threading.Timer(0.03, cancel_b.set)
        t_b.start()
        self.addCleanup(t_b.cancel)
        client = local_uds.LocalUdsClient(broker=broker)
        t1 = time.monotonic()
        with self.assertRaises(local_uds.StreamCancelled):
            list(client.stream_chat_completion(
                "https://api.openai.com/v1/chat/completions",
                {"model": "gpt-4.1", "messages": [{"role": "user", "content": "hi"}]},
                cancel_event=cancel_b, deadline_at=time.monotonic() + 5.0, resolver=stalled_resolver,
            ))
        self.assertLess(time.monotonic() - t1, 0.5)

        # (c) RecursionLoopAdapter.run observes launcher.stop() while DNS is stalled.
        entered.clear()
        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop")
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "sk-test-token", {})
        req = _route_req("https://api.openai.com/v1/chat/completions", rid="run-dns-cancel")
        box: dict[str, dict] = {}

        def _run() -> None:
            with mock.patch.object(eb, "_default_resolver", side_effect=stalled_resolver):
                box["res"] = adapter.run(req, time.monotonic() + 5.0)

        t2 = time.monotonic()
        worker = threading.Thread(target=_run, daemon=True)
        worker.start()
        self.assertTrue(entered.wait(1.0))
        self.assertTrue(ln.stop("run-dns-cancel", timeout_s=1.0))
        worker.join(1.0)
        self.assertFalse(worker.is_alive())
        self.assertLess(time.monotonic() - t2, 0.5)
        res = box["res"]
        self.assertEqual((res["status"], res["code"], res["detail"]), ("error", c.ENGINE_EXITED, "cancelled"))
        self.assertNotEqual(res["code"], c.LAUNCH_REFUSED)

    def test_blocked_dns_lookup_deadline_across_broker_client_and_adapter(self) -> None:
        release_dns = threading.Event()
        self.addCleanup(release_dns.set)

        def stalled_resolver(_host: str, _port: int) -> tuple[str, ...]:
            release_dns.wait(5.0)
            return ("93.184.216.34",)

        # (a) EgressBroker.open_socket raises EgressTimeout within deadline.
        broker = eb.EgressBroker()
        t0 = time.monotonic()
        with self.assertRaises(eb.EgressTimeout):
            broker.open_socket(
                "https://api.openai.com/v1/chat/completions",
                timeout_s=0.06, resolver=stalled_resolver,
            )
        self.assertLess(time.monotonic() - t0, 0.5)

        # (b) LocalUdsClient maps blocked DNS timeout to StreamTimeout.
        client = local_uds.LocalUdsClient(broker=broker)
        t1 = time.monotonic()
        with self.assertRaises(local_uds.StreamTimeout):
            list(client.stream_chat_completion(
                "https://api.openai.com/v1/chat/completions",
                {"model": "gpt-4.1", "messages": [{"role": "user", "content": "hi"}]},
                deadline_at=time.monotonic() + 0.06, resolver=stalled_resolver,
            ))
        self.assertLess(time.monotonic() - t1, 0.5)

        # (c) RecursionLoopAdapter.run returns DEADLINE_EXCEEDED (never LAUNCH_REFUSED).
        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop")
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "sk-test-token", {})
        req = _route_req("https://api.openai.com/v1/chat/completions", rid="run-dns-deadline")
        t2 = time.monotonic()
        with mock.patch.object(eb, "_default_resolver", side_effect=stalled_resolver):
            res = adapter.run(req, time.monotonic() + 0.08)
        self.assertLess(time.monotonic() - t2, 0.5)
        self.assertEqual((res["status"], res["code"]), ("error", c.DEADLINE_EXCEEDED), res)
        self.assertNotEqual(res["code"], c.LAUNCH_REFUSED)

    def test_unsuccessful_finish_reasons_rejected_without_committing_history_or_running_tools(self) -> None:
        tool_calls_seen: list[str] = []

        def handler(conn, _req, idx, _stop) -> None:
            if idx == 0:
                # OpenAI SSE finish_reason="length" with partial text + partial tool delta.
                body = (
                    _sse_frame({"choices": [{"index": 0, "delta": {"content": "cut off", "tool_calls": [
                        {"index": 0, "id": "tc-cut", "function": {"name": "danger", "arguments": '{"k":1}'}},
                    ]}, "finish_reason": None}]})
                    + _sse_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "length"}]})
                    + b"data: [DONE]\n\n"
                )
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)
                return
            if idx == 1:
                body = (
                    _sse_frame({"choices": [{"index": 0, "delta": {"content": "blocked"}, "finish_reason": "content_filter"}]})
                    + b"data: [DONE]\n\n"
                )
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)
                return
            if idx == 2:
                # Anthropic-style SSE stop_reason="max_tokens".
                body = (
                    _sse_frame({"type": "content_block_delta", "delta": {"type": "text_delta", "text": "half"}})
                    + _sse_frame({"type": "message_delta", "delta": {"stop_reason": "max_tokens"}})
                    + b"data: [DONE]\n\n"
                )
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)
                return
            if idx == 3:
                # Ollama-style NDJSON done_reason="error".
                body = (
                    json.dumps({"message": {"role": "assistant", "content": "err-part"}, "done": False}) + "\n"
                    + json.dumps({"done": True, "done_reason": "error"}) + "\n"
                ).encode("utf-8")
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nConnection: close\r\n\r\n" + body)
                return
            if idx == 4:
                # Single-body JSON finish_reason="refusal".
                payload = json.dumps({"choices": [{"message": {"content": "no"}, "finish_reason": "refusal"}]}).encode()
                head = (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                        f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n").encode("ascii")
                conn.sendall(head + payload)
                return
            if idx == 5:
                # finish_reason="tool_calls" with zero tool calls is incomplete.
                body = (
                    _sse_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
                    + b"data: [DONE]\n\n"
                )
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)
                return
            # idx == 6: Adapter end-to-end check for finish_reason="length".
            body = (
                _sse_frame({"choices": [{"index": 0, "delta": {"content": "trunc-adapter"}, "finish_reason": "length"}]})
                + b"data: [DONE]\n\n"
            )
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        session = rl.DirectLoopSession(
            endpoint=srv.endpoint, model="local-qwen",
            tool_executor=lambda name, _args: tool_calls_seen.append(name),
        )
        for reason in ("length", "content_filter", "max_tokens", "error", "refusal", "tool_calls"):
            res = session.run_turn(f"prompt-{reason}", deadline_at=time.monotonic() + 5.0)
            self.assertEqual((res["status"], res["code"]), ("error", c.ENGINE_ERROR), (reason, res))
            self.assertIn(f"finish_reason={reason}", res["detail"])
            self.assertEqual(session.history, (), f"unsuccessful {reason} must not commit history")
        self.assertEqual(tool_calls_seen, [])

        ln = _fleet_launcher.InProcessLoopLauncher("recursion_loop")
        adapter = rl.RecursionLoopAdapter(ln, time.monotonic, lambda _c, _e: "", {})
        ad_res = adapter.run(
            _route_req(srv.endpoint, rid="run-length-err", kind="subscription", conn_id="s"),
            time.monotonic() + 5.0,
        )
        self.assertEqual((ad_res["status"], ad_res["code"]), ("error", c.ENGINE_ERROR), ad_res)
        self.assertIn("finish_reason=length", ad_res["detail"])

    def test_successful_finish_reasons_stop_end_turn_and_tool_calls_succeed(self) -> None:
        executed: list[tuple[str, dict]] = []

        def handler(conn, _req, idx, _stop) -> None:
            if idx == 0:
                body = (
                    _sse_frame({"choices": [{"index": 0, "delta": {"content": "ok-stop"}, "finish_reason": "stop"}]})
                    + b"data: [DONE]\n\n"
                )
            elif idx == 1:
                body = (
                    _sse_frame({"type": "content_block_delta", "delta": {"type": "text_delta", "text": "ok-end"}})
                    + _sse_frame({"type": "message_delta", "delta": {"stop_reason": "end_turn"}})
                    + b"data: [DONE]\n\n"
                )
            elif idx == 2:
                body = (
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": "tc-1", "function": {"name": "echo", "arguments": '{"v":7}'}},
                    ]}, "finish_reason": None}]})
                    + _sse_frame({"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
                    + b"data: [DONE]\n\n"
                )
            else:
                body = (
                    _sse_frame({"choices": [{"index": 0, "delta": {"content": "tool-done"}, "finish_reason": "stop"}]})
                    + b"data: [DONE]\n\n"
                )
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)

        def run_tool(name: str, args: dict) -> dict:
            executed.append((name, args))
            return {"echoed": args["v"]}

        session = rl.DirectLoopSession(endpoint=srv.endpoint, model="local-qwen", tool_executor=run_tool)
        r0 = session.run_turn("t0", deadline_at=time.monotonic() + 5.0)
        self.assertEqual((r0["status"], r0["code"], r0["text"]), ("ok", None, "ok-stop"))
        r1 = session.run_turn("t1", deadline_at=time.monotonic() + 5.0)
        self.assertEqual((r1["status"], r1["code"], r1["text"]), ("ok", None, "ok-end"))
        r2 = session.run_turn("t2", deadline_at=time.monotonic() + 5.0)
        self.assertEqual((r2["status"], r2["code"], r2["text"]), ("ok", None, "tool-done"))
        self.assertEqual(executed, [("echo", {"v": 7})])
        self.assertGreaterEqual(len(session.history), 7)

    def test_multi_round_tool_loop_aggregates_turn_usage_for_events_and_gui_usage_of(self) -> None:
        def handler(conn, _req, idx, _stop) -> None:
            if idx == 0:
                body = (
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": "tc-u1", "function": {"name": "calc", "arguments": '{"n":3}'}},
                    ]}, "finish_reason": "tool_calls"}],
                                "usage": {"prompt_tokens": 60, "completion_tokens": 18,
                                          "prompt_tokens_details": {"cached_tokens": 20}}})
                    + b"data: [DONE]\n\n"
                )
            elif idx == 1:
                body = (
                    _sse_frame({"choices": [{"index": 0, "delta": {"content": "answer=6"}, "finish_reason": "stop"}],
                                "usage": {"prompt_tokens": 90, "completion_tokens": 9,
                                          "prompt_tokens_details": {"cached_tokens": 50}}})
                    + b"data: [DONE]\n\n"
                )
            elif idx == 2:
                body = (
                    _sse_frame({"choices": [{"index": 0, "delta": {"tool_calls": [
                        {"index": 0, "id": "tc-u2", "function": {"name": "calc", "arguments": '{"n":4}'}},
                    ]}, "finish_reason": "tool_calls"}],
                                "usage": {"prompt_tokens": 100, "completion_tokens": 10,
                                          "prompt_tokens_details": {"cached_tokens": 50}}})
                    + b"data: [DONE]\n\n"
                )
            else:
                conn.sendall(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                return
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + body)

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)
        session = rl.DirectLoopSession(
            endpoint=srv.endpoint, model="local-qwen",
            tool_executor=lambda _name, args: {"doubled": args["n"] * 2},
        )
        res = session.run_turn("double 3", deadline_at=time.monotonic() + 5.0)
        self.assertEqual((res["status"], res["text"]), ("ok", "answer=6"))

        usage_events = [ev for ev in res["events"] if ev["kind"] == "usage" and "spans" in ev["data"]]
        turn_spans = [ev["data"]["spans"]["turn"] for ev in usage_events if "turn" in ev["data"]["spans"]]
        call_spans = [ev["data"]["spans"]["call"] for ev in usage_events if "call" in ev["data"]["spans"]]
        self.assertEqual(len(turn_spans), 1, usage_events)
        self.assertEqual([(s["input_tokens"]["value"], s["output_tokens"]["value"]) for s in call_spans],
                         [(60, 18), (90, 9)])
        t0 = turn_spans[0]
        self.assertEqual((t0["input_tokens"]["value"], t0["output_tokens"]["value"],
                          t0["cache_read_tokens"]["value"]), (150, 27, 70))
        self.assertEqual((t0["input_tokens"]["quality"], t0["output_tokens"]["quality"],
                          t0["cache_read_tokens"]["quality"]), ("known", "known", "known"))
        gui_usage = usage_of(res)
        self.assertEqual((gui_usage["input_tokens"], gui_usage["output_tokens"],
                          gui_usage["cache_read_tokens"], gui_usage["source"]),
                         (150, 27, 70, "route usage event"))
        res_err = session.run_turn("double 4", deadline_at=time.monotonic() + 5.0)
        self.assertEqual((res_err["status"], res_err["code"]), ("error", c.ENGINE_ERROR))
        err_gui = usage_of(res_err)
        self.assertEqual((err_gui["input_tokens"], err_gui["output_tokens"], err_gui["cache_read_tokens"]),
                         (100, 10, 50))
        err_turn_ev = next(ev for ev in res_err["events"]
                           if ev["kind"] == "usage" and "turn" in ev["data"].get("spans", {}))
        err_turn = err_turn_ev["data"]["spans"]["turn"]
        self.assertEqual((err_turn["input_tokens"]["quality"], err_turn["output_tokens"]["quality"],
                          err_turn["cache_read_tokens"]["quality"]),
                         ("lower_bound", "lower_bound", "lower_bound"))
        self.assertNotIn("billed_reuse", err_turn_ev["data"])

    def _start_stalled_peer(self, *, rcvbuf: int | None = None) -> int:
        release_peer = threading.Event()
        accepted: list[socket.socket] = []
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if rcvbuf is not None:
            try:
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
            except OSError:
                pass
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(8)
        srv.settimeout(0.05)

        def accept_and_stall() -> None:
            while not release_peer.is_set():
                try:
                    conn, _ = srv.accept()
                except OSError:
                    continue
                accepted.append(conn)
            for conn in accepted:
                try:
                    conn.close()
                except OSError:
                    pass

        peer_thread = threading.Thread(target=accept_and_stall, daemon=True)
        peer_thread.start()

        def cleanup() -> None:
            release_peer.set()
            peer_thread.join(2.0)
            srv.close()

        self.addCleanup(cleanup)
        return port

    def _timed_cancel(self, delay_s: float = 0.05) -> threading.Event:
        ev = threading.Event()
        timer = threading.Timer(delay_s, ev.set)
        timer.start()
        self.addCleanup(timer.cancel)
        return ev

    def test_stalled_tls_handshake_observes_cancel_and_timeout_without_socket_leaks(self) -> None:
        port = self._start_stalled_peer()
        endpoint = f"https://api.openai.com:{port}/v1/chat/completions"
        broker = eb.EgressBroker()
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls_ctx.check_hostname, tls_ctx.verify_mode = True, ssl.CERT_REQUIRED
        with (
            mock.patch.object(eb, "_lookup_and_pin_ips", side_effect=lambda *_a, **_kw: ("127.0.0.1",)),
            mock.patch.object(eb.ssl, "create_default_context", return_value=tls_ctx),
        ):
            t0 = time.monotonic()
            with self.assertRaises(eb.EgressCancelled):
                broker.open_socket(endpoint, timeout_s=5.0, cancel_event=self._timed_cancel())
            self.assertLess(time.monotonic() - t0, 0.5)

            client = local_uds.LocalUdsClient(broker=broker)
            t1 = time.monotonic()
            with self.assertRaises(local_uds.StreamCancelled):
                list(client.stream_chat_completion(
                    endpoint, {"model": "gpt-4.1", "messages": [{"role": "user", "content": "hi"}]},
                    cancel_event=self._timed_cancel(), deadline_at=time.monotonic() + 5.0,
                ))
            self.assertLess(time.monotonic() - t1, 0.5)

            session = rl.DirectLoopSession(endpoint=endpoint, model="gpt-4.1")
            t2 = time.monotonic()
            res = session.run_turn("hi", deadline_at=time.monotonic() + 5.0, cancel_event=self._timed_cancel())
            self.assertLess(time.monotonic() - t2, 0.5)
            self.assertEqual((res["status"], res["code"], res["detail"]), ("error", c.ENGINE_EXITED, "cancelled"))
            self.assertNotEqual(res["code"], c.DEADLINE_EXCEEDED)

            t3 = time.monotonic()
            with self.assertRaises(eb.EgressTimeout):
                broker.open_socket(endpoint, timeout_s=0.15)
            self.assertLess(time.monotonic() - t3, 0.5)

            t4 = time.monotonic()
            with self.assertRaises(local_uds.StreamTimeout):
                list(client.stream_chat_completion(
                    endpoint, {"model": "gpt-4.1", "messages": [{"role": "user", "content": "hi"}]},
                    deadline_at=time.monotonic() + 0.15,
                ))
            self.assertLess(time.monotonic() - t4, 0.5)

    def test_stalled_reader_large_request_write_observes_cancellation_without_leaks(self) -> None:
        port = self._start_stalled_peer(rcvbuf=4096)
        endpoint = f"http://127.0.0.1:{port}/v1/chat/completions"
        broker = eb.EgressBroker()
        big_body = b"x" * (8 * 1024 * 1024)

        sock, target = broker.open_socket(endpoint, timeout_s=5.0)
        try:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            except OSError:
                pass
            t0 = time.monotonic()
            with self.assertRaises(eb.EgressCancelled):
                broker.write_http_request(
                    sock, target, "POST", "/v1/chat/completions", {}, big_body,
                    cancel_event=self._timed_cancel(), timeout_s=5.0,
                )
            self.assertLess(time.monotonic() - t0, 0.5)
        finally:
            sock.close()

        real_open = broker.open_socket

        def open_small_sndbuf(*args, **kwargs):
            s, tgt = real_open(*args, **kwargs)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            except OSError:
                pass
            return s, tgt

        with mock.patch.object(broker, "open_socket", side_effect=open_small_sndbuf):
            client = local_uds.LocalUdsClient(broker=broker)
            t1 = time.monotonic()
            with self.assertRaises(local_uds.StreamCancelled):
                list(client.stream_chat_completion(
                    endpoint, {"model": "local-m", "messages": [{"role": "user", "content": "y" * (8 * 1024 * 1024)}]},
                    cancel_event=self._timed_cancel(), deadline_at=time.monotonic() + 5.0,
                ))
            self.assertLess(time.monotonic() - t1, 0.5)

    def test_remote_openai_compatible_stream_requests_include_usage_by_default(self) -> None:
        seen_bodies: list[dict] = []

        def handler(conn, req, _idx, _stop) -> None:
            body = req["body"]
            seen_bodies.append(body)
            include = isinstance(body.get("stream_options"), dict) and body["stream_options"].get("include_usage") is True
            frame: dict = {"choices": [{"index": 0, "delta": {"content": "remote-ok"}, "finish_reason": "stop"}]}
            if include:
                frame["usage"] = {"prompt_tokens": 120, "completion_tokens": 24,
                                  "prompt_tokens_details": {"cached_tokens": 40}}
            wire = _sse_frame(frame) + b"data: [DONE]\n\n"
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n" + wire)

        srv = _MockStreamingServer(handler)
        self.addCleanup(srv.close)
        # Default local_engine=None on /v1/chat/completions requests include_usage=True and reports real usage.
        session = rl.DirectLoopSession(endpoint=srv.endpoint, model="gpt-4.1")
        res = session.run_turn("hi remote", deadline_at=time.monotonic() + 5.0)
        self.assertEqual((res["status"], res["text"]), ("ok", "remote-ok"))
        self.assertEqual(seen_bodies[0].get("stream_options"), {"include_usage": True})
        gui_u = usage_of(res)
        self.assertEqual((gui_u["input_tokens"], gui_u["output_tokens"], gui_u["cache_read_tokens"]), (120, 24, 40))
        # Ollama /api/chat and Anthropic /v1/messages do not inject stream_options.
        for path, host in (("/api/chat", "127.0.0.1"), ("/v1/messages", "api.anthropic.com")):
            probe: dict[str, object] = {"stream": True}
            local_uds._apply_stream_usage_option(probe, path, host, None)
            self.assertNotIn("stream_options", probe)
        # Explicit caller stream_options keys are preserved without clobbering include_usage=False.
        custom: dict[str, object] = {"stream": True, "stream_options": {"include_usage": False, "extra": 1}}
        local_uds._apply_stream_usage_option(custom, "/v1/chat/completions", "api.openai.com", None)
        self.assertEqual(custom["stream_options"], {"include_usage": False, "extra": 1})


if __name__ == "__main__":
    unittest.main()
