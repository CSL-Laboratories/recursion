"""A-5: a pipe peer can stop reading while the MCP writer holds its buffer lock."""

from __future__ import annotations

import io
import json
import os
import threading
import unittest
from contextlib import ExitStack
from unittest import mock

from recursion_core.control.mcp import _ext_dispatch
from recursion_core.control.mcp._ext_dispatch import AllowlistedMcpServer, ExtensionRuntime


_PAYLOAD_SIZE = 256 * 1024


class _ClientPipe(io.FileIO):
    """Observe actual pipe I/O below the client's buffered stream locks."""

    def __init__(self, fd, mode, initialized):
        super().__init__(fd, mode)
        self.worker = None
        self.initialized = initialized
        self.large_write = threading.Event()

    def readinto(self, buffer):
        self.worker = threading.current_thread()
        return super().readinto(buffer)

    def write(self, data):
        self.worker = threading.current_thread()
        if len(data) >= _PAYLOAD_SIZE:
            if not self.initialized.wait(1.0):
                raise TimeoutError("pipe peer did not finish initialization")
            self.large_write.set()
        return super().write(data)


class PipeShutdownTests(unittest.TestCase):
    def setUp(self) -> None:
        self.runtime = ExtensionRuntime()
        self.addCleanup(self.runtime.close)

    def _serve(self, server_in, server_out, initialized, eof, stalled):
        def respond(request, result):
            message = {"jsonrpc": "2.0", "id": request["id"], "result": result}
            server_out.write((json.dumps(message) + "\n").encode("utf-8"))
            server_out.flush()

        raw = server_in.readline()
        if not raw:
            return
        init = json.loads(raw)
        self.assertEqual(init["method"], "initialize")
        respond(init, {
            "protocolVersion": init["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "pipe-peer", "version": "1"},
        })
        initialized.set()
        if stalled:
            # Both server ends remain open, with no further reads.
            return
        for line in server_in:
            request = json.loads(line)
            if request["method"] == "tools/list":
                respond(request, {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]})
            elif request["method"] == "tools/call":
                text = request["params"]["arguments"]["text"]
                respond(request, {"content": [{"type": "text", "text": text}]})
        eof.set()

    def _roundtrip(self, action, *, stalled=False):
        initialized, eof, teardown = threading.Event(), threading.Event(), threading.Event()
        reply, errors = {}, []
        params = {"server_id": "pipe-peer", "action": action, "deadline_ms": 1000 if stalled else 2000}
        if action == "call_tool":
            params.update(tool_name="echo", arguments={"text": "x" * _PAYLOAD_SIZE if stalled else "hello"})

        with ExitStack() as streams:
            read_fd, write_fd = os.pipe()
            server_in = streams.enter_context(os.fdopen(read_fd, "rb"))
            writer = _ClientPipe(write_fd, "wb", initialized)
            client_out = streams.enter_context(io.BufferedWriter(writer))
            read_fd, write_fd = os.pipe()
            reader = _ClientPipe(read_fd, "rb", initialized)
            client_in = streams.enter_context(io.BufferedReader(reader))
            server_out = streams.enter_context(os.fdopen(write_fd, "wb"))

            def serve():
                try:
                    self._serve(server_in, server_out, initialized, eof, stalled)
                except BaseException as exc:
                    errors.append(exc)

            peer = threading.Thread(target=serve, name="pipe-peer", daemon=True)

            def tear_down():
                teardown.set()
                if not stalled:
                    peer.join(1.0)  # A cooperative peer should see EOF from the client.
                if not peer.is_alive() or (stalled and initialized.is_set()):
                    server_in.close()
                server_out.close()

            self.runtime.mcp_client.register_server(AllowlistedMcpServer(
                server_id="pipe-peer", transport="pipe",
                stream_factory=lambda: (client_in, client_out, tear_down),
                allowed_tools=frozenset({"echo"}),
            ))

            def call():
                try:
                    reply.update(self.runtime.mcp_client.call(params))
                except BaseException as exc:
                    errors.append(exc)

            caller = threading.Thread(target=call, name="pipe-caller", daemon=True)
            peer.start()
            try:
                caller.start()
                caller.join(3.0)
                returned = not caller.is_alive()
                torn_down = teardown.is_set()
                saw_eof = eof.is_set()
            finally:
                # On a failed handshake release a peer still reading initialize.
                # Once the large write starts only the peer can unblock it.
                if not stalled or not writer.large_write.is_set():
                    client_out.close()
                server_in.close()
                server_out.close()
                peer.join(1.0)
                if caller.ident is not None:
                    caller.join(1.0)
                for thread in (reader.worker, writer.worker):
                    if thread is not None:
                        thread.join(1.0)
                        self.assertFalse(thread.is_alive(), thread.name)
                self.assertFalse(peer.is_alive())
                self.assertFalse(caller.is_alive(), "call still blocked after closing the peer")

            if errors:
                raise errors[0]
            self.assertTrue(initialized.is_set())
            if stalled:
                self.assertTrue(writer.large_write.is_set(), "large request never reached the OS pipe")
                self.assertEqual((reply["code"], reply["reason"]), ("protocol_error", "call_timeout"))
            else:
                self.assertTrue(saw_eof, "peer did not receive EOF before test cleanup")
                self.assertEqual(reply["code"], "ok", reply)
            self.assertTrue(returned, f"call still blocked after 3.0s (peer teardown ran: {torn_down})")
            self.assertTrue(torn_down, "peer teardown did not run before return")
            return reply

    def test_deadline_during_client_close_preserves_eof_first(self) -> None:
        outstream = io.BytesIO()
        closed_at_teardown = []

        def tear_down():
            closed_at_teardown.append(outstream.closed)

        self.runtime.mcp_client.register_server(AllowlistedMcpServer(
            server_id="pipe-peer", transport="pipe",
            stream_factory=lambda: (io.BytesIO(), outstream, tear_down),
            allowed_tools=frozenset({"echo"}),
        ))
        with mock.patch.object(threading, "Timer") as timer, mock.patch.object(_ext_dispatch, "McpClient") as client:
            # Fire the watchdog after the reply commits but before outstream.close().
            client.return_value.close.side_effect = lambda: timer.call_args.args[1]()
            reply = self.runtime.mcp_client.call({"server_id": "pipe-peer", "tool_name": "echo"})
        self.assertEqual(reply["code"], "ok", reply)
        self.assertEqual(closed_at_teardown, [True])

    def test_cooperative_eof_and_blocked_writer_timeout(self) -> None:
        with self.subTest(peer="cooperative", action="list_tools"):
            listed = self._roundtrip("list_tools")
            self.assertEqual([tool["name"] for tool in listed["tools"]], ["echo"])
        with self.subTest(peer="cooperative", action="call_tool"):
            called = self._roundtrip("call_tool")
            self.assertEqual(called["result"]["content"], [{"type": "text", "text": "hello"}])
        with self.subTest(peer="stalled", action="call_tool"):
            self._roundtrip("call_tool", stalled=True)


if __name__ == "__main__":
    unittest.main()
