"""Extension dispatch order, snapshots and callback races without timing thresholds."""

from collections import UserDict
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from recursion_core.control.mcp import _ext_dispatch as dispatch


class DispatchGuards(unittest.TestCase):
    def setUp(self):
        self.runtime = dispatch.ExtensionRuntime()
        self.addCleanup(self.runtime.close)

    def test_mixed_openers_at_the_cap_and_one_past_it(self):
        for prefix in ("[", " \t\n["):
            at_cap = prefix + "{" * 15
            for factory in (dict, UserDict):
                request = factory(requested_capabilities=at_cap)
                self.assertEqual(self.runtime.call_plugin(request)["reason"], "tool_not_granted")
                request["requested_capabilities"] += "["
                self.assertEqual(self.runtime.call_plugin(request), {
                    "code": "request_invalid", "detail": "capabilities JSON array is nested too deeply"})
        self.assertEqual(self.runtime.call_plugin({"requested_capabilities": "x" + "[" * 40})["reason"],
                         "tool_not_granted")

    def test_grant_refusal_precedes_budget_and_prevents_execution(self):
        request = UserDict(source="result = 1", grants="host.secret", max_steps=0)
        with patch.object(dispatch.codemode, "run_cell") as run:
            reply = self.runtime.dispatch("ext.codemode.run", request)
            self.assertEqual((reply["code"], reply["reason"], reply["refused"]),
                             ("scope_refused", "codemode_refused", "reserved_in_grant"))
            request["grants"] = "text.read"
            self.assertEqual(self.runtime.codemode.run(request), {
                "code": "request_invalid", "detail": "max_steps must be an int in [1, 1000000]"})
            run.assert_not_called()

    def test_allowlist_precedes_snapshot_and_snapshot_precedes_deadline(self):
        streams = Mock()
        self.runtime.mcp_client.register_server(dispatch.AllowlistedMcpServer(
            "srv", "pipe", streams, allowed_tools={"echo"}))
        request = UserDict(server_id="srv", tool_name="other", arguments={"n": float("inf")}, deadline_ms=0)
        with patch.object(dispatch, "snapshot_json", wraps=dispatch.snapshot_json) as snapshot:
            call = self.runtime.mcp_client.call
            self.assertEqual(call(dict(request, url="x"))["reason"], "unsafe_transport")
            self.assertEqual(call(dict(request, server_id="other"))["reason"], "server_not_allowlisted")
            self.assertEqual(call(request)["reason"], "tool_not_allowlisted")
            snapshot.assert_not_called()
            request["tool_name"] = "echo"
            reply = call(request)
            self.assertEqual(reply["code"], "request_invalid")
            self.assertTrue(reply["detail"].startswith("arguments must be plain JSON"))
            snapshot.assert_called_once_with(request["arguments"])
            request["arguments"] = {}
            self.assertEqual(call(request)["detail"], "deadline_ms must be an int in [50, 60000]")
        streams.assert_not_called()

    def test_config_checks_keys_before_transport_and_stages_nothing_on_failure(self):
        bridge = self.runtime.mcp_client
        first = {"server_id": "a", "command": [sys.executable], "allowed_tools": ["read"]}
        second = {"server_id": "b", "transport": "pipe", "extra": True}
        with patch.object(dispatch, "load_extensions_doc", return_value=([first, second], None)):
            with self.assertRaisesRegex(ValueError, "mcp_config_invalid: invalid server entry fields"):
                bridge.load_config("config")
            self.assertEqual(bridge.list_servers(), [])
            del second["extra"]
            with self.assertRaisesRegex(ValueError, "unsafe_transport: config files allow only stdio"):
                bridge.load_config("config")
            self.assertEqual(bridge.list_servers(), [])


class BridgeReplies(unittest.TestCase):
    def setUp(self):
        self.closer = Mock()
        self.streams = Mock(return_value=(None, None, self.closer))
        self.bridge = dispatch.ExternalMcpBridge([dispatch.AllowlistedMcpServer("srv", "pipe", self.streams)])
        self.timer = self.enterContext(patch.object(dispatch.threading, "Timer"))
        self.enterContext(patch.object(dispatch, "time", SimpleNamespace(monotonic=lambda: 100)))
        self.client = self.enterContext(patch.object(dispatch, "McpClient"))
        self.peer = self.client.return_value
        self.peer.protocol_version = "test"
        self.pending = self.peer.begin_call.return_value
        self.peer.open.side_effect = lambda **kw: self.record("open")
        self.peer.close.side_effect = lambda: self.record("close")
        self.request = {"server_id": "srv", "tool_name": "echo"}

    def record(self, event):
        self.client.call_args.kwargs["on_record"]({"event": event})

    def test_arguments_detached_before_open_and_result_committed_before_close(self):
        rows = [{"n": 1}]

        def open_streams():
            rows.clear()
            return None, None, None

        self.request["arguments"] = {"rows": rows, "pair": (1, 2)}
        self.streams.side_effect = open_streams
        self.pending.wait.return_value = "done"
        reply = self.bridge.call(self.request)
        self.peer.begin_call.assert_called_once_with("echo", {"rows": [{"n": 1}], "pair": [1, 2]}, deadline_s=5)
        self.assertEqual(reply, {"code": "ok", "server_id": "srv", "action": "call_tool", "tool_name": "echo",
                                 "protocol_version": "test", "result": "done", "records": [{"event": "open"}]})
        self.peer.close.assert_called_once_with()

    def test_error_records_exclude_close_and_remain_private(self):
        for error, code, reason, detail in (
            (dispatch.McpClientError("broken"), "protocol_error", "broken", "broken"),
            (dispatch.McpServerError({"message": "no"}), "engine_error", "mcp_server_error", "no"),
            (OSError("gone"), "protocol_error", "transport_failed", "OSError: gone"),
        ):
            self.pending.wait.side_effect = error
            reply = self.bridge.call(self.request)
            self.assertEqual((reply["code"], reply["reason"], reply["detail"]), (code, reason, detail))
            self.assertEqual(reply["records"], [{"event": "open"}])
            reply["records"].clear()
            self.assertTrue(reply["errors"][0]["message"])
            reply["errors"][0].clear()

    def test_timeout_during_begin_abandons_the_returned_call_without_waiting(self):
        def begin(*args, **kwargs):
            self.timer.call_args.args[1]()
            return self.pending

        self.peer.begin_call.side_effect = begin
        reply = self.bridge.call(self.request)
        self.assertEqual((reply["code"], reply["reason"]), ("protocol_error", "call_timeout"))
        self.pending.wait.assert_not_called()
        self.pending.abandon.assert_called_once_with()
        self.closer.assert_called_once_with()

    def test_watchdog_abandons_the_published_call_before_a_late_result(self):
        def expire():
            self.timer.call_args.args[1]()
            return "late"

        self.pending.wait.side_effect = expire
        reply = self.bridge.call(self.request)
        self.assertEqual((reply["code"], reply["reason"]), ("protocol_error", "call_timeout"))
        self.assertEqual(reply["records"], [{"event": "open"}, {"event": "close"}])
        self.pending.abandon.assert_called_once_with()
        self.closer.assert_called_once_with()
        self.timer.return_value.cancel.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
