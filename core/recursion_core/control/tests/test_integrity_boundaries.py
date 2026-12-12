"""Strict JSON and argument preflight at each dispatch boundary: the control socket's frames, the operator reads
socket, the control API, the MCP tools, the plugin host channel (both ends), and the daemon's O7 reads.

Every case is offline and in-process: no socket is opened, no unit or process is started, no plugin code runs."""
from __future__ import annotations

import itertools
import unittest
from types import SimpleNamespace

from recursion_core.control import _integrity
from recursion_core.control import operator_reads_socket as reads_socket
from recursion_core.control.api import ControlAPI
from recursion_core.control.mcp_tools import call_tool
from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.framing import decode_body
from recursion_core.daemon import host_units
from recursion_core.daemon import plugins as daemon_plugins
from recursion_core.gui.client import READS, o7_command
from recursion_core.plugin_security import host_channel as hc

START = {"tenant": "t", "engine": "echo", "prompt": "p"}
NOT_STRICT = (
    b'{"method":"read","method":"write"}',  # last-key-wins would dispatch "write"
    b'{"params":{"run_id":"a","run_id":"b"}}',  # nested too
    b'{"x":1e999}', b'{"x":NaN}', b'{"x":-Infinity}',
    b'{"x":"\\ud800"}',  # a lone surrogate, written as an escape
)


def _api():
    api = object.__new__(ControlAPI)
    seen = []
    api._call = lambda *args: seen.append(args) or {"code": "started"}
    return api, seen


class StrictJson(unittest.TestCase):
    def test_duplicate_keys_never_reach_dispatch(self):
        for body in NOT_STRICT:
            with self.subTest(body=body), self.assertRaises(FrameError) as caught:
                decode_body(body)
            self.assertEqual(str(caught.exception), "frame_not_json")

    def test_strict_json_still_reads_what_json_allows(self):
        self.assertEqual(decode_body(b'{"a":{"b":1},"c":[1,2.5,"\\ud83d\\ude00","\\\\ud800"]}'),
                         {"a": {"b": 1}, "c": [1, 2.5, "\U0001F600", "\\ud800"]})

    def test_the_shared_reader_and_the_reads_socket_reader_agree(self):
        for body in NOT_STRICT:
            text = body.decode("utf-8")
            with self.subTest(body=body):
                self.assertRaises(ValueError, _integrity.loads, text)
                self.assertRaises(ValueError, reads_socket._strict_loads, text)
        good = '{"method":"operator.health.inspect","params":{}}'
        self.assertEqual(_integrity.loads(good), reads_socket._strict_loads(good))


class ControlPreflight(unittest.TestCase):
    def test_control_preflight_has_no_side_effect(self):
        api, seen = _api()
        for args, detail in ((list(START.items()), "arguments_invalid"), (dict(START, prompt=1), "prompt"),
                             (dict(START, extra=True), "arguments_invalid"), ("tenant", "arguments_invalid")):
            with self.subTest(args=args):
                self.assertEqual(api.call("run.start", args), {"code": "request_invalid", "detail": detail})
        self.assertEqual(seen, [])

    def test_each_refusal_names_its_own_field(self):
        api, seen = _api()
        cases = (
            ("run.start", {"engine": "echo", "prompt": "p"}, "tenant"),
            ("run.start", dict(START, engine=""), "engine"),
            ("run.start", dict(START, prompt="\ud800"), "prompt"),
            ("run.start", dict(START, client_key=7), "client_key"),
            ("run.list", {"limit": 0}, "limit"),
            ("run.list", {"limit": True}, "limit"),
            ("run.list", {"limit": 1001}, "limit"),
            ("run.list", {"after": ""}, "after"),
            ("run.status", {}, "run_id"),
            ("run.stop", {"run_id": 5}, "run_id"),
        )
        for method, args, detail in cases:
            with self.subTest(method=method, args=args):
                self.assertEqual(api.call(method, args), {"code": "request_invalid", "detail": detail})
        self.assertEqual(seen, [])

    def test_valid_arguments_go_through_as_a_fresh_copy(self):
        api, seen = _api()
        given = dict(START, client_key=None)
        api.call("run.start", given)
        api.call("run.list", {"limit": None, "after": None})
        api.call("run.list", None)
        api.call("route.list", {"anything": 1})  # a method the table does not name is the method's own to answer
        self.assertEqual([m for m, _ in seen], ["run.start", "run.list", "run.list", "route.list"])
        self.assertIsNot(seen[0][1], given)

    def test_mcp_validates_before_api_call(self):
        seen = []
        api = SimpleNamespace(call=lambda *a: seen.append(a) or {"code": "started"})
        answer = call_tool(api, "recursion_run_start", dict(START, typo=1))
        self.assertTrue(answer["isError"])
        self.assertEqual(answer["structuredContent"], {"code": "request_invalid", "detail": "arguments_invalid"})
        answer = call_tool(api, "recursion_run_list", {"limit": "5"})
        self.assertEqual(answer["structuredContent"], {"code": "request_invalid", "detail": "limit"})
        self.assertEqual(seen, [])
        call_tool(api, "recursion_run_start", START)
        self.assertEqual(seen, [("run.start", START)])


class PluginChannel(unittest.TestCase):
    def test_plugin_argument_types_before_handler(self):
        seen = []
        for args in ({"kind": 0, "name": "x"}, {"kind": "panel", "name": ""}):
            with self.subTest(args=args):
                answer = hc.answer_call({"type": "call", "id": 1, "name": "surface", "args": args},
                                        {"surface": lambda *a: seen.append(a)})
                self.assertEqual(answer["code"], "call_args_invalid")
        self.assertEqual(seen, [])

    def test_existing_refusal_words_are_kept(self):
        def refused(name, args):
            with self.assertRaises(hc.ChannelRefusal) as caught:
                hc.check_call({"name": name, "args": args})
            return caught.exception.code, caught.exception.detail
        self.assertEqual(refused("run.request", {}), ("call_reserved", f"run.request: {hc.RESERVED_TEXT}"))
        self.assertEqual(refused("nope", {}), ("call_unknown", "nope"))
        self.assertEqual(refused("surface", {"kind": "a"}), ("call_args_invalid", "surface takes: kind, name"))
        self.assertEqual(refused("registry", {"x": 1}), ("call_args_invalid", "registry takes: nothing"))

    def test_the_channel_does_not_type_the_operator_command(self):
        for command in ("x", {"command": READS[0]}, 5):  # the O7 envelope is checked by its reader, not here
            hc.check_call({"name": "operator", "args": {"command": command}})

    def test_the_daemon_refuses_a_typed_argument_before_sending(self):
        units = object.__new__(host_units.PluginHostUnits)
        units._ids = itertools.count(1)
        with self.assertRaises(host_units.CallRefused) as caught:
            units.call("stand.in", "surface", {"kind": 0, "name": "x"})
        self.assertEqual((caught.exception.reason, caught.exception.code), ("call_invalid", "call_args_invalid"))


class OperatorReads(unittest.TestCase):
    def test_every_o7_read_and_a_bare_read_pass(self):
        for read in READS:
            self.assertEqual(daemon_plugins._o7_read_refused(o7_command(read, "gui", False)), "")
        self.assertEqual(daemon_plugins._o7_read_refused({"command": READS[0]}), "")

    def test_a_read_outside_its_envelope_is_refused_by_field(self):
        good = o7_command(READS[0], "gui", False)
        cases = (
            (dict(good, api_version="o7.operator.v1"), "api_version"),
            (dict(good, candidate_maturity="draft"), "candidate_maturity"),
            (dict(good, arguments={"scope": "operator_session"}), "arguments"),
            (dict(good, confirmation="explicit"), "confirmation"),
            (dict(good, request_id=""), "request_id"),
            (dict(good, surface=7), "surface"),
            (dict(good, extra=True), "extra"),
            ({"command": READS[0], 1: "x"}, "field_name"),
        )
        for command, field in cases:
            with self.subTest(field=field):
                self.assertEqual(daemon_plugins._o7_read_refused(command), field)

    def test_the_refusal_comes_before_any_plugin(self):
        host = object.__new__(daemon_plugins.PluginHost)
        bad = dict(o7_command(READS[0], "gui", False), api_version="o7.operator.v1")
        self.assertEqual(host.operator(bad), (400, {"error": "operator_command_invalid: api_version"}))


if __name__ == "__main__":
    unittest.main()
