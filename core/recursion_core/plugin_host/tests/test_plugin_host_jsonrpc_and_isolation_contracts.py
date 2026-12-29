"""Contracts at both plugin boundaries: host.v1 binary frames and MCP JSON-RPC lines.

Only test-owned streams and locally registered handlers are used. The host program
gets a synthetic wall record and GIL probe, never a process-wide sandbox or restart.
"""

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core import plugin_host as host
from recursion_core.control.mcp import extension_tools as ext
from recursion_core.control.mcp import framing, server
from recursion_core.plugin_host import _channel, wall_linux
from recursion_core.plugin_host import polyglot_abi as abi
from recursion_core.plugin_security import Refused
from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.limits import ARTIFACT


MARKER = "private-test-marker"
HELLO = {"type": "hello", "channel": hc.CHANNEL}
SOURCE = b"""
history = []
def operator(command):
    history.append(command)
    if command == 'raise':
        try:
            raise ValueError('private-test-marker')
        except ValueError as cause:
            raise LookupError('private-test-marker') from cause
    if command == 'bad_key':
        return [{'items': {('private-test-marker',): 1}}]
    if command in ('nan', 'inf', '-inf'):
        return {'items': [float(command)]}
    return history
"""


def _frame(body):
    return len(body).to_bytes(4, "big") + body


def _too_deep_array():
    # CPython 3.14 checks the current thread's C stack. Probe a bare array
    # and leave room for either request envelope under the 1 MiB host cap.
    depth = 2_000
    while 2 * depth + 1 <= hc.MAX_FRAME_BYTES - 1024:
        value = b"[" * depth + b"0" + b"]" * depth
        try:
            json.loads(value)
        except RecursionError:
            return value
        depth *= 2
    raise AssertionError("json.loads accepted every nesting depth probed within the frame budget")


def _call(number, command):
    return {"type": "call", "name": "operator", "id": number, "args": {"command": command}}


def _start():
    end = hc.DaemonEnd("sample", None)
    return hc.encode(HELLO) + end.load("sample", b"{}", {ARTIFACT: SOURCE}, id_=0)


def _program(channel, gil_enabled=lambda: False):
    record = dict.fromkeys(wall_linux.RECORD_CHECKS, True)
    record.update(proven=True, landlock_abi=6, landlock_scopes=["abstract_unix_socket", "signal"],
                  writes=dict.fromkeys(wall_linux.WRITE_KINDS, "refused_by_landlock"))
    return host._Program(channel, SimpleNamespace(gil_enabled=gil_enabled), wall=(record, None))


class WorkerCleanupTests(unittest.TestCase):
    def setUp(self):
        before = set(threading.enumerate())
        self.addCleanup(lambda: self.assertEqual(set(threading.enumerate()) - before, set()))


class HostWireTests(WorkerCleanupTests):
    def replies(self, data):
        self.assertNotIn(MARKER.encode(), data)
        self.assertNotIn(b"Traceback", data)
        messages = []
        with io.BytesIO(data) as stream:
            while header := stream.read(4):
                self.assertEqual(len(header), 4)
                size = int.from_bytes(header, "big")
                self.assertLessEqual(size, 1 << 20)
                body = stream.read(size)
                self.assertEqual(len(body), size)
                messages.append(hc.check_message(hc.decode(body, sender="host"), receiver="daemon"))
        self.assertEqual(messages[0]["type"], "hello")
        self.assertEqual(messages[1], {"type": "result", "id": 0,
                                       "value": {"offers": ["operator"], "bind_core": "absent"}})
        return messages[2:]

    def exchange(self, *frames):
        with io.BytesIO(_start() + b"".join(frames)) as reader, io.BytesIO() as writer:
            _program(host._Channel(reader, writer)).serve()
            return self.replies(writer.getvalue())

    def test_invalid_values_never_dispatch_or_desynchronize_the_next_call(self):
        # Each bad body would otherwise be a real operator call, with a readable id.
        prefix = b'{"type":"call","name":"operator","id":4,"args":{"command":'
        bad = (b'NaN', b'Infinity', b'-Infinity', b'1e999', b'"\xff"', b'"\\ud800"',
               b'{"x":1,"\\u0078":2}', _too_deep_array())
        frames = [_frame(prefix + value + b"}}") for value in bad]
        frames.extend((_frame(b"[]"), _frame(b""), hc.encode(_call(4, "accepted"))))
        expected = ["frame_not_json"] * (len(bad) - 1) + ["frame_too_deep", "frame_not_object", "frame_not_json"]
        self.assertEqual(self.exchange(*frames), [
            *({"type": "refusal", "id": None, "code": "message_invalid", "detail": reason}
              for reason in expected),
            {"type": "result", "id": 4, "value": ["accepted"]},
        ])

    def test_non_load_cap_counts_utf8_bytes_and_rejects_exactly_one_more(self):
        limit = 1 << 20
        body = hc.encode(_call(7, "\u2603"))[4:]
        self.assertIn(b"\xe2\x98\x83", body)
        exact = body.ljust(limit)
        over = hc.encode(_call(8, "\u2603"))[4:].ljust(limit + 1)
        self.assertLess(len(over.decode("utf-8")), limit)
        self.assertEqual(self.exchange(_frame(exact), _frame(over), hc.encode(_call(9, "end"))), [
            {"type": "result", "id": 7, "value": ["\u2603"]},
            {"type": "refusal", "id": None, "code": "message_invalid",
             "detail": "frame_too_large: only a load may pass 1 MiB"},
            {"type": "result", "id": 9, "value": ["\u2603", "end"]},
        ])

    def test_simultaneous_hosts_keep_module_state_and_gil_refusals_local(self):
        loaded = threading.Barrier(4, timeout=3)

        def run(owner):
            readings = 0

            def probe():
                # All four modules are live before any host starts taking calls.
                nonlocal readings
                if not readings:
                    loaded.wait()
                readings += 1
                return owner == 0 and readings == 3  # After the first call.

            data = _start() + hc.encode(_call(1, owner)) + hc.encode(_call(2, "again"))
            with io.BytesIO(data) as source, io.BytesIO() as sink:
                program = _program(host._Channel(source, sink), probe)
                program.serve()
                return sink.getvalue(), program.status()

        with ThreadPoolExecutor(max_workers=loaded.parties) as pool:
            results = list(pool.map(run, range(loaded.parties)))
        for owner, (wire, status) in enumerate(results):
            self.assertIs(status["accepting_work"], owner != 0)
            if owner == 0:
                self.assertEqual(self.replies(wire), [
                    {"type": "refusal", "id": 1, "code": "host_gil_enabled", "detail": "ran"},
                    {"type": "refusal", "id": 2, "code": "host_gil_enabled", "detail": "not_run"},
                ])
            else:
                self.assertEqual(self.replies(wire), [
                    {"type": "result", "id": 1, "value": [owner]},
                    {"type": "result", "id": 2, "value": [owner, "again"]},
                ])

    def test_non_text_keys_rejected_before_encoding_or_running_the_handler(self):
        seen = []
        end = hc.HostEnd({"operator": seen.append})
        for key in (0, None, False, ("field",)):
            for outer in (True, False):
                with self.subTest(key=key, outer=outer):
                    message = _call(6, "denied")
                    target = message if outer else message["args"]
                    target[key] = MARKER
                    answer = end.receive(message)
                    self.assertEqual(answer["type"], "refusal")
                    self.assertEqual(answer["code"], "message_invalid")
                    self.assertEqual(answer["id"], None if outer else 6)
                    self.assertNotIn(MARKER.encode(), hc.encode(answer))
        self.assertEqual(end.receive(_call(6, "allowed")), {"type": "result", "id": 6, "value": None})
        self.assertEqual(seen, ["allowed"])

    def test_bad_nested_returns_are_refusals_with_no_partial_result(self):
        commands = ["nan", "inf", "-inf", "bad_key", "after"]
        answers = self.exchange(*(hc.encode(_call(i, c)) for i, c in enumerate(commands, 1)))
        self.assertEqual(len(answers), len(commands))
        for i, reply in enumerate(answers[:-1], 1):
            self.assertEqual((reply["type"], reply["id"], reply["code"]), ("refusal", i, "call_failed"))
            self.assertIn("NaN or infinity" if i < 4 else "key that is not text", reply["detail"])
        self.assertEqual(answers[-1], {"type": "result", "id": 5, "value": commands})

    def test_mcp_and_reserved_names_cannot_enter_the_host_dispatcher(self):
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "operator", "params": {"command": MARKER}},
            dict(_call(2, MARKER), name="tools.call"),
            dict(_call(3, MARKER), name="computer.perform"),
            dict(_call(4, MARKER), name="registry", args={}),
            dict(_call(5, MARKER), args={"command": MARKER, "caller": "host"}),
            _call(6, "ok"),
        ]
        answers = self.exchange(*(hc.encode(m) for m in messages))
        self.assertEqual([(r["type"], r["id"], r["code"]) for r in answers[:-1]], [
            ("refusal", 1, "message_invalid"), ("refusal", 2, "call_unknown"),
            ("refusal", 3, "call_reserved"), ("refusal", 4, "call_not_offered"),
            ("refusal", 5, "call_args_invalid"),
        ])
        self.assertEqual(answers[-1], {"type": "result", "id": 6, "value": ["ok"]})

    def test_stdio_owns_and_releases_both_duplicates_after_exception_and_truncation(self):
        # Redirect only the channel module's view of stdio. Use real dup, fdopen,
        # set_inheritable and close, without ever touching the runner's fds 0-2.
        with ExitStack() as stack:
            source = stack.enter_context(tempfile.TemporaryFile())
            sink = stack.enter_context(tempfile.TemporaryFile())
            source.write(_start() + hc.encode(_call(1, "raise")) + hc.encode(_call(2, "live")) + _frame(b"{}")[:-1])
            source.seek(0)
            originals = (source.fileno(), sink.fileno())
            local_os = SimpleNamespace(dup=lambda fd: os.dup(originals[fd]), fdopen=os.fdopen,
                                       set_inheritable=os.set_inheritable, devnull=os.devnull,
                                       dup2=lambda src, dst: None)

            def local_open(file, *args, **kwargs):
                if isinstance(file, int):
                    return stack.enter_context(io.StringIO())
                return open(file, *args, **kwargs)

            with (
                patch.object(_channel, "os", local_os),
                patch.object(_channel, "sys", SimpleNamespace(modules=sys.modules)),
                patch.object(_channel, "open", local_open, create=True),
                host._Channel.from_stdio() as channel,
            ):
                descriptors = channel.descriptors()
                self.assertEqual(len(set(originals + descriptors)), 4)
                for fd in descriptors:
                    self.assertFalse(os.get_inheritable(fd))
                _program(channel).serve()
            for fd in descriptors:
                with self.assertRaises(OSError):
                    os.fstat(fd)
            sink.seek(0)
            self.assertEqual(self.replies(sink.read()), [
                {"type": "refusal", "id": 1, "code": "call_failed", "detail": "LookupError"},
                {"type": "result", "id": 2, "value": ["raise", "live"]},
                {"type": "refusal", "id": None, "code": "message_invalid", "detail": "frame_truncated"},
            ])


def _request(number, method, **params):
    return framing.encode({"jsonrpc": "2.0", "id": number, "method": method, "params": params})


INIT = _request(0, "initialize", protocolVersion="2025-06-18", capabilities={},
                clientInfo={"name": "contract", "version": "1"})
TOOL = "plugin_sample_lookup"


def _tool(number, name=TOOL, **arguments):
    return _request(number, "tools/call", name=name, arguments=arguments)


def _registry(handler):
    registry = ext.PluginToolRegistry()
    registry.register_tool(plugin_id="sample", tool_name="lookup", handler=handler,
                           declaration=abi.Declaration(needs=("index.read",)),
                           grant=abi.HostGrant(capabilities=("index.read", "index.write")))
    return registry


class PluginRpcTests(WorkerCleanupTests):
    def session(self, registry):
        runtime = ext.ExtensionRuntime(plugin_registry=registry)
        generic = tuple(t for t in ext.extension_tool_table() if t.method == "ext.plugin.call")
        tools = generic + registry.tool_descriptors()
        dispatch = ext.make_dispatcher(runtime=runtime, tools=tools)
        output = self.enterContext(io.BytesIO())
        writer = framing.FrameWriter(output)
        session = server.LegacySession(None, writer.write, tools=tools, call_tool=dispatch)
        self.addCleanup(session.close)
        return session, output

    @staticmethod
    def send(session, data):
        with io.BytesIO(data) as source:
            for frame in framing.read_frames(source):
                session.receive(frame)

    def finish(self, session, output):
        session.close()
        self.assertEqual(session.in_flight(), 0)
        wire = output.getvalue()
        self.assertNotIn(MARKER.encode(), wire)
        self.assertNotIn(b"Traceback", wire)
        self.assertTrue(wire.endswith(b"\n"))
        messages = [json.loads(line) for line in wire.splitlines()]
        for msg in messages:
            self.assertEqual(msg["jsonrpc"], "2.0")
            self.assertEqual(set(msg), {"jsonrpc", "id", "error" if "error" in msg else "result"})
        return messages

    def exchange(self, registry, data):
        session, output = self.session(registry)
        self.send(session, INIT + data)
        messages = self.finish(session, output)
        self.assertEqual(messages[0]["id"], 0)
        self.assertEqual(messages[0]["result"]["protocolVersion"], "2025-06-18")
        return messages[1:]

    def outcome(self, message, *, error):
        result = message["result"]
        self.assertIs(result["isError"], error)
        body = result["structuredContent"]
        self.assertEqual(json.loads(result["content"][0]["text"]), body)
        return body

    def test_bad_lines_are_drained_and_never_reach_an_admitted_tool(self):
        calls = []
        line = _tool(17, value=MARKER)
        token = json.dumps(MARKER).encode()
        self.assertEqual(line.count(token), 1)
        bad = [line.replace(token, value) for value in (
            b'"\xff"', b'NaN', b'Infinity', b'-Infinity', _too_deep_array(),
        )]
        # If the reader resumes at its initial read limit instead of draining
        # to the newline, the remaining bytes look like a fresh tool call.
        over = b" " * (framing.MAX_LINE_BYTES + 1 + 70_000) + line
        replies = self.exchange(_registry(calls.append), b"".join(bad) + over + _tool(17, value="\u2603"))
        self.assertEqual(len(replies), len(bad) + 2)
        errors = [m for m in replies if "error" in m]
        self.assertEqual([(m["id"], m["error"]["code"]) for m in errors],
                         [(None, -32700)] * len(bad) + [(None, -32600)])
        self.assertEqual(errors[0]["error"]["message"], "Parse error: not UTF-8")
        success, = [m for m in replies if "result" in m]
        self.assertEqual(success["id"], 17)
        self.assertEqual(self.outcome(success, error=False)["code"], "ok")
        self.assertEqual(calls, [{"value": "\u2603"}])

    def test_protocol_errors_preserve_only_readable_ids_and_never_invoke_tools(self):
        calls = []
        data = b"".join((
            _tool(1, value=MARKER).replace(b'"2.0"', b'"1.0"'),
            _tool(True, value=MARKER),
            b'{"jsonrpc":"2.0","id":3,"params":{}}\n',
            b'{"jsonrpc":"2.0","id":4,"method":"tools/call","params":[]}\n',
            _request("5", TOOL, value=MARKER),
            _tool(6, "plugin_other_lookup", value=MARKER),
            _tool(7, run_id=False, value=MARKER),
            b'{"jsonrpc":"2.0","method":"tools/call","params":{"name":"plugin_sample_lookup"}}\n',
            _request(8, "ping"),
        ))
        replies = self.exchange(_registry(calls.append), data)
        self.assertEqual([(m["id"], m["error"]["code"]) for m in replies[:-1]], [
            (1, -32600), (None, -32600), (3, -32600), (4, -32602),
            ("5", -32601), (6, -32602), (7, -32602),
        ])
        self.assertEqual(replies[-1], {"jsonrpc": "2.0", "id": 8, "result": {}})
        self.assertEqual(calls, [])

    def test_requested_capabilities_cannot_expand_the_admitted_set(self):
        calls = []
        registry = _registry(calls.append)
        cases = {
            1: ("index.read,index.write", "undeclared_capability"),  # Granted but undeclared.
            2: ('["index.read","archive.read"]', "undeclared_capability"),
            3: ("host.approval", "reserved_capability"),
            4: ("index.read", None),
        }
        requests = [_tool(i, "recursion_plugin_tool_call", plugin_id="sample", tool_name="lookup",
                          arguments={"request": i}, requested_capabilities=caps)
                    for i, (caps, _) in cases.items()]
        answers = self.exchange(registry, b"".join(requests))
        self.assertCountEqual([m["id"] for m in answers], cases.keys())
        for message in answers:
            reason = cases[message["id"]][1]
            body = self.outcome(message, error=reason is not None)
            if reason is None:
                self.assertEqual(body["code"], "ok")
            else:
                self.assertEqual((body["code"], body["reason"]), ("scope_refused", reason))
        self.assertEqual(calls, [{"request": 4}])

    def test_failed_replacement_keeps_the_original_handler_and_grant(self):
        seen = []
        registry = _registry(lambda args: "original")
        original = registry.lookup_by_mcp_name(TOOL)
        for needs, required, reason in (
            (("index.read", "index.write"), (), "not_granted"),
            (("index.read",), ("index.write",), "undeclared_capability"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaises(abi.Refused) as caught:
                    registry.register_tool(plugin_id="sample", tool_name="lookup", handler=seen.append,
                                           declaration=abi.Declaration(needs=needs),
                                           grant=abi.HostGrant(capabilities=("index.read",)),
                                           required_capabilities=required)
                self.assertEqual(caught.exception.code, reason)
                self.assertEqual(registry.lookup_by_mcp_name(TOOL).grant, original.grant)
        answer, = self.exchange(registry, _tool(1))
        self.assertEqual(self.outcome(answer, error=False)["result"], "original")
        self.assertEqual(seen, [])

    def test_permission_change_is_checked_even_with_an_already_listed_tool(self):
        calls = []
        permissions = {"sample": ("read", "write")}
        module = SimpleNamespace(mcp_tools=lambda: [
            {"name": "lookup", "needs": ["plugin.read"], "handler": calls.append},
            {"name": "absent", "needs": ["plugin.extra"], "handler": calls.append},
        ])
        loader = SimpleNamespace(active_plugins=lambda: [SimpleNamespace(plugin_id="sample", module=module)],
                                 permissions=permissions.get)
        registry = ext.PluginToolRegistry()
        self.assertEqual(registry.bind_plugin_host(SimpleNamespace(loader=loader)), 1)
        session, output = self.session(registry)
        self.send(session, INIT + _request(1, "tools/list"))
        permissions["sample"] = ("write",)
        self.send(session, _tool(2, value=MARKER))
        _, listing, denied = self.finish(session, output)
        names = [t["name"] for t in listing["result"]["tools"]]
        self.assertIn(TOOL, names)
        self.assertNotIn("plugin_sample_absent", names)
        body = self.outcome(denied, error=True)
        self.assertEqual((body["code"], body["reason"]), ("scope_refused", "plugin_permission_revoked"))
        self.assertEqual(calls, [])
        permissions["sample"] = ("read",)
        allowed, = self.exchange(registry, _tool(3, value="yes", run_id="r1"))
        self.assertEqual(self.outcome(allowed, error=False)["code"], "ok")
        self.assertEqual(calls, [{"value": "yes"}])  # No control envelope in the plugin arguments.

    def test_effect_arguments_refuse_non_text_keys_even_inside_arrays(self):
        def effect(key):
            return ext.build_plugin_effect(plugin_id="sample", tool_name="lookup", kind="read",
                                           run_id="r1", connection="sample", scope={}, currency="USD",
                                           amount_minor=0, arguments={"rows": [{key: 1}]})

        self.assertEqual(len(effect("1")["payload"]["arguments_sha256"]), 64)
        for key in (1, None, False, 1.5, ("x",)):
            with self.subTest(key=key):
                with self.assertRaises(Refused) as caught:
                    effect(key)
                self.assertEqual(caught.exception.code, "noncanonical_value")

    def test_plugin_result_budget_includes_json_quotes_and_withholds_the_entire_overflow(self):
        def lookup(args):
            length = 256 * 1024 - 2  # The quotes count towards the encoded result.
            if args["over"]:
                return MARKER.ljust(length + 1, "x")
            return "x" * length

        replies = self.exchange(_registry(lookup), _tool(1, over=True) + _tool(2, over=False))
        self.assertCountEqual([m["id"] for m in replies], [1, 2])
        first, second = sorted(replies, key=lambda m: m["id"])
        denied = self.outcome(first, error=True)
        self.assertEqual((denied["code"], denied["reason"]), ("scope_refused", "result_too_large"))
        self.assertNotIn("result", denied)
        self.assertEqual(self.outcome(second, error=False)["result"], "x" * (256 * 1024 - 2))

    def test_worker_exception_omits_cause_and_notes_and_releases_the_worker(self):
        # The registry exposes the outer exception message in detail. Its chain
        # and notes must stay local, as must all traceback frames.
        workers = []

        def fail(arguments):
            workers.append(threading.current_thread())
            exc = RuntimeError("lookup failed")
            exc.add_note(MARKER)
            raise exc from ValueError(arguments["private"])

        answer, = self.exchange(_registry(fail), _tool(1, private=MARKER))
        body = self.outcome(answer, error=True)
        self.assertEqual((body["code"], body["reason"]), ("engine_error", "plugin_error"))
        self.assertNotIn("ValueError", body["detail"])
        worker, = workers
        self.assertIsNot(worker, threading.current_thread())
        self.assertFalse(worker.is_alive())

    def test_overlapping_sessions_reuse_ids_and_names_without_sharing_workers_or_results(self):
        barrier = threading.Barrier(4, timeout=3)
        workers = set()
        lock = threading.Lock()

        def handler(owner):
            def lookup(arguments):
                with lock:
                    workers.add(threading.current_thread())
                barrier.wait()
                return {"owner": owner, "args": arguments}
            return lookup

        sessions = [(i, *self.session(_registry(handler(i)))) for i in range(barrier.parties)]
        for i, session, _ in sessions:
            self.send(session, INIT + _tool(1, value=i))
        for i, session, output in sessions:
            _, answer = self.finish(session, output)
            self.assertEqual(answer["id"], 1)
            self.assertEqual(self.outcome(answer, error=False)["result"], {"owner": i, "args": {"value": i}})
        self.assertEqual(len(workers), barrier.parties)
        self.assertFalse(any(worker.is_alive() for worker in workers))


if __name__ == "__main__":
    unittest.main()
