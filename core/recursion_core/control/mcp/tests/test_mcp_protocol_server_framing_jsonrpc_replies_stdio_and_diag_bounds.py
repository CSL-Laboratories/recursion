"""Bounds of the Control MCP server's protocol modules: framing, JSON-RPC shapes, the session, its two queues,
the served tools, the socket check, fds 0 to 2 and the fd-level stdio pair.

Every class but ``KeptContractsTest`` holds a defect that was reproduced before it was fixed: each of its tests
fails on the code as it was. ``KeptContractsTest`` holds what the fixes must not change.

Nothing here needs a socket, a daemon, a platform or a third-party package, and no test is skipped anywhere. No
test passes by timing: ``GUARD`` only ends a hang (``MCP_TEST_HANG_GUARD_S`` shortens it for a run expected to fail).
"""

from __future__ import annotations

import io
import json
import math
import os
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

import recursion_core
from recursion_core.control.mcp import extension_tools, framing, jsonrpc, server, socket_check, std_fds, stdio, tools
from recursion_core.control.mcp.diagnostics import DiagnosticQueue
from recursion_core.control.mcp.framing import NOT_JSON, NUMBER_TOO_LONG, Frame, FrameWriter, encode, read_frames
from recursion_core.control.mcp.replies import ReplyQueue
from recursion_core.control.mcp.tools import SchemaUnsupported, Tool, check_arguments

GUARD = float(os.environ.get("MCP_TEST_HANG_GUARD_S", "60"))
CORE = str(Path(recursion_core.__file__).resolve().parent.parent)
SHOWN = 256  # characters of a client's own text that an answer or a log line repeats
DEPTH = 100_000  # nested past every interpreter's JSON encoder
INIT = {"jsonrpc": "2.0", "id": "init", "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}
LIST = {"jsonrpc": "2.0", "id": "list", "method": "tools/list"}
NAN, INF = float("nan"), float("inf")


def call(request_id, name="recursion_run_list", arguments=None) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": name, "arguments": {} if arguments is None else arguments}}


def ping(request_id) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "method": "ping"}


def frames(data: bytes) -> list[Frame]:
    return list(read_frames(io.BytesIO(data)))


def nested(depth: int = DEPTH) -> dict:
    value: dict = {}
    for _ in range(depth):
        value = {"a": value}
    return value


def cycle() -> dict:
    value: dict = {}
    value["self"] = value
    return value


class API:
    """The control API: records every call and answers ``answer``."""

    def __init__(self, answer=None) -> None:
        self.answer = {"code": "ok"} if answer is None else answer
        self.calls: list[tuple] = []

    def call(self, method, params=None):
        self.calls.append((method, params))
        return self.answer


class BoundedCase(unittest.TestCase):
    def bounded(self, fn, *args, **kwargs):
        """What ``fn`` returns or raises, on a thread of its own; a call that never ends fails the test."""

        ended: list = []

        def run() -> None:
            try:
                ended.append((True, fn(*args, **kwargs)))
            except BaseException as exc:  # noqa: BLE001 - raised again below, on the test's thread
                ended.append((False, exc))

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(GUARD)
        self.assertTrue(ended, "the call never ended")
        returned, value = ended[0]
        if not returned:
            raise value
        return value

    def serve(self, api, *lines, **kwargs) -> tuple[list[dict], list[dict]]:
        """The answers and the events of ``server.serve`` over the lines (messages, or bytes as they are)."""

        out, events = io.BytesIO(), []
        data = b"".join(line if isinstance(line, bytes) else encode(line) for line in lines)
        self.assertEqual(0, self.bounded(server.serve, api, io.BytesIO(data), out, log=events.append, **kwargs))
        return [json.loads(line) for line in out.getvalue().splitlines()], events

    def session(self, api=None, write=None, **kwargs) -> tuple[server.LegacySession, list[dict]]:
        """An initialized in-process session and the list its answers go to."""

        written: list[dict] = []

        def keep(message) -> None:
            encode(message)  # refuses what the real writer refuses
            written.append(message)

        session = server.LegacySession(api, write or keep, **kwargs)
        session.initialized = True
        return session, written

    def finish(self, session: server.LegacySession, *messages) -> None:
        for message in messages:
            session.receive(Frame(message=message))
        self.bounded(session.close)


class AmbiguousInputTest(BoundedCase):
    """One line of input is one reading: a line two readers could take two ways is refused."""

    def test_a_repeated_key_is_not_json(self) -> None:
        for line in (b'{"id":1,"id":2}', b'{"a":[{"k":1,"k":1}]}', b'{"p":{"name":"x","\\u006eame":"y"}}',
                     b'{"pad":"' + b"x" * 5000 + b'","n":1,"n":2}'):  # longer than MAX_INT_DIGITS: the other decoder
            with self.subTest(line=line[:40]):
                self.assertEqual([Frame(error=NOT_JSON), Frame(message={"n": 1})], frames(line + b'\n{"n":1}\n'))

    def test_a_number_no_float_can_hold_is_not_json(self) -> None:
        for number in (b"1e999", b"-1e999", b"1" + b"0" * 400 + b".5", b"9" * 4400 + b".0"):
            with self.subTest(number=number[:12]):
                self.assertEqual([Frame(error=NOT_JSON)], frames(b'{"x":[' + number + b"]}\n"))

    def test_a_call_that_names_two_tools_reaches_neither(self) -> None:
        # Whoever vets the line by its first "name" sees a status read; Python alone would send the Stop.
        api = API()
        smuggled = (b'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"recursion_run_status",'
                    b'"name":"recursion_run_stop","arguments":{"run_id":"run-1"}}}\n')
        answers, _ = self.serve(api, INIT, smuggled, ping(3))
        self.assertEqual([], api.calls)
        self.assertEqual({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: not JSON"}},
                         answers[1])
        self.assertEqual({"jsonrpc": "2.0", "id": 3, "result": {}}, answers[2])


class Everything(str):
    """A string equal to every other, with the hash of the stop tool's name."""

    def __eq__(self, other):
        return True

    def __hash__(self):
        return hash("recursion_run_stop")


class Short(str):
    def __len__(self):
        return 1


class Hiding(dict):
    """An object that shows no key when it is walked."""

    def __iter__(self):
        return iter(())


class SubclassTest(BoundedCase):
    """An in-process caller's ``str``, ``int`` or ``dict`` subclass is judged by its type, never by its own answers."""

    def test_an_id_or_a_method_of_a_subclass_is_refused(self) -> None:
        class Number(int):
            pass

        for spoofed in (Everything("a"), Number(1)):
            with self.subTest(id=type(spoofed).__name__):
                self.assertFalse(jsonrpc.valid_id(spoofed))
                self.assertIsInstance(jsonrpc.classify(ping(spoofed)), jsonrpc.Invalid)
        message = dict(ping(1), method=Everything("no/such"))
        self.assertIsInstance(jsonrpc.classify(message), jsonrpc.Invalid)

    def test_a_tool_name_that_equals_every_name_reaches_no_tool(self) -> None:
        api = API({"code": "pending"})
        session, written = self.session(api)
        self.finish(session, call(2, Everything("harmless"), {"run_id": "run-1"}))
        self.assertEqual([], api.calls)
        self.assertEqual(jsonrpc.INVALID_PARAMS, written[0]["error"]["code"])

    def test_arguments_that_misreport_themselves_are_refused(self) -> None:
        text = {"type": "string", "minLength": 1}
        self.assertEqual("arguments must be a string", check_arguments(text, Short("")))
        closed = {"type": "object", "properties": {}, "additionalProperties": False}
        self.assertEqual("arguments must be an object", check_arguments(closed, Hiding(run_id="x")))


class EchoTest(BoundedCase):
    """What a client chose the length of comes back cut: a 2 MiB name was a 6 MiB answer."""

    LONG = "\u0080" * 100_000
    CUT = "\u0080" * SHOWN + "..."

    def test_an_unknown_method_a_tool_and_an_argument_are_repeated_cut(self) -> None:
        cases = {"Method not found: ": dict(ping(2), method=self.LONG), "Unknown tool: ": call(2, self.LONG)}
        for start, message in cases.items():
            with self.subTest(message=start):
                answers, _ = self.serve(API(), INIT, message)
                self.assertEqual(start + self.CUT, answers[1]["error"]["message"])
        with self.subTest(message="argument"):
            answers, _ = self.serve(API(), INIT, call(2, arguments={self.LONG: 1}))
            self.assertEqual(f"Invalid params: arguments.{self.CUT} is not a known argument",
                             answers[1]["error"]["message"])

    def test_the_initialize_line_repeats_the_client_cut(self) -> None:
        hello = json.loads(json.dumps(INIT))
        hello["params"]["protocolVersion"] = hello["params"]["clientInfo"]["name"] = self.LONG
        _, events = self.serve(API(), hello)
        self.assertEqual({"event": "initialize", "requested": self.CUT, "answered": "2025-06-18", "client": self.CUT},
                         events[0])

    def test_the_socket_probe_repeats_the_detail_cut_and_only_a_string(self) -> None:
        for detail, want in (("d" * 300_000, "d" * SHOWN + "..."), (nested(), "no control answer")):
            with self.subTest(detail=type(detail).__name__):
                api = API({"code": socket_check.UNAVAILABLE, "detail": detail})
                with mock.patch.object(socket_check, "locate", return_value="/run/x/control.sock"), \
                        mock.patch.object(socket_check, "check_path"), \
                        self.assertRaises(socket_check.SocketCheckFailed) as caught:
                    socket_check.check({}, make_api=lambda path, api=api: api)
                self.assertTrue(want == caught.exception.detail, "the detail was not cut")


class AnswerTest(BoundedCase):
    """One call's answer, or one descriptor, that cannot be sent costs that request, never the session."""

    def test_an_answer_nested_past_the_encoder_is_that_calls_error(self) -> None:
        def call_tool(_api, _name, _arguments):
            return {"structuredContent": nested()}

        answers, events = self.serve(API(), INIT, call(2), ping(3), call_tool=call_tool)
        by_id = {answer["id"]: answer for answer in answers}
        self.assertEqual({"code": -32603, "message": "Internal error: the answer is not JSON"}, by_id[2]["error"])
        self.assertEqual({}, by_id[3]["result"])
        self.assertEqual({"event": "end_of_input", "stdout_broken": False}, events[-1])
        self.assertNotIn("output_lost", [event["event"] for event in events])

    def test_an_answer_that_is_not_an_object_is_delivery_unknown(self) -> None:
        want = {"code": "control_api_unavailable", "delivered": "unknown", "detail": "mcp:TypeError"}
        for name, answer in (("null", None), ("array", [1]), ("text", "ok"), ("null content", {"structuredContent": None})):
            with self.subTest(answer=name):
                session, written = self.session(call_tool=lambda *_args, answer=answer: answer)
                self.finish(session, call(2))
                self.assertEqual((want, True), (written[0]["result"]["structuredContent"], written[0]["result"]["isError"]))
        with self.subTest(answer="the control API's own"):
            api = API([1])
            session, written = self.session(api)
            self.finish(session, call(2))
            self.assertEqual(({**want, "detail": "answer_not_object"}, 1), (written[0]["result"]["structuredContent"], len(api.calls)))

    def test_a_descriptor_json_cannot_hold_refuses_the_list_and_serving_goes_on(self) -> None:
        for name, value in (("nan", NAN), ("cycle", cycle()), ("object", object()), ("deep", nested())):
            table = [Tool("t", "run.list", {"name": "t", "inputSchema": {"type": "object"}, "extra": value})]
            with self.subTest(descriptor=name, face="serve"):
                answers, _ = self.serve(API(), INIT, LIST, ping(3), tools=table)
                self.assertEqual({"code": -32603, "message": "Internal error: the tool list is not JSON"},
                                 answers[1]["error"])
                self.assertEqual({}, answers[2]["result"])
            with self.subTest(descriptor=name, face="in process"):
                session, written = self.session(tools=table)
                self.finish(session, LIST, ping(3))
                self.assertEqual(["list", 3], [message["id"] for message in written])

    def test_a_reader_of_the_tool_list_cannot_change_what_arguments_are_checked_against(self) -> None:
        api = API()
        session, written = self.session(api)
        session.receive(Frame(message=LIST))
        for tool in written[0]["result"]["tools"]:
            tool["inputSchema"].clear()
            tool["inputSchema"]["type"] = "object"
        self.finish(session, call(2, "recursion_run_stop", {"anything": 1}), dict(LIST, id="again"))
        self.assertEqual([], api.calls)
        self.assertEqual("Invalid params: arguments.run_id is required", written[1]["error"]["message"])
        self.assertIn("properties", written[2]["result"]["tools"][0]["inputSchema"])


class SessionFailureTest(BoundedCase):
    def test_a_log_that_raises_never_keeps_a_failed_output_open(self) -> None:
        # The worker's own failure line raised, so the output was never marked lost and the next Stop was sent.
        api = API()

        def log(_event):
            raise OSError("the log is gone")

        def write(_message):
            raise OSError("stdout is gone")

        hooks: list = []
        session, _ = self.session(api, write, log=log)
        with mock.patch.object(threading, "excepthook", hooks.append):
            self.finish(session, call(2))
            self.finish(session, call(3, "recursion_run_stop", {"run_id": "run-1"}))
        self.assertEqual((["run.list"], []), ([method for method, _ in api.calls], hooks))

    def test_an_exit_from_the_log_goes_on_once_the_output_is_lost(self) -> None:
        def log(_event):
            raise SystemExit("the log")

        def write(_message):
            raise OSError("stdout is gone")

        api = API()
        session, _ = self.session(api, write, log=log)
        with self.assertRaises(SystemExit):
            session.receive(Frame(message=ping(1)))
        self.finish(session, call(2))
        self.assertEqual([], api.calls)

    def test_a_worker_there_is_no_memory_for_gives_back_its_slot_and_its_id(self) -> None:
        real_start = threading.Thread.start

        def start(thread):
            if thread.name == "mcp-tools-call":
                raise MemoryError
            real_start(thread)

        api = API()
        session, written = self.session(api, max_in_flight=1, reserved_stop=0)
        with mock.patch.object(threading.Thread, "start", start):
            session.receive(Frame(message=call(2)))
        self.assertEqual({"code": -32603, "message": "Internal error: no worker for this call"}, written[0]["error"])
        self.assertEqual((0, []), (session.in_flight(), api.calls))
        self.finish(session, call(2))  # the same id, on the one slot
        self.assertEqual(2, written[1]["id"])
        self.assertIn("result", written[1])

    def test_an_exit_from_the_stream_goes_on_whatever_on_broken_raises(self) -> None:
        for raised in (SystemExit("the stream"), KeyboardInterrupt()):
            with self.subTest(raised=type(raised).__name__):
                def write(_data, raised=raised):
                    raise raised

                def on_broken():
                    raise RuntimeError("the callback")

                writer = FrameWriter(types.SimpleNamespace(write=write, flush=lambda: None), on_broken)
                with self.assertRaises(BaseException) as caught:
                    writer.write(ping(1))
                self.assertIs(raised, caught.exception)
                self.assertTrue(writer.broken)


class LimitTest(BoundedCase):
    """A bound that is not a whole number bounds nothing: no size is ever over NaN."""

    OUT_OF_RANGE = (NAN, INF, -INF, True, 2.5, -1)

    def test_a_queue_refuses_a_bound_that_is_not_a_whole_number(self) -> None:
        made = {"replies": lambda bad: ReplyQueue(FrameWriter(io.BytesIO()), max_bytes=bad),
                "diagnostics": lambda bad: DiagnosticQueue(print, max_bytes=bad)}
        for name, make in made.items():
            for bad in self.OUT_OF_RANGE:
                with self.subTest(queue=name, bad=bad), self.assertRaises(ValueError):
                    make(bad)
            with self.subTest(queue=name, bad="text"), self.assertRaises(TypeError):
                make("1024")

    def test_a_session_refuses_a_limit_that_is_not_a_whole_number(self) -> None:
        for name in ("max_in_flight", "reserved_stop", "max_waiting", "max_waiting_stops"):
            for bad in self.OUT_OF_RANGE:
                with self.subTest(limit=name, bad=bad), self.assertRaises(ValueError):
                    server.LegacySession(API(), print, **{name: bad})

    def test_serve_refuses_every_bad_limit_before_it_reads(self) -> None:
        def readline(_limit=-1):
            raise AssertionError("stdin was read")

        for name in ("max_in_flight", "reserved_stop", "max_waiting", "max_waiting_stops",
                     "max_pending_reply_bytes", "max_pending_diagnostic_bytes"):
            with self.subTest(limit=name), self.assertRaises(ValueError):
                self.bounded(server.serve, API(), types.SimpleNamespace(readline=readline), io.BytesIO(), **{name: NAN})

    def test_a_schema_bound_nothing_is_over_is_unsupported(self) -> None:
        for key in ("minimum", "maximum"):
            for bad in (NAN, INF, -INF):
                with self.subTest(key=key, bad=bad), self.assertRaises(SchemaUnsupported):
                    tools._require_supported({"type": "integer", key: bad}, "demo")


class QueueTest(BoundedCase):
    def test_a_thread_that_could_not_be_started_is_started_by_close(self) -> None:
        # close() waited for ever for a thread that never was.
        delivered: list = []
        out = io.BytesIO()
        for name, queue in (("diagnostics", DiagnosticQueue(delivered.append)), ("replies", ReplyQueue(FrameWriter(out)))):
            with self.subTest(queue=name):
                self.assertTrue(queue.offer({"n": 1}))
                with mock.patch.object(queue._thread, "start", side_effect=RuntimeError("can't start new thread")), \
                        self.assertRaises(RuntimeError):
                    queue.start()
                self.assertTrue(self.bounded(queue.close))
        self.assertEqual(([{"n": 1}], b'{"n":1}\n'), (delivered, out.getvalue()))

    def test_close_raises_when_there_is_still_no_thread(self) -> None:
        for name, queue in (("diagnostics", DiagnosticQueue(print)), ("replies", ReplyQueue(FrameWriter(io.BytesIO())))):
            with self.subTest(queue=name):
                self.assertTrue(queue.offer({"n": 1}))
                with mock.patch.object(queue._thread, "start", side_effect=RuntimeError("can't start new thread")):
                    with self.assertRaises(RuntimeError):
                        queue.start()
                    with self.assertRaises(RuntimeError):
                        self.bounded(queue.close)

    def test_an_event_json_cannot_hold_is_dropped_and_counted_never_raised(self) -> None:
        class Unprintable:
            def __repr__(self):
                raise RuntimeError("no repr")

        bad = {"keys that do not sort": {1: 1, "a": 2}, "cycle": cycle(), "repr": {"x": Unprintable()}, "deep": nested()}
        for name, event in bad.items():
            with self.subTest(event=name):
                delivered: list = []
                queue = DiagnosticQueue(delivered.append)
                self.assertFalse(queue.offer(event))
                self.assertTrue(queue.offer({"n": 1}))
                self.assertTrue(self.bounded(queue.close, event))  # as the last line too
                notice = {"event": "diagnostics_dropped", "dropped": 1}
                self.assertEqual([notice, {"n": 1}, notice], delivered)

    def test_a_writer_of_its_own_kind_is_given_the_answer_as_it_was_taken(self) -> None:
        class Keeping(FrameWriter):
            def write(self, message):
                kept.append(message)
                return True

        kept: list = []
        replies = ReplyQueue(Keeping(io.BytesIO()))
        answer = {"id": 1, "result": {"tools": ["a"]}}
        self.assertTrue(replies.offer(answer))
        answer["id"] = 2
        answer["result"]["tools"].append("b")
        self.bounded(replies.close)
        self.assertEqual([{"id": 1, "result": {"tools": ["a"]}}], kept)


class PluginDescriptorTest(BoundedCase):
    def test_a_plugin_schema_nested_too_deep_is_left_out_and_the_others_are_served(self) -> None:
        # The table is built before the server reads: one such plugin kept it from starting at all.
        schema: dict = {"type": "object"}
        for _ in range(5000):
            schema = {"type": "object", "properties": {"a": schema}}
        plugins = [{"name": "plugin_deep", "inputSchema": schema}, {"name": "plugin_ok", "inputSchema": {"type": "object"}}]
        names = [tool.name for tool in extension_tools.composed_extension_tool_table(plugin_tools=plugins)]
        self.assertIn("plugin_ok", names)
        self.assertNotIn("plugin_deep", names)


class PathAndFdTest(BoundedCase):
    def test_a_path_no_file_can_have_is_refused_like_a_missing_one(self) -> None:
        folder = tempfile.gettempdir()
        with mock.patch.object(socket_check, "_private"):  # the folder's owner and mode are not the point here
            for reason, path in (("socket_dir_missing", folder + "/a\0b/control.sock"),
                                 ("socket_missing", folder + "/control\0.sock")):
                with self.subTest(reason=reason), self.assertRaises(socket_check.SocketCheckFailed) as caught:
                    socket_check.check_path(path)
                self.assertEqual(reason, caught.exception.reason)
        answer = socket_check.CheckedSocketAPI(folder + "/a\0b/control.sock", socket_api=API()).call("run.list", {})
        self.assertEqual({"code": socket_check.UNAVAILABLE, "delivered": False,
                          "detail": "socket_check:socket_dir_missing"}, answer)

    def test_a_hole_filled_at_a_standard_fd_stays_filled_across_exec(self) -> None:
        # Python opens files close-on-exec, so the null device was gone again in the next program.
        code = ("import os\n"
                "from recursion_core.control.mcp.std_fds import occupy_standard_fds\n"
                "os.close(0)\n"
                "occupy_standard_fds()\n"
                "print(os.get_inheritable(0))\n")
        env = dict(os.environ, PYTHONPATH=CORE)
        done = subprocess.run([sys.executable, "-B", "-c", code], stdin=subprocess.DEVNULL, capture_output=True,
                              env=env, timeout=GUARD, check=False)
        self.assertEqual((0, b"True"), (done.returncode, done.stdout.strip()), done.stderr[-2000:])

    def test_a_number_that_is_not_the_holes_is_given_back(self) -> None:
        closed: list[int] = []

        def fstat(fd):
            if fd == 1:
                raise OSError("not open")

        fake = types.SimpleNamespace(fstat=fstat, open=lambda _path, _flags: 57, close=closed.append,
                                     set_inheritable=lambda fd, _on: self.fail(f"fd {fd} was kept"),
                                     devnull=os.devnull, O_RDWR=os.O_RDWR)
        with mock.patch.object(std_fds, "os", fake):  # another thread filled fd 1 first, so the open got 57
            std_fds.occupy_standard_fds()
        self.assertEqual([57], closed)


class KeptContractsTest(BoundedCase):
    """What was right before and must stay so."""

    def test_header_framing_is_never_read(self) -> None:
        # The transport is one message per line: a Content-Length header, whatever it says, is a line that is not JSON.
        for header in (b"Content-Length: 40\r\n\r\n", b"Content-Length: -1\r\nContent-Length: 007\r\n\r\n"):
            with self.subTest(header=header):
                answers, _ = self.serve(API(), header, ping(1))
                self.assertEqual([-32700] * header.count(b"Content-Length"),
                                 [answer["error"]["code"] for answer in answers[:-1]])
                self.assertEqual({"jsonrpc": "2.0", "id": 1, "result": {}}, answers[-1])

    def test_the_client_side_decoder_still_keeps_the_last_key_and_reads_infinity(self) -> None:
        self.assertEqual({"n": 2}, framing.decode_line(b'{"n":1,"n":2}\n').message)
        self.assertEqual(math.inf, framing.decode_line(b'{"n":1e999}\n').message["n"])
        self.assertEqual((Frame(message={"n": -INF}), False), framing.decode_line_with_finite(b'{"n":-1e999}\n'))

    def test_input_that_is_one_reading_is_read_as_before(self) -> None:
        self.assertEqual([Frame(message={"a": {"k": 1}, "b": {"k": 1.5e300}, "s": "\ud800"})],
                         frames(b'{"a":{"k":1},"b":{"k":1.5e300},"s":"\\ud800"}\n'))
        self.assertEqual([Frame(error=NUMBER_TOO_LONG)], frames(b'{"n":' + b"9" * 4301 + b"}\n"))
        self.assertEqual([Frame(error=NOT_JSON)], frames(b"[" * 300_000 + b"\n"))

    def test_a_name_at_the_limit_is_repeated_whole_and_an_id_always(self) -> None:
        name, request_id = "m" * SHOWN, "\ud800" + "i" * 5000
        answers, _ = self.serve(API(), dict(ping(request_id), method=name))
        self.assertEqual((request_id, f"Method not found: {name}"), (answers[0]["id"], answers[0]["error"]["message"]))

    def test_an_interrupted_read_loses_nothing_already_read(self) -> None:
        steps = iter([b"ab", KeyboardInterrupt(), b"c\nd", b""])

        def read(_fd, _count):
            step = next(steps)
            if isinstance(step, BaseException):
                raise step
            return step

        with mock.patch.object(stdio, "os", types.SimpleNamespace(read=read)):
            reader = stdio.FdReader(123)
            with self.assertRaises(KeyboardInterrupt):
                reader.readline(100)
            self.assertEqual([b"abc\n", b"d", b""], [reader.readline(100) for _ in range(3)])

    def test_an_fd_that_would_block_or_is_interrupted_fails_the_output_once(self) -> None:
        for raised in (BlockingIOError(), BrokenPipeError(), KeyboardInterrupt()):
            with self.subTest(raised=type(raised).__name__):
                steps, broken = [3, raised], []

                def write(_fd, _data, steps=steps):
                    step = steps.pop(0)
                    if isinstance(step, BaseException):
                        raise step
                    return step

                with mock.patch.object(stdio, "os", types.SimpleNamespace(write=write)):
                    writer = FrameWriter(stdio.FdWriter(123), on_broken=lambda broken=broken: broken.append(True))
                    if isinstance(raised, Exception):
                        self.assertFalse(writer.write(ping(1)))
                    else:
                        with self.assertRaises(KeyboardInterrupt):
                            writer.write(ping(1))
                    self.assertFalse(writer.write(ping(2)))  # nothing follows half a message
                self.assertEqual(([True], []), (broken, steps))


if __name__ == "__main__":
    unittest.main()
