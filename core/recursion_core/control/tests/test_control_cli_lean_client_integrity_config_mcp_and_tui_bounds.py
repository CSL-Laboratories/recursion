"""Bounds of the control clients: the lean path, ``SocketAPI``, the CLI, the TUI entry, the MCP dispatch, the Codex
snippet, and the strict JSON, lazy logger and lazy record helpers under them.

Every case is in-process with stand-ins: no socket is opened, no daemon, process or store is started, and nothing
depends on the platform, so nothing is skipped.
"""

from __future__ import annotations

import contextlib
import dataclasses
import io
import json
import logging
import tomllib
import unittest
from collections.abc import Mapping
from unittest import mock

from recursion_core.control import _integrity, _lean, cli, client, mcp_tools, resident
from recursion_core.control import tui as tui_entry
from recursion_core.control._lazy_log import LazyLogger, lazy_logger
from recursion_core.control._lazy_record import lazy_dataclass, lazy_field, replace_record
from recursion_core.control.client import UNAVAILABLE, SocketAPI
from recursion_core.control.codex_config import codex_operator_snippet
from recursion_core.control_transport import framing, unix
from recursion_core.control_transport.framing import decode_body, encode_frame

PATH = "/run/user/1000/recursion/control.sock"
INVALID_REPLY = {"code": UNAVAILABLE, "delivered": True, "detail": "daemon:invalid_reply"}
BAD_TIMEOUTS = (0, -1, -0.5, float("nan"), float("inf"), float("-inf"), True, False, "5", None, 1e300, 10**400)
HOSTILE = "a\n\r\x1b]0;x\x07\u202e\x9b\x7f\udc80"
HOSTILE_SHOWN = "a\\n\\r\\x1b]0;x\\x07\\u202e\\x9b\\x7f\\udc80"


def nested(depth: int = 200_000) -> dict:
    """An object nested deeper than any interpreter's JSON encoder goes; built by a loop, so never by recursion."""
    value: dict = {}
    for _ in range(depth):
        value = {"a": value}
    return value


class Sock:
    """A connected socket: ``reply`` is what the daemon wrote, ``send_error`` what ``sendall`` raises."""

    def __init__(self, reply: bytes = b"", send_error: BaseException | None = None) -> None:
        self.incoming, self.send_error = io.BytesIO(reply), send_error
        self.sent, self.timeouts, self.closed = b"", [], False

    def settimeout(self, value) -> None:
        self.timeouts.append(value)

    def sendall(self, data: bytes) -> None:
        if self.send_error is not None:
            raise self.send_error
        self.sent += data

    def recv(self, size: int) -> bytes:
        return self.incoming.read(size)

    def close(self) -> None:
        self.closed = True


class Host(_lean.Host):
    """A Linux machine whose daemon socket is ``sock`` (an exception: what ``connect`` raises)."""

    def __init__(self, sock) -> None:
        super().__init__(environ={"XDG_RUNTIME_DIR": "/run/user/1000"}, platform="linux")
        self.sock, self.posix, self.connects = sock, True, 0

    def getuid(self):
        return 1000

    def geteuid(self):
        return 1000

    def has_unix_transport(self):
        return True

    def connect(self, path, timeout_s):
        self.connects += 1
        if isinstance(self.sock, BaseException):
            raise self.sock
        return self.sock

    def peer_uid(self, sock):
        return 1000


def lean(argv, host, **kwargs) -> tuple:
    out = io.StringIO()
    try:
        return _lean.try_run(argv, host=host, out=out, **kwargs), out.getvalue()
    except KeyboardInterrupt:  # left alone it would end the whole test run, not fail this test
        raise AssertionError("Ctrl-C left the lean path as a traceback") from None


class API:
    """An API that gives ``answer`` to every call, or raises it."""

    def __init__(self, answer) -> None:
        self.answer, self.calls = answer, []

    def call(self, method, params=None):
        self.calls.append((method, params))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def run_cli(argv, answer) -> tuple:
    out, err = io.StringIO(), io.StringIO()
    return cli.main(argv, API(answer), out, err), out.getvalue(), err.getvalue()


class Connect:
    """Stands in for ``UnixControlClient``: records each request as the transport would write it."""

    def __init__(self, before_request=None, error: BaseException | None = None) -> None:
        self.before_request, self.error = before_request, error
        self.connects, self.requests, self.closed = 0, [], 0

    def __call__(self, path, *, timeout_s):
        self.connects += 1
        if self.error is not None:
            raise self.error
        return self

    def request(self, message):
        if self.before_request is not None:
            self.before_request()
        self.requests.append(decode_body(encode_frame(message)[framing.HEADER.size:]))
        return {"ok": True, "result": {"code": "ok"}}

    def close(self) -> None:
        self.closed += 1


class LeanPathTests(unittest.TestCase):
    STOPPED = encode_frame({"ok": True, "result": {"code": "stopped", "run_id": "r1"}})

    def test_a_blank_run_id_is_left_to_the_cli_which_refuses_it(self) -> None:
        for verb in ("status", "stop"):
            for blank in (" ", "   ", "\t", "\n", "\u00a0", "\u3000"):
                with self.subTest(verb=verb, blank=blank):
                    host = Host(Sock(self.STOPPED))
                    self.assertEqual(lean([verb, blank], host), (None, ""))
                    self.assertEqual((host.connects, host.sock.sent), (0, b""))
                    self.assertEqual(run_cli([verb, blank], {"code": "ok"})[0], cli.EXIT_USAGE)
        self.assertEqual(lean(["stop", " r1 "], Host(Sock(self.STOPPED)))[0], 0)  # only a blank one

    def test_ctrl_c_exits_130_as_the_cli_does_and_closes_the_socket(self) -> None:
        for argv in (["status", "r1"], ["stop", "r1"], ["ping"]):
            with self.subTest(argv=argv, at="connect"):
                self.assertEqual(lean(argv, Host(KeyboardInterrupt())), (130, ""))
            with self.subTest(argv=argv, at="write"):
                sock = Sock(send_error=KeyboardInterrupt())
                self.assertEqual(lean(argv, Host(sock)), (130, ""))
                self.assertTrue(sock.closed)
            with self.subTest(argv=argv, at="read"):
                sock = Sock()
                with mock.patch.object(sock, "recv", side_effect=KeyboardInterrupt):
                    self.assertEqual(lean(argv, Host(sock)), (130, ""))
                self.assertTrue(sock.closed)
        self.assertEqual(run_cli(["stop", "r1"], KeyboardInterrupt())[0], 130)

    def test_a_write_that_timed_out_is_never_reported_as_not_delivered(self) -> None:
        # Part of a Stop may have left before the timeout. unix.UnixControlClient reads no refusal after one.
        busy = encode_frame(_lean.BUSY_MESSAGE)
        sock = Sock(busy, send_error=TimeoutError("timed out"))
        code, out = lean(["stop", "r1"], Host(sock))
        self.assertEqual((code, json.loads(out)), (1, {"code": UNAVAILABLE, "delivered": "unknown",
                                                       "detail": "request:TimeoutError"}))
        self.assertEqual(sock.incoming.tell(), 0)  # nothing was read, so nothing was waited for
        # A server that refused and hung up is still read: that request was not delivered.
        sock = Sock(busy, send_error=BrokenPipeError())
        self.assertEqual(json.loads(lean(["stop", "r1"], Host(sock))[1]),
                         {"code": UNAVAILABLE, "delivered": False, "detail": "busy"})

    def test_the_refusal_read_after_a_failed_write_keeps_the_callers_deadline(self) -> None:
        now = [100.0]
        clock = mock.Mock(monotonic=lambda: now[0])
        busy = encode_frame(_lean.BUSY_MESSAGE)
        for spent, waited in ((0.0, 0.5), (1.75, 0.25)):
            with self.subTest(spent=spent), mock.patch.object(framing, "time", clock):
                now[0] = 100.0
                sock = Sock(busy)

                def fail(_data, spent=spent):
                    now[0] += spent
                    raise BrokenPipeError

                sock.sendall = fail
                self.assertEqual(json.loads(lean(["stop", "r1"], Host(sock), timeout_s=2.0)[1])["detail"], "busy")
                self.assertEqual(sock.timeouts[1], waited)
        with mock.patch.object(framing, "time", clock):  # the deadline has passed: no read at all
            sock = Sock(busy)

            def late(_data):
                now[0] += 2.0
                raise BrokenPipeError

            sock.sendall = late
            answer = json.loads(lean(["stop", "r1"], Host(sock), timeout_s=2.0)[1])
        self.assertEqual((answer["delivered"], answer["detail"]), ("unknown", "request:BrokenPipeError"))
        self.assertEqual(sock.incoming.tell(), 0)

    def test_a_reply_too_deep_to_print_is_a_typed_answer(self) -> None:
        # Free-threaded 3.14 decodes nesting that its encoder then refuses; the reply is handed over decoded here,
        # so every interpreter meets that refusal.
        reply = {"ok": True, "result": {"code": "ok", "run": nested()}}
        with mock.patch.object(framing, "read_frame", return_value=reply):
            code, out = lean(["status", "r1"], Host(Sock()))
        self.assertEqual((code, json.loads(out)), (1, INVALID_REPLY))
        self.assertEqual(run_cli(["status", "r1"], reply["result"]), (1, out, ""))  # the same words, the same exit

    def test_a_timeout_that_is_no_positive_number_of_seconds_is_refused_before_connecting(self) -> None:
        for bad in BAD_TIMEOUTS:
            with self.subTest(timeout_s=repr(bad)[:20]):
                host = Host(Sock(self.STOPPED))
                with self.assertRaisesRegex(ValueError, "timeout_s must be a positive number of seconds"):
                    lean(["stop", "r1"], host, timeout_s=bad)
                self.assertEqual(host.connects, 0)
        self.assertEqual(lean(["stop", "r1"], Host(Sock(self.STOPPED)), timeout_s=5)[0], 0)
        self.assertEqual(_lean.EXIT_INTERRUPTED, 130)


class SocketApiTests(unittest.TestCase):
    def test_the_timeout_is_checked_when_the_client_is_made(self) -> None:
        for bad in BAD_TIMEOUTS:
            with self.subTest(timeout_s=repr(bad)[:20]):
                with self.assertRaisesRegex(ValueError, "timeout_s must be a positive number of seconds"):
                    SocketAPI(PATH, timeout_s=bad, connect=Connect())
        self.assertEqual({client.TIMEOUT_MAX_S, _lean.TIMEOUT_MAX_S}, {resident.TIMEOUT_MAX_S})
        for good in (1, 0.25, client.DEFAULT_TIMEOUT_S, client.TIMEOUT_MAX_S):
            self.assertEqual(SocketAPI(PATH, timeout_s=good, connect=Connect()).call("run.list"), {"code": "ok"})

    def test_what_was_checked_is_what_is_sent(self) -> None:
        # The caller changes an object nested in its params between the check and the write.
        nested_params = {"model": "a"}
        connect = Connect(before_request=lambda: nested_params.update(model=object()))
        answer = SocketAPI(PATH, connect=connect).call("run.start", {"options": nested_params})
        self.assertEqual(answer, {"code": "ok"})
        self.assertEqual(connect.requests, [{"op": "control", "method": "run.start",
                                             "params": {"options": {"model": "a"}}}])
        self.assertEqual(connect.closed, 1)

    def test_a_frame_its_reader_would_refuse_is_not_sent(self) -> None:
        connect = Connect()
        for params in ({1: "a", "1": "b"}, {"x": {None: 1, "null": 2}}):  # one key twice once it is JSON
            with self.subTest(params=params):
                self.assertEqual(SocketAPI(PATH, connect=connect).call("run.stop", params),
                                 {"code": UNAVAILABLE, "delivered": False, "detail": "not_sent:frame_not_json"})
        self.assertEqual(connect.connects, 0)

    def test_params_are_read_by_their_items_never_their_truth_value(self) -> None:
        class SaysEmpty(dict):
            def __bool__(self):
                return False

        connect = Connect()
        SocketAPI(PATH, connect=connect).call("run.stop", SaysEmpty(run_id="r1"))
        self.assertEqual(connect.requests[0]["params"], {"run_id": "r1"})

    def test_params_that_cannot_be_read_are_a_typed_refusal(self) -> None:
        class Unreadable(Mapping):
            def __getitem__(self, key):
                raise RuntimeError("synthetic")

            def __iter__(self):
                raise RuntimeError("synthetic")

            def __len__(self):
                return 1

        connect = Connect()
        self.assertEqual(SocketAPI(PATH, connect=connect).call("run.stop", Unreadable()),
                         {"code": UNAVAILABLE, "delivered": False, "detail": "not_sent:params_not_object"})
        self.assertEqual(connect.connects, 0)

    def test_a_path_no_address_can_carry_is_a_typed_refusal(self) -> None:
        # os.fsencode refuses a lone high surrogate on POSIX (UnicodeEncodeError), a socket an embedded NUL.
        for error in (UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed"), ValueError("embedded")):
            with self.subTest(error=type(error).__name__):
                self.assertEqual(SocketAPI(PATH, connect=Connect(error=error)).call("run.stop", {"run_id": "r1"}),
                                 {"code": UNAVAILABLE, "delivered": False, "detail": f"connect:{type(error).__name__}"})


class CliTests(unittest.TestCase):
    COMMANDS = (["status", "r1"], ["stop", "r1"], ["list"], ["conditions"],
                ["start", "--tenant", "t", "--engine", "e", "--prompt", "p"])

    def test_an_answer_that_is_no_object_is_printed_as_unavailable(self) -> None:
        for argv in self.COMMANDS:
            for answer in (None, [1], "ok", 5):
                with self.subTest(argv=argv, answer=answer):
                    code, out, err = run_cli(argv, answer)
                    self.assertEqual((code, json.loads(out), err), (cli.EXIT_ERROR, INVALID_REPLY, ""))

    def test_an_answer_json_cannot_carry_is_never_printed_as_success(self) -> None:
        bad = ({"code": "ok", "x": float("nan")}, {"code": "ok", "x": [float("inf")]}, {"code": "ok", "x": b"1"},
               {"code": "ok", 1: 1, "b": 2}, {"code": "ok", "x": nested()})
        for argv in (["status", "r1"], ["list"]):
            for index, answer in enumerate(bad):
                with self.subTest(argv=argv, answer=index):
                    code, out, err = run_cli(argv, answer)
                    self.assertEqual((code, json.loads(out), err), (cli.EXIT_ERROR, INVALID_REPLY, ""))

    def test_a_code_that_is_not_a_string_exits_one(self) -> None:
        for odd in (["ok"], {"ok": 1}, None, 0):
            with self.subTest(code=odd):
                self.assertEqual(run_cli(["status", "r1"], {"code": odd}),
                                 (cli.EXIT_ERROR, json.dumps({"code": odd}) + "\n", ""))
                self.assertEqual(json.loads(run_cli(["conditions"], {"code": odd})[1]), INVALID_REPLY)

    def test_a_usage_error_is_one_line_of_printable_ascii(self) -> None:
        for argv in (["--" + HOSTILE], ["status", "r1", HOSTILE], ["list", "--" + HOSTILE]):
            with self.subTest(argv=argv):
                code, out, err = run_cli(argv, {"code": "ok"})
                self.assertEqual((code, out), (cli.EXIT_USAGE, ""))
                self.assertTrue(err.startswith("usage error: ") and err.endswith(HOSTILE_SHOWN + "\n"), ascii(err))
                self.assertTrue(err[:-1].isascii() and err[:-1].isprintable(), ascii(err))

    def test_help_goes_to_the_callers_stream(self) -> None:
        for argv in (["--help"], ["stop", "--help"], ["approval", "list", "--help"]):
            out, console = io.StringIO(), io.StringIO()
            with self.subTest(argv=argv), contextlib.redirect_stdout(console):
                self.assertEqual(cli.main(argv, None, out, io.StringIO(), cli.shipped_commands()), cli.EXIT_OK)
                self.assertIn("usage: recursion-control", out.getvalue())
                self.assertEqual(console.getvalue(), "")

    def test_help_into_a_closed_pipe_exits_one(self) -> None:
        closed = mock.Mock(write=mock.Mock(side_effect=BrokenPipeError), flush=mock.Mock())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["--help"], None, closed, io.StringIO()), cli.EXIT_ERROR)


class McpDispatchTests(unittest.TestCase):
    def outcome(self, answer, name="recursion_run_stop"):
        api = API(answer)
        return mcp_tools.call_tool(api, name, {"run_id": "r1"}), api.calls

    def test_a_name_that_is_not_exactly_a_str_reaches_no_tool(self) -> None:
        class Spoof(str):
            def __eq__(self, other):
                return other == "recursion_run_stop"

            __hash__ = str.__hash__

        for name in (Spoof("harmless"), b"recursion_run_stop", {1}, object(), float("nan"), None, 5):
            with self.subTest(name=type(name).__name__):
                result, calls = self.outcome({"code": "stopped"}, name)
                self.assertEqual((calls, result["isError"]), ([], True))
                self.assertEqual(json.loads(result["content"][0]["text"]),
                                 {"code": "method_unknown", "detail": "tool_name_invalid"})

    def test_an_unknown_name_is_repeated_up_to_a_bound(self) -> None:
        for name in ("recursion_run_kill", "x" * 1_000_000):
            result, calls = self.outcome({"code": "stopped"}, name)
            self.assertEqual((calls, result["isError"]), ([], True))
            shown = json.loads(result["content"][0]["text"])["detail"]
            self.assertTrue(shown == name[:128], len(shown))

    def test_an_answer_that_is_no_object_is_structured_as_unknown(self) -> None:
        want = {"code": UNAVAILABLE, "delivered": "unknown", "detail": "answer_not_object"}
        for answer in (None, ["stopped"], "stopped"):
            with self.subTest(answer=answer):
                result, _ = self.outcome(answer)
                self.assertEqual((result["structuredContent"], result["isError"]), (want, True))
                self.assertEqual(json.loads(result["content"][0]["text"]), want)

    def test_an_answer_json_cannot_encode_is_unknown_never_a_raise(self) -> None:
        want = {"code": UNAVAILABLE, "delivered": "unknown", "detail": "answer_not_serializable"}
        circular: dict = {"code": "stopped"}
        circular["self"] = circular
        bad = ({"code": "stopped", "x": b""}, {"code": "stopped", 1: 1, "b": 2}, {"code": "stopped", "x": nested()},
               circular)
        for index, answer in enumerate(bad):
            with self.subTest(answer=index):
                result, calls = self.outcome(answer)
                self.assertEqual(calls, [("run.stop", {"run_id": "r1"})])
                self.assertIs(result["isError"], True)
                self.assertTrue(result["structuredContent"] == want)  # no diff of a deep answer on failure
                self.assertEqual(json.loads(result["content"][0]["text"]), want)


class CodexSnippetTests(unittest.TestCase):
    def test_args_that_are_no_list_are_refused_not_split_or_dropped(self) -> None:
        for bad in ("--stdio", "", b"x", {"--stdio": 1}, {"--stdio"}, iter(["--stdio"]), 0, False):
            with self.subTest(args=type(bad).__name__), self.assertRaisesRegex(TypeError, "args must be a list of str"):
                codex_operator_snippet("rc", "x", bad)  # type: ignore[arg-type]
        for good, want in ((None, []), ([], []), (["--stdio"], ["--stdio"]), (("a", "b"), ["a", "b"])):
            doc = tomllib.loads(codex_operator_snippet("rc", "x", good))
            self.assertEqual(doc["mcp_servers"]["rc"]["args"], want)


class ResidentTuiTests(unittest.TestCase):
    class Client:
        def __init__(self, error: BaseException | None = None) -> None:
            self.error, self.aborted = error, 0

        def abort(self) -> None:
            self.aborted += 1
            if self.error is not None:
                raise self.error

    def test_both_connections_are_closed_when_one_close_raises(self) -> None:
        for error in (OSError("synthetic"), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__):
                made = [self.Client(error), self.Client(RuntimeError("second"))]
                api = tui_entry._ResidentTuiAPI(iter(made).__next__)
                with self.assertRaises(type(error)) as caught:
                    api.close()
                self.assertIs(caught.exception, error)  # the first failure, not the last
                self.assertEqual([one.aborted for one in made], [1, 1])

    def test_the_entry_closes_every_client_it_opened(self) -> None:
        made = [self.Client(KeyboardInterrupt()), *(self.Client() for _ in range(3))]

        def term_main(_argv, factory, **_streams):
            factory()
            factory()
            return 0

        with mock.patch.object(resident, "ResidentAPI", iter(made).__next__), \
                mock.patch.object(tui_entry.term, "main", side_effect=term_main), \
                self.assertRaises(KeyboardInterrupt):
            tui_entry.main(["--resident"], stdout=io.StringIO(), close_stop_wait_ms=0)
        self.assertEqual([one.aborted for one in made], [1, 1, 1, 1])


class StrictJsonTests(unittest.TestCase):
    def test_a_str_subclass_cannot_hide_a_surrogate(self) -> None:
        class Hides(str):
            def isascii(self):
                return True

            def __contains__(self, item):
                return False

        text = '{"a":"\\ud800"}'
        with self.assertRaises(ValueError):
            _integrity.loads(text)
        with self.assertRaisesRegex(TypeError, "a JSON text must be a str"):
            _integrity.loads(Hides(text))
        with self.assertRaisesRegex(TypeError, "a JSON text must be a str"):
            _integrity.loads(b"{}")
        self.assertEqual(_integrity.loads('{"a":1}'), {"a": 1})


class LazyLoggerTests(unittest.TestCase):
    def test_a_name_that_is_no_string_is_refused_as_logging_refuses_it(self) -> None:
        for bad in (b"x", 5, ["x"], None):
            with self.subTest(name=bad), self.assertRaisesRegex(TypeError, "A logger name must be a string"):
                lazy_logger(bad)  # type: ignore[arg-type]
        made = lazy_logger("recursion_core.w4bo")
        self.assertIs(type(made), LazyLogger)
        self.assertIs(made._resolve(), logging.getLogger("recursion_core.w4bo"))


class Outer:
    @lazy_dataclass(frozen=True, slots=True)
    class Inner:
        x: int


class LazyRecordTests(unittest.TestCase):
    def test_a_mutable_default_is_refused_where_the_record_is_declared(self) -> None:
        for value in ([], {}, set(), bytearray()):
            for default in (value, lazy_field(default=value)):
                with self.subTest(default=type(value).__name__, field=default is not value):
                    with self.assertRaisesRegex(ValueError, "mutable default .* use default_factory"):
                        lazy_dataclass()(type("Record", (), {"__annotations__": {"x": "object"}, "x": default}))

        @lazy_dataclass()
        class Good:
            x: list = lazy_field(default_factory=list)
            y: tuple = ()

        one, two = Good(), Good()
        one.x.append(1)
        self.assertEqual((two.x, two.y), ([], ()))

    def test_a_method_the_class_writes_is_kept_as_dataclasses_keeps_it(self) -> None:
        def declare(decorate):
            @decorate
            class Secret:
                token: str
                label: str = ""

                def __repr__(self):
                    return "<secret>"

                def __eq__(self, other):
                    return isinstance(other, type(self)) and self.label == other.label

                def __hash__(self):
                    return 7

            return Secret

        for frozen in (False, True):
            for slots in (False, True):
                with self.subTest(frozen=frozen, slots=slots):
                    for decorate in (dataclasses.dataclass, lazy_dataclass):
                        made = declare(decorate(frozen=frozen, slots=slots))
                        self.assertNotIn("hunter2", repr(made("hunter2")))
                        self.assertEqual(made("a", "same"), made("b", "same"))
                        self.assertEqual(hash(made("a")), 7)

    def test_an_eq_without_a_hash_gets_the_hash_dataclasses_gives_it(self) -> None:
        def declare(decorate):
            @decorate
            class Named:
                name: str

                def __eq__(self, other):
                    return True

            return Named

        for frozen in (False, True):
            with self.subTest(frozen=frozen):
                theirs, ours = (declare(decorate(frozen=frozen)) for decorate in (dataclasses.dataclass, lazy_dataclass))
                self.assertEqual(theirs("a"), theirs("b"))
                self.assertEqual(ours("a"), ours("b"))
                self.assertEqual(theirs.__hash__ is None, ours.__hash__ is None)

    def test_a_nested_slotted_record_keeps_its_qualified_name(self) -> None:
        self.assertEqual(Outer.Inner.__qualname__, "Outer.Inner")  # how pickle and a repr name it
        self.assertEqual(repr(Outer.Inner(1)), "Outer.Inner(x=1)")
        self.assertEqual(replace_record(Outer.Inner(1), x=2), Outer.Inner(2))


class TransportWordsTests(unittest.TestCase):
    def test_the_lean_path_and_the_transport_client_agree_after_a_timed_out_write(self) -> None:
        busy = encode_frame(_lean.BUSY_MESSAGE)
        theirs = object.__new__(unix.UnixControlClient)
        theirs._lock, theirs._timeout_s, theirs._max_frame_bytes = mock.MagicMock(), 5.0, framing.MAX_FRAME_BYTES
        theirs._sock = Sock(busy, send_error=TimeoutError())
        expected = SocketAPI(PATH, connect=lambda _path, *, timeout_s: theirs).call("run.stop", {"run_id": "r1"})
        ours = json.loads(lean(["stop", "r1"], Host(Sock(busy, send_error=TimeoutError())))[1])
        self.assertEqual(ours, expected)
        self.assertEqual(expected["delivered"], "unknown")


if __name__ == "__main__":
    unittest.main()
