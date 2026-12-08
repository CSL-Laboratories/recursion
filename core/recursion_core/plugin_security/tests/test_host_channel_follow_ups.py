"""The plugin host channel: what each end takes, refuses and promises, pinned where its words and its code met.

Evidence classes: every test here runs ``host_channel.py`` and the published
``host.v1.json`` in this one process, with stand-ins only (a recording core, plain handler functions): no
socket, no host program and no other process. The re-entry tests run a trace function and a signal handler
of this process; each restores what it changed before it ends.
"""

from __future__ import annotations

import base64
import json
import signal
import sys
import threading
import unittest
from pathlib import Path

from recursion_core.plugin_security import host_channel as hc

REPO = Path(__file__).resolve().parents[4]
SCHEMA = REPO / "schemas" / "plugin" / "v1" / "host.v1.json"
FILE = hc.HostEnd.receive.__code__.co_filename


def schema() -> dict:
    return json.loads(SCHEMA.read_text(encoding="utf-8"))


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def call(name="registry", args=None, id_=7):
    return {"type": "call", "id": id_, "name": name, "args": {} if args is None else args}


def words(text: str) -> str:
    return " ".join(text.split())


class Core:
    """A stand-in core: every request its client is handed is kept; the answer is fixed."""

    def __init__(self, answer=b'{"ok":true}'):
        self.requests, self.answer = [], answer

    def client_for(self, caller):
        def client(request):
            self.requests.append((caller, request))
            return self.answer
        return client


def lock_held(end) -> bool:
    owned = getattr(end._lock, "_is_owned", None)
    return owned() if owned is not None else end._lock.locked()


# ------------------------------------------------------------------------------------------------ re-entry
# Each scenario: (make the end and what the outer request needs, the outer request, the inner request, what
# the end holds after the outer request when the inner one took nothing, the outer request's answer).
def _host_call_call():
    host = hc.HostEnd({})
    return host, (lambda: host.call("registry")), (lambda: host.call("registry")), \
        (lambda: (host._next_id, sorted(host._open), sorted(host.answers))), (1, [0], []), \
        {"type": "call", "id": 0, "name": "registry", "args": {}}


def _host_receive_call():
    host = hc.HostEnd({})
    first = host.call("registry")["id"]
    return host, (lambda: host.receive({"type": "result", "id": first, "value": 1})), \
        (lambda: host.call("registry")), \
        (lambda: (host._next_id, sorted(host._open), sorted(host.answers))), (1, [], [0]), None


def _host_receive_receive():
    host = hc.HostEnd({})
    first, second = host.call("registry")["id"], host.call("registry")["id"]
    return host, (lambda: host.receive({"type": "result", "id": first, "value": 1})), \
        (lambda: host.receive({"type": "result", "id": second, "value": 2})), \
        (lambda: (host._next_id, sorted(host._open), sorted(host.answers))), (2, [1], [0]), None


def _daemon_receive_receive():
    core = Core()
    daemon = hc.DaemonEnd("demo.plugin", core)
    return daemon, (lambda: daemon.receive({"type": "core", "id": 3, "bytes_b64": "e30="})), \
        (lambda: daemon.receive({"type": "core", "id": 4, "bytes_b64": "e30="})), \
        (lambda: (daemon._ended, len(core.requests))), (False, 1), \
        {"type": "core", "id": 3, "bytes_b64": b64(b'{"ok":true}')}


def _daemon_receive_load():
    core = Core()
    daemon = hc.DaemonEnd("demo.plugin", core)
    return daemon, (lambda: daemon.receive({"type": "core", "id": 3, "bytes_b64": "e30="})), \
        (lambda: daemon.load("demo.plugin", b"{}", {hc.ARTIFACT: b"x"})), \
        (lambda: (daemon._ended, len(core.requests))), (False, 1), \
        {"type": "core", "id": 3, "bytes_b64": b64(b'{"ok":true}')}


def _daemon_load_bye():
    core = Core()
    daemon = hc.DaemonEnd("demo.plugin", core)
    return daemon, (lambda: len(daemon.load("demo.plugin", b"{}", {hc.ARTIFACT: b"x"})) > 4), \
        (lambda: daemon.receive({"type": "bye", "reason": "inner"})), \
        (lambda: (daemon._ended, len(core.requests))), (False, 0), True


SCENARIOS = {
    "host-call-call": _host_call_call,
    "host-receive-call": _host_receive_call,
    "host-receive-receive": _host_receive_receive,
    "daemon-receive-receive": _daemon_receive_receive,
    "daemon-receive-load": _daemon_receive_load,
    "daemon-load-bye": _daemon_load_bye,
}


def run_window(make, route, nth):
    """Run one scenario; at the ``nth`` line of this module run while this thread holds the end's lock, make the
    inner request (from the trace function itself, or from a signal handler the trace function raises).
    ``nth`` 0 fires nothing and counts those lines."""
    end, outer, inner, after, _, _ = make()
    state = {"lines": 0, "fired": False, "inner": None, "error": None}

    def inside():
        try:
            state["inner"] = repr(inner())
        except BaseException as exc:  # noqa: BLE001 - reported by the test
            state["error"] = type(exc).__name__

    def tracer(frame, event, arg):
        if event == "line" and frame.f_code.co_filename == FILE and lock_held(end):
            state["lines"] += 1
            if state["lines"] == nth and not state["fired"]:
                state["fired"] = True
                if route == "trace":
                    inside()
                else:
                    signal.raise_signal(signal.SIGINT)
                    tick()
        return tracer

    def tick():
        return None

    previous = signal.signal(signal.SIGINT, lambda signum, frame: inside()) if route == "signal" else None
    sys.settrace(tracer)
    try:
        answer = outer()
    finally:
        sys.settrace(None)
        if route == "signal":
            signal.signal(signal.SIGINT, previous)
    return state, answer, after()


class ReentryEveryWindowTests(unittest.TestCase):
    """A request made on an end by the thread inside it is refused in EVERY line that end runs under its lock."""

    def check_route(self, route):
        for name, make in SCENARIOS.items():
            counted, answer, held_after = run_window(make, route, 0)
            _, _, _, _, want_after, want_answer = make()
            self.assertGreater(counted["lines"], 0, name)
            self.assertEqual((answer, held_after), (want_answer, want_after), name)
            for nth in range(1, counted["lines"] + 1):
                with self.subTest(route=route, scenario=name, line=nth):
                    state, answer, held_after = run_window(make, route, nth)
                    self.assertTrue(state["fired"])
                    self.assertEqual((state["error"], state["inner"]), ("ChannelReentered", None),
                                     "a request from inside the end was served, not refused")
                    self.assertEqual(answer, want_answer)
                    self.assertEqual(held_after, want_after)

    def test_a_trace_function_is_refused_in_every_line_under_the_lock(self):
        self.check_route("trace")

    @unittest.skipUnless(threading.current_thread() is threading.main_thread(), "signal handlers run in the main thread")
    def test_a_signal_handler_is_refused_in_every_line_under_the_lock(self):
        self.check_route("signal")

    def test_a_reentering_request_is_refused_before_it_is_checked(self):
        """A request from inside costs no check (no base64 decoding): check_message runs for the outer one only."""
        host = hc.HostEnd({})
        first = host.call("registry")["id"]
        real, checks, seen = hc.check_message, [], {}

        def counted(message, *, receiver):
            checks.append(message.get("id") if type(message) is dict else None)
            return real(message, receiver=receiver)

        def tracer(frame, event, arg):
            if event == "call" and frame.f_code is real.__code__ and "error" not in seen:
                seen["error"] = None
                try:
                    host.receive({"type": "core", "id": 99, "bytes_b64": b64(b"x" * 300)})
                except BaseException as exc:  # noqa: BLE001 - reported below
                    seen["error"] = type(exc).__name__
            return None

        hc.check_message = counted
        sys.settrace(tracer)
        try:
            answer = host.receive({"type": "result", "id": first, "value": 1})
        finally:
            sys.settrace(None)
            hc.check_message = real
        self.assertIsNone(answer)
        self.assertEqual(seen["error"], "ChannelReentered")
        self.assertEqual(checks, [first], "the request from inside was checked before it was refused")
        self.assertEqual(sorted(host.answers), [first])

    def test_the_header_says_every_window(self):
        header = words(hc.__doc__)
        self.assertIn("is refused at once with ``ChannelReentered`` (code ``end_reentered``) and never waits", header)
        self.assertIn("from the line where a section sets its mark", header)
        self.assertIn("before its message is checked, to after its lock is let go", header)
        self.assertIn("checked or not", header)


# ------------------------------------------------------------------------------------------------ frame limit
class FrameLimitReaderTests(unittest.TestCase):
    """A reader handed frame_limit('daemon') must pass every body to decode, which holds 1 MiB for all but a load."""

    def test_a_body_over_one_mib_of_each_type_but_load_is_refused_by_decode(self):
        # A guard: decode holds this already. A reader that skips decode would not.
        bodies = {
            "hello": {"type": "hello", "channel": hc.CHANNEL},
            "call": call(),
            "core": {"type": "core", "id": 1, "bytes_b64": ""},
            "result": {"type": "result", "id": 1, "value": None},
            "refusal": {"type": "refusal", "id": None, "code": "message_invalid", "detail": ""},
            "bye": {"type": "bye", "reason": ""},
        }
        self.assertEqual(sorted(bodies), sorted(set(hc.MESSAGE_TYPES) - {"load"}))
        for kind, message in bodies.items():
            with self.subTest(type=kind):
                pad = "x" * (hc.MAX_FRAME_BYTES + 1)
                body = json.dumps(dict(message, pad=pad), separators=(",", ":")).encode("utf-8")
                self.assertGreater(len(body), hc.MAX_FRAME_BYTES)
                self.assertLessEqual(len(body), hc.frame_limit("daemon"))
                with self.assertRaises(hc.ChannelRefusal) as caught:
                    hc.decode(body, sender="daemon")
                self.assertEqual(caught.exception.code, "message_invalid")
                self.assertIn("only a load may pass 1 MiB", caught.exception.detail)

    def test_frame_limit_and_the_header_say_a_reader_must_pass_every_body_to_decode(self):
        doc = words(hc.frame_limit.__doc__)
        self.assertIn("must pass every body it reads to ``decode``", doc)
        self.assertIn("holds 1 MiB for every type but ``load``", doc)
        self.assertIn("A reader handed ``frame_limit(\"daemon\")`` must pass every body it reads to ``decode``",
                      words(hc.__doc__))


# ------------------------------------------------------------------------------------------------ answer_call
class ExitDict(dict):
    def items(self):
        raise SystemExit(9)


class BoomDict(dict):
    def items(self):
        raise RuntimeError("ran while the value was written")


class StopDict(dict):
    def items(self):
        raise KeyboardInterrupt


class FlipDict(dict):
    """Valid when first written, then a key no frame can carry: only the checked copy may be answered."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.writes = 0

    def items(self):
        self.writes += 1
        return dict.items(self) if self.writes == 1 else iter([(object(), 1)])


class Escape(BaseException):
    pass


class AnswerCallTests(unittest.TestCase):
    """answer_call writes the value inside the handler's guard and answers its checked copy, never the live one."""

    def answer(self, handler):
        return hc.HostEnd({"registry": handler}).receive(call())

    def test_a_value_whose_own_code_raises_is_call_failed_naming_its_type_and_the_host_goes_on(self):
        for value, named in ((ExitDict(a=1), "SystemExit"), (BoomDict(a=1), "RuntimeError")):
            with self.subTest(value=type(value).__name__):
                answer = self.answer(lambda value=value: value)
                self.assertEqual((answer["type"], answer["id"], answer["code"]), ("refusal", 7, "call_failed"))
                self.assertIn(named, answer["detail"])
                self.assertEqual(hc.decode(hc.encode(answer)[4:]), answer)

    def test_the_answer_holds_the_checked_copy_never_the_live_value(self):
        live = FlipDict(a=[1, {"b": None}])
        answer = self.answer(lambda: live)
        self.assertEqual(answer, {"type": "result", "id": 7, "value": {"a": [1, {"b": None}]}})
        self.assertIs(type(answer["value"]), dict)
        self.assertIsNot(answer["value"], live)
        self.assertEqual(hc.decode(hc.encode(answer)[4:]), answer)  # the sending loop goes on

    def test_every_base_exception_but_keyboard_interrupt_is_call_failed(self):
        for kind in (Escape, GeneratorExit, BaseException):
            def handler(kind=kind):
                raise kind()
            with self.subTest(kind=kind.__name__):
                answer = self.answer(handler)
                self.assertEqual((answer["type"], answer["code"], answer["detail"]), ("refusal", "call_failed", kind.__name__))
        with self.assertRaises(KeyboardInterrupt):
            self.answer(lambda: StopDict(a=1))

    def test_the_docstring_names_exactly_what_passes(self):
        doc = words(hc.answer_call.__doc__)
        self.assertIn("Every other exception of the handler or of its value's own code, a ``BaseException`` too, is "
                      "``call_failed``", doc)
        self.assertIn("Only ``KeyboardInterrupt`` passes", doc)
        self.assertIn("the checked copy", doc)


# ------------------------------------------------------------------------------------------------ refusal
class RefusalReadsNothingTests(unittest.TestCase):
    """A message refused for its field names is not read at all: no caller's code runs in its refusal."""

    def test_no_keys_code_runs_and_nothing_escapes_at_either_end(self):
        ran = []

        class Key(str):
            def __eq__(self, other):
                ran.append(str(self))
                return str.__eq__(self, other)
            __hash__ = str.__hash__

        class BadKey(str):
            def __eq__(self, other):
                raise RuntimeError("a key's own comparison ran")
            __hash__ = str.__hash__

        for name, make in (("host", lambda: hc.HostEnd({})), ("daemon", lambda: hc.DaemonEnd("demo.plugin", Core()))):
            for key in (Key, BadKey):
                with self.subTest(end=name, key=key.__name__):
                    ran.clear()
                    answer = make().receive({key("id"): 42, "type": "call"})
                    self.assertEqual((answer["type"], answer["id"], answer["code"]), ("refusal", None, "message_invalid"))
                    self.assertEqual(ran, [])
                    with self.subTest(direct=True):
                        refused = hc.refusal({key("id"): 42}, hc.ChannelRefusal("message_invalid", "x"))
                        self.assertIsNone(refused["id"])
                        self.assertEqual(ran, [])

    def test_a_readable_id_is_still_echoed(self):
        answer = hc.HostEnd({}).receive({"type": "call", "id": 5, "name": "registry", "args": []})
        self.assertEqual((answer["id"], answer["code"]), (5, "message_invalid"))


# ------------------------------------------------------------------------------------------------ load sizes
class HostLoadSizeTests(unittest.TestCase):
    """Both ends hold a load's manifest and each file to their sizes, refused load_too_large with the same words."""

    def through_the_wire(self, message):
        frame = hc.encode(message)
        return hc.decode(frame[4:], sender="daemon")

    def daemon_words(self, manifest_bytes, files):
        with self.assertRaises(hc.ChannelRefusal) as caught:
            hc.DaemonEnd("demo.plugin", Core()).load("demo.plugin", manifest_bytes, files)
        return caught.exception

    def test_an_oversized_manifest_or_file_is_refused_at_the_host_as_at_the_daemon(self):
        cases = (
            (b"m" * (hc.MAX_MANIFEST_BYTES + 1), {hc.ARTIFACT: b""}),
            (b"", {hc.ARTIFACT: b"x" * (hc.MAX_ARTIFACT_BYTES + 1)}),
        )
        for manifest_bytes, files in cases:
            with self.subTest(manifest=len(manifest_bytes), files=sorted(map(len, files.values()))):
                message = {"type": "load", "plugin_id": "demo.plugin", "manifest_b64": b64(manifest_bytes),
                           "files": {path: b64(data) for path, data in files.items()}}
                got = self.through_the_wire(message)
                with self.assertRaises(hc.ChannelRefusal) as caught:
                    hc.check_message(got, receiver="host")
                at_daemon = self.daemon_words(manifest_bytes, files)
                self.assertEqual((caught.exception.code, caught.exception.detail), (at_daemon.code, at_daemon.detail))
                self.assertEqual(caught.exception.code, "load_too_large")
                answer = hc.HostEnd({}).receive(got)
                self.assertEqual((answer["type"], answer["code"]), ("refusal", "load_too_large"))

    def test_a_load_at_its_sizes_is_still_taken_at_the_host(self):
        for pad in (0, 1, 2):
            message = {"type": "load", "plugin_id": "demo.plugin",
                       "manifest_b64": b64(b"m" * (hc.MAX_MANIFEST_BYTES - pad)),
                       "files": {hc.ARTIFACT: b64(b"x" * (hc.MAX_ARTIFACT_BYTES - pad))}}
            with self.subTest(pad=pad):
                self.assertEqual(hc.check_message(self.through_the_wire(message), receiver="host")["type"], "load")
                self.assertIsNone(hc.HostEnd({}).receive(self.through_the_wire(message)))


# ------------------------------------------------------------------------------------------------ bye
class OwnByeTests(unittest.TestCase):
    """An end that SENDS a bye is ended as one that took it: every later message is refused, nothing more is sent."""

    REQUEST = {"type": "core", "id": 5, "bytes_b64": b64(b'{"protocol":"csl-core/v0"}')}

    def test_after_the_daemons_own_bye_a_core_request_never_reaches_the_core(self):
        core = Core()
        daemon = hc.DaemonEnd("demo.plugin", core)
        frame = daemon.bye("unloading")
        self.assertEqual(hc.decode(frame[4:], sender="daemon"), {"type": "bye", "reason": "unloading"})
        answer = daemon.receive(dict(self.REQUEST))
        self.assertEqual((answer["type"], answer["code"]), ("refusal", "message_invalid"))
        self.assertIn("ended with a bye", answer["detail"])
        self.assertEqual(core.requests, [])
        with self.assertRaises(ValueError) as caught:
            daemon.load("demo.plugin", b"{}", {hc.ARTIFACT: b"x"})
        self.assertIn("nothing more is sent", str(caught.exception))

    def test_after_the_hosts_own_bye_nothing_more_is_sent_or_taken(self):
        ran = []
        host = hc.HostEnd({"registry": lambda: ran.append(1)})
        open_id = host.call("registry")["id"]
        self.assertEqual(hc.decode(host.bye("done")[4:]), {"type": "bye", "reason": "done"})
        for message in (call(), {"type": "result", "id": open_id, "value": 1}):
            with self.subTest(type=message["type"]):
                self.assertEqual(host.receive(message)["code"], "message_invalid")
        self.assertEqual((ran, host.answers), ([], {}))
        with self.assertRaises(ValueError):
            host.call("registry")

    def test_a_second_bye_and_a_bye_after_a_taken_one_send_nothing(self):
        for make in (lambda: hc.HostEnd({}), lambda: hc.DaemonEnd("demo.plugin", Core())):
            first, second = make(), make()
            first.bye("x")
            self.assertIsNone(second.receive({"type": "bye", "reason": "peer"}))
            for end in (first, second):
                with self.assertRaises(ValueError) as caught:
                    end.bye("again")
                self.assertIn("nothing more is sent", str(caught.exception))

    def test_a_bye_reason_out_of_form_is_refused_and_the_channel_stays_up(self):
        host = hc.HostEnd({})
        for reason in ("r" * 201, 7):
            with self.subTest(reason=repr(reason)[:20]):
                with self.assertRaises(ValueError):
                    host.bye(reason)
        self.assertEqual(host.call("registry")["id"], 0)

    def test_the_header_and_the_schema_say_a_bye_sent_or_taken(self):
        header = words(hc.__doc__)
        self.assertIn("a ``bye`` this end sends (``bye``, which returns its frame) ends the channel at this end as a "
                      "``bye`` it takes does", header)
        self.assertIn("that holds for a section that begins after the ``bye`` is taken", header)
        s = schema()
        self.assertIn("at the end that sent it as at the end that took it", s["$defs"]["bye"]["description"])
        self.assertIn("this holds at the end that sent the bye as at the end that took it", s["description"])


# ------------------------------------------------------------------------------------------------ answer size
class AnswerSizeTests(unittest.TestCase):
    """An answer no frame can carry is never made: a result too large is call_failed, a core answer a refusal."""

    def test_a_result_over_one_frame_is_call_failed_saying_it_is_too_large_to_send(self):
        answer = hc.HostEnd({"registry": lambda: "x" * (1100 * 1024)}).receive(call())
        self.assertEqual((answer["type"], answer["id"], answer["code"]), ("refusal", 7, "call_failed"))
        self.assertIn("too large to send", answer["detail"])
        self.assertEqual(hc.decode(hc.encode(answer)[4:]), answer)

    def test_a_result_that_fills_the_frame_exactly_is_still_answered(self):
        envelope = len(hc.encode({"type": "result", "id": 7, "value": ""})) - 4
        value = "v" * (hc.MAX_FRAME_BYTES - envelope)
        answer = hc.HostEnd({"registry": lambda: value}).receive(call())
        self.assertEqual(answer["type"], "result")
        self.assertEqual(len(hc.encode(answer)) - 4, hc.MAX_FRAME_BYTES)
        over = hc.HostEnd({"registry": lambda: value + "é"}).receive(call())
        self.assertEqual(over["code"], "call_failed")

    def test_a_core_answer_over_one_frame_is_refused_saying_it_is_too_large_to_send(self):
        core = Core(answer=b"y" * (800 * 1024))
        answer = hc.DaemonEnd("demo.plugin", core).receive({"type": "core", "id": 7, "bytes_b64": "e30="})
        self.assertEqual((answer["type"], answer["id"]), ("refusal", 7))
        self.assertIn(answer["code"], hc.REFUSAL_CODES)
        self.assertIn("too large to send", answer["detail"])
        self.assertEqual(hc.decode(hc.encode(answer)[4:]), answer)
        self.assertEqual(len(core.requests), 1)

    def test_a_core_answer_that_fills_the_frame_exactly_is_still_sent(self):
        # base64 grows by four characters at a time: an id of the right length makes the frame exactly full.
        for id_ in (7, 17, 107, 1007):
            envelope = len(hc.encode({"type": "core", "id": id_, "bytes_b64": ""})) - 4
            if (hc.MAX_FRAME_BYTES - envelope) % 4 == 0:
                break
        size = (hc.MAX_FRAME_BYTES - envelope) // 4 * 3
        request = {"type": "core", "id": id_, "bytes_b64": "e30="}
        answer = hc.DaemonEnd("demo.plugin", Core(answer=b"y" * size)).receive(dict(request))
        self.assertEqual((answer["type"], answer["id"]), ("core", id_))
        self.assertEqual(len(hc.encode(answer)) - 4, hc.MAX_FRAME_BYTES)
        over = hc.DaemonEnd("demo.plugin", Core(answer=b"y" * (size + 1))).receive(dict(request))
        self.assertEqual((over["type"], over["id"], over["code"]), ("refusal", id_, "call_failed"))
        self.assertIn("too large to send", over["detail"])


# ------------------------------------------------------------------------------------------------ a stale mark
class _Raised(RuntimeError):
    """What the hook of the stale-mark test raises, at one line event of the end's module."""


def _stale_scenarios():
    """Each: (name, the end, the outer request, the requests that must be served after it, the inner request)."""
    host = hc.HostEnd({"registry": lambda: 1})
    yield ("host-receive", host, lambda: host.receive(call()),
           (lambda: host.receive(call(id_=8))["type"] == "result", lambda: host.call("registry")["type"] == "call"),
           lambda: host.call("registry"))
    host = hc.HostEnd({"registry": lambda: 1})
    yield ("host-call", host, lambda: host.call("registry"),
           (lambda: host.receive(call(id_=8))["type"] == "result", lambda: host.call("registry")["type"] == "call"),
           lambda: host.call("registry"))
    for name in ("daemon-receive", "daemon-load"):
        daemon = hc.DaemonEnd("demo.plugin", Core())
        core = {"type": "core", "id": 3, "bytes_b64": "e30="}
        load = (lambda daemon=daemon: daemon.load("demo.plugin", b"{}", {hc.ARTIFACT: b"x"}))
        outer = (lambda daemon=daemon, core=core: daemon.receive(dict(core))) if name == "daemon-receive" else load
        yield (name, daemon, outer,
               (lambda daemon=daemon, core=core: daemon.receive(dict(core, id=4))["type"] == "core",
                lambda load=load: type(load()) is bytes),
               lambda daemon=daemon, core=core: daemon.receive(dict(core, id=9)))


def run_hooked(nth, raise_it):
    """Run every scenario's outer request with a trace function that, at the ``nth`` line event of the end's
    module, raises ``_Raised`` (``raise_it``) or makes the inner request while the end's mark is set. ``nth`` 0
    does neither and counts the line events. Returns, per scenario, (line events, the line it fired at, what the
    inner request did, the requests after it that were not served)."""
    out = {}
    for name, end, outer, after, inner in _stale_scenarios():
        state = {"lines": 0, "at": None, "inner": None}

        def tracer(frame, event, arg, state=state, end=end, inner=inner):
            if event == "line" and frame.f_code.co_filename == FILE:
                state["lines"] += 1
                if state["lines"] == nth and state["at"] is None:
                    state["at"] = frame.f_lineno
                    if raise_it:
                        raise _Raised(frame.f_lineno)
                    if getattr(end, "_depth", 0):
                        try:
                            inner()
                            state["inner"] = "served"
                        except hc.ChannelReentered:
                            state["inner"] = "refused"
                    else:
                        state["inner"] = "outside"
            return tracer

        sys.settrace(tracer)
        try:
            outer()
        except _Raised:
            pass
        finally:
            sys.settrace(None)
        dead = []
        for index, request in enumerate(after):
            try:
                if not request():
                    dead.append((index, "answered wrongly"))
            except hc.ChannelReentered:
                dead.append((index, "ChannelReentered"))
        out[name] = (state["lines"], state["at"], state["inner"], dead)
    return out


class StaleMarkTests(unittest.TestCase):
    """An exception a hook raises at any line of a section leaves no end dead, and no true re-entry is served."""

    def test_a_hook_that_raises_at_any_line_leaves_the_end_serving_and_a_true_reentry_is_still_refused(self):
        counted = run_hooked(0, False)
        dead, served, refused = [], [], 0
        for nth in range(1, max(lines for lines, _, _, _ in counted.values()) + 1):
            for name, (_, at, _, left) in run_hooked(nth, True).items():
                if left:
                    dead.append((name, at, left))
            for name, (_, at, inner, _) in run_hooked(nth, False).items():
                if inner == "served":
                    served.append((name, at))
                refused += inner == "refused"
        for name, (lines, _, _, _) in counted.items():
            self.assertGreater(lines, 0, name)
        self.assertEqual(dead, [], "a hook's exception left an end refusing every later request on this thread")
        self.assertEqual(served, [], "a request from inside a running section was served")
        self.assertGreater(refused, 0)


# ------------------------------------------------------------------------------------------------ the value's own type
def _raising_dict(exc):
    class Raising(dict):
        def items(self):
            raise exc
    return Raising(a=1)


def _nested_past_the_writer(depth=100_000, most=1_600_000):
    """A list nested deeper than the JSON writer follows in this thread: ``depth`` levels, and twice as many
    each time the writer still writes it, up to ``most``. How deep the writer follows is bound by the thread's own
    stack where the interpreter measures it (3.14), so no one depth is past it on every machine. The host end
    writes the value from deeper in the same thread, so it has no more room than this."""
    nested, levels = [], 0
    while True:
        for _ in range(depth - levels):
            nested = [nested]
        levels = depth
        try:
            json.dumps(nested)
        except RecursionError:
            return nested
        if depth >= most:
            raise AssertionError(f"the JSON writer follows a list nested {depth} deep in this thread")
        depth *= 2


class ValueOwnExceptionTests(unittest.TestCase):
    """A value's own exception is call_failed naming its own type, never a guess at a fault of the value."""

    def answer(self, value):
        answer = hc.HostEnd({"registry": lambda: value}).receive(call())
        self.assertEqual((answer["type"], answer["id"], answer["code"]), ("refusal", 7, "call_failed"))
        self.assertEqual(hc.decode(hc.encode(answer)[4:]), answer)
        return answer["detail"]

    def test_a_values_own_type_error_is_named_type_error(self):
        self.assertEqual(self.answer(_raising_dict(TypeError("mine"))), "TypeError")

    def test_a_values_own_value_error_is_named_value_error(self):
        self.assertEqual(self.answer(_raising_dict(ValueError("mine"))), "ValueError")

    def test_a_values_own_recursion_error_is_named_recursion_error(self):
        self.assertEqual(self.answer(_raising_dict(RecursionError("mine"))), "RecursionError")

    def test_a_values_own_unicode_encode_error_is_named_unicode_encode_error(self):
        self.assertEqual(self.answer(_raising_dict(UnicodeEncodeError("utf-8", "x", 0, 1, "mine"))),
                         "UnicodeEncodeError")

    def test_an_int_too_long_to_write_is_named_an_int_and_the_encoders_own_faults_keep_their_names(self):
        detail = self.answer(10 ** (sys.get_int_max_str_digits() + 700))
        self.assertTrue(detail.startswith(f"int (more than {sys.get_int_max_str_digits()} digits"), detail)
        nested = _nested_past_the_writer()
        circular = []
        circular.append(circular)
        for value, named in (({1, 2}, "set"), ({(1, 2): 3}, "dict (a key that is not text"),
                             (float("nan"), "float (NaN or infinity)"), (circular, "a value that holds itself"),
                             (nested, "a value nested too deep"), ("\ud800", "str (it holds a lone surrogate)")):
            with self.subTest(named=named):
                self.assertTrue(self.answer(value).startswith(named))


# ------------------------------------------------------------------------------------------------ type before compare
def _text_classes(ran):
    """A subclass of text whose comparison is recorded, and one whose comparison raises."""
    class Recorded(str):
        def __eq__(self, other):
            ran.append(("eq", str(self)))
            return str.__eq__(self, other)

        def __ne__(self, other):
            ran.append(("ne", str(self)))
            return str.__ne__(self, other)
        __hash__ = str.__hash__

    class Raising(str):
        def __eq__(self, other):
            raise RuntimeError("a value's own comparison ran")
        __ne__ = __eq__
        __hash__ = str.__hash__

    return Recorded, Raising


class TypeBeforeCompareTests(unittest.TestCase):
    """A received value is compared only once its type is held: no value's code runs, nothing escapes receive."""

    def check(self, make, messages):
        ran = []
        for kind in _text_classes(ran):
            for label, message in messages(kind):
                with self.subTest(value=kind.__name__, message=label):
                    ran.clear()
                    answer = make().receive(message)
                    self.assertEqual((answer["type"], answer["code"]), ("refusal", "message_invalid"))
                    self.assertEqual(ran, [], "a value's own comparison ran in a check")

    def test_at_the_host_a_hellos_channel_is_held_to_text_before_it_is_compared(self):
        self.check(lambda: hc.HostEnd({}), lambda kind: [("hello", {"type": "hello", "channel": kind(hc.CHANNEL)})])

    def test_at_the_daemon_a_hellos_channel_and_a_calls_name_are_held_to_text_before_they_are_compared(self):
        self.check(lambda: hc.DaemonEnd("demo.plugin", Core()), lambda kind: [
            ("hello", {"type": "hello", "channel": kind(hc.CHANNEL)}),
            ("call", call(name=kind("net.request"))), ("call-unreserved", call(name=kind("registry")))])

    def test_at_the_host_a_hellos_gil_check_is_held_to_text_before_it_is_compared(self):
        self.check(lambda: hc.HostEnd({}), lambda kind: [
            ("hello-gil-on", {"type": "hello", "channel": hc.CHANNEL, "gil_check": kind("on")}),
            ("hello-gil-off", {"type": "hello", "channel": hc.CHANNEL, "gil_check": kind("off")}),
        ])
        ran = []

        class EqOn:
            def __eq__(self, other):
                ran.append(("eq", other))
                return other == "on"

        class RaisingEq:
            def __eq__(self, other):
                raise RuntimeError("non-str __eq__ ran")

        for bad_val in (EqOn(), RaisingEq()):
            with self.subTest(value=type(bad_val).__name__):
                ran.clear()
                msg = {"type": "hello", "channel": hc.CHANNEL, "gil_check": bad_val}
                answer = hc.HostEnd({}).receive(msg)
                self.assertEqual((answer["type"], answer["code"]), ("refusal", "message_invalid"))
                self.assertIn("gil_check", answer["detail"])
                with self.assertRaises(hc.ChannelRefusal) as caught:
                    hc.check_message(msg, receiver="host")
                self.assertEqual(caught.exception.code, "message_invalid")
                self.assertEqual(ran, [])


# ------------------------------------------------------------------------------------------------ silent after a bye
class SilentAfterByeTests(unittest.TestCase):
    """A refusal that arrives after a bye is dropped: two ended ends fall silent; before a bye nothing changes."""

    STEPS = 100  # the bound of the exchange below: before, every one of these steps carried a frame

    def test_two_ended_ends_fall_silent_after_the_first_refusal(self):
        core = Core()
        daemon, host = hc.DaemonEnd("demo.plugin", core), hc.HostEnd({"registry": lambda: 1})
        self.assertIsNone(daemon.receive(hc.decode(host.bye("done")[4:])))  # the host sent it, the daemon took it
        frames, message, to = [], call(), daemon
        for _ in range(self.STEPS):
            answer = to.receive(message)
            if answer is None:
                break
            frames.append(hc.encode(answer))
            message, to = hc.decode(frames[-1][4:], sender="daemon" if to is daemon else "host"), \
                (host if to is daemon else daemon)
        self.assertEqual(len(frames), 1, "two ended ends went on answering each other's refusals")
        first = hc.decode(frames[0][4:])
        self.assertEqual((first["type"], first["code"]), ("refusal", "message_invalid"))
        self.assertIn("ended with a bye", first["detail"])
        self.assertEqual((core.requests, host.answers), ([], {}))

    def test_a_refusal_before_a_bye_and_one_out_of_form_after_it_are_answered_as_before(self):
        host = hc.HostEnd({})
        open_id = host.call("registry")["id"]
        refused = {"type": "refusal", "id": open_id, "code": "call_unknown", "detail": ""}
        self.assertIsNone(host.receive(refused))
        self.assertIs(host.answers[open_id], refused)
        for end in (hc.HostEnd({}), hc.DaemonEnd("demo.plugin", Core())):
            with self.subTest(end=type(end).__name__):
                out_of_form = {"type": "refusal", "id": None, "code": "call_unknown", "detail": "d" * 1001}
                before = end.receive(dict(out_of_form))
                self.assertEqual((before["type"], before["code"]), ("refusal", "message_invalid"))
                self.assertIsNone(end.receive({"type": "refusal", "id": None, "code": "call_unknown", "detail": ""}))
                self.assertIsNone(end.receive({"type": "bye", "reason": "done"}))
                after = end.receive(dict(out_of_form))
                self.assertEqual((after["type"], after["code"]), ("refusal", "message_invalid"))
                self.assertIn("ended with a bye", after["detail"])

    def test_the_header_and_the_schema_say_an_ended_end_sends_nothing_more(self):
        header = words(hc.__doc__)
        self.assertIn("so an end that took or sent a ``bye`` sends nothing more in answer to a refusal and two ended "
                      "ends fall silent", header)
        s = schema()
        self.assertIn("a refusal that arrives after the bye is dropped unanswered, so two ended ends fall silent",
                      s["description"])
        self.assertIn("except a refusal, which is dropped unanswered: that end sends nothing more",
                      s["$defs"]["bye"]["description"])
        changes = words((SCHEMA.parent / "CHANGES.md").read_text(encoding="utf-8"))
        self.assertIn("drops a refusal unanswered and sends nothing of its own, so two ended ends fall silent", changes)


if __name__ == "__main__":
    unittest.main()
