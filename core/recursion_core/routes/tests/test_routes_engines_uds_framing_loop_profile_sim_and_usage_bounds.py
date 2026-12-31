"""Bounds of the local streaming client, the direct loop, the usage events, the profile route and the cache replay.

Each case holds one input that used to pass, hang or escape as an untyped error: chunk framing without an end, JSON
with a key given twice, a number that is not finite or no end to its nesting, a deadline of NaN, one text where a
list belongs, a figure that is not a count, a caller that changes its data later, and an output path a version
names. The socket, the broker, the engine and the clock are doubles: no network, no sleep, standard library only.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.child_env.egress_broker import EgressTarget
from recursion_core.routes import contract as c
from recursion_core.routes import prefix_sim as ps
from recursion_core.routes import profile_route
from recursion_core.routes import serving_profile as sp
from recursion_core.routes import usage as u
from recursion_core.routes.engines import _http_framing as framing
from recursion_core.routes.engines import _loop_helpers as helpers
from recursion_core.routes.engines import local_uds as uds
from recursion_core.routes.engines import recursion_loop as loop

NAN, INF = float("nan"), float("inf")
JOIN_S = 30.0
ENDPOINT = "http://127.0.0.1:9"
SSE = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n"
CHUNKED = SSE + b"Transfer-Encoding: chunked\r\n\r\n"
DEEP = '{"a":' + "[" * 250_000  # past every parser's stack, inside one stream line


class Interrupt(BaseException):
    """What a signal raises at any line: no ``Exception``."""


class FakeSocket:
    """A connected socket that gives ``script`` out piece by piece (an exception is raised), then EOF."""

    def __init__(self, script=()) -> None:
        self.script, self.reads, self.closed, self.timeout = iter(script), 0, False, None

    def recv(self, size: int) -> bytes:
        self.reads += 1
        piece = next(self.script, b"")
        if isinstance(piece, BaseException):
            raise piece
        return piece

    def gettimeout(self): return self.timeout
    def settimeout(self, value): self.timeout = value
    def shutdown(self, how): pass
    def close(self): self.closed = True


class FakeBroker:
    """Opens the given sockets in order and keeps what was written."""

    def __init__(self, *socks: FakeSocket) -> None:
        self.socks, self.opened, self.written = list(socks), 0, []

    def open_socket(self, endpoint, **options):
        self.opened += 1
        return self.socks[self.opened - 1], EgressTarget("loopback_http", "http", "127.0.0.1", 9, "", ENDPOINT)

    def write_http_request(self, sock, target, method, path, headers, body, **options):
        self.written.append(body)


def sse(*frames: str) -> bytes:
    body = "".join(f"data: {frame}\n\n" for frame in frames).encode("utf-8")
    return SSE + b"Content-Length: %d\r\n\r\n" % len(body) + body


def reply(status: str, body: bytes, extra: bytes = b"") -> bytes:
    head = b"HTTP/1.1 " + status.encode() + b"\r\nContent-Type: application/json\r\n" + extra
    return head + b"Content-Length: %d\r\n\r\n" % len(body) + body


def text(content: str) -> str:
    return '{"choices":[{"delta":{"content":"%s"}}]}' % content


def stream(*script, broker=None, payload=None, **options) -> list:
    broker = broker if broker is not None else FakeBroker(FakeSocket(script))
    return list(uds.LocalUdsClient(broker=broker).stream_chat_completion(ENDPOINT, payload or {}, **options))


def session(*replies: bytes, **options) -> loop.DirectLoopSession:
    client = uds.LocalUdsClient(broker=FakeBroker(*(FakeSocket([raw]) for raw in replies)))
    return loop.DirectLoopSession(endpoint=ENDPOINT, model="local", client=client, **options)


class FramingTests(unittest.TestCase):
    def test_a_nul_in_a_response_header_is_refused(self) -> None:
        with self.assertRaises(uds.StreamProtocolError):
            framing._parse_response_head(b"HTTP/1.1 200 OK\r\nX-Note: a\0b")
        self.assertEqual({"x-note": "a\tb\xe9"}, framing._parse_response_head(b"HTTP/1.1 200 OK\r\nX-Note: a\tb\xe9")[2])

    def test_trailers_without_an_end_stop_at_the_header_limit(self) -> None:
        sock = FakeSocket([CHUNKED + b"0\r\n", *[b"X-Pad: 1\r\n" * 1000] * 500, b"\r\n"])
        with self.assertRaises(uds.StreamLimitExceeded):
            stream(broker=FakeBroker(sock))
        self.assertLess(sock.reads, 20)
        self.assertTrue(sock.closed)

    def test_chunk_extensions_share_one_limit(self) -> None:
        body = b"data: [DONE]\n\n"
        padded = b"".join(b"1;pad=" + b"x" * 900 + b"\r\n" + bytes([byte]) + b"\r\n" for byte in b":" * 200 + b"\n" + body)
        with self.assertRaises(uds.StreamLimitExceeded):
            stream(CHUNKED + padded + b"0\r\n\r\n")
        modest = b"%x;a=b\r\n" % len(body) + body + b"\r\n0;last\r\nX-Sum: 1\r\n\r\n"
        self.assertEqual([uds.StreamChunk("done", finish_reason="stop")], stream(CHUNKED + modest))

    def test_a_reset_inside_an_error_body_keeps_the_status(self) -> None:
        head = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 30\r\nContent-Length: 500\r\n\r\n{"
        clock = lambda: 100.0  # noqa: E731
        client = uds.LocalUdsClient(broker=FakeBroker(FakeSocket([head, ConnectionResetError()])), clock=clock)
        answer = loop.DirectLoopSession(endpoint=ENDPOINT, model="m", client=client, clock=clock).run_turn("go")
        self.assertEqual((c.PLAN_LIMIT, 130.0), (answer["code"], (answer["limit"] or {}).get("reset_at")))

    def test_an_error_body_nested_without_end_keeps_the_status(self) -> None:
        with self.assertRaises(uds.StreamHttpError) as caught:
            stream(reply("401 Unauthorized", b'{"error":' + b"[" * 65_000))
        self.assertEqual((401, None), (caught.exception.status_code, caught.exception.error_type))

    def test_text_of_the_endpoint_is_cut_before_it_reaches_an_error(self) -> None:
        for error in ({"error": "E" * 9000}, {"error": {"type": "E" * 9000, "message": "M" * 9000}}):
            with self.subTest(error=str(error)[:20]), self.assertRaises(uds.StreamHttpError) as caught:
                stream(reply("500 Oops", json.dumps(error).encode()))
            self.assertEqual("E" * 64, caught.exception.error_type)
            self.assertLess(len(str(caught.exception)), 100)
        with self.assertRaises(uds.StreamHttpError) as caught:
            stream(sse(json.dumps({"error": {"type": "E" * 9000, "message": "M" * 9000}})))
        self.assertEqual((64, 256), (len(caught.exception.error_type), len(caught.exception.message)))

    def test_only_an_error_status_is_taken_from_a_frame(self) -> None:
        for given, status in ((-7, 500), (200, 500), (10 ** 400, 500), (True, 500), (503, 503)):
            with self.subTest(given=str(given)[:8]), self.assertRaises(uds.StreamHttpError) as caught:
                stream(sse(json.dumps({"error": {"status": given}})))
            self.assertEqual(status, caught.exception.status_code)

    def test_a_retry_after_is_a_plain_number(self) -> None:
        self.assertEqual([None, None, 1.5, 30.0], [uds._parse_retry_after(raw) for raw in ("1_0", "3_0.5", "1.5", " 30")])


class FrameJsonTests(unittest.TestCase):
    BAD = {
        "a key given twice": '{"choices":[{"delta":{"content":"shown","content":"kept"}}]}',
        "NaN": '{"usage":{"prompt_tokens":NaN},"done":true}',
        "an infinity": '{"usage":{"prompt_tokens":-Infinity},"done":true}',
        "a number past a float": '{"usage":{"prompt_tokens":1e999},"done":true}',
        "nesting without end": DEEP,
        "a lone surrogate": text("\\ud800"),
    }

    def test_a_frame_no_strict_reader_takes_is_a_protocol_error(self) -> None:
        for name, frame in self.BAD.items():
            with self.subTest(name):
                answer = session(sse(frame, "[DONE]")).run_turn("go")
                self.assertEqual((c.PROTOCOL_ERROR, ""), (answer["code"], answer["text"]))
            with self.subTest(name, body="json"), self.assertRaises(uds.StreamProtocolError):
                stream(reply("200 OK", frame.encode()))

    def test_a_lone_surrogate_does_not_break_the_next_turn(self) -> None:
        live = session(sse(text("\\ud800"), "[DONE]"), sse(text("\\ud83d\\ude00"), "[DONE]"), sse(text("ok"), "[DONE]"))
        told = [(answer["code"], answer["text"]) for answer in map(live.run_turn, ("one", "two", "three"))]
        self.assertEqual([(c.PROTOCOL_ERROR, ""), (None, "\U0001f600"), (None, "ok")], told)

    def test_an_object_that_is_no_completion_is_not_an_empty_success(self) -> None:
        for body in (b"{}", b'{"error":"model not found"}', b'{"detail":"Not Found"}'):
            with self.subTest(body):
                answer = session(reply("200 OK", body)).run_turn("go")
                self.assertEqual((c.PROTOCOL_ERROR, "truncated_stream"), (answer["code"], answer["detail"]))
        finished = b'{"choices":[{"message":{"content":""},"finish_reason":"stop"}]}'
        self.assertIsNone(session(reply("200 OK", finished)).run_turn("go")["code"])

    def test_a_count_that_is_not_exact_does_not_hide_the_one_that_is(self) -> None:
        frame = '{"usage":{"prompt_tokens":%d,"input_tokens":7},"done":true}' % 2 ** 60
        usage = [chunk.usage for chunk in stream(sse(frame)) if chunk.kind == "usage"]
        self.assertEqual([{"input_tokens": 7}], usage)

    def test_a_payload_number_json_cannot_hold_is_not_sent(self) -> None:
        for tools in (None, b"[]"):
            for value in (NAN, INF):
                with self.subTest(tools=tools, value=value):
                    broker = FakeBroker(FakeSocket([sse("[DONE]")]))
                    with self.assertRaises(ValueError):
                        stream(broker=broker, payload={"temperature": value, "tools": tools})
                    self.assertEqual(([], True), (broker.written, broker.socks[0].closed))


class ClientTests(unittest.TestCase):
    def test_a_socket_is_closed_when_the_broker_is_interrupted(self) -> None:
        def interrupted(*args, **options):
            raise Interrupt()

        for name in ("take_pooled_flag", "release_socket"):
            with self.subTest(name):
                sock = FakeSocket([sse("[DONE]")])
                broker = FakeBroker(sock)
                setattr(broker, name, interrupted)
                with self.assertRaises(Interrupt):
                    stream(broker=broker)
                self.assertTrue(sock.closed)
        sock = FakeSocket()
        sock.shutdown = interrupted
        with self.assertRaises(Interrupt):
            uds._shut_socket(sock)
        self.assertTrue(sock.closed)

    def test_a_deadline_or_clock_that_bounds_nothing_has_passed(self) -> None:
        for deadline_at in (NAN, INF, 10 ** 400, True):
            with self.subTest(deadline_at=str(deadline_at)[:8]):
                broker = FakeBroker(FakeSocket([sse("[DONE]")]))
                with self.assertRaises(uds.StreamTimeout):
                    stream(broker=broker, deadline_at=deadline_at)
                self.assertEqual(0, broker.opened)
        client = uds.LocalUdsClient(broker=FakeBroker(FakeSocket([sse("[DONE]")])), clock=lambda: NAN)
        with self.assertRaises(uds.StreamTimeout):
            list(client.stream_chat_completion(ENDPOINT, {}, deadline_at=5.0))

    def test_a_wait_no_socket_can_take_is_refused_when_it_is_set(self) -> None:
        for name in ("connect_timeout_s", "read_poll_s"):
            for value in (10 ** 400, 1e300, threading.TIMEOUT_MAX * 2):
                with self.subTest(name=name, value=str(value)[:8]), self.assertRaises(ValueError):
                    uds.StreamLimits(**{name: value})
            self.assertEqual(3, getattr(uds.StreamLimits(**{name: 3}), name))

    def test_the_engine_table_is_read_only_and_a_refused_name_is_cut(self) -> None:
        with self.assertRaises(TypeError):
            uds.LOCAL_ENGINE_PROFILES["vllm"] = uds.LOCAL_ENGINE_PROFILES["vllm"]
        with self.assertRaises(ValueError) as caught:
            uds.resolve_local_profile("x" * 5000)
        self.assertLess(len(str(caught.exception)), 200)


class ToolTests(unittest.TestCase):
    def run_tool(self, executor, *, clock=lambda: 0.0, deadline_at=100.0):
        return helpers.run_tool_cancellable(executor, "tool", {}, cancel_event=None, deadline_at=deadline_at, clock=clock)

    def test_arguments_that_read_two_ways_do_not_reach_a_tool(self) -> None:
        for raw in ('{"path":"shown","path":"used"}', '{"a":{"b":1,"b":2}}', '{"a":"\\ud800"}'):
            self.assertIsNone(helpers.tool_arguments(raw), raw)
        self.assertEqual({"a": [1, 1.5, "\U0001f600"]}, helpers.tool_arguments('{"a":[1,1.5,"\\ud83d\\ude00"]}'))

    def test_a_tool_that_exits_is_an_error_not_an_empty_success(self) -> None:
        for error in (SystemExit(3), Interrupt()):
            def executor(name, args, error=error):
                raise error

            self.assertEqual({"error": type(error).__name__}, self.run_tool(executor))

    def test_an_interrupted_wait_tells_the_tool_to_stop(self) -> None:
        waiting, started, ended, told = threading.current_thread(), threading.Event(), threading.Event(), []

        def executor(name, args, *, cancel_event):
            started.set()
            told.append(cancel_event.wait(2))
            ended.set()

        def clock():
            if started.is_set() and threading.current_thread() is waiting:
                raise Interrupt()
            return 0.0

        with self.assertRaises(Interrupt):
            self.run_tool(executor, clock=clock)
        self.assertTrue(ended.wait(JOIN_S))
        self.assertEqual([True], told)

    def test_a_deadline_that_bounds_nothing_starts_no_tool(self) -> None:
        for deadline_at, now in ((NAN, 0.0), (INF, 0.0), (100.0, NAN)):
            with self.subTest(deadline_at=deadline_at, now=now):
                calls = []
                with self.assertRaises(uds.StreamTimeout):
                    self.run_tool(lambda *args: calls.append(args), clock=lambda: now, deadline_at=deadline_at)
                self.assertEqual([], calls)

    def test_a_joined_cancel_refuses_a_wait_of_nan_seconds(self) -> None:
        events = threading.Event(), threading.Event()
        timer = threading.Timer(0.5, events[0].set)  # ends the wait that would never end by itself
        timer.start()
        self.addCleanup(timer.join, JOIN_S)
        with self.assertRaises(ValueError):
            helpers.CombinedCancel(events).wait(NAN)
        self.assertFalse(helpers.CombinedCancel(events[1:] * 2).wait(0))

    def test_one_reply_opens_a_bounded_number_of_calls(self) -> None:
        def frame(count: int) -> str:
            calls = [{"index": i, "function": {"name": "t", "arguments": "{}"}} for i in range(count)]
            return json.dumps({"choices": [{"delta": {"tool_calls": calls}, "finish_reason": "tool_calls"}]})

        ran = []
        live = session(sse(frame(1025), "[DONE]"), tool_executor=lambda *args: ran.append(args))
        answer = live.run_turn("go")
        self.assertEqual((c.ENGINE_ERROR, "output_limit", []), (answer["code"], answer["detail"], ran))
        self.assertEqual(1024, len([chunk for chunk in stream(sse(frame(1024))) if chunk.tool_call]))

    def test_one_huge_output_does_not_end_the_session(self) -> None:
        call = json.dumps({"choices": [{"delta": {"tool_calls": [
            {"index": 0, "id": "a", "function": {"name": "t", "arguments": "{}"}}]}, "finish_reason": "tool_calls"}]})
        live = session(sse(call, "[DONE]"), sse(text("done"), "[DONE]"), tool_executor=lambda *args: "x" * (17 << 20))
        answer = live.run_turn("go")
        self.assertEqual((None, "done"), (answer["code"], answer["text"]))
        self.assertEqual({"error": "tool_output_too_large"}, json.loads(live.history[2]["content"]))

    def test_a_total_cut_at_the_exact_limit_is_a_lower_bound(self) -> None:
        acc = helpers.TurnUsageAccumulator("e", "k:1", "m", sp.PROFILES["openai_responses_v1"])
        for count in (u.MAX_EXACT, 5):
            acc.record_round({"input_tokens": count, "cache_read_tokens": 2})
        events: list[dict] = []
        acc.emit_turn(events)
        turn = events[0]["data"]["spans"]["turn"]
        self.assertEqual(u.measure(u.MAX_EXACT, "lower_bound", "observed"), turn["input_tokens"])
        self.assertEqual(u.measure(4, "known", "observed"), turn["cache_read_tokens"])
        self.assertNotIn("billed_reuse", events[0]["data"])


class FakeHandle:
    """An in-process run handle that records each step and raises at the one named."""

    run_id = "r1"

    def __init__(self, fails: str = "") -> None:
        self.steps, self.fails = [], fails

    def _step(self, name: str, *args) -> None:
        self.steps.append((name, *args))
        if name == self.fails:
            raise RuntimeError(name)

    def enter_loop(self): self._step("enter")
    def exit_loop(self): self._step("exit")
    def mark_completed(self, code): self._step("mark", code)


class LoopInputTests(unittest.TestCase):
    def adapter(self, launcher=None, **options) -> loop.RecursionLoopAdapter:
        adapter = loop.RecursionLoopAdapter(launcher, lambda: 0.0, lambda *_: "", {}, endpoint=ENDPOINT, **options)
        broker = FakeBroker(FakeSocket([sse(text("ok"), "[DONE]")]))
        adapter._shared_client = uds.LocalUdsClient(broker=broker, clock=lambda: 0.0)
        return adapter

    def request(self, **route) -> dict:
        return {"request_id": "r1", "prompt": "go", "route": {
            "model": "local", "connection": {"kind": "subscription", "id": "local"}, "inject_mcp": False, **route}}

    def test_one_text_or_mapping_is_not_a_list(self) -> None:
        for options in ({"rules": "Never delete."}, {"rules": b"no"}, {"rules": [1]}, {"rules": 5},
                        {"tools": {"name": "read"}}, {"tools": "read"}, {"tools": 5}, {"tools": [5]}):
            with self.subTest(options):
                with self.assertRaises(ValueError):
                    loop.DirectLoopConfig(**options)
                with self.assertRaises(ValueError):
                    self.adapter(**options)
                answer = self.adapter().run(self.request(**options), 60.0)
                self.assertEqual(c.LAUNCH_REFUSED, answer["code"])
        with self.assertRaises(ValueError):
            loop.DirectLoopConfig(facts=[("repo", "a")])
        answer = self.adapter().run(self.request(rules=["Never delete."], tools=[{"name": "read"}]), 60.0)
        self.assertEqual((None, "ok"), (answer["code"], answer["text"]))

    def test_a_route_turn_limit_is_a_whole_number(self) -> None:
        for limit in (None, INF, NAN, True, 2.9, "5", [], 0, 33):
            with self.subTest(limit=limit):
                self.assertEqual(c.LAUNCH_REFUSED, self.adapter().run(self.request(max_turns=limit), 60.0)["code"])
        self.assertIsNone(self.adapter().run(self.request(max_turns=2), 60.0)["code"])

    def test_a_caller_that_changes_its_inputs_later_changes_no_configuration(self) -> None:
        for build in (loop.DirectLoopConfig, self.adapter):
            tools, rules, facts = [{"name": "read", "parameters": {"type": "object"}}], ["one"], {"repo": ["a"]}
            made = build(tools=tools, rules=rules, facts=facts)
            tools[0]["parameters"]["type"] = "changed"
            facts["repo"].append("b")
            facts["now"] = 1
            rules.append("two")
            tools.append({"name": "write"})
            held = [getattr(made, name, None) or getattr(made, "_" + name) for name in ("tools", "rules", "facts")]
            self.assertEqual([({"name": "read", "parameters": {"type": "object"}},), ("one",), {"repo": ["a"]}], held)

    def test_every_step_that_ends_a_run_is_taken_when_one_fails(self) -> None:
        for fails, steps in (("enter", [("enter",), ("mark", 1), ("exit",), ("release", "r1")]),
                             ("exit", [("enter",), ("mark", 0), ("exit",), ("release", "r1")])):
            with self.subTest(fails=fails):
                handle = FakeHandle(fails)

                class Launcher:
                    is_in_process = True
                    def __call__(self, argv, **options): return handle
                    def release(self, run_id): handle.steps.append(("release", run_id))

                with self.assertRaisesRegex(RuntimeError, fails):
                    self.adapter(Launcher()).run(self.request(), 60.0)
                self.assertEqual(steps, handle.steps)

    def test_a_refused_credential_name_is_cut(self) -> None:
        connection = {"kind": "api_key", "id": "k", "credential_env": "X" * 9000}
        answer = self.adapter().run(self.request(connection=connection), 60.0)
        self.assertEqual(c.LAUNCH_REFUSED, answer["code"])
        self.assertLess(len(answer["detail"]), 200)


class UsageTests(unittest.TestCase):
    def test_only_a_finite_figure_from_zero_up_is_measured(self) -> None:
        for value in (True, NAN, INF, -INF, -1, -0.5, "7", None, 2 ** 53, 10 ** 400, [1]):
            with self.subTest(value=str(value)[:8]), self.assertRaises(ValueError):
                u.measure(value, "known", "observed")
        for value in (0, 7, 2 ** 53 - 1, 0.25):
            self.assertEqual(value, u.measure(value, "known", "observed")["value"])

    def test_a_payload_holds_measured_figures_only(self) -> None:
        good = u.measure(7, "known", "observed")
        for bad in (7, "7", {}, {"value": 7}, {**good, "value": True}, {**good, "value": 1.5}, {**good, "value": None},
                    {**good, "quality": "unknown"}, {**good, "provenance": "guessed"}, {**good, "raw": "text"}):
            with self.subTest(bad), self.assertRaises(ValueError):
                u.payload("k:1", "m", "turn", {"input_tokens": bad})
        with self.assertRaises(ValueError):
            u.payload("k:1", "m", "turn", {}, {**good, "value": NAN})
        whole = u.payload("k:1", "m", "turn", {"input_tokens": good, "output_tokens": u.unknown()},
                          u.measure(0.25, "known", "modelled"))
        self.assertEqual((7, None, 0.25), tuple(whole[k]["value"] for k in ("input_tokens", "output_tokens", "cost_usd")))

    def test_an_event_does_not_follow_its_payload(self) -> None:
        payload = u.payload("k:1", "m", "turn", {"input_tokens": u.measure(7, "known", "observed")})
        event = u.event("e.usage", {"turn": payload})
        before = json.dumps(event)
        payload["input_tokens"]["value"] = 9
        payload["model"] = "other"
        self.assertEqual(before, json.dumps(event))
        with self.assertRaises(ValueError):
            u.event("e.usage", {"turn": "turn"})


class ProfileRouteTests(unittest.TestCase):
    PROFILE = {"provider": "anthropic", "auth": "api_key", "credential_env": "ANTHROPIC_API_KEY", "model": "checked"}

    def launch(self, credentials, profile: dict, **connection) -> tuple[dict, list]:
        launched = []

        def guard(launcher, argv, engine, given, env, **options):
            launched.append((dict(given), env.get("ANTHROPIC_API_KEY")))
            return None, SimpleNamespace(fence=lambda reason: None)

        adapter = profile_route.ProfileRouteAdapter(
            "opencode", None, lambda: 0.0, credentials, {}, argv=lambda request: ["opencode"],
            driver=lambda process, request, deadline_at, events: c.result("r1", None))
        connection = {"kind": "api_key", "id": "k1", "credential_env": "ANTHROPIC_API_KEY", **connection}
        request = {"request_id": "r1", "prompt": "go",
                   "route": {"engine": "opencode", "model": "m", "connection": connection, "profile": profile}}
        with mock.patch.object(profile_route, "guard_then_spawn", guard):
            return adapter.run(request, 60.0), launched

    def test_the_profile_that_was_checked_is_the_one_launched(self) -> None:
        profile = dict(self.PROFILE)

        def credentials(conn, name):
            profile.update(model="changed", provider="openai")
            return "key"

        answer, launched = self.launch(credentials, profile)
        self.assertIsNone(answer["code"])
        self.assertEqual([(self.PROFILE, "key")], launched)

    def test_a_refusal_does_not_repeat_a_long_name(self) -> None:
        for connection in ({"credential_env": "X" * 9000}, {"id": "k" * 9000}):
            answer, launched = self.launch(lambda conn, name: "", dict(self.PROFILE), **connection)
            self.assertEqual((c.LAUNCH_REFUSED, []), (answer["code"], launched))
            self.assertLess(len(answer["detail"]), 200)


def nodes(tree: dict) -> int:
    count, stack = 0, [tree]
    while stack:
        level = stack.pop()
        count += len(level)
        stack.extend(node.children for node in level.values())
    return count


class PrefixSimTests(unittest.TestCase):
    MODES = {"explicit_lookback": "anthropic_messages_v1", "apc_block": "vllm_apc_v1", "radix_tree": "sglang_radix_v1"}

    def model(self, mode: str, **changes) -> ps.CacheModel:
        return ps.CacheModel(sp.PROFILES[self.MODES[mode]]._replace(min_tokens=1, cache_ttl_s=10, **changes))

    def access(self, model: ps.CacheModel, frames: tuple, now_s: int) -> int:
        marks = (len(frames),) if model.profile.cache_mode == "explicit_lookback" else ()
        return model.access(frames, now_s, breakpoints=marks, tail_tokens=4)

    def test_expired_paths_are_dropped(self) -> None:
        for mode in self.MODES:
            with self.subTest(mode):
                model = self.model(mode, block_tokens=1)
                self.access(model, (b"x" * 40_000 + b"\n",), 0)  # a chain longer than the recursion limit
                for turn in range(1, 101):
                    self.access(model, (b"%04d turn\n" % turn,), turn * 11)
                self.assertLess(len(model._writes) + nodes(model._blocks) + nodes(model._radix), 20)

    def test_dropping_changes_no_figure(self) -> None:
        for mode in self.MODES:
            with self.subTest(mode):
                draw, now_s = random.Random(20261230), 0
                model, keeper = self.model(mode), self.model(mode)
                keeper._swept_s = 10 ** 9  # never drops
                hits = []
                for _ in range(400):
                    now_s += draw.choice((0, 1, 4, 9, 12))
                    frames = tuple(b"frame %d %s\n" % (draw.randrange(2), b"y" * 64) for _ in range(draw.randint(1, 5)))
                    hits.append(self.access(model, frames, now_s))
                    self.assertEqual(self.access(keeper, frames, now_s), hits[-1])
                self.assertGreater(sum(map(bool, hits)), 50)
                for each in (model, keeper):
                    self.access(each, (b"last\n",), now_s + 100)
                held = [len(m._writes) + nodes(m._blocks) + nodes(m._radix) for m in (model, keeper)]
                self.assertLess(held[0], held[1])

    def test_a_block_size_that_is_not_a_positive_whole_number_is_refused(self) -> None:
        profile = sp.PROFILES["vllm_apc_v1"]
        for size in (0, -256, True, 64.0, None):
            with self.subTest(size=size), self.assertRaises(ValueError):
                ps.PrefixCacheSimulator(profile._replace(block_bytes=size))
        with self.assertRaises(ValueError):
            ps.PrefixCacheSimulator("vllm_apc_v1")

    def test_a_refused_turn_leaves_the_replay_as_it_was(self) -> None:
        def prompt(*history: str) -> sp.Prompt:
            return sp.compile_prompt(system="s", tools=[], facts={}, rules=[], history=[{"m": m} for m in history], tail={})

        sim = ps.PrefixCacheSimulator(sp.PROFILES["vllm_apc_v1"])
        sim.observe(prompt("a"))
        before = sim.meters()
        for bad in ("text", None, sp.Prompt((b"", b"", b""), (0, 0, 0)), sp.Prompt(("", "", "", ""), (0, 0, 0))):
            with self.subTest(bad), self.assertRaises(ValueError):
                sim.observe(bad)
            self.assertEqual(before, sim.meters())
        with self.assertRaises(ValueError):
            sim.observe(prompt("b"), compacted="no")
        sim.observe(prompt("a", "b"))
        self.assertEqual((2, 1, 0), tuple(sim.meters()[k] for k in ("turns", "stable_hits", "unexpected_prefix_breaks")))


class AttendedToolTests(unittest.TestCase):
    def setUp(self) -> None:
        path = Path(profile_route.__file__).with_name("tools") / "attended_codex.py"
        spec = importlib.util.spec_from_file_location("attended_codex_bounds", path)
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def schema(self, version: str) -> None:
        def run(argv):
            if argv[-1] == "--version":
                return version
            for name in self.tool.TABLES.values():
                (Path(argv[-1]) / name).write_text('{"oneOf":[]}', encoding="utf-8")
            return ""

        out = self.root / "out"
        out.mkdir(exist_ok=True)
        with mock.patch.object(self.tool, "_run", run), contextlib.redirect_stdout(io.StringIO()):
            self.tool.schema_mode(argparse.Namespace(codex="codex", out=str(out), native=None))

    def test_a_version_cannot_choose_another_folder(self) -> None:
        (self.root / "out" / "app-server-..").mkdir(parents=True) if os.name != "nt" else None
        for version in ("codex-cli ../../escaped", "codex-cli ..", "codex-cli a/b", "codex-cli a\\b", "", "codex\n1.0",
                        "codex-cli " + "9" * 300, "codex-cli 1.0\0"):
            with self.subTest(version=version[:30]), self.assertRaisesRegex(ValueError, "unexpected codex version"):
                self.schema(version)
        self.schema("codex-cli 0.160.0-alpha.1")
        found = {path.name for path in self.root.rglob("*.json")}
        self.assertEqual({"app-server-0.160.0-alpha.1.json"}, found)

    def test_the_fixture_replaces_its_name_and_writes_through_no_link(self) -> None:
        kept = self.root / "kept.txt"
        kept.write_bytes(b"not a fixture")
        (self.root / "out").mkdir()
        os.link(kept, self.root / "out" / "app-server-1.0.json")
        self.schema("codex-cli 1.0")
        self.assertEqual(b"not a fixture", kept.read_bytes())
        self.assertEqual(["app-server-1.0.json"], os.listdir(self.root / "out"))
        self.assertEqual("codex-cli 1.0", json.loads((self.root / "out" / "app-server-1.0.json").read_bytes())["codex_version"])
        with mock.patch.object(self.tool.os, "replace", side_effect=Interrupt()), self.assertRaises(Interrupt):
            self.schema("codex-cli 1.0")
        self.assertEqual(["app-server-1.0.json"], os.listdir(self.root / "out"))

    def test_only_a_regular_shallow_schema_object_is_read(self) -> None:
        path = self.root / "ClientRequest.json"
        path.mkdir()
        with self.assertRaisesRegex(ValueError, "not a regular schema file"):
            self.tool.extract(self.root, "codex-cli 1.0")
        path.rmdir()
        for body, why in ((DEEP, "nests too deeply"), ("[]", "not a schema object")):
            path.write_text(body, encoding="utf-8")
            with self.subTest(why), self.assertRaisesRegex(ValueError, why):
                self.tool.extract(self.root, "codex-cli 1.0")
        with mock.patch.object(self.tool, "MAX_SCHEMA_BYTES", 1), self.assertRaisesRegex(ValueError, "not a regular"):
            self.tool.extract(self.root, "codex-cli 1.0")

    def test_every_method_of_a_variant_is_recorded(self) -> None:
        def table(method: dict) -> dict:
            return self.tool._method_table({"oneOf": [{"properties": {"method": method}}]})

        self.assertEqual({"a/start": None, "a/stop": None}, table({"enum": ["a/start", "a/stop"]}))
        for nameless in ({}, {"enum": "start"}, {"const": 5}):
            with self.subTest(nameless), self.assertRaises(ValueError):
                table(nameless)

    def test_one_text_is_not_scanned_letter_by_letter(self) -> None:
        native = self.root / "codex"
        native.write_bytes(b"tel")
        for texts in ("let", ("",), (5,)):
            with self.subTest(texts), self.assertRaises(ValueError):
                self.tool.scan_literals(native, texts)
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            self.tool.scan_literals(self.root, ("let",))
        native.write_bytes(b"")
        empty = self.tool.scan_literals(native, ("let",))
        self.assertEqual((0, {"let": False}), (empty["size"], empty["found"]))

    def test_a_command_is_read_as_utf8_and_given_no_stdin(self) -> None:
        real, seen = subprocess.run, []

        def run(argv, **options):
            seen.append(options.get("stdin"))
            return real(argv, **options)

        with mock.patch.object(self.tool.subprocess, "run", run):
            told = self.tool._run([sys.executable, "-c", r"import sys; sys.stdout.buffer.write(b'\xc3\xa9 \x81')"])
        self.assertEqual(("\xe9 \ufffd", [subprocess.DEVNULL]), (told, seen))


if __name__ == "__main__":
    unittest.main()
