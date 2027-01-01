"""Direct turns with configured tools, independent of transports and host OS."""

import threading
import tracemalloc
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from recursion_core.routes import contract as c, prompt_cache_plan as pcp
from recursion_core.routes.engines import local_uds as uds, recursion_loop as loop


class DirectTurnTests(unittest.TestCase):
    def session(self, stream, executor=None, **options):
        options.setdefault("tools", ({"name": "read", "parameters": {"required": ["z", "a"]}},))
        return loop.DirectLoopSession(
            endpoint="http://127.0.0.1:1", model="local", clock=lambda: 1.0, wall_clock=lambda: 1700000000.0,
            client=SimpleNamespace(broker=None, stream_chat_completion=stream), tool_executor=executor,
            config=loop.DirectLoopConfig(**options),
        )

    def test_interleaved_calls_history_usage_and_wire_isolation(self):
        sent, executed, deltas = [], [], []

        def stream(endpoint, payload, **kwargs):
            sent.append(payload)
            if len(sent) == 1:
                payload["tools"][0]["function"]["parameters"]["required"].clear()
                yield uds.StreamChunk("text_delta", "first")
                for delta in ((7, "b", "read", '{"n":'), (2, "a", "read", '{"n":1,"n":2}'),
                              (7, None, None, "3}")):
                    yield uds.StreamChunk("tool_call_delta", tool_call=uds.ToolCallDelta(*delta))
                yield uds.StreamChunk("usage", usage={"input_tokens": 3})
                yield uds.StreamChunk("done", finish_reason=" TOOL_CALLS ")
            else:
                yield uds.StreamChunk("text_delta", "last")
                yield uds.StreamChunk("usage", usage={"input_tokens": 5})
                yield uds.StreamChunk("done", finish_reason="end_turn")

        def execute(name, args):
            executed.append((name, args))
            return {"x": args["n"]}

        session = self.session(stream, execute)
        result = session.run_turn("go", on_delta=deltas.append)
        self.assertEqual((result["code"], result["text"], deltas), (None, "firstlast", ["first", "last"]))
        self.assertEqual(executed, [("read", {"n": 3})])
        events = result["events"]
        self.assertEqual([e["kind"] for e in events],
                         ["cache_plan", "usage", "tool_call", "tool_call", "cache_plan", "usage"])
        self.assertEqual([e["data"]["call_id"] for e in events[2:4]], ["a", "b"])
        self.assertEqual(events[1]["data"]["spans"]["call"]["input_tokens"]["value"], 3)
        self.assertEqual(events[-1]["data"]["spans"]["turn"]["input_tokens"]["value"], 8)
        self.assertEqual(sent[1]["tools"][0]["function"]["parameters"]["required"], ["z", "a"])
        self.assertIn(b'"required":["a","z"]', session._last_prompt.tiers[0])
        messages = sent[1]["messages"]
        self.assertEqual([m["role"] for m in messages], ["system", "user", "assistant", "tool", "tool"])
        self.assertEqual([m["content"] for m in messages[-2:]], ['{"error":"invalid_tool_arguments"}', '{"x":3}'])
        messages[2]["tool_calls"].clear()
        self.assertEqual([call["id"] for call in session.history[1]["tool_calls"]], ["a", "b"])
        self.assertEqual(session.history[-1], {"role": "assistant", "content": "last"})

    def test_headers_win_on_cold_and_warm_heads_and_mutations_are_rechecked(self):
        sent = []

        def stream(endpoint, payload, **kwargs):
            sent.append(payload)
            yield uds.StreamChunk("text_delta", "ok")

        session = self.session(stream, facts={"nested": [True]})
        for expected in (b'{"facts":{"nested":[true]},"rules":[]}\n', b'{"facts":{"nested":[1]},"rules":[]}\n'):
            refusal = session.run_turn("bad", headers={"x_client_id": "sensitive"})
            self.assertEqual((refusal["code"], refusal["detail"], refusal["events"]),
                             (c.LAUNCH_REFUSED, "SPOOFED_CLIENT_HEADER_REFUSED: header 'x-client-id'", []))
            self.assertIsNone(session.run_turn("good")["code"])
            self.assertEqual(session._last_prompt.tiers[1], expected)
            session._config.facts["nested"][0] = 1
        session._config.facts["nested"].append({"nonce": "sensitive"})
        refusal = session.run_turn("bad", headers={"cookie": "sensitive"})
        self.assertEqual(refusal["detail"], "SPOOFED_CLIENT_HEADER_REFUSED: header 'cookie'")
        refusal = session.run_turn("bad")
        self.assertEqual((refusal["code"], refusal["text"]), (c.LAUNCH_REFUSED, ""))
        self.assertIn("nonce", refusal["detail"])
        self.assertNotIn("sensitive", str(refusal))
        self.assertEqual((len(sent), session.cache_ledger.turns), (2, 2))

    def test_registration_replaces_cached_schema_and_history_still_counts_toward_limit(self):
        def stream(*args, **kwargs):
            yield uds.StreamChunk("text_delta", "ok")

        session = self.session(stream, plan_settings=pcp.PlanSettings(max_blocks=7))
        self.assertIsNone(session.run_turn("go")["code"])
        session.register_tool_provider([{"name": "read", "description": "updated"}], lambda *_: None)
        self.assertIsNone(session.run_turn("again")["code"])
        self.assertIn(b'"description":"updated"', session._last_prompt.tiers[0])
        with self.assertRaisesRegex(ValueError, "more than 7 blocks"):
            session.run_turn("over")
        self.assertEqual(session.cache_ledger.turns, 2)

    def test_cancel_after_second_tool_does_not_publish_partial_batch(self):
        cancel = threading.Event()
        calls = []

        def stream(*args, **kwargs):
            yield uds.StreamChunk("text_delta", "partial")
            for index in (5, 3, 1):
                delta = uds.ToolCallDelta(index, None, "read", str(index))
                yield uds.StreamChunk("tool_call_delta", tool_call=delta)
            yield uds.StreamChunk("done", finish_reason="tool_calls")

        def dispatch(executor, name, args, **kwargs):
            self.assertIs(kwargs["cancel_event"], cancel)
            calls.append(args)
            if len(calls) == 2:
                cancel.set()
            return "ok"

        session = self.session(stream, self.fail)
        with patch.object(loop, "run_tool_cancellable", dispatch):
            result = session.run_turn("go", cancel_event=cancel)
        self.assertEqual(calls, [{"value": 1}, {"value": 3}])
        self.assertEqual((result["code"], result["detail"], result["text"]),
                         (c.ENGINE_EXITED, "cancelled", "partial"))
        self.assertEqual([e["kind"] for e in result["events"]], ["cache_plan"])
        self.assertEqual(session.history, ())

    def peak(self, operation):
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            initial = tracemalloc.get_traced_memory()[0]
            result = operation()
            return result, tracemalloc.get_traced_memory()[1] - initial
        finally:
            if not tracing:
                tracemalloc.stop()

    def test_warm_planning_does_not_reencode_large_tool_definitions(self):
        def stream(*args, **kwargs):
            yield uds.StreamChunk("text_delta", "ok")

        size = 96 * 1024
        session = self.session(stream, tools=({"name": "read", "description": "x" * size},))
        self.assertIsNone(session.run_turn("first")["code"])
        result, peak = self.peak(lambda: session.run_turn("second"))
        self.assertIsNone(result["code"])
        self.assertGreater(result["events"][0]["data"]["reused_bytes"], size)
        self.assertLess(peak, size)

    def test_invalid_finish_reason_bounds_printable_diagnostic(self):
        reason = "\t\x01" + "a\x7f\n" * 64 + "b" * (256 * 1024)

        def stream(*args, **kwargs):
            yield uds.StreamChunk("done", finish_reason=reason)

        session = self.session(stream)
        result, peak = self.peak(lambda: session.run_turn("go"))
        self.assertEqual((result["code"], result["detail"]),
                         (c.ENGINE_ERROR, "incomplete stream: finish_reason=" + "a" * 64))
        self.assertLess(peak, 4 * len(reason))
