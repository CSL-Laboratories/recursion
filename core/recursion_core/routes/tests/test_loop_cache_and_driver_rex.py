"""Regression tests for incremental prompt planning, tool delta assembly and opencode driver."""

from __future__ import annotations

from collections import OrderedDict, UserDict
from concurrent.futures import ThreadPoolExecutor
import json
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from recursion_core.routes import _fleet_drivers as drivers, contract as c
from recursion_core.routes import prompt_cache_plan as pcp, serving_profile as sp
from recursion_core.routes.engines import _loop_helpers as helpers, local_uds as uds, recursion_loop as loop


class OpenCodeTests(unittest.TestCase):
    def test_exit_status_is_read_once(self):
        class Process:
            probes = 0

            @property
            def exit_code(self):
                self.probes += 1
                return 0 if self.probes == 1 else 9

            def send(self, text): pass
            def close_stdin(self): pass
            def read_line(self, remaining): return None

        req = {"request_id": "r", "prompt": "go", "route": {
            "model": "local/model", "connection": {"kind": "subscription", "id": "local"},
        }}
        process = Process()
        result = drivers.drive_opencode(process, req, 10, [], clock=lambda: 0, wall_clock=lambda: 0)
        self.assertEqual(process.probes, 1)
        self.assertIsNone(result["code"], result)


    def test_single_exit_probe_for_success_unknown_and_failure(self):
        req = {"request_id": "r", "prompt": "go", "route": {
            "model": "local/model", "connection": {"kind": "subscription", "id": "local"},
        }}
        for code in (0, None, 3, -9, True, "0"):
            for method in (True, False):
                with self.subTest(code=code, method=method):
                    probes = []

                    class Process:
                        def send(self, text): pass
                        def close_stdin(self): pass
                        def read_line(self, remaining): return None
                        @property
                        def exit_code(self):
                            probes.append("lookup")
                            def get():
                                probes.append("invoke")
                                return code
                            return get if method else code

                    answer = drivers.drive_opencode(Process(), req, 1, [], clock=lambda: 0, wall_clock=lambda: 0)
                    self.assertEqual(probes, ["lookup", "invoke"] if method else ["lookup"])
                    self.assertEqual(answer["code"], None if type(code) is int and code == 0 else c.ENGINE_EXITED)
                    if type(code) is not int:
                        self.assertEqual(answer["detail"], "no exit status")
                    elif code:
                        self.assertIn(f"exit {code} ", answer["detail"])


class HistoryTests(unittest.TestCase):
    def test_mutations_replacements_truncation_epochs_and_settings_match_uncached(self):
        settings = pcp.PlanSettings(min_anchor_tokens=0, lookback_blocks=2, max_ledger_records=5)
        first = pcp.compile_head([("system", "first")], settings=settings)
        second = pcp.compile_head([("system", "other")], epoch=(1, 2, 3), settings=settings)
        for profile in ("vllm_apc_v1", "anthropic_messages_v1", "openai_responses_v1"):
            cache = pcp.HistoryCache()
            plain = pcp.CacheLedger(profile, settings)
            fast = pcp.CacheLedger(profile, settings)
            history = [{"role": "user", "content": "hello", "nested": [{"flag": True}]},
                       {"role": "assistant", "content": "same suffix"}]
            tail = (("turn", "next"),)

            def compare(head=first, **kwargs):
                expected = pcp.plan_request_with_head(profile, head, history, tail, **kwargs)
                got = pcp.plan_request_with_head(profile, head, history, tail, history_cache=cache, **kwargs)
                self.assertEqual(got, expected)
                self.assertEqual(pcp.cache_anchors(got.prompt), got.anchors)
                self.assertEqual(fast.observe_with_head(got, head, history_cache=cache), plain.observe(expected))
                self.assertEqual(fast.report(), plain.report())
                self.assertEqual(fast._records, plain._records)
                return got

            original = compare()
            history[0]["content"] = "world"
            self.assertNotEqual(original.head_sha256, compare().head_sha256)
            history[0]["nested"][0]["flag"] = 1  # Equal to True, different canonical bytes.
            compare()
            history[0]["nested"].append({"content": ["a", "b"]})
            compare()
            history[0]["nested"][1]["content"][1] = "c"
            compare()
            history[0] = {"role": "user", "content": "replacement"}
            compare()
            history.pop()
            compare()
            history.extend([{"role": "assistant", "content": "after truncation"}] * 2)
            compare(epoch=(4, 5, 6))
            compare(second)
            compare(second, settings=settings._replace(min_anchor_tokens=1_000_000, lookback_blocks=0))
            plan = compare(second, settings=settings._replace(max_breakpoints=0, bytes_per_token=1))
            compare(second, settings=settings._replace(max_request_bytes=plan.request_bytes,
                                                       max_blocks=1 + len(history) + len(tail)))
            history[:] = helpers.compact_history_records(history, keep_recent=1)
            compare()
            history.clear()
            compare()
            compare(second, epoch=(0, 0, 0))
            # A ledger observation may be delayed past a reset or the next plan.
            self.assertEqual(fast.observe_with_head(original, first, history_cache=cache), plain.observe(original))
            self.assertEqual(fast._records, plain._records)
            self.assertEqual(fast.report(), plain.report())

    def test_mutation_cannot_bypass_prefix_validation_and_failed_plans_do_not_poison_cache(self):
        class Text(str): pass

        head = pcp.compile_head([("system", "s")])
        cache = pcp.HistoryCache()
        first = {"role": "user", "meta": [{"data": 1}]}
        hist = [first, {"role": "assistant", "content": "same last item"}]

        def plan(use_cache=True, **opts):
            return pcp.plan_request_with_head("vllm_apc_v1", head, hist,
                                              history_cache=cache if use_cache else None, **opts)

        initial = plan()
        first["meta"][0]["now_utc"] = "bad"
        for cached in (False, True):
            with self.assertRaises(sp.PrefixJitter):
                plan(cached)
        del first["meta"][0]["now_utc"]
        for bad in (None, 7, ["x"], {"content": Text("x")}, {Text("role"): "user"}):
            hist[0] = bad
            with self.assertRaises(ValueError) as reference:
                plan(False)
            with self.assertRaises(type(reference.exception)) as reported:
                plan()
            self.assertEqual(str(reported.exception), str(reference.exception))
        hist[0] = first
        for options in ({"epoch": (True, 1, 2)}, {"epoch": (-1, 2, 3)},
                        {"settings": pcp.PlanSettings(max_blocks=2)},
                        {"settings": pcp.PlanSettings(max_request_bytes=initial.request_bytes - 1)},
                        {"settings": pcp.PlanSettings(sort_required=False)},
                        {"settings": pcp.PlanSettings(refuse_head_clock=False)}):
            with self.assertRaises(ValueError) as reference:
                plan(False, **options)
            with self.assertRaises(type(reference.exception)) as reported:
                plan(**options)
            self.assertEqual(str(reported.exception), str(reference.exception))
            self.assertEqual(plan(), initial)
        hist[0] = UserDict({"role": "user", "content": "custom mapping"})
        self.assertEqual(plan(), plan(False))
        hist[0]["content"] = "changed"
        self.assertEqual(plan(), plan(False))

    def test_shared_cache_plan_reset_and_ledger_observations_are_coherent(self):
        workers, turns = 5, 16
        cache = pcp.HistoryCache()
        head = pcp.compile_head([("system", "shared")])
        profile = "vllm_apc_v1"
        sync = threading.Barrier(workers, timeout=15)
        original = pcp._marks
        local = threading.local()

        def after_partition(*args):
            if getattr(local, "wait", False):
                sync.wait()
                if local.index == 0:
                    cache.reset()
                sync.wait()
            return original(*args)

        def run(index):
            local.index = index
            ref, actual = pcp.CacheLedger(profile), pcp.CacheLedger(profile)
            history = []
            for turn in range(turns):
                history.append({"role": "user", "content": f"worker {index}, turn {turn}"})
                expected = pcp.plan_request_with_head(profile, head, history)
                local.wait = True
                got = pcp.plan_request_with_head(profile, head, history, history_cache=cache)
                local.wait = False
                self.assertEqual(got, expected)
                self.assertEqual(actual.observe_with_head(got, head, history_cache=cache), ref.observe(expected))
                self.assertEqual(actual.report(), ref.report())
                self.assertEqual(actual._records, ref._records)

        with patch.object(pcp, "_marks", after_partition), ThreadPoolExecutor(workers) as pool:
            list(pool.map(run, range(workers)))

    def test_full_plan_and_ledger_parity_on_append_compaction_and_head_change(self):
        settings = pcp.PlanSettings(min_anchor_tokens=0, lookback_blocks=3, max_ledger_records=12)
        headers = {"User-Agent": "recursion-core/1.0"}
        for profile in ("anthropic_messages_v1", "vllm_apc_v1"):
            with self.subTest(profile=profile):
                head = pcp.compile_head([("system", "system"), ("policy", "one")], settings=settings)
                ref, actual = pcp.CacheLedger(profile, settings), pcp.CacheLedger(profile, settings)
                cache, history = pcp.HistoryCache(), []
                for turn in range(23):
                    if turn == 20:
                        history = helpers.compact_history_records(history, keep_recent=1)
                    elif turn == 21:
                        head = pcp.compile_head([("system", "changed")], settings=settings)
                    elif turn == 22:
                        history.clear()
                    new = [{"role": "user", "content": f"{turn} \u2603\n"},
                           {"role": "assistant", "content": "ok", "tool_calls": [{"id": str(turn)}]},
                           {"role": "tool", "content": "done", "tool_call_id": str(turn)}]
                    history.extend(new)
                    tail = (("counter", ("turn", turn)), ("turn", "next"))
                    expected = pcp.plan_request_with_head(profile, head, history, tail, headers=headers)
                    with patch.object(sp, "_stable_record", wraps=sp._stable_record) as encode:
                        got = pcp.plan_request_with_head(profile, head, history, tail, headers=headers,
                                                         history_cache=cache)
                        self.assertEqual(encode.call_count, len(history) if turn >= 20 else len(new))
                        again = pcp.plan_request_with_head(profile, head, history, tail, headers=headers,
                                                           history_cache=cache)
                        self.assertIs(again.prompt.tiers[2], got.prompt.tiers[2])
                        self.assertEqual(encode.call_count, len(history) if turn >= 20 else len(new))
                    self.assertEqual(got, expected)
                    self.assertEqual(again, expected)
                    self.assertEqual(got.anchors, pcp.cache_anchors(got.prompt))
                    self.assertEqual(actual.observe_with_head(got, head, history_cache=cache), ref.observe(expected))
                    self.assertEqual(actual.report(), ref.report())

    def test_digest_and_ledger_only_hash_appends(self):
        profile = "vllm_apc_v1"
        head = pcp.compile_head([("system", "fixed")])
        history = [{"role": "user", "content": "first"}]
        cache, ledger = pcp.HistoryCache(), pcp.CacheLedger(profile)
        sha256 = pcp.hashlib.sha256
        hashed = []

        class Digest:
            def __init__(self, initial=b""):
                hashed.append(bytes(initial))
                self.inner = sha256(initial)

            def update(self, data):
                hashed.append(bytes(data))
                self.inner.update(data)

            def copy(self):
                child = object.__new__(Digest)
                child.inner = self.inner.copy()
                return child

            def hexdigest(self):
                return self.inner.hexdigest()

        with patch.object(pcp.hashlib, "sha256", Digest):
            first = pcp.plan_request_with_head(profile, head, history, history_cache=cache)
            ledger.observe_with_head(first, head, history_cache=cache)
            history.append({"role": "assistant", "content": "second"})
            second = pcp.plan_request_with_head(profile, head, history, history_cache=cache)
            ledger.observe_with_head(second, head, history_cache=cache)
        self.assertEqual(b"".join(hashed), pcp.ANCHOR_TAG + second.prompt.stable)
        self.assertEqual(second, pcp.plan_request_with_head(profile, head, history))
        history[:] = [{"role": "user", "content": "different"}, {"role": "assistant", "content": "reply"}]
        self.assertEqual(pcp.plan_request_with_head(profile, head, history, history_cache=cache),
                         pcp.plan_request_with_head(profile, head, history))

    def test_validation_and_budget_still_include_prefix(self):
        head = pcp.compile_head([("system", "system")])
        history, cache = [{"role": "user", "content": "x" * 512}], pcp.HistoryCache()

        def plan(**options):
            return pcp.plan_request_with_head("vllm_apc_v1", head, history, history_cache=cache, **options)

        first = plan()
        history.append({"role": "user", "content": "ok"})
        with self.assertRaisesRegex(ValueError, "bytes"):
            plan(settings=pcp.PlanSettings(max_request_bytes=first.request_bytes))
        with self.assertRaisesRegex(ValueError, "blocks"):
            plan(settings=pcp.PlanSettings(max_blocks=2))
        with self.assertRaises(pcp.HeaderRefused):
            plan(headers={"Cookie": "denied"})
        history.append({"nested": {"now_utc": "bad"}})
        with self.assertRaises(sp.PrefixJitter):
            plan()
        history.pop()
        cache.reset()
        self.assertEqual(plan(), pcp.plan_request_with_head("vllm_apc_v1", head, history))


def _text(text):
    return uds.StreamChunk("text_delta", text)


def _scripted_session(*rounds, **options):
    script = iter(rounds)

    def stream(*args, **kwargs):
        for item in next(script):
            if isinstance(item, Exception):
                raise item
            yield item

    client = SimpleNamespace(broker=None, stream_chat_completion=stream)
    return loop.DirectLoopSession(endpoint="http://127.0.0.1", model="local", client=client, **options)


class RoundTests(unittest.TestCase):
    def test_sparse_out_of_order_deltas_empty_updates_and_large_stream(self):
        acc = helpers.ToolCallAccumulator()
        self.assertEqual(acc.calls(), [])
        indices = (1000000, 2, 51, 0)
        parts = {idx: [] for idx in indices}
        for i, idx in enumerate(indices):
            acc.add(uds.ToolCallDelta(idx, None, "", None))
            if i:
                acc.add(uds.ToolCallDelta(idx, "old", "old", ""))
                acc.add(uds.ToolCallDelta(idx, f"id-{idx}", None, None))
                acc.add(uds.ToolCallDelta(idx, "", f"name-{idx}", ""))
        first = acc.calls()
        first[0]["name"] = "tainted"
        for i in range(20_000):
            idx = indices[i % 4]
            fragment = ("x", "\u6f22", "\U0001f680", "\\", "")[i % 5]
            parts[idx].append(fragment)
            acc.add(uds.ToolCallDelta(idx, "", None, fragment))
        expected = [{"index": idx, "id": f"id-{idx}" if idx != indices[0] else f"call_{idx}",
                     "name": f"name-{idx}" if idx != indices[0] else "", "arguments": "".join(parts[idx])}
                    for idx in sorted(indices)]
        self.assertEqual(acc.calls(), expected)
        acc.add(uds.ToolCallDelta(0, "replacement", "updated", "!"))
        self.assertEqual(acc.calls()[0], dict(expected[0], id="replacement", name="updated",
                                               arguments=expected[0]["arguments"] + "!"))

    @staticmethod
    def call(index=0, args="{}"):
        return uds.StreamChunk("tool_call_delta", tool_call=uds.ToolCallDelta(index, f"id-{index}", "read", args))

    def test_cancel_stops_callbacks_and_side_effects_even_if_stream_ignores_event(self):
        cancelled, delivered, calls = threading.Event(), [], []

        def deliver(text):
            delivered.append(text)
            cancelled.set()

        session = _scripted_session([_text("early"), _text("late"), self.call(), uds.StreamChunk("done")],
                                    tool_executor=lambda *args: calls.append(args))
        answer = session.run_turn("go", cancel_event=cancelled, on_delta=deliver)
        self.assertEqual((answer["code"], answer["text"], answer["detail"]), (c.ENGINE_EXITED, "early", "cancelled"))
        self.assertEqual(delivered, ["early"])
        self.assertEqual(calls, [])
        self.assertFalse(session.history)
        self.assertEqual(session.run_turn("again", cancel_event=cancelled)["code"], c.ENGINE_EXITED)

    def test_cancellation_during_worker_registration_and_after_first_call(self):
        for during_registration in (True, False):
            cancel, calls = threading.Event(), []
            tracked, finished = [], []

            def register(worker):
                tracked.append(worker)
                if during_registration:
                    cancel.set()

            def executor(name, args):
                calls.append(args)
                cancel.set()
                return "ok"

            session = _scripted_session([_text("before"), self.call(7), self.call(2, '{"x":2}')],
                                        tool_executor=executor)
            result = session.run_turn("go", cancel_event=cancel, on_worker=register, on_worker_done=finished.append)
            for worker in tracked:
                worker.join(timeout=10)
                self.assertFalse(worker.is_alive())
            self.assertEqual((result["code"], result["text"]), (c.ENGINE_EXITED, "before"))
            self.assertEqual(calls, [] if during_registration else [{"x": 2}])
            self.assertEqual(len(tracked), 1)
            self.assertEqual(tracked, finished)
            self.assertEqual(session.history, ())

    def test_second_round_callback_failure_keeps_partial_text_closes_stream_and_redacts(self):
        closed, delivered = [], []
        session = _scripted_session(tool_executor=lambda *_: "ok")

        def stream(*args, **kwargs):
            try:
                if not closed:
                    yield _text("plan")
                    yield self.call()
                else:
                    yield _text("part")
                    yield _text("never")
            finally:
                closed.append(True)

        def callback(text):
            delivered.append(text)
            if text == "part":
                raise RuntimeError("private callback detail")

        session._client.stream_chat_completion = stream
        outcome = session.run_turn("go", on_delta=callback)
        self.assertEqual((outcome["code"], outcome["text"]), (c.ENGINE_ERROR, "planpart"))
        self.assertNotIn("private callback detail", str(outcome))
        self.assertEqual(delivered, ["plan", "part"])
        self.assertEqual(closed, [True, True])
        self.assertEqual([msg["role"] for msg in session.history], ["user", "assistant", "tool"])

    def test_tool_round_limit_and_invalid_arguments_and_outputs(self):
        calls = []

        def executor(name, args):
            calls.append(args)
            return object()

        cfg = loop.DirectLoopConfig(max_turns=1)
        session = _scripted_session([_text("starting"), self.call(8, "{"), self.call(3, "[]")],
                                    config=cfg, tool_executor=executor)
        result = session.run_turn("go")
        self.assertEqual((result["code"], result["detail"], result["text"]),
                         (c.ENGINE_ERROR, "max_turns_exceeded", "starting"))
        self.assertEqual(calls, [{"value": []}])
        history = session.history
        self.assertEqual([m["tool_call_id"] for m in history[2:]], ["id-3", "id-8"])
        self.assertEqual([json.loads(m["content"])["error"] for m in history[2:]],
                         ["invalid_tool_output", "invalid_tool_arguments"])
        history[1]["tool_calls"][0]["function"].clear()
        self.assertEqual(session.history[1]["tool_calls"][0]["function"]["name"], "read")

    def test_cached_tools_json_reuses_bytes_refreshes_on_bridge_edit_and_invalidates_on_registration(self):
        tools = ({"name": "read", "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}},)
        bridge = SimpleNamespace(tools=tools, tool_executor=lambda *_: "ok")
        session = _scripted_session(mcp_bridge=bridge)
        payloads = []

        def stream(endpoint, payload, **kwargs):
            payloads.append(payload)
            if len(payloads) == 1:
                yield self.call()
            else:
                for message in payload["messages"]:
                    if "tool_calls" in message:
                        message["tool_calls"][0]["function"]["name"] = "mutated"
                yield _text("done")

        session._client.stream_chat_completion = stream
        with (patch.object(loop, "_HEAD_CACHE", OrderedDict()),
              patch.object(loop, "openai_tools", wraps=helpers.openai_tools) as project):
            self.assertIsNone(session.run_turn("go")["code"])
            first = payloads[0]["tools"]
            self.assertIsInstance(first, bytes)
            self.assertEqual(json.loads(first), helpers.openai_tools(tools))
            self.assertIs(payloads[1]["tools"], first)
            self.assertEqual(project.call_count, 1)
            self.assertEqual(session.history[1]["tool_calls"][0]["function"]["name"], "read")
            session.tools[0]["parameters"]["properties"].clear()
            self.assertIn("path", tools[0]["parameters"]["properties"])
            tools[0]["parameters"]["properties"]["path"]["type"] = "number"
            self.assertIsNone(session.run_turn("again")["code"])
            self.assertNotEqual(payloads[-1]["tools"], first)
            self.assertEqual(json.loads(payloads[-1]["tools"]), helpers.openai_tools(tools))
            self.assertEqual(project.call_count, 2)
        session.register_tool_provider([{"name": "write"}], lambda *_: "ok")
        self.assertIsNone(session._openai_tools_json)
        self.assertIsNone(session.run_turn("more")["code"])
        self.assertEqual(payloads[-1]["tools"], helpers.openai_tools(session.tools))

    def test_configured_tool_schema_and_payload_cannot_mutate_session(self):
        spec = {"name": "read", "parameters": {"type": "object", "required": ["name"]}}
        session = _scripted_session(config=loop.DirectLoopConfig(tools=(spec,)))
        expected = helpers.openai_tools(session.tools)
        spec["parameters"]["required"].clear()

        def stream(endpoint, payload, **kwargs):
            self.assertEqual(payload["tools"], expected)
            payload["tools"][0]["function"]["parameters"]["required"].clear()
            yield _text("ok")

        session._client.stream_chat_completion = stream
        for _ in range(2):
            self.assertIsNone(session.run_turn("go")["code"])
            self.assertEqual(helpers.openai_tools(session.tools), expected)

    def test_tool_delta_accumulation_by_index(self):
        deltas = [uds.ToolCallDelta(3, None, "other", "["),
                  uds.ToolCallDelta(1, "first", "read", '{"a":'),
                  uds.ToolCallDelta(3, None, None, "1]"),
                  uds.ToolCallDelta(1, "final", None, "2}")]
        expected = [{"index": 1, "id": "final", "name": "read", "arguments": '{"a":2}'},
                    {"index": 3, "id": "call_3", "name": "other", "arguments": "[1]"}]
        acc = helpers.ToolCallAccumulator()
        for delta in deltas:
            acc.add(delta)
        self.assertEqual(acc.calls(), expected)
        self.assertEqual(helpers.accumulate_tool_deltas(deltas), expected)

    def test_two_rounds_preserve_callbacks_history_and_partial_errors(self):
        tool = [_text("plan"), _text(" "),
                uds.StreamChunk("tool_call_delta", tool_call=uds.ToolCallDelta(0, "id", "read", '{"n":')),
                uds.StreamChunk("tool_call_delta", tool_call=uds.ToolCallDelta(0, None, None, "1}")),
                uds.StreamChunk("done", finish_reason="tool_calls")]
        for final, code in ((uds.StreamChunk("done", finish_reason="stop"), None),
                            (uds.StreamHttpError(401), c.AUTH_FAILED),
                            (uds.StreamHttpError(429, retry_after_s=1), c.PLAN_LIMIT),
                            (uds.StreamCancelled(), c.ENGINE_EXITED),
                            (uds.StreamTimeout(), c.DEADLINE_EXCEEDED),
                            (uds.StreamLimitExceeded(), c.ENGINE_ERROR),
                            (uds.StreamProtocolError("bad"), c.PROTOCOL_ERROR),
                            (OSError("read"), c.ENGINE_ERROR)):
            with self.subTest(final=final):
                calls, seen = [], []
                session = _scripted_session(tool, [_text("a"), _text("b"), final],
                                            tool_executor=lambda name, args: calls.append((name, args)))
                result = session.run_turn("question", on_delta=seen.append)
                self.assertEqual((result["code"], result["text"]), (code, "plan ab"))
                self.assertEqual(seen, ["plan", " ", "a", "b"])
                self.assertEqual(calls, [("read", {"n": 1})])
                self.assertEqual(session.history[1]["content"], "plan ")
                self.assertEqual(len(session.history), 4 if code is None else 3)
                if code is None:
                    self.assertEqual(session.history[-1], {"role": "assistant", "content": "ab"})

    def test_session_only_encodes_newly_appended_records(self):
        session = _scripted_session(*([_text("one"), _text("two"), uds.StreamChunk("done")] for _ in range(6)))
        with patch.object(sp, "_stable_record", wraps=sp._stable_record) as encode:
            for turn in range(6):
                result = session.run_turn(str(turn))
                self.assertEqual((result["code"], result["text"]), (None, "onetwo"))
                self.assertEqual(encode.call_count, 2 * turn)

    def test_repeated_real_session_compaction_matches_uncached_planning_and_ledger(self):
        wm = loop.cg.CompactionWatermarks(low_water=100, soft_water=150, high_water=300, hard_water=500,
                                           cooldown_turns=0, min_gain_tokens=1, max_attempts=3)
        config = loop.DirectLoopConfig(watermarks=wm, keep_recent_history=1)
        session = _scripted_session(*([_text("a" * 480)] for _ in range(12)), config=config,
                                    clock=lambda: 1, wall_clock=lambda: 1_700_000_000)
        head = pcp.compile_head([("system", config.system_prompt)])
        ledger = pcp.CacheLedger(session.profile)
        compacted = 0
        for turn in range(1, 13):
            question = f"turn {turn}"
            result = session.run_turn(question)
            self.assertIsNone(result["code"])
            events = {item["kind"]: item["data"] for item in result["events"]}
            if "compaction" in events:
                compacted += 1
                self.assertIn("compacted_count", session.history[0])
            tail = (("clock", "2023-11-14T22:13:20Z"), ("counter", ("turn", turn)), ("turn", question))
            reference = pcp.plan_request_with_head(session.profile, head, session.history[:-2], tail)
            self.assertEqual(reference.prompt, session._last_prompt)
            self.assertEqual(events["cache_plan"]["reused_bytes"], ledger.observe(reference))
            self.assertEqual(session.cache_ledger.report(), ledger.report())
        self.assertGreaterEqual(compacted, 2)

    def test_nonfinite_tool_arguments_do_not_reach_executor_or_break_next_prompt(self):
        calls = []
        for bad in ("NaN", "Infinity", "-Infinity", "1e9999"):
            session = _scripted_session([self.call(args='{"amount":' + bad + "}")], [_text("recovered")],
                                        tool_executor=lambda *args: calls.append(args))
            result = session.run_turn("go")
            self.assertEqual((result["code"], result["text"]), (None, "recovered"))
            self.assertEqual(json.loads(session.history[2]["content"]), {"error": "invalid_tool_arguments"})
        self.assertEqual(calls, [])
        for bad_output in ("\ud800", float("inf"), float("nan"), object()):
            self.assertEqual(json.loads(helpers.tool_output(bad_output)), {"error": "invalid_tool_output"})

    def test_deadline_during_worker_registration_blocks_tool_side_effects(self):
        now, calls, workers = [0], [], []

        def register(worker):
            workers.append(worker)
            now[0] = 5

        session = _scripted_session([_text("partial"), self.call()], clock=lambda: now[0],
                                    tool_executor=lambda *args: calls.append(args))
        result = session.run_turn("go", on_worker=register, deadline_at=5)
        self.assertEqual(len(workers), 1)
        workers[0].join(timeout=10)
        self.assertFalse(workers[0].is_alive())
        self.assertEqual((result["code"], result["text"]), (c.DEADLINE_EXCEEDED, "partial"))
        self.assertFalse(calls)
        self.assertFalse(session.history)

    def test_delta_callback_failure_includes_delivered_text(self):
        def fail(_):
            raise OSError("recording stopped")

        result = _scripted_session([_text("first"), _text("later")]).run_turn("go", on_delta=fail)
        self.assertEqual((result["code"], result["text"]), (c.ENGINE_ERROR, "first"))

    def test_cancel_signal_at_stream_end(self):
        session = _scripted_session([_text("partial")])
        cancelled = threading.Event()
        result = session.run_turn("go", cancel_event=cancelled, on_delta=lambda _: cancelled.set())
        self.assertEqual((result["code"], result["detail"], result["text"]), (c.ENGINE_EXITED, "cancelled", "partial"))
        self.assertEqual(session.history, ())


if __name__ == "__main__":
    unittest.main()
