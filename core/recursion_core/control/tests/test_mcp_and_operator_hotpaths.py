"""Control and sessions scaling regressions. Count work and live objects, never wall time."""

from __future__ import annotations

import gc
import io
import json
import unittest
import weakref
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.control import operator_reads_socket as operator
from recursion_core.control.mcp import framing, stdio
from recursion_core.control.mcp.client import _result_cut as cut
from recursion_core.control.mcp.client import session


class _ScanBuffer(bytearray):
    scanned = 0

    def find(self, sub, start=0, end=None):
        self.scanned += (len(self) if end is None else min(end, len(self))) - start
        return super().find(sub, start, end)


class FragmentedFrames(unittest.TestCase):
    def reader(self, data, step):
        stream = io.BytesIO(data)
        source = SimpleNamespace(read=lambda fd, size: stream.read(min(step, size)))
        self.enterContext(patch.object(stdio, "os", source))
        return stdio.FdReader(19)

    def test_searches_each_fragment_only_once(self):
        for size in (1024, 64 * 1024, framing.MAX_LINE_BYTES):
            with self.subTest(size=size):
                line = b"x" * (size - 1) + b"\n"
                reader = self.reader(line, 257)
                reader._buffer = buf = _ScanBuffer()
                self.assertEqual(reader.readline(size), line)
                self.assertEqual(buf.scanned, size)
                self.assertEqual(reader.readline(), b"")

    def test_limits_and_eof_match_binary_readline(self):
        data = b"abc\n\n\r\ndefghi\nlast"
        for step in (1, 3, 4, 7, len(data)):
            reader, reference = self.reader(data, step), io.BytesIO(data)
            for limit in (0, 3, 1, -1, 2, 0, 5, 1, 80, -1, -1, 1):
                self.assertEqual(reader.readline(limit), reference.readline(limit), (limit, step))

    def test_drain_does_not_swallow_following_frames(self):
        data = b"x" * 70000 + b'\n \t\n{"ok":1}\r\n\xff\n123'
        frames = list(framing.read_frames(self.reader(data, 67), max_bytes=10))
        self.assertEqual(frames, [framing.Frame(error=framing.TOO_LARGE), framing.Frame({"ok": 1}),
                                  framing.Frame(error=framing.NOT_UTF8), framing.Frame(123)])

    def test_short_writes_share_the_frame_and_flush_once(self):
        payload = framing.encode({"text": "\U0001f601\n" * 60000, "id": 7})
        output, flushes, writes = bytearray(), [], []

        def write(part):
            # A retry must not allocate another bytes object for the remaining suffix.
            self.assertIs(part.obj if isinstance(part, memoryview) else part, payload)
            count = min(251, len(part))
            output.extend(part[:count])
            writes.append(count)
            return count

        writer = framing.FrameWriter(SimpleNamespace(write=write, flush=lambda: flushes.append(len(output))))
        self.assertTrue(writer.write_encoded(payload))
        self.assertEqual(output, payload)
        self.assertEqual(len(writes), (len(payload) + 250) // 251)
        self.assertEqual(flushes, [len(payload)])

    def test_failure_on_retry_breaks_writer_once_without_flushing(self):
        for stopped in (0, -1, None, BrokenPipeError()):
            events = []
            replies = iter([3, stopped])

            def write(part):
                events.append(bytes(part))
                result = next(replies)
                if isinstance(result, Exception):
                    raise result
                return result

            stream = SimpleNamespace(write=write, flush=lambda: events.append("flush"))
            writer = framing.FrameWriter(stream, lambda: events.append("broken"))
            self.assertFalse(writer.write_encoded(b"12345\n"))
            self.assertFalse(writer.write_encoded(b"other\n"))
            self.assertEqual(events, [b"12345\n", b"45\n", "broken"])


class StrictOperatorJSON(unittest.TestCase):
    def test_fast_path_avoids_reencoding_and_keeps_strict_hooks(self):
        sample = '{"method":"operator.budgets.inspect","params":{}}'
        large = '{"code":"ok","result":"' + "x" * 900000 + '"}'
        with patch.object(operator, "json", SimpleNamespace()):
            for text in (sample, large, '{"nested":[1.2e-3,{"x":null},false]}'):
                self.assertEqual(operator._strict_loads(text), json.loads(text))
            for text in ('{"a":[{"b":1,"b":2}]}', '1e999', 'NaN', '-Infinity', 'Infinity', '{}{}'):
                with self.subTest(text=text), self.assertRaises(ValueError):
                    operator._strict_loads(text)

    def test_escaped_keys_surrogates_and_depth(self):
        for text in ('{"a":1,"\\u0061":2}', '"\\ud800"', '{"\\uDC00":1}', '"\udfff"', '"\\uDE00\\uD800"'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                operator._strict_loads(text)
        for text in ('"\\uD83D\\uDE01"', '"\\\\ud800"', '"\U0001f601"', '"caf\u00e9"', b'{"x":1}'):
            self.assertEqual(operator._strict_loads(text), json.loads(text))
        deep = "[" * 160 + "1" + "]" * 160
        with patch.object(operator, "json", SimpleNamespace(loads=json.loads)) as codec:
            # The encoder can hit its recursion limit before the decoder.
            with patch.object(codec, "dumps", create=True, side_effect=RecursionError):
                with self.assertRaises(RecursionError):
                    operator._strict_loads(deep)

    def test_shared_decoder_has_no_cross_call_state(self):
        def decode(i):
            if i % 3 == 0:
                with self.assertRaisesRegex(ValueError, "duplicate_key"):
                    operator._strict_loads('{"x":1,"x":2}')
            return operator._strict_loads('{"x":%d,"\\t":[true]}' % i)

        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(list(pool.map(decode, range(500))), [{"x": i, "\t": [True]} for i in range(500)])


class ResultBudget(unittest.TestCase):
    @staticmethod
    def wire_bytes(value):
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "surrogatepass"))

    def test_group_size_matches_individual_utf8_json_values(self):
        values = ["", None, True, 0.02, -13, "\ud800", "a\n\u00e9", {"x": [1, "\U0001f601", '"\\,']}] * 40
        for n in (0, 1, 2, 63, 64, 65, 127, 128, 129, 300):
            self.assertEqual(cut._parts_size(values[:n]), sum(map(self.wire_bytes, values[:n])))

    def test_batch_at_recursion_boundary_retries_individual_values(self):
        def encode(value):
            if isinstance(value, list):
                raise RecursionError
            return self.wire_bytes(value)

        with patch.object(cut, "_wire_size", encode):
            self.assertEqual(cut._parts_size([1, "xy", None]), 9)

    def test_large_metadata_cost_and_exact_cut_boundary(self):
        items = [{"text": "x", "annotations": {"n": i}, "_meta": i} for i in range(10000)]
        result = {"content": items}
        limit = sum(1 + self.wire_bytes(item["annotations"]) + self.wire_bytes(item["_meta"]) for item in items)
        with patch.object(cut, "_wire_size", wraps=cut._wire_size) as size:
            self.assertIsNone(cut._cut_result(result, limit_bytes=limit))
            self.assertLessEqual(size.call_count, 2 * ((len(items) + 63) // 64))
        trimmed = cut._cut_result(result, limit_bytes=limit - 1)
        self.assertEqual(trimmed["_meta"][cut.RESULT_CUT],
                         {"limit_bytes": limit - 1, "text_bytes": len(items), "left_out": ["_meta"]})
        self.assertEqual(trimmed["content"], [{"text": "x", "annotations": {"n": i}} for i in range(len(items))])
        self.assertTrue(all("_meta" in item for item in items))

    def test_text_order_partial_multibyte_and_empty_fields(self):
        item = {"text": "ab", "resource": {"text": "\u00e9\U0001f601"}, "name": "n", "title": "t", "description": "d"}
        result = {"content": [item, "skip", {"text": "too", "title": ""}, {"text": 0}, False]}
        original = json.dumps(result)
        for limit, resource in ((3, ""), (4, "\u00e9"), (7, "\u00e9"), (8, "\u00e9\U0001f601")):
            answer = cut._cut_result(result, limit_bytes=limit)
            self.assertEqual(answer["content"], [
                {"text": "ab", "resource": {"text": resource}, "name": "", "title": "", "description": ""},
                {"text": "", "title": ""}, {"text": 0}, False,
            ])
            self.assertEqual(answer["_meta"][cut.RESULT_CUT], {"limit_bytes": limit, "text_bytes": 18})
            self.assertEqual(json.dumps(result), original)

    def test_annotations_and_meta_share_budget_with_resources(self):
        item = {"annotations": 0, "_meta": 0, "resource": {"annotations": 0, "_meta": 0}}
        result = {"structuredContent": 0, "content": [item], "_meta": {"m": 2}}
        self.assertIsNone(cut._cut_result(result, limit_bytes=12))
        for limit, removed in ((11, ["_meta"]), (2, ["annotations", "_meta"]),
                               (0, ["structuredContent", "annotations", "_meta"])):
            answer = cut._cut_result(result, limit_bytes=limit)
            self.assertEqual(answer["_meta"], {cut.RESULT_CUT: {
                "limit_bytes": limit, "text_bytes": 0, "left_out": removed,
            }})
            self.assertEqual("structuredContent" in answer, limit != 0)
            kept = answer["content"][0]
            for source in (kept, kept["resource"]):
                self.assertNotIn("_meta", source)
                self.assertEqual("annotations" in source, limit == 11)
            self.assertIn("_meta", item["resource"])


class _PendingMap(dict):
    visits = 0

    def items(self):
        for pair in super().items():
            self.visits += 1
            yield pair

    def get(self, key, default=None):
        self.visits += 1
        return super().get(key, default)


class RequestScheduling(unittest.TestCase):
    def setUp(self):
        # Drive the writer under its real condition, with no sleeping or background I/O.
        self.now = 100.0
        self.enterContext(patch.object(session, "time", SimpleNamespace(monotonic=lambda: self.now)))
        self.client = session.McpClient(io.BytesIO(), io.BytesIO())
        self.client._open = True
        self.addCleanup(self.client.close)

    def job(self):
        with self.client._cond:
            with patch.object(self.client._cond, "wait", side_effect=AssertionError("unexpected idle writer")):
                return self.client._next_job()

    def test_draining_a_burst_does_not_rescan_pending(self):
        client = self.client
        client._pending = pending = _PendingMap()
        for i in range(2000):
            client.begin_call("echo", {"n": i})
        with client._cond:
            for i in range(2000):
                due, entry = client._next_job()
                self.assertEqual(due, [])
                self.assertEqual(entry[3], i + 1)
                self.assertEqual(entry[2], framing.encode(entry[0]))
        self.assertLessEqual(pending.visits, 3 * len(pending))

    def test_reverse_cancellation_preserves_notices_and_same_id_answers(self):
        client = self.client
        calls = [client.begin_call("first")]
        notice = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        answer = {"jsonrpc": "2.0", "result": {}, "id": 1}
        client._answer(answer)
        client._send(notice)
        calls += [client.begin_call("echo", {"n": i}) for i in range(1000)]
        client._answer(answer)
        with patch.object(type(client._outbox), "__iter__", side_effect=AssertionError("queue scan")):
            for call in reversed(calls):
                call.abandon()
                self.assertTrue(call._pending.done.is_set())
                self.assertEqual(call._pending.failure.code, session.CALL_ABANDONED)
        self.assertEqual([entry[0] for entry in client._outbox], [answer, notice, answer])
        self.assertEqual(client._unsent_answer_bytes, 2 * len(framing.encode(answer)))
        self.assertFalse(client._deadlines)
        self.assertFalse(client._pending)

    def test_due_requests_keep_creation_order_before_next_write(self):
        client = self.client
        calls = [client.begin_call("echo", deadline_s=d) for d in (8, 2, 4, 15)]
        self.assertEqual(self.job()[1][3], 1)
        self.now += 8
        due, entry = self.job()
        self.assertIsNone(entry)
        self.assertEqual(due, [1, 2, 3])
        for request_id in due:
            self.assertTrue(client._time_out(request_id))
        for call in calls[:3]:
            self.assertEqual(call._pending.failure.code, session.CALL_TIMEOUT)
        self.assertEqual(self.job()[1][3], 4)
        self.assertEqual(self.job()[1][0], {"jsonrpc": "2.0", "method": "notifications/cancelled",
                                           "params": {"requestId": 1, "reason": session.CALL_TIMEOUT}})
        self.assertFalse(client._outbox)

    def test_progress_defers_only_the_right_request_and_does_not_accumulate_timers(self):
        client = self.client
        first = client.begin_call("echo", deadline_s=4)
        second = client.begin_call("echo", deadline_s=5)
        self.job()
        self.job()
        self.now += 3
        for n in range(10000):
            client._progress({"progressToken": first._id, "progress": n})
        self.assertEqual(len(client._deadlines), 2)
        self.now += 2
        self.assertEqual(self.job(), ([second._id], None))
        client._time_out(second._id)
        self.assertEqual(self.job()[1][0]["params"]["requestId"], second._id)
        self.now += 2
        self.assertEqual(self.job(), ([first._id], None))
        client._time_out(first._id)
        self.assertEqual(first._pending.failure.code, session.CALL_TIMEOUT)

    def test_initialize_has_no_writer_timer_and_failed_encodes_retire(self):
        client = self.client
        init = client._request("initialize", {}, None, 1, cancel=False)
        for _ in range(500):
            with self.assertRaises(TypeError):
                client.begin_call("bad", {"invalid": object()})
        self.assertLessEqual(len(client._deadlines), 34)
        self.now += 10
        self.assertEqual(self.job()[1][3], init._id)
        client._response({"id": init._id, "result": {}})
        self.assertEqual(init.wait(), {})
        self.assertFalse(client._deadlines)

    def test_stale_timers_are_bounded_behind_one_long_lived_request(self):
        client = self.client
        live = client.begin_call("echo", deadline_s=10)
        self.job()
        for i in range(1000):
            call = client.begin_call("echo", deadline_s=25)
            self.job()
            if i % 2:
                client._response({"id": call._id, "result": {}})
            else:
                client._not_finite({"jsonrpc": "2.0", "id": call._id, "result": {"x": float("inf")}})
            self.assertTrue(call._pending.done.is_set())
            self.assertLessEqual(len(client._deadlines), 34)
        self.now += 10
        self.assertEqual(self.job(), ([live._id], None))
        client._time_out(live._id)
        self.assertFalse(client._deadlines)

    def test_close_keeps_only_owed_answers_and_notices(self):
        client = self.client
        one = client.begin_call("first")
        self.job()
        two = client.begin_call("second")
        answer = {"jsonrpc": "2.0", "id": 2, "result": {}}
        client._answer(answer)
        one.abandon()
        client.close()
        self.assertFalse(client._deadlines)
        self.assertEqual(two._pending.failure.code, session.CLIENT_SHUT)
        self.assertEqual(self.job()[1][0], answer)
        self.assertEqual(self.job()[1][0]["method"], "notifications/cancelled")
        self.assertEqual(self.job(), ([], None))


class CompositionLifetime(unittest.TestCase):
    def test_live_hooks_own_provider_and_session_until_composition_is_discarded(self):
        from recursion_core.control import hooks as control
        from recursion_core.control.mcp import hooks as mcp
        from recursion_core.sessions import hooks as sessions

        def compose():
            hooks = control.Hooks()
            service = sessions.install(hooks)
            provider = mcp.install(hooks)
            self.assertIs(service.orchestrator, provider.orchestrator)
            return hooks, weakref.ref(provider), weakref.ref(service)

        hooks, provider, service = compose()
        gc.collect()
        self.assertIs(mcp.provider_of(hooks), provider())
        self.assertIs(sessions.service_of(hooks), service())
        self.assertIs(sessions.orchestrator_of(hooks), provider().orchestrator)
        self.assertIs(provider()._hooks, hooks)
        with self.assertRaises(KeyError):
            mcp.provider_of(control.Hooks())
        del hooks
        gc.collect()
        self.assertIsNone(provider())
        self.assertIsNone(service())

    def test_registry_does_not_pin_discarded_compositions(self):
        from recursion_core.control import hooks as control
        from recursion_core.control.mcp import hooks as mcp
        from recursion_core.sessions import hooks as sessions

        def discard():
            hooks = control.Hooks()
            service = sessions.install(hooks)
            provider = mcp.install(hooks)
            return weakref.ref(hooks), weakref.ref(provider), weakref.ref(service)

        refs = [discard() for _ in range(500)]
        gc.collect()
        self.assertEqual(sum(ref() is not None for group in refs for ref in group), 0)


if __name__ == "__main__":
    unittest.main()
