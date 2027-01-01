"""In-process stdout windows, bounded queue work and slot selection."""

import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.daemon import _inproc_fastpath as fp


class TailTests(unittest.TestCase):
    def test_short_records_and_partial_utf8_after_live_boundary(self):
        data = b"discard\n" * 9000 + b"\r\none\rtwo\n\xff\x0bthree\r\n\xe2\x82"
        for live, expected in [(True, ["", "one", "two", "\ufffd\x0bthree"]),
                               (False, ["one", "two", "\ufffd\x0bthree", "\ufffd"])]:
            self.assertEqual(fp.compute_output_tail(data, len(data), live=live, max_lines=4),
                             {"bytes": len(data), "lines": expected, "complete": not live})

    def test_long_record_crosses_suffix_and_window_cuts_a_line(self):
        long = b"a" * 5000
        data = b"cut\nfirst\r\n" + long + b"\nlast"
        self.assertEqual(fp.compute_output_tail(data, len(data), max_bytes=len(data) - 1, max_lines=3)["lines"],
                         ["first", "a" * 5000, "last"])
        self.assertEqual(fp.compute_output_tail(data, len(data) + 1, aligned_start=False, live=True)["lines"],
                         ["first", "a" * 5000])

    def test_sparse_mixed_breaks_and_unterminated_last_line(self):
        data = b"older\n\r\n" + b"x" * 4000 + b"\r\n\r\nlast\rpartial"
        self.assertEqual(fp.compute_output_tail(data, len(data), max_lines=5)["lines"],
                         ["", "x" * 4000, "", "last", "partial"])
        self.assertEqual(fp.compute_output_tail(data, len(data), max_lines=3, live=True)["lines"],
                         ["", "x" * 4000, ""])

    def test_oversize_chunk_retains_alignment_and_pending_bytes(self):
        buf = fp._DeferredStdoutBuffer(max_bytes=1 << 21)
        buf.append(b"previous")
        self.assertEqual(buf.take_pending(), b"previous")
        window = b"z" * (fp.OUTPUT_TAIL_BYTES - 5) + b"\nend\n"
        payload = b"x" * (1 << 20) + b"\n\n" + window
        self.assertTrue(buf.append(payload))
        self.assertEqual(buf._tail, b"\n" + window)
        self.assertTrue(buf._tail_aligned_start)
        total, lines, pending = buf.finish()
        self.assertEqual((total, lines), (len(payload) + 8, ("z" * (len(window) - 5), "end")))
        self.assertEqual(pending, payload)


class _Key(str):
    hashes = 0

    def __hash__(self):
        _Key.hashes += 1
        return super().__hash__()


class FlushTests(unittest.TestCase):
    def test_single_payload_reuse_and_coalesced_fifo(self):
        writes, callbacks = [], []

        def flushed(key, ok, seq):
            callbacks.append((key, ok, seq))

        flushed._accepts_seq = True
        f = fp._CoalescedStdoutFlusher(on_flushed=flushed)
        large = b"x" * 262145
        mutable = bytearray(b"b")
        with f._cond:
            f._queue_locked("a", large)
            f._queue_locked("b", mutable)
            mutable.clear()
            f._queue_locked("c", b"c")
            f._queue_locked("b", b"2", final=True)
        with mock.patch.object(fp, "_write_stdout_safe", lambda k, p, d: writes.append((k, p)) or True):
            self.assertTrue(f.flush_run("c"))
            self.assertEqual(f._pending_bytes, len(large) + 2)
            with f._write_lock:
                f._flush_pending_locked()
        self.assertEqual(writes, [("c", b"c"), ("a", large), ("b", b"b2")])
        self.assertIs(writes[1][1], large)
        self.assertEqual(callbacks, [("c", True, 3), ("a", True, 1), ("b", True, 4)])
        self.assertEqual((f._done_seq, f._pending_bytes), (4, 0))

    def test_interrupted_batch_marks_only_unfinished_keys_in_order(self):
        keys = [_Key(str(i)) for i in range(256)]
        callbacks = []
        f = fp._CoalescedStdoutFlusher(on_flushed=lambda k, ok: callbacks.append((k, ok)))
        with f._cond:
            for key in keys:
                f._queue_locked(key, b"line\n")

        def write(key, payload, opener):
            if key == keys[-5]:
                raise KeyboardInterrupt
            return True

        with mock.patch.object(fp, "_write_stdout_safe", write), f._write_lock:
            _Key.hashes = 0
            with self.assertRaises(KeyboardInterrupt):
                f._flush_pending_locked()
            self.assertLess(_Key.hashes, 32 * len(keys))
        self.assertEqual(callbacks, [(k, False) for k in keys[-5:]])
        self.assertEqual(f.fail_count, 5)
        self.assertFalse(f.drain())
        self.assertTrue(f.drain())

    def test_pinned_overflow_and_reverse_completions_have_linear_work(self):
        cache = fp._OutputTailCache(8)
        keys = [_Key(str(i)) for i in range(256)]
        _Key.hashes = 0
        for k in keys:
            cache.put(k, 1, ("x",), pin_seq=2)
        cache.unpin(keys[-1], upto_seq=1)
        self.assertEqual(len(cache), len(keys))
        for k in reversed(keys):
            cache.unpin(k, upto_seq=2)
        self.assertLess(_Key.hashes, 32 * len(keys))
        self.assertEqual(list(cache._data), keys[:8])
        cache.get(keys[0])
        cache.put("new", 1, ("y",))
        self.assertIsNone(cache.get(keys[1]))
        self.assertIsNotNone(cache.get(keys[0]))


class DispatchTests(unittest.TestCase):
    def test_refusal_order_and_nested_slot_cleanup(self):
        events = []
        pool = SimpleNamespace(acquire=lambda: events.append("acquire") or ("slot",),
                               discard=lambda key: events.append(("discard", key)))

        def launch(params):
            events.append(params["run_id"])
            if params["run_id"] == "slot":
                api.start(dict(request, client_key=""))
            return {"cgroup": "/test/" + params["run_id"]}

        api = fp.CrossOSControlAPI(InMemoryRunRegistry(), None, launch, lambda: 1,
                                   new_run_id=lambda: "base", slot_pool=pool)
        request = dict(tenant="t", engine="recursion_loop", prompt="p")
        self.assertEqual(api.start(dict(request, tenant="", prompt="")),
                         {"code": "request_invalid", "detail": "tenant"})
        self.assertEqual(events, [])
        self.assertEqual(api.call("run.start", request)["code"], "started")
        self.assertEqual(events, ["acquire", "slot", "base", ("discard", "slot")])
