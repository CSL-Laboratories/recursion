"""Byte vectors, validation order and storage bounds for long prefix plans."""

import hashlib
import pickle
import tracemalloc
import unittest
from dataclasses import replace
from unittest.mock import patch

from recursion_core.routes import prompt_cache_plan as plan, serving_profile as sp

PROFILE = "anthropic_messages_v1"
TAG = b"recursion.cache_anchor.v1\x00"
SETTINGS = plan.PlanSettings(min_anchor_tokens=0)


def digest(data):
    return hashlib.sha256(TAG + data).hexdigest()


class PrefixTests(unittest.TestCase):
    def test_multibyte_offsets_escaped_newlines_and_floor(self):
        blocks = (("system", "\u00e9"), ("tool", {"required": ["z", "a"], "name": "b"}),
                  ("tool", {"name": "a"}), ("policy", "r"))
        history = [{"x": "a\nb"}, {"x": "\U0001f340"}]
        static = b'{"system":"\xc3\xa9","tools":[{"name":"a"},{"name":"b","required":["a","z"]}]}\n'
        pinned = static + b'{"facts":{},"rules":["r"]}\n'
        first = pinned + b'{"x":"a\\nb"}\n'
        full = first + b'{"x":"\xf0\x9f\x8d\x80"}\n'
        settings = plan.PlanSettings(bytes_per_token=1, min_anchor_tokens=len(pinned))
        head = plan.compile_head(blocks, settings=settings)
        for cache in (None, plan.HistoryCache()):
            for n, expected in enumerate((pinned, first, full)):
                got = plan.plan_request_with_head(PROFILE, head, history[:n], (("turn", "now"),), history_cache=cache)
                self.assertEqual(got.prompt.data, expected + b'{"turn":"now"}\n')
                self.assertEqual(got.anchors, (("static", len(static), digest(static)),
                                               ("pinned", len(pinned), digest(pinned)),
                                               ("history", len(expected), digest(expected))))
                self.assertEqual(got.head_sha256, digest(expected))
                self.assertEqual(got.marks, (len(pinned), len(expected)) if n else (len(pinned),))
                self.assertEqual(plan.boundaries(got.prompt), tuple(map(len, (static, pinned, first, full)[:2 + n])))

    def test_compiled_prefix_is_hashed_once_across_branches(self):
        factory, chunks = hashlib.sha256, []

        class CountingHash:
            def __init__(self, initial):
                self.inner = factory(initial)
                chunks.append(initial)

            def copy(self):
                other = object.__new__(CountingHash)
                other.inner = self.inner.copy()
                return other

            def update(self, data):
                chunks.append(bytes(data))
                self.inner.update(data)

            def hexdigest(self):
                return self.inner.hexdigest()

        with patch.object(plan.hashlib, "sha256", CountingHash):
            head = plan.compile_head([("system", "s" * 32768)])
            a = plan.plan_request_with_head(PROFILE, head, [{"x": 1}])
            b = plan.plan_request_with_head(PROFILE, head, [{"x": 2}], history_cache=plan.HistoryCache())
            plan.CacheLedger(PROFILE).observe_with_head(a, head)
        prefix = TAG + head.tier0 + head.tier1
        self.assertEqual(b"".join(chunks), prefix + b'{"x":1}\n{"x":2}\n{"x":1}\n')
        self.assertEqual(a.head_sha256, factory(prefix + b'{"x":1}\n').hexdigest())
        self.assertEqual(b.head_sha256, factory(prefix + b'{"x":2}\n').hexdigest())

    def test_reconstructed_heads_and_foreign_hints_use_actual_tier_bytes(self):
        original = plan.compile_head([("system", "alpha")], settings=SETTINGS)
        other = plan.compile_head([("system", "bravo")], settings=SETTINGS)
        for head in (pickle.loads(pickle.dumps(original)), replace(original, tier0=other.tier0)):
            got = plan.plan_request_with_head(PROFILE, head, [{"a": 1}])
            stable = head.tier0 + head.tier1 + b'{"a":1}\n'
            self.assertEqual(got.head_sha256, digest(stable))
            ledger = plan.CacheLedger(PROFILE)
            ledger.observe_with_head(got._replace(anchors=(), head_sha256="fake"), original)
            self.assertEqual(tuple(ledger._records), tuple(digest(stable[:end]) for end in got.marks))

    def test_edited_marks_inside_each_tier_use_exact_prefixes(self):
        head = plan.compile_head([("system", "s")], settings=SETTINGS)
        cache = plan.HistoryCache()
        got = plan.plan_request_with_head(PROFILE, head, [{"a": 1}, {"b": 2}], history_cache=cache)
        a, b, c, _ = got.prompt.tiers
        marks = (len(a) + len(b) + 2, 1, len(a) + 1, 1)
        got = got._replace(marks=marks)
        ledger = plan.CacheLedger(PROFILE)
        self.assertEqual(ledger.observe_with_head(got, head, history_cache=cache), 0)
        order = (marks[0], marks[2], marks[3])
        self.assertEqual(tuple(ledger._records.items()), tuple((digest((a + b + c)[:n]), n) for n in order))
        self.assertEqual(ledger.observe_with_head(got, head), max(marks))

    def test_lookback_includes_the_last_eligible_boundary_only(self):
        head = plan.compile_head([("system", "s")], settings=SETTINGS._replace(max_breakpoints=1))
        records = [{"a": i} for i in range(64)]
        for use_cache in (False, True):
            for extra in (0, 1, 2, 3):
                cache = plan.HistoryCache() if use_cache else None
                ledger = plan.CacheLedger(PROFILE, plan.PlanSettings(lookback_blocks=2))
                for size in (61, 61 + extra):
                    got = plan.plan_request_with_head(PROFILE, head, records[:size], history_cache=cache)
                    reused = ledger.observe_with_head(got, head, history_cache=cache)
                expected = len(head.tier0) + len(head.tier1) + sum(len('{"a":%d}\n' % i) for i in range(61))
                self.assertEqual(reused, expected if extra <= 2 else 0)

    def test_custom_boundaries_are_used_for_explicit_lookback(self):
        settings = SETTINGS._replace(max_breakpoints=1, lookback_blocks=1)
        got = plan.plan_request(PROFILE, [("system", "s"), ("history", {"x": 1})], settings=settings)
        ledger = plan.CacheLedger(PROFILE, settings)
        end = len(got.prompt.stable)
        ledger.observe(got._replace(marks=(end - 2,)))
        with patch.object(plan, "boundaries", return_value=(end - 2, end)):
            self.assertEqual(ledger.observe(got), end - 2)


class BoundaryTests(unittest.TestCase):
    def test_clock_predecessor_and_head_refusal_order(self):
        for clock in ("20261231t2359", "2026-12-31T23:59"):
            plan.compile_head([("system", "9" + clock)])
            blocks = [("system", "\uff19" + clock)]
            with self.assertRaises(plan.HeadJitter):
                plan.compile_head(blocks)
            with self.assertRaisesRegex(ValueError, "^epoch is three whole numbers$"):
                plan.compile_head(blocks, epoch=(-1, 0, 0))
            with self.assertRaises(plan.HeadJitter):
                plan.partition(blocks, epoch=(-1, 0, 0))

    def test_refused_mutations_do_not_publish_a_snapshot(self):
        head = plan.compile_head([("system", "s")])
        cache = plan.HistoryCache()
        history = [{"a": [{"b": True}]}]
        plan.plan_request_with_head(PROFILE, head, history, history_cache=cache)
        state = cache._state
        history[0]["a"][0]["nonce"] = "sensitive"
        with self.assertRaises(plan.HeaderRefused) as caught:
            plan.plan_request_with_head(PROFILE, head, history, headers={"Session_ID": "private"}, history_cache=cache)
        self.assertEqual((caught.exception.code, caught.exception.name), ("SPOOFED_CLIENT_HEADER_REFUSED", "session-id"))
        self.assertNotIn("private", str(caught.exception))
        with self.assertRaisesRegex(sp.PrefixJitter, "^tier 2 holds 'nonce', which belongs in the tail$"):
            plan.plan_request_with_head(PROFILE, head, history, history_cache=cache)
        self.assertIs(cache._state, state)
        history[0]["a"][0] = {"b": 1}
        got = plan.plan_request_with_head(PROFILE, head, history, history_cache=cache)
        self.assertEqual(got.prompt.tiers[2], b'{"a":[{"b":1}]}\n')

    def test_bounded_lookback_does_not_collect_every_offset_or_copy_the_prompt(self):
        head = plan.compile_head([("system", "s" * 65536)], settings=SETTINGS)
        records = [{"text": "x" * 256} for _ in range(4000)]
        cache = plan.HistoryCache()
        got = plan.plan_request_with_head(PROFILE, head, records, history_cache=cache)
        ledger = plan.CacheLedger(PROFILE, SETTINGS._replace(lookback_blocks=4))
        for operation in (lambda: ledger.observe(got),
                          lambda: ledger.observe_with_head(got, head, history_cache=cache),
                          lambda: plan.cache_anchors(got.prompt)):
            operation()
            active = tracemalloc.is_tracing()
            if not active:
                tracemalloc.start()
            try:
                tracemalloc.reset_peak()
                before = tracemalloc.get_traced_memory()[0]
                operation()
                peak = tracemalloc.get_traced_memory()[1] - before
            finally:
                if not active:
                    tracemalloc.stop()
            self.assertLess(peak, 24 * 1024)
