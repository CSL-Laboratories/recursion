"""Work bounds and ordering at the stream and final message boundary."""

from __future__ import annotations

import unittest
from collections import deque
from itertools import product
from unittest.mock import patch

from recursion_core.routes import _fleet_drivers as drivers
from recursion_core.routes import _fleet_reconcile as fr


class CandidateTests(unittest.TestCase):
    def test_distinct_keys_need_no_per_message_queues(self):
        side = [fr._Report(text=str(i)) for i in range(512)]
        for ordered in (True, False):
            pairs = {}
            with patch.object(fr, "deque", wraps=deque) as queues:
                fr._pair_reports(side, side[::-1], pairs, fr._message_keys, in_order=ordered)
            expected = [(0, 511)] if ordered else list(enumerate(reversed(range(512))))
            self.assertEqual(list(pairs.items()), expected)
            self.assertLessEqual(queues.call_count, 1)

    def test_anchors_with_single_and_repeated_candidates(self):
        # Scan the free final positions directly. The stream has an existing match at position 2.
        def expected(seen, finals, ordered):
            pairs, free, last = {2: 2}, [0, 1, 3, 4], -1
            for i, text in enumerate(seen):
                if i == 2:
                    last = max(last, 2)
                    continue
                matches = [j for j in free if finals[j] == text]
                later = [j for j in matches if j > last and (not ordered or i > 2 or j < 2)]
                if later or (matches and not ordered):
                    j = (later or matches)[0]
                    pairs[i] = j
                    free.remove(j)
                    last = max(last, j)
            return list(pairs.items())

        for finals in ("abXac", "aaXbc", "caXba"):
            right = [fr._Report(text=text) for text in finals]
            for letters in product("abc", repeat=4):
                seen = (*letters[:2], "X", *letters[2:])
                left = [fr._Report(text=text) for text in seen]
                for ordered in (True, False):
                    pairs = {2: 2}
                    fr._pair_reports(left, right, pairs, fr._message_keys, in_order=ordered)
                    self.assertEqual(list(pairs.items()), expected(seen, finals, ordered), (seen, finals, ordered))

    def test_a_passed_candidate_can_be_taken_through_a_different_key(self):
        finals = [fr._Report(message_id=name, text="x") for name in ("a", "b", "c", "d")]
        seen = [fr._Report(message_id=name, text="x") for name in ("c", "", "a", "")]
        pairs = {}
        fr._pair_reports(seen, finals, pairs, fr._message_keys, in_order=False)
        self.assertEqual(list(pairs.items()), [(0, 2), (1, 3), (2, 0), (3, 1)])


class FinalUsageTests(unittest.TestCase):
    @staticmethod
    def read(raw):
        return drivers.usage_event_from_dict("pi", raw, "subscription:A", "m")

    def test_unmatched_frames_must_each_be_explained(self):
        messages = [{"role": "user"}, {"role": "assistant", "content": "x", "usage": {"input": 7}},
                    None, {"role": "assistant", "content": "y", "usage": {"input": 10}}]
        frame = fr._Report(frame=True, figures=(7, None, None, None, None, None))
        self.assertEqual(fr._unrecorded_usage(messages, [frame] * 3, self.read), {3})
        total = frame._replace(figures=(17, None, None, None, None, None))
        self.assertEqual(fr._unrecorded_usage(messages, [frame, frame, total], self.read), set())

    def test_fully_identified_reports_keep_the_last_pairing_deadline(self):
        count = fr._CHECK_EVERY
        messages = [{"role": "assistant", "id": str(i), "usage": {"input": i + 1}} for i in range(count)]
        recorded = [fr._Report(message_id=str(i)) for i in reversed(range(count))]
        reads, progress = [], []

        def read(raw):
            reads.append(raw["input"])
            return self.read(raw)

        def check():
            progress.append(len(reads))
            if len(progress) == 11:
                raise TimeoutError

        with self.assertRaises(TimeoutError):
            fr._unrecorded_usage(messages, recorded, read, check)
        self.assertEqual(progress, [count - 1] + [count] * 10)
        self.assertEqual(reads, list(range(1, count + 1)))

    def test_raw_aliases_keep_zero_and_reject_boolean_counts(self):
        raw = {"input": 5, "output_tokens": None, "output": 0, "thoughts": 2, "reasoning": 9,
               "cache_read_tokens": False, "cached": 7, "cache_write_tokens": 0, "cacheWrite": 4}
        report = fr._report(self.read(raw)["data"], {"usage": raw})
        self.assertEqual(report.figures, (5, 0, 2, None, 0, None))


class ContentTests(unittest.TestCase):
    def test_fingerprinting_reused_calls_leaves_both_input_lists_intact(self):
        first = {"type": "tool_use", "id": "1", "name": "read", "arguments": {}}
        second = {"id": "2", "name": "list", "arguments": {"z": "a", "a": 0}}
        message = {"content": [first], "tool_calls": [second, first]}
        read = '["1", "read", {}, null, null, null]'
        listing = '["2", "list", {"a": 0, "z": "a"}, null, null, null]'
        self.assertEqual(fr._tool_calls(message), (read, listing, read))
        self.assertEqual(message, {"content": [first], "tool_calls": [second, first]})

    def test_only_nonempty_complete_pieces_require_whole_messages(self):
        messages = [{"role": "assistant", "content": "prelude"}, {"role": "assistant", "content": "tail"}]
        for bounds, expected in (([(0, True)], "preludetail"), ([(1, True)], "lude")):
            parts = ["lude"]
            fr._reconcile_agent_end_text(messages, parts, bounds)
            self.assertEqual(parts, [expected])
