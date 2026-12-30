"""JCS object order against the original UTF-16 sort. Set RECURSION_BENCH=1 to measure both paths."""

import concurrent.futures
import os
import random
import threading
import timeit
import tracemalloc
import unittest
from unittest import mock

from recursion_core.approvals import effects


def _reference_order(key):
    return key.encode("utf-16-be", "surrogatepass")


def _reference_keys(fields):
    return sorted(fields, key=_reference_order)


def _reference_text(value, display):
    # Use the original ordering at every level, sharing only the unchanged scalar writers.
    if type(value) is dict:
        return "{" + ",".join(effects._string_text(k, display) + ":" + _reference_text(value[k], display)
                              for k in _reference_keys(value)) + "}"
    if type(value) in (list, tuple):
        return "[" + ",".join(_reference_text(item, display) for item in value) + "]"
    return effects.text_of(value, display)


def _reference_lines(fields):
    lines = []
    for key in _reference_keys(fields):
        text = _reference_text(key, True) + ": " + _reference_text(fields[key], True)
        lines.extend(effects._wrap(text, "untrusted"))
    return lines


def _ascii_fields():
    keys = [f"input_field_{i:03d}" for i in range(128)]
    random.Random(8785).shuffle(keys)
    return {key: i for i, key in enumerate(keys)}


class _Key(str):
    def isascii(self):
        raise AssertionError("must check exact type first")

    def __lt__(self, other):
        raise AssertionError("must compare UTF-16 bytes")

    def encode(self, encoding, errors):
        # Make even an ASCII subclass observably different from its underlying text.
        return ("!" + str(self)).encode(encoding, errors)


class JcsKeyOrderTests(unittest.TestCase):
    def check_parity(self, fields):
        self.assertEqual(effects._sorted_keys(fields), _reference_keys(fields))
        for display in (False, True):
            expected = _reference_text(fields, display)
            self.assertEqual(effects.text_of(fields, display), expected)
        self.assertEqual(effects._field_lines(fields), _reference_lines(fields))

    def test_ascii_skips_encoding_for_text_and_field_lines(self):
        for fields in ({}, {"": 1}, _ascii_fields(), {chr(i): i for i in reversed(range(128))}):
            self.check_parity(fields)
            with mock.patch.object(effects, "_utf16_order", side_effect=AssertionError("encoded ASCII")):
                effects.text_of(fields)
                effects.text_of(fields, display=True)
                effects._field_lines(fields)

    def test_nested_differential_cases(self):
        rng = random.Random(8785)
        alphabet = "".join(map(chr, range(128)))
        special = ("\u0080", "\u00e9", "e\u0301", "\u202e", "\ue000", "\U00010000", "\U0010ffff",
                   "\ud800", "\udfff")
        for case in range(1200):
            keys = ["".join(rng.choices(alphabet, k=rng.randrange(12))) for _ in range(rng.randrange(1, 20))]
            keys.extend(["a", "aa", "a\0"])
            if case % 2:
                keys.extend(rng.sample(special, 3))
            rng.shuffle(keys)
            fields = {key: i for i, key in enumerate(keys)}
            fields["nested"] = [None, True, -0.25, ({"z": "\n\u202e", "a": case},)]
            with self.subTest(case=case):
                self.check_parity(fields)

    def test_utf16_order_and_stable_surrogate_ties(self):
        # The scalar and explicit pair have equal surrogatepass sort keys.
        for pair in (["\U00010000", "\ud800\udc00"], ["\ud800\udc00", "\U00010000"]):
            fields = dict.fromkeys(["\ue000", "\udfff", *pair, "\ud800", "z", "\ud7ff"])
            self.assertEqual(effects._sorted_keys(fields), ["z", "\ud7ff", "\ud800", *pair, "\udfff", "\ue000"])
            self.check_parity(fields)
        self.check_parity({"\udfff": 0})
        self.check_parity({"z": {"\ue000": 1, "\U00010000": 2}, "a": "x" * effects.LINE_PIECE})

    def test_entire_snapshot_falls_back_in_insertion_order(self):
        for last in ("\u00e9", "\ud800", _Key("z")):
            fields = {"b": 1, "a": 2, last: 3}
            with mock.patch.object(effects, "_utf16_order", wraps=effects._utf16_order) as encode:
                effects.text_of(fields)
                self.assertEqual(encode.call_args_list, [mock.call(k) for k in fields])
        fields = {"a": 0, _Key("z"): 1, _Key("b"): 2}
        self.assertEqual(effects.text_of(fields), '{"b":2,"z":1,"a":0}')
        for display in (False, True):
            self.assertEqual(effects.text_of(fields, display), _reference_text(fields, display))
        # Field labels are values in their own right and still reject subclasses.
        with self.assertRaises(effects.EffectRefused) as caught:
            effects._field_lines(fields)
        self.assertEqual(caught.exception.code, "not_a_json_value")

    def test_non_string_keys_keep_the_first_encoding_error(self):
        for bad in (None, True, 1, 1.5, b"x", ("key",)):
            for fields in ({bad: 1}, {"a": 0, bad: 1, object(): 2}):
                with self.assertRaises(AttributeError) as expected:
                    _reference_keys(fields)
                for render in (effects.text_of, lambda obj: effects.text_of(obj, True), effects._field_lines):
                    with self.assertRaises(AttributeError) as actual:
                        render(fields)
                    self.assertIs(type(actual.exception), type(expected.exception))
                    self.assertEqual(str(actual.exception), str(expected.exception))

    def test_strict_refusals(self):
        for raw, code in ((r'{"a":1,"\u0061":2}', "duplicate_key"),
                          (r'{"x":{"\ud800\udc00":1,"\ud800\udc00":2}}', "duplicate_key"),
                          (r'{"\udfff":1}', "lone_surrogate")):
            with self.assertRaises(effects.EffectRefused) as caught:
                effects.read_call("Read", raw, None)
            self.assertEqual(caught.exception.code, code)
        for bad in (_Key("a"), None, 1):
            with self.assertRaises(effects.EffectRefused) as caught:
                effects.check_call({"input": {bad: 0}, "tool": "Read", "cwd": None})
            self.assertEqual(caught.exception.code, "not_a_json_value")

    def test_concurrent_canonicalization_of_shared_objects(self):
        fields = _ascii_fields()
        value = [fields, {"\ue000": fields, "\U00010000": {"\ud800": "\u202e"}, "a": 1}]
        expected = [_reference_text(value, display) for display in (False, True)]
        barrier = threading.Barrier(8)

        def worker(i):
            barrier.wait(timeout=20)
            for j in range(64):
                display = bool((i + j) % 2)
                self.assertEqual(effects.text_of(value, display), expected[display])

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(worker, range(8)))


@unittest.skipUnless(os.environ.get("RECURSION_BENCH") == "1", "set RECURSION_BENCH=1 to benchmark sorting")
class KeySortBenchmarkTests(unittest.TestCase):
    def test_shuffled_ascii_sort_time_and_peak(self):
        fields = _ascii_fields()
        # Warm the codec before timing. Include the snapshot and eligibility check in every sort.
        self.assertEqual(effects._sorted_keys(fields), _reference_keys(fields))

        def best_ns(sort):
            runs = 1000
            seconds = min(timeit.repeat(lambda: sort(fields), repeat=7, number=runs))
            return seconds * 1e9 / runs

        def peak_bytes(sort):
            tracemalloc.start()
            try:
                sort(fields)
                return tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()

        old_ns, new_ns = best_ns(_reference_keys), best_ns(effects._sorted_keys)
        old_peak, new_peak = peak_bytes(_reference_keys), peak_bytes(effects._sorted_keys)
        print(f"\n128 ASCII keys: {old_ns:.3f} -> {new_ns:.3f} ns ({old_ns / new_ns:.4f}x), "
              f"peak {old_peak} -> {new_peak} bytes ({1 - new_peak / old_peak:.4%} reduction)")
        self.assertGreaterEqual(old_ns / new_ns, 3)
        self.assertLessEqual(new_peak, 0.30 * old_peak)


if __name__ == "__main__":
    unittest.main()
