"""Collision suffix search keeps all names, order, values, and caller-owned input."""
import concurrent.futures
import json
import random
import threading
import unittest

from recursion_core.daemon.control_adapter import _frame_scalar


class FrameCollisionHotpathTests(unittest.TestCase):
    def reference(self, value):
        # Original collision allocation rule, deliberately searching from 1 for each key.
        framed = {key: "".join("\ufffd" if "\ud800" <= ch <= "\udfff" else ch for ch in key)
                  for key in value}
        kept = {key for key in value if framed[key] == key}
        out = {}
        for key, item in value.items():
            new_key = framed[key]
            if new_key != key:
                base, count = new_key, 1
                while new_key in out or new_key in kept:
                    count += 1
                    new_key = f"{base}~{count}"
            out[new_key] = item
        return out

    def test_all_surrogates_and_reserved_suffixes_keep_exact_order(self):
        value = {chr(0xd800 + i): i for i in range(2048)}
        value.update({"\ufffd": "plain", "\ufffd~2": "reserved", "\ufffd~4": "gap", "\ufffd~2049": "last"})
        before = list(value.items())
        expected = self.reference(value)
        actual = _frame_scalar(value)
        self.assertEqual(list(actual.items()), list(expected.items()))
        self.assertEqual(list(value.items()), before)
        self.assertEqual(len(actual), len(value))
        self.assertEqual(json.loads(json.dumps(actual, ensure_ascii=False).encode("utf-8")), expected)

    def test_interacting_bases_and_shuffled_reservations(self):
        rng = random.Random(1841)
        keys = [prefix + chr(0xd800 + i) + suffix for prefix in ("", "x")
                for suffix in ("", "~2", "~3") for i in range(12)]
        keys += [prefix + "\ufffd" + suffix for prefix in ("", "x")
                 for suffix in ("", "~2", "~3", "~4", "~2~2", "~2~3")]
        for _ in range(100):
            rng.shuffle(keys)
            value = dict(zip(keys, range(len(keys))))
            self.assertEqual(list(_frame_scalar(value).items()), list(self.reference(value).items()))

    def test_nested_shared_clean_and_nonfinite_values(self):
        clean = {"text": "unchanged", "values": [1, True, None]}
        self.assertIs(_frame_scalar(clean), clean)
        child = {"\ud800": 1, "\ud801": 2, "\ufffd~2": 3}
        value = {"one": child, "two": child, "sequence": (float("nan"), "\udfff")}
        actual = _frame_scalar(value)
        self.assertEqual(actual["one"], self.reference(child))
        self.assertIs(actual["one"], actual["two"])
        self.assertEqual(actual["sequence"], (None, "\ufffd"))
        self.assertEqual(list(child), ["\ud800", "\ud801", "\ufffd~2"])
        cycle = []
        cycle.append(cycle)
        self.assertIs(_frame_scalar(cycle), cycle)

    def test_other_key_types_keep_original_collision_search(self):
        class Key(str):
            pass
        value = {Key("\ud800"): 1, "\ud801": 2, "\ufffd~2": 3}
        self.assertEqual(list(_frame_scalar(value).items()), list(self.reference(value).items()))
        value = {7: "number", "\ud800": 1, "\ud801": 2, "\ufffd": 3}
        self.assertEqual(list(_frame_scalar(value).items()),
                         [(7, "number"), ("\ufffd~2", 1), ("\ufffd~3", 2), ("\ufffd", 3)])

    def test_concurrent_calls_have_no_shared_suffix_state(self):
        value = {chr(0xd800 + i): i for i in range(128)}
        value.update({"\ufffd": -1, "\ufffd~2": -2})
        expected = list(self.reference(value).items())
        barrier = threading.Barrier(8)

        def worker(_):
            barrier.wait(20)
            for _ in range(60):
                actual = _frame_scalar(value)
                self.assertEqual(list(actual.items()), expected)
                actual.clear()
            return True

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(list(pool.map(worker, range(8))), [True] * 8)
        self.assertEqual(len(value), 130)

    def test_dict_subclass_is_not_iterated_an_extra_time(self):
        class Mapping(dict):
            iterations = 0

            def __iter__(self):
                self.iterations += 1
                if self.iterations > 1:
                    raise AssertionError("extra user-defined iteration")
                return super().__iter__()

        value = Mapping({"\ud800": 1, "\ud801": 2})
        self.assertEqual(_frame_scalar(value), {"\ufffd": 1, "\ufffd~2": 2})
        self.assertEqual(value.iterations, 1)


if __name__ == "__main__":
    unittest.main()
