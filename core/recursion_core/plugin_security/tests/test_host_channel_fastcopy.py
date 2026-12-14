"""R5-A: ``_as_json`` tries ``_exact_copy`` before ``_plain_copy``, and what it answers does not change.

``reference_as_json`` is ``_as_json`` as it stood before the fast copy (``_plain_copy`` alone). Every value
here gets the same answer from both: the same bytes, the same name of what cannot be written, or the same
exception raised by the value's own code, which runs the same number of times. The counting tests are the
cut proof: with the fast copy taken out, ``_plain_copy`` runs for an exact value and they are red.
``RECURSION_BENCH=1`` also times both.
"""

from __future__ import annotations

import collections
import json
import math
import os
import random
import sys
import time
import unittest
from unittest import mock

from recursion_core.plugin_security import host_channel as hc

SURROGATE = chr(0xD800)
CALLS = collections.Counter()


def reference_as_json(value):
    problem, plain = hc._plain_copy(value)
    if problem is not None:
        return problem, b""
    try:
        written = json.dumps(plain, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (ValueError, RecursionError) as exc:
        problem = hc._encoder_fault(exc)
        if problem is None:
            raise
        return problem, b""
    try:
        return None, written.encode("utf-8")
    except UnicodeEncodeError:
        return "str (it holds a lone surrogate)", b""


def outcome(fn, value):
    try:
        return ("answer", fn(value))
    except Exception as exc:  # noqa: BLE001 - the value's own exception is part of the answer compared
        return ("raised", type(exc), exc.args)


class Text(str):
    pass


class Whole(int):
    pass


class Real(float):
    pass


class Seq(list):
    pass


class Pair(tuple):
    pass


class CountingDict(dict):
    def items(self):
        CALLS["items"] += 1
        return super().items()


class BoomDict(dict):
    def items(self):
        raise RuntimeError("boom")


class Loud(type):
    def __hash__(cls):
        raise AssertionError("the metaclass ran")

    def __eq__(cls, other):
        raise AssertionError("the metaclass ran")


class Quiet(metaclass=Loud):
    pass


ARMED = {"on": False}


class LoudKey(str):
    def __hash__(self):  # the dict that holds it hashes it once when it is built; after that, never again
        if ARMED["on"]:
            raise AssertionError("the key's own hash ran")
        return str.__hash__(self)


class armed:
    def __enter__(self):
        ARMED["on"] = True

    def __exit__(self, *exc):
        ARMED["on"] = False
        return False


def nested(depth, make):
    value = []
    for _ in range(depth):
        value = make(value)
    return value


SCALARS = (None, True, False, 0, -1, 2**63, 10**400, 0.0, -0.0, 1.5, 1e308, math.inf, -math.inf, math.nan, "",
           "text", chr(0xE9) + chr(0x4E2D), chr(0x1F600), SURROGATE, "a" + SURROGATE)
ODD = (Text("t"), Whole(5), Real(2.5), b"bytes", {1, 2}, frozenset(), object(), Quiet(), Quiet, 1j, range(3))


def random_value(rng, depth, pool):
    roll = rng.random()
    if depth <= 0 or roll < 0.35:
        return rng.choice(SCALARS) if rng.random() < 0.9 else rng.choice(ODD)
    if pool and roll < 0.42:
        return rng.choice(pool)  # a container met twice
    size = rng.randrange(0, 5)
    kind = rng.random()
    if kind < 0.4:
        keys = [rng.choice(("a", "b", "c", "k" + str(rng.randrange(9)), "", chr(0x416)))
                if rng.random() < 0.92 else rng.choice((1, 1.5, True, None, (1,), Text("a"), math.nan, 10**5000))
                for _ in range(size)]
        made = {}
        for key in keys:
            made[key] = random_value(rng, depth - 1, pool)
        if rng.random() < 0.08:
            made = CountingDict(made)
    else:
        made = [random_value(rng, depth - 1, pool) for _ in range(size)]
        pick = rng.random()
        made = tuple(made) if pick < 0.3 else Seq(made) if pick < 0.36 else Pair(made) if pick < 0.4 else made
    if isinstance(made, (list, dict)) and rng.random() < 0.03:
        if isinstance(made, list):
            made.append(made)  # holds itself
        else:
            made["self"] = made
    pool.append(made)
    return made


class ParityTests(unittest.TestCase):
    def same(self, value):
        CALLS.clear()
        want = outcome(reference_as_json, value)
        before = CALLS["items"]
        got = outcome(hc._as_json, value)
        self.assertEqual(got, want)
        self.assertEqual(CALLS["items"] - before, before)  # the value's own items() runs as often as before

    def test_random_values(self):
        rng = random.Random(0xA5)
        for case in range(6000):
            value = random_value(rng, rng.randrange(0, 6), [])
            with self.subTest(case=case):
                self.same(value)

    def test_scalars_and_odd_values_alone_and_inside_containers(self):
        for item in SCALARS + ODD:
            for value in (item, [item], (item,), {"k": item}, [{"k": [item]}]):
                with self.subTest(value=repr(value)[:60]):
                    self.same(value)

    def test_keys_that_are_not_exact_text(self):
        for key in (1, -0.0, 1.5, True, False, None, (1, 2), Text("k"), Whole(3), Real(0.5), math.nan, math.inf,
                    10**5000, b"k", SURROGATE, LoudKey("k")):
            for value in ({key: 1}, {"a": 1, key: 2}, [{key: [1]}]):
                with self.subTest(key=type(key).__name__), armed():
                    self.same(value)
        self.same({1: "a", "1": "b", True: "c", "true": "d"})  # keys that collide once written as text

    def test_subclasses_at_every_position(self):
        for odd in (Text("x"), Whole(1), Real(1.0), Seq([1]), Pair((1,)), CountingDict(a=1), BoomDict(a=1)):
            for value in (odd, [odd], {"k": odd}, [1, "a", {"k": [odd, 2]}], nested(30, lambda inner: [inner, odd])):
                with self.subTest(odd=type(odd).__name__):
                    self.same(value)

    def test_values_that_hold_themselves(self):
        loop = []
        loop.append(loop)
        mapping = {}
        mapping["self"] = mapping
        through = {"a": []}
        through["a"].append((through,))
        for value in (loop, mapping, through, [1, loop], {"k": mapping}):
            with self.subTest(value=type(value).__name__):
                self.same(value)
                self.assertEqual(hc._as_json(value), (hc._HOLDS_ITSELF, b""))

    def test_depth_on_both_sides_of_the_fast_copys_limit_and_far_past_it(self):
        for depth in (hc._EXACT_DEPTH - 1, hc._EXACT_DEPTH, hc._EXACT_DEPTH + 1, 990, 5000):
            for make in (lambda inner: [inner], lambda inner: {"k": inner}, lambda inner: (inner,)):
                with self.subTest(depth=depth):
                    self.same(nested(depth, make))

    def test_a_deep_caller_stack_falls_back_and_gets_the_same_answer(self):
        value = nested(200, lambda inner: [inner, {"k": inner}][:1])

        def deep(level):
            return hc._as_json(value) if level == 0 else deep(level - 1)

        limit = sys.getrecursionlimit()
        want = reference_as_json(value)
        self.assertEqual(deep(max(0, limit - 250)), want)

    def test_shared_containers_write_the_same_bytes(self):
        shared = [1, {"a": "b"}]
        value = {"x": shared, "y": [shared, shared], "z": (shared,)}
        self.same(value)
        self.assertEqual(json.loads(hc._as_json(value)[1]), {"x": [1, {"a": "b"}], "y": [[1, {"a": "b"}]] * 2,
                                                            "z": [[1, {"a": "b"}]]})


class ExactCopyTests(unittest.TestCase):
    def test_scalars_are_kept_and_containers_are_new_plain_ones(self):
        for item in SCALARS:
            self.assertIs(hc._exact_copy(item), item)
        value = {"a": [1, (2, "b")], "c": {"d": None}}
        copy = hc._exact_copy(value)
        self.assertEqual(copy, {"a": [1, [2, "b"]], "c": {"d": None}})
        self.assertEqual(copy, hc._plain_copy(value)[1])
        self.assertIsNot(copy, value)
        self.assertIsNot(copy["a"], value["a"])
        self.assertIs(type(copy["a"][1]), list)
        self.assertEqual(list(copy), ["a", "c"])

    def test_anything_else_is_left_to_the_full_copy_before_any_code_of_it_runs(self):
        for value in ODD + (Seq(), Pair(), CountingDict(), {1: 1}, {LoudKey("k"): 1}, [Quiet()], {"k": Quiet},
                            nested(hc._EXACT_DEPTH + 1, lambda inner: [inner])):
            with self.subTest(value=type(value).__name__):
                CALLS.clear()
                with self.assertRaises(hc._NotExact), armed():
                    hc._exact_copy(value)
                self.assertEqual(CALLS["items"], 0)

    def test_the_answer_of_a_call_is_byte_identical(self):
        rng = random.Random(0xCA11)
        for case in range(3000):
            value = random_value(rng, rng.randrange(0, 5), [])
            message = {"type": "call", "id": 7, "name": "registry", "args": {}}
            handlers = {"registry": lambda value=value: value}
            with self.subTest(case=case):
                got = hc.answer_call(message, handlers)
                with mock.patch.object(hc, "_as_json", reference_as_json):
                    want = hc.answer_call(message, handlers)
                self.assertEqual(hc.encode(got), hc.encode(want))


class CutProofTests(unittest.TestCase):
    def test_an_exact_value_never_reaches_the_full_copy(self):
        with mock.patch.object(hc, "_plain_copy", wraps=hc._plain_copy) as full:
            self.assertEqual(hc._as_json({"a": [1, "x", None, 2.5, True, ("t",)]}),
                             (None, b'{"a":[1,"x",null,2.5,true,["t"]]}'))
            self.assertEqual(full.call_count, 0)
            hc._as_json({"a": [CountingDict(b=1)]})
            self.assertEqual(full.call_count, 1)

    def test_heavily_shared_dag_before_unsupported_value_does_not_expand_exponentially(self):
        shared: list = []
        for _ in range(18):
            shared = [shared, shared]
        value = [shared, object()]
        with mock.patch.object(hc, "_exact_copy", wraps=hc._exact_copy) as spy:
            with self.assertRaises(hc._NotExact):
                hc._exact_copy(value)
        # 19 distinct list nodes + 1 root + 18 memoized second references + 1 object() = 39 calls (vs 524,289 unmemoized).
        self.assertLessEqual(spy.call_count, 64)
        self.assertEqual(hc._as_json(value), ("object", b""))
        message = {"type": "call", "id": 9, "name": "registry", "args": {}}
        got = hc.answer_call(message, {"registry": lambda: value})
        self.assertEqual(got["type"], "refusal")
        self.assertEqual(got["code"], "call_failed")
        with mock.patch.object(hc, "_as_json", reference_as_json):
            want = hc.answer_call(message, {"registry": lambda: value})
        self.assertEqual(hc.encode(got), hc.encode(want))

    def test_heavily_shared_dict_dag_and_cycle_short_circuit_without_expansion(self):
        shared: dict = {}
        for _ in range(18):
            shared = {"l": shared, "r": shared}
        value = {"dag": shared, "bad": object()}
        with mock.patch.object(hc, "_exact_copy", wraps=hc._exact_copy) as spy:
            with self.assertRaises(hc._NotExact):
                hc._exact_copy(value)
        self.assertLessEqual(spy.call_count, 64)
        self.assertEqual(hc._as_json(value), ("object", b""))

        cyclic: list = []
        cyclic.append(cyclic)
        with mock.patch.object(hc, "_exact_copy", wraps=hc._exact_copy) as spy:
            with self.assertRaises(hc._NotExact):
                hc._exact_copy(cyclic)
        self.assertLessEqual(spy.call_count, 4)
        self.assertEqual(hc._as_json(cyclic), reference_as_json(cyclic))


@unittest.skipUnless(os.environ.get("RECURSION_BENCH") == "1", "set RECURSION_BENCH=1 to time both paths")
class BenchmarkTests(unittest.TestCase):
    def best(self, fn, repeat=7):
        times = []
        for _ in range(repeat):
            start = time.perf_counter()
            fn()
            times.append(time.perf_counter() - start)
        return min(times)

    def test_print_the_speedups(self):
        records = [{"id": i, "name": "item-" + str(i), "tags": ["a", "b"], "score": i / 7, "ok": i % 2 == 0,
                    "meta": None} for i in range(600)]
        size = len(hc._as_json(records)[1])
        fast = self.best(lambda: hc._as_json(records))
        slow = self.best(lambda: reference_as_json(records))
        message = {"type": "call", "id": 7, "name": "registry", "args": {}}
        handlers = {"registry": lambda: records}
        call_fast = self.best(lambda: hc.answer_call(message, handlers))
        with mock.patch.object(hc, "_as_json", reference_as_json):
            call_slow = self.best(lambda: hc.answer_call(message, handlers))
        print(f"\n_as_json {size} B records: {slow / fast:.2f}x; answer_call: {call_slow / call_fast:.2f}x", end="")
        self.assertGreater(slow / fast, 1.2)


if __name__ == "__main__":
    unittest.main()
