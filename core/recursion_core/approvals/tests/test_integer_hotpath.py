"""Integer fast path matches the former Decimal reader and keeps every numeric refusal."""
import concurrent.futures
import decimal
import json
import random
import threading
import unittest

from recursion_core.approvals import effects


class IntegerHotpathTests(unittest.TestCase):
    def outcome(self, reader, text):
        try:
            value = reader(text)
        except effects.EffectRefused as error:
            return ("refused", error.code)
        return ("value", type(value), repr(value))

    def test_integer_boundaries_and_random_values_match_decimal(self):
        limit = effects.MAX_INT
        rng = random.Random(4801)
        tokens = [str(i) for i in range(-20, 21)] + ["-0"]
        tokens += [str(sign * (limit + offset)) for sign in (-1, 1) for offset in range(-10, 11)]
        tokens += [str(rng.randrange(-10**20, 10**20)) for _ in range(2000)]
        tokens += ["9" * length for length in (17, 18, 4301, 10000)]
        tokens += ["-" + "9" * length for length in (17, 18, 4301, 10000)]
        for token in tokens:
            with self.subTest(token=token[:40]):
                self.assertEqual(self.outcome(effects.read_json_strict, token),
                                 self.outcome(effects._strict_number, token))

    def test_fraction_exponent_negative_zero_and_refusals_unchanged(self):
        for token in ("0.0", "-0.0", "1e0", "0.5", "1e-999", "1e999", "9007199254740991.1",
                      "9007199254740992.0", "-9007199254740992e0", "1.234567890123456789"):
            with self.subTest(token=token):
                self.assertEqual(self.outcome(effects.read_json_strict, token),
                                 self.outcome(effects._strict_number, token))
        for text, code in (("NaN", "not_a_number"), ("Infinity", "not_a_number"),
                           ("-Infinity", "not_a_number"), ('{"a":1,"a":2}', "duplicate_key"),
                           ('{"a":{"x":1,"x":2}}', "duplicate_key"),
                           ('"\\ud800"', "lone_surrogate"), ("01", "not_json"),
                           ("+1", "not_json"), ("\u0661", "not_json")):
            self.assertEqual(self.outcome(effects.read_json_strict, text), ("refused", code))

    def test_call_limits_and_exact_canonical_form(self):
        text = '{"a":-0,"b":9007199254740991,"c":-9007199254740991,"d":1.5,"e":2e0}'
        call = effects.read_call("Read", text, None)
        self.assertEqual(effects.text_of(call),
                         '{"cwd":null,"input":{"a":0,"b":9007199254740991,'
                         '"c":-9007199254740991,"d":1.5,"e":2},"tool":"Read"}')
        with self.assertRaises(effects.EffectRefused) as caught:
            effects.read_call("Read", '{"x":' + "9" * effects.CALL_MAX + '}', None)
        self.assertEqual(caught.exception.code, "too_large")
        with self.assertRaises(effects.EffectRefused) as caught:
            effects.read_json_strict("[" * 70 + "0" + "]" * 70)
        self.assertEqual(caught.exception.code, "too_deep")

    def test_concurrent_readers_keep_types_and_thread_local_decimal_contexts(self):
        barrier = threading.Barrier(8)
        text = json.dumps({"numbers": list(range(-128, 128))})
        expected = {"numbers": list(range(-128, 128))}

        def worker(number):
            with decimal.localcontext() as context:
                context.prec = number + 1
                barrier.wait(20)
                for _ in range(80):
                    got = effects.read_json_strict(text)
                    self.assertEqual(got, expected)
                    self.assertTrue(all(type(v) is int for v in got["numbers"]))
                    got["numbers"].clear()
                    self.assertEqual(self.outcome(effects.read_json_strict, "9007199254740992"),
                                     ("refused", "integer_out_of_range"))
                    self.assertEqual(context.prec, number + 1)
            return True

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(list(pool.map(worker, range(8))), [True] * 8)


if __name__ == "__main__":
    unittest.main()
