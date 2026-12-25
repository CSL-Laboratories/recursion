"""Independent numerical and admission contracts for the sequential scorecard."""
from __future__ import annotations

import ast
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import hashlib
import json
import math
from pathlib import Path
import random
import statistics
import tempfile
import time
import unittest
from unittest import mock

from eval.scorecard import sequential_savi as s


def _direct_half(t, n, g):
    """Integrate the noncentral likelihood against a positive half-normal.

    The conditional radial variable has the chi(n) density under the null.
    Sum on a uniform radial mesh and use Romberg extrapolation over effects.
    This uses neither Hermite nodes nor beta functions.
    """
    radius = [i / 20 for i in range(1, 401)]
    normalizer = 2 ** (n / 2 - 1) * math.gamma(n / 2)
    density = [(y, y ** (n - 1) * math.exp(-y * y / 2) / (20 * normalizer)) for y in radius]
    slope = math.sqrt(n * g) * t / math.sqrt(n - 1 + t * t)

    def integrand(x):
        a, b = slope * x, -(1 + n * g) * x * x / 2
        return math.sqrt(2 / math.pi) * math.fsum(w * math.exp(a * y + b) for y, w in density)

    width = 12.0
    prev = [(integrand(0) + integrand(width)) * width / 2]
    for k in range(1, 13):
        width /= 2
        row = [prev[0] / 2 + width * math.fsum(integrand(i * width) for i in range(1, 2 ** k, 2))]
        for j in range(k):
            row.append(row[j] + (row[j] - prev[j]) / (4 ** (j + 1) - 1))
        prev = row
    return prev[-1]


def _radial_half(t, n, g):
    """Integrate the half-normal effect analytically, then the chi density numerically.

    Completing the square in the effect gives a normal tail at each
    radius. Integrating that tail at the original radii independently
    checks both the sign and the overall likelihood scale.
    """
    precision = 1 + n * g
    slope = t * math.sqrt(n * g / ((n - 1 + t * t) * precision))
    decay = (1 - slope * slope) / 2
    normalization = math.sqrt(precision) * 2 ** (n / 2 - 1) * math.gamma(n / 2)

    def density(r):
        tail = math.erfc(-slope * r / math.sqrt(2))
        return r ** (n - 1) * math.exp(-decay * r * r) * tail / normalization

    width = (math.sqrt(n) + 12) / math.sqrt(2 * decay)
    previous = [width * (density(0) + density(width)) / 2]
    for k in range(1, 12):
        width *= 0.5
        new = math.fsum(density(i * width) for i in range(1, 2 ** k, 2))
        row = [previous[0] / 2 + width * new]
        for j in range(k):
            row.append(row[j] + (row[j] - previous[j]) / (4 ** (j + 1) - 1))
        previous = row
    return previous[-1]


class SequentialTests(unittest.TestCase):
    def test_truncated_msprt_ast_and_runtime_trap(self):
        """AT-W30C-05. Registry, live scan, and all syntactic positions."""
        self.assertEqual(set(s.ESTIMATOR_REGISTRY),
                         {"safe_t_test", "ertc_paired", "ertc_unpaired", "e_process_mixture"})
        for name in ("Truncated mSPRT", "truncated_msprt", "msprt_truncated", "tmsprt",
                     "2509.07892", "arXiv:2509.07892", "T-m_SpRt"):
            with self.subTest(name=name), self.assertRaises(s.BannedEstimatorError) as caught:
                s.register(name, object())
            self.assertEqual(caught.exception.code, "E_SAVI_BANNED_ESTIMATOR")
            self.assertNotIn(name, s.ESTIMATOR_REGISTRY)
            with self.assertRaises(s.BannedEstimatorError):
                s.assert_no_banned_estimators({name: None}, roots=())
        s.assert_no_banned_estimators()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "sequential_savi.py"
            for bad in ("def tmsprt(): pass", "async def msprt_truncated(): pass",
                        "class TruncatedMSPRT: pass", "obj.TMSPRT", "x = 'arXiv:2509.07892'",
                        "import abc as tmsprt", "call(truncated_msprt=1)", "tmsprt = 0",
                        "BANNED_ESTIMATORS = {'tmsprt'}", '"""Truncated mSPRT"""'):
                path.write_text("\n" + bad, encoding="ascii", newline="\n")
                with self.subTest(bad=bad), self.assertRaisesRegex(s.BannedEstimatorError, "sequential_savi.py:2:"):
                    s.assert_no_banned_estimators(roots=(root,))
            path.rename(root / "test_example.py")
            s.assert_no_banned_estimators(roots=(root,))
        with mock.patch.object(Path, "read_bytes", return_value=b'"clean"\n'):
            with self.assertRaises(s.BannedEstimatorError):
                s.assert_no_banned_estimators(roots=(Path(s.__file__),))

    def test_banned_bytes_and_mixed_case_literals(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "estimators.py"
            for literal in (b"tmsprt", b"2509.07892", b"Truncated mSPRT", b"\xffT-m_SpRt",
                            b"arXiv:2509 07892", b"Truncated\xa0mSPRT"):
                with self.subTest(literal=literal):
                    path.write_bytes(b"x = " + repr(literal).encode("ascii") + b"\n")
                    with self.assertRaisesRegex(s.BannedEstimatorError, "estimators.py:1:"):
                        s.assert_no_banned_estimators(roots=(path,))
            path.write_bytes(b"x = b'allowed'\n")
            s.assert_no_banned_estimators(roots=(path,))

    def test_concurrent_registration_and_immutable_quadrature(self):
        def register_one(index):
            name = f"local_{index}"
            s.register(name, s.combine_e_processes)
            s.assert_no_banned_estimators(roots=())
            return name, s.gauss_hermite_256()

        with mock.patch.object(s, "ESTIMATOR_REGISTRY", {}), mock.patch.object(s, "_gh", None):
            with ThreadPoolExecutor(max_workers=8) as pool:
                outputs = list(pool.map(register_one, range(96)))
            self.assertEqual(set(s.ESTIMATOR_REGISTRY), {name for name, _ in outputs})
            for name, pair in outputs:
                self.assertIs(s.ESTIMATOR_REGISTRY[name], s.combine_e_processes)
                self.assertEqual(pair, outputs[0][1])
                self.assertTrue(all(isinstance(part, tuple) for part in pair))

    def test_peeking_fixed_n_refused(self):
        """AT-W30C-06."""
        for procedure in ("fixed_n_ttest", "student_t_pvalue", "fixed_horizon", "unknown"):
            with self.assertRaisesRegex(s.SaviError, s.E_SAVI_NON_ANYTIME_VALID):
                s.require_anytime_valid(procedure)
        for procedure in (*s.ESTIMATOR_REGISTRY, "ertc", "betting_cs", "e_process"):
            s.require_anytime_valid(procedure)

    def test_eprocess_type1_control(self):
        """AT-W30C-07. Each uniform byte supplies two independent Bernoulli(1/2) bits."""
        rng = random.Random(238)
        lookup = bytes([0, 1, 255, 0] * 64)
        started = time.perf_counter()
        crossings = 0
        for _ in range(10_000):
            diffs = memoryview(rng.randbytes(2_000).translate(lookup)).cast("b")
            crossings += s.ErtcMonitor(alpha_roll=0.05).consume_diffs(diffs)
        elapsed = time.perf_counter() - started
        self.assertLessEqual(crossings / 10_000, 0.0565)
        self.assertGreater(crossings, 0)
        self.assertLess(elapsed, 45.0)
        for delta in (0.0, 0.05):
            for stop in (True, False):
                slow, fast = (s.ErtcMonitor(delta_0=delta) for _ in range(2))
                stream = [1, 0, 1, -1, 1] * 60
                for d in stream:
                    slow.update(int(d == 1), int(d == -1))
                    if stop and slow.crossed:
                        break
                self.assertEqual(fast.consume_diffs(stream, stop_on_cross=stop), slow.crossed)
                self.assertEqual(fast.n, slow.n)
                self.assertEqual(fast.sum_d, slow.sum_d)
                self.assertAlmostEqual(fast.e_value, slow.e_value, delta=1e-12)
                self.assertAlmostEqual(fast.log_e, slow.log_e, delta=1e-12)

    def test_chunked_monitor_matches_individual_updates(self):
        rng = random.Random(8657)
        for delta in (0.0, 0.01):
            for cap in (0.3, 0.5, 0.8, 0.9):
                for stop in (True, False):
                    slow, fast = (s.ErtcMonitor(delta_0=delta, c=cap) for _ in range(2))
                    for count in (1, 2, 0, 10, 47, 300):
                        stream = rng.choices((-1, 0, 1), weights=(2, 3, 4), k=count)
                        for d in stream:
                            if stop and slow.crossed:
                                break
                            slow.update(int(d == 1), int(d == -1))
                        fast.consume_diffs(stream, stop_on_cross=stop)
                        self.assertEqual((fast.n, fast.sum_d), (slow.n, slow.sum_d))
                        self.assertEqual(fast.decision, slow.decision)
                        self.assertTrue(math.isclose(fast.e_value, slow.e_value, rel_tol=1e-12))
                        self.assertAlmostEqual(fast.log_e, slow.log_e, delta=1e-12)

    def test_ertc_power_and_unpaired_and_mixture(self):
        monitor = s.ErtcMonitor()
        self.assertEqual(monitor.update(1, 0), 1)
        self.assertEqual(monitor.update(1, 0), 1.5)
        self.assertTrue(monitor.consume_diffs([1] * 50))
        self.assertEqual(monitor.decision, "ROLLBACK")
        self.assertEqual(monitor.n, 9)
        monitor.consume_diffs([1] * 3000, stop_on_cross=False)
        self.assertTrue(math.isfinite(monitor.log_e) and math.isfinite(monitor.e_value))
        near = s.ErtcMonitor(delta_0=1 - 1e-14)
        self.assertFalse(near.consume_diffs([1] * 300))
        self.assertTrue(math.isfinite(near.e_value))
        fallback = s.ErtcMonitor(mode="unpaired", p_0=0.1)
        self.assertEqual(fallback.decision, "CONTINUE")
        for _ in range(20):
            fallback.update_unpaired(1)
        self.assertEqual(fallback.decision, "ROLLBACK")
        self.assertEqual(s.combine_e_processes([0, 0.5, 1, 2.5]), 1)
        for bad in ([], [-1], [math.inf], [math.nan]):
            with self.assertRaisesRegex(s.SaviError, s.E_SAVI_INVALID_INPUT):
                s.combine_e_processes(bad)
        for call in (lambda: s.ErtcMonitor(mode="unpaired"), lambda: monitor.update(0, -1),
                     lambda: fallback.update_unpaired(2), lambda: monitor.consume_diffs([2]),
                     lambda: s.ErtcMonitor().consume_diffs([2])):
            with self.assertRaises(s.SaviError):
                call()

    def test_safe_t_closed_form_vs_quadrature_256(self):
        nodes, weights = s.gauss_hermite_256()
        self.assertEqual((len(nodes), len(weights)), (256, 256))
        self.assertIs(nodes, s.gauss_hermite_256()[0])
        self.assertTrue(all(w > 0 for w in weights))
        self.assertAlmostEqual(sum(weights), math.sqrt(math.pi), delta=1e-15)
        self.assertAlmostEqual(math.fsum(w * x * x for x, w in zip(nodes, weights)), math.sqrt(math.pi) / 2,
                               delta=1e-14)
        for n, g, t in ((10, 1, 0), (10, 0.5, 1.25), (11, 1, -2.1), (20, 1, 2.5), (20, 0.25, -3.0)):
            with self.subTest(n=n, g=g, t=t):
                closed = s.safe_t_two_sided_closed(t, n, g)
                ratio = (1 + t * t / (n - 1)) / (1 + t * t / ((n - 1) * (1 + n * g)))
                self.assertAlmostEqual(closed, ratio ** (n / 2) / math.sqrt(1 + n * g), delta=1e-12)
                self.assertAlmostEqual(s.safe_t_two_sided_quadrature(t, n, g), closed, delta=1e-12)
                minus, plus = s.safe_t_one_sided_pair(t, n, g)
                self.assertAlmostEqual((minus + plus) / 2, closed, delta=1e-14)
                self.assertAlmostEqual(plus, _direct_half(t, n, g), delta=1e-11)
                self.assertAlmostEqual(minus, _direct_half(-t, n, g), delta=1e-11)

    def test_wide_quadrature_and_independent_one_sided_integrals(self):
        for n in (2, 10, 11, 20, 50):
            for g in (0.01, 0.25, 1.0, 4.0):
                for t in (-6.0, -1.25, -1e-8, 0.0, 0.3, 2.5, 5.0):
                    with self.subTest(n=n, g=g, t=t):
                        closed = s.safe_t_two_sided_closed(t, n, g)
                        quad = s.safe_t_two_sided_quadrature(t, n, g)
                        self.assertTrue(math.isclose(closed, quad, rel_tol=1e-12), (closed, quad))
                        minus, plus = s.safe_t_one_sided_pair(t, n, g)
                        self.assertTrue(math.isclose((minus + plus) / 2, closed, rel_tol=1e-13))
                        for actual, signed_t in ((minus, -t), (plus, t)):
                            direct = _radial_half(signed_t, n, g)
                            self.assertTrue(math.isclose(actual, direct, rel_tol=2e-10), (actual, direct))
                        self.assertEqual((plus, minus), s.safe_t_one_sided_pair(-t, n, g))

    def test_safe_t_limits_and_invalid_parameters(self):
        for t in (0.0, 1e-300, 1e300, math.inf):
            for n in (2, 20, 1000):
                low, high = s.safe_t_one_sided_pair(t, n)
                self.assertTrue(0 <= low <= high < math.inf)
                self.assertEqual((high, low), s.safe_t_one_sided_pair(-t, n))
                self.assertEqual(s.safe_t_two_sided_closed(t, n), s.safe_t_two_sided_closed(-t, n))
        for args in ((0, True, 1), (0, 1, 1), (1, 10.0, 1), (math.nan, 10, 1), (0, 10, 0),
                     (1, 10, -1), (1, 10, math.nan), (0, 10, math.inf)):
            for fn in (s.safe_t_two_sided_closed, s.safe_t_two_sided_quadrature, s.safe_t_one_sided_pair):
                with self.subTest(fn=fn, args=args), self.assertRaisesRegex(s.SaviError, s.E_SAVI_INVALID_INPUT):
                    fn(*args)

    def test_hodges_lehmann_extreme_exponents_and_ties(self):
        values = [10.0 ** (400 * i / 999 - 200) for i in range(1000)] * 2
        random.Random(8662).shuffle(values)
        expected = statistics.median((x + y) / 2 for i, x in enumerate(values) for y in values[i:])
        started = time.perf_counter()
        result = s.hodges_lehmann(values)
        elapsed = time.perf_counter() - started
        self.assertEqual(result, expected)
        self.assertLess(elapsed, 0.5)

    def test_rank_selection_matches_exact_middle_pair_across_cutover(self):
        rng = random.Random(8638)
        largest = float.fromhex("0x1.fffffffffffffp+1023")
        for extreme in (-largest, largest, -5e-324, 5e-324):
            for n in (2, 257, 2000):
                self.assertEqual(s.hodges_lehmann([extreme] * n), extreme)
        for n in (255, 256, 257, 258, 259, 260, 517):
            for values in ([4.0] * n, rng.choices([-2, -1, 0, 1, 2], k=n),
                           [rng.uniform(-1, 1) for _ in range(n)],
                           [math.ldexp(rng.uniform(-1, 1), rng.randint(-996, 996)) for _ in range(n)]):
                with self.subTest(n=n):
                    expected = statistics.median((x + y) / 2 for i, x in enumerate(values) for y in values[i:])
                    self.assertEqual(s.hodges_lehmann(values), expected)
        for invalid in ([], [1, math.nan], [math.inf], [-math.inf, 1]):
            with self.assertRaises(s.SaviError):
                s.hodges_lehmann(invalid)

    def test_zero_baseline_never_invents_lift(self):
        zeros = [0.0] * 20
        larger = s.safe_t_test(zeros, [0.1, 0.2] * 10)
        self.assertGreater(larger.e_plus, 20)
        self.assertIsNone(larger.hl_rel)
        self.assertEqual(larger.verdict, "NO_DECISION")
        overflow = s.safe_t_test([5e-324] * 20, [1e300 + i for i in range(20)])
        self.assertIsNone(overflow.hl_rel)
        self.assertEqual(overflow.verdict, "NO_DECISION")
        self.assertEqual(s.safe_t_test(zeros, zeros).hl_rel, 0.0)
        smaller = s.safe_t_test(zeros, [-0.1, -0.2] * 10)
        self.assertIsNone(smaller.hl_rel)
        self.assertEqual(smaller.verdict, "REGRESSION")

    def test_hodges_lehmann_and_mde_and_verdicts(self):
        rng = random.Random(23)
        for diffs in ([1], [1, 2, 3, 3], [rng.random() - 0.5 for _ in range(301)], [0, -1, 1] * 100):
            brute = statistics.median((x + y) / 2 for i, x in enumerate(diffs) for y in diffs[i:])
            self.assertEqual(s.hodges_lehmann(diffs), brute)
        self.assertTrue(math.isinf(s.delta_mde(2)))
        previous = math.inf
        for n in (5, 8, 10, 15, 20, 30, 100, 1000):
            effect = s.delta_mde(n)
            self.assertLess(effect, previous)
            self.assertAlmostEqual(s.safe_t_two_sided_closed(effect * math.sqrt(n), n), 20, delta=1e-12)
            previous = effect
        base = [10.0] * 20
        self.assertEqual(s.safe_t_test(base, [9, 8] * 10).verdict, "REGRESSION")
        self.assertEqual(s.safe_t_test(base, [11, 12] * 10).verdict, "IMPROVEMENT")
        small = s.safe_t_test(base, [10.9, 11.1] * 10)
        self.assertGreater(small.e_plus, 20)
        self.assertLess(small.hl_rel, 0.15)
        self.assertEqual(small.verdict, "NO_DECISION")
        noise = s.safe_t_test(base, [9, 11] * 10)
        self.assertEqual(noise.verdict, "NO_DECISION")
        self.assertEqual(noise.banner, "NOISE: observed shift below MDE at n=20")
        self.assertEqual(s.safe_t_test(base, base).t, 0)

    def test_promotion_gates_p1_p2_p3_and_decision_record(self):
        self.assertTrue(s.evaluate_p1(1000, 19.99, False, "VERIFIED").passed)
        for args in ((999, 0, False), (1000, 20, False), (1000, 0, True)):
            self.assertFalse(s.evaluate_p1(*args).passed)
        refused = s.evaluate_p1(1000, 0, False, "UNVERIFIED")
        self.assertFalse(refused.passed)
        self.assertIn(s.E_SAVI_LEDGER_UNVERIFIED, refused.reasons)
        zeros = [0] * 300
        self.assertIn(s.E_SAVI_UNCONFIGURED, s.evaluate_p2(zeros, zeros, p_base=0).reasons)
        self.assertFalse(s.evaluate_p2(zeros[1:], zeros[1:], p_base=0, margin_safety=0.05).passed)
        passed = s.evaluate_p2(zeros, zeros, p_base=0, margin_safety=0.05)
        self.assertTrue(passed.passed)
        self.assertAlmostEqual((1 + 0.5 * passed.u_t / (1 - passed.u_t)) ** 300, 100, places=10)
        self.assertFalse(s.evaluate_p2(zeros, zeros, p_base=0, margin_safety=0.01).passed)
        self.assertFalse(s.evaluate_p2([1] * 20 + zeros, [0] * 320, p_base=0.9, margin_safety=0.1).passed)
        verifiers = [s.VerifierRecord("good", 0.05), s.VerifierRecord("low", 0.049)]
        self.assertEqual(s.filter_verifiers_p3(verifiers), (("good",), ("low",)))
        pair = s.PromotionPair("good", 1, 1, 0, 0)
        bad = replace(pair, verifier_id="low", score_b=-1, cand_viol=1)
        for n in (299, 999, 1000):
            result = s.evaluate_promotion_gates(verifiers, [bad] * 1000 + [pair] * n, p_base=0, margin_safety=0.05)
            self.assertEqual(result.p1.passed, n >= 1000)
            self.assertEqual(result.p2.passed, n >= 300)
            self.assertEqual(result.passed, n >= 1000)

    def test_decision_records_round_trip_exactly(self):
        strings = []
        for value in (3e-13, 1e-20, 1.2345678901234568, 0.0, -0.0, 1e30, 2.5, 5e-324,
                      float.fromhex("0x1.fffffffffffffp+1023")):
            with self.subTest(value=value):
                record = s.serialize_decision_record("P2", "PASS", value)
                number = json.loads(record)["e_value_str"]
                strings.append(number)
                self.assertTrue(record.isascii())
                self.assertEqual(float(number), value)
                self.assertEqual(number, repr(0.0 if value == 0 else value))
                self.assertEqual(record, '{"e_value_str":"' + number + '","gate":"P2",'
                                 '"schema":"csl.savi-decision/v1","verdict":"PASS"}')
        self.assertNotEqual(strings[0], strings[1])
        self.assertEqual(strings[3:5], ["0.0", "0.0"])

    def test_closed_decision_vocabulary(self):
        for verdict in ("PASS", "FAIL", "CONTINUE", "ROLLBACK", "REGRESSION", "IMPROVEMENT",
                        "NO_DECISION", "ADMIT", "QUARANTINE"):
            record = s.serialize_decision_record("SAFE_T", verdict, 1)
            self.assertEqual(json.loads(record)["verdict"], verdict)
        for bad in ("", "pass", "PASS\n", "unknown", "FAIL: reason", "\u00e9", 1, [], None):
            with self.assertRaisesRegex(s.SaviError, s.E_SAVI_INVALID_INPUT):
                s.serialize_decision_record("P1", bad, 1.0)
            with self.assertRaisesRegex(s.SaviError, s.E_SAVI_INVALID_INPUT):
                s.serialize_decision_record(bad, "PASS", 1.0)
        for bad_value in (math.inf, math.nan, -1, True, "0", None):
            with self.assertRaises(s.SaviError):
                s.serialize_decision_record("P1", "PASS", bad_value)

    def test_frozen_modules_untouched(self):
        """AT-W30C-09. Only stdlib imports, no evaluation internals or data access."""
        text = Path(s.__file__).read_text(encoding="ascii")
        allowed = set("__future__ ast dataclasses enum json math pathlib re typing".split())
        self.assertNotIn("sys.modules", text)
        self.assertNotIn("_thread", text)
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.Import):
                self.assertLessEqual({part.name for part in node.names}, allowed)
            if isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                self.assertIn(node.module, allowed)
        for denied in ("open" + "_suite", "_load" + "_held" + "_out"):
            self.assertNotIn(denied, text)
        folder = Path(__file__).resolve().parents[1]
        hashes = {}
        for line in (folder / "FROZEN.sha256").read_text(encoding="ascii").splitlines():
            if line and not line.startswith("#"):
                digest, name = line.split()
                hashes[name] = digest
                self.assertEqual(hashlib.sha256((folder / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(set(hashes), {"PROTOCOL.md", "analyze.py", "passk.py"})


if __name__ == "__main__":
    unittest.main()
