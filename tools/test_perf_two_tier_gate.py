"""Offline acceptance cases for the Wave 3B instruction, syscall and paired gates."""
import contextlib
import importlib.util
import io
import json
import math
from pathlib import Path
import statistics
import sys
import unittest
from unittest import mock

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import perf_two_tier_gate as gate
from eval.scorecard import sequential_savi as savi


ATTESTED = dict(cgroup_v2_cpuset="4", taskset_mask="10", governor="performance",
                smt_sibling_idle=True, interleaved_ab_ba=True, order_seed=705)
TRACE = """% time     seconds  usecs/call     calls    errors syscall
------ ----------- ----------- --------- --------- ----------------
 71.00    0.000071          17         4         2 openat
 20.00    0.000020          10         2           read
  9.00    0.000009           9         1           futex
------ ----------- ----------- --------- --------- ----------------
100.00    0.000100          14         7         2 total
"""


def sample_report(**overrides):
    return dict(dict(base_samples=[100] * 10, head_samples=[79, 81] * 5,
                     attestation=ATTESTED, aa_mde_rel=0.04), **overrides)


# Independent boundary cases, including both throughput units and all dispatch percentiles.
SLO_CASES = {
    "H1-a": (">=", 1_500_000.0, "frames/s", "E_PERF_RING_THROUGHPUT"),
    "H1-a.gbps": (">=", 6.0, "GB/s", "E_PERF_RING_THROUGHPUT"),
    "H1-b": (">=", 1_000_000.0, "frames/s", "E_PERF_RING_THROUGHPUT"),
    "H1-b.gbps": (">=", 4.0, "GB/s", "E_PERF_RING_THROUGHPUT"),
    "H2": ("<", 1.2, "us", "E_PERF_RING_RTT"),
    "H3-a": ("<=", 15.0, "us", "E_PERF_JCS"),
    "H3-a.speedup": (">=", 10.0, "x", "E_PERF_JCS"),
    "H3-b": ("<=", 5.0, "us", "E_PERF_JCS"),
    "H4": ("<=", 45.0, "us", "E_PERF_ED25519"),
    "H5": (">=", 7.5, "GB/s", "E_PERF_HASH"),
    "H5.crc32c": (">=", 20.0, "GB/s", "E_PERF_HASH"),
    "H6": ("<=", 0.02, "rel_regression", "E_PERF_LZ4"),
    "O1-a.linux.p50": ("<=", 1.0, "ms", "E_PERF_O1_DISPATCH"),
    "O1-a.linux.p95": ("<=", 3.0, "ms", "E_PERF_O1_DISPATCH"),
    "O1-a.linux.p99": ("<=", 5.0, "ms", "E_PERF_O1_DISPATCH"),
    "O1-a.windows.p50": ("<=", 1.5, "ms", "E_PERF_O1_DISPATCH"),
    "O1-a.windows.p95": ("<=", 4.0, "ms", "E_PERF_O1_DISPATCH"),
    "O1-a.windows.p99": ("<=", 6.0, "ms", "E_PERF_O1_DISPATCH"),
    "O1-b.linux.p50": ("<=", 0.5, "ms", "E_PERF_O1_DISPATCH"),
    "O1-b.linux.p95": ("<=", 1.5, "ms", "E_PERF_O1_DISPATCH"),
    "O1-b.linux.p99": ("<=", 2.5, "ms", "E_PERF_O1_DISPATCH"),
    "O1-b.windows.p50": ("<=", 0.8, "ms", "E_PERF_O1_DISPATCH"),
    "O1-b.windows.p95": ("<=", 2.0, "ms", "E_PERF_O1_DISPATCH"),
    "O1-b.windows.p99": ("<=", 3.0, "ms", "E_PERF_O1_DISPATCH"),
    "O2": ("<=", 10.0, "ms", "E_PERF_O2_EXT_LOAD"),
}


def valid_metrics():
    return {name: {"value": 1.19 if name == "H2" else bound, "unit": unit}
            for name, (_, bound, unit, _) in SLO_CASES.items()}


def t2_report(**overrides):
    return {**sample_report(), "metrics": valid_metrics(), **overrides}


def cli(args, *, report=None, files=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
            mock.patch.object(sys, "stdin", io.StringIO(json.dumps(report))), \
            mock.patch.object(Path, "read_text", autospec=True, side_effect=lambda p, **kw: files[str(p)]):
        rc = gate.main(args)
    return rc, json.loads(out.getvalue()) if out.getvalue() else err.getvalue()


class FirstTier(unittest.TestCase):
    def test_gungraun_over_two_percent_fails(self):
        """AT-W32A-06. Only slower existing benchmarks can breach the limit."""
        base = {"jcs": 1000, "lz4": 200}
        result = gate.evaluate_t1_gungraun(base, {"jcs": 1025, "lz4": 100})
        self.assertFalse(result["ok"])
        self.assertEqual(result["code"], "E_PERF_T1_INSTR_REGRESSION")
        self.assertEqual(result["regressions"], ["jcs"])
        self.assertEqual(result["deltas"]["jcs"], 0.025)
        for count in (1020, 1019, 1000, 900, 1):
            head = {"jcs": count, "lz4": 204, "jcs_verify_and_hash": 1200}
            result = gate.evaluate_t1_gungraun(base, head)
            self.assertTrue(result["ok"])
            self.assertEqual(result["exempt_new"], ["jcs_verify_and_hash"])
        self.assertTrue(gate.evaluate_t1_gungraun({}, base)["ok"])
        self.assertFalse(gate.evaluate_t1_gungraun(base, {"jcs": 990})["ok"])

    def test_gungraun_uses_new_total_instructions(self):
        def line(name, ir):
            metrics = {"Ir": {"values": {"old": 5, "new": ir}}, "Dr": {"values": {"new": 17}}}
            profile = {"tool": "Callgrind", "data": {"parts": [], "total": {"metrics": metrics}}}
            return json.dumps({"version": "7", "function_name": name, "profiles": [profile]})

        raw = line("hash", 101) + "\n" + line("verify", 215)
        self.assertEqual(gate.parse_gungraun(raw), {"hash": 101, "verify": 215})
        with self.assertRaises(ValueError):
            gate.parse_gungraun(raw + "\n" + raw)
        with self.assertRaises(ValueError):
            gate.parse_gungraun("")
        rc, result = cli(["gungraun", "--json-lines", "base", "head"],
                         files={"base": raw, "head": raw})
        self.assertEqual(rc, 0)
        self.assertEqual(result["deltas"], {"hash": 0, "verify": 0})

    def test_codspeed_counts_are_costs(self):
        for count, ok in ((500, True), (510, True), (511, False), (100, True)):
            result = gate.evaluate_t1_codspeed({"parse": 500}, {"parse": count})
            self.assertIs(result["ok"], ok)
            self.assertEqual(result["code"], None if ok else "E_PERF_T1_INSTR_REGRESSION")
        self.assertTrue(gate.evaluate_t1_codspeed({"p": 10}, {"p": 11}, max_regression=0.10)["ok"])

    def test_missing_or_invalid_counters_are_not_speedups(self):
        for bad in (0, -1, None, True, math.inf, math.nan):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                gate.evaluate_t1_gungraun({"x": 5}, {"x": bad})
        with self.assertRaises(ValueError):
            gate.evaluate_t1_codspeed({"x": 1}, {})

    def test_strace_syscall_delta_fails(self):
        """AT-W32A-11. Compare each hot count, including offsetting changes."""
        self.assertEqual(gate.HOT_SYSCALLS, {"read", "write", "openat", "close", "mmap",
                                           "munmap", "mprotect", "sendmsg", "recvmsg", "ioctl"})
        base = {"read": 3, "futex": 5}
        changed = {"read": 2, "ioctl": 1}
        ignored = {"read": 3, "clock_gettime": 8}
        for runs in ([changed], [changed, ignored], [changed, ignored, changed],
                     [changed, changed, ignored], [changed] * 3):
            result = gate.evaluate_t1_strace([base] * len(runs), runs)
            self.assertEqual(result["code"], "E_PERF_T1_SYSCALL_DELTA")
            self.assertEqual(result["deltas"][0], {"read": -1, "ioctl": 1})
        flake = gate.evaluate_t1_strace([base] * 3, [changed, ignored, base])
        self.assertTrue(flake["ok"])
        self.assertEqual((flake["k"], flake["changed"]), (3, 1))
        first = gate.evaluate_t1_strace([base] * 3, [ignored, changed, changed])
        self.assertTrue(first["ok"])
        self.assertEqual(first["k"], 1)
        for name in gate.HOT_SYSCALLS:
            self.assertFalse(gate.evaluate_t1_strace([{}], [{name: 1}])["ok"])

    def test_strace_parser_and_cli(self):
        self.assertEqual(gate.parse_strace_summary(TRACE), {"read": 2, "openat": 4, "futex": 1})
        files = {"base": TRACE, "head": TRACE.replace("2           read", "3           read")}
        rc, result = cli(["strace", "--base", "base", "--head", "head"], files=files)
        self.assertEqual(rc, 1)
        self.assertEqual(result["deltas"], [{"read": 1}])
        rc, _ = cli(["strace", "--base", "base", "base", "base", "--head", "head", "base", "base"],
                    files=files)
        self.assertEqual(rc, 0)
        for text in ("", TRACE + TRACE, "invalid row", TRACE.replace("4         2", "x         2")):
            with self.assertRaises(ValueError):
                gate.parse_strace_summary(text)
        for a, b in (([], []), ([{}], []), ([{}], [{"read": -1}])):
            with self.assertRaises(ValueError):
                gate.evaluate_t1_strace(a, b)

    def test_cli_exit_codes(self):
        files = {"a": '{"x":100}', "b": '{"x":103}', "c": "{"}
        for gate_name in ("codspeed", "gungraun"):
            for head, expected in (("a", 0), ("b", 1), ("c", 2)):
                rc, result = cli([gate_name, "a", head], files=files)
                self.assertEqual(rc, expected)
                if rc == 1:
                    self.assertEqual(result["code"], "E_PERF_T1_INSTR_REGRESSION")


class SecondTier(unittest.TestCase):
    def setUp(self):
        # Import ran the full tree scan. Recheck the live registry on each math fixture.
        check = savi.assert_no_banned_estimators
        self.guard = self.enterContext(mock.patch.object(savi, "assert_no_banned_estimators",
                                                        side_effect=lambda: check(roots=())))

    def test_banned_estimator_fails_closed(self):
        self.guard.side_effect = savi.BannedEstimatorError("test sentinel")
        with self.assertRaises(gate.PerfGateError) as exc:
            gate.evaluate_t2_samples([], [], attestation=None, aa_mde_rel=None)
        self.assertEqual(exc.exception.code, "E_SAVI_BANNED_ESTIMATOR")
        spec = importlib.util.spec_from_file_location("tools.guard_probe", gate.__file__)
        module = importlib.util.module_from_spec(spec)
        with self.assertRaisesRegex(RuntimeError, "E_SAVI_BANNED_ESTIMATOR"):
            spec.loader.exec_module(module)
        rc, result = cli(["t2", "-"], report=t2_report())
        self.assertEqual(rc, 1)
        self.assertEqual(result["code"], "E_SAVI_BANNED_ESTIMATOR")
        self.assertEqual(self.guard.call_count, 3)

    def test_unpinned_runner_refused(self):
        """AT-W32A-12. No statistics may survive a runner refusal."""
        self.assertTrue(gate.verify_runner_attestation(ATTESTED)["ok"])
        invalid = [None, {}, *({k: v for k, v in ATTESTED.items() if k != key} for key in ATTESTED)]
        for key, bad in (("cgroup_v2_cpuset", " "), ("taskset_mask", ""), ("governor", "powersave"),
                         ("smt_sibling_idle", False), ("smt_sibling_idle", 1),
                         ("interleaved_ab_ba", False), ("order_seed", True), ("order_seed", 1.0)):
            invalid.append({**ATTESTED, key: bad})
        for runner in invalid:
            with self.subTest(attestation=runner):
                result = gate.evaluate_t2_samples([], [], attestation=runner, aa_mde_rel=None)
                self.assertEqual(result["code"], "E_PERF_T2_UNPINNED_RUNNER")
                self.assertIs(result["results_discarded"], True)
                self.assertFalse(result["claim_recorded"])
                self.assertNotIn("hl_rel", result)
        self.assertEqual(self.guard.call_count, len(invalid))
        rc, result = cli(["t2", "-"], report={})
        self.assertEqual(rc, 1)
        self.assertTrue(result["results_discarded"])

    def assert_affinity_refused(self, cpuset, mask):
        runner = dict(ATTESTED, cgroup_v2_cpuset=cpuset, taskset_mask=mask)
        refused = dict(ok=False, code="E_PERF_T2_UNPINNED_RUNNER", results_discarded=True)
        self.assertEqual(gate.verify_runner_attestation(runner), refused)
        expected = dict(refused, claim_recorded=False)
        self.assertEqual(gate.evaluate_t2_samples(**sample_report(attestation=runner), require_claim=True),
                         expected)
        self.assertEqual(cli(["t2", "-", "--require-claim"], report=t2_report(attestation=runner)),
                         (1, expected))

    def test_taskset_must_be_wholly_inside_cpuset(self):
        for cpuset, mask in (("4", "1"), ("0-1", "0x6"), ("1,3", "10"), ("1", "1,00000002")):
            with self.subTest(cpuset=cpuset, mask=mask):
                self.assert_affinity_refused(cpuset, mask)

    def test_zero_or_malformed_taskset_refused(self):
        for mask in (None, 1, "", " ", "0", "0x0", "00000000,00000000", "xyz", "0x",
                     "1_0", "+1", "-1", "1 0", "0x 1", "\u0661", "1,2", "0x1,00000002",
                     ",00000001", "1,", "000000001,00000002", "1,000000002", "1, 00000002"):
            with self.subTest(mask=mask):
                self.assert_affinity_refused("0-63", mask)

    def test_malformed_cpuset_refused(self):
        for cpuset in (None, 0, "", " ", "3-1", "abc", "-1", "0,,1", "0-", "0-999999999",
                       "0 - 1", "0, 1", "0 ,1", "0,1-2-3", "0,65536", "0-4097", "0,1-65536"):
            with self.subTest(cpuset=cpuset):
                self.assert_affinity_refused(cpuset, "1")
        self.assert_affinity_refused("\u0664", "10")

    def test_matching_taskset_records_claim(self):
        for cpuset, mask in (("0", "1"), ("4", "10"), ("4", "0x10"), ("4", "0X10"),
                             ("0-3,6", "0x41"), ("1,32", "00000001,00000002"),
                             ("1,32", "1,00000002"), (" 0-3,6,8-9 ", "\tF\n")):
            with self.subTest(cpuset=cpuset, mask=mask):
                runner = dict(ATTESTED, cgroup_v2_cpuset=cpuset, taskset_mask=mask)
                self.assertEqual(gate.verify_runner_attestation(runner),
                                 dict(ok=True, code=None, results_discarded=False))
                rc, result = cli(["t2", "-", "--require-claim"], report=t2_report(attestation=runner))
                self.assertEqual(rc, 0)
                self.assertTrue(result["ok"])
                self.assertFalse(result["results_discarded"])
                self.assertTrue(result["claim_recorded"])

    def test_affinity_parser_boundaries(self):
        self.assertEqual(gate._parse_cpuset("0-3,6,8-9"), {0, 1, 2, 3, 6, 8, 9})
        self.assertEqual(gate._parse_cpuset("61439-65535"), set(range(61439, 65536)))
        self.assertIsNone(gate._parse_cpuset("61440-65536"))
        self.assertIsNone(gate._parse_cpuset("9" * 5000))
        self.assertEqual(gate._parse_taskset_cpus("1,00000002"), {1, 32})
        self.assertEqual(gate._parse_taskset_cpus("0x" + "8" + "0" * 16383), {65535})
        self.assertEqual(gate._parse_taskset_cpus("80000000" + ",00000000" * 2047), {65535})
        self.assertIsNone(gate._parse_taskset_cpus("0" * 16384 + "1"))
        self.assertIsNone(gate._parse_taskset_cpus("00000000," * 2048 + "00000001"))

    def test_mde_underpowered_no_claim_banner(self):
        """AT-W32A-07. A 24h A/A calibration can rule out any positive claim."""
        noisy = t2_report(aa_mde_rel=0.16)
        exhausted = t2_report(base_samples=[100] * 20, head_samples=[80, 120] * 10)
        for report in (noisy, exhausted):
            rc, result = cli(["t2", "-"], report=report)
            self.assertEqual(rc, 0)
            self.assertEqual(result["banner"], "UNDERPOWERED -- NO CLAIM")
            self.assertIs(result["claim_recorded"], False)
            rc, result = cli(["t2", "-", "--require-claim"], report=report)
            self.assertEqual(rc, 1)
            self.assertEqual(result["code"], "E_PERF_UNDERPOWERED_NO_CLAIM")
        weak = sample_report(head_samples=[98, 100] * 5)
        result = gate.evaluate_t2_samples(**weak)
        self.assertTrue(result["ok"])
        self.assertEqual(result["banner"], "NOISE: observed shift below MDE")
        self.assertEqual(gate.evaluate_t2_samples(**weak, require_claim=True)["code"],
                         "E_PERF_T2_EFFECT_TOO_SMALL")

    def test_regression_precedes_mde_and_claim_checks(self):
        for lower, pair in ((True, [119, 121]), (False, [79, 81])):
            result = gate.evaluate_t2_samples(**sample_report(head_samples=pair * 5, aa_mde_rel=0.22),
                                              lower_is_better=lower)
            self.assertEqual(result["code"], "E_PERF_T2_REGRESSION")
            self.assertGreaterEqual(result["e_minus"], 20)
            self.assertLess(result["cs_high"], 0)
            self.assertAlmostEqual(result["hl_rel"], -0.20)
            self.assertTrue(result["ertc_crossed"])
            self.assertFalse(result["claim_recorded"])

    def test_safe_t_improvement_and_inverted_endpoints(self):
        report = sample_report()
        result = gate.evaluate_t2_samples(**report, require_claim=True)
        self.assertTrue(result["claim_recorded"])
        self.assertFalse(result["ertc_crossed"])
        self.assertGreaterEqual(result["e_plus"], 20)
        self.assertTrue(result["cs_excludes_zero"])
        self.assertGreater(result["cs_low"], 0)
        self.assertAlmostEqual(result["hl_rel"], 0.20)
        diffs = [21, 19] * 5
        self.assertEqual(result["hl"], savi.hodges_lehmann(diffs))
        for endpoint in (result["cs_low"], result["cs_high"]):
            t = (statistics.mean(diffs) - endpoint) * math.sqrt(10) / statistics.stdev(diffs)
            self.assertAlmostEqual(savi.safe_t_two_sided_closed(t, 10), 20)
        threshold = sample_report(head_samples=[84, 86] * 5, aa_mde_rel=0.15)
        self.assertTrue(gate.evaluate_t2_samples(**threshold)["claim_recorded"])
        high = sample_report(head_samples=[119, 121] * 5, lower_is_better=False)
        self.assertTrue(gate.evaluate_t2_samples(**high)["claim_recorded"])

    def test_one_sided_evidence_needs_both_effect_and_cs(self):
        # Real samples with E+ above 20 but a two-sided e-value below 20.
        for pair, excludes in (([63, 97], False), ([89, 91], True)):
            report = sample_report(head_samples=pair * 5)
            result = gate.evaluate_t2_samples(**report)
            self.assertGreaterEqual(result["e_plus"], 20)
            self.assertEqual(result["cs_excludes_zero"], excludes)
            self.assertEqual(result["hl_rel"] < 0.15, excludes)
            self.assertFalse(result["claim_recorded"])
            self.assertTrue(result["ok"])
            self.assertEqual(gate.evaluate_t2_samples(**report, require_claim=True)["code"],
                             "E_PERF_T2_EFFECT_TOO_SMALL")
        early = gate.evaluate_t2_samples(**sample_report(head_samples=[63, 101] * 5))
        self.assertLess(early["e_plus"], 20)
        self.assertGreater(early["hl_rel"], 0.15)
        self.assertFalse(early["claim_recorded"])
        self.assertIsNone(early["banner"])

    def test_degenerate_samples_and_alpha(self):
        result = gate.evaluate_t2_samples(**sample_report(head_samples=[75] * 10))
        self.assertEqual((result["cs_low"], result["cs_high"]), (25, 25))
        self.assertTrue(result["claim_recorded"])
        tiny = sample_report(base_samples=[100, 100], head_samples=[75, 75])
        result = gate.evaluate_t2_samples(**tiny, min_k=2)
        self.assertEqual((result["cs_low"], result["cs_high"]), (-math.inf, math.inf))
        self.assertFalse(result["claim_recorded"])
        result = gate.evaluate_t2_samples(**sample_report(head_samples=[63, 97] * 5), alpha=0.1)
        self.assertTrue(result["claim_recorded"])

    def test_sample_and_mde_validation(self):
        for n in (0, 1, 9, 21):
            with self.assertRaises(ValueError):
                gate.evaluate_t2_samples(**sample_report(base_samples=[100] * n, head_samples=[70] * n))
        for overrides in (dict(aa_mde_rel=-0.1), dict(aa_mde_rel=math.nan), dict(alpha=0),
                          dict(head_samples=[math.inf] * 10), dict(head_samples=[75] * 11),
                          dict(head_samples={x: 1 for x in range(10)}), dict(max_k=21), dict(min_k=1)):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                gate.evaluate_t2_samples(**sample_report(**overrides))

    def test_attested_report_includes_slo_decision(self):
        rc, result = cli(["t2", "-", "--require-claim"], report=t2_report())
        self.assertEqual(rc, 0)
        self.assertTrue(result["claim_recorded"])
        for report in (sample_report(), t2_report(metrics={})):
            with self.subTest(omitted="metrics" not in report):
                rc, result = cli(["t2", "-"], report=report)
                self.assertEqual(rc, 1)
                self.assertIs(result["ok"], False)
                self.assertEqual(result["code"], "E_PERF_RING_THROUGHPUT")
                self.assertIs(result["claim_recorded"], False)
        rc, _ = cli(["t2", "-"], report=t2_report(metrics=None))
        self.assertEqual(rc, 2)


class ServiceObjectives(unittest.TestCase):
    def test_slo_thresholds(self):
        self.assertEqual(set(gate.SLO_SPECS), set(SLO_CASES))
        self.assertEqual(gate.SLO_CODES, {name: row[3] for name, row in SLO_CASES.items()})
        metrics = valid_metrics()
        self.assertTrue(gate.evaluate_slos(metrics)["ok"])
        self.assertTrue(gate.evaluate_slos({k: v["value"] for k, v in metrics.items()})["ok"])
        self.assertEqual(cli(["slos", "-"], report=metrics)[0], 0)
        for name, (op, bound, unit, code) in SLO_CASES.items():
            with self.subTest(name=name):
                self.assertEqual(gate.SLO_SPECS[name], dict(op=op, bound=bound, unit=unit, code=code))
                bad = bound if op == "<" else math.nextafter(bound, -math.inf if op == ">=" else math.inf)
                result = gate.evaluate_slos({**metrics, name: bad})
                self.assertFalse(result["ok"])
                self.assertEqual(result["code"], code)
                self.assertEqual([x["slo"] for x in result["failures"]], [name])
        self.assertEqual(len(gate.evaluate_slos({})["failures"]), len(SLO_CASES))

    def test_strict_ring_rtt(self):
        self.assertTrue(gate.evaluate_slos(dict(valid_metrics(), H2=1.19))["ok"])
        self.assertEqual(gate.evaluate_slos(dict(valid_metrics(), H2=1.2))["code"], "E_PERF_RING_RTT")

    def test_native_dispatch_must_beat_pure_at_each_percentile(self):
        for platform in ("linux", "windows"):
            for percentile in ("p50", "p95", "p99"):
                pure = f"O1-a.{platform}.{percentile}"
                native = f"O1-b.{platform}.{percentile}"
                for value in (0.25, 0.3):
                    with self.subTest(native=native, value=value):
                        metrics = {**valid_metrics(), pure: 0.25, native: {"value": value, "unit": "ms"}}
                        result = gate.evaluate_slos(metrics)
                        self.assertFalse(result["ok"])
                        self.assertEqual(result["failures"], [{"slo": native, "code": "E_PERF_O1_DISPATCH",
                                                               "reason": "native_not_faster_than_pure"}])

    def test_invalid_slo_measurements(self):
        metrics = valid_metrics()
        # Caller-supplied min/max bounds are rejected fail-closed so reports cannot loosen SLOs.
        for key in ("min", "max"):
            forged = dict(metrics)
            forged["H2"] = {"value": 0.5, key: 999.0}
            res = gate.evaluate_slos(forged)
            self.assertFalse(res["ok"])
            self.assertEqual(res["failures"][0]["reason"], "caller_bounds_forbidden")
        bad_unit = dict(metrics, H2={"value": 0.5, "unit": "ms"})
        self.assertEqual(gate.evaluate_slos(bad_unit)["failures"][0]["reason"], "unit_mismatch")
        bad_nan = {**metrics, "O1-a.linux.p95": {"value": math.nan}, "O2": {"value": -1.0}}
        self.assertEqual([x["slo"] for x in gate.evaluate_slos(bad_nan)["failures"]], ["O1-a.linux.p95", "O2"])
        # Negative LZ4 delta (speedup) is allowed; < -1.0 is invalid.
        self.assertTrue(gate.evaluate_slos({**metrics, "H6": {"value": -0.05}})["ok"])
        self.assertTrue(gate.evaluate_slos({**metrics, "H6": -1.0})["ok"])
        self.assertFalse(gate.evaluate_slos({**metrics, "H6": {"value": -1.5}})["ok"])
        bad_mask = dict(ATTESTED, taskset_mask="0")
        self.assertEqual(gate.verify_runner_attestation(bad_mask)["code"], "E_PERF_T2_UNPINNED_RUNNER")
        bad_cpu = dict(ATTESTED, cgroup_v2_cpuset="not-a-cpu")
        self.assertEqual(gate.verify_runner_attestation(bad_cpu)["code"], "E_PERF_T2_UNPINNED_RUNNER")
        rc, _ = cli(["codspeed", "base", "head"], files={"base": '{"jcs":100}', "head": '{"jcs":140,"jcs":90}'})
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
