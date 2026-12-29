"""Adversarial numerical, parser, and fail-closed hardening tests for perf_two_tier_gate."""
from __future__ import annotations

import contextlib
import io
import json
import math
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eval.scorecard import sequential_savi as savi
from tools import perf_two_tier_gate as gate

ATTESTED = dict(
    cgroup_v2_cpuset="4",
    taskset_mask="10",
    governor="performance",
    smt_sibling_idle=True,
    interleaved_ab_ba=True,
    order_seed=705,
)


def _cli(args, *, report=None, files=None):
    out, err = io.StringIO(), io.StringIO()
    stdin_text = report if isinstance(report, str) else json.dumps(report)
    with (
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(err),
        mock.patch.object(sys, "stdin", io.StringIO(stdin_text)),
        mock.patch.object(Path, "read_text", autospec=True, side_effect=lambda p, **kw: files[str(p)]),
    ):
        rc = gate.main(args)
    return rc, json.loads(out.getvalue()) if out.getvalue() else err.getvalue()


class PerfGateHardeningTests(unittest.TestCase):
    def setUp(self):
        check = savi.assert_no_banned_estimators
        self.guard = self.enterContext(
            mock.patch.object(savi, "assert_no_banned_estimators", side_effect=lambda: check(roots=()))
        )

    def test_t1_exact_decimal_large_integer_and_overflow_guards(self):
        # Decimal exact 2% inclusive boundary passes; strictly above fails.
        self.assertTrue(gate.evaluate_t1_codspeed({"p": 1.0}, {"p": 1.02})["ok"])
        self.assertFalse(gate.evaluate_t1_codspeed({"p": 1.0}, {"p": 1.0200000000000002})["ok"])

        # Large integer regression > 2% does not round down into a pass.
        big = gate.evaluate_t1_gungraun({"x": 10**18}, {"x": 10**18 + 2 * 10**16 + 1})
        self.assertFalse(big["ok"])
        self.assertEqual(big["code"], gate.E_PERF_T1_INSTR_REGRESSION)
        self.assertTrue(gate.evaluate_t1_gungraun({"x": 10**18}, {"x": 10**18 + 2 * 10**16})["ok"])

        # Finite inputs producing an infinite ratio raise ValueError.
        with self.assertRaises(ValueError):
            gate.evaluate_t1_gungraun({"x": 1e-308}, {"x": 1e308})

    def test_t2_unit_invariance_max_k_exhaustion_and_cs_overflow(self):
        res_dec = gate.evaluate_t2_samples(
            [0.3] * 10, [0.255] * 10, attestation=ATTESTED, aa_mde_rel=0.04, require_claim=True
        )
        res_int = gate.evaluate_t2_samples(
            [300] * 10, [255] * 10, attestation=ATTESTED, aa_mde_rel=0.04, require_claim=True
        )
        self.assertTrue(res_dec["ok"] and res_dec["claim_recorded"])
        self.assertTrue(res_int["ok"] and res_int["claim_recorded"])
        self.assertAlmostEqual(res_dec["hl_rel"], 0.15)

        # Respect configurable max_k for exhaustion banner and refusal.
        exhausted = gate.evaluate_t2_samples(
            [100] * 10, [80, 120] * 5, attestation=ATTESTED, aa_mde_rel=0.04, max_k=10
        )
        self.assertEqual(exhausted["banner"], "UNDERPOWERED -- NO CLAIM")
        self.assertFalse(exhausted["claim_recorded"])
        exhausted_req = gate.evaluate_t2_samples(
            [100] * 10, [80, 120] * 5, attestation=ATTESTED, aa_mde_rel=0.04, max_k=10, require_claim=True
        )
        self.assertEqual(exhausted_req["code"], gate.E_PERF_UNDERPOWERED_NO_CLAIM)

        # Arithmetic overflow in derived CS endpoints is rejected instead of returning inf.
        with self.assertRaises(ValueError):
            gate.evaluate_t2_samples(
                [1.79e308] * 10,
                [0] * 8 + [1.79e308] * 2,
                attestation=ATTESTED,
                aa_mde_rel=0.04,
            )

    def test_gungraun_duplicate_keys_and_invalid_counts_rejected(self):
        dup = (
            '{"version":"7","function_name":"f","profiles":[{"tool":"Callgrind",'
            '"data":{"total":{"metrics":{"Ir":{"values":{"new":999,"new":10}}}}}}]}'
        )
        with self.assertRaises(ValueError):
            gate.parse_gungraun(dup)
        rc, _ = _cli(["gungraun", "--json-lines", "a", "b"], files={"a": dup, "b": dup})
        self.assertEqual(rc, 2)

        bool_ir = json.dumps(
            {
                "version": "7",
                "function_name": "f",
                "profiles": [{"tool": "Callgrind", "data": {"total": {"metrics": {"Ir": {"values": {"new": True}}}}}}],
            }
        )
        with self.assertRaises(ValueError):
            gate.parse_gungraun(bool_ir)

    def test_strace_malformed_rows_and_mapping_keys_rejected(self):
        good = "100.00 0.000100 10 1 futex\n"
        bad_err_col = "100.00 0.000100 10 1 futex\n2.00 0.000002 2 3 read bad\n"
        rc, _ = _cli(["strace", "--base", "b", "--head", "h"], files={"b": good, "h": bad_err_col})
        self.assertEqual(rc, 2)
        with self.assertRaises(ValueError):
            gate.parse_strace_summary("-1.0 0.001 1 1 read\n")
        with self.assertRaises(ValueError):
            gate.evaluate_t1_strace([{"": 1}], [{"": 1}])

    def test_json_nonfinite_recursion_huge_int_and_control_separators(self):
        # Nonfinite JSON constants and overflowing floats rejected at CLI boundary.
        for bad_json in ('{"x": NaN}', '{"x": Infinity}', '{"x": 1e500}'):
            rc, _ = _cli(["slos", "-"], report=bad_json)
            self.assertEqual(rc, 2)

        # Deeply nested JSON returns exit code 2 instead of uncaught RecursionError.
        deep = "[" * 2000 + "]" * 2000
        rc, _ = _cli(["slos", "-"], report=deep)
        self.assertEqual(rc, 2)

        # Huge integer (> float max) yields structured invalid failure, never OverflowError.
        res = gate.evaluate_slos({"O2": 10**400})
        self.assertFalse(res["ok"])
        o2 = next(f for f in res["failures"] if f["slo"] == "O2")
        self.assertEqual(o2["reason"], "invalid")

        # ASCII control separators around cpuset or taskset mask are refused.
        for field, bad in (("cgroup_v2_cpuset", "\x1c4"), ("taskset_mask", "10\x1f")):
            runner = dict(ATTESTED, **{field: bad})
            self.assertEqual(gate.verify_runner_attestation(runner)["code"], gate.E_PERF_T2_UNPINNED_RUNNER)

        # Dense taskset mask decoding parity.
        dense_hex = "f" * 64
        self.assertEqual(gate._parse_taskset_cpus(dense_hex), set(range(256)))
        grouped = ",".join(["ffffffff"] * 8)
        self.assertEqual(gate._parse_taskset_cpus(grouped), set(range(256)))

    def test_script_entry_guard_emits_json_and_exit_code_1(self):
        repo = Path(__file__).resolve().parents[1]
        script = (
            "import runpy, sys\n"
            "repo, target = sys.argv[1], sys.argv[2]\n"
            "sys.path.insert(0, repo)\n"
            "from eval.scorecard import sequential_savi as savi\n"
            "savi.assert_no_banned_estimators = lambda *a, **k: (_ for _ in ()).throw(savi.BannedEstimatorError('x'))\n"
            "sys.argv = ['perf_two_tier_gate.py', 'slos', '-']\n"
            "runpy.run_path(target, run_name='__main__')\n"
        )
        done = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-c", script, str(repo), str(gate.__file__)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(done.returncode, 1, done.stderr)
        payload = json.loads(done.stdout.strip())
        self.assertEqual(payload, {"ok": False, "code": gate.E_SAVI_BANNED_ESTIMATOR})


if __name__ == "__main__":
    unittest.main()
