"""Hardening regression tests for cgroup_leaf B6 evidence fail-closed evaluation."""

from __future__ import annotations

import unittest
from decimal import Decimal
from unittest import mock

from recursion_core.cgroup_leaf.b6_evidence import evaluate
from recursion_core.cgroup_leaf.tests.test_b6_evidence import LEAF, OUTSIDE, host_record


class B6EvidenceHardeningTests(unittest.TestCase):
    def test_oversized_int_keys_fail_closed_without_raising(self):
        rec = host_record()
        rec["manager_absent"]["attempts"][0]["run_pids"][-(10**5000)] = LEAF
        res = evaluate(rec)
        self.assertEqual(res["verdict"], "fail")

        rec2 = host_record()
        huge = 10**5000
        rec2["manager_absent"]["attempts"][0]["expected_pids"].append(huge)
        rec2["manager_absent"]["attempts"][0]["run_pids"][huge] = OUTSIDE
        res2 = evaluate(rec2)
        self.assertEqual(res2["verdict"], "fail")

    def test_int_str_bool_subclasses_and_malformed_scalars_never_raise_or_pass(self):
        class UnhashableInt(int):
            __hash__ = None

        class StrSub(str):
            pass

        rec = host_record()
        rec["manager_absent"]["attempts"][0]["expected_pids"][0] = UnhashableInt(
            rec["manager_absent"]["attempts"][0]["pid"]
        )
        self.assertEqual(evaluate(rec)["verdict"], "fail")

        rec_pid = host_record()
        rec_pid["manager_absent"]["attempts"][0]["pid"] = UnhashableInt(4101)
        self.assertEqual(evaluate(rec_pid)["verdict"], "fail")

        rec_snan = host_record()
        rec_snan["escapers"]["total"] = Decimal("sNaN")
        self.assertEqual(evaluate(rec_snan)["verdict"], "fail")

        rec_mock_sha = host_record()
        rec_mock_sha["command_log_sha256"] = mock.Mock(spec=str)
        self.assertEqual(evaluate(rec_mock_sha)["verdict"], "fail")

        rec_mock_bool = host_record()
        rec_mock_bool["manager_present"]["attempts"][10]["refused"] = mock.Mock(spec=bool)
        self.assertEqual(evaluate(rec_mock_bool)["verdict"], "invalid")

        rec_sub = host_record()
        rec_sub["evidence_class"] = StrSub("host")
        self.assertEqual(evaluate(rec_sub)["verdict"], "structural")

    def test_direct_write_and_attach_reject_float_and_bool_pids(self):
        rec_dw = host_record()
        dw = rec_dw["manager_absent"]["attempts"][10]
        dw["written_pid"] = float(dw["pid"])
        self.assertEqual(evaluate(rec_dw)["verdict"], "fail")

        rec_at = host_record()
        at = rec_at["manager_absent"]["attempts"][20]
        at["pids"] = [float(at["pid"])]
        self.assertEqual(evaluate(rec_at)["verdict"], "fail")

    def test_control_arm_readback_cgroup_paths_must_be_canonical(self):
        for bad_path in (None, "", "relative/cgroup", "/a/../b", 123):
            with self.subTest(bad_path=bad_path):
                rec = host_record()
                ctrl = rec["manager_present"]["attempts"][0]
                ctrl["run_pids"][str(ctrl["pid"])] = bad_path
                self.assertEqual(evaluate(rec)["verdict"], "invalid")

    def test_required_text_fields_refuse_whitespace_and_nul(self):
        for field, bad in (
            ("host", "   "),
            ("kernel", "\x00"),
            ("systemd", "\n"),
            ("captured_at", " "),
        ):
            with self.subTest(field=field):
                rec = host_record()
                rec[field] = bad
                self.assertEqual(evaluate(rec)["verdict"], "fail")

        rec_unit = host_record()
        rec_unit["manager_absent"]["attempts"][20]["unit"] = "\t"
        self.assertEqual(evaluate(rec_unit)["verdict"], "fail")

        rec_sub = host_record()
        rec_sub["manager_absent"]["attempts"][20]["subcgroup"] = "\x00"
        self.assertEqual(evaluate(rec_sub)["verdict"], "fail")

        rec_err = host_record()
        rec_err["manager_absent"]["attempts"][0]["error"] = "\x00"
        self.assertEqual(evaluate(rec_err)["verdict"], "fail")

    def test_uid_and_pid_range_bounds_enforced(self):
        for pid, verdict in ((4194303, "pass"), (4194304, "fail")):
            with self.subTest(pid=pid):
                rec = host_record()
                attempt = rec["manager_absent"]["attempts"][0]
                attempt["expected_pids"].append(pid)
                attempt["run_pids"][str(pid)] = LEAF
                self.assertEqual(evaluate(rec)["verdict"], verdict)

        rec_uid = host_record()
        rec_uid["operator_uid"] = (1 << 32) - 1
        self.assertEqual(evaluate(rec_uid)["verdict"], "fail")

        rec_tid = host_record()
        rec_tid["pdeathsig_spawner"].update(tid=1 << 40, spawn_tids=[1 << 40])
        self.assertEqual(evaluate(rec_tid)["verdict"], "fail")


if __name__ == "__main__":
    unittest.main()
