"""Strict and bounded frame evidence regressions."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.tui import frame_oracle as oracle
from recursion_core.tui.tests.test_frame_oracle import RESULTS, sidecar


class OracleReviewTests(unittest.TestCase):
    def evaluate(self, raw, results=RESULTS):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "results").write_bytes(results)
            (path / "frames").write_bytes(raw)
            return oracle.evaluate(str(path / "results"), str(path / "frames"))

    def test_results_must_be_strict_leg_json(self):
        for results in (b"not json", b"{}", b"[]", b"", b'{"id":"U3.1","verdict":"PASS","ms":NaN}',
                        b'{"id":"U3.1","verdict":"PASS","ms":1,"ms":0}',
                        b'{"schema":"wrong","id":"U3.1","verdict":"PASS","ms":0}',
                        b'{"id":"U3.1","verdict":"PASS","ms":false}'):
            with self.subTest(results=results):
                record = sidecar([1], results=results)
                self.assertEqual(oracle.judge(record, results).code, 1)
                self.assertEqual(self.evaluate(json.dumps(record).encode(), results).code, 1)

    def test_leg_metrics_are_validated_without_changing_receipt_schema(self):
        results = RESULTS + b'{"latency":{"pty_resize_max":12}}\n{"counters":{"page_errors":0}}\n'
        self.assertEqual(oracle.judge(sidecar([1], results=results), results).code, 0)
        for suffix in (b'{"latency":{"pty_resize_max":false}}', b'{"counters":{"unknown":0}}',
                       b'{"schema":"ui_e2e_receipt.v1"}', b'{"latency":{}}'):
            raw = RESULTS + suffix
            self.assertEqual(oracle.judge(sidecar([1], results=raw), raw).code, 1)

    def test_sidecar_rejects_duplicates_and_nonfinite_constants(self):
        raw = json.dumps(sidecar([1])).encode()
        for value in (b'"late": NaN, "late": 0', b'"late": Infinity', b'"late": -Infinity',
                      b'"late": 1, "late": 0'):
            with self.subTest(value=value):
                self.assertEqual(self.evaluate(raw.replace(b'"late": 0', value)).code, 1)

    def test_exact_integer_types_precede_missing_classification(self):
        for name in ("period_ns", "budget_ops", "attempts", "late", "skipped"):
            for value in (False, True, 0.0, 8333333.0, -1, 10**400):
                for frames in ([1], []):
                    record = sidecar(frames)
                    record[name] = value
                    with self.subTest(name=name, value=value, frames=frames):
                        self.assertEqual(oracle.judge(record, RESULTS).code, 1)
        self.assertEqual(oracle.judge(sidecar([]), RESULTS).code, 2)

    def test_huge_ops_fail_without_overflow_and_boundary_mean_is_safe(self):
        for value in (10**400, -1, False, 1.0, oracle.MAX_COUNT + 1):
            self.assertEqual(oracle.judge(sidecar([value]), RESULTS).code, 1)
        verdict = oracle.judge(sidecar([oracle.MAX_COUNT] * 100, budget=oracle.MAX_COUNT), RESULTS)
        self.assertEqual(verdict.code, 0)
        self.assertEqual(verdict.stats["mean_ops"], float(oracle.MAX_COUNT))

    def test_reads_are_bounded_and_oversize_is_invalid(self):
        class Bounded(io.BytesIO):
            def read(self, size=-1):
                if size < 0 or size > oracle.MAX_BYTES + 1:
                    raise AssertionError("unbounded read")
                return super().read(size)

        with mock.patch("builtins.open", return_value=Bounded(b"x")):
            self.assertEqual(oracle._read_bytes("unused"), b"x")
        with mock.patch.object(oracle, "MAX_BYTES", 1024):
            self.assertEqual(self.evaluate(b" " * 1025).code, 1)
            self.assertEqual(self.evaluate(json.dumps(sidecar([1])).encode(), b" " * 1025).code, 1)
