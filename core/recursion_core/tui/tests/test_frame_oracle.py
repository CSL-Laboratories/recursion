"""W1.2 (CSL-238): the 120 Hz frame oracle over a ui_e2e_receipt.v1 results file and its hz120.frames.v1 sidecar.

It gates on the p99 of the ops per frame (never the mean), on frames over budget (at most 1%) and on late plus
skipped slots (at most 5%); it exits 0, 1 or 2; the ui_e2e_receipt.v1 schema digest is unchanged; and none of the
W1.2 modules imports or opens a network socket or a listener.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import io
import json
import os
import pathlib
import socket
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.tui import damage, frame_budget, frame_oracle, projection

PKG = pathlib.Path(__file__).resolve().parents[1]
UI_E2E_SCHEMA_SHA256 = "9b7cbffeb0bc3b3bde70d86dde523e154abcc1365c6c852982ca57948f8ac6f3"
RESULTS = b'{"id": "U3.1", "verdict": "PASS", "ms": 41}\n{"id": "U3.2", "verdict": "PASS", "ms": 12}\n'
W12_MODULES = ("frame_budget.py", "projection.py", "damage.py", "frame_oracle.py")


def sidecar(frame_ops, *, budget=1000, attempts=None, late=0, skipped=0, results=RESULTS, **extra) -> dict:
    record = {"schema": "hz120.frames.v1", "results_schema": "ui_e2e_receipt.v1",
              "results_sha256": hashlib.sha256(results).hexdigest(), "period_ns": 8_333_333, "budget_ops": budget,
              "attempts": len(frame_ops) if attempts is None else attempts, "late": late, "skipped": skipped,
              "frame_ops": list(frame_ops)}
    record.update(extra)
    return record


class _Files:
    def __init__(self, tmp: str) -> None:
        self.results = os.path.join(tmp, "pty-results.jsonl")
        self.frames = os.path.join(tmp, "hz120.frames.v1.json")

    def write(self, frames, results: bytes = RESULTS) -> None:
        with open(self.results, "wb") as f:
            f.write(results)
        if frames is None:
            if os.path.exists(self.frames):
                os.remove(self.frames)
            return
        with open(self.frames, "wb") as f:
            f.write(frames if isinstance(frames, bytes) else json.dumps(frames).encode("ascii"))

    def code(self) -> int:
        return frame_oracle.evaluate(self.results, self.frames).code


class FrameOracleTests(unittest.TestCase):
    def test_p99_not_mean(self) -> None:
        # One frame in a hundred is far over budget: the mean is over, the p99 is not, so the gate passes.
        spiky = [100] * 99 + [500_000]
        verdict = frame_oracle.judge(sidecar(spiky), RESULTS)
        self.assertGreater(verdict.stats["mean_ops"], 1000)
        self.assertEqual(verdict.stats["p99_ops"], 100)
        self.assertEqual(verdict.code, frame_oracle.PASS, verdict.reasons)
        # Three frames in a hundred just over budget: the mean is under, the p99 is over, so the gate fails.
        tail = [100] * 97 + [1001] * 3
        verdict = frame_oracle.judge(sidecar(tail), RESULTS)
        self.assertLess(verdict.stats["mean_ops"], 1000)
        self.assertEqual(verdict.stats["p99_ops"], 1001)
        self.assertEqual(verdict.code, frame_oracle.FAIL)
        self.assertTrue(any("p99" in reason for reason in verdict.reasons), verdict.reasons)
        self.assertEqual(frame_oracle.p99(list(range(1, 101))), 99)
        self.assertEqual(frame_oracle.p99([7]), 7)

    def test_frame_oracle_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files = _Files(tmp)
            cases = [
                ("pass", sidecar([10] * 200, late=5, skipped=5), RESULTS, 0),
                ("the late limit, exactly 5%", sidecar([10] * 100, late=5), RESULTS, 0),
                ("late over 5%", sidecar([10] * 100, late=4, skipped=2), RESULTS, 1),
                ("over budget more than 1%", sidecar([10] * 196 + [1001] * 4), RESULTS, 1),
                ("over budget exactly 1%", sidecar([10] * 199 + [5000]), RESULTS, 0),
                ("results bytes changed", sidecar([10] * 10), RESULTS + b"\n", 1),
                ("60 Hz period", sidecar([10] * 10, period_ns=16_666_667), RESULTS, 1),
                ("another schema", sidecar([10] * 10, schema="hz60.frames.v1"), RESULTS, 1),
                ("a bool count", sidecar([10] * 10, late=True), RESULTS, 1),
                ("a negative op count", sidecar([10, -1]), RESULTS, 1),
                ("more frames than attempts", sidecar([10] * 10, attempts=9), RESULTS, 1),
                ("not JSON", b"{not json", RESULTS, 1),
                ("not an object", b"[1, 2]", RESULTS, 1),
                ("no frames", sidecar([]), RESULTS, 2),
                ("no attempts", sidecar([10], attempts=0), RESULTS, 2),
                ("no sidecar", None, RESULTS, 2),
            ]
            for name, frames, results, code in cases:
                with self.subTest(name):
                    files.write(frames, results)
                    self.assertEqual(files.code(), code)
                    with contextlib.redirect_stdout(io.StringIO()) as said:
                        self.assertEqual(frame_oracle.main([files.results, files.frames]), code)
                    self.assertIn({0: "PASS", 1: "FAIL", 2: "MISSING"}[code], said.getvalue())
            files.write(sidecar([10] * 10))
            os.remove(files.results)
            self.assertEqual(files.code(), 1)  # nothing binds the frames
            files.write(sidecar([10] * 10))
            with contextlib.redirect_stdout(io.StringIO()) as said:
                self.assertEqual(frame_oracle.main([files.results, files.frames, "--json"]), 0)
            self.assertEqual(json.loads(said.getvalue())["verdict"], "PASS")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(frame_oracle.main([]), 1)  # a usage error is not "missing evidence"
            # A scheduler's own counters, bound to the results bytes, pass.
            clock = frame_budget.VirtualClock()
            s = frame_budget.FrameScheduler(clock=clock)
            for _ in range(240):
                s.note_token()
                s.run_frame()
                clock.advance(frame_budget.SLOT_NS_120HZ)
            files.write(frame_oracle.make_sidecar(s.stats(), RESULTS))
            self.assertEqual(files.code(), 0)

    def test_engine_tagged_metric_records_accepted_and_validated(self) -> None:
        browser = (
            b'{"id": "U1.1", "verdict": "PASS", "ms": 34, "engine": "chromium"}\n'
            b'{"engine": "chromium", "counters": {"console_errors": 0, "page_errors": 0}}\n'
            b'{"engine": "webkit", "latency": {"desktop_stop_confirm_p95": 18}}\n'
        )
        verdict = frame_oracle.judge(sidecar([10] * 10, results=browser), browser)
        self.assertEqual(verdict.code, frame_oracle.PASS, verdict.reasons)
        bad_engine = (
            b'{"id": "U1.1", "verdict": "PASS", "ms": 34, "engine": "chromium"}\n'
            b'{"engine": "bogus", "counters": {"console_errors": 0}}\n'
        )
        self.assertEqual(frame_oracle.judge(sidecar([10] * 10, results=bad_engine), bad_engine).code,
                         frame_oracle.FAIL)
        engine_only = (
            b'{"id": "U1.1", "verdict": "PASS", "ms": 34, "engine": "chromium"}\n'
            b'{"engine": "chromium"}\n'
        )
        self.assertEqual(frame_oracle.judge(sidecar([10] * 10, results=engine_only), engine_only).code,
                         frame_oracle.FAIL)

    def test_ui_e2e_receipt_schema_sha256_unchanged(self) -> None:
        from recursion_core.daemon import evidence_ui_harness as harness  # read here only: the gate's own module

        self.assertEqual(harness.SCHEMA_SHA256, UI_E2E_SCHEMA_SHA256)
        digest = hashlib.sha256(harness.canonical_bytes(harness.UI_E2E_RECEIPT_SCHEMA)).hexdigest()
        self.assertEqual(digest, UI_E2E_SCHEMA_SHA256)
        self.assertEqual(harness.UI_E2E_RECEIPT_SCHEMA["title"], frame_oracle.RESULTS_SCHEMA)
        self.assertNotIn("hz120", json.dumps(harness.UI_E2E_RECEIPT_SCHEMA))
        self.assertNotEqual(frame_oracle.FRAMES_SCHEMA, frame_oracle.RESULTS_SCHEMA)

    def test_no_network_calls_or_listeners(self) -> None:
        banned = {"socket", "ssl", "http", "urllib", "subprocess", "asyncio", "select", "selectors",
                  "multiprocessing", "os", "ctypes", "signal"}
        for name in W12_MODULES:
            tree = ast.parse((PKG / name).read_text(encoding="utf-8"))
            found = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    found |= {a.name.split(".")[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom) and node.module:
                    found.add(node.module.split(".")[0])
            with self.subTest(module=name):
                self.assertEqual(found & banned, set())
        threads = threading.active_count()

        def refuse(*_args, **_kwargs):
            raise AssertionError("a W1.2 module reached for the network")

        patches = [mock.patch.object(socket, name, refuse) for name in
                   ("socket", "create_connection", "create_server", "getaddrinfo", "socketpair")]
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            clock = frame_budget.VirtualClock()
            s = frame_budget.FrameScheduler(clock=clock)
            for _ in range(10):
                s.note_token()
                s.offer("prefetch", "p", 3, lambda _o, _n: None)
                s.run_frame()
                clock.advance(frame_budget.SLOT_NS_120HZ)
            s.stop()
            index = projection.RowIndex(20)
            index.extend(f"line {i}" for i in range(100))
            _, rows = index.project(10, 5, 20)
            frame = [(row, None) for row in rows]
            damage.apply_ansi(damage.plan(None, frame, 20, 5), True)
            with tempfile.TemporaryDirectory() as tmp:
                files = _Files(tmp)
                files.write(frame_oracle.make_sidecar(s.stats(), RESULTS))
                self.assertEqual(files.code(), 0)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(frame_oracle.main([files.results, files.frames]), 0)
        self.assertEqual(threading.active_count(), threads)


if __name__ == "__main__":
    unittest.main()
