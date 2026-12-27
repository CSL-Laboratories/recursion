"""Regression tests for host measurements and runner cost estimates."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

with mock.patch.object(sys, "path", [str(Path(__file__).resolve().parent), *sys.path]):
    import ci_runner_cost as cost
    import host_measure as host


class MeasurementTests(unittest.TestCase):
    def setUp(self):
        def patch_host(name, **options):
            return self.enterContext(mock.patch.object(host, name, **options))

        patch_host("platform_supported", return_value=True)
        self.child = patch_host("start_host").return_value
        self.memory = patch_host("read_memory", return_value=(10, 20))
        self.clock = patch_host("time")
        self.pipe = patch_host("PipeOutput")
        self.threads = patch_host("threading", TIMEOUT_MAX=threading.TIMEOUT_MAX)
        self.threads.Event.return_value.is_set.return_value = False
        self.reader = mock.Mock()
        self.reader.is_alive.return_value = False

        # Run the reader inline so the line is already queued when the main path wakes.
        def make_reader(*, target, daemon):
            self.reader.start.side_effect = target
            return self.reader

        self.threads.Thread.side_effect = make_reader

    def measure(self, arrival=11.0):
        self.clock.monotonic.side_effect = [10.0, arrival, 12.0]
        self.pipe.return_value.read1.side_effect = [b"ready\n", b""]
        return host.measure_once(["host"], proc_root=".", idle_s=0, ready_timeout_s=1)

    def test_deadline_uses_arrival_even_when_queue_is_read_later(self):
        self.assertEqual(self.measure(11.001), (None, None, None, "no ready line within 1 seconds"))
        self.memory.assert_not_called()
        self.clock.sleep.assert_not_called()
        self.assertEqual(self.measure(11.0), (1000.0, 10, 20, None))

    def test_each_setup_failure_stops_child_and_closes_pipe(self):
        stop_host = self.enterContext(mock.patch.object(host, "stop_host"))
        for owner, name in ((host.queue, "Queue"), (self.threads, "Event"),
                            (host, "PipeOutput"), (self.threads, "Thread")):
            with self.subTest(name=name), mock.patch.object(owner, name, side_effect=OSError("setup")):
                stop_host.reset_mock()
                self.child.stdout.close.reset_mock()
                result = self.measure()
                self.assertEqual(result[:3], (None, None, None))
                self.assertIn("setup", result[3])
                stop_host.assert_called_once_with(self.child)
                self.child.stdout.close.assert_called_once_with()

    def test_interrupt_in_stop_still_ends_reader_and_closes_pipe(self):
        self.reader.is_alive.side_effect = [True, False]
        with mock.patch.object(host, "stop_host", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.measure()
        self.threads.Event.return_value.set.assert_called_once_with()
        self.reader.join.assert_called_once_with(timeout=host.READER_JOIN_S)
        self.child.stdout.close.assert_called_once_with()

    def test_post_kill_timeout_does_not_mask_measurement_interrupt(self):
        self.memory.side_effect = KeyboardInterrupt
        self.child.poll.return_value = None
        self.child.wait.side_effect = subprocess.TimeoutExpired("host", host.STOP_TIMEOUT_S)
        self.reader.is_alive.side_effect = [True, False]
        with self.assertRaises(KeyboardInterrupt):
            self.measure()
        self.child.kill.assert_called_once_with()
        self.threads.Event.return_value.set.assert_called_once_with()
        self.reader.join.assert_called_once_with(timeout=host.READER_JOIN_S)
        self.child.stdout.close.assert_called_once_with()

    def test_post_kill_timeouts_preserve_each_result_and_finish_cleanup(self):
        children = [self.child, mock.Mock()]
        host.start_host.side_effect = children
        for child in children:
            child.poll.return_value = None
            child.wait.side_effect = [subprocess.TimeoutExpired("host", host.STOP_TIMEOUT_S) for _ in range(2)]
        self.clock.monotonic.side_effect = [10.0, 10.5, 11.0, 20.0, 20.5, 21.0]
        self.pipe.return_value.read1.side_effect = [b"ready\n", b"", b""]
        self.reader.is_alive.side_effect = [True, False] * 2

        results = host.measure_runs(["host"], runs=2, proc_root=".", idle_s=0, reader_join_s=0.25)
        timeout = f"child did not exit within {host.STOP_TIMEOUT_S:g} seconds after kill"
        self.assertEqual(results, [
            (500.0, 10, 20, timeout),
            (None, None, None, f"child exited before printing a ready line; {timeout}"),
        ])
        for child in children:
            child.terminate.assert_called_once_with()
            child.kill.assert_called_once_with()
            self.assertEqual(child.wait.call_args_list, [mock.call(timeout=host.STOP_TIMEOUT_S)] * 2)
            child.stdout.close.assert_called_once_with()
        self.assertEqual(self.threads.Event.return_value.set.call_args_list, [mock.call()] * 2)
        self.assertEqual(self.reader.join.call_args_list, [mock.call(timeout=0.25)] * 2)


class HostBoundsTests(unittest.TestCase):
    def test_wait_after_kill_is_bounded_even_if_kill_fails(self):
        for failure in (None, PermissionError()):
            with self.subTest(failure=failure):
                child = mock.Mock()
                child.poll.return_value = None
                child.wait.side_effect = [subprocess.TimeoutExpired("host", 1), 0]
                child.kill.side_effect = failure
                host.stop_host(child)
                child.kill.assert_called_once_with()
                self.assertEqual(child.wait.call_args_list, [mock.call(timeout=host.STOP_TIMEOUT_S)] * 2)

    def test_poll_limit_enforced_before_start_and_at_poll(self):
        limit = host.READER_WAIT_CEILING_S
        self.assertLessEqual(limit * 1000, 2**31 - 1)
        host.check_reader_waits(limit + 1, limit)
        with self.assertRaisesRegex(ValueError, "reader_wait_s"):
            host.check_reader_waits(limit + 2, limit + 1)
        output = object.__new__(host.PipeOutput)
        output.poller = mock.Mock()
        output.wait_s = limit + 1
        with self.assertRaises(ValueError):
            output.readable()
        output.poller.poll.assert_not_called()

    def test_drain_limit(self):
        options = dict(idle_s=0, ready_timeout_s=1, reader_join_s=0.5, reader_wait_s=0.05)
        host.check_figures(**options, drain_chunk_bytes=1_048_576)
        for size in (1_048_577, sys.maxsize + 1):
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, "drain_chunk_bytes"):
                host.check_figures(**options, drain_chunk_bytes=size)

    def test_memory_requires_unsigned_ascii_digits(self):
        status = "VmRSS: 0 kB\nVmHWM: 9 kB\n"
        self.assertEqual(host.parse_status(status), (0, 9))
        for digit in ("0", "9"):
            for invalid in ("-1", "+1", "1_0", "\u0661"):
                with self.subTest(digit=digit, invalid=invalid), self.assertRaises(ValueError):
                    host.parse_status(status.replace(digit, invalid))

    def test_cli_rejects_excessive_ready_timeout(self):
        error = io.StringIO()
        with contextlib.redirect_stderr(error), self.assertRaises(SystemExit) as caught:
            host.main(["--ready-timeout-s", "1e20"])
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--ready-timeout-s", error.getvalue())


def job(**changes):
    return {
        "repository": "CSL-Laboratories/recursion", "event": "push", "workflow": "ci",
        "run_id": 1, "run_attempt": 1, "job_id": 1, "runner_id": 1, "head_sha": "a" * 40,
        "name": "tests", "labels": ["ubuntu-latest"], "conclusion": "success", "steps": [],
        "started_at": "2026-10-17T00:00:00Z", "completed_at": "2026-10-17T00:01:00Z",
        **changes,
    }


class RunnerCostTests(unittest.TestCase):
    def test_strict_timestamps_and_minute_boundary(self):
        for stamp in ("2026-10-17T00:01:00+00:60", "2026-10-17T00:01:00-24:00",
                      "2026-10-17T00:01:00+0060", "2026-10-17T00:01:00+01:00:00",
                      "2026-10-17X00:01:00Z", "2026-10-17T00:01:00.0000001Z"):
            with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                cost.estimate([job(completed_at=stamp)])
        for fraction, minutes in (("", 1), (".000001", 2)):
            record = job(completed_at=f"2026-10-17T01:31:00{fraction}+01:30")
            self.assertEqual(cost.estimate([record])["jobs"][0]["rounded_minutes"], minutes)

    def test_step_types_matter_but_object_order_does_not(self):
        first = job(steps=[{"name": "test", "details": [1]}])
        reordered = job(steps=[{"details": [1], "name": "test"}])
        self.assertEqual(len(cost.estimate([first, reordered])["jobs"]), 1)
        for other in (True, 1.0):
            second = job(steps=[{"name": "test", "details": [other]}])
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, "conflicting duplicate"):
                cost.estimate([first, second])

    def test_nonfinite_nested_values_rejected_by_estimate(self):
        for value in (float("nan"), float("inf"), -float("inf")):
            with self.subTest(value=value), self.assertRaises(ValueError):
                cost.estimate([job(steps=[{"metrics": [value]}])])

    def run_cli(self, raw):
        output, error = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "jobs.json"
            ledger.write_bytes(raw)
            with mock.patch.object(sys, "argv", ["cost", str(ledger)]), \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                code = cost.main()
        if code == 2:
            self.assertEqual(output.getvalue(), "")
            self.assertIn("Invalid cost evidence", error.getvalue())
            self.assertNotIn("Traceback", error.getvalue())
        return code

    def test_cli_rejects_duplicate_keys_and_nonfinite_literals_at_depth(self):
        template = json.dumps([job(steps=["placeholder"])]).encode("ascii")
        for value in (b'{"x":1,"x":1}', b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}',
                      b'{"x":[1e400]}'):
            with self.subTest(value=value):
                self.assertEqual(self.run_cli(template.replace(b'"placeholder"', value)), 2)

    def test_cli_handles_deep_or_unreadable_json(self):
        for raw in (b"[" * 20000 + b"]" * 20000, b"\xff", b"["):
            with self.subTest(prefix=raw[:10]):
                self.assertEqual(self.run_cli(raw), 2)

    def test_cli_checks_input_size_before_decoding(self):
        valid = json.dumps([job()]).encode("ascii")
        with mock.patch.object(cost, "MAX_LEDGER_BYTES", len(valid)):
            self.assertEqual(self.run_cli(valid), 0)
            with mock.patch.object(cost.json, "loads") as loads:
                self.assertEqual(self.run_cli(valid + b" "), 2)
                loads.assert_not_called()


if __name__ == "__main__":
    unittest.main()
