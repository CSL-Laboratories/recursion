"""A-1: the stdout worker must flush at the exact deadline it waits for."""

from __future__ import annotations

import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _inproc_fastpath as fp


class StdoutDeadlineTests(unittest.TestCase):
    def test_batch_ready_at_rounded_quiet_deadline(self) -> None:
        for quiet_s, now in ((0.005, 100.005), (0.08, 100.08)):
            with self.subTest(quiet_s=quiet_s):
                flusher = fp._CoalescedStdoutFlusher(quiet_s=quiet_s, max_wait_s=1.5)
                self.addCleanup(flusher.close)
                with flusher._cond:
                    flusher._count = 1
                    flusher._first_ts = flusher._last_ts = 100.0
                    self.assertEqual(flusher._last_ts + quiet_s, now)
                    self.assertLess(now - flusher._last_ts, quiet_s)
                    self.assertFalse(flusher._batch_ready_locked(now - 0.001))
                    self.assertTrue(flusher._batch_ready_locked(now))

    def test_worker_flushes_without_zero_length_wait(self) -> None:
        flusher = fp._CoalescedStdoutFlusher(quiet_s=0.005, max_wait_s=1.5)
        caller = threading.current_thread()
        observed = threading.Event()
        waits = []
        writes = []
        real_wait = flusher._cond.wait

        def monotonic():
            return 100.0 if threading.current_thread() is caller else 100.005

        def wait(timeout=None):
            if timeout is not None and timeout <= 0.0:
                waits.append(timeout)
                if len(waits) >= 2:
                    # Allow one real zero wait, then park the spinner until close().
                    observed.set()
                    return real_wait(1.0)
            return real_wait(timeout)

        def write(key, payload, _opener):
            writes.append((key, payload))
            observed.set()
            return True

        # Patch only the module clock. Threading and the test retain real deadlines.
        with (
            mock.patch.object(fp, "time", SimpleNamespace(monotonic=monotonic)),
            mock.patch.object(fp, "_write_stdout_safe", write),
            mock.patch.object(flusher._cond, "wait", wait),
        ):
            try:
                self.assertTrue(flusher.enqueue("run-deadline", b"delta\n"))
                self.assertTrue(observed.wait(1.0), "worker did not flush at the deadline")
                # Neither drain() nor close() may be what made the batch ready.
                self.assertEqual(waits, [])
                self.assertEqual(writes, [("run-deadline", b"delta\n")])
            finally:
                flusher.close(timeout_s=1.0)
            self.assertIsNone(flusher._thread)


if __name__ == "__main__":
    unittest.main()
