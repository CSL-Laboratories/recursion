"""The Windows sharing retry budget of ``setup.observe._retry_nt_sharing``.

Hosted 2 vCPU Windows runners saw ``os.replace`` of the record still refused (winerror 5) after the
old budget of 25 attempts and 0.39 s of sleep. The budget is now 30 attempts, a doubling sleep from
2 ms capped at 60 ms with up to 25% jitter, and a hard 2.0 s ``time.monotonic`` ceiling. A
``PermissionError`` whose winerror is not 5 or 32 is still raised at once, and nothing changes off
Windows. Windows is simulated by patching ``os.name``; sleep, clock and jitter are faked, so no test
sleeps for real.
"""

from __future__ import annotations

import errno
import os
import tempfile
import unittest
from unittest import mock

from recursion_core.setup import observe

OLD_ATTEMPTS = 25
OLD_TOTAL_SLEEP = sum(min(0.002 * (attempt + 1), 0.02) for attempt in range(OLD_ATTEMPTS - 1))


def _refusal(path: str, winerror: int | None) -> PermissionError:
    exc = PermissionError(errno.EACCES, "Access is denied", path)
    if winerror is not None:
        exc.winerror = winerror
    return exc


class _Clock:
    """A fake ``time.monotonic``/``time.sleep`` pair: sleeping moves the clock, nothing waits."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.slept: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class NtReplaceBudgetTests(unittest.TestCase):
    def _patched(self, clock: _Clock, *, name: str = "nt", jitter: float = 1.0):
        return (
            mock.patch.object(observe.os, "name", name),
            mock.patch.multiple(observe.time, monotonic=clock.monotonic, sleep=clock.sleep),
            mock.patch.object(observe.random, "random", return_value=jitter),
        )

    def _run(self, action, *, clock: _Clock, name: str = "nt", jitter: float = 1.0, before=None):
        name_patch, time_patch, jitter_patch = self._patched(clock, name=name, jitter=jitter)
        with name_patch, time_patch, jitter_patch:
            return observe._retry_nt_sharing(action, before=before)

    def test_burst_longer_than_the_old_budget_now_succeeds_for_record_replace(self) -> None:
        burst = [5, 32] * 14  # 28 refusals: more than the old 25 attempts allowed
        self.assertGreater(len(burst), OLD_ATTEMPTS)
        with tempfile.TemporaryDirectory(prefix="obs-nt-budget-") as folder:
            path = os.path.join(folder, "record.json")
            blob = b'{"code": "ok"}\n'
            real_replace = os.replace
            pending = list(burst)
            calls = []

            def flaky_replace(src, dst, *args, **kwargs):
                if dst == path:
                    calls.append(dst)
                    if pending:
                        raise _refusal(path, pending.pop(0))
                return real_replace(src, dst, *args, **kwargs)

            clock = _Clock()
            name_patch, time_patch, jitter_patch = self._patched(clock)
            with (
                name_patch,
                time_patch,
                jitter_patch,
                mock.patch.object(observe.os, "replace", side_effect=flaky_replace),
            ):
                observe._write_bytes(path, blob, dir_fd=None)
            self.assertEqual(len(calls), len(burst) + 1)
            self.assertEqual(len(clock.slept), len(burst))
            self.assertLessEqual(sum(clock.slept), observe._NT_SHARE_DEADLINE)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), blob)
            self.assertEqual(sorted(os.listdir(folder)), ["record.json"])

    def test_sharing_succeeds_on_the_last_allowed_attempt(self) -> None:
        for code in (5, 32):
            with self.subTest(winerror=code):
                clock = _Clock()
                calls = []

                def action():
                    calls.append(1)
                    if len(calls) < observe._NT_SHARE_RETRIES:
                        raise _refusal("record.json", code)
                    return "done"

                self.assertEqual(self._run(action, clock=clock), "done")
                self.assertEqual(len(calls), 30)
                self.assertEqual(len(clock.slept), 29)

    def test_non_sharing_denial_is_raised_at_once_with_no_retry(self) -> None:
        cases = [_refusal("record.json", None), _refusal("record.json", 19), _refusal("record.json", 1314)]
        busy = OSError(errno.EBUSY, "busy", "record.json")
        busy.winerror = 32  # not a PermissionError: never retried
        cases.append(busy)
        for exc in cases:
            with self.subTest(exc=type(exc).__name__, winerror=getattr(exc, "winerror", None)):
                clock = _Clock()
                calls = []
                checks = []

                def action():
                    calls.append(1)
                    raise exc

                with self.assertRaises(OSError) as caught:
                    self._run(action, clock=clock, before=lambda: checks.append(1))
                self.assertIs(caught.exception, exc)
                self.assertEqual(len(calls), 1)
                self.assertEqual(len(checks), 1)
                self.assertEqual(clock.slept, [])

    def test_non_sharing_denial_on_record_replace_is_not_retried(self) -> None:
        with tempfile.TemporaryDirectory(prefix="obs-nt-budget-") as folder:
            path = os.path.join(folder, "record.json")
            real_replace = os.replace
            calls = []

            def refuse(src, dst, *args, **kwargs):
                if dst == path:
                    calls.append(dst)
                    raise _refusal(path, None)
                return real_replace(src, dst, *args, **kwargs)

            clock = _Clock()
            name_patch, time_patch, jitter_patch = self._patched(clock)
            with name_patch, time_patch, jitter_patch, mock.patch.object(observe.os, "replace", side_effect=refuse):
                with self.assertRaises(PermissionError):
                    observe._write_bytes(path, b"x\n", dir_fd=None)
            self.assertEqual(len(calls), 1)
            self.assertEqual(clock.slept, [])
            self.assertEqual(os.listdir(folder), [])

    def test_endless_sharing_raises_the_original_error_after_the_attempt_cap(self) -> None:
        for code in (5, 32):
            with self.subTest(winerror=code):
                clock = _Clock()
                raised = []

                def action():
                    raised.append(_refusal("record.json", code))
                    raise raised[-1]

                with self.assertRaises(PermissionError) as caught:
                    self._run(action, clock=clock)
                self.assertIs(caught.exception, raised[-1])
                self.assertEqual(caught.exception.winerror, code)
                self.assertEqual(len(raised), observe._NT_SHARE_RETRIES)
                self.assertEqual(len(clock.slept), observe._NT_SHARE_RETRIES - 1)
                self.assertGreater(sum(clock.slept), 1.5)
                self.assertLessEqual(sum(clock.slept), observe._NT_SHARE_DEADLINE)

    def test_endless_sharing_stops_at_the_monotonic_deadline_when_attempts_are_slow(self) -> None:
        clock = _Clock()
        start = clock.now
        raised = []

        def slow_action():
            clock.now += 0.3  # each refused replace itself takes 300 ms
            raised.append(_refusal("record.json", 32))
            raise raised[-1]

        with self.assertRaises(PermissionError) as caught:
            self._run(slow_action, clock=clock)
        self.assertIs(caught.exception, raised[-1])
        self.assertLess(len(raised), observe._NT_SHARE_RETRIES)
        self.assertEqual(len(clock.slept), len(raised) - 1)
        self.assertLessEqual(sum(clock.slept), observe._NT_SHARE_DEADLINE)
        # No sleep crosses the deadline; only the last refused attempt may run past it.
        self.assertLessEqual(clock.now - start, observe._NT_SHARE_DEADLINE + 0.3)

    def test_backoff_is_capped_and_total_sleep_fits_the_budget_with_jitter(self) -> None:
        sleeps = range(observe._NT_SHARE_RETRIES - 1)
        with mock.patch.object(observe.random, "random", return_value=0.0):
            low = [observe._nt_share_delay(attempt) for attempt in sleeps]
        with mock.patch.object(observe.random, "random", return_value=1.0):
            high = [observe._nt_share_delay(attempt) for attempt in sleeps]
        with mock.patch.object(observe.random, "random", return_value=0.5):
            mid = observe._nt_share_delay(10)

        expected = [0.002, 0.004, 0.008, 0.016, 0.032] + [0.06] * 24
        self.assertEqual(len(low), 29)
        for got, want in zip(low, expected):
            self.assertAlmostEqual(got, want)
        self.assertEqual(low, sorted(low))
        self.assertAlmostEqual(max(low), 0.06)
        self.assertAlmostEqual(max(high), 0.075)
        self.assertAlmostEqual(mid, 0.0675)
        self.assertAlmostEqual(sum(low), 1.502)
        self.assertAlmostEqual(sum(high), 1.8775)
        self.assertLessEqual(sum(high), observe._NT_SHARE_DEADLINE)
        self.assertGreater(sum(low), 3 * OLD_TOTAL_SLEEP)

    def test_off_windows_runs_once_with_no_retry_clock_or_jitter(self) -> None:
        for code in (5, 32):
            with self.subTest(winerror=code):
                clock = _Clock()
                clock_reads = []
                calls = []
                checks = []

                def action():
                    calls.append(1)
                    raise _refusal("record.json", code)

                def monotonic():
                    clock_reads.append(1)
                    return clock.now

                with (
                    mock.patch.object(observe.os, "name", "posix"),
                    mock.patch.multiple(observe.time, monotonic=monotonic, sleep=clock.sleep),
                    mock.patch.object(observe.random, "random") as jitter,
                ):
                    with self.assertRaises(PermissionError):
                        observe._retry_nt_sharing(action, before=lambda: checks.append(1))
                    self.assertEqual(observe._retry_nt_sharing(lambda: "ok", before=checks.append), "ok")
                self.assertEqual(len(calls), 1)
                self.assertEqual(checks, [])
                self.assertEqual(clock.slept, [])
                self.assertEqual(clock_reads, [])
                self.assertEqual(jitter.call_count, 0)


if __name__ == "__main__":
    unittest.main()
