"""Regression tests for the DaemonControl._output one-snapshot EOF contract.

``DaemonControl._output`` samples ``stdout.jsonl`` EOF once with ``os.fstat``,
bounds its tail read strictly to that sampled EOF (``size - start``), and leaves
bytes appended between ``fstat`` and ``read`` for the next poll. That guarantees
``bytes`` is always the measured sampled file size, non-empty ``lines`` are never
paired with a stale smaller (or zero) ``bytes`` count, and large concurrent
appends never produce a synthetic lower bound or return head bytes as a tail.
"""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from recursion_core.daemon import control_adapter as adapter


def _make_control(state_dir: Path) -> adapter.DaemonControl:
    control = object.__new__(adapter.DaemonControl)
    control._state = state_dir
    return control


def _append_bytes(payload: bytes):
    def _mutate(path: Path) -> None:
        with open(path, "ab") as handle:
            handle.write(payload)
            handle.flush()

    return _mutate


def _truncate_file(path: Path) -> None:
    with open(path, "wb"):
        pass


class OutputTailToctouTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="rc-output-toctou-")
        self.addCleanup(self._tmp.cleanup)
        self.state_dir = Path(self._tmp.name)
        self.control = _make_control(self.state_dir)

    def _stdout(self, run_id: str, initial: bytes = b"") -> Path:
        run_dir = self.state_dir / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        path = run_dir / "stdout.jsonl"
        path.write_bytes(initial)
        return path

    def _output_with_fstat_race(self, run_id: str, stdout_path: Path, *, live: bool, on_fstat) -> dict:
        real_open_regular = adapter._open_regular
        real_fstat = os.fstat
        opened_fds: list[int] = []
        raced: list[bool] = []

        def tracking_open(path):
            handle = real_open_regular(path)
            opened_fds.append(handle.fileno())
            return handle

        def racing_fstat(fd):
            st = real_fstat(fd)
            if opened_fds and fd == opened_fds[-1] and not raced:
                raced.append(True)
                on_fstat(stdout_path)
            return st

        with (
            mock.patch.object(adapter, "_open_regular", tracking_open),
            mock.patch.object(adapter.os, "fstat", racing_fstat),
        ):
            out = self.control._output(run_id, live=live)
        self.assertEqual(raced, [True], "expected fstat race hook to fire")
        self.assertIsInstance(out, dict)
        return out

    def test_empty_at_fstat_concurrent_append_bounded_on_poll1_and_surfaced_on_poll2(self) -> None:
        payload = b"chunk-1\n"
        path = self._stdout("run-empty-live", b"")
        poll1 = self._output_with_fstat_race(
            "run-empty-live", path, live=True, on_fstat=_append_bytes(payload)
        )
        self.assertEqual(poll1, {"bytes": 0, "lines": [], "complete": False})

        poll2 = self.control._output("run-empty-live", live=True)
        self.assertEqual(poll2, {"bytes": len(payload), "lines": ["chunk-1"], "complete": False})

    def test_empty_at_fstat_complete_run_bounded_on_poll1_and_surfaced_on_poll2(self) -> None:
        payload = b"final-chunk"
        path = self._stdout("run-empty-done", b"")
        poll1 = self._output_with_fstat_race(
            "run-empty-done", path, live=False, on_fstat=_append_bytes(payload)
        )
        self.assertEqual(poll1, {"bytes": 0, "lines": [], "complete": True})

        poll2 = self.control._output("run-empty-done", live=False)
        self.assertEqual(poll2, {"bytes": len(payload), "lines": ["final-chunk"], "complete": True})

    def test_nonzero_initial_size_concurrent_append_two_poll_snapshot(self) -> None:
        initial = b"line-1\n"
        added = b"line-2\n"
        total = len(initial) + len(added)
        path = self._stdout("run-grow", initial)
        poll1 = self._output_with_fstat_race(
            "run-grow", path, live=True, on_fstat=_append_bytes(added)
        )
        self.assertEqual(poll1, {"bytes": len(initial), "lines": ["line-1"], "complete": False})

        poll2 = self.control._output("run-grow", live=True)
        self.assertEqual(poll2, {"bytes": total, "lines": ["line-1", "line-2"], "complete": False})

    def test_large_concurrent_append_past_window_never_reports_lower_bound_or_head(self) -> None:
        initial = b"first\n"
        added = b"second\nthird-line\n"
        total = len(initial) + len(added)
        path = self._stdout("run-grow-window", initial)
        with mock.patch.object(adapter, "OUTPUT_TAIL_BYTES", 16):
            poll1 = self._output_with_fstat_race(
                "run-grow-window", path, live=True, on_fstat=_append_bytes(added)
            )
            self.assertEqual(poll1, {"bytes": len(initial), "lines": ["first"], "complete": False})

            poll2 = self.control._output("run-grow-window", live=True)
            self.assertEqual(poll2, {"bytes": total, "lines": ["third-line"], "complete": False})

        huge = b"head-old\nmid\ntail-new\n"
        empty_path = self._stdout("run-empty-huge", b"")
        with mock.patch.object(adapter, "OUTPUT_TAIL_BYTES", 16):
            poll1_empty = self._output_with_fstat_race(
                "run-empty-huge", empty_path, live=True, on_fstat=_append_bytes(huge)
            )
            self.assertEqual(poll1_empty, {"bytes": 0, "lines": [], "complete": False})

            poll2_empty = self.control._output("run-empty-huge", live=True)
            self.assertEqual(
                poll2_empty, {"bytes": len(huge), "lines": ["mid", "tail-new"], "complete": False}
            )

    def test_partial_line_split_across_concurrent_append_both_polls(self) -> None:
        initial = b"line-1\npart"
        added = b"-rest\nline-2\n"
        path = self._stdout("run-partial", initial)
        poll1 = self._output_with_fstat_race(
            "run-partial", path, live=True, on_fstat=_append_bytes(added)
        )
        self.assertEqual(poll1, {"bytes": len(initial), "lines": ["line-1"], "complete": False})

        poll2 = self.control._output("run-partial", live=True)
        self.assertEqual(
            poll2,
            {"bytes": len(initial) + len(added), "lines": ["line-1", "part-rest", "line-2"], "complete": False},
        )

    def test_large_tail_window_static_and_concurrent_append_both_polls(self) -> None:
        with mock.patch.object(adapter, "OUTPUT_TAIL_BYTES", 8):
            aligned_path = self._stdout("run-aligned-static", b"old\n1234567\n")
            aligned_out = self.control._output("run-aligned-static", live=True)
            self.assertEqual(aligned_out, {"bytes": 12, "lines": ["1234567"], "complete": False})

            midline_path = self._stdout("run-midline-static", b"abcdefg\nZZ\n")
            midline_out = self.control._output("run-midline-static", live=True)
            self.assertEqual(midline_out, {"bytes": 11, "lines": ["ZZ"], "complete": False})

            aligned_poll1 = self._output_with_fstat_race(
                "run-aligned-static", aligned_path, live=True, on_fstat=_append_bytes(b"extra\n")
            )
            self.assertEqual(aligned_poll1, {"bytes": 12, "lines": ["1234567"], "complete": False})
            aligned_poll2 = self.control._output("run-aligned-static", live=True)
            self.assertEqual(aligned_poll2, {"bytes": 18, "lines": ["extra"], "complete": False})

            midline_poll1 = self._output_with_fstat_race(
                "run-midline-static", midline_path, live=True, on_fstat=_append_bytes(b"more\n")
            )
            self.assertEqual(midline_poll1, {"bytes": 11, "lines": ["ZZ"], "complete": False})
            midline_poll2 = self.control._output("run-midline-static", live=True)
            self.assertEqual(midline_poll2, {"bytes": 16, "lines": ["ZZ", "more"], "complete": False})

    def test_empty_and_truncated_reads_preserve_non_negative_size(self) -> None:
        self._stdout("run-truly-empty", b"")
        self.assertEqual(
            self.control._output("run-truly-empty", live=True),
            {"bytes": 0, "lines": [], "complete": False},
        )

        trunc_path = self._stdout("run-truncated", b"seed\n")
        trunc_out = self._output_with_fstat_race(
            "run-truncated", trunc_path, live=True, on_fstat=_truncate_file
        )
        self.assertEqual(trunc_out, {"bytes": 5, "lines": [], "complete": False})

    def test_concurrent_live_writer_and_polling_bytes_invariant(self) -> None:
        chunks = [f'{{"seq":{idx}}}\n'.encode("ascii") for idx in range(12)]
        expected_lines = [chunk.decode("ascii").rstrip("\n") for chunk in chunks]
        expected_total = sum(len(chunk) for chunk in chunks)
        self.assertLessEqual(expected_total, adapter.OUTPUT_TAIL_BYTES)
        self.assertLessEqual(len(chunks), adapter.OUTPUT_TAIL_LINES)

        for iteration in range(40):
            run_id = f"run-race-{iteration}"
            path = self._stdout(run_id, b"")
            barrier = threading.Barrier(3)
            stop = threading.Event()
            writer_done = threading.Event()
            errors: list[BaseException] = []
            err_lock = threading.Lock()

            def record_error(exc: BaseException) -> None:
                with err_lock:
                    errors.append(exc)

            def writer() -> None:
                try:
                    barrier.wait(5.0)
                    with open(path, "ab", buffering=0) as handle:
                        for chunk in chunks:
                            if stop.is_set():
                                break
                            handle.write(chunk)
                except BaseException as exc:  # pragma: no cover - surfaced below
                    record_error(exc)
                finally:
                    writer_done.set()

            def poller() -> None:
                try:
                    barrier.wait(5.0)
                    prev_bytes = 0
                    while not stop.is_set():
                        finished = writer_done.is_set()
                        out = self.control._output(run_id, live=True)
                        if not isinstance(out, dict) or "unavailable" in out:
                            raise AssertionError(f"unexpected output payload: {out!r}")
                        if out["complete"] is not False:
                            raise AssertionError(f"expected live complete=False: {out!r}")
                        reported = out["bytes"]
                        if reported < prev_bytes:
                            raise AssertionError(
                                f"byte count regressed from {prev_bytes} to {reported}: {out!r}"
                            )
                        prev_bytes = reported
                        lines = out["lines"]
                        if lines:
                            min_bytes = sum(len(line.encode("utf-8")) + 1 for line in lines)
                            if reported <= 0 or reported < min_bytes:
                                raise AssertionError(
                                    f"stale bytes={reported} for lines={lines!r} (min={min_bytes})"
                                )
                        if finished:
                            break
                except BaseException as exc:  # pragma: no cover - surfaced below
                    record_error(exc)

            threads = [
                threading.Thread(target=writer),
                threading.Thread(target=poller),
                threading.Thread(target=poller),
            ]
            started: list[threading.Thread] = []
            hung: list[str] = []
            try:
                for thread in threads:
                    thread.start()
                    started.append(thread)
                deadline = time.monotonic() + 10.0
                for thread in started:
                    remaining = max(0.0, deadline - time.monotonic())
                    thread.join(remaining)
                hung = [thread.name for thread in started if thread.is_alive()]
            finally:
                stop.set()
                barrier.abort()
                for thread in started:
                    if thread.is_alive():
                        thread.join(5.0)

            self.assertEqual(hung, [], f"worker threads hung on iteration {iteration}: {hung!r}")
            self.assertEqual(errors, [], f"concurrent invariant failed on iteration {iteration}: {errors!r}")
            final = self.control._output(run_id, live=False)
            self.assertEqual(
                final,
                {"bytes": expected_total, "lines": expected_lines, "complete": True},
            )


if __name__ == "__main__":
    unittest.main()
