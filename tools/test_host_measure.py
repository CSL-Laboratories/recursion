#!/usr/bin/env python3
"""Tests for the offline host start-time and memory measurement tool."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("host_measure", ROOT / "tools" / "host_measure.py")
host_measure = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(host_measure)

ROW_NAMES = {"host_start_ms", "host_idle_rss_kib", "host_peak_rss_kib"}
ROW_KEYS = {"name", "status", "detail"}


class HostMeasureTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)

    def invoke_with_reading(self, reading: int) -> tuple[int, list[dict]]:
        """Run the output path with deterministic, injected measurements."""
        fake_run = (1.0, reading, reading, None)
        output = io.StringIO()
        with mock.patch.object(host_measure, "measure_once", return_value=fake_run):
            with contextlib.redirect_stdout(output):
                code = host_measure.main(["--runs", "1", "--idle-s", "0"])
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        return code, rows

    def test_json_shape_and_zero_exit_for_small_and_big_readings(self) -> None:
        for reading in (1, 10**12):
            with self.subTest(reading=reading):
                code, rows = self.invoke_with_reading(reading)
                self.assertEqual(code, 0)
                self.assertEqual({row["name"] for row in rows}, ROW_NAMES)
                self.assertEqual(len(rows), len(ROW_NAMES))
                for row in rows:
                    self.assertEqual(set(row), ROW_KEYS)
                    self.assertIn(row["status"], {"ok", "unavailable"})
                    self.assertIn(sys.executable, row["detail"])
                    self.assertIn("-I", row["detail"])
                    self.assertIn(host_measure.platform.release(), row["detail"])
                    self.assertIn("measured, one host, not a budget", row["detail"])

    def test_child_without_ready_line_is_unavailable_and_ended(self) -> None:
        command = [
            sys.executable, "-I", "-X", "utf8", "-B", "-c",
            "import time; time.sleep(60)",
        ]
        children = []
        original_start = host_measure.start_host

        def remember_child(cmd: list[str]):
            child = original_start(cmd)
            children.append(child)
            return child

        def clean_children() -> None:
            for child in children:
                if child.poll() is None:
                    host_measure.stop_host(child)

        self.addCleanup(clean_children)
        with mock.patch.object(host_measure, "start_host", side_effect=remember_child):
            results = host_measure.measure_runs(
                command, runs=1, idle_s=0, proc_root=self.tmp, ready_timeout_s=0.1,
            )
        rows = host_measure.result_rows(results, command)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].returncode)
        self.assertTrue(all(row["status"] == "unavailable" for row in rows))
        self.assertTrue(all("no ready line within" in row["detail"] for row in rows))

    def test_missing_status_file_makes_only_memory_rows_unavailable(self) -> None:
        command = host_measure.builtin_command()
        results = host_measure.measure_runs(
            command, runs=1, idle_s=0, proc_root=self.tmp, ready_timeout_s=5,
        )
        rows = {row["name"]: row for row in host_measure.result_rows(results, command)}
        self.assertEqual(rows["host_start_ms"]["status"], "ok")
        for name in ("host_idle_rss_kib", "host_peak_rss_kib"):
            self.assertEqual(rows[name]["status"], "unavailable")
            self.assertIn("status file", rows[name]["detail"])
            self.assertIn("measured, one host, not a budget", rows[name]["detail"])

    def test_fake_status_file_supplies_rss_and_peak(self) -> None:
        pid = 4242
        status = self.tmp / str(pid) / "status"
        status.parent.mkdir()
        rss, peak = 123, 456
        status.write_text(
            f"Name:\tfake\nVmRSS:\t{rss} kB\nVmHWM:\t{peak} kB\n",
            encoding="utf-8",
        )
        self.assertEqual(host_measure.read_memory(pid, self.tmp), (rss, peak))

    @unittest.skipUnless(Path("/proc").is_dir(), "requires a real /proc filesystem")
    def test_real_proc_reports_memory_when_available(self) -> None:
        command = host_measure.builtin_command()
        results = host_measure.measure_runs(command, runs=1, idle_s=0, ready_timeout_s=5)
        rows = {row["name"]: row for row in host_measure.result_rows(results, command)}
        self.assertEqual(rows["host_idle_rss_kib"]["status"], "ok")
        self.assertEqual(rows["host_peak_rss_kib"]["status"], "ok")


class FollowUpTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("sh"), "requires a POSIX shell")
    def test_bound_holds_when_a_grandchild_keeps_the_pipe_open(self) -> None:
        command = ["sh", "-c", "sleep 6 & sleep 6"]
        began = time.monotonic()
        results = host_measure.measure_runs(command, runs=1, idle_s=0, ready_timeout_s=1)
        elapsed = time.monotonic() - began
        rows = host_measure.result_rows(results, command)
        self.assertLess(elapsed, 3)
        self.assertTrue(all(row["status"] == "unavailable" for row in rows))

    def test_the_bound_number_is_the_one_given(self) -> None:
        command = [sys.executable, "-I", "-B", "-c", "import time; time.sleep(60)"]
        results = host_measure.measure_runs(command, runs=1, idle_s=0, ready_timeout_s=0.25)
        rows = host_measure.result_rows(results, command)
        self.assertTrue(all("within 0.25 seconds" in row["detail"] for row in rows))

    def test_median_not_maximum_and_partial_success_keeps_the_numbers(self) -> None:
        results = [(10.0, 100, 150, None), (20.0, 200, 250, None), (1000.0, 900, 950, None)]
        rows = {r["name"]: r for r in host_measure.result_rows(results, ["x"])}
        self.assertIn("median_ms=20.000", rows["host_start_ms"]["detail"])
        self.assertIn("range_ms=10.000..1000.000", rows["host_start_ms"]["detail"])
        self.assertIn("median_kib=200.000", rows["host_idle_rss_kib"]["detail"])
        self.assertIn("median_kib=250.000", rows["host_peak_rss_kib"]["detail"])
        partial = results[:2] + [(None, None, None, "child failed")]
        rows = {r["name"]: r for r in host_measure.result_rows(partial, ["x"])}
        for row in rows.values():
            self.assertEqual(row["status"], "ok")
            self.assertIn("successful_runs=2/3", row["detail"])

    def test_the_double_dash_is_not_part_of_the_command(self) -> None:
        fake = (1.0, 1, 1, None)
        with mock.patch.object(host_measure, "measure_once", return_value=fake) as once:
            with contextlib.redirect_stdout(io.StringIO()):
                code = host_measure.main(["--runs", "1", "--idle-s", "0", "--", "stand-in", "arg"])
        self.assertEqual(code, 0)
        self.assertEqual(once.call_args[0][0], ["stand-in", "arg"])

    @unittest.skipUnless(Path("/proc/self/fd/0").exists(), "requires /proc/self/fd")
    def test_the_child_stdin_is_closed(self) -> None:
        program = (
            "import os, time\n"
            "print('ready' if os.readlink('/proc/self/fd/0') == os.devnull else 'stdin-open', flush=True)\n"
            "time.sleep(60)"
        )
        child = host_measure.start_host([sys.executable, "-I", "-B", "-c", program])
        try:
            line = child.stdout.readline()
        finally:
            host_measure.stop_host(child)
            child.stdout.close()
        self.assertEqual(line.strip(), b"ready")


PIPE_SIZE_LINES = (
    "import fcntl, os, sys, time\n"
    "try:\n"
    "    size = fcntl.fcntl(1, getattr(fcntl, 'F_GETPIPE_SZ', 1032))\n"
    "except Exception:\n"
    "    size = 1048576\n"
    "def put(count):\n"
    "    block = b'x' * 65536\n"
    "    while count > 0:\n"
    "        count -= os.write(1, block[:min(count, 65536)])\n"
)


def host_program(body: str) -> list[str]:
    return [sys.executable, "-I", "-B", "-c", PIPE_SIZE_LINES + body]


class DrainTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)

    def test_t1_a_host_that_fills_the_pipe_is_not_measured_while_blocked(self) -> None:
        marker = self.tmp / "written"
        body = (
            "os.write(1, b'ready\\n')\n"
            "put(3 * size)\n"
            f"open({str(marker)!r}, 'w').close()\n"
            "block = b'y' * (32 * 1024 * 1024)\n"
            "time.sleep(60)\n"
        )
        start, rss, peak, error = host_measure.measure_once(
            host_program(body), idle_s=1.5, ready_timeout_s=10,
        )
        self.assertIsNone(error)
        self.assertTrue(marker.exists())
        self.assertGreaterEqual(rss, 32 * 1024)
        self.assertGreaterEqual(peak, rss)

    def test_t2_the_drain_counts_the_bytes_and_keeps_none(self) -> None:
        marker = self.tmp / "written"
        body = (
            "os.write(1, b'ready\\n')\n"
            "put(64 * size)\n"
            f"open({str(marker)!r}, 'w').close()\n"
            "time.sleep(60)\n"
        )
        counts = []
        real = host_measure.drain_output

        def counting(*args, **kwargs):
            total = real(*args, **kwargs)
            counts.append(total)
            return total

        with mock.patch.object(host_measure, "drain_output", counting):
            result = host_measure.measure_once(host_program(body), idle_s=1.5, ready_timeout_s=10)
        self.assertIsNone(result[3])
        self.assertTrue(marker.exists())
        self.assertEqual(len(counts), 1)
        self.assertGreaterEqual(counts[0], 64 * 65536)

    def test_t2_the_drain_holds_one_chunk_at_a_time(self) -> None:
        import gc
        import weakref

        class Chunk(bytearray):
            pass

        class Stream:
            def __init__(self) -> None:
                self.refs: list = []
                self.sizes: list[int] = []
                self.peak_alive = 0
                self.left = 500

            def read1(self, size: int) -> bytes:
                gc.collect()
                alive = sum(1 for ref in self.refs if ref() is not None)
                self.peak_alive = max(self.peak_alive, alive)
                self.sizes.append(size)
                if self.left == 0:
                    return b""
                self.left -= 1
                chunk = Chunk(size)
                self.refs.append(weakref.ref(chunk))
                return chunk

        stream = Stream()
        total = host_measure.drain_output(stream, 1000)
        self.assertEqual(total, 500 * 1000)
        self.assertEqual(set(stream.sizes), {1000})
        self.assertLessEqual(stream.peak_alive, 1)
        gc.collect()
        self.assertEqual(sum(1 for ref in stream.refs if ref() is not None), 0)

    def test_an_error_while_draining_is_not_a_failed_measurement(self) -> None:
        class Broken:
            def read1(self, size: int) -> bytes:
                raise ValueError("boom")

        self.assertEqual(host_measure.drain_output(Broken(), 10), 0)

    def test_t3_a_fragment_then_end_of_output_is_a_failed_start(self) -> None:
        command = host_program("os.write(1, b'rea')\n")
        result = host_measure.measure_once(command, idle_s=0, ready_timeout_s=10)
        self.assertIsNone(result[0])
        self.assertIn("unterminated fragment, not a ready line", result[3])
        rows = {r["name"]: r for r in host_measure.result_rows([result], command)}
        for row in rows.values():
            self.assertEqual(row["status"], "unavailable")
            self.assertIn("unterminated fragment", row["detail"])
        counted = host_measure.result_rows([result, (1.0, 5, 6, None)], command)
        for row in counted:
            self.assertIn("successful_runs=1/2", row["detail"])

    def test_t4_a_line_with_a_newline_is_counted(self) -> None:
        command = host_program("os.write(1, b'ready\\n')\ntime.sleep(60)\n")
        result = host_measure.measure_once(command, idle_s=0.2, ready_timeout_s=10)
        self.assertIsNone(result[3])
        self.assertIsNotNone(result[0])
        self.assertIsNotNone(result[1])

    def test_t5_a_fragment_while_the_host_keeps_running_times_out(self) -> None:
        command = host_program("os.write(1, b'rea')\ntime.sleep(60)\n")
        result = host_measure.measure_once(command, idle_s=0, ready_timeout_s=0.5)
        self.assertEqual(result, (None, None, None, "no ready line within 0.5 seconds"))

    def test_a_slow_line_counts_once_it_is_complete(self) -> None:
        command = host_program(
            "os.write(1, b'rea')\ntime.sleep(0.6)\nos.write(1, b'dy\\n')\ntime.sleep(60)\n"
        )
        result = host_measure.measure_once(command, idle_s=0.2, ready_timeout_s=10)
        self.assertIsNone(result[3])
        self.assertGreaterEqual(result[0], 600)

    def test_a_lone_newline_is_a_ready_line(self) -> None:
        command = host_program("os.write(1, b'\\n')\ntime.sleep(60)\n")
        result = host_measure.measure_once(command, idle_s=0.2, ready_timeout_s=10)
        self.assertIsNone(result[3])

    def test_the_ready_time_is_the_readline_return_not_a_drained_chunk(self) -> None:
        body = (
            "os.write(1, b'ready\\n')\n"
            "time.sleep(1.0)\n"
            "put(2 * size)\n"
            "time.sleep(60)\n"
        )
        result = host_measure.measure_once(host_program(body), idle_s=1.5, ready_timeout_s=10)
        self.assertIsNone(result[3])
        self.assertLess(result[0], 900)

    @unittest.skipUnless(shutil.which("sh"), "requires a POSIX shell")
    def test_bound_holds_with_a_grandchild_and_a_host_that_writes_after_ready(self) -> None:
        command = [
            sys.executable, "-I", "-B", "-c",
            "import os, subprocess, sys, time\n"
            "subprocess.Popen(['sleep', '6'])\n"
            "os.write(1, b'ready\\n')\n"
            "os.write(1, b'x' * 300000)\n"
            "time.sleep(60)\n",
        ]
        began = time.monotonic()
        result = host_measure.measure_once(command, idle_s=0.5, ready_timeout_s=1)
        self.assertLess(time.monotonic() - began, 3)
        self.assertIsNone(result[3])


class DrainPromiseTests(unittest.TestCase):
    """What the drain keeps, and what the reader does once the measurement has ended."""

    # Named bounds of these tests (a guess each, chosen far from the figures they judge).
    WRITTEN_BYTES = 256 * 1024 * 1024  # what the stand-in host writes after its ready line
    KEPT_BOUND_BYTES = 4 * 1024 * 1024  # the most the tool may hold at its peak: 64 default chunks
    WRITE_WAIT_S = 120.0  # the most the test waits for the host to finish writing
    READER_END_S = 5.0  # the most the test waits for the reader to end after the run
    DESCENDANT_LIFE_S = 30.0  # a stand-in descendant ends itself after this long

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)

    def test_k1_the_tools_own_peak_memory_does_not_grow_with_what_the_host_writes(self) -> None:
        # Measured with tracemalloc in this process: it traces every allocation of the reader
        # thread, a list of chunks and one growing buffer of bytes alike, so a drain that keeps
        # its bytes in any form raises the traced peak by what it keeps. The host is a child
        # process and is not traced.
        marker = self.tmp / "written"
        body = (
            "os.write(1, b'ready\\n')\n"
            f"put({self.WRITTEN_BYTES})\n"
            f"open({str(marker)!r}, 'w').close()\n"
            "time.sleep(120)\n"
        )

        def wait_for_the_write(_seconds: float) -> None:
            # The idle time of the run lasts until the host has written everything.
            deadline = time.monotonic() + self.WRITE_WAIT_S
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            time.sleep(0.5)  # the drain reads the last chunks

        clock = types.SimpleNamespace(monotonic=time.monotonic, sleep=wait_for_the_write)
        tracemalloc.start()
        try:
            base, _ = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            began = time.monotonic()
            with mock.patch.object(host_measure, "time", clock):
                result = host_measure.measure_once(
                    host_program(body), idle_s=1.0, ready_timeout_s=10,
                )
            took = time.monotonic() - began
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        print(f"k1: {self.WRITTEN_BYTES >> 20} MiB drained in {took:.1f} s, "
              f"traced peak {(peak - base) / 1024:.0f} KiB", file=sys.stderr)
        self.assertIsNone(result[3])
        self.assertTrue(marker.exists(), "the host did not finish writing")
        self.assertLess(peak - base, self.KEPT_BOUND_BYTES)

    @unittest.skipUnless(os.path.isdir("/proc/self/fd"), "requires /proc/self/fd")
    def test_k2_the_reader_ends_and_the_read_end_is_shut_once_the_run_is_over(self) -> None:
        # The module promises: once the run is over the reader stops draining at the next
        # chunk and shuts the read end itself. A descendant that keeps writing gives it that
        # chunk; a descendant that stays silent keeps the reader inside its read (known, not
        # promised, and not tested here).
        pidfile = self.tmp / "descendant"
        descendant = (
            "import os, time\n"
            f"end = time.monotonic() + {self.DESCENDANT_LIFE_S}\n"
            "while time.monotonic() < end:\n"
            "    os.write(1, b'x' * 1024)\n"
            "    time.sleep(0.01)\n"
        )
        body = (
            "import subprocess\n"
            f"child = subprocess.Popen([sys.executable, '-I', '-B', '-c', {descendant!r}],"
            " stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            f"open({str(pidfile)!r}, 'w').write(str(child.pid))\n"
            "os.write(1, b'ready\\n')\n"
            "time.sleep(120)\n"
        )

        def end_descendant() -> None:
            try:
                os.kill(int(pidfile.read_text()), 9)
            except (OSError, ValueError):
                pass

        self.addCleanup(end_descendant)
        threads_before = threading.active_count()
        fds_before = len(os.listdir("/proc/self/fd"))
        result = host_measure.measure_once(
            host_program(body), idle_s=0.3, ready_timeout_s=10, reader_join_s=0.2,
        )
        self.assertIsNone(result[3])
        descendant_pid = int(pidfile.read_text())
        os.kill(descendant_pid, 0)  # the descendant is still alive and still writing
        deadline = time.monotonic() + self.READER_END_S
        while time.monotonic() < deadline:
            threads = threading.active_count()
            fds = len(os.listdir("/proc/self/fd"))
            if threads == threads_before and fds == fds_before:
                break
            time.sleep(0.05)
        self.assertEqual(threads, threads_before, "the reader thread is still running")
        self.assertEqual(fds, fds_before, "the read end of the pipe is still open")


@unittest.skipUnless(os.path.isdir("/proc/self/fd"), "requires /proc/self/fd")
class NothingIsLeftTests(unittest.TestCase):
    """After every run the tool has the threads and the open descriptors it had before it."""

    # Named bounds of these tests (a guess each, chosen far from the figures they judge).
    DESCENDANT_LIFE_S = 20.0  # a stand-in descendant ends itself after this long
    DESCENDANT_WRITE_EVERY_S = 0.3  # a writing descendant writes 1 KiB this often
    READY_TIME_TOLERANCE_MS = 25.0  # the most the ready time may move when the host writes at once
    READY_TIME_RUNS = 3  # runs of each host; the least start time of each is compared
    WRITTEN_BYTES = 256 * 1024 * 1024  # what the host of the process-memory test writes
    PROCESS_PEAK_BOUND_KIB = 64 * 1024  # the most the measuring process may reach at its peak
    CHILD_TIMEOUT_S = 180.0  # the most the measuring process of that test may run

    SILENT = "import time\ntime.sleep({life})\n"
    WRITING = (
        "import os, time\n"
        "end = time.monotonic() + {life}\n"
        "while time.monotonic() < end:\n"
        "    os.write(1, b'x' * 1024)\n"
        "    time.sleep({every})\n"
    )

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)
        self.pidfile = self.tmp / "descendant"
        self.addCleanup(self.end_descendant)

    def end_descendant(self) -> None:
        try:
            os.kill(int(self.pidfile.read_text()), 9)
        except (OSError, ValueError):
            pass

    def with_descendant(self, descendant: str, after: str) -> list[str]:
        """A host that starts a descendant holding its stdout, then runs `after`."""
        source = descendant.format(life=self.DESCENDANT_LIFE_S, every=self.DESCENDANT_WRITE_EVERY_S)
        return host_program(
            "import subprocess\n"
            f"child = subprocess.Popen([sys.executable, '-I', '-B', '-c', {source!r}],"
            " stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
            f"with open({str(self.pidfile)!r}, 'w') as f: f.write(str(child.pid))\n"
            + after
        )

    def descendant_alive(self) -> bool:
        try:
            os.kill(int(self.pidfile.read_text()), 0)
        except (OSError, ValueError):
            return False
        return True

    def measure_and_count(self, command: list[str], **options) -> tuple:
        """Run measure_once; hold that threads, descriptors and the read end are as before."""
        handles = []
        original_start = host_measure.start_host

        def keep_handle(cmd: list[str]):
            child = original_start(cmd)
            handles.append(child)
            return child

        def release() -> None:
            self.end_descendant()
            for child in handles:
                if child.poll() is None:
                    host_measure.stop_host(child)
                if not child.stdout.closed:
                    child.stdout.close()

        self.addCleanup(release)
        threads_before = set(threading.enumerate())
        fds_before = sorted(os.listdir("/proc/self/fd"))
        with mock.patch.object(host_measure, "start_host", side_effect=keep_handle):
            result = host_measure.measure_once(command, **options)
        threads_after = set(threading.enumerate())
        fds_after = sorted(os.listdir("/proc/self/fd"))
        closed = [child.stdout.closed for child in handles]
        descendant_alive = self.descendant_alive()
        self.assertEqual(len(handles), 1)
        self.assertEqual(closed, [True], "the read end of the pipe is still open")
        self.assertEqual(threads_after - threads_before, set(), "a reader thread is still running")
        self.assertEqual(fds_after, fds_before, "a descriptor is still open")
        return result, descendant_alive

    def test_nothing_is_left_after_a_good_run_with_a_silent_descendant(self) -> None:
        command = self.with_descendant(self.SILENT, "os.write(1, b'ready\\n')\ntime.sleep(120)\n")
        result, alive = self.measure_and_count(command, idle_s=0.2, ready_timeout_s=10)
        self.assertIsNone(result[3])
        self.assertTrue(alive, "the descendant should still hold the pipe")

    def test_nothing_is_left_after_a_good_run_with_a_descendant_that_keeps_writing(self) -> None:
        command = self.with_descendant(self.WRITING, "os.write(1, b'ready\\n')\ntime.sleep(120)\n")
        result, alive = self.measure_and_count(command, idle_s=0.2, ready_timeout_s=10)
        self.assertIsNone(result[3])
        self.assertTrue(alive, "the descendant should still hold the pipe")

    def test_nothing_is_left_after_a_timed_out_start_with_a_silent_descendant(self) -> None:
        command = self.with_descendant(self.SILENT, "time.sleep(120)\n")
        result, alive = self.measure_and_count(command, idle_s=0, ready_timeout_s=1)
        self.assertEqual(result, (None, None, None, "no ready line within 1 seconds"))
        self.assertTrue(alive, "the descendant should still hold the pipe")

    def test_nothing_is_left_after_a_fragment(self) -> None:
        # A fragment and then the end of the output (nothing holds the pipe).
        result, _ = self.measure_and_count(
            host_program("os.write(1, b'rea')\n"), idle_s=0, ready_timeout_s=10,
        )
        self.assertIn("unterminated fragment, not a ready line", result[3])
        # A fragment, and the host ends while a silent descendant holds the pipe.
        command = self.with_descendant(self.SILENT, "os.write(1, b'rea')\n")
        result, alive = self.measure_and_count(command, idle_s=0, ready_timeout_s=1)
        self.assertEqual(result, (None, None, None, "no ready line within 1 seconds"))
        self.assertTrue(alive, "the descendant should still hold the pipe")

    def test_the_ready_time_does_not_move_when_the_host_writes_at_once(self) -> None:
        quiet = host_program("os.write(1, b'ready\\n')\ntime.sleep(120)\n")
        loud = host_program(
            "os.write(1, b'ready\\n')\n"
            "put(1024 * 1024)\n"
            "for _ in range(10):\n"
            "    time.sleep(0.1)\n"
            "    put(65536)\n"
            "time.sleep(120)\n"
        )
        starts: dict[str, list[float]] = {"quiet": [], "loud": []}
        for _ in range(self.READY_TIME_RUNS):
            for name, command in (("quiet", quiet), ("loud", loud)):
                result = host_measure.measure_once(command, idle_s=0.2, ready_timeout_s=10)
                self.assertIsNone(result[3])
                starts[name].append(result[0])
        quiet_ms, loud_ms = min(starts["quiet"]), min(starts["loud"])
        print(f"ready time: quiet {quiet_ms:.2f} ms, loud {loud_ms:.2f} ms", file=sys.stderr)
        self.assertLess(abs(loud_ms - quiet_ms), self.READY_TIME_TOLERANCE_MS)

    @unittest.skipUnless(os.path.isfile("/proc/self/status"), "requires /proc/self/status")
    def test_the_measuring_process_does_not_grow_with_what_the_host_writes(self) -> None:
        # The tool runs in a child process of its own; its peak resident size (VmHWM) is read
        # by that process when the run is over. Every page the tool keeps counts here, whatever
        # holds it (a list, one buffer, a memory map). A temporary file on disk is not memory
        # of the process and is not counted.
        marker = self.tmp / "written"
        host = host_program(
            "os.write(1, b'ready\\n')\n"
            f"put({self.WRITTEN_BYTES})\n"
            f"open({str(marker)!r}, 'w').close()\n"
            "time.sleep(120)\n"
        )
        measuring = (
            "import importlib.util, json, sys, time, types\n"
            "tool, marker, host = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])\n"
            "spec = importlib.util.spec_from_file_location('host_measure', tool)\n"
            "hm = importlib.util.module_from_spec(spec)\n"
            "spec.loader.exec_module(hm)\n"
            "import os\n"
            "def peak():\n"
            "    for line in open('/proc/self/status'):\n"
            "        if line.startswith('VmHWM:'):\n"
            "            return int(line.split()[1])\n"
            "def wait_for_the_write(_seconds):\n"
            "    deadline = time.monotonic() + 120\n"
            "    while not os.path.exists(marker) and time.monotonic() < deadline:\n"
            "        time.sleep(0.05)\n"
            "    time.sleep(0.5)\n"
            "hm.time = types.SimpleNamespace(monotonic=time.monotonic, sleep=wait_for_the_write)\n"
            "before = peak()\n"
            "result = hm.measure_once(host, idle_s=1.0, ready_timeout_s=10)\n"
            "print(json.dumps({'before': before, 'after': peak(), 'error': result[3],"
            " 'written': os.path.exists(marker)}))\n"
        )
        options = [f"-X{key}={value}" for key, value in sys._xoptions.items() if key == "gil"]
        done = subprocess.run(
            [sys.executable, "-I", "-B", *options, "-c", measuring,
             str(ROOT / "tools" / "host_measure.py"), str(marker), json.dumps(host)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=self.CHILD_TIMEOUT_S,
        )
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        figures = json.loads(done.stdout.strip().splitlines()[-1])
        print(f"measuring process: peak {figures['before']} KiB before, "
              f"{figures['after']} KiB after {self.WRITTEN_BYTES >> 20} MiB", file=sys.stderr)
        self.assertIsNone(figures["error"])
        self.assertTrue(figures["written"], "the host did not finish writing")
        self.assertLess(figures["after"], self.PROCESS_PEAK_BOUND_KIB)


    def children(self) -> list[int]:
        """The processes whose parent is the process of these tests."""
        found = []
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                stat = Path("/proc", entry, "stat").read_text()
            except OSError:
                continue
            if int(stat.rpartition(")")[2].split()[1]) == os.getpid():
                found.append(int(entry))
        return sorted(found)

    def test_nothing_is_left_when_the_reader_cannot_start(self) -> None:
        # The stand-in raises what Python raises when no more threads can be started.
        children_before = self.children()
        command = host_program("os.write(1, b'ready\\n')\ntime.sleep(120)\n")
        refused = RuntimeError("can't start new thread")
        with mock.patch.object(host_measure.threading.Thread, "start", side_effect=refused):
            result, _ = self.measure_and_count(command, idle_s=0, ready_timeout_s=10)
        self.assertEqual(result, (
            None, None, None, "cannot start the reader of the host's output: can't start new thread",
        ))
        self.assertEqual(self.children(), children_before, "the host is still running")

    def test_a_pair_of_waits_that_could_leave_the_reader_is_refused_before_anything_starts(
        self,
    ) -> None:
        wait_s = host_measure.READER_WAIT_S
        pairs = (
            (0.0, wait_s), (0.1, 1.0), (wait_s, wait_s), (0.5, -1.0),
            (float("nan"), wait_s), (float("inf"), wait_s), (0.5, float("nan")),
            (threading.TIMEOUT_MAX * 2, wait_s),
        )
        threads_before = set(threading.enumerate())
        fds_before = sorted(os.listdir("/proc/self/fd"))
        children_before = self.children()
        started = AssertionError("a host was started")
        for join_s, pair_wait_s in pairs:
            for run in (host_measure.measure_once, host_measure.measure_runs):
                with self.subTest(run=run.__name__, reader_join_s=join_s, reader_wait_s=pair_wait_s):
                    with mock.patch.object(host_measure, "start_host", side_effect=started) as start:
                        with self.assertRaises(ValueError) as refusal:
                            run(
                                host_program("os.write(1, b'ready\\n')\n"), idle_s=0,
                                ready_timeout_s=1, reader_join_s=join_s, reader_wait_s=pair_wait_s,
                            )
                    start.assert_not_called()
                    words = str(refusal.exception)
                    self.assertIn(f"reader_join_s is {join_s:g} seconds", words)
                    self.assertIn(f"reader_wait_s is {pair_wait_s:g} seconds", words)
                    self.assertIn("Nothing was started", words)
        self.assertEqual(set(threading.enumerate()), threads_before)
        self.assertEqual(sorted(os.listdir("/proc/self/fd")), fds_before)
        self.assertEqual(self.children(), children_before)
        # The pairs the tool and its tests use are accepted.
        host_measure.check_reader_waits(host_measure.READER_JOIN_S, host_measure.READER_WAIT_S)
        host_measure.check_reader_waits(0.2, host_measure.READER_WAIT_S)
        # Each refusal names its own cause; a value that is not finite keeps its own.
        with self.assertRaises(ValueError) as refusal:
            host_measure.check_reader_waits(float("inf"), wait_s)
        self.assertIn("reader_join_s is not a finite number.", str(refusal.exception))
        self.assertNotIn("reader_join_s is above", str(refusal.exception))
        # The join's limit is the interpreter's own, read when the check runs: the longest
        # join it allows is accepted, a longer one is refused with the limit in the words.
        limit_s = threading.TIMEOUT_MAX
        host_measure.check_reader_waits(limit_s, wait_s)
        with self.assertRaises(ValueError) as refusal:
            host_measure.check_reader_waits(limit_s * 2, wait_s)
        self.assertIn(
            f"reader_join_s is above {limit_s:.15g} seconds, the longest wait for a thread "
            "this interpreter allows (threading.TIMEOUT_MAX)", str(refusal.exception),
        )
        with mock.patch.object(host_measure.threading, "TIMEOUT_MAX", 10.0):
            host_measure.check_reader_waits(10.0, wait_s)
            with self.assertRaises(ValueError) as refusal:
                host_measure.check_reader_waits(10.5, wait_s)
        self.assertIn("reader_join_s is above 10 seconds", str(refusal.exception))

    def test_nothing_is_left_after_a_good_run_at_the_longest_join_the_tool_accepts(self) -> None:
        # reader_join_s at the interpreter's own limit: the join does not overflow.
        command = self.with_descendant(self.SILENT, "os.write(1, b'ready\\n')\ntime.sleep(120)\n")
        result, alive = self.measure_and_count(
            command, idle_s=0.2, ready_timeout_s=10, reader_join_s=threading.TIMEOUT_MAX,
        )
        self.assertIsNone(result[3])
        self.assertTrue(alive, "the descendant should still hold the pipe")


if __name__ == "__main__":
    unittest.main()
