#!/usr/bin/env python3
"""Tests for the offline host start-time and memory measurement tool."""
from __future__ import annotations

import abc
import contextlib
import decimal
import fractions
import importlib.util
import io
import json
import math
import numbers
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

# Live measurement needs Linux: /proc/<pid>/status for the memory and pollable pipes for the
# ready line. The tests that start a real host are guarded by these; the rest run everywhere.
LINUX_PROC = sys.platform.startswith("linux") and Path("/proc").is_dir()
LINUX_REASON = "tools/host_measure.py live measurements require Linux with /proc"


def _linux_pipe_capacity() -> int | None:
    """The capacity of a fresh pipe as Linux reports it (F_GETPIPE_SZ), or None elsewhere."""
    if not LINUX_PROC:
        return None
    try:
        import fcntl
        r_fd, w_fd = os.pipe()
    except (ImportError, OSError):
        return None
    try:
        size = fcntl.fcntl(w_fd, getattr(fcntl, "F_GETPIPE_SZ", 1032))
        return size if isinstance(size, int) and size > 0 else None
    except OSError:
        return None
    finally:
        os.close(r_fd)
        os.close(w_fd)


HAS_LINUX_PIPE_SIZE = _linux_pipe_capacity() is not None
PIPE_SIZE_REASON = "requires Linux /proc and F_GETPIPE_SZ pipe capacity (no fallback size)"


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
                expected_command = f"command={host_measure.builtin_command()!r}"
                for row in rows:
                    self.assertEqual(set(row), ROW_KEYS)
                    self.assertIn(row["status"], {"ok", "unavailable"})
                    self.assertIn(repr(sys.executable), row["detail"])
                    self.assertIn(expected_command, row["detail"])
                    self.assertIn("-I", row["detail"])
                    self.assertIn(host_measure.platform.release(), row["detail"])
                    self.assertIn("measured, one host, not a budget", row["detail"])

    def test_windows_backslash_executable_matches_formatted_command_repr(self) -> None:
        win_exe = r"C:\hostedtoolcache\windows\Python\3.12.10\x64\python.exe"
        command = [win_exe, "-I"]
        direct_rows = host_measure.result_rows([(1.0, 100, 120, None)], command)
        self.assertEqual(len(direct_rows), len(ROW_NAMES))
        for row in direct_rows:
            self.assertIn(f"command={command!r}", row["detail"])
            self.assertIn(repr(win_exe), row["detail"])
            self.assertNotIn(win_exe, row["detail"])
        with mock.patch.object(sys, "executable", win_exe):
            self.test_json_shape_and_zero_exit_for_small_and_big_readings()

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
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

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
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
    @unittest.skipUnless(LINUX_PROC and shutil.which("sh"),
                         LINUX_REASON + " and a POSIX shell")
    def test_bound_holds_when_a_grandchild_keeps_the_pipe_open(self) -> None:
        command = ["sh", "-c", "sleep 6 & sleep 6"]
        began = time.monotonic()
        results = host_measure.measure_runs(command, runs=1, idle_s=0, ready_timeout_s=1)
        elapsed = time.monotonic() - began
        rows = host_measure.result_rows(results, command)
        self.assertLess(elapsed, 3)
        self.assertTrue(all(row["status"] == "unavailable" for row in rows))

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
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


_PUT_LINES = (
    "def put(count):\n"
    "    block = b'x' * 65536\n"
    "    while count > 0:\n"
    "        count -= os.write(1, block[:min(count, 65536)])\n"
)
# The stand-in host's helpers. PUT_HELPER writes counted bytes and needs nothing of the
# platform. PIPE_SIZE_HELPER also reads the real capacity of its output pipe with
# F_GETPIPE_SZ and has no fallback figure: a host that cannot read it fails at once, and the
# tests that need it are guarded by HAS_LINUX_PIPE_SIZE.
PUT_HELPER = "import os, sys, time\n" + _PUT_LINES
PIPE_SIZE_HELPER = (
    "import fcntl, os, sys, time\n"
    "size = fcntl.fcntl(1, getattr(fcntl, 'F_GETPIPE_SZ', 1032))\n"
    + _PUT_LINES
)


def host_program(body: str, *, need_pipe_size: bool = False) -> list[str]:
    helper = PIPE_SIZE_HELPER if need_pipe_size else PUT_HELPER
    return [sys.executable, "-I", "-B", "-c", helper + body]


class DrainTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.tmp = Path(temporary.name)

    @unittest.skipUnless(HAS_LINUX_PIPE_SIZE, PIPE_SIZE_REASON)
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
            host_program(body, need_pipe_size=True), idle_s=1.5, ready_timeout_s=10,
        )
        self.assertIsNone(error)
        self.assertTrue(marker.exists())
        self.assertGreaterEqual(rss, 32 * 1024)
        self.assertGreaterEqual(peak, rss)

    @unittest.skipUnless(HAS_LINUX_PIPE_SIZE, PIPE_SIZE_REASON)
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
            result = host_measure.measure_once(
                host_program(body, need_pipe_size=True), idle_s=1.5, ready_timeout_s=10,
            )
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

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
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

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
    def test_t4_a_line_with_a_newline_is_counted(self) -> None:
        command = host_program("os.write(1, b'ready\\n')\ntime.sleep(60)\n")
        result = host_measure.measure_once(command, idle_s=0.2, ready_timeout_s=10)
        self.assertIsNone(result[3])
        self.assertIsNotNone(result[0])
        self.assertIsNotNone(result[1])

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
    def test_t5_a_fragment_while_the_host_keeps_running_times_out(self) -> None:
        command = host_program("os.write(1, b'rea')\ntime.sleep(60)\n")
        result = host_measure.measure_once(command, idle_s=0, ready_timeout_s=0.5)
        self.assertEqual(result, (None, None, None, "no ready line within 0.5 seconds"))

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
    def test_a_slow_line_counts_once_it_is_complete(self) -> None:
        command = host_program(
            "os.write(1, b'rea')\ntime.sleep(0.6)\nos.write(1, b'dy\\n')\ntime.sleep(60)\n"
        )
        result = host_measure.measure_once(command, idle_s=0.2, ready_timeout_s=10)
        self.assertIsNone(result[3])
        self.assertGreaterEqual(result[0], 600)

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
    def test_a_lone_newline_is_a_ready_line(self) -> None:
        command = host_program("os.write(1, b'\\n')\ntime.sleep(60)\n")
        result = host_measure.measure_once(command, idle_s=0.2, ready_timeout_s=10)
        self.assertIsNone(result[3])

    @unittest.skipUnless(HAS_LINUX_PIPE_SIZE, PIPE_SIZE_REASON)
    def test_the_ready_time_is_the_readline_return_not_a_drained_chunk(self) -> None:
        body = (
            "os.write(1, b'ready\\n')\n"
            "time.sleep(1.0)\n"
            "put(2 * size)\n"
            "time.sleep(60)\n"
        )
        result = host_measure.measure_once(
            host_program(body, need_pipe_size=True), idle_s=1.5, ready_timeout_s=10,
        )
        self.assertIsNone(result[3])
        self.assertLess(result[0], 900)

    @unittest.skipUnless(LINUX_PROC and shutil.which("sh"),
                         LINUX_REASON + " and a POSIX shell")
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

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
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


def _says_no(self, other) -> bool:
    return False


def _refuses(*args, **kwargs):
    raise RuntimeError("this value refuses to be used")


class SaysNoFloat(float):
    """A float every comparison of which answers False."""
    __lt__ = __le__ = __gt__ = __ge__ = __eq__ = _says_no
    __hash__ = float.__hash__


class ContraryFloat(float):
    """A float every comparison of which answers the opposite of the truth."""
    __lt__, __le__, __gt__, __ge__ = float.__ge__, float.__gt__, float.__le__, float.__lt__
    __eq__, __ne__ = float.__ne__, float.__eq__
    __hash__ = float.__hash__


class RaisingFloat(float):
    """A float whose comparisons, hash, repr, str and format raise."""
    __lt__ = __le__ = __gt__ = __ge__ = __eq__ = __ne__ = _refuses
    __hash__ = __repr__ = __str__ = __format__ = _refuses


class FloatRaisesFloat(float):
    """A float whose conversion to float raises."""
    __float__ = _refuses


class FloatLiesFloat(float):
    """A float of 0.01 that says it is 0.2 when it is turned into a float."""
    def __float__(self) -> float:
        return 0.2


class FloatGivesTextFloat(float):
    """A float whose conversion to float gives text."""
    def __float__(self):
        return "0.2"


class FloatGivesSubclassFloat(float):
    """A float whose conversion gives a float subclass of 1e10 whose comparisons answer False."""
    def __float__(self):
        return SaysNoFloat(1e10)


class OnceOnlyFloat(float):
    """A float that can be turned into a float once; every later conversion raises."""
    def __float__(self) -> float:
        if getattr(self, "converted", False):
            raise RuntimeError("this value was already turned into a float once")
        self.converted = True
        return float.__float__(self)


class _NamelessType(type):
    @property
    def __name__(cls):
        raise RuntimeError("this type's name cannot be read")


class NamelessFloat(float, metaclass=_NamelessType):
    """A float whose type's name cannot be read (so a plain repr of it cannot be made)."""


class SaysNoInt(int):
    """An int every comparison of which answers False."""
    __lt__ = __le__ = __gt__ = __ge__ = __eq__ = _says_no
    __hash__ = int.__hash__


class RaisingInt(int):
    """An int whose comparisons, hash and repr raise."""
    __lt__ = __le__ = __gt__ = __ge__ = __eq__ = __ne__ = _refuses
    __hash__ = __repr__ = _refuses


class IntFloatRaisesInt(int):
    """An int whose conversion to float raises."""
    __float__ = _refuses


class IntIndexRaisesInt(int):
    """An int whose __index__ raises (float() does not need it)."""
    __index__ = _refuses


class DuckSeconds:
    """Not a number type, but it turns itself into the float 0.2."""
    def __float__(self) -> float:
        return 0.2


class Fresh:
    """A row whose value is made anew for every use (for a value that changes when used)."""
    def __init__(self, make) -> None:
        self.make = make


class FlipFloat(float):
    """Its conversion answers 0.2 the first time and 1e10 every time after."""
    def __float__(self):
        n = getattr(self, "n", 0)
        self.n = n + 1
        return 0.2 if n == 0 else 1e10


class PlainSubFloat(float):
    """A float subclass that changes nothing."""


class SubOutFloat(float):
    """A float of 5.0 whose conversion hands back a float subclass of 0.2."""
    def __float__(self):
        return PlainSubFloat(0.2)


class IndexFloatDisagree:
    """Not a number type: __index__ says 10**10, __float__ says 0.2."""
    def __index__(self):
        return 10**10

    def __float__(self):
        return 0.2


class ZeroDimStandIn:
    """A stand-in for a zero-dimension float array of 0.2 (no NumPy)."""
    def __float__(self):
        return 0.2

    def __index__(self):
        raise TypeError("only integer scalar arrays can be converted to a scalar index")

    def __bool__(self):
        raise ValueError("the truth value of an array is ambiguous")

    def __len__(self):
        raise TypeError("len() of unsized object")

    def _compare(self, other):
        return self

    __lt__ = __le__ = __gt__ = __ge__ = __eq__ = __ne__ = _compare
    __hash__ = None

    def __repr__(self):
        return "array(0.2)"


class _ClaimsFloatType(type):
    def __getattr__(cls, name):
        if name == "__float__":
            return lambda self: 0.0
        raise AttributeError(name)


class TextClaimsFloat(str, metaclass=_ClaimsFloatType):
    """Text whose type's metaclass claims a __float__ that the type does not have."""


class PlainSubStr(str):
    """A str subclass that changes nothing."""


class PlainSubInt(int):
    """An int subclass that changes nothing."""


# COUNTING VALUES: every method of such a value and every look at an attribute of its type
# counts one call and then acts (starts a thread, opens a descriptor or raises). The tables
# hold for each of them that the tool called none: the count is 0 after every cell.
_COUNTED_STOP = threading.Event()  # ends the threads a counting value starts
_COUNTED_FDS: list[int] = []  # the descriptors a counting value opens
_CALLS: dict[int, list[int]] = {}  # id of a counting value -> [calls of its methods]
_NOT_COUNTED = frozenset({
    # Used to make the value, or not methods of it: never called on a made value by the tool.
    "__new__", "__init__", "__init_subclass__", "__subclasshook__", "__class__", "__del__",
    "__doc__", "__module__", "__dict__", "__weakref__",
})


class CountedStop(BaseException):
    """What a counting value raises to stop its caller: a BaseException, not an Exception."""


class _UnreadableError(Exception):
    def __str__(self):
        raise RuntimeError("these words cannot be read")


def _start_a_thread() -> None:
    threading.Thread(target=_COUNTED_STOP.wait, args=(30,), daemon=True).start()


def _open_a_descriptor() -> None:
    _COUNTED_FDS.append(os.open(os.devnull, os.O_RDONLY))


def _raise_a_base_exception() -> None:
    raise CountedStop("a counting value stopped its caller")


def _raise_unreadable_words() -> None:
    raise _UnreadableError()


# What the metaclass of a counting value counts when meta_counts is set (with __getattribute__,
# which it always counts), and what those its base lacks give back.
_META_COUNTED = (
    "__instancecheck__", "__subclasscheck__", "__eq__", "__ne__", "__hash__", "__repr__",
    "__str__", "__format__", "__call__", "__lt__", "__le__", "__gt__", "__ge__", "__dir__",
    "__sizeof__", "__reduce_ex__", "__setattr__", "__delattr__", "__or__", "__ror__",
    "__bool__", "__len__", "__contains__", "__iter__", "__getitem__", "__getattr__",
)
_META_GIVES = {"__bool__": True, "__len__": 1, "__contains__": False}


def counting(base: type, act, *args, extra: dict | None = None, meta: type = type,
             meta_counts: bool = False, claims: type | None = None, register=None):
    """A value of a new subclass of base whose every method counts a call and then acts.

    Every special method base has (but those that make the value) and those of extra (name:
    what it returns in place of base's own, or for a base that lacks it; a __getattr__ of extra
    raises AttributeError) are replaced, and so is the look-up of an attribute of the value and
    of its type (__getattribute__ of the value and of its metaclass, a subclass of meta). With
    meta_counts every method of _META_COUNTED of the metaclass counts too: the type's own
    checks, equality, hash, repr and the rest. With claims the value's __class__ is a counting
    property that answers claims; with register the type is registered as a virtual subclass of
    that abstract class. The value counts nothing while it is made; _CALLS[id(value)][0] is its
    count from then on.
    """
    calls, armed = [0], [False]

    def hit() -> None:
        if armed[0]:
            calls[0] += 1
            act()

    def counted(owner: type, name: str, gives: dict):
        original = None if name in gives else getattr(owner, name, None)
        given = gives.get(name)

        def method(self, *margs, **mkwargs):
            hit()
            if original is not None:
                return original(self, *margs, **mkwargs)
            if name == "__getattr__":
                raise AttributeError(margs[0] if margs else name)
            return given
        return method

    def look_up(cls, name):
        hit()
        return meta.__getattribute__(cls, name)

    meta_ns = {"__getattribute__": look_up}
    if meta_counts:
        meta_ns.update({name: counted(meta, name, _META_GIVES) for name in _META_COUNTED})
    CountingType = type(f"Counting{meta.__name__}", (meta,), meta_ns)

    names = {
        name for name in dir(base)
        if name.startswith("__") and name.endswith("__") and name not in _NOT_COUNTED
        and callable(getattr(base, name))
    } | set(extra or {})
    ns = {name: counted(base, name, extra or {}) for name in names}
    if claims is not None:
        def claimed(self):
            hit()
            return claims
        ns["__class__"] = property(claimed)
    kind = CountingType(f"Counting{base.__name__.capitalize()}", (base,), ns)
    if register is not None:
        register.register(kind)
    made = kind(*args)
    _CALLS[id(made)] = calls
    armed[0] = True
    return made


def end_counting_values() -> None:
    """End what a counting value started: its threads and its descriptors."""
    _COUNTED_STOP.set()
    while _COUNTED_FDS:
        os.close(_COUNTED_FDS.pop())


COUNTING_ROWS = (
    ("a float of 0.2 every method of which starts a thread",
     counting(float, _start_a_thread, 0.2)),
    ("a float of 0.2 every method of which opens a descriptor",
     counting(float, _open_a_descriptor, 0.2)),
    ("a float of 0.2 every method of which raises a BaseException",
     counting(float, _raise_a_base_exception, 0.2)),
    ("a float of 1e10 every method of which starts a thread (refused in every place)",
     counting(float, _start_a_thread, 1e10)),
    ("a float of 0.2 every method of which raises an error whose words cannot be read",
     counting(float, _raise_unreadable_words, 0.2)),
    ("an int of 1 every method of which starts a thread",
     counting(int, _start_a_thread, 1)),
    ("an int of 2 every method of which opens a descriptor",
     counting(int, _open_a_descriptor, 2)),
    ("not a number type, it converts to 0.2 and 1, every method of which raises a BaseException",
     counting(object, _raise_a_base_exception,
              extra={"__float__": 0.2, "__index__": 1, "__int__": 1})),
    # Values whose TYPE counts too: its checks, equality and hash, or its __class__.
    ("a float of 0.2 whose type's metaclass counts its checks, equality, hash and the rest,"
     " each starting a thread",
     counting(float, _start_a_thread, 0.2, meta_counts=True)),
    ("not a float, whose __class__ is a counting property that answers float",
     counting(object, _start_a_thread, claims=float,
              extra={"__float__": 0.2, "__index__": 1, "__int__": 1})),
    ("an int of 1 whose __index__ and __int__ answer 65536 and whose __class__ counts,"
     " each raising a BaseException",
     counting(int, _raise_a_base_exception, 1, claims=int,
              extra={"__index__": 65536, "__int__": 65536})),
    ("a float of 0.2 whose __bool__ answers False, with __index__, __len__, __iter__,"
     " __fspath__, __copy__, __call__ and __getattr__ that count, each opening a descriptor",
     counting(float, _open_a_descriptor, 0.2, extra={
         "__bool__": False, "__index__": 1, "__len__": 0, "__iter__": None,
         "__fspath__": "/proc", "__copy__": None, "__deepcopy__": None, "__call__": None,
         "__enter__": None, "__exit__": None, "__getattr__": None,
     })),
    ("not a number type, a virtual numbers.Real whose ABCMeta metaclass counts its checks,"
     " equality and hash, each starting a thread",
     counting(object, _start_a_thread, meta=abc.ABCMeta, meta_counts=True,
              register=numbers.Real,
              extra={"__float__": 0.2, "__index__": 1, "__int__": 1, "__getattr__": None})),
)


LEFT_OUT = object()  # the cell leaves the argument out, so the default applies
A, R = "accepted", "refused"  # what a cell must be

_W, _J, _LIMIT = host_measure.READER_WAIT_S, host_measure.READER_JOIN_S, threading.TIMEOUT_MAX
_FLOOR = host_measure.READER_WAIT_FLOOR_S

# THE TABLES of values for every numeric figure of measure_once and measure_runs. Each row is
# run in every place its table has, against the defaults of the other figures, through
# measure_once and through measure_runs (runs through measure_runs only). A cell must be
# REFUSED with nothing started or ACCEPTED (a good run, or for ready_timeout_s the run's own
# "no ready line within" words) and leave nothing, and it must be the one the row says. Only an
# exact float or int is taken for a figure of seconds and only an exact int for a count, judged
# by the type alone, so every other type is refused in every place and no method of it is
# called. The next odd value is one more row.
SECONDS_FIGURES = ("reader_join_s", "reader_wait_s", "ready_timeout_s", "idle_s")
SECONDS_TABLE = (
    # (label, value, as reader_join_s, as reader_wait_s, as ready_timeout_s, as idle_s)
    ("left out (the default)", LEFT_OUT, A, A, A, A),
    ("0.0", 0.0, R, R, R, A),
    ("-0.0", -0.0, R, R, R, A),
    ("the least float above 0", 5e-324, R, R, A, A),
    ("the least float below 0", -5e-324, R, R, R, R),
    ("-1.0", -1.0, R, R, R, R),
    ("the wait floor", _FLOOR, R, A, A, A),
    ("just below the wait floor", math.nextafter(_FLOOR, 0.0), R, R, A, A),
    ("just above the wait floor", math.nextafter(_FLOOR, math.inf), R, A, A, A),
    ("the default wait", _W, R, A, A, A),
    ("just below the default wait", math.nextafter(_W, 0.0), R, A, A, A),
    ("just above the default wait", math.nextafter(_W, math.inf), A, A, A, A),
    ("the default join", _J, A, R, A, A),
    ("just below the default join", math.nextafter(_J, 0.0), A, A, A, A),
    ("just above the default join", math.nextafter(_J, math.inf), A, R, A, A),
    ("1e9", 1e9, A, R, A, A),
    ("the join limit", _LIMIT, A, R, A, A),
    ("just below the join limit", math.nextafter(_LIMIT, 0.0), A, R, A, A),
    ("just above the join limit", math.nextafter(_LIMIT, math.inf), R, R, R, A),
    ("twice the join limit", _LIMIT * 2, R, R, R, A),
    ("the largest float", sys.float_info.max, R, R, R, A),
    ("minus the largest float", -sys.float_info.max, R, R, R, R),
    ("nan", math.nan, R, R, R, R),
    ("inf", math.inf, R, R, R, R),
    ("-inf", -math.inf, R, R, R, R),
    ("int 0", 0, R, R, R, A),
    ("int 1", 1, A, R, A, A),
    ("int -1", -1, R, R, R, R),
    ("int at the join limit", int(_LIMIT), A, R, A, A),
    ("int just above the join limit", int(_LIMIT) + 1, R, R, R, A),
    ("int 10**10", 10**10, R, R, R, A),
    ("a huge int (10**400)", 10**400, R, R, R, A),
    ("a huge negative int", -(10**400), R, R, R, R),
    ("an int too long to show (10**5000)", 10**5000, R, R, R, A),
    ("Decimal 0.5", decimal.Decimal("0.5"), R, R, R, R),
    ("Decimal 0.05", decimal.Decimal("0.05"), R, R, R, R),
    ("Decimal -0.5", decimal.Decimal("-0.5"), R, R, R, R),
    ("Decimal 1e10", decimal.Decimal("1e10"), R, R, R, R),
    ("Decimal NaN", decimal.Decimal("NaN"), R, R, R, R),
    ("Decimal sNaN", decimal.Decimal("sNaN"), R, R, R, R),
    ("Decimal Infinity", decimal.Decimal("Infinity"), R, R, R, R),
    ("Fraction 1/2", fractions.Fraction(1, 2), R, R, R, R),
    ("Fraction 1/20", fractions.Fraction(1, 20), R, R, R, R),
    ("Fraction 1/10**400 (a float of 0)", fractions.Fraction(1, 10**400), R, R, R, R),
    ("Fraction 10**400 (too large for a float)", fractions.Fraction(10**400, 1), R, R, R, R),
    ("bool True", True, R, R, R, R),
    ("bool False", False, R, R, R, R),
    ("None", None, R, R, R, R),
    ("text 0.5", "0.5", R, R, R, R),
    ("text abc", "abc", R, R, R, R),
    ("bytes 0.5", b"0.5", R, R, R, R),
    ("a memoryview of 0.5", memoryview(b"0.5"), R, R, R, R),
    ("complex 1j", 1j, R, R, R, R),
    ("a plain object", object(), R, R, R, R),
    ("a float of 1e10 whose comparisons answer False", SaysNoFloat(1e10), R, R, R, R),
    ("a float of 0.01 whose comparisons answer False", SaysNoFloat(0.01), R, R, R, R),
    ("a float of 0.2 whose comparisons answer False", SaysNoFloat(0.2), R, R, R, R),
    ("a float of 1e10 whose comparisons answer the opposite", ContraryFloat(1e10), R, R, R, R),
    ("a float of 0.01 whose comparisons answer the opposite", ContraryFloat(0.01), R, R, R, R),
    ("a float of 0.2 whose comparisons answer the opposite", ContraryFloat(0.2), R, R, R, R),
    ("a float of 0.2 whose comparisons, hash and repr raise", RaisingFloat(0.2), R, R, R, R),
    ("a float of 1e10 whose comparisons, hash and repr raise", RaisingFloat(1e10), R, R, R, R),
    ("a float of 0.2 whose type's name cannot be read", NamelessFloat(0.2), R, R, R, R),
    ("a float of 1e10 whose type's name cannot be read", NamelessFloat(1e10), R, R, R, R),
    ("a float of 0.2 whose conversion raises", FloatRaisesFloat(0.2), R, R, R, R),
    ("a float of 0.01 that converts to 0.2", FloatLiesFloat(0.01), R, R, R, R),
    ("a float whose conversion gives text", FloatGivesTextFloat(0.2), R, R, R, R),
    ("a float whose conversion gives a float subclass of 1e10", FloatGivesSubclassFloat(0.2),
     R, R, R, R),
    ("a float of 0.2 that can be turned into a float only once",
     Fresh(lambda: OnceOnlyFloat(0.2)), R, R, R, R),
    ("an int of 10**10 whose comparisons answer False", SaysNoInt(10**10), R, R, R, R),
    ("an int of 0 whose comparisons answer False", SaysNoInt(0), R, R, R, R),
    ("an int of 1 whose comparisons, hash and repr raise", RaisingInt(1), R, R, R, R),
    ("an int of 1 whose conversion to float raises", IntFloatRaisesInt(1), R, R, R, R),
    ("an int of 1 whose __index__ raises", IntIndexRaisesInt(1), R, R, R, R),
    ("not a number type, converts to 0.2", DuckSeconds(), R, R, R, R),
    ("a float whose conversion answers 0.2 first and then 1e10", Fresh(lambda: FlipFloat(0.2)),
     R, R, R, R),
    ("a float whose conversion hands back a float subclass of 0.2", SubOutFloat(5.0),
     R, R, R, R),
    ("not a number type whose __index__ says 10**10 and __float__ 0.2", IndexFloatDisagree(),
     R, R, R, R),
    ("a stand-in for a zero-dimension array of 0.2", ZeroDimStandIn(), R, R, R, R),
    ("Fraction 0.05 + 10**-19 (0.05 after rounding)",
     fractions.Fraction(5 * 10**17 + 1, 10**19), R, R, R, R),
    ("Decimal 1e-9 above the join limit (the limit after rounding)",
     decimal.Decimal(int(_LIMIT)) + decimal.Decimal("1e-9"), R, R, R, R),
    ("Fraction -10**-400 (a float of -0.0)", fractions.Fraction(-1, 10**400), R, R, R, R),
    ("Decimal 1e-320 (a subnormal float)", decimal.Decimal("1e-320"), R, R, R, R),
    ("text whose type's metaclass claims __float__", TextClaimsFloat("0.5"), R, R, R, R),
    ("a str subclass", PlainSubStr("0.2"), R, R, R, R),
    ("complex 0.5+0j", complex(0.5, 0.0), R, R, R, R),
) + tuple((label, value, R, R, R, R) for label, value in COUNTING_ROWS)

COUNT_FIGURES = ("drain_chunk_bytes", "runs")
COUNT_TABLE = (
    # (label, value, as drain_chunk_bytes, as runs); runs is run through measure_runs only
    ("left out (the default)", LEFT_OUT, A, A),
    ("int 1", 1, A, A),
    ("int 0", 0, R, R),
    ("int -1", -1, R, R),
    ("a huge negative int", -(10**400), R, R),
    ("bool True", True, R, R),
    ("bool False", False, R, R),
    ("float 1.0", 1.0, R, R),
    ("float 65536.0", 65536.0, R, R),
    ("nan", math.nan, R, R),
    ("an int subclass of 1 that changes nothing", PlainSubInt(1), R, R),
    ("an int of 1 whose comparisons, hash and repr raise", RaisingInt(1), R, R),
    ("an int of 1 whose __index__ raises", IntIndexRaisesInt(1), R, R),
    ("Decimal 1", decimal.Decimal(1), R, R),
    ("Fraction 1", fractions.Fraction(1), R, R),
    ("text 1", "1", R, R),
    ("None", None, R, R),
    ("not a number type, converts to 0.2", DuckSeconds(), R, R),
) + tuple((label, value, R, R) for label, value in COUNTING_ROWS)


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

    def test_a_proc_root_that_cannot_be_read_is_refused_before_anything_starts(self) -> None:
        # proc_root is judged before the host is started: an exact str or path naming a
        # folder that exists is taken as given; anything else is refused with ValueError, no
        # host started, the threads, descriptors and child processes as before, and no method
        # of a refused value called (a counting value counts no call).
        self.addCleanup(end_counting_values)
        a_file = self.tmp / "a-file"
        a_file.write_text("")
        refused = (
            ("an int", 12345),
            ("None", None),
            ("bytes naming a folder", os.fsencode(str(self.tmp))),
            ("a str naming no folder", str(self.tmp / "missing")),
            ("a str naming a file", str(a_file)),
            ("an empty str", ""),
            ("a path naming no folder", self.tmp / "missing"),
            ("a str subclass naming a folder", PlainSubStr(str(self.tmp))),
            ("a str naming a folder, every method of which starts a thread",
             counting(str, _start_a_thread, str(self.tmp))),
            ("not a path, whose __fspath__ names a folder, every method of which starts a thread",
             counting(object, _start_a_thread, extra={"__fspath__": str(self.tmp)})),
        )
        threads_before = set(threading.enumerate())
        fds_before = sorted(os.listdir("/proc/self/fd"))
        children_before = self.children()
        started = AssertionError("a host was started")
        for label, value in refused:
            for run in (host_measure.measure_once, host_measure.measure_runs):
                with self.subTest(run=run.__name__, proc_root=label):
                    calls = _CALLS.get(id(value))
                    if calls is not None:
                        calls[0] = 0
                    with mock.patch.object(host_measure, "start_host", side_effect=started) as start:
                        with self.assertRaises(ValueError) as refusal:
                            run(
                                host_program("os.write(1, b'ready\\n')\n"), idle_s=0,
                                ready_timeout_s=1, proc_root=value,
                            )
                    start.assert_not_called()
                    if calls is not None:
                        self.assertEqual(
                            calls[0], 0, "a method of the value or of its type was called",
                        )
                    words = str(refusal.exception)
                    self.assertIn("proc_root is ", words)
                    self.assertIn("Nothing was started", words)
                    if type(value) is str or type(value) is type(self.tmp):
                        self.assertIn("proc_root names no folder that exists", words)
                    else:
                        self.assertIn("proc_root must be a str or a pathlib path exactly", words)
                        self.assertIn("not shown", words)
        self.assertEqual(set(threading.enumerate()) - threads_before, set(), "a thread is left")
        self.assertEqual(sorted(os.listdir("/proc/self/fd")), fds_before, "a descriptor is left")
        self.assertEqual(self.children(), children_before, "a child process is left")
        # An exact str and an exact path naming a folder are taken, and used as given.
        for value in (str(self.tmp), self.tmp, "/proc"):
            self.assertIs(host_measure.check_proc_root(value), value)

    def test_nothing_is_left_after_a_good_run_at_the_longest_join_the_tool_accepts(self) -> None:
        # reader_join_s at the interpreter's own limit: the join does not overflow.
        command = self.with_descendant(self.SILENT, "os.write(1, b'ready\\n')\ntime.sleep(120)\n")
        result, alive = self.measure_and_count(
            command, idle_s=0.2, ready_timeout_s=10, reader_join_s=threading.TIMEOUT_MAX,
        )
        self.assertIsNone(result[3])
        self.assertTrue(alive, "the descendant should still hold the pipe")

    def test_an_idle_the_system_cannot_sleep_is_a_failed_reading(self) -> None:
        # time.sleep refuses an idle this long with OverflowError: the start time stands, the
        # memory rows carry the reason, and nothing is left.
        command = host_program("os.write(1, b'ready\\n')\ntime.sleep(120)\n")
        result, _ = self.measure_and_count(command, idle_s=1e300, ready_timeout_s=10)
        self.assertIsNotNone(result[0])
        self.assertEqual(result[1:3], (None, None))
        self.assertTrue(result[3].startswith("cannot idle for 1e+300 seconds: "), result[3])

    def run_cell(self, entry: str, command: list[str], options: dict, value) -> tuple:
        """One run of a cell of a table: (refusal or None, results, idles, descendant alive).

        It holds that nothing is left, that a refused cell started no host and that a counting
        value counted no call of its methods.
        """
        handles = []
        idles = []  # what the tool passed to time.sleep: the list keeps it and calls nothing
        original_start = host_measure.start_host

        def keep_handle(cmd: list[str]):
            child = original_start(cmd)
            handles.append(child)
            return child

        run = getattr(host_measure, entry)
        given = {"idle_s": 0, "ready_timeout_s": 10}
        if entry == "measure_runs":
            given["runs"] = 1
        given.update(options)
        clock = types.SimpleNamespace(monotonic=time.monotonic, sleep=idles.append)
        calls = _CALLS.get(id(value))
        if calls is not None:
            calls[0] = 0
        threads_before = set(threading.enumerate())
        fds_before = sorted(os.listdir("/proc/self/fd"))
        children_before = self.children()
        refusal = escaped = results = None
        try:
            with mock.patch.object(host_measure, "start_host", side_effect=keep_handle), \
                    mock.patch.object(host_measure, "time", clock):
                results = run(command, **given)
        except ValueError as exc:
            refusal = exc
        except (Exception, CountedStop) as exc:
            escaped = type(exc).__name__
        counted = None if calls is None else calls[0]
        threads_after = set(threading.enumerate())
        fds_after = sorted(os.listdir("/proc/self/fd"))
        children_after = self.children()
        closed = [child.stdout.closed for child in handles]
        descendant_alive = self.descendant_alive()
        self.end_descendant()
        for child in handles:
            if child.poll() is None:
                host_measure.stop_host(child)
            if not child.stdout.closed:
                child.stdout.close()
        self.assertIsNone(escaped, f"neither refused nor run: {escaped}")
        if counted is not None:
            self.assertEqual(counted, 0, "a method of the value or of its type was called")
        self.assertEqual(threads_after - threads_before, set(), "a thread is left")
        self.assertEqual(fds_after, fds_before, "a descriptor is left")
        self.assertEqual(children_after, children_before, "a child process is left")
        if refusal is not None:
            self.assertEqual(handles, [], "refused, but a host was started")
            self.assertIn("Nothing was started", str(refusal))
        else:
            self.assertEqual(len(handles), 1, "accepted, but no host was run")
            self.assertEqual(closed, [True], "the read end of the pipe is still open")
        if entry == "measure_once" and results is not None:
            results = [results]
        return refusal, results, idles, descendant_alive

    def run_table(self, table: tuple, figures: tuple, count: bool) -> int:
        """Run every row of a table in every place it has; return the number of cells."""
        host_after = "os.write(1, b'ready\\n')\ntime.sleep(120)\n"
        waits = {"reader_join_s": host_measure.READER_JOIN_S,
                 "reader_wait_s": host_measure.READER_WAIT_S}
        kinds = "an int exactly" if count else "a float or an int exactly"
        cells = 0
        for label, value, *expected in table:
            self.assertEqual(len(expected), len(figures), label)
            for figure, want in zip(figures, expected):
                self.assertIn(want, (A, R))
                for entry in ("measure_once", "measure_runs"):
                    if figure == "runs" and entry == "measure_once":
                        continue
                    with self.subTest(cell=f"{entry}, {figure} = {label}"):
                        cells += 1
                        self.pidfile = self.tmp / f"descendant-{cells}"
                        # type() and identity only: nothing of the value runs in the test either
                        given = value.make() if type(value) is Fresh else value
                        options = {} if value is LEFT_OUT else {figure: given}
                        if figure == "ready_timeout_s":
                            # A short bound may end the start before a descendant exists.
                            command = host_program(host_after)
                        else:
                            command = self.with_descendant(self.SILENT, host_after)
                        refusal, results, idles, alive = self.run_cell(
                            entry, command, options, given,
                        )
                        got = A if refusal is None else R
                        self.assertEqual(got, want, f"{got}, where the row says {want}")
                        if refusal is not None:
                            words = str(refusal)
                            self.assertIn(f"{figure} is", words)
                            exact = type(given) is int or (type(given) is float and not count)
                            if not exact:
                                self.assertIn(f"{figure} must be {kinds}", words)
                                self.assertIn("not shown", words)
                            continue
                        self.assertEqual(len(results), 1)
                        result = results[0]
                        if figure == "ready_timeout_s" and result[3] is not None:
                            self.assertEqual(result, (
                                None, None, None, f"no ready line within {given:g} seconds",
                            ))
                        else:
                            self.assertIsNone(result[3], "accepted, but not a good run")
                            self.assertIsNotNone(result[0])
                            if figure != "ready_timeout_s":
                                self.assertTrue(alive, "the descendant should hold the pipe")
                        if figure == "idle_s" and value is not LEFT_OUT:
                            self.assertEqual(len(idles), 1)
                            self.assertIs(idles[0], given, "the idle is not the value given")
                        if figure in waits and value is not LEFT_OUT:
                            # The check hands back two plain floats: those are what a run uses.
                            pair = host_measure.check_reader_waits(**{**waits, figure: given})
                            self.assertEqual([type(each) for each in pair], [float, float])
        return cells

    def test_every_value_of_every_seconds_figure_is_refused_with_nothing_started_or_leaves_nothing(
        self,
    ) -> None:
        # Generated from SECONDS_TABLE: each row as reader_join_s, reader_wait_s,
        # ready_timeout_s and idle_s, against the defaults of the others, through measure_once
        # and measure_runs. A cell is REFUSED (ValueError, no host started, the threads,
        # descriptors and child processes as before, and a value that is not a float or an int
        # exactly not shown) or ACCEPTED (one host, a good run with a silent descendant holding
        # the pipe, or for ready_timeout_s the run's own words when the bound ended the start,
        # and when the run returns the read end shut and the threads, descriptors and child
        # processes as before), and it is what its row says. A counting value counts no call.
        # The idle is replaced by a list that keeps what the tool passes to time.sleep.
        # Anything else fails with the cell named.
        self.addCleanup(end_counting_values)
        cells = self.run_table(SECONDS_TABLE, SECONDS_FIGURES, count=False)
        self.assertEqual(cells, 2 * len(SECONDS_FIGURES) * len(SECONDS_TABLE))

    def test_every_value_of_every_count_figure_is_refused_with_nothing_started_or_leaves_nothing(
        self,
    ) -> None:
        # Generated from COUNT_TABLE in the same way: each row as drain_chunk_bytes through
        # measure_once and measure_runs, and as runs through measure_runs (the cell passes runs
        # 1 where the row leaves it out).
        self.addCleanup(end_counting_values)
        cells = self.run_table(COUNT_TABLE, COUNT_FIGURES, count=True)
        self.assertEqual(cells, 3 * len(COUNT_TABLE))


class ReadyLineBoundTests(unittest.TestCase):
    """What the reader keeps of the host's output before its ready line is seen."""

    # Named figures of these tests (a guess each, chosen far from the figures they judge).
    WRITTEN_BYTES = 32 * 1024 * 1024  # what the stand-in host writes with no newline
    SLACK_BYTES = 1024 * 1024  # what a run allocates besides the bytes it reads
    WAIT_S = 3.0  # the ready timeout of these runs

    def bound(self) -> int:
        # The shipped first value of the setting; where the tool has no such setting, the same
        # figure, so the peak below is judged against the bound the setting ships with.
        return getattr(host_measure, "READY_LINE_MAX_BYTES", 65536)

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
    def test_the_peak_before_a_newline_stays_under_a_figure_of_the_bound(self) -> None:
        # Measured with tracemalloc in this process, as the drain's peak test does: every byte
        # the reader keeps in any form raises the traced peak. The host writes WRITTEN_BYTES
        # with no newline and keeps running. The reader may hold the gathered line, its one copy
        # handed to the main path and one read, each at most the bound.
        bound = self.bound()
        command = host_program(f"put({self.WRITTEN_BYTES})\ntime.sleep(60)\n")
        tracemalloc.start()
        try:
            base, _ = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            result = host_measure.measure_once(command, idle_s=0, ready_timeout_s=self.WAIT_S)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        print(f"ready-line bound {bound} bytes: {self.WRITTEN_BYTES >> 20} MiB with no newline, "
              f"traced peak {(peak - base) / 1024:.0f} KiB", file=sys.stderr)
        self.assertLess(peak - base, 3 * bound + self.SLACK_BYTES)
        self.assertEqual(result[:3], (None, None, None))
        self.assertIn("start line is longer than the bound", result[3])
        self.assertIn(f"of {bound} bytes (ready_line_max_bytes)", result[3])

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
    def test_the_bound_still_tells_nothing_a_fragment_and_a_first_line_apart(self) -> None:
        cases = (
            # (bound, what the host writes, then ends (True) or keeps running, words or None)
            (8, b"1234567\n", False, None),
            (8, b"12345678\n", False, "start line is longer than the bound of 8 bytes"),
            (8, b"12345678", True, "start line is longer than the bound of 8 bytes"),
            (8, b"123", True, "unterminated fragment, not a ready line"),
            (8, b"", True, "child exited before printing a ready line"),
            (1, b"\n", False, None),
            (1, b"r\n", False, "start line is longer than the bound of 1 bytes"),
        )
        for bound, written, ends, words in cases:
            with self.subTest(bound=bound, written=written, ends=ends):
                body = f"os.write(1, {written!r})\n" + ("" if ends else "time.sleep(60)\n")
                result = host_measure.measure_once(
                    host_program(body), idle_s=0, ready_timeout_s=10, ready_line_max_bytes=bound,
                )
                if words is None:
                    self.assertIsNone(result[3])
                    self.assertIsNotNone(result[0])
                else:
                    self.assertEqual(result[:3], (None, None, None))
                    self.assertIn(words, result[3])

    def test_the_setting_is_judged_before_anything_starts(self) -> None:
        floor = host_measure.READY_LINE_MAX_FLOOR_BYTES
        ceiling = host_measure.READY_LINE_MAX_CEILING_BYTES
        self.assertEqual((host_measure.READY_LINE_MAX_BYTES, floor, ceiling), (65536, 1, 1048576))
        refused = (
            (floor - 1, "is below 1 (READY_LINE_MAX_FLOOR_BYTES)"),
            (ceiling + 1, "is above 1048576 (READY_LINE_MAX_CEILING_BYTES)"),
            (True, "must be an int exactly"),
            (PlainSubInt(8), "must be an int exactly"),
            (8.0, "must be an int exactly"),
            ("8", "must be an int exactly"),
        )
        never = mock.Mock(side_effect=AssertionError("a host was started"))
        with mock.patch.object(host_measure, "start_host", never):
            for value, words in refused:
                for entry in (host_measure.measure_once, host_measure.measure_runs):
                    with self.subTest(value=value, entry=entry.__name__):
                        with self.assertRaises(ValueError) as caught:
                            entry([sys.executable], idle_s=0, ready_line_max_bytes=value)
                        said = str(caught.exception)
                        self.assertIn("ready_line_max_bytes", said)
                        self.assertIn(words, said)
                        self.assertIn("Nothing was started.", said)
                        self.assertIn("from 1 to 1048576 (the default is 65536)", said)
        never.assert_not_called()
        for value in (floor, ceiling):
            self.assertEqual(host_measure.check_figures(
                idle_s=0, ready_timeout_s=1, drain_chunk_bytes=1, reader_join_s=0.5,
                reader_wait_s=0.05, ready_line_max_bytes=value,
            ), (0.5, 0.05))

    def test_the_command_line_refuses_ready_line_max_bytes_out_of_range(self) -> None:
        for value in ("0", "1048577"):
            with self.subTest(value=value):
                words = io.StringIO()
                with contextlib.redirect_stderr(words), self.assertRaises(SystemExit) as caught:
                    host_measure.main(["--runs", "1", "--ready-line-max-bytes", value])
                self.assertEqual(caught.exception.code, 2)
                self.assertIn("--ready-line-max-bytes must be from 1 to 1048576", words.getvalue())

    @unittest.skipUnless(LINUX_PROC, LINUX_REASON)
    def test_the_command_line_enforces_ready_line_max_bytes_on_a_child(self) -> None:
        printed = io.StringIO()
        host = host_program("os.write(1, b'ready\\n')\ntime.sleep(60)\n")
        with contextlib.redirect_stdout(printed):
            code = host_measure.main(
                ["--runs", "1", "--idle-s", "0", "--ready-line-max-bytes", "4", "--", *host],
                proc_root=self.proc_root(),
            )
        self.assertEqual(code, 0)
        rows = {row["name"]: row for row in map(json.loads, printed.getvalue().splitlines())}
        self.assertEqual(rows["host_start_ms"]["status"], "unavailable")
        self.assertIn("longer than the bound of 4 bytes", rows["host_start_ms"]["detail"])

    def proc_root(self) -> str:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        return temporary.name


class PlatformSupportTests(unittest.TestCase):
    """Off Linux the tool measures nothing, starts nothing and says why; these run on every OS."""

    PLATFORMS = ("win32", "darwin")

    def assert_unavailable_rows(self, printed: str) -> None:
        rows = [json.loads(line) for line in printed.splitlines()]
        self.assertEqual(len(rows), len(ROW_NAMES))
        self.assertEqual({row["name"] for row in rows}, ROW_NAMES)
        for row in rows:
            self.assertEqual(set(row), ROW_KEYS)
            self.assertEqual(row["status"], "unavailable")
            self.assertIn("unsupported platform", row["detail"])
            self.assertIn("Linux", row["detail"])
            self.assertIn("measured, one host, not a budget", row["detail"])

    def test_unsupported_platform_returns_unavailable_rows_without_starting_a_child(self) -> None:
        for plat in self.PLATFORMS:
            with self.subTest(platform=plat):
                never = mock.Mock(side_effect=AssertionError("must not start"))
                with mock.patch.object(host_measure.sys, "platform", plat), \
                        mock.patch.object(host_measure, "start_host", never):
                    self.assertFalse(host_measure.platform_supported())
                    once = host_measure.measure_once([sys.executable], idle_s=0)
                    self.assertEqual(once[:3], (None, None, None))
                    self.assertIn("unsupported platform", once[3])
                    self.assertIn(repr(plat), once[3])
                    self.assertIn("Linux", once[3])
                    self.assertEqual(
                        host_measure.measure_runs([sys.executable], runs=2, idle_s=0),
                        [once, once],
                    )
                    printed = io.StringIO()
                    with contextlib.redirect_stdout(printed):
                        code = host_measure.main(["--runs", "1", "--idle-s", "0"])
                    self.assertEqual(code, 0)
                    self.assert_unavailable_rows(printed.getvalue())
                    for entry in (host_measure.measure_once, host_measure.measure_runs):
                        with self.assertRaises(ValueError) as caught:
                            entry([sys.executable], idle_s=-1)
                        self.assertIn("Nothing was started.", str(caught.exception))
                never.assert_not_called()
        self.assertTrue(host_measure.platform_supported("linux"))
        self.assertFalse(host_measure.platform_supported("win32"))
        self.assertFalse(host_measure.platform_supported("darwin"))

    def test_pipe_output_refuses_unsupported_platform(self) -> None:
        class NoFileno:
            def fileno(self) -> int:
                raise AssertionError("fileno must not be called")

        no_blocking = mock.Mock(side_effect=AssertionError("set_blocking must not be called"))
        no_select = mock.Mock(side_effect=AssertionError("select must not be called"))
        with mock.patch.object(host_measure.sys, "platform", "win32"), \
                mock.patch.object(host_measure.os, "set_blocking", no_blocking), \
                mock.patch.object(host_measure.select, "select", no_select):
            with self.assertRaises(OSError) as caught:
                host_measure.PipeOutput(NoFileno(), 0.05, threading.Event())
        self.assertIn("unsupported platform", str(caught.exception))
        # A Linux whose select module has no poll is refused the same way, never sent to select.
        pollless = types.SimpleNamespace(select=no_select)
        with mock.patch.object(host_measure.sys, "platform", "linux"), \
                mock.patch.object(host_measure, "select", pollless), \
                mock.patch.object(host_measure.os, "set_blocking", no_blocking):
            with self.assertRaises(OSError):
                host_measure.PipeOutput(NoFileno(), 0.05, threading.Event())
        no_blocking.assert_not_called()
        no_select.assert_not_called()

    @unittest.skipIf(LINUX_PROC, "runs unpatched only off Linux")
    def test_unpatched_cli_on_non_linux_host_emits_clean_unavailable_rows(self) -> None:
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            code = host_measure.main(["--runs", "1", "--idle-s", "0"])
        self.assertEqual(code, 0)
        self.assert_unavailable_rows(printed.getvalue())


if __name__ == "__main__":
    unittest.main()
