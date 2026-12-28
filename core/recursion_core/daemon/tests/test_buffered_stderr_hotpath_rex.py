"""Buffered stdout reads and stderr limit checks."""

from concurrent.futures import ThreadPoolExecutor
import os
import queue
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.daemon import _crossos_launcher as launcher
from recursion_core.routes.launch import OutputLimit, ReadTimeout


class BufferedStderrTests(unittest.TestCase):
    def process(self):
        proc = object.__new__(launcher.CrossOSEngineProcess)
        proc._lines = queue.Queue()
        proc._eof = threading.Event()
        proc._lock = threading.Lock()
        proc._limit = None
        proc._max_output = 4
        proc._stderr_file = tempfile.TemporaryFile(buffering=0)
        self.addCleanup(proc._stderr_file.close)
        proc.fence = mock.Mock()
        return proc

    def test_one_fstat_per_buffered_line_eof_and_exception(self):
        proc = self.process()
        proc._stderr_file.write(b'1234')
        for i in range(16):
            proc._lines.put(str(i))
        proc._lines.put(ValueError('bad line'))
        proc._lines.put(launcher._EOF)
        proc._eof.set()
        with mock.patch.object(launcher.os, 'fstat', wraps=os.fstat) as check:
            self.assertEqual([proc.read_line(0) for _ in range(16)], list(map(str, range(16))))
            self.assertEqual(check.call_count, 16)
            with self.assertRaisesRegex(ValueError, 'bad line'):
                proc.read_line(0)
            self.assertIsNone(proc.read_line(0))
            self.assertIsNone(proc.read_line(0))
            self.assertEqual(check.call_count, 19)
        proc.fence.assert_not_called()

    def assert_limited(self, proc):
        for _ in range(2):
            with self.assertRaises(OutputLimit) as caught:
                proc.read_line(0)
            exc = caught.exception
            self.assertEqual((exc.stream, exc.limit, exc.size), ('stderr', 4, 5))
        proc.fence.assert_called_once_with('output_limit')

    def test_limit_takes_priority_over_buffered_line_error_eof_and_idle_exit(self):
        for item in ('line', ValueError(), launcher._EOF, None):
            with self.subTest(item=item):
                proc = self.process()
                proc._lines.put('first')
                if item is not None:
                    proc._lines.put(item)
                proc._eof.set()
                self.assertEqual(proc.read_line(0), 'first')
                proc._stderr_file.write(b'12345')
                self.assert_limited(proc)

    def test_wait_checks_before_blocking_and_after_line_error_eof_or_timeout(self):
        for item in ('line', ValueError(), launcher._EOF, None):
            with self.subTest(item=item):
                proc = self.process()
                proc._lines = mock.Mock()
                proc._lines.get_nowait.side_effect = queue.Empty

                def wait(timeout):
                    self.assertEqual(check.call_count, 1)
                    proc._stderr_file.write(b'12345')
                    if item is None:
                        raise queue.Empty
                    return item

                proc._lines.get.side_effect = wait
                with mock.patch.object(launcher.os, 'fstat', wraps=os.fstat) as check:
                    self.assert_limited(proc)
                    self.assertEqual(check.call_count, 2)
                proc._lines.get.assert_called_once()

    def test_raced_timeout_drains_final_item_before_eof(self):
        for final in ('last', ValueError('invalid output'), launcher._EOF):
            with self.subTest(final=final):
                proc = self.process()
                lines = proc._lines
                real_get = lines.get

                def wait(timeout):
                    self.assertEqual(timeout, 0)
                    lines.put(final)
                    proc._eof.set()
                    raise queue.Empty

                with mock.patch.object(lines, 'get', side_effect=lambda block=True, timeout=None:
                                       wait(timeout) if block else real_get(False)):
                    if isinstance(final, Exception):
                        with self.assertRaises(ValueError) as raised:
                            proc.read_line(-1)
                        self.assertIs(raised.exception, final)
                    else:
                        self.assertEqual(proc.read_line(0), None if final is launcher._EOF else final)
                self.assertIsNone(proc.read_line(-1))

    def test_zero_and_negative_timeouts_still_drain_queue_and_prioritize_stderr(self):
        for timeout in (0, -0.1, -100):
            proc = self.process()
            with self.assertRaises(ReadTimeout):
                proc.read_line(timeout)
            proc._lines.put('')
            proc._lines.put('next')
            proc._eof.set()
            self.assertEqual(proc.read_line(timeout), '')
            self.assertEqual(proc.read_line(timeout), 'next')
            proc._stderr_file.write(b'12345')
            with self.assertRaises(OutputLimit):
                proc.read_line(timeout)
            proc.fence.assert_called_once_with('output_limit')

    def test_concurrent_limit_errors_have_private_tracebacks_and_fence_once(self):
        proc = self.process()
        proc._stderr_file.write(b'12345')
        gate = threading.Barrier(6, timeout=10)

        def read(index):
            gate.wait()
            try:
                proc.read_line(0)
            except OutputLimit as exc:
                return exc
            self.fail('missing limit')

        with ThreadPoolExecutor(6) as pool:
            raised = list(pool.map(read, range(6)))
        self.assertEqual(len({id(exc) for exc in raised}), 6)
        self.assertTrue(all((exc.stream, exc.limit, exc.size) == ('stderr', 4, 5) for exc in raised))
        self.assertIsNone(proc.output_limit().__traceback__)
        proc.fence.assert_called_once_with('output_limit')

    def test_timeout_checked_on_both_sides_and_existing_limit_prevents_wait(self):
        proc = self.process()
        with mock.patch.object(launcher.os, 'fstat', wraps=os.fstat) as check:
            with self.assertRaises(ReadTimeout):
                proc.read_line(0)
            self.assertEqual(check.call_count, 2)
        proc._stderr_file.write(b'12345')
        proc._lines = mock.Mock()
        proc._lines.get_nowait.side_effect = queue.Empty
        self.assert_limited(proc)
        proc._lines.get.assert_not_called()


if __name__ == '__main__':
    unittest.main()
