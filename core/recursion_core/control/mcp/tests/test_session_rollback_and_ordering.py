"""Regression tests for MCP client startup rollback, launch interrupts, and stream ownership."""

from __future__ import annotations

import io
import threading
import unittest
from unittest import mock

from recursion_core.control.mcp.client import CLIENT_SHUT, OUTPUT_FAILED, McpClient, McpSessionEnded
from recursion_core.control.mcp.client.tests.support import HANG_GUARD_S, InThread
from recursion_core.control.mcp.tests.test_session_deadline_and_partial_open import (
    _BlockingInStream, _BlockingOutStream, _CountingOutStream, _CustomBaseException,
)


class PartialOpenCleanupTests(unittest.TestCase):
    def test_partial_open_thread_start_failures_roll_back_without_blocking_reader_on_eof(self) -> None:
        real_start = threading.Thread.start
        for exc_cls in (RuntimeError, MemoryError, _CustomBaseException):
            for fail_on in (1, 2, 3):
                with self.subTest(exc=exc_cls.__name__, fail_on=fail_on):
                    instream, outstream = _BlockingInStream(), _CountingOutStream()
                    self.addCleanup(instream.signal_eof)
                    client = McpClient(instream, outstream)
                    started_threads: list[threading.Thread] = []
                    calls = 0

                    def flaky_start(thread: threading.Thread) -> None:
                        nonlocal calls
                        calls += 1
                        if calls == fail_on:
                            raise exc_cls(f"thread_start_failed_{fail_on}")
                        real_start(thread)
                        started_threads.append(thread)

                    with mock.patch.object(threading.Thread, "start", flaky_start):
                        with self.assertRaises(exc_cls):
                            client.open()

                    self.assertFalse(instream.read_entered.is_set(), "reader called readline() before startup commit")
                    for thread in started_threads:
                        self.assertFalse(thread.is_alive(), f"worker {thread.name} stayed alive without EOF")
                    self.assertTrue(outstream.closed)
                    self.assertEqual(outstream.close_calls, 1)
                    self.assertEqual(client.ending, CLIENT_SHUT)
                    if client._deadline_thread is not None:
                        self.assertFalse(client._deadline_thread.is_alive())
                    client.close()
                    client.close()
                    self.assertEqual(outstream.close_calls, 1)
                    with self.assertRaises(RuntimeError):
                        client.open()

    def test_interrupted_native_launch_leaving_limbo_entry_never_deadlocks_rollback(self) -> None:
        native_attr = "_start_joinable_thread" if hasattr(threading, "_start_joinable_thread") else "_start_new_thread"
        real_native = getattr(threading, native_attr)
        instream, outstream = _BlockingInStream(), _CountingOutStream()
        self.addCleanup(instream.signal_eof)
        client = McpClient(instream, outstream)
        limbo_seen: list[threading.Thread] = []

        def interrupt_before_native_spawn(*args, **kwargs):
            with threading._active_limbo_lock:
                for thread in list(threading._limbo):
                    if thread.name == "mcp-client-deadline":
                        limbo_seen.append(thread)
                        raise KeyboardInterrupt("interrupted_before_os_spawn")
            return real_native(*args, **kwargs)

        try:
            with mock.patch.object(threading, native_attr, side_effect=interrupt_before_native_spawn):
                opening = InThread(client.open)
                with self.assertRaises(KeyboardInterrupt):
                    opening.get()
            self.assertEqual(len(limbo_seen), 1)
            self.assertIsNone(limbo_seen[0].ident)
            with threading._active_limbo_lock:
                self.assertIn(limbo_seen[0], threading._limbo)
            self.assertEqual(client._startup.state, "aborted")
            self.assertEqual(outstream.close_calls, 1)
            client.close()
            self.assertEqual(outstream.close_calls, 1)
        finally:
            with threading._active_limbo_lock:
                for thread in limbo_seen:
                    threading._limbo.pop(thread, None)

    def test_interrupted_after_thread_launch_retains_and_joins_started_workers(self) -> None:
        real_start = threading.Thread.start
        instream, outstream = _BlockingInStream(), _CountingOutStream()
        self.addCleanup(instream.signal_eof)
        client = McpClient(instream, outstream)
        started_threads: list[threading.Thread] = []

        def interrupt_after_deadline_start(thread: threading.Thread) -> None:
            real_start(thread)
            started_threads.append(thread)
            if thread.name == "mcp-client-deadline":
                raise _CustomBaseException("interrupted_post_start")

        with mock.patch.object(threading.Thread, "start", interrupt_after_deadline_start):
            with self.assertRaises(_CustomBaseException):
                client.open()
        self.assertEqual(len(started_threads), 1)
        self.assertFalse(started_threads[0].is_alive())
        self.assertTrue(outstream.closed)
        self.assertEqual(outstream.close_calls, 1)
        client.close()
        self.assertEqual(outstream.close_calls, 1)

    def test_interrupted_thread_start_windows_join_workers_and_preserve_exception(self) -> None:
        for window in ("before_ident", "before_started"):
            with self.subTest(window=window):
                instream, outstream = _BlockingInStream(), _CountingOutStream()
                self.addCleanup(instream.signal_eof)
                client = McpClient(instream, outstream)
                boot_hit, release_boot = threading.Event(), threading.Event()
                self.addCleanup(release_boot.set)
                real_bootstrap, real_start = threading.Thread._bootstrap_inner, threading.Thread.start
                captured: list[threading.Thread] = []

                def gated_bootstrap(thread: threading.Thread) -> None:
                    if thread.name == "mcp-client-deadline":
                        captured.append(thread)
                        if window == "before_ident":
                            boot_hit.set()
                            release_boot.wait(timeout=HANG_GUARD_S)
                            real_bootstrap(thread)
                            return
                        real_set = thread._started.set

                        def pause_set() -> None:
                            boot_hit.set()
                            release_boot.wait(timeout=HANG_GUARD_S)
                            real_set()

                        thread._started.set = pause_set  # type: ignore[method-assign]
                    real_bootstrap(thread)

                def interrupt_in_start(thread: threading.Thread) -> None:
                    if thread.name == "mcp-client-deadline":
                        def boom_wait(timeout=None) -> bool:
                            boot_hit.wait(timeout=HANG_GUARD_S)
                            raise _CustomBaseException(f"interrupted_{window}")

                        thread._started.wait = boom_wait  # type: ignore[method-assign]
                    real_start(thread)

                with (
                    mock.patch.object(threading.Thread, "_bootstrap_inner", gated_bootstrap),
                    mock.patch.object(threading.Thread, "start", interrupt_in_start),
                ):
                    opening = InThread(client.open)
                    self.assertTrue(boot_hit.wait(timeout=HANG_GUARD_S))
                    with client._cond:
                        self.assertTrue(client._cond.wait_for(lambda: client._startup.state == "aborting", timeout=HANG_GUARD_S))
                    if window == "before_ident":
                        self.assertIsNone(captured[0].ident)
                    else:
                        self.assertIsNotNone(captured[0].ident)
                        self.assertFalse(captured[0]._started.is_set())
                    release_boot.set()
                    with self.assertRaises(_CustomBaseException):
                        opening.get()
                self.assertFalse(captured[0].is_alive())
                self.assertEqual((client._startup.state, outstream.close_calls), ("aborted", 1))

    def test_interrupt_after_begin_and_after_commit_preserve_gate_and_ownership(self) -> None:
        instream, outstream = _BlockingInStream(), _CountingOutStream()
        self.addCleanup(instream.signal_eof)
        client = McpClient(instream, outstream)
        real_begin = client._startup.begin
        with mock.patch.object(client._startup, "begin", side_effect=lambda i: (real_begin(i), (_ for _ in ()).throw(_CustomBaseException("after_begin")))):
            with self.assertRaises(_CustomBaseException):
                client.open()
        self.assertEqual((client._startup.state, outstream.close_calls), ("aborted", 1))
        client.close()
        self.assertEqual(outstream.close_calls, 1)

        ping_in = _BlockingInStream(b'{"jsonrpc":"2.0","id":77,"method":"ping"}\n')
        self.addCleanup(ping_in.signal_eof)
        backing = _CountingOutStream()
        out2 = _BlockingOutStream(backing)
        out2.arm_block_next()
        client2 = McpClient(ping_in, out2)
        for fn in (out2.release, client2.close):
            self.addCleanup(fn)
        real_commit = client2._startup.commit

        def commit_then_interrupt() -> None:
            real_commit()
            client2._cond.release()
            try:
                self.assertTrue(out2.write_entered.wait(timeout=HANG_GUARD_S))
            finally:
                client2._cond.acquire()
            raise _CustomBaseException("after_commit")

        with mock.patch.object(client2._startup, "commit", side_effect=commit_then_interrupt):
            with self.assertRaises(_CustomBaseException):
                client2.open()
        self.assertFalse(out2.write_close_overlap)
        self.assertEqual(out2.close_count, 0)
        out2.release()
        self.assertTrue(backing.closed_event.wait(timeout=HANG_GUARD_S))
        self.assertEqual(out2.close_count, 1)

    def test_writer_gate_system_exit_after_commit_still_closes_output(self) -> None:
        instream, outstream = _BlockingInStream(), _CountingOutStream()
        self.addCleanup(instream.signal_eof)
        client = McpClient(instream, outstream)
        self.addCleanup(client.close)
        real_wait_ready = client._startup.wait_ready

        def writer_gate_exit() -> bool:
            ready = real_wait_ready()
            if ready and threading.current_thread().name == "mcp-client-write":
                raise SystemExit(1)
            return ready

        with mock.patch.object(client._startup, "wait_ready", side_effect=writer_gate_exit):
            with self.assertRaises(McpSessionEnded) as caught:
                client.open()
        self.assertEqual(OUTPUT_FAILED, caught.exception.code)
        self.assertEqual(OUTPUT_FAILED, client.ending)
        writer = client._startup.writer
        assert writer is not None
        writer.join(timeout=HANG_GUARD_S)
        self.assertFalse(writer.is_alive())
        self.assertTrue(outstream.closed_event.wait(timeout=HANG_GUARD_S))
        self.assertTrue(outstream.closed, "output stream leaked when writer exited from wait_ready()")
        self.assertEqual(outstream.close_calls, 1)

    def test_concurrent_close_waits_for_aborted_startup_rollback_workers(self) -> None:
        instream, outstream = _BlockingInStream(), _CountingOutStream()
        self.addCleanup(instream.signal_eof)
        client = McpClient(instream, outstream)
        reader_exiting, release_reader = threading.Event(), threading.Event()
        self.addCleanup(release_reader.set)
        closer_go, closer_done = threading.Event(), threading.Event()
        real_wait_ready, real_start = client._startup.wait_ready, threading.Thread.start

        def slow_abort_wait_ready() -> bool:
            ok = real_wait_ready()
            if not ok and threading.current_thread().name == "mcp-client-read":
                reader_exiting.set()
                release_reader.wait(timeout=HANG_GUARD_S)
            return ok

        def fail_writer_start(thread: threading.Thread) -> None:
            if thread.name == "mcp-client-write":
                closer_go.set()
                with client._cond:
                    self.assertTrue(client._cond.wait_for(lambda: client.ending is not None, timeout=HANG_GUARD_S))
                raise RuntimeError("writer_launch_failed")
            real_start(thread)

        closer = InThread(lambda: (self.assertTrue(closer_go.wait(timeout=HANG_GUARD_S)), client.close(), closer_done.set()))
        with (
            mock.patch.object(client._startup, "wait_ready", side_effect=slow_abort_wait_ready),
            mock.patch.object(threading.Thread, "start", fail_writer_start),
        ):
            opening = InThread(client.open)
            self.assertTrue(reader_exiting.wait(timeout=HANG_GUARD_S))
            reader = client._startup.reader
            assert reader is not None
            self.assertTrue(reader.is_alive())
            self.assertFalse(closer_done.wait(timeout=0.05), "close() returned before rollback joined reader")
            release_reader.set()
            with self.assertRaises(RuntimeError):
                opening.get()
        closer.get()
        self.assertFalse(reader.is_alive())
        self.assertEqual(client._startup.state, "aborted")

    def test_exceptional_rollback_never_publishes_premature_aborted_or_masks_startup_error(self) -> None:
        for fault in ("out_close", "reader_join"):
            with self.subTest(fault=fault):
                instream, outstream = _BlockingInStream(), _CountingOutStream()
                self.addCleanup(instream.signal_eof)
                client = McpClient(instream, outstream)
                reader_exiting, release_reader = threading.Event(), threading.Event()
                self.addCleanup(release_reader.set)
                closer_go, closer_done = threading.Event(), threading.Event()
                real_wait_ready, real_start = client._startup.wait_ready, threading.Thread.start
                real_join = client._startup.join_thread
                fault_fired = False

                def slow_abort_wait_ready() -> bool:
                    ok = real_wait_ready()
                    if not ok and threading.current_thread().name == "mcp-client-read":
                        reader_exiting.set()
                        release_reader.wait(timeout=HANG_GUARD_S)
                    return ok

                def fail_writer_start(thread: threading.Thread) -> None:
                    if thread.name == "mcp-client-write":
                        closer_go.set()
                        with client._cond:
                            self.assertTrue(client._cond.wait_for(lambda: client.ending is not None, timeout=HANG_GUARD_S))
                        raise RuntimeError("writer_launch_failed")
                    real_start(thread)

                def flaky_join(role: str, thread: threading.Thread | None) -> None:
                    nonlocal fault_fired
                    if fault == "reader_join" and role == "reader" and not fault_fired:
                        fault_fired = True
                        raise _CustomBaseException("rollback_join_interrupted")
                    real_join(role, thread)

                real_out_close = outstream.close

                def flaky_out_close() -> None:
                    nonlocal fault_fired
                    if fault == "out_close" and not fault_fired:
                        fault_fired = True
                        raise _CustomBaseException("rollback_close_interrupted")
                    real_out_close()

                closer = InThread(lambda: (self.assertTrue(closer_go.wait(timeout=HANG_GUARD_S)), client.close(), closer_done.set()))
                with (
                    mock.patch.object(client._startup, "wait_ready", side_effect=slow_abort_wait_ready),
                    mock.patch.object(threading.Thread, "start", fail_writer_start),
                    mock.patch.object(client._startup, "join_thread", side_effect=flaky_join),
                    mock.patch.object(outstream, "close", side_effect=flaky_out_close),
                ):
                    opening = InThread(client.open)
                    self.assertTrue(reader_exiting.wait(timeout=HANG_GUARD_S))
                    reader = client._startup.reader
                    assert reader is not None
                    if fault == "reader_join":
                        with self.assertRaisesRegex(RuntimeError, "writer_launch_failed"):
                            opening.get()
                        self.assertEqual(client._startup.state, "abort_incomplete")
                        self.assertTrue(reader.is_alive())
                        self.assertFalse(closer_done.wait(timeout=0.05), "close() returned while reader stayed alive")
                        release_reader.set()
                    else:
                        self.assertFalse(closer_done.wait(timeout=0.05), "close() returned before out_close rollback joined reader")
                        release_reader.set()
                        with self.assertRaisesRegex(RuntimeError, "writer_launch_failed"):
                            opening.get()
                closer.get()
                self.assertFalse(reader.is_alive())
                self.assertEqual(client._startup.state, "aborted")

    def test_concurrent_close_during_open_never_overlaps_write_and_close(self) -> None:
        real_start = threading.Thread.start
        instream, backing = _BlockingInStream(), _CountingOutStream()
        out = _BlockingOutStream(backing)
        self.addCleanup(instream.signal_eof)
        client = McpClient(instream, out)
        writer_started_ev = threading.Event()
        started_threads: list[threading.Thread] = []

        def pause_after_writer_start(thread: threading.Thread) -> None:
            real_start(thread)
            started_threads.append(thread)
            if thread.name == "mcp-client-write":
                writer_started_ev.set()
                with client._cond:
                    self.assertTrue(client._cond.wait_for(lambda: client.ending is not None, timeout=HANG_GUARD_S))

        closer = InThread(lambda: (self.assertTrue(writer_started_ev.wait(timeout=HANG_GUARD_S)), client.close()))
        with mock.patch.object(threading.Thread, "start", pause_after_writer_start):
            with self.assertRaises(McpSessionEnded):
                client.open()
        closer.get()
        self.assertFalse(out.write_close_overlap)
        self.assertEqual(out.close_count, 1)
        self.assertFalse(instream.read_entered.is_set())
        for thread in started_threads:
            self.assertFalse(thread.is_alive())

        ping_in = io.BytesIO(b'{"jsonrpc":"2.0","id":99,"method":"ping"}\n')
        backing2 = _CountingOutStream()
        out2 = _BlockingOutStream(backing2)
        out2.arm_block_next()
        client2 = McpClient(ping_in, out2)
        for fn in (out2.release, client2.close):
            self.addCleanup(fn)
        opening = InThread(client2.open)
        self.assertTrue(out2.write_entered.wait(timeout=HANG_GUARD_S))
        client2.close()
        self.assertFalse(out2.write_close_overlap)
        self.assertEqual(out2.close_count, 0)
        out2.release()
        with self.assertRaises(McpSessionEnded):
            opening.get()
        self.assertTrue(backing2.closed_event.wait(timeout=HANG_GUARD_S))
        self.assertFalse(out2.write_close_overlap)
        self.assertEqual(out2.close_count, 1)

    def test_close_before_open_closes_output_once_and_refuses_later_open(self) -> None:
        instream, outstream = _BlockingInStream(), _CountingOutStream()
        client = McpClient(instream, outstream)
        client.close()
        client.close()
        self.assertTrue(outstream.closed)
        self.assertEqual(outstream.close_calls, 1)
        self.assertEqual(client.ending, CLIENT_SHUT)
        with self.assertRaises(RuntimeError):
            client.open()

    def test_immediate_eof_during_open_joins_deadline_thread_and_closes_output(self) -> None:
        instream, outstream = io.BytesIO(b""), _CountingOutStream()
        client = McpClient(instream, outstream)
        with self.assertRaises(McpSessionEnded):
            client.open()
        if client._deadline_thread is not None:
            self.assertFalse(client._deadline_thread.is_alive())
        client.close()
        self.assertTrue(outstream.closed_event.wait(timeout=HANG_GUARD_S))
        self.assertTrue(outstream.closed)
        self.assertEqual(outstream.close_calls, 1)


if __name__ == "__main__":
    unittest.main()
