"""Publication and writeback failures on a shared durability latch."""

import errno
import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core.workspace import _durable_io as dio

TIMEOUT_S = 30.0


class ObservedLock:
    """Signal contention on the actual latch lock, without relying on a sleep."""

    def __init__(self, lock, contended):
        self.lock = lock
        self.contended = contended

    def __enter__(self):
        if not self.lock.acquire(blocking=False):
            self.contended.set()
            if not self.lock.acquire(timeout=TIMEOUT_S):
                raise AssertionError("timed out acquiring the durability latch")
        return self

    def __exit__(self, *exc):
        self.lock.release()

    def _release_save(self):
        return self.lock._release_save()

    def _acquire_restore(self, saved):
        self.lock._acquire_restore(saved)


class PublicationRaceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.dst = self.root / "ledger"
        self.dst.write_bytes(b"old")
        self.latch = dio.TaintLatch()
        self.fault = OSError(errno.EIO, "disk writeback lost")

    def assert_tainted(self, call, *args, **kwargs):
        with self.assertRaises(dio.DurableIOError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, "E_DIO_TAINTED_EIO")
        self.assertIs(caught.exception.__cause__, self.fault)
        self.assertIs(self.latch.taint_error, self.fault)

    def test_replace_atomic_serialized_with_failing_fsync_taint(self):
        src = self.root / "staged"
        src.write_bytes(b"new")
        in_fsync = threading.Event()
        attempted = threading.Event()
        self.latch._sync = ObservedLock(self.latch._sync, attempted)

        def fail(fd):
            self.assertEqual(fd, -1)
            in_fsync.set()
            self.assertTrue(attempted.wait(TIMEOUT_S))
            raise self.fault

        def publish(staged, target):
            os.replace(staged, target)
            attempted.set()

        rename = mock.Mock(side_effect=publish)
        with mock.patch.object(os, "fsync", fail), ThreadPoolExecutor(1) as pool:
            flush = pool.submit(dio.fsync_or_taint, -1, latch=self.latch)
            self.assertTrue(in_fsync.wait(TIMEOUT_S))
            self.assert_tainted(dio.replace_atomic, src, self.dst, latch=self.latch, replace_fn=rename)
            self.assert_tainted(flush.result, TIMEOUT_S)
        rename.assert_not_called()
        self.assertEqual(self.dst.read_bytes(), b"old")
        self.assertEqual(src.read_bytes(), b"new")

    def test_publish_ledger_serialized_with_concurrent_fsync_taint(self):
        synced = threading.Event()
        attempted = threading.Event()
        self.latch._sync = ObservedLock(self.latch._sync, attempted)
        order = []

        def flush(fd):
            if fd == -1:
                order.append("fault")
                raise self.fault
            order.append("directory" if fd == -2 else "file")

        def sync(fd, *, latch):
            dio.fsync_or_taint(fd, latch=latch)
            synced.set()
            # Continue when the other flush blocks or finishes unguarded.
            self.assertTrue(attempted.wait(TIMEOUT_S))

        def concurrent_flush():
            self.assertTrue(synced.wait(TIMEOUT_S))
            try:
                dio.fsync_or_taint(-1, latch=self.latch)
            finally:
                attempted.set()

        def rename(src, dst):
            os.replace(src, dst)
            order.append("replace")

        def replace(src, dst, *, latch):
            # Exercise the nested parent flush on every OS with a synthetic dirfd.
            with mock.patch.object(os, "name", "posix"), mock.patch.object(os, "open", return_value=-2), \
                    mock.patch.object(os, "close") as close:
                report = dio.replace_atomic(src, dst, latch=latch, replace_fn=rename)
                self.assertEqual(report, dio.ReplaceReport(1, 0.0, None))
                close.assert_called_once_with(-2)

        with mock.patch.object(os, "fsync", flush), ThreadPoolExecutor(1) as pool:
            other = pool.submit(concurrent_flush)
            dio.publish_ledger(self.dst, {"n": 1}, self.latch, sync=sync, replace=replace)
            self.assert_tainted(other.result, TIMEOUT_S)
        self.assertEqual(order, ["file", "replace", "directory", "fault"])
        self.assertEqual(self.dst.read_bytes(), b'{"n":1}')

    def test_replace_atomic_releases_sync_during_windows_backoff(self):
        self.check_windows_backoff(nested=False)

    def test_publish_ledger_releases_sync_during_windows_backoff(self):
        self.check_windows_backoff(nested=True)

    def check_windows_backoff(self, *, nested):
        busy = PermissionError(errno.EACCES, "sharing violation")
        busy.winerror = 32
        rename = mock.Mock(side_effect=[busy, None])

        def backoff(delay):
            self.assertGreater(delay, 0)
            with mock.patch.object(os, "fsync", side_effect=self.fault):
                other = pool.submit(dio.fsync_or_taint, -1, latch=self.latch)
                self.assert_tainted(other.result, TIMEOUT_S)

        def replace(src, dst, *, latch):
            with mock.patch.object(os, "name", "nt"):
                return dio.replace_atomic(src, dst, latch=latch, sleep=backoff, replace_fn=rename)

        with ThreadPoolExecutor(1) as pool:
            if nested:
                self.assert_tainted(dio.publish_ledger, self.dst, {"n": 1}, self.latch,
                                    sync=dio.fsync_or_taint, replace=replace)
            else:
                self.assert_tainted(replace, "staged", self.dst, latch=self.latch)
        rename.assert_called_once()
        self.assertEqual(self.dst.read_bytes(), b"old")
        self.assertEqual(list(self.root.iterdir()), [self.dst])

    def test_recursive_lock_restores_all_levels_on_interrupted_sleep(self):
        for depth in (1, 2, 5):
            for error in (KeyboardInterrupt, RuntimeError):
                with self.subTest(depth=depth, error=error):
                    lock = threading.RLock()
                    self.latch._sync = lock
                    busy = PermissionError(errno.EACCES, "busy")
                    busy.winerror = 5

                    def available():
                        if not lock.acquire(blocking=False):
                            return False
                        lock.release()
                        return True

                    def interrupted(delay):
                        self.assertTrue(pool.submit(available).result(TIMEOUT_S))
                        raise error("interrupted")

                    with ThreadPoolExecutor(1) as pool, mock.patch.object(os, "name", "nt"):
                        for _ in range(depth - 1):
                            lock.acquire()
                        try:
                            with self.assertRaisesRegex(error, "interrupted"):
                                dio.replace_atomic("a", "b", latch=self.latch, sleep=interrupted,
                                                   replace_fn=mock.Mock(side_effect=busy))
                            self.assertEqual(pool.submit(available).result(TIMEOUT_S), depth == 1)
                        finally:
                            for _ in range(depth - 1):
                                lock.release()
                        self.assertTrue(pool.submit(available).result(TIMEOUT_S))

    def test_observed_lock_during_retry(self):
        self.latch._sync = ObservedLock(self.latch._sync, threading.Event())
        self.check_windows_backoff(nested=True)

    def test_failed_fdopen_closes_owned_fd_and_unlinks(self):
        fds = []

        def fail(fd, *args, **kwargs):
            fds.append(fd)
            raise RuntimeError("stream unavailable")

        with mock.patch.object(os, "close", wraps=os.close) as close, mock.patch.object(os, "fdopen", fail):
            with self.assertRaisesRegex(RuntimeError, "stream unavailable"):
                dio.publish_ledger(self.dst, {}, self.latch, sync=dio.fsync_or_taint, replace=dio.replace_atomic)
        self.assertEqual(len(fds), 1)
        if not close.called:
            os.close(fds[0])
        close.assert_called_once_with(fds[0])
        with self.assertRaises(OSError):
            os.fstat(fds[0])
        self.assertEqual(list(self.root.iterdir()), [self.dst])

    def test_serialization_error_and_flush_fault_cleanup(self):
        replace = mock.Mock()
        with self.assertRaises(ValueError):
            dio.publish_ledger(self.dst, {"value": float("nan")}, self.latch,
                               sync=dio.fsync_or_taint, replace=replace)
        self.assertEqual(list(self.root.iterdir()), [self.dst])
        self.assertIsNone(self.latch.taint_error)
        fdopen = os.fdopen

        def fail_flush(*args, **kwargs):
            stream = fdopen(*args, **kwargs)
            stream.flush = mock.Mock(side_effect=[self.fault, None])
            return stream

        with mock.patch.object(os, "fdopen", fail_flush):
            self.assert_tainted(dio.publish_ledger, self.dst, {}, self.latch,
                                sync=dio.fsync_or_taint, replace=replace)
        replace.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [self.dst])
        self.assertEqual(self.dst.read_bytes(), b"old")

    def test_sync_hook_cannot_publish_after_taint(self):
        replace = mock.Mock()

        def sync(fd, *, latch):
            latch.taint(self.fault)

        self.assert_tainted(dio.publish_ledger, self.dst, {}, self.latch, sync=sync, replace=replace)
        replace.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [self.dst])

    def test_publish_orders_writers_across_retry(self):
        busy = PermissionError(errno.EACCES, "busy")
        busy.winerror = 32
        contended = threading.Event()
        if hasattr(self.latch, "_publication"):
            self.latch._publication = ObservedLock(self.latch._publication, contended)
        order = []

        def later():
            try:
                dio.publish_ledger(self.dst, {"n": 2}, self.latch, sync=dio.fsync_or_taint,
                                   replace=dio.replace_atomic)
                order.append("second")
            finally:
                contended.set()

        def backoff(delay):
            nonlocal future
            future = pool.submit(later)
            self.assertTrue(contended.wait(TIMEOUT_S))

        def rename(src, dst):
            if not order:
                order.append("busy")
                raise busy
            os.replace(src, dst)
            order.append("first")

        def replace(src, dst, *, latch):
            return dio.replace_atomic(src, dst, latch=latch, sleep=backoff, replace_fn=rename)

        future = None
        with ThreadPoolExecutor(1) as pool, mock.patch.object(os, "name", "nt"):
            dio.publish_ledger(self.dst, {"n": 1}, self.latch, sync=dio.fsync_or_taint, replace=replace)
            future.result(TIMEOUT_S)
        self.assertEqual(order, ["busy", "first", "second"])
        self.assertEqual(list(self.root.iterdir()), [self.dst])
        self.assertEqual(self.dst.read_bytes(), b'{"n":2}')

    def test_ledger_lock_order_rejects_callback_inversion(self):
        self.dst.write_bytes(b"{}")

        def sync(fd, *, latch):
            with dio.locked_ledger(self.dst, latch):
                self.fail("lock order inversion")

        with self.assertRaises(dio.DurableIOError) as raised:
            dio.publish_ledger(self.dst, {}, self.latch, sync=sync, replace=dio.replace_atomic)
        self.assertEqual(raised.exception.code, "E_DIO_REPLACE_NONRETRYABLE")
        self.assertEqual(list(self.root.iterdir()), [self.dst])

    def test_shared_latch_nested_ledger_publications(self):
        self.check_nested_ledgers(self.latch)

    def test_distinct_latches_allow_nested_ledger_transactions(self):
        self.check_nested_ledgers(dio.TaintLatch())

    def check_nested_ledgers(self, other_latch):
        first = self.root / "first.json"
        second = self.root / "second.json"
        with dio.locked_ledger(first, self.latch) as state_a:
            state_a["a"] = 1
            with dio.locked_ledger(second, other_latch) as state_b:
                state_b["b"] = 2
                dio.publish_ledger(second, state_b, other_latch,
                                   sync=dio.fsync_or_taint, replace=dio.replace_atomic)
            dio.publish_ledger(first, state_a, self.latch,
                               sync=dio.fsync_or_taint, replace=dio.replace_atomic)
        self.assertEqual(first.read_bytes(), b'{"a":1}')
        self.assertEqual(second.read_bytes(), b'{"b":2}')

    def test_same_lock_path_rejected_before_open(self):
        first = self.root / "first"
        alias = self.root / "subdir" / ".." / "first"
        (self.root / "subdir").mkdir()
        with dio.locked_ledger(first, self.latch), dio.locked_ledger(self.root / "other", self.latch):
            for path, latch in ((first, self.latch), (alias, self.latch), (alias, dio.TaintLatch())):
                with self.subTest(path=path), mock.patch.object(os, "open") as opened:
                    with self.assertRaisesRegex(dio.DurableIOError, "invalid ledger lock order") as caught:
                        with dio.locked_ledger(path, latch):
                            self.fail("recursive file lock")
                    self.assertEqual(caught.exception.code, "E_DIO_REPLACE_NONRETRYABLE")
                    opened.assert_not_called()
        with dio.locked_ledger(first, self.latch) as state:
            self.assertEqual(state, {})

    def test_publication_and_sync_forbid_reverse_acquisition(self):
        for held in (dio._PUBLISH, dio._SYNC):
            for requested in (dio._LEDGER, dio._PUBLISH):
                with self.subTest(held=held, requested=requested), dio._operation(self.latch, held):
                    with self.assertRaises(dio.DurableIOError) as caught:
                        with dio._operation(self.latch, requested):
                            self.fail("invalid lock order")
                    self.assertEqual(caught.exception.code, "E_DIO_REPLACE_NONRETRYABLE")

    def test_verify_approval_shared_replay_and_fatigue_latch(self):
        from recursion_core.approvals import effect_card as cards
        from recursion_core.approvals.tests import test_effect_card as fixtures

        replay, fatigue = self.root / "replay", self.root / "fatigue"
        gate = cards.ApprovalReplayGate(replay, latch=self.latch)
        governor = cards.FatigueGovernor(fatigue, latch=self.latch)
        self.enterContext(mock.patch.object(fixtures.signing, "verify", fixtures.verify_test_message))
        raw = cards.sign_card(fixtures.unsigned(), fixtures.sign_test_message)
        card = cards.verify(raw, trusted_proposers=fixtures.registry(fixtures.principal("agent")))
        human = fixtures.principal("human")
        for count, decision in enumerate(("approve", "deny"), 1):
            with self.subTest(decision=decision):
                approval = cards.sign_approval(card, fixtures.sign_test_message, decision=decision,
                                               approver=human, issued_at_ms=100, nonce=str(count) * 32)
                result = cards.verify_approval(approval, card, trusted_approvers=fixtures.registry(human),
                                               replay_ledger=gate, governor=governor, now_ms=100 + count)
                self.assertEqual((result.decision, result.hem05_state), (decision, "READY"))
                self.assertEqual(len(json.loads(replay.read_bytes())["consumed"]), count)
                self.assertEqual(json.loads(fatigue.read_bytes()), {fixtures.PERSON: {"fast": [101]}})

    def test_posix_directory_open_failure_does_not_retry(self):
        rename = mock.Mock()
        with mock.patch.object(os, "name", "posix"), mock.patch.object(os, "open", side_effect=self.fault), \
                mock.patch.object(os, "close") as close:
            self.assert_tainted(dio.replace_atomic, "a", "b", latch=self.latch, replace_fn=rename)
        rename.assert_called_once_with("a", "b")
        close.assert_not_called()

    def test_fsync_waits_for_replace_outcome(self):
        for failure in (self.fault, FileNotFoundError(errno.ENOENT, "gone")):
            with self.subTest(failure=failure), ThreadPoolExecutor(1) as pool:
                latch = dio.TaintLatch()
                attempted = threading.Event()
                latch._sync = ObservedLock(latch._sync, attempted)
                entered = threading.Event()

                def fail(src, dst):
                    entered.set()
                    self.assertTrue(attempted.wait(TIMEOUT_S))
                    raise failure

                with mock.patch.object(os, "fsync") as sync:
                    task = pool.submit(dio.replace_atomic, "a", "b", latch=latch, replace_fn=fail)
                    self.assertTrue(entered.wait(TIMEOUT_S))
                    if failure is self.fault:
                        with self.assertRaises(dio.DurableIOError):
                            dio.fsync_or_taint(-1, latch=latch)
                        sync.assert_not_called()
                    else:
                        dio.fsync_or_taint(-1, latch=latch)
                        sync.assert_called_once_with(-1)
                    with self.assertRaises(dio.DurableIOError) as caught:
                        task.result(TIMEOUT_S)
                    self.assertIs(caught.exception.__cause__, failure)

    def test_explicit_taint_is_ordered_with_replace(self):
        attempted = threading.Event()
        self.latch._sync = ObservedLock(self.latch._sync, attempted)

        def taint():
            try:
                self.latch.taint(self.fault)
            finally:
                attempted.set()

        def rename(src, dst):
            nonlocal other
            other = pool.submit(taint)
            self.assertTrue(attempted.wait(TIMEOUT_S))
            self.assertEqual(self.latch.state, dio.DioState.CLEAN)
            self.latch.check_writable()

        other = None
        with ThreadPoolExecutor(1) as pool, mock.patch.object(os, "name", "nt"):
            dio.replace_atomic("a", "b", latch=self.latch, replace_fn=rename)
            other.result(TIMEOUT_S)
        self.assert_tainted(self.latch.check_writable)
