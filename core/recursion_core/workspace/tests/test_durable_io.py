"""Fault injection at the flight store, ledger and deterministic replay boundaries."""

import ctypes
import errno
import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest import mock

from recursion_core.events import turn_codec
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _durable_io as dio
from recursion_core.workspace import _flight_store as flight
from recursion_core.workspace import replay
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric


def win_error(code):
    exc = OSError(errno.EACCES, "injected error")
    exc.winerror = code
    return exc


def writeback_faults():
    yield OSError(errno.EIO, "fault")
    yield OSError(errno.ENOSPC, "fault")
    if hasattr(errno, "EDQUOT"):
        yield OSError(errno.EDQUOT, "fault")
    yield win_error(1117)


class Clock:
    def __init__(self):
        self.seconds = 0.0
        self.delays = []

    def now(self):
        return self.seconds

    def sleep(self, delay):
        self.delays.append(delay)
        self.seconds += delay


class DurableTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.latch = dio.TaintLatch()
        self.store = flight.FlightBundleStore(self.root)

    def refuses(self, code, fn, *args, **kwargs):
        with self.assertRaises(dio.DurableIOError) as caught:
            fn(*args, **kwargs)
        self.assertIsInstance(caught.exception, OSError)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def storm(self, seconds, code, clock):
        def busy(src, dst):
            if clock.seconds < seconds:
                raise win_error(code)

        with mock.patch.object(os, "name", "nt"):
            return dio.replace_atomic("staged", "target", latch=self.latch, rng=random.Random(42),
                                      clock=clock.now, sleep=clock.sleep, replace_fn=busy)

    def test_cold_import_diet(self):
        script = """
import sys
sys.path.insert(0, sys.argv[1])
before = set(sys.modules)
from recursion_core.workspace import _durable_io, _flight_store
blocked = {"random", "_random", "tempfile", "shutil", "bz2", "_bz2", "lzma", "_lzma", "_compression"}
print(sorted((sys.modules.keys() - before) & blocked))
"""
        result = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script,
                                 str(Path(dio.__file__).resolve().parents[2])],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "[]")

    def test_rng_only_created_on_windows_retry(self):
        clock = Clock()
        rename = mock.Mock(side_effect=[None, win_error(32), win_error(5), None])
        with mock.patch.object(os, "name", "nt"), mock.patch.object(random, "SystemRandom") as factory:
            factory.return_value.uniform.return_value = 0.005
            dio.replace_atomic("a", "b", latch=self.latch, replace_fn=rename)
            factory.assert_not_called()
            report = dio.replace_atomic("a", "b", latch=self.latch, replace_fn=rename,
                                        clock=clock.now, sleep=clock.sleep)
        factory.assert_called_once_with()
        self.assertEqual(report, dio.ReplaceReport(3, 0.01, 5))

    def test_lock_and_staging_descriptors_are_private(self):
        ledger = self.root / "state"
        flags = getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOINHERIT", 0) | getattr(os, "O_NOFOLLOW", 0)
        with mock.patch.object(os, "open", wraps=os.open) as opened:
            with dio.locked_ledger(ledger, self.latch) as state:
                opened.assert_called_once_with(self.root / "state.lock", flags | os.O_CREAT | os.O_RDWR, 0o600)
                state["count"] = 1
                occupied = self.root / ("." + "00" * 8 + ".tmp")
                occupied.write_bytes(b"other writer")
                opened.reset_mock()
                with mock.patch.object(os, "urandom", side_effect=[bytes(8), b"x" * 8]):
                    dio.publish_ledger(ledger, state, self.latch, sync=dio.fsync_or_taint, replace=dio.replace_atomic)
                for call in opened.call_args_list[:2]:
                    self.assertEqual(call.args[1:], (flags | os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
                self.assertEqual(opened.call_args_list[0].args[0], occupied)
                self.assertEqual(opened.call_args_list[1].args[0].parent, ledger.parent)
        self.assertEqual(occupied.read_bytes(), b"other writer")
        self.assertEqual(json.loads(ledger.read_bytes()), {"count": 1})

    def test_busy_windows_lock_is_structured_and_closed(self):
        ledger = self.root / "state"
        err = win_error(33)
        crt = mock.Mock(LK_LOCK=1)
        crt.locking.side_effect = err
        with mock.patch.object(os, "name", "nt"), mock.patch.object(ctypes, "WinDLL", create=True), \
                mock.patch.dict(sys.modules, {"msvcrt": crt}), mock.patch.object(os, "close", wraps=os.close) as close:
            with self.assertRaises(dio.DurableIOError) as caught:
                with dio.locked_ledger(ledger, self.latch):
                    self.fail("entered ledger without a lock")
            fd = crt.locking.call_args.args[0]
            crt.locking.assert_called_once_with(fd, crt.LK_LOCK, 1)
            close.assert_called_once_with(fd)
        self.assertIs(caught.exception.__cause__, err)
        self.assertEqual(caught.exception.code, "E_DIO_REPLACE_BUDGET_EXHAUSTED")
        self.assertEqual(caught.exception.winerror, 33)

    def test_ntfs_sharing_violation_storm_15s(self):
        for code in (5, 32):
            with self.subTest(winerror=code):
                clock = Clock()
                report = self.storm(8.0, code, clock)
                self.assertGreaterEqual(report.waited_s, 8.0)
                self.assertLess(report.waited_s, 15.0)
                self.assertEqual(report.attempts, len(clock.delays) + 1)
                self.assertEqual(report.last_winerror, code)
                self.assertEqual(report.waited_s, clock.seconds)
                for k, delay in enumerate(clock.delays):
                    self.assertGreaterEqual(delay, 0.001)
                    self.assertLessEqual(delay, min(1.0, 0.010 * 2**k))
                clock = Clock()
                err = self.refuses("E_DIO_REPLACE_BUDGET_EXHAUSTED", self.storm, 18.0, code, clock)
                self.assertEqual(err.winerror, code)
                self.assertGreaterEqual(clock.seconds, 15.0)
                self.assertLess(clock.seconds, 16.0)
                self.assertEqual(self.latch.state, dio.DioState.CLEAN)
        for exc in (win_error(33), win_error(183), OSError(errno.ENOENT, "gone"), OSError(errno.EXDEV, "device")):
            do_replace, sleep = mock.Mock(side_effect=exc), mock.Mock()
            with mock.patch.object(os, "name", "nt"):
                err = self.refuses("E_DIO_REPLACE_NONRETRYABLE", dio.replace_atomic, "a", "b",
                                   latch=self.latch, replace_fn=do_replace, sleep=sleep)
            do_replace.assert_called_once_with("a", "b")
            sleep.assert_not_called()
            self.assertIs(err.__cause__, exc)
            self.assertEqual(err.errno, exc.errno)

    def test_zero_jitter_floor_and_explicit_budget(self):
        clock = Clock()
        rng = mock.Mock()
        rng.uniform.return_value = 0.0
        busy = mock.Mock(side_effect=win_error(5))
        with mock.patch.object(os, "name", "nt"):
            self.refuses("E_DIO_REPLACE_BUDGET_EXHAUSTED", dio.replace_atomic, "a", "b", latch=self.latch,
                         budget_s=0.004, clock=clock.now, sleep=clock.sleep, rng=rng, replace_fn=busy)
        self.assertEqual(clock.delays, [0.001] * 4)
        self.assertEqual(busy.call_count, 5)

    def test_posix_never_retries_and_syncs_parent_once(self):
        rename, sleep = mock.Mock(side_effect=win_error(32)), mock.Mock()
        with mock.patch.object(os, "name", "posix"):
            self.refuses("E_DIO_REPLACE_NONRETRYABLE", dio.replace_atomic, "a", "b",
                         latch=self.latch, replace_fn=rename, sleep=sleep)
            sleep.assert_not_called()
            rename.side_effect = None
            with mock.patch.object(os, "open", return_value=123) as opened, \
                    mock.patch.object(os, "close") as close, mock.patch.object(os, "fsync") as sync:
                report = dio.replace_atomic("a", "b", latch=self.latch, replace_fn=rename)
                self.assertEqual(report, dio.ReplaceReport(1, 0.0, None))
                self.assertEqual(opened.call_args.args[0], ".")
                self.assertTrue(opened.call_args.args[1] & getattr(os, "O_DIRECTORY", 0) or not hasattr(os, "O_DIRECTORY"))
                sync.assert_called_once_with(123)
                close.assert_called_once_with(123)
                sync.side_effect = OSError(errno.EIO, "directory lost")
                rename.reset_mock()
                self.refuses("E_DIO_TAINTED_EIO", dio.replace_atomic, "a", "b",
                             latch=self.latch, replace_fn=rename)
                rename.assert_called_once_with("a", "b")
                self.assertEqual(close.call_count, 2)

    def test_replace_writeback_fault_taints_latch(self):
        for name in ("nt", "posix"):
            # A writeback errno must take precedence over a retryable sharing violation.
            conflict = OSError(errno.EIO, "writeback")
            conflict.winerror = 32
            for exc in (*writeback_faults(), conflict):
                with self.subTest(platform=name, errno=exc.errno, winerror=getattr(exc, "winerror", None)), \
                        mock.patch.object(os, "name", name), mock.patch.object(os, "open") as opened, \
                        mock.patch.object(os, "fsync") as sync:
                    latch = dio.TaintLatch()
                    do_replace, sleep = mock.Mock(side_effect=[exc]), mock.Mock()
                    err = self.refuses("E_DIO_TAINTED_EIO", dio.replace_atomic, "a", "b",
                                       latch=latch, replace_fn=do_replace, sleep=sleep)
                    do_replace.assert_called_once_with("a", "b")
                    sleep.assert_not_called()
                    self.assertIs(err.__cause__, exc)
                    self.assertEqual(latch.state, dio.DioState.TAINTED_EIO)
                    self.assertIs(latch.taint_error, exc)

                    blocked = mock.Mock()
                    self.refuses("E_DIO_TAINTED_EIO", dio.replace_atomic, "a", "b", latch=latch, replace_fn=blocked)
                    self.refuses("E_DIO_TAINTED_EIO", dio.fsync_or_taint, 7, latch=latch)
                    self.refuses("E_DIO_TAINTED_EIO", latch.check_writable)
                    blocked.assert_not_called()
                    opened.assert_not_called()
                    sync.assert_not_called()

    def test_replace_honors_os_replace_patch(self):
        source = self.root / "staged"
        target = self.root / "committed"
        source.write_bytes(b"new")
        exc = OSError(errno.EIO, "writeback")
        with mock.patch.object(os, "name", "nt"), mock.patch.object(dio, "_move_file") as move_file, \
                mock.patch.object(os, "replace", wraps=os.replace) as rename:
            report = dio.replace_atomic(source, target, latch=self.latch)
            self.assertEqual(report, dio.ReplaceReport(1, 0.0, None))
            rename.assert_called_once_with(str(source), str(target))
            self.assertEqual(target.read_bytes(), b"new")

            source.write_bytes(b"pending")
            rename.reset_mock()
            rename.side_effect = exc
            err = self.refuses("E_DIO_TAINTED_EIO", dio.replace_atomic, source, target, latch=self.latch)
            rename.assert_called_once_with(str(source), str(target))
            move_file.assert_not_called()
        self.assertIs(err.__cause__, exc)
        self.assertEqual(self.latch.state, dio.DioState.TAINTED_EIO)
        self.assertIs(self.latch.taint_error, exc)
        self.assertEqual(target.read_bytes(), b"new")

    def test_first_import_under_os_replace_patch_restores_native(self):
        script = """
import errno
import os
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, sys.argv[1])
source = Path(sys.argv[2]) / "staged"
target = source.with_name("committed")
source.write_bytes(b"new")
target.write_bytes(b"old")
assert "recursion_core.workspace._durable_io" not in sys.modules
with mock.patch.object(os, "replace", side_effect=OSError(errno.EIO, "early patch")) as rename:
    import recursion_core.workspace._durable_io as dio

    assert os.replace is not dio._OS_REPLACE
    latch = dio.TaintLatch()
    with mock.patch.object(os, "name", "nt"), mock.patch.object(dio, "_move_file") as move_file:
        try:
            dio.replace_atomic(source, target, latch=latch)
        except dio.DurableIOError as err:
            assert err.code == "E_DIO_TAINTED_EIO", err.code
        else:
            raise AssertionError("expected the early os.replace patch to raise")
        rename.assert_called_once_with(str(source), str(target))
        move_file.assert_not_called()
    assert latch.state is dio.DioState.TAINTED_EIO

assert os.replace is dio._OS_REPLACE
dio.replace_atomic(source, target, latch=dio.TaintLatch())
assert not source.exists()
assert target.read_bytes() == b"new"
"""
        result = subprocess.run([sys.executable, "-I", "-B", "-c", script,
                                 str(Path(dio.__file__).resolve().parents[2]), str(self.root)],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_replace(self):
        source = self.root / "staged"
        target = self.root / "committed"
        target.write_bytes(b"old")
        source.write_bytes(b"new")
        self.assertEqual(dio.replace_atomic(source, target, latch=self.latch), dio.ReplaceReport(1, 0.0, None))
        self.assertFalse(source.exists())
        self.assertEqual(target.read_bytes(), b"new")
        err = self.refuses("E_DIO_REPLACE_NONRETRYABLE", dio.replace_atomic, source, target, latch=self.latch)
        self.assertEqual(err.errno, errno.ENOENT)
        if os.name == "nt" and hasattr(ctypes, "WinDLL"):
            self.assertEqual(err.winerror, 2)
        self.assertEqual(target.read_bytes(), b"new")

    def test_taint_during_backoff(self):
        busy = mock.Mock(side_effect=win_error(32))
        with mock.patch.object(os, "name", "nt"):
            self.refuses("E_DIO_TAINTED_EIO", dio.replace_atomic, "a", "b", latch=self.latch,
                         sleep=lambda _: self.latch.taint(OSError(errno.EIO, "writeback")), replace_fn=busy)
        busy.assert_called_once_with("a", "b")

    def test_fsync_eio_taints_store(self):
        for exc in writeback_faults():
            latch = dio.TaintLatch()
            self.assertEqual(latch.state, dio.DioState.CLEAN)
            self.assertIsNone(latch.taint_error)
            with mock.patch.object(os, "fsync", side_effect=exc) as sync, \
                    mock.patch.object(os, "open") as opened:
                err = self.refuses("E_DIO_TAINTED_EIO", dio.fsync_or_taint, 7, latch=latch)
                self.assertIs(err.__cause__, exc)
                self.assertIs(latch.taint_error, exc)
                latch.taint(OSError(errno.EIO, "later error"))
                self.assertIs(latch.taint_error, exc)
                self.assertEqual(latch.state, dio.DioState.TAINTED_EIO)
                do_replace = mock.Mock()
                self.refuses("E_DIO_TAINTED_EIO", dio.replace_atomic, "a", "b", latch=latch, replace_fn=do_replace)
                self.refuses("E_DIO_TAINTED_EIO", dio.fsync_or_taint, 7, latch=latch)
                self.refuses("E_DIO_TAINTED_EIO", latch.check_writable)
                opened.assert_not_called()
                sync.assert_called_once_with(7)
                do_replace.assert_not_called()
            self.assertEqual(list(self.root.iterdir()), [])

    def test_non_taint_fsync_error_propagates(self):
        exc = OSError(errno.EBADF, "not open")
        with mock.patch.object(os, "fsync", side_effect=exc):
            with self.assertRaises(OSError) as caught:
                dio.fsync_or_taint(7, latch=self.latch)
        self.assertIs(caught.exception, exc)
        self.assertEqual(self.latch.state, dio.DioState.CLEAN)

    def test_first_failed_fsync_blocks_other_threads(self):
        ready = threading.Barrier(6)

        def flush(i):
            ready.wait(timeout=5)
            return self.refuses("E_DIO_TAINTED_EIO", dio.fsync_or_taint, i, latch=self.latch).code

        with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "loss")) as sync:
            with ThreadPoolExecutor(6) as pool:
                self.assertEqual(list(pool.map(flush, range(6))), ["E_DIO_TAINTED_EIO"] * 6)
        self.assertEqual(sync.call_count, 1)

    def test_delegate_and_store_latch(self):
        with mock.patch.object(flight, "replace_atomic") as replace_op:
            flight._replace_atomic_retry(self.root, self.root)
            replace_op.assert_called_once_with(self.root, self.root, latch=flight._DEFAULT_TAINT_LATCH)
            flight._replace_atomic_retry(self.root, self.root, latch=self.latch)
            replace_op.assert_called_with(self.root, self.root, latch=self.latch)
        self.store.get_or_create_hmac_key()
        before = set(self.root.rglob("*"))
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "lost")) as sync:
            self.refuses("E_DIO_TAINTED_EIO", self.store.write_bundle, "run", b"new", recorded_seq=2)
            self.assertEqual(self.store.taint_latch.state, dio.DioState.TAINTED_EIO)
            with mock.patch.object(os, "open") as opened:
                self.refuses("E_DIO_TAINTED_EIO", self.store.write_bundle, "run", b"retry", recorded_seq=2)
                self.refuses("E_DIO_TAINTED_EIO", self.store.get_or_create_hmac_key)
                opened.assert_not_called()
            self.assertEqual(sync.call_count, 1)
        self.assertEqual(set(self.root.rglob("*")), before)

    def test_key_creation_fsync_failure_never_caches_key(self):
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.ENOSPC, "full")):
            self.refuses("E_DIO_TAINTED_EIO", self.store.get_or_create_hmac_key)
        self.assertIsNone(self.store.read_hmac_key())
        self.assertEqual(self.store.taint_latch.state, dio.DioState.TAINTED_EIO)

    def envelope(self, text, seq):
        mount = Mount(snapshot_from_files({"/note": b"old"}))
        bundle = replay.execute_trajectory(
            mount, mount.fork(mount.main),
            [replay.TrajectoryAction("vfs.cat", "/note"),
             replay.TrajectoryAction("vfs.write", "/note", {"content_utf8": text})],
            run_id="run", ambient_boundary=replay.AmbientBoundary.create(),
        )
        return flight._serialize_bundle_envelope(
            "run", bundle, hmac_key=self.store.get_or_create_hmac_key(), source="test",
            recorded_seq=seq, recorded_at=1.0, promoted=False, promotion_reason="",
        )

    def test_crash_between_write_and_rename(self):
        old, new = self.envelope("first", 1), self.envelope("second", 2)
        self.assertNotEqual(old, new)
        self.assertEqual(self.store.write_bundle("run", old, recorded_seq=1), (True, "ok", 0))
        target = self.store.bundles_dir / "run.json"
        captured = []

        def crash(src, dst, *, latch):
            self.assertIs(latch, self.store.taint_latch)
            self.assertEqual(dst, target)
            captured.append(src.read_bytes())
            raise InterruptedError("simulated crash")

        with mock.patch.object(flight, "_replace_atomic_retry", side_effect=crash):
            with self.assertRaises(InterruptedError):
                self.store.write_bundle("run", new, recorded_seq=2)
        self.assertEqual(captured, [new])
        self.assertEqual(target.read_bytes(), old)
        # A killed process has no opportunity to unlink the staged file.
        orphan = self.store.bundles_dir / ".run.orphan.tmp"
        orphan.write_bytes(new)
        cold = flight.FlightBundleStore(self.root)
        cold.ensure_dirs()
        self.assertFalse(orphan.exists())
        rubric = SplitRubric([RubricCheck("exits", "all_tool_exits_ok")])
        for seq in (1, 2):
            if seq == 2:
                self.assertTrue(cold.write_bundle("run", new, recorded_seq=2)[0])
            actual = target.read_bytes()
            self.assertTrue((actual == old) ^ (actual == new))
            bundle, _, meta = cold.read_bundle("run")
            self.assertEqual(meta["recorded_seq"], seq)
            report = replay.replay_and_grade(bundle, rubric)
            self.assertTrue(report.detached_replay)
            self.assertEqual(report.replay_drift, 0.0)

    def test_exit0_without_terminal_event(self):
        self.assertEqual(replay.classify_terminal_status(0, False), "ABORTED_UNTERMINATED")
        self.refuses("E_REPLAY_UNTERMINATED", replay.classify_terminal_status, 0, False, strict=True)
        self.assertEqual(replay.classify_terminal_status(0, True, strict=True), "COMPLETED")
        for event in (True, False):
            self.assertEqual(replay.classify_terminal_status(1, event, strict=True), "FAILED")

    def test_tbw1_continuity(self):
        frames, records = [], []
        previous = turn_codec.GENESIS
        for seq in range(1, 5):
            record = dict(seq=seq, turn_id=f"turn-{seq}", kind="turn", at="2026-12-24T00:00:00.000Z",
                          payload={"index": seq}, refs={})
            frame = turn_codec.encode_frame(record, previous)
            frames.append(frame)
            records.append(record)
            previous = turn_codec.frame_digest(frame)
        self.assertEqual(replay.verify_tbw1_chain(frames), records)
        self.assertEqual(replay.verify_tbw1_chain(frames[:3]), records[:3])
        self.assertEqual(replay.verify_tbw1_chain([]), [])

        # Keep the predecessor link valid and change only the last record's sequence.
        for idx, seq in ((1, 3), (2, 2), (3, 2)):
            with self.subTest(idx=idx, seq=seq):
                prev = turn_codec.frame_digest(frames[idx - 1])
                last = turn_codec.encode_frame(dict(records[idx], seq=seq), prev)
                err = self.refuses("E_DIO_CHAIN_BREAK", replay.verify_tbw1_chain, frames[:idx] + [last])
                self.assertEqual(str(err), f"tbw1 chain break at index {idx}: expected seq {idx + 1}, got {seq}")

        for bad in (frames[0], frames[2], frames[1][:-1], bytearray(frames[1]), None):
            err = self.refuses("E_DIO_CHAIN_BREAK", replay.verify_tbw1_chain, [frames[0], bad])
            self.assertIn("index 1", str(err))
        err = self.refuses("E_DIO_CHAIN_BREAK", replay.verify_tbw1_chain, [frames[1]])
        self.assertIn("index 0: predecessor_mismatch", str(err))
        # The encoder refuses seq 2 at genesis, so replace the predecessor in the header.
        at_genesis = frames[1].replace(turn_codec.frame_digest(frames[0]), turn_codec.GENESIS, 1)
        err = self.refuses("E_DIO_CHAIN_BREAK", replay.verify_tbw1_chain, [at_genesis])
        self.assertIn("index 0: genesis_mismatch", str(err))

    def test_binding_vector_width_and_epoch(self):
        for fmt, width in (("sha1", 20), ("sha256", 32)):
            a, b = b"\x01" * width, b"\xfe" * width
            for epoch in (0, 42, 2**64 - 1):
                expected = hashlib.sha256(b"csl.verdict.v1\x00" + a + b + struct.pack(">Q", epoch)).hexdigest()
                actual = replay.compute_verdict_binding_digest(a.hex(), b.hex(), epoch, oid_format=fmt)
                self.assertEqual(actual, "sha256:" + expected)
        for a, b, epoch, fmt in (("a" * 40, "b" * 64, 0, "sha256"), ("a" * 64, "b" * 40, 1, "sha1"),
                                 ("g" * 64, "b" * 64, 0, "sha256"), ("A" * 64, "b" * 64, 0, "sha256"),
                                 ("a" * 40, "b" * 40, 0, "sha512")):
            self.refuses("E_DIO_VERDICT_BINDING", replay.compute_verdict_binding_digest, a, b, epoch, oid_format=fmt)
        for epoch in (True, 1.5, -1, 2**64, "42"):
            self.refuses("E_DIO_VERDICT_BINDING", replay.compute_verdict_binding_digest, "a" * 64, "b" * 64, epoch)

    def token(self, epoch=7):
        binding = replay.compute_verdict_binding_digest("a" * 64, "b" * 64, epoch)
        return replay.ResumeToken("session", "branch", replay.mint_fork_nonce(), epoch, binding)

    def consume(self, token, *, tree="a", spec="b", minimum=0):
        gate = replay.ConsumeOnceResumeGate(self.root / "ledger", latch=self.latch)
        return gate.consume(token, workspace_tree_oid=tree * 64, check_spec_oid=spec * 64, min_epoch_id=minimum)

    def test_rollback_replay_xm_vc(self):
        token = self.token()
        for invalid in (dict(tree="c"), dict(spec="d"), dict(minimum=8)):
            self.refuses("E_DIO_VERDICT_BINDING", self.consume, token, **invalid)
        self.assertFalse((self.root / "ledger").exists())
        self.assertEqual(self.consume(token), token)
        self.refuses("E_DIO_VERDICT_BINDING", self.consume, self.token(6))
        self.refuses("E_DIO_RESUME_REPLAYED", self.consume, token)
        self.refuses("E_DIO_RESUME_REPLAYED", self.consume, replace(self.token(8), fork_nonce=token.fork_nonce))
        other = replace(self.token(5), branch_id="sibling")
        self.assertEqual(self.consume(other), other)

    def test_fork_nonce_isolation_and_discriminator(self):
        first, second = self.token(), self.token()
        self.assertNotEqual(first.fork_nonce, second.fork_nonce)
        self.assertRegex(first.fork_nonce, "^[a-f0-9]{32}$")
        for field in ("session_id", "branch_id", "fork_nonce"):
            for invalid in (None, "", 123):
                self.refuses("E_DIO_RESUME_DISCRIMINATOR", self.consume, replace(first, **{field: invalid}))
        for nonce in ("F" * 32, "0" * 31, "1" * 33, "z" * 32, "a" * 32 + "\n"):
            err = self.refuses("E_DIO_RESUME_DISCRIMINATOR", self.consume, replace(first, fork_nonce=nonce))
            self.assertEqual(str(err), "invalid fork_nonce")
        self.assertFalse((self.root / "ledger").exists())
        self.assertEqual(self.consume(first), first)
        self.assertEqual(self.consume(second), second)
        doc = json.loads((self.root / "ledger").read_bytes())
        self.assertEqual(set(doc["session"]["branch"]["consumed"]), {first.fork_nonce, second.fork_nonce})

    def test_corrupt_resume_ledger_fails_closed(self):
        ledger = self.root / "ledger"
        token = self.token()
        malformed = [b"{bad", b"\xff", b"[]", b'{"session": []}', b'{"session":{},"session":{}}',
                     b'{"other":NaN}', b'{"other":Infinity}']
        for branch in (False, [], None, {}, {"epoch": "bad"}, {"epoch": True, "consumed": {}},
                       {"epoch": 1, "consumed": []}, {"epoch": 1, "consumed": {token.fork_nonce: "bad"}},
                       {"epoch": 1, "consumed": {token.fork_nonce: 2}}):
            malformed.append(json.dumps({"session": {"branch": branch}}).encode())
        for raw in malformed:
            with self.subTest(raw=raw):
                ledger.write_bytes(raw)
                self.refuses("E_DIO_CHAIN_BREAK", self.consume, token)
                self.assertEqual(ledger.read_bytes(), raw)

    def test_capacity_per_branch_survives_restart(self):
        self.assertEqual(replay.MAX_CONSUMED_PER_BRANCH, 4096)
        ledger = self.root / "ledger"

        def submit(token):
            gate = replay.ConsumeOnceResumeGate(ledger, max_consumed_per_branch=2)
            return gate.consume(token, workspace_tree_oid="a" * 64, check_spec_oid="b" * 64)

        first, second, third = self.token(), self.token(), self.token(8)
        self.assertEqual(submit(first), first)
        self.assertEqual(submit(second), second)
        before = ledger.read_bytes()
        self.refuses("E_DIO_RESUME_REPLAYED", submit, first)
        err = self.refuses("E_DIO_CHAIN_BREAK", submit, third)
        self.assertEqual(str(err), "resume ledger capacity exceeded")
        self.assertEqual(ledger.read_bytes(), before)
        sibling = replace(third, branch_id="sibling")
        self.assertEqual(submit(sibling), sibling)

    def test_concurrent_consumers(self):
        token = self.token()

        def competing_gate(_):
            try:
                self.consume(token)
            except dio.DurableIOError as err:
                return err.code
            return "consumed"

        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(competing_gate, range(16)))
        self.assertCountEqual(results, ["consumed"] + ["E_DIO_RESUME_REPLAYED"] * 15)

    def test_failed_ledger_flush_never_publishes(self):
        self.consume(self.token())
        saved = (self.root / "ledger").read_bytes()
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "fault")) as sync:
            self.refuses("E_DIO_TAINTED_EIO", self.consume, self.token())
            self.refuses("E_DIO_TAINTED_EIO", self.consume, self.token())
            self.assertEqual(sync.call_count, 1)
        self.assertEqual((self.root / "ledger").read_bytes(), saved)


if __name__ == "__main__":
    unittest.main()
