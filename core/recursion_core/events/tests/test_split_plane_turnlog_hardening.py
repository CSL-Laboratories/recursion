"""Hardening regression tests for Plane B taint durability and TurnLog corruption/truncation checks."""

from __future__ import annotations

import errno
import json
import os
import stat
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

from recursion_core.events import plane_b_ledger as b
from recursion_core.events import turn_codec as C
from recursion_core.events import turnlog as T
from recursion_core.events.tests import turnlog_support as S
from recursion_core.plugin_security import signing


def _bare_ledger(tmp: str) -> b.PlaneBLedger:
    ledger = object.__new__(b.PlaneBLedger)
    ledger.log_path, ledger._size, ledger._latch = Path(tmp) / "plane_b.jsonl", 0, b.TaintLatch()
    return ledger


def _scripted_write(steps):
    """os.write stand-in: each step (take, exc) writes data[:take] (None: all, 0: none), then raises exc."""
    real_write, pending = os.write, list(steps)

    def write(fd: int, data) -> int:
        take, exc = pending.pop(0)
        written = real_write(fd, bytes(data)[:take]) if take != 0 else 0
        if exc is not None:
            raise exc
        return written

    return write


def _nested_json_bytes(depth: int, head_hex: str) -> bytes:
    prefix = (
        '{"head":"' + head_hex + '","state":{"count":1,"kinds":{"turn":1},'
        '"latest":{"d":{"v":' + ('[' * (depth - 1)) + '0' + (']' * (depth - 1))
        + '}},"open_approvals":[]}}'
    )
    return zlib.compress(prefix.encode("ascii"))


class PlaneBTaintHardeningTests(unittest.TestCase):
    def test_fsync_or_taint_taints_on_windows_ebadf_and_linux_erofs(self) -> None:
        for err in (
            OSError(errno.EBADF, "Bad file descriptor"),
            OSError(errno.EROFS, "Read-only file system"),
        ):
            with self.subTest(errno=err.errno):
                latch = b.TaintLatch()
                with mock.patch.object(os, "fsync", side_effect=err):
                    with self.assertRaises(b.PlaneBError) as caught:
                        b.fsync_or_taint(1, latch=latch)
                self.assertEqual(caught.exception.code, b.E_DIO_TAINTED_EIO)
                self.assertIs(caught.exception.__cause__, err)
                self.assertIs(latch.state, b.DioState.TAINTED_EIO)

    def test_partial_write_followed_by_non_terminal_errno_taints_latch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-ev1-partial-") as tmp:
            latch = b.TaintLatch()
            ledger = object.__new__(b.PlaneBLedger)
            ledger.log_path = Path(tmp) / "plane_b.jsonl"
            ledger._size = 0
            ledger._latch = latch
            real_write = os.write
            calls = {"n": 0}
            err = OSError(errno.EBADF, "Bad file descriptor")

            def partial_then_fail(fd: int, data) -> int:
                calls["n"] += 1
                if calls["n"] == 1:
                    return real_write(fd, bytes(data)[:4])
                raise err

            with mock.patch.object(os, "write", partial_then_fail):
                with self.assertRaises(b.PlaneBError) as caught:
                    ledger._append(b'{"seq":1}\n')
            self.assertEqual(caught.exception.code, b.E_DIO_TAINTED_EIO)
            self.assertIs(caught.exception.__cause__, err)
            self.assertIs(latch.state, b.DioState.TAINTED_EIO)

    def test_cancellation_once_bytes_may_be_in_the_log_taints_and_keeps_the_original_exception(self) -> None:
        line = b'{"seq":1}\n'
        for label, steps, fsync_exc, on_disk, state in (
            ("between_partial_writes", [(4, None), (0, "KI")], None, line[:4], b.DioState.TAINTED_EIO),
            ("as_a_write_returns", [(None, "KI")], None, line, b.DioState.TAINTED_EIO),
            ("during_fsync", [(None, None)], "KI", line, b.DioState.TAINTED_EIO),
            ("before_any_byte", [(0, "KI")], None, b"", b.DioState.CLEAN),  # control: no over-tainting
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="csl-ev1-ki-") as tmp:
                ki, ledger = KeyboardInterrupt(label), _bare_ledger(tmp)
                resolved = [(t, ki if e == "KI" else e) for t, e in steps]
                fsync = (
                    mock.patch.object(os, "fsync", side_effect=ki)
                    if fsync_exc
                    else mock.patch.object(os, "fsync", os.fsync)
                )
                with (
                    mock.patch.object(os, "write", _scripted_write(resolved)),
                    fsync,
                    self.assertRaises(KeyboardInterrupt) as caught,
                ):
                    ledger._append(line)
                self.assertIs(caught.exception, ki)
                self.assertIs(ledger._latch.state, state)
                self.assertEqual(ledger.log_path.read_bytes(), on_disk)

    @unittest.skipUnless(os.name != "nt" and hasattr(os, "O_DIRECTORY"), "directory fsync is POSIX-only")
    def test_fresh_log_directory_sync_failure_taints(self) -> None:
        with tempfile.TemporaryDirectory(prefix="csl-ev1-dir-") as tmp:
            ledger, real_open = _bare_ledger(tmp), os.open
            err = PermissionError(errno.EACCES, "directory not readable")

            def open_fail_dir(path, flags, *args, **kwargs):
                if flags & os.O_DIRECTORY:
                    raise err
                return real_open(path, flags, *args, **kwargs)

            with mock.patch.object(os, "open", open_fail_dir), self.assertRaises(b.PlaneBError) as caught:
                ledger._append(b'{"seq":1}\n')
            self.assertEqual(caught.exception.code, b.E_DIO_TAINTED_EIO)
            self.assertIs(caught.exception.__cause__, err)
            self.assertIs(ledger._latch.state, b.DioState.TAINTED_EIO)

    def test_a_failed_close_after_the_write_taints_and_never_replaces_an_active_exception(self) -> None:
        line, real_close = b'{"seq":1}\n', os.close
        for label, steps, raised, state in (
            ("after_a_clean_write", [(None, None)], b.PlaneBError, b.DioState.TAINTED_EIO),
            ("after_cancellation_past_growth", [(None, "KI")], KeyboardInterrupt, b.DioState.TAINTED_EIO),
            ("after_cancellation_before_any_byte", [(0, "KI")], KeyboardInterrupt, b.DioState.CLEAN),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory(prefix="csl-ev1-close-") as tmp:
                ki, ledger, failures = KeyboardInterrupt(label), _bare_ledger(tmp), []

                def close_then_fail(fd: int, failures=failures) -> None:
                    real_close(fd)
                    failures.append(OSError(errno.EBADF, "Bad file descriptor"))
                    raise failures[-1]

                resolved = [(t, ki if e == "KI" else e) for t, e in steps]
                with (
                    mock.patch.object(os, "write", _scripted_write(resolved)),
                    mock.patch.object(os, "close", close_then_fail),
                    self.assertRaises(raised) as caught,
                ):
                    ledger._append(line)
                self.assertTrue(failures)
                self.assertIs(ledger._latch.state, state)
                if raised is KeyboardInterrupt:
                    self.assertIs(caught.exception, ki)
                else:
                    self.assertEqual(caught.exception.code, b.E_DIO_TAINTED_EIO)
                    self.assertIs(caught.exception.__cause__, failures[0])

    @unittest.skipUnless(os.name != "nt" and hasattr(os, "O_DIRECTORY"), "directory fsync is POSIX-only")
    def test_a_retry_after_zero_byte_cancellation_still_syncs_the_directory(self) -> None:
        line, real_fsync, synced = b'{"seq":1}\n', os.fsync, []
        with tempfile.TemporaryDirectory(prefix="csl-ev1-retry-") as tmp:
            ledger = _bare_ledger(tmp)
            with (
                mock.patch.object(os, "write", _scripted_write([(0, KeyboardInterrupt("first"))])),
                self.assertRaises(KeyboardInterrupt),
            ):
                ledger._append(line)
            self.assertEqual((ledger.log_path.read_bytes(), ledger._latch.state), (b"", b.DioState.CLEAN))

            def recording(fd: int) -> None:
                synced.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
                real_fsync(fd)

            with mock.patch.object(os, "fsync", recording):
                ledger._append(line)
                self.assertEqual(synced, ["file", "dir"])
                ledger._size = len(line)
                ledger._append(line)
            self.assertEqual(synced, ["file", "dir", "file"])

    def test_fd_is_not_leaked_on_pre_open_or_post_open_failure(self) -> None:
        line = b'{"seq":1}\n'
        with tempfile.TemporaryDirectory(prefix="csl-ev1-preopen-") as tmp:
            ledger = _bare_ledger(tmp)
            opened: list[int] = []
            real_open = os.open

            def track_open(*args, **kwargs) -> int:
                fd = real_open(*args, **kwargs)
                opened.append(fd)
                return fd

            with (
                mock.patch.object(os, "open", track_open),
                mock.patch("builtins.memoryview", side_effect=MemoryError("oom")),
                self.assertRaises(MemoryError),
            ):
                ledger._append(line)
            self.assertEqual(opened, [])
            self.assertIs(ledger._latch.state, b.DioState.CLEAN)

        # Cancellation right after os.open returns closes the acquired fd and keeps latch CLEAN.
        with tempfile.TemporaryDirectory(prefix="csl-ev1-postopen-") as tmp:
            ledger = _bare_ledger(tmp)
            opened = []
            real_open = os.open
            append_code = b.PlaneBLedger._append.__code__
            fired: list[bool] = []

            def track_open2(*args, **kwargs) -> int:
                fd = real_open(*args, **kwargs)
                opened.append(fd)
                return fd

            def cancel_after_open(frame, event, arg):
                if event == "line" and frame.f_code is append_code and opened and not fired:
                    fired.append(True)
                    raise KeyboardInterrupt("cancelled right after open")
                return cancel_after_open

            with mock.patch.object(os, "open", track_open2):
                sys.settrace(cancel_after_open)
                try:
                    with self.assertRaises(KeyboardInterrupt):
                        ledger._append(line)
                finally:
                    sys.settrace(None)
            self.assertEqual(fired, [True])
            self.assertEqual(len(opened), 1)
            self.assertIs(ledger._latch.state, b.DioState.CLEAN)
            with self.assertRaises(OSError):
                os.fstat(opened[0])

    def test_ledger_append_fsync_ebadf_taints_instead_of_false_truncation(self) -> None:
        try:
            signing.signing_backend()
        except signing.Refused as err:
            self.skipTest(str(err))
        signers = []
        registry = {}
        for name in ("agent:a", "host:1"):
            key, public = b.generate_ed25519_keypair()
            registry[name] = public
            signers.append((name, key))
        envelope = b.sign_dsse_envelope(b.IN_TOTO_PAYLOAD_TYPE, b'{"subject":[]}', signers)
        with tempfile.TemporaryDirectory(prefix="csl-ev1-ledger-") as tmp:
            latch = b.TaintLatch()
            with b.PlaneBLedger(Path(tmp) / "audit", registry, latch=latch) as ledger:
                err = OSError(errno.EBADF, "Bad file descriptor")
                with mock.patch.object(os, "fsync", side_effect=err):
                    with self.assertRaises(b.PlaneBError) as first:
                        ledger.append_entry(envelope)
                self.assertEqual(first.exception.code, b.E_DIO_TAINTED_EIO)
                self.assertIs(latch.state, b.DioState.TAINTED_EIO)
                with self.assertRaises(b.PlaneBError) as second:
                    ledger.append_entry(envelope)
                self.assertEqual(second.exception.code, b.E_DIO_TAINTED_EIO)


_NEED_LOCK = unittest.skipIf(
    T.fcntl is None and T.msvcrt is None,
    "needs POSIX fcntl or Windows msvcrt file locking",
)


class TurnLogHardeningTests(unittest.TestCase):
    @_NEED_LOCK
    def test_non_bytes_snapshot_state_refuses_and_trips_fault_latch(self) -> None:
        for label, sql in (
            ("text", "UPDATE snapshot SET state = 'not-bytes' WHERE seq = 1"),
            ("huge_int", "UPDATE snapshot SET state = 1000000000000 WHERE seq = 1"),
        ):
            with self.subTest(kind=label):
                log, tmp = S.open_log(self, name=f"bad_{label}.db", k=1)
                log.append_turn(S.turn("turn-1", d="ok"))
                S.write_raw(log.path, sql)
                self.assertEqual(S.outcome(log.resume), ("refused", "snapshot_corrupt"))
                self.assertEqual(log.fault, "reader:snapshot_corrupt")
                self.assertEqual(
                    S.outcome(lambda: log.append_turn(S.turn("turn-2", d="after"))),
                    ("refused", "fault_latched:reader:snapshot_corrupt"),
                )
                log.close()
                self.assertEqual(
                    S.outcome(lambda: S.reopen(self, tmp, name=f"bad_{label}.db", k=1)),
                    ("refused", "snapshot_corrupt"),
                )

    @_NEED_LOCK
    def test_snapshot_nesting_depth_enforced_and_deep_nesting_never_raises_recursion_error(self) -> None:
        log, _ = S.open_log(self, k=1)
        log.append_turn(S.turn("turn-1", d="ok"))
        head_hex = S.count(log.path, "SELECT digest FROM turns WHERE seq = 1").hex()

        # Exactly C.MAX_DEPTH succeeds.
        ok_blob = _nested_json_bytes(C.MAX_DEPTH, head_hex)
        S.write_raw(log.path, "UPDATE snapshot SET state = ? WHERE seq = 1", (ok_blob,))
        status, value = S.outcome(log.resume)
        self.assertEqual(status, "ok")
        self.assertEqual(value.seq, 1)
        self.assertIsNone(log.fault)

        # C.MAX_DEPTH + 1 refuses snapshot_state_invalid and trips fault latch.
        bad_blob = _nested_json_bytes(C.MAX_DEPTH + 1, head_hex)
        S.write_raw(log.path, "UPDATE snapshot SET state = ? WHERE seq = 1", (bad_blob,))
        self.assertEqual(S.outcome(log.resume), ("refused", "snapshot_state_invalid"))
        self.assertEqual(log.fault, "reader:snapshot_state_invalid")

        # 2000-level nesting never escapes with RecursionError on resume() or verify().
        for method_name in ("resume", "verify"):
            with self.subTest(method=method_name):
                log2, _ = S.open_log(self, name=f"deep_{method_name}.db", k=1)
                log2.append_turn(S.turn("turn-1", d="ok"))
                head2 = S.count(log2.path, "SELECT digest FROM turns WHERE seq = 1").hex()
                deep_blob = _nested_json_bytes(2000, head2)
                S.write_raw(log2.path, "UPDATE snapshot SET state = ? WHERE seq = 1", (deep_blob,))
                kind, reason = S.outcome(getattr(log2, method_name))
                self.assertEqual(kind, "refused")
                self.assertIn(reason, ("snapshot_state_invalid", "snapshot_corrupt"))
                self.assertIsNotNone(log2.fault)

    @_NEED_LOCK
    def test_resume_holds_snapshot_values_to_the_frame_codec_int64_domain(self) -> None:
        cases = (
            (C.MAX_SEQ, None),
            (-C.MAX_SEQ - 1, None),
            (C.MAX_SEQ + 1, "snapshot_state_invalid"),
            (-C.MAX_SEQ - 2, "snapshot_state_invalid"),
            ({"k": [C.MAX_SEQ + 1]}, "snapshot_state_invalid"),
        )
        for n, (value, refusal) in enumerate(cases):
            with self.subTest(value=value):
                log, _ = S.open_log(self, name=f"int64_{n}.db", k=1)
                log.append_turn(S.turn("turn-1", d="ok"))
                head = S.count(log.path, "SELECT digest FROM turns WHERE seq = 1").hex()
                doc = {
                    "head": head,
                    "state": {"count": 1, "kinds": {"turn": 1}, "latest": {"d": {"v": value}}, "open_approvals": []},
                }
                blob = zlib.compress(json.dumps(doc, separators=(",", ":")).encode("ascii"))
                S.write_raw(log.path, "UPDATE snapshot SET state = ? WHERE seq = 1", (blob,))
                status, got = S.outcome(log.resume)
                if refusal is None:
                    self.assertEqual(status, "ok")
                    self.assertIsNone(log.fault)
                else:
                    self.assertEqual((status, got), ("refused", refusal))
                    self.assertEqual(log.fault, "reader:" + refusal)

    @_NEED_LOCK
    def test_resume_refuses_snapshot_state_no_fold_could_produce(self) -> None:
        base = {"count": 1, "kinds": {"turn": 1}, "latest": {"d": {"v": "ok"}}, "open_approvals": []}
        bad = "snapshot_state_invalid"
        cases = (
            ("control", {}, None),
            ("field_name_invalid", {"latest": {"invalid-field": {"v": 1}}}, bad),
            ("field_name_upper", {"latest": {"D": {"v": 1}}}, bad),
            ("kind_unknown", {"kinds": {"misprint": 1}}, bad),
            ("kind_count_past_int64", {"kinds": {"turn": C.MAX_SEQ + 1}}, bad),
            ("kind_count_zero", {"kinds": {"turn": 1, "effect": 0}}, bad),
            ("kinds_short_of_count", {"kinds": {}}, bad),
            ("kinds_past_count", {"kinds": {"turn": 1, "effect": 1}}, bad),
            ("count_past_int64", {"count": C.MAX_SEQ + 1, "kinds": {"turn": C.MAX_SEQ, "effect": 1}}, bad),
            ("phantom_open_approval", {"kinds": {"turn": 1}, "open_approvals": ["turn-1"]}, bad),
            ("missing_open_approval", {"kinds": {"approval.open": 1}, "open_approvals": []}, bad),
            ("valid_open_approval", {"kinds": {"approval.open": 1}, "open_approvals": ["turn-1"]}, None),
            ("too_many_open_approvals", {"count": 2, "kinds": {"approval.open": 1, "turn": 1},
                                         "open_approvals": ["turn-1", "turn-2"]}, bad),
        )
        for n, (label, override, refusal) in enumerate(cases):
            with self.subTest(case=label):
                log, _ = S.open_log(self, name=f"fold_{n}.db", k=1)
                log.append_turn(S.turn("turn-1", d="ok"))
                head = S.count(log.path, "SELECT digest FROM turns WHERE seq = 1").hex()
                doc = {"head": head, "state": {**base, **override}}
                blob = zlib.compress(json.dumps(doc, separators=(",", ":")).encode("ascii"))
                S.write_raw(log.path, "UPDATE snapshot SET state = ? WHERE seq = 1", (blob,))
                status, got = S.outcome(log.resume)
                if refusal is None:
                    self.assertEqual(status, "ok")
                    self.assertIsNone(log.fault)
                else:
                    self.assertEqual((status, got), ("refused", refusal))
                    self.assertEqual(log.fault, "reader:" + refusal)

    def test_snapshot_state_check_refuses_a_latest_name_that_is_not_text(self) -> None:
        T._check_state({"count": 0, "kinds": {}, "latest": {}, "open_approvals": []})
        T._check_state({"count": 2, "kinds": {"approval.open": 1, "approval.close": 1},
                        "latest": {}, "open_approvals": []})
        with self.assertRaises(T.TurnLogRefusal) as caught:
            T._check_state({"count": 0, "kinds": {}, "latest": {1: {"v": 1}}, "open_approvals": []})
        self.assertEqual(caught.exception.reason, "snapshot_state_invalid")

    @_NEED_LOCK
    def test_resume_refuses_truncated_tail_and_trips_fault_latch(self) -> None:
        log, _ = S.open_log(self, k=5)
        for i in range(1, 4):
            log.append_turn(S.turn(f"turn-{i}", step=i))
        S.write_raw(log.path, "DROP TRIGGER turns_append_only_d")
        S.write_raw(log.path, "DELETE FROM turns WHERE seq = 3")
        self.assertEqual(S.outcome(log.resume), ("refused", "chain_truncated"))
        self.assertEqual(log.fault, "reader:chain_truncated")
        self.assertEqual(
            S.outcome(lambda: log.append_turn(S.turn("turn-4", step=4))),
            ("refused", "fault_latched:reader:chain_truncated"),
        )


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402, F401

if __name__ == "__main__":
    unittest.main()
