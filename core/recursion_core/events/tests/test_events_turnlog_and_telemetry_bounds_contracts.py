"""Contracts: TurnLog.read_turn, NullTelemetry(max_ring) and drive_capacity_bytes refuse invalid values up front.

read_turn answers every invalid seq with TurnLogRefusal('seq_invalid') before it opens a reader, so a caller's
mistake is never a raw TypeError, OverflowError or sqlite3 error and never trips the fault latch. The telemetry
constructors answer with ValueError, before any diagnostic is emitted, instead of failing on a later record().
"""
from __future__ import annotations

import enum
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.events import plane_a_telemetry as P
from recursion_core.events import turnlog as T
from recursion_core.events.tests import turnlog_support as S

I64_MAX = (1 << 63) - 1


class One(enum.IntEnum):
    ONE = 1


class SubInt(int):
    pass


# None of these is an exact int. Several compare equal to 1.
NOT_EXACT_INTS = (
    True, False, 1.0, 1.5, float("nan"), float("inf"), float("-inf"), One.ONE, SubInt(1),
    "1", b"1", None, [1], (1,), {1: 1}, 1 + 0j, object(),
)


class ReadTurnSeqTests(unittest.TestCase):
    def setUp(self):
        if T.fcntl is None and T.msvcrt is None:   # simulated Windows: one process, so no file lock is needed
            self.enterContext(mock.patch.object(T, "_take_lock", return_value=None))
        self.log, _ = S.open_log(self, k=2, inline_threshold=64)
        self.doc = S.big_text(500, "doc")
        for number in (1, 2, 3):
            self.assertEqual(self.log.append_turn(S.turn(f"turn-000{number}", doc=self.doc, n=number)), number)

    def assert_refused(self, seq):
        with self.subTest(seq=repr(seq)):
            self.assertEqual(S.outcome(lambda: self.log.read_turn(seq)), ("refused", "seq_invalid"))

    def test_a_seq_that_is_not_an_exact_int_is_refused(self):
        for seq in NOT_EXACT_INTS:
            self.assert_refused(seq)

    def test_a_seq_outside_the_sqlite_integer_range_is_refused(self):
        for seq in (-1, -(1 << 63), -(1 << 63) - 1, I64_MAX + 1, 1 << 64, 10 ** 400):
            self.assert_refused(seq)

    def test_a_valid_seq_with_no_turn_is_still_turn_not_found(self):
        for seq in (0, 4, I64_MAX):
            with self.subTest(seq=seq):
                self.assertEqual(S.outcome(lambda: self.log.read_turn(seq)), ("refused", "turn_not_found"))

    def test_a_kept_turn_still_reads_back_whole(self):
        for seq in (1, 2, 3):
            record = self.log.read_turn(seq)
            self.assertEqual((record["seq"], record["payload"]), (seq, {"doc": self.doc, "n": seq}))

    def test_an_invalid_seq_opens_no_reader_and_leaves_the_log_usable(self):
        with mock.patch.object(self.log, "_reader_enter", side_effect=AssertionError("reader opened")):
            for seq in (*NOT_EXACT_INTS, -1, I64_MAX + 1):
                self.assert_refused(seq)
        self.assertIsNone(self.log._fault)
        self.assertEqual(self.log.append_turn(S.turn("turn-0004", n=4)), 4)
        self.assertEqual(S.outcome(self.log.verify), ("ok", 4))


class RingBoundTests(unittest.TestCase):
    def assert_refused(self, max_ring):
        diagnostics = []
        with self.subTest(max_ring=repr(max_ring)[:40]):
            with self.assertRaisesRegex(ValueError, "^invalid ring size$"):
                P.NullTelemetry(max_ring=max_ring, on_diagnostic=diagnostics.append)
            self.assertEqual(diagnostics, [])

    def test_a_ring_size_that_is_not_an_exact_int_is_refused(self):
        for max_ring in NOT_EXACT_INTS:
            self.assert_refused(max_ring)

    def test_a_ring_size_out_of_bounds_is_refused(self):
        for max_ring in (0, -1, -(1 << 63), P.MAX_RING_ENTRIES + 1, I64_MAX, 10 ** 400):
            self.assert_refused(max_ring)

    def test_the_bounds_themselves_are_accepted_and_the_ring_wraps(self):
        self.assertEqual(P.MAX_RING_ENTRIES, 1 << 20)
        self.enterContext(P.NullTelemetry(max_ring=P.MAX_RING_ENTRIES)).record(ts_ms=0, kind=1)
        for max_ring in (1, 3):
            store = self.enterContext(P.NullTelemetry(max_ring=max_ring, clock=lambda: 0.0))
            for ts_ms in range(10):
                store.record(ts_ms=ts_ms, kind=1)
            kept = sorted(fields["ts_ms"] for _, fields in store._ring)
            self.assertEqual(kept, list(range(10 - max_ring, 10)))

    def test_the_fallback_of_open_plane_a_applies_the_same_check(self):
        for max_ring in (True, float("nan"), float("inf"), 1.5, 0):
            with self.subTest(max_ring=max_ring), self.assertRaisesRegex(ValueError, "^invalid ring size$"):
                P.open_plane_a(Path("unused"), max_ring=max_ring)


class DriveCapacityTests(unittest.TestCase):
    INVALID = (*NOT_EXACT_INTS, 0, -1, I64_MAX + 1, 10 ** 400)

    def test_null_telemetry_refuses_an_invalid_capacity(self):
        for capacity in self.INVALID:
            with self.subTest(capacity=repr(capacity)[:40]):
                with self.assertRaisesRegex(ValueError, "^invalid drive capacity$"):
                    P.NullTelemetry(drive_capacity_bytes=capacity)

    def test_the_encrypted_store_refuses_before_it_reads_a_key_or_makes_a_file(self):
        keys, driver = mock.Mock(), mock.Mock()
        with tempfile.TemporaryDirectory() as folder:
            for capacity in self.INVALID:
                with self.subTest(capacity=repr(capacity)[:40]):
                    with self.assertRaisesRegex(ValueError, "^invalid drive capacity$"):
                        P.PlaneATelemetry(Path(folder) / "sub" / "a.db", key_provider=keys, driver=driver,
                                          drive_capacity_bytes=capacity)
            self.assertEqual(list(Path(folder).iterdir()), [])
        self.assertEqual((keys.mock_calls, driver.mock_calls), ([], []))

    def test_the_bounds_themselves_are_accepted(self):
        self.assertEqual(P.MAX_DRIVE_CAPACITY_BYTES, I64_MAX)
        self.enterContext(P.NullTelemetry(drive_capacity_bytes=I64_MAX)).record(ts_ms=0, kind=1)
        smallest = self.enterContext(P.NullTelemetry(drive_capacity_bytes=1))
        with self.assertRaisesRegex(P.PlaneAError, P.E_DWPD_CEILING):
            smallest.record(ts_ms=0, kind=1)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402, F401
if __name__ == "__main__":
    unittest.main()
