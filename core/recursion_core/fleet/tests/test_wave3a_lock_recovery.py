"""Joint lock ordering and confirmed state across interrupted SQLite rollbacks."""

import sqlite3
import threading
import unittest
from unittest import mock

from recursion_core.fleet import blackboard as bb
from recursion_core.fleet import taint_airlock as air


class JointLockTests(unittest.TestCase):
    def setUp(self):
        self.x, self.y = sorted((air.TaintAirlock(), air.TaintAirlock()), key=id, reverse=True)
        self.assertLess(id(self.y), id(self.x))
        self.a = self.enterContext(bb.Blackboard(airlock=self.x))
        self.b = self.enterContext(bb.Blackboard(airlock=self.y))
        self.writer_a = self.a.issue_lease("agent:a")
        self.writer_b = self.b.issue_lease("agent:b")

    def race(self, reverse, *, rounds=3000, opposing=False):
        held, attempted = threading.Event(), threading.Event()
        gate, failures = air._JOINT_GATE, []

        class ObservedGate:
            def __enter__(self):
                if threading.current_thread() is second and not attempted.is_set():
                    attempted.set()
                if not gate.acquire(timeout=10):
                    raise AssertionError("timed out entering joint gate")

            def __exit__(self, *args):
                gate.release()

        def forward(i):
            with self.a.transaction():
                if not i:
                    held.set()
                    self.assertTrue(attempted.wait(5), "second thread never reached the gate")
                writer = self.writer_b
                self.b.append("fact", writer.author, {"forward": i}, lease=writer)

        def run(work):
            try:
                if work is reverse:
                    self.assertTrue(held.wait(5), "first transaction never started")
                for i in range(rounds):
                    work(i)
            except BaseException as exc:
                failures.append(exc)

        first, second = (threading.Thread(target=run, args=(work,), daemon=True) for work in (forward, reverse))
        with mock.patch.object(air, "_JOINT_GATE", ObservedGate()):
            first.start()
            second.start()
            for worker in (first, second):
                worker.join(30)
                self.assertFalse(worker.is_alive(), "cross-board deadlock")
        if failures:
            raise failures[0]
        for board, count in ((self.a, rounds if opposing else 0), (self.b, rounds)):
            self.assertEqual(board.conn.execute("SELECT count(*) FROM bb_entry").fetchone(), (count,))
            self.assertFalse(board.conn.in_transaction)
            self.assertEqual((board._depth, board._owner, board._undo), (0, None, []))
        self.assertEqual((self.x._bb_stack, self.y._bb_stack), ([], []))

    def test_high_airlock_checks_low_board(self):
        def reverse(_):
            self.assertTrue(self.x.check_egress("agent:h", channel="tool", target_ref="sink", blackboard=self.b))

        self.race(reverse)

    def test_low_airlock_checks_high_board(self):
        def reverse(_):
            self.assertTrue(self.y.check_egress("agent:h", channel="tool", target_ref="sink", blackboard=self.a))

        self.race(reverse)

    def test_third_board_switches_airlocks(self):
        c = self.enterContext(bb.Blackboard(airlock=self.y))

        def reverse(_):
            c.attach_airlock(self.x)
            self.assertIs(c._airlock, self.x)
            c.attach_airlock(self.y)
            self.assertIs(c._airlock, self.y)

        self.race(reverse)

    def append_in_reverse(self, i):
        with self.b.transaction():
            writer = self.writer_a
            self.a.append("fact", writer.author, {"reverse": i}, lease=writer)

    def test_opposing_nested_transactions(self):
        self.race(self.append_in_reverse, opposing=True)

    def test_opposing_transactions_with_reversed_or_missing_attachments(self):
        for x, y in ((self.y, self.x), (self.x, None), (None, self.y), (None, None)):
            with self.subTest(x=x, y=y):
                self.a = self.enterContext(bb.Blackboard(airlock=x))
                self.b = self.enterContext(bb.Blackboard(airlock=y))
                self.writer_a = self.a.issue_lease("agent:a")
                self.writer_b = self.b.issue_lease("agent:b")
                self.race(self.append_in_reverse, rounds=100, opposing=True)

    def test_unrelated_single_lock_calls_do_not_wait_for_gate(self):
        b, y, writer = self.b, self.y, self.writer_b
        item = b.append("fact", writer.author, {}, lease=writer, taint_labels=4)
        failures = []

        def single_lock_calls():
            try:
                row, = b.read_since()
                self.assertEqual((row["entry_id"], row["taint_labels"]), (item, 4))
                self.assertEqual((b.descendants(item), b.ancestors(item), b.readers_of(item)), ([], [], ()))
                b.record_agent_taint("agent:h", 1)
                b.fence_agents(["agent:h"])
                b.revoke_lease(b.issue_lease("agent:temp"))
                b.advance_epoch()
                y.ingest_untrusted("agent:h", 2)
                self.assertEqual(y.agent_taint("agent:h"), 2)
                self.assertFalse(y.is_fenced("agent:h"))
                self.assertTrue(y.check_egress("agent:clean", channel="tool", target_ref="sink", blackboard=None))
                with self.assertRaises(air.TaintAirlockError):
                    y.check_egress("agent:h", channel="tool", target_ref="sink", blackboard=None)
            except BaseException as exc:
                failures.append(exc)

        worker = threading.Thread(target=single_lock_calls, daemon=True)
        with self.a.transaction():
            worker.start()
            worker.join(5)
            self.assertFalse(worker.is_alive(), "single-lock call waited for the gate")
        if failures:
            raise failures[0]
        self.assertEqual(b.agent_taint("agent:h"), 3)
        self.assertTrue(b.is_fenced("agent:h"))


class Abort(Exception):
    pass


class DeferredRecoveryTests(unittest.TestCase):
    reader = "agent:h"

    def setUp(self):
        self.now = 100
        self.x = air.TaintAirlock(clock_ms=lambda: self.now)
        self.ingest_before_attachment = self.x.ingest_untrusted
        self.b = self.enterContext(bb.Blackboard(airlock=self.x))

    def fact(self, board, labels):
        writer = board.issue_lease("agent:writer")
        return board.append("fact", writer.author, {}, taint_labels=labels, lease=writer)

    def stick(self, board, *, reader=None, repeat=False, quarantine=False):
        reader = reader or self.reader
        statements = []
        board.conn.set_trace_callback(statements.append)
        try:
            with self.assertRaises(sqlite3.OperationalError) as caught, board.transaction():
                with board.transaction():
                    item = self.fact(board, 8)
                    board.read_since(reader=reader)
                    if repeat:
                        self.fact(board, 4)
                        board.read_since(item, reader=reader)
                    if quarantine:
                        self.x.quarantine_tainted_entry(
                            board, item, labels=8, system_lease=board.issue_lease("host:security"))
                    board.conn.set_progress_handler(lambda: statements[-1].startswith("ROLLBACK"), 1)
                    raise Abort
        finally:
            board.conn.set_progress_handler(None, 0)
            board.conn.set_trace_callback(None)
        self.assertEqual(caught.exception.sqlite_errorcode, sqlite3.SQLITE_INTERRUPT)
        self.assertTrue(any(sql.startswith("ROLLBACK TO") for sql in statements))
        self.assertGreaterEqual(statements.count("ROLLBACK"), 2)
        self.assertTrue(board.conn.in_transaction)
        self.assertEqual((board._depth, board._undo, board._owner), (0, [], None))
        self.assertEqual(len(board._deferred_undo), 1)
        self.assertTrue(board._agent_taint[reader] & 8)
        if board._airlock is not None:
            self.assertEqual(self.x._bb_stack, [])
            self.assertEqual(self.x._discovered[reader], self.now)
        return item

    def recover(self, board, *, pending=0):
        with board.transaction():
            self.assertEqual(board.read_since(), [])
        self.assertFalse(board.conn.in_transaction)
        self.assertEqual((board._deferred_undo, board._readers), ([], {}))
        self.assertEqual(len(self.x._deferred), pending)

    def assert_denied(self, board=None):
        with self.assertRaises(air.TaintAirlockError) as caught:
            self.x.check_egress(self.reader, channel="tool", target_ref="sink", blackboard=board)
        self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)
        self.assertEqual(caught.exception.detail, air.E_AIRLOCK_SECURITY_CARD_REQUIRED)

    def test_distinct_airlock_and_board_bits_preserve_new_discovery(self):
        b, x, h = self.b, self.x, self.reader
        self.stick(b)
        self.now += 10
        x.ingest_untrusted(h, 2)
        b.record_agent_taint(h, 1)
        self.recover(b)
        self.assertEqual((x.agent_taint(h), b._agent_taint[h], b.agent_taint(h)), (2, 1, 3))
        self.assertEqual(x._discovered[h], self.now)
        self.assert_denied()
        self.assert_denied(b)

    def test_snapshot_recovers_ingest_bound_before_attachment(self):
        self.stick(self.b)
        # The saved method predates tracking and the clock has not advanced.
        self.ingest_before_attachment(self.reader, 2)
        self.recover(self.b)
        self.assertEqual(self.x.agent_taint(self.reader), 2)
        self.assertEqual(self.x._discovered[self.reader], self.now)
        self.assert_denied()

    def test_same_bit_reasserted_via_prebound_or_class_level_ingest(self):
        self.assertNotIn("ingest_untrusted", self.x.__dict__)
        for via in ("prebound", "class_level"):
            for advance in (0, 100):
                with self.subTest(via=via, advance=advance):
                    now = [100]
                    x = air.TaintAirlock(clock_ms=lambda: now[0])
                    prebound = x.ingest_untrusted
                    b = self.enterContext(bb.Blackboard(airlock=x))
                    self.assertNotIn("ingest_untrusted", x.__dict__)
                    orig_x, orig_b, orig_now = self.x, self.b, self.now
                    self.x, self.b, self.now = x, b, now[0]
                    try:
                        self.stick(b)
                        now[0] += advance
                        self.now = now[0]
                        if via == "prebound":
                            prebound(self.reader, 8)
                        else:
                            air.TaintAirlock.ingest_untrusted(x, self.reader, 8)
                        self.recover(b)
                        self.assertEqual(x.agent_taint(self.reader), 8)
                        self.assertEqual(x._sticky, {self.reader: 8})
                        self.assertEqual(x._discovered, {self.reader: now[0]})
                        self.assertNotIn(self.reader, b._agent_taint)
                        self.assert_denied()
                        self.assert_denied(b)
                    finally:
                        self.x, self.b, self.now = orig_x, orig_b, orig_now

    def test_sibling_commits_ingest_and_tainted_read(self):
        b, x, h = self.b, self.x, self.reader
        sibling = self.enterContext(bb.Blackboard(airlock=x))
        self.stick(b)
        self.now += 10
        with sibling.transaction():
            x.ingest_untrusted(h, 2)
            self.fact(sibling, 4)
            self.now += 10
            sibling.read_since(reader=h)
        self.recover(b)
        self.assertEqual((x.agent_taint(h), b.agent_taint(h)), (6, 6))
        self.assertNotIn(h, b._agent_taint)
        self.assertEqual(x._discovered[h], self.now)
        self.assert_denied()

    def test_failed_recovery_keeps_tracking_until_rollback_succeeds(self):
        b, x, h = self.b, self.x, self.reader
        self.stick(b)
        b.record_agent_taint(h, 1)
        b.conn.set_progress_handler(lambda: 1, 1)
        try:
            with self.assertRaises(sqlite3.OperationalError) as caught, b.transaction():
                self.fail("entered transaction before rollback succeeded")
        finally:
            b.conn.set_progress_handler(None, 0)
        self.assertEqual(caught.exception.sqlite_errorcode, sqlite3.SQLITE_INTERRUPT)
        self.assertTrue(b.conn.in_transaction)
        self.assertEqual((len(b._deferred_undo), len(x._deferred)), (1, 1))
        x.ingest_untrusted(h, 8)
        self.recover(b)
        self.assertEqual((b._agent_taint[h], x.agent_taint(h)), (1, 8))
        self.assert_denied()

    def test_same_bit_reasserted_by_airlock_with_unchanged_clock(self):
        self.stick(self.b)
        self.x.ingest_untrusted(self.reader, 8)
        self.recover(self.b)
        self.assertEqual(self.x.agent_taint(self.reader), 8)
        self.assertEqual(self.x._discovered[self.reader], self.now)
        self.assertNotIn(self.reader, self.b._agent_taint)
        self.assert_denied()

    def test_same_bit_reasserted_only_on_board(self):
        self.stick(self.b)
        self.b.record_agent_taint(self.reader, 8)
        self.recover(self.b)
        self.assertEqual(self.b._agent_taint[self.reader], 8)
        self.assertEqual((self.x._sticky, self.x._discovered), ({}, {}))
        self.assert_denied(self.b)

    def test_same_bit_reasserted_in_committed_sibling(self):
        sibling = self.enterContext(bb.Blackboard(airlock=self.x))
        self.stick(self.b)
        with sibling.transaction():
            self.x.ingest_untrusted(self.reader, 8)
        self.recover(self.b)
        self.assertEqual(self.x.agent_taint(self.reader), 8)
        self.assertEqual(self.x._discovered[self.reader], self.now)
        self.assert_denied()

    def test_aborted_sibling_read_of_provisional_row_leaves_no_taint(self):
        b, x, h = self.b, self.x, self.reader
        sibling = self.enterContext(bb.Blackboard(airlock=x))
        self.stick(b)
        self.now += 10
        with self.assertRaises(Abort), sibling.transaction():
            self.fact(sibling, 2)
            sibling.read_since(reader=h)
            self.assertEqual(x.agent_taint(h), 10)
            raise Abort
        self.assertEqual(x.agent_taint(h), 8)
        self.recover(b)
        self.assertEqual((b.agent_taint(h), x.agent_taint(h)), (0, 0))
        self.assertNotIn(h, x._discovered)
        self.assertTrue(x.check_egress(h, channel="tool", target_ref="sink", blackboard=b))

    def test_aborted_sibling_retains_same_bit_from_committed_row(self):
        b, x, h = self.b, self.x, self.reader
        sibling = self.enterContext(bb.Blackboard(airlock=x))
        self.fact(sibling, 8)
        self.stick(b)
        with self.assertRaises(Abort), sibling.transaction():
            sibling.read_since(reader=h)
            raise Abort
        self.recover(b)
        self.assertEqual(x.agent_taint(h), 8)
        self.assertEqual(x._discovered[h], self.now)
        self.assert_denied()

    def test_unattached_board_keeps_local_taint_and_fence(self):
        b, h = self.b, self.reader
        b.attach_airlock(None)
        self.stick(b)
        b.record_agent_taint(h, 1)
        b.fence_agents([h])
        self.recover(b)
        self.assertEqual(b.agent_taint(h), 1)
        self.assertTrue(b.is_fenced(h))

    def test_multiple_provisional_writes_keep_old_and_reasserted_bits(self):
        b, x, h = self.b, self.x, self.reader
        x.ingest_untrusted(h, 1)
        b.record_agent_taint(h, 2)
        self.now += 10
        self.stick(b, repeat=True)
        self.assertEqual(x.agent_taint(h), 15)
        self.now += 10
        x.ingest_untrusted(h, 4)
        b.record_agent_taint(h, 8)
        self.recover(b)
        self.assertEqual((x.agent_taint(h), b._agent_taint[h]), (5, 10))
        self.assertEqual(x._discovered[h], self.now)
        self.assert_denied()

    def test_sibling_reasserts_same_quarantine_and_fence(self):
        b, x, h = self.b, self.x, self.reader
        sibling = self.enterContext(bb.Blackboard(airlock=x))
        item = self.fact(sibling, 0)
        self.assertEqual(self.stick(b, quarantine=True), item)
        self.assertTrue(x.is_fenced(h))
        x.quarantine_tainted_entry(sibling, item, labels=8, system_lease=sibling.issue_lease("host:security"))
        self.recover(b)
        self.assertEqual(x._quarantined, {item: 8})
        self.assertTrue(x.is_fenced(h))
        self.assertNotIn(h, b._fenced)
        self.assertEqual(x.agent_taint(h), 8)
        self.assert_denied()

    def test_direct_fence_reassertion_survives_provisional_quarantine(self):
        b, x, h = self.b, self.x, self.reader
        item = self.stick(b, quarantine=True)
        x.record_context_read(h, item)
        b.fence_agents([h])
        self.recover(b)
        self.assertEqual(x._quarantined, {})
        self.assertTrue(x.is_fenced(h))
        self.assertIn(h, b._fenced)
        self.assert_denied()

    def test_recovering_second_board_first_keeps_first_window_registered(self):
        b, x, h = self.b, self.x, self.reader
        sibling = self.enterContext(bb.Blackboard(airlock=x))
        self.stick(b)
        self.stick(sibling, reader="agent:other")
        self.recover(sibling, pending=1)
        x.ingest_untrusted(h, 8)
        self.recover(b)
        self.assertEqual(x._sticky, {h: 8})
        self.assertEqual(x._discovered, {h: self.now})
        self.assert_denied()


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
