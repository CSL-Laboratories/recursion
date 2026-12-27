"""Rollback, canary coverage and journal error contracts for Wave 3A."""

from contextlib import contextmanager, nullcontext
import copy
import errno
import math
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.events import plane_b_ledger as plane
from recursion_core.events import split_plane
from recursion_core.fleet import blackboard as bb
from recursion_core.fleet import taint_airlock as air
from recursion_core.hostos import cua_escrow as escrow


class Abort(BaseException):
    """Exercise unwinding outside the Exception hierarchy."""


class BlackboardRollbackTests(unittest.TestCase):
    def setUp(self):
        self.air = air.TaintAirlock()
        self.board = self.enterContext(bb.Blackboard(airlock=self.air))
        self.writer = self.board.issue_lease("agent:writer")
        self.system = self.board.issue_lease("host:security")

    def fact(self, name, **kwargs):
        return self.board.append("fact", self.writer.author, {"name": name}, lease=self.writer, **kwargs)

    def memory(self):
        b, a = self.board, self.air
        return copy.deepcopy((b._readers, b._fenced, b._agent_taint, a._contexts, a._sticky,
                              a._discovered, a._quarantined, a._fenced))

    def rows(self):
        return tuple(self.board.conn.execute(f"SELECT * FROM {table}").fetchall()
                     for table in ("bb_entry", "bb_edge", "bb_taint"))

    def test_failed_append_leaves_no_partial_rows_and_siblings_commit(self):
        b = self.board
        p = self.fact("parent")
        with b.transaction():
            self.fact("before", parent_ids=(p,), taint_labels=1)
            before = self.rows()
            with self.assertRaises(bb.BlackboardError) as caught:
                self.fact("broken", parent_ids=(p, p), taint_labels=4)
            self.assertEqual(caught.exception.code, bb.E_BB_SCHEMA)
            self.assertIsInstance(caught.exception.__cause__, sqlite3.IntegrityError)
            self.assertTrue(b.conn.in_transaction)
            self.assertEqual(self.rows(), before)
            self.fact("after", parent_ids=(p,), taint_labels=2)
        self.assertFalse(b.conn.in_transaction)
        self.assertEqual([r["body"]["name"] for r in b.read_since()], ["parent", "before", "after"])
        self.assertEqual([len(table) for table in self.rows()], [3, 2, 2])
        self.assertEqual([r["taint_labels"] for r in b.read_since()], [0, 1, 2])

    def test_nested_trigger_failure_restores_readers_and_releases_only_its_savepoint(self):
        b = self.board
        statements = []
        b.conn.set_trace_callback(statements.append)
        source = self.fact("source", taint_labels=4)
        with b.transaction():
            b.read_since(reader="agent:kept")
            before = self.memory()
            with self.assertRaises(bb.BlackboardError) as caught, b.transaction():
                self.fact("provisional", taint_labels=2)
                b.read_since(source, reader="agent:aborted")
                b.conn.execute("DELETE FROM bb_entry")
            self.assertEqual(caught.exception.code, bb.E_BB_APPEND_ONLY)
            self.assertIsInstance(caught.exception.__cause__, sqlite3.IntegrityError)
            self.assertEqual(self.memory(), before)
            self.fact("sibling")
        self.assertEqual(self.memory(), before)
        starts = [sql.split()[-1] for sql in statements if sql.startswith("SAVEPOINT ")]
        releases = [sql.split()[-1] for sql in statements if sql.startswith("RELEASE SAVEPOINT ")]
        self.assertGreater(len(starts), 2)
        self.assertEqual(starts, [f"bb_sp_{i}" for i in range(1, len(starts) + 1)])
        self.assertCountEqual(starts, releases)
        self.assertTrue(any(sql.startswith("ROLLBACK TO SAVEPOINT bb_sp_") for sql in statements))

    def test_outer_abort_restores_existing_reader_sets_contexts_and_quarantine(self):
        b = self.board
        old = self.fact("old", taint_labels=1)
        b.read_since(reader="agent:old")
        memory, rows = self.memory(), self.rows()
        with self.assertRaises(Abort), b.transaction():
            source = self.fact("new", taint_labels=2)
            b.read_since(old, reader="agent:old")
            b.read_since(old, reader="agent:new")
            self.air.quarantine_tainted_entry(b, source, labels=4, system_lease=self.system)
            self.assertTrue(b.is_fenced("agent:old"))
            self.assertTrue(self.air.is_fenced("agent:new"))
            self.assertEqual(b.agent_taint("agent:old"), 7)
            self.assertIn(source, self.air._quarantined)
            raise Abort
        self.assertEqual(self.rows(), rows)
        self.assertEqual(self.memory(), memory)
        self.assertEqual(b.agent_taint("agent:old"), 1)
        self.assertEqual(b.readers_of(source), ())

    def test_failed_nested_quarantine_undoes_fences_and_taint(self):
        b = self.board
        source = self.fact("source")
        with b.transaction():
            # Fencing the system reader will reject its own retraction, after the taint write.
            b.read_since(reader=self.system.author)
            memory, rows = self.memory(), self.rows()
            with self.assertRaises(bb.BlackboardError) as caught:
                self.air.quarantine_tainted_entry(b, source, labels=4, system_lease=self.system)
            self.assertEqual(caught.exception.code, bb.E_BB_FENCED)
            self.assertEqual(self.memory(), memory)
            self.assertEqual(self.rows(), rows)
            self.fact("sibling")
        self.assertEqual(b.effective_taint(source), 0)
        self.assertFalse(b.is_fenced(self.system.author))
        self.assertEqual(len(b.read_since()), 2)

    def test_nested_base_exception_without_an_airlock(self):
        b = self.board
        b.attach_airlock(None)
        source = self.fact("source")
        with b.transaction():
            with self.assertRaises(Abort), b.transaction():
                b.record_taint(source, 2, lease=self.writer)
                b.read_since(reader="agent:reader")
                self.assertEqual(b.agent_taint("agent:reader"), 2)
                raise Abort
            self.assertEqual(b.readers_of(source), ("agent:reader",))
            self.assertEqual(b.effective_taint(source), 0)
            self.assertEqual(b.agent_taint("agent:reader"), 0)

    def test_sqlite_full_cannot_restart_an_aborted_outer_transaction(self):
        b = self.board
        committed = self.fact("committed")
        pages, = b.conn.execute("PRAGMA page_count").fetchone()
        b.conn.execute(f"PRAGMA max_page_count={pages}")
        with self.assertRaisesRegex(bb.BlackboardError, "outer transaction aborted") as outer, b.transaction():
            self.fact("provisional", taint_labels=4)
            b.read_since(reader="agent:ghost")
            with self.assertRaises(sqlite3.OperationalError) as full:
                self.fact("x" * 65536)
            self.assertEqual(full.exception.sqlite_errorcode, sqlite3.SQLITE_FULL)
            self.assertFalse(b.conn.in_transaction)
            with self.assertRaisesRegex(bb.BlackboardError, "outer transaction aborted") as nested:
                self.fact("must not commit")
            self.assertEqual(nested.exception.code, bb.E_BB_SCHEMA)
        self.assertEqual(outer.exception.code, bb.E_BB_SCHEMA)
        self.assertEqual(b._readers, {committed: {"agent:ghost"}})
        self.assertEqual(self.air._contexts, {"agent:ghost": {committed}})
        self.assertEqual(b.agent_taint("agent:ghost"), 0)
        self.assertEqual((b._depth, b._undo), (0, []))
        self.assertEqual([row["body"]["name"] for row in b.read_since()], ["committed"])
        self.assertEqual(self.fact("recovered"), 2)

    def test_interrupted_savepoint_cleanup_aborts_outer_transaction(self):
        b = self.board
        for targets in (("ROLLBACK TO",), ("RELEASE",), ("ROLLBACK TO", "ROLLBACK")):
            with self.subTest(targets=targets):
                statements, interrupted = [], []

                def interrupt():
                    if len(interrupted) < len(targets) and statements[-1].startswith(targets[len(interrupted)]):
                        interrupted.append(statements[-1])
                        return 1
                    return 0

                b.conn.set_trace_callback(statements.append)
                before = self.rows()
                try:
                    with self.assertRaisesRegex(bb.BlackboardError, "outer transaction aborted"), b.transaction():
                        previous = self.fact("outer")
                        with self.assertRaises(sqlite3.OperationalError) as caught, b.transaction():
                            item = self.fact("nested", taint_labels=air.SECRET_ADJACENT)
                            b.read_since(previous, reader="agent:n")
                            self.assertEqual(b.agent_taint("agent:n"), 8)
                            b.conn.set_progress_handler(interrupt, 1)
                            raise Abort
                        self.assertEqual(caught.exception.sqlite_errorcode, sqlite3.SQLITE_INTERRUPT)
                        if len(targets) == 2:
                            self.assertTrue(b.conn.in_transaction)
                            self.assertEqual(b.readers_of(item), ("agent:n",))
                            self.assertEqual(self.air.agent_taint("agent:n"), 8)
                        with self.assertRaisesRegex(bb.BlackboardError, "outer transaction aborted"):
                            self.fact("must not commit")
                finally:
                    b.conn.set_progress_handler(None, 0)
                    b.conn.set_trace_callback(None)
                self.assertEqual(len(interrupted), len(targets))
                self.assertFalse(b.conn.in_transaction)
                self.assertEqual((b._depth, b._undo, self.air._bb_stack), (0, [], []))
                self.assertEqual(self.rows(), before)
                self.assertEqual((b._readers, self.air._contexts), ({}, {}))
                self.assertEqual(b.agent_taint("agent:n"), 0)
                self.assertEqual(self.fact("recovered"), previous)

    def test_interrupted_outer_rollback_retries_before_restoring(self):
        b = self.board
        statements = []
        b.conn.set_trace_callback(statements.append)
        try:
            with self.assertRaises(sqlite3.OperationalError) as caught, b.transaction():
                self.fact("provisional", taint_labels=8)
                b.read_since(reader="agent:n")
                b.conn.set_progress_handler(lambda: statements.count("ROLLBACK") == 1, 1)
                raise Abort
        finally:
            b.conn.set_progress_handler(None, 0)
            b.conn.set_trace_callback(None)
        self.assertEqual(caught.exception.sqlite_errorcode, sqlite3.SQLITE_INTERRUPT)
        self.assertFalse(b.conn.in_transaction)
        self.assertEqual((b._depth, b._undo, b.read_since()), (0, [], []))
        self.assertEqual(b.agent_taint("agent:n"), 0)

    def test_sticky_interrupt_defers_undo_until_next_outer_transaction(self):
        b, a, reader = self.board, self.air, "agent:h"
        statements = []
        b.conn.set_trace_callback(statements.append)
        try:
            with self.assertRaises(sqlite3.OperationalError) as caught, b.transaction():
                with b.transaction():
                    item = self.fact("provisional", taint_labels=8)
                    b.read_since(reader=reader)
                    b.conn.set_progress_handler(lambda: statements[-1].startswith("ROLLBACK"), 1)
                    raise Abort
            self.assertEqual(caught.exception.sqlite_errorcode, sqlite3.SQLITE_INTERRUPT)
            self.assertTrue(any(sql.startswith("ROLLBACK TO") for sql in statements))
            self.assertGreaterEqual(statements.count("ROLLBACK"), 2)
            self.assertTrue(b.conn.in_transaction)
            self.assertEqual((b._depth, b._owner, b._undo, a._bb_stack), (0, None, [], []))
            self.assertEqual(len(b._deferred_undo), 1)
            self.assertEqual(b.readers_of(item), (reader,))
            self.assertEqual((b._agent_taint[reader], a.agent_taint(reader)), (8, 8))
        finally:
            b.conn.set_progress_handler(None, 0)
            b.conn.set_trace_callback(None)
        self.assertEqual(self.fact("recovered"), item)
        self.assertFalse(b.conn.in_transaction)
        self.assertEqual((b._deferred_undo, b._readers, a._contexts), ([], {}, {}))
        self.assertEqual((b._agent_taint, a._sticky, a._discovered), ({}, {}, {}))
        row, = b.read_since()
        self.assertEqual((row["body"]["name"], row["taint_labels"]), ("recovered", 0))

    def assert_denied(self, reader, labels):
        b, a = self.board, self.air
        self.assertEqual((b._agent_taint[reader], b.agent_taint(reader), a.agent_taint(reader)), (labels,) * 3)
        with self.assertRaises(air.TaintAirlockError) as caught:
            a.check_egress(reader, channel="tool", target_ref="sink")
        self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)

    def test_abort_keeps_committed_part_of_read_mask(self):
        b, a = self.board, self.air
        for origin in ("child", "parent", "second"):
            with self.subTest(origin=origin):
                reader = "agent:" + origin
                parent, second = self.fact("parent"), self.fact("second")
                child = self.fact("child", parent_ids=(parent, second))
                # Write after insertion so the inherited cases have no copy on the child.
                source = {"child": child, "parent": parent, "second": second}[origin]
                b.record_taint(source, 4, lease=self.system)
                with self.assertRaises(Abort), b.transaction():
                    b.record_taint(child if origin == "child" else parent, 8, lease=self.system)
                    row, = b.read_since(second, reader=reader)
                    self.assertEqual((row["entry_id"], row["taint_labels"]), (child, 12))
                    discovered = a._discovered[reader]
                    raise Abort
                self.assertEqual(b.effective_taint(child), 4)
                self.assertEqual(a._discovered[reader], discovered)
                self.assert_denied(reader, 4)

    def test_nested_aborts_recompute_child_mask_at_each_rollback(self):
        b, a, reader = self.board, self.air, "agent:h"
        parent = self.fact("parent")
        child = self.fact("child", parent_ids=(parent,))
        b.record_taint(parent, 4, lease=self.system)
        with self.assertRaises(Abort), b.transaction():
            b.record_taint(parent, 2, lease=self.system)
            with self.assertRaises(Abort), b.transaction():
                b.record_taint(parent, 8, lease=self.system)
                row, = b.read_since(parent, reader=reader)
                self.assertEqual(row["taint_labels"], 14)
                discovered = a._discovered[reader]
                raise Abort
            self.assert_denied(reader, 6)
            self.assertEqual(a._discovered[reader], discovered)
            raise Abort
        self.assertEqual(b.effective_taint(child), 4)
        self.assertEqual(a._discovered[reader], discovered)
        self.assert_denied(reader, 4)

    def test_quarantine_after_aborted_read_fences_committed_reader(self):
        b, a = self.board, self.air
        for nested in (False, True):
            with self.subTest(nested=nested):
                reader = "agent:nested" if nested else "agent:h"
                child = self.fact("committed")
                with b.transaction() if nested else nullcontext():
                    with self.assertRaises(Abort), b.transaction():
                        row, = b.read_since(child - 1, reader=reader)
                        self.assertEqual((row["body"]["name"], row["taint_labels"]), ("committed", 0))
                        raise Abort
                self.assertEqual(b.readers_of(child), (reader,))
                self.assertEqual(a._contexts[reader], {child})
                event = a.quarantine_tainted_entry(b, child, labels=8, system_lease=self.system)
                self.assertEqual(event.fenced_agents, (reader,))
                self.assertTrue(b.is_fenced(reader))
                self.assertTrue(a.is_fenced(reader))
                self.assert_denied(reader, 8)
                with self.assertRaises(air.TaintAirlockError) as caught:
                    a.check_turn(reader)
                self.assertEqual(caught.exception.code, air.E_AIRLOCK_FENCED)

    def test_outer_abort_drops_inner_read_of_outer_insert_only(self):
        b, a, reader = self.board, self.air, "agent:h"
        committed = self.fact("committed")
        with self.assertRaises(Abort), b.transaction():
            item = self.fact("provisional", taint_labels=8)
            with self.assertRaises(Abort), b.transaction():
                b.read_since(reader=reader)
                b.read_since(committed, reader="agent:temporary")
                raise Abort
            self.assertEqual(a._contexts[reader], {committed, item})
            self.assertCountEqual(b.readers_of(item), (reader, "agent:temporary"))
            raise Abort
        self.assertEqual(self.fact("reused"), item)
        self.assertEqual(a._contexts, {reader: {committed}})
        self.assertEqual(b._readers, {committed: {reader}})
        self.assertEqual((b._agent_taint, a._sticky, a._discovered), ({}, {}, {}))

    def test_committed_labels_do_not_keep_an_aborted_quarantine_fence(self):
        b, a, reader = self.board, self.air, "agent:h"
        item = self.fact("committed", taint_labels=4)
        b.read_since(reader=reader)
        with self.assertRaises(Abort), b.transaction():
            a.quarantine_tainted_entry(b, item, labels=8, system_lease=self.system)
            self.assertTrue(a.is_fenced(reader))
            self.assertEqual(b.agent_taint(reader), 12)
            raise Abort
        self.assertEqual((b._fenced, a._fenced, a._quarantined), (set(), set(), {}))
        a.check_turn(reader)
        self.assert_denied(reader, 4)

    def test_ancestor_write_rolls_back_descendant_discovery(self):
        b, a, reader = self.board, self.air, "agent:h"
        parent = self.fact("parent")
        child = self.fact("child", parent_ids=(parent,))
        for external in (0, 1):
            with self.subTest(external=external), b.transaction():
                with self.assertRaises(Abort), b.transaction():
                    b.record_taint(parent, air.SECRET_ADJACENT, lease=self.system)
                    row, = b.read_since(parent, reader=reader)
                    self.assertEqual((row["entry_id"], row["taint_labels"]), (child, 8))
                    self.assertEqual((b.agent_taint(reader), a.agent_taint(reader)), (8, 8))
                    if external:
                        a.ingest_untrusted(reader, external)
                    raise Abort
                self.assertEqual(b.effective_taint(child), 0)
                self.assertEqual((b.agent_taint(reader), a.agent_taint(reader)), (external, external))
                self.assertNotIn(reader, b._agent_taint)
                self.assertFalse(any(event[:2] == ("state", child) for event in b._undo[-1]))
                self.assertEqual(b.readers_of(child), (reader,))
                self.assertEqual(a._contexts[reader], {child})
        self.assertEqual(a.agent_taint(reader), 1)

    def test_committed_child_discovery_before_ancestor_write_survives_abort(self):
        b, reader = self.board, "agent:h"
        parent = self.fact("parent")
        child = self.fact("child", parent_ids=(parent,), taint_labels=1)
        with self.assertRaises(Abort), b.transaction():
            b.read_since(parent, reader=reader)
            b.record_taint(parent, 8, lease=self.system)
            b.read_since(parent, reader=reader)
            self.assertEqual(b.agent_taint(reader), 9)
            raise Abort
        self.assertEqual(b.effective_taint(child), 1)
        self.assertEqual((b._agent_taint[reader], self.air.agent_taint(reader)), (1, 1))

    def test_external_taint_and_fences_survive_unrelated_abort(self):
        b, a, ext = self.board, self.air, "agent:ext"
        source = self.fact("source")
        child = self.fact("child", parent_ids=(source,))
        with self.assertRaises(RuntimeError), b.transaction():
            b.read_since(source, reader="agent:closure")
            a.quarantine_tainted_entry(b, source, labels=1, system_lease=self.system)
            self.assertTrue(b.is_fenced("agent:closure"))
            self.assertIn(child, a._quarantined)
            a.record_context_read(ext, 42)
            a.ingest_untrusted(ext, air.SECRET_ADJACENT)
            discovered = a._discovered[ext]
            b.fence_agents([ext])
            b.record_agent_taint(ext, air.TOOL_OUTPUT)
            raise RuntimeError("abort")
        self.assertEqual(b._readers, {child: {"agent:closure"}})
        self.assertEqual(a._contexts, {"agent:closure": {child}, ext: {42}})
        self.assertEqual(a._quarantined, {})
        self.assertEqual((b._fenced, a._fenced), ({ext}, set()))
        self.assertEqual(b._agent_taint, {ext: air.TOOL_OUTPUT})
        self.assertEqual(a._sticky, {ext: air.SECRET_ADJACENT})
        self.assertEqual(a._discovered, {ext: discovered})
        self.assertEqual(b.agent_taint(ext), air.TOOL_OUTPUT | air.SECRET_ADJACENT)
        self.assertEqual(b.effective_taint(child), 0)

    def test_committed_taint_survives_reader_rollback(self):
        b, a = self.board, self.air
        first = self.fact("originally clean")
        second = self.fact("committed", taint_labels=1)
        with self.assertRaises(bb.BlackboardError), b.transaction():
            b.record_taint(first, 2, lease=self.writer)
            b.read_since(reader="agent:reader")
            self.assertEqual(b.agent_taint("agent:reader"), 3)
            self.fact("bad", parent_ids=(999,))
        self.assertEqual(b._readers, {first: {"agent:reader"}, second: {"agent:reader"}})
        self.assertEqual(a._contexts, {"agent:reader": {first, second}})
        self.assertEqual(b._agent_taint["agent:reader"], 1)
        self.assertEqual(a.agent_taint("agent:reader"), 1)

    def run_cross_board(self, b, writer, rounds, reverse):
        a = self.board
        held, attempted = threading.Event(), threading.Event()
        lock, failures = air._JOINT_GATE, []

        class ObservedLock:
            # Force the first A -> B call to follow the other thread's first
            # attempt to enter the gate. Bound waits so cleanup can still run.
            def __enter__(self):
                if threading.current_thread() is second and not attempted.is_set():
                    attempted.set()
                if not lock.acquire(timeout=10):
                    raise AssertionError("joint gate deadlock")

            def __exit__(self, *args):
                lock.release()

        def forward():
            for i in range(rounds):
                with a.transaction():
                    if not i:
                        held.set()
                        self.assertTrue(attempted.wait(5))
                    b.append("fact", writer.author, {"forward": i}, lease=writer)

        def run(work):
            try:
                if work is reverse:
                    self.assertTrue(held.wait(5))
                work()
            except BaseException as exc:
                failures.append(exc)

        first, second = (threading.Thread(target=run, args=(work,), daemon=True) for work in (forward, reverse))
        with mock.patch.object(air, "_JOINT_GATE", ObservedLock()):
            first.start()
            second.start()
            for thread in (first, second):
                thread.join(30)
                self.assertFalse(thread.is_alive(), "cross-board deadlock")
        if failures:
            raise failures[0]

    def test_shared_airlock_cross_board_lock_order(self):
        a, shared, rounds = self.board, self.air, 3000
        b = self.enterContext(bb.Blackboard(airlock=shared))
        writer = b.issue_lease("agent:b")

        def reverse():
            for i in range(rounds):
                item = b.append("fact", writer.author, {"reverse": i}, lease=writer)
                with b.transaction():
                    self.fact("reverse")
                self.assertEqual(b.agent_taint(writer.author), 0)
                self.assertFalse(b.is_fenced(writer.author))
                row, = b.read_since(item - 1, limit=1, reader=writer.author)
                self.assertEqual(row["body"], {"reverse": i})

        self.run_cross_board(b, writer, rounds, reverse)
        for board, count in ((a, rounds), (b, 2 * rounds)):
            self.assertEqual(board.conn.execute("SELECT count(*) FROM bb_entry").fetchone(), (count,))
            self.assertFalse(board.conn.in_transaction)
            self.assertEqual((board._depth, board._undo), (0, []))
        self.assertEqual((shared._bb_stack, shared._sticky, shared._fenced), ([], {}, set()))
        self.assertEqual(len(shared._contexts[writer.author]), rounds)

    def test_unattached_board_cross_board_lock_order(self):
        shared, rounds = self.air, 3000
        b = self.enterContext(bb.Blackboard(airlock=None))
        writer = b.issue_lease("agent:b")
        system = b.issue_lease("host:security")
        clean = b.append("fact", writer.author, {}, lease=writer)

        def reverse():
            for i in range(rounds):
                self.assertTrue(shared.check_egress("agent:h", channel="tool", target_ref="sink", blackboard=b))
                shared.record_context_read("agent:h", clean, blackboard=b)
                # A fresh leaf each time keeps the quarantine closure bounded.
                item = b.append("fact", writer.author, {"reverse": i}, lease=writer)
                event = shared.quarantine_tainted_entry(b, item, labels=8, system_lease=system)
                self.assertEqual(event.retracted_ids, (item,))

        self.run_cross_board(b, writer, rounds, reverse)
        self.assertEqual(b.conn.execute("SELECT count(*) FROM bb_entry").fetchone(), (1 + 3 * rounds,))
        self.assertEqual(shared._contexts, {"agent:h": {clean}})
        self.assertEqual(len(shared._quarantined), rounds)
        self.assertIsNone(b._airlock)
        for board in (self.board, b):
            self.assertFalse(board.conn.in_transaction)
            self.assertEqual((board._owner, board._depth, board._undo), (None, 0, []))

    def test_attach_in_transaction_refused_before_waiting_for_new_airlock(self):
        b, replacement = self.board, air.TaintAirlock()
        held, results = threading.Event(), []
        lock = replacement._lock

        def append():
            with lock:
                held.set()
                results.append(self.fact("concurrent"))

        worker = threading.Thread(target=append, daemon=True)
        with b.transaction():
            worker.start()
            self.assertTrue(held.wait(5))
            # The worker holds this lock while waiting for the current transaction.
            with mock.patch.object(replacement, "_lock") as observed:
                observed.__enter__.side_effect = AssertionError("waited for the replacement airlock")
                with self.assertRaisesRegex(bb.BlackboardError, "cannot attach airlock in transaction") as caught:
                    b.attach_airlock(replacement)
                self.assertEqual(caught.exception.code, bb.E_BB_SCHEMA)
            self.assertIs(b._airlock, self.air)
            self.assertEqual(b._owner, threading.get_ident())
        worker.join(10)
        self.assertFalse(worker.is_alive(), "attach deadlock")
        self.assertEqual(results, [1])
        self.assertIsNone(b._owner)
        b.attach_airlock(replacement)
        self.assertIs(b._airlock, replacement)

    def test_distinct_airlocks_use_the_same_order_for_joint_calls_and_attachment(self):
        b, old, new = self.board, self.air, air.TaintAirlock()
        expected, order = sorted((old, new), key=id), []

        class ObservedLock:
            def __init__(self, owner):
                self.owner, self.lock = owner, owner._lock

            def __enter__(self):
                order.append(self.owner)
                self.lock.acquire()

            def __exit__(self, *args):
                self.lock.release()

        with mock.patch.object(old, "_lock", ObservedLock(old)), mock.patch.object(new, "_lock", ObservedLock(new)):
            for replacement in (new, old):
                order.clear()
                self.assertTrue(replacement.check_egress("agent:h", channel="tool", target_ref="sink", blackboard=b))
                self.assertEqual(order[:2], expected)
                order.clear()
                b.attach_airlock(replacement)
                self.assertEqual(order, expected)

    def test_joint_call_ignores_non_airlock_attributes(self):
        board = mock.Mock()
        board.transaction.side_effect = nullcontext
        board.agent_taint.return_value = 0
        board.is_fenced.return_value = False
        self.assertTrue(self.air.check_egress("agent:h", channel="tool", target_ref="sink", blackboard=board))
        board.transaction.assert_called_once_with()

    def test_shared_airlock_and_overlapping_external_changes(self):
        b, a, reader = self.board, self.air, "agent:overlap"
        other = self.enterContext(bb.Blackboard(airlock=a))
        source = self.fact("source")
        a.ingest_untrusted(reader, 1)
        with self.assertRaises(Abort), b.transaction():
            b.read_since(reader=reader)
            a.quarantine_tainted_entry(b, source, labels=2, system_lease=self.system)
            with self.assertRaises(RuntimeError), b.transaction():
                a.ingest_untrusted(reader, 4)
                b.fence_agents([reader])
                raise RuntimeError
            with other.transaction():
                a.ingest_untrusted("agent:other", 8, entry_id=42)
            raise Abort
        self.assertEqual(a._contexts, {reader: {source}, "agent:other": {42}})
        self.assertEqual(b.readers_of(source), (reader,))
        self.assertEqual(a.agent_taint(reader), 5)
        self.assertEqual(b.agent_taint(reader), 5)
        self.assertTrue(b.is_fenced(reader))
        self.assertFalse(a.is_fenced(reader))

    def test_denied_egress_retains_discovery_from_committed_lineage(self):
        b = self.board
        source = self.fact("source", taint_labels=4)
        reader = "agent:reader"
        b.fence_agents([reader])
        with self.assertRaises(air.TaintAirlockError) as caught, b.transaction():
            uncommitted = self.fact("uncommitted")
            b.read_since(since_id=source, reader="agent:ephemeral")
            self.air.check_egress(reader, channel="tool", target_ref="sink", lineage_ids=(source,), blackboard=b)
        self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)
        self.assertEqual(b.read_since(source), [])
        self.assertEqual(b.readers_of(uncommitted), ())
        self.assertNotIn(uncommitted, self.air._contexts.get("agent:ephemeral", set()))
        self.assertEqual(b._agent_taint[reader], 4)
        self.assertEqual(self.air.agent_taint(reader), 4)
        self.assertTrue(self.air.is_fenced(reader))

    def test_transaction_after_close_preserves_programming_error(self):
        b = self.board
        b.close()
        with self.assertRaises(sqlite3.ProgrammingError) as caught, b.transaction():
            self.fail("entered transaction on a closed connection")
        self.assertIsNone(caught.exception.__context__)

    def test_failed_begin_skips_rollback(self):
        b = self.board
        with mock.patch.object(b, "conn", in_transaction=False) as conn:
            conn.execute.side_effect = sqlite3.OperationalError("database is locked")
            with self.assertRaises(sqlite3.OperationalError) as caught, b.transaction():
                self.fail("entered transaction after failed BEGIN")
            self.assertIs(caught.exception, conn.execute.side_effect)
            conn.rollback.assert_not_called()


class CanaryTests(unittest.TestCase):
    def test_mixture_coverage_at_subnormal_alpha(self):
        n = 1000
        for alpha in (1e-320, 5e-324):
            with self.subTest(alpha=alpha):
                bound = split_plane.anytime_bernoulli_lcb(n, n, alpha=alpha)
                self.assertLess(bound, 0.476)
                self.assertLessEqual(bound ** n, alpha)
                self.assertLess(n * math.log(bound), math.log(alpha))
                # Independent geometric sum for all successes, with the largest term factored out.
                log_sum = -n * math.log(bound) + math.log1p(-bound ** (n + 1)) - math.log1p(-bound)
                self.assertAlmostEqual(log_sum - math.log(n + 1), -math.log(alpha), delta=1e-9)

    def test_ordered_coverage_after_capital_exceeds_float_range(self):
        n = 1760
        outcomes = (1,) * n
        self.assertFalse(split_plane._ordered_crosses(0.5, outcomes, -math.log(1e-320)))
        self.assertTrue(split_plane._ordered_crosses(0.5, outcomes, 710.0))
        for alpha in (1e-320, 5e-324):
            with self.subTest(alpha=alpha):
                bound = split_plane.anytime_bernoulli_lcb(n, n, alpha=alpha, outcomes=outcomes)
                self.assertTrue(0.48 < bound < 0.5)
                self.assertLessEqual(bound ** n, alpha)
                self.assertLess(n * math.log(bound), math.log(alpha))

    def test_ordinary_alpha_matches_original_mixture_and_prefix_bounds(self):
        for outcomes, expected in ((None, 0.3418349714258916), ((1,) * 13 + (0,) * 7, 0.6381060260793303),
                                   ((0,) * 7 + (1,) * 13, 0.3239651929078672)):
            with self.subTest(outcomes=outcomes):
                bound = split_plane.anytime_bernoulli_lcb(13, 20, alpha=0.05, outcomes=outcomes)
                self.assertAlmostEqual(bound, expected, delta=1e-13)


class FaultyJournalPath(type(Path())):
    def stat(self, *args, **kwargs):
        if self.name in ("escrow.json", "ledger.intoto.jsonl"):
            raise OSError(errno.EIO, "journal stat")
        return super().stat(*args, **kwargs)


@contextmanager
def failing_stat(path, layer):
    if layer == "path":
        yield FaultyJournalPath(path)
        return
    real_stat = os.stat

    def stat(target, *args, **kwargs):
        if target == path:
            raise OSError(errno.EIO, "journal stat")
        return real_stat(target, *args, **kwargs)

    with mock.patch.object(os, "stat", stat):
        yield path


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.journal = self.root / "escrow.json"
        self.log = self.root / "ledger.intoto.jsonl"

    def assertEscrowTainted(self, path, code):
        latch = escrow._EscrowTaintLatch()
        with mock.patch.object(escrow, "_EscrowTaintLatch", return_value=latch):
            with self.assertRaises(escrow.EscrowError) as caught:
                escrow.EscrowLedger(path)
        self.assertEqual(caught.exception.code, "E_CUA_JOURNAL_TAINTED")
        self.assertEqual(caught.exception.__cause__.errno, code)
        self.assertTrue(latch.tainted)

    def test_escrow_stat_errors_taint(self):
        for layer in ("os", "path"):
            with self.subTest(layer=layer), failing_stat(self.journal, layer) as path:
                self.assertEscrowTainted(path, errno.EIO)
        for code in (errno.EACCES, errno.ENOSPC, errno.EDQUOT):
            with self.subTest(code=code), mock.patch.object(os, "stat", side_effect=OSError(code, "stat")):
                self.assertEscrowTainted(self.journal, code)

    def test_escrow_read_errors_taint(self):
        self.journal.touch()
        for code in (errno.EIO, errno.EACCES):
            with self.subTest(code=code), mock.patch.object(Path, "read_bytes", side_effect=OSError(code, "read")):
                self.assertEscrowTainted(self.journal, code)

    def test_escrow_absent_at_stat_or_read_is_clean(self):
        ledger = escrow.EscrowLedger(self.journal)
        self.assertFalse(ledger._latch.tainted)
        self.assertEqual(ledger.issued, 0)
        self.journal.touch()
        with mock.patch.object(Path, "read_bytes", side_effect=FileNotFoundError):
            ledger = escrow.EscrowLedger(self.journal)
        self.assertEqual(ledger.issued, 0)
        self.assertFalse(ledger._latch.tainted)

    def assertPlaneTainted(self, latch, error):
        self.assertEqual(error.code, plane.E_DIO_TAINTED_EIO)
        self.assertEqual(error.__cause__.errno, errno.EIO)
        self.assertIs(latch.state, plane.DioState.TAINTED_EIO)
        with self.assertRaisesRegex(plane.PlaneBError, plane.E_DIO_TAINTED_EIO):
            latch.check_writable()

    def test_plane_b_open_taints_shared_latch(self):
        for layer in ("os", "path"):
            latch = plane.TaintLatch()
            with self.subTest(layer=layer), failing_stat(self.log, layer) as log:
                with self.assertRaises(plane.PlaneBError) as caught:
                    with plane.PlaneBLedger(log.parent, {}, latch=latch):
                        self.fail("opened ledger with unreadable log metadata")
                self.assertPlaneTainted(latch, caught.exception)

    def test_plane_b_length_propagates_and_latch_classifies_eio(self):
        for layer in ("os", "path"):
            latch = plane.TaintLatch()
            with self.subTest(layer=layer), plane.PlaneBLedger(self.root, {}, latch=latch) as ledger:
                with failing_stat(self.log, layer) as ledger.log_path:
                    with self.assertRaises(OSError) as raw:
                        ledger._length()
                    self.assertEqual(raw.exception.errno, errno.EIO)
                    self.assertIs(latch.state, plane.DioState.CLEAN)
                    with self.assertRaises(plane.PlaneBError) as caught, latch:
                        ledger._length()
                    self.assertPlaneTainted(latch, caught.exception)

    def test_plane_b_append_taints_before_open(self):
        for layer in ("os", "path"):
            latch = plane.TaintLatch()
            with self.subTest(layer=layer), plane.PlaneBLedger(self.root, {}, latch=latch) as ledger:
                with failing_stat(self.log, layer) as ledger.log_path, mock.patch.object(
                        os, "open", side_effect=AssertionError("opened")) as opened:
                    with self.assertRaises(plane.PlaneBError) as caught:
                        ledger._append(b"line\n")
                    opened.assert_not_called()
                    self.assertPlaneTainted(latch, caught.exception)

    def test_plane_b_missing_and_empty_logs_have_distinct_freshness(self):
        with plane.PlaneBLedger(self.root, {}) as ledger:
            self.assertIsNone(ledger._stat_size())
            self.assertEqual(ledger._length(), 0)
            self.log.touch()
            self.assertEqual(ledger._stat_size(), 0)
            with mock.patch.object(ledger, "_stat_size", wraps=ledger._stat_size) as stat_size:
                ledger._append(b"line\n")
                stat_size.assert_called_once_with()
            self.assertEqual(self.log.read_bytes(), b"line\n")


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == "__main__":
    unittest.main()
