"""Retraction authority, sticky taint and airlock rollback."""

import sqlite3
import threading
import time
import unittest
from contextlib import nullcontext
from dataclasses import FrozenInstanceError
from queue import SimpleQueue
from unittest import mock

from recursion_core.fleet import blackboard as bb
from recursion_core.fleet import taint_airlock as air


class RetractionTests(unittest.TestCase):
    def test_reader_retractor_is_fenced_and_quarantine_rolls_back(self):
        for author in ("host:security", "human:owner"):
            for source in ("read_since", "record_context_read", "agent_contexts"):
                for descendant in (False, True):
                    with self.subTest(author=author, source=source, descendant=descendant):
                        with bb.Blackboard(clock_ms=lambda: 1000) as board:
                            self.check_retractor(board, author, source, descendant)

    def test_clean_retractor_quarantines_all_readers_and_can_quarantine_again(self):
        for author in ("host:security", "human:owner"):
            with self.subTest(author=author), bb.Blackboard(clock_ms=lambda: 1000) as board:
                self.check_retractor(board, author)

    def check_retractor(self, board, author, source=None, descendant=False):
        # Keep the board detached so its taint and fences are independently observable.
        lock = air.TaintAirlock()
        writer = board.issue_lease("agent:writer")
        system = board.issue_lease(author)
        root = board.append("fact", writer.author, {}, lease=writer)
        child = board.append("result", writer.author, {}, lease=writer, parent_ids=(root,))
        other = board.append("fact", writer.author, {}, lease=writer)
        item = child if descendant else root
        contexts = {"host:observer": (root,)}
        if source == "read_since":
            board.read_since(item - 1, limit=1, reader=author)
        elif source == "record_context_read":
            lock.record_context_read(author, item, blackboard=board)
        elif source == "agent_contexts":
            contexts[author] = (item,)

        board.read_since(limit=1, reader="agent:a")
        lock.record_context_read("agent:b", child)
        affected = ("agent:a", "agent:b", "host:observer")
        for holder in affected:
            board.claim(holder, holder, 5000, lease=board.issue_lease(holder))
        epoch = board.claim(author, author, 5000, lease=system)
        # Discovery after the reads distinguishes the masks for root and child.
        board.record_taint(child, air.TOOL_OUTPUT, lease=writer)
        if source is not None:
            entries = board.read_since()
            claims = board.conn.execute("SELECT * FROM bb_claim ORDER BY path_sha256").fetchall()
            append = board.append

            def check_fence(*args, **kwargs):
                self.assertTrue(lock.is_fenced(author))
                self.assertTrue(board.is_fenced(author))
                self.assertEqual(lock.agent_taint(author), board.effective_taint(item))
                self.assertEqual(board.agent_taint(author), board.effective_taint(item))
                return append(*args, **kwargs)

            with mock.patch.object(board, "append", side_effect=check_fence) as attempted:
                with self.assertRaises(bb.BlackboardError) as caught:
                    lock.quarantine_tainted_entry(
                        board, root, labels=air.UNTRUSTED_WEB, system_lease=system, agent_contexts=contexts,
                    )
            attempted.assert_called_once()
            self.assertEqual(caught.exception.code, bb.E_BB_FENCED)
            self.assertEqual(lock._quarantined, {})
            self.assertEqual(lock._fenced, set())
            self.assertEqual(board.read_since(), entries)
            self.assertEqual(board.conn.execute("SELECT * FROM bb_claim ORDER BY path_sha256").fetchall(), claims)
            for holder in (*affected, author):
                expected = air.TOOL_OUTPUT if holder == "agent:b" or (holder == author and descendant) else 0
                self.assertFalse(board.is_fenced(holder))
                self.assertFalse(lock.is_fenced(holder))
                self.assertEqual(board.agent_taint(holder), expected)
                self.assertEqual(lock.agent_taint(holder), expected)
            return

        event = lock.quarantine_tainted_entry(
            board, root, labels=air.UNTRUSTED_WEB, system_lease=system, agent_contexts=contexts,
        )
        self.assertEqual(event.fenced_agents, affected)
        self.assertEqual(event.retracted_ids, (root, child))
        for holder in affected:
            self.assertTrue(lock.is_fenced(holder))
            self.assertTrue(board.is_fenced(holder))
            mask = board.effective_taint(child if holder == "agent:b" else root)
            self.assertEqual(lock.agent_taint(holder), mask)
            self.assertEqual(board.agent_taint(holder), mask)
        entries = board.read_since(other)
        revoked = [e["body"]["holder"] for e in entries if e["body"].get("operation") == "revoke"]
        self.assertCountEqual(revoked, affected)
        self.assertEqual(board.conn.execute("SELECT holder FROM bb_claim WHERE holder IS NOT NULL").fetchall(),
                         [(author,)])
        self.assertEqual(board.release_claim(author, author, epoch, lease=system), epoch + 1)
        retractions = [e for e in entries if e["type"] == "retraction"]
        for entry, target in zip(retractions, (root, child), strict=True):
            self.assertEqual(entry["author"], author)
            self.assertEqual(entry["body"], {"retracts": target, "source": root})
            self.assertIn(target, board.ancestors(entry["entry_id"]))

        self.assertEqual(lock.agent_taint(author), 0)
        self.assertEqual(board.agent_taint(author), 0)
        self.assertFalse(lock.is_fenced(author))
        self.assertFalse(board.is_fenced(author))
        self.assertTrue(lock.check_egress(author, channel="tool", target_ref="export", blackboard=board))
        again = lock.quarantine_tainted_entry(board, other, labels=air.UNTRUSTED_REPO, system_lease=system)
        self.assertEqual(again.fenced_agents, ())
        self.assertEqual(again.retracted_ids, (other,))
        self.assertEqual(board.read_since()[-1]["body"], {"retracts": other, "source": other})

    def test_failed_retraction_preserves_prior_taint_and_discovery_time(self):
        for attached in (False, True):
            now = 1000
            lock = air.TaintAirlock(clock_ms=lambda: now)
            with self.subTest(attached=attached), bb.Blackboard(airlock=lock if attached else None) as board:
                system = board.issue_lease("human:owner")
                writer = board.issue_lease("agent:writer")
                item = board.append("fact", writer.author, {}, lease=writer, taint_labels=air.TOOL_OUTPUT)
                board.read_since(reader=system.author)
                self.assertEqual(board.agent_taint(system.author), air.TOOL_OUTPUT)
                now += 10
                with self.assertRaises(bb.BlackboardError) as caught:
                    lock.quarantine_tainted_entry(
                        board, item, labels=air.UNTRUSTED_WEB, system_lease=system,
                        agent_contexts={"agent:other": (item,)},
                    )
                self.assertEqual(caught.exception.code, bb.E_BB_FENCED)
                self.assertEqual(lock._discovered[system.author], 1000 if attached else 1010)
                self.assertEqual(lock._discovered["agent:other"], 1010)
                self.assert_committed_reader(board, lock, system.author, item)
                self.assert_committed_reader(board, lock, "agent:other", item)
                self.assertEqual(board.effective_taint(item), air.TOOL_OUTPUT)
                self.assertEqual(board.read_since(item), [])

    def assert_committed_reader(self, board, lock, agent, item):
        self.assertEqual(lock._contexts[agent], {item})
        self.assertEqual(lock._quarantined, {})
        for owner in (board, lock):
            self.assertEqual(owner.agent_taint(agent), air.TOOL_OUTPUT)
            self.assertFalse(owner.is_fenced(agent))
        for kwargs in ({}, {"blackboard": board}):
            with self.assertRaises(air.TaintAirlockError) as caught:
                lock.check_egress(agent, channel="tool", target_ref="export", **kwargs)
            self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)

    def test_failed_quarantine_keeps_committed_taint_for_imported_readers(self):
        for attached in (True, False):
            for source in ("read_since", "agent_contexts", "descendant"):
                for fenced in (False, True):
                    with self.subTest(attached=attached, source=source, fenced=fenced), bb.Blackboard() as board:
                        lock = air.TaintAirlock()
                        writer = board.issue_lease("agent:writer")
                        system = board.issue_lease("host:security")
                        reader = "agent:reader"
                        root = item = board.append("fact", writer.author, {}, lease=writer)
                        if source == "descendant":
                            item = board.append("result", writer.author, {}, lease=writer, parent_ids=(root,))
                        if source == "read_since":
                            board.read_since(reader=reader)
                            contexts = None
                        else:
                            contexts = {reader: (root, item) if item != root else (item,)}
                        if fenced:
                            board.read_since(item - 1, reader=system.author)
                        board.record_taint(item, air.TOOL_OUTPUT, lease=writer)
                        if attached:
                            board.attach_airlock(lock)
                        self.assertNotIn(reader, lock._contexts)
                        self.assertEqual(board.agent_taint(reader), 0)

                        def quarantine():
                            lock.quarantine_tainted_entry(
                                board, root, labels=air.UNTRUSTED_WEB, system_lease=system, agent_contexts=contexts,
                            )

                        if fenced:
                            with self.assertRaises(bb.BlackboardError) as caught:
                                quarantine()
                            self.assertEqual(caught.exception.code, bb.E_BB_FENCED)
                            self.assert_committed_reader(board, lock, system.author, item)
                        else:
                            with mock.patch.object(board, "append", side_effect=KeyboardInterrupt):
                                with self.assertRaises(KeyboardInterrupt):
                                    quarantine()
                        self.assertEqual(board.effective_taint(item), air.TOOL_OUTPUT)
                        if item != root:
                            self.assertEqual(board.effective_taint(root), 0)
                        self.assert_committed_reader(board, lock, reader, item)

    def test_explicit_host_fence_still_blocks_retraction(self):
        board = self.enterContext(bb.Blackboard())
        system = board.issue_lease("host:security")
        entry = board.append("fact", system.author, {}, lease=system)
        board.read_since(reader=system.author)
        board.fence_agents([system.author])
        self.assert_retraction_fenced(board, entry, system)
        self.assertTrue(board.is_fenced(system.author))

    def test_agent_reader_cannot_exempt_itself(self):
        board = self.enterContext(bb.Blackboard())
        agent = board.issue_lease("agent:evil")
        entry = board.append("fact", agent.author, {}, lease=agent)
        board.read_since(reader=agent.author)
        self.assert_retraction_fenced(board, entry, agent)

    def assert_retraction_fenced(self, board, entry, lease):
        lock = air.TaintAirlock()
        before = lock.snapshot()
        with self.assertRaises(bb.BlackboardError) as caught:
            lock.quarantine_tainted_entry(board, entry, labels=air.UNTRUSTED_WEB, system_lease=lease)
        self.assertEqual(caught.exception.code, bb.E_BB_FENCED)
        self.assertEqual(lock.snapshot(), before)
        self.assertEqual(board.read_since(entry), [])
        self.assertEqual(board.effective_taint(entry), 0)

    def test_failed_quarantine_rolls_back_airlock_and_allows_retry(self):
        lock = air.TaintAirlock(clock_ms=lambda: 1000)
        board = self.enterContext(bb.Blackboard(clock_ms=lambda: 1000))
        writer = board.issue_lease("agent:writer")
        reader = board.issue_lease("agent:reader")
        system = board.issue_lease("host:security")
        root = board.append("fact", writer.author, {}, lease=writer)
        child = board.append("result", writer.author, {}, lease=writer, parent_ids=(root,))
        lock.record_context_read(reader.author, root, blackboard=board)
        before = lock.snapshot()
        real_append = board.append
        calls = 0

        def fail_second(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise sqlite3.OperationalError("injected failure")
            return real_append(*args, **kwargs)

        with mock.patch.object(board, "append", side_effect=fail_second):
            with self.assertRaises(sqlite3.OperationalError):
                lock.quarantine_tainted_entry(board, root, labels=air.UNTRUSTED_WEB, system_lease=system)
        self.assertEqual(lock.snapshot(), before)
        self.assertEqual(board.effective_taint(root), 0)
        event = lock.quarantine_tainted_entry(board, root, labels=air.UNTRUSTED_WEB, system_lease=system)
        self.assertEqual(event.retracted_ids, (root, child))
        self.assertEqual(event.fenced_agents, (reader.author,))
        self.assertTrue(lock.is_fenced(reader.author))

    def test_invalid_lease_rejected_before_processing_readers(self):
        lock = air.TaintAirlock()
        board = self.enterContext(bb.Blackboard(airlock=lock))
        system = board.issue_lease("host:security")
        item = board.append("fact", system.author, {}, lease=system)
        board.read_since(reader=system.author)
        board.revoke_lease(system)
        before = lock.snapshot()
        for lease in (None, system):
            with self.subTest(revoked=lease is not None):
                with self.assertRaises(bb.BlackboardError) as caught:
                    lock.quarantine_tainted_entry(
                        board, item, labels=air.TOOL_OUTPUT, system_lease=lease,
                        agent_contexts={"agent:other": (item,)},
                    )
                self.assertEqual(caught.exception.code, bb.E_BB_LEASE)
                self.assertEqual(lock.snapshot(), before)
                self.assertEqual(board.effective_taint(item), 0)
                self.assertEqual(board.read_since(item), [])

    def test_non_str_blackboard_reader_skipped_without_blocking_quarantine(self):
        for include_real_reader in (False, True):
            with self.subTest(include_real_reader=include_real_reader):
                lock = air.TaintAirlock()
                with bb.Blackboard(clock_ms=lambda: 1000) as board:
                    writer = board.issue_lease("agent:writer")
                    system = board.issue_lease("host:security")
                    item = board.append("fact", writer.author, {}, lease=writer)
                    board.read_since(reader=42)
                    if include_real_reader:
                        board.read_since(reader="agent:b")
                    event = lock.quarantine_tainted_entry(
                        board, item, labels=air.UNTRUSTED_WEB, system_lease=system,
                    )
                    self.assertEqual(event.retracted_ids, (item,))
                    self.assertEqual(board.effective_taint(item), air.UNTRUSTED_WEB)
                    if include_real_reader:
                        self.assertEqual(event.fenced_agents, ("agent:b",))
                        self.assertTrue(lock.is_fenced("agent:b"))
                        self.assertTrue(board.is_fenced("agent:b"))
                        self.assertEqual(lock.agent_taint("agent:b"), air.UNTRUSTED_WEB)
                        with self.assertRaises(air.TaintAirlockError) as caught:
                            lock.check_egress("agent:b", channel="tool", target_ref="export")
                        self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)
                    else:
                        self.assertEqual(event.fenced_agents, ())


class CommittedTaintTests(unittest.TestCase):
    def interrupt_quarantine(self, lock, board, item, system):
        with mock.patch.object(board, "append", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            lock.quarantine_tainted_entry(
                board, item, labels=air.UNTRUSTED_WEB, system_lease=system, agent_contexts={"agent:a": (item,)},
            )

    def assert_tool_output(self, lock, board):
        self.assertEqual(lock.agent_taint("agent:a"), air.TOOL_OUTPUT)
        self.assertEqual(lock._sticky.keys(), lock._discovered.keys())
        self.assertIn("agent:a", lock._discovered)
        lock.restore(lock.snapshot())
        for kwargs in ({}, {"blackboard": board}):
            with self.assertRaises(air.TaintAirlockError) as caught:
                lock.check_egress("agent:a", channel="tool", target_ref="export", **kwargs)
            self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)

    def test_detached_quarantine_keeps_only_taint_committed_before_outer_transaction(self):
        for ancestors in (False, True):
            for abort in (False, True):
                with self.subTest(ancestors=ancestors, abort=abort), bb.Blackboard() as board:
                    lock = air.TaintAirlock()
                    writer = board.issue_lease("agent:writer")
                    system = board.issue_lease("host:security")
                    item = target = board.append("fact", writer.author, {}, lease=writer, taint_labels=air.TOOL_OUTPUT)
                    if ancestors:
                        target = board.append("fact", writer.author, {}, lease=writer)
                        item = board.append("result", writer.author, {}, lease=writer, parent_ids=(item, target))
                    outcome = self.assertRaisesRegex(RuntimeError, "abort") if abort else nullcontext()
                    with outcome, board.transaction():
                        board.record_taint(target, air.UNTRUSTED_REPO, lease=writer)
                        self.interrupt_quarantine(lock, board, item, system)
                        if abort:
                            raise RuntimeError("abort")
                    expected = air.TOOL_OUTPUT if abort else air.TOOL_OUTPUT | air.UNTRUSTED_REPO
                    self.assertEqual(board.agent_taint("agent:a"), expected)
                    self.assert_tool_output(lock, board)

    def test_detached_quarantine_keeps_committed_taint_after_sqlite_fault(self):
        for targets in (("ROLLBACK TO",), ("RELEASE", "ROLLBACK"), ("ROLLBACK TO", "ROLLBACK")):
            with self.subTest(targets=targets), bb.Blackboard() as board:
                lock = air.TaintAirlock()
                system = board.issue_lease("host:security")
                r = board.append("fact", system.author, {}, lease=system, taint_labels=air.TOOL_OUTPUT)
                s = board.append("fact", system.author, {}, lease=system)
                statements, interrupted = [], []

                def interrupt_once():
                    if (len(interrupted) < len(targets) and statements
                            and statements[-1].startswith(targets[len(interrupted)])):
                        interrupted.append(statements[-1])
                        return 1
                    return 0

                cause = KeyboardInterrupt()

                def fail_append(*args, **kwargs):
                    board.conn.set_progress_handler(interrupt_once, 1)
                    raise cause

                with self.assertRaises(sqlite3.OperationalError) as caught, board.transaction():
                    board.record_taint(s, air.UNTRUSTED_REPO, lease=system)
                    board.conn.set_trace_callback(statements.append)
                    try:
                        with mock.patch.object(board, "append", side_effect=fail_append):
                            lock.quarantine_tainted_entry(
                                board, r, labels=air.UNTRUSTED_WEB, system_lease=system,
                                agent_contexts={"agent:a": (r,)},
                            )
                    finally:
                        board.conn.set_progress_handler(None, 0)
                        board.conn.set_trace_callback(None)
                        self.assertEqual(len(interrupted), len(targets))
                        self.assertEqual(board.conn.in_transaction, len(targets) == 2)
                self.assertEqual(caught.exception.sqlite_errorcode, sqlite3.SQLITE_INTERRUPT)
                self.assertIs(caught.exception.__context__, cause)
                self.assertFalse(board.conn.in_transaction)
                self.assertEqual(board._undo, [])
                self.assertEqual(board._deferred_undo, [])
                self.assertEqual(board.effective_taint(r), air.TOOL_OUTPUT)
                self.assertEqual(board.effective_taint(s), 0)
                self.assertEqual(board.agent_taint("agent:a"), air.TOOL_OUTPUT)
                self.assert_tool_output(lock, board)

    def check_matching_provisional_taint(self, lock, a, b, pre):
        writer = a.issue_lease("agent:writer")
        system = b.issue_lease("host:security")
        item = b.append("fact", system.author, {}, lease=system, taint_labels=air.TOOL_OUTPUT)
        if pre:
            prior = a.append("fact", writer.author, {}, lease=writer, taint_labels=air.TOOL_OUTPUT)
            with mock.patch.object(lock, "_clock", return_value=1000):
                a.read_since(prior - 1, reader="agent:a")
        with self.assertRaisesRegex(RuntimeError, "abort"), a.transaction():
            xa = a.append("fact", writer.author, {}, lease=writer, taint_labels=air.TOOL_OUTPUT)
            a.read_since(xa - 1, reader="agent:a")
            self.assertEqual(lock.agent_taint("agent:a"), air.TOOL_OUTPUT)
            with mock.patch.object(lock, "_clock", return_value=3000):
                self.interrupt_quarantine(lock, b, item, system)
            raise RuntimeError("abort")
        self.assertEqual(lock._bb_stack, [])
        self.assertEqual(lock._deferred, [])
        self.assert_tool_output(lock, b)
        self.assertEqual(lock._discovered["agent:a"], 1000 if pre else 2000)
        if pre:
            self.assertLessEqual(lock._discovered["agent:a"], 1500)

    def test_matching_taint_survives_other_board_abort(self):
        for b_attached in (False, True):
            for pre in (False, True):
                lock = air.TaintAirlock(clock_ms=lambda: 2000)
                with (self.subTest(b_attached=b_attached, pre=pre), bb.Blackboard(airlock=lock) as a,
                      bb.Blackboard(airlock=lock if b_attached else None) as b):
                    self.check_matching_provisional_taint(lock, a, b, pre)

    def test_matching_taint_survives_same_board_abort(self):
        for pre in (False, True):
            lock = air.TaintAirlock(clock_ms=lambda: 2000)
            with self.subTest(pre=pre), bb.Blackboard(airlock=lock) as board:
                self.check_matching_provisional_taint(lock, board, board, pre)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000
        self.lock = air.TaintAirlock(clock_ms=lambda: self.now)
        self.board = self.enterContext(bb.Blackboard(clock_ms=lambda: self.now, airlock=self.lock))
        self.system = self.board.issue_lease("host:security")
        self.writer = self.board.issue_lease("agent:writer")

    def fact(self, labels=0):
        return self.board.append("fact", self.writer.author, {}, lease=self.writer, taint_labels=labels)

    def quarantine(self, item, agent, labels=air.UNTRUSTED_WEB):
        return self.lock.quarantine_tainted_entry(
            self.board, item, labels=labels, system_lease=self.system, agent_contexts={agent: (item,)},
        )

    def test_invalid_write_ids_leave_airlock_and_board_unchanged(self):
        class EntryNumber(int):
            pass

        item = self.fact()
        before = self.lock.snapshot()
        for agent in (None, 42, b"agent:a"):
            with self.subTest(agent=agent):
                with self.assertRaises(TypeError):
                    self.lock.record_context_read(agent, item)
                with self.assertRaises(TypeError):
                    self.lock.ingest_untrusted(agent, air.TOOL_OUTPUT)
                with self.assertRaises(TypeError):
                    self.quarantine(item, agent)
                self.assertEqual(self.lock.snapshot(), before)
                self.assertEqual(self.board.effective_taint(item), 0)
        for bad in (True, False, str(item), float(item), EntryNumber(item)):
            with self.subTest(entry_id=bad, kind=type(bad)):
                with self.assertRaises(TypeError):
                    self.lock.record_context_read("agent:a", bad)
                with self.assertRaises(TypeError):
                    self.lock.ingest_untrusted("agent:a", air.TOOL_OUTPUT, entry_id=bad)
                with self.assertRaises(TypeError):
                    self.lock.quarantine_tainted_entry(
                        self.board, item, labels=air.TOOL_OUTPUT, system_lease=self.system,
                        agent_contexts={"agent:a": (item, bad)},
                    )
                with self.assertRaises(TypeError):
                    self.quarantine(bad, "agent:a")
                self.assertEqual(self.lock.snapshot(), before)
                self.assertEqual(self.board.effective_taint(item), 0)

    def test_rollback_preserves_original_error_with_invalid_internal_ids(self):
        item = self.fact()
        self.lock._contexts["agent:legacy"] = {"invalid"}
        saved = self.lock.snapshot()
        with self.assertRaises(TypeError):
            self.lock.restore(saved)
        failure = sqlite3.OperationalError("retraction failed")
        with mock.patch.object(self.board, "append", side_effect=failure):
            with self.assertRaises(sqlite3.OperationalError) as caught:
                self.quarantine(item, "agent:reader")
        self.assertIs(caught.exception, failure)
        self.assertEqual(self.lock.snapshot(), saved)
        self.assertEqual(self.board.effective_taint(item), 0)
        self.assertFalse(self.lock.is_fenced("agent:reader"))

    def test_snapshot_is_immutable_and_detached(self):
        item = self.fact()
        self.quarantine(item, "agent:a")
        saved = self.lock.snapshot()
        self.assertIsInstance(saved, air.TaintAirlockSnapshot)
        with self.assertRaises(FrozenInstanceError):
            saved.sticky = ()
        self.assertIsInstance(saved.contexts[0][1], frozenset)
        self.assertIsInstance(saved.fenced, frozenset)
        self.lock.record_context_read("agent:a", self.fact())
        self.lock.record_context_read("agent:late", item)
        self.assertEqual(saved, air.TaintAirlockSnapshot(
            contexts=(("agent:a", frozenset({item})),),
            sticky=(("agent:a", air.UNTRUSTED_WEB),),
            discovered=(("agent:a", 1000),),
            quarantined=((item, air.UNTRUSTED_WEB),),
            fenced=frozenset({"agent:a"}),
        ))

    def test_exact_restore_rebuilds_mutable_state(self):
        first = self.fact()
        self.quarantine(first, "agent:a")
        saved = self.lock.snapshot()
        self.now += 1
        second = self.fact()
        self.lock.record_context_read("agent:a", second)
        self.quarantine(second, "agent:b", air.TOOL_OUTPUT)
        self.assertNotEqual(self.lock.snapshot(), saved)
        self.lock.restore(saved)
        self.assertEqual(self.lock.snapshot(), saved)
        self.lock.record_context_read("agent:a", second)
        self.lock.record_context_read("agent:late", first)
        self.assertTrue(self.lock.is_fenced("agent:late"))
        self.assertEqual(self.lock.agent_taint("agent:late"), air.UNTRUSTED_WEB)
        self.lock.restore(saved, preserve_sticky=False)
        self.assertEqual(self.lock.snapshot(), saved)

    def test_preserve_sticky_merges_masks_latest_discovery_and_fences(self):
        empty = self.lock.snapshot()
        first = self.fact()
        self.quarantine(first, "agent:old")
        self.lock.ingest_untrusted("agent:a", air.UNTRUSTED_WEB)
        self.lock.ingest_untrusted("agent:b", air.SECRET_ADJACENT)
        saved = self.lock.snapshot()

        self.lock.restore(empty)
        self.now = 900
        self.lock.ingest_untrusted("agent:b", air.TOOL_OUTPUT)
        self.now = 1100
        self.lock.ingest_untrusted("agent:a", air.UNTRUSTED_REPO)
        later = self.fact()
        self.quarantine(later, "agent:new", air.TOOL_OUTPUT)
        self.lock.restore(saved, preserve_sticky=True)
        merged = self.lock.snapshot()
        self.assertEqual(merged.contexts, saved.contexts)
        self.assertEqual(dict(merged.quarantined), {first: air.UNTRUSTED_WEB, later: air.TOOL_OUTPUT})
        self.assertEqual(merged.fenced, {"agent:old", "agent:new"})
        self.assertEqual(dict(merged.sticky), {
            "agent:old": air.UNTRUSTED_WEB, "agent:new": air.TOOL_OUTPUT,
            "agent:a": air.UNTRUSTED_WEB | air.UNTRUSTED_REPO,
            "agent:b": air.SECRET_ADJACENT | air.TOOL_OUTPUT,
        })
        self.assertEqual(dict(merged.discovered), {
            "agent:old": 1000, "agent:new": 1100, "agent:a": 1100, "agent:b": 1000,
        })
        self.lock.record_context_read("agent:late", later)
        self.assertTrue(self.lock.is_fenced("agent:late"))
        self.assertEqual(self.lock.agent_taint("agent:late"), air.TOOL_OUTPUT)

    def test_preserve_sticky_unions_quarantine_masks_for_same_entry(self):
        item = self.fact()
        self.quarantine(item, "agent:a")
        saved = self.lock.snapshot()
        other = air.TaintAirlockSnapshot((), (), (), ((item, air.TOOL_OUTPUT),), frozenset())
        self.lock.restore(other)
        self.lock.restore(saved, preserve_sticky=True)
        self.lock.record_context_read("agent:late", item)
        self.assertEqual(self.lock.agent_taint("agent:late"), air.UNTRUSTED_WEB | air.TOOL_OUTPUT)

    def test_invalid_snapshot_rejected_without_mutation(self):
        self.lock.ingest_untrusted("agent:a", air.TOOL_OUTPUT, entry_id=1)
        saved = self.lock.snapshot()
        with self.assertRaisesRegex(TypeError, "^expected TaintAirlockSnapshot$"):
            self.lock.restore(object())
        bad_snaps = (
            (TypeError, air.TaintAirlockSnapshot((("agent:x", frozenset({2})),), (), (), None, frozenset())),
            (TypeError, air.TaintAirlockSnapshot((("agent:x", {2}),), (), (), (), frozenset())),
            (TypeError, air.TaintAirlockSnapshot((("agent:x", frozenset({True})),), (), (), (), frozenset())),
            (ValueError, air.TaintAirlockSnapshot((), (("agent:x", 0),), (("agent:x", 1000),), (), frozenset())),
            (ValueError, air.TaintAirlockSnapshot((), (("agent:x", 1),), (), (), frozenset())),
            (ValueError, air.TaintAirlockSnapshot((), (), (), ((1, 0),), frozenset())),
            (TypeError, air.TaintAirlockSnapshot((), (), (), (), frozenset({123}))),
        )
        for preserve in (False, True):
            for err_type, bad in bad_snaps:
                with self.subTest(preserve=preserve, bad=bad):
                    with self.assertRaises(err_type):
                        self.lock.restore(bad, preserve_sticky=preserve)
                    self.assertEqual(self.lock.snapshot(), saved)

    def test_raising_clock_in_ingest_keeps_sticky_and_discovered_consistent(self):
        def boom():
            raise RuntimeError("clock failed")

        lock = air.TaintAirlock(clock_ms=boom)
        with self.assertRaisesRegex(RuntimeError, "clock failed"):
            lock.ingest_untrusted("agent:a", air.TOOL_OUTPUT, entry_id=7)
        snap = lock.snapshot()
        self.assertEqual(snap.contexts, ())
        self.assertEqual(snap.sticky, ())
        self.assertEqual(snap.discovered, ())

    def test_invalid_clock_does_not_log_undo(self):
        before = self.lock.snapshot()
        with self.board.transaction():
            for clock, error in ((mock.Mock(side_effect=RuntimeError), RuntimeError), (lambda: True, ValueError)):
                with mock.patch.object(self.lock, "_clock", clock), self.assertRaises(error):
                    self.lock.ingest_untrusted("agent:a", air.TOOL_OUTPUT, entry_id=7)
                self.assertEqual(self.board._undo, [[]])
                self.assertEqual(self.lock.snapshot(), before)

    def test_restore_retains_stores_and_tracks_later_reads(self):
        self.quarantine(self.fact(), "agent:a")
        saved = self.lock.snapshot()
        names = ("_contexts", "_sticky", "_discovered", "_quarantined", "_fenced")
        stores = {name: getattr(self.lock, name) for name in names}
        for preserve in (False, True):
            with (self.subTest(preserve=preserve), self.assertRaisesRegex(RuntimeError, "abort"),
                  self.board.transaction()):
                self.lock.restore(saved, preserve_sticky=preserve)
                for name, store in stores.items():
                    self.assertIs(getattr(self.lock, name), store)
                self.assertEqual(self.board._undo, [[]])
                item = self.fact(air.TOOL_OUTPUT)
                self.board.read_since(item - 1, reader="agent:a")
                self.assertIn(item, self.lock._contexts["agent:a"])
                self.assertEqual(self.lock.agent_taint("agent:a"), air.UNTRUSTED_WEB | air.TOOL_OUTPUT)
                raise RuntimeError("abort")
            self.assertEqual(self.lock.snapshot(), saved)

    def test_failed_quarantine_rechecks_imports_on_outer_abort(self):
        agent = "agent:imported"
        existing = self.fact()
        before = self.lock.snapshot()
        for attached in (True, False):
            self.board.attach_airlock(self.lock if attached else None)
            for inserted in (False, True):
                with self.subTest(attached=attached, inserted=inserted):
                    with self.assertRaisesRegex(RuntimeError, "abort"), self.board.transaction():
                        item = self.fact() if inserted else existing
                        self.board.record_taint(item, air.TOOL_OUTPUT, lease=self.writer)
                        with (mock.patch.object(self.board, "append", side_effect=KeyboardInterrupt),
                              self.assertRaises(KeyboardInterrupt)):
                            self.quarantine(item, agent)
                        if attached:
                            self.assertEqual(self.lock._contexts[agent], {item})
                            self.assertEqual(self.lock.agent_taint(agent), air.TOOL_OUTPUT)
                        else:
                            self.assertEqual(self.lock.snapshot(), before)
                        self.assertEqual(self.board.agent_taint(agent), air.TOOL_OUTPUT)
                        raise RuntimeError("abort")
                    self.assertEqual(self.lock.snapshot(), before)
                    self.assertEqual(self.board.agent_taint(agent), 0)
                    self.assertFalse(self.board.is_fenced(agent))
                    self.assertEqual(self.board.effective_taint(existing), 0)
                    self.assertEqual(self.board.read_since(existing), [])

    def test_failed_detached_quarantine_does_not_pin_outer_writes(self):
        other = self.enterContext(bb.Blackboard(airlock=air.TaintAirlock()))
        host = other.issue_lease("host:security")
        item = other.append("fact", host.author, {}, lease=host)
        before = self.lock.snapshot()
        with self.assertRaisesRegex(RuntimeError, "abort"), self.board.transaction():
            # Reassert the same provisional mask, fence and row id on a different board.
            self.assertEqual(self.fact(), item)
            self.quarantine(item, "agent:a")
            provisional = self.lock.snapshot()
            frame = self.board._undo[-1][:]
            with (mock.patch.object(other, "append", side_effect=KeyboardInterrupt),
                  self.assertRaises(KeyboardInterrupt)):
                self.lock.quarantine_tainted_entry(
                    other, item, labels=air.UNTRUSTED_WEB, system_lease=host, agent_contexts={"agent:a": (item,)},
                )
            self.assertEqual(self.lock.snapshot(), provisional)
            self.assertEqual(self.board._undo[-1], frame)
            self.assertEqual(self.lock._deferred, [])
            self.assertEqual(self.lock._bb_stack, [self.board])
            self.assertEqual(other.effective_taint(item), 0)
            self.assertFalse(other.is_fenced("agent:a"))
            raise RuntimeError("abort")
        self.assertEqual(self.lock.snapshot(), before)

    def test_failed_commit_removes_imported_contexts_but_keeps_real_reads(self):
        def deny_commit(action, name, *args):
            if action == sqlite3.SQLITE_TRANSACTION and name == "COMMIT":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        for attached in (False, True):
            with self.subTest(attached=attached):
                self.board.attach_airlock(self.lock if attached else None)
                item = self.fact()
                self.lock.record_context_read("agent:prior", item)
                before = self.lock.snapshot()
                self.board.conn.set_authorizer(deny_commit)
                try:
                    with self.assertRaises(sqlite3.DatabaseError) as caught:
                        self.quarantine(item, "agent:imported")
                finally:
                    self.board.conn.set_authorizer(None)
                self.assertEqual(caught.exception.sqlite_errorcode, sqlite3.SQLITE_AUTH)
                self.assertEqual(self.lock.snapshot(), before)
                self.assertEqual(self.board.effective_taint(item), 0)
                self.assertEqual(self.board.read_since(item), [])
                for agent in ("agent:prior", "agent:imported"):
                    self.assertFalse(self.board.is_fenced(agent))
                    self.assertEqual(self.board.agent_taint(agent), 0)

    def test_concurrent_snapshot_restore_read_and_quarantine(self):
        items = [self.fact() for _ in range(32)]
        observer = "agent:observer"
        self.board.read_since(reader=observer)
        source = self.fact(air.TOOL_OUTPUT)
        baseline = self.lock.snapshot()
        barrier = threading.Barrier(4, timeout=10)
        failures = SimpleQueue()

        def observe(_):
            state = self.lock.snapshot()
            masks = dict(state.sticky)
            self.assertEqual(masks.keys(), dict(state.discovered).keys())
            self.assertLessEqual(state.fenced, masks.keys())
            self.assertNotIn(self.system.author, state.fenced)
            self.assertNotIn(self.system.author, masks)

        def restore(_):
            self.lock.restore(baseline, preserve_sticky=True)

        def read(item):
            self.lock.record_context_read(f"agent:reader{item}", source, blackboard=self.board)

        def quarantine(item):
            event = self.quarantine(item, f"agent:worker{item}")
            self.assertEqual(event.fenced_agents, (observer, f"agent:worker{item}"))

        def run(operation):
            try:
                for item in items:
                    barrier.wait()
                    operation(item)
            except BaseException as exc:
                failures.put(exc)

        threads = [threading.Thread(target=run, args=(op,), daemon=True) for op in (observe, restore, read, quarantine)]
        deadline = time.monotonic() + 30.0
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        if not failures.empty():
            raise failures.get()
        self.assertFalse([t.name for t in threads if t.is_alive()], "airlock concurrency deadlock")

        final = self.lock.snapshot()
        self.assertEqual(final.fenced, {observer} | {f"agent:worker{i}" for i in items})
        expected = {f"agent:reader{i}": air.TOOL_OUTPUT for i in items}
        expected.update({f"agent:worker{i}": air.UNTRUSTED_WEB for i in items})
        expected[observer] = air.UNTRUSTED_WEB
        self.assertEqual(dict(final.sticky), expected)
        self.assertEqual(dict(final.discovered), dict.fromkeys(expected, self.now))
        self.assertEqual([e["body"]["retracts"] for e in self.board.read_since(source)], items)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
