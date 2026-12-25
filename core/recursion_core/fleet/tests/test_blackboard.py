"""Leases, provenance, append-only storage, claim arbitration and MCP dispatch."""

import dataclasses
import hashlib
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core.fleet import blackboard as bb
from recursion_core.fleet import taint_airlock as air
from recursion_core.routes import acp_adapter as acp

class StorageTests(unittest.TestCase):
    def test_affected_wal_refused_before_connect(self):
        original = sqlite3.sqlite_version
        with mock.patch.object(sqlite3, "sqlite_version", "3.52.0"):
            with mock.patch.object(sqlite3, "connect") as connect:
                with self.assertRaises(bb.BlackboardError) as caught:
                    bb.Blackboard()
                self.assertEqual(caught.exception.code, bb.E_BB_SQLITE_WAL_AFFECTED)
                connect.assert_not_called()
        self.assertEqual(sqlite3.sqlite_version, original)
        with bb.Blackboard() as board:
            self.assertEqual(board.read_since(), [])

    def test_strict_tables_and_wal_persist_canonical_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "board.db"
            with bb.Blackboard(path, clock_ms=lambda: 12) as board:
                sql = board.conn.execute
                self.assertEqual(sql("PRAGMA journal_mode").fetchone(), ("wal",))
                self.assertEqual(sql("PRAGMA foreign_keys").fetchone(), (1,))
                tables = {row[1]: row[-1] for row in sql("PRAGMA table_list") if row[1].startswith("bb_")}
                self.assertEqual(tables, dict(bb_entry=1, bb_edge=1, bb_taint=1, bb_claim=1))
                lease = board.issue_lease("agent:a")
                item = board.append("fact", "agent:a", {"z": 2, "a": 1}, lease=lease)
                raw, digest = sql("SELECT body_jcs,body_sha256 FROM bb_entry").fetchone()
                self.assertEqual(raw, b'{"a":1,"z":2}')
                self.assertEqual(digest, hashlib.sha256(raw).digest())
            with bb.Blackboard(path) as board:
                self.assertEqual(board.read_since(), [dict(entry_id=item, type="fact", author="agent:a",
                                                           body={"a": 1, "z": 2}, created_ms=12, taint_labels=0)])

class BoardTests(unittest.TestCase):
    def setUp(self):
        self.now = 10_000
        self.board = self.enterContext(bb.Blackboard(clock_ms=lambda: self.now))
        self.a = self.board.issue_lease("agent:a")
        self.b = self.board.issue_lease("agent:b")

    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(bb.BlackboardError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def fact(self, lease, *parents, labels=0):
        return self.board.append("fact", lease.author, {"item": 1}, lease=lease,
                                 parent_ids=parents, taint_labels=labels)

    def test_taint_laundering_propagates(self):
        board = self.board
        e1 = self.fact(self.a, labels=air.UNTRUSTED_WEB)
        source, = board.read_since()
        self.assertEqual((source["author"], source["entry_id"]), ("agent:a", e1))
        e2 = board.append("result", "agent:b", source["body"], parent_ids=(e1,), taint_labels=0, lease=self.b)
        self.assertEqual(board.effective_taint(e2), air.UNTRUSTED_WEB)
        recorded = board.conn.execute("SELECT labels FROM bb_taint WHERE entry_id=?", (e2,)).fetchall()
        self.assertEqual(recorded, [(air.UNTRUSTED_WEB,)])
        lock = air.TaintAirlock()
        with self.assertRaises(air.TaintAirlockError) as caught:
            lock.check_egress("agent:b", channel="tool", target_ref="export", lineage_ids=(e2,), blackboard=board)
        self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)
        self.assertEqual(lock.agent_taint("agent:b"), air.UNTRUSTED_WEB)
        with self.assertRaisesRegex(air.TaintAirlockError, air.E_AIRLOCK_TAINTED_EGRESS):
            lock.check_egress("agent:b", channel="route", target_ref="other")

    def test_reader_taint_survives_parentless_append_and_lease_reissue(self):
        board = self.board
        x = self.fact(self.a, labels=air.UNTRUSTED_WEB)
        self.fact(self.a, labels=air.TOOL_OUTPUT)
        source, = board.read_since(limit=1, reader=self.b.author)
        self.assertEqual(board.agent_taint(self.b.author), air.UNTRUSTED_WEB)
        board.read_since(since_id=x, reader=self.b.author)
        mask = air.TOOL_OUTPUT | air.UNTRUSTED_WEB
        self.assertEqual(board.agent_taint(self.b.author), mask)
        board.revoke_lease(self.b)
        lease = board.issue_lease(self.b.author)
        y = board.append("fact", lease.author, source["body"], lease=lease, parent_ids=(), taint_labels=0)
        self.assertEqual(board.effective_taint(y), mask)
        self.assertEqual(board.conn.execute("SELECT labels FROM bb_taint WHERE entry_id=?", (y,)).fetchall(), [(mask,)])
        lock = air.TaintAirlock()
        with self.assertRaisesRegex(air.TaintAirlockError, air.E_AIRLOCK_TAINTED_EGRESS):
            lock.check_egress("agent:c", channel="tool", target_ref="sink", blackboard=board, lineage_ids=(y,))

    def test_board_reader_fenced_on_late_quarantine(self):
        x = self.fact(self.a)
        self.board.read_since(reader=self.b.author)
        system = self.board.issue_lease("host:security")
        event = air.TaintAirlock().quarantine_tainted_entry(self.board, x, labels=1, system_lease=system)
        self.assertEqual(event.fenced_agents, (self.b.author,))
        self.refused(bb.E_BB_FENCED, self.fact, self.b)
        self.refused(bb.E_BB_FENCED, self.board.claim, "x", self.b.author, 1, lease=self.b)
        self.board.fence_agents([system.author])
        self.refused(bb.E_BB_FENCED, self.board.append, "retraction", system.author, {}, lease=system)

    def test_multi_parent_join_with_shared_ancestor(self):
        root = self.fact(self.a)
        web = self.fact(self.a, root, labels=air.UNTRUSTED_WEB)
        repo = self.fact(self.b, root, labels=air.UNTRUSTED_REPO)
        joined = self.fact(self.b, web, repo)
        self.assertEqual(self.board.effective_taint(joined), air.UNTRUSTED_WEB | air.UNTRUSTED_REPO)
        self.assertEqual(self.board.ancestors(joined), [root, web, repo])
        self.assertEqual(self.board.descendants(root), [web, repo, joined])
        self.assertEqual(self.board.effective_taint(root), 0)
        self.assertEqual(self.board.read_since(repo)[0]["taint_labels"], 3)

    def test_retroactive_discovery_reaches_old_and_new_descendants(self):
        root = self.fact(self.a)
        child = self.fact(self.b, root)
        grandchild = self.fact(self.b, child, labels=air.TOOL_OUTPUT)
        lock = air.TaintAirlock()
        lock.record_context_read("agent:b", child, blackboard=self.board)
        self.assertEqual(lock.agent_taint("agent:b"), 0)
        self.board.record_taint(root, air.UNTRUSTED_WEB, lease=self.a)
        self.assertEqual(self.board.effective_taint(child), air.UNTRUSTED_WEB)
        self.assertEqual(self.board.effective_taint(grandchild), air.TOOL_OUTPUT | air.UNTRUSTED_WEB)
        later = self.fact(self.b, child)
        self.assertEqual(self.board.effective_taint(later), air.UNTRUSTED_WEB)
        with self.assertRaisesRegex(air.TaintAirlockError, air.E_AIRLOCK_TAINTED_EGRESS):
            lock.check_egress("agent:b", channel="tool", target_ref="send", blackboard=self.board)

    def test_write_without_lease(self):
        def denied(lease):
            self.refused(bb.E_BB_LEASE, self.board.append, "plan", "agent:a", {}, lease=lease)
            self.assertEqual(self.board.read_since(), [])

        denied(None)
        denied(self.b)
        denied(dataclasses.replace(self.a, expires_at_ms=self.a.expires_at_ms + 1))
        self.board.revoke_lease(self.a)
        denied(self.a)
        expired = self.board.issue_lease("agent:a", ttl_ms=5)
        self.now += 6
        denied(expired)
        stale = self.board.issue_lease("agent:a")
        self.assertEqual(self.board.advance_epoch(), stale.epoch + 1)
        denied(stale)
        self.assertEqual(self.fact(self.board.issue_lease("agent:a")), 1)

    def test_all_six_triggers_preserve_rows_and_translate_errors(self):
        root = self.fact(self.a, labels=1)
        self.fact(self.b, root)
        sql = self.board.conn.execute
        self.assertEqual(sql("SELECT count(*) FROM sqlite_master WHERE type='trigger'").fetchone(), (6,))
        for table, column in (("bb_entry", "author"), ("bb_edge", "parent_id"), ("bb_taint", "labels")):
            before = sql(f"SELECT * FROM {table}").fetchall()
            self.assertTrue(before)
            for stmt in (f"UPDATE {table} SET {column}={column}", f"DELETE FROM {table}"):
                with self.subTest(stmt=stmt):
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "E_BB_APPEND_ONLY"):
                        sql(stmt)
                    with self.assertRaises(bb.BlackboardError) as caught, self.board.transaction():
                        sql(stmt)
                    self.assertEqual(caught.exception.code, bb.E_BB_APPEND_ONLY)
                    self.assertIsInstance(caught.exception.__cause__, sqlite3.IntegrityError)
                    self.assertEqual(sql(f"SELECT * FROM {table}").fetchall(), before)

    def test_integrity_errors_roll_back_partial_appends(self):
        parent = self.fact(self.a)
        for ids in ((parent, parent), (parent, 999), (parent + 1,)):
            self.refused(bb.E_BB_SCHEMA, self.fact, self.b, *ids)
            self.assertEqual(self.board.read_since(parent), [])
            self.assertEqual(self.board.descendants(parent), [])
        self.refused(bb.E_BB_SCHEMA, self.board.append, "invalid", "agent:a", {}, lease=self.a)
        self.refused(bb.E_BB_SCHEMA, self.board.append, "plan", "agent:a", {"x": "a" * 262144}, lease=self.a)
        self.refused(bb.E_BB_SCHEMA, self.board.effective_taint, 1000)
        self.assertEqual(len(self.board.read_since()), 1)

    def test_two_connections_race_for_one_claim(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        boards = [self.enterContext(bb.Blackboard(root / "shared.db", clock_ms=lambda: self.now)) for _ in range(2)]
        ready = threading.Barrier(2, timeout=10)

        def compete(index):
            ready.wait()
            try:
                board = boards[index]
                agent = f"agent:{index}"
                return board.claim("file", agent, 20, lease=board.issue_lease(agent))
            except bb.BlackboardError as exc:
                return exc.code

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(compete, (0, 1)))
        self.assertCountEqual(results, [1, bb.E_BB_CLAIM_CONFLICT])
        winner = results.index(1)
        row, = boards[0].read_since()
        self.assertEqual(row["type"], "claim_audit")
        self.assertEqual(row["body"], dict(operation="claim", path_sha256=hashlib.sha256(b"file").hexdigest(),
                                           holder=f"agent:{winner}", claim_epoch=1))
        self.now += 21
        successor = f"agent:{1-winner}"
        current = boards[1].claim("file", successor, 20, lease=boards[1].issue_lease(successor))
        self.assertEqual(current, 2)
        old = boards[0].issue_lease(f"agent:{winner}")
        for epoch in (results[winner], current):
            self.refused(bb.E_BB_CLAIM_CONFLICT, boards[0].release_claim, "file", old.author, epoch, lease=old)
        self.assertEqual(boards[0].release_claim("file", successor, current, lease=boards[0].issue_lease(successor)), 3)
        audits = [entry["body"] for entry in boards[1].read_since()]
        self.assertEqual([audit["operation"] for audit in audits], ["claim", "claim", "release"])
        self.assertEqual([audit["claim_epoch"] for audit in audits], [1, 2, 3])

    def test_claim_and_audit_commit_atomically(self):
        board = self.board
        with self.assertRaisesRegex(RuntimeError, "rollback"), board.transaction():
            board.claim("one", "agent:a", 100, lease=self.a)
            self.assertEqual(board.read_since()[0]["type"], "claim_audit")
            raise RuntimeError("rollback")
        self.assertEqual(board.read_since(), [])
        self.assertEqual(board.conn.execute("SELECT * FROM bb_claim").fetchall(), [])
        with mock.patch.object(board, "_audit", side_effect=RuntimeError("audit unavailable")):
            with self.assertRaisesRegex(RuntimeError, "audit unavailable"):
                board.claim("one", "agent:a", 100, lease=self.a)
        self.assertEqual(board.claim("one", "agent:b", 100, lease=self.b), 1)

    def test_claim_revocation_is_scoped_and_audited(self):
        board = self.board
        for path, lease in (("one", self.a), ("two", self.a), ("three", self.b)):
            board.claim(path, lease.author, 50, lease=lease)
        self.assertEqual(board.revoke_claims_for_holders([self.a.author]), 2)
        self.assertEqual(board.revoke_claims_for_holders([self.a.author]), 0)
        self.assertEqual([e["body"]["operation"] for e in board.read_since(3)], ["revoke", "revoke"])
        self.refused(bb.E_BB_CLAIM_CONFLICT, board.claim, "three", self.a.author, 50, lease=self.a)
        self.assertEqual(board.claim("one", self.b.author, 50, lease=self.b), 3)

    def test_scalemas_allows_only_first_four_ranked_agents(self):
        board = self.board
        self.assertEqual(bb.SCALEMAS_TOP_K, 4)
        leases = [self.a, self.b, *(board.issue_lease("agent:" + name) for name in "fedc")]
        fifth = leases[4]
        self.refused(bb.E_BB_READONLY_AGENT, board.claim, "fifth", fifth.author, 50, lease=fifth)
        self.assertEqual(board.claim("first", self.a.author, 50, lease=self.a), 1)
        ranking = [lease.author for lease in reversed(leases)]
        self.refused(bb.E_BB_LEASE, board.set_scalemas_ranking, ranking, host_lease=self.a)
        host = board.issue_lease("host:rank")
        board.set_scalemas_ranking(ranking, host_lease=host)
        ranking.clear()
        for lease in leases[2:]:
            self.assertEqual(board.claim(lease.author, lease.author, 50, lease=lease), 1)
        for lease in leases[:2]:
            self.refused(bb.E_BB_READONLY_AGENT, board.claim, "denied", lease.author, 50, lease=lease)
        self.assertEqual(board.claim("admin", host.author, 50, lease=host), 1)
        board.revoke_lease(host)
        self.refused(bb.E_BB_LEASE, board.set_scalemas_ranking, [], host_lease=host)
        board.set_scalemas_ranking([self.b.author], host_lease=board.issue_lease("human:owner"))
        self.assertEqual(board.claim("human-ranked", self.b.author, 50, lease=self.b), 1)

    def test_scalemas_fencing_frees_a_top_four_slot_immediately(self):
        board = self.board
        board.issue_lease("agent:c")
        board.issue_lease("agent:d")
        fifth = board.issue_lease("agent:e")
        epoch = board.claim("held", self.a.author, 50, lease=self.a)
        self.refused(bb.E_BB_READONLY_AGENT, board.claim, "next", fifth.author, 50, lease=fifth)
        board.fence_agents([self.a.author])
        self.assertEqual(board.claim("next", fifth.author, 50, lease=fifth), 1)
        self.refused(bb.E_BB_FENCED, board.claim, "other", self.a.author, 50, lease=self.a)
        self.refused(bb.E_BB_FENCED, board.release_claim, "held", self.a.author, epoch, lease=self.a)
        self.refused(bb.E_BB_FENCED, self.fact, self.a)

    def test_scalemas_counts_distinct_live_current_epoch_authors_only(self):
        board = self.board
        for _ in range(4):
            board.issue_lease("agent:a")
        short = board.issue_lease("agent:z", ttl_ms=10)
        board.issue_lease("agent:y")
        last = board.issue_lease("agent:x")
        self.now = short.expires_at_ms
        self.refused(bb.E_BB_READONLY_AGENT, board.claim, "last", last.author, 1, lease=last)
        self.now += 1
        epoch = board.claim("last", last.author, 1, lease=last)
        self.assertEqual(epoch, 1)
        board.advance_epoch()
        fresh = board.issue_lease("agent:new")
        self.assertEqual(board.claim("other", fresh.author, 1, lease=fresh), 1)
        self.refused(bb.E_BB_LEASE, board.release_claim, "last", last.author, epoch, lease=last)

    def dispatch(self, name, args, *, session="s", headers=None, stateless=False, lease=...):
        fields = {"Mcp-Method": "tools/call", "Mcp-Name": name, "Mcp-Protocol-Version": "2026-07-28",
                  "Mcp-Session-Id": session}
        body = dict(method="tools/call", params=dict(name=name, arguments=args), stateless=stateless)
        return self.board.handle_mcp_tool(fields | (headers or {}), body, session_id=session,
                                          lease=self.a if lease is ... else lease)

    def test_claim_and_release_require_matching_leases_direct_and_mcp(self):
        board = self.board
        release = dict(path_key="work", holder=self.a.author)
        claim = dict(release, lease_ms=120)
        self.refused(bb.E_BB_LEASE, board.claim, **claim)
        release["claim_epoch"] = board.claim(lease=self.a, **claim)
        self.assertEqual(release["claim_epoch"], 1)
        self.refused(bb.E_BB_LEASE, board.release_claim, **release)
        revoked = board.issue_lease(self.a.author)
        board.revoke_lease(revoked)
        expired = board.issue_lease(self.a.author, ttl_ms=1)
        self.now += 2
        for lease in (None, self.b, expired, revoked, dataclasses.replace(self.a, lease_id="wrong")):
            for name, fn, args in (("bb.claim", board.claim, claim), ("bb.release", board.release_claim, release)):
                self.refused(bb.E_BB_LEASE, fn, lease=lease, **args)
                self.refused(bb.E_BB_LEASE, self.dispatch, name, args, lease=lease)
                self.assertFalse(board.conn.in_transaction)
        self.assertEqual(len(board.read_since()), 1)
        self.assertEqual(self.dispatch("bb.release", release), 2)

    def test_delayed_release_cannot_clear_same_lease_reacquisition(self):
        board, holder = self.board, self.a.author
        args = dict(path_key="work", holder=holder)
        first = board.claim("work", holder, 20, lease=self.a)
        self.now += 21
        current = board.claim("work", holder, 20, lease=self.a)
        self.assertEqual((first, current), (1, 2))
        self.refused(bb.E_BB_CLAIM_CONFLICT, board.release_claim, "work", holder, first, lease=self.a)
        self.refused(bb.E_BB_CLAIM_CONFLICT, self.dispatch, "bb.release", dict(args, claim_epoch=first))
        self.refused(bb.E_BB_SCHEMA, self.dispatch, "bb.release", args)
        for invalid in (0, -1, True, None, 2.0, "2"):
            self.refused(bb.E_BB_SCHEMA, board.release_claim, "work", holder, invalid, lease=self.a)
            self.refused(bb.E_BB_SCHEMA, self.dispatch, "bb.release", dict(args, claim_epoch=invalid))
        self.refused(bb.E_BB_CLAIM_CONFLICT, board.claim, "work", self.b.author, 20, lease=self.b)
        self.assertEqual(board.conn.execute("SELECT holder, claim_epoch FROM bb_claim").fetchone(), (holder, current))
        self.assertEqual([e["body"]["operation"] for e in board.read_since()], ["claim", "claim"])
        self.assertEqual(board.release_claim("work", holder, current, lease=self.a), 3)
        self.assertEqual(board.claim("work", self.b.author, 20, lease=self.b), 4)

    def test_mcp_read_since_requires_a_live_current_lease(self):
        item = self.fact(self.a, labels=air.UNTRUSTED_WEB)
        self.board.revoke_lease(self.b)
        expired = self.board.issue_lease("agent:g", ttl_ms=1)
        self.now += 2
        for lease in (None, self.b, expired):
            with self.subTest(lease=lease):
                self.refused(bb.E_BB_LEASE, self.dispatch, "bb.read_since", {}, lease=lease)
        self.board.advance_epoch()
        self.refused(bb.E_BB_LEASE, self.dispatch, "bb.read_since", {}, lease=self.a)
        self.assertEqual(self.board.readers_of(item), ())

    def test_mcp_read_since_refuses_fenced_reader(self):
        item = self.fact(self.a, labels=air.UNTRUSTED_WEB)
        self.board.fence_agents([self.b.author])
        self.refused(bb.E_BB_FENCED, self.dispatch, "bb.read_since", {}, lease=self.b)
        self.assertEqual(self.board.readers_of(item), ())

    def test_mcp_read_since_propagates_taint_through_parentless_copy(self):
        board = self.board
        item = self.fact(self.a, labels=air.UNTRUSTED_WEB)
        g = board.issue_lease("agent:g")
        h = board.issue_lease("agent:h")
        source, = self.dispatch("bb.read_since", {}, lease=g)
        self.assertEqual((source["entry_id"], source["taint_labels"]), (item, air.UNTRUSTED_WEB))
        self.assertEqual(board.readers_of(item), (g.author,))
        self.assertEqual(board.agent_taint(g.author), air.UNTRUSTED_WEB)
        args = dict(entry_type="result", author=g.author, body=source["body"])
        copy = self.dispatch("bb.append", args, lease=g)
        self.assertEqual(board.ancestors(copy), [])
        self.assertEqual(board.effective_taint(copy), air.UNTRUSTED_WEB)
        received, = self.dispatch("bb.read_since", {"since_id": item}, lease=h)
        self.assertEqual(received["entry_id"], copy)
        with self.assertRaises(air.TaintAirlockError) as caught:
            air.TaintAirlock().check_egress(h.author, channel="tool", target_ref="sink", blackboard=board)
        self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)

    def test_mcp_read_since_rejects_injected_reader(self):
        item = self.fact(self.b, labels=air.TOOL_OUTPUT)
        for reader in (None, self.a.author, self.b.author):
            self.refused(bb.E_BB_SCHEMA, self.dispatch, "bb.read_since", {"reader": reader}, lease=self.a)
        self.assertEqual(self.board.readers_of(item), ())
        self.assertEqual(self.board.agent_taint(self.a.author), 0)

    def test_mcp_cannot_inject_selection_or_reader_identity(self):
        args = dict(path_key="work", holder=self.a.author, lease_ms=10)
        for override in (dict(active_agents=1), dict(selected_agents=[self.a.author])):
            self.refused(bb.E_BB_SCHEMA, self.dispatch, "bb.claim", args | override)
            with self.assertRaises(TypeError):
                self.board.claim(lease=self.a, **args, **override)
        self.assertEqual(self.board.read_since(), [])
        self.fact(self.b, labels=air.TOOL_OUTPUT)
        self.refused(bb.E_BB_SCHEMA, self.dispatch, "bb.read_since", {"reader": self.b.author}, lease=self.a)
        self.dispatch("bb.read_since", {}, lease=self.a)
        copy = self.dispatch("bb.append", dict(entry_type="result", author=self.a.author, body={"item": 1}))
        self.assertEqual(self.board.effective_taint(copy), air.TOOL_OUTPUT)
        self.assertFalse(hasattr(bb, "E_BB_MCP_HEADER"))
        self.assertFalse(hasattr(bb, "E_BB_MCP_STATELESS"))

    def test_mcp_bound_dispatch_all_five_tools(self):
        item = self.dispatch("bb.append", dict(entry_type="plan", author="agent:a", body={"n": 1}, taint_labels=2))
        row, = self.dispatch("bb.read_since", {"since_id": 0}, lease=self.a)
        self.assertEqual((row["entry_id"], row["body"]), (item, {"n": 1}))
        self.assertEqual(self.dispatch("bb.taint_query", {"entry_id": item}), 2)
        claim = dict(path_key="work", holder="agent:a")
        epoch = self.dispatch("bb.claim", dict(claim, lease_ms=120))
        self.assertEqual(epoch, 1)
        self.assertEqual(self.dispatch("bb.release", dict(claim, claim_epoch=epoch)), 2)
        self.refused(bb.E_BB_SCHEMA, self.dispatch, "bb.unknown", {})
        self.refused(bb.E_BB_LEASE, self.dispatch, "bb.claim", dict(claim, holder="agent:b", lease_ms=20))

    def test_mcp_refusal_before_claim_mutation(self):
        mismatch = (acp.E_ACP_HEADER_MISMATCH, -32020, "header_mismatch")
        unbound = (acp.E_ACP_STATELESS_CAUSAL, -32600, "stateless_refused")
        for options, (code, number, reason) in ((dict(headers={"Mcp-Method": "tools/list"}), mismatch),
                                                (dict(headers={"Mcp-Name": "bb.append"}), mismatch),
                                                (dict(session=None), unbound), (dict(stateless=True), unbound)):
            with self.subTest(options=options):
                with self.assertRaises(acp.AcpError) as caught:
                    self.dispatch("bb.claim", dict(path_key="work", holder="agent:a", lease_ms=10), **options)
                err = caught.exception
                self.assertEqual((err.code, err.http_status), (code, 400))
                self.assertEqual(err.rpc_error, {"code": number, "data": {"reason": reason}})
        self.assertEqual(self.board.read_since(), [])
        self.assertEqual(self.board.conn.execute("SELECT * FROM bb_claim").fetchall(), [])

from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
