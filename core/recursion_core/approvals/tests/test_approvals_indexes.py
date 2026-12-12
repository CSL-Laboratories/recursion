"""D46: the approvals lane's two indexes, the one digest query, and a store that keeps no index.

Run by itself: python3 core/recursion_core/approvals/tests/test_approvals_indexes.py
"""

from __future__ import annotations

import hashlib
import json
import random
import unittest
from types import SimpleNamespace

from recursion_core.approvals import store as rows
from recursion_core.approvals.effects import text_of
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.events.db import FakeStore

NAMES = {name for name, _sql in rows.INDEXES}
NOW_MS = 1_789_000_000_000


class Clock:
    def __init__(self, now: float = NOW_MS / 1000) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def _old_vetoed(tx, digest: str) -> bool:
    """``vetoed`` as it reads at d345666d: the oracle of the differential test."""
    found = tx.execute("SELECT record FROM approvals_records WHERE source = 'plugin_effect' "
                       "AND state IN ('vetoed', 'denied') AND record LIKE ?", ('%"digest":"' + digest + '"%',))
    for (text,) in found:
        try:
            held = json.loads(text)
        except (ValueError, TypeError):
            continue
        if type(held) is dict and held.get("digest") == digest:
            return True
    return False


def _stores(test: unittest.TestCase):
    """Two stores for the same rows: one with the indexes (``declare``), one with the tables only."""
    indexed, bare = FakeStore(), FakeStore()
    for store in (indexed, bare):
        test.addCleanup(store.close)
    test.assertIs(True, rows.declare(indexed))
    bare.register_tables(rows.LANE, rows.VERSION, rows.DDL)
    return indexed, bare


def _fill(stores, count: int, seed: int = 7) -> list:
    digests = [hashlib.sha256(b'%d' % n).hexdigest() for n in range(count // 4)]
    for store in stores:
        draw = random.Random(seed)
        with store.transaction() as tx:
            for n in range(count):
                digest = draw.choice(digests)
                state = draw.choice(('pending', 'approved', 'vetoed', 'denied', 'consumed', 'expired'))
                source = draw.choice(('plugin_effect', 'engine_tool'))
                text = text_of({'approval_id': f'apr-{n:06d}', 'digest': digest, 'state': state}) if n % 97 else '{bad'
                tx.execute('INSERT INTO approvals_records VALUES (?, ?, ?, ?, ?, ?, ?)',
                           (f'apr-{n:06d}', state, NOW_MS + draw.randrange(10_000_000), 'run:r1', source, n % 2, text))
    asked = digests + [d.upper() for d in digests[:20]] + [d[:-1] + ('0' if d[-1] != '0' else '1') for d in digests[:20]]
    random.Random(seed + 1).shuffle(asked)
    return asked


def _plan(store, sql: str, params=()) -> str:
    return ' | '.join(row[3] for row in store._read('EXPLAIN QUERY PLAN ' + sql, params))


class DeclaredAndUsed(unittest.TestCase):
    def test_declare_makes_both_indexes_and_leaves_the_lane_row_as_register_tables_wrote_it(self) -> None:
        store = FakeStore()
        self.addCleanup(store.close)
        self.assertIs(True, rows.declare(store))
        made = dict(store._read("SELECT name, sql FROM sqlite_master WHERE type = 'index' "
                                "AND name LIKE 'approvals!_!_ix!_%' ESCAPE '!'"))
        self.assertEqual(dict(rows.INDEXES), made)
        self.assertEqual([(1,)], store._read("SELECT version FROM lane_tables WHERE lane = 'approvals'"))

    def test_the_queue_declares_them_when_it_attaches(self) -> None:
        store = FakeStore()
        self.addCleanup(store.close)
        ApprovalQueue(clock=Clock()).attach(store)
        self.assertEqual(NAMES, {name for (name,) in store._read("SELECT name FROM sqlite_master WHERE type = 'index'")
                                 if name in NAMES})

    def test_a_store_without_register_indexes_declares_its_tables_and_answers_false(self) -> None:
        seen = []
        stand_in = SimpleNamespace(register_tables=lambda *declared: seen.append(declared))
        self.assertIs(False, rows.declare(stand_in))
        self.assertEqual([(rows.LANE, rows.VERSION, rows.DDL)], seen)

    def test_each_query_plan_uses_its_index_and_no_temporary_tree(self) -> None:
        indexed, _bare = _stores(self)
        digest = hashlib.sha256(b'x').hexdigest()
        self.assertIn('SEARCH approvals_records USING INDEX approvals__ix_veto_digest (<expr>=?)',
                      _plan(indexed, rows._VETOED, (digest,)))
        for sql, params in (("SELECT MIN(expires_ms) FROM approvals_records WHERE state = 'pending'", ()),
                            ("SELECT approval_id FROM approvals_records WHERE state = 'pending' AND expires_ms <= ? "
                             "ORDER BY expires_ms, approval_id", (5,)),
                            ("SELECT approval_id FROM approvals_records WHERE state = 'pending' "
                             "ORDER BY expires_ms, approval_id", ()),
                            ("SELECT approval_id FROM approvals_records WHERE state = 'pending' AND shown = 0 "
                             "ORDER BY expires_ms, approval_id", ())):
            with self.subTest(sql=sql):
                plan = _plan(indexed, sql, params)
                self.assertRegex(plan, r'USING (COVERING )?INDEX approvals__ix_pending_deadline')
                self.assertNotIn('TEMP B-TREE', plan)


class SameAnswers(unittest.TestCase):
    def test_vetoed_answers_as_the_old_like_query_did_with_and_without_the_index(self) -> None:
        indexed, bare = _stores(self)
        asked = _fill((indexed, bare), 4000)
        with indexed.transaction() as tx:
            got = [(rows.vetoed(tx, digest), _old_vetoed(tx, digest)) for digest in asked]
        with bare.transaction() as tx:
            plain = [rows.vetoed(tx, digest) for digest in asked]
        self.assertEqual([old for _new, old in got], [new for new, _old in got])
        self.assertEqual([new for new, _old in got], plain)
        self.assertTrue(any(plain) and not all(plain))

    def test_the_deadline_queries_answer_the_same_with_and_without_the_index(self) -> None:
        indexed, bare = _stores(self)
        _fill((indexed, bare), 2000)
        now = NOW_MS + 5_000_000
        with indexed.transaction() as tx:
            got = (rows.pending(tx), rows.due(tx, now), rows.next_deadline(tx), rows.unshown(tx))
        with bare.transaction() as tx:
            self.assertEqual((rows.pending(tx), rows.due(tx, now), rows.next_deadline(tx), rows.unshown(tx)), got)

    def test_a_digest_that_is_not_text_is_refused_as_before(self) -> None:
        indexed, _bare = _stores(self)
        with indexed.transaction() as tx:
            for wrong in (1, 1.0, True, None, b'ab' * 32):
                with self.subTest(wrong=wrong):
                    with self.assertRaises(TypeError):
                        rows.vetoed(tx, wrong)


if __name__ == '__main__':
    unittest.main()
