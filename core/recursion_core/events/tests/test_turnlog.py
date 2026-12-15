"""events/turnlog.py: side-blobs, write ratio, constant-read resume, durability classes, retries, concurrency."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import sysconfig
import threading
import unittest
from unittest import mock

from recursion_core.events import db as D
from recursion_core.events import turn_codec as C
from recursion_core.events import turnlog as T
from recursion_core.events.tests import turnlog_support as S

BOUND_S = 120.0          # only ends a wait that would otherwise never end; it never decides a pass
TOOL_OUTPUT = S.big_text(48 * 1024, 'tool-output')
FREE_THREADED = bool(sysconfig.get_config_var('Py_GIL_DISABLED'))


def ratio_workload(log, baseline_path: str, turns: int = 256) -> tuple:
    """The same ``turns`` turns (one repeated 48 KiB tool output each) kept two ways: in the turn log, and as one
    row per event in a plain table. Returns (baseline bytes, turn log bytes), both files checkpointed."""
    batch = []
    for index in range(turns):
        batch.append(S.turn(f'turn-w{index}', tool='grep', output=TOOL_OUTPUT, note=f'turn {index}'))
        if len(batch) == 32:
            log.append_turns(batch)
            batch = []
    if batch:
        log.append_turns(batch)
    log.close()
    base = T._open_conn(baseline_path)
    try:
        base.execute('PRAGMA journal_mode=WAL')
        base.execute('CREATE TABLE events (id INTEGER PRIMARY KEY, event TEXT NOT NULL)')
        base.execute('BEGIN IMMEDIATE')
        for index in range(turns):
            event = {'turn_id': f'turn-w{index}', 'kind': 'turn',
                     'payload': {'tool': 'grep', 'output': TOOL_OUTPUT, 'note': f'turn {index}'}}
            base.execute('INSERT INTO events (event) VALUES (?)', (json.dumps(event, sort_keys=True),))
        base.execute('COMMIT')
        base.execute('PRAGMA wal_checkpoint(TRUNCATE)')
    finally:
        base.close()
    sizes = []
    for path in (baseline_path, log.path):
        sizes.append(sum(os.path.getsize(path + suffix) for suffix in ('', '-wal') if os.path.exists(path + suffix)))
    return sizes[0], sizes[1]


class TurnLogLockGuardTests(unittest.TestCase):
    def test_take_lock_refuses_when_no_platform_lock_module(self) -> None:
        from unittest import mock
        with mock.patch.object(T, 'fcntl', None), mock.patch.object(T, 'msvcrt', None):
            with self.assertRaises(T.TurnLogRefusal) as caught:
                T._take_lock('unused.lock')
        self.assertEqual(caught.exception.reason, 'file_lock_unsupported')


@unittest.skipIf(T.fcntl is None and T.msvcrt is None, 'needs POSIX fcntl or Windows msvcrt file locking')
class TurnLogTests(unittest.TestCase):
    def test_turnlog_write_ratio(self) -> None:
        log, tmp = S.open_log(self)
        baseline, kept = ratio_workload(log, os.path.join(tmp.name, 'per-event.db'))
        ratio = baseline / kept
        self.assertGreaterEqual(ratio, 20.0, f'baseline {baseline} bytes, turn log {kept} bytes')
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM blobs'), 1)
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM turns'), 256)
        digest = hashlib.sha256(TOOL_OUTPUT.encode('ascii')).digest()
        self.assertEqual(S.count(log.path, 'SELECT count FROM refcounts WHERE digest = ?', (digest,)), 256)

    def _resume_reads(self, turns: int) -> tuple:
        log, tmp = S.open_log(self, synchronous='NORMAL')
        doc = S.big_text(5000, 'doc')
        for start in range(1, turns + 1, 100):
            batch = []
            for index in range(start, min(start + 100, turns + 1)):
                payload = {'n': index, 'out': f'line {index}'}
                if index % 9 == 1:
                    payload['doc'] = doc
                batch.append(S.turn(f'turn-c{index}', **payload))
            log.append_turns(batch)
        log.close()
        cold = S.reopen(self, tmp, synchronous='NORMAL')
        got = S.outcome(cold.resume)
        self.assertEqual(got[0], 'ok', got)
        resumed = got[1]
        self.assertEqual((resumed.seq, resumed.state['count'], resumed.state['latest']['n']), (turns, turns, turns))
        self.assertEqual(resumed.state['latest']['doc'], doc)
        return resumed.statements, resumed.rows

    def test_turnlog_resume_constant_reads(self) -> None:
        small = self._resume_reads(100)
        large = self._resume_reads(1000)
        self.assertEqual(small, large, 'resume reads must not grow with the log')
        statements, rows = large
        self.assertLessEqual(rows, 2 * 9 + 10)
        self.assertLessEqual(statements, 12)

    def test_turnlog_resume_snapshot_blobs(self) -> None:
        log, tmp = S.open_log(self)
        doc = S.big_text(20000, 'snapshot-doc')
        for index in range(1, 13):
            payload = {'n': index}
            if index == 3:
                payload['doc'] = doc
            log.append_turn(S.turn(f'turn-s{index}', **payload))
        self.assertEqual(S.count(log.path, 'SELECT max(seq) FROM snapshot'), 9)
        refs = json.loads(S.count(log.path, 'SELECT blob_digests FROM snapshot WHERE seq = 9'))
        self.assertEqual(refs, [hashlib.sha256(doc.encode('ascii')).hexdigest()])
        log.close()
        cold = S.reopen(self, tmp)
        got = S.outcome(cold.resume)
        self.assertEqual(got[0], 'ok', got)
        resumed = got[1]
        self.assertEqual(resumed.seq, 12)
        self.assertEqual(resumed.state['latest']['doc'], doc)
        self.assertEqual(resumed.state['latest']['n'], 12)
        self.assertEqual(resumed.digest, S.count(cold.path, 'SELECT digest FROM turns WHERE seq = 12'))
        self.assertEqual(S.outcome(lambda: cold.read_turn(3)['payload']['doc']), ('ok', doc))
        self.assertIsNone(cold.fault)
        # A snapshot whose blob is gone is refused, and the refusal latches the log.
        S.write_raw(cold.path, 'DELETE FROM blobs')
        self.assertEqual(S.outcome(cold.resume), ('refused', 'snapshot_blob_missing'))
        self.assertEqual(cold.fault, 'reader:snapshot_blob_missing')

    def test_turnlog_effect_after_commit(self) -> None:
        log, _tmp = S.open_log(self)
        seen = []

        def committed(seq):
            seen.append((seq, S.count(log.path, 'SELECT count(*) FROM turns WHERE seq = ?', (seq,))))

        ticket = T.EffectTicket(on_settle=committed)
        got = S.outcome(lambda: log.append_turn(S.turn('turn-e1', 'effect', op='write'), ticket=ticket))
        self.assertEqual(got, ('ok', 1))
        self.assertTrue(ticket.settled)
        self.assertIsNone(ticket.error)
        self.assertEqual((ticket.seq, seen), (1, [(1, 1)]), 'settled before its commit was visible')
        # A commit that fails never settles its ticket.
        failing = T.EffectTicket(on_settle=committed)
        with mock.patch.object(log, '_before_commit', side_effect=OSError('disk full')):
            got = S.outcome(lambda: log.append_turn(S.turn('turn-e2', 'effect', op='write'), ticket=failing))
        self.assertEqual(got, ('refused', 'commit_failed'))
        self.assertFalse(failing.settled)
        self.assertEqual(seen, [(1, 1)])
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM turns'), 1)
        self.assertEqual(log.fault, 'commit_failed')
        # A ticket is only for an effect.
        self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-e3'), ticket=T.EffectTicket())),
                         ('refused', 'ticket_requires_effect'))

    def test_turnlog_approval_forces_full(self) -> None:
        log, _tmp = S.open_log(self, synchronous='NORMAL')

        def level():
            return log.commit_trace[-1][3]

        log.append_turn(S.turn('turn-a1'))
        self.assertEqual(level(), 1)
        log.append_turn(S.turn('turn-a2', 'approval.open', ask='write file'))
        self.assertEqual(level(), 2)
        log.append_turn(S.turn('turn-a3'))
        self.assertEqual(level(), 1)
        log.append_turns([S.turn('turn-a4'), S.turn('turn-a5', 'approval.close', approval='turn-a2')])
        self.assertEqual(level(), 2)
        log.append_turn(S.turn('turn-a6', 'effect', op='write'))
        self.assertEqual(level(), 2)
        log.append_turn(S.turn('turn-a7'))
        self.assertEqual(level(), 1)
        log.gc()
        self.assertEqual(log.commit_trace[-1][0], 'gc')
        self.assertEqual(level(), 2)
        self.assertEqual(log.resume().state['open_approvals'], [])
        log.close()
        self.assertEqual(log.commit_trace[-1][0], 'close')
        self.assertEqual(level(), 2)
        self.assertEqual(S.outcome(lambda: T.TurnLog(log.path + '-x', synchronous='OFF')),
                         ('refused', 'synchronous_invalid'))
        full, tmp = S.open_log(self, name='full.db')
        full.append_turn(S.turn('turn-f1'))
        self.assertEqual(full.commit_trace[-1][3], 2)

    def test_turnlog_lost_response_retry(self) -> None:
        log, _tmp = S.open_log(self)
        first = S.turn('turn-r1', out=TOOL_OUTPUT, n=1)
        with mock.patch.object(log, '_after_commit', side_effect=ConnectionResetError('response lost')):
            lost = S.outcome(lambda: log.append_turn(first))
        self.assertEqual(lost, ('raised', 'ConnectionResetError: response lost'))
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM turns'), 1)
        again = S.outcome(lambda: log.append_turn(first))
        self.assertEqual(again, ('ok', 1))
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM turns'), 1)
        digest = hashlib.sha256(TOOL_OUTPUT.encode('ascii')).digest()
        self.assertEqual(S.count(log.path, 'SELECT count FROM refcounts WHERE digest = ?', (digest,)), 1)
        self.assertEqual(S.outcome(lambda: log.append_turns([first, S.turn('turn-r2', n=2)])), ('ok', [1, 2]))
        self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-r1', out=TOOL_OUTPUT, n=9))),
                         ('refused', 'turn_id_conflict'))
        self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-r1', 'effect', out=TOOL_OUTPUT, n=1))),
                         ('refused', 'turn_id_conflict'))
        # A refused request in a group leaves the others of the group committed.
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM turns'), 2)
        ticket = T.EffectTicket()
        self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-r3', 'effect', op=1), ticket=ticket)),
                         ('ok', 3))
        retried = T.EffectTicket()
        self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-r3', 'effect', op=1), ticket=retried)),
                         ('ok', 3))
        self.assertEqual((ticket.seq, retried.seq), (3, 3))
        self.assertEqual(log.verify(), 3)

    def test_turnlog_does_not_touch_event_log(self) -> None:
        store = D.EventStore(os.path.join(S.new_tmp(self).name, 'events.sqlite3')) if D.fcntl else D.FakeStore()
        with store.transaction() as tx:
            for index in range(5):
                tx.append({'session_id': 'run:run-1', 'run_id': 'run-1', 'turn_id': None, 'type': 'result',
                           'source': 'core', 'trust': 'trusted', 'payload': {'n': index}})
        store.close()
        event_path = store.path
        folder = os.path.dirname(event_path)

        def picture():
            with open(event_path, 'rb') as handle:
                data = handle.read()
            return hashlib.sha256(data).hexdigest(), os.stat(event_path).st_mtime_ns, sorted(os.listdir(folder))

        before = picture()
        log, _tmp = S.open_log(self)
        for index in range(20):
            log.append_turn(S.turn(f'turn-t{index}', out=TOOL_OUTPUT if index % 4 == 0 else 'short'))
        log.gc()
        log.resume()
        log.close()
        self.assertEqual(S.outcome(lambda: T.TurnLog(event_path)), ('refused', 'not_a_turn_log'))
        self.assertEqual(T.open_handles(), 0)
        self.assertEqual(picture(), before)
        self.assertNotEqual(T.APPLICATION_ID, D.APPLICATION_ID)
        with open(log.path, 'rb') as handle:
            self.assertEqual(handle.read(100)[68:72], b'TBW1')

    def test_turnlog_16_producers_314t(self) -> None:
        if FREE_THREADED:
            self.assertIs(sys._is_gil_enabled(), False, 'run the free-threaded build with -X gil=0')
        log, _tmp = S.open_log(self)
        start = threading.Barrier(16)
        guard = threading.Lock()
        seqs, errors, orders = [], [], []

        def producer(number: int) -> None:
            mine = []
            try:
                start.wait(BOUND_S)
                for index in range(32):
                    payload = {'p': number, 'i': index}
                    if index % 8 == 0:
                        payload['out'] = TOOL_OUTPUT
                    mine.append(log.append_turn(S.turn(f'turn-p{number}-{index}', **payload)))
            except Exception as exc:          # noqa: BLE001 - reported to the assertion
                with guard:
                    errors.append(repr(exc))
            with guard:
                seqs.extend(mine)
                orders.append(mine == sorted(mine))

        threads = [threading.Thread(target=producer, args=(number,)) for number in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(BOUND_S)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(errors, [])
        self.assertEqual(sorted(seqs), list(range(1, 513)))
        self.assertEqual(orders, [True] * 16)
        self.assertEqual(S.outcome(log.verify), ('ok', 512))
        resumed = log.resume()
        self.assertEqual((resumed.seq, resumed.state['count']), (512, 512))
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM blobs'), 1)
        for seq in (1, 2, 512):
            self.assertEqual(log.read_turn(seq)['seq'], seq)
        self.assertEqual(S.count(log.path, 'SELECT frame FROM turns WHERE seq = 1')[13:45], C.GENESIS)
        if FREE_THREADED:
            self.assertIs(sys._is_gil_enabled(), False)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == '__main__':
    unittest.main()
