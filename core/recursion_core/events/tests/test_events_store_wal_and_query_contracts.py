"""Store, WAL, cursor and projection contracts of ``recursion_core.events`` that hold on every platform.

The daemon's ``EventStore`` needs ``flock``; ``FileStore`` below runs its real opening (WAL, ``synchronous=FULL``)
over a caller's path without the lock file, so recovery is tested on Windows and under the simulated Windows too.
A crash is a copy of the database and its ``-wal`` taken while the writer is still open: no child process, no
socket. Signatures come from a deterministic stand-in, so nothing here needs ``cryptography``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import tempfile
import threading
import types
import unittest
import zlib
from contextlib import closing
from unittest import mock

from recursion_core.events import compliance_export as X
from recursion_core.events import db as D
from recursion_core.events import plane_a_telemetry as A
from recursion_core.events import plane_b_ledger as B
from recursion_core.events import turn_codec as C
from recursion_core.events import turnlog as T
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.plugin_security import signing

NAN, INF = float('nan'), float('inf')
NOT_WHOLE = (True, False, 0, -1, -2 ** 70, 1.0, NAN, INF, '9', b'9', None)
WAIT_S = 60
LOG, OTHER = 'ses-one', 'run:two'


def got(fn, *args, **kwargs):
    """('ok', value), or (exception type, its code): every outcome is compared by an assertion."""
    try:
        return 'ok', fn(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - reported to the assertion
        return type(exc).__name__, getattr(exc, 'code', None) or getattr(exc, 'reason', None) or str(exc)


def event(n=0, log=LOG, **changes) -> dict:
    return {'session_id': log, 'run_id': 'r1', 'turn_id': None, 'type': 'engine.output', 'source': 'engine',
            'trust': 'untrusted', 'payload': {'n': n}, **changes}


def turn(name, kind='turn', **payload) -> dict:
    return {'turn_id': 'turn-' + name, 'kind': kind, 'payload': payload}


class FileStore(D.EventStore):
    def __init__(self, path, clock=lambda: 1700000000.0) -> None:
        self._setup(path, clock)
        self._open()


class SignerKey:
    """Signs with SHA-512 over its public name and the message: enough to bind a signature to both."""

    def __init__(self, name) -> None:
        self.public = hashlib.sha256(name.encode('ascii')).hexdigest()

    def sign(self, message) -> bytes:
        return hashlib.sha512(self.public.encode('ascii') + message).digest()


def fake_verify(public, signature, message) -> bool:
    return hashlib.sha512(public.encode('ascii') + message).hexdigest() == signature


class ContractCase(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix='events-contracts-')
        self.addCleanup(shutil.rmtree, self.dir)          # raises on Windows while any handle is open
        self.addCleanup(self._nothing_left, set(threading.enumerate()), T.open_handles())
        if T.fcntl is None and T.msvcrt is None:          # the simulated Windows host has neither lock module
            lock = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0, locking=lambda fd, mode, size: None)
            self.enterContext(mock.patch.object(T, 'msvcrt', lock))

    def _nothing_left(self, threads, handles) -> None:
        self.assertEqual(set(), set(threading.enumerate()) - threads, 'a thread was left running')
        self.assertEqual(handles, T.open_handles(), 'a turn-log connection was left open')

    def path(self, name) -> str:
        return os.path.join(self.dir, name)

    def store(self, name='store.db', **options) -> FileStore:
        store = FileStore(self.path(name), **options)
        self.addCleanup(store.close)
        return store

    def log(self, name='log.db', **options) -> T.TurnLog:
        log = T.TurnLog(self.path(name), **{'clock': lambda: 1700000000.0, **options})
        self.addCleanup(log.close)
        return log

    def crash_copy(self, source, target, cut=0) -> str:
        """What a dead writer leaves: the file and its WAL, the WAL ``cut`` bytes short."""
        shutil.copyfile(self.path(source), self.path(target))
        with open(self.path(source) + '-wal', 'rb') as handle:
            wal = handle.read()
        with open(self.path(target) + '-wal', 'wb') as handle:
            handle.write(wal[:len(wal) - cut])
        return self.path(target)

    def edit(self, name, sql, params=()) -> None:
        """Change a turn log behind its back, past its append-only triggers."""
        with closing(T._open_conn(self.path(name))) as conn:
            for trigger in ('turns_append_only_u', 'turns_append_only_d'):
                conn.execute(f'DROP TRIGGER IF EXISTS {trigger}')
            conn.execute(sql, params)

    def rows(self, name, sql) -> list:
        with closing(T._open_conn(self.path(name), readonly=True)) as conn:
            return conn.execute(sql).fetchall()

    def together(self, *jobs) -> None:
        """Start every job at one barrier, join them all, and fail with whatever any of them raised."""
        barrier, raised = threading.Barrier(len(jobs)), []

        def run(job) -> None:
            try:
                barrier.wait(WAIT_S)
                job()
            except BaseException as exc:  # noqa: BLE001 - reported below
                raised.append(f'{type(exc).__name__}: {exc}')
        threads = [threading.Thread(target=run, args=(job,), daemon=True) for job in jobs]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(WAIT_S)
        self.assertEqual([], [thread.name for thread in threads if thread.is_alive()], 'a job did not end')
        self.assertEqual([], raised)


class EventStoreContracts(ContractCase):
    PAGE = 'SELECT position, event FROM event_log WHERE position > ? ORDER BY position LIMIT ?'

    def test_seq_is_gapless_per_log_and_an_aborted_transaction_spends_none(self) -> None:
        store, seen = self.store(), []
        store.subscribe(lambda batch: seen.append([(item['session_id'], item['seq']) for item in batch]))
        with store.transaction() as tx:
            self.assertEqual([1, 1, 2], [tx.append(event(log=log)) for log in (LOG, OTHER, LOG)])
        with self.assertRaises(ZeroDivisionError), store.transaction() as tx:
            self.assertEqual(3, tx.append(event()))
            raise ZeroDivisionError
        self.assertEqual((3, 4), store.commit_ready([event(), event()]))
        self.assertEqual((2,), store.commit_ready([event(log=OTHER)], priority='log'))
        self.assertEqual([(LOG, 1), (OTHER, 1), (LOG, 2), (LOG, 3), (LOG, 4), (OTHER, 2)],
                         store.read('SELECT log_id, seq FROM event_log ORDER BY position'))
        self.assertEqual([[(LOG, 1), (OTHER, 1), (LOG, 2)], [(LOG, 3), (LOG, 4)], [(OTHER, 2)]], seen)

    def test_a_clock_that_is_not_a_time_writes_nothing_and_leaves_no_hole(self) -> None:
        now = [NAN]
        store = self.store(clock=lambda: now[0])
        with store.transaction() as tx:
            self.assertEqual('ValueError', got(tx.append, event())[0])
            now[0] = INF
            self.assertEqual('OverflowError', got(tx.append, event())[0])
            now[0] = 1700000000.9996
            self.assertEqual(('ok', 1), got(tx.append, event()))
        now[0] = NAN
        self.assertEqual('ValueError', got(store.commit_ready, [event()])[0])
        now[0] = 1700000001.0
        self.assertEqual(('ok', (2,)), got(store.commit_ready, [event()]))
        times = [json.loads(text)['time'] for (text,) in store.read('SELECT event FROM event_log ORDER BY seq')]
        self.assertEqual(['2023-11-14T22:13:20.999Z', '2023-11-14T22:13:21.000Z'], times)

    def test_payload_text_and_numbers_are_projected_exactly(self) -> None:
        payload = {'ctl': '\x00\x01\x1b[2J\x7f\r\n\t', 'uni': '\u2028\ufeff\U0001f600', 'big': 2 ** 70, 'low': -2 ** 63,
                   'float': 1e-300, 'yes': True, 'one': 1, 'none': None, 'deep': [{'b': [], 'a': {}}]}
        store = self.store()
        store.commit_ready([event(payload=payload, command_id='cmd-0001', causation_id='c')])
        (text,), = store.read('SELECT event FROM event_log')
        want = event(payload=payload, command_id='cmd-0001', causation_id='c', seq=1, time='2023-11-14T22:13:20.000Z')
        self.assertEqual(want, json.loads(text))
        self.assertEqual(json.dumps(want, sort_keys=True, separators=(',', ':'), ensure_ascii=False), text)

    def test_one_malformed_event_refuses_its_whole_ready_batch(self) -> None:
        store, log = self.store(), 'session_id_not_a_log_id'
        cases = [({'session_id': 'ses-a\n'}, log), ({'session_id': 'ses-'}, log), ({'session_id': 'ses-' + 'a' * 61}, log),
                 ({'run_id': 'r\x00'}, 'run_id_invalid'), ({'run_id': True}, 'run_id_invalid'),
                 ({'run_id': None}, 'run_id_required_for:engine.output'), ({'turn_id': 'turn-\x1b'}, 'turn_id_invalid'),
                 ({'command_id': 'c' * 7}, 'command_id_invalid'), ({'command_id': 'c' * 129}, 'command_id_invalid'),
                 ({'seq': 9}, 'assigned_by_the_store:seq'), ({'extra': 1}, 'unknown_field:extra'),
                 ({'trust': 'trusted'}, 'engine_or_plugin_content_is_untrusted')]
        for change, code in cases:
            with self.subTest(code=code, change=change):
                self.assertEqual(('ValueError', code), got(store.commit_ready, [event(), event(**change)]))
        for number in (NAN, INF, -INF):
            self.assertEqual('ValueError', got(store.commit_ready, [event(), event(payload={'n': [number]})])[0])
        self.assertEqual([(0,)], store.read('SELECT count(*) FROM event_log'))
        self.assertEqual(('ok', (1,)), got(store.commit_ready, [event(command_id='c' * 8)]))

    def test_cursor_pages_rebuild_the_log_and_bad_bounds_do_not_fail_the_store(self) -> None:
        store = self.store()
        store.commit_ready([event(n) for n in range(7)])
        whole = store.read(self.PAGE, (0, -1))
        self.assertEqual(list(range(1, 8)), [position for position, _ in whole])
        for size in (1, 3, 7, 2 ** 63 - 1):
            pages, cursor = [], 0
            while page := store.read(self.PAGE, (cursor, size)):
                self.assertLessEqual(len(page), size)
                pages, cursor = pages + page, page[-1][0]
            self.assertEqual(whole, pages)
        self.assertEqual([[], [], whole], [store.read(self.PAGE, at) for at in ((0, 0), (7, 5), (-2 ** 63, 9))])
        for limit, kind in ((NAN, 'IntegrityError'), (INF, 'IntegrityError'), ('x', 'IntegrityError'),
                            (2 ** 63, 'OverflowError')):
            self.assertEqual(kind, got(store.read, self.PAGE, (0, limit))[0])
        self.assertEqual(('TypeError', 'sql is text'), got(store.read, b'SELECT 1'))
        self.assertEqual(('ok', whole), got(store.read, self.PAGE, (0, 7)))
        self.assertEqual(('ok', (8,)), got(store.commit_ready, [event()]))

    def test_a_dead_writers_wal_is_recovered_and_the_epoch_and_seq_go_on(self) -> None:
        store = self.store()
        store.commit_ready([event(payload={'mark': 'only-in-the-wal'})])
        copy = self.crash_copy('store.db', 'copy.db')
        with open(copy, 'rb') as main, open(copy + '-wal', 'rb') as wal:
            self.assertEqual((False, True), (b'only-in-the-wal' in main.read(), b'only-in-the-wal' in wal.read()))
        again = self.store('copy.db')
        self.assertEqual((1, 2), (store.epoch, again.epoch))
        self.assertEqual(store.read(self.PAGE, (0, -1)), again.read(self.PAGE, (0, -1)))
        self.assertEqual((2,), again.commit_ready([event()]))
        self.assertEqual((2,), again._conn.execute('PRAGMA synchronous').fetchone())

    def test_a_torn_wal_tail_loses_the_last_commit_whole(self) -> None:
        store = self.store()
        store.commit_ready([event(1)])
        store.commit_ready([event(2, payload={'fill': 'x' * 9000}), event(3)])
        self.crash_copy('store.db', 'torn.db', cut=100)
        torn = self.store('torn.db')
        self.assertEqual([(1, 1)], torn.read('SELECT position, seq FROM event_log'))
        self.assertEqual((2, 3), torn.commit_ready([event(), event()]))

    def test_concurrent_writers_and_readers_see_whole_commits_in_order(self) -> None:
        store, done, mine = self.store(), threading.Event(), {}
        writers, rounds = 4, 12
        ended: list = []

        def write(name) -> None:
            try:
                seqs = []
                for n in range(rounds):
                    if n % 2:
                        with store.transaction() as tx:
                            seqs.append((tx.append(event([name, n])), tx.append(event([name, n]))))
                    else:
                        seqs.append(store.commit_ready([event([name, n]), event([name, n])]))
                mine[name] = seqs
            finally:
                ended.append(name)
                if len(ended) == writers:
                    done.set()

        def read() -> None:
            count, last = 0, False
            while not last:
                last = done.is_set()
                rows = [json.loads(text) for (text,) in store.read('SELECT event FROM event_log ORDER BY position')]
                if [row['seq'] for row in rows] != list(range(1, len(rows) + 1)) or len(rows) < count or len(rows) % 2:
                    raise ValueError('a reader saw part of a commit, a hole or an older log')
                if any(a['payload'] != b['payload'] for a, b in zip(rows[::2], rows[1::2])):
                    raise ValueError('two commits were interleaved')
                count = len(rows)
            if count != 2 * writers * rounds:
                raise ValueError(f'the last read saw {count} events')
        self.together(*[lambda name=name: write(name) for name in range(writers)], read, read)
        pairs = [pair for name in range(writers) for pair in mine[name]]
        self.assertEqual(list(range(1, 2 * writers * rounds + 1)), sorted(seq for pair in pairs for seq in pair))
        for name in range(writers):
            self.assertEqual(sorted(mine[name]), mine[name])
            for n, (first, second) in enumerate(mine[name]):
                self.assertEqual(first + 1, second)
                (text,), = store.read('SELECT event FROM event_log WHERE seq = ?', (first,))
                self.assertEqual([name, n], json.loads(text)['payload']['n'])


class TurnLogContracts(ContractCase):
    def test_options_that_are_not_positive_whole_numbers_make_no_file(self) -> None:
        for value in NOT_WHOLE:
            with self.subTest(value=value):
                self.assertEqual(('TurnLogRefusal', 'k_invalid'), got(self.log, k=value))
                self.assertEqual(('TurnLogRefusal', 'inline_threshold_invalid'), got(self.log, inline_threshold=value))
        self.assertEqual(('TurnLogRefusal', 'codec_unknown'), got(self.log, codec='ZLIB'))
        self.assertEqual(('TurnLogRefusal', 'synchronous_invalid'), got(self.log, synchronous='OFF'))
        self.assertEqual([], os.listdir(self.dir))
        log = self.log(k=1, inline_threshold=1)
        for value in NOT_WHOLE:
            self.assertEqual(('TurnLogRefusal', 'retain_invalid'), got(log.gc, retain=value))
        self.assertEqual((None, ('ok', 1)), (log.fault, got(log.append_turn, turn('a'))))

    def test_turns_are_numbered_chained_and_read_back_by_seq(self) -> None:
        log = self.log(k=2)
        self.assertEqual((0, C.GENESIS), log.head)
        self.assertEqual([1, 2, 3], log.append_turns([turn(str(n), n=n) for n in range(1, 4)]))
        self.assertEqual(('ok', 2), got(log.append_turn, turn('2', n=2)), 'a retry is the kept turn')
        previous = C.GENESIS
        for seq, frame, digest in self.rows('log.db', 'SELECT seq, frame, digest FROM turns ORDER BY seq'):
            want = {'seq': seq, 'turn_id': f'turn-{seq}', 'kind': 'turn', 'refs': {}, 'payload': {'n': seq},
                    'at': '2023-11-14T22:13:20.000Z'}
            self.assertEqual(('ok', want), got(C.decode_frame, frame, previous))
            self.assertEqual(('ok', want), got(log.read_turn, seq))
            previous = digest
        self.assertEqual((3, previous), log.head)
        for seq in (0, -1, 4, -2 ** 63, 2 ** 63 - 1, 1.5, NAN, INF, None):
            self.assertEqual(('TurnLogRefusal', 'turn_not_found'), got(log.read_turn, seq))
        self.assertEqual((None, ('ok', 4)), (log.fault, got(log.append_turn, turn('4'))), 'a miss trips no latch')

    def test_a_refused_batch_leaves_no_turn_and_no_trace_in_the_folded_state(self) -> None:
        log = self.log(k=3)
        log.append_turns([turn('ask', 'approval.open'), turn('b', n=1)])
        head = log.head
        batch = [turn('close', 'approval.close', approval='turn-ask'), turn('c', fresh=1, n=5), turn('b', n=2)]
        self.assertEqual(('TurnConflict', 'turn_id_conflict'), got(log.append_turns, batch))
        self.assertEqual((head, None), (log.head, log.fault))
        self.assertEqual(('ok', 3), got(log.append_turn, turn('d', n=3)))     # seq 3 snapshots the state held in memory
        self.assertEqual(('ok', 3), got(log.verify))
        self.assertEqual({'count': 3, 'kinds': {'approval.open': 1, 'turn': 2}, 'latest': {'n': 3},
                          'open_approvals': ['turn-ask']}, log.resume().state)

    def test_a_dead_writers_turns_are_recovered_and_a_torn_group_is_dropped_whole(self) -> None:
        log = self.log(k=2)
        log.append_turns([turn('1', n=1), turn('2', n=2), turn('3', n=3)])
        kept = log.resume()
        log.append_turns([turn('4', n='x' * 3000), turn('5', n=5)])
        whole = log.resume()
        self.crash_copy('log.db', 'whole.db')
        self.crash_copy('log.db', 'torn.db', cut=100)
        for name, want in (('whole.db', whole), ('torn.db', kept)):
            again = self.log(name, k=2)
            self.assertEqual((want.seq, want.digest), again.head)
            self.assertEqual((want.state, want.seq), (again.resume().state, again.verify()))
            self.assertEqual(want.seq + 1, again.append_turn(turn('next')))

    def test_each_kind_of_damage_is_refused_at_open_by_its_own_name(self) -> None:
        source = self.log('source.db', k=3)
        source.append_turns([turn(str(n), n=n) for n in range(1, 6)])
        source.close()
        cases = [('frame_digest_mismatch', 'UPDATE turns SET digest = zeroblob(32) WHERE seq = 5'),
                 ('frame_row_mismatch', "UPDATE turns SET turn_id = 'turn-x' WHERE seq = 5"),
                 ('frame_refused:frame_truncated', 'UPDATE turns SET frame = substr(frame, 1, 44) WHERE seq = 5'),
                 ('frame_refused:predecessor_mismatch',
                  'UPDATE turns SET frame = (SELECT frame FROM turns WHERE seq = 3) WHERE seq = 5'),
                 ('chain_gap', 'DELETE FROM turns WHERE seq = 4'),
                 ('snapshot_head_mismatch', 'DELETE FROM turns WHERE seq = 3'),
                 ('snapshot_corrupt', 'UPDATE snapshot SET state = zeroblob(9)'),
                 ('snapshot_refs_corrupt', "UPDATE snapshot SET blob_digests = '[1]'"),
                 ('snapshot_refs_mismatch', """UPDATE snapshot SET blob_digests = '["00"]'"""),
                 ('config_mismatch', "UPDATE config SET value = '4' WHERE key = 'k'"),
                 ('not_a_turn_log', 'PRAGMA application_id=7'), ('turnlog_schema_unexpected', 'PRAGMA user_version=2')]
        for index, (reason, statement) in enumerate(cases):
            name = f'damaged{index}.db'
            shutil.copyfile(self.path('source.db'), self.path(name))
            self.edit(name, statement)
            with self.subTest(reason=reason):
                self.assertEqual(('TurnLogRefusal', reason), got(self.log, name, k=3))

    def test_a_full_scan_finds_what_a_fast_open_cannot_and_latches_the_log(self) -> None:
        log = self.log(k=2)
        log.append_turns([turn(str(n), n=n) for n in range(1, 6)])
        log.close()
        (packed,), = self.rows('log.db', 'SELECT state FROM snapshot WHERE seq = 4')
        forged = json.loads(zlib.decompress(packed))
        forged['state']['latest']['n']['v'] = 99
        shutil.copyfile(self.path('log.db'), self.path('short.db'))
        self.edit('log.db', 'UPDATE snapshot SET state = ? WHERE seq = 4', (zlib.compress(C.canonical(forged)),))
        log, short = self.log(k=2), self.log('short.db', k=2)
        self.edit('short.db', 'DELETE FROM turns WHERE seq = 5')
        for held, reason in ((log, 'snapshot_state_mismatch'), (short, 'chain_truncated')):
            self.assertEqual(5, held.head[0])
            self.assertEqual(('TurnLogRefusal', reason), got(held.verify))
            latched = ('TurnLogRefusal', 'fault_latched:reader:' + reason)
            self.assertEqual(latched, got(held.append_turn, turn('late')))
            self.assertEqual(latched, got(held.gc))

    def test_side_blobs_are_split_by_bytes_kept_once_and_collected_past_the_horizon(self) -> None:
        log, big = self.log(k=2, inline_threshold=8), '\u00e9' * 4
        under = '\u00e9' * 3 + 'a'
        texts = [{'text': 'a' * 8, 'under': under}, {'text': big}, {'text': big}, {'text': 's', 'more': 'c' * 9}]
        for n, payload in enumerate(texts, 1):
            log.append_turn(turn(str(n), **payload))
        previous, refs = C.GENESIS, []
        for frame, digest in self.rows('log.db', 'SELECT frame, digest FROM turns ORDER BY seq'):
            refs.append({name: ref['size'] for name, ref in C.decode_frame(frame, previous)['refs'].items()})
            previous = digest
        self.assertEqual([{'text': 8}, {'text': 8}, {'text': 8}, {'more': 9}], refs)
        counts = dict(self.rows('log.db', 'SELECT digest, count FROM refcounts'))
        self.assertEqual({hashlib.sha256(text.encode('utf-8')).digest(): n
                          for text, n in (('a' * 8, 1), (big, 2), ('c' * 9, 1))}, counts)
        self.assertEqual(texts, [log.read_turn(seq)['payload'] for seq in range(1, 5)])
        self.assertEqual(('ok', {'swept': 1, 'kept': 2, 'snapshots_dropped': 0, 'horizon': 2}), got(log.gc, retain=2))
        self.assertEqual(('ok', {'swept': 1, 'kept': 1, 'snapshots_dropped': 1, 'horizon': 4}), got(log.gc, retain=1))
        self.assertEqual(('TurnLogRefusal', 'blob_collected'), got(log.read_turn, 1))
        self.assertEqual((None, ('ok', 4)), (log.fault, got(log.verify)))
        self.assertEqual({'text': 's', 'more': 'c' * 9, 'under': under}, log.resume().state['latest'])

    def test_concurrent_producers_get_one_chain_and_readers_a_whole_prefix(self) -> None:
        log, seqs, producers, rounds = self.log(k=5), {}, 4, 10
        done, ended = threading.Event(), []

        def produce(name) -> None:
            try:
                seqs[name] = [log.append_turns([turn(f'{name}-{n}-{half}', n=n) for half in 'ab']) for n in range(rounds)]
            finally:
                ended.append(name)
                if len(ended) == producers:
                    done.set()

        def follow() -> None:
            last, final = 0, False
            while not final:
                final = done.wait(0.001) or log.fault is not None
                resumed = log.resume()
                if resumed.seq < last or resumed.seq % 2 or resumed.state['count'] != resumed.seq:
                    raise ValueError(f'a reader saw {resumed.seq} after {last}')
                last = resumed.seq
        self.together(*[lambda name=name: produce(name) for name in range(producers)], follow)
        pairs = [pair for name in range(producers) for pair in seqs[name]]
        self.assertEqual(list(range(1, 2 * producers * rounds + 1)), sorted(seq for pair in pairs for seq in pair))
        self.assertEqual(([], None), ([pair for pair in pairs if pair[1] != pair[0] + 1], log.fault))
        self.assertEqual(('ok', 2 * producers * rounds), got(log.verify))


class PlaneAndExportContracts(ContractCase):
    SIGNERS = [(name, SignerKey(name)) for name in ('agent:one', 'host:two')]

    def ledger(self, name='ledger') -> B.PlaneBLedger:
        ledger = B.PlaneBLedger(self.path(name), {who: key.public for who, key in self.SIGNERS})
        self.addCleanup(ledger.close)
        return ledger

    def signed(self, n) -> dict:
        return B.sign_dsse_envelope(B.IN_TOTO_PAYLOAD_TYPE, b'{"n":%d}' % n, self.SIGNERS)

    def fake_signing(self) -> None:
        for name, value in (('signing_backend', lambda: (SignerKey, None)), ('verify', fake_verify)):
            self.enterContext(mock.patch.object(signing, name, value))

    def test_telemetry_refuses_content_without_echoing_it_and_keeps_the_newest(self) -> None:
        plane = A.NullTelemetry(max_ring=3, clock=lambda: 0.0)
        cases = [({'ts_ms': 'hunter2'}, A.E_PLANE_A_CONTENT), ({'ts_ms': NAN}, A.E_PLANE_A_CONTENT),
                 ({'ts_ms': -INF}, A.E_PLANE_A_CONTENT), ({'ts_ms': None}, A.E_PLANE_A_CONTENT),
                 ({'dwell_ms': b'hunter2'}, A.E_PLANE_A_CONTENT), ({'user_Prompt': 'hunter2'}, A.E_PLANE_A_PROHIBITED_FIELD),
                 ({'other': 1}, A.E_PLANE_A_SCHEMA), ({'table': 'pa_none'}, A.E_PLANE_A_SCHEMA)]
        for change, code in cases:
            with self.subTest(change=change), self.assertRaises(A.PlaneAError) as caught:
                plane.record(**{'ts_ms': 1, 'kind': 1, **change})
            self.assertEqual(code, caught.exception.code)
            self.assertNotIn('hunter2', str(caught.exception) + repr(plane.diagnostics))
        self.assertEqual((('PlaneAError', A.E_PLANE_A_SCHEMA), []), (got(plane.record, ts_ms=1), plane._ring))
        for n in range(5):
            plane.record(ts_ms=n, kind=1, dwell_ms=None)
        self.assertEqual([2, 3, 4], sorted(fields['ts_ms'] for _, fields in plane._ring))
        plane.close()
        self.assertEqual(('PlaneAError', A.E_PLANE_A_CLOSED), got(plane.record, ts_ms=1, kind=1))

    def test_the_write_budget_sheds_at_its_ceiling_and_refills_as_the_window_moves(self) -> None:
        now, seen, outcomes = [0.0], [], []
        budget = {'drive_capacity_bytes': 4096 * 8, 'dwpd_ceiling': 0.5}         # the fourth write in a day is shed
        plane = A.NullTelemetry(clock=lambda: now[0], on_diagnostic=seen.append, **budget)
        for at in (0.0, 10.0, 20.0, 30.0, 86399.0, 86400.0, 86401.0, 86410.0):
            now[0] = at
            outcomes.append(got(plane.record, ts_ms=1, kind=1)[0] == 'ok')
        self.assertEqual([True, True, True, False, False, True, False, True], outcomes)
        self.assertEqual((3, [A.E_PLANE_A_NO_ENCRYPTION] + [A.E_DWPD_CEILING] * 3), (plane.shed_count, seen))
        for name in ('drive_capacity_bytes', 'window_days', 'estimated_page_bytes', 'write_amplification'):
            for value in (0, -1, NAN, INF):
                self.assertEqual(('ValueError', 'invalid write budget'), got(A.NullTelemetry, **{name: value}))
        for value in (-0.1, NAN, INF):
            self.assertEqual(('ValueError', 'invalid ceiling'), got(A.NullTelemetry, dwpd_ceiling=value))
        self.assertEqual(('ValueError', 'empty ring'), got(A.NullTelemetry, max_ring=0))

    def test_ledger_entries_chain_across_a_reopen_and_bad_times_write_nothing(self) -> None:
        self.fake_signing()
        ledger = self.ledger()
        first = ledger.append_entry(self.signed(1), created_ms=-2 ** 63)
        for value in (True, 1.0, NAN, INF, '1', 2 ** 63, -2 ** 63 - 1):
            self.assertEqual(('ValueError', 'invalid created_ms'), got(ledger.append_entry, self.signed(2), created_ms=value))
        ledger.close()
        ledger = self.ledger()
        second = ledger.append_entry(self.signed(2), created_ms=2 ** 63 - 1)
        self.assertEqual((1, bytes(32), 2, first.entry_sha256), (first.seq, first.prev_sha256, second.seq, second.prev_sha256))
        seal = ledger.close_batch_seal(self.SIGNERS)
        lines = ledger.log_path.read_bytes().splitlines(keepends=True)
        self.assertEqual([first.entry_sha256, second.entry_sha256], [hashlib.sha256(line).digest() for line in lines[:2]])
        self.assertEqual((1, 1, 2, 2, hashlib.sha256(b''.join(lines[:2])).digest()),
                         (seal.seal_seq, seal.first_seq, seal.last_seq, seal.line_count, seal.lines_sha256))
        self.assertEqual(('PlaneBError', B.E_PLANE_B_SEQ), got(ledger.close_batch_seal, self.SIGNERS))
        self.assertEqual(('ok', B.LedgerVerificationReport(2, 1, 'UNVERIFIED')), got(ledger.verify_ledger))

    def test_a_changed_ledger_log_is_refused_on_reopen(self) -> None:
        self.fake_signing()
        ledger = self.ledger()
        for n in range(3):
            ledger.append_entry(self.signed(n), created_ms=7)
        ledger.close()
        a, b, c = ledger.log_path.read_bytes().splitlines(keepends=True)
        cases = [(a + b, B.E_PLANE_B_TRUNCATED), (a + b + c + c, B.E_PLANE_B_TRUNCATED), (b + a + c, B.E_PLANE_B_SEQ),
                 (a + b + c[:-1], B.E_PLANE_B_TRUNCATED), (a + c, B.E_PLANE_B_SEQ),
                 (a + b + c.replace(b'"created_ms":7', b'"created_ms":8'), B.E_PLANE_B_TRUNCATED)]
        for index, (data, code) in enumerate(cases):
            ledger.log_path.write_bytes(data)
            with self.subTest(index=index):
                self.assertEqual(('PlaneBError', code), got(self.ledger))
                self.assertEqual(data, ledger.log_path.read_bytes())
        ledger.log_path.write_bytes(a + b + c)
        with self.ledger() as again:
            self.assertEqual(4, again.append_entry(self.signed(4)).seq)
            again.close_batch_seal(self.SIGNERS)
        ledger.log_path.write_bytes(b + a + b''.join(ledger.log_path.read_bytes().splitlines(keepends=True)[2:]))
        self.assertEqual(('PlaneBError', B.E_PLANE_B_SEQ), got(self.ledger), 'order is named even under a seal')

    def test_an_exported_event_is_the_event_and_its_order_is_sealed(self) -> None:
        events = [{'n': 1, 'text': '\x00\x1b\u00e9', 'yes': True, 'big': 2 ** 70}, {'n': 2, 'inner': {'b': [None], 'a': 0.5}}]
        data = X._event_data(events, 'run-1')
        for want, line in zip(events, data.splitlines(), strict=True):
            row = json.loads(line)
            statement = json.loads(base64.b64decode(row['payload'], validate=True))
            digest = hashlib.sha256(json.dumps(want, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()
            self.assertEqual((want, []), (statement['predicate'], row['signatures']))
            self.assertEqual([{'name': 'run-1', 'digest': {'sha256': digest}}], statement['subject'])
        ahead, behind = X._event_data([{'n': 3}, events[1]], 'run-1'), X._event_data([events[1], {'n': 3}], 'run-1')
        self.assertEqual(('ok', 2), got(lambda: X._seal(ahead)['line_count']))
        self.assertNotEqual(got(X._seal, ahead), got(X._seal, behind))
        self.assertEqual(('ComplianceExportError', X.E_COMPLIANCE_SEAL_MISMATCH), got(X._seal, ahead[:-1]))
        for bad in (NAN, INF, {'hunter2'}):
            with self.assertRaises(X.ComplianceExportError) as caught:
                X._event_data([{'hunter2': bad}], 'run-1')
            self.assertEqual('invalid event data', caught.exception.detail)


if __name__ == '__main__':
    unittest.main()
