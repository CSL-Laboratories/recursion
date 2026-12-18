"""events/turnlog.py under faults: handle cleanliness (824-F1), crash points, the fault latch, and source lints."""

from __future__ import annotations

import ast
import importlib.util
import io
import os
import pathlib
import socket
import sqlite3
import sys
import threading
import unittest
import zlib
from unittest import mock

import recursion_core
from recursion_core.events import turn_codec as C
from recursion_core.events import turnlog as T
from recursion_core.events.tests import turnlog_support as S

BOUND_S = 120.0          # only ends a wait that would otherwise never end; it never decides a pass
DOC = S.big_text(6000, 'fault-doc')
EVENTS = pathlib.Path(T.__file__).resolve().parent
NEW_SOURCES = (
    EVENTS / 'turnlog.py', EVENTS / 'turn_codec.py', EVENTS / 'tests' / 'turnlog_support.py',
    EVENTS / 'tests' / 'test_turn_codec.py', EVENTS / 'tests' / 'test_turnlog.py',
    EVENTS / 'tests' / 'test_turnlog_faults.py',
)
TOOL = EVENTS.parents[2] / 'tools' / 'check_c_w2_2_turnlog.py'

CHILD = r'''
import os, sqlite3, sys
sqlite3.sqlite_version = '3.53.1'
from recursion_core.events import turnlog as T
path, point = sys.argv[1], sys.argv[2]
log = T.TurnLog(path, k=3)
def at(name):
    if name == point:
        os._exit(17)
log._at = at
if point == 'blob_staged':
    log.append_turn({'turn_id': 'turn-crash-blob', 'kind': 'turn', 'payload': {'doc': 'B' * 5000}})
elif point == 'group_partial':
    log.append_turns([{'turn_id': 'turn-crash-g%d' % i, 'kind': 'turn', 'payload': {'n': i}} for i in range(3)])
elif point == 'sweep_partial':
    log.gc(retain=1)
os._exit(3)
'''


def _harness_reader(path: str, opened: list, stop: threading.Event, done: threading.Event, errors: list) -> None:
    """A thread-owned reader of the fault harness: its connection is closed in this thread before it says done."""
    reader = T._open_conn(path, readonly=True)
    opened.append(reader)
    try:
        rounds = 0
        while not stop.is_set() or rounds < 3:
            reader.execute('SELECT count(*), max(seq) FROM turns').fetchall()
            reader.execute('SELECT count(*) FROM blobs').fetchall()
            rounds += 1
    except Exception as exc:                  # noqa: BLE001 - reported to the assertion
        errors.append(repr(exc))
    finally:
        reader.close()
    done.set()


def _resume_reader(log, stop: threading.Event, done: threading.Event, errors: list) -> None:
    try:
        rounds = 0
        while not stop.is_set() or rounds < 2:
            log.resume()
            log.verify()
            rounds += 1
    except Exception as exc:                  # noqa: BLE001 - reported to the assertion
        errors.append(repr(exc))
    done.set()


def _run_child(path: str, point: str):
    import subprocess

    core = str(pathlib.Path(recursion_core.__file__).resolve().parent.parent)
    env = dict(os.environ, PYTHONPATH=core, PYTHONDONTWRITEBYTECODE='1')
    options = ['-X', f'gil={sys._xoptions["gil"]}'] if 'gil' in sys._xoptions else []
    return subprocess.run([sys.executable, '-B', *options, '-c', CHILD, path, point], env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=BOUND_S, check=False)


@unittest.skipIf(T.fcntl is None and T.msvcrt is None, 'needs POSIX fcntl or Windows msvcrt file locking')
class TurnLogFaultTests(unittest.TestCase):
    def test_payload_detached_before_queue_and_after_return(self) -> None:
        log, _tmp = S.open_log(self, k=2)
        entered, release = threading.Event(), threading.Event()
        results = []

        def submit(request):
            with log._cond:
                log._queue.append(request)
                log._cond.notify_all()
                entered.set()
                if not release.wait(10):
                    raise RuntimeError('test timeout')
            if not request.done.wait(10):
                raise RuntimeError('test timeout')
            if request.error is not None:
                raise request.error
            return request.result

        value = {'items': [1, {'n': 2}]}
        with mock.patch.object(log, '_submit', side_effect=submit):
            thread = threading.Thread(target=lambda: results.append(S.outcome(
                lambda: log.append_turn(S.turn('turn-copy', value=value)))))
            thread.start()
            try:
                self.assertTrue(entered.wait(10))
                value['items'][1]['n'] = 9
            finally:
                release.set()
                thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results, [('ok', 1)])
        value['items'].append(3)
        log.append_turn(S.turn('turn-snapshot'))
        expected = {'items': [1, {'n': 2}]}
        self.assertEqual(log.resume().state['latest']['value'], expected)
        self.assertEqual(log.append_turn(S.turn('turn-copy', value=expected)), 1)
        self.assertEqual(log.verify(), 2)

    def test_snapshot_size_refused_before_commit(self) -> None:
        log, _tmp = S.open_log(self, k=1)
        log.append_turn(S.turn('turn-small'))
        head = log.head
        # Exercise the exact writer/reader boundary without allocating 64 MiB in every mutant run.
        text = C.canonical({'head': head[1].hex(), 'state': log._state})
        with mock.patch.object(T, '_SNAPSHOT_MAX', len(text)):
            self.assertEqual(log.resume().seq, 1)
            self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-large', value=[1] * 100))),
                             ('refused', 'snapshot_too_large'))
            self.assertEqual(log.resume().seq, 1)
        self.assertEqual(log.head, head)
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM turns'), 1)
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM snapshot'), 1)
        self.assertIsNone(log.fault)

    def test_thread_start_failure_releases_resources(self) -> None:
        tmp = S.new_tmp(self)
        path = os.path.join(tmp.name, 'startup.db')
        before = T.open_handles()
        with mock.patch.object(threading.Thread, 'start', side_effect=RuntimeError('startup')):
            with self.assertRaisesRegex(RuntimeError, 'startup'):
                T.TurnLog(path)
        self.assertEqual(T.open_handles(), before)
        os.replace(path, path + '.moved')
        os.replace(path + '.moved', path)
        log = T.TurnLog(path)
        log.close()
        self.assertEqual(T.open_handles(), before)

    def test_terminal_writer_drains_pending_requests(self) -> None:
        for failure in (RuntimeError('terminal'), BaseException('terminal')):
            with self.subTest(failure=type(failure).__name__):
                log, _tmp = S.open_log(self)
                entered, release = threading.Event(), threading.Event()
                results = []

                def fail(group):
                    entered.set()
                    if not release.wait(10):
                        raise RuntimeError('test timeout')
                    raise failure

                with mock.patch.object(log, '_commit_group', side_effect=fail):
                    first = threading.Thread(target=lambda: results.append(S.outcome(
                        lambda: log.append_turn(S.turn('turn-terminal')))))
                    first.start()
                    pending = [T._Request('gc', 2) for _ in range(T._GROUP_MAX + 2)]
                    try:
                        self.assertTrue(entered.wait(10))
                        with log._cond:
                            log._queue.extend(pending)
                    finally:
                        release.set()
                        first.join(10)
                    self.assertFalse(first.is_alive())
                    self.assertEqual(results, [('refused', 'writer_unavailable')])
                    self.assertTrue(all(request.done.wait(10) for request in pending))
                    self.assertTrue(all(isinstance(request.error, T.TurnLogRefusal) for request in pending))
                    self.assertEqual(S.outcome(log.gc), ('refused', 'writer_unavailable'))
                    self.assertEqual(log._queue, [])
                log.close()

    def test_persisted_kind_type_trips_latch(self) -> None:
        log, _tmp = S.open_log(self)
        record = dict(S.turn('turn-invalid', kind=[]), seq=1, at='2000-01-01T00:00:00.000Z', refs={})
        with self.assertRaises(C.TurnFrameError):
            C.validate_record(record)
        data = C.canonical(record)
        frame = C._HEADER.pack(C.MAGIC, C.CODEC_ZLIB, len(data), zlib.crc32(data), C.GENESIS)
        frame += zlib.compress(data)
        S.write_raw(log.path, 'INSERT INTO turns (seq, turn_id, frame, digest) VALUES (1, ?, ?, ?)',
                    ('turn-invalid', frame, C.frame_digest(frame)))
        self.assertEqual(S.outcome(log.resume), ('refused', 'frame_refused:kind_unknown'))
        self.assertEqual(log.fault, 'reader:frame_refused:kind_unknown')
        self.assertEqual(S.outcome(log.gc), ('refused', 'fault_latched:reader:frame_refused:kind_unknown'))

    def test_approval_identifier_stays_inline(self) -> None:
        log, _tmp = S.open_log(self, k=2, inline_threshold=1)
        log.append_turn(S.turn('turn-approval', kind='approval.open'))
        log.append_turn(S.turn('turn-end', kind='approval.close', approval='turn-approval', doc='blob'))
        self.assertEqual(log.resume().state['open_approvals'], [])
        self.assertEqual(log.verify(), 2)
        self.assertEqual(log._state['latest']['approval'], {'v': 'turn-approval'})

    def test_head_is_one_published_tuple(self) -> None:
        log, _tmp = S.open_log(self)
        start, stop = threading.Event(), threading.Event()
        observed = set()

        def reader():
            start.set()
            while not stop.is_set():
                observed.add(log.head)

        thread = threading.Thread(target=reader)
        thread.start()
        expected = {log.head}
        try:
            self.assertTrue(start.wait(10))
            for index in range(30):
                log.append_turn(S.turn(f'turn-head-{index}'))
                self.assertIs(log.head, log._head)
                expected.add(log.head)
        finally:
            stop.set()
            thread.join(10)
        self.assertFalse(thread.is_alive())
        self.assertTrue(observed)
        self.assertLessEqual(set(observed), expected)

    def test_classifier_rejects_invented_frames_and_counts(self) -> None:
        if not TOOL.exists():
            return  # The mutant copy includes only the events package; the live suite checks the tool.
        spec = importlib.util.spec_from_file_location('turnlog_check', TOOL)
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)

        class ReportCase(unittest.TestCase):
            def test_report(self):
                def cleanup():
                    self.fail('cleanup')

                self.addCleanup(cleanup)
                for index in range(2):
                    with self.subTest(index=index):
                        self.fail('subtest')

        ReportCase.__qualname__ = 'ReportCase'
        stream = io.StringIO()
        unittest.TextTestRunner(stream=stream).run(ReportCase('test_report'))
        report = stream.getvalue().encode('ascii')
        target = ReportCase('test_report').id()
        self.assertEqual(checker.classify_kill(1, b'', report, target), ('KILLED', 3))
        block = (checker.SEPARATOR + '\nFAIL: test_report (' + target + ')\n' + checker.RULE
                 + '\nTraceback (most recent call last):\n  File "test.py", line 1, in test_report\n'
                 + '    self.fail("failure")\nAssertionError: failure\n\n')
        tail = checker.RULE + '\nRan 1 test in 0.001s\n\nFAILED (failures=1)\n'
        valid = 'F\n' + block + tail
        self.assertEqual(checker.classify_kill(1, b'', valid.encode('ascii'), target), ('KILLED', 1))
        multiline = valid.replace('    self.fail("failure")',
                                  '    self.assertEqual(1,\n    ~~~~~~~~~~~~~~~~^^\n'
                                  '                     2)\n                     ^^')
        self.assertEqual(checker.classify_kill(1, b'', multiline.encode('ascii'), target), ('KILLED', 1))
        invented = valid.replace('  File "test.py", line 1, in test_report', '  not a frame')
        for bad in (invented, 'FF' + valid):
            self.assertEqual(checker.classify_kill(1, b'', bad.encode('ascii'), target)[0], 'NOT_KILLED')

    def test_no_open_handles_before_cleanup(self) -> None:
        # Left open on purpose: the fixture's cleanups must close it before its folder's check runs.
        tail, _tail_tmp = S.open_log(self, name='tail.db')
        tail.append_turn(S.turn('turn-tail', doc=DOC))
        log, tmp = S.open_log(self)
        opened, errors, dones = [], [], []
        stop = threading.Event()
        threads = []
        for _ in range(3):
            done = threading.Event()
            dones.append(done)
            threads.append(threading.Thread(target=_harness_reader, args=(log.path, opened, stop, done, errors)))
        for _ in range(2):
            done = threading.Event()
            dones.append(done)
            threads.append(threading.Thread(target=_resume_reader, args=(log, stop, done, errors)))

        def writer(number: int) -> None:
            try:
                for index in range(20):
                    payload = {'w': number, 'i': index}
                    if index % 5 == 0:
                        payload['doc'] = DOC
                    log.append_turn(S.turn(f'turn-h{number}-{index}', **payload))
            except Exception as exc:          # noqa: BLE001 - reported to the assertion
                errors.append(repr(exc))

        writers = [threading.Thread(target=writer, args=(number,)) for number in range(4)]
        for thread in threads + writers:
            thread.start()
        for thread in writers:
            thread.join(BOUND_S)
        stop.set()
        for thread in threads:
            thread.join(BOUND_S)
        self.assertEqual(errors, [])
        self.assertTrue(all(done.is_set() for done in dones))
        self.assertFalse(any(thread.is_alive() for thread in threads + writers))
        self.assertEqual(log.verify(), 80)

        # A durability fault: a commit that fails latches the log.
        durable = S.reopen(self, tmp, name='durable.db')
        durable.append_turn(S.turn('turn-d1', doc=DOC))
        with mock.patch.object(durable, '_before_commit', side_effect=OSError('disk full')):
            self.assertEqual(S.outcome(lambda: durable.append_turn(S.turn('turn-d2'))), ('refused', 'commit_failed'))
        # A reader fault: a frame added from outside that breaks the chain.
        damaged = S.reopen(self, tmp, name='damaged.db')
        damaged.append_turn(S.turn('turn-x1'))
        forged = C.encode_frame({'seq': 2, 'turn_id': 'turn-x2', 'kind': 'turn', 'at': '2026-12-14T00:00:00.000Z',
                                 'payload': {}, 'refs': {}}, b'\x01' * 32)
        S.write_raw(damaged.path, 'INSERT INTO turns (seq, turn_id, frame, digest) VALUES (2, ?, ?, ?)',
                    ('turn-x2', forged, C.frame_digest(forged)))
        self.assertEqual(S.outcome(damaged.verify)[0], 'refused')
        # Refused opens leave nothing open.
        self.assertEqual(S.outcome(lambda: T.TurnLog(log.path)), ('refused', 'turnlog_in_use'))
        junk = os.path.join(tmp.name, 'junk.db')
        with open(junk, 'wb') as handle:
            handle.write(b'not a database at all' * 10)
        self.assertEqual(S.outcome(lambda: T.TurnLog(junk)), ('refused', 'not_a_turn_log'))
        for item in (log, durable, damaged):
            item.close()

        unclosed = sum(1 for handle in opened if not handle.closed)
        problems = S.inspect(tmp.name, tmp.logs)
        S.rescue(tmp.name, tmp.logs)          # so a failure below is reported as itself, not as a removal error
        self.assertEqual((unclosed, problems), (0, []))
        self.assertEqual(len(T._OPEN), 1, 'only the tail log is open, and its fixture closes it')
        for item in (log, durable, damaged):
            for suffix in ('-wal', '-shm'):
                self.assertFalse(os.path.exists(item.path + suffix), item.path + suffix)
            moved = item.path + '.moved'
            os.replace(item.path, moved)
            os.replace(moved, item.path)

    def test_turnlog_crash_points(self) -> None:
        tmp = S.new_tmp(self)
        path = os.path.join(tmp.name, 'log.db')
        log = S.reopen(self, tmp, k=3)
        for index in range(1, 13):
            log.append_turn(S.turn(f'turn-k{index}', doc=S.big_text(5000, f'doc-{index}'), n=index))
        log.close()

        def blobs():
            return S.count(path, 'SELECT count(*) FROM blobs')

        def consistent():
            refs = 0
            check = S.reader(path)
            try:
                rows = check.execute('SELECT frame FROM turns ORDER BY seq').fetchall()
                counts = dict(check.execute('SELECT digest, count FROM refcounts').fetchall())
                orphans = check.execute('SELECT count(*) FROM blobs WHERE digest NOT IN '
                                        '(SELECT digest FROM refcounts)').fetchall()[0][0]
            finally:
                check.close()
            prev = C.GENESIS
            for (frame,) in rows:
                refs += len(C.decode_frame(frame, prev)['refs'])
                prev = C.frame_digest(frame)
            return refs == sum(counts.values()) and orphans == 0

        before = blobs()
        # A blob staged in the transaction, then the process dies before the turn's row.
        child = _run_child(path, 'blob_staged')
        self.assertEqual(child.returncode, 17, child.stderr.decode('ascii', 'replace'))
        self.assertEqual((blobs(), S.count(path, 'SELECT count(*) FROM turns')), (before, 12))
        self.assertTrue(consistent())
        # A group that dies after two of its three turns.
        child = _run_child(path, 'group_partial')
        self.assertEqual(child.returncode, 17, child.stderr.decode('ascii', 'replace'))
        again = S.reopen(self, tmp, k=3)
        self.assertEqual(S.outcome(again.verify), ('ok', 12))
        self.assertEqual(again.append_turn(S.turn('turn-k13', n=13)), 13)
        again.close()
        # A sweep that dies after its first delete.
        child = _run_child(path, 'sweep_partial')
        self.assertEqual(child.returncode, 17, child.stderr.decode('ascii', 'replace'))
        self.assertEqual(blobs(), before)
        swept = S.reopen(self, tmp, k=3)
        self.assertEqual(S.outcome(lambda: swept.read_turn(1)['payload']['doc']), ('ok', S.big_text(5000, 'doc-1')))
        result = swept.gc(retain=1)
        self.assertEqual((result['horizon'], result['snapshots_dropped']), (12, 3))
        self.assertEqual(result['swept'], before - 1)
        self.assertEqual(S.outcome(lambda: swept.read_turn(1)), ('refused', 'blob_collected'))
        resumed = swept.resume()
        self.assertEqual((resumed.seq, resumed.state['latest']['doc']), (13, S.big_text(5000, 'doc-12')))
        self.assertTrue(consistent())
        self.assertIsNone(swept.fault)
        seq, digest = swept.head
        swept.close()
        # A half-filled frame: the file is refused on open, and the refusal leaves nothing open.
        whole = C.encode_frame({'seq': seq + 1, 'turn_id': 'turn-half', 'kind': 'turn',
                                'at': '2026-12-14T00:00:00.000Z', 'payload': {'n': 1}, 'refs': {}}, digest)
        half = whole[:len(whole) // 2]
        S.write_raw(path, 'INSERT INTO turns (seq, turn_id, frame, digest) VALUES (?, ?, ?, ?)',
                    (seq + 1, 'turn-half', half, C.frame_digest(half)))
        self.assertEqual(S.outcome(lambda: T.TurnLog(path, k=3)), ('refused', 'frame_refused:frame_truncated'))
        self.assertEqual(T.open_handles(), 0)

    def test_turnlog_fault_latch(self) -> None:
        log, tmp = S.open_log(self)
        self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-l1'))), ('ok', 1))
        with mock.patch.object(log, '_before_commit', side_effect=OSError('sync failed')):
            self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-l2'))), ('refused', 'commit_failed'))
        self.assertEqual(log.fault, 'commit_failed')
        self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-l3'))),
                         ('refused', 'fault_latched:commit_failed'))
        self.assertEqual(S.outcome(log.gc), ('refused', 'fault_latched:commit_failed'))
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM turns'), 1)
        # A reader that finds the file inconsistent latches the log too.
        reader_log = S.reopen(self, tmp, name='reader.db')
        for index in range(1, 4):
            reader_log.append_turn(S.turn(f'turn-m{index}'))
        forged = C.encode_frame({'seq': 4, 'turn_id': 'turn-m4', 'kind': 'turn', 'at': '2026-12-14T00:00:00.000Z',
                                 'payload': {}, 'refs': {}}, b'\x02' * 32)
        S.write_raw(reader_log.path, 'INSERT INTO turns (seq, turn_id, frame, digest) VALUES (4, ?, ?, ?)',
                    ('turn-m4', forged, C.frame_digest(forged)))
        self.assertEqual(S.outcome(reader_log.verify), ('refused', 'frame_refused:predecessor_mismatch'))
        self.assertEqual(reader_log.fault, 'reader:frame_refused:predecessor_mismatch')
        self.assertEqual(S.outcome(lambda: reader_log.append_turn(S.turn('turn-m5'))),
                         ('refused', 'fault_latched:reader:frame_refused:predecessor_mismatch'))
        reader_log.close()
        self.assertEqual(S.outcome(lambda: T.TurnLog(reader_log.path)),
                         ('refused', 'frame_refused:predecessor_mismatch'))
        # Re-trying a turn whose persisted frame is damaged must trip the latch and block subsequent commits.
        corrupt = S.reopen(self, tmp, name='corrupt-retry.db')
        corrupt.append_turn(S.turn('turn-c1', n=1))
        conn_raw = T._open_conn(corrupt.path)
        try:
            conn_raw.execute('DROP TRIGGER turns_append_only_u')
            conn_raw.execute("UPDATE turns SET frame = substr(frame, 1, 8) WHERE turn_id = 'turn-c1'")
        finally:
            conn_raw.close()
        self.assertEqual(S.outcome(lambda: corrupt.append_turn(S.turn('turn-c1', n=1))),
                         ('refused', 'frame_refused:frame_truncated'))
        self.assertEqual(corrupt.fault, 'writer:frame_refused:frame_truncated')
        ticket = T.EffectTicket()
        self.assertEqual(S.outcome(lambda: corrupt.append_turn(S.turn('turn-c2', kind='effect'), ticket=ticket)),
                         ('refused', 'fault_latched:writer:frame_refused:frame_truncated'))
        self.assertFalse(ticket.settled)
        self.assertEqual(S.count(corrupt.path, 'SELECT count(*) FROM turns'), 1)
        corrupt.close()
        # GC must validate retained snapshot blob_digests against decoded state before sweeping any blob.
        bad_gc = S.reopen(self, tmp, name='bad-gc.db', k=1)
        bad_gc.append_turn(S.turn('turn-g1', doc=DOC))
        S.write_raw(bad_gc.path, "UPDATE snapshot SET blob_digests = '[]' WHERE seq = 1")
        self.assertEqual(S.outcome(lambda: bad_gc.gc(retain=1)), ('refused', 'gc_failed'))
        self.assertEqual(bad_gc.fault, 'gc_failed')
        self.assertEqual(S.count(bad_gc.path, 'SELECT count(*) FROM blobs'), 1)
        self.assertEqual(S.outcome(lambda: bad_gc.append_turn(S.turn('turn-g2'))),
                         ('refused', 'fault_latched:gc_failed'))
        bad_gc.close()
        # A reopened file that is whole starts unlatched.
        log.close()
        fresh = S.reopen(self, tmp)
        self.assertIsNone(fresh.fault)
        self.assertEqual(fresh.append_turn(S.turn('turn-l3')), 2)

    def test_no_bare_sqlite_connect_ast(self) -> None:
        sources = list(NEW_SOURCES) + ([TOOL] if TOOL.exists() else [])
        connects = []
        for path in sources:
            tree = ast.parse(path.read_text(encoding='ascii'), filename=str(path))
            owners = {}
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for inner in ast.walk(node):
                        owners.setdefault(id(inner), node.name)
            for node in ast.walk(tree):
                with self.subTest(path=path.name, line=getattr(node, 'lineno', 0)):
                    if isinstance(node, ast.ImportFrom):
                        self.assertNotEqual(node.module, 'sqlite3', 'no from-import of sqlite3')
                    if isinstance(node, ast.Call):
                        func = node.func
                        if isinstance(func, ast.Attribute) and func.attr == 'connect':
                            connects.append((path.name, owners.get(id(node))))
                        for keyword in node.keywords:
                            self.assertNotEqual(keyword.arg, 'ignore_cleanup_errors')
                        names = {keyword.arg for keyword in node.keywords}
                        if isinstance(func, ast.Attribute) and func.attr == 'mkdir':
                            self.assertFalse({'parents', 'mode'} <= names, 'mkdir(parents=True, mode=...)')
                    if isinstance(node, (ast.With, ast.AsyncWith)):
                        for item in node.items:
                            expr = item.context_expr
                            if isinstance(expr, ast.Call):
                                name = getattr(expr.func, 'attr', getattr(expr.func, 'id', None))
                                self.assertNotIn(name, {'connect', '_open_conn', 'closing'},
                                                 'a connection is closed in finally, never by a with block')
        self.assertEqual(connects, [('turnlog.py', '_open_conn'), ('turnlog.py', '_open_conn')])

    def test_no_network_calls_or_listeners(self) -> None:
        allowed = {'__future__', 'hashlib', 'json', 'os', 're', 'sqlite3', 'struct', 'threading', 'time', 'weakref',
                   'zlib', 'typing', 'fcntl', 'msvcrt', 'recursion_core.events'}
        for path in (EVENTS / 'turnlog.py', EVENTS / 'turn_codec.py'):
            imported = set()
            for node in ast.walk(ast.parse(path.read_text(encoding='ascii'))):
                if isinstance(node, ast.Import):
                    imported |= {alias.name for alias in node.names}
                elif isinstance(node, ast.ImportFrom):
                    imported.add(node.module)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {'__import__', 'eval', 'exec'})
            with self.subTest(path=path.name):
                self.assertLessEqual(imported, allowed)
        calls = []

        def refuse(*args, **kwargs):
            calls.append(args)
            raise OSError('no network here')

        with mock.patch.object(socket, 'socket', side_effect=refuse), \
                mock.patch.object(socket, 'create_connection', side_effect=refuse), \
                mock.patch.object(socket, 'create_server', side_effect=refuse), \
                mock.patch.object(socket, 'getaddrinfo', side_effect=refuse):
            log, _tmp = S.open_log(self)
            for index in range(12):
                log.append_turn(S.turn(f'turn-n{index}', doc=DOC))
            log.resume()
            log.gc()
            log.close()
        self.assertEqual(calls, [])

    def test_turnlog_refuses_affected_sqlite_before_creating_files(self) -> None:
        tmp = S.new_tmp(self)
        path = os.path.join(tmp.name, 'wal-bug.db')
        with mock.patch.object(sqlite3, 'sqlite_version', '3.45.1'):
            self.assertEqual(S.outcome(lambda: T.TurnLog(path)), ('refused', 'store_sqlite_wal_bug'))
        self.assertEqual(os.listdir(tmp.name), [])
        self.assertEqual(T.open_handles(), 0)

    def test_commit_and_gc_refuse_when_reader_trips_latch_before_commit(self) -> None:
        log, _tmp = S.open_log(self, k=4)
        log.append_turn(S.turn('turn-b1', doc=DOC))
        S.write_raw(log.path, 'DELETE FROM blobs')
        entered, release = threading.Event(), threading.Event()
        real_before = log._before_commit

        def pause_once():
            entered.set()
            release.wait(BOUND_S)
            real_before()

        log._before_commit = pause_once
        ticket = T.EffectTicket()
        holder = []
        worker = threading.Thread(target=lambda: holder.append(
            S.outcome(lambda: log.append_turn(S.turn('turn-eff', 'effect', op=1), ticket=ticket))))
        worker.start()
        try:
            self.assertTrue(entered.wait(BOUND_S))
            self.assertEqual(S.outcome(log.resume), ('refused', 'tail_blob_missing'))
            release.set()
            worker.join(BOUND_S)
        finally:
            release.set()
            worker.join(BOUND_S)
        self.assertEqual(holder, [('refused', 'fault_latched:reader:tail_blob_missing')])
        self.assertIsNone(ticket.seq)
        self.assertEqual(S.count(log.path, 'SELECT count(*) FROM turns'), 1)
        log.close()
        # Same race during gc() before COMMIT.
        log2, _tmp2 = S.open_log(self, k=1)
        log2.append_turn(S.turn('turn-g1', doc=DOC))
        log2.append_turn(S.turn('turn-g2', out='small'))
        entered2, release2 = threading.Event(), threading.Event()
        real_before2 = log2._before_commit

        def pause_gc():
            entered2.set()
            release2.wait(BOUND_S)
            real_before2()

        log2._before_commit = pause_gc
        holder2 = []
        worker2 = threading.Thread(target=lambda: holder2.append(S.outcome(lambda: log2.gc(retain=1))))
        worker2.start()
        try:
            self.assertTrue(entered2.wait(BOUND_S))
            log2._trip('reader:injected_fault')
            release2.set()
            worker2.join(BOUND_S)
        finally:
            release2.set()
            worker2.join(BOUND_S)
        self.assertEqual(holder2, [('refused', 'fault_latched:reader:injected_fault')])
        self.assertEqual(S.count(log2.path, 'SELECT count(*) FROM snapshot'), 2)

    def test_malformed_snapshot_refs_json_latches_store(self) -> None:
        log, _tmp = S.open_log(self, k=1)
        log.append_turn(S.turn('turn-s1', doc=DOC))
        S.write_raw(log.path, "UPDATE snapshot SET blob_digests = '[' WHERE seq = 1")
        self.assertEqual(S.outcome(log.resume), ('refused', 'snapshot_refs_corrupt'))
        self.assertEqual(log.fault, 'reader:snapshot_refs_corrupt')
        self.assertEqual(S.outcome(lambda: log.append_turn(S.turn('turn-s2', 'effect', op=1))),
                         ('refused', 'fault_latched:reader:snapshot_refs_corrupt'))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
if __name__ == '__main__':
    unittest.main()
