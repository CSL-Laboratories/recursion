"""Contracts across ``events/``: stored wire text, TBW1 frames, LZ4 blocks, the turn log, the store and the seal.

Expected values are worked out here, apart from the code under test (an LZ4 parser, a byte-at-a-time copy, a seal
rebuilt from its lines). A refusal is compared by type and reason, so a crash is a failed comparison, never a pass.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import json
import os
import struct
import sys
import sysconfig
import threading
import time
import unittest
import zlib
from collections import OrderedDict
from pathlib import Path
from unittest import mock

from recursion_core.events import compliance_export as export
from recursion_core.events import db
from recursion_core.events import turn_codec as C
from recursion_core.events import turnlog as T
from recursion_core.events.tests import turnlog_support as S
from recursion_core.events.tests.sqlite_wal_stub import setUpModule as stub_sqlite_wal
from recursion_core.plugin_security.canonical import canonical

BOUND_S = 60.0          # only ends a wait that would otherwise never end; it never decides a pass
FREE_THREADED = bool(sysconfig.get_config_var('Py_GIL_DISABLED'))
WORKERS = 6


def setUpModule() -> None:
    stub_sqlite_wal()
    if os.name == 'nt' and importlib.util.find_spec('msvcrt') is None:
        # Simulated Windows on a POSIX host has no lock module. No test here contends for the lock, so a stub serves.
        unittest.enterModuleContext(mock.patch.object(
            T, 'msvcrt', mock.Mock(spec_set=('locking', 'LK_NBLCK', 'LK_UNLCK'))))


def outcome(fn, *args, **kwargs) -> tuple:
    """('ok', value), or (the exception's type name, its detail or text)."""
    try:
        return 'ok', fn(*args, **kwargs)
    except Exception as exc:                  # noqa: BLE001 - reported to the assertion as text
        return type(exc).__name__, getattr(exc, 'detail', '') or str(exc)


def framed(reason: str) -> tuple:
    return 'TurnFrameError', reason


def refused(reason: str) -> tuple:
    return 'TurnLogRefusal', reason


def nested(levels: int):
    return [nested(levels - 1)] if levels else 0


def record(seq: int = 1, **payload) -> dict:
    return {'seq': seq, 'turn_id': f'turn-{seq}', 'kind': 'turn', 'at': '2026-12-14T08:30:00.250Z',
            'payload': payload, 'refs': {}}


def event(**payload) -> dict:
    return {'session_id': 'ses-a', 'run_id': None, 'turn_id': None, 'type': 'stop.requested', 'source': 'core',
            'trust': 'trusted', 'payload': payload}


def extension(value: int) -> bytes:
    return b'' if value < 15 else b'\xff' * ((value - 15) // 255) + bytes([(value - 15) % 255])


def block(literals: bytes, offset: int, length: int, tail: bytes) -> bytes:
    """One LZ4 block built by hand: literals, one match, then at most 14 last literals."""
    head = bytes([min(len(literals), 15) << 4 | min(length - 4, 15)]) + extension(len(literals)) + literals
    return head + struct.pack('<H', offset) + extension(length - 4) + bytes([len(tail) << 4]) + tail


def matches(packed: bytes) -> tuple:
    """([(match start, offset)], how many last literals) of a well-formed LZ4 block, read by a parser of its own."""
    def size_from(nibble: int, pos: int) -> tuple:
        more = nibble == 15
        while more:
            nibble, more, pos = nibble + packed[pos], packed[pos] == 255, pos + 1
        return nibble, pos
    found, pos, made = [], 0, 0
    while True:
        token = packed[pos]
        literals, pos = size_from(token >> 4, pos + 1)
        pos, made = pos + literals, made + literals
        if pos == len(packed):
            return found, literals
        found.append((made, struct.unpack_from('<H', packed, pos)[0]))
        length, pos = size_from(token & 15, pos + 2)
        made += length + 4


def dsse_line(number: int) -> bytes:
    body = base64.b64encode(json.dumps({'n': f'{number:04}'}).encode('ascii'))
    return b'{"payload":"%s","payloadType":"application/vnd.in-toto+json","signatures":[]}\n' % body


def reference_seal(lines: list) -> dict:
    digests = [hashlib.sha256(line).hexdigest() for line in lines]
    out = {'first_digest': digests[0] if digests else None, 'last_digest': digests[-1] if digests else None,
           'line_count': len(digests)}
    text = json.dumps({**out, 'ordered_line_digests': digests}, sort_keys=True, separators=(',', ':'))
    return {**out, 'predicateType': 'https://in-toto.io/attestation/scai/attribute-report/v0.3',
            'seal': hashlib.sha256(text.encode('ascii')).hexdigest()}


def wait_until(ready) -> None:
    limit = time.monotonic() + BOUND_S
    while not ready() and time.monotonic() < limit:
        time.sleep(0.001)


def raw_rows(path: str, sql: str) -> list:
    with contextlib.closing(S.reader(path)) as handle:
        return handle.execute(sql).fetchall()


def open_store(case):
    store = db.FakeStore(clock=lambda: 1.5)
    case.addCleanup(lambda: case.assertFalse(os.path.exists(os.path.dirname(store.path))))
    case.addCleanup(store._finalizer)
    case.addCleanup(store.close)
    return store


class WireTextTests(unittest.TestCase):
    def test_wire_text_is_sorted_compact_and_bounded_in_depth(self) -> None:
        value = {'b': [True, None, -1.5], 'a': {'z': '\u00e9"', 'Z': 2 ** 70}}
        self.assertEqual(outcome(db._wire, value),
                         ('ok', '{"a":{"Z":1180591620717411303424,"z":"\u00e9\\""},"b":[true,null,-1.5]}'))
        self.assertEqual(outcome(db._wire, nested(64)), ('ok', '[' * 64 + '0' + ']' * 64))
        self.assertEqual(outcome(db._wire, nested(65)), ('ValueError', 'value_too_deep'))

    def test_envelope_copy_runs_no_code_of_a_subclass_or_its_metaclass(self) -> None:
        calls = []

        def loud(name):
            return lambda self, *args: (calls.append(name), getattr(dict, name)(self, *args))[1]

        class Meta(type):
            def __getattribute__(cls, name):
                calls.append('meta:' + name)
                return super().__getattribute__(name)

            def __instancecheck__(cls, obj):
                calls.append('instancecheck')
                return False
        names = ('copy', 'keys', 'items', 'get', '__getitem__', '__contains__', '__len__')
        trap = Meta('Trap', (dict,), {name: loud(name) for name in names})(event(n=1))
        calls.clear()
        got = outcome(db._envelope, trap)
        self.assertEqual((got, calls), (('ok', event(n=1)), []))
        self.assertIs(type(got[1]), dict)

    def test_guarded_class_metaclass_and_construction(self) -> None:
        made = []

        class Plain:
            def __init__(self, tag):
                made.append(tag)
        guarded = export._wrap(Plain)
        narrower = type('Narrower', (guarded,), {})
        before = Plain('before')
        self.assertEqual([isinstance(before, kind) for kind in (guarded, narrower)], [True, False])
        self.assertEqual([isinstance(narrower('sub'), kind) for kind in (Plain, guarded, narrower)], [True] * 3)
        self.assertNotIsInstance(object(), guarded)
        with export._offline_egress_guard():
            inside = outcome(guarded, 'inside')
        self.assertEqual(inside, ('ComplianceExportError', 'offline bundle operation'))
        self.assertEqual(outcome(guarded, 'after')[0], 'ok')
        self.assertEqual(made, ['before', 'sub', 'sub', 'sub', 'after'])


class FrameTests(unittest.TestCase):
    def test_every_truncated_prefix_is_refused(self) -> None:
        kept = record(text='abcd' * 20)
        for codec, empty_body in ((C.CODEC_ZLIB, 'frame_truncated'), (C.CODEC_LZ4, 'lz4_truncated')):
            with self.subTest(codec=codec):
                frame = C.encode_frame(kept, C.GENESIS, codec)
                got = [outcome(C.decode_frame, frame[:size], C.GENESIS) for size in range(len(frame))]
                self.assertEqual(got[:46], [framed('frame_truncated')] * 45 + [framed(empty_body)])
                self.assertEqual({kind for kind, _ in got}, {'TurnFrameError'})
                self.assertTrue(codec == C.CODEC_LZ4 or {reason for _, reason in got} == {'frame_truncated'})
                self.assertEqual(outcome(C.decode_frame, frame, C.GENESIS), ('ok', kept))

    def test_one_flipped_bit_never_yields_another_record(self) -> None:
        kept = record(text='abcd' * 6 + 'the turn log', n=1234567)
        frame = C.encode_frame(kept, C.GENESIS, C.CODEC_LZ4)
        fixed = [(range(4), 'frame_magic'), (range(4, 5), 'codec_unknown'), (range(9, 13), 'crc_mismatch'),
                 (range(13, 45), 'predecessor_mismatch')]
        strays = []
        for index in range(len(frame)):
            reasons = [reason for span, reason in fixed if index in span]
            for bit in range(8):
                damaged = frame[:index] + bytes([frame[index] ^ 1 << bit]) + frame[index + 1:]
                got = outcome(C.decode_frame, damaged, C.GENESIS)
                harmless = index >= C.HEADER_SIZE and got == ('ok', kept)
                if not harmless and (got[0] != 'TurnFrameError' or reasons and got[1] != reasons[0]):
                    strays.append((index, bit, got))
        self.assertEqual(strays, [])

    def test_declared_length_bounds_the_decompression(self) -> None:
        cases = [('a small claim over a 4 MiB body', zlib.compress(bytes(4 << 20)), 10, 'frame_truncated'),
                 ('the largest claim', zlib.compress(b'{}'), 16 << 20, 'frame_length_mismatch'),
                 ('one byte past it', zlib.compress(b'{}'), (16 << 20) + 1, 'frame_too_large'),
                 ('bytes after the stream', zlib.compress(b'{}') + b'\0', 2, 'frame_truncated'),
                 ('not a zlib stream', b'\xff' * 9, 2, 'frame_corrupt')]
        for label, body, length, reason in cases:
            with self.subTest(label):
                frame = struct.pack('<4sBII32s', b'TBW1', 1, length, 0, bytes(32)) + body
                self.assertEqual(outcome(C.decode_frame, frame, C.GENESIS), framed(reason))

    def test_record_limits_are_exact(self) -> None:
        ref = {'sha256': '0' * 64, 'size': 16 << 20}
        wide = record(**{f'f{index}': index for index in range(60)})
        cases = [(record(v=nested(31)), None), (record(v=nested(32)), 'value_too_deep'),
                 (record(low=-2 ** 63, high=2 ** 63 - 1), None), (record(high=2 ** 63), 'int_out_of_range'),
                 (dict(wide, refs={f'r{index}': ref for index in range(4)}), None),
                 (dict(wide, refs={f'r{index}': ref for index in range(5)}), 'too_many_fields'),
                 (dict(record(), refs={'doc': dict(ref, size=(16 << 20) + 1)}), 'ref_size_invalid')]
        for value, reason in cases:
            with self.subTest(reason=reason):
                got = outcome(lambda kept=value: C.decode_frame(C.encode_frame(kept, C.GENESIS), C.GENESIS))
                self.assertEqual(got, ('ok', value) if reason is None else framed(reason))


class Lz4BlockTests(unittest.TestCase):
    def test_overlapping_match_equals_a_byte_at_a_time_copy(self) -> None:
        for offset in range(1, 20):
            for length in range(4, 64):
                literals = bytes(range(65, 65 + offset))
                expected = bytearray(literals)
                for _ in range(length):
                    expected.append(expected[-offset])
                expected += b'final'
                got = outcome(C.lz4_block_decompress, block(literals, offset, length, b'final'), len(expected))
                self.assertEqual(got, ('ok', bytes(expected)), (offset, length))

    def test_corrupt_blocks_are_refused_by_reason(self) -> None:
        cases = [('', 0, 'lz4_truncated'), ('f0', 99, 'lz4_truncated'), ('f0ff', 999, 'lz4_truncated'),
                 ('40616263', 4, 'lz4_overrun'), ('4061626364', 3, 'lz4_overrun'),
                 ('4061626364', 5, 'lz4_size_mismatch'), ('406162636401', 32, 'lz4_truncated'),
                 ('40616263640000', 32, 'lz4_bad_offset'), ('40616263640500', 32, 'lz4_bad_offset'),
                 ('4f616263640400', 99, 'lz4_truncated'), ('4f616263640400ff', 999, 'lz4_truncated'),
                 ('10610100', 4, 'lz4_overrun'), ('10610100', 5, 'lz4_truncated')]
        for text, size, reason in cases:
            with self.subTest(block=text, size=size):
                self.assertEqual(outcome(C.lz4_block_decompress, bytes.fromhex(text), size), framed(reason))

    def test_encoder_keeps_the_end_of_block_rules(self) -> None:
        found = 0
        for unit in (b'\0', b'ab', b'abcd', b'abcdefg'):
            for size in range(90):
                data = (unit * 90)[:size]
                packed = C.lz4_block_compress(data)
                starts, last = matches(packed)
                found += len(starts)
                self.assertEqual(outcome(C.lz4_block_decompress, packed, size), ('ok', data))
                if starts:
                    self.assertGreaterEqual(last, 5, (unit, size))
                    self.assertLessEqual(max(start for start, _ in starts), size - 12, (unit, size))
        self.assertGreater(found, 200)

    def test_match_offset_stops_at_65535(self) -> None:
        for distance, longest in ((65535, 65535), (65536, 1)):
            data = bytes(range(1, 17)).ljust(distance, b'\0') + bytes(range(1, 17)) + b'last literals'
            with self.subTest(distance=distance):
                kind, packed = outcome(C.lz4_block_compress, data)
                self.assertEqual(kind, 'ok')
                self.assertEqual(max(offset for _, offset in matches(packed)[0]), longest)
                self.assertEqual(outcome(C.lz4_block_decompress, packed, len(data)), ('ok', data))


class TurnLogTests(unittest.TestCase):
    def verified_copy(self, tmp, source: str, name: str, edits, k: int) -> tuple:
        """A closed log is copied and edited: the refusal to open the copy, or ('ok', the outcome of its full scan)."""
        path = os.path.join(tmp.name, name + '.db')
        Path(path).write_bytes(Path(source).read_bytes())
        for sql, params in (('DROP TRIGGER turns_append_only_u', ()), ('DROP TRIGGER turns_append_only_d', ()), *edits):
            S.write_raw(path, sql, params)

        def work():
            with contextlib.closing(T.TurnLog(path, k=k)) as log:
                return outcome(log.verify)
        got = outcome(work)
        os.replace(path, path + '.free')              # Windows refuses this while a handle is open
        return got

    def test_rows_form_one_gapless_hash_chain(self) -> None:
        log, _tmp = S.open_log(self, k=2, codec='lz4')
        got = [outcome(log.append_turns, [S.turn(f'turn-{n}', n=n) for n in batch]) for batch in ((1,), (2, 3, 1), (4,))]
        self.assertEqual(got, [('ok', [1]), ('ok', [2, 3, 1]), ('ok', [4])])
        rows = raw_rows(log.path, 'SELECT seq, turn_id, frame, digest FROM turns ORDER BY seq')
        self.assertEqual([row[:2] for row in rows], [(n, f'turn-{n}') for n in range(1, 5)])
        previous = bytes(32)
        for *_, frame, digest in rows:
            self.assertEqual((frame[13:45], digest), (previous, hashlib.sha256(frame).digest()))
            previous = digest
        self.assertEqual(log.head, (4, previous))

    def test_refused_batch_leaves_order_and_snapshot_untouched(self) -> None:
        log, _tmp = S.open_log(self, k=6)
        log.append_turns([S.turn(f'turn-{name}', 'approval.open') for name in 'abc'])
        head = log.head
        batch = [S.turn('turn-new', leak=1), S.turn('turn-close', 'approval.close', approval='turn-a'),
                 S.turn('turn-b', 'approval.open', other=1)]
        self.assertEqual(outcome(log.append_turns, batch), ('TurnConflict', 'turn_id_conflict'))
        self.assertEqual(log.head, head)
        self.assertEqual([outcome(log.append_turn, S.turn(f'turn-{n}', n=n)) for n in (4, 5, 6)],
                         [('ok', 4), ('ok', 5), ('ok', 6)])
        self.assertEqual(outcome(log.verify), ('ok', 6))
        self.assertEqual(outcome(lambda: log.resume().state),
                         ('ok', {'count': 6, 'kinds': {'approval.open': 3, 'turn': 3}, 'latest': {'n': 6},
                                 'open_approvals': ['turn-a', 'turn-b', 'turn-c']}))

    def test_tampered_rows_refuse_a_reopen_by_reason(self) -> None:
        log, tmp = S.open_log(self, k=50)
        log.append_turns([S.turn(f'turn-{n}', n=n) for n in range(1, 5)])
        log.close()
        move = 'UPDATE turns SET seq = ? WHERE seq = ?'
        cases = [('intact', [], ('ok', ('ok', 4))),
                 ('reordered', [(move, (99, 2)), (move, (2, 3)), (move, (3, 99))],
                  refused('frame_refused:predecessor_mismatch')),
                 ('gap', [('DELETE FROM turns WHERE seq = 2', ())], refused('chain_gap')),
                 ('digest', [('UPDATE turns SET digest = zeroblob(32) WHERE seq = 4', ())],
                  refused('frame_digest_mismatch')),
                 ('renamed', [("UPDATE turns SET turn_id = 'turn-x' WHERE seq = 4", ())], refused('frame_row_mismatch')),
                 ('torn', [('UPDATE turns SET frame = substr(frame, 1, length(frame) - 1) WHERE seq = 4', ())],
                  refused('frame_refused:frame_truncated'))]
        for label, edits, expected in cases:
            with self.subTest(label):
                self.assertEqual(self.verified_copy(tmp, log.path, label, edits, 50), expected)

    def test_lost_tail_latches_until_the_log_is_reopened(self) -> None:
        log, tmp = S.open_log(self, k=50)
        log.append_turns([S.turn(f'turn-{n}', n=n) for n in (1, 2, 3)])
        S.write_raw(log.path, 'DROP TRIGGER turns_append_only_d')
        S.write_raw(log.path, 'DELETE FROM turns WHERE seq = 3')
        self.assertEqual(outcome(log.verify), refused('chain_truncated'))
        self.assertEqual(outcome(log.append_turn, S.turn('turn-4')), refused('fault_latched:reader:chain_truncated'))
        log.close()
        again = S.reopen(self, tmp, k=50)
        self.assertEqual((again.head[0], again.fault), (2, None))
        self.assertEqual(outcome(again.append_turn, S.turn('turn-4')), ('ok', 3))
        self.assertEqual(outcome(again.verify), ('ok', 3))

    def test_damaged_side_blob_is_never_returned(self) -> None:
        log, _tmp = S.open_log(self, inline_threshold=64)
        log.append_turns([S.turn('turn-1', doc='a' * 64), S.turn('turn-2', note='b' * 63)])
        self.assertEqual(outcome(lambda: log.read_turn(1)['payload']), ('ok', {'doc': 'a' * 64}))
        S.write_raw(log.path, 'UPDATE blobs SET bytes = ?', (b'a' * 63 + b'b',))
        self.assertEqual(outcome(lambda: log.read_turn(1)['payload']), refused('blob_digest_mismatch'))
        self.assertEqual(outcome(lambda: log.resume().state), refused('blob_digest_mismatch'))
        self.assertEqual(log.fault, 'reader:blob_digest_mismatch')

    def test_damaged_snapshot_is_refused_by_reason(self) -> None:
        log, tmp = S.open_log(self, k=2)
        log.append_turns([S.turn(f'turn-{n}', n=n) for n in range(1, 5)])
        log.close()
        older, newer = (bytes(row[0]) for row in raw_rows(log.path, 'SELECT state FROM snapshot ORDER BY seq'))
        forged = json.loads(zlib.decompress(newer))
        forged['state']['latest']['n'] = {'v': 5}
        state = 'UPDATE snapshot SET state = ? WHERE seq = 4'
        cases = [('intact', [], ('ok', ('ok', 4))),
                 ('trailing', [(state, (newer + b'\0',))], refused('snapshot_corrupt')),
                 ('torn', [(state, (newer[:-1],))], refused('snapshot_corrupt')),
                 ('stale', [(state, (older,))], refused('snapshot_head_mismatch')),
                 ('refs', [("UPDATE snapshot SET blob_digests = '[\"00\"]'", ())], refused('snapshot_refs_mismatch')),
                 ('forged', [(state, (zlib.compress(C.canonical(forged)),))],
                  ('ok', refused('snapshot_state_mismatch')))]
        for label, edits, expected in cases:
            with self.subTest(label):
                self.assertEqual(self.verified_copy(tmp, log.path, label, edits, 2), expected)

    def test_collection_keeps_every_reachable_text(self) -> None:
        log, _tmp = S.open_log(self, k=2, inline_threshold=64)
        for n, name in enumerate(('doc', 'doc', 'doc', 'other', 'late'), 1):
            log.append_turn(S.turn(f'turn-{n}', **{name: str(n) * 64}))
        self.assertEqual(outcome(log.gc, retain=1),
                         ('ok', {'swept': 2, 'kept': 3, 'snapshots_dropped': 1, 'horizon': 4}))
        got = [outcome(lambda seq=seq: log.read_turn(seq)['payload']) for seq in range(1, 6)]
        self.assertEqual(got, [refused('blob_collected')] * 2 + [('ok', {'doc': '3' * 64}), ('ok', {'other': '4' * 64}),
                                                                 ('ok', {'late': '5' * 64})])
        self.assertEqual((outcome(log.verify), log.fault), (('ok', 5), None))


class StoreTests(unittest.TestCase):
    def test_failed_commit_publishes_nothing_and_frees_the_store(self) -> None:
        store, seen = open_store(self), []

        def attempt(*events):
            with store.transaction() as tx:
                return [tx.append(item) for item in events]
        store.subscribe(lambda events: [item['payload'].clear() for item in events])
        store.subscribe(lambda events: seen.append([(item['seq'], item['payload']) for item in events]))
        store.fail_commit = True
        self.assertEqual(outcome(attempt, event(n=1)), ('OSError', 'the commit failed'))
        self.assertEqual((seen, store.events, store.commits, store.rollbacks), ([], [], 0, 1))
        store.fail_commit = False
        self.assertEqual(outcome(attempt, event(n=2), event(n=3)), ('ok', [1, 2]))
        self.assertEqual(seen, [[(1, {'n': 2}), (2, {'n': 3})]])


class SealTests(unittest.TestCase):
    def test_streamed_seal_equals_one_rebuilt_from_its_lines(self) -> None:
        for count in (0, 1, 2, 3, 40):
            with self.subTest(count=count):
                lines = [dsse_line(number) for number in range(count)]
                self.assertEqual(outcome(export._compute_seal, b''.join(lines)), ('ok', reference_seal(lines)))

    def test_every_swap_drop_and_repeat_changes_the_seal(self) -> None:
        lines = [dsse_line(number) for number in range(8)]
        orders = [lines] + [lines[:n] + [lines[n + 1], lines[n]] + lines[n + 2:] for n in range(7)]
        orders += [lines[:n] + lines[n + 1:] for n in range(8)] + [lines[:n] + lines[n - 1:] for n in range(1, 9)]
        seals = [outcome(export._compute_seal, b''.join(order)) for order in orders]
        self.assertEqual({kind for kind, _ in seals}, {'ok'})
        self.assertEqual(len({summary['seal'] for _, summary in seals}), 24)

    def test_reordered_bundle_is_refused_with_its_hashes_rewritten(self) -> None:
        folder = export.export_bundle('run-1', Path(S.new_tmp(self).name), events=[{'n': n} for n in range(5)])
        manifest = json.loads((folder / 'MANIFEST.json').read_bytes())

        def rewrite(name, raw):
            (folder / name).write_bytes(raw)
            manifest['files'][name] = export._metadata({name: raw})[name]
            (folder / 'MANIFEST.json').write_bytes(canonical(manifest))
            got = outcome(export.verify_bundle, folder, clock=lambda: 0.0, allow_unsigned=not export._signing_available())
            return got if got[0] != 'ok' else ('ok', got[1]['seal'])
        lines = (folder / 'attestations.intoto.jsonl').read_bytes().splitlines(keepends=True)
        self.assertEqual(rewrite('attestations.intoto.jsonl', b''.join(lines)), ('ok', reference_seal(lines)['seal']))
        lines[2], lines[3] = lines[3], lines[2]
        self.assertEqual(rewrite('attestations.intoto.jsonl', b''.join(lines)),
                         ('ComplianceExportError', 'ordered line seal'))
        self.assertEqual(rewrite('scai_seal.json', canonical(reference_seal(lines))),
                         ('ComplianceExportError', 'closing statement'))


class ParallelTests(unittest.TestCase):
    """The same contracts with every worker released at once; on a free-threaded build the GIL is and stays off."""

    def setUp(self) -> None:
        if FREE_THREADED:
            self.assertIs(sys._is_gil_enabled(), False, 'run the free-threaded build with its GIL off')
            self.addCleanup(lambda: self.assertIs(sys._is_gil_enabled(), False))

    def together(self, work, meanwhile=lambda: None) -> list:
        start, results = threading.Barrier(WORKERS), [None] * WORKERS

        def run(number: int) -> None:
            start.wait(BOUND_S)
            results[number] = outcome(work, number)
        threads = [threading.Thread(target=run, args=(number,), daemon=True) for number in range(WORKERS)]
        for thread in threads:
            thread.start()
        meanwhile()
        for thread in threads:
            thread.join(BOUND_S)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        return results

    def test_parallel_chains_equal_the_serial_bytes(self) -> None:
        def chain(number: int) -> list:
            frames, previous = [], C.GENESIS
            for seq in range(1, 13):
                value = record(seq, text=f'worker {number} turn {seq} ' * (seq * 4))
                frames.append(C.encode_frame(value, previous, 1 + seq % 2))
                if C.decode_frame(frames[-1], previous) != value:
                    raise ValueError(f'frame {seq} decodes to another record')
                previous = hashlib.sha256(frames[-1]).digest()
            return frames
        serial = [outcome(chain, number) for number in range(WORKERS)]
        self.assertEqual([kind for kind, _ in serial], ['ok'] * WORKERS)
        self.assertEqual(self.together(chain), serial)

    def test_parallel_producers_share_one_chain(self) -> None:
        log, _tmp = S.open_log(self, k=5)
        held = threading.Event()

        def hold() -> None:
            if not held.is_set():
                held.set()
                wait_until(lambda: len(log._queue) == WORKERS)
        # The writer is held in the gate turn's commit until every producer waits, so its next group is all of them.
        log._before_commit = hold
        gate = threading.Thread(target=log.append_turn, args=(S.turn('turn-gate'),), daemon=True)
        gate.start()
        self.assertTrue(held.wait(BOUND_S))
        results = self.together(lambda number: [log.append_turn(S.turn(f'turn-{number}-{n}', n=n)) for n in range(6)])
        self.assertEqual([kind for kind, _ in results], ['ok'] * WORKERS)
        self.assertEqual([seqs == sorted(seqs) for _, seqs in results], [True] * WORKERS)
        named = {1: 'turn-gate'} | {seq: f'turn-{number}-{n}'
                                    for number, (_, seqs) in enumerate(results) for n, seq in enumerate(seqs)}
        self.assertEqual(sorted(named), list(range(1, 6 * WORKERS + 2)))
        self.assertEqual(dict(raw_rows(log.path, 'SELECT seq, turn_id FROM turns')), named)
        self.assertEqual(log.commit_trace[1][:3], ('append', 2, WORKERS + 1))
        self.assertEqual(outcome(log.verify), ('ok', 6 * WORKERS + 1))

    def test_ready_group_gives_each_caller_its_own_sequence(self) -> None:
        store = open_store(self)
        holder = store.transaction()
        holder.__enter__()

        def release() -> None:
            wait_until(lambda: len(store._ready[0]) == WORKERS)
            holder.__exit__(None, None, None)
        results = self.together(lambda number: store.commit_ready([event(by=number), event(by=number)]), release)
        kept = {item['seq']: item['payload']['by'] for item in store.events}
        self.assertEqual([[kept.get(seq) for seq in seqs] for _, seqs in results], [[n, n] for n in range(WORKERS)])
        self.assertEqual((sorted(kept), store.commits), (list(range(1, 2 * WORKERS + 1)), 2))

    def test_parallel_seals_stay_bound_to_their_bytes(self) -> None:
        batches = [[dsse_line(number), dsse_line(number + 1)] for number in range(20)]
        expected = [reference_seal(lines) for lines in batches]

        def work(number: int) -> list:
            order = [(number * 3 + step) % 20 for step in range(20)]
            got = {index: export._seal(b''.join(batches[index])) for index in order}
            return [got[index] for index in range(20)]
        with mock.patch.object(export, '_line_summaries', OrderedDict()) as cache:
            self.assertEqual(self.together(work), [('ok', expected)] * WORKERS)
            self.assertEqual(len(cache), 16)
            export._seal(b''.join(batches[0]))['seal'] = 'changed by a caller'
            self.assertEqual(export._seal(b''.join(batches[0])), expected[0])


if __name__ == '__main__':
    unittest.main()
