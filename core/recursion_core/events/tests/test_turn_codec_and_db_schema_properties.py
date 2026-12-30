"""Deterministic TBW1 and event-store properties using only disposable data."""

from __future__ import annotations

import hashlib
import json
import random
import sqlite3
import struct
import tempfile
import unittest
import zlib
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

from recursion_core.events import db, turn_codec as codec, turnlog


AT = '2000-02-29T23:59:59.999Z'
LOW, HIGH = -(1 << 63), (1 << 63) - 1
TEXT = ('', '"\\\n\t\x00', '\u00e9', 'e\u0301', '\u6c34', '\U0001f680', '\u2028\u2029', '\U0010ffff')
SCALARS = (None, False, True, LOW, HIGH, -1, 0, 1, -0.0, 5e-324, 1.7976931348623157e308, *TEXT)


def _values():
    """Include every boundary, then mix reproducible nested values and Unicode keys."""
    yield from SCALARS
    yield {key: list(SCALARS) for key in reversed(TEXT)}
    rng = random.Random(238)

    def draw(depth):
        if depth and rng.randrange(2):
            if rng.randrange(2):
                return [draw(depth - 1) for _ in range(rng.randrange(5))]
            return {key: draw(depth - 1) for key in rng.sample(TEXT, rng.randrange(5))}
        return rng.choice((rng.choice(SCALARS), rng.randint(LOW, HIGH), rng.uniform(-1e20, 1e20)))

    for _ in range(64):
        yield [draw(4), draw(4)]


def _reverse(value):
    if isinstance(value, dict):
        return {key: _reverse(value[key]) for key in reversed(value)}
    if isinstance(value, list):
        return [_reverse(item) for item in value]
    return value


def _nested(levels, leaf=None):
    for i in range(levels):
        leaf = [leaf] if i % 2 else {'inner': leaf}
    return leaf


def _cycles():
    array = []
    array.append(array)
    obj = {}
    obj['back'] = [obj]
    return array, obj


def _record(**changes):
    return dict(seq=1, turn_id='turn-1', kind='turn', at=AT, payload={}, refs={}) | changes


def _json(value, *, ascii_only=False):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=ascii_only, allow_nan=False)


def _frame(data, previous=codec.GENESIS):
    """Supply a valid header and checksum even for JSON the encoder would refuse."""
    return struct.pack('<4sBII32s', b'TBW1', 1, len(data), zlib.crc32(data), previous) + zlib.compress(data)


class TurnProperties(unittest.TestCase):
    def test_canonical_chains_across_codecs_and_key_orders(self):
        kinds = ('turn', 'effect', 'approval.open', 'approval.close')
        links = {codec.CODEC_ZLIB: codec.GENESIS, codec.CODEC_LZ4: codec.GENESIS}
        for seq, value in enumerate(_values(), 1):
            record = _record(seq=seq, turn_id=f'turn-{seq}', kind=kinds[seq % len(kinds)],
                             payload={'z': value, 'a': [True, 1, 1.0]},
                             refs={'blob': {'size': seq, 'sha256': f'{seq:064x}'}})
            expected = _json(record, ascii_only=True).encode('ascii')
            reversed_record = _reverse(record)
            self.assertEqual(codec.canonical(reversed_record), expected)
            for method, previous in links.items():
                with self.subTest(seq=seq, method=method):
                    frame = codec.encode_frame(record, previous, method)
                    self.assertEqual(frame, codec.encode_frame(reversed_record, previous, method))
                    header = struct.unpack_from('<4sBII32s', frame)
                    self.assertEqual(header, (b'TBW1', method, len(expected), zlib.crc32(expected), previous))
                    decoded = codec.decode_frame(memoryview(frame), previous)
                    self.assertEqual(decoded, record)
                    self.assertEqual(_json(decoded, ascii_only=True).encode('ascii'), expected)
                    self.assertEqual(codec.encode_frame(decoded, previous, method), frame)
                    links[method] = hashlib.sha256(frame).digest()
                    self.assertEqual(codec.frame_digest(frame), links[method])

    def test_invalid_links_and_header_fields(self):
        first = codec.encode_frame(_record(), codec.GENESIS)
        previous = codec.frame_digest(first)
        for seq, link in ((1, previous), (2, codec.GENESIS)):
            with self.subTest(seq=seq):
                record = _record(seq=seq)
                self.assertRaisesRegex(codec.TurnFrameError, '^genesis_mismatch$', codec.encode_frame, record, link)
                frame = _frame(codec.canonical(record), link)
                self.assertRaisesRegex(codec.TurnFrameError, '^genesis_mismatch$', codec.decode_frame, frame, link)
        for method in (codec.CODEC_ZLIB, codec.CODEC_LZ4):
            frame = codec.encode_frame(_record(seq=2), previous, method)
            for offset, reason in ((0, 'frame_magic'), (9, 'crc_mismatch'), (13, 'predecessor_mismatch')):
                with self.subTest(method=method, offset=offset):
                    changed = bytearray(frame)
                    changed[offset] ^= 1
                    self.assertRaisesRegex(codec.TurnFrameError, f'^{reason}$', codec.decode_frame, changed, previous)
            oversized = frame[:5] + struct.pack('<I', codec.MAX_LENGTH + 1) + frame[9:]
            self.assertRaisesRegex(codec.TurnFrameError, '^frame_too_large$', codec.decode_frame, oversized, previous)

    def test_rejects_noncanonical_and_ambiguous_nested_json(self):
        data = codec.canonical(_record(payload={'obj': {'b': 2, 'a': '\u00e9'}}))
        pair = b'"a":"\\u00e9","b":2'
        for replacement, reason in (
            (b'"b":2,"a":"\\u00e9"', 'not_canonical'),
            (b'"a":"\\u00E9","b":2', 'not_canonical'),
            (b'"a":"\xc3\xa9","b":2', 'json_not_ascii'),
            (b'"a":0,"\\u0061":1', 'duplicate_key'),
            (b'"a":1e999', 'float_not_finite'),
        ):
            with self.subTest(replacement=replacement):
                frame = _frame(data.replace(pair, replacement))
                self.assertRaisesRegex(codec.TurnFrameError, f'^{reason}$', codec.decode_frame, frame, codec.GENESIS)

    def assert_refused_both_ways(self, record, reason):
        with self.assertRaises(codec.TurnFrameError) as caught:
            codec.encode_frame(record, codec.GENESIS)
        self.assertEqual(caught.exception.reason, reason)
        data = _json(record, ascii_only=True).encode('ascii')
        with self.assertRaises(codec.TurnFrameError) as caught:
            codec.decode_frame(_frame(data), codec.GENESIS)
        self.assertEqual(caught.exception.reason, reason)

    def test_sequence_and_nested_integer_boundaries(self):
        for seq in (1, 2, HIGH - 1, HIGH):
            link = codec.GENESIS if seq == 1 else b'x' * 32
            record = _record(seq=seq, payload={'edges': [LOW, LOW + 1, HIGH - 1, HIGH]})
            self.assertEqual(codec.decode_frame(codec.encode_frame(record, link), link), record)
        for seq in (False, True, 1.0, '1', None):
            with self.subTest(seq=seq):
                self.assert_refused_both_ways(_record(seq=seq), 'seq_not_an_int')
        for seq in (-1, 0, HIGH + 1, 1 << 100):
            with self.subTest(seq=seq):
                self.assert_refused_both_ways(_record(seq=seq), 'seq_out_of_range')
        for value in (LOW - 1, HIGH + 1, -(1 << 100), 1 << 100):
            with self.subTest(value=value):
                self.assert_refused_both_ways(_record(payload={'x': _nested(4, value)}), 'int_out_of_range')

    def test_nonfinite_numbers_never_cross_the_wire(self):
        for token in ('NaN', 'Infinity', '-Infinity'):
            with self.subTest(token=token):
                record = _record(payload={'x': _nested(3, float(token))})
                self.assertRaisesRegex(codec.TurnFrameError, '^float_not_finite$',
                                       codec.encode_frame, record, codec.GENESIS)
                self.assertRaises(ValueError, codec.canonical, record)
                data = json.dumps(record, sort_keys=True, separators=(',', ':')).encode('ascii')
                self.assertRaisesRegex(codec.TurnFrameError, '^json_constant_refused$',
                                       codec.decode_frame, _frame(data), codec.GENESIS)

    def test_payload_depth_counts_from_one_and_cycles_are_bounded(self):
        self.assertEqual(codec.MAX_DEPTH, 32)
        shared = _nested(codec.MAX_DEPTH - 1)
        record = _record(payload={'a': shared, 'b': shared})
        self.assertEqual(codec.decode_frame(codec.encode_frame(record, codec.GENESIS), codec.GENESIS), record)
        self.assert_refused_both_ways(_record(payload={'x': [shared]}), 'value_too_deep')
        for cycle in _cycles():
            self.assertRaisesRegex(codec.TurnFrameError, '^value_too_deep$',
                                   codec.encode_frame, _record(payload={'x': cycle}), codec.GENESIS)

    def test_unicode_values_and_nested_keys_do_not_relax_field_names(self):
        nested = {'\u00e9': 'e\u0301', 'e\u0301': '\u00e9', '\U0001f680': ['\ud800', '\udfff']}
        record = _record(payload={'a' * 32: nested})
        data = codec.canonical(record)
        self.assertTrue(data.isascii())
        self.assertIn(b'\\ud83d\\ude80', data)
        self.assertEqual(codec.decode_frame(codec.encode_frame(record, codec.GENESIS), codec.GENESIS), record)
        for name in ('', 'a' * 33, '\u00e9', 'a\u0661', 'A', '1abc'):
            with self.subTest(name=ascii(name)):
                self.assert_refused_both_ways(_record(payload={name: nested}), 'field_name_invalid')
        for value, reason in (({1: 'bad'}, 'key_not_text'), ((1,), 'not_a_json_value'),
                              (b'bytes', 'not_a_json_value')):
            with self.subTest(value=value):
                self.assertRaisesRegex(codec.TurnFrameError, f'^{reason}$', codec.encode_frame,
                                       _record(payload={'x': [value]}), codec.GENESIS)

    def test_ref_limits_and_disjoint_field_budget(self):
        ref = {'sha256': 'ab' * 32, 'size': codec.MAX_LENGTH}
        for count in (0, 1, 32, 63, 64):
            with self.subTest(inline=count):
                payload = {f'p{i}': i for i in range(count)}
                refs = {f'r{i}': ref for i in range(64 - count)}
                record = _record(payload=payload, refs=refs)
                self.assertEqual(codec.decode_frame(codec.encode_frame(record, codec.GENESIS), codec.GENESIS), record)
                self.assert_refused_both_ways(dict(record, refs=refs | {'extra': ref}), 'too_many_fields')
        self.assert_refused_both_ways(_record(payload={'x': 1}, refs={'x': ref}), 'field_inline_and_ref')
        for size in (-1, True, 1.0, codec.MAX_LENGTH + 1):
            with self.subTest(size=size):
                self.assert_refused_both_ways(_record(refs={'x': dict(ref, size=size)}), 'ref_size_invalid')

    def test_reference_shape_and_lowercase_hex_digest(self):
        ref = {'sha256': hashlib.sha256(b'').hexdigest(), 'size': 0}
        record = _record(refs={'empty': ref})
        self.assertEqual(codec.decode_frame(codec.encode_frame(record, codec.GENESIS), codec.GENESIS), record)
        for digest in ('0' * 63, '0' * 65, 'g' * 64, ref['sha256'].upper(), None):
            with self.subTest(digest=digest):
                bad = _record(refs={'x': dict(ref, sha256=digest)})
                self.assert_refused_both_ways(bad, 'ref_digest_invalid')
        for bad in (None, {'size': 0}, {'sha256': ref['sha256']}, dict(ref, extra=1)):
            with self.subTest(ref=bad):
                self.assert_refused_both_ways(_record(refs={'x': bad}), 'ref_not_closed')

    def test_blob_split_uses_utf8_bytes_and_only_top_level_strings(self):
        # Preparation needs only the threshold. Opening TurnLog would take a file lock.
        for threshold in (1, 4, 9, 4096):
            config = SimpleNamespace(_threshold=threshold)
            exact = 'x' if threshold == 1 else '\U0001f680' + 'x' * (threshold - 4)
            above = exact + 'y'
            below = 'a' * (threshold - 1)
            for kind in ('turn', 'approval.open', 'approval.close', 'effect'):
                with self.subTest(threshold=threshold, kind=kind):
                    inline = {'small': below, 'nested': [above], 'number': 42}
                    external = {'at': exact, 'over': above}
                    if kind == 'approval.close':
                        inline['approval'] = exact
                    else:
                        external['approval'] = exact
                    turn = dict(turn_id='turn-1', kind=kind, payload=inline | external)
                    prepared = turnlog.TurnLog._prepare(config, turn)
                    refs, blobs = {}, []
                    for name, text in external.items():
                        data = text.encode('utf-8')
                        digest = hashlib.sha256(data)
                        refs[name] = {'sha256': digest.hexdigest(), 'size': len(data)}
                        blobs.append((digest.digest(), data))
                    self.assertCountEqual(prepared.blobs, blobs)
                    self.assertEqual(prepared.body, dict(kind=kind, payload=inline, refs=refs))
                    self.assertEqual(prepared.body_bytes, codec.canonical(prepared.body))
                    record = _record(**prepared.body)
                    frame = codec.encode_frame(record, codec.GENESIS)
                    self.assertEqual(codec.decode_frame(frame, codec.GENESIS), record)


class WireProperties(unittest.TestCase):
    def test_sorted_compact_unicode_text_is_stable_after_reload(self):
        for i, value in enumerate(_values()):
            with self.subTest(i=i):
                obj = {'z': value, 'a': {'\u00e9': i, 'e\u0301': -i}}
                text = db._wire(obj)
                self.assertEqual(text, _json(obj))
                self.assertEqual(text, db._wire(_reverse(obj)))
                loaded = json.loads(text.encode('utf-8'))
                self.assertEqual(loaded, obj)
                self.assertEqual(db._wire(loaded), text)
                self.assertEqual(json.loads(codec.canonical(obj)), loaded)

    def test_json_integers_can_exceed_sqlite_integer_range(self):
        for value in (LOW - 1, HIGH + 1, 1 << 128, -(1 << 128)):
            self.assertEqual(db._wire(value), str(value))

    def test_depth_counts_from_zero_and_shared_values_are_not_cycles(self):
        self.assertEqual(db.MAX_DEPTH, 64)
        shared = _nested(db.MAX_DEPTH - 1)
        self.assertEqual(json.loads(db._wire([shared, shared])), [shared, shared])
        for value in (_nested(db.MAX_DEPTH + 1), *_cycles()):
            self.assertRaisesRegex(ValueError, '^value_too_deep$', db._wire, value)

    def test_invalid_nested_values(self):
        for value in (float('nan'), float('inf'), float('-inf')):
            with self.subTest(value=value):
                self.assertRaises(ValueError, db._wire, _nested(4, value))
        for value in ((1,), {2}, b'bytes', {1: 'integer key'}):
            with self.subTest(value=value):
                self.assertRaises(TypeError, db._wire, _nested(4, value))


def _event(value, log='ses-a'):
    return dict(session_id=log, run_id=None, turn_id=None, type='result', source='core', trust='trusted',
                payload={'value': value})


class _ScratchStore(db.FakeStore):
    """Use FakeStore's lock-free open on a test-owned path so it can be reopened."""

    def __init__(self, path):
        self._setup(str(path), lambda: 0.125)
        self._log = None
        self.fail_commit = False
        self._open()


class StoreProperties(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory) / 'events.sqlite3'
        self.store = self.open_store()

    def open_store(self):
        return self.enterContext(closing(_ScratchStore(self.path)))

    def test_both_append_paths_store_exact_wire_and_own_their_values(self):
        events = [_event(value) for value in _values()]
        expected = [dict(event, seq=i, time='1970-01-01T00:00:00.125Z') for i, event in enumerate(events, 1)]
        texts = [_json(event) for event in expected]
        published = []
        self.store.subscribe(published.extend)
        middle = len(events) // 2
        with self.store.transaction() as tx:
            for i, event in enumerate(events[:middle], 1):
                self.assertEqual(tx.append(event), i)
            self.assertEqual(published, [])
        seqs = self.store.commit_ready(events[middle:])
        self.assertEqual(seqs, tuple(range(middle + 1, len(events) + 1)))
        self.assertEqual(published, expected)
        for event in events:
            self.assertNotIn('seq', event)
            self.assertNotIn('time', event)
            event['payload'].clear()
        for event in published:
            event['payload'].clear()
        rows = self.store.read('SELECT event FROM event_log ORDER BY position')
        self.assertEqual([text for text, in rows], texts)
        self.assertEqual(self.store.events, [json.loads(text) for text in texts])

    def test_surrogate_and_nonfinite_rejections_roll_back_the_whole_batch(self):
        for value, error in (('\ud800', UnicodeEncodeError), ('\udfff', UnicodeEncodeError),
                             (float('nan'), ValueError), (float('inf'), ValueError), (-float('inf'), ValueError)):
            with self.subTest(value=ascii(value)):
                with self.assertRaises(error), self.store.transaction() as tx:
                    tx.append(_event('pending'))
                    tx.append(_event([value]))
                self.assertEqual(self.store.events, [])
                self.assertEqual(self.store.open_transactions, 0)
        self.assertEqual(self.store.commit_ready([_event('\U0001f680')]), (1,))

    def test_envelope_refusals_do_not_consume_sequence_numbers(self):
        event = _event(None)
        with self.store.transaction() as tx:
            for name in event:
                with self.subTest(missing=name):
                    missing = dict(event)
                    del missing[name]
                    self.assertRaisesRegex(ValueError, f'^missing_field:{name}$', tx.append, missing)
            for name in ('seq', 'time'):
                self.assertRaisesRegex(ValueError, f'^assigned_by_the_store:{name}$', tx.append, event | {name: 1})
            for changes, reason in (
                ({'version': 2}, 'unknown_field:version'),
                ({'source': 'engine'}, 'engine_or_plugin_content_is_untrusted'),
                ({'type': 'turn.started'}, 'turn_id_required_for:turn.started'),
                ({'type': 'state.changed', 'trust': 'untrusted'}, 'trust_not_allowed_for:state.changed'),
            ):
                with self.subTest(changes=changes):
                    self.assertRaisesRegex(ValueError, f'^{reason}$', tx.append, event | changes)
            self.assertEqual(tx.append(event), 1)
        self.assertEqual(len(self.store.events), 1)

    def test_position_and_log_sequence_pages_follow_an_interleaved_model(self):
        # read() exposes SQL. Position is global, while seq is a cursor within one log.
        logs = ('ses-a', 'ses-b', 'run:c')
        counts = dict.fromkeys(logs, 0)
        expected = []
        rng = random.Random(238)
        for batch in range(12):
            events, seqs = [], []
            for _ in range(rng.randrange(1, 8)):
                log = rng.choice(logs)
                counts[log] += 1
                events.append(_event(len(expected), log))
                seqs.append(counts[log])
                expected.append((len(expected) + 1, log, counts[log]))
            if batch % 2:
                self.assertEqual(self.store.commit_ready(events), tuple(seqs))
            else:
                with self.store.transaction() as tx:
                    self.assertEqual([tx.append(event) for event in events], seqs)
        global_sql = 'SELECT position, log_id, seq FROM event_log WHERE position > ? ORDER BY position LIMIT ?'
        local_sql = ('SELECT position, log_id, seq FROM event_log WHERE log_id = ? AND seq > ? '
                     'ORDER BY seq LIMIT ?')
        for log in (None, *logs, 'ses-empty'):
            model = [row for row in expected if log is None or row[1] == log]
            sql, params, column = (global_sql, (), 0) if log is None else (local_sql, (log,), 2)
            for limit in (1, 2, 7, len(expected), len(expected) + 1):
                with self.subTest(log=log, limit=limit):
                    cursor = 0
                    for start in range(0, len(model), limit):
                        args = (*params, cursor, limit)
                        page = self.store.read(sql, args)
                        self.assertEqual(page, model[start:start + limit])
                        self.assertEqual(self.store.read(sql, args), page)
                        cursor = page[-1][column]
                    self.assertEqual(self.store.read(sql, (*params, cursor, limit)), [])

    def test_cursor_resume_after_intervening_appends_and_rollback(self):
        sql = 'SELECT position, event FROM event_log WHERE position > ? ORDER BY position LIMIT ?'
        self.assertEqual(self.store.read(sql, (0, 3)), [])
        self.store.commit_ready([_event(i) for i in range(5)])
        first = self.store.read(sql, (0, 3))
        cursor = first[-1][0]
        with self.assertRaisesRegex(RuntimeError, '^abort$'), self.store.transaction() as tx:
            tx.append(_event('discard'))
            raise RuntimeError('abort')
        self.store.commit_ready([_event(i) for i in range(5, 9)])
        self.assertEqual(self.store.read(sql, (0, 3)), first)
        rest = self.store.read(sql, (cursor, 10))
        values = [json.loads(text)['payload']['value'] for _, text in first + rest]
        self.assertEqual(values, list(range(9)))
        self.assertEqual(self.store.read(sql, (rest[-1][0], 1)), [])
        self.assertEqual(self.store.commit_ready([_event(9)]), (10,))
        (position, text), = self.store.read(sql, (rest[-1][0], 1))
        self.assertGreater(position, rest[-1][0])
        self.assertEqual(json.loads(text)['payload']['value'], 9)

    def test_schema_refusals_preserve_header_epoch_and_events(self):
        self.store.commit_ready([_event('kept')])
        events = self.store.events
        epoch = self.store.epoch
        self.store.close()
        app, version = db.APPLICATION_ID, db.SCHEMA_VERSION
        with closing(sqlite3.connect(self.path)) as conn:
            self.assertEqual(conn.execute('PRAGMA application_id').fetchone(), (app,))
            self.assertEqual(conn.execute('PRAGMA user_version').fetchone(), (version,))
        for identity, number, reason in (
            (app, version - 1, 'store_schema_too_old'),
            (app, version + 1, 'store_schema_too_new'),
            (app, 2**31 - 1, 'store_schema_too_new'),
            (app + 1, version, 'not_an_event_store'),
            (0, 0, 'not_an_event_store'),  # Existing tables distinguish this from a fresh file.
        ):
            with self.subTest(identity=identity, number=number):
                with closing(sqlite3.connect(self.path)) as conn:
                    conn.execute(f'PRAGMA application_id={identity}')
                    conn.execute(f'PRAGMA user_version={number}')
                with self.assertRaises(db.StoreError) as caught:
                    self.open_store()
                self.assertEqual(caught.exception.code, reason)
                with closing(sqlite3.connect(self.path)) as conn:
                    self.assertEqual(conn.execute('PRAGMA application_id').fetchone(), (identity,))
                    self.assertEqual(conn.execute('PRAGMA user_version').fetchone(), (number,))
                    self.assertEqual(conn.execute("SELECT value FROM store_meta WHERE key='epoch'").fetchone(),
                                     (epoch,))
        with closing(sqlite3.connect(self.path)) as conn:
            conn.execute(f'PRAGMA application_id={app}')
            conn.execute(f'PRAGMA user_version={version}')
        reopened = self.open_store()
        self.assertEqual(reopened.epoch, epoch + 1)
        self.assertEqual(reopened.events, events)
        self.assertEqual(reopened.commit_ready([_event('next')]), (2,))

    def test_lane_registration_requires_same_version_and_ddl_on_reopen(self):
        ddl = 'CREATE TABLE props_items (n INTEGER PRIMARY KEY)'
        for version in (False, True, None, 0, -1, 1.0, '1'):
            with self.subTest(version=version):
                self.assertRaises(TypeError, self.store.register_tables, 'props', version, ddl)
        self.store.register_tables('props', 2, ddl)
        with self.store.transaction() as tx:
            tx.execute('INSERT INTO props_items VALUES (?)', (7,))
        self.store.close()
        reopened = self.open_store()
        for version, sql in ((1, ddl), (3, ddl), (2, ddl + ' ')):
            with self.subTest(version=version, ddl=sql):
                self.assertRaisesRegex(db.StoreError, '^declaration_changed$',
                                       reopened.register_tables, 'props', version, sql)
        reopened.register_tables('props', 2, ddl)
        self.assertEqual(reopened.read('SELECT n FROM props_items'), [(7,)])
        self.assertRaisesRegex(db.StoreError, '^declared_once$', reopened.register_tables, 'props', 2, ddl)


if __name__ == '__main__':
    unittest.main()
