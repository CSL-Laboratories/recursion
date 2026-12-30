"""Exact per-key refusal trimming and bounded transport history."""

import json
import unittest
from dataclasses import replace
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from unittest.mock import patch

from recursion_core.mesh import MeshError
from recursion_core.mesh.pq_transport import PqTransportSession
from recursion_core.mesh.tests.test_pq_transport import HYBRID, PEER_KEY, STRICT, SYMMETRIC_NAT
from recursion_core.remote import relay_store as store


def _edited_lines():
    for n in range(32):
        for name in ('"key"', r'"k\u0065y"'):
            for value in ('"a/b"', r'"a\/b"', r'"\u0061/\u0062"', '"other"', '["a/b"]'):
                for sep in (":", " : ", "\t:\t"):
                    yield ('{"n":%d,%s%s%s}\n' % (n, name, sep, value)).encode("ascii")
        for tail in ('"nested":{"key":"a/b"}', '"key":"a/b","key":"other"',
                     '"key":"other","key":"a/b"', '"key":"a/b",', r'"key":"\q"'):
            yield ('{"n":%d,%s}\n' % (n, tail)).encode("ascii")
        yield b'[{"key":"a/b"},%d]\n' % n
    yield from (b'null\n', b'42\n', b'"a/b"\n', b'\xff\n', b'\n', b'{"key":\n')
    for key in ("", "key", 'a"b', "a\\b", "a\tb", "\x7f", "caf\u00e9", "\U0001f310", "\ud800"):
        yield json.dumps({"key": key}).encode("ascii") + b"\n"
        yield json.dumps({"key": key}, ensure_ascii=False).encode("utf-8", "surrogatepass") + b"\n"
    for encoding in ("utf-8-sig", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
        yield '{"key":"a/b"}'.encode(encoding) + b"\n"


class RefusalRecordContracts(unittest.TestCase):
    def test_prefilter_matches_parser(self):
        lines = list(_edited_lines())
        self.assertGreaterEqual(len(set(lines)), 500)
        # A standalone UTF-16/32 object is valid without an extra single-byte LF.
        lines.extend('{"key":"a/b"}'.encode(enc) for enc in ("utf-16", "utf-32"))
        lines.extend((b'{"key":1}', b'{"key":true}'))
        parsed = [store._key_of(line) for line in lines]
        for key in ("a/b", "other", "", "key", 'a"b', "a\\b", "a\tb", "\x7f",
                    "caf\u00e9", "\U0001f310", "\ud800", "absent", 1, True):
            with self.subTest(key=key):
                expected = [n for n, value in enumerate(parsed) if value == key]
                self.assertEqual(store._own_indices(lines, key), expected)
        self.assertEqual(list(store._own_indices(lines, None)), list(range(len(lines))))

    @unittest.skipIf(store.fcntl is None, "the relay requires POSIX file locks")
    def test_add_preserves_other_lines_byte_for_byte(self):
        lines = list(_edited_lines())
        with TemporaryDirectory() as folder:
            record = store.RefusalRecord(folder, 1, key="a/b")
            path = Path(record.path)
            path.write_bytes(b"".join(lines))
            expected = b"".join(line for line in lines if store._key_of(line) != record.key)
            record.add({"key": record.key})
            self.assertEqual(path.read_bytes(), expected + b'{"key": "a/b"}\n')

    @unittest.skipIf(store.fcntl is None, "the relay requires POSIX file locks")
    def test_add_skips_unrelated_plain_lines(self):
        with TemporaryDirectory() as folder:
            record = store.RefusalRecord(folder, 2, key="a/b")
            Path(record.path).write_bytes(b'{"key":"other"}\n' * 1000 + b'{"key":"a\\/b"}\n')
            with patch.object(store, "_key_of", wraps=store._key_of) as parser:
                record.add({"key": record.key})
            self.assertEqual(parser.call_count, 2)

    def test_eight_key_scan_speedup(self):
        # Time only the scan in add, independent of filesystem sync latency.
        lines = [
            (json.dumps({"key": f"label-peer-{i}", "at": 1700000000.125 + n, "device": None,
                         "refused": "scope_refused", "key_label": f"peer-{i}"}, sort_keys=True)
             + "\n").encode("ascii")
            for n in range(1000) for i in range(8)
        ]
        key = "label-peer-3"

        def original():
            return [n for n, line in enumerate(lines) if store._key_of(line) == key]

        def filtered():
            return store._own_indices(lines, key)

        self.assertEqual(original(), filtered())
        times = {original: [], filtered: []}
        for trial in range(9):
            for scan in ((original, filtered) if trial % 2 else (filtered, original)):
                start = perf_counter_ns()
                scan()
                times[scan].append(perf_counter_ns() - start)
        self.assertGreaterEqual(median(times[original]) / max(1, median(times[filtered])), 3.0)


class TransportHistoryContracts(unittest.TestCase):
    def _session(self, **options):
        session = PqTransportSession("peer", PEER_KEY, **options)
        session.complete_pq_handshake(STRICT, HYBRID)
        self.assertEqual(session.sent_frame_count, 0)
        return session

    def test_default_bounds_distinct_large_frames(self):
        session = self._session()
        history = session.sent_frames
        self.assertIs(type(history), list)
        for n in range(2001):
            frame = n.to_bytes(2, "big") * 32768
            if n == 0:
                session.send_relay_first(frame, SYMMETRIC_NAT, watchdog=STRICT)
            else:
                session.send_data(frame, watchdog=STRICT)
            self.assertEqual(len(history), min(n + 1, 256))
            self.assertEqual(session.sent_frame_count, n + 1)
            self.assertIs(history[-1], frame)
        self.assertIs(session.sent_frames, history)
        self.assertEqual(sum(map(len, history)), 16 * 1024 * 1024)
        self.assertEqual([int.from_bytes(frame[:2], "big") for frame in history], list(range(1745, 2001)))

    def test_custom_caps_and_unlimited(self):
        frames = [n.to_bytes(2, "big") for n in range(1025)]
        for cap in (1, 3, None):
            with self.subTest(cap=cap):
                session = self._session(max_retained_frames=cap)
                for n, frame in enumerate(frames):
                    if n % 100 == 0:
                        session.send_relay_first(frame, SYMMETRIC_NAT, watchdog=STRICT)
                    else:
                        session.send_data(frame, watchdog=STRICT)
                    if cap is not None:
                        self.assertEqual(session.sent_frames, frames[max(0, n + 1 - cap):n + 1])
                self.assertEqual(session.sent_frames, frames if cap is None else frames[-cap:])
                self.assertEqual(session.sent_frame_count, len(frames))

    def test_only_committed_frames_count(self):
        session = self._session(max_retained_frames=1)
        with self.assertRaises(MeshError):
            session.send_relay_first(b"stall", replace(SYMMETRIC_NAT, relay_first_byte_ms=50), watchdog=STRICT)
        self.assertEqual(session.sent_frame_count, 0)
        # Relay delivery precedes the direct path identity check.
        with self.assertRaises(MeshError):
            session.send_relay_first(b"sent", replace(SYMMETRIC_NAT, direct_punch_ok=True), watchdog=STRICT)
        with self.assertRaises(MeshError):
            session.send_data(b"closed", watchdog=STRICT)
        self.assertEqual(session.sent_frame_count, 1)
        self.assertEqual(session.sent_frames, [b"sent"])

    def test_invalid_caps(self):
        for cap in (True, False, 0, -1, 1.5, "4", []):
            with self.subTest(cap=cap), self.assertRaisesRegex(ValueError, "max_retained_frames"):
                PqTransportSession("peer", PEER_KEY, max_retained_frames=cap)
