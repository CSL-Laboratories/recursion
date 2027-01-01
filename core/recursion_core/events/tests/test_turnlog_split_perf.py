"""TBW1 wire, fault and allocation contracts across the storage and replay helpers."""

import hashlib
import json
import struct
import tracemalloc
import unittest
import zlib
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.events import turnlog as T
from recursion_core.events.tests import turnlog_support as S
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


def peak_bytes(call, *args):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = call(*args)
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if not tracing:
            tracemalloc.stop()


@unittest.skipIf(T.fcntl is None and T.msvcrt is None, 'needs POSIX fcntl or Windows msvcrt file locking')
class TurnLogSplitTests(unittest.TestCase):
    def test_wire_chain_snapshot_and_retry(self):
        log, tmp = S.open_log(self, k=2, inline_threshold=4, clock=lambda: 0.125)
        text = "\u00e9\u00e9"
        blob = text.encode("utf-8")
        key = hashlib.sha256(blob).hexdigest()
        ref = {"sha256": key, "size": 4}
        turns = [
            S.turn("turn-a", "approval.open", a=text, b=text),
            S.turn("turn-b", "approval.close", approval="turn-a", n=[None, -0.0]),
            S.turn("turn-c", a=text, b="abc"),
        ]
        bodies = [({}, {"a": ref, "b": ref}), (turns[1]["payload"], {}), ({"b": "abc"}, {"a": ref})]
        self.assertEqual(log.append_turns(iter(turns)), [1, 2, 3])
        self.assertEqual(log.append_turns(reversed(turns)), [3, 2, 1])
        self.assertEqual(S.count(log.path, "SELECT count FROM refcounts WHERE digest = ?", (bytes.fromhex(key),)), 3)
        log.close()
        log = S.reopen(self, tmp, k=2, inline_threshold=4)
        reader = S.reader(log.path)
        try:
            rows = reader.execute("SELECT seq, turn_id, frame, digest FROM turns ORDER BY seq").fetchall()
        finally:
            reader.close()
        prev = bytes(32)
        for i, (row, turn, (inline, refs)) in enumerate(zip(rows, turns, bodies, strict=True), 1):
            seq, tid, frame, digest = row
            self.assertEqual((seq, tid), (i, turn["turn_id"]))
            expected = dict(turn, seq=i, at="1970-01-01T00:00:00.125Z", payload=inline, refs=refs)
            raw = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode("ascii")
            header = struct.pack("<4sBII32s", b"TBW1", 1, len(raw), zlib.crc32(raw), prev)
            self.assertEqual(frame[:45], header)
            self.assertEqual(zlib.decompress(frame[45:]), raw)
            prev = hashlib.sha256(frame).digest()
            self.assertEqual(digest, prev)
            self.assertEqual(log.read_turn(i), dict(expected, payload=turn["payload"]))
        state = {"count": 3, "kinds": {"approval.open": 1, "approval.close": 1, "turn": 1},
                 "latest": {"a": text, "b": "abc", "approval": "turn-a", "n": [None, -0.0]},
                 "open_approvals": []}
        self.assertEqual(tuple(log.resume()), (3, prev, state, 6, 7))
        self.assertEqual(log.verify(), 3)

    def test_helpers_observe_live_module_bindings(self):
        log, _ = S.open_log(self, k=1)
        log.append_turn(S.turn("turn-a", text="ok"))
        with patch.object(T, "_open_conn", wraps=T._open_conn) as opened, \
                patch.object(T, "_check_state", wraps=T._check_state) as checked, \
                patch.object(T, "_fold", wraps=T._fold) as folded:
            self.assertEqual(log.verify(), 1)
            opened.assert_called_once_with(log.path, readonly=True)
            checked.assert_called_once()
            folded.assert_called_once()
        with patch.object(T, "_SNAPSHOT_MAX", 8), self.assertRaisesRegex(T.TurnLogRefusal, "^snapshot_corrupt$"):
            log.resume()
        self.assertEqual(log.fault, "reader:snapshot_corrupt")

    def test_shared_digest_never_substitutes_different_bytes(self):
        log, _ = S.open_log(self, inline_threshold=4)
        ticket = T.EffectTicket()
        turns = [S.turn("turn-1", text="abcd"), S.turn("turn-2", "effect", text="abce")]
        fake = SimpleNamespace(sha256=lambda data: hashlib.sha256(b"abcd"))
        with patch.object(T, "hashlib", fake), self.assertRaisesRegex(T.TurnLogRefusal, "^blob_digest_mismatch$"):
            log.append_turns(turns, tickets=[None, ticket])
        self.assertFalse(ticket.settled)
        self.assertEqual(log.fault, "writer:blob_digest_mismatch")
        self.assertEqual(log.head, (0, bytes(32)))
        for table in ("turns", "blobs", "refcounts"):
            self.assertEqual(S.count(log.path, f"SELECT count(*) FROM {table}"), 0)

    def test_late_corrupt_frame_closes_reader_and_latches_writer(self):
        log, _ = S.open_log(self, k=16)
        log.append_turns(S.turn(f"turn-{i}", i=i) for i in range(10))
        S.write_raw(log.path, "DROP TRIGGER turns_append_only_u")
        S.write_raw(log.path, "UPDATE turns SET digest = zeroblob(32) WHERE seq = 9")
        handles = T.open_handles()
        with self.assertRaisesRegex(T.TurnLogRefusal, "^frame_digest_mismatch$"):
            log.resume()
        self.assertEqual(T.open_handles(), handles)
        self.assertEqual(log.fault, "reader:frame_digest_mismatch")
        with self.assertRaisesRegex(T.TurnLogRefusal, "^fault_latched:reader:frame_digest_mismatch$"):
            log.append_turn(S.turn("turn-next"))

    def test_repeated_output_has_bounded_batch_and_read_allocations(self):
        log, _ = S.open_log(self, k=32)
        text = "x" * (128 * 1024)
        fields = {f"f{i}": text for i in range(8)}
        turns = [S.turn(f"turn-{i}", out=text) for i in range(31)] + [S.turn("turn-last", **fields)]
        seqs, peak = peak_bytes(log.append_turns, turns)
        self.assertEqual(seqs, list(range(1, 33)))
        self.assertLess(peak, 16 * len(text))
        self.assertEqual(S.count(log.path, "SELECT count FROM refcounts"), 39)
        record, peak = peak_bytes(log.read_turn, 32)
        self.assertEqual(record["payload"], fields)
        self.assertLess(peak, 4 * len(text))
        resumed, peak = peak_bytes(log.resume)
        self.assertEqual(resumed.state["latest"], dict(fields, out=text))
        self.assertLess(peak, 4 * len(text))
        S.write_raw(log.path, "UPDATE blobs SET bytes = zeroblob(length(bytes))")
        with self.assertRaisesRegex(T.TurnLogRefusal, "^blob_digest_mismatch$"):
            log.read_turn(32)

    def test_replay_streams_the_unsnapshotted_tail(self):
        log, _ = S.open_log(self, k=201, inline_threshold=16384)
        text = S.big_text(8192)
        log.append_turns(S.turn(f"turn-{i}", body=text, index=i) for i in range(200))
        resumed, peak = peak_bytes(log.resume)
        self.assertEqual((resumed.seq, resumed.rows, resumed.statements), (200, 203, 4))
        self.assertEqual(resumed.state["latest"], {"body": text, "index": 199})
        self.assertLess(peak, 512 * 1024)
        collected, peak = peak_bytes(log.gc)
        self.assertEqual(collected, {"swept": 0, "kept": 0, "snapshots_dropped": 0, "horizon": 0})
        self.assertLess(peak, 512 * 1024)


if __name__ == "__main__":
    unittest.main()
