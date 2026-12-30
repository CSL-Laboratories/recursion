"""Byte-exact JSONL assembly and streaming ordered seal contracts."""

import hashlib
import os
import subprocess
import sys
import threading
import tracemalloc
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from recursion_core.events import compliance_export as export


_RUN = "run-0001"


def _batch():
    return [{"seq": i, "kind": "test.event", "note": "x" * 152} for i in range(2048)]


def _frame(payload="e30=", signatures=()):
    return {"payloadType": export._PT, "payload": payload, "signatures": list(signatures)}


def _reference_data(events, run_id):
    """Baseline join and error handling for iterable inputs."""
    try:
        return b"".join(export._line(e, run_id) for e in (() if events is None else events))
    except export.ComplianceExportError:
        raise
    except Exception:
        raise export.ComplianceExportError(export.E_COMPLIANCE_SEAL_MISMATCH, "invalid event data") from None


def _reference_seal(data):
    """Materialize all line digests to check the streaming seal."""
    export._check(b"\r" not in data and b"\0" not in data, "invalid JSONL framing")
    rows = data.split(b"\n")
    export._check(not rows.pop(), "missing final LF")
    digests = []
    for row in rows:
        line = row + b"\n"
        export._validate_line(line)
        digests.append(hashlib.sha256(line).hexdigest())
    summary = dict(line_count=len(digests), first_digest=digests[0] if digests else None,
                   last_digest=digests[-1] if digests else None)
    encoded = export._compact(dict(summary, ordered_line_digests=digests))
    return dict(summary, predicateType=export._SCAI, seal=hashlib.sha256(encoded).hexdigest())


def _outcome(fn, *args):
    try:
        return fn(*args)
    except Exception as exc:
        return type(exc), getattr(exc, "code", None), str(exc), exc.__suppress_context__


class _Bytes(bytes):
    pass


class _ByteArray(bytearray):
    pass


class _CustomBuffer:
    def _unexpected(self, *args):
        raise AssertionError("built-in split bypasses subclass search and slicing")

    count = find = rfind = endswith = __getitem__ = __len__ = _unexpected


class _CustomBytes(_CustomBuffer, bytes):
    pass


class _CustomByteArray(_CustomBuffer, bytearray):
    pass


class StreamingComplianceTests(unittest.TestCase):
    def check_batch(self, events, run_id=_RUN):
        expected = _reference_data(events, run_id)
        data = export._event_data(iter(events) if events is not None else None, run_id)
        self.assertIs(type(data), bytes)
        self.assertEqual(data, expected)
        self.assertEqual(export._compute_seal(data), _reference_seal(expected))

    def test_assembly_preserves_exact_frame_bytes_and_order(self):
        frames = iter([_frame("e30="), _frame("W10=")])
        expected = (
            b'{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[]}\n'
            b'{"payload":"W10=","payloadType":"application/vnd.in-toto+json","signatures":[]}\n'
        )
        self.assertEqual(export._event_data(frames, _RUN), expected)

    def test_empty_single_and_large_batches(self):
        for events in (None, [], [None], [_frame()], [1, 1], _batch()):
            with self.subTest(count=None if events is None else len(events)):
                self.check_batch(events)

    def test_mixed_batches_and_order(self):
        for i in range(640):
            with self.subTest(case=i):
                event = {"seq": i, "nested": [None, True, i / 8, "\n\r\t\"\\\u2603" * (i % 9)]}
                sig = dict(keyid="agent:a", sig=export._b64(bytes([i % 256]) * 64))
                frame = _frame(export._b64(b"x" * (1 + i % 73)), [sig] if i % 2 else [])
                events = [event, frame, *range(i % 11)]
                if i % 3 == 0:
                    events.reverse()
                self.check_batch(events, f"run-{i}")

    def test_event_errors_and_partial_iterators(self):
        cycle = []
        cycle.append(cycle)
        for item in (float("nan"), float("inf"), object(), cycle, {0: 0, "a": 1}, _frame(b"bad")):
            with self.subTest(kind=type(item)):
                events = [1, _frame(), item, 2]
                self.assertEqual(_outcome(export._event_data, iter(events), _RUN),
                                 _outcome(_reference_data, iter(events), _RUN))
        self.assertEqual(_outcome(export._event_data, False, _RUN), _outcome(_reference_data, False, _RUN))

        def broken(exc):
            yield _frame()
            raise exc

        for error in (RuntimeError("private"), export.ComplianceExportError("original", "detail")):
            with self.subTest(error=type(error)):
                self.assertEqual(_outcome(export._event_data, broken(error), _RUN),
                                 _outcome(_reference_data, broken(error), _RUN))

    def test_framing_precedence_and_buffer_types(self):
        row = export._line(1, _RUN)
        valid = row + export._line(2, _RUN)
        for factory in (bytes, _Bytes, _CustomBytes, bytearray, _ByteArray, _CustomByteArray, memoryview):
            for i, raw in enumerate((b"", b"\n", row, valid, row[:-1], row + b"\n", b"\n" + row,
                                     row + b"\r\n", row + b"\0", b"bad\nno-lf", b"bad\n\r", b"bad\n\0\n",
                                     b"bad\n" + row, row + b"\xff\n", b"null\n", b"{}\n")):
                with self.subTest(factory=factory, case=i):
                    data = factory(raw)
                    self.assertEqual(_outcome(export._compute_seal, data), _outcome(_reference_seal, data))
                    if factory is not bytes:
                        with self.assertRaises(export.ComplianceExportError) as caught:
                            export._seal(data)
                        self.assertEqual(caught.exception.detail, "expected immutable attestations")

    def test_padding_and_signatures_at_each_position(self):
        valid = export._line(_frame(), _RUN)
        frames = [_frame(p) for p in ("", "a", "e31=", "e30==", "YB==", "AA==", "e3!=", "XHUwMDAw")]
        for key, size in (("agent:a", 64), ("other key", 3)):
            sig = dict(keyid=key, sig=export._b64(bytes(size)))
            frames.extend((_frame(signatures=[sig, sig]), _frame(signatures=[sig])))
        for i, frame in enumerate(frames):
            for position in range(3):
                with self.subTest(frame=i, position=position):
                    rows = [valid] * 3
                    rows[position] = export._line(frame, _RUN)
                    data = b"".join(rows)
                    self.assertEqual(_outcome(export._compute_seal, data), _outcome(_reference_seal, data))

    def test_mutated_payload_bytes(self):
        row = export._line(_frame(export._b64(b"a" * 48)), _RUN)
        start = row.index(b'":"') + 3
        original = _reference_seal(row * 3)
        for offset in range(64):
            for value in (b"Z", b"!", b"\0", b"\r", b"\n"):
                with self.subTest(offset=offset, value=value):
                    at = start + offset
                    data = row + row[:at] + value + row[at + 1:] + row
                    expected = _outcome(_reference_seal, data)
                    self.assertEqual(_outcome(export._compute_seal, data), expected)
                    if value == b"Z":
                        self.assertNotEqual(expected["seal"], original["seal"])

    def test_seal_peak_memory(self):
        """Bound peak traced allocations for the uncached seal alone."""
        if tracemalloc.is_tracing():
            # Leave any test runner's active tracing session intact.
            env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[3]))
            env.pop("PYTHONTRACEMALLOC", None)
            case = f"{type(self).__name__}.test_seal_peak_memory"
            subprocess.run([sys.executable, "-B", "-X", f"utf8={sys.flags.utf8_mode}", __file__, case],
                           check=True, env=env, timeout=60)
            return
        events = _batch()
        data = export._event_data(iter(events), _RUN)
        self.assertEqual(data, _reference_data(events, _RUN))
        self.assertGreater(len(data), 1 << 20)
        tracemalloc.start()
        try:
            summary = export._compute_seal(data)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 64 * 1024)
        self.assertEqual(summary, _reference_seal(data))

    def test_concurrent_assembly_and_seals(self):
        workers = 8
        barrier = threading.Barrier(workers, timeout=30)
        batches = [[{"worker": i, "seq": n} for n in range(48)] + [_frame()] for i in range(workers)]
        expected = [_reference_data(events, _RUN) for events in batches]
        seals = [_reference_seal(data) for data in expected]

        def worker(i):
            barrier.wait()
            for j in range(workers):
                index = (i + j) % workers
                data = export._event_data(iter(batches[index]), _RUN)
                self.assertEqual(data, expected[index])
                self.assertEqual(export._compute_seal(data), seals[index])
                self.assertEqual(export._seal(data), seals[index])

        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(worker, range(workers)))


if __name__ == "__main__":
    unittest.main()
