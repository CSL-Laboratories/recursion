"""Differential, restart, and allocation contracts for flight sequence fingerprints."""

from __future__ import annotations

import gc
import hashlib
import random
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.workspace import _flight_store as flight


def _reference(index):
    raw = "\n".join(f"{b}:{e[3]}:{e[2]}:{e[4]}" for b, e in sorted(index.items()))
    return hashlib.sha256(raw.encode("ascii")).hexdigest()[:16]


def _index(count, seed=613):
    order = list(range(count))
    random.Random(seed).shuffle(order)
    return {
        f"bundle-{i:024x}": (i % 2, i if i % 2 else None, 1_700_000_000_000_000_000 + i,
                             123_456 + i, 10_000_000 + i)
        for i in order
    }


def _peak(call):
    gc.collect()
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        result = call()
        return result, tracemalloc.get_traced_memory()[1] - before
    finally:
        if not tracing:
            tracemalloc.stop()


class FingerprintContracts(unittest.TestCase):
    def setUp(self):
        self.store = flight.FlightBundleStore(None)
        self.addCleanup(self.store.close)

    def assertParity(self, index):
        self.store._index = index
        try:
            expected = _reference(index)
        except Exception as exc:
            with self.assertRaises(type(exc)) as caught:
                self.store._bundles_fingerprint_locked()
            self.assertIs(type(caught.exception), type(exc))
            self.assertEqual(caught.exception.args, exc.args)
        else:
            self.assertRegex(expected, r"^[0-9a-f]{16}$")
            self.assertEqual(self.store._bundles_fingerprint_locked(), expected)

    def test_dispatch_and_boundary_digests(self):
        helper = flight._stream_index_fingerprint
        for count in (0, 1, 256, 511, 512, 513, 1024, 8192):
            with self.subTest(count=count), mock.patch.object(
                flight, "_stream_index_fingerprint", wraps=helper
            ) as stream:
                index = _index(count)
                self.assertParity(index)
                if count < 512:
                    stream.assert_not_called()
                else:
                    stream.assert_called_once_with(index)
                    self.assertEqual(helper(index), _reference(index))

    def test_shuffled_indexes_and_integer_ranges(self):
        rng = random.Random(238)
        for case in range(256):
            size = rng.randrange(512, 1025)
            with self.subTest(case=case, size=size):
                index = _index(size, seed=case)
                for key in rng.sample(list(index), 8):
                    index[key] = (
                        rng.randrange(2), rng.choice((None, case)),
                        rng.randrange(-(1 << 63), 1 << 63), rng.getrandbits(64), rng.getrandbits(128),
                    )
                self.assertParity(index)

    def test_non_ascii_errors_have_whole_input_and_absolute_offsets(self):
        for count in (1, 256, 511, 512, 1024, 8192):
            for key in ("\xe9", "a\ud800", "bundle-0000\u2603", "z\U0001f680\xff"):
                with self.subTest(count=count, key=ascii(key)):
                    index = _index(count - 1)
                    index[key] = (0, None, 0, 1, 2)
                    self.assertParity(index)

    def test_unusual_metadata_and_exception_order(self):
        class Entry(tuple):
            def __getitem__(self, pos):
                raise LookupError("metadata", pos)

        class Number(int):
            def __format__(self, spec):
                raise RuntimeError("format", int(self), spec)

        rows = (
            None, 5, (), (0, 1, 2, 3), (0, 1, 2, 3, 4, 5), [0, 1, 2, 3, 4],
            {3: 9}, {2: 4, 3: 8, 4: 0}, Entry((0, 1, 2, 3, 4)),
            (True, None, 1, 2, 3), (0, "seq", 1, 2, 3), (0, 1, False, 3, 4),
            (0, 1, 2, Number(3), 4), (0, 1, 2, 3, 4.5), (0, 1, 2, 3, "\xe9"),
        )
        for row in rows:
            for prefix in ("a", "z"):
                with self.subTest(row=row, prefix=prefix):
                    index = _index(511)
                    index[prefix] = row
                    self.assertIsNone(flight._stream_index_fingerprint(index))
                    self.assertParity(index)
        # A later formatting failure precedes encoding the already formatted rows.
        index = _index(512)
        index["a\xff"] = (0, None, 1, 2, 3)
        index["z"] = (0, None, Number(7), 2, 3)
        self.assertParity(index)

    def test_unusual_keys_and_mapping(self):
        class Key(str):
            def __format__(self, spec):
                return "custom"

        class Index(dict):
            def __len__(self):
                raise AssertionError("the reference only calls items()")

        for key in (Key("id"), 42, None, b"id", ("id",), "", "a:b\nc\x00"):
            with self.subTest(key=key):
                index = _index(511)
                index[key] = (1, 0, -1, 0, 1 << 100)
                self.assertParity(index)
        self.assertParity(Index(_index(512)))
        self.assertParity({i: (1, i, i, i, i) for i in range(512)})

    def test_restart_recognizes_marker_and_external_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            warm = flight.FlightBundleStore(root)
            self.addCleanup(warm.close)
            bundles = warm.ensure_dirs()
            for i in range(511):
                (bundles / f"b{i}.json").write_bytes(b'{"recorded_seq":1}')
            ok, reason, _ = warm.write_bundle("last", b'{"recorded_seq":2}', recorded_seq=2)
            self.assertTrue(ok, reason)
            self.assertEqual(len(warm._index), 512)
            fingerprint = _reference(warm._index)
            self.assertTrue((warm.flight_dir / f".seq.2.{fingerprint}").is_file())

            cold = flight.FlightBundleStore(root)
            self.addCleanup(cold.close)
            with mock.patch.object(flight, "_read_bundle_recorded_seq", side_effect=AssertionError):
                self.assertEqual(cold.next_seq(), 3)
            self.assertEqual(cold._bundles_fingerprint_locked(), fingerprint)

            for name, seq in (("last", 100), ("external", 200)):
                with self.subTest(name=name):
                    (bundles / f"{name}.json").write_bytes(f'{{"recorded_seq":{seq}}}'.encode("ascii"))
                    changed = flight.FlightBundleStore(root)
                    self.addCleanup(changed.close)
                    self.assertEqual(changed.next_seq(), seq + 1)
                    actual = changed._bundles_fingerprint_locked()
                    self.assertNotEqual(actual, fingerprint)
                    self.assertEqual(actual, _reference(changed._index))

    def test_peak_allocation_drops_by_more_than_80_percent(self):
        self.store._index = _index(8192)
        expected, joined = _peak(lambda: _reference(self.store._index))
        actual, streamed = _peak(self.store._bundles_fingerprint_locked)
        self.assertEqual(actual, expected)
        self.assertLess(streamed * 5, joined, f"streamed={streamed}, joined={joined}")


if __name__ == "__main__":
    unittest.main()
