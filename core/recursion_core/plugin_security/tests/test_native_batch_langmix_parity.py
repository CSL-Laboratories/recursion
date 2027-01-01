"""Batch equivalence and opt-in throughput measurements.

Run this file with --benchmark and PYTHONPATH including core and the
unpacked companion wheel. Set RECURSION_NATIVE=0 for the Python baseline.
Throughput counts records per second, with selection outside the timed loop.
"""

from concurrent.futures import ThreadPoolExecutor
import os
import random
import statistics
import sys
import time
import unittest
from unittest.mock import patch

from recursion_core import _native
from recursion_core.plugin_security import _native_dispatch as dispatch

FRAME = 1 << 20
LIMIT = 1 << 18
JCS = "canonicalize_jcs_batch"
CBOR = "canonicalize_cbor_batch"
HASH = "blake3_batch"
CRC = "crc32c_masked_batch"
COMPRESS = "lz4_compress_batch"
DECOMPRESS = "lz4_decompress_batch"
SINGLES = {
    JCS: "jcs_canonicalize", CBOR: "cbor_canonicalize", HASH: "blake3_hash",
    CRC: "crc32c_masked", COMPRESS: "lz4_compress_bounded", DECOMPRESS: "lz4_decompress_bounded",
}


def singles(fn, items, **options):
    if "expected_lengths" in options:
        lengths = options.pop("expected_lengths")
        return [fn(item, expected_len=n, **options) for item, n in zip(items, lengths, strict=True)]
    return [fn(item, **options) for item in items]


def outcome(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except Exception as exc:
        return type(exc), getattr(exc, "code", None)


class BatchParity(unittest.TestCase):
    def setUp(self):
        self.wheel = _native.probe()
        if os.environ.get("RECURSION_REQUIRE_NATIVE") == "1" or dispatch.dispatch_mode() == "1":
            self.assertIsNotNone(self.wheel)
        if self.wheel is not None:
            self.assertTrue(dispatch.native_available())
            for name in SINGLES:
                self.assertTrue(callable(getattr(self.wheel, name)))
            if _native.free_threaded_build():
                self.assertFalse(sys._is_gil_enabled())

    def compare(self, name, items, **options):
        single = SINGLES[name]
        expected = singles(dispatch._PURE[single], items, **options)
        results = [dispatch._PURE[name](items, **options), dispatch.impl(name)(items, **options)]
        if self.wheel is not None:
            results.extend([singles(getattr(self.wheel, single), items, **options),
                            getattr(self.wheel, name)(items, **options)])
        for result in results:
            self.assertIs(type(result), list)
            self.assertTrue(all(type(x) is (int if name == CRC else bytes) for x in result))
            self.assertEqual(result, expected)
        return expected

    def refuse(self, code, name, items, **options):
        error = (dispatch.NativeDispatchError, code) if type(code) is str else (code, None)
        self.assertEqual(outcome(dispatch._PURE[name], items, **options), error)
        self.assertEqual(outcome(dispatch.impl(name), items, **options), error)
        if self.wheel is not None:
            native = (self.wheel.NativeContractError, code) if type(code) is str else error
            self.assertEqual(outcome(getattr(self.wheel, name), items, **options), native)
        if code != "E_BATCH_BOUND":
            single = SINGLES[name]
            self.assertEqual(outcome(singles, dispatch._PURE[single], items, **options), error)
            if self.wheel is not None:
                self.assertEqual(outcome(singles, getattr(self.wheel, single), items, **options), native)

    def test_generated_turns_and_leaf_digests(self):
        rng = random.Random(42137)
        values = [None, False, True, 0, -1, -2**53 + 1, 2**53 - 1, "", "\n\t\0",
                  "\u00e9", "e\u0301", "\U0001f680", "\\\""]
        rows = [{"seq": i, "\ue000": rng.choices(values, k=i % 8),
                 "\U00010000": (rng.choice(values), {"a": rng.randrange(-1000000, 1000000)})}
                for i in range(1024)]
        leaves = self.compare(JCS, rows)
        self.compare(CBOR, tuple(rows))
        self.compare(HASH, leaves)
        self.compare(CRC, leaves)
        self.compare(JCS, [-0.0, 1e-7, 5e-324, 1e21, 1.25, -123.456])
        self.compare(JCS, workload()[0][2], profile=dispatch.V0)

    def test_depth_width_order_and_output_limits(self):
        nested = None
        for _ in range(64):
            nested = [nested]
        cycle = []
        cycle.append(cycle)
        for name, prefix, overhead in ((JCS, "E_JCS_", 2), (CBOR, "E_CBOR_", 5)):
            self.compare(name, [nested, "x" * (LIMIT - overhead), 1])
            self.refuse(prefix + "DEPTH", name, [0, [nested]])
            self.refuse(prefix + "DEPTH", name, [cycle])
            self.refuse(prefix + "SIZE", name, [None, "x" * (LIMIT - overhead + 1)])
            self.refuse(prefix + "SIZE", name, [["x" * 2048] * 130])
        widths = [0, 1, 23, 24, 255, 256, 65535, 65536]
        self.compare(CBOR, [[None] * n for n in widths])
        self.compare(CBOR, [{("y" * n): [n, -n] for n in reversed(widths)}, {"aa": 0, "z": 1}])

    def test_first_invalid_item_and_exact_type_errors(self):
        for bad, jcs, cbor in (
            ("\ud800", "LONE_SURROGATE", "SYNTAX"), ({"\udfff": 1}, "LONE_SURROGATE", "KEY"),
            ({1: 0}, "ID_NOT_STRING", "KEY"), (b"bad", "SYNTAX", "SYNTAX"),
            (type("Number", (int,), {})(1), "SYNTAX", "SYNTAX"),
            (2**53, "INT_RANGE", "INT_RANGE"), (-2**100, "INT_RANGE", "INT_RANGE"),
            (float("nan"), "NONFINITE", "FLOAT"), (float("inf"), "NONFINITE", "FLOAT"),
            (float("-inf"), "NONFINITE", "FLOAT"),
        ):
            self.refuse("E_JCS_" + jcs, JCS, [0] * 512 + [bad, object()])
            self.refuse("E_CBOR_" + cbor, CBOR, [0] * 512 + [bad, object()])
        self.refuse("E_JCS_PROFILE", JCS, [1], profile=None)
        self.refuse("E_JCS_FLOAT", JCS, [0.0], profile=dispatch.V0)
        self.refuse("E_JCS_NON_ASCII", JCS, ["\u03a9"], profile=dispatch.V0)
        self.refuse("E_CBOR_FLOAT", CBOR, [1.25])

    def test_batch_shape_and_empty(self):
        for name in SINGLES:
            options = {COMPRESS: {"max_out": FRAME}, DECOMPRESS: {"expected_lengths": []}}.get(name, {})
            self.compare(name, (), **options)
            for bad in (None, b"", "text", {}, iter(()), type("Rows", (list,), {})(), [None] * 65537):
                self.refuse("E_BATCH_BOUND", name, bad, **options)
        self.refuse("E_BATCH_BOUND", DECOMPRESS, [b"\0"], expected_lengths=[])
        self.compare(CBOR, (0,) * 65536)

    def test_buffers_hash_modes_and_bounds(self):
        items = [b"", bytearray(b"a"), memoryview(b"abc")] + [bytes(n) for n in (63, 64, 65, 1024, 1025)]
        for options in ({}, {"key": bytearray(32)}, {"derive_context": "turn"}, {"out_len": 65}):
            self.compare(HASH, items, **options)
        for name in (HASH, CRC):
            self.refuse("E_ALLOC_BOUND", name, [bytes(FRAME + 65)])
            self.refuse(TypeError, name, [b"", 1])
            self.refuse(BufferError, name, [memoryview(b"1234")[::2]])
        self.refuse("E_HASH_KEY_LEN", HASH, items, key=b"bad")
        self.refuse("E_HASH_ARGS", HASH, items, key=b"", derive_context=0)
        self.refuse(TypeError, HASH, items, derive_context=1)
        self.refuse(UnicodeEncodeError, HASH, items, derive_context="\ud800")
        for n in (0, -1, True, 2**100, FRAME + 1):
            self.refuse("E_HASH_OUT_LEN", HASH, items, out_len=n)

    def test_turn_blocks_and_first_frame_error(self):
        rng = random.Random(927)
        raw = [b"", b"a" * 13, b"b" * FRAME, bytearray(b"abc" * 5000), memoryview(b"x")]
        raw.extend(rng.randbytes(i % 97 + 1) * (1 + i % 5) for i in range(1024))
        blocks = self.compare(COMPRESS, raw, max_out=FRAME)
        self.assertEqual(self.compare(DECOMPRESS, blocks, expected_lengths=list(map(len, raw))), raw)
        self.compare(COMPRESS, [raw[1]], max_out=len(blocks[1]))
        self.refuse("E_LZ4_BOUND", COMPRESS, [raw[1]], max_out=len(blocks[1]) - 1)
        self.refuse("E_LZ4_BOUND", COMPRESS, [None], max_out=0)
        self.refuse("E_LZ4_BOUND", COMPRESS, [bytes(FRAME + 1)], max_out=FRAME)
        for block, length, code in ((b"", 0, "CORRUPT"), (b"\0", 1, "LEN"), (b"\0", 272, "RATIO"),
                                    (b"\0", -1, "BOUND"), (b"\x10x\0\0", 5, "CORRUPT")):
            self.refuse("E_LZ4_" + code, DECOMPRESS, [block, None], expected_lengths=(length, 0))

    def test_selection_shadow_and_old_wheel(self):
        with patch.dict(os.environ, RECURSION_NATIVE="0"), patch.object(_native, "probe", side_effect=AssertionError):
            for name in SINGLES:
                self.assertIs(dispatch.impl(name), dispatch._PURE[name])
        with patch.dict(os.environ, RECURSION_NATIVE="auto"), patch.object(_native, "probe", return_value=object()):
            for name in SINGLES:
                self.assertIs(dispatch.impl(name), dispatch._PURE[name])
        with patch.dict(os.environ, RECURSION_NATIVE_SHADOW="1"):
            self.compare(CBOR, [[], {"a": (True, None)}])
            self.compare(HASH, items=[bytearray(b"x")])
            self.refuse("E_JCS_NONFINITE", JCS, [float("nan")])
            self.assertFalse(dispatch._SHADOW_DISABLED)

    def test_snapshot_survives_reentrant_buffer_export(self):
        rows = []

        class Export:
            def __buffer__(self, flags):
                rows.clear()
                return memoryview(b"first")

        expected = dispatch._PURE[HASH]([b"first", b"second"])
        for fn in (dispatch._PURE[HASH], dispatch.impl(HASH)):
            rows[:] = [Export(), bytearray(b"second")]
            self.assertEqual(fn(rows), expected)
            self.assertEqual(rows, [])

    def test_aggregate_output_limit(self):
        # A full CBOR text occupies exactly 256 KiB including its header.
        full = "x" * (LIMIT - 5)
        self.refuse("E_BATCH_BOUND", CBOR, [full] * 256 + [0])

    def test_concurrent_reuse(self):
        data = [bytes([i]) * 65 for i in range(16)]
        rows = [{"a": [i, True]} for i in range(16)]
        calls = [(dispatch.impl(name), items, dispatch._PURE[name](items))
                 for name, items in ((JCS, rows), (CBOR, rows), (HASH, data), (CRC, data))]

        def worker(i):
            fn, items, expected = calls[i % len(calls)]
            self.assertEqual(fn(items), expected)

        with ThreadPoolExecutor(4) as pool:
            list(pool.map(worker, range(32)))


def workload():
    rows = [{"seq": i, "kind": "turn", "payload": [i % 17, bool(i & 1), "item-%d" % i]}
            for i in range(500)]
    return (
        (JCS, SINGLES[JCS], rows),
        (CBOR, SINGLES[CBOR], rows),
        (HASH, SINGLES[HASH], [i.to_bytes(32, "little") for i in range(500)]),
    )


def throughput(run):
    run()
    samples = []
    for _ in range(7):
        count = 0
        start = time.perf_counter()
        while time.perf_counter() - start < 0.10:
            run()
            count += 1
        samples.append(500 * count / (time.perf_counter() - start))
    return round(statistics.median(samples))


def benchmark():
    mode = dispatch.resolve()
    print(sys.version, mode, flush=True)
    wheel = _native.probe()
    jobs = workload()
    frames = [dispatch._PURE["jcs_canonicalize"](row) for row in jobs[0][2]]
    # Feed both decoders identical blocks even if the old compressor chose
    # different valid matches.
    blocks = dispatch._PURE[COMPRESS](frames, max_out=FRAME)
    lengths = list(map(len, frames))
    jobs += ((COMPRESS, SINGLES[COMPRESS], frames), (DECOMPRESS, SINGLES[DECOMPRESS], blocks),
             (CRC, SINGLES[CRC], frames))
    for batch, single, items in jobs:
        fn = dispatch.impl(single)
        if batch == COMPRESS:
            run = lambda: [fn(x, max_out=FRAME) for x in items]
            options = {"max_out": FRAME}
        elif batch == DECOMPRESS:
            run = lambda: [fn(x, expected_len=n) for x, n in zip(items, lengths)]
            options = {"expected_lengths": lengths}
        else:
            run = lambda: [fn(x) for x in items]
            options = {}
        print(single, throughput(run), flush=True)
        if mode == dispatch.MODE_PY or hasattr(wheel, batch):
            op = dispatch.impl(batch)
            assert op(items, **options) == run()
            print(batch, throughput(lambda: op(items, **options)), flush=True)


if __name__ == "__main__" and sys.argv[1:] == ["--benchmark"]:
    benchmark()
    raise SystemExit(0)

if __name__ == "__main__":
    unittest.main()
