"""TBW1 differential checks. Set RECURSION_NATIVE_BENCH=1 for separate timing runs."""

import gc
import os
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, nullcontext
from hashlib import sha256
from pathlib import Path
from statistics import median
from types import SimpleNamespace
from unittest.mock import patch

CORE = Path(__file__).resolve().parents[2] / "core"
sys.path.insert(0, str(CORE))
from recursion_core import _native
from recursion_core.events import _tbw1_native as bridge, turn_codec as C, turnlog as T
from recursion_core.events.tests.sqlite_wal_stub import REPAIRED
from recursion_core.plugin_security import _native_dispatch as nd

ENC, VERIFY = "tbw1_encode_lz4_frame", "tbw1_verify_lz4_chain_batch"
ZERO, LIMIT = C.GENESIS, 1 << 20


def mode(switch, shadow="0"):
    return patch.dict(os.environ, RECURSION_NATIVE=switch, RECURSION_NATIVE_SHADOW=shadow)


def record(seq=1, **payload):
    return dict(seq=seq, turn_id=f"turn-{seq}", at="2024-02-29T23:59:59.999Z",
                kind="turn", payload=payload, refs={})


def chain(records):
    frames, digests, prev = [], [], ZERO
    for item in records:
        frame = C.encode_frame(item, prev, C.CODEC_LZ4)
        prev = C.frame_digest(frame)
        frames.append(frame)
        digests.append(prev)
    return frames, digests, ZERO


def outcome(fn, *args):
    try:
        return fn(*args)
    except T.TurnLogRefusal as exc:
        return exc.reason
    except (ValueError, RuntimeError, BufferError, TypeError) as exc:
        return getattr(exc, "code", type(exc).__name__)


@contextmanager
def turn_log():
    with tempfile.TemporaryDirectory() as tmp, patch.object(T.sqlite3, "sqlite_version", REPAIRED):
        # Simulated Windows hides both locking libraries. Each test owns a private database.
        lock = patch.object(T, "_take_lock", return_value=None) if T.fcntl is T.msvcrt is None else nullcontext()
        with lock, closing(T.TurnLog(os.path.join(tmp, "log"), codec="lz4", k=100)) as log:
            yield log


class Tbw1Tests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.multiple(nd, _CACHE=(None,) * 4, _SHADOW_DISABLED=False,
                                        _LAST_SHADOW_DIVERGENCE=None, _DIAGNOSTICS={}))
        with mode("auto"):
            self.wheel = _native.probe()
        if os.environ.get("RECURSION_REQUIRE_NATIVE") == "1":
            self.assertIsNotNone(self.wheel)
        switches = ("0", "auto", "1") if self.wheel else ("0", "auto")
        self.modes = [(s, h) for s in switches for h in ("0", "1")]

    def parity(self, name, args, expected):
        for switch in self.modes:
            with self.subTest(name=name, mode=switch), mode(*switch):
                op = nd.impl(name)
                if self.wheel and switch[0] != "0":
                    self.assertIsNot(op, nd._PURE[name])
                actual = outcome(op, *args)
                if not nd._same(actual, expected):
                    self.fail(f"unexpected result {str(actual)[:120]}")
                self.assertFalse(nd._SHADOW_DISABLED)

    def _check_gil_enabled(self):
        self.assertTrue(_native.free_threaded_build() and sys._is_gil_enabled())
        with mode("0"):
            expected = C.encode_frame(record(), ZERO, C.CODEC_LZ4)
        with mode("auto"), self.assertLogs(nd.__name__, level="ERROR"):
            self.assertEqual(C.encode_frame(record(), ZERO, C.CODEC_LZ4), expected)
            self.assertEqual(nd.active_mode(), nd.MODE_PY)
            with turn_log() as log:
                for i in range(1, 5):
                    self.assertEqual(log.append_turn(dict(kind="turn", turn_id=f"turn-{i}", payload={})), i)
                self.assertEqual(log.verify(), 4)
                self.assertEqual(log.gc()["horizon"], 0)
                self.assertIsNone(log.fault)
        with mode("1"), self.assertRaisesRegex(nd.NativeDispatchError, "E_FT_GIL_REENABLED"):
            C.encode_frame(record(), ZERO, C.CODEC_LZ4)

    def test_gil_enabled_fallback(self):
        with (patch.multiple(nd, _GIL_REENABLED=False, _GIL_LATCH_FN=None),
              patch.object(_native, "free_threaded_build", return_value=True),
              patch.object(sys, "_is_gil_enabled", return_value=True, create=True)):
            self._check_gil_enabled()
        if _native.free_threaded_build():
            code = "import runpy, sys; runpy.run_path(sys.argv[1])['Tbw1Tests']()._check_gil_enabled()"
            subprocess.run([sys.executable, "-I", "-B", "-X", "gil=1", "-c", code, __file__],
                           check=True, timeout=30)

    def test_strict_missing_wheel(self):
        with mode("1"), patch.object(_native, "probe", return_value=None):
            with self.assertRaisesRegex(nd.NativeDispatchError, "^E_NATIVE_REQUIRED: TBW1$"):
                C.encode_frame(record(), ZERO, C.CODEC_LZ4)

    def test_patched_sha256_overrides_cached_digest(self):
        frame, digest = nd._PURE[ENC](C.canonical(record()), ZERO)
        with (patch.object(bridge, "take_digest", return_value=digest) as cached,
              patch.object(C.hashlib, "sha256", wraps=sha256) as hashed):
            self.assertEqual(C.frame_digest(frame), digest)
            hashed.assert_called_once_with(frame)
            cached.assert_not_called()

    def test_null_frame_refusal(self):
        with turn_log() as log:
            log._conn.execute("ALTER TABLE turns RENAME TO original_turns")
            log._conn.execute("CREATE TABLE turns AS SELECT 1 AS seq, 'turn-1' AS turn_id, NULL AS frame, ? AS digest",
                              (ZERO,))
            with self.assertRaisesRegex(T.TurnLogRefusal, "^frame_refused:frame_not_bytes$"):
                log.verify()

    def test_wire_and_chain(self):
        records = [record(i, n=[-(1 << 63), (1 << 63) - 1, None, True, False],
                          text='1.0\\u00e9\n\t"\\', x={"\n": 1, " ": 2}, pad="a" * (i % 9))
                   for i in range(1, 261)]
        records[1]["refs"] = {"file": {"sha256": "a" * 64, "size": C.MAX_LENGTH}}
        records[-1]["kind"] = "effect"
        with mode("0"):
            frames, digests, _ = chain(records)
        for i in range(9):
            raw = C.canonical(records[i])
            prev = digests[i - 1] if i else ZERO
            self.parity(ENC, (memoryview(raw), bytearray(prev)), (frames[i], sha256(frames[i]).digest()))
        for switch in self.modes:
            with mode(*switch):
                self.assertEqual(chain(records), (frames, digests, ZERO))
        self.parity(VERIFY, (frames, digests, ZERO), [(r["seq"], r["turn_id"], C.canonical(r)) for r in records])

    def test_bounds_and_precedence(self):
        self.parity(VERIFY, ([], [], ZERO), [])
        for args in (([], [], b""), ([], [ZERO], ZERO), ([b""], [b"x"], ZERO)):
            self.parity(VERIFY, args, "E_TBW1_ARGS")
        self.parity(VERIFY, ([b""] * 65537, [], ZERO), "E_BATCH_BOUND")
        self.parity(VERIFY, ([b"x", b""], [ZERO, b"x"], ZERO), "E_TBW1_TRUNCATED")
        self.parity(VERIFY, ([bytearray(LIMIT + 46)], [ZERO], ZERO), None)
        self.parity(ENC, (b"", ZERO), "E_TBW1_ARGS")
        self.parity(ENC, (b"x", ZERO + b"x"), "E_TBW1_ARGS")
        self.parity(ENC, (b"x" * (LIMIT + 1), ZERO), "E_ALLOC_BOUND")
        self.parity(ENC, (memoryview(b"1234")[::2], ZERO), "BufferError")
        data = b"x" * LIMIT
        with mode("0"):
            expected = nd.impl(ENC)(data, ZERO)
        self.parity(ENC, (data, ZERO), expected)
        self.assertEqual(int.from_bytes(expected[0][9:13], "little"), zlib.crc32(data))

    def test_fault_matrix_and_verbatim_replay(self):
        with mode("0"):
            frames, digests, _ = chain(record(i) for i in (1, 2, 3))
            prev = digests[-1]
            raw = C.canonical(record(4, n=1))
            def encode(data):
                return nd.impl(ENC)(data, prev)[0]

            good = encode(raw)
            altered = encode(raw.replace(b'"n":1', b'"n":2'))
            cases = [
                (b"X" + good[1:], "E_TBW1_MAGIC"),
                (C.encode_frame(record(4), prev, C.CODEC_ZLIB), None),
                (good[:4] + b"c" + good[5:], "E_TBW1_ARGS"),
                (good[:44], "E_TBW1_TRUNCATED"), (good[:-1], "E_LZ4_CORRUPT"),
                (good[:5] + struct.pack("<I", LIMIT) + good[9:45] + b"\0", "E_LZ4_RATIO"),
                (good[:45] + b"\0", "E_LZ4_LEN"),
                (good[:9] + bytes([good[9] ^ 1]) + good[10:], "E_TBW1_CRC"),
                (good[:13] + ZERO + good[45:], "E_TBW1_PREV"),
                (altered, "E_TBW1_DIGEST"),
                (encode(raw.replace(b"2024", b"2026")), "E_TBW1_SCHEMA"),
                (encode(raw.replace(b'"seq":4', b'"seq":1')), "E_TBW1_GENESIS"),
                (encode(raw + b" "), "E_TBW1_CANONICAL"),
                (encode(raw.replace(b'"n":1', b'"n":1,"n":2')), "E_TBW1_CANONICAL"),
                (encode(raw.replace(b'"n":1', b'"z":1,"a":0')), "E_TBW1_CANONICAL"),
                (encode(raw.replace(b'"n":1', b'"n":-0')), "E_TBW1_CANONICAL"),
                (encode(raw.replace(b'"n":1', b'"n":' + b'1' * 5000)), "E_TBW1_SCHEMA"),
                (encode(raw.replace(b'"n":1', b'"n":' + b'[' * 32 + b'1' + b']' * 32)), "E_TBW1_SCHEMA"),
                (encode(raw.replace(b'"n":1', b'"n":' + b'[' * 31 + b'1 ' + b']' * 31)), "E_TBW1_CANONICAL"),
                (encode(raw.replace(b'"n":1', b'"n":"\x7f"')), "E_TBW1_CANONICAL"),
                (C.encode_frame(record(4, x="a" * LIMIT), prev, 2), None),
                (good + bytes(LIMIT), None),
                (good, [(4, "turn-4", raw)]),
            ]
            for data in (b"\\u00e9", b"{\"a\":\\u00e9}", b"\\u1234.", b"\\u100012345678901234567"):
                cases.append((encode(data), "E_TBW1_CANONICAL"))
            cases += [(encode(C.canonical(record(4, x=x))), None) for x in (1.0, -0.0, "\u00e9", "\ud800")]
        for i, (frame, expected) in enumerate(cases):
            digest = sha256(good if frame is altered else frame).digest()
            with self.subTest(i=i), turn_log() as log:
                self.parity(VERIFY, ([frame], [digest], prev), expected)
                for seq, (f, d) in enumerate(zip(frames + [frame], digests + [digest]), 1):
                    tid = "turn-other" if frame is good and seq == 4 else f"turn-{seq}"
                    log._conn.execute("INSERT INTO turns VALUES (?,?,?,?)", (seq, tid, f, d))
                with mode("0"):
                    reason = outcome(log.verify)
                self.assertTrue(reason == 4 or isinstance(reason, str) and reason.startswith("frame_"))
                if frame is good:
                    self.assertEqual(reason, "frame_row_mismatch")
                elif frame is altered:
                    self.assertEqual(reason, "frame_digest_mismatch")
                elif expected is None and not frame.startswith(good):
                    self.assertEqual(reason, 4)
                for switch in self.modes:
                    with mode(*switch):
                        self.assertEqual(outcome(log.verify), reason)

    def test_rewritten_frame_breaks_successor(self):
        with mode("0"):
            frames, digests, _ = chain(record(i) for i in range(1, 5))
            frames[2], digests[2] = nd.impl(ENC)(C.canonical(record(3, edit=True)), digests[1])
        self.parity(VERIFY, (frames, digests, ZERO), "E_TBW1_PREV")
        with turn_log() as log:
            for i, (frame, digest) in enumerate(zip(frames, digests), 1):
                log._conn.execute("INSERT INTO turns VALUES (?,?,?,?)", (i, f"turn-{i}", frame, digest))
            for switch in self.modes:
                with mode(*switch):
                    self.assertEqual(outcome(log.verify), "frame_refused:predecessor_mismatch")

    def test_verify_gc_and_chunk_fallback(self):
        with turn_log() as log:
            log.append_turns(dict(kind="turn", turn_id=f"turn-{i}", payload={"n": i}) for i in range(260))
            with (mode("auto"), patch.object(bridge, "verify_lz4_chain_batch", wraps=bridge.verify_lz4_chain_batch) as op,
                  patch.object(log, "_checked", wraps=log._checked) as single):
                self.assertEqual(log.verify(), 260)
                self.assertEqual(log.gc()["horizon"], 100)
                self.assertEqual([len(c.args[0]) for c in op.call_args_list], [128, 128, 4] * 2)
                if self.wheel:
                    single.assert_not_called()
            with (mode("auto"), patch.object(log, "_checked", wraps=log._checked) as single,
                  patch.object(bridge, "verify_lz4_chain_batch") as op):
                def fallback_middle(frames, digests, prev):
                    return None if op.call_count == 2 else nd._PURE[VERIFY](frames, digests, prev)

                op.side_effect = fallback_middle
                self.assertEqual(log.verify(), 260)
                self.assertEqual(single.call_count, 128)
            for code in ("E_LZ4_CORRUPT", "E_TBW1_DIGEST", "E_BATCH_BOUND", "E_NATIVE_REQUIRED", "E_FT_GIL_REENABLED"):
                with mode("auto"), patch.object(bridge, "verify_lz4_chain_batch", side_effect=nd.NativeDispatchError(code)):
                    self.assertEqual(outcome(log.verify), code if code.startswith(("E_NATIVE_", "E_FT_")) else 260)

    def test_legacy_and_shadow_tripwire(self):
        wheel = SimpleNamespace(BUILD_TAG=_native.build_tag(), lz4_compress_bounded=nd._compress,
                                NATIVE_VERSION=f"csl-native/{nd._effective_root_version()}/{_native.build_tag()}")
        with mode("1", "1"), patch.object(_native, "probe", return_value=wheel):
            self.assertIsNone(bridge.verify_lz4_chain_batch([], [], ZERO))
            frame = C.encode_frame(record(), ZERO, 2)
            self.assertEqual(frame, nd._PURE[ENC](C.canonical(record()), ZERO)[0])
            wheel.tbw1_verify_lz4_chain_batch = lambda *args: []
            with self.assertRaisesRegex(nd.NativeDispatchError, "E_NATIVE_SHADOW_DIVERGENCE"):
                bridge.verify_lz4_chain_batch([frame], [sha256(frame).digest()], ZERO)
            self.assertTrue(nd._SHADOW_DISABLED)

    def test_shadow_snapshots(self):
        raw, prev = bytearray(C.canonical(record())), bytearray(ZERO)
        frame, digest = nd._PURE[ENC](raw, prev)
        frames, hashes = [bytearray(frame)], [bytearray(digest)]
        def verify(frames_arg, **kwargs):
            frames[0].clear()
            hashes.clear()
            prev.clear()
            return nd._PURE[VERIFY](frames_arg, **kwargs)

        def encode(**kwargs):
            raw.clear()
            return nd._PURE[ENC](**kwargs)

        wheel = SimpleNamespace(tbw1_encode_lz4_frame=encode, tbw1_verify_lz4_chain_batch=verify)
        with mode("1", "1"), patch.object(_native, "probe", return_value=wheel):
            self.assertEqual(nd.impl(ENC)(canonical_json=raw, prev_digest=prev), (frame, digest))
            self.assertEqual(nd.impl(VERIFY)(frames, expected_digests=hashes, genesis_prev=prev),
                             [(1, "turn-1", C.canonical(record()))])

    def test_threads_and_five_step_convergence(self):
        raw = bytearray(C.canonical(record(text="test" * 384)))
        frame, digest = nd._PURE[ENC](raw, ZERO)
        frames, hashes, prev = [bytearray(frame)], [bytearray(digest)], bytearray(ZERO)
        refs = (raw, frames, frames[0], hashes, hashes[0], prev)
        enc, verify = nd.impl(ENC), nd.impl(VERIFY)

        def worker(gate):
            gate.wait()
            for _ in range(20):
                self.assertEqual(enc(raw, prev), (frame, digest))
                self.assertEqual(verify(frames, hashes, prev), [(1, "turn-1", raw)])

        def sample(pool):
            gate = threading.Barrier(4, timeout=30)
            for f in [pool.submit(worker, gate) for _ in range(4)]:
                f.result(timeout=60)
            gc.collect()
            return tuple(map(sys.getrefcount, refs))

        with ThreadPoolExecutor(4) as pool:
            baseline = sample(pool)
            for _ in range(5):
                self.assertEqual(sample(pool), baseline)
        if _native.free_threaded_build():
            self.assertFalse(sys._is_gil_enabled())

    def test_cold_import(self):
        code = """
import sys
sys.path.insert(0, sys.argv[1])
from recursion_core.events import turn_codec, turnlog
assert 'recursion_core.events._tbw1_native' not in sys.modules
from recursion_core.events import _tbw1_native
assert 'recursion_core.plugin_security._native_dispatch' not in sys.modules
assert 'csl_recursion_native' not in sys.modules
"""
        flags = ["-X", "gil=0", "-W", "error::RuntimeWarning"] if _native.free_threaded_build() else []
        subprocess.run([sys.executable, "-I", "-S", "-B", *flags, "-c", code, str(CORE)], check=True, timeout=30)


def workload(i):
    files = [dict(path=f"src/f{j}.py", size=i+j, sha256=sha256(f"{i}/{j}".encode()).hexdigest())
             for j in range(12)]
    r = record(i, files=files, text="")
    r["payload"]["text"] = "x" * (1536 - len(C.canonical(r["payload"])))
    assert len(C.canonical(r["payload"])) == 1536
    return r


def elapsed(call):
    start = time.perf_counter_ns()
    call()
    return (time.perf_counter_ns() - start) / 1e6


def peak(call):
    gc.collect()
    tracemalloc.start()
    try:
        call()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def throughput(verify, chains):
    def work(args, gate):
        gate.wait()
        for _ in range(80):
            verify(*args)

    samples = []
    with ThreadPoolExecutor(len(chains)) as pool:
        for _ in range(10):
            gate = threading.Barrier(len(chains) + 1, timeout=30)
            futures = [pool.submit(work, args, gate) for args in chains]
            start = time.perf_counter_ns()
            gate.wait()
            for f in futures:
                f.result()
            samples.append((time.perf_counter_ns() - start) / (80e6 * len(chains)))
    return median(samples[1:])


def benchmark():
    records = [workload(i) for i in range(1, 501)]
    samples = {}
    with mode("1"), turn_log() as log:
        log.append_turns(dict(kind=r["kind"], turn_id=r["turn_id"], payload=r["payload"]) for r in records)
        for switch in ("0", "1"):
            with mode(switch):
                encode = lambda: chain(records[:200])
                if switch == "0":
                    expected = encode()
                else:
                    assert encode() == expected
                assert log.verify() == 500
                for label, call in (("encode_ms", encode), ("verify_ms", log.verify)):
                    samples[switch, label] = median(elapsed(call) for _ in range(9))
                samples[switch, "verify_peak_bytes"] = median(peak(log.verify) for _ in range(5))
        for label in ("encode_ms", "verify_ms", "verify_peak_bytes"):
            pure, native = samples["0", label], samples["1", label]
            print(f"{_native.build_tag()} {label} pure={pure} native={native} "
                  f"pure/native={pure/native:.4f} native/pure={native/pure:.4f}", flush=True)
        if _native.free_threaded_build():
            chains = [chain(records[:128]) for _ in range(4)]
            verify = nd.impl(VERIFY)
            assert len(verify(*chains[0])) == 128
            one, four = throughput(verify, chains[:1]), throughput(verify, chains)
            print(f"ms/batch 1T={one:.6f} 4T={four:.6f} scaling={one/four:.4f}x")


if __name__ == "__main__":
    if os.environ.get("RECURSION_NATIVE_BENCH") == "1":
        benchmark()
    else:
        unittest.main()
