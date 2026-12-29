"""Parity, domain-guard, mode, and concurrency tests for bounded native LZ4 turn frames."""

from __future__ import annotations

import ast
import contextlib
import hashlib
import importlib.abc
import importlib.machinery
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import zlib
from unittest import mock

from recursion_core import _native, plugin_security
from recursion_core.events import _lz4_native as lz4_nat
from recursion_core.events import turn_codec as codec
from recursion_core.events import turnlog
from recursion_core.plugin_security import _native_dispatch as nd

ONE_MIB = 1 << 20


class _ContractError(ValueError):
    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


def _valid_version() -> str:
    return f"csl-native/{nd._effective_root_version()}/{_native.build_tag()}"


def _literal_only_lz4(data: bytes) -> bytes:
    """Valid alternative raw LZ4 block encoding (all literals) with distinct wire bytes."""
    out = bytearray()
    codec._lz4_last(out, data)
    return bytes(out)


def _make_native_module(
    *, alt_compress: bool = False, compress_fn=None, decompress_fn=None,
    version: str | None = None, build_tag: str | None = None,
    poisoned: bool = False, calls: list[str] | None = None,
) -> types.ModuleType:
    mod = types.ModuleType(_native.MODULE)
    mod.BUILD_TAG = _native.build_tag() if build_tag is None else build_tag
    mod.NATIVE_VERSION = _valid_version() if version is None else version
    mod.MAX_FRAME_BYTES = ONE_MIB
    mod.is_fork_poisoned = lambda: poisoned

    def _comp(data, *, max_out):
        if calls is not None:
            calls.append("compress")
        if compress_fn is not None:
            return compress_fn(data, max_out=max_out)
        raw = bytes(data)
        if len(raw) > ONE_MIB or type(max_out) is not int or not 1 <= max_out <= ONE_MIB:
            raise _ContractError("E_LZ4_BOUND", "size")
        out = _literal_only_lz4(raw) if alt_compress else codec.lz4_block_compress(raw)
        if len(out) > max_out:
            raise _ContractError("E_LZ4_BOUND", "output")
        return out

    def _decomp(data, *, expected_len, max_out=ONE_MIB):
        if calls is not None:
            calls.append("decompress")
        if decompress_fn is not None:
            return decompress_fn(data, expected_len=expected_len, max_out=max_out)
        raw = bytes(data)
        if len(raw) > ONE_MIB or type(expected_len) is not int or type(max_out) is not int or not 0 <= expected_len <= max_out <= ONE_MIB:
            raise _ContractError("E_LZ4_BOUND", "size")
        if expected_len > len(raw) * 255 + 16:
            raise _ContractError("E_LZ4_RATIO", "ratio")
        try:
            return codec.lz4_block_decompress(raw, expected_len)
        except codec.TurnFrameError as exc:
            raise _ContractError("E_LZ4_LEN" if exc.reason == "lz4_size_mismatch" else "E_LZ4_CORRUPT", exc.reason) from None

    mod.lz4_compress_bounded, mod.lz4_decompress_bounded = _comp, _decomp
    return mod


def _record(seq: int, text: str) -> dict:
    return {"seq": seq, "turn_id": f"turn-lz4-{seq}", "kind": "turn", "at": "2026-12-29T13:00:00.000Z", "payload": {"body": text, "n": seq}, "refs": {}}


def _jsonl_payload(target_bytes: int) -> str:
    lines, size, idx = [], 0, 0
    while size < target_bytes:
        h = hashlib.sha256(f"row-{idx}".encode("ascii")).hexdigest()[:16]
        line = json.dumps({"seq": idx, "kind": "turn", "tag": "alpha_beta", "hex": h}, separators=(",", ":"))
        lines.append(line)
        size += len(line) + 1
        idx += 1
    return "\n".join(lines)[:target_bytes]


def _incompressible_ascii(target_bytes: int) -> str:
    alphabet, out, idx = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#", [], 0
    while len(out) * 32 < target_bytes:
        digest = hashlib.sha256(idx.to_bytes(4, "little")).digest()
        out.append("".join(alphabet[b & 63] for b in digest))
        idx += 1
    return "".join(out)[:target_bytes]


@contextlib.contextmanager
def _native_env(switch: str | None = None, shadow: str | None = None):
    saved = {k: os.environ.get(k) for k in ("RECURSION_NATIVE", "RECURSION_NATIVE_SHADOW")}
    try:
        for k, val in (("RECURSION_NATIVE", switch), ("RECURSION_NATIVE_SHADOW", shadow)):
            os.environ.pop(k, None) if val is None else os.environ.__setitem__(k, val)
        yield
    finally:
        for k, val in saved.items():
            os.environ.pop(k, None) if val is None else os.environ.__setitem__(k, val)


class TurnCodecNativeLz4ParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved = (nd._CACHE, nd._GIL_REENABLED, nd._GIL_LATCH_FN, nd._SHADOW_DISABLED, nd._LAST_SHADOW_DIVERGENCE, dict(nd._DIAGNOSTICS))
        self._reset_dispatch()
        self.addCleanup(self._restore_dispatch)

    def _reset_dispatch(self) -> None:
        nd._CACHE, nd._GIL_REENABLED, nd._GIL_LATCH_FN = (None,) * 4, False, None
        nd._SHADOW_DISABLED, nd._LAST_SHADOW_DIVERGENCE = False, None
        nd._DIAGNOSTICS.clear()

    def _restore_dispatch(self) -> None:
        nd._CACHE, nd._GIL_REENABLED, nd._GIL_LATCH_FN, nd._SHADOW_DISABLED, nd._LAST_SHADOW_DIVERGENCE, diag = self._saved
        nd._DIAGNOSTICS.clear()
        nd._DIAGNOSTICS.update(diag)

    def test_cross_codec_roundtrip_matrix_and_distinct_encoder_bytes(self) -> None:
        calls: list[str] = []
        mod = _make_native_module(alt_compress=True, calls=calls)

        # 1. Helper-level matrix including empty, tiny, repetitive, random, JSONL, 64 KiB, and 1 MiB.
        raw_cases = [
            ("empty", b""),
            ("1b", b"x"),
            ("12b", b"0123456789ab"),
            ("13b", b"0123456789abc"),
            ("repetitive", b"the quick brown fox " * 256),
            ("random_4k", _incompressible_ascii(4096).encode("ascii")),
            ("jsonl_64k", _jsonl_payload(65536).encode("ascii")),
            ("1mib_compressible", (b"abcd0123" * (ONE_MIB // 8))),
            ("1mib_incompressible", _incompressible_ascii(ONE_MIB).encode("ascii")),
            ("above_1mib", (b"z" * (ONE_MIB + 1))),
        ]
        with mock.patch.object(_native, "probe", return_value=mod):
            for label, payload in raw_cases:
                with self.subTest(payload=label, size=len(payload)):
                    with _native_env("0"):
                        pure_blk = lz4_nat.compress_frame_lz4(payload)
                        self.assertEqual(lz4_nat.decompress_frame_lz4(pure_blk, len(payload)), payload)
                    with _native_env("auto"):
                        nat_blk = lz4_nat.compress_frame_lz4(payload)
                        # native -> native
                        self.assertEqual(lz4_nat.decompress_frame_lz4(nat_blk, len(payload)), payload)
                        # pure -> native
                        self.assertEqual(lz4_nat.decompress_frame_lz4(pure_blk, len(payload)), payload)
                    with _native_env("0"):
                        # native -> pure
                        self.assertEqual(lz4_nat.decompress_frame_lz4(nat_blk, len(payload)), payload)

        # Verify exact 1 MiB inclusive boundary routes through native when output <= 1 MiB.
        bound_calls: list[str] = []
        bound_mod = _make_native_module(alt_compress=False, calls=bound_calls)
        exact_1mib = b"abcd0123" * (ONE_MIB // 8)
        self.assertEqual(len(exact_1mib), ONE_MIB)
        with mock.patch.object(_native, "probe", return_value=bound_mod), _native_env("1", "1"):
            blk = lz4_nat.compress_frame_lz4(exact_1mib)
            self.assertEqual(lz4_nat.decompress_frame_lz4(blk, ONE_MIB), exact_1mib)
            self.assertFalse(nd._SHADOW_DISABLED)
        self.assertEqual(bound_calls, ["compress", "decompress"])

        # Verify distinct wire output still cross-decodes cleanly on repetitive <= 1 MiB frames.
        rep = _record(1, "repeat-segment " * 400)
        with mock.patch.object(_native, "probe", return_value=mod):
            with _native_env("0"):
                pure_frame = codec.encode_frame(rep, codec.GENESIS, codec.CODEC_LZ4)
            with _native_env("auto"):
                nat_frame = codec.encode_frame(rep, codec.GENESIS, codec.CODEC_LZ4)
                self.assertNotEqual(pure_frame, nat_frame)
                self.assertEqual(codec.decode_frame(pure_frame, codec.GENESIS), rep)
                self.assertEqual(codec.decode_frame(nat_frame, codec.GENESIS), rep)
            with _native_env("0"):
                self.assertEqual(codec.decode_frame(nat_frame, codec.GENESIS), rep)
        self.assertIn("compress", calls)
        self.assertIn("decompress", calls)

    def test_frame_boundary_above_1mib_and_incompressible_1mib_fallback(self) -> None:
        calls: list[str] = []
        mod = _make_native_module(calls=calls)

        # 1. > 1 MiB valid TBW1 frame stays in pure domain even under RECURSION_NATIVE=1.
        over_rec = _record(1, "A" * (ONE_MIB + 2048))
        self.assertGreater(len(codec.canonical(over_rec)), ONE_MIB)
        with mock.patch.object(_native, "probe", return_value=mod), _native_env("1"):
            frame = codec.encode_frame(over_rec, codec.GENESIS, codec.CODEC_LZ4)
            self.assertEqual(codec.decode_frame(frame, codec.GENESIS), over_rec)
        self.assertEqual(calls, [])

        # 2. Incompressible ~1 MiB TBW1 frame: native compress hits E_LZ4_BOUND, falls back to pure;
        #    compressed body exceeds 1 MiB so decode also uses pure seamlessly.
        noise_text = _incompressible_ascii(ONE_MIB - 256)
        noise_rec = _record(1, noise_text)
        canon_len = len(codec.canonical(noise_rec))
        self.assertLessEqual(canon_len, ONE_MIB)
        with mock.patch.object(_native, "probe", return_value=mod), _native_env("1", "1"):
            frame = codec.encode_frame(noise_rec, codec.GENESIS, codec.CODEC_LZ4)
            self.assertGreater(len(frame) - codec.HEADER_SIZE, ONE_MIB)
            self.assertEqual(codec.decode_frame(frame, codec.GENESIS), noise_rec)
            self.assertFalse(nd._SHADOW_DISABLED)
        self.assertEqual(calls, ["compress"])

    def test_negative_and_adversarial_frames_match_exact_refusal_reasons(self) -> None:
        calls: list[str] = []
        mod = _make_native_module(calls=calls)
        valid_32 = bytes.fromhex("4f61626364040004506461626364")
        cases = [
            ("empty_body", b"", 0, "lz4_truncated", False),
            ("empty_body_nonzero", b"", 16, "lz4_truncated", False),
            ("neg_len", b"\x00", -1, "lz4_overrun", False),
            ("bad_offset_zero", bytes.fromhex("4f616263640000045064616263"), 32, "lz4_bad_offset", True),
            ("bad_offset_oob", bytes.fromhex("4f616263640900045064616263"), 32, "lz4_bad_offset", True),
            ("truncated_offset", bytes.fromhex("4f6162636404"), 32, "lz4_truncated", True),
            ("overrun", valid_32, 31, "lz4_overrun", True),
            ("size_mismatch", valid_32, 33, "lz4_size_mismatch", True),
            ("ratio_bomb_empty_lit", b"\x00", ONE_MIB, "lz4_size_mismatch", True),
            ("ratio_bomb_trunc", b"\x1fA\x01\x00\xff", ONE_MIB, "lz4_truncated", True),
        ]
        with mock.patch.object(_native, "probe", return_value=mod):
            for label, body, length, expected_reason, expect_native in cases:
                with self.subTest(case=label):
                    before_pure = len(calls)
                    with _native_env("0"):
                        with self.assertRaises(codec.TurnFrameError) as pure_exc:
                            lz4_nat.decompress_frame_lz4(body, length)
                    self.assertEqual(len(calls), before_pure)
                    with _native_env("1", "1"):
                        with self.assertRaises(codec.TurnFrameError) as nat_exc:
                            lz4_nat.decompress_frame_lz4(body, length)
                    self.assertEqual(len(calls) - before_pure, 1 if expect_native else 0)
                    self.assertEqual(pure_exc.exception.reason, expected_reason)
                    self.assertEqual(nat_exc.exception.reason, expected_reason)
                    self.assertFalse(nd._SHADOW_DISABLED)
        self.assertEqual(calls.count("decompress"), 7)

        # Corrupt TBW1 LZ4 frame end-to-end through decode_frame.
        rec = _record(1, "hello " * 50)
        raw = codec.canonical(rec)
        bomb_frame = struct.pack("<4sBII32s", codec.MAGIC, codec.CODEC_LZ4, ONE_MIB, zlib.crc32(raw), codec.GENESIS) + b"\x00"
        with mock.patch.object(_native, "probe", return_value=mod):
            for mode, delta in (("0", 0), ("auto", 1), ("1", 1)):
                before = len(calls)
                with _native_env(mode), self.assertRaises(codec.TurnFrameError) as caught:
                    codec.decode_frame(bomb_frame, codec.GENESIS)
                self.assertEqual(caught.exception.reason, "lz4_size_mismatch")
                self.assertEqual(len(calls) - before, delta)

    def test_fail_closed_on_native_contract_violations(self) -> None:
        # 1. Native rejects a valid block with E_LZ4_CORRUPT -> must still raise TurnFrameError.
        mod_reject = _make_native_module(decompress_fn=lambda *_a, **_k: (_ for _ in ()).throw(_ContractError("E_LZ4_CORRUPT")))
        valid_blk = codec.lz4_block_compress(b"valid payload " * 10)
        with mock.patch.object(_native, "probe", return_value=mod_reject), _native_env("auto"):
            with self.assertRaises(codec.TurnFrameError) as caught:
                lz4_nat.decompress_frame_lz4(valid_blk, len(b"valid payload " * 10))
            self.assertEqual(caught.exception.reason, "lz4_corrupt")

        # 2. Native returns empty bytes on non-empty compress -> fails closed.
        self._reset_dispatch()
        mod_empty = _make_native_module(compress_fn=lambda *_a, **_k: b"")
        with mock.patch.object(_native, "probe", return_value=mod_empty), _native_env("auto"):
            with self.assertRaises(nd.NativeDispatchError) as caught_c:
                lz4_nat.compress_frame_lz4(b"non-empty")
            self.assertEqual(caught_c.exception.code, "E_LZ4_CORRUPT")

        # 3. Native returns wrong length on decompress -> fails closed.
        self._reset_dispatch()
        mod_short = _make_native_module(decompress_fn=lambda *_a, **_k: b"short")
        with mock.patch.object(_native, "probe", return_value=mod_short), _native_env("auto"):
            with self.assertRaises(codec.TurnFrameError) as caught_d:
                lz4_nat.decompress_frame_lz4(valid_blk, len(b"valid payload " * 10))
            self.assertEqual(caught_d.exception.reason, "lz4_size_mismatch")

    def test_modes_shadow_divergence_and_isolated_import_fallback(self) -> None:
        calls: list[str] = []
        mod = _make_native_module(alt_compress=True, calls=calls)
        rec = _record(1, "mode-check " * 64)

        # RECURSION_NATIVE=0 bypasses native entirely.
        with mock.patch.object(_native, "probe", return_value=mod), _native_env("0"):
            frame = codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4)
            self.assertEqual(codec.decode_frame(frame, codec.GENESIS), rec)
        self.assertEqual(calls, [])

        # RECURSION_NATIVE=auto + shadow=1 passes even with alternate valid LZ4 wire bytes.
        with mock.patch.object(_native, "probe", return_value=mod), _native_env("auto", "1"):
            frame = codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4)
            self.assertEqual(codec.decode_frame(frame, codec.GENESIS), rec)
            self.assertFalse(nd._SHADOW_DISABLED)
        self.assertEqual(calls, ["compress", "decompress"])

        # RECURSION_NATIVE=1 fails closed when native extension is absent.
        self._reset_dispatch()
        with mock.patch.object(_native, "probe", return_value=None), _native_env("1"):
            with self.assertRaises(nd.NativeDispatchError) as missing:
                codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4)
            self.assertEqual(missing.exception.code, "E_NATIVE_REQUIRED")
            # Zlib frames stay unaffected by native LZ4 dispatch.
            zframe = codec.encode_frame(rec, codec.GENESIS, codec.CODEC_ZLIB)
            self.assertEqual(codec.decode_frame(zframe, codec.GENESIS), rec)

        # Shadow divergence on corrupt native compressor latches _SHADOW_DISABLED.
        self._reset_dispatch()
        bad_mod = _make_native_module(compress_fn=lambda *_a, **_k: b"\x10Z")
        with mock.patch.object(_native, "probe", return_value=bad_mod), _native_env("auto", "1"):
            with self.assertRaises(nd.NativeDispatchError) as div:
                codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4)
            self.assertEqual(div.exception.code, nd.E_NATIVE_SHADOW_DIVERGENCE)
            self.assertTrue(nd._SHADOW_DISABLED)

        # Missing optional dispatch module: falls back in auto mode, refuses fail-shut in strict mode.
        self._reset_dispatch()
        pure_lz4_frame = codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4)
        nd_name = "recursion_core.plugin_security._native_dispatch"
        err_name = "recursion_core.plugin_security.errors"
        had_nd_attr = hasattr(plugin_security, "_native_dispatch")
        orig_nd_attr = getattr(plugin_security, "_native_dispatch", None)
        had_err_attr = hasattr(plugin_security, "errors")
        orig_err_attr = getattr(plugin_security, "errors", None)

        def _restore_ps_attrs() -> None:
            if had_nd_attr:
                plugin_security._native_dispatch = orig_nd_attr
            elif hasattr(plugin_security, "_native_dispatch"):
                delattr(plugin_security, "_native_dispatch")
            if had_err_attr:
                plugin_security.errors = orig_err_attr
            elif hasattr(plugin_security, "errors"):
                delattr(plugin_security, "errors")

        try:
            if hasattr(plugin_security, "_native_dispatch"):
                delattr(plugin_security, "_native_dispatch")
            with mock.patch.dict(sys.modules, {nd_name: None}):
                with _native_env("auto"):
                    frame = codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4)
                    self.assertEqual(codec.decode_frame(frame, codec.GENESIS), rec)
                with _native_env("1"):
                    for fn in (lambda: codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4),
                               lambda: codec.decode_frame(pure_lz4_frame, codec.GENESIS)):
                        with self.assertRaises(ModuleNotFoundError) as strict_exc:
                            fn()
                        self.assertEqual(strict_exc.exception.name, nd_name)

            # Broken internal dependency inside plugin_security propagates in BOTH auto and strict modes.
            self._reset_dispatch()
            if hasattr(plugin_security, "_native_dispatch"):
                delattr(plugin_security, "_native_dispatch")
            if hasattr(plugin_security, "errors"):
                delattr(plugin_security, "errors")
            saved_nd = sys.modules.pop(nd_name, None)
            try:
                with mock.patch.dict(sys.modules, {err_name: None}):
                    for mode in ("auto", "1"):
                        with _native_env(mode):
                            for fn in (lambda: codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4),
                                       lambda: codec.decode_frame(pure_lz4_frame, codec.GENESIS)):
                                with self.assertRaises(ModuleNotFoundError) as dep_exc:
                                    fn()
                                self.assertEqual(dep_exc.exception.name, err_name)
            finally:
                if saved_nd is not None:
                    sys.modules[nd_name] = saved_nd
        finally:
            _restore_ps_attrs()

    def test_turnlog_lz4_mixed_native_and_pure_replay_and_retry(self) -> None:
        if turnlog.fcntl is None and turnlog.msvcrt is None:
            self.skipTest("requires platform file lock")
        mod = _make_native_module(alt_compress=True)
        with tempfile.TemporaryDirectory(prefix="turnlog-lz4-parity-") as tmp:
            path = os.path.join(tmp, "turns.db")
            with mock.patch.object(_native, "probe", return_value=mod):
                with _native_env("auto"):
                    log = turnlog.TurnLog(path, codec="lz4", synchronous="NORMAL")
                    try:
                        seq1 = log.append_turn({"turn_id": "turn-m1", "kind": "turn", "payload": {"txt": "abc " * 80}})
                        self.assertEqual(seq1, 1)
                        # Idempotent retry across pure/native switch compares canonical decoded body.
                        with _native_env("0"):
                            self.assertEqual(
                                log.append_turn({"turn_id": "turn-m1", "kind": "turn", "payload": {"txt": "abc " * 80}}),
                                1,
                            )
                            seq2 = log.append_turn({"turn_id": "turn-m2", "kind": "turn", "payload": {"txt": "xyz " * 80}})
                            self.assertEqual(seq2, 2)
                        self.assertEqual(log.verify(), 2)
                    finally:
                        log.close()
                # Reopen and verify strictly in pure mode and native mode.
                for mode in ("0", "auto"):
                    with _native_env(mode):
                        cold = turnlog.TurnLog(path, codec="lz4", synchronous="NORMAL")
                        try:
                            self.assertEqual(cold.verify(), 2)
                            resumed = cold.resume()
                            self.assertEqual(resumed.seq, 2)
                        finally:
                            cold.close()

    def test_concurrent_freethreaded_stress_with_native_and_shadow(self) -> None:
        count_lock, counts = threading.Lock(), {"compress": 0, "decompress": 0}
        base_mod = _make_native_module(alt_compress=True)

        def _wrap(key: str, fn, *a, **kw):
            with count_lock:
                counts[key] += 1
            return fn(*a, **kw)

        mod = _make_native_module(
            compress_fn=lambda d, *, max_out: _wrap("compress", base_mod.lz4_compress_bounded, d, max_out=max_out),
            decompress_fn=lambda d, *, expected_len, max_out=ONE_MIB: _wrap("decompress", base_mod.lz4_decompress_bounded, d, expected_len=expected_len, max_out=max_out),
        )
        jsonl_text, noise_text = _jsonl_payload(16384), _incompressible_ascii(4096)
        barrier, errors, err_lock = threading.Barrier(12), [], threading.Lock()

        def worker(tid: int) -> None:
            try:
                barrier.wait(10.0)
                for step in range(8):
                    rec = _record(1, f"{tid}-{step}:{jsonl_text if (tid + step) % 2 == 0 else noise_text}")
                    if codec.decode_frame(codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4), codec.GENESIS) != rec:
                        raise AssertionError("roundtrip mismatch")
            except BaseException as exc:  # noqa: BLE001
                with err_lock:
                    errors.append(exc)

        with mock.patch.object(_native, "probe", return_value=mod), _native_env("auto", "1"):
            threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(30.0)
                self.assertFalse(t.is_alive())
            self.assertEqual((errors, nd._SHADOW_DISABLED, counts["compress"], counts["decompress"]), ([], False, 96, 96))

    def test_cold_start_concurrent_import_and_switch_flips(self) -> None:
        # 1. Deterministic paused-init cold-start race: thread B arrives while thread A is mid-way
        #    through importing _native_dispatch (module in sys.modules before impl exists).
        nd_name = "recursion_core.plugin_security._native_dispatch"
        orig_nd = sys.modules[nd_name]
        orig_path = pathlib.Path(orig_nd.__file__).resolve()
        had_attr = hasattr(plugin_security, "_native_dispatch")
        init_entered, t2_ready, init_release = threading.Event(), threading.Event(), threading.Event()
        rec = _record(1, "cold-init-race " * 32)
        cold_calls: list[str] = []
        cold_mod = _make_native_module(alt_compress=True, calls=cold_calls)

        class _PausedLoader(importlib.machinery.SourceFileLoader):
            def exec_module(self, module) -> None:
                init_entered.set()
                init_release.wait(10.0)
                super().exec_module(module)

        class _PausedFinder(importlib.abc.MetaPathFinder):
            def find_spec(self, fullname, path, target=None):
                if fullname == nd_name:
                    return importlib.machinery.ModuleSpec(fullname, _PausedLoader(fullname, str(orig_path)), origin=str(orig_path))
                return None

        finder, errors, results, err_lock = _PausedFinder(), [], [], threading.Lock()

        def run_one(signal_ready: bool) -> None:
            try:
                if signal_ready:
                    t2_ready.set()
                frame = codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4)
                results.append(codec.decode_frame(frame, codec.GENESIS))
            except BaseException as exc:  # noqa: BLE001
                with err_lock:
                    errors.append(exc)

        sys.modules.pop(nd_name, None)
        if hasattr(plugin_security, "_native_dispatch"):
            delattr(plugin_security, "_native_dispatch")
        sys.meta_path.insert(0, finder)
        try:
            with mock.patch.object(_native, "probe", return_value=cold_mod), _native_env("auto"):
                t1 = threading.Thread(target=run_one, args=(False,), daemon=True)
                t2 = threading.Thread(target=run_one, args=(True,), daemon=True)
                t1.start()
                self.assertTrue(init_entered.wait(5.0), "paused cold loader did not trigger")
                t2.start()
                self.assertTrue(t2_ready.wait(5.0))
                time.sleep(0.03)
                init_release.set()
                t1.join(15.0)
                t2.join(15.0)
                self.assertFalse(t1.is_alive() or t2.is_alive())
        finally:
            init_release.set()
            if finder in sys.meta_path:
                sys.meta_path.remove(finder)
            sys.modules[nd_name] = orig_nd
            if had_attr:
                plugin_security._native_dispatch = orig_nd
        self.assertEqual((errors, results, cold_calls.count("compress"), cold_calls.count("decompress")), ([], [rec, rec], 2, 2))

        # 2. Deterministic Barrier-coordinated native rounds ("auto" and "1") plus concurrent
        #    "0" <-> "auto" switch-flip stress with an admitted native module.
        flip_calls, flip_lock, stop_flip, flip_errors = [], threading.Lock(), threading.Event(), []
        base = _make_native_module(alt_compress=True)

        def _count(tag: str, fn, *a, **kw):
            with flip_lock:
                flip_calls.append(tag)
            return fn(*a, **kw)

        flip_mod = _make_native_module(
            compress_fn=lambda d, *, max_out: _count("c", base.lz4_compress_bounded, d, max_out=max_out),
            decompress_fn=lambda d, *, expected_len, max_out=ONE_MIB: _count("d", base.lz4_decompress_bounded, d, expected_len=expected_len, max_out=max_out),
        )

        def _roundtrip_once(tag: str) -> None:
            r = _record(1, f"{tag} " * 20)
            if codec.decode_frame(codec.encode_frame(r, codec.GENESIS, codec.CODEC_LZ4), codec.GENESIS) != r:
                raise AssertionError(f"{tag} roundtrip mismatch")

        def _run_workers(fn, count: int = 6) -> None:
            ws = [threading.Thread(target=fn, args=(i,), daemon=True) for i in range(count)]
            for w in ws:
                w.start()
            for w in ws:
                w.join(20.0)
                self.assertFalse(w.is_alive())

        with mock.patch.object(_native, "probe", return_value=flip_mod):
            for mode in ("auto", "1"):
                bar = threading.Barrier(6)
                with _native_env(mode):
                    def _sync_worker(tid: int, b=bar, m=mode) -> None:
                        try:
                            b.wait(10.0)
                            _roundtrip_once(f"sync-{m}-{tid}")
                        except BaseException as exc:  # noqa: BLE001
                            with err_lock:
                                flip_errors.append(exc)
                    _run_workers(_sync_worker)
            self.assertEqual((flip_errors, flip_calls.count("c"), flip_calls.count("d")), ([], 12, 12))

            def flipper() -> None:
                modes, idx = ("0", "auto"), 0
                while not stop_flip.is_set():
                    os.environ["RECURSION_NATIVE"] = modes[idx & 1]
                    idx += 1

            def flip_worker(tid: int) -> None:
                try:
                    for step in range(20):
                        _roundtrip_once(f"flip-{tid}-{step}")
                except BaseException as exc:  # noqa: BLE001
                    with err_lock:
                        flip_errors.append(exc)

            with _native_env("auto"):
                ft = threading.Thread(target=flipper, daemon=True)
                ft.start()
                _run_workers(flip_worker)
                stop_flip.set()
                ft.join(5.0)
        self.assertEqual(flip_errors, [])
        self.assertGreaterEqual(flip_calls.count("c"), 12)
        self.assertGreaterEqual(flip_calls.count("d"), 12)

    def test_live_compiled_extension_cross_decode_if_installed(self) -> None:
        with _native_env("auto"):
            real_mod = _native.probe()
        if real_mod is None:
            self.skipTest("compiled csl_recursion_native extension not installed")
        for label, text in (("tiny", "hello"), ("jsonl_64k", _jsonl_payload(65536)), ("repetitive", "abc123 " * 1000)):
            rec = _record(1, text)
            with self.subTest(case=label):
                with _native_env("0"):
                    pure_frame = codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4)
                with _native_env("1", "1"):
                    nat_frame = codec.encode_frame(rec, codec.GENESIS, codec.CODEC_LZ4)
                    self.assertEqual(codec.decode_frame(pure_frame, codec.GENESIS), rec)
                    self.assertEqual(codec.decode_frame(nat_frame, codec.GENESIS), rec)
                    self.assertFalse(nd._SHADOW_DISABLED)
                with _native_env("0"):
                    self.assertEqual(codec.decode_frame(nat_frame, codec.GENESIS), rec)

    def test_lz4_native_helper_imports_and_hygiene_minimal(self) -> None:
        helper_path = pathlib.Path(lz4_nat.__file__).resolve()
        raw = helper_path.read_bytes()
        # Tolerate CRLF working-copy checkouts (core.autocrlf=true) while still rejecting
        # bare CR and enforcing strict LF on the committed Git blob when .git is present.
        norm = raw.replace(b"\r\n", b"\n")
        self.assertTrue(norm.isascii() and b"\r" not in norm and norm.endswith(b"\n"))
        self.assertTrue(all(not ln.endswith((b" ", b"\t")) for ln in norm.splitlines()))
        repo_root = helper_path.parents[3]
        if (repo_root / ".git").exists():
            try:
                blob = subprocess.check_output(
                    ["git", "-C", str(repo_root), "show", "HEAD:core/recursion_core/events/_lz4_native.py"],
                    stderr=subprocess.DEVNULL,
                )
            except (OSError, subprocess.CalledProcessError):
                blob = None
            if blob is not None:
                self.assertTrue(blob.isascii() and b"\r" not in blob and blob.endswith(b"\n"))
                self.assertTrue(all(not ln.endswith((b" ", b"\t")) for ln in blob.splitlines()))
        tree = ast.parse(norm.decode("ascii"))
        allowed = {"__future__", "os", "recursion_core.events.turn_codec", "recursion_core.plugin_security"}
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, {"__import__", "eval", "exec"})
        self.assertLessEqual(imported, allowed)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


if __name__ == "__main__":
    unittest.main()
