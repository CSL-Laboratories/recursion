"""Regression tests for events/hooks.py lock ordering and events/turn_codec.py validation."""
from __future__ import annotations

import tempfile
import threading
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.events import hooks as eh
from recursion_core.events import turn_codec as tc
from recursion_core.events import turnlog as tl
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.plugin_security import _native_dispatch


def _record(seq: int = 1, payload: dict | None = None) -> dict:
    return {
        "seq": seq,
        "turn_id": f"turn-{seq:06d}",
        "kind": "turn",
        "at": "2026-12-26T12:00:00.000Z",
        "payload": payload if payload is not None else {"msg": "ok"},
        "refs": {},
    }


class _HooksStub:
    pass


class TestEventsHardening(unittest.TestCase):
    def test_turnlog_lookup_during_unbind_and_replace(self) -> None:
        """Closing a detached handle must serialize mutations but allow concurrent lookups."""
        for replace in (False, True):
            with self.subTest(replace=replace), ThreadPoolExecutor(max_workers=1) as pool:
                hooks_obj = _HooksStub()
                looked_up = []

                def close() -> None:
                    self.assertTrue(eh._TURNLOG_OP_LOCK.locked())
                    looked_up.append(pool.submit(eh.turnlog_of, hooks_obj).result(timeout=2.0))

                original = SimpleNamespace(close=close)
                replacement = SimpleNamespace(close=lambda: None)
                with patch.object(eh, "open_turnlog", side_effect=[original, replacement]):
                    eh.bind_turnlog(hooks_obj, Path.cwd())
                    try:
                        if replace:
                            eh.bind_turnlog(hooks_obj, Path.cwd(), replace=True)
                        else:
                            eh.unbind_turnlog(hooks_obj)
                        self.assertEqual(looked_up, [None])
                        self.assertIs(eh.turnlog_of(hooks_obj), replacement if replace else None)
                    finally:
                        eh.unbind_turnlog(hooks_obj)

    @unittest.skipIf(tl.fcntl is None and tl.msvcrt is None, "needs POSIX fcntl or Windows msvcrt file locking")
    def test_unbind_turnlog_no_deadlock_with_callback_lookup(self) -> None:
        """unbind_turnlog must release _TURNLOG_LOCK before joining the writer thread."""
        hooks_obj = _HooksStub()
        entered = threading.Event()
        release = threading.Event()
        looked_up: list[object] = []

        with tempfile.TemporaryDirectory() as td:
            log = eh.bind_turnlog(hooks_obj, Path(td))

            def on_settle(_seq: int) -> None:
                entered.set()
                self.assertTrue(release.wait(5.0), "callback was not released")
                looked_up.append(eh.turnlog_of(hooks_obj))

            ticket = tl.EffectTicket(on_settle)
            append_done = threading.Event()

            def do_append() -> None:
                log.append_turn(
                    {"turn_id": "turn-000001", "kind": "effect", "payload": {"op": "run"}},
                    ticket=ticket,
                )
                append_done.set()

            unbind_done = threading.Event()

            def do_unbind() -> None:
                eh.unbind_turnlog(hooks_obj)
                unbind_done.set()

            t_append = threading.Thread(target=do_append, daemon=True)
            t_unbind = threading.Thread(target=do_unbind, daemon=True)
            try:
                t_append.start()
                self.assertTrue(entered.wait(2.0), "callback did not start")
                t_unbind.start()
                with log._cond:
                    self.assertTrue(log._cond.wait_for(lambda: log._closing, timeout=2.0), "close did not start")
                release.set()

                self.assertTrue(unbind_done.wait(2.0), "unbind_turnlog hung during callback lookup")
                self.assertTrue(append_done.wait(2.0), "append_turn hung")
                self.assertIsNone(ticket.error)
                self.assertEqual(looked_up, [None])
                self.assertIsNone(eh.turnlog_of(hooks_obj))
            finally:
                release.set()
                for thread in (t_append, t_unbind):
                    if thread.ident is not None:
                        thread.join(2.0)
                # Do not block cleanup on the operation lock if unbind itself deadlocked.
                if not t_unbind.is_alive():
                    eh.unbind_turnlog(hooks_obj)

    def test_turn_codec_rejects_lone_and_paired_surrogates(self) -> None:
        """turn_codec must reject UTF-16 surrogates in both values and object keys."""
        lone_val = _record(1, {"msg": "\ud800"})
        with self.assertRaises(tc.TurnFrameError) as ctx_val:
            tc.encode_frame(lone_val, tc.GENESIS)
        self.assertEqual(ctx_val.exception.reason, "string_surrogate")

        dup_pair = _record(1, {"x": {"\ud83d\ude00": 1, "\U0001f600": 2}})
        with self.assertRaises(tc.TurnFrameError) as ctx_key:
            tc.encode_frame(dup_pair, tc.GENESIS)
        self.assertEqual(ctx_key.exception.reason, "string_surrogate")

        raw_json = (
            b'{"at":"2026-12-26T12:00:00.000Z","kind":"turn",'
            b'"payload":{"msg":"\\ud800"},"refs":{},"seq":1,"turn_id":"turn-000001"}'
        )
        frame = tc._HEADER.pack(
            tc.MAGIC, tc.CODEC_ZLIB, len(raw_json), zlib.crc32(raw_json), tc.GENESIS
        ) + zlib.compress(raw_json, 6)
        with self.assertRaises(tc.TurnFrameError) as ctx_dec:
            tc.decode_frame(frame, tc.GENESIS)
        self.assertEqual(ctx_dec.exception.reason, "string_surrogate")

    def test_str_subclass_cannot_hide_surrogates(self) -> None:
        class MaskedText(str):
            def encode(self, *args, **kwargs):
                return b"safe"

        bad = MaskedText("\ud800")
        for value in (bad, {bad: 1}):
            with self.subTest(value=value), self.assertRaises(tc.TurnFrameError) as ctx:
                tc.encode_frame(_record(payload={"msg": value}), tc.GENESIS)
            self.assertEqual(ctx.exception.reason, "string_surrogate")

    def test_deep_payload_is_refused(self) -> None:
        value = "leaf"
        for _ in range(tc.MAX_DEPTH):
            value = [value]
        with self.assertRaises(tc.TurnFrameError) as ctx:
            tc.encode_frame(_record(payload={"msg": value}), tc.GENESIS)
        self.assertEqual(ctx.exception.reason, "value_too_deep")

    def test_lz4_final_literal_matches_lz4_flex(self) -> None:
        self.assertEqual(tc.lz4_block_decompress(b"\x31abc", 3), b"abc")
        for nibble in range(16):
            block = bytes([0x30 | nibble]) + b"abc"
            self.assertEqual(tc.lz4_block_decompress(block, 3), b"abc")
        with self.assertRaises(tc.TurnFrameError) as ctx:
            tc.lz4_block_decompress(b"\x31abc\x01", 3)
        self.assertEqual(ctx.exception.reason, "lz4_truncated")

    def test_shadow_accepts_lz4_flex_final_literal_result(self) -> None:
        # Supply the lz4_flex 0.14.2 result even on pure-Python CI workers.
        native = SimpleNamespace(lz4_decompress_bounded=lambda data, *, expected_len: b"abc")
        with patch.dict("os.environ", RECURSION_NATIVE_SHADOW="1"), \
                patch.object(_native_dispatch, "_probe_checked", return_value=native):
            decode = _native_dispatch.impl("lz4_decompress_bounded")
            self.assertEqual(decode(b"\x31abc", expected_len=3), b"abc")

    def test_lz4_frame_only_ignores_unused_final_nibble(self) -> None:
        record = _record(1, {"msg": "A" * 200})
        frame = tc.encode_frame(record, tc.GENESIS, codec=tc.CODEC_LZ4)
        final_sequence = b'\x90-000001"}'
        self.assertTrue(frame.endswith(final_sequence))
        final_token = len(frame) - len(final_sequence)
        accepted_flips: list[tuple[int, int]] = []
        for idx in range(len(frame)):
            for bit in range(8):
                ba = bytearray(frame)
                ba[idx] ^= 1 << bit
                try:
                    self.assertEqual(tc.decode_frame(bytes(ba), tc.GENESIS), record)
                    accepted_flips.append((idx, bit))
                except tc.TurnFrameError:
                    pass
        self.assertEqual(accepted_flips, [(final_token, bit) for bit in range(4)])


if __name__ == "__main__":
    unittest.main()
