"""Equivalence, edge-case, and concurrency contracts for remote codec and hand frames."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import io
import json
import re
import struct
import sys
import sysconfig
import threading
import unittest
from unittest.mock import patch

from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.framing import HEADER, MAX_FRAME_BYTES, encode_frame
from recursion_core.remote import codec, hand_frames


def _oracle_ascii_text(text: str, limit: int = 200) -> str:
    return text.encode("ascii", "backslashreplace").decode("ascii")[:limit]


def _oracle_without_id(reply: dict) -> dict:
    error = dict(reply["error"])
    detail = error.get("detail")
    error["detail"] = f"{detail};id_left_out" if detail else "id_left_out"
    shorter = {key: value for key, value in reply.items() if key != "id"}
    shorter["error"] = error
    return shorter


def _oracle_fitted(reply: dict, max_bytes: int = MAX_FRAME_BYTES) -> dict | None:
    candidates = [reply]
    error = codec.relay_error_of(reply)
    if error is not None:
        shorter = _oracle_without_id(reply) if "id" in reply else reply
        candidates.append(shorter)
        kept = {k: v for k, v in shorter["error"].items()
                if k in ("code", "layer", "delivered", "detail")}
        candidates.append({"ok": False, "error": kept})
        candidates.append({"ok": False, "error": {k: error[k] for k in ("code", "layer", "delivered")}})
    for candidate in candidates:
        try:
            encode_frame(candidate, max_bytes=max_bytes)
        except (FrameError, ValueError, TypeError):
            continue
        return candidate
    return None


def _oracle_relay_error(code: str, *, delivered: bool | str, detail: str | None = None,
                        request: dict | None = None, fields: dict[str, str] | None = None,
                        max_bytes: int = MAX_FRAME_BYTES) -> dict:
    if not (delivered is False or delivered is True or delivered == "unknown"):
        raise ValueError("invalid delivered")
    error = {"code": code, "layer": codec.RELAY_LAYER, "delivered": delivered}
    if detail:
        error["detail"] = _oracle_ascii_text(detail)
    for name, value in (fields or {}).items():
        if name not in ("code", "layer", "delivered", "detail"):
            error[name] = _oracle_ascii_text(str(value), 64)
    reply = {"ok": False, "error": error}
    if isinstance(request, dict) and "id" in request:
        val = request["id"]
        try:
            encode_frame({"id": val})
            id_ok = True
        except (FrameError, ValueError, TypeError):
            id_ok = False
        if id_ok:
            candidate = {**reply, "id": val}
            try:
                encode_frame(candidate, max_bytes=max_bytes)
                reply["id"] = val
            except (FrameError, ValueError, TypeError):
                return _oracle_without_id(candidate)
    return reply


def _free_threaded() -> bool:
    return bool(sysconfig.get_config_var("Py_GIL_DISABLED")) and getattr(sys.flags, "gil", None) == 0


class _PartialWriter(io.BytesIO):
    """Write at most ``step`` bytes per call to exercise partial-write framing loops."""

    def __init__(self, step: int = 7) -> None:
        super().__init__()
        self._step = step
        self.flushed = 0
        self.arg_types: list[type] = []

    def write(self, data) -> int:
        self.arg_types.append(type(data))
        view = memoryview(data).cast("B")
        return super().write(view[:self._step])

    def flush(self) -> None:
        self.flushed += 1
        super().flush()


class RemoteCodecEquivalenceTests(unittest.TestCase):
    def test_ascii_text_matches_oracle_across_ascii_unicode_subclasses_and_limits(self) -> None:
        class StrSub(str):
            pass

        class SliceSub(str):
            def __getitem__(self, key):
                return "replaced"

        class EncodeSub(str):
            def encode(self, *args):
                return b"custom"

        class IndexLimit:
            def __init__(self, value: int) -> None:
                self._value = value

            def __index__(self) -> int:
                return self._value

        samples = [
            "",
            "plain ascii text",
            "x" * 1000,
            "\x00\x01\x1f\x7f",
            "caf\u00e9 \u2603 \U0001f680",
            "a" * 198 + "\u00e9tail",
            "\u202e" + "z" * 300,
            "\ud800lone",
            StrSub("sub-ascii"),
            StrSub("sub-\u00e9"),
        ]
        for text in samples:
            for limit in (-5, -1, 0, 1, 5, 16, 200):
                with self.subTest(text=repr(text[:16]), limit=limit):
                    got = codec.ascii_text(text, limit)
                    self.assertIs(type(got), str)
                    self.assertEqual(got, _oracle_ascii_text(text, limit))

        self.assertEqual(codec.ascii_text("abc", None), "abc")
        self.assertEqual(codec.ascii_text("abc", IndexLimit(2)), "ab")
        self.assertEqual(codec.ascii_text(SliceSub("abc"), 1), "a")
        self.assertEqual(codec.ascii_text(EncodeSub("xyz"), 4), "cust")

    def test_copyable_id_and_relay_error_match_oracle_edge_cases(self) -> None:
        requests = [
            None,
            {},
            {"id": None},
            {"id": True},
            {"id": False},
            {"id": 0},
            {"id": -42},
            {"id": 1 << 1999},
            {"id": 1 << 2001},
            {"id": 10**5000},
            {"id": "req-123"},
            {"id": "a" * 65536},
            {"id": "a" * 70000},
            {"id": "a" * (MAX_FRAME_BYTES + 1)},
            {"id": "caf\u00e9"},
            {"id": "\ud800"},
            {"id": float("nan")},
            {"id": float("inf")},
            {"id": object()},
            {"id": {"nested": [1, 2, "ok"]}},
        ]
        for req in requests:
            with self.subTest(req=type(req).__name__):
                if isinstance(req, dict) and "id" in req:
                    try:
                        encode_frame({"id": req["id"]})
                        expected_ok = (True, req["id"])
                    except (FrameError, ValueError, TypeError):
                        expected_ok = (False, None)
                else:
                    expected_ok = (False, None)
                self.assertEqual(codec.copyable_id(req), expected_ok)
                for max_bytes in (120, 220, 1024, MAX_FRAME_BYTES):
                    got = codec.relay_error(
                        "scope_refused",
                        delivered=False,
                        detail="needs_manage:" + "d" * 40,
                        request=req,
                        fields={"method": "plugin.install", "needs": "manage", "code": "ignored"},
                        max_bytes=max_bytes,
                    )
                    exp = _oracle_relay_error(
                        "scope_refused",
                        delivered=False,
                        detail="needs_manage:" + "d" * 40,
                        request=req,
                        fields={"method": "plugin.install", "needs": "manage", "code": "ignored"},
                        max_bytes=max_bytes,
                    )
                    self.assertEqual(got, exp)

    def test_size_cap_subclasses_delivered_and_stateful_parity(self) -> None:
        self.assertIsNone(codec.fitted({"ok": True}, max_bytes=None))
        self.assertIsNone(codec.fitted({"ok": True}, max_bytes="x"))
        nan_reply = {"ok": True}
        self.assertIs(codec.fitted(nan_reply, max_bytes=float("nan")), nan_reply)

        none_cap_err = codec.relay_error("e", delivered=True, request={"id": 1}, max_bytes=None)
        self.assertNotIn("id", none_cap_err)
        self.assertEqual(none_cap_err["error"]["detail"], "id_left_out")

        class _HugeBody:
            def __len__(self) -> int:
                return 1 << 32

        class _HugeText:
            def encode(self, encoding: str) -> _HugeBody:
                return _HugeBody()

        with patch.object(codec, "_FRAME_JSON_ENCODE", lambda _m: _HugeText()):
            with self.assertRaises(struct.error):
                codec.frame_refusal({"ok": True}, max_bytes=1 << 32)
            with self.assertRaises(struct.error):
                codec.fitted({"ok": True}, max_bytes=1 << 32)

        class _UnknownLabel(str):
            def __eq__(self, other: object) -> bool:
                return other == "unknown"

        big_label = _UnknownLabel("x" * 350)
        reply = codec.relay_error("e", delivered=big_label, request={"id": "x" * 40}, max_bytes=450)
        self.assertNotIn("id", reply)
        self.assertEqual(reply["error"]["detail"], "id_left_out")
        self.assertIsNone(codec.frame_refusal(reply, max_bytes=450))

        surrogate_label = _UnknownLabel("\ud800")
        surrogate_reply = codec.relay_error("e", delivered=surrogate_label, request={"id": 1})
        self.assertNotIn("id", surrogate_reply)
        self.assertEqual(surrogate_reply["error"]["detail"], "id_left_out")

        class _CountingRequest(dict):
            def __getitem__(self, key):
                self[key] = dict.__getitem__(self, key) + 1
                return dict.__getitem__(self, key)

        self.assertEqual(codec.copyable_id(_CountingRequest(id=0)), (True, 2))
        self.assertEqual(codec.relay_error("e", delivered=False, request=_CountingRequest(id=0))["id"], 2)

        class _FailSecondIter(list):
            def __init__(self, items) -> None:
                super().__init__(items)
                self._calls = 0

            def __iter__(self):
                self._calls += 1
                if self._calls >= 2:
                    raise ValueError("second")
                return super().__iter__()

        stateful_reply = codec.relay_error("e", delivered=False, request={"id": _FailSecondIter([1])})
        self.assertNotIn("id", stateful_reply)
        self.assertEqual(stateful_reply["error"]["detail"], "id_left_out")

        class _AliasKey(str):
            def __hash__(self) -> int:
                return hash("alias")

        key_reply = codec.relay_error("e", delivered=False, fields={_AliasKey("code"): "other"})
        self.assertEqual(key_reply["error"], {"code": "e", "layer": "relay", "delivered": False})

    def test_patched_encode_frame_fitted_and_stream_contract(self) -> None:
        got = codec.relay_error("bad\ud800", delivered=False, detail="x", request={"id": 7})
        exp = _oracle_relay_error("bad\ud800", delivered=False, detail="x", request={"id": 7})
        self.assertEqual(got, exp)

        calls = []

        def spy(msg, *, max_bytes=MAX_FRAME_BYTES):
            calls.append((msg, max_bytes))
            return encode_frame(msg, max_bytes=max_bytes)

        with patch.object(codec, "encode_frame", spy):
            err = codec.relay_error("rate_limited", delivered=False, detail="cap", request={"id": 9})
            self.assertEqual(err["id"], 9)
            before_write = len(calls)
            self.assertGreaterEqual(before_write, 2)
            out = io.BytesIO()
            codec.write_message(out, err)
            self.assertEqual(len(calls), before_write + 1)
            self.assertEqual(calls[-1], (err, MAX_FRAME_BYTES))
            self.assertEqual(out.getvalue(), encode_frame(err))

        retry_reply = {
            "ok": False,
            "error": {"code": "e", "layer": "relay", "delivered": False, "extra": "keep"},
        }
        with patch.object(codec, "encode_frame", side_effect=[FrameError("once"), b"ok"]):
            retried = codec.fitted(retry_reply)
        self.assertIs(retried, retry_reply)
        self.assertEqual(retried["error"]["extra"], "keep")

        class _ExplodingDict(dict):
            def get(self, key, default=None):
                raise RuntimeError("boom")

        with self.assertRaises(RuntimeError):
            codec.fitted(_ExplodingDict(ok=True))

        class _ViewWriter:
            def __init__(self) -> None:
                self.seen = 0

            def write(self, data) -> int:
                self.seen += data.nbytes
                return data.nbytes

        view_writer = _ViewWriter()
        codec.write_message(view_writer, {"ok": True})
        self.assertEqual(view_writer.seen, len(encode_frame({"ok": True})))

        with patch.object(codec, "encode_frame", return_value=b""):
            codec.write_message(_ViewWriter(), {"ok": True})

    def test_fitted_exact_boundaries_and_write_message_partial_writes(self) -> None:
        base = codec.relay_error(
            "scope_refused",
            delivered=False,
            detail="x" * 160,
            request={"id": "i" * 300},
            fields={"method": "m" * 60, "needs": "manage"},
        )
        for limit in (50, 78, 79, 262, 263, 351, 352, 647, 648, MAX_FRAME_BYTES):
            with self.subTest(limit=limit):
                got = codec.fitted(base, max_bytes=limit)
                exp = _oracle_fitted(base, max_bytes=limit)
                self.assertEqual(got, exp)
                if got is not None:
                    buf = _PartialWriter(step=11)
                    codec.write_message(buf, got, max_bytes=limit)
                    self.assertEqual(buf.flushed, 1)
                    self.assertTrue(all(t is memoryview for t in buf.arg_types))
                    self.assertEqual(buf.getvalue(), encode_frame(got, max_bytes=limit))
                    self.assertEqual(codec.read_message(io.BytesIO(buf.getvalue()), max_bytes=limit), got)

        kept_detail = codec.fitted(base, max_bytes=263)
        self.assertIsNotNone(kept_detail)
        self.assertNotIn("id", kept_detail)
        self.assertNotIn("method", kept_detail["error"])
        self.assertIn("detail", kept_detail["error"])
        self.assertTrue(kept_detail["error"]["detail"].endswith(";id_left_out"))
        minimal_only = codec.fitted(base, max_bytes=262)
        self.assertIsNotNone(minimal_only)
        self.assertNotIn("detail", minimal_only["error"])

        non_relay = {"ok": True, "result": "r" * 200}
        self.assertIsNone(codec.fitted(non_relay, max_bytes=64))
        self.assertEqual(codec.fitted(non_relay, max_bytes=512), non_relay)

        class _ZeroWriter(io.BytesIO):
            def write(self, data) -> int:
                return 0

        with self.assertRaises(OSError):
            codec.write_message(_ZeroWriter(), {"ok": True})

    def test_cap_recursion_mutating_ids_and_frame_refusal_hook_parity(self) -> None:
        class _Cap(int):
            def __lt__(self, other: object) -> bool:
                raise RecursionError("comparison")

        with self.assertRaisesRegex(RecursionError, "comparison"):
            codec.fitted({"ok": True}, max_bytes=_Cap(100))

        request_copy: dict[str, object] = {}

        class _MutatingID(list):
            def __iter__(self):
                request_copy["id"] = 7
                return super().__iter__()

        request_copy["id"] = _MutatingID([1])
        self.assertEqual(codec.copyable_id(request_copy), (True, 7))

        request_err: dict[str, object] = {}

        class _MutatingFailSecond(list):
            def __init__(self, items) -> None:
                super().__init__(items)
                self._n = 0

            def __iter__(self):
                self._n += 1
                request_err["id"] = 7
                if self._n >= 2:
                    raise ValueError("second")
                return super().__iter__()

        request_err["id"] = _MutatingFailSecond([1])
        self.assertEqual(codec.relay_error("e", delivered=False, request=request_err)["id"], 7)

        fitted_reply: dict[str, object] = {
            "ok": False,
            "error": {"layer": "relay", "code": "e", "delivered": False},
        }

        class _MutatingFittedID(list):
            def __iter__(self):
                fitted_reply["error"]["code"] = "changed"
                raise ValueError("refuse")

        fitted_reply["id"] = _MutatingFittedID([1])
        self.assertEqual(codec.fitted(fitted_reply)["error"]["code"], "e")

        refusal_calls: list[object] = []

        def refuse_all(message, *, max_bytes=MAX_FRAME_BYTES):
            refusal_calls.append((message, max_bytes))
            return "no"

        with patch.object(codec, "frame_refusal", refuse_all):
            self.assertIsNone(codec.fitted({"ok": True}))
            self.assertEqual(codec.copyable_id({"id": 1}), (False, None))
            err = codec.relay_error("e", delivered=False, request={"id": 1})
            self.assertNotIn("id", err)
        self.assertEqual(len(refusal_calls), 3)

    def test_unhashable_metaclass_hooks_defaults_and_lazy_guards(self) -> None:
        # Unhashable metaclass subclasses must not raise TypeError in copyable_id, relay_error, or fitted.
        class _UnhashMeta(type):
            __hash__ = None

        class _UnhashStr(str, metaclass=_UnhashMeta):
            pass

        self.assertEqual(codec.copyable_id({"id": _UnhashStr("v")}), (True, "v"))
        self.assertEqual(codec.relay_error("e", delivered=False, request={"id": _UnhashStr("v")})["id"], "v")
        self.assertEqual(codec.fitted({"ok": False, "error": {"code": "e", "layer": "relay",
                                      "delivered": False}, "id": _UnhashStr("v")})["id"], "v")

        # Non-relay ChangingID mutating reply into relay error, and Cap(int).__lt__ mutating error code.
        mut_reply: dict[str, object] = {"ok": True}

        class _ChangingID(list):
            def __iter__(self):
                mut_reply.update(ok=False, error={"code": "e", "layer": "relay", "delivered": False})
                raise ValueError("refuse")

        mut_reply["id"] = _ChangingID([1])
        self.assertIsNone(codec.fitted(mut_reply))

        cap_reply = {"ok": False, "error": {"code": "e", "layer": "relay", "delivered": False}, "id": "x" * 200}

        class _MutCap(int):
            def __lt__(self, other):
                cap_reply["error"]["code"] = "changed"
                return super().__lt__(other)

        self.assertEqual(codec.fitted(cap_reply, max_bytes=_MutCap(120))["error"]["code"], "e")

        # _is_delivered_value replacement and __code__ swap must be honored by fitted.
        ok_relay = {"ok": False, "error": {"code": "e", "layer": "relay", "delivered": False}}
        with patch.object(codec, "_is_delivered_value", side_effect=ValueError("replaced_check")):
            with self.assertRaisesRegex(ValueError, "replaced_check"):
                codec.fitted(ok_relay)
        orig_deliv = codec._is_delivered_value.__code__
        def _boom_deliv(value):
            raise ValueError("changed_check")
        try:
            codec._is_delivered_value.__code__ = _boom_deliv.__code__
            with self.assertRaisesRegex(ValueError, "changed_check"):
                codec.fitted(ok_relay)
        finally:
            codec._is_delivered_value.__code__ = orig_deliv

        # ascii_text returning surrogate, huge RELAY_LAYER, and raising code with NaN id.
        with patch.object(codec, "ascii_text", lambda *_a: "\ud800"):
            res = codec.relay_error("e", delivered=False, detail="x", request={"id": 1})
            self.assertNotIn("id", res)
            self.assertTrue(res["error"]["detail"].endswith("id_left_out"))
        with patch.object(codec, "RELAY_LAYER", "r" * 200):
            res_layer = codec.relay_error("e", delivered=False, request={"id": 1}, max_bytes=128)
            self.assertNotIn("id", res_layer)
        class _RaisingCode(list):
            def __iter__(self):
                raise RuntimeError("code_iter")
        res_nan = codec.relay_error(_RaisingCode([1]), delivered=False, request={"id": float("nan")})
        self.assertNotIn("id", res_nan)

        # Hooks mutated during fields str(value), and without_id receiving original id.
        orig_copy = codec.copyable_id
        class _SwapCopy:
            def __str__(self):
                codec.copyable_id = lambda _req: (True, "after")
                return "ok"
        try:
            swapped = codec.relay_error("e", delivered=False, request={"id": "x"}, fields={"a": _SwapCopy()})
            self.assertEqual(swapped["id"], "after")
        finally:
            codec.copyable_id = orig_copy

        seen_without: list[object] = []
        orig_without = codec.without_id
        class _SwapWithout:
            def __str__(self):
                def spy_without(r):
                    seen_without.append(r["id"])
                    return orig_without(r)
                codec.without_id = spy_without
                return "ok"
        try:
            codec.relay_error("e", delivered=False, request={"id": "keep-id"}, fields={"a": _SwapWithout()}, max_bytes=1)
        finally:
            codec.without_id = orig_without
        self.assertEqual(seen_without, ["keep-id"])

        # frame_refusal.__kwdefaults__ mutation must be honored.
        with patch.dict(codec.frame_refusal.__kwdefaults__, max_bytes=0):
            self.assertEqual(codec.copyable_id({"id": 1}), (False, None))
            self.assertNotIn("id", codec.relay_error("e", delivered=False, request={"id": 1}))


class HandFramesEquivalenceTests(unittest.TestCase):
    def test_control_encode_decode_canonical_and_refusals(self) -> None:
        messages = [
            {"v": 1, "kind": "stop", "epoch": 1},
            {"v": 1, "kind": "resume", "epoch": hand_frames.U64},
            {"v": 1, "kind": "chunk", "job": "job_01-A", "seq": 0, "length": 4096},
            {"v": 1, "kind": "ack", "job": "job_01-A", "seq": 99, "status": "recorded"},
            {"v": 1, "kind": "ack", "job": "job_01-A", "seq": 100, "status": "discarded"},
            {"v": 1, "kind": "refusal", "job": "job_01-A", "code": "bad_crc", "detail": "caf\u00e9"},
        ]
        for msg in messages:
            raw = hand_frames.encode_control(msg)
            expected = json.dumps(msg, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            self.assertEqual(raw, expected)
            decoded = hand_frames.decode_control(raw)
            self.assertEqual(decoded, msg)
            self.assertIsNot(decoded, msg)

        bad_inputs = [
            (b'{"epoch":1,"epoch":2,"kind":"stop","v":1}', "duplicate_key"),
            (b'{"epoch": 1,"kind":"stop","v":1}', "not_canonical"),
            (b'{"kind":"stop","epoch":1,"v":1}', "not_canonical"),
            (b'{"epoch":Infinity,"kind":"stop","v":1}', "bad_control"),
            (b'{"epoch":true,"kind":"stop","v":1}', "bad_control"),
            (b'{"epoch":0,"kind":"stop","v":1}', "bad_control"),
            (b'{"job":"bad space","kind":"ack","seq":1,"status":"recorded","v":1}', "bad_control"),
            (b'{"job":"j1","kind":"ack","seq":1,"status":"other","v":1}', "bad_control"),
            (b'{"job":"j1","kind":"chunk","length":1,"seq":-1,"v":1}', "bad_control"),
            (b'{"code":"BAD","detail":"","job":"j1","kind":"refusal","v":1}', "bad_control"),
            (b'{"epoch":1,"kind":"unknown","v":1}', "unknown_kind"),
            (b'{"epoch":1,"kind":"stop","v":2}', "bad_version"),
            (b'{"epoch":1,"extra":0,"kind":"stop","v":1}', "bad_fields"),
            (b'\xff', "bad_utf8"),
            ("not-bytes", "bad_control"),
        ]
        for raw, expected_code in bad_inputs:
            with self.subTest(raw=raw, expected_code=expected_code):
                with self.assertRaises(hand_frames.FrameRefused) as caught:
                    hand_frames.decode_control(raw)
                self.assertEqual(caught.exception.code, expected_code)

    def test_hand_frames_honors_live_schema_matcher_and_hook_patches(self) -> None:
        stop = {"v": 1, "kind": "stop", "epoch": 1}
        with patch.object(hand_frames, "CONTROL_SCHEMAS", {}):
            for msg in (stop, {"v": 1, "kind": "stop"}):
                with self.assertRaises(hand_frames.FrameRefused) as caught:
                    hand_frames.encode_control(msg)
                self.assertEqual(caught.exception.code, "unknown_kind")

        orig_epoch_kind = hand_frames.CONTROL_SCHEMAS["stop"]["epoch"]
        try:
            hand_frames.CONTROL_SCHEMAS["stop"]["epoch"] = "u64"
            self.assertEqual(
                hand_frames.encode_control({"v": 1, "kind": "stop", "epoch": 0}),
                b'{"epoch":0,"kind":"stop","v":1}',
            )
        finally:
            hand_frames.CONTROL_SCHEMAS["stop"]["epoch"] = orig_epoch_kind

        with patch.object(hand_frames, "ACK_STATUSES", ("other",)):
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.encode_control({"v": 1, "kind": "ack", "job": "j", "seq": 0, "status": "recorded"})
            self.assertEqual(caught.exception.code, "bad_control")

        with patch.object(hand_frames, "_ID", re.compile("Z")):
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.encode_control({"v": 1, "kind": "chunk", "job": "j", "seq": 0, "length": 0})
            self.assertEqual(caught.exception.code, "bad_control")

        with patch.object(hand_frames, "_CODE", re.compile("Z")):
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.encode_control({"v": 1, "kind": "refusal", "job": "j", "code": "bad", "detail": ""})
            self.assertEqual(caught.exception.code, "bad_control")

        raw_stop = b'{"epoch":1,"kind":"stop","v":1}'
        with patch.object(hand_frames, "_pairs", side_effect=ValueError("hook")):
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.decode_control(raw_stop)
            self.assertEqual(caught.exception.code, "bad_control")

        with patch.object(hand_frames, "_no_constant", side_effect=hand_frames.FrameRefused("custom_const", "nan")):
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.decode_control(b"NaN")
            self.assertEqual(caught.exception.code, "custom_const")

        with self.assertRaises(hand_frames.FrameRefused) as caught:
            hand_frames._pairs(iter([("x", 0), ("x", 1)]))
        self.assertEqual(caught.exception.code, "duplicate_key")
        self.assertEqual(hand_frames._pairs(iter([("x", 0)])), {})

        class _FalsyMatcher:
            def __init__(self, value) -> None:
                self._value = value

            def fullmatch(self, _text: str):
                return self._value

        for falsy in (False, 0):
            with patch.object(hand_frames, "_ID", _FalsyMatcher(falsy)):
                with self.assertRaises(hand_frames.FrameRefused) as caught:
                    hand_frames.encode_control({"v": 1, "kind": "chunk", "job": "j1", "seq": 0, "length": 0})
                self.assertEqual(caught.exception.code, "bad_control")
            with patch.object(hand_frames, "_CODE", _FalsyMatcher(falsy)):
                with self.assertRaises(hand_frames.FrameRefused) as caught:
                    hand_frames.encode_control({"v": 1, "kind": "refusal", "job": "j1", "code": "ok", "detail": ""})
                self.assertEqual(caught.exception.code, "bad_control")

        orig_code = hand_frames._field.__code__
        def _reject_field(kind: str, value, what: str):
            raise FrameRefused("field_changed", "changed")  # noqa: F821
        try:
            hand_frames._field.__code__ = _reject_field.__code__
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.encode_control(stop)
            self.assertEqual(caught.exception.code, "field_changed")
        finally:
            hand_frames._field.__code__ = orig_code

        class _KeysBoomSchema(dict):
            def keys(self):
                raise RuntimeError("keys")

        class _ExtraIterSchema(dict):
            def __iter__(self):
                yield from super().__iter__()
                yield "extra"

        orig_stop_schema = hand_frames.CONTROL_SCHEMAS["stop"]
        try:
            hand_frames.CONTROL_SCHEMAS["stop"] = _KeysBoomSchema(epoch="epoch")
            self.assertEqual(hand_frames.encode_control(stop), raw_stop)
            hand_frames.CONTROL_SCHEMAS["stop"] = _ExtraIterSchema(epoch="epoch")
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.encode_control(stop)
            self.assertEqual(caught.exception.code, "bad_fields")
        finally:
            hand_frames.CONTROL_SCHEMAS["stop"] = orig_stop_schema

        shared = {"epoch": 1, "kind": "stop", "v": 1}
        with patch.object(hand_frames, "_pairs", lambda _pairs: shared):
            decoded = hand_frames.decode_control(raw_stop)
        self.assertIsNot(decoded, shared)
        shared["epoch"] = 0
        self.assertEqual(decoded["epoch"], 1)

        # Type check must short-circuit before reading matcher.fullmatch.
        class _BoomMatcher:
            @property
            def fullmatch(self):
                raise RuntimeError("looked up")
        with patch.object(hand_frames, "_ID", _BoomMatcher()):
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.encode_control({"kind": "chunk", "v": 1, "job": None, "seq": 0, "length": 0})
            self.assertEqual(caught.exception.code, "bad_control")
        with patch.object(hand_frames, "_CODE", _BoomMatcher()):
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.encode_control({"kind": "refusal", "v": 1, "job": "j1", "code": None, "detail": ""})
            self.assertEqual(caught.exception.code, "bad_control")

        # Schema(dict) subclass mutating _ID or _field inside items() must be honored.
        orig_ack = hand_frames.CONTROL_SCHEMAS["ack"]
        orig_id = hand_frames._ID
        class _MutSchema(dict):
            def items(self):
                hand_frames._ID = re.compile("x")
                return super().items()
        try:
            hand_frames.CONTROL_SCHEMAS["ack"] = _MutSchema(job="id", seq="u64", status="status")
            with self.assertRaises(hand_frames.FrameRefused) as caught:
                hand_frames.encode_control({"v": 1, "kind": "ack", "job": "j", "seq": 0, "status": "recorded"})
            self.assertEqual(caught.exception.code, "bad_control")
        finally:
            hand_frames.CONTROL_SCHEMAS["ack"] = orig_ack
            hand_frames._ID = orig_id

        # Self-restoring _pairs hook still triggers defensive copy; 1-arg _checked hook works.
        orig_pairs = hand_frames._pairs
        shared2 = {"epoch": 1, "kind": "stop", "v": 1}
        def _self_restore(pairs):
            hand_frames._pairs = orig_pairs
            return shared2
        try:
            hand_frames._pairs = _self_restore
            dec2 = hand_frames.decode_control(raw_stop)
        finally:
            hand_frames._pairs = orig_pairs
        shared2["epoch"] = 9
        self.assertEqual(dec2["epoch"], 1)

        checked_seen: list[dict] = []
        orig_checked = hand_frames._checked
        with patch.object(hand_frames, "_checked", lambda m: (checked_seen.append(m) or orig_checked(m))):
            self.assertEqual(hand_frames.decode_control(raw_stop)["epoch"], 1)
        self.assertEqual(len(checked_seen), 1)

        # int-subclass __eq__ in frame_refusal.__kwdefaults__ must not fire before exact type check.
        class _CapBoom(int):
            def __eq__(self, _other):
                raise RuntimeError("unexpected equality")

        orig_kw_max = codec.frame_refusal.__kwdefaults__["max_bytes"]
        try:
            codec.frame_refusal.__kwdefaults__["max_bytes"] = _CapBoom(codec.MAX_FRAME_BYTES)
            self.assertEqual(codec.copyable_id({"id": 1}), (True, 1))
            self.assertEqual(codec.relay_error("bad", delivered=False)["error"]["code"], "bad")
        finally:
            codec.frame_refusal.__kwdefaults__["max_bytes"] = orig_kw_max

        # encode_control must capture live canonical_json before invoking _checked.
        orig_canon = hand_frames.canonical_json
        def _mutating_checked(message):
            hand_frames.canonical_json = lambda _value: b"{}"
            return orig_checked(message)
        try:
            with patch.object(hand_frames, "_checked", _mutating_checked):
                self.assertEqual(hand_frames.encode_control(stop), raw_stop)
        finally:
            hand_frames.canonical_json = orig_canon

        # Lowering both MAX_FRAME_BYTES and frame_refusal default must match frame_refusal parity.
        for cap, want_copy, want_id in ((7, (False, None), False), (8, (True, 1), True)):
            with patch.object(codec, "MAX_FRAME_BYTES", cap), \
                 patch.dict(codec.frame_refusal.__kwdefaults__, max_bytes=cap):
                req = {"id": 1}
                self.assertEqual(codec.copyable_id(req), want_copy)
                err = codec.relay_error("bad", delivered=False, request=req)
                self.assertEqual("id" in err, want_id)
                self.assertIs(codec.frame_refusal(req) is None, want_id)

    def test_concurrent_8_threads_codec_and_hand_frames_no_bleed(self) -> None:
        if _free_threaded():
            self.assertIs(sys._is_gil_enabled(), False)
        threads = 8
        rounds = 80
        barrier = threading.Barrier(threads)

        def worker(tid: int) -> bool:
            barrier.wait(timeout=30)
            for step in range(rounds):
                req = {"id": f"worker-{tid}-step-{step}"}
                err = codec.relay_error(
                    "scope_refused",
                    delivered=False,
                    detail=f"tid={tid};step={step};caf\u00e9",
                    request=req,
                    fields={"method": "run.start", "needs": "run"},
                )
                fit = codec.fitted(err)
                self.assertEqual(fit, err)
                buf = io.BytesIO()
                codec.write_message(buf, fit)
                raw_wire = buf.getvalue()
                self.assertEqual(raw_wire, encode_frame(err))
                self.assertEqual(codec.read_message(io.BytesIO(raw_wire)), err)

                ctrl = {"v": 1, "kind": "chunk", "job": f"job-{tid}", "seq": step, "length": step * 16}
                enc = hand_frames.encode_control(ctrl)
                dec = hand_frames.decode_control(enc)
                self.assertEqual(dec, ctrl)
                self.assertEqual(HEADER.unpack_from(raw_wire, 0)[0], len(raw_wire) - HEADER.size)
            return True

        with ThreadPoolExecutor(max_workers=threads) as pool:
            self.assertEqual(list(pool.map(worker, range(threads))), [True] * threads)
        if _free_threaded():
            self.assertIs(sys._is_gil_enabled(), False)


if __name__ == "__main__":
    unittest.main()
