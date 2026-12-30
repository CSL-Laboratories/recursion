"""In-memory wire contracts and effective grants for the remote relay and Hand."""

from __future__ import annotations

import io
import itertools
import json
import struct
import unittest
import zlib

from recursion_core.remote import codec, hand_frames as hand, rights

MIB = 1 << 20
U64 = (1 << 64) - 1
# Opaque strings on both hosts, including the line endings a text stream could change.
TEXTS = ("C:\\jobs\\\u00e9\\result\r\n", "/jobs/\u00e9/result\n", "\x00\t\"\\\U0001f680")


def compact(message, *, sort=False):
    return json.dumps(message, ensure_ascii=False, sort_keys=sort, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")


def framed(body):
    return len(body).to_bytes(4, "big") + body


class Fragmented(io.BytesIO):
    """Short transfers split even the length prefix and multibyte code points."""

    flushes = 0

    def read(self, size):
        return super().read(min(size, 2))

    def write(self, data):
        return super().write(data[:3])

    def flush(self):
        self.flushes += 1
        super().flush()


class RelayFrames(unittest.TestCase):
    def test_fragmented_frames_preserve_utf8_unknown_fields_and_types(self):
        messages = [{}, {"op": "ping"}]
        for i, text in enumerate(TEXTS):
            messages.append({"op": "control", "id": i, "method": "run.stop",
                             "params": {text: [None, True, False, -0.0, 1.25, U64]},
                             "future": {"\u03bb": text}})
        wire = Fragmented()
        expected = [framed(compact(message)) for message in messages]
        for message in messages:
            codec.write_message(wire, message)
        self.assertEqual(wire.getvalue(), b"".join(expected))
        self.assertEqual(wire.flushes, len(messages))
        wire.seek(0)
        for message, raw in zip(messages, expected, strict=True):
            decoded = codec.read_message(wire)
            self.assertIs(type(decoded), dict)
            self.assertEqual(decoded, message)
            self.assertEqual(codec.encode_frame(decoded), raw)
        self.assertIsNone(codec.read_message(wire))

    def test_capacity_counts_body_bytes_and_refuses_before_io(self):
        self.assertEqual(codec.MAX_FRAME_BYTES, MIB)
        for limit in (37, MIB):
            with self.subTest(limit=limit):
                options = {} if limit == MIB else {"max_bytes": limit}
                message = {"s": "\u00e9" + "x" * (limit - len(compact({"s": "\u00e9"})))}
                raw = framed(compact(message))
                output = io.BytesIO()
                codec.write_message(output, message, **options)
                self.assertEqual(output.getvalue(), raw)
                self.assertEqual(codec.read_message(io.BytesIO(raw), **options), message)
                self.assertIsNone(codec.frame_refusal(message, **options))
                message["s"] += "x"
                self.assertEqual(codec.frame_refusal(message, **options), "frame_too_large")
                with self.assertRaisesRegex(codec.FrameError, "^frame_too_large$"):
                    codec.write_message(output, message, **options)
                self.assertEqual(output.getvalue(), raw)
                stream = io.BytesIO(framed(compact(message)))
                with self.assertRaisesRegex(codec.FrameError, "^frame_too_large$"):
                    codec.read_message(stream, **options)
                self.assertEqual(stream.tell(), 4)

    def test_every_incomplete_prefix_is_truncated(self):
        raw = framed(compact({"s": TEXTS[0]}))
        for length in range(1, len(raw)):
            with self.subTest(length=length), self.assertRaisesRegex(codec.FrameError, "^frame_truncated$"):
                codec.read_message(Fragmented(raw[:length]))

    def test_fatal_bodies_are_not_recoverable_refusals(self):
        for body, reason in ((b"", "frame_not_json"), (b'{"x":}', "frame_not_json"),
                             (b'{}{}', "frame_not_json"), (b'{"x":"\xff"}', "frame_not_json"),
                             (b'{"x":"\xed\xa0\x80"}', "frame_not_json"),
                             (b"[]", "frame_not_object"), (b"null", "frame_not_object")):
            with self.subTest(body=body), self.assertRaisesRegex(codec.FrameError, "^" + reason + "$"):
                codec.read_message(io.BytesIO(framed(body)))

    def test_refusal_strips_request_and_preserves_next_frame(self):
        fields = (b'"x":NaN', b'"x":[Infinity]', b'"x":-Infinity', b'"x":1e999',
                  br'"x":[{"y":"\ud800"}]', br'"\uDFFF":0', br'"x":"\udfff","x":0',
                  b'"x":NaN,"x":0', br'"x":1,"\u0078":2')
        good = framed(br'{"pair":"\ud83d\ude80","literal":"\\ud800"}')
        for field, op in itertools.product(fields, ("control", "relay_hello")):
            with self.subTest(field=field, op=op):
                request = {"op": op, "id": 0, "method": "run.start", "params": {}}
                body = compact(request)[:-1] + b"," + field + b"}"
                stream = Fragmented(framed(body) + good)
                refused = codec.read_message(stream)
                self.assertIsInstance(refused, codec.RefusedFrame)
                self.assertEqual(refused.detail, "frame_not_json")
                self.assertEqual(refused, {"id": 0} if op == "control" else {"id": 0, "op": op})
                self.assertEqual(codec.read_message(stream), {"pair": "\U0001f680", "literal": r"\ud800"})
                self.assertIsNone(codec.read_message(stream))

    def test_unencodable_ids_never_escape_or_partially_write(self):
        for value in (float("nan"), float("inf"), float("-inf"), "\ud800", "\udfff"):
            with self.subTest(value=value):
                message = {"id": [{"nested": value}]}
                error = UnicodeEncodeError if isinstance(value, str) else ValueError
                self.assertEqual(codec.frame_refusal(message), "frame_not_encodable:" + error.__name__)
                self.assertEqual(codec.copyable_id(message), (False, None))
                self.assertNotIn("id", codec.relay_error("bad_frame", delivered=False, request=message))
                output = io.BytesIO()
                with self.assertRaises(error):
                    codec.write_message(output, message)
                self.assertEqual(output.getvalue(), b"")

    def test_relay_error_reserved_fields_and_ascii_limits(self):
        fields = dict.fromkeys(("code", "layer", "delivered", "detail"), "override")
        fields["method"] = "\u03bb" * 20
        reply = codec.relay_error("denied", delivered=False, request={"id": None},
                                  detail="\udfff" * 40, fields=fields)
        self.assertEqual(reply, {"ok": False, "id": None, "error": {
            "code": "denied", "layer": "relay", "delivered": False,
            "detail": (r"\udfff" * 40)[:200], "method": (r"\u03bb" * 20)[:64]}})
        self.assertIs(reply["error"]["delivered"], False)
        self.assertTrue(compact(reply).isascii())

    def test_fitted_preserves_delivery_at_each_exact_size_threshold(self):
        for delivered in (False, "unknown", True):
            base = {"layer": "relay", "code": "denied", "delivered": delivered}
            detail = dict(base, detail="reason;id_left_out")
            minimal = {"ok": False, "error": base}
            with_detail = {"ok": False, "error": detail}
            with_method = {"ok": False, "error": dict(detail, method="run.stop")}
            reply = {"ok": False, "error": dict(base, detail="reason", method="run.stop"), "id": "x" * 40}
            smaller = None
            for candidate in (minimal, with_detail, with_method, reply):
                limit = len(compact(candidate))
                with self.subTest(delivered=delivered, limit=limit):
                    self.assertEqual(codec.fitted(reply, max_bytes=limit), candidate)
                    self.assertEqual(codec.fitted(reply, max_bytes=limit - 1), smaller)
                smaller = candidate


def snapshot_bytes(epoch, seq, body):
    # Independent little-endian ABI oracle, also usable above the encoder's cap.
    size = len(body)
    header = struct.pack("<8sQQQII", b"CSLIPC01", epoch, seq + 1, seq, 1, size)
    slot = struct.pack("<QQII", epoch, seq, size, zlib.crc32(body))
    return header + slot + body


def refusal(detail):
    return {"kind": "refusal", "v": 1, "job": "J_-0", "code": "x" + "_9a" * 21, "detail": detail}


CONTROLS = (
    {"kind": "stop", "epoch": 1, "v": 1},
    {"kind": "resume", "epoch": U64, "v": 1},
    {"kind": "chunk", "job": "Z" * 64, "length": U64, "seq": 0, "v": 1},
    {"kind": "ack", "job": "a", "seq": U64, "status": "recorded", "v": 1},
    {"kind": "ack", "job": "_", "seq": 0, "status": "discarded", "v": 1},
    *(refusal(text) for text in TEXTS),
)


class HandFrames(unittest.TestCase):
    def assertRefused(self, code, operation, *args, **kwargs):
        with self.assertRaises(hand.FrameRefused) as caught:
            operation(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_binary_snapshot_boundaries_and_byte_order(self):
        self.assertEqual(hand.MAX_FRAME_BYTES, MIB)
        for epoch, seq, body in ((1, 0, b""), (2**32, 2**32 + 1, bytes(range(256))),
                                 (U64, U64 - 1, bytes(range(256)) * (MIB // 256))):
            with self.subTest(epoch=epoch, seq=seq):
                raw = snapshot_bytes(epoch, seq, body)
                self.assertEqual(hand.snapshot_size(len(body)), 64 + len(body))
                self.assertEqual(hand.encode_snapshot(epoch, seq, body), raw)
                result = hand.decode_snapshot(raw, epoch=epoch)
                self.assertIs(type(result.body), bytes)
                self.assertEqual((result.epoch, result.seq, result.body), (epoch, seq, body))
        over = b"x" * (MIB + 1)
        self.assertRefused("bad_length", hand.encode_snapshot, 1, 0, over)
        self.assertRefused("bad_length", hand.decode_snapshot, snapshot_bytes(1, 0, over))

    def test_unsigned_bounds_exclude_bools_and_sequence_wrap(self):
        raw = snapshot_bytes(1, 0, b"")
        for value in (-1, False, True, 1.0, U64 + 1):
            with self.subTest(value=value):
                self.assertRefused("bad_value", hand.snapshot_size, value)
                self.assertRefused("bad_value", hand.encode_snapshot, value, 0, b"")
                self.assertRefused("bad_value", hand.encode_snapshot, 1, value, b"")
                self.assertRefused("bad_value", hand.decode_snapshot, raw, epoch=value)
        self.assertRefused("bad_value", hand.snapshot_size, MIB + 1)
        self.assertRefused("bad_value", hand.encode_snapshot, 1, U64, b"")
        self.assertRefused("stale_frame", hand.decode_snapshot, snapshot_bytes(0, 0, b""))

    def test_snapshot_detects_each_single_bit_change(self):
        raw = snapshot_bytes(7, 13, b"\x00\r\n\xff")
        for bit in range(len(raw) * 8):
            damaged = bytearray(raw)
            damaged[bit // 8] ^= 1 << (bit % 8)
            with self.subTest(bit=bit), self.assertRaises(hand.FrameRefused):
                hand.decode_snapshot(bytes(damaged))

    def test_canonical_controls_and_closed_fields_for_every_kind(self):
        for message in CONTROLS:
            with self.subTest(message=message):
                expected = compact(message, sort=True)
                self.assertEqual(hand.encode_control(message), expected)
                self.assertEqual(hand.encode_control(dict(reversed(message.items()))), expected)
                self.assertEqual(hand.decode_control(expected), message)
                self.assertRefused("not_canonical", hand.decode_control, expected + b"\r\n")
                self.assertInvalidControl(dict(message, future=None), "bad_fields")
                for field in message:
                    missing = message.copy()
                    del missing[field]
                    self.assertInvalidControl(missing, "unknown_kind" if field == "kind" else "bad_fields")

    def assertInvalidControl(self, message, code):
        with self.subTest(invalid=message):
            self.assertRefused(code, hand.encode_control, message)
            self.assertRefused(code, hand.decode_control, compact(message, sort=True))

    def test_control_field_domains_on_both_paths(self):
        invalid = {
            "kind": ("STOP", "st\u043ep", 1),
            "v": (True, 1.0, 0, 2),
            "epoch": (True, 0, -1, U64 + 1, 1.0),
            "seq": (False, -1, U64 + 1, 0.0),
            "length": (True, -1, U64 + 1, "1"),
            "job": ("", "a" * 65, "j\u00e9", "job\n", "a/b", "a\\b", 1),
            "code": ("", "a" * 65, "A", "a-b", "_a", "a\u00e9", "a\n"),
            "status": ("Recorded", "unknown", "recorded\n", None),
            "detail": (None, 1, []),
        }
        for message in CONTROLS:
            for name in message:
                code = {"kind": "unknown_kind", "v": "bad_version"}.get(name, "bad_control")
                for value in invalid[name]:
                    self.assertInvalidControl({**message, name: value}, code)

    def test_control_utf8_byte_boundary(self):
        room = 2048 - len(compact(refusal("")))
        detail = "\u00e9" * (room // 2) + "!" * (room % 2)
        message = refusal(detail)
        raw = compact(message, sort=True)
        self.assertEqual(len(raw), 2048)
        self.assertEqual(hand.encode_control(message), raw)
        self.assertEqual(hand.decode_control(raw), message)
        self.assertInvalidControl(refusal(detail + "!"), "control_too_large")
        self.assertRefused("control_too_large", hand.decode_control, raw + b"\xff")

    def test_control_escape_aliases_and_nonfinite_numbers(self):
        template = compact(refusal("TOKEN"), sort=True)
        for token, code in ((br'"\u0061"', "not_canonical"), (br'"\ud83d\ude80"', "not_canonical"),
                            (br'"\uDC00"', "bad_control"), (b'"\xed\xb0\x80"', "bad_utf8"),
                            (b"NaN", "bad_control"), (b"Infinity", "bad_control"), (b"-Infinity", "bad_control")):
            with self.subTest(token=token):
                self.assertRefused(code, hand.decode_control, template.replace(b'"TOKEN"', token))
        self.assertRefused("duplicate_key", hand.decode_control, br'{"v":1,"\u0076":1,"kind":"stop","epoch":1}')
        # A non-finite token must fail parsing even where field validation would never inspect it.
        for token in (b"NaN", b"Infinity", b"-Infinity"):
            self.assertRefused("bad_control", hand.decode_control, b'{"future":' + token + b'}')
        for value in (float("nan"), float("inf"), float("-inf"), "\udfff"):
            self.assertRefused("bad_control", hand.canonical_json, {"nested": [value]})
        self.assertRefused("bad_control", hand.encode_control, refusal("\udfff"))


SCOPES = ("read", "run", "approve", "manage")


def control(method):
    return {"op": "control", "method": method}


def subsets(words):
    for size in range(len(words) + 1):
        yield from itertools.combinations(words, size)


class RightsContracts(unittest.TestCase):
    def test_canonical_order_independent_of_input_and_redundancy(self):
        expected = ("read", "run", "manage", "run.start", "run.list", "run.stop")
        for order in itertools.permutations(expected):
            self.assertEqual(rights.key_rights(iter(order)), expected, order)
        vocabulary = SCOPES + tuple(rights.METHOD_RIGHTS)
        self.assertEqual(rights.key_rights(reversed(vocabulary)), vocabulary)
        self.assertEqual(rights.key_rights(vocabulary), vocabulary)

    def test_reject_whole_grant_if_any_word_is_invalid(self):
        class Subclass(str):
            pass

        for word in ("all", "ping", "health", "*", "run.*", "run.stop ", "read\n",
                     "r\u00e9ad", "run/stop", "run\\stop", Subclass("run"), True, b"run", None):
            with self.subTest(word=word):
                with self.assertRaises(rights.RightsRefused) as caught:
                    rights.key_rights(iter(("read", word, "run.stop")))
                self.assertIs(caught.exception.word, word)
        for words in (b"read", "read", (), ("run.stop", "read", "run.stop")):
            with self.subTest(words=words), self.assertRaises(rights.RightsRefused):
                rights.key_rights(iter(words) if isinstance(words, tuple) else words)

    def test_each_method_delegates_only_itself_within_its_scope(self):
        rows = [(name, scope, control(name)) for name, scope in rights.METHOD_RIGHTS.items()]
        rows.extend((op, "read", {"op": op}) for op in ("ping", "health"))
        for method, scope in rights.METHOD_RIGHTS.items():
            with self.subTest(method=method):
                child = rights.key_rights([method])
                parent = rights.key_rights([scope])
                for name, required, frame in rows:
                    denied = (name, required)
                    self.assertEqual(rights.needs(child, frame), None if name == method else denied, name)
                    self.assertEqual(rights.needs(parent, frame), None if required == scope else denied, name)

    def test_unknown_frames_require_every_scope_even_with_all_methods(self):
        class Subclass(str):
            pass

        cases = ((control("run.stop\n"), "run.stop\n"), (control("read"), "read"),
                 (control(["run.stop"]), "list"), (control(Subclass("run.stop")), "Subclass"),
                 ({"op": "run.stop"}, "op:run.stop"), ({"op": Subclass("ping")}, "op:Subclass"),
                 ({"op": "other", "method": "run.stop"}, "op:other"), ({}, "op:NoneType"))
        for frame, name in cases:
            self.assertEqual(rights.frame_method(frame), (name, "all"))
            for scopes in subsets(SCOPES):
                with self.subTest(frame=frame, scopes=scopes):
                    held = rights.key_rights(scopes + tuple(rights.METHOD_RIGHTS))
                    self.assertEqual(rights.needs(held, frame), None if scopes == SCOPES else (name, "all"))

    def test_effective_intersection_subset_and_delegation(self):
        # Include overlapping grants. A scope implicitly grants its individual methods,
        # so intersecting the literal words alone would lose run.stop under run.
        leaves = {"run.stop": "run", "run.list": "read"}
        frames = {
            "run.stop": control("run.stop"), "run.start": control("run.start"),
            "run.list": control("run.list"), "ping": {"op": "ping"},
            "approval.answer": control("approval.answer"), "workspace.publish": control("workspace.publish"),
            "unknown": control("future"),
        }
        access = {}
        for words in subsets(SCOPES + tuple(leaves)):
            # Empty is the bottom for needs(), never a valid key.
            grant = rights.key_rights(words) if words else ()
            effective = frozenset(words).union(name for name, scope in leaves.items() if scope in words)
            allowed = {name for name, frame in frames.items() if rights.needs(grant, frame) is None}
            if effective in access:
                self.assertEqual(allowed, access[effective], words)
            access[effective] = allowed

        self.assertEqual(access[frozenset()], set())
        self.assertEqual(access[frozenset(("run.stop",))], {"run.stop"})
        self.assertEqual(access[frozenset(("run", "run.stop"))], {"run.stop", "run.start"})
        self.assertEqual(access[frozenset(SCOPES + tuple(leaves))], set(frames))
        for parent, child in itertools.product(access, repeat=2):
            pair = (sorted(parent), sorted(child))
            self.assertEqual(access[parent & child], access[parent] & access[child], pair)
            self.assertEqual(child <= parent, access[child] <= access[parent], pair)
            self.assertEqual(child < parent, access[child] < access[parent], pair)


if __name__ == "__main__":
    unittest.main()
