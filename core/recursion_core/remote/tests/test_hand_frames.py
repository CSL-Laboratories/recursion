"""One-slot CSLIPC01 snapshots and closed control messages (lane REMOTE, wave 3, ``hand_frames``).

Pure: no socket, no file but this package's own source (read for the AST check).
"""

from __future__ import annotations

import ast
import json
import unittest
import zlib
from pathlib import Path

from recursion_core.plugin_host import polyglot_abi
from recursion_core.remote import hand_frames
from recursion_core.remote.hand_frames import (MAX_CONTROL_BYTES, FrameRefused, decode_control, decode_snapshot,
                                               encode_control, encode_snapshot)

SOURCE = Path(hand_frames.__file__).resolve()


def image(epoch, w, r, slots, cap, slot_epoch, seq, length, crc, body, tail=b"") -> bytes:
    # A snapshot built by hand from polyglot_abi's own structs, so each field can be set wrong on its own.
    return (polyglot_abi.HEADER.pack(polyglot_abi.MAGIC, epoch, w, r, slots, cap)
            + polyglot_abi.SLOT.pack(slot_epoch, seq, length, crc) + body + tail)


def sound(epoch=7, seq=3, body=b"result-bytes") -> dict:
    return {"epoch": epoch, "w": seq + 1, "r": seq, "slots": 1, "cap": len(body), "slot_epoch": epoch, "seq": seq,
            "length": len(body), "crc": zlib.crc32(body) & 0xFFFFFFFF, "body": body}


def refusal_code(work) -> str:
    try:
        work()
    except FrameRefused as exc:
        return exc.code
    return "accepted"


def refusal(job="job-1", detail="") -> dict:
    return {"v": 1, "kind": "refusal", "job": job, "code": "bad_crc", "detail": detail}


class SnapshotTests(unittest.TestCase):
    def test_hand_frames_round_trip(self) -> None:
        frame = encode_snapshot(7, 3, b"result-bytes")
        self.assertEqual(frame, image(**sound()))
        snapshot = decode_snapshot(frame, epoch=7)
        self.assertEqual((snapshot.epoch, snapshot.seq, snapshot.body), (7, 3, b"result-bytes"))
        self.assertEqual(len(frame), polyglot_abi.HEADER.size + polyglot_abi.SLOT.size + len(b"result-bytes"))
        self.assertEqual(decode_snapshot(encode_snapshot(1, 0, b"")).body, b"")

    def test_hand_frames_geometry(self) -> None:
        frame = encode_snapshot(9, 41, b"abc")
        magic, epoch, w, r, slots, cap = polyglot_abi.HEADER.unpack_from(frame, 0)
        self.assertEqual((magic, epoch, w, r, slots, cap), (b"CSLIPC01", 9, 42, 41, 1, 3))
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**sound(), "w": 3 + 2}))), "bad_geometry")
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**sound(), "w": 3}))), "bad_geometry")
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**sound(), "r": 2}))), "bad_geometry")
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**sound(), "slots": 2}))), "bad_geometry")
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**sound(), "slots": 0}))), "bad_geometry")

    def test_hand_frames_crc(self) -> None:
        body = b"result-bytes"
        good = sound(body=body)
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**good))), "accepted")
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**good, "crc": good["crc"] ^ 1}))), "bad_crc")
        flipped = b"R" + body[1:]
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**good, "body": flipped}))), "bad_crc")
        frame = bytearray(encode_snapshot(7, 3, body))
        frame[-1] ^= 0x01
        self.assertEqual(refusal_code(lambda: decode_snapshot(bytes(frame))), "bad_crc")

    def test_hand_frames_body_agreement(self) -> None:
        good = sound()
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**good, tail=b"\x00"))), "bad_length")
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**good, "cap": good["cap"] + 1}))),
                         "bad_length")
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**good, "length": good["length"] - 1}))),
                         "bad_length")
        self.assertEqual(refusal_code(lambda: decode_snapshot(encode_snapshot(7, 3, b"abc")[:-1])), "bad_length")
        self.assertEqual(refusal_code(lambda: decode_snapshot(b"CSLIPC01")), "bad_length")
        self.assertEqual(refusal_code(lambda: decode_snapshot(image(**{**good, "slot_epoch": 8}))), "stale_frame")
        self.assertEqual(refusal_code(lambda: decode_snapshot(encode_snapshot(7, 3, b"x"), epoch=8)), "stale_frame")
        bad_magic = b"CSLIPC02" + encode_snapshot(7, 3, b"x")[8:]
        self.assertEqual(refusal_code(lambda: decode_snapshot(bad_magic)), "bad_header")
        self.assertEqual(refusal_code(lambda: decode_snapshot(bytearray(encode_snapshot(7, 3, b"x")))), "bad_frame")
        self.assertEqual(refusal_code(lambda: encode_snapshot(0, 3, b"x")), "bad_value")
        self.assertEqual(refusal_code(lambda: encode_snapshot(True, 3, b"x")), "bad_value")
        self.assertEqual(refusal_code(lambda: encode_snapshot(1, polyglot_abi.U64, b"x")), "bad_value")
        self.assertEqual(refusal_code(lambda: encode_snapshot(1, 0, "x")), "bad_value")

    def test_hand_frames_reuse_polyglot_constants(self) -> None:
        self.assertIs(hand_frames.HEADER, polyglot_abi.HEADER)
        self.assertIs(hand_frames.SLOT, polyglot_abi.SLOT)
        self.assertIs(hand_frames.MAGIC, polyglot_abi.MAGIC)
        self.assertEqual((polyglot_abi.HEADER.size, polyglot_abi.SLOT.size), (40, 24))
        tree = ast.parse(SOURCE.read_text(encoding="ascii"))
        assigned = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                self.assertNotEqual(name, "Struct", "hand_frames defines no struct of its own")
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                assigned |= {target.id for target in targets if isinstance(target, ast.Name)}
        self.assertFalse(assigned & {"HEADER", "SLOT", "MAGIC"})
        imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                    and node.module == "recursion_core.plugin_host.polyglot_abi" for alias in node.names}
        self.assertTrue({"HEADER", "SLOT", "MAGIC"} <= imported)
        # The vector image of polyglot_abi, read through the same structs: its header and its slot of b"csl".
        vector = polyglot_abi.vector_image()
        self.assertEqual(hand_frames.HEADER.unpack_from(vector, 0),
                         (polyglot_abi.MAGIC, polyglot_abi.VECTOR_EPOCH, 3, 0, polyglot_abi.VECTOR_SLOTS,
                          polyglot_abi.VECTOR_CAP))
        at = polyglot_abi.HEADER.size + 1 * (polyglot_abi.SLOT.size + polyglot_abi.VECTOR_CAP)
        frame = encode_snapshot(polyglot_abi.VECTOR_EPOCH, 1, b"csl")
        self.assertEqual(frame[40:64], vector[at:at + 24])
        self.assertEqual(frame[64:], vector[at + 24:at + 24 + 3])
        self.assertEqual(frame[:8], vector[:8])


class ControlTests(unittest.TestCase):
    def test_hand_frames_control_round_trip(self) -> None:
        for message in ({"v": 1, "kind": "stop", "epoch": 4}, {"v": 1, "kind": "resume", "epoch": 5},
                        {"v": 1, "kind": "chunk", "job": "j", "seq": 0, "length": 12},
                        {"v": 1, "kind": "ack", "job": "j", "seq": 2, "status": "discarded"}, refusal()):
            raw = encode_control(message)
            self.assertEqual(raw, json.dumps(message, sort_keys=True, separators=(",", ":")).encode("utf-8"))
            self.assertEqual(decode_control(raw), message)

    def test_hand_frames_control_closed(self) -> None:
        stop = {"v": 1, "kind": "stop", "epoch": 4}
        self.assertEqual(refusal_code(lambda: encode_control({**stop, "extra": 1})), "bad_fields")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"epoch":4,"extra":1,"kind":"stop","v":1}')),
                         "bad_fields")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"kind":"stop","v":1}')), "bad_fields")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"epoch":4,"kind":"launch","v":1}')), "unknown_kind")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"epoch":4,"kind":"stop","v":2}')), "bad_version")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"epoch":true,"kind":"stop","v":1}')), "bad_control")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"epoch":0,"kind":"stop","v":1}')), "bad_control")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"epoch":NaN,"kind":"stop","v":1}')), "bad_control")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"epoch": 4,"kind":"stop","v":1}')), "not_canonical")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"kind":"stop","epoch":4,"v":1}')), "not_canonical")
        self.assertEqual(refusal_code(lambda: decode_control(b'[1]')), "bad_control")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"v":1')), "bad_control")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"code":"x","detail":"\xff","job":"j","kind":"refusal"'
                                                             b',"v":1}')), "bad_utf8")
        lone = b'{"code":"x","detail":"\\ud800","job":"j","kind":"refusal","v":1}'
        self.assertEqual(refusal_code(lambda: decode_control(lone)), "bad_control")
        self.assertEqual(refusal_code(lambda: decode_control("{}")), "bad_control")

    def test_hand_frames_duplicate_keys(self) -> None:
        self.assertEqual(refusal_code(lambda: decode_control(b'{"epoch":4,"epoch":5,"kind":"stop","v":1}')),
                         "duplicate_key")
        self.assertEqual(refusal_code(lambda: decode_control(b'{"epoch":4,"kind":"stop","kind":"stop","v":1}')),
                         "duplicate_key")

    def test_hand_frames_control_limit(self) -> None:
        self.assertEqual(MAX_CONTROL_BYTES, 2048)
        empty = len(encode_control(refusal()))
        at_limit = refusal(detail="d" * (2048 - empty))
        raw = encode_control(at_limit)
        self.assertEqual(len(raw), 2048)
        self.assertEqual(decode_control(raw), at_limit)
        over = refusal(detail="d" * (2049 - empty))
        self.assertEqual(refusal_code(lambda: encode_control(over)), "control_too_large")
        over_raw = json.dumps(over, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(len(over_raw), 2049)
        self.assertEqual(refusal_code(lambda: decode_control(over_raw)), "control_too_large")
        # The cap counts UTF-8 bytes, not characters: 1024 two-byte characters fill 2048 bytes and more.
        wide = refusal(detail="\u00e9" * 1024)
        self.assertLess(len(json.dumps(wide, sort_keys=True, separators=(",", ":"), ensure_ascii=False)), 2048)
        self.assertEqual(refusal_code(lambda: encode_control(wide)), "control_too_large")


if __name__ == "__main__":
    unittest.main()
