"""Behavior and work bounds for stream parsing and serialization."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.approvals import effects
from recursion_core.control import operator_reads_socket as reads
from recursion_core.daemon import host_units
from recursion_core.events import db
from recursion_core.plugin_security import manifest
from recursion_core.routes.engines import opencode


class StreamAndSerializationTest(unittest.TestCase):
    def test_reply_scans_each_chunk_once(self):
        starts = []

        class Buffer(bytearray):
            def find(self, sub, start=0):
                starts.append(start)
                return super().find(sub, start)

        def call(*parts):
            chunks = iter(parts)
            conn = SimpleNamespace(connect=lambda path: None, settimeout=lambda t: None,
                                   sendall=lambda data: None, recv=lambda n: next(chunks, b""),
                                   close=lambda: None)
            sock = SimpleNamespace(SOCK_STREAM=1, socket=lambda *args: conn)
            with patch.multiple(reads, socket=sock, _AF_UNIX=1, _SO_PEERCRED=1,
                                _getuid=lambda: 1, _peer_uid=lambda s: 1):
                return reads.OperatorReadsClient("local").call("operator.positions.inspect")

        with patch.object(reads, "bytearray", Buffer, create=True):
            reply = call(b'{"code":"', b'\xc3', b'\xa9"}', b'\nextra')
        self.assertEqual(reply, {"code": "\xe9"})
        self.assertEqual(starts, [0, 0, 9, 10, 13])
        self.assertEqual(call()["detail"], "no_complete_reply")
        self.assertEqual(call(b"\xff\n")["detail"], "reply_invalid")

    def test_approval_checks_exact_strings_in_bulk(self):
        class Text(str):
            pass

        with patch.object(effects, "ord", side_effect=AssertionError, create=True):
            effects._check_value(["", "plain", "\ud7ff\ue000\U00010000"], 0)
            for s in ("\ud800", "a\udfff", "\ud800\udc00"):
                with self.assertRaisesRegex(effects.EffectRefused, "^lone_surrogate$"):
                    effects._check_value({s: None}, 0)
            with self.assertRaisesRegex(effects.EffectRefused, "^not_a_json_value$"):
                effects._check_value(Text("x"), 0)

    def test_depth_bound_and_token_fallback(self):
        class Body(bytes):
            def count(self, *args):
                raise AssertionError

        with patch.object(opencode, "_NESTING", wraps=opencode._NESTING) as tokens:
            self.assertFalse(opencode._deeper_than(b"", 0))
            self.assertFalse(opencode._deeper_than(b'["' + b"x" * 800 + b'"]', 1))
            tokens.finditer.assert_not_called()
            self.assertFalse(opencode._deeper_than(b'["\\"[{{"]', 1))
            self.assertTrue(opencode._deeper_than(b"[" * 513, 512))
            self.assertFalse(opencode._deeper_than(Body(b"[0]"), 1))
            self.assertEqual(tokens.finditer.call_count, 3)

    def test_manifest_checks_parents_in_order_without_joins(self):
        digest = "0" * 64
        files = {"plugin.py": digest, "A/b/c": digest}
        self.assertEqual(manifest._parse_files(files, digest), tuple(sorted(files.items())))
        files.update({"a/B": digest, "a": digest})
        with self.assertRaises(manifest.Refused) as error:
            manifest._parse_files(files, digest)
        self.assertEqual(error.exception.code, "manifest_files_conflict")
        self.assertEqual(error.exception.detail, "a is a file and a folder of A/b/c")
        names = manifest._parse_files.__code__.co_names
        self.assertIn("find", names)
        self.assertNotIn("join", names)

    def test_large_frame_uses_view_before_compaction(self):
        host = host_units.HostUnit("sample", "unit", None, None, None)
        body = b"\xff" * 65536
        buf = bytearray(b"x" + host_units.HEADER.pack(len(body)) + body + b"tail")
        host._buffer, host._cursor = buf, 1
        with patch.object(host_units, "memoryview", wraps=memoryview, create=True) as view:
            result = host._take(len(body))
        view.assert_called_once_with(buf)
        self.assertIs(type(result), bytes)
        self.assertEqual(result, body)
        self.assertEqual((host._cursor, buf), (0, b"tail"))
        self.assertEqual(host._take(0), b"")

        class Buffer(bytearray):
            def __getitem__(self, key):
                return b"custom"

        host._buffer = Buffer(b"head" + body)
        self.assertEqual(host._take(len(body)), b"custom")

    def test_event_encoder_reused_without_state_leaks(self):
        class Text(str):
            pass

        value = {"z": [Text("\U0001f600"), "", None], "a": -0.0}
        expected = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        with patch.object(json, "JSONEncoder", side_effect=AssertionError):
            self.assertEqual(db._dumps(value), expected)
            with self.assertRaises(ValueError):
                db._dumps(float("nan"))
            self.assertEqual(db._dumps(value), expected)


if __name__ == "__main__":
    unittest.main()
