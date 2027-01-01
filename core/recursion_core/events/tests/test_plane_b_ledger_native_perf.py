"""Plane B wire bytes, dispatch boundaries and allocation limits."""
from __future__ import annotations

import base64
from collections import deque
import hashlib
import json
import os
from pathlib import Path
import tempfile
import tracemalloc
import unittest
from unittest.mock import Mock, patch

from recursion_core.events import plane_b_ledger as ledger
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.plugin_security import _native_dispatch as dispatch


def wire(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def envelope(payload):
    return {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(payload).decode("ascii"),
            "signatures": [{"keyid": "agent:a", "sig": "YQ=="}, {"keyid": "host:b", "sig": "Yg=="}]}


class WireTests(unittest.TestCase):
    def test_json_domain_and_escape_boundaries(self):
        values = [None, True, -0.0, 1e-7, 2**53, -(2**63), 2**63 - 1, {9: "nine", 10: "ten"},
                  {"\ue000": "\ud800", "\U00010000": "\udfff"}, ("\\u007f", "\\\x7f", "\x7f"),
                  {"\x7f": "".join(map(chr, range(128)))}, {"s": "A" * 262144}]
        for value in values:
            self.assertEqual(ledger._encode(value), wire(value))
        for tail in ("A", "\\", '"', "\x00", "\n", "\x1f", "\x7f", "\u00e9", "\U0001f642", "\ud800"):
            value = dict(envelope(b""), payload="x" * 8192 + tail)
            self.assertEqual(ledger._encode(value), wire(value))
        cycle = []
        cycle.append(cycle)
        for value in (cycle, [float("inf")], {"n": float("nan")}, {1: 2, "3": 4}, b"bytes"):
            with self.assertRaises((TypeError, ValueError)) as expected:
                wire(value)
            with self.assertRaises(type(expected.exception)) as got:
                ledger._encode(value)
            self.assertEqual(str(got.exception), str(expected.exception))

    def test_dispatch_is_live_and_disabled_mode_never_resolves(self):
        obj = {"k": "\x7f"}
        native = Mock(return_value=b'{"k":"\x7f"}')
        with patch.dict(os.environ, RECURSION_NATIVE="auto"), patch.object(dispatch, "impl", return_value=native) as get:
            self.assertEqual(ledger._encode(obj), b'{"k":"\\u007f"}')
            get.assert_called_once_with("jcs_canonicalize")
            native.assert_called_once_with(obj, profile=dispatch.V0)
            with patch.dict(os.environ, RECURSION_NATIVE=" 0 "):
                self.assertEqual(ledger._encode(obj), wire(obj))
            get.assert_called_once()
            native.assert_called_once()
            get.return_value = Mock(side_effect=dispatch.NativeDispatchError("E_JCS_INT_RANGE"))
            self.assertEqual(ledger._encode(2**60), b"1152921504606846976")
            get.side_effect = dispatch.NativeDispatchError(dispatch.E_NATIVE_SHADOW_DIVERGENCE)
            with self.assertRaises(dispatch.NativeDispatchError):
                ledger._encode(obj)
            with patch.object(json, "dumps", return_value="patched") as dumps:
                self.assertEqual(ledger._encode(obj), b"patched")
                dumps.assert_called_once_with(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

    def test_large_envelope_uses_admitted_operation_and_preserves_refusal_fallback(self):
        small, large = envelope(b"{}"), envelope(bytes(range(256)) * 48)
        expected = wire(large)
        native = Mock(return_value=expected)
        with patch.dict(os.environ, RECURSION_NATIVE="auto"), patch.object(dispatch, "impl", return_value=native) as get:
            self.assertEqual(ledger._encode(small), wire(small))
            get.assert_not_called()
            self.assertEqual(ledger._encode(large), expected)
            native.assert_called_once_with(large, profile=dispatch.V0)
            native.side_effect = dispatch.NativeDispatchError("E_JCS_SIZE")
            self.assertEqual(ledger._encode(large), expected)
            self.assertEqual(native.call_count, 2)
            native.side_effect = dispatch.NativeDispatchError(dispatch.E_NATIVE_SHADOW_DIVERGENCE)
            with self.assertRaises(dispatch.NativeDispatchError) as caught:
                ledger._encode(large)
            self.assertIs(caught.exception, native.side_effect)

    def test_all_base64_pad_bits_and_excess_padding(self):
        for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/":
            for text in ("A" + c + "==", "AA" + c + "="):
                raw = base64.b64decode(text, validate=True)
                if base64.b64encode(raw).decode("ascii") == text:
                    self.assertEqual(ledger._decode(text), raw)
                else:
                    with self.assertRaisesRegex(ledger.PlaneBError, "E_PLANE_B_THRESHOLD: noncanonical encoding"):
                        ledger._decode(text)
        for text in ("AAAA=", "AAAA====", "A===", "YQ==\n", "Y=Q=", "\u00e9", "AA"):
            with self.assertRaises((ledger.PlaneBError, ValueError)):
                ledger._decode(text)
        with patch.object(ledger, "_b64", return_value="changed") as encode:
            with self.assertRaisesRegex(ledger.PlaneBError, "noncanonical encoding"):
                ledger._decode("YQ==")
            encode.assert_called_once_with(b"a")

    def test_payload_decode_allocates_only_one_large_buffer(self):
        payload = b"x" * 190001
        text = base64.b64encode(payload).decode("ascii")
        tracemalloc.start()
        try:
            result = ledger._decode(text)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(result, payload)
        self.assertLess(peak, len(payload) + 8192)

    def test_statement_quotes_every_variable(self):
        target = {"lines_sha256": '"\\\x7f\u2603', "extra": [-0.0, 2**63]}
        expected = {"_type": "https://in-toto.io/Statement/v1", "predicateType": "test\npredicate",
                    "subject": [{"digest": {"sha256": target["lines_sha256"]}, "name": "ledger.intoto.jsonl"}],
                    "predicate": {"attributes": [{"attribute": "csl.ledger.closed", "target": target}]}}
        with patch.object(ledger, "SCAI_PREDICATE_TYPE", "test\npredicate"):
            self.assertEqual(ledger._statement(target), wire(expected))
            with patch.object(ledger, "_encode", wraps=wire) as encode:
                self.assertEqual(ledger._statement(target), wire(expected))
                encode.assert_called_once_with(expected)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.keys = {"agent:a": "01" * 32, "host:b": "02" * 32}
        self.messages = []

        def check(key, sig, msg):
            self.messages.append(msg)
            return (key, sig) in ((self.keys["agent:a"], "61"), (self.keys["host:b"], "62"))

        self.enterContext(patch.object(ledger.signing, "verify", check))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = self.enterContext(ledger.PlaneBLedger(root, self.keys))

    def test_full_width_timestamps_exact_log_and_index(self):
        prev = bytes(32)
        data = b""
        for seq, ts in enumerate((-(2**63), 2**63 - 1), 1):
            payload = b"z" * (8192 + seq)
            env = envelope(payload)
            row = dict(kind="entry", created_ms=ts, dsse=env, seq=seq, prev_sha256=prev.hex())
            line = wire(row) + b"\n"
            data += line
            entry = self.log.append_entry(env, created_ms=ts)
            prev = hashlib.sha256(line).digest()
            self.assertEqual(entry.entry_sha256, prev)
            stored = self.log._conn.execute("SELECT dsse_envelope FROM pb_entry WHERE seq=?", (seq,)).fetchone()
            self.assertEqual(stored, (wire(env),))
            msg = b"DSSEv1 28 application/vnd.in-toto+json %d " % len(payload) + payload
            self.assertEqual(self.messages[-2:], [msg, msg])
        self.assertEqual(self.log.log_path.read_bytes(), data)
        self.assertEqual(self.log.verify_ledger().entry_count, 2)

    def test_audit_releases_large_payloads_between_entries(self):
        self.messages = deque(maxlen=0)
        env = envelope(b"x" * 190001)
        for ts in range(4):
            self.log.append_entry(env, created_ms=ts)
        tracemalloc.start()
        try:
            report = self.log.verify_ledger()
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual(report.entry_count, 4)
        # Shadow dispatch additionally holds the native result and the Python oracle's JSON text.
        shadow = os.environ.get("RECURSION_NATIVE_SHADOW") == "1" and dispatch.native_available()
        self.assertLess(peak, (8 if shadow else 6) * len(wire(env)) + 32768)

    def test_seal_covers_exact_line_and_offline_hook_receives_bundle(self):
        class Key:
            def __init__(self, token):
                self.token = token

            def sign(self, msg):
                return self.token

        env = envelope(b"abc")
        self.log.append_entry(env, created_ms=5)
        line = wire(dict(kind="entry", seq=1, dsse=env, created_ms=5, prev_sha256="0" * 64)) + b"\n"
        digest = hashlib.sha256(line).hexdigest()
        target = dict(first_seq=1, last_seq=1, line_count=1, lines_sha256=digest)
        statement = wire({"_type": "https://in-toto.io/Statement/v1", "predicateType": ledger.SCAI_PREDICATE_TYPE,
                          "subject": [{"name": "ledger.intoto.jsonl", "digest": {"sha256": digest}}],
                          "predicate": {"attributes": [{"attribute": "csl.ledger.closed", "target": target}]}})
        with patch.object(ledger.signing, "signing_backend", return_value=(Key, None)):
            seal = self.log.close_batch_seal([("agent:a", Key(b"a")), ("host:b", Key(b"b"))])
        self.assertEqual(seal.bundle_v03["dsseEnvelope"], envelope(statement))
        self.assertEqual(self.messages[-1], b"DSSEv1 28 application/vnd.in-toto+json %d " % len(statement) + statement)
        with patch.object(ledger, "_offline_verdict", return_value="UNVERIFIED") as check:
            self.assertEqual(self.log.verify_ledger().seal_count, 1)
            check.assert_called_once_with([seal.bundle_v03], None, self.keys)

    def test_replay_rejects_duplicate_and_noncanonical_bytes_even_with_matching_digest(self):
        env = envelope(b"a")
        self.log.append_entry(env, created_ms=1)
        raw = self.log.log_path.read_bytes()
        self.log._conn.execute("DROP TRIGGER pb_entry_no_upd")
        for replacement, reason in ((b'"keyid":"agent:a","keyid":"agent:a"', "malformed record"),
                                    (b'"keyid":"agent:\\u0061"', "length, chain or index mismatch")):
            line = raw.replace(b'"keyid":"agent:a"', replacement)
            self.log.log_path.write_bytes(line)
            with self.log._conn as conn:
                conn.execute("UPDATE pb_entry SET entry_sha256=?", (hashlib.sha256(line).digest(),))
            with self.assertRaisesRegex(ledger.PlaneBError, reason):
                self.log.verify_ledger()

    def test_shape_precedes_payload_and_first_bad_vote_stops_verification(self):
        env = envelope(b"a")
        env["payload"] = "YR=="
        env["signatures"][1]["extra"] = True
        with self.assertRaisesRegex(ledger.PlaneBError, "unexpected signature keys"):
            self.log.append_entry(env)
        env = envelope(b"a")
        env["signatures"][0]["sig"] = "Yg=="
        env["signatures"][1]["sig"] = "YR=="
        with self.assertRaises(ledger.PlaneBError) as caught:
            self.log.append_entry(env)
        self.assertEqual((caught.exception.code, caught.exception.detail), ("E_PLANE_B_THRESHOLD", ""))
        self.assertEqual(len(self.messages), 1)
        self.assertFalse(self.log.log_path.exists())


if __name__ == "__main__":
    unittest.main()
