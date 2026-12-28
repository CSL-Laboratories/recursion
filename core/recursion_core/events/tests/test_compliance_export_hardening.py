"""Hardening contracts for compliance export DSSE payload and SLO validation."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import json
import math
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.events import compliance_export as export
from recursion_core.plugin_security.canonical import canonical


def _verify(folder, **kwargs):
    if "allow_unsigned" not in kwargs and "key_registry" not in kwargs:
        kwargs["allow_unsigned"] = not export._signing_available()
    return export.verify_bundle(folder, **kwargs)


class ComplianceExportHardeningTests(unittest.TestCase):
    def setUp(self):
        self.out = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_literal_unicode_escape_text_is_accepted_while_decoded_nul_is_refused(self):
        literal_events = [
            {"text": r"\u0000"},
            {r"key_\u0000": [r"\\u0000", {"nested": r"before_\u0000_after"}]},
        ]
        line = export._line(literal_events[0], "literal-run")
        seal = export._seal(line)
        self.assertEqual(seal["line_count"], 1)

        folder = export.export_bundle("literal-u0000", self.out, events=literal_events)
        report = _verify(folder)
        self.assertTrue(report["ok"])
        self.assertEqual(report["line_count"], 2)

        decoded_lines = (folder / "attestations.intoto.jsonl").read_bytes().splitlines()
        body0 = json.loads(base64.b64decode(json.loads(decoded_lines[0])["payload"]))
        self.assertEqual(body0["predicate"]["text"], r"\u0000")
        self.assertNotIn("\0", body0["predicate"]["text"])

        nul_variants = (
            {"text": "\0"},
            {"text": "\\\0"},
            {"a\0b": "ok"},
            {"nested": [{"deep": ["ok", "x\0y"]}]},
        )
        for bad_event in nul_variants:
            with self.subTest(bad_event=bad_event):
                bad_line = export._line(bad_event, "nul-run")
                with self.assertRaises(export.ComplianceExportError) as caught:
                    export._seal(bad_line)
                self.assertEqual(caught.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

        raw_nul_payload = base64.b64encode(b'{"a":"\x00"}').decode("ascii")
        frame = canonical({"payload": raw_nul_payload, "payloadType": export._PT, "signatures": []}) + b"\n"
        with self.assertRaises(export.ComplianceExportError) as raw_err:
            export._seal(frame)
        self.assertEqual(raw_err.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

        dup_nul_payload = base64.b64encode(b'{"x":"\\u0000","x":"ok"}').decode("ascii")
        fallback_sig = [{"keyid": "agent:a", "sig": base64.b64encode(b"sig").decode("ascii")}]
        for sigs in ([], fallback_sig):
            dup_frame = canonical({"payload": dup_nul_payload, "payloadType": export._PT, "signatures": sigs}) + b"\n"
            with self.subTest(sigs=bool(sigs)), self.assertRaises(export.ComplianceExportError) as dup_err:
                export._seal(dup_frame)
            self.assertEqual(dup_err.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

    def test_validate_line_refuses_non_utf8_and_non_json_payloads(self):
        bad_payloads = (
            b"\xff\xfe",
            b"\x80\x81\x82",
            b"not-json",
            b'{"open": 1',
            b'{"a": NaN}',
            b'{"a": Infinity}',
            b'{"a": -Infinity}',
            b'{"a": 1e999}',
            b'{"a": -1e999}',
            b'{"a": 1.8e308}',
            b'{"a": -1E309}',
            b'{"a": 1000e306}',
            b'{"a": ' + b"9" * 300 + b".0e9}",
            b'{"a": ' + b"9" * 309 + b".0}",
            b'{"a": ' + b"9" * 5000 + b"}",
            b'{"a":"\\\\u0000","b":"\\u0000"}',
            b'{"\\u0000":1}',
            b'{"a":1,}',
            b'{"a":01}',
            b'{"a":"\x01"}',
            b'{"a":1}/*c*/',
            b"1",
            b"null",
            b'"x"',
            b"[]",
            b"{} trailing",
        )
        for raw_payload in bad_payloads:
            b64 = base64.b64encode(raw_payload).decode("ascii")
            # Exercise fast regex path (no signatures) and fallback path (non-64-byte signature).
            fast_frame = canonical({"payload": b64, "payloadType": export._PT, "signatures": []}) + b"\n"
            fallback_sig = [{"keyid": "agent:a", "sig": base64.b64encode(b"sig").decode("ascii")}]
            slow_frame = canonical({"payload": b64, "payloadType": export._PT, "signatures": fallback_sig}) + b"\n"
            for label, frame in (("fast", fast_frame), ("fallback", slow_frame)):
                with self.subTest(label=label, raw=raw_payload):
                    with self.assertRaises(export.ComplianceExportError) as caught:
                        export._seal(frame)
                    self.assertEqual(caught.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)
                    with self.assertRaises(export.ComplianceExportError) as exp_err:
                        export.export_bundle("bad-frame", self.out, events=[json.loads(frame)])
                    self.assertEqual(exp_err.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

    def test_verify_bundle_refuses_nonfinite_nonpositive_or_invalid_slo_budgets_and_clocks(self):
        folder = export.export_bundle("slo-check", self.out, events=[{"seq": 1}])
        self.assertTrue(_verify(folder)["ok"])

        for bad_budget in (math.nan, math.inf, -math.inf, 0, 0.0, -1.0, True, False, "500", None, 10**400):
            with self.subTest(max_ms_per_10k=bad_budget):
                with self.assertRaises(export.ComplianceExportError) as caught:
                    _verify(folder, max_ms_per_10k=bad_budget)
                self.assertEqual(caught.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

        bad_clocks = (
            (0.0, math.nan),
            (math.nan, 0.1),
            (0.0, math.inf),
            (1.0, 0.5),
            (0.0, -math.inf),
            (False, False),
            (True, True),
            (10**400, 10**400),
            (0.0, 10**400),
        )
        for pair in bad_clocks:
            with self.subTest(clock=pair):
                with self.assertRaises(export.ComplianceExportError) as caught:
                    _verify(folder, clock=iter(pair).__next__)
                self.assertEqual(caught.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

    def test_concurrent_literal_escape_export_and_verify(self):
        barrier = threading.Barrier(8, timeout=30)

        def worker(i):
            barrier.wait()
            folder = export.export_bundle(f"esc-{i}", self.out, events=[{"doc": r"\u0000", "i": i}])
            barrier.wait()
            report = _verify(folder, max_ms_per_10k=5000.0)
            return report["ok"], report["line_count"]

        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(worker, range(16)))
        self.assertEqual(results, [(True, 1)] * 16)

    def test_cross_line_smuggle_and_structured_batch_payloads(self):
        smuggle = b"".join(
            canonical({"payload": export._b64(p), "payloadType": export._PT, "signatures": []}) + b"\n"
            for p in (b'{"a":1},{"b":"}', b'{x"}')
        )
        with self.assertRaises(export.ComplianceExportError) as caught:
            export._seal(smuggle)
        self.assertEqual(caught.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

        spans = [{"id": j, "op": "step", "ms": 1.25, "ok": True, "p": j - 1} for j in range(16)]
        floats = [round(0.123456 + j * 0.0137, 6) for j in range(100)]
        objs = [{"k": j, "v": j + 1} for j in range(80)]
        esc = r"\u0000" * 150
        samples = [
            {"seq": 0, "spans": spans},
            {"seq": 1, "values": floats},
            {"seq": 2, "items": objs},
            {"seq": 3, "text": esc},
            {"seq": 4, "huge_ok_int": int("9" * 400), "tiny_ok_float": 1e-999},
        ]
        folder = export.export_bundle("structured-batch", self.out, events=samples)
        for use_sqlite in (True, False):
            with self.subTest(use_sqlite=use_sqlite), mock.patch.object(export, "_USE_SQLITE", use_sqlite):
                with export._cache_lock:
                    export._line_summaries.clear()
                report = _verify(folder)
                self.assertTrue(report["ok"])
                self.assertEqual(report["line_count"], len(samples))

        # Exercise multi-batch sealing (> 256 lines) with bad tail refusal.
        good_line = export._line({"seq": 1, "text": r"\u0000", "vals": [0.5, 1.25]}, "batch-run")
        self.assertEqual(export._seal(good_line * 600)["line_count"], 600)
        bad_tail = canonical(
            {"payload": export._b64(b'{"a":1.8e308}'), "payloadType": export._PT, "signatures": []}
        ) + b"\n"
        with self.assertRaises(export.ComplianceExportError) as batch_err:
            export._seal(good_line * 599 + bad_tail)
        self.assertEqual(batch_err.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

    def test_duplicate_key_rejection_boundaries(self):
        dup_payloads = (
            b'{"a": 1, "a": 2}',
            b'{"p": [{"a": 1, "a": 2}]}',
            b'{"_type":"https://in-toto.io/Statement/v1","predicate":{"approved":false},"predicate":{"approved":true}}',
            b'{"a": 1, "\\u0061": 2}',
        )
        sig64 = [{"keyid": "agent:a", "sig": base64.b64encode(b"x" * 64).decode("ascii")}]
        sig_short = [{"keyid": "agent:a", "sig": base64.b64encode(b"sig").decode("ascii")}]
        public = {"agent:local": None, "host:local": None}
        unsigned_sigs = [{"keyid": "agent:local", "sig": ""}, {"keyid": "host:local", "sig": ""}]

        for raw_payload in dup_payloads:
            b64 = export._b64(raw_payload)
            unsigned_event = {"payload": b64, "payloadType": export._PT, "signatures": []}
            unsigned_frame = canonical(unsigned_event) + b"\n"
            signed_fast = canonical({"payload": b64, "payloadType": export._PT, "signatures": sig64}) + b"\n"
            signed_slow = canonical({"payload": b64, "payloadType": export._PT, "signatures": sig_short}) + b"\n"
            with self.subTest(raw=raw_payload):
                # 1. Caller-supplied DSSE event is rejected at export_bundle and _line.
                with self.assertRaises(export.ComplianceExportError) as line_err:
                    export._line(unsigned_event, "dup-run")
                self.assertEqual(line_err.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)
                with self.assertRaises(export.ComplianceExportError) as exp_err:
                    export.export_bundle("dup-run", self.out, events=[unsigned_event])
                self.assertEqual(exp_err.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

                # 2. _verify_dsse rejects duplicates in closing envelopes and CI statements.
                for ci in (False, True):
                    env = {"payloadType": export._PT, "payload": b64, "signatures": unsigned_sigs}
                    with self.assertRaises(export.ComplianceExportError) as dsse_err:
                        export._verify_dsse(env, public, None, False, ci=ci, allow_unsigned=True, _internal=True)
                    self.assertEqual(dsse_err.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

                # 3. Signed DSSE event lines (fast regex and JSON fallback) reject duplicates.
                for frame in (signed_fast, signed_slow):
                    with self.assertRaises(export.ComplianceExportError) as sig_err:
                        export._seal(frame)
                    self.assertEqual(sig_err.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

                # 4. SQLite < 3.45 fallback rejects duplicates on unsigned lines.
                with mock.patch.object(export, "_USE_SQLITE", False):
                    with export._cache_lock:
                        export._line_summaries.clear()
                    with self.assertRaises(export.ComplianceExportError) as fb_err:
                        export._seal(unsigned_frame)
                    self.assertEqual(fb_err.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)

                # 5. Documented boundary: SQLite >= 3.45 unsigned batched fast path accepts duplicates.
                if export._USE_SQLITE:
                    with export._cache_lock:
                        export._line_summaries.clear()
                    self.assertEqual(export._seal(unsigned_frame)["line_count"], 1)

    def test_negative_exponent_small_floats_stay_on_sqlite_fast_path(self):
        events = [
            {"seq": 0, "lr": 3e-05, "eps": 1e-12, "delta": -2.5e-08},
            {"seq": 1, "tiny": 1e-999, "grad": -7.5e-15},
        ]
        folder = export.export_bundle("small-exp-floats", self.out, events=events)
        raw_lines = (folder / "attestations.intoto.jsonl").read_bytes()
        for raw_line in raw_lines.splitlines():
            payload = base64.b64decode(json.loads(raw_line)["payload"])
            self.assertIn(b"e-", payload)
            self.assertFalse(export._has_big_num(payload))
        self.assertFalse(export._has_big_num(b'{"lr":3e-05,"alt":5E-07,"neg":-1.2e-12}'))

        if export._USE_SQLITE:
            with export._cache_lock:
                export._line_summaries.clear()
            with mock.patch.object(export, "_payload", side_effect=AssertionError("slow path triggered")):
                self.assertEqual(export._seal(raw_lines)["line_count"], 2)
        report = _verify(folder)
        self.assertTrue(report["ok"])
        self.assertEqual(report["line_count"], 2)

        overflow_payloads = (
            b'{"a":1e309}',
            b'{"a":1e+309}',
            b'{"a":1E309}',
            b'{"a":1E+309}',
            b'{"a":1e9999}',
            b'{"a":' + b"9" * 320 + b"e-2}",
        )
        for bad_raw in overflow_payloads:
            with self.subTest(bad_raw=bad_raw[:32]):
                self.assertTrue(export._has_big_num(bad_raw))
                frame = canonical(
                    {"payload": export._b64(bad_raw), "payloadType": export._PT, "signatures": []}
                ) + b"\n"
                with self.assertRaises(export.ComplianceExportError) as caught:
                    export._seal(frame)
                self.assertEqual(caught.exception.code, export.E_COMPLIANCE_SEAL_MISMATCH)


if __name__ == "__main__":
    unittest.main()
