"""Approval encoding, refusal precedence and dispatch contracts."""

import hashlib
import json
import os
import unittest
from unittest.mock import patch

from recursion_core.plugin_security import Refused, approval
from recursion_core.plugin_security.tests.support import Clock, OPERATOR_TOKEN, authenticate, effect


class ApprovalEncodingTests(unittest.TestCase):
    def test_python_draw_encodes_once_and_distinguishes_del_from_escape_text(self):
        expected = (
            b'{"amount_minor":1000,"connection":"conn-a","currency":"USD","kind":"order.submit",'
            b'"payload":{"a":["\x7f","\\\\u007f","\\u0000\\n\\""],"z":true},"plugin_id":"demo.plugin",'
            b'"run_id":"run-1","schema":"csl-effect/vNext","scope":{"account":"paper-acct",'
            b'"adapter":"fake-adapter","contract_family":"fake-futures","environment":"paper","venue":"paper"}}'
        )
        given = effect(payload={"z": True, "a": ("\x7f", "\\u007f", '\x00\n"')})
        drawn, encodes = [], []
        gate = approval.ApprovalGate(lambda *args: drawn.append(args), authenticate, Clock())
        original = json.JSONEncoder.iterencode

        def observe(encoder, value, *args, **kwargs):
            encodes.append(value)
            given["run_id"] = "changed"
            given["payload"].clear()
            return original(encoder, value, *args, **kwargs)

        with patch.dict(os.environ, RECURSION_NATIVE="0", RECURSION_NATIVE_SHADOW="0"), \
                patch.object(json.JSONEncoder, "iterencode", observe):
            aid, digest = gate.request(given)
        self.assertEqual(len(encodes), 1)
        self.assertEqual(digest, hashlib.sha256(expected).hexdigest())
        self.assertEqual(drawn, [(aid, digest, expected)])
        self.assertEqual(gate.run_state("run-1")["approval_id"], aid)
        self.assertIsNone(gate.run_state("changed"))

    def test_replaced_del_writer_only_sees_matching_snapshots_once(self):
        module = approval._CANON_MOD
        with patch.dict(os.environ, RECURSION_NATIVE="0", RECURSION_NATIVE_SHADOW="0"), \
                patch.object(module, "_as_written", wraps=module._as_written) as writer:
            approval.check_effect(effect())
            writer.assert_not_called()
            for n, text in enumerate(("\x7f", "\\u007f"), 1):
                given = effect(payload={"note": text})
                approval.check_effect(given)
                self.assertEqual(writer.call_count, n)
                self.assertEqual(writer.call_args.args[0], given)
                self.assertIsNot(writer.call_args.args[0]["payload"], given["payload"])

    def test_refusal_precedence_with_multiple_malformed_fields(self):
        value = effect(plugin_id="", kind="bad", scope={}, amount=True, payload=[])
        value.update(currency="usd", connection=4.5)
        repairs = (
            ("effect_noncanonical", "connection", "conn"),
            ("effect_fields", "plugin_id", "demo.plugin"),
            ("effect_kind", "kind", "note.post"),
            ("effect_scope", "scope", effect()["scope"]),
            ("effect_amount", "amount_minor", 0),
            ("effect_currency", "currency", "USD"),
            ("effect_payload", "payload", {}),
        )
        for code, field, fixed in repairs:
            with self.subTest(field=field), self.assertRaises(Refused) as refused:
                approval.effect_digest(value)
            self.assertEqual((refused.exception.code, refused.exception.detail), (code, ""))
            value[field] = fixed
        self.assertIn(b'"amount_minor":0', approval.check_effect(value))

    def test_replaced_parser_controls_the_checked_value(self):
        def change(raw):
            self.assertIn(b'"currency":"USD"', raw)
            return effect() | {"currency": "usd"}

        with patch.object(approval, "parse", change), self.assertRaises(Refused) as refused:
            approval.check_effect(effect())
        self.assertEqual(refused.exception.code, "effect_currency")

    def test_native_dispatch_errors_survive_both_stages(self):
        from recursion_core.plugin_security import _native_dispatch as dispatch

        for stage, code in (("jcs_canonicalize", "E_NATIVE_REQUIRED"),
                            ("jcs_parse_strict", "E_NATIVE_SHADOW_DIVERGENCE")):
            failure = dispatch.NativeDispatchError(code, stage)

            def resolve(operation, mode, raw):
                if operation == stage:
                    raise failure
                self.assertEqual(operation, "jcs_canonicalize")
                return lambda value, **kwargs: b"{}"

            with self.subTest(stage=stage), patch.dict(os.environ, RECURSION_NATIVE="1"), \
                    patch.object(dispatch, "_native_or_none", resolve), \
                    self.assertRaises(dispatch.NativeDispatchError) as caught:
                approval.check_effect(effect())
            self.assertIs(caught.exception, failure)

    def test_compaction_keeps_live_deadlines_and_final_vetoes(self):
        clock = Clock()
        gate = approval.ApprovalGate(lambda *args: None, authenticate, clock, ttl_seconds=10, max_retained=1)
        live, digest = gate.request(effect())
        for n in range(4):
            aid, other = gate.request(effect(amount=n))
            gate.decide(aid, other, OPERATOR_TOKEN, False)
        self.assertEqual(len(gate._expiry), 1)
        with self.assertRaises(Refused) as refused:
            gate.request(effect(amount=0))
        self.assertEqual(refused.exception.code, "approval_vetoed")
        clock.now += 10
        self.assertEqual(gate.run_state("run-1")["state"], "stalled")
        clock.now -= 10
        with self.assertRaises(Refused) as expired:
            gate.decide(live, digest, OPERATOR_TOKEN, True)
        self.assertEqual(expired.exception.code, "approval_expired")


if __name__ == "__main__":
    unittest.main()
