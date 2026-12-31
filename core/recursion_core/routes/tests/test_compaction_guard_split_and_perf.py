"""Regression vectors for compaction decisions, rule scanning and indexed vetoes."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from recursion_core.routes import compaction_guard as cg
from recursion_core.routes.serving_profile import PROFILES, Prompt

_KEY = b"L" * 32
_BINDING = cg.ConstraintBinding("writer", "publish", "stage")
_PROFILE = PROFILES["anthropic_messages_v1"]


class CompactionParityTests(unittest.TestCase):
    def test_decision_boundaries_and_precedence(self):
        marks = cg.CompactionWatermarks(10, 20, 30, 40, cooldown_turns=2, max_attempts=2)
        ttl = _PROFILE.cache_ttl_s
        action = cg.CompactionAction
        for tokens, gap, since, attempts, expected, reason in (
            (10, ttl, 0, 2, action.KEEP, "at or below low watermark"),
            (19, ttl + 1, 0, 2, action.KEEP, "below soft watermark"),
            (20, ttl, 2, 2, action.DEFER, "cache warm above soft watermark"),
            (30, ttl, 0, 2, action.PREPARE, "cache warm at high watermark"),
            (30, ttl + 1, 1, 2, action.DEFER, "cache cold but cooldown active"),
            (39, ttl + 1, 2, 2, action.DEFER, "max idle compaction attempts reached"),
            (20, ttl + 1, 2, 1, action.COMPACT_IDLE, "cache cold above soft watermark"),
            (40, ttl, 0, 1, action.COMPACT_HARD, "hard watermark reached"),
            (40, ttl, 0, 2, action.CONTEXT_FULL, "hard watermark reached after max compaction attempts"),
        ):
            with self.subTest(reason=reason):
                result = cg.decide(_PROFILE, marks, tokens, gap, turns_since_compaction=since,
                                   consecutive_attempts=attempts)
                self.assertEqual(result, (expected, tokens, gap, gap == ttl, 2 - since,
                                          0 if tokens == 10 else attempts, reason))

    def test_required_rules_checked_on_keep_and_compaction(self):
        marks = cg.CompactionWatermarks(10, 20, 30, 40)
        for tier in (b'{"rules":["a","b","extra"]}', b'{"rules":["b","a"]}', b'{}', b'null', b'\xff'):
            prompt = Prompt((b"", tier, b"", b""), (0, 0, 0))
            for tokens in (10, 40):
                with self.subTest(tier=tier, tokens=tokens):
                    controller = cg.CompactionController(_PROFILE, marks)
                    short = prompt._replace(tiers=(b"", tier, b"short", b""))

                    def run():
                        return controller.advance(
                            prompt, prompt, inter_turn_gap_s=0, token_counter=lambda p: 5 if p is short else tokens,
                            compact_fn=lambda p: short, required_pinned_rules=("a", "b"),
                        )

                    if tier == b'{"rules":["a","b","extra"]}':
                        self.assertEqual(run().compacted, tokens == 40)
                    else:
                        with self.assertRaises(cg.CompactionRefused):
                            run()
                        self.assertEqual(controller.snapshot()["revision"], 0)
                        self.assertEqual(controller.snapshot()["consecutive_attempts"], int(tokens == 40))

    def test_ascii_and_unicode_grammar(self):
        for code in range(128):
            text = "keep " + chr(code)
            with self.subTest(code=code):
                if 32 <= code <= 126 and code != ord("|"):
                    self.assertEqual(cg._validate_verbatim(text), text)
                else:
                    with self.assertRaises(cg.CompactionRefused):
                        cg._validate_verbatim(text)
        for text in ("a\u00a0b", "a\ue000", "\u03bb", "a\U0001f600", "e\u0301"):
            self.assertEqual(cg._validate_verbatim(text), text)
        for text in ("\u00a0", "\u03bb|", "x\u0085", "x\u200b", "x\u2028", "x\u2029", "x\ud800"):
            with self.subTest(text=ascii(text)), self.assertRaises(cg.CompactionRefused):
                cg._validate_verbatim(text)

    def test_wire_vectors_and_late_bound_mac(self):
        ledger = cg.ConstraintLedger(_KEY)
        for bound in (None, cg.NumericBound(">=", "3.125", "USD")):
            ledger.seal_and_add(source="policy_manifest", binding=_BINDING, verbatim="Preserve caf\u00e9.", bound=bound)
        self.assertEqual(ledger.digest(), "837d8829ff2d30236c4fecb0136056ce1f7add14f32c50ec139e9a710a90d05b")
        self.assertEqual(ledger.render_pinned_block(), (
            "0b634d074f72c8340c41135576e7dab5 | L0 | writer | publish | stage | Preserve caf\u00e9.",
            "3024c95b927a4cfa914aa203858c0a4d | L0 | writer | publish | stage | Preserve caf\u00e9. | >= 3.125 USD",
        ))
        with patch.object(cg, "_compute_pin_mac", return_value="0" * 64):
            with self.assertRaisesRegex(cg.CompactionRefused, "provenance"):
                ledger.verify_preserved(ledger.pins())
        ledger.verify_preserved(ledger.pins())

    def test_all_matching_bounds_participate_in_veto(self):
        ledger = cg.ConstraintLedger(_KEY)
        for i in range(128):
            ledger.seal_and_add(source="system_l0", binding=_BINDING._replace(scope=f"other{i}"), verbatim="Deny.")
        self.assertFalse(ledger.veto(_BINDING))
        first = ledger.seal_and_add(source="system_l0", binding=_BINDING, verbatim="Limit.",
                                    bound=cg.NumericBound(">", "100", "USD"))
        strict = cg.seal_pin(_KEY, sequence=150, source="operator_signed", binding=_BINDING,
                             verbatim="Lower limit.", bound=cg.NumericBound(">=", "2.000001", "USD"))
        ledger.add_pin(strict)
        with self.assertRaisesRegex(cg.CompactionRefused, "duplicate"):
            ledger.seal_and_add(source="system_l0", binding=_BINDING, verbatim="Repeat.", bound=first.bound)
        for amount, unit, veto in (("2", "USD", False), ("2.000001", "USD", True), ("0", "EUR", True),
                                   ("02", "USD", True), ("2.0\n", "USD", True), (True, "USD", True)):
            with self.subTest(amount=amount, unit=unit):
                self.assertIs(ledger.veto(_BINDING, amount=amount, unit=unit), veto)
        self.assertFalse(ledger.veto(_BINDING._replace(subject="reader")))
        self.assertTrue(ledger.veto(_BINDING._replace(scope="other127")))
        unconditional = ledger.seal_and_add(source="system_l0", binding=_BINDING, verbatim="Stop.")
        self.assertEqual(unconditional.sequence, 151)
        self.assertTrue(ledger.veto(_BINDING, amount="0", unit="USD"))

    def test_refusals_leave_sequence_and_veto_unchanged(self):
        ledger = cg.ConstraintLedger(_KEY)
        pin = ledger.seal_and_add(source="system_l0", binding=_BINDING, verbatim="Limit.",
                                  bound=cg.NumericBound(">", "1", "USD"))
        with self.assertRaisesRegex(cg.CompactionRefused, "duplicate"):
            ledger.seal_and_add(source="approval_record", binding=_BINDING, verbatim="Again.", bound=pin.bound)
        for sequence, bound, reason in ((2, pin.bound, "duplicate"), (1, None, "sequence")):
            rejected = cg.seal_pin(_KEY, sequence=sequence, source="system_l0", binding=_BINDING,
                                   verbatim="Rejected.", bound=bound)
            with self.assertRaisesRegex(cg.CompactionRefused, reason):
                ledger.add_pin(rejected)
        with patch.object(cg, "AUTHORITATIVE_SOURCES", frozenset()):
            with self.assertRaisesRegex(cg.CompactionRefused, "invalid"):
                ledger.add_pin(pin)
        self.assertEqual(ledger.pins(), (pin,))
        self.assertFalse(ledger.veto(_BINDING, amount="1", unit="USD"))
        self.assertEqual(ledger.seal_and_add(source="system_l0", binding=_BINDING, verbatim="Stop.").sequence, 2)


if __name__ == "__main__":
    unittest.main()
