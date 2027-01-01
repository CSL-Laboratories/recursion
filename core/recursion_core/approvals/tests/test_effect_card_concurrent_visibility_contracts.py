"""Supervisory visibility must survive churn from completed approvals."""

import unittest
from concurrent.futures import ThreadPoolExecutor

from recursion_core.approvals.effect_card import EffectCardError, SupervisoryHem05Gate


DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
REVIEWER = "human:waiting"


class ConcurrentVisibilityTests(unittest.TestCase):
    def setUp(self):
        self.gate = SupervisoryHem05Gate()

    def _approve(self, who, digest=DIGEST, card="cf", now=55_001):
        return self.gate.decide(who, digest, "approve", card_digest=card, dwell_ms=1, now_ms=now)

    def test_pending_card_survives_seven_workers_finishing_first(self):
        # Force the eighth worker's pause between calls without relying on scheduler timing.
        self.gate.record_visible(REVIEWER, DIGEST, card_digest="cf", now_ms=55_000)

        def flood(worker):
            for i in range(600):
                who = f"human:t{worker}x{i}"
                self.gate.record_visible(who, DIGEST, card_digest="cf", now_ms=55_000 + i)
                self._approve(who, now=55_001 + i)

        with ThreadPoolExecutor(max_workers=7) as pool:
            list(pool.map(flood, range(7)))

        self.assertEqual(self._approve(REVIEWER)["state"], "ARMED")
        self.assertEqual(self.gate._rows[REVIEWER], ([55_001], None))
        self.assertEqual(len(self.gate._visible), 4096)

    def test_redisplay_protects_new_binding_until_successful_approval(self):
        self.gate.record_visible(REVIEWER, DIGEST, card_digest="cf", now_ms=10)
        self._approve(REVIEWER, now=11)
        self.gate.record_visible(REVIEWER, OTHER, card_digest="cf", now_ms=20)
        with self.assertRaisesRegex(EffectCardError, "E_CARD_DIGEST_MISMATCH"):
            self._approve(REVIEWER, now=21)
        self.gate.decide(REVIEWER, OTHER, "deny", card_digest="cf", dwell_ms=0, now_ms=22)

        self.gate.record_visible("human:done", DIGEST, card_digest="cf", now_ms=30)
        self._approve("human:done", now=31)
        for i in range(4095):
            self.gate.record_visible("human:other", DIGEST, card_digest=str(i), now_ms=40)

        with self.assertRaisesRegex(EffectCardError, "E_HEM05_REREAD_REQUIRED"):
            self._approve("human:done")
        with self.assertRaisesRegex(EffectCardError, "E_CARD_DIGEST_MISMATCH"):
            self._approve(REVIEWER)
        self.assertEqual(self._approve(REVIEWER, OTHER)["state"], "ARMED")
        self.assertEqual(self._approve(REVIEWER, OTHER, now=55_002)["state"], "COOLDOWN")
        with self.assertRaisesRegex(EffectCardError, "E_HEM05_SURGE_COOLDOWN"):
            self._approve(REVIEWER, OTHER, now=55_003)

    def test_pending_only_overflow_is_bounded_and_fails_closed(self):
        for i in range(4097):
            self.gate.record_visible(REVIEWER, DIGEST, card_digest=str(i), now_ms=i)
        self.assertEqual(len(self.gate._visible), 4096)
        for card in ("0", "unseen"):
            with self.assertRaisesRegex(EffectCardError, "E_HEM05_REREAD_REQUIRED"):
                self._approve(REVIEWER, card=card)
        self.assertEqual(self._approve(REVIEWER, card="1")["state"], "ARMED")


if __name__ == "__main__":
    unittest.main()
