"""Regression tests for HEM-05 cooldown eviction and strict banned-affordance matching."""

from __future__ import annotations

import collections
import threading
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

from recursion_core.approvals import effect_card

DIGEST_A = "sha256:" + "a" * 58 + "123abc"
DIGEST_B = "sha256:" + "b" * 58 + "def456"


class SupervisoryHem05CooldownEvictionTests(unittest.TestCase):
    def _drive_into_cooldown(self, gate: effect_card.SupervisoryHem05Gate, principal: str, base_ms: int) -> int:
        for step in range(3):
            t = base_ms + step * 10
            card = f"c-{principal}-{step}"
            gate.record_visible(principal, DIGEST_A, card_digest=card, now_ms=t)
            res = gate.decide(principal, DIGEST_A, "approve", card_digest=card, dwell_ms=1, now_ms=t + 1)
            self.assertEqual(res["state"], "ARMED" if step < 2 else "COOLDOWN")
            self.assertIs(res["throttled"], step == 2)
        return base_ms + 21

    def test_4097_flood_cannot_evict_active_cooldown_or_pending_reread(self) -> None:
        events: list[dict] = []
        gate = effect_card.SupervisoryHem05Gate(on_plane_b=events.append)
        victim = "human:victim"
        cooldown_start = self._drive_into_cooldown(gate, victim, 1_000)
        until_ms = cooldown_start + effect_card.HEM05_COOLDOWN_S * 1000
        self.assertEqual(gate._rows[victim][1], until_ms)

        # Flood 4,097 distinct human:flood* IDs with fast approvals while victim is in COOLDOWN.
        for i in range(4097):
            pid = f"human:flood{i}"
            gate.record_visible(pid, DIGEST_A, card_digest="flood-card", now_ms=2_000)
            res = gate.decide(pid, DIGEST_A, "approve", card_digest="flood-card", dwell_ms=1, now_ms=2_001)
            self.assertEqual(res["state"], "ARMED")
        self.assertLessEqual(len(gate._rows), 4096)
        self.assertLessEqual(len(gate._last_now_ms), 4096)
        self.assertIn(victim, gate._rows)
        self.assertIn(victim, gate._last_now_ms)

        # Victim is still blocked inside the 60-second cooldown window.
        gate.record_visible(victim, DIGEST_A, card_digest="retry-1", now_ms=until_ms - 10)
        with self.assertRaises(effect_card.EffectCardError) as caught:
            gate.decide(victim, DIGEST_A, "approve", card_digest="retry-1", dwell_ms=1, now_ms=until_ms - 1)
        self.assertEqual(caught.exception.code, "E_HEM05_SURGE_COOLDOWN")

        # After cooldown elapses, another 4,097-ID flood still cannot evict victim's pending REREAD state.
        after_ms = until_ms + 1_000
        for i in range(4097):
            pid = f"human:floodb{i}"
            gate.record_visible(pid, DIGEST_A, card_digest="flood-b", now_ms=after_ms)
            gate.decide(pid, DIGEST_A, "approve", card_digest="flood-b", dwell_ms=1, now_ms=after_ms + 1)
        self.assertIn(victim, gate._rows)
        gate.record_visible(victim, DIGEST_A, card_digest="reread-card", now_ms=after_ms + 10)
        with self.assertRaises(effect_card.EffectCardError) as reread_err:
            gate.decide(victim, DIGEST_A, "approve", card_digest="reread-card", dwell_ms=20_000, now_ms=after_ms + 30_000)
        self.assertEqual(reread_err.exception.code, "E_HEM05_REREAD_REQUIRED")

        # Completing REREAD transitions victim back to ARMED and makes its slot evictable again.
        cleared = gate.decide(
            victim, DIGEST_A, "approve", card_digest="reread-card", dwell_ms=20_000, now_ms=after_ms + 30_001,
            reread_scrolled=True, typed_digest_suffix=DIGEST_A[-6:],
        )
        self.assertEqual(cleared, {"decision": "approve", "state": "ARMED", "throttled": False})
        self.assertEqual(gate._rows[victim], ([], None))

    def test_idle_armed_evicted_before_warm_armed_and_full_saturation_fails_closed(self) -> None:
        events: list[dict] = []
        gate = effect_card.SupervisoryHem05Gate(on_plane_b=events.append)

        # Verify idle ARMED (fast == []) is evicted before an older warm ARMED (fast != []) entry.
        prio = effect_card.SupervisoryHem05Gate()
        prio.record_visible("human:warm0", DIGEST_A, card_digest="w", now_ms=100)
        prio.decide("human:warm0", DIGEST_A, "approve", card_digest="w", dwell_ms=1, now_ms=101)
        prio.record_visible("human:idle0", DIGEST_A, card_digest="i", now_ms=100)
        prio.decide("human:idle0", DIGEST_A, "approve", card_digest="i", dwell_ms=20_000, now_ms=20_100)
        for j in range(4094):
            pid = f"human:w{j}"
            prio.record_visible(pid, DIGEST_A, card_digest="w", now_ms=21_000)
            prio.decide(pid, DIGEST_A, "approve", card_digest="w", dwell_ms=1, now_ms=21_001)
        prio.record_visible("human:trigger", DIGEST_A, card_digest="t", now_ms=22_000)
        prio.decide("human:trigger", DIGEST_A, "approve", card_digest="t", dwell_ms=1, now_ms=22_001)
        self.assertEqual(len(prio._rows), 4096)
        self.assertNotIn("human:idle0", prio._rows)
        self.assertIn("human:warm0", prio._rows)
        self.assertIn("human:trigger", prio._rows)

        # Saturate all 4,096 slots with active COOLDOWN entries.
        for i in range(4096):
            self._drive_into_cooldown(gate, f"human:c{i}", 10_000)
        self.assertEqual(len(gate._rows), 4096)
        self.assertEqual(len(gate._last_now_ms), 4096)
        snapshot_rows = deepcopy(gate._rows)

        # A 4,097th principal attempting approve must refuse without evicting any active cooldown.
        extra = "human:extra"
        gate.record_visible(extra, DIGEST_B, card_digest="c-extra", now_ms=20_000)
        start_events = len(events)
        with self.assertRaises(effect_card.EffectCardError) as sat_err:
            gate.decide(extra, DIGEST_B, "approve", card_digest="c-extra", dwell_ms=1, now_ms=20_001)
        self.assertEqual(sat_err.exception.code, "E_HEM05_SURGE_COOLDOWN")
        self.assertEqual(gate._rows, snapshot_rows)
        self.assertEqual(len(gate._rows), 4096)
        self.assertEqual(len(gate._last_now_ms), 4096)
        self.assertEqual([e["code"] for e in events[start_events:]], ["E_HEM05_SURGE_COOLDOWN"])

        # Denials still succeed cleanly even under 100% cooldown saturation.
        denied = gate.decide(extra, DIGEST_B, "deny", card_digest="c-extra", dwell_ms=0, now_ms=20_002)
        self.assertEqual(denied, {"decision": "deny", "state": "ARMED", "throttled": False})

        # Once one throttled principal completes REREAD after cooldown expiry, its idle slot frees capacity.
        reread_ms = 10_021 + effect_card.HEM05_COOLDOWN_S * 1000 + 100
        gate.record_visible("human:c0", DIGEST_A, card_digest="c0-clear", now_ms=reread_ms)
        cleared = gate.decide(
            "human:c0", DIGEST_A, "approve", card_digest="c0-clear", dwell_ms=12_000, now_ms=reread_ms + 12_000,
            reread_scrolled=True, typed_digest_suffix=DIGEST_A[-6:],
        )
        self.assertEqual(cleared["state"], "ARMED")
        gate.record_visible(extra, DIGEST_B, card_digest="c-extra-2", now_ms=reread_ms + 12_001)
        admitted = gate.decide(extra, DIGEST_B, "approve", card_digest="c-extra-2", dwell_ms=1, now_ms=reread_ms + 12_002)
        self.assertEqual(admitted["state"], "ARMED")
        self.assertEqual(len(gate._rows), 4096)
        self.assertNotIn("human:c0", gate._rows)
        self.assertIn("human:c1", gate._rows)
        self.assertIn(extra, gate._rows)

    def test_concurrent_flood_preserves_cooldown_invariants_under_free_threading(self) -> None:
        gate = effect_card.SupervisoryHem05Gate()
        victims = [f"human:v{i}" for i in range(8)]
        for v in victims:
            self._drive_into_cooldown(gate, v, 50_000)

        barrier = threading.Barrier(8, timeout=10.0)

        def worker(tid: int) -> None:
            barrier.wait()
            for j in range(600):
                pid = f"human:t{tid}x{j}"
                t = 55_000 + j
                gate.record_visible(pid, DIGEST_A, card_digest="cf", now_ms=t)
                gate.decide(pid, DIGEST_A, "approve", card_digest="cf", dwell_ms=1, now_ms=t + 1)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(worker, range(8)))

        self.assertLessEqual(len(gate._rows), 4096)
        for v in victims:
            self.assertIn(v, gate._rows)
            gate.record_visible(v, DIGEST_A, card_digest="chk", now_ms=60_000)
            with self.assertRaises(effect_card.EffectCardError) as caught:
                gate.decide(v, DIGEST_A, "approve", card_digest="chk", dwell_ms=1, now_ms=60_001)
            self.assertEqual(caught.exception.code, "E_HEM05_SURGE_COOLDOWN")


class BannedAffordanceMatchingTests(unittest.TestCase):
    def test_legitimate_data_paths_and_word_boundary_tokens_pass(self) -> None:
        events: list[dict] = []
        valid_payloads = (
            {"action": "file.edit", "target": {"kind": "file", "ref": "src/analytics/heatmap.py"}},
            {"action": "file.edit", "target": {"kind": "file", "ref": "tests/test_logprobs.py"}},
            {"action": "file.write", "target": {"kind": "file", "ref": "docs/whatif_scenarios.md"},
             "params": {"path": "src/analytics/heatmap.py", "mode": "heatmap", "content": "def logprob(): pass"}},
            {"effect": {"action": "file.edit", "target": {"kind": "file", "ref": "src/analytics/heatmap.py"},
                        "params": {"file": "tests/test_logprobs.py", "note": "whatif table"}}},
            {"path": "src/analytics/heatmap.py", "paths": ["src/analytics/heatmap.py", "tests/test_logprobs.py"]},
            {"action": "file.patch", "target": {"kind": "file", "ref": "src/analytics/heatmap.py"},
             "params_rows": [("path", '"src/analytics/heatmap.py"'), ("diff", '"- whatif\\n+ logprobs"')],
             "plan_assumptions": [{"id": "A1", "code": "FILE_EXISTS", "subject": "file:src/analytics/heatmap.py",
                                   "expected": True, "check_id": "file.exists", "status": "held"}],
             "gate": {"kind": "filesystem", "risk": "low"},
             "prose": {"policy": "collapsed", "default_collapsed": True, "label": effect_card.NARRATION_LABEL,
                       "line_count": 1, "lines": ["Update settings module."]}},
            # Non-banned boundary words (snake_case, space-separated, and camelCase) must never false-positive.
            {"catalog_probe": 1, "syslog_problems": 1, "wheat_map": 1, "WHEAT_MAP": 1, "CATALOG_PROBE": 1},
            {"catalogProbe": 1, "CatalogProbe": 1, "catalogProblems": 1, "dialogProbe": 1, "backlogProbe": 1},
            {"syslogProblem": 1, "SyslogProblems": 1, "analogProblem": 1, "blogProbes": 1},
            {"wheatMap": 1, "cheatMap": 1, "somewhatIf": 1, "Wheat_Map": 1, "catalog_Probe": 1},
            {"LogProbability": 1, "HeatMaps": 1, "SYSLOG_PROBLEMS": 1},
            {"label": "catalogProbe", "title": "syslogProblem", "name": "wheatMap", "note": "somewhatIf"},
            {"hint": "do somewhat if needed", "mode": "catalog problems", "wheat_map": "ok"},
        )
        for payload in valid_payloads:
            with self.subTest(payload=payload):
                effect_card.assert_no_banned_affordances(payload, on_plane_b=events.append)

        # validate_card_narration and effect_card_to_approval_lines accept legitimate heatmap/logprobs paths.
        effect_card.validate_card_narration(valid_payloads[5], on_plane_b=events.append)
        lines = effect_card.effect_card_to_approval_lines(valid_payloads[5])
        self.assertTrue(any("src/analytics/heatmap.py" in row["text"] for row in lines))

        # Gain/cost options referencing blast_radius_paths with heatmap/logprobs paths are admitted.
        options = [
            {
                "option_id": "opt-1", "params_digest": DIGEST_A,
                "gain": [{"kind": "blast_radius_paths", "value": ["src/analytics/heatmap.py", "tests/test_logprobs.py"],
                          "source_event_id": "e1"}],
                "cost": [{"kind": "files_touched", "value": 2, "source_event_id": "e2"}],
            },
            {
                "option_id": "opt-2", "params_digest": DIGEST_B,
                "gain": [{"kind": "tests_delta", "value": 1, "source_event_id": "e3"}],
                "cost": [{"kind": "files_touched", "value": 0, "source_event_id": "e4"}],
            },
        ]
        self.assertEqual(effect_card.validate_gain_cost_options(options, on_plane_b=events.append), options)
        self.assertEqual(events, [])

    def test_inverted_strict_value_scanning_nested_params_keys_and_obfuscations_are_rejected(self) -> None:
        shared_list = ["heatmap"]
        cyclic: dict = {"action": "file.edit", "what_if": True}
        cyclic["self"] = cyclic
        rejected_payloads = (
            # Banned dict keys (including compound camelCase, snake_case, kebab-case, and inside data allowlist).
            {"whatif": True},
            {"WhatIf": True},
            {"what_if": 1},
            {"what-if": 1},
            {"heatmap": True},
            {"heat_map": True},
            {"logprob": 0.5},
            {"logprobs": [0.1]},
            {"extraLOGprobDebug": True},
            # Internal mixed-case capitalization in both mapping keys and UI descriptor values.
            {"heatmaP": True},
            {"logpRob": True},
            {"WhAtIf": True},
            {"HEATmaP": True},
            {"logProbs": True},
            {"extraLOGpRobDebug": True},
            {"heAt_mAp": True},
            {"lOg_pRob": True},
            {"whAt_iF": True},
            {"uiHeat_map": True},
            {"uiHeat_mAp": True},
            {"uiHeAt_mAp": True},
            {"uiHeAt_map": True},
            {"showHeAt_map": True},
            {"fooHeat-mAp": True},
            {"myLog_pRob": True},
            {"myLog_pRobs": True},
            {"myLOG_pRob": True},
            {"barLog.pRobs": True},
            {"xWhAt_iF": True},
            {"xWhat_iF": True},
            {"UIHeat_map": True},
            {"XMLHeat_Map": True},
            {"HTTPWhat_if": True},
            {"catalogProbeLogProb": True},
            # Compound all-caps, capitalized, plural/inflected, and camelCase-tail terms (keys and labels).
            {"myheatmapView": True},
            {"uiheatmapPanel": True},
            {"fooheatmapX": True},
            {"extralogprobDebug": True},
            {"showwhatifButton": True},
            {"Myheatmap": True},
            {"Xheatmap": True},
            {"Showheatmap": True},
            {"XHEATMAP": True},
            {"SHOWHEATMAP": True},
            {"MYLOGPROB": True},
            {"EXTRALOGPROBDEBUG": True},
            {"UIWHATIF": True},
            {"Heatmaps": True},
            {"uiHeatmaps": True},
            {"Whatifs": True},
            {"Heatmapping": True},
            {"label": "myheatmapView"},
            {"label": "uiheatmapPanel"},
            {"label": "fooheatmapX"},
            {"label": "extralogprobDebug"},
            {"label": "showwhatifButton"},
            {"label": "Myheatmap"},
            {"label": "Xheatmap"},
            {"label": "Showheatmap"},
            {"label": "XHEATMAP"},
            {"label": "SHOWHEATMAP"},
            {"label": "MYLOGPROB"},
            {"label": "EXTRALOGPROBDEBUG"},
            {"label": "UIWHATIF"},
            {"label": "Heatmaps"},
            {"label": "uiHeatmaps"},
            {"label": "Whatifs"},
            {"label": "Heatmapping"},
            {"label": "UIHeat_map"},
            {"label": "XMLHeat_Map"},
            {"label": "heatmaP"},
            {"label": "uiHeat_mAp"},
            {"label": "myLog_pRob"},
            {"label": "xWhat_iF"},
            {"widget": "logpRob"},
            {"button": "WhAtIf"},
            {"display": "HEATmaP"},
            {"tooltip": "see logProbs"},
            {"name": "extraLOGpRobDebug"},
            {"params": {"whatif": True}},
            {"effect": {"params": {"whatif": True}}},
            {"plan_assumptions": [{"moreWhatIfValues": 1}]},
            # Strict-by-default value scanning catches arbitrary unlisted UI descriptor keys.
            {"label": "Heatmap"},
            {"action": "show_heatmap"},
            {"button": "whatif"},
            {"route": "/ui/heatmap"},
            {"name": "logprobs"},
            {"tooltip": "see logprobs"},
            {"menu": ["heatmap"]},
            {"options": ["whatif"]},
            {"display": "heatmap"},
            {"uiwidget": "heatmap"},
            {"affordance": "heatmap"},
            {"ui_affordances": ["heatmap"]},
            {"widget": "what-if"},
            {"panel": "heat_map"},
            {"target": {"kind": "heatmap", "ref": "x"}},
            # Nested params/paths inside UI or affordance subtrees stay strictly checked.
            {"ui": {"params": {"widget": "heatmap"}}},
            {"affordances": {"params": ["heatmap"]}},
            {"ui": {"path": "heatmap"}},
            # Non-blast_radius_paths option values remain strictly checked.
            {"options": [{"option_id": "opt-1", "params_digest": DIGEST_A,
                          "gain": [{"kind": "tests_delta", "value": "heatmap", "source_event_id": "e1"}],
                          "cost": [{"kind": "files_touched", "value": 1, "source_event_id": "e2"}]}]},
            # Tuple keys, Unicode confusables/zero-width/fullwidth, and alternate container types.
            {("heatmap",): 1},
            {"params": {("whatif",): 1}},
            {"x": "heat.map"},
            {"x": "what/if"},
            {"x": "heat\u200bmap"},
            {"x": "h\u0435atmap"},
            {"x": "\u0397\u0395\u0391\u03a4\u039c\u0391\u03a1"},
            {"x": "heatm\u0251p"},
            {"x": "what\u0130f"},
            {"x": "whatif\u0307"},
            {"x": "he\u03b1tm\u03b1p"},
            {"x": "l\u03bfgpr\u03bfb"},
            {"x": "log\u03c1rob"},
            {"x": "what\u03b9f"},
            {"x": "what\u0131f"},
            # Non-ASCII trailing/intervening glyphs must not fuse banned compounds into allowed words.
            {"HeatMap\u03b9": True},
            {"HeatMap\u03b1": True},
            {"heatMap\u0131": True},
            {"LogProbs\u03c1": True},
            {"heat\u03b1map": True},
            {"what\u0131if": True},
            {"log\u03bfprob": True},
            {"HeatMap\u00e9": True},
            {"HeatMap\u00f1": True},
            {"WhatIf\u00e0": True},
            {"LogProb\u00e9": True},
            {"Heat\u00e9Map": True},
            {"heat\u00e9map": True},
            {"label": "HeatMap\u03b9"},
            {"label": "heat\u03b1map"},
            {"label": "HeatMap\u00e9"},
            {"label": "Heat\u00e9Map"},
            {"x": "\uff48\uff45\uff41\uff54\uff4d\uff41\uff50"},
            {"x": {"heatmap"}},
            {"x": frozenset({"whatif"})},
            {"x": collections.deque(["logprob"])},
            types.MappingProxyType({"x": "heatmap"}),
            collections.UserDict({"x": "whatif"}),
            # Shared container checked under strict context even if also seen under data context.
            {"paths": shared_list, "menu": shared_list},
            cyclic,
            "heatmap",
        )
        for payload in rejected_payloads:
            events: list[dict] = []
            with self.subTest(payload=repr(payload)[:80]):
                with self.assertRaises(effect_card.EffectCardError) as caught:
                    effect_card.assert_no_banned_affordances(payload, on_plane_b=events.append)
                self.assertEqual(caught.exception.code, "E_CARD_BANNED_AFFORDANCE")
                self.assertEqual([e["code"] for e in events], ["E_CARD_BANNED_AFFORDANCE"])


if __name__ == "__main__":
    unittest.main()
