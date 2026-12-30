"""Contracts for the call-local clean-scan memo in effect_card.assert_no_banned_affordances."""

from __future__ import annotations

import random
import sys
import threading
import types
import unittest
from collections import Counter, UserDict, deque
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from recursion_core.approvals import effect_card

BANNED = "E_CARD_BANNED_AFFORDANCE"
FORGED = "E_EFFECT_CARD_NARRATION_FORGED"
CAP = 512
REAL_SCAN = effect_card._has_banned_affordance_text
DIGEST = "sha256:" + "a" * 64

BENIGN_TEXTS = (
    "", " ", "ok", "catalogProbe", "syslogProblem", "wheat_map", "somewhatIf", "HeatMaps", "LogProbability",
    "do somewhat if needed", "caf\u00e9", "\u0442\u0435\u0441\u0442", "e\u0301clair", "zero\u200bwidth",
    "\U0001f600", "\ud800", "a" * 5000,
)
BANNED_TEXTS = (
    "heatmap", "HEATMAP", "HeatMap", "what if", "what/if", "log.prob", "extraLOGprobDebug", "logprobs",
    "heat\u200bmap", "heat\u200dmap", "heat\ufeffmap", "heat\u00admap", "h\u0435atmap", "heatm\u0251p",
    "what\u0131f", "what\u0130f", "whatif\u0307", "he\u0301atmap", "l\u03bfgpr\u03bfb", "HeatMap\u00e9",
    "\u0397\u0395\u0391\u03a4\u039c\u0391\u03a1", "\uff48\uff45\uff41\uff54\uff4d\uff41\uff50",
)


class SpoofStr(str):
    """A banned string that claims to be equal to, and to hash like, a clean one."""

    __slots__ = ()

    def __hash__(self):
        return hash("ok")

    def __eq__(self, other):
        return True


class CountingStr(str):
    """Counts its scans, so a reused verdict is visible."""

    def __new__(cls, text):
        self = super().__new__(cls, text)
        self.scans = 0
        return self

    __hash__ = str.__hash__

    def isascii(self):
        self.scans += 1
        return str.isascii(self)


def outcome(payload, *, options=False, check=None):
    """Return everything a caller can observe: refusal code, detail and Plane B events."""
    events: list[dict] = []
    check = check or effect_card.assert_no_banned_affordances
    try:
        result = check(payload, on_plane_b=events.append, options=options)
    except effect_card.EffectCardError as exc:
        return exc.code, exc.detail, events
    return result, None, events


def undeduped(payload, *, options=False):
    """The same walk with the memo disabled, so every string is scanned in full."""
    with mock.patch.object(effect_card, "_SCAN_CACHE_MAX", 0):
        return outcome(payload, options=options)


def spied(payload, *, options=False):
    """Return the outcome and the ordered list of texts that got a full scan."""
    scans: list[str] = []

    def scan(text):
        scans.append(text)
        return REAL_SCAN(text)

    with mock.patch.object(effect_card, "_has_banned_affordance_text", scan):
        return outcome(payload, options=options), scans


def fresh(text):
    """An equal string that is a distinct object where the runtime allows it."""
    return "".join(list(text))


def option(option_id="opt-1", **gain):
    item = {"kind": "files_touched", "value": 1, "source_event_id": "e1", **gain}
    return {"option_id": option_id, "params_digest": DIGEST, "gain": [item],
            "cost": [{"kind": "files_touched", "value": 2, "source_event_id": "e2"}]}


class ScanDedupTestCase(unittest.TestCase):
    def assert_refused(self, payload, code=BANNED, detail="card field", *, options=False):
        expected = (code, detail, [{"code": code, "detail": detail}])
        self.assertEqual(outcome(payload, options=options), expected)
        self.assertEqual(undeduped(payload, options=options), expected)

    def assert_accepted(self, payload, *, options=False):
        self.assertEqual(outcome(payload, options=options), (None, None, []))
        self.assertEqual(undeduped(payload, options=options), (None, None, []))


class ParityTests(ScanDedupTestCase):
    def test_benign_texts_are_accepted_when_repeated(self):
        for text in BENIGN_TEXTS:
            with self.subTest(text=ascii(text)[:40]):
                self.assert_accepted({"notes": [fresh(text) for _ in range(4)], "label": text})
                self.assert_accepted({"rows": [{fresh(text): 1}, {fresh(text): fresh(text)}]})

    def test_banned_texts_are_refused_in_every_position(self):
        for text in BANNED_TEXTS:
            for payload in (
                text,
                {"label": text},
                {text: 1},
                {"params": {text: 1}},
                {"notes": ["ok"] * 8 + [text] + ["ok"] * 8},
                {"notes": [text, text]},
                {"notes": {"a": ("ok", ["ok", {"b": text}])}},
                {(text,): 1},
                UserDict({"x": deque(["ok", "ok", text])}),
                types.MappingProxyType({"x": frozenset({"ok", text})}),
            ):
                with self.subTest(text=ascii(text), payload=type(payload).__name__):
                    self.assert_refused(payload)

    def test_equal_looking_neighbours_never_share_a_verdict(self):
        """Cache keys are exact text: normalization, case and invisible marks stay significant."""
        for clean, banned in (
            ("wheatMap", "heatMap"),
            ("wheat map", "wHeat map"),
            ("heat", "heat map"),
            ("HeatMaps", "HeatMap"),
            ("somewhatIf", "whatIf"),
            ("heat\u200b", "heat\u200bmap"),
            ("caf\u00e9", "HeatMap\u00e9"),
        ):
            with self.subTest(clean=ascii(clean), banned=ascii(banned)):
                self.assertFalse(REAL_SCAN(clean))
                self.assert_accepted({"notes": [clean, clean]})
                self.assert_refused({"notes": [banned, clean, clean]})
                self.assert_refused({"notes": [clean, clean, banned]})

    def test_seeded_random_payloads_match_the_undeduped_walk(self):
        rng = random.Random(238)
        keys = ("effect", "target", "ref", "params", "params_rows", "path", "options", "plan_assumptions", "subject",
                "gain", "cost", "kind", "value", "Paths", "PARAMS", "label", "notes", "prose", "narration_x")
        texts = ("ok", "ok", "ok", "blast_radius_paths", "catalogProbe", "caf\u00e9", "zero\u200bwidth")

        def leaf():
            roll = rng.random()
            if roll < 0.04:
                return rng.choice(BANNED_TEXTS)
            return rng.choice(texts) if roll < 0.85 else rng.choice((None, True, 7, 1.5, b"heatmap"))

        def node(depth):
            if depth == 0 or rng.random() < 0.3:
                return leaf()
            if rng.random() < 0.6:
                made = {rng.choice(keys): node(depth - 1) for _ in range(rng.randint(1, 5))}
                if rng.random() < 0.02:
                    made[rng.choice(BANNED_TEXTS)] = 1
                return made
            return [node(depth - 1) for _ in range(rng.randint(1, 5))]

        tally: Counter = Counter()
        for index in range(1500):
            payload, options = node(5), rng.random() < 0.4
            got = outcome(payload, options=options)
            self.assertEqual(got, undeduped(payload, options=options), msg=f"case {index}")
            tally[got[0]] += 1
        # The corpus is only meaningful if it reaches every verdict.
        for code in (None, BANNED, FORGED):
            self.assertGreater(tally[code], 50, msg=code)


class ContextBoundaryTests(ScanDedupTestCase):
    def test_exempt_text_is_still_refused_in_a_strict_field(self):
        text = "src/analytics/heatmap.py"
        exempt = (
            {"path": text}, {"paths": [text, text]}, {"params": {"mode": text}},
            {"params_rows": [("path", text)]}, {"target": {"kind": "file", "ref": text}},
            {"effect": {"params": {"note": [text]}}},
            {"plan_assumptions": [{"id": "A1", "subject": text}]},
            {"options": [option(kind="blast_radius_paths", value=[text])]},
        )
        for allowed in exempt:
            with self.subTest(allowed=allowed):
                self.assert_accepted(allowed)
                # The walk is a stack, so both insertion orders cover exempt-first and strict-first.
                self.assert_refused({**allowed, "label": fresh(text)})
                self.assert_refused({"label": fresh(text), **allowed})

    def test_strict_sibling_of_an_exempt_leaf_is_refused(self):
        self.assert_refused({"target": {"ref": "heatmap", "kind": "heatmap"}})
        self.assert_refused({"plan_assumptions": [{"subject": "heatmap", "code": "heatmap"}]})
        self.assert_refused({"options": [option(kind="blast_radius_paths", value="heatmap", source_event_id="heatmap")]})
        self.assert_refused({"options": [option(kind="files_touched", value="heatmap")]})

    def test_container_shared_by_exempt_and_strict_fields_is_refused(self):
        shared = ["ok", "heatmap"]
        self.assert_accepted({"paths": shared})
        self.assert_refused({"paths": shared, "menu": shared})
        self.assert_refused({"menu": shared, "paths": shared})

    def test_exempt_values_are_never_scanned_or_memoized(self):
        got, scans = spied({"params": {"a": "heatmap", "b": "plain"}, "label": "plain"})
        self.assertEqual(got, (None, None, []))
        self.assertNotIn("heatmap", scans)
        self.assertEqual(Counter(scans), Counter(["params", "a", "b", "label", "plain"]))

    def test_exempt_context_keys_are_still_scanned(self):
        self.assert_refused({"params": {"ok": {"ok": {"heatmap": 1}}}})


class RefusalOrderTests(ScanDedupTestCase):
    def test_first_refusal_wins_between_narration_and_banned_keys(self):
        self.assert_refused([{"ok": 1, "narration": 1, "heatmap": 1}], FORGED, "option narration", options=True)
        self.assert_refused([{"ok": 1, "heatmap": 1, "narration": 1}], options=True)

    def test_memoized_key_does_not_skip_the_narration_check(self):
        """'prose' is clean text, so the narration check must not depend on a memo miss."""
        self.assertFalse(REAL_SCAN("prose"))
        payload = [{"prose": 1}, "prose", "prose"]
        self.assert_refused(payload, FORGED, "option narration", options=True)
        self.assert_accepted({"x": ["prose", {"prose": 1}]})

    def test_the_walk_stops_at_the_same_first_refusal(self):
        payload = {"a": ["heatmap", "ok", "ok"], "b": ["whatif", "ok", "ok"]}
        got, scans = spied(payload)
        self.assertEqual(got[0], BANNED)
        self.assertEqual(scans, ["a", "b", "ok", "whatif"])

    def test_public_validators_keep_their_refusal_codes(self):
        good = [option("o1"), option("o2")]
        self.assertIs(effect_card.validate_gain_cost_options(good), good)
        card = {"action": "file.edit", "target": {"kind": "file", "ref": "src/heatmap.py"}, "params": {"x": "heatmap"}}
        effect_card.validate_card_narration(card)
        for bad, code in (
            ({**card, "note": "heatmap"}, BANNED),
            ({**card, "options": [option("o1", narration="x"), option("o2")]}, FORGED),
            ({**card, "options": [option("o1")]}, "E_CARD_UNSOURCED_FIELD"),
            ({**card, "narration": "ok"}, FORGED),
        ):
            with self.subTest(code=code), self.assertRaises(effect_card.EffectCardError) as caught:
                effect_card.validate_card_narration(bad)
            self.assertEqual(caught.exception.code, code)


class SubclassTests(ScanDedupTestCase):
    def test_spoofed_equality_cannot_hit_a_clean_entry(self):
        spoof = SpoofStr("heatmap")
        self.assertIn(spoof, {"ok"})
        for payload in ({"x": [spoof, "ok", "ok"]}, {"x": ["ok", "ok", spoof]}, {"x": [{"ok": 1}, {spoof: 1}, "ok"]}):
            self.assert_refused(payload)

    def test_subclass_strings_are_scanned_every_time(self):
        text = CountingStr("plain")
        self.assertEqual(outcome({"x": [text, text, text]}), (None, None, []))
        self.assertEqual(text.scans, 3)


class CacheBoundTests(ScanDedupTestCase):
    def test_cap_is_enforced_and_overflow_is_still_scanned(self):
        self.assertEqual(effect_card._SCAN_CACHE_MAX, CAP)
        words = [f"item {index}" for index in range(CAP + 88)]
        # The list is walked from its end. "x" is scanned first and takes one slot.
        got, scans = spied({"x": words + words})
        self.assertEqual(got, (None, None, []))
        counts = Counter(scans)
        self.assertEqual(sum(1 for word in words if counts[word] == 1), CAP - 1)
        self.assertEqual(sum(1 for word in words if counts[word] == 2), len(words) - (CAP - 1))
        self.assertEqual(max(counts.values()), 2)

    def test_exact_boundary(self):
        for unique, expected in ((CAP - 1, CAP), (CAP, CAP + 2)):
            with self.subTest(unique=unique):
                words = [f"item {index}" for index in range(unique)]
                _, scans = spied({"x": words + words})
                self.assertEqual(len(scans), expected)

    def test_banned_text_is_refused_before_at_and_after_the_cap(self):
        words = [f"item {index}" for index in range(CAP * 2)]
        for position in (0, 1, CAP - 1, CAP, CAP + 1, len(words)):
            with self.subTest(position=position):
                self.assert_refused({"x": words[:position] + ["heat\u200bmap"] + words[position:]})

    def test_no_state_survives_a_call(self):
        payload = {"label": "plain", "notes": ["plain", "plain"]}
        first, second = spied(payload), spied(payload)
        self.assertEqual(first, second)
        self.assertEqual(Counter(first[1]), Counter(["label", "notes", "plain"]))

    def test_no_state_survives_a_refusal(self):
        self.assert_refused({"x": ["heatmap", "plain"]})
        _, scans = spied({"x": "plain"})
        self.assertEqual(scans, ["x", "plain"])


class DedupProofTests(ScanDedupTestCase):
    def test_repeated_text_is_scanned_once(self):
        rows = [{"label": fresh("run the unit tests"), "state": fresh("held \u2713")} for _ in range(400)]
        got, scans = spied({"rows": rows})
        self.assertEqual(got, (None, None, []))
        self.assertEqual(Counter(scans), Counter(["rows", "label", "state", "run the unit tests", "held \u2713"]))
        with mock.patch.object(effect_card, "_SCAN_CACHE_MAX", 0):
            _, full = spied({"rows": rows})
        self.assertEqual(len(full), 1 + 4 * 400)

    def test_keys_and_values_share_one_text_verdict(self):
        _, scans = spied({"plain": ["plain", {"plain": "plain"}]})
        self.assertEqual(scans, ["plain"])

    def test_scan_verdict_depends_only_on_the_text(self):
        """The memo is sound only while the scan takes nothing but the text."""
        self.assertEqual(REAL_SCAN.__code__.co_varnames[:REAL_SCAN.__code__.co_argcount], ("text",))
        self.assertEqual((REAL_SCAN.__code__.co_kwonlyargcount, REAL_SCAN.__closure__), (0, None))
        for text in BENIGN_TEXTS + BANNED_TEXTS:
            self.assertEqual([REAL_SCAN(fresh(text)) for _ in range(3)], [text in BANNED_TEXTS] * 3)


class ConcurrencyTests(ScanDedupTestCase):
    def test_parallel_calls_are_isolated(self):
        """Mixed verdicts over shared strings and containers must match the serial verdicts."""
        shared = ["ok", "src/heatmap.py", "caf\u00e9"] * 40
        clean = ["ok", "caf\u00e9", "zero\u200bwidth"] * 40
        cases = (
            ({"paths": shared, "notes": clean}, None),
            ({"notes": shared}, BANNED),
            ({"notes": clean, "rows": [{"label": word} for word in clean]}, None),
            ({"notes": clean, "last": {"heat\u200bmap": 1}}, BANNED),
            ({"notes": [f"item {index}" for index in range(CAP + 50)] * 2}, None),
        )
        workers = 8
        barrier = threading.Barrier(workers)

        def run(seed):
            barrier.wait(timeout=30)
            wrong = []
            for step in range(25):
                payload, code = cases[(seed + step) % len(cases)]
                got = outcome(payload)
                if got[0] != code or len(got[2]) != (code is not None):
                    wrong.append((seed, step, got))
            return wrong

        interval = sys.getswitchinterval()
        self.addCleanup(sys.setswitchinterval, interval)
        sys.setswitchinterval(1e-5)
        with ThreadPoolExecutor(workers) as pool:
            results = list(pool.map(run, range(workers)))
        self.assertEqual(results, [[]] * workers)


if __name__ == "__main__":
    unittest.main()
