"""Serving profiles and the prefix cache replay: same inputs give the same bytes, and the replay counts honestly."""

from __future__ import annotations

import ast
import importlib.util
import os
import random
import sys
import threading
import tomllib
import unittest
from pathlib import Path

from recursion_core.routes import prefix_sim as ps
from recursion_core.routes import serving_profile as sp
from recursion_core.routes import usage as u

HERE = Path(os.path.realpath(__file__))
ROOT = HERE.parents[4]
ROUTES = HERE.parents[1]
SYSTEM = "You work inside one workspace. Read before you write, and say what you changed. " * 12

# The record ``PrefixCacheSimulator.report`` gives, as a Draft 2020-12 schema the conformance reader takes.
REPORT_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "serving_profile.v1.json",
    "title": "serving_profile.v1",
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "schema": {"const": "serving_profile.v1"},
        "profile_id": {"type": "string", "minLength": 3, "maxLength": 64,
                       "pattern": "^[a-z][a-z0-9_]{2,63}(?![\\s\\S])"},
        "serving_stack": {"enum": list(sp.STACKS)},
        "max_breakpoints": {"type": "integer", "minimum": 0, "maximum": 8},
        "block_bytes": {"type": "integer", "minimum": 1, "maximum": 65536},
        "cache_ttl_s": {"type": "integer", "minimum": 1, "maximum": 86400},
        "prefix_opportunity_bps": {"type": "integer", "minimum": 0, "maximum": 10000},
        "unexpected_prefix_breaks": {"type": "integer", "minimum": 0, "maximum": 1000000},
    },
    "required": ["schema", "profile_id", "serving_stack", "max_breakpoints", "block_bytes", "cache_ttl_s",
                 "prefix_opportunity_bps", "unexpected_prefix_breaks"],
}

TOOLS = [{"name": f"tool_{i:02d}", "description": "Reads or writes one file of the workspace. " * 3,
          "input_schema": {"type": "object", "required": ["path"],
                           "properties": {"path": {"type": "string"}, "limit": {"type": "integer", "minimum": 0}}}}
         for i in range(12)]
FACTS = {f"fact.{i:02d}": f"value {i} " * 4 for i in range(16)}
RULES = ["R1 | NEG: never write outside the workspace.", "R2 | POS: run the tests before a commit."]


def conformance_rules():
    path = ROOT / "conformance" / "rules.py"
    if not path.exists():
        raise unittest.SkipTest("conformance/rules.py is not beside this core (an installed core)")
    found = importlib.util.spec_from_file_location("serving_profile_conformance_rules", path)
    rules = importlib.util.module_from_spec(found)
    found.loader.exec_module(rules)
    return rules


def session(turns: int = 60, seed: int = 489) -> list:
    """A coding session: tool table and facts arrive in a new order every other turn, three tool calls finish
    in a random order, and the tail (time, folder, reminder) changes every turn."""

    rnd = random.Random(seed)
    history: list = []
    prompts = []
    for t in range(turns):
        history.append({"role": "user", "content": f"turn {t}: " + "change the parser and run its tests. " * 4})
        calls = [(i, {"role": "tool", "call": i, "content": f"turn {t} result {i} " * 8}) for i in range(3)]
        rnd.shuffle(calls)
        history.extend(sp.ordered_results(calls))
        history.append({"role": "assistant", "content": f"turn {t} done. " * 10})
        tools = list(reversed(TOOLS)) if t % 2 else list(TOOLS)
        facts = dict(reversed(list(FACTS.items()))) if t % 2 else dict(FACTS)
        tail = {"now_utc": f"2026-12-11T10:{t:02d}:00Z", "active_cwd": f"/work/dir{t % 5}", "reminder": f"r{t}"}
        prompts.append(sp.compile_prompt(system=SYSTEM, tools=tools, facts=facts, rules=RULES,
                                         history=list(history), tail=tail))
    return prompts


def replay(profile, prompts, **observe) -> ps.PrefixCacheSimulator:
    sim = ps.PrefixCacheSimulator(profile)
    for prompt in prompts:
        sim.observe(prompt, **observe)
    return sim


class ProfileTableTests(unittest.TestCase):
    def test_five_profiles_and_their_reports_fit_the_record(self):
        rules = conformance_rules()
        schemas = {"serving_profile.v1.json": REPORT_SCHEMA}
        self.assertEqual(sorted(sp.PROFILES), ["anthropic_messages_v1", "gemini_context_cache_v1",
                                               "openai_responses_v1", "sglang_radix_v1", "vllm_apc_v1"])
        for profile in sp.PROFILES.values():
            with self.subTest(profile=profile.profile_id):
                self.assertIn(profile.serving_stack, sp.STACKS)
                report = replay(profile, session(4)).report()
                self.assertTrue(rules.fits("serving_profile.v1.json", report, schemas))

    def test_the_record_refuses_what_it_does_not_name(self):
        rules = conformance_rules()
        schemas = {"serving_profile.v1.json": REPORT_SCHEMA}
        good = replay(sp.PROFILES["vllm_apc_v1"], session(3)).report()
        bad = [dict(good, profile_id=good["profile_id"] + "\n"), dict(good, extra=1),
               dict(good, prefix_opportunity_bps=float("nan")), dict(good, prefix_opportunity_bps=float("inf")),
               dict(good, prefix_opportunity_bps=True), dict(good, prefix_opportunity_bps=10001),
               dict(good, unexpected_prefix_breaks=-1), dict(good, serving_stack="first_party_binary"),
               {k: v for k, v in good.items() if k != "cache_ttl_s"}]
        for value in bad:
            with self.subTest(value=value):
                self.assertFalse(rules.fits("serving_profile.v1.json", value, schemas))


class SixtyTurnReplayTests(unittest.TestCase):
    def test_every_profile_keeps_its_prefix_for_sixty_turns(self):
        prompts = session()
        for profile in sp.PROFILES.values():
            with self.subTest(profile=profile.profile_id):
                m = replay(profile, prompts).meters()
                self.assertEqual((m["turns"], m["stable_hits"], m["pinned_hits"]), (60, 59, 59))
                self.assertEqual((m["unexpected_prefix_breaks"], m["planned_breaks"]), (0, 0))
                self.assertGreaterEqual(m["prefix_opportunity_bps"], 9500)
                self.assertLessEqual(m["block_opportunity_bps"], m["prefix_opportunity_bps"])
                self.assertIsNone(m["billed_reuse"])

    def test_a_time_put_before_the_cache_is_counted_on_every_turn(self):
        stamped = [sp.Prompt((sp.canonical({"now_utc": f"2026-12-11T10:{t:02d}:00Z"}) + b"\n" + p.tiers[0],)
                             + p.tiers[1:], p.epoch) for t, p in enumerate(session())]
        m = replay(sp.PROFILES["anthropic_messages_v1"], stamped).meters()
        self.assertEqual((m["unexpected_prefix_breaks"], m["stable_hits"], m["pinned_hits"]), (59, 0, 0))
        self.assertLess(m["prefix_opportunity_bps"], 2500)

    def test_an_epoch_change_or_a_compaction_is_planned_and_a_silent_change_is_not(self):
        prompts = session(6)
        renamed = [dict(tool, description="Reads one file.") for tool in TOOLS]
        later = sp.compile_prompt(system=SYSTEM, tools=renamed, facts=FACTS, rules=RULES, history=[],
                                  tail={"now_utc": "x"}, epoch=(1, 0, 0))
        m = replay(sp.PROFILES["openai_responses_v1"], prompts + [later]).meters()
        self.assertEqual((m["planned_breaks"], m["unexpected_prefix_breaks"]), (1, 0))
        silent = sp.Prompt(later.tiers, prompts[-1].epoch)
        m = replay(sp.PROFILES["openai_responses_v1"], prompts + [silent]).meters()
        self.assertEqual((m["planned_breaks"], m["unexpected_prefix_breaks"]), (0, 1))
        sim = replay(sp.PROFILES["openai_responses_v1"], prompts)
        sim.observe(silent, compacted=True)
        self.assertEqual((sim.planned_breaks, sim.unexpected_prefix_breaks), (1, 0))


class SameInputsSameBytesTests(unittest.TestCase):
    def test_tool_and_fact_order_change_no_byte(self):
        one = sp.compile_prompt(system=SYSTEM, tools=TOOLS, facts=FACTS, rules=RULES, history=[], tail={})
        shuffled_tools, shuffled_facts = list(TOOLS), list(FACTS.items())
        random.Random(7).shuffle(shuffled_tools)
        random.Random(8).shuffle(shuffled_facts)
        two = sp.compile_prompt(system=SYSTEM, tools=shuffled_tools, facts=dict(shuffled_facts), rules=RULES,
                                history=[], tail={})
        self.assertEqual(one.stable, two.stable)

    def test_rules_keep_the_order_given(self):
        one = sp.compile_prompt(system="s", tools=[], facts={}, rules=RULES, history=[], tail={})
        two = sp.compile_prompt(system="s", tools=[], facts={}, rules=RULES[::-1], history=[], tail={})
        self.assertNotEqual(one.tiers[1], two.tiers[1])

    def test_results_go_in_call_order_whatever_order_they_finished_in(self):
        calls = [(i, {"call": i}) for i in range(5)]
        for seed in range(20):
            finished = list(calls)
            random.Random(seed).shuffle(finished)
            self.assertEqual(sp.ordered_results(finished), [record for _, record in calls])
        for broken in ([(0, 1), (0, 2)], [(0, 1), (2, 2)], [(True, 1)], [(-1, 1)]):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                sp.ordered_results(broken)

    def test_a_turn_value_in_a_cached_tier_is_refused(self):
        cases = [dict(system="s", tools=[dict(TOOLS[0], now_utc="t")], facts={}, rules=[], history=[]),
                 dict(system="s", tools=[], facts={"git_status": "dirty"}, rules=[], history=[]),
                 dict(system="s", tools=[], facts={}, rules=[], history=[{"role": "user", "nonce": "n"}]),
                 dict(system="s", tools=[], facts={"deep": [{"x": {"request_id": "r"}}]}, rules=[], history=[])]
        for case in cases:
            with self.subTest(case=case), self.assertRaises(sp.PrefixJitter):
                sp.compile_prompt(tail={}, **case)
        sp.compile_prompt(system="s", tools=[], facts={}, rules=[], history=[], tail={"now_utc": "t", "nonce": "n"})

    def test_two_tools_of_one_name_are_refused(self):
        with self.assertRaises(ValueError):
            sp.compile_prompt(system="s", tools=[TOOLS[0], dict(TOOLS[0], description="other")], facts={},
                              rules=[], history=[], tail={})


class TextTests(unittest.TestCase):
    def test_keys_go_in_utf16_order(self):
        # U+1F600 is written as the surrogates D83D DE00, which sort before U+E000 (RFC 8785, 3.2.3).
        self.assertEqual(sp.canonical({"\ue000": 1, "\U0001F600": 2, "a": 0}),
                         '{"a":0,"\U0001F600":2,"\ue000":1}'.encode("utf-8"))

    def test_two_spellings_of_one_name_are_counted_not_hidden(self):
        nfc = sp.compile_prompt(system="s", tools=[], facts={"caf\u00e9": "x"}, rules=[], history=[], tail={})
        nfd = sp.compile_prompt(system="s", tools=[], facts={"cafe\u0301": "x"}, rules=[], history=[], tail={})
        self.assertEqual(replay(sp.PROFILES["sglang_radix_v1"], [nfc, nfd]).unexpected_prefix_breaks, 1)

    def test_values_with_no_canonical_text_are_refused(self):
        for facts in ({"a": float("nan")}, {"a": float("inf")}, {"a": "\ud800"}, {"\udfff": 1}, {"a": 2 ** 60}):
            with self.subTest(facts=facts), self.assertRaises(ValueError):
                sp.compile_prompt(system="s", tools=[], facts=facts, rules=[], history=[], tail={})


class BilledReuseTests(unittest.TestCase):
    @staticmethod
    def counts(**values):
        return {name: u.measure(value, "known", "observed") for name, value in values.items()}

    def test_input_that_leaves_out_the_cache_is_added_back(self):
        counts = self.counts(input_tokens=2000, cache_read_tokens=90000, cache_write_tokens=8000)
        self.assertAlmostEqual(sp.billed_reuse(sp.PROFILES["anthropic_messages_v1"], counts), 0.9)
        self.assertIsNone(sp.billed_reuse(sp.PROFILES["anthropic_messages_v1"],
                                          self.counts(input_tokens=2000, cache_read_tokens=90000)))

    def test_input_that_holds_the_cache_is_the_whole(self):
        counts = self.counts(input_tokens=100000, cache_read_tokens=90000)
        self.assertAlmostEqual(sp.billed_reuse(sp.PROFILES["openai_responses_v1"], counts), 0.9)
        self.assertIsNone(sp.billed_reuse(sp.PROFILES["openai_responses_v1"],
                                          self.counts(input_tokens=10, cache_read_tokens=90)))

    def test_no_figure_unless_observed_known_and_whole(self):
        p = sp.PROFILES["vllm_apc_v1"]
        cases = [{}, {"input_tokens": u.unknown(), "cache_read_tokens": u.unknown()},
                 {"input_tokens": u.measure(10, "known", "modelled"),
                  "cache_read_tokens": u.measure(5, "known", "observed")},
                 {"input_tokens": u.measure(10, "known", "observed"),
                  "cache_read_tokens": u.measure(0, "lower_bound", "observed")},
                 {"input_tokens": {"value": True, "quality": "known", "provenance": "observed"},
                  "cache_read_tokens": u.measure(0, "known", "observed")},
                 {"input_tokens": u.measure(10.5, "known", "observed"),
                  "cache_read_tokens": u.measure(5, "known", "observed")},
                 self.counts(input_tokens=0, cache_read_tokens=0)]
        for counts in cases:
            with self.subTest(counts=counts):
                self.assertIsNone(sp.billed_reuse(p, counts))


class AffinityKeyTests(unittest.TestCase):
    def test_parts_are_framed_and_keyed(self):
        prompt = session(1)[0]
        key = b"k" * 32
        one = sp.affinity_key(key, "a|b", "c", prompt)
        self.assertNotEqual(one, sp.affinity_key(key, "a", "b|c", prompt))
        self.assertNotEqual(one, sp.affinity_key(b"j" * 32, "a|b", "c", prompt))
        self.assertEqual(one, sp.affinity_key(key, "a|b", "c", sp.Prompt(prompt.tiers[:3] + (b"{}\n",), prompt.epoch)))
        self.assertRegex(one, r"\A[0-9a-f]{32}\Z")
        with self.assertRaises(ValueError):
            sp.affinity_key(b"short", "a", "b", prompt)

    def test_breakpoints_fit_each_profile(self):
        prompt = session(2)[1]
        for profile in sp.PROFILES.values():
            with self.subTest(profile=profile.profile_id):
                marks = sp.breakpoints(profile, prompt)
                self.assertLessEqual(len(marks), profile.max_breakpoints)
                self.assertEqual(list(marks), sorted(set(marks)))
                self.assertTrue(all(0 < mark <= len(prompt.stable) for mark in marks))


class CommonPrefixTests(unittest.TestCase):
    def test_chunked_compare_agrees_with_byte_compare(self):
        rnd = random.Random(3)
        for size in (0, 1, ps.CHUNK - 1, ps.CHUNK, ps.CHUNK + 1, 3 * ps.CHUNK + 5):
            for cut in {0, size // 2, max(size - 1, 0), size}:
                a = bytes(rnd.randrange(256) for _ in range(size))
                b = a[:cut] + bytes((x + 1) % 256 for x in a[cut:cut + 1]) + a[cut + 1:]
                naive = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
                self.assertEqual(ps.common_prefix(a, b), naive)
                self.assertEqual(ps.common_prefix(a, a[:cut]), cut)


class ThreadTests(unittest.TestCase):
    def test_sixteen_threads_share_one_simulator_and_lose_nothing(self):
        prompt = session(1)[0]
        sim = ps.PrefixCacheSimulator(sp.PROFILES["vllm_apc_v1"])
        errors: list = []

        def work():
            try:
                for _ in range(50):
                    sim.observe(prompt)
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)

        threads = [threading.Thread(target=work) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual((sim.turns, sim.stable_hits, sim.unexpected_prefix_breaks), (800, 799, 0))
        self.assertEqual(sim.prompt_bytes, 799 * len(prompt.data))

    def test_threads_compiling_at_once_give_the_same_bytes(self):
        want = [p.data for p in session(8)]
        got: list = []
        threads = [threading.Thread(target=lambda: got.append([p.data for p in session(8)])) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(got, [want] * 16)


class ImportTests(unittest.TestCase):
    def test_the_modules_import_the_standard_library_and_core_packages_only(self):
        listed = tomllib.loads((ROOT / "core" / "CORE-PACKAGES.toml").read_text("utf-8"))
        core = {row["name"] for row in listed["package"] if row["section"] == "core"}
        for name in ("serving_profile.py", "prefix_sim.py"):
            tree = ast.parse((ROUTES / name).read_text("utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    modules = [node.module or ""]
                else:
                    continue
                for module in modules:
                    with self.subTest(file=name, module=module):
                        parts = module.split(".")
                        if parts[0] == "recursion_core":
                            self.assertIn(parts[1], core)
                        else:
                            self.assertIn(parts[0], sys.stdlib_module_names)


if __name__ == "__main__":
    unittest.main()
