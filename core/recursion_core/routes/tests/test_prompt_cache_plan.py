"""Prompt cache plans: the head is split from the tail by kind, equal heads give equal bytes and digests, the marks
keep to the budget and the minimum, no header claims another client, and the ledger counts reuse honestly."""

from __future__ import annotations

import ast
import hashlib
import os
import random
import sys
import threading
import unittest
from pathlib import Path

from recursion_core.routes import prompt_cache_plan as pcp
from recursion_core.routes import serving_profile as sp

HERE = Path(os.path.realpath(__file__))
MODULE = HERE.parents[1] / "prompt_cache_plan.py"

# Profiles of this file's own, so a change to the shared table (serving_profile.PROFILES) changes no test here.
FOUR_MARKS = sp.Profile("test_four_marks_v1", "byok_api", 4, 256, 300, False)
ONE_MARK = sp.Profile("test_one_mark_v1", "byok_api", 1, 512, 600, True)
SELF_MATCHING = sp.Profile("test_self_matching_v1", "vllm_apc", 0, 64, 1800, True)

SYSTEM = "You work inside one workspace. Read before you write, and say what you changed. " * 60
TOOLS = [("tool", {"name": f"tool_{i:02d}", "description": "Reads or writes one file of the workspace.",
                   "input_schema": {"type": "object", "required": ["path", "limit"],
                                    "properties": {"path": {"type": "string"},
                                                   "limit": {"type": "integer", "minimum": 0}}}})
         for i in range(12)]
HEAD = [("system", SYSTEM), *TOOLS, ("policy", "R1 never write outside the workspace."),
        ("policy", "R2 run the tests before a commit."), ("fact", ("repo", "recursion")), ("fact", ("lang", "py"))]

# A request whose bytes and digests are pinned: the same on every Python the core runs on.
GOLDEN = [("turn", {"text": "list the files"}), ("clock", "2026-12-12T08:30:00.250+01:00"),
          ("tool", {"name": "write", "description": "Writes one file.",
                    "input_schema": {"type": "object", "required": ["text", "path"],
                                     "properties": {"path": {"type": "string"}, "text": {"type": "string"},
                                                    "mode": {"enum": ["w", "a"]}}}}),
          ("system", "You work inside one workspace. \u00e9\u4e2d"),
          ("tool", {"name": "read", "input_schema": {"type": "object", "required": ["path"],
                                                     "properties": {"path": {"type": "string"}}}}),
          ("fact", ("repo", "recursion")), ("policy", "R1 never write outside the workspace."),
          ("counter", ("turn_index", 7)), ("history", {"role": "user", "text": "hello"}),
          ("workspace_state", {"dirty": True}), ("history", {"role": "assistant", "text": "hi"})]
GOLDEN_SHA256 = "d8187551d02186649d64f366d6b931823af57276d3fddef49ac3caf7d5035134"
GOLDEN_ANCHORS = (
    ("static", 370, "9f2ba540fe5001f4ddedc353d723f6f0f3026dd0445956df13af1656a668cda1"),
    ("pinned", 451, "2059ed403cdc24189e18836b5cbefc0b9815000b37077a24272ca17eed22a872"),
    ("history", 515, "c15144301badedf70019d83965fa1732188548017c1e7d1cdd5ec3c8ecbcc46f"),
)


def turn_blocks(turn: int, history: list, *, head=HEAD) -> list:
    return [*head, *history, ("clock", f"2026-12-12T08:{turn % 60:02d}:{turn % 47:02d}Z"),
            ("counter", ("turn_index", turn)), ("workspace_state", {"git_status": f"{turn} changed"}),
            ("turn", f"step {turn}")]


def conversation(profile: sp.Profile, turns: int, *, settings=pcp.DEFAULT_SETTINGS, head=HEAD) -> list:
    history, plans = [], []
    for turn in range(turns):
        plans.append(pcp.plan_request(profile, turn_blocks(turn, history, head=head), settings=settings))
        history.append(("history", {"role": "user", "text": f"step {turn} " * 30}))
        history.append(("history", {"role": "assistant", "text": f"done {turn} " * 30}))
    return plans


class EvilStr(str):
    pass


class SettingsTests(unittest.TestCase):
    def test_the_defaults_are_in_range(self):
        self.assertIs(pcp.check_settings(pcp.DEFAULT_SETTINGS), pcp.DEFAULT_SETTINGS)

    def test_every_limit_out_of_range_is_refused(self):
        for name, low, high in pcp._RANGES:
            for bad in (low - 1, high + 1, True, float(low), str(low)):
                with self.subTest(name=name, value=bad), self.assertRaises(ValueError):
                    pcp.check_settings(pcp.DEFAULT_SETTINGS._replace(**{name: bad}))
        for bad in (-1, 9, True, "2"):
            with self.subTest(max_breakpoints=bad), self.assertRaises(ValueError):
                pcp.check_settings(pcp.PlanSettings(max_breakpoints=bad))

    def test_no_setting_allows_an_identity_header_or_a_vendor_client_name(self):
        for name in ("x-app", "cookie", "x-stainless-os", "anthropic-client-id"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                pcp.check_settings(pcp.PlanSettings(allowed_headers=pcp.DEFAULT_ALLOWED_HEADERS | {name}))
        for name in ("claude-code", "my-cursor", "Recursion", "r"):
            with self.subTest(client_name=name), self.assertRaises(ValueError):
                pcp.check_settings(pcp.PlanSettings(client_name=name))
        with self.assertRaises(ValueError):
            pcp.check_settings(pcp.PlanSettings(allowed_headers={"accept"}))
        with self.assertRaises(ValueError):
            pcp.check_settings(pcp.PlanSettings(sort_required=1))
        with self.assertRaises(ValueError):
            pcp.check_settings(tuple(pcp.DEFAULT_SETTINGS))


class TimestampTests(unittest.TestCase):
    def test_strict_rfc3339_date_times_pass(self):
        for good in ("2026-12-12T08:00:00Z", "2024-02-29T23:59:59.123456789+05:30", "2026-01-01T00:00:00-23:59",
                     "0001-01-01T00:00:00Z"):
            with self.subTest(good):
                self.assertTrue(pcp.valid_timestamp(good))

    def test_hour_24_is_refused(self):
        self.assertFalse(pcp.valid_timestamp("2026-12-12T24:00:00Z"))

    def test_a_trailing_line_feed_is_refused(self):
        self.assertFalse(pcp.valid_timestamp("2026-12-12T08:00:00Z\n"))

    def test_other_bad_stamps_are_refused(self):
        for bad in ("2026-12-31T23:59:60Z", "\uff12\uff10\uff12\uff16-12-12T08:00:00Z", "2026-12-12T08:00:00\uff3a",
                    "2026-02-29T00:00:00Z", "0000-01-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-12-12t08:00:00Z",
                    "2026-12-12T08:00:00z", "2026-12-12T08:00:00", "2026-12-12 08:00:00Z", "2026-12-12T08:00:00+24:00",
                    "2026-12-12T08:00:00.1234567890Z", "2026-12-12T08:00Z", " 2026-12-12T08:00:00Z", ""):
            with self.subTest(bad):
                self.assertFalse(pcp.valid_timestamp(bad))
        for bad in (b"2026-12-12T08:00:00Z", EvilStr("2026-12-12T08:00:00Z"), None, 20261212):
            with self.subTest(type(bad).__name__):
                self.assertFalse(pcp.valid_timestamp(bad))

    def test_a_bad_clock_block_is_refused(self):
        for bad in ("2026-12-12T24:00:00Z", "2026-12-12T08:00:00Z\n", EvilStr("2026-12-12T08:00:00Z")):
            with self.subTest(bad), self.assertRaises(ValueError):
                pcp.partition([("system", "s"), ("clock", bad)])


class PartitionTests(unittest.TestCase):
    def test_block_order_changes_no_byte(self):
        blocks = turn_blocks(3, [("history", {"role": "user", "text": "a"})])
        expected = pcp.partition(blocks).data
        rng = random.Random(238)
        ordered = [block for block in blocks if block[0] in ("policy", "history")]
        for _ in range(20):
            shuffled = blocks[:]
            rng.shuffle(shuffled)
            # Rules and history keep the order given: put them back in it, in the shuffled places.
            kept = iter(ordered)
            shuffled = [next(kept) if block[0] in ("policy", "history") else block for block in shuffled]
            self.assertNotEqual(shuffled, blocks)
            self.assertEqual(pcp.partition(shuffled).data, expected)

    def test_history_and_rules_keep_the_order_given(self):
        a = pcp.partition([("system", "s"), ("policy", "one"), ("policy", "two"),
                           ("history", {"t": "1"}), ("history", {"t": "2"})])
        b = pcp.partition([("system", "s"), ("policy", "two"), ("policy", "one"),
                           ("history", {"t": "2"}), ("history", {"t": "1"})])
        self.assertNotEqual(a.tiers[1], b.tiers[1])
        self.assertNotEqual(a.tiers[2], b.tiers[2])
        self.assertEqual(a.tiers[1], b'{"facts":{},"rules":["one","two"]}\n')

    def test_the_tail_holds_every_per_turn_block_and_nothing_else(self):
        one = pcp.partition(turn_blocks(1, []))
        two = pcp.partition(turn_blocks(2, []))
        self.assertEqual(one.stable, two.stable)
        self.assertNotEqual(one.tiers[3], two.tiers[3])
        for text in (b"now_utc", b"turn_index", b"git_status", b"step 1"):
            with self.subTest(text):
                self.assertIn(text, one.tiers[3])
                self.assertNotIn(text, one.stable)

    def test_a_clock_given_first_still_lands_in_the_tail(self):
        prompt = pcp.partition([("clock", "2026-12-12T08:00:00Z"), ("system", "s")])
        self.assertEqual(prompt.tiers[3], b'{"now_utc":"2026-12-12T08:00:00Z"}\n')
        self.assertNotIn(b"2026", prompt.stable)

    def test_required_lists_are_put_in_order(self):
        prompt = pcp.partition([("system", "s"), ("tool", {"name": "t", "input_schema": {
            "required": ["zeta", "alpha"], "properties": {"zeta": {"type": "object", "required": ["b", "a"]}}}})])
        self.assertIn(b'"required":["alpha","zeta"]', prompt.tiers[0])
        self.assertIn(b'"required":["a","b"]', prompt.tiers[0])

    def test_data_lists_keep_the_order_given(self):
        tool = {"name": "t", "input_schema": {"properties": {"mode": {"enum": ["w", "a"], "default": ["z", "y"]}},
                                              "required": ["mode"]}}
        tier0 = pcp.partition([("system", "s"), ("tool", tool)]).tiers[0]
        self.assertIn(b'"enum":["w","a"]', tier0)
        self.assertIn(b'"default":["z","y"]', tier0)
        kept = pcp.partition([("system", "s"), ("tool", {"name": "t", "required": ["b", "a"]})],
                             settings=pcp.PlanSettings(sort_required=False))
        self.assertIn(b'"required":["b","a"]', kept.tiers[0])
        with self.assertRaises(ValueError):
            pcp.partition([("system", "s"), ("tool", {"name": "t", "required": ["a", "a"]})])

    def test_a_property_named_like_a_data_keyword_still_has_its_required_list_put_in_order(self):
        def tool(first, second):
            nested = {"type": "object", "required": [first, second], "default": ["z", "y"]}
            return {"name": "t", "input_schema": {"type": "object", "required": ["enum", "default"],
                                                  "properties": {name: nested for name in sorted(pcp._DATA_KEYS)},
                                                  "$defs": {"const": nested}}}

        given = pcp.partition([("system", "s"), ("tool", tool("b", "a"))]).tiers[0]
        self.assertEqual(given, pcp.partition([("system", "s"), ("tool", tool("a", "b"))]).tiers[0])
        self.assertNotIn(b'"required":["b","a"]', given)
        self.assertIn(b'"required":["default","enum"]', given)
        self.assertIn(b'"default":["z","y"]', given)

    def test_a_clock_in_the_head_is_refused(self):
        stamp = "Today is 2026-12-12 08:00 UTC."
        for blocks in ([("system", stamp)], [("system", "s"), ("policy", stamp)],
                       [("system", "s"), ("fact", ("now", stamp))],
                       [("system", "s"), ("tool", {"name": "t", "description": "as of 2026-12-12T08:00:00Z"})]):
            with self.subTest(blocks[-1][0]), self.assertRaises(pcp.HeadJitter):
                pcp.partition(blocks)
        allowed = pcp.partition([("system", stamp)], settings=pcp.PlanSettings(refuse_head_clock=False))
        self.assertIn(b"08:00", allowed.stable)
        self.assertIn(b"2026-12-12", pcp.partition([("system", "Released 2026-12-12.")]).stable)

    def test_a_compact_clock_in_the_head_is_refused(self):
        for text in ("as of 20261212T080000Z", "stamp 20261212t0800"):
            with self.subTest(text), self.assertRaises(pcp.HeadJitter):
                pcp.partition([("system", text)])
        self.assertIn(b"12345678", pcp.partition([("system", "build 12345678, task T1234")]).stable)

    def test_a_per_turn_key_in_the_head_is_refused_by_the_serving_profile_guard(self):
        with self.assertRaises(ValueError):
            pcp.partition([("system", "s"), ("fact", ("now_utc", "x"))])
        with self.assertRaises(ValueError):
            pcp.partition([("system", "s"), ("history", {"reminder": "x"})])

    def test_malformed_requests_are_refused(self):
        cases = {
            "two systems": [("system", "a"), ("system", "b")],
            "no system": [("policy", "p")],
            "unknown kind": [("system", "s"), ("banner", "x")],
            "bool counter": [("system", "s"), ("counter", ("n", True))],
            "float counter": [("system", "s"), ("counter", ("n", 1.0))],
            "two counters": [("system", "s"), ("counter", ("n", 1)), ("counter", ("n", 2))],
            "two facts": [("system", "s"), ("fact", ("k", 1)), ("fact", ("k", 2))],
            "two clocks": [("system", "s"), ("clock", "2026-12-12T08:00:00Z"), ("clock", "2026-12-12T08:00:01Z")],
            "two turns": [("system", "s"), ("turn", "a"), ("turn", "b")],
            "bad tool": [("system", "s"), ("tool", ["t"])],
            "nameless tool": [("system", "s"), ("tool", {"description": "x"})],
            "two tools of one name": [("system", "s"), ("tool", {"name": "t"}), ("tool", {"name": "t"})],
            "a list block": [["system", "s"]],
            "bad policy": [("system", "s"), ("policy", 3)],
            "bad history": [("system", "s"), ("history", "text")],
            "bad state": [("system", "s"), ("workspace_state", "dirty")],
        }
        for name, blocks in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                pcp.partition(blocks)

    def test_a_bool_counter_is_refused(self):
        with self.assertRaises(ValueError):
            pcp.partition([("system", "s"), ("counter", ("n", False))])

    def test_text_that_is_not_a_plain_str_is_refused(self):
        evil = EvilStr("x")
        cases = {
            "turn text": ("turn", evil),
            "turn value": ("turn", {"text": evil}),
            "turn key": ("turn", {evil: "x"}),
            "fact value": ("fact", ("k", evil)),
            "fact list": ("fact", ("k", ["a", evil])),
            "history value": ("history", {"text": evil}),
            "tool key": ("tool", {"name": "t", evil: 1}),
            "tool name": ("tool", {"name": evil}),
            "state value": ("workspace_state", {"dirty": evil}),
        }
        for name, block in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                pcp.partition([("system", "s"), block])
        self.assertIn(b'"turn":"x"', pcp.partition([("system", "s"), ("turn", "x")]).tiers[3])

    def test_the_block_and_byte_limits_hold(self):
        blocks = [("system", "s")] + [("policy", f"r{i}") for i in range(10)]
        with self.assertRaises(ValueError):
            pcp.partition(blocks, settings=pcp.PlanSettings(max_blocks=10))
        pcp.partition(blocks, settings=pcp.PlanSettings(max_blocks=11))
        with self.assertRaises(ValueError):
            pcp.partition([("system", "s" * 200)], settings=pcp.PlanSettings(max_request_bytes=100))


class AnchorTests(unittest.TestCase):
    def test_the_golden_request_has_its_pinned_bytes_and_digests(self):
        prompt = pcp.partition(GOLDEN)
        self.assertEqual(hashlib.sha256(prompt.data).hexdigest(), GOLDEN_SHA256)
        self.assertEqual(tuple(tuple(anchor) for anchor in pcp.cache_anchors(prompt)), GOLDEN_ANCHORS)

    def test_an_anchor_is_the_digest_of_the_bytes_before_it(self):
        prompt = pcp.partition(GOLDEN)
        for anchor in pcp.cache_anchors(prompt):
            with self.subTest(anchor.name):
                expected = hashlib.sha256(b"recursion.cache_anchor.v1\x00" + prompt.data[:anchor.end]).hexdigest()
                self.assertEqual(anchor.sha256, expected)

    def test_the_tail_moves_no_anchor_and_each_tier_moves_its_own(self):
        base = pcp.cache_anchors(pcp.partition(turn_blocks(1, [])))
        self.assertEqual(base, pcp.cache_anchors(pcp.partition(turn_blocks(2, []))))
        fact = pcp.cache_anchors(pcp.partition([*turn_blocks(1, []), ("fact", ("extra", 1))]))
        self.assertEqual(fact[0], base[0])
        self.assertNotEqual(fact[1], base[1])
        tool = pcp.cache_anchors(pcp.partition([*turn_blocks(1, []), ("tool", {"name": "zz"})]))
        self.assertNotEqual(tool[0], base[0])
        talk = pcp.cache_anchors(pcp.partition(turn_blocks(1, [("history", {"t": "x"})])))
        self.assertEqual(talk[:2], base[:2])
        self.assertGreater(talk[2].end, base[2].end)

    def test_record_boundaries_end_each_tier_and_each_history_record(self):
        prompt = pcp.partition(GOLDEN)
        self.assertEqual(pcp.boundaries(prompt), (370, 451, 482, 515))
        with self.assertRaises(ValueError):
            pcp.cache_anchors(tuple(prompt))


class PlanTests(unittest.TestCase):
    def test_the_profile_budget_is_used_and_a_setting_only_lowers_it(self):
        blocks = turn_blocks(1, [("history", {"t": "x"})])
        full = pcp.plan_request(FOUR_MARKS, blocks)
        stable = len(full.prompt.stable)
        self.assertEqual(full.marks, tuple(sorted({a.end for a in full.anchors})))
        one = pcp.plan_request(FOUR_MARKS, blocks, settings=pcp.PlanSettings(max_breakpoints=1))
        self.assertEqual(one.marks, (stable,))
        self.assertEqual(pcp.plan_request(SELF_MATCHING, blocks).marks, ())

    def test_a_setting_never_raises_the_budget(self):
        blocks = turn_blocks(1, [("history", {"t": "x"})])
        raised = pcp.plan_request(ONE_MARK, blocks, settings=pcp.PlanSettings(max_breakpoints=4))
        self.assertEqual(len(raised.marks), 1)
        budget = pcp.breakpoint_budget(ONE_MARK, pcp.PlanSettings(max_breakpoints=4))
        self.assertEqual(budget, 1)

    def test_no_mark_before_the_minimum_token_count(self):
        small = [("system", "short"), ("history", {"t": "x"})]
        self.assertEqual(pcp.plan_request(FOUR_MARKS, small).marks, ())
        plan = pcp.plan_request(FOUR_MARKS, turn_blocks(1, [("history", {"t": "x"})]))
        static, pinned = plan.anchors[0].end, plan.anchors[1].end
        settings = pcp.PlanSettings(min_anchor_tokens=pcp.estimated_tokens(static) + 1)
        self.assertGreater(pcp.estimated_tokens(pinned), pcp.estimated_tokens(static))
        marks = pcp.plan_request(FOUR_MARKS, turn_blocks(1, [("history", {"t": "x"})]),
                                 settings=settings).marks
        self.assertNotIn(static, marks)
        self.assertIn(pinned, marks)

    def test_the_plan_reports_its_head_digest_and_estimate(self):
        plan = pcp.plan_request(FOUR_MARKS, GOLDEN,
                                settings=pcp.PlanSettings(min_anchor_tokens=0))
        self.assertEqual(plan.head_sha256, GOLDEN_ANCHORS[-1][2])
        self.assertEqual(plan.request_bytes, 653)
        self.assertEqual(plan.request_tokens, 164)
        self.assertEqual(plan.marks, (370, 451, 515))
        with self.assertRaises(ValueError):
            pcp.plan_request("no_such_profile", GOLDEN)
        for profile_id in sp.PROFILES:
            self.assertEqual(pcp.plan_request(profile_id, GOLDEN).profile_id, profile_id)

    def test_headers_are_checked_before_the_blocks(self):
        with self.assertRaises(pcp.HeaderRefused) as caught:
            pcp.plan_request(FOUR_MARKS, [("banner", "x")], headers={"x-app": "cli"})
        self.assertEqual(caught.exception.code, pcp.SPOOFED_CLIENT_HEADER_REFUSED)


class HeaderTests(unittest.TestCase):
    def refused(self, headers, settings=pcp.DEFAULT_SETTINGS):
        with self.assertRaises(pcp.HeaderRefused) as caught:
            pcp.check_headers(headers, settings)
        return caught.exception.code

    def test_own_headers_pass_in_order_and_in_lower_case(self):
        got = pcp.check_headers({"X-Api-Key": "k-123", "User-Agent": "recursion-core/3.1", "Accept": "*/*"})
        self.assertEqual(got, (("accept", "*/*"), ("user-agent", "recursion-core/3.1"), ("x-api-key", "k-123")))
        self.assertEqual(pcp.check_headers([("user-agent", "recursion-core")]), (("user-agent", "recursion-core"),))

    def test_identity_headers_are_refused_as_spoofed(self):
        for name in ("x-app", "Originator", "cookie", "x-stainless-os", "anthropic-client-version", "x-client-name",
                     "chatgpt-account-id"):
            with self.subTest(name):
                self.assertEqual(self.refused({name: "cli"}), pcp.SPOOFED_CLIENT_HEADER_REFUSED)

    def test_an_identity_header_written_with_an_underscore_is_refused_as_spoofed(self):
        for name in ("session_id", "Session_Id", "x_app", "X_Stainless_OS", "chatgpt_account_id"):
            with self.subTest(name):
                self.assertEqual(self.refused({name: "1"}), pcp.SPOOFED_CLIENT_HEADER_REFUSED)
        self.assertEqual(self.refused({"x_trace": "1"}), pcp.HEADER_VALUE_REFUSED)
        for name in sorted(pcp.IDENTITY_HEADERS):
            with self.subTest(name):
                self.assertTrue(pcp._HEADER_NAME.fullmatch(name) and name == name.lower())

    def test_another_clients_user_agent_is_refused_as_spoofed(self):
        for agent in ("claude-cli/2.0.1 (external, cli)", "Mozilla/5.0", "recursion-corex", "recursion-core-2",
                      "codex_cli_rs/0.50"):
            with self.subTest(agent):
                self.assertEqual(self.refused({"user-agent": agent}), pcp.SPOOFED_CLIENT_HEADER_REFUSED)

    def test_a_user_agent_is_the_client_name_and_one_version_token_only(self):
        for agent in ("recursion-core/", "recursion-core/1.0 OpenAI-Codex/0.1", "recursion-core/1.0 Mozilla/5.0",
                      "recursion-core/1.0 (external, cli)", "recursion-core/1.0/2", "recursion-core//1",
                      "recursion-core/1.0;x", "recursion-core "):
            with self.subTest(agent):
                self.assertEqual(self.refused({"user-agent": agent}), pcp.SPOOFED_CLIENT_HEADER_REFUSED)
        for agent in ("recursion-core", "recursion-core/3.1", "recursion-core/0.1.0-rc_1"):
            with self.subTest(agent):
                self.assertEqual(pcp.check_headers({"user-agent": agent}), (("user-agent", agent),))
                self.assertTrue(pcp.own_user_agent(agent))
        named = pcp.PlanSettings(client_name="my.core")
        self.assertTrue(pcp.own_user_agent("my.core/2", named))
        self.assertFalse(pcp.own_user_agent("myxcore/2", named))
        self.assertFalse(pcp.own_user_agent(EvilStr("recursion-core")))
        self.assertFalse(pcp.own_user_agent(b"recursion-core"))

    def test_a_subscription_sign_in_is_refused_as_spoofed(self):
        for name, value in (("authorization", "Bearer sk-ant-oat01-abcdef"), ("anthropic-beta", "oauth-2025-04-20"),
                            ("x-api-key", "sk-ant-oat01-abcdef")):
            with self.subTest(name):
                self.assertEqual(self.refused({name: value}), pcp.SPOOFED_CLIENT_HEADER_REFUSED)

    def test_a_vendor_client_mark_in_a_value_is_refused_as_spoofed(self):
        for name, value in (("x-request-id", "codex_cli_rs-1"), ("anthropic-beta", "claude-code-20250219"),
                            ("accept", "application/json; client=cursor")):
            with self.subTest(name):
                self.assertEqual(self.refused({name: value}), pcp.SPOOFED_CLIENT_HEADER_REFUSED)
        self.assertEqual(pcp.check_headers({"x-api-key": "key-with-cursor-in-it"}),
                         (("x-api-key", "key-with-cursor-in-it"),))

    def test_a_header_not_allowed_is_refused_and_a_setting_may_allow_it(self):
        self.assertEqual(self.refused({"x-trace": "1"}), pcp.HEADER_NOT_ALLOWED)
        settings = pcp.PlanSettings(allowed_headers=pcp.DEFAULT_ALLOWED_HEADERS | {"x-trace"})
        self.assertEqual(pcp.check_headers({"x-trace": "1"}, settings), (("x-trace", "1"),))

    def test_bad_names_and_values_are_refused(self):
        for headers in ({"accept": "a\r\nx-app: cli"}, {"accept": "a\n"}, {"accept": "caf\u00e9"},
                        {"accept": "a" * 8193}, {"acc ept": "a"}, {"accept:": "a"}, {"accept": 1},
                        [("Accept", "a"), ("accept", "b")], {EvilStr("accept\n"): "a"}):
            with self.subTest(repr(headers)[:40]):
                self.assertEqual(self.refused(headers), pcp.HEADER_VALUE_REFUSED)
        self.assertEqual(pcp.check_headers({"accept": "a" * 8192})[0][1], "a" * 8192)
        with self.assertRaises(ValueError):
            pcp.check_headers({f"x-api-key{i}": "1" for i in range(65)})
        with self.assertRaises(ValueError):
            pcp.check_headers([["accept", "a"]])

    def test_a_refusal_never_shows_the_value(self):
        secret = "sk-ant-oat01-QUIET"
        with self.assertRaises(pcp.HeaderRefused) as caught:
            pcp.check_headers({"authorization": "Bearer " + secret})
        self.assertNotIn("QUIET", str(caught.exception))
        self.assertEqual(caught.exception.name, "authorization")


class LedgerTests(unittest.TestCase):
    def test_a_long_conversation_reuses_its_head(self):
        ledger = pcp.CacheLedger(FOUR_MARKS)
        for plan in conversation(FOUR_MARKS, 60):
            ledger.observe(plan)
        report = ledger.report()
        self.assertEqual(report["turns"], 60)
        self.assertEqual(report["hits"], 59)
        self.assertGreaterEqual(report["reuse_bps"], 9000)
        self.assertGreaterEqual(report["prefill_saving_bps"], 9000)
        self.assertLess(report["prefill_tokens_estimated"], report["request_tokens_estimated"] // 10)
        self.assertIsNone(report["billed_reuse"])
        self.assertEqual(report["schema"], "prompt_cache_plan.v1")

    def test_a_clock_in_the_head_reuses_nothing(self):
        loose = pcp.PlanSettings(refuse_head_clock=False)
        ledger = pcp.CacheLedger(FOUR_MARKS, loose)
        history: list = []
        for turn in range(20):
            head = [("system", f"Now 2026-12-12T08:{turn:02d}:00Z. " + SYSTEM), *HEAD[1:]]
            ledger.observe(pcp.plan_request(FOUR_MARKS, turn_blocks(turn, history, head=head),
                                            settings=loose))
            history.append(("history", {"role": "user", "text": f"step {turn}"}))
        self.assertEqual((ledger.report()["hits"], ledger.report()["reused_bytes"]), (0, 0))

    def test_a_changed_head_is_a_miss(self):
        ledger = pcp.CacheLedger(FOUR_MARKS)
        ledger.observe(pcp.plan_request(FOUR_MARKS, turn_blocks(1, [])))
        other = [("system", SYSTEM + "One more line."), *HEAD[1:]]
        self.assertEqual(ledger.observe(pcp.plan_request(FOUR_MARKS, turn_blocks(2, [], head=other))), 0)

    def test_a_mark_reads_the_record_boundaries_before_it(self):
        one = pcp.PlanSettings(max_breakpoints=1)
        none = pcp.PlanSettings(max_breakpoints=1, lookback_blocks=0)
        plans = conversation(FOUR_MARKS, 2, settings=one)
        looking = pcp.CacheLedger(FOUR_MARKS, one)
        blind = pcp.CacheLedger(FOUR_MARKS, none)
        for plan in plans:
            looking.observe(plan)
            blind.observe(plan)
        self.assertEqual(looking.reused_bytes, len(plans[0].prompt.stable))
        self.assertEqual(blind.reused_bytes, 0)

    def test_the_ledger_keeps_at_most_its_record_limit(self):
        ledger = pcp.CacheLedger(FOUR_MARKS, pcp.PlanSettings(max_ledger_records=2))
        for plan in conversation(FOUR_MARKS, 6, settings=pcp.PlanSettings(max_ledger_records=2)):
            ledger.observe(plan)
        report = ledger.report()
        self.assertEqual(report["records"], 2)
        self.assertGreater(report["evictions"], 0)

    def test_a_self_matching_profile_is_served_in_whole_blocks(self):
        ledger = pcp.CacheLedger(SELF_MATCHING)
        plans = conversation(SELF_MATCHING, 8)
        served = [ledger.observe(plan) for plan in plans]
        self.assertEqual(served[0], 0)
        # Each turn's head starts with the last turn's head, so the last head is served, in whole blocks.
        heads = [len(plan.prompt.stable) for plan in plans]
        self.assertEqual(served[1:], [head - head % 64 for head in heads[:-1]])
        self.assertTrue(any(head % 64 for head in heads[:-1]))

    def test_a_ledger_counts_tokens_by_its_own_settings(self):
        coarse = pcp.PlanSettings(bytes_per_token=64, min_anchor_tokens=0)
        fine = pcp.PlanSettings(bytes_per_token=1, min_anchor_tokens=0)
        mixed = pcp.CacheLedger(FOUR_MARKS, pcp.PlanSettings(bytes_per_token=1))
        same = pcp.CacheLedger(FOUR_MARKS, pcp.PlanSettings(bytes_per_token=1))
        for plan in conversation(FOUR_MARKS, 6, settings=coarse):
            mixed.observe(plan)
        for plan in conversation(FOUR_MARKS, 6, settings=fine):
            same.observe(plan)
        report = mixed.report()
        self.assertEqual(report, same.report())
        self.assertGreater(report["hits"], 0)
        self.assertGreaterEqual(report["prefill_tokens_estimated"], 0)
        self.assertLessEqual(report["prefill_saving_bps"], 10000)
        self.assertEqual(report["request_tokens_estimated"], report["request_bytes"])

    def test_a_plan_edited_after_planning_counts_its_own_bytes_or_is_refused(self):
        plans = conversation(FOUR_MARKS, 3)
        honest = pcp.CacheLedger(FOUR_MARKS)
        edited = pcp.CacheLedger(FOUR_MARKS)
        for plan in plans:
            honest.observe(plan)
            edited.observe(plan._replace(request_bytes=1, request_tokens=1))
        self.assertEqual(edited.report(), honest.report())
        last = plans[-1]
        for marks in ((len(last.prompt.stable) + 1,), (0,), (True,), (10 ** 9,)):
            with self.subTest(marks=marks), self.assertRaises(ValueError):
                edited.observe(last._replace(marks=marks))
        with self.assertRaises(ValueError):
            edited.observe(last._replace(prompt=tuple(last.prompt)))
        self.assertEqual(edited.report(), honest.report())

    def test_a_plan_for_another_profile_is_refused(self):
        ledger = pcp.CacheLedger(FOUR_MARKS)
        with self.assertRaises(ValueError):
            ledger.observe(pcp.plan_request(SELF_MATCHING, turn_blocks(1, [])))
        with self.assertRaises(ValueError):
            ledger.observe(tuple(pcp.plan_request(FOUR_MARKS, turn_blocks(1, []))))


class ThreadTests(unittest.TestCase):
    def test_sixteen_threads_plan_the_same_bytes(self):
        expected = pcp.plan_request(FOUR_MARKS, GOLDEN)
        got, errors = [], []
        start = threading.Barrier(16)

        def work():
            try:
                start.wait()
                for _ in range(40):
                    got.append(pcp.plan_request(FOUR_MARKS, GOLDEN))
            except BaseException as error:  # noqa: BLE001 - reported below
                errors.append(error)

        threads = [threading.Thread(target=work) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(len(got), 640)
        self.assertTrue(all(plan == expected for plan in got))

    def test_sixteen_threads_share_one_ledger_and_lose_nothing(self):
        heads = [[("system", f"Workspace {i}. " + SYSTEM), *HEAD[1:]] for i in range(16)]
        plans = [conversation(FOUR_MARKS, 12, head=head) for head in heads]
        serial = pcp.CacheLedger(FOUR_MARKS)
        for conv in plans:
            for plan in conv:
                serial.observe(plan)
        shared = pcp.CacheLedger(FOUR_MARKS)
        start = threading.Barrier(16)
        errors = []

        def work(conv):
            try:
                start.wait()
                for plan in conv:
                    shared.observe(plan)
            except BaseException as error:  # noqa: BLE001 - reported below
                errors.append(error)

        threads = [threading.Thread(target=work, args=(conv,)) for conv in plans]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        self.assertEqual(shared.report(), serial.report())
        self.assertEqual(shared.report()["turns"], 192)


class ImportTests(unittest.TestCase):
    def test_the_module_imports_the_standard_library_and_routes_only(self):
        tree = ast.parse(MODULE.read_text(encoding="ascii"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                names.add(node.module)
        for name in names:
            with self.subTest(name):
                top = name.split(".")[0]
                self.assertTrue(top in sys.stdlib_module_names or name == "recursion_core.routes", name)
                self.assertNotIn(top, {"socket", "ssl", "http", "urllib", "asyncio", "subprocess", "logging"})

    def test_the_module_text_is_ascii_with_line_feeds(self):
        data = MODULE.read_bytes()
        self.assertTrue(data.isascii())
        self.assertNotIn(b"\r", data.replace(b"\r\n", b"\n"))  # a Windows checkout writes CRLF
        self.assertNotIn(b"\t", data)


if __name__ == "__main__":
    unittest.main()
