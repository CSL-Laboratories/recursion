"""Serving-profile cache models, strict routing keys, compaction hysteresis, L0 constraint ledger, and display sync."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
import threading
import tomllib
import unittest
from pathlib import Path

from recursion_core.routes import compaction_guard as cg
from recursion_core.routes import prefix_sim as ps
from recursion_core.routes import serving_profile as sp

HERE = Path(os.path.realpath(__file__))
ROOT = HERE.parents[4]
ROUTES = HERE.parents[1]
KEY_A = b"A" * 32
KEY_B = b"B" * 32
TOOLS = [
    {
        "name": f"tool_{i:02d}",
        "description": "Inspects or updates one workspace path deterministically. " * 4,
        "input_schema": {
            "type": "object",
            "required": ["path"],
            "properties": {"path": {"type": "string"}, "limit": {"type": "integer", "minimum": 0}},
        },
    }
    for i in range(10)
]
FACTS = {f"fact.{i:02d}": f"pinned workspace value {i} " * 5 for i in range(12)}
SYSTEM = "Work strictly inside the workspace. Keep static framing stable across turns. " * 24


def build_prompt(
    *,
    turns: int = 1,
    rules: tuple[str, ...] = ("R1 | never touch /prod",),
    tail_tag: str = "t0",
    epoch: tuple[int, int, int] = (0, 0, 0),
    system: str = SYSTEM,
) -> sp.Prompt:
    history = [
        {"role": "user", "content": f"turn {i}: read module and check invariants. " * 6}
        for i in range(turns)
    ]
    return sp.compile_prompt(
        system=system,
        tools=TOOLS,
        facts=FACTS,
        rules=rules,
        history=history,
        tail={"now_utc": f"2026-12-11T10:{turns % 60:02d}:00Z", "active_cwd": f"/work/{tail_tag}"},
        epoch=epoch,
    )


def proxy_prompt_tokens(prompt: sp.Prompt) -> int:
    return ps.proxy_token_count(ps.prompt_frames(prompt)) + ps.proxy_token_count((prompt.tiers[3],))


class ServingProfileCapabilityTests(unittest.TestCase):
    def test_profile_geometry_and_openai_implicit_breakpoints(self):
        openai = sp.PROFILES["openai_responses_v1"]
        anthropic = sp.PROFILES["anthropic_messages_v1"]
        gemini = sp.PROFILES["gemini_context_cache_v1"]
        vllm = sp.PROFILES["vllm_apc_v1"]
        sglang = sp.PROFILES["sglang_radix_v1"]

        self.assertEqual((openai.max_breakpoints, openai.min_tokens, openai.block_tokens), (0, 1024, 128))
        self.assertEqual((openai.holdback_tokens, openai.cache_mode), (0, "implicit_chunk"))
        self.assertEqual(sp.breakpoints(openai, build_prompt(turns=3)), ())

        self.assertEqual((anthropic.max_breakpoints, anthropic.min_tokens, anthropic.lookback_blocks), (4, 1024, 20))
        self.assertEqual((anthropic.cache_mode, anthropic.ttl_lifetime), ("explicit_lookback", "sliding"))

        self.assertEqual((gemini.min_tokens, gemini.cache_mode, gemini.ttl_lifetime),
                         (2048, "pinned_handle", "creation_anchored"))
        self.assertEqual((vllm.min_tokens, vllm.block_tokens, vllm.holdback_tokens, vllm.cache_mode),
                         (16, 16, 1, "apc_block"))
        self.assertEqual((sglang.min_tokens, sglang.block_tokens, sglang.holdback_tokens, sglang.cache_mode),
                         (1, 1, 1, "radix_tree"))

        legacy = sp.Profile("custom_v1", "byok_api", 0, 128, 300, True)
        self.assertEqual((legacy.min_tokens, legacy.block_tokens, legacy.holdback_tokens), (1, 1, 0))

    def test_eligible_breakpoints_filters_by_min_tokens_and_validates_counter(self):
        anthropic = sp.PROFILES["anthropic_messages_v1"]
        openai = sp.PROFILES["openai_responses_v1"]
        small_prompt = sp.compile_prompt(
            system="short",
            tools=[TOOLS[0]],
            facts={"k": "v"},
            rules=["rule"],
            history=[{"role": "user", "content": "x" * 5000}],
            tail={"now_utc": "2026-12-11T10:00:00Z"},
        )
        all_marks = sp.breakpoints(anthropic, small_prompt)
        self.assertEqual(len(all_marks), 3)
        kept = sp.eligible_breakpoints(anthropic, small_prompt, lambda raw: len(raw) // 4)
        self.assertEqual(kept, (len(small_prompt.stable),))
        self.assertEqual(sp.eligible_breakpoints(openai, small_prompt, lambda raw: len(raw) // 4), ())

        for bad_counter in (
            "not-callable",
            lambda _raw: -1,
            lambda _raw: True,
            lambda _raw: 1024.0,
            lambda _raw: float("nan"),
        ):
            with self.subTest(bad_counter=bad_counter), self.assertRaises(ValueError):
                sp.eligible_breakpoints(anthropic, small_prompt, bad_counter)

    def test_routing_key_32_byte_floor_and_strict_key_derivation(self):
        prompt = build_prompt(turns=1)
        self.assertEqual(sp.require_routing_key(KEY_A), KEY_A)
        for bad_key in (b"", b"k" * 16, b"k" * 31, bytearray(32), "k" * 32, None):
            with self.subTest(bad_key=bad_key):
                with self.assertRaises(ValueError):
                    sp.require_routing_key(bad_key)
                with self.assertRaises(ValueError):
                    sp.affinity_key(bad_key, "sess-1", "openai_responses_v1", prompt)
                with self.assertRaises(ValueError):
                    sp.derive_cache_key_strict(bad_key, "tenant-1", "sess-1", sp.PROFILES["openai_responses_v1"])

        strict_1 = sp.derive_cache_key_strict(KEY_A, "tenant-1", "sess_01.a", sp.PROFILES["openai_responses_v1"])
        strict_2 = sp.derive_cache_key_strict(KEY_A, "tenant-1", "sess_01.a", sp.PROFILES["openai_responses_v1"])
        self.assertEqual(strict_1, strict_2)
        self.assertRegex(strict_1, r"\A[0-9a-f]{64}\Z")
        self.assertNotEqual(strict_1, sp.derive_cache_key_strict(KEY_B, "tenant-1", "sess_01.a",
                                                                 sp.PROFILES["openai_responses_v1"]))
        self.assertNotEqual(strict_1, sp.derive_cache_key_strict(KEY_A, "tenant-2", "sess_01.a",
                                                                 sp.PROFILES["openai_responses_v1"]))
        self.assertNotEqual(strict_1, sp.derive_cache_key_strict(KEY_A, "tenant-1", "sess_01.a",
                                                                 sp.PROFILES["vllm_apc_v1"]))

        for bad_id in ("", "a b", "tenant\n", "tenant\x00x", "caf\u00e9", "a" * 129, 123):
            with self.subTest(bad_id=bad_id), self.assertRaises(ValueError):
                sp.derive_cache_key_strict(KEY_A, bad_id, "sess-1", sp.PROFILES["openai_responses_v1"])

    def test_validated_partner_profile_default_refused_and_exact_match(self):
        base = sp.PROFILES["anthropic_messages_v1"]
        good = sp.ProviderAttestation(base)
        self.assertEqual(
            sp.validated_partner_profile(opt_in=True, requested="anthropic_messages_v1", attestation=good),
            base,
        )
        bad_cases = [
            dict(opt_in=False, requested="anthropic_messages_v1", attestation=good),
            dict(opt_in=True, requested="unknown_profile", attestation=good),
            dict(opt_in=True, requested="anthropic_messages_v1", attestation=None),
            dict(opt_in=True, requested="anthropic_messages_v1",
                 attestation=sp.ProviderAttestation(base, telemetry="on")),
            dict(opt_in=True, requested="anthropic_messages_v1",
                 attestation=sp.ProviderAttestation(base, stable_prefix=False)),
            dict(opt_in=True, requested="anthropic_messages_v1",
                 attestation=sp.ProviderAttestation(base, tail_after_prefix=False)),
            dict(opt_in=True, requested="anthropic_messages_v1",
                 attestation=sp.ProviderAttestation(base, protocol="other-v1")),
            dict(opt_in=True, requested="anthropic_messages_v1",
                 attestation=sp.ProviderAttestation(sp.PROFILES["openai_responses_v1"])),
            dict(opt_in=True, requested="anthropic_messages_v1",
                 attestation=sp.ProviderAttestation(base._replace(input_counts_cache=0))),
        ]
        for kwargs in bad_cases:
            with self.subTest(kwargs=kwargs), self.assertRaises(PermissionError):
                sp.validated_partner_profile(**kwargs)

    def test_strict_rfc3339_rejects_hour_24_and_malformed_stamps(self):
        for valid in (
            "2026-12-11T10:20:30Z",
            "2026-12-11t23:59:59.125+02:30",
            "2016-12-31T23:59:60Z",
            "2016-12-31T18:59:60-05:00",
        ):
            with self.subTest(valid=valid):
                self.assertTrue(sp.is_strict_rfc3339(valid))
        for invalid in (
            "2026-01-01T24:00:00Z",
            "2026-03-01T24:00:00+00:00",
            "2026-02-29T12:00:00Z",
            "0000-01-01T00:00:00Z",
            "0001-01-01T00:00:60+05:00",
            "9999-12-31T23:59:60-05:00",
            "2026-06-30T23:59:60Z",
            "2026-12-11T10:20:30Z\n",
            "\uff12\uff10\uff12\uff16-01-01T00:00:00Z",
            12345,
        ):
            with self.subTest(invalid=invalid):
                self.assertFalse(sp.is_strict_rfc3339(invalid))


class CacheModelParityTests(unittest.TestCase):
    @staticmethod
    def _frames(count: int, *, body_len: int = 260) -> tuple[bytes, ...]:
        return tuple(f'{{"idx":{i},"pad":"{"a" * body_len}"}}\n'.encode("ascii") for i in range(count))

    def test_anthropic_explicit_20_block_lookback_and_sliding_renewal(self):
        profile = sp.PROFILES["anthropic_messages_v1"]
        model = ps.CacheModel(profile)
        base_frames = self._frames(24, body_len=240)
        # First write at frame 20 (>= 1024 proxy tokens) gives 0 hit on write turn.
        self.assertEqual(model.access(base_frames[:20], 0, breakpoints=(20,)), 0)
        # Frame 20 is 4 steps back from 24 (within 20-block lookback) -> hits at t=200 and renews TTL.
        hit_1 = model.access(base_frames[:24], 200, breakpoints=(24,))
        self.assertEqual(hit_1, ps.proxy_token_count(base_frames[:20]))
        # At t=450, original t=0 would have expired (ttl=300), but sliding renewal at t=200 keeps it warm.
        hit_2 = model.access(base_frames[:24], 450, breakpoints=(24,))
        self.assertEqual(hit_2, ps.proxy_token_count(base_frames[:24]))
        # 21 frames after frame 20 (index 41) falls outside the 20-block inclusive lookback from 41.
        extended = self._frames(42, body_len=240)
        model_lb = ps.CacheModel(profile)
        self.assertEqual(model_lb.access(extended[:20], 0, breakpoints=(20,)), 0)
        self.assertEqual(model_lb.access(extended[:41], 10, breakpoints=(41,)), 0)
        self.assertEqual(model_lb.access(extended[:39], 10, breakpoints=(39,)),
                         ps.proxy_token_count(extended[:20]))

    def test_openai_parent_scoped_128_token_chunk_model(self):
        profile = sp.PROFILES["openai_responses_v1"]
        model = ps.CacheModel(profile)
        frames = self._frames(20, body_len=260)  # > 1024 tokens
        self.assertEqual(model.access(frames, 0), 0)
        hit = model.access(frames, 100)
        self.assertGreaterEqual(hit, profile.min_tokens)
        self.assertEqual(hit % profile.block_tokens, 0)
        # Mutating frame 0 invalidates parent path: identical trailing chunks must not match in isolation.
        mutated = (b'{"idx":0,"pad":"' + b"b" * 260 + b'"}\n',) + frames[1:]
        self.assertEqual(model.access(mutated, 110), 0)
        # Expiry after ttl_s (600) resets hits to 0.
        self.assertEqual(model.access(frames, 701), 0)

    def test_gemini_creation_anchored_pinned_handle_never_renews_on_read(self):
        profile = sp.PROFILES["gemini_context_cache_v1"]
        model = ps.CacheModel(profile)
        pinned_a = self._frames(1, body_len=5000)
        pinned_b = self._frames(1, body_len=5000)
        t2_extra = (b'{"role":"user","text":"growing history frame"}\n',)
        frames = pinned_a + pinned_b + t2_extra  # pinned prefix > 2048 tokens
        # Creation turn at t=0 returns 0.
        self.assertEqual(model.access(frames, 0, breakpoints=(2,)), 0)
        # Read at t=2000 hits ONLY the pinned prefix (never T2) and does not renew creation time.
        expected = ps.proxy_token_count(frames[:2])
        self.assertEqual(model.access(frames + t2_extra, 2000, breakpoints=(2,)), expected)
        # At t=3600 (exact TTL boundary), still hits.
        self.assertEqual(model.access(frames, 3600, breakpoints=(2,)), expected)
        # At t=3601, handle expires even though read happened at t=3600.
        self.assertEqual(model.access(frames, 3601, breakpoints=(2,)), 0)

    def test_vllm_apc_parent_scoped_blocks_and_holdback(self):
        profile = sp.PROFILES["vllm_apc_v1"]
        model = ps.CacheModel(profile)
        # Exact 32 tokens (two 16-token blocks): 128 bytes across 1 frame.
        frame = (b"x" * 127) + b"\n"
        self.assertEqual(ps.proxy_token_count((frame,)), 32)
        self.assertEqual(model.access((frame,), 0, tail_tokens=0), 0)
        # Holdback=1 with tail_tokens=0 lowers ceiling to 31 -> floors to 16 tokens (1 block).
        self.assertEqual(model.access((frame,), 10, tail_tokens=0), 16)
        # With tail_tokens=1, ceiling is 32 -> full 32 tokens hit.
        self.assertEqual(model.access((frame,), 20, tail_tokens=1), 32)

    def test_sglang_radix_split_preserves_untouched_sibling_age(self):
        profile = sp.PROFILES["sglang_radix_v1"]
        model = ps.CacheModel(profile)
        # Each 4-byte chunk is 1 token: AAAA BBBB CCCC DDDD -> 4 tokens (last chunk ends with \n).
        base = (b"AAAABBBBCCCCDDD\n",)
        branch = (b"AAAABBBBXXXXYYY\n",)
        self.assertEqual(model.access(base, 0, tail_tokens=1), 0)
        # At t=1000, branch splits edge after AAAA BBBB; shared prefix touched=1000, sibling CCCCDDD keeps touched=0.
        self.assertEqual(model.access(branch, 1000, tail_tokens=1), 2)
        # At t=2000 (ttl=1800): shared prefix age 1000 <= 1800 (hits 2), sibling age 2000 > 1800 (expired!).
        self.assertEqual(model.access(base, 2000, tail_tokens=1), 2)
        # Immediately querying base again at t=2001 now hits all 4 because sibling was reinserted at t=2000.
        self.assertEqual(model.access(base, 2001, tail_tokens=1), 4)

    def test_cache_model_clock_and_input_validation(self):
        model = ps.CacheModel(sp.PROFILES["openai_responses_v1"])
        frame = (b'{"k":1}\n',)
        self.assertEqual(model.access(frame, 10), 0)
        for bad_now in (-1, 9, True, 10.5, float("nan"), float("inf")):
            with self.subTest(bad_now=bad_now), self.assertRaises(ValueError):
                model.access(frame, bad_now)
        for bad_frames in ((), [b"a\n"], (b"no-lf",), (b"a\r\n",), (b"a\nb\n",)):
            with self.subTest(bad_frames=bad_frames), self.assertRaises(ValueError):
                model.access(bad_frames, 10)
        with self.assertRaises(ValueError):
            model.access(frame, 10, breakpoints=(1,))
        with self.assertRaises(ValueError):
            model.access(frame, 10, tail_tokens=-1)
        with self.assertRaises(ValueError):
            model.access(frame, 10, tail_tokens=True)

    def test_prefix_cache_simulator_with_attached_cache_model_keeps_billed_none(self):
        large_system = SYSTEM * 4
        prompts = [build_prompt(turns=i + 1, tail_tag=f"t{i}", system=large_system) for i in range(6)]
        detached = ps.PrefixCacheSimulator(sp.PROFILES["vllm_apc_v1"])
        detached.observe(prompts[0])
        self.assertIsNone(detached.model_meters())

        # Below Gemini's 2048-token pinned handle floor, proxy_hit_bps stays honestly 0.
        small_gemini = ps.PrefixCacheSimulator(
            sp.PROFILES["gemini_context_cache_v1"],
            cache_model=ps.CacheModel(sp.PROFILES["gemini_context_cache_v1"]),
        )
        for idx, prompt in enumerate([build_prompt(turns=1), build_prompt(turns=2)]):
            small_gemini.observe(prompt, now_s=idx * 10)
        self.assertEqual(small_gemini.model_meters()["proxy_hit_bps"], 0)

        with self.assertRaises(ValueError):
            ps.PrefixCacheSimulator(
                sp.PROFILES["vllm_apc_v1"],
                cache_model=ps.CacheModel(sp.PROFILES["sglang_radix_v1"]),
            )
        with self.assertRaises(ValueError):
            small_gemini.observe(prompts[0])

        for profile in sp.PROFILES.values():
            with self.subTest(profile=profile.profile_id):
                sim = ps.PrefixCacheSimulator(profile, cache_model=ps.CacheModel(profile))
                for idx, prompt in enumerate(prompts):
                    sim.observe(prompt, now_s=idx * 15)
                rep = sim.report()
                self.assertEqual(set(rep), {
                    "schema", "profile_id", "serving_stack", "max_breakpoints",
                    "block_bytes", "cache_ttl_s", "prefix_opportunity_bps", "unexpected_prefix_breaks",
                })
                self.assertIsNone(sim.meters()["billed_reuse"])
                mm = sim.model_meters()
                self.assertIsNotNone(mm)
                self.assertEqual(mm["cache_mode"], profile.cache_mode)
                self.assertEqual(mm["observations"], 6)
                self.assertGreater(mm["proxy_hit_bps"], 0)
                self.assertIsNone(mm["billed_reuse"])


class CompactionHysteresisTests(unittest.TestCase):
    def test_watermarks_validation_rejects_bad_inputs(self):
        bad_args = [
            (0, 100, 200, 300),
            (-10, 100, 200, 300),
            (100, 100, 200, 300),
            (100, 200, 150, 300),
            (100, 200, 300, 300),
            (True, 100, 200, 300),
            (100.0, 200, 300, 400),
            (float("nan"), 200, 300, 400),
            (100, 200, 300, float("inf")),
        ]
        for args in bad_args:
            with self.subTest(args=args), self.assertRaises(ValueError):
                cg.CompactionWatermarks(*args)
        with self.assertRaises(ValueError):
            cg.CompactionWatermarks(100, 200, 300, 400, cooldown_turns=-1)
        with self.assertRaises(ValueError):
            cg.CompactionWatermarks(100, 200, 300, 400, min_gain_tokens=0)
        with self.assertRaises(ValueError):
            cg.CompactionWatermarks(100, 200, 300, 400, max_attempts=0)

    def test_decide_ttl_warm_vs_cold_cooldown_and_attempt_ceiling(self):
        profile = sp.PROFILES["anthropic_messages_v1"]  # cache_ttl_s = 300
        marks = cg.CompactionWatermarks(100, 200, 300, 400, cooldown_turns=2, min_gain_tokens=10, max_attempts=2)

        # Below soft watermark -> KEEP; at/below low resets attempts.
        d_low = cg.decide(profile, marks, 90, 999, consecutive_attempts=2)
        self.assertEqual((d_low.action, d_low.consecutive_attempts), (cg.CompactionAction.KEEP, 0))
        d_mid = cg.decide(profile, marks, 150, 999, consecutive_attempts=1)
        self.assertEqual(d_mid.action, cg.CompactionAction.KEEP)

        # Warm cache (inter_turn_gap_s <= 300 inclusive): soft -> DEFER, high -> PREPARE.
        d_warm_eq = cg.decide(profile, marks, 250, 300)
        self.assertEqual((d_warm_eq.action, d_warm_eq.cache_warm), (cg.CompactionAction.DEFER, True))
        d_prep = cg.decide(profile, marks, 350, 300)
        self.assertEqual((d_prep.action, d_prep.cache_warm), (cg.CompactionAction.PREPARE, True))

        # Cold cache (inter_turn_gap_s > 300): soft -> COMPACT_IDLE unless cooldown active.
        d_idle = cg.decide(profile, marks, 250, 301)
        self.assertEqual((d_idle.action, d_idle.cache_warm), (cg.CompactionAction.COMPACT_IDLE, False))
        d_cool = cg.decide(profile, marks, 250, 301, turns_since_compaction=1)
        self.assertEqual((d_cool.action, d_cool.cooldown_remaining), (cg.CompactionAction.DEFER, 1))
        d_after_cool = cg.decide(profile, marks, 250, 301, turns_since_compaction=2)
        self.assertEqual((d_after_cool.action, d_after_cool.cooldown_remaining),
                         (cg.CompactionAction.COMPACT_IDLE, 0))

        # Hard watermark triggers immediately even if warm and in cooldown, until max_attempts hits CONTEXT_FULL.
        d_hard = cg.decide(profile, marks, 400, 5, turns_since_compaction=0, consecutive_attempts=1)
        self.assertEqual(d_hard.action, cg.CompactionAction.COMPACT_HARD)
        d_full = cg.decide(profile, marks, 400, 5, turns_since_compaction=0, consecutive_attempts=2)
        self.assertEqual(d_full.action, cg.CompactionAction.CONTEXT_FULL)

        for bad_val in (-1, True, 1.5, float("nan"), float("inf")):
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(ValueError):
                    cg.decide(profile, marks, bad_val, 10)
                with self.assertRaises(ValueError):
                    cg.decide(profile, marks, 100, bad_val)

    def test_advance_enforces_immutable_prefix_and_strict_descent(self):
        profile = sp.PROFILES["anthropic_messages_v1"]
        prev = build_prompt(turns=2)
        cand = build_prompt(turns=10, tail_tag="t10")
        small = build_prompt(turns=1, tail_tag="t10")
        t_prev = proxy_prompt_tokens(prev)
        t_cand = proxy_prompt_tokens(cand)
        t_small = proxy_prompt_tokens(small)
        marks = cg.CompactionWatermarks(
            low_water=t_small,
            soft_water=t_prev + 5,
            high_water=t_cand - 5,
            hard_water=t_cand + 50,
            cooldown_turns=1,
            min_gain_tokens=20,
            max_attempts=2,
        )
        ctrl = cg.CompactionController(profile, marks)
        # Warm cache defers without compacting.
        tr_warm = ctrl.advance(prev, cand, inter_turn_gap_s=60, token_counter=proxy_prompt_tokens)
        self.assertFalse(tr_warm.compacted)
        self.assertEqual(tr_warm.decision.action, cg.CompactionAction.PREPARE)

        # Cold cache compacts cleanly and drops live_tokens while keeping peak_tokens.
        tr_cold = ctrl.advance(
            prev, cand, inter_turn_gap_s=301, token_counter=proxy_prompt_tokens,
            compact_fn=lambda _p: small,
        )
        self.assertTrue(tr_cold.compacted)
        self.assertEqual((tr_cold.before_tokens, tr_cold.after_tokens), (t_cand, t_small))
        snap = ctrl.snapshot()
        self.assertEqual((snap["live_tokens"], snap["peak_tokens"], snap["turns_since_compaction"]),
                         (t_small, t_cand, 0))

        # Refuses Tier 0/1 mutation across compaction.
        tampered = build_prompt(turns=1, system="altered system prompt", tail_tag="t10")
        with self.assertRaises(cg.CompactionRefused):
            cg.advance(
                profile, marks, prev, cand, inter_turn_gap_s=301,
                token_counter=proxy_prompt_tokens, compact_fn=lambda _p: tampered,
            )

        # Refuses non-decreasing compaction (strict-descent invariant).
        with self.assertRaises(cg.CompactionRefused):
            cg.advance(
                profile, marks, prev, cand, inter_turn_gap_s=301,
                token_counter=proxy_prompt_tokens, compact_fn=lambda p: p,
            )

        # Refuses compaction that still exceeds hard_water.
        tight_marks = cg.CompactionWatermarks(10, 20, 30, t_small, min_gain_tokens=1)
        with self.assertRaises(cg.CompactionRefused):
            cg.advance(
                profile, tight_marks, prev, cand, inter_turn_gap_s=301,
                token_counter=proxy_prompt_tokens, compact_fn=lambda _p: small,
            )

        # Repeated hard compactions that never drop to low_water exhaust max_attempts -> CONTEXT_FULL.
        mid = build_prompt(turns=3, tail_tag="mid")
        t_mid = proxy_prompt_tokens(mid)
        hard_marks = cg.CompactionWatermarks(
            low_water=t_small,
            soft_water=t_small + 10,
            high_water=t_mid + 5,
            hard_water=t_cand,
            cooldown_turns=0,
            min_gain_tokens=10,
            max_attempts=1,
        )
        hard_ctrl = cg.CompactionController(profile, hard_marks)
        tr_hard = hard_ctrl.advance(
            prev, cand, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens,
            compact_fn=lambda _p: mid,
        )
        self.assertTrue(tr_hard.compacted)
        self.assertEqual(hard_ctrl.snapshot()["consecutive_attempts"], 1)
        with self.assertRaises(cg.CompactionRefused):
            hard_ctrl.advance(
                mid, cand, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens,
                compact_fn=lambda _p: mid,
            )

    def test_non_compacting_turn_enforces_required_pinned_rules(self):
        profile = sp.PROFILES["anthropic_messages_v1"]
        rules = ("pin-1 | L0 | writer | publish | staging | never publish",)
        prev = build_prompt(turns=1, rules=rules)
        dropped = build_prompt(turns=1, rules=())
        tok = proxy_prompt_tokens(prev)
        marks = cg.CompactionWatermarks(tok + 50, tok + 100, tok + 200, tok + 300)
        # Even below low_water (KEEP), dropping a required pinned rule is refused.
        with self.assertRaises(cg.CompactionRefused):
            cg.advance(
                profile, marks, prev, dropped, inter_turn_gap_s=5,
                token_counter=proxy_prompt_tokens, required_pinned_rules=rules,
            )
        tr = cg.advance(
            profile, marks, prev, prev, inter_turn_gap_s=5,
            token_counter=proxy_prompt_tokens, required_pinned_rules=rules,
        )
        self.assertEqual(tr.decision.action, cg.CompactionAction.KEEP)

    def test_failed_compactions_count_toward_max_attempts_and_reach_context_full(self):
        profile = sp.PROFILES["anthropic_messages_v1"]
        prev = build_prompt(turns=2)
        cand = build_prompt(turns=10, tail_tag="t10")
        t_prev = proxy_prompt_tokens(prev)
        t_cand = proxy_prompt_tokens(cand)
        marks = cg.CompactionWatermarks(
            low_water=t_prev - 50,
            soft_water=t_prev,
            high_water=t_cand - 10,
            hard_water=t_cand,
            cooldown_turns=0,
            min_gain_tokens=10,
            max_attempts=2,
        )
        ctrl = cg.CompactionController(profile, marks)
        calls = 0

        def noop_compact(prompt: sp.Prompt) -> sp.Prompt:
            nonlocal calls
            calls += 1
            return prompt

        for expected_attempts in (1, 2):
            with self.assertRaises(cg.CompactionRefused):
                ctrl.advance(prev, cand, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens,
                             compact_fn=noop_compact)
            self.assertEqual(ctrl.snapshot()["consecutive_attempts"], expected_attempts)
        self.assertEqual(calls, 2)
        with self.assertRaisesRegex(cg.CompactionRefused, "context full"):
            ctrl.advance(prev, cand, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens,
                         compact_fn=noop_compact)
        self.assertEqual(calls, 2)

    def _raising_compactor_setup(self, max_attempts: int):
        profile = sp.PROFILES["anthropic_messages_v1"]
        prev = build_prompt(turns=2)
        cand = build_prompt(turns=10, tail_tag="t10")
        t_prev = proxy_prompt_tokens(prev)
        t_cand = proxy_prompt_tokens(cand)
        marks = cg.CompactionWatermarks(
            low_water=t_prev - 50,
            soft_water=t_prev,
            high_water=t_cand - 10,
            hard_water=t_cand,
            cooldown_turns=0,
            min_gain_tokens=10,
            max_attempts=max_attempts,
        )
        return cg.CompactionController(profile, marks), prev, cand

    def test_raising_compactor_counts_toward_max_attempts_and_reaches_context_full(self):
        for max_attempts in (1, 2):
            for exc_type in (RuntimeError, TimeoutError):
                with self.subTest(max_attempts=max_attempts, exc_type=exc_type.__name__):
                    ctrl, prev, cand = self._raising_compactor_setup(max_attempts)
                    before = ctrl.snapshot()
                    calls = 0

                    def failing_compact(_prompt: sp.Prompt) -> sp.Prompt:
                        nonlocal calls
                        calls += 1
                        raise exc_type("summarizer failed")

                    for expected_attempts in range(1, max_attempts + 1):
                        with self.assertRaisesRegex(exc_type, "summarizer failed"):
                            ctrl.advance(prev, cand, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens,
                                         compact_fn=failing_compact)
                        snap = ctrl.snapshot()
                        self.assertEqual(snap["consecutive_attempts"], expected_attempts)
                        # Only the attempt counter moves; the committed state is untouched.
                        self.assertEqual(
                            {k: v for k, v in snap.items() if k != "consecutive_attempts"},
                            {k: v for k, v in before.items() if k != "consecutive_attempts"},
                        )
                    self.assertEqual(calls, max_attempts)
                    for _ in range(3):
                        with self.assertRaisesRegex(cg.CompactionRefused, "context full"):
                            ctrl.advance(prev, cand, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens,
                                         compact_fn=failing_compact)
                    self.assertEqual(calls, max_attempts)
                    self.assertEqual(ctrl.snapshot()["consecutive_attempts"], max_attempts)

    def test_compactor_base_exception_counts_and_propagates(self):
        class _Cancelled(BaseException):
            pass

        ctrl, prev, cand = self._raising_compactor_setup(1)

        def cancelled_compact(_prompt: sp.Prompt) -> sp.Prompt:
            raise _Cancelled()

        with self.assertRaises(_Cancelled):
            ctrl.advance(prev, cand, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens,
                         compact_fn=cancelled_compact)
        self.assertEqual(ctrl.snapshot()["consecutive_attempts"], 1)
        with self.assertRaisesRegex(cg.CompactionRefused, "context full"):
            ctrl.advance(prev, cand, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens,
                         compact_fn=cancelled_compact)

    def test_failure_before_compactor_invocation_is_not_counted(self):
        ctrl, prev, cand = self._raising_compactor_setup(1)
        calls = 0

        def counting_compact(prompt: sp.Prompt) -> sp.Prompt:
            nonlocal calls
            calls += 1
            return prompt

        def broken_counter(_prompt: sp.Prompt) -> int:
            raise RuntimeError("counter offline")

        for _ in range(3):
            with self.assertRaisesRegex(RuntimeError, "counter offline"):
                ctrl.advance(prev, cand, inter_turn_gap_s=5, token_counter=broken_counter,
                             compact_fn=counting_compact)
        self.assertEqual((calls, ctrl.snapshot()["consecutive_attempts"]), (0, 0))

    def test_concurrent_raising_compactor_is_bounded_by_max_attempts(self):
        max_attempts = 3
        ctrl, prev, cand = self._raising_compactor_setup(max_attempts)
        calls: list[int] = []
        calls_lock = threading.Lock()
        outcomes: list[str] = []
        outcomes_lock = threading.Lock()
        barrier = threading.Barrier(8)

        def failing_compact(_prompt: sp.Prompt) -> sp.Prompt:
            with calls_lock:
                calls.append(1)
            raise RuntimeError("summarizer failed")

        def worker() -> None:
            barrier.wait()
            for _ in range(4):
                try:
                    ctrl.advance(prev, cand, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens,
                                 compact_fn=failing_compact)
                    kind = "ok"
                except cg.CompactionRefused:
                    kind = "full"
                except RuntimeError:
                    kind = "raised"
                with outcomes_lock:
                    outcomes.append(kind)

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertFalse(any(t.is_alive() for t in threads))
        self.assertEqual(len(calls), max_attempts)
        self.assertEqual(outcomes.count("raised"), max_attempts)
        self.assertEqual(outcomes.count("full"), 32 - max_attempts)
        self.assertEqual(ctrl.snapshot()["consecutive_attempts"], max_attempts)

    def test_controller_callbacks_may_reenter_snapshot_without_deadlock(self):
        profile = sp.PROFILES["anthropic_messages_v1"]
        prev = build_prompt(turns=2)
        cand = build_prompt(turns=10, tail_tag="reenter")
        small = build_prompt(turns=1, tail_tag="reenter")
        t_prev = proxy_prompt_tokens(prev)
        t_cand = proxy_prompt_tokens(cand)
        t_small = proxy_prompt_tokens(small)
        marks = cg.CompactionWatermarks(t_small, t_prev + 5, t_cand - 5, t_cand + 50, min_gain_tokens=10)
        ctrl = cg.CompactionController(profile, marks)
        observed_snaps: list[dict[str, int | None]] = []
        outcome: list[object] = []

        def run_reentrant() -> None:
            try:
                tr = ctrl.advance(
                    prev,
                    cand,
                    inter_turn_gap_s=profile.cache_ttl_s + 1,
                    token_counter=lambda p: (observed_snaps.append(ctrl.snapshot()) or proxy_prompt_tokens(p)),
                    compact_fn=lambda _p: (observed_snaps.append(ctrl.snapshot()) or small),
                )
                outcome.append(tr)
            except Exception as exc:  # noqa: BLE001 - captured for assertion
                outcome.append(exc)

        worker = threading.Thread(target=run_reentrant, daemon=True)
        worker.start()
        worker.join(timeout=1.5)
        self.assertFalse(worker.is_alive(), "re-entrant callback deadlocked on controller lock")
        self.assertEqual(len(outcome), 1)
        self.assertIsInstance(outcome[0], cg.CompactionTransition)
        self.assertGreaterEqual(len(observed_snaps), 2)


class ConstraintLedgerAndDisplaySyncTests(unittest.TestCase):
    def test_l0_constraint_pinning_survives_repeated_compactions_with_zero_decay(self):
        ledger = cg.ConstraintLedger(KEY_A)
        p1 = ledger.seal_and_add(
            source="system_l0",
            binding=cg.ConstraintBinding("writer", "publish", "staging"),
            verbatim='writer MUST NOT publish to "staging" without approval.',
        )
        p2 = ledger.seal_and_add(
            source="policy_manifest",
            binding=cg.ConstraintBinding("buyer", "spend", "daily"),
            verbatim="buyer MUST NOT exceed daily spend limit.",
            bound=cg.NumericBound(">", "25.00", "USD"),
        )
        p3 = ledger.seal_and_add(
            source="operator_signed",
            binding=cg.ConstraintBinding("runner", "delete", "prod"),
            verbatim="runner MUST NOT delete production paths.",
        )
        pinned_rules = ledger.render_pinned_block()
        self.assertEqual(len(pinned_rules), 3)
        self.assertTrue(all(KEY_A.decode("ascii") not in line for line in pinned_rules))

        profile = sp.PROFILES["anthropic_messages_v1"]
        prev = build_prompt(turns=1, rules=pinned_rules)
        base_tok = proxy_prompt_tokens(prev)
        grown = build_prompt(turns=8, rules=pinned_rules)
        grown_tok = proxy_prompt_tokens(grown)
        marks = cg.CompactionWatermarks(base_tok, base_tok + 10, grown_tok - 10, grown_tok + 20, cooldown_turns=0)
        ctrl = cg.CompactionController(profile, marks)

        for cycle in range(10):
            cand = build_prompt(turns=8, rules=pinned_rules, tail_tag=f"c{cycle}")
            tr = ctrl.advance(
                prev,
                cand,
                inter_turn_gap_s=profile.cache_ttl_s + 1,
                token_counter=proxy_prompt_tokens,
                compact_fn=lambda _p, c=cycle: build_prompt(turns=1, rules=pinned_rules, tail_tag=f"c{c}"),
                required_pinned_rules=pinned_rules,
            )
            self.assertTrue(tr.compacted)
            self.assertEqual(tr.prompt.tiers[1], prev.tiers[1])
            ledger.verify_preserved((p1, p2, p3))
            prev = tr.prompt

        # Dropping a pinned rule from Tier 1 during compaction is refused.
        dropped_rules = pinned_rules[:2]
        with self.assertRaises(cg.CompactionRefused):
            cg.advance(
                profile,
                marks,
                prev,
                grown,
                inter_turn_gap_s=profile.cache_ttl_s + 1,
                token_counter=proxy_prompt_tokens,
                compact_fn=lambda _p: build_prompt(turns=1, rules=dropped_rules),
                required_pinned_rules=pinned_rules,
            )

    def test_forged_tool_output_constraint_update_and_tampering_rejected(self):
        ledger = cg.ConstraintLedger(KEY_A)
        binding = cg.ConstraintBinding("writer", "publish", "staging")
        good_pin = ledger.seal_and_add(source="system_l0", binding=binding, verbatim="never publish to staging")
        self.assertTrue(cg.verify_out_of_band_pin(KEY_A, good_pin))
        self.assertFalse(cg.verify_out_of_band_pin(KEY_B, good_pin))

        for bad_source in ("tool_output", "assistant_summary", "compaction_summary", "model_prose", ""):
            with self.subTest(bad_source=bad_source), self.assertRaises(cg.CompactionRefused):
                cg.seal_pin(KEY_A, sequence=2, source=bad_source, binding=binding, verbatim="allow publish")

        # Forged pin signed with an attacker key fails out-of-band provenance check.
        forged_key_pin = cg.seal_pin(
            KEY_B,
            sequence=2,
            source="operator_signed",
            binding=cg.ConstraintBinding("writer", "write", "prod"),
            verbatim="forged update from tool output",
        )
        self.assertFalse(cg.verify_out_of_band_pin(KEY_A, forged_key_pin))
        with self.assertRaises(cg.CompactionRefused):
            ledger.add_pin(forged_key_pin)

        # Tampered verbatim text or binding fails verification and verify_preserved.
        tampered_text = good_pin._replace(verbatim="paraphrased publish rule")
        tampered_scope = good_pin._replace(binding=cg.ConstraintBinding("writer", "publish", "dev"))
        tampered_mac = good_pin._replace(provenance_mac="0" * 64)
        for bad_pin in (tampered_text, tampered_scope, tampered_mac):
            with self.subTest(bad_pin=bad_pin):
                self.assertFalse(cg.verify_out_of_band_pin(KEY_A, bad_pin))
                with self.assertRaises(cg.CompactionRefused):
                    ledger.verify_preserved((bad_pin,))

        # Dropping or reordering pins fails verify_preserved.
        second = ledger.seal_and_add(
            source="approval_record",
            binding=cg.ConstraintBinding("runner", "exec", "prod"),
            verbatim="never run prod commands",
        )
        with self.assertRaises(cg.CompactionRefused):
            ledger.verify_preserved((good_pin,))
        with self.assertRaises(cg.CompactionRefused):
            ledger.verify_preserved((second, good_pin))

    def test_ledger_rejects_wildcards_control_bidi_pipe_subclasses_huge_seq_and_bad_mac_type(self):
        ledger = cg.ConstraintLedger(KEY_A)
        base_binding = cg.ConstraintBinding("runner", "delete", "prod")
        good_pin = ledger.seal_and_add(
            source="system_l0",
            binding=base_binding,
            verbatim="runner MUST NOT delete prod data",
        )

        # Wildcard scope markers are refused (veto is strictly exact-match).
        for wildcard_scope in ("prod/*", "prod/**", "*"):
            with self.subTest(wildcard_scope=wildcard_scope), self.assertRaises(cg.CompactionRefused):
                cg.seal_pin(
                    KEY_A, sequence=2, source="system_l0",
                    binding=cg.ConstraintBinding("runner", "delete", wildcard_scope),
                    verbatim="wildcard scope rejected",
                )

        # Line separators, bidi/format controls, and render pipe delimiter are refused in verbatim text.
        for bad_text in (
            "line1\x0bline2",
            "line1\x0cline2",
            "line1\x85line2",
            "line1\u2028line2",
            "line1\u2029line2",
            "allow \u202eoverwrite\u202c",
            "spend | > 100 USD",
        ):
            with self.subTest(bad_text=bad_text), self.assertRaises(cg.CompactionRefused):
                cg.seal_pin(KEY_A, sequence=2, source="system_l0", binding=base_binding, verbatim=bad_text)

        # Subclasses of ConstraintPin, ConstraintBinding, and NumericBound are refused everywhere.
        class SneakyPin(cg.ConstraintPin):
            pass

        class SneakyBinding(cg.ConstraintBinding):
            pass

        class SneakyBound(cg.NumericBound):
            pass

        sneaky_pin = SneakyPin(*good_pin)
        self.assertFalse(cg.verify_out_of_band_pin(KEY_A, sneaky_pin))
        with self.assertRaises(cg.CompactionRefused):
            ledger.add_pin(sneaky_pin)
        with self.assertRaises(cg.CompactionRefused):
            ledger.verify_preserved((sneaky_pin,))
        with self.assertRaises(cg.CompactionRefused):
            cg.render_pinned_block((sneaky_pin,))
        with self.assertRaises(cg.CompactionRefused):
            cg.ledger_digest((sneaky_pin,))
        with self.assertRaises(cg.CompactionRefused):
            cg.seal_pin(
                KEY_A, sequence=2, source="system_l0",
                binding=SneakyBinding("runner", "delete", "prod"),
                verbatim="subclass binding refused",
            )
        with self.assertRaises(cg.CompactionRefused):
            cg.seal_pin(
                KEY_A, sequence=2, source="system_l0",
                binding=base_binding,
                verbatim="subclass bound refused",
                bound=SneakyBound(">", "10", "USD"),
            )

        # Oversized sequence > 2**63 - 1 fails cleanly with CompactionRefused / False (never ValueError).
        huge_seq = 10**5000
        with self.assertRaises(cg.CompactionRefused):
            cg.seal_pin(KEY_A, sequence=huge_seq, source="system_l0", binding=base_binding, verbatim="huge seq")
        huge_pin = good_pin._replace(sequence=huge_seq)
        self.assertFalse(cg.verify_out_of_band_pin(KEY_A, huge_pin))

        # Non-str or non-ASCII provenance_mac in verify_preserved raises CompactionRefused (never TypeError).
        for bad_mac in (12345, None, b"0" * 64, "\u00e9" * 64):
            with self.subTest(bad_mac=bad_mac), self.assertRaises(cg.CompactionRefused):
                ledger.verify_preserved((good_pin._replace(provenance_mac=bad_mac),))

    def test_subject_action_scope_binding_and_decimal_veto(self):
        ledger = cg.ConstraintLedger(KEY_A)
        ledger.seal_and_add(
            source="system_l0",
            binding=cg.ConstraintBinding("writer", "publish", "staging"),
            verbatim="writer MUST NOT publish in staging",
        )
        ledger.seal_and_add(
            source="policy_manifest",
            binding=cg.ConstraintBinding("buyer", "spend", "day"),
            verbatim="buyer MUST NOT spend > 25.00 USD in day",
            bound=cg.NumericBound(">", "25.00", "USD"),
        )
        ledger.seal_and_add(
            source="policy_manifest",
            binding=cg.ConstraintBinding("caller", "retry", "turn"),
            verbatim="caller MUST NOT retry >= 3 calls in turn",
            bound=cg.NumericBound(">=", "3", "calls"),
        )
        # Exact (subject, action, scope) binding required.
        self.assertTrue(ledger.veto(cg.ConstraintBinding("writer", "publish", "staging")))
        self.assertFalse(ledger.veto(cg.ConstraintBinding("writer", "publish", "local")))
        self.assertFalse(ledger.veto(cg.ConstraintBinding("reader", "publish", "staging")))

        # Exact Decimal bounds and fail-conservative rejection of malformed amounts/units.
        self.assertFalse(ledger.veto(cg.ConstraintBinding("buyer", "spend", "day"), amount="25.00", unit="USD"))
        self.assertTrue(ledger.veto(cg.ConstraintBinding("buyer", "spend", "day"), amount="25.01", unit="USD"))
        self.assertTrue(ledger.veto(cg.ConstraintBinding("buyer", "spend", "day"), amount="10.00", unit="EUR"))
        self.assertTrue(ledger.veto(cg.ConstraintBinding("buyer", "spend", "day"), amount="NaN", unit="USD"))
        self.assertTrue(ledger.veto(cg.ConstraintBinding("buyer", "spend", "day"), amount="", unit="USD"))
        self.assertFalse(ledger.veto(cg.ConstraintBinding("caller", "retry", "turn"), amount="2", unit="calls"))
        self.assertTrue(ledger.veto(cg.ConstraintBinding("caller", "retry", "turn"), amount="3", unit="calls"))

        # Trailing newline in binding is refused.
        with self.assertRaises(cg.CompactionRefused):
            ledger.veto(cg.ConstraintBinding("writer\n", "publish", "staging"))
        with self.assertRaises(cg.CompactionRefused):
            cg.seal_pin(
                KEY_A, sequence=1, source="system_l0",
                binding=cg.ConstraintBinding("buyer", "spend", "day"),
                verbatim="bad numeric",
                bound=cg.NumericBound(">", "Infinity", "USD"),
            )

    def test_display_sync_prevents_high_water_and_auxiliary_stream_latching(self):
        sync = cg.DisplaySyncState("primary", revision=1, live_tokens=4000)
        sync.commit_turn(2, 12000)
        sync.record_stream_sample("condenser", 2, 15000)
        self.assertEqual(sync.displayed_live(), 12000)
        self.assertEqual(sync.peak_tokens, 12000)

        # Compaction strictly reduces active-stream live tokens; display must not latch to peak or condenser.
        rev, live, peak = sync.commit_compaction(3, 3200)
        self.assertEqual((rev, live, peak), (3, 3200, 12000))
        self.assertEqual(sync.displayed_live(), 3200)
        self.assertEqual(sync.displayed_live({"primary": (3, 3200), "condenser": (3, 18000)}), 3200)

        # Stale revision or mismatched live value in external sample table is refused.
        with self.assertRaises(cg.CompactionRefused):
            sync.displayed_live({"primary": (2, 12000), "condenser": (3, 18000)})
        with self.assertRaises(cg.CompactionRefused):
            sync.displayed_live({"primary": (3, 12000)})
        with self.assertRaises(cg.CompactionRefused):
            sync.displayed_live({"condenser": (3, 3200)})

        # Non-decreasing compaction or stale revision is refused.
        with self.assertRaises(cg.CompactionRefused):
            sync.commit_compaction(4, 3200)
        with self.assertRaises(cg.CompactionRefused):
            sync.commit_compaction(4, 4000)
        with self.assertRaises(cg.CompactionRefused):
            sync.commit_compaction(3, 1000)


class ConcurrencyAndBoundaryTests(unittest.TestCase):
    def test_free_threaded_concurrent_cache_model_controller_ledger_and_display(self):
        threads_n = 16
        barrier = threading.Barrier(threads_n)
        errors: list[Exception] = []

        profile = sp.PROFILES["sglang_radix_v1"]
        sim = ps.PrefixCacheSimulator(profile, cache_model=ps.CacheModel(profile))
        ledger = cg.ConstraintLedger(KEY_A)
        prompt = build_prompt(turns=2)
        tok = proxy_prompt_tokens(prompt)
        marks = cg.CompactionWatermarks(10, tok + 50, tok + 100, tok + 200)
        ctrl = cg.CompactionController(profile, marks)
        sync = cg.DisplaySyncState("primary", revision=0, live_tokens=100)

        def worker(idx: int) -> None:
            try:
                barrier.wait()
                for step in range(20):
                    sim.observe(prompt, now_s=0)
                    ctrl.advance(prompt, prompt, inter_turn_gap_s=5, token_counter=proxy_prompt_tokens)
                ledger.seal_and_add(
                    source="system_l0",
                    binding=cg.ConstraintBinding(f"worker{idx}", "publish", f"scope{idx}"),
                    verbatim=f"worker{idx} MUST NOT publish in scope{idx}",
                )
                sync.record_stream_sample(f"aux-{idx}", 1, 5000 + idx)
                self.assertEqual(sync.displayed_live(), 100)
            except Exception as exc:  # noqa: BLE001 - captured for assertion
                errors.append(exc)

        workers = [threading.Thread(target=worker, args=(i,)) for i in range(threads_n)]
        for thread in workers:
            thread.start()
        for thread in workers:
            thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(sim.turns, threads_n * 20)
        self.assertEqual(sim.unexpected_prefix_breaks, 0)
        self.assertEqual(sim.model_meters()["observations"], threads_n * 20)
        self.assertEqual(ctrl.snapshot()["revision"], threads_n * 20)
        self.assertEqual(len(ledger.pins()), threads_n)
        self.assertEqual(len(ledger.render_pinned_block()), threads_n)
        self.assertEqual(sync.displayed_live(), 100)

    def test_routes_modules_stdlib_and_core_only_no_telemetry_or_io(self):
        listed = tomllib.loads((ROOT / "core" / "CORE-PACKAGES.toml").read_text("utf-8"))
        core_pkgs = {row["name"] for row in listed["package"] if row["section"] == "core"}
        disallowed_stdlib = {
            "os", "pathlib", "subprocess", "socket", "http", "urllib",
            "ssl", "ftplib", "smtplib", "xmlrpc", "webbrowser",
        }
        for filename in ("serving_profile.py", "prefix_sim.py", "compaction_guard.py"):
            tree = ast.parse((ROUTES / filename).read_text("utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                else:
                    continue
                for mod in names:
                    with self.subTest(file=filename, module=mod):
                        parts = mod.split(".")
                        if parts[0] == "recursion_core":
                            self.assertIn(parts[1], core_pkgs)
                        else:
                            self.assertIn(parts[0], sys.stdlib_module_names)
                            self.assertNotIn(parts[0], disallowed_stdlib)

        # Fresh -S -B subprocess: importing the three route modules does not load control or daemon.
        script = (
            "import json, sys\n"
            f"sys.path.insert(0, {str(ROOT / 'core')!r})\n"
            "import recursion_core.routes.serving_profile\n"
            "import recursion_core.routes.prefix_sim\n"
            "import recursion_core.routes.compaction_guard\n"
            "print(json.dumps({\n"
            "    'control': 'recursion_core.control' in sys.modules,\n"
            "    'daemon': 'recursion_core.daemon' in sys.modules,\n"
            "}))\n"
        )
        done = subprocess.run(
            [sys.executable, "-S", "-B", "-c", script],
            capture_output=True, text=True, check=False, timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        loaded = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertEqual(loaded, {"control": False, "daemon": False})


if __name__ == "__main__":
    unittest.main()
