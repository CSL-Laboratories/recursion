"""Contracts of the route breaker, cache planning, serving profiles and the fleet, Codex and OpenCode drivers.

Expected values are written out or computed by a second road. Fakes only: no process, socket, file or real clock.
"""

from __future__ import annotations

import calendar
import hashlib
import json
import random
import sys
import sysconfig
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from recursion_core.routes import _fleet_drivers as fd
from recursion_core.routes import codex as cx
from recursion_core.routes import contract as c
from recursion_core.routes import prompt_cache_plan as pcp
from recursion_core.routes import serving_profile as sp
from recursion_core.routes.base import _Protocol
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.engines import opencode as oc
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, FakeProcess, codex_script, request

CONN, SKEW = "subscription:A", 700_000_000.0   # SKEW: how far the wall clock runs ahead of the breaker clock
MARKED = sp.Profile("w4r_marked_v1", "byok_api", 4, 256, 300, False)
MATCHING = sp.Profile("w4r_matching_v1", "vllm_apc", 0, 64, 1800, True)
LOOSE = pcp.PlanSettings(min_anchor_tokens=0)
TAIL = [("clock", "2026-12-29T08:00:00Z"), ("counter", ("turn", 1)), ("turn", "go")]
PARENT = {"PATH": "p", "HOME": "h", "CODEX_HOME": "ch", "XAI_API_KEY": "x", "GEMINI_API_KEY": "g", "DEVIN_API_KEY": "d",
          "CODEX_API_KEY": "k", "OPENAI_API_KEY": "o", "CODEX_ACCESS_TOKEN": "a"}
WALL = float(calendar.timegm((2026, 12, 29, 0, 0, 0)))


def limited(scope="connection", model=None, reset_at=None):
    return {"code": c.PLAN_LIMIT, "limit": {"scope": scope, "model": model, "reset_at": reset_at, "source": "t"}}


def gang(count, work):
    """``work(i)`` on ``count`` threads released together; whatever any of them raised fails the test."""
    gate = threading.Barrier(count, timeout=30)
    with ThreadPoolExecutor(count) as pool:
        futures = [pool.submit(lambda i=i: (gate.wait(), work(i))[1]) for i in range(count)]
    broken = [repr(f.exception()) for f in futures if f.exception()]
    assert not broken, broken
    return [f.result() for f in futures]


class Overlap:
    """Called inside a critical section: records whether two callers were ever inside at the same time."""

    def __init__(self, value):
        self.value, self.inside, self.met = value, [], threading.Event()

    def __call__(self, *_args):
        self.inside.append(None)
        if len(self.inside) > 1:
            self.met.set()
        self.met.wait(0.1)   # a lone caller waits this out; a second one inside ends the wait
        self.inside.pop()
        return self.value


def head(system="base text", tools=("read", "write"), rules=("r1", "r2"), facts=(("repo", "x"), ("lang", "py"))):
    schema = {"type": "object", "required": ["path", "mode"], "properties": {"path": {"type": "string"}}}
    return [("system", system), *(("tool", {"name": n, "input_schema": schema}) for n in tools),
            *(("policy", r) for r in rules), *(("fact", f) for f in facts)]


def hist(count, text="message"):
    return [("history", {"role": "user", "text": f"{text} {i}"}) for i in range(count)]


def drive(adapter, script, **fields):
    """One ``run`` of an adapter over a scripted child: ``(result, launcher, clock start)``."""
    clock = FakeClock()
    start, launcher = clock(), FakeLauncher([script], clock)
    engine = adapter(launcher, clock, lambda cid, name: f"{cid}/{name}", PARENT, wall_clock=lambda: clock() + SKEW)
    return engine.run(request(engine=adapter.engine, **{"model": "m1", **fields}), start + 60), launcher, start


class BreakerContracts(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock(0.0)
        self.b = ConnectionBreaker(self.clock, cooldown_s=100, max_cooldown_s=350, max_open_s=5000, probe_lease_s=40,
                                   short_fault_s=20, probe_grace_s=5)

    def probe(self, **kw):
        got = self.b.admit(CONN, "m", "t", **kw)
        self.assertEqual((got["admitted"], got["code"], type(got["probe"])), (True, None, str))
        return got["probe"]

    def test_backoff_ladder_doubles_to_the_cap_and_only_success_restarts_it(self):
        token = None
        for wait in (100, 200, 350, 350):
            self.assertEqual(self.b.record(CONN, "m", "t", limited(), token), "opened")
            self.clock.advance(wait - 1)
            refused = {"admitted": False, "code": c.BREAKER_OPEN, "probe": None, "key": CONN,
                       "retry_at": self.clock() + 1}
            self.assertEqual((self.b.admit(CONN, "m", "t"), self.b.state(CONN)), (refused, "open"))
            self.clock.advance(1)   # exactly at open_until: half-open, not open
            self.assertEqual(self.b.state(CONN), "half_open")
            token = self.probe()
        self.assertEqual(self.b.record(CONN, "m", "t", {"code": None}, token), "closed")
        self.b.record(CONN, "m", "t", limited())
        self.assertEqual(self.b.admit(CONN, "m", "t")["retry_at"], self.clock() + 100)

    def test_vendor_reset_is_used_capped_or_replaced_by_the_cooldown(self):
        for name, reset, until in (("future", 900, 900), ("cap", 9000, 5000), ("now", 0, 100), ("past", -1, 100),
                                   ("nan", float("nan"), 100), ("inf", float("inf"), 100),
                                   ("huge", 10 ** 400, 100), ("bool", True, 100), ("text", "9", 100)):
            outcome = limited(reset_at=reset)
            self.assertEqual(self.b.record(name, "m", "t", outcome), "opened")
            self.assertEqual(self.b.admit(name, "m", "t")["retry_at"], until, name)
            self.assertEqual(outcome.get("retry_at"), None if name == "future" else until, name)

    def test_probe_lease_ends_exactly_at_its_deadline_plus_grace(self):
        for deadline, lease in ((None, 40), (0, 5), (90, 95)):
            self.b.reset(CONN)
            self.b.record(CONN, "m", "t", limited())
            self.clock.advance(100)
            lost = self.probe(deadline_s=deadline)
            self.clock.advance(lease - 1)
            refused = self.b.admit(CONN, "m", "u")
            self.assertEqual((refused["code"], refused["retry_at"]), (c.PROBE_IN_FLIGHT, self.clock() + 1), deadline)
            self.clock.advance(1)
            self.assertNotEqual(self.probe(), lost)
            stale = self.b.record(CONN, "m", "t", {"code": None}, lost)
            self.assertEqual((stale, self.b.state(CONN)), ("none", "half_open"))

    def test_an_inconclusive_probe_frees_its_lease_and_keeps_the_failure_count(self):
        self.b.record(CONN, "m", "t", limited())
        self.clock.advance(100)
        ends = [{"code": code} for code in (c.DEADLINE_EXCEEDED, c.ENGINE_ERROR, c.AUTH_FAILED, c.PROTOCOL_ERROR)]
        for outcome in (*ends, limited("tenant", "m"), limited("model"), {"code": c.PLAN_LIMIT}):
            effect = self.b.record(CONN, "m", "t", outcome, self.probe())
            self.assertEqual((effect, self.b.state(CONN)), ("probe_released", "half_open"), outcome)
        self.b.record(CONN, "m", "t", limited(), self.probe())
        self.assertEqual(self.b.admit(CONN, "m", "t")["retry_at"], self.clock() + 200)   # the second failure

    def test_short_fault_fences_one_tenant_to_the_second_and_is_swept(self):
        self.b.record(CONN, "m", "t", limited())
        self.clock.advance(100)
        self.assertEqual(self.b.record(CONN, "m", "t", {"code": c.SHORT_FAULT}, self.probe()), "probe_released")
        self.clock.advance(19)
        self.assertEqual(self.b.admit(CONN, "m", "t"), {"admitted": False, "code": c.SHORT_FAULT, "probe": None,
                                                        "retry_at": self.clock() + 1, "key": "short_fault:m"})
        self.b.record(CONN, "m", "other", {"code": None}, self.b.admit(CONN, "m", "other")["probe"])
        self.assertEqual(self.b.state(CONN), "closed")   # another tenant was not held, and its probe closed the key
        self.clock.advance(1)
        self.assertTrue(self.b.admit(CONN, "m", "t")["admitted"])   # the fault ends on the second
        for tenant in range(50):
            self.b.record(CONN, "m", f"gone-{tenant}", {"code": c.SHORT_FAULT})
        self.clock.advance(20)
        self.assertEqual(self.b.record(CONN, "m", "live", {"code": c.SHORT_FAULT}), "short_fault")
        self.assertEqual(list(self.b._short), [(CONN, "m", "live")])

    def test_a_family_bucket_fences_its_family_and_nothing_else(self):
        self.b.record(CONN, "x", "t", limited("model", "opus"))
        for model in ("opus", "claude-opus-4", "Claude-OPUS-5"):
            self.assertEqual(self.b.admit(CONN, model, "t")["key"], f"{CONN}#model:opus", model)
        for conn, model in ((CONN, "claude-sonnet-5"), (CONN, "x"), ("subscription:B", "opus")):
            self.assertTrue(self.b.admit(conn, model, "t")["admitted"], (conn, model))

    def test_reset_clears_exactly_what_it_names(self):
        pairs = [(conn, model) for conn in (CONN, "subscription:B") for model in ("m", "n")]
        for conn, model in pairs:
            for outcome in (limited("model", model), {"code": c.SHORT_FAULT}):
                self.b.record(conn, model, "t", outcome)
        for model, want in (("m", [None] + [c.BREAKER_OPEN] * 3), (None, [None, None] + [c.BREAKER_OPEN] * 2)):
            self.b.reset(CONN, model)
            self.assertEqual([self.b.admit(*pair, "t")["code"] for pair in pairs], want)


class ContentionContracts(unittest.TestCase):
    def tearDown(self):
        if sysconfig.get_config_var("Py_GIL_DISABLED") and sys.flags.gil != 1:
            self.assertIs(sys._is_gil_enabled(), False)   # the threads above ran truly in parallel

    def test_contended_recovery_gives_one_probe_and_books_it_once(self):
        clock, seen = FakeClock(), set()
        b = ConnectionBreaker(clock, cooldown_s=100)
        b.record(CONN, "m", "t", limited())
        clock.advance(100)
        freed = "probe_released"
        for code, effect in ((c.DEADLINE_EXCEEDED, freed), (c.ENGINE_ERROR, freed), (None, "closed")):
            got = gang(12, lambda i: b.admit(CONN, "m", f"t{i}"))
            tokens = [g["probe"] for g in got if g["admitted"]]
            self.assertEqual((len(tokens), [g["code"] for g in got].count(c.PROBE_IN_FLIGHT)), (1, 11))
            effects = gang(12, lambda i: b.record(CONN, "m", f"t{i}", {"code": code}, tokens[0]))
            self.assertEqual(sorted(effects), sorted([effect] + ["none"] * 11))
            seen.update(tokens)
        self.assertEqual(len(seen), 3)
        self.assertEqual([g["probe"] for g in gang(12, lambda i: b.admit(CONN, "m", "t"))], [None] * 12)

    def test_every_breaker_transition_holds_the_one_lock(self):
        clock = Overlap(0.0)
        b = ConnectionBreaker(clock)
        b.record(CONN, "m", "t", limited())
        for call, args in ((b.admit, ("m", "t")), (b.record, ("m", "t", limited())), (b.state, ())):
            gang(2, lambda i: call(CONN, *args))
        self.assertFalse(clock.met.is_set())

    def test_threads_sharing_a_head_a_history_cache_and_a_ledger_match_serial_plans(self):
        compiled, cache = pcp.compile_head(head(), settings=LOOSE), pcp.HistoryCache()
        ledger, serial = pcp.CacheLedger(MATCHING, LOOSE), pcp.CacheLedger(MATCHING, LOOSE)

        def work(i):   # even threads extend one shared history; odd ones each their own
            plans = []
            for turn in range(10):
                bodies = [body for _kind, body in hist(turn, f"own {i % 2 * i}")]
                plans.append(pcp.plan_request_with_head(MATCHING, compiled, bodies, TAIL, history_cache=cache))
                ledger.observe_with_head(plans[-1], compiled, history_cache=cache)
            return plans

        for i, plans in enumerate(gang(8, work)):
            want = [pcp.plan_request(MATCHING, head() + hist(turn, f"own {i % 2 * i}") + TAIL, settings=LOOSE)
                    for turn in range(10)]
            self.assertEqual(plans, want)
            for plan in want:
                serial.observe(plan)
        self.assertEqual((set(ledger._records), ledger.request_bytes), (set(serial._records), serial.request_bytes))

    def test_the_ledger_counts_under_one_lock(self):
        ledger, plan = pcp.CacheLedger(MARKED, LOOSE), pcp.plan_request(MARKED, head(), settings=LOOSE)
        with mock.patch.object(pcp, "estimated_tokens", Overlap(7)) as spy:
            gang(3, lambda i: ledger.observe(plan))
        self.assertFalse(spy.met.is_set())
        self.assertEqual((ledger.turns, ledger.hits, ledger.request_tokens), (3, 2, 21))


class CachePlanContracts(unittest.TestCase):
    def plan(self, blocks, profile=MARKED, settings=LOOSE, **kw):
        return pcp.plan_request(profile, blocks, settings=settings, **kw)

    def test_block_order_never_changes_a_plan_and_anchors_are_plain_digests(self):
        rules, rest = [b for b in head() if b[0] == "policy"], [b for b in head() if b[0] != "policy"] + TAIL
        want = self.plan(head() + TAIL)
        for seed in range(12):
            self.assertEqual(self.plan(rules + random.Random(seed).sample(rest, len(rest))), want, seed)
        plan = self.plan(head() + hist(3) + TAIL)
        data, ends = plan.prompt.data, [sum(map(len, plan.prompt.tiers[:n])) for n in (1, 2, 3)]
        digests = [hashlib.sha256(b"recursion.cache_anchor.v1\x00" + data[:e]).hexdigest() for e in ends]
        self.assertEqual(plan.anchors, tuple(zip(("static", "pinned", "history"), ends, digests)))
        self.assertEqual((plan.head_sha256, plan.request_bytes, plan.request_tokens),
                         (digests[2], len(data), (len(data) + 3) // 4))
        self.assertIn(b'"required":["mode","path"]', data)
        self.assertEqual(pcp.boundaries(plan.prompt), tuple(i + 1 for i, b in enumerate(plan.prompt.stable) if b == 10))

    def test_a_change_invalidates_its_own_tier_and_those_after_it_only(self):
        base = self.plan(head() + hist(3) + TAIL)
        for name, blocks, want in (
                ("system", head(system="other") + hist(3) + TAIL, (True, True, True)),
                ("tool", head(tools=("read",)) + hist(3) + TAIL, (True, True, True)),
                ("rule order", head(rules=("r2", "r1")) + hist(3) + TAIL, (False, True, True)),
                ("fact", head(facts=(("repo", "y"), ("lang", "py"))) + hist(3) + TAIL, (False, True, True)),
                ("history edit", head() + hist(3, "edited") + TAIL, (False, False, True)),
                ("history append", head() + hist(4) + TAIL, (False, False, True)),
                ("tail", head() + hist(3) + [("turn", "stop")], (False, False, False))):
            with self.subTest(name):
                plan = self.plan(blocks)
                self.assertEqual(tuple(a != b for a, b in zip(base.anchors, plan.anchors)), want)
                self.assertNotEqual(plan.prompt.data, base.prompt.data)
        self.assertTrue(self.plan(head() + hist(4)).prompt.stable.startswith(base.prompt.stable))

    def test_marks_are_the_deepest_ends_within_both_budgets(self):
        for count in (0, 2):
            ends = sorted({a.end for a in self.plan(head() + hist(count)).anchors})
            self.assertEqual(len(ends), 3 if count else 2)   # an empty history adds no second mark at one offset
            for floor, want in ((ends[0], ends), (ends[0] + 1, ends[1:])):
                tight = pcp.PlanSettings(min_anchor_tokens=floor, bytes_per_token=1)
                self.assertEqual(self.plan(head() + hist(count), settings=tight).marks, tuple(want))
            for offered in range(5):
                for asked in (None, 0, 1, 2, 8):
                    room = offered if asked is None else min(offered, asked)
                    plan = self.plan(head() + hist(count), MARKED._replace(max_breakpoints=offered),
                                     LOOSE._replace(max_breakpoints=asked))
                    self.assertEqual(plan.marks, tuple(ends[-room:]) if room else (), (count, offered, asked))

    def test_a_compiled_head_plans_the_same_request_as_the_long_road(self):
        compiled = pcp.compile_head(head(), epoch=(1, 2, 3), settings=LOOSE)
        for profile in (MARKED, *sp.PROFILES):
            for count, epoch in ((0, None), (3, None), (3, (4, 5, 6))):
                got = pcp.plan_request_with_head(profile, compiled, [b for _k, b in hist(count)], TAIL, epoch=epoch)
                self.assertEqual(got, self.plan(head() + hist(count) + TAIL, profile, epoch=epoch or (1, 2, 3)))
        for blocks in (head() + hist(1), head() + TAIL, head()[1:], head()[:1] * 2, head("at 2026-12-29 08:00")):
            with self.assertRaises(ValueError):
                pcp.compile_head(blocks)

    def test_a_history_cache_never_serves_another_generation(self):
        compiled, cache, fork = pcp.compile_head(head(), settings=LOOSE), pcp.HistoryCache(), pcp.HistoryCache()
        plans = []
        for texts, used in (("ab", cache), ("abc", cache), ("abd", fork), ("xbcd", cache)):
            request_args = (MATCHING, compiled, [{"text": t} for t in texts])
            plans.append(pcp.plan_request_with_head(*request_args, history_cache=used))
            self.assertEqual(plans[-1], pcp.plan_request_with_head(*request_args), texts)
            fork._state = fork._state or cache._state   # a second reader keeps, then extends, the "ab" snapshot
        plain, fast = pcp.CacheLedger(MATCHING), pcp.CacheLedger(MATCHING)
        self.assertEqual(plain.observe(plans[0]), fast.observe_with_head(plans[0], compiled, history_cache=cache))
        self.assertEqual(plain._records, fast._records)

    def test_ledger_reads_back_exactly_its_lookback_window(self):
        first = self.plan(head() + hist(2))
        for added, want in ((0, first.anchors[2].end), (3, first.anchors[2].end), (4, first.anchors[1].end)):
            ledger = pcp.CacheLedger(MARKED, LOOSE._replace(lookback_blocks=3))
            got = [ledger.observe(first), ledger.observe(self.plan(head() + hist(2 + added)))]
            self.assertEqual(got, [0, want], added)

    def test_ledger_drops_the_least_recently_used_record_and_refuses_foreign_plans(self):
        one_mark = MARKED._replace(max_breakpoints=1)
        a, b, d = (self.plan(head(system=s), one_mark) for s in "abd")
        ledger = pcp.CacheLedger(one_mark, LOOSE._replace(max_ledger_records=2))
        self.assertEqual([ledger.observe(p) > 0 for p in (a, b, a, d, a, b)], [False, False, True, False, True, False])
        for change in ({"marks": (0,)}, {"marks": (a.marks[0] + 1,)}, {"marks": (True,)}, {"profile_id": "other"}):
            with self.subTest(change), self.assertRaises(ValueError):
                ledger.observe(a._replace(**change))
        self.assertEqual((ledger.evictions, ledger.report()["records"], ledger.turns), (2, 2, 6))


class ServingProfileContracts(unittest.TestCase):
    PROMPT = sp.compile_prompt(system="s", tools=[], facts={}, rules=["r"], history=[{"text": "h"}], tail={})

    def test_shipped_profiles_are_coherent_and_read_only(self):
        for key, p in sp.PROFILES.items():
            self.assertEqual(p.profile_id, key)
            self.assertTrue(p.serving_stack in sp.STACKS and p.ttl_lifetime in sp.TTL_LIFETIMES)
            self.assertEqual(p.max_breakpoints > 0, p.cache_mode in ("explicit_lookback", "pinned_handle"))
            self.assertEqual(p.lookback_blocks > 0, p.cache_mode == "explicit_lookback")
            self.assertEqual(p.holdback_tokens, 0 if p.serving_stack == "byok_api" else 1)
            self.assertTrue(p.min_tokens >= p.block_tokens >= 1 and p.block_bytes >= 1 and p.cache_ttl_s >= 1)
        with self.assertRaises(TypeError):
            sp.PROFILES["new"] = MARKED

    def test_a_partner_profile_needs_opt_in_and_an_exact_attestation(self):
        name, base = "sglang_radix_v1", sp.PROFILES["sglang_radix_v1"]
        exact = sp.ProviderAttestation(base)
        self.assertIs(sp.validated_partner_profile(opt_in=True, requested=name, attestation=exact), base)
        profiles = [base._replace(**{f: "other" if isinstance(v, str) else v + 1}) for f, v in base._asdict().items()]
        changes = [{"profile": p} for p in (*profiles, base._replace(min_tokens=True), tuple(base))]
        changes += [{f: "v2"} for f in ("protocol", "affinity", "telemetry", "stable_prefix", "tail_after_prefix")]
        for opt_in, requested, attestation in ((1, name, exact), (False, name, exact), (True, "vllm_apc_v1", exact),
                                               *((True, name, exact._replace(**ch)) for ch in changes)):
            with self.subTest(attestation=attestation, opt_in=opt_in), self.assertRaises(PermissionError):
                sp.validated_partner_profile(opt_in=opt_in, requested=requested, attestation=attestation)


class FleetDriverContracts(unittest.TestCase):
    def test_argv_and_env_hold_the_route_credential_alone(self):
        for adapter, name, argv in ((fd.GrokAdapter, "XAI_API_KEY", "grok run --output-format json"),
                                    (fd.GeminiCliAdapter, "GEMINI_API_KEY", "gemini --output-format stream-json"),
                                    (fd.DevinAdapter, "DEVIN_API_KEY", "devin run --output-format json")):
            for fields, extra in (({}, {}), ({"kind": "api_key", "credential_env": name}, {name: f"login-A/{name}"})):
                _, launcher, _ = drive(adapter, [{"type": "result", "text": "x"}], **fields)
                self.assertEqual([(call["argv"], call["env"]) for call in launcher.calls],
                                 [([*argv.split(), "--model", "m1"], {"PATH": "p", "HOME": "h", **extra})])
            for fields in ({"kind": "api_key", "credential_env": "OPENAI_API_KEY"}, {"kind": "passthrough"},
                           *({"model": m} for m in ("", "-m", "a b", "a\x00", "\ud800", "m" * 257))):
                result, launcher, _ = drive(adapter, [{"type": "result"}], **fields)
                self.assertEqual((result["code"], launcher.calls), (c.LAUNCH_REFUSED, []), fields)

    def test_errors_normalize_by_type_first_and_never_quote_the_engine(self):
        for fields, code, detail in (
                ({"error": {"type": "rate_limit"}}, c.PLAN_LIMIT, "typed limit"),
                ({"error": "usage_limit_exceeded", "status": 401}, c.PLAN_LIMIT, "typed limit"),
                ({"error": {"type": "unauthorized", "message": "quota exhausted"}}, c.AUTH_FAILED, "unauthorized"),
                ({"error": {"type": "secret", "status": 401}}, c.AUTH_FAILED, "401"),
                ({"error": {"message": "Quota exhausted: secret"}}, c.SHORT_FAULT, "untyped quota-like text on m1"),
                ({"error": {"code": "overloaded"}}, c.ENGINE_ERROR, "overloaded"),
                ({"error": {"type": "secret", "message": "secret"}}, c.ENGINE_ERROR, "error")):
            for kind in ("result", "error"):   # an error line is judged when the child then just exits
                result, _, _ = drive(fd.GrokAdapter, [{"type": kind, **fields}])
                late = "exit after limit" if kind == "error" and code == c.PLAN_LIMIT else detail
                self.assertEqual((result["code"], result["detail"]), (code, late), fields)
                self.assertNotIn("secret", json.dumps(result))

    def test_typed_limits_land_on_the_breaker_clock_and_the_named_bucket(self):
        wall = FakeClock()() + SKEW
        for fields, wait in (({"resets_at": wall + 90}, 90), ({"resetsAt": wall + 90, "retry_after_s": 5}, 90),
                             ({"retry_after_s": 45}, 45), ({"error": {"retry_after_s": 7}, "retry_after_s": 45}, 7),
                             ({"resets_at": wall}, None), ({"retry_after_s": 0}, None), ({"retry_after_s": True}, None),
                             ({"retry_after_s": "45"}, None), ({}, None)):
            result, _, start = drive(fd.GrokAdapter, [{"type": "result", "status": 429, **fields}])
            self.assertEqual(result["limit"], {"scope": "connection", "model": None, "source": "grok.error",
                                               "reset_at": None if wait is None else start + wait}, fields)
        notice = {"type": "rate_limit", "status": "rejected", "retry_after_s": 30}
        for fields, scope, model in (({"scope": "model", "model": "g4"}, "model", "g4"),
                                     ({"scope": "model"}, "connection", None), ({"model": "g4"}, "connection", None)):
            result, _, start = drive(fd.GrokAdapter, [{**notice, **fields}, {"type": "result", "status": 429}])
            self.assertEqual(result["limit"], {"scope": scope, "model": model, "source": "grok.rate_limit",
                                               "reset_at": start + 30})   # a later 429 with no reset keeps this one
        self.assertIsNone(drive(fd.GrokAdapter, [{**notice, "status": "allowed"}, {"type": "agent_end"}])[0]["code"])

    def test_answer_text_is_assembled_once_and_never_classified(self):
        pi = {"role": "assistant", "content": [{"type": "text", "text": "ab"}, {"type": "image", "text": "no"}]}
        delta = {"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "delta": "ab"}}
        item = {"type": "item.completed", "item": {"type": "agent_message", "text": "ab"}}
        whole, done = {"type": "message", **pi}, {"type": "result", "status": "success", "text": "unused"}
        last, final = {"type": "message_end", "message": pi}, {"type": "agent_end"}
        for frames, want in (
                ([{"type": "delta", "text": "429 "}, {"type": "text", "text": "rate limit"}, done], "429 rate limit"),
                ([{"type": "text", "text": "ab"}, whole, done], "ab"),
                ([{**whole, "role": "user", "content": "no"}, whole, done], "ab"),
                ([item, {"type": "turn.completed"}], "ab"), ([delta, last, final], "ab"),
                ([last, {"type": "turn_end", "message": pi}, final], "ab"), ([{**final, "messages": [pi]}], "ab"),
                ([{"type": "result", "result": "ab"}], "ab")):
            result, launcher, _ = drive(fd.GrokAdapter, frames)
            self.assertEqual((result["code"], result["text"]), (None, want), frames)
            self.assertEqual(launcher.processes[0].sent,
                             [{"type": "user", "request_id": "r1", "model": "m1", "prompt": "hello"}])

    def test_usage_keeps_what_is_known_apart_from_what_is_a_floor(self):
        for raw, out, quality in (
                ({"output": 5, "reasoning": 3}, 8, "known"), ({"output_tokens": 5}, 5, "lower_bound"),
                ({"output": 2 ** 53 - 1, "thoughts": 1}, 2 ** 53 - 1, "lower_bound"),
                ({"output": 0, "reasoning": 0}, 0, "lower_bound"), ({"output": -1, "input": 4}, None, "unknown"),
                ({"output": True, "input": 4}, None, "unknown")):
            got = fd.usage_event_from_dict("grok", raw, CONN, "m1")["data"]["spans"]["turn"]["output_tokens"]
            self.assertEqual((got["value"], got["quality"]), (out, quality), raw)
        for empty in ({}, {"input": "9", "cost_usd": -1}, {"cost": float("inf")}, None):
            self.assertIsNone(fd.usage_event_from_dict("grok", empty, CONN, "m1"))


class CodexContracts(unittest.TestCase):
    def test_one_turn_speaks_the_exact_transcript(self):
        script = codex_script("two", notes=[
            {"id": 9, "method": "approve", "params": {}},
            {"method": "item/completed", "params": {"item": {"type": "reasoning", "text": "no"}}},
            {"method": "turn/completed", "params": {"turn": {"id": "other", "status": "failed"}}}])
        result, launcher, _ = drive(cx.CodexAdapter, script)
        self.assertEqual((result["code"], result["text"], launcher.processes[0].stdin_closed), (None, "two", True))
        self.assertEqual(launcher.processes[0].sent, [
            {"id": 1, "method": "initialize", "params": {"clientInfo": {"name": "recursion", "version": "0"}}},
            {"method": "initialized"}, {"id": 2, "method": "account/rateLimits/read", "params": {}},
            {"id": 3, "method": "thread/start", "params": {"model": "m1"}},
            {"id": 4, "method": "turn/start", "params": {
                "threadId": "th-1", "input": [{"type": "text", "text": "hello"}]}},
            {"id": 9, "error": {"code": -32601, "message": "unsupported"}}])
        self.assertEqual(launcher.calls[0]["argv"], ["codex", "-c", "check_for_update_on_startup=false", "app-server"])
        self.assertEqual(launcher.calls[0]["env"], {"PATH": "p", "HOME": "h", "CODEX_HOME": "ch"})
        early = drive(cx.CodexAdapter, [*script[:3], script[-1], script[3]])[0]   # it ends before turn/start's answer
        token, _, _ = drive(cx.CodexAdapter, script, kind="api_key", credential_env="CODEX_ACCESS_TOKEN")
        self.assertEqual((early["code"], token["code"]), (None, c.LAUNCH_REFUSED))   # a sign-in token is no API key

    def test_an_exhausted_window_stops_before_the_turn_with_the_latest_reset(self):
        def window(used, wait):
            return {"usedPercent": used, "resetsAt": wait if wait is True else int(FakeClock()() + SKEW + wait)}

        for limits, model, wait in (({"primary": window(100, 50), "secondary": window(99.9, 900)}, None, 50),
                                    ({"primary": window(100, 50), "secondary": window(120, 70)}, None, 70),
                                    ({"limitId": "bucket", "secondary": window(100, 50)}, "bucket", 50),
                                    ({"limitId": "codex", "primary": window(100, True)}, None, None)):
            result, launcher, start = drive(cx.CodexAdapter, codex_script(limits=limits))
            self.assertEqual(result["limit"], {
                "scope": "model" if model else "connection", "model": model,
                "source": "codex.account/rateLimits/read", "reset_at": None if wait is None else start + wait})
            self.assertEqual(launcher.processes[0].sent[-1]["id"], 2)

    def test_turn_errors_normalize_and_never_quote_the_engine(self):
        words, spent = "unauthorized", [{"method": "account/rateLimits/updated", "params": {"rateLimits": {
            "primary": {"usedPercent": used}}}} for used in (100, 5)]   # a later healthy update clears nothing
        for error, notes, code, detail in (
                ({"codexErrorInfo": "usageLimitExceeded"}, [], c.PLAN_LIMIT, "typed limit"),
                ({"codexErrorInfo": {}, "data": {"codexErrorInfo": words}}, spent, c.AUTH_FAILED, words),
                ({"codexErrorInfo": {"badRequest": {"x": 1}}, "message": "secret"}, [], c.ENGINE_ERROR, "badRequest"),
                ({"message": "secret"}, spent, c.PLAN_LIMIT, "typed limit"),
                ({"message": "Usage Limit secret"}, [], c.SHORT_FAULT, "untyped quota-like text on m1"),
                ({"codexErrorInfo": "secret", "code": -7}, [], c.ENGINE_ERROR, "-7"),
                (None, spent, c.PLAN_LIMIT, "exit after limit"),
                (None, [], c.ENGINE_EXITED, "stdout closed before turn/completed")):
            script = codex_script(notes=notes, turn={"id": "tu-1", "status": "failed", "error": error})
            result, _, _ = drive(cx.CodexAdapter, script if error else script[:-2])   # no error: the child exits
            self.assertEqual((result["code"], result["detail"]), (code, detail), error)
            self.assertNotIn("secret", json.dumps(result))


class OpenCodeContracts(unittest.TestCase):
    @staticmethod
    def failed(status=429, name="APIError", message="m", **headers):
        headers = {k.replace("_", "-"): v for k, v in headers.items()}
        return json.dumps({"type": "error", "error": {"name": name, "data": {
            "message": message, "statusCode": status, "responseHeaders": headers}}})

    def end(self, lines, exit_code=0):
        parser = oc.Parser(connection_id="api_key:k", model="p/m", wall=lambda: WALL, clock=lambda: 50.0)
        drafts = sum(map(parser.feed, lines), [])
        parser.end(exit_code)
        return parser.route_result("r"), [d["payload"]["reset_at"] for d in drafts if d["type"] == "limit"]

    def test_retry_hints_become_one_reset_on_both_clocks(self):
        for headers, wait, stamp in (
                ({"Retry_After_Ms": "1500", "retry_after": "9"}, 1.5, "00:00:01.500"),
                ({"retry_after_ms": "-1", "retry_after": "9"}, None, None),
                ({"retry_after_ms": "soon", "retry_after": "12s"}, 12.0, "00:00:12.000"),
                ({"retry_after": "0"}, None, None), ({"retry_after": "9e15"}, None, None), ({}, None, None),
                ({"retry_after": "Tue, 29 Dec 2026 01:01:00 +0100"}, 60.0, "00:01:00.000"),
                ({"retry_after": "Tuesday, 29-Dec-26 00:01:00 GMT"}, 60.0, "00:01:00.000"),
                ({"retry_after": "Tue, 29 Dec 2026 00:01:00"}, None, None),   # no zone, then a day that is past
                ({"retry_after": "Mon, 28 Dec 2026 00:00:00 GMT"}, None, None)):
            result, stamps = self.end([self.failed(**headers)])
            self.assertEqual(stamps, [stamp and f"2026-12-29T{stamp}Z"], headers)
            self.assertEqual((result["code"], result["limit"]), (c.PLAN_LIMIT, {
                "scope": "connection", "model": None, "source": "opencode.error.data.statusCode",
                "reset_at": None if wait is None else 50.0 + wait}))
        result, stamps = self.end(['{"type":"error","error":{"type":"x","status":429,"retryAfterMs":0.25}}'])
        self.assertEqual(stamps, ["2026-12-29T00:00:00.001Z"])   # rounded up: never earlier than the vendor asked

    def test_the_outcome_ranks_limit_sign_in_quota_text_error_then_exit(self):
        plain, quota = self.failed(500, message="secret"), self.failed(503, "secret", "Too many requests")
        auth = self.failed(401, "ProviderAuthError")
        for lines, exit_code, code, detail in (
                ([quota, auth, self.failed()], 1, c.PLAN_LIMIT, "status 429 without a reset"),
                ([quota, auth], 0, c.AUTH_FAILED, "ProviderAuthError"),
                ([plain, quota], 1, c.SHORT_FAULT, "APIError status 500: untyped quota-like text"),
                ([quota], 1, c.SHORT_FAULT, "error status 503: untyped quota-like text"),
                ([plain], 0, c.ENGINE_ERROR, "APIError status 500"),
                ([self.failed("429")], 1, c.ENGINE_ERROR, "APIError"), ([], 0, None, ""),
                ([], None, c.ENGINE_EXITED, "no exit status"),
                ([], -9, c.ENGINE_EXITED, "exit -9 without a typed error")):
            result, _ = self.end(lines, exit_code)
            self.assertEqual((result["code"], result["detail"]), (code, detail))

    def test_a_drive_sends_the_prompt_raw_and_its_limit_opens_the_breaker(self):
        class Child(FakeProcess):
            exit_code, send = 0, lambda self, line: self.sent.append(line)

        clock, asked = FakeClock(), request(engine="opencode", model="p/m", prompt="--not json")
        clocks = {"clock": clock, "wall_clock": lambda: WALL}
        for script, code in ((["noise", self.failed(retry_after="30")], c.PLAN_LIMIT),
                             ([{"type": "text", "part": {"text": "ab"}}], None)):
            child, b = Child(script), ConnectionBreaker(clock)
            result = fd.drive_opencode(child, asked, clock() + 60, [], **clocks)
            self.assertEqual((result["code"], child.sent, child.stdin_closed), (code, ["--not json"], True))
            b.record(CONN, "p/m", "t", result)
            self.assertEqual(b.admit(CONN, "p/m", "u")["retry_at"], None if code is None else clock() + 30)
        with self.assertRaises(_Protocol):
            fd.drive_opencode(Child(["noise"]), asked, clock() + 60, [], **clocks)
