"""Contracts of the route breaker, the cache plan, the serving profiles and the engine adapters.

Each case pins an exact bound or value that the suites beside this file leave open: the backoff ladder, probe
leases and stale tokens, mark budgets, ledger recency, leap seconds, and what a typed vendor limit becomes. Engines
are the scripted doubles of ``fakes``: no process, socket or network. Threads are joined before a case returns.
"""

from __future__ import annotations

import threading
import unittest

from recursion_core.control.methods import canonical_text
from recursion_core.routes import contract as c
from recursion_core.routes import prompt_cache_plan as pcp
from recursion_core.routes import serving_profile as sp
from recursion_core.routes import usage as u
from recursion_core.routes.breaker import CLOSED, HALF_OPEN, OPEN, ConnectionBreaker
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.codex import CodexAdapter
from recursion_core.routes.engines import EngineTable, EngineTableError
from recursion_core.routes.engines._loop_helpers import TurnUsageAccumulator
from recursion_core.routes.tests import fakes

THREADS = 8
JOIN_S = 30.0
CONN = "subscription:login-A"
WALL = 1_790_000_000.0  # Unix seconds, far from the breaker clock on purpose
LOOSE = pcp.PlanSettings(min_anchor_tokens=0)


def race(work) -> list:
    """Run ``work(index)`` on THREADS threads released together; their results in index order."""

    gate = threading.Barrier(THREADS)
    results: list = [None] * THREADS
    errors: list[BaseException] = []

    def body(index: int) -> None:
        try:
            gate.wait(JOIN_S)
            results[index] = work(index)
        except BaseException as err:  # noqa: BLE001 - reported on the test's own thread below
            errors.append(err)

    threads = [threading.Thread(target=body, args=(index,), daemon=True) for index in range(THREADS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(JOIN_S)
    if errors or any(thread.is_alive() for thread in threads):
        raise AssertionError(f"threads failed or did not end: {errors!r}")
    return results


def limited(scope: str = "connection", model: str | None = None, reset_at: float | None = None) -> dict:
    return {"code": c.PLAN_LIMIT, "limit": c.limit_signal(scope, "test.typed", model=model, reset_at=reset_at)}


class ContractCase(unittest.TestCase):
    def accepted(self, work):
        """The value of ``work()``; a refusal or an overflow is this case's failure, not an error."""

        try:
            return work()
        except (ValueError, OverflowError) as err:
            self.fail(f"refused at an inclusive bound: {err!r}")


class BreakerContracts(ContractCase):
    def setUp(self) -> None:
        self.clock = fakes.FakeClock(5_000.0)
        self.breaker = ConnectionBreaker(self.clock, cooldown_s=10.0, max_cooldown_s=100, max_open_s=1_000,
                                         probe_lease_s=20, short_fault_s=6, probe_grace_s=3)

    def fail_next_probe(self) -> float:
        """Admit the probe that is due, end it at a limit, and give the cooldown that follows."""

        verdict = self.breaker.admit(CONN, "m", "t")
        self.assertTrue(verdict["admitted"], verdict)
        self.assertIsNotNone(verdict["probe"])
        outcome = limited()
        self.assertEqual("opened", self.breaker.record(CONN, "m", "t", outcome, verdict["probe"]))
        return outcome["retry_at"] - self.clock()

    def test_failed_probes_double_the_cooldown_to_its_cap_and_a_success_starts_over(self) -> None:
        first = limited()
        self.breaker.record(CONN, "m", "t", first)
        ladder = [first["retry_at"] - self.clock()]
        for _ in range(5):
            self.clock.advance(ladder[-1])
            ladder.append(self.fail_next_probe())
        self.assertEqual([10, 20, 40, 80, 100, 100], ladder)
        for _ in range(1_050):  # past the exponent a float can hold
            self.clock.advance(100)
            cooldown = self.accepted(self.fail_next_probe)
        self.assertEqual(100, cooldown)
        self.clock.advance(100)
        probe = self.breaker.admit(CONN, "m", "t")["probe"]
        self.assertEqual("closed", self.breaker.record(CONN, "m", "t", {"code": None}, probe))
        self.assertIsNone(self.breaker.admit(CONN, "m", "t")["probe"])
        again = limited()
        self.breaker.record(CONN, "m", "t", again)
        self.assertEqual(10, again["retry_at"] - self.clock())

    def test_a_reset_counts_only_when_it_is_ahead_and_is_capped(self) -> None:
        now = self.clock()
        for name, reset_at, opens_for, told in (
            ("past", now - 1, 10, True), ("this instant", now, 10, True), ("ahead", now + 1, 1, False),
            ("at the cap", now + 1_000, 1_000, False), ("past the cap", now + 1_001, 1_000, True),
        ):
            with self.subTest(name):
                outcome = limited(reset_at=reset_at)
                self.breaker.record(name, "m", "t", outcome)
                self.assertEqual(now + opens_for, self.breaker.admit(name, "m", "t")["retry_at"])
                # The outcome is annotated only when the breaker's time is not the vendor's own.
                self.assertEqual(now + opens_for if told else None, outcome.get("retry_at"))

    def test_an_operator_reset_reaches_only_what_it_names(self) -> None:
        def book() -> None:
            for conn in (CONN, "api_key:K"):
                self.breaker.record(conn, "m1", "t", limited("model", "m1"))
                self.breaker.record(conn, "m2", "t", limited("model", "m2"))
                self.breaker.record(conn, "m3", "t", {"code": c.SHORT_FAULT})

        def codes(conn: str) -> list:
            return [self.breaker.admit(conn, model, "t")["code"] for model in ("m1", "m2", "m3")]

        fenced = [c.BREAKER_OPEN, c.BREAKER_OPEN, c.SHORT_FAULT]
        book()
        self.assertEqual(fenced, codes(CONN))
        self.breaker.reset(CONN, "m1")
        self.assertEqual([None, c.BREAKER_OPEN, c.SHORT_FAULT], codes(CONN))
        self.breaker.reset(CONN, "m3")
        self.assertEqual([None, c.BREAKER_OPEN, None], codes(CONN))
        book()
        self.breaker.reset(CONN)
        self.assertEqual([None, None, None], codes(CONN))
        self.assertEqual(fenced, codes("api_key:K"))

    def test_a_probe_that_outlived_its_lease_cannot_settle_the_next_one(self) -> None:
        self.breaker.record(CONN, "m", "t", limited())
        self.clock.advance(10)
        old = self.breaker.admit(CONN, "m", "t")["probe"]
        self.clock.advance(20)
        new = self.breaker.admit(CONN, "m", "t")["probe"]
        self.assertNotIn(None, (old, new))
        self.assertNotEqual(old, new)
        for late in ({"code": None}, {"code": c.ENGINE_ERROR}):
            self.assertEqual("none", self.breaker.record(CONN, "m", "t", late, old))
            self.assertEqual(c.PROBE_IN_FLIGHT, self.breaker.admit(CONN, "m", "t")["code"])
        self.assertEqual("probe_released", self.breaker.record(CONN, "m", "t", {"code": c.ENGINE_ERROR}, new))
        last = self.breaker.admit(CONN, "m", "t")["probe"]
        self.assertEqual("closed", self.breaker.record(CONN, "m", "t", {"code": None}, last))
        self.assertEqual(CLOSED, self.breaker.state(CONN))

    def test_the_state_view_follows_the_clock_and_a_lease_ends_when_it_says(self) -> None:
        self.assertEqual(CLOSED, self.breaker.state(CONN))
        self.breaker.record(CONN, "m", "t", limited())
        self.clock.advance(9.5)
        self.assertEqual(OPEN, self.breaker.state(CONN))
        self.clock.advance(0.5)
        self.assertEqual(HALF_OPEN, self.breaker.state(CONN))
        for deadline_s, lease in ((None, 20), (50, 53)):
            self.assertIsNotNone(self.breaker.admit(CONN, "m", "t", deadline_s=deadline_s)["probe"])
            refused = self.breaker.admit(CONN, "m", "other")
            self.assertEqual((False, c.PROBE_IN_FLIGHT, self.clock() + lease, CONN),
                             tuple(refused[key] for key in ("admitted", "code", "retry_at", "key")))
            self.clock.advance(lease)

    def test_a_family_bucket_fences_every_spelling_of_that_family_only(self) -> None:
        self.breaker.record(CONN, "claude-opus-4", "t", limited("model", "opus"))
        for model in ("claude-opus-4", "Claude-OPUS-5", "opus"):
            refused = self.breaker.admit(CONN, model, "t")
            self.assertEqual((c.BREAKER_OPEN, f"{CONN}#model:opus"), (refused["code"], refused["key"]), model)
        self.assertTrue(self.breaker.admit(CONN, "claude-sonnet-4", "t")["admitted"])
        self.assertTrue(self.breaker.admit("subscription:login-B", "claude-opus-4", "t")["admitted"])
        self.assertEqual((OPEN, CLOSED), (self.breaker.state(CONN, "opus"), self.breaker.state(CONN)))

    def test_eight_threads_lease_one_probe_per_connection_and_no_token_twice(self) -> None:
        conns = [f"subscription:{index}" for index in range(THREADS)]
        tokens: list[str] = []
        for _ in range(20):
            for conn in conns:
                self.breaker.record(conn, "m", "t", limited())
            self.clock.advance(10)
            verdicts = race(lambda index: [self.breaker.admit(conn, "m", f"t{index}")
                                           for conn in conns[index:] + conns[:index]])
            flat = [verdict for row in verdicts for verdict in row]
            leased = {verdict["key"]: verdict["probe"] for verdict in flat if verdict["admitted"]}
            self.assertEqual(sorted(conns), sorted(leased))
            self.assertEqual(THREADS, sum(verdict["admitted"] for verdict in flat))
            self.assertEqual({c.PROBE_IN_FLIGHT}, {v["code"] for v in flat if not v["admitted"]})
            tokens += leased.values()
            effects = race(lambda i: self.breaker.record(conns[i], "m", "t", {"code": None}, leased[conns[i]]))
            self.assertEqual(["closed"] * THREADS, effects)
        self.assertEqual(20 * THREADS, len(set(tokens)))


class CachePlanContracts(ContractCase):
    HEAD = (("system", "You are the core loop."), ("policy", "Answer in one line."), ("fact", ("repo", "demo")))

    def test_marks_are_the_deepest_tier_ends_within_both_budgets(self) -> None:
        for profile in sp.PROFILES.values():
            for asked in (None, 0, 1, 2, 3, 8):
                with self.subTest(profile=profile.profile_id, asked=asked):
                    settings = LOOSE._replace(max_breakpoints=asked)
                    plan = pcp.plan_request(profile, (*self.HEAD, ("history", {"role": "user", "content": "hi"}),
                                                      ("turn", "go")), settings=settings)
                    ends = [anchor.end for anchor in plan.anchors]
                    self.assertEqual(3, len(set(ends)))
                    budget = min(profile.max_breakpoints, 8 if asked is None else asked)
                    self.assertEqual(tuple(ends[max(0, 3 - budget):]), plan.marks)
                    self.assertEqual(plan.request_bytes, len(plan.prompt.data))
                    self.assertEqual((plan.request_bytes + 3) // 4, plan.request_tokens)

    def test_the_ledger_drops_the_least_recently_used_record_and_adds_up(self) -> None:
        settings = LOOSE._replace(max_breakpoints=1, max_ledger_records=2)
        ledger = pcp.CacheLedger("anthropic_messages_v1", settings)
        plans = {name: pcp.plan_request("anthropic_messages_v1", [("system", name * 40), ("turn", "go")],
                                        settings=settings) for name in "abc"}
        served = [ledger.observe(plans[name]) for name in "abacab"]
        head = plans["a"].marks[-1]
        self.assertEqual([0, 0, head, 0, head, 0], served)  # "a" was used again, so "c" pushed "b" out
        report = ledger.report()
        sent, tokens = 6 * plans["a"].request_bytes, 6 * plans["a"].request_tokens
        self.assertEqual((6, 2, 2, 2), tuple(report[k] for k in ("turns", "hits", "records", "evictions")))
        self.assertEqual((sent, 2 * head, 2 * head * 10_000 // sent),
                         tuple(report[k] for k in ("request_bytes", "reused_bytes", "reuse_bps")))
        self.assertEqual((tokens - 2 * (head // 4), 2 * (head // 4) * 10_000 // tokens),
                         tuple(report[k] for k in ("prefill_tokens_estimated", "prefill_saving_bps")))
        self.assertIsNone(report["billed_reuse"])

    def test_a_compiled_head_counts_toward_the_block_and_byte_limits(self) -> None:
        head = pcp.compile_head(self.HEAD, settings=LOOSE)
        history = [{"role": "user", "content": "one"}, {"role": "assistant", "content": "two"}]
        tail = [("clock", "2026-12-01T08:00:00Z"), ("counter", ("turns", 2))]

        def plan(**limits) -> pcp.RequestPlan:
            return pcp.plan_request_with_head("openai_responses_v1", head, history, tail,
                                              settings=LOOSE._replace(**limits))

        whole = pcp.plan_request("openai_responses_v1", [*self.HEAD, *(("history", h) for h in history), *tail],
                                 settings=LOOSE)
        self.assertEqual(whole, self.accepted(lambda: plan(max_blocks=7, max_request_bytes=whole.request_bytes)))
        for short in ({"max_blocks": 6}, {"max_request_bytes": whole.request_bytes - 1}):
            with self.subTest(short), self.assertRaisesRegex(ValueError, str(*short.values())):
                plan(**short)
        for changed in ({"sort_required": False}, {"refuse_head_clock": False}):
            with self.subTest(changed), self.assertRaisesRegex(ValueError, "mismatch"):
                plan(**changed)

    def test_header_limits_are_inclusive_and_a_name_counts_once_in_any_case(self) -> None:
        settings = pcp.PlanSettings(max_headers=2, max_header_value_bytes=5)
        full = [("X-Request-Id", ""), ("Accept", "abcde")]
        self.assertEqual((("accept", "abcde"), ("x-request-id", "")),
                         self.accepted(lambda: pcp.check_headers(full, settings)))
        three = {"accept": "a", "x-request-id": "b", "openai-beta": "c"}
        for given in (three, list(three.items())):
            with self.assertRaisesRegex(ValueError, "more than 2 headers"):
                pcp.check_headers(given, settings)
        for pairs in ([("accept", "abcdef")], [("accept", "a"), ("ACCEPT", "a")], [("accept", "a\r\n")]):
            with self.subTest(pairs):
                with self.assertRaises(pcp.HeaderRefused) as refused:
                    pcp.check_headers(pairs, settings)
                self.assertEqual((pcp.HEADER_VALUE_REFUSED, "accept"),
                                 (refused.exception.code, refused.exception.name))

    def test_eight_threads_on_one_history_cache_never_see_anothers_turns(self) -> None:
        head = pcp.compile_head(self.HEAD, settings=LOOSE)
        cache = pcp.HistoryCache()

        def turns(index: int) -> list:
            return [{"role": "user", "content": f"thread {index} turn {turn}"} for turn in range(16)]

        def plans(index: int, shared: pcp.HistoryCache | None) -> list:
            history = turns(index)
            return [pcp.plan_request_with_head("anthropic_messages_v1", head, history[:size], [("turn", "go")],
                                               history_cache=shared) for size in range(1, 17)]

        alone = [plans(index, None) for index in range(THREADS)]
        self.assertEqual(16 * THREADS, len({plan.head_sha256 for row in alone for plan in row}))
        for size in (8, 8, 9):  # in turn first: an equal or longer history that is another thread's own
            for index in range(THREADS):
                plan = pcp.plan_request_with_head("anthropic_messages_v1", head, turns(index)[:size],
                                                  [("turn", "go")], history_cache=cache)
                self.assertEqual(alone[index][size - 1], plan)
        self.assertEqual(alone, race(lambda index: plans(index, cache)))


class ServingProfileContracts(unittest.TestCase):
    def test_a_leap_second_is_read_only_where_utc_had_one(self) -> None:
        for stamp, valid in (
            ("2016-12-31T23:59:60Z", True), ("2017-01-01T08:59:60+09:00", True), ("2016-12-31T18:59:60-05:00", True),
            ("2015-06-30T23:59:60.5z", True), ("2015-12-31T23:59:60Z", False), ("2016-12-31T22:59:60Z", False),
            ("2016-12-30T23:59:60Z", False), ("2016-12-31T23:59:60-05:00", False), ("2016-12-31T23:59:61Z", False),
            ("2016-02-29T23:59:59Z", True), ("2015-02-29T00:00:00Z", False),
        ):
            with self.subTest(stamp):
                self.assertIs(valid, sp.is_strict_rfc3339(stamp))

    def test_both_canonical_paths_write_one_text_and_refuse_at_one_edge(self) -> None:
        edge = 2 ** 53 - 1
        nested: object = 0
        for _ in range(64):
            nested = [nested]
        for value in ({"b": 1, "a": [True, None, "x"]}, edge, -edge, nested, {"k": "\u00e9", "a": 1.0}, "\x1f\"\\"):
            with self.subTest(repr(value)[:40]):
                self.assertEqual(canonical_text(value).encode("utf-8"), sp.canonical(value))
        self.assertEqual(b'{"a":[true,null,"x"],"b":1}', sp.canonical({"b": 1, "a": (True, None, "x")}))
        for value in (edge + 1, -edge - 1, {"n": edge + 1}, [-edge - 1], [nested], float("nan"), "\ud800"):
            with self.subTest(repr(value)[:40]), self.assertRaises(ValueError):
                sp.canonical(value)

    def test_billed_reuse_ends_at_the_whole_input_and_needs_every_count(self) -> None:
        def counts(**values) -> dict:
            return {name: u.measure(value, "known", "observed") for name, value in values.items()}

        holds, adds = sp.PROFILES["openai_responses_v1"], sp.PROFILES["anthropic_messages_v1"]
        self.assertEqual(1.0, sp.billed_reuse(holds, counts(input_tokens=80, cache_read_tokens=80)))
        self.assertIsNone(sp.billed_reuse(holds, counts(input_tokens=80, cache_read_tokens=81)))
        self.assertIsNone(sp.billed_reuse(holds, counts(input_tokens=0, cache_read_tokens=0)))
        self.assertIsNone(sp.billed_reuse(adds, counts(input_tokens=20, cache_read_tokens=60)))
        written = counts(input_tokens=20, cache_read_tokens=60, cache_write_tokens=40)
        self.assertEqual(0.5, sp.billed_reuse(adds, written))
        for name in written:
            for field, value in (("quality", "lower_bound"), ("provenance", "modelled"), ("value", True)):
                with self.subTest(name=name, field=field):
                    self.assertIsNone(sp.billed_reuse(adds, {**written, name: {**written[name], field: value}}))

    def test_a_prompt_takes_only_exact_head_bytes_and_epoch_numbers(self) -> None:
        def compiled(tier0: object = b"0\n", tier1: object = b"1\n", epoch: object = (0, 1, 2)) -> sp.Prompt:
            return sp.compile_prompt_with_head(tier0, tier1, history=[{"a": "b"}], tail={"now_utc": "t"}, epoch=epoch)

        prompt = compiled()
        self.assertEqual((b'0\n1\n{"a":"b"}\n', b'0\n1\n{"a":"b"}\n{"now_utc":"t"}\n', (0, 1, 2)),
                         (prompt.stable, prompt.data, prompt.epoch))
        for bad in ({"tier0": bytearray(b"0\n")}, {"tier1": "1\n"}, {"epoch": (0, 0)}, {"epoch": [0, 0, 0]},
                    {"epoch": (0, 0, True)}, {"epoch": (0, -1, 0)}):
            with self.subTest(bad), self.assertRaises(ValueError):
                compiled(**bad)
        with self.assertRaises(sp.PrefixJitter):
            sp.compile_prompt_with_head(b"0\n", b"1\n", history=[{"now_utc": "t"}], tail={})


class AdapterContracts(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = fakes.FakeClock(5_000.0)

    def run_one(self, adapter: type, script: list, **route) -> tuple[dict, fakes.FakeProcess]:
        launcher = fakes.FakeLauncher([script], self.clock)
        engine = adapter(launcher, self.clock, lambda conn, name: "", {"PATH": "/bin"}, wall_clock=lambda: WALL)
        result = engine.run(fakes.request(engine=adapter.engine, **route), self.clock() + 60)
        return result, launcher.processes[0]

    def test_claude_keeps_the_rejected_window_through_later_reports(self) -> None:
        def window(status: str, after: float) -> dict:
            return {"type": "rate_limit_event", "rate_limit_info": {
                "status": status, "rateLimitType": "five_hour", "resetsAt": WALL + after, "secret": "x"}}

        retry = {"type": "system", "subtype": "api_retry", "attempt": 1, "max_retries": 3, "retry_delay_ms": 5,
                 "error_status": 429, "error": {"nested": "payload"}}
        warned = [retry, window("allowed_warning", 100)]
        result, _ = self.run_one(ClaudeCodeAdapter, warned)
        self.assertEqual((c.ENGINE_EXITED, None), (result["code"], result["limit"]))
        for ending in (fakes.claude_error(), []):
            result, process = self.run_one(ClaudeCodeAdapter, [*warned, window("rejected", 700),
                                                               window("allowed", 900), *ending])
            self.assertEqual(c.PLAN_LIMIT, result["code"])
            self.assertEqual(c.limit_signal("connection", "claude.rate_limit_event", reset_at=self.clock() + 700),
                             result["limit"])
            self.assertEqual(["retry", "usage", "usage", "usage", "usage"], [e["kind"] for e in result["events"]])
            self.assertEqual({"attempt": 1, "max_retries": 3, "retry_delay_ms": 5, "error_status": 429,
                              "error": None}, result["events"][0]["data"])
            self.assertEqual({"status": "rejected", "rateLimitType": "five_hour", "resetsAt": WALL + 700},
                             result["events"][2]["data"])
            self.assertEqual((True, []), (process.stdin_closed, process.fenced))
        breaker = ConnectionBreaker(self.clock)
        self.assertEqual("opened", breaker.record(CONN, "claude-sonnet", "t1", result))
        self.assertEqual(self.clock() + 700, breaker.admit(CONN, "claude-sonnet", "t2")["retry_at"])

    def test_codex_stops_before_the_turn_only_at_a_full_window(self) -> None:
        def limits(primary: float, secondary: float, name: str = "codex") -> dict:
            return {"limitId": name, "primary": {"usedPercent": primary, "resetsAt": WALL + 500},
                    "secondary": {"usedPercent": secondary, "resetsAt": WALL + 9_000}}

        for read, scope, model, after in ((limits(100, 99.9), "connection", None, 500),
                                          (limits(100, 100), "connection", None, 9_000),
                                          (limits(3, 101, "gpt-large"), "model", "gpt-large", 9_000)):
            with self.subTest(read):
                result, process = self.run_one(CodexAdapter, fakes.codex_script(limits=read), model="gpt-large")
                self.assertEqual(c.PLAN_LIMIT, result["code"])
                self.assertEqual({"scope": scope, "model": model, "reset_at": self.clock() + after,
                                  "source": "codex.account/rateLimits/read"}, result["limit"])
                self.assertEqual(["initialize", "initialized", "account/rateLimits/read"],
                                 [sent["method"] for sent in process.sent])
                self.assertTrue(process.stdin_closed)
        result, process = self.run_one(CodexAdapter, fakes.codex_script(limits=limits(99.9, 99.9)), model="gpt-large")
        self.assertEqual((None, "answer", None), (result["code"], result["text"], result["limit"]))
        self.assertEqual(["thread/start", "turn/start"], [sent["method"] for sent in process.sent[-2:]])
        self.assertEqual({"threadId": "th-1", "input": [{"type": "text", "text": "hello"}]},
                         process.sent[-1]["params"])

    def test_a_turn_total_missing_a_round_is_a_lower_bound_with_no_reuse(self) -> None:
        full = {"input_tokens": 100, "cache_read_tokens": 40}

        def turn(*rounds) -> dict:
            totals = TurnUsageAccumulator("recursion_loop", CONN, "m", sp.PROFILES["openai_responses_v1"])
            events: list[dict] = []
            for counts in rounds:
                totals.record_round(counts)
            totals.emit_turn(events, unread_if_empty=True)
            totals.emit_turn(events, unread_if_empty=True)  # a turn is reported once
            self.assertEqual(1, len(events))
            return events[0]["data"]

        exact = turn(full, full)
        self.assertEqual(0.4, exact.get("billed_reuse"))
        self.assertEqual(u.measure(200, "known", "observed"), exact["spans"]["turn"]["input_tokens"])
        for partial in (turn(full, {"input_tokens": 100}), turn(full, None)):
            self.assertNotIn("billed_reuse", partial)
            self.assertEqual(u.measure(40, "lower_bound", "observed"), partial["spans"]["turn"]["cache_read_tokens"])
        self.assertNotIn("billed_reuse", turn({**full, "output_tokens": 5}, full))
        huge = turn({"input_tokens": u.MAX_EXACT}, {"input_tokens": 2})
        self.assertEqual(u.MAX_EXACT, huge["spans"]["turn"]["input_tokens"]["value"])
        self.assertEqual("no_report", turn(None)["not_read"])

    def test_eight_threads_registering_one_engine_leave_one_factory(self) -> None:
        for name, replace in (("grok", False), ("codex", True)):
            with self.subTest(name):
                table = EngineTable()
                factories = [lambda *args, _index=index, **kwargs: _index for index in range(THREADS)]

                def register(index: int) -> bool:
                    try:
                        table.register(name, factories[index], replace=replace)
                    except EngineTableError:
                        return False
                    return True

                won = race(register)
                self.assertEqual(1, won.count(True))
                self.assertIs(factories[won.index(True)], table.factory_for(name))
                self.assertEqual(("claude_code", "codex", *(() if replace else (name,))), table.names())
                table.freeze()
                with self.assertRaises(EngineTableError):
                    table.register("cursor", factories[0])


if __name__ == "__main__":
    unittest.main()
