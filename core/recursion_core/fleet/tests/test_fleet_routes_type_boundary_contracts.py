"""Exact-type and numeric boundaries of the fleet, routes and routing modules.

``type(x) in (int, float)`` compares with ``==``, so a metaclass whose ``__eq__`` returns True passes it for any
class. Every spoof here is a working subclass of the type it imitates: the old membership checks accepted it and
went on without an error, so these tests fail on them rather than pass by accident.
"""

import ast
import json
import math
import threading
import unittest
from datetime import datetime
from decimal import Decimal
from pathlib import Path

import recursion_core
from recursion_core.fleet import quota_broker as quota
from recursion_core.fleet import wire_admission as wire
from recursion_core.routes import _fleet_drivers as drivers
from recursion_core.routes import breaker, codex
from recursion_core.routes import contract as c
from recursion_core.routes import prompt_cache_plan as plan
from recursion_core.routes import serving_profile as sp
from recursion_core.routes.engines import opencode
from recursion_core.routing import privacy_cost_router as router

PACKAGE = Path(recursion_core.__file__).resolve().parent
HARDENED = (
    "fleet/quota_broker.py", "fleet/wire_admission.py", "routes/_fleet_drivers.py", "routes/breaker.py",
    "routes/codex.py", "routes/engines/opencode.py", "routes/prompt_cache_plan.py", "routes/serving_profile.py",
    "routing/privacy_cost_router.py",
)
HUGE = 10 ** 400   # math.isfinite and float raise OverflowError for it
NAN, INF = float("nan"), float("inf")
STAMP = "2026-01-02T03:04:05Z"


class _AnyMeta(type):
    def __eq__(cls, other):
        return True

    def __ne__(cls, other):
        return False

    __hash__ = type.__hash__


class SpoofInt(int, metaclass=_AnyMeta):
    pass


class SpoofFloat(float, metaclass=_AnyMeta):
    pass


class SpoofStr(str, metaclass=_AnyMeta):
    pass


class SpoofList(list, metaclass=_AnyMeta):
    pass


class SpoofTuple(tuple, metaclass=_AnyMeta):
    pass


class SpoofDict(dict, metaclass=_AnyMeta):
    pass


class SpoofSet(frozenset, metaclass=_AnyMeta):
    pass


class SpoofObject(metaclass=_AnyMeta):
    """Not a number at all: only its class claims to be one."""


def not_numbers(value):
    """Values that are not an exact, finite int or float; the spoofs carry ``value``, which is a good one."""
    return (SpoofFloat(value), SpoofInt(max(1, int(value))), SpoofObject(), True, False, NAN, INF, -INF,
            HUGE, -HUGE, str(value), Decimal(1))


class SpoofPremiseTests(unittest.TestCase):
    def test_membership_accepts_what_identity_refuses(self):
        for spoof in (SpoofInt(1), SpoofFloat(1.0), SpoofStr("x"), SpoofObject()):
            with self.subTest(spoof=type(spoof).__name__):
                self.assertTrue(type(spoof) in (int, float))
                self.assertFalse(type(spoof) not in (str, bool))
                self.assertFalse(type(spoof) is int or type(spoof) is float)

    def test_a_huge_int_overflows_the_plain_guard(self):
        for value in (HUGE, -HUGE):
            with self.assertRaises(OverflowError):
                math.isfinite(value)


class QuotaBrokerTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.broker = quota.QuotaBroker(quota.PolicyLock.PERSONAL_BYO, clock=lambda: self.now)
        self.broker.register_credential("first", quota.CredKind.COMMERCIAL_API)

    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(quota.QuotaBrokerError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_retry_after(self):
        for bad in (*not_numbers(30.0), None, -1, -0.5):
            with self.subTest(bad=repr(bad)[:40]):
                self.refused(quota.E_QUOTA_BACKPRESSURE, self.broker.record_throttle, "first", 429, bad)
                self.assertEqual(self.broker.state("first").retry_after_until, 0.0)
        for good, until in ((0, 100.0), (2.5, 102.5), (30, 130.0)):
            self.broker.record_throttle("first", 429, good)
            self.assertEqual(self.broker.state("first").retry_after_until, until)
        self.assertFalse(self.broker.can_admit("first"))
        self.now = 130.0
        self.assertTrue(self.broker.can_admit("first"))

    def test_requested_fanout(self):
        for bad in (*not_numbers(1.0), 1.0, None, 0, 2):
            with self.subTest(bad=repr(bad)[:40]):
                self.refused(quota.E_QUOTA_PREFIX_FANOUT, self.broker.begin_prefix_write, "head", requested_k=bad)
        self.assertEqual(self.broker.begin_prefix_write("head", requested_k=1).generation, 1)

    def test_idle_meter(self):
        meter = quota.IdleSpendMeter(clock=lambda: self.now)
        for bad in (*not_numbers(15.0), None, -1):
            with self.subTest(bad=repr(bad)[:40]):
                self.refused(quota.E_FLEET_IDLE_SPEND, meter.assert_idle_zero, bad)
        for good in (0, 15, 3600.0):
            self.assertEqual(meter.assert_idle_zero(good), 0)
        for bad in (SpoofInt(0), SpoofObject(), True, NAN, INF, 1.0, -HUGE):
            with self.subTest(tokens=repr(bad)[:40]), self.assertRaises(ValueError):
                meter.record_tokens(bad)


class WireAdmissionTests(unittest.TestCase):
    record = {"schema": wire.SAVI_DECISION_SCHEMA, "gate": "g", "verdict": "PASS", "e_value_str": "40.0"}

    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(wire.WireAdmissionError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.args[0], code)

    def test_e_values(self):
        for key in ("e_value", "e_plus"):
            for bad in (*not_numbers(40.0), None, 41.0):
                with self.subTest(key=key, bad=repr(bad)[:40]):
                    self.assertFalse(wire._savi_pass({**self.record, key: bad}, 0.05))
                    self.refused(wire.E_WIRE_CROSSOVER, wire.check_crossover, 2, savi_record={**self.record, key: bad})
            for good in (40.0, 40):
                self.assertTrue(wire.check_crossover(2, savi_record={**self.record, key: good}))
        for text in ("nan", "inf", "-inf", "1e400", "1" + "0" * 400, SpoofStr("40.0")):
            with self.subTest(text=text[:12]):
                self.refused(wire.E_WIRE_CROSSOVER, wire.check_crossover, 2,
                             savi_record={**self.record, "e_value_str": text})

    def test_alpha_and_agent_count(self):
        for bad in (SpoofFloat(0.05), *not_numbers(0.05), None, 0, 1, 0.0, 1.0):
            with self.subTest(alpha=repr(bad)[:40]):
                self.refused(wire.E_WIRE_CROSSOVER, wire.check_crossover, 1, alpha=bad)
        for bad in (SpoofInt(1), SpoofObject(), True, NAN, INF, 1.0, -HUGE):
            with self.subTest(agent_count=repr(bad)[:40]):
                self.refused(wire.E_WIRE_ADMISSION, wire.check_crossover, bad)
        self.assertTrue(wire.check_crossover(1, alpha=0.05))
        self.refused(wire.E_WIRE_CROSSOVER, wire.check_crossover, HUGE)   # many agents, no evidence
        # The smallest alpha asks for infinite evidence, which no record holds.
        self.refused(wire.E_WIRE_CROSSOVER, wire.check_crossover, 2, savi_record=self.record, alpha=5e-324)

    def test_window_from_the_caller_and_from_the_broker(self):
        class Broker:
            window = 1

            def cwnd_sum(self):
                return self.window

        source = Broker()
        plain, brokered = wire.FleetAdmissionController(), wire.FleetAdmissionController(quota_broker=source)
        for bad in (*not_numbers(2.0), None, -1, -0.5):
            with self.subTest(bad=repr(bad)[:40]):
                self.refused(wire.E_WIRE_BACKPRESSURE, plain.admit_turn, "codex", cwnd_sum=bad)
                source.window = bad
                self.refused(wire.E_WIRE_BACKPRESSURE, brokered.admit_turn, "codex")
        self.assertEqual((plain.inflight, brokered.inflight), (0, 0))
        for good in (1, 1.5, 10 ** 300):
            source.window = good
            for controller, options in ((plain, {"cwnd_sum": good}), (brokered, {})):
                decision = controller.admit_turn("codex", **options)
                self.assertTrue(decision.admitted)
                controller.release_turn(decision)

    def test_idle_wait_timeout(self):
        event = threading.Event()
        event.set()   # so a timeout that is wrongly taken returns at once
        for bad in (*not_numbers(1.0), SpoofFloat(0.0), SpoofInt(0)):
            with self.subTest(bad=repr(bad)[:40]):
                self.refused(wire.E_WIRE_BACKPRESSURE, wire.blocking_idle_wait, event, bad)
        for good in (None, 0, 0.01, threading.TIMEOUT_MAX, -1, -0.5, -1e308):
            self.assertEqual(wire.blocking_idle_wait(event, good), (True, 0))
        for poll in (0, -1, -0.5, -1e308):   # a finite negative timeout does not wait
            self.assertEqual(wire.blocking_idle_wait(threading.Event(), poll), (False, 0))


class FleetDriverTests(unittest.TestCase):
    def limit(self, **fields):
        frame = {"type": "error", "error": {"type": "rate_limit", "status": 429, **fields}}
        return drivers._typed_limit_from_msg("pi", frame, "pi.error", lambda: 100.0, lambda: 1000.0)

    def test_a_bad_reset_keeps_the_limit_without_a_reset(self):
        for key in ("retry_after_s", "resets_at", "resetsAt"):
            for bad in (*not_numbers(5000.0), -1, 0):
                with self.subTest(key=key, bad=repr(bad)[:40]):
                    found = self.limit(**{key: bad})
                    self.assertEqual(found["scope"], "connection")
                    self.assertIsNone(found["reset_at"])
        for good in (30, 30.0):
            self.assertEqual(self.limit(retry_after_s=good)["reset_at"], 130.0)
            self.assertEqual(self.limit(resets_at=good + 1000)["reset_at"], 130.0)

    def test_a_huge_number_on_the_wire_is_still_a_plan_limit(self):
        class Process:
            def __init__(self, line):
                self.lines = [line, None]

            def send(self, _text):
                pass

            close_stdin = staticmethod(lambda: None)

            def read_line(self, _timeout):
                return self.lines.pop(0)

        request = {"request_id": "r", "prompt": "p", "route": {
            "engine": "pi", "connection": {"kind": "subscription", "id": "a"}, "model": "m"}}
        for key in ("retry_after_s", "resets_at"):
            for text in (str(HUGE), str(-HUGE), "1e999", "NaN", "Infinity", "-Infinity", "true"):
                with self.subTest(key=key, text=text[:12]):
                    line = '{"type":"error","error":{"type":"rate_limit","status":429,"%s":%s}}' % (key, text)
                    answer = drivers.drive_jsonl_turn("pi", Process(line), request, 200.0, [],
                                                      clock=lambda: 100.0, wall_clock=lambda: 1000.0)
                    self.assertEqual(answer["code"], c.PLAN_LIMIT)
                    self.assertIsNone(answer["limit"]["reset_at"])

    def test_cost(self):
        for bad in (*not_numbers(0.5), -1, -0.5):
            with self.subTest(bad=repr(bad)[:40]):
                self.assertEqual(drivers._cost_measure(bad)["quality"], "unknown")
        for good in (2, 0.5):
            self.assertEqual(drivers._cost_measure(good)["value"], good)


class BreakerTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.breaker = breaker.ConnectionBreaker(lambda: self.now, cooldown_s=300.0, probe_lease_s=150.0,
                                                 probe_grace_s=30.0)

    def trip(self, connection, reset_at):
        outcome = {"code": c.PLAN_LIMIT, "limit": {
            "scope": "connection", "model": None, "source": "test", "reset_at": reset_at}}
        self.assertEqual(self.breaker.record(connection, "m", "t", outcome), "opened")
        return self.breaker.admit(connection, "m", "t")["retry_at"]

    def test_reset(self):
        for number, bad in enumerate((*not_numbers(5000.0), None)):
            with self.subTest(bad=repr(bad)[:40]):
                self.assertEqual(self.trip(f"bad-{number}", bad), 400.0)   # the breaker's own cooldown
        for good in (5000, 5000.0):
            self.assertEqual(self.trip(f"good-{type(good).__name__}", good), 5000.0)

    def test_probe_deadline(self):
        for number, bad in enumerate((*not_numbers(600.0), None)):
            with self.subTest(bad=repr(bad)[:40]):
                connection = f"probe-{number}"
                self.now = 100.0
                self.assertEqual(self.breaker.probe_lease_s(bad), 150.0)
                self.trip(connection, 200.0)
                self.now = 200.0
                self.assertIsNotNone(self.breaker.admit(connection, "m", "t", deadline_s=bad)["probe"])
                held = self.breaker.admit(connection, "m", "t2")
                self.assertEqual((held["code"], held["retry_at"]), (c.PROBE_IN_FLIGHT, 350.0))
                self.now = 350.0
                self.assertTrue(self.breaker.admit(connection, "m", "t2")["admitted"])
        for good in (600, 600.0):
            self.assertEqual(self.breaker.probe_lease_s(good), 630.0)


class CodexTests(unittest.TestCase):
    @staticmethod
    def exhausted(*epochs, used=100):
        windows = {name: {"usedPercent": used, "resetsAt": epoch} for name, epoch in zip(("primary", "secondary"), epochs)}
        return codex._exhausted(windows, "codex.test", [], lambda epoch: epoch)

    def test_reset(self):
        for bad in (*not_numbers(5000.0), None):
            with self.subTest(bad=repr(bad)[:40]):
                self.assertIsNone(self.exhausted(bad)["reset_at"])
                self.assertEqual(self.exhausted(bad, 50)["reset_at"], 50)   # the good window still counts
        self.assertEqual(self.exhausted(40, 50.5)["reset_at"], 50.5)

    def test_used_percent(self):
        for value in (True, False, NAN, -INF, -HUGE, 99.9, SpoofObject(), "100"):
            with self.subTest(value=repr(value)[:40]):
                self.assertIsNone(self.exhausted(50, used=value))
        for value in (100, 100.0, INF, HUGE):   # over any limit: refuse more work
            self.assertEqual(self.exhausted(50, used=value)["reset_at"], 50)


class OpencodeTests(unittest.TestCase):
    def test_helpers(self):
        for bad in (*not_numbers(5.0), None, 0, -1):
            with self.subTest(bad=repr(bad)[:40]):
                self.assertIsNone(opencode._positive_finite(bad))
                self.assertIsNone(opencode._positive_int(bad))
                self.assertEqual(opencode._cost(bad)["quality"], "unknown")
        for good in (5, 5.0):
            self.assertEqual(opencode._positive_finite(good, scale=2.0), 2.5)
            self.assertEqual(opencode._positive_int(good), 5)
        self.assertIsNone(opencode._positive_int(1e308))

    def test_a_huge_wait_on_the_wire_is_still_a_limit(self):
        for text, reset in ((str(HUGE), None), (str(-HUGE), None), ("1e999", None), ("true", None), ("45000", 145.0)):
            with self.subTest(text=text[:12]):
                parser = opencode.Parser(connection_id="subscription:a", model=None,
                                         wall=lambda: 1000.0, clock=lambda: 100.0)
                parser.feed('{"type":"error","error":{"type":"provider.rate-limit","message":"m","status":429,'
                            '"retryAfterMs":%s}}\n' % text)
                parser.end(1)
                answer = parser.route_result("r")
                self.assertEqual(answer["code"], c.PLAN_LIMIT)
                self.assertEqual(answer["limit"]["reset_at"], reset)


class PromptPlanTests(unittest.TestCase):
    system = ("system", "be brief")

    def test_schema_reads_into_a_spoofed_mapping(self):
        tool = {"required": ["b", "a"]}
        ordered = {"required": ["a", "b"]}
        self.assertEqual(plan._schema(SpoofDict(tool)), ordered)
        self.assertEqual(plan._schema({"items": SpoofDict(tool)}), {"items": ordered})
        self.assertEqual(plan._schema({"items": tool}), {"items": ordered})

    def test_clock_text_is_found_in_a_spoof(self):
        for value in (SpoofStr("at " + STAMP), SpoofList([STAMP]), SpoofDict(a=STAMP), "at " + STAMP):
            with self.subTest(value=type(value).__name__):
                self.assertTrue(plan._clock_in(value))
        for leaf in (1, 1.5, True, None, "x"):
            self.assertFalse(plan._clock_in(leaf))

    def test_text_that_is_not_an_exact_str_is_refused(self):
        spoof = SpoofStr("text")
        for value in (spoof, {"a": spoof}, [spoof], (spoof,), SpoofList([spoof]), {"a": SpoofDict(b=spoof)}, {spoof: 1}):
            with self.subTest(value=repr(value)):
                self.assertFalse(plan._plain(value))
                with self.assertRaises(ValueError):
                    plan.partition([self.system, ("fact", ("k", value))])
        self.assertTrue(plan._plain({"a": [1, 1.5, True, None, "x"], "b": ("y", {"c": None})}))

    def test_an_unsupported_type_is_named_as_one(self):
        head = plan.compile_head([self.system])
        for bad in (Decimal("1.5"), b"x", {1}, SpoofInt(1), SpoofStr("x")):
            for kind, call in (
                    ("fact", lambda: plan.partition([self.system, ("fact", ("k", bad))])),
                    ("fact", lambda: plan.compile_head([self.system, ("fact", ("k", [bad]))])),
                    ("history", lambda: plan.partition_with_head(head, [{"n": bad}])),
                    ("turn", lambda: plan.partition_with_head(head, (), [("turn", {"n": bad})]))):
                with self.subTest(bad=type(bad).__name__, kind=kind), self.assertRaisesRegex(
                        ValueError, f"^a '{kind}' block holds an unsupported value type; use exact str, int"):
                    call()

    def test_snapshot_detaches_only_plain_records(self):
        for value in (SpoofStr("x"), SpoofInt(1), SpoofFloat(1.0), SpoofList([1]), SpoofTuple([1]), SpoofDict(a=1),
                      SpoofObject()):
            for held in (value, [value], (value,), {"a": value}):
                with self.subTest(value=type(value).__name__, held=type(held).__name__):
                    with self.assertRaises(TypeError):
                        plan._snapshot(held)
        record = {"a": [1, 1.5, True, None, "x"], "b": ("y", {"c": None})}
        copy = plan._snapshot(record)
        self.assertEqual(copy, record)
        self.assertIsNot(copy["a"], record["a"])
        self.assertTrue(plan._unchanged(record, copy))

    def test_unchanged_does_not_trust_a_spoofed_container(self):
        self.assertFalse(plan._unchanged(SpoofList([1]), SpoofList([1])))
        self.assertFalse(plan._unchanged(SpoofTuple([1]), SpoofTuple([1])))
        self.assertFalse(plan._unchanged([True], [1]))
        self.assertTrue(plan._unchanged([1, ("a",)], [1, ("a",)]))

    def test_numbers_without_a_canonical_text_are_refused(self):
        for bad in (HUGE, -HUGE, NAN, INF, -INF, SpoofInt(1), SpoofFloat(1.0), SpoofObject()):
            for block in (("fact", ("k", bad)), ("fact", ("k", [{"n": bad}])), ("turn", {"n": bad}),
                          ("counter", ("n", bad)), ("history", {"n": bad})):
                with self.subTest(bad=repr(bad)[:40], kind=block[0]), self.assertRaises(ValueError):
                    plan.partition([self.system, block])
        plan.partition([self.system, ("fact", ("k", [1, 1.5, True, None, "x"])), ("counter", ("n", 1))])

    def test_settings(self):
        for name, _low, _high in plan._RANGES:
            for bad in (SpoofInt(1), SpoofObject(), True, 1.0, NAN, INF, HUGE, -HUGE):
                with self.subTest(name=name, bad=repr(bad)[:40]), self.assertRaises(ValueError):
                    plan.check_settings(plan.PlanSettings(**{name: bad}))
            plan.check_settings(plan.PlanSettings(**{name: 1}))


class ServingProfileTests(unittest.TestCase):
    def test_leaf_types(self):
        for leaf in ("x", 1, 1.5, True, None):
            self.assertIs(sp.is_leaf_type(type(leaf)), True)
        for other in (SpoofStr, SpoofInt, SpoofFloat, SpoofObject, SpoofDict, list, dict, tuple, bytes, Decimal):
            with self.subTest(other=other.__name__):
                self.assertIs(sp.is_leaf_type(other), False)

    def test_a_volatile_key_cannot_hide_in_a_spoof(self):
        spoof = SpoofDict(nonce=1)
        for value in (spoof, {"a": spoof}, [spoof], SpoofList([spoof]), {"a": (spoof,)}, {"a": {"nonce": 1}}):
            with self.subTest(value=repr(value)):
                self.assertEqual(sp._volatile_key(value), "nonce")
                with self.assertRaises(sp.PrefixJitter):
                    sp.compile_head(system="s", tools=[], facts={"fact": value}, rules=[])
        self.assertIsNone(sp._volatile_key({"a": [1, 1.5, True, None, "nonce"]}))
        sp.compile_head(system="s", tools=[], facts={"fact": [1, 1.5, True, None]}, rules=[])

    def test_numbers(self):
        for bad in (HUGE, -HUGE, NAN, INF, -INF):
            with self.subTest(bad=repr(bad)[:40]), self.assertRaises(ValueError):
                sp.canonical({"n": bad})
        for bad in (HUGE, -HUGE, NAN, INF, True, 32.0, SpoofInt(32), SpoofObject()):
            with self.subTest(min_bytes=repr(bad)[:40]), self.assertRaises(ValueError):
                sp.require_routing_key(b"k" * 32, min_bytes=bad)
        for bad in (-HUGE, NAN, INF, True, 1.0, SpoofInt(1), SpoofObject()):
            with self.subTest(epoch=repr(bad)[:40]), self.assertRaises(ValueError):
                sp.compile_prompt_with_head(b"", b"", history=[], tail={}, epoch=(0, bad, 0))
        self.assertEqual(sp.canonical({"n": 1.5}), b'{"n":1.5}')
        self.assertEqual(sp.require_routing_key(b"k" * 32), b"k" * 32)


class PrivacyCostRouterTests(unittest.TestCase):
    def test_identifier_collections(self):
        for bad in (SpoofList(["lane"]), SpoofTuple(["lane"]), SpoofSet(["lane"]), SpoofDict(lane=1), {"lane": 1},
                    "lane", b"lane", 1, SpoofObject(), None):
            with self.subTest(bad=type(bad).__name__), self.assertRaises(ValueError):
                router._ids(bad)
        with self.assertRaises(ValueError):
            router.Policy(allowed_lane_ids=SpoofSet(["lane"]))
        with self.assertRaises(ValueError):
            router._ids([SpoofStr("lane")])
        with self.assertRaises(ValueError):
            router._ids(["lane"] * (router.MAX_LANES + 1))
        for kind in (set, frozenset, tuple, list):
            self.assertEqual(router._ids(kind(["lane"])), {"lane"})
        self.assertEqual(router.Policy(allowed_lane_ids=frozenset(["lane"])).allowed_lane_ids, {"lane"})

    def test_numbers(self):
        for bad in (*not_numbers(5.0), 5.0, None):
            with self.subTest(bad=repr(bad)[:40]), self.assertRaises(ValueError):
                router.check_int(bad, 0, 1_000_000)
        self.assertEqual(router.check_int(5, 0, 10), 5)
        for bad in (SpoofFloat(1.0), SpoofInt(1), SpoofStr("1"), SpoofObject(), True, 1, 1.0, NAN, INF, HUGE,
                    Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity"), Decimal("-1"), Decimal(HUGE), "NaN", "1e400"):
            with self.subTest(money=repr(bad)[:40]), self.assertRaises(ValueError):
                router.money(bad)
        self.assertEqual(router.money("1.5"), router.money(Decimal("1.5")))
        for bad in (SpoofInt(1), True, NAN, HUGE, datetime(2026, 1, 1)):
            with self.subTest(wall=repr(bad)[:40]), self.assertRaises(ValueError):
                router._utc_stamp(bad)

    def test_a_huge_latency_on_the_wire(self):
        for text in (str(HUGE), str(-HUGE), "NaN", "Infinity", "1e999", "true"):
            with self.subTest(text=text[:12]), self.assertRaises(ValueError):
                router.check_int(json.loads(text), 0, 1_000_000)


_BUILTINS = frozenset({"str", "int", "float", "bool", "bytes", "list", "tuple", "dict", "set", "frozenset", "NoneType"})


def equality_on_types(source):
    """The lines that compare a type with ``in``, ``not in``, ``==`` or ``!=``."""
    tree = ast.parse(source)

    def is_type_call(node):
        return (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "type"
                and len(node.args) == 1)

    names, tables = set(), set()

    def holds_types(node):
        if isinstance(node, ast.Call) and node.args and isinstance(node.func, ast.Name) \
                and node.func.id in ("set", "frozenset", "tuple"):
            node = node.args[0]
        return isinstance(node, (ast.Tuple, ast.List, ast.Set)) and any(
            is_type_call(item) or isinstance(item, ast.Name) and item.id in _BUILTINS for item in node.elts)

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.NamedExpr, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            found = names if is_type_call(node.value) else tables if holds_types(node.value) else set()
            found.update(target.id for target in targets if isinstance(target, ast.Name))

    def is_type(node):
        node = node.value if isinstance(node, ast.NamedExpr) else node
        return is_type_call(node) or holds_types(node) or isinstance(node, ast.Name) and node.id in names | tables

    return [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Compare)
            and any(isinstance(op, (ast.In, ast.NotIn, ast.Eq, ast.NotEq)) for op in node.ops)
            and any(is_type(side) for side in (node.left, *node.comparators))]


class SourceContractTests(unittest.TestCase):
    def test_the_check_sees_each_spelling(self):
        for bad in ("type(x) in (int, float)", "type(x) not in {int, float}", "type(x) == int", "int != type(x)",
                    "(t := type(x)) in KINDS", "t = type(x)\nt in KINDS", "KINDS = frozenset((int, str))\ny in KINDS",
                    "y in (str, type(None))", "type(\n    x\n) in (\n    int,\n)"):
            with self.subTest(bad=bad):
                self.assertTrue(equality_on_types(bad))
        for good in ("t = type(x)\nt is int or t is float", "type(x) is not type(y)", "x in (1, 2)", "x == 1"):
            with self.subTest(good=good):
                self.assertEqual(equality_on_types(good), [])

    def test_no_hardened_module_compares_types_by_equality(self):
        for name in HARDENED:
            with self.subTest(name=name):
                self.assertEqual(equality_on_types((PACKAGE / name).read_bytes().decode("ascii")), [])


if __name__ == "__main__":
    unittest.main()
