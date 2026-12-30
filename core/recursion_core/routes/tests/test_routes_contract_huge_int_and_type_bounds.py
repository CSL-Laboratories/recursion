"""Type and number bounds of the route contract that ``finite_number`` alone did not cover.

* An engine that is not a string was formatted into the refusal: ``str(10**5000)`` raises ValueError and a deeply
  nested list raises RecursionError, so ``RouteService.handle`` raised instead of answering ``engine_unknown``.
* A ``str`` subclass went through unchanged: an unhashable one raised TypeError, and an enum member formatted as
  ``Kind.SUBSCRIPTION`` in the connection key, so an open breaker on that login did not refuse it.
* ``result``, ``limit_signal``, ``vendor_reset`` and ``read_message`` took numbers no float can hold.
* A refused ``request_id`` that claims to be a ``str`` came back in the ``request_invalid`` result, which then
  raised TypeError in ``json.dumps``. A real ``str`` subclass is an id: its plain text comes back.
"""

from __future__ import annotations

import enum
import json
import unittest

from recursion_core.routes import ClaudeCodeAdapter, ConnectionBreaker, RouteService
from recursion_core.routes import contract as c
from recursion_core.routes.base import Deadline, RouteAdapter
from recursion_core.routes.engines import opencode
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, claude_limit, claude_ok, request

HUGE = 10 ** 400
UNPRINTABLE = 10 ** 5000  # past the interpreter's 4300-digit limit: str() raises ValueError
NAN, INF = float("nan"), float("inf")
NOW = 1_000_000.0


class Kind(str, enum.Enum):
    """Equal to its text, but an f-string shows ``Kind.SUBSCRIPTION``."""

    SUBSCRIPTION = "subscription"


class ID(str):
    pass


class Unhashable(str):
    __hash__ = None


class FloatSubclass(float):
    pass


class EqualsEverything(type):
    def __eq__(cls, other):
        return True

    __hash__ = type.__hash__


class Spoof(metaclass=EqualsEverything):
    """Claims to be a ``str`` and equals every value it is compared with."""

    __class__ = property(lambda self: str)
    __hash__ = None

    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False


def nested(levels=100_000):
    value: list = []
    for _ in range(levels):
        value = [value]
    return value


def with_route(**fields):
    req = request()
    req["route"] = dict(req["route"], **fields)
    return req


def with_connection(**fields):
    req = request()
    req["route"]["connection"] = dict(req["route"]["connection"], **fields)
    return req


class Reader:
    """Records the wait each read was given."""

    def __init__(self):
        self.waits = []

    def read_line(self, timeout_s):
        self.waits.append(timeout_s)
        return "{}"


class EngineRefusalTests(unittest.TestCase):
    def setUp(self):
        self.launcher = FakeLauncher()
        clock = FakeClock(NOW)
        adapter = ClaudeCodeAdapter(self.launcher, clock, lambda _conn, _name: "", {})
        self.service = RouteService({"claude_code": adapter}, ConnectionBreaker(clock), clock)

    def assert_unknown(self, engine):
        expected = c.result("r1", c.ENGINE_UNKNOWN, detail="route.engine")
        self.assertEqual(self.service.handle(with_route(engine=engine)), expected)
        self.assertEqual(self.service.prepare_in_process(with_route(engine=engine)), (expected, None))
        self.assertEqual(self.launcher.calls, [])

    def test_an_integer_too_long_to_print(self):
        self.assert_unknown(UNPRINTABLE)

    def test_a_list_too_deep_to_print(self):
        self.assert_unknown(nested())

    def test_a_spoofed_string(self):
        self.assert_unknown(Spoof())

    def test_other_non_strings(self):
        for index, engine in enumerate((None, True, 1, NAN, HUGE, "", b"codex", {}, ["codex"])):
            with self.subTest(index=index):
                self.assert_unknown(engine)

    def test_a_fallback_route_gets_the_same_refusal(self):
        entry = dict(request()["route"], engine=UNPRINTABLE)
        out = self.service.handle(request(limits={"on_limit": "fallback", "fallback": [entry]}))
        self.assertEqual((out["code"], out["detail"]), (c.ENGINE_UNKNOWN, "route.engine"))

    def test_an_unknown_name_is_still_shown(self):
        out = self.service.handle(with_route(engine="nope"))
        self.assertEqual((out["code"], out["detail"]), (c.ENGINE_UNKNOWN, "nope"))


class RefusedRequestIdTests(unittest.TestCase):
    def setUp(self):
        clock = FakeClock(NOW)
        self.launcher = FakeLauncher()
        adapter = ClaudeCodeAdapter(self.launcher, clock, lambda _conn, _name: "", {})
        self.service = RouteService({"claude_code": adapter}, ConnectionBreaker(clock), clock)

    def assert_refused(self, req, detail):
        out = self.service.handle(req)
        prepared, finish = self.service.prepare_in_process(req)
        self.assertIsNone(finish)
        for name, res in (("handle", out), ("prepare_in_process", prepared)):
            with self.subTest(entry=name):
                self.assertIs(type(res["request_id"]), str)
                self.assertEqual(json.loads(json.dumps(res, allow_nan=False)),
                                 c.result("", c.REQUEST_INVALID, detail=detail))
        self.assertEqual(self.launcher.calls, [])

    def test_a_spoofed_request_id_is_not_returned(self):
        self.assert_refused(dict(request(), request_id=Spoof()), "request_id")

    def test_a_spoofed_request_id_with_another_bad_field(self):
        self.assert_refused(dict(request(), contract="nope", request_id=Spoof()), "contract")

    def test_other_non_strings(self):
        for index, rid in enumerate((None, True, 1, NAN, UNPRINTABLE, b"r1", ["r1"], nested())):
            with self.subTest(index=index):
                self.assert_refused(dict(request(), request_id=rid), "request_id")

    def test_result_returns_only_an_exact_string(self):
        cases = (("r1", "r1"), (ID("trace-7"), "trace-7"), (Unhashable("r1"), "r1"),
                 (Kind.SUBSCRIPTION, "subscription"), (ID(""), ""), (Spoof(), ""), (None, ""), (1, ""),
                 (UNPRINTABLE, ""))
        for index, (rid, expected) in enumerate(cases):
            with self.subTest(index=index):
                out = c.result(rid, c.REQUEST_INVALID)
                self.assertIs(type(out["request_id"]), str)
                self.assertEqual(json.loads(json.dumps(out))["request_id"], expected)

    def test_every_entry_point_returns_the_same_id(self):
        clock = FakeClock(NOW)
        launcher = FakeLauncher([claude_limit(NOW + 600)], clock)
        adapter = ClaudeCodeAdapter(launcher, clock, lambda _conn, _name: "", {})
        prepared = []
        adapter.prepare_run = lambda *args: prepared.append(args)  # makes prepare_in_process ask the breaker
        service = RouteService({"claude_code": adapter}, ConnectionBreaker(clock), clock)
        self.assertEqual(service.handle(request())["code"], c.PLAN_LIMIT)  # opens the login's breaker
        parser = opencode.Parser(connection_id="subscription:login-A", model=None, clock=clock)
        parser.end(0)

        for rid, expected, code in ((ID("trace-7"), "trace-7", c.BREAKER_OPEN), (Spoof(), "", c.REQUEST_INVALID)):
            req = dict(request(), request_id=rid)
            in_process, finish = service.prepare_in_process(req)
            self.assertIsNone(finish)
            for name, res, wanted in (("handle", service.handle(req), code), ("prepare_in_process", in_process, code),
                                      ("route_result", parser.route_result(rid), None)):
                with self.subTest(entry=name, expected=expected):
                    self.assertEqual(res["code"], wanted)
                    self.assertIs(type(res["request_id"]), str)
                    self.assertEqual(json.loads(json.dumps(res, allow_nan=False))["request_id"], expected)
        self.assertEqual((len(launcher.calls), prepared), (1, []))

        validated = c.validate_request(dict(request(), request_id=ID("trace-7")))
        self.assertIs(type(validated["request_id"]), str)
        self.assertEqual(json.loads(json.dumps(validated))["request_id"], "trace-7")
        with self.assertRaises(c.RouteError) as caught:
            c.validate_request(dict(request(), request_id=Spoof()))
        self.assertEqual((caught.exception.code, caught.exception.detail), (c.REQUEST_INVALID, "request_id"))


class RequestTextTests(unittest.TestCase):
    def assert_invalid(self, req, detail):
        with self.assertRaises(c.RouteError) as caught:
            c.validate_request(req)
        self.assertEqual((caught.exception.code, caught.exception.detail), (c.REQUEST_INVALID, detail))

    def test_a_spoofed_string_is_refused_in_every_field(self):
        for name in ("contract", "request_id", "tenant", "prompt"):
            with self.subTest(name=name):
                self.assert_invalid(dict(request(), **{name: Spoof()}), name)
        self.assert_invalid(with_route(model=Spoof()), "route.model")
        for name in ("kind", "id", "key_source"):
            with self.subTest(name=name):
                self.assert_invalid(with_connection(**{name: Spoof()}), f"route.connection.{name}")
        self.assert_invalid(with_connection(kind="api_key", credential_env=Spoof()), "route.connection.credential_env")
        self.assert_invalid(with_connection(kind="passthrough", method=Spoof()), "route.connection.method")

    def test_string_subclasses_are_copied_to_plain_text(self):
        req = with_connection(kind=Kind.SUBSCRIPTION, id=Unhashable("login-A"))
        req["route"].update(engine=Unhashable("claude_code"), model=Unhashable("claude-sonnet"))
        req.update(tenant=Unhashable("t1"), request_id=Unhashable("r1"))
        out = c.validate_request(req, allowed_engines=frozenset(c.ENGINES))
        conn = out["route"]["connection"]
        for value in (out["tenant"], out["request_id"], out["route"]["engine"], out["route"]["model"],
                      conn["kind"], conn["id"]):
            self.assertIs(type(value), str)
        self.assertEqual(out, c.validate_request(request()))
        self.assertIs(req["route"]["connection"]["kind"], Kind.SUBSCRIPTION)  # the caller's request is not changed

    def test_an_enum_kind_shares_its_logins_breaker(self):
        clock = FakeClock(NOW)
        launcher = FakeLauncher([claude_limit(NOW + 600), claude_ok()], clock)
        adapter = ClaudeCodeAdapter(launcher, clock, lambda _conn, _name: "", {})
        service = RouteService({"claude_code": adapter}, ConnectionBreaker(clock), clock)
        self.assertEqual(service.handle(request())["code"], c.PLAN_LIMIT)
        self.assertEqual(service.handle(with_connection(kind=Kind.SUBSCRIPTION))["code"], c.BREAKER_OPEN)
        self.assertEqual(len(launcher.calls), 1)

    def test_an_unused_connection_field_is_left_alone(self):
        out = c.validate_request(with_connection(method=5, metered_per_model=True))
        self.assertEqual((out["route"]["connection"]["method"], out["route"]["connection"]["metered_per_model"]),
                         (5, True))


class ResultAndSignalTests(unittest.TestCase):
    def test_a_retry_time_no_float_can_hold_is_dropped(self):
        for index, value in enumerate((HUGE, -HUGE, NAN, INF, -INF, True, False, "5", FloatSubclass(5.0), Spoof())):
            with self.subTest(index=index):
                out = c.result("r1", c.BREAKER_OPEN, retry_at=value)
                self.assertIsNone(out["retry_at"])
                json.dumps(out, allow_nan=False)

    def test_a_usable_retry_time_is_kept(self):
        for value in (NOW, 0, -1.5, None):
            self.assertIs(c.result("r1", c.BREAKER_OPEN, retry_at=value)["retry_at"], value)

    def test_a_model_signal_needs_a_model_string(self):
        for index, model in enumerate((True, 1, HUGE, ["opus"], b"opus", Spoof(), "", None)):
            with self.subTest(index=index), self.assertRaises(ValueError):
                c.limit_signal("model", "test", model=model)
        signal = c.limit_signal("model", "test", model=Unhashable("opus"))
        self.assertIs(type(signal["model"]), str)
        self.assertEqual(signal, {"scope": "model", "model": "opus", "reset_at": None, "source": "test"})
        self.assertIsNone(c.limit_signal("connection", "test", model=HUGE)["model"])


class ClockTests(unittest.TestCase):
    def test_vendor_reset_with_a_clock_reading_no_float_can_hold(self):
        for bad in (HUGE, -HUGE, NAN, INF, -INF):
            for clock, wall in ((bad, NOW), (NOW, bad)):
                with self.subTest(bad_clock=clock is bad, kind=type(bad).__name__):
                    self.assertIsNone(c.vendor_reset(NOW + 60.0, lambda: clock, lambda: wall))

    def test_vendor_reset_when_the_second_reading_is_nan(self):
        readings = iter((NOW, NAN))
        self.assertIsNone(c.vendor_reset(NOW + 60.0, lambda: next(readings), lambda: NOW))

    def test_vendor_reset_checks_every_reading(self):
        for index, bad in enumerate((-INF, INF, NAN, -UNPRINTABLE, UNPRINTABLE, True, False, FloatSubclass(1.0), None,
                                     Spoof())):
            for position in range(3):  # clock, wall, clock again
                samples = [100.0, 1000.0, 100.0]
                samples[position] = bad
                clock, wall = iter((samples[0], samples[2])), iter((samples[1],))
                with self.subTest(index=index, position=position):
                    self.assertIsNone(c.vendor_reset(1060.0, lambda: next(clock), lambda: next(wall)))

    def test_vendor_reset_with_usable_readings(self):
        for first, wall, second, expected in ((100.0, 1000.0, 101.0, 160.0), (100, 1000, 101, 160.0),
                                              (100.0, 1000.0, 160.0, None)):
            readings = iter((first, second))
            self.assertEqual(c.vendor_reset(1060, lambda: next(readings), lambda: wall), expected)

    def test_vendor_reset_when_finite_readings_overflow(self):
        self.assertIsNone(c.vendor_reset(1.7e308, lambda: 0.0, lambda: -1.7e308))

    def read(self, deadline_at, now=NOW):
        reader = Reader()
        adapter = RouteAdapter(FakeLauncher(), lambda: now, lambda _conn, _name: "", {})
        try:
            return adapter.read_message(reader, deadline_at), reader.waits
        except Deadline:
            return "deadline", reader.waits

    def test_a_deadline_that_bounds_nothing_has_passed(self):
        for index, value in enumerate((HUGE, -HUGE, NAN, INF, -INF, True, FloatSubclass(NOW + 5), None, Spoof())):
            with self.subTest(index=index):
                self.assertEqual(self.read(value), ("deadline", []))

    def test_a_clock_reading_that_bounds_nothing(self):
        for index, now in enumerate((HUGE, -HUGE, NAN, INF, -INF)):
            with self.subTest(index=index):
                self.assertEqual(self.read(NOW, now), ("deadline", []))

    def test_an_integer_deadline_and_an_integer_clock(self):
        for index, now in enumerate((-UNPRINTABLE, UNPRINTABLE, -HUGE, HUGE, True, False)):
            with self.subTest(index=index):
                self.assertEqual(self.read(5, now), ("deadline", []))
        largest = int(1.7e308)  # both readings fit a float, what is left does not
        self.assertEqual(self.read(largest, -largest), ("deadline", []))
        self.assertEqual(self.read(1.7e308, -1.7e308), ("deadline", []))
        self.assertEqual(self.read(5, 2), ({}, [3]))

    def test_a_real_deadline_still_waits_for_what_is_left(self):
        self.assertEqual(self.read(NOW + 5.0), ({}, [5.0]))
        self.assertEqual(self.read(int(NOW) + 5), ({}, [5.0]))
        self.assertEqual(self.read(NOW), ("deadline", []))

    def test_a_run_with_such_a_deadline_is_typed_and_fenced(self):
        for index, value in enumerate((HUGE, NAN, INF)):
            with self.subTest(index=index):
                clock = FakeClock(NOW)
                launcher = FakeLauncher([claude_ok()], clock)
                adapter = ClaudeCodeAdapter(launcher, clock, lambda _conn, _name: "", {})
                out = adapter.run(request(), value)
                self.assertEqual(out["code"], c.DEADLINE_EXCEEDED)
                self.assertEqual(launcher.processes[0].fenced, ["deadline"])


if __name__ == "__main__":
    unittest.main()
