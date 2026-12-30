"""Vendor numbers no float can hold, and GUI request bodies nested past the JSON parser's limit.

``contract.vendor_reset`` used to raise ``OverflowError`` for a JSON integer such as ``10**400``, which left
``RouteAdapter.run`` as an untyped exception and lost the typed plan limit. ``DaemonControl.gui_transport``
caught only ``ValueError`` around its body parse, so a deeply nested body escaped as ``RecursionError``.
Both must fail closed: None (the breaker's own cooldown) and the standard typed 400.
"""

from __future__ import annotations

import decimal
import enum
import fractions
import json
import math
import sys
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import control_adapter
from recursion_core.routes import ClaudeCodeAdapter, CodexAdapter, ConnectionBreaker, RouteService
from recursion_core.routes import contract as c
from recursion_core.routes.base import RouteAdapter, scalar
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, claude_limit, claude_ok, codex_script, request

HUGE = 10 ** 400
NAN, INF = float("nan"), float("inf")
FLOAT_MAX = sys.float_info.max
PAST_MAX = int(FLOAT_MAX) + 1                 # above the largest float, but rounds down to it: usable
LAST_ROUNDED = int(FLOAT_MAX) + 2 ** 970 - 1  # the largest int that still rounds down to it
FIRST_OVERFLOW = LAST_ROUNDED + 1             # half a unit in the last place above it: OverflowError
MAX_OPEN_S = 8 * 24 * 3600.0                  # the breaker's cap on one open interval
NOW = 1_000_000.0
CONNECTION = "subscription:login-A"
# Past every supported parser's limit. The limit is a call count on 3.12 and 3.13 and the C stack on 3.14, so
# a few thousand levels parse on all of them; 400,000 leave under 21 bytes a level of an 8 MiB stack.
TOO_DEEP = 400_000
PARSES = 2_000
INVALID = (400, b'{"error": "request_invalid"}')
GUI_POSTS = ("/v1/runs/stop", "/v1/operator")


class EqualsEverything(type):
    """``type(v) in (int, float)`` and ``type(v) == int`` both believe this metaclass."""

    def __eq__(cls, other):
        return True

    def __ne__(cls, other):
        return False

    __hash__ = type.__hash__


class Spoof(metaclass=EqualsEverything):
    """Passes ``isinstance(v, int)`` through ``__class__`` and converts to a plausible future epoch."""

    __class__ = property(lambda self: int)

    def __float__(self):
        return NOW + 60.0

    def __le__(self, other):
        return False

    def __gt__(self, other):
        return True


class Raises(int):
    """An int subclass whose number methods must never be reached."""

    def _refuse(self, *_args):
        raise AssertionError("a number method of an untrusted value was called")

    __abs__ = __float__ = __index__ = __le__ = __lt__ = __gt__ = __ge__ = _refuse


class FloatSubclass(float):
    pass


class Epoch(enum.IntEnum):
    LATER = 2_000_000


def overflowing():
    """Finite integers outside the float range: each raised ``OverflowError`` before."""
    return (HUGE, -HUGE, 2 ** 1024, -(2 ** 1024), 10 ** 309, FIRST_OVERFLOW, -FIRST_OVERFLOW)


def unusable():
    """Every value that is not an exact, finite, float-sized number."""
    return (*overflowing(), NAN, -NAN, INF, -INF, True, False, None,
            "2000000", b"2000000", [], {}, (2_000_000,), 2_000_000j, object(), int, float,
            decimal.Decimal("sNaN"), decimal.Decimal("NaN"), decimal.Decimal("Infinity"),
            decimal.Decimal(2_000_000), fractions.Fraction(2_000_000), Spoof(), Raises(2_000_000),
            FloatSubclass(2_000_000.0), Epoch.LATER)


def label(value):
    """A subTest label that never formats the value itself (a huge int, a hostile object)."""
    size = value.bit_length() if type(value) is int else ""
    return f"{object.__repr__(type(value))[:60]} {size}"


class FiniteNumberTests(unittest.TestCase):
    def test_unusable_values_are_refused_without_raising(self):
        for index, value in enumerate(unusable()):
            with self.subTest(index=index, value=label(value)):
                self.assertIs(c.finite_number(value), False)

    def test_exact_numbers_in_range_are_accepted(self):
        for value in (0, -1, 1, 2 ** 63, 0.0, -0.0, 5e-324, NOW, FLOAT_MAX, -FLOAT_MAX,
                      int(FLOAT_MAX), -int(FLOAT_MAX), PAST_MAX, -PAST_MAX, LAST_ROUNDED, -LAST_ROUNDED):
            with self.subTest(value=label(value)):
                self.assertIs(c.finite_number(value), True)
                self.assertTrue(math.isfinite(float(value)))

    def test_it_agrees_with_math_isfinite_on_every_exact_number(self):
        """The Codex adapter picks a window with ``math.isfinite``: a stricter answer here loses its pick."""
        for value in (*overflowing(), PAST_MAX, -PAST_MAX, LAST_ROUNDED, -LAST_ROUNDED, FLOAT_MAX, 0, NOW, NAN, INF):
            try:
                expected = math.isfinite(value)
            except OverflowError:
                expected = False
            with self.subTest(value=label(value)):
                self.assertIs(c.finite_number(value), expected)


class VendorResetTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock(NOW)

    def reset(self, epoch):
        return c.vendor_reset(epoch, self.clock, self.clock)

    def test_overflowing_integers_are_none(self):
        for value in overflowing():
            with self.subTest(value=label(value)):
                self.assertIsNone(self.reset(value))

    def test_every_unusable_value_is_none(self):
        for index, value in enumerate(unusable()):
            with self.subTest(index=index, value=label(value)):
                self.assertIsNone(self.reset(value))

    def test_class_and_metaclass_spoof_is_not_a_number(self):
        spoof = Spoof()
        self.assertIsInstance(spoof, int)             # what the old check asked
        self.assertIn(type(spoof), (int, float))      # what a membership check would ask
        self.assertIsNone(self.reset(spoof))

    def test_the_clocks_are_not_read_for_a_refused_value(self):
        clock, wall = mock.Mock(return_value=NOW), mock.Mock(return_value=NOW)
        for value in (HUGE, NAN, True, Spoof()):
            self.assertIsNone(c.vendor_reset(value, clock, wall))
        clock.assert_not_called()
        wall.assert_not_called()

    def test_real_epochs_are_still_translated(self):
        wall = FakeClock(1_700_000_000.0)
        for epoch in (1_700_000_060, 1_700_000_060.0):
            with self.subTest(epoch=epoch):
                got = c.vendor_reset(epoch, self.clock, wall)
                self.assertEqual(got, NOW + 60.0)
                self.assertIs(type(got), float)

    def test_past_and_present_resets_are_none(self):
        for epoch in (NOW, int(NOW), NOW - 1, 0, -1, -FLOAT_MAX, -int(FLOAT_MAX), -PAST_MAX):
            with self.subTest(epoch=label(epoch)):
                self.assertIsNone(self.reset(epoch))

    def test_the_largest_float_sized_values_stay_finite(self):
        for epoch in (FLOAT_MAX, int(FLOAT_MAX), PAST_MAX, LAST_ROUNDED):
            with self.subTest(epoch=label(epoch)):
                self.assertEqual(self.reset(epoch), FLOAT_MAX)

    def test_a_translation_that_overflows_is_none(self):
        self.assertIsNone(c.vendor_reset(FLOAT_MAX, self.clock, lambda: -FLOAT_MAX))

    def test_the_adapter_method_delegates(self):
        adapter = RouteAdapter(FakeLauncher(), self.clock, lambda *_: "", {}, wall_clock=self.clock)
        self.assertEqual(adapter.vendor_reset(NOW + 30), NOW + 30)
        for value in (*overflowing(), NAN, INF, True, Spoof()):
            with self.subTest(value=label(value)):
                self.assertIsNone(adapter.vendor_reset(value))


class SiblingNumberTests(unittest.TestCase):
    def test_validate_request_types_an_unusable_deadline(self):
        for index, value in enumerate(unusable()):
            with self.subTest(index=index, value=label(value)):
                with self.assertRaises(c.RouteError) as caught:
                    c.validate_request(request(deadline_s=value))
                self.assertEqual((caught.exception.code, caught.exception.detail), (c.REQUEST_INVALID, "deadline_s"))

    def test_validate_request_still_refuses_zero_and_negative_deadlines(self):
        for value in (0, 0.0, -0.0, -1, -0.5, -FLOAT_MAX):
            with self.subTest(value=value), self.assertRaises(c.RouteError) as caught:
                c.validate_request(request(deadline_s=value))
            self.assertEqual(caught.exception.detail, "deadline_s")

    def test_validate_request_keeps_a_usable_deadline(self):
        for value in (1, 0.5, 60.0, FLOAT_MAX):
            with self.subTest(value=value):
                self.assertEqual(c.validate_request(request(deadline_s=value))["deadline_s"], value)

    def test_limit_signal_drops_an_unusable_reset(self):
        for index, value in enumerate(unusable()):
            with self.subTest(index=index, value=label(value)):
                signal = c.limit_signal("connection", "vendor.window", reset_at=value)
                self.assertEqual(signal, {"scope": "connection", "model": None, "reset_at": None,
                                          "source": "vendor.window"})

    def test_limit_signal_keeps_a_usable_reset(self):
        for value in (0, -1, NOW, int(NOW)):
            with self.subTest(value=value):
                self.assertEqual(c.limit_signal("model", "w", model="m", reset_at=value)["reset_at"], value)

    def test_event_scalars_stay_strict_json(self):
        for index, value in enumerate(unusable()):
            if type(value) is bool or type(value) is str:  # ``in`` would skip Spoof: its type equals everything
                continue
            with self.subTest(index=index, value=label(value)):
                self.assertIsNone(scalar(value))

    def test_event_scalars_keep_ordinary_values(self):
        for value in ("", "rejected", True, False, None, 0, 429, -1, 1.5, 2 ** 63):
            with self.subTest(value=value):
                self.assertIs(scalar(value), value)


class AdapterRunTests(unittest.TestCase):
    """The same numbers as a vendor would send them: a JSON line on the engine's stdout."""

    def service(self, engine, adapter_type, script):
        clock = FakeClock(NOW)
        self.launcher = FakeLauncher([script], clock)
        adapter = adapter_type(self.launcher, clock, lambda *_: "", {}, wall_clock=clock)
        self.breaker = ConnectionBreaker(clock, cooldown_s=15.0)
        return RouteService({engine: adapter}, self.breaker, clock)

    def test_claude_rate_limit_event_with_an_unusable_reset_is_still_a_plan_limit(self):
        for raw in (str(HUGE), str(-HUGE), "1e999", "-1e999", "NaN", "true", '"soon"'):
            with self.subTest(raw=raw[:8]):
                script = [json.dumps(line).replace('"@"', raw) for line in claude_limit(reset_at="@")]
                self.assertIn(raw, script[1])
                result = self.service("claude_code", ClaudeCodeAdapter, script).handle(request())
                self.assertEqual((result["code"], result["breaker_effect"]), (c.PLAN_LIMIT, "opened"))
                self.assertIsNone(result["limit"]["reset_at"])
                self.assertEqual(result["limit_notice"]["reset_at"], NOW + 15.0)  # the breaker's own cooldown
                self.assertEqual(self.breaker.state(CONNECTION), "open")
                self.assertNotIn("unexpected_error", self.launcher.processes[0].fenced)
                json.dumps(result, allow_nan=False)

    def test_claude_result_envelope_with_a_huge_reset_is_still_a_plan_limit(self):
        final = {"type": "result", "subtype": "error_during_execution", "is_error": True, "result": "limit",
                 "api_error_params": {"rate_limit_info": {"rateLimitType": "seven_day_opus", "resetsAt": HUGE}}}
        result = self.service("claude_code", ClaudeCodeAdapter, [final]).handle(request())
        self.assertEqual(result["code"], c.PLAN_LIMIT)
        self.assertEqual((result["limit"]["scope"], result["limit"]["model"]), ("model", "opus"))
        self.assertIsNone(result["limit"]["reset_at"])

    def test_claude_real_reset_is_still_used(self):
        script = claude_limit(reset_at=int(NOW) + 90)
        result = self.service("claude_code", ClaudeCodeAdapter, script).handle(request())
        self.assertEqual(result["limit"]["reset_at"], NOW + 90)
        self.assertEqual(result["events"][0]["data"]["resetsAt"], int(NOW) + 90)

    def test_an_allowed_window_with_a_huge_reset_does_not_end_the_run(self):
        info = {"type": "rate_limit_event", "rate_limit_info": {"status": "allowed", "resetsAt": HUGE}}
        result = self.service("claude_code", ClaudeCodeAdapter, [info, *claude_ok("done")]).handle(request())
        self.assertEqual((result["code"], result["text"]), (None, "done"))
        self.assertIsNone(result["events"][0]["data"]["resetsAt"])

    def test_codex_windows_with_huge_resets_are_still_a_plan_limit(self):
        limits = {"primary": {"usedPercent": 100, "resetsAt": HUGE},
                  "secondary": {"usedPercent": 100, "resetsAt": -HUGE}}
        result = self.service("codex", CodexAdapter, codex_script(limits=limits)).handle(request(engine="codex"))
        self.assertEqual(result["code"], c.PLAN_LIMIT)
        self.assertIsNone(result["limit"]["reset_at"])

    def assert_fenced_until(self, resets, reset_at, until):
        """Two exhausted Codex windows, in both orders: refused up to ``until``, then one probe."""
        for first, second in (resets, resets[::-1]):
            with self.subTest(primary=label(first), secondary=label(second)):
                limits = {"primary": {"usedPercent": 100, "resetsAt": first},
                          "secondary": {"usedPercent": 100, "resetsAt": second}}
                service = self.service("codex", CodexAdapter, codex_script(limits=limits))
                result = service.handle(request(engine="codex"))
                self.assertEqual((result["code"], result["breaker_effect"]), (c.PLAN_LIMIT, "opened"))
                self.assertEqual(result["limit"]["reset_at"], reset_at)
                self.assertEqual(result["limit_notice"]["reset_at"], until)
                clock = self.launcher.clock
                for now in (NOW + 15.0, until - 1.0):  # 15 s is this breaker's own cooldown: the early retry
                    clock.now = now
                    refused = self.breaker.admit(CONNECTION, "m", "t2")
                    self.assertEqual((refused["code"], refused["retry_at"]), (c.BREAKER_OPEN, until))
                clock.now = until
                self.assertTrue(self.breaker.admit(CONNECTION, "m", "t2")["admitted"])

    def test_codex_mixed_windows_skip_a_reset_no_float_can_hold(self):
        for value in (HUGE, FIRST_OVERFLOW):
            self.assert_fenced_until((value, NOW + 30), NOW + 30, NOW + 30)

    def test_codex_mixed_windows_never_reopen_before_the_real_reset(self):
        """The adapter picks the larger reset; refusing it here would retry on the cooldown, before NOW + 3600."""
        for value in (PAST_MAX, LAST_ROUNDED):
            self.assert_fenced_until((value, NOW + 3600), FLOAT_MAX, NOW + MAX_OPEN_S)


class OperatorHost:
    def __init__(self):
        self.calls = []

    def operator(self, command):
        self.calls.append(command)
        return 200, {"status_code": "ok"}


def deep_bodies(depth):
    """The same nesting as an array, inside the member each path reads, and as objects."""
    arrays = b"[" * depth + b"]" * depth
    return {
        "array": arrays,
        "run_id": b'{"run_id": ' + arrays + b"}",
        "command": b'{"command": "board", "arguments": ' + arrays + b"}",
        "objects": b'{"a":' * depth + b"1" + b"}" * depth,
        "unclosed": b"[" * depth,
    }


class GuiTransportTests(unittest.TestCase):
    def setUp(self):
        self.host = OperatorHost()
        self.control = control_adapter.DaemonControl(None, None, None, SimpleNamespace(results={}), ".",
                                                     plugins=self.host)
        self.stops = []
        patched = mock.patch.object(self.control, "call", self.answer)
        patched.start()
        self.addCleanup(patched.stop)

    def answer(self, method, params=None):
        self.stops.append((method, params))
        return {"code": "run_unknown"}

    def assert_nothing_dispatched(self):
        self.assertEqual((self.stops, self.host.calls), ([], []))

    def test_the_deep_bodies_are_past_the_parser_limit(self):
        for name, body in deep_bodies(TOO_DEEP).items():
            with self.subTest(body=name), self.assertRaises(RecursionError):
                json.loads(body)

    def test_a_body_past_the_parser_limit_is_the_typed_400(self):
        for path in GUI_POSTS:
            for name, body in deep_bodies(TOO_DEEP).items():
                with self.subTest(path=path, body=name):
                    self.assertEqual(self.control.gui_transport("POST", path, body), INVALID)
        self.assert_nothing_dispatched()

    def test_it_is_the_same_on_a_worker_thread(self):
        answers = []

        def work():
            for path in GUI_POSTS:
                try:
                    answers.append(self.control.gui_transport("POST", path, deep_bodies(TOO_DEEP)["run_id"]))
                except BaseException as exc:  # noqa: BLE001  reported by the assertion below
                    answers.append(type(exc).__name__)

        worker = threading.Thread(target=work)
        worker.start()
        worker.join(60)
        self.assertFalse(worker.is_alive())
        self.assertEqual(answers, [INVALID, INVALID])
        self.assert_nothing_dispatched()

    def test_the_transport_still_serves_after_a_deep_body(self):
        self.assertEqual(self.control.gui_transport("POST", "/v1/runs/stop", b"[" * TOO_DEEP), INVALID)
        status, raw = self.control.gui_transport("POST", "/v1/runs/stop", b'{"run_id": "run-1"}')
        self.assertEqual((status, json.loads(raw)), (200, {"code": "run_unknown"}))
        self.assertEqual(self.stops, [("run.stop", {"run_id": "run-1"})])
        status, raw = self.control.gui_transport("POST", "/v1/operator", b'{"command": "board"}')
        self.assertEqual((status, json.loads(raw)), (200, {"status_code": "ok"}))
        self.assertEqual(self.host.calls, [{"command": "board"}])

    def test_other_malformed_bodies_keep_the_same_400(self):
        array = deep_bodies(PARSES)["array"]
        self.assertIsInstance(json.loads(array), list)  # parses: refused because it is not an object
        for path in GUI_POSTS:
            for body in (array, None, b"", b"{", b"[]", b"null", b"1", b'"x"', b"\xff\xfe\xfd", b"9" * 5_000):
                with self.subTest(path=path, body=(body or b"")[:8]):
                    self.assertEqual(self.control.gui_transport("POST", path, body), INVALID)
        self.assert_nothing_dispatched()

    def test_only_the_parse_is_guarded(self):
        """A RecursionError out of the control API is not the request's fault and is not a 400."""
        with mock.patch.object(self.control, "call", side_effect=RecursionError):
            with self.assertRaises(RecursionError):
                self.control.gui_transport("POST", "/v1/runs/stop", b'{"run_id": "run-1"}')


if __name__ == "__main__":
    unittest.main()
