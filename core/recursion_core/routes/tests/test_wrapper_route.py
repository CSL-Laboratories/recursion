"""WrapperRouteAdapter (R7, ENG-0): Cursor and Antigravity through their subscription_routes guards.

The guards are the real ones with real measured pins; only the launcher is a mock, so nothing is started.
"""

from __future__ import annotations

import os
import unittest

from recursion_core.routes import contract as c
from recursion_core.routes.base import Deadline, _Protocol
from recursion_core.routes.wrapper_route import WRAPPER_ENGINES, WrapperRouteAdapter
from recursion_core.subscription_routes.tests.test_owner_calls import _Calls


@unittest.skipIf(os.name == "nt", "POSIX links and home checks")
class WrapperRouteTests(_Calls):
    def _request(self, engine: str, kind: str = "subscription", home: object = None) -> dict:
        route = {"engine": engine, "model": "m1", "connection": {"kind": kind, "id": "login"},
                 "home": str(self.home) if home is None else home}
        return {"request_id": "r1", "route": route, "prompt": "hello"}

    def _pin(self, engine: str):
        if engine == "cursor":
            return self.wrapper
        return ("1.2.3", str(self.agy / "agy"), str(self.agy / "agy-launch"), self.agy_pin)

    def _adapter(self, engine: str, *, argv=None, driver=None, **kwargs) -> WrapperRouteAdapter:
        self.argv_calls = []

        def default_argv(request):
            self.argv_calls.append(request["request_id"])
            return [self.pinned_argv0(engine), "run", "m1"]

        driver = driver or (lambda process, request, deadline_at, events:
                            c.result(request["request_id"], None, text="done"))
        return WrapperRouteAdapter(engine, self.launcher, lambda: 0.0, lambda *_: "", self.parent(),
                                   argv=argv or default_argv, driver=driver, pin=self._pin(engine),
                                   operator_home=str(self.operator), **kwargs)

    def test_both_engines_launch_through_their_guard(self) -> None:
        self.assertEqual(("cursor", "antigravity"), WRAPPER_ENGINES)
        for engine in WRAPPER_ENGINES:
            with self.subTest(engine=engine):
                self.launcher.reset_mock()
                answer = self._adapter(engine).run(self._request(engine), 30.0)
                self.assertEqual(("ok", None, "done"), (answer["status"], answer["code"], answer["text"]),
                                 answer)
                self.assertEqual(1, self.launcher.call_count)
                self.assertEqual(self.pinned_argv0(engine), self.launcher.call_args[0][0][0])
                self.assertEqual(str(self.home), self.launcher.call_args[1]["env"]["HOME"])

    def test_wrapper_route_refuses_api_key_before_the_guard(self) -> None:
        for engine in WRAPPER_ENGINES:
            for kind in ("api_key", "passthrough"):
                with self.subTest(engine=engine, kind=kind):
                    answer = self._adapter(engine).run(self._request(engine, kind), 30.0)
                    self.assertEqual((c.LAUNCH_REFUSED, "wrapper route carries no credential"),
                                     (answer["code"], answer.get("detail")))
                    self.assertEqual([], self.argv_calls)
        self.launcher.assert_not_called()

    def test_a_route_without_a_home_is_refused(self) -> None:
        for home in ("", 7):
            answer = self._adapter("cursor").run(self._request("cursor", home=home), 30.0)
            self.assertEqual((c.LAUNCH_REFUSED, "route.home"), (answer["code"], answer.get("detail")))
        self.launcher.assert_not_called()

    def test_wrapper_route_maps_guard_refusal(self) -> None:
        for engine in WRAPPER_ENGINES:
            with self.subTest(engine=engine):
                adapter = self._adapter(engine, argv=lambda request: ["/usr/bin/not-the-pinned-one", "run", "m1"])
                answer = adapter.run(self._request(engine), 30.0)
                self.assertEqual((c.SUBSCRIPTION_ROUTE_REFUSED, "argv0_not_pinned"),
                                 (answer["code"], answer.get("detail")))
        (self.install / "lib.js").write_text("lib-v2\n", encoding="ascii")  # the pinned package changed
        answer = self._adapter("cursor").run(self._request("cursor"), 30.0)
        self.assertEqual((c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_mismatch"), (answer["code"], answer.get("detail")))
        self.launcher.assert_not_called()

    def test_a_route_error_from_argv_is_a_typed_answer(self) -> None:
        def argv(request):
            raise c.RouteError(c.LAUNCH_REFUSED, "prompt_too_long_for_argv")
        for engine in WRAPPER_ENGINES:
            answer = self._adapter(engine, argv=argv).run(self._request(engine), 30.0)
            self.assertEqual((c.LAUNCH_REFUSED, "prompt_too_long_for_argv"), (answer["code"], answer.get("detail")))
        self.launcher.assert_not_called()

    def test_pre_launch_is_a_zero_argument_hook_run_first(self) -> None:
        calls = []

        def floor():
            calls.append("floor")
            raise c.RouteError(c.LAUNCH_REFUSED, "engine_version_fail_open_refused:1.5.27")
        answer = self._adapter("antigravity", pre_launch=floor).run(self._request("antigravity", "api_key"), 30.0)
        self.assertEqual((c.LAUNCH_REFUSED, "engine_version_fail_open_refused:1.5.27"),
                         (answer["code"], answer.get("detail")))
        self.assertEqual(["floor"], calls)
        self.launcher.assert_not_called()
        answer = self._adapter("antigravity", pre_launch=lambda: calls.append("ok")).run(
            self._request("antigravity"), 30.0)
        self.assertEqual(("ok", None, "done"), (answer["status"], answer["code"], answer["text"]),
                         answer)
        self.assertEqual(["floor", "ok"], calls)
        with self.assertRaises(TypeError):
            self._adapter("antigravity", pre_launch="1.5.27")

    def test_the_pin_and_engine_are_checked_at_construction(self) -> None:
        with self.assertRaises(ValueError):
            WrapperRouteAdapter("pi", self.launcher, lambda: 0.0, lambda *_: "", {}, argv=list, driver=dict,
                                pin=self.wrapper)
        bad_pins = {"cursor": [self._pin("antigravity"), None, (self.wrapper,)],
                    "antigravity": [self.wrapper, ("1.2.3", "", "x", self.agy_pin), ("1.2.3", "a", "b"),
                                    ("1.2.3", "a", "b", "not-a-pin")]}
        for engine, pins in bad_pins.items():
            for pin in pins:
                with self.subTest(engine=engine, pin=repr(pin)[:40]), self.assertRaises(TypeError):
                    WrapperRouteAdapter(engine, self.launcher, lambda: 0.0, lambda *_: "", {}, argv=list,
                                        driver=dict, pin=pin)

    def test_wrapper_route_fences_on_every_exception(self) -> None:
        cases = ((Deadline(), "deadline", c.DEADLINE_EXCEEDED), (_Protocol("bad frame"), "protocol_error",
                 c.PROTOCOL_ERROR), (OSError("pipe"), "io_error", c.ENGINE_ERROR))
        for engine in WRAPPER_ENGINES:
            for exc, fence, code in cases:
                with self.subTest(engine=engine, fence=fence):
                    self.launcher.reset_mock()

                    def driver(process, request, deadline_at, events, exc=exc):
                        raise exc
                    answer = self._adapter(engine, driver=driver).run(self._request(engine), 30.0)
                    self.assertEqual(code, answer["code"], answer)
                    self.launcher.return_value.fence.assert_called_once_with(fence)
            with self.subTest(engine=engine, fence="unexpected_error"):
                self.launcher.reset_mock()

                def interrupted(process, request, deadline_at, events):
                    raise KeyboardInterrupt
                with self.assertRaises(KeyboardInterrupt):
                    self._adapter(engine, driver=interrupted).run(self._request(engine), 30.0)
                self.launcher.return_value.fence.assert_called_once_with("unexpected_error")


if __name__ == "__main__":
    unittest.main()
