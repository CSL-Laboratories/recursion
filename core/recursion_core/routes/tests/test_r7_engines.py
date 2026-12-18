"""The R7 engine seam (ENG-0): maturity tags, the nine-name route contract and the profile route's pin.

Nothing here launches an engine. The table, the contract and the profile adapter are read or driven with a
mock launcher, so each test runs the same on every host.
"""

from __future__ import annotations

import json
import os
import unittest
from unittest import mock

from recursion_core.routes import contract as c
from recursion_core.routes import engines
from recursion_core.routes.breaker import ConnectionBreaker
from recursion_core.routes.profile_route import ProfileRouteAdapter
from recursion_core.routes.service import RouteService
from recursion_core.subscription_routes.tests.test_owner_calls import _Calls
from recursion_core.subscription_routes.tests.test_subscription_routes import FAKE_KEY

SUPPORTED = {"claude_code", "codex", "opencode", "grok", "antigravity", "gemini_cli"}
BETA = {"cursor", "pi", "hermes"}


def _request(engine: str, kind: str = "api_key", **conn: str) -> dict:
    connection = {"kind": kind, "id": "k1", **conn}
    if kind == "api_key" and "credential_env" not in connection:
        connection["credential_env"] = "GEMINI_API_KEY"
    return {"contract": "recursion.route/v0", "request_id": "r1", "tenant": "t1", "prompt": "hello",
            "deadline_s": 30.0, "route": {"engine": engine, "model": "m1", "connection": connection}}


class MaturityTests(unittest.TestCase):
    def test_maturity_is_the_nine_with_six_supported_and_three_beta(self) -> None:
        self.assertEqual(set(engines.CATALOGUE) - {"recursion_loop"}, set(engines.MATURITY))
        self.assertEqual(SUPPORTED, {n for n, tag in engines.MATURITY.items() if tag == engines.SUPPORTED})
        self.assertEqual(BETA, {n for n, tag in engines.MATURITY.items() if tag == engines.BETA})
        self.assertEqual(tuple(n for n in engines.CATALOGUE if n != "recursion_loop"), engines.ROUTED)
        with self.assertRaises(TypeError):
            engines.MATURITY["recursion_loop"] = engines.BETA  # read-only

    def test_catalogue_seeded_and_profile_engines_are_unchanged(self) -> None:
        self.assertEqual(10, len(engines.CATALOGUE))
        self.assertEqual(("claude_code", "codex"), engines.SEEDED)
        self.assertEqual(engines.SEEDED, engines.CATALOGUE[:2])
        self.assertEqual(("pi", "hermes", "opencode"), c.PROFILE_ENGINES)

    def test_maturity_of_other_values_is_none(self) -> None:
        for value in ("recursion_loop", "gemini", "", None, 1, b"codex", ("codex",)):
            with self.subTest(value=value):
                self.assertIsNone(engines.maturity(value))
        self.assertEqual(engines.SUPPORTED, engines.maturity("grok"))
        self.assertEqual(engines.BETA, engines.maturity("cursor"))

    def test_one_argv_element_bound_is_linux_max_arg_strlen_less_the_nul(self) -> None:
        self.assertEqual(131071, engines.MAX_ARG_BYTES)


class ContractTests(unittest.TestCase):
    """The route contract keeps master's five engines in this change: widening it waits on the routing tests."""

    def test_contract_engines_are_masters_five_and_all_routed(self) -> None:
        self.assertEqual(("claude_code", "codex", "pi", "hermes", "opencode"), c.ENGINES)
        self.assertLessEqual(set(c.ENGINES), set(engines.ROUTED))

    def test_an_engine_outside_the_contract_is_engine_unknown_before_any_adapter(self) -> None:
        launcher = mock.MagicMock(name="launcher")
        clock = lambda: 1000.0  # noqa: E731
        service = RouteService({}, ConnectionBreaker(clock), clock)
        for engine in sorted(set(engines.ROUTED) - set(c.ENGINES)):
            with self.subTest(engine=engine):
                answer = service.handle(_request(engine))
                self.assertEqual((c.ENGINE_UNKNOWN, engine), (answer["code"], answer.get("detail")), answer)
        launcher.assert_not_called()


@unittest.skipIf(os.name == "nt", "POSIX links and home checks")
class ProfileRouteSeamTests(_Calls):
    """The profile route takes its wrapper pin beside the route, so the route stays pure JSON (ENG-0)."""

    def _pi_request(self) -> dict:
        route = {"engine": "pi", "model": "anthropic/m", "home": str(self.home), "profile": self.profile(),
                 "connection": {"kind": "api_key", "id": "k1", "credential_env": "ANTHROPIC_API_KEY"}}
        return {"request_id": "r1", "route": route, "prompt": "hello"}

    def _adapter(self, argv=None, **kwargs) -> ProfileRouteAdapter:
        argv = argv or (lambda request: [self.launcher_path, "run", "anthropic/m"])
        def driver(process, request, deadline_at, events):
            return c.result(request["request_id"], None, text="done")
        return ProfileRouteAdapter("pi", self.launcher, lambda: 0.0, lambda *_: FAKE_KEY, self.parent(),
                                   argv=argv, driver=driver, operator_home=str(self.operator), **kwargs)

    def test_a_wrapper_given_to_the_adapter_guards_a_pure_json_route(self) -> None:
        request = self._pi_request()
        self.assertEqual(request["route"], json.loads(json.dumps(request["route"])))
        answer = self._adapter(wrapper=self.wrapper).run(request, 30.0)
        self.assertEqual(("ok", None, "done"), (answer["status"], answer["code"], answer["text"]),
                         answer)
        self.assertEqual(1, self.launcher.call_count)
        self.assertEqual(self.launcher_path, self.launcher.call_args[0][0][0])

    def test_without_a_wrapper_pi_is_refused_before_the_launcher(self) -> None:
        answer = self._adapter().run(self._pi_request(), 30.0)
        self.assertEqual(c.SUBSCRIPTION_ROUTE_REFUSED, answer["code"], answer)
        self.launcher.assert_not_called()

    def test_a_route_error_from_argv_is_a_typed_answer(self) -> None:
        def argv(request):
            raise c.RouteError(c.LAUNCH_REFUSED, "prompt_leading_dash")
        answer = self._adapter(argv=argv, wrapper=self.wrapper).run(self._pi_request(), 30.0)
        self.assertEqual((c.LAUNCH_REFUSED, "prompt_leading_dash"), (answer["code"], answer.get("detail")))
        self.launcher.assert_not_called()

    def test_a_wrapper_that_is_not_a_wrapper_install_is_refused_at_construction(self) -> None:
        for bad in ({"launcher_path": self.launcher_path}, (self.launcher_path,), "pin"):
            with self.subTest(bad=type(bad).__name__), self.assertRaises(TypeError):
                self._adapter(wrapper=bad)


if __name__ == "__main__":
    unittest.main()
