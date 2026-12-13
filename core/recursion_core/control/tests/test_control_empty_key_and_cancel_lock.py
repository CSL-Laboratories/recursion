"""An explicitly empty client key still dedupes a retried start, and an interrupted start drops its slot count."""

from __future__ import annotations

import asyncio
import io
import json
import unittest
from unittest import mock

from recursion_core.control import cli
from recursion_core.control.api import ArgumentError, ControlAPI, _run_lock_key, control_params
from recursion_core.control.mcp_tools import call_tool
from recursion_core.control.registry import InMemoryRunRegistry, LockOrderError
from recursion_core.tui.protocol import parse_command

START = ["start", "--tenant", "t", "--engine", "claude", "--prompt", "hello"]
PARAMS = {"tenant": "t", "engine": "claude", "prompt": "hello", "client_key": "key"}


def _api(starter: mock.Mock) -> ControlAPI:
    ids = iter(("run-a", "run-b", "run-c"))
    return ControlAPI(InMemoryRunRegistry(), None, starter, lambda: 0, new_run_id=lambda: next(ids))


class EmptyClientKeyTests(unittest.TestCase):
    def test_cli_retry_with_an_empty_key_starts_once(self) -> None:
        starter = mock.Mock(return_value={"cgroup": "/fake/run"})
        api = _api(starter)
        answers = []
        for _ in range(2):
            out = io.StringIO()
            self.assertEqual(cli.main(START + ["--client-key", ""], api, out, io.StringIO()), 0)
            answers.append(json.loads(out.getvalue()))
        self.assertEqual(starter.call_count, 1)
        self.assertEqual(answers[0]["run"]["run_id"], answers[1]["run"]["run_id"])

    def test_cli_without_a_key_still_starts_each_time(self) -> None:
        starter = mock.Mock(return_value={"cgroup": "/fake/run"})
        api = _api(starter)
        answers = []
        for _ in range(2):
            out = io.StringIO()
            self.assertEqual(cli.main(START, api, out, io.StringIO()), 0)
            answers.append(json.loads(out.getvalue()))
        self.assertEqual(starter.call_count, 2)
        self.assertNotEqual(answers[0]["run"]["run_id"], answers[1]["run"]["run_id"])

    def test_cli_sends_an_empty_key_and_omits_an_absent_one(self) -> None:
        api = mock.Mock()
        api.call.return_value = {"code": "ok"}
        cli.main(START + ["--client-key", ""], api, io.StringIO(), io.StringIO())
        method, params = api.call.call_args[0]
        self.assertIn("client_key", params)
        self.assertEqual(("run.start", ""), (method, params["client_key"]))
        cli.main(START, api, io.StringIO(), io.StringIO())
        self.assertNotIn("client_key", api.call.call_args[0][1])

    def test_tui_keeps_an_empty_key_and_omits_an_absent_one(self) -> None:
        _, params = parse_command("start --tenant t --engine claude --prompt hello --client-key ''")
        self.assertIn("client_key", params)
        self.assertEqual("", params["client_key"])
        _, params = parse_command("start --tenant t --engine claude --prompt hello")
        self.assertNotIn("client_key", params)

    def test_tui_retry_with_an_empty_key_starts_once(self) -> None:
        starter = mock.Mock(return_value={"cgroup": "/fake/run"})
        api = _api(starter)
        method, params = parse_command("start --tenant t --engine claude --prompt hello --client-key ''")
        answers = [api.call(method, dict(params)) for _ in range(2)]
        self.assertEqual(["started", "started"], [a["code"] for a in answers])
        self.assertEqual(starter.call_count, 1)
        self.assertEqual(answers[0]["run"]["run_id"], answers[1]["run"]["run_id"])

    def test_mcp_retry_with_an_empty_key_starts_once(self) -> None:
        starter = mock.Mock(return_value={"cgroup": "/fake/run"})
        api = _api(starter)
        given = dict(PARAMS, client_key="")
        answers = [call_tool(api, "recursion_run_start", dict(given)) for _ in range(2)]
        self.assertEqual([False, False], [a["isError"] for a in answers])
        self.assertEqual(starter.call_count, 1)
        self.assertEqual(answers[0]["structuredContent"]["run"]["run_id"],
                         answers[1]["structuredContent"]["run"]["run_id"])

    def test_an_empty_key_is_a_key_of_its_own(self) -> None:
        starter = mock.Mock(return_value={"cgroup": "/fake/run"})
        api = _api(starter)
        empty = api.call("run.start", dict(PARAMS, client_key=""))
        other = api.call("run.start", dict(PARAMS, client_key="key"))
        reused = api.call("run.start", dict(PARAMS, client_key="", prompt="other"))
        self.assertEqual(starter.call_count, 2)
        self.assertNotEqual(empty["run"]["run_id"], other["run"]["run_id"])
        self.assertEqual({"code": "request_invalid", "detail": "client_key_reused"}, reused)


class EmptyClientKeyPreflightTests(unittest.TestCase):
    def test_preflight_keeps_an_empty_client_key(self) -> None:
        given = dict(PARAMS, client_key="")
        checked = control_params("run.start", given)
        self.assertEqual(given, checked)
        self.assertIsNot(given, checked)
        self.assertEqual("", checked["client_key"])
        self.assertIsNone(control_params("run.start", dict(PARAMS, client_key=None))["client_key"])

    def test_preflight_still_refuses_a_bad_client_key(self) -> None:
        for bad in (7, b"", b"key", ["key"], {"k": 1}, False, 0.0, "\ud800", "k\udfff"):
            with self.subTest(client_key=bad):
                with self.assertRaises(ArgumentError) as caught:
                    control_params("run.start", dict(PARAMS, client_key=bad))
                self.assertEqual("client_key", str(caught.exception))

    def test_preflight_still_refuses_every_other_empty_text_field(self) -> None:
        cases = (
            ("run.start", dict(PARAMS, client_key="", tenant=""), "tenant"),
            ("run.start", dict(PARAMS, client_key="", engine=""), "engine"),
            ("run.start", dict(PARAMS, client_key="", prompt=""), "prompt"),
            ("run.status", {"run_id": ""}, "run_id"),
            ("run.stop", {"run_id": ""}, "run_id"),
            ("run.list", {"after": ""}, "after"),
            ("run.start", dict(PARAMS, client_key="", extra=""), "arguments_invalid"),
        )
        for method, args, field in cases:
            with self.subTest(method=method, field=field):
                with self.assertRaises(ArgumentError) as caught:
                    control_params(method, args)
                self.assertEqual(field, str(caught.exception))

    def test_a_refused_key_launches_nothing_on_any_surface(self) -> None:
        starter = mock.Mock(return_value={"cgroup": "/fake/run"})
        api = _api(starter)
        for bad in (7, "\ud800"):
            with self.subTest(client_key=bad):
                self.assertEqual({"code": "request_invalid", "detail": "client_key"},
                                 api.call("run.start", dict(PARAMS, client_key=bad)))
                answer = call_tool(api, "recursion_run_start", dict(PARAMS, client_key=bad))
                self.assertEqual({"code": "request_invalid", "detail": "client_key"}, answer["structuredContent"])
        starter.assert_not_called()


class InterruptedStartSlotTests(unittest.TestCase):
    def test_an_interrupted_lock_wait_drops_the_slot(self) -> None:
        for error in (KeyboardInterrupt, asyncio.CancelledError):
            with self.subTest(error=error.__name__):
                starter = mock.Mock()
                api = _api(starter)
                with mock.patch.object(api._locks, "acquire", side_effect=error):
                    with self.assertRaises(error):
                        api.start(dict(PARAMS))
                self.assertEqual({}, api._start_locks)
                self.assertEqual([], api._locks.held_keys())
                self.assertIsNone(getattr(api._local, "owner", None))
                starter.assert_not_called()

    def test_a_lock_order_refusal_drops_the_slot(self) -> None:
        # No fake: the lock table itself refuses a start key while this owner holds a run key.
        starter = mock.Mock()
        api = _api(starter)
        api._enter_owner()
        try:
            owner = api._local.owner
            api._locks.acquire(owner, [_run_lock_key("held")])
            with self.assertRaises(LockOrderError):
                api.start(dict(PARAMS))
            api._locks.release(owner, [_run_lock_key("held")])
        finally:
            api._exit_owner()
        self.assertEqual({}, api._start_locks)
        self.assertEqual([], api._locks.held_keys())
        starter.assert_not_called()

    def test_the_same_key_starts_normally_after_an_interruption(self) -> None:
        starter = mock.Mock(return_value={"cgroup": "/fake/run"})
        api = _api(starter)
        with mock.patch.object(api._locks, "acquire", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                api.start(dict(PARAMS))
        answer = api.start(dict(PARAMS))
        self.assertEqual("run-a", answer["run"]["run_id"])
        self.assertEqual(1, starter.call_count)
        self.assertEqual({}, api._start_locks)
        self.assertEqual([], api._locks.held_keys())


if __name__ == "__main__":
    unittest.main()
