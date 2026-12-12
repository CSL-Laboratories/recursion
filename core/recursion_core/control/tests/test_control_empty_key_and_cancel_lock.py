"""An explicitly empty client key still dedupes a retried start, and an interrupted start drops its slot count."""

from __future__ import annotations

import asyncio
import io
import json
import unittest
from unittest import mock

from recursion_core.control import cli
from recursion_core.control.api import ControlAPI, _run_lock_key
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
