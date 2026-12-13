import unittest
from unittest.mock import Mock

from recursion_core.routes import contract as c
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.tests.fakes import FakeClock, FakeProcess, request


class UsageAfterSend(unittest.TestCase):
    def test_stdin_error_preserves_unknown_usage(self):
        clock = FakeClock()
        process = FakeProcess([])
        process.close_stdin = Mock(side_effect=OSError)
        adapter = ClaudeCodeAdapter(Mock(return_value=process), clock, None, {})
        result = adapter.run(request(), clock() + 10)
        self.assertEqual(len(process.sent), 1)
        self.assertEqual(result["code"], c.ENGINE_ERROR)
        self.assertEqual(process.fenced, ["io_error"])
        self.assertEqual(len(result["events"]), 1)
        event = result["events"][0]
        self.assertEqual(event["data"]["not_read"], "no_report")
        self.assertIn("session_total", event["data"]["spans"])
