import unittest

from recursion_core.routes.codex import CodexAdapter
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, codex_script, request


class CompletionRequest(unittest.TestCase):
    def test_server_request_cannot_finish_turn(self):
        clock = FakeClock()
        note = {"id": 9, "method": "turn/completed", "params": {"turn": {"status": "completed"}}}
        launch = FakeLauncher([codex_script(text="final", notes=[note])], clock)
        result = CodexAdapter(launch, clock, None, {}).run(request(engine="codex"), clock() + 10)
        self.assertEqual(result["text"], "final")
        reply = launch.processes[0].sent[-1]
        self.assertEqual((reply["id"], reply["error"]["code"]), (9, -32601))
