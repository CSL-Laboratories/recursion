import unittest

from recursion_core.routes import contract as c
from recursion_core.routes.codex import CodexAdapter
from recursion_core.routes.tests.fakes import FakeClock, FakeLauncher, codex_script, request


class WindowReset(unittest.TestCase):
    def test_other_window_still_sets_reset(self):
        clock = FakeClock()
        limits = {"primary": {"usedPercent": 100, "resetsAt": 10 ** 400},
                  "secondary": {"usedPercent": 100, "resetsAt": clock() + 30}}
        launch = FakeLauncher([codex_script(limits=limits)], clock)
        adapter = CodexAdapter(launch, clock, None, {}, wall_clock=clock)
        result = adapter.run(request(engine="codex"), clock() + 10)
        self.assertEqual(result["code"], c.PLAN_LIMIT)
        self.assertEqual(result["limit"]["reset_at"], clock() + 30)
