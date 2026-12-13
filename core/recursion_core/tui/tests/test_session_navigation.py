import unittest

from recursion_core.tui.app import TuiApp


class NavigationTest(unittest.TestCase):
    def test_late_list_does_not_replace_transcript(self):
        pending = []
        app = TuiApp(None, clock=lambda: 0, dispatch=lambda *args: pending.append(args))
        app.command("sessions")
        app.command("transcript work")
        method, params, done = pending[0]
        done(method, params, {"code": "ok", "sessions": []})
        self.assertEqual(app.pane, "work")
        self.assertIsNotNone(app.log.latest("sessions"))
