import unittest

from recursion_core.tui.app import TuiApp


class InlineTest(unittest.TestCase):
    def test_redraw_stays_inside_short_terminal(self):
        app = TuiApp(None, clock=lambda: 0)
        app.command("unknown")
        app.notice = "ready"
        for height in range(1, 6):
            app.resize(80, height)
            rows = app.live_rows()
            self.assertLessEqual(len(rows), height)
            self.assertEqual(rows[-1][1], "prompt")
            if height >= 2:
                self.assertIn("error", [style for _, style in rows])
