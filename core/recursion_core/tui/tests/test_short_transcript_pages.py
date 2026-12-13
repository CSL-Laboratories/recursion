import unittest

from recursion_core.tui.app import TuiApp


class ShortPageTest(unittest.TestCase):
    def test_check_line_fills_a_page(self):
        cursors = []

        def reply(method, params, done):
            cursor = params["cursor"]
            cursors.append(cursor["seq"])
            seq = cursor["seq"] + 1
            line = {"seq": seq, "event_type": "engine.output", "text": str(seq)}
            done(method, params, {"code": "ok", "projection": "transcript",
                                  "lines": [line], "cursor": dict(cursor, seq=seq),
                                  "epoch_advanced": False, "more": seq < 2})

        app = TuiApp(None, clock=lambda: 0, dispatch=reply)
        app.open_transcript("work")
        self.assertEqual(cursors, [0, 0])
        self.assertEqual(app.transcript_rows["work"].source(), ["1"])
        self.assertIn("no progress", app.error_row())
