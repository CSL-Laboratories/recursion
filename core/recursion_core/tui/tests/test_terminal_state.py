import errno
import io
import os
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from recursion_core.tui import term
from recursion_core.tui.app import TuiApp


class TerminalStateTests(unittest.TestCase):
    def test_plain_interrupt_seals_log(self):
        def lines():
            yield "conditions\n"
            raise KeyboardInterrupt

        api = Mock()
        api.call.return_value = {"code": "ok", "runs": []}
        app = TuiApp(api, clock=lambda: 0)
        out = io.StringIO()
        try:
            result = term.plain(api, lines(), out, {}, app=app)
        except KeyboardInterrupt:
            self.fail("input interrupt escaped")
        self.assertEqual(result, 0)
        self.assertTrue(app.log.sealed)
        self.assertIn("conditions now: none", out.getvalue())
        api.call.assert_called_once_with("run.list", {})

    def test_resize_uses_live_dimensions(self):
        tty = term.Tty.__new__(term.Tty)
        first = os.terminal_size((90, 30))
        smaller = os.terminal_size((60, 20))
        with patch.dict(os.environ, COLUMNS="90", LINES="30"):
            with patch.object(os, "get_terminal_size", side_effect=[first, smaller, OSError()]):
                self.assertEqual(tty.size(), first)
                self.assertEqual(tty.size(), smaller)
                self.assertEqual(tty.size(), first)

    def test_screen_restored_after_first_flush_error(self):
        for frame_hz in (0, 120):
            with self.subTest(frame_hz=frame_hz):
                tty = Mock()
                tty.size.return_value = os.terminal_size((80, 24))
                out = io.StringIO()
                out.flush = Mock(side_effect=[OSError(errno.ENOSPC, "full"), None, None])
                with self.assertRaises(OSError) as caught:
                    term.interactive(None, out, {}, tty, frame_hz=frame_hz)
                self.assertEqual(caught.exception.errno, errno.ENOSPC)
                self.assertTrue(out.getvalue().endswith("\x1b[?25h\x1b[?1049l"))
                tty.read_key.assert_not_called()

    def test_snapshot_does_not_mix_answers(self):
        reading, resume = threading.Event(), threading.Event()
        owner = threading.get_ident()

        def clock():
            if threading.get_ident() != owner:
                reading.set()
                self.assertTrue(resume.wait(5))
            return 0

        app = TuiApp(None, clock=clock)
        app.on_answer("run.list", {}, {"code": "ok", "runs": []})
        app.on_answer("run.start", {}, {"code": "busy"})
        before = app.conditions()
        update = {"code": "ok", "runs": [{"run_id": "r", "state": "stop_pending"}]}
        with ThreadPoolExecutor(1) as pool:
            read = pool.submit(app.conditions)
            try:
                self.assertTrue(reading.wait(5))
                # Deliver the new list mid-read only if the writer can enter.
                entered = app._lock.acquire(blocking=False)
                if entered:
                    try:
                        app.on_answer("run.list", {}, update)
                    finally:
                        app._lock.release()
            finally:
                resume.set()
            observed = read.result(timeout=5)
        if not entered:
            app.on_answer("run.list", {}, update)
        after = app.conditions()
        self.assertNotEqual(before, after)
        self.assertIn(observed, (before, after))

    def test_copy_error_finishes_list_request(self):
        api = Mock()
        api.call.return_value = {"code": "ok", "runs": [], "counts": {("a", "b"): 1}}
        app = TuiApp(api, clock=lambda: 0)
        app.open()
        self.assertEqual(app.last["code"], "control_api_unavailable")
        self.assertEqual(app.in_flight["run.list"], 0)
        self.assertTrue(app.watch_only)


if __name__ == "__main__":
    unittest.main()
