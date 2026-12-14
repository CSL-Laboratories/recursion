import io
import threading
import unittest

from recursion_core.tui import term


class RepaintTest(unittest.TestCase):
    def test_worker_write_error_reaches_caller(self):
        from recursion_core.tui.tests.test_inline import FakeTerminal

        failed = threading.Event()

        class Output(io.StringIO):
            def write(self, text):
                if "\x1b[H" in text:
                    failed.set()
                    raise BrokenPipeError("frame")
                return super().write(text)

        class Terminal(FakeTerminal):
            def read_key(self, timeout):
                failed.wait(3)
                self.eof = True

        tty = Terminal([])
        with self.assertRaisesRegex(BrokenPipeError, "frame"):
            term.interactive(None, Output(), {}, tty, stderr=io.StringIO())
        self.assertFalse(tty.raw)

    def test_broken_pipe_teardown_still_flushes_stderr_and_raises_first_error(self):
        from recursion_core.tui.tests.test_inline import FakeTerminal

        failed = threading.Event()

        class BrokenOutput(io.StringIO):
            def __init__(self):
                super().__init__()
                self.broken = False

            def write(self, text):
                if self.broken:
                    raise BrokenPipeError("teardown")
                if "\x1b[H" in text:
                    self.broken = True
                    failed.set()
                    raise BrokenPipeError("frame")
                return super().write(text)

        class Terminal(FakeTerminal):
            def read_key(self, timeout):
                failed.wait(3)
                self.eof = True

        tty = Terminal([])
        err = io.StringIO()
        with self.assertRaisesRegex(BrokenPipeError, "frame"):
            term.interactive(None, BrokenOutput(), {}, tty, stderr=err)
        self.assertFalse(tty.raw)
