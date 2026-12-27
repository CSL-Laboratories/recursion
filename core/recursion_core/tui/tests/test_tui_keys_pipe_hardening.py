"""Control string boundaries and frame verdict output."""

import errno
import io
import os
import sys
import unittest
from unittest import mock

from recursion_core.tui import frame_oracle as oracle
from recursion_core.tui.keys import KeyDecoder, MAX_SEQ, MAX_STR_SEQ


class StringSequenceTest(unittest.TestCase):
    def test_every_split_and_terminator(self):
        for data in (b"\x1b]52;c;SGk=\x07", b"\x1b]10;rgb:00/11/22\x1b\\",
                     b"\x1bP1;2q\x07still data\x1b\\", b"\x1b_abc\x9c", b"\x1b^pm\xc2\x9c",
                     b"\x1b]\xc3\x9cdata\x1b\x1b\\", b"\x1b_\x1b[A\x07more\x1b\\"):
            for cut in range(1, len(data)):
                with self.subTest(data=data, cut=cut):
                    decoder = KeyDecoder()
                    self.assertEqual(decoder.feed(data[:cut]), [])
                    self.assertTrue(decoder.waiting)
                    self.assertEqual(decoder.feed(data[cut:] + b"j"), ["j"])
                    self.assertFalse(decoder.waiting)
                    self.assertEqual(decoder.discarded, 1)

    def test_timeout_distinguishes_alt_and_payload(self):
        for intro in "]P_^":
            decoder = KeyDecoder()
            self.assertEqual(decoder.feed("\x1b" + intro), [])
            self.assertTrue(decoder.waiting)
            self.assertEqual(decoder.timeout(), ["alt+" + intro])
            self.assertEqual(decoder.discarded, 0)
            for body in (b"abc", b"\x1b", b"\xc2"):
                self.assertEqual(decoder.feed(b"\x1b" + intro.encode() + body), [])
                self.assertEqual(decoder.timeout(), [])
                self.assertEqual(decoder.feed("j"), ["j"])
            self.assertEqual(decoder.discarded, 3)
        self.assertEqual(KeyDecoder().feed("\x1bX\x9bj"), ["alt+X", "j"])

    def test_cancel_does_not_send_a_key(self):
        for start in ("[1", "O", "[" + "0" * (MAX_SEQ + 1), "]", "Pdata", "_", "^\x1b"):
            for cancel in ("\x18", "\x1a"):
                decoder = KeyDecoder()
                self.assertEqual(decoder.feed("\x1b" + start + cancel + "k"), ["k"])
                self.assertEqual(decoder.discarded, 1)
                self.assertFalse(decoder.waiting)
                self.assertEqual(decoder.feed("\x18\x1a"), ["ctrl+x", "ctrl+z"])

    def test_cap_does_not_release_payload(self):
        decoder = KeyDecoder()
        self.assertEqual(MAX_STR_SEQ, 4096)
        self.assertEqual(decoder.feed("\x1bP" + "a" * (MAX_STR_SEQ * 4)), [])
        self.assertEqual(decoder._str_len, MAX_STR_SEQ)
        self.assertTrue(decoder.waiting)
        self.assertEqual(decoder.feed("q\x1b[A\x9cx"), ["x"])
        self.assertEqual(decoder.discarded, 1)


class FrameOracleTest(unittest.TestCase):
    def test_empty_rank(self):
        with self.assertRaisesRegex(ValueError, "^p99 requires at least one value$"):
            oracle.p99([])

    def test_special_file_is_not_evidence(self):
        self.assertIsNone(oracle._read_bytes(os.devnull))

    def test_pipe_failure_preserves_verdict(self):
        for args, stage in (([], "write"), (["--json"], "flush")):
            stream = mock.Mock(spec=io.StringIO)
            stream.fileno.side_effect = io.UnsupportedOperation
            getattr(stream, stage).side_effect = BrokenPipeError()
            verdict = oracle.Verdict(oracle.MISSING, ("missing",), {})
            with mock.patch.object(oracle, "evaluate", return_value=verdict), \
                    mock.patch.object(sys, "stdout", stream), mock.patch.object(sys, "stderr", io.StringIO()):
                with mock.patch("builtins.open", return_value=io.StringIO()) as sink:
                    self.assertEqual(oracle.main(["results", "frames", *args]), verdict.code)
                self.assertEqual(sys.stderr.getvalue(), "")
                self.assertIs(sys.stdout, sink.return_value)
                sink.assert_called_once_with("nul" if sys.platform == "win32" else "/dev/null", "w")

    def test_injected_stream_keeps_stdout_and_other_errors_propagate(self):
        stream = mock.Mock()
        original = sys.stdout
        with mock.patch.object(sys, "platform", "win32"):
            stream.flush.side_effect = OSError(errno.EINVAL, "pipe")
            oracle._write_line(stream, "test")
            self.assertIs(sys.stdout, original)
            stream.flush.side_effect = OSError(errno.EIO, "disk")
            with self.assertRaises(OSError):
                oracle._write_line(stream, "test")


if __name__ == "__main__":
    unittest.main()
