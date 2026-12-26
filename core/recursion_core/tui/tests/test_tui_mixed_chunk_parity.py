"""Regression tests for OutputSanitizer / SwarSanitizer mixed-chunk parity."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from recursion_core.tui import sanitize, swar


class TestTuiMixedChunkParity(unittest.TestCase):
    def test_mutation_between_scan_and_plain_copy_cannot_inject_osc52(self) -> None:
        scan = swar.find_controls
        osc = b"\x1b]52;c;aGk=\x07"
        clean = b"x" * len(osc)
        for as_view in (False, True):
            with self.subTest(memoryview=as_view):
                original = bytearray(clean)
                chunk = memoryview(original) if as_view else original

                def mutate_after_scan(view):
                    spans = scan(view)
                    original[:] = osc
                    self.assertIs(type(view.obj), bytes)
                    self.assertEqual(bytes(view), clean)
                    return spans

                sanitizer = swar.SwarSanitizer()
                with patch.object(swar, "find_controls", mutate_after_scan):
                    output = sanitizer.feed(chunk) + sanitizer.flush()
                self.assertEqual(original, osc)
                self.assertEqual(output, clean.decode("ascii"))

    def test_mixed_bytes_and_str_chunk_parity(self) -> None:
        """OutputSanitizer and SwarSanitizer must produce identical output on mixed bytes/str chunks."""
        cases = [
            [b"\xed\xa0", "X", b"\x80"],
            [b"\xc3", "X", b"\xa9"],
            [b"\xe2\x82", "!", b"\xac"],
            [b"\xf0\x9f", "\x1b[31mhi\x1b[0m", b"\x98\x80"],
            [b"\xed\xa0\x80", "ok", b"\xed\xbf\xbf"],
        ]
        for chunks in cases:
            with self.subTest(chunks=chunks):
                s_ref = sanitize.OutputSanitizer()
                s_swar = swar.SwarSanitizer()
                out_ref = [s_ref.feed(c) for c in chunks] + [s_ref.flush()]
                out_swar = [s_swar.feed(c) for c in chunks] + [s_swar.flush()]
                self.assertEqual("".join(out_swar), "".join(out_ref))
                if chunks[0] in (b"\xc3", b"\xe2\x82", b"\xf0\x9f"):
                    self.assertEqual(out_swar, out_ref)

    def test_non_bytes_like_input_rejected(self) -> None:
        sanitizer = swar.SwarSanitizer()
        for bad in (5, 10**9, [65, 66]):
            with self.assertRaises(TypeError):
                sanitizer.feed(bad)


if __name__ == "__main__":
    unittest.main()
