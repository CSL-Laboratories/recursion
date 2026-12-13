"""Rex-9a: the fast paths of ``printable_only``, ``clip``, ``wrap`` and ``OutputSanitizer.feed`` give exactly what
the code before them gave.

``reference_printable_only``, ``reference_clip``, ``reference_wrap`` and ``ReferenceSanitizer.feed`` are that code,
copied in. The counting tests are the cut proofs: with a fast path taken out, the per-character test, the cell
measure or the state machine runs again for each character and they are red. The agreement test runs seeded
random texts of every kind of character through both, for every width, and streams cut at random points as str and
as bytes, including CSI bodies at and around ``MAX_SEQ``.
"""

from __future__ import annotations

import random
import unittest
from unittest import mock

from recursion_core.tui import sanitize


def reference_printable_only(text: str) -> str:
    text = text.replace("\r\n", "\n")
    return "".join(" " if ch in "\r\n\t" else ch for ch in text if ch in "\r\n\t" or not sanitize._marked(ch))


def reference_wrap(line: str, width: int) -> list[str]:
    if type(line) is str and type(width) is int and line.isascii():
        step = width if width > 1 else 1
        return [line[i:i + step] for i in range(0, len(line), step)] or [""]
    rows, cur, used = [], [], 0
    for ch in line:
        w = sanitize.cell_width(ch)
        if used + w > width and cur:
            rows.append("".join(cur))
            cur, used = [], 0
        cur.append(ch)
        used += w
    rows.append("".join(cur))
    return rows


def reference_clip(line: str, width: int) -> str:
    return reference_wrap(line, width)[0] if line else ""


class ReferenceSanitizer(sanitize.OutputSanitizer):
    def feed(self, chunk):
        text = self._decoder.decode(chunk) if isinstance(chunk, (bytes, bytearray)) else chunk
        out: list[str] = []
        i, n = 0, len(text)
        while i < n:
            if self._state == sanitize._GROUND and not self._cr:
                end = sanitize._next_marked(text, i)
                if end > i:
                    out.append(text[i:end])
                    i = end
                    continue
            self._step(text[i], out)
            i += 1
        return "".join(out)


# ASCII, tab, LF, CR, CR LF, the parts of escapes, C0 and C1 controls, wide, zero-width, bidi, emoji, combining,
# a lone surrogate, NUL, NEL and the line separator.
ALPHABET = ("a", "b", "x", "Z", " ", "~", "\t", "\n", "\r", "\r\n", "\x1b", "[", "m", "0", "3", "9", ";", "\x07", "]",
            "\x9b", "\x9d", "\x18", "\x1a", "\\", "P", "\u00e9", "\u4e2d", "\u200b", "\u202e", "\ufe0f",
            "\U0001F600", "\u0301", "\ud800", "\x00", "\x85", "\u2028")
WIDTHS = (-1, 0, 1, 2, 3, 5, 80)


def text_of(rng: random.Random) -> str:
    return "".join(rng.choice(ALPHABET) for _ in range(rng.randrange(0, 24)))


def chunked(rng: random.Random, value):
    cuts = sorted(rng.sample(range(len(value) + 1), min(len(value) + 1, rng.randrange(0, 8))))
    edges = [0, *cuts, len(value)]
    return [value[a:b] for a, b in zip(edges, edges[1:])]


def fed(cls, chunks) -> str:
    s = cls()
    return "".join(s.feed(chunk) for chunk in chunks) + s.flush()


class CountingTests(unittest.TestCase):
    def test_a_plain_paste_reaches_no_per_character_test(self) -> None:
        paste = ("plain text\twith a tab\r\nand a line end ~" * 30)[:1024]
        self.assertEqual(len(paste), 1024)
        with mock.patch.object(sanitize, "_marked", wraps=sanitize._marked) as marked:
            got = sanitize.printable_only(paste)
            self.assertEqual(marked.call_count, 0)
        self.assertEqual(got, reference_printable_only(paste))

    def test_clip_measures_only_its_row(self) -> None:
        line = "\u00e9" + "x" * 1000
        with mock.patch.object(sanitize, "cell_width", wraps=sanitize.cell_width) as width:
            self.assertEqual(sanitize.clip(line, 10), "\u00e9" + "x" * 9)
            self.assertEqual(width.call_count, 1)
            # Wide characters: five fill the row and the sixth ends it; the other 994 are never measured.
            width.reset_mock()
            self.assertEqual(sanitize.clip("\u4e2d" * 1000, 10), "\u4e2d" * 5)
            self.assertEqual(width.call_count, 6)

    def test_wrap_does_not_measure_ascii_in_a_mixed_line(self) -> None:
        line = "\u00e9" + "x" * 100
        with mock.patch.object(sanitize, "cell_width", wraps=sanitize.cell_width) as width:
            self.assertEqual(sanitize.wrap(line, 80), ["\u00e9" + "x" * 79, "x" * 21])
            self.assertEqual(width.call_count, 1)

    def test_a_whole_csi_sequence_and_crlf_skip_the_state_machine(self) -> None:
        sample = "\x1b[31mred\x1b[0m\r\nnext\n"
        expected = fed(ReferenceSanitizer, [sample])
        real_step = sanitize.OutputSanitizer._step
        with mock.patch.object(sanitize.OutputSanitizer, "_step", autospec=True, side_effect=real_step) as step:
            got = sanitize.OutputSanitizer().feed(sample)
            self.assertEqual(step.call_count, 0)
        self.assertEqual(got, expected)


class AgreementTests(unittest.TestCase):
    def test_every_function_agrees_with_the_reference(self) -> None:
        rng = random.Random(238)
        for _ in range(20000):
            text = text_of(rng)
            self.assertEqual(sanitize.printable_only(text), reference_printable_only(text), repr(text))
            for width in WIDTHS:
                self.assertEqual(sanitize.wrap(text, width), reference_wrap(text, width), (text, width))
                self.assertEqual(sanitize.clip(text, width), reference_clip(text, width), (text, width))
        for _ in range(6000):
            value = "".join(rng.choice(ALPHABET) for _ in range(rng.randrange(0, 60)))
            chunks = chunked(rng, value)
            self.assertEqual(fed(sanitize.OutputSanitizer, chunks), fed(ReferenceSanitizer, chunks), repr(value))
            raw = value.encode("utf-8", "surrogatepass")
            pieces = chunked(rng, raw)
            self.assertEqual(fed(sanitize.OutputSanitizer, pieces), fed(ReferenceSanitizer, pieces), repr(raw))
        for body in (0, 1, 4095, 4096, 4097, 5000):
            for final in ("m", "\x07", "", "\n"):
                # No final: the stream ends inside the sequence. BEL and LF are body characters; "z" then ends it.
                value = "a\x1b[" + "1;" * (body // 2) + "1" * (body % 2) + final + ("z" if final else "")
                with self.subTest(body=body, final=final):
                    self.assertEqual(fed(sanitize.OutputSanitizer, [value]), fed(ReferenceSanitizer, [value]))
                    chunks = chunked(rng, value)
                    self.assertEqual(fed(sanitize.OutputSanitizer, chunks), fed(ReferenceSanitizer, chunks))


if __name__ == "__main__":
    unittest.main()
