"""R5-B1 and R5-B2: the fast paths of ``sanitize._next_marked`` and ``sanitize.wrap`` give what the
per-character loops gave, for every code point, any chunking of str or bytes, and any width.

``reference_next_marked`` and ``reference_wrap`` are the loops as they stood before the fast paths. The
counting tests are the cut proof: with either fast path taken out, the per-character test runs once for
each printable ASCII character and they are red. ``RECURSION_BENCH=1`` also times both paths.
"""

from __future__ import annotations

import os
import random
import time
import unittest
from unittest import mock

from recursion_core.tui import sanitize

LAST_CODE_POINT = 0x10FFFF
BLOCK = 0x1000
# Pieces a random stream is made of: printable ASCII, escapes and their parts, C0 and C1 controls, CR and LF,
# tabs, bidi and invisible characters, wide and combining characters, a lone surrogate, separators, private
# use and an unassigned code point.
PIECES = ("plain text ", "x", " ", "~", "\x1b[31m", "\x1b[", "0;1", "m", "\x1b]52;c;aGk=\x07", "\x1b]0;title",
          "\x1b\\", "\x1bP", "\x9b2J", "\x9d8;;", "\x9c", "\x07", "\x00", "\x7f", "\x85", "\r\n", "\r", "\n", "\t",
          "\u202e", "\u200d", "\u4e2d\u6587", "\U0001f600", "e\u0301", "\ud800", "\u2028", "\ufe0f", "\u3164",
          "\ue000", "\u0378", "\u00e9", "\u0416")
WRAP_PIECES = tuple(piece for piece in PIECES if "\n" not in piece) + ("abcdefghij" * 7, "\uff21\uff22", "\u0300")


def reference_next_marked(text: str, start: int) -> int:
    n = len(text)
    i = start
    while i < n:
        if sanitize._marked(text[i]):
            return i
        i += 1
    return n


def reference_wrap(line: str, width: int) -> list[str]:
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


def marked_positions(find, text: str) -> list[int]:
    found, i = [], 0
    while True:
        i = find(text, i)
        if i >= len(text):
            return found
        found.append(i)
        i += 1


def stream(rng: random.Random) -> str:
    return "".join(rng.choice(PIECES) for _ in range(rng.randrange(0, 120)))


def chunked(rng: random.Random, value):
    cuts = sorted(rng.sample(range(len(value) + 1), min(len(value) + 1, rng.randrange(0, 8))))
    edges = [0, *cuts, len(value)]
    return [value[a:b] for a, b in zip(edges, edges[1:])]


def run(chunks, reference: bool) -> str:
    with mock.patch.object(sanitize, "_next_marked", reference_next_marked) if reference else _nothing():
        s = sanitize.OutputSanitizer()
        return "".join(s.feed(chunk) for chunk in chunks) + s.flush()


class _nothing:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class EveryCodePointTests(unittest.TestCase):
    def test_every_code_point_between_printable_ascii_is_found_where_the_loop_finds_it(self):
        for low in range(0, LAST_CODE_POINT + 1, BLOCK):
            text = "".join("ab" + chr(cp) for cp in range(low, min(low + BLOCK, LAST_CODE_POINT + 1))) + "z"
            with self.subTest(block=hex(low)):
                self.assertEqual(marked_positions(sanitize._next_marked, text),
                                 marked_positions(reference_next_marked, text))

    def test_every_code_point_alone_and_as_a_start(self):
        for cp in range(LAST_CODE_POINT + 1):
            ch = chr(cp)
            if sanitize._next_marked(ch, 0) != reference_next_marked(ch, 0):
                self.fail(f"U+{cp:04X}")
        for text in ("", "abc", "\x1b", "a\x1b", "\u00e9\u00e9a", "a" * 50 + "\u202e"):
            for start in range(len(text) + 2):
                with self.subTest(text=text, start=start):
                    self.assertEqual(sanitize._next_marked(text, start), reference_next_marked(text, start))

    def test_the_whole_sanitizer_agrees_over_every_code_point(self):
        for low in range(0, LAST_CODE_POINT + 1, BLOCK * 16):
            text = "".join("ab" + chr(cp) for cp in range(low, min(low + BLOCK * 16, LAST_CODE_POINT + 1)))
            with self.subTest(block=hex(low)):
                self.assertEqual(run([text], False), run([text], True))


class ChunkingTests(unittest.TestCase):
    def test_random_streams_in_random_chunks_of_str_and_bytes(self):
        rng = random.Random(0x5A71)
        for case in range(3000):
            text = stream(rng)
            data = text.encode("utf-8", "surrogatepass")
            with self.subTest(case=case):
                whole = run([text], True)
                self.assertEqual(run(chunked(rng, text), False), whole)
                self.assertEqual(run(chunked(rng, data), False), run([data], True))


class WrapTests(unittest.TestCase):
    def test_random_lines_and_widths(self):
        rng = random.Random(0x3A9)
        for case in range(20000):
            line = "".join(rng.choice(WRAP_PIECES) for _ in range(rng.randrange(0, 12)))
            if rng.random() < 0.5:
                line = line.encode("ascii", "ignore").decode("ascii")
            width = rng.randrange(-3, 130)
            with self.subTest(case=case, width=width):
                self.assertEqual(sanitize.wrap(line, width), reference_wrap(line, width))
                self.assertEqual(sanitize.clip(line, width), reference_wrap(line, width)[0] if line else "")

    def test_a_resize_rewraps_every_line_as_before(self):
        rng = random.Random(0xC0)
        lines = ["".join(rng.choice(WRAP_PIECES) for _ in range(rng.randrange(0, 30))) for _ in range(2000)]
        lines += ["x" * n for n in (0, 1, 79, 80, 81, 160, 8192)]
        for width in (-1, 0, 1, 2, 7, 40, 79, 80, 81, 200):
            with self.subTest(width=width):
                self.assertEqual([sanitize.wrap(line, width) for line in lines],
                                 [reference_wrap(line, width) for line in lines])

    def test_other_widths_and_line_types_take_the_loop_and_agree(self):
        class Text(str):
            pass

        for line in ("abcdef", Text("abcdef"), ""):
            for width in (2, 2.0, 2.5, True, False, 0, -7):
                with self.subTest(line=line, width=width):
                    self.assertEqual(sanitize.wrap(line, width), reference_wrap(line, width))


class CutProofTests(unittest.TestCase):
    def test_printable_ascii_never_reaches_the_per_character_test(self):
        with mock.patch.object(sanitize, "_marked", wraps=sanitize._marked) as marked:
            self.assertEqual(sanitize.OutputSanitizer().feed("x" * 65536), "x" * 65536)
            self.assertEqual(marked.call_count, 0)
            sanitize.OutputSanitizer().feed("x" * 1000 + "\u00e9" + "y" * 1000)
            self.assertEqual(marked.call_count, 1)

    def test_dense_non_ascii_never_invokes_the_ascii_skip_regex(self):
        real = sanitize._OUTSIDE_PRINTABLE_ASCII
        calls = 0

        class CountingPattern:
            def search(self, text, pos=0):
                nonlocal calls
                calls += 1
                return real.search(text, pos)

        with mock.patch.object(sanitize, "_OUTSIDE_PRINTABLE_ASCII", CountingPattern()):
            for sample in ("\u4e2d\u6587" * 512, "\u00e9" * 512):
                calls = 0
                self.assertEqual(sanitize.OutputSanitizer().feed(sample), sample)
                self.assertEqual(calls, 0)
            calls = 0
            self.assertEqual(sanitize.OutputSanitizer().feed("x" * 65536), "x" * 65536)
            self.assertEqual(calls, 1)
            calls = 0
            mixed = "a" * 100 + "\u4e2d\u6587" * 100 + "b" * 100
            self.assertEqual(sanitize.OutputSanitizer().feed(mixed), mixed)
            self.assertEqual(calls, 2)

    def test_an_ascii_line_is_wrapped_without_measuring_a_cell(self):
        with mock.patch.object(sanitize, "cell_width", wraps=sanitize.cell_width) as width:
            self.assertEqual(sanitize.wrap("x" * 8192, 80), ["x" * 80] * 102 + ["x" * 32])
            self.assertEqual(width.call_count, 0)
            sanitize.wrap("\u4e2d" * 10, 5)
            self.assertEqual(width.call_count, 10)


@unittest.skipUnless(os.environ.get("RECURSION_BENCH") == "1", "set RECURSION_BENCH=1 to time both paths")
class BenchmarkTests(unittest.TestCase):
    def best(self, fn, repeat=7):
        times = []
        for _ in range(repeat):
            start = time.perf_counter()
            fn()
            times.append(time.perf_counter() - start)
        return min(times)

    def test_print_the_speedups(self):
        ascii_text = ("The quick brown fox jumps over the lazy dog. " * 1500)[:65536]
        ascii_lines = (("The quick brown fox jumps over the lazy dog. " * 2)[:79] + "\n") * 820
        lines = [("word " * 20)[: 40 + i % 60] for i in range(2000)]
        cases = {
            "feed 64 KiB ASCII": (lambda: run([ascii_text], False), lambda: run([ascii_text], True)),
            "feed 64 KiB ASCII in 80-column lines": (lambda: run([ascii_lines], False),
                                                     lambda: run([ascii_lines], True)),
            "wrap 2000 lines at 37": (lambda: [sanitize.wrap(line, 37) for line in lines],
                                      lambda: [reference_wrap(line, 37) for line in lines]),
            "wrap one 8192 line": (lambda: sanitize.wrap("x" * 8192, 80), lambda: reference_wrap("x" * 8192, 80)),
        }
        for name, (fast, slow) in cases.items():
            ratio = self.best(slow) / self.best(fast)
            print(f"\n{name}: {ratio:.1f}x", end="")
            self.assertGreater(ratio, 1.5, name)
        non_ascii_cases = {
            "feed 64 KiB CJK": ("\u4e2d\u6587" * 32768),
            "feed 64 KiB accented Latin": ("\u00e9" * 65536),
        }
        for name, sample in non_ascii_cases.items():
            ratio = self.best(lambda s=sample: run([s], True)) / self.best(lambda s=sample: run([s], False))
            print(f"\n{name}: {ratio:.2f}x", end="")
            self.assertGreater(ratio, 0.90, name)


if __name__ == "__main__":
    unittest.main()
