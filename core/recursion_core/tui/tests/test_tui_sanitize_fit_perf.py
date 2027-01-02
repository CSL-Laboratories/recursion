"""Verify that ASCII row fitting skips cell measurements and preserves the original results."""

from __future__ import annotations

import random
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from recursion_core.tui import sanitize


def reference_fit_row(row: str, width: int) -> str:
    if width <= 0:
        return ""
    if sum(map(sanitize.cell_width, row)) <= width:
        return row
    used = 0
    for i, ch in enumerate(row):
        used += sanitize.cell_width(ch)
        if used >= width:  # the last cell is the ellipsis's
            return row[:i] + "\u2026"
    return row


def reference_fit_indent(row: str, width: int) -> str:
    return row[2:] if row.startswith("  ") and sum(map(sanitize.cell_width, row)) > width else row


class Text(str):
    def isascii(self) -> bool:
        raise AssertionError("Row fitting must not call a subclass's isascii")


class Width(int):
    pass


WIDTHS = (-2, -1, 0, 1, 2, 3, 4, 5, 10, 78, 80, True, False, Width(3))
ROWS = (
    "", " ", "  ", " x", "  abc", "x" * 78, "  " + "x" * 76,
    "\u4e2d", "  \u4e2d", "e\u0301", "\u0301", "a\u20ddb", "\U0001F600", "\u200b",
    "\x1b[31mhi\x1b[0m", "\x00\t\r\n\x7f", "".join(map(chr, range(128))), Text("  abc"),
)


class CountingTests(unittest.TestCase):
    def test_fit_row_skips_ascii_cell_measurements(self) -> None:
        row = "x" * 78
        for width, expected in ((78, row), (77, row[:76] + "\u2026"), (1, "\u2026")):
            with self.subTest(width=width):
                with mock.patch.object(sanitize, "cell_width", wraps=sanitize.cell_width) as cell_width:
                    self.assertEqual(sanitize.fit_row(row, width), expected)
                    self.assertEqual(cell_width.call_count, 0)

    def test_fit_indent_skips_ascii_cell_measurements(self) -> None:
        row = "  " + "x" * 76
        for width, expected in ((78, row), (77, row[2:])):
            with self.subTest(width=width):
                with mock.patch.object(sanitize, "cell_width", wraps=sanitize.cell_width) as cell_width:
                    self.assertEqual(sanitize.fit_indent(row, width), expected)
                    self.assertEqual(cell_width.call_count, 0)

    def test_subclasses_and_bool_keep_the_cell_loop(self) -> None:
        for fit in (sanitize.fit_row, sanitize.fit_indent):
            for row, width in ((Text("  abc"), 3), ("  abc", Width(3)), ("  abc", True)):
                with self.subTest(fit=fit.__name__, row_type=type(row), width_type=type(width)):
                    with mock.patch.object(sanitize, "cell_width", wraps=sanitize.cell_width) as cell_width:
                        fit(row, width)
                        self.assertGreater(cell_width.call_count, 0)


class AgreementTests(unittest.TestCase):
    def check_row(self, row: str) -> None:
        for width in WIDTHS:
            self.assertEqual(sanitize.fit_row(row, width), reference_fit_row(row, width), (row, width))
            self.assertEqual(sanitize.fit_indent(row, width), reference_fit_indent(row, width), (row, width))

    def test_boundary_cases(self) -> None:
        for row in ROWS:
            self.check_row(row)
            self.check_row("  " + row)
        for width in (1, 2, 3, 4, 5, 10, 78, 80):
            for length in (width, width + 1):
                self.check_row("x" * length)
                if length >= 2:
                    self.check_row("  " + "x" * (length - 2))

    def test_seeded_rows(self) -> None:
        rng = random.Random(789)
        ascii_chars = "abYZ 09~\t\r\n\x00\x1b[;m\x7f"
        for alphabet in (ascii_chars, ascii_chars + "\x9b\u4e2d\u0301\u200b\ufe0f\U0001F600\ud800"):
            for _ in range(250):
                row = "".join(rng.choice(alphabet) for _ in range(rng.randrange(100)))
                self.check_row(row)
                self.check_row("  " + row)

    def test_eight_threads_agree_with_reference(self) -> None:
        barrier = threading.Barrier(8)
        cases = [(row, width, reference_fit_row(row, width), reference_fit_indent(row, width))
                 for row in ROWS for width in WIDTHS]

        def worker() -> None:
            barrier.wait(timeout=10)
            for _ in range(5):
                for row, width, fitted, indented in cases:
                    self.assertEqual(sanitize.fit_row(row, width), fitted)
                    self.assertEqual(sanitize.fit_indent(row, width), indented)

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(worker) for _ in range(8)]
            for future in futures:
                future.result()

    def test_sanitize_line_budget(self) -> None:
        self.assertLessEqual(len(Path(sanitize.__file__).read_bytes().splitlines()), 445)


if __name__ == "__main__":
    unittest.main()
