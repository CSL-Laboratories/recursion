"""A multiline inline link is reported on the line its destination starts on, not the line of its `(`."""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import check_public_hygiene as hygiene

links = hygiene._iter_markdown_links


class DestinationLineTests(unittest.TestCase):
    def check(self, cases: dict[str, tuple[str, list[tuple[int, str]]]]) -> None:
        for name, (text, expected) in cases.items():
            for eol in ("\n", "\r\n", "\r"):
                with self.subTest(name, eol=eol):
                    self.assertEqual(links(text.replace("\n", eol)), expected)

    def test_destination_on_a_later_line(self) -> None:
        self.check({
            "the bug": ("[text](\n  bad_dest\n)\n", [(2, "bad_dest")]),
            "after other lines": ("one\ntwo [text](\nbad\n)\n", [(3, "bad")]),
            "trailing blanks after the paren": ("[text]( \t\n\tbad)\n", [(2, "bad")]),
            "angle destination": ("[text](\n<a b.md>\n)\n", [(2, "a b.md")]),
            "with a title": ("[text](\nbad\n'a\ntitle'\n)\n", [(2, "bad")]),
            "image": ("![alt](\nbad.png\n)\n", [(2, "bad.png")]),
            "multiline text as well": ("[a\nb\nc](\nbad)\n", [(4, "bad")]),
            "balanced and escaped parens": ("[a](\nx\\)(y)z)\n", [(2, "x\\)(y)z")]),
        })

    def test_destination_on_the_line_of_the_paren_is_unchanged(self) -> None:
        self.check({
            "one line": ("[text](bad)\n", [(1, "bad")]),
            "text spans lines": ("[a\nb](bad)\n", [(2, "bad")]),
            "title on the next line": ("[a](bad\n'title')\n", [(1, "bad")]),
            "close on the next line": ("[a](bad\n)\n", [(1, "bad")]),
        })

    def test_containers_keep_source_line_numbers(self) -> None:
        self.check({
            "block quote": ("> [a](\n> bad\n> )\n", [(2, "bad")]),
            "lazy continuation": ("> [a](\nbad\n)\n", [(2, "bad")]),
            "list item": ("intro\n\n- [a](\n  bad\n  )\n", [(4, "bad")]),
            "nested": ("> - [a](\n>   bad)\n", [(2, "bad")]),
            "after a definition": ("[r]: def.md\n[a](\nbad)\n", [(1, "def.md"), (3, "bad")]),
            "after a fence": ("~~~\n[x](\nno)\n~~~\n[a](\nbad)\n", [(6, "bad")]),
            "setext heading": ("[a](\nbad)\n===\n", [(2, "bad")]),
        })

    def test_later_links_keep_their_lines(self) -> None:
        # The line lookup only moves forward, so a destination further on must not disturb the next link.
        self.check({
            "same line as the close": ("[a](\nx\n) [b](y)\n", [(2, "x"), (3, "y")]),
            "a run of them": ("[a](\nx\n)[b](\ny\n)[c](\nz\n)\n", [(2, "x"), (4, "y"), (6, "z")]),
            "image inside a link": ("[![i](\nin.png)](\nout.md)\n", [(2, "in.png"), (3, "out.md")]),
            "autolink next": ("[a](\nx\n)\n<file:///y>\n", [(2, "x"), (4, "file:///y")]),
            "autolink on the destination's line": ("[a](\nx) <file:///y>\n", [(2, "x"), (2, "file:///y")]),
        })

    def test_what_is_not_a_link_moves_no_line(self) -> None:
        self.check({
            "blank line inside": ("[a](\n\nbad)\n[b](y)\n", [(4, "y")]),
            "no close": ("[a](\nbad\n[b](y)\n", [(3, "y")]),
            "bad title": ("[a](\nx 'open)\n[b](y)\n", [(3, "y")]),
            "empty destinations": ("[a](\n)\n[b](\n<>)\n[c](\ny)\n", [(6, "y")]),
            "code span": ("`[a](\nbad)`\n[b](\ny)\n", [(4, "y")]),
            "nested link": ("[o [i](\nx)](\nz)\n", [(2, "x")]),
        })


class EveryLineTests(unittest.TestCase):
    def test_the_reported_line_holds_the_destination(self) -> None:
        gaps = ("", " ", "\n", " \n  ", "\t\n")
        texts, expected, line = [], [], 1
        for i in range(300):
            before, after, mark = gaps[i % 5], gaps[(i // 5) % 5], "!" if i % 3 == 0 else ""
            piece = f"{mark}[t{i}]({before}dest{i}{after})" + ("\n" if i % 2 else " ")
            expected.append((line + before.count("\n"), f"dest{i}"))
            line += piece.count("\n")
            texts.append(piece)
        text = "".join(texts)
        self.assertEqual(links(text), expected)
        rows = text.split("\n")
        for lineno, dest in expected:
            self.assertIn(dest, rows[lineno - 1])

    def test_many_multiline_links_stay_fast(self) -> None:
        # A generous ceiling for one paragraph of 60k lines: a scan from the start per link takes minutes.
        count = 20_000
        started = time.perf_counter()
        found = links("[a](\nx\n)\n" * count)
        elapsed = time.perf_counter() - started
        # Not assertEqual: its report on two lists this long would itself take minutes.
        self.assertTrue(found == [(3 * i + 2, "x") for i in range(count)])
        self.assertLess(elapsed, 20)


class CheckerTests(unittest.TestCase):
    def test_the_violation_names_the_destination_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.md").write_bytes(b"ok\n")
            raw = b"# T\n\n[good](\nok.md\n) and [text](\n  bad_dest.md\n)\n"
            found = hygiene.check_document_bytes("doc.md", raw, root)
            self.assertEqual([(v[1], v[2]) for v in found], [(6, "broken_link")])


if __name__ == "__main__":
    unittest.main()
