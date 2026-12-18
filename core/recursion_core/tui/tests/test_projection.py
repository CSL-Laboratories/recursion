"""W1.2 (CSL-238): the Fenwick row index and the viewport-bounded projection of the output pane.

A cold jump costs O(log N + W), a warm projection O(W) with the same ops at 1,000, 16,000 and 256,000 entries;
``first_row`` is exact; a projection reads at most W + 1 entries and never the whole log; a rolled-back entry
leaves no trace; and with ``frame_hz=120`` the pane shows exactly the rows it shows at 0.
"""

from __future__ import annotations

import random
import unittest

from recursion_core.tui.app import TuiApp
from recursion_core.tui.projection import RowIndex, row_height
from recursion_core.tui.sanitize import wrap
from recursion_core.tui.tests.fakes import Clock

PATTERN = (5, 30, 70, 5, 150)  # lengths that wrap at width 40 into 1, 1, 2, 1 and 4 rows


def patterned(n: int, width: int = 40) -> RowIndex:
    index = RowIndex(width)
    index.extend("x" * PATTERN[i % len(PATTERN)] for i in range(n))
    return index


def mixed_texts(n: int, seed: int = 3) -> list[str]:
    rng = random.Random(seed)
    pool = ["a", "b", " ", "-", "\u4e2d", "\u00e9", "e\u0301", "xyz"]
    return ["".join(rng.choice(pool) for _ in range(rng.choice((0, 1, 3, 9, 17, 40)))) for _ in range(n)]


def flat_rows(texts: list[str], width: int) -> list[tuple[int, int, str]]:
    return [(e, s, row) for e, text in enumerate(texts) for s, row in enumerate(wrap(text, width))]


class _Watched:
    """A list stand-in that records each index read and refuses a slice or a walk over everything."""

    def __init__(self, items: list) -> None:
        self._items, self.reads = items, set()

    def __getitem__(self, i):
        if not isinstance(i, int):
            raise AssertionError("a slice of the log was read")
        self.reads.add(i)
        return self._items[i]

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self):
        raise AssertionError("the whole log was read")


class ProjectionTests(unittest.TestCase):
    def test_projection_constant_warm_ops(self) -> None:
        rows, warm_by_size = 24, {}
        for n in (1_000, 16_000, 256_000):
            index = patterned(n)
            entry = (n // 2) // len(PATTERN) * len(PATTERN)  # the same place in the pattern at every size
            top = index.first_row(entry)
            ids, _ = index.project(top, rows, 40)
            self.assertEqual(ids[0], (entry, 0))
            cold = index.last_ops
            self.assertLessEqual(cold, 2 * n.bit_length() + rows + 1, f"cold jump at {n} entries")
            warm = []
            for step in range(1, 12):
                index.project(top + step, rows, 40)
                warm.append(index.last_ops)
            self.assertTrue(all(ops <= rows + 2 for ops in warm), warm)
            warm_by_size[n] = warm
        self.assertEqual(warm_by_size[1_000], warm_by_size[16_000])
        self.assertEqual(warm_by_size[16_000], warm_by_size[256_000])

    def test_projection_first_row_exact(self) -> None:
        texts = mixed_texts(300)
        index = RowIndex(7)
        for text in texts:  # one append at a time: the tree's O(log N) insert
            index.append(text)
        heights = [len(wrap(text, 7)) for text in texts]
        starts = [sum(heights[:e]) for e in range(len(texts))]
        self.assertEqual([index.first_row(e) for e in range(len(texts))], starts)
        self.assertEqual(index.total_rows(), sum(heights))
        for e, first in enumerate(starts):
            for s in range(heights[e]):
                self.assertEqual(index.locate(first + s), (e, s))
        for row in range(sum(heights)):
            self.assertEqual(index._seek(row), index._seek_linear(row))
        # After the front is dropped and after a new width, still exact.
        index.keep_last(200)
        kept = texts[100:]
        heights = [len(wrap(text, 7)) for text in kept]
        self.assertEqual([index.first_row(e) for e in range(len(kept))], [sum(heights[:e]) for e in range(len(kept))])
        index.set_width(11)
        heights = [len(wrap(text, 11)) for text in kept]
        self.assertEqual([index.first_row(e) for e in range(len(kept))], [sum(heights[:e]) for e in range(len(kept))])
        self.assertEqual([row_height(t, 11) for t in kept], heights)
        expect = flat_rows(kept, 11)
        for offset in range(0, len(expect), 13):
            ids, patch = index.project(offset, 9, 11)
            self.assertEqual(ids, [(e, s) for e, s, _ in expect[offset:offset + 9]])
            self.assertEqual(patch, [row for _, _, row in expect[offset:offset + 9]])

    def test_projection_never_reads_full_log(self) -> None:
        index = patterned(50_000)
        texts, heights = _Watched(index._texts), _Watched(index._heights)
        index._texts, index._heights = texts, heights
        rows = 30
        for offset in (0, index.total_rows() // 2, index.total_rows() // 2 + 1, index.total_rows() - rows,
                       index.total_rows() - 5):
            texts.reads.clear()
            heights.reads.clear()
            ids, patch = index.project(offset, rows, 40)
            self.assertLessEqual(len(ids), rows)
            self.assertLessEqual(len(heights.reads), rows + 1)
            self.assertLessEqual(len(texts.reads), rows + 1)
            self.assertEqual(len(patch), len(ids))

        # Through the app: a frame of a long pane reads only the rows it shows.
        app = TuiApp(None, clock=Clock(), width=50, height=16, frame_hz=120)
        app.attached = "r1"
        for i in range(2000):
            app.on_event({"run_id": "r1", "text": f"line {i} " + "y" * (i % 70) + "\n"})
        out = app.outputs["r1"]
        app.frame()  # counts the heights at the pane's width once
        texts, heights = _Watched(out.index._texts), _Watched(out.index._heights)
        out.index._texts, out.index._heights = texts, heights
        frame = app.frame()
        self.assertEqual(len(frame), app.height)
        self.assertLessEqual(len(heights.reads), app.height + 1)
        self.assertLessEqual(len(texts.reads), app.height + 1)

    def test_rollback_leaves_no_row(self) -> None:
        texts = [f"line {i} " * (i % 4) for i in range(37)]
        index = RowIndex(9)
        for text in texts:
            index.append(text)
        before = index.snapshot()
        index.project(10, 5, 9)  # a window that the rollback must not leave behind
        index.append("REJECTED " * 5)
        self.assertNotEqual(index.snapshot(), before)
        index.rollback()
        self.assertEqual(index.snapshot(), before)
        self.assertEqual(len(index), len(texts))
        expect = flat_rows(texts, 9)
        self.assertEqual(index.project(0, len(expect), 9)[1], [row for _, _, row in expect])
        self.assertNotIn("REJECTED", "".join(index.project(len(expect) - 3, 3, 9)[1]))
        index.append("next")
        fresh = RowIndex(9)
        for text in [*texts, "next"]:
            fresh.append(text)
        self.assertEqual(index.snapshot(), fresh.snapshot())
        with self.assertRaises(IndexError):
            RowIndex(9).rollback()

    def test_index_tail_matches_tail(self) -> None:
        """The pane at frame_hz=120 shows the very rows it shows at 0, at every width, scroll and drop."""

        texts = mixed_texts(400, seed=11)
        apps = [TuiApp(None, clock=Clock(), width=40, height=18, output_lines=120, frame_hz=hz) for hz in (0, 120)]
        for app in apps:
            app.attached = "r1"
        for i, text in enumerate(texts):
            chunk = text + ("\n" if i % 5 else "")  # some lines arrive in two chunks
            for app in apps:
                app.on_event({"run_id": "r1", "text": chunk})
        plain, indexed = (app.outputs["r1"] for app in apps)
        self.assertIsNone(plain.index)
        self.assertIsNotNone(indexed.index)
        self.assertEqual(list(plain.lines), list(indexed.lines))
        for width in (38, 7, 1, 21):
            for rows in (1, 5, 16):
                for offset in (0, 1, 3, 40, 10_000):
                    with self.subTest(width=width, rows=rows, offset=offset):
                        self.assertEqual(indexed.tail(rows, width, offset), plain.tail(rows, width, offset))
        for app in apps:
            app.resize(33, 12)
        self.assertEqual(apps[1].frame(), apps[0].frame())


if __name__ == "__main__":
    unittest.main()
