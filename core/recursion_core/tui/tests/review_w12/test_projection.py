"""Retention and bounded extraction regressions."""

import unittest
from unittest import mock

from recursion_core.tui import projection
from recursion_core.tui.app import TuiApp
from recursion_core.tui.sanitize import wrap
from recursion_core.tui.tests.fakes import Clock


class ProjectionReviewTests(unittest.TestCase):
    def test_front_eviction_reanchors_same_offset(self):
        index = projection.RowIndex(10)
        index.extend(["a", "b", "c"])
        self.assertEqual(index.project(1, 2, 10)[1], ["b", "c"])
        for value, expected in (("d", ["c", "d"]), ("e", ["d", "e"])):
            index.append(value)
            index.keep_last(3)
            self.assertEqual(index.project(1, 2, 10), ([(1, 0), (2, 0)], expected))

    def test_app_advances_on_each_retention_eviction(self):
        apps = [TuiApp(None, clock=Clock(), width=40, height=12, output_lines=3, frame_hz=hz)
                for hz in (0, 120)]
        for app in apps:
            app.attached = "r1"
        for text in ("a\nb\nc\n", "d\n", "e\n", "f\n"):
            for app in apps:
                app.on_event({"run_id": "r1", "text": text})
            self.assertEqual(apps[1].outputs["r1"].tail(2, 10), apps[0].outputs["r1"].tail(2, 10))
            self.assertEqual(apps[1].frame(), apps[0].frame())
        self.assertEqual(apps[1].outputs["r1"].tail(2, 10), ["e", "f"])

    def test_million_ascii_subrows_only_extract_visible_window(self):
        index = projection.RowIndex(1)
        index.extend(["a", "x" * 1_000_000])
        for offset in (0, 0, 1, 999_999):
            self.assertEqual(index.project(offset, 2, 1)[1], ["a", "x"] if offset == 0 else ["x", "x"])
            self.assertEqual(len(index._cache), 2)
            self.assertEqual(sum(len(row) for row, _ in index._cache.values()), 2)
            self.assertLessEqual(index.last_ops, 5)

    def test_unicode_extraction_stops_at_visible_boundary(self):
        index = projection.RowIndex(1)
        index.extend(["a", "\u00e9" * 100_000])
        with mock.patch.object(projection, "cell_width", wraps=projection.cell_width) as measured:
            self.assertEqual(index.project(0, 2, 1)[1], ["a", "\u00e9"])
            self.assertLessEqual(measured.call_count, 2)
            measured.reset_mock()
            self.assertEqual(index.project(1, 2, 1)[1], ["\u00e9", "\u00e9"])
            self.assertLessEqual(measured.call_count, 2)
        self.assertEqual(len(index._cache), 2)

    def test_unicode_slice_matches_combining_and_wide_wrapping(self):
        text = "e\u0301\u4e2dx" * 10
        for width in (1, 2, 3, 7):
            index = projection.RowIndex(width)
            index.append(text)
            expected = wrap(text, width)
            self.assertEqual(index.total_rows(), len(expected))
            for sub in range(len(expected)):
                self.assertEqual(index.project(sub, 2, width)[1], expected[sub:sub + 2])
