import unittest

from recursion_core.tui.view import to_ansi


class MarginTest(unittest.TestCase):
    def test_no_erase_after_last_cell(self):
        for color in (False, True):
            rows = to_ansi([("ABCD", "header"), ("EFGH", None)], color).split("\r\n")
            for row, text in zip(rows, ("ABCD", "EFGH"), strict=True):
                tail = row.split(text, 1)[1]
                self.assertNotIn("\x1b[K", tail)
                self.assertNotIn("\x1b[J", tail)
