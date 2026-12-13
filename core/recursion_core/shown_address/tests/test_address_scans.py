import unittest

from recursion_core.shown_address import _odd, _path, holds_sign_in, shown_address


class AddressScans(unittest.TestCase):
    def test_printable_text(self):
        for text in ("", "a", "a b", "a\tb", "a\x7fb", "\xa0", "\u200b", "\u2603", "\ud800"):
            self.assertEqual(_odd(text), any(not c.isprintable() or c.isspace() for c in text))

    def test_sign_in(self):
        for text, expected in (("https://example.org/a", False), ("//name@example.org", True),
                               ("//example.org/a@b", False), ("//na\tme@example.org", True)):
            self.assertIs(holds_sign_in(text), expected)

    def test_plain_path(self):
        self.assertEqual(_path("/A-0_./b;v", True), ("/A-0_./b", ["<path parameters not shown>"]))
        for text in ("/a+b", "/\xe9", "/a b"):
            self.assertEqual(_path(text, True), ("", ["<path not shown>"]))

    def test_marker_order(self):
        base = "https://example.org"
        for tail, notes in (("?", " <query not shown>"), ("#?", " <fragment not shown>"),
                            ("?#", " <query not shown> <fragment not shown>")):
            self.assertEqual(shown_address(base + tail, schemes=("https",)), base + notes)

    def test_string_methods(self):
        class Text(str):
            def strip(self, chars=None):
                return self

            def replace(self, *args):
                return "//name@example.org"

            def partition(self, sep):
                return self, "", ""

            def __iter__(self):
                return iter(" ")

        self.assertTrue(_odd(Text("a")))
        self.assertTrue(holds_sign_in(Text("//example.org")))
        self.assertEqual(_path(Text("/a"), True), ("", ["<path not shown>"]))

        class SplitText(str):
            def strip(self, chars=None):
                return self

            def split(self, *args):
                return ["?"]

        self.assertTrue(shown_address(SplitText("https://example.org")).endswith(" <query not shown>"))


if __name__ == "__main__":
    unittest.main()
