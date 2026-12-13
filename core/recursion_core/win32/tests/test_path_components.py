import unittest

from recursion_core.win32.paths import Win32Refused, normalize_windows_path


class PathComponents(unittest.TestCase):
    def test_names(self):
        for value, expected in (
            ("c:", "C:\\"),
            ("c:/app/v2.0/data files", r"C:\app\v2.0\data files"),
            ("c://app/./data//", r"C:\app\data"),
            (r"\\?\d:\a\b", r"\\?\D:\a\b"),
            ("d:/\u2603/abc", "D:\\\u2603\\abc"),
        ):
            self.assertEqual(normalize_windows_path(value), expected)

    def test_invalid_names(self):
        for part in ["..", "...", "a.", "a "] + ["a" + c for c in '<>:"|?*']:
            for tail in ("", "/b"):
                with self.assertRaisesRegex(Win32Refused, "path_refused"):
                    normalize_windows_path("d:/" + part + tail)

    def test_custom_split(self):
        class Text(str):
            def replace(self, *args):
                return self

            def __getitem__(self, key):
                return Text(super().__getitem__(key))

            def split(self, sep):
                raise ValueError("custom split")

        with self.assertRaisesRegex(ValueError, "custom split"):
            normalize_windows_path(Text(r"d:\app\data"))


if __name__ == "__main__":
    unittest.main()
