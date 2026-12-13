import unittest

from recursion_core.cgroup_leaf.b6_evidence import _canonical, _inside


class EvidencePaths(unittest.TestCase):
    def test_components(self):
        for path in ("/", "/.slice", "/a/.../b", "/a/..b", "/a/b.", "/\u2603"):
            self.assertTrue(_canonical(path))
        for path in ("", "a", "//", "/a/", "/a//b", "/.", "/..", "/a/./b", "/a/../b", "/a\0b"):
            self.assertFalse(_canonical(path))

    def test_ancestry(self):
        self.assertTrue(_inside("/", "/"))
        self.assertTrue(_inside("/a/b", "/"))
        self.assertTrue(_inside("/a/b", "/a"))
        self.assertTrue(_inside("/a", "/a"))
        self.assertFalse(_inside("/ab", "/a"))
        self.assertFalse(_inside("/a", "/a/b"))
        self.assertFalse(_inside("/a/.", "/a"))
        self.assertFalse(_inside("/a/b", "/a/"))

    def test_custom_split(self):
        class Text(str):
            def split(self, sep):
                raise ValueError("custom split")

        with self.assertRaisesRegex(ValueError, "custom split"):
            _canonical(Text("/a/b"))


if __name__ == "__main__":
    unittest.main()
