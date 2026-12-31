"""Parity of bounded VFS operations across pattern parsing and matching fast paths."""

import fnmatch
import itertools
import re
import unittest
from unittest.mock import patch

from recursion_core.vfs import capture, names, ops, overlay


def branch_of(files):
    return overlay.Mount(capture.snapshot_from_files(files)).main


def glob_reference(parts, path):
    if not parts:
        return not path
    if parts[0] == "**":
        return any(glob_reference(parts[1:], path[n:]) for n in range(len(path) + 1))
    return bool(path) and fnmatch.fnmatchcase(path[0], parts[0]) and glob_reference(parts[1:], path[1:])


class PatternTests(unittest.TestCase):
    def test_ascii_boundaries_and_strict_types(self):
        class Text(str):
            pass

        view = branch_of({"/a ~": b""}).view()
        self.assertEqual(ops.glob(view, "/a ~"), ("/a ~",))
        self.assertTrue(ops.compile_pattern(" ~").line_matches(b" ~"))
        for suffix in [chr(i) for i in range(32)] + ["\x7f", "\x80", "\xe9", "\u2603", "\ud800"]:
            with self.subTest(code=ord(suffix)):
                with self.assertRaisesRegex(ops.VfsError, "bad_pattern: a glob is an absolute"):
                    ops.glob(view, "/" + "a" * (ops.GLOB_MAX_PATTERN - 2) + suffix)
                with self.assertRaisesRegex(ops.VfsError, "bad_pattern: a pattern is printable ASCII"):
                    ops.compile_pattern("a" * (ops.SEARCH_MAX_PATTERN - 1) + suffix)
        for pattern in (Text("/a"), b"/a", None, ""):
            with self.assertRaisesRegex(ops.VfsError, "bad_pattern"):
                ops.compile_pattern(pattern)
            with self.assertRaisesRegex(ops.VfsError, "bad_pattern"):
                ops.glob(view, pattern)
        with self.assertRaisesRegex(ops.VfsError, "ignore_case is a bool"):
            ops.compile_pattern("a", ignore_case=1)

    def test_ranges_and_ascii_case_folding_over_all_bytes(self):
        for pattern in ("[A-z]", "[^B-y]", "[ -~]", "[a-a]", "[A-Z0-9_]", r"[\dA-C]", r"\W", "z"):
            for fold in (False, True):
                with self.subTest(pattern=pattern, fold=fold):
                    expected = re.compile(pattern.encode("ascii"), re.I if fold else 0)
                    matcher = ops.compile_pattern(pattern, ignore_case=fold)
                    self.assertEqual([i for i in range(256) if matcher.line_matches(bytes([i]))],
                                     [i for i in range(256) if expected.fullmatch(bytes([i]))])

    def test_repeat_limits_and_offsets(self):
        with patch.object(ops, "SEARCH_MAX_REPEAT", 3):
            self.assertTrue(ops.compile_pattern("^a{3,}$").line_matches(b"aaaa"))
            for pattern, offset in (("a{4}", 4), ("a{1,4}", 6), ("a{3,2}", 6)):
                with self.assertRaises(ops.VfsError) as caught:
                    ops.compile_pattern(pattern)
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 ("bad_pattern", "a counted repeat is at most 3 and never runs backwards"
                                  " at offset %d" % offset))
        self.assertTrue(ops.compile_pattern("a{4}").line_matches(b"aaaa"))
        self.assertTrue(ops.compile_pattern("a{b}").line_matches(b"a{b}"))

    def test_anchored_and_unanchored_restarts_across_dfa_resets(self):
        lines = (b"", b"ab", b"xab", b"xxabc", b"aba", b"ababc", b"x" * 300 + b"a", b"z", b"\xffabc")
        for pattern in ("^ab$|abc", "^(ab)+c?$", "^$|a$", "(?:ab|a){1,3}c", "x[^z]*z"):
            expected = [bool(re.search(pattern.encode(), line)) for line in lines]
            for cap in (2, ops._DFA_MAX_STATES):
                with self.subTest(pattern=pattern, cap=cap), patch.object(ops, "_DFA_MAX_STATES", cap):
                    matcher = ops.compile_pattern(pattern)
                    self.assertEqual([matcher.line_matches(line) for line in lines], expected)

    def test_glob_matches_independent_component_expansion(self):
        files = {"/" + "/".join(path + ("f.py",)): b"" for n in range(5)
                 for path in itertools.product(("a", "b"), repeat=n)}
        files.update({"/a/bb": b"", "/a/a/b/a/t.txt": b"", "/b/a/b/a/b/f.py": b""})
        view = branch_of(files).view()
        paths = [(name, name[1:].split("/")) for name in sorted(files)]
        patterns = [("b", "**", "b", "**", "b", "**", "[!a-c]*"), ("a", "**", "b", "a", "**", "t.*")]
        for n in range(1, 5):
            patterns.extend(itertools.product(("a", "**", "b*", "[a-f]*", "*.??"), repeat=n))
        for parts in patterns:
            pattern = "/" + "/".join(parts)
            expected = tuple(name for name, path in paths if glob_reference(parts, path))
            self.assertEqual(ops.glob(view, pattern), expected, pattern)

    def test_glob_checks_a_fixed_suffix_once_per_file(self):
        branch = branch_of({"/" + "d/" * 100 + "yes.py": b"", "/a/b/c/no.txt": b""})
        compare = ops._component_matches
        checked = []

        def counted(tokens, text):
            checked.append(text)
            return compare(tokens, text)

        with patch.object(ops, "_component_matches", counted):
            self.assertEqual(ops.glob(branch, "/**/*.py"), ("/" + "d/" * 100 + "yes.py",))
        self.assertEqual(checked, ["no.txt", "yes.py"])


class ViewTests(unittest.TestCase):
    def test_one_view_across_whiteouts_and_new_files(self):
        branch = branch_of({"/src/a": b"old\n", "/src/sub/b": b"x\n"})
        before = branch.view()
        branch.commit({"/src/a": None, "/src/sub/b": None, "/src/c": b"new\n"}, 0)
        self.assertEqual(ops.stat(before, "/src/sub"), ops.Stat("/src/sub", "dir", 0, None))
        with self.assertRaisesRegex(ops.VfsError, "not_found"):
            ops.stat(branch, "/src/sub")
        self.assertEqual(ops.ls(branch, "/src"), (("c", "file"),))
        self.assertEqual(ops.cat(before, "/src/a"), b"old\n")
        self.assertEqual(ops.glob(before, "/src/**"), ("/src/a", "/src/sub/b"))
        self.assertEqual(ops.glob(branch, "/src/**"), ("/src/c",))
        self.assertEqual(ops.search(before, "[A-Z]+", ignore_case=True),
                         ops.SearchResult((ops.Match("/src/a", 1, "old"), ops.Match("/src/sub/b", 1, "x")), 2, 6))
        self.assertEqual(ops.search(branch, "old"), ops.SearchResult((), 1, 4))

    def test_budget_precedence_and_exact_limits(self):
        branch = branch_of({"/x": b"x\n\n", "/y": b"y"})
        for prefix, code in (("/", "file_budget"), ("/x", "byte_budget")):
            with self.assertRaises(ops.VfsError) as caught:
                ops.search(branch, "^$", prefix=prefix, max_bytes=0, max_files=0)
            self.assertEqual(caught.exception.code, code)
        result = ops.search(branch, "^$", max_files=2, max_bytes=4)
        self.assertEqual(result, ops.SearchResult((ops.Match("/x", 2, ""),), 2, 4))
        with patch.object(ops, "GLOB_MAX_MATCHES", 1):
            with self.assertRaisesRegex(ops.VfsError, "too_many_matches"):
                ops.glob(branch, "/**")

    def test_an_invalid_second_file_cannot_land_the_first(self):
        branch = branch_of({"/a": b"old\n", "/b": b"b\n"})
        head = branch.head
        first = b"--- a/a\n+++ b/a\n@@ -1 +1 @@\n-old\n+new\n"
        for name in (b"../out", b"dir\\out", b"c:/out", b"file::stream", b"nul.txt", b"/etc/x"):
            with self.subTest(name=name), self.assertRaisesRegex(ops.VfsError, "bad_patch"):
                ops.apply_patch(branch, first + b"--- /dev/null\n+++ b/" + name + b"\n@@ -0,0 +1 @@\n+x\n",
                                expected_generation=0)
            self.assertIs(branch.head, head)
        with self.assertRaisesRegex(ops.VfsError, "bad_patch: /b: only the final line"):
            ops.apply_patch(branch, first + b"--- a/b\n+++ b/b\n@@ -1 +1,2 @@\n-b\n+x\n"
                            b"\\ No newline at end of file\n+y\n", expected_generation=0)
        self.assertIs(branch.head, head)
        with self.assertRaises(names.NameRefused):
            ops.search(branch, "old", prefix="/src/../a")
        self.assertEqual(ops.cat(branch, "/a"), b"old\n")
