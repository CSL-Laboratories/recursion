"""Parity and structure of the literal prefilter in ``ops.search`` and the prefix walk in ``ops.glob``.

The oracles share no code with ``ops``: ``re`` over each split line, and a recursive glob over fnmatch.
No test reads a clock. The linear-time tests count automaton steps and the lines handed to the matcher.
"""

import contextlib
import fnmatch
import itertools
import re
import threading
import unittest
from unittest.mock import patch

from recursion_core.vfs import capture, ops, overlay

FILES = {
    "/a/empty": b"",
    "/a/newline": b"\n",
    "/a/blank_lines": b"\n\nfoo\n\n",
    "/a/multi": b"foo foo foo\nxfoo\nfoox\nfoo\n\nfoofoo",
    "/a/multi_end": b"foo foo foo\nxfoo\nfoox\nfoo\n\nfoofoo\n",
    "/a/case": b"FOO\nFoo bar\nfOObAr\nK\nk\nS\ns\n",
    "/b/binary": b"\x00foo\x00\n\x80\xff\n" + bytes(range(256)) + b"\n\xc1\xe1\n\xe1",
    "/b/high": b"caf\xc9\ncaf\xe9\nCAF\xc9\n\xc6\xcf\xcf\n\xe6\xef\xef",
    "/b/regex": b"foobar\nfooabcbar\nfoo1bar\nababc\nabababababc\nabc\nab\nb\naab\nxab\nfoo(1)\n",
    "/b/cr": b"foo\r\nbar\r\n\r\n",
    "/c/long": b"x" * 300 + b"foo" + b"y" * 300 + b"\nz\n" + b"x" * 70000 + b"foo",
    "/c/escape": b"a\\nb\na\tb\n a.b [foo] $foo ^foo\n",
    "/d": b"a\nb\nab\nba\nbar",
}
PATTERNS = (
    # literals, with and without anchors
    "foo", "f", "k", "s", "foo foo", "nothing", r"foo\(1\)", r"\$foo", r"a\.b", r"a\tb", "[f]oo", "(?:fo)o", "(^f)oo$",
    "^foo", "foo$", "^foo$", "^", "$", "^$", "$^", "^^foo", "foo$$", "(?:)", "^(?:)$", "x^foo", "foo$x", "f^oo", "fo$o",
    # a newline is in no line
    r"\n", r"a\nb", r"^\n", r"\n$", r"foo\n", r"[\n]foo", r"[\na]b", r"foo\n?",
    # a required byte string inside a wider pattern
    "foo[a-z]+bar", "foo.*bar", "(?:ab){2,4}c", "(?:ab){2}", "a{0}b", "(?:foo){0}bar", "(?:foo){0,1}bar", "^(ab)+c?$",
    "a+b", "a*b", "a?b$", "(foo|bar)+", "(?:x?foo)+", "((ab){2}){2}c", "^.foo", "foo.$", r"\wfoo\w", "[^a]b", "(?:a|aa)+b",
    "(?:[0-9]foo)?bar", "(foo$)+", "(?:^foo)+", "foo{2}", "x{255}", "x{70}foo",
    # no required byte string
    "foo|bar", "^ab$|abc", "foo|", "|^$", ".", r"\w", r"\W", r"\d+", "[a-z]*", "[^ -~]", r"\D$", "^.{3}$",
    # sets that hold nothing
    r"[^\w\W]", r"foo[^\d\D]", r"foo|[^\s\S]",
)


def branch_of(files):
    return overlay.Mount(capture.snapshot_from_files(files)).main


def split_lines(data):
    lines = data.split(b"\n")
    return lines[:-1] if data.endswith(b"\n") else lines


def search_reference(files, pattern, ignore_case):
    wanted = re.compile(pattern.encode("ascii"), re.IGNORECASE if ignore_case else 0)
    found = [ops.Match(name, number, line[:ops.SEARCH_LINE_SHOWN].decode("ascii", "backslashreplace"))
             for name in sorted(files) for number, line in enumerate(split_lines(files[name]), 1)
             if wanted.search(line)]
    return ops.SearchResult(tuple(found), len(files), sum(map(len, files.values())))


def glob_reference(parts, path):
    if not parts:
        return not path
    if parts[0] == "**":
        return any(glob_reference(parts[1:], path[n:]) for n in range(len(path) + 1))
    return bool(path) and fnmatch.fnmatchcase(path[0], parts[0]) and glob_reference(parts[1:], path[1:])


@contextlib.contextmanager
def counted(owner, name):
    """Record the arguments of each call of the method ``owner.name``."""
    real, calls = getattr(owner, name), []

    def wrapper(self, *args):
        calls.append(args)
        return real(self, *args)

    with patch.object(owner, name, wrapper):
        yield calls


class SearchParityTests(unittest.TestCase):
    def test_every_pattern_matches_the_reference(self):
        view = branch_of(FILES).view()
        for pattern in PATTERNS:
            for fold in (False, True):
                with self.subTest(pattern=pattern, fold=fold):
                    self.assertEqual(ops.search(view, pattern, ignore_case=fold),
                                     search_reference(FILES, pattern, fold))

    def test_every_pattern_matches_with_the_plans_removed(self):
        lines = sorted({line for data in FILES.values() for line in split_lines(data)} | {b"a\nb", b"\n", b"foo\n"})
        for pattern in PATTERNS:
            for fold in (False, True):
                planned = ops.compile_pattern(pattern, ignore_case=fold)
                plain = ops.compile_pattern(pattern, ignore_case=fold)
                plain.exact, plain.required = None, b""
                with self.subTest(pattern=pattern, fold=fold):
                    self.assertEqual([planned.line_matches(line) for line in lines],
                                     [plain.line_matches(line) for line in lines])
                    for data in FILES.values():
                        self.assertEqual(list(planned.matching_lines(data)), list(plain.matching_lines(data)))

    def test_generated_patterns_over_every_short_file(self):
        files = {"/f%d" % i: bytes(data) for i, data in enumerate(
            data for n in range(5) for data in itertools.product(b"aB\n", repeat=n))}
        view = branch_of(files).view()
        atoms = ("^", "$", "a", "b", "(?:ab)", "a?", "b+", ".", "[ab]")
        for n in (1, 2, 3):
            for parts in itertools.product(atoms, repeat=n):
                pattern = "".join(parts)
                fold = len(pattern) % 2 == 0
                self.assertEqual(ops.search(view, pattern, ignore_case=fold),
                                 search_reference(files, pattern, fold), (pattern, fold))

    def test_only_ascii_letters_are_folded(self):
        for byte in range(33, 127):
            matcher = ops.compile_pattern("\\" + chr(byte) if not chr(byte).isalnum() else chr(byte), ignore_case=True)
            same = {byte, ord(chr(byte).swapcase())}
            self.assertEqual({i for i in range(256) if matcher.line_matches(bytes([i]))}, same)
            self.assertEqual({i for i in range(256) if list(matcher.matching_lines(bytes([i])))}, same)

    def test_counts_cover_files_without_a_match(self):
        branch = branch_of(FILES)
        size = sum(map(len, FILES.values()))
        for pattern in ("nothing", "nothing[a-z]+", "^nothing$"):
            self.assertEqual(ops.search(branch, pattern), ops.SearchResult((), len(FILES), size))
            for bound, code in ((dict(max_files=len(FILES) - 1), "file_budget"),
                                (dict(max_bytes=size - 1), "byte_budget")):
                with self.assertRaises(ops.VfsError) as caught:
                    ops.search(branch, pattern, **bound)
                self.assertEqual(caught.exception.code, code)
        self.assertEqual(ops.search(branch, "b", prefix="/d").files_scanned, 1)
        self.assertEqual([m.line for m in ops.search(branch, "b", prefix="/d").matches], [2, 3, 4, 5])


class PlanTests(unittest.TestCase):
    def plan(self, pattern, fold=False):
        matcher = ops.compile_pattern(pattern, ignore_case=fold)
        return matcher.exact, matcher.required

    def test_exact_plans(self):
        for pattern, fold, exact in (
                ("foo", False, (False, b"foo", False)), ("^foo", False, (True, b"foo", False)),
                ("foo$", False, (False, b"foo", True)), ("^Foo$", True, (True, b"foo", True)),
                ("^", False, (True, b"", False)), ("$", False, (False, b"", True)), ("^$", True, (True, b"", True)),
                ("(?:)", False, (False, b"", False)), ("(?:f(oo))", False, (False, b"foo", False))):
            self.assertEqual(self.plan(pattern, fold), (exact, exact[1]), pattern)
        for pattern in (r"a\nb", r"\n", "$^", "^^a", "a|b", "a+", "[ab]", r"[^\w\W]"):
            self.assertIsNone(self.plan(pattern)[0], pattern)

    def test_required_byte_strings(self):
        for pattern, required in (
                (r"def target_[a-z]+_hit\(", b"def target_"), ("^(ab)+c?$", b"ab"), ("(?:ab){2,4}c", b"abab"),
                ("a.bcd.ef", b"bcd"), ("x?y", b"y"), (r"ab\ncde", b"cde"), ("(?:x.yz)+", b"yz"),
                ("a{255}b*", b"a" * 64), ("foo|foo", b""), ("(?:foo|bar)x", b"x"), ("(?:foo)*", b""), ("a$bc", b"bc"),
                (r"\n+", b""), (r"\w+", b"")):
            self.assertEqual(self.plan(pattern), (None, required), pattern)
        self.assertEqual(self.plan("FOO[a-z]BaR!", True), (None, b"bar!"))

    def test_single_byte_sets(self):
        for byte in range(256):
            self.assertEqual(ops._single_byte(1 << byte, False), byte)
        for upper in range(65, 91):
            pair = (1 << upper) | (1 << (upper + 32))
            self.assertEqual((ops._single_byte(pair, True), ops._single_byte(pair, False)), (upper + 32, None))
        for low in [i for i in range(224) if not 65 <= i <= 90]:
            self.assertIsNone(ops._single_byte((1 << low) | (1 << (low + 32)), True))
        self.assertIsNone(ops._single_byte(0, True))
        self.assertIsNone(ops._single_byte((1 << 65) | (1 << 97) | (1 << 98), True))

    def test_refusals_come_before_any_plan(self):
        def never(*_):
            raise AssertionError("a plan was built for a refused pattern")

        with patch.object(ops, "_exact_literal", never), patch.object(ops, "_required_literal", never):
            for pattern, code in (("(a", "bad_pattern"), ("a**?", "bad_pattern"),
                                  ("((a{255}){255})", "pattern_too_complex")):
                with self.assertRaises(ops.VfsError) as caught:
                    ops.compile_pattern(pattern)
                self.assertEqual(caught.exception.code, code)


class SearchStructureTests(unittest.TestCase):
    def test_a_file_without_the_literal_is_never_matched_by_line(self):
        files = {"/f%d" % i: b"def other(v):\n    return v\n" * 20 for i in range(30)}
        files["/hit"] = b"x\ndef target_ab_hit(v):\n" * 2
        branch = branch_of(files)
        for pattern, fold, tried in (("target_ab_hit", False, 0), ("TARGET_AB_HIT", True, 0),
                                     (r"^def target_ab_hit\(v\):$", False, 2), (r"def target_[a-z]+_hit\(", False, 2)):
            with self.subTest(pattern=pattern), counted(ops._Matcher, "_exact_matches") as exact, \
                    counted(ops._Matcher, "_walk") as walked:
                self.assertEqual([(m.name, m.line) for m in ops.search(branch, pattern, ignore_case=fold).matches],
                                 [("/hit", 2), ("/hit", 4)])
                self.assertEqual(len(exact) + len(walked), tried)

    def test_an_exact_literal_takes_no_automaton_step(self):
        with counted(ops._Matcher, "_step") as steps:
            for pattern in ("foo", "^foo", "foo$", "^foo$", "^$"):
                for fold in (False, True):
                    ops.search(branch_of(FILES), pattern, ignore_case=fold)
            self.assertEqual(steps, [])
            ops.search(branch_of(FILES), "foo|bar")
            self.assertTrue(steps)

    def test_hostile_patterns_do_bounded_work(self):
        size = 100 * 1024
        run = b"a" * size
        near = (b"a" * 29 + b"b") * (size // 30)
        for pattern, fold, data, hit in (
                ("a?" * 30 + "a" * 30, False, near, False), ("a?" * 30 + "a" * 30, False, run, True),
                ("a?" * 30 + "a" * 30 + "[bc]", False, run, False), ("(?:a|aa)+b", False, run, False),
                ("(?:a|aa)+[bc]", False, run, False), ("(?:a|aa)+b", False, run + b"b", True),
                ("A" * 127 + "b", True, run, False), ("A" * 29 + "c", True, near, False),
                ("(?:a+)+[bc]$", True, run, False)):
            with self.subTest(pattern=pattern, fold=fold, hit=hit), counted(ops._Matcher, "_step") as steps:
                self.assertEqual(len(ops.search(branch_of({"/f": data}), pattern, ignore_case=fold).matches), hit)
                # Every other byte is a table lookup: building the table does not grow with the input.
                self.assertLess(len(steps), 200)

    def test_module_state_is_fixed_and_eight_threads_agree(self):
        def state():
            return {name: repr(value) for name, value in vars(ops).items() if isinstance(value, (dict, list, set))
                    and not name.startswith("__")}

        before, keys = state(), set(vars(ops))
        self.assertEqual(set(before), {"_CHAR_ESCAPES", "_CLASS_ESCAPES"})
        view = branch_of(FILES).view()
        patterns = ("foo", "^foo$", "foo[a-z]+bar", "foo|bar", "(?:ab){2,4}c")
        globs = ("/a/multi", "/b/*", "/**/c*", "/d/**")
        shared = ops.compile_pattern("foo[a-z]+bar")

        def work():
            return ([ops.search(view, p, ignore_case=fold) for p in patterns for fold in (False, True)],
                    [ops.glob(view, g) for g in globs], list(shared.matching_lines(FILES["/b/regex"])))

        expected = work()
        barrier, results = threading.Barrier(8), []

        def run():
            barrier.wait()
            for _ in range(10):
                results.append(work() == expected)

        threads = [threading.Thread(target=run) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(results, [True] * 80)
        self.assertEqual((state(), set(vars(ops))), (before, keys))


class GlobTests(unittest.TestCase):
    def setUp(self):
        self.branch = branch_of({"/" + name: b"" for name in (
            "a/b/f.py", "a/b/g.txt", "a/b/c/x.py", "a/b/c/d/x.py", "a/b-c/x.py", "a/b0/x.py", "a/bb/x.py", "a/x.py",
            "file", "filex/y", "x.py", "z/gone.py", "z/kept.py")})
        self.branch.commit({"/z/gone.py": None, "/a/b/g.txt": None, "/a/b/new.py": b"n", "/z/kept.py": b"k"}, 0)

    def expected(self, pattern):
        names = [name for name, _ in self.branch.view().items()]
        return tuple(n for n in names if glob_reference(pattern[1:].split("/"), n[1:].split("/")))

    def test_every_shape_matches_the_reference(self):
        parts = ("a", "b", "x.py", "file", "z", "*", "**", "*.py", "b*", "[a-c]", "]")
        patterns = ["/" + "/".join(p) for n in (1, 2, 3, 4) for p in itertools.product(parts, repeat=n)]
        patterns += ["/a/b/c/d/**/x.py", "/file/**/**/**", "/a/b/**/**/x.py", "/z/gone.py", "/z/gone.py/**", "/a/b/c/d"]
        nonempty = 0
        for pattern in patterns:
            want = self.expected(pattern)
            nonempty += bool(want)
            self.assertEqual(ops.glob(self.branch, pattern), want, pattern)
        self.assertGreater(nonempty, 100)

    def test_a_file_at_the_literal_prefix_matches_a_tail_of_stars(self):
        for pattern in ("/file", "/file/**", "/file/**/**"):
            self.assertEqual(ops.glob(self.branch, pattern), ("/file",))
        for pattern in ("/file/*", "/file/**/x.py", "/file/**/*", "/a/b", "/z/gone.py", "/z/gone.py/**", "/File"):
            self.assertEqual(ops.glob(self.branch, pattern), ())
        self.assertEqual(ops.glob(self.branch, "/a/b/**"),
                         ("/a/b/c/d/x.py", "/a/b/c/x.py", "/a/b/f.py", "/a/b/new.py"))

    def test_only_the_literal_prefix_is_walked(self):
        for pattern, walked in (("/a/b/f.py", []), ("/no/file", []), ("/a/b/*.py", [("/a/b",)]),
                                ("/a/b/**/x.py", [("/a/b",)]), ("/a/*/x.py", [("/a",)]), ("/**/*.py", [("/",)]),
                                ("/*", [("/",)])):
            with self.subTest(pattern=pattern), counted(overlay.View, "iter_files") as calls:
                ops.glob(self.branch, pattern)
                self.assertEqual(calls, walked)

    def test_the_match_limit_holds_on_every_path(self):
        for limit, pattern, refused in (
                (0, "/file", True), (0, "/file/**", True), (0, "/z/*", True), (0, "/**", True), (0, "/no", False),
                (0, "/z/gone.py", False), (1, "/file", False), (1, "/file/**", False), (1, "/z/*", False),
                (3, "/a/b/**", True), (4, "/a/b/**", False)):
            with self.subTest(limit=limit, pattern=pattern), patch.object(ops, "GLOB_MAX_MATCHES", limit):
                if not refused:
                    self.assertEqual(ops.glob(self.branch, pattern), self.expected(pattern))
                    continue
                with self.assertRaises(ops.VfsError) as caught:
                    ops.glob(self.branch, pattern)
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 ("too_many_matches", "a glob returns at most %d names" % limit))

    def test_a_bad_component_after_a_literal_prefix_is_refused(self):
        for pattern in ("/no/[a", "/file/[b-a]", "/file//**", "/file/../x", "/", "file"):
            with self.subTest(pattern=pattern), self.assertRaises(ops.VfsError) as caught:
                ops.glob(self.branch, pattern)
            self.assertEqual(caught.exception.code, "bad_pattern")


if __name__ == "__main__":
    unittest.main()
