"""``_star_match`` gives the documented regex result on every short input, with and without newlines.

The oracle is the expression its docstring says it replaces: ``".*".join(map(re.escape, parts)) + r"\\Z"``
matched from the start with no DOTALL. Every pattern and text up to four characters over ``a b * .`` and a
newline is compared, so the single-line path and the per-line path are both held to it.
"""

from __future__ import annotations

import itertools
import re
import unittest

from recursion_core.child_env import policy

ALPHABET = ("a", "b", "*", ".", "\n")


def _words(limit: int) -> list[str]:
    return ["".join(chars) for size in range(limit + 1) for chars in itertools.product(ALPHABET, repeat=size)]


def _oracle(pattern: str) -> re.Pattern[str]:
    return re.compile(".*".join(map(re.escape, pattern.split("*"))) + r"\Z")


class StarMatchOracleTests(unittest.TestCase):
    def test_every_short_input_matches_the_documented_regex(self) -> None:
        words = _words(4)
        wrong = []
        for pattern in words:
            regex = _oracle(pattern)
            wrong += [(pattern, text) for text in words
                      if policy._star_match(pattern, text) is not (regex.match(text) is not None)]
        self.assertEqual([], wrong[:5])

    def test_the_result_is_always_a_bool(self) -> None:
        for pattern, text in (("a*", "ab"), ("a", "b"), ("", ""), ("*", "\n"), ("a\n*", "a\nb")):
            with self.subTest(pattern=pattern, text=text):
                self.assertIs(type(policy._star_match(pattern, text)), bool)

    def test_long_single_line_hosts(self) -> None:
        host = "svc-" + "x" * 4000 + ".internal.example"
        self.assertTrue(policy._star_match("*.internal.example", host))
        self.assertTrue(policy._star_match("svc-*", host))
        self.assertFalse(policy._star_match("*.example.org", host))
        self.assertFalse(policy._star_match("*.internal.example", host + "\n"))


if __name__ == "__main__":
    unittest.main()
