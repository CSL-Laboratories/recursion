#!/usr/bin/env python3
"""The planning schema's id patterns answer in linear time (F-03: no exponential backtracking).

``$defs.id`` and ``$defs.command_id`` were ``^[A-Z][A-Z0-9]*(?:-[A-Za-z0-9][A-Za-z0-9._-]*)+$``. Its inner class
holds ``-``, so a string of repeated ``-a`` segments that does not match made a backtracking engine (Python ``re``,
``jsonschema``, V8) try every split: ``"A" + "-a" * 30 + "!"`` took tens of seconds. The pattern is now
``^[A-Z][A-Z0-9]*-[A-Za-z0-9][A-Za-z0-9._-]*$``, which matches the same strings: these tests prove both that it is
fast on the adversarial inputs and that it accepts and refuses exactly what the old one did.

It lives outside ``scripts/tests/v3/planning/``: that folder is the pinned legacy test set of the X1 deletion
boundary (``scripts/tests/v3/x1/inventory.test.py``) and its static check forbids a child process.
"""

from __future__ import annotations

import itertools
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "schemas" / "control-plane" / "v3" / "planning" / "schema.json"
OLD = r"^[A-Z][A-Z0-9]*(?:-[A-Za-z0-9][A-Za-z0-9._-]*)+$"
LINEAR = r"^[A-Z][A-Z0-9]*-[A-Za-z0-9][A-Za-z0-9._-]*$"
BUDGET_S = 0.05  # one adversarial match, measured in the child
CHILD_TIMEOUT_S = 10.0  # the old pattern does not finish in this; the test is red in seconds, never hangs

# Runs one fullmatch per input in a fresh interpreter and prints the slowest time: a pattern that backtracks
# exponentially is killed at CHILD_TIMEOUT_S instead of stalling the suite.
CHILD = r"""
import json, re, sys, time
pattern, inputs = json.loads(sys.stdin.read())
compiled = re.compile(pattern)
worst = 0.0
for text in inputs:
    start = time.perf_counter()
    found = compiled.search(text)
    worst = max(worst, time.perf_counter() - start)
    assert found is None, text
print(json.dumps(worst))
"""


def adversarial():
    return ["A" + "-a" * 30 + "!", "A" + "-a" * 60 + "!", "A" + "-a." * 40 + "!", "A" + "--a" * 40 + "!",
            "A" + "-a" * 63 + "\n!"]


def worst_time(pattern: str, inputs: list[str]) -> float:
    done = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", CHILD], input=json.dumps([pattern, inputs]),
                          capture_output=True, text=True, timeout=CHILD_TIMEOUT_S, check=False)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout)


class LinearTimeIdPatternTests(unittest.TestCase):
    def setUp(self) -> None:
        self.defs = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))["$defs"]

    def test_both_id_patterns_refuse_the_adversarial_inputs_within_budget(self) -> None:
        for name in ("id", "command_id"):
            with self.subTest(name=name):
                pattern = self.defs[name]["pattern"]
                try:
                    worst = worst_time(pattern, adversarial())
                except subprocess.TimeoutExpired:
                    self.fail(f"$defs.{name} pattern {pattern!r} did not refuse the adversarial inputs within "
                              f"{CHILD_TIMEOUT_S} s: exponential backtracking")
                self.assertLess(worst, BUDGET_S, f"$defs.{name} took {worst:.4f} s on one adversarial input")

    def test_the_pattern_has_no_repeated_group_whose_class_holds_the_separator(self) -> None:
        for name in ("id", "command_id"):
            with self.subTest(name=name):
                self.assertEqual(self.defs[name]["pattern"], LINEAR)
                self.assertNotIn(")+", self.defs[name]["pattern"])

    def test_the_new_pattern_matches_exactly_the_strings_the_old_one_did(self) -> None:
        old, new = re.compile(OLD), re.compile(LINEAR)
        alphabet = "Aa0-._!"
        checked = 0
        for size in range(1, 8):
            for chars in itertools.product(alphabet, repeat=size):
                text = "".join(chars)
                self.assertEqual(bool(old.search(text)), bool(new.search(text)), text)
                checked += 1
        self.assertGreater(checked, 900_000)
        for text in ("A-a", "AB9-x.y_z-1", "A-a--", "A-a-", "A--a", "A-", "a-a", "A-.", "A-a\n", "A1-B2.c3-d4"):
            with self.subTest(text=text):
                self.assertEqual(bool(old.search(text)), bool(new.search(text)))

    def test_the_lengths_are_unchanged(self) -> None:
        self.assertEqual((self.defs["id"]["minLength"], self.defs["id"]["maxLength"]), (3, 128))
        self.assertEqual((self.defs["command_id"]["minLength"], self.defs["command_id"]["maxLength"]), (3, 120))


if __name__ == "__main__":
    unittest.main()
