"""RT8-B: the reference rules hand a reader the whole published set, hold an opening to an int revision, and
check and write a text without a walk of each character."""

from __future__ import annotations

import importlib.util
import itertools
import threading
import unittest
from pathlib import Path

RULES = Path(__file__).resolve().parents[4] / "conformance" / "rules.py"
SCHEMA = '{"$schema": "https://json-schema.org/draft/2020-12/schema"}'
INSTANT = "2026-11-13T12:34:56.789Z"
_COPIES = itertools.count()


def _fresh():
    """A new copy of the reference rules, with nothing read yet."""
    spec = importlib.util.spec_from_file_location(f"rt8b_rules_{next(_COPIES)}", RULES)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _NoWalk(str):
    def __iter__(self):
        raise AssertionError("the text was walked character by character")


class _File:
    def __init__(self, name: str, before=None) -> None:
        self.name, self._before = name, before

    def __lt__(self, other: _File) -> bool:  # published() reads the files in sorted order
        return self.name < other.name

    def read_text(self, encoding: str | None = None) -> str:
        if self._before is not None:
            self._before()
        return SCHEMA


class _Folder:
    def __init__(self, *files: _File) -> None:
        self._files = files

    def glob(self, pattern: str) -> list:
        return list(self._files)


def _two_readers(first, second, gate: threading.Event) -> None:
    """``first`` runs until it waits at ``gate``; then ``second`` runs; ``gate`` opens when ``second`` returns."""
    def run_second() -> None:
        try:
            second()
        finally:
            gate.set()

    one = threading.Thread(target=first)
    one.start()
    two = threading.Thread(target=run_second)
    two.start()
    one.join(10)
    two.join(10)


@unittest.skipUnless(RULES.is_file(), "the reference rules stand beside the schemas, not in the package")
class PublishedSetTests(unittest.TestCase):
    def test_a_second_reader_never_gets_a_part_of_the_published_set(self) -> None:
        rules = _fresh()
        inside, gate, seen = threading.Event(), threading.Event(), []

        def at_the_second_file() -> None:
            inside.set()
            gate.wait(1.0)

        rules.PUBLISHED = _Folder(_File("a.v1.json"), _File("b.v1.json", at_the_second_file))
        _two_readers(rules.published, lambda: (inside.wait(5), seen.append(sorted(rules.published()))), gate)
        self.assertEqual([["a.v1.json", "b.v1.json"]], seen)

    def test_the_locations_of_the_published_set_are_found_once(self) -> None:
        rules = _fresh()
        rules._READ["a.v1.json"] = {"$schema": "https://json-schema.org/draft/2020-12/schema"}
        inside, gate, calls = threading.Event(), threading.Event(), []

        def locations(schemas: dict) -> dict:
            calls.append(len(calls))
            if len(calls) == 1:
                inside.set()
                gate.wait(1.0)
            return {"a.v1.json": set()}

        rules._locations = locations
        _two_readers(lambda: rules._supported(rules._READ),
                     lambda: (inside.wait(5), rules._supported(rules._READ)), gate)
        self.assertEqual([0], calls)


@unittest.skipUnless(RULES.is_file(), "the reference rules stand beside the schemas, not in the package")
class OpeningRevisionTests(unittest.TestCase):
    OWNER = {"kind": "owner", "id": "u"}

    def test_an_opening_whose_revision_is_not_an_int_is_a_problem(self) -> None:
        rules = _fresh()
        for opened_by, revision in (([{"principal": self.OWNER, "surface": "tui", "revision": True}], 1),
                                    (["not an object"], 1),
                                    ([{"principal": self.OWNER, "surface": "tui", "revision": 1}], "1"),
                                    ([{"principal": self.OWNER, "surface": "tui", "revision": 1}], True)):
            with self.subTest(opened_by=opened_by, revision=revision):
                record = {"source": "engine_tool", "revision": revision, "opened_by": opened_by}
                self.assertIn("opened_by", rules.approval_problems(record))

    def test_an_int_revision_is_judged_as_before(self) -> None:
        rules = _fresh()
        for revision, problem in ((1, False), (2, True), (1.0, True)):
            with self.subTest(revision=revision):
                record = {"source": "engine_tool", "revision": 1,
                          "opened_by": [{"principal": self.OWNER, "surface": "tui", "revision": revision}]}
                self.assertIs(problem, "opened_by" in rules.approval_problems(record))


@unittest.skipUnless(RULES.is_file(), "the reference rules stand beside the schemas, not in the package")
class NoWalkTests(unittest.TestCase):
    def test_a_text_is_checked_without_a_walk(self) -> None:
        rules = _fresh()
        rules.check_value(_NoWalk("plain words " * 1000))
        for bad in ("\ud800", "a\udfffb", "\ud83d\ude00"):
            with self.subTest(bad=bad):
                with self.assertRaises(rules.Refused) as caught:
                    rules.check_value(bad)
                self.assertEqual("lone_surrogate", caught.exception.code)
        for good in ("", "\ud7ff", "\ue000", "\U0001F600", "\u00e9"):
            rules.check_value(good)

    def test_a_text_is_written_without_a_walk(self) -> None:
        rules = _fresh()
        text = _NoWalk("plain words " * 1000)
        self.assertEqual('"' + "plain words " * 1000 + '"', rules.text_of(text))
        self.assertEqual('"' + "plain words " * 1000 + '"', rules.text_of(text, display=True))

    def test_an_instant_is_read_without_a_walk(self) -> None:
        rules = _fresh()
        self.assertEqual(rules.milliseconds(INSTANT), rules.milliseconds(_NoWalk(INSTANT)))
        for bad in (INSTANT + "\n", "\u0662" + INSTANT[1:], INSTANT.replace("T", "t"), None, 20261113):
            with self.subTest(bad=bad), self.assertRaises(rules.Refused):
                rules.milliseconds(bad)

    def test_each_character_is_written_as_a_walk_of_each_character_writes_it(self) -> None:
        rules = _fresh()
        backslash = chr(92)
        short = {0x08: "b", 0x09: "t", 0x0A: "n", 0x0C: "f", 0x0D: "r", 0x22: '"', 0x5C: backslash}

        def walked(text: str, display: bool) -> str:
            out = ['"']
            for ch in text:
                point = ord(ch)
                if point in short:
                    out.append(backslash + short[point])
                elif point < 0x20:
                    out.append(backslash + "u%04x" % point)
                elif display and any(first <= point <= last for first, last in rules.NOT_SHOWN_RAW):
                    out.append(rules._escape(point))
                else:
                    out.append(ch)
            return "".join(out) + '"'

        points = set(range(0x00, 0x100)) | {0xD800, 0xDFFF, 0x10FFFF}
        for first, last in rules.NOT_SHOWN_RAW:
            points |= {first - 1, first, last, last + 1}
        points = {point for point in points if 0 <= point <= 0x10FFFF}
        text = "".join(chr(point) for point in sorted(points))
        for display in (False, True):
            with self.subTest(display=display):
                self.assertEqual(walked(text, display), rules.text_of(text, display=display))
                for point in sorted(points):
                    self.assertEqual(walked(chr(point), display), rules.text_of(chr(point), display=display))


if __name__ == "__main__":
    unittest.main()
