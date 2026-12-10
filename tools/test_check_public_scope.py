#!/usr/bin/env python3
"""P2-F2 and P2-F3: the public-scope gate finds every entry of FORBIDDEN in the spellings code uses (snake_case,
CamelCase, joined, and a word beside '_'), in a file's path, and in a file that is not UTF-8. Every word is built
from the gate's own FORBIDDEN, never spelled here. Red on master 186361bb; green after PR-RT4.
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("check_public_scope_spellings", ROOT / "tools" / "check_public_scope.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


def words(entry: str) -> list[str]:
    return entry.replace("[- ]", "-").removeprefix(r"\b").removesuffix(r"\b").split("-")


def flagged(text: str) -> bool:
    found: list[str] = []
    gate.scan_text("x.py", text, found)
    return bool(found)


def run_tree(root: Path) -> tuple[int, str]:
    saved = gate.ROOT, gate.SELF
    gate.ROOT, gate.SELF = root, root / "tools" / "check_public_scope.py"
    try:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = gate.main([])
        return code, out.getvalue()
    finally:
        gate.ROOT, gate.SELF = saved


class SpellingTests(unittest.TestCase):
    def test_every_entry_is_found_as_code_spells_it(self):
        for index, entry in enumerate(gate.FORBIDDEN):
            parts = words(entry)
            forms = (["_".join(parts), "".join(p.capitalize() for p in parts), "".join(parts)] if len(parts) > 1
                     else [parts[0] + "_core", "x_" + parts[0]])
            for number, form in enumerate(forms):
                with self.subTest(entry=index, form=number):
                    self.assertTrue(flagged("import " + form))

    def test_a_word_inside_a_longer_word_is_not_found(self):
        for index, entry in enumerate(gate.FORBIDDEN):
            if entry.startswith(r"\b"):
                with self.subTest(entry=index):
                    self.assertFalse(flagged("x" + "".join(words(entry)) + "y"))


class TreeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.word = "-".join(words(gate.FORBIDDEN[0]))

    def test_a_clean_tree_keeps_its_words(self):
        (self.root / "README.md").write_text("made-up readme\n", encoding="utf-8")
        self.assertEqual(run_tree(self.root), (0, "PASS: no other-project identifiers found in repository text files\n"))

    def test_a_file_that_is_not_utf8_is_read(self):
        for name, data in (("notes_utf16.txt", ("note " + self.word + "\n").encode("utf-16")),
                           ("notes_cp1252.md", ("caf\xe9 " + self.word + "\n").encode("cp1252"))):
            with self.subTest(name=name):
                for old in self.root.iterdir():
                    old.unlink()
                (self.root / name).write_bytes(data)
                code, said = run_tree(self.root)
                self.assertEqual(code, 1, said)
                self.assertIn(name + ":1:", said)

    def test_a_path_that_holds_an_entry_fails(self):
        folder = self.root / ("pkg_" + "_".join(words(gate.FORBIDDEN[0])))
        folder.mkdir()
        (folder / "a.py").write_text("x = 1\n", encoding="utf-8")
        code, said = run_tree(self.root)
        self.assertEqual(code, 1, said)
        self.assertIn("in the path", said)


if __name__ == "__main__":
    unittest.main()
