"""RT5-D F-12a: every anchored pattern of ``wall.v1.json`` also refuses a carriage return and a line feed.

Under Python's ``re.search`` a ``$`` also matches before a final line feed, so ``^sha256:[0-9a-f]{64}$`` takes a
digest with ``\\n`` appended. ``common.v1.json`` asks every anchored pattern to carry ``"not": {"pattern":
"[\\\\r\\\\n]"}``; the wall's five did not. The step is written down in ``CHANGES.md`` under the file's new number.
"""

from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
V1 = ROOT / "schemas" / "plugin" / "v1"
WALL = V1 / "wall.v1.json"
GOOD = V1 / "fixtures" / "good" / "wall.v1" / "h01-a-proven-wall.json"
LINE_ENDS = "[\\r\\n]"
DIGEST = "sha256:" + "ab" * 32


def _anchored(node, path="$"):
    """(path, node) for every schema node whose ``pattern`` starts with ``^`` and ends with ``$``."""
    if isinstance(node, dict):
        pattern = node.get("pattern")
        if isinstance(pattern, str) and pattern.startswith("^") and pattern.endswith("$"):
            yield path, node
        for key, value in node.items():
            yield from _anchored(value, f"{path}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _anchored(value, f"{path}/{index}")


def _committed_wall() -> bytes | None:
    """The committed blob of ``wall.v1.json`` byte for byte, or None outside a git checkout.

    A Windows checkout with ``core.autocrlf=true`` writes the working file with CRLF line ends while the blob
    git stores stays LF, so the blob is what proves the file LF on every system."""
    if not (ROOT / ".git").exists():
        return None
    try:
        done = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-p", "HEAD:schemas/plugin/v1/wall.v1.json"],
                              capture_output=True, timeout=30, check=False)
    except OSError:
        return None
    return done.stdout if done.returncode == 0 else None


def _schema() -> dict:
    return json.loads(WALL.read_text(encoding="utf-8"))


def _wall_entries() -> list:
    """Each ``wall.v1.json`` entry of CHANGES.md, newest first: (its draft number, its heading, its words)."""
    text = (V1 / "CHANGES.md").read_text(encoding="utf-8")
    entries = []
    for part in text.split("\n## ")[1:]:
        heading, _, body = part.partition("\n")
        if heading.startswith("`wall.v1.json` "):
            found = re.search(r"`1\.0-draft\.(\d+)`", heading)
            entries.append((int(found.group(1)) if found else None, "## " + heading, " ".join(body.split())))
    return entries


class WallPatternsRefuseLineEnds(unittest.TestCase):
    def test_every_anchored_wall_pattern_carries_a_line_end_refusal(self):
        nodes = list(_anchored(_schema()))
        self.assertEqual(5, len(nodes), [path for path, _ in nodes])
        lacking = [path for path, node in nodes if json.dumps(LINE_ENDS) not in json.dumps(node.get("not"))]
        self.assertEqual([], lacking)
        for path, node in nodes:
            with self.subTest(path=path):
                self.assertEqual({"pattern": LINE_ENDS}, node["not"])

    def test_a_digest_with_a_line_feed_is_refused(self):
        digests = [node for path, node in _anchored(_schema()) if path.endswith("/digest")]
        self.assertEqual(2, len(digests))
        for node in digests:
            with self.subTest(pattern=node["pattern"]):
                value = DIGEST + "\n"
                self.assertIsNotNone(re.search(node["pattern"], value), "'$' matches before a final line feed")
                self.assertIn("not", node, "nothing else refuses the line feed")
                self.assertIsNotNone(re.search(node["not"]["pattern"], value), "the 'not' refuses it")
                self.assertIsNone(re.search(node["not"]["pattern"], DIGEST), "a clean digest is not refused")

    def test_the_wall_file_stays_lf_only_ascii_with_one_property_per_line(self):
        data = WALL.read_bytes()
        blob = _committed_wall()
        if blob is not None:
            self.assertNotIn(b"\r", blob, "the committed blob keeps LF line ends")
        if os.name != "nt":
            self.assertNotIn(b"\r", data)
        else:  # a Windows checkout may write CRLF line ends; a lone carriage return is still refused
            data = data.replace(b"\r\n", b"\n")
            self.assertNotIn(b"\r", data)
        for raw in (data,) if blob is None else (data, blob):
            self.assertTrue(raw.isascii())
            for line in raw.decode("ascii").split("\n"):
                if '"not": {"pattern"' in line:
                    self.assertRegex(line, r'^\s*"not": \{"pattern": "\[\\\\r\\\\n\]"\},?$')

    def test_the_newest_wall_changes_entry_is_the_files_number(self):
        version = _schema()["x-version"]
        entries = _wall_entries()
        self.assertGreaterEqual(len(entries), 2)
        (number, heading, words), (before, _, _) = entries[0], entries[1]
        self.assertTrue(heading.startswith(f"## `wall.v1.json` is `{version}` ("), heading)
        self.assertRegex(heading, r"\(\d{4}-\d{2}-\d{2}\)$")
        self.assertEqual(f"1.0-draft.{number}", version)
        self.assertGreater(number, before)
        self.assertIn("What it breaks:", words)
        for other in ("open change", "no change holds", "first number"):
            self.assertNotIn(other, words)


class WallValidatesWithJsonschema(unittest.TestCase):
    def setUp(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema is not installed here")
        self.validator = jsonschema.Draft202012Validator(_schema())

    def test_the_proven_wall_is_taken_and_a_line_feed_after_its_digest_is_refused(self):
        good = json.loads(GOOD.read_text(encoding="utf-8"))
        self.assertEqual([], [error.message for error in self.validator.iter_errors(good)])
        bad = copy.deepcopy(good)
        bad["allow_list"]["digest"] += "\n"
        errors = list(self.validator.iter_errors(bad))
        self.assertTrue(errors, "a digest with a line feed was taken")
        self.assertIn("not", {error.validator for error in errors})

    def test_a_line_feed_after_the_arch_is_refused(self):
        bad = json.loads(GOOD.read_text(encoding="utf-8"))
        bad["arch"] += "\n"
        self.assertIn("not", {error.validator for error in self.validator.iter_errors(bad)})


if __name__ == "__main__":
    unittest.main()
