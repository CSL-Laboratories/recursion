"""RT4-C tests for .gitattributes desktop/ui LF rules and tracked-path coverage."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]  # core/recursion_core/setup/tests/ is four folders below the root


def _pattern_regex(pattern: str) -> re.Pattern[str]:
    if "/" not in pattern:
        return re.compile(r"(?:^|/)" + fnmatch.translate(pattern).lstrip(r"(?s:"))
    # Expand gitattributes ** globs cleanly over POSIX-separated tracked paths.
    parts = pattern.split("**")
    body = ".*".join(re.escape(p).replace(r"\*", "[^/]*").replace(r"\?", "[^/]") for p in parts)
    return re.compile("^" + body + "$")


@unittest.skipUnless(shutil.which("git"), "git not on PATH")
class GitattributesTests(unittest.TestCase):
    def _git(self, *args: str) -> str:
        proc = subprocess.run(
            ["git", "-C", str(ROOT), *args],
            check=True, capture_output=True, text=True,
        )
        return proc.stdout

    def test_desktop_ui_files_check_out_lf(self) -> None:
        files = [f for f in self._git("ls-files", "desktop/ui").splitlines() if f.strip()]
        self.assertTrue(files, "expected tracked desktop/ui files")
        out = self._git("check-attr", "eol", "--", *files)
        for line in out.splitlines():
            self.assertTrue(line.endswith(": eol: lf"), line)

    def test_every_rule_names_a_tracked_path(self) -> None:
        tracked = [f for f in self._git("ls-files").splitlines() if f.strip()]
        attr_path = ROOT / ".gitattributes"
        unmatched: list[str] = []
        for raw in attr_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            pattern = line.split()[0]
            if "/" not in pattern:
                matched = any(fnmatch.fnmatch(p, pattern) or fnmatch.fnmatch(os.path.basename(p), pattern)
                              for p in tracked)
            else:
                rx = _pattern_regex(pattern)
                matched = any(rx.match(p) for p in tracked)
            if not matched:
                unmatched.append(pattern)
        self.assertEqual(unmatched, [], f"rules matching no tracked path: {unmatched}")


if __name__ == "__main__":
    unittest.main()
