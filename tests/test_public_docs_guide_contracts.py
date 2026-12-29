"""Contract tests for contributor guide map, X1 inventory framing, and maintainer guide scope."""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

GUIDE_DOCS = (
    "CONTRIBUTING.md",
    "docs/v3/x1/RECURSION-X1-INVENTORY.md",
    "docs/AGENT-GOVERNANCE.md",
    "docs/ci-event-contract.md",
)

REQUIREMENTS_PATHS = (
    "requirements-ci.txt",
    "requirements-runtime.txt",
    "requirements-release.in",
    "requirements-release.txt",
    "core/recursion_core/plugin_security/requirements.txt",
)

ACTIVE_TEST_LAYOUT_GLOBS = (
    "core/recursion_core/**/tests/test_*.py",
    "core/tests/test_*.py",
    "core/tests/dst/test_*.py",
    "tools/test_*.py",
    "tests/test_*.py",
    "scripts/tests/**/*.test.py",
    "scripts/tests/**/test_*.py",
    "eval/tests/tests_*.py",
    "desktop/tests/check_*.py",
    "desktop/tests/js/check_*.mjs",
    "tools/check_c_*.py",
)

WATCHED_CI_GATE_GLOBS = ("tests/**/*.test.py", "experiments/**/test_*.py")

TEST_LAYOUT_FILES = (
    "tools/ci_gate.py",
    "tools/check_eval_and_desktop_gates.py",
    "desktop/tests/run_test_ui.mjs",
    "conformance/tests.py",
    "tools/test_wire_conformance.py",
)

X1_SCRUBBED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("personal reviewer name", re.compile(r"\b(?:" + "Da" + "n|" + "Sam" + r"ir)\b")),
    ("bot attribution", re.compile(r"\b" + "Gro" + r"k\s+Bot\b", re.I)),
    ("GitHub review node id", re.compile(r"\bPRR_kw[A-Za-z0-9_-]{12,}\b")),
    ("UUIDv4 tracker comment id", re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I)),
    ("internal tracker comment hash", re.compile(r"\bcomments?\s+`?[0-9a-f]{8}`?\b", re.I)),
    ("private research vault wording", re.compile(r"\bprivate\s+research\s+vault\b", re.I)),
)

X1_PROSE_TRACKER_RE = re.compile(r"\bCS" + r"L-\d+\b")
SCOPE_BANNER_RE = re.compile(r"^# [^\n]+\n\n> \*\*Scope \(maintainer-internal\):\*\* [^\n]+(?:\n> [^\n]+)*\n\n")


def _check_ascii_lf_cap(raw: bytes, *, max_lines: int = 800) -> list[str]:
    if not raw.strip():
        raise AssertionError("empty file")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise AssertionError("UTF-8 BOM present")
    if not raw.endswith(b"\n"):
        raise AssertionError("missing trailing LF")
    if b"\r" in raw or b"\t" in raw:
        raise AssertionError("CR or TAB byte present")
    bad = [idx for idx, byte in enumerate(raw) if byte != 0x0A and not (0x20 <= byte <= 0x7E)]
    if bad:
        raise AssertionError(f"non-ASCII or control byte at offset {bad[0]}")
    lines = raw.decode("ascii").split("\n")[:-1]
    if len(lines) > max_lines:
        raise AssertionError(f"raw LOC {len(lines)} exceeds {max_lines}")
    trailing = [idx for idx, line in enumerate(lines, 1) if line.endswith(" ")]
    if trailing:
        raise AssertionError(f"trailing whitespace on lines {trailing}")
    return lines


def _read_working_lf_safe(path: Path) -> bytes:
    raw = path.read_bytes()
    return raw.replace(b"\r\n", b"\n") if os.name == "nt" else raw


def _git_head_blob(rel: str) -> bytes | None:
    if not (ROOT / ".git").exists():
        return None
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    probe = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "-e", f"HEAD:{rel}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, check=False,
    )
    if probe.returncode != 0:
        return None
    out = subprocess.run(
        ["git", "-C", str(ROOT), "show", f"HEAD:{rel}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=True,
    )
    return out.stdout


def _load_module(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def _has_maintainer_scope_banner(text: str) -> bool:
    match = SCOPE_BANNER_RE.match(text)
    return match is not None and "not a user-facing product" in " ".join(match.group(0).split())


def _x1_scrub_violations(text: str) -> list[str]:
    hits = [label for label, pat in X1_SCRUBBED_PATTERNS if pat.search(text)]
    prose_lines = [ln for ln in text.splitlines() if not ln.lstrip().startswith("|")]
    if X1_PROSE_TRACKER_RE.search("\n".join(prose_lines)):
        hits.append("prose tracker key")
    return hits


class PublicDocsGuideContractTests(unittest.TestCase):
    def test_guide_docs_and_this_test_are_strict_ascii_lf_within_cap(self) -> None:
        for rel in (*GUIDE_DOCS, "tests/test_public_docs_guide_contracts.py"):
            with self.subTest(path=rel):
                lines = _check_ascii_lf_cap(_read_working_lf_safe(ROOT / rel))
                self.assertGreater(len(lines), 0)
                committed = _git_head_blob(rel)
                if committed is not None:
                    self.assertNotIn(b"\r", committed, f"CR byte committed in HEAD:{rel}")
        for bad in (b"", b"\xef\xbb\xbfok\n", b"ok\r\n", b"ok\t\n", b"ok \n", b"ok", b"caf\xc3\xa9\n"):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                _check_ascii_lf_cap(bad)

    def test_contributing_documents_runtime_split_requirements_test_layout_and_signoff(self) -> None:
        text = (ROOT / "CONTRIBUTING.md").read_text(encoding="ascii")
        flat = " ".join(text.split())
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["requires-python"], ">=3.12")
        for token in (
            "### Python versions", "Python 3.12+", "recursiond local-serve",
            "recursiond serve", "CPython 3.14t", "-X gil=0", "docs/BETA-INSTALL.md",
            "### Requirements and lockfiles", "### Test layout and naming conventions",
            "test_core_list.py", "accept-risk", "settings tiers", "core/tests/dst/",
        ):
            self.assertIn(token, flat)
        for rel in (*REQUIREMENTS_PATHS, *TEST_LAYOUT_FILES):
            with self.subTest(path=rel):
                self.assertTrue((ROOT / rel).is_file(), f"missing {rel}")
                self.assertIn(f"`{rel}`", text)
        for pattern in ACTIVE_TEST_LAYOUT_GLOBS:
            with self.subTest(glob=pattern):
                self.assertIn(f"`{pattern}`", text)
                self.assertTrue(any(ROOT.glob(pattern)), f"glob matched no files: {pattern}")
        ci_gate = _load_module("guide_contract_ci_gate", "tools/ci_gate.py")
        for pattern in WATCHED_CI_GATE_GLOBS:
            with self.subTest(watched_glob=pattern):
                self.assertIn(f"`{pattern}`", text)
                self.assertIn(pattern, ci_gate.TEST_GLOBS)
        licence_checks = _load_module("guide_contract_licence_checks", "tools/release/licence_checks.py")
        self.assertEqual(licence_checks.contributing_problems(ROOT), [])
        self.assertIn(licence_checks.SIGN_OFF, text)

    def test_x1_inventory_scrubbed_and_markers_tables_intact(self) -> None:
        text = (ROOT / "docs/v3/x1/RECURSION-X1-INVENTORY.md").read_text(encoding="ascii")
        self.assertEqual(_x1_scrub_violations(text), [])
        self.assertIn("on every Linux CI run.", text)
        for marker in (
            "<!-- x1-disposition-table -->", "<!-- x1-oracle-register -->",
            "## 1. Decision and sources", "## 7. Floors the test pins",
            "## 9. Decisions recorded 2026-10-26",
        ):
            self.assertIn(marker, text)
        inv = _load_module("guide_contract_x1_inventory", "scripts/tests/v3/x1/inventory.test.py")
        self.assertEqual(len(inv.parse_rows(text)), 12)
        self.assertEqual(len(inv.parse_oracles(text)), 7)
        for expected_label, sample in (
            ("personal reviewer name", "Proposed for " + "Da" + "n and " + "Sam" + "ir."),
            ("bot attribution", "Prepared by " + "Gro" + "k Bot Liaison."),
            ("GitHub review node id", "review PRR_kwEXAMPLE0123456789"),
            ("UUIDv4 tracker comment id", "comment 00000000-0000-4000-8000-000000000000"),
            ("internal tracker comment hash", "see comment 0123abcd"),
            ("private research vault wording", "No write route to the private research vault."),
            ("prose tracker key", "Dropped in CS" + "L-999 without successor.\n"),
        ):
            with self.subTest(expected=expected_label):
                self.assertIn(expected_label, _x1_scrub_violations(sample))
        self.assertEqual(_x1_scrub_violations("| P6 | table row | (CS" + "L-336) |\n"), [])

    def test_maintainer_guides_carry_internal_scope_banner_right_after_title(self) -> None:
        for rel in ("docs/AGENT-GOVERNANCE.md", "docs/ci-event-contract.md"):
            with self.subTest(path=rel):
                text = (ROOT / rel).read_text(encoding="ascii")
                self.assertTrue(_has_maintainer_scope_banner(text), f"missing banner in {rel}")
        gov = (ROOT / "docs/AGENT-GOVERNANCE.md").read_text(encoding="ascii")
        self.assertLessEqual(len(gov.splitlines()), 450)
        self.assertLessEqual(gov.count("csl-" + "research"), 1)
        self.assertNotIn("Research & research vault.", gov)
        self.assertFalse(_has_maintainer_scope_banner("# Title\n\nBody without scope note.\n"))
        self.assertFalse(_has_maintainer_scope_banner("# Title\n\n> **Scope (maintainer-internal):** missing disclaimer.\n\nBody.\n"))
        self.assertTrue(_has_maintainer_scope_banner(
            "# Title\n\n> **Scope (maintainer-internal):** Maintainer guide;\n"
            "> it is not a user-facing product document.\n\nBody.\n"
        ))


if __name__ == "__main__":
    unittest.main(verbosity=2)
