#!/usr/bin/env python3
"""Permanent size, encoding, and freshness budget guard for agent instruction docs."""
from __future__ import annotations

import os
import unittest
from pathlib import Path

ROOT = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
AGENTS_PATH = ROOT / "AGENTS.md"
CLAUDE_PATH = ROOT / "CLAUDE.md"
GOVERNANCE_PATH = ROOT / "docs" / "AGENT-GOVERNANCE.md"
GITATTRIBUTES_PATH = ROOT / ".gitattributes"

AGENTS_MAX_BYTES = 6144
CLAUDE_MAX_BYTES = 1024
STALE_EXPERIMENTS_REF = "experiments/v3/"
RETIRED_BOT_NAME = "Devin"


def _read_strict_ascii_lf(case: unittest.TestCase, path: Path) -> tuple[bytes, str]:
    case.assertTrue(path.is_file(), f"missing required doc: {path.name}")
    raw = path.read_bytes()
    case.assertGreater(len(raw), 0, f"empty doc: {path.name}")
    case.assertNotIn(b"\r", raw, f"{path.name} must be LF-only (found CR)")
    case.assertNotIn(b"\t", raw, f"{path.name} must not contain TAB bytes")
    non_ascii = [idx for idx, byte in enumerate(raw) if byte >= 128]
    case.assertEqual(non_ascii, [], f"{path.name} must be pure 7-bit ASCII")
    return raw, raw.decode("ascii")


class AgentDocsBudgetTests(unittest.TestCase):
    def test_agents_md_budget_and_contract(self) -> None:
        raw, text = _read_strict_ascii_lf(self, AGENTS_PATH)
        self.assertLessEqual(
            len(raw),
            AGENTS_MAX_BYTES,
            f"AGENTS.md is {len(raw)} bytes (limit {AGENTS_MAX_BYTES})",
        )
        self.assertIn("## Code Review Rules", text)
        self.assertIn("CODEX-GATE: READY", text)
        self.assertIn("CODEX-GATE: MEDIATE", text)
        self.assertIn("docs/AGENT-GOVERNANCE.md", text)
        self.assertNotIn(STALE_EXPERIMENTS_REF, text)
        self.assertNotIn(RETIRED_BOT_NAME, text)

    def test_claude_md_pointer_budget(self) -> None:
        raw, text = _read_strict_ascii_lf(self, CLAUDE_PATH)
        self.assertLessEqual(
            len(raw),
            CLAUDE_MAX_BYTES,
            f"CLAUDE.md is {len(raw)} bytes (limit {CLAUDE_MAX_BYTES})",
        )
        self.assertIn("AGENTS.md", text)
        self.assertIn("docs/AGENT-GOVERNANCE.md", text)
        self.assertNotIn(STALE_EXPERIMENTS_REF, text)
        self.assertNotIn(RETIRED_BOT_NAME, text)

    def test_governance_doc_hygiene(self) -> None:
        _raw, text = _read_strict_ascii_lf(self, GOVERNANCE_PATH)
        self.assertIn("## Bounded issue execution and shared evidence", text)
        self.assertIn("## Review loop", text)
        self.assertIn("## Code Review Rules", text)
        self.assertNotIn(STALE_EXPERIMENTS_REF, text)
        self.assertNotIn(RETIRED_BOT_NAME, text)

    def test_gitattributes_pins_agent_docs_lf(self) -> None:
        lines = set(GITATTRIBUTES_PATH.read_text(encoding="utf-8").splitlines())
        for rel in ("AGENTS.md", "CLAUDE.md", "docs/AGENT-GOVERNANCE.md"):
            with self.subTest(path=rel):
                self.assertIn(f"{rel} text eol=lf", lines)

    def test_governance_handbook_is_fixer_protected_and_codeowned(self) -> None:
        import importlib.util

        pub_path = ROOT / "scripts" / "ci" / "claude_fixer_publish.py"
        spec = importlib.util.spec_from_file_location("claude_fixer_publish", pub_path)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        pub = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pub)

        self.assertTrue(pub.is_protected("docs/AGENT-GOVERNANCE.md"))
        self.assertTrue(pub.is_protected("DOCS/agent-governance.md"))
        codeowners = (ROOT / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
        self.assertIn("docs/AGENT-GOVERNANCE.md ", codeowners)


if __name__ == "__main__":
    unittest.main(verbosity=2)
