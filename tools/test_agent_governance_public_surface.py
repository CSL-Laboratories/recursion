#!/usr/bin/env python3
"""Contract checks ensuring docs/AGENT-GOVERNANCE.md stays free of internal operational refs."""

from __future__ import annotations

import io
import os
import re
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GOVERNANCE_PATH = ROOT / "docs" / "AGENT-GOVERNANCE.md"
MAX_RAW_LOC = 800

_GITHUB_ORIGIN = "https://github.com"
_COMPANION_REPO = "CSL-Laboratories/csl-research"
_MONEY = (
    r"(?:\$|(?:\b(?:USD|EUR|GBP)\s*))\d[\d,]*(?:\.\d+)?"
    r"|\b\d[\d,]*(?:\.\d+)?\s*(?:USD|EUR|GBP)\b"
)
_GENERIC_LABELS = (
    r"Public|Contact|Support|Security|Email|Maintainer|Admin|Owner|Team|Bot"
    r"|User|Author|Reviewer|Example|Handle"
)
_ROLE_NOUNS = (
    r"Developer|Founder|Owner|Maintainer|Author|Reviewer|User|Operator|Team"
    r"|Human|Submitter|Approver"
)

DISALLOWED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private Linear document or comment URL",
        re.compile(r"https?://linear\.app/[^\s)]+(?:/document/|#comment-[0-9a-f]+)", re.I),
    ),
    (
        "hardcoded Linear handle directory or assignment",
        re.compile(
            r"current\s+linear\s+handles"
            rf"|(?<![A-Za-z0-9_-])(?!{_GENERIC_LABELS}\b)[A-Za-z]{{2,}}\s*(?:=|:)\s*@[a-z0-9_.-]+",
            re.I,
        ),
    ),
    (
        "hardcoded monthly or per-person spending ceiling",
        re.compile(
            rf"(?:{_MONEY})\s*(?:/\s*(?:person|month|mo)\b|per\s+(?:person|month|mo)\b)"
            rf"|\b(?:monthly|per[- ]person)\s+(?:spend(?:ing)?\s+)?(?:cap|ceiling|limit|budget)\b"
            rf"[^.\n]{{0,24}}(?:{_MONEY})",
            re.I,
        ),
    ),
    (
        "private Discord bot operations or token identifier",
        re.compile(
            r"\b[a-z0-9]+-bot-operations\b"
            r"|\b[A-Z0-9]+_DISCORD_[A-Z0-9_]*TOKEN\b"
            r"|\b(?:commands?|bot|discord|slash)\b[^.\n]{0,40}"
            r"(?:`/[a-z]+(?:\s+[a-z|]+)?`,\s*){2,}(?:and\s+)?`/[a-z]+(?:\s+[a-z|]+)?`",
            re.I,
        ),
    ),
    (
        "private Linear workspace display label",
        re.compile(r"\bworkspace\s*[:=]?\s*[*_`\"']{0,2}[a-z]+\s+laboratories[*_`\"']{0,2}\b", re.I),
    ),
    (
        "internal Linear comment hash citation",
        re.compile(
            r"\b(?:CSL-\d+\s+)?comments?\s+`?[0-9a-f]{8}`?(?:\s*(?:,|and)\s*`?[0-9a-f]{8}`?)*\b",
            re.I,
        ),
    ),
    (
        "private companion repository URL",
        re.compile(
            r"https?://github\.com/"
            + re.escape(_COMPANION_REPO)
            + r"(?:\.git\b|[/?#][^\s)`*]*)?(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])",
            re.I,
        ),
    ),
    (
        "archived legacy decision log or register path",
        re.compile(r"\b(?:state/DECISIONS\.md|docs/v3/DECISION-REGISTER\.md)\b"),
    ),
    (
        "personal directory, team headcount, or internal companion decision ID",
        re.compile(
            r"(?i:\b(?:two|three|four)\s+people\s+work\s+at\s+once\b)"
            r"|\bCSLR-D-\d+\b"
            r"|(?i:\bfounders\s+are\s+)[A-Z][a-z]+\s*\([`@]?[A-Za-z0-9_-]+"
            rf"|\b(?!{_ROLE_NOUNS}\b)[A-Z][a-z]+"
            r"(?:'s\s+(?:decision|decisions|spending\s+authority)|-authored\s+spec\s+PRs)\b"
        ),
    ),
)

REQUIRED_EXACT_LINES: tuple[str, ...] = (
    "# Agent Governance -- Recursion",
    "## Bounded issue execution and shared evidence",
    "## Proceed or escalate",
    "## Hard rules",
    "## When Claude can't fix a review thread",
    "## Review loop",
    "## Code Review Rules",
    "CODEX-GATE: READY",
    "CODEX-GATE: MEDIATE",
)

REQUIRED_REFERENCES: tuple[str, ...] = (
    "CONTROL_PLANE.md",
    "ANCHOR.md",
    ".github/CODEOWNERS",
    "R2a",
)


def _check_printable_ascii_lf(raw: bytes) -> list[str]:
    if not raw.strip():
        raise AssertionError("document must not be empty")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise AssertionError("UTF-8 BOM is disallowed")
    if not raw.endswith(b"\n"):
        raise AssertionError("document must end with a single LF newline")
    bad = [idx for idx, byte in enumerate(raw) if byte != 0x0A and not (0x20 <= byte <= 0x7E)]
    if bad:
        raise AssertionError(f"non-printable or non-ASCII byte at offset {bad[0]}")
    lines = raw.decode("ascii").split("\n")[:-1]
    if len(lines) > MAX_RAW_LOC:
        raise AssertionError(f"raw LOC {len(lines)} exceeds limit {MAX_RAW_LOC}")
    trailing = [idx for idx, line in enumerate(lines, 1) if line.endswith(" ")]
    if trailing:
        raise AssertionError(f"trailing whitespace on lines: {trailing}")
    return lines


def _find_disallowed(text: str) -> list[tuple[str, int]]:
    hits: list[tuple[str, int]] = []
    for label, pattern in DISALLOWED_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            hits.append((label, text.count("\n", 0, match.start()) + 1))
    return hits


class AgentGovernancePublicSurfaceTests(unittest.TestCase):
    def test_strict_printable_ascii_lf_and_loc_cap(self) -> None:
        raw = GOVERNANCE_PATH.read_bytes()
        lines = _check_printable_ascii_lf(raw)
        self.assertGreater(len(lines), 0)

    def test_no_internal_operational_references(self) -> None:
        text = GOVERNANCE_PATH.read_text(encoding="ascii")
        for label, line_no in _find_disallowed(text):
            self.fail(f"disallowed {label} detected at line {line_no}")

    def test_core_governance_contracts_remain_intact(self) -> None:
        lines = _check_printable_ascii_lf(GOVERNANCE_PATH.read_bytes())
        exact_lines = set(lines)
        for heading in REQUIRED_EXACT_LINES:
            with self.subTest(exact_line=heading):
                self.assertTrue(heading in exact_lines, f"missing required line: {heading}")
        text = "\n".join(lines)
        for ref in REQUIRED_REFERENCES:
            with self.subTest(reference=ref):
                self.assertTrue(ref in text, f"missing required reference: {ref}")

    def test_hygiene_and_disclosure_rules_are_non_vacuous(self) -> None:
        for bad_raw in (b"ok\x0b\n", b"ok\x0c\n", b"ok\t\n", b"ok\r\n", b"ok \n", b"ok"):
            with self.subTest(bad_raw=bad_raw):
                with self.assertRaises(AssertionError):
                    _check_printable_ascii_lf(bad_raw)

        companion_url = f"{_GITHUB_ORIGIN}/{_COMPANION_REPO}"
        synthetic_bad = (
            ("private Linear document or comment URL", "See https://linear.app/acme/document/guide-1234\n"),
            ("private Linear document or comment URL", "See https://linear.app/acme/issue/ACME-1#comment-1234abcd\n"),
            ("hardcoded Linear handle directory or assignment", "Current Linear handles:\n"),
            ("hardcoded Linear handle directory or assignment", "Alice = @alice_handle\n"),
            ("hardcoded Linear handle directory or assignment", "Alice = @Alice_handle\n"),
            ("hardcoded Linear handle directory or assignment", "alice = @alice_handle\n"),
            ("hardcoded Linear handle directory or assignment", "Jo = @jo_handle\n"),
            ("hardcoded Linear handle directory or assignment", "Alice: @alice_handle\n"),
            ("hardcoded monthly or per-person spending ceiling", "Cap is $25.50/month.\n"),
            ("hardcoded monthly or per-person spending ceiling", "Cap is 40 EUR per person.\n"),
            ("hardcoded monthly or per-person spending ceiling", "Cap is 40 EUR per mo.\n"),
            ("hardcoded monthly or per-person spending ceiling", "Cap is USD 1,000/month.\n"),
            ("hardcoded monthly or per-person spending ceiling", "Monthly cap: $25.50.\n"),
            ("private Discord bot operations or token identifier", "Use acme-bot-operations.\n"),
            ("private Discord bot operations or token identifier", "Set ACME_DISCORD_BOT_TOKEN.\n"),
            ("private Discord bot operations or token identifier", "Commands `/one`, `/two`, `/three`, and `/four`.\n"),
            ("private Linear workspace display label", "In workspace `Acme laboratories`.\n"),
            ("private Linear workspace display label", "Workspace: **Acme Laboratories**\n"),
            ("internal Linear comment hash citation", "See comments 0123abcd and 89abcdef.\n"),
            ("internal Linear comment hash citation", "CSL-123 comments `0123abcd` and `89abcdef`.\n"),
            ("private companion repository URL", f"{companion_url}\n"),
            ("private companion repository URL", f"See `{companion_url}`.\n"),
            ("private companion repository URL", f"See **{companion_url}**.\n"),
            ("private companion repository URL", f"See {companion_url}.\n"),
            ("private companion repository URL", f"{companion_url}/commit/deadbeef\n"),
            ("archived legacy decision log or register path", "Read state/DECISIONS.md.\n"),
            ("archived legacy decision log or register path", "Read docs/v3/DECISION-REGISTER.md.\n"),
            ("personal directory, team headcount, or internal companion decision ID", "CSLR-D-099.\n"),
            ("personal directory, team headcount, or internal companion decision ID", "Three people work at once.\n"),
            ("personal directory, team headcount, or internal companion decision ID", "Founders are Alice (@alice), Bob (@bob).\n"),
            ("personal directory, team headcount, or internal companion decision ID", "Alice's decision applies.\n"),
            ("personal directory, team headcount, or internal companion decision ID", "Jo's decision applies.\n"),
            ("personal directory, team headcount, or internal companion decision ID", "Alice-authored spec PRs follow this path.\n"),
        )
        for expected_rule, sample in synthetic_bad:
            with self.subTest(rule=expected_rule, sample_len=len(sample)):
                hits = _find_disallowed(sample)
                self.assertTrue(any(label == expected_rule and line == 1 for label, line in hits))

        synthetic_ok = (
            f"Public note: {_COMPANION_REPO} holds archived records under CSL-536.\n"
            f"Public mirror: {companion_url}-public is distinct.\n"
            "API rate: $0.05/request; review with gh pr edit <n> --add-reviewer alice-dev.\n"
            "Use `/usr`, `/etc`, `/opt`, `/tmp`.\n"
            "Ask for the Developer's decision.\n"
            "Public contact = @example.\n"
            "Commit reference: git commit 0123abcd on branch csl-1-demo.\n"
        )
        self.assertEqual(_find_disallowed(synthetic_ok), [])

    def test_combined_mutation_failure_output_never_echoes_canary(self) -> None:
        base_text = GOVERNANCE_PATH.read_text(encoding="ascii")
        canary = "CANARY_DISCORD_BOT_TOKEN"
        mutations = (
            ("altered_ready_and_canary", base_text.replace("CODEX-GATE: READY", "CODEX-GATE: READY extra") + f"{canary}\n"),
            ("missing_r2a_and_canary", base_text.replace("R2a", "R9z") + f"{canary}\n"),
        )
        for label, mutated in mutations:
            with self.subTest(mutation=label):
                fake_path = mock.MagicMock(spec=Path)
                fake_path.read_bytes.return_value = mutated.encode("ascii")
                fake_path.read_text.return_value = mutated
                buf = io.StringIO()
                suite = unittest.TestSuite([
                    AgentGovernancePublicSurfaceTests("test_no_internal_operational_references"),
                    AgentGovernancePublicSurfaceTests("test_core_governance_contracts_remain_intact"),
                ])
                with mock.patch(f"{__name__}.GOVERNANCE_PATH", fake_path):
                    result = unittest.TextTestRunner(stream=buf, verbosity=2).run(suite)
                output = buf.getvalue()
                self.assertEqual(len(result.failures), 2)
                self.assertNotIn(canary, output)
                self.assertLess(len(output), 4096)


if __name__ == "__main__":
    unittest.main(verbosity=2)
