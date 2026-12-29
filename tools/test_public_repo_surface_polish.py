"""Contract tests for top-level public repository documentation surfaces."""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLIC_DOCS = ("CHANGELOG.md", "CODE_OF_CONDUCT.md", "docs/README.md")
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\s]+)\)")
INTERNAL_JARGON_RE = re.compile(
    r"\b(?:W3\.\d+[a-z]?|M1[0-9]{2}|CSL-\d+|Wave|Entry\s+\d|lane|csl-" + r"research|sent" + r"ry)\b",
    re.I,
)
DISALLOWED_HUB_TARGETS = frozenset({
    "docs/AGENT-GOVERNANCE.md", "docs/ci-event-contract.md", "docs/v3/x1/RECURSION-X1-INVENTORY.md",
})
HUB_SECTIONS = (
    "## Getting Started & Installation", "## Architecture & System Design",
    "## Daemon, Control Plane & Operations", "## Verification, Schemas & Evaluation",
    "## Security, Contributing & Governance",
)
HUB_MUST_LINK = (
    "README.md", "CHANGELOG.md", "CODE_OF_CONDUCT.md", "SECURITY.md",
    "CONTRIBUTING.md", "docs/ARCHITECTURE.md", "docs/BETA-INSTALL.md",
    "docs/BETA-DEMO-WALKTHROUGH.md", "native/README.md",
    "verification/README.md", "conformance/README.md", "eval/README.md",
)


def _git(*args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-optional-locks", "-c", "core.longpaths=true", *args],
        cwd=ROOT, capture_output=True, check=True, timeout=15,
    ).stdout


def _ast_const(rel: str, name: str):
    tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value
    raise AssertionError(f"{rel} does not declare {name}")


def _live_daemon_commands() -> set[str]:
    sub_node = _ast_const("core/recursion_core/_entrypoints.py", "SUBCOMMANDS")
    sub_names = {row.elts[0].value for row in sub_node.elts}
    setup_names = set(ast.literal_eval(_ast_const("core/recursion_core/control/commands/setup.py", "NAMES")))
    return sub_names | setup_names | {"serve", "tui", "--version"}


def _strip_code_fences(text: str) -> str:
    kept, in_fence = [], False
    for line in text.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if not in_fence:
            kept.append(line)
    return "\n".join(kept)


class PublicRepoSurfacePolishTests(unittest.TestCase):
    def test_public_docs_are_strict_printable_ascii_and_lf_in_git(self) -> None:
        have_git = (ROOT / ".git").exists() and shutil.which("git") is not None
        autocrlf = (
            os.name == "nt" and have_git
            and _git("config", "--default", "false", "--get", "core.autocrlf").strip().lower() == b"true"
        )
        for rel in PUBLIC_DOCS:
            with self.subTest(path=rel):
                raw = (ROOT / rel).read_bytes()
                self.assertTrue(raw.strip() and raw.isascii() and not raw.startswith(b"\xef\xbb\xbf"))
                self.assertNotIn(b"\t", raw)
                blob = _git("show", f"HEAD:{rel}") if (have_git and _git("ls-tree", "--name-only", "HEAD", "--", rel)) else None
                if blob is not None:
                    self.assertNotIn(b"\r", blob, f"CR in committed {rel}")
                if b"\r" in raw:
                    self.assertTrue(
                        autocrlf and blob is not None and raw == blob.replace(b"\n", b"\r\n")
                        and not _git("status", "--porcelain", "--", rel),
                        f"CR in working copy of {rel}",
                    )
                text = raw.replace(b"\r\n", b"\n").decode("ascii")
                self.assertIsNone(re.search(r"[^\n -~]| +$", text, re.M))
                self.assertIsNone(INTERNAL_JARGON_RE.search(text), f"internal token in {rel}")

    def test_changelog_tracks_unreleased_beta_and_real_cli_commands(self) -> None:
        text = (ROOT / "CHANGELOG.md").read_text(encoding="ascii")
        for token in (
            "# Changelog", "## [0.1.0b1] - Unreleased", "### Added", "### Known Beta Limitations",
            "csl-recursion", "recursiond", "recursion-control", "[native]",
            "not yet tested on macOS hardware", "platform_unsupported", "not part of this release",
        ):
            self.assertIn(token, text)
        match = re.search(r"- `recursion` and `recursiond`:(.*?)(?=\n  - `recursion-control`)", text, re.S)
        self.assertIsNotNone(match)
        documented = set(re.findall(r"`([^`]+)`", match.group(1)))
        self.assertTrue(documented)
        self.assertNotIn("status", documented)
        self.assertTrue(documented <= _live_daemon_commands(), f"unknown commands: {documented - _live_daemon_commands()}")

    def test_code_of_conduct_matches_canonical_v21_and_security_contact(self) -> None:
        coc = " ".join((ROOT / "CODE_OF_CONDUCT.md").read_text(encoding="ascii").split())
        emails = re.findall(r"[A-Za-z0-9._%+-]+@csl-laboratories\.com", (ROOT / "SECURITY.md").read_text(encoding="utf-8"))
        self.assertTrue(emails)
        for phrase in (
            "Contributor Covenant", "version 2.1", emails[0], "external channels like social media.",
            "public communication with the community", "Violating these terms may lead to a permanent ban.",
            "Mozilla's code of conduct enforcement ladder](https://github.com/mozilla/diversity)",
            "https://www.contributor-covenant.org/faq.",
            "https://www.contributor-covenant.org/translations.",
        ):
            self.assertIn(phrase, coc)

    def test_docs_hub_links_resolve_and_cover_all_public_sections(self) -> None:
        hub_path = ROOT / "docs/README.md"
        text = _strip_code_fences(hub_path.read_text(encoding="ascii"))
        for heading in HUB_SECTIONS:
            self.assertIn(heading, text)
        ctrl_line = next(line for line in text.splitlines() if "Control API & CLI" in line)
        self.assertNotIn("JSON-RPC", ctrl_line)
        self.assertNotIn("JSON-RPC", text)
        seen_targets: set[str] = set()
        for url in LINK_RE.findall(text):
            if "://" in url or url.startswith("#"):
                continue
            resolved = (hub_path.parent / url.partition("#")[0]).resolve()
            self.assertTrue(resolved.is_relative_to(ROOT) and resolved.is_file(), f"broken link: {url}")
            posix_rel = resolved.relative_to(ROOT).as_posix()
            self.assertNotIn(posix_rel, seen_targets, f"duplicate link: {posix_rel}")
            self.assertNotIn(posix_rel, DISALLOWED_HUB_TARGETS, f"internal doc: {posix_rel}")
            seen_targets.add(posix_rel)
        self.assertGreaterEqual(len(seen_targets), 20)
        for must_have in HUB_MUST_LINK:
            self.assertIn(must_have, seen_targets)


if __name__ == "__main__":
    unittest.main()
