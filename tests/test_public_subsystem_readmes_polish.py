"""Contract tests ensuring polished subsystem READMEs stay clean of internal process refs."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE_DIR = str(ROOT / "core")
if CORE_DIR not in sys.path:
    sys.path.insert(0, CORE_DIR)

from recursion_core.plugin_security import policy as plugin_policy

FULLY_SCRUBBED_READMES = (
    "core/recursion_core/cgroup_leaf/README.md",
    "core/recursion_core/child_env/README.md",
    "core/recursion_core/control/README.md",
    "core/recursion_core/daemon_install/README.md",
    "core/recursion_core/routes/README.md",
)

PLUGIN_SECURITY_README = "core/recursion_core/plugin_security/README.md"
ALL_TARGET_READMES = (*FULLY_SCRUBBED_READMES, PLUGIN_SECURITY_README)
THIS_TEST = "tests/test_public_subsystem_readmes_polish.py"

_PRIVATE_REPO = "csl-" + "research"
_LINEAR_HOST = "linear" + ".app"
_PERSONAL_NAMES = r"\b(?:" + "Lu" + "cas|" + "Da" + "n|" + "Sam" + r"ir)\b"
_PERSONAL_HANDLES = r"\b(?:" + "Not" + "Skittlz|" + "CDan" + "TheMan|" + "samir-shah-" + r"ahmed)\b"
_PRIVATE_SHORTS = r"\b(?:" + "055c" + "c7a5|" + "43c1" + "7cf0|" + "d84c" + r"dd26)\b"
# Both strings on plugin_security/README.md:81 are verbatim-pinned by pre-existing
# core/recursion_core/plugin_security/tests/test_o69_policy.py (lines 54 and 85-87).
_PINNED_O69_HEADING = (
    "2026-11-11 same-uid fallback (O69, " + "Lu" + "cas's 2026-11-08 direction; not accepted text)"
)

DISALLOWED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("issue tracker key", re.compile(r"\bCSL-\d+\b", re.I)),
    ("companion decision id", re.compile(r"\b(?:CSLR-)?D-\d+\b|\bOR-\d+\b", re.I)),
    ("live issue tracker URL", re.compile(re.escape(_LINEAR_HOST), re.I)),
    ("private companion repository name", re.compile(r"\b" + re.escape(_PRIVATE_REPO) + r"\b", re.I)),
    ("private spec short commit hash", re.compile(_PRIVATE_SHORTS, re.I)),
    ("internal branch port header", re.compile(r"(?im)^##\s+Ported\s+from\s+branch\b|cursor/csl-\d+")),
    ("internal lane or branch wording", re.compile(
        r"(?i)\b(?:lane\s+[A-Z0-9_]+|this\s+lane|SPINE's\s+brief|on\s+this\s+branch)\b"
    )),
    ("personal name", re.compile(_PERSONAL_NAMES)),
    ("personal handle", re.compile(_PERSONAL_HANDLES, re.I)),
    ("internal owner decision prose", re.compile(
        r"(?i)\b(?:"
        r"the\s+owner(?:,\s+202\d|'s\s+(?:correction|quoted\s+words|202\d|call)|"
        r"\s+(?:answered\s+that|decided\b))|"
        r"decided\s+by\s+the\s+owner|"
        r"open\s+for\s+the\s+owner|"
        r"owner(?:[- ]decision|[- ]reported|\s+call)"
        r")\b"
    )),
)


def _git(*args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-optional-locks", "-c", "core.longpaths=true", *args],
        cwd=ROOT,
        capture_output=True,
        check=True,
        timeout=15,
    ).stdout


def _check_ascii_lf_cap(raw: bytes, *, max_lines: int = 800, allow_crlf: bool = False) -> list[str]:
    if not raw.strip():
        raise AssertionError("empty file")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise AssertionError("UTF-8 BOM present")
    if allow_crlf:
        raw = raw.replace(b"\r\n", b"\n")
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


def _find_violations(text: str) -> list[tuple[str, int]]:
    hits: list[tuple[str, int]] = []
    for label, pattern in DISALLOWED_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            hits.append((label, text.count("\n", 0, match.start()) + 1))
    return hits


def _strip_pinned_o69_spans(text: str) -> str:
    # Remove ONLY the two exact substrings pinned by test_o69_policy.py (:54 and :85-87),
    # never the whole line, so any leak appended onto line 81 is still caught.
    pinned_source = plugin_policy.SAME_UID_FALLBACK_POLICY_SOURCE
    if pinned_source not in text:
        raise AssertionError("SAME_UID_FALLBACK_POLICY_SOURCE missing from plugin_security/README.md")
    if _PINNED_O69_HEADING not in text:
        raise AssertionError("pinned O69 heading missing from plugin_security/README.md")
    return text.replace(pinned_source, "", 1).replace(_PINNED_O69_HEADING, "", 1)


class PublicSubsystemReadmesPolishTests(unittest.TestCase):
    def test_target_readmes_and_this_test_are_strict_ascii_lf_within_cap(self) -> None:
        have_git = (ROOT / ".git").exists() and shutil.which("git") is not None
        allow_working_crlf = os.name == "nt"
        for rel in (*ALL_TARGET_READMES, THIS_TEST):
            with self.subTest(path=rel):
                lines = _check_ascii_lf_cap(
                    (ROOT / rel).read_bytes(), allow_crlf=allow_working_crlf
                )
                self.assertGreater(len(lines), 0)
                if have_git and _git("ls-tree", "--name-only", "HEAD", "--", rel).strip():
                    blob = _git("show", f"HEAD:{rel}")
                    blob_lines = _check_ascii_lf_cap(blob, allow_crlf=False)
                    self.assertGreater(len(blob_lines), 0)
        for bad in (b"", b"\xef\xbb\xbfok\n", b"ok\r\n", b"ok\rfoo\n", b"ok\t\n", b"ok \n", b"ok", b"caf\xc3\xa9\n"):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                _check_ascii_lf_cap(bad, allow_crlf=False)
        self.assertEqual(_check_ascii_lf_cap(b"ok\r\n", allow_crlf=True), ["ok"])
        with self.assertRaises(AssertionError):
            _check_ascii_lf_cap(b"ok\rfoo\n", allow_crlf=True)

    def test_five_unpinned_subsystem_readmes_contain_no_internal_process_refs(self) -> None:
        for rel in FULLY_SCRUBBED_READMES:
            with self.subTest(path=rel):
                text = (ROOT / rel).read_text(encoding="ascii")
                self.assertEqual(_find_violations(text), [], f"internal leak in {rel}")

    def test_plugin_security_readme_is_clean_outside_pinned_o69_spans(self) -> None:
        text = (ROOT / PLUGIN_SECURITY_README).read_text(encoding="ascii")
        self.assertIn(plugin_policy.SAME_UID_FALLBACK_POLICY_SOURCE, " ".join(text.split()))
        stripped = _strip_pinned_o69_spans(text)
        self.assertEqual(_find_violations(stripped), [])
        # Fault-injection: appending a leak onto the pinned O69 line must still be caught.
        injected = text.replace(
            plugin_policy.SAME_UID_FALLBACK_POLICY_SOURCE,
            plugin_policy.SAME_UID_FALLBACK_POLICY_SOURCE + " (CSL-999, " + "Da" + "n)",
            1,
        )
        hits = {label for label, _ in _find_violations(_strip_pinned_o69_spans(injected))}
        self.assertIn("issue tracker key", hits)
        self.assertIn("personal name", hits)

    def test_technical_invariants_preserved_across_readmes(self) -> None:
        child_env = (ROOT / "core/recursion_core/child_env/README.md").read_text(encoding="ascii")
        for token in (
            "Candidate code",
            "not\nreviewed or accepted.",
            "owner checks",
            "owner_check_unsupported",
            "owner-only",
        ):
            self.assertIn(token, child_env)
        control = (ROOT / "core/recursion_core/control/README.md").read_text(encoding="ascii")
        for token in ("--client-key", "python -m recursion_core.control.mcp", "`proof: empty`", "`proof: removed`"):
            self.assertIn(token, control)
        daemon_install = (ROOT / "core/recursion_core/daemon_install/README.md").read_text(encoding="ascii")
        for token in ("systemd", "Linux", "Windows", "macOS", "local-serve"):
            self.assertIn(token, daemon_install)
        routes = (ROOT / "core/recursion_core/routes/README.md").read_text(encoding="ascii")
        self.assertIn("A Commercial Terms review of this env scrub is still open.", routes)
        plugin_sec = (ROOT / PLUGIN_SECURITY_README).read_text(encoding="ascii")
        for token in (
            "Candidate code, not reviewed or accepted.",
            "recursiond install",
            "core/**/test_*.py",
            "installed profile is missing",
            "`recursion-control approval answer`",
            "**Not a sandbox.**",
            "python3.14t -m venv ~/.local/lib/recursion/venv",
            "pip install --only-binary=:all: -r core/recursion_core/plugin_security/requirements.txt",
            "assert not sys._is_gil_enabled()",
        ):
            self.assertIn(token, plugin_sec)

    def test_disallowed_scanner_is_non_vacuous(self) -> None:
        samples = (
            ("issue tracker key", "Tracked under CSL-999.\n"),
            ("companion decision id", "See CSLR-D-012.\n"),
            ("companion decision id", "See D-12.\n"),
            ("companion decision id", "See OR-3.\n"),
            ("live issue tracker URL", f"See https://{_LINEAR_HOST}/example/issue/X-1.\n"),
            ("private companion repository name", f"Stored in {_PRIVATE_REPO}.\n"),
            ("private spec short commit hash", "See PRODUCT.md " + "055c" + "c7a5.\n"),
            ("internal branch port header", "## Ported from branch `cursor/csl-123-demo`\n"),
            ("internal lane or branch wording", "Wired by lane SPINE.\n"),
            ("internal lane or branch wording", "Not on this branch.\n"),
            ("personal name", "Reviewed by " + "Da" + "n and " + "Lu" + "cas.\n"),
            ("personal handle", "Reviewer: " + "Not" + "Skittlz.\n"),
            ("internal owner decision prose", "Decided by the owner on 2026-11-08.\n"),
            ("internal owner decision prose", "Owner decision: keep fallback.\n"),
            ("internal owner decision prose", "Owner-reported observation.\n"),
            ("internal owner decision prose", "The owner decided to defer.\n"),
            ("internal owner decision prose", "Set per the owner's call.\n"),
        )
        for expected, sample in samples:
            with self.subTest(expected=expected, sample=sample.strip()):
                hits = _find_violations(sample)
                self.assertTrue(any(label == expected and line == 1 for label, line in hits), hits)
        safe = (
            "The owner checks are POSIX only (owner_check_unsupported, owner-only file).\n"
            "Spec: PRODUCT.md section 3.3 (D2-55).\n"
        )
        self.assertEqual(_find_violations(safe), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
