"""Contract tests for public repository metadata, PR template, and tools guide."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLISH_FILES = (
    "package.json",
    ".github/pull_request_template.md",
    "core/CORE-PACKAGES.toml",
    "tools/README.md",
    "tests/test_public_repo_polish_contracts.py",
)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\s]+)\)")
PATH_ANCHOR_RE = re.compile(r"\b([A-Za-z0-9_./-]+\.md)#([A-Za-z0-9_-]+)\b")
TOOLS_BACKTICK_RE = re.compile(r"`(tools/[A-Za-z0-9_./*-]+)`")
PEP440_BETA_RE = re.compile(r"^(\d+\.\d+\.\d+)b(\d+)$")


def _git(*args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-optional-locks", "-c", "core.longpaths=true", *args],
        cwd=ROOT,
        capture_output=True,
        check=True,
        timeout=15,
    ).stdout


def _github_heading_slugs(markdown_text: str) -> set[str]:
    slugs: set[str] = set()
    counts: dict[str, int] = {}
    in_fence = False
    for line in markdown_text.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if not match:
            continue
        heading = match.group(1).strip().lower()
        base = re.sub(r"[^a-z0-9 _-]", "", heading).replace(" ", "-")
        idx = counts.get(base, 0)
        counts[base] = idx + 1
        slugs.add(base if idx == 0 else f"{base}-{idx}")
    return slugs


class PublicRepoPolishContractsTests(unittest.TestCase):
    def test_package_json_beta_version_aligns_with_pyproject(self) -> None:
        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
        py_version = pyproject["project"]["version"]
        pkg_version = pkg["version"]
        match = PEP440_BETA_RE.fullmatch(py_version)
        if match is not None:
            expected_semver = f"{match.group(1)}-beta.{match.group(2)}"
            self.assertEqual(pkg_version, expected_semver)
        else:
            self.assertEqual(pkg_version, py_version)
        self.assertIs(pkg.get("private"), True)
        self.assertEqual(pkg.get("license"), "Apache-2.0")

    def test_pr_template_anchor_references_resolve_to_real_headings(self) -> None:
        template_path = ROOT / ".github/pull_request_template.md"
        text = template_path.read_text(encoding="utf-8").replace("\r\n", "\n")
        self.assertNotIn("AGENTS.md,", text)
        self.assertNotIn('"Filing and shipping" (AGENTS.md', text)
        refs = PATH_ANCHOR_RE.findall(text)
        self.assertGreaterEqual(len(refs), 2, "expected explicit markdown anchor references")
        slug_cache: dict[Path, set[str]] = {}
        for rel_target, anchor in refs:
            target = (ROOT / rel_target).resolve()
            self.assertTrue(target.is_relative_to(ROOT) and target.is_file(), f"missing target: {rel_target}")
            if target not in slug_cache:
                slug_cache[target] = _github_heading_slugs(target.read_text(encoding="utf-8"))
            self.assertIn(anchor, slug_cache[target], f"broken anchor {rel_target}#{anchor}")
        for required in (
            "## Branch",
            "## Test plan",
            "Touches other repos?",
            "Stuck PR threads: recursion#<PR>",
        ):
            self.assertIn(required, text)

    def test_core_packages_toml_comments_are_neutral_and_valid(self) -> None:
        raw_text = (ROOT / "core/CORE-PACKAGES.toml").read_text(encoding="utf-8").replace("\r\n", "\n")
        parsed = tomllib.loads(raw_text)
        packages = parsed["package"]
        for_owner_count = sum(1 for row in packages if row.get("section") == "for_owner")
        self.assertEqual(parsed["summary"]["for_owner_max"], for_owner_count)
        comment_text = "\n".join(
            line for line in raw_text.splitlines() if line.lstrip().startswith("#")
        ).lower()
        for phrase in (
            "the owner decides",
            "wait for the owner",
            "owner decision",
        ):
            self.assertNotIn(phrase, comment_text, f"internal comment phrasing remains: {phrase}")
        self.assertIn("'the owner, yyyy-mm-dd'", comment_text)
        self.assertIn("'the founder, yyyy-mm-dd'", comment_text)

    def test_tools_readme_links_and_paths_exist_on_disk(self) -> None:
        readme_path = ROOT / "tools/README.md"
        text = readme_path.read_text(encoding="ascii").replace("\r\n", "\n")
        lines = text.splitlines()
        self.assertLessEqual(len(lines), 200)
        for required_heading in (
            "# Repository Tools",
            "## CI and Contract Gates",
            "## Release and Compliance (`tools/release/`)",
            "## Performance and Measurement",
            "## Targeted Mutation Harnesses (`tools/check_c_*.py`)",
        ):
            self.assertIn(required_heading, text)

        link_targets: set[str] = set()
        for url in MD_LINK_RE.findall(text):
            if "://" in url or url.startswith("#"):
                continue
            target_part = url.partition("#")[0]
            resolved = (readme_path.parent / target_part).resolve()
            self.assertTrue(resolved.is_relative_to(ROOT) and resolved.is_file(), f"broken link: {url}")
            link_targets.add(resolved.relative_to(ROOT).as_posix())

        for must_link in (
            "tools/ci_gate.py",
            "tools/check_public_scope.py",
            "tools/check_product_pin.py",
            "tools/check_wheel_reachability.py",
            "tools/check_beta_packaging.py",
            "tools/release/licence_checks.py",
            "tools/release/signing_prep.py",
            "tools/run_root_test_ui.mjs",
        ):
            self.assertIn(must_link, link_targets)

        for ref in TOOLS_BACKTICK_RE.findall(text):
            if "*" in ref:
                self.assertTrue(list(ROOT.glob(ref)), f"glob matched no files: {ref}")
            else:
                target = (ROOT / ref.rstrip("/")).resolve()
                self.assertTrue(target.is_relative_to(ROOT) and target.exists(), f"missing path: {ref}")

    def test_polish_files_are_strict_ascii_and_lf_in_git(self) -> None:
        have_git = (ROOT / ".git").exists() and shutil.which("git") is not None
        autocrlf = (
            os.name == "nt"
            and have_git
            and _git("config", "--default", "false", "--get", "core.autocrlf").strip().lower() == b"true"
        )
        for rel in POLISH_FILES:
            with self.subTest(path=rel):
                raw = (ROOT / rel).read_bytes()
                self.assertTrue(raw.strip() and raw.isascii() and not raw.startswith(b"\xef\xbb\xbf"))
                self.assertNotIn(b"\t", raw)
                tracked = have_git and bool(_git("ls-tree", "--name-only", "HEAD", "--", rel))
                blob = _git("show", f"HEAD:{rel}") if tracked else None
                if blob is not None:
                    self.assertNotIn(b"\r", blob, f"committed {rel} contains CR")
                    self.assertTrue(blob.endswith(b"\n"), f"committed {rel} missing trailing LF")
                if b"\r" in raw:
                    self.assertTrue(
                        autocrlf
                        and blob is not None
                        and raw == blob.replace(b"\n", b"\r\n")
                        and not _git("status", "--porcelain", "--", rel),
                        f"unexpected CR in working copy of {rel}",
                    )
                text = raw.replace(b"\r\n", b"\n").decode("ascii")
                self.assertTrue(text.endswith("\n"))
                self.assertIsNone(re.search(r"[^\n -~]| +$", text, re.M))


if __name__ == "__main__":
    unittest.main()
