"""Regression contracts for pre-beta v0.1.0b1 public repository metadata and docs polish."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
CORE = REPO / "core"

SUB_READMES = (
    "core/recursion_core/child_env/README.md",
    "core/recursion_core/control/README.md",
    "core/recursion_core/routes/README.md",
    "core/recursion_core/tui/README.md",
    "core/recursion_core/plugin_security/README.md",
    "core/recursion_core/daemon/README.md",
)

POLISHED_FILES = (
    "pyproject.toml",
    "core/recursion_core/_entrypoints.py",
    "README.md",
    "SECURITY.md",
    "docs/ARCHITECTURE.md",
    "core/recursion_core/control/recovery.py",
    *SUB_READMES,
    "tests/test_beta_public_polish_contracts.py",
)

INTERNAL_TOKENS_RE = re.compile(
    r"CSL-\d+|CSLR-|linear\.app|build-order item|build item \d|lane\s+(?:events|g\d|k\d|spine)\b",
    re.IGNORECASE,
)
PRIVATE_CONTRACT_REF_RE = re.compile(r"PRODUCT\.md\b", re.IGNORECASE)
HEX_DIGEST_RE = re.compile(r"\b[0-9a-f]{40,64}\b")
# Encoded so scrubbed identifiers are verified absent without repeating them literally in source.
SCRUBBED_IDENTIFIERS = (
    bytes.fromhex("63736c2d7265736561726368").decode("ascii"),
    bytes.fromhex("6c75636173").decode("ascii"),
    bytes.fromhex("743134313875").decode("ascii"),
)


def _read(rel: str) -> str:
    return (REPO / rel).read_text(encoding="utf-8")


def _git(*args: str) -> bytes:
    return subprocess.run(
        ["git", "--no-optional-locks", "-c", "core.longpaths=true", *args],
        cwd=REPO, capture_output=True, check=True, timeout=15,
    ).stdout


class BetaPublicPolishContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.addClassCleanup(setattr, sys, "path", sys.path)
        roots = [str(CORE), str(REPO)]
        sys.path = roots + [path for path in sys.path if path not in roots]

    def test_pyproject_description_and_trove_classifiers(self) -> None:
        config = tomllib.loads(_read("pyproject.toml"))
        project = config["project"]
        self.assertEqual(project["name"], "csl-recursion")
        self.assertEqual(project["version"], "0.1.0b1")
        self.assertEqual(project["dependencies"], [])
        self.assertEqual(project["optional-dependencies"], {"plugins": ["cryptography>=43"]})

        desc = project["description"]
        self.assertNotIn("per-user Linux daemon", desc)
        for token in ("Linux", "macOS", "Windows"):
            self.assertIn(token, desc)

        classifiers = project["classifiers"]
        for expected in (
            "Development Status :: 4 - Beta",
            "Intended Audience :: Developers",
            "Topic :: Software Development",
            "Programming Language :: Python :: 3.12",
            "Programming Language :: Python :: 3.13",
            "Programming Language :: Python :: 3.14",
            "Programming Language :: Python :: Free Threading :: 2 - Beta",
        ):
            self.assertIn(expected, classifiers)
        self.assertFalse(any(item.startswith("License ::") for item in classifiers))

    def test_entrypoints_help_is_cross_os_first_and_scopes_off_linux_refusal(self) -> None:
        from recursion_core import _entrypoints as entry

        src = _read("core/recursion_core/_entrypoints.py")
        self.assertLessEqual(len(src.splitlines()), 800)

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = entry.main(["--help"])
        self.assertEqual((rc, err.getvalue()), (0, ""))
        flat_help = " ".join(out.getvalue().split())
        cross_idx = flat_help.index("Windows, macOS and Linux")
        linux_idx = flat_help.index("Linux only: systemd")
        self.assertLess(cross_idx, linux_idx)

        all_commands = entry._SETUP_COMMANDS | {row[0] for row in entry.SUBCOMMANDS} | {"serve", "tui"}
        linux_only_commands = all_commands - entry._CROSSOS_COMMANDS
        cross_match = re.search(
            r"Windows, macOS and Linux:\s*([a-z0-9-]+(?:,\s*[a-z0-9-]+)*)\.",
            flat_help,
        )
        self.assertIsNotNone(cross_match, flat_help)
        parsed_cross = {tok.strip() for tok in cross_match.group(1).split(",")}
        self.assertEqual(parsed_cross, set(entry._CROSSOS_COMMANDS))

        linux_match = re.search(
            r"Linux only: systemd management \(([^)]+)\) and Linux-only CLI commands \(([^)]+)\)\.",
            flat_help,
        )
        self.assertIsNotNone(linux_match, flat_help)
        parsed_systemd = {tok.strip() for tok in linux_match.group(1).split(",")}
        parsed_linux_cli = {tok.strip() for tok in linux_match.group(2).split(",")}
        self.assertEqual(parsed_systemd & parsed_linux_cli, set())
        self.assertEqual(parsed_systemd | parsed_linux_cli, linux_only_commands)
        self.assertNotIn("explain", parsed_systemd)

        for cmd in ("install", "up", "explain"):
            out, err = io.StringIO(), io.StringIO()
            with (
                mock.patch.object(entry, "_linux", return_value=False),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
            ):
                rc = entry.main([cmd])
            self.assertEqual((rc, err.getvalue()), (1, ""))
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["code"], "platform_unsupported")
            detail = payload["detail"]
            self.assertIn(f"This {entry._prog()} command is currently available only on Linux; ", detail)
            self.assertIn("Windows and macOS are not supported yet for this command.", detail)
            self.assertNotIn("requires a Linux systemd user service", detail)
            self.assertNotIn("runs on Linux (a systemd user service)", detail)
            self.assertIn(f"{entry._prog()} local-doctor", detail)
            self.assertIn(f"{entry._prog()} local-serve --with-gui (add --once for a smoke check)", detail)

    def test_readme_gui_token_private_repo_and_root_layout_note(self) -> None:
        readme = _read("README.md")
        self.assertNotIn("How a browser receives its device token for that page is not settled", readme)
        for phrase in (
            "`gui-device-token`",
            "`gui_token_path`",
            "Step 4",
            "docs/BETA-DEMO-WALKTHROUGH.md",
            "`Authorization: Bearer`",
        ):
            self.assertIn(phrase, readme)

        self.assertNotIn(SCRUBBED_IDENTIFIERS[0], readme.lower())
        self.assertIn("internal (non-public) product contract", readme)
        self.assertIn("`tools/check_product_pin.py`", readme)

        layout = readme.split("## Repository layout", 1)[1].split("## Governance", 1)[0]
        for root_entry in (
            "`AGENTS.md`",
            "`CLAUDE.md`",
            "`CONTROL_PLANE.md`",
            "`ANCHOR.md`",
            "`PUBLIC-RELEASE.md`",
            "`state/`",
            "`.claude/`",
            "`.cursor/`",
            "`.mcp.json`",
        ):
            self.assertIn(root_entry, layout)
        self.assertIn("not shipped in the `csl-recursion` package", layout)

    def test_sub_readmes_scrub_internal_jargon_and_private_links(self) -> None:
        for rel in SUB_READMES:
            with self.subTest(path=rel):
                lines = _read(rel).splitlines()
                # Filter only lines explicitly pinned verbatim by pre-existing contract tests:
                # - plugin_security/README.md O69 section (pinned by test_o69_policy.py)
                # - daemon/README.md contract pin lines (pinned by test_public_subdocs_truth_contract.py)
                # - routes/README.md upstream openai/codex commit citation
                unpinned_lines = []
                for idx, line in enumerate(lines):
                    if rel == "core/recursion_core/plugin_security/README.md" and (
                        "2026-11-11 same-uid fallback" in line
                        or "PRODUCT.md 5.2" in line
                    ):
                        continue
                    if rel == "core/recursion_core/daemon/README.md" and (
                        "Contract pin reference:" in line
                        or "current internal contract pin" in line
                    ):
                        continue
                    if rel == "core/recursion_core/routes/README.md" and idx > 0 and "openai/codex" in lines[idx - 1]:
                        continue
                    unpinned_lines.append(line)

                joined = "\n".join(unpinned_lines)
                self.assertIsNone(INTERNAL_TOKENS_RE.search(joined), f"internal token in {rel}")
                self.assertIsNone(PRIVATE_CONTRACT_REF_RE.search(joined), f"private contract ref in {rel}")
                self.assertIsNone(HEX_DIGEST_RE.search(joined), f"unpinned 40-64 hex digest in {rel}")
                lowered = joined.lower()
                for token in SCRUBBED_IDENTIFIERS:
                    self.assertNotIn(token, lowered, f"scrubbed identifier remained in {rel}")

    def test_security_and_architecture_drop_stale_commit_pins(self) -> None:
        for rel in ("SECURITY.md", "docs/ARCHITECTURE.md"):
            with self.subTest(path=rel):
                text = _read(rel)
                self.assertIsNone(re.search(r"(?i)(?:checked|verified) against commit", text))
                self.assertIsNone(HEX_DIGEST_RE.search(text))
        self.assertIsNone(re.search(r"(?m)^## Assurance Matrix\s*\(", _read("docs/ARCHITECTURE.md")))

    def test_recovery_points_to_plugins_extra_and_pqc_floor_not_unshipped_readme(self) -> None:
        from recursion_core.control import recovery

        sig_steps = "\n".join(recovery.lookup("signature_backend_unavailable")["next_steps"])
        self.assertIn("csl-recursion[plugins] (cryptography>=43)", sig_steps)
        self.assertNotIn("plugin_security/README.md", sig_steps)

        pqc_steps = "\n".join(recovery.lookup("pqc_backend_unavailable")["next_steps"])
        self.assertIn("cryptography>=48", pqc_steps)
        self.assertNotIn("cryptography>=43", pqc_steps)
        self.assertNotIn("plugin_security/README.md", pqc_steps)

        unk_steps = "\n".join(recovery.lookup("verifier_backend_unknown")["next_steps"])
        for token in ("auto", "cryptography", "csl-recursion[plugins]", "cryptography>=43",
                      "stdlib_ed25519_verify_only"):
            self.assertIn(token, unk_steps)
        self.assertNotIn("plugin_security/README.md", unk_steps)

        for code, (_aud, summary, steps) in recovery.CATALOGUE.items():
            with self.subTest(catalogue_code=code):
                self.assertNotIn("plugin_security/README.md", summary)
                for step in steps:
                    resolved = recovery._K.get(step, step)
                    self.assertNotIn("plugin_security/README.md", resolved)

    def test_polished_files_are_strict_ascii_lf_without_trailing_space(self) -> None:
        have_git = (REPO / ".git").exists() and shutil.which("git") is not None
        autocrlf = (
            os.name == "nt" and have_git
            and _git("config", "--default", "false", "--get", "core.autocrlf").strip().lower() == b"true"
        )

        for rel in POLISHED_FILES:
            with self.subTest(path=rel):
                raw = (REPO / rel).read_bytes()
                self.assertTrue(raw.strip() and raw.isascii())
                self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
                blob = (
                    _git("show", f"HEAD:{rel}")
                    if (have_git and _git("ls-tree", "--name-only", "HEAD", "--", rel))
                    else None
                )
                if blob is not None:
                    self.assertTrue(blob.strip() and blob.isascii())
                    self.assertFalse(blob.startswith(b"\xef\xbb\xbf"))
                    self.assertNotIn(b"\r", blob, f"CR in committed {rel}")
                    self.assertTrue(blob.endswith(b"\n"))
                if b"\r" in raw:
                    self.assertTrue(
                        autocrlf and blob is not None and raw == blob.replace(b"\n", b"\r\n")
                        and not _git("status", "--porcelain", "--", rel),
                        f"unexpected CR in working copy of {rel}",
                    )
                text = raw.replace(b"\r\n", b"\n").decode("ascii")
                self.assertTrue(text.endswith("\n"))
                self.assertIsNone(re.search(r"[^\n -~]| +$", text, re.M), f"bad char or trailing space in {rel}")


if __name__ == "__main__":
    unittest.main()
