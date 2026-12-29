#!/usr/bin/env python3
"""Contract checks for native companion packaging metadata and DSSE policy JCS."""
from __future__ import annotations

import hashlib
import importlib.util
import re
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOLS = REPO / "tools"
NATIVE = REPO / "native"
DSSE_RS = NATIVE / "crates" / "csl-crypto-jcs" / "src" / "dsse_multisig.rs"
APACHE_2_0_SHA256 = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


CI_GATE = _load("native_meta_ci_gate", TOOLS / "ci_gate.py")
SCOPE = _load("native_meta_scope", TOOLS / "check_public_scope.py")


def _pep440_to_semver(version: str) -> str:
    match = re.fullmatch(r"(\d+\.\d+\.\d+)(?:(a|b|rc)(\d+))?", version)
    assert match, f"unexpected PEP 440 version: {version!r}"
    base, tag, num = match.groups()
    if not tag:
        return base
    label = {"a": "alpha", "b": "beta", "rc": "rc"}[tag]
    return f"{base}-{label}.{num}"


class NativeCompanionMetadataTests(unittest.TestCase):
    def test_pyproject_metadata_completeness_and_version_parity(self) -> None:
        root_cfg = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="ascii"))
        native_cfg = tomllib.loads((NATIVE / "pyproject.toml").read_text(encoding="ascii"))
        cargo_cfg = tomllib.loads((NATIVE / "Cargo.toml").read_text(encoding="ascii"))

        root_proj = root_cfg["project"]
        proj = native_cfg["project"]

        self.assertEqual(native_cfg["build-system"]["build-backend"], "maturin")
        self.assertEqual(native_cfg["build-system"]["requires"], ["maturin>=1.9,<2.0"])
        self.assertEqual(proj["name"], "csl-recursion-native")
        self.assertEqual(proj["version"], root_proj["version"])
        self.assertEqual(
            _pep440_to_semver(proj["version"]),
            cargo_cfg["workspace"]["package"]["version"],
        )
        native_extra = root_proj.get("optional-dependencies", {}).get("native")
        if native_extra is not None:
            self.assertEqual(native_extra, [f"csl-recursion-native=={proj['version']}"])
        else:
            self.assertEqual(proj["version"], "0.1.0b1")
        self.assertTrue(proj["description"].strip())
        self.assertEqual(proj["readme"], "README.md")
        self.assertEqual(proj["requires-python"], root_proj["requires-python"])
        self.assertEqual(proj["dependencies"], [])
        self.assertEqual(proj["license"], "Apache-2.0")
        self.assertEqual(proj["license-files"], ["LICENSE", "NOTICE"])
        self.assertEqual(proj["authors"], root_proj["authors"])

        classifiers = proj["classifiers"]
        for required in (
            "Development Status :: 4 - Beta",
            "Programming Language :: Rust",
            "Programming Language :: Python :: 3.12",
            "Programming Language :: Python :: 3.13",
            "Programming Language :: Python :: 3.14",
            "Programming Language :: Python :: Implementation :: CPython",
        ):
            self.assertIn(required, classifiers)
        # PEP 639 / PyPI forbids mixing License-Expression with License :: classifiers.
        self.assertFalse(any(c.startswith("License ::") for c in classifiers))

        urls = proj["urls"]
        for key in ("Homepage", "Repository", "Issues"):
            self.assertEqual(urls[key], root_proj["urls"][key])
        self.assertEqual(urls["Changelog"], f"{root_proj['urls']['Repository']}/releases")

        maturin = native_cfg["tool"]["maturin"]
        self.assertEqual(maturin["manifest-path"], "crates/csl-recursion-native/Cargo.toml")
        self.assertEqual(maturin["module-name"], "csl_recursion_native")
        self.assertEqual(maturin["features"], ["extension-module"])

    def test_legal_files_readme_and_lf_gitattributes(self) -> None:
        for name in ("LICENSE", "NOTICE"):
            # Root legal files are not pinned to LF in .gitattributes; normalize
            # CRLF checkouts while still asserting pinned LF on native/ copies.
            root_bytes = (REPO / name).read_bytes().replace(b"\r\n", b"\n")
            native_path = NATIVE / name
            self.assertTrue(native_path.is_file() and not native_path.is_symlink(), name)
            native_bytes = native_path.read_bytes()
            self.assertTrue(native_bytes.isascii() and b"\r" not in native_bytes and native_bytes.endswith(b"\n"))
            self.assertEqual(native_bytes, root_bytes, f"native/{name} must match root {name}")
            if name == "LICENSE":
                self.assertEqual(hashlib.sha256(native_bytes).hexdigest(), APACHE_2_0_SHA256)

        readme_bytes = (NATIVE / "README.md").read_bytes()
        self.assertTrue(readme_bytes.isascii() and b"\r" not in readme_bytes and readme_bytes.endswith(b"\n"))
        readme_text = readme_bytes.decode("ascii")
        for token in ("csl-recursion-native", "csl-recursion", "cp312", "cp313", "cp314", "cp314t", "RECURSION_NATIVE"):
            self.assertIn(token, readme_text)
        self.assertIsNone(SCOPE.PATTERN.search(readme_text))

        gitattrs = (REPO / ".gitattributes").read_text(encoding="ascii")
        for rel in ("native/pyproject.toml", "native/README.md", "native/LICENSE", "native/NOTICE"):
            self.assertRegex(gitattrs, rf"(?m)^{re.escape(rel)}\s+text\s+eol=lf$")

    def test_dsse_policy_pae_routes_through_rfc8785_jcs_within_caps(self) -> None:
        # Normalize CRLF checkouts on Windows (core.autocrlf=true) while still
        # rejecting bare CR and verifying the committed git blob uses LF.
        raw = DSSE_RS.read_bytes().replace(b"\r\n", b"\n")
        self.assertTrue(raw.isascii() and b"\r" not in raw and raw.endswith(b"\n"))
        if (REPO / ".git").exists():
            try:
                blob = subprocess.check_output(
                    ["git", "-C", str(REPO), "show", "HEAD:native/crates/csl-crypto-jcs/src/dsse_multisig.rs"],
                    stderr=subprocess.DEVNULL,
                )
            except (OSError, subprocess.CalledProcessError):
                blob = None
            if blob is not None:
                self.assertTrue(blob.isascii() and b"\r" not in blob and blob.endswith(b"\n"))
        lines = raw.splitlines()
        self.assertLessEqual(len(lines), 800)

        prod_bytes = raw.split(b"#[cfg(test)]", 1)[0]
        prod_text = prod_bytes.decode("ascii")
        code_loc = sum(
            bool(line.strip()) and not line.lstrip().startswith(b"//")
            for line in prod_bytes.splitlines()
        )
        self.assertLessEqual(code_loc, 400)
        self.assertNotIn("serde_json::json!", prod_text)
        self.assertIn("fn policy_jcs_bytes(", prod_text)
        self.assertIn("pub fn dsse_policy_pae_checked(", prod_text)
        self.assertIn("canonicalize_value(&obj, JcsProfile::Rfc8785V1", prod_text)

    def test_ci_gate_accounts_for_this_test(self) -> None:
        accounted = CI_GATE.assert_tests_accounted(REPO)
        self.assertIn("tools/test_native_companion_metadata.py", accounted)


if __name__ == "__main__":
    unittest.main()
