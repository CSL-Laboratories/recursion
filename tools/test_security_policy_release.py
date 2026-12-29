#!/usr/bin/env python3
"""Release-gate regression tests for SECURITY.md draft-banner enforcement."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
LICENCE_CHECKS_PATH = REPO / "tools" / "release" / "licence_checks.py"


def _load_licence_checks():
    name = "security_policy_release_licence_checks"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, LICENCE_CHECKS_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


LICENCE_CHECKS = _load_licence_checks()


class SecurityPolicyReleaseTests(unittest.TestCase):
    def test_shipped_security_policy_passes_without_draft_banner(self) -> None:
        self.assertEqual(LICENCE_CHECKS.security_problems(REPO), [])
        text = (REPO / "SECURITY.md").read_text(encoding="utf-8")
        self.assertNotIn("> **Draft.**", text)

    def test_security_rejects_reinserted_draft_banner(self) -> None:
        shipped = (REPO / "SECURITY.md").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "SECURITY.md").write_text(shipped, encoding="utf-8")
            self.assertEqual(LICENCE_CHECKS.security_problems(root), [])

            for banner in (
                "> **Draft.** Pre-tag note.\n\n",
                "  > **Draft.** Indented note.\n\n",
                "\t>\t**Draft.** Tabbed note.\n\n",
            ):
                with self.subTest(banner=banner):
                    (root / "SECURITY.md").write_text(banner + shipped, encoding="utf-8")
                    found = LICENCE_CHECKS.security_problems(root)
                    self.assertIn("SECURITY.md still carries a draft banner", found)


if __name__ == "__main__":
    unittest.main()
