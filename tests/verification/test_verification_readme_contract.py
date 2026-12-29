"""Offline lockfile and public terminology parity checks for verification/README.md."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


class VerificationReadmeContractTests(unittest.TestCase):
    def test_verification_readme_matches_lockfile_and_public_terminology(self) -> None:
        doc = _read("verification/README.md")
        lock = json.loads(_read("verification/toolchains.lock.json"))
        formal_wf = _read(".github/workflows/wave3a-w31b-formal.yml")

        for forbidden in (
            "W3.1b",
            "W3.1a",
            "Sentry",
            "A7 must",
            "The coordinator and owner",
            "The owner waiver",
            "The owner waives",
            "/tmp/w31b.",
            "waiver in `toolchains.lock.json` covers splitting",
        ):
            self.assertNotIn(forbidden, doc)

        for key in lock["waivers"]:
            self.assertIn(f"`{key}`", doc)
        self.assertNotIn("unwind", json.dumps(lock["waivers"]))
        self.assertIn("outside `toolchains.lock.json`", doc)
        self.assertIn("repository maintainers waive", doc)

        for env_var in ("W31B_SPEC_FREEZE_SHA", "W31B_REQUIRE_SIGNED"):
            self.assertIn(env_var, formal_wf)
            self.assertIn(env_var, doc)
        for crate in ("csl-ring-verus", "csl-ffi-kani"):
            self.assertTrue((ROOT / "native/crates" / crate).is_dir())
            self.assertIn(crate, doc)

    def test_verification_readme_and_contract_are_printable_ascii_without_trailing_space(self) -> None:
        for rel in (
            "verification/README.md",
            "tests/verification/test_verification_readme_contract.py",
        ):
            with self.subTest(path=rel):
                raw = (ROOT / rel).read_bytes()
                self.assertNotIn(b"\r", raw)
                text = raw.decode("ascii")
                self.assertTrue(text.endswith("\n"))
                self.assertIsNone(re.search(r"[^\n -~]| +$", text, re.M))


if __name__ == "__main__":
    unittest.main()
