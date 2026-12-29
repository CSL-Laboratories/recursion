#!/usr/bin/env python3
"""End-to-end two-edit child-suite rerun tests for special and quoted CONTACT values."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent


def _load_reruns():
    spec = importlib.util.spec_from_file_location("licence_checks_reruns_helper", TOOLS_DIR / "test_licence_checks_reruns.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["licence_checks_reruns_helper"] = mod
    spec.loader.exec_module(mod)
    return mod


_reruns = _load_reruns()
lc = _reruns.lc


class QuotedContactRerunTests(unittest.TestCase):
    """Editing CONTACT to special or quoted RFC 5322 forms keeps the entire split suite green."""

    _scratch: tempfile.TemporaryDirectory[str] | None = None
    _results: dict[str, tuple[int, str]] = {}
    _skip_reason: str | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._results = {}
        cls._skip_reason = None
        if os.environ.get("LICENCE_CHECKS_CHILD"):
            cls._skip_reason = "this is that run"
            return
        unusable = [
            rel for rel in lc.FILES
            if not (lc.ROOT / rel).is_file() or (lc.ROOT / rel).stat().st_size > lc.SIZE_LIMIT
        ]
        if unusable:
            cls._skip_reason = f"missing or oversized in the repository: {unusable}"
            return
        cls._scratch = tempfile.TemporaryDirectory(prefix="licence-reruns-quoted-")
        base_files = {rel: (lc.ROOT / rel).read_bytes().replace(b"\r\n", b"\n") for rel in lc.FILES}
        parent_dir = Path(cls._scratch.name)
        jobs: list[tuple[str, str]] = [
            ("star_fixture", "*@example.invalid"),
            ("quoted_0", '"audit desk"@example.invalid'),
            ("quoted_1", '"audit.release"@example.invalid'),
            ("quoted_2", '"q\\\\r"@example.invalid'),
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            futs = {
                key: pool.submit(
                    _reruns._run_child_tree, base_files, parent_dir, "CONTACT", lc.CONTACT, "SECURITY.md", value, None,
                )
                for key, value in jobs
            }
            for key, fut in futs.items():
                cls._results[key] = fut.result()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._scratch is not None:
            cls._scratch.cleanup()
            cls._scratch = None

    def _assert_rerun_ok(self, key: str) -> None:
        if self._skip_reason is not None:
            self.skipTest(self._skip_reason)
        rc, stderr = self._results[key]
        self.assertEqual(rc, 0, stderr)

    def test_new_negative_fixture_can_be_contact(self) -> None:
        self._assert_rerun_ok("star_fixture")

    def test_quoted_contact_two_edits_keep_suite_green(self) -> None:
        for key, new in (
            ("quoted_0", '"audit desk"@example.invalid'),
            ("quoted_1", '"audit.release"@example.invalid'),
            ("quoted_2", '"q\\\\r"@example.invalid'),
        ):
            with self.subTest(contact=new):
                self._assert_rerun_ok(key)


if __name__ == "__main__":
    unittest.main()
