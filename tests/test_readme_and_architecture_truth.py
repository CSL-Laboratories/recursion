"""Contract checks for root README CLI descriptions and architecture wheel truth."""

from __future__ import annotations

import importlib.util
import re
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
if str(CORE) not in sys.path:
    sys.path.insert(0, str(CORE))


def _load_tool(name: str):
    path = ROOT / "tools" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"contract_{name}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8").replace("\r\n", "\n")


class ReadmeAndArchitectureTruthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.pyproject = tomllib.loads(_read_text("pyproject.toml"))
        cls.readme = _read_text("README.md")
        cls.architecture = _read_text("docs/ARCHITECTURE.md")

    def test_docs_are_printable_ascii_without_trailing_whitespace(self) -> None:
        for rel in ("README.md", "docs/ARCHITECTURE.md"):
            with self.subTest(path=rel):
                text = _read_text(rel)
                self.assertTrue(text.isascii(), f"{rel} contains non-ASCII bytes")
                self.assertNotIn("\t", text, f"{rel} contains tab characters")
                control_chars = sorted(
                    {
                        repr(ch)
                        for ch in text
                        if (ord(ch) < 32 and ch != "\n") or ord(ch) == 127
                    }
                )
                self.assertEqual(
                    control_chars,
                    [],
                    f"{rel} contains ASCII control characters {control_chars}",
                )
                bad_lines = [
                    idx for idx, line in enumerate(text.splitlines(), 1)
                    if line.endswith(" ")
                ]
                self.assertEqual(bad_lines, [], f"{rel} has trailing spaces on lines {bad_lines}")

    def test_readme_console_scripts_match_pyproject_entrypoints(self) -> None:
        scripts = self.pyproject["project"]["scripts"]
        self.assertEqual(
            scripts,
            {
                "recursion": "recursion_core._entrypoints:main",
                "recursiond": "recursion_core._entrypoints:main",
                "recursion-control": "recursion_core.control.__main__:main",
            },
        )
        self.assertEqual(scripts["recursion"], scripts["recursiond"])
        self.assertNotEqual(scripts["recursion"], scripts["recursion-control"])

        collapsed = " ".join(self.readme.split())
        for name in scripts:
            self.assertIn(f"`{name}`", self.readme)

        self.assertNotRegex(
            collapsed,
            r"CLI clients `recursion` and `recursion-control`",
            "README must not describe recursion as a separate control client from recursiond",
        )
        self.assertRegex(
            collapsed,
            r"`recursiond` \(also installed under the alias `recursion`\)",
        )
        for verb in ("list", "status", "stop", "start", "conditions", "approval", "ping"):
            self.assertIn(f"`{verb}`", collapsed)

    def test_device_state_ships_in_wheel_and_architecture_agrees(self) -> None:
        reach = _load_tool("check_wheel_reachability")
        backend = self.pyproject["tool"]["uv"]["build-backend"]
        patterns = tuple(reach._compile_glob(glob) for glob in backend["wheel-exclude"])

        device_state_rel = "recursion_core/remote/device_state.py"
        self.assertTrue((CORE / device_state_rel).is_file())
        self.assertFalse(
            reach.is_excluded(device_state_rel, patterns),
            f"{device_state_rel} must not be excluded by wheel-exclude",
        )

        report = reach.scan_repo(str(ROOT))
        self.assertTrue(report.ok, report.as_dict())
        self.assertIn(device_state_rel, report.reachable)

        collapsed = " ".join(self.architecture.split())
        self.assertIn("`core/recursion_core/remote/device_state.py` ships in the `v0.1.0b1` wheel", collapsed)
        self.assertIn("`MobileBridge().device_book` binds an in-memory `DeviceBook` instance by default", collapsed)
        self.assertNotIn("remote/device_state.py` is excluded", collapsed)
        self.assertNotIn("unbound (`None`) in the `v0.1.0b1` wheel", collapsed)

    def test_architecture_staged_remote_exclusions_match_pyproject(self) -> None:
        backend = self.pyproject["tool"]["uv"]["build-backend"]
        expected_remote_excluded = sorted(
            entry.removeprefix("recursion_core/remote/").removesuffix(".py")
            for entry in backend["wheel-exclude"]
            if entry.startswith("recursion_core/remote/") and entry.endswith(".py")
        )
        self.assertNotIn("device_state", expected_remote_excluded)

        match = re.search(r"`core/recursion_core/remote/\{([^}]+)\}\.py`", self.architecture)
        self.assertIsNotNone(match, "docs/ARCHITECTURE.md must list staged remote wheel exclusions")
        documented = sorted(part.strip() for part in match.group(1).split(",") if part.strip())
        self.assertEqual(documented, expected_remote_excluded)

    def test_mobile_bridge_default_device_book_binds_device_book(self) -> None:
        from recursion_core.gui import mobile_bridge
        from recursion_core.remote import device_state

        self.assertIs(mobile_bridge._DEVICE_STATE_MOD, device_state)
        bridge = mobile_bridge.MobileBridge()
        self.assertIsNotNone(bridge.device_book)
        self.assertIsInstance(bridge.device_book, device_state.DeviceBook)


if __name__ == "__main__":
    unittest.main()
