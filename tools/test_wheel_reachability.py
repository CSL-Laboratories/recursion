#!/usr/bin/env python3
"""Contract tests for tools/check_wheel_reachability.py."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TOOLS = REPO / "tools"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


GATE = _load("check_wheel_reachability_under_test", TOOLS / "check_wheel_reachability.py")
CI_GATE = _load("ci_gate_under_test", TOOLS / "ci_gate.py")


def _write(root: str, rel: str, content: str) -> None:
    full = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="ascii", newline="\n") as handle:
        handle.write(content)


def _make_synthetic_repo(root: str, extra_excludes: tuple[str, ...] = ()) -> None:
    excludes = [
        "**/tests",
        "**/test_*.py",
        *extra_excludes,
    ]
    exclude_lines = ",\n".join(f'    "{item}"' for item in excludes)
    _write(
        root,
        "pyproject.toml",
        "[tool.uv.build-backend]\n"
        'module-root = "core"\n'
        'module-name = "demo_pkg"\n'
        f"wheel-exclude = [\n{exclude_lines}\n]\n",
    )
    _write(root, "core/demo_pkg/__init__.py", '"""root."""\n')
    _write(root, "core/demo_pkg/entry.py", "from demo_pkg.sub import used\nfrom demo_pkg.star import *\n")
    _write(root, "core/demo_pkg/sub/__init__.py", "")
    _write(root, "core/demo_pkg/sub/used.py", "from . import helper\n")
    _write(root, "core/demo_pkg/sub/helper.py", "VALUE = 1\n")
    _write(root, "core/demo_pkg/star/__init__.py", '__all__ = ["exported"]\nshadow = 1\n')
    _write(root, "core/demo_pkg/star/exported.py", "OK = True\n")
    _write(root, "core/demo_pkg/star/shadow.py", "NEVER_IMPORTED = True\n")
    _write(root, "core/demo_pkg/tests/test_ignored.py", "x = 1\n")


class WheelReachabilityGateTests(unittest.TestCase):
    def test_live_repo_has_zero_unreachable_shipped_modules(self) -> None:
        report = GATE.scan_repo(str(REPO))
        self.assertTrue(report.ok, report.as_dict())
        self.assertEqual(report.unreachable, ())
        self.assertEqual(report.missing_entrypoints, ())
        self.assertEqual(report.unparseable, ())
        self.assertEqual(report.unreachable_loc, 0)
        self.assertGreaterEqual(len(report.reachable), 150)
        for wired in (
            "recursion_core/tui/swar.py",
            "recursion_core/_native.py",
            "recursion_core/setup/config_introspect.py",
            "recursion_core/control/resident.py",
        ):
            self.assertIn(wired, report.reachable)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = GATE.main(["--repo", str(REPO), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["unreachable_count"], 0)
        self.assertEqual(payload["unreachable_loc"], 0)

    def test_synthetic_unwired_module_fails_until_excluded(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wheel-reach-") as td:
            _make_synthetic_repo(td, extra_excludes=("demo_pkg/star/shadow.py",))
            _write(td, "core/demo_pkg/orphan.py", "DEAD = 42\n")
            report = GATE.scan_repo(td, entrypoints=("demo_pkg.entry",))
            self.assertFalse(report.ok)
            self.assertEqual(report.unreachable, ("demo_pkg/orphan.py",))
            self.assertEqual(report.unreachable_loc, 1)

            # CLI exit code is 1 when unreachable exists (using default entrypoints check via scan_repo)
            _make_synthetic_repo(td, extra_excludes=("demo_pkg/star/shadow.py", "demo_pkg/orphan.py"))
            clean = GATE.scan_repo(td, entrypoints=("demo_pkg.entry",))
            self.assertTrue(clean.ok, clean.as_dict())
            self.assertEqual(clean.unreachable, ())

    def test_shadowed_init_attr_and_directory_excludes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wheel-reach-") as td:
            _make_synthetic_repo(td)
            _write(td, "core/demo_pkg/staged/mod.py", "X = 1\n")
            # Without excluding shadow.py or staged, both are caught as unreachable
            bad = GATE.scan_repo(td, entrypoints=("demo_pkg.entry",))
            self.assertEqual(bad.unreachable, ("demo_pkg/staged/mod.py", "demo_pkg/star/shadow.py"))
            # Excluding staged directory + shadow.py leaves 0 unreachable
            _make_synthetic_repo(td, extra_excludes=("demo_pkg/star/shadow.py", "demo_pkg/staged"))
            good = GATE.scan_repo(td, entrypoints=("demo_pkg.entry",))
            self.assertTrue(good.ok, good.as_dict())
            self.assertIn("demo_pkg/star/exported.py", good.reachable)
            self.assertIn("demo_pkg/sub/helper.py", good.reachable)

    def test_missing_entrypoint_and_unparseable_file_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wheel-reach-") as td:
            _make_synthetic_repo(td, extra_excludes=("demo_pkg/star/shadow.py",))
            missing = GATE.scan_repo(td, entrypoints=("demo_pkg.entry", "demo_pkg.missing"))
            self.assertFalse(missing.ok)
            self.assertEqual(missing.missing_entrypoints, ("demo_pkg.missing",))

            _write(td, "core/demo_pkg/sub/helper.py", "def broken(:\n")
            broken = GATE.scan_repo(td, entrypoints=("demo_pkg.entry",))
            self.assertFalse(broken.ok)
            self.assertEqual(broken.unparseable, ("demo_pkg/sub/helper.py",))

    def test_cli_exits_one_on_default_entrypoint_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wheel-reach-") as td:
            _make_synthetic_repo(td)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = GATE.main(["--repo", td, "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(buf.getvalue())
            self.assertFalse(payload["ok"])
            self.assertTrue(payload["missing_entrypoints"])

    def test_unaliased_external_import_shadows_same_named_submodule(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wheel-reach-") as td:
            _make_synthetic_repo(td, extra_excludes=("demo_pkg/star/shadow.py",))
            _write(td, "core/demo_pkg/ext/__init__.py", "import os\n")
            _write(td, "core/demo_pkg/ext/os.py", "DEAD = 1\n")
            _write(td, "core/demo_pkg/entry.py",
                   "from demo_pkg.sub import used\nfrom demo_pkg.star import *\nfrom demo_pkg.ext import os\n")
            report = GATE.scan_repo(td, entrypoints=("demo_pkg.entry",))
            self.assertFalse(report.ok)
            self.assertEqual(report.unreachable, ("demo_pkg/ext/os.py",))

    def test_all_augassign_concat_extend_append_and_reset(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wheel-reach-") as td:
            _make_synthetic_repo(td, extra_excludes=("demo_pkg/star/shadow.py",))
            _write(
                td,
                "core/demo_pkg/star/__init__.py",
                '__all__ = ["dropped"]\n'
                '__all__ = []\n'
                '__all__ = ["exported"]\n'
                '__all__ += ["aug"]\n'
                '__all__ = __all__ + ["concat"]\n'
                '__all__.extend(["ext"])\n'
                '__all__.append("app")\n'
                "shadow = 1\n",
            )
            for name in ("dropped", "aug", "concat", "ext", "app"):
                _write(td, f"core/demo_pkg/star/{name}.py", "OK = 1\n")
            report = GATE.scan_repo(td, entrypoints=("demo_pkg.entry",))
            self.assertFalse(report.ok)
            self.assertEqual(report.unreachable, ("demo_pkg/star/dropped.py",))
            for name in ("exported", "aug", "concat", "ext", "app"):
                self.assertIn(f"demo_pkg/star/{name}.py", report.reachable)

    def test_ci_gate_accounts_for_this_test(self) -> None:
        accounted = CI_GATE.assert_tests_accounted(REPO)
        self.assertIn("tools/test_wheel_reachability.py", accounted)


if __name__ == "__main__":
    unittest.main()
