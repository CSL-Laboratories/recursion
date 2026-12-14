"""Manifest refusals remain file-specific registry findings on every platform."""
from __future__ import annotations

import ast
import inspect
import json
import os
from pathlib import Path
import textwrap
import unittest
from unittest import mock

from recursion_core.control import recovery
from recursion_core.plugin_security import install, manifest, registry
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.tests.test_plugin_cli_install import ProfileCase


def _manifest_refusal_codes():
    """Follow parser functions and callbacks, including imported canonical/key helpers.

    _str_list receives its refusal code from its callers. Reject any new dynamic
    refusal expression until this inventory knows how to resolve it.
    """
    codes, seen, pending = set(), set(), [manifest.parse_manifest]
    while pending:
        function = pending.pop()
        if function in seen:
            continue
        seen.add(function)
        tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                helper = function.__globals__.get(node.id)
                if inspect.isfunction(helper) and helper.__module__.startswith(
                        "recursion_core.plugin_security."):
                    pending.append(helper)
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            if node.func.id == "Refused":
                code = node.args[0]
                if isinstance(code, ast.Constant) and isinstance(code.value, str):
                    codes.add(code.value)
                elif not (function is manifest._str_list and isinstance(code, ast.Name)
                          and code.id == "code"):
                    raise AssertionError(f"unresolved refusal in {function.__name__}: {ast.dump(code)}")
            elif node.func.id == "_str_list":
                codes.add(ast.literal_eval(node.args[2]))
    return codes


class _FixtureTree:
    """Read only test-owned files; stand in for POSIX descriptor I/O on Windows.

    These tests exercise validation, not the production no-follow filesystem boundary.
    """
    def __init__(self, root):
        self.path = os.path.abspath(root)

    def kind(self, path):
        path = Path(path)
        return "dir" if path.is_dir() else "file" if path.is_file() else None

    def children(self, path):
        return [(p.name, str(p), self.kind(p)) for p in sorted(Path(path).iterdir())]

    def read(self, path, limit):
        path = Path(path)
        if not path.exists():
            return None
        raw = path.read_bytes()
        if len(raw) > limit:
            raise registry._TooLarge()
        return raw

    def close(self):
        pass


class ManifestRefusalTests(ProfileCase):
    def setUp(self):
        super().setUp()
        # Keep parsing/reporting real while making these regressions runnable on Windows.
        self.enterContext(mock.patch.object(registry, "_Tree", _FixtureTree))
        self.enterContext(mock.patch.object(registry, "platform_gap", return_value=None))

    def test_every_parser_refusal_is_a_file_specific_registry_finding(self):
        codes = _manifest_refusal_codes()
        self.assertIn("permission_reserved", codes)
        self.assertIn("manifest_files_conflict", codes)
        self.assertIn("noncanonical_value", codes)
        self.assertIn("malformed_public_key", codes)
        self.assertLessEqual(codes, set(recovery.CATALOGUE) | set(recovery.EXCLUDED))
        self.write_registry()
        for code in sorted(codes):
            with self.subTest(code=code), mock.patch.object(
                    registry, "parse_manifest", side_effect=Refused(code, "parser detail")):
                report = registry.check_registry(self.registry)
                self.assertEqual(report.codes(), [code])
                self.assertEqual(report.checked, [])
                self.assertEqual(report.errors, [registry.Finding(
                    "error", "registry/fixture.unsigned/1.0.0/manifest.json", code, "parser detail")])

    def _reserved_permission(self, selected_version):
        bad = self.write_registry(permissions=("computer",), version="1.0.0")
        self.write_registry(version="2.0.0", extra_releases=bad["releases"])
        path = self.registry / "registry" / "fixture.unsigned" / "1.0.0" / "manifest.json"
        data = json.loads(path.read_bytes())
        self.assertEqual(data["schema"], "csl-plugin-manifest/vNext")
        self.assertEqual(data["permissions"], ["computer"])
        with self.assertRaises(Refused) as parsed:
            manifest.parse_manifest(path.read_bytes())
        self.assertEqual(parsed.exception.code, "permission_reserved")
        report = registry.check_registry(self.registry)
        self.assertEqual(report.codes(), ["permission_reserved"])
        self.assertEqual([item.version for item in report.checked], ["2.0.0"])
        self.assertEqual(report.errors[0].path, "registry/fixture.unsigned/1.0.0/manifest.json")
        self.assertIn("computer is reserved", report.errors[0].detail)
        # Installation must refuse before selection or profile writes, for either version.
        with mock.patch.object(install, "_require_platform"), self.assertRaises(install.InstallRefused) as caught:
            self.install(version=selected_version)
        self.assertEqual(caught.exception.code, "permission_reserved")
        self.assertEqual(caught.exception.findings, report.errors)
        self.assertFalse(self.config.exists())
        self.assertFalse(self.state.exists())

    def test_reserved_permission_in_selected_vnext_release(self):
        self._reserved_permission("1.0.0")

    def test_reserved_permission_in_unselected_vnext_sibling_release(self):
        self._reserved_permission("2.0.0")


if __name__ == "__main__":
    unittest.main()
