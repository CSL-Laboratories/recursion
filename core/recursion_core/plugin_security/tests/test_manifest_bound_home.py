"""MAX_MANIFEST_BYTES has ONE definition, in limits.py, read by the parser, the daemon and the host channel.

Evidence classes: in-process only; the modules are imported and their source files read as text and as a
syntax tree. No file is written and no other process is started.
"""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security import limits, manifest


def words(text: str) -> str:
    return " ".join(text.split())


class OneManifestBoundTests(unittest.TestCase):
    """MAX_MANIFEST_BYTES has ONE definition, in limits.py; every other module imports it."""

    PACKAGE = Path(limits.__file__).resolve().parent

    def test_the_manifest_bound_is_the_one_of_limits(self):
        self.assertIs(manifest.MAX_MANIFEST_BYTES, limits.MAX_MANIFEST_BYTES)
        self.assertIs(hc.MAX_MANIFEST_BYTES, limits.MAX_MANIFEST_BYTES)

    def test_only_limits_assigns_it_and_the_others_import_it_from_there(self):
        assigned, imported = [], []
        files = sorted(self.PACKAGE.glob("*.py")) + [self.PACKAGE.parent / "daemon" / "plugins.py"]
        for path in files:
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                targets = []
                if isinstance(node, ast.Assign):
                    targets = [t for target in node.targets for t in ast.walk(target)]
                elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
                    targets = [node.target]
                if any(isinstance(t, ast.Name) and t.id == "MAX_MANIFEST_BYTES" for t in targets):
                    assigned.append(path.name)
                if isinstance(node, ast.ImportFrom) and any(a.name == "MAX_MANIFEST_BYTES" for a in node.names):
                    imported.append((path.name, node.module))
        self.assertEqual(assigned, ["limits.py"])
        self.assertIn(("manifest.py", "limits"), imported)
        self.assertIn(("host_channel.py", "limits"), imported)
        self.assertIn(("plugins.py", "recursion_core.plugin_security.limits"), imported)

    def test_the_manifest_module_names_limits_as_the_home_of_the_bound(self):
        text = (self.PACKAGE / "manifest.py").read_text(encoding="utf-8")
        self.assertIn("MAX_MANIFEST_BYTES`` of ``limits.py``", words(manifest.parse_manifest.__doc__))
        self.assertIn("limits.py", text[: text.index("def parse_manifest")])


if __name__ == "__main__":
    unittest.main()
