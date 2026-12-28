"""Modularization contract tests for ``recursion_core.control.hooks`` (CSL-238).

Verifies the acyclic 3-module split (``_hooks_types`` -> ``_hooks_core`` -> ``hooks``):
- Zero circular imports when importing any module in a fresh subprocess.
- Cold import of ``recursion_core.control.hooks`` remains lazy (does not eagerly load
  ``routes.engines`` or registrant modules).
- All expected public and internal exports exist on ``recursion_core.control.hooks`` with
  exact object identity and preserved logger name ``recursion_core.control.hooks``.
- Every split module stays within the ``<= 780`` raw LOC invariant (repo cap ``<= 800``).
- Computed-import AST security guards cover ``_hooks_core.py`` and ``_hooks_types.py`` in addition
  to ``hooks.py``.
"""
from __future__ import annotations

import ast
import json
import os
import pathlib
import subprocess
import sys
import sysconfig
import unittest

CORE = pathlib.Path(__file__).resolve().parents[3]
CONTROL_DIR = CORE / "recursion_core" / "control"
SPLIT_MODULES = ("_hooks_types.py", "_hooks_core.py", "hooks.py")
HELPER_MODULES = ("_hooks_types.py", "_hooks_core.py")
MAX_RAW_LOC = 780
FORBIDDEN_IMPORTERS = frozenset({"import_module", "__import__", "exec", "eval", "compile", "reload", "__builtins__", "find_spec"})
FORBIDDEN_MODULES = frozenset({"importlib", "builtins"})
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))

EXPECTED_PUBLIC_EXPORTS = (
    "Admission",
    "ChangeMarker",
    "DEVICE",
    "HookError",
    "HookRefused",
    "Hooks",
    "INTENT_VERSION",
    "LAUNCH_KEYS",
    "LaunchContext",
    "OWNER",
    "PRINCIPAL_KINDS",
    "Principal",
    "REGISTRANTS",
    "Refusal",
    "SETTABLE_KEYS",
    "SINGLE",
    "ServiceContext",
    "bare",
    "compose",
    "log",
    "no_custody",
    "own_teardown",
    "raise_kept",
    "take_once",
)


def _fresh_python(code: str) -> dict:
    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env.update({"PYTHONPATH": str(CORE), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"})
    flags = ["-S", "-B", *(["-X", "gil=0"] if FREE_THREADED else [])]
    done = subprocess.run(
        [sys.executable, *flags, "-c", code],
        capture_output=True,
        text=True,
        cwd=str(CORE),
        env=env,
        timeout=120,
        check=False,
    )
    if done.returncode != 0:
        raise AssertionError(f"subprocess failed ({done.returncode}):\n{done.stderr}")
    return json.loads(done.stdout.strip().splitlines()[-1])


def _imported_control_targets_from_source(source: str) -> set[str]:
    tree = ast.parse(source)
    targets: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                targets.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level == 1:
                base = f"recursion_core.control.{node.module}" if node.module else "recursion_core.control"
            else:
                base = node.module or ""
            if base:
                targets.add(base)
                for alias in node.names:
                    if alias.name != "*":
                        targets.add(f"{base}.{alias.name}")
    return targets


def _imported_control_targets(path: pathlib.Path) -> set[str]:
    return _imported_control_targets_from_source(path.read_text(encoding="utf-8"))


def _assert_no_computed_imports(source: str, *, allow_lazy_imports: frozenset[tuple[str, str]] = frozenset()) -> None:
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in FORBIDDEN_MODULES:
                    raise AssertionError(f"forbidden import {alias.name!r}")
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".")[0] in FORBIDDEN_MODULES:
                raise AssertionError(f"forbidden import-from {node.module!r}")
        elif isinstance(node, ast.Attribute):
            if node.attr in FORBIDDEN_IMPORTERS:
                raise AssertionError(f"forbidden attribute {node.attr!r}")
        elif isinstance(node, ast.Name):
            if node.id in (FORBIDDEN_IMPORTERS | FORBIDDEN_MODULES):
                raise AssertionError(f"forbidden name {node.id!r}")
        elif isinstance(node, ast.Call):
            callee = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", None)
            if callee in FORBIDDEN_IMPORTERS:
                raise AssertionError(f"forbidden call {callee!r}")
    top_imports = {n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and node not in top_imports:
            raise AssertionError(f"non-top-level import {[a.name for a in node.names]!r}")
        if isinstance(node, ast.ImportFrom) and node not in top_imports:
            pairs = frozenset((node.module or "", alias.name) for alias in node.names)
            if not pairs <= allow_lazy_imports:
                raise AssertionError(f"non-allowlisted lazy import {sorted(pairs)!r}")


class HooksModularContractTests(unittest.TestCase):
    def test_split_modules_stay_below_loc_ceiling(self) -> None:
        for filename in SPLIT_MODULES:
            path = CONTROL_DIR / filename
            self.assertTrue(path.is_file(), f"missing split module {filename}")
            raw_loc = len(path.read_text(encoding="utf-8").splitlines())
            with self.subTest(module=filename, raw_loc=raw_loc):
                self.assertLessEqual(raw_loc, MAX_RAW_LOC)

    def test_acyclic_static_import_dag(self) -> None:
        types_imports = _imported_control_targets(CONTROL_DIR / "_hooks_types.py")
        core_imports = _imported_control_targets(CONTROL_DIR / "_hooks_core.py")
        facade_imports = _imported_control_targets(CONTROL_DIR / "hooks.py")

        self.assertNotIn("recursion_core.control._hooks_core", types_imports)
        self.assertNotIn("recursion_core.control.hooks", types_imports)
        self.assertIn("recursion_core.control._hooks_types", core_imports)
        self.assertNotIn("recursion_core.control.hooks", core_imports)
        self.assertIn("recursion_core.control._hooks_types", facade_imports)
        self.assertIn("recursion_core.control._hooks_core", facade_imports)
        for cyclic_form in (
            "from recursion_core.control import hooks\n",
            "from . import hooks\n",
            "from .hooks import bare\n",
        ):
            with self.subTest(cyclic_form=cyclic_form.strip()):
                self.assertIn("recursion_core.control.hooks", _imported_control_targets_from_source(cyclic_form))

    def test_helper_modules_forbid_computed_imports_and_evaluators(self) -> None:
        allowed = {
            "_hooks_types.py": frozenset(),
            "_hooks_core.py": frozenset({("recursion_core.routes.engines", "EngineTable")}),
        }
        forbidden_forms = {
            "importlib alias": "import importlib as _lib\n_load = _lib.import_module\n",
            "importlib.util alias": "import importlib.util as _u\n_spec = _u.find_spec\n",
            "importlib from-import": "from importlib import import_module as _load\n",
            "builtins import": "import builtins\n_load = builtins.__import__\n",
            "builtins alias": "import builtins as _b\n_load = _b.__import__\n",
            "builtins from-import": "from builtins import __import__ as _load\n",
            "builtin __import__": "_load = __import__\n",
            "sys.modules builtins": "import sys\n_load = sys.modules['builtins'].__import__\n",
            "sys.modules find_spec": "import sys\n_spec = sys.modules['importlib.util'].find_spec\n",
            "exec call": "exec('1')\n",
            "eval call": "eval('1')\n",
            "compile call": "compile('1', '<x>', 'exec')\n",
            "unlisted lazy import": "def _lazy():\n    from os import path\n    return path\n",
        }
        for filename in HELPER_MODULES:
            source = (CONTROL_DIR / filename).read_text(encoding="utf-8")
            _assert_no_computed_imports(source, allow_lazy_imports=allowed[filename])
            for label, added in forbidden_forms.items():
                with self.subTest(module=filename, form=label):
                    with self.assertRaises(AssertionError):
                        _assert_no_computed_imports(source + "\n" + added, allow_lazy_imports=allowed[filename])

    def test_fresh_imports_succeed_without_cycles_or_eager_engine_load(self) -> None:
        for entry in (
            "recursion_core.control._hooks_types",
            "recursion_core.control._hooks_core",
            "recursion_core.control.hooks",
        ):
            with self.subTest(entry=entry):
                got = _fresh_python(
                    "import importlib, json, sys\n"
                    f"mod = importlib.import_module({entry!r})\n"
                    "print(json.dumps({\n"
                    "    'name': mod.__name__,\n"
                    "    'engines_loaded': 'recursion_core.routes.engines' in sys.modules,\n"
                    "    'hooks_loaded': 'recursion_core.control.hooks' in sys.modules,\n"
                    "}))\n"
                )
                self.assertEqual(got["name"], entry)
                self.assertFalse(got["engines_loaded"])
                if entry != "recursion_core.control.hooks":
                    self.assertFalse(got["hooks_loaded"])

    def test_public_exports_and_identity_on_hooks_facade(self) -> None:
        from recursion_core.control import _hooks_core, _hooks_types, hooks

        self.assertEqual(tuple(hooks.__all__), EXPECTED_PUBLIC_EXPORTS)
        for name in EXPECTED_PUBLIC_EXPORTS:
            with self.subTest(symbol=name):
                self.assertTrue(hasattr(hooks, name), f"hooks missing {name}")
        for name in _hooks_types.__all__:
            with self.subTest(reexport=name):
                self.assertIs(getattr(hooks, name), getattr(_hooks_types, name))
        self.assertTrue(issubclass(hooks.Hooks, _hooks_core._HooksCore))
        self.assertEqual(len(hooks.REGISTRANTS), 16)
        self.assertEqual(tuple(name for name, _ in hooks._LOADERS), hooks.REGISTRANTS)
        self.assertEqual(hooks.log._name, "recursion_core.control.hooks")

    def test_bare_and_hooks_lifecycle_smoke(self) -> None:
        from recursion_core.control import hooks

        bare = hooks.bare()
        self.assertIsInstance(bare, hooks.Hooks)
        self.assertIsInstance(bare.gate, hooks.Admission)
        self.assertFalse(bare.gate.enabled)
        self.assertIsNone(bare.authorize(hooks.OWNER, "run.list", {}))
        bare.finish_close(hooks.ServiceContext())
        self.assertTrue(bare.closing.is_set())


if __name__ == "__main__":
    unittest.main()
