"""Subprocess-isolated concurrency, compatibility, and cold-import tests for lazy PEP 562 exports."""
from __future__ import annotations

import ast
import os
import pathlib
import subprocess
import sys
import unittest

_CORE_DIR = pathlib.Path(__file__).resolve().parents[2]

_LAZY_MODULES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("recursion_core.child_env", "child_env/__init__.py", ("profile_for", "spawn")),
    ("recursion_core.child_env._egress_url", "child_env/_egress_url.py", ("ipaddress",)),
    ("recursion_core.daemon_install", "daemon_install/__init__.py", ("install", "Plan", "UNIT_NAME")),
    ("recursion_core.gui", "gui/__init__.py", ("Application", "compose")),
    ("recursion_core.plugin_security", "plugin_security/__init__.py", ("canonical", "parse", "Refused")),
    ("recursion_core.routes", "routes/__init__.py", ("RouteError", "ClaudeCodeAdapter")),
    ("recursion_core.routes.driver_hooks", "routes/driver_hooks.py", ("parse_wrapper_pin", "OPENCODE_CHILD_ENV")),
    ("recursion_core.routing", "routing/__init__.py", ("CONFIG_FILE", "decide")),
    ("recursion_core.subscription_routes", "subscription_routes/__init__.py", ("check_route", "WrapperInstall")),
    ("recursion_core.tui", "tui/__init__.py", ("protocol", "TuiApp")),
)

_PRIVATE_THREADING_MODULES: tuple[str, ...] = (
    "recursion_core.child_env",
    "recursion_core.daemon_install",
    "recursion_core.gui",
    "recursion_core.plugin_security",
    "recursion_core.routes",
    "recursion_core.routes.driver_hooks",
    "recursion_core.routing",
    "recursion_core.subscription_routes",
    "recursion_core.tui",
)


def _child_cmd() -> list[str]:
    cmd = [sys.executable, "-X", "utf8", "-B"]
    if hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled():
        cmd.extend(["-X", "gil=0"])
    return cmd


class FreeThreadedLazyGetattrExportsTests(unittest.TestCase):
    def _run_child(self, script: str, *, timeout: float = 45.0) -> None:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(_CORE_DIR.parent)
        proc = subprocess.run(
            [*_child_cmd(), "-c", script],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_concurrent_cold_first_access_per_module_in_isolated_subprocesses(self) -> None:
        for mod_name, _rel_path, attrs in _LAZY_MODULES:
            with self.subTest(module=mod_name):
                script = (
                    "import importlib, threading\n"
                    "from concurrent.futures import ThreadPoolExecutor\n"
                    f"mod = importlib.import_module({mod_name!r})\n"
                    "assert hasattr(mod, '_LAZY_LOCK')\n"
                    "try:\n"
                    "    getattr(mod, '__nonexistent_lazy_export__')\n"
                    "    raise AssertionError('expected AttributeError')\n"
                    "except AttributeError:\n"
                    "    pass\n"
                    "if hasattr(mod, '__all__'):\n"
                    "    listed = set(dir(mod))\n"
                    "    assert all(name in listed for name in mod.__all__)\n"
                    f"for attr in {attrs!r}:\n"
                    "    assert attr not in mod.__dict__, (mod.__name__, attr)\n"
                    "    gate = threading.Barrier(8, timeout=10)\n"
                    "    def worker(m=mod, a=attr, g=gate):\n"
                    "        g.wait()\n"
                    "        return getattr(m, a)\n"
                    "    with ThreadPoolExecutor(max_workers=8) as pool:\n"
                    "        res = [f.result(timeout=15) for f in [pool.submit(worker) for _ in range(8)]]\n"
                    "    first = res[0]\n"
                    "    assert all(x is first for x in res), (mod.__name__, attr)\n"
                    "    assert mod.__dict__.get(attr) is first, (mod.__name__, attr)\n"
                    "    if (mod.__name__, attr) in (\n"
                    "        ('recursion_core.daemon_install', 'install'),\n"
                    "        ('recursion_core.plugin_security', 'canonical'),\n"
                    "    ):\n"
                    "        assert callable(first), (mod.__name__, attr)\n"
                )
                self._run_child(script, timeout=30.0)

    def test_mixed_tui_and_routes_concurrent_resolution_never_deadlocks(self) -> None:
        script = (
            "import importlib, threading\n"
            "from concurrent.futures import ThreadPoolExecutor\n"
            "tui = importlib.import_module('recursion_core.tui')\n"
            "routes = importlib.import_module('recursion_core.routes')\n"
            "for k in ('TuiApp', 'protocol'):\n"
            "    assert k not in tui.__dict__\n"
            "for k in ('ClaudeCodeAdapter', 'RouteError'):\n"
            "    assert k not in routes.__dict__\n"
            "gate = threading.Barrier(8, timeout=10)\n"
            "def task(idx):\n"
            "    gate.wait()\n"
            "    if idx % 4 == 0: return tui.TuiApp\n"
            "    if idx % 4 == 1: return tui.protocol\n"
            "    if idx % 4 == 2: return routes.ClaudeCodeAdapter\n"
            "    return routes.RouteError\n"
            "with ThreadPoolExecutor(max_workers=8) as pool:\n"
            "    res = [f.result(timeout=15) for f in [pool.submit(task, i) for i in range(8)]]\n"
            "assert res[0] is res[4] and res[1] is res[5]\n"
            "assert res[2] is res[6] and res[3] is res[7]\n"
        )
        self._run_child(script, timeout=30.0)

    def test_concurrent_delattr_never_raises_keyerror_and_preserves_none(self) -> None:
        targets = (
            ("recursion_core.child_env", "profile_for"),
            ("recursion_core.child_env._egress_url", "ipaddress"),
            ("recursion_core.daemon_install", "install"),
            ("recursion_core.gui", "Application"),
            ("recursion_core.plugin_security", "canonical"),
            ("recursion_core.routes", "RouteError"),
            ("recursion_core.routes.driver_hooks", "OPENCODE_CHILD_ENV"),
            ("recursion_core.routing", "CONFIG_FILE"),
            ("recursion_core.subscription_routes", "check_route"),
            ("recursion_core.tui", "TuiApp"),
            ("recursion_core.tui", "protocol"),
        )
        script = (
            "import importlib, threading\n"
            f"for mod_name, attr in {targets!r}:\n"
            "    mod = importlib.import_module(mod_name)\n"
            "    real = getattr(mod, attr)\n"
            "    mod.__dict__[attr] = None\n"
            "    assert mod.__getattr__(attr) is None, (mod_name, attr)\n"
            "    delattr(mod, attr)\n"
            "    stop = threading.Event()\n"
            "    errors = []\n"
            "    def reader(m=mod, a=attr, expected=real):\n"
            "        try:\n"
            "            for _ in range(1500):\n"
            "                val = getattr(m, a)\n"
            "                if val is not expected:\n"
            "                    errors.append(('mismatch', mod_name, a))\n"
            "                    break\n"
            "        except BaseException as exc:\n"
            "            errors.append((type(exc).__name__, mod_name, a, str(exc)))\n"
            "    def deleter(m=mod, a=attr):\n"
            "        while not stop.is_set():\n"
            "            try:\n"
            "                delattr(m, a)\n"
            "            except AttributeError:\n"
            "                pass\n"
            "    readers = [threading.Thread(target=reader) for _ in range(4)]\n"
            "    mutator = threading.Thread(target=deleter)\n"
            "    mutator.start()\n"
            "    for t in readers: t.start()\n"
            "    for t in readers: t.join(timeout=15)\n"
            "    stop.set()\n"
            "    mutator.join(timeout=5)\n"
            "    assert not errors, errors\n"
        )
        self._run_child(script, timeout=60.0)

    def test_patched_parent_submodule_never_contaminates_lazy_exports(self) -> None:
        cases = (
            ("recursion_core.child_env", "policy", "profile_for"),
            ("recursion_core.plugin_security", "errors", "Refused"),
            ("recursion_core.routes", "contract", "RouteError"),
            ("recursion_core.subscription_routes", "policy", "check_route"),
        )
        script = (
            "import importlib\n"
            "from types import SimpleNamespace\n"
            "from unittest.mock import patch\n"
            f"for pkg_name, sub_name, export_name in {cases!r}:\n"
            "    pkg = importlib.import_module(pkg_name)\n"
            "    sub = importlib.import_module(f'{pkg_name}.{sub_name}')\n"
            "    real = getattr(sub, export_name)\n"
            "    pkg.__dict__.pop(export_name, None)\n"
            "    fake = object()\n"
            "    with patch.object(pkg, sub_name, SimpleNamespace(**{export_name: fake})):\n"
            "        got = getattr(pkg, export_name)\n"
            "        assert got is real, (pkg_name, sub_name, export_name)\n"
            "    assert getattr(pkg, sub_name) is sub\n"
            "    assert getattr(pkg, export_name) is real\n"
        )
        self._run_child(script, timeout=30.0)

    def test_cold_imports_zero_eager_typing_private_threading_and_live_routing_all(self) -> None:
        for mod_name, rel_path, _attrs in _LAZY_MODULES:
            with self.subTest(module=mod_name):
                src = (_CORE_DIR / rel_path).read_text(encoding="ascii")
                tree = ast.parse(src, filename=rel_path)
                for node in tree.body:
                    if isinstance(node, ast.Import):
                        self.assertFalse(any(alias.name == "typing" for alias in node.names))
                    elif isinstance(node, ast.ImportFrom):
                        self.assertNotEqual(node.module, "typing")

        mod_names = tuple(m for m, _, _ in _LAZY_MODULES)
        script = (
            "import importlib, sys\n"
            f"for name in {mod_names!r}:\n"
            "    importlib.import_module(name)\n"
            "assert 'typing' not in sys.modules, 'typing imported eagerly'\n"
            f"for name in {_PRIVATE_THREADING_MODULES!r}:\n"
            "    mod = sys.modules[name]\n"
            "    assert 'threading' not in mod.__dict__, name\n"
            "    assert 'threading' not in dir(mod), name\n"
            "routing = sys.modules['recursion_core.routing']\n"
            "assert 'CONFIG_FILE' not in routing.__dict__\n"
            "routing.__all__.remove('CONFIG_FILE')\n"
            "try:\n"
            "    getattr(routing, 'CONFIG_FILE')\n"
            "    raise AssertionError('removed __all__ name should fail')\n"
            "except AttributeError:\n"
            "    pass\n"
            "routing.__all__.append('SCHEMA_FILE')\n"
            "schema_file = getattr(routing, 'SCHEMA_FILE')\n"
            "config = importlib.import_module('recursion_core.routing.config')\n"
            "assert schema_file is config.SCHEMA_FILE\n"
        )
        self._run_child(script, timeout=30.0)


if __name__ == "__main__":
    unittest.main()
