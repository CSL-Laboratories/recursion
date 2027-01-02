"""The short exclusion lists: 12 mirrored entries, no leak, nothing unreachable, nothing loaded early."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import sysconfig
import tomllib
import unittest
from pathlib import Path

from recursion_core.setup.tests.test_packaging import MUST_SHIP, _excluded_by, _must_not_ship

CORE = Path(__file__).resolve().parents[3]
REPO = CORE.parent
PACKAGE = CORE / "recursion_core"

WHEEL = [
    "**/tests",
    "**/test_*.py",
    "**/*.md",
    "**/fixtures",
    "**/*evidence*",
    "recursion_core/plugin_security/requirements.txt",
    "recursion_core/routes/tools",
    "recursion_core/computer_site",
    "recursion_core/routes/prefix_sim.py",
    "recursion_core/tui/frame_oracle.py",
    "recursion_core/win32/fake.py",
    "recursion_core/remote/ssh_transport.py",
]
# Loader module, loader function, the module it returns.
LOADERS = (
    ("recursion_core.approvals", "load_soundgate", "recursion_core.approvals.soundgate"),
    ("recursion_core.control.api", "load_operator_reads_socket", "recursion_core.control.operator_reads_socket"),
    ("recursion_core.daemon", "load_engine_user", "recursion_core.daemon.engine_user"),
    ("recursion_core.daemon", "load_host_units", "recursion_core.daemon.host_units"),
    ("recursion_core.daemon", "load_cgroup_leaf", "recursion_core.cgroup_leaf"),
    ("recursion_core.plugin_security.signing", "load_hybrid_trust", "recursion_core.plugin_security.hybrid_trust"),
    ("recursion_core.remote", "load_broker", "recursion_core.remote.broker"),
    ("recursion_core.routing", "load_privacy_cost_router", "recursion_core.routing.privacy_cost_router"),
)
LAZY = tuple(sorted({target for _, _, target in LOADERS} | {
    "recursion_core.control.operator_reads",
    "recursion_core.daemon._host_units_calls",
    "recursion_core.daemon._host_units_stop",
    "recursion_core.plugin_security._hybrid_trust_merkle",
    "recursion_core.plugin_security._hybrid_trust_primitives",
    "recursion_core.plugin_security._merkle_batch",
    "recursion_core.remote.hand_frames",
}))
NEWLY_SHIPPED = (*LAZY, "recursion_core.plugin_host.ring_lease")
# signing and its own frozen dataclass predate the loaders, so only the other owners are free of it.
NO_DATACLASSES = ("recursion_core.approvals", "recursion_core.daemon", "recursion_core.remote",
                  "recursion_core.routing")


def _backend() -> dict:
    with (REPO / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)["tool"]["uv"]["build-backend"]


def _package_files() -> list[str]:
    found = []
    for base, dirs, files in os.walk(PACKAGE):
        dirs[:] = [name for name in dirs if name != "__pycache__"]
        folder = Path(base).relative_to(CORE).as_posix()
        found.extend(f"{folder}/{name}" for name in files if not name.endswith(".pyc"))
    return sorted(found)


def _isolated(code: str, *args: str) -> object:
    flags = ["-I", "-B", "-S", "-X", "utf8"]
    if sysconfig.get_config_var("Py_GIL_DISABLED"):
        flags += ["-X", "gil=0"]
    done = subprocess.run([sys.executable, *flags, "-c", "import sys\nsys.path.insert(0, sys.argv[1])\n" + code,
                           str(CORE), *args], capture_output=True, text=True, timeout=120, check=False)
    if done.returncode:
        raise AssertionError(f"{args}: {done.stderr}")
    return json.loads(done.stdout)


class ExclusionListTests(unittest.TestCase):
    def test_both_lists_hold_the_twelve_mirrored_entries(self) -> None:
        backend = _backend()
        self.assertEqual(backend["wheel-exclude"], WHEEL)
        source = ["core/recursion_core/**/*.md" if item == "**/*.md"
                  else item if item.startswith("**/") else "core/" + item for item in WHEEL]
        self.assertEqual(backend["source-exclude"], source)
        self.assertEqual((len(backend["wheel-exclude"]), len(backend["source-exclude"])), (12, 12))

    def test_every_entry_excludes_a_file(self) -> None:
        files = _package_files()
        for glob in WHEEL:
            with self.subTest(glob=glob):
                self.assertTrue(any(_excluded_by(name, [glob]) for name in files))

    def test_no_leak_and_the_archives_agree_on_every_file(self) -> None:
        backend, files = _backend(), _package_files()
        wheel = {name for name in files if not _excluded_by(name, backend["wheel-exclude"])}
        source = {name for name in files if not _excluded_by("core/" + name, backend["source-exclude"])}
        self.assertEqual(wheel, source)
        self.assertEqual(sorted(name for name in wheel if _must_not_ship(name)), [])
        self.assertEqual(sorted(name for name in wheel if "evidence" in name or name.endswith(".sh")), [])
        self.assertEqual(MUST_SHIP - wheel, set())
        for module in NEWLY_SHIPPED:
            with self.subTest(module=module):
                path = module.replace(".", "/")
                self.assertTrue({path + ".py", path + "/__init__.py"} & wheel)

    def test_every_shipped_module_is_reachable(self) -> None:
        spec = importlib.util.spec_from_file_location("h2c_reach", REPO / "tools" / "check_wheel_reachability.py")
        reach = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = reach  # its annotations are resolved through sys.modules
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(reach)
        report = reach.scan_repo(str(REPO)).as_dict()
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["unreachable_count"], 0)
        self.assertGreaterEqual(report["shipped_count"], 419)


class LazyLoaderTests(unittest.TestCase):
    def test_importing_an_owner_loads_no_lazy_module(self) -> None:
        self.assertEqual(len(LAZY), 15)
        for owner in sorted({owner for owner, _, _ in LOADERS}):
            with self.subTest(owner=owner):
                loaded = set(_isolated("import json\n__import__(sys.argv[2])\nprint(json.dumps(list(sys.modules)))",
                                       owner))
                self.assertIn(owner, loaded)
                self.assertEqual(loaded & set(LAZY), set())
                self.assertNotIn("cryptography", loaded)
                if owner in NO_DATACLASSES:
                    self.assertNotIn("dataclasses", loaded)

    def test_each_loader_returns_its_module(self) -> None:
        code = ("import json\n__import__(sys.argv[2])\n"
                "module = getattr(sys.modules[sys.argv[2]], sys.argv[3])()\n"
                "assert module is sys.modules[sys.argv[4]]\n"
                "print(json.dumps([module.__name__, 'cryptography' in sys.modules]))")
        for owner, loader, target in LOADERS:
            with self.subTest(loader=loader):
                self.assertEqual(_isolated(code, owner, loader, target), [target, False])

    def test_each_newly_shipped_module_imports_alone(self) -> None:
        self.assertEqual(len(NEWLY_SHIPPED), 16)
        code = ("import json\n__import__(sys.argv[2])\n"
                "gil = getattr(sys, '_is_gil_enabled', lambda: None)()\n"
                "print(json.dumps([sys.argv[2] in sys.modules, 'cryptography' in sys.modules, gil]))")
        gil = False if sysconfig.get_config_var("Py_GIL_DISABLED") else None
        for module in NEWLY_SHIPPED:
            with self.subTest(module=module):
                loaded, crypto, state = _isolated(code, module)
                self.assertEqual((loaded, crypto), (True, False))
                if gil is False:
                    self.assertIs(state, False)

    def test_package_attribute_contracts_hold(self) -> None:
        from recursion_core import daemon, routing
        for package in (daemon, routing):
            with self.subTest(package=package.__name__):
                self.assertLessEqual(set(package.__all__), set(dir(package)))
                with self.assertRaises(AttributeError):
                    getattr(package, "no_such_export")


if __name__ == "__main__":
    unittest.main()
