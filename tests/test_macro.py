"""Cold-stranger audit: what a person sees on first contact, from outside the process and the checkout.

Every command runs in a new interpreter with an empty home folder, an unrelated working folder and no
``PYTHON*`` or ``RECURSION*`` variable inherited. The commands are the ones ``pyproject.toml`` publishes,
started through the same three-line script an installer writes for each of them. A metadata folder made
from ``pyproject.toml`` stands in for the installed distribution, so no build or network is needed.
``test_beta_installed_cli_and_encoding_contracts.py`` covers the built wheel itself.
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import sysconfig
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CORE = REPO / "core"
BUDGET_FILE = CORE / "recursion_core" / "control" / "IMPORT-BUDGET.json"
FREE_THREADED = bool(sysconfig.get_config_var("Py_GIL_DISABLED"))
GIL = ("-X", "gil=0") if FREE_THREADED else ()
LAUNCHER = "import sys\nfrom {module} import {function}\nsys.exit({function}())\n"
TIMEOUT_S = 60


def module_level_imports(body: list[ast.stmt]):
    """The absolute imports that run whenever the module does: none inside a function or a ``try``."""
    for node in body:
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level:
            yield node.module or ""
        elif isinstance(node, (ast.If, ast.With, ast.ClassDef)):
            yield from module_level_imports(node.body)
            yield from module_level_imports(getattr(node, "orelse", []))


class ColdStrangerTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls) -> None:
        with (REPO / "pyproject.toml").open("rb") as stream:
            cls.config = tomllib.load(stream)
        cls.project = cls.config["project"]
        root = Path(cls.enterClassContext(tempfile.TemporaryDirectory(prefix="rec-macro-"))).resolve()
        if root.is_relative_to(REPO):
            raise AssertionError("the audit must run outside the checkout")
        cls.home, cls.cwd, cls.bin, cls.site = (root / name for name in ("home", "cwd", "bin", "site"))
        for folder in (cls.home, cls.cwd, cls.bin, cls.site):
            folder.mkdir()
        version = cls.project["version"]
        metadata = cls.site / f"csl_recursion-{version}.dist-info"
        metadata.mkdir()
        (metadata / "METADATA").write_text(
            f"Metadata-Version: 2.4\nName: {cls.project['name']}\nVersion: {version}\n", encoding="ascii")
        for name, target in cls.project["scripts"].items():
            module, function = target.split(":")
            (cls.bin / name).write_text(LAUNCHER.format(module=module, function=function), encoding="ascii")

    def environment(self, *, installed: bool = True) -> dict[str, str]:
        env = {key: value for key, value in os.environ.items()
               if not key.upper().startswith(("PYTHON", "RECURSION", "XDG_"))}
        home = str(self.home)
        env.update(HOME=home, USERPROFILE=home, LOCALAPPDATA=home, APPDATA=home,
                   XDG_RUNTIME_DIR=os.path.join(home, "no-runtime"),
                   PYTHONPATH=os.pathsep.join([str(self.site), str(CORE)] if installed else [str(CORE)]))
        return env

    def python(self, *args: str, installed: bool = True) -> subprocess.CompletedProcess[str]:
        # -S leaves out site-packages, so nothing installed on this machine can help a command along.
        done = subprocess.run([sys.executable, *GIL, "-S", "-B", *args], cwd=self.cwd,
                              env=self.environment(installed=installed), stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, encoding="utf-8", timeout=TIMEOUT_S, check=False)
        self.assertNotIn("Traceback", done.stderr)
        return done

    def command(self, name: str, *args: str, **kwargs) -> subprocess.CompletedProcess[str]:
        return self.python(str(self.bin / name), *args, **kwargs)

    def test_every_published_command_prints_the_one_version(self) -> None:
        self.assertLessEqual({"recursion", "recursion-control"}, set(self.project["scripts"]))
        for name in self.project["scripts"]:
            for installed, expected in ((True, self.project["version"]), (False, "0+unknown")):
                with self.subTest(command=name, installed=installed):
                    done = self.command(name, "--version", installed=installed)
                    self.assertEqual((done.returncode, done.stdout, done.stderr), (0, expected + "\n", ""))

    def test_local_doctor_reports_one_json_object_and_writes_nothing(self) -> None:
        done = self.command("recursion", "local-doctor", "--json")
        self.assertEqual(done.stderr, "")
        self.assertEqual(len(done.stdout.splitlines()), 1)
        report = json.loads(done.stdout)
        self.assertEqual(report["schema"], "recursion.crossos_doctor.v1")
        states = {row["id"]: row["state"] for row in report["checks"]}
        self.assertEqual(len(states), len(report["checks"]), "a check is listed twice")
        self.assertLessEqual({"platform.host", "runtime.python", "storage.sqlite", "storage.event_store",
                              "host.persistence", "transport.local_control"}, set(states))
        self.assertLessEqual(set(states.values()), {"ok", "warn", "fail"})
        # A Python whose SQLite has the WAL bug is a finding with exit 1. It is not a crash.
        failed = sorted(name for name, state in states.items() if state == "fail")
        self.assertEqual((report["ok"], done.returncode), (not failed, 1 if failed else 0))
        self.assertLessEqual(set(failed), {"storage.sqlite", "storage.event_store"})
        self.assertEqual(states["runtime.python"], "ok")
        self.assertEqual(list(self.home.iterdir()), [], "a read-only check left files behind")

    def test_a_wrong_command_is_a_usage_error(self) -> None:
        for name, args in (("recursion", ("no-such-command",)), ("recursion", ("local-doctor", "--no-such-option")),
                           ("recursion-control", ("no-such-command",))):
            with self.subTest(command=name, args=args):
                done = self.command(name, *args)
                self.assertEqual((done.returncode, done.stdout), (2, ""))
                self.assertIn("usage", done.stderr)

    def test_no_third_party_package_is_required(self) -> None:
        self.assertEqual(self.project["dependencies"], [])
        self.assertNotIn("dependencies", self.project.get("dynamic", []))
        for name, extra in self.project["optional-dependencies"].items():
            self.assertTrue(extra, f"the extra {name} is empty")
        known = set(sys.stdlib_module_names) | {"recursion_core"}
        foreign, modules = {}, 0
        for path in sorted((CORE / "recursion_core").rglob("*.py")):
            if "tests" in path.relative_to(CORE).parts:
                continue
            modules += 1
            roots = {name.split(".")[0] for name in module_level_imports(ast.parse(path.read_bytes()).body)}
            if roots - known:
                foreign[path.relative_to(CORE).as_posix()] = sorted(roots - known)
        self.assertGreater(modules, 300)
        self.assertEqual(foreign, {})

    def test_every_shipped_module_is_reachable(self) -> None:
        done = self.python(str(REPO / "tools" / "check_wheel_reachability.py"), "--json")
        self.assertEqual((done.returncode, done.stderr), (0, ""), done.stdout)
        report = json.loads(done.stdout)
        self.assertEqual((report["ok"], report["unreachable"], report["unparseable"], report["missing_entrypoints"]),
                         (True, [], [], []))
        self.assertEqual(report["reachable_count"], report["shipped_count"])
        self.assertGreater(report["shipped_count"], 300)

    def test_the_lean_commands_respect_the_import_budget(self) -> None:
        budget = json.loads(BUDGET_FILE.read_text(encoding="utf-8"))
        ceilings = budget["module_count_ceiling"]
        key = f"cp{sys.version_info[0]}{sys.version_info[1]}" + ("t" if FREE_THREADED else "")
        ceiling = ceilings.get(key, ceilings["default"])
        measured = [list(argv) for argv in budget["measured_argv"]]
        self.assertEqual({argv[0] for argv in measured}, {"status", "ping"})
        for argv in measured:
            with self.subTest(argv=argv):
                done = self.python("-X", "importtime", "-m", "recursion_core.control", *argv)
                answer = json.loads(done.stdout)
                self.assertEqual((done.returncode, answer["code"], answer["delivered"]),
                                 (1, "control_api_unavailable", False))
                modules = [name for name in re.findall(r"^import time:.*\|\s*(\S+)$", done.stderr, re.MULTILINE)
                           if name != "package"]
                self.assertIn("recursion_core.control._lean", modules)
                self.assertLessEqual(len(modules), ceiling)
                roots = {name.split(".")[0] for name in modules}
                self.assertEqual(roots & set(budget["forbidden_roots"]), set())


if __name__ == "__main__":
    unittest.main()
