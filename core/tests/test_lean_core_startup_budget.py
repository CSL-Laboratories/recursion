"""Fresh-process import contracts for the package and CLI fast paths."""

import os
import subprocess
import sys
import tempfile
import unittest


CORE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HEAVY = (
    "asyncio", "ctypes", "difflib", "email", "http", "importlib.metadata", "multiprocessing",
    "socket", "sqlite3", "ssl", "subprocess", "urllib", "zipfile", "recursion_core.daemon",
    "recursion_core.events", "recursion_core.tui", "recursion_core.control.api",
)


class StartupBudgetTests(unittest.TestCase):
    def probe(self, *args, forbidden=HEAVY, cwd=CORE):
        flags = ["-S", "-B", "-X", f"utf8={sys.flags.utf8_mode}", "-X", "importtime"]
        if not getattr(sys, "_is_gil_enabled", lambda: True)():
            flags.extend(["-X", "gil=0"])
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        env["PYTHONPATH"] = CORE
        done = subprocess.run([sys.executable, *flags, *args], env=env, cwd=cwd,
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(done.returncode, 0, done.stderr)
        loaded = {line.rsplit("|", 1)[-1].strip() for line in done.stderr.splitlines()
                  if line.startswith("import time:") and "|" in line}
        self.assertIn("recursion_core", loaded, done.stderr)
        self.assertEqual(sorted(m for m in loaded if any(
            m == root or m.startswith(root + ".") for root in forbidden)), [])
        return done.stdout

    def test_import_loads_only_package(self):
        code = ("import sys; before = set(sys.modules); import recursion_core; "
                "print(sorted(set(sys.modules) - before))")
        self.assertEqual(self.probe("-c", code), "['recursion_core']\n")

    def test_module_version_reads_installed_metadata_without_heavy_imports(self):
        with tempfile.TemporaryDirectory() as directory:
            info = os.path.join(directory, "csl_recursion-1.2.3.dist-info")
            os.mkdir(info)
            with open(os.path.join(info, "METADATA"), "w", encoding="ascii") as f:
                f.write("Metadata-Version: 2.1\nName: csl-recursion\nVersion: 1.2.3\n")
            for module in ("recursion_core", "recursion_core.control"):
                with self.subTest(module=module):
                    self.assertEqual(self.probe("-m", module, "--version", cwd=directory), "1.2.3\n")

    def test_cli_import_and_version_need_no_parser_or_json(self):
        forbidden = HEAVY + ("argparse", "json")
        self.assertEqual(self.probe("-c", "import recursion_core.control.cli", forbidden=forbidden), "")
        code = ("from recursion_core.control import cli; "
                "raise SystemExit(cli.run(['--version'], None))")
        self.assertTrue(self.probe("-c", code, forbidden=forbidden).strip())

    def test_site_shim_only_stays_cold_without_distribution_hooks(self):
        # Exercise both paths without depending on setuptools being installed.
        code = """
import sys, recursion_core
class DistutilsMetaFinder:
    def find_spec(self, *args):
        return None

shim = sys.modules['_distutils_hack'] = type(sys)('_distutils_hack')
shim.DistutilsMetaFinder = DistutilsMetaFinder
finder = shim.DISTUTILS_FINDER = DistutilsMetaFinder()
sys.meta_path.insert(0, finder)
print(recursion_core.__version__, 'importlib.metadata' in sys.modules)
"""
        self.assertEqual(self.probe("-c", code).split()[-1], "False")
        hook = """
class Distribution:
    version = '7.8.9'

def discover(context):
    return [Distribution()]
"""
        for target in ("finder.find_distributions = discover",
                       "DistutilsMetaFinder.find_distributions = staticmethod(discover)",
                       "DistutilsMetaFinder.__getattr__ = lambda self, name: discover"):
            with self.subTest(target=target):
                script = code + hook + target + "\nprint(recursion_core.__version__)"
                self.assertEqual(self.probe("-c", script, forbidden=()).split()[-1], "7.8.9")

    def test_cli_help_does_not_load_rendering_or_json(self):
        code = ("from recursion_core.control import cli; "
                "raise SystemExit(cli.main(['--help'], None))")
        self.assertIn("recursion-control", self.probe("-c", code, forbidden=HEAVY + ("json",)))

    def test_lazy_cli_exports_keep_their_identity(self):
        import argparse
        import json
        from recursion_core.control import cli
        from recursion_core.tui import protocol

        for obj in (argparse, json, protocol.list_all_runs, protocol.answer_conditions):
            self.assertIn(obj.__name__, dir(cli))
            self.assertIs(getattr(cli, obj.__name__), obj)
        with self.assertRaises(AttributeError):
            getattr(cli, "no_such_attribute")


if __name__ == "__main__":
    unittest.main()
