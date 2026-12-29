"""Exercise the beta wheel's installed commands offline, outside the checkout."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
VERSION = "0.1.0b1"
# The daemon console script is published as recursiond.
COMMANDS = ("recursion", "recursiond", "recursion-control")
HEAVY = {
    "ctypes", "sqlite3", "ssl", "http.client", "urllib.request",
    "socket", "multiprocessing", "cryptography",
}


def _packaging_tool():
    path = REPO / "tools" / "check_beta_packaging.py"
    spec = importlib.util.spec_from_file_location("check_beta_packaging", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Install the probe in this venv only. Unlike the packaging gate's loopback
# guard, forbid even socket creation and keep _socket out of the probe.
# Save attempts even if the application catches the exception. Snapshot the
# module table before importing anything to serialize the report.
PROBE = r"""
import atexit
import os
import sys

events = []

def audit(event, args):
    if event.startswith("socket."):
        events.append(event)
        raise RuntimeError("unexpected socket operation: " + event)

sys.addaudithook(audit)
started_cold = "recursion_core" not in sys.modules

@atexit.register
def report():
    modules = sorted(sys.modules)
    package = sys.modules.get("recursion_core")
    import json
    with open(os.environ["BETA_REPORT"], "w", encoding="ascii") as stream:
        json.dump({
            "cold": started_cold,
            "modules": modules,
            "events": events,
            "origin": getattr(package, "__file__", None),
            "venv": sys.prefix,
            "utf8": sys.flags.utf8_mode,
            "stdout": [sys.stdout.encoding, sys.stdout.errors],
            "stderr": sys.stderr.encoding,
        }, stream)
"""

IMPORT = """
import recursion_core
print(recursion_core.__version__)
import importlib.metadata
import importlib.util
print(importlib.metadata.version("csl-recursion"))
for extra in ("cryptography", "csl_recursion_native"):
    if importlib.util.find_spec(extra) is not None:
        raise SystemExit("unexpected optional package: " + extra)
"""

MAIN = """
import sys
from recursion_core import _entrypoints
raise SystemExit(_entrypoints.main([sys.argv[1]]))
"""


class InstalledBetaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tool = _packaging_tool()
        tmp = Path(cls.enterClassContext(tempfile.TemporaryDirectory(prefix="beta-cli-"))).resolve()
        if tmp.is_relative_to(REPO):
            raise AssertionError("cleanroom must be outside the checkout")
        cls.cwd = tmp / "empty"
        cls.cwd.mkdir()
        with (REPO / "pyproject.toml").open("rb") as stream:
            config = tomllib.load(stream)
        archives, _ = tool._acquire(REPO, config, tmp, None, None, False)
        if archives.wheel.name != f"csl_recursion-{VERSION}-py3-none-any.whl":
            raise AssertionError(f"unexpected wheel: {archives.wheel.name}")

        cls.env = dict(tool._clean_env(), PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1",
                       PIP_DISABLE_PIP_VERSION_CHECK="1", NO_COLOR="1", LC_ALL="C", COLUMNS="100")
        if sys._xoptions.get("gil") == "0":
            cls.env["PYTHON_GIL"] = "0"
        tool._install(archives.wheel, tmp, cls.cwd, cls.env)
        cls.venv = tmp / "venv"
        cls.python = tool._executable(tmp, "python")
        cls.scripts = {name: tool._executable(tmp, name) for name in COMMANDS}
        locate = "import json, sysconfig; print(json.dumps(sysconfig.get_path('purelib')))"
        location = tool._run([cls.python, "-I", "-B", "-c", locate], cls.cwd, cls.env)
        cls.site = Path(json.loads(location.stdout)).resolve(strict=True)
        if not cls.site.is_relative_to(cls.venv):
            raise AssertionError(f"unexpected install directory: {cls.site}")
        # A base interpreter's sitecustomize.py can shadow one in the venv.
        # Load the probe when Python processes this venv's site-packages.
        (cls.site / "_beta_cli_probe.py").write_text(PROBE, encoding="ascii", newline="\n")
        (cls.site / "_beta_cli_probe.pth").write_text(
            "import _beta_cli_probe\n", encoding="ascii", newline="\n"
        )
        cls.report = tmp / "report.json"

    def _run(self, *args, narrow=False, status=0):
        self.report.unlink(missing_ok=True)
        env = dict(self.env, BETA_REPORT=str(self.report))
        if narrow:
            env["PYTHONIOENCODING"] = "ascii:strict"
            # pip's Windows .exe launcher contains a runnable __main__.py
            # zip. Run that same installed script with explicit Python flags.
            args = (self.python, "-X", "utf8=0", "-B", *args)
        result = subprocess.run(
            args, cwd=self.cwd, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=60,
        )
        output = result.stdout + result.stderr
        self.assertTrue(self.report.is_file(), f"missing startup probe report: {output!r}")
        report = json.loads(self.report.read_text(encoding="ascii"))
        self.assertEqual(report["events"], [])
        self.assertTrue(report["cold"])
        self.assertEqual(Path(report["venv"]).resolve(), self.venv)
        self.assertEqual(result.returncode, status, output)
        self.assertEqual(Path(report["origin"]).resolve(strict=True),
                         self.site / "recursion_core" / "__init__.py")
        if narrow:
            self.assertEqual(report["utf8"], 0)
            self.assertEqual(report["stdout"], ["ascii", "strict"])
            self.assertEqual(report["stderr"], "ascii")
            self.assertTrue(output.isascii(), output)
        for error in (b"Traceback", b"UnicodeEncodeError", b"UnicodeDecodeError"):
            self.assertNotIn(error, output)
        if status == 0:
            self.assertEqual(result.stderr, b"")
        else:
            self.assertEqual(result.stdout, b"")
        return result, set(report["modules"])

    def _check_help(self, name, stdout):
        self.assertTrue(stdout.startswith(f"usage: {name} ".encode("ascii")), stdout)
        commands = (b"list", b"status", b"stop") if name == "recursion-control" else (
            b"install", b"doctor", b"serve",
        )
        for token in (b"--help", b"--version", *commands):
            self.assertIn(token, stdout)

    def _check_commands(self, narrow):
        for name, script in self.scripts.items():
            with self.subTest(command=name, arg="--help"):
                result, _ = self._run(script, "--help", narrow=narrow)
                self._check_help(name, result.stdout)
            with self.subTest(command=name, arg="--version"):
                result, _ = self._run(script, "--version", narrow=narrow)
                self.assertEqual(result.stdout.splitlines(), [VERSION.encode("ascii")])
            for arg in ("unknown-command", "--bad-flag"):
                with self.subTest(command=name, arg=arg):
                    result, _ = self._run(script, arg, narrow=narrow, status=2)
                    self.assertIn(b"usage error:", result.stderr)
                    self.assertIn(arg.encode("ascii"), result.stderr)

    def test_installed_launchers(self):
        self._check_commands(narrow=False)

    def test_installed_launchers_ascii_strict(self):
        self._check_commands(narrow=True)

    def test_cold_package_and_distribution_without_extras(self):
        result, _ = self._run("-c", IMPORT, narrow=True)
        self.assertEqual(result.stdout.splitlines(), [VERSION.encode("ascii")] * 2)

    def test_cold_entrypoint_version(self):
        result, modules = self._run("-c", MAIN, "--version", narrow=True)
        self.assertEqual(result.stdout.splitlines(), [VERSION.encode("ascii")])
        self.assertIn("recursion_core._entrypoints", modules)
        self.assertEqual(HEAVY.intersection(modules), set())

    def test_cold_entrypoint_help(self):
        result, modules = self._run("-c", MAIN, "--help", narrow=True)
        self._check_help("recursiond", result.stdout)
        self.assertIn("recursion_core._entrypoints", modules)


if __name__ == "__main__":
    unittest.main()
