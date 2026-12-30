"""Standalone offline regressions for the beta wheel matrix CLI."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import subprocess
import sys
import sysconfig
import tempfile
import time
import tomllib
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(os.path.realpath(__file__)).parents[1]
TOOL = ROOT / "tools" / "check_beta_wheel_matrix.py"
sys.path.insert(0, str(TOOL.parent))
try:
    import check_beta_wheel_matrix as matrix
finally:
    sys.path.pop(0)

beta = matrix.beta
REPORT_KEYS = {"ok", "error", "cells", "wheel", "sha256", "version"}
CELL_KEYS = {
    "python", "utf8_mode", "ok", "error", "scripts", "platform", "python_version",
    "gil_enabled", "install_method", "daemon_contract", "optional_extras_absent",
    "version", "import_in_venv",
}
SCRIPTS = {"recursion", "recursiond", "recursion-control"}
VERSION = "0.1.0b1"


class MatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = matrix.cleanroom()
        cls.addClassCleanup(folder.cleanup)
        cls.root = Path(folder.name)
        cls.scratch = cls.root / "scratch"
        cls.scratch.mkdir()
        with (ROOT / "pyproject.toml").open("rb") as stream:
            cls.config = tomllib.load(stream)
        beta.build_stdlib(ROOT, cls.root, cls.config)
        cls.wheel, = cls.root.glob("*.whl")
        cls.digest = hashlib.sha256(cls.wheel.read_bytes()).hexdigest()
        cls.info = beta._stem(cls.config["project"]) + ".dist-info"
        with zipfile.ZipFile(cls.wheel) as archive:
            cls.files = {k: archive.read(k) for k in archive.namelist() if k != cls.info + "/RECORD"}
        matrix.run([sys.executable, "-B", "-m", "venv", "--without-pip", cls.root / "venv"],
                   cls.root, beta._clean_env(), "pip-free host")
        cls.bare_python = str(beta._executable(cls.root, "python"))

    def cli(self, *args, success=False):
        # Deliberately offer the checkout and an ambient UTF-8 override.
        env = dict(os.environ, PYTHONPATH=str(ROOT / "core"), PYTHONUTF8="1",
                   PYTHONDONTWRITEBYTECODE="1", TMPDIR=str(self.scratch),
                   TMP=str(self.scratch), TEMP=str(self.scratch))
        command = [sys.executable, "-B", "-X", "utf8" if sys.flags.utf8_mode else "utf8=0"]
        if "gil" in sys._xoptions:
            command.extend(["-X", "gil=" + str(sys._xoptions["gil"])])
        result = matrix.run([*command, TOOL, "--json", *args], self.root, env, "matrix CLI",
                            expected=0 if success else 1)
        self.assertEqual(list(self.scratch.iterdir()), [], "cleanroom leaked")
        self.assertEqual(result.returncode, 0 if success else 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        report = json.loads(result.stdout)
        self.assertEqual(result.stdout, json.dumps(report, sort_keys=True) + "\n")
        self.assertEqual(set(report), REPORT_KEYS)
        self.assertIs(report["ok"], success)
        for cell in report["cells"]:
            self.assertEqual(set(cell), CELL_KEYS)
        return report

    def check_pair(self, cells, exe):
        self.assertEqual([(c["python"], c["utf8_mode"]) for c in cells], [(exe, 1), (exe, 0)])
        # Cells start without the caller's -X gil or PYTHON_GIL override.
        query = "import sys; print(int(getattr(sys, '_is_gil_enabled', lambda: True)()))"
        default = matrix.run([exe, "-B", "-s", "-c", query], self.root, beta._clean_env(), "GIL")
        gil_enabled = bool(int(default.stdout))
        contract = "local_runtime"
        if sys.platform.startswith("linux"):
            capable = (sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14)
                       and sysconfig.get_config_var("Py_GIL_DISABLED"))
            contract = "linux_free_threaded" if capable else "build_not_free_threaded"
        for cell in cells:
            self.assertTrue(cell["ok"], cell)
            self.assertIsNone(cell["error"])
            self.assertEqual(cell["version"], VERSION)
            self.assertEqual(cell["platform"], sys.platform)
            self.assertEqual(cell["python_version"], platform.python_version())
            self.assertEqual(cell["daemon_contract"], contract)
            self.assertIs(cell["gil_enabled"], gil_enabled)
            self.assertIs(cell["optional_extras_absent"], True)
            self.assertIs(cell["import_in_venv"], True)
            self.assertIn(cell["install_method"], {"pip", "stdlib"})
            self.assertEqual(cell["scripts"], {
                name: {"help": 0, "version": 0, "invalid": 2} for name in SCRIPTS
            })

    def test_default_python_both_modes_and_receipt(self):
        report = self.cli("--wheel", self.wheel, "--require-built-wheel", success=True)
        self.assertEqual(report["wheel"], "csl_recursion-0.1.0b1-py3-none-any.whl")
        self.assertEqual(report["version"], VERSION)
        self.assertEqual(report["sha256"], self.digest)
        self.assertIsNone(report["error"])
        self.check_pair(report["cells"], sys.executable)

    def test_bad_interpreter_then_pip_free_python(self):
        exe = self.bare_python
        missing = str(self.root / "no-such-interpreter")
        report = matrix.verify(self.wheel, [missing, exe])
        self.assertIs(report["ok"], False)
        self.assertEqual(report["sha256"], self.digest)
        self.assertIsNone(report["error"])
        cells = report["cells"]
        self.assertEqual(len(cells), 4)
        for cell, mode in zip(cells[:2], (1, 0)):
            self.assertEqual((cell["python"], cell["utf8_mode"]), (missing, mode))
            self.assertIs(cell["ok"], False)
            self.assertIn("interpreter", cell["error"])
            self.assertIsNone(cell["install_method"])
            self.assertEqual(cell["scripts"], {})
        self.check_pair(cells[2:], exe)
        self.assertEqual([c["install_method"] for c in cells[2:]], ["stdlib", "stdlib"])

    def changed(self, name, data):
        target = self.root / "changed" / self.wheel.name
        target.parent.mkdir(exist_ok=True)
        # Rebuild RECORD so a digest failure cannot mask a missing policy check.
        beta._write_wheel(target, self.info, {**self.files, name: data})
        return target

    def rejected(self, wheel, message):
        report = matrix.verify(wheel, [])
        self.assertIs(report["ok"], False)
        self.assertEqual(report["cells"], [])
        self.assertIn(message, report["error"])
        self.assertEqual(report["sha256"], hashlib.sha256(wheel.read_bytes()).hexdigest())

    def test_binary_members(self):
        for ext in (".pyd", ".so", ".DLL", ".dylib"):
            with self.subTest(ext=ext):
                self.rejected(self.changed("recursion_core/native" + ext, b"binary"), "binary wheel member")

    def test_private_and_staged_members(self):
        for name in ("recursion_core/.env", "recursion_core/approvals/soundgate.py"):
            with self.subTest(name=name):
                self.rejected(self.changed(name, b""), "excluded wheel member")

    def test_metadata_tampering(self):
        key = self.info + "/METADATA"
        raw = self.files[key]
        for field, old, new in (
            ("Version", b"Version: 0.1.0b1", b"Version: 9.9.9"),
            ("Requires-Dist", b"\n\n", b"\nRequires-Dist: evil-pkg\n\n"),
            ("Requires-Dist", b"cryptography>=43", b"cryptography>=42"),
            ("Provides-Extra", b"Provides-Extra: plugins", b"Provides-Extra: other"),
            ("License-Expression", b"License-Expression: Apache-2.0", b"License-Expression: MIT"),
        ):
            with self.subTest(field=field, value=new):
                self.assertIn(old, raw)
                wheel = self.changed(key, raw.replace(old, new, 1))
                message = "METADATA " + field
                with self.assertRaisesRegex(ValueError, message):
                    matrix.inspect_wheel(wheel, self.config)
                self.rejected(wheel, message)

    def test_equivalent_extra_marker(self):
        key = self.info + "/METADATA"
        raw = self.files[key]
        changed = raw.replace(b" ; extra == 'plugins'", b';\n extra=="plugins"')
        self.assertNotEqual(raw, changed)
        matrix.inspect_wheel(self.changed(key, changed), self.config)

    def test_wrong_tags(self):
        wrong = self.root / self.wheel.name.replace("py3-none-any", "py3-none-win_amd64")
        wrong.write_bytes(self.wheel.read_bytes())
        self.rejected(wrong, "tag")
        key = self.info + "/WHEEL"
        raw = self.files[key]
        self.rejected(self.changed(key, raw.replace(b"py3-none-any", b"py2-none-any")), "WHEEL Tag")

    def test_missing_wheel_never_builds_a_replacement(self):
        for args in ([], ["--wheel", self.root / "missing.whl"]):
            with self.subTest(args=args):
                report = self.cli("--require-built-wheel", *args)
                self.assertIn("required", report["error"])
                self.assertIsNone(report["sha256"])
                self.assertEqual(report["cells"], [])

    def test_script_failure_in_installed_cell(self):
        wheel = self.changed("recursion_core/_entrypoints.py", b"def main(): return 7\n")
        cell = matrix.check_cell(self.bare_python, 1, wheel, VERSION)
        self.assertFalse(cell["ok"])
        self.assertTrue(cell["import_in_venv"])
        self.assertEqual(cell["error"], "recursion --version exited 7, expected 0")
        self.assertEqual(cell["scripts"], {})

    def test_probe_rejects_even_caught_network_attempts(self):
        key = "recursion_core/__init__.py"
        attempt = b"""
import sys
try:
    sys.audit("socket.connect", None, ("192.0.2.1", 80))
except RuntimeError:
    pass
"""
        cell = matrix.check_cell(self.bare_python, 0, self.changed(key, self.files[key] + attempt), VERSION)
        self.assertFalse(cell["ok"])
        self.assertEqual(cell["error"], "runtime probe exited 1, expected 0")
        self.assertFalse(cell["import_in_venv"])

    def test_timeout_cleans_up_cell(self):
        launch = matrix.run

        def timeout(argv, cwd, env, label):
            self.assertNotIn("PYTHONUTF8", env)
            self.assertNotIn("PYTHONPATH", env)
            self.assertEqual(env["PYTHONNOUSERSITE"], "1")
            self.assertEqual(list(cwd.iterdir()), [])
            self.assertFalse(cwd.is_relative_to(ROOT))
            return launch([sys.executable, "-c", "import time; time.sleep(15)"],
                          cwd, env, label, timeout=0.1)

        with mock.patch.object(tempfile, "tempdir", str(self.scratch)), \
                mock.patch.object(matrix, "run", side_effect=timeout) as call:
            cell = matrix.check_cell(sys.executable, 0, self.wheel, VERSION)
        call.assert_called_once()
        self.assertFalse(cell["ok"])
        self.assertIn("timed out", cell["error"])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_timeout_kills_tree_with_inherited_streams(self):
        sleeper = """
import os, sys, time
from pathlib import Path
print("ready", flush=True)
print("ready", file=sys.stderr, flush=True)
Path("grandchild").write_text(str(os.getpid()), encoding="ascii")
time.sleep(15)
"""
        parent = """
import os, subprocess, sys, time
from pathlib import Path
Path("child").write_text(str(os.getpid()), encoding="ascii")
subprocess.Popen([sys.executable, "-B", "-c", sys.argv[1]], stdout=sys.stdout, stderr=sys.stderr)
time.sleep(15)
"""
        command = [sys.executable, "-B", "-c", parent, sleeper]
        start = time.monotonic()
        with self.assertRaisesRegex(ValueError, "tree timed out"):
            matrix.run(command, self.root, beta._clean_env(), "tree", timeout=1.5)
        self.assertLess(time.monotonic() - start, 5)
        pids = [int((self.root / name).read_text("ascii")) for name in ("child", "grandchild")]
        self.assertNotEqual(*pids)
        for pid in pids:
            while self.running(pid) and time.monotonic() - start < 5:
                time.sleep(0.02)
            self.assertFalse(self.running(pid), f"process {pid} survived timeout")

    @staticmethod
    def running(pid):
        if os.name == "nt":
            import _winapi
            try:
                handle = _winapi.OpenProcess(0x100000, False, pid)  # SYNCHRONIZE
            except OSError as exc:
                if exc.winerror == 87:  # PID no longer exists.
                    return False
                raise
            try:
                return _winapi.WaitForSingleObject(handle, 0) != 0
            finally:
                _winapi.CloseHandle(handle)
        try:
            os.kill(pid, 0)
            if sys.platform.startswith("linux"):
                # An orphan can await collection by PID 1 in a container.
                stat = Path(f"/proc/{pid}/stat").read_bytes()
                return stat.rsplit(b") ", 1)[1][:1] != b"Z"
            return True
        except (ProcessLookupError, FileNotFoundError):
            return False


if __name__ == "__main__":
    unittest.main()
