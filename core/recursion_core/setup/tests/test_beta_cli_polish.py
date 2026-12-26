"""Beta launcher, cross-OS doctor, and recovery contracts."""

import argparse
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

import recursion_core
from recursion_core import _entrypoints as entry
from recursion_core import _native
from recursion_core.control import recovery
from recursion_core.daemon import _crossos_plugins, crossos_runtime
from recursion_core.events import db
from recursion_core.plugin_security import Refused, signing


def _child(*args):
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[3]))
    flags = ["-X", "gil=0"] if sys._xoptions.get("gil") == "0" else []
    return subprocess.run(
        [sys.executable, *flags, "-X", "utf8", "-B", "-P", *args],
        env=env, capture_output=True, text=True, encoding="utf-8", timeout=60,
    )


def _cli(*args, prog="recursiond"):
    out, err = io.StringIO(), io.StringIO()
    with (mock.patch.object(sys, "argv", [prog, *args]),
          contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
        status = entry.main()
    return status, out.getvalue(), err.getvalue()


class LauncherTests(unittest.TestCase):
    def test_module_version(self):
        result = _child("-m", "recursion_core", "--version")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual(result.stdout, recursion_core.__version__ + "\n")

    def test_module_version_keeps_sqlite_and_crypto_cold(self):
        result = _child("-S", "-v", "-m", "recursion_core", "--version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            result.stdout,
            (recursion_core.__version__ + "\n", recursion_core.UNKNOWN_VERSION + "\n"),
        )
        self.assertIn("import 'recursion_core._entrypoints'", result.stderr)
        self.assertNotRegex(result.stderr, r"(?m)^import '(sqlite3|ctypes|cryptography)[.']")

    def test_module_help_keeps_network_and_crypto_cold(self):
        # Trace the real -m invocation, including imports that might be undone before exit.
        result = _child("-S", "-v", "-m", "recursion_core", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("usage: recursiond "), result.stdout)
        self.assertIn("import 'recursion_core._entrypoints'", result.stderr)
        self.assertNotRegex(result.stderr, r"(?m)^import '(socket|ctypes|cryptography)[.']")

    def test_plain_imports_stay_cold_and_silent(self):
        for module in ("recursion_core", "recursion_core.__main__"):
            with self.subTest(module=module):
                result = _child("-S", "-c", f"import sys, {module}\n"
                                "print(sorted({'socket', 'ctypes', 'cryptography', 'sqlite3'} & sys.modules.keys()))")
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                self.assertEqual(result.stdout, "[]\n")

    def test_help_uses_the_current_launcher_name(self):
        for name in ("recursion", "recursion.exe", "bin/Recursion-Script.py", "recursiond", "python"):
            with self.subTest(name=name):
                status, output, err = _cli("--help", prog=name)
                self.assertEqual((status, err), (0, ""))
                expected = "recursiond" if name in ("recursiond", "python") else "recursion"
                self.assertTrue(output.startswith(f"usage: {expected} "), output)
                for phrase in ("Linux only: systemd", "Windows, macOS and Linux", "local-doctor", "local-serve"):
                    self.assertIn(phrase, " ".join(output.split()))

    @mock.patch.object(entry, "_linux", return_value=False)
    def test_crossos_subcommand_help_keeps_the_alias(self, _linux):
        for command in ("serve", "doctor", "local-doctor", "local-serve"):
            with self.subTest(command=command):
                status, output, err = _cli(command, "--help", prog="recursion.exe")
                self.assertEqual((status, err), (0, ""))
                self.assertTrue(output.startswith(f"usage: recursion {command} "), output)
                if command.endswith("doctor"):
                    self.assertIn("--show-native", output)


class WalGuidanceTests(unittest.TestCase):
    def test_refusal_identifies_the_right_interpreter(self):
        prefix = (" Recursion does not open its stores with it. " + db.sqlite_wal_will_do()
                  + " Check the daemon's interpreter")
        for platform, name, sysname in (
            ("win32", "nt", "Windows"),
            ("darwin", "posix", "Darwin"),
            ("linux", "posix", "Linux"),
        ):
            with (self.subTest(platform=platform), mock.patch.object(db.os, "name", name),
                  mock.patch.object(db.os, "uname", create=True, return_value=SimpleNamespace(sysname=sysname)),
                  mock.patch.object(db.sqlite3, "sqlite_version", "3.50.4")):
                message = db.sqlite_wal_refusal()
                self.assertIn("SQLite 3.50.4", message)
                if platform == "linux":
                    source = ', the first word of ExecStart in "systemctl --user cat recursion-daemon.service"'
                    self.assertIn(prefix + source, message)
                else:
                    self.assertIn(prefix + " (the Python used to start Recursion)", message)
                    self.assertNotIn("systemctl", message)
                    self.assertNotIn("ExecStart", message)

    def test_recovery_uses_a_portable_doctor_command(self):
        code = "store_sqlite_wal_bug"
        steps = recovery.CATALOGUE[code][2]
        self.assertIn("K1", steps)
        self.assertNotIn("K6", steps)
        text = recovery.render_answer({"code": code})
        self.assertIn("repaired SQLite", text)
        self.assertIn("recursiond --human doctor", text)
        self.assertNotIn("journalctl", text)


class NativeDoctorTests(unittest.TestCase):
    def setUp(self):
        # Exercise the local dispatcher on every host, even on a Linux CI runner.
        self.enterContext(mock.patch.object(entry, "_linux", return_value=False))
        self.enterContext(mock.patch.dict(os.environ, RECURSION_NATIVE="0"))
        self.enterContext(mock.patch.object(db.sqlite3, "sqlite_version", "3.53.1"))
        self.enterContext(mock.patch.object(db.sqlite3, "sqlite_version_info", (3, 53, 1)))
        desktop = self.enterContext(mock.patch.object(crossos_runtime, "HostDesktopBackend"))
        desktop.return_value.capabilities.return_value = {"desktop_backend": "headless", "display_available": False}

    def test_fallback_is_optional_and_preserves_readiness(self):
        for command in ("doctor", "local-doctor"):
            with self.subTest(command=command):
                with mock.patch.object(_native, "probe", side_effect=AssertionError("unexpected probe")):
                    status, out, err = _cli(command, "--json")
                self.assertEqual((status, err), (0, ""))
                plain = json.loads(out)
                self.assertNotIn("native", plain)
                self.assertNotIn("native.accelerator", [row["id"] for row in plain["checks"]])

                status, out, err = _cli(command, "--show-native", "--json")
                self.assertEqual((status, err), (0, ""))
                report = json.loads(out)
                self.assertIs(report["ok"], True)
                native = report["native"]
                self.assertEqual(native["module"], "csl_recursion_native")
                self.assertIs(native["loaded"], False)
                self.assertIs(native["disabled"], True)
                self.assertEqual(report["checks"][:-1], plain["checks"])
                row = report["checks"][-1]
                self.assertEqual((row["id"], row["state"], row["data"]), ("native.accelerator", "fallback", native))

    def test_human_rendering_includes_the_probe_once(self):
        for args in (("doctor", "--show-native"), ("--human", "doctor", "--show-native", "--json")):
            with self.subTest(args=args):
                status, text, err = _cli(*args)
                self.assertEqual((status, err), (0, ""))
                self.assertEqual(text.count("native.accelerator:"), 1)
                self.assertIn("native.accelerator: fallback  module=csl_recursion_native build_tag=", text)

    def test_loaded_accelerator_does_not_mask_a_storage_failure(self):
        with (mock.patch.dict(os.environ, RECURSION_NATIVE="1"), mock.patch.object(_native, "probe", return_value=object()),
              mock.patch.object(db.sqlite3, "sqlite_version", "3.45.1")):
            status, out, err = _cli("local-doctor", "--show-native", "--json")
        self.assertEqual((status, err), (1, ""))
        report = json.loads(out)
        self.assertIs(report["ok"], False)
        self.assertIs(report["native"]["loaded"], True)
        states = {row["id"]: row["state"] for row in report["checks"]}
        self.assertEqual((states["storage.sqlite"], states["native.accelerator"]), ("fail", "ok"))

    def test_subcommand_table_forwards_native_with_paths(self):
        parser = argparse.ArgumentParser()
        entry._configure_local_doctor(parser)
        argv = ["--json", "--show-native", "--state-dir", "state", "--runtime-dir", "runtime"]
        with mock.patch.object(entry, "_local_doctor", return_value=0) as run:
            entry._handle_local_doctor(parser.parse_args(argv))
        run.assert_called_once_with(argv)


class PluginRefusalTests(unittest.TestCase):
    def test_missing_cryptography_gives_the_install_command(self):
        # Resolve the real backend in a fresh interpreter so the cached choice cannot leak.
        result = _child("-S", "-c", """
import json, sys
sys.modules["cryptography"] = None
from recursion_core.daemon._crossos_plugins import load_crossos_signed_plugins
from recursion_core.plugin_security import Refused
try:
    load_crossos_signed_plugins("unused", require_free_threaded=False)
except Refused as exc:
    print(json.dumps([exc.code, exc.detail, sys.executable]))
""")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        code, detail, executable = json.loads(result.stdout)
        self.assertEqual(code, "plugin_verification_unavailable")
        self.assertIsInstance(detail, str)
        expected = f'"{executable}"' if any(c.isspace() for c in executable) else executable
        self.assertIn(f'Run {expected} -m pip install "cryptography>=43"', detail)
        self.assertNotIn("0.1.0b1", detail)

        for executable, expected in (
            (r"C:\Program Files\Python313\python.exe", r'"C:\Program Files\Python313\python.exe"'),
            ("/opt/python\tbin/python", '"/opt/python\tbin/python"'),
            ("/usr/bin/python3", "/usr/bin/python3"),
            ("", "<the Python that runs Recursion>"),
        ):
            with (self.subTest(executable=executable), mock.patch.object(sys, "executable", executable),
                  mock.patch.object(signing, "backend_available", return_value=False),
                  mock.patch.object(signing, "unavailable_reason", return_value=None)):
                with self.assertRaises(Refused) as caught:
                    _crossos_plugins.load_crossos_signed_plugins("unused", require_free_threaded=False)
                self.assertEqual(caught.exception.code, "plugin_verification_unavailable")
                self.assertEqual(
                    caught.exception.detail,
                    f'cryptography missing. Run {expected} -m pip install "cryptography>=43"',
                )

    def test_typed_failure_survives_verification_refusal(self):
        reason = "verifier_self_test_failed"
        with (mock.patch.object(signing, "backend_available", return_value=False),
              mock.patch.object(signing, "unavailable_reason", return_value=reason),
              self.assertRaises(Refused) as caught):
            _crossos_plugins.load_crossos_signed_plugins("unused", require_free_threaded=False)
        self.assertEqual(caught.exception.code, "plugin_verification_unavailable")
        self.assertEqual(caught.exception.detail, reason)

    def test_verification_recovery_uses_the_same_python_for_install_and_backend_check(self):
        hint = recovery.lookup("plugin_verification_unavailable")
        self.assertEqual(hint["audience_hint"], "operator")
        steps = "\n".join(hint["next_steps"])
        self.assertIn('<the Python that runs Recursion> -m pip install "cryptography>=43"', steps)
        self.assertIn("from recursion_core.plugin_security import signing; print(signing.backend_report())", steps)
        self.assertNotIn("0.1.0b1", steps)
        self.assertNotIn("recursion doctor", steps)


if __name__ == "__main__":
    unittest.main()
