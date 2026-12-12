"""Day-1 track A (CSL-238): the first-run surface a new user meets, on Linux and off it.

* ``recursiond doctor`` has a live ``backend.cryptography`` row, and both it and ``store.ledger`` name the
  ``cryptography`` package itself (``cryptography>=50.0.2``), never an unpublished distribution extra.
* Off Linux, ``recursiond tui --help`` / ``-h`` / ``--version`` and ``recursiond serve --help`` / ``-h`` print;
  every other command is still refused ``platform_unsupported``.
* ``recursiond --help`` and ``recursion-control --help`` list ``--version``; ``recursion-control`` answers
  ``--help`` before its API factory runs.
* Off Linux, the password database and linger probes answer instead of raising on a missing ``pwd`` or
  ``os.geteuid``.
* The linger refusal and the attended tool's docstring name an operator step, not an internal role.

Each case sets the platform it needs itself, so the file gives the same answers on a Linux host and in
child_env's simulated-Windows run. No daemon, engine, socket or network is used.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import sys
import types
import unittest
from unittest import mock

import recursion_core
from recursion_core import _entrypoints as entry
from recursion_core.control import cli
from recursion_core.control import tui as tui_entry
from recursion_core.hostos import LinuxHooks
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused
from recursion_core.setup import doctor
from recursion_core.setup import import_ as import_mod
from recursion_core.setup import observe

PACKAGE = pathlib.Path(recursion_core.__file__).resolve().parent
CRYPTO_STEP = '`python3 -m pip install "cryptography>=50.0.2"`'
UNPUBLISHED_EXTRA = "csl-recursion[plugins]"
_MISSING = object()


def _main(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = entry.main(argv)
    return code, out.getvalue(), err.getvalue()


def _source_lines(relative: str) -> list:
    return (PACKAGE / relative).read_text(encoding="utf-8").splitlines()


@contextlib.contextmanager
def _without_geteuid():
    """``os.geteuid`` absent, as on Windows; restored afterwards when this host had it."""

    saved = os.__dict__.get("geteuid", _MISSING)
    if saved is not _MISSING:
        del os.geteuid
    try:
        yield
    finally:
        if saved is not _MISSING:
            os.geteuid = saved


class _Backend:
    """Patch the signature backend's two answers the doctor reads."""

    def __init__(self, available: bool, reason=None):
        self._patches = (mock.patch.object(signing, "backend_available", return_value=available),
                         mock.patch.object(signing, "unavailable_reason", return_value=reason))

    def __enter__(self):
        for patch in self._patches:
            patch.start()
        return self

    def __exit__(self, *exc):
        for patch in reversed(self._patches):
            patch.stop()
        return False


class DoctorCryptographyRowTests(unittest.TestCase):
    def test_the_row_is_live_only_and_a_probe_map_does_not_invent_it(self):
        self.assertIn("backend.cryptography", doctor._LIVE)
        self.assertIn("backend.cryptography", doctor._LIVE_ONLY_IDS)
        self.assertNotIn("backend.cryptography", doctor._IDS)
        probes = {check_id: (lambda: doctor._body("ok", "probed")) for check_id in doctor._IDS}
        ids = [row["id"] for row in doctor.run(probes)["checks"]]
        self.assertNotIn("backend.cryptography", ids)

    def test_a_live_run_reports_the_row(self):
        with mock.patch.object(doctor, "_IDS", ()), \
                mock.patch.object(doctor, "_LIVE_ONLY_IDS", ("backend.cryptography",)), \
                _Backend(False):
            report = doctor.run(None)
        self.assertEqual(["backend.cryptography"], [row["id"] for row in report["checks"]])
        self.assertEqual("fail", report["checks"][0]["state"])
        self.assertEqual(1, doctor.exit_code(report))

    def test_a_missing_package_names_cryptography_itself(self):
        with _Backend(False):
            row = doctor._probe_crypto_backend()
        self.assertEqual("fail", row["state"])
        self.assertEqual("signature_backend_unavailable: cryptography package is not installed", row["detail"])
        self.assertIn(CRYPTO_STEP, row["fix"])
        self.assertNotIn(UNPUBLISHED_EXTRA, row["fix"])

    def test_another_refusal_points_at_the_setting(self):
        with _Backend(False, "backend_refused_by_setting"):
            row = doctor._probe_crypto_backend()
        self.assertEqual("fail", row["state"])
        self.assertIn("backend_refused_by_setting", row["detail"])
        self.assertIn("crypto.verifier_backend", row["fix"])
        self.assertNotIn("pip install", row["fix"])

    def test_an_available_backend_is_ok(self):
        with _Backend(True):
            row = doctor._probe_crypto_backend()
        self.assertEqual(("ok", None), (row["state"], row["fix"]))

    def test_a_missing_ledger_without_the_package_names_cryptography(self):
        def probe(available, reason=None, code="ledger_missing"):
            with _Backend(available, reason), \
                    mock.patch.object(doctor, "_state_store_dir", return_value=str(PACKAGE / "no-such-store")), \
                    mock.patch.object(doctor, "_denied", return_value=False), \
                    mock.patch("recursion_core.plugin_security.stores.check_store",
                               side_effect=Refused(code, "not there")):
                return doctor._probe_store(doctor._LEDGER_FILE, "magic")

        row = probe(False)
        self.assertEqual("fail", row["state"])
        self.assertIn(CRYPTO_STEP, row["fix"])
        self.assertIn("then run `recursiond install`", row["fix"])
        self.assertNotIn(UNPUBLISHED_EXTRA, row["fix"])
        self.assertIn("crypto.verifier_backend", probe(False, "backend_refused_by_setting")["fix"])
        installer = "the installer creates this store; run `recursiond install`"
        self.assertEqual(installer, probe(True)["fix"])
        self.assertEqual(installer, probe(False, code="store_unreadable")["fix"])

    def test_the_doctor_never_names_the_unpublished_extra(self):
        self.assertNotIn(UNPUBLISHED_EXTRA, (PACKAGE / "setup" / "doctor.py").read_text(encoding="utf-8"))


class OffLinuxHelpTests(unittest.TestCase):
    def _off_linux(self, argv):
        with mock.patch.object(entry, "_linux", return_value=False), \
                mock.patch.object(tui_entry, "SocketAPI", side_effect=AssertionError("factory called")), \
                mock.patch.object(tui_entry.settings_file, "load", side_effect=AssertionError("settings read")), \
                mock.patch.object(tui_entry.term, "main", side_effect=AssertionError("terminal touched")), \
                mock.patch("os.execv", side_effect=AssertionError("execv called")):
            return _main(argv)

    def test_tui_help_and_version_print_off_linux(self):
        for flag in ("--help", "-h"):
            with self.subTest(flag=flag):
                code, out, err = self._off_linux(["tui", flag])
                self.assertEqual((code, err), (0, ""))
                self.assertTrue(out.startswith(tui_entry.term.USAGE), out)
        self.assertEqual((0, recursion_core.__version__ + "\n", ""), self._off_linux(["tui", "--version"]))

    def test_serve_help_prints_off_linux_and_starts_nothing(self):
        for flag in ("--help", "-h"):
            with self.subTest(flag=flag):
                code, out, err = self._off_linux(["serve", flag])
                self.assertEqual((code, err), (0, ""))
                self.assertTrue(out.startswith("usage: recursiond serve"), out)
                self.assertIn("on Linux", out)

    def test_everything_else_is_still_refused_off_linux(self):
        for argv in (["tui"], ["tui", "--plain"], ["tui", "--help", "x"], ["serve"], ["serve", "--help", "x"],
                     ["install", "--help"], ["doctor"]):
            with self.subTest(argv=argv):
                code, out, _ = self._off_linux(argv)
                self.assertEqual(1, code)
                self.assertEqual("platform_unsupported", json.loads(out)["code"])

    def test_top_level_help_lists_version(self):
        code, out, _ = self._off_linux(["--help"])
        self.assertEqual(0, code)
        self.assertIn("--version", out)


class ControlHelpTests(unittest.TestCase):
    def _run(self, argv):
        factory = mock.Mock(side_effect=AssertionError("factory called"))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.run(argv, factory)
        factory.assert_not_called()
        return code, out.getvalue(), err.getvalue()

    def test_help_lists_version_before_the_factory(self):
        for flag in ("--help", "-h"):
            with self.subTest(flag=flag):
                code, out, _ = self._run([flag])
                self.assertEqual(0, code)
                self.assertIn("usage: recursion-control", out)
                self.assertIn("--version", out)

    def test_a_command_help_is_answered_before_the_factory(self):
        code, out, _ = self._run(["list", "--help"])
        self.assertEqual(0, code)
        self.assertIn("recursion-control list", out)

    def test_version_is_answered_before_the_factory(self):
        self.assertEqual((0, recursion_core.__version__ + "\n", ""), self._run(["--version"]))

    def test_version_after_a_command_stays_a_usage_error(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(cli.EXIT_USAGE, cli.main(["list", "--version"], None, out=io.StringIO(), err=err))
        self.assertIn("usage error", err.getvalue())


class OffLinuxAccountProbeTests(unittest.TestCase):
    def test_no_pwd_module_gives_no_home(self):
        with mock.patch.dict(sys.modules, {"pwd": None}):
            self.assertIsNone(doctor._account_home())
            self.assertEqual("", import_mod._passwd_home())
            self.assertEqual("", observe._passwd_home())

    def test_no_geteuid_gives_no_home_and_never_asks_the_database(self):
        fake_pwd = types.ModuleType("pwd")
        fake_pwd.getpwuid = mock.Mock(side_effect=AssertionError("password database asked"))
        with mock.patch.dict(sys.modules, {"pwd": fake_pwd}), _without_geteuid():
            self.assertIsNone(doctor._account_home())
            self.assertEqual("", import_mod._passwd_home())
            self.assertEqual("", observe._passwd_home())
        fake_pwd.getpwuid.assert_not_called()

    def test_the_unit_probe_reports_no_home_instead_of_raising(self):
        with mock.patch.dict(sys.modules, {"pwd": None}), _without_geteuid():
            row = doctor._probe_unit()
        self.assertEqual(("unknown", "the password database gives no home for this user"),
                         (row["state"], row["detail"]))

    def test_linger_is_not_asked_off_linux(self):
        with mock.patch.object(sys, "platform", "win32"), \
                mock.patch("getpass.getuser", side_effect=AssertionError("account asked")):
            row = doctor._probe_linger()
        self.assertEqual(("unknown", "linger is Linux-only (this system is win32)"), (row["state"], row["detail"]))


class WordingTests(unittest.TestCase):
    def test_the_linger_refusal_names_the_operator_step(self):
        answer = types.SimpleNamespace(stdout="no\n")
        with self.assertRaises(RuntimeError) as caught:
            LinuxHooks().check_operator("op1", call=lambda *_args, **_kwargs: answer)
        text = str(caught.exception)
        self.assertEqual("Linger=yes required for operator op1; run loginctl enable-linger op1", text)
        self.assertNotIn("founder", text.lower())

    def test_the_attended_tool_docstring_names_the_operator(self):
        lines = _source_lines("routes/tools/attended_codex.py")
        self.assertTrue(lines[0].startswith('"""Operator-attended Codex tool'), lines[0])
        self.assertTrue(lines[15].startswith("The operator-attended run of the driver"), lines[15])
        docstring_end = next(index for index, line in enumerate(lines[1:], 1) if line.rstrip().endswith('"""'))
        self.assertEqual([], [line for line in lines[:docstring_end + 1] if "founder" in line.lower()])

    def test_the_stop_row_stays_provisional(self):
        text = (PACKAGE / "control" / "scopes.py").read_text(encoding="utf-8")
        self.assertIn('"Who may Stop" freezes it (PROVISIONAL, the', text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
