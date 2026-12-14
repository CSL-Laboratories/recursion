"""``recursiond install | upgrade | uninstall``: what each prints, and the interpreter checks."""

from __future__ import annotations

import contextlib
import errno
import inspect
import io
import json
import os
import socket
import subprocess
import sys
import sysconfig
import tempfile
import unittest
from unittest import mock

import recursion_core
from recursion_core import _entrypoints as entry
from recursion_core.control.commands import setup
from recursion_core.daemon_install import UNIT_NAME, Roots, service_fields
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401
from recursion_core.plugin_security.signing import backend_available

PY = "/opt/recursion/venv/bin/python3.14t"
PY_NEXT = "/opt/recursion/venv-2/bin/python3.14t"
PACKAGE = recursion_core.__file__
FROM_CHECKOUT = bool(os.environ.get("PYTHONPATH"))  # how this suite is run in the repository


def _probe(**changes):
    info = {"implementation": "cpython", "version": [3, 14], "free_threaded_build": True, "package": PACKAGE}
    info.update(changes)
    return lambda interpreter: dict(info)


def _environ_without(*names):
    return mock.patch.dict(os.environ, {k: v for k, v in os.environ.items() if k not in names}, clear=True)


def _refusing_probe(interpreter):
    raise AssertionError("uninstall must not start the interpreter")


@unittest.skipUnless(sys.platform.startswith("linux"), "the installer is Linux-only")
class CommandTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="setup-cmd-")
        self.addCleanup(self._tmp.cleanup)
        self.home = os.path.join(self._tmp.name, "home")
        os.mkdir(self.home, 0o700)
        self.roots = Roots(home=self.home)
        self.unit = os.path.join(self.home, ".config", "systemd", "user", UNIT_NAME)

    def run_action(self, action, *, interpreter=PY, probe=None, package=PACKAGE, environ=None):
        out = io.StringIO()  # an empty environment unless one is given: XDG_* of the run's own are not read
        code = setup.run(action, out=out, roots=self.roots, interpreter=interpreter, package=package,
                         probe=probe or _probe(), environ={} if environ is None else environ)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 1, lines)
        return code, json.loads(lines[0])

    def test_install_prints_ok_and_install_twice_changes_nothing(self):
        code, answer = self.run_action("install")
        self.assertEqual(code, 0)
        store_dir = os.path.join(self.home, ".local", "state", "recursion", "plugin-security")
        stores = [{"kind": "breaker_store", "path": os.path.join(store_dir, "breaker.sqlite3"), "created": True},
                  {"kind": "revocation_store", "path": os.path.join(store_dir, "revoked.sqlite3"), "created": True}]
        # The install's own authority key is made and the ledger bound to it; with no cryptography in this
        # interpreter no key can be made, and the detail says so.
        ledger = ({"kind": "ledger", "path": os.path.join(store_dir, "ledger.sqlite3"), "created": True,
                   "detail": ""} if backend_available() else
                  {"kind": "ledger", "path": os.path.join(store_dir, "ledger.sqlite3"), "created": False,
                   "detail": "needs the cryptography package to make this install's authority key "
                             "(csl-recursion[plugins])"})
        self.assertEqual(answer, {
            "code": "ok", "action": "install", "changed": True, "unit": self.unit, "interpreter": PY,
            "stores": stores, "ledger": ledger,
            "next": [["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", UNIT_NAME]]})
        with open(self.unit, encoding="utf-8") as handle:
            first = handle.read()
        self.assertEqual(service_fields(first)["Service.ExecStart"], f"{PY} -I -X gil=0 -m recursion_core.daemon")
        code, answer = self.run_action("install")
        self.assertEqual((code, answer["changed"]), (0, False))
        self.assertEqual(answer["stores"], [dict(store, created=False) for store in stores])
        with open(self.unit, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), first)

    def test_install_and_upgrade_refuse_an_interpreter_the_daemon_cannot_run(self):
        for changes in ({"version": [3, 12], "free_threaded_build": False},
                        {"free_threaded_build": False},
                        {"version": [3, 13]},
                        {"implementation": "pypy"},
                        {"version": None}):
            for action in ("install", "upgrade"):
                with self.subTest(probe=changes, action=action):
                    code, answer = self.run_action(action, probe=_probe(**changes))
                    self.assertEqual((code, answer["code"]), (1, "interpreter_not_free_threaded"))
                    self.assertIn("python3.14t", answer["detail"])
                    self.assertIn(PY, answer["detail"])
        self.assertEqual(os.listdir(self.home), [])

    def test_install_refuses_an_interpreter_that_cannot_import_this_package(self):
        code, answer = self.run_action("install", probe=_probe(package=None))
        self.assertEqual((code, answer["code"]), (1, "not_installed"))
        self.assertIn("without PYTHONPATH", answer["detail"])
        elsewhere = "/somewhere/else/site-packages/recursion_core/__init__.py"
        code, answer = self.run_action("install", probe=_probe(package=elsewhere))
        self.assertEqual((code, answer["code"]), (1, "not_installed"))
        self.assertIn("/somewhere/else/site-packages/recursion_core", answer["detail"])
        self.assertEqual(os.listdir(self.home), [])

    def test_a_probe_that_fails_is_printed_as_its_refusal(self):
        def failing(interpreter):
            raise setup.InstallRefused("interpreter_unknown", "gone")
        code, answer = self.run_action("install", probe=failing)
        self.assertEqual((code, answer), (1, {"code": "interpreter_unknown", "action": "install", "detail": "gone"}))

    def test_upgrade_and_uninstall(self):
        self.run_action("install")
        code, answer = self.run_action("upgrade", interpreter=PY_NEXT)
        self.assertEqual((code, answer["changed"], answer["interpreter"]), (0, True, PY_NEXT))
        self.assertEqual(answer["next"], [["systemctl", "--user", "daemon-reload"],
                                          ["systemctl", "--user", "try-restart", UNIT_NAME]])
        code, answer = self.run_action("uninstall", probe=_refusing_probe)
        self.assertEqual(code, 0)
        self.assertEqual(answer, {"code": "ok", "action": "uninstall", "changed": True, "unit": self.unit,
                                  "next": [["systemctl", "--user", "stop", UNIT_NAME],
                                           ["systemctl", "--user", "daemon-reload"]]})
        self.assertFalse(os.path.lexists(self.unit))

    def test_installer_refusals_are_printed_with_exit_1(self):
        self.run_action("install")
        code, answer = self.run_action("install", interpreter=PY_NEXT)
        self.assertEqual((code, answer["code"]), (1, "unit_differs"))
        os.makedirs(os.path.join(os.path.dirname(self.unit), "default.target.wants"))
        os.symlink(self.unit, os.path.join(os.path.dirname(self.unit), "default.target.wants", UNIT_NAME))
        code, answer = self.run_action("uninstall", probe=_refusing_probe)
        self.assertEqual((code, answer["code"]), (1, "unit_enabled"))

    def test_an_unknown_action_is_refused(self):
        code, answer = self.run_action("purge")
        self.assertEqual((code, answer["code"]), (1, "action"))

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root writes through any mode")
    def test_a_file_system_error_is_a_json_refusal(self):
        # A folder this user can read but not write: the real PermissionError, as one JSON refusal
        # with exit 1, for each command (review 1: Astra R4, Sol R1). An existing unit stays as it was.
        unit_dir = os.path.dirname(self.unit)
        config = os.path.join(self.home, ".config")
        os.makedirs(config, 0o700)
        os.chmod(config, 0o500)
        code, answer = self.run_action("install")
        self.assertEqual((code, answer["code"], answer["action"]), (1, "filesystem_error", "install"))
        self.assertIn("PermissionError", answer["detail"])
        self.assertIn(config, answer["detail"])
        self.assertNotIn("changed", answer)
        os.chmod(config, 0o700)
        self.run_action("install")
        with open(self.unit, "rb") as handle:
            before = handle.read()
        os.chmod(unit_dir, 0o500)
        self.addCleanup(os.chmod, unit_dir, 0o700)
        for action, probe in (("upgrade", None), ("uninstall", _refusing_probe)):
            with self.subTest(action=action):
                code, answer = self.run_action(action, interpreter=PY_NEXT, probe=probe)
                self.assertEqual((code, answer["code"], answer["action"]), (1, "filesystem_error", action))
                self.assertIn(unit_dir, answer["detail"])
                with open(self.unit, "rb") as handle:
                    self.assertEqual(handle.read(), before)

    def test_a_file_system_error_that_names_no_path_names_the_unit_folder(self):
        # Review 3 of #382, DeepSeek L2: an fsync (or a read or write on an open file) fails with an
        # OSError that carries no file name; the detail still names where it happened.
        unit_dir = os.path.dirname(self.unit)
        # Slice 2: install makes the stores first, and their creation fsyncs too (a failure there is
        # store_not_created); with the stores in place, the unit's own write is what fails here.
        self.run_action("install")
        os.unlink(self.unit)
        with mock.patch("os.fsync", side_effect=OSError(5, "Input/output error")):
            code, answer = self.run_action("install")
        self.assertEqual((code, answer["code"], answer["action"]), (1, "filesystem_error", "install"))
        self.assertEqual(answer["detail"], f"OSError: [Errno 5] Input/output error (in {unit_dir})")
        self.run_action("install")
        for action, probe in (("upgrade", None), ("uninstall", _refusing_probe)):
            with self.subTest(action=action), mock.patch("os.fsync", side_effect=OSError(5, "Input/output error")):
                code, answer = self.run_action(action, interpreter=PY_NEXT, probe=probe)
                self.assertEqual((code, answer["code"], answer["action"]), (1, "filesystem_error", action))
                self.assertIn(f"(in {unit_dir})", answer["detail"])
        # An error that names its own path is printed as it is, with no folder added.
        with mock.patch("os.lstat", side_effect=PermissionError(13, "Permission denied", self.home)):
            code, answer = self.run_action("install")
        self.assertEqual(answer["detail"], f"PermissionError: [Errno 13] Permission denied: '{self.home}'")

    def test_the_folder_named_is_under_the_resolved_home(self):
        # Review 4 of #382, DeepSeek (the named folder): a home reached through a link is named as every
        # other message names it, resolved.
        real_home = os.path.join(self._tmp.name, "real-home")
        os.rename(self.home, real_home)
        os.symlink(real_home, self.home)
        # Slice 2: the stores are made (and fsynced) first; with them in place the unit's write fails.
        self.run_action("install")
        os.unlink(os.path.join(real_home, ".config", "systemd", "user", UNIT_NAME))
        with mock.patch("os.fsync", side_effect=OSError(5, "Input/output error")):
            code, answer = self.run_action("install")
        self.assertEqual((code, answer["code"]), (1, "filesystem_error"))
        resolved = os.path.join(os.path.realpath(real_home), ".config", "systemd", "user")
        self.assertIn(f"(in {resolved})", answer["detail"])
        self.assertNotIn(self.home + "/", answer["detail"])

    def test_an_existing_unit_another_user_could_change_is_printed_as_its_refusal(self):
        # Review 3 of #382, DeepSeek L1, as the command prints it: install refuses, upgrade writes it again.
        self.run_action("install")
        os.chmod(self.unit, 0o666)
        code, answer = self.run_action("install")
        self.assertEqual((code, answer["code"]), (1, "unit_untrusted"))
        self.assertIn(self.unit, answer["detail"])
        code, answer = self.run_action("upgrade")
        self.assertEqual((code, answer["code"], answer["changed"]), (0, "ok", True))
        self.assertEqual(os.stat(self.unit).st_mode & 0o777, 0o644)

    def test_recursiond_install_end_to_end(self):
        out = io.StringIO()
        with mock.patch.object(entry, "_linux", return_value=True), \
                _environ_without("XDG_CONFIG_HOME", "XDG_STATE_HOME"), \
                mock.patch.object(setup, "default_roots", return_value=self.roots), \
                mock.patch.object(setup, "probe_interpreter", _probe()), contextlib.redirect_stdout(out):
            code = entry.main(["install"])
        self.assertEqual(code, 0)
        answer = json.loads(out.getvalue())
        self.assertEqual((answer["code"], answer["interpreter"], answer["unit"]), ("ok", sys.executable, self.unit))

    # Review 4 of #382, Codex GPT-6.1 Sol (DeepSeek I7-2): an error opening the unit other than a link
    # answered not_regular, a refusal for a file's type, for a regular file the command could not open, and
    # lost the error. Sol's two regressions, and the socket case that stays a type refusal.
    def test_descriptors_exhausted_opening_the_unit_is_a_filesystem_error(self):
        import resource  # POSIX only, as this class is: at module level it fails the simulated-Windows import
        self.run_action("install")
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        held = []
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))
            for _ in range(128):
                try:
                    held.append(os.open(os.devnull, os.O_RDONLY))
                except OSError as exc:
                    self.assertEqual(exc.errno, errno.EMFILE)
                    break
            else:
                self.fail("the lowered descriptor limit was not reached")
            code, answer = self.run_action("install")
        finally:
            for fd in held:
                os.close(fd)
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        self.assertEqual((code, answer["code"]), (1, "filesystem_error"))
        self.assertIn("Too many open files", answer["detail"])

    def test_an_io_error_opening_the_unit_is_a_filesystem_error_for_every_command(self):
        self.run_action("install")
        with open(self.unit, "rb") as handle:
            before = handle.read()
        real_open = os.open

        def opening(path, flags, *args, **kwargs):
            if os.fspath(path) == self.unit:
                raise OSError(errno.EIO, "Input/output error")
            return real_open(path, flags, *args, **kwargs)
        for action in ("install", "upgrade", "uninstall"):
            with self.subTest(action=action):
                with mock.patch("os.open", side_effect=opening):
                    code, answer = self.run_action(action)
                self.assertEqual((code, answer["code"]), (1, "filesystem_error"))
                self.assertIn("Input/output error", answer["detail"])
        with open(self.unit, "rb") as handle:
            self.assertEqual(handle.read(), before)  # nothing rewritten or removed

    def test_a_socket_at_the_units_name_stays_not_regular(self):
        folder = self.home
        for name in (".config", "systemd", "user"):
            folder = os.path.join(folder, name)
            os.mkdir(folder, 0o700)
        server = socket.socket(socket.AF_UNIX)
        self.addCleanup(server.close)
        # Bound through its folder's descriptor: a short name whatever the folder's path (an absolute temporary
        # path can pass AF_UNIX's limit), and the working folder left alone (contextlib.chdir's os.getcwd()
        # raises where the process's working folder was removed). /proc/self/fd is Linux's; elsewhere (macOS)
        # the unit's own path is bound when it fits AF_UNIX's limit there, and the test is skipped when not.
        held = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, held)
        if os.path.isdir(f"/proc/self/fd/{held}"):
            server.bind(f"/proc/self/fd/{held}/{UNIT_NAME}")  # the non-blocking open takes a FIFO, but a socket is ENXIO
        elif len(os.fsencode(self.unit)) < 104:
            server.bind(self.unit)
        else:
            self.skipTest(f"no /proc/self/fd here, and the unit's path ({len(os.fsencode(self.unit))} bytes) is past "
                          "AF_UNIX's limit")
        for action in ("install", "upgrade", "uninstall"):
            with self.subTest(action=action):
                code, answer = self.run_action(action)
                self.assertEqual((code, answer["code"]), (1, "not_regular"))

    # The S6 integration sweep, F2 on #410 (P2): with XDG_CONFIG_HOME set, the user manager reads its units from
    # $XDG_CONFIG_HOME/systemd/user, and install wrote ~/.config/systemd/user and answered ok.
    def test_a_config_home_elsewhere_is_refused_before_anything_is_read(self):
        custom = os.path.join(self._tmp.name, "custom-config")
        for value in (custom, "relative/config", os.path.join(self.home, ".config", "x")):
            for action in ("install", "upgrade", "uninstall"):
                with self.subTest(value=value, action=action):
                    code, answer = self.run_action(action, probe=_refusing_probe, environ={"XDG_CONFIG_HOME": value})
                    self.assertEqual((code, answer["code"], answer["action"]), (1, "config_home_elsewhere", action))
                    self.assertIn(f"XDG_CONFIG_HOME is {value}", answer["detail"])
                    self.assertIn(f"`env -u XDG_CONFIG_HOME recursiond {action}`", answer["detail"])
                    self.assertEqual(os.listdir(self.home), [])
        # Read from this command's own environment when none is passed (the sweep's ready test).
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": custom}):
            out = io.StringIO()
            code = setup.run("install", out=out, roots=self.roots, interpreter=PY, package=PACKAGE, probe=_probe())
        self.assertEqual((code, json.loads(out.getvalue())["code"]), (1, "config_home_elsewhere"))
        self.assertEqual(os.listdir(self.home), [])
        # Unset, empty, or naming ~/.config itself: the default.
        config = os.path.join(self.home, ".config")
        for environ in ({}, {"XDG_CONFIG_HOME": ""}, {"XDG_CONFIG_HOME": config}, {"XDG_CONFIG_HOME": config + "/"}):
            with self.subTest(environ=environ):
                code, answer = self.run_action("install", environ=environ)
                self.assertEqual((code, answer["code"]), (0, "ok"))

    # The S6 integration sweep, F1 on #410 (P1), by this command's environment: a daemon started with
    # XDG_STATE_HOME keeps its state there. The owner answered that a person may choose the state folder
    # through XDG_STATE_HOME: install and upgrade refuse a relative one (test_chosen_state_home.py has the rest).
    def test_a_relative_state_home_is_refused_by_install_and_upgrade(self):
        custom = os.path.join(self._tmp.name, "custom-state")
        value = "relative/state"
        for action in ("install", "upgrade"):
            with self.subTest(value=value, action=action):
                code, answer = self.run_action(action, probe=_refusing_probe, environ={"XDG_STATE_HOME": value})
                self.assertEqual((code, answer["code"], answer["action"]), (1, "state_home_relative", action))
                self.assertIn(f"XDG_STATE_HOME is {value}", answer["detail"])
                self.assertIn("absolute path, or unset it", answer["detail"])
                self.assertEqual(os.listdir(self.home), [])
        code, answer = self.run_action("uninstall", environ={"XDG_STATE_HOME": custom})  # it touches no state
        self.assertEqual((code, answer["code"], answer["changed"]), (0, "ok", False))
        state = os.path.join(self.home, ".local", "state")
        for environ in ({"XDG_STATE_HOME": ""}, {"XDG_STATE_HOME": state}):
            with self.subTest(environ=environ):
                code, answer = self.run_action("install", environ=environ)
                self.assertEqual((code, answer["code"]), (0, "ok"))

    def test_a_unit_that_keeps_the_state_elsewhere_is_printed_as_its_refusal(self):
        os.makedirs(os.path.dirname(self.unit), 0o700)
        with open(self.unit, "w", encoding="utf-8") as handle:
            handle.write("[Service]\nEnvironment=XDG_STATE_HOME=/elsewhere\nExecStart=/old\n")
        code, answer = self.run_action("upgrade")
        self.assertEqual((code, answer["code"], answer["action"]), (1, "unit_state_elsewhere", "upgrade"))
        self.assertIn("sets XDG_STATE_HOME=/elsewhere", answer["detail"])
        # DeepSeek H9-1 on #382: a NUL byte in the value was a ValueError traceback; it is one JSON refusal.
        with open(self.unit, "w", encoding="utf-8") as handle:
            handle.write("[Service]\nEnvironment=XDG_STATE_HOME=/a\0b\nExecStart=/old\n")
        code, answer = self.run_action("upgrade")
        self.assertEqual((code, answer["code"]), (1, "unit_state_elsewhere"))
        self.assertIn("sets XDG_STATE_HOME=/a:", answer["detail"])  # the NUL ends the line (Grok R1 of round 11)

    # The Liaison's item 4 (Nov 16): a password lookup that fails (CPython raises KeyError for no entry and for a
    # failed lookup alike) ended `recursiond install` with a traceback; it is the JSON refusal home_unknown.
    def test_a_password_lookup_that_fails_is_a_json_refusal(self):
        # DeepSeek F10-2 on #382: an OSError from the lookup is held to the same refusal (CPython raises KeyError).
        failures = (KeyError(f"getpwuid(): uid not found: {os.geteuid()}"), OSError(5, "Input/output error"))
        for failed, action in ((failed, action) for failed in failures for action in setup.NAMES):
            with self.subTest(action=action, failed=type(failed).__name__):
                out = io.StringIO()
                with mock.patch.object(setup.sys, "platform", "linux"), mock.patch("pwd.getpwuid", side_effect=failed), \
                        mock.patch.object(setup, "run") as run:
                    self.assertEqual(setup.dispatch(mock.Mock(command=action, out=out), None), 1)
                answer = json.loads(out.getvalue())
                self.assertEqual((answer["code"], answer["action"]), ("home_unknown", action))
                self.assertIn("the password database gives no entry for this user", answer["detail"])
                run.assert_not_called()

    def test_the_default_home_is_the_password_databases_not_HOME(self):
        import pwd
        with mock.patch.dict(os.environ, {"HOME": "/somewhere/else"}):
            self.assertEqual(setup.default_roots(), Roots(home=pwd.getpwuid(os.geteuid()).pw_dir))


@unittest.skipUnless(os.name == "posix", "the installer is Linux-only")
class RealProbeTests(unittest.TestCase):
    def test_the_probe_reads_this_interpreter_as_the_unit_would_start_it(self):
        info = setup.probe_interpreter(sys.executable)
        self.assertEqual(info["implementation"], sys.implementation.name)
        self.assertEqual(info["version"], list(sys.version_info[:2]))
        self.assertEqual(info["free_threaded_build"], bool(sysconfig.get_config_var("Py_GIL_DISABLED")))
        if FROM_CHECKOUT:
            self.assertIsNone(info["package"])  # -I: PYTHONPATH does not reach it

    def test_the_probe_has_a_finite_timeout(self):
        # A probe that never answers is ended and refused (review 1, Sol R5: M18).
        def blocked(*args, **kwargs):
            timeout = kwargs.get("timeout")
            self.assertIsInstance(timeout, (int, float))
            self.assertTrue(0 < timeout < 3600)
            raise subprocess.TimeoutExpired(args[0], timeout)
        with mock.patch.object(setup.subprocess, "run", side_effect=blocked):
            with self.assertRaises(setup.InstallRefused) as caught:
                setup.probe_interpreter("/not/run/python3.14t")
        self.assertEqual(caught.exception.kind, "interpreter_unknown")

    def test_a_probe_that_prints_the_right_answer_but_fails_is_unknown(self):
        # Its exit status counts, not only what it prints (review 1, DeepSeek's list).
        with tempfile.TemporaryDirectory() as folder:
            program = os.path.join(folder, "python3.14t")
            answer = json.dumps({"implementation": "cpython", "version": [3, 14], "free_threaded_build": True,
                                 "package": PACKAGE})
            with open(program, "w", encoding="utf-8") as handle:
                handle.write(f"#!/bin/sh\necho '{answer}'\nexit 3\n")
            os.chmod(program, 0o700)
            with self.assertRaises(setup.InstallRefused) as caught:
                setup.probe_interpreter(program)
        self.assertEqual(caught.exception.kind, "interpreter_unknown")
        self.assertIn("exit 3", caught.exception.detail)

    def test_a_program_that_is_not_python_or_not_there_is_unknown(self):
        for program in ("/bin/true", "/nonexistent/bin/python3"):
            with self.subTest(program=program):
                with self.assertRaises(setup.InstallRefused) as caught:
                    setup.probe_interpreter(program)
                self.assertEqual(caught.exception.kind, "interpreter_unknown")

    @unittest.skipUnless(FROM_CHECKOUT, "run from the repository with PYTHONPATH")
    def test_install_from_a_checkout_is_refused_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as home:
            out = io.StringIO()
            code = setup.run("install", out=out, roots=Roots(home=home), interpreter=sys.executable, package=PACKAGE,
                             environ={})
            answer = json.loads(out.getvalue())
            self.assertEqual(code, 1)
            self.assertIn(answer["code"], {"not_installed", "interpreter_not_free_threaded"})
            self.assertEqual(os.listdir(home), [])

    def test_the_probe_argv_is_the_warning_vector_without_gil(self):
        # Isolated, RuntimeWarning is an error, and -X gil=0 is absent: that flag would hide an
        # extension that switches the GIL on. The vector is the whole argument list.
        seen = {}

        def capture(argv, **kwargs):
            seen["argv"] = list(argv)
            return mock.Mock(returncode=0, stdout=json.dumps(
                {"implementation": "cpython", "version": [3, 14], "free_threaded_build": True, "package": None}))

        interpreter = "python3.14t"
        with mock.patch.object(setup.subprocess, "run", side_effect=capture):
            setup.probe_interpreter(interpreter)
        self.assertEqual(seen["argv"], [
            interpreter, "-I", "-W", "error::RuntimeWarning", "-c", setup._PROBE])
        self.assertNotIn("-X", seen["argv"])
        self.assertNotIn("gil=0", seen["argv"])

    def test_a_probe_script_that_emits_a_runtime_warning_is_a_typed_failure(self):
        # The same script prints an answer after the warning. With the flag the warning fails the
        # process first, so install is interpreter_unknown and not ok, and it writes nothing.
        script = (
            "import json, warnings\n"
            "warnings.warn('extension switched the GIL on', RuntimeWarning)\n"
            "print(json.dumps({'implementation': 'cpython', 'version': [3, 14], "
            "'free_threaded_build': True, 'package': 'x'}))\n"
        )
        with mock.patch.object(setup, "_PROBE", script), tempfile.TemporaryDirectory() as home:
            with self.assertRaises(setup.InstallRefused) as caught:
                setup.probe_interpreter(sys.executable)
            self.assertEqual(caught.exception.kind, "interpreter_unknown")
            self.assertIn("exit 1", caught.exception.detail)
            out = io.StringIO()
            code = setup.run("install", out=out, roots=Roots(home=home), interpreter=sys.executable,
                             package=PACKAGE, environ={})
            answer = json.loads(out.getvalue())
            self.assertEqual((code, answer["code"], answer["action"]), (1, "interpreter_unknown", "install"))
            self.assertNotEqual(answer["code"], "ok")
            self.assertEqual(os.listdir(home), [])

    def test_the_real_probe_with_the_warning_flag_reports_ok(self):
        # This interpreter, for real: the new flag is on the argument list and the probe answers.
        recorded = {}
        real_run = subprocess.run

        def wrapped(argv, **kwargs):
            recorded["argv"] = list(argv)
            done = real_run(argv, **kwargs)
            recorded["returncode"] = done.returncode
            recorded["stderr"] = done.stderr
            return done

        with mock.patch.object(setup.subprocess, "run", side_effect=wrapped):
            try:
                info = setup.probe_interpreter(sys.executable)
            except setup.InstallRefused as exc:
                self.fail(f"{exc.kind}: {exc.detail}\n{recorded.get('stderr')}")
        self.assertEqual(recorded["argv"], [
            sys.executable, "-I", "-W", "error::RuntimeWarning", "-c", setup._PROBE])
        self.assertNotIn("-X", recorded["argv"])
        self.assertNotIn("gil=0", recorded["argv"])
        self.assertEqual(recorded["returncode"], 0, recorded.get("stderr"))
        self.assertEqual(info["implementation"], sys.implementation.name)
        self.assertEqual(info["version"], list(sys.version_info[:2]))
        self.assertEqual(info["free_threaded_build"], bool(sysconfig.get_config_var("Py_GIL_DISABLED")))


class CommandFamilyShapeTests(unittest.TestCase):
    """The family has seam S2's shape (``control/commands/__init__.py`` on #369), so it can be registered as is."""

    def test_names_parser_and_dispatch(self):
        self.assertEqual(setup.NAMES, ("install", "upgrade", "uninstall"))
        added = []

        class Family:
            def add_parser(self, name, **kwargs):
                added.append(name)
                return mock.Mock()
        setup.parser(Family())
        self.assertEqual(tuple(added), setup.NAMES)
        self.assertEqual(list(inspect.signature(setup.dispatch).parameters), ["args", "client"])

    def test_dispatch_runs_the_parsed_command_with_this_interpreter(self):
        with mock.patch.object(setup, "run", return_value=0) as run, mock.patch.object(setup.sys, "platform", "linux"), \
                mock.patch.object(setup, "default_roots", return_value=Roots(home="/h")):
            out = io.StringIO()
            args = mock.Mock(command="upgrade", out=out)
            self.assertEqual(setup.dispatch(args, None), 0)
        run.assert_called_once_with("upgrade", out=out, roots=Roots(home="/h"), interpreter=sys.executable,
                                    package=PACKAGE)

    def test_dispatch_refuses_off_linux_before_it_reads_anything(self):
        # Once the family is registered in the control CLI, recursiond's own platform check is not in
        # front of it (review 1, follow-on).
        for platform in ("win32", "darwin"):
            with self.subTest(platform=platform):
                with mock.patch.object(setup, "run") as run, mock.patch.object(setup.sys, "platform", platform), \
                        mock.patch.object(setup, "default_roots") as roots:
                    out = io.StringIO()
                    self.assertEqual(setup.dispatch(mock.Mock(command="uninstall", out=out), None), 1)
                answer = json.loads(out.getvalue())
                self.assertEqual((answer["code"], answer["action"]), ("platform_unsupported", "uninstall"))
                self.assertIn(platform, answer["detail"])
                run.assert_not_called()
                roots.assert_not_called()


@unittest.skipUnless(sys.platform.startswith("linux"), "the installer is Linux-only")
class FilesystemErrorNotesTests(unittest.TestCase):
    """The sentences an error carries as notes (``add_note``: what a failed step could not remove, and why) are in
    the JSON detail the command prints, after the error and its folder, on the same line."""

    NOTE = ("This run could not remove what it made at /x/state: remove it once nothing uses it, then run the command "
            "again.")

    def test_the_detail_holds_the_notes_of_the_error(self):
        exc = OSError(errno.ENOSPC, "No space left on device")
        exc.add_note(self.NOTE)
        detail = setup._filesystem_detail(exc, Roots(home="/nonexistent-home-of-the-test"))
        self.assertEqual(detail, "OSError: [Errno 28] No space left on device (in "
                                 f"{os.path.realpath('/nonexistent-home-of-the-test')}/.config/systemd/user) {self.NOTE}")
        named = PermissionError(errno.EACCES, "Permission denied", "/x")
        named.add_note(self.NOTE)
        named.add_note("A second sentence.")
        self.assertEqual(setup._filesystem_detail(named, Roots(home="/h")),
                         f"PermissionError: [Errno 13] Permission denied: '/x' {self.NOTE} A second sentence.")

    def test_an_error_without_notes_reads_as_before(self):
        exc = PermissionError(errno.EACCES, "Permission denied", "/x")
        self.assertEqual(setup._filesystem_detail(exc, Roots(home="/h")), "PermissionError: [Errno 13] Permission denied: '/x'")

    def test_a_failed_install_prints_the_paths_it_could_not_remove(self):
        import importlib
        from recursion_core.daemon_install import owned_paths

        install_module = importlib.import_module("recursion_core.daemon_install.install")
        with tempfile.TemporaryDirectory(prefix="setup-notes-") as tmp:
            home = os.path.join(os.path.realpath(tmp), "home")
            os.mkdir(home, 0o700)
            paths = owned_paths(Roots(home=home))
            real = install_module.write_exclusive

            def failing(path, *args, **kwargs):
                if path == paths.unit:
                    open(os.path.join(paths.store_dir, "kept.txt"), "w").close()  # another's file: kept
                    raise OSError(errno.ENOSPC, "No space left on device")
                return real(path, *args, **kwargs)

            out = io.StringIO()
            with mock.patch.object(install_module, "write_exclusive", failing):
                code = setup.run("install", out=out, roots=Roots(home=home), interpreter=PY, package=PACKAGE,
                                 probe=_probe(), environ={})
            lines = out.getvalue().splitlines()
            self.assertEqual(len(lines), 1, lines)
            answer = json.loads(lines[0])
            self.assertEqual((code, answer["code"], answer["action"]), (1, "filesystem_error", "install"))
            self.assertTrue(answer["detail"].startswith("OSError: [Errno 28] No space left on device (in "), answer)
            self.assertIn(f" This run could not remove what it made at {paths.store_dir}", answer["detail"])
            self.assertIn("then run the command again.", answer["detail"])


@unittest.skipUnless(sys.platform.startswith("linux"), "the installer is Linux-only")
class SetupFilesystemWarningsTests(unittest.TestCase):
    """Non-fatal store-ground and profile-lock warnings in ``Plan.filesystem`` appear in ``setup.run`` and
    ``setup.provision`` JSON output, while a clean install omits the key."""

    def test_unreadable_mount_table_warnings_appear_in_setup_run_and_provision_json(self):
        import importlib

        install_module = importlib.import_module("recursion_core.daemon_install.install")
        with tempfile.TemporaryDirectory(prefix="setup-fs-warn-") as tmp:
            root = os.path.realpath(tmp)
            os.chmod(root, 0o700)
            home = os.path.join(root, "home")
            os.mkdir(home, 0o700)
            missing = os.path.join(root, "no-such-mountinfo")

            # Clean install omits "filesystem"
            clean_out = io.StringIO()
            clean_code = setup.run("install", out=clean_out, roots=Roots(home=home), interpreter=PY, package=PACKAGE,
                                   probe=_probe(), environ={}, err=io.StringIO())
            clean_answer = json.loads(clean_out.getvalue())
            self.assertEqual((clean_code, clean_answer["code"]), (0, "ok"))
            self.assertNotIn("filesystem", clean_answer)

            # Unreadable mountinfo on upgrade surfaces Plan.filesystem warnings in JSON
            with mock.patch.object(install_module, "_MOUNTINFO", missing):
                up_out = io.StringIO()
                up_code = setup.run("upgrade", out=up_out, roots=Roots(home=home), interpreter=PY_NEXT, package=PACKAGE,
                                    probe=_probe(), environ={}, err=io.StringIO())
            up_answer = json.loads(up_out.getvalue())
            self.assertEqual((up_code, up_answer["code"]), (0, "ok"))
            self.assertIn("filesystem", up_answer)
            self.assertIsInstance(up_answer["filesystem"], list)
            self.assertTrue(any("was not read" in line for line in up_answer["filesystem"]), up_answer["filesystem"])

            # Fresh home with unreadable mountinfo on install and provision
            home2 = os.path.join(root, "home2")
            os.mkdir(home2, 0o700)
            with mock.patch.object(install_module, "_MOUNTINFO", missing):
                in_out = io.StringIO()
                in_code = setup.run("install", out=in_out, roots=Roots(home=home2), interpreter=PY, package=PACKAGE,
                                    probe=_probe(), environ={}, err=io.StringIO())
                prov_out = io.StringIO()
                prov_code = setup.provision(prov_out, roots=Roots(home=home2), interpreter=PY, package=PACKAGE,
                                            probe=_probe(), environ={})
            in_answer = json.loads(in_out.getvalue())
            prov_answer = json.loads(prov_out.getvalue())
            self.assertEqual((in_code, in_answer["code"]), (0, "ok"))
            self.assertTrue(any("was not read" in line for line in in_answer.get("filesystem", ())), in_answer)
            self.assertEqual((prov_code, prov_answer["code"]), (0, "ok"))
            self.assertTrue(any("was not read" in line for line in prov_answer.get("filesystem", ())), prov_answer)

    def test_profile_lock_warning_appears_in_setup_run_json(self):
        import fcntl

        with tempfile.TemporaryDirectory(prefix="setup-lock-warn-") as tmp:
            root = os.path.realpath(tmp)
            os.chmod(root, 0o700)
            home = os.path.join(root, "home")
            os.mkdir(home, 0o700)

            def no_locks(fd, op):
                raise OSError(errno.ENOLCK, "No locks available")

            out = io.StringIO()
            with mock.patch.object(fcntl, "flock", no_locks):
                code = setup.run("install", out=out, roots=Roots(home=home), interpreter=PY, package=PACKAGE,
                                 probe=_probe(), environ={}, err=io.StringIO())
            answer = json.loads(out.getvalue())
            self.assertEqual((code, answer["code"]), (0, "ok"))
            self.assertIn("filesystem", answer)
            self.assertTrue(any("ENOLCK" in line for line in answer["filesystem"]), answer["filesystem"])

if __name__ == "__main__":
    unittest.main()
