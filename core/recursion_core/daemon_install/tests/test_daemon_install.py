"""The per-user unit and the stores: install, upgrade, uninstall. No systemctl, no network; files under a temporary home."""

from __future__ import annotations

import errno
import importlib.util
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon_install import layout
from recursion_core.daemon_install import (
    MARKER,
    STATE_HOME,
    STOP_TIMEOUT_S,
    UNIT_NAME,
    InstallRefused,
    Roots,
    daemon_exec_args,
    install,
    leftovers,
    owned_paths,
    plan_commands,
    render_unit,
    service_fields,
    uninstall,
    upgrade,
)
from recursion_core.daemon_install.tests.mount_stub import setUpModule, tearDownModule  # noqa: F401
from recursion_core.plugin_security import stores

PY = "/opt/recursion/venv/bin/python3.14t"
PY_NEXT = "/opt/recursion/venv-2/bin/python3.14t"
# The unit is Linux's, and daemon_exec_args() reads its interpreter path by this host's rules. Windows CPython
# 3.13 and later does not take a path with one leading slash as absolute: building the vectors there raised while
# this module was imported, before any skip could apply (the S6 sweep's P3 on #382). So they are built only where
# the path is absolute, and the classes that use them are skipped elsewhere; Windows CPython 3.12 takes the path,
# and RenderTests run there as before.
POSIX_PATHS = os.path.isabs(PY)
EXEC = daemon_exec_args(PY) if POSIX_PATHS else ()
EXEC_NEXT = daemon_exec_args(PY_NEXT) if POSIX_PATHS else ()


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as handle:
        return handle.read()


def _tree(root: str) -> dict[str, tuple]:
    """Every path under ``root`` with its type, mode and (for files) bytes; links by target."""
    found = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                found[path] = ("link", os.readlink(path))
            elif stat.S_ISDIR(info.st_mode):
                found[path] = ("dir", stat.S_IMODE(info.st_mode))
            else:
                with open(path, "rb") as handle:
                    found[path] = ("file", stat.S_IMODE(info.st_mode), handle.read())
    return found


@unittest.skipUnless(POSIX_PATHS, "this host does not take the unit's interpreter path as absolute (Windows "
                     "CPython 3.13 and later); the unit is Linux's")
class RenderTests(unittest.TestCase):
    def test_the_unit_restarts_on_failure_starts_with_the_user_manager_and_has_a_finite_stop(self) -> None:
        text = render_unit(EXEC)
        self.assertEqual(text.splitlines()[0], MARKER)
        fields = service_fields(text)
        self.assertEqual(fields["Service.Type"], "simple")
        self.assertEqual(fields["Service.ExecStart"], f"{PY} -I -X gil=0 -m recursion_core.daemon")
        self.assertEqual(fields["Service.Restart"], "on-failure")
        self.assertEqual(fields["Service.RestartSec"], "2")
        self.assertEqual(fields["Service.UMask"], "0077")
        self.assertEqual(fields["Service.KillMode"], "control-group")
        self.assertEqual(fields["Service.TimeoutStopSec"], str(STOP_TIMEOUT_S))
        self.assertEqual(fields["Service.SendSIGKILL"], "yes")
        self.assertEqual(fields["Service.UnsetEnvironment"].split(), ["PYTHONPATH", "PYTHONHOME"])
        self.assertEqual(fields["Install.WantedBy"], "default.target")
        # The one variable the unit sets: the daemon's state folder is the one install made the stores in.
        self.assertEqual(fields["Service.Environment"], "XDG_STATE_HOME=%h/.local/state")
        self.assertEqual(STATE_HOME, ".local/state")
        self.assertEqual(text.count("Environment="), 2)  # this line and UnsetEnvironment's
        self.assertNotIn("Service.ExecStartPre", fields)
        self.assertTrue(0 < STOP_TIMEOUT_S < 3600)

    def test_the_daemon_runs_isolated_with_the_gil_off_under_the_interpreter_as_given(self) -> None:
        self.assertEqual(daemon_exec_args(PY), (PY, "-I", "-X", "gil=0", "-m", "recursion_core.daemon"))
        for bad in ("python3.14t", "bin/python", b"/usr/bin/python3", None):
            with self.assertRaises(InstallRefused) as caught:
                daemon_exec_args(bad)  # type: ignore[arg-type]
            self.assertEqual(caught.exception.kind, "exec_arg")

    def test_exec_args_are_closed(self) -> None:
        for bad in (
            (),
            ("python3", "-m", "recursion_core.daemon"),
            ("%h/bin/python3", "-m", "recursion_core.daemon;id"),
            ("%h/../../bin/python3",),
            ("/opt/py thon/bin/python3",),
            ("%h/bin/python3", "has space"),
            ("/bin/python3", "a" * 300),
            tuple(["/bin/python3"] * 17),
            ["%h/bin/python3"],
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(InstallRefused) as caught:
                    render_unit(bad)  # type: ignore[arg-type]
                self.assertIn(caught.exception.kind, {"exec_args", "exec_arg"})

    def test_a_literal_percent_in_the_interpreter_is_written_as_systemds_literal_percent(self) -> None:
        # systemd reads % in ExecStart as a specifier; %% is its literal % (review 1: Astra R3, Sol R2).
        for path, written in (("/opt/release%Q/bin/python3.14t", "/opt/release%%Q/bin/python3.14t"),
                              ("/opt/a%h/bin/python3.14t", "/opt/a%%h/bin/python3.14t"),
                              ("/opt/a%%b/python3.14t", "/opt/a%%%%b/python3.14t")):
            with self.subTest(path=path):
                self.assertEqual(daemon_exec_args(path)[0], written)
                self.assertEqual(service_fields(render_unit(daemon_exec_args(path)))["Service.ExecStart"].split()[0],
                                 written)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "needs systemd-analyze")
    def test_systemd_reads_the_interpreter_path_back_exactly(self) -> None:
        # systemd's own unit reader, offline: no manager is contacted and nothing is started.
        with tempfile.TemporaryDirectory(prefix="unit-verify-") as root:
            for name in ("basic.target", "shutdown.target", "exit.target"):
                with open(os.path.join(root, name), "w", encoding="utf-8") as handle:
                    handle.write("[Unit]\nDescription=offline verify\nDefaultDependencies=no\n")
            results = {}
            for name in ("python-plain", "python%t"):
                interpreter = os.path.join(root, name)
                with open(interpreter, "w", encoding="utf-8") as handle:
                    handle.write("#!/bin/sh\nexit 0\n")
                os.chmod(interpreter, 0o700)
                unit = os.path.join(root, UNIT_NAME)
                with open(unit, "w", encoding="utf-8") as handle:
                    handle.write(render_unit(daemon_exec_args(interpreter)))
                env = dict(os.environ, SYSTEMD_UNIT_PATH=root, SYSTEMD_LOG_COLOR="0",
                           XDG_RUNTIME_DIR=os.environ.get("XDG_RUNTIME_DIR") or root)
                done = subprocess.run(["systemd-analyze", "--user", "--man=no", "verify", unit], env=env,
                                      capture_output=True, text=True, timeout=60, check=False)
                results[name] = (done.returncode, done.stderr.strip())
            if results["python-plain"][0] != 0:
                self.skipTest(f"systemd-analyze cannot verify a unit here: {results['python-plain'][1]}")
            self.assertEqual(results["python%t"], (0, ""))

    def test_the_reader_keeps_the_last_value_and_refuses_a_line_outside_a_section(self) -> None:
        self.assertEqual(service_fields("[S]\nA=1\nA=2\n; c\n# c\n"), {"S.A": "2"})
        for bad in ("A=1\n", "[S]\nno equals sign\n", None):
            with self.assertRaises(InstallRefused):
                service_fields(bad)  # type: ignore[arg-type]


class CommandTests(unittest.TestCase):
    def test_plans_are_user_manager_only(self) -> None:
        for action in ("install", "upgrade", "uninstall"):
            for command in plan_commands(action):
                self.assertEqual(command[:2], ("systemctl", "--user"))
                self.assertNotIn("sudo", command)
                self.assertNotIn("--system", command)
        self.assertEqual(plan_commands("install"), (("systemctl", "--user", "daemon-reload"),
                                                    ("systemctl", "--user", "enable", UNIT_NAME)))
        self.assertEqual(plan_commands("upgrade")[1], ("systemctl", "--user", "try-restart", UNIT_NAME))
        self.assertEqual(plan_commands("uninstall"), (("systemctl", "--user", "stop", UNIT_NAME),
                                                      ("systemctl", "--user", "daemon-reload")))
        with self.assertRaises(InstallRefused):
            plan_commands("purge")

    def test_package_does_not_import_a_process_or_network_module(self) -> None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        banned = ("subprocess", "urllib", "socket", "ctypes", "http.client")
        for dirpath, _, filenames in os.walk(root):
            if dirpath.endswith(os.sep + "tests"):
                continue
            for name in filenames:
                if name.endswith(".py"):
                    text = _read(os.path.join(dirpath, name))
                    for needle in banned:
                        self.assertNotIn(f"import {needle}", text)
                        self.assertNotIn(f"from {needle}", text)


class ImportTests(unittest.TestCase):
    def test_the_module_imports_where_the_interpreter_path_is_not_absolute(self) -> None:
        # The S6 sweep's P3 on #382: on a host whose path rules refuse the unit's POSIX interpreter path
        # (Windows CPython 3.13 and later), importing this module raised InstallRefused before any skip applied.
        # Its source is run again here with every path read as not absolute.
        with open(__file__, "rb") as handle:
            code = compile(handle.read(), __file__, "exec")
        names = {"__name__": "_imported_where_paths_are_not_absolute", "__file__": __file__}
        with mock.patch("os.path.isabs", return_value=False):
            exec(code, names)
        self.assertEqual((names["POSIX_PATHS"], names["EXEC"], names["EXEC_NEXT"]), (False, (), ()))
        self.assertTrue(getattr(names["RenderTests"], "__unittest_skip__", False))


@unittest.skipUnless(sys.platform.startswith("linux"), "the installer is Linux-only")
class InstallTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="install-")
        self.addCleanup(self._tmp.cleanup)
        self.case = self._tmp.name
        self.home = os.path.join(self.case, "home")
        os.mkdir(self.home, 0o700)
        self.roots = Roots(home=self.home)
        self.unit_dir = os.path.join(self.home, ".config", "systemd", "user")
        self.unit = os.path.join(self.unit_dir, UNIT_NAME)
        # The daemon's state folder: the installer adds plugin-security/ with the two stores in it, and
        # never writes, reads or removes anything else there.
        self.state = os.path.join(self.home, ".local", "state", "recursion")
        os.makedirs(self.state, 0o700)
        with open(os.path.join(self.state, "runs.sqlite3"), "wb") as handle:
            handle.write(b"rows-v1")
        self.store_dir = os.path.join(self.state, "plugin-security")
        self.breaker = os.path.join(self.store_dir, "breaker.sqlite3")
        self.revoked = os.path.join(self.store_dir, "revoked.sqlite3")
        self.homes = os.path.join(self.state, "homes")

    def test_install_writes_the_unit_and_install_twice_equals_install_once(self) -> None:
        state_before = _tree(self.state)
        plan = install(self.roots, EXEC)
        self.assertEqual((plan.action, plan.changed, plan.unit), ("install", True, self.unit))
        self.assertEqual(plan.commands, plan_commands("install"))
        self.assertEqual(plan.stores, (("breaker_store", self.breaker, True), ("revocation_store", self.revoked, True)))
        self.assertEqual(_read(self.unit), render_unit(EXEC))
        self.assertEqual(stat.S_IMODE(os.stat(self.unit).st_mode), 0o644)
        state_after = _tree(self.state)
        self.assertEqual(set(state_after) - set(state_before), {self.store_dir, self.breaker, self.revoked, self.homes})
        self.assertEqual({path: state_after[path] for path in state_before}, state_before)
        once = _tree(self.home)
        again = install(self.roots, EXEC)
        self.assertEqual((again.action, again.changed, again.unit), ("install", False, self.unit))
        self.assertEqual(again.stores, (("breaker_store", self.breaker, False), ("revocation_store", self.revoked, False)))
        self.assertEqual(_tree(self.home), once)
        self.assertEqual(sorted(os.listdir(self.unit_dir)), [UNIT_NAME])  # no temporary file left
        self.assertEqual(sorted(os.listdir(self.store_dir)), ["breaker.sqlite3", "revoked.sqlite3"])

    def test_install_makes_the_route_homes_custody_root_owner_only_and_uninstall_keeps_it(self) -> None:
        # Question 15 (default (a)): setup.route_home.check refuses a missing custody root, so install
        # makes <state>/homes, 0700, before the unit; install or upgrade makes it again if it is gone.
        self.assertTrue(install(self.roots, EXEC).changed)
        self.assertEqual(stat.S_IMODE(os.lstat(self.homes).st_mode), 0o700)
        self.assertEqual(os.listdir(self.homes), [])
        os.mkdir(os.path.join(self.homes, "claude_code"), 0o700)  # a route home the launcher made
        self.assertFalse(install(self.roots, EXEC).changed)
        self.assertFalse(upgrade(self.roots, EXEC).changed)
        uninstall(self.roots)
        self.assertEqual(os.listdir(self.homes), ["claude_code"])  # the route homes and their logins stay
        install(self.roots, EXEC)  # the unit again
        shutil.rmtree(self.homes)
        self.assertTrue(install(self.roots, EXEC).changed)  # the unit and the stores are there: only the root
        self.assertEqual(stat.S_IMODE(os.lstat(self.homes).st_mode), 0o700)
        shutil.rmtree(self.homes)
        self.assertTrue(upgrade(self.roots, EXEC).changed)
        self.assertEqual(stat.S_IMODE(os.lstat(self.homes).st_mode), 0o700)

    def test_a_unit_gone_or_replaced_while_the_stores_are_made_is_refused_not_answered(self) -> None:
        # Review 1 of #410, DeepSeek F1: between the read and the answer install and upgrade make the stores
        # and the custody root; a unit removed (or replaced) then was answered "changed: false" with no
        # unit on disk. The unit found is held open until the answer and checked against its path last.
        module = importlib.import_module("recursion_core.daemon_install.install")
        real_ensure_stores = module.ensure_stores

        def removing(paths):
            os.unlink(self.unit)
            return real_ensure_stores(paths)

        def replacing(paths):
            os.unlink(self.unit)
            with open(self.unit, "wb") as handle:
                handle.write(render_unit(EXEC).encode())  # the same bytes, another file
            return real_ensure_stores(paths)
        for change, code in ((removing, "unit_missing"), (replacing, "unit_changed")):
            for step in (install, upgrade):
                with self.subTest(step=step.__name__, code=code):
                    if os.path.lexists(self.unit):
                        os.unlink(self.unit)
                    install(self.roots, EXEC)
                    with self.assertRaises(InstallRefused) as caught, \
                            mock.patch.object(module, "ensure_stores", side_effect=change):
                        step(self.roots, EXEC)
                    self.assertEqual(caught.exception.kind, code)
        # The last look at the unit's path comes before the unit is let go (so its inode cannot be reused).
        if os.path.lexists(self.unit):
            os.unlink(self.unit)
        install(self.roots, EXEC)
        real_open, real_close, real_lstat = os.open, os.close, os.lstat
        events, unit_fds = [], set()

        def opening(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if os.fspath(path) == self.unit:
                unit_fds.add(fd)
                events.append("open")
            return fd

        def closing(fd):
            if fd in unit_fds:
                unit_fds.discard(fd)
                events.append("close")
            return real_close(fd)

        def looking(path, *args, **kwargs):
            if os.fspath(path) == self.unit:
                events.append("lstat")
            return real_lstat(path, *args, **kwargs)
        for step in (install, upgrade):
            with self.subTest(step=step.__name__, check="held"):
                events.clear()
                with mock.patch("os.open", side_effect=opening), mock.patch("os.close", side_effect=closing), \
                        mock.patch("os.lstat", side_effect=looking):
                    self.assertFalse(step(self.roots, EXEC).changed)
                self.assertEqual(events.count("close"), 1, events)
                self.assertEqual(events[-1], "close", events)
                self.assertEqual(events[-2], "lstat", events)  # the look at the answer, with the unit still held

    def test_a_unit_rewritten_in_place_while_the_stores_are_made_is_refused(self) -> None:
        # Review 2 of #410, DeepSeek F1-a: rewritten in place (the same inode, other bytes) the unit passed the
        # path's identity check and was answered "changed: false". The bytes are read again through the held
        # descriptor at the answer, one past their length, so an append shows too.
        module = importlib.import_module("recursion_core.daemon_install.install")
        real_ensure_stores = module.ensure_stores

        def rewriting(new_bytes):
            def ensure(paths):
                with open(self.unit, "r+b") as handle:
                    handle.truncate(0)
                    handle.write(new_bytes)
                return real_ensure_stores(paths)
            return ensure
        for name, new_bytes in (("other bytes", b"# rewritten in place\n"),
                                ("appended", render_unit(EXEC).encode() + b"# appended\n")):
            for step in (install, upgrade):
                with self.subTest(change=name, step=step.__name__):
                    if os.path.lexists(self.unit):
                        os.unlink(self.unit)
                    install(self.roots, EXEC)
                    inode = os.stat(self.unit).st_ino
                    with self.assertRaises(InstallRefused) as caught, \
                            mock.patch.object(module, "ensure_stores", side_effect=rewriting(new_bytes)):
                        step(self.roots, EXEC)
                    self.assertEqual(caught.exception.kind, "unit_changed")
                    self.assertIn("was rewritten while it was read", caught.exception.detail)
                    self.assertEqual(os.stat(self.unit).st_ino, inode)  # the same file: only its bytes moved

    def test_a_folder_another_caller_makes_first_is_used_not_raised(self) -> None:
        # Review 2 of #410, DeepSeek F8 (older than slice 2): a second installer made a folder between this one's
        # look and its mkdir, and FileExistsError came out raw. Such a folder is held to the same rule and used.
        shutil.rmtree(os.path.join(self.home, ".local"))
        real_mkdir = os.mkdir

        def the_other_caller_first(path, mode=0o777, *args, **kwargs):
            real_mkdir(path, 0o700)
            return real_mkdir(path, mode, *args, **kwargs)
        with mock.patch("os.mkdir", side_effect=the_other_caller_first):
            plan = install(self.roots, EXEC)
        self.assertTrue(plan.changed)
        self.assertEqual(_read(self.unit), render_unit(EXEC))
        self.assertTrue(os.path.isdir(self.homes))

        def a_writable_one_first(path, mode=0o777, *args, **kwargs):
            real_mkdir(path, 0o700)
            os.chmod(path, 0o777)  # made by the other caller, but open to everyone: refused, not used
            return real_mkdir(path, mode, *args, **kwargs)
        other = os.path.join(self.case, "other-home")
        os.mkdir(other, 0o700)
        with self.assertRaises(InstallRefused) as caught, mock.patch("os.mkdir", side_effect=a_writable_one_first):
            install(Roots(other), EXEC)
        self.assertEqual(caught.exception.kind, "folder_untrusted")

    def test_a_custody_root_its_owner_cannot_use_is_refused(self) -> None:
        # Review 1 of #410, DeepSeek F3: a custody root at 0000 has no group or world bit and was accepted,
        # yet neither the launcher nor route_home.check can use it. Its owner needs read, write and search.
        os.mkdir(self.homes, 0o700)
        self.addCleanup(os.chmod, self.homes, 0o700)
        for mode in (0o000, 0o600, 0o500, 0o300, 0o100):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.homes, mode)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    install(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "folder_untrusted")
                self.assertEqual(caught.exception.detail, f"{self.homes} must be readable, writable and searchable "
                                 "by its owner; `chmod 700` it")
                self.assertEqual(_tree(self.home), before)  # no store, no unit
        os.chmod(self.homes, 0o700)
        self.assertTrue(install(self.roots, EXEC).changed)

    def test_ensure_stores_refuses_what_is_not_owned_paths(self) -> None:
        # Review 1 of #410, DeepSeek F5: every other entry refuses a wrong argument typed; this one raised
        # AttributeError (a Roots is the easy mistake: every other entry takes one).
        module = importlib.import_module("recursion_core.daemon_install.install")
        for wrong in (self.roots, None, self.home):
            with self.subTest(argument=type(wrong).__name__):
                with self.assertRaises(InstallRefused) as caught:
                    module.ensure_stores(wrong)
                self.assertEqual(caught.exception.kind, "paths")
        self.assertFalse(os.path.lexists(self.store_dir))

    def test_a_custody_root_open_to_anyone_else_is_refused_before_anything_is_made(self) -> None:
        os.mkdir(self.homes, 0o700)
        for mode in (0o740, 0o720, 0o710, 0o704, 0o702, 0o701):  # each bit alone
            with self.subTest(mode=oct(mode)):
                os.chmod(self.homes, mode)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    install(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "folder_untrusted")
                if mode & 0o022:  # a write bit: the rule every folder on the way is held to answers first
                    expected = f"{self.homes} can be written by group or world; `chmod go-w` it"
                else:
                    expected = f"{self.homes} is open to group or world; route homes need it owner-only: `chmod 700` it"
                self.assertEqual(caught.exception.detail, expected)
                self.assertEqual(_tree(self.home), before)  # no store, no unit
        os.chmod(self.homes, 0o700)
        install(self.roots, EXEC)
        os.chmod(self.homes, 0o750)
        before = _tree(self.home)
        with self.assertRaises(InstallRefused) as caught:
            upgrade(self.roots, EXEC_NEXT)
        self.assertEqual(caught.exception.kind, "folder_untrusted")
        self.assertEqual(_tree(self.home), before)
        os.rmdir(self.homes)
        os.symlink(self.store_dir, self.homes)  # a link where the root belongs
        with self.assertRaises(InstallRefused) as caught:
            install(self.roots, EXEC)
        self.assertEqual(caught.exception.kind, "symlink_refused")

    def test_the_custody_root_is_the_launchers_own(self) -> None:
        self.assertEqual(layout.HOMES_FOLDER, "homes")
        self.assertEqual(owned_paths(self.roots).homes, os.path.join(self.state, "homes"))
        launcher = Path(importlib.util.find_spec("recursion_core.daemon.launcher").origin).read_text(encoding="utf-8")
        self.assertIn("private_dir(self._state / 'homes' / self.engine)", launcher)

    def test_a_new_unit_folder_is_owner_only_and_an_existing_one_is_left_as_it_is(self) -> None:
        install(self.roots, EXEC)
        for path in (os.path.join(self.home, ".config"), os.path.dirname(self.unit_dir), self.unit_dir):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o700, path)
        other = os.path.join(self.case, "other-home")
        os.makedirs(os.path.join(other, ".config"), 0o755)
        os.chmod(os.path.join(other, ".config"), 0o755)
        install(Roots(other), EXEC)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(other, ".config")).st_mode), 0o755)

    def test_install_refuses_a_different_existing_unit_and_leaves_it(self) -> None:
        install(self.roots, EXEC)
        before = _tree(self.home)
        with self.assertRaises(InstallRefused) as caught:
            install(self.roots, EXEC_NEXT)
        self.assertEqual(caught.exception.kind, "unit_differs")
        self.assertIn("recursiond upgrade", caught.exception.detail)
        self.assertEqual(_tree(self.home), before)

    def test_upgrade_rewrites_the_unit_and_changes_nothing_when_it_is_current(self) -> None:
        install(self.roots, EXEC)
        state_before = _tree(self.state)
        plan = upgrade(self.roots, EXEC_NEXT)
        self.assertEqual((plan.action, plan.changed), ("upgrade", True))
        self.assertEqual(plan.commands, plan_commands("upgrade"))
        self.assertIn(PY_NEXT, _read(self.unit))
        self.assertEqual(stat.S_IMODE(os.stat(self.unit).st_mode), 0o644)
        current = _tree(self.home)
        self.assertFalse(upgrade(self.roots, EXEC_NEXT).changed)
        self.assertEqual(_tree(self.home), current)
        self.assertEqual(_tree(self.state), state_before)
        self.assertEqual(sorted(os.listdir(self.unit_dir)), [UNIT_NAME])

    def test_upgrade_replaces_a_hand_placed_unit(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        with open(self.unit, "w", encoding="utf-8") as handle:
            handle.write("[Service]\nEnvironment=PYTHONPATH=%h/.local/lib/recursion/core\nExecStart=/old\n")
        self.assertTrue(upgrade(self.roots, EXEC).changed)
        self.assertEqual(_read(self.unit), render_unit(EXEC))

    # The S6 integration sweep, F1 on #410 (P1): upgrade replaced a hand-placed unit that set the daemon's state
    # folder elsewhere, and the daemon then opened fresh stores in ~/.local/state without the revocations kept in
    # its own. Such a unit is refused before anything is made, and left as it is.
    def test_upgrade_refuses_a_unit_that_keeps_the_state_elsewhere_and_changes_nothing(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        custom = os.path.join(self.case, "custom-state")
        cases = (
            (f"Environment=XDG_STATE_HOME={custom}\n", f"sets XDG_STATE_HOME={custom}"),
            (f'Environment="A=1" "XDG_STATE_HOME={custom} two"\n', f"sets XDG_STATE_HOME={custom} two"),
            (f"Environment=XDG_STATE_HOME=%h/.local/state\nEnvironment=XDG_STATE_HOME={custom}\n",
             f"sets XDG_STATE_HOME={custom}"),
            (f"Environment=A=1 \\\n    XDG_STATE_HOME={custom}\n", f"sets XDG_STATE_HOME={custom}"),
            ("Environment=XDG_STATE_HOME=%h/other\n", "sets XDG_STATE_HOME=%h/other"),
            ("Environment=XDG_STATE_HOME=relative\n", "sets XDG_STATE_HOME=relative"),
            ("EnvironmentFile=%h/.config/recursion.env\n",
             "reads EnvironmentFile=%h/.config/recursion.env, which can set XDG_STATE_HOME"),
            ("EnvironmentFile=-/etc/recursion.env\n", "reads EnvironmentFile=-/etc/recursion.env, which can set XDG_STATE_HOME"),
            ("PassEnvironment=HOME XDG_STATE_HOME\n", "passes the user manager's own XDG_STATE_HOME"),
            (f'Environment="XDG_STATE_HOME={custom}\n', "which cannot be read"),
        )
        for service, said in cases:
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Unit]\nDescription=by hand\n[Service]\n{service}ExecStart=/old/python -m x\n")
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertIn(f"move that state folder to {self.state}", caught.exception.detail)
                self.assertEqual(_tree(self.home), before)  # the unit as it was; no store, no custody root
                self.assertFalse(os.path.lexists(self.store_dir))
        with open(self.unit, "wb") as handle:
            handle.write(b"[Service]\nEnvironment=XDG_STATE_HOME=\xff\nExecStart=/old\n")
        with self.assertRaises(InstallRefused) as caught:
            upgrade(self.roots, EXEC)
        self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
        self.assertIn("is not UTF-8 text", caught.exception.detail)
        self.assertFalse(os.path.lexists(self.store_dir))

    def test_upgrade_still_replaces_a_unit_whose_state_is_the_default(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        custom = os.path.join(self.case, "custom-state")
        for service in ("",  # no setting: the user manager's, or the default
                        "Environment=XDG_STATE_HOME=%h/.local/state\n",
                        f"Environment=XDG_STATE_HOME={self.home}/.local/state/\n",
                        f"Environment=XDG_STATE_HOME={custom}\nEnvironment=\n",  # an empty one drops those before it
                        f"Environment=XDG_STATE_HOME={custom}\nUnsetEnvironment=XDG_STATE_HOME\n",
                        "EnvironmentFile=/etc/recursion.env\nUnsetEnvironment=XDG_STATE_HOME HOME\n",
                        "PassEnvironment=XDG_STATE_HOME\nPassEnvironment=\n",
                        "EnvironmentFile=/etc/recursion.env\nEnvironmentFile=\n",
                        f"[Install]\nEnvironment=XDG_STATE_HOME={custom}\n"):  # not the [Service] section's
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Service]\n{service}ExecStart=/old\n")
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # DeepSeek's round 9 on #382 (6ba00157): three spellings of a unit got past the check. H9-1: a NUL byte in a value
    # raised ValueError out of upgrade, a traceback for the command. H9-2: the unit's own HOME moves the daemon's
    # default state folder (Path.home() reads it), and it was not read. H9-3: a byte order mark before [Service] hid
    # the section, which systemd still reads.
    def test_upgrade_refuses_a_nul_byte_a_home_of_its_own_and_a_section_behind_a_byte_order_mark(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        elsewhere = os.path.join(self.case, "elsewhere")
        cases = (
            # a NUL ends the line, as in systemd 255 (Grok R1 of round 11): the value is /a
            ("[Service]\nEnvironment=XDG_STATE_HOME=/a\0b\nExecStart=/old\n", "sets XDG_STATE_HOME=/a:"),
            ("[Service]\nEnvironment=HOME=/a\0b\nExecStart=/old\n", "sets HOME=/a, so"),
            (f"[Service]\nEnvironment=HOME={elsewhere}\nExecStart=/old\n",
             f"sets HOME={elsewhere}, so the daemon's default state folder is under it"),
            (f"[Service]\nEnvironment=XDG_STATE_HOME=%h/x HOME={elsewhere}\nUnsetEnvironment=XDG_STATE_HOME\nExecStart=/old\n",
             f"sets HOME={elsewhere}"),
            ("[Service]\nEnvironmentFile=/etc/recursion.env\nUnsetEnvironment=XDG_STATE_HOME\nExecStart=/old\n",
             "reads EnvironmentFile=/etc/recursion.env, which can set HOME"),
            (f"\ufeff[Service]\nEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n", f"sets XDG_STATE_HOME={elsewhere}"),
            (f"\ufeff[Service]\nEnvironment=HOME={elsewhere}\nExecStart=/old\n", f"sets HOME={elsewhere}"),
        )
        for text, said in cases:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)  # the unit as it was
        for service in ("Environment=HOME=%h\n", f"Environment=HOME={self.home}/\n",
                        f"Environment=HOME={elsewhere} XDG_STATE_HOME=%h/.local/state\n",  # XDG_STATE_HOME decides
                        f"Environment=HOME={elsewhere}\nUnsetEnvironment=HOME\n",
                        "EnvironmentFile=/etc/recursion.env\nUnsetEnvironment=XDG_STATE_HOME HOME\n",
                        "PassEnvironment=HOME\n"):  # the user manager's own HOME is the home's
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"\ufeff[Service]\n{service}ExecStart=/old\n")
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # DeepSeek's round 10 on #382 (23f76e4a), F10-1: UnsetEnvironment=NAME=value was read as dropping NAME whatever its
    # value; systemd drops only that exact assignment, so Environment=HOME=/srv/other stays in force.
    def test_an_unset_of_another_value_leaves_the_assignment_in_force(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        elsewhere = os.path.join(self.case, "elsewhere")
        for service, said in ((f"Environment=HOME={elsewhere}\nUnsetEnvironment=HOME=/not-it\n", f"sets HOME={elsewhere}"),
                              (f"Environment=XDG_STATE_HOME={elsewhere}\nUnsetEnvironment=XDG_STATE_HOME=/not-it\n",
                               f"sets XDG_STATE_HOME={elsewhere}"),
                              ("EnvironmentFile=/etc/recursion.env\nUnsetEnvironment=XDG_STATE_HOME=/x HOME=/y\n",
                               "reads EnvironmentFile=/etc/recursion.env, which can set XDG_STATE_HOME")):
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Service]\n{service}ExecStart=/old\n")
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)  # the unit as it was
        for service in (f"Environment=HOME={elsewhere}\nUnsetEnvironment=HOME={elsewhere}\n",  # the exact assignment
                        f"Environment=XDG_STATE_HOME={elsewhere}\nUnsetEnvironment=XDG_STATE_HOME={elsewhere}\n"):
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Service]\n{service}ExecStart=/old\n")
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # DeepSeek's round 3 on #410, F3-2, the part the assignment case does not cover: a valued unset with no
    # Environment= assignment may remove the user manager's own value, which this package does not read.
    def test_a_valued_unset_with_no_assignment_cannot_be_told(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        for value in ("/not-it", ""):
            shown = f"XDG_STATE_HOME={value}"
            text = f"[Service]\nUnsetEnvironment={shown}\nExecStart=/old\n"
            with self.subTest(value=value):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(f"has UnsetEnvironment={shown}", caught.exception.detail)
                self.assertIn("cannot be told", caught.exception.detail)
                self.assertFalse(os.path.lexists(self.store_dir))
                self.assertEqual(_tree(self.home), before)
                self.assertEqual(_read(self.unit), text)

    # DeepSeek's round 3 on #410, F3-4: the path was checked and then the bytes, so a new file put at the path
    # between them was answered ok. The byte check runs first; the name check is last and sees that file.
    def test_a_replacement_before_the_byte_check_is_refused_when_the_name_is_checked_last(self) -> None:
        install(self.roots, EXEC)
        foreign = b"# not our unit, put there between the checks\n"
        # The package attribute ``install`` is the function; the module stays in sys.modules.
        import sys
        install_module = sys.modules["recursion_core.daemon_install.install"]
        real_holds = install_module.still_holds

        def holds(path: str, read) -> None:
            os.unlink(path)  # the descriptor still holds the file that was read; the path gets a new inode
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            try:
                os.write(fd, foreign)
            finally:
                os.close(fd)
            return real_holds(path, read)

        for action in (install, upgrade):
            with self.subTest(action=action.__name__):
                with open(self.unit, "wb") as handle:
                    handle.write(render_unit(EXEC).encode())
                with mock.patch.object(install_module, "still_holds", holds):
                    with self.assertRaises(InstallRefused) as caught:
                        action(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_changed")
                self.assertIn("was replaced while it was read", caught.exception.detail)
                self.assertEqual(Path(self.unit).read_bytes(), foreign)

    # Grok's round 10 on #382 (23f76e4a). R2: an empty XDG_STATE_HOME= was refused, but the daemon reads an empty value as
    # the default (daemon/__main__.py: XDG_STATE_HOME or Path.home()); the unit's HOME then decides. R3: str.splitlines
    # ended lines at \v, \f, \x1c-\x1e, \x85, \u2028 and \u2029, which systemd reads within a line, so the check could
    # read a section systemd never sees, and miss an Environment line systemd applies.
    def test_lines_end_where_systemd_ends_them_and_an_empty_state_home_is_the_default(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        elsewhere = os.path.join(self.case, "elsewhere")
        refused = [(f"Environment=XDG_STATE_HOME= HOME={elsewhere}\n", f"sets HOME={elsewhere}"),
                   ("Environment=HOME=\n", "sets HOME=, so the daemon's default state folder is under it")]
        replaced = ["Environment=XDG_STATE_HOME=\n", "Environment=XDG_STATE_HOME=\nEnvironment=HOME=%h\n"]
        for end in ("\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"):
            # systemd reads "A=1<end>[Unit]" as one assignment, so the next line is still [Service]'s
            refused.append((f"Environment=A=1{end}[Unit]\nEnvironment=XDG_STATE_HOME={elsewhere}\n",
                            f"sets XDG_STATE_HOME={elsewhere}"))
            # and "A=1<end>Environment=..." as one assignment too: no XDG_STATE_HOME is set
            replaced.append(f"Environment=A=1{end}Environment=XDG_STATE_HOME={elsewhere}\n")
        for service, said in refused:
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Service]\n{service}ExecStart=/old\n")
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)  # the unit as it was
        for service in replaced:
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Service]\n{service}ExecStart=/old\n")
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # DeepSeek's round 11 on #382 (1e2c139e). F11-1: a directive line with no '=' was read as an empty one, dropping the
    # values before it; systemd ignores such a line. F11-2: a comment line inside a continuation was joined as text, so a
    # line after it was read as a directive systemd never applies (systemd skips the comment and joins the next line).
    # The same parser: a comment line ending in a backslash is not continued, and an even run of trailing backslashes
    # is escaped backslashes, not a continuation.
    def test_lines_without_an_equals_sign_and_comments_in_continuations_are_read_as_systemd_reads_them(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        elsewhere = os.path.join(self.case, "elsewhere")
        refused = [
            (f"Environment=XDG_STATE_HOME={elsewhere}\nEnvironment\n", f"sets XDG_STATE_HOME={elsewhere}"),
            (f"Environment=XDG_STATE_HOME={elsewhere}\n  Environment  \n", f"sets XDG_STATE_HOME={elsewhere}"),
            ("PassEnvironment=XDG_STATE_HOME\nPassEnvironment\n", "passes the user manager's own XDG_STATE_HOME"),
            ("EnvironmentFile=/etc/recursion.env\nEnvironmentFile\n", "reads EnvironmentFile=/etc/recursion.env"),
            (f"Environment=HOME={elsewhere} A=1 \\\n# a comment\nUnsetEnvironment=HOME\n", f"sets HOME={elsewhere}"),
            (f"Environment=HOME={elsewhere} A=1 \\\n; a comment\n  # another\nUnsetEnvironment=HOME\n", f"sets HOME={elsewhere}"),
            (f"# a comment \\\nEnvironment=XDG_STATE_HOME={elsewhere}\n", f"sets XDG_STATE_HOME={elsewhere}"),
            (f"Environment=A=b\\\\\nEnvironment=XDG_STATE_HOME={elsewhere}\n", f"sets XDG_STATE_HOME={elsewhere}"),
        ]
        replaced = [
            f"Environment=HOME={elsewhere}\nUnsetEnvironment=HOME\nUnsetEnvironment\n",  # the bare line drops nothing
            "Environment=A=1 \\\n# a comment\nXDG_STATE_HOME=%h/.local/state\n",  # joined: this unit's own folder
            f"Environment=A=b\\\\\\\nXDG_STATE_HOME={elsewhere}\nUnsetEnvironment=XDG_STATE_HOME\n",  # an odd run continues
        ]
        for service, said in refused:
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Service]\n{service}ExecStart=/old\n")
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)  # the unit as it was
        for service in replaced:
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Service]\n{service}ExecStart=/old\n")
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # Grok's round 11 on #382 (1e2c139e). R1: systemd 255 ends a line at a NUL byte too, so "Environment=A=1<NUL>
    # Environment=XDG_STATE_HOME=..." sets the folder, and the check read one line. R3: systemd decodes C escapes by its
    # own table in these settings, quotes or none (\x45 is E, \105 is E, \s a space), where shlex made them letters, so
    # an escaped name was not seen. An escape this check does not follow is refused, as is one systemd refuses.
    def test_a_nul_ends_a_line_and_escapes_are_read_by_systemds_table(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        elsewhere = os.path.join(self.case, "elsewhere")
        refused = [
            (f"Environment=A=1\0Environment=XDG_STATE_HOME={elsewhere}\n", f"sets XDG_STATE_HOME={elsewhere}:"),
            ("Environment=XDG_STATE_HOM" + "\\x45" + f"={elsewhere}\n", f"sets XDG_STATE_HOME={elsewhere}:"),
            ("Environment='XDG_STATE_HOM" + "\\105" + f"={elsewhere}'\n", f"sets XDG_STATE_HOME={elsewhere}:"),
            ("Environment=\"HOM" + "\\u0045" + f"={elsewhere}\"\n", f"sets HOME={elsewhere}, so"),
            ("Environment=XDG_STATE_HOME=/a" + "\\q" + "b\n", "which cannot be read"),  # not in systemd's table
            ("Environment=XDG_STATE_HOME=" + "\\x00" + "\n", "which cannot be read"),  # systemd refuses a NUL
            ("Environment=XDG_STATE_HOME=/a" + "\\xe9" + "\n", "which cannot be read"),  # a byte above 0x7f
        ]
        replaced = [
            "Environment=XDG_STATE_HOME=%h/.local/stat" + "\\x65" + "\n",  # this unit's own folder, spelled with an escape
            f"Environment=HOME={elsewhere}\nUnsetEnvironment=HOM" + "\\x45" + "\n",  # HOME dropped
            "Environment=A=1" + "\\s" + "XDG_STATE_HOME=/elsewhere\n",  # an escaped space does not end the word
        ]
        for service, said in refused:
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Service]\n{service}ExecStart=/old\n")
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)  # the unit as it was
        for service in replaced:
            with self.subTest(service=service):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(f"[Service]\n{service}ExecStart=/old\n")
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # Grok's round 12 on #382 (d69b40a0), as review 13 corrected it. The first column-0 mark is read with its
    # line; a later one stays on the key. A backslash then a blank ends the line, that assignment is unused,
    # and the next line is read on its own.
    def test_a_later_byte_order_mark_is_refused_and_a_blank_after_a_backslash_ends_the_line(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        elsewhere = os.path.join(self.case, "elsewhere")
        refused = [
            # the one mark is on the elsewhere assignment, so systemd applies it
            (f"[Service]\nEnvironment=A=1\n\ufeffEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            # the one mark is on the section; the assignment after it is applied
            (f"[Unit]\nDescription=x\n\ufeff[Service]\nEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            # a backslash and then a blank: the line does not continue, so the next one is read on its own
            (f"[Service]\nDescription=x \\ \nEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            (f"[Service]\nDescription=x \\\t\nEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            # a backslash and a blank keeps the words on that line; the next line replaces them
            (f"[Service]\nEnvironment=XDG_STATE_HOME=%h/.local/state \\ \nEnvironment=XDG_STATE_HOME={elsewhere}\n"
             "ExecStart=/old\n", f"sets XDG_STATE_HOME={elsewhere}:"),
        ]
        replaced = [
            "[Service]\nEnvironment=A=\ufeff\nExecStart=/old\n",  # a mark inside a value, not at a line's start
            "[Service]\nEnvironment=A=1 \\\n# a comment\nXDG_STATE_HOME=%h/.local/state\nExecStart=/old\n",
            # a mark at byte 0 spends the one skip; the later mark stays on the key, so elsewhere is not applied
            f"\ufeff[Service]\n\ufeffEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
        ]
        for text, said in refused:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)  # the unit as it was
        for text in replaced:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # Grok's review 13 on #382 (7fe69149). R1: systemd skips one column-0 mark and reads that line. A mark at
    # byte 0 is that one. A later column-0 mark stays on the key, so the key is not Environment and the
    # assignment is not applied. Refusing every line-leading mark kept units whose state folder is the default.
    def test_the_first_column_zero_mark_is_read_and_a_later_one_stays_on_the_key(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        elsewhere = os.path.join(self.case, "elsewhere")
        refused = [
            # the one mark is on the elsewhere assignment: systemd reads it, so the unit is kept
            (f"[Service]\n\ufeffEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            # the one mark is on the section: the assignment after it is read
            (f"[Unit]\nDescription=x\n\ufeff[Service]\nEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
        ]
        replaced = [
            # a harmless mark: the line is read, and the state folder stays the default
            "[Service]\n\ufeffEnvironment=A=1\nExecStart=/old\n",
            # a mark at byte 0 spends the skip; the later mark stays on the key, so elsewhere is not applied
            f"\ufeff[Service]\n\ufeffEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
        ]
        for text, said in refused:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)
        for text in replaced:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # Grok's review 13 on #382 (7fe69149). R2: a backslash then a space or a tab ends the line, and systemd
    # ignores that assignment and keeps reading. Refusing the whole unit there kept units whose applied
    # assignments leave the default folder.
    def test_a_backslash_then_a_blank_leaves_that_assignment_unused(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        elsewhere = os.path.join(self.case, "elsewhere")
        refused = [
            # the broken line is unused; a later line that names another folder is kept
            (f"[Service]\nEnvironment=XDG_STATE_HOME=%h/.local/state \\ \n"
             f"Environment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            (f"[Service]\nEnvironment=XDG_STATE_HOME=%h/.local/state \\\t\n"
             f"Environment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            # a description does not continue across a backslash and a blank, so the next assignment counts
            (f"[Service]\nDescription=x \\ \nEnvironment=XDG_STATE_HOME={elsewhere}\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
        ]
        replaced = [
            # the elsewhere words stay, and a later line that names the default folder replaces them
            f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere} \\ \n"
            "Environment=XDG_STATE_HOME=%h/.local/state\nExecStart=/old\n",
            f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere} \\\t\n"
            "Environment=XDG_STATE_HOME=%h/.local/state\nExecStart=/old\n",
        ]
        for text, said in refused:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)
        for text in replaced:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # Grok's review 13 on #382 (7fe69149). R3: a \u or \U escape of a noncharacter is not followed, the way a
    # surrogate is not. systemd ignores that assignment and keeps an earlier folder. Following the escape let
    # /.. name the default folder, and upgrade rewrote the unit.
    def test_a_noncharacter_escape_does_not_name_the_default_folder(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        earlier = "/srv/old-state"
        overrides = (
            r"%h/.local/state/\U0000ffff/..",
            r"%h/.local/state/\uffff/..",
            r"%h/.local/state/\U0000fffe/..",
            r"%h/.local/state/\U0000fdd0/..",
            r"%h/.local/state/\U0000fdef/..",
            r"%h/.local/state/\U0010ffff/..",
            r"%h/.local/state/\U0001ffff/..",
        )
        for value in overrides:
            with self.subTest(value=value):
                text = (f"[Service]\nEnvironment=XDG_STATE_HOME={earlier}\n"
                        f"Environment=XDG_STATE_HOME={value}\nExecStart=/old\n")
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                # the bad escape stores nothing on its line; the earlier assignment is the one systemd applies
                self.assertIn(f"sets XDG_STATE_HOME={earlier}:", caught.exception.detail)
                self.assertEqual(_tree(self.home), before)
        # a plain override to the default folder is still rewritten: systemd accepts that assignment
        with open(self.unit, "w", encoding="utf-8") as handle:
            handle.write(f"[Service]\nEnvironment=XDG_STATE_HOME={earlier}\n"
                         "Environment=XDG_STATE_HOME=%h/.local/state\nExecStart=/old\n")
        self.assertTrue(upgrade(self.roots, EXEC).changed)
        self.assertEqual(_read(self.unit), render_unit(EXEC))

    # Grok's review 14 on #382 (29794e9d). R1: a backslash then a blank does not drop the line. systemd keeps
    # every word it already stored and stops the line. Dropping the line let upgrade rewrite a unit whose
    # state folder is another one.
    def test_a_backslash_then_a_blank_keeps_the_words_already_read(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        elsewhere = os.path.join(self.case, "elsewhere")
        refused = [
            (f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere} \\ \nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            (f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere} \\\t\nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            (f'[Service]\nEnvironment="XDG_STATE_HOME={elsewhere}" \\ \nExecStart=/old\n',
             f"sets XDG_STATE_HOME={elsewhere}:"),
            (f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere} \\\\\\ \nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            (f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere} \\q \\ \nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            (f"[Service]\nEnvironment=A=1 XDG_STATE_HOME={elsewhere} \\ \nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
            ("[Service]\nPassEnvironment=XDG_STATE_HOME \\ \nExecStart=/old\n",
             "passes the user manager's own XDG_STATE_HOME"),
            ("[Service]\nPassEnvironment=HOME XDG_STATE_HOME \\ \nExecStart=/old\n",
             "passes the user manager's own XDG_STATE_HOME"),
            (f"[Service]\nEnvironment=HOME={elsewhere} \\ \nExecStart=/old\n",
             f"sets HOME={elsewhere}, so"),
            # the name before the blank is not the one that moves the state; the earlier assignment stays
            (f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere}\nUnsetEnvironment=OTHER \\ \nExecStart=/old\n",
             f"sets XDG_STATE_HOME={elsewhere}:"),
        ]
        replaced = [
            # a later line names the default folder, so that line wins
            f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere} \\ \n"
            "Environment=XDG_STATE_HOME=%h/.local/state\nExecStart=/old\n",
            # the name before the blank is applied, so the earlier elsewhere assignment is dropped
            f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere}\n"
            "UnsetEnvironment=XDG_STATE_HOME \\ \nExecStart=/old\n",
            f"[Service]\nEnvironment=XDG_STATE_HOME={elsewhere}\n"
            f"UnsetEnvironment=XDG_STATE_HOME={elsewhere} \\ \nExecStart=/old\n",
        ]
        for text, said in refused:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)
        for text in replaced:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    # Grok's review 14 on #382 (29794e9d). R2: a \u noncharacter skips that word and the line continues; a \U
    # noncharacter stops the line. A unit whose applied assignments leave the default folder is rewritten.
    # An earlier folder is kept. Following every noncharacter let /.. name the default over that folder.
    def test_a_noncharacter_escape_follows_systemds_two_outcomes(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        refused = [
            # \U stops the line: the later default is not read, and /srv/old stays
            ("[Service]\n"
             "Environment=XDG_STATE_HOME=/srv/old "
             "XDG_STATE_HOME=/x/\\U0010FFFF "
             "XDG_STATE_HOME=%h/.local/state\n"
             "ExecStart=/old\n",
             "sets XDG_STATE_HOME=/srv/old:"),
            # the second line stops before it can name the default through /..
            ("[Service]\n"
             "Environment=XDG_STATE_HOME=/srv/old-state\n"
             "Environment=XDG_STATE_HOME=%h/.local/state/\\U0000FFFF/..\n"
             "ExecStart=/old\n",
             "sets XDG_STATE_HOME=/srv/old-state:"),
        ]
        replaced = [
            # a lone bad word stores nothing; the folder is the default
            "[Service]\nEnvironment=XDG_STATE_HOME=/srv/x/\\uFFFF/..\nExecStart=/old\n",
            "[Service]\nEnvironment=XDG_STATE_HOME=%h/.local/state/\\U0000FFFF/..\nExecStart=/old\n",
            # \u skips that word and the later default is read
            "[Service]\n"
            "Environment=XDG_STATE_HOME=/srv/old "
            "XDG_STATE_HOME=/x/\\uFFFF "
            "XDG_STATE_HOME=%h/.local/state\n"
            "ExecStart=/old\n",
        ]
        for text, said in refused:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    upgrade(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_state_elsewhere")
                self.assertIn(said, caught.exception.detail)
                self.assertEqual(_tree(self.home), before)
        for text in replaced:
            with self.subTest(text=text):
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write(text)
                self.assertTrue(upgrade(self.roots, EXEC).changed)
                self.assertEqual(_read(self.unit), render_unit(EXEC))

    def test_upgrade_without_a_unit_is_refused(self) -> None:
        with self.assertRaises(InstallRefused) as caught:
            upgrade(self.roots, EXEC)
        self.assertEqual(caught.exception.kind, "unit_missing")
        self.assertFalse(os.path.lexists(self.unit_dir))
        self.assertFalse(os.path.lexists(self.store_dir))  # refused before any store is made

    def test_an_existing_unit_another_user_could_change_is_refused_by_install_and_rewritten_by_upgrade(self) -> None:
        # Review 3 of #382, DeepSeek L1: the same bytes are not enough. A unit group or world can
        # write, or another user owns, is refused by install (unit_untrusted, left as it is); upgrade
        # writes it again, ours and 0644. Owner-only modes are fine: only another user's write counts.
        install(self.roots, EXEC)
        for mode in (0o664, 0o646, 0o666, 0o620, 0o602):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.unit, mode)
                before = _tree(self.home)
                with self.assertRaises(InstallRefused) as caught:
                    install(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_untrusted")
                self.assertEqual(caught.exception.detail, f"{self.unit} can be written by group or world; "
                                 "`recursiond upgrade` writes it again, ours and 0644")
                self.assertEqual(_tree(self.home), before)
                plan = upgrade(self.roots, EXEC)
                self.assertEqual((plan.action, plan.changed), ("upgrade", True))
                self.assertEqual(stat.S_IMODE(os.stat(self.unit).st_mode), 0o644)
                self.assertEqual(_read(self.unit), render_unit(EXEC))
                self.assertFalse(install(self.roots, EXEC).changed)
                self.assertEqual(sorted(os.listdir(self.unit_dir)), [UNIT_NAME])
        real_fstat, inode = os.fstat, os.stat(self.unit).st_ino

        def other_owner(fd, *args, **kwargs):  # the owner is read from the descriptor the unit was read through
            info = real_fstat(fd, *args, **kwargs)
            if info.st_ino == inode:
                fields = list(info[:10])
                fields[4] = info.st_uid + 1
                return os.stat_result(fields)
            return info
        with mock.patch("os.fstat", side_effect=other_owner):
            with self.assertRaises(InstallRefused) as caught:
                install(self.roots, EXEC)
            self.assertEqual(caught.exception.kind, "unit_untrusted")
            self.assertIn(f"{self.unit} is owned by another user", caught.exception.detail)
            self.assertTrue(upgrade(self.roots, EXEC).changed)
        for mode in (0o600, 0o644, 0o640, 0o604):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.unit, mode)
                self.assertFalse(install(self.roots, EXEC).changed)
                self.assertFalse(upgrade(self.roots, EXEC).changed)
                self.assertEqual(stat.S_IMODE(os.stat(self.unit).st_mode), mode)

    def test_a_unit_removed_or_replaced_while_it_is_read_is_refused_not_answered(self) -> None:
        # Review 4 of #382, DeepSeek L4-1, and review 5, M5-1: a concurrent uninstall removes the unit while
        # install or upgrade reads it. Neither raises nor answers for a file that is gone: the path must still
        # name the file read (its device and inode), or the command refuses and writes nothing.
        real_read = os.read

        def at_the_end(change):
            def read(fd, size):
                data = real_read(fd, size)
                if not data and os.path.lexists(self.unit):
                    change()
                return data
            return read

        def replace_it():
            os.unlink(self.unit)
            with open(self.unit, "wb") as handle:
                handle.write(render_unit(EXEC).encode())  # the same bytes, another file

        for change, code in ((lambda: os.unlink(self.unit), "unit_missing"), (replace_it, "unit_changed")):
            for step in (install, upgrade):
                with self.subTest(step=step.__name__, code=code):
                    if os.path.lexists(self.unit):
                        os.unlink(self.unit)
                    install(self.roots, EXEC)
                    with self.assertRaises(InstallRefused) as caught, mock.patch("os.read", side_effect=at_the_end(change)):
                        step(self.roots, EXEC)
                    self.assertEqual(caught.exception.kind, code)
                    self.assertIn(self.unit, caught.exception.detail)
        if os.path.lexists(self.unit):
            os.unlink(self.unit)
        install(self.roots, EXEC)
        os.chmod(self.unit, 0o666)
        with self.assertRaises(InstallRefused) as caught, mock.patch("os.read", side_effect=at_the_end(lambda: os.unlink(self.unit))):
            install(self.roots, EXEC)  # removed: no answer about the file that was read
        self.assertEqual(caught.exception.kind, "unit_missing")

    def test_a_unit_removed_before_it_is_opened_is_missing_not_of_the_wrong_type(self) -> None:
        # Review 5 of #382, DeepSeek L5-1: removed between the lexists and the open. install and upgrade
        # refuse unit_missing (not not_regular); uninstall finds nothing left to remove.
        real_open = os.open

        def remove_then_open(path, flags, *args, **kwargs):
            if os.fspath(path) == self.unit and os.path.lexists(self.unit):
                os.unlink(self.unit)
            return real_open(path, flags, *args, **kwargs)
        for step in (install, upgrade):
            with self.subTest(step=step.__name__):
                if not os.path.lexists(self.unit):
                    install(self.roots, EXEC)
                with self.assertRaises(InstallRefused) as caught, mock.patch("os.open", side_effect=remove_then_open):
                    step(self.roots, EXEC)
                self.assertEqual(caught.exception.kind, "unit_missing")
                self.assertEqual(caught.exception.detail, f"{self.unit} is not there; run the command again")
        install(self.roots, EXEC)
        with mock.patch("os.open", side_effect=remove_then_open):
            plan = uninstall(self.roots)
        self.assertEqual((plan.action, plan.changed), ("uninstall", False))
        self.assertFalse(os.path.lexists(self.unit))
        with open(self.unit, "w", encoding="utf-8") as handle:
            handle.write("[Service]\nExecStart=/bin/true\n")  # another's unit is still left in place
        with self.assertRaises(InstallRefused) as caught:
            uninstall(self.roots)
        self.assertEqual(caught.exception.kind, "unit_not_ours")

    def test_the_unit_is_looked_up_again_while_it_is_still_open(self) -> None:
        # Review 6 of #382, DeepSeek M6-1 and L6-2: looked up after its descriptor is closed, a unit removed and
        # made again in that window can take the freed inode number (189 of 200 in the read) and pass as the
        # file read. So the path is compared while the descriptor is open (the inode cannot be reused then),
        # and uninstall removes the unit while it still holds the file it read.
        real_open, real_close, real_lstat, real_unlink = os.open, os.close, os.lstat, os.unlink
        events, unit_fds = [], set()

        def opening(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if os.fspath(path) == self.unit:
                unit_fds.add(fd)
                events.append("open")
            return fd

        def closing(fd):
            if fd in unit_fds:
                unit_fds.discard(fd)
                events.append("close")
            return real_close(fd)

        def looking(path, *args, **kwargs):
            if os.fspath(path) == self.unit:
                events.append("lstat")
            return real_lstat(path, *args, **kwargs)

        def unlinking(path, *args, **kwargs):
            if os.fspath(path) == self.unit:
                events.append("unlink")
            return real_unlink(path, *args, **kwargs)
        install(self.roots, EXEC)
        for name, step in (("install", lambda: install(self.roots, EXEC)), ("upgrade", lambda: upgrade(self.roots, EXEC)),
                           ("uninstall", lambda: uninstall(self.roots))):
            with self.subTest(step=name):
                events.clear()
                with mock.patch("os.open", side_effect=opening), mock.patch("os.close", side_effect=closing), \
                        mock.patch("os.lstat", side_effect=looking), mock.patch("os.unlink", side_effect=unlinking):
                    step()
                opened, closed = events.index("open"), events.index("close")
                self.assertIn("lstat", events[opened:closed], events)
        self.assertLess(events.index("unlink"), events.index("close"), events)  # uninstall, the last step
        self.assertFalse(os.path.lexists(self.unit))

    def test_uninstall_refuses_a_unit_replaced_while_it_is_read_and_leaves_it(self) -> None:
        # Review 6 of #382, DeepSeek L6-2: uninstall removed by name a file it had not checked.
        install(self.roots, EXEC)
        real_read = os.read

        def replace_at_the_end(fd, size):
            data = real_read(fd, size)
            if not data and os.path.lexists(self.unit):
                os.unlink(self.unit)
                with open(self.unit, "w", encoding="utf-8") as handle:
                    handle.write("[Service]\nExecStart=/bin/true\n")
            return data
        with self.assertRaises(InstallRefused) as caught, mock.patch("os.read", side_effect=replace_at_the_end):
            uninstall(self.roots)
        self.assertEqual(caught.exception.kind, "unit_changed")
        self.assertEqual(_read(self.unit), "[Service]\nExecStart=/bin/true\n")  # another's file is left as it is

    def test_a_unit_gone_before_it_is_replaced_is_missing_not_of_the_wrong_type(self) -> None:
        # Review 6 of #382, DeepSeek L6-1: upgrade's write found the unit gone and answered not_regular.
        os.makedirs(self.unit_dir, 0o700)
        with self.assertRaises(InstallRefused) as caught:
            layout.replace_regular(self.unit, b"x", 0o644)
        self.assertEqual(caught.exception.kind, "unit_missing")
        self.assertFalse(os.path.lexists(self.unit))
        os.mkdir(self.unit)  # something there that is not a file is still of the wrong type
        with self.assertRaises(InstallRefused) as caught:
            layout.replace_regular(self.unit, b"x", 0o644)
        self.assertEqual(caught.exception.kind, "not_regular")

    def test_a_unit_gone_between_the_look_and_the_unlink_or_the_write(self) -> None:
        # Review 7 of #382, DeepSeek L7-1 and I7-1: two uninstalls at once raised FileNotFoundError (printed as
        # filesystem_error) or answered not_regular for a unit already gone; and the write looked twice, so a
        # unit removed between the two looks was not_regular. Each now looks once.
        real_unlink, real_lstat = os.unlink, os.lstat
        install(self.roots, EXEC)

        def the_other_caller_first(path, *args, **kwargs):
            if os.fspath(path) == self.unit and os.path.lexists(self.unit):
                real_unlink(path)  # the other uninstall, just before this one's unlink
            return real_unlink(path, *args, **kwargs)
        with mock.patch("os.unlink", side_effect=the_other_caller_first):
            plan = uninstall(self.roots)
        self.assertEqual((plan.action, plan.changed), ("uninstall", False))
        self.assertFalse(os.path.lexists(self.unit))
        install(self.roots, EXEC)
        looked = []

        def removed_after_the_look(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if os.fspath(path) == self.unit and not looked:
                looked.append(path)
                real_unlink(self.unit)  # the other caller, right after the one look
            return info
        with mock.patch("os.lstat", side_effect=removed_after_the_look):
            layout.replace_regular(self.unit, render_unit(EXEC_NEXT).encode(), 0o644)
        self.assertEqual(_read(self.unit), render_unit(EXEC_NEXT))  # written anew, not refused
        self.assertEqual(len(looked), 1)

    def test_uninstall_removes_the_unit_and_nothing_else(self) -> None:
        before = _tree(self.home)
        install(self.roots, EXEC)
        neighbour = os.path.join(self.unit_dir, "other.service")
        with open(neighbour, "w", encoding="utf-8") as handle:
            handle.write("[Service]\nExecStart=/bin/true\n")
        self.assertEqual(leftovers(self.roots), (self.unit,))
        plan = uninstall(self.roots)
        self.assertEqual((plan.action, plan.changed), ("uninstall", True))
        self.assertEqual(plan.commands, plan_commands("uninstall"))
        self.assertEqual(leftovers(self.roots), ())
        after = _tree(self.home)
        # Left: the unit folders (other units share them), the neighbour, and the stores (question 3).
        self.assertEqual(set(after) - set(before),
                         {os.path.join(self.home, ".config"), os.path.dirname(self.unit_dir), self.unit_dir, neighbour,
                          self.store_dir, self.breaker, self.revoked, self.homes})
        self.assertEqual({path: after[path] for path in before}, before)  # the state folder too
        again = uninstall(self.roots)
        self.assertEqual((again.action, again.changed), ("uninstall", False))

    def test_uninstall_refuses_while_the_unit_is_enabled(self) -> None:
        install(self.roots, EXEC)
        wants = os.path.join(self.unit_dir, "default.target.wants")
        os.mkdir(wants, 0o755)
        os.symlink(self.unit, os.path.join(wants, UNIT_NAME))
        with self.assertRaises(InstallRefused) as caught:
            uninstall(self.roots)
        self.assertEqual(caught.exception.kind, "unit_enabled")
        self.assertIn("disable --now", caught.exception.detail)
        self.assertTrue(os.path.isfile(self.unit))

    def test_uninstall_leaves_a_unit_it_did_not_write(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        with open(self.unit, "w", encoding="utf-8") as handle:
            handle.write("# hand placed\n[Service]\nExecStart=/old\n")
        with self.assertRaises(InstallRefused) as caught:
            uninstall(self.roots)
        self.assertEqual(caught.exception.kind, "unit_not_ours")
        self.assertTrue(os.path.isfile(self.unit))

    def test_a_link_in_the_unit_path_is_refused_not_followed(self) -> None:
        outside = os.path.join(self.case, "outside")
        os.mkdir(outside, 0o700)
        os.makedirs(os.path.join(self.home, ".config"), 0o700)
        os.symlink(outside, os.path.join(self.home, ".config", "systemd"))
        for call in (lambda: install(self.roots, EXEC), lambda: upgrade(self.roots, EXEC),
                     lambda: uninstall(self.roots)):
            with self.assertRaises(InstallRefused) as caught:
                call()
            self.assertEqual(caught.exception.kind, "symlink_refused")
        self.assertEqual(os.listdir(outside), [])

    def test_the_unit_mode_is_exact_under_a_restrictive_umask(self) -> None:
        # The new file's mode is set, not left to the umask (review 1, R6: M10).
        old = os.umask(0o077)
        try:
            install(self.roots, EXEC)
            self.assertEqual(stat.S_IMODE(os.stat(self.unit).st_mode), 0o644)
            upgrade(self.roots, EXEC_NEXT)
            self.assertEqual(stat.S_IMODE(os.stat(self.unit).st_mode), 0o644)
        finally:
            os.umask(old)

    def test_a_unit_folder_another_user_owns_or_can_write_is_refused(self) -> None:
        # Another user could put a unit there or take ours away (review 1, DeepSeek F12).
        install(self.roots, EXEC)
        unit = _read(self.unit)
        folders = (os.path.join(self.home, ".config"), os.path.dirname(self.unit_dir), self.unit_dir)
        calls = (lambda: install(self.roots, EXEC), lambda: upgrade(self.roots, EXEC_NEXT), lambda: uninstall(self.roots))
        for folder in folders:
            for mode in (0o777, 0o770, 0o702):
                with self.subTest(folder=folder, mode=oct(mode)):
                    os.chmod(folder, mode)
                    for call in calls:
                        with self.assertRaises(InstallRefused) as caught:
                            call()
                        self.assertEqual(caught.exception.kind, "folder_untrusted")
                        self.assertIn(folder, caught.exception.detail)
                    os.chmod(folder, 0o700)
            real_lstat = os.lstat

            def other_owner(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if os.fspath(path) == folder:
                    fields = list(info[:10])
                    fields[4] = info.st_uid + 1
                    return os.stat_result(fields)
                return info
            with self.subTest(folder=folder, case="another owner"), mock.patch("os.lstat", side_effect=other_owner):
                for call in calls:
                    with self.assertRaises(InstallRefused) as caught:
                        call()
                    self.assertEqual(caught.exception.kind, "folder_untrusted")
        self.assertEqual(_read(self.unit), unit)  # nothing was rewritten or removed
        os.chmod(self.unit_dir, 0o755)  # read and search for others is fine
        self.assertFalse(install(self.roots, EXEC).changed)

    def test_the_folder_walk_refuses_a_path_outside_the_root_and_a_link_on_its_own(self) -> None:
        # Both callers build the path from the home today; the rule holds for any other (DeepSeek's list).
        for call in (layout.ensure_dir, layout.check_dirs):
            for outside in (self.case, os.path.join(self.case, "elsewhere"), self.home):
                with self.subTest(call=call.__name__, path=outside):
                    with self.assertRaises(InstallRefused) as caught:
                        call(self.home, outside)
                    self.assertEqual(caught.exception.kind, "path_escapes")
        target = os.path.join(self.case, "target")
        os.mkdir(target, 0o700)
        os.symlink(target, os.path.join(self.home, "linked"))
        with self.assertRaises(InstallRefused) as caught:
            layout.ensure_dir(self.home, os.path.join(self.home, "linked", "below"))
        self.assertEqual(caught.exception.kind, "symlink_refused")
        self.assertEqual(os.listdir(target), [])

    def test_unlink_regular_removes_only_a_regular_file(self) -> None:
        missing = os.path.join(self.home, "missing")
        self.assertFalse(layout.unlink_regular(missing))
        dangling = os.path.join(self.home, "dangling")
        os.symlink(missing, dangling)
        folder = os.path.join(self.home, "folder")
        os.mkdir(folder)
        for path in (dangling, folder):
            with self.subTest(path=path):
                with self.assertRaises(InstallRefused) as caught:
                    layout.unlink_regular(path)
                self.assertEqual(caught.exception.kind, "not_regular")
                self.assertTrue(os.path.lexists(path))
        regular = os.path.join(self.home, "regular")
        with open(regular, "wb"):
            pass
        self.assertTrue(layout.unlink_regular(regular))
        self.assertFalse(os.path.lexists(regular))

    def test_a_unit_larger_than_one_mib_is_refused(self) -> None:
        # The read stops at 1 MiB (review 1, Sol R5: M21); a file of exactly 1 MiB is still read.
        os.makedirs(self.unit_dir, 0o700)
        with open(self.unit, "wb") as handle:
            handle.write(b"#" * (1 << 20))
        with self.assertRaises(InstallRefused) as caught:
            install(self.roots, EXEC)
        self.assertEqual(caught.exception.kind, "unit_differs")  # read in full, then compared
        with open(self.unit, "ab") as handle:
            handle.write(b"#")
        for call in (lambda: install(self.roots, EXEC), lambda: upgrade(self.roots, EXEC), lambda: uninstall(self.roots)):
            with self.assertRaises(InstallRefused) as caught:
                call()
            self.assertEqual(caught.exception.kind, "too_large")
        self.assertEqual(os.path.getsize(self.unit), (1 << 20) + 1)

    def test_a_fifo_at_the_unit_is_refused_without_blocking(self) -> None:
        # The read opens with O_NONBLOCK, so a FIFO no writer holds open is refused by the type check
        # instead of holding the command at the open (review 1, R2).
        os.makedirs(self.unit_dir, 0o700)
        os.mkfifo(self.unit, 0o600)
        real_open, flags = os.open, []

        def recorded(path, mode, *args, **kwargs):
            flags.append(mode)
            return real_open(path, mode, *args, **kwargs)
        for call in (lambda: install(self.roots, EXEC), lambda: upgrade(self.roots, EXEC), lambda: uninstall(self.roots)):
            with self.assertRaises(InstallRefused) as caught:
                with mock.patch("os.open", side_effect=recorded):
                    call()
            self.assertEqual(caught.exception.kind, "not_regular")
        self.assertTrue(flags and all(mode & os.O_NONBLOCK and mode & os.O_NOFOLLOW for mode in flags), flags)
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.unit).st_mode))

    def test_a_link_or_folder_at_the_unit_itself_is_refused(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        target = os.path.join(self.case, "target.service")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(render_unit(EXEC))
        os.symlink(target, self.unit)
        for call in (lambda: install(self.roots, EXEC), lambda: upgrade(self.roots, EXEC_NEXT),
                     lambda: uninstall(self.roots)):
            with self.assertRaises(InstallRefused) as caught:
                call()
            self.assertEqual(caught.exception.kind, "not_regular")
        self.assertEqual(_read(target), render_unit(EXEC))
        os.unlink(self.unit)
        os.mkdir(self.unit)
        with self.assertRaises(InstallRefused) as caught:
            install(self.roots, EXEC)
        self.assertEqual(caught.exception.kind, "not_regular")

    def test_a_file_where_a_folder_belongs_is_refused(self) -> None:
        os.makedirs(os.path.join(self.home, ".config"), 0o700)
        with open(os.path.join(self.home, ".config", "systemd"), "w", encoding="utf-8") as handle:
            handle.write("not a folder")
        with self.assertRaises(InstallRefused) as caught:
            install(self.roots, EXEC)
        self.assertEqual(caught.exception.kind, "not_a_directory")

    def test_a_relative_or_missing_root_is_refused_and_a_linked_one_is_resolved(self) -> None:
        with self.assertRaises(InstallRefused) as caught:
            install(Roots("home"), EXEC)
        self.assertEqual(caught.exception.kind, "relative_path")
        with self.assertRaises(InstallRefused) as caught:
            install(Roots(os.path.join(self.case, "nobody")), EXEC)
        self.assertEqual(caught.exception.kind, "root")
        with self.assertRaises(InstallRefused):
            install("not roots", EXEC)  # type: ignore[arg-type]
        # A link on the way to the home is followed (``/home`` -> ``/var/home``) and held to the rule.
        link = os.path.join(self.case, "home-link")
        os.symlink(self.home, link)
        plan = install(Roots(link), EXEC)
        self.assertEqual(plan.unit, self.unit)
        a_file = os.path.join(self.case, "a-file")
        with open(a_file, "wb"):
            pass
        with self.assertRaises(InstallRefused) as caught:
            install(Roots(os.path.join(a_file, "home")), EXEC)
        self.assertEqual(caught.exception.kind, "root")

    def test_the_home_and_the_folders_above_it_must_be_out_of_other_users_reach(self) -> None:
        # Review 1 of #401, Codex Sol R4 (for #382): the home itself and every folder above it, not
        # only the folders below it. Each case refuses folder_untrusted before any file is touched.
        real_lstat = os.lstat

        def owned_by_other(target):
            def fake(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if os.fspath(path) == target:
                    fields = list(info[:10])
                    fields[4] = info.st_uid + 1
                    return os.stat_result(fields)
                return info
            return mock.patch("os.lstat", side_effect=fake)

        def refused(detail_part):
            with self.assertRaises(InstallRefused) as caught:
                install(self.roots, EXEC)
            self.assertEqual(caught.exception.kind, "folder_untrusted")
            self.assertIn(detail_part, caught.exception.detail)
            self.assertFalse(os.path.lexists(self.unit))  # refused before any file is written

        case = os.path.realpath(self.case)
        for mode in (0o720, 0o702, 0o770):  # the home: group or world write, even sticky
            with self.subTest(home_mode=oct(mode)):
                os.chmod(self.home, mode)
                refused("group or world")
                os.chmod(self.home, mode | stat.S_ISVTX)
                refused("group or world")
        os.chmod(self.home, 0o700)
        with self.subTest(case="home owned by another user"), owned_by_other(os.path.realpath(self.home)):
            refused("owned by another user")

        def owned_by(target, uid=None, world_writable=False):
            def fake(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if os.fspath(path) == target:
                    fields = list(info[:10])
                    if uid is not None:
                        fields[4] = uid
                    if world_writable:
                        fields[0] = (info.st_mode | stat.S_IWOTH) & ~stat.S_ISVTX
                    return os.stat_result(fields)
                return info
            return mock.patch("os.lstat", side_effect=fake)
        # A home root owns passes the walk's folder rule (root's or ours) but is not the user's.
        with self.subTest(case="home owned by root"), owned_by(os.path.realpath(self.home), uid=0):
            refused("owned by another user")
        with self.subTest(case="/ writable by world, not sticky"), owned_by("/", world_writable=True):
            refused("/ is writable by group or world and not sticky")
        for mode in (0o720, 0o702):  # a folder above: group or world write, unless sticky
            with self.subTest(above_mode=oct(mode)):
                os.chmod(case, mode)
                refused("not sticky")
                os.chmod(case, mode | stat.S_ISVTX)
                self.assertTrue(install(self.roots, EXEC).changed)
                uninstall(self.roots)
                os.chmod(case, 0o700)
        with self.subTest(case="folder above owned by another user"), owned_by_other(case):
            refused("owned by another user")
        link = os.path.join(self.case, "home-link")
        os.symlink(self.home, link)
        with self.subTest(case="link owned by another user"), owned_by_other(os.path.join(case, "home-link")):
            with self.assertRaises(InstallRefused) as caught:
                install(Roots(link), EXEC)
            self.assertIn("link another user owns", caught.exception.detail)
        loop = os.path.join(self.case, "loop")
        os.symlink("loop", loop)
        with self.assertRaises(InstallRefused) as caught:
            install(Roots(os.path.join(loop, "home")), EXEC)
        self.assertIn("more than 40 links", caught.exception.detail)
        for raised in (OSError(5, "Input/output error"), FileNotFoundError(2, "gone")):
            with self.subTest(readlink=type(raised).__name__), mock.patch("os.readlink", side_effect=raised):
                with self.assertRaises(InstallRefused) as caught:
                    install(Roots(link), EXEC)
                self.assertEqual(caught.exception.kind, "folder_untrusted")
        os.chmod(case, 0o600)  # a folder on the way that cannot be searched
        try:
            with self.assertRaises(InstallRefused) as caught:
                install(self.roots, EXEC)
        finally:
            os.chmod(case, 0o700)
        self.assertEqual((caught.exception.kind, caught.exception.detail.endswith("PermissionError")),
                         ("folder_untrusted", True))

    def test_losing_the_race_for_the_unit_is_refused_and_leaves_no_temporary_file(self) -> None:
        install(self.roots, EXEC)
        uninstall(self.roots)  # the stores stay, so the link below is the unit's alone
        with mock.patch("os.link", side_effect=FileExistsError):
            with self.assertRaises(InstallRefused) as caught:
                install(self.roots, EXEC)
        self.assertEqual(caught.exception.kind, "already_present")
        self.assertEqual(os.listdir(self.unit_dir), [])

    def test_a_leftover_temporary_file_does_not_block_and_is_not_touched(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        stale = os.path.join(self.unit_dir, f".{UNIT_NAME}.tmp")
        with open(stale, "w", encoding="utf-8") as handle:
            handle.write("from a crash")
        install(self.roots, EXEC)
        self.assertEqual(_read(stale), "from a crash")

    def test_each_write_fsyncs_the_file_and_its_folder(self) -> None:
        real_fsync = os.fsync
        synced = []

        def fsync(fd):
            synced.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
            return real_fsync(fd)
        with mock.patch("os.fsync", side_effect=fsync):
            install(self.roots, EXEC)
            # Each new store: its build folder (``stores._create``; SQLite syncs the built file), then the store as
            # written through its folder and that folder (``_Run.store``); then the unit and its folder.
            made = ["dir", "file", "dir"] * 2 + ["file", "dir"]
            self.assertEqual(synced, made)
            upgrade(self.roots, EXEC_NEXT)
            self.assertEqual(synced, made + ["file", "dir"])
            uninstall(self.roots)
            self.assertEqual(synced, made + ["file", "dir", "dir"])


@unittest.skipUnless(sys.platform.startswith("linux"), "the installer is Linux-only")
class StoreTests(unittest.TestCase):
    """``install`` and ``upgrade`` make the breaker store and the revocation store before the unit."""

    setUp = InstallTests.setUp

    def refused(self, kind: str, call, *args) -> InstallRefused:
        with self.assertRaises(InstallRefused) as caught:
            call(*args)
        self.assertEqual(caught.exception.kind, kind)
        return caught.exception

    def test_both_stores_are_owner_only_and_open_as_the_daemon_opens_them(self) -> None:
        install(self.roots, EXEC)
        self.assertEqual(stat.S_IMODE(os.lstat(self.store_dir).st_mode), 0o700)
        for path, magic in ((self.breaker, stores.BREAKER_MAGIC), (self.revoked, stores.REVOCATION_MAGIC)):
            with self.subTest(store=os.path.basename(path)):
                self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o600)
                stores.open_store(path, magic).close()
        from recursion_core.plugin_security import ConnectionBreaker, TrustStore
        ConnectionBreaker(self.breaker).close()
        TrustStore({}, revocation_store=self.revoked).close()

    def test_the_paths_are_the_daemons_own(self) -> None:
        from recursion_core.daemon import breaker as daemon_breaker
        from recursion_core.daemon import plugins as daemon_plugins
        paths = owned_paths(self.roots)
        self.assertEqual(paths.state, self.state)
        self.assertEqual(str(daemon_breaker.store_path(paths.state)), paths.breaker_store)
        self.assertEqual(str(Path(paths.state) / daemon_plugins.STORE_DIR / daemon_plugins.REVOCATION_FILE),
                         paths.revocation_store)
        # The daemon's state folder is $XDG_STATE_HOME/recursion, from the installer's one resolver
        # (daemon/__main__.py takes it from layout.state_folder), and the unit sets XDG_STATE_HOME to
        # %h/.local/state by default: together, paths.state.
        main = Path(importlib.util.find_spec("recursion_core.daemon.__main__").origin).read_text(encoding="utf-8")
        self.assertIn("    state = state_dir(os.environ)", main)
        self.assertIn("return Path(state_folder(str(Path.home()), environ.get('XDG_STATE_HOME')))", main)
        self.assertEqual(service_fields(render_unit(EXEC))["Service.Environment"], f"XDG_STATE_HOME=%h/{STATE_HOME}")
        self.assertEqual(os.path.join(self.home, *STATE_HOME.split("/"), "recursion"), paths.state)

    def test_stores_already_there_are_checked_and_left_as_they_are(self) -> None:
        install(self.roots, EXEC)
        uninstall(self.roots)
        before = _tree(self.store_dir)
        plan = install(self.roots, EXEC)
        self.assertTrue(plan.changed)  # the unit was written again
        self.assertEqual(plan.stores, (("breaker_store", self.breaker, False), ("revocation_store", self.revoked, False)))
        self.assertEqual(_tree(self.store_dir), before)

    def test_a_missing_store_alone_is_made_and_counts_as_a_change(self) -> None:
        install(self.roots, EXEC)
        unit = _read(self.unit)
        os.unlink(self.revoked)
        plan = install(self.roots, EXEC)
        self.assertEqual((plan.changed, plan.stores),
                         (True, (("breaker_store", self.breaker, False), ("revocation_store", self.revoked, True))))
        os.unlink(self.breaker)
        plan = upgrade(self.roots, EXEC)
        self.assertEqual((plan.changed, plan.stores),
                         (True, (("breaker_store", self.breaker, True), ("revocation_store", self.revoked, False))))
        self.assertEqual(_read(self.unit), unit)
        self.assertFalse(upgrade(self.roots, EXEC).changed)

    def test_a_store_open_store_refuses_is_refused_with_its_code_and_no_unit_is_written(self) -> None:
        elsewhere = os.path.join(self.case, "elsewhere.sqlite3")
        stores.create_breaker_store(elsewhere)

        def link(path):
            os.symlink(elsewhere, path)

        def group_writable(path):
            stores.create_revocation_store(path)
            os.chmod(path, 0o660)

        def junk(path):
            with open(path, "wb") as handle:
                handle.write(b"not a store" * 16)

        def another_store(path):
            stores.create_breaker_store(path)  # a breaker store where the revocation store belongs

        cases = ((self.breaker, link, "breaker_store_untrusted"), (self.revoked, group_writable, "revocation_store_untrusted"),
                 (self.breaker, junk, "breaker_store_invalid"), (self.revoked, another_store, "revocation_store_invalid"))
        for path, make, kind in cases:
            with self.subTest(case=make.__name__):
                os.makedirs(self.store_dir, 0o700, exist_ok=True)
                make(path)
                self.assertIn(path, self.refused(kind, install, self.roots, EXEC).detail)
                self.assertFalse(os.path.lexists(self.unit))
                for name in os.listdir(self.store_dir):
                    os.unlink(os.path.join(self.store_dir, name))
        install(self.roots, EXEC)
        os.unlink(self.breaker)
        link(self.breaker)
        self.refused("breaker_store_untrusted", upgrade, self.roots, EXEC_NEXT)
        self.assertEqual(_read(self.unit), render_unit(EXEC))  # not rewritten

    def test_a_leftover_wal_beside_a_missing_store_is_refused_and_left(self) -> None:
        os.makedirs(self.store_dir, 0o700)
        with open(self.breaker + "-wal", "wb") as handle:
            handle.write(b"stale")
        self.assertIn("breaker.sqlite3-wal", self.refused("breaker_store_exists", install, self.roots, EXEC).detail)
        with open(self.breaker + "-wal", "rb") as handle:
            self.assertEqual(handle.read(), b"stale")
        self.assertEqual(os.listdir(self.store_dir), ["breaker.sqlite3-wal"])
        self.assertFalse(os.path.lexists(self.unit))

    def test_a_different_unit_is_refused_before_any_store_is_made(self) -> None:
        os.makedirs(self.unit_dir, 0o700)
        with open(self.unit, "w", encoding="utf-8") as handle:
            handle.write("# hand placed\n[Service]\nExecStart=/old\n")
        self.refused("unit_differs", install, self.roots, EXEC)
        self.assertFalse(os.path.lexists(self.store_dir))

    def test_a_link_in_the_state_path_is_refused_not_followed(self) -> None:
        outside = os.path.join(self.case, "outside")
        os.mkdir(outside, 0o700)
        os.symlink(outside, self.store_dir)
        self.refused("symlink_refused", install, self.roots, EXEC)
        self.assertEqual(os.listdir(outside), [])
        self.assertFalse(os.path.lexists(self.unit))

    def test_a_store_that_cannot_be_made_is_refused_and_no_unit_is_written(self) -> None:
        for exc in (OSError(28, "No space left on device"), sqlite3.OperationalError("disk I/O error")):
            with self.subTest(error=type(exc).__name__):
                with mock.patch.object(stores, "create_revocation_store", side_effect=exc):
                    error = self.refused("store_not_created", install, self.roots, EXEC)
                self.assertIn(self.revoked, error.detail)
                self.assertIn(type(exc).__name__, error.detail)
                self.assertFalse(os.path.lexists(self.unit))
        # For real: a umask that takes the owner's own write bit leaves a folder no store can be made in.
        self.assertFalse(os.path.lexists(self.store_dir))  # the refused runs removed the folder they made
        old = os.umask(0o277)
        try:
            error = self.refused("store_not_created", install, self.roots, EXEC)
        finally:
            os.umask(old)
        self.assertIn("PermissionError", error.detail)
        self.assertFalse(os.path.lexists(self.store_dir))  # the folder made for the store is removed with it
        self.assertFalse(os.path.lexists(self.unit))

    def test_a_store_the_helper_cannot_link_into_place_is_not_created(self) -> None:
        # Review 1 of #410, Codex GPT-6.1 Sol R2: an I/O error at the helper's final link answered
        # <store>_invalid, though the new store was valid and could not be put in place.
        real_link = os.link
        for path in (self.breaker, self.revoked):
            for number in (errno.ENOSPC, errno.EIO, errno.EPERM):
                with self.subTest(store=os.path.basename(path), errno=number):
                    def link(src, dst, *args, **kwargs):
                        if os.fspath(dst) in (path, os.path.basename(path)):  # by path, or through its folder
                            raise OSError(number, os.strerror(number), dst)
                        return real_link(src, dst, *args, **kwargs)
                    with mock.patch("os.link", side_effect=link):
                        error = self.refused("store_not_created", install, self.roots, EXEC)
                    self.assertIn(path, error.detail)
                    self.assertIn("cannot link the new store", error.detail)
                    self.assertFalse(os.path.lexists(path))
                    self.assertFalse(os.path.lexists(self.unit))
                    self.assertFalse(os.path.lexists(self.store_dir))  # nothing of the refused run, no temporary file


@unittest.skipUnless(sys.platform.startswith("linux"), "the installer is Linux-only")
class CustodyRootMadeTests(unittest.TestCase):
    """Review 1 of #410, Codex GPT-6.1 Sol R1 and GPT-6 Astra R1: the custody root ``install`` or ``upgrade``
    makes, or finds made meanwhile by another caller, is held to the custody rule before the unit is written
    or kept. Sol's five probes and Astra's umask test, each red before this answer."""

    setUp = InstallTests.setUp

    def refused(self, call, *args) -> InstallRefused:
        with self.assertRaises(InstallRefused) as caught:
            call(*args)
        self.assertEqual(caught.exception.kind, "folder_untrusted", caught.exception.detail)
        return caught.exception

    def unit_bytes(self) -> bytes:
        with open(self.unit, "rb") as handle:
            return handle.read()

    def another_caller_makes(self, mode: int):
        """``os.mkdir`` of the custody root, won by another caller with ``mode`` between the look and the make."""
        real_mkdir = os.mkdir

        def mkdir(path, *args, **kwargs):
            if os.fspath(path) == self.homes:
                real_mkdir(path, mode)
                os.chmod(path, mode)
            return real_mkdir(path, *args, **kwargs)
        return mock.patch("os.mkdir", side_effect=mkdir)

    def test_a_root_another_caller_made_meanwhile_is_held_to_the_rule(self) -> None:
        for mode in (0o755, 0o750, 0o701):
            with self.subTest(command="install", mode=oct(mode)):
                with self.another_caller_makes(mode):
                    self.refused(install, self.roots, EXEC)
                self.assertFalse(os.path.lexists(self.unit))
                os.rmdir(self.homes)
        install(self.roots, EXEC)
        before = self.unit_bytes()
        for mode in (0o755, 0o750, 0o701):
            with self.subTest(command="upgrade", mode=oct(mode)):
                os.rmdir(self.homes)
                with self.another_caller_makes(mode):
                    self.refused(upgrade, self.roots, EXEC_NEXT)
                self.assertEqual(self.unit_bytes(), before)  # the old unit is not replaced
                os.chmod(self.homes, 0o700)

    def test_a_root_made_under_a_umask_that_takes_the_owners_bits_is_refused(self) -> None:
        install(self.roots, EXEC)
        for umask in (0o300, 0o700):
            for command, args in (("install", EXEC), ("upgrade", EXEC), ("upgrade", EXEC_NEXT)):
                with self.subTest(umask=oct(umask), command=command, rewrite=args is EXEC_NEXT):
                    if command == "install":
                        uninstall(self.roots)
                    before = self.unit_bytes() if os.path.lexists(self.unit) else None
                    if os.path.lexists(self.homes):  # a refused round removes the root it made
                        os.rmdir(self.homes)
                    old = os.umask(umask)
                    try:
                        error = self.refused(install if command == "install" else upgrade, self.roots, args)
                    finally:
                        os.umask(old)
                        if os.path.lexists(self.homes):
                            os.chmod(self.homes, 0o700)
                    self.assertIn("readable, writable and searchable by its owner", error.detail)
                    self.assertFalse(os.path.lexists(self.homes))  # the root the refused round made is removed
                    if before is None:
                        self.assertFalse(os.path.lexists(self.unit))
                        install(self.roots, EXEC)
                    else:
                        self.assertEqual(self.unit_bytes(), before)

    def test_a_root_gone_after_another_caller_made_it_is_not_success(self) -> None:
        real_mkdir = os.mkdir

        def made_then_gone(path, *args, **kwargs):
            if os.fspath(path) == self.homes:
                real_mkdir(path, 0o700)
                os.rmdir(path)
                raise FileExistsError(17, "File exists", path)
            return real_mkdir(path, *args, **kwargs)
        with mock.patch("os.mkdir", side_effect=made_then_gone):
            error = self.refused(install, self.roots, EXEC)
        self.assertIn("is not there", error.detail)
        self.assertFalse(os.path.lexists(self.unit))


if __name__ == "__main__":
    unittest.main()
