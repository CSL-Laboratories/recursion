"""Trust boundaries of the core daemon, its registry, its systemd and cgroup reads, and its plugin host.

Each test names one input that used to get past a boundary: a launch argument systemd rewrote, a unit pattern,
a process whose name is not text, a directory that may not be read taken for an absent one, a run id SQLite
matched by its number, one path read as a list of characters. Everything runs on every system with no skip:
the POSIX names a host lacks are supplied, and no systemd, cgroup mount, account or plugin is touched.
"""
from __future__ import annotations

import contextlib
import errno
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import daemon
from recursion_core.daemon import _cgroup, _crossos_plugin_host, _crossos_plugins, _systemd, engine_exec, engine_user
from recursion_core.daemon.engine_user import EngineManagerPresent, SessionLaunchRefused
from recursion_core.plugin_security import Refused

UNIT = "recursion-run-demo.service"
GROUP = "/app.slice/" + UNIT
NOT_TEXT = b"\x81\xff"  # invalid in UTF-8 and in cp1252
FIFO = stat.S_IFIFO | 0o600


class Text(str):
    """A str whose own ``==`` answers True to everything."""
    __hash__ = str.__hash__

    def __eq__(self, other):
        return True


class Number(int):
    """An int that is not exactly one."""


class Base(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        uid = os.lstat(self.root).st_uid
        for name in ("getuid", "geteuid"):
            self.enterContext(mock.patch.object(os, name, lambda: uid, create=True))
        for name in ("O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK"):
            if not hasattr(os, name):
                self.enterContext(mock.patch.object(os, name, 0, create=True))
        self.enterContext(mock.patch.object(daemon, "require_posix"))
        self.enterContext(mock.patch.object(daemon, "log"))

    def manager(self):
        return daemon.SystemdUserManager(self.root / "cgroup")

    def level(self, group=GROUP, **files):
        folder = self.root / "cgroup" / group.strip("/")
        folder.mkdir(parents=True, exist_ok=True)
        for name, data in files.items():
            (folder / f"cgroup.{name}").write_bytes(data)
        return folder

    @contextlib.contextmanager
    def proc(self, **files):
        """``/proc/42/<name>`` read from bytes this test wrote."""
        for name, data in files.items():
            (self.root / f"proc-{name}").write_bytes(data)

        def path(name):
            name = str(name)
            return self.root / ("proc-" + name.rsplit("/", 1)[1]) if name.startswith("/proc/42/") else Path(name)

        with mock.patch.object(_systemd, "Path", path):
            yield

    @contextlib.contextmanager
    def fstat_says(self, mode):
        """Every opened file reports ``mode``: a FIFO stands where a regular file is expected."""
        uid = os.getuid()
        with mock.patch.object(os, "fstat", lambda fd: SimpleNamespace(st_mode=mode, st_uid=uid)):
            yield


class LaunchTests(Base):
    def test_a_dollar_in_an_argument_reaches_the_service_as_written(self):
        manager, words = self.manager(), ["$HOME", "${TOKEN} costs $5", "$$", "%h", "plain"]
        manager._call = mock.Mock(return_value="")
        manager.start(UNIT, ["/opt/engine", *words])
        sent = manager._call.call_args.args[0]
        sent = sent[sent.index("--") + 1:]
        self.assertEqual(sent, ["/opt/engine", "$$HOME", "$${TOKEN} costs $$5", "$$$$", "%h", "plain"])
        # What systemd does with them: "$$" is one "$" and no lone "$" is left to expand.
        self.assertEqual([word.replace("$$", "$") for word in sent[1:]], words)
        self.assertFalse([word for word in sent if "$" in word.replace("$$", "")])

    def test_only_a_list_of_exact_strings_is_launched(self):
        manager = self.manager()
        manager._call = mock.Mock(return_value="")
        for argv in ("sh", ["/x", 3], ["/x", "a\0b"], ["/x", Text("a")], ["", "a"], ["/opt/$x/run"], {"/x": 1}):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                manager.start(UNIT, argv)
        manager._call.assert_not_called()

    def test_a_pattern_or_a_path_is_never_passed_as_a_unit(self):
        manager = self.manager()
        run = mock.Mock(return_value=SimpleNamespace(stdout=""))
        runner = SimpleNamespace(run=run, SubprocessError=subprocess.SubprocessError,
                                 CalledProcessError=subprocess.CalledProcessError)
        with mock.patch.object(daemon, "subprocess", runner):
            for unit in ("*", "recursion-run-*.service", "a?", "[ab]", "/etc", "a\nb", "", "x" * 256, None, 7,
                         Text(UNIT)):
                with self.subTest(unit=unit):
                    with self.assertRaises(ValueError):
                        manager.stop(unit)
                    with self.assertRaises(ValueError):
                        manager.start(unit, ["/x"])
                    self.assertEqual(manager.observe(unit), "unknown")
                    self.assertEqual(manager.observe_many([unit]), {})
            run.assert_not_called()
            manager.observe_many([UNIT, "*"])
        self.assertEqual(run.call_args.args[0][-2:], ["--", UNIT])

    def test_a_refused_engine_user_is_named_in_printable_ascii(self):
        with self.assertRaises(RuntimeError) as caught:
            daemon.refuse_engine_user({"RECURSION_ENGINE_USER": "eve\n\x1b[2Jok\u202e" + "y" * 5000})
        text = str(caught.exception)
        self.assertTrue(text.isascii() and text.isprintable(), text[:80])
        self.assertLess(len(text), 600)


class ProcessTests(Base):
    def test_a_process_name_that_is_not_text_is_still_read(self):
        manager = self.manager()
        for state, alive in ((b"S", True), (b"Z", False)):
            with self.subTest(state=state), self.proc(stat=b"42 (" + NOT_TEXT + b") " + state + b" 1 42\n"):
                self.assertIs(manager.pid_alive(42), alive)
                self.assertIs(manager.pid_alive("42"), alive)

    def test_a_value_that_is_no_pid_is_doubt_not_death(self):
        manager = self.manager()
        for pid in (True, False, 0, -1, "0", "-1", "x", "\u00b2", "9" * 5000, 1.5, float("nan"), float("inf"), None):
            with self.subTest(pid=str(pid)[:20]):
                self.assertIsNone(manager.pid_alive(pid))

    def test_a_run_cannot_name_itself_out_of_a_stop(self):
        manager = self.manager()
        folder = self.level(procs=b"42\n", events=b"populated 1\n", kill=b"")
        clock = mock.Mock()
        clock.monotonic.return_value = 0.0
        clock.sleep.side_effect = lambda _s: self.level(procs=b"", events=b"populated 0\n")
        with self.proc(stat=b"42 (" + NOT_TEXT + b") S 1 42\n"), mock.patch.object(daemon, "time", clock):
            self.assertIs(manager.recorded_cgroup_clear(UNIT, GROUP), True)
        self.assertEqual((folder / "cgroup.kill").read_bytes(), b"1")

    def signals(self):
        sent = SimpleNamespace(SIGKILL=9, pidfd_send_signal=mock.Mock())
        self.enterContext(mock.patch.object(daemon, "signal", sent))
        self.enterContext(mock.patch.object(os, "pidfd_open", lambda pid: os.open(os.devnull, os.O_RDONLY), create=True))
        return sent.pidfd_send_signal

    def test_a_child_cgroup_name_that_is_not_text_does_not_shield_its_process(self):
        send, manager = self.signals(), self.manager()
        with self.proc(cgroup=b"0::" + GROUP.encode() + b"/" + NOT_TEXT + b"\n"):
            self.assertIs(manager._kill_member(42, GROUP), True)
        send.assert_called_once()
        with self.proc(cgroup=b"0::/other/" + NOT_TEXT + b"\n"):
            self.assertIs(manager._kill_member(42, GROUP), False)
        send.assert_called_once()

    def test_a_recorded_path_is_compared_as_the_kernel_spells_it(self):
        send, manager = self.signals(), self.manager()
        manager.recorded_kill_wait_s = 0
        self.level(procs=b"42\n", events=b"populated 1\n")
        with self.proc(stat=b"42 (engine) S 1 42\n", cgroup=b"0::" + GROUP.encode() + b"\n"):
            for count, group in enumerate((GROUP, GROUP + "/", "//app.slice/./" + UNIT), 1):
                with self.subTest(group=group):
                    self.assertIs(manager.recorded_cgroup_clear(UNIT, group), False)
                    self.assertEqual(send.call_count, count)
        for unit, group in ((UNIT, GROUP + "\0"), (UNIT, "/a\0b/" + UNIT), (None, GROUP), (7, GROUP)):
            with self.subTest(unit=unit, group=group):
                self.assertIsNone(manager.recorded_cgroup_clear(unit, group))


class CgroupFileTests(Base):
    def test_a_member_outside_this_pid_namespace_is_not_dead(self):
        manager = self.manager()
        folder = self.level(procs=b"0\n")
        self.assertIsNone(manager._read_level(folder))
        self.assertIsNone(manager.recorded_cgroup_clear(UNIT, GROUP))
        self.level(procs=b"")
        self.assertEqual(manager._read_level(folder), ([], False))
        self.assertIs(manager.recorded_cgroup_clear(UNIT, GROUP), True)

    def test_the_held_walk_reads_a_level_the_same_way(self):
        folder = SimpleNamespace(st_mode=stat.S_IFDIR, st_dev=1, st_ino=2)
        real = os.open
        with (mock.patch.object(os, "open", lambda *_a, **_kw: real(os.devnull, os.O_RDONLY)),
              mock.patch.object(os, "fstat", lambda fd: folder), mock.patch.object(os, "listdir", lambda fd: []),
              mock.patch.object(os, "O_NOFOLLOW", 1, create=True), mock.patch.object(os, "O_DIRECTORY", 2, create=True)):
            for procs, events, answer in (("0\n", "", None), ("\u00b2", "", None), ("42\n", "populated 2\n", None),
                                          ("41\n42\n", "populated 1\n", ([41, 42], True)), ("", "", ([], False))):
                texts = {"cgroup.procs": procs, "cgroup.events": events}
                with (self.subTest(procs=procs, events=events),
                      mock.patch.object(daemon, "_read_held_file", lambda fd, name: texts[name])):
                    self.assertEqual(daemon.read_held_cgroup(5, UNIT, (1, 2)), answer)

    def test_a_number_that_is_not_ascii_digits_is_an_unreadable_level(self):
        manager = self.manager()
        for procs in ("\u00b2", "\u0664\u0662", "9" * 5000, "-4", "4_2"):
            with self.subTest(procs=procs[:8]):
                self.assertIsNone(manager._read_level(self.level(procs=procs.encode("utf-8"))))

    def test_only_a_regular_file_is_read_and_the_open_neither_follows_nor_waits(self):
        manager, folder, seen = self.manager(), self.level(procs=b"42\n", events=b"populated 0\n"), []
        nofollow, nonblock, real = 1 << 28, 1 << 29, os.open

        def opened(path, flags, *args, **kwargs):
            if "cgroup." in str(path):
                seen.append(flags)
            return real(path, flags & ~(nofollow | nonblock), *args, **kwargs)

        with (mock.patch.object(os, "O_NOFOLLOW", nofollow), mock.patch.object(os, "O_NONBLOCK", nonblock),
              mock.patch.object(os, "open", opened)):
            self.assertEqual(manager._read_level(folder), ([42], False))
            self.assertEqual(len(seen), 2)
            self.assertTrue(all(flags & nofollow and flags & nonblock for flags in seen))
            with self.fstat_says(FIFO):
                self.assertIsNone(manager._read_level(folder))
            (folder / "cgroup.kill").touch()
            self.assertEqual(manager._kill_recorded_cgroup(folder, GROUP), "cgroup.kill")
            self.assertTrue(seen[-1] & nofollow and seen[-1] & nonblock)

    def test_a_kill_file_that_is_not_one_is_neither_waited_on_nor_believed(self):
        manager, folder = self.manager(), self.level(kill=b"")
        manager._kill_members = mock.Mock(return_value=False)
        with self.fstat_says(FIFO):
            self.assertIsNone(manager._kill_recorded_cgroup(folder, GROUP))
        manager._kill_members.assert_called_once_with(folder, GROUP)
        self.assertEqual((folder / "cgroup.kill").read_bytes(), b"")
        self.assertEqual(manager._kill_recorded_cgroup(folder, GROUP), "cgroup.kill")

    def test_a_cgroup_file_is_read_up_to_a_bound(self):
        folder = self.level(procs=b"41\n42\n43\n")
        with mock.patch.object(_cgroup, "HELD_FILE_MAX_BYTES", 8, create=True):
            self.assertIsNone(self.manager()._read_level(folder))
        self.assertEqual(self.manager()._read_level(folder), ([41, 42, 43], False))

    def test_a_held_leaf_is_one_name_in_a_held_directory(self):
        absent = mock.Mock(side_effect=FileNotFoundError(errno.ENOENT, "absent"))
        with (mock.patch.object(os, "stat", absent), mock.patch.object(os, "open", absent),
              mock.patch.object(os, "O_NOFOLLOW", 1, create=True), mock.patch.object(os, "O_DIRECTORY", 2, create=True)):
            for fd, name in ((None, UNIT), (True, UNIT), (-1, UNIT), (5, ""), (5, "."), (5, ".."), (5, "/" + UNIT),
                             (5, "a/" + UNIT), (5, "a\0"), (5, None)):
                with self.subTest(fd=fd, name=name):
                    self.assertIs(daemon.held_leaf_gone(fd, name), False)
                    self.assertIsNone(daemon.read_held_cgroup(fd, name, (1, 2)))
            absent.assert_not_called()
            self.assertIs(daemon.held_leaf_gone(5, UNIT), True)
            self.assertEqual(daemon.read_held_cgroup(5, UNIT, (1, 2)), "absent")


class DaemonTests(Base):
    def service(self, **manager):
        registry = mock.Mock(directory=self.root)
        registry.control_identity.return_value = (False, None)
        registry.get.return_value = daemon.Run("demo", UNIT, True, "stopping", "boot", "")
        return daemon.Daemon(registry, SimpleNamespace(**manager), boot_id=lambda: "boot", clock=lambda: 10.0)

    def test_a_launch_that_can_never_run_leaves_no_run_behind(self):
        service = self.service(start=mock.Mock())
        for argv in ([], (), None, "sh", ["/x", 3], ["/x", "a\0b"], [Text("/x")]):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                service.start("demo", argv)
        service.registry.add.assert_not_called()
        service.manager.start.assert_not_called()

    def test_the_launch_is_the_argv_the_caller_passed(self):
        argv, service = ["/x", "safe"], self.service(start=mock.Mock(), observe=lambda unit: "running")
        run = daemon.Run("demo", UNIT, False, "starting", "boot", "")
        service.registry.get.return_value = run

        def add(*_args):
            argv[1:] = ["changed"]
            return run

        service.registry.add.side_effect = add
        service.start("demo", argv)
        service.manager.start.assert_called_once_with(UNIT, ["/x", "safe"])

    def test_only_true_says_a_cgroup_is_clear(self):
        run = daemon.Run("demo", UNIT, True, "stopping", "boot", "")
        for answers, clear in ((["unknown"], None), ([1], None), ([mock.Mock()], None), ([True, "x"], None),
                               ([0], None), ([True, False], False), ([None, False], False), ([True, True], True)):
            with self.subTest(answers=answers):
                service = self.service(recorded_cgroup_clear=mock.Mock(side_effect=answers))
                self.assertIs(service._walk_cgroups(run, ["/p"] * len(answers)), clear)

    def test_a_stop_with_an_unusable_path_is_still_sent_and_never_attested(self):
        for cgroup in (["/x"], {"a": 1}, b"/x", 7):
            with self.subTest(cgroup=cgroup):
                service = self.service(stop=mock.Mock(), observe=lambda unit: "gone", processes_gone=lambda unit: True,
                                       recorded_cgroup_clear=lambda unit, path: True)
                service.stop("demo", cgroup=cgroup)
                service.manager.stop.assert_called_once_with(UNIT)
                self.assertEqual(service.registry.state.call_args.args[:2], ("demo", "unknown"))

    def test_a_unit_listing_that_does_not_decode_does_not_end_the_sweep(self):
        error = UnicodeDecodeError("ascii", b"\xe2", 0, 1, "ordinal not in range(128)")
        service = self.service(owned_units=mock.Mock(side_effect=error))
        service.registry.all.return_value = []
        self.assertEqual(service.sweep(), [])
        service = self.service(owned_units=lambda: {UNIT, "recursion-run-b.service"}, stop=mock.Mock(side_effect=error))
        service.registry.all.return_value = []
        self.assertEqual(service.sweep(), [])
        self.assertEqual(service.manager.stop.call_count, 2)

    def test_a_stop_the_manager_cannot_express_is_recorded_and_backed_off(self):
        service = self.service(stop=mock.Mock(side_effect=ValueError("Invalid unit name")))
        service.stop("demo")
        self.assertEqual(service.registry.state.call_args.args, ("demo", "unknown", "ValueError: Invalid unit name"))
        self.assertFalse(service._stop_send_due("demo"))

    def test_an_end_record_that_was_not_published_leaves_no_partial_file(self):
        folder, service = self.root / "runs" / "demo", self.service()
        folder.mkdir(parents=True)
        self.enterContext(mock.patch.object(daemon, "_fsync_dir"))
        with mock.patch.object(os, "fsync", side_effect=OSError(errno.ENOSPC, "full")):
            service._write_end_record("demo", {"exit": 0})
        self.assertEqual(list(folder.iterdir()), [])
        with mock.patch.object(os, "fsync", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            service._write_end_record("demo", {"exit": 0})
        self.assertEqual(list(folder.iterdir()), [])
        with mock.patch.object(os, "fsync"):
            service._write_end_record("demo", {"exit": 0})
        self.assertEqual([entry.name for entry in folder.iterdir()], [daemon.END_RECORD])


class RegistryTests(Base):
    def registry(self):
        """A real registry on this host; the directory and file barriers Windows lacks are stood in for."""
        state = self.root / "state"
        state.mkdir(mode=0o700)
        for name in ("_require_private_dir", "_sync_directory", "_fsync_file"):
            self.enterContext(mock.patch.object(daemon, name))
        self.enterContext(mock.patch.object(daemon, "_create_private_file", lambda path: path.touch(0o600, exist_ok=False)))
        self.enterContext(mock.patch.object(os, "fchmod", create=True))  # Windows refuses it on a read-only descriptor
        registry = daemon.Registry(state)
        self.addCleanup(registry.close)
        return registry

    def test_a_number_never_names_a_run(self):
        registry = self.registry()
        registry.add("1", "boot")
        registry.control_put("1", '{"cgroup": "/a"}')
        for run_id in (1, True, Number(1), b"1", Text("1"), None, ["1"]):
            with self.subTest(run_id=run_id):
                with self.assertRaises(KeyError):
                    registry.get(run_id)
                with self.assertRaises(KeyError):
                    registry.request_stop(run_id)
                for call in (lambda: registry.state(run_id, "running"), lambda: registry.control_identity(run_id),
                             lambda: registry.control_document(run_id), lambda: registry.control_put(run_id, "{}"),
                             lambda: registry.add(run_id, "boot")):
                    with self.assertRaises(ValueError):
                        call()
        self.assertEqual(registry.get("1"), daemon.Run("1", "recursion-run-1.service", False, "starting", "boot", ""))
        self.assertEqual(registry.control_identity("1"), (True, "/a"))

    def test_only_a_known_state_and_exact_text_are_written(self):
        registry = self.registry()
        for boot in (7, True, b"boot", Text("boot")):
            with self.subTest(boot=boot), self.assertRaises(ValueError):
                registry.add("run", boot)
        registry.add("run", None)
        for value, detail in (("Terminated", ""), ("", ""), (True, ""), (Text("running"), ""), ("running", None),
                              ("running", ["x"])):
            with self.subTest(value=value, detail=detail), self.assertRaises(ValueError):
                registry.state("run", value, detail)
        with self.assertRaises(ValueError):
            registry.control_put("run", Text("{}"))
        self.assertEqual(registry.get("run").state, "starting")
        registry.state("run", "running", "seen")
        self.assertEqual((registry.get("run").state, registry.get("run").detail), ("running", "seen"))

    def test_a_record_nested_past_the_parser_is_an_unreadable_record(self):
        registry = self.registry()
        registry.add("run", "boot")
        registry.request_stop("run")
        registry.control_put("run", '{"cgroup":' * 200000 + "1" + "}" * 200000)
        for read in (registry.control_identity, registry.control_document, registry.control_cgroup):
            with self.subTest(read=read.__name__), self.assertRaisesRegex(ValueError, "nested too deeply"):
                read("run")
        service = daemon.Daemon(registry, SimpleNamespace(remove_cleared_cgroup=mock.Mock()), boot_id=lambda: "boot")
        self.assertEqual(service.remove_cleared_cgroup("run", "/a"), "empty")
        service.manager.remove_cleared_cgroup.assert_not_called()

    def test_a_registry_that_vanished_is_refused_not_replaced_by_an_empty_one(self):
        registry = self.registry()
        registry.add("run", "boot")
        registry._discard_connection(sqlite3.OperationalError("lost"))
        kept = registry.path.with_name("kept")
        os.replace(registry.path, kept)
        for call in (registry.all, lambda: registry.get("run"), lambda: registry.request_stop("run")):
            with self.assertRaises(daemon.RegistryIntegrityError):
                call()
            self.assertFalse(os.path.lexists(registry.path))
        registry.path.mkdir()
        with self.assertRaises(daemon.RegistryIntegrityError):
            registry.all()
        registry.path.rmdir()
        os.replace(kept, registry.path)
        self.assertEqual([run.run_id for run in registry.all()], ["run"])

    def test_a_copy_that_does_not_close_is_still_discarded(self):
        registry = object.__new__(daemon.Registry)
        registry.lock, registry.closed, registry._dir_durable = threading.RLock(), False, True
        registry.db, dest = mock.MagicMock(), mock.MagicMock()
        dest.close.side_effect = sqlite3.OperationalError("busy")
        registry._open_temp = lambda: ("copy", dest)
        registry._discard = mock.Mock()
        with self.assertRaises(sqlite3.OperationalError) as caught:
            with registry._write():
                raise KeyboardInterrupt
        self.assertIsInstance(caught.exception.__context__, KeyboardInterrupt)
        registry._discard.assert_called_once_with("copy")


class EngineUserTests(Base):
    def probe(self, user="csl-engine", uid=1001, operator=1000, call=None):
        answers = {"loginctl": subprocess.CompletedProcess([], 0, "no\n", ""),
                   "systemctl": subprocess.CompletedProcess([], 3, "inactive\n", "")}
        self.asked = mock.Mock(side_effect=call or (lambda argv, **_kw: answers[argv[0]]))
        return engine_user.check_engine_no_user_manager(user, uid, operator_uid=operator, call=self.asked,
                                                        runtime_root=self.root)

    def test_a_runtime_directory_that_may_not_be_read_is_not_an_absent_one(self):
        self.assertEqual(self.probe()["manager_socket"], "absent")
        self.assertEqual(engine_user.signin_without_session_bus({}, 1001, self.root)["verdict"], "pending")
        for error in (PermissionError(errno.EACCES, "denied"), OSError(errno.EIO, "io")):
            with self.subTest(error=error), mock.patch.object(os, "lstat", side_effect=error):
                with self.assertRaisesRegex(EngineManagerPresent, "could not be looked at"):
                    self.probe()
                with self.assertRaisesRegex(EngineManagerPresent, "could not be looked at"):
                    engine_user.signin_without_session_bus({}, 1001, self.root)

    def test_an_identity_that_is_not_the_engines_is_refused_before_any_probe(self):
        cases = [("root", 1001, 1000), (Text("csl-engine"), 1001, 1000), ("csl-engine", 2 ** 32, 1000),
                 ("csl-engine", 2 ** 32 - 1, 1000), ("csl-engine", Number(1001), 1000), ("csl-engine", 1001, "1001"),
                 ("csl-engine", 1001, 1001.0), ("csl-engine", 1001, True), ("csl-engine", 1001, -1)]
        for user, uid, operator in cases:
            with self.subTest(user=str(user), uid=uid, operator=operator), self.assertRaises(ValueError):
                self.probe(user, uid, operator)
            self.asked.assert_not_called()

    def test_the_name_and_the_uid_are_one_account(self):
        accounts = SimpleNamespace(getpwnam=lambda name: SimpleNamespace(pw_uid=1001))
        with mock.patch.dict(sys.modules, pwd=accounts):
            self.assertEqual(self.probe(uid=1001)["linger"], "no")
            with self.assertRaisesRegex(ValueError, "two different accounts"):
                self.probe(uid=1002)
            self.asked.assert_not_called()

    def test_an_answer_that_does_not_decode_fails_closed_with_the_probes_type(self):
        with self.assertRaisesRegex(EngineManagerPresent, "UnicodeDecodeError"):
            self.probe(call=UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid"))

    def test_a_bus_check_needs_a_uid_and_an_absolute_runtime_directory(self):
        for uid in ("../0", True, 0, -1, None, 2 ** 32):
            with self.subTest(uid=uid), self.assertRaises(ValueError):
                engine_user.signin_without_session_bus({}, uid, self.root)
        for runtime in ("run", "", "./x", Text(self.root)):
            with self.subTest(runtime=str(runtime)), self.assertRaisesRegex(EngineManagerPresent, "absolute"):
                engine_user.signin_without_session_bus({"XDG_RUNTIME_DIR": runtime}, 1001, self.root)
        engine_user.signin_without_session_bus({"XDG_RUNTIME_DIR": str(self.root / "own")}, 1001, self.root)

    def test_a_session_launcher_is_refused_under_any_spelling(self):
        for argv in ("su", "x", {"/x": 1}, ["/x\0"], [Text("/x")]):
            with self.subTest(argv=argv), self.assertRaises(SessionLaunchRefused):
                engine_user.refuse_session_launch(argv)
        with mock.patch.object(os.path, "realpath", lambda path, **_kw: "/usr/bin/su"):
            with self.assertRaisesRegex(SessionLaunchRefused, "su opens"):
                engine_user.refuse_session_launch(["/opt/engine/run"])
        with mock.patch.object(os.path, "realpath", lambda path, **_kw: "/usr/bin/systemd-run"):
            with self.assertRaises(SessionLaunchRefused):
                engine_user.refuse_session_launch(["/opt/engine/run", "-pPAMName=login", "/x"])

    def test_systemd_run_options_are_read_as_systemd_run_reads_them(self):
        pam = ["-p", "PAMName=login", "/x"]
        for words in (["--description", "--", *pam], ["--unit", "--", *pam], ["-u", "--", *pam], ["-qu", "--", *pam],
                      ["--desc", "--", *pam], ["--machine=eve@.host", "--user", "/x"], ["-M", "eve@.host", "/x"],
                      ["-Meve@.host", "/x"], ["-qM", "eve@.host", "/x"], ["--mach", "eve@.host", "/x"],
                      ["-H", "eve@localhost", "/x"], ["--host=localhost", "/x"]):
            with self.subTest(words=words), self.assertRaises(SessionLaunchRefused):
                engine_user.refuse_session_launch(["systemd-run", *words])
        for words in (["--user", "--", "/x", "PAMName=an-argument"], ["--user", "-q", "--", "/x", "-M", "a"],
                      ["--description", "-Mine", "--", "/x"], ["-pNice=1", "--", "/x", "--host=a"],
                      ["--unit=a", "--slice-inherit", "--", "/x", "-H"], ["-p", "Nice=1", "--", "PAMName="]):
            with self.subTest(words=words):
                engine_user.refuse_session_launch(["systemd-run", *words])


class EngineExecTests(Base):
    def read(self, data, mode=FIFO):
        path = self.root / "env"
        path.write_bytes(data)
        with self.fstat_says(mode):
            return engine_exec.read_env(str(path))

    def test_the_environment_comes_only_from_this_users_fifo(self):
        good = b'12\n{"HOME":"/h"' + b"}"
        good = b"%d\n" % len(good[3:]) + good[3:]
        self.assertEqual(self.read(good), {"HOME": "/h"})
        for mode in (stat.S_IFREG | 0o600, stat.S_IFCHR | 0o600, stat.S_IFSOCK | 0o600):
            with self.subTest(mode=oct(mode)), self.assertRaises(ValueError):
                self.read(good, mode)
        with mock.patch.object(os, "geteuid", lambda: -5), self.assertRaises(ValueError):
            path = self.root / "env"
            with mock.patch.object(os, "fstat", lambda fd: SimpleNamespace(st_mode=FIFO, st_uid=0)):
                engine_exec.read_env(str(path))

    def test_a_name_given_twice_or_a_loose_length_is_refused(self):
        twice = b'{"PATH":"/usr/bin","PATH":"/tmp"}'
        for data in (b"%d\n" % len(twice) + twice, b"+2\n{}", b" 2\n{}", b"0_2\n{}", b"-0\n", b"\n{}",
                     b"4\n" + "{}".encode("utf-16-le")):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.read(data)

    def test_a_refusal_that_cannot_be_written_still_exits_127(self):
        class Exited(BaseException):
            pass

        full = SimpleNamespace(write=mock.Mock(side_effect=OSError(errno.ENOSPC, "full")))
        for stream in (full, None):
            with (self.subTest(stream=stream), mock.patch.object(sys, "stderr", stream),
                  mock.patch.object(os, "_exit", side_effect=Exited) as leave):
                with self.assertRaises(Exited):
                    engine_exec.main(["engine_exec"])
                leave.assert_called_once_with(127)


class PluginTests(Base):
    def test_one_path_is_not_a_list_of_paths(self):
        build = _crossos_plugins.build_crossos_plugin_host
        with mock.patch.object(_crossos_plugins, "_build_crossos_plugin_host", return_value=None) as built:
            for paths in ("/srv/plugins", b"/srv", [""], ["/a", ""], [7]):
                with self.subTest(paths=paths):
                    with self.assertRaises(TypeError):
                        build(self.root, plugin_dirs=paths)
                    with self.assertRaises(TypeError):
                        build(self.root, plugin_options={"plugin_dirs": paths})
            built.assert_not_called()
            build(self.root, plugin_dirs=["/a", Path("/b")])
            self.assertEqual(built.call_args.kwargs["plugin_dirs"], ("/a", Path("/b")))
        with mock.patch.object(_crossos_plugins.control_hooks, "_LOADERS", ()):
            for paths in ("/srv/work", [""], [7]):
                with self.subTest(workspace_roots=paths), self.assertRaises(TypeError):
                    _crossos_plugins.compose_crossos_hooks(workspace_roots=paths)
            _crossos_plugins.compose_crossos_hooks(workspace_roots=("/srv/work",))

    def test_an_install_file_that_says_one_thing_twice_is_refused(self):
        parse = _crossos_plugins._parse_install_bytes
        for raw in (b'{"grants": [], "grants": []}', b'{"trusted_keys": {"a": "1", "a": "2"}}',
                    b'{"reserved": {"hosts": ["a"], "hosts": []}}'):
            with self.subTest(raw=raw), self.assertRaises(Refused) as caught:
                parse(raw, "install.json")
            self.assertEqual(caught.exception.code, "plugin_install_config_invalid")
        self.assertEqual(parse(b'{"trusted_keys": {"a": "1", "b": "1"}}', "install.json")["trusted_keys"],
                         {"a": "1", "b": "1"})

    def test_a_package_is_held_in_memory_up_to_a_bound(self):
        read = mock.Mock(return_value=b"x" * 60)
        manifest = SimpleNamespace(files=[("plugin.py", ""), ("a.py", ""), ("b.py", "")])
        call = (object(), object(), "pkg", "pkg", manifest, "sid", frozenset())
        with (mock.patch.object(_crossos_plugins, "_win32_read_plugin_file", read),
              mock.patch("recursion_core.daemon._local_endpoint_win32.win32_list_verified_dir", return_value=[])):
            with mock.patch.object(_crossos_plugins, "_MAX_PACKAGE_BYTES", 100, create=True):
                with self.assertRaises(Refused) as caught:
                    _crossos_plugins._win32_verify_and_read_package_files(*call)
            self.assertEqual(caught.exception.code, "plugin_file_too_large")
            self.assertEqual(read.call_count, 2)
            self.assertEqual(len(_crossos_plugins._win32_verify_and_read_package_files(*call)[1].files_bytes), 3)

    def test_an_interrupt_does_not_release_the_folder_under_a_running_worker(self):
        events, gate, real = [], threading.Event(), threading.Semaphore

        class Done:
            """The semaphore a loader waits on: Ctrl-C lands in the first wait, and only then does the worker go on."""
            def __init__(self, value):
                self.inner, self.waits = real(value), 0

            def release(self):
                self.inner.release()

            def acquire(self):
                self.waits += 1
                if self.waits == 1:
                    raise KeyboardInterrupt
                gate.set()
                if not self.inner.acquire(timeout=10):
                    raise AssertionError("the worker did not finish")
                return True

        class Pool:
            def submit(self, fn, args, results, _errors, idx, done, *, accepted):
                def work():
                    gate.wait(2)
                    results[idx] = fn(*args)
                    done.release()
                accepted[idx] = True
                self.thread = threading.Thread(target=work, daemon=True)
                self.thread.start()

        pool = Pool()
        real_handles = SimpleNamespace(release_handle=lambda _h: events.append("released"))
        endpoint = "recursion_core.daemon._local_endpoint_win32."

        def prepare(_real, _root, name, *_rest):
            if name == "b":
                events.append("worker done")
            return (b"", "", b"", None, None)

        with (mock.patch.object(_crossos_plugins, "_get_win32_pool", return_value=pool),
              mock.patch.object(_crossos_plugins, "_win32_read_plugin_file", return_value=None),
              mock.patch.object(_crossos_plugins, "_win32_prepare_one_plugin", side_effect=prepare),
              mock.patch.object(_crossos_plugins, "harden_crossos_revocation_sidecars", create=True),
              mock.patch.object(_crossos_plugins, "threading", SimpleNamespace(Semaphore=Done)),
              mock.patch(endpoint + "win32_open_verified_directory",
                         return_value=(real_handles, object(), "sid", frozenset(), 1)),
              mock.patch(endpoint + "win32_list_verified_dir", return_value=[("a", True, False), ("b", True, False)]),
              mock.patch("recursion_core.plugin_security.TrustStore"),
              mock.patch("recursion_core.plugin_security.PluginLoader")):
            with self.assertRaises(KeyboardInterrupt):
                _crossos_plugins._load_plugins_win32("root", object(), mock.Mock(gil_enabled=lambda: False))
            gate.set()
            pool.thread.join(10)
        self.assertEqual(events, ["worker done", "released"])

    def host(self, records):
        loader = mock.Mock()
        loader.permissions.return_value = ("read",)
        return _crossos_plugin_host.CrossOSPluginLoaderHost(loader, SimpleNamespace(poisoned=None), None, records=records)

    def test_a_reader_cannot_change_what_the_host_recorded(self):
        record = {"plugin_id": "a", "state": "loaded", "findings": [{"code": "warn"}], "provides": []}
        host = self.host([record])
        record["findings"].clear()
        shown = host.inventory()["plugins"][0]
        self.assertEqual(shown["findings"], [{"code": "warn"}])
        shown["findings"][0]["code"] = "fine"
        shown["provides"].append("x")
        host.status("a")["plugin"]["findings"].clear()
        again = host.inventory()["plugins"][0]
        self.assertEqual((again["findings"], again["provides"]), ([{"code": "warn"}], []))

    def test_a_plugin_id_with_its_own_equality_matches_nothing(self):
        host = self.host([{"plugin_id": "a", "state": "loaded"}])
        lazy = _crossos_plugins._LazyEmptyLinuxPluginHost(self.root, self.root, {})
        for reader in (host, lazy):
            with self.subTest(reader=type(reader).__name__):
                self.assertEqual(reader.status(Text("zzz")), {"code": "request_invalid", "detail": "plugin_id"})
                self.assertEqual(reader.status("zzz"), {"code": "plugin_unknown", "detail": "zzz"})

    def test_a_leftover_that_stays_does_not_hide_the_refusal_or_the_other_leftovers(self):
        tried = []

        def unlink(path):
            tried.append(os.path.basename(str(path)).rpartition(".tmp")[2])
            raise PermissionError(errno.EACCES, "held open") if tried[-1] == "" else FileNotFoundError(path)

        security, make = "recursion_core.plugin_security.", _crossos_plugin_host._create_store_without_dirfd
        with (mock.patch(security + "stores._check_ancestors"), mock.patch(security + "stores._check_entry"),
              mock.patch(security + "stores.open_store"), mock.patch(security + "errors.refuse_sqlite_wal_bug"),
              mock.patch(security + "manifest.create_revocation_store") as create,
              mock.patch.object(os, "link") as link, mock.patch.object(os, "unlink", unlink)):
            create.side_effect = Refused("revocation_store_invalid", "first")
            with self.assertRaises(Refused) as caught:
                make(str(self.root), str(self.root / "revoked.sqlite3"))
            self.assertEqual(caught.exception.detail, "first")
            self.assertEqual(tried, ["", "-wal", "-shm", "-journal"])
            create.side_effect = None
            with self.assertRaises(PermissionError):  # a second name for a live store is still said
                make(str(self.root), str(self.root / "revoked.sqlite3"))
            link.assert_called_once()
            self.assertEqual(len(tried), 8)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402,F401


if __name__ == "__main__":
    unittest.main()
