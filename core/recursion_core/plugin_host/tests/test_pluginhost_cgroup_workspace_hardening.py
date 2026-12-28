"""Regression tests for host, leaf and workspace boundaries."""

import io
import json
import math
import os
import stat
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest.mock import Mock, call, patch

from recursion_core import cgroup_leaf as cg
from recursion_core import plugin_host as host
from recursion_core.gui import workspace as ws
from recursion_core.plugin_host import _ring_host_bridge as rings

LINUX = sys.platform.startswith("linux")
BAD_TIMES = (True, False, -1, "2", math.nan, math.inf, -math.inf, 10**400)
DISPATCH = "/api/workspace/dispatch"


def dispose(fd):
    try:
        os.fstat(fd)
    except OSError:
        return
    with os.fdopen(fd, "rb"):
        pass


class Guard:
    """Track whether a caller holds the actual lock without timing assumptions."""

    def __init__(self):
        self.lock = threading.RLock()
        self.local = threading.local()
        self.enters = 0

    def __enter__(self):
        self.lock.acquire()
        self.enters += 1
        self.local.depth = getattr(self.local, "depth", 0) + 1

    def __exit__(self, *args):
        self.local.depth -= 1
        self.lock.release()

    def held(self):
        return getattr(self.local, "depth", 0) > 0


class HostTests(unittest.TestCase):
    def test_long_detail_keeps_leading_descriptor_and_fits_with_or_without_record(self):
        first = host.SIGNAL_DESCRIPTOR + ".14"
        missing = ["a" * 2000, first]
        for record in (None, {}):
            detail = host._unproven_detail(record, missing)
            self.assertEqual(len(detail), host._DETAIL_MAX)
            self.assertIn(first, detail)
        self.assertTrue(detail.startswith(" Missing: " + first + ", "))

    def test_json_rejects_nonfinite_numbers_before_encoding(self):
        for bad in (math.nan, math.inf, -math.inf):
            with self.assertRaises(ValueError):
                host._check_json({"values": [1.2, bad]})
        with self.assertRaisesRegex(TypeError, "^expected a JSON value$"):
            host._check_json({1: "x"})

    def test_json_cycles_and_depth_are_value_errors(self):
        part = {"numbers": [1, True, None]}
        host._check_json([part, part])
        cycle = []
        cycle.append({"self": cycle})
        deep = []
        for _ in range(70):
            deep = [deep]
        for bad in (deep, cycle):
            with self.subTest(kind=type(bad[0])), self.assertRaises(ValueError):
                host._check_json(bad)

    def test_json_counts_repeated_subtrees(self):
        shared = list(range(32))
        with patch.object(host.hc, "MAX_FRAME_BYTES", 128):
            host._check_json([shared] * 3)
            with self.assertRaises(ValueError):
                host._check_json([shared] * 4)

    def test_restart_probes_never_publish_a_new_import_path(self):
        class SearchPath(list):
            def __setitem__(self, index, value):
                raise AssertionError("global import path changed")

        core = str(Path(host.__file__).parents[2])
        probe = SimpleNamespace(path=SearchPath([core]), flags=SimpleNamespace(isolated=False,
                                ignore_environment=False), meta_path=sys.meta_path)
        with patch.object(host, "sys", probe), patch.dict(os.environ, PYTHONPATH=core):
            with patch.object(host, "_handed_folder", core), ThreadPoolExecutor(8) as workers:
                self.assertTrue(all(workers.map(lambda _: host._found_after_restart(), range(128))))
            with patch.object(host, "_handed_folder", None):
                self.assertFalse(host._found_after_restart())

    def test_descriptor_lists_ignore_noise_and_keep_real_numbers(self):
        files = Mock(wraps=os)
        files.name, files.O_ASYNC = "posix", 8
        files.listdir.return_value = ["7", "note", "1", "\xb2", "9" * 5000]
        fcntl = SimpleNamespace(F_GETFL=2, fcntl=lambda fd, cmd: 8)
        with patch.dict(sys.modules, fcntl=fcntl), patch.object(host, "os", files), \
                patch.object(host, "sys", SimpleNamespace(platform="linux")):
            self.assertEqual(host._signal_descriptors(), ["1", "7"])

    def test_inherited_descriptor_pass_handles_non_numeric_entries(self):
        files = Mock(name="files", environ={})
        files.name = "posix"
        files.listdir.return_value = ["2", "7", "note", "\xb2"]
        with patch.object(host, "sys", SimpleNamespace(platform="linux")), patch.object(host, "os", files), \
                patch.object(host, "_restart_with_clean_environment"), \
                patch.object(host._Channel, "from_stdio", side_effect=EOFError), self.assertRaises(EOFError):
            host.main()
        self.assertEqual([args for _, args, _ in files.mock_calls if len(args) == 2], [(7, 8)])

    def test_status_publication_and_parallel_readers(self):
        guard = Guard()
        violations = []

        class Observed(host._Program):
            def __setattr__(self, name, value):
                if name == "_greeted" and value and self._gil_check != "off":
                    violations.append("greeting before policy")
                if name in ("_gil", "_gil_latched", "_gil_check") and name in vars(self) and not guard.held():
                    violations.append(name)
                super().__setattr__(name, value)

            def __getattribute__(self, name):
                if name in ("_gil", "_gil_check") and not guard.held():
                    violations.append("read")
                return super().__getattribute__(name)

        channel = Mock()
        channel.receive.side_effect = [{"type": "hello", "channel": host.hc.CHANNEL, "gil_check": "off"}, None]
        program = Observed(channel, SimpleNamespace(gil_enabled=lambda: True))
        program._state = guard
        program._end.receive = lambda msg: None
        ready = threading.Barrier(5, timeout=10)

        def read():
            ready.wait()
            return {tuple(program.status().values()) for _ in range(250)}

        with ThreadPoolExecutor(4) as workers:
            readers = [workers.submit(read) for _ in range(4)]
            ready.wait()
            program._read_peer()
            for _ in range(100):
                program._work({"type": "call", "id": 1})
            for reader in readers:
                self.assertLessEqual(reader.result(), {("on", "unknown", True), ("off", "unknown", True),
                                                       ("off", "enabled", True)})
        self.assertEqual(program.status(), {"gil_check": "off", "gil": "enabled", "accepting_work": True})
        peer = Observed(Mock(), SimpleNamespace(gil_enabled=lambda: True))
        peer._state = guard
        peer._end.receive = lambda msg: None
        peer._work({"type": "call", "id": 2})
        self.assertFalse(peer.status()["accepting_work"])
        self.assertEqual(violations[:5], [])

    def test_relay_refuses_excess_requests_and_keeps_pending_answer(self):
        channel = Mock()
        messages = [{"type": "call", "id": i, "name": "registry", "args": {}} for i in range(1, 68)]
        channel.receive.side_effect = [*messages, {"type": "core", "id": 0, "bytes_b64": "b2s="}]
        program = host._Program(channel, None)
        program._greeted = True
        self.assertEqual(program._relay_core(b"one"), b"ok")
        self.assertEqual(list(program._deferred), messages[:64])
        sent = [entry.args[0] for entry in channel.send.call_args_list]
        self.assertEqual([(m["id"], m["code"]) for m in sent[1:]],
                         [(i, "message_invalid") for i in range(65, 68)])
        self.assertFalse(program._core_pending)

    def test_load_decode_error_is_typed_and_never_enters_compile(self):
        for raw in ("!!!!", "AA==#", "a", "YWJjZB==", 3):
            program = host._Program(None, None)
            with patch.object(host, "compile", create=True) as compiler:
                response = program._load({"type": "load", "plugin_id": "p", "id": 7,
                                          "files": {host.ARTIFACT: raw}})
            compiler.assert_not_called()
            self.assertEqual((response["id"], response["code"], response["detail"]),
                             (7, "message_invalid", "load: files"))

    def test_status_answers_while_handler_finalizer_runs_during_latch(self):
        entered, observed, guard = threading.Event(), [], Guard()
        program = host._Program(Mock(), SimpleNamespace(gil_enabled=lambda: True))
        self.assertTrue(hasattr(program, "_state"))
        program._state = guard

        class Finalizer:
            def __del__(self):
                entered.set()
                self.held = guard.held()
                observed.append((self.held, pool.submit(program.status).result(timeout=5)))

        program._handlers["registry"] = Finalizer()
        program._end.receive = lambda msg: None
        with ThreadPoolExecutor(1) as pool:
            program._work({"type": "call", "id": 3})
        self.assertTrue(entered.is_set())
        self.assertGreaterEqual(guard.enters, 2)
        self.assertEqual(observed, [(False, {"gil_check": "on", "gil": "enabled", "accepting_work": False})])
        self.assertEqual(program._handlers, {})

    def test_non_mapping_options_rejected_even_with_an_attachment(self):
        program = host._Program(None, None, ring_options=[])
        bridge = program._ring_bridge = Mock()
        with patch.object(program, "_serve") as serve, self.assertRaisesRegex(TypeError, "ring_options"):
            program.serve()
        serve.assert_not_called()
        bridge.detach.assert_called_once_with()
        self.assertIsNone(program._ring_bridge)

    def test_ring_teardown_does_not_hide_dispatch_interrupt(self):
        program = host._Program(None, None, ring_options={})
        bridge = program._ring_bridge = Mock()
        bridge.detach.side_effect = OSError("busy")
        with patch.object(program, "_serve", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt) as caught:
            program.serve()
        self.assertIn("OSError", caught.exception.__notes__[0])
        bridge.detach.side_effect = KeyboardInterrupt("stop")
        with patch.object(program, "_serve", side_effect=RuntimeError("boom")), \
                self.assertRaises(KeyboardInterrupt):
            program.serve()
        bridge.detach.side_effect = None
        rings.detach(program)
        self.assertIsNone(program._ring_bridge)


class CanaryTests(unittest.TestCase):
    def setUp(self):
        self.files = Mock(wraps=os)
        for key in ("O_DIRECTORY", "O_CLOEXEC", "O_NOFOLLOW", "O_RDONLY", "O_WRONLY", "O_CREAT", "O_EXCL"):
            setattr(self.files, key, getattr(os, key, 0x40000))
        self.files.path = os.path
        self.files.open.side_effect = [self.fd(), self.fd(), self.fd()]
        self.files.mkdir.return_value = None
        self.files.write.return_value = 7
        self.files.fstat.return_value = self.files.lstat.return_value = SimpleNamespace(st_dev=1, st_ino=3)
        self.ends = self.fd(), self.fd()
        self.files.pipe2 = Mock(return_value=self.ends)
        self.files.pipe.return_value = self.ends
        self.files.fork = Mock(return_value=123)
        self.files.waitpid = Mock(return_value=(123, 0))
        self.files.WIFEXITED = Mock(return_value=True)
        self.files.WEXITSTATUS = Mock(return_value=0)
        self.enterContext(patch.object(host.wall_linux, "prepare_write_folder"))
        self.enterContext(patch.object(host, "os", self.files))

    def fd(self):
        fd = os.open(os.devnull, os.O_RDONLY)
        self.addCleanup(dispose, fd)
        return fd

    def test_one_writer_and_one_reap_across_threads(self):
        _, _, remove, _, writer = host._canary()
        with ThreadPoolExecutor(8) as workers:
            self.assertEqual(list(workers.map(lambda _: remove(), range(50))), [[]] * 50)
        self.files.pipe2.assert_called_once_with(self.files.O_CLOEXEC)
        self.files.waitpid.assert_called_once_with(123, 0)
        with self.assertRaises(OSError):
            os.fstat(writer)

    def test_already_reaped_is_not_proof_of_success(self):
        self.files.waitpid.side_effect = ChildProcessError
        remove = host._canary()[2]
        self.assertIn("helper", remove())
        self.assertIn("helper", remove())
        self.files.waitpid.assert_called_once()

    def test_interrupted_fork_unwinds_pipe_and_probe_files(self):
        self.files.fork.side_effect = KeyboardInterrupt
        with patch.object(host, "_remove_probe_files") as drop, self.assertRaises(KeyboardInterrupt):
            host._canary()
        drop.assert_called_once()
        for fd in self.ends:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_interrupt_in_wait_propagates_after_reaping(self):
        self.files.waitpid.side_effect = [KeyboardInterrupt(), (123, 0)]
        remove = host._canary()[2]
        with self.assertRaises(KeyboardInterrupt):
            remove()
        self.assertEqual(self.files.waitpid.call_count, 2)
        self.assertIn("helper", remove())
        self.assertEqual(self.files.waitpid.call_count, 2)

    def test_interrupted_parent_shutdown_reaps_and_releases_directories(self):
        class Interrupted:
            def __index__(self):
                raise KeyboardInterrupt

        for i in range(3):
            cwd, made, folder, reader, writer = [self.fd() for _ in range(5)]
            ends = [reader, folder, cwd]
            ends[i] = Interrupted()
            self.files.open.side_effect = [ends[2], made, ends[1]]
            self.files.pipe2.return_value = self.files.pipe.return_value = ends[0], writer
            self.files.waitpid.reset_mock()
            with self.assertRaises(KeyboardInterrupt):
                host._canary()
            self.files.waitpid.assert_called_once_with(123, 0)
            for fd in (made, writer, *ends):
                if type(fd) is int:
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_interrupt_during_writer_shutdown_still_waits_once(self):
        class Interrupted:
            def __index__(self):
                raise KeyboardInterrupt

        self.files.pipe2.return_value = self.files.pipe.return_value = self.ends[0], Interrupted()
        remove = host._canary()[2]
        with self.assertRaises(KeyboardInterrupt):
            remove()
        self.files.waitpid.assert_called_once_with(123, 0)
        self.assertIn("helper", remove())
        self.files.waitpid.assert_called_once()

    def test_wall_unwinds_and_retries_interrupted_wait(self):
        self.files.waitpid.side_effect = [InterruptedError(), (123, 0)]
        with patch.object(host, "sys", SimpleNamespace(platform="linux")), \
                patch.object(host, "_signal_descriptors", side_effect=SystemExit(4)), \
                self.assertRaises(SystemExit) as caught:
            host._wall()
        self.assertEqual(caught.exception.code, 4)
        self.assertEqual(self.files.waitpid.call_args_list, [call(123, 0)] * 2)



@unittest.skipUnless(LINUX, "requires Linux fork and directory operations")
class LinuxHostTests(unittest.TestCase):
    def test_real_helper_reaped_once(self):
        with tempfile.TemporaryDirectory() as work, chdir(work):
            path, folder, remove, helper, writer = host._canary()
            self.assertIsNotNone(remove)
            try:
                self.assertFalse(os.get_inheritable(writer))
            finally:
                self.assertEqual(remove(), [])
            self.assertEqual(remove(), [])
            self.assertFalse(os.path.lexists(path) or os.path.lexists(folder))
            with self.assertRaises(ChildProcessError):
                os.waitpid(helper, os.WNOHANG)


class LeafTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(cg, "require_linux_calls"))
        self.mount = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory())))
        self.path = self.mount / "user"
        self.path.mkdir()
        for name in ("cgroup.procs", "cgroup.kill"):
            (self.path / name).touch()
        self.enterContext(patch.object(cg.os, "getuid", create=True, return_value=self.path.stat().st_uid))
        self.fs = cg.Cgroup2(self.mount)
        self.root = cg.DelegatedRoot(self.path, self.fs)
        self.leaf = self.root.leaf("run-one")

    def run_handle(self):
        return cg.LeafRun(self.fs, self.leaf, 0)

    def test_delegation_checks_directory_and_regular_files(self):
        uid = self.path.stat().st_uid
        base = {self.path: stat.S_IFDIR, self.path / "cgroup.procs": stat.S_IFREG,
                self.path / "cgroup.kill": stat.S_IFREG}
        for target in base:
            modes = dict(base)
            modes[target] = stat.S_IFREG if target == self.path else stat.S_IFLNK

            def info(path, modes=modes):
                return SimpleNamespace(st_mode=modes[path], st_uid=uid)

            with self.subTest(target=target), patch.object(cg.os.path, "realpath", side_effect=lambda p: p), \
                    patch.object(cg.os, "lstat", side_effect=info), self.assertRaises(PermissionError):
                cg.DelegatedRoot(self.path, self.fs)
        err = OSError(5, "io")
        with patch.object(cg.os, "stat", side_effect=err), self.assertRaises(OSError) as caught:
            cg.DelegatedRoot(self.path, self.fs)
        self.assertIs(caught.exception, err)

    def test_event_reads_are_bounded_and_do_not_accept_duplicate_evidence(self):
        self.leaf.mkdir()
        events = self.leaf / "cgroup.events"
        file_api = Mock(wraps=os)
        for key in ("O_RDONLY", "O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK"):
            setattr(file_api, key, getattr(os, key, 0x40000))
        file_api.open.side_effect = lambda path, flags: os.open(path, os.O_RDONLY)
        with patch.object(cg, "os", file_api):
            events.write_bytes(b"populated 0\nfrozen 1\n")
            self.assertIs(self.fs.populated(self.leaf), False)
            events.write_bytes(b"populated 1\npopulated 0\n")
            self.assertIsNone(self.fs.populated(self.leaf))
            events.write_bytes(b"populated 0\n" + b"field 1\n" * 700)
            self.assertIsNone(self.fs.populated(self.leaf))
        self.assertTrue(file_api.open.call_args.args[1] & file_api.O_NOFOLLOW)
        self.assertLessEqual(max(c.args[1] for c in file_api.read.call_args_list), 4096)

    def test_member_requires_pid_and_rejects_parent_segments(self):
        with patch.object(Path, "read_text", return_value="0::/user/run-one\n") as read:
            for pid in (True, -1, 0, "7", 1.0, 2**40):
                self.assertIsNone(self.fs.member(pid))
            read.assert_not_called()
            self.assertEqual(self.fs.member(7), self.leaf)
            read.return_value = "0::/user/../../outside\n"
            self.assertIsNone(self.fs.member(7))

    def test_bounded_select_and_poll(self):
        select = Mock(POLLIN=1)
        select.select.return_value = ([], [], [])
        select.poll.return_value.poll.return_value = []
        limit = 2**31 - 1
        with patch.object(cg, "select", select):
            with self.assertRaises(ValueError):
                cg._readable(-1, 0)
            for left in (-1, math.nan, math.inf, -math.inf, 0.0001, 1e300, 10**400):
                self.assertFalse(cg._readable(4, left))
                self.assertFalse(cg._readable(4096, left))
                seconds = select.select.call_args.args[3]
                millis = select.poll.return_value.poll.call_args.args[0]
                self.assertTrue(0 <= seconds <= limit / 1000)
                self.assertEqual(millis, 0 if left <= 0 or left != left or left == math.inf
                                 else 1 if left < 1 else limit)

    def test_launch_validates_all_arguments_before_mkdir(self):
        with patch.object(self.fs, "make_leaf", side_effect=AssertionError("unexpected mkdir")) as make:
            for bad in BAD_TIMES:
                with self.subTest(time=bad), self.assertRaises(cg.LaunchError):
                    self.root.launch("run-one", ["x"], start_timeout=bad)
            for argv in ("program", b"program", iter(()), [""], ["x", 3], ["x\0"], [b"y", b"\0"]):
                with self.subTest(argv=argv), self.assertRaises(ValueError):
                    self.root.launch("run-one", argv)
            make.assert_not_called()

    def test_timeout_before_adoption_or_empty_sweep(self):
        for bad in BAD_TIMES:
            with self.subTest(time=bad), self.assertRaises(cg.LaunchError):
                self.root.sweep((), bad)
            with self.subTest(time=bad), self.assertRaises(cg.LaunchError):
                self.root.adopt("run-one", bad)

    def test_status_deadlines_and_total_limit(self):
        with patch.object(cg, "_readable", return_value=True) as ready, \
                patch.object(cg.os, "read", return_value=b"") as read:
            for bad in BAD_TIMES:
                with self.subTest(time=bad), self.assertRaisesRegex(cg.LaunchError, "start_timeout"):
                    cg.LeafRun._read_status(7, bad)
            ready.assert_not_called()
            read.side_effect = [b"x" * 4096] * 16 + [b"", *([b"x" * 4096] * 16), b"y", b""]
            self.assertEqual(len(cg.LeafRun._read_status(7, 2)), 65536)
            with self.assertRaisesRegex(cg.LaunchError, "too large"):
                cg.LeafRun._read_status(7, 2)

    def test_wait_requires_a_child_and_valid_timeout(self):
        run = self.run_handle()
        with self.assertRaises(cg.LaunchError):
            run.wait()
        run.proc = Mock()
        for bad in BAD_TIMES:
            with self.assertRaises(cg.LaunchError):
                run.wait(bad)
        run.proc.wait.assert_not_called()
        run.wait(0)
        run.proc.wait.assert_called_once_with(0)

    def test_failed_launch_releases_both_handles_after_incomplete_cleanup(self):
        held = []

        def pin(run):
            run._pin = os.open(os.devnull, os.O_RDONLY)
            self.addCleanup(dispose, run._pin)
            held.append(run)

        def fail(run, args, *rest):
            self.assertEqual(args, ["x", b"y"])
            run.pidfd = os.open(os.devnull, os.O_RDONLY)
            self.addCleanup(dispose, run.pidfd)
            raise cg.LaunchError("spawn failed")

        with patch.object(cg.LeafRun, "_pin_leaf", pin), patch.object(cg.LeafRun, "_spawn", fail), \
                patch.object(cg.LeafRun, "_cleanup_after") as cleanup, self.assertRaisesRegex(cg.LaunchError, "spawn"):
            self.root.launch("run-one", iter(["x", b"y"]))
        cleanup.assert_called_once()
        self.assertEqual((held[0]._pin, held[0].pidfd), (None, None))
        self.assertTrue(self.leaf.exists())

    def test_interrupt_after_pin_on_launch_and_adopt(self):
        runs = []

        def interrupt(run):
            runs.append(run)
            run._pin = os.open(os.devnull, os.O_RDONLY)
            self.addCleanup(dispose, run._pin)
            raise KeyboardInterrupt

        with patch.object(cg.LeafRun, "_pin_leaf", interrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.root.launch("run-one", ["x"])
            self.assertFalse(self.leaf.exists())
            self.leaf.mkdir()
            with self.assertRaises(KeyboardInterrupt):
                self.root.adopt("run-one")
        self.assertEqual([run._pin for run in runs], [None, None])

    def test_sweep_never_kills_by_name_after_pin_refusal(self):
        self.leaf.mkdir()
        with patch.object(cg.LeafRun, "_pin_leaf", side_effect=PermissionError("changed")), \
                patch.object(self.fs, "kill") as kill, patch.object(self.fs, "populated", return_value=False):
            result = self.root.sweep((), 0)["run-one"]
        kill.assert_not_called()
        self.assertEqual(result.state, "unknown")
        self.assertTrue(self.leaf.is_dir())

    def test_replacement_at_removal_keeps_child_exit_and_errors(self):
        for error in (None, OSError("busy")):
            run = self.run_handle()
            run.proc = Mock(returncode=9)
            run._pin = os.open(os.devnull, os.O_RDONLY)
            self.addCleanup(dispose, run._pin)
            with patch.object(run, "_names_pinned_leaf", side_effect=[True, False]), \
                    patch.object(self.fs, "kill", side_effect=error), \
                    patch.object(self.fs, "populated", return_value=False), patch.object(self.fs, "remove") as drop:
                if error:
                    with self.assertRaises(cg.CleanupIncomplete), run:
                        pass
                else:
                    with run:
                        pass
            drop.assert_not_called()
            self.assertIsNone(run._pin)
            expected = () if error is None else (f"cgroup.kill: {error!r}",)
            self.assertEqual(run.outcome, cg.Outcome("leaf_empty", 9, False, True, expected))

    def test_parallel_unpin_detaches_under_lock(self):
        guard, violations = Guard(), []

        class Observed(cg.LeafRun):
            def __setattr__(self, key, value):
                if key == "_pin" and value is None and "_pin" in vars(self) and not guard.held():
                    violations.append("unlocked")
                super().__setattr__(key, value)

        run = Observed(self.fs, self.leaf, 0)
        run.lock = guard
        with ThreadPoolExecutor(8) as workers:
            for _ in range(12):
                run._pin = fd = os.open(os.devnull, os.O_RDONLY)
                list(workers.map(lambda _: run._unpin(), range(64)))
                with self.assertRaises(OSError):
                    os.fstat(fd)
        self.assertFalse(violations)


@unittest.skipUnless(LINUX, "requires Linux control file flags")
class LinuxLeafTests(unittest.TestCase):
    def test_directory_pin_has_only_one_owner(self):
        with tempfile.TemporaryDirectory() as work:
            run = cg.LeafRun(cg.Cgroup2(), Path(work), 0)
            run._pin_leaf()
            held = run._pin
            try:
                with self.assertRaises(cg.LaunchError):
                    run._pin_leaf()
                self.assertEqual(run._pin, held)
                self.assertTrue(stat.S_ISDIR(os.fstat(held).st_mode))
            finally:
                if run._pin != held:
                    run._unpin()
                    run._pin = held
                run._unpin()

    def test_real_symlinks_and_directory_descriptors(self):
        with tempfile.TemporaryDirectory() as work:
            mount = Path(os.path.realpath(work))
            root = mount / "delegated"
            root.mkdir()
            fs = cg.Cgroup2(mount)
            procs, kill = root / "cgroup.procs", root / "cgroup.kill"
            procs.touch()
            kill.symlink_to(procs)
            with self.assertRaises(PermissionError):
                cg.DelegatedRoot(root, fs)
            kill.unlink()
            kill.touch()
            leaf = cg.DelegatedRoot(root, fs).leaf("run-a")
            leaf.mkdir()
            events = leaf / "cgroup.events"
            procs.write_bytes(b"populated 0\n")
            events.symlink_to(procs)
            before = set(os.listdir("/proc/self/fd"))
            self.assertIsNone(fs.populated(leaf))
            events.unlink()
            events.write_bytes(b"populated 1\n")
            self.assertTrue(fs.populated(leaf))
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_real_status_pipe_has_a_total_limit(self):
        reader, writer = os.pipe2(os.O_CLOEXEC)
        with ThreadPoolExecutor(1) as pool, os.fdopen(reader, "rb") as stream:
            def report():
                with os.fdopen(writer, "wb") as out:
                    out.write(b"x" * 65537)

            job = pool.submit(report)
            with self.assertRaises(cg.LaunchError):
                cg.LeafRun._read_status(stream.fileno(), 5)
            job.result(timeout=5)


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.bridge = Mock()
        self.bridge.dispatch.return_value = {"ok": True}
        self.bridge.stop.return_value = {"sent": False}
        self.app = ws.Workspace(None, bridge=self.bridge)

    def env(self, raw=b'{"op":"run.list"}', **extra):
        return {"CONTENT_LENGTH": str(len(raw)), "CONTENT_TYPE": "application/json",
                "wsgi.input": io.BytesIO(raw), **extra}

    def request(self, env, path=DISPATCH, method="POST"):
        start = Mock()
        raw = b"".join(self.app.serve(env, method, path, start))
        status, headers = start.call_args.args
        self.assertEqual(dict(headers)["Content-Length"], str(len(raw)))
        self.assertEqual(dict(headers)["Content-Security-Policy"], ws.CSP_JSON)
        self.assertEqual(dict(headers)["Cache-Control"], "no-store")
        return int(status[:3]), json.loads(raw)

    def test_invalid_request_shapes_have_a_json_refusal(self):
        for env, path, method in ((None, DISPATCH, "POST"), ({}, [], "GET"), ({}, DISPATCH, b"POST")):
            self.assertEqual(self.request(env, path, method)[0], 400)
        self.assertFalse(self.bridge.mock_calls)

    def test_post_query_and_transfer_encoding_stop_before_read(self):
        for path in (DISPATCH, ws.STOP_PATH):
            for header in ({"HTTP_TRANSFER_ENCODING": "chunked"}, {"HTTP_TRANSFER_ENCODING": ""},
                           {"QUERY_STRING": "a=1"}):
                stream = Mock(read=Mock(side_effect=AssertionError("read body")))
                env = self.env(**header)
                env["wsgi.input"] = stream
                self.assertEqual(self.request(env, path)[0], 400)
                stream.read.assert_not_called()
        self.assertFalse(self.bridge.mock_calls)

    def test_charset_and_content_type(self):
        for bad in (7, b"application/json", "application/json;charset=latin1",
                    'application/json; charset="utf-16"', "application/json;charset=utf-8;charset=ascii"):
            self.assertEqual(self.request(self.env(CONTENT_TYPE=bad))[0], 415)
        self.assertFalse(self.bridge.mock_calls)
        env = self.env(CONTENT_TYPE='Application/JSON ; Charset = "UtF-8"')
        self.assertEqual(self.request(MappingProxyType(env)), (200, {"ok": True}))

    def test_body_handles_fragmented_reads_and_preserves_stop_contract(self):
        data = b'{"run_id":"bad id","confirm":"explicit"}'
        stream = Mock()
        stream.read.side_effect = [data[:2], data[2:8], data[8:]]
        env = self.env(data)
        env["wsgi.input"] = stream
        self.assertEqual(self.request(env, ws.STOP_PATH), (200, {"sent": False}))
        self.assertEqual(stream.read.call_args_list, [call(len(data) - offset) for offset in (0, 2, 8)])
        self.bridge.stop.assert_called_once_with("bad id")

    def test_invalid_streams_and_partial_input_are_never_parsed(self):
        for stream in (None, object(), SimpleNamespace(read=7), Mock(read=Mock(side_effect=OSError)),
                       Mock(read=Mock(return_value="text")), Mock(read=Mock(return_value=b"x" * 50)),
                       Mock(read=Mock(side_effect=[b'{"op":"x"}', b""]))):
            env = self.env()
            env["wsgi.input"] = stream
            with patch.object(ws.json, "loads", wraps=json.loads) as loads:
                self.assertEqual(self.request(env)[0], 400)
                self.assertEqual(loads.call_count, 1)  # the response only
        env.pop("wsgi.input")
        self.assertEqual(self.request(env)[0], 400)
        self.assertFalse(self.bridge.mock_calls)

    def test_depth_and_unicode_are_checked_before_dispatch(self):
        for params in ({"\ud800": 0}, {"key": ["\udfff"]}, {"key": {"\ud800": []}}):
            data = json.dumps({"op": "x", "params": params}).encode()
            self.assertEqual(self.request(self.env(data))[0], 400)
        for n in (63, 1600):
            raw = b'{"op":"x","params":{"x":' + b"[" * n + b"0" + b"]" * n + b"}}"
            self.assertEqual(self.request(self.env(raw))[0], 400)
        self.assertEqual(self.request(self.env(b'{"op":"x","params":{"n":1e999}}'))[0], 400)
        self.assertFalse(self.bridge.mock_calls)
        text = '["\\' * 80 + "\U0001f300"
        valid = json.dumps({"op": "x", "params": {"text": text}}).encode()
        self.assertEqual(self.request(self.env(valid))[0], 200)
        self.bridge.dispatch.assert_called_once_with("x", {"text": text})

    def test_operation_and_params_validated_before_custom_bridge(self):
        for key, bad in (("op", ""), ("op", "\t "), ("op", "x\0y"), ("params", []), ("params", None)):
            raw = json.dumps({"op": "x", key: bad}).encode()
            self.assertEqual(self.request(self.env(raw)),
                             (400, {"code": "request_invalid", "detail": key}))
        self.assertFalse(self.bridge.mock_calls)

    def test_response_cycles_are_cut_only_on_the_current_path(self):
        shared = {"val": math.inf}
        loop = [shared, shared]
        loop.append(loop)
        self.assertEqual(ws._json_bytes(loop), b'[{"val":null},{"val":null},null]')

    def test_shared_trees_are_bounded_even_when_finite(self):
        tree = ["a"]
        for _ in range(12):
            tree = [tree, tree]
        self.bridge.dispatch.return_value = tree
        with patch.object(ws, "_MAX_NODES", 256, create=True):
            status, answer = self.request(self.env())
            self.assertEqual(status, 500)
            self.assertEqual(answer["code"], "workspace_error")
        with patch.object(ws, "_MAX_TEXT", 512, create=True):
            self.assertEqual(self.request(self.env())[0], 500)

    def test_mixed_keys_have_ordered_ascii_output_and_collisions_are_refused(self):
        self.assertEqual(ws._json_bytes({1: "a", "b": "<&>"}), br'{"1":"a","b":"\u003c\u0026\u003e"}')
        with self.assertRaises(ValueError):
            ws._json_bytes({1: "a", "1": "b"})

    def test_snapshot_must_be_a_dict_and_the_view_is_owned_by_the_workspace(self):
        for bad in (None, [("key", "value")], "snapshot"):
            self.bridge.dispatch.return_value = bad
            with self.assertRaisesRegex(ValueError, "supervisory"):
                self.app.supervisory_view_model()
        snapshot = {"view": "other", "key": "value"}
        self.bridge.dispatch.return_value = snapshot
        self.assertEqual(self.app.supervisory_view_model(), {"view": "supervisory", "key": "value"})
        self.assertEqual(snapshot["view"], "other")


if __name__ == "__main__":
    unittest.main()
