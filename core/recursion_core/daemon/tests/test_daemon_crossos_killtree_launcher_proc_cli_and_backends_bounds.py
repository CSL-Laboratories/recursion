"""Bounds of the cross-OS kill tree, launcher, process primitives, daemon facade, CLI, and OS backends.

Every OS call that would need one platform is replaced by a fake, so each case runs on Windows, Linux, and
macOS with nothing skipped. No test signals, opens, or ends a real process.
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest import mock

import recursion_core.win32 as win32_pkg
from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
from recursion_core.daemon import _crossos_cli as cli
from recursion_core.daemon import _crossos_daemon as dm
from recursion_core.daemon import _crossos_darwin as mac
from recursion_core.daemon import _crossos_killtree as kt
from recursion_core.daemon import _crossos_launcher as la
from recursion_core.daemon import _crossos_linux as lin
from recursion_core.daemon import _crossos_proc as pr
from recursion_core.daemon import crossos_runtime as rt
from recursion_core.daemon._run_context import RunContext, bound_run
from recursion_core.routes.contract import RouteError
from recursion_core.routes.launch import OutputLimit

WIDE = 1 << 32  # ctypes cuts a DWORD argument here, so WIDE + pid names pid.


class _OS:
    """The real ``os`` with some names replaced."""

    def __init__(self, **names) -> None:
        self.__dict__.update(names)

    def __getattr__(self, name):
        return getattr(os, name)


class _Box:
    def __init__(self, value=0) -> None:
        self.value = value
        self.dwHighDateTime = self.dwLowDateTime = self.dwSize = 0
        self.th32ProcessID = self.th32ParentProcessID = 0


class _FakeWin:
    """A kernel32 process table: ``{pid: (creation_ticks, parent_pid)}``. PIDs are cut to 32 bits as ctypes does."""

    def __init__(self, procs) -> None:
        self.procs, self.open, self.err = dict(procs), {}, 0
        self.attempted, self.refused, self.dead, self._next = [], set(), set(), 100

    def OpenProcess(self, _access, _inherit, pid):
        pid &= 0xFFFFFFFF
        if pid not in self.procs:
            self.err = 87
            return 0
        self._next += 1
        self.open[self._next] = pid
        return self._next

    def CloseHandle(self, handle):
        self.open.pop(handle)
        return 1

    def WaitForSingleObject(self, handle, _ms):
        return 0 if handle in self.dead else 0x102

    def GetExitCodeProcess(self, _handle, code):
        code.value = 1
        return 1

    def GetProcessTimes(self, handle, created, *_rest):
        created.dwLowDateTime = self.procs[self.open[handle]][0]
        return 1

    def TerminateProcess(self, handle, _code):
        self.attempted.append(handle)
        if handle in self.refused:
            self.err = 5
            return 0
        self.dead.add(handle)
        return 1

    def IsProcessInJob(self, _handle, _job, answer):
        answer.value = 1
        return 1

    def CreateToolhelp32Snapshot(self, _flags, _pid):
        self._rows = iter(sorted(self.procs.items()))
        self.open[9] = None
        return 9

    def Process32NextW(self, _snap, entry):
        pid, (_ticks, parent) = next(self._rows, (0, (0, 0)))
        entry.th32ProcessID, entry.th32ParentProcessID = pid, parent
        return 1 if pid else 0

    Process32FirstW = Process32NextW

    @contextlib.contextmanager
    def installed(self, **os_names):
        fake_ctypes = NS(get_last_error=lambda: self.err, byref=lambda ref: ref, sizeof=lambda _cls: 1)
        apis = (self, NS(), fake_ctypes, NS(DWORD=_Box, BOOL=_Box, HANDLE=_Box), _Box, _Box, _Box, _Box, _Box)
        with (
            mock.patch.object(pr, "_win32_apis", return_value=apis),
            mock.patch.object(kt, "_win32_apis", return_value=apis),
            mock.patch.object(pr, "is_native_win32", return_value=True),
            mock.patch.object(pr, "os", _OS(**{"getpid": lambda: 7, **os_names})),
        ):
            yield self


class _Leader:
    """A Popen stand-in."""

    def __init__(self, pid=4321, returncode=None, **pipes) -> None:
        self.pid, self.returncode, self.killed = pid, returncode, 0
        self.stdin = self.stdout = self.stderr = None
        self.__dict__.update(pipes)

    def poll(self):
        return self.returncode

    def kill(self):
        self.killed += 1

    def wait(self, timeout=None):
        return self.returncode


class _Pipe:
    def __init__(self, error=None) -> None:
        self.closed, self.error = False, error

    def readable(self):
        raise ValueError("I/O operation on closed file")

    def fileno(self):
        return 0

    def close(self):
        self.closed = True
        if self.error is not None:
            raise self.error


def _tracked(tree, run_id="r", cgroup="cg", **fields):
    entry = kt.TrackedRun(run_id=run_id, cgroup=cgroup, **fields)
    tree.register(entry)
    return entry


class KillTreeBoundsTests(unittest.TestCase):
    def test_broadcast_own_and_impossible_groups_are_never_signalled(self) -> None:
        sent: list[tuple[object, int]] = []
        fake = _OS(killpg=lambda pgid, sig: sent.append((pgid, int(sig))), getpgrp=lambda: 77, name="posix")
        with mock.patch.object(kt, "os", fake), mock.patch.object(pr, "os", fake):
            for pgid in (0, 1, True, -1, 77, 1 << 40):
                with self.subTest(pgid=pgid):
                    tree = kt.CrossOSKillTree()
                    _tracked(tree, process=_Leader(), pgid=pgid)
                    with self.assertRaises(PermissionError):
                        tree.request_stop("cg")
                    self.assertIsNone(kt._posix_pgroup_alive(pgid))
                    self.assertEqual(sent, [])
            tree = kt.CrossOSKillTree()
            _tracked(tree, process=_Leader(), pgid=4321)
            tree.request_stop("cg")
        self.assertEqual(sent, [(4321, 15)])

    def test_one_refused_handle_does_not_spare_the_rest_of_the_tree(self) -> None:
        win = _FakeWin({500: (5, 1), 501: (6, 500), 502: (7, 500)})
        with win.installed():
            handles = [win.OpenProcess(0, False, pid) for pid in (500, 501, 502)]
            win.refused = {handles[0]}
            tree = kt.CrossOSKillTree()
            _tracked(tree, adopted_win32_handles=handles, crash_unverified_tree=True)
            with self.assertRaises(OSError) as ctx:
                tree.request_stop("cg")
        self.assertEqual(ctx.exception.errno, 5)
        self.assertEqual(win.attempted, handles)
        self.assertEqual(win.dead, set(handles[1:]))

    def test_an_unknown_liveness_answer_never_attests_an_empty_tree(self) -> None:
        tree = kt.CrossOSKillTree()
        entry = _tracked(tree, terminate_fn=lambda: None, is_alive_fn=lambda: None)
        tree.request_stop("cg")
        self.assertEqual(tree.poll_pending_stop("cg"), (False, None))
        self.assertEqual(tree.confirm("cg", 0.0), UNKNOWN)
        self.assertFalse(entry.confirmed_empty)
        entry.is_alive_fn = lambda: False
        self.assertEqual(tree.confirm("cg", 0.0), EMPTY)

    def test_an_interrupted_evidence_read_still_closes_every_handle(self) -> None:
        closed: list[int] = []
        tree = kt.CrossOSKillTree()
        entry = _tracked(tree, process=_Leader(), job_handle=11, adopted_win32_handles=[12, 13], capture_stdout=True)
        with (
            mock.patch.object(kt, "close_win32_job", lambda h: closed.append(h)),
            mock.patch.object(dm, "capture_unread_stdout", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            tree._finalize_empty(entry)
        self.assertEqual(closed, [11, 12, 13])
        self.assertIsNone(entry.process)

    def test_one_broken_run_does_not_hide_the_exits_after_it(self) -> None:
        tree = kt.CrossOSKillTree()
        _tracked(tree, "bad", "cg-bad", process=_Leader(501, returncode="junk"), pgid=501)
        _tracked(tree, "good", "cg-good", process=_Leader(502, returncode=3), pgid=502)
        with mock.patch.object(kt, "_posix_pgroup_alive", return_value=False):
            self.assertEqual(tree.poll_all_natural_exits(), [("good", "cg-good", 3)])

    def test_a_pending_stop_settles_after_the_leader_was_reaped_elsewhere(self) -> None:
        sent: list[int] = []
        for returncode, probe in ((None, pr._WAITID_ECHILD), (9, True)):
            for alive, settled in ((True, False), (None, False), (False, True)):
                with self.subTest(returncode=returncode, alive=alive):
                    tree = kt.CrossOSKillTree()
                    entry = _tracked(tree, process=_Leader(returncode=returncode), pgid=4321, stop_requested=True,
                                     stop_escalate_at=0.0)
                    with (
                        mock.patch.object(kt, "_posix_pgroup_alive", return_value=alive),
                        mock.patch.object(kt, "_posix_leader_exited_nowait", return_value=probe),
                        mock.patch.object(kt, "_posix_killpg", side_effect=lambda pgid, _sig: sent.append(pgid)),
                    ):
                        self.assertEqual(tree.poll_pending_stop("cg"), (settled, returncode if settled else None))
                    self.assertIs(entry.confirmed_empty, settled)
        self.assertEqual(sent, [])  # The ID may name another group by now.

    def test_confirm_returns_for_infinite_and_nan_windows(self) -> None:
        clock = [0.0]
        naps: list[float] = []

        def sleep(step: float) -> None:
            naps.append(step)
            if len(naps) > 50:
                raise AssertionError("confirm never reached a deadline")
            clock[0] += 600.0

        tree = kt.CrossOSKillTree()
        _tracked(tree, terminate_fn=lambda: None, is_alive_fn=lambda: True)
        with mock.patch.object(kt, "time", NS(monotonic=lambda: clock[0], sleep=sleep)):
            self.assertEqual(tree.confirm("cg", float("nan")), POPULATED)
            self.assertEqual(naps, [])
            self.assertEqual(tree.confirm("cg", float("inf")), POPULATED)

    def test_concurrent_finalizers_release_a_run_once(self) -> None:
        closed: list[int] = []
        exits: list[int] = []
        tree = kt.CrossOSKillTree()
        entry = _tracked(tree, job_handle=11, on_exit=lambda: exits.append(1))
        gate = threading.Barrier(8)

        def finalize() -> None:
            gate.wait(5)
            tree._finalize_empty(entry)

        with mock.patch.object(kt, "close_win32_job", closed.append):
            threads = [threading.Thread(target=finalize) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
        self.assertEqual((closed, exits), ([11], [1]))


class ProcessPrimitiveBoundsTests(unittest.TestCase):
    def test_a_pid_wider_than_the_os_type_names_no_process(self) -> None:
        manager = dm.CrossOSProcessManager(None, None, None, None)
        with _FakeWin({500: (5, 1)}).installed() as win, mock.patch.object(dm, "os", _OS(name="nt")):
            self.assertEqual(pr.read_process_create_time(500), "win32:5")
            self.assertIs(manager.pid_alive(500), True)
            self.assertIsNone(pr.read_process_create_time(WIDE + 500))
            self.assertIsNone(pr.win32_open_verified_job_leader(WIDE + 500, "win32:5", 1))
            self.assertEqual(pr.win32_open_verified_tree_handles([(WIDE + 500, "win32:5")]), ([], False))
            self.assertIs(manager.pid_alive(WIDE + 500), False)
            self.assertEqual(win.open, {})
        overflow = mock.Mock(side_effect=OverflowError("signed integer is greater than maximum"))
        waitid = dict(waitid=overflow, P_PID=1, WEXITED=4, WNOHANG=1, WNOWAIT=32)
        with mock.patch.object(dm, "os", _OS(name="posix", kill=overflow)), mock.patch.object(pr, "os", _OS(**waitid)):
            self.assertIs(manager.pid_alive(WIDE + 500), False)
            self.assertEqual(pr.posix_leader_exited_nowait(NS(pid=WIDE + 500)), pr._WAITID_UNAVAILABLE)

    def test_a_malformed_seed_never_proves_a_tree_gone(self) -> None:
        with _FakeWin({}).installed():
            self.assertEqual(pr.win32_open_verified_tree_handles([(500, "win32:5")]), ([], True))
            for pid in (True, 0, -4, "500", [500]):
                with self.subTest(pid=pid):
                    self.assertEqual(pr.win32_open_verified_tree_handles([(pid, "win32:5")]), ([], False))

    def test_adoption_never_opens_this_daemon_for_termination(self) -> None:
        # Process 7 is this daemon, started by a member of the tree it now adopts.
        with _FakeWin({500: (5, 1), 501: (6, 500), 7: (8, 500), 9: (9, 7)}).installed() as win:
            members, gone = pr.win32_open_verified_tree_handles([(500, "win32:5")])
            self.assertEqual(([pid for pid, _h, _ct in members], gone), ([500, 501], False))
            self.assertEqual(pr.win32_open_verified_tree_handles([(7, "win32:8")]), ([], False))
            self.assertEqual(sorted(win.open.values()), [500, 501])

    def test_an_interrupted_identity_query_closes_its_handle(self) -> None:
        with _FakeWin({500: (5, 1)}).installed() as win:
            with (
                mock.patch.object(pr, "win32_handle_creation_ticks", side_effect=KeyboardInterrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                pr.win32_open_verified_tree_handles([(500, "win32:5")])
            self.assertEqual(win.open, {})

    def test_an_interrupted_job_owner_check_closes_the_job(self) -> None:
        fake_api = NS(Api=mock.Mock(side_effect=KeyboardInterrupt))
        with (
            _FakeWin({}).installed() as win,
            mock.patch.dict(sys.modules, {"recursion_core.win32._api": fake_api}),
            mock.patch.object(win32_pkg, "_api", fake_api, create=True),
        ):
            win.open[55] = None
            win.OpenJobObjectW = lambda *_args: 55
            with self.assertRaises(KeyboardInterrupt):
                pr.open_win32_job("Local\\recursion-job-" + "0" * 32)
            self.assertEqual(win.open, {})

    def test_an_unclaimed_process_is_released_whatever_fails(self) -> None:
        closed: list[object] = []
        pipes = {"stdin": _Pipe(ValueError("closed")), "stdout": _Pipe(OSError("bad")), "stderr": _Pipe()}
        leader = _Leader(**pipes)
        iso = pr.IsolatedProcess(process=leader, job_handle=9, pgid=None, _sentinel=pr._ISOLATED_SENTINEL)
        with (
            mock.patch.object(pr, "terminate_win32_job", side_effect=KeyboardInterrupt),
            mock.patch.object(pr, "close_win32_job", closed.append),
            self.assertRaises(KeyboardInterrupt),
        ):
            iso.terminate_and_close()
        self.assertEqual((closed, leader.killed), ([9], 1))
        self.assertTrue(all(pipe.closed for pipe in pipes.values()))

    def test_an_unclaimed_process_never_signals_a_broadcast_group(self) -> None:
        sent: list[object] = []
        fake = _OS(killpg=lambda pgid, _sig: sent.append(pgid), getpgrp=lambda: 77)
        with mock.patch.object(pr, "os", fake), mock.patch.object(pr, "close_win32_job"):
            for pgid in (0, 1, True, 77, 4321):
                pr.IsolatedProcess(process=_Leader(), job_handle=None, pgid=pgid,
                                   _sentinel=pr._ISOLATED_SENTINEL).terminate_and_close()
        self.assertEqual(sent, [4321])

    def test_an_interrupted_posix_spawn_ends_the_whole_new_session(self) -> None:
        events: list[object] = []
        leader = _Leader()
        leader.kill = lambda: events.append("kill")
        fake = _OS(name="posix", getpgid=lambda pid: pid, getpgrp=lambda: 77,
                   killpg=lambda pgid, sig: events.append((pgid, int(sig))))
        with (
            mock.patch.object(pr, "is_native_win32", return_value=False),
            mock.patch.object(pr, "os", fake),
            mock.patch.object(pr, "subprocess", NS(Popen=lambda _cmd, **_kw: leader)),
            mock.patch.object(pr, "read_process_create_time", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            pr.spawn_isolated_process(["engine"])
        self.assertEqual(events, [(4321, 9), "kill"])

    def test_refused_spawn_options_leave_no_job_behind(self) -> None:
        with (
            _FakeWin({}).installed(),
            mock.patch.object(pr, "subprocess", NS(Popen=mock.Mock())),
            mock.patch.object(pr, "_win32_create_named_job", return_value=(55, "job")) as create,
            self.assertRaises(ValueError),
        ):
            pr.spawn_isolated_process(["engine"], creationflags="junk")
        create.assert_not_called()

    def test_identity_text_has_one_spelling(self) -> None:
        parsers = (
            (pr.win32_parse_creation_ticks, "win32:{}", "12", 12),
            (lin.parse_linux_create_time, "linux:boot:{}", "12", ("boot", 12)),
            (mac.parse_darwin_create_time, "darwin:{}.000005", "12", (12, 5)),
        )
        for parse, shape, good, want in parsers:
            self.assertEqual(parse(shape.format(good)), want)
            for bad in ("-12", "+12", " 12", "1_2", "\u0661\u0662", "", "9" * 21):
                with self.subTest(parser=parse.__name__, text=bad):
                    self.assertIsNone(parse(shape.format(bad)))
        self.assertIsNone(mac.parse_darwin_create_time("darwin:12.5"))  # Not 12.000005.


class PosixBackendBoundsTests(unittest.TestCase):
    def _linux(self, rows):
        stack = contextlib.ExitStack()
        for target, name, value in (
            (sys, "platform", "linux"), (lin, "_LINUX_BOOT_ID", "boot"), (lin, "_linux_proc_stat", rows.get),
            (pr, "_linux_proc_stat", rows.get), (lin, "os", NS(listdir=lambda _path: [str(pid) for pid in rows])),
        ):
            stack.enter_context(mock.patch.object(target, name, value))
        stack.enter_context(mock.patch.object(pr, "is_native_win32", return_value=False))
        return stack

    def test_kernel_threads_and_booleans_are_not_a_verified_group(self) -> None:
        with self._linux({2: ("S", 0, 1, 0), 9: ("S", 1, 5, 1), 43: ("S", 42, 105, 42)}):
            self.assertTrue(lin.linux_pgroup_has_verified_descendant(42, "linux:boot:100"))
            for pgid in (0, True, WIDE + 42):
                with self.subTest(pgid=pgid):
                    self.assertFalse(lin.linux_pgroup_has_verified_descendant(pgid, "linux:boot:0"))

    def test_every_dead_state_is_dead(self) -> None:
        for state, live in (("S", True), ("Z", False), ("X", False), ("x", False)):
            with self.subTest(state=state), self._linux({42: (state, 42, 100, 42)}):
                self.assertEqual(pr.read_process_create_time(42), "linux:boot:100" if live else None)

    def test_proc_stat_reads_only_process_ids(self) -> None:
        for pid in ("self", "../proc/1", True, 0, WIDE):
            with self.subTest(pid=pid), mock.patch("builtins.open", side_effect=AssertionError("opened")):
                self.assertIsNone(lin._linux_proc_stat(pid))

    def test_an_undecodable_boot_id_is_no_identity(self) -> None:
        stream = io.TextIOWrapper(io.BytesIO(b"\xff\xfe\n"), encoding="ascii")
        with (
            mock.patch.object(sys, "platform", "linux"),
            mock.patch.object(lin, "_LINUX_BOOT_ID", None),
            mock.patch("builtins.open", return_value=stream),
        ):
            self.assertIsNone(lin.linux_boot_id())

    def test_undecodable_ps_output_is_no_identity(self) -> None:
        def run(_argv, *, errors="strict", **_kwargs):
            return NS(returncode=0, stdout=raw.decode("utf-8", errors))

        with (
            mock.patch.object(mac, "_darwin_lib", return_value=None),
            mock.patch.object(mac, "subprocess", NS(run=run, SubprocessError=subprocess.SubprocessError)),
        ):
            raw = b"S+  Sat Dec 19 10:00:00 2026\n"
            self.assertEqual(mac.darwin_read_create_time(42), "darwin:Sat Dec 19 10:00:00 2026")
            raw = b"S+  Sat Dec 19 10:00:0\xff 2026\n"
            self.assertIsNone(mac.darwin_read_create_time(42))

    def test_a_wide_darwin_pid_is_not_reported_as_running(self) -> None:
        lib = NS(waitid=lambda _kind, _pid, _info, _flags: 0)
        with mock.patch.object(mac, "_darwin_lib", return_value=lib):
            self.assertIs(mac.darwin_waitid_exited_nowait(42), False)
            self.assertEqual(mac.darwin_waitid_exited_nowait(WIDE + 42), mac._WAITID_UNAVAILABLE)


class _Rows:
    """A minimal durable run registry."""

    def __init__(self, **cgroups) -> None:
        self.meta = {run_id: {"cgroup": group, "observed": {"state": "running", "unit": group}}
                     for run_id, group in cgroups.items()}

    def meta_run_ids(self):
        return list(self.meta)

    def get_meta(self, run_id):
        return self.meta.get(run_id)

    def save_observation(self, run_id, *, observed, exit_code=None, **_rest):
        self.meta[run_id]["observed"] = dict(observed)


class DaemonBoundsTests(unittest.TestCase):
    def _daemon(self, **cgroups):
        rows, tree, daemon = _Rows(**cgroups), kt.CrossOSKillTree(), dm.CrossOSDaemon()
        daemon.bind(rows, tree, None)
        return daemon, tree, rows

    def test_stdout_evidence_is_read_from_a_descriptor_select_refuses(self) -> None:
        class _Poll:
            def register(self, fd, _mask):
                self.fd = fd

            def poll(self, _timeout):
                return [(self.fd, 1)]

        fake_select = NS(select=mock.Mock(side_effect=ValueError("filedescriptor out of range")), poll=_Poll, POLLIN=1)
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"evidence")
        os.close(write_fd)
        leader = _Leader(stdout=os.fdopen(read_fd, "rb", buffering=0))
        with mock.patch.object(dm, "is_native_win32", return_value=False), \
                mock.patch.dict(sys.modules, {"select": fake_select}):
            self.assertEqual(dm.capture_unread_stdout(leader), b"evidence")
        self.assertTrue(leader.stdout.closed)

    def test_a_pipe_closed_by_its_reader_does_not_leak_the_others(self) -> None:
        leader = _Leader(stdout=_Pipe(), stderr=_Pipe())
        self.assertIsNone(dm.capture_unread_stdout(leader))
        self.assertTrue(leader.stdout.closed and leader.stderr.closed)

    def test_a_result_file_is_opened_without_blocking(self) -> None:
        flag, seen = 1 << 29, []

        def opened(path, flags, *rest):
            seen.append(flags)
            return os.open(path, flags & ~flag, *rest)

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "result.json"
            path.write_bytes(b'{"text": "ok"}')
            with mock.patch.object(dm, "os", _OS(O_NONBLOCK=flag, open=opened)):
                self.assertEqual(dm._safe_tail(path, tail=False), b'{"text": "ok"}')
        self.assertEqual([bool(flags & flag) for flags in seen], [True])

    def test_a_deeply_nested_line_does_not_hide_the_evidence_before_it(self) -> None:
        def loads(chunk):
            if chunk.startswith(b"[["):
                raise RecursionError("maximum recursion depth exceeded")
            return {"text": "kept"}

        with mock.patch.object(dm, "json", NS(loads=loads)):
            result = dm.enrich_natural_exit_result(None, "r", {"status": "ok"}, stdout_bytes=b'{"text":"kept"}\n[[[[\n')
        self.assertEqual(result, {"status": "ok", "text": "kept"})

    def test_a_stop_callback_may_use_the_daemon_from_another_thread(self) -> None:
        daemon, tree, _rows = self._daemon(a="cg-a")
        got: list[bool] = []

        def terminate() -> None:
            def use_daemon() -> None:
                got.append(daemon.lock.acquire(timeout=1.0))
                if got[-1]:
                    daemon.lock.release()

            worker = threading.Thread(target=use_daemon)
            worker.start()
            worker.join(10)

        _tracked(tree, "a", "cg-a", terminate_fn=terminate, is_alive_fn=lambda: False)
        self.assertEqual(daemon.stop("a").state, "terminated")
        self.assertEqual(got, [True])

    def test_a_stop_cannot_name_another_runs_tree(self) -> None:
        daemon, tree, rows = self._daemon(a="cg-a", b="cg-b")
        ended: list[str] = []
        for run_id in ("a", "b"):
            _tracked(tree, run_id, f"cg-{run_id}", terminate_fn=lambda r=run_id: ended.append(r),
                     is_alive_fn=lambda: False)
        for group in ("cg-b", "/in-process/recursion-run-b.service"):
            with self.subTest(group=group), self.assertRaises(LookupError):
                daemon.stop("a", cgroup=group)
        self.assertEqual(ended, [])
        self.assertNotIn("stop_requested", rows.meta["a"]["observed"])
        self.assertEqual(daemon.stop("a", cgroup="cg-a").state, "terminated")
        self.assertEqual(ended, ["a"])

    def test_a_tree_that_outlives_the_confirm_window_is_still_recorded_as_stopped(self) -> None:
        daemon, tree, _rows = self._daemon(a="cg-a")
        alive = [True]
        entry = _tracked(tree, "a", "cg-a", terminate_fn=lambda: None, is_alive_fn=lambda: alive[0])
        with mock.patch.object(tree, "confirm", return_value=POPULATED):
            row = daemon.stop("a")
        self.assertEqual((row.state, row.stop_requested), ("running", True))
        self.assertIs(daemon.manager.processes_gone("a"), False)
        alive[0] = False
        row = daemon.registry.get("a")
        self.assertEqual((row.state, row.detail, row.stop_requested), ("terminated", "stopped", True))
        self.assertTrue(entry.confirmed_empty)

    def test_processes_gone_polls_a_run_told_to_stop(self) -> None:
        daemon, tree, _rows = self._daemon(a="cg-a")
        _tracked(tree, "a", "cg-a", terminate_fn=lambda: None, is_alive_fn=lambda: False)
        tree.request_stop("cg-a")
        self.assertIs(daemon.manager.processes_gone("a"), True)

    def test_an_exact_run_id_wins_over_a_cgroup_with_the_same_text(self) -> None:
        daemon, _tree, _rows = self._daemon(a="b", b="cg-b")
        self.assertEqual(daemon.manager._run_id("b"), "b")
        self.assertEqual(daemon.manager._run_id("cg-b"), "b")


class LauncherBoundsTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _engine(self, leader, **options):
        stop = mock.Mock(side_effect=LookupError("leader_reaped:cg"))
        stderr_file = options.pop("stderr_file", io.BytesIO())
        return la.CrossOSEngineProcess(leader, daemon=NS(stop=stop), run_id="r", cgroup="cg",
                                       stdout_file=io.BytesIO(), stderr_file=stderr_file, **options)

    @contextlib.contextmanager
    def _launching(self, exe="engine", **names):
        """A launcher whose OS edges are fakes; yields the names a test asserts on."""
        leader = _Leader(stdout=_Pipe(), stdin=_Pipe())
        seen = NS(leader=leader, entries=[], closed=[], files=[],
                  iso=pr.IsolatedProcess(process=leader, job_handle=77, pgid=None, _sentinel=pr._ISOLATED_SENTINEL))
        seen.spawn = mock.Mock(return_value=seen.iso)
        tree = NS(register=seen.entries.append, confirm=lambda *_a: UNKNOWN, unregister=lambda *_a, **_k: None)
        reconciler = NS(record_launch=names.pop("record_launch", lambda *_a, **_k: None),
                        _registry=NS(save_observation=lambda *_a, **_k: None))
        launcher = la.CrossOSProcessLauncher(
            "codex", NS(closed=False, registry=NS(state=lambda *_a: None)), self.root, kill_tree=tree,
            reconciler=reconciler, starter=NS(release_pid=lambda _pid: None, track_active_pid=lambda _pid: None))
        launcher._environment, launcher._executable = (lambda _env: {}), (lambda _name, _env: exe)

        def output_file(_path):
            seen.files.append(io.BytesIO())
            return seen.files[-1]

        fakes = {
            "_prepare_in_process_context": lambda *_a: None, "private_directory": lambda path: path,
            "_output_file": output_file, "spawn_isolated_process": seen.spawn, "_terminate_tree": lambda *_a, **_k: None,
            "close_win32_job": seen.closed.append, "CrossOSEngineProcess": lambda *_a, **_k: NS(close=lambda: None),
            "os": _OS(name="nt"), **names,
        }
        with contextlib.ExitStack() as stack:
            for name, value in fakes.items():
                stack.enter_context(mock.patch.object(la, name, value))
            stack.enter_context(mock.patch.object(pr, "terminate_win32_job"))
            stack.enter_context(mock.patch.object(pr, "close_win32_job"))
            stack.enter_context(bound_run(RunContext("run-1")))
            seen.launch = lambda *args: launcher([exe, *args], env={})
            yield seen

    def test_an_engine_name_is_never_found_in_the_current_folder(self) -> None:
        engine = self.root / "engine"
        engine.write_bytes(b"x")

        def which(cmd, path=None):  # Windows: a bare name is looked up in the current folder first.
            if os.path.dirname(cmd):
                return cmd if os.path.isfile(cmd) else None
            return os.path.join(".", cmd)

        def find(*folders):
            return la.CrossOSProcessLauncher._executable("engine", {"PATH": os.pathsep.join(folders)})

        fake = _OS(name="nt", lstat=lambda _path: os.lstat(engine))
        with mock.patch.object(la, "os", fake), mock.patch.object(la, "shutil", NS(which=which)):
            self.assertEqual(find(".", str(self.root)), str(engine))
            for folders in ((".",), ("",), (str(self.root / "none"),)):
                with self.subTest(folders=folders), self.assertRaises(RouteError) as ctx:
                    find(*folders)
                self.assertEqual(ctx.exception.detail, "argv0_not_found")

    def test_arguments_cmd_exe_would_run_are_refused_for_a_batch_engine(self) -> None:
        for exe in ("C:\\npm\\codex.cmd", "C:\\npm\\CODEX.BAT", "C:\\npm\\codex.cmd. "):
            for arg in ("a&calc", 'x" & calc & rem "', "%CMDCMDLINE:~-1%&calc", "a|b", "a\nb", "a>b", "a^b"):
                with self.subTest(exe=exe, arg=arg), self._launching(exe) as seen:
                    with self.assertRaises(RouteError) as ctx:
                        seen.launch("--model", arg)
                    self.assertEqual(ctx.exception.detail, "argv_malformed")
                    seen.spawn.assert_not_called()
        for exe, args in (
            ("C:\\npm\\codex.cmd", ("-c", 'mcp_servers.r.args=["-X", "utf8"]', "app & server", "gpt-5")),
            ("C:\\npm\\codex.exe", ("a&b", "100%", 'x" & y')),
        ):
            with self.subTest(exe=exe), self._launching(exe) as seen:
                seen.launch(*args)
                self.assertEqual(seen.spawn.call_args.args[0], [exe, *args])

    def test_a_second_output_file_that_fails_closes_the_first(self) -> None:
        first = io.BytesIO()
        opened = mock.Mock(side_effect=[first, FileExistsError("stderr.log")])
        with self._launching(_output_file=opened) as seen, self.assertRaises(RouteError):
            seen.launch()
        self.assertTrue(first.closed)

    def test_a_tree_that_cannot_be_tracked_is_ended(self) -> None:
        with self._launching(TrackedRun=mock.Mock(side_effect=MemoryError)) as seen, self.assertRaises(MemoryError):
            seen.launch()
        self.assertEqual(seen.leader.killed, 1)
        self.assertTrue(seen.leader.stdout.closed)

    def test_a_failed_launch_leaves_no_closed_handle_on_its_entry(self) -> None:
        record = mock.Mock(side_effect=OSError("disk full"))
        with self._launching(record_launch=record) as seen, self.assertRaises(RouteError):
            seen.launch()
        self.assertEqual(seen.closed, [77])
        self.assertIsNone(seen.entries[0].job_handle)

    def test_a_failed_fence_does_not_replace_the_reason_for_it(self) -> None:
        engine = self._engine(_Leader(stdout=io.BytesIO()))
        with self.assertLogs("recursion_core.daemon._crossos_launcher", "ERROR"):
            engine.fence("deadline")
        self.assertEqual(engine.fenced, ["deadline"])
        engine.close()
        with open(self.root / "stderr.log", "w+b") as stderr_file:
            stderr_file.write(b"x" * 64)
            stderr_file.flush()
            engine = self._engine(_Leader(stdout=io.BytesIO()), stderr_file=stderr_file, max_output_bytes=8)
            with self.assertLogs("recursion_core.daemon._crossos_launcher", "ERROR"), self.assertRaises(OutputLimit):
                engine.read_line(5.0)
            engine.close()

    def test_a_reader_that_cannot_start_does_not_leak_stdin(self) -> None:
        copies: list[int] = []

        def dup(fd):
            copies.append(os.dup(fd))
            return copies[-1]

        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        broken = NS(start=mock.Mock(side_effect=RuntimeError("can't start new thread")))
        threads = NS(Event=threading.Event, Lock=threading.Lock, Thread=lambda **_kwargs: broken)
        with (
            mock.patch.object(la, "os", _OS(dup=dup)),
            mock.patch.object(la, "threading", threads),
            self.assertRaises(RuntimeError),
        ):
            self._engine(_Leader(stdin=os.fdopen(write_fd, "wb", buffering=0), stdout=io.BytesIO()))
        self.assertEqual(len(copies), 1)
        with self.assertRaises(OSError):  # An open copy would hold the engine's stdin open for good.
            os.close(copies[0])


class CliBoundsTests(unittest.TestCase):
    def _serve(self, *argv, compose, **streams):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(rt, "compose_local_runtime", compose), \
                mock.patch.object(cli, "opt_out_win32_ecoqos"):
            dirs = ("--state-dir", os.path.join(folder, "s"), "--runtime-dir", os.path.join(folder, "r"))
            return cli.run_local_serve_cli([*dirs, *argv], **{"stdout": io.StringIO(), "stderr": io.StringIO(), **streams})

    def test_an_explicit_empty_path_is_refused_not_defaulted(self) -> None:
        untouched = mock.Mock(side_effect=AssertionError("started"))
        doctor = mock.patch.object(rt, "run_crossos_doctor", untouched)
        for flag in ("--state-dir", "--runtime-dir", "--routes", "--config-dir"):
            for argv in ([flag, ""], [flag + "="], [flag, "  "], [flag, "a\0b"]):
                with self.subTest(argv=argv):
                    err = io.StringIO()
                    self.assertEqual(self._serve(*argv, compose=untouched, stderr=err), cli.EXIT_USAGE)
                    self.assertEqual(err.getvalue(), f"usage error: {flag} needs a path\n")
                    if flag in ("--state-dir", "--runtime-dir"):
                        with doctor:
                            self.assertEqual(cli.run_local_doctor_cli(argv, stderr=io.StringIO()), cli.EXIT_USAGE)
        untouched.assert_not_called()

    def test_untrusted_text_reaches_the_terminal_as_one_ascii_line(self) -> None:
        hostile = "a\n\x1b]0;x\x07\u202e\x9b\ud800C:\\dir"
        escaped = "a\\n\\x1b]0;x\\x07\\u202e\\x9b\\ud800C:\\dir"
        for run in (cli.run_local_doctor_cli, lambda argv, **kw: self._serve(*argv, compose=None, **kw)):
            err = io.StringIO()
            self.assertEqual(run([hostile], stderr=err), cli.EXIT_USAGE)
            self.assertEqual(err.getvalue(), f"usage error: unrecognized arguments: {escaped}\n")
        report = {"checks": [{"id": hostile, "state": hostile, "detail": hostile}]}
        self.assertEqual(cli.format_doctor_text(report, prefix="p."), f"p.{escaped}: {escaped}  {escaped}\n")

    def test_help_is_written_to_the_callers_stream(self) -> None:
        for run in (cli.run_local_doctor_cli, cli.run_local_serve_cli):
            out, console = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(console):
                self.assertEqual(run(["--help"], stdout=out), cli.EXIT_OK)
            self.assertIn("--state-dir", out.getvalue())
            self.assertEqual(console.getvalue(), "")

    def test_the_end_of_stdin_stops_the_daemon_after_any_bytes(self) -> None:
        @contextlib.contextmanager
        def compose(*_args, **_kwargs):
            yield NS(server=NS(path="p"), transport_kind="unix", state_dir="s", runtime_dir="r", gui=None)

        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"\xff\xfe")
        os.close(write_fd)
        closed_fd, other_fd = os.pipe()
        self.addCleanup(os.close, closed_fd)
        self.addCleanup(os.close, other_fd)
        closed = NS(fileno=lambda: closed_fd, read=mock.Mock(side_effect=ValueError("I/O operation on closed file")))
        with os.fdopen(read_fd, "r", encoding="ascii", errors="strict") as undecodable, \
                mock.patch.object(threading, "excepthook", lambda _args: None):
            for stdin in (undecodable, closed):
                codes: list[int] = []
                serving = threading.Thread(target=lambda: codes.append(self._serve(compose=compose, stdin=stdin)),
                                           daemon=True)
                serving.start()
                serving.join(10)
                self.assertEqual(codes, [cli.EXIT_OK])

    def test_a_signal_handler_python_did_not_install_is_reset_to_default(self) -> None:
        installed: dict[int, object] = {}

        def set_handler(number, handler):
            if handler is None:
                raise TypeError("signal handler must be signal.SIG_IGN, signal.SIG_DFL, or a callable object")
            installed[number] = handler

        same = object()
        threads = NS(Event=threading.Event, Thread=threading.Thread, current_thread=lambda: same, main_thread=lambda: same)
        with (
            mock.patch.object(cli, "signal", NS(SIGINT=2, SIGTERM=15, SIG_DFL="default", signal=set_handler)),
            mock.patch.object(cli, "threading", threads),
        ):
            code = self._serve(compose=mock.Mock(side_effect=OSError("no runtime")))
        self.assertEqual((code, installed), (cli.EXIT_REFUSED, {2: "default", 15: "default"}))


if __name__ == "__main__":
    unittest.main()
