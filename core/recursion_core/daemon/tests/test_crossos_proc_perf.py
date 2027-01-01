"""Process isolation hot paths under controlled POSIX and Win32 calls."""

import ctypes
import unittest
from ctypes import wintypes
from types import SimpleNamespace as NS
from unittest.mock import Mock, call, patch

from recursion_core.daemon import _crossos_proc as proc


class ProcessTests(unittest.TestCase):
    def test_posix_spawn_preserves_argv_env_and_descriptors(self):
        cmd, env, fds = ["tool", "", "a b"], {"NAME": "a b"}, (8, 4, 8)
        kwargs = dict(env=env, pass_fds=fds, start_new_session=False)
        leader = NS(pid=70, returncode=None)
        popen = Mock(return_value=leader)
        posix = NS(name="posix", getpgid=lambda pid: pid, getpgrp=lambda: 7, killpg=Mock())
        with (
            patch.object(proc, "is_native_win32", lambda: False),
            patch.object(proc, "subprocess", NS(Popen=popen)),
            patch.object(proc, "os", posix),
            patch.object(proc, "read_process_create_time", lambda pid: "linux:boot:12"),
        ):
            child = proc.spawn_isolated_process(cmd, **kwargs)
        self.assertEqual(child.claim(), (leader, None, 70))
        popen.assert_called_once_with(["tool", "", "a b"], env={"NAME": "a b"}, pass_fds=(8, 4, 8),
                                      start_new_session=True)
        self.assertIs(popen.call_args.args[0], cmd)
        self.assertIs(popen.call_args.kwargs["env"], env)
        self.assertIs(popen.call_args.kwargs["pass_fds"], fds)
        self.assertFalse(kwargs["start_new_session"])

    def test_waitid_flags_errors_and_missing_constants(self):
        wait = Mock(side_effect=[None, object(), ChildProcessError(), OSError()])
        os = NS(waitid=wait, P_PID=1, WEXITED=4, WNOHANG=1, WNOWAIT=32)
        leader = NS(pid=70)
        with patch.object(proc, "os", os), patch.object(proc, "sys", NS(platform="linux")):
            self.assertEqual([proc.posix_leader_exited_nowait(leader) for _ in range(4)],
                             [False, True, "echild", "unavailable"])
            os.WNOHANG = None
            self.assertEqual(proc.posix_leader_exited_nowait(leader), "unavailable")
            del os.WNOWAIT
            self.assertEqual(proc.posix_leader_exited_nowait(leader), "unavailable")
        self.assertEqual(wait.call_args_list, [call(1, 70, 37)] * 4)

    def test_close_uses_original_streams_and_propagates_unexpected_errors(self):
        events = []

        def close_input():
            events.append("in")
            child.stdout = None
            raise OSError()

        child = NS(stdin=NS(close=close_input), stdout=NS(close=lambda: events.append("out")),
                   stderr=NS(close=Mock(side_effect=ExceptionGroup("close", [ValueError(), TypeError()]))))
        with self.assertRaises(ExceptionGroup) as error:
            proc.close_proc_pipes(child)
        self.assertEqual(events, ["in", "out"])
        self.assertEqual([type(exc) for exc in error.exception.exceptions], [TypeError])


class Win32ProcessTests(unittest.TestCase):
    def setUp(self):
        self.kernel, self.nt = Mock(), Mock()
        dlls = Mock(side_effect=[self.kernel, self.nt])
        self.enterContext(patch.object(proc, "_K32_CACHE", None))
        self.enterContext(patch.object(proc, "is_native_win32", lambda: True))
        with patch.object(ctypes, "WinDLL", dlls, create=True):
            self.apis = proc._win32_apis()
        self.assertIs(proc._win32_apis(), self.apis)

    def test_handle_width_and_output_pointer_bindings(self):
        handle, dword, boolean = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL
        self.assertIs(self.kernel.OpenProcess.restype, handle)
        self.assertEqual(self.kernel.DuplicateHandle.argtypes,
                         (handle, handle, handle, ctypes.POINTER(handle), dword, boolean, dword))
        self.assertEqual(self.kernel.GetProcessTimes.argtypes, (handle,) + (ctypes.POINTER(self.apis[5]),) * 4)
        self.assertEqual(self.kernel.GetExitCodeProcess.argtypes, (handle, ctypes.POINTER(dword)))
        self.assertEqual(self.nt.NtResumeProcess.argtypes, (handle,))
        self.assertIs(self.nt.NtResumeProcess.restype, ctypes.c_long)

    def test_spawn_inherits_query_handle_once_without_mutating_startupinfo(self):
        events = []
        attrs = {"handle_list": [12, 4, 12], "extra": object()}
        old = NS(dwFlags=1, hStdInput=2, hStdOutput=3, hStdError=4, wShowWindow=5, lpAttributeList=attrs)
        leader = NS(_handle=15)

        def duplicate(src, job, dst, out, access, inherit, flags):
            events.append((src, job, dst, access, inherit, flags))
            out._obj.value = 99
            return True

        def launch(cmd, **options):
            events.append((cmd, options["creationflags"], options["close_fds"]))
            si = options["startupinfo"]
            self.assertIsNot(si, old)
            self.assertIsNot(si.lpAttributeList, attrs)
            self.assertEqual(si.lpAttributeList, {"handle_list": [12, 4, 12, 99], "extra": attrs["extra"]})
            self.assertEqual((si.dwFlags, si.hStdInput, si.hStdOutput, si.hStdError, si.wShowWindow), (1, 2, 3, 4, 5))
            return leader

        self.kernel.GetCurrentProcess.return_value = 7
        self.kernel.DuplicateHandle.side_effect = duplicate
        self.kernel.CloseHandle.side_effect = lambda h: events.append(("close", h.value))
        self.kernel.AssignProcessToJobObject.side_effect = lambda j, h: events.append(("assign", j, h)) or True
        self.nt.NtResumeProcess.side_effect = lambda h: events.append(("resume", h)) or 0
        with (
            patch.object(proc, "subprocess", NS(STARTUPINFO=NS, Popen=launch)),
            patch.object(proc, "_win32_create_named_job", lambda: (11, "job")),
            patch.object(proc, "win32_handle_creation_time", lambda h: "win32:8"),
        ):
            child = proc.spawn_isolated_process(["tool"], startupinfo=old, creationflags=32, close_fds=False)
        self.assertEqual(child.claim(), (leader, 11, None))
        self.assertEqual(events, [(7, 11, 7, 4, True, 0), (["tool"], 36, True), ("close", 99),
                                  ("assign", 11, 15), ("resume", 15)])
        self.assertEqual(attrs["handle_list"], [12, 4, 12])

    def test_job_retries_partial_and_more_data_before_opening_members(self):
        lengths, opened = [], []
        header = self.apis[6]
        offset = ctypes.sizeof(header)

        def query(job, kind, buf, size, ret):
            lengths.append((size - offset) // ctypes.sizeof(ctypes.c_size_t))
            if len(lengths) < 3:
                self.assertFalse(opened)
                header.from_buffer(buf).NumberOfAssignedProcesses = 160
                return len(lengths) == 1
            hdr = header.from_buffer(buf)
            hdr.NumberOfAssignedProcesses = hdr.NumberOfProcessIdsInList = 4
            (ctypes.c_size_t * 4).from_buffer(buf, offset)[:] = (51, 0, 40, 51)
            return True

        def in_job(handle, job, out):
            out._obj.value = handle != 40
            return True

        self.kernel.QueryInformationJobObject.side_effect = query
        self.kernel.IsProcessInJob.side_effect = in_job
        self.kernel.WaitForSingleObject.return_value = 258
        with (
            patch.object(ctypes, "get_last_error", lambda: 234, create=True),
            patch.object(proc, "_open_query_process", lambda pid: opened.append(pid) or pid),
            patch.object(proc, "win32_handle_creation_time", lambda h: "win32:9"),
        ):
            self.assertEqual(proc.win32_job_member_identities(10), [(51, "win32:9"), (51, "win32:9")])
        self.assertEqual(lengths, [64, 176, 352])
        self.assertEqual(opened, [51, 40, 51])
        self.assertEqual(self.kernel.CloseHandle.call_args_list, [call(51), call(40), call(51)])
        self.kernel.GetExitCodeProcess.assert_not_called()

    def test_tree_is_breadth_first_in_seed_and_snapshot_order(self):
        rows = iter([(44, 20), (30, 10), (23, 20), (80, 44), (71, 30), (7, 10),
                     (10, 80), (30, 10), (18, 20), (99, 18)])

        def next_row(snap, ref):
            row = next(rows, None)
            if row is None:
                return False
            ref._obj.th32ProcessID, ref._obj.th32ParentProcessID = row
            return True

        self.kernel.CreateToolhelp32Snapshot.return_value = 98
        self.kernel.Process32FirstW.side_effect = self.kernel.Process32NextW.side_effect = next_row
        self.kernel.OpenProcess.side_effect = lambda access, inherit, pid: pid
        self.kernel.WaitForSingleObject.return_value = 258
        with (
            patch.object(proc, "os", NS(getpid=lambda: 7)),
            patch.object(proc, "win32_handle_creation_ticks", lambda handle: handle),
        ):
            result = proc.win32_open_verified_tree_handles([(20, "win32:20"), (10, "win32:10"), (20, "win32:20")])
        order = [20, 10, 44, 23, 30, 80, 71]
        self.assertEqual(result, ([(pid, pid, f"win32:{pid}") for pid in order], False))
        self.assertEqual([c.args[2] for c in self.kernel.OpenProcess.call_args_list], [20, 10, 44, 23, 18, 30, 80, 71])
        self.assertEqual(self.kernel.CloseHandle.call_args_list, [call(18), call(98)])
