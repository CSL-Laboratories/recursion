"""The process-tree guard (child_env/win32_job_tree.py): whole-tree kill, timeouts that stay timeouts, scratch checks.

Every host runs the tree cases with its own backend: a Win32 Job Object on Windows, the process group elsewhere,
and the process group on the core's simulated-Windows run (``sys.platform`` says ``win32``, ``ctypes`` has no
``windll``). Each tree is three generations deep (child, grandchild, great-grandchild); every generation
reports its pid on the inherited stdout and holds a file open in the scratch directory, which is its cwd. A tree
counts as ended when no generation survives, both pipes reach end of file and the directory can be removed.
The native cases run only where kernel32's job objects are reachable.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import skipUnless

from recursion_core.child_env import win32_job_tree as J

CORE = Path(J.__file__).absolute().parents[2]
NATIVE = J.native_job_api() is not None
WAIT_S = 60.0  # only ends a wait that would otherwise never end; it never decides a pass
SYNCHRONIZE_AND_QUERY = 0x00100000 | 0x1000
# argv: depth, this script. Starts the next generation with the same stdout, then reports and sleeps.
CHAIN = (
    "import os, subprocess, sys, time\n"
    "depth = int(sys.argv[1])\n"
    "held = open(os.path.join(os.getcwd(), 'gen%d.lock' % depth), 'w')\n"
    "if depth > 1:\n"
    "    subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', sys.argv[2], str(depth - 1), sys.argv[2]],\n"
    "                     stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=subprocess.DEVNULL)\n"
    "sys.stdout.write('PID %d %d' % (depth, os.getpid()) + chr(10))\n"
    "sys.stdout.flush()\n"
    "time.sleep(300)\n"
)
# The leader starts a sleeper, waits until the sleeper has put its pid in sleeper.pid (in the cwd, renamed into
# place whole), then exits with 0 while the sleeper sleeps on.
LEAVES_A_SLEEPER = (
    "import os, subprocess, sys, time\n"
    "code = ('import os, pathlib, time; pathlib.Path(\"s.tmp\").write_text(str(os.getpid())); '\n"
    "        'os.replace(\"s.tmp\", \"sleeper.pid\"); time.sleep(300)')\n"
    "subprocess.Popen([sys.executable, '-I', '-S', '-B', '-c', code], stdin=subprocess.DEVNULL,\n"
    "                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
    "deadline = time.monotonic() + 60\n"
    "while not os.path.exists('sleeper.pid') and time.monotonic() < deadline:\n"
    "    time.sleep(0.01)\n"
    "print('leader done')\n"
)
SLEEPER = "import time; time.sleep(300)"
# Run inside a guard: makes a second guard (a job inside the first job) and reports what it saw.
NESTED = (
    "import subprocess, sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "from recursion_core.child_env import win32_job_tree as J\n"
    "api = J.native_job_api()\n"
    "with J.ProcessTreeGuard() as guard:\n"
    "    proc = guard.spawn([sys.executable, '-I', '-S', '-B', '-c', 'import time; time.sleep(300)'])\n"
    "    handle = api.open_process(proc.pid, 0x1000)\n"
    "    inner, any_job = api.in_job(handle, guard.job_handle), api.in_job(handle, None)\n"
    "    api.release(handle)\n"
    "    report = guard.kill_tree()\n"
    "ended = proc.returncode is not None\n"
    "print('NESTED', guard.backend, inner, any_job, report.active_after, report.unreaped, ended)\n"
)


class BackendSelectionTests(unittest.TestCase):
    def test_simulated_windows_without_windll_takes_the_process_group(self):
        self.assertEqual(J.BACKEND_POSIX_GROUP,
                         J.select_backend(platform="win32", windll=None, killpg=None, posix_kill=True))

    def test_simulated_windows_without_any_signal_ends_the_leader_only(self):
        self.assertEqual(J.BACKEND_LEADER_ONLY,
                         J.select_backend(platform="win32", windll=None, killpg=None, posix_kill=False))

    def test_a_posix_host_never_takes_the_job_backend(self):
        self.assertEqual(J.BACKEND_POSIX_GROUP, J.select_backend(platform="linux", windll=object(),
                                                                 killpg=os.kill, posix_kill=True))
        self.assertEqual(J.BACKEND_WIN32_JOB, J.select_backend(native=True))

    def test_the_loader_needs_win32_and_windll(self):
        self.assertIsNone(J._load_native("win32", None))
        self.assertIsNone(J._load_native("linux", object()))
        self.assertIsNone(J._load_native("darwin", None))

    def test_this_host_picks_the_backend_its_kernel_supports(self):
        if getattr(ctypes, "windll", None) is None:  # POSIX, or the simulated-Windows run
            self.assertIsNone(J.native_job_api())
            self.assertEqual(J.BACKEND_POSIX_GROUP, J.select_backend())
            with self.assertRaises(J.TreeGuardError):
                J.ProcessTreeGuard(J.BACKEND_WIN32_JOB)
        else:
            self.assertTrue(NATIVE)
            self.assertEqual(J.BACKEND_WIN32_JOB, J.select_backend())
            with self.assertRaises(J.TreeGuardError):
                J.ProcessTreeGuard(J.BACKEND_POSIX_GROUP)
        with self.assertRaises(ValueError):
            J.ProcessTreeGuard("cgroup")

    def test_the_guard_owns_the_session_options(self):
        with J.ProcessTreeGuard() as guard:
            for name in ("start_new_session", "process_group", "preexec_fn"):
                with self.assertRaises(ValueError):
                    guard.spawn([sys.executable, "-c", "pass"], **{name: True})


class _TreeCase(unittest.TestCase):
    @staticmethod
    def chain_argv(depth: int = 3) -> list[str]:
        return [sys.executable, "-I", "-S", "-B", "-c", CHAIN, str(depth), CHAIN]

    @staticmethod
    def read_lines(stream, count: int, timeout: float) -> list[str]:
        lines: list[str] = []
        done = threading.Event()

        def pump():
            for raw in iter(stream.readline, b""):
                lines.append(raw.decode("ascii").strip())
                if len(lines) >= count:
                    break
            done.set()

        threading.Thread(target=pump, daemon=True).start()
        done.wait(timeout)
        return list(lines)

    @staticmethod
    def reaches_eof(stream, timeout: float) -> bool:
        seen = threading.Event()
        threading.Thread(target=lambda: (stream.read(), seen.set()), daemon=True).start()
        return seen.wait(timeout)

    @staticmethod
    def posix_gone(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        try:
            with open(f"/proc/{pid}/stat", "rb") as handle:
                data = handle.read()
        except OSError:
            return False
        return data[data.rindex(b")") + 2:][:1] in (b"Z", b"X")  # a zombie runs nothing and holds nothing

    def all_gone(self, pids, handles) -> bool:
        if handles:
            api = J.native_job_api()
            return all(api.wait(handle, int(WAIT_S * 1000)) for handle in handles)
        deadline = time.monotonic() + WAIT_S
        while time.monotonic() < deadline:
            if all(self.posix_gone(pid) for pid in pids):
                return True
            time.sleep(0.02)
        return False

    @staticmethod
    def remove_soon(path: str) -> None:
        """Remove a directory whose tree has ended. A scanner may hold a new file for a moment, so retry."""

        for _ in range(100):
            try:
                shutil.rmtree(path)
                return
            except PermissionError:
                time.sleep(0.05)
        shutil.rmtree(path)

    def scratch(self) -> str:
        path = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, path, True)
        return path


class TreeKillTests(_TreeCase):
    def test_kill_tree_ends_three_generations_and_frees_pipes_and_directory(self):
        scratch = self.scratch()
        with J.ProcessTreeGuard() as guard:
            proc = guard.spawn(self.chain_argv(), cwd=scratch, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
            self.enterContext(proc)  # its pipes are let go when the test ends
            lines = self.read_lines(proc.stdout, 3, WAIT_S)
            self.assertEqual(["PID 1", "PID 2", "PID 3"], sorted(line.rsplit(" ", 1)[0] for line in lines))
            pids = [int(line.split()[2]) for line in lines]
            self.assertEqual(proc.pid, dict((int(line.split()[1]), int(line.split()[2])) for line in lines)[3])
            handles = []
            api = J.native_job_api() if guard.backend == J.BACKEND_WIN32_JOB else None
            try:
                if api is not None:
                    handles = [api.open_process(pid, SYNCHRONIZE_AND_QUERY) for pid in pids]
                    self.assertEqual([True] * 3, [api.in_job(handle, guard.job_handle) for handle in handles])
                    self.assertEqual(3, api.active_processes(guard.job_handle))
                report = guard.kill_tree()
                self.assertTrue(self.all_gone(pids, handles), f"survivors among {pids}")
            finally:
                for handle in handles:
                    api.release(handle)
            self.assertEqual((0, (proc.pid,)), (report.unreaped, report.leader_pids))
            if api is not None:
                self.assertEqual(0, report.active_after)
            self.assertIsNotNone(proc.returncode)
            self.assertTrue(self.reaches_eof(proc.stdout, WAIT_S), "stdout still held open")
            self.assertTrue(self.reaches_eof(proc.stderr, WAIT_S), "stderr still held open")
        self.remove_soon(scratch)  # on Windows a live process with this cwd or an open file inside refuses it
        self.assertFalse(os.path.exists(scratch))

    def test_a_timed_out_run_raises_timeout_and_still_ends_the_tree(self):
        scratch = self.scratch()
        with self.assertRaises(J.GuardedTimeout) as caught:
            J.run_guarded(self.chain_argv(), timeout=5.0, cwd=scratch, scratch=scratch)
        self.assertIsInstance(caught.exception, TimeoutError)
        result = caught.exception.result
        self.assertTrue(result.timed_out and result.pipe_eof)
        self.assertEqual((), result.cleanup_warnings)
        self.assertEqual(0, result.kill.unreaped)
        lines = result.stdout.decode("ascii").split()
        self.assertEqual(["1", "2", "3"], sorted(lines[1::3]))
        pids = [int(pid) for pid in lines[2::3]]
        if result.backend != J.BACKEND_WIN32_JOB:
            self.assertTrue(self.all_gone(pids, []), f"survivors among {pids}")
        self.assertFalse(os.path.exists(scratch))

    def test_a_run_that_finishes_still_has_its_leftover_descendants_ended(self):
        scratch = self.scratch()
        result = J.run_guarded([sys.executable, "-I", "-S", "-B", "-c", LEAVES_A_SLEEPER], timeout=WAIT_S,
                               cwd=scratch, scratch=None)
        self.assertEqual((0, False, True), (result.returncode, result.timed_out, result.pipe_eof))
        self.assertEqual(b"leader done", result.stdout.strip())
        pid_file = os.path.join(scratch, "sleeper.pid")
        self.assertTrue(os.path.exists(pid_file))
        if result.backend == J.BACKEND_WIN32_JOB:
            self.assertEqual(0, result.kill.active_after)
        else:
            with open(pid_file, encoding="ascii") as handle:
                self.assertTrue(self.all_gone([int(handle.read())], []))
        self.remove_soon(scratch)
        self.assertFalse(os.path.exists(scratch))


class CleanupDoesNotMaskTests(_TreeCase):
    def failing_remove(self, failures: int):
        calls = []

        def remove(path):
            calls.append(path)
            if len(calls) <= failures:
                raise PermissionError(13, "The process cannot access the file", path)
            shutil.rmtree(path)

        return remove, calls

    def test_a_cleanup_failure_never_replaces_the_timeout(self):
        scratch = self.scratch()
        remove, calls = self.failing_remove(failures=99)
        with self.assertRaises(J.GuardedTimeout) as caught:
            J.run_guarded([sys.executable, "-I", "-S", "-B", "-c", SLEEPER], timeout=0.3, scratch=scratch,
                          remove=remove, cleanup_attempts=3, cleanup_backoff_s=0.0)
        warnings = caught.exception.result.cleanup_warnings
        self.assertEqual(3, len(calls))
        self.assertEqual(1, len(warnings))
        self.assertIn("PermissionError", warnings[0])
        self.assertIn("errno=13", warnings[0])
        self.assertEqual(list(warnings), caught.exception.__notes__)

    def test_a_cleanup_failure_after_success_is_its_own_error(self):
        scratch = self.scratch()
        remove, _ = self.failing_remove(failures=99)
        with self.assertRaises(J.ScratchCleanupError) as caught:
            J.run_guarded([sys.executable, "-I", "-S", "-B", "-c", "print('ok')"], timeout=WAIT_S, scratch=scratch,
                          remove=remove, cleanup_attempts=2, cleanup_backoff_s=0.0)
        self.assertEqual(0, caught.exception.result.returncode)
        self.assertFalse(caught.exception.result.timed_out)

    def test_a_transient_cleanup_failure_is_retried_away(self):
        scratch = self.scratch()
        remove, calls = self.failing_remove(failures=2)
        result = J.run_guarded([sys.executable, "-I", "-S", "-B", "-c", "print('ok')"], timeout=WAIT_S,
                               scratch=scratch, remove=remove, cleanup_attempts=5, cleanup_backoff_s=0.0)
        self.assertEqual((0, (), 3), (result.returncode, result.cleanup_warnings, len(calls)))
        self.assertFalse(os.path.exists(scratch))


class ScratchTargetTests(_TreeCase):
    def test_a_plain_file_passes_and_its_aliases_do_not(self):
        root = self.scratch()
        os.mkdir(os.path.join(root, "sub"))
        good = os.path.join(root, "sub", "good.txt")
        with open(good, "w", encoding="ascii") as handle:
            handle.write("x")
        self.assertEqual(1, J.check_scratch_target(good, root=root).st_nlink)
        alias = os.path.join(root, "alias.txt")
        os.link(good, alias)
        for path in (good, alias):
            with self.assertRaises(J.UnsafeScratchTarget) as caught:
                J.check_scratch_target(path)
            self.assertEqual("hard_link", caught.exception.reason)
        os.unlink(alias)
        cases = {
            good + ":hidden": "alternate_data_stream",
            os.path.join(root, "sub"): "not_a_regular_file",
            os.path.join(os.path.dirname(root), "elsewhere.txt"): "outside_root",
            os.path.join(root, os.pardir, "elsewhere.txt"): "dot_segment",
            root: "outside_root",
        }
        for path, reason in cases.items():
            with self.assertRaises(J.UnsafeScratchTarget) as caught:
                J.check_scratch_target(path, root=root)
            self.assertEqual(reason, caught.exception.reason, path)
        with self.assertRaises(J.UnsafeScratchTarget):
            J.check_scratch_target("bad\0name")

    def test_a_link_or_reparse_point_on_the_way_is_refused(self):
        root = self.scratch()
        real = os.path.join(root, "real")
        os.mkdir(real)
        with open(os.path.join(real, "f.txt"), "w", encoding="ascii") as handle:
            handle.write("x")
        via = os.path.join(root, "via")
        if NATIVE:
            import _winapi

            _winapi.CreateJunction(real, via)  # a directory junction needs no privilege
            expected = "reparse_point"
        else:
            os.symlink(real, via)
            expected = "link"
        with self.assertRaises(J.UnsafeScratchTarget) as caught:
            J.check_scratch_target(os.path.join(via, "f.txt"), root=root)
        self.assertEqual(expected, caught.exception.reason)
        with self.assertRaises(J.UnsafeScratchTarget) as caught:
            J.check_scratch_target(via)
        self.assertEqual(expected, caught.exception.reason)
        J.check_scratch_target(os.path.join(real, "f.txt"), root=root)

    def test_a_dot_segment_is_refused_before_any_lookup(self):
        # root/via links (a junction on Windows) to outside/sub. A POSIX kernel walks via/.. into outside while
        # abspath folds it by text back to root, so the path checked and the path opened could differ.
        top = self.scratch()
        root, outside = os.path.join(top, "root"), os.path.join(top, "outside")
        os.makedirs(os.path.join(outside, "sub"))
        os.mkdir(root)
        for name in (os.path.join(outside, "secret.txt"), os.path.join(root, "inside.txt")):
            with open(name, "w", encoding="ascii") as handle:
                handle.write("x")
        via = os.path.join(root, "via")
        if NATIVE:
            import _winapi

            _winapi.CreateJunction(os.path.join(outside, "sub"), via)
        else:
            os.symlink(os.path.join(outside, "sub"), via)
        cases = (
            os.path.join(via, os.pardir, "secret.txt"),
            os.path.join(via, os.pardir, "inside.txt"),
            os.path.join(via, os.curdir, "inside.txt"),
            root + "/via/../secret.txt",
            os.path.join(via, os.pardir, "sub", os.pardir, "secret.txt"),
            os.path.join(root, os.curdir, "inside.txt"),
        )
        if os.name == "nt":  # Win32 drops trailing dots and spaces, so these may act as dot segments
            cases += (os.path.join(via, ".. ", "inside.txt"), os.path.join(via, "...", "inside.txt"))
        for path in cases:
            for where in (root, None):
                with self.assertRaises(J.UnsafeScratchTarget) as caught:
                    J.check_scratch_target(path, root=where)
                self.assertEqual("dot_segment", caught.exception.reason, (path, where))
        self.assertEqual(1, J.check_scratch_target(os.path.join(root, "inside.txt"), root=root).st_nlink)

    def test_root_containment_follows_the_platform_case_rule(self):
        root = self.scratch()
        os.mkdir(os.path.join(root, "sub"))
        with open(os.path.join(root, "sub", "good.txt"), "w", encoding="ascii") as handle:
            handle.write("x")
        with self.assertRaises(J.UnsafeScratchTarget) as caught:
            J.check_scratch_target(root.upper(), root=root.lower())
        self.assertEqual("outside_root", caught.exception.reason)
        recased = os.path.join(root.upper(), "sub", "good.txt")
        if os.path.normcase("A") == "a":  # Windows: one file under two spellings of its root
            self.assertEqual(1, J.check_scratch_target(recased, root=root.lower()).st_nlink)
        else:  # POSIX: another spelling is another path
            with self.assertRaises(J.UnsafeScratchTarget) as caught:
                J.check_scratch_target(recased, root=root.lower())
            self.assertEqual("outside_root", caught.exception.reason)


@skipUnless(NATIVE, "needs kernel32 job objects (a Windows host)")
class NativeJobTests(_TreeCase):
    def test_the_job_carries_the_kill_on_last_handle_limit(self):
        with J.ProcessTreeGuard() as guard:
            self.assertEqual(J.BACKEND_WIN32_JOB, guard.backend)
            self.assertTrue(J.native_job_api().limit_flags(guard.job_handle) & 0x2000)

    def test_releasing_the_job_handle_alone_ends_the_tree(self):
        api = J.native_job_api()
        scratch = self.scratch()
        guard = J.ProcessTreeGuard()
        proc = guard.spawn(self.chain_argv(2), cwd=scratch, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
        self.enterContext(proc)
        lines = self.read_lines(proc.stdout, 2, WAIT_S)
        handles = [api.open_process(int(line.split()[2]), SYNCHRONIZE_AND_QUERY) for line in lines]
        try:
            self.assertEqual(2, len(handles))
            self.assertIsNone(guard.shutdown(terminate=False))  # no TerminateJobObject: the limit alone acts
            self.assertTrue(self.all_gone([], handles))
        finally:
            for handle in handles:
                api.release(handle)
        proc.wait(WAIT_S)
        self.assertTrue(self.reaches_eof(proc.stdout, WAIT_S))
        with self.assertRaises(J.TreeGuardError):
            guard.spawn([sys.executable, "-c", "pass"])

    def test_a_real_file_in_use_does_not_mask_the_timeout(self):
        scratch = self.scratch()
        with open(os.path.join(scratch, "held.txt"), "w", encoding="ascii") as held:
            held.write("in use")
            held.flush()
            with self.assertRaises(J.GuardedTimeout) as caught:
                J.run_guarded([sys.executable, "-I", "-S", "-B", "-c", SLEEPER], timeout=0.5, cwd=scratch,
                              scratch=scratch, cleanup_attempts=3, cleanup_backoff_s=0.01)
        self.assertIsInstance(caught.exception, TimeoutError)
        warnings = caught.exception.result.cleanup_warnings
        self.assertEqual(1, len(warnings))
        self.assertIn("winerror=32", warnings[0])
        self.assertEqual(0, caught.exception.result.kill.active_after)
        self.remove_soon(scratch)
        self.assertFalse(os.path.exists(scratch))

    def test_a_guard_inside_a_guarded_child_nests_its_job(self):
        with J.ProcessTreeGuard() as outer:
            proc = outer.spawn([sys.executable, "-I", "-S", "-B", "-c", NESTED, str(CORE)], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            out, err = proc.communicate(timeout=WAIT_S)
        self.assertEqual(0, proc.returncode, err.decode("ascii", "replace"))
        self.assertEqual("NESTED win32_job True True 0 0 True", out.decode("ascii").strip())

    def test_a_released_handle_is_gone(self):
        api = J.native_job_api()
        job = api.create_job()
        self.assertEqual(0, api.active_processes(job))
        api.release(job)
        with self.assertRaises(OSError):
            api.active_processes(job)


if __name__ == "__main__":
    unittest.main(verbosity=2)
