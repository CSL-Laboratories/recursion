"""Process-tree guard for a run's child: a Win32 Job Object on Windows, the child's process group elsewhere.

``ProcessTreeGuard.spawn`` starts a child so that the child and every process it starts later (grandchildren,
great-grandchildren) can be ended together by ``kill_tree``, on cancel, timeout or shutdown.

Windows (``sys.platform == "win32"`` with the native ``kernel32`` reachable through ``ctypes``)
    The guard makes one unnamed Job Object with the kill-on-last-handle limit (0x2000 in ``LimitFlags``). Each
    child starts suspended (``CREATE_SUSPENDED``), is assigned to the job while it cannot have started anything,
    is checked with ``IsProcessInJob`` and only then resumed, so no descendant is ever outside the job. Resume
    walks the child's threads (``CreateToolhelp32Snapshot``) and resumes each one; it does not insist on exactly
    one thread, so a thread that security software injects does not make the start fail. The guard never asks
    for breakaway. A job nests inside a job the parent already runs in (Windows 8 and later); when an outer job
    refuses the assignment the suspended child is ended and ``JobAssignmentRefused`` is raised.
    ``kill_tree`` calls ``TerminateJobObject`` and waits until the job counts no active process. ``shutdown``
    releases the job handle as well, which ends anything left through the kill-on-last-handle limit. Handles are
    released with ``DuplicateHandle`` and the source-release option (0x1) with no target process. Process
    handles come from ``OpenProcess`` on the child's pid (held stable by the Popen object's own handle), never
    from private Popen attributes.

POSIX, and a host that only says it is Windows
    When ``ctypes`` has no ``windll`` or ``kernel32`` cannot be loaded (a POSIX host, or the core's
    simulated-Windows run, where ``sys.platform`` is ``"win32"`` on a Linux kernel), the guard starts each child
    in a new session (``start_new_session=True``) and ``kill_tree`` sends SIGKILL to its process group through
    ``os.killpg``, or ``os.kill`` on the negated group id where ``os.killpg`` is absent. A process that leaves
    the group (``setsid``) is outside this guard. With neither job objects nor POSIX signals the guard ends the
    leader only and says so (``BACKEND_LEADER_ONLY``).

``run_guarded`` runs one child with a timeout, always ends its whole tree, reads both pipes to end of file and
then removes the scratch directory with bounded retries. A removal that still fails (Windows ``[WinError 32]``,
a file in use) is recorded in ``cleanup_warnings`` and never replaces the ``GuardedTimeout`` (a
``TimeoutError``) of a run that timed out. ``check_scratch_target`` refuses a scratch file that is not a
regular file, has more than one link, is a link or reparse point, names an alternate data stream or holds a
``.`` or ``..`` segment (a POSIX kernel walks ``via/..`` through the link ``via``; ``abspath`` does not).

A job ends a process tree; it is not a sandbox. Filesystem and network confinement stay with the platform walls.
"""

from __future__ import annotations

import ctypes
import os
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

__all__ = ["BACKEND_LEADER_ONLY", "BACKEND_POSIX_GROUP", "BACKEND_WIN32_JOB", "GuardedRun", "GuardedTimeout",
           "JobAssignmentRefused", "ProcessTreeGuard", "ScratchCleanupError", "TreeGuardError", "TreeKillReport",
           "UnsafeScratchTarget", "check_scratch_target", "native_job_api", "run_guarded", "select_backend"]

BACKEND_WIN32_JOB = "win32_job"
BACKEND_POSIX_GROUP = "posix_group"
BACKEND_LEADER_ONLY = "leader_only"

_CREATE_SUSPENDED = 0x00000004
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_JOB_LIMIT_KILL_ON_LAST_HANDLE = 0x00002000
_JOB_BASIC_ACCOUNTING = 1
_JOB_EXTENDED_LIMITS = 9
_PROCESS_TERMINATE = 0x0001
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_QUERY_LIMITED = 0x1000
_SYNCHRONIZE = 0x00100000
_THREAD_SUSPEND_RESUME = 0x0002
_SNAP_THREADS = 0x00000004
_DUPLICATE_RELEASE_SOURCE = 0x00000001
_WAIT_OBJECT_0 = 0
_RESUME_FAILED = 0xFFFFFFFF
_REPARSE_POINT = 0x00000400
_KILLED_EXIT = 1


class TreeGuardError(RuntimeError):
    """The guard could not start, hold or end a process tree."""


class JobAssignmentRefused(TreeGuardError):
    """Windows refused to put the child in the job (an outer job may forbid it); the child was ended."""

    def __init__(self, message: str, winerror: int) -> None:
        super().__init__(message)
        self.winerror = winerror


class UnsafeScratchTarget(ValueError):
    """A scratch target is not a plain, singly linked regular file inside its root."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"{reason}: {path}")
        self.path = path
        self.reason = reason


@dataclass(frozen=True)
class TreeKillReport:
    backend: str
    leader_pids: tuple[int, ...]
    active_after: int | None
    unreaped: int
    elapsed_s: float


@dataclass(frozen=True)
class GuardedRun:
    argv: tuple[str, ...]
    backend: str
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    pipe_eof: bool
    kill: TreeKillReport
    cleanup_warnings: tuple[str, ...]


class GuardedTimeout(TimeoutError):
    """The child outlived its timeout. Its tree was ended; ``result`` holds what was read and any cleanup notes."""

    def __init__(self, message: str, result: GuardedRun) -> None:
        super().__init__(message)
        self.result = result


class ScratchCleanupError(TreeGuardError):
    """The child finished but its scratch directory could not be removed."""

    def __init__(self, message: str, result: GuardedRun) -> None:
        super().__init__(message)
        self.result = result


class _JobApi:
    """kernel32 calls for job objects, on a private WinDLL so no other module's prototypes are touched."""

    def __init__(self) -> None:
        from ctypes import wintypes as w

        self._w = w
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        handle, dword, boolean = w.HANDLE, w.DWORD, w.BOOL
        for name, restype, argtypes in (
            ("CreateJobObjectW", handle, [ctypes.c_void_p, w.LPCWSTR]),
            ("SetInformationJobObject", boolean, [handle, ctypes.c_int, ctypes.c_void_p, dword]),
            ("QueryInformationJobObject", boolean, [handle, ctypes.c_int, ctypes.c_void_p, dword, ctypes.c_void_p]),
            ("AssignProcessToJobObject", boolean, [handle, handle]),
            ("IsProcessInJob", boolean, [handle, handle, ctypes.POINTER(boolean)]),
            ("TerminateJobObject", boolean, [handle, ctypes.c_uint]),
            ("OpenProcess", handle, [dword, boolean, dword]),
            ("TerminateProcess", boolean, [handle, ctypes.c_uint]),
            ("WaitForSingleObject", dword, [handle, dword]),
            ("OpenThread", handle, [dword, boolean, dword]),
            ("ResumeThread", dword, [handle]),
            ("CreateToolhelp32Snapshot", handle, [dword, dword]),
            ("Thread32First", boolean, [handle, ctypes.c_void_p]),
            ("Thread32Next", boolean, [handle, ctypes.c_void_p]),
            ("GetCurrentProcess", handle, []),
            ("DuplicateHandle", boolean, [handle, handle, handle, ctypes.c_void_p, dword, boolean, dword]),
        ):
            function = getattr(k, name)
            function.restype = restype
            function.argtypes = argtypes
        self._k = k

        class BasicLimits(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", dword), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", dword),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", dword), ("SchedulingClass", dword)]

        class IoCounters(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in ("ReadOps", "WriteOps", "OtherOps", "ReadBytes",
                                                              "WriteBytes", "OtherBytes")]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

        class Accounting(ctypes.Structure):
            _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                        ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                        ("TotalPageFaultCount", dword), ("TotalProcesses", dword), ("ActiveProcesses", dword),
                        ("TotalTerminatedProcesses", dword)]

        class ThreadEntry(ctypes.Structure):
            _fields_ = [("dwSize", dword), ("cntUsage", dword), ("th32ThreadID", dword),
                        ("th32OwnerProcessID", dword), ("tpBasePri", ctypes.c_long), ("tpDeltaPri", ctypes.c_long),
                        ("dwFlags", dword)]

        self._ExtendedLimits = ExtendedLimits
        self._Accounting = Accounting
        self._ThreadEntry = ThreadEntry

    @staticmethod
    def _error(action: str) -> OSError:
        code = ctypes.get_last_error()
        return ctypes.WinError(code, f"{action} failed")

    def release(self, handle: int | None) -> None:
        """Release one handle of this process (DuplicateHandle, source-release option, no target)."""

        if handle and handle != ctypes.c_void_p(-1).value:
            self._k.DuplicateHandle(self._k.GetCurrentProcess(), handle, None, None, 0, False,
                                    _DUPLICATE_RELEASE_SOURCE)

    def create_job(self, limit_flags: int = _JOB_LIMIT_KILL_ON_LAST_HANDLE) -> int:
        job = self._k.CreateJobObjectW(None, None)
        if not job:
            raise self._error("CreateJobObjectW")
        info = self._ExtendedLimits()
        info.BasicLimitInformation.LimitFlags = limit_flags
        if not self._k.SetInformationJobObject(job, _JOB_EXTENDED_LIMITS, ctypes.byref(info), ctypes.sizeof(info)):
            error = self._error("SetInformationJobObject")
            self.release(job)
            raise error
        return job

    def limit_flags(self, job: int) -> int:
        info = self._ExtendedLimits()
        if not self._k.QueryInformationJobObject(job, _JOB_EXTENDED_LIMITS, ctypes.byref(info), ctypes.sizeof(info),
                                                 None):
            raise self._error("QueryInformationJobObject")
        return int(info.BasicLimitInformation.LimitFlags)

    def active_processes(self, job: int) -> int:
        info = self._Accounting()
        if not self._k.QueryInformationJobObject(job, _JOB_BASIC_ACCOUNTING, ctypes.byref(info), ctypes.sizeof(info),
                                                 None):
            raise self._error("QueryInformationJobObject")
        return int(info.ActiveProcesses)

    def open_process(self, pid: int, access: int) -> int:
        handle = self._k.OpenProcess(access, False, pid)
        if not handle:
            raise self._error(f"OpenProcess({pid})")
        return handle

    def assign(self, job: int, process: int) -> None:
        if not self._k.AssignProcessToJobObject(job, process):
            code = ctypes.get_last_error()
            raise JobAssignmentRefused(f"AssignProcessToJobObject refused (WinError {code})", code)

    def in_job(self, process: int, job: int | None) -> bool:
        result = self._w.BOOL()
        if not self._k.IsProcessInJob(process, job, ctypes.byref(result)):
            raise self._error("IsProcessInJob")
        return bool(result.value)

    def terminate_job(self, job: int, code: int = _KILLED_EXIT) -> None:
        if not self._k.TerminateJobObject(job, code):
            raise self._error("TerminateJobObject")

    def terminate_process(self, process: int, code: int = _KILLED_EXIT) -> None:
        self._k.TerminateProcess(process, code)

    def wait(self, handle: int, timeout_ms: int) -> bool:
        return self._k.WaitForSingleObject(handle, timeout_ms) == _WAIT_OBJECT_0

    def resume_threads(self, pid: int) -> int:
        """Resume every thread of ``pid``; return how many were suspended before this call."""

        snapshot = self._k.CreateToolhelp32Snapshot(_SNAP_THREADS, 0)
        if not snapshot or snapshot == ctypes.c_void_p(-1).value:
            raise self._error("CreateToolhelp32Snapshot")
        resumed = 0
        try:
            entry = self._ThreadEntry()
            entry.dwSize = ctypes.sizeof(entry)
            more = self._k.Thread32First(snapshot, ctypes.byref(entry))
            while more:
                if entry.th32OwnerProcessID == pid:
                    thread = self._k.OpenThread(_THREAD_SUSPEND_RESUME, False, entry.th32ThreadID)
                    if not thread:
                        raise self._error(f"OpenThread({entry.th32ThreadID})")
                    try:
                        before = self._k.ResumeThread(thread)
                    finally:
                        self.release(thread)
                    if before == _RESUME_FAILED:
                        raise self._error("ResumeThread")
                    resumed += before > 0
                more = self._k.Thread32Next(snapshot, ctypes.byref(entry))
        finally:
            self.release(snapshot)
        return resumed


_NATIVE_LOCK = threading.Lock()
_NATIVE: list[_JobApi | None] = []


def _load_native(platform: str, windll: object) -> _JobApi | None:
    if platform != "win32" or windll is None or getattr(ctypes, "WinDLL", None) is None:
        return None
    try:
        return _JobApi()
    except (OSError, AttributeError, ValueError, ImportError):
        return None


def native_job_api() -> _JobApi | None:
    """The kernel32 job-object calls, or None where they do not exist (POSIX, simulated Windows). Cached."""

    with _NATIVE_LOCK:
        if not _NATIVE:
            _NATIVE.append(_load_native(sys.platform, getattr(ctypes, "windll", None)))
        return _NATIVE[0]


def select_backend(*, platform: str | None = None, windll: object = ..., native: bool | None = None,
                   killpg: object = ..., posix_kill: bool | None = None) -> str:
    """The backend a guard uses here. Every argument stands in for what this host reports, for tests."""

    platform = sys.platform if platform is None else platform
    if native is None:
        windll = getattr(ctypes, "windll", None) if windll is ... else windll
        native = platform == "win32" and windll is not None and native_job_api() is not None
    if native:
        return BACKEND_WIN32_JOB
    killpg = getattr(os, "killpg", None) if killpg is ... else killpg
    if posix_kill is None:
        posix_kill = hasattr(signal, "SIGKILL") and hasattr(os, "kill")
    if killpg is not None or posix_kill:
        return BACKEND_POSIX_GROUP
    return BACKEND_LEADER_ONLY


def _signal_group(pgid: int) -> None:
    killpg = getattr(os, "killpg", None)
    try:
        if killpg is not None:
            killpg(pgid, signal.SIGKILL)
        else:
            os.kill(-pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass  # the group is gone (PermissionError: macOS for a group of zombies)


class ProcessTreeGuard:
    """Start children whose whole process tree can be ended at once. Thread-safe; use as a context manager."""

    def __init__(self, backend: str | None = None) -> None:
        chosen = select_backend() if backend is None else backend
        if chosen not in (BACKEND_WIN32_JOB, BACKEND_POSIX_GROUP, BACKEND_LEADER_ONLY):
            raise ValueError(f"unknown backend {chosen!r}")
        self._api = native_job_api() if chosen == BACKEND_WIN32_JOB else None
        if chosen == BACKEND_WIN32_JOB and self._api is None:
            raise TreeGuardError("win32_job backend asked for, but kernel32 job objects are not reachable here")
        if chosen == BACKEND_POSIX_GROUP and select_backend(native=False) != BACKEND_POSIX_GROUP:
            raise TreeGuardError("posix_group backend asked for, but this host has no POSIX signals")
        self.backend = chosen
        self._lock = threading.Lock()
        self._procs: list[subprocess.Popen] = []
        # POSIX groups already signalled whose leader was reaped: never signalled again, since a group id that
        # no process uses any more may be handed to an unrelated process.
        self._ended: set[int] = set()
        self._job: int | None = None
        self._stopped = False
        if self._api is not None:
            self._job = self._api.create_job()

    @property
    def job_handle(self) -> int | None:
        return self._job

    def spawn(self, argv: Sequence[str], **popen_kwargs: object) -> subprocess.Popen:
        """Start ``argv`` inside the guard. Popen keyword arguments pass through, except the session ones."""

        for denied in ("start_new_session", "process_group", "preexec_fn"):
            if denied in popen_kwargs:
                raise ValueError(f"{denied} is set by the guard")
        with self._lock:
            if self._stopped:
                raise TreeGuardError("the guard was shut down")
            if self.backend == BACKEND_WIN32_JOB:
                proc = self._spawn_in_job(list(argv), popen_kwargs)
            else:
                if self.backend == BACKEND_POSIX_GROUP:
                    popen_kwargs["start_new_session"] = True
                proc = subprocess.Popen(list(argv), **popen_kwargs)
            self._procs.append(proc)
            return proc

    def _spawn_in_job(self, argv: list[str], popen_kwargs: dict) -> subprocess.Popen:
        api, job = self._api, self._job
        flags = int(popen_kwargs.pop("creationflags", 0) or 0)
        proc = subprocess.Popen(argv, creationflags=flags | _CREATE_SUSPENDED | _CREATE_NEW_PROCESS_GROUP,
                                **popen_kwargs)
        handle = None
        try:
            handle = api.open_process(proc.pid, _PROCESS_SET_QUOTA | _PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED)
            api.assign(job, handle)
            if not api.in_job(handle, job):
                raise TreeGuardError(f"pid {proc.pid} is not in the job after assignment")
            if api.resume_threads(proc.pid) < 1:
                raise TreeGuardError(f"pid {proc.pid} had no suspended thread to resume")
        except BaseException:
            if handle is not None:
                api.terminate_process(handle)
            else:
                proc.kill()
            proc.wait()
            raise
        finally:
            if handle is not None:
                api.release(handle)
        return proc

    def kill_tree(self, wait_s: float = 10.0) -> TreeKillReport:
        """End every process the guard started and all their descendants; wait for them, up to ``wait_s``."""

        begun = time.monotonic()
        deadline = begun + wait_s
        with self._lock:
            procs = list(self._procs)
            active_after = None
            if self.backend == BACKEND_WIN32_JOB and self._job is not None:
                self._api.terminate_job(self._job)
                active_after = self._api.active_processes(self._job)
                while active_after and time.monotonic() < deadline:
                    time.sleep(0.01)
                    active_after = self._api.active_processes(self._job)
            elif self.backend == BACKEND_POSIX_GROUP:
                for proc in procs:
                    if proc.pid not in self._ended:
                        _signal_group(proc.pid)
            else:
                for proc in procs:
                    if proc.poll() is None:
                        proc.kill()
        unreaped = 0
        for proc in procs:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                unreaped += 1
            else:
                if self.backend == BACKEND_POSIX_GROUP:
                    with self._lock:
                        self._ended.add(proc.pid)
        return TreeKillReport(self.backend, tuple(p.pid for p in procs), active_after, unreaped,
                              time.monotonic() - begun)

    def shutdown(self, *, terminate: bool = True) -> TreeKillReport | None:
        """Stop the guard. With ``terminate`` it ends the tree first; the job handle is released either way."""

        report = self.kill_tree() if terminate else None
        with self._lock:
            self._stopped = True
            job, self._job = self._job, None
        if job is not None:
            self._api.release(job)
        return report

    def __enter__(self) -> ProcessTreeGuard:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.shutdown()


def _remove_scratch(path: str, remove: Callable[[str], object], attempts: int, backoff_s: float) -> list[str]:
    error: OSError | None = None
    for attempt in range(max(1, attempts)):
        try:
            remove(path)
            return []
        except FileNotFoundError:
            return []
        except OSError as exc:
            error = exc
            time.sleep(backoff_s * (attempt + 1))
    return [f"scratch_cleanup {type(error).__name__} winerror={getattr(error, 'winerror', None)} "
            f"errno={error.errno} after {max(1, attempts)} attempts: {error}"]


def run_guarded(argv: Sequence[str], *, timeout: float, cwd: str | None = None, env: dict[str, str] | None = None,
                scratch: str | None = None, remove: Callable[[str], object] = shutil.rmtree,
                cleanup_attempts: int = 7, cleanup_backoff_s: float = 0.05, pipe_wait_s: float = 10.0,
                backend: str | None = None) -> GuardedRun:
    """Run one child with ``timeout``; always end its tree; then remove ``scratch``.

    Raises ``GuardedTimeout`` when the child timed out, whatever the cleanup did, and ``ScratchCleanupError`` when
    a finished child's scratch directory could not be removed.
    """

    argv = tuple(argv)
    timed_out = False
    pipe_eof = True
    out, err = b"", b""
    with ProcessTreeGuard(backend) as guard:
        proc = guard.spawn(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        report = guard.kill_tree()
        if timed_out:
            try:
                out, err = proc.communicate(timeout=pipe_wait_s)
            except subprocess.TimeoutExpired:
                pipe_eof = False  # a process outside the tree still holds a pipe
    warnings: list[str] = []
    if not pipe_eof:
        warnings.append("pipe_not_eof: a process outside the guarded tree kept a pipe open")
    if scratch is not None:
        warnings.extend(_remove_scratch(scratch, remove, cleanup_attempts, cleanup_backoff_s))
    result = GuardedRun(argv, guard.backend, proc.returncode, out or b"", err or b"", timed_out, pipe_eof, report,
                        tuple(warnings))
    if timed_out:
        failure = GuardedTimeout(f"child timed out after {timeout}s; its tree was ended", result)
        for note in warnings:
            failure.add_note(note)
        raise failure
    if warnings:
        raise ScratchCleanupError("; ".join(warnings), result)
    return result


def check_scratch_target(path: str | os.PathLike[str], *, root: str | os.PathLike[str] | None = None
                         ) -> os.stat_result:
    """Refuse a scratch file that is not plain: return its ``lstat`` when it is.

    Refused: a name holding ``:`` after any drive (an NTFS alternate data stream), a ``.`` or ``..`` segment, a
    link, a reparse point, anything but a regular file, a link count other than one, and with ``root`` the root
    itself, a path outside it or a path below a link, a reparse point or a non-directory.

    A dot segment is refused before any lookup, on every separator (``/`` and ``\\`` where both are), and on
    Windows a segment of dots and spaces only as well: ``abspath`` collapses ``via/..`` by text while a POSIX
    kernel first follows the link ``via``, so the path checked and the path opened could name different files.
    Root containment compares ``normcase`` forms (case-blind on Windows, case-exact on POSIX), and the ``lstat``
    is of the absolute path whose every directory below ``root`` was checked.
    """

    text = os.fspath(path)
    if not isinstance(text, str) or not text or "\0" in text:
        raise UnsafeScratchTarget(str(text), "malformed")
    _, tail = os.path.splitdrive(text)
    if ":" in tail:
        raise UnsafeScratchTarget(text, "alternate_data_stream")
    if _has_dot_segment(text) or _has_dot_segment(tail):  # the tail also catches a drive-relative "C:.."
        raise UnsafeScratchTarget(text, "dot_segment")
    full = os.path.abspath(text)
    if root is not None:
        base = os.path.abspath(os.fspath(root))
        key = os.path.normcase
        try:
            inside = key(os.path.commonpath([base, full])) == key(base) and key(full) != key(base)
        except ValueError:
            inside = False
        if not inside:
            raise UnsafeScratchTarget(text, "outside_root")
        step = base
        for part in os.path.relpath(os.path.dirname(full), base).split(os.sep):
            if part in ("", os.curdir):
                continue
            if part == os.pardir:  # cannot follow a refused dot segment; kept so the walk never climbs
                raise UnsafeScratchTarget(text, "outside_root")
            step = os.path.join(step, part)
            _plain(step, os.lstat(step), want_dir=True)
    st = os.lstat(full)
    _plain(text, st, want_dir=False)
    if st.st_nlink != 1:
        raise UnsafeScratchTarget(text, "hard_link")
    return st


def _has_dot_segment(text: str) -> bool:
    """True when ``text``, split on every separator, holds a segment the OS may take as ``.`` or ``..``."""

    if os.altsep:
        text = text.replace(os.altsep, os.sep)
    for part in text.split(os.sep):
        if part in (os.curdir, os.pardir):
            return True
        if os.name == "nt" and part and not part.rstrip(". "):
            return True  # Win32 drops trailing dots and spaces from a name, so ".. " may act as ".."
    return False


def _plain(path: str, st: os.stat_result, *, want_dir: bool) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise UnsafeScratchTarget(path, "link")
    if getattr(st, "st_file_attributes", 0) & _REPARSE_POINT:
        raise UnsafeScratchTarget(path, "reparse_point")
    if want_dir and not stat.S_ISDIR(st.st_mode):
        raise UnsafeScratchTarget(path, "not_a_directory")
    if not want_dir and not stat.S_ISREG(st.st_mode):
        raise UnsafeScratchTarget(path, "not_a_regular_file")
