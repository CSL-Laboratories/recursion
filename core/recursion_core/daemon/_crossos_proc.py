"""Low-level cross-OS process isolation, kernel identity, and restart adoption primitives.

* Native Windows: ``CREATE_SUSPENDED`` + owner-only named ``CreateJobObjectW`` (kept open across
  restarts/crashes via an inherited read-only ``JOB_OBJECT_QUERY`` handle and reopened authoritatively
  via ``OpenJobObjectW``) + ``AssignProcessToJobObject`` + ``NtResumeProcess``, ``GetProcessTimes``
  100ns creation identity, ``JobObjectBasicProcessIdList`` member snapshotting, and
  ``CreateToolhelp32Snapshot`` fallback discovery.
* Linux: ``/proc/sys/kernel/random/boot_id`` + ``/proc/<pid>/stat`` starttime identity (immune to
  cross-reboot PID/starttime collisions) and ``/proc/<p>/stat`` process-group descendant verification.
* macOS: ``ps -p <pid> -o state=,lstart=`` identity and zero-reap zombie check when ``os.waitid`` is absent.
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import signal
import sys
import threading
from typing import Any

from recursion_core.daemon._crossos_linux import (
    _linux_proc_stat,
    is_pid,
    linux_boot_id,
    linux_pgroup_has_live_members,
    linux_pgroup_has_verified_descendant,
    linux_pgroup_session_matches,
    parse_ascii_uint,
    parse_linux_create_time,
)
from recursion_core.daemon._local_endpoint import win32_allowed_owners
from recursion_core.hostos.persistence import is_native_win32

_CREATE_SUSPENDED = 0x00000004
_JOB_BASIC_ACCOUNTING_CLASS = 1
_JOB_BASIC_PROCESS_ID_LIST_CLASS = 3
_JOB_OBJECT_QUERY = 0x0004
_JOB_OBJECT_ALL_ACCESS = 0x1F001F
_SE_KERNEL_OBJECT = 6
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_PROCESS_TERMINATE = 0x0001
_SYNCHRONIZE = 0x00100000
_STILL_ACTIVE = 259
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 0x102
_ERROR_ACCESS_DENIED = 5
_TH32CS_SNAPPROCESS = 0x00000002
_ERROR_INVALID_PARAMETER = 87
_ERROR_ALREADY_EXISTS = 183
_ERROR_MORE_DATA = 234
_INVALID_HANDLE_VALUE = -1
_WIN32_JOB_NAME_RE = re.compile(r"^Local\\recursion-job-[0-9a-f]{32}$")
_ISOLATED_SENTINEL = object()
_WAITID_UNAVAILABLE = "unavailable"
_WAITID_ECHILD = "echild"

_K32_LOCK = threading.Lock()
_K32_CACHE: tuple[Any, ...] | None = None


def _win32_apis():
    global _K32_CACHE
    cached = _K32_CACHE
    if cached is not None:
        return cached
    with _K32_LOCK:
        if _K32_CACHE is not None:
            return _K32_CACHE
        import ctypes
        from ctypes import wintypes

        class _FileTime(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        class _JobBasicAccounting(ctypes.Structure):
            _fields_ = [
                ("TotalUserTime", ctypes.c_longlong),
                ("TotalKernelTime", ctypes.c_longlong),
                ("ThisPeriodTotalUserTime", ctypes.c_longlong),
                ("ThisPeriodTotalKernelTime", ctypes.c_longlong),
                ("TotalPageFaultCount", wintypes.DWORD),
                ("TotalProcesses", wintypes.DWORD),
                ("ActiveProcesses", wintypes.DWORD),
                ("TotalTerminatedProcesses", wintypes.DWORD),
            ]

        class _JobPidListHeader(ctypes.Structure):
            _fields_ = [
                ("NumberOfAssignedProcesses", wintypes.DWORD),
                ("NumberOfProcessIdsInList", wintypes.DWORD),
            ]

        class _ProcessEntry32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        class _SecurityAttributes(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL),
            ]

        def bind(fn: Any, restype: Any, *argtypes: Any) -> None:
            fn.argtypes = argtypes
            fn.restype = restype

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        HANDLE, DWORD, BOOL = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL
        bind(k32.CreateJobObjectW, HANDLE, ctypes.c_void_p, wintypes.LPCWSTR)
        bind(k32.OpenJobObjectW, HANDLE, DWORD, BOOL, wintypes.LPCWSTR)
        bind(k32.DuplicateHandle, BOOL, HANDLE, HANDLE, HANDLE, ctypes.POINTER(HANDLE), DWORD, BOOL, DWORD)
        bind(k32.GetCurrentProcess, HANDLE)
        bind(k32.AssignProcessToJobObject, BOOL, HANDLE, HANDLE)
        bind(k32.TerminateJobObject, BOOL, HANDLE, wintypes.UINT)
        bind(k32.QueryInformationJobObject, BOOL, HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD, ctypes.POINTER(DWORD))
        bind(k32.IsProcessInJob, BOOL, HANDLE, HANDLE, ctypes.POINTER(BOOL))
        bind(k32.OpenProcess, HANDLE, DWORD, BOOL, DWORD)
        ptime = ctypes.POINTER(_FileTime)
        bind(k32.GetProcessTimes, BOOL, HANDLE, ptime, ptime, ptime, ptime)
        bind(k32.GetExitCodeProcess, BOOL, HANDLE, ctypes.POINTER(DWORD))
        bind(k32.WaitForSingleObject, DWORD, HANDLE, DWORD)
        bind(k32.TerminateProcess, BOOL, HANDLE, wintypes.UINT)
        bind(k32.CreateToolhelp32Snapshot, HANDLE, DWORD, DWORD)
        bind(k32.Process32FirstW, BOOL, HANDLE, ctypes.POINTER(_ProcessEntry32W))
        bind(k32.Process32NextW, BOOL, HANDLE, ctypes.POINTER(_ProcessEntry32W))
        bind(k32.CloseHandle, BOOL, HANDLE)

        ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        bind(ntdll.NtResumeProcess, ctypes.c_long, HANDLE)

        _K32_CACHE = (
            k32, ntdll, ctypes, wintypes, _JobBasicAccounting,
            _FileTime, _JobPidListHeader, _ProcessEntry32W, _SecurityAttributes,
        )
        return _K32_CACHE


def close_proc_pipes(proc: Any) -> None:
    for pipe in (getattr(proc, "stdin", None), getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if pipe is not None:
            try:
                pipe.close()
            except (OSError, ValueError):
                pass
            except BaseExceptionGroup:
                with contextlib.suppress(OSError, ValueError):
                    raise


def pgroup_signalable(pgid: object) -> bool:
    """Refuse a group ID ``killpg`` would broadcast (1 is ``kill(-1)``, 0 is the caller) or this daemon's own."""
    return is_pid(pgid) and pgid != 1 and pgid != getattr(os, "getpgrp", int)()


def _kill_unreaped_group(proc: Any, pgid: object) -> None:
    """SIGKILL the group of a leader that still holds its ID. A reaped leader's ID can name another group."""
    if proc.returncode is None and hasattr(os, "killpg") and pgroup_signalable(pgid):
        with contextlib.suppress(OSError):
            os.killpg(pgid, getattr(signal, "SIGKILL", 9))


def close_win32_job(job_handle: int | None) -> None:
    if job_handle is None or not is_native_win32():
        return
    k32 = _win32_apis()[0]
    with contextlib.suppress(OSError):
        k32.CloseHandle(job_handle)


def terminate_win32_job(job_handle: int) -> None:
    k32, _ntdll, ctypes = _win32_apis()[:3]
    if not k32.TerminateJobObject(job_handle, 1):
        raise OSError(ctypes.get_last_error(), "TerminateJobObject failed")


def win32_job_active_processes(job_handle: int) -> int | None:
    if not is_native_win32():
        return None
    k32, _ntdll, ctypes, wintypes, acc_cls = _win32_apis()[:5]
    acc = acc_cls()
    ret = wintypes.DWORD(0)
    if not k32.QueryInformationJobObject(
        job_handle, _JOB_BASIC_ACCOUNTING_CLASS, ctypes.byref(acc), ctypes.sizeof(acc), ctypes.byref(ret),
    ):
        return None
    return int(acc.ActiveProcesses)


def win32_handle_creation_ticks(handle: int) -> int | None:
    apis = _win32_apis()
    k32, ctypes, ft_cls = apis[0], apis[2], apis[5]
    ct, et, kt, ut = ft_cls(), ft_cls(), ft_cls(), ft_cls()
    if not k32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
        return None
    val = (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)
    return val if val > 0 else None


def win32_handle_creation_time(handle: int) -> str | None:
    val = win32_handle_creation_ticks(handle)
    return f"win32:{val}" if val is not None else None


def win32_parse_creation_ticks(create_time: str | None) -> int | None:
    if not isinstance(create_time, str) or not create_time.startswith("win32:"):
        return None
    return parse_ascii_uint(create_time[6:]) or None


def _open_query_process(pid: int) -> int | None:
    apis = _win32_apis()
    k32, ctypes = apis[0], apis[2]
    handle = k32.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle and ctypes.get_last_error() == _ERROR_ACCESS_DENIED:
        handle = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    return handle


def win32_handle_exit_code(handle: int) -> tuple[bool | None, int | None]:
    """Return ``(still_active, exit_code)``; ``(None, None)`` on Win32 API failure (never falsely exited)."""
    apis = _win32_apis()
    k32 = apis[0]
    # A signalled handle disambiguates an actual exit code of STILL_ACTIVE.
    wait = k32.WaitForSingleObject(handle, 0)
    if wait == _WAIT_TIMEOUT:
        return True, None
    ctypes, wintypes = apis[2], apis[3]
    code = wintypes.DWORD(0)
    if not k32.GetExitCodeProcess(handle, ctypes.byref(code)):
        return None, None
    val = int(code.value)
    return (True, None) if wait != _WAIT_OBJECT_0 and val == _STILL_ACTIVE else (False, val)


def open_win32_job(job_name: str | None) -> int | None:
    """Reopen an owner-only named Win32 Job Object and verify its owner SID before returning it."""
    if not is_native_win32() or not isinstance(job_name, str) or not _WIN32_JOB_NAME_RE.fullmatch(job_name):
        return None
    from recursion_core.win32 import _api as wapi

    k32, _ntdll, ctypes = _win32_apis()[:3]
    h = k32.OpenJobObjectW(_JOB_OBJECT_ALL_ACCESS, False, job_name)
    if not h:
        return None
    verified = False
    try:
        real = wapi.Api()
        sid = real.current_user_sid()
        allowed = win32_allowed_owners(real, sid, is_native=True)
        owner = ctypes.c_void_p()
        sd = ctypes.c_void_p()
        err = wapi._advapi32.GetSecurityInfo(
            int(h), _SE_KERNEL_OBJECT, wapi.OWNER_SECURITY_INFORMATION,
            ctypes.byref(owner), None, None, None, ctypes.byref(sd),
        )
        if err:
            return None
        try:
            verified = wapi._sid_string(owner) in allowed
        finally:
            wapi._kernel32.LocalFree(sd)
        return int(h) if verified else None
    except Exception:  # noqa: BLE001
        verified = False
        return None
    finally:
        if not verified:  # Also on an interrupt, which ``except Exception`` lets through.
            with contextlib.suppress(OSError):
                k32.CloseHandle(h)


def win32_open_verified_job_leader(pid: int, create_time: str, job_handle: int) -> int | None:
    """Open read-only handle to leader ``pid`` ONLY if verified inside ``job_handle`` with matching creation time."""
    expected_ticks = win32_parse_creation_ticks(create_time)
    if not is_native_win32() or not is_pid(pid) or expected_ticks is None:
        return None
    k32, _ntdll, ctypes, wintypes = _win32_apis()[:4]
    h = _open_query_process(pid)
    if not h:
        return None
    try:
        in_job = wintypes.BOOL(0)
        if not k32.IsProcessInJob(int(h), job_handle, ctypes.byref(in_job)) or not in_job.value:
            k32.CloseHandle(h)
            return None
        ticks = win32_handle_creation_ticks(int(h))
        if ticks != expected_ticks:
            k32.CloseHandle(h)
            return None
        return int(h)
    except BaseException:
        with contextlib.suppress(OSError):
            k32.CloseHandle(h)
        raise


def win32_job_member_identities(job_handle: int) -> list[tuple[int, str]] | None:
    """Return complete handle-verified ``[(pid, create_time), ...]`` inside ``job_handle``, or ``None`` if incomplete."""
    if not is_native_win32():
        return None
    k32, _ntdll, ctypes, wintypes, _acc, _ft, hdr_cls, _pe, _sa = _win32_apis()
    cap = 64
    offset = ctypes.sizeof(hdr_cls)
    pid_size = ctypes.sizeof(ctypes.c_size_t)
    for _ in range(5):
        sz = offset + cap * pid_size
        buf = ctypes.create_string_buffer(sz)
        ret = wintypes.DWORD(0)
        ok = k32.QueryInformationJobObject(job_handle, _JOB_BASIC_PROCESS_ID_LIST_CLASS, buf, sz, ctypes.byref(ret))
        hdr = hdr_cls.from_buffer_copy(buf)
        assigned = int(hdr.NumberOfAssignedProcesses)
        in_list = int(hdr.NumberOfProcessIdsInList)
        if ok and in_list >= assigned:
            pids = (ctypes.c_size_t * in_list).from_buffer_copy(buf, offset)
            del buf
            break
        if not ok and ctypes.get_last_error() != _ERROR_MORE_DATA:
            return None
        cap = max(cap * 2, assigned + 16)
        if cap > 4096:
            return None
    else:
        return None
    members: list[tuple[int, str]] = []
    for raw_pid in pids:
        pid = int(raw_pid)
        if pid <= 0:
            continue
        h = _open_query_process(pid)
        if not h:
            if ctypes.get_last_error() == _ERROR_INVALID_PARAMETER:
                continue  # Exited between Job PID-list query and OpenProcess.
            return None  # ACCESS_DENIED or other error -> incomplete snapshot.
        try:
            in_job = wintypes.BOOL(0)
            if not k32.IsProcessInJob(int(h), job_handle, ctypes.byref(in_job)):
                return None
            if not in_job.value:
                continue  # PID recycled outside this Job (original member exited).
            active, _rc = win32_handle_exit_code(int(h))
            if active is None:
                return None
            if not active:
                continue
            ct = win32_handle_creation_time(int(h))
            if ct is None:
                return None
            members.append((pid, ct))
        finally:
            k32.CloseHandle(h)
    if not members and win32_job_active_processes(job_handle) != 0:
        return None
    return members


def _win32_live_ticks(k32: Any, h: Any) -> tuple[bool | None, int | None]:
    """Return ``(active, creation_ticks)`` for ``h``, closing it when the query itself is interrupted."""
    try:
        active, _rc = win32_handle_exit_code(int(h))
        return active, win32_handle_creation_ticks(int(h)) if active else None
    except BaseException:
        with contextlib.suppress(OSError):
            k32.CloseHandle(h)
        raise


def win32_open_verified_tree_handles(seeds: list[tuple[int, str]]) -> tuple[list[tuple[int, int, str]], bool]:
    """Open verified Win32 handles for ``seeds`` plus any live Toolhelp32 child processes.

    Returns ``([(pid, handle, create_time), ...], all_seeds_proven_gone)``. ``all_seeds_proven_gone``
    is True ONLY when every seed failed with ``ERROR_INVALID_PARAMETER`` (absent), already exited,
    or had a mismatched ``CreationTime`` (never True on ``ACCESS_DENIED``, other OpenProcess errors, or a
    malformed seed). This daemon's own process is never opened, even when a member of the tree started it.
    """
    if not is_native_win32() or not seeds:
        return [], False
    k32, _ntdll, ctypes, _wintypes, _acc, _ft, _hdr, pe_cls, _sa = _win32_apis()
    access = _PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE
    opened: dict[int, tuple[int, str, int]] = {}  # pid -> (handle, create_time, ticks)
    all_seeds_proven_gone = True
    try:
        for pid, expected_ct in seeds:
            expected_ticks = win32_parse_creation_ticks(expected_ct)
            if not is_pid(pid) or pid == os.getpid() or expected_ticks is None:
                all_seeds_proven_gone = False
                continue
            if pid in opened:
                continue
            h = k32.OpenProcess(access, False, pid)
            if not h:
                if ctypes.get_last_error() != _ERROR_INVALID_PARAMETER:
                    all_seeds_proven_gone = False
                continue
            active, ticks = _win32_live_ticks(k32, h)
            if active and ticks == expected_ticks:
                opened[pid] = (int(h), expected_ct, ticks)
                all_seeds_proven_gone = False
            else:
                if active is None or (active and ticks is None):
                    all_seeds_proven_gone = False
                k32.CloseHandle(h)

        if not opened:
            return [], all_seeds_proven_gone

        # Discover any surviving descendants spawned by verified members (e.g. between shutdown and reboot).
        snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if snap and int(snap) != _INVALID_HANDLE_VALUE:
            try:
                from collections import defaultdict, deque

                by_parent = defaultdict(list)
                pe = pe_cls()
                pe.dwSize = ctypes.sizeof(pe_cls)
                entry = ctypes.byref(pe)
                found = k32.Process32FirstW(snap, entry)
                while found:
                    cpid, ppid = int(pe.th32ProcessID), int(pe.th32ParentProcessID)
                    if cpid > 0 and ppid > 0 and cpid != ppid:
                        by_parent[ppid].append(cpid)
                    found = k32.Process32NextW(snap, entry)
                queue = deque(opened)
                while queue:
                    ppid = queue.popleft()
                    parent_ticks = opened[ppid][2]
                    for cpid in by_parent.pop(ppid, ()):
                        if cpid in opened or cpid == os.getpid():
                            continue
                        h = k32.OpenProcess(access, False, cpid)
                        if not h:
                            continue
                        active, cticks = _win32_live_ticks(k32, h)
                        if active is True and cticks is not None and cticks >= parent_ticks:
                            opened[cpid] = (int(h), f"win32:{cticks}", cticks)
                            if cpid in by_parent:
                                queue.append(cpid)
                        else:
                            k32.CloseHandle(h)
            finally:
                k32.CloseHandle(snap)
        return [(pid, h, ct) for pid, (h, ct, _t) in opened.items()], False
    except BaseException:
        for h, _ct, _t in opened.values():
            with contextlib.suppress(OSError):
                k32.CloseHandle(h)
        raise


_DARWIN_GROUP_HELPERS = (
    "darwin_pgroup_has_no_live_members", "darwin_pgroup_has_verified_descendant",
    "darwin_pgroup_session_matches",
)
_DARWIN_HELPERS = (*_DARWIN_GROUP_HELPERS, "darwin_read_create_time", "darwin_waitid_exited_nowait")


_process = sys.modules[__name__]


def __getattr__(name: str) -> Any:
    if name in _DARWIN_HELPERS:
        from . import _crossos_darwin
        value = getattr(_crossos_darwin, name)
    elif name == "subprocess":
        import subprocess as value
    else:
        raise AttributeError(name)
    return globals().setdefault(name, value)


def __dir__():
    return sorted(set(globals()).union(_DARWIN_HELPERS, {"subprocess"}))


def _read_posix_create_time(pid: int, *, zombie: bool) -> str | None:
    if sys.platform.startswith("linux"):
        info = _linux_proc_stat(pid)
        bid = linux_boot_id()
        if info is None or not bid:
            return None
        ok = info[0] == "Z" if zombie else info[0] not in ("Z", "X", "x")
        return f"linux:{bid}:{info[2]}" if ok else None
    if sys.platform == "darwin":
        return _process.darwin_read_create_time(pid, zombie=zombie)
    return None


def read_process_create_time(pid: int, *, proc: Any = None) -> str | None:
    """Return kernel-verified creation-time identity for live ``pid`` (Windows/Linux/macOS), or None."""
    if not is_pid(pid):
        return None
    if is_native_win32():
        raw_h = getattr(proc, "_handle", None) if proc is not None else None
        if raw_h is not None:
            return win32_handle_creation_time(int(raw_h))
        k32 = _win32_apis()[0]
        h = _open_query_process(pid)
        if not h:
            return None
        try:
            active, _rc = win32_handle_exit_code(int(h))
            return win32_handle_creation_time(int(h)) if active is True else None
        finally:
            k32.CloseHandle(h)
    return _read_posix_create_time(pid, zombie=False)


def read_process_zombie_create_time(pid: int) -> str | None:
    """Return kernel-verified creation-time identity ONLY when POSIX ``pid`` is a zombie (``Z``)."""
    if not is_pid(pid) or is_native_win32():
        return None
    return _read_posix_create_time(pid, zombie=True)


def verify_posix_process_group(proc: Any) -> int:
    """Verify ``proc`` is unreaped and leads its own POSIX process group (not the daemon's)."""
    if getattr(proc, "returncode", None) is not None:
        raise RuntimeError("process_already_reaped")
    pid = getattr(proc, "pid", None)
    if not is_pid(pid) or not hasattr(os, "getpgid") or not hasattr(os, "killpg"):
        raise RuntimeError("process_group_required")
    try:
        pgid = os.getpgid(pid)
    except OSError as exc:
        raise RuntimeError("process_group_required") from exc
    if pgid != pid or not pgroup_signalable(pgid):
        raise RuntimeError("process_group_required")
    return pgid


def posix_leader_exited_nowait(proc: Any) -> bool | str:
    """Optional non-reaping zombie probe via ``os.waitid(WNOWAIT)`` (or Darwin ``libSystem`` ``waitid``)."""
    try:
        waitid, p_pid = os.waitid, os.P_PID
        wexited, wnohang, wnowait = os.WEXITED, os.WNOHANG, os.WNOWAIT
    except AttributeError:
        waitid = None
    pid = getattr(proc, "pid", None)
    if not is_pid(pid):
        return _WAITID_UNAVAILABLE
    if waitid is not None and p_pid is not None and wexited is not None and wnohang is not None and wnowait is not None:
        try:
            info = waitid(p_pid, pid, wexited | wnohang | wnowait)
        except ChildProcessError:
            return _WAITID_ECHILD
        except OSError:
            return _WAITID_UNAVAILABLE
        return info is not None
    if sys.platform == "darwin":
        return _process.darwin_waitid_exited_nowait(pid)
    return _WAITID_UNAVAILABLE


class IsolatedProcess:
    """Process launched atomically inside OS tree isolation (Win32 Job Object or POSIX process group)."""

    def __init__(
        self, *, process: Any, job_handle: int | None, pgid: int | None,
        create_time: str | None = None, job_name: str | None = None, _sentinel: object,
    ) -> None:
        if _sentinel is not _ISOLATED_SENTINEL:
            raise TypeError("use spawn_isolated_process() to create IsolatedProcess")
        self.process = process
        self.pgid = pgid
        self.create_time = create_time
        self.job_name = job_name
        self._job_handle = job_handle
        self._lock = threading.Lock()
        self._claimed = False

    def claim(self) -> tuple[Any, int | None, int | None]:
        """Atomically transfer the Popen object, job handle and pgid once to ``CrossOSKillTree``."""
        with self._lock:
            if self._claimed:
                raise RuntimeError("isolated_process_already_claimed")
            self._claimed = True
            job, self._job_handle = self._job_handle, None
            return self.process, job, self.pgid

    def terminate_and_close(self) -> None:
        """Kill the isolated process tree and release held OS handles ONLY if unclaimed."""
        with self._lock:
            if self._claimed:
                return
            self._claimed = True
            job, self._job_handle = self._job_handle, None
        try:
            if job is None:
                _kill_unreaped_group(self.process, self.pgid)
            else:
                with contextlib.suppress(OSError):
                    terminate_win32_job(job)
        finally:  # The claim above is final: no later call can release these.
            close_win32_job(job)
            with contextlib.suppress(Exception):
                if self.process.returncode is None and self.process.poll() is None:
                    self.process.kill()
            close_proc_pipes(self.process)


def _win32_create_named_job() -> tuple[int, str]:
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32 import paths as wpaths

    k32, _ntdll, ctypes, _wt, _acc, _ft, _hdr, _pe, sa_cls = _win32_apis()
    sid = wapi.Api().current_user_sid()
    wpaths.protected_sddl(sid)  # Validates SID syntax via win32.paths guard.
    sd = wapi._sddl_to_sd(f"O:{sid}G:{sid}D:P(A;;GA;;;{sid})")
    try:
        sa = sa_cls(ctypes.sizeof(sa_cls), sd, False)
        job_name = f"Local\\recursion-job-{secrets.token_hex(16)}"
        job = k32.CreateJobObjectW(ctypes.byref(sa), job_name)
        err = ctypes.get_last_error()
        if not job:
            raise OSError(err, "CreateJobObjectW failed")
        if err == _ERROR_ALREADY_EXISTS:
            k32.CloseHandle(job)
            raise OSError(err, "job_name_collision")
        return int(job), job_name
    finally:
        wapi._kernel32.LocalFree(sd)


def _win32_clone_startupinfo_with_handle(old_si: Any, handle_val: int) -> Any:
    si = _process.subprocess.STARTUPINFO()
    if old_si is not None:
        si.dwFlags = old_si.dwFlags
        si.hStdInput = old_si.hStdInput
        si.hStdOutput = old_si.hStdOutput
        si.hStdError = old_si.hStdError
        si.wShowWindow = old_si.wShowWindow
    old_attr = getattr(old_si, "lpAttributeList", None)
    if not isinstance(old_attr, dict):
        old_attr = getattr(si, "lpAttributeList", None) or {}
    attr = dict(old_attr)
    hlist = list(attr.get("handle_list") or ())
    hlist.append(int(handle_val))
    attr["handle_list"] = hlist
    si.lpAttributeList = attr
    return si


def spawn_isolated_process(cmd: Any, **popen_kwargs: Any) -> IsolatedProcess:
    """Spawn a subprocess atomically inside a Win32 Job Object (Windows) or process group (POSIX)."""
    subprocess = _process.subprocess
    if is_native_win32():
        k32, ntdll, ctypes, wintypes = _win32_apis()[:4]
        popen_kwargs["creationflags"] = int(popen_kwargs.get("creationflags", 0)) | _CREATE_SUSPENDED
        job, job_name = _win32_create_named_job()
        proc: subprocess.Popen[Any] | None = None
        query_h = wintypes.HANDLE()
        cur_proc = k32.GetCurrentProcess()
        try:
            # Duplicate a strictly read-only JOB_OBJECT_QUERY handle into the leader so the
            # named Job stays openable via OpenJobObjectW across daemon restarts and crashes.
            if not k32.DuplicateHandle(cur_proc, job, cur_proc, ctypes.byref(query_h), _JOB_OBJECT_QUERY, True, 0):
                raise OSError(ctypes.get_last_error(), "DuplicateHandle failed")
            try:
                si = popen_kwargs.get("startupinfo")
                popen_kwargs["startupinfo"] = _win32_clone_startupinfo_with_handle(si, int(query_h.value))
                popen_kwargs["close_fds"] = True
                proc = subprocess.Popen(cmd, **popen_kwargs)
            finally:
                k32.CloseHandle(query_h)
            raw_handle = getattr(proc, "_handle", None)
            if raw_handle is None:
                raise RuntimeError("process_handle_unavailable")
            if not k32.AssignProcessToJobObject(job, int(raw_handle)):
                raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")
            ct = win32_handle_creation_time(int(raw_handle))
            status = ntdll.NtResumeProcess(int(raw_handle))
            if status != 0:
                raise OSError(int(status), f"NtResumeProcess failed: {status:#x}")
            return IsolatedProcess(
                process=proc, job_handle=int(job), pgid=None, create_time=ct,
                job_name=job_name, _sentinel=_ISOLATED_SENTINEL,
            )
        except BaseException:
            with contextlib.suppress(OSError):
                terminate_win32_job(int(job))
            if proc is not None:
                with contextlib.suppress(Exception):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=1.0)
                close_proc_pipes(proc)
            close_win32_job(int(job))
            raise
    if os.name != "nt":
        popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **popen_kwargs)
        try:
            pgid = verify_posix_process_group(proc)
            ct = read_process_create_time(proc.pid)
        except BaseException:
            # ``start_new_session`` made the child its own group leader, so early descendants end with it.
            _kill_unreaped_group(proc, proc.pid)
            with contextlib.suppress(Exception):
                if proc.returncode is None:
                    proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=1.0)
            close_proc_pipes(proc)
            raise
        return IsolatedProcess(
            process=proc, job_handle=None, pgid=pgid, create_time=ct, _sentinel=_ISOLATED_SENTINEL,
        )
    raise RuntimeError("process_tree_isolation_unavailable")


__all__ = [
    "IsolatedProcess", "_WAITID_ECHILD", "_WAITID_UNAVAILABLE", "_win32_apis",
    "close_proc_pipes", "close_win32_job", *_DARWIN_GROUP_HELPERS,
    "linux_boot_id", "linux_pgroup_has_live_members", "linux_pgroup_has_verified_descendant",
    "linux_pgroup_session_matches", "open_win32_job", "parse_linux_create_time",
    "pgroup_signalable", "posix_leader_exited_nowait",
    "read_process_create_time", "read_process_zombie_create_time",
    "spawn_isolated_process", "terminate_win32_job", "verify_posix_process_group",
    "win32_handle_creation_ticks", "win32_handle_creation_time", "win32_handle_exit_code",
    "win32_job_active_processes", "win32_job_member_identities",
    "win32_open_verified_job_leader", "win32_open_verified_tree_handles",
]
