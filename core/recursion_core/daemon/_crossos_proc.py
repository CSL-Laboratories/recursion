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
import subprocess
import sys
import threading
from typing import Any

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
_BOOT_ID_LOCK = threading.Lock()
_LINUX_BOOT_ID: str | None = None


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

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.OpenJobObjectW.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR)
        k32.OpenJobObjectW.restype = wintypes.HANDLE
        k32.DuplicateHandle.argtypes = (
            wintypes.HANDLE, wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE),
            wintypes.DWORD, wintypes.BOOL, wintypes.DWORD,
        )
        k32.DuplicateHandle.restype = wintypes.BOOL
        k32.GetCurrentProcess.argtypes = ()
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
        k32.AssignProcessToJobObject.restype = wintypes.BOOL
        k32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
        k32.TerminateJobObject.restype = wintypes.BOOL
        k32.QueryInformationJobObject.argtypes = (
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        )
        k32.QueryInformationJobObject.restype = wintypes.BOOL
        k32.IsProcessInJob.argtypes = (wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL))
        k32.IsProcessInJob.restype = wintypes.BOOL
        k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.GetProcessTimes.argtypes = (
            wintypes.HANDLE, ctypes.POINTER(_FileTime), ctypes.POINTER(_FileTime),
            ctypes.POINTER(_FileTime), ctypes.POINTER(_FileTime),
        )
        k32.GetProcessTimes.restype = wintypes.BOOL
        k32.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
        k32.TerminateProcess.restype = wintypes.BOOL
        k32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W))
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(_ProcessEntry32W))
        k32.Process32NextW.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        k32.CloseHandle.restype = wintypes.BOOL

        ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        ntdll.NtResumeProcess.argtypes = (wintypes.HANDLE,)
        ntdll.NtResumeProcess.restype = ctypes.c_long

        _K32_CACHE = (
            k32, ntdll, ctypes, wintypes, _JobBasicAccounting,
            _FileTime, _JobPidListHeader, _ProcessEntry32W, _SecurityAttributes,
        )
        return _K32_CACHE


def close_proc_pipes(proc: Any) -> None:
    for pipe in (getattr(proc, "stdin", None), getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()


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
    k32, _ntdll, ctypes, _wintypes, _acc, ft_cls = _win32_apis()[:6]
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
    try:
        val = int(create_time[6:])
    except ValueError:
        return None
    return val if val > 0 else None


def win32_handle_exit_code(handle: int) -> tuple[bool | None, int | None]:
    """Return ``(still_active, exit_code)``; ``(None, None)`` on Win32 API failure (never falsely exited)."""
    k32, _ntdll, ctypes, wintypes = _win32_apis()[:4]
    code = wintypes.DWORD(0)
    if not k32.GetExitCodeProcess(handle, ctypes.byref(code)):
        return None, None
    val = int(code.value)
    return (True, None) if val == _STILL_ACTIVE else (False, val)


def open_win32_job(job_name: str | None) -> int | None:
    """Reopen an owner-only named Win32 Job Object and verify its owner SID before returning it."""
    if not is_native_win32() or not isinstance(job_name, str) or not _WIN32_JOB_NAME_RE.fullmatch(job_name):
        return None
    from recursion_core.win32 import _api as wapi

    k32, _ntdll, ctypes = _win32_apis()[:3]
    h = k32.OpenJobObjectW(_JOB_OBJECT_ALL_ACCESS, False, job_name)
    if not h:
        return None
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
            k32.CloseHandle(h)
            return None
        try:
            owner_sid = wapi._sid_string(owner)
        finally:
            wapi._kernel32.LocalFree(sd)
        if owner_sid not in allowed:
            k32.CloseHandle(h)
            return None
        return int(h)
    except Exception:  # noqa: BLE001
        with contextlib.suppress(OSError):
            k32.CloseHandle(h)
        return None


def win32_open_verified_job_leader(pid: int, create_time: str, job_handle: int) -> int | None:
    """Open read-only handle to leader ``pid`` ONLY if verified inside ``job_handle`` with matching creation time."""
    expected_ticks = win32_parse_creation_ticks(create_time)
    if not is_native_win32() or type(pid) is not int or pid <= 0 or expected_ticks is None:
        return None
    k32, _ntdll, ctypes, wintypes = _win32_apis()[:4]
    h = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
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
    pids: list[int] | None = None
    for _ in range(5):
        sz = ctypes.sizeof(hdr_cls) + cap * ctypes.sizeof(ctypes.c_size_t)
        buf = ctypes.create_string_buffer(sz)
        ret = wintypes.DWORD(0)
        ok = k32.QueryInformationJobObject(job_handle, _JOB_BASIC_PROCESS_ID_LIST_CLASS, buf, sz, ctypes.byref(ret))
        hdr = hdr_cls.from_buffer_copy(buf)
        assigned = int(hdr.NumberOfAssignedProcesses)
        in_list = int(hdr.NumberOfProcessIdsInList)
        if ok:
            if in_list < assigned:
                needed = max(cap * 2, assigned + 16)
                if needed > 4096:
                    return None
                cap = needed
                continue
            arr_t = ctypes.c_size_t * in_list
            pids = [int(p) for p in arr_t.from_buffer_copy(buf, ctypes.sizeof(hdr_cls)) if int(p) > 0]
            break
        if ctypes.get_last_error() == _ERROR_MORE_DATA:
            needed = max(cap * 2, assigned + 16)
            if needed > 4096:
                return None
            cap = needed
            continue
        return None
    if pids is None:
        return None
    members: list[tuple[int, str]] = []
    for pid in pids:
        h = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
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


def win32_open_verified_tree_handles(seeds: list[tuple[int, str]]) -> tuple[list[tuple[int, int, str]], bool]:
    """Open verified Win32 handles for ``seeds`` plus any live Toolhelp32 child processes.

    Returns ``([(pid, handle, create_time), ...], all_seeds_proven_gone)``. ``all_seeds_proven_gone``
    is True ONLY when every seed failed with ``ERROR_INVALID_PARAMETER`` (absent), already exited,
    or had a mismatched ``CreationTime`` (never True on ``ACCESS_DENIED`` or other OpenProcess errors).
    """
    if not is_native_win32() or not seeds:
        return [], False
    k32, _ntdll, ctypes, _wintypes, _acc, _ft, _hdr, pe_cls, _sa = _win32_apis()
    access = _PROCESS_TERMINATE | _PROCESS_QUERY_LIMITED_INFORMATION | _SYNCHRONIZE
    opened: dict[int, tuple[int, str, int]] = {}  # pid -> (handle, create_time, ticks)
    all_seeds_proven_gone = True
    try:
        for pid, expected_ct in seeds:
            if pid in opened or type(pid) is not int or pid <= 0:
                continue
            expected_ticks = win32_parse_creation_ticks(expected_ct)
            if expected_ticks is None:
                all_seeds_proven_gone = False
                continue
            h = k32.OpenProcess(access, False, pid)
            if not h:
                if ctypes.get_last_error() != _ERROR_INVALID_PARAMETER:
                    all_seeds_proven_gone = False
                continue
            active, _rc = win32_handle_exit_code(int(h))
            if active is None:
                all_seeds_proven_gone = False
                k32.CloseHandle(h)
                continue
            ticks = win32_handle_creation_ticks(int(h)) if active else None
            if active and ticks == expected_ticks:
                opened[pid] = (int(h), expected_ct, ticks)
                all_seeds_proven_gone = False
            else:
                if active and ticks is None:
                    all_seeds_proven_gone = False
                k32.CloseHandle(h)

        if not opened:
            return [], all_seeds_proven_gone

        # Discover any surviving descendants spawned by verified members (e.g. between shutdown and reboot).
        snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if snap and int(snap) != _INVALID_HANDLE_VALUE:
            try:
                by_parent: dict[int, list[int]] = {}
                pe = pe_cls()
                pe.dwSize = ctypes.sizeof(pe_cls)
                if k32.Process32FirstW(snap, ctypes.byref(pe)):
                    while True:
                        cpid, ppid = int(pe.th32ProcessID), int(pe.th32ParentProcessID)
                        if cpid > 0 and ppid > 0 and cpid != ppid:
                            by_parent.setdefault(ppid, []).append(cpid)
                        if not k32.Process32NextW(snap, ctypes.byref(pe)):
                            break
                queue = list(opened.keys())
                while queue:
                    ppid = queue.pop(0)
                    parent_ticks = opened[ppid][2]
                    for cpid in by_parent.get(ppid, ()):
                        if cpid in opened:
                            continue
                        h = k32.OpenProcess(access, False, cpid)
                        if not h:
                            continue
                        active, _rc = win32_handle_exit_code(int(h))
                        cticks = win32_handle_creation_ticks(int(h)) if active is True else None
                        if active is True and cticks is not None and cticks >= parent_ticks:
                            opened[cpid] = (int(h), f"win32:{cticks}", cticks)
                            queue.append(cpid)
                        else:
                            k32.CloseHandle(h)
            finally:
                k32.CloseHandle(snap)
        return [(pid, h, ct) for pid, (h, ct, _t) in opened.items()], False
    except BaseException:
        for _pid, (h, _ct, _t) in opened.items():
            with contextlib.suppress(OSError):
                k32.CloseHandle(h)
        raise


def linux_boot_id() -> str | None:
    """Return Linux ``/proc/sys/kernel/random/boot_id`` cached for this kernel boot."""
    global _LINUX_BOOT_ID
    if not sys.platform.startswith("linux"):
        return None
    cached = _LINUX_BOOT_ID
    if cached is not None:
        return cached
    with _BOOT_ID_LOCK:
        if _LINUX_BOOT_ID is not None:
            return _LINUX_BOOT_ID
        try:
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as fh:
                val = fh.read().strip()
            if val:
                _LINUX_BOOT_ID = val
                return val
        except OSError:
            return None
    return None


def _linux_proc_stat(pid: int) -> tuple[str, int, int] | None:
    """Return ``(state, pgrp, starttime)`` from ``/proc/<pid>/stat``, or None."""
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace") as fh:
            text = fh.read()
        fields = text[text.rindex(")") + 2:].split()
        if len(fields) > 19:
            return fields[0], int(fields[2]), int(fields[19])
    except (OSError, ValueError):
        return None
    return None


def parse_linux_create_time(create_time: str | None) -> tuple[str, int] | None:
    """Parse ``linux:<boot_id>:<starttime>`` into ``(boot_id, starttime)``, or None."""
    if not isinstance(create_time, str) or not create_time.startswith("linux:"):
        return None
    parts = create_time.split(":")
    if len(parts) != 3 or not parts[1]:
        return None
    try:
        return parts[1], int(parts[2])
    except ValueError:
        return None


def linux_pgroup_has_verified_descendant(pgid: int, create_time: str | None) -> bool:
    """On Linux, verify same ``boot_id`` and at least one live ``/proc/<p>/stat`` member with ``pgrp == pgid``."""
    parsed = parse_linux_create_time(create_time)
    if parsed is None:
        return False
    stored_boot, leader_start = parsed
    cur_boot = linux_boot_id()
    if cur_boot is None or cur_boot != stored_boot:
        return False
    try:
        entries = os.listdir("/proc")
    except OSError:
        return False
    for name in entries:
        if not name.isdigit():
            continue
        info = _linux_proc_stat(int(name))
        if info is None:
            continue
        st, pgrp, stime = info
        if pgrp == pgid and st not in ("Z", "X") and stime >= leader_start:
            return True
    return False


def _read_posix_create_time(pid: int, *, zombie: bool) -> str | None:
    if sys.platform.startswith("linux"):
        info = _linux_proc_stat(pid)
        bid = linux_boot_id()
        if info is None or not bid:
            return None
        ok = info[0] == "Z" if zombie else info[0] not in ("Z", "X")
        return f"linux:{bid}:{info[2]}" if ok else None
    if sys.platform == "darwin":
        try:
            env = {**os.environ, "LC_ALL": "C", "TZ": "UTC"}
            done = subprocess.run(
                ["ps", "-p", str(pid), "-o", "state=,lstart="],
                capture_output=True, text=True, timeout=2.0, env=env,
            )
            if done.returncode != 0 or not done.stdout.strip():
                return None
            parts = done.stdout.strip().split(None, 1)
            if len(parts) != 2:
                return None
            is_z = parts[0].startswith("Z")
            return f"darwin:{parts[1].strip()}" if (is_z if zombie else not is_z) else None
        except (OSError, subprocess.SubprocessError):
            return None
    return None


def read_process_create_time(pid: int, *, proc: Any = None) -> str | None:
    """Return kernel-verified creation-time identity for live ``pid`` (Windows/Linux/macOS), or None."""
    if type(pid) is not int or pid <= 0:
        return None
    if is_native_win32():
        raw_h = getattr(proc, "_handle", None) if proc is not None else None
        if raw_h is not None:
            return win32_handle_creation_time(int(raw_h))
        k32 = _win32_apis()[0]
        h = k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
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
    if type(pid) is not int or pid <= 0 or is_native_win32():
        return None
    return _read_posix_create_time(pid, zombie=True)


def verify_posix_process_group(proc: Any) -> int:
    """Verify ``proc`` is unreaped and leads its own POSIX process group (not the daemon's)."""
    if getattr(proc, "returncode", None) is not None:
        raise RuntimeError("process_already_reaped")
    pid = getattr(proc, "pid", None)
    if type(pid) is not int or pid <= 0 or not hasattr(os, "getpgid") or not hasattr(os, "killpg"):
        raise RuntimeError("process_group_required")
    try:
        pgid = os.getpgid(pid)
    except OSError as exc:
        raise RuntimeError("process_group_required") from exc
    if pgid != pid or (hasattr(os, "getpgrp") and pgid == os.getpgrp()):
        raise RuntimeError("process_group_required")
    return pgid


def posix_leader_exited_nowait(proc: Any) -> bool | str:
    """Optional non-reaping zombie probe via ``os.waitid(WNOWAIT)`` (or Darwin ``ps`` fallback)."""
    waitid = getattr(os, "waitid", None)
    p_pid = getattr(os, "P_PID", None)
    wexited = getattr(os, "WEXITED", None)
    wnohang = getattr(os, "WNOHANG", None)
    wnowait = getattr(os, "WNOWAIT", None)
    pid = getattr(proc, "pid", None)
    if type(pid) is not int or pid <= 0:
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
        try:
            done = subprocess.run(
                ["ps", "-p", str(pid), "-o", "state="],
                capture_output=True, text=True, timeout=1.0, env={**os.environ, "LC_ALL": "C"},
            )
            if done.returncode != 0 or not done.stdout.strip():
                return _WAITID_UNAVAILABLE
            return done.stdout.strip().startswith("Z")
        except (OSError, subprocess.SubprocessError):
            return _WAITID_UNAVAILABLE
    return _WAITID_UNAVAILABLE


class IsolatedProcess:
    """Process launched atomically inside OS tree isolation (Win32 Job Object or POSIX process group)."""

    def __init__(
        self,
        *,
        process: subprocess.Popen[Any],
        job_handle: int | None,
        pgid: int | None,
        create_time: str | None = None,
        job_name: str | None = None,
        _sentinel: object,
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

    def claim(self) -> tuple[subprocess.Popen[Any], int | None, int | None]:
        """Atomically transfer OS isolation ownership once to ``CrossOSKillTree``."""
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
        if job is not None:
            with contextlib.suppress(OSError):
                terminate_win32_job(job)
            close_win32_job(job)
        elif self.pgid is not None and self.process.returncode is None and hasattr(os, "killpg"):
            with contextlib.suppress(OSError):
                os.killpg(self.pgid, getattr(signal, "SIGKILL", 9))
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
    si = subprocess.STARTUPINFO()
    if old_si is not None:
        si.dwFlags = old_si.dwFlags
        si.hStdInput = old_si.hStdInput
        si.hStdOutput = old_si.hStdOutput
        si.hStdError = old_si.hStdError
        si.wShowWindow = old_si.wShowWindow
        old_attr = getattr(old_si, "lpAttributeList", None)
        if isinstance(old_attr, dict):
            si.lpAttributeList = dict(old_attr)
    attr = dict(getattr(si, "lpAttributeList", None) or {})
    hlist = list(attr.get("handle_list") or ())
    hlist.append(int(handle_val))
    attr["handle_list"] = hlist
    si.lpAttributeList = attr
    return si


def spawn_isolated_process(cmd: Any, **popen_kwargs: Any) -> IsolatedProcess:
    """Spawn a subprocess atomically inside a Win32 Job Object (Windows) or process group (POSIX)."""
    if is_native_win32():
        k32, ntdll, ctypes, wintypes = _win32_apis()[:4]
        job, job_name = _win32_create_named_job()
        kwargs = dict(popen_kwargs)
        kwargs["creationflags"] = int(kwargs.get("creationflags", 0)) | _CREATE_SUSPENDED
        proc: subprocess.Popen[Any] | None = None
        query_h = wintypes.HANDLE()
        cur_proc = k32.GetCurrentProcess()
        try:
            # Duplicate a strictly read-only JOB_OBJECT_QUERY handle into the leader so the
            # named Job stays openable via OpenJobObjectW across daemon restarts and crashes.
            if not k32.DuplicateHandle(cur_proc, job, cur_proc, ctypes.byref(query_h), _JOB_OBJECT_QUERY, True, 0):
                raise OSError(ctypes.get_last_error(), "DuplicateHandle failed")
            try:
                kwargs["startupinfo"] = _win32_clone_startupinfo_with_handle(kwargs.get("startupinfo"), int(query_h.value))
                kwargs["close_fds"] = True
                proc = subprocess.Popen(cmd, **kwargs)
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
        kwargs = dict(popen_kwargs)
        kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **kwargs)
        try:
            pgid = verify_posix_process_group(proc)
            ct = read_process_create_time(proc.pid)
        except BaseException:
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
    "IsolatedProcess",
    "_WAITID_ECHILD",
    "_WAITID_UNAVAILABLE",
    "_win32_apis",
    "close_proc_pipes",
    "close_win32_job",
    "linux_boot_id",
    "linux_pgroup_has_verified_descendant",
    "open_win32_job",
    "parse_linux_create_time",
    "posix_leader_exited_nowait",
    "read_process_create_time",
    "read_process_zombie_create_time",
    "spawn_isolated_process",
    "terminate_win32_job",
    "verify_posix_process_group",
    "win32_handle_creation_ticks",
    "win32_handle_creation_time",
    "win32_handle_exit_code",
    "win32_job_active_processes",
    "win32_job_member_identities",
    "win32_open_verified_job_leader",
    "win32_open_verified_tree_handles",
]
