"""Real cross-OS process-tree stop and empty-tree confirmation for ``CrossOSDaemonRuntime``.

* On native Windows, ``spawn_isolated_process`` creates a Win32 Job Object, spawns the process
  with ``CREATE_SUSPENDED``, assigns ``int(proc._handle)`` to the Job BEFORE a single user
  instruction executes, and resumes it via ``ntdll.NtResumeProcess``. Every child spawned at
  startup is guaranteed inside the Job. ``request_stop`` calls ``TerminateJobObject``, and
  ``confirm`` returns ``EMPTY`` ONLY when ``QueryInformationJobObject`` reports
  ``ActiveProcesses == 0`` AND ``proc.poll() is not None``.
* On POSIX (Linux/macOS), every launched ``subprocess.Popen`` MUST be unreaped and lead its
  own process group (``os.getpgid(proc.pid) == proc.pid != os.getpgrp()``, e.g. via
  ``spawn_isolated_process`` / ``start_new_session=True``).
  - Scope note: POSIX process-group tracking covers the run's process group (without OS
    cgroupv2, a descendant that calls ``setsid``/``setpgid`` leaves the group).
  - Strict PID-reuse guard: ``CrossOSKillTree`` is the sole reaper and NEVER sends
    ``SIGTERM`` or ``SIGKILL`` after a leader has been reaped. While the leader stays
    unreaped, its PID/PGID is kernel-pinned. ``os.waitid(..., WEXITED | WNOHANG | WNOWAIT)``
    (available on Linux and macOS 3.13+) is used as a fast path to detect zombie leaders early
    without reaping; on platforms without ``os.waitid`` (such as macOS Python 3.12), ``confirm``
    still delivers ``SIGKILL`` to the pinned group at ``escalate_at`` BEFORE reaping the leader
    once, followed strictly by read-only ``os.killpg(pgid, 0)`` probes until
    ``ProcessLookupError``. Externally reaped leaders fail closed without signalling.
* Bare unmanaged PIDs are NEVER signalled or tracked as kill targets.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
from recursion_core.hostos.persistence import is_native_win32

_CREATE_SUSPENDED = 0x00000004
_JOB_BASIC_ACCOUNTING_CLASS = 1
_MAX_TRACKED_RUNS = 4096
_K32_LOCK = threading.Lock()
_K32_CACHE: tuple[Any, Any, Any, Any, type] | None = None
_ISOLATED_SENTINEL = object()
_WAITID_UNAVAILABLE = "unavailable"
_WAITID_ECHILD = "echild"


@dataclass
class TrackedRun:
    run_id: str
    cgroup: str
    process: Any | None = None
    job_handle: int | None = None
    pgid: int | None = None
    terminate_fn: Callable[[], None] | None = None
    is_alive_fn: Callable[[], bool] | None = None
    on_exit: Callable[[], None] | None = None
    escalated: bool = False
    confirmed_empty: bool = False
    leader_reaped: bool = False
    io_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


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

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
        k32.AssignProcessToJobObject.restype = wintypes.BOOL
        k32.TerminateJobObject.argtypes = (wintypes.HANDLE, wintypes.UINT)
        k32.TerminateJobObject.restype = wintypes.BOOL
        k32.QueryInformationJobObject.argtypes = (
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        )
        k32.QueryInformationJobObject.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        k32.CloseHandle.restype = wintypes.BOOL

        ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        ntdll.NtResumeProcess.argtypes = (wintypes.HANDLE,)
        ntdll.NtResumeProcess.restype = ctypes.c_long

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

        _K32_CACHE = (k32, ntdll, ctypes, wintypes, _JobBasicAccounting)
        return _K32_CACHE


def _close_proc_pipes(proc: Any) -> None:
    for pipe in (getattr(proc, "stdin", None), getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
        if pipe is not None:
            with contextlib.suppress(OSError):
                pipe.close()


def close_win32_job(job_handle: int | None) -> None:
    if job_handle is None or not is_native_win32():
        return
    k32, _ntdll, _ctypes, _wintypes, _acc = _win32_apis()
    with contextlib.suppress(OSError):
        k32.CloseHandle(job_handle)


def terminate_win32_job(job_handle: int) -> None:
    k32, _ntdll, ctypes, _wintypes, _acc = _win32_apis()
    if not k32.TerminateJobObject(job_handle, 1):
        raise OSError(ctypes.get_last_error(), "TerminateJobObject failed")


def _win32_job_active_processes(job_handle: int) -> int | None:
    if not is_native_win32():
        return None
    k32, _ntdll, ctypes, wintypes, acc_cls = _win32_apis()
    acc = acc_cls()
    ret = wintypes.DWORD(0)
    if not k32.QueryInformationJobObject(
        job_handle, _JOB_BASIC_ACCOUNTING_CLASS, ctypes.byref(acc), ctypes.sizeof(acc), ctypes.byref(ret),
    ):
        return None
    return int(acc.ActiveProcesses)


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


def _posix_leader_exited_nowait(proc: Any) -> bool | str:
    """Optional non-reaping zombie probe via ``os.waitid(WNOWAIT)``.

    Returns True (zombie detected), False (still running), ``_WAITID_ECHILD`` (externally reaped),
    or ``_WAITID_UNAVAILABLE`` (e.g. macOS Python 3.12 where ``os.waitid`` is absent).
    """
    waitid = getattr(os, "waitid", None)
    p_pid = getattr(os, "P_PID", None)
    wexited = getattr(os, "WEXITED", None)
    wnohang = getattr(os, "WNOHANG", None)
    wnowait = getattr(os, "WNOWAIT", None)
    pid = getattr(proc, "pid", None)
    if (
        waitid is None or p_pid is None or wexited is None or wnohang is None or wnowait is None
        or type(pid) is not int or pid <= 0
    ):
        return _WAITID_UNAVAILABLE
    try:
        info = waitid(p_pid, pid, wexited | wnohang | wnowait)
    except ChildProcessError:
        return _WAITID_ECHILD
    except OSError:
        return _WAITID_UNAVAILABLE
    return info is not None


class IsolatedProcess:
    """Process launched atomically inside OS tree isolation (Win32 Job Object or POSIX process group)."""

    def __init__(
        self,
        *,
        process: subprocess.Popen[Any],
        job_handle: int | None,
        pgid: int | None,
        _sentinel: object,
    ) -> None:
        if _sentinel is not _ISOLATED_SENTINEL:
            raise TypeError("use spawn_isolated_process() to create IsolatedProcess")
        self.process = process
        self.pgid = pgid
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
        _close_proc_pipes(self.process)


def spawn_isolated_process(cmd: Any, **popen_kwargs: Any) -> IsolatedProcess:
    """Spawn a subprocess atomically inside a Win32 Job Object (Windows) or process group (POSIX)."""
    if is_native_win32():
        k32, ntdll, ctypes, _wintypes, _acc = _win32_apis()
        job = k32.CreateJobObjectW(None, None)
        if not job:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
        kwargs = dict(popen_kwargs)
        kwargs["creationflags"] = int(kwargs.get("creationflags", 0)) | _CREATE_SUSPENDED
        proc: subprocess.Popen[Any] | None = None
        try:
            proc = subprocess.Popen(cmd, **kwargs)
            raw_handle = getattr(proc, "_handle", None)
            if raw_handle is None:
                raise RuntimeError("process_handle_unavailable")
            if not k32.AssignProcessToJobObject(job, int(raw_handle)):
                raise OSError(ctypes.get_last_error(), "AssignProcessToJobObject failed")
            status = ntdll.NtResumeProcess(int(raw_handle))
            if status != 0:
                raise OSError(int(status), f"NtResumeProcess failed: {status:#x}")
            return IsolatedProcess(process=proc, job_handle=int(job), pgid=None, _sentinel=_ISOLATED_SENTINEL)
        except BaseException:
            with contextlib.suppress(OSError):
                terminate_win32_job(int(job))
            if proc is not None:
                with contextlib.suppress(Exception):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=1.0)
                _close_proc_pipes(proc)
            close_win32_job(int(job))
            raise
    if os.name != "nt":
        kwargs = dict(popen_kwargs)
        kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **kwargs)
        try:
            pgid = verify_posix_process_group(proc)
        except BaseException:
            with contextlib.suppress(Exception):
                if proc.returncode is None:
                    proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=1.0)
            _close_proc_pipes(proc)
            raise
        return IsolatedProcess(process=proc, job_handle=None, pgid=pgid, _sentinel=_ISOLATED_SENTINEL)
    raise RuntimeError("process_tree_isolation_unavailable")


def _posix_pgroup_alive(pgid: int) -> bool | None:
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return None


def _posix_killpg(pgid: int, sig: int) -> bool:
    """Deliver ``sig`` to ``pgid``; returns True if delivered or group gone, False on EPERM/OSError."""
    try:
        os.killpg(pgid, sig)
        return True
    except ProcessLookupError:
        return True
    except OSError:
        return False


def _terminate_tree(entry: TrackedRun, *, force: bool) -> None:
    if entry.terminate_fn is not None:
        entry.terminate_fn()
        return
    with entry.io_lock:
        if entry.confirmed_empty:
            return
        if entry.job_handle is not None:
            terminate_win32_job(entry.job_handle)
            return
        if entry.pgid is not None:
            if entry.leader_reaped:
                if _posix_pgroup_alive(entry.pgid) is False:
                    return  # Already empty; confirm will finalize without signalling.
                raise LookupError(f"leader_reaped:{entry.cgroup}")
            if entry.process is None or entry.process.returncode is not None:
                raise LookupError(f"leader_reaped_externally:{entry.cgroup}")
            sig = getattr(signal, "SIGKILL", 9) if force else signal.SIGTERM
            if not _posix_killpg(entry.pgid, sig):
                raise PermissionError(f"killpg_failed:{entry.pgid}")
            return
    raise LookupError(f"untracked_cgroup:{entry.cgroup}")


def _win32_or_cb_alive(entry: TrackedRun) -> bool | None:
    if entry.is_alive_fn is not None:
        return bool(entry.is_alive_fn())
    with entry.io_lock:
        if entry.job_handle is not None:
            active = _win32_job_active_processes(entry.job_handle)
            if active is None:
                return None
            leader_alive = entry.process.poll() is None if entry.process is not None else False
            return active > 0 or leader_alive
    return None


class CrossOSKillTree:
    """Real cross-OS process-tree stop & empty-tree verifier matching ``ControlAPI``'s ``KillTree``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, TrackedRun] = {}

    def _try_prune_posix(self, entry: TrackedRun) -> bool:
        """Finalize a self-exited POSIX run without ever stranding descendants or signalling recycled pgids."""
        sigkill = getattr(signal, "SIGKILL", 9)
        finalize = False
        with entry.io_lock:
            if entry.confirmed_empty or entry.pgid is None:
                return False
            if entry.leader_reaped:
                if _posix_pgroup_alive(entry.pgid) is False:
                    finalize = True
            elif entry.process is not None:
                if entry.process.returncode is not None:
                    # Externally reaped: NEVER signal; reclaim slot only once read-only probe sees gone.
                    if _posix_pgroup_alive(entry.pgid) is False:
                        finalize = True
                else:
                    exited = _posix_leader_exited_nowait(entry.process)
                    if exited is True:
                        # Pinned zombie detected via WNOWAIT: SIGKILL pinned pgid, reap once, then probe.
                        if not entry.escalated and _posix_killpg(entry.pgid, sigkill):
                            entry.escalated = True
                        if entry.escalated and entry.process.poll() is not None:
                            entry.leader_reaped = True
                            if _posix_pgroup_alive(entry.pgid) is False:
                                finalize = True
                    elif exited == _WAITID_ECHILD:
                        if _posix_pgroup_alive(entry.pgid) is False:
                            finalize = True
                    # When _WAITID_UNAVAILABLE (macOS Python 3.12), do NOT reap in prune: leave the
                    # zombie leader kernel-pinned so run.stop/confirm can still SIGKILL surviving children.
        if finalize:
            self._finalize_empty(entry)
            return True
        return False

    def prune_exited(self) -> int:
        """Finalize runs whose OS process tree has already exited, freeing handles/zombies/PIDs."""
        with self._lock:
            candidates = [e for e in self._runs.values() if not e.confirmed_empty and e.is_alive_fn is None]
        pruned = 0
        for entry in candidates:
            if entry.job_handle is not None:
                if _win32_or_cb_alive(entry) is False:
                    self._finalize_empty(entry)
                    pruned += 1
            elif entry.pgid is not None:
                if self._try_prune_posix(entry):
                    pruned += 1
        return pruned

    def register(self, entry: TrackedRun) -> None:
        with self._lock:
            need_prune = len(self._runs) >= _MAX_TRACKED_RUNS
        if need_prune:
            self.prune_exited()
        with self._lock:
            existing = self._runs.get(entry.cgroup)
            if existing is not None and not existing.confirmed_empty:
                raise ValueError(f"duplicate_cgroup:{entry.cgroup}")
            if len(self._runs) >= _MAX_TRACKED_RUNS:
                for key in list(self._runs):
                    if len(self._runs) < _MAX_TRACKED_RUNS:
                        break
                    if self._runs[key].confirmed_empty:
                        self._runs.pop(key, None)
            if len(self._runs) >= _MAX_TRACKED_RUNS and entry.cgroup not in self._runs:
                raise RuntimeError("tracked_runs_limit_reached")
            self._runs[entry.cgroup] = entry

    def _finalize_empty(self, entry: TrackedRun) -> None:
        with self._lock:
            if entry.confirmed_empty:
                return
            entry.confirmed_empty = True
            on_exit, entry.on_exit = entry.on_exit, None
            entry.terminate_fn = None
            entry.is_alive_fn = None
        with entry.io_lock:
            job, entry.job_handle = entry.job_handle, None
            entry.process = None
            if job is not None:
                close_win32_job(job)
        if on_exit is not None:
            with contextlib.suppress(Exception):
                on_exit()

    def close(self) -> None:
        """Release held OS Job Object handles on daemon shutdown without stopping running trees."""
        with self._lock:
            entries = list(self._runs.values())
        for entry in entries:
            with entry.io_lock:
                job, entry.job_handle = entry.job_handle, None
                if job is not None:
                    close_win32_job(job)

    def request_stop(self, cgroup: str) -> None:
        with self._lock:
            entry = self._runs.get(cgroup)
            if entry is None:
                raise LookupError(f"untracked_cgroup:{cgroup}")
            if entry.confirmed_empty:
                return
        _terminate_tree(entry, force=False)

    def _confirm_posix(self, entry: TrackedRun, deadline: float, escalate_at: float) -> str:
        sigkill = getattr(signal, "SIGKILL", 9)
        while True:
            finalize = False
            with entry.io_lock:
                if entry.confirmed_empty:
                    return EMPTY
                if entry.pgid is None:
                    return UNKNOWN
                if entry.leader_reaped:
                    # Leader already reaped (after SIGKILL or prune): read-only probe ONLY, ZERO signals!
                    group_alive = _posix_pgroup_alive(entry.pgid)
                    if group_alive is False:
                        finalize = True
                    elif group_alive is None:
                        return UNKNOWN
                else:
                    if entry.process is None or entry.process.returncode is not None:
                        return UNKNOWN  # Externally reaped: refuse to signal or falsely confirm.
                    if not entry.escalated:
                        exited = _posix_leader_exited_nowait(entry.process)
                        if exited == _WAITID_ECHILD:
                            return UNKNOWN
                        if exited is True or time.monotonic() >= escalate_at:
                            # Leader is still unreaped (alive or zombie) -> pgid is 100% kernel-pinned!
                            if _posix_killpg(entry.pgid, sigkill):
                                entry.escalated = True
                    if entry.escalated:
                        if entry.process.poll() is not None:
                            entry.leader_reaped = True
                            group_alive = _posix_pgroup_alive(entry.pgid)
                            if group_alive is False:
                                finalize = True
                            elif group_alive is None:
                                return UNKNOWN
            if finalize:
                self._finalize_empty(entry)
                return EMPTY
            now = time.monotonic()
            if now >= deadline:
                return POPULATED
            step = min(0.02, max(0.0, deadline - now))
            if step > 0:
                time.sleep(step)

    def confirm(self, cgroup: str, timeout_s: float) -> str:
        with self._lock:
            entry = self._runs.get(cgroup)
            if entry is None:
                return UNKNOWN
            if entry.confirmed_empty:
                return EMPTY
        window = max(0.0, float(timeout_s))
        now = time.monotonic()
        deadline = now + window
        escalate_at = now + (0.05 if window <= 0.0 else min(window * 0.4, 1.0))
        if entry.pgid is not None and entry.is_alive_fn is None:
            return self._confirm_posix(entry, deadline, escalate_at)
        while True:
            alive = _win32_or_cb_alive(entry)
            if alive is False:
                self._finalize_empty(entry)
                return EMPTY
            if alive is None:
                return UNKNOWN
            now = time.monotonic()
            if now >= deadline:
                return POPULATED
            do_escalate = False
            with self._lock:
                if not entry.escalated and not entry.confirmed_empty and now >= escalate_at:
                    entry.escalated = True
                    do_escalate = True
            if do_escalate:
                try:
                    _terminate_tree(entry, force=True)
                except LookupError:
                    return UNKNOWN
                except OSError:
                    pass
            step = min(0.02, max(0.0, deadline - now))
            proc = entry.process
            if proc is not None and proc.poll() is None and hasattr(proc, "wait"):
                try:
                    proc.wait(timeout=step)
                except Exception:  # noqa: BLE001 - TimeoutExpired or stub wait
                    pass
            elif step > 0:
                time.sleep(step)


__all__ = [
    "CrossOSKillTree",
    "IsolatedProcess",
    "TrackedRun",
    "close_win32_job",
    "spawn_isolated_process",
    "terminate_win32_job",
    "verify_posix_process_group",
]
