"""Process-tree helper primitives for ``CrossOSKillTree`` (Win32 Job Objects & POSIX process groups)."""

from __future__ import annotations

import contextlib
import signal
import sys as _sys_mod
import threading
from collections.abc import Callable
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

_FACTORY = object()


def _kt():
    """Resolve helpers through ``_crossos_killtree`` so test patches on that module are honored."""
    return _sys_mod.modules["recursion_core.daemon._crossos_killtree"]


class TrackedRun:
    def __init__(
        self, run_id: str, cgroup: str, process: Any | None = None, job_handle: int | None = None,
        job_name: str | None = None, adopted_win32_handles: list[int] = _FACTORY,
        adopted_leader_handle: int | None = None, crash_unverified_tree: bool = False,
        unknown_reported: bool = False, pgid: int | None = None, create_time: str | None = None,
        adopted_posix: bool = False, stop_verified_group: bool = False, stop_requested: bool = False,
        stop_escalate_at: float | None = None, terminate_fn: Callable[[], None] | None = None,
        is_alive_fn: Callable[[], bool] | None = None, on_exit: Callable[[], None] | None = None,
        escalated: bool = False, confirmed_empty: bool = False, leader_reaped: bool = False,
        confirm_in_flight: int = 0, exit_code: int | None = None, capture_stdout: bool = False,
        stdout_bytes: bytes | None = None, io_lock: threading.Lock = _FACTORY,
        adopted_posix_members: tuple[tuple[int, str], ...] = (),
    ) -> None:
        if adopted_win32_handles is _FACTORY:
            adopted_win32_handles = []
        if io_lock is _FACTORY:
            io_lock = threading.Lock()
        values = locals()
        for name in self.__slots__:
            setattr(self, name, values[name])

    __annotations__ = __init__.__annotations__.copy()
    del __annotations__["return"]
    __slots__ = __match_args__ = tuple(__annotations__)

    def __eq__(self, other):
        if type(self) is not type(other):
            return NotImplemented
        return all(getattr(self, key) == getattr(other, key) for key in self.__slots__)

    def __repr__(self):
        fields = ", ".join(f"{k}={getattr(self, k)!r}" for k in self.__slots__ if k != "io_lock")
        return f"{type(self).__qualname__}({fields})"


def _posix_killpg_zero_gone(pgid: int) -> bool:
    os_mod = _kt().os
    try:
        os_mod.killpg(pgid, 0)
        return False
    except ProcessLookupError:
        return True
    except OSError:
        return False


def _posix_pgroup_alive(pgid: int) -> bool | None:
    kt = _kt()
    os_mod, sys_mod = kt.os, kt.sys
    try:
        os_mod.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        if sys_mod.platform == "darwin":
            uid = os_mod.geteuid() if hasattr(os_mod, "geteuid") else None
            if kt.darwin_pgroup_has_no_live_members(pgid, expected_uid=uid) or _posix_killpg_zero_gone(pgid):
                return False
        return True
    except OSError:
        return None
    if sys_mod.platform.startswith("linux"):
        live = kt.linux_pgroup_has_live_members(pgid)
        if live is False:
            return False
        if live is None and _posix_killpg_zero_gone(pgid):
            return False
    elif sys_mod.platform == "darwin":
        uid = os_mod.geteuid() if hasattr(os_mod, "geteuid") else None
        if kt.darwin_pgroup_has_no_live_members(pgid, expected_uid=uid) or _posix_killpg_zero_gone(pgid):
            return False
    return True


def _posix_killpg(pgid: int, sig: int) -> bool:
    """Deliver ``sig`` to ``pgid``; returns True if delivered, group gone, or Darwin zombie-only."""
    kt = _kt()
    os_mod, sys_mod = kt.os, kt.sys
    try:
        os_mod.killpg(pgid, sig)
        return True
    except ProcessLookupError:
        return True
    except PermissionError:
        if sys_mod.platform == "darwin":
            uid = os_mod.geteuid() if hasattr(os_mod, "geteuid") else None
            return kt.darwin_pgroup_has_no_live_members(pgid, expected_uid=uid) or _posix_killpg_zero_gone(pgid)
        return False
    except OSError:
        return False


def _adopted_posix_matches(entry: TrackedRun) -> tuple[bool, bool]:
    """Return ``(matches, gone)`` for an adopted POSIX process group leader."""
    if entry.pgid is None or not entry.create_time:
        return False, False
    kt = _kt()
    cur = kt.read_process_create_time(entry.pgid)
    if cur is not None:
        if cur != entry.create_time:
            return False, False
        with contextlib.suppress(OSError):
            return kt.os.getpgid(entry.pgid) == entry.pgid, False
    # A recycled zombie leader rules out the entire group, even after a verified stop.
    zombie = kt.read_process_zombie_create_time(entry.pgid)
    return False, zombie is None or zombie == entry.create_time


def _adopted_posix_zombie_matches(entry: TrackedRun) -> bool:
    """True when ``entry.pgid`` is a zombie (``Z``) whose kernel identity and pgid still match."""
    if entry.pgid is None or not entry.create_time:
        return False
    kt = _kt()
    z_ct = kt.read_process_zombie_create_time(entry.pgid)
    if z_ct is None or z_ct != entry.create_time:
        return False
    try:
        return kt.os.getpgid(entry.pgid) == entry.pgid
    except OSError:
        return False


def _reap_own_posix_zombie(entry: TrackedRun) -> bool:
    """Non-blocking reap ONLY for a verified own-child zombie leader (no-op for reparented children)."""
    kt = _kt()
    os_mod = kt.os
    wnohang = getattr(os_mod, "WNOHANG", None)
    if (entry.pgid is None or not entry.create_time or entry.leader_reaped
            or os_mod.name == "nt" or wnohang is None or not hasattr(os_mod, "waitpid")):
        return False
    z_ct = kt.read_process_zombie_create_time(entry.pgid)
    if z_ct != entry.create_time:
        if z_ct is not None or not entry.stop_verified_group:
            return False
        try:
            if os_mod.getpgid(entry.pgid) != entry.pgid:
                return False
        except OSError:
            return False
    try:
        wpid, status = os_mod.waitpid(entry.pgid, wnohang)
    except (ChildProcessError, OSError):
        return False
    if wpid == entry.pgid:
        entry.leader_reaped = True
        if entry.exit_code is None and hasattr(os_mod, "waitstatus_to_exitcode"):
            with contextlib.suppress(ValueError):
                entry.exit_code = int(os_mod.waitstatus_to_exitcode(status))
        return True
    return False


def _posix_pgroup_session_ok(pgid: int) -> bool | None:
    kt = _kt()
    if kt.sys.platform.startswith("linux"):
        return kt.linux_pgroup_session_matches(pgid)
    if kt.sys.platform == "darwin":
        return kt.darwin_pgroup_session_matches(pgid)
    return None


def _adopted_posix_can_signal_descendants(entry: TrackedRun) -> bool:
    """True when verified descendants still pin the original process group."""
    pgid, members = entry.pgid, entry.adopted_posix_members or None
    if pgid is None:
        return False
    kt = _kt()
    if entry.stop_verified_group and _posix_pgroup_session_ok(pgid) is False:
        return False
    if members or not entry.stop_verified_group:
        verified = kt.linux_pgroup_has_verified_descendant(pgid, entry.create_time, member_pids=members)
        if not verified and kt.sys.platform == "darwin":
            verified = kt.darwin_pgroup_has_verified_descendant(pgid, entry.create_time, member_pids=members)
        if not verified:
            return False
    return not entry.stop_verified_group or kt._posix_pgroup_alive(pgid) is True


def _terminate_tree(entry: TrackedRun, *, force: bool) -> None:
    term_fn = entry.terminate_fn
    if term_fn is not None:
        term_fn()
        return
    kt = _kt()
    with entry.io_lock:
        if entry.confirmed_empty:
            return
        if entry.job_handle is not None and not entry.crash_unverified_tree:
            kt.terminate_win32_job(entry.job_handle)
            return
        if entry.adopted_win32_handles:
            if entry.job_handle is not None:
                with contextlib.suppress(OSError):
                    kt.terminate_win32_job(entry.job_handle)
            k32, _ntdll, ctypes = kt._win32_apis()[:3]
            for h in entry.adopted_win32_handles:
                active, _rc = kt.win32_handle_exit_code(h)
                if active is not False and not k32.TerminateProcess(h, 1):
                    err = ctypes.get_last_error()
                    still, _rc2 = kt.win32_handle_exit_code(h)
                    if still is not False:
                        raise OSError(err, "TerminateProcess failed")
            return
        if entry.job_handle is not None:
            kt.terminate_win32_job(entry.job_handle)
            return
        if entry.pgid is not None:
            sig = getattr(signal, "SIGKILL", 9) if force else signal.SIGTERM
            if entry.adopted_posix:
                matches, gone = _adopted_posix_matches(entry)
                if gone:
                    if kt._posix_pgroup_alive(entry.pgid) is False:
                        return
                    matches = _adopted_posix_can_signal_descendants(entry) or _adopted_posix_zombie_matches(entry)
                if not matches:
                    raise LookupError(f"adopted_pid_mismatch:{entry.cgroup}")
                entry.stop_verified_group = True
            elif entry.leader_reaped:
                if kt._posix_pgroup_alive(entry.pgid) is False:
                    return
                raise LookupError(f"leader_reaped:{entry.cgroup}")
            elif entry.process is None or entry.process.returncode is not None:
                raise LookupError(f"leader_reaped_externally:{entry.cgroup}")
            if not _posix_killpg(entry.pgid, sig):
                raise PermissionError(f"killpg_failed:{entry.pgid}")
            return
    raise LookupError(f"untracked_cgroup:{entry.cgroup}")


def _win32_or_cb_alive(entry: TrackedRun) -> bool | None:
    if entry.confirmed_empty:
        return False
    is_alive_fn = entry.is_alive_fn
    if is_alive_fn is not None:
        return bool(is_alive_fn())
    kt = _kt()
    with entry.io_lock:
        if entry.confirmed_empty:
            return False
        if entry.adopted_win32_handles:
            any_active = False
            any_unknown = False
            for h in entry.adopted_win32_handles:
                active, rc = kt.win32_handle_exit_code(h)
                if active is None:
                    any_unknown = True
                elif active:
                    any_active = True
                elif h == entry.adopted_leader_handle and rc is not None and entry.exit_code is None:
                    entry.exit_code = rc
            job_active = kt._win32_job_active_processes(entry.job_handle) if entry.job_handle is not None else 0
            if job_active is None:
                return None
            if any_active or job_active > 0:
                return True
            if any_unknown:
                return None
            return False
        if entry.job_handle is not None:
            active = kt._win32_job_active_processes(entry.job_handle)
            if active is None:
                return None
            if entry.process is not None:
                rc = entry.process.poll()
                if rc is not None and entry.exit_code is None:
                    entry.exit_code = int(rc)
                leader_alive = rc is None
            else:
                leader_alive = False
            return active > 0 or leader_alive
    return None
