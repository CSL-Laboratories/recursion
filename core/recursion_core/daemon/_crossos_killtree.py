"""Real cross-OS process-tree stop, restart adoption, and exit detection for ``CrossOSDaemonRuntime``.

* Uses ``_crossos_proc`` for native Win32 Job Objects / verified tree handles and POSIX process
  groups / Linux boot-ID identity.
* ``stop_requested`` on ``TrackedRun`` prevents natural-exit polling from racing with ``run.stop``.
* Owned POSIX leaders are never signalled after reaping; adopted POSIX groups re-verify kernel
  identity (and same-boot descendants) before every signal.
* Bare unmanaged PIDs are NEVER signalled or tracked as kill targets.
"""

from __future__ import annotations

import contextlib
import os
import signal
import sys
import threading
import time
from collections.abc import Callable
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN
from ._in_process_launcher import in_process_confirm, in_process_request_stop, in_process_run_id

_PUBLIC_PROC_EXPORTS = (
    "IsolatedProcess", "close_win32_job", "read_process_create_time",
    "spawn_isolated_process", "terminate_win32_job", "verify_posix_process_group",
)
_PROC_EXPORTS = frozenset((
    *_PUBLIC_PROC_EXPORTS, "_WAITID_ECHILD", "_WAITID_UNAVAILABLE", "_win32_apis",
    "darwin_pgroup_has_no_live_members", "darwin_pgroup_has_verified_descendant",
    "darwin_pgroup_session_matches", "linux_pgroup_session_matches",
    "linux_pgroup_has_live_members", "linux_pgroup_has_verified_descendant", "_posix_leader_exited_nowait",
    "pgroup_signalable", "read_process_zombie_create_time", "win32_handle_exit_code", "_win32_job_active_processes", "win32_job_member_identities",
))
_proc = sys.modules[__name__]  # Resolve through the module to honor patched process helpers.

def __dir__(): return sorted(set(globals()) | _PROC_EXPORTS)

def __getattr__(name):
    if name not in _PROC_EXPORTS:
        raise AttributeError(name)
    from . import _crossos_proc
    key = name[1:] if name in ("_posix_leader_exited_nowait", "_win32_job_active_processes") else name
    return globals().setdefault(name, getattr(_crossos_proc, key))

_MAX_TRACKED_RUNS = 4096
_ASYNC_STOP_ESCALATE_S = 0.25
_MAX_CONFIRM_S = 3600.0  # An infinite window would never return while the tree lives.
_SIGKILL = getattr(signal, "SIGKILL", 9)

_FACTORY = object()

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
    try:
        os.killpg(pgid, 0)
        return False
    except ProcessLookupError:
        return True
    except OSError:
        return False

def _posix_pgroup_alive(pgid: int) -> bool | None:
    if not _proc.pgroup_signalable(pgid):
        return None
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        if sys.platform == "darwin":
            uid = os.geteuid() if hasattr(os, "geteuid") else None
            if _proc.darwin_pgroup_has_no_live_members(pgid, expected_uid=uid) or _posix_killpg_zero_gone(pgid):
                return False
        return True
    except OSError:
        return None
    if sys.platform.startswith("linux"):
        live = _proc.linux_pgroup_has_live_members(pgid)
        if live is False:
            return False
        if live is None and _posix_killpg_zero_gone(pgid):
            return False
    elif sys.platform == "darwin":
        uid = os.geteuid() if hasattr(os, "geteuid") else None
        if _proc.darwin_pgroup_has_no_live_members(pgid, expected_uid=uid) or _posix_killpg_zero_gone(pgid):
            return False
    return True

def _posix_killpg(pgid: int, sig: int) -> bool:
    """Deliver ``sig`` to ``pgid``; returns True if delivered, group gone, or Darwin zombie-only."""
    if not _proc.pgroup_signalable(pgid):
        return False
    try:
        os.killpg(pgid, sig)
        return True
    except ProcessLookupError:
        return True
    except PermissionError:
        if sys.platform == "darwin":
            uid = os.geteuid() if hasattr(os, "geteuid") else None
            return _proc.darwin_pgroup_has_no_live_members(pgid, expected_uid=uid) or _posix_killpg_zero_gone(pgid)
        return False
    except OSError:
        return False

def _adopted_posix_matches(entry: TrackedRun) -> tuple[bool, bool]:
    """Return ``(matches, gone)`` for an adopted POSIX process group leader."""
    if entry.pgid is None or not entry.create_time:
        return False, False
    cur = _proc.read_process_create_time(entry.pgid)
    if cur is not None:
        if cur != entry.create_time:
            return False, False
        with contextlib.suppress(OSError):
            return os.getpgid(entry.pgid) == entry.pgid, False
    # A recycled zombie leader rules out the entire group, even after a verified stop.
    zombie = _proc.read_process_zombie_create_time(entry.pgid)
    return False, zombie is None or zombie == entry.create_time

def _adopted_posix_zombie_matches(entry: TrackedRun) -> bool:
    """True when ``entry.pgid`` is a zombie (``Z``) whose kernel identity and pgid still match."""
    if entry.pgid is None or not entry.create_time:
        return False
    z_ct = _proc.read_process_zombie_create_time(entry.pgid)
    if z_ct is None or z_ct != entry.create_time:
        return False
    try:
        return os.getpgid(entry.pgid) == entry.pgid
    except OSError:
        return False

def _reap_own_posix_zombie(entry: TrackedRun) -> bool:
    """Non-blocking reap ONLY for a verified own-child zombie leader (no-op for reparented children)."""
    wnohang = getattr(os, "WNOHANG", None)
    if (entry.pgid is None or not entry.create_time or entry.leader_reaped
            or os.name == "nt" or wnohang is None or not hasattr(os, "waitpid")):
        return False
    z_ct = _proc.read_process_zombie_create_time(entry.pgid)
    if z_ct != entry.create_time:
        if z_ct is not None or not entry.stop_verified_group:
            return False
        try:
            if os.getpgid(entry.pgid) != entry.pgid:
                return False
        except OSError:
            return False
    try:
        wpid, status = os.waitpid(entry.pgid, wnohang)
    except (ChildProcessError, OSError):
        return False
    if wpid == entry.pgid:
        entry.leader_reaped = True
        if entry.exit_code is None and hasattr(os, "waitstatus_to_exitcode"):
            with contextlib.suppress(ValueError):
                entry.exit_code = int(os.waitstatus_to_exitcode(status))
        return True
    return False

def _posix_pgroup_session_ok(pgid: int) -> bool | None:
    if sys.platform.startswith("linux"):
        return _proc.linux_pgroup_session_matches(pgid)
    if sys.platform == "darwin":
        return _proc.darwin_pgroup_session_matches(pgid)
    return None

def _adopted_posix_can_signal_descendants(entry: TrackedRun) -> bool:
    """True when verified descendants still pin the original process group."""
    pgid, members = entry.pgid, entry.adopted_posix_members or None
    if pgid is None:
        return False
    if entry.stop_verified_group and _posix_pgroup_session_ok(pgid) is False:
        return False
    if members or not entry.stop_verified_group:
        verified = _proc.linux_pgroup_has_verified_descendant(pgid, entry.create_time, member_pids=members)
        if not verified and sys.platform == "darwin":
            verified = _proc.darwin_pgroup_has_verified_descendant(pgid, entry.create_time, member_pids=members)
        if not verified:
            return False
    return not entry.stop_verified_group or _posix_pgroup_alive(pgid) is True

def _terminate_tree(entry: TrackedRun, *, force: bool) -> None:
    if (terminate_fn := entry.terminate_fn) is not None:  # A concurrent finalize clears the field.
        terminate_fn()
        return
    with entry.io_lock:
        if entry.confirmed_empty:
            return
        if entry.job_handle is not None and not entry.crash_unverified_tree:
            _proc.terminate_win32_job(entry.job_handle)
            return
        if entry.adopted_win32_handles:
            if entry.job_handle is not None:
                with contextlib.suppress(OSError):
                    _proc.terminate_win32_job(entry.job_handle)
            k32, _ntdll, ctypes = _proc._win32_apis()[:3]
            failed = None
            for h in entry.adopted_win32_handles:
                if _proc.win32_handle_exit_code(h)[0] is not False and not k32.TerminateProcess(h, 1):
                    code = ctypes.get_last_error()
                    if _proc.win32_handle_exit_code(h)[0] is not False:
                        failed = OSError(code, "TerminateProcess failed")
            if failed is not None:  # Only after every other member was told to end.
                raise failed
            return
        if entry.job_handle is not None:
            _proc.terminate_win32_job(entry.job_handle)
            return
        if entry.pgid is not None:
            sig = _SIGKILL if force else signal.SIGTERM
            if entry.adopted_posix:
                matches, gone = _adopted_posix_matches(entry)
                if gone:
                    if _posix_pgroup_alive(entry.pgid) is False:
                        return
                    matches = _adopted_posix_can_signal_descendants(entry) or _adopted_posix_zombie_matches(entry)
                if not matches:
                    raise LookupError(f"adopted_pid_mismatch:{entry.cgroup}")
                entry.stop_verified_group = True
            elif entry.leader_reaped:
                if _posix_pgroup_alive(entry.pgid) is False:
                    return
                raise LookupError(f"leader_reaped:{entry.cgroup}")
            elif entry.process is None or entry.process.returncode is not None:
                raise LookupError(f"leader_reaped_externally:{entry.cgroup}")
            if not _posix_killpg(entry.pgid, sig):
                raise PermissionError(f"killpg_failed:{entry.pgid}")
            return
    raise LookupError(f"untracked_cgroup:{entry.cgroup}")


def _win32_or_cb_alive(entry: TrackedRun) -> bool | None:
    if (is_alive_fn := entry.is_alive_fn) is not None:  # A concurrent finalize clears the field.
        alive = is_alive_fn()
        return None if alive is None else bool(alive)  # None is "cannot tell", never "gone".
    with entry.io_lock:
        if entry.adopted_win32_handles:
            any_active = False
            any_unknown = False
            for h in entry.adopted_win32_handles:
                active, rc = _proc.win32_handle_exit_code(h)
                if active is None:
                    any_unknown = True
                elif active:
                    any_active = True
                elif h == entry.adopted_leader_handle and rc is not None and entry.exit_code is None:
                    entry.exit_code = rc
            job_active = _proc._win32_job_active_processes(entry.job_handle) if entry.job_handle is not None else 0
            if job_active is None:
                return None
            if any_active or job_active > 0:
                return True
            if any_unknown:
                return None
            return False
        if entry.job_handle is not None:
            active = _proc._win32_job_active_processes(entry.job_handle)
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


class CrossOSKillTree:
    """Real cross-OS process-tree stop, adoption & empty-tree verifier matching ``ControlAPI``'s ``KillTree``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, TrackedRun] = {}
        self._cgroup_owners: dict[str, str] = {}
        self._natural_exit_cb: Callable[[str, str, int | None], None] | None = None
        self._unverified_exit_cb: Callable[[str, str], None] | None = None
        self._daemon = None

    def set_daemon(self, daemon) -> None:
        self._daemon = daemon

    def reserve_cgroup_owner(self, cgroup: str, run_id: str) -> None:
        """Reserve ``cgroup`` permanently for ``run_id`` (seeded on startup from all durable runs)."""
        if not cgroup or not run_id:
            return
        with self._lock:
            self._cgroup_owners.setdefault(cgroup, run_id)

    def is_retired_cgroup(self, cgroup: str, run_id: str) -> bool:
        """True when ``cgroup`` belongs to a different run that is no longer active."""
        with self._lock:
            owner = self._cgroup_owners.get(cgroup)
            if owner is None or owner == run_id:
                return False
            existing = self._runs.get(cgroup)
            return existing is None or existing.confirmed_empty

    def set_natural_exit_callback(self, cb: Callable[[str, str, int | None], None] | None) -> None:
        with self._lock:
            self._natural_exit_cb = cb

    def set_unverified_exit_callback(self, cb: Callable[[str, str], None] | None) -> None:
        with self._lock:
            self._unverified_exit_cb = cb

    def snapshot_win32_members(self) -> dict[str, list[tuple[int, str]] | None]:
        """Snapshot complete ``[(pid, create_time), ...]`` inside every verified Win32 Job (None if incomplete)."""
        with self._lock:
            entries = [e for e in self._runs.values()
                       if not e.confirmed_empty and not e.crash_unverified_tree and e.job_handle is not None]
        out: dict[str, list[tuple[int, str]] | None] = {}
        for entry in entries:
            with entry.io_lock:
                if entry.confirmed_empty or entry.crash_unverified_tree or entry.job_handle is None:
                    continue
                members = _proc.win32_job_member_identities(entry.job_handle)
            out[entry.run_id] = members
        return out

    def _try_prune_posix(self, entry: TrackedRun) -> bool:
        """Finalize a self-exited POSIX run without ever stranding descendants or signalling recycled pgids."""
        finalize = False
        with entry.io_lock:
            if entry.confirmed_empty or entry.stop_requested or entry.pgid is None:
                return False
            if entry.adopted_posix:
                matches, gone = _adopted_posix_matches(entry)
                if not matches and gone:
                    if _adopted_posix_zombie_matches(entry):
                        if not entry.escalated and _posix_killpg(entry.pgid, _SIGKILL):
                            entry.escalated = True
                        if entry.escalated:
                            _reap_own_posix_zombie(entry)
                    finalize = _posix_pgroup_alive(entry.pgid) is False
            elif entry.leader_reaped:
                finalize = _posix_pgroup_alive(entry.pgid) is False
            elif entry.process is not None:
                if entry.process.returncode is not None:
                    if entry.exit_code is None:
                        entry.exit_code = int(entry.process.returncode)
                    if _posix_pgroup_alive(entry.pgid) is False:
                        finalize = True
                else:
                    exited = _proc._posix_leader_exited_nowait(entry.process)
                    if exited is True:
                        if not entry.escalated and _posix_killpg(entry.pgid, _SIGKILL):
                            entry.escalated = True
                        if entry.escalated:
                            rc = entry.process.poll()
                            if rc is not None:
                                entry.exit_code = int(rc)
                                entry.leader_reaped = True
                                if _posix_pgroup_alive(entry.pgid) is False:
                                    finalize = True
                    elif exited == _proc._WAITID_ECHILD:
                        if _posix_pgroup_alive(entry.pgid) is False:
                            finalize = True
        return self._finalize_empty(entry, skip_if_stop_requested=True) if finalize else False

    def _emit_natural_exit(self, entry: TrackedRun, rc: int | None) -> None:
        with self._lock:
            cb = self._natural_exit_cb
        if cb is not None:
            with contextlib.suppress(Exception):
                cb(entry.run_id, entry.cgroup, rc)

    def _emit_unverified_exit(self, entry: TrackedRun) -> None:
        with self._lock:
            cb = self._unverified_exit_cb
        if cb is not None:
            with contextlib.suppress(Exception):
                cb(entry.run_id, entry.cgroup)

    def poll_entry_exit(self, entry: TrackedRun) -> tuple[bool, int | None]:
        """Check whether ``entry`` exited naturally; finalize and notify callback once (skips stopped runs)."""
        if entry.confirmed_empty or entry.stop_requested or entry.is_alive_fn is not None:
            return False, None
        if entry.crash_unverified_tree:
            if not entry.unknown_reported and _win32_or_cb_alive(entry) is False:
                with entry.io_lock:
                    if entry.stop_requested or entry.unknown_reported:
                        return False, None
                    entry.unknown_reported = True
                self._emit_unverified_exit(entry)
            return False, None
        if entry.job_handle is not None or entry.adopted_win32_handles:
            if _win32_or_cb_alive(entry) is False:
                with entry.io_lock:
                    if entry.stop_requested:
                        return False, None
                    rc = entry.exit_code
                if self._finalize_empty(entry, skip_if_stop_requested=True):
                    self._emit_natural_exit(entry, rc)
                    return True, rc
            return False, None
        if entry.pgid is not None and self._try_prune_posix(entry):
            rc = entry.exit_code
            self._emit_natural_exit(entry, rc)
            return True, rc
        return False, None

    def poll_natural_exit(self, cgroup: str) -> tuple[bool, int | None]:
        with self._lock:
            entry = self._runs.get(cgroup)
        return self.poll_entry_exit(entry) if entry is not None else (False, None)

    def poll_all_natural_exits(self) -> list[tuple[str, str, int | None]]:
        """Check all active non-stopping OS-managed runs and return those that exited naturally."""
        with self._lock:
            candidates = [e for e in self._runs.values()
                          if not e.confirmed_empty and not e.stop_requested and e.is_alive_fn is None]
        exited: list[tuple[str, str, int | None]] = []
        for entry in candidates:
            with contextlib.suppress(Exception):  # One broken handle must not hide the runs after it.
                done, rc = self.poll_entry_exit(entry)
                if done:
                    exited.append((entry.run_id, entry.cgroup, rc))
        return exited

    def prune_exited(self) -> int:
        """Finalize runs whose OS process tree exited naturally (macOS 3.12 without waitid/ps stays pinned)."""
        return len(self.poll_all_natural_exits())

    def poll_pending_stop_entry(self, entry: TrackedRun) -> tuple[bool, int | None]:
        """Non-blocking single-step confirmation for a pending stop (escalating live leaders past deadline)."""
        with self._lock:
            if not entry.stop_requested or entry.confirm_in_flight > 0:
                return False, None
            if entry.confirmed_empty:
                return True, entry.exit_code
            escalate_at = entry.stop_escalate_at
        if entry.crash_unverified_tree:
            return False, None
        due_escalate = (not entry.escalated) and escalate_at is not None and time.monotonic() >= escalate_at
        if entry.is_alive_fn is not None:
            try:
                if _win32_or_cb_alive(entry) is not False:
                    return False, None
            except Exception:  # noqa: BLE001
                return False, None
            self._finalize_empty(entry, skip_if_stop_requested=False)
            return True, None
        if entry.job_handle is not None or entry.adopted_win32_handles:
            if due_escalate:
                try:
                    _terminate_tree(entry, force=True)
                    entry.escalated = True
                except (LookupError, OSError):
                    pass
            if _win32_or_cb_alive(entry) is False:
                with entry.io_lock:
                    rc = entry.exit_code
                self._finalize_empty(entry, skip_if_stop_requested=False)
                return True, rc
            return False, None
        if entry.pgid is not None:
            finalize = False
            with entry.io_lock:
                if entry.confirmed_empty:
                    return True, entry.exit_code
                if entry.adopted_posix:
                    matches, gone = _adopted_posix_matches(entry)
                    if matches:
                        entry.stop_verified_group = True
                        if due_escalate and not entry.escalated and _posix_killpg(entry.pgid, _SIGKILL):
                            entry.escalated = True
                    elif gone:
                        if not entry.escalated and (
                            _adopted_posix_can_signal_descendants(entry) or _adopted_posix_zombie_matches(entry)
                        ):
                            if _posix_killpg(entry.pgid, _SIGKILL):
                                entry.escalated = True
                        if entry.escalated:
                            _reap_own_posix_zombie(entry)
                        finalize = _posix_pgroup_alive(entry.pgid) is False
                elif entry.leader_reaped or entry.process is None or entry.process.returncode is not None:
                    if entry.exit_code is None and entry.process is not None and entry.process.returncode is not None:
                        entry.exit_code = int(entry.process.returncode)
                    finalize = _posix_pgroup_alive(entry.pgid) is False
                elif (exited := _proc._posix_leader_exited_nowait(entry.process)) == _proc._WAITID_ECHILD:
                    # Reaped elsewhere: the ID is not ours to signal, but an absent group is still a proof.
                    finalize = _posix_pgroup_alive(entry.pgid) is False
                else:
                    if not entry.escalated and (exited is True or due_escalate):
                        if _posix_killpg(entry.pgid, _SIGKILL):
                            entry.escalated = True
                    if entry.escalated:
                        rc = entry.process.poll()
                        if rc is not None:
                            entry.exit_code = int(rc)
                            entry.leader_reaped = True
                            if _posix_pgroup_alive(entry.pgid) is False:
                                finalize = True
                rc_out = entry.exit_code
            if finalize:
                self._finalize_empty(entry, skip_if_stop_requested=False)
                return True, rc_out
        return False, None

    def poll_pending_stop(self, cgroup: str) -> tuple[bool, int | None]:
        if in_process_run_id(cgroup) is not None:
            return in_process_confirm(self._daemon, cgroup, 0.0) == EMPTY, None
        with self._lock:
            entry = self._runs.get(cgroup)
        return self.poll_pending_stop_entry(entry) if entry is not None else (False, None)

    def has_active_os_runs(self) -> bool:
        with self._lock:
            return any(
                not e.confirmed_empty
                and not (e.crash_unverified_tree and e.unknown_reported)
                and (
                    (e.stop_requested and not e.crash_unverified_tree and e.confirm_in_flight == 0)
                    or (
                        not e.stop_requested
                        and e.is_alive_fn is None
                        and (e.job_handle is not None or e.adopted_win32_handles or e.pgid is not None)
                    )
                )
                for e in self._runs.values()
            )

    def register(self, entry: TrackedRun) -> None:
        with self._lock:
            need_prune = len(self._runs) >= _MAX_TRACKED_RUNS
        if need_prune:
            self.prune_exited()
        with self._lock:
            owner = self._cgroup_owners.get(entry.cgroup)
            if owner is not None and owner != entry.run_id:
                raise ValueError(f"duplicate_cgroup:{entry.cgroup}")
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
            self._cgroup_owners[entry.cgroup] = entry.run_id
            self._runs[entry.cgroup] = entry

    def unregister(self, cgroup: str, *, run_id: str | None = None) -> None:
        """Remove a failed-launch registration so its cgroup name is not stranded."""
        with self._lock:
            entry = self._runs.get(cgroup)
            if entry is not None and (run_id is None or entry.run_id == run_id):
                self._runs.pop(cgroup, None)
            owner = self._cgroup_owners.get(cgroup)
            if owner is not None and (run_id is None or owner == run_id):
                self._cgroup_owners.pop(cgroup, None)

    def _finalize_empty(self, entry: TrackedRun, *, skip_if_stop_requested: bool = False) -> bool:
        with self._lock:
            if entry.confirmed_empty or (skip_if_stop_requested and entry.stop_requested):
                return False
            entry.confirmed_empty = True
            on_exit, entry.on_exit = entry.on_exit, None
            entry.terminate_fn, entry.is_alive_fn = None, None
        with entry.io_lock:
            job, entry.job_handle = entry.job_handle, None
            handles, entry.adopted_win32_handles = list(entry.adopted_win32_handles), []
            entry.adopted_leader_handle = None
            try:
                if entry.capture_stdout:
                    from ._crossos_daemon import capture_unread_stdout
                    captured = capture_unread_stdout(entry.process)
                    if not entry.stop_requested:
                        entry.stdout_bytes = captured
            finally:
                entry.process = None
                for h in filter(None, (job, *handles)):
                    _proc.close_win32_job(h)
        if on_exit is not None:
            with contextlib.suppress(Exception):
                on_exit()
        return True

    def close(self) -> None:
        """Release held OS handles on daemon shutdown without stopping surviving process trees."""
        with self._lock:
            entries = list(self._runs.values())
        for entry in entries:
            with entry.io_lock:
                job, entry.job_handle = entry.job_handle, None
                handles, entry.adopted_win32_handles = list(entry.adopted_win32_handles), []
                entry.adopted_leader_handle = None
                for h in filter(None, (job, *handles)):
                    _proc.close_win32_job(h)

    def request_stop(self, cgroup: str) -> None:
        if in_process_run_id(cgroup) is not None:
            in_process_request_stop(self._daemon, cgroup)
            return
        with self._lock:
            entry = self._runs.get(cgroup)
            if entry is None:
                raise LookupError(f"untracked_cgroup:{cgroup}")
            if entry.confirmed_empty:
                return
            entry.stop_requested = True
            if entry.stop_escalate_at is None:
                entry.stop_escalate_at = time.monotonic() + _ASYNC_STOP_ESCALATE_S
        with entry.io_lock:
            entry.stop_requested = True
        _terminate_tree(entry, force=False)

    def _confirm_adopted_posix(self, entry: TrackedRun, deadline: float, escalate_at: float) -> str:
        while True:
            finalize = False
            with entry.io_lock:
                if entry.confirmed_empty:
                    return EMPTY
                if entry.pgid is None:
                    return UNKNOWN
                matches, gone = _adopted_posix_matches(entry)
                if matches:
                    entry.stop_verified_group = True
                    if not entry.escalated and time.monotonic() >= escalate_at:
                        if _posix_killpg(entry.pgid, _SIGKILL):
                            entry.escalated = True
                elif gone:
                    if not entry.escalated and (
                        _adopted_posix_can_signal_descendants(entry) or _adopted_posix_zombie_matches(entry)
                    ):
                        if _posix_killpg(entry.pgid, _SIGKILL):
                            entry.escalated = True
                    if entry.escalated:
                        _reap_own_posix_zombie(entry)
                    group_alive = _posix_pgroup_alive(entry.pgid)
                    if group_alive is False:
                        if entry.stop_verified_group:
                            _reap_own_posix_zombie(entry)
                        finalize = True
                    elif group_alive is None:
                        return UNKNOWN
                else:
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

    def _confirm_posix(self, entry: TrackedRun, deadline: float, escalate_at: float) -> str:
        if entry.adopted_posix:
            return self._confirm_adopted_posix(entry, deadline, escalate_at)
        while True:
            finalize = False
            with entry.io_lock:
                if entry.confirmed_empty:
                    return EMPTY
                if entry.pgid is None:
                    return UNKNOWN
                if entry.leader_reaped:
                    group_alive = _posix_pgroup_alive(entry.pgid)
                    if group_alive is False:
                        finalize = True
                    elif group_alive is None:
                        return UNKNOWN
                else:
                    if entry.process is None or entry.process.returncode is not None:
                        return UNKNOWN
                    if not entry.escalated:
                        exited = _proc._posix_leader_exited_nowait(entry.process)
                        if exited == _proc._WAITID_ECHILD:
                            return UNKNOWN
                        if exited is True or time.monotonic() >= escalate_at:
                            if _posix_killpg(entry.pgid, _SIGKILL):
                                entry.escalated = True
                    if entry.escalated:
                        rc = entry.process.poll()
                        if rc is not None:
                            entry.exit_code = int(rc)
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
        window = min(max(0.0, float(timeout_s)), _MAX_CONFIRM_S)
        if in_process_run_id(cgroup) is not None:
            return in_process_confirm(self._daemon, cgroup, window)
        now = time.monotonic()
        deadline = now + window
        escalate_at = now + (0.05 if window <= 0.0 else min(window * 0.4, 1.0))
        async_deadline = now + _ASYNC_STOP_ESCALATE_S if window <= 0.0 else escalate_at
        with self._lock:
            entry = self._runs.get(cgroup)
            if entry is None:
                return UNKNOWN
            if entry.confirmed_empty:
                return EMPTY
            entry.confirm_in_flight += 1
            prior = entry.stop_escalate_at
            entry.stop_escalate_at = async_deadline if prior is None else min(prior, async_deadline)
        try:
            if entry.pgid is not None and entry.is_alive_fn is None:
                return self._confirm_posix(entry, deadline, escalate_at)
            while True:
                alive = _win32_or_cb_alive(entry)
                if alive is False:
                    if entry.crash_unverified_tree:
                        # Unclean Windows crash without complete Job-close snapshot: known handles exited,
                        # but cannot attest zero orphaned pre-crash descendants remain (fail closed UNKNOWN).
                        return EMPTY if entry.confirmed_empty else UNKNOWN
                    self._finalize_empty(entry)
                    return EMPTY
                if alive is None:  # Another caller's finalize sets confirmed_empty before it clears the handles.
                    return EMPTY if entry.confirmed_empty else UNKNOWN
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
                        return EMPTY if entry.confirmed_empty else UNKNOWN
                    except OSError:
                        pass
                step = min(0.02, max(0.0, deadline - now))
                proc = entry.process
                if proc is not None and proc.poll() is None and hasattr(proc, "wait"):
                    try:
                        proc.wait(timeout=step)
                    except Exception:  # noqa: BLE001
                        pass
                elif step > 0:
                    time.sleep(step)
        finally:
            with self._lock:
                entry.confirm_in_flight = max(0, entry.confirm_in_flight - 1)


__all__ = sorted(("CrossOSKillTree", "TrackedRun", *_PUBLIC_PROC_EXPORTS))
