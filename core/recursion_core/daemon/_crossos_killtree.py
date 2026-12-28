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
from ._crossos_killtree_ops import (
    TrackedRun,
    _adopted_posix_can_signal_descendants,
    _adopted_posix_matches,
    _adopted_posix_zombie_matches,
    _posix_killpg,
    _posix_killpg_zero_gone,
    _posix_pgroup_alive,
    _posix_pgroup_session_ok,
    _reap_own_posix_zombie,
    _terminate_tree,
    _win32_or_cb_alive,
)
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
    "read_process_zombie_create_time", "win32_handle_exit_code", "_win32_job_active_processes", "win32_job_member_identities",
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


class CrossOSKillTree:
    """Real cross-OS process-tree stop, adoption & empty-tree verifier matching ``ControlAPI``'s ``KillTree``."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, TrackedRun] = {}
        self._by_run_id: dict[str, TrackedRun] = {}
        self._cgroup_owners: dict[str, str] = {}
        self._escalating: set[str] = set()
        self._natural_exit_cb: Callable[[str, str, int | None], None] | None = None
        self._unverified_exit_cb: Callable[[str, str], None] | None = None
        self._daemon = None

    def set_daemon(self, daemon) -> None:
        self._daemon = daemon

    def run_id_for_cgroup(self, cgroup: str) -> str | None:
        """O(1) lookup of ``run_id`` owning ``cgroup`` (active or reserved)."""
        if not cgroup:
            return None
        with self._lock:
            entry = self._runs.get(cgroup)
            if entry is not None:
                return entry.run_id
            return self._cgroup_owners.get(cgroup)

    def entry_for(self, cgroup: str, run_id: str) -> TrackedRun | None:
        """O(1) lookup of a tracked run by ``cgroup`` or ``run_id``."""
        with self._lock:
            entry = self._runs.get(cgroup)
            if entry is not None:
                return entry
            return self._by_run_id.get(run_id)

    def _bound_cgroup_owners_locked(self) -> None:
        if len(self._cgroup_owners) < _MAX_TRACKED_RUNS:
            return
        for key in list(self._cgroup_owners):
            if len(self._cgroup_owners) < _MAX_TRACKED_RUNS:
                break
            active = self._runs.get(key)
            if active is not None and active.confirmed_empty:
                self._cgroup_owners.pop(key, None)

    def reserve_cgroup_owner(self, cgroup: str, run_id: str) -> None:
        """Reserve ``cgroup`` permanently for ``run_id`` (seeded on startup from durable runs)."""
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

    def _try_escalate_entry(self, entry: TrackedRun) -> str | None:
        """Run forced termination once at a time; mark ``escalated`` only if termination succeeded."""
        with self._lock:
            if entry.escalated or entry.confirmed_empty or entry.cgroup in self._escalating:
                return None
            self._escalating.add(entry.cgroup)
        succeeded = False
        try:
            _terminate_tree(entry, force=True)
            succeeded = True
        except LookupError:
            return UNKNOWN
        except OSError:
            return None
        finally:
            with self._lock:
                self._escalating.discard(entry.cgroup)
                if succeeded:
                    entry.escalated = True
        return None

    def _try_prune_posix(self, entry: TrackedRun) -> bool:
        """Finalize a self-exited POSIX run without ever stranding descendants or signalling recycled pgids."""
        sigkill = getattr(signal, "SIGKILL", 9)
        finalize = False
        escalated_now = False
        with entry.io_lock:
            if entry.confirmed_empty or entry.stop_requested or entry.pgid is None:
                return False
            if entry.adopted_posix:
                matches, gone = _adopted_posix_matches(entry)
                if not matches and gone:
                    if _adopted_posix_zombie_matches(entry):
                        if not entry.escalated and _posix_killpg(entry.pgid, sigkill):
                            entry.escalated = True
                            escalated_now = True
                        if entry.escalated:
                            _reap_own_posix_zombie(entry)
                    if _proc._posix_pgroup_alive(entry.pgid) is False:
                        finalize = True
            elif entry.leader_reaped:
                if _proc._posix_pgroup_alive(entry.pgid) is False:
                    finalize = True
            elif entry.process is not None:
                if entry.process.returncode is not None:
                    if entry.exit_code is None:
                        entry.exit_code = int(entry.process.returncode)
                    if _proc._posix_pgroup_alive(entry.pgid) is False:
                        finalize = True
                else:
                    exited = _proc._posix_leader_exited_nowait(entry.process)
                    if exited is True:
                        if not entry.escalated and _posix_killpg(entry.pgid, sigkill):
                            entry.escalated = True
                            escalated_now = True
                        if entry.escalated:
                            rc = entry.process.poll()
                            if rc is not None:
                                entry.exit_code = int(rc)
                                entry.leader_reaped = True
                                if _proc._posix_pgroup_alive(entry.pgid) is False:
                                    finalize = True
                    elif exited == _proc._WAITID_ECHILD:
                        if _proc._posix_pgroup_alive(entry.pgid) is False:
                            finalize = True
        if escalated_now:
            with self._lock:
                entry.escalated = True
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
            already_escalated = entry.escalated
        if entry.crash_unverified_tree:
            return False, None
        due_escalate = (not already_escalated) and escalate_at is not None and time.monotonic() >= escalate_at
        if entry.is_alive_fn is not None:
            try:
                alive = bool(entry.is_alive_fn())
            except Exception:  # noqa: BLE001
                return False, None
            if not alive:
                self._finalize_empty(entry, skip_if_stop_requested=False)
                return True, None
            return False, None
        if entry.job_handle is not None or entry.adopted_win32_handles:
            if due_escalate:
                self._try_escalate_entry(entry)
            if _win32_or_cb_alive(entry) is False:
                with entry.io_lock:
                    rc = entry.exit_code
                self._finalize_empty(entry, skip_if_stop_requested=False)
                return True, rc
            return False, None
        if entry.pgid is not None:
            sigkill = getattr(signal, "SIGKILL", 9)
            finalize = False
            escalated_now = False
            with entry.io_lock:
                if entry.confirmed_empty:
                    return True, entry.exit_code
                if entry.adopted_posix:
                    matches, gone = _adopted_posix_matches(entry)
                    if matches:
                        entry.stop_verified_group = True
                        if due_escalate and not entry.escalated and _posix_killpg(entry.pgid, sigkill):
                            entry.escalated = True
                            escalated_now = True
                    elif gone:
                        if not entry.escalated and (
                            _adopted_posix_can_signal_descendants(entry) or _adopted_posix_zombie_matches(entry)
                        ):
                            if _posix_killpg(entry.pgid, sigkill):
                                entry.escalated = True
                                escalated_now = True
                        if entry.escalated:
                            _reap_own_posix_zombie(entry)
                        if _proc._posix_pgroup_alive(entry.pgid) is False:
                            finalize = True
                elif entry.leader_reaped:
                    if _proc._posix_pgroup_alive(entry.pgid) is False:
                        finalize = True
                elif entry.process is not None and entry.process.returncode is None:
                    exited = _proc._posix_leader_exited_nowait(entry.process)
                    if exited == _proc._WAITID_ECHILD:
                        return False, None
                    if not entry.escalated and (exited is True or due_escalate):
                        if _posix_killpg(entry.pgid, sigkill):
                            entry.escalated = True
                            escalated_now = True
                    if entry.escalated:
                        rc = entry.process.poll()
                        if rc is not None:
                            entry.exit_code = int(rc)
                            entry.leader_reaped = True
                            if _proc._posix_pgroup_alive(entry.pgid) is False:
                                finalize = True
                rc_out = entry.exit_code
            if escalated_now:
                with self._lock:
                    entry.escalated = True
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
                    old = self._runs[key]
                    if old.confirmed_empty:
                        self._runs.pop(key, None)
                        if self._by_run_id.get(old.run_id) is old:
                            self._by_run_id.pop(old.run_id, None)
                        self._cgroup_owners.pop(key, None)
            if len(self._runs) >= _MAX_TRACKED_RUNS and entry.cgroup not in self._runs:
                raise RuntimeError("tracked_runs_limit_reached")
            if existing is not None and self._by_run_id.get(existing.run_id) is existing:
                self._by_run_id.pop(existing.run_id, None)
            if entry.cgroup not in self._cgroup_owners:
                self._bound_cgroup_owners_locked()
            self._cgroup_owners[entry.cgroup] = entry.run_id
            self._runs[entry.cgroup] = entry
            self._by_run_id[entry.run_id] = entry

    def unregister(self, cgroup: str, *, run_id: str | None = None) -> None:
        """Remove a failed-launch registration so its cgroup name is not stranded."""
        with self._lock:
            entry = self._runs.get(cgroup)
            if entry is not None and (run_id is None or entry.run_id == run_id):
                self._runs.pop(cgroup, None)
                if self._by_run_id.get(entry.run_id) is entry:
                    self._by_run_id.pop(entry.run_id, None)
            owner = self._cgroup_owners.get(cgroup)
            if owner is not None and (run_id is None or owner == run_id):
                self._cgroup_owners.pop(cgroup, None)

    def _finalize_empty(self, entry: TrackedRun, *, skip_if_stop_requested: bool = False) -> bool:
        with self._lock:
            if entry.confirmed_empty or (skip_if_stop_requested and entry.stop_requested):
                return False
            entry.confirmed_empty = True
            self._escalating.discard(entry.cgroup)
            on_exit, entry.on_exit = entry.on_exit, None
            entry.terminate_fn, entry.is_alive_fn = None, None
        with entry.io_lock:
            job, entry.job_handle = entry.job_handle, None
            handles, entry.adopted_win32_handles = list(entry.adopted_win32_handles), []
            entry.adopted_leader_handle = None
            if entry.capture_stdout:
                from ._crossos_daemon import capture_unread_stdout
                captured = capture_unread_stdout(entry.process)
                if not entry.stop_requested:
                    entry.stdout_bytes = captured
            entry.process = None
            if job is not None:
                _proc.close_win32_job(job)
            for h in handles:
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
                if job is not None:
                    _proc.close_win32_job(job)
                for h in handles:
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
        sigkill = getattr(signal, "SIGKILL", 9)
        while True:
            finalize = False
            escalated_now = False
            with entry.io_lock:
                if entry.confirmed_empty:
                    return EMPTY
                if entry.pgid is None:
                    return UNKNOWN
                matches, gone = _adopted_posix_matches(entry)
                if matches:
                    entry.stop_verified_group = True
                    if not entry.escalated and time.monotonic() >= escalate_at:
                        if _posix_killpg(entry.pgid, sigkill):
                            entry.escalated = True
                            escalated_now = True
                elif gone:
                    if not entry.escalated and (
                        _adopted_posix_can_signal_descendants(entry) or _adopted_posix_zombie_matches(entry)
                    ):
                        if _posix_killpg(entry.pgid, sigkill):
                            entry.escalated = True
                            escalated_now = True
                    if entry.escalated:
                        _reap_own_posix_zombie(entry)
                    group_alive = _proc._posix_pgroup_alive(entry.pgid)
                    if group_alive is False:
                        if entry.stop_verified_group:
                            _reap_own_posix_zombie(entry)
                        finalize = True
                    elif group_alive is None:
                        return UNKNOWN
                else:
                    return UNKNOWN
            if escalated_now:
                with self._lock:
                    entry.escalated = True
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
        sigkill = getattr(signal, "SIGKILL", 9)
        while True:
            finalize = False
            escalated_now = False
            with entry.io_lock:
                if entry.confirmed_empty:
                    return EMPTY
                if entry.pgid is None:
                    return UNKNOWN
                if entry.leader_reaped:
                    group_alive = _proc._posix_pgroup_alive(entry.pgid)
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
                            if _posix_killpg(entry.pgid, sigkill):
                                entry.escalated = True
                                escalated_now = True
                    if entry.escalated:
                        rc = entry.process.poll()
                        if rc is not None:
                            entry.exit_code = int(rc)
                            entry.leader_reaped = True
                            group_alive = _proc._posix_pgroup_alive(entry.pgid)
                            if group_alive is False:
                                finalize = True
                            elif group_alive is None:
                                return UNKNOWN
            if escalated_now:
                with self._lock:
                    entry.escalated = True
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
        if in_process_run_id(cgroup) is not None:
            return in_process_confirm(self._daemon, cgroup, timeout_s)
        window = max(0.0, float(timeout_s))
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
                if entry.confirmed_empty:
                    return EMPTY
                alive = _win32_or_cb_alive(entry)
                if alive is False:
                    if entry.crash_unverified_tree:
                        # Unclean Windows crash without complete Job-close snapshot: known handles exited,
                        # but cannot attest zero orphaned pre-crash descendants remain (fail closed UNKNOWN).
                        return UNKNOWN
                    self._finalize_empty(entry)
                    return EMPTY
                if alive is None:
                    return EMPTY if entry.confirmed_empty else UNKNOWN
                now = time.monotonic()
                if now >= deadline:
                    return POPULATED
                if now >= escalate_at and self._try_escalate_entry(entry) == UNKNOWN:
                    return UNKNOWN
                step = min(0.02, max(0.0, deadline - now))
                if step > 0:
                    with entry.io_lock:
                        proc = entry.process
                        still_running = proc is not None and proc.poll() is None
                    if still_running:
                        time.sleep(min(step, 0.01))
                    else:
                        time.sleep(step)
        finally:
            with self._lock:
                entry.confirm_in_flight = max(0, entry.confirm_in_flight - 1)


__all__ = sorted(("CrossOSKillTree", "TrackedRun", *_PUBLIC_PROC_EXPORTS))
