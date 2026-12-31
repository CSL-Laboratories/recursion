"""Daemon observation and lifecycle contracts for native local process trees."""

from __future__ import annotations

import contextlib
import json
import os
import stat
import threading
import time
import uuid
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control._lazy_record import replace_record
from recursion_core.control.registry import EMPTY
from recursion_core.hostos.persistence import is_native_win32
from . import RUN_ID
from .control_adapter import DaemonControl
from ._crossos_linux import is_pid
from ._crossos_registry import CrossOSObservedRow, _read_field, _read_observed
from ._ephem_sqlite_flusher import _retry_close
from ._in_process_launcher import IN_PROCESS_CGROUP_PREFIX, in_process_run_id

log = lazy_logger(__name__)
_RESULT_BYTES = 65536


def _observed_row_dict(row: CrossOSObservedRow) -> dict[str, Any]:
    return {
        "state": row.state, "detail": row.detail, "unit": row.unit,
        "stop_requested": row.stop_requested, "exit_code": row.exit_code,
    }


def capture_unread_stdout(process) -> bytes | None:
    """Read at most 64 KiB already available on an owned direct child's pipe, then close owned pipes."""
    data: bytes | None = None
    pipe = getattr(process, "stdout", None)
    if pipe is not None and not getattr(pipe, "closed", True):
        try:  # A reader thread can close the pipe at any step; the owned pipes below are closed regardless.
            fd = pipe.fileno()
            if pipe.readable() and stat.S_ISFIFO(os.fstat(fd).st_mode):
                if is_native_win32():
                    import ctypes
                    import msvcrt
                    from ctypes import wintypes
                    available = wintypes.DWORD()
                    peek = ctypes.WinDLL("kernel32", use_last_error=True).PeekNamedPipe
                    peek.argtypes = (wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                     ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p)
                    peek.restype = wintypes.BOOL
                    if peek(msvcrt.get_osfhandle(fd), None, 0, None, ctypes.byref(available), None) and available.value:
                        data = os.read(fd, min(_RESULT_BYTES, available.value))
                else:
                    import select
                    if hasattr(select, "poll"):  # ``select`` refuses every descriptor from 1024 up.
                        poller = select.poll()
                        poller.register(fd, select.POLLIN)
                        ready = any(mask & select.POLLIN for _fd, mask in poller.poll(0))
                    else:
                        ready = bool(select.select([fd], [], [], 0)[0])
                    if ready:
                        data = os.read(fd, _RESULT_BYTES)
        except (OSError, ValueError):
            data = None
    for stream_name in ("stdin", "stdout", "stderr"):
        stream = getattr(process, stream_name, None)
        if stream is not None and not getattr(stream, "closed", True):
            with contextlib.suppress(OSError, ValueError):
                stream.close()
    return data


def _safe_tail(path: Path, *, tail: bool) -> bytes | None:
    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or getattr(before, "st_reparse_tag", 0):
            return None
        # O_NONBLOCK: a FIFO put here after the check above would hold this open, and its caller's lock, forever.
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                 | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (info.st_dev, info.st_ino) != (before.st_dev, before.st_ino):
                return None
            if info.st_size > _RESULT_BYTES:
                if not tail:
                    return None
                stream.seek(-_RESULT_BYTES, os.SEEK_END)
                stream.readline(_RESULT_BYTES)  # discard the partial leading line
            return stream.read(_RESULT_BYTES)
    except (OSError, ValueError):
        return None


def _json_result(raw: bytes | None, *, lines: bool) -> dict[str, Any] | None:
    for chunk in reversed(raw.splitlines() if raw and lines else [raw]):
        if not chunk:
            continue
        try:
            value = json.loads(chunk)
        except (ValueError, RecursionError):  # A deeply nested line must not hide the good line before it.
            continue
        if isinstance(value, dict):
            return value
    return None


def enrich_natural_exit_result(state_dir: Path | None, run_id: str, base_result: dict[str, Any], *,
                               stdout_bytes: bytes | None = None) -> dict[str, Any]:
    """Add bounded evidence without replacing the authoritative OS-exit result."""
    try:
        return _enriched_result(state_dir, run_id, base_result, stdout_bytes)
    except Exception:  # Optional evidence must never prevent recording the exit.
        return dict(base_result)


def _enriched_result(state_dir, run_id, base_result, stdout_bytes):
    result = dict(base_result)
    evidence = None
    if isinstance(state_dir, (str, os.PathLike)) and RUN_ID.fullmatch(run_id):
        folder = Path(state_dir) / "runs" / run_id
        try:
            safe = all(stat.S_ISDIR(p.lstat().st_mode) and not getattr(p.lstat(), "st_reparse_tag", 0)
                       for p in (Path(state_dir), folder.parent, folder))
        except OSError:
            safe = False
        if safe:
            evidence = _json_result(_safe_tail(folder / "result.json", tail=False), lines=False)
            if evidence is None:
                evidence = _json_result(_safe_tail(folder / "stdout.jsonl", tail=True), lines=True)
    if evidence is None:
        evidence = _json_result(stdout_bytes[-_RESULT_BYTES:] if stdout_bytes else None, lines=True)
    budget = _RESULT_BYTES
    for key in ("text", "assistant_claim", "cot_trace"):
        value = (evidence or {}).get(key)
        if isinstance(value, str) and key not in base_result:
            raw = value.encode("utf-8", "replace")[:budget]
            result[key] = raw.decode("utf-8", "ignore")
            budget -= len(raw)
    return result


class CrossOSDaemonRegistry:
    """Durable observation rows shared by control and in-process launchers."""

    def __init__(self, registry=None, reconciler=None) -> None:
        self._registry, self._reconciler = registry, reconciler
        self._lock = threading.RLock()
        self._in_mem: dict[str, CrossOSObservedRow] = {}
        self._pending_persist: set[str] = set()
        self._shutting_down = False
        self._shutdown_rows: dict[str, CrossOSObservedRow] = {}
        self.settle_stop = None  # Set by the daemon: finishes a stop that outlived its confirm window.

    def get(self, run_id: str) -> CrossOSObservedRow:
        if self._registry is None:
            raise KeyError(run_id)
        with self._lock:
            cached = self._in_mem.get(run_id)
            if cached is not None:
                return cached
        if self._reconciler is not None:
            self._reconciler.reconcile_run(run_id)
        if self.settle_stop is not None:
            self.settle_stop(run_id)
        return self._get_observed(run_id)

    def _get_observed(self, run_id: str) -> CrossOSObservedRow:
        row = _read_observed(self._registry, run_id)
        if row is None:
            raise KeyError(run_id)
        return row

    def all(self) -> dict[str, CrossOSObservedRow]:
        rows: dict[str, CrossOSObservedRow] = {}
        with self._lock:
            rows.update(self._in_mem)
        if self._registry is None:
            return rows
        ids = (self._registry.meta_run_ids() if callable(getattr(type(self._registry), "meta_run_ids", None))
               else self._registry.all_meta())
        for rid in ids:
            if rid not in rows:
                with contextlib.suppress(KeyError):
                    rows[rid] = self.get(rid)
        return rows

    def add(self, run_id: str, boot_id: str, *, unit: str | None = None) -> CrossOSObservedRow:
        del boot_id
        if not RUN_ID.fullmatch(run_id) or self._registry is None:
            raise ValueError("run_id")
        with self._lock:
            try:
                return self.get(run_id)
            except KeyError:
                group = unit or f"{IN_PROCESS_CGROUP_PREFIX}recursion-run-{run_id}.service"
                row = CrossOSObservedRow("starting", "", group)
                if in_process_run_id(group) is not None:
                    self._in_mem[run_id] = row
                else:
                    self._registry.save_process_meta(run_id, pid=None, process_create_time=None, pgid=None,
                                                     cgroup=group, observed=_observed_row_dict(row))
                return row

    def state(self, run_id: str, new_state: str, detail: str = "", *,
              exit_code: int | None = None) -> CrossOSObservedRow:
        with self._lock:
            cur_row = self.get(run_id)
            eff_code = cur_row.exit_code if exit_code is None else exit_code
            row = replace_record(cur_row, state=new_state, detail=detail, exit_code=eff_code)
            if in_process_run_id(row.unit) is not None:
                if new_state == "terminated" and detail == "in_process_ended" and eff_code is None:
                    if callable(getattr(type(self._registry), "has_meta_field", None)):
                        has_result = self._registry.has_meta_field(run_id, "result")
                    else:
                        has_result = _read_field(self._registry, run_id, "result") is not None
                    if has_result:
                        self._pending_persist.discard(run_id)
                        self._shutdown_rows.pop(run_id, None)
                        self._registry.save_observation(run_id, observed=_observed_row_dict(row), cgroup=row.unit)
                        self._in_mem.pop(run_id, None)
                    elif self._shutting_down:
                        if self._enqueue_shutdown(run_id, row):
                            self._shutdown_rows[run_id] = row
                        else:
                            try:
                                self._save_pending(run_id, row)
                            except Exception:
                                self._in_mem[run_id] = row
                                self._pending_persist.add(run_id)
                                raise
                            self._shutdown_rows.pop(run_id, None)
                        self._pending_persist.discard(run_id)
                        self._in_mem.pop(run_id, None)
                    else:
                        self._in_mem[run_id] = row
                        self._pending_persist.add(run_id)
                elif new_state in ("terminated", "lost_reboot", "unknown"):
                    self._pending_persist.discard(run_id)
                    self._shutdown_rows.pop(run_id, None)
                    self._registry.save_process_meta(
                        run_id, pid=None, process_create_time=None, pgid=None,
                        cgroup=row.unit, observed=_observed_row_dict(row),
                    )
                    if eff_code is not None:
                        self._registry.save_observation(run_id, observed=_observed_row_dict(row), exit_code=eff_code)
                    self._in_mem.pop(run_id, None)
                else:
                    self._in_mem[run_id] = row
            else:
                if new_state in ("terminated", "lost_reboot", "unknown"):
                    self._shutdown_rows.pop(run_id, None)
                self._registry.save_observation(run_id, observed=_observed_row_dict(row), exit_code=eff_code)
            return row

    def persist_in_process_result(self, run_id: str, result: dict[str, Any]) -> bool:
        """Persist deferred terminal in-process observation + result in one combined SQLite write."""
        if self._registry is None:
            return False
        with self._lock:
            if run_id not in self._pending_persist:
                if not self._shutting_down or run_id not in self._shutdown_rows:
                    return False
                row = self._shutdown_rows[run_id]
                if self._enqueue_shutdown(run_id, row, result=result):
                    self._shutdown_rows.pop(run_id, None)
                    return True
                observed = _observed_row_dict(row)
            else:
                row = self._in_mem.get(run_id)
                if row is None:
                    self._pending_persist.discard(run_id)
                    return False
                observed = _observed_row_dict(row)
                enqueued = (
                    getattr(self._registry, "_defer_ephemeral_runs", False)
                    and callable(getattr(type(self._registry), "enqueue_ephemeral_observation", None))
                    and not self._registry.is_durable_inproc(run_id)
                    and self._registry.enqueue_ephemeral_observation(
                        run_id, observed=observed, result=result, cgroup=row.unit,
                    )
                )
                if enqueued:
                    self._pending_persist.discard(run_id)
                    self._in_mem.pop(run_id)
                    return True
        self._registry.save_observation(run_id, observed=observed, result=result, cgroup=row.unit)
        with self._lock:
            if self._shutdown_rows.get(run_id) is row:
                self._shutdown_rows.pop(run_id, None)
            if self._in_mem.get(run_id) is row:
                self._pending_persist.discard(run_id)
                self._in_mem.pop(run_id)
        return True

    def _is_durable_run(self, run_id: str) -> bool:
        return not getattr(self._registry, "_defer_ephemeral_runs", False) or (
            callable(getattr(type(self._registry), "is_durable_inproc", None))
            and self._registry.is_durable_inproc(run_id)
        )

    def _enqueue_shutdown(self, run_id: str, row: CrossOSObservedRow, *,
                          result: dict[str, Any] | None = None) -> bool:
        if not callable(getattr(type(self._registry), "enqueue_shutdown_observation", None)):
            return False
        return self._registry.enqueue_shutdown_observation(
            run_id, observed=_observed_row_dict(row), result=result, exit_code=row.exit_code,
            cgroup=row.unit, durable=self._is_durable_run(run_id),
        )

    def _save_pending(self, rid: str, row: CrossOSObservedRow) -> None:
        shutdown_write = getattr(type(self._registry), "_shutdown_write", None)
        with shutdown_write(self._registry) if shutdown_write else contextlib.nullcontext():
            self._registry.save_process_meta(
                rid, pid=None, process_create_time=None, pgid=None, cgroup=row.unit, observed=_observed_row_dict(row),
            )

    def flush_pending(self) -> None:
        """Hand terminal observations to the registry for its shutdown drain."""
        with self._lock:
            self._shutting_down = True
            if self._registry is None:
                return
            pending = list(self._pending_persist)
        deadline = time.monotonic() + 2.0
        for rid in pending:
            try:
                with self._lock:
                    if rid not in self._pending_persist:
                        continue
                    row = self._in_mem.get(rid)
                    if row is None:
                        self._pending_persist.discard(rid)
                        continue
                    if self._enqueue_shutdown(rid, row):
                        self._pending_persist.discard(rid)
                        self._in_mem.pop(rid, None)
                        self._shutdown_rows[rid] = row
                        continue
                _retry_close(lambda: self._save_pending(rid, row), deadline)
            except Exception as exc:
                log.warning("Could not persist terminal observation for %r (%s)", rid, type(exc).__name__)
                continue
            with self._lock:
                if self._in_mem.get(rid) is row:
                    self._pending_persist.discard(rid)
                    self._in_mem.pop(rid, None)

    def request_stop(self, run_id: str) -> None:
        with self._lock:
            row = replace_record(self.get(run_id), stop_requested=True)
            self._shutdown_rows.pop(run_id, None)
            if in_process_run_id(row.unit) is not None:
                self._pending_persist.discard(run_id)
                self._in_mem[run_id] = row
                self._registry.save_process_meta(
                    run_id, pid=None, process_create_time=None, pgid=None,
                    cgroup=row.unit, observed=_observed_row_dict(row),
                )
            else:
                self._registry.save_observation(run_id, observed=_observed_row_dict(row))

    def control_identity(self, run_id: str) -> tuple[str, str] | None:
        with self._lock:
            cached = self._in_mem.get(run_id)
            if cached is not None and cached.unit:
                return run_id, cached.unit
        cgroup = _read_field(self._registry, run_id, "cgroup") if self._registry is not None else None
        return (run_id, cgroup) if cgroup else None


class CrossOSProcessManager:
    def __init__(self, registry, kill_tree, reconciler, observations) -> None:
        self._registry, self._kill_tree = registry, kill_tree
        self._reconciler, self._observations = reconciler, observations

    def _run_id(self, unit: str) -> str:
        if callable(getattr(type(self._registry), "meta_run_ids", None)):
            run_ids = list(self._registry.meta_run_ids())
            if unit in run_ids:  # An exact run ID wins over another run whose cgroup has the same text.
                return unit
            for rid in run_ids:
                if callable(getattr(type(self._registry), "get_meta_fields", None)):
                    group, observed = self._registry.get_meta_fields(rid, ("cgroup", "observed"))
                else:
                    meta = self._registry.get_meta(rid) or {}
                    group, observed = meta.get("cgroup"), meta.get("observed")
                if group == unit or (isinstance(observed, dict) and observed.get("unit") == unit):
                    return rid
        else:
            for rid, meta in self._registry.all_meta().items():
                if unit in (rid, meta.get("cgroup"), (meta.get("observed") or {}).get("unit")):
                    return rid
        name = Path(unit).name
        if name.startswith("recursion-run-") and name.endswith(".service"):
            return name[len("recursion-run-"):-len(".service")]
        return unit.removeprefix("local-run:")

    def unit_identity(self, unit: str) -> tuple[str, int]:
        rid = self._run_id(unit)
        if callable(getattr(type(self._registry), "get_meta_fields", None)):
            group, stored_pid = self._registry.get_meta_fields(rid, ("cgroup", "pid"))
        else:
            meta = self._registry.get_meta(rid) or {}
            group, stored_pid = meta.get("cgroup"), meta.get("pid")
        with self._kill_tree._lock:
            entry = next((e for e in self._kill_tree._runs.values() if e.run_id == rid or e.cgroup == unit), None)
            pid = getattr(entry.process, "pid", 0) if entry is not None else 0
        return str(group or (entry.cgroup if entry else "")), int(stored_pid or pid or 0)

    def pid_alive(self, pid: int) -> bool | None:
        if not is_pid(pid):
            return False
        if os.name == "nt":
            from ._crossos_proc import _win32_apis, close_win32_job, win32_handle_exit_code
            k32, _ntdll, ctypes = _win32_apis()[:3]
            handle = k32.OpenProcess(0x1000 | 0x100000, False, pid)
            if not handle:
                return False if ctypes.get_last_error() == 87 else None
            try:
                return win32_handle_exit_code(handle)[0]
            finally:
                close_win32_job(handle)
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except OSError:
            return None

    def read_end(self, unit: str) -> dict[str, Any]:
        obs = self._observations.get(self._run_id(unit))
        return {"exit_code": obs.exit_code, "state": obs.state}

    def observe(self, unit: str) -> dict[str, Any]:
        return _observed_row_dict(self._observations.get(self._run_id(unit)))

    def stop(self, unit: str) -> None:
        group, _pid = self.unit_identity(unit)
        self._kill_tree.request_stop(group)

    def processes_gone(self, unit: str) -> bool | None:
        group, _pid = self.unit_identity(unit)
        with self._kill_tree._lock:
            entry = self._kill_tree._runs.get(group)
        if entry is None:
            return None
        # Natural-exit polling skips a run that was told to stop.
        (self._kill_tree.poll_pending_stop if entry.stop_requested else self._kill_tree.poll_natural_exit)(group)
        return True if entry.confirmed_empty else False


class CrossOSDaemon:
    """Weak-referenceable daemon facade with real native process observations."""

    def __init__(self) -> None:
        self.registry = CrossOSDaemonRegistry()
        self.manager = None
        self.closed, self.lock = False, threading.RLock()
        self._boot = uuid.uuid4().hex
        self._kill_tree = self._reconciler = None
        self._unsettled: dict[str, str] = {}

    def bind(self, registry, kill_tree, reconciler) -> None:
        self.registry = CrossOSDaemonRegistry(registry, reconciler)
        self.manager = CrossOSProcessManager(registry, kill_tree, reconciler, self.registry)
        self._kill_tree, self._reconciler = kill_tree, reconciler
        self.registry.settle_stop = self._settle_stop
        kill_tree.set_daemon(self)

    def boot_id(self) -> str:
        return self._boot

    def reconcile(self, run_id, *, cgroup=None) -> CrossOSObservedRow:
        del cgroup
        return self.registry.get(run_id)

    def start(self, run_id, *, unit=None) -> CrossOSObservedRow:
        with self.lock:
            if self.closed:
                raise RuntimeError("daemon_closed")
            return self.registry.add(run_id, self.boot_id(), unit=unit)

    def stop(self, run_id, *, cgroup=None) -> CrossOSObservedRow:
        with self.lock:
            kt = self._kill_tree
            if kt is None:
                raise RuntimeError("daemon_unbound")
            group = cgroup or self.registry.get(run_id).unit
            owner = in_process_run_id(group) or kt._cgroup_owners.get(group)
            if owner is not None and owner != run_id:  # Never end another run's tree for this one.
                raise LookupError(f"untracked_cgroup:{group}")
            self.registry.request_stop(run_id)
        # Without the lock: a stop callback may wait for a thread that needs this daemon.
        kt.request_stop(group)
        if in_process_run_id(group) is None:
            self._unsettled[run_id] = group
        if kt.confirm(group, 1.0) == EMPTY:
            self._unsettled.pop(run_id, None)
            self._record_stopped(run_id)
        return self.registry.get(run_id)

    def _record_stopped(self, run_id, exit_code=None) -> None:
        if self.registry.get(run_id).state != "terminated":
            self.registry.state(run_id, "terminated", "stopped", exit_code=exit_code)

    def _settle_stop(self, run_id) -> None:
        """Record a stop whose tree ended after ``stop`` gave up waiting. Nothing else polls such a run."""
        group = self._unsettled.get(run_id)
        if group is None:
            return
        settled, exit_code = self._kill_tree.poll_pending_stop(group)
        if settled and self._unsettled.pop(run_id, None) is not None:
            try:
                self._record_stopped(run_id, exit_code)
            except BaseException:
                self._unsettled[run_id] = group
                raise

    def cgroup_clear(self, run_id, cgroup) -> bool | None:
        if in_process_run_id(cgroup) is not None:
            return self.registry.get(run_id).state == "terminated"
        return self.manager.processes_gone(cgroup)

    def sweep(self) -> None:
        if self._reconciler is not None:
            self._reconciler.reconcile_all()

    def close(self) -> None:
        with self.lock:
            self.closed = True
        self.registry.flush_pending()


class _PosixDaemonControl(DaemonControl):
    """Hold a publishing in-process run until its result is committed."""

    def _observe(self, run, *, full):
        from ._flight_bridge import _hold_publishing_run

        super()._observe(run, full=full)
        _hold_publishing_run(self, run, run.get("run_id"), full=full)
