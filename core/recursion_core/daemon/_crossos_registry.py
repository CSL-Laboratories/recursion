"""SQLite control records, restart adoption and exit reconciliation."""

from __future__ import annotations

import contextlib
import copy
import json
import os
import sqlite3
import sys
import threading
import time
import uuid
from collections.abc import Callable
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control._lazy_record import lazy_dataclass
from recursion_core.control.registry import InMemoryRunRegistry, StaleGeneration, StopUnattested, _copy_record
from recursion_core.daemon._crossos_killtree import CrossOSKillTree, TrackedRun
from recursion_core.daemon._crossos_store import RUNS_DB_FILE, _open_runs_sqlite
from recursion_core.daemon._ephem_sqlite_flusher import (
    EphemeralSqliteFlusher, _Entry, _FrozenMetaRow, _META_UPSERT, _RUN_UPSERT, _RegistryResults, _ResultLRU,
    _META_SELECT, _decode_meta_row, _decode_result_summary, _flush_deferred_close,
    _freeze_meta_row, _freeze_run_record, _meta_row_args, _nonblocking_sqlite, _prepare_observation,
    _retry_close, _run_record_json, _shutdown_locks, _valid_exit_code, _validate_exit_codes, _write_rows,
)
from recursion_core.daemon._in_process_launcher import in_process_run_id, is_in_process_engine
from recursion_core.events import db as events_db
from recursion_core.hostos.persistence import is_native_win32

_PROC_EXPORTS = frozenset((
    "close_win32_job", "darwin_pgroup_has_verified_descendant", "linux_boot_id",
    "linux_pgroup_has_verified_descendant", "open_win32_job", "parse_linux_create_time",
    "read_process_create_time", "read_process_zombie_create_time", "win32_job_active_processes",
    "win32_open_verified_job_leader", "win32_open_verified_tree_handles",
))
_proc = sys.modules[__name__]  # Resolve through the module to honor patched process helpers.

def __dir__(): return sorted(set(globals()) | _PROC_EXPORTS)

def __getattr__(name):
    if name not in _PROC_EXPORTS:
        raise AttributeError(name)
    from . import _crossos_proc
    return globals().setdefault(name, getattr(_crossos_proc, name))

log = lazy_logger(__name__)

@lazy_dataclass(frozen=True)
class CrossOSObservedRow:
    """Observation row matching ``DaemonControl._observe`` attributes."""

    state: str
    detail: str
    unit: str
    stop_requested: bool = False
    exit_code: int | None = None

def _terminal_observation(obs: Any) -> bool:
    return isinstance(obs, dict) and obs.get("state") in ("terminated", "lost_reboot")

def _observed_row(meta: dict | None) -> CrossOSObservedRow | None:
    obs = meta.get("observed") if isinstance(meta, dict) else None
    if not isinstance(obs, dict) or not isinstance(obs.get("state"), str):
        return None
    ec = _valid_exit_code(obs.get("exit_code"))
    if ec is None: ec = _valid_exit_code(meta.get("exit_code"))
    return CrossOSObservedRow(obs["state"], str(obs.get("detail", "")), str(obs.get("unit") or meta.get("cgroup") or ""),
                              bool(obs.get("stop_requested")), ec)

def _read_observed(registry, run_id: str) -> CrossOSObservedRow | None:
    if callable(getattr(type(registry), "get_meta_observed", None)):
        return registry.get_meta_observed(run_id)
    return _observed_row(registry.get_meta(run_id))

def _read_field(registry, run_id: str, field: str) -> Any:
    if callable(getattr(type(registry), "get_meta_field", None)):
        return registry.get_meta_field(run_id, field)
    meta = registry.get_meta(run_id)
    return meta.get(field) if isinstance(meta, dict) else None

def adopt_persisted_process(
    *, run_id: str, cgroup: str, pid: int, create_time: str,
    pgid: int | None = None, member_pids: list[tuple[int, str]] | None = None,
    clean_shutdown: bool = False, job_name: str | None = None,
    on_exit: Callable[[], None] | None = None,
) -> tuple[TrackedRun | None, bool]:
    """Verify kernel identity and adopt surviving process tree after daemon restart.

    Returns ``(tracked_run, verified_gone)``: on Windows, reopens the authoritative named Job
    Object via ``OpenJobObjectW`` (covering mid-downtime grandchildren across both restarts and
    crashes). When the Job name is absent, ``verified_gone`` is True ONLY when clean shutdown
    already proved ``ActiveProcesses == 0`` before close; never from a stale PID snapshot alone.
    """
    if type(pid) is not int or pid <= 0 or not isinstance(create_time, str) or not create_time:
        return None, False
    if is_native_win32():
        reopened_job = _proc.open_win32_job(job_name)
        if reopened_job is not None:
            active = _proc.win32_job_active_processes(reopened_job)
            if active is None:
                _proc.close_win32_job(reopened_job)
                return None, False
            if active == 0:
                _proc.close_win32_job(reopened_job)
                return None, True
            leader_h = _proc.win32_open_verified_job_leader(pid, create_time, reopened_job)
            handles = [leader_h] if leader_h is not None else []
            return TrackedRun(
                run_id=run_id, cgroup=cgroup, job_handle=reopened_job, job_name=job_name,
                adopted_win32_handles=handles, adopted_leader_handle=leader_h,
                crash_unverified_tree=False, create_time=create_time, on_exit=on_exit,
            ), False
        if clean_shutdown and not member_pids:
            return None, True
        seeds: list[tuple[int, str]] = [(pid, create_time)]
        for mpid, mct in member_pids or ():
            if type(mpid) is int and mpid > 0 and isinstance(mct, str) and mct:
                seeds.append((mpid, mct))
        verified, _all_seeds_gone = _proc.win32_open_verified_tree_handles(seeds)
        if not verified:
            return None, False
        handles = [h for _p, h, _ct in verified]
        leader_h = next((h for p, h, _ct in verified if p == pid), None)
        return TrackedRun(
            run_id=run_id, cgroup=cgroup, job_handle=None,
            adopted_win32_handles=handles, adopted_leader_handle=leader_h,
            crash_unverified_tree=True, create_time=create_time, on_exit=on_exit,
        ), False

    if os.name != "nt" and hasattr(os, "getpgid") and hasattr(os, "killpg"):
        parsed_linux = _proc.parse_linux_create_time(create_time)
        if parsed_linux is not None:
            cur_boot = _proc.linux_boot_id()
            if cur_boot is not None and parsed_linux[0] != cur_boot:
                return None, True  # Kernel boot_id changed: host rebooted, run is provably gone!
        actual_ct = _proc.read_process_create_time(pid)
        if actual_ct == create_time:
            try:
                actual_pgid: int | None = os.getpgid(pid)
            except OSError:
                actual_pgid = None
            if (
                actual_pgid == pid
                and (pgid is None or pgid == pid)
                and (not hasattr(os, "getpgrp") or actual_pgid != os.getpgrp())
            ):
                return TrackedRun(
                    run_id=run_id, cgroup=cgroup, pgid=pid, create_time=create_time,
                    adopted_posix=True, on_exit=on_exit,
                ), False
            if actual_pgid is not None:
                return None, False
        # Leader gone (or exited between create_time and getpgid): check verified descendants or zombie leader.
        if (actual_ct is None or actual_ct == create_time) and (pgid is None or pgid == pid):
            if (
                _proc.linux_pgroup_has_verified_descendant(pid, create_time)
                or (sys.platform == "darwin" and _proc.darwin_pgroup_has_verified_descendant(pid, create_time))
            ):
                return TrackedRun(
                    run_id=run_id, cgroup=cgroup, pgid=pid, create_time=create_time,
                    adopted_posix=True, on_exit=on_exit,
                ), False
            if _proc.read_process_zombie_create_time(pid) == create_time:
                try:
                    if os.getpgid(pid) == pid:
                        return TrackedRun(
                            run_id=run_id, cgroup=cgroup, pgid=pid, create_time=create_time,
                            adopted_posix=True, on_exit=on_exit,
                        ), False
                except OSError:
                    pass
            try:
                os.killpg(pid, 0)
            except ProcessLookupError:
                return None, True  # Group genuinely empty.
            except OSError:
                return None, False
        if actual_ct is not None and actual_ct != create_time:
            return None, True  # Original process died and PID was reused by another process.
        return None, False
    return None, False

class DurableLocalRunRegistry(_RegistryResults, InMemoryRunRegistry):
    """SQLite-backed durable ``RunRegistry`` preserving runs, client keys, and process metadata."""

    def __init__(self, state_dir: str | os.PathLike[str], *, processes: Callable[[int], bool] | None = None,
                 defer_ephemeral_runs: bool = False) -> None:
        self._db_lock = threading.RLock()
        self._state_lock = threading.RLock()
        self._closed = False
        self._store_dead = False
        self._shutdown_writes = 0
        timing = (dict(idle_window_s=0.04, max_defer_s=0.45, batch_size=128)
                  if defer_ephemeral_runs and is_native_win32() else {})
        self._ephem_flusher = EphemeralSqliteFlusher(self._db_lock, self._flush_ephemeral_batch_locked, **timing)
        self._ephemeral_sync_tls = threading.local()
        self._conn: sqlite3.Connection | None = None
        self._initialized = False
        self._meta: dict[str, dict[str, Any]] = {}
        self._persisted_result_ids: set[str] = set()
        self._unflushed_results: dict[str, dict[str, Any]] = {}
        self._result_summaries: dict[str, dict[str, Any]] = {}
        self._result_cache = _ResultLRU(self._state_lock)
        self._deferred_runs: dict[str, Any] = {}  # run_id -> frozen, already-validated run JSON
        self._committing_meta: set[str] = set()
        self._durable_inproc_runs: set[str] = set()
        self._defer_ephemeral_runs = bool(defer_ephemeral_runs)
        conn, db_path = _open_runs_sqlite(state_dir)
        self._db_path = db_path
        try:
            records: list[dict[str, Any]] = []
            for run_id, text in conn.execute("SELECT run_id, record_json FROM crossos_runs ORDER BY run_id"):
                try:
                    rec = json.loads(text)
                except ValueError:
                    raise events_db.StoreError("store_corrupt", f"invalid_run_json:{run_id}") from None
                if not isinstance(rec, dict) or rec.get("run_id") != run_id:
                    raise events_db.StoreError("store_corrupt", f"invalid_run_record:{run_id}")
                records.append(rec)
            with self._state_lock:
                for row in conn.execute(_META_SELECT):
                    self._meta[row[0]] = _decode_meta_row(row[:9])
                    if row[6]:
                        self._persisted_result_ids.add(row[0])
                        if (summary := _decode_result_summary(row[9:])) is not None:
                            self._result_summaries[row[0]] = summary
            super().__init__(records, processes=processes)
            self._conn, self._initialized = conn, True
        except BaseException:
            conn.close()
            raise

    @property
    def db_path(self) -> str: return self._db_path
    def _new_marker(self) -> str: return f"cg-{uuid.uuid4().hex}"

    @contextlib.contextmanager
    def ephemeral_in_process_commit(self):
        """Allow WAL ``synchronous=NORMAL`` for daemon-ephemeral in-process ``starting``/``running`` writes."""
        depth = getattr(self._ephemeral_sync_tls, "depth", 0)
        self._ephemeral_sync_tls.depth = depth + 1
        try:
            yield
        finally:
            self._ephemeral_sync_tls.depth = depth

    def _commit_with_sync_locked(self, *, relax: bool, err_prefix: str, write_fn: Callable[[], None]) -> None:
        if self._conn is None:
            raise events_db.StoreError("store_closed")
        relaxed = False
        try:
            if relax and not self._shutdown_writes and not self._conn.in_transaction:
                relaxed = True
                self._conn.execute("PRAGMA synchronous=NORMAL")
            write_fn()
            self._conn.commit()
        except BaseException as exc:
            if self._conn is not None and self._conn.in_transaction:
                with contextlib.suppress(sqlite3.Error): self._conn.rollback()
            if isinstance(exc, sqlite3.DataError):
                raise events_db.StoreError("store_failed", f"{err_prefix}:DataError") from None
            if isinstance(exc, sqlite3.Error):
                raise events_db.StoreError("store_unavailable", f"{err_prefix}:{type(exc).__name__}") from None
            raise
        finally:
            if relaxed and self._conn is not None:
                try:
                    if self._conn.in_transaction: self._conn.rollback()
                    self._conn.execute("PRAGMA synchronous=FULL")
                except BaseException as rexc:
                    with self._state_lock:
                        dead, self._conn = self._conn, None
                        self._store_dead = True
                        self._ephem_flusher.mark_dead()
                    with contextlib.suppress(sqlite3.Error): dead.close()
                    if not isinstance(rexc, sqlite3.Error): raise

    @contextlib.contextmanager
    def _durable_write(self, run_id: str):
        # Fence this id before draining so no stale snapshot can follow the write.
        with self._db_lock:
            with self._state_lock:
                cur = dict(self._meta.get(run_id) or {"run_id": run_id})
                self._committing_meta.add(run_id)
            try:
                self._drain_ephemeral_locked(relax=False)
                yield cur
            finally:
                with self._state_lock:
                    self._committing_meta.discard(run_id)

    def _store(self, rec: dict) -> None:
        if not self._initialized:
            return super()._store(rec)
        rid, state = rec["run_id"], rec.get("state")
        active = is_in_process_engine(rec.get("engine")) and state in ("starting", "running")
        ephemeral = active and (not rec.get("start_key") or getattr(self._ephemeral_sync_tls, "depth", 0) > 0)
        if self._defer_ephemeral_runs and ephemeral:
            with self._state_lock:
                if self._closed or self._store_dead:
                    raise events_db.StoreError("store_closed")
                terminal = _terminal_observation(self._meta.get(rid, {}).get("observed"))
                if state == "starting" or (rid not in self._committing_meta and not terminal):
                    frozen = _freeze_run_record(rid, rec)  # validated and serialized exactly once
                    if state == "running": self._deferred_runs[rid] = frozen
                    else: self._deferred_runs.pop(rid, None)
                    return super()._store(rec)
        payload = json.dumps(rec, sort_keys=True)
        with self._durable_write(rid) as cur:
            def _write_run() -> None:
                self._conn.execute(_RUN_UPSERT, (rid, payload, time.time()))
                if state == "stopped":
                    cg = cur["cgroup"] = rec.get("cgroup") or cur.get("cgroup") or ""
                    prev = cur.get("observed")
                    cur["observed"] = (
                        {**prev, "unit": cg or prev.get("unit", ""), "stop_requested": True}
                        if isinstance(prev, dict) and prev.get("state") in ("terminated", "lost_reboot")
                        else {"state": "terminated", "detail": "stopped", "unit": cg, "stop_requested": True}
                    )
                    self._persist_meta_locked(rid, cur, commit=False)
            self._commit_with_sync_locked(relax=ephemeral or (self._defer_ephemeral_runs and active and state == "starting"),
                                          err_prefix="runs_db_write", write_fn=_write_run)
            with self._state_lock:
                self._deferred_runs.pop(rid, None)
                if active and not ephemeral: self._durable_inproc_runs.add(rid)
                else: self._durable_inproc_runs.discard(rid)
                if state == "stopped":
                    self._meta[rid] = cur
        super()._store(rec)

    def save_process_meta(
        self, run_id: str, *, pid: int | None, process_create_time: str | None, pgid: int | None,
        cgroup: str | None, observed: dict[str, Any] | None = None,
        member_pids: list[tuple[int, str]] | None = None, job_name: str | None = None,
    ) -> None:
        with self._durable_write(run_id) as cur:
            cur.update(pid=pid, process_create_time=process_create_time, pgid=pgid, cgroup=cgroup)
            cur_obs = cur.get("observed")
            is_pf = isinstance(observed, dict) and observed.get("detail") == "result_publish_failed"
            if observed is not None and (is_pf or not _terminal_observation(cur_obs)):
                cur["observed"] = _copy_record(observed)
            if member_pids is not None:
                cur["member_pids"], cur["clean_shutdown"] = copy.deepcopy(list(member_pids)), False
            if job_name is not None:
                cur["job_name"] = job_name
            self._persist_meta_locked(run_id, cur)

    def save_member_pids(self, run_id: str, member_pids: list[tuple[int, str]], *, clean_shutdown: bool = False) -> None:
        with self._durable_write(run_id) as cur:
            norm, clean = list(member_pids), bool(clean_shutdown)
            if cur.get("member_pids") == norm and bool(cur.get("clean_shutdown")) == clean: return
            cur["member_pids"], cur["clean_shutdown"] = copy.deepcopy(norm), clean
            self._persist_meta_locked(run_id, cur)
    def save_clean_shutdown(self, run_id: str, *, clean_shutdown: bool) -> None:
        with self._durable_write(run_id) as cur:
            cur["clean_shutdown"] = bool(clean_shutdown); self._persist_meta_locked(run_id, cur)

    def save_observation(self, run_id: str, *, observed: dict[str, Any] | None = None,
                         result: dict[str, Any] | None = None, exit_code: int | None = None,
                         cgroup: str | None = None) -> None:
        obs = _copy_record(observed) if observed is not None else None
        _validate_exit_codes(obs, exit_code)
        res = _copy_record(result) if result is not None else None
        obs_s = json.dumps(obs, sort_keys=True) if obs is not None else None
        res_s = json.dumps(res, sort_keys=True) if res is not None else None
        with self._durable_write(run_id) as cur:
            if obs is None and not isinstance(cur.get("observed"), dict): return
            if cgroup is not None and not cur.get("cgroup"): cur["cgroup"] = cgroup
            cur_pf = isinstance(cur.get("observed"), dict) and cur["observed"].get("detail") == "result_publish_failed"
            if obs is not None and (not cur_pf or obs.get("detail") == "result_publish_failed"):
                cur["observed"] = obs
            else:
                obs_s = None
            if res is not None: cur["result"] = res
            if exit_code is not None: cur["exit_code"] = exit_code
            self._persist_meta_locked(run_id, cur, obs_s=obs_s, res_s=res_s)

    def _persist_meta_locked(self, run_id: str, cur: dict, *, commit: bool = True,
                             obs_s: str | None = None, res_s: str | None = None) -> None:
        if self._closed or self._conn is None: raise events_db.StoreError("store_closed", "runs_db_closed")
        args = _meta_row_args(run_id, cur, obs_s, res_s)
        if not commit: self._conn.execute(_META_UPSERT, args); return
        obs = cur.get("observed")
        is_stop = isinstance(obs, dict) and bool(obs.get("stop_requested"))
        with self._state_lock:
            relax = not is_stop and run_id not in self._durable_inproc_runs and in_process_run_id(cur.get("cgroup")) is not None
            deferred_run = self._deferred_runs.get(run_id)
        def _write_both() -> None:
            if deferred_run is not None:
                self._conn.execute(_RUN_UPSERT, (run_id, _run_record_json(run_id, deferred_run), args[-1]))
            self._conn.execute(_META_UPSERT, args)
        self._commit_with_sync_locked(relax=relax, err_prefix="runs_meta_write", write_fn=_write_both)
        with self._state_lock:
            if deferred_run is not None and self._deferred_runs.get(run_id) is deferred_run:
                self._deferred_runs.pop(run_id, None)
            result = cur.pop("result", None)
            if result is not None:
                self._cache_committed_result(run_id, result, len(args[6]))
            self._meta[run_id] = cur

    def _flush_ephemeral_batch_locked(self, batch: list[_Entry], relax: bool) -> None:
        background = threading.current_thread() is self._ephem_flusher._worker
        self._commit_with_sync_locked(relax=relax, err_prefix="runs_ephem_flush",
                                      write_fn=lambda: _write_rows(self._conn, batch, background=background))
        with self._state_lock:
            for rid, row, _ in batch:
                if isinstance(row, _FrozenMetaRow) and row.result is not None:
                    self._cache_committed_result(rid, row.result, len(row.prefix[6]))

    def _drain_ephemeral_locked(self, *, relax: bool = False) -> None:
        self._ephem_flusher.flush_locked(relax=relax)
    def flush_ephemeral(self) -> None:
        with self._db_lock: self._drain_ephemeral_locked(relax=False)

    def enqueue_ephemeral_observation(self, run_id: str, *, observed: dict[str, Any],
                                      result: dict[str, Any] | None = None, exit_code: int | None = None,
                                      cgroup: str | None = None) -> bool:
        return self._enqueue_observation(run_id, observed, result, exit_code, cgroup, shutdown=False)

    def enqueue_shutdown_observation(self, run_id: str, *, observed: dict[str, Any],
                                     result: dict[str, Any] | None = None, exit_code: int | None = None,
                                     cgroup: str | None = None, durable: bool = True) -> bool:
        return self._enqueue_observation(run_id, observed, result, exit_code, cgroup, shutdown=True, durable=durable)

    def _enqueue_observation(self, run_id: str, observed: dict, result: dict | None, exit_code: int | None,
                             cgroup: str | None, *, shutdown: bool, durable: bool = False) -> bool:
        obs, res, obs_s, res_s = _prepare_observation(observed, result, exit_code, cgroup)
        with (_shutdown_locks(self._db_lock, self._state_lock, self._committing_meta, run_id)
              if shutdown else self._state_lock):
            if self._closed or self._store_dead:
                raise events_db.StoreError("store_closed")
            must_sync = not self._defer_ephemeral_runs or run_id in self._durable_inproc_runs
            if not shutdown and (must_sync or run_id in self._committing_meta):
                return False
            cur = dict(self._meta.get(run_id) or {"run_id": run_id})
            if cgroup is not None and not cur.get("cgroup"): cur["cgroup"] = cgroup
            cur_obs = cur.get("observed")
            cur_pf = isinstance(cur_obs, dict) and cur_obs.get("detail") == "result_publish_failed"
            obs_pf = obs.get("detail") == "result_publish_failed"
            if obs_pf or (not cur_pf and (not shutdown or not _terminal_observation(cur_obs))):
                cur["observed"] = obs
            if res is None:  # Coalescing a metadata-only update must retain a queued result.
                res = self._unflushed_results.get(run_id)
            if res is not None: cur["result"] = res
            if exit_code is not None: cur["exit_code"] = exit_code
            def_run = self._deferred_runs.get(run_id)
            frozen_meta = _freeze_meta_row(run_id, cur, obs_s if cur["observed"] is obs else None, res_s)
            enqueued, need_start = self._ephem_flusher.enqueue_locked_state(
                run_id, frozen_meta, def_run, durable=durable or must_sync)
            if not enqueued:
                raise events_db.StoreError("store_closed")
            if res is not None:
                self._unflushed_results[run_id] = cur.pop("result")
                self._update_result_summary(run_id, res)
            self._meta[run_id] = cur
            self._deferred_runs.pop(run_id, None)
        if need_start: self._ephem_flusher.ensure_worker_started()
        return True

    def get_meta_observed(self, run_id: str) -> CrossOSObservedRow | None:
        with self._state_lock: return _observed_row(self._meta.get(run_id))
    def meta_run_ids(self) -> tuple[str, ...]:
        with self._state_lock: return tuple(self._meta)
    def is_durable_inproc(self, run_id: str) -> bool:
        with self._state_lock: return run_id in self._durable_inproc_runs
    def is_terminal_inproc_no_stop(self, run_id: str) -> bool:
        """True only for a proven-terminal in-process run with no stop pending and no PID: nothing to reconcile."""
        with self._lock:
            rec = self._runs.get(run_id)
            if rec is None or rec.get("state") == "stop_pending" or rec.get("stop") is not None: return False
        with self._state_lock:
            meta = self._meta.get(run_id)
            if not isinstance(meta, dict) or meta.get("pid") is not None: return False
            obs = meta.get("observed")
            return (isinstance(obs, dict) and obs.get("state") == "terminated" and not obs.get("stop_requested")
                    and in_process_run_id(meta.get("cgroup")) == run_id)
    def all_meta(self) -> dict[str, dict[str, Any]]:
        with self._state_lock:
            return {k: _copy_record(v) for k, v in self._meta.items()}
    def has_stop_pending(self) -> bool:
        with self._lock:
            return any(rec.get("state") == "stop_pending" for rec in self._runs.values())

    @contextlib.contextmanager
    def _shutdown_write(self):
        with self._db_lock, _nonblocking_sqlite(self._conn):
            self._shutdown_writes += 1
            try: yield
            finally: self._shutdown_writes -= 1

    def close(self) -> None:
        worker = None
        try:
            with self._db_lock:
                with self._state_lock:
                    if self._closed: return
                    self._closed = True
                    self._durable_inproc_runs.clear()
                    pending = self._deferred_runs
                worker = self._ephem_flusher.begin_close()
                try:
                    if self._conn is None:
                        if self._ephem_flusher.has_pending() or pending:
                            raise events_db.StoreError("store_unavailable", "runs_db_close:store_dead")
                        return
                    self._conn.execute("PRAGMA busy_timeout=0")
                    deadline = time.monotonic() + 2.0
                    _retry_close(lambda: self._drain_ephemeral_locked(relax=False), deadline)
                    if pending:
                        def commit_pending(rows) -> None:
                            self._commit_with_sync_locked(relax=False, err_prefix="runs_db_close",
                                                          write_fn=lambda: self._conn.executemany(_RUN_UPSERT, rows))
                        _flush_deferred_close(pending, commit_pending, self._ephem_flusher._quarantine, deadline)
                finally:
                    with self._state_lock:
                        self._unflushed_results.clear()
                    conn, self._conn = self._conn, None
                    if conn is not None:
                        with contextlib.suppress(sqlite3.Error): conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                        with contextlib.suppress(sqlite3.Error): conn.close()
        finally:
            self._ephem_flusher.join(worker, timeout=2.0)

class CrossOSExitReconciler:
    """Re-adopts surviving processes across restart and propagates natural exits to observations & flight."""

    def __init__(self, registry: DurableLocalRunRegistry, kill_tree: CrossOSKillTree, starter: Any) -> None:
        self._registry, self._kill_tree, self._starter = registry, kill_tree, starter
        self._lock, self._stop_event = threading.Lock(), threading.Event()
        self._thread: threading.Thread | None = None
        self._on_stop_settled: Callable[[str], None] | None = None
        self._kill_tree.set_natural_exit_callback(self._record_natural_exit)
        self._kill_tree.set_unverified_exit_callback(self._record_unverified_exit)

    def set_stop_settled_callback(self, cb: Callable[[str], None] | None) -> None:
        with self._lock:
            self._on_stop_settled = cb

    def record_launch(
        self, run_id: str, *, pid: int | None, create_time: str | None, pgid: int | None,
        cgroup: str, job_name: str | None = None,
    ) -> None:
        observed = {"state": "running", "detail": "running", "unit": cgroup, "stop_requested": False}
        members = [(pid, create_time)] if (type(pid) is int and pid > 0 and isinstance(create_time, str) and create_time) else []
        with self._lock:
            self._registry.save_process_meta(
                run_id, pid=pid, process_create_time=create_time, pgid=pgid,
                cgroup=cgroup, observed=observed, member_pids=members, job_name=job_name,
            )

    def snapshot_before_shutdown(self) -> None:
        """Persist complete Win32 Job member lists; mark clean_shutdown=False on any incomplete enumeration."""
        for run_id, members in self._kill_tree.snapshot_win32_members().items():
            with contextlib.suppress(Exception):
                if members is None:
                    self._registry.save_clean_shutdown(run_id, clean_shutdown=False)
                else:
                    self._registry.save_member_pids(run_id, members, clean_shutdown=True)

    def adopt_on_startup(self) -> int:
        """Re-adopt surviving verified processes (including crash-during-start), mark vanished runs."""
        adopted_count, all_meta, all_recs = 0, self._registry.all_meta(), self._registry.list()
        # Reserve live non-terminated runs first so a legacy duplicate row never blocks live adoption.
        for active_pass in (True, False):
            for rec in all_recs:
                rmeta = all_meta.get(rec["run_id"]) or {}
                robs = rmeta.get("observed")
                is_live = rec.get("state") in ("starting", "running", "stop_pending") and not (
                    isinstance(robs, dict) and robs.get("state") in ("terminated", "lost_reboot")
                )
                cg_all = rec.get("cgroup") or rmeta.get("cgroup")
                if is_live == active_pass and isinstance(cg_all, str) and cg_all:
                    self._kill_tree.reserve_cgroup_owner(cg_all, rec["run_id"])
        for run_id, meta in all_meta.items():
            if isinstance(meta.get("cgroup"), str) and meta["cgroup"]:
                self._kill_tree.reserve_cgroup_owner(meta["cgroup"], run_id)
        for rec in all_recs:
            run_id, state = rec["run_id"], rec.get("state")
            if state not in ("starting", "running", "stop_pending"):
                continue
            meta = all_meta[run_id] if run_id in all_meta else self._registry.get_meta(run_id)
            if state == "starting" and meta is None:
                with contextlib.suppress(StaleGeneration, events_db.StoreError):
                    self._registry.put({**rec, "state": "start_failed"})
                continue
            if meta is None:
                if in_process_run_id(rec.get("cgroup")) is None:
                    continue
                meta = {}
            obs = meta.get("observed")
            cg = rec.get("cgroup") or meta.get("cgroup")
            if isinstance(obs, dict) and obs.get("state") in ("terminated", "lost_reboot"):
                can_confirm = obs.get("state") == "terminated" or obs.get("verified_gone") is True
                if can_confirm and isinstance(cg, str) and cg:
                    with contextlib.suppress(ValueError, RuntimeError):
                        self._kill_tree.register(TrackedRun(run_id=run_id, cgroup=cg, confirmed_empty=True))
                continue
            pid, ct = meta.get("pid"), meta.get("process_create_time")
            if type(pid) is int and pid > 0 and isinstance(ct, str) and ct and isinstance(cg, str) and cg:
                entry, verified_gone = adopt_persisted_process(
                    run_id=run_id, cgroup=cg, pid=pid, create_time=ct,
                    pgid=meta.get("pgid"), member_pids=meta.get("member_pids"),
                    clean_shutdown=bool(meta.get("clean_shutdown")),
                    job_name=meta.get("job_name"),
                    on_exit=lambda p=pid: self._starter.release_pid(p),
                )
                if state == "starting":
                    with contextlib.suppress(StaleGeneration, events_db.StoreError):
                        rec = self._registry.put({**rec, "state": "running", "cgroup": cg})
                if entry is not None:
                    if state == "stop_pending" and isinstance(rec.get("stop"), dict) and rec["stop"].get("requested"):
                        entry.stop_requested = True
                        entry.stop_escalate_at = time.monotonic()
                    with contextlib.suppress(events_db.StoreError):
                        self._registry.save_clean_shutdown(run_id, clean_shutdown=False)
                    try:
                        self._kill_tree.register(entry)
                    except (ValueError, RuntimeError):
                        _proc.close_win32_job(entry.job_handle)
                        for h in entry.adopted_win32_handles:
                            _proc.close_win32_job(h)
                        log.warning("skipping duplicate adopted cgroup %s for %s", cg, run_id)
                        continue
                    self._starter.track_active_pid(pid)
                    adopted_count += 1
                else:
                    with contextlib.suppress(events_db.StoreError):
                        self._registry.save_clean_shutdown(run_id, clean_shutdown=False)
                    lost_obs = {
                        "state": "lost_reboot", "detail": "process unavailable across restart",
                        "unit": cg, "stop_requested": bool(rec.get("stop")), "verified_gone": bool(verified_gone),
                    }
                    lost_res = {"status": "unknown", "detail": "process exited or lost across restart"}
                    self._registry.save_observation(run_id, observed=lost_obs, result=lost_res)
                    self._starter.restore_persisted_result(run_id, lost_res)
                    if verified_gone:
                        stop_req = bool(state == "stop_pending" and isinstance(rec.get("stop"), dict) and rec["stop"].get("requested"))
                        with contextlib.suppress(ValueError, RuntimeError):
                            self._kill_tree.register(TrackedRun(run_id=run_id, cgroup=cg, confirmed_empty=True, stop_requested=stop_req))
            elif isinstance(cg, str) and cg:
                # In-process callback handles cannot survive daemon restart: report unknown honestly.
                unk = {"state": "unknown", "detail": "callback handle lost across restart",
                       "unit": cg, "stop_requested": bool(rec.get("stop"))}
                self._registry.save_process_meta(run_id, pid=None, process_create_time=None, pgid=None, cgroup=cg, observed=unk)
        return adopted_count

    def _record_unverified_exit(self, run_id: str, cgroup: str) -> None:
        with self._lock:
            rec = self._registry.get(run_id)
            if rec is None or rec.get("state") in ("stopped", "stop_pending") or rec.get("stop") is not None:
                return
            obs_existing = _read_observed(self._registry, run_id)
            if obs_existing is not None and obs_existing.state in ("terminated", "lost_reboot", "unknown"):
                return
            unk_obs = {"state": "unknown", "detail": "known handles exited; unverified tree", "unit": cgroup, "stop_requested": False}
            unk_res = {"status": "unknown", "detail": "known handles exited; unverified tree"}
            self._registry.save_observation(run_id, observed=unk_obs, result=unk_res)
            self._starter.restore_persisted_result(run_id, unk_res)

    def _record_natural_exit(self, run_id: str, cgroup: str, exit_code: int | None) -> None:
        from ._crossos_daemon import enrich_natural_exit_result
        with self._lock:
            rec = self._registry.get(run_id)
            if rec is None or rec.get("state") in ("stopped", "stop_pending") or rec.get("stop") is not None:
                return
            obs_existing = _read_observed(self._registry, run_id)
            if obs_existing is not None and obs_existing.state in ("terminated", "lost_reboot"):
                return
            code = "unknown" if exit_code is None else str(exit_code)
            observed = {"state": "terminated", "detail": f"exited:{code}", "unit": cgroup,
                        "stop_requested": False, "exit_code": exit_code}
            if (getattr(self._starter, "has_active_route_worker", lambda _r: False)(run_id) is True
                    or getattr(self._starter, "has_recorded_result", lambda _r: False)(run_id) is True
                    or isinstance(_read_field(self._registry, run_id, "result"), dict)):
                self._registry.save_observation(run_id, observed=observed, exit_code=exit_code)
                return
            result: dict[str, Any] = {"status": "unknown", "detail": f"exit_code={code}"}
            if exit_code is not None:
                result.update(status="ok" if exit_code == 0 else "failed", exit_code=exit_code)
                if exit_code != 0:
                    result["code"] = "engine_exited"
            with self._kill_tree._lock:
                entry = self._kill_tree._runs.get(cgroup)
                stdout = entry.stdout_bytes if entry is not None else None
            result = enrich_natural_exit_result(getattr(self._starter, "_state_dir", None), run_id, result, stdout_bytes=stdout)
            if (isinstance(_read_field(self._registry, run_id, "result"), dict)
                    or getattr(self._starter, "claim_result", lambda _r, _res: True)(run_id, result) is False):
                self._registry.save_observation(run_id, observed=observed, exit_code=exit_code)
                return
            try:
                self._registry.save_observation(run_id, observed=observed, result=result, exit_code=exit_code)
            except BaseException:
                unclaim = getattr(self._starter, "unclaim_result", None)
                if callable(unclaim):
                    unclaim(run_id, result)
                raise
        self._starter.record_result_and_notify(run_id, result)

    def _settle_pending_stop(self, run_id: str, cgroup: str, exit_code: int | None) -> bool:
        settled = False
        cb: Callable[[str], None] | None = None
        with self._lock:
            for _ in range(3):
                rec = self._registry.get(run_id)
                if rec is None or rec.get("state") != "stop_pending":
                    return False
                if rec.get("cgroup") != cgroup or "generation" not in rec:
                    return False
                stop_info = rec.get("stop")
                if not isinstance(stop_info, dict) or not stop_info.get("requested"):
                    return False
                if (stop_info.get("cgroup"), stop_info.get("cgroup_marker")) != (rec.get("cgroup"), rec.get("cgroup_marker")):
                    return False
                new_stop = dict(stop_info)
                new_stop["checks"] = int(new_stop.get("checks", 0)) + 1
                new_stop["reason"] = None
                members = rec.get("members") or []
                proof = {"proof": "empty", "cgroup": rec.get("cgroup"), "cgroup_marker": rec.get("cgroup_marker"),
                         "member_ids": sorted(m["member_id"] for m in members), "generation": rec["generation"]}
                updated = {**rec, "state": "stopped", "stop": new_stop, "stop_attestation": proof}
                try:
                    self._registry.put(updated)
                except StaleGeneration:
                    continue
                except (StopUnattested, events_db.StoreError):
                    return False
                if exit_code is not None:
                    obs = {"state": "terminated", "detail": "stopped", "unit": cgroup,
                           "stop_requested": True, "exit_code": exit_code}
                    with contextlib.suppress(events_db.StoreError):
                        self._registry.save_observation(run_id, observed=obs, exit_code=exit_code)
                settled = True
                cb = self._on_stop_settled
                break
        if settled and cb is not None:
            with contextlib.suppress(Exception):
                cb(run_id)
        return settled

    def _reconcile_pending_record(self, rec: dict[str, Any] | None) -> bool:
        if not isinstance(rec, dict) or rec.get("state") != "stop_pending": return False
        stop_info, cgroup = rec.get("stop"), rec.get("cgroup")
        if not isinstance(stop_info, dict) or not stop_info.get("requested") or not isinstance(cgroup, str) or not cgroup: return False
        settled, rc = self._kill_tree.poll_pending_stop(cgroup)
        return self._settle_pending_stop(rec["run_id"], cgroup, rc) if settled else False

    def reconcile_run(self, run_id: str) -> None:
        fast = getattr(self._registry, "is_terminal_inproc_no_stop", None)
        if callable(fast) and fast(run_id): return  # proven-terminal in-process run: nothing left to poll
        if self._reconcile_pending_record(self._registry.get(run_id)): return
        cgroup = _read_field(self._registry, run_id, "cgroup")
        if isinstance(cgroup, str) and cgroup: self._kill_tree.poll_natural_exit(cgroup)

    def reconcile_all(self) -> None:
        self._kill_tree.poll_all_natural_exits()
        if not self._registry.has_stop_pending(): return
        for rec in self._registry.list():
            if rec.get("state") == "stop_pending": self._reconcile_pending_record(rec)

    def start(self) -> None:
        if self._thread is not None: return
        self._stop_event.clear()
        def _loop() -> None:
            tick = 0
            while not self._stop_event.wait(0.05):
                if self._kill_tree.has_active_os_runs() or self._registry.has_stop_pending():
                    with contextlib.suppress(Exception): self.reconcile_all()
                    tick += 1
                    if tick % 5 == 0:
                        for rid, members in self._kill_tree.snapshot_win32_members().items():
                            if members is not None:
                                with contextlib.suppress(Exception): self._registry.save_member_pids(rid, members, clean_shutdown=False)
        self._thread = threading.Thread(target=_loop, name="crossos-exit-reconciler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        t, self._thread = self._thread, None
        if t is not None and t.is_alive(): t.join(timeout=2.0)
        self._kill_tree.set_natural_exit_callback(None); self._kill_tree.set_unverified_exit_callback(None)
        with self._lock: self._on_stop_settled = None
class CrossOSObservationRegistry:
    """``daemon.registry`` implementation backing ``DaemonControl._observe`` with live reconciliation."""

    def __init__(self, registry: DurableLocalRunRegistry, reconciler: CrossOSExitReconciler) -> None:
        self._registry, self._reconciler = registry, reconciler

    def get(self, run_id: str) -> CrossOSObservedRow:
        self._reconciler.reconcile_run(run_id)
        row = _read_observed(self._registry, run_id)
        if row is None:
            raise KeyError(run_id)
        return row

__all__ = ["CrossOSExitReconciler", "CrossOSObservationRegistry", "CrossOSObservedRow",
           "DurableLocalRunRegistry", "RUNS_DB_FILE", "adopt_persisted_process"]
