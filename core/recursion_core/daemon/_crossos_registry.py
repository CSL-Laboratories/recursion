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
from recursion_core.daemon._crossos_registry_helpers import (
    adopt_posix as _adopt_posix, adopt_win32 as _adopt_win32, copy_members as _copy_members,
    immutable_members as _immutable_members, reserve_cgroups as _reserve_cgroups,
)
from recursion_core.daemon._crossos_store import RUNS_DB_FILE, _open_runs_sqlite
from recursion_core.daemon._ephem_sqlite_flusher import (
    EphemeralSqliteFlusher, _Entry, _META_UPSERT, _RUN_UPSERT, _decode_meta_row, _flush_deferred_close,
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
_LIST_RUNS = InMemoryRunRegistry.list
_COPY_RECORD = _copy_record
_DUMPS, _LOADS = json.dumps, json.loads
_ENCODER = json.JSONEncoder(sort_keys=True)

def _encode(value):
    if json.dumps is _DUMPS and json.JSONEncoder is type(_ENCODER):
        return _ENCODER.encode(value)
    return json.dumps(value, sort_keys=True)

def _copy_field(value):
    t = type(value)
    if value is None or t is str or t is int or t is float or t is bool: return value
    if t is list and _immutable_members(value): return value.copy()
    return _copy_record(value) if t is dict else copy.deepcopy(value)

def _copy_meta(item):
    # A PID tuple makes _copy_record fall back to deepcopy. Seed its memo with the isolated list.
    members = item.get("member_pids")
    if _copy_record is _COPY_RECORD and type(members) is list and members and _immutable_members(members):
        return copy.deepcopy(item, {id(members): members.copy()})
    return _copy_record(item)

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
    """Return (tracked_run, verified_gone). Without a named Windows Job, only an empty,
    clean shutdown proves the tree gone. A stale PID snapshot cannot prove it.
    """
    if type(pid) is not int or pid <= 0 or not isinstance(create_time, str) or not create_time:
        return None, False
    if is_native_win32():
        return _adopt_win32(_proc, TrackedRun, run_id, cgroup, pid, create_time,
                            member_pids, clean_shutdown, job_name, on_exit)
    if os.name != "nt" and hasattr(os, "getpgid") and hasattr(os, "killpg"):
        return _adopt_posix(_proc, TrackedRun, os, sys, run_id, cgroup, pid, create_time, pgid, member_pids, on_exit)
    return None, False

class DurableLocalRunRegistry(InMemoryRunRegistry):
    """SQLite-backed durable ``RunRegistry`` preserving runs, client keys, and process metadata."""

    def __init__(self, state_dir: str | os.PathLike[str], *, processes: Callable[[int], bool] | None = None,
                 defer_ephemeral_runs: bool = False) -> None:
        self._db_lock, self._state_lock = threading.RLock(), threading.RLock()
        self._closed = self._store_dead = False
        self._pending_stops: set[str] | None = set()
        self._shutdown_writes = 0
        timing = (dict(idle_window_s=0.04, max_defer_s=0.45, batch_size=128)
                  if defer_ephemeral_runs and is_native_win32() else {})
        self._ephem_flusher = EphemeralSqliteFlusher(self._db_lock, self._flush_ephemeral_batch_locked, **timing)
        self._ephemeral_sync_tls = threading.local()
        self._conn: sqlite3.Connection | None = None
        self._initialized = False
        self._meta: dict[str, dict[str, Any]] = {}
        self._deferred_runs: dict[str, Any] = {}  # run_id -> frozen, already-validated run JSON
        self._committing_meta: set[str] = set()
        self._durable_inproc_runs: set[str] = set()
        self._defer_ephemeral_runs = bool(defer_ephemeral_runs)
        conn, self._db_path = _open_runs_sqlite(state_dir)
        try:
            records: list[dict[str, Any]] = []
            copy_rows = []
            for run_id, text in conn.execute("SELECT run_id, record_json FROM crossos_runs ORDER BY run_id"):
                try:
                    rec = json.loads(text)
                except ValueError:
                    raise events_db.StoreError("store_corrupt", f"invalid_run_json:{run_id}") from None
                if not isinstance(rec, dict) or rec.get("run_id") != run_id:
                    raise events_db.StoreError("store_corrupt", f"invalid_run_record:{run_id}")
                # Retain deepcopy's recursion errors for potentially deep records and isolation for custom decoders.
                if json.loads is not _LOADS or type(text) is not str or text.count("[") + text.count("{") > 64:
                    copy_rows.append(len(records))
                records.append(rec)
            for row in conn.execute(
                "SELECT run_id, pid, process_create_time, pgid, cgroup, observed_json, result_json, exit_code, member_pids_json "
                "FROM crossos_run_meta"
            ):
                self._meta[row[0]] = _decode_meta_row(row)
            super().__init__(processes=processes)
            # Fresh JSON trees are private. Keep the base registry's copy, marker and validation order.
            for i in copy_rows: records[i] = copy.deepcopy(records[i])
            for rec in records: self._reserve_marker(rec.get("cgroup_marker"))
            for rec in records:
                self._load_record(rec)
                self._store(rec)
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
        try: yield
        finally: self._ephemeral_sync_tls.depth = depth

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
                item = self._meta.get(run_id)
                cur = item.copy() if item else {"run_id": run_id}
                self._committing_meta.add(run_id)
            try:
                self._drain_ephemeral_locked(relax=False)
                yield cur
            finally:
                with self._state_lock:
                    self._committing_meta.discard(run_id)

    def _publish(self, rec: dict) -> None:
        # Under _lock or at startup. An interrupted publication must fall back to a scan.
        pending, self._pending_stops = self._pending_stops, None
        super()._store(rec)
        if pending is None: return
        if type(rec) is not dict or type(rec["run_id"]) is not str or type(rec.get("state")) is not str:
            return  # Custom equality requires the original scan.
        if rec["state"] == "stop_pending":
            pending.add(rec["run_id"])
        elif pending:
            pending.discard(rec["run_id"])
        self._pending_stops = pending

    def _store(self, rec: dict) -> None:
        if not self._initialized:
            return self._publish(rec)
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
                    return self._publish(rec)
        payload = _encode(rec)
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
                if state == "stopped": self._meta[rid] = cur
        self._publish(rec)

    def save_process_meta(
        self, run_id: str, *, pid: int | None, process_create_time: str | None, pgid: int | None,
        cgroup: str | None, observed: dict[str, Any] | None = None,
        member_pids: list[tuple[int, str]] | None = None, job_name: str | None = None,
    ) -> None:
        with self._durable_write(run_id) as cur:
            cur.update(pid=pid, process_create_time=process_create_time, pgid=pgid, cgroup=cgroup)
            is_pf = isinstance(observed, dict) and observed.get("detail") == "result_publish_failed"
            if observed is not None and (is_pf or not _terminal_observation(cur.get("observed"))):
                cur["observed"] = _copy_record(observed)
            if member_pids is not None:
                cur["member_pids"], cur["clean_shutdown"] = _copy_members(list(member_pids)), False
            if job_name is not None: cur["job_name"] = job_name
            self._persist_meta_locked(run_id, cur)

    def save_member_pids(self, run_id: str, member_pids: list[tuple[int, str]], *, clean_shutdown: bool = False) -> None:
        with self._durable_write(run_id) as cur:
            norm, clean = list(member_pids), bool(clean_shutdown)
            if cur.get("member_pids") == norm and bool(cur.get("clean_shutdown")) == clean: return
            cur["member_pids"], cur["clean_shutdown"] = _copy_members(norm), clean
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
        obs_s = _encode(obs) if obs is not None else None
        res_s = _encode(res) if res is not None else None
        with self._durable_write(run_id) as cur:
            if obs is None and not isinstance(cur.get("observed"), dict): return
            if cgroup is not None and not cur.get("cgroup"): cur["cgroup"] = cgroup
            cur_pf = isinstance(cur.get("observed"), dict) and cur["observed"].get("detail") == "result_publish_failed"
            if obs is not None and (not cur_pf or obs.get("detail") == "result_publish_failed"): cur["observed"] = obs
            else: obs_s = None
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
            self._meta[run_id] = cur

    def _flush_ephemeral_batch_locked(self, batch: list[_Entry], relax: bool) -> None:
        background = threading.current_thread() is self._ephem_flusher._worker
        self._commit_with_sync_locked(relax=relax, err_prefix="runs_ephem_flush",
                                      write_fn=lambda: _write_rows(self._conn, batch, background=background))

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
            item = self._meta.get(run_id)
            cur = item.copy() if item else {"run_id": run_id}
            if cgroup is not None and not cur.get("cgroup"): cur["cgroup"] = cgroup
            cur_obs = cur.get("observed")
            cur_pf = isinstance(cur_obs, dict) and cur_obs.get("detail") == "result_publish_failed"
            obs_pf = obs.get("detail") == "result_publish_failed"
            if obs_pf or (not cur_pf and (not shutdown or not _terminal_observation(cur_obs))):
                cur["observed"] = obs
            if res is not None: cur["result"] = res
            if exit_code is not None: cur["exit_code"] = exit_code
            def_run = self._deferred_runs.get(run_id)
            frozen_meta = _freeze_meta_row(run_id, cur, obs_s if cur["observed"] is obs else None, res_s)
            enqueued, need_start = self._ephem_flusher.enqueue_locked_state(
                run_id, frozen_meta, def_run, durable=durable or must_sync)
            if not enqueued:
                raise events_db.StoreError("store_closed")
            self._meta[run_id] = cur
            self._deferred_runs.pop(run_id, None)
        if need_start: self._ephem_flusher.ensure_worker_started()
        return True

    def get_meta_observed(self, run_id: str) -> CrossOSObservedRow | None:
        with self._state_lock: return _observed_row(self._meta.get(run_id))
    def get_meta_field(self, run_id: str, field: str, default: Any = None) -> Any:
        return self.get_meta_fields(run_id, (field,), default)[0]
    def get_meta_fields(self, run_id: str, fields: tuple[str, ...] | list[str], default: Any = None) -> tuple[Any, ...]:
        with self._state_lock:
            item = self._meta.get(run_id) or {}
            if type(fields) is tuple and len(fields) == 1:
                field = fields[0]
                return (_copy_field(item[field]) if field in item else default,)
            return tuple([_copy_field(item[field]) if field in item else default for field in fields])
    def has_meta_field(self, run_id: str, field: str) -> bool:
        with self._state_lock:
            item = self._meta.get(run_id)
            return item is not None and item.get(field) is not None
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
    def get_meta(self, run_id: str) -> dict[str, Any] | None:
        with self._state_lock:
            item = self._meta.get(run_id)
            return _copy_meta(item) if item is not None else None
    def all_meta(self) -> dict[str, dict[str, Any]]:
        with self._state_lock:
            return {k: _copy_meta(v) for k, v in self._meta.items()}
    def has_stop_pending(self) -> bool:
        with self._lock:
            if self._pending_stops is not None: return bool(self._pending_stops)
            return any(rec.get("state") == "stop_pending" for rec in self._runs.values())

    def _pending_records(self):
        if type(self).list is not _LIST_RUNS or "list" in vars(self): return self.list()
        with self._lock:
            ids = self._pending_stops
            records = [self._runs[rid] for rid in sorted(ids)] if ids is not None else None
        return self.list() if records is None else [_copy_record(rec) for rec in records]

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
        for run_id, meta in all_meta.items():
            if isinstance(meta.get("result"), dict):
                self._starter.restore_persisted_result(run_id, meta["result"])
        _reserve_cgroups(self._kill_tree, all_recs, all_meta)
        for rec in all_recs:
            run_id, state = rec["run_id"], rec.get("state")
            if state not in ("starting", "running", "stop_pending"): continue
            meta = self._registry.get_meta(run_id)
            if state == "starting" and meta is None:
                with contextlib.suppress(StaleGeneration, events_db.StoreError):
                    self._registry.put({**rec, "state": "start_failed"})
                continue
            if meta is None:
                if in_process_run_id(rec.get("cgroup")) is None: continue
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
                    clean_shutdown=bool(meta.get("clean_shutdown")), job_name=meta.get("job_name"),
                    on_exit=lambda p=pid: self._starter.release_pid(p),
                )
                if state == "starting":
                    with contextlib.suppress(StaleGeneration, events_db.StoreError):
                        rec = self._registry.put({**rec, "state": "running", "cgroup": cg})
                if (entry is not None and state == "stop_pending"
                        and isinstance(rec.get("stop"), dict) and rec["stop"].get("requested")):
                    entry.stop_requested = True
                    entry.stop_escalate_at = time.monotonic()
                with contextlib.suppress(events_db.StoreError):
                    self._registry.save_clean_shutdown(run_id, clean_shutdown=False)
                if entry is not None:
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
                            self._kill_tree.register(TrackedRun(run_id=run_id, cgroup=cg, confirmed_empty=True,
                                                              stop_requested=stop_req))
            elif isinstance(cg, str) and cg:
                # In-process callback handles cannot survive daemon restart: report unknown honestly.
                unk = {"state": "unknown", "detail": "callback handle lost across restart",
                       "unit": cg, "stop_requested": bool(rec.get("stop"))}
                self._registry.save_process_meta(run_id, pid=None, process_create_time=None, pgid=None, cgroup=cg, observed=unk)
        return adopted_count

    def _skip_exit(self, run_id, states):
        rec = self._registry.get(run_id)
        if rec is None or rec.get("state") in ("stopped", "stop_pending") or rec.get("stop") is not None: return True
        obs = _read_observed(self._registry, run_id)
        return obs is not None and obs.state in states

    def _record_unverified_exit(self, run_id: str, cgroup: str) -> None:
        with self._lock:
            if self._skip_exit(run_id, ("terminated", "lost_reboot", "unknown")): return
            unk_obs = {"state": "unknown", "detail": "known handles exited; unverified tree", "unit": cgroup, "stop_requested": False}
            unk_res = {"status": "unknown", "detail": "known handles exited; unverified tree"}
            self._registry.save_observation(run_id, observed=unk_obs, result=unk_res)
            self._starter.restore_persisted_result(run_id, unk_res)

    def _record_natural_exit(self, run_id: str, cgroup: str, exit_code: int | None) -> None:
        from ._crossos_daemon import enrich_natural_exit_result
        with self._lock:
            if self._skip_exit(run_id, ("terminated", "lost_reboot")): return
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
        with self._lock:
            for _ in range(3):
                rec = self._registry.get(run_id)
                if rec is None or rec.get("state") != "stop_pending": return False
                if rec.get("cgroup") != cgroup or "generation" not in rec: return False
                stop_info = rec.get("stop")
                if not isinstance(stop_info, dict) or not stop_info.get("requested"): return False
                if (stop_info.get("cgroup"), stop_info.get("cgroup_marker")) != (rec.get("cgroup"), rec.get("cgroup_marker")):
                    return False
                new_stop = dict(stop_info)
                new_stop["checks"], new_stop["reason"] = int(new_stop.get("checks", 0)) + 1, None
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
                cb = self._on_stop_settled
                break
            else:
                return False
        if cb is not None:
            with contextlib.suppress(Exception): cb(run_id)
        return True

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
        reg = self._registry
        for rec in reg._pending_records() if type(reg) is DurableLocalRunRegistry else reg.list():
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
