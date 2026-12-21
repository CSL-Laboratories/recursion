"""Durable SQLite-backed run registry, process restart re-adoption, and exit reconciliation.

Persists ``ControlAPI`` run records (including ``start_key`` client-key deduplication and CAS
generations) plus verified process identity ``(pid, process_create_time, pgid, member_pids)``
and terminal observations/results in ``<state_dir>/crossos_runs.sqlite3`` with owner-only
Win32 DACL / POSIX ``0600`` hardening. Emits ONLY canonical ``control/recovery.py`` error codes.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sqlite3
import stat
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from recursion_core.control.registry import InMemoryRunRegistry, StaleGeneration, StopUnattested, _copy_record
from recursion_core.daemon._crossos_killtree import CrossOSKillTree, TrackedRun
from recursion_core.daemon._crossos_proc import (
    close_win32_job, darwin_pgroup_has_verified_descendant, linux_boot_id,
    linux_pgroup_has_verified_descendant, open_win32_job, parse_linux_create_time,
    read_process_create_time, read_process_zombie_create_time, win32_job_active_processes,
    win32_open_verified_job_leader, win32_open_verified_tree_handles,
)
from recursion_core.daemon._crossos_store import (
    _win32_check_existing_file, _win32_harden_file_dacl, _win32_open_verified_folder,
)
from recursion_core.daemon._in_process_launcher import in_process_run_id, is_in_process_engine
from recursion_core.events import db as events_db
from recursion_core.hostos.persistence import is_native_win32

log = logging.getLogger(__name__)
RUNS_DB_FILE = "crossos_runs.sqlite3"
_SCHEMA_SQL = (
    "CREATE TABLE IF NOT EXISTS crossos_runs ("
    "run_id TEXT PRIMARY KEY NOT NULL, record_json TEXT NOT NULL, updated_at REAL NOT NULL);"
    "CREATE TABLE IF NOT EXISTS crossos_run_meta ("
    "run_id TEXT PRIMARY KEY NOT NULL, pid INTEGER, process_create_time TEXT, pgid INTEGER, "
    "cgroup TEXT, observed_json TEXT, result_json TEXT, exit_code INTEGER, member_pids_json TEXT, "
    "updated_at REAL NOT NULL);"
)

@dataclass(frozen=True)
class CrossOSObservedRow:
    """Observation row matching ``DaemonControl._observe`` attributes."""

    state: str
    detail: str
    unit: str
    stop_requested: bool = False
    exit_code: int | None = None

def _ensure_meta_columns(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(crossos_run_meta)")}
    if "member_pids_json" not in cols:
        conn.execute("ALTER TABLE crossos_run_meta ADD COLUMN member_pids_json TEXT")
        conn.commit()

def _posix_verify_and_prepare_runs_db(folder: str, db_name: str) -> str:
    uid = os.geteuid()
    try:
        dinfo = os.lstat(folder)
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"state_dir_unreadable:{type(exc).__name__}") from None
    if stat.S_ISLNK(dinfo.st_mode) or not stat.S_ISDIR(dinfo.st_mode):
        raise events_db.StoreError("state_dir_not_a_folder")
    if dinfo.st_uid != uid or (dinfo.st_mode & 0o077):
        raise events_db.StoreError("store_unavailable", "state_dir_permissions_refused")
    db_path = os.path.join(folder, db_name)
    for suffix in ("", "-wal", "-shm", "-journal"):
        cand = db_path + suffix
        try:
            info = os.lstat(cand)
        except FileNotFoundError:
            continue
        except OSError:
            raise events_db.StoreError("store_unavailable", "runs_db_unreadable") from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise events_db.StoreError("store_unavailable", "runs_db_not_regular")
        if info.st_uid != uid or (info.st_mode & 0o077):
            raise events_db.StoreError("store_unavailable", "runs_db_permissions_refused")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(db_path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1:
                raise events_db.StoreError("store_unavailable", "runs_db_invalid")
            if info.st_mode & 0o077:
                os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    except events_db.StoreError:
        raise
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"runs_db_open:{type(exc).__name__}") from None
    return db_path

def _posix_tighten_sidecars(db_path: str) -> None:
    uid = os.geteuid()
    for suffix in ("", "-wal", "-shm"):
        cand = db_path + suffix
        try:
            info = os.lstat(cand)
        except OSError:
            continue
        if not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode) and info.st_uid == uid and (info.st_mode & 0o077):
            with contextlib.suppress(OSError):
                os.chmod(cand, 0o600)
def _init_runs_conn(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0, check_same_thread=False)
    try:
        for stmt in ("PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL", "PRAGMA busy_timeout=5000"):
            conn.execute(stmt)
        conn.executescript(_SCHEMA_SQL)
        _ensure_meta_columns(conn)
        conn.commit()
    except BaseException:
        conn.close()
        raise
    return conn

def _open_runs_sqlite(state_dir: str | os.PathLike[str]) -> tuple[sqlite3.Connection, str]:
    if events_db.fcntl is None and not is_native_win32():
        raise events_db.StoreError("unsupported_platform")
    events_db._refuse_sqlite_wal_bug()
    try:
        folder = os.path.abspath(os.fspath(state_dir))
    except TypeError:
        raise events_db.StoreError("state_dir_not_a_folder") from None
    if not os.path.isdir(folder):
        raise events_db.StoreError("state_dir_not_a_folder")

    db_path = os.path.join(folder, RUNS_DB_FILE)
    if is_native_win32():
        real, dir_h, sid, allowed_owners, sddl = _win32_open_verified_folder(folder)
        try:
            for suffix in ("", "-wal", "-shm", "-journal"):
                _win32_check_existing_file(real, dir_h, RUNS_DB_FILE + suffix, sid, allowed_owners, sddl, "store_path")
            _win32_harden_file_dacl(real, dir_h, RUNS_DB_FILE, sid, allowed_owners, sddl, create_if_missing=True)
            conn = _init_runs_conn(db_path)
            for suffix in ("", "-wal", "-shm"):
                _win32_harden_file_dacl(real, dir_h, RUNS_DB_FILE + suffix, sid, allowed_owners, sddl, create_if_missing=False)
            return conn, db_path
        except events_db.StoreError:
            raise
        except sqlite3.Error as exc:
            raise events_db.StoreError("store_unavailable", f"runs_db_sqlite:{type(exc).__name__}") from None
        finally:
            real.release_handle(dir_h)

    db_path = _posix_verify_and_prepare_runs_db(folder, RUNS_DB_FILE)
    try:
        conn = _init_runs_conn(db_path)
    except sqlite3.Error as exc:
        raise events_db.StoreError("store_unavailable", f"runs_db_sqlite:{type(exc).__name__}") from None
    _posix_tighten_sidecars(db_path)
    return conn, db_path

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
        reopened_job = open_win32_job(job_name)
        if reopened_job is not None:
            active = win32_job_active_processes(reopened_job)
            if active is None:
                close_win32_job(reopened_job)
                return None, False
            if active == 0:
                close_win32_job(reopened_job)
                return None, True
            leader_h = win32_open_verified_job_leader(pid, create_time, reopened_job)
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
        verified, _all_seeds_gone = win32_open_verified_tree_handles(seeds)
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
        parsed_linux = parse_linux_create_time(create_time)
        if parsed_linux is not None:
            cur_boot = linux_boot_id()
            if cur_boot is not None and parsed_linux[0] != cur_boot:
                return None, True  # Kernel boot_id changed: host rebooted, run is provably gone!
        actual_ct = read_process_create_time(pid)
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
                linux_pgroup_has_verified_descendant(pid, create_time)
                or darwin_pgroup_has_verified_descendant(pid, create_time)
            ):
                return TrackedRun(
                    run_id=run_id, cgroup=cgroup, pgid=pid, create_time=create_time,
                    adopted_posix=True, on_exit=on_exit,
                ), False
            if read_process_zombie_create_time(pid) == create_time:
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

class DurableLocalRunRegistry(InMemoryRunRegistry):
    """SQLite-backed durable ``RunRegistry`` preserving runs, client keys, and process metadata."""

    def __init__(self, state_dir: str | os.PathLike[str], *, processes: Callable[[int], bool] | None = None) -> None:
        self._db_lock = threading.RLock()
        self._ephemeral_sync_tls = threading.local()
        self._conn: sqlite3.Connection | None = None
        self._initialized = False
        self._meta: dict[str, dict[str, Any]] = {}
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
            for row in conn.execute(
                "SELECT run_id, pid, process_create_time, pgid, cgroup, observed_json, result_json, exit_code, member_pids_json "
                "FROM crossos_run_meta"
            ):
                rid, pid, ct, pgid, cg, obs_s, res_s, ec, mem_s = row
                try:
                    obs = json.loads(obs_s) if obs_s else None
                    res = json.loads(res_s) if res_s else None
                    raw_mem = json.loads(mem_s) if mem_s else None
                except ValueError:
                    raise events_db.StoreError("store_corrupt", f"invalid_meta_json:{rid}") from None
                clean_sd = False
                job_name: str | None = None
                if isinstance(raw_mem, dict):
                    clean_sd = bool(raw_mem.get("clean_shutdown"))
                    raw_jn = raw_mem.get("job_name")
                    job_name = raw_jn if isinstance(raw_jn, str) and raw_jn else None
                    raw_items = raw_mem.get("members") or []
                elif isinstance(raw_mem, list):
                    raw_items = raw_mem
                else:
                    raw_items = []
                members = [
                    (int(m[0]), str(m[1])) for m in raw_items
                    if isinstance(m, list) and len(m) == 2 and type(m[0]) is int and isinstance(m[1], str)
                ]
                self._meta[rid] = {
                    "run_id": rid, "pid": pid, "process_create_time": ct, "pgid": pgid,
                    "cgroup": cg, "observed": obs, "result": res, "exit_code": ec,
                    "member_pids": members, "clean_shutdown": clean_sd, "job_name": job_name,
                }
            super().__init__(records, processes=processes)
            self._conn = conn
            self._initialized = True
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

    def _store(self, rec: dict) -> None:
        if self._initialized:
            payload, now = json.dumps(rec, sort_keys=True), time.time()
            ephemeral = (
                is_in_process_engine(rec.get("engine"))
                and rec.get("state") in ("starting", "running")
                and (not rec.get("start_key") or getattr(self._ephemeral_sync_tls, "depth", 0) > 0)
            )
            with self._db_lock:
                if self._conn is None:
                    raise events_db.StoreError("store_closed")
                stopped_meta: dict[str, Any] | None = None
                relaxed = False
                try:
                    if ephemeral and not self._conn.in_transaction:
                        relaxed = True
                        self._conn.execute("PRAGMA synchronous=NORMAL")
                    self._conn.execute(
                        "INSERT INTO crossos_runs(run_id, record_json, updated_at) VALUES(?, ?, ?) "
                        "ON CONFLICT(run_id) DO UPDATE SET record_json=excluded.record_json, updated_at=excluded.updated_at",
                        (rec["run_id"], payload, now),
                    )
                    if rec.get("state") == "stopped":
                        cur = dict(self._meta.get(rec["run_id"]) or {"run_id": rec["run_id"]})
                        cg = rec.get("cgroup") or cur.get("cgroup") or ""
                        cur["cgroup"] = cg
                        prev = cur.get("observed") if isinstance(cur.get("observed"), dict) else {}
                        cur["observed"] = (
                            {**prev, "unit": cg or prev.get("unit", ""), "stop_requested": True}
                            if prev.get("state") in ("terminated", "lost_reboot")
                            else {"state": "terminated", "detail": "stopped", "unit": cg, "stop_requested": True}
                        )
                        self._persist_meta_locked(rec["run_id"], cur, commit=False)
                        stopped_meta = cur
                    self._conn.commit()
                except BaseException as exc:
                    if self._conn is not None and self._conn.in_transaction:
                        with contextlib.suppress(sqlite3.Error):
                            self._conn.rollback()
                    if isinstance(exc, sqlite3.Error):
                        raise events_db.StoreError("store_unavailable", f"runs_db_write:{type(exc).__name__}") from None
                    raise
                finally:
                    if relaxed and self._conn is not None:
                        try:
                            if self._conn.in_transaction:
                                self._conn.rollback()
                            self._conn.execute("PRAGMA synchronous=FULL")
                        except BaseException as rexc:
                            dead, self._conn = self._conn, None
                            with contextlib.suppress(sqlite3.Error):
                                dead.close()
                            if not isinstance(rexc, sqlite3.Error):
                                raise
                if stopped_meta is not None:
                    self._meta[rec["run_id"]] = _copy_record(stopped_meta)
        super()._store(rec)

    def save_process_meta(
        self, run_id: str, *, pid: int | None, process_create_time: str | None, pgid: int | None,
        cgroup: str | None, observed: dict[str, Any] | None = None,
        member_pids: list[tuple[int, str]] | None = None, job_name: str | None = None,
    ) -> None:
        with self._db_lock:
            cur = dict(self._meta.get(run_id) or {"run_id": run_id})
            cur.update(pid=pid, process_create_time=process_create_time, pgid=pgid, cgroup=cgroup)
            prev_obs = cur.get("observed")
            if observed is not None and not (
                isinstance(prev_obs, dict) and prev_obs.get("state") in ("terminated", "lost_reboot")
            ):
                cur["observed"] = _copy_record(observed)
            if member_pids is not None:
                cur["member_pids"] = list(member_pids)
                cur["clean_shutdown"] = False
            if job_name is not None:
                cur["job_name"] = job_name
            self._persist_meta_locked(run_id, cur)

    def save_member_pids(self, run_id: str, member_pids: list[tuple[int, str]], *, clean_shutdown: bool = False) -> None:
        with self._db_lock:
            existing, norm, clean = self._meta.get(run_id), list(member_pids), bool(clean_shutdown)
            if existing is not None and "member_pids" in existing and existing["member_pids"] == norm and bool(existing.get("clean_shutdown")) == clean: return
            cur = dict(existing or {"run_id": run_id})
            cur["member_pids"], cur["clean_shutdown"] = norm, clean
            self._persist_meta_locked(run_id, cur)
    def save_clean_shutdown(self, run_id: str, *, clean_shutdown: bool) -> None:
        with self._db_lock:
            cur = dict(self._meta.get(run_id) or {"run_id": run_id})
            cur["clean_shutdown"] = bool(clean_shutdown)
            self._persist_meta_locked(run_id, cur)
    def save_observation(self, run_id: str, *, observed: dict[str, Any],
                         result: dict[str, Any] | None = None, exit_code: int | None = None) -> None:
        with self._db_lock:
            cur = dict(self._meta.get(run_id) or {"run_id": run_id})
            cur["observed"] = _copy_record(observed)
            if result is not None: cur["result"] = _copy_record(result)
            if exit_code is not None: cur["exit_code"] = int(exit_code)
            self._persist_meta_locked(run_id, cur)

    def _persist_meta_locked(self, run_id: str, cur: dict[str, Any], *, commit: bool = True) -> None:
        if self._conn is None:
            return
        obs_s = json.dumps(cur["observed"], sort_keys=True) if cur.get("observed") is not None else None
        res_s = json.dumps(cur["result"], sort_keys=True) if cur.get("result") is not None else None
        mem_list = cur.get("member_pids") or []
        clean_sd, job_name = bool(cur.get("clean_shutdown")), cur.get("job_name")
        if mem_list or clean_sd or job_name:
            payload_mem: dict[str, Any] = {"clean_shutdown": clean_sd, "members": [[int(p), str(ct)] for p, ct in mem_list]}
            if isinstance(job_name, str) and job_name:
                payload_mem["job_name"] = job_name
            mem_s: str | None = json.dumps(payload_mem, sort_keys=True)
        else:
            mem_s = None
        try:
            self._conn.execute(
                "INSERT INTO crossos_run_meta(run_id, pid, process_create_time, pgid, cgroup, "
                "observed_json, result_json, exit_code, member_pids_json, updated_at) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(run_id) DO UPDATE SET pid=excluded.pid, "
                "process_create_time=excluded.process_create_time, pgid=excluded.pgid, cgroup=excluded.cgroup, "
                "observed_json=excluded.observed_json, result_json=excluded.result_json, "
                "exit_code=excluded.exit_code, member_pids_json=excluded.member_pids_json, updated_at=excluded.updated_at",
                (run_id, cur.get("pid"), cur.get("process_create_time"), cur.get("pgid"), cur.get("cgroup"),
                 obs_s, res_s, cur.get("exit_code"), mem_s, time.time()),
            )
            if commit:
                self._conn.commit()
        except sqlite3.Error as exc:
            if not commit:
                raise
            with contextlib.suppress(sqlite3.Error):
                self._conn.rollback()
            raise events_db.StoreError("store_unavailable", f"runs_meta_write:{type(exc).__name__}") from None
        if commit:
            self._meta[run_id] = _copy_record(cur)

    def get_meta(self, run_id: str) -> dict[str, Any] | None:
        with self._db_lock:
            item = self._meta.get(run_id)
            return _copy_record(item) if item is not None else None
    def all_meta(self) -> dict[str, dict[str, Any]]:
        with self._db_lock:
            return {k: _copy_record(v) for k, v in self._meta.items()}
    def has_stop_pending(self) -> bool:
        with self._lock:
            return any(rec.get("state") == "stop_pending" for rec in self._runs.values())

    def close(self) -> None:
        with self._db_lock:
            conn, self._conn = self._conn, None
            if conn is not None:
                with contextlib.suppress(sqlite3.Error): conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                with contextlib.suppress(sqlite3.Error): conn.close()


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
            meta = self._registry.get_meta(run_id)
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
                        close_win32_job(entry.job_handle)
                        for h in entry.adopted_win32_handles:
                            close_win32_job(h)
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
            meta = self._registry.get_meta(run_id)
            obs_existing = meta.get("observed") if isinstance(meta, dict) else None
            if isinstance(obs_existing, dict) and obs_existing.get("state") in ("terminated", "lost_reboot", "unknown"):
                return
            unk_obs = {"state": "unknown", "detail": "known handles exited; unverified tree", "unit": cgroup, "stop_requested": False}
            unk_res = {"status": "unknown", "detail": "known handles exited; unverified tree"}
            self._registry.save_observation(run_id, observed=unk_obs, result=unk_res)
            self._starter.restore_persisted_result(run_id, unk_res)

    def _record_natural_exit(self, run_id: str, cgroup: str, exit_code: int | None) -> None:
        from ._crossos_daemon import enrich_natural_exit_result
        result_to_notify: dict[str, Any] | None = None
        with self._lock:
            rec = self._registry.get(run_id)
            if rec is None or rec.get("state") in ("stopped", "stop_pending") or rec.get("stop") is not None:
                return
            meta = self._registry.get_meta(run_id)
            obs_existing = meta.get("observed") if isinstance(meta, dict) else None
            if isinstance(obs_existing, dict) and obs_existing.get("state") in ("terminated", "lost_reboot"):
                return
            if exit_code == 0:
                result: dict[str, Any] = {"status": "ok", "detail": "exit_code=0", "exit_code": 0}
                detail_obs = "exited:0"
            elif exit_code is None:
                result = {"status": "unknown", "detail": "exit_code=unknown"}
                detail_obs = "exited:unknown"
            else:
                result = {"status": "failed", "code": "engine_exited", "detail": f"exit_code={exit_code}", "exit_code": exit_code}
                detail_obs = f"exited:{exit_code}"
            observed = {
                "state": "terminated", "detail": detail_obs, "unit": cgroup,
                "stop_requested": False, "exit_code": exit_code,
            }
            if getattr(self._starter, "has_active_route_worker", lambda _rid: False)(run_id) is True:
                self._registry.save_observation(run_id, observed=observed, exit_code=exit_code)
                return
            with self._kill_tree._lock:
                entry = self._kill_tree._runs.get(cgroup)
                stdout = entry.stdout_bytes if entry is not None else None
            result = enrich_natural_exit_result(getattr(self._starter, "_state_dir", None), run_id, result, stdout_bytes=stdout)
            self._registry.save_observation(run_id, observed=observed, result=result, exit_code=exit_code)
            result_to_notify = result
        if result_to_notify is not None:
            self._starter.record_result_and_notify(run_id, result_to_notify)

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
                proof = {
                    "proof": "empty",
                    "cgroup": rec.get("cgroup"),
                    "cgroup_marker": rec.get("cgroup_marker"),
                    "member_ids": sorted(m["member_id"] for m in members),
                    "generation": rec["generation"],
                }
                updated = {**rec, "state": "stopped", "stop": new_stop, "stop_attestation": proof}
                try:
                    self._registry.put(updated)
                except StaleGeneration:
                    continue
                except (StopUnattested, events_db.StoreError):
                    return False
                if exit_code is not None:
                    obs = {
                        "state": "terminated", "detail": "stopped", "unit": cgroup,
                        "stop_requested": True, "exit_code": exit_code,
                    }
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
        if not isinstance(rec, dict) or rec.get("state") != "stop_pending":
            return False
        stop_info, cgroup = rec.get("stop"), rec.get("cgroup")
        if not isinstance(stop_info, dict) or not stop_info.get("requested") or not isinstance(cgroup, str) or not cgroup:
            return False
        settled, rc = self._kill_tree.poll_pending_stop(cgroup)
        return self._settle_pending_stop(rec["run_id"], cgroup, rc) if settled else False

    def reconcile_run(self, run_id: str) -> None:
        if self._reconcile_pending_record(self._registry.get(run_id)):
            return
        meta = self._registry.get_meta(run_id)
        cgroup = meta.get("cgroup") if isinstance(meta, dict) else None
        if isinstance(cgroup, str) and cgroup:
            self._kill_tree.poll_natural_exit(cgroup)

    def reconcile_all(self) -> None:
        self._kill_tree.poll_all_natural_exits()
        if not self._registry.has_stop_pending():
            return
        for rec in self._registry.list():
            if rec.get("state") == "stop_pending": self._reconcile_pending_record(rec)

    def start(self) -> None:
        if self._thread is not None:
            return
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
        self._kill_tree.set_natural_exit_callback(None)
        self._kill_tree.set_unverified_exit_callback(None)
        with self._lock: self._on_stop_settled = None


class CrossOSObservationRegistry:
    """``daemon.registry`` implementation backing ``DaemonControl._observe`` with live reconciliation."""

    def __init__(self, registry: DurableLocalRunRegistry, reconciler: CrossOSExitReconciler) -> None:
        self._registry, self._reconciler = registry, reconciler

    def get(self, run_id: str) -> CrossOSObservedRow:
        self._reconciler.reconcile_run(run_id)
        meta = self._registry.get_meta(run_id)
        obs = meta.get("observed") if isinstance(meta, dict) else None
        if not isinstance(obs, dict) or not isinstance(obs.get("state"), str):
            raise KeyError(run_id)
        return CrossOSObservedRow(
            state=str(obs["state"]), detail=str(obs.get("detail", "")),
            unit=str(obs.get("unit") or meta.get("cgroup") or ""),
            stop_requested=bool(obs.get("stop_requested", False)), exit_code=obs.get("exit_code"),
        )


__all__ = [
    "CrossOSExitReconciler", "CrossOSObservationRegistry", "CrossOSObservedRow",
    "DurableLocalRunRegistry", "RUNS_DB_FILE", "adopt_persisted_process",
]
