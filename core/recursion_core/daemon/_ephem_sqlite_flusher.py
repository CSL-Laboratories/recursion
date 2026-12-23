"""Coalesce ephemeral run snapshots without putting SQLite on the result path."""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

log = logging.getLogger(__name__)

_Record = dict[str, Any]
_Entry = tuple[str, _Record, _Record | None]

_RUN_UPSERT = (
    "INSERT INTO crossos_runs(run_id, record_json, updated_at) VALUES(?, ?, ?) "
    "ON CONFLICT(run_id) DO UPDATE SET record_json=excluded.record_json, updated_at=excluded.updated_at"
)
_META_UPSERT = (
    "INSERT INTO crossos_run_meta(run_id, pid, process_create_time, pgid, cgroup, "
    "observed_json, result_json, exit_code, member_pids_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
    "ON CONFLICT(run_id) DO UPDATE SET pid=excluded.pid, process_create_time=excluded.process_create_time, "
    "pgid=excluded.pgid, cgroup=excluded.cgroup, observed_json=excluded.observed_json, "
    "result_json=excluded.result_json, exit_code=excluded.exit_code, "
    "member_pids_json=excluded.member_pids_json, updated_at=excluded.updated_at"
)


def _meta_row_args(run_id: str, cur: dict[str, Any], obs_s: str | None = None, res_s: str | None = None) -> tuple:
    if obs_s is None and cur.get("observed") is not None:
        obs_s = json.dumps(cur["observed"], sort_keys=True)
    if res_s is None and cur.get("result") is not None:
        res_s = json.dumps(cur["result"], sort_keys=True)
    members, clean, job = cur.get("member_pids") or [], bool(cur.get("clean_shutdown")), cur.get("job_name")
    mem_s = None
    if members or clean or job:
        payload: dict[str, Any] = {"clean_shutdown": clean, "members": [[int(p), str(ct)] for p, ct in members]}
        if isinstance(job, str) and job:
            payload["job_name"] = job
        mem_s = json.dumps(payload, sort_keys=True)
    return (run_id, cur.get("pid"), cur.get("process_create_time"), cur.get("pgid"), cur.get("cgroup"),
            obs_s, res_s, cur.get("exit_code"), mem_s, time.time())


class EphemeralSqliteFlusher:
    """The queue is a leaf below the registry's database and state locks.

    Only the database lock serializes writers. A drain takes ownership of a
    batch under that lock and keeps it until commit or restoration, so another
    writer never has to wait for an in-flight batch on a condition variable.
    """

    def __init__(
        self, db_lock: threading.RLock, write_batch: Callable[[list[_Entry], bool], None], *,
        idle_window_s: float = 0.025, max_defer_s: float = 0.25, batch_size: int = 64,
    ) -> None:
        self._db_lock = db_lock
        self._write_batch = write_batch
        self._idle_window_s = idle_window_s
        self._max_defer_s = max_defer_s
        self._batch_size = batch_size
        self._q_lock = threading.Lock()
        self._cond = threading.Condition(self._q_lock)
        self._pending: dict[str, _Entry] = {}
        self._deadline = self._idle_until = self._retry_at = 0.0
        self._last_error: BaseException | None = None
        self._closed = False
        self._worker: threading.Thread | None = None
        self._starting = False

    @staticmethod
    def _merge(pending: dict[str, _Entry], run_id: str, cur: _Record, def_run: _Record | None) -> None:
        if def_run is None and run_id in pending:
            def_run = pending[run_id][2]
        pending[run_id] = (run_id, cur, def_run)

    def enqueue_locked_state(self, run_id: str, cur: _Record, def_run: _Record | None) -> tuple[bool, bool]:
        """Publish immutable snapshots while the registry state lock is held."""
        with self._cond:
            if self._closed:
                return False, False
            now = time.monotonic()
            size = len(self._pending)
            if not size:
                self._deadline = now + self._max_defer_s
            self._idle_until = now + self._idle_window_s
            self._merge(self._pending, run_id, cur, def_run)
            # Later arrivals can postpone the idle deadline. Only a newly
            # nonempty queue or crossing the size threshold needs a wakeup.
            if not size or size < self._batch_size <= len(self._pending):
                self._cond.notify()
            return True, self._worker is None

    def ensure_worker_started(self) -> None:
        """Start outside all queue/state locks, even when several producers race."""
        worker = threading.Thread(target=self._run, name="ephem-sqlite-flush", daemon=True)
        with self._cond:
            if self._worker is not None or self._closed:
                return
            self._worker = worker
            self._starting = True
        try:
            worker.start()
        except Exception:
            with self._cond:
                self._worker = None
                self._starting = False
                self._cond.notify_all()
            with self._db_lock:
                self.flush_locked(relax=False)
        else:
            with self._cond:
                self._starting = False
                self._cond.notify_all()

    def _delay_locked(self) -> float:
        due = self._retry_at
        if len(self._pending) < self._batch_size:
            due = max(due, min(self._idle_until, self._deadline))
        return due - time.monotonic()

    def _wait_for_batch(self) -> bool:
        with self._cond:
            while not self._closed:
                if not self._pending:
                    self._cond.wait()
                    continue
                delay = self._delay_locked()
                if delay <= 0:
                    return True
                self._cond.wait(delay)
            return False

    def _run(self) -> None:
        while self._wait_for_batch():
            with self._db_lock:
                try:
                    self.flush_locked(relax=True)
                except Exception:
                    # flush_locked restored the snapshots and scheduled a retry.
                    log.debug("ephemeral sqlite flush failed; retrying", exc_info=True)
                    continue

    def flush_locked(self, *, relax: bool) -> None:
        """Drain under the caller's database lock. Producers can enqueue during I/O."""
        caller = threading.current_thread() if relax else None
        with self._cond:
            if not self._pending:
                return
            # A synchronous drain may have replaced the entire batch while
            # the worker waited for the database lock.
            if caller is not None and caller is self._worker and (self._closed or self._delay_locked() > 0):
                return
            pending, self._pending = self._pending, {}
        try:
            self._write_batch(list(pending.values()), relax)
        except BaseException as exc:
            with self._cond:
                # Replay concurrent updates over the older insertion order.
                for entry in self._pending.values():
                    self._merge(pending, *entry)
                self._pending = pending
                self._last_error = exc
                self._retry_at = time.monotonic() + 0.05
                self._deadline = self._retry_at
                self._cond.notify_all()
            raise
        with self._cond:
            self._last_error = None
            self._retry_at = 0.0

    def begin_close(self) -> threading.Thread | None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()
            return self._worker

    def join(self, worker: threading.Thread | None, timeout: float = 2.0) -> None:
        """Called after releasing the database lock, including during startup."""
        if worker is None or worker is threading.current_thread():
            return
        deadline = time.monotonic() + timeout
        with self._cond:
            if not self._cond.wait_for(lambda: not self._starting, timeout) or worker is not self._worker:
                return
        worker.join(timeout=max(0.0, deadline - time.monotonic()))
