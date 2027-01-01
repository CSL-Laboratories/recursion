"""Coalesce ephemeral run snapshots and drain terminal observations at shutdown."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import sys
import threading
import time
from collections import deque
from collections.abc import Callable

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
    _Record = dict[str, Any]
else:
    _Record = dict
    # Keep postponed hints resolvable when typing is imported after this module.
    Any = getattr(sys.modules.get("typing"), "Any", 'sys.modules["typing"].Any')

from recursion_core.control._integrity import _pairs as _unique_keys
from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control._lazy_record import lazy_dataclass
from recursion_core.control.registry import _copy_record
from recursion_core.events import db as events_db

log = lazy_logger(__name__)


@lazy_dataclass(frozen=True, slots=True)
class _FrozenRunJson:
    """An already-validated ``json.dumps(rec, sort_keys=True)`` run record snapshot."""

    payload: str


@lazy_dataclass(frozen=True, slots=True)
class _FrozenMetaRow:
    """An already-validated meta row prefix: every ``_META_UPSERT`` column but ``updated_at``."""

    prefix: tuple[Any, ...]


_Entry = tuple[str, _Record | _FrozenMetaRow, _Record | _FrozenRunJson | None]
_RunRow = tuple[str, str, float]
_DATA_ERRORS = (TypeError, ValueError, OverflowError)
_JSON_DUMPS = json.dumps
_ENCODE = json.JSONEncoder(sort_keys=True).encode
_JCS_TEXT_LIMIT = (256 << 10) - 2  # canonical byte limit less the two quotes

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


def _is_data_error(exc: BaseException) -> bool:
    return isinstance(exc, (_DATA_ERRORS, sqlite3.DataError)) or (
        isinstance(exc, events_db.StoreError) and exc.code == "store_failed"
        and isinstance(exc.detail, str) and exc.detail.endswith(":DataError")
    )


def _retry_close(write: Callable[[], None], deadline: float) -> None:
    """Share one shutdown deadline across the queue drain and deferred runs."""
    delay = 0.01
    while True:
        try:
            write()
            return
        except (sqlite3.OperationalError, events_db.StoreError) as exc:
            if isinstance(exc, events_db.StoreError) and exc.code != "store_unavailable":
                raise
            remaining = deadline - time.monotonic()
            if not remaining > 0:  # NaN too: no time is ever past it, so the retry would never end
                raise
            time.sleep(min(delay, remaining))
            delay = min(delay * 2, 0.05)


def _int64(value: Any, field: str) -> int:
    if type(value) is not int:
        raise TypeError(field)
    if not -(1 << 63) <= value < (1 << 63):
        raise OverflowError(field)
    return value


def _valid_exit_code(value: Any) -> int | None:
    return value if type(value) is int and -(1 << 63) <= value < (1 << 63) else None


def _validate_exit_codes(obs: _Record | None, exit_code: int | None) -> None:
    if exit_code is not None:
        _int64(exit_code, "exit_code")
    if obs is not None and obs.get("exit_code") is not None:
        _int64(obs["exit_code"], "observed.exit_code")


def _sqlite_text(value: Any, field: str) -> str:
    if type(value) is not str:  # SQLite binds what a subclass's ``__conform__`` answers, not the text checked here
        raise TypeError(field)
    if not value.isascii():
        value.encode("utf-8")  # Reject lone surrogates before SQLite tries to bind them.
    return value


def _native_string(text: str) -> str | None:
    # JCS matches ensure_ascii on ASCII except DEL. The wheel releases the GIL above 16 KiB.
    if not text.isascii() or os.environ.get("RECURSION_NATIVE", "").strip() == "0" or "\x7f" in text:
        return None
    # Skip likely overflow and prefixes that expand by more than 1/8 under escaping.
    sample = len(_ENCODE(text[:256])) - 2
    if sample > 288 or sample * len(text) > 256 * _JCS_TEXT_LIMIT:
        return None
    try:
        from recursion_core.plugin_security import _native_dispatch as nd
    except (ImportError, ValueError):
        return None
    try:
        encode = nd.impl("jcs_canonicalize")
        if encode is not nd._canonicalize:
            raw = encode(text, profile=nd.V0)
            if type(raw) is bytes and len(raw) >= len(text) + 2 and raw.startswith(b'"') and raw.endswith(b'"'):
                return raw.decode("ascii")
    except (ImportError, ValueError):
        return None
    except nd.NativeDispatchError as exc:
        if not exc.code.startswith("E_JCS_"):
            raise
    return None


def _encode_json(value: Any) -> str:
    if json.dumps is not _JSON_DUMPS:
        return json.dumps(value, sort_keys=True)
    # Only quote the large leaf. Object separators and key escaping belong to json.dumps.
    if type(value) is dict and len(value) == 1:
        key, text = next(iter(value.items()), (None, None))
        if type(key) is str and type(text) is str and 16384 < len(text) <= _JCS_TEXT_LIMIT:
            quoted = _native_string(text)
            if quoted is not None:
                return f"{{{_ENCODE(key)}: {quoted}}}"
    return _ENCODE(value)


def _record_json(rec: Any) -> str:
    """``rec`` as stored. Nesting past the encoder is the record's own error, so it holds up no other run's row."""
    try:
        return _encode_json(rec)
    except RecursionError:
        raise ValueError("record nested too deeply") from None


def _validate_run_record(run_id: str, rec: dict[str, Any]) -> str:
    _sqlite_text(run_id, "run_id")
    return _record_json(rec)


def _freeze_run_record(run_id: str, rec: dict[str, Any] | _FrozenRunJson) -> _FrozenRunJson:
    """Validate and serialize ``rec`` once; a later caller mutation cannot change the flushed row."""
    return rec if isinstance(rec, _FrozenRunJson) else _FrozenRunJson(_validate_run_record(run_id, rec))


def _run_record_json(run_id: str, rec: dict[str, Any] | _FrozenRunJson) -> str:
    return rec.payload if isinstance(rec, _FrozenRunJson) else _validate_run_record(run_id, rec)


def _prepare_observation(
    observed: _Record, result: _Record | None, exit_code: int | None, cgroup: str | None,
) -> tuple[_Record, _Record | None, str, str | None]:
    """Validate and copy caller-owned fields before taking the registry state lock."""
    if not isinstance(observed, dict) or (result is not None and not isinstance(result, dict)):
        raise TypeError("observed and result must be records")
    if cgroup is not None:
        _sqlite_text(cgroup, "cgroup")
    obs = _copy_record(observed)
    _validate_exit_codes(obs, exit_code)
    res = _copy_record(result) if result is not None else None
    return obs, res, _encode_json(obs), _encode_json(res) if res is not None else None


@contextlib.contextmanager
def _shutdown_locks(db_lock: threading.RLock, state_lock: threading.RLock, committing: set[str], run_id: str):
    with state_lock:
        if run_id not in committing:
            yield
            return
    # Wait for the writer without holding the state lock it needs to publish.
    with db_lock, state_lock:
        yield


def _flush_deferred_close(
    pending: dict[str, _Record | _FrozenRunJson], commit: Callable[[list[_RunRow]], None],
    quarantine: Callable[[str, Exception], None], deadline: float,
) -> None:
    """The closed registry owns the deferred map exclusively under its database lock."""
    now = time.time()
    rows: list[_RunRow] = []
    for rid, run in list(pending.items()):
        try:
            rows.append((rid, _run_record_json(rid, run), now))
        except Exception as exc:
            if not _is_data_error(exc):
                raise
            quarantine(rid, exc)
            del pending[rid]
    if not rows:
        return
    try:
        _retry_close(lambda: commit(rows), deadline)
    except Exception as exc:
        if not _is_data_error(exc):
            raise
    else:
        pending.clear()
        return

    # SQLite can reject a serializable row at bind time. The batch rolled
    # back, so retry each row and leave any unavailable tail pending.
    for row in rows:
        try:
            _retry_close(lambda: commit([row]), deadline)
        except Exception as exc:
            if not _is_data_error(exc):
                raise
            quarantine(row[0], exc)
        del pending[row[0]]


def _readable_job_name(value: Any) -> str | None:
    """The job name of a stored row. Earlier daemons also stored one with a lone surrogate, and such a row must not
    close the store. No job this daemon makes or opens has that name, so it is read as none: the row's next write,
    which ``_meta_row_args`` would refuse with it, then goes through."""
    if not isinstance(value, str) or not value:
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return value


def _decode_meta_row(row: tuple) -> _Record:
    rid, pid, ct, pgid, cg, obs_s, res_s, ec, mem_s = row
    try:
        obs = json.loads(obs_s) if obs_s else None
        res = json.loads(res_s) if res_s else None
        # Of two "clean_shutdown" the last would win. Nothing else that an earlier daemon read is refused.
        raw_mem = json.loads(mem_s, object_pairs_hook=_unique_keys) if mem_s else None
    except (ValueError, TypeError, RecursionError):
        raise events_db.StoreError("store_corrupt", f"invalid_meta_json:{rid}") from None
    clean_sd = False
    job_name: str | None = None
    if isinstance(raw_mem, dict):
        clean_sd = raw_mem.get("clean_shutdown") is True
        job_name = _readable_job_name(raw_mem.get("job_name"))
        raw_items = raw_mem.get("members") or []
        if not isinstance(raw_items, list):
            raise events_db.StoreError("store_corrupt", f"invalid_meta_members:{rid}")
    elif isinstance(raw_mem, list):
        raw_items = raw_mem
    else:
        raw_items = []
    members = [
        (int(m[0]), str(m[1])) for m in raw_items
        if isinstance(m, list) and len(m) == 2 and type(m[0]) is int and isinstance(m[1], str)
    ]
    if len(members) != len(raw_items):
        clean_sd = False  # a clean shutdown with no members proves the run is gone; an unreadable member does not
    return {
        "run_id": rid, "pid": pid, "process_create_time": ct, "pgid": pgid,
        "cgroup": cg, "observed": obs, "result": res, "exit_code": ec,
        "member_pids": members, "clean_shutdown": clean_sd, "job_name": job_name,
    }


def _meta_row_args(run_id: str, cur: dict[str, Any], obs_s: str | None = None, res_s: str | None = None) -> tuple:
    _sqlite_text(run_id, "run_id")
    for field in ("pid", "pgid", "exit_code"):
        if cur.get(field) is not None:
            _int64(cur[field], field)
    for field in ("process_create_time", "cgroup"):
        if cur.get(field) is not None:
            _sqlite_text(cur[field], field)
    if obs_s is None and cur.get("observed") is not None:
        obs_s = _record_json(cur["observed"])
    if res_s is None and cur.get("result") is not None:
        res_s = _record_json(cur["result"])
    members, clean, job = cur.get("member_pids"), cur.get("clean_shutdown"), cur.get("job_name")
    if members is not None and not isinstance(members, (list, tuple)):
        raise TypeError("member_pids")
    if clean is not None and type(clean) is not bool:
        raise TypeError("clean_shutdown")
    if job is not None:
        if not isinstance(job, str):
            raise TypeError("job_name")
        str.encode(job, "utf-8")  # a lone surrogate names no job, and is not read back
    mem_s = None
    if members or clean or job:
        pairs = []
        for member in members or ():
            plain_tuple = type(member) is tuple
            if not (plain_tuple or isinstance(member, (list, tuple))) or len(member) != 2:
                raise TypeError("member_pids")
            pid, ct = member
            pid, ct = _int64(pid, "member_pid"), _sqlite_text(ct, "member_create_time")
            pairs.append(member if plain_tuple and member[0] is pid and member[1] is ct else [pid, ct])
        payload: dict[str, Any] = {"clean_shutdown": bool(clean), "members": pairs}
        if json.dumps is not _JSON_DUMPS:
            payload["members"] = [list(pair) for pair in pairs]
        if job:
            payload["job_name"] = job
        mem_s = _encode_json(payload)
    return (run_id, cur.get("pid"), cur.get("process_create_time"), cur.get("pgid"), cur.get("cgroup"),
            obs_s, res_s, cur.get("exit_code"), mem_s, time.time())


def _freeze_meta_row(run_id: str, cur: dict[str, Any], obs_s: str | None = None,
                     res_s: str | None = None) -> _FrozenMetaRow:
    """Validate and serialize ``cur`` once; the flusher appends only the write timestamp."""
    return _FrozenMetaRow(_meta_row_args(run_id, cur, obs_s, res_s)[:-1])


def _meta_args(rid: str, cur: _Record | _FrozenMetaRow, now: float) -> tuple:
    return tuple(cur.prefix) + (now,) if isinstance(cur, _FrozenMetaRow) else _meta_row_args(rid, cur)


@contextlib.contextmanager
def _nonblocking_sqlite(conn: sqlite3.Connection | None):
    """Let the worker or shutdown retry loop handle contention outside SQLite."""
    timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0] if conn is not None else 0
    try:
        if timeout:
            conn.execute("PRAGMA busy_timeout=0")
        yield
    finally:
        if timeout:
            with contextlib.suppress(sqlite3.Error):
                conn.execute(f"PRAGMA busy_timeout={timeout}")


def _run_rows(batch: list[_Entry], now: float):
    for rid, _, run in batch:
        if run is not None:
            yield rid, _run_record_json(rid, run), now


def _meta_rows(batch: list[_Entry], now: float):
    for rid, cur, _ in batch:
        yield _meta_args(rid, cur, now)


def _write_rows(conn: sqlite3.Connection, batch: list[_Entry], *, background: bool) -> None:
    with _nonblocking_sqlite(conn if background else None):
        now = time.time()
        conn.executemany(_RUN_UPSERT, _run_rows(batch, now))
        conn.executemany(_META_UPSERT, _meta_rows(batch, now))


def _wait_seconds(value: Any, field: str) -> float:
    """A wait that ``Condition.wait`` accepts. NaN, infinity or a longer one would end the worker thread."""
    if (type(value) is not int and type(value) is not float) or not 0 <= value <= threading.TIMEOUT_MAX:
        raise ValueError(field)
    return value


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
        self._idle_window_s = _wait_seconds(idle_window_s, "idle_window_s")
        self._max_defer_s = _wait_seconds(max_defer_s, "max_defer_s")
        if type(batch_size) is not int or batch_size < 1:
            raise ValueError("batch_size")
        self._batch_size = batch_size
        self._q_lock = threading.Lock()
        self._cond = threading.Condition(self._q_lock)
        self._pending: dict[str, _Entry] = {}
        self._durable_ids: set[str] = set()
        self._quarantined: deque[str] = deque(maxlen=64)
        self._deadline = self._idle_until = self._retry_at = 0.0
        self._last_error: BaseException | None = None
        self._closed = False
        self._dead = False
        self._worker: threading.Thread | None = None
        self._starting: threading.Thread | None = None  # the worker whose start() has not returned

    @staticmethod
    def _merge(pending: dict[str, _Entry], run_id: str, cur: _Record | _FrozenMetaRow,
               def_run: _Record | _FrozenRunJson | None) -> None:
        if def_run is None and run_id in pending:
            def_run = pending[run_id][2]
        pending[run_id] = (run_id, cur, def_run)

    def enqueue_locked_state(
        self, run_id: str, cur: _Record | _FrozenMetaRow, def_run: _Record | _FrozenRunJson | None, *,
        durable: bool = False,
    ) -> tuple[bool, bool]:
        """Publish immutable snapshots while the registry state lock is held."""
        if def_run is not None:  # validated once; zero work for an already-frozen record
            def_run = _freeze_run_record(run_id, def_run)
        if not isinstance(cur, _FrozenMetaRow):
            cur = _copy_record(cur)
        with self._cond:
            if self._closed or self._dead:
                return False, False
            now = time.monotonic()
            size = len(self._pending)
            if not size:
                self._deadline = now + self._max_defer_s
            self._idle_until = now + self._idle_window_s
            self._merge(self._pending, run_id, cur, def_run)
            if durable:
                self._durable_ids.add(run_id)
            # Later arrivals can postpone the idle deadline. Only a newly
            # nonempty queue or crossing the size threshold needs a wakeup.
            if not size or size < self._batch_size <= len(self._pending):
                self._cond.notify()
            return True, self._worker is None

    def ensure_worker_started(self) -> None:
        """Start outside all queue/state locks, even when several producers race."""
        worker = threading.Thread(target=self._run, name="ephem-sqlite-flush", daemon=True)
        try:  # from before it is registered: an interrupt as the queue lock is released must not leave it there unstarted
            with self._cond:
                if self._worker is not None or self._closed or self._dead:
                    return
                self._worker = self._starting = worker
            worker.start()
        except BaseException as exc:
            with self._cond:
                alive = worker.is_alive()  # an interrupt can arrive after the thread began
                if not alive and self._worker is worker:
                    self._worker = None  # a later producer starts another; this one ends itself in _run
                self._started_locked(worker)
            if alive or not isinstance(exc, Exception):
                raise
            with self._db_lock:
                self.flush_locked(relax=False)
        else:
            with self._cond:
                self._started_locked(worker)

    def _started_locked(self, worker: threading.Thread) -> None:
        """End the start of ``worker`` alone: if it died, the worker that replaced it may still be starting."""
        if self._starting is worker:
            self._starting = None
            self._cond.notify_all()

    def _delay_locked(self) -> float:
        due = self._retry_at
        if len(self._pending) < self._batch_size:
            due = max(due, min(self._idle_until, self._deadline))
        return due - time.monotonic()

    def _wait_for_batch(self) -> bool:
        with self._cond:
            while not self._closed and not self._dead:
                if not self._pending:
                    self._cond.wait()
                    continue
                delay = self._delay_locked()
                if delay <= 0:
                    return True
                self._cond.wait(delay)
            return False

    def _run(self) -> None:
        with self._cond:
            if self._worker is not threading.current_thread():
                return
        try:
            from ._win32_qos import apply_win32_worker_qos
            apply_win32_worker_qos(elevate_priority=False)
        except Exception:  # noqa: BLE001
            pass
        try:
            while self._wait_for_batch():
                with self._db_lock:
                    try:
                        self.flush_locked(relax=True)
                    except BaseException:  # noqa: BLE001 - the batch is queued again; without a worker it would stay there
                        log.debug("SQLite snapshot flush failed", exc_info=True)
        finally:
            with self._cond:
                if not self._closed and not self._dead and self._worker is threading.current_thread():
                    self._worker = None  # it died: the next producer starts another

    def _quarantine(self, run_id: str, exc: Exception) -> None:
        self._quarantined.append(run_id)
        log.warning("Quarantined ephemeral SQLite snapshot for %r (%s)", run_id, type(exc).__name__)

    def _write_or_isolate(self, pending: dict[str, _Entry], relax: bool, popped_durable: set[str]) -> None:
        batch = list(pending.values())
        try:
            self._write_batch(batch, relax)
            return
        except Exception as exc:
            if not _is_data_error(exc):
                raise
            if len(batch) == 1:
                if batch[0][0] in popped_durable:
                    raise
                self._quarantine(batch[0][0], exc)
                return
        # The failed transaction rolled back. Retire each row only after its
        # own commit or quarantine, leaving the uncommitted tail for retry.
        durable_error: Exception | None = None
        for entry in batch:
            try:
                self._write_batch([entry], relax)
            except Exception as exc:
                if not _is_data_error(exc):
                    raise
                if entry[0] in popped_durable:
                    durable_error = exc
                    continue
                self._quarantine(entry[0], exc)
            del pending[entry[0]]
        if durable_error is not None:
            raise durable_error

    def flush_locked(self, *, relax: bool) -> None:
        """Drain under the caller's database lock. Producers can enqueue during I/O."""
        pending: dict[str, _Entry] = {}
        popped_durable: set[str] = set()
        try:  # from before the batch is taken: an interrupt as the queue lock is released must not lose it
            with self._cond:
                if not self._pending:
                    return
                # A synchronous drain may have replaced the entire batch while
                # the worker waited for the database lock.
                if threading.current_thread() is self._worker and (
                        self._closed or self._dead or self._delay_locked() > 0):
                    return
                pending, self._pending = self._pending, pending
                popped_durable, self._durable_ids = self._durable_ids, popped_durable
            effective_relax = relax and not popped_durable
            self._write_or_isolate(pending, effective_relax, popped_durable)
        except BaseException as exc:
            with self._cond:
                self._durable_ids.update(rid for rid in popped_durable if rid in pending)
                # Replay concurrent updates over the older insertion order.
                for entry in self._pending.values():
                    self._merge(pending, *entry)
                self._pending = pending
                self._last_error = exc
                if isinstance(exc, events_db.StoreError) and exc.code == "store_closed":
                    self._dead = True
                if not self._dead:
                    self._retry_at = time.monotonic() + 0.05
                    self._deadline = self._retry_at
                self._cond.notify_all()
            raise
        with self._cond:
            self._last_error = None
            self._retry_at = 0.0

    def has_pending(self) -> bool:
        with self._cond:
            return bool(self._pending)

    def mark_dead(self) -> None:
        with self._cond:
            self._dead = True
            self._cond.notify_all()

    def begin_close(self) -> threading.Thread | None:
        with self._cond:
            self._closed = True
            self._cond.notify_all()
            return self._worker

    def join(self, worker: threading.Thread | None, timeout: float = 2.0) -> None:
        """Called after releasing the database lock, including during startup."""
        if worker is None or worker is threading.current_thread():
            return
        deadline = time.monotonic() + _wait_seconds(timeout, "timeout")
        with self._cond:
            if not self._cond.wait_for(lambda: self._starting is not worker, timeout) or worker is not self._worker:
                return
        worker.join(timeout=max(0.0, deadline - time.monotonic()))
