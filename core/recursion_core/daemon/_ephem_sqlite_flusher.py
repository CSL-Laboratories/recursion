"""Coalesce ephemeral run snapshots and drain terminal observations at shutdown."""

from __future__ import annotations

import contextlib, copy, json, sqlite3, sys, threading, time
from collections import OrderedDict, deque
from collections.abc import Callable, MutableMapping

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any
    _Record = dict[str, Any]
else:
    _Record = dict
    # Keep postponed hints resolvable when typing is imported after this module.
    Any = getattr(sys.modules.get("typing"), "Any", 'sys.modules["typing"].Any')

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
    result: _Record | None = None  # Registry-owned snapshot, also identifies the exact queued version.


_Entry = tuple[str, _Record | _FrozenMetaRow, _Record | _FrozenRunJson | None]
_RunRow = tuple[str, str, float]
_DATA_ERRORS = (TypeError, ValueError, OverflowError)

_RUN_UPSERT = (
    "INSERT INTO crossos_runs(run_id, record_json, updated_at) VALUES(?, ?, ?) "
    "ON CONFLICT(run_id) DO UPDATE SET record_json=excluded.record_json, updated_at=excluded.updated_at"
)
_META_UPSERT = (
    "INSERT INTO crossos_run_meta(run_id, pid, process_create_time, pgid, cgroup, "
    "observed_json, result_json, exit_code, member_pids_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
    "ON CONFLICT(run_id) DO UPDATE SET pid=excluded.pid, process_create_time=excluded.process_create_time, "
    "pgid=excluded.pgid, cgroup=excluded.cgroup, observed_json=excluded.observed_json, "
    "result_json=COALESCE(excluded.result_json, crossos_run_meta.result_json), exit_code=excluded.exit_code, "
    "member_pids_json=excluded.member_pids_json, updated_at=excluded.updated_at"
)

_SUMMARY_KEYS = ("status", "code", "detail")


def _extract_result_summary(result: _Record) -> _Record | None:
    summary = {k: result[k] for k in _SUMMARY_KEYS if k in result}
    for value in summary.values():
        if value is not None and type(value) not in (int, float, bool):
            if type(value) is not str or len(value) > 4096:
                return None
    return summary


def _summary_columns(key: str) -> str:
    # Keep missing fields distinct from JSON null. Return text as bytes so even
    # escaped lone surrogates cannot break sqlite3's UTF-8 decoder at startup.
    kind, value = f"json_type(doc, '$.{key}')", f"json_extract(doc, '$.{key}')"
    return (f"{kind}, CASE WHEN {kind} IN ('integer','real') THEN {value} "
            f"WHEN {kind} = 'text' AND length({value}) <= 4096 THEN CAST({value} AS BLOB) END")


_META_SELECT = (
    "SELECT run_id, pid, process_create_time, pgid, cgroup, observed_json, result_json IS NOT NULL, "
    "exit_code, member_pids_json, json_type(doc), " + ", ".join(map(_summary_columns, _SUMMARY_KEYS)) +
    " FROM (SELECT *, CASE WHEN json_valid(result_json) THEN result_json END AS doc FROM crossos_run_meta)"
)


def _decode_result_summary(columns: tuple) -> _Record | None:
    if columns[0] != "object":
        return None
    summary = {}
    for key, kind, value in zip(_SUMMARY_KEYS, columns[1::2], columns[2::2]):
        if kind is None:
            continue
        if (value is None and kind != "null") or (kind == "integer" and type(value) is not int):
            return None
        summary[key] = value.decode("utf-8", "surrogatepass") if kind == "text" else value
    return _extract_result_summary(summary)


def _summary_list_control(control_cls):
    class SummaryListControl(control_cls):
        def _observe(self, run, *, full):
            with contextlib.nullcontext() if full else self.starter.results.list_scan_mode():
                return super()._observe(run, full=full)
    return SummaryListControl


class _ResultLRU(MutableMapping[str, _Record]):
    """Bound reloadable results by count and bytes, keeping fallback payloads outside the LRU."""

    def __init__(self, lock: threading.RLock, *, registry=None, max_entries: int = 256,
                 max_bytes: int = 16 * 1024 * 1024) -> None:
        self._lock, self.registry = lock, registry
        self.max_entries, self.max_bytes = max_entries, max_bytes
        self._items: OrderedDict[str, tuple[_Record, int]] = OrderedDict()
        self._pinned: dict[str, tuple[_Record, int]] = {}
        self._retained: dict[str, tuple[_Record, int]] = {}
        self._list_scan_tls = threading.local()
        self._bytes = 0

    def __len__(self) -> int:
        with self._lock: return len(self._items)

    def __iter__(self):
        with self._lock: return iter(tuple(self._items))

    def __contains__(self, key: object) -> bool:
        with self._lock: return key in self._items or key in self._pinned or key in self._retained

    def has_persisted_result(self, key: str) -> bool:
        with self._lock:
            check = getattr(self.registry, "has_persisted_result", None)
            return callable(check) and check(key) is True

    @contextlib.contextmanager
    def list_scan_mode(self):
        depth = getattr(self._list_scan_tls, "depth", 0)
        self._list_scan_tls.depth = depth + 1
        try:
            yield
        finally:
            self._list_scan_tls.depth = depth

    def summary_for_list(self, key: str, default=None):
        with self.list_scan_mode(): return self.get(key, default)

    def _in_list_observe(self) -> bool:
        if getattr(self._list_scan_tls, "depth", 0) > 0:
            return True
        # Raw DaemonControl has no explicit scan context. Only inspect misses.
        try:
            caller = sys._getframe(2)
        except (AttributeError, ValueError):
            return False
        parent = caller.f_back
        return (caller.f_code.co_name == "_result" and parent is not None
                and parent.f_code.co_name == "_observe" and parent.f_locals.get("full") is False)

    def _cached_locked(self, key, *, touch=True):
        if touch and key in self._items:
            self._items.move_to_end(key)
        return self._items.get(key) or self._pinned.get(key) or self._retained.get(key)

    def __getitem__(self, key: str) -> _Record:
        result = self.get(key)
        if result is None: raise KeyError(key)
        return result

    def get(self, key, default=None):
        with self._lock:
            cached = self._cached_locked(key, touch=not getattr(self._list_scan_tls, "depth", 0))
            if cached is not None:
                return cached[0]
            registry = self.registry
            if registry is None or not self.has_persisted_result(key):
                return default
        # Never wait on SQLite or serialize with the starter's publication lock held.
        if self._in_list_observe():
            summary = getattr(registry, "get_result_summary", None)
            if callable(summary) and (result := summary(key)) is not None:
                return result
            try:
                result = registry.load_persisted_result(key, cache=False)
            except TypeError as exc:
                if "unexpected keyword argument 'cache'" not in str(exc):
                    raise
                result = registry.load_persisted_result(key)
            return default if result is None else result
        load = getattr(registry, "_load_persisted_result_sized", None)
        result, size = load(key) if callable(load) else (registry.load_persisted_result(key), None)
        if result is not None and size is None:
            size = self.measure(result)
        with self._lock:
            if key in self:  # A concurrent claim wins over the read.
                return self[key]
            if result is None or registry is not self.registry:
                return default
            self.put(key, result, size)
            return result

    def measure(self, result: _Record) -> int:
        try:
            return len(json.dumps(result))  # ensure_ascii=True, as in the SQLite writer
        except (TypeError, ValueError, OverflowError, RecursionError):
            return self.max_bytes + 1  # Still deliver a non-serializable fallback to observers.

    def __setitem__(self, key: str, result: _Record) -> None:
        self.put(key, result, self.measure(result))

    def _drop_item_locked(self, key: str) -> None:
        if key in self._items:
            self._bytes -= self._items.pop(key)[1]

    def put(self, key: str, result: _Record, size: int) -> None:
        with self._lock:
            self._retained.pop(key, None)
            if key in self._pinned:
                self._pinned[key] = result, size
            self._drop_item_locked(key)
            if size <= self.max_bytes:
                self._bytes += size
                self._items[key] = result, size
            self._trim()

    def __delitem__(self, key: str) -> None:
        with self._lock:
            if key not in self: raise KeyError(key)
            self._pinned.pop(key, None)
            self._retained.pop(key, None)
            self._drop_item_locked(key)

    def pin(self, key: str, result: _Record, size: int | None = None) -> _Record:
        while True:
            with self._lock:
                cached = self._cached_locked(key)
                if cached is not None:
                    self._pinned[key] = cached
                    return cached[0]
                if size is not None:
                    self._pinned[key] = result, size
                    self.put(key, result, size)
                    return result
            size = self.measure(result)

    def unpin(self, key: str, *, retain: bool = False) -> None:
        with self._lock:
            entry = self._pinned.pop(key, None)
            if retain:
                if entry is not None:
                    self._retained[key] = entry
                    self._drop_item_locked(key)
                return
            self._retained.pop(key, None)
            if entry is not None and key not in self._items:
                self.put(key, *entry)

    def _trim(self) -> None:
        while len(self._items) > self.max_entries or self._bytes > self.max_bytes:
            oldest = next((key for key in self._items if key not in self._pinned), None)
            if oldest is None:
                # All slots are in flight. The publication owns the payload until unpin().
                oldest = next(reversed(self._items))
            self._drop_item_locked(oldest)


class _RegistryResults:
    """Result-aware metadata reads for the durable registry. Published rows are copy-on-write."""

    def has_persisted_result(self, run_id: str) -> bool:
        with self._state_lock:
            return (run_id in self._unflushed_results or run_id in self._result_cache
                    or run_id in self._persisted_result_ids)

    def _update_result_summary(self, run_id: str, result: _Record) -> None:
        summary = _extract_result_summary(result)
        if summary is None:
            self._result_summaries.pop(run_id, None)
        else:
            self._result_summaries[run_id] = summary

    def get_result_summary(self, run_id: str) -> dict[str, Any] | None:
        with self._state_lock:
            if run_id in self._result_summaries:
                return self._result_summaries[run_id].copy()
            entry = self._memory_result(run_id, cache=False)
            return _extract_result_summary(entry[0]) if entry is not None else None

    def _cache_committed_result(self, run_id: str, result: _Record, size: int) -> None:
        # A newer enqueue may have overtaken the commit. Keep its summary visible.
        self._persisted_result_ids.add(run_id)
        self._result_cache.put(run_id, result, size)
        if self._unflushed_results.get(run_id) is result:
            del self._unflushed_results[run_id]
        if run_id not in self._unflushed_results:
            self._update_result_summary(run_id, result)

    def _memory_result(self, run_id: str, *, cache: bool) -> tuple[_Record, int | None] | None:
        queued = self._unflushed_results.get(run_id)
        if queued is not None:
            return queued, None
        return self._result_cache._cached_locked(run_id, touch=cache)

    def load_persisted_result(self, run_id: str, *, cache: bool = True) -> dict[str, Any] | None:
        return self._load_persisted_result_sized(run_id, cache=cache)[0]

    def _load_persisted_result_sized(self, run_id: str, *, cache: bool = True) -> tuple[_Record | None, int | None]:
        with self._state_lock:
            entry = self._memory_result(run_id, cache=cache)
            if entry is not None:
                return _copy_record(entry[0]), entry[1]
            if run_id not in self._persisted_result_ids:
                return None, None
        with self._db_lock:
            with self._state_lock:
                entry = self._memory_result(run_id, cache=cache)
                if entry is not None:
                    return _copy_record(entry[0]), entry[1]
            if self._conn is None:
                return None, None
            row = self._conn.execute("SELECT result_json FROM crossos_run_meta WHERE run_id = ?", (run_id,)).fetchone()
            if row is None or row[0] is None:
                return None, None
            try:
                result = json.loads(row[0])
            except ValueError:
                raise events_db.StoreError("store_corrupt", f"invalid_meta_json:{run_id}") from None
            if not isinstance(result, dict):
                raise events_db.StoreError("store_corrupt", f"invalid_meta_result:{run_id}")
            size = len(row[0])
            if cache:
                with self._state_lock:
                    self._result_cache.put(run_id, result, size)
            return _copy_record(result), size

    def _meta_snapshot(self, run_id: str, include_result: bool) -> _Record | None:
        with self._state_lock:
            item = self._meta.get(run_id)
            if item is None or not include_result:
                return item
            entry = self._memory_result(run_id, cache=True)
            if entry is not None:
                return dict(item, result=entry[0])
            if run_id not in self._persisted_result_ids:
                return item
        # Re-read metadata in database -> state lock order to keep multi-field reads atomic.
        with self._db_lock:
            result = self.load_persisted_result(run_id)
            with self._state_lock:
                return dict(self._meta[run_id], result=self._unflushed_results.get(run_id, result))

    def get_meta(self, run_id: str) -> dict[str, Any] | None:
        item = self._meta_snapshot(run_id, True)
        return _copy_record(item) if item is not None else None

    def get_meta_field(self, run_id: str, field: str, default: Any = None) -> Any:
        return self.get_meta_fields(run_id, (field,), default)[0]

    def get_meta_fields(self, run_id: str, fields: tuple[str, ...] | list[str], default: Any = None) -> tuple[Any, ...]:
        def safe_copy(value: Any) -> Any:
            if value is None or type(value) in (str, int, float, bool): return value
            return _copy_record(value) if type(value) is dict else copy.deepcopy(value)
        item = self._meta_snapshot(run_id, "result" in fields) or {}
        return tuple(safe_copy(item[field]) if field in item else default for field in fields)

    def has_meta_field(self, run_id: str, field: str) -> bool:
        with self._state_lock:
            if field == "result":
                return self.has_persisted_result(run_id)
            item = self._meta.get(run_id)
            return item is not None and item.get(field) is not None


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
            if remaining <= 0:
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
    if not isinstance(value, str):
        raise TypeError(field)
    value.encode("utf-8")  # Reject lone surrogates before SQLite tries to bind them.
    return value


def _validate_run_record(run_id: str, rec: dict[str, Any]) -> str:
    _sqlite_text(run_id, "run_id")
    return json.dumps(rec, sort_keys=True)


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
    return obs, res, json.dumps(obs, sort_keys=True), json.dumps(res, sort_keys=True) if res is not None else None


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


def _decode_meta_row(row: tuple) -> _Record:
    rid, pid, ct, pgid, cg, obs_s, res_s, ec, mem_s = row
    try:
        obs = json.loads(obs_s) if obs_s else None
        res = json.loads(res_s) if res_s and not isinstance(res_s, int) else None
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
    return {
        "run_id": rid, "pid": pid, "process_create_time": ct, "pgid": pgid,
        "cgroup": cg, "observed": obs, "exit_code": ec,
        **({} if isinstance(res_s, int) else {"result": res}),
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
        obs_s = json.dumps(cur["observed"], sort_keys=True)
    if res_s is None and cur.get("result") is not None:
        res_s = json.dumps(cur["result"], sort_keys=True)
    members, clean, job = cur.get("member_pids"), cur.get("clean_shutdown"), cur.get("job_name")
    if members is not None and not isinstance(members, (list, tuple)):
        raise TypeError("member_pids")
    if clean is not None and type(clean) is not bool:
        raise TypeError("clean_shutdown")
    if job is not None and not isinstance(job, str):
        raise TypeError("job_name")
    mem_s = None
    if members or clean or job:
        pairs = []
        for member in members or ():
            if not isinstance(member, (list, tuple)) or len(member) != 2:
                raise TypeError("member_pids")
            pid, ct = member
            pairs.append([_int64(pid, "member_pid"), _sqlite_text(ct, "member_create_time")])
        payload: dict[str, Any] = {"clean_shutdown": bool(clean), "members": pairs}
        if job:
            payload["job_name"] = job
        mem_s = json.dumps(payload, sort_keys=True)
    return (run_id, cur.get("pid"), cur.get("process_create_time"), cur.get("pgid"), cur.get("cgroup"),
            obs_s, res_s, cur.get("exit_code"), mem_s, time.time())


def _freeze_meta_row(run_id: str, cur: dict[str, Any], obs_s: str | None = None,
                     res_s: str | None = None) -> _FrozenMetaRow:
    """Validate and serialize ``cur`` once; the flusher appends only the write timestamp."""
    return _FrozenMetaRow(_meta_row_args(run_id, cur, obs_s, res_s)[:-1], cur.get("result"))


def _meta_args(rid: str, cur: _Record | _FrozenMetaRow, now: float) -> tuple:
    return (*cur.prefix, now) if isinstance(cur, _FrozenMetaRow) else _meta_row_args(rid, cur)


@contextlib.contextmanager
def _nonblocking_sqlite(conn: sqlite3.Connection | None):
    """Let the worker or shutdown retry loop handle contention outside SQLite."""
    timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0] if conn is not None else 0
    if timeout:
        conn.execute("PRAGMA busy_timeout=0")
    try:
        yield
    finally:
        if timeout:
            with contextlib.suppress(sqlite3.Error):
                conn.execute(f"PRAGMA busy_timeout={timeout}")


def _write_rows(conn: sqlite3.Connection, batch: list[_Entry], *, background: bool) -> None:
    with _nonblocking_sqlite(conn if background else None):
        now = time.time()
        conn.executemany(_RUN_UPSERT, (
            (rid, _run_record_json(rid, run), now) for rid, _, run in batch if run is not None
        ))
        conn.executemany(_META_UPSERT, (_meta_args(rid, cur, now) for rid, cur, _ in batch))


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
        self._durable_ids: set[str] = set()
        self._quarantined: deque[str] = deque(maxlen=64)
        self._deadline = self._idle_until = self._retry_at = 0.0
        self._last_error: BaseException | None = None
        self._closed = False
        self._dead = False
        self._worker: threading.Thread | None = None
        self._starting = False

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
        with self._cond:
            if self._worker is not None or self._closed or self._dead:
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
        try:
            from ._win32_qos import apply_win32_worker_qos
            apply_win32_worker_qos(elevate_priority=False)
        except Exception:  # noqa: BLE001
            pass
        while self._wait_for_batch():
            with self._db_lock:
                try:
                    self.flush_locked(relax=True)
                except Exception:
                    log.debug("SQLite snapshot flush failed", exc_info=True)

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
        with self._cond:
            if not self._pending:
                return
            # A synchronous drain may have replaced the entire batch while
            # the worker waited for the database lock.
            if threading.current_thread() is self._worker and (self._closed or self._dead or self._delay_locked() > 0):
                return
            pending, self._pending = self._pending, {}
            popped_durable, self._durable_ids = self._durable_ids, set()
        try:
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
        deadline = time.monotonic() + timeout
        with self._cond:
            if not self._cond.wait_for(lambda: not self._starting, timeout) or worker is not self._worker:
                return
        worker.join(timeout=max(0.0, deadline - time.monotonic()))
