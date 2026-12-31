"""Win32 in-process ``recursion_loop`` fast path: deferred stdout, tail cache, and pre-minted run slots.

Opt-in: ``InProcessLoopLauncher`` enables it on native Win32 with a cached ``runs/`` handle, for unkeyed
(ephemeral) runs only. Every helper is thread-safe, including on free-threaded (``-X gil=0``) builds."""

from __future__ import annotations

import collections, itertools, os, stat, threading, time
from collections.abc import Mapping, Sequence

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.control.api import ControlAPI
from recursion_core.daemon import RUN_ID
from recursion_core.daemon._crossos_store import (  # noqa: F401 - close/delete stay patchable slot-pool hooks
    _get_win32_fs, _win32_close_handle, _win32_delete_and_close, _win32_write_all,
)
from recursion_core.daemon._flight_bridge import _hold_publishing_run  # imports no control_adapter: no cycle
from recursion_core.daemon._run_context import bounded_wait_s
from recursion_core.daemon._win32_run_slots import (  # noqa: F401 - re-exported slot pool and run-dir handle helpers
    _pacing_s, _Win32RunSlotPool, _win32_create_slot_tmp, _win32_open_child_dir, _win32_open_dir_no_reparse,
    _win32_open_run_dir_under, _win32_plain_dir,
)
from recursion_core.daemon.control_adapter import OUTPUT_TAIL_BYTES, OUTPUT_TAIL_LINES, DaemonControl
from recursion_core.hostos.persistence import is_native_win32

log = lazy_logger("recursion_core.daemon.inproc_fastpath")
_STDOUT_NAME = "stdout.jsonl"
_SPILL_BYTES = 256 * 1024


def compute_output_tail(tail_bytes, total_bytes, *, live=False, aligned_start=True,
                        max_bytes=OUTPUT_TAIL_BYTES, max_lines=OUTPUT_TAIL_LINES) -> dict[str, Any]:
    """Tail of a stream ending in ``tail_bytes``, as ``DaemonControl._output`` reads it; ``aligned_start`` says
    whether ``tail_bytes[0]`` begins a line (used only when the byte before the window is not in ``tail_bytes``)."""
    data, total = bytes(tail_bytes), max(0, int(total_bytes))
    offset = max(0, total - len(data))  # stream offset of data[0]
    start = max(0, total - max_bytes)
    if start > offset:
        rel = start - offset
        window, aligned = data[rel:], data[rel - 1:rel] == b"\n"
    else:
        window, aligned, start = data, (aligned_start if offset else True), offset
    if start and not aligned:  # mid-line: drop the partial first line; a line start is kept
        window = window[window.find(b"\n") + 1:] if b"\n" in window else b""
    whole = window if not live else window[:window.rfind(b"\n") + 1]
    lines = [line.decode("utf-8", "replace") for line in whole.splitlines()[-max_lines:]] if max_lines > 0 else []
    return {"bytes": total, "lines": lines, "complete": not live}


class _DeferredStdoutBuffer:
    """In-memory ``stdout.jsonl`` for one run: bounded pending chunks plus an O(64 KiB) rolling tail."""

    def __init__(self, *, max_bytes: int) -> None:
        self._lock, self.max_bytes, self.written, self.capped = threading.Lock(), int(max_bytes), 0, False
        self._chunks: list[bytes] = []
        self.pending_bytes = 0
        self._tail, self._tail_cap, self._tail_aligned_start = bytearray(), OUTPUT_TAIL_BYTES + 1, True

    def append(self, raw: bytes) -> bool:
        with self._lock:
            if self.capped or self.written + len(raw) > self.max_bytes:
                self.capped = True
                return False
            self._chunks.append(raw)
            self.pending_bytes += len(raw)
            tail = self._tail
            tail += raw
            excess = len(tail) - self._tail_cap
            if excess > 0:
                self._tail_aligned_start = tail[excess - 1] == 0x0A
                del tail[:excess]
            self.written += len(raw)
            return True

    def should_spill(self, threshold: int = _SPILL_BYTES) -> bool:
        with self._lock: return self.pending_bytes > threshold

    def take_pending(self) -> bytes:
        with self._lock: return self._take_pending_locked()

    def _take_pending_locked(self) -> bytes:
        chunks, self._chunks, self.pending_bytes = self._chunks, [], 0
        return b"".join(chunks)

    def tail_snapshot(self, live: bool = True) -> dict[str, Any] | None:
        with self._lock:
            if self.written == 0: return None
            return compute_output_tail(self._tail, self.written, live=live, aligned_start=self._tail_aligned_start)

    def finish(self) -> tuple[int, tuple[str, ...], bytes]:
        with self._lock:
            total = self.written
            snap = total and compute_output_tail(self._tail, total, live=False, aligned_start=self._tail_aligned_start)
            return total, tuple(snap["lines"]) if snap else (), self._take_pending_locked()

    def clear(self) -> None:
        with self._lock:
            self._chunks, self.pending_bytes, self.written = [], 0, 0
            self._tail, self._tail_aligned_start = bytearray(), True

    def write_locked(self, writer: Any, raw: bytes) -> bool:
        """Deferred ``_BoundedOutputWriter.write_delta``; the caller holds ``writer._lock`` throughout, so a
        spill is taken and enqueued atomically and ``close()`` can never enqueue its final chunk ahead of it."""
        if writer._closed or writer._capped: return False
        ok = self.append(raw)
        writer._written, writer._capped = self.written, self.capped
        flusher = writer._stdout_flusher
        if ok and flusher is not None and self.should_spill():
            if writer._dir_ev is not None: writer._consume_dir_locked()  # may drop writer._lock; re-checked below
            run_dir = writer._run_dir_path
            spill = self.take_pending() if not writer._closed and run_dir is not None else b""
            if spill:
                try: flusher.enqueue(run_dir, spill)
                except BaseException:  # interrupted with the bytes in hand: never a complete tail without them
                    flusher.record_failure(run_dir, retired=False)
                    raise
        return ok

    def close_locked(self, writer: Any) -> None:
        """Deferred half of ``_BoundedOutputWriter.close``; the caller holds ``writer._lock`` throughout."""
        total, lines, pending = self.finish()
        flusher, cache, run_id, run_dir = writer._stdout_flusher, writer._tail_cache, writer._run_id, writer._run_dir_path
        if pending and run_dir is None and flusher is not None:
            from recursion_core.daemon._in_process_launcher import _ensure_in_process_run_dir
            run_dir = _ensure_in_process_run_dir(writer._state_dir, run_id)
        if flusher is not None and run_dir is not None:
            try: flusher.finalize_run(run_dir, pending, cache=cache, run_id=run_id, total=total, lines=lines)
            except BaseException:
                if pending: flusher.record_failure(run_dir)
                if cache is not None and run_id: cache.invalidate(run_id)
                raise
            return
        if pending and flusher is not None:  # bytes with nowhere to land: drain() reports them lost
            flusher.record_failure(run_id or "<missing-run-dir>")
        if cache is not None and run_id:
            if pending: cache.invalidate(run_id)  # never a misleading complete=True tail
            elif total > 0: cache.put(run_id, total, lines)


def _win32_stdout_trusted(real: Any, fh: Any, sid: str) -> bool:
    """An existing ``stdout.jsonl``: a single-link local file we own with an owner-only protected DACL."""
    from recursion_core.daemon._local_endpoint import win32_allowed_owners
    from recursion_core.win32 import paths as wpaths
    seen = real.describe(fh)
    if seen.is_reparse or seen.is_dir or real.links(fh) != 1 or not real.local_volume(fh): return False
    return (wpaths._sid_key(seen.owner) in win32_allowed_owners(real, sid, is_native=True)
            and wpaths.user_only_dacl(seen.dacl, sid))


def _win32_write_stdout(run_dir_str: str, payload: bytes, dir_opener: Any = None) -> bool:
    fs = _get_win32_fs()
    if fs is None: return False
    wapi, k32 = fs["wapi"], fs["k32"]
    dir_h = dir_opener(run_dir_str) if dir_opener is not None else None
    if dir_h is None:  # never a raw pathname open: a junctioned ancestor is refused, not followed
        dir_h = _win32_open_dir_no_reparse(run_dir_str, access=0x00100082, share=wapi.FILE_SHARE_ALL)
    if dir_h is None: return False
    fh = sd = None
    try:
        from recursion_core.daemon._local_endpoint_win32 import _get_native_api, cached_protected_sddl
        real = _get_native_api()
        sid = real.current_user_sid()
        opts = wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT
        sd = wapi._sddl_to_sd(cached_protected_sddl(sid))  # a fresh stdout.jsonl is born owner-only
        st, fh = wapi._nt_open(dir_h, _STDOUT_NAME, 0x40100000, wapi.FILE_CREATE, opts, sd=sd,
                               attributes=wapi.FILE_ATTRIBUTE_NORMAL, share=wapi.FILE_SHARE_ALL)
        if fh is None:
            if st != wapi.STATUS_OBJECT_NAME_COLLISION: return False
            # SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_APPEND_DATA: every write lands at end of file.
            _st, fh = wapi._nt_open(dir_h, _STDOUT_NAME, 0x00120084, wapi.FILE_OPEN, opts,
                                    attributes=wapi.FILE_ATTRIBUTE_NORMAL, share=wapi.FILE_SHARE_ALL)
            if fh is None or not _win32_stdout_trusted(real, fh, sid):
                return False  # hard link, foreign owner, or wide DACL: not a byte is appended
        return _win32_write_all(k32, fs["ctypes"], fs["wintypes"], fh, payload)
    finally:
        if sd is not None: k32.LocalFree(sd)
        if fh is not None: k32.CloseHandle(fh)
        k32.CloseHandle(dir_h)


def _posix_write_stdout(run_dir_str: str, payload: bytes) -> bool:
    info = os.lstat(run_dir_str)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode): return False
    flags = (os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    fd = os.open(os.path.join(run_dir_str, _STDOUT_NAME), flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1: return False
        euid = getattr(os, "geteuid", None)
        if os.name != "nt" and ((euid is not None and info.st_uid != euid()) or info.st_mode & 0o077):
            return False  # foreign owner or group/other access: refuse before writing
        if os.name != "nt" and hasattr(os, "set_blocking"): os.set_blocking(fd, True)
        view = memoryview(payload)
        while view: view = view[os.write(fd, view):]
        return True
    finally: os.close(fd)


def _write_stdout_safe(run_dir_str: str, payload: bytes, dir_opener: Any = None) -> bool:
    """Append ``payload`` to ``<run_dir>/stdout.jsonl`` without following links or reparse points."""
    if not payload: return True
    if is_native_win32(): return _win32_write_stdout(run_dir_str, payload, dir_opener)
    return _posix_write_stdout(run_dir_str, payload)


class _CoalescedStdoutFlusher:
    """Lazy background writer batching deferred ``stdout.jsonl`` appends per run directory. Lock order is
    ``_write_lock -> _cond -> cache._lock``; every append runs under ``_write_lock`` behind whatever is queued
    (per-run FIFO). ``_done_seq`` is the highest seq whose bytes and ``on_flushed`` call both finished. Queued
    bytes/runs are capped: past the cap a caller waits, writes inline, or (worker wedged) fails closed."""

    _FAILED_KEYS_MAX = 512

    def __init__(self, *, quiet_s: float = 0.025, max_wait_s: float = 0.10, batch_size: int = 64,
                 idle_exit_s: float = 30.0, dir_opener: Any = None, on_flushed: Any = None,
                 max_queued_bytes: int = 16 * 1024 * 1024, max_pending_runs: int = 512,
                 backpressure_timeout_s: float = 0.5, max_dirs_per_cycle: int = 4, publish_busy: Any = None,
                 publish_yield_s: float = 0.002) -> None:
        self._quiet_s = _pacing_s("quiet_s", quiet_s)
        self._max_wait_s = max(self._quiet_s, _pacing_s("max_wait_s", max_wait_s))
        self._batch_size, self._idle_exit_s = max(1, int(batch_size)), _pacing_s("idle_exit_s", idle_exit_s)
        self._max_queued_bytes, self._max_pending_runs = max(1, int(max_queued_bytes)), max(1, int(max_pending_runs))
        self._backpressure_timeout_s = _pacing_s("backpressure_timeout_s", backpressure_timeout_s)
        # A background cycle writes at most max_dirs_per_cycle run dirs (drain()/backpressure write all) and
        # yields briefly while publish_busy() reports hot path activity, never past the max_wait_s budget.
        self._max_dirs_per_cycle, self._publish_busy = max(1, int(max_dirs_per_cycle)), publish_busy
        self._publish_yield_s = _pacing_s("publish_yield_s", publish_yield_s)
        self._yield_step = self._publish_yield_s
        self._dir_opener, self._on_flushed = dir_opener, on_flushed
        self._write_lock, self._cond = threading.Lock(), threading.Condition(threading.Lock())
        self._pending: dict[str, list[Any]] = {}  # key -> [bytes, first_seq, last_seq, finalized, first_ts], FIFO
        self._key_seq: dict[str, int] = {}  # key -> latest seq while queued or in flight
        self._in_flight_keys: dict[str, list[Any]] = {}  # key -> its in-flight entry
        self._inflight_flush_keys: set[str] = set()  # keys a flush_run() caller is writing under _write_lock
        self._failed_keys: collections.OrderedDict[str, None] = collections.OrderedDict()
        self._active_failed: set[str] = set()  # failed runs not yet finalized: never LRU-evicted
        self._fail_count = self._count = self._pending_bytes = self._in_flight = self._drain_waiters = 0
        self._enq_seq = self._done_seq = self._fail_seq = self._acked_fail_seq = 0
        self._first_ts, self._last_ts, self._closed = 0.0, 0.0, False
        self._thread: threading.Thread | None = None

    def _queue_locked(self, key: str, payload: bytes, final: bool = False) -> int:
        """Queue ``payload`` for ``key``; returns its seq. The caller holds ``_cond``."""
        self._enq_seq += 1
        seq = self._key_seq[key] = self._enq_seq
        was_empty, entry = not self._pending, self._pending.get(key)
        self._last_ts = now = time.monotonic()
        if entry is None:
            self._pending[key] = [bytearray(payload), seq, seq, final, now]
        else:  # the key keeps its FIFO slot and its original first_ts
            entry[0] += payload
            entry[2], entry[3] = seq, final
        self._count, self._pending_bytes = self._count + 1, self._pending_bytes + len(payload)
        if was_empty: self._first_ts = now
        if was_empty or self._count >= self._batch_size or self._drain_waiters: self._cond.notify_all()
        return seq

    def _over_budget_locked(self, key: str, add_bytes: int) -> bool:
        if not self._pending: return add_bytes > self._max_queued_bytes
        new_runs = len(self._pending) + (0 if key in self._pending else 1)
        return self._pending_bytes + add_bytes > self._max_queued_bytes or new_runs > self._max_pending_runs

    def _wait_budget_locked(self, key: str, add_bytes: int) -> bool:
        """True once ``add_bytes`` more for ``key`` fits the cap; waits (bounded) for the worker to drain."""
        if not self._over_budget_locked(key, add_bytes): return True
        self._drain_waiters += 1  # the worker flushes now, not after its quiet window
        self._cond.notify_all()
        try:
            self._cond.wait_for(lambda: self._closed or not self._pending or not self._over_budget_locked(
                key, add_bytes), self._backpressure_timeout_s)
        finally:
            self._drain_waiters -= 1
        return not self._closed and not self._over_budget_locked(key, add_bytes)

    def enqueue(self, run_dir: Any, payload: bytes) -> bool:
        if not payload or run_dir is None: return False
        key, bounded = os.fspath(run_dir), False
        with self._cond:
            if not self._closed and self._ensure_worker_locked():
                if self._wait_budget_locked(key, len(payload)):
                    self._queue_locked(key, payload)
                    return True
                bounded = not self._closed  # over the cap with the worker stalled
        return self._write_inline(key, payload, bounded=bounded)

    def _write_inline(self, key: str, payload: bytes, final: bool = False, bounded: bool = False) -> bool:
        """Write inline behind every queued byte; ``bounded`` waits briefly for ``_write_lock`` and, with the
        worker wedged in I/O, fails closed: the bytes are recorded lost, never queued past the cap."""
        if not self._write_lock.acquire(timeout=min(0.05, self._backpressure_timeout_s) if bounded else -1):
            self.record_failure(key, retired=final)
            return False
        try:
            self._flush_pending_locked()
            with self._cond:
                self._enq_seq += 1
                seq = self._key_seq[key] = self._enq_seq
                batch = {key: [payload, seq, seq, final]}
                self._start_locked(batch)
            return self._write_batch_locked(batch)
        finally:
            self._write_lock.release()

    def _start_locked(self, batch: Mapping[str, Any]) -> None:
        """Count ``batch`` in flight; the caller holds ``_cond`` (and ``_write_lock``)."""
        self._in_flight += 1
        self._in_flight_keys.update(batch)

    def _advance_done_locked(self) -> None:
        """With nothing in flight, every seq before the oldest queued one has landed; the caller holds ``_cond``."""
        if not self._in_flight:
            head = next(iter(self._pending.values()), None)
            self._done_seq = self._enq_seq if head is None else max(self._done_seq, head[1] - 1)

    def _write_batch_locked(self, batch: Mapping[str, Any]) -> bool:
        """Append each run's bytes; the caller holds ``_write_lock`` and counted ``batch`` in flight."""
        results: list[tuple[str, bool]] = []
        try:
            for key, entry in batch.items():
                results.append((key, self._write_one(key, bytes(entry[0]), retired=False)))
            with self._cond:  # out of flight before its callback: finalize_run pins after it or not at all
                for key in batch: self._in_flight_keys.pop(key, None)
                done = [(key, ok and not self._is_failed_locked(key), batch[key][2])  # once its last bytes land
                        for key, ok in results if not ok or key not in self._pending]
            self._notify_flushed(done)
        except BaseException:  # interrupted: a run whose write did not finish is lost, not flushed
            lost = [key for key in batch if key not in {landed for landed, _ok in results}]
            with self._cond:
                for key in lost: self._mark_failed_locked(key, retired=bool(batch[key][3]))
            self._notify_flushed([(key, False, batch[key][2]) for key in lost])
            raise
        finally:
            with self._cond:  # _done_seq moves only after on_flushed: drain() also covers the cache
                for key, ok in results:  # finalized mid-write: retired only once on_flushed invalidated its tail
                    if not ok and batch[key][3] and key in self._active_failed: self._retire_failed_locked(key)
                self._in_flight -= 1
                for key in batch:
                    self._in_flight_keys.pop(key, None)
                    if key not in self._pending: self._key_seq.pop(key, None)
                self._advance_done_locked()
                self._cond.notify_all()
        return len(results) == len(batch) and all(ok for _key, ok in results)

    def _notify_flushed(self, done: Sequence[tuple[str, bool, int]]) -> None:
        """Run ``on_flushed`` per ``(key, ok, seq)``; never under ``_cond``; one callback error never skips the rest."""
        callback, wants_seq = self._on_flushed, getattr(self._on_flushed, "_accepts_seq", False)
        for key, ok, seq in done if callback is not None else ():
            try: callback(key, ok, seq) if wants_seq else callback(key, ok)
            except Exception:  # noqa: BLE001 - a cache callback never stops the flusher
                log.exception("deferred stdout flush callback failed")

    def _flush_pending_locked(self, target: int | None = None, deadline: float | None = None) -> None:
        """Write queued batches FIFO (bounded: up to ``target``, ``batch_size`` runs a time; with a ``deadline`` one
        run a time, the deadline checked before every write)."""
        while True:
            with self._cond:
                if (not self._pending or (target is not None and self._done_seq >= target)
                        or (deadline is not None and time.monotonic() >= deadline)):
                    return
                if deadline is not None:
                    batch = self._pop_oldest_locked(1)
                elif target is None:
                    batch, self._pending, self._count, self._pending_bytes = self._pending, {}, 0, 0
                    self._first_ts = 0.0
                else:
                    batch = self._pop_oldest_locked(self._batch_size)
                self._start_locked(batch)
            self._write_batch_locked(batch)

    def _pop_oldest_locked(self, limit: int) -> dict[str, list[Any]]:
        """Pop the ``limit`` oldest queued keys (FIFO); the caller holds ``_cond``."""
        batch = {k: self._pending.pop(k) for k in list(itertools.islice(self._pending, limit))}
        self._count = len(self._pending)
        self._pending_bytes -= sum(len(entry[0]) for entry in batch.values())
        self._refresh_first_ts_locked()
        return batch

    def _refresh_first_ts_locked(self) -> None:
        self._first_ts = next(iter(self._pending.values()))[4] if self._pending else 0.0

    def _ensure_worker_locked(self) -> bool:
        if self._thread is None or not self._thread.is_alive():
            worker = threading.Thread(target=self._run, name="inproc-stdout-flush", daemon=True)
            try: worker.start()
            except RuntimeError: return False
            self._thread = worker
        return True

    def _next_deadline_locked(self) -> float:
        return min(self._last_ts + self._quiet_s, self._first_ts + self._max_wait_s)

    def _batch_ready_locked(self, now: float) -> bool:
        return bool(self._drain_waiters or self._closed or self._count >= self._batch_size
                    or now >= self._next_deadline_locked())

    def _run(self) -> None:
        try: self._serve()
        finally:
            with self._cond:
                if self._thread is threading.current_thread():
                    self._thread = None
                    if self._pending: self._ensure_worker_locked()  # ended by an error: the rest is still written
                self._cond.notify_all()

    def _serve(self) -> None:
        try:
            from ._win32_qos import apply_win32_worker_qos
            apply_win32_worker_qos(elevate_priority=False)
        except Exception:  # noqa: BLE001
            pass
        me = threading.current_thread()
        while True:  # once closed, keeps draining what is queued (one key a cycle) until nothing is left
            with self._cond:
                while True:
                    if self._thread is not me: return
                    if not self._pending:
                        self._yield_step = self._publish_yield_s
                        if self._closed: return
                        if not self._cond.wait(self._idle_exit_s) and not self._pending and not self._closed:
                            self._thread = None
                            return
                        continue
                    if self._closed: break
                    now = time.monotonic()
                    if self._batch_ready_locked(now):
                        if self._yield_to_publish_locked(now): continue
                        break
                    self._cond.wait(self._next_deadline_locked() - now)
            with self._write_lock:  # taken only after the wait above: never held while sleeping
                with self._cond:
                    if self._thread is not me: return
                    if not self._pending:
                        self._yield_step = self._publish_yield_s
                        continue
                    if self._closed:  # one key per write: a close() that gave up never leaves a large batch behind
                        batch = self._pop_oldest_locked(1)
                    elif self._drain_waiters or len(self._pending) <= self._max_dirs_per_cycle:
                        batch, self._pending, self._count, self._pending_bytes = self._pending, {}, 0, 0
                        self._first_ts = 0.0  # drain() and backpressure write everything now
                    else:  # an ordinary background cycle stays short: the oldest dirs first, the rest next cycle
                        batch = self._pop_oldest_locked(self._max_dirs_per_cycle)
                    self._yield_step = self._publish_yield_s
                    self._start_locked(batch)
                    if self._drain_waiters: self._cond.notify_all()  # budget freed: wake backpressured callers
                self._write_batch_locked(batch)

    def _yield_to_publish_locked(self, now: float) -> bool:
        """Back off while the hot path is busy, bounded by the oldest bytes' deferral budget."""
        busy_fn = self._publish_busy
        if self._drain_waiters or self._closed or busy_fn is None or self._publish_yield_s <= 0.0:
            self._yield_step = self._publish_yield_s
            return False
        try: busy = bool(busy_fn())
        except Exception: busy = False  # noqa: BLE001 - a broken probe never delays a flush
        budget_end = self._first_ts + self._max_wait_s
        if not busy or now >= budget_end:
            self._yield_step = self._publish_yield_s
            return False
        step = self._yield_step if self._yield_step > 0.0 else self._publish_yield_s
        cap = max(self._publish_yield_s, 0.25)
        self._yield_step = min(cap, step * 2.0)
        self._cond.wait(min(step, budget_end - now))
        return True

    def _retire_failed_locked(self, key: str) -> None:
        """Drop ``key`` from active tracking and refresh it at the MRU end of the bounded ``_failed_keys``."""
        self._active_failed.discard(key)
        self._failed_keys[key] = None
        self._failed_keys.move_to_end(key)
        while len(self._failed_keys) > self._FAILED_KEYS_MAX: self._failed_keys.popitem(last=False)

    def _mark_failed_locked(self, key: str, *, retired: bool = False) -> None:
        self._retire_failed_locked(key)
        if not retired: self._active_failed.add(key)  # pinned until finalize_run
        self._fail_count, self._fail_seq = self._fail_count + 1, self._fail_seq + 1

    def _is_failed_locked(self, key: str) -> bool:
        return key in self._active_failed or key in self._failed_keys

    def _write_one(self, key: str, payload: bytes, *, retired: bool = False) -> bool:
        try:
            ok = bool(_write_stdout_safe(key, payload, self._dir_opener))
            if not ok: log.warning("deferred stdout.jsonl write refused under %s", key)
        except Exception as exc:  # noqa: BLE001 - one bad run directory never stops the flusher
            ok = False
            log.warning("deferred stdout.jsonl write failed under %s (%s)", key, type(exc).__name__)
        if not ok:
            with self._cond: self._mark_failed_locked(key, retired=retired)
        return ok

    def record_failure(self, key: Any, *, retired: bool = True) -> None:
        """Count bytes lost before they could be queued so ``drain()`` reports them."""
        with self._cond:
            self._mark_failed_locked(str(os.fspath(key)), retired=retired)
            self._enq_seq += 1
            self._advance_done_locked()
            self._cond.notify_all()

    def has_failed(self, run_dir: Any) -> bool:
        with self._cond: return self._is_failed_locked(os.fspath(run_dir))

    @property
    def fail_count(self) -> int:
        with self._cond: return self._fail_count

    def finalize_run(self, run_dir: Any, pending: bytes, *, cache: Any, run_id: str | None, total: int,
                     lines: Sequence[str]) -> None:
        """Queue a closing run's last bytes and publish its tail in one step: a tail pinned here carries the
        final chunk's seq, so an earlier spill landing never unpins it; a run with a failed write is invalidated."""
        key, publish = os.fspath(run_dir), total > 0 and cache is not None and bool(run_id)
        with self._cond:
            for entry in (self._pending.get(key), self._in_flight_keys.get(key)):
                if entry is not None: entry[3] = True  # a later failure of an earlier spill is retired
            inline = bool(pending) and (self._closed or not self._ensure_worker_locked())
            stalled = bool(pending) and not inline and not self._wait_budget_locked(key, len(pending))
            bounded = stalled and not self._closed
            if not inline and not stalled:  # with no bytes left, pin to the latest spill unless it landed
                seq = (self._queue_locked(key, pending, True) if pending else self._key_seq.get(key, 0)
                       if key in self._pending or key in self._in_flight_keys else None)
            failed = self._is_failed_locked(key)
            if key in self._active_failed: self._retire_failed_locked(key)
            if not inline and not stalled:
                if failed and cache is not None and run_id: cache.invalidate(run_id)
                elif publish and not failed: cache.put(run_id, total, lines, pin_seq=seq)
                return
        ok = self._write_inline(key, pending, final=True, bounded=bounded) and not failed and not self.has_failed(key)
        if cache is not None and run_id:
            if ok and total > 0: cache.put(run_id, total, lines)
            else: cache.invalidate(run_id)

    def flush_run(self, run_dir: Any, *, timeout_s: float = 0.25) -> bool:
        """Write ``run_dir``'s queued bytes now; False once any write of it failed or the lock stays busy past ``timeout_s``."""
        if run_dir is None: return False
        key = os.fspath(run_dir)
        with self._cond:
            if self._is_failed_locked(key): return False
            if key not in self._pending and key not in self._in_flight_keys: return True
        if not self._write_lock.acquire(timeout=bounded_wait_s(timeout_s)): return False  # waits out an in-flight write
        try:
            with self._cond:
                entry = self._pending.pop(key, None)
                if entry is None: return not self._is_failed_locked(key)
                self._count, self._pending_bytes, batch = len(self._pending), self._pending_bytes - len(entry[0]), {key: entry}
                self._refresh_first_ts_locked()
                self._start_locked(batch)
                self._inflight_flush_keys.add(key)  # close() waits for (or fails closed) this caller's write
            return self._write_batch_locked(batch) and not self.has_failed(key)
        finally:
            with self._cond:  # still under _write_lock: lock order _write_lock -> _cond
                self._inflight_flush_keys.discard(key)
                self._cond.notify_all()
            self._write_lock.release()

    def drain(self, timeout_s: float = 5.0) -> bool:
        """Block until everything enqueued before the call is on disk; False on timeout (an inline write that
        lands past the deadline included) or when a write failed that no earlier ``drain()`` reported."""
        deadline, timed_out = time.monotonic() + bounded_wait_s(timeout_s), False
        with self._cond:
            target, start_fail = self._enq_seq, min(self._fail_seq, self._acked_fail_seq)
            already_done = self._done_seq >= target
            self._drain_waiters += 1
            self._cond.notify_all()
        try:
            with self._cond:
                while self._done_seq < target:
                    if (self._thread is None or self._closed) and not self._in_flight:
                        break  # no worker will write it: flush inline below
                    rem = deadline - time.monotonic()
                    timed_out = rem <= 0
                    if timed_out: break
                    self._cond.wait(rem)
                inline = not timed_out and self._done_seq < target
            if inline:  # never starts a blocking disk write at or past the deadline
                rem = deadline - time.monotonic()
                if rem <= 0 or not self._write_lock.acquire(timeout=rem): timed_out = True
                else:
                    try: self._flush_pending_locked(target, deadline)
                    finally: self._write_lock.release()
            if not already_done and time.monotonic() > deadline: timed_out = True
        finally:
            with self._cond:
                self._drain_waiters -= 1
                done_ok = not timed_out and self._done_seq >= target
                if done_ok: self._acked_fail_seq = max(self._acked_fail_seq, self._fail_seq)
                had_failure = self._fail_seq > start_fail
        return done_ok and not had_failure

    def close(self, timeout_s: float = 2.0) -> None:
        """Stop the worker and flush pending appends under one deadline (join, write lock, every write). Past it,
        nothing is waited on: queued (and, with the worker wedged, in-flight) bytes are failed closed. Queued bytes
        are only ever written by a (daemon) worker: the closing thread never starts a disk write itself."""
        deadline = time.monotonic() + bounded_wait_s(timeout_s)
        with self._cond:
            self._closed = True
            if self._thread is not None and not self._thread.is_alive(): self._thread = None  # exited prematurely
            if self._thread is None and self._pending and time.monotonic() < deadline:
                self._ensure_worker_locked()  # _run() drains what is queued, one key a cycle, then exits
            worker = self._thread
            self._cond.notify_all()
        if worker is not None and worker is not threading.current_thread(): worker.join(max(0.0, deadline - time.monotonic()))
        with self._cond:
            if worker is not None and not worker.is_alive() and self._thread is worker: self._thread = None
            if self._thread is None and (self._in_flight or self._inflight_flush_keys):  # an inline or flush_run() writer
                rem = deadline - time.monotonic()
                if rem > 0: self._cond.wait_for(lambda: not self._in_flight and not self._inflight_flush_keys, rem)
            stopped, pending = self._thread is None, bool(self._pending)
            still_in_flight = bool(self._in_flight or self._in_flight_keys or self._inflight_flush_keys)
        if not stopped or still_in_flight or pending:
            self._fail_closed_pending(in_flight=True)
            if not stopped or still_in_flight: return  # wedged writer: never block on its _write_lock, keep _dir_opener
        rem = deadline - time.monotonic()
        if self._write_lock.acquire(timeout=rem) if rem > 0 else self._write_lock.acquire(blocking=False):
            try:
                with self._cond: idle = not self._in_flight and not self._inflight_flush_keys
                if idle: self._dir_opener = None
            finally: self._write_lock.release()

    def _fail_closed_pending(self, *, in_flight: bool = False) -> None:
        """Fail closed every queued key (and every in-flight one with ``in_flight``) so no pinned complete tail
        outlives bytes that never land; ``on_flushed(False)`` runs outside ``_cond``. Takes ``_cond`` itself."""
        with self._cond:
            dropped, self._pending, self._count, self._pending_bytes = self._pending, {}, 0, 0
            self._first_ts = 0.0
            doomed = dict(self._in_flight_keys) if in_flight else {}
            for key in self._inflight_flush_keys if in_flight else ():  # a concurrent flush_run() write fails closed too
                if key not in doomed: doomed[key] = [b"", 0, self._key_seq.get(key, 0), True]
            doomed.update(dropped)  # one entry per key: a queued entry carries the key's latest seq
            for key, entry in doomed.items():
                self._mark_failed_locked(key, retired=bool(entry[3]))  # unfinalized runs stay pinned active
                if key not in self._in_flight_keys: self._key_seq.pop(key, None)
            notify = [(key, False, entry[2]) for key, entry in doomed.items()]
        if not notify: return
        self._notify_flushed(notify)  # invalidates and unpins every dropped tail
        with self._cond:
            self._advance_done_locked()
            self._cond.notify_all()


class _OutputTailCache:
    """Thread-safe bounded LRU of finished run output tails: ``run_id -> (bytes, lines)``. A pinned tail
    still has bytes queued for disk and is never evicted until ``on_flushed`` unpins or invalidates it."""

    def __init__(self, maxsize: int = 256) -> None:
        self._maxsize, self._lock = max(1, int(maxsize)), threading.Lock()
        self._data: collections.OrderedDict[str, tuple[int, tuple[str, ...]]] = collections.OrderedDict()
        self._pinned: dict[str, int] = {}  # run_id -> flush seq that must land before it unpins

    def put(self, run_id: str, total_bytes: int, lines: Sequence[str], *, pinned: bool = False,
            pin_seq: int | None = None) -> None:
        if int(total_bytes) <= 0: return
        entry = (int(total_bytes), tuple(lines[-OUTPUT_TAIL_LINES:]))
        with self._lock:
            self._data[run_id] = entry
            self._data.move_to_end(run_id)
            if pin_seq is not None: self._pinned[run_id] = max(self._pinned.get(run_id, 0), int(pin_seq))
            elif pinned: self._pinned.setdefault(run_id, 0)
            else: self._pinned.pop(run_id, None)
            self._trim_locked()

    def _trim_locked(self) -> None:
        excess = len(self._data) - self._maxsize
        if excess > 0:  # oldest unpinned first
            for run_id in list(itertools.islice((r for r in self._data if r not in self._pinned), excess)):
                del self._data[run_id]

    def unpin(self, run_id: str, *, upto_seq: int | None = None) -> None:
        with self._lock:
            if upto_seq is None or self._pinned.get(run_id, 0) <= upto_seq: self._pinned.pop(run_id, None)
            self._trim_locked()

    def on_flushed(self, key: Any, ok: bool, seq: int | None = None) -> None:
        """``_CoalescedStdoutFlusher`` callback: ``key`` is ``<state>/runs/<run_id>``, ``seq`` its last landed seq."""
        run_id = os.path.basename(os.fspath(key))
        if ok: self.unpin(run_id, upto_seq=seq)
        else: self.invalidate(run_id)

    on_flushed._accepts_seq = True  # type: ignore[attr-defined]

    def get(self, run_id: str, live: bool = False) -> dict[str, Any] | None:
        with self._lock:
            entry = self._data.get(run_id)
            if entry is None: return None
            self._data.move_to_end(run_id)
        return {"bytes": entry[0], "lines": list(entry[1]), "complete": not live}

    def invalidate(self, run_id: str) -> None:
        with self._lock:
            self._data.pop(run_id, None)
            self._pinned.pop(run_id, None)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._pinned.clear()

    def __len__(self) -> int:
        with self._lock: return len(self._data)


class CrossOSControlAPI(ControlAPI):
    """``ControlAPI`` that hands unkeyed ``recursion_loop`` starts a pre-minted Win32 run slot."""

    def __init__(self, *args: Any, slot_pool: _Win32RunSlotPool | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._slot_pool, self._mint_tls = slot_pool, threading.local()
        self._base_new_run_id, self._new_run_id = self._new_run_id, self._mint_run_id

    def set_slot_pool(self, slot_pool: _Win32RunSlotPool | None) -> None: self._slot_pool = slot_pool

    def start(self, params: Mapping) -> dict:
        snap = dict(params) if isinstance(params, Mapping) else params  # one snapshot: never a slot for a keyed run
        tls, pool = self._mint_tls, self._slot_pool
        prev = getattr(tls, "state", None)
        eligible = (pool is not None and isinstance(snap, Mapping)
                    and snap.get("engine") == "recursion_loop" and snap.get("client_key") is None)
        state: list[Any] = [eligible, None, pool]
        tls.state = state
        try: return super().start(snap)
        finally:
            tls.state = prev
            if state[1] is not None: state[2].discard(state[1])  # no-op once the launcher took the slot

    def _mint_run_id(self) -> str:
        state = getattr(self._mint_tls, "state", None)
        if state is not None and state[0] and state[1] is None:
            slot = state[2].acquire()
            if slot is not None:
                state[1] = slot[0]
                return slot[0]
        return self._base_new_run_id()


class CrossOSDaemonControl(DaemonControl):
    """``DaemonControl`` that answers in-process run output from memory before reading the disk."""

    def __init__(self, *args: Any, inproc_launcher: Any = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._fastpath_launcher = inproc_launcher

    def set_inproc_launcher(self, launcher: Any) -> None: self._fastpath_launcher = launcher

    def _output(self, run_id, live):
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id): return None
        cached_fn = getattr(self._fastpath_launcher, "cached_output", None)
        cached = cached_fn(run_id, live) if callable(cached_fn) else None
        return cached if cached is not None else super()._output(run_id, live)

    def _observe(self, run, *, full):
        """``run.list`` and run observers hold a still-publishing in-process run too, as ``run.status`` does."""
        super()._observe(run, full=full)
        _hold_publishing_run(self, run, run.get("run_id"), full=full)


def is_durable_inproc_run(daemon: Any, run_id: Any) -> bool:
    """True when ``run_id`` is a keyed (durable) in-process run, read as ``_crossos_routes`` reads it."""
    reg = getattr(getattr(daemon, "registry", None), "_registry", None) or getattr(daemon, "_registry", None)
    is_durable_fn = getattr(reg, "is_durable_inproc", None)
    try: return bool(is_durable_fn(run_id)) if callable(is_durable_fn) else False
    except Exception: return True  # noqa: BLE001 - unknown durability keeps the always-safe synchronous stdout


def wire_crossos_inproc_fastpath(api: Any, control: Any, route_starter: Any) -> None:
    """Connect the route starter's in-process launcher to the slot pool and output cache hooks."""
    inproc = getattr(route_starter, "_inproc_launcher", None)
    if inproc is None: return
    set_pool = getattr(api, "set_slot_pool", None)
    if callable(set_pool): set_pool(getattr(inproc, "slot_pool", None))
    set_launcher = getattr(control, "set_inproc_launcher", None)
    if callable(set_launcher): set_launcher(inproc)


__all__ = ["CrossOSControlAPI", "CrossOSDaemonControl", "compute_output_tail", "is_durable_inproc_run", "wire_crossos_inproc_fastpath"]
