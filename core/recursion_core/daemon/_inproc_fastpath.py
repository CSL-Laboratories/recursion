"""Win32 in-process ``recursion_loop`` fast path: deferred stdout, tail cache, and pre-minted run slots.

Every piece here is opt-in. ``InProcessLoopLauncher`` turns it on only when it caches the ``runs/``
handle on native Win32, and only for unkeyed (ephemeral) runs; ``compose_local_runtime`` wires the
control-plane hooks below. All helpers are thread-safe, including on free-threaded (``-X gil=0``) builds.
"""

from __future__ import annotations

import collections, itertools, logging, os, stat, threading, time, uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from recursion_core.control.api import ControlAPI
from recursion_core.daemon import RUN_ID
from recursion_core.daemon._crossos_store import _get_win32_fs, _win32_close_handle, _win32_delete_and_close, _win32_write_all
from recursion_core.daemon.control_adapter import OUTPUT_TAIL_BYTES, OUTPUT_TAIL_LINES, DaemonControl
from recursion_core.hostos.persistence import is_native_win32

log = logging.getLogger("recursion_core.daemon.inproc_fastpath")
_STDOUT_NAME = "stdout.jsonl"
_SPILL_BYTES = 256 * 1024


def compute_output_tail(tail_bytes, total_bytes, *, live=False, aligned_start=True,
                        max_bytes=OUTPUT_TAIL_BYTES, max_lines=OUTPUT_TAIL_LINES) -> dict[str, Any]:
    """Tail of a stdout stream whose last bytes are ``tail_bytes``, as ``DaemonControl._output`` reads it.

    ``aligned_start`` says whether ``tail_bytes[0]`` begins a line; it is consulted only when the byte
    preceding the window is not part of ``tail_bytes``.
    """
    data = bytes(tail_bytes)
    total = max(0, int(total_bytes))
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
    lines = [line.decode("utf-8", "replace") for line in whole.splitlines()[-max_lines:]]
    return {"bytes": total, "lines": lines, "complete": not live}


class _DeferredStdoutBuffer:
    """In-memory ``stdout.jsonl`` for one run: bounded pending chunks plus an O(64 KiB) rolling tail."""

    def __init__(self, *, max_bytes: int) -> None:
        self._lock = threading.Lock()
        self.max_bytes, self.written, self.capped = int(max_bytes), 0, False
        self._chunks: list[bytes] = []
        self.pending_bytes = 0
        self._tail = bytearray()
        self._tail_cap = OUTPUT_TAIL_BYTES + 1
        self._tail_aligned_start = True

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
        with self._lock:
            return self.pending_bytes > threshold

    def take_pending(self) -> bytes:
        with self._lock:
            return self._take_pending_locked()

    def _take_pending_locked(self) -> bytes:
        chunks, self._chunks, self.pending_bytes = self._chunks, [], 0
        return b"".join(chunks)

    def tail_snapshot(self, live: bool = True) -> dict[str, Any] | None:
        with self._lock:
            if self.written == 0:
                return None
            return compute_output_tail(self._tail, self.written, live=live, aligned_start=self._tail_aligned_start)

    def finish(self) -> tuple[int, tuple[str, ...], bytes]:
        with self._lock:
            total = self.written
            lines: tuple[str, ...] = ()
            if total:
                snap = compute_output_tail(self._tail, total, live=False, aligned_start=self._tail_aligned_start)
                lines = tuple(snap["lines"])
            return total, lines, self._take_pending_locked()

    def clear(self) -> None:
        with self._lock:
            self._chunks, self.pending_bytes, self.written = [], 0, 0
            self._tail = bytearray()
            self._tail_aligned_start = True

    def write_locked(self, writer: Any, raw: bytes) -> bool:
        """Deferred ``_BoundedOutputWriter.write_delta``; the caller holds ``writer._lock`` throughout, so a
        spill is taken and enqueued atomically and ``close()`` can never enqueue its final chunk ahead of it."""
        if writer._closed or writer._capped:
            return False
        ok = self.append(raw)
        writer._written, writer._capped = self.written, self.capped
        flusher = writer._stdout_flusher
        if ok and flusher is not None and self.should_spill():
            if writer._dir_ev is not None:
                writer._consume_dir_locked()  # may drop writer._lock briefly; re-checked below
            run_dir = writer._run_dir_path
            if not writer._closed and run_dir is not None:
                spill = self.take_pending()
                if spill:
                    flusher.enqueue(run_dir, spill)
        return ok

    def close_locked(self, writer: Any) -> None:
        """Deferred half of ``_BoundedOutputWriter.close``; the caller holds ``writer._lock`` throughout."""
        total, lines, pending = self.finish()
        flusher, cache, run_id, run_dir = writer._stdout_flusher, writer._tail_cache, writer._run_id, writer._run_dir_path
        if pending and run_dir is None and flusher is not None:
            from recursion_core.daemon._in_process_launcher import _ensure_in_process_run_dir
            run_dir = _ensure_in_process_run_dir(writer._state_dir, run_id)
        pin = flusher is not None and run_dir is not None
        if total > 0 and cache is not None and run_id:
            cache.put(run_id, total, lines, pinned=pin)  # pinned before enqueue: the flush callback unpins
            if pin and not pending and not flusher.has_pending(run_dir):
                cache.unpin(run_id)
        if pin and pending:
            flusher.enqueue(run_dir, pending)


def _win32_plain_dir(real: Any, handle: Any) -> bool:
    seen = real.probe_attributes(handle)
    return bool(seen.is_dir) and not seen.is_reparse


def _win32_open_child_dir(wapi: Any, real: Any, parent: Any, name: str, access: int, share: int) -> Any:
    """``name`` opened relative to ``parent`` without following it: a local, non-reparse directory, else None."""
    _st, handle = wapi._nt_open(parent, name, access, wapi.FILE_OPEN,
                                wapi.FILE_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT, share=share)
    try:
        if handle is not None and _win32_plain_dir(real, handle) and real.local_volume(handle):
            handle, out = None, handle
            return out
        return None
    finally:
        if handle is not None:
            wapi._release(handle)


def _win32_open_dir_no_reparse(directory: str, *, access: int = 0x00100082, share: int | None = None) -> Any:
    """Handle on ``directory`` walked by handle from its drive root, refusing a reparse point at any level
    (so a junctioned ancestor is refused, never followed); None on any refusal, with no handle leaked."""
    from recursion_core.win32 import _api as wapi, paths as wpaths

    try:
        root, names = wpaths.split_root(wpaths.normalize_windows_path(os.path.abspath(os.fspath(directory))))
    except Exception:  # noqa: BLE001 - an unparseable path is refused
        return None
    if not names:
        return None
    real, parent = wapi.Api(), None
    try:
        parent = real.open_root_attr(root)
        if not _win32_plain_dir(real, parent):
            return None
        for name in names[:-1]:
            child = real.open_dir_attr(parent, name)
            wapi._release(parent)
            parent = child
            if parent is None or not _win32_plain_dir(real, parent):
                return None
        return _win32_open_child_dir(wapi, real, parent, names[-1], access,
                                     wapi.FILE_SHARE_ALL if share is None else share)
    except Exception:  # noqa: BLE001 - any refusal or OS error yields no handle
        return None
    finally:
        if parent is not None:
            wapi._release(parent)


def _win32_open_run_dir_under(runs_handle: Any, runs_root: Any, run_dir_str: str) -> Any:
    """Open ``run_dir_str`` strictly relative to a held ``runs/`` handle; None unless it is a direct run child."""
    if runs_handle is None or runs_root is None:
        return None
    from recursion_core.win32 import _api as wapi

    try:
        absdir = os.path.abspath(os.fspath(run_dir_str))
        leaf = os.path.basename(absdir)
        if (os.path.normcase(os.path.dirname(absdir)) != os.path.normcase(os.path.abspath(os.fspath(runs_root)))
                or not RUN_ID.fullmatch(leaf)):
            return None
        return _win32_open_child_dir(wapi, wapi.Api(), runs_handle, leaf, 0x00100082, wapi.FILE_SHARE_ALL)
    except Exception:  # noqa: BLE001 - refused: the caller falls back to the full no-reparse walk
        return None


def _win32_stdout_trusted(real: Any, fh: Any, sid: str) -> bool:
    """An existing ``stdout.jsonl``: a single-link local file we own with an owner-only protected DACL."""
    from recursion_core.daemon._local_endpoint import win32_allowed_owners
    from recursion_core.win32 import paths as wpaths

    seen = real.describe(fh)
    if seen.is_reparse or seen.is_dir or real.links(fh) != 1 or not real.local_volume(fh):
        return False
    return (wpaths._sid_key(seen.owner) in win32_allowed_owners(real, sid, is_native=True)
            and wpaths.user_only_dacl(seen.dacl, sid))


def _win32_write_stdout(run_dir_str: str, payload: bytes, dir_opener: Any = None) -> bool:
    fs = _get_win32_fs()
    if fs is None:
        return False
    wapi, k32 = fs["wapi"], fs["k32"]
    dir_h = dir_opener(run_dir_str) if dir_opener is not None else None
    if dir_h is None:  # never a raw pathname open: a junctioned ancestor is refused, not followed
        dir_h = _win32_open_dir_no_reparse(run_dir_str, access=0x00100082, share=wapi.FILE_SHARE_ALL)
        if dir_h is None:
            return False
    fh = sd = None
    try:
        from recursion_core.daemon._local_endpoint_win32 import cached_protected_sddl

        real = wapi.Api()
        sid = real.current_user_sid()
        opts = wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT
        sd = wapi._sddl_to_sd(cached_protected_sddl(sid))  # a fresh stdout.jsonl is born owner-only
        st, fh = wapi._nt_open(dir_h, _STDOUT_NAME, 0x40100000, wapi.FILE_CREATE, opts, sd=sd,
                               attributes=wapi.FILE_ATTRIBUTE_NORMAL, share=wapi.FILE_SHARE_ALL)
        if fh is None:
            if st != wapi.STATUS_OBJECT_NAME_COLLISION:
                return False
            # SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_APPEND_DATA: every write lands at end of file.
            _st, fh = wapi._nt_open(dir_h, _STDOUT_NAME, 0x00120084, wapi.FILE_OPEN, opts,
                                    attributes=wapi.FILE_ATTRIBUTE_NORMAL, share=wapi.FILE_SHARE_ALL)
            if fh is None or not _win32_stdout_trusted(real, fh, sid):
                return False  # hard link, foreign owner, or wide DACL: not a byte is appended
        return _win32_write_all(k32, fs["ctypes"], fs["wintypes"], fh, payload)
    finally:
        if sd is not None:
            k32.LocalFree(sd)
        if fh is not None:
            k32.CloseHandle(fh)
        k32.CloseHandle(dir_h)


def _posix_write_stdout(run_dir_str: str, payload: bytes) -> bool:
    info = os.lstat(run_dir_str)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return False
    flags = (os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
             | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    fd = os.open(os.path.join(run_dir_str, _STDOUT_NAME), flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return False
        euid = getattr(os, "geteuid", None)
        if os.name != "nt" and ((euid is not None and info.st_uid != euid()) or info.st_mode & 0o077):
            return False  # foreign owner or group/other access: refuse before writing
        if os.name != "nt" and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        view = memoryview(payload)
        while view:
            view = view[os.write(fd, view):]
        return True
    finally:
        os.close(fd)


def _write_stdout_safe(run_dir_str: str, payload: bytes, dir_opener: Any = None) -> bool:
    """Append ``payload`` to ``<run_dir>/stdout.jsonl`` without following links or reparse points."""
    if not payload:
        return True
    if is_native_win32():
        return _win32_write_stdout(run_dir_str, payload, dir_opener)
    return _posix_write_stdout(run_dir_str, payload)


class _CoalescedStdoutFlusher:
    """One lazy background writer that batches deferred ``stdout.jsonl`` appends per run directory.

    Lock order is ``_write_lock -> _cond`` (never reversed; no writer lock is ever taken). Every disk
    append runs under ``_write_lock`` behind whatever is already queued, so per-run order is FIFO.
    """

    _FAILED_KEYS_MAX = 512

    def __init__(self, *, quiet_s: float = 0.025, max_wait_s: float = 0.10, batch_size: int = 64,
                 idle_exit_s: float = 30.0, dir_opener: Any = None, on_flushed: Any = None) -> None:
        self._quiet_s, self._max_wait_s = float(quiet_s), max(float(quiet_s), float(max_wait_s))
        self._batch_size, self._idle_exit_s = max(1, int(batch_size)), float(idle_exit_s)
        self._dir_opener, self._on_flushed = dir_opener, on_flushed
        self._write_lock, self._cond = threading.Lock(), threading.Condition(threading.Lock())
        self._pending: dict[str, bytearray] = {}
        self._in_flight_keys: set[str] = set()
        self._failed_keys: collections.OrderedDict[str, None] = collections.OrderedDict()
        self._fail_count, self._failed_since_drain, self._count, self._closed = 0, False, 0, False
        self._first_ts = self._last_ts = 0.0
        self._in_flight = self._drain_waiters = 0
        self._thread: threading.Thread | None = None

    def enqueue(self, run_dir: Any, payload: bytes) -> bool:
        if not payload or run_dir is None:
            return False
        key = os.fspath(run_dir)
        with self._cond:
            if not self._closed and self._ensure_worker_locked():
                was_empty = not self._pending
                buf = self._pending.get(key)
                if buf is None:
                    self._pending[key] = bytearray(payload)
                else:
                    buf += payload
                self._count += 1
                now = time.monotonic()
                self._last_ts = now
                if was_empty:
                    self._first_ts = now
                if was_empty or self._count >= self._batch_size or self._drain_waiters:
                    self._cond.notify_all()
                return True
        with self._write_lock:  # closed, or no worker could start: write inline, behind every queued byte
            self._flush_pending_locked()
            batch = {key: bytes(payload)}
            with self._cond:
                self._start_locked(batch)
            return self._write_batch_locked(batch)

    def _start_locked(self, batch: Mapping[str, Any]) -> None:
        """Count ``batch`` in flight; the caller holds ``_cond`` (and ``_write_lock``)."""
        self._in_flight += 1
        self._in_flight_keys.update(batch)

    def _write_batch_locked(self, batch: Mapping[str, Any]) -> bool:
        """Append each run's bytes; the caller holds ``_write_lock`` and counted ``batch`` in flight."""
        results: list[tuple[str, bool]] = []
        try:
            for key, data in batch.items():
                results.append((key, self._write_one(key, bytes(data))))
        finally:
            with self._cond:
                self._in_flight -= 1
                self._in_flight_keys.difference_update(batch)
                # A run with more bytes queued is reported when its last queued bytes land.
                done = [(key, ok) for key, ok in results if not ok or key not in self._pending]
                self._cond.notify_all()
        callback = self._on_flushed
        if callback is not None:
            for key, ok in done:
                try:
                    callback(key, ok)
                except Exception:  # noqa: BLE001 - a cache callback never stops the flusher
                    log.exception("deferred stdout flush callback failed")
        return len(results) == len(batch) and all(ok for _key, ok in results)

    def _flush_pending_locked(self) -> bool:
        """Write every queued batch in FIFO order; the caller holds ``_write_lock``."""
        ok = True
        while True:
            with self._cond:
                if not self._pending:
                    return ok
                batch, self._pending, self._count = self._pending, {}, 0
                self._start_locked(batch)
            ok = self._write_batch_locked(batch) and ok

    def _ensure_worker_locked(self) -> bool:
        if self._thread is not None:
            return True
        worker = threading.Thread(target=self._run, name="inproc-stdout-flush", daemon=True)
        try:
            worker.start()
        except RuntimeError:
            return False
        self._thread = worker
        return True

    def _batch_ready_locked(self, now: float) -> bool:
        return bool(self._drain_waiters or self._closed or self._count >= self._batch_size
                    or now - self._last_ts >= self._quiet_s or now - self._first_ts >= self._max_wait_s)

    def _run(self) -> None:
        me = threading.current_thread()
        while True:
            with self._cond:
                while True:
                    if self._closed or self._thread is not me:
                        return
                    if not self._pending:
                        if not self._cond.wait(self._idle_exit_s) and not self._pending and not self._closed:
                            self._thread = None
                            return
                        continue
                    now = time.monotonic()
                    if self._batch_ready_locked(now):
                        break
                    self._cond.wait(max(0.0, min(self._last_ts + self._quiet_s, self._first_ts + self._max_wait_s) - now))
            with self._write_lock:  # taken only after the wait above: never held while sleeping
                with self._cond:
                    if self._closed or self._thread is not me:
                        return  # close() writes whatever is still queued
                    batch, self._pending, self._count = self._pending, {}, 0
                    if not batch:
                        continue
                    self._start_locked(batch)
                self._write_batch_locked(batch)

    def _write_one(self, key: str, payload: bytes) -> bool:
        try:
            ok = bool(_write_stdout_safe(key, payload, self._dir_opener))
            if not ok:
                log.warning("deferred stdout.jsonl write refused under %s", key)
        except Exception as exc:  # noqa: BLE001 - one bad run directory never stops the flusher
            ok = False
            log.warning("deferred stdout.jsonl write failed under %s (%s)", key, type(exc).__name__)
        if not ok:
            with self._cond:
                self._failed_keys[key] = None
                self._failed_keys.move_to_end(key)
                while len(self._failed_keys) > self._FAILED_KEYS_MAX:
                    self._failed_keys.popitem(last=False)
                self._fail_count += 1
                self._failed_since_drain = True
        return ok

    def has_pending(self, run_dir: Any) -> bool:
        key = os.fspath(run_dir)
        with self._cond: return key in self._pending or key in self._in_flight_keys

    def has_failed(self, run_dir: Any) -> bool:
        key = os.fspath(run_dir)
        with self._cond: return key in self._failed_keys

    @property
    def fail_count(self) -> int:
        with self._cond: return self._fail_count

    def flush_run(self, run_dir: Any) -> bool:
        """Write ``run_dir``'s queued bytes now, after any in-flight write of it; False if a write failed."""
        if run_dir is None:
            return False
        key = os.fspath(run_dir)
        with self._cond:
            if key not in self._pending and key not in self._in_flight_keys:
                return key not in self._failed_keys
        with self._write_lock:  # waits out an in-flight write of ``key``
            with self._cond:
                data = self._pending.pop(key, None)
                if data is None:
                    return key not in self._failed_keys
                batch = {key: data}
                self._start_locked(batch)
            return self._write_batch_locked(batch)

    def drain(self, timeout_s: float = 5.0) -> bool:
        """Block until everything enqueued so far is on disk; False on timeout or on any failed write."""
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            self._drain_waiters += 1
            self._cond.notify_all()
            try:
                while self._pending or self._in_flight:
                    if self._thread is None and not self._in_flight:
                        break
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return False
                    self._cond.wait(rem)
            finally:
                self._drain_waiters -= 1
        if not self._write_lock.acquire(timeout=max(0.001, deadline - time.monotonic())):
            return False
        try:
            self._flush_pending_locked()  # anything left had no worker to write it
        finally:
            self._write_lock.release()
        with self._cond:
            failed, self._failed_since_drain = self._failed_since_drain, False
        return not failed

    def close(self, timeout_s: float = 5.0) -> None:
        """Stop the worker and write every pending append before returning."""
        with self._cond:
            self._closed = True
            worker = self._thread
            self._cond.notify_all()
        if worker is not None and worker is not threading.current_thread():
            worker.join(max(0.0, float(timeout_s)))
        with self._cond:
            if worker is not None and not worker.is_alive() and self._thread is worker: self._thread = None
            stopped = self._thread is None
        with self._write_lock:
            self._flush_pending_locked()
            if stopped: self._dir_opener = None


class _OutputTailCache:
    """Thread-safe bounded LRU of finished run output tails: ``run_id -> (bytes, lines)``. A pinned tail
    still has bytes queued for disk and is never evicted until ``on_flushed`` unpins or invalidates it."""

    def __init__(self, maxsize: int = 256) -> None:
        self._maxsize = max(1, int(maxsize))
        self._lock = threading.Lock()
        self._data: collections.OrderedDict[str, tuple[int, tuple[str, ...]]] = collections.OrderedDict()
        self._pinned: set[str] = set()

    def put(self, run_id: str, total_bytes: int, lines: Sequence[str], *, pinned: bool = False) -> None:
        if int(total_bytes) <= 0:
            return
        entry = (int(total_bytes), tuple(lines[-OUTPUT_TAIL_LINES:]))
        with self._lock:
            self._data[run_id] = entry
            self._data.move_to_end(run_id)
            (self._pinned.add if pinned else self._pinned.discard)(run_id)
            self._trim_locked()

    def _trim_locked(self) -> None:
        excess = len(self._data) - self._maxsize
        if excess > 0:  # oldest unpinned first
            for run_id in list(itertools.islice((r for r in self._data if r not in self._pinned), excess)):
                del self._data[run_id]

    def unpin(self, run_id: str) -> None:
        with self._lock:
            self._pinned.discard(run_id)
            self._trim_locked()

    def on_flushed(self, key: Any, ok: bool) -> None:
        """``_CoalescedStdoutFlusher`` callback: ``key`` is ``<state>/runs/<run_id>``."""
        (self.unpin if ok else self.invalidate)(os.path.basename(os.fspath(key)))

    def get(self, run_id: str, live: bool = False) -> dict[str, Any] | None:
        with self._lock:
            entry = self._data.get(run_id)
            if entry is None:
                return None
            self._data.move_to_end(run_id)
        return {"bytes": entry[0], "lines": list(entry[1]), "complete": not live}

    def invalidate(self, run_id: str) -> None:
        with self._lock:
            self._data.pop(run_id, None)
            self._pinned.discard(run_id)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._pinned.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


def _win32_create_slot_tmp(dir_handle: Any) -> Any:
    """Pre-minted ``result.json.tmp`` held without ``FILE_SHARE_DELETE``: nobody renames or unlinks it while held."""
    from recursion_core.win32 import _api as wapi

    return wapi._nt_open(
        dir_handle, "result.json.tmp", 0x40100000, wapi.FILE_CREATE,
        wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
        attributes=0x100, share=wapi.FILE_SHARE_NO_DELETE,
    )[1]


class _Win32RunSlotPool:
    """Lazy pool of pre-minted ``(run_id, run dir handle, result.json.tmp handle)`` slots.

    Dormant until ``activate()``: no thread and no ``runs/`` directory exist before the first
    in-process run completes. A refill thread then keeps up to ``size`` slots ready off the hot path.
    """

    def __init__(self, dir_creator: Any, size: int = 3) -> None:
        self._creator, self._size = dir_creator, max(0, int(size))
        self._cond = threading.Condition(threading.Lock())
        self._ready: collections.deque[tuple[str, Path, Any, Any]] = collections.deque()
        self._claimed: dict[str, tuple[Path, Any, Any]] = {}
        self._activated = self._closed = False
        self._thread: threading.Thread | None = None

    def activate(self) -> None:
        with self._cond:
            if self._activated or self._closed or self._size == 0:
                return
            worker = threading.Thread(target=self._refill_loop, name="inproc-slot-pool", daemon=True)
            try:
                worker.start()
            except RuntimeError:
                return
            self._activated, self._thread = True, worker

    def _mint(self) -> tuple[str, Path, Any, Any] | None:
        run_id = f"run-{uuid.uuid4().hex}"
        try:
            res = self._creator(run_id)
        except Exception:  # noqa: BLE001 - transient create failure backs off
            return None
        if not res or not res[1] or res[2] is None:
            if res and res[2] is not None:
                _win32_close_handle(res[2])
            return None
        run_dir, dir_h = Path(res[0]), res[2]
        try:
            tmp_h = _win32_create_slot_tmp(dir_h)
        except Exception:  # noqa: BLE001
            tmp_h = None
        if tmp_h is None:
            self._cleanup_slot(run_dir, dir_h, None)
            return None
        return run_id, run_dir, dir_h, tmp_h

    def _refill_loop(self) -> None:
        delay = 0.0
        while True:
            with self._cond:
                if delay and not self._closed:
                    self._cond.wait(delay)
                while not self._closed and len(self._ready) >= self._size:
                    self._cond.wait()
                if self._closed:
                    return
            slot = self._mint()
            with self._cond:
                closed = self._closed
                if slot is not None and not closed:
                    self._ready.append(slot)
            if slot is not None and closed:
                self._cleanup_slot(*slot[1:])
            if closed:
                return
            delay = 0.0 if slot is not None else min(2.0, max(0.05, delay * 2))

    def acquire(self) -> tuple[str, Any, Any] | None:
        with self._cond:
            if not self._activated or self._closed or not self._ready:
                return None
            run_id, run_dir, dir_h, tmp_h = self._ready.popleft()
            self._claimed[run_id] = (run_dir, dir_h, tmp_h)
            self._cond.notify_all()
        return run_id, dir_h, tmp_h

    def take(self, run_id: str) -> tuple[Path, Any, Any] | None:
        with self._cond:
            return self._claimed.pop(run_id, None)

    def discard(self, run_id: str) -> bool:
        with self._cond:
            slot = self._claimed.pop(run_id, None)
        if slot is None:
            return False
        self._cleanup_slot(*slot)
        return True

    @staticmethod
    def _cleanup_slot(run_dir: Any, dir_h: Any, tmp_h: Any) -> None:
        for release, handle in ((_win32_delete_and_close, tmp_h), (_win32_close_handle, dir_h)):
            if handle is not None:
                try:
                    release(handle)
                except Exception:  # noqa: BLE001
                    pass
        if run_dir is None:
            return
        for attempt in range(6):
            try:
                os.rmdir(os.fspath(run_dir))
                return
            except FileNotFoundError:
                return
            except OSError:  # a just-deleted temp can hold the directory for a moment
                if attempt == 5:
                    return
                time.sleep(0.001 * (attempt + 1))

    def close(self, timeout_s: float = 5.0) -> None:
        with self._cond:
            self._closed = True
            worker = self._thread
            self._cond.notify_all()
        if worker is not None and worker is not threading.current_thread():
            worker.join(max(0.0, float(timeout_s)))
        with self._cond:
            if worker is not None and not worker.is_alive() and self._thread is worker: self._thread = None
            if self._thread is None: self._creator = None
            slots = [slot[1:] for slot in self._ready] + list(self._claimed.values())
            self._ready.clear()
            self._claimed.clear()
        for slot in slots:
            self._cleanup_slot(*slot)


class CrossOSControlAPI(ControlAPI):
    """``ControlAPI`` that hands unkeyed ``recursion_loop`` starts a pre-minted Win32 run slot."""

    def __init__(self, *args: Any, slot_pool: _Win32RunSlotPool | None = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._slot_pool = slot_pool
        self._mint_tls = threading.local()
        self._base_new_run_id = self._new_run_id
        self._new_run_id = self._mint_run_id

    def set_slot_pool(self, slot_pool: _Win32RunSlotPool | None) -> None:
        self._slot_pool = slot_pool

    def start(self, params: Mapping) -> dict:
        # One snapshot is both inspected and started: a caller mutating its dict concurrently can never
        # route a pre-minted slot to a keyed or non-loop run.
        snap = dict(params) if isinstance(params, Mapping) else params
        tls = self._mint_tls
        prev = getattr(tls, "state", None)
        pool = self._slot_pool
        eligible = (pool is not None and isinstance(snap, Mapping)
                    and snap.get("engine") == "recursion_loop" and snap.get("client_key") is None)
        state: list[Any] = [eligible, None, pool]
        tls.state = state
        try:
            return super().start(snap)
        finally:
            tls.state = prev
            if state[1] is not None:
                state[2].discard(state[1])  # no-op once the launcher took the slot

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

    def set_inproc_launcher(self, launcher: Any) -> None:
        self._fastpath_launcher = launcher

    def _output(self, run_id, live):
        if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id):
            return None
        launcher = self._fastpath_launcher
        cached_fn = getattr(launcher, "cached_output", None) if launcher is not None else None
        if callable(cached_fn):
            cached = cached_fn(run_id, live)
            if cached is not None:
                return cached
        return super()._output(run_id, live)


def is_durable_inproc_run(daemon: Any, run_id: Any) -> bool:
    """True when ``run_id`` is a keyed (durable) in-process run, read as ``_crossos_routes`` reads it."""
    reg = getattr(getattr(daemon, "registry", None), "_registry", None) or getattr(daemon, "_registry", None)
    is_durable_fn = getattr(reg, "is_durable_inproc", None)
    try:
        return bool(is_durable_fn(run_id)) if callable(is_durable_fn) else False
    except Exception:  # noqa: BLE001 - unknown durability keeps the always-safe synchronous stdout
        return True


def wire_crossos_inproc_fastpath(api: Any, control: Any, route_starter: Any) -> None:
    """Connect the route starter's in-process launcher to the slot pool and output cache hooks."""
    inproc = getattr(route_starter, "_inproc_launcher", None)
    if inproc is None:
        return
    set_pool = getattr(api, "set_slot_pool", None)
    if callable(set_pool):
        set_pool(getattr(inproc, "slot_pool", None))
    set_launcher = getattr(control, "set_inproc_launcher", None)
    if callable(set_launcher):
        set_launcher(inproc)


__all__ = [
    "CrossOSControlAPI", "CrossOSDaemonControl", "compute_output_tail", "is_durable_inproc_run",
    "wire_crossos_inproc_fastpath",
]
