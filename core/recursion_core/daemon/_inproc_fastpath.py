"""Win32 in-process ``recursion_loop`` fast path: deferred stdout, tail cache, and pre-minted run slots.

Every piece here is opt-in. ``InProcessLoopLauncher`` turns it on only when it caches the ``runs/``
handle on native Win32, and ``compose_local_runtime`` wires the control-plane hooks below. All
helpers are thread-safe, including on free-threaded (``-X gil=0``) builds.
"""

from __future__ import annotations

import collections
import logging
import os
import stat
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from recursion_core.control.api import ControlAPI
from recursion_core.daemon import RUN_ID
from recursion_core.daemon._crossos_store import (
    _get_win32_fs, _win32_close_handle, _win32_create_result_tmp, _win32_delete_and_close, _win32_write_all,
)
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


def _win32_attributes(fs: Mapping[str, Any], handle: Any) -> int | None:
    wapi = fs["wapi"]
    info = wapi._BY_HANDLE_FILE_INFORMATION()
    if not fs["k32"].GetFileInformationByHandle(handle, fs["ctypes"].byref(info)):
        return None
    return int(info.dwFileAttributes)


def _win32_write_stdout(run_dir_str: str, payload: bytes) -> bool:
    fs = _get_win32_fs()
    if fs is None:
        return False
    wapi, k32 = fs["wapi"], fs["k32"]
    bad_dir = wapi.FILE_ATTRIBUTE_REPARSE_POINT
    dir_h = k32.CreateFileW(os.path.abspath(run_dir_str), 0x00100082, wapi.FILE_SHARE_ALL, None, 3,
                            wapi.FILE_FLAG_BACKUP_SEMANTICS | wapi.FILE_FLAG_OPEN_REPARSE_POINT, None)
    if dir_h in (None, 0, wapi._INVALID):
        return False
    fh = None
    try:
        attrs = _win32_attributes(fs, dir_h)
        if attrs is None or not attrs & wapi.FILE_ATTRIBUTE_DIRECTORY or attrs & bad_dir:
            return False
        opts = wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT
        st, fh = wapi._nt_open(dir_h, _STDOUT_NAME, 0x40100000, wapi.FILE_CREATE, opts,
                               attributes=wapi.FILE_ATTRIBUTE_NORMAL, share=wapi.FILE_SHARE_ALL)
        if fh is None and st == wapi.STATUS_OBJECT_NAME_COLLISION:
            # SYNCHRONIZE | FILE_READ_ATTRIBUTES | FILE_APPEND_DATA: every write lands at end of file.
            _st, fh = wapi._nt_open(dir_h, _STDOUT_NAME, 0x00100084, wapi.FILE_OPEN, opts,
                                    attributes=wapi.FILE_ATTRIBUTE_NORMAL, share=wapi.FILE_SHARE_ALL)
            if fh is not None:
                attrs = _win32_attributes(fs, fh)
                if attrs is None or attrs & (wapi.FILE_ATTRIBUTE_DIRECTORY | bad_dir):
                    return False
        if fh is None:
            return False
        return _win32_write_all(k32, fs["ctypes"], fs["wintypes"], fh, payload)
    finally:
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
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        if os.name != "nt" and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        view = memoryview(payload)
        while view:
            view = view[os.write(fd, view):]
        return True
    finally:
        os.close(fd)


def _write_stdout_safe(run_dir_str: str, payload: bytes) -> bool:
    """Append ``payload`` to ``<run_dir>/stdout.jsonl`` without following links or reparse points."""
    if not payload:
        return True
    if is_native_win32():
        return _win32_write_stdout(run_dir_str, payload)
    return _posix_write_stdout(run_dir_str, payload)


class _CoalescedStdoutFlusher:
    """One lazy background writer that batches deferred ``stdout.jsonl`` appends per run directory."""

    def __init__(self, *, quiet_s: float = 0.025, max_wait_s: float = 0.10, batch_size: int = 64,
                 idle_exit_s: float = 30.0) -> None:
        self._quiet_s, self._max_wait_s = float(quiet_s), max(float(quiet_s), float(max_wait_s))
        self._batch_size, self._idle_exit_s = max(1, int(batch_size)), float(idle_exit_s)
        self._cond = threading.Condition(threading.Lock())
        self._pending: dict[str, bytearray] = {}
        self._count = 0
        self._first_ts = self._last_ts = 0.0
        self._in_flight = self._drain_waiters = 0
        self._thread: threading.Thread | None = None
        self._closed = False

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
        self._write_one(key, bytes(payload))  # closed, or no worker could start: write inline
        return True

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
                batch, self._pending, self._count = self._pending, {}, 0
                self._in_flight += 1
            try:
                for key, data in batch.items():
                    self._write_one(key, bytes(data))
            finally:
                with self._cond:
                    self._in_flight -= 1
                    self._cond.notify_all()

    @staticmethod
    def _write_one(key: str, payload: bytes) -> None:
        try:
            if not _write_stdout_safe(key, payload):
                log.warning("deferred stdout.jsonl write refused under %s", key)
        except Exception as exc:  # noqa: BLE001 - one bad run directory never stops the flusher
            log.warning("deferred stdout.jsonl write failed under %s (%s)", key, type(exc).__name__)

    def _flush_sync(self) -> None:
        with self._cond:
            batch, self._pending, self._count = self._pending, {}, 0
        for key, data in batch.items():
            self._write_one(key, bytes(data))

    def drain(self, timeout_s: float = 5.0) -> bool:
        """Block until everything enqueued so far is on disk; False on timeout."""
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
        self._flush_sync()  # anything left had no worker to write it
        return True

    def close(self, timeout_s: float = 5.0) -> None:
        """Stop the worker and write every pending append before returning."""
        with self._cond:
            self._closed = True
            worker, self._thread = self._thread, None
            self._cond.notify_all()
        if worker is not None and worker is not threading.current_thread():
            worker.join(max(0.0, float(timeout_s)))
        self._flush_sync()


class _OutputTailCache:
    """Thread-safe bounded LRU of finished run output tails: ``run_id -> (bytes, lines)``."""

    def __init__(self, maxsize: int = 256) -> None:
        self._maxsize = max(1, int(maxsize))
        self._lock = threading.Lock()
        self._data: collections.OrderedDict[str, tuple[int, tuple[str, ...]]] = collections.OrderedDict()

    def put(self, run_id: str, total_bytes: int, lines: Sequence[str]) -> None:
        if int(total_bytes) <= 0:
            return
        entry = (int(total_bytes), tuple(lines[-OUTPUT_TAIL_LINES:]))
        with self._lock:
            self._data[run_id] = entry
            self._data.move_to_end(run_id)
            while len(self._data) > self._maxsize:
                self._data.popitem(last=False)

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

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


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
            tmp_h = _win32_create_result_tmp(dir_h)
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
        if tmp_h is not None:
            try:
                _win32_delete_and_close(tmp_h)
            except Exception:  # noqa: BLE001
                pass
        if dir_h is not None:
            try:
                _win32_close_handle(dir_h)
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
            worker, self._thread = self._thread, None
            self._cond.notify_all()
        if worker is not None and worker is not threading.current_thread():
            worker.join(max(0.0, float(timeout_s)))
        with self._cond:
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
        tls = self._mint_tls
        prev = getattr(tls, "state", None)
        pool = self._slot_pool
        eligible = (pool is not None and isinstance(params, Mapping)
                    and params.get("engine") == "recursion_loop" and params.get("client_key") is None)
        state: list[Any] = [eligible, None, pool]
        tls.state = state
        try:
            return super().start(params)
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
    "CrossOSControlAPI", "CrossOSDaemonControl", "compute_output_tail", "wire_crossos_inproc_fastpath",
]
