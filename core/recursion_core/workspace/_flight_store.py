"""HMAC-authenticated envelope codec and bounded SSD ring store for ``<state_dir>/flight/``.

Python standard library only; pure 7-bit ASCII, zero external network calls.
"""

from __future__ import annotations

import contextlib, errno, hashlib, json, os, stat, threading
from pathlib import Path
from typing import Any

from recursion_core.workspace._durable_io import (
    TAINT_ERRNOS, TAINT_WINERRORS, DurableIOError, TaintLatch, fsync_or_taint, replace_atomic,
)
from recursion_core.workspace._flight_envelope import (
    _compute_envelope_hmac, _deserialize_bundle_envelope, _dir_stat_sig, _notify_evicted,
    _parse_hmac_hex, _parse_seq_marker, _read_regular_file_bounded_stat, _same_bundle_path,
    _serialize_bundle_envelope, _stat_identity, _stat_is_link_or_reparse, _summary_stat_sig, _valid_bundle_name,
)
from recursion_core.workspace._flight_schema import (
    BUNDLES_SUBDIR, DEFAULT_FLIGHT_BUDGET_BYTES, DEFAULT_MAX_CACHE_RAM_BYTES, FLIGHT_SUBDIR, HMAC_KEY_FILENAME,
    MAX_BUNDLE_FILE_BYTES, MAX_FLIGHT_BUDGET_BYTES, MIN_FLIGHT_BUDGET_BYTES, _is_link_or_reparse, validate_bundle_id,
)
from recursion_core.workspace._flight_summary_cache import BoundedSummaryCache, parse_summary_bytes
from recursion_core.workspace._types import DEFAULT_MAX_RAM_BYTES, FlightBundle

__all__ = ["FlightBundleStore", "_compute_envelope_hmac", "_deserialize_bundle_envelope",
           "_read_regular_file_bounded", "_serialize_bundle_envelope"]

_DEFAULT_TAINT_LATCH = TaintLatch()
_CREATE_FLAGS = (os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0))


def _replace_atomic_retry(src: Path, dst: Path, *, latch: TaintLatch | None = None) -> None:
    replace_atomic(src, dst, latch=latch or _DEFAULT_TAINT_LATCH)

def _taint_if_qualifying(err: OSError, latch: TaintLatch) -> DurableIOError | None:
    if isinstance(err, DurableIOError): return None
    if err.errno in TAINT_ERRNOS or getattr(err, "winerror", None) in TAINT_WINERRORS:
        latch.taint(err)
        cause = latch.taint_error or err
        return DurableIOError.from_error(f"fsync failure tainted store: {cause}", "E_DIO_TAINTED_EIO", cause)
    return None

def _fsync_dir_or_taint(folder: Path, *, latch: TaintLatch) -> None:
    if os.name == "nt": return
    latch.check_writable()
    try: dirfd = os.open(os.fspath(folder), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as err:
        if (tainted := _taint_if_qualifying(err, latch)) is not None: raise tainted from (latch.taint_error or err)
        raise
    sync_exc: BaseException | None = None
    try: fsync_or_taint(dirfd, latch=latch)
    except BaseException as exc:
        sync_exc = exc
        raise
    finally:
        try: os.close(dirfd)
        except OSError as close_err:
            tainted = _taint_if_qualifying(close_err, latch)
            if sync_exc is None:
                if tainted is not None: raise tainted from (latch.taint_error or close_err)
                raise
            sync_exc.add_note(f"dir close failed: {close_err}")


def _write_exclusive_synced(path: Path, payload: bytes, latch: TaintLatch) -> os.stat_result:
    fd = os.open(os.fspath(path), _CREATE_FLAGS, 0o600)
    try:
        try:
            view = memoryview(payload)
            while view:
                if (written := os.write(fd, view)) <= 0: raise OSError(errno.EIO, "short flight bundle write")
                view = view[written:]
            fsync_or_taint(fd, latch=latch)
            return os.fstat(fd)
        finally: os.close(fd)
    except BaseException:
        with contextlib.suppress(OSError): os.unlink(path)
        raise


def _read_regular_file_bounded(path: Path, max_bytes: int) -> bytes: return _read_regular_file_bounded_stat(path, max_bytes)[0]

def _read_bundle_recorded_seq(path: Path) -> int:
    try:
        doc = json.loads(_read_regular_file_bounded(path, MAX_BUNDLE_FILE_BYTES).decode("ascii"))
        return doc["recorded_seq"] if (isinstance(doc, dict) and type(doc.get("recorded_seq")) is int) else 0
    except (OSError, ValueError, UnicodeDecodeError, RecursionError): return 0


class FlightBundleStore:
    """Bounded, symlink-safe, HMAC-authenticated ring store for ``<state_dir>/flight/``.

    ``.flight_hmac.key`` (``0600``, excluded from workspace capture) detects tampering outside
    the daemon's local ``<state_dir>/flight/`` trust boundary.
    """

    def __init__(self, state_dir: Path | None, *, budget_bytes: int = DEFAULT_FLIGHT_BUDGET_BYTES,
                 max_summary_cache_bytes: int | None = None) -> None:
        if type(budget_bytes) is not int or not (MIN_FLIGHT_BUDGET_BYTES <= budget_bytes <= MAX_FLIGHT_BUDGET_BYTES):
            raise ValueError(f"budget_bytes must be an int in [{MIN_FLIGHT_BUDGET_BYTES}, {MAX_FLIGHT_BUDGET_BYTES}]")
        if max_summary_cache_bytes is None: resolved_summary_cap = min(DEFAULT_MAX_CACHE_RAM_BYTES, budget_bytes)
        elif type(max_summary_cache_bytes) is not int or not (0 <= max_summary_cache_bytes <= DEFAULT_MAX_RAM_BYTES):
            raise ValueError(f"max_summary_cache_bytes must be an int in [0, {DEFAULT_MAX_RAM_BYTES}]")
        else: resolved_summary_cap = max_summary_cache_bytes
        self._state_dir, self._budget_bytes = state_dir, budget_bytes
        self._flight_dir = (state_dir / FLIGHT_SUBDIR) if state_dir is not None else None
        self._bundles_dir, self._key_path = ((self._flight_dir / BUNDLES_SUBDIR, self._flight_dir / HMAC_KEY_FILENAME)
                                             if self._flight_dir is not None else (None, None))
        self._hmac_key: bytes | None = None if self._flight_dir is not None else os.urandom(32)
        self._evicted_count = self._seq_counter = self._seq_marker_val = 0
        self._seq_marker_names: set[str] = set()
        # bundle_id -> (gen, recorded_seq | None, mtime_ns, size_bytes, ino)
        self._index: dict[str, tuple[int, int | None, int, int, int]] = {}
        self._other_bundle_files: dict[str, int] = {}
        self._summary_cache = BoundedSummaryCache(resolved_summary_cap)
        self._tracked_bytes: int | None = None
        self._bundles_bytes: int | None = None
        self._flight_bytes = self._writes_since_reconcile = 0
        self._reconcile_stride = 1
        self._bundles_dir_sig: tuple[int, int, int, int] | None = None
        self._verified_dirs: dict[Path, tuple[int, int, int]] = {}
        self._indexed = self._seq_seeded = self._swept_temps = self._prefetch_started = self._closed = False
        self._io_lock, self._prefetch_lock = threading.RLock(), threading.Lock()
        self._prefetch_cancel = self._prefetch_done = self._prefetch_thread = self._prefetch_result = None
        self._taint_latch = TaintLatch()
    @property
    def taint_latch(self) -> TaintLatch: return self._taint_latch
    @property
    def budget_bytes(self) -> int: return self._budget_bytes
    @property
    def flight_dir(self) -> Path | None: return self._flight_dir
    @property
    def bundles_dir(self) -> Path | None: return self._bundles_dir
    @property
    def evicted_count(self) -> int: return self._evicted_count
    @property
    def max_summary_cache_bytes(self) -> int: return self._summary_cache.max_bytes
    @property
    def summary_cache_bytes(self) -> int:
        with self._io_lock: return self._summary_cache.bytes_used
    def trim_summary_cache(self, max_bytes: int | None = None) -> int:
        with self._io_lock: return self._summary_cache.trim(max_bytes)

    def next_seq(self) -> int:
        with self._io_lock:
            if not self._seq_seeded:
                if not self._indexed: self.seed_from_disk()
                if not self._seq_seeded:
                    self._seq_counter = max(self._seq_counter, self._max_recorded_seq_from_bundles_locked())
                    self._seq_seeded = True
            self._seq_counter += 1
            return self._seq_counter

    def invalidate_tracked_bytes(self) -> None:
        with self._io_lock:
            self._reset_accounting_locked()
            self._verified_dirs.clear()

    def _check_dir_not_link(self, folder: Path) -> bool:
        try: info = os.lstat(folder)
        except FileNotFoundError:
            self._verified_dirs.pop(folder, None)
            return False
        if _stat_is_link_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
            self._verified_dirs.pop(folder, None)
            raise (PermissionError(f"refused symlink at {folder}") if _stat_is_link_or_reparse(info)
                   else NotADirectoryError(f"expected directory at {folder}"))
        self._verified_dirs[folder] = (info.st_dev, info.st_ino, info.st_mode)
        return True

    def _iter_regular_entries(self, folder: Path, *, strict: bool = False):
        with os.scandir(folder) as it:
            for entry in it:
                try: info = entry.stat(follow_symlinks=False)
                except FileNotFoundError: continue
                except OSError:
                    if strict: raise
                    continue
                if not _stat_is_link_or_reparse(info) and stat.S_ISREG(info.st_mode): yield entry, info

    def _dir_present(self, folder: Path | None, *, strict: bool = True) -> bool:
        if folder is None: return False
        try: info = os.lstat(folder)
        except FileNotFoundError:
            self._verified_dirs.pop(folder, None)
            return False
        except OSError:
            self._verified_dirs.pop(folder, None)
            if strict: raise
            return False
        if _stat_is_link_or_reparse(info) or not stat.S_ISDIR(info.st_mode):
            self._verified_dirs.pop(folder, None)
            return False
        self._verified_dirs[folder] = (info.st_dev, info.st_ino, info.st_mode)
        return True

    def _is_valid_dir(self, folder: Path | None) -> bool: return self._dir_present(folder, strict=False)

    def _sweep_stale_temps(self, folder: Path) -> None:
        with contextlib.suppress(OSError):
            for entry, _info in self._iter_regular_entries(folder):
                if entry.name.startswith(".") and entry.name.endswith(".tmp"):
                    with contextlib.suppress(OSError): os.unlink(entry.path)

    def ensure_dirs(self, *, _sweep_temps: bool = True) -> Path:
        if self._state_dir is None or self._flight_dir is None or self._bundles_dir is None:
            raise RuntimeError("flight store has no state_dir")
        if not self._dir_present(self._state_dir, strict=False): raise OSError(errno.ENOENT, "state_dir unavailable")
        for folder in (self._flight_dir, self._bundles_dir):
            if not self._check_dir_not_link(folder):
                os.mkdir(folder, 0o700)
                self._check_dir_not_link(folder)
                _fsync_dir_or_taint(folder.parent, latch=self._taint_latch)
                if folder is self._bundles_dir: self._swept_temps = True
        if _sweep_temps and not self._swept_temps:
            self._sweep_stale_temps(self._bundles_dir)
            self._swept_temps = True
        return self._bundles_dir

    def start_hmac_prefetch(self) -> bool:
        """Prefetch an already-existing ``.flight_hmac.key`` on a daemon thread (zero eager creation)."""
        key_path = self._key_path
        if (key_path is None or self._hmac_key is not None
                or self._lstat_kind(self._flight_dir, stat.S_ISDIR) is None
                or (info := self._lstat_reg(key_path)) is None or info.st_size > 128):
            return False
        with self._prefetch_lock:
            if self._closed or self._hmac_key is not None or self._prefetch_started: return False
            cancel_ev, done_ev = threading.Event(), threading.Event()
            thread = threading.Thread(target=self._run_hmac_prefetch, args=(key_path, cancel_ev, done_ev),
                                      name="workspace-flight-key-prefetch", daemon=True)
            self._prefetch_started = True
            self._prefetch_cancel, self._prefetch_done, self._prefetch_thread = cancel_ev, done_ev, thread
            try: thread.start()
            except RuntimeError:
                self._prefetch_thread = None; done_ev.set()
                return False
            return True

    def _run_hmac_prefetch(self, key_path: Path, cancel_ev: threading.Event, done_ev: threading.Event) -> None:
        result: tuple[bytes, tuple[int, int, int, int, int]] | None = None
        try:
            if not cancel_ev.is_set():
                raw, ident = _read_regular_file_bounded_stat(key_path, 128)
                if (key := _parse_hmac_hex(raw)) is not None: result = (key, ident)
        except (OSError, ValueError): result = None
        finally:
            with self._prefetch_lock:
                if not cancel_ev.is_set() and not self._closed: self._prefetch_result = result
                done_ev.set()

    def close(self, *, timeout_s: float = 2.0) -> None:
        """Cancel and join any active HMAC key prefetch thread (idempotent)."""
        with self._prefetch_lock:
            self._closed = True
            if self._prefetch_cancel is not None: self._prefetch_cancel.set()
            self._prefetch_result, thread = None, self._prefetch_thread
        if thread is not None and thread.ident is not None and thread is not threading.current_thread():
            thread.join(timeout=max(0.0, float(timeout_s)))
            if not thread.is_alive():
                with self._prefetch_lock:
                    if self._prefetch_thread is thread: self._prefetch_thread = None
        with self._io_lock: self._summary_cache.clear()

    def read_hmac_key(self) -> bytes | None:
        if (cached := self._hmac_key) is not None: return cached
        with self._prefetch_lock: done_ev = self._prefetch_done
        if done_ev is not None and not done_ev.is_set(): done_ev.wait(timeout=2.0)
        with self._io_lock:
            if self._hmac_key is not None or self._key_path is None: return self._hmac_key
            with self._prefetch_lock:
                ready = self._prefetch_done is not None and self._prefetch_done.is_set()
                prefetched, self._prefetch_result = (self._prefetch_result if ready else None), None
                if self._prefetch_cancel is not None and self._prefetch_done is not None and not ready:
                    self._prefetch_cancel.set()
            if (info := self._lstat_reg(self._key_path)) is None: return None
            if prefetched is not None and _stat_identity(info) == prefetched[1]:
                self._hmac_key = prefetched[0]
                return prefetched[0]
            try: key = _parse_hmac_hex(_read_regular_file_bounded_stat(self._key_path, 128, _lstat_checked=True)[0])
            except (OSError, ValueError): return None
            self._hmac_key = key
            return key

    def get_or_create_hmac_key(self) -> bytes:
        self._taint_latch.check_writable()
        if (existing := self.read_hmac_key()) is not None: return existing
        with self._io_lock:
            self._taint_latch.check_writable()
            if (existing := self.read_hmac_key()) is not None: return existing
            if self._key_path is None:
                self._hmac_key = os.urandom(32)
                return self._hmac_key
            self.ensure_dirs()
            fresh = os.urandom(32)
            try: _write_exclusive_synced(self._key_path, (fresh.hex() + "\n").encode("ascii"), self._taint_latch)
            except FileExistsError:
                if (loaded := self.read_hmac_key()) is None: raise PermissionError("flight hmac key invalid") from None
                return loaded
            try: _fsync_dir_or_taint(self._key_path.parent, latch=self._taint_latch)
            except BaseException:
                with contextlib.suppress(OSError): os.unlink(self._key_path)
                raise
            self._hmac_key, self._tracked_bytes, self._bundles_bytes = fresh, None, None
            return fresh

    def _bundle_path(self, bundle_id: str) -> Path:
        valid, err = validate_bundle_id(bundle_id)
        if err is not None or valid is None or self._bundles_dir is None: raise ValueError("invalid_bundle_id")
        return self._bundles_dir / f"{valid}.json"

    _stat_is_link_or_reparse = staticmethod(_stat_is_link_or_reparse)

    def _lstat_kind(self, path: Path | None, check) -> os.stat_result | None:
        if path is None: return None
        try: info = os.lstat(path)
        except OSError: return None
        return None if (_stat_is_link_or_reparse(info) or not check(info.st_mode)) else info

    def _lstat_reg(self, path: Path) -> os.stat_result | None: return self._lstat_kind(path, stat.S_ISREG)

    def _lstat_reg_strict(self, path: Path) -> tuple[os.stat_result | None, bool]:
        try: info = os.lstat(path)
        except FileNotFoundError: return None, False
        return (info, False) if (_stat_is_link_or_reparse(info) or not stat.S_ISREG(info.st_mode)) else (info, True)

    def _bundles_fingerprint_locked(self) -> str:
        raw = "\n".join(f"{b}:{e[3]}:{e[2]}:{e[4]}" for b, e in sorted(self._index.items()))
        return hashlib.sha256(raw.encode("ascii")).hexdigest()[:16]

    def _scan_flight_meta(self, folder: Path | None, *, strict: bool = False) -> tuple[int, int, set[str], set[str]]:
        if folder is None: return 0, 0, set(), set()
        total, best_seq, best_fps, marker_names = 0, 0, set(), set()
        try:
            for entry, info in self._iter_regular_entries(folder, strict=strict):
                if info.st_size > 0: total += info.st_size
                seq, fp = _parse_seq_marker(entry.name)
                if seq > 0:
                    marker_names.add(entry.name)
                    if seq > best_seq: best_seq, best_fps = seq, ({fp} if fp else set())
                    elif seq == best_seq and fp: best_fps.add(fp)
        except FileNotFoundError: return 0, 0, set(), set()
        except OSError:
            if strict: raise
            return 0, 0, set(), set()
        return total, best_seq, best_fps, marker_names

    def _apply_flight_meta_locked(self, *, empty_bundles: bool = False, strict: bool = True) -> int:
        flight_bytes, marker_seq, marker_fps, marker_names = self._scan_flight_meta(self._flight_dir, strict=strict)
        self._seq_marker_val, self._seq_counter = max(self._seq_marker_val, marker_seq), max(self._seq_counter, marker_seq)
        self._seq_marker_names.update(marker_names)
        if empty_bundles or (marker_seq > 0 and self._bundles_fingerprint_locked() in marker_fps): self._seq_seeded = True
        return flight_bytes

    def _max_recorded_seq_from_bundles_locked(self) -> int:
        if self._bundles_dir is None: return 0
        max_seq = 0
        with contextlib.suppress(OSError):
            for entry, info in self._iter_regular_entries(self._bundles_dir):
                if (valid := _valid_bundle_name(entry.name)) is None: continue
                seq = _read_bundle_recorded_seq(Path(entry.path))
                max_seq = max(max_seq, seq)
                cur = self._index.get(valid)
                if cur is not None and cur[0] == 0 and cur[1] is None:
                    self._index[valid] = (0, seq, cur[2], max(0, int(info.st_size)), cur[4])
        return max_seq

    def _persist_seq_marker(self, seq: int) -> None:
        if self._flight_dir is None: return
        if not self._seq_seeded:
            self._seq_counter = max(self._seq_counter, self._max_recorded_seq_from_bundles_locked())
            self._seq_seeded = True
        if (high := max(seq, self._seq_counter, self._seq_marker_val)) <= 0: return
        new_name = f".seq.{high}.{self._bundles_fingerprint_locked()}"
        target = self._flight_dir / new_name
        try: os.close(os.open(os.fspath(target), _CREATE_FLAGS, 0o600))
        except FileExistsError:
            if self._lstat_reg(target) is None: return
        except OSError: return
        for old_name in list(self._seq_marker_names):
            if old_name != new_name and self._lstat_reg(old_path := self._flight_dir / old_name) is not None:
                with contextlib.suppress(OSError): os.unlink(old_path)
        self._seq_marker_val, self._seq_marker_names = high, {new_name}

    def _record_accounting_locked(self, total: int) -> None:
        self._tracked_bytes, self._bundles_bytes = total, max(0, total - self._flight_bytes)
        self._bundles_dir_sig = _dir_stat_sig(self._bundles_dir)

    def _reset_accounting_locked(self) -> None:
        self._tracked_bytes = self._bundles_bytes = self._bundles_dir_sig = None
        self._other_bundle_files.clear()

    def _sync_index_with_scan_locked(self, seen: dict[str, tuple[int, int, int]]) -> None:
        if not self._indexed: return
        for bid in list(self._index):
            if (cur := seen.get(bid)) is None:
                self._index.pop(bid, None)
                self._summary_cache.pop(bid, None)
            else:
                gen, old_seq, old_mt, old_sz, old_ino = self._index[bid]
                if (old_mt, old_sz, old_ino) != cur:
                    self._summary_cache.pop(bid, None)
                    self._index[bid] = (gen, None, cur[0], cur[1], cur[2])
        for bid, (mtime_ns, sz, ino) in seen.items():
            if bid not in self._index: self._index[bid] = (0, None, mtime_ns, sz, ino)

    def total_flight_bytes(self, *, _dirs_verified: bool = False) -> int:
        """Sum regular file sizes across ``<state_dir>/flight/`` and ``bundles/``."""
        with self._io_lock:
            try:
                if not _dirs_verified and not self._dir_present(self._flight_dir):
                    self._sync_index_with_scan_locked({})
                    self._other_bundle_files.clear()
                    self._flight_bytes = self._bundles_bytes = self._tracked_bytes = self._writes_since_reconcile = 0
                    self._reconcile_stride, self._bundles_dir_sig = 1, None
                    return 0
                flight_bytes = self._scan_flight_meta(self._flight_dir, strict=True)[0]
                bundles_bytes, seen, others, is_nt = 0, {}, {}, os.name == "nt"
                if self._bundles_dir is not None and (_dirs_verified or self._dir_present(self._bundles_dir)):
                    for entry, info in self._iter_regular_entries(self._bundles_dir, strict=True):
                        sz = max(0, int(info.st_size))
                        bundles_bytes += sz
                        if (valid := _valid_bundle_name(entry.name)) is not None:
                            seen[valid] = (int(info.st_mtime_ns), sz, 0 if is_nt else int(info.st_ino))
                        else: others[entry.name] = sz
                self._sync_index_with_scan_locked(seen)
                self._other_bundle_files = others
            except OSError:
                self._reset_accounting_locked()
                raise
            total = flight_bytes + bundles_bytes
            self._flight_bytes, self._bundles_bytes, self._tracked_bytes = flight_bytes, bundles_bytes, total
            self._bundles_dir_sig = _dir_stat_sig(self._bundles_dir)
            self._writes_since_reconcile, self._reconcile_stride = 0, max(1, len(self._index))
            return total

    def _verify_index_locked(self) -> bool:
        if self._bundles_dir is None or not (self._index or self._other_bundle_files): return False
        for bid, row in self._index.items():
            info, is_reg = self._lstat_reg_strict(self._bundles_dir / f"{bid}.json")
            if not is_reg or info is None or max(0, int(info.st_size)) != row[3]: return True
        for fname, expected_sz in self._other_bundle_files.items():
            info, is_reg = self._lstat_reg_strict(self._bundles_dir / fname)
            if not is_reg or info is None or max(0, int(info.st_size)) != expected_sz: return True
        return False

    def _current_flight_bytes_locked(self, *, was_indexed: bool) -> tuple[int, bool]:
        if not was_indexed and self._tracked_bytes is not None: return self._tracked_bytes, True
        if (self._tracked_bytes is None or self._bundles_bytes is None
                or self._bundles_dir_sig != _dir_stat_sig(self._bundles_dir)
                or self._writes_since_reconcile >= self._reconcile_stride):
            return self.total_flight_bytes(_dirs_verified=True), True
        try:
            if self._verify_index_locked(): return self.total_flight_bytes(_dirs_verified=True), True
            flight_bytes = self._scan_flight_meta(self._flight_dir, strict=True)[0]
        except OSError:
            self._reset_accounting_locked()
            raise
        self._flight_bytes, self._tracked_bytes = flight_bytes, flight_bytes + self._bundles_bytes
        return self._tracked_bytes, False

    def seed_from_disk(self, *, _dirs_verified: bool = False, _sweep_temps: bool = False) -> None:
        """Zero-open stat scan of existing bundles to seed eviction index and tracked bytes."""
        with self._io_lock:
            self._index.clear()
            self._seq_marker_names.clear()
            self._reset_accounting_locked()
            self._indexed = self._seq_seeded = False
            try:
                flight_ok = self._flight_dir is not None and (_dirs_verified or self._dir_present(self._flight_dir))
                bundles_ok = flight_ok and self._bundles_dir is not None and (_dirs_verified or self._dir_present(self._bundles_dir))
                if not bundles_ok:
                    flight_bytes = self._apply_flight_meta_locked(empty_bundles=True, strict=True) if flight_ok else 0
                    self._flight_bytes, self._bundles_bytes, self._tracked_bytes = flight_bytes, 0, flight_bytes
                    self._indexed, self._seq_seeded, self._writes_since_reconcile, self._reconcile_stride = True, True, 0, 1
                    return
                bundles_bytes, saw_tmp, others, is_nt = 0, False, {}, os.name == "nt"
                for entry, info in self._iter_regular_entries(self._bundles_dir, strict=True):
                    fname = entry.name
                    if fname.startswith(".") and fname.endswith(".tmp"):
                        if _sweep_temps:
                            try:
                                os.unlink(entry.path)
                                continue
                            except OSError: pass
                        saw_tmp = True
                    sz = max(0, int(info.st_size))
                    bundles_bytes += sz
                    if (valid := _valid_bundle_name(fname)) is not None:
                        self._index[valid] = (0, None, int(info.st_mtime_ns), sz, 0 if is_nt else int(info.st_ino))
                    else: others[fname] = sz
                flight_bytes = self._apply_flight_meta_locked(empty_bundles=not self._index, strict=True)
            except OSError:
                self._index.clear()
                self._indexed = False
                self._reset_accounting_locked()
                raise
            if _sweep_temps or not saw_tmp: self._swept_temps = True
            self._other_bundle_files = others
            self._flight_bytes, self._bundles_bytes = flight_bytes, bundles_bytes
            self._tracked_bytes = flight_bytes + bundles_bytes
            self._bundles_dir_sig, self._indexed = _dir_stat_sig(self._bundles_dir), True
            self._writes_since_reconcile, self._reconcile_stride = 0, max(1, len(self._index))

    def bundle_count(self) -> int:
        with self._io_lock:
            if self._bundles_dir is None or not os.path.isdir(self._bundles_dir) or _is_link_or_reparse(self._bundles_dir): return 0
            try: return sum(1 for entry, _ in self._iter_regular_entries(self._bundles_dir) if _valid_bundle_name(entry.name) is not None)
            except OSError: return 0

    def _find_alias_ids_locked(self, bundles_dir: Path, bundle_id: str, target: Path,
                               target_info: os.stat_result | None) -> list[str]:
        if target_info is None or not self._index: return []
        norm_bid, t_ino, aliases = os.path.normcase(bundle_id), target_info.st_ino, []
        for oid, row in self._index.items():
            if oid == bundle_id: continue
            if os.path.normcase(oid) == norm_bid:
                aliases.append(oid)
                continue
            if t_ino == 0 or row[4] != t_ino: continue
            old_path = bundles_dir / f"{oid}.json"
            try: old_info, _ = self._lstat_reg_strict(old_path)
            except OSError:
                self._reset_accounting_locked()
                raise
            if _same_bundle_path(old_path, old_info, target, target_info): aliases.append(oid)
        return aliases

    def _collect_evictable(self, *, exclude_id: str | None = None, exclude_target: Path | None = None,
                           exclude_info: os.stat_result | None = None) -> tuple[
        list[tuple[int, int, int, str, Path, int]], int, int, list[str], list[tuple[str, tuple[int, int, int, int, int]]], int]:
        if self._bundles_dir is None: return [], 0, 0, [], [], 0
        evictable: list[tuple[int, int, int, str, Path, int]] = []
        missing_ids: list[str] = []
        updates: list[tuple[str, tuple[int, int, int, int, int]]] = []
        evictable_bytes = size_delta = max_seen_seq = 0
        for old_id, (gen, old_seq, old_mtime, cached_sz, old_ino) in list(self._index.items()):
            if old_id == exclude_id: continue
            old_path = self._bundles_dir / f"{old_id}.json"
            if exclude_target is not None and _same_bundle_path(old_path, None, exclude_target, None): continue
            try: old_info, is_reg = self._lstat_reg_strict(old_path)
            except OSError:
                self._reset_accounting_locked()
                raise
            if old_info is None:
                missing_ids.append(old_id)
                size_delta -= cached_sz
                continue
            if _same_bundle_path(old_path, old_info, exclude_target, exclude_info) or not is_reg: continue
            old_sz, old_mtime = max(0, int(old_info.st_size)), int(old_info.st_mtime_ns)
            if old_sz != cached_sz: size_delta += old_sz - cached_sz
            if old_seq is None:
                old_seq = _read_bundle_recorded_seq(old_path)
                max_seen_seq = max(max_seen_seq, old_seq)
            if old_sz != cached_sz or self._index[old_id][1] is None:
                updates.append((old_id, (gen, old_seq, old_mtime, old_sz, old_ino)))
            evictable.append((gen, old_seq, old_mtime, old_id, old_path, old_sz))
            evictable_bytes += old_sz
        evictable.sort(key=lambda row: (row[0], row[1], row[2], row[3]))
        return evictable, evictable_bytes, size_delta, missing_ids, updates, max_seen_seq

    def _apply_plan_updates_locked(self, missing_ids: list[str],
                                   updates: list[tuple[str, tuple[int, int, int, int, int]]], max_seen_seq: int = 0) -> None:
        if max_seen_seq > self._seq_counter: self._seq_counter = max_seen_seq
        for mid in missing_ids:
            self._index.pop(mid, None)
            self._summary_cache.pop(mid, None)
        for uid, row in updates:
            if uid in self._index: self._index[uid] = row

    def _evict_candidates(self, evictable: list[tuple[int, int, int, str, Path, int]], used: int, need: int,
                          *, protect_target: Path | None = None, protect_info: os.stat_result | None = None) -> tuple[int, list[str], OSError | None]:
        evicted_ids: list[str] = []
        first_err: OSError | None = None
        for _gen, _seq, _mtime, old_id, old_path, old_size in evictable:
            if used + need <= self._budget_bytes: break
            if protect_target is not None:
                try: cur_info = os.lstat(old_path)
                except FileNotFoundError: cur_info = None
                except OSError as exc:
                    if first_err is None: first_err = exc
                    continue
                if _same_bundle_path(old_path, cur_info, protect_target, protect_info): continue
            try: os.unlink(old_path)
            except FileNotFoundError:
                self._index.pop(old_id, None)
                self._summary_cache.pop(old_id, None)
                used = max(0, used - old_size)
                continue
            except OSError as exc:
                if first_err is None: first_err = exc
                continue
            self._index.pop(old_id, None)
            self._summary_cache.pop(old_id, None)
            used = max(0, used - old_size)
            self._evicted_count += 1
            evicted_ids.append(old_id)
        return used, evicted_ids, first_err

    def _sync_bundles_after_unlink_locked(self, folder: Path, evicted_ids: list[str], on_evict,
                                          *, seq_val: int = 0, fatal_err: OSError | None = None) -> None:
        try: _fsync_dir_or_taint(folder, latch=self._taint_latch)
        except BaseException as sync_err:
            tainted = _taint_if_qualifying(sync_err, self._taint_latch) if isinstance(sync_err, OSError) else None
            if seq_val > self._seq_counter: self._seq_counter = seq_val
            self._reset_accounting_locked()
            if evicted_ids:
                with contextlib.suppress(Exception): _notify_evicted(on_evict, evicted_ids)
            if fatal_err is not None and isinstance(sync_err, OSError):
                fatal_err.add_note(f"post-eviction dir sync failed: {tainted or sync_err}")
                raise fatal_err
            if tainted is not None: raise tainted from (self._taint_latch.taint_error or sync_err)
            raise

    def evict_to_fit(self, reserve_bytes: int, *, on_evict=None) -> int:
        """Evict oldest bundles so ``total_flight_bytes() + reserve_bytes <= budget_bytes``."""
        with self._io_lock:
            self._taint_latch.check_writable()
            need = max(0, int(reserve_bytes))
            if self._bundles_dir is None or not self._dir_present(self._bundles_dir): return 0
            was_indexed = self._indexed
            if not was_indexed: self.seed_from_disk()
            used = self._tracked_bytes if (not was_indexed and self._tracked_bytes is not None) else self.total_flight_bytes()
            if used + need <= self._budget_bytes: return 0
            evictable, _eb, _delta, missing_ids, updates, max_seen_seq = self._collect_evictable()
            self._apply_plan_updates_locked(missing_ids, updates, max_seen_seq)
            used, evicted_ids, unlink_err = self._evict_candidates(evictable, used, need)
            fatal_err = unlink_err if (unlink_err is not None and used + need > self._budget_bytes) else None
            if evicted_ids: self._sync_bundles_after_unlink_locked(self._bundles_dir, evicted_ids, on_evict, fatal_err=fatal_err)
            if unlink_err is not None: self._reset_accounting_locked()
            else: self._record_accounting_locked(used)
            if evicted_ids:
                self._persist_seq_marker(self._seq_counter)
                _notify_evicted(on_evict, evicted_ids)
            if fatal_err is not None: raise fatal_err
            return len(evicted_ids)

    def write_bundle(self, bundle_id: str, payload: bytes, *, recorded_seq: int, on_evict=None) -> tuple[bool, str, int]:
        """Atomically persist ``payload`` while keeping total flight bytes <= ``budget_bytes``."""
        with self._io_lock:
            self._taint_latch.check_writable()
            new_size = len(payload)
            if new_size > MAX_BUNDLE_FILE_BYTES or new_size > self._budget_bytes:
                return False, ("bundle_exceeds_max_file_bytes" if new_size > MAX_BUNDLE_FILE_BYTES else "bundle_exceeds_budget"), 0
            was_indexed = self._indexed
            bundles_dir = self.ensure_dirs(_sweep_temps=was_indexed)
            if not was_indexed: self.seed_from_disk(_dirs_verified=True, _sweep_temps=not self._swept_temps)
            target, existing_size = self._bundle_path(bundle_id), 0
            try: target_info = os.lstat(target)
            except FileNotFoundError: target_info = None
            except OSError: return False, "bundle_target_refused", 0
            if target_info is not None:
                if _stat_is_link_or_reparse(target_info) or not stat.S_ISREG(target_info.st_mode):
                    return False, "bundle_target_refused", 0
                existing_size = max(0, target_info.st_size)
                if not self._seq_seeded: self._seq_counter = max(self._seq_counter, _read_bundle_recorded_seq(target))
            alias_ids = self._find_alias_ids_locked(bundles_dir, bundle_id, target, target_info)
            norm_bid = os.path.normcase(bundle_id)
            case_alias = next((aid for aid in alias_ids if os.path.normcase(aid) == norm_bid), None)
            indexed_entry = self._index.get(bundle_id) or (self._index.get(case_alias) if case_alias is not None else None)
            if (indexed_entry is not None and indexed_entry[3] != existing_size) or (indexed_entry is None and existing_size > 0):
                self._reset_accounting_locked()
            total_used, reconciled = self._current_flight_bytes_locked(was_indexed=was_indexed)
            used = max(0, total_used - existing_size)
            evictable, missing_ids, updates, max_seen_seq = [], [], [], 0
            if used + new_size > self._budget_bytes:
                evictable, evictable_bytes, size_delta, missing_ids, updates, max_seen_seq = self._collect_evictable(
                    exclude_id=bundle_id, exclude_target=target, exclude_info=target_info,
                )
                if size_delta and not reconciled:
                    total_used = max(0, total_used + size_delta)
                    used = max(0, total_used - existing_size)
                if used + new_size > self._budget_bytes and max(0, used - evictable_bytes) + new_size > self._budget_bytes:
                    self._reset_accounting_locked()
                    return False, "flight_ring_budget_exhausted", 0
            tmp_path = bundles_dir / f".{bundle_id}.{os.urandom(6).hex()}.tmp"
            try: written_info = _write_exclusive_synced(tmp_path, payload, self._taint_latch)
            except BaseException:
                try:
                    os.lstat(tmp_path)
                    self._reset_accounting_locked()
                except FileNotFoundError: self._bundles_dir_sig = _dir_stat_sig(self._bundles_dir)
                except OSError: self._reset_accounting_locked()
                raise
            try: _replace_atomic_retry(tmp_path, target, latch=self._taint_latch)
            except BaseException:
                try:
                    os.unlink(tmp_path)
                    self._bundles_dir_sig = _dir_stat_sig(self._bundles_dir)
                except OSError:
                    self._summary_cache.pop(bundle_id, None)
                    for aid in alias_ids: self._summary_cache.pop(aid, None)
                    self._indexed = False
                    self._reset_accounting_locked()
                raise
            self._apply_plan_updates_locked(missing_ids, updates, max_seen_seq)
            post_info = self._lstat_reg(target)
            for aid in alias_ids:
                if _same_bundle_path(bundles_dir / f"{aid}.json", self._lstat_reg(bundles_dir / f"{aid}.json"), target, post_info):
                    self._index.pop(aid, None)
                    self._summary_cache.pop(aid, None)
            seq_val = int(recorded_seq)
            self._index[bundle_id] = (1, seq_val, int(written_info.st_mtime_ns), new_size, 0 if os.name == "nt" else int(written_info.st_ino))
            if self._hmac_key is not None and post_info is not None:
                self._summary_cache.put_entry(bundle_id, _summary_stat_sig(post_info), self._hmac_key,
                                              self._parse_summary_bytes(bundle_id, payload, self._hmac_key))
            else: self._summary_cache.pop(bundle_id, None)
            evicted_ids: list[str] = []
            unlink_err: OSError | None = None
            if evictable and used + new_size > self._budget_bytes:
                used, evicted_ids, unlink_err = self._evict_candidates(
                    evictable, used, new_size, protect_target=target, protect_info=post_info)
            if used + new_size > self._budget_bytes:
                rolled_back = False
                if existing_size == 0:
                    try:
                        os.unlink(target)
                        self._index.pop(bundle_id, None)
                        self._summary_cache.pop(bundle_id, None)
                        rolled_back = True
                    except OSError:
                        self._seq_counter = max(self._seq_counter, seq_val)
                        self._reset_accounting_locked()
                else:
                    self._seq_counter = max(self._seq_counter, seq_val)
                    self._reset_accounting_locked()
                if evicted_ids or rolled_back:
                    self._sync_bundles_after_unlink_locked(bundles_dir, evicted_ids, on_evict, seq_val=seq_val)
                if rolled_back: self._record_accounting_locked(used)
                if evicted_ids or not rolled_back: self._persist_seq_marker(self._seq_counter)
                _notify_evicted(on_evict, evicted_ids)
                return False, "flight_ring_budget_exhausted", len(evicted_ids)
            if evicted_ids: self._sync_bundles_after_unlink_locked(bundles_dir, evicted_ids, on_evict, seq_val=seq_val)
            if unlink_err is not None: self._reset_accounting_locked()
            else: self._record_accounting_locked(used + new_size)
            self._writes_since_reconcile += 1
            self._seq_counter = max(self._seq_counter, seq_val)
            self._persist_seq_marker(seq_val)
            _notify_evicted(on_evict, evicted_ids)
            return True, "ok", len(evicted_ids)

    def read_bundle(self, bundle_id: str) -> tuple[FlightBundle, dict[str, Any] | None, dict[str, Any]] | None:
        with self._io_lock:
            if self._bundles_dir is None or not os.path.lexists(target := self._bundle_path(bundle_id)): return None
            return _deserialize_bundle_envelope(
                bundle_id, _read_regular_file_bounded(target, MAX_BUNDLE_FILE_BYTES), hmac_key=self.read_hmac_key())

    @staticmethod
    def _parse_summary_bytes(valid: str, raw: bytes, hmac_key: bytes) -> dict[str, Any] | None:
        return parse_summary_bytes(valid, raw, hmac_key, compute_hmac=_compute_envelope_hmac)

    def _summary_for_entry_locked(self, valid: str, fname: str, sig: tuple[int, int, int, int, int],
                                  hmac_key: bytes, max_cache_bytes: int | None) -> dict[str, Any] | None:
        hit, cached_row = self._summary_cache.get_entry(valid, sig, hmac_key)
        if hit: return cached_row
        assert self._bundles_dir is not None
        try: row = self._parse_summary_bytes(valid, _read_regular_file_bounded(self._bundles_dir / fname, MAX_BUNDLE_FILE_BYTES), hmac_key)
        except (OSError, ValueError):
            self._summary_cache.pop(valid, None)
            return None
        self._summary_cache.put_entry(valid, sig, hmac_key, row, limit=max_cache_bytes)
        return row

    def list_summaries_page(self, *, limit: int | None = None, after: str | None = None, outcome: str | None = None,
                            max_cache_bytes: int | None = None) -> tuple[list[dict[str, Any]], int, str | None, str | None]:
        with self._io_lock:
            self._summary_cache.trim(max_cache_bytes)
            empty = ([], 0, None, "after_unknown" if after is not None else None)
            if (self._bundles_dir is None or not os.path.isdir(self._bundles_dir)
                    or _is_link_or_reparse(self._bundles_dir) or (hmac_key := self.read_hmac_key()) is None):
                return empty
            try:
                candidates = sorted((valid, entry.name, _summary_stat_sig(info))
                                    for entry, info in self._iter_regular_entries(self._bundles_dir)
                                    if (valid := _valid_bundle_name(entry.name)) is not None)
            except OSError: return empty
            present = {bid for bid, _fn, _sig in candidates}
            for stale in [k for k in self._summary_cache if k not in present]: del self._summary_cache[stale]
            if after is not None and after not in present: return [], 0, None, "after_unknown"
            total, after_pos, collected = 0, None, []
            for valid, fname, sig in candidates:
                row = self._summary_for_entry_locked(valid, fname, sig, hmac_key, max_cache_bytes)
                if row is None or (outcome is not None and row["outcome"] != outcome): continue
                if after is not None:
                    if after_pos is None:
                        if valid == after: after_pos = total
                    elif limit is None or len(collected) <= limit: collected.append(row)
                elif limit is None or len(collected) <= limit: collected.append(row)
                total += 1
            if after is not None and after_pos is None: return [], 0, None, "after_unknown"
            has_more = limit is not None and len(collected) > limit
            page = [{**r, "touched_paths": list(r["touched_paths"])} for r in (collected[:limit] if has_more else collected)]
            return page, total, (page[-1]["bundle_id"] if has_more and page else None), None

    def list_summaries(self) -> list[dict[str, Any]]: return self.list_summaries_page()[0]
