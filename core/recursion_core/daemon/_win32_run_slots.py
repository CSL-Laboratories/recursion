"""Pre-minted Win32 run slots for the in-process ``recursion_loop`` fast path.

A slot is ``(run_id, run dir handle, result.json.tmp handle)`` minted off the hot path. Replenishment is
paced around result publication: active-publish deferral (bounded by ``publish_defer_s``) is evaluated
first. Above low water, minting also yields to fresh refill debt (bounded by ``debt_defer_s``) and a short
quiet window after the last acquire or publish (``quiet_window_s``). At or below ``low_water``, the pool
skips the quiet window and waits for debt only if ``defer_debt_at_low_water`` is enabled.
Also hosts the handle-relative, reparse-refusing run-dir open helpers (re-exported by ``_inproc_fastpath``)."""

from __future__ import annotations

import collections, math, os, sys, threading, time, uuid
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.daemon import RUN_ID
from recursion_core.daemon._crossos_store import _win32_close_handle, _win32_delete_and_close

_FASTPATH_MODULE = "recursion_core.daemon._inproc_fastpath"
_DEBT_PRUNE_AT = 64  # refill-debt entries kept before stale ones are pruned on acquire
_MAX_SLOTS = 64  # each ready slot holds two handles and a folder on disk
_MAX_PACING_S = 60.0


def _slot_count(name: str, value: Any) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an int")
    return min(max(0, value), _MAX_SLOTS)


def _pacing_s(name: str, value: Any) -> float:
    """``value`` seconds in ``0.._MAX_PACING_S``: an endless wait raises in the refill thread, and NaN never ends."""
    if not (type(value) is int or type(value) is float) or not -math.inf < value < math.inf:
        raise ValueError(f"{name} must be a finite number")
    return float(min(max(0, value), _MAX_PACING_S))


def _win32_plain_dir(real: Any, handle: Any) -> bool:
    seen = real.probe_attributes(handle)
    return bool(seen.is_dir) and not seen.is_reparse


def _win32_open_child_dir(wapi: Any, real: Any, parent: Any, name: str, access: int, share: int) -> Any:
    """``name`` opened relative to ``parent`` without following it: a local, non-reparse directory, else None."""
    from ._win32_result_publish import _valid_handle, _valid_leaf
    if not _valid_handle(parent) or not _valid_leaf(name):
        return None
    flags = wapi.FILE_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT
    _st, handle = wapi._nt_open(parent, name, access, wapi.FILE_OPEN, flags, share=share)
    if not _valid_handle(handle):
        return None
    try:
        if _win32_plain_dir(real, handle) and real.local_volume(handle):
            handle, out = None, handle
            return out
        return None
    finally:
        if handle is not None: wapi._release(handle)


def _directory_path(directory):
    raw = os.fspath(directory)
    if type(raw) is not str or not raw or "\0" in raw or ".." in raw.replace("/", "\\").split("\\"):
        raise ValueError("invalid directory")
    return os.path.abspath(raw)


def _win32_open_dir_no_reparse(directory: str, *, access: int = 0x00100082, share: int | None = None) -> Any:
    """Handle on ``directory`` walked by handle from its drive root, refusing a reparse point at any level
    (so a junctioned ancestor is refused, never followed); None on any refusal, with no handle leaked."""
    from recursion_core.win32 import _api as wapi, paths as wpaths
    try: root, names = wpaths.split_root(wpaths.normalize_windows_path(_directory_path(directory)))
    except Exception: names = None  # noqa: BLE001 - an unparseable path is refused
    if not names: return None
    parent = result = None
    try:
        real = wapi.Api()
        parent = real.open_root_attr(root)
        if not _win32_plain_dir(real, parent): return None
        for name in names[:-1]:
            child = real.open_dir_attr(parent, name)
            previous, parent = parent, child
            wapi._release(previous)
            if parent is None or not _win32_plain_dir(real, parent): return None
        result = _win32_open_child_dir(wapi, real, parent, names[-1], access, wapi.FILE_SHARE_ALL if share is None else share)
    except Exception: return None  # noqa: BLE001 - any refusal or OS error yields no handle
    finally:
        if parent is not None:
            try:
                wapi._release(parent)
            except BaseException:
                if result is not None:
                    wapi._release(result)
                raise
    return result


def _win32_open_run_dir_under(runs_handle: Any, runs_root: Any, run_dir_str: str) -> Any:
    """Open ``run_dir_str`` strictly relative to a held ``runs/`` handle; None unless it is a direct run child."""
    if runs_handle is None or runs_root is None: return None
    from recursion_core.win32 import _api as wapi
    try:
        from ._local_endpoint_win32 import _same_name
        absdir = _directory_path(run_dir_str)
        leaf = os.path.basename(absdir)
        if not RUN_ID.fullmatch(leaf) or not _same_name(os.path.dirname(absdir), _directory_path(runs_root)):
            return None
        return _win32_open_child_dir(wapi, wapi.Api(), runs_handle, leaf, 0x00100082, wapi.FILE_SHARE_ALL)
    except Exception: return None  # noqa: BLE001 - refused: the caller falls back to the full no-reparse walk


def _resolve_hook(name: str, current_local: Any, original_local: Any) -> Any:
    """The hook a caller patched: on this module first, else on ``_inproc_fastpath`` (which re-exports it)."""
    if current_local is not original_local: return current_local
    fp_mod = sys.modules.get(_FASTPATH_MODULE)
    return getattr(fp_mod, name, current_local) if fp_mod is not None else current_local


def _win32_create_slot_tmp(dir_handle: Any) -> Any:
    """Pre-minted ``result.json.tmp`` held without ``FILE_SHARE_DELETE``: nobody renames or unlinks it while held.
    Prefers the rename-capable (DELETE access) slot so the result publishes in place by handle."""
    try:
        from recursion_core.daemon._win32_result_publish import create_rename_capable_slot_tmp
    except ImportError:
        create_rename_capable_slot_tmp = None
    if create_rename_capable_slot_tmp is not None:
        return create_rename_capable_slot_tmp(dir_handle)
    from recursion_core.win32 import _api as wapi
    opts = wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT
    return wapi._nt_open(dir_handle, "result.json.tmp", 0x40100000, wapi.FILE_CREATE, opts,
                         attributes=0x100, share=wapi.FILE_SHARE_NO_DELETE)[1]


_ORIGINAL_HOOKS = {"_win32_create_slot_tmp": _win32_create_slot_tmp, "_win32_close_handle": _win32_close_handle,
                   "_win32_delete_and_close": _win32_delete_and_close}


def _hook(name: str) -> Any:
    return _resolve_hook(name, globals()[name], _ORIGINAL_HOOKS[name])


def _unwrap_slot_handle(handle: Any) -> Any:
    """Raw handle of a ``RenameCapableTempFile``-style wrapper; a raw ``int`` or opaque handle passes through."""
    try:
        from recursion_core.daemon._win32_result_publish import unwrap_win32_handle
        raw = unwrap_win32_handle(handle)
    except Exception:  # noqa: BLE001 - ImportError or an unwrap refusal falls back to the attribute
        raw = None
    return raw if raw is not None and raw is not handle else getattr(handle, "handle", handle)


class _Win32RunSlotPool:
    """Lazy pool of pre-minted ``(run_id, run dir handle, result.json.tmp handle)`` slots: dormant (no thread,
    no ``runs/``) until ``activate()``, then a refill thread keeps up to ``size`` slots ready off the hot path.
    The refill thread creates handles outside ``_cond`` and rechecks publication between the two creates."""

    def __init__(self, dir_creator: Any, size: int = 3, *, low_water: int = 1, quiet_window_s: float = 0.004,
                 publish_defer_s: float = 0.02, debt_defer_s: float = 0.02, defer_debt_at_low_water: bool = False) -> None:
        self._creator, self._size, self._cond = dir_creator, _slot_count("size", size), threading.Condition(threading.Lock())
        self._low_water = _slot_count("low_water", low_water)
        self._quiet_window_s = _pacing_s("quiet_window_s", quiet_window_s)
        self._publish_defer_s = _pacing_s("publish_defer_s", publish_defer_s)
        self._debt_defer_s = _pacing_s("debt_defer_s", debt_defer_s)
        self._defer_debt_at_low_water = bool(defer_debt_at_low_water)
        self._ready: collections.deque[tuple[str, Path, Any, Any]] = collections.deque()
        self._claimed: dict[str, tuple[Path, Any, Any]] = {}
        self._in_flight: dict[str, float] = {}  # run_id -> acquired_at: refill debt until released
        self._newest_debt = None
        self._publishing = 0
        self._publish_waiters = 0
        self._publish_started = self._last_publish_end = self._last_acquire = 0.0
        self._activated = self._closed = False
        self._thread: threading.Thread | None = None

    def activate(self) -> None:
        with self._cond:
            if self._activated or self._closed or self._size == 0: return
            worker = threading.Thread(target=self._refill_loop, name="inproc-slot-pool", daemon=True)
            self._activated, self._thread = True, worker
            try:
                worker.start()
            except BaseException as exc:
                if worker.ident is None:
                    self._activated, self._thread = False, None
                if not isinstance(exc, RuntimeError):
                    raise

    # -- publication window -------------------------------------------------------------------------------
    def begin_publish(self) -> None:
        with self._cond:
            if self._publishing == 0: self._publish_started = time.monotonic()
            self._publishing += 1

    def end_publish(self) -> None:
        with self._cond:
            if self._publishing > 0: self._publishing -= 1
            now = time.monotonic()
            self._last_publish_end = now
            if self._publishing > 0: return
            pub_end = self._publish_started + self._publish_defer_s if self._publish_started > 0.0 else 0.0
            self._publish_started = 0.0
            debt_end = (max(self._in_flight.values()) + self._debt_defer_s
                        if self._in_flight and self._debt_defer_s > 0.0 else 0.0)
            if (
                self._publish_waiters > 0
                or (not self._defer_debt_at_low_water and len(self._ready) <= self._low_water)
                or debt_end <= now
                or pub_end > debt_end  # the worker may be sleeping past the debt deadline
            ):
                self._cond.notify_all()

    def is_publishing(self) -> bool:
        return self._publishing > 0  # a lock-free hint: a stale read only shifts pacing by one cycle

    def is_hot_path_busy(self) -> bool:
        """Lock-free flusher hint covering active publication and fresh run-slot acquires."""
        if self._publishing > 0:
            return True
        last = self._newest_debt
        return last is not None and self._debt_defer_s > 0.0 and (time.monotonic() - last) < self._debt_defer_s

    def _retire_locked(self, run_id):
        removed = self._in_flight.pop(run_id, None)
        if removed is not None and removed == self._newest_debt:
            self._newest_debt = next(reversed(self._in_flight.values()), None)
        return removed is not None

    def release_debt(self, run_id: str) -> None:
        """Idempotently retire ``run_id``'s refill debt (published, refused, cancelled, or aborted)."""
        if type(run_id) is not str or not run_id: return
        with self._cond:
            removed = self._retire_locked(run_id)
            if removed or len(self._ready) < self._size: self._cond.notify_all()

    # -- pacing ---------------------------------------------------------------------------------------------
    def _mint_wait_locked(self, now: float) -> float | None:
        """Seconds to wait before minting one more slot (0.0: mint now; None: wait until notified)."""
        if len(self._ready) >= self._size: return None
        if self._publishing > 0:
            rem = (self._publish_started + self._publish_defer_s) - now
            if rem > 0.0: return rem  # bounded: a hung publish never starves the pool
        debt_rem = 0.0
        if self._in_flight and self._debt_defer_s > 0.0:
            rem = (max(self._in_flight.values()) + self._debt_defer_s) - now
            debt_rem = rem if rem > 0.0 else 0.0
        if len(self._ready) <= self._low_water:
            return debt_rem if self._defer_debt_at_low_water else 0.0
        wait = debt_rem
        if self._quiet_window_s > 0.0:
            recent = max(self._last_acquire, self._last_publish_end)
            if recent > 0.0:
                quiet_rem = (recent + self._quiet_window_s) - now
                if quiet_rem > wait: wait = quiet_rem
        return wait

    def _mint(self) -> tuple[str, Path, Any, Any] | None:
        run_id = f"run-{uuid.uuid4().hex}"
        try: res = self._creator(run_id)
        except Exception: return None  # noqa: BLE001 - transient create failure backs off
        if not res: return None
        raw_dir, fresh, dir_h = res[0], res[1], res[2]
        if fresh is not True or dir_h is None:  # only a folder this mint made is removed
            self._cleanup_slot(raw_dir if fresh is True else None, dir_h, None)
            return None
        slot = tmp_h = None
        try:
            # Publication may have started while the directory was being created.
            with self._cond:
                self._publish_waiters += 1
                try:
                    while not self._closed and self._publishing > 0:
                        rem = (self._publish_started + self._publish_defer_s) - time.monotonic()
                        if rem <= 0.0:
                            break
                        self._cond.wait(rem)
                finally:
                    self._publish_waiters -= 1
                closed = self._closed
            if not closed:
                try:
                    run_dir = Path(raw_dir)
                    tmp_h = _hook("_win32_create_slot_tmp")(dir_h)
                except Exception: tmp_h = None  # noqa: BLE001
                if tmp_h is not None: slot = run_id, run_dir, dir_h, tmp_h
        except BaseException:
            try: self._cleanup_slot(raw_dir, dir_h, tmp_h)
            except BaseException: pass  # noqa: BLE001 - the first failure is the one raised
            raise
        if slot is None: self._cleanup_slot(raw_dir, dir_h, None)
        return slot

    def _refill_loop(self) -> None:
        try:
            with self._cond:
                # An interrupted start can still reach its target after a retry.
                if self._thread is not threading.current_thread():
                    return
            try:
                from ._win32_qos import apply_win32_worker_qos
                apply_win32_worker_qos(elevate_priority=False)
            except Exception:
                pass
            delay = 0.0
            while True:
                with self._cond:
                    if delay and not self._closed: self._cond.wait(delay)
                    while not self._closed:
                        wait = self._mint_wait_locked(time.monotonic())
                        if wait is None: self._cond.wait()
                        elif wait > 0.0: self._cond.wait(wait)
                        else: break
                    if self._closed: return
                slot = self._mint()  # one slot, outside _cond; pacing is re-evaluated before the next
                enqueued = False
                try:
                    with self._cond:
                        closed = self._closed
                        if slot is not None and not closed:
                            self._ready.append(slot)
                            enqueued = True
                finally:
                    if slot is not None and not enqueued:
                        self._cleanup_slot(*slot[1:])
                if closed: return
                delay = 0.0 if slot is not None else min(2.0, max(0.05, delay * 2))
        finally:
            with self._cond:  # ended by an error: the next activate() starts another thread
                if self._thread is threading.current_thread():
                    self._activated, self._thread = False, None
                    if self._closed:
                        self._creator = None

    # -- claims ---------------------------------------------------------------------------------------------
    def acquire(self) -> tuple[str, Any, Any] | None:
        with self._cond:
            if not self._activated or self._closed or not self._ready: return None
            now = time.monotonic()
            # Notify before transferring ownership. The worker cannot inspect the queue until unlock.
            left = len(self._ready) - 1
            if left <= self._low_water or left == self._size - 1: self._cond.notify_all()
            run_id, run_dir, dir_h, tmp_h = self._ready.popleft()
            self._claimed[run_id] = (run_dir, dir_h, tmp_h)
            self._in_flight[run_id] = self._last_acquire = self._newest_debt = now
            if len(self._in_flight) > _DEBT_PRUNE_AT:
                stale = now - max(self._debt_defer_s, 1.0)
                for rid in [rid for rid, at in self._in_flight.items() if at < stale]: del self._in_flight[rid]
        return run_id, dir_h, tmp_h

    def take(self, run_id: str) -> tuple[Path, Any, Any] | None:
        if type(run_id) is not str: return None
        with self._cond: return self._claimed.pop(run_id, None)

    def discard(self, run_id: str) -> bool:
        if type(run_id) is not str: return False
        slot = None
        try:
            with self._cond:
                slot = self._claimed.pop(run_id, None)
                if slot is not None:  # after take() the taker owns the debt; it retires via release_debt()
                    self._retire_locked(run_id)
                    self._cond.notify_all()
        finally:
            if slot is not None: self._cleanup_slot(*slot)
        return slot is not None

    @staticmethod
    def _cleanup_slot(run_dir: Any, dir_h: Any, tmp_h: Any) -> None:
        first_error: BaseException | None = None

        def cleanup(name: str, handle: Any) -> None:
            nonlocal first_error
            if handle is None: return
            try: _hook(name)(_unwrap_slot_handle(handle))
            except Exception: pass  # noqa: BLE001
            except BaseException as exc:
                if first_error is None:
                    first_error = exc

        try:
            cleanup("_win32_delete_and_close", tmp_h)
        finally:
            cleanup("_win32_close_handle", dir_h)
        for attempt in range(6 if run_dir is not None else 0):
            try:
                os.rmdir(os.fspath(run_dir))
                break
            except FileNotFoundError: break
            except OSError:  # a just-deleted temp can hold the directory for a moment
                if attempt < 5: time.sleep(0.001 * (attempt + 1))
        if first_error is not None:
            raise first_error

    def close(self, timeout_s: float = 5.0) -> None:
        first_error: BaseException | None = None
        with self._cond:
            self._closed, worker = True, self._thread
            try:
                self._cond.notify_all()
            except BaseException as exc:
                first_error = exc
        try:
            if (type(timeout_s) is not int and type(timeout_s) is not float) or not (timeout_s >= 0):
                raise ValueError("timeout_s must be a nonnegative number")
            if worker is not None and worker is not threading.current_thread():
                worker.join(min(float(timeout_s), threading.TIMEOUT_MAX))
                if not worker.is_alive():
                    with self._cond:
                        if self._thread is worker: self._thread = None
        except BaseException as exc:  # an interrupted wait still releases every slot below
            if first_error is None:
                first_error = exc
        with self._cond:
            if self._thread is None: self._creator = None
            slots = [slot[1:] for slot in self._ready] + list(self._claimed.values())
            self._ready.clear()
            self._claimed.clear()
            self._in_flight.clear()
            self._newest_debt = None
        for slot in slots:
            try:
                self._cleanup_slot(*slot)
            except BaseException as exc:
                if first_error is None:
                    first_error = exc
        if first_error is not None:
            raise first_error


__all__ = ["_Win32RunSlotPool", "_resolve_hook", "_unwrap_slot_handle", "_win32_create_slot_tmp",
           "_win32_open_child_dir", "_win32_open_dir_no_reparse", "_win32_open_run_dir_under", "_win32_plain_dir"]
