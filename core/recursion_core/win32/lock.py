"""One daemon per user: a byte lock (``LockFileEx``) on a lock file that stays.

The lock file is opened relative to the held handle of the state directory
(``paths.open_state_dir``), never by its full path, without following a
reparse point at its name, and is not inherited by a child process; the held
lock handle shares read and write without delete so the file stays in place. The hold is an exclusive byte lock taken
without waiting (``LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY``), not
the open itself: a second taker fails ``already_running``, and when the holder
releases the handle or its process ends, for any reason, the system drops the
lock and the next taker gets it at once. Another program that merely holds the
file open does not keep the lock. The file stays after the handle is released.

Before the lock is taken the opened file must not be a reparse point
(``reparse_point``), must be a file (``path_refused``), must be owned by the
current user (``owner_mismatch``, released without a security write), must
have exactly one name (``lock_hard_linked``: a second hard link would let
another path stand for it), and must be on a local, non-removable volume
(``volume_not_local``: a byte lock on a network share is not one this machine
keeps). Then a DACL that is not user-only is replaced through the handle (the
DACL only, never the owner) and read back, and the lock is taken on a second
handle opened from the first, never from the path. An exception or a
cancellation after the open releases every handle taken.
"""
from __future__ import annotations

import sys
import threading
import weakref

from recursion_core.win32.paths import (
    SharingViolation,
    Win32Refused,
    _join,
    _sid_key,
    backend,
    check_owned,
    open_state_dir_checked,
    protected_sddl,
)

LOCK_NAME = "recursion-daemon.lock"


def _is_trace_hook(frame: object, next_frame: object) -> bool:
    code = frame.f_code
    if next_frame.f_code is getattr(sys.gettrace(), "__code__", None):
        return True
    for value in next_frame.f_locals.values():
        if value is frame or value is code:
            return True
        if type(value) is tuple and any(item is frame or item is code for item in value):
            return True
    return False


def _find_release_call_offset(fn: object) -> int | None:
    code = fn.__code__
    # Line offsets inside _release_once: def(+0), handle(+1), if(+2), return(+3),
    # release(+4), try(+5), release(handle)(+6).
    call_line = code.co_firstlineno + 6
    best_off = -1
    best_span = -1
    for idx, (lineno, end_lineno, col, end_col) in enumerate(code.co_positions()):
        if lineno == call_line and end_lineno == call_line and col is not None and end_col is not None:
            span = end_col - col
            if span > best_span:
                best_span = span
                best_off = idx * 2
    return best_off if best_off >= 0 else None


def _release_call_offset() -> int:
    global _RELEASE_CALL_OFFSET
    offset = _RELEASE_CALL_OFFSET
    if offset is not None:
        return offset
    import opcode

    code = _release_once.__code__
    call_line = code.co_firstlineno + 6
    call_op = opcode.opmap["CALL"]
    raw = code.co_code
    for idx, pos in enumerate(code.co_positions()):
        off = idx * 2
        if pos[0] == call_line and raw[off] == call_op:
            _RELEASE_CALL_OFFSET = off
            return off
    raise RuntimeError("release(handle) call offset not found")


def _release_once(real: object, box: list[object | None]) -> None:
    handle = box[0]
    if handle is None:
        return
    release = real.release_handle
    try:
        release(handle)
        box[0] = None
    except Exception:
        box[0] = None
        raise
    except BaseException as exc:
        tb = exc.__traceback__
        if tb is not None:
            call_off = _release_call_offset()
            if tb.tb_lasti > call_off or (
                tb.tb_lasti == call_off
                and tb.tb_next is not None
                and not _is_trace_hook(tb.tb_frame, tb.tb_next.tb_frame)
            ):
                box[0] = None
        raise


_RELEASE_CALL_OFFSET: int | None = _find_release_call_offset(_release_once)


def _finalize_handle(mutex: threading.Lock, real: object, box: list[object | None]) -> None:
    try:
        with mutex:
            _release_once(real, box)
    finally:
        if box[0] is not None:
            with mutex:
                _release_once(real, box)


def _open_lock_in_folder(
    real: object, folder_box: list[object | None], opened_box: list[object | None],
) -> tuple[str, str]:
    try:
        sid = real.current_user_sid()
        sddl = protected_sddl(sid)
        opened_box[0] = real.open_lock(folder_box[0], LOCK_NAME, sddl)
        return sid, sddl
    finally:
        _release_once(real, folder_box)


def _lock_opened(real: object, opened: object, held_box: list[object | None]) -> None:
    try:
        held_box[0] = real.lock(opened)
    except SharingViolation:
        raise Win32Refused("already_running") from None


def _open_and_lock(
    real: object,
    state: str,
    folder_box: list[object | None],
    opened_box: list[object | None],
    held_box: list[object | None],
) -> tuple[str, str]:
    sid, sddl = _open_lock_in_folder(real, folder_box, opened_box)
    opened = opened_box[0]
    seen = real.describe(opened)
    if seen.is_reparse:
        raise Win32Refused("reparse_point")
    if seen.is_dir:
        raise Win32Refused("path_refused")
    if _sid_key(seen.owner) != _sid_key(sid):
        raise Win32Refused("owner_mismatch")
    if real.links(opened) != 1:
        raise Win32Refused("lock_hard_linked")
    if not real.local_volume(opened):
        raise Win32Refused("volume_not_local")
    check_owned(real, opened, sid, sddl, seen=seen)  # before the lock: taking it needs read, which a narrowed DACL denies
    _lock_opened(real, opened, held_box)
    path = _join(state, LOCK_NAME)
    _release_once(real, opened_box)
    return sid, path


def _rollback_held(real: object, held_box: list[object | None], finalizer: weakref.finalize | None) -> None:
    try:
        if finalizer is not None:
            finalizer.detach()
    finally:
        _release_once(real, held_box)


def _rollback_acquire(
    real: object,
    held_box: list[object | None],
    opened_box: list[object | None],
    finalizer: weakref.finalize | None,
) -> None:
    try:
        _rollback_held(real, held_box, finalizer)
    finally:
        _release_once(real, opened_box)


def _rollback_state(
    lock: UserLock,
    real: object,
    held_box: list[object | None],
    opened_box: list[object | None],
    finalizer: weakref.finalize | None,
) -> None:
    try:
        lock._clear_fields()
    finally:
        _rollback_acquire(real, held_box, opened_box, finalizer)


def _detach_finalizer(lock: UserLock, finalizer: weakref.finalize) -> None:
    try:
        finalizer.detach()
    finally:
        if not finalizer.alive:
            lock._finalizer = None


class UserLock:
    def __init__(self, api: object, *, auto_release: bool = False) -> None:
        if type(auto_release) is not bool:
            raise TypeError("auto_release must be a bool")
        self._api = api
        self._auto_release = auto_release
        self._lock = threading.Lock()
        self._real: object | None = None   # the backend that took the lock; release gives it back there
        self._held_box: list[object | None] | None = None
        self._finalizer: weakref.finalize | None = None
        self.path: str | None = None
        self.state_path: str | None = None
        self.owner: str | None = None
        self.state_repaired: bool = False

    @property
    def _handle(self) -> object | None:
        return None if self._held_box is None else self._held_box[0]

    def _clear_fields(self) -> None:
        self._held_box = None
        self._real = None
        self._finalizer = None
        self.path = self.state_path = self.owner = None
        self.state_repaired = False

    def acquire(self) -> UserLock:
        with self._lock:
            return self._acquire_locked()

    def _acquire_locked(self) -> UserLock:
        if self._handle is not None:
            raise Win32Refused("already_running")
        real = backend(self._api)
        folder_box: list[object | None] = [None]
        try:
            state, folder_box[0], _dir_sid, state_repaired = open_state_dir_checked(real)
            return self._acquire_in_state_dir(real, state, folder_box, state_repaired)
        except BaseException:
            _release_once(real, folder_box)
            raise

    def acquire_in_state_dir(
        self, real: object, state: str, folder: object, *, state_repaired: bool = False,
    ) -> UserLock:
        """Take the lock inside an already-verified ``folder`` handle (always releases ``folder``)."""
        try:
            folder_box: list[object | None] = [folder]
            return self._acquire_folder_locked(real, state, folder_box, state_repaired)
        except BaseException:
            if "folder_box" not in locals():
                if folder is not None:
                    real.release_handle(folder)
            else:
                _release_once(real, folder_box)
            raise

    def _acquire_folder_locked(
        self, real: object, state: str, folder_box: list[object | None], state_repaired: bool,
    ) -> UserLock:
        with self._lock:
            return self._acquire_in_state_dir(real, state, folder_box, state_repaired)

    def _acquire_in_state_dir(
        self, real: object, state: str, folder_box: list[object | None], state_repaired: bool,
    ) -> UserLock:
        if self._handle is not None:
            _release_once(real, folder_box)
            raise Win32Refused("already_running")
        opened_box: list[object | None] = [None]
        held_box: list[object | None] = [None]
        finalizer: weakref.finalize | None = None
        try:
            sid, path = _open_and_lock(real, state, folder_box, opened_box, held_box)
            if self._auto_release:
                finalizer = weakref.finalize(self, _finalize_handle, self._lock, real, held_box)
            self.path = path
            self.state_path = state
            self.owner = sid
            self.state_repaired = state_repaired
            self._finalizer = finalizer
            self._held_box = held_box
            self._real = real
            return self
        except BaseException:
            _rollback_state(self, real, held_box, opened_box, finalizer)
            raise

    def verify_held(self) -> None:
        """Re-verify owner, link count, local volume, and protected DACL on the live held handle."""
        with self._lock:
            self._verify_held()

    def _verify_held(self) -> None:
        handle, real, sid = self._handle, self._real, self.owner
        if handle is None or real is None or not sid:
            raise Win32Refused("already_running")
        sddl = protected_sddl(sid)
        seen = real.describe(handle)
        if seen.is_reparse:
            raise Win32Refused("reparse_point")
        if seen.is_dir:
            raise Win32Refused("path_refused")
        if _sid_key(seen.owner) != _sid_key(sid):
            raise Win32Refused("owner_mismatch")
        if real.links(handle) != 1:
            raise Win32Refused("lock_hard_linked")
        if not real.local_volume(handle):
            raise Win32Refused("volume_not_local")
        check_owned(real, handle, sid, sddl, seen=seen)

    def release(self) -> None:
        with self._lock:
            self._release_locked()

    def _release_locked(self) -> None:
        held_box, real, finalizer = self._held_box, self._real, self._finalizer
        try:
            if held_box is not None and real is not None:
                _release_once(real, held_box)
        finally:
            if held_box is None or held_box[0] is None:
                self._held_box = None
                self._real = None
                self.path = self.state_path = self.owner = None
                self.state_repaired = False
                if finalizer is not None:
                    _detach_finalizer(self, finalizer)

    def __enter__(self) -> UserLock:
        return self.acquire()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        self.release()
        return False
