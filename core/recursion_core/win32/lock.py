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

from recursion_core.win32.paths import (
    SharingViolation,
    Win32Refused,
    _join,
    _sid_key,
    backend,
    check_owned,
    open_state_dir,
    protected_sddl,
)

LOCK_NAME = "recursion-daemon.lock"


class UserLock:
    def __init__(self, api: object) -> None:
        self._api = api
        self._real: object | None = None   # the backend that took the lock; release gives it back there
        self._handle: object | None = None
        self.path: str | None = None

    def acquire(self) -> UserLock:
        if self._handle is not None:
            raise Win32Refused("already_running")
        real = backend(self._api)
        state, folder = open_state_dir(real)
        opened: object | None = None
        held: object | None = None
        try:
            try:
                sid = real.current_user_sid()
                sddl = protected_sddl(sid)
                opened = real.open_lock(folder, LOCK_NAME, sddl)
            finally:
                real.release_handle(folder)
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
            check_owned(real, opened, sid, sddl)  # before the lock: taking it needs read, which a narrowed DACL denies
            try:
                held = real.lock(opened)
            except SharingViolation:
                raise Win32Refused("already_running") from None
            path = _join(state, LOCK_NAME)
            temporary, opened = opened, None
            real.release_handle(temporary)
            self.path = path
            self._handle, self._real, held = held, real, None
            return self
        finally:
            if held is not None:
                real.release_handle(held)
            if opened is not None:
                real.release_handle(opened)

    def release(self) -> None:
        handle, real = self._handle, self._real
        self._handle = self._real = None
        if handle is not None:
            real.release_handle(handle)

    def __enter__(self) -> UserLock:
        return self.acquire()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        self.release()
        return False
