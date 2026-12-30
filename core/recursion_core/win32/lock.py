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
handle opened from the first, never from the path. The link count is read once
more under the lock: until then the file could still be linked or deleted. An
exception or a cancellation after the open releases every handle taken.

One ``UserLock`` runs one call at a time. A call made from inside another one on
the same thread (a signal handler, a finalizer) cannot wait for it: ``acquire``
and ``verify_held`` are refused ``already_running``, and ``release`` takes effect
when the outer call ends, which is then refused ``already_running`` as well.
"""
from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager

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


class UserLock:
    def __init__(self, api: object) -> None:
        self._api = api
        self._lock = threading.RLock()
        self._busy = False                 # a call runs; read under _lock, so only its own thread can see True
        self._release_after = False
        self._real: object | None = None   # the backend that took the lock; release gives it back there
        self._handle: object | None = None
        self.path: str | None = None
        self.state_path: str | None = None
        self.owner: str | None = None
        self.state_repaired: bool = False

    @contextmanager
    def _one_call(self) -> Iterator[None]:
        with self._lock:
            if self._busy:
                raise Win32Refused("already_running")
            self._busy = True
            try:
                yield
            finally:
                self._busy = False
                released, self._release_after = self._release_after, False
                if released:
                    self._release()
            if released:
                raise Win32Refused("already_running")

    def acquire(self) -> UserLock:
        with self._one_call():
            if self._handle is not None:
                raise Win32Refused("already_running")
            real = backend(self._api)
            state, folder, _dir_sid, state_repaired = open_state_dir_checked(real)
            return self._acquire_in_state_dir(real, state, folder, state_repaired)

    def acquire_in_state_dir(
        self, real: object, state: str, folder: object, *, state_repaired: bool = False,
    ) -> UserLock:
        """Take the lock inside an already-verified ``folder`` handle (always releases ``folder``)."""
        handed_off = False
        try:
            with self._one_call():
                handed_off = True
                return self._acquire_in_state_dir(real, state, folder, state_repaired)
        finally:
            if not handed_off:
                real.release_handle(folder)

    def _acquire_in_state_dir(self, real: object, state: str, folder: object, state_repaired: bool) -> UserLock:
        if self._handle is not None:
            real.release_handle(folder)
            raise Win32Refused("already_running")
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
            check_owned(real, opened, sid, sddl, seen=seen)  # before the lock: taking it needs read, which a narrowed DACL denies
            try:
                held = real.lock(opened)
            except SharingViolation:
                raise Win32Refused("already_running") from None
            if real.links(held) != 1:
                raise Win32Refused("lock_hard_linked")
            path = _join(state, LOCK_NAME)
            temporary, opened = opened, None
            real.release_handle(temporary)
            self.path = path
            self.state_path = state
            self.owner = sid
            self.state_repaired = state_repaired
            self._handle, self._real, held = held, real, None
            return self
        finally:
            try:
                if held is not None:
                    real.release_handle(held)
            finally:
                if opened is not None:
                    real.release_handle(opened)

    def verify_held(self) -> None:
        """Re-verify owner, link count, local volume, and protected DACL on the live held handle."""
        with self._one_call():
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
            if self._busy:
                self._release_after = True
            else:
                self._release()

    def _release(self) -> None:
        handle, real = self._handle, self._real
        self._handle = self._real = None
        if handle is not None:
            real.release_handle(handle)

    def __enter__(self) -> UserLock:
        return self.acquire()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        self.release()
        return False
