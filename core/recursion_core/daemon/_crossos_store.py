"""Cross-OS durable ``EventStore`` opener (POSIX ``flock`` and native Win32 ``LockFileEx``)."""

from __future__ import annotations

import contextlib
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

from recursion_core.control._lazy_log import lazy_logger
from recursion_core.daemon._local_endpoint import win32_allowed_owners, win32_check_or_repair_owned
if os.name == "nt":
    from recursion_core.daemon._win32_result_publish import (
        RenameCapableTempFile, create_rename_capable_slot_tmp, mark_handle_delete_on_close,
        rename_temp_handle_in_place, unwrap_win32_handle,
    )
else:
    # POSIX callers can still simulate the Windows API. Global lookups inside
    # publish functions bypass module __getattr__, including isinstance checks.
    class _LazyPublishImport:
        __slots__ = ("_name",)
        def __init__(self, name):
            object.__setattr__(self, "_name", name)

        def _resolve(self):
            from . import _win32_result_publish
            return getattr(_win32_result_publish, self._name)

        def __call__(self, *args, **kwargs): return self._resolve()(*args, **kwargs)
        def __instancecheck__(self, obj): return isinstance(obj, self._resolve())
        def __subclasscheck__(self, cls): return issubclass(cls, self._resolve())
        def __getattr__(self, name): return getattr(self._resolve(), name)
        def __setattr__(self, name, value): setattr(self._resolve(), name, value)
        def __delattr__(self, name): delattr(self._resolve(), name)

    for _name in ("RenameCapableTempFile", "create_rename_capable_slot_tmp", "mark_handle_delete_on_close",
                  "rename_temp_handle_in_place", "unwrap_win32_handle"):
        globals()[_name] = _LazyPublishImport(_name)

from recursion_core.events import db as events_db
from recursion_core.hostos.persistence import is_native_win32

_STORE_FILE = "events.sqlite3"  # events.hooks.STORE_FILE
log = lazy_logger("recursion_core.daemon.crossos_store")

def _win32_open_verified_folder(folder: str) -> tuple[Any, object, str, frozenset[str], str]:
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32 import paths as wpaths

    real = wapi.Api()
    try:
        sid = real.current_user_sid()
        allowed_owners = win32_allowed_owners(real, sid, is_native=True)
        sddl = wpaths.protected_sddl(sid)
        root, names = wpaths.split_root(wpaths.normalize_windows_path(folder))
    except wpaths.Win32Refused as exc:
        raise events_db.StoreError("store_unavailable", exc.reason) from None
    if not names:
        raise events_db.StoreError("state_dir_not_a_folder")
    try:
        handle = real.open_root(root)
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"state_dir_unavailable:{type(exc).__name__}") from None
    try:
        seen = real.probe_attributes(handle)
        if seen.is_reparse:
            raise events_db.StoreError("store_unavailable", "reparse_point")
        if not seen.is_dir:
            raise events_db.StoreError("state_dir_not_a_folder")
        for part in names[:-1]:
            child = real.open_dir(handle, part)
            real.release_handle(handle)
            handle = child
            if handle is None:
                raise events_db.StoreError("state_dir_not_a_folder")
            seen = real.probe_attributes(handle)
            if seen.is_reparse:
                raise events_db.StoreError("store_unavailable", "reparse_point")
            if not seen.is_dir:
                raise events_db.StoreError("state_dir_not_a_folder")
        parent, handle = handle, None
        try:
            handle = real.open_dir(parent, names[-1])
        finally:
            real.release_handle(parent)
        if handle is None:
            raise events_db.StoreError("state_dir_not_a_folder")
        seen = real.describe(handle)
        if seen.is_reparse:
            raise events_db.StoreError("store_unavailable", "reparse_point")
        if not seen.is_dir:
            raise events_db.StoreError("state_dir_not_a_folder")
        if not real.local_volume(handle):
            raise events_db.StoreError("store_unavailable", "volume_not_local")
        win32_check_or_repair_owned(real, handle, sid, allowed_owners, sddl, seen=seen, repair=False)
        held, handle = handle, None
        return real, held, sid, allowed_owners, sddl
    except wpaths.Win32Refused as exc:
        raise events_db.StoreError("store_unavailable", exc.reason) from None
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"state_dir_unavailable:{type(exc).__name__}") from None
    finally:
        if handle is not None:
            real.release_handle(handle)

def _win32_check_existing_file(
    real: Any, dir_h: object, name: str, sid: str, allowed_owners: frozenset[str], sddl: str, code: str,
) -> None:
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32 import paths as wpaths

    try:
        status, fh = wapi._nt_open(
            dir_h, name, wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL, wapi.FILE_OPEN,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT, share=wapi.FILE_SHARE_ALL,
        )
    except (wpaths.Win32Refused, OSError) as exc:
        raise events_db.StoreError("store_unavailable", getattr(exc, "reason", f"{code}_unreadable")) from None
    if fh is None:
        if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
            return
        if status == wapi.STATUS_FILE_IS_A_DIRECTORY:
            raise events_db.StoreError("store_unavailable", f"{code}_not_a_regular_file")
        raise events_db.StoreError("store_unavailable", f"{code}_unreadable")
    try:
        seen = real.describe(fh)
        if seen.is_reparse or seen.is_dir:
            raise events_db.StoreError("store_unavailable", f"{code}_not_a_regular_file")
        if real.links(fh) != 1:
            raise events_db.StoreError("store_unavailable", f"{code}_hard_linked")
        if not real.local_volume(fh):
            raise events_db.StoreError("store_unavailable", "volume_not_local")
        win32_check_or_repair_owned(real, fh, sid, allowed_owners, sddl, seen=seen, repair=False)
    except wpaths.Win32Refused as exc:
        raise events_db.StoreError("store_unavailable", exc.reason) from None
    except OSError:
        raise events_db.StoreError("store_unavailable", f"{code}_unreadable") from None
    finally:
        real.release_handle(fh)

def _win32_harden_file_dacl(
    real: Any, dir_h: object, name: str, sid: str, allowed_owners: frozenset[str], sddl: str,
    *, create_if_missing: bool = False,
) -> None:
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32 import paths as wpaths

    try:
        sd = wapi._sddl_to_sd(sddl) if create_if_missing else None
        try:
            disp = wapi.FILE_OPEN_IF if create_if_missing else wapi.FILE_OPEN
            status, fh = wapi._nt_open(
                dir_h, name, wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.WRITE_DAC, disp,
                wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_OPEN_REPARSE_POINT,
                sd=sd, attributes=wapi.FILE_ATTRIBUTE_NORMAL if create_if_missing else 0, share=wapi.FILE_SHARE_ALL,
            )
        finally:
            if sd is not None:
                wapi._kernel32.LocalFree(sd)
    except (wpaths.Win32Refused, OSError) as exc:
        raise events_db.StoreError("store_unavailable", getattr(exc, "reason", f"store_dacl_hardening:{type(exc).__name__}")) from None
    if fh is None:
        if not create_if_missing and status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
            return
        raise events_db.StoreError("store_unavailable", f"store_dacl_hardening_failed:0x{status:08X}")
    try:
        seen = real.describe(fh)
        if seen.is_reparse or seen.is_dir:
            raise events_db.StoreError("store_unavailable", "store_path_not_a_regular_file")
        if real.links(fh) != 1:
            raise events_db.StoreError("store_unavailable", "store_path_hard_linked")
        if not real.local_volume(fh):
            raise events_db.StoreError("store_unavailable", "volume_not_local")
        win32_check_or_repair_owned(real, fh, sid, allowed_owners, sddl, seen=seen, repair=True)
    except wpaths.Win32Refused as exc:
        raise events_db.StoreError("store_unavailable", exc.reason) from None
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"store_dacl_hardening:{type(exc).__name__}") from None
    finally:
        real.release_handle(fh)


class CrossOSEventStore(events_db.EventStore):
    """Durable WAL ``EventStore`` backed by Win32 ``LockFileEx`` + owner-only DACL on native Windows."""

    def __init__(self, path: str | os.PathLike[str], *, clock: Callable[[], float] | None = None) -> None:
        if events_db.fcntl is not None:
            super().__init__(path, clock=clock)
            self._win32_lock: tuple[Any, object] | None = None
            return
        if not is_native_win32():
            raise events_db.StoreError("unsupported_platform")
        events_db._refuse_sqlite_wal_bug()
        self._lock_fd = None
        self._win32_lock = None
        db_path = os.path.abspath(os.fspath(path))
        folder, db_name = os.path.dirname(db_path), os.path.basename(db_path)
        from recursion_core.win32 import paths as wpaths

        real, dir_h, sid, allowed_owners, sddl = _win32_open_verified_folder(folder)
        opened_lock: object | None = None
        held_lock: object | None = None
        try:
            for suffix in ("", "-wal", "-shm", "-journal"):
                code = "store_path" if suffix == "" else "store_sidecar"
                _win32_check_existing_file(real, dir_h, db_name + suffix, sid, allowed_owners, sddl, code)
            try:
                opened_lock = real.open_lock(dir_h, db_name + ".lock", sddl)
                seen = real.describe(opened_lock)
                if seen.is_reparse or seen.is_dir:
                    raise events_db.StoreError("store_unavailable", "store_lock_not_a_regular_file")
                if real.links(opened_lock) != 1:
                    raise events_db.StoreError("store_unavailable", "store_lock_hard_linked")
                if not real.local_volume(opened_lock):
                    raise events_db.StoreError("store_unavailable", "volume_not_local")
                win32_check_or_repair_owned(real, opened_lock, sid, allowed_owners, sddl, seen=seen, repair=True)
                try:
                    held_lock = real.lock(opened_lock)
                except wpaths.SharingViolation:
                    raise events_db.StoreError("store_in_use") from None
            except wpaths.Win32Refused as exc:
                raise events_db.StoreError("store_unavailable", exc.reason) from None
            except OSError as exc:
                raise events_db.StoreError("store_unavailable", f"store_lock_unavailable:{type(exc).__name__}") from None
            real.release_handle(opened_lock)
            opened_lock = None
            _win32_harden_file_dacl(real, dir_h, db_name, sid, allowed_owners, sddl, create_if_missing=True)
            self._setup(db_path, clock)
            self._win32_lock = (real, held_lock)
            held_lock = None
            self._reader_path = os.path.realpath(self._path)
            self._open()
            for suffix in ("", "-wal", "-shm"):
                _win32_harden_file_dacl(real, dir_h, db_name + suffix, sid, allowed_owners, sddl, create_if_missing=False)
        except BaseException:
            if getattr(self, "_conn", None) is not None:
                with contextlib.suppress(Exception):
                    self.close()
            if opened_lock is not None:
                real.release_handle(opened_lock)
            if held_lock is not None:
                real.release_handle(held_lock)
            self._release_file_lock()
            raise
        finally:
            real.release_handle(dir_h)

    def _release_file_lock(self) -> None:
        super()._release_file_lock()
        lock_pair = getattr(self, "_win32_lock", None)
        if lock_pair is not None:
            self._win32_lock = None
            with contextlib.suppress(OSError):
                lock_pair[0].release_handle(lock_pair[1])


def open_crossos_event_store(
    state_dir: str | os.PathLike[str], *, clock: Callable[[], float] | None = None,
) -> events_db.EventStore:
    """Open the durable ``EventStore`` inside ``state_dir`` natively on Linux, macOS, or Windows."""
    if events_db.fcntl is None and not is_native_win32():
        raise events_db.StoreError("unsupported_platform")
    events_db._refuse_sqlite_wal_bug()
    try:
        folder = os.fspath(state_dir)
    except TypeError:
        raise events_db.StoreError("state_dir_not_a_folder") from None
    if not isinstance(folder, str) or not os.path.isdir(folder):
        raise events_db.StoreError("state_dir_not_a_folder")
    db_path = os.path.join(folder, _STORE_FILE)
    if events_db.fcntl is not None:
        return events_db.EventStore(db_path, clock=clock)
    return CrossOSEventStore(db_path, clock=clock)

RUNS_DB_FILE = "crossos_runs.sqlite3"
_RUNS_SCHEMA_VERSION = 1
_RUNS_SCHEMA_SQL = (
    "CREATE TABLE IF NOT EXISTS crossos_runs ("
    "run_id TEXT PRIMARY KEY NOT NULL, record_json TEXT NOT NULL, updated_at REAL NOT NULL);"
    "CREATE TABLE IF NOT EXISTS crossos_run_meta ("
    "run_id TEXT PRIMARY KEY NOT NULL, pid INTEGER, process_create_time TEXT, pgid INTEGER, "
    "cgroup TEXT, observed_json TEXT, result_json TEXT, exit_code INTEGER, member_pids_json TEXT, "
    "updated_at REAL NOT NULL);"
)

def _ensure_meta_columns(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(crossos_run_meta)")}
    if "member_pids_json" not in cols:
        conn.execute("ALTER TABLE crossos_run_meta ADD COLUMN member_pids_json TEXT")
        conn.commit()

def _posix_verify_and_prepare_runs_db(folder: str, db_name: str) -> str:
    uid = os.geteuid()
    try:
        dinfo = os.lstat(folder)
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"state_dir_unreadable:{type(exc).__name__}") from None
    if stat.S_ISLNK(dinfo.st_mode) or not stat.S_ISDIR(dinfo.st_mode):
        raise events_db.StoreError("state_dir_not_a_folder")
    if dinfo.st_uid != uid or (dinfo.st_mode & 0o077):
        raise events_db.StoreError("store_unavailable", "state_dir_permissions_refused")
    db_path = os.path.join(folder, db_name)
    for suffix in ("", "-wal", "-shm", "-journal"):
        cand = db_path + suffix
        try:
            info = os.lstat(cand)
        except FileNotFoundError:
            continue
        except OSError:
            raise events_db.StoreError("store_unavailable", "runs_db_unreadable") from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise events_db.StoreError("store_unavailable", "runs_db_not_regular")
        if info.st_uid != uid or (info.st_mode & 0o077):
            raise events_db.StoreError("store_unavailable", "runs_db_permissions_refused")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(db_path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1:
                raise events_db.StoreError("store_unavailable", "runs_db_invalid")
            if info.st_mode & 0o077:
                os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    except events_db.StoreError:
        raise
    except OSError as exc:
        raise events_db.StoreError("store_unavailable", f"runs_db_open:{type(exc).__name__}") from None
    return db_path

def _posix_tighten_sidecars(db_path: str) -> None:
    uid = os.geteuid()
    for suffix in ("", "-wal", "-shm"):
        cand = db_path + suffix
        try:
            info = os.lstat(cand)
        except OSError:
            continue
        if not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode) and info.st_uid == uid and (info.st_mode & 0o077):
            with contextlib.suppress(OSError):
                os.chmod(cand, 0o600)

def _init_runs_conn(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0, check_same_thread=False)
    try:
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA wal_autocheckpoint=4000")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version >= _RUNS_SCHEMA_VERSION:
            tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if version != _RUNS_SCHEMA_VERSION or not {"crossos_runs", "crossos_run_meta"} <= tables:
                raise events_db.StoreError("store_corrupt", "runs_db_version_unsupported" if version > _RUNS_SCHEMA_VERSION else "runs_db_schema")
        if conn.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
            conn.execute("PRAGMA journal_mode=WAL")
        if version < _RUNS_SCHEMA_VERSION:
            conn.executescript(_RUNS_SCHEMA_SQL)
            _ensure_meta_columns(conn)
            conn.execute(f"PRAGMA user_version={_RUNS_SCHEMA_VERSION}")
            conn.commit()
    except BaseException:
        conn.close()
        raise
    return conn


def _open_runs_sqlite(state_dir: str | os.PathLike[str]) -> tuple[sqlite3.Connection, str]:
    if events_db.fcntl is None and not is_native_win32():
        raise events_db.StoreError("unsupported_platform")
    events_db._refuse_sqlite_wal_bug()
    try:
        folder = os.path.abspath(os.fspath(state_dir))
    except TypeError:
        raise events_db.StoreError("state_dir_not_a_folder") from None
    if not os.path.isdir(folder):
        raise events_db.StoreError("state_dir_not_a_folder")

    db_path = os.path.join(folder, RUNS_DB_FILE)
    if is_native_win32():
        real, dir_h, sid, allowed_owners, sddl = _win32_open_verified_folder(folder)
        try:
            for suffix in ("", "-wal", "-shm", "-journal"):
                _win32_check_existing_file(real, dir_h, RUNS_DB_FILE + suffix, sid, allowed_owners, sddl, "store_path")
            _win32_harden_file_dacl(real, dir_h, RUNS_DB_FILE, sid, allowed_owners, sddl, create_if_missing=True)
            conn = _init_runs_conn(db_path)
            for suffix in ("", "-wal", "-shm"):
                _win32_harden_file_dacl(real, dir_h, RUNS_DB_FILE + suffix, sid, allowed_owners, sddl, create_if_missing=False)
            return conn, db_path
        except events_db.StoreError:
            raise
        except sqlite3.Error as exc:
            raise events_db.StoreError("store_unavailable", f"runs_db_sqlite:{type(exc).__name__}") from None
        finally:
            real.release_handle(dir_h)

    db_path = _posix_verify_and_prepare_runs_db(folder, RUNS_DB_FILE)
    try:
        conn = _init_runs_conn(db_path)
    except sqlite3.Error as exc:
        raise events_db.StoreError("store_unavailable", f"runs_db_sqlite:{type(exc).__name__}") from None
    _posix_tighten_sidecars(db_path)
    return conn, db_path


def _win32_close_handle(handle: Any) -> None:
    handle = unwrap_win32_handle(handle)
    if handle:
        from recursion_core.win32 import _api as wapi
        wapi._kernel32.CloseHandle(handle)


def _win32_handle_path(handle: Any) -> str | None:
    import ctypes
    from ctypes import wintypes
    from recursion_core.win32 import _api as wapi

    handle = unwrap_win32_handle(handle)
    k32 = wapi._kernel32
    buf = ctypes.create_unicode_buffer(512)
    n = k32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), buf, len(buf), 0)
    if n <= 0:
        return None
    if n >= len(buf):
        buf = ctypes.create_unicode_buffer(n + 1)
        n = k32.GetFinalPathNameByHandleW(wintypes.HANDLE(handle), buf, len(buf), 0)
        if n <= 0 or n >= len(buf):
            return None
    return buf.value


def _win32_delete_and_close(handle: Any) -> None:
    raw_h = unwrap_win32_handle(handle)
    if not raw_h:
        return
    from recursion_core.win32 import _api as wapi

    try:
        fallback_path = None if mark_handle_delete_on_close(raw_h) else _win32_handle_path(raw_h)
    finally:
        wapi._kernel32.CloseHandle(raw_h)
    if fallback_path:
        with contextlib.suppress(OSError):
            _win32_unlink_tmp(fallback_path)


def _win32_open_stdout_fd(dir_handle: Any) -> int | None:
    import msvcrt
    from recursion_core.win32 import _api as wapi

    _st, sh = wapi._nt_open(
        dir_handle, "stdout.jsonl", 0x40100000, wapi.FILE_CREATE,
        wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
        attributes=0x100, share=wapi.FILE_SHARE_ALL,
    )
    if sh is None:
        return None
    try:
        return msvcrt.open_osfhandle(sh, os.O_WRONLY | os.O_APPEND)
    except OSError:
        wapi._kernel32.CloseHandle(sh)
        return None


_WIN32_TRANSIENT_NTSTATUS = frozenset({0xC0000056, 0xC0000043, 0xC0000022, 0xC0000035})
_WIN32_TRANSIENT_DOS_ERRORS = frozenset({5, 32, 33})
_WIN32_CREATE_RETRY_DOS_ERRORS = frozenset({5, 32, 33, 80, 183})
_WIN32_PUBLISH_DELAYS = (0.0, 0.0, 0.001, 0.002, 0.004, 0.008, 0.015, 0.025, 0.04, 0.06, 0.09, 0.12, 0.15)


def _is_win32_transient_error(exc: OSError) -> bool:
    return isinstance(exc, PermissionError) or getattr(exc, "winerror", None) in _WIN32_TRANSIENT_DOS_ERRORS


def _win32_create_result_tmp(dir_handle: Any) -> Any:
    from recursion_core.win32 import _api as wapi

    opts = wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT
    st, h = wapi._nt_open(dir_handle, "result.json.tmp", 0x40100000, wapi.FILE_CREATE, opts,
                          attributes=0x100, share=wapi.FILE_SHARE_ALL)
    if h is not None:
        return h
    for delay in _WIN32_PUBLISH_DELAYS[:8]:
        if st not in (0xC0000056, 0xC0000043, 0xC0000022):
            break
        time.sleep(delay)
        st, h = wapi._nt_open(dir_handle, "result.json.tmp", 0x40100000, wapi.FILE_CREATE, opts,
                              attributes=0x100, share=wapi.FILE_SHARE_ALL)
        if h is not None:
            return h
    log.warning("win32 result temp create failed (leaf=%s ntstatus=0x%08X)", "result.json.tmp", st)
    return None


_ORIG_WIN32_CREATE_RESULT_TMP = _win32_create_result_tmp


def _win32_create_result_tmp_ex(dir_handle: Any) -> tuple[Any, str]:
    """Use a fresh leaf if an outstanding reader pins the discarded slot."""
    if _win32_create_result_tmp is not _ORIG_WIN32_CREATE_RESULT_TMP:
        return _win32_create_result_tmp(dir_handle), "result.json.tmp"
    from recursion_core.win32 import _api as wapi

    leaf = "result.json.tmp"
    opts = wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT
    st, h = wapi._nt_open(dir_handle, "result.json.tmp", 0x40100000, wapi.FILE_CREATE, opts,
                          attributes=0x100, share=wapi.FILE_SHARE_ALL)
    if h is not None:
        return h, leaf
    for attempt, delay in enumerate(_WIN32_PUBLISH_DELAYS[:9], start=1):
        if st not in _WIN32_TRANSIENT_NTSTATUS:
            break
        if st in (0xC0000056, 0xC0000035):  # STATUS_DELETE_PENDING or STATUS_OBJECT_NAME_COLLISION
            leaf = f"result.durable.{attempt}.tmp"
        if delay:
            time.sleep(delay)
        st, h = wapi._nt_open(dir_handle, leaf, 0x40100000, wapi.FILE_CREATE, opts,
                              attributes=0x100, share=wapi.FILE_SHARE_ALL)
        if h is not None:
            return h, leaf
    log.warning("win32 result temp create failed (leaf=%s ntstatus=0x%08X)", leaf, st)
    return None, "result.json.tmp"


def _win32_unlink_tmp(tmp_path: os.PathLike[str] | str) -> None:
    delays = _WIN32_PUBLISH_DELAYS[:9]
    for attempt in range(len(delays) + 1):
        try:
            os.unlink(tmp_path)
            return
        except FileNotFoundError:
            return
        except OSError as exc:
            if not _is_win32_transient_error(exc) or attempt == len(delays):
                return
            time.sleep(delays[attempt])


def _win32_replace_result_file(
    tmp_path: RenameCapableTempFile | os.PathLike[str] | str, dst_path: os.PathLike[str] | str,
) -> None:
    """Rename a live slot without replacement, or replace from a closed conventional temp.

    A RenameCapableTempFile stays in its own directory. Only
    os.path.basename(os.fspath(dst_path)) is used, ignoring the destination directory.
    """
    if isinstance(tmp_path, RenameCapableTempFile):
        try:
            leaf = os.path.basename(os.fspath(dst_path))
        except (TypeError, ValueError):
            raise OSError("in_handle_rename_failed") from None
        if not leaf or not rename_temp_handle_in_place(tmp_path.handle, leaf, replace_if_exists=False):
            raise OSError("in_handle_rename_failed")
        return
    for attempt in range(len(_WIN32_PUBLISH_DELAYS) + 1):
        try:
            os.replace(tmp_path, dst_path)
            return
        except OSError as exc:
            if not _is_win32_transient_error(exc) or attempt == len(_WIN32_PUBLISH_DELAYS):
                raise
            time.sleep(_WIN32_PUBLISH_DELAYS[attempt])


def _win32_publish_result_file(tmp_path: os.PathLike[str] | str, dst_path: os.PathLike[str] | str) -> None:
    """Publish a closed durable temp result file via hardlink (zero DELETE access) with replace fallback."""
    for attempt in range(len(_WIN32_PUBLISH_DELAYS) + 1):
        try:
            os.link(tmp_path, dst_path)
        except FileExistsError:
            break
        except OSError as exc:
            if not _is_win32_transient_error(exc) or attempt == len(_WIN32_PUBLISH_DELAYS):
                break
            time.sleep(_WIN32_PUBLISH_DELAYS[attempt])
        else:
            _win32_unlink_tmp(tmp_path)
            return
    _win32_replace_result_file(tmp_path, dst_path)


_WIN32_FS_LOCK = threading.Lock()
_WIN32_FS: dict[str, Any] | None = None


def _get_win32_fs() -> dict[str, Any] | None:
    global _WIN32_FS
    if _WIN32_FS is not None:
        return _WIN32_FS
    with _WIN32_FS_LOCK:
        if _WIN32_FS is not None:
            return _WIN32_FS
        import ctypes
        from ctypes import wintypes
        from recursion_core.win32 import _api as wapi

        k32 = wapi._kernel32
        k32.WriteFile.restype = wintypes.BOOL
        k32.WriteFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        flush_fn = getattr(k32, "FlushFileBuffers", None)
        if flush_fn is not None:
            flush_fn.restype = wintypes.BOOL
            flush_fn.argtypes = [wintypes.HANDLE]
        _WIN32_FS = {"ctypes": ctypes, "wintypes": wintypes, "wapi": wapi, "k32": k32,
                     "invalid": wapi._INVALID, "flush": flush_fn}
        return _WIN32_FS


def _win32_write_all(k32, ctypes, wintypes, handle: int, payload: bytes) -> bool:
    total = len(payload)
    if total == 0:
        return True
    written_total, written = 0, wintypes.DWORD(0)
    while written_total < total:
        chunk = payload if written_total == 0 else payload[written_total:]
        if not k32.WriteFile(handle, chunk, len(chunk), ctypes.byref(written), None) or written.value == 0:
            return False
        written_total += int(written.value)
    return True


def _win32_publish_warning(ctypes, phase, tmp_leaf, dst_path, exc: OSError | None = None) -> None:
    # Read the thread's last error before cleanup can overwrite it.
    err = getattr(ctypes, "get_last_error", lambda: 0)() if exc is None else getattr(exc, "winerror", None)
    log.warning("win32 result publish failed (phase=%s winerror=%s errno=%s error=%s tmp_leaf=%s dst=%s)",
                phase, err, getattr(exc, "errno", None), type(exc).__name__ if exc is not None else None,
                tmp_leaf, dst_path)


def _win32_atomic_write_result_rel(
    dir_handle: int, payload: bytes, *, preopened_tmp: RenameCapableTempFile | int | None = None, path: Path | None = None,
    publish_hardlink: bool = False, published_slot: list[RenameCapableTempFile] | None = None,
) -> bool:
    """Consume a slot exactly once. Durable publication requires a conventional handle."""
    if publish_hardlink and isinstance(preopened_tmp, RenameCapableTempFile):
        _win32_delete_and_close(preopened_tmp)
        log.warning("win32 result publish failed (phase=durable_slot_refused dst=%s)", path)
        return False
    fs = _get_win32_fs()
    if fs is None:
        if preopened_tmp is not None:
            _win32_delete_and_close(preopened_tmp)
        log.warning("win32 result publish failed (phase=fs_unavailable dst=%s)", path)
        return False
    tmp_leaf = "result.json.tmp"
    if preopened_tmp is None:
        if publish_hardlink:
            preopened_tmp, tmp_leaf = _win32_create_result_tmp_ex(dir_handle)
        else:
            preopened_tmp = create_rename_capable_slot_tmp(dir_handle)
            if preopened_tmp is None:
                log.warning("win32 result publish failed (phase=slot_create dst=%s)", path)
        if preopened_tmp is None:
            return False
    if not isinstance(preopened_tmp, RenameCapableTempFile):
        return _win32_write_then_publish(fs, preopened_tmp, payload, path, publish_hardlink, tmp_leaf=tmp_leaf)

    ctypes, wintypes, k32 = fs["ctypes"], fs["wintypes"], fs["k32"]
    fh = preopened_tmp.handle
    renamed = closed_ok = False
    fallback_unlink = None
    dst_path: Path | str | None = path
    phase = "write"
    try:
        if not _win32_write_all(k32, ctypes, wintypes, fh, payload):
            _win32_publish_warning(ctypes, phase, tmp_leaf, dst_path)
            return False
        if dst_path is None:
            phase = "path"
            tmp_path = _win32_handle_path(fh)
            if tmp_path is None:
                _win32_publish_warning(ctypes, phase, tmp_leaf, dst_path)
                return False
            dst_path = os.path.join(os.path.dirname(tmp_path), "result.json")
        phase = "rename"
        _win32_replace_result_file(preopened_tmp, dst_path)
        renamed = True
    except OSError as exc:
        _win32_publish_warning(ctypes, phase, tmp_leaf, dst_path, exc)
    finally:
        try:
            if not renamed and not mark_handle_delete_on_close(fh):
                fallback_unlink = _win32_handle_path(fh)
        finally:
            try:
                closed_ok = bool(k32.CloseHandle(fh))
                if not closed_ok:
                    _win32_publish_warning(ctypes, "close", tmp_leaf, dst_path)
            except OSError as exc:
                _win32_publish_warning(ctypes, "close", tmp_leaf, dst_path, exc)
            finally:
                if renamed and not closed_ok and not preopened_tmp.discard_renamed(dir_handle, path):
                    log.warning("renamed result file could not be rolled back after close failure (phase=rollback dst=%s)",
                                dst_path)
        if fallback_unlink:
            _win32_unlink_tmp(fallback_unlink)
    if renamed and closed_ok and published_slot is not None:
        published_slot.append(preopened_tmp)
    return renamed and closed_ok


def _win32_write_then_publish(
    fs: dict[str, Any], fh: int, payload: bytes, path: Path | None, publish_hardlink: bool,
    *, tmp_leaf: str = "result.json.tmp",
) -> bool:
    """Close a conventional handle before exposing the file to readers."""
    ctypes, wintypes, k32 = fs["ctypes"], fs["wintypes"], fs["k32"]
    tmp_path: Path | str | None = None
    dst_path: Path | str | None = path
    published = closed_ok = False
    phase = "path"
    try:
        try:
            tmp_path = path.with_name(tmp_leaf) if path is not None else _win32_handle_path(fh)
            if tmp_path is None:
                _win32_publish_warning(ctypes, phase, tmp_leaf, dst_path)
                return False
            if dst_path is None:
                dst_path = os.path.join(os.path.dirname(tmp_path), "result.json")
            phase = "write"
            wrote = _win32_write_all(k32, ctypes, wintypes, fh, payload)
            if not wrote:
                _win32_publish_warning(ctypes, phase, tmp_leaf, dst_path)
                return False
            if publish_hardlink:
                flush_fn = fs.get("flush")
                if callable(flush_fn):
                    phase = "flush"
                    flushed = bool(flush_fn(fh))
                    if not flushed:
                        _win32_publish_warning(ctypes, phase, tmp_leaf, dst_path)
                        return False
        finally:
            try:
                closed_ok = bool(k32.CloseHandle(fh))
                if not closed_ok:
                    _win32_publish_warning(ctypes, "close", tmp_leaf, dst_path)
            except OSError as exc:
                _win32_publish_warning(ctypes, "close", tmp_leaf, dst_path, exc)
        if not closed_ok:
            return False
        phase = "publish"
        if publish_hardlink:
            _win32_publish_result_file(tmp_path, dst_path)
        else:
            _win32_replace_result_file(tmp_path, dst_path)
        published = True
        return True
    except OSError as exc:
        _win32_publish_warning(ctypes, phase, tmp_leaf, dst_path, exc)
        return False
    finally:
        if not published and tmp_path is not None:
            _win32_unlink_tmp(tmp_path)


def _win32_atomic_write_result(path: Path, payload: bytes, *, publish_hardlink: bool = False) -> bool:
    """Win32 atomic temp-create, write, close, and publish."""
    fs = _get_win32_fs()
    if fs is None:
        log.warning("win32 result publish failed (phase=fs_unavailable dst=%s)", path)
        return False
    k32, ctypes = fs["k32"], fs["ctypes"]
    leaf = "result.json.tmp"
    tmp_path = path.with_name(leaf)
    handle = k32.CreateFileW(os.path.abspath(os.fspath(tmp_path)), 0x40000000, 7, None, 1, 0x80, None)
    if handle in (None, 0, fs["invalid"]):
        err = getattr(ctypes, "get_last_error", lambda: 0)()
        for attempt, delay in enumerate(_WIN32_PUBLISH_DELAYS[:9], start=1):
            if err not in _WIN32_CREATE_RETRY_DOS_ERRORS:
                break
            if err in (5, 80, 183):
                leaf = f"result.durable.{attempt}.tmp"
            if delay:
                time.sleep(delay)
            tmp_path = path.with_name(leaf)
            handle = k32.CreateFileW(os.path.abspath(os.fspath(tmp_path)), 0x40000000, 7, None, 1, 0x80, None)
            if handle not in (None, 0, fs["invalid"]):
                break
            err = getattr(ctypes, "get_last_error", lambda: 0)()
        if handle in (None, 0, fs["invalid"]):
            log.warning("win32 result temp create failed (leaf=%s winerror=%s dst=%s)", leaf, err, path)
            return False
    return _win32_write_then_publish(fs, handle, payload, path, publish_hardlink, tmp_leaf=leaf)


__all__ = [
    "CrossOSEventStore", "RUNS_DB_FILE", "_get_win32_fs", "_open_runs_sqlite",
    "_win32_atomic_write_result", "_win32_atomic_write_result_rel", "_win32_close_handle",
    "_win32_create_result_tmp", "_win32_create_result_tmp_ex", "_win32_delete_and_close", "_win32_handle_path",
    "_win32_open_stdout_fd", "_win32_publish_result_file", "_win32_replace_result_file",
    "_win32_unlink_tmp", "open_crossos_event_store",
]
