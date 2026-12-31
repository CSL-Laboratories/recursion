"""Owner-only cross-OS ephemeral MCP config file storage and deterministic cleanup.

POSIX: validates base directory via ``lstat`` and ``fstat`` (refuses symlinks, foreign
non-root owners, and group/world-writable non-sticky directories), creates an isolated
``0o700`` per-run directory and ``0o600`` config file via ``O_NOFOLLOW`` + ``dir_fd``.

Windows: walks every component from the drive root by handle via ``recursion_core.win32.paths``
(refusing reparse points/junctions), creates an isolated per-run directory and config file
with a protected owner-only DACL ``O:<sid>G:<sid>D:P(A;;FA;;;<sid>)``, and verifies
ownership, protected DACL, and single hard-link count before returning.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from functools import partial
import os
import re
import secrets
import stat
import sys
import tomllib
from typing import Any

from recursion_core.routes import contract as c
from recursion_core.routes._mcp_options import McpInjectionError as _err, _has_bad_chars, loads_unique

__all__ = [
    "check_gemini_system_settings_absent",
    "check_grok_home_absent",
    "cleanup_ephemeral_paths",
    "read_verified_ephemeral_file",
    "read_verified_ephemeral_json",
    "render_grok_mcp_toml",
    "validate_ephemeral_grok_home",
    "write_ephemeral_bundle",
    "write_ephemeral_config",
]

_MAX_PATH_LEN = 4096
_MAX_CREATE_ATTEMPTS = 4
_MAX_VERIFY_BYTES = 65536
_MAX_CLEANUP_DEPTH = 32


def _validate_ephemeral_filename(name: object) -> str:
    from recursion_core.win32.paths import is_device_name

    if (type(name) is not str or not 1 <= len(name) <= 255
            or any(part in name for part in ("/", "\\", ":", ".."))
            or name.endswith((".", " ")) or _has_bad_chars(name) or is_device_name(name)):
        raise _err("mcp_config_path_invalid")
    return name


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def _is_native_win32() -> bool:
    return (
        sys.platform == "win32"
        and os.name == "nt"
        and os.path.__name__ == "ntpath"
        and hasattr(sys, "getwindowsversion")
    )


def _is_native_posix() -> bool:
    return (
        os.name != "nt"
        and sys.platform != "win32"
        and hasattr(os, "geteuid")
        and hasattr(os, "O_DIRECTORY")
    )


def _check_posix_base_stat(st: Any) -> None:
    if stat.S_ISLNK(st.st_mode):
        raise _err("mcp_config_dir_symlink")
    if not stat.S_ISDIR(st.st_mode):
        raise _err("mcp_config_dir_not_directory")
    if st.st_uid not in (0, os.geteuid()):
        raise _err("mcp_config_dir_foreign_owner")
    if (st.st_mode & 0o022) != 0 and not (st.st_mode & stat.S_ISVTX):
        raise _err("mcp_config_dir_world_writable")


def _open_into(held: list[int], path: str, flags: int, dir_fd: int | None = None) -> int:
    """Open and append to ``held`` in one C call, so an interrupt as the open returns cannot lose the descriptor.

    ``fd = os.open(...)`` can: the interrupt comes before the assignment. ``held`` has it exactly when the open worked.
    """
    held.extend(map(partial(os.open, mode=0o600, dir_fd=dir_fd), (path,), (flags,)))
    return held[-1]


def _posix_rollback(fds: list[int], sub_name: str, created_files: list[str]) -> None:
    """Remove what this run made. ``fds`` holds the base directory, then the run directory once it is open."""
    for fname in reversed(created_files):
        try:
            os.unlink(fname, dir_fd=fds[1])
        except OSError:
            pass
    if sub_name:
        try:
            os.rmdir(sub_name, dir_fd=fds[0])
        except OSError:
            pass


def _write_posix_file(sub_fd: int, name: str, data: bytes, created_files: list[str]) -> None:
    name = _validate_ephemeral_filename(name)
    file_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    held: list[int] = []
    try:
        file_fd = _open_into(held, name, file_flags, sub_fd)
        os.fchmod(file_fd, 0o600)
        file_st = os.fstat(file_fd)
        if not stat.S_ISREG(file_st.st_mode) or file_st.st_uid != os.geteuid() or (file_st.st_mode & 0o077) != 0:
            raise _err("mcp_config_file_mode_failed")
        _write_all(file_fd, data)
    finally:
        if held:  # O_EXCL made this file here; a file that already had the name is never listed for removal
            created_files += [name]
            os.close(held[0])


def _write_posix_ephemeral_bundle(
    base_dir: str,
    file_name: str,
    render_payload: Callable[[str | None], bytes],
    *,
    lineage_grant: str | None = None,
) -> tuple[str, str, str | None]:
    if len(base_dir) > _MAX_PATH_LEN or _has_bad_chars(base_dir) or not os.path.isabs(base_dir):
        raise _err("mcp_config_dir_invalid")
    if ".." in base_dir.split("/"):
        raise _err("mcp_config_dir_invalid")
    # lstat and O_NOFOLLOW both follow a link spelled "link/" or "link/.": judge the name itself.
    base_dir = os.path.normpath(base_dir)
    try:
        base_st = os.lstat(base_dir)
    except FileNotFoundError:
        raise _err("mcp_config_dir_missing") from None
    except OSError:
        raise _err("mcp_config_dir_unreadable") from None
    _check_posix_base_stat(base_st)
    open_dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fds: list[int] = []
    sub_name = ""
    created_files: list[str] = []
    try:
        try:
            base_fd = _open_into(fds, base_dir, open_dir_flags)
        except OSError:
            raise _err("mcp_config_dir_open_failed") from None
        _check_posix_base_stat(os.fstat(base_fd))
        for _ in range(_MAX_CREATE_ATTEMPTS):
            sub_name = f"recursion-mcp-{secrets.token_hex(12)}"  # set first: an interrupt in mkdir still removes it
            try:
                os.mkdir(sub_name, 0o700, dir_fd=base_fd)
                break
            except FileExistsError:
                sub_name = ""
        if not sub_name:
            raise _err("mcp_config_dir_create_failed")
        sub_fd = _open_into(fds, sub_name, open_dir_flags, base_fd)
        sub_st = os.fstat(sub_fd)
        if not stat.S_ISDIR(sub_st.st_mode) or sub_st.st_uid != os.geteuid():
            raise _err("mcp_config_dir_untrusted")
        os.fchmod(sub_fd, 0o700)
        if (os.fstat(sub_fd).st_mode & 0o077) != 0:
            raise _err("mcp_config_dir_mode_failed")
        run_dir = os.path.join(base_dir, sub_name)
        lineage_path: str | None = None
        if lineage_grant is not None:
            from recursion_core.daemon._mcp_grants import LINEAGE_GRANT_FILENAME

            _write_posix_file(sub_fd, LINEAGE_GRANT_FILENAME, (lineage_grant + "\n").encode("ascii"), created_files)
            lineage_path = os.path.join(run_dir, LINEAGE_GRANT_FILENAME)
        payload = render_payload(lineage_path)
        _write_posix_file(sub_fd, file_name, payload, created_files)
        return run_dir, os.path.join(run_dir, file_name), lineage_path
    except BaseException as exc:
        _posix_rollback(fds, sub_name, created_files)
        if isinstance(exc, c.RouteError):
            raise
        if isinstance(exc, OSError):
            raise _err("mcp_config_write_failed") from None
        raise
    finally:
        for fd in reversed(fds):
            try:
                os.close(fd)
            except OSError:
                pass


def _win32_release_all(real: Any, *handles: Any) -> None:
    for handle in handles:
        if handle is not None:
            try:
                real.release_handle(handle)
            except OSError:
                pass


def _write_win32_file(
    real: Any, win32_paths: Any, sub_handle: Any, sid: str, sddl: str, run_dir: str, name: str, data: bytes,
) -> str:
    name = _validate_ephemeral_filename(name)
    full_path = os.path.join(run_dir, name)
    file_handle = real.open_lock(sub_handle, name, sddl)
    try:
        win32_paths.check_owned(real, file_handle, sid, sddl)
        if real.links(file_handle) != 1:  # before the write too: another name would keep the bytes
            raise _err("mcp_config_file_hardlinked")
        # No O_TRUNC: the path is resolved again here, so nothing changes before it proves to be the checked file.
        write_flags = os.O_WRONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0)
        held: list[int] = []
        try:
            fd = _open_into(held, full_path, write_flags)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or real.file_info_with_id(file_handle)[3] != (st.st_dev, st.st_ino):
                raise _err("mcp_config_file_untrusted")
            _write_all(fd, data)
            if os.fstat(fd).st_size != len(data):
                raise _err("mcp_config_write_failed")
        finally:
            if held:
                os.close(held[0])
        win32_paths.check_owned(real, file_handle, sid, sddl)
        if real.links(file_handle) != 1:
            raise _err("mcp_config_file_hardlinked")
        return full_path
    finally:
        _win32_release_all(real, file_handle)


def _write_win32_ephemeral_bundle(
    base_dir: str,
    file_name: str,
    render_payload: Callable[[str | None], bytes],
    *,
    lineage_grant: str | None = None,
) -> tuple[str, str, str | None]:
    from recursion_core.win32 import paths as win32_paths

    if len(base_dir) > _MAX_PATH_LEN or _has_bad_chars(base_dir):
        raise _err("mcp_config_dir_invalid")
    try:
        norm_base = win32_paths.normalize_windows_path(base_dir)
        real = win32_paths.backend()
        sid = real.current_user_sid()
        sddl = win32_paths.protected_sddl(sid)
    except win32_paths.Win32Refused as exc:
        raise _err(f"mcp_config_dir_{exc.reason}") from None

    root, parts = win32_paths.split_root(norm_base)
    base_handle: Any = None
    sub_handle: Any = None
    run_dir = ""
    config_path = ""
    try:
        base_handle = real.open_root(root)
        seen = real.probe_attributes(base_handle)
        if seen.is_reparse:
            raise _err("mcp_config_dir_reparse_point")
        if not seen.is_dir:
            raise _err("mcp_config_dir_not_directory")
        for part in parts:
            nxt = real.open_dir(base_handle, part)
            real.release_handle(base_handle)
            base_handle = nxt
            if base_handle is None:
                raise _err("mcp_config_dir_missing")
            seen = real.probe_attributes(base_handle)
            if seen.is_reparse:
                raise _err("mcp_config_dir_reparse_point")
            if not seen.is_dir:
                raise _err("mcp_config_dir_not_directory")
        for _ in range(_MAX_CREATE_ATTEMPTS):
            sub_name = f"recursion-mcp-{secrets.token_hex(12)}"
            run_dir = os.path.join(norm_base, sub_name)  # set first: an interrupt as the call returns still removes it
            try:
                sub_handle = real.create_dir(base_handle, sub_name, sddl)
                break
            except FileExistsError:
                run_dir = ""
        if sub_handle is None:
            raise _err("mcp_config_dir_create_failed")
        win32_paths.check_owned(real, sub_handle, sid, sddl)
        lineage_path: str | None = None
        if lineage_grant is not None:
            from recursion_core.daemon._mcp_grants import LINEAGE_GRANT_FILENAME

            lineage_path = _write_win32_file(
                real, win32_paths, sub_handle, sid, sddl, run_dir,
                LINEAGE_GRANT_FILENAME, (lineage_grant + "\n").encode("ascii"),
            )
        payload = render_payload(lineage_path)
        config_path = _write_win32_file(real, win32_paths, sub_handle, sid, sddl, run_dir, file_name, payload)
        return run_dir, config_path, lineage_path
    except BaseException as exc:
        _win32_release_all(real, sub_handle, base_handle)
        sub_handle = base_handle = None
        cleanup_ephemeral_paths(run_dir or None, config_path or None)
        if isinstance(exc, c.RouteError):
            raise
        if isinstance(exc, win32_paths.Win32Refused):
            raise _err(f"mcp_config_{exc.reason}") from None
        if isinstance(exc, OSError):
            raise _err("mcp_config_write_failed") from None
        raise
    finally:
        _win32_release_all(real, sub_handle, base_handle)


def write_ephemeral_bundle(
    base_dir: str,
    file_name: str,
    render_payload: Callable[[str | None], bytes],
    *,
    lineage_grant: str | None = None,
) -> tuple[str, str, str | None]:
    """Create an owner-only per-run directory, optional ``lineage.grant``, and rendered config file."""
    file_name = _validate_ephemeral_filename(file_name)
    if type(base_dir) is not str:
        raise _err("mcp_config_dir_invalid")
    if lineage_grant is not None:
        from recursion_core.daemon._mcp_grants import LINEAGE_GRANT_FILENAME, is_valid_grant

        if not is_valid_grant(lineage_grant):
            raise _err("mcp_lineage_grant_invalid")
        if file_name == LINEAGE_GRANT_FILENAME:
            raise _err("mcp_config_path_invalid")
    if _is_native_win32():
        return _write_win32_ephemeral_bundle(base_dir, file_name, render_payload, lineage_grant=lineage_grant)
    if _is_native_posix():
        return _write_posix_ephemeral_bundle(base_dir, file_name, render_payload, lineage_grant=lineage_grant)
    raise _err("mcp_config_platform_unsupported")


def write_ephemeral_config(base_dir: str, file_name: str, payload: bytes) -> tuple[str, str]:
    """Write ``payload`` into an isolated owner-only per-run directory under ``base_dir``."""
    run_dir, config_path, _ = write_ephemeral_bundle(base_dir, file_name, lambda _lp: payload)
    return run_dir, config_path


def _is_reparse_nt(path: str) -> bool:
    try:
        info = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(info.st_mode):
        return True
    attrs = getattr(info, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(attrs & reparse_flag)


def read_verified_ephemeral_file(config_path: str) -> bytes:
    """Read an ephemeral owner-only config file without following symlinks or reparse points."""
    if type(config_path) is not str:
        raise _err("mcp_config_path_invalid")
    run_dir = os.path.dirname(config_path)
    file_name = os.path.basename(config_path)
    if not run_dir or not file_name:
        raise _err("mcp_config_path_invalid")
    if _is_native_win32():
        from recursion_core.win32 import paths as win32_paths

        try:
            norm = win32_paths.normalize_windows_path(config_path)
            real = win32_paths.backend()
            sid = real.current_user_sid()
        except win32_paths.Win32Refused:
            raise _err("mcp_config_untrusted") from None
        from recursion_core.win32 import _api as wapi

        root, parts = win32_paths.split_root(norm)
        if len(parts) < 2:
            raise _err("mcp_config_path_invalid")
        h: Any = None
        leaf: Any = None
        try:
            h = real.open_root(root)
            for idx, part in enumerate(parts[:-1]):
                nxt = real.open_dir(h, part)
                real.release_handle(h)
                h = nxt
                if h is None:
                    raise _err("mcp_config_missing")
                seen = real.probe_attributes(h)
                if seen.is_reparse or not seen.is_dir:
                    raise _err("mcp_config_untrusted")
                if idx == len(parts) - 2:
                    desc = real.describe(h)
                    if desc.is_reparse or (desc.owner or "").upper() != sid.upper() or not win32_paths.user_only_dacl(desc.dacl, sid):
                        raise _err("mcp_config_untrusted")
            # An existing file only, by its name in the folder just checked; the bytes come from this same handle.
            _status, leaf = wapi._nt_open(
                h, parts[-1], wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
                wapi.FILE_OPEN,
                wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
            )
            if leaf is None:
                raise _err("mcp_config_untrusted")
            desc = real.describe(leaf)
            if desc.is_reparse or desc.is_dir or (desc.owner or "").upper() != sid.upper() or not win32_paths.user_only_dacl(desc.dacl, sid):
                raise _err("mcp_config_untrusted")
            if real.links(leaf) != 1:
                raise _err("mcp_config_untrusted")
            return real.read_handle_bounded(leaf, _MAX_VERIFY_BYTES, strict_limit=True)
        except c.RouteError:
            raise
        except (win32_paths.Win32Refused, OSError):
            raise _err("mcp_config_untrusted") from None
        finally:
            _win32_release_all(real, leaf, h)

    if not _is_native_posix():
        raise _err("mcp_config_platform_unsupported")
    if _has_bad_chars(config_path) or not os.path.isabs(config_path) or ".." in config_path.split("/"):
        raise _err("mcp_config_path_invalid")
    run_dir = os.path.normpath(run_dir)  # O_NOFOLLOW follows a link spelled "link/."
    open_dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(run_dir, open_dir_flags)
    except OSError:
        raise _err("mcp_config_untrusted") from None
    try:
        dir_st = os.fstat(dir_fd)
        if not stat.S_ISDIR(dir_st.st_mode) or dir_st.st_uid != os.geteuid() or (dir_st.st_mode & 0o077) != 0:
            raise _err("mcp_config_untrusted")
        # O_NONBLOCK: opening a FIFO put in the file's place returns at once instead of waiting for a writer.
        file_flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        file_fd = os.open(file_name, file_flags, dir_fd=dir_fd)
        try:
            st = os.fstat(file_fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != os.geteuid()
                or (st.st_mode & 0o077) != 0
                or st.st_nlink != 1
                or st.st_size > _MAX_VERIFY_BYTES
            ):
                raise _err("mcp_config_untrusted")
            data = b""
            while len(data) <= _MAX_VERIFY_BYTES and (more := os.read(file_fd, _MAX_VERIFY_BYTES + 1 - len(data))):
                data += more
        finally:
            os.close(file_fd)
        if len(data) > _MAX_VERIFY_BYTES:
            raise _err("mcp_config_untrusted")
        return data
    except c.RouteError:
        raise
    except OSError:
        raise _err("mcp_config_untrusted") from None
    finally:
        os.close(dir_fd)


def _is_ephemeral_dir_path(run_dir: str) -> bool:
    from recursion_core.routes._mcp_inject import _EPHEMERAL_DIR_NAME

    name = os.path.basename(run_dir.rstrip("/\\"))
    return bool(name and _EPHEMERAL_DIR_NAME.fullmatch(name))


def _open_run_dir(path: str, uid: int, *, dir_fd: int | None = None) -> int:
    """Open a run's directory for removal, with the owner access the run may have taken away. Never follows a link."""
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except PermissionError:
        try:
            os.chmod(path, 0o700, dir_fd=dir_fd, follow_symlinks=False)
        except (ValueError, NotImplementedError):  # a link, or a host without this call
            raise PermissionError("mode") from None
        fd = os.open(path, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
            raise PermissionError("owner")
        if (st.st_mode & 0o700) != 0o700:
            os.fchmod(fd, 0o700)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _rmtree_posix_fd(dir_fd: int, *, uid: int, depth: int = 0) -> None:
    if os.listdir not in os.supports_fd:
        return
    try:
        names = os.listdir(dir_fd)
    except OSError:
        return
    for name in names:
        try:
            est = os.lstat(name, dir_fd=dir_fd)
        except OSError:
            continue
        if stat.S_ISDIR(est.st_mode):
            if est.st_uid != uid or depth >= _MAX_CLEANUP_DEPTH:
                continue
            try:
                child_fd = _open_run_dir(name, uid, dir_fd=dir_fd)
            except OSError:
                continue
            try:
                _rmtree_posix_fd(child_fd, uid=uid, depth=depth + 1)
            finally:
                os.close(child_fd)
            try:
                os.rmdir(name, dir_fd=dir_fd)
            except OSError:
                pass
        else:
            try:
                os.unlink(name, dir_fd=dir_fd)
            except OSError:
                pass


def _remove_nt(remove: Callable[[str], None], path: str) -> None:
    """``os.unlink`` or ``os.rmdir``, once more without the read-only attribute, which refuses both."""
    try:
        try:
            remove(path)
        except PermissionError:
            os.chmod(path, stat.S_IWRITE)
            remove(path)
    except OSError:
        pass


def _rmtree_nt(dir_path: str, *, depth: int = 0) -> None:
    if _is_reparse_nt(dir_path):
        return
    try:
        st = os.lstat(dir_path)
    except OSError:
        return
    if not stat.S_ISDIR(st.st_mode):
        return
    try:
        with os.scandir(dir_path) as it:
            entries = list(it)
    except OSError:
        return
    for entry in entries:
        epath = entry.path
        if _is_reparse_nt(epath):
            try:
                if entry.is_dir(follow_symlinks=False):
                    os.rmdir(epath)
                else:
                    os.unlink(epath)
            except OSError:
                pass
            continue
        try:
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError:
            continue
        if is_dir:
            if depth < _MAX_CLEANUP_DEPTH:
                _rmtree_nt(epath, depth=depth + 1)
            _remove_nt(os.rmdir, epath)
        else:
            _remove_nt(os.unlink, epath)


def cleanup_ephemeral_paths(run_dir: str | None, config_path: str | None) -> None:
    """Best-effort deterministic, symlink-safe removal of an ephemeral MCP run directory."""
    if not run_dir and not config_path:
        return
    if _is_native_posix():
        if run_dir:
            run_dir = os.path.normpath(run_dir)  # O_NOFOLLOW follows a link spelled "link/": judge the name itself
            if _is_ephemeral_dir_path(run_dir):
                uid = os.geteuid()
                try:
                    dir_fd = _open_run_dir(run_dir, uid)
                except OSError:
                    return
                try:
                    _rmtree_posix_fd(dir_fd, uid=uid)
                finally:
                    os.close(dir_fd)
                try:
                    os.rmdir(run_dir)
                except OSError:
                    pass
                return
            open_dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            try:
                dir_fd = os.open(run_dir, open_dir_flags)
            except OSError:
                return
            try:
                st = os.fstat(dir_fd)
                if config_path and stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid():
                    try:
                        os.unlink(os.path.basename(config_path), dir_fd=dir_fd)
                    except OSError:
                        pass
            finally:
                os.close(dir_fd)
            try:
                os.rmdir(run_dir)
            except OSError:
                pass
        return
    if not _is_native_win32():
        return
    if run_dir and _is_reparse_nt(run_dir):
        return
    if run_dir and _is_ephemeral_dir_path(run_dir):
        _rmtree_nt(run_dir)
        if not _is_reparse_nt(run_dir):
            _remove_nt(os.rmdir, run_dir)
        return
    if config_path:
        try:
            if not _is_reparse_nt(config_path):
                os.unlink(config_path)
        except OSError:
            pass
    if run_dir:
        try:
            if not _is_reparse_nt(run_dir):
                os.rmdir(run_dir)
        except OSError:
            pass


def _default_gemini_system_settings_paths(parent_env: Any = None) -> tuple[str, ...]:
    """Return host platform default Gemini CLI system override settings paths."""
    if _is_native_win32():
        candidates: list[str] = [os.path.join(r"C:\ProgramData", "gemini-cli", "settings.json")]
        seen = {candidates[0].lower()}
        for source in (parent_env, os.environ):
            if not isinstance(source, Mapping):
                continue
            for key, val in source.items():
                if isinstance(key, str) and key.lower() == "programdata" and isinstance(val, str) and val:
                    path = os.path.join(val, "gemini-cli", "settings.json")
                    if path.lower() not in seen:
                        seen.add(path.lower())
                        candidates.append(path)
        return tuple(candidates)
    if _is_native_posix():
        if sys.platform == "darwin":
            return ("/Library/Application Support/GeminiCli/settings.json",)
        return ("/etc/gemini-cli/settings.json",)
    raise _err("mcp_config_platform_unsupported")


def check_gemini_system_settings_absent(parent_env: Any = None) -> None:
    """Refuse fail-closed if host or operator Gemini CLI system override settings are present."""
    if isinstance(parent_env, Mapping):
        for key, val in parent_env.items():
            if not isinstance(key, str):
                continue
            matched = (
                key.lower() == "gemini_cli_system_settings_path"
                if _is_native_win32()
                else key == "GEMINI_CLI_SYSTEM_SETTINGS_PATH"
            )
            if matched and val not in (None, ""):
                raise _err("mcp_gemini_system_settings_present")
    for path in _default_gemini_system_settings_paths(parent_env):
        try:
            os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError):  # ValueError: a NUL or a lone surrogate, a path nothing can rule out
            raise _err("mcp_gemini_system_settings_present") from None
        raise _err("mcp_gemini_system_settings_present")


def check_grok_home_absent(parent_env: Any = None) -> None:
    """Refuse fail-closed if ``GROK_HOME`` is already set in ``parent_env``."""
    if not isinstance(parent_env, Mapping):
        return
    for key, val in parent_env.items():
        if not isinstance(key, str):
            continue
        matched = key.lower() == "grok_home" if _is_native_win32() else key == "GROK_HOME"
        if matched and val not in (None, ""):
            raise _err("mcp_grok_home_already_set")


def render_grok_mcp_toml(spec: Any) -> bytes:
    """Render pure-ASCII ``$GROK_HOME/config.toml`` declaring ``[mcp_servers.<name>]``."""
    from recursion_core.control.codex_config import toml_string

    name = spec.name
    if type(name) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
        raise _err("mcp_grok_toml_invalid_key")
    keys = tuple(spec.env)
    if any(type(key) is not str or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", key) for key in keys):
        raise _err("mcp_grok_toml_invalid_key")
    if len(keys) != len(set(keys)):
        raise _err("mcp_grok_toml_invalid_key")
    lines = [
        f"[mcp_servers.{name}]",
        f"command = {toml_string(spec.command)}",
        f"args = [{', '.join(toml_string(a) for a in spec.args)}]",
        "",
        f"[mcp_servers.{name}.env]",
    ]
    for key in sorted(keys):
        lines.append(f"{key} = {toml_string(spec.env[key])}")
    lines.append("")
    return "\n".join(lines).encode("ascii")


def read_verified_ephemeral_json(config_path: object, *, filename: str, prefix: str) -> tuple[str, dict[str, Any]]:
    """Verify path shape, owner-only permissions, and JSON object payload for an ephemeral config."""
    from recursion_core.routes._mcp_inject import _EPHEMERAL_DIR_NAME, validate_socket_path

    checked = validate_socket_path(config_path)
    parts = [p for p in checked.replace("\\", "/").split("/") if p]
    if (
        checked.startswith("\\\\.\\pipe\\")
        or len(parts) < 2
        or parts[-1] != filename
        or not _EPHEMERAL_DIR_NAME.fullmatch(parts[-2])
    ):
        raise _err(f"{prefix}_untrusted_path")
    raw = read_verified_ephemeral_file(checked)
    try:
        parsed = loads_unique(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _err(f"{prefix}_invalid_json") from None
    if not isinstance(parsed, dict):
        raise _err(f"{prefix}_disallowed_keys")
    return checked, parsed


def validate_ephemeral_grok_home(
    grok_home: object, *, expected_socket: str | None = None, expected_extensions: str | None = None,
) -> str:
    """Strictly validate an ephemeral ``GROK_HOME`` directory and its ``config.toml``."""
    from recursion_core.routes._mcp_inject import (
        MCP_SERVER_NAME, _EPHEMERAL_DIR_NAME, _validate_ephemeral_server_env,
        _validate_mcp_args, validate_python_executable, validate_socket_path,
    )

    checked_dir = validate_socket_path(grok_home)
    parts = [p for p in checked_dir.replace("\\", "/").split("/") if p]
    if checked_dir.startswith("\\\\.\\pipe\\") or not parts or not _EPHEMERAL_DIR_NAME.fullmatch(parts[-1]):
        raise _err("mcp_grok_home_untrusted_path")
    raw = read_verified_ephemeral_file(os.path.join(checked_dir, "config.toml"))
    try:
        parsed = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):  # not UTF-8, not TOML, or nested past the recursion limit
        raise _err("mcp_grok_home_invalid_toml") from None
    if not isinstance(parsed, dict) or set(parsed) != {"mcp_servers"}:
        raise _err("mcp_grok_home_disallowed_keys")
    servers = parsed["mcp_servers"]
    if not isinstance(servers, dict) or set(servers) != {MCP_SERVER_NAME}:
        raise _err("mcp_grok_home_disallowed_keys")
    rec = servers[MCP_SERVER_NAME]
    if not isinstance(rec, dict) or set(rec) != {"command", "args", "env"}:
        raise _err("mcp_grok_home_disallowed_keys")
    validate_python_executable(rec["command"])
    sock = _validate_mcp_args(rec["args"], expected_dir=checked_dir, label="mcp_grok_home_invalid_command")
    if expected_socket is not None and sock != expected_socket:
        raise _err("mcp_grok_home_socket_mismatch")
    _validate_ephemeral_server_env(
        rec["env"], sock, label="mcp_grok_home_invalid_env",
        expected_extensions=expected_extensions, expected_dir=checked_dir,
    )
    return checked_dir
