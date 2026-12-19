"""Owner-only local endpoint descriptor I/O, DACL/POSIX checks, and exclusive locking.

Split from ``daemon/_local_transport.py`` to keep both modules concise and readable while
sharing zero-TOCTOU Win32 handle-walk DACL verification and POSIX ``O_NOFOLLOW`` + ``dir_fd``
checks across ``LocalControlServer``, ``LocalControlClient``, ``CheckedLocalControlAPI``,
and ``CrossOSEventStore``.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import os
import re
import secrets
import socket
import stat
import sys
import threading
from typing import Any

from recursion_core.control._integrity import loads as _strict_loads
from recursion_core.control_transport.errors import (
    InsecureSocketPath, PlatformNotSupported, RemoteBindRefused, TransportRefused,
)
from recursion_core.control_transport.unix import DEFAULT_SOCKET_NAME, _check_socket_ancestors, _is_bare_ipv6, _is_host

try:
    import fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]

ENDPOINT_FILE = "control.endpoint.json"
ENDPOINT_VERSION = 1
TRANSPORT_UNIX = "unix"
TRANSPORT_LOOPBACK_AUTH = "loopback_auth"
MAX_ENDPOINT_FILE_BYTES = 4096

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX_CHARS = frozenset("0123456789abcdef")
AUTH_CLIENT_DOMAIN = b"recursion-lct-v1:client:"
AUTH_SERVER_DOMAIN = b"recursion-lct-v1:server:"


def is_lower_hex(value: object, length: int) -> bool:
    return type(value) is str and len(value) == length and all(c in _HEX_CHARS for c in value)


def auth_proof(token_bytes: bytes, domain: bytes, nonce: str) -> str:
    return hmac.new(token_bytes, domain + nonce.encode("ascii"), hashlib.sha256).hexdigest()
_URL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_HOST_PORT = re.compile(r"^\[?[^/\\:]*\]?:\d+$")
_WIN_ABS = re.compile(r"^[A-Za-z]:[\\/]")
_ENDPOINT_KEYS = frozenset({"v", "transport", "host", "port", "token", "pid", "started_ns"})


def is_native_win32() -> bool:
    return (
        sys.platform == "win32"
        and os.name == "nt"
        and os.path.__name__ == "ntpath"
        and hasattr(sys, "getwindowsversion")
    )


def has_unix_transport() -> bool:
    return os.name != "nt" and fcntl is not None and hasattr(os, "geteuid") and hasattr(socket, "AF_UNIX")


def select_transport_kind(transport: str = "auto", *, platform: str | None = None) -> str:
    """Choose ``"unix"`` (POSIX AF_UNIX) or ``"loopback_auth"`` (authenticated 127.0.0.1)."""
    if transport in (TRANSPORT_UNIX, TRANSPORT_LOOPBACK_AUTH):
        return transport
    if transport != "auto":
        raise ValueError(f"unknown local transport kind: {transport!r}")
    if platform is not None:
        low = platform.strip().lower()
        if low.startswith("win") or low == "cygwin":
            return TRANSPORT_LOOPBACK_AUTH
        return TRANSPORT_UNIX if has_unix_transport() else TRANSPORT_LOOPBACK_AUTH
    return TRANSPORT_UNIX if has_unix_transport() else TRANSPORT_LOOPBACK_AUTH


def validate_single_name(name: object) -> str:
    if not isinstance(name, str) or not name or name in (".", "..") or any(c in name for c in "/\\\x00"):
        raise InsecureSocketPath("endpoint name must be a single safe path component")
    return name


def validate_local_path(raw: object, *, label: str = "path") -> str:
    if isinstance(raw, (tuple, list, int, bool)):
        raise RemoteBindRefused(f"remote_bind_refused: {type(raw).__name__} is a network address, not a local {label}")
    if isinstance(raw, os.PathLike):
        raw = os.fspath(raw)
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InsecureSocketPath(f"local {label} is not UTF-8") from exc
    if not isinstance(raw, str):
        raise RemoteBindRefused(f"remote_bind_refused: {type(raw).__name__} is not a local {label}")
    if _URL_SCHEME.match(raw):
        raise RemoteBindRefused(f"remote_bind_refused: URL address refused for local {label}")
    if (raw.startswith("\\\\") and not raw.startswith("\\\\?\\")) or raw.upper().startswith("\\\\?\\UNC\\"):
        raise RemoteBindRefused(f"remote_bind_refused: UNC network path refused for local {label}")
    if not _WIN_ABS.match(raw) and (_HOST_PORT.match(raw) or _is_host(raw) or _is_bare_ipv6(raw)):
        raise RemoteBindRefused(f"remote_bind_refused: network address refused for local {label}")
    if not raw or "\x00" in raw:
        raise InsecureSocketPath(f"local {label} must be non-empty and contain no NUL bytes")
    if not (os.path.isabs(raw) or _WIN_ABS.match(raw) or raw.startswith("\\\\?\\")):
        raise InsecureSocketPath(f"local {label} must be absolute")
    return raw


def local_endpoint_path(
    directory: str | os.PathLike[str],
    *,
    transport: str = "auto",
    name: str | None = None,
    platform: str | None = None,
) -> str:
    """Return the canonical local endpoint path inside ``directory`` for the selected transport."""
    base = validate_local_path(directory, label="directory")
    kind = select_transport_kind(transport, platform=platform)
    leaf = validate_single_name((DEFAULT_SOCKET_NAME if kind == TRANSPORT_UNIX else ENDPOINT_FILE) if name is None else name)
    return os.path.join(base, leaf)


def parse_endpoint_payload(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_ENDPOINT_FILE_BYTES:
        raise InsecureSocketPath("endpoint descriptor exceeds size limit")
    try:
        doc = _strict_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise InsecureSocketPath(f"endpoint descriptor is not strict JSON: {type(exc).__name__}") from None
    if not isinstance(doc, dict) or set(doc) != _ENDPOINT_KEYS:
        raise InsecureSocketPath("endpoint descriptor has invalid fields")
    if type(doc["v"]) is not int or doc["v"] != ENDPOINT_VERSION:
        raise InsecureSocketPath("endpoint descriptor version unsupported")
    if doc["transport"] != TRANSPORT_LOOPBACK_AUTH:
        raise InsecureSocketPath("endpoint descriptor transport invalid")
    if doc["host"] != "127.0.0.1":
        raise RemoteBindRefused("remote_bind_refused: endpoint host must be 127.0.0.1")
    port = doc["port"]
    if type(port) is not int or not (1 <= port <= 65535):
        raise InsecureSocketPath("endpoint descriptor port invalid")
    token = doc["token"]
    if type(token) is not str or _HEX64.fullmatch(token) is None:
        raise InsecureSocketPath("endpoint descriptor token invalid")
    if type(doc["pid"]) is not int or doc["pid"] <= 0:
        raise InsecureSocketPath("endpoint descriptor pid invalid")
    if type(doc["started_ns"]) is not int or doc["started_ns"] <= 0:
        raise InsecureSocketPath("endpoint descriptor started_ns invalid")
    return doc


def _read_bounded_fd(fd: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total <= MAX_ENDPOINT_FILE_BYTES:
        chunk = os.read(fd, MAX_ENDPOINT_FILE_BYTES + 1 - total)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _write_all_fd(fd: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        view = view[written:]
    os.fsync(fd)


# -- Win32 handle-walk DACL helpers (lazy import; never loads DLLs on POSIX) --------------------------

_TOKEN_OWNER_LOCK = threading.Lock()
_PROCESS_TOKEN_OWNER_SID: str | None = None
_TOKEN_OWNER_CLASS = 4  # Win32 TOKEN_INFORMATION_CLASS.TokenOwner


def _process_token_owner_sid() -> str | None:
    """Return this Windows process token's default object owner SID (``TokenOwner``).

    On standard non-admin tokens this equals ``TokenUser``. On elevated Administrator tokens
    (such as Windows CI runners), Windows assigns newly created files/dirs (``os.mkdir``,
    ``sqlite3.connect``) ``TokenOwner`` (``S-1-5-32-544``) instead of ``TokenUser``.
    """
    global _PROCESS_TOKEN_OWNER_SID
    with _TOKEN_OWNER_LOCK:
        if _PROCESS_TOKEN_OWNER_SID is not None:
            return _PROCESS_TOKEN_OWNER_SID
    if not is_native_win32():
        return None
    import ctypes
    from ctypes import wintypes
    from recursion_core.win32 import _api as wapi

    class _TokenOwner(ctypes.Structure):
        _fields_ = [("Owner", ctypes.c_void_p)]

    tok = wintypes.HANDLE()
    if not wapi._advapi32.OpenProcessToken(wapi._kernel32.GetCurrentProcess(), wapi.TOKEN_QUERY, ctypes.byref(tok)):
        return None
    try:
        needed = wintypes.DWORD(0)
        wapi._advapi32.GetTokenInformation(tok, _TOKEN_OWNER_CLASS, None, 0, ctypes.byref(needed))
        if ctypes.get_last_error() != wapi.ERROR_INSUFFICIENT_BUFFER or not needed.value:
            return None
        buf = ctypes.create_string_buffer(needed.value)
        if not wapi._advapi32.GetTokenInformation(tok, _TOKEN_OWNER_CLASS, buf, needed.value, ctypes.byref(needed)):
            return None
        sid = wapi._sid_string(_TokenOwner.from_buffer(buf).Owner)
    except OSError:
        return None
    finally:
        wapi._release(tok)
    with _TOKEN_OWNER_LOCK:
        _PROCESS_TOKEN_OWNER_SID = sid
    return sid


def win32_allowed_owners(real: Any, user_sid: str, *, is_native: bool) -> frozenset[str]:
    """Owner SIDs belonging to this Windows process token (``TokenUser`` plus ``TokenOwner``).

    Note: folders/files created while elevated keep ``TokenOwner`` (``S-1-5-32-544``); a later
    non-elevated run under the same user will see ``owner_mismatch`` (availability only, never
    a security weakening).
    """
    from recursion_core.win32 import paths as wpaths

    owners = {wpaths._sid_key(user_sid)}
    owner_fn = getattr(real, "current_owner_sid", None)
    if callable(owner_fn):
        extra = owner_fn()
        if isinstance(extra, str) and extra:
            owners.add(wpaths._sid_key(extra))
    elif is_native:
        extra = _process_token_owner_sid()
        if extra:
            owners.add(wpaths._sid_key(extra))
    return frozenset(owners)


def win32_check_or_repair_owned(
    real: Any,
    handle: object,
    user_sid: str,
    allowed_owners: frozenset[str],
    sddl: str,
    *,
    seen: Any = None,
    repair: bool = False,
) -> None:
    """Verify (and optionally DACL-repair) an opened Win32 object for this token's user.

    Foreign owners outside ``allowed_owners`` are refused ``owner_mismatch`` without any security
    write. The DACL is ALWAYS required to be strict single-ACE protected ``user_sid`` full access.
    """
    from recursion_core.win32 import paths as wpaths

    if seen is None:
        seen = real.describe(handle)
    if seen.is_reparse:
        raise wpaths.Win32Refused("reparse_point")
    if wpaths._sid_key(seen.owner) not in allowed_owners:
        raise wpaths.Win32Refused("owner_mismatch")
    if wpaths.user_only_dacl(seen.dacl, user_sid):
        return
    if not repair:
        raise wpaths.Win32Refused("dacl_refused")
    real.apply_handle(handle, sddl)
    seen = real.describe(handle)
    if seen.is_reparse:
        raise wpaths.Win32Refused("reparse_point")
    if wpaths._sid_key(seen.owner) not in allowed_owners:
        raise wpaths.Win32Refused("owner_mismatch")
    if not wpaths.user_only_dacl(seen.dacl, user_sid):
        raise wpaths.Win32Refused("dacl_refused")


def _win32_real_api(api: object | None):
    from recursion_core.win32 import paths as wpaths

    if api is not None:
        return api, wpaths, False
    if not is_native_win32():
        raise PlatformNotSupported(
            "platform_unsupported: owner-only DACL or POSIX uid verification is unavailable on this host"
        )
    from recursion_core.win32 import _api as wapi

    return wapi.Api(), wpaths, True


def win32_open_verified_dir(
    directory: str, *, create: bool, repair: bool, api: object | None = None,
) -> tuple[Any, object, str, str, bool]:
    real, wpaths, is_native = _win32_real_api(api)
    try:
        sid = real.current_user_sid()
        allowed_owners = win32_allowed_owners(real, sid, is_native=is_native)
        sddl = wpaths.protected_sddl(sid)
        root, names = wpaths.split_root(wpaths.normalize_windows_path(directory))
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_dir_refused:{exc.reason}") from None
    if not names:
        raise InsecureSocketPath("cannot use a drive root as a control endpoint directory")

    probe_fn = getattr(real, "probe_attributes", None)
    folder_probe = probe_fn if callable(probe_fn) else real.describe
    walk_fn = getattr(real, "open_dir_attr", None)
    walk_open = walk_fn if callable(walk_fn) else real.open_dir
    root_fn = getattr(real, "open_root_attr", None)
    root_open = root_fn if callable(root_fn) else real.open_root
    try:
        handle = root_open(root)
    except OSError as exc:
        raise InsecureSocketPath(f"directory_unavailable:{type(exc).__name__}") from None
    try:
        seen = folder_probe(handle)
        if seen.is_reparse:
            raise InsecureSocketPath("reparse_point")
        if not seen.is_dir:
            raise InsecureSocketPath("not_a_directory")
        for part in names[:-1]:
            child = walk_open(handle, part)
            real.release_handle(handle)
            handle = child
            if handle is None:
                raise InsecureSocketPath("endpoint_dir_missing")
            seen = folder_probe(handle)
            if seen.is_reparse:
                raise InsecureSocketPath("reparse_point")
            if not seen.is_dir:
                raise InsecureSocketPath("not_a_directory")
        parent, handle = handle, None
        try:
            handle = real.open_dir(parent, names[-1])
            if handle is None:
                if not create:
                    raise InsecureSocketPath("endpoint_dir_missing")
                try:
                    handle = real.create_dir(parent, names[-1], sddl)
                except FileExistsError:
                    handle = real.open_dir(parent, names[-1])
                if handle is None:
                    raise InsecureSocketPath("endpoint_dir_missing")
        finally:
            real.release_handle(parent)
        seen = real.describe(handle)
        if seen.is_reparse:
            raise InsecureSocketPath("reparse_point")
        if not seen.is_dir:
            raise InsecureSocketPath("not_a_directory")
        if (seen.owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if not real.local_volume(handle):
            raise InsecureSocketPath("volume_not_local")
        win32_check_or_repair_owned(real, handle, sid, allowed_owners, sddl, seen=seen, repair=repair)
        held, handle = handle, None
        return real, held, sid, sddl, is_native
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_dir_refused:{exc.reason}") from None
    except OSError as exc:
        raise InsecureSocketPath(f"directory_unavailable:{type(exc).__name__}") from None
    finally:
        if handle is not None:
            real.release_handle(handle)


def win32_read_verified_endpoint(
    path: str, *, api: object | None = None,
) -> tuple[dict[str, Any], tuple[int, int]]:
    directory, leaf = os.path.dirname(path), validate_single_name(os.path.basename(path))
    real, dir_h, sid, _sddl, is_native = win32_open_verified_dir(directory, create=False, repair=False, api=api)
    from recursion_core.win32 import paths as wpaths

    allowed_owners = win32_allowed_owners(real, sid, is_native=is_native)
    file_h: object | None = None
    try:
        if not is_native:
            raise PlatformNotSupported("platform_unsupported: injected fake Win32 backend cannot read OS file bytes")
        import msvcrt
        from recursion_core.win32 import _api as wapi

        status, fh = wapi._nt_open(
            dir_h, leaf,
            wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
            wapi.FILE_OPEN,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
            share=wapi.FILE_SHARE_ALL,
        )
        if fh is None:
            if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
                raise InsecureSocketPath("endpoint_missing")
            if status == wapi.STATUS_FILE_IS_A_DIRECTORY:
                raise InsecureSocketPath("endpoint_not_a_file")
            raise InsecureSocketPath(f"endpoint_open_failed:0x{status:08X}")
        file_h = fh
        seen = real.describe(file_h)
        if seen.is_reparse:
            raise InsecureSocketPath("reparse_point")
        if seen.is_dir:
            raise InsecureSocketPath("endpoint_not_a_file")
        if (seen.owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if real.links(file_h) != 1:
            raise InsecureSocketPath("hard_linked")
        if not real.local_volume(file_h):
            raise InsecureSocketPath("volume_not_local")
        if not wpaths.user_only_dacl(seen.dacl, sid):
            raise InsecureSocketPath("dacl_refused")
        fd = msvcrt.open_osfhandle(file_h, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        file_h = None
        try:
            st = os.fstat(fd)
            raw = _read_bounded_fd(fd)
        finally:
            os.close(fd)
        return parse_endpoint_payload(raw), (st.st_dev, st.st_ino)
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_endpoint_refused:{exc.reason}") from None
    except OSError as exc:
        raise InsecureSocketPath(f"endpoint_unreadable:{type(exc).__name__}") from None
    finally:
        if file_h is not None:
            real.release_handle(file_h)
        real.release_handle(dir_h)


def win32_write_endpoint(
    directory: str, leaf: str, payload: bytes, *, api: object | None = None,
) -> tuple[int, int]:
    real, dir_h, _sid, sddl, is_native = win32_open_verified_dir(directory, create=True, repair=True, api=api)
    if not is_native:
        real.release_handle(dir_h)
        raise PlatformNotSupported("platform_unsupported: native Win32 required to publish endpoint file")
    import msvcrt
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32 import paths as wpaths

    tmp_name = f".{leaf}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    tmp_path, final_path = os.path.join(directory, tmp_name), os.path.join(directory, leaf)
    fh: int | None = None
    created_tmp = False
    try:
        sd = wapi._sddl_to_sd(sddl)
        try:
            status, fh = wapi._nt_open(
                dir_h, tmp_name,
                wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | 0x40000000 | wapi.SYNCHRONIZE,
                wapi.FILE_CREATE,
                wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
                sd=sd, attributes=wapi.FILE_ATTRIBUTE_NORMAL, share=wapi.FILE_SHARE_ALL,
            )
        finally:
            wapi._kernel32.LocalFree(sd)
        if fh is None:
            raise InsecureSocketPath(f"endpoint_write_failed:0x{status:08X}")
        created_tmp = True
        fd = msvcrt.open_osfhandle(fh, os.O_WRONLY | getattr(os, "O_BINARY", 0))
        fh = None
        try:
            _write_all_fd(fd, payload)
            st = os.fstat(fd)
            ident = (st.st_dev, st.st_ino)
        finally:
            os.close(fd)
        os.replace(tmp_path, final_path)
        created_tmp = False
        return ident
    except wpaths.Win32Refused as exc:
        if fh is not None:
            real.release_handle(fh)
        if created_tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
        raise InsecureSocketPath(f"win32_endpoint_refused:{exc.reason}") from None
    except OSError as exc:
        if fh is not None:
            real.release_handle(fh)
        if created_tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
        raise InsecureSocketPath(f"endpoint_write_failed:{type(exc).__name__}") from None
    except BaseException:
        if fh is not None:
            real.release_handle(fh)
        if created_tmp:
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
        raise
    finally:
        real.release_handle(dir_h)


def win32_unlink_owned_file(
    directory: str,
    leaf: str,
    expected_ident: tuple[int, int],
    *,
    expected_payload: bytes | None = None,
    api: object | None = None,
) -> bool:
    """Remove ``directory/leaf`` on native Win32 ONLY when owner, DACL, inode, and payload match."""
    leaf = validate_single_name(leaf)
    try:
        real, dir_h, sid, _sddl, is_native = win32_open_verified_dir(directory, create=False, repair=False, api=api)
    except TransportRefused:
        return False
    if not is_native:
        real.release_handle(dir_h)
        return False
    import msvcrt
    from recursion_core.win32 import _api as wapi
    from recursion_core.win32 import paths as wpaths

    allowed_owners = win32_allowed_owners(real, sid, is_native=True)
    file_h: object | None = None
    try:
        _status, fh = wapi._nt_open(
            dir_h, leaf,
            wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
            wapi.FILE_OPEN,
            wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
            share=wapi.FILE_SHARE_ALL,
        )
        if fh is None:
            return False
        file_h = fh
        seen = real.describe(file_h)
        if (
            seen.is_reparse
            or seen.is_dir
            or (seen.owner or "").upper() not in allowed_owners
            or real.links(file_h) != 1
            or not real.local_volume(file_h)
            or not wpaths.user_only_dacl(seen.dacl, sid)
        ):
            return False
        fd = msvcrt.open_osfhandle(file_h, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        file_h = None
        try:
            st = os.fstat(fd)
            raw = _read_bounded_fd(fd)
        finally:
            os.close(fd)
        if (st.st_dev, st.st_ino) != expected_ident:
            return False
        if expected_payload is not None and not hmac.compare_digest(raw, expected_payload):
            return False
        os.unlink(os.path.join(directory, leaf))
        return True
    except (wpaths.Win32Refused, OSError):
        return False
    finally:
        if file_h is not None:
            real.release_handle(file_h)
        real.release_handle(dir_h)


def win32_acquire_endpoint_lock(
    directory: str, lock_leaf: str, *, api: object | None = None,
) -> tuple[Any, object]:
    real, dir_h, sid, sddl, is_native = win32_open_verified_dir(directory, create=True, repair=True, api=api)
    from recursion_core.win32 import paths as wpaths

    allowed_owners = win32_allowed_owners(real, sid, is_native=is_native)
    opened: object | None = None
    try:
        try:
            opened = real.open_lock(dir_h, lock_leaf, sddl)
        finally:
            real.release_handle(dir_h)
        seen = real.describe(opened)
        if seen.is_reparse:
            raise InsecureSocketPath("reparse_point")
        if seen.is_dir:
            raise InsecureSocketPath("lock_is_directory")
        if (seen.owner or "").upper() not in allowed_owners:
            raise InsecureSocketPath("owner_mismatch")
        if real.links(opened) != 1:
            raise InsecureSocketPath("lock_hard_linked")
        if not real.local_volume(opened):
            raise InsecureSocketPath("volume_not_local")
        win32_check_or_repair_owned(real, opened, sid, allowed_owners, sddl, seen=seen, repair=True)
        try:
            held = real.lock(opened)
        except wpaths.SharingViolation:
            raise InsecureSocketPath("endpoint lock is held: another server is starting or live") from None
        return real, held
    except wpaths.Win32Refused as exc:
        raise InsecureSocketPath(f"win32_lock_refused:{exc.reason}") from None
    except OSError as exc:
        raise InsecureSocketPath(f"endpoint_lock_failed:{type(exc).__name__}") from None
    finally:
        if opened is not None:
            real.release_handle(opened)


# -- POSIX owner-only helpers for loopback_auth and Unix endpoint verification ------------------------

def posix_open_verified_dir(directory: str, *, create: bool) -> int:
    if not hasattr(os, "geteuid") or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NOFOLLOW"):
        raise PlatformNotSupported(
            "platform_unsupported: owner-only DACL or POSIX uid verification is unavailable on this host"
        )
    _check_socket_ancestors(directory)
    if create:
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise InsecureSocketPath(f"endpoint_dir_unavailable:{type(exc).__name__}") from None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(directory, flags)
    except FileNotFoundError:
        raise InsecureSocketPath("endpoint_dir_missing") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise InsecureSocketPath("endpoint_dir_symlink") from None
        raise InsecureSocketPath(f"endpoint_dir_unavailable:{type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISDIR(st.st_mode):
            raise InsecureSocketPath("endpoint_dir_not_a_directory")
        if st.st_uid != os.geteuid():
            raise InsecureSocketPath("endpoint_dir_foreign_owner")
        if st.st_mode & 0o077:
            raise InsecureSocketPath(f"endpoint_dir_mode:{stat.S_IMODE(st.st_mode):04o}")
        return fd
    except BaseException:
        os.close(fd)
        raise


def posix_read_verified_endpoint(path: str) -> tuple[dict[str, Any], tuple[int, int]]:
    directory, leaf = os.path.dirname(path), validate_single_name(os.path.basename(path))
    dir_fd = posix_open_verified_dir(directory, create=False)
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(leaf, flags, dir_fd=dir_fd)
        except FileNotFoundError:
            raise InsecureSocketPath("endpoint_missing") from None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise InsecureSocketPath("endpoint_symlink") from None
            raise InsecureSocketPath(f"endpoint_unreadable:{type(exc).__name__}") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise InsecureSocketPath("endpoint_not_a_file")
            if st.st_uid != os.geteuid():
                raise InsecureSocketPath("endpoint_foreign_owner")
            if st.st_mode & 0o077:
                raise InsecureSocketPath(f"endpoint_mode:{stat.S_IMODE(st.st_mode):04o}")
            if st.st_nlink != 1:
                raise InsecureSocketPath("endpoint_hard_linked")
            return parse_endpoint_payload(_read_bounded_fd(fd)), (st.st_dev, st.st_ino)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)


def posix_write_endpoint(directory: str, leaf: str, payload: bytes) -> tuple[int, int]:
    dir_fd = posix_open_verified_dir(directory, create=True)
    tmp_name = f".{leaf}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    created = False
    try:
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
        created = True
        try:
            os.fchmod(fd, 0o600)
            _write_all_fd(fd, payload)
            st = os.fstat(fd)
            ident = (st.st_dev, st.st_ino)
        finally:
            os.close(fd)
        os.replace(tmp_name, leaf, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        created = False
        with contextlib.suppress(OSError):
            os.fsync(dir_fd)
        return ident
    except BaseException:
        if created:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
        raise
    finally:
        os.close(dir_fd)


def posix_acquire_endpoint_lock(directory: str, lock_leaf: str) -> int:
    if fcntl is None:
        raise PlatformNotSupported("platform_unsupported: fcntl.flock unavailable")
    dir_fd = posix_open_verified_dir(directory, create=True)
    try:
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(lock_leaf, flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            raise InsecureSocketPath(f"endpoint_lock_failed:{type(exc).__name__}") from None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                raise InsecureSocketPath("endpoint_lock_not_ours")
            if st.st_mode & 0o077:
                os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise InsecureSocketPath("endpoint lock is held: another server is starting or live") from None
            return fd
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(dir_fd)


def _check_unix_endpoint(path: str) -> dict[str, Any]:
    if not has_unix_transport():
        raise PlatformNotSupported("platform_unsupported: AF_UNIX transport requires POSIX")
    directory, leaf = os.path.dirname(path), validate_single_name(os.path.basename(path))
    dir_fd = posix_open_verified_dir(directory, create=False)
    try:
        try:
            st = os.lstat(leaf, dir_fd=dir_fd)
        except FileNotFoundError:
            raise InsecureSocketPath("socket_missing") from None
        except OSError as exc:
            raise InsecureSocketPath(f"socket_unreadable:{type(exc).__name__}") from None
        if not stat.S_ISSOCK(st.st_mode):
            raise InsecureSocketPath("socket_not_a_socket")
        if st.st_uid != os.geteuid():
            raise InsecureSocketPath("socket_foreign_owner")
        if st.st_mode & 0o077:
            raise InsecureSocketPath(f"socket_mode:{stat.S_IMODE(st.st_mode):04o}")
        return {"transport": TRANSPORT_UNIX, "path": path, "endpoint_identity": (st.st_dev, st.st_ino)}
    finally:
        os.close(dir_fd)


def release_endpoint_locks(posix_fd: int | None, win32_lock: tuple[Any, object] | None) -> None:
    if posix_fd is not None:
        with contextlib.suppress(OSError):
            os.close(posix_fd)
    if win32_lock is not None:
        with contextlib.suppress(OSError):
            win32_lock[0].release_handle(win32_lock[1])


def check_local_endpoint(path: str | os.PathLike[str], *, api: object | None = None) -> dict[str, Any]:
    """Verify an existing local endpoint (AF_UNIX socket or owner-only ``control.endpoint.json``)."""
    validated = validate_local_path(path, label="endpoint path")
    if api is not None or is_native_win32():
        doc, ident = win32_read_verified_endpoint(validated, api=api)
        return {**doc, "path": validated, "endpoint_identity": ident}
    if not hasattr(os, "geteuid"):
        raise PlatformNotSupported(
            "platform_unsupported: owner-only DACL or POSIX uid verification is unavailable on this host"
        )
    try:
        st = os.lstat(validated)
    except FileNotFoundError:
        raise InsecureSocketPath("endpoint_missing") from None
    except OSError as exc:
        raise InsecureSocketPath(f"endpoint_unreadable:{type(exc).__name__}") from None
    if stat.S_ISLNK(st.st_mode):
        raise InsecureSocketPath("endpoint_symlink")
    if stat.S_ISSOCK(st.st_mode):
        return _check_unix_endpoint(validated)
    if stat.S_ISREG(st.st_mode):
        doc, ident = posix_read_verified_endpoint(validated)
        return {**doc, "path": validated, "endpoint_identity": ident}
    raise InsecureSocketPath("endpoint_not_valid")
