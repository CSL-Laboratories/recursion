"""Verified route file reads and operator options for the local daemon."""

_PROCESS_OPTIONS = {
    "pi": ("wrapper",), "hermes": ("wrapper",),
    "cursor": ("wrapper", "pin"), "antigravity": ("antigravity_pin", "pin"),
}


def validate_wiring(configured, factories, fallback_engines, error):
    for engine, entry in configured.items():
        # Malformed fallback data takes precedence even over an unwired primary.
        fallbacks = fallback_engines(entry["route"])
        if engine not in factories:
            raise error(f"engine_not_wired:{engine}")
        for name in fallbacks:
            if name not in factories:
                raise error(f"engine_not_wired:{name}")


def process_options(engine, entry, entry_option):
    options = {"binary": entry["binary"]} if entry.get("binary") else {}
    keys = _PROCESS_OPTIONS.get(engine)
    if entry and keys and (value := entry_option(entry, *keys)) is not None:
        options[keys[-1]] = value
    return options


def _read_bounded(stream, size, limit):
    if not 0 <= size < limit:
        return stream.read(limit + 1)
    # Reserve only the reported size plus one byte to detect a growing file.
    raw = stream.read(size + 1)
    if len(raw) > size:
        raw += stream.read(limit + 1 - len(raw))
    return raw


def read_posix_routes(path, os, stat, limit, error):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_reparse_tag", 0):
        raise error("routes_not_regular")
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise error("routes_permissions_refused")
    if info.st_size > limit:
        raise error("routes_too_large")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise error("routes_changed")
        raw = _read_bounded(stream, info.st_size, limit)
    if len(raw) > limit:
        raise error("routes_too_large")
    return raw


def read_win32_routes(path, os, limit, error):
    import msvcrt
    from recursion_core.control_transport.errors import InsecureSocketPath, PlatformNotSupported
    from recursion_core.win32 import _api as wapi, paths as wpaths
    from ._local_endpoint import validate_single_name, win32_allowed_owners, win32_open_verified_dir

    full = os.path.abspath(os.fspath(path))
    directory = os.path.dirname(full)
    try:
        leaf = validate_single_name(os.path.basename(full))
        real, dir_h, sid, _sddl, is_native = win32_open_verified_dir(directory, create=False, repair=False)
    except (InsecureSocketPath, PlatformNotSupported, wpaths.Win32Refused) as exc:
        if str(exc) == "endpoint_dir_missing":
            raise error("routes_missing") from None
        raise error("routes_permissions_refused") from None
    allowed_owners = win32_allowed_owners(real, sid, is_native=is_native)
    file_h: object | None = None
    try:
        status, fh = wapi._nt_open(
            dir_h, leaf, wapi.FILE_READ_ATTRIBUTES | wapi.READ_CONTROL | wapi.GENERIC_READ | wapi.SYNCHRONIZE,
            wapi.FILE_OPEN, wapi.FILE_NON_DIRECTORY_FILE | wapi.FILE_SYNCHRONOUS_IO_NONALERT | wapi.FILE_OPEN_REPARSE_POINT,
            share=wapi.FILE_SHARE_ALL)
        if fh is None:
            if status in (wapi.STATUS_OBJECT_NAME_NOT_FOUND, wapi.STATUS_OBJECT_PATH_NOT_FOUND):
                raise error("routes_missing")
            if status == wapi.STATUS_FILE_IS_A_DIRECTORY:
                raise error("routes_not_regular")
            raise error("routes_permissions_refused")
        file_h = fh
        seen = real.describe(file_h)
        if seen.is_reparse:
            raise error("routes_permissions_refused")
        if seen.is_dir:
            raise error("routes_not_regular")
        if ((seen.owner or "").upper() not in allowed_owners or real.links(file_h) != 1
                or not real.local_volume(file_h) or not wpaths.user_only_dacl(seen.dacl, sid)):
            raise error("routes_permissions_refused")
        fd = msvcrt.open_osfhandle(file_h, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        file_h = None
        with os.fdopen(fd, "rb") as stream:
            size = os.fstat(stream.fileno()).st_size
            if size > limit:
                raise error("routes_too_large")
            raw = _read_bounded(stream, size, limit)
        if len(raw) > limit:
            raise error("routes_too_large")
        return raw
    except wpaths.Win32Refused:
        raise error("routes_permissions_refused") from None
    finally:
        if file_h is not None:
            real.release_handle(file_h)
        real.release_handle(dir_h)
