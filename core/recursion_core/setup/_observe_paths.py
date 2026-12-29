"""Path normalization and symlink-refusing helpers for ``setup.observe``."""

from __future__ import annotations

import errno
import os
import stat
import sys

_DARWIN_SYSTEM_ALIASES = frozenset({"/tmp", "/var", "/etc"})


def _is_darwin() -> bool:
    return sys.platform == "darwin"


def _trusted_root_dir(info: os.stat_result) -> bool:
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == 0
        and (not (info.st_mode & 0o022) or bool(info.st_mode & stat.S_ISVTX))
    )


def _darwin_system_alias(current: str, os_mod) -> str | None:
    """Resolve macOS root-owned ``/tmp``, ``/var``, ``/etc`` aliases to ``/private/...``."""

    if not _is_darwin() or os_mod.sep != "/" or current not in _DARWIN_SYSTEM_ALIASES:
        return None
    canonical = "/private" + current
    expected_targets = ("private" + current, canonical)
    try:
        link_info = os_mod.lstat(current)
        if not stat.S_ISLNK(link_info.st_mode) or link_info.st_uid != 0:
            return None
        if os_mod.readlink(current) not in expected_targets:
            return None
        priv_info = os_mod.lstat("/private")
        dest_info = os_mod.lstat(canonical)
    except (OSError, AttributeError):
        return None
    if not (_trusted_root_dir(priv_info) and _trusted_root_dir(dest_info)):
        return None
    return canonical


def _separators(path: str, os_mod) -> str:
    altsep = getattr(os_mod, "altsep", None)
    return path.replace(altsep, os_mod.sep) if altsep else path


def has_dot_part(path: str, os_mod=os) -> bool:
    """True when ``path`` holds a '.' or '..' segment after Windows separator folding."""

    if type(path) is not str:
        return True
    folded = _separators(os_mod.path.normcase(path), os_mod)
    return any(part in {".", ".."} for part in folded.split(os_mod.sep))


def same_norm_path(left: str, right: str, os_mod=os) -> bool:
    """True when two paths match after normalization and platform case folding."""

    return os_mod.path.normcase(os_mod.path.normpath(left)) == os_mod.path.normcase(os_mod.path.normpath(right))


def text_under(path: str, root: str, os_mod=os) -> bool:
    """Lexical containment check normalized for platform case and alternate separators."""

    if (type(path) is not str or type(root) is not str or not path or not root
            or "\x00" in path or "\x00" in root):
        return False
    norm_path = os_mod.path.normcase(os_mod.path.normpath(path))
    norm_root = os_mod.path.normcase(os_mod.path.normpath(root))
    return norm_path == norm_root or norm_path.startswith(norm_root.rstrip(os_mod.sep) + os_mod.sep)


def refuse_unless_dir(path: str, info: os.stat_result, *, cause: BaseException | None = None) -> None:
    if stat.S_ISLNK(info.st_mode):
        raise OSError(errno.ELOOP, "link", path) from cause
    if not stat.S_ISDIR(info.st_mode):
        raise NotADirectoryError(errno.ENOTDIR, "not a directory", path) from cause


def real_dir(path: str, os_mod=os) -> bool:
    return os_mod.path.isdir(path) and not os_mod.path.islink(path)


def refuse_linked_component(path: str, *, base: str | None = None, os_mod=os) -> None:
    """Refuse when any existing component of ``path`` below ``base`` is a symlink."""

    # Only normalize the prefix before the first parent step. A link in that
    # prefix must be checked before ".." can remove it from the walk.
    drive, rest = os_mod.path.splitdrive(_separators(path, os_mod))
    raw = rest.split(os_mod.sep)
    tail = []
    if ".." in raw:
        index = raw.index("..")
        prefix = os_mod.sep.join(raw[:index])
        path = drive + (prefix or (os_mod.sep if rest.startswith(os_mod.sep) else "."))
        tail = raw[index:]
    norm_path = os_mod.path.abspath(path)
    anchor_base = None
    if base is not None:
        norm_base = os_mod.path.abspath(base)
        real_base = os_mod.path.realpath(norm_base)
        if text_under(norm_path, norm_base, os_mod):
            anchor_base = norm_base
        elif text_under(norm_path, real_base, os_mod):
            anchor_base = real_base
    if anchor_base is not None:
        current = real_base
        rel = os_mod.path.relpath(norm_path, anchor_base)
        parts = [] if rel == "." else [part for part in rel.split(os_mod.sep) if part]
    else:
        drive, rest = os_mod.path.splitdrive(norm_path)
        current = drive + os_mod.sep
        parts = [part for part in rest.split(os_mod.sep) if part]
    for part in parts + tail:
        if part in ("", "."):
            continue
        if part == "..":
            current = os_mod.path.dirname(current)
            continue
        current = os_mod.path.join(current, part)
        if os_mod.path.islink(current):
            alias = _darwin_system_alias(current, os_mod)
            if alias is not None:
                current = alias
                continue
            raise OSError(errno.ELOOP, "link", current)
        if not tail and not os_mod.path.lexists(current):
            return
