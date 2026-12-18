"""Path normalization and symlink-refusing helpers for ``setup.observe``."""

from __future__ import annotations

import errno
import os
import stat


def has_dot_part(path: str, os_mod=os) -> bool:
    """True when ``path`` holds a '.' or '..' segment after Windows separator folding."""

    return any(part in {".", ".."} for part in os_mod.path.normcase(path).split(os_mod.sep))


def same_norm_path(left: str, right: str, os_mod=os) -> bool:
    """True when two paths match after normalization and platform case folding."""

    return os_mod.path.normcase(os_mod.path.normpath(left)) == os_mod.path.normcase(os_mod.path.normpath(right))


def text_under(path: str, root: str, os_mod=os) -> bool:
    """Lexical containment check normalized for platform case and alternate separators."""

    if type(path) is not str or type(root) is not str or not root:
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

    norm_path = os_mod.path.abspath(path)
    if base is not None and text_under(norm_path, os_mod.path.abspath(base), os_mod):
        norm_base = os_mod.path.abspath(base)
        current = os_mod.path.realpath(norm_base)
        rel = os_mod.path.relpath(norm_path, norm_base)
        parts = [] if rel == "." else [part for part in rel.split(os_mod.sep) if part]
    else:
        drive, rest = os_mod.path.splitdrive(norm_path)
        current = drive + os_mod.sep
        parts = [part for part in rest.split(os_mod.sep) if part]
    for part in parts:
        current = os_mod.path.join(current, part)
        if os_mod.path.islink(current):
            raise OSError(errno.ELOOP, "link", current)
        if not os_mod.path.lexists(current):
            return
