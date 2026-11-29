"""Sign-in paths a setup check must never open.

The list is seeded from the stores the daemon already names
(``daemon.engine_user.SIGNIN_STORES`` and ``subscription_routes.policy.ENGINE_STORE_ENTRIES``)
and from ``~/.claude/.credentials.json``, which that sign-in table leaves unconfirmed.
A path here is a file or a directory prefix.

A path is denied when one of its names is a denied entry or lies inside one, each name of the
path against each name of the entry: the name made absolute, with a leading ``//`` read as ``/``
(POSIX leaves exactly two leading slashes to the system; Linux reads them as one), and the
name with every link resolved (``os.path.realpath``, which reads links and opens no file).
Where the path and a denied entry both exist, the path is also denied when it, or a folder on
its resolved way, is the same file as a denied entry (``st_dev`` and ``st_ino`` from
``os.stat``), so a hard link, or another spelling of the same file, is denied too.
This module reads names, resolved names and file identities. It opens nothing.
"""

from __future__ import annotations

import os

from recursion_core.daemon.engine_user import SIGNIN_STORES
from recursion_core.subscription_routes.policy import ENGINE_STORE_ENTRIES

# Claude Code's credential file is not a confirmed store_path. It is still denied.
_CLAUDE_CREDENTIALS = ".claude/.credentials.json"


def denied_paths(home: str) -> tuple[str, ...]:
    """Absolute paths under ``home`` that a check must not open, in a stable order."""

    if type(home) is not str or not home:
        return ()
    root = _fold(os.path.abspath(home))
    found: list[str] = []
    seen: set[str] = set()

    def add(raw) -> None:
        path = _place(root, raw)
        if path is None:
            return
        path = _fold(path)
        if path in seen:
            return
        seen.add(path)
        found.append(path)

    add(_CLAUDE_CREDENTIALS)
    for entry in ENGINE_STORE_ENTRIES:
        add(entry)
    for row in SIGNIN_STORES.values():
        store = row.get("store_path") if isinstance(row, dict) else None
        add(store)
    return tuple(found)


def is_denied(path, home: str) -> bool:
    """True when ``path`` is a denied path or a file inside a denied directory, however it is spelled."""

    text = _decode(path)
    if text is None or type(home) is not str or not home:
        return False
    try:
        names = _names(text)
    except (TypeError, ValueError, OSError):
        return False
    entries = denied_paths(home)
    for denied in entries:
        try:
            spellings = _names(denied)
        except (TypeError, ValueError, OSError):
            spellings = (denied,)
        for entry in spellings:
            for name in names:
                if _within(name, entry):
                    return True
    return _same_file(names[-1], entries)


def _names(text: str) -> tuple[str, ...]:
    plain = _fold(os.path.abspath(text))
    resolved = _fold(os.path.realpath(text))
    return (plain,) if resolved == plain else (plain, resolved)


def _within(name: str, denied: str) -> bool:
    if name == denied:
        return True
    prefix = denied if denied.endswith(os.sep) else denied + os.sep
    return name.startswith(prefix)


def _fold(text: str) -> str:
    # abspath and realpath fold three or more leading slashes to one; exactly two they keep.
    if text.startswith("//") and not text.startswith("///"):
        return text[1:]
    return text


def _identity(path: str):
    try:
        info = os.stat(path)
    except (OSError, ValueError):
        return None
    return (info.st_dev, info.st_ino)


def _same_file(resolved: str, entries) -> bool:
    marks = set()
    for denied in entries:
        mark = _identity(denied)
        if mark is not None:
            marks.add(mark)
    if not marks:
        return False
    probe = resolved
    while True:
        if _identity(probe) in marks:
            return True
        parent = os.path.dirname(probe)
        if parent == probe:
            return False
        probe = parent


def _place(home: str, raw) -> str | None:
    if type(raw) is not str or not raw or raw == "unconfirmed" or raw.startswith("unconfirmed"):
        return None
    if raw.startswith("~/"):
        return os.path.abspath(os.path.join(home, raw[2:]))
    if raw.startswith("~"):
        rest = raw[1:].lstrip("/")
        return os.path.abspath(os.path.join(home, rest)) if rest else None
    if os.path.isabs(raw):
        return os.path.abspath(raw)
    return os.path.abspath(os.path.join(home, raw))


def _decode(path):
    if isinstance(path, bytes):
        try:
            return os.fsdecode(path)
        except (UnicodeDecodeError, ValueError):
            return None
    if isinstance(path, os.PathLike):
        try:
            return os.fspath(path)
        except TypeError:
            return None
    if type(path) is str:
        return path
    return None
