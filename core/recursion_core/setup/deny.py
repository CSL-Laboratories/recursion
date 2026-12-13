"""Sign-in paths a setup check must never open.

The list is seeded from the stores the daemon already names
(``daemon.engine_user.SIGNIN_STORES`` and ``subscription_routes.policy.ENGINE_STORE_ENTRIES``)
and from ``~/.claude/.credentials.json``, which that sign-in table leaves unconfirmed.
A path here is a file or a directory prefix.

A path value goes through one decoding step first: a ``str`` (a subclass too), ``bytes``, or an
``os.PathLike`` giving either (a ``pathlib`` path, a folder entry of a str or of a bytes listing)
comes out as one ``str``, bytes decoded as the file system decodes them (``os.fsdecode``). A value
of any other type is refused with ``TypeError`` and a path that holds a NUL character, or bytes
that cannot be decoded, with ``ValueError``, each naming the type it was given as: neither is
answered as not denied.

A path is denied when one of its names is a denied entry or lies inside one, each name of the
path against each name of the entry: the name made absolute, with a leading ``//`` read as ``/``
(POSIX leaves exactly two leading slashes to the system; Linux reads them as one) and a
Windows device prefix read off (the drive path and the share path that a ``?`` or ``.``
device name spells), and the
name with every link resolved (``os.path.realpath``, which reads links and opens no file).
Where the path and a denied entry both exist, the path is also denied when it, or a folder on
its resolved way, is the same file as a denied entry (``st_dev`` and ``st_ino`` from
``os.stat``), so a hard link, or another spelling of the same file, is denied too.
This module reads names, resolved names and file identities. It opens nothing.
"""

from __future__ import annotations

import os
import re
import sys

# Both stand in setup.signin_stores, which imports nothing; daemon.engine_user and subscription_routes.policy
# re-export the same objects. Read from there, a setup check imports neither the daemon nor the subscription routes.
from recursion_core.setup.signin_stores import ENGINE_STORE_ENTRIES, SIGNIN_STORES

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
    """True when ``path`` is a denied path or a file inside a denied directory, as the module text describes.

    ``path`` is read by ``_decode``, which refuses what it cannot read (``TypeError`` or
    ``ValueError``). An error that ``os.path.abspath`` or ``os.path.realpath`` raises for the
    path reaches the caller; it is not answered as not denied. A home that is not a non-empty
    ``str`` answers not denied.
    """

    text = _decode(path)
    if type(home) is not str or not home:
        return False
    names, given = _spellings(text)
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
    # Windows reads a trailing dot or space off a name and takes a name such as nul for a device,
    # except after \\?\, so the folded name can be another file: the resolved name as given is
    # probed too.
    if _same_file(names[-1], entries) or (given != names[-1] and _same_file(given, entries)):
        return True
    # Another spelling of a folder that exists (a UNC admin share of this disk, an 8.3 name) can reach a
    # denied entry that does not exist yet: the deepest existing folder is compared by identity.
    return any(_alias(name, entries) for name in names) or (given not in names and _alias(given, entries))


def _names(text: str) -> tuple[str, ...]:
    return _spellings(text)[0]


def _strip_nt_streams(text: str) -> str:
    """Strip Windows NTFS alternate data stream suffixes (``:stream``, ``::$DATA``) from path components."""
    if os.name != "nt":
        return text
    drive, tail = os.path.splitdrive(text)
    if ":" not in tail:
        return text
    # Either separator ends a part (C:/h/x is C:\h\x on NT), and each separator is kept as written.
    pieces = re.split("([" + re.escape(os.sep + (os.altsep or "")) + "])", tail)
    return drive + "".join(piece if index % 2 else piece.split(":", 1)[0] for index, piece in enumerate(pieces))


def _spellings(text: str) -> tuple[tuple[str, ...], str]:
    plain = _fold(os.path.abspath(text))
    given = os.path.realpath(text)
    resolved = _fold(given)
    seen: list[str] = []
    for candidate in (plain, _strip_nt_streams(plain), resolved, _strip_nt_streams(resolved)):
        if candidate not in seen:
            seen.append(candidate)
    return tuple(seen), given


def _within(name: str, denied: str) -> bool:
    # NTFS and the default APFS compare names without case: C:\h\.CODEX\AUTH.JSON is the denied file.
    if os.name == "nt" or sys.platform == "darwin":
        name, denied = name.casefold(), denied.casefold()
    if name == denied:
        return True
    prefix = denied if denied.endswith(os.sep) else denied + os.sep
    return name.startswith(prefix)


def _fold(text: str) -> str:
    # abspath and realpath fold three or more leading slashes to one; exactly two they keep.
    if text.startswith("//") and not text.startswith("///"):
        return text[1:]
    # Windows names C:\x also as \\?\C:\x or \\.\C:\x, and \\host\share\x as \\?\UNC\host\share\x;
    # abspath keeps both prefixes and realpath keeps \\?\. An absolute POSIX name never starts so.
    if text[:4] in ("\\\\?\\", "\\\\.\\"):
        rest = text[4:]
        if rest[:4].upper() == "UNC\\":
            return "\\\\" + rest[4:]
        if rest[1:2] == ":" and rest[:1].isalpha():
            return rest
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


def _alias(path: str, entries) -> bool:
    tail: list[str] = []
    probe = path
    while _identity(probe) is None:
        parent, leaf = os.path.split(probe)
        if parent == probe or not leaf:
            return False
        tail.insert(0, _strip_nt_streams(leaf).rstrip(" .") if os.name == "nt" else leaf)
        probe = parent
    if not tail:
        return False
    mark = _identity(probe)
    for denied in entries:
        below: list[str] = []
        anchor = denied
        while True:
            if _identity(anchor) == mark:
                if _within(os.sep.join(["", *tail]), os.sep.join(["", *below])):
                    return True
                break
            parent, leaf = os.path.split(anchor)
            if parent == anchor or not leaf:
                break
            below.insert(0, leaf)
            anchor = parent
    return False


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


def _decode(path) -> str:
    """The one decoding step: the text of a path value of any kind, or a refusal naming its type."""

    kind = type(path).__name__
    try:
        value = os.fspath(path)
    except TypeError:
        raise TypeError(f"the deny check reads a path given as str, bytes or os.PathLike, not as {kind}") from None
    if isinstance(value, bytes):
        try:
            value = os.fsdecode(value)
        except UnicodeDecodeError:
            raise ValueError(f"the deny check cannot decode the bytes of the path given as {kind}") from None
    value = str.__str__(value)
    if "\0" in value:
        raise ValueError(f"the deny check refuses the path given as {kind}: it holds a NUL character")
    return value
