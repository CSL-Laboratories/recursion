"""Sign-in paths a setup check must never open.

The list is seeded from the stores the daemon already names
(``daemon.engine_user.SIGNIN_STORES`` and ``subscription_routes.policy.ENGINE_STORE_ENTRIES``)
and from ``~/.claude/.credentials.json``, which that sign-in table leaves unconfirmed.
A path here is a file or a directory prefix.

A path value goes through one decoding step first: a ``str`` (a subclass too), ``bytes``, or an
``os.PathLike`` giving either (a ``pathlib`` path, a folder entry of a str or of a bytes listing)
comes out as one ``str``, bytes decoded as the file system decodes them (``os.fsdecode``). A value
of any other type raises ``TypeError``. A NUL character, undecodable bytes or unencodable
text raise ``ValueError``. Both errors name the input type.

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

import contextvars
import os
import sys
import threading
from contextlib import contextmanager

# Both stand in setup.signin_stores, which imports nothing; daemon.engine_user and subscription_routes.policy
# re-export the same objects. Read from there, a setup check imports neither the daemon nor the subscription routes.
from recursion_core.setup.signin_stores import ENGINE_STORE_ENTRIES, SIGNIN_STORES

# Claude Code's credential file is not a confirmed store_path. It is still denied.
_CLAUDE_CREDENTIALS = ".claude/.credentials.json"

# The denied entries' paths, names and identities, read once inside one ``scope`` and dropped with it; None
# outside every scope, where each call reads them afresh as before. A scope covers the checks of ONE file:
# nothing that can create or retarget a sign-in store (a login CLI) runs inside one. The inspected path itself
# is never kept: it is read afresh on every check. A context can be copied into another thread (a free-threaded
# build does so for every new one) and outlive the scope there, so a memo answers only the thread that opened it,
# and only until its scope ends.
_SCOPE: contextvars.ContextVar = contextvars.ContextVar("recursion_deny_scope", default=None)


class _Memo:
    __slots__ = ("kept", "open", "owner")

    def __init__(self) -> None:
        self.kept: dict = {}
        self.open = True
        self.owner = threading.get_ident()


@contextmanager
def scope():
    memo = _Memo()
    token = _SCOPE.set(memo)
    try:
        yield
    finally:
        memo.open = False
        _SCOPE.reset(token)


def _kept(key, read):
    memo = _SCOPE.get()
    if memo is None or not memo.open or memo.owner != threading.get_ident():
        return read()
    if key not in memo.kept:
        memo.kept[key] = read()
    return memo.kept[key]


def denied_paths(home: str) -> tuple[str, ...]:
    """Absolute paths under ``home`` that a check must not open, in a stable order."""

    home = _home_text(home)
    if not home:
        return ()
    # A relative home can name different stores even within one scope.
    root = _fold(os.path.abspath(home))
    entries = _kept(("paths", root), lambda: _denied_paths(root))
    # abspath collapses link/.. by text. The OS can reach a different home
    # through that spelling, so retain the stores under both names.
    if os.pardir in home.replace("/", os.sep).split(os.sep):
        resolved = _fold(os.path.realpath(home))
        if resolved != root:
            extra = _kept(("paths", resolved), lambda: _denied_paths(resolved))
            return tuple(dict.fromkeys(entries + extra))
    return entries


def _denied_paths(root: str) -> tuple[str, ...]:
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
    path reaches the caller; it is not answered as not denied. ``home`` is read by the same step.
    No home (None or empty) names no store and answers not denied.
    """

    text = _decode(path)
    home = _home_text(home)
    if not home:
        return False
    names, given = _spellings(text)
    entries = denied_paths(home)
    for denied in entries:
        spellings = _kept(("names", denied), lambda: _entry_names(denied))
        for entry in spellings:
            for name in names:
                if _within(name, entry):
                    return True
    # Windows reads a trailing dot or space off a name and takes a name such as nul for a device,
    # except after \\?\, so the folded name can be another file: the resolved name as given is
    # probed too.
    return _same_file(names[-1], entries) or (given != names[-1] and _same_file(given, entries))


def _names(text: str) -> tuple[str, ...]:
    return _spellings(text)[0]


def _entry_names(denied: str) -> tuple[str, ...]:
    try:
        return _names(denied)
    except (TypeError, ValueError, OSError):
        return (denied,)


def _spellings(text: str) -> tuple[tuple[str, ...], str]:
    plain = _fold(os.path.abspath(text))
    given = os.path.realpath(text)
    resolved = _fold(given)
    return ((plain,) if resolved == plain else (plain, resolved)), given


def _within(name: str, denied: str) -> bool:
    # NTFS and the default APFS compare names without case: C:\h\.CODEX\AUTH.JSON is the denied file.
    if os.name == "nt" or sys.platform == "darwin":
        name, denied = name.casefold(), denied.casefold()
    if os.name == "nt":
        name, denied = _streamless(name), _streamless(denied)
    if name == denied:
        return True
    prefix = denied if denied.endswith(os.sep) else denied + os.sep
    return name.startswith(prefix)


def _streamless(name: str) -> str:
    # NTFS reads auth.json::$DATA and auth.json:x as streams of auth.json, and .codex:$I30:$INDEX_ALLOCATION as .codex.
    # The colon of a drive letter is kept: a name here is absolute and its device prefix is already read off.
    cut = 2 if name[1:2] == ":" else 0
    drive, rest = name[:cut], name[cut:]
    # A Win32 component can also lose trailing dots and spaces before stream selection.
    return drive + os.sep.join(part.split(":", 1)[0].rstrip(". ") for part in rest.split(os.sep))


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
        mark = _kept(("identity", denied), lambda: _identity(denied))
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


def _home_text(home) -> str:
    """The home as one exact ``str``, empty when there is none: no kind of path switches the check off."""

    return "" if home is None else _decode(home)


def _decode(path) -> str:
    """The one decoding step: the text of a path value of any kind, or a refusal naming its type."""

    kind = type(path).__name__
    try:
        value = os.fspath(path)
    except TypeError:
        raise TypeError(f"the deny check reads a path given as str, bytes or os.PathLike, not as {kind}") from None
    if isinstance(value, bytes):
        try:
            # os.fsdecode calls the value's own decode, which a bytes subclass can answer with another path.
            value = bytes.decode(value, sys.getfilesystemencoding(), sys.getfilesystemencodeerrors())
        except UnicodeDecodeError:
            raise ValueError(f"the deny check cannot decode the bytes of the path given as {kind}") from None
    value = str.__str__(value)
    if "\0" in value:
        raise ValueError(f"the deny check refuses the path given as {kind}: it holds a NUL character")
    try:
        os.fsencode(value)
    except ValueError:
        raise ValueError(f"the deny check cannot encode the path given as {kind}") from None
    return value
