"""Checked open and install-time creation of the three plugin-security stores (lane INSTALL).

The authority ledger, the breaker store and the revocation store are SQLite files that SQLite opens
by path. Before this module, each was opened with ``os.path.isfile`` and ``sqlite3.connect``: a
symlink was followed, another user's file or a group-writable one was read as ours, a link planted
at ``<store>-wal`` redirected the write-ahead log, and ``sqlite3.connect`` creates an empty
database when the file is gone (review R4, finding 2). Decision D4: "a revocation store that goes
missing after first install fails closed". The owner, 2026-11-11: "Agreed, installer creates both" (the
ledger and the breaker store); the revocation store is created the same way.

FROZEN INTERFACE (lane INSTALL slice 1, Nov 14, 2026). Other lanes call these and nothing else here;
a change to a name, a parameter or a code below is a request to the keeper of this file:

    LEDGER_MAGIC, BREAKER_MAGIC, REVOCATION_MAGIC   the ``meta.magic`` value of each store
    KINDS                                           magic -> the prefix of its refusal codes
    check_store(path, magic) -> None                the file-system checks alone
    open_store(path, magic) -> sqlite3.Connection   the checks, then an open that never creates
    create_ledger(path, anchor_public_key) -> None  installer steps: a new store at a new path
    create_breaker_store(path) -> None
    create_revocation_store(path) -> None

Every refusal is ``Refused(code, detail)`` with ``code`` one of, for the store's prefix P (``ledger``,
``breaker_store`` or ``revocation_store``):

    P_missing     the store, the folder it is in, or a folder above that does not exist
    P_untrusted   a link; not a regular file (or not a folder); another owner; group or world write;
                  the same for an existing ``-wal``, ``-shm`` or ``-journal`` beside it; a folder
                  above the store's that another user could change (see below); a path that is not
                  absolute
    P_invalid     it cannot be opened or read as that store (not SQLite, no ``meta``, another magic);
                  create only: the factory refused its input (the detail is the factory's code, such
                  as ``malformed_public_key`` for an anchor that is not a public key)
    P_exists      create only: something is already at the path or at one of its side files

and, for every store, after the file-system checks and before SQLite opens or a factory makes any file:

    store_sqlite_wal_bug   this Python's SQLite has the WAL-reset bug (``errors.refuse_sqlite_wal_bug``);
                           no setting accepts that risk in this build

Not refusals: a magic that is not in ``KINDS`` is a programming error (``ValueError``); and a create
function lets ``OSError`` through from the factory (a full disk, a folder the owner cannot write, a
umask that takes the owner's write bit) and from its own cleanup and folder operations, and
``sqlite3.Error`` from the factory. Before the exclusive link succeeds, a create puts nothing at the
path, although a failed cleanup can leave a temporary file. Once the link has succeeded, a later
cleanup or folder-sync failure can leave the checked store in place (if the sync failed, whether its
folder entry is on disk is not known): such an error does not mean that nothing changed, and a
repeated create can refuse ``P_exists``. A caller checks an existing store (``open_store``) before
using it. Temporary files are removed on the way out, which cannot be promised when the removal
itself fails or the process is killed. A store another lane adds
gets its entry in ``KINDS`` here.

What the checks rely on, and what they do not cover. No other user may be able to change what the
store's path names between the check and SQLite's open. So the store's own folder must be this
user's and not writable by group or world, and every folder above it, from ``/``, must be root's or
this user's and either not writable by group or world or sticky (``/tmp``), where an entry can be
renamed or removed only by its owner or the folder's; each name on the way, links included, must be
root's or this user's (``_check_ancestors``). POSIX ACLs are not read. Code running as the same user
can still swap any of it (the B17 limit in ``authority.py``). The open uses SQLite's ``mode=rw``: a
store deleted after the check is refused ``P_missing``, never created empty.
Owners and mode bits are POSIX: on Windows there is no ``os.geteuid``, ``st_uid`` is always 0 and
every file reports group and world write, so there only the link, reparse-point, and type checks
apply. On Windows, ``_check_entry`` and ``_check_ancestors`` also refuse reparse-point entries and
ancestor directories (including NTFS junctions and mount points) with ``P_untrusted``. Recursion's
daemon and installer refuse to run off Linux (``platform_unsupported``); this core's own tests run
on Windows too, where non-reparse stores continue to open as before.
"""

from __future__ import annotations

import os
import re
import secrets
import sqlite3
import stat
import sys
from pathlib import Path

from .errors import Refused, refuse_sqlite_wal_bug

__all__ = ["BREAKER_MAGIC", "KINDS", "LEDGER_MAGIC", "REVOCATION_MAGIC", "check_store",
           "create_breaker_store", "create_ledger", "create_revocation_store", "open_store"]

# The same strings as ``authority._LEDGER_MAGIC``, ``breaker._STORE_MAGIC`` and
# ``manifest._REVOCATION_MAGIC``, which write them; ``tests/test_stores.py`` holds them together.
# They are written out here so that those modules can import this one without a cycle.
LEDGER_MAGIC = "csl-authority-ledger/v0"
BREAKER_MAGIC = "csl-breaker-store/v0"
REVOCATION_MAGIC = "csl-revocation-store/v0"

KINDS = {
    LEDGER_MAGIC: "ledger",
    BREAKER_MAGIC: "breaker_store",
    REVOCATION_MAGIC: "revocation_store",
}

# SQLite's own files beside a database. A link at any of them redirects SQLite's writes, and a
# leftover one is read back into a new database, so each is checked when it exists.
_SIDE_FILES = ("-wal", "-shm", "-journal")
_UNSAFE_BITS = stat.S_IWGRP | stat.S_IWOTH
_MAX_LINKS = 40  # Linux's MAXSYMLINKS: the links one path lookup follows before ELOOP
_NT_DRIVE_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_NT_INVALID_CHARS = '<>"|?*'
_NT_DEVICE_NAME = re.compile(
    r"^(?:CON|PRN|AUX|NUL|(?:COM|LPT)[0-9\xb9\xb2\xb3]|CONIN\$|CONOUT\$)$",
    re.IGNORECASE,
)


def _prefix(magic: object) -> str:
    if type(magic) is not str or magic not in KINDS:  # str first: a list or a dict is not hashable
        raise ValueError(f"not a store this module knows: {magic!r}")
    return KINDS[magic]


def _allow_posix_nt_root() -> bool:
    """Allow POSIX-rooted paths only when a POSIX host runs NT path checks."""
    sep = getattr(os, "sep", None)
    if type(sep) is str:
        return sep == "/"
    return not hasattr(sys, "getwindowsversion")


def _validate_nt_path(text: str, prefix: str) -> None:
    """Refuse Windows ADS colons, UNC/device roots, control chars, '..', trailing dots/spaces, and device names."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise Refused(f"{prefix}_untrusted", "the path has a control character in it")
    normalized = text.replace("/", "\\")
    if normalized.startswith("\\\\"):
        raise Refused(f"{prefix}_untrusted", "UNC and device namespace paths are refused")
    if len(normalized) >= 3 and normalized[0] in _NT_DRIVE_LETTERS and normalized[1] == ":" and normalized[2] == "\\":
        rest = normalized[3:]
    elif _allow_posix_nt_root() and text.startswith("/"):
        # Simulated-Windows runs on POSIX pass POSIX paths with os.name patched to "nt".
        rest = normalized[1:]
    else:
        raise Refused(f"{prefix}_untrusted", "the path must use a local drive root")
    parts = [part for part in rest.split("\\") if part]
    if not parts:
        raise Refused(f"{prefix}_untrusted", "the path names no store file")
    for part in parts:
        if part == ".":
            continue
        if part == "..":
            raise Refused(f"{prefix}_untrusted", "the path contains a '..' segment")
        if ":" in part:
            raise Refused(f"{prefix}_untrusted", "the path contains a colon or alternate data stream")
        if any(ch in _NT_INVALID_CHARS for ch in part):
            raise Refused(f"{prefix}_untrusted", "the path contains an invalid Windows character")
        if part.endswith(".") or part.endswith(" "):
            raise Refused(f"{prefix}_untrusted", "a path component ends with a dot or space")
        stem = part.partition(".")[0].rstrip(" ")
        if _NT_DEVICE_NAME.fullmatch(stem):
            raise Refused(f"{prefix}_untrusted", f"{part} is a reserved Windows device name")


def _absolute(path: object, prefix: str) -> str:
    try:
        text = os.fspath(path)
    except TypeError:
        raise Refused(f"{prefix}_untrusted", "the path is not a file-system path") from None
    if type(text) is not str or not os.path.isabs(text):
        raise Refused(f"{prefix}_untrusted", "the path is not absolute")
    if "\0" in text:  # no file has one; os.lstat would raise ValueError, not a refusal
        raise Refused(f"{prefix}_untrusted", "the path has a NUL character in it")
    try:
        os.fsencode(text)  # a lone surrogate no file name can hold would make os.lstat raise
    except UnicodeEncodeError:
        raise Refused(f"{prefix}_untrusted", "the path cannot be written as a file name") from None
    if os.name == "nt":
        _validate_nt_path(text, prefix)
    return text


def _is_reparse(info: os.stat_result) -> bool:
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(info, "st_file_attributes", 0) & flag)


def _check_entry(path: str, prefix: str, *, folder: bool, required: bool) -> bool:
    """lstat ``path`` and refuse it unless it is ours. False when it is absent and not required."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if required:
            raise Refused(f"{prefix}_missing", os.path.basename(path) or path) from None
        return False
    except OSError as exc:
        raise Refused(f"{prefix}_invalid", f"{os.path.basename(path)}: {type(exc).__name__}") from None
    name = os.path.basename(path) or path
    if stat.S_ISLNK(info.st_mode):
        raise Refused(f"{prefix}_untrusted", f"{name} is a symlink")
    if _is_reparse(info):
        raise Refused(f"{prefix}_untrusted", f"{name} is a reparse point")
    if folder and not stat.S_ISDIR(info.st_mode):
        raise Refused(f"{prefix}_untrusted", f"{name} is not a folder")
    if not folder and not stat.S_ISREG(info.st_mode):
        raise Refused(f"{prefix}_untrusted", f"{name} is not a regular file")
    if os.name != "posix":
        return True  # no POSIX owner or mode bits here (Windows): the checks above are all there is
    if info.st_uid != os.geteuid():
        raise Refused(f"{prefix}_untrusted", f"{name} is owned by another user")
    if info.st_mode & _UNSAFE_BITS:
        raise Refused(f"{prefix}_untrusted", f"{name} is writable by group or world")
    return True


def _check_ancestors(folder: str, prefix: str) -> None:
    """Refuse a path that another user could make name something else above the store's folder.

    Resolves the folders above ``folder`` from ``/`` one name at a time, as the kernel does. Each
    folder on the way must be root's or this user's, and one that group or world can write must
    carry the sticky bit (as ``/tmp`` does), where only an entry's owner or the folder's owner can
    rename or remove it; the next name is then held to the same rule, so an entry in such a folder
    is root's or ours too. A link on the way must be root's or ours; it is followed (``/home`` ->
    ``/var/home``) and its target is resolved the same way, at most ``_MAX_LINKS`` links, as the
    kernel's own limit. ``..`` goes up from where the resolution has got to, as the kernel's does,
    not from the text before it. ``folder`` itself is ``_check_entry``'s (ours, not group- or
    world-writable, not a link).
    POSIX ACLs are not read.
    """
    if os.name == "nt":
        _check_nt_ancestors(folder, prefix)
        return
    if os.name != "posix":
        return  # no POSIX owners here: see the module's docstring
    trusted = (0, os.geteuid())
    names = [name for name in os.path.dirname(folder).split("/") if name]
    current, links = "/", 0
    _trusted_folder("/", _lstat("/", prefix), trusted, prefix)
    while names:
        # ``current`` holds no link, so ``current/..`` and ``current/.`` name what the kernel's own
        # resolution reaches there, and they are checked like any other name before collapsing.
        part = names.pop(0)
        candidate = os.path.join(current, part)
        info = _lstat(candidate, prefix)
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid not in trusted:
                raise Refused(f"{prefix}_untrusted", f"{candidate} is a link another user owns")
            links += 1
            if links > _MAX_LINKS:
                raise Refused(f"{prefix}_untrusted", f"more than {_MAX_LINKS} links above the store's folder")
            try:
                target = os.readlink(candidate)
            except FileNotFoundError:  # removed since the lstat above
                raise Refused(f"{prefix}_missing", candidate) from None
            except OSError as exc:  # replaced by something that is not a link, or unreadable
                raise Refused(f"{prefix}_invalid", f"{candidate}: {type(exc).__name__}") from None
            if target.startswith("/"):
                current = "/"
            names[:0] = [item for item in target.split("/") if item]
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise Refused(f"{prefix}_untrusted", f"{candidate} is not a folder")
        if part == ".":
            resolved = current
        elif part == "..":
            resolved = os.path.dirname(current)
        else:
            resolved = candidate
        _trusted_folder(resolved, info, trusted, prefix)
        current = resolved


def _check_nt_ancestors(folder: str, prefix: str) -> None:
    """Refuse Windows junctions, symlinks, or non-folders above the store's folder.

    Reads the Windows attributes ``os.lstat`` reports. An entry whose stat has no
    ``st_file_attributes`` comes from a POSIX host's stat (``os.name`` set to ``"nt"`` over POSIX
    paths, as the simulated-Windows tests run), where macOS's ``/var`` is a link to ``/private/var``;
    it is not judged here. On Windows every stat has the attribute, and every symlink and junction
    carries ``FILE_ATTRIBUTE_REPARSE_POINT``.
    """
    current = os.path.dirname(folder)
    seen: set[str] = set()
    while current and current not in seen:
        seen.add(current)
        parent = os.path.dirname(current)
        if parent == current:
            break
        info = _lstat(current, prefix)
        if not hasattr(info, "st_file_attributes"):
            current = parent
            continue
        if stat.S_ISLNK(info.st_mode) or _is_reparse(info):
            raise Refused(f"{prefix}_untrusted", f"{current} is a reparse point")
        if not stat.S_ISDIR(info.st_mode):
            raise Refused(f"{prefix}_untrusted", f"{current} is not a folder")
        current = parent


def _lstat(path: str, prefix: str) -> os.stat_result:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        raise Refused(f"{prefix}_missing", path) from None
    except OSError as exc:
        raise Refused(f"{prefix}_invalid", f"{path}: {type(exc).__name__}") from None


def _trusted_folder(path: str, info: os.stat_result, trusted: tuple, prefix: str) -> None:
    if info.st_uid not in trusted:
        raise Refused(f"{prefix}_untrusted", f"{path} is owned by another user")
    if info.st_mode & _UNSAFE_BITS and not info.st_mode & stat.S_ISVTX:
        raise Refused(f"{prefix}_untrusted", f"{path} is writable by group or world and not sticky")


def check_store(path, magic: str) -> None:
    """Refuse a store that is not an owner-only regular file in an owner-only folder.

    Checks, in order: the path is absolute; no other user can change what the folders above the
    store's folder resolve to (``_check_ancestors``); its folder exists, is not a link, is ours and
    is not group- or world-writable; the store exists, is a regular file (a link is refused, not
    followed), is ours and is not group- or world-writable; and each of ``-wal``, ``-shm`` and
    ``-journal`` that exists beside it passes the same file checks. Nothing is opened.
    """
    prefix = _prefix(magic)
    path = _absolute(path, prefix)
    _check_ancestors(os.path.dirname(path), prefix)
    _check_entry(os.path.dirname(path), prefix, folder=True, required=True)
    _check_entry(path, prefix, folder=False, required=True)
    for suffix in _SIDE_FILES:
        _check_entry(path + suffix, prefix, folder=False, required=False)


def open_store(path, magic: str) -> sqlite3.Connection:
    """``check_store``, then open the store read-write without ever creating it.

    Returns a connection with ``isolation_level=None``, ``check_same_thread=False``, a 30-second
    busy timeout and ``PRAGMA synchronous=FULL``, as every store's own open has used, after reading
    ``meta.magic`` and finding ``magic``. The caller owns the connection.
    """
    prefix = _prefix(magic)
    check_store(path, magic)
    path = os.fspath(path)  # check_store accepted it, so it is an absolute str or names one
    refuse_sqlite_wal_bug()  # before SQLite opens the file
    # mode=rw: a file removed after the check is an error here, not a new empty database.
    uri = Path(path).as_uri() + "?mode=rw"
    try:
        db = sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=False, timeout=30)
    except sqlite3.Error:
        if not os.path.lexists(path):
            raise Refused(f"{prefix}_missing", os.path.basename(path)) from None
        raise Refused(f"{prefix}_invalid", "cannot be opened") from None
    try:
        db.execute("PRAGMA synchronous=FULL")  # SQLite's usual default, stated so a build with another one still syncs
        row = db.execute("SELECT v FROM meta WHERE k='magic'").fetchone()
    except sqlite3.Error:
        db.close()
        raise Refused(f"{prefix}_invalid", "not a readable store") from None
    if row is None or row[0] != magic:
        db.close()
        raise Refused(f"{prefix}_invalid", "another store's magic")
    return db


def create_ledger(path, anchor_public_key: str) -> None:
    """Installer step: a new authority ledger bound to ``anchor_public_key`` (``authority.create_ledger``)."""
    from .authority import create_ledger as factory

    _create(path, LEDGER_MAGIC, lambda tmp: factory(tmp, anchor_public_key))


def create_breaker_store(path) -> None:
    """Installer step: a new breaker store (``breaker.create_breaker_store``)."""
    from .breaker import create_breaker_store as factory

    _create(path, BREAKER_MAGIC, factory)


def create_revocation_store(path) -> None:
    """Installer step: a new revocation store (``manifest.create_revocation_store``)."""
    from .manifest import create_revocation_store as factory

    _create(path, REVOCATION_MAGIC, factory)


def _create(path, magic: str, factory) -> None:
    """Build the store under a temporary name in its folder, check it, then link it to ``path``.

    The folder must already exist and pass the same checks as ``check_store``'s, the folders above
    it included. Anything at ``path`` or at one of its side files refuses ``P_exists`` and is left
    as it is: a leftover ``-wal`` would be replayed into the new database. A refusal of the
    factory's own (``create_ledger``'s ``malformed_public_key`` for an anchor that is not a public
    key) is ``P_invalid`` with that code as its detail. The new store must leave no side file and
    then pass ``open_store`` under its temporary name before it is linked into place, exclusively,
    as the last step; the temporary name is then removed and the folder fsynced. A failure before the
    link leaves nothing at ``path`` (a later create can try again); the factory's ``OSError`` or
    ``sqlite3.Error`` is not translated. After the link, only the temporary name's removal and the
    folder's fsync remain: if either fails, its ``OSError`` comes through with the checked store in
    place (and, for a failed removal, the temporary name still linked to it; for a failed fsync, its
    folder entry not known to be on disk). The store is not removed: a later ``open_store`` checks it
    as any store, and a later create refuses ``P_exists``. A failed removal before the link can
    leave a temporary file too, and a process killed part-way can leave its ``.<name>.<hex>.tmp``,
    which nothing opens as a store and no later create needs. The new store has the factory's mode,
    0600: a umask can only take bits away, and one that takes the owner's own makes the factory fail.
    """
    prefix = _prefix(magic)
    path = _absolute(path, prefix)
    folder = os.path.dirname(path)
    _check_ancestors(folder, prefix)
    _check_entry(folder, prefix, folder=True, required=True)
    # The store's own path is taken exclusively by the link below; its side files are checked here.
    for candidate in (path + suffix for suffix in _SIDE_FILES):
        if os.path.lexists(candidate):
            raise Refused(f"{prefix}_exists", os.path.basename(candidate))
    refuse_sqlite_wal_bug()  # before the factory, so the code is kept and never read as P_invalid
    tmp = os.path.join(folder, f".{os.path.basename(path)}.{secrets.token_hex(8)}.tmp")
    try:
        try:
            factory(tmp)
        except Refused as refusal:
            raise Refused(f"{prefix}_invalid", refusal.code) from None
        # Before any open of ours: SQLite would replay a -wal the factory left into the new store.
        for suffix in _SIDE_FILES:
            if os.path.lexists(tmp + suffix):
                raise Refused(f"{prefix}_invalid", f"the new store left a {suffix} file")
        open_store(tmp, magic).close()  # before the link: a store that fails it never reaches path
        try:
            os.link(tmp, path, follow_symlinks=False)
        except FileExistsError:
            raise Refused(f"{prefix}_exists", os.path.basename(path)) from None
        except OSError as exc:
            raise Refused(f"{prefix}_invalid", f"cannot link the new store: {type(exc).__name__}") from None
    finally:
        for leftover in (tmp, *(tmp + suffix for suffix in _SIDE_FILES)):
            try:
                os.unlink(leftover)
            except FileNotFoundError:
                pass
    if os.name == "nt" and not hasattr(os, "O_DIRECTORY"):
        return  # Native Windows cannot open a directory for fsync with os.open.
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
