"""Install, upgrade and uninstall the per-user daemon's systemd user unit and its stores.

``install`` creates the breaker store and the revocation store where the daemon opens them, then
writes the unit; run again, it finds both stores and the same unit bytes and changes nothing.
The ledger step binds the authority ledger to an anchor key. ``recursiond install`` (``make_anchor``)
makes the install's own Ed25519 key, owner-only under ``~/.config/recursion/authority/``, and binds the
new ledger to its public half; run again with key and ledger agreeing, it writes nothing, and a key and a
ledger that disagree are refused, typed, before anything is written. A caller that passes neither a key
nor ``make_anchor`` gets ``needs the anchor key, which recursiond install makes`` and no ledger.
``upgrade`` does the same for an existing unit and rewrites it (a new interpreter, or a hand-placed
unit from before the installer). ``uninstall`` removes the unit it wrote and nothing else: not the
folders around it, which other units share, and not the daemon's state folder with the run
registry and the stores in it (lane INSTALL's question 3).

Before any store is made, ``install`` and ``upgrade`` read the file-system type of the folder the stores
go in from the kernel's mount table (``filesystem_type``) and refuse 9p, overlay and network disks
(``store_filesystem_unsupported``, ``check_store_ground``), where SQLite's write-ahead log can damage a
database; a table that cannot be read refuses nothing and the plan says the type was not read. The folder
is read as the kernel resolves it, from opened folders (``store_ground``); every store is made through the
folder opened when its disk was read, by its descriptor, and every store made or found is held to that folder
(``store_ground_changed``). A step that fails after it began to make the stores removes what it made.

Each returns a ``Plan`` with the ``systemctl --user`` commands that apply the change. This module
runs none of them: it starts no process, opens no socket and touches no system unit.
"""

from __future__ import annotations

import contextlib
import contextvars
import errno
import os
import re
import secrets
import shlex
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
from dataclasses import dataclass

from .errors import InstallRefused
from .layout import (BREAKER_FILE, LEDGER_FILE, REVOCATION_FILE, STATE_FOLDER, STORE_FOLDER, Owned, Roots,
                     check_dirs, check_private_dir, check_state_root, default_state_home, ensure_dir,
                     ensure_state_root, file_untrusted, held_regular, owned_paths, read_regular_and_stat,
                     replace_regular, still_holds, still_names, unlink_regular, write_all_fd, write_exclusive)
from .layout import _MAX_LINKS, _existing_folder, _folders_below, _fsync_dir, _nearest_trusted, _take_away
from .unit import MARKER, UNIT_NAME, _expand_specifiers, render_unit, state_elsewhere
from recursion_core.daemon_install.mountinfo import MOUNTINFO, mount_lines, read_mountinfo

from ._install_plans import (
    Plan, _Found, _anchor_and_ledger, _any_created, _bound_to, _check_key_dir, _comparable_elsewhere,
    _configured_anchor, _default_stores_left, _elsewhere_detail, _escaped, _found, _kept, _key_alone_detail,
    _key_id, _ledger_alone_detail, _ledger_anchor, _ledger_gone_detail, _link_words, _make_key, _needs_escape,
    _has_marker, _plan, _quoted, _read_anchor_key, _remove_key_made, _shown, _sync_parents, find_anchor,
    make_anchor_key, plan_commands,
)
from ._install_exec import (
    Ground, INSTALL_LOCK_POLL, INSTALL_LOCK_WAIT, _KEY_MOVED, _NOT_CLEANED, _PUBLISHED, _RUNNING, _UNLOCKED,
    _Run, _built, _checked_way, _ensure_ledger, _in_run, _kept_with_unit, _lock_profile, _open_ledger,
    _open_store, _private_folder, _remove_entry, _scratch_trusted, _still_here, _store_folders, ensure_ledger,
    ensure_stores,
)

_UNIT_MODE = 0o644
_DIR_MODE = 0o700
_KEY_MODE = 0o600
# The whole detail of a ledger step that has no anchor to bind. The installer does not choose one.
NEEDS_ANCHOR = "needs the anchor key, which recursiond install makes"
# The whole detail of the ledger step of ``make_anchor`` where this interpreter cannot import
# ``cryptography`` (the optional ``plugins`` extra): no key can be made, so no ledger is made either.
NEEDS_BACKEND = "needs the cryptography package to make this install's authority key (csl-recursion[plugins])"
# Key ids (``signing.key_id``) on CSL's published list: such a key is refused as an anchor
# (``authority.py``: a profile is signed on the user's machine, never by CSL). None is published yet.
CSL_KEY_IDS: frozenset = frozenset()
# The one line ``recursiond install`` prints when it made the key.
ANCHOR_MADE = ("Made this install's own authority key (owner-only, {path}); it signs your order permissions on "
               "this machine and never leaves it. Losing it means making new permissions; it is not recoverable.")
# The file-system kinds the stores are not made on: SQLite's write-ahead log can damage a database there. The
# same kinds as the doctor's store.filesystem row; append-only (a kind added later is appended in both places).
REFUSED_FILESYSTEMS = ("9p", "v9fs", "drvfs", "overlay", "nfs", "nfs4", "cifs", "smb3")
# The kernel's mount table the type is read from.
_MOUNTINFO = MOUNTINFO
# The kernel's record of each open descriptor of this process, which names the mount the descriptor is on.
_FDINFO = "/proc/self/fdinfo"
# The values ``check_store_ground`` takes for a refused kind: refuse (the default) or go on, the risk accepted.
_FILESYSTEM_UNSAFE = ("refuse", "accept_risk")
# The whole detail of ``store_filesystem_unsupported``. {folder} is the folder whose type was read (the store
# folder, or its nearest folder that is there, resolved as the kernel resolves it, so the findmnt command runs
# as printed); {quoted} is that folder quoted for a POSIX shell (``shlex.quote``), so the pasted command reads
# back exactly it; a folder holding a control character is shown in one escaped form in both (``_shown``).
# {link} is empty, or one sentence on a link on the way whose target is not there (``_link_words``). The XDG_STATE_HOME way is
# for install: an upgrade whose unit names another state folder is still refused ``unit_state_elsewhere``, with
# that refusal's own ways out.
_STORE_GROUND = ("Recursion does not create its stores in {folder}: it is on {kind}, where SQLite's write-ahead log "
                 "can damage a database. Put a local disk or volume at {folder} (in a container: mount a volume "
                 "there) and run recursiond install again, or run it with XDG_STATE_HOME set to an absolute folder "
                 "on a local disk.{link} Check a folder with: findmnt -no FSTYPE -T {quoted}")
# The whole detail of ``store_ground_undecided``: the disk under a store folder cannot be told.
_UNDECIDED = ("Recursion cannot tell which disk {folder} is on, so it creates no store there: {why}. Make "
              "every folder on the way to it a folder you can open, with no loop of links, or run recursiond "
              "install with XDG_STATE_HOME set to an absolute folder on a local disk, then run it again.")
# The reason in ``_UNDECIDED`` when the walk cannot search a folder above the store folder ({how}: the command).
_UNSEARCHABLE = ("{folder} cannot be searched ({code}): the install needs search (x) permission on every folder above "
                 "the store folder and read permission only on the store folder; give your user search permission on "
                 "it with: {how}")
# The reason in ``_UNDECIDED`` when the last folder the walk reaches, which the stores are made in, cannot be read.
_UNREADABLE = ("{folder} cannot be read ({code}): the stores are made in it or below it, so the install needs read "
               "and search permission on it, and only search permission on the folders above it; give your user "
               "that permission with: {how}")
# The same where the person cannot write the folder either: the stores, or the folders below it that hold them, are
# made in it, so the command gives the owner write permission too (``chmod u+rwx``).
_UNREADABLE_UNWRITABLE = ("{folder} cannot be read ({code}): the stores are made in it or below it, so the install "
                          "needs read, write and search permission on it, and only search permission on the folders "
                          "above it; give your user that permission with: {how}")
# The whole details of ``store_ground_undecided`` for a folder of ANOTHER user that the walk cannot search (a
# folder above the store folder) or read (the last folder it reaches). No mode change is advised for a folder that
# is not the person's: opening it to every user would open the way to the stores, and the install would still make
# no store in a folder that is not the person's. The ways that leave every folder as it is: a place of the
# person's own (XDG_STATE_HOME, the variable ``layout.state_home`` reads), or the owner's own step.
_NOT_YOURS_UNREADABLE = ("Recursion creates no store in {folder}: it belongs to another user and cannot be read "
                         "({code}), and the stores would be made in it or below it, which the install does only from "
                         "a folder that is yours and that you can read. Choose a place of your own for the stores: "
                         "run recursiond install with XDG_STATE_HOME set to an absolute folder of yours on a local "
                         "disk. Or have the folder's owner hand it over to your user, then run the command again.")
_NOT_YOURS_UNSEARCHABLE = ("Recursion creates no store in {store}: {folder} on the way to it belongs to another user "
                           "and cannot be searched ({code}), and the install needs search (x) permission on every "
                           "folder above the store folder. Choose a place of your own for the stores: run recursiond "
                           "install with XDG_STATE_HOME set to an absolute folder of yours on a local disk. Or have "
                           "the folder's owner give search permission on it to your user alone, then run the command "
                           "again.")
# The whole details of ``store_ground_changed``: a folder read was moved or replaced before, or while, the
# stores were made.
_CHANGED_BEFORE = ("{where} was moved or replaced after its disk was read and before the stores were made, so "
                   "Recursion made nothing. Leave the folders on the way to it as they are while the command "
                   "runs, and run it again.")
_CHANGED_AFTER = ("{path} does not lead to the store in {where}, the folder whose disk was read ({kind}): a "
                  "folder on the way was moved or replaced while the stores were made, so Recursion removes "
                  "what this run made. Leave the folders on the way to it as they are while the command runs, "
                  "and run it again. See where it leads now with: findmnt -no FSTYPE -T {quoted}")
# A folder of the walk is opened as a folder and never through a link at its own name: a link is read
# (``readlink``) and followed by the walk itself, as the kernel follows it.
_FOLDER_OPEN = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0))
# The walk (``_walk``) holds each folder on the way by path only (O_PATH), which needs search (x) permission on the
# folder before it and never read permission, so a folder above that can be searched but not read (a root-owned
# /home of mode 0711) does not stop it; only the last folder it reaches is opened for reading (``_for_reading``).
# With O_DIRECTORY and O_NOFOLLOW a link at the name fails ENOTDIR, as the read-open does, and is never opened as
# the link itself, so every link is read and followed by the walk as before. A platform with no O_PATH opens
# each folder for reading, as before.
_WALK_OPEN = ((os.O_PATH | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
              if hasattr(os, "O_PATH") else _FOLDER_OPEN)


def _undecided(folder: str, why: str) -> InstallRefused:
    """``store_ground_undecided``: the disk under ``folder`` cannot be told, so nothing is made on it."""

    return InstallRefused("store_ground_undecided", _UNDECIDED.format(folder=_shown(folder), why=why))


def _mine(fd: int) -> bool:
    """True when the folder ``fd`` is the person's own (its owner is the effective user); False when it is another
    user's, or when its owner cannot be read (then no mode change is advised either)."""

    try:
        return os.fstat(fd).st_uid == os.geteuid()
    except (OSError, AttributeError):
        return False


def _owner_writes(fd: int) -> bool:
    """True when the owner's write bit is set on the folder ``fd`` (or its mode cannot be read: the command then
    asks for no more than before)."""

    try:
        return bool(os.fstat(fd).st_mode & stat.S_IWUSR)
    except OSError:
        return True


def _how(path: str, bits: str) -> str:
    """The command that gives the person ``bits`` on their OWN folder ``path``: their own bits only (``u+``), so no
    other user gains anything by it. Never asked for a folder of another user (``_mine``)."""

    return f"chmod u+{bits} {_quoted(path)}"


def _cannot_search(fd: int, path: str, folder: str, exc: OSError) -> InstallRefused:
    """``store_ground_undecided`` for the folder ``fd`` (``path``) the walk holds and cannot search below."""

    code = errno.errorcode.get(exc.errno, exc.errno)
    if not _mine(fd):
        return InstallRefused("store_ground_undecided", _NOT_YOURS_UNSEARCHABLE.format(
            store=_shown(folder), folder=_shown(path), code=code))
    return _undecided(folder, _UNSEARCHABLE.format(folder=_shown(path), code=code, how=_how(path, "x")))


def _for_reading(fd: int, path: str, folder: str) -> int:
    """The last folder the walk reached, which the stores are made in (or under), opened for reading through the
    walk's own descriptor (``.``), never by its name again: the very folder held, now one that can be synced,
    listed and locked. The descriptor itself where the walk opens folders for reading (no O_PATH). ``fd`` stays
    the caller's. A folder of the person's own that cannot be read is named with the command that gives the owner
    read and search permission on it, and write permission too where the owner lacks it: the stores, or the folders
    that hold them, are made in it."""

    if _WALK_OPEN == _FOLDER_OPEN:
        return fd
    try:
        return os.open(".", _FOLDER_OPEN, dir_fd=fd)
    except OSError as exc:
        code = errno.errorcode.get(exc.errno, exc.errno)
        if not _mine(fd):
            raise InstallRefused("store_ground_undecided", _NOT_YOURS_UNREADABLE.format(
                folder=_shown(path), code=code)) from None
        if _owner_writes(fd):
            raise _undecided(folder, _UNREADABLE.format(folder=_shown(path), code=code, how=_how(path, "rx"))) from None
        raise _undecided(folder, _UNREADABLE_UNWRITABLE.format(folder=_shown(path), code=code,
                                                               how=_how(path, "rwx"))) from None


def _walk(folder: str) -> tuple[int, str, tuple[str, ...], str, str]:
    """Open ``folder``'s nearest folder that is there, resolved as the kernel resolves it, from opened folders.

    From ``/``, one name at a time, each opened relative to the folder opened before it (``dir_fd``): a link is
    read and its target walked in its place (from ``/`` when the target is absolute), at most ``_MAX_LINKS``
    links, the kernel's own limit; ``..`` goes up from the folder the walk has reached, never from the text before
    it, so ``<link>/..`` is the parent of where the link leads. The first name that is not there ends the walk:
    the names from it on are read as the folders ``ensure_dir`` makes read them (below a folder that is not there
    no link can stand), and a ``..`` among them walks on from the folder reached. Returns the opened folder (the
    caller closes it), its path as the walk reached it, the names below it, and the link whose target was not
    there with that target ("" and "" when none). Each folder on the way is held by path only (``_WALK_OPEN``):
    search permission on the folder before it is all the walk needs; the folder returned is opened for reading
    (``_for_reading``). A folder that cannot be searched is named with the permission it lacks."""

    if type(folder) is not str or not folder.startswith("/") or "\0" in folder:
        raise InstallRefused("store_ground_undecided", f"a store folder is an absolute path, not {folder!r}")
    names = folder.split("/")
    names.reverse()
    # Pending link targets end when the stack shrinks to its previous length.
    origins: list[tuple[int, str]] = []
    targets: dict[str, str] = {}
    links = 0
    fd, path = os.open("/", _WALK_OPEN), "/"
    try:
        while names:
            while origins and len(names) <= origins[-1][0]:
                origins.pop()
            name = names.pop()
            if not name or name == ".":
                continue
            if name == "..":
                if path != "/":
                    try:
                        up = os.open("..", _WALK_OPEN, dir_fd=fd)
                    except OSError as exc:
                        raise _cannot_search(fd, path, folder, exc) from None
                    os.close(fd)
                    fd, path = up, os.path.dirname(path)
                continue
            try:
                below = os.open(name, _WALK_OPEN, dir_fd=fd)
            except FileNotFoundError:
                via = origins[-1][1] if origins else ""
                rest = [name]
                rest.extend(part for part in reversed(names) if part and part != ".")
                if ".." in rest:
                    names = os.path.normpath("/".join(rest)).split("/")
                    names.reverse()
                    origins = [(0, via)] if via else []
                    continue
                readable = _for_reading(fd, path, folder)
                if readable != fd:
                    os.close(fd)
                return readable, path, tuple(rest), via, targets.get(via, "")
            except OSError as exc:
                here = os.path.join(path, name)
                if exc.errno == errno.EACCES and _WALK_OPEN != _FOLDER_OPEN:  # by path only: the search of fd
                    raise _cannot_search(fd, path, folder, exc) from None
                if exc.errno not in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
                    raise _undecided(folder, f"{_shown(here)} cannot be opened ({errno.errorcode.get(exc.errno, exc.errno)})") from None
                try:
                    target = os.readlink(name, dir_fd=fd)
                except OSError:
                    raise _undecided(folder, f"{_shown(here)} is not a folder") from None
                links += 1
                if links > _MAX_LINKS:
                    raise _undecided(folder, f"more than {_MAX_LINKS} links on the way") from None
                targets[here] = target
                if target.startswith("/"):
                    root = os.open("/", _WALK_OPEN)
                    os.close(fd)
                    fd, path = root, "/"
                origins.append((len(names), here))
                names.extend(reversed(target.split("/")))
                continue
            os.close(fd)
            fd, path = below, os.path.join(path, name)
        readable = _for_reading(fd, path, folder)
        if readable != fd:
            os.close(fd)
        return readable, path, (), "", ""
    except BaseException:
        os.close(fd)
        raise


def _kernel_name(fd: int, path: str, folder: str) -> str:
    """The path the kernel gives the opened folder (``/proc/self/fd``), else the walk's own; a folder removed
    since it was opened is ``store_ground_undecided``."""

    try:
        name = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return path
    if name.endswith(" (deleted)"):
        raise _undecided(folder, f"{_shown(path)} was removed while its disk was read")
    return name if name.startswith("/") else path


def _point(field: str) -> str | None:
    """A mount point of the table, normalised once: unescaped, a run of slashes read as one, ``.`` and a trailing
    slash dropped, ``..`` taken back, so a point of only slashes is ``/``. None for an empty point or one that is
    not absolute: it holds no folder. The kernel writes the plain form; only a hand-made table writes others."""

    point = _unescape(field)
    if not point.startswith("/"):
        return None
    if point.startswith("//"):
        point = "/" + point.lstrip("/")
    return os.path.normpath(point)


def _mount_id(fd: int) -> int | None:
    """The kernel's id of the mount the opened folder ``fd`` is on (``mnt_id`` in ``/proc/self/fdinfo/<fd>``), the
    mount the kernel itself resolved for it; None off Linux or when it cannot be read. Read as bytes: only a line of
    the kernel's own form counts."""

    if not sys.platform.startswith("linux"):
        return None
    try:
        with open(f"{_FDINFO}/{fd}", "rb") as info:
            lines = info.read().split(b"\n")
    except (OSError, ValueError):
        return None
    for line in lines:
        name, colon, value = line.partition(b":")
        if colon and name == b"mnt_id":
            value = value.strip(b"\t ")
            return int(value) if value.isdigit() else None
    return None


def _mount_blocks(raw: bytes):
    """Bound the shared reader's line list, keeping even oversized records intact."""
    start = 0
    limit = 4096
    while start + limit < len(raw):
        end = raw.find(b"\n", start + limit)
        if end < 0:
            break
        yield raw[start:end]
        start = end + 1
    yield raw[start:]


def _mount_type(where: str, mount_id: int | None = None, device: int | None = None) -> str | None:
    """The type of the mount the kernel resolved for the opened folder, or None when the table cannot be read or
    names no mount for it. Only ``store_ground`` calls this: ``where`` is always the kernel's name of a folder it
    opened, ``mount_id`` its mount's id (``_mount_id``) and ``device`` its device.

    The line whose mount id is ``mount_id`` decides, when its mount point holds ``where`` and its device is
    ``device`` (btrfs gives each subvolume a device of its own, so a btrfs line is taken on its id alone): a mount
    hidden under another mount over a folder above it keeps its line in the table, and only the id tells it from
    the mount the kernel reaches. With no such line (no id read: not Linux; a table that is not this process's
    own), the LONGEST normalised mount point that holds ``where`` decides (of two equal ones the later line: a
    mount over a mount). The table is read as bytes and split only where the kernel splits it through the
    shared ``daemon_install.mountinfo`` reader (CSL-973): a line ends at a newline byte alone and a field at a
    space byte alone, so no other character in a folder's name (a carriage return, a no-break space, a line
    separator) can make a line or a field of its own."""

    try:
        raw = read_mountinfo(_MOUNTINFO)
    except (OSError, ValueError):
        return None
    best, kind, resolved = -1, None, None
    wanted_id = None if mount_id is None else str(mount_id).encode("ascii")
    for block in _mount_blocks(raw):
        for line in mount_lines(block):
            matches_id = wanted_id is not None and line.mount_id == wanted_id
            if resolved is not None and not matches_id:
                continue
            point = _point(line.mount_point.decode("utf-8", "surrogateescape"))
            if point is None:
                continue
            if point != "/" and where != point and not (
                    where.startswith(point) and where.startswith("/", len(point))):
                continue
            if not matches_id and len(point) < best:
                continue
            fstype = line.fstype.decode("utf-8", "surrogateescape")
            if matches_id and (fstype == "btrfs" or device is None
                               or line.device == f"{os.major(device)}:{os.minor(device)}".encode("ascii")):
                resolved = fstype
            if len(point) >= best:
                best, kind = len(point), fstype
    return kind if resolved is None else resolved


def store_ground(folder: str, held: contextlib.ExitStack | None = None) -> Ground:
    """THE ONE READING of the disk a store folder is on: every caller in the installer goes through it.

    The folder is walked as the kernel resolves it, from opened folders (``_walk``: links first, then ``..``),
    to its nearest folder that is there; that folder is opened, and the type is read for the name the kernel
    gives the opened folder, never for the text written. So every spelling of one place (a trailing or doubled
    slash, ``.``, ``..`` after a link, a link of the person's own) gives one answer. With ``held``, the opened
    folder stays open in it (``Ground.fd``) so the stores made can be held to it (``_still_on_ground``,
    ``_made_on_ground``); without, it is closed before the answer. What cannot be told (a loop of links, a
    folder on the way that cannot be searched, a name that is not a folder) is ``store_ground_undecided``."""

    fd, path, below, link, target = _walk(folder)
    try:
        info = os.fstat(fd)
        where = _kernel_name(fd, path, folder)
        ground = Ground(folder, where, below, _mount_type(where, _mount_id(fd), info.st_dev), link, target,
                        info.st_dev, info.st_ino, fd if held is not None else -1)
    except BaseException:
        os.close(fd)
        raise
    if held is None:
        os.close(fd)
    else:
        held.callback(os.close, fd)
    return ground


def _unescape(field: str) -> str:
    if "\\" not in field:
        return field
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def filesystem_type(folder: str) -> str | None:
    """The file-system type of ``folder`` as the kernel's mount table (``/proc/self/mountinfo``) gives it, or
    None when the table cannot be read or names no mount for it: ``store_ground(folder).kind``, read for the
    nearest folder of it that is there, resolved as the kernel resolves it. Standard library only; nothing is
    written."""

    return store_ground(folder).kind


def _judge(folders, filesystem_unsafe: str = "refuse",
           held: contextlib.ExitStack | None = None) -> tuple[tuple[str, ...], tuple[Ground, ...]]:
    """``check_store_ground``, and the grounds read (each through ``store_ground``, held open in ``held``)."""

    if filesystem_unsafe not in _FILESYSTEM_UNSAFE:
        raise InstallRefused("filesystem_unsafe", f"filesystem_unsafe is {filesystem_unsafe!r}, not refuse or accept_risk")
    lines, grounds, seen = [], [], set()
    for folder in dict.fromkeys(folders):
        ground = store_ground(folder, held)
        grounds.append(ground)
        identity = ground.device, ground.inode, ground.below
        if identity in seen:
            continue  # the same place written another way: one answer, said once
        seen.add(identity)
        if ground.kind is not None and ground.kind not in REFUSED_FILESYSTEMS:
            continue
        shown = _shown(ground.where)
        if ground.kind is None:
            lines.append(f"the file-system type of {shown} was not read{_link_words(ground)}")
        else:
            if filesystem_unsafe != "accept_risk":
                detail = _STORE_GROUND.format(folder=shown, kind=ground.kind, quoted=_quoted(ground.where),
                                              link=_link_words(ground))
                raise InstallRefused("store_filesystem_unsupported", detail)
            lines.append(f"{shown} is on {ground.kind}, where SQLite's write-ahead log can damage a database; the risk "
                         f"was accepted{_link_words(ground)}")
    return tuple(lines), tuple(grounds)


def check_store_ground(folders, filesystem_unsafe: str = "refuse") -> tuple[str, ...]:
    """Refuse to make the stores on a refused kind of disk (``REFUSED_FILESYSTEMS``), before anything is made.

    For each folder: its ground is read (``store_ground``: the nearest folder that is there, resolved as the kernel
    resolves it, and its type); a refused kind is ``store_filesystem_unsupported``, the detail naming the folder
    read, the kind and the ways out (and a link on the way whose target is not there), unless
    ``filesystem_unsafe`` is ``accept_risk``: then the step goes on and one line names the folder, the kind and
    that the risk was accepted. A type that cannot be read refuses nothing: one line says it was not read. A
    ground that cannot be told is ``store_ground_undecided``. Returns those lines."""

    return _judge(folders, filesystem_unsafe)[0]


def _same(info: os.stat_result, ground: Ground) -> bool:
    return info.st_dev == ground.device and info.st_ino == ground.inode


def _still_on_ground(grounds: tuple[Ground, ...]) -> None:
    """Before the stores are made: each folder read still names the folder opened for it (``store_ground``).
    One moved or replaced since (a link put in its place, another folder renamed over it) is
    ``store_ground_changed``, and nothing is made."""

    for ground in grounds:
        try:
            same = _same(os.stat(ground.where), ground)
        except OSError:
            same = False
        if not same:
            raise InstallRefused("store_ground_changed", _CHANGED_BEFORE.format(where=_shown(ground.where)))


def _made_on_ground(grounds: tuple[Ground, ...], run: "_Run") -> None:
    """After the stores are made: every store this step made or found is in the folder opened when its disk was read.

    Each store's entry, opened from that folder's descriptor one name at a time and never through a link, must be
    on the opened folder's device and be the very file at the store's path, and a store made now must still be the
    file this step made and holds open (``_Run.proven``). A store elsewhere (a folder on the way moved or replaced
    meanwhile) is ``store_ground_changed``, naming it, and the step removes what it made (``_Run.undo``)."""

    for path, fd, name, mine in run.stores:
        run.proven(path, fd, name, mine)


# The step (install or upgrade) whose stores are being made: ``ensure_stores`` and ``ensure_ledger`` called inside
# it make and find the stores through the folders it judged (``_Run``).
_RUN: contextvars.ContextVar = contextvars.ContextVar("recursion_install_run", default=None)
# The folders of a step (those made through an opened folder, and the private folder a store is built in) are
# made by this one call, bound when the module is loaded.
_mkdir = os.mkdir
def _ensure_homes(paths: Owned, run: _Run) -> bool:
    made = ensure_dir(paths.state_root, paths.homes, mode=_DIR_MODE)
    if made:
        run.made_at(paths.homes)
    check_private_dir(paths.state_root, paths.homes, required=True)
    return made


def _ed25519():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        return None
    return (Ed25519PrivateKey, serialization)


def install(roots: Roots, exec_args: tuple[str, ...], *, anchor_public_key: str | None = None,
            make_anchor: bool = False, on_anchor_made=None) -> Plan:
    """Create the stores and the route homes' custody root, then write the unit. The same bytes
    already there change nothing; other bytes, a unit another user could change (another user's, or
    writable by group or world) and a custody root open to anyone else or unusable by its owner are
    refused before anything is made; the root as made (or as another caller made it meanwhile) is held
    to the same rule before the unit is written. A unit found is held open until the answer and checked against
    its bytes and then its path last (``still_holds``, then ``still_names``): one removed, replaced or rewritten
    in place meanwhile is ``unit_missing`` or ``unit_changed``. A failure
    after the stores are begun (that, or a store refused after the other was made) removes what this run
    made (the stores, the folders made for them, a key made now) and names any path it could not remove;
    the stores found are left as they are. ``anchor_public_key``
    is passed to ``ensure_ledger``; the default None is the command, which has no key. A platform
    with no ``os.geteuid`` is refused ``platform_unsupported`` (one line naming the platform) before
    any path is read or written. With ``make_anchor`` (``recursiond install``) the ledger is bound to the
    install's own key, made on a fresh profile (``find_anchor``, ``make_anchor_key``); key, ledger and
    ``install.json``'s ``authority_anchor`` that disagree are refused before anything is made.
    ``on_anchor_made(path)``, if given, is called once when a key made now is kept: when the install ends
    made."""

    paths = owned_paths(roots)
    unit = render_unit(exec_args, paths.state_home if paths.chosen else None).encode()
    check_dirs(paths.home, paths.unit_dir)
    with contextlib.ExitStack() as held:  # a unit found stays open until the answer: its inode is not reused
        unlocked = _lock_profile(paths, held)  # one install or upgrade of this profile at a time, to the answer
        present = os.path.lexists(paths.unit)
        if present:
            read = held.enter_context(held_regular(paths.unit))  # checked against the path while open
            current, info = read
            if current != unit:
                raise InstallRefused("unit_differs", f"{paths.unit} holds another unit; `recursiond upgrade` replaces it")
            why = file_untrusted(paths.unit, info)
            if why:
                raise InstallRefused("unit_untrusted", f"{why}; `recursiond upgrade` writes it again, ours and 0644")
        check_state_root(paths)  # a chosen place: before anything is made
        check_private_dir(paths.state_root, paths.homes)  # before anything is made
        # before anything is made or opened; each folder read stays open until the answer (``store_ground``)
        ground, grounds = _judge(_store_folders(paths), held=held)
        if unlocked:
            ground += (unlocked,)
        found = _found(paths, anchor_public_key, make_anchor)  # before anything is made
        _still_on_ground(grounds)  # the folders read still name the folders opened: nothing swapped since
        run = _Run(grounds, held)  # the stores made through the folders opened, and undone on a failure
        published: list[str] = []  # the unit's path once the new unit is at its name: nothing made is undone then
        token = _RUN.set(run)
        try:
            made = ensure_stores(paths)  # first: a unit is never left naming a daemon whose stores are missing
            ledger, anchor = _anchor_and_ledger(paths, anchor_public_key, found, make_anchor, on_anchor_made)
            _made_on_ground(grounds, run)  # each store made or found is in the folder whose disk was read
            homes = _ensure_homes(paths, run)
            if present:
                _fsync_dir(paths.unit_dir)
                still_holds(paths.unit, read)  # the bytes read, first: an in-place rewrite shows here
                still_names(paths.unit, info)  # last: the path still names the file that was read
            else:
                ensure_dir(paths.home, paths.unit_dir, mode=_DIR_MODE)
                write_exclusive(paths.unit, unit, _UNIT_MODE, published=published.append)
        except BaseException as exc:
            if published:  # the unit is at its name: what it needs stays with it
                _kept(paths, anchor, on_anchor_made)
                refusal = _kept_with_unit(exc, paths)
                if refusal is exc:
                    raise
                raise refusal from None
            refusal = run.undone(exc)  # nothing this run made is left; what could not be removed is named
            if refusal is exc:
                raise
            raise refusal from None
        finally:
            _RUN.reset(token)
        _kept(paths, anchor, on_anchor_made)
        return _plan("install", not present or _any_created(made) or homes or ledger[1], paths, made, ledger, anchor,
                     ground)


def upgrade(roots: Roots, exec_args: tuple[str, ...], *, anchor_public_key: str | None = None,
            make_anchor: bool = False, on_anchor_made=None) -> Plan:
    """Make any missing store and the route homes' custody root, and rewrite the unit to what
    ``install`` would write now. A missing unit, and a custody root open to anyone else or unusable by
    its owner, are refused before anything is made; the root as made is held to the same rule before
    the unit is rewritten. A unit whose daemon may keep its state in another folder (``state_elsewhere``:
    its own ``XDG_STATE_HOME``, an ``EnvironmentFile``, the manager's value passed through) is refused
    ``unit_state_elsewhere`` before anything is made: replacing it would point the daemon at another
    state folder, without the revocations and breaker trips kept in its own. The same bytes are not
    written again unless
    another user could change the file; a unit kept is held open until the answer and checked
    against its bytes and then its path last, as in ``install``, whose words on a refusal after the stores
    apply. A platform with no ``os.geteuid`` is refused
    ``platform_unsupported`` (one line naming the platform) before any path is read or written.
    ``make_anchor`` and ``on_anchor_made`` as in ``install``: a profile installed before the key existed
    gets it here."""

    paths = owned_paths(roots)
    unit = render_unit(exec_args, paths.state_home if paths.chosen else None).encode()
    check_dirs(paths.home, paths.unit_dir)
    if not os.path.lexists(paths.unit):
        raise InstallRefused("unit_missing", f"no unit at {paths.unit}; `recursiond install` writes it")
    with contextlib.ExitStack() as held:  # the unit read is held open until the answer
        unlocked = _lock_profile(paths, held)  # one install or upgrade of this profile at a time, to the answer
        read = held.enter_context(held_regular(paths.unit))
        data, info = read
        matches = data == unit
        current = matches and not file_untrusted(paths.unit, info)
        why = None if matches else state_elsewhere(data, paths.home, paths.state_home)
        if why:  # the S6 sweep's F1 on #410: before anything is made, the unit left as it is
            raise InstallRefused("unit_state_elsewhere", _elsewhere_detail(paths, data, why))
        check_state_root(paths)  # a chosen place: before anything is made
        check_private_dir(paths.state_root, paths.homes)  # before anything is made
        # before anything is made or opened; each folder read stays open until the answer (``store_ground``)
        ground, grounds = _judge(_store_folders(paths), held=held)
        if unlocked:
            ground += (unlocked,)
        found = _found(paths, anchor_public_key, make_anchor)  # before anything is made
        _still_on_ground(grounds)  # the folders read still name the folders opened: nothing swapped since
        run = _Run(grounds, held)  # the stores made through the folders opened, and undone on a failure
        published: list[str] = []  # the unit's path once the new unit replaced the old: nothing made is undone then
        token = _RUN.set(run)
        try:
            made = ensure_stores(paths)
            ledger, anchor = _anchor_and_ledger(paths, anchor_public_key, found, make_anchor, on_anchor_made)
            _made_on_ground(grounds, run)  # each store made or found is in the folder whose disk was read
            homes = _ensure_homes(paths, run)
            # The unit read is checked again whether it is kept or replaced: the bytes read, first (an in-place
            # rewrite shows here), then the path, last (it still names the file that was read). A unit edited
            # after it was judged above (``state_elsewhere``) is refused, never written over.
            still_holds(paths.unit, read)
            still_names(paths.unit, info)
            if current:
                _fsync_dir(paths.unit_dir)
            else:
                replace_regular(paths.unit, unit, _UNIT_MODE, published=published.append)
        except BaseException as exc:
            if published:  # the new unit replaced the old: what it needs stays with it
                _kept(paths, anchor, on_anchor_made)
                refusal = _kept_with_unit(exc, paths)
                if refusal is exc:
                    raise
                raise refusal from None
            refusal = run.undone(exc)  # nothing this run made is left; what could not be removed is named
            if refusal is exc:
                raise
            raise refusal from None
        finally:
            _RUN.reset(token)
        _kept(paths, anchor, on_anchor_made)
        return _plan("upgrade", not current or _any_created(made) or homes or ledger[1], paths, made, ledger, anchor,
                     ground)


def uninstall(roots: Roots) -> Plan:
    """Remove the unit this installer wrote. Refused while it is enabled, or if another wrote it. The unit
    is removed while the file read is still held open, after the path was checked to name it."""

    if type(roots) is not Roots:
        raise InstallRefused("roots")
    paths = owned_paths(Roots(home=roots.home))
    check_dirs(paths.home, paths.unit_dir)
    if os.path.lexists(paths.enabled):
        raise InstallRefused("unit_enabled", f"run `systemctl --user disable --now {UNIT_NAME}` first")
    if not os.path.lexists(paths.unit):
        return _plan("uninstall", False, paths)
    try:
        with held_regular(paths.unit) as (data, _):  # checked against the path while held; removed while held
            if not _has_marker(data):
                raise InstallRefused("unit_not_ours", f"{paths.unit} was not written by `recursiond install`; it is left as it is")
            return _plan("uninstall", unlink_regular(paths.unit), paths)
    except InstallRefused as refusal:
        if refusal.kind != "unit_missing":
            raise
        return _plan("uninstall", False, paths)  # removed since the lexists above: nothing is left to remove


def leftovers(roots: Roots) -> tuple[str, ...]:
    """The files ``uninstall`` removes that are present now: the unit. The stores stay (question 3)."""

    if type(roots) is not Roots:
        raise InstallRefused("roots")
    paths = owned_paths(Roots(home=roots.home))
    return (paths.unit,) if os.path.lexists(paths.unit) else ()
