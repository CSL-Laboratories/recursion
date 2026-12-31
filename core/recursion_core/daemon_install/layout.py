"""The paths one user's install owns, and the file operations on them.

A root is resolved once (links above it are the administrator's, such as ``/home`` pointing at
``/var/home``). Under a root, every folder this package creates and every file it writes or removes
is reached without following a link: a link there is refused (``symlink_refused`` at a folder,
``not_regular`` at a file), and so is a folder there that another user owns or that group or world
can write (``folder_untrusted``). Nothing
here reads ``os.environ`` or the process's home folder; the caller passes the roots, and the person's
``XDG_STATE_HOME`` as it read it.

The state folder is named in one place, ``state_home`` (with ``chosen_state_home`` and
``default_state_home`` under it): the person's ``XDG_STATE_HOME`` when it is set to an absolute path,
else ``<home>/.local/state``, the standard's default, with ``recursion`` under it. An empty value is the
default, as the standard reads it; a relative value is refused ``state_home_relative``. The installer,
the unit it writes, the command layer, the daemon's start and its installed-profile check all take the
folder from here.
"""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import stat
import sys
from dataclasses import dataclass

from .errors import InstallRefused
from .unit import MAX_SERVICE_BYTES, STATE_HOME, UNIT_NAME

# Where the daemon opens its stores, under its state folder (tests/test_daemon_install.py holds these
# to the daemon's own names): daemon/__main__.py's "recursion", daemon/breaker.py's STORE_DIR and
# STORE_FILE, daemon/plugins.py's REVOCATION_FILE and LEDGER_FILE.
STATE_FOLDER = "recursion"
STORE_FOLDER = "plugin-security"
BREAKER_FILE = "breaker.sqlite3"
REVOCATION_FILE = "revoked.sqlite3"
LEDGER_FILE = "ledger.sqlite3"  # daemon/plugins.py LEDGER_FILE; created only once the anchor key is known
# The route homes' custody root: daemon/launcher.py makes each route home at <state>/homes/<engine>
# (its private_dir), and setup.route_home.check refuses a root that is missing or not owner-only, so
# install makes it, 0700, before the first launch (lane INSTALL's question 15).
HOMES_FOLDER = "homes"
# The install's own authority key (Ed25519, PKCS#8 PEM, owner-only): <home>/.config/recursion/authority/anchor.key.
# Under the configuration folder, which the command layer holds to ~/.config (config_home_elsewhere).
CONFIG_FOLDER = "recursion"
AUTHORITY_FOLDER = "authority"
ANCHOR_KEY_FILE = "anchor.key"


@dataclass(frozen=True)
class Roots:
    """``home`` is the user's home folder as the user manager sees it (``%h``). ``state_home`` is the
    person's ``XDG_STATE_HOME`` as the caller read it: None or empty is the default."""

    home: str
    state_home: str | None = None


@dataclass(frozen=True)
class Owned:
    home: str              # the resolved root
    unit_dir: str          # <home>/.config/systemd/user
    unit: str              # <unit_dir>/recursion-daemon.service
    enabled: str           # <unit_dir>/default.target.wants/recursion-daemon.service, made by `enable`
    state: str             # <state_home>/recursion, the daemon's state folder under the unit
    store_dir: str         # <state>/plugin-security
    breaker_store: str     # <store_dir>/breaker.sqlite3
    revocation_store: str  # <store_dir>/revoked.sqlite3
    ledger: str            # <store_dir>/ledger.sqlite3, the authority ledger (not created until the anchor key is passed)
    homes: str             # <state>/homes, the route homes' custody root (route_home.check's root)
    state_home: str = ""   # the folder the state folder is in: <home>/.local/state, or the chosen place
    state_root: str = ""   # where the state folders are made from: the home, or the chosen place itself
    chosen: bool = False   # True when XDG_STATE_HOME chose another place than the default
    config: str = ""       # <home>/.config/recursion: install.json's folder (plugins/) is in it
    authority_dir: str = ""  # <config>/authority, 0700
    anchor_key: str = ""   # <authority_dir>/anchor.key, the install's own authority key, 0600


def owned_paths(roots: Roots) -> Owned:
    if type(roots) is not Roots:
        raise InstallRefused("roots")
    value = roots.state_home
    if value is not None and type(value) is not str:
        raise InstallRefused("roots")
    home = _directory_root(roots.home)
    unit_dir = os.path.join(home, ".config", "systemd", "user")
    chosen = chosen_state_home(home, value)
    base = _real_folder(chosen) if chosen is not None else default_state_home(home)
    state = os.path.join(base, STATE_FOLDER)
    store_dir = os.path.join(state, STORE_FOLDER)
    config = os.path.join(home, ".config", CONFIG_FOLDER)
    authority_dir = os.path.join(config, AUTHORITY_FOLDER)
    return Owned(
        home=home,
        unit_dir=unit_dir,
        unit=os.path.join(unit_dir, UNIT_NAME),
        enabled=os.path.join(unit_dir, "default.target.wants", UNIT_NAME),
        state=state,
        store_dir=store_dir,
        breaker_store=os.path.join(store_dir, BREAKER_FILE),
        revocation_store=os.path.join(store_dir, REVOCATION_FILE),
        ledger=os.path.join(store_dir, LEDGER_FILE),
        homes=os.path.join(state, HOMES_FOLDER),
        state_home=base,
        state_root=base if chosen else home,
        chosen=chosen is not None,
        config=config,
        authority_dir=authority_dir,
        anchor_key=os.path.join(authority_dir, ANCHOR_KEY_FILE),
    )


def default_state_home(home: str) -> str:
    """``<home>/.local/state``: the standard's default for ``XDG_STATE_HOME``."""

    _check_path_text(home, "root")
    return os.path.join(home, *STATE_HOME.split("/"))


def chosen_state_home(home: str, value: str | None) -> str | None:
    """The place the person chose with ``XDG_STATE_HOME``, or None when the default applies.

    Unset or empty is the default, as the standard and the daemon read it; so is a value naming the
    default itself (links followed). A relative value is refused ``state_home_relative``: it would name
    a folder relative to wherever a process starts, so the stores could be made in one place and the
    daemon look in another. The text names the value and the way out."""

    if value is not None and type(value) is not str:
        raise InstallRefused("roots")
    if not value:
        return None
    _check_path_text(value, "state_home_invalid")
    default = default_state_home(home)
    if not os.path.isabs(value):
        raise InstallRefused(
            "state_home_relative",
            f"XDG_STATE_HOME is {value}, a relative path, which names no folder for sure. Set it to an "
            f"absolute path, or unset it to keep the state in {default}")
    if os.path.realpath(value) == os.path.realpath(default):
        return None
    return value


def state_home(home: str, value: str | None) -> str:
    """The folder the daemon's state folder is in: the chosen place, else the default.

    The chosen place's real folder is taken from the home's own walk (``_directory_root``) at its nearest
    folder that is there, never from ``os.path.realpath`` before it: a link another user owns on the way is
    refused ``folder_untrusted``, and a link of the person's own is followed to the real folder."""

    chosen = chosen_state_home(home, value)
    return _real_folder(chosen) if chosen is not None else default_state_home(home)


def _real_folder(path: str) -> str:
    """``path``'s real folder: the nearest folder of it that is there, walked as the home is walked (each link
    on the way root's or ours), then the parts below it, which are not there yet."""

    nearest = path
    while not os.path.lexists(nearest) and os.path.dirname(nearest) != nearest:
        nearest = os.path.dirname(nearest)
    real = _directory_root(nearest)
    # relpath would cancel a missing component against '..' before we can reject it.
    rest = path[len(nearest):].lstrip(os.sep)
    if ".." in rest.split(os.sep):
        raise InstallRefused("folder_untrusted", f"{path} climbs out of {nearest}, the nearest folder there, "
                             "through folders that are not there yet; name the folder without '..'")
    return os.path.normpath(os.path.join(real, rest))


def state_folder(home: str, value: str | None) -> str:
    """``state_home(home, value)/recursion``: the daemon's state folder."""

    return os.path.join(state_home(home, value), STATE_FOLDER)


def check_state_root(paths: Owned) -> None:
    """Refuse a chosen place another user could change, before anything is made.

    A chosen place that is there is held to the home's own rule (``_directory_root``): ours, not
    writable by group or world, and every folder and link on the way root's or ours
    (``folder_untrusted``). A chosen place that is not there yet is made by ``ensure_state_root``
    under its nearest folder that is there, which must meet the same rule. The default needs
    nothing here: its folders are checked under the home as they always were."""

    if not paths.chosen:
        return
    _nearest_trusted(paths.state_root)


def ensure_state_root(paths: Owned) -> bool:
    """Make a chosen place that is not there (each new folder 0700), then hold it to the home's rule.
    True when a folder was made. The default: nothing to do here, False."""

    if not paths.chosen:
        return False
    nearest = _nearest_trusted(paths.state_root)
    created = nearest != paths.state_root and ensure_dir(nearest, paths.state_root, mode=0o700)
    if _directory_root(paths.state_root) != paths.state_root:
        raise InstallRefused("folder_untrusted", f"{paths.state_root} was replaced while it was made; run the command again")
    return created


def _nearest_trusted(path: str) -> str:
    nearest = path
    while not os.path.lexists(nearest) and os.path.dirname(nearest) != nearest:
        nearest = os.path.dirname(nearest)
    _directory_root(nearest)
    return nearest


def _refuse_without_geteuid() -> None:
    """A platform with no ``os.geteuid`` cannot take the owner check.

    ``install`` and ``upgrade`` answer this before they read or write a path. One line, and it names
    the platform (``sys.platform``). The kind is the command family's ``platform_unsupported``.
    """

    if hasattr(os, "geteuid"):
        return
    raise InstallRefused(
        "platform_unsupported",
        f"the per-user installer needs os.geteuid, which {sys.platform} does not provide",
    )


def _check_path_text(path: str, kind: str) -> None:
    detail = "a path must be text without a NUL byte"
    if type(path) is not str:
        raise InstallRefused(kind, detail)
    if "\x00" in path:
        raise InstallRefused(kind, detail)
    if not path.isascii():
        try:
            path.encode("utf-8")
        except UnicodeEncodeError:
            raise InstallRefused(kind, "a path must be encodable as UTF-8") from None


def _directory_root(path: object) -> str:
    """The home, resolved, after checking that no other user can change what it names.

    Each folder from ``/`` to the home is resolved as the kernel does (links followed, at most
    ``_MAX_LINKS``): each must be root's or ours and not writable by group or world unless sticky,
    and each link on the way root's or ours (``folder_untrusted``). The home itself must be ours and
    not writable by group or world at all. The rule ``plugin_security.stores`` holds a store's
    folders to. Where ``os.geteuid`` is absent the walk is not started: ``platform_unsupported``.
    """

    _refuse_without_geteuid()
    if type(path) is not str or not os.path.isabs(path):
        raise InstallRefused("relative_path", "a root is an absolute path")
    _check_path_text(path, "root")
    trusted = (0, os.geteuid())
    names = [name for name in path.split("/") if name]
    current, links = "/", 0
    root_info = walked = os.lstat("/")
    _trusted_folder("/", root_info, trusted)
    while names:
        candidate = os.path.join(current, names.pop(0))
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            raise InstallRefused("root", f"{path} is not a folder") from None
        except OSError as exc:  # a folder on the way that cannot be searched, an I/O error
            raise InstallRefused("folder_untrusted", f"{candidate}: {type(exc).__name__}") from None
        if stat.S_ISLNK(info.st_mode):
            if info.st_uid not in trusted:
                raise InstallRefused("folder_untrusted", f"{candidate} is a link another user owns")
            links += 1
            if links > _MAX_LINKS:
                raise InstallRefused("folder_untrusted", f"more than {_MAX_LINKS} links on the way to {path}")
            try:
                target = os.readlink(candidate)
            except OSError as exc:  # removed or replaced since the lstat above
                raise InstallRefused("folder_untrusted", f"{candidate}: {type(exc).__name__}") from None
            if target.startswith("/"):
                current = "/"
                walked = root_info
            names[:0] = [part for part in target.split("/") if part]
            continue
        if not stat.S_ISDIR(info.st_mode):
            raise InstallRefused("root", f"{path} is not a folder")
        _trusted_folder(candidate, info, trusted)
        walked = info
        current = candidate
    try:
        home = os.lstat(current)
    except OSError as exc:
        raise InstallRefused("folder_untrusted", f"{current}: {type(exc).__name__}") from None
    if not stat.S_ISDIR(home.st_mode) or (home.st_dev, home.st_ino) != (walked.st_dev, walked.st_ino):
        raise InstallRefused("folder_untrusted", f"{current} changed during the folder walk")
    if home.st_uid != os.geteuid():
        raise InstallRefused("folder_untrusted", f"{current} is owned by another user")
    if home.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise InstallRefused("folder_untrusted", f"{current} can be written by group or world; `chmod go-w` it")
    return os.path.normpath(current)


_MAX_LINKS = 40  # Linux's MAXSYMLINKS


def _trusted_folder(path: str, info: os.stat_result, trusted: tuple) -> None:
    if info.st_uid not in trusted:
        raise InstallRefused("folder_untrusted", f"{path} is owned by another user")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not info.st_mode & stat.S_ISVTX:
        raise InstallRefused("folder_untrusted", f"{path} is writable by group or world and not sticky")


def ensure_dir(root: str, path: str, *, mode: int = 0o700) -> bool:
    """Create ``path`` and the folders between it and ``root``. True when anything was created.

    Every new folder gets ``mode`` (less the umask). An existing folder is left as it is, if
    ``_existing_folder`` accepts it: a link, a file, or a folder another user owns or can write
    on the way is refused instead of being used.
    """

    if type(mode) is not int or not 0 <= mode <= 0o7777:
        raise InstallRefused("folder_untrusted", "invalid directory mode")
    created = False
    for cur in _folders_below(root, path):
        if _existing_folder(cur):
            continue
        try:
            os.mkdir(cur, mode)
        except FileExistsError:  # another caller made it since the look above: the same rule holds for it
            if not _existing_folder(cur):
                raise InstallRefused("folder_untrusted", f"{cur} is not there after creation; run the command again")
            continue
        created = True
    return created


def check_dirs(root: str, path: str) -> None:
    """Refuse what ``ensure_dir`` would refuse at any folder between ``root`` and ``path`` that exists."""

    for cur in _folders_below(root, path):
        _existing_folder(cur)


def check_private_dir(root: str, path: str, *, required: bool = False) -> None:
    """``check_dirs``, and ``path`` itself, if it is there, open to nobody else at all (no bit of
    0o077) and usable by its owner (read, write and search): the route homes' custody root, which
    ``setup.route_home.check`` (lane INSTALL's #401, a separate pull request) holds to the first rule
    and the launcher's ``private_dir`` (``daemon/launcher.py``) needs the second for. With ``required``,
    ``path`` must be there: the check after the root was made, which a missing root must not pass."""

    check_dirs(root, path)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if required:
            raise InstallRefused("folder_untrusted", f"{path} is not there: it was removed after it was made; "
                                 "run the command again") from None
        return
    _check_folder(path, info)
    if info.st_mode & 0o077:
        raise InstallRefused("folder_untrusted", f"{path} is open to group or world; route homes need it owner-only: `chmod 700` it")
    if (info.st_mode & stat.S_IRWXU) != stat.S_IRWXU:
        raise InstallRefused("folder_untrusted", f"{path} must be readable, writable and searchable by its owner; `chmod 700` it")


def _folders_below(root: str, path: str) -> list[str]:
    _check_path_text(root, "path_escapes")
    _check_path_text(path, "path_escapes")
    spelling = path.replace("/", os.sep)
    if ".." in spelling.split(os.sep):
        raise InstallRefused("path_escapes", path)
    try:
        rel = os.path.relpath(path, root)
    except ValueError:  # different drives on Windows, or an empty path
        raise InstallRefused("path_escapes", path) from None
    if rel in (".", "..") or rel.startswith(".." + os.sep) or os.path.isabs(rel):
        raise InstallRefused("path_escapes", path)
    folders, cur = [], root
    for part in rel.split(os.sep):
        cur = os.path.join(cur, part)
        folders.append(cur)
    return folders


def _existing_folder(path: str) -> bool:
    """True for an existing folder this installer may use, False when nothing is there.

    Refused: a link (``symlink_refused``), something that is not a folder (``not_a_directory``), and
    a folder another user owns or that group or world can write (``folder_untrusted``): another user
    could put a unit there, or take ours away. The same rule ``plugin_security.stores`` holds a
    store's folder to.
    """

    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    _check_folder(path, info)
    return True


def _check_folder(path: str, info: os.stat_result) -> None:
    if stat.S_ISLNK(info.st_mode):
        raise InstallRefused("symlink_refused", path)
    if not stat.S_ISDIR(info.st_mode):
        raise InstallRefused("not_a_directory", path)
    if info.st_uid != os.geteuid():
        raise InstallRefused("folder_untrusted", f"{path} is owned by another user")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise InstallRefused("folder_untrusted", f"{path} can be written by group or world; `chmod go-w` it")


def read_regular(path: str) -> bytes:
    """Read a regular file of at most 1 MiB. A link is refused, not followed.

    The open does not block (``O_NONBLOCK``): a FIFO or a device in the file's place is refused by
    the type check after it instead of holding the command at the open. Regular files ignore the flag.
    """

    return read_regular_and_stat(path)[0]


def read_regular_and_stat(path: str) -> tuple[bytes, os.stat_result]:
    """``read_regular``, with the ``fstat`` of the descriptor the bytes were read through: the owner
    and mode of the very file that was read. Before that descriptor is closed the path is looked up
    again and must still name the file read (``still_names``): while the descriptor is open its inode
    cannot be given to another file, so the comparison holds (after the close, a file made again at
    the path could take the freed number). A file not there at the open is ``unit_missing`` (the
    installer's code, as for every refusal here), not a file of the wrong type. The ``fstat`` returned
    is for ``file_untrusted``; a caller that must compare the path again uses ``held_regular``."""

    with held_regular(path) as read:
        return read[0], read[1]


@contextlib.contextmanager
def held_regular(path: str):
    """``read_regular_and_stat``'s read, yielding ``(bytes, fstat)`` with the descriptor still open, after
    ``still_names`` has passed. What the caller then does by name inside the block (``uninstall`` removes
    the unit) meets the file read unless another file was put at the name since that lookup: no
    call by name can close that last window, which this keeps to the few statements in the block."""

    _check_path_text(path, "not_regular")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise InstallRefused("platform_unsupported", "the file reader needs O_NOFOLLOW and O_NONBLOCK")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:  # not there (a concurrent uninstall removed it since the caller looked)
        raise InstallRefused("unit_missing", f"{path} is not there; run the command again") from None
    except OSError as exc:
        # A link at the name (O_NOFOLLOW) or a socket there (the non-blocking open takes a FIFO, not a
        # socket) is the file's type; any other error (too many open files, an I/O error) is the error
        # itself, which setup.run answers as filesystem_error with the error and the path.
        if exc.errno in (errno.ELOOP, errno.ENXIO):
            raise InstallRefused("not_regular", path) from exc
        raise
    try:
        info = os.fstat(fd)
        if not _is_reg(info.st_mode):
            raise InstallRefused("not_regular", path)
        chunks, size = [], 0
        while True:
            try:
                block = os.read(fd, min(1 << 16, MAX_SERVICE_BYTES + 1 - size))
            except InterruptedError:
                continue
            if not block:
                break
            size += len(block)
            if size > MAX_SERVICE_BYTES:
                raise InstallRefused("too_large", path)
            chunks.append(block)
        still_names(path, info)  # while the descriptor is open: the inode is not free to be reused
        read = _Held((b"".join(chunks), info))
        read.fd = fd
        yield read
    finally:
        os.close(fd)


class _Held(tuple):
    """``(bytes, fstat)`` from ``held_regular``, with ``.fd``, the descriptor still open, for ``still_holds``."""

    fd: int


def still_holds(path: str, read: _Held) -> None:
    """Refuse ``unit_changed`` unless the file still held open holds the bytes read from it: its owner can
    rewrite a file in place (the same inode), which ``still_names`` cannot see. Read again through the
    held descriptor from the start, one byte past the length read, so an append shows too."""

    data = read[0]
    offset = 0
    while True:
        try:
            block = os.pread(read.fd, min(1 << 16, len(data) + 1 - offset), offset)
        except InterruptedError:
            continue
        if not block:
            if offset == len(data):
                return
            break
        if block != data[offset:offset + len(block)]:
            break
        offset += len(block)
    raise InstallRefused("unit_changed", f"{path} was rewritten while it was read; run the command again")


def still_names(path: str, info: os.stat_result) -> None:
    """Refuse unless ``path`` still names the file ``info`` describes (the same device and inode): removed
    meanwhile (a concurrent ``uninstall``) is ``unit_missing``, replaced is ``unit_changed``; nothing is
    written either way, and the command run again reads what is there then. Sound only while a
    descriptor of that file is open, which is why ``held_regular`` calls it before the close."""

    try:
        now = os.lstat(path)
    except FileNotFoundError:
        raise InstallRefused("unit_missing", f"{path} was removed while it was read; run the command again") from None
    if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
        raise InstallRefused("unit_changed", f"{path} was replaced while it was read; run the command again")
    if now.st_uid != info.st_uid and now.st_uid != os.geteuid():
        raise InstallRefused("unit_changed", f"{path} changed owner while it was read")
    if (now.st_mode & ~info.st_mode) & (stat.S_IWGRP | stat.S_IWOTH):
        raise InstallRefused("unit_changed", f"{path} became writable by others while it was read")


def file_untrusted(path: str, info: os.stat_result) -> str:
    """Why another user could change the file ``info`` describes (take it from
    ``read_regular_and_stat``, so it is the file that was read; ``path`` only names it): it is
    another user's, or group or world can write it. ``""`` when only we can. The folder rule above,
    held for a file this package accepts as it is (the unit ``install`` finds already in place). Owner
    and mode bits only: POSIX ACLs are not read, as for the folders and the stores. No lookup, so it
    raises nothing."""

    if info.st_uid != os.geteuid():
        return f"{path} is owned by another user"
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{path} can be written by group or world"
    return ""


def _reconcile_published(path: str, mine: tuple[int, int], published) -> bool:
    """Confirm whether ``mine`` reached ``path`` and notify ``published`` if it did."""

    with contextlib.suppress(OSError):
        now = os.lstat(path)
        if (now.st_dev, now.st_ino) == mine:
            if published is not None:
                published(path)
            return True
    return False


def write_exclusive(path: str, data: bytes, mode: int, published=None) -> None:
    """Create ``path`` as a new regular file holding ``data``. Anything already there is refused.
    ``published(path)``, if given, is called once the file is at its name, before the temporary name is removed
    and the folder synced: a failure after that call leaves the new file in place."""

    _publish(path, data, mode, published, replace=False)


def replace_regular(path: str, data: bytes, mode: int, published=None, *, expected: _Held | None = None) -> None:
    """Replace a regular file with ``data``. One lookup decides: nothing there (a concurrent
    ``uninstall``) is ``unit_missing``; a link (refused, not followed) or anything but a regular file
    is ``not_regular``; a regular file is replaced (one removed after the lookup is written anew).
    ``published(path)``, if given, is called once the new file is at its name, before the folder is synced:
    a failure after that call leaves the new file in place and the old one gone. With a held
    ``expected``, verify the old file again after staging the new one."""

    _check_path_text(path, "not_regular")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise InstallRefused("unit_missing", f"{path} is not there; run the command again") from None
    if not stat.S_ISREG(info.st_mode):
        raise InstallRefused("not_regular", path)
    _publish(path, data, mode, published, replace=True, expected=expected)


def _discard_temp(tmp: str, mine: tuple[int, int] | None) -> None:
    """A temporary name reused by another writer is theirs to clean up."""

    with contextlib.suppress(FileNotFoundError):
        if mine is not None:
            info = os.lstat(tmp)
            if (info.st_dev, info.st_ino) != mine:
                return
        os.unlink(tmp)


def _publish(path: str, data: bytes, mode: int, published, *, replace: bool, expected=None) -> None:
    """Track the staged inode before publishing, including when a system call is interrupted."""

    tmp = _write_temp(path, data, mode)
    mine = None
    landed = False
    cleanup = True
    try:
        info = os.lstat(tmp)
        if not stat.S_ISREG(info.st_mode):
            cleanup = False  # our temporary file was regular, so this entry belongs to someone else
            raise InstallRefused("not_regular", tmp)
        mine = (info.st_dev, info.st_ino)
        if replace:
            if expected is not None:
                still_holds(path, expected)
                still_names(path, expected[1])
            os.replace(tmp, path)
        else:
            try:
                os.link(tmp, path, follow_symlinks=False)
            except FileExistsError:
                raise InstallRefused("already_present", path) from None
        landed = True
        if published is not None:
            published(path)
    except BaseException:
        if not landed and mine is not None:
            landed = _reconcile_published(path, mine, published)
        raise
    finally:
        if cleanup and (not replace or not landed):
            _discard_temp(tmp, mine)
    _fsync_dir(os.path.dirname(path) or ".")


def _take_away(fd: int, name: str, mine: tuple[int, int]) -> tuple[str, str]:
    """Remove the file ``name`` of the opened folder ``fd`` only if, at the moment it is removed, it is the very
    file ``mine`` this run made: the entry is first renamed to a fresh name of this run in the same folder, where
    no other program puts a file, and the file at that name is compared with ``mine``; only then is it unlinked. A
    file of another program found so is put back at its name (never over a file put there since) and kept.
    Returns ("removed", ""), ("gone", "") when nothing is at the name, ("other", "") when another file is there,
    or ("left", the name the run's file is at) when it could not be removed."""

    aside = f".{name}.{secrets.token_hex(8)}.gone"
    try:
        os.rename(name, aside, src_dir_fd=fd, dst_dir_fd=fd)
    except FileNotFoundError:
        return "gone", ""
    except OSError:
        return "left", name
    try:
        info = os.stat(aside, dir_fd=fd, follow_symlinks=False)
    except OSError:
        return "left", aside
    if (info.st_dev, info.st_ino) == mine:
        try:
            os.unlink(aside, dir_fd=fd)
        except FileNotFoundError:
            return "gone", ""
        except OSError:
            return "left", aside
        return "removed", ""
    try:  # another program's file: back at its name, never over one put there since
        os.link(aside, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os.unlink(aside, dir_fd=fd)
    except OSError:
        with contextlib.suppress(OSError):
            os.stat(name, dir_fd=fd, follow_symlinks=False)
            return "other", ""
        with contextlib.suppress(OSError):
            os.rename(aside, name, src_dir_fd=fd, dst_dir_fd=fd)
    return "other", ""


def unlink_regular(path: str) -> bool:
    """Remove the regular file at ``path``. Missing is not an error (False), also when another caller
    removed it between this function's one lookup and its unlink; a link or folder is refused."""

    _check_path_text(path, "not_regular")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(info.st_mode):
        raise InstallRefused("not_regular", path)
    if not hasattr(os, "O_DIRECTORY"):
        raise InstallRefused("platform_unsupported", "syncing the folder after removal needs O_DIRECTORY")
    try:
        os.unlink(path)
    except FileNotFoundError:  # removed by another caller since the lookup above
        return False
    _fsync_dir(os.path.dirname(path) or ".")
    return True


def write_all_fd(fd: int, data: bytes | bytearray | memoryview) -> None:
    """Write the entire buffer, advancing by bytes even for a typed memoryview."""

    # A readonly view may still reference a mutable exporter. Keep the bytes path zero-copy.
    if type(data) is not bytes:
        with memoryview(data) as source:
            data = source.tobytes()
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view)
        except InterruptedError:
            continue
        if type(written) is not int or written > len(view):
            raise OSError(errno.EIO, "invalid write count")
        if written <= 0:
            raise OSError(errno.EIO, "short write made zero progress")
        view = view[written:]


def _write_temp(path: str, data: bytes, mode: int) -> str:
    """Write ``data`` to a new file with a fresh name beside ``path``; fsynced, mode exactly ``mode``."""

    _check_path_text(path, "not_regular")
    if type(mode) is not int or not 0 <= mode <= 0o7777:
        raise InstallRefused("unit_untrusted", "invalid file mode")
    if not hasattr(os, "O_NOFOLLOW"):
        raise InstallRefused("platform_unsupported", "the file writer needs O_NOFOLLOW")
    tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.{secrets.token_hex(8)}.tmp")
    mine = None
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        try:
            info = os.lstat(tmp)
            mine = (info.st_dev, info.st_ino)
            os.fchmod(fd, mode)
            write_all_fd(fd, data)
            os.fsync(fd)
            still_names(tmp, os.fstat(fd))
        finally:
            os.close(fd)
    except BaseException:
        _discard_temp(tmp, mine)
        raise
    return tmp


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _is_reg(mode: int) -> bool:
    return (mode & 0o170000) == 0o100000
