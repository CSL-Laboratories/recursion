"""Descriptor-held store creation, verification and rollback for the per-user installer."""

from __future__ import annotations

import contextlib
import errno
import sqlite3
import stat
from dataclasses import dataclass
from importlib import import_module

from .errors import InstallRefused
from .layout import Owned


# The sentence added to a failure after which this step could not remove all it made.
_NOT_CLEANED = (" This run could not remove what it made at {paths}: remove {it} once nothing uses {it}, then run "
                "the command again.")
# The sentence added to a failure after the unit was put at its name (its folder not synced, its temporary name not
# removed): the unit stays, and so does every store, key and ledger this step made, which the daemon it starts needs.
_PUBLISHED = (" The unit at {unit} was put in place before this failure, so this run removes nothing it made: the "
              "daemon the unit starts needs its stores, and its authority key and ledger where this run made them. "
              "Run the command again: it finds the unit and the stores in place.")
# The sentence added to a failure when the key this step made is no longer at its name, so it was not removed.
_KEY_MOVED = (" The authority key this run made at {path} was moved or replaced while the command ran, so this run "
              "could not remove it: what is at {path} now is left as it is, and the key moved away is not bound to a "
              "ledger; remove it wherever it was moved, then run the command again.")


# How long a second install or upgrade of one profile waits for the first to end, in seconds: 0 (the default)
# refuses it at once, None waits as long as the first runs. A module value of the draft: a settings row to come.
INSTALL_LOCK_WAIT: float | None = 0.0
# How often a waiting install or upgrade looks again whether the first has ended, in seconds; a settings row to come.
INSTALL_LOCK_POLL = 0.05
# The whole detail of ``install_running``: another install or upgrade of the same profile holds its lock.
_RUNNING = ("another install of this profile is running (recursiond install or upgrade for {home}), so this one made "
            "nothing. Let it end, then run the command again.")
# The plan's line when the profile cannot be locked here (a disk that keeps no such locks): the step goes on.
_UNLOCKED = ("{home} could not be locked for this step ({why}), so it ran without the profile's lock: run one "
             "install or upgrade of this profile at a time")


def _lock_profile(paths: Owned, held: contextlib.ExitStack) -> str:
    """One install or upgrade of a profile at a time: the profile's home folder is opened and locked (``flock``)
    for the whole step, from its first judgment to its last link, and let go at the answer (``held``). A second
    step of the same profile waits ``INSTALL_LOCK_WAIT`` seconds for the first to end, looking again every
    ``INSTALL_LOCK_POLL`` seconds, and is then ``install_running`` with nothing made. Returns "" when locked, or the
    plan's line saying why the home could not be locked (a platform or disk that keeps no such locks): the step
    then goes on, and that line says to run one at a time."""

    try:
        import fcntl
    except ImportError:
        return api._UNLOCKED.format(home=api._shown(paths.home), why="this platform has no flock")
    try:
        fd = api.os.open(paths.home, api._FOLDER_OPEN | getattr(api.os, "O_NONBLOCK", 0))  # the resolved home, never a link
    except OSError as exc:
        return api._UNLOCKED.format(home=api._shown(paths.home), why=errno.errorcode.get(exc.errno, str(exc.errno)))
    owned = [fd]
    held.callback(lambda: owned and api.os.close(owned.pop()))
    deadline = None if api.INSTALL_LOCK_WAIT is None else api.time.monotonic() + api.INSTALL_LOCK_WAIT
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if deadline is not None and api.time.monotonic() >= deadline:
                raise InstallRefused("install_running", api._RUNNING.format(home=api._shown(paths.home))) from None
            api.time.sleep(api.INSTALL_LOCK_POLL if deadline is None else max(0.0, min(api.INSTALL_LOCK_POLL,
                                                                                deadline - api.time.monotonic())))
            continue
        except OSError as exc:
            if owned:
                api.os.close(owned.pop())
            return api._UNLOCKED.format(home=api._shown(paths.home), why=errno.errorcode.get(exc.errno, str(exc.errno)))
        return ""


def _store_folders(paths: Owned) -> tuple[str, ...]:
    """The folders of every store the step makes: the breaker and revocation stores' and the ledger's."""

    dirname = api.os.path.dirname
    return dirname(paths.breaker_store), dirname(paths.revocation_store), dirname(paths.ledger)


def _remove_entry(fd: int, name: str, mine: tuple[int, int] | None) -> None:
    """Check the temporary file's identity unless the initial fstat itself failed."""

    with contextlib.suppress(OSError):
        info = None if mine is None else api.os.stat(name, dir_fd=fd, follow_symlinks=False)
        if info is None or (info.st_dev, info.st_ino) == mine:
            api.os.unlink(name, dir_fd=fd)


def _open_store(path: str, magic: str, *, check_only: bool = False) -> None:
    """``plugin_security.stores``' own check (``check_store``) or open (``open_store``) of a store, its refusal
    kept as the installer's."""

    from recursion_core.plugin_security import Refused, stores

    try:
        if check_only:
            stores.check_store(path, magic)
        else:
            stores.open_store(path, magic).close()
    except Refused as refusal:
        raise InstallRefused(refusal.code, f"{path}: {refusal.detail}") from None
    except (OSError, sqlite3.Error) as exc:
        raise InstallRefused("store_not_created", f"{path}: {type(exc).__name__}: {exc}") from None


def _scratch_trusted(build: str) -> bool:
    """Whether the stores' own rule for the folders above a store's folder, and for that folder itself
    (``plugin_security.stores``: root's or this user's, and one that group or world can write only with the sticky
    bit), accepts the private folder ``build`` made in the environment's temporary folder."""

    from recursion_core.plugin_security import Refused, stores

    try:
        stores._check_ancestors(build, "store")
        stores._check_entry(build, "store", folder=True, required=True)
    except Refused:
        return False
    return True


def _private_folder(path: str, fd: int) -> tuple[str, str]:
    """A private folder (0700) of this run made in the store's own folder (``fd``, opened when its disk was read
    and judged), for a build the environment's temporary folder cannot take: (its path, its name in ``fd``). The
    folder made by path must be the one in the folder judged, ours and private, or nothing is built in it."""

    folder, base = api.os.path.split(path)
    name = f".{base}.{api.secrets.token_hex(8)}.build"
    build = api.os.path.join(folder, name)
    try:
        api._mkdir(build, 0o700)
    except OSError as exc:
        raise InstallRefused("store_not_created", f"{path}: no private folder to build it in: {type(exc).__name__}: "
                             f"{exc}") from None
    if not api._still_here(fd, name, build):
        with contextlib.suppress(OSError):
            api.os.rmdir(build)  # only while it is the empty folder just made
        raise InstallRefused("store_ground_changed", api._CHANGED_BEFORE.format(where=api._shown(folder)))
    return build, name


def _still_here(fd: int, name: str, build: str) -> bool:
    """The private folder ``name`` of the opened folder ``fd`` is the folder its path ``build`` names, ours and
    private."""

    try:
        here, there = api.os.stat(name, dir_fd=fd, follow_symlinks=False), api.os.stat(build, follow_symlinks=False)
    except OSError:
        return False
    return ((here.st_dev, here.st_ino) == (there.st_dev, there.st_ino) and stat.S_ISDIR(here.st_mode)
            and (api.os.name != "posix" or (here.st_uid == api.os.geteuid() and not here.st_mode & 0o077)))


def _built(path: str, create, fd: int) -> bytes:
    """A new store's bytes: ``create`` (``plugin_security.stores``' own create, which builds, checks and links it)
    run in a private temporary folder of this process, read back, and that folder removed.

    The folder is made in the environment's temporary folder (``tempfile.gettempdir``, which ``TMPDIR`` can name)
    when the stores' own rule for the folders above a store accepts it there (``_scratch_trusted``); where it does
    not (a ``TMPDIR`` under a folder others can write without the sticky bit), it is made in the store's own folder
    instead, on the disk already judged (``_private_folder``), so the install is not refused for a scratch folder
    that is not the store's. The stores' own checks of every folder above the store are kept whole either way."""

    from recursion_core.plugin_security import Refused

    build, name = api.os.path.join(api.tempfile.gettempdir(), f".recursion-store-{api.secrets.token_hex(8)}"), ""
    try:
        api._mkdir(build, 0o700)
    except OSError as exc:
        raise InstallRefused("store_not_created", f"{path}: no private folder to build it in: {type(exc).__name__}: "
                             f"{exc}") from None
    if not api._scratch_trusted(build):
        with contextlib.suppress(OSError):
            api.os.rmdir(build)  # only while it is the empty folder just made
        build, name = api._private_folder(path, fd)
    try:
        built = api.os.path.join(build, api.os.path.basename(path))
        try:
            create(built)
        except Refused as refusal:
            if name and not api._still_here(fd, name, build):  # the store's folder moved while it was built
                raise InstallRefused("store_ground_changed", api._CHANGED_BEFORE.format(
                    where=api._shown(api.os.path.dirname(path)))) from None
            if refusal.code.endswith("_invalid"):
                # The helper's refusal of a new store it could not build or put in place: a store not made.
                raise InstallRefused("store_not_created", f"{path}: {refusal.code}: {refusal.detail}") from None
            raise InstallRefused(refusal.code, f"{path}: {refusal.detail}") from None
        except (OSError, sqlite3.Error) as exc:
            if name and not api._still_here(fd, name, build):
                raise InstallRefused("store_ground_changed", api._CHANGED_BEFORE.format(
                    where=api._shown(api.os.path.dirname(path)))) from None
            raise InstallRefused("store_not_created", f"{path}: {type(exc).__name__}: {exc}") from None
        with open(built, "rb") as source:
            return source.read()
    finally:
        if not name:
            api.shutil.rmtree(build, ignore_errors=True)
        elif api.shutil.rmtree.avoids_symlink_attacks:
            api.shutil.rmtree(name, dir_fd=fd, ignore_errors=True)  # through the folder judged, never by its path
        else:
            api.shutil.rmtree(build, ignore_errors=True)


def _checked_way(paths: Owned) -> None:
    """The rule ``ensure_state_root`` and ``ensure_dir`` hold a folder that is there to (a link, a file, or a folder
    another user owns or can write is refused instead of being used), for each folder from the state root to the
    store folder that is there, read only: the folders that are not there are made by ``_Run.folder``."""

    root = api._nearest_trusted(paths.state_root) if paths.chosen else paths.state_root
    for current in api._folders_below(root, paths.store_dir):
        if not api._existing_folder(current):
            return


@dataclass(frozen=True)
class Ground:
    """What ``store_ground`` read for one folder of the stores.

    ``where`` is the folder's nearest folder that is there, as the kernel names the folder the walk opened for it;
    ``below`` the names under it that are not there yet (``ensure_dir`` makes them); ``kind`` its file-system type
    (None: the mount table was not read); ``link`` and ``target`` a link on the way whose target is not there, and
    that target ("" when none); ``device`` and ``inode`` the opened folder's, which the stores made are held to.
    ``fd`` is the opened folder while the caller's ``held`` stack holds it, else -1."""

    folder: str
    where: str
    below: tuple[str, ...]
    kind: str | None
    link: str = ""
    target: str = ""
    device: int = 0
    inode: int = 0
    fd: int = -1


_RACE_ERRNOS = (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1))


def _ground_changed(ground: Ground) -> InstallRefused:
    return InstallRefused("store_ground_changed", api._CHANGED_BEFORE.format(where=api._shown(ground.where)))


def _entry(path: str, fd: int, name: str) -> api.os.stat_result | None:
    try:
        return api.os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise InstallRefused("store_not_created", f"{path}: {type(exc).__name__}: {exc}") from None


class _Run:
    """What one step makes of the stores, through the folders it judged (``store_ground``), and how it is undone.

    A folder below a judged folder is opened from the judged folder's descriptor, one name at a time and never
    through a link, and made there (0700) when it is not there. A new store is built by ``plugin_security.stores``
    in a private temporary folder, inside its own judged folder where ``TMPDIR`` cannot take it (``_built``). Its bytes
    are written through the opened store folder under a temporary name (``O_EXCL``, ``O_NOFOLLOW``, held open until
    the answer) and linked exclusively to the store name, so a store already at that name is never taken for the one just made. Every store, made or found,
    is held to the opened folder by the kernel's identity of the file (``proven``). ``undo`` removes what the step
    made, newest first, each only while its name still holds the file or folder made, and the key made now with
    the ledger, and returns the paths it could not remove."""

    def __init__(self, grounds: tuple[Ground, ...], held: contextlib.ExitStack) -> None:
        self.grounds = grounds
        self.by_folder = {ground.folder: ground for ground in grounds}
        self.held = held
        self._covered: Owned | None = None
        self.folders: dict[str, tuple[int, Ground]] = {}
        # (what, opened folder or -1, name or path, (device, inode), path), in the order made
        self.made: list[tuple[str, int, str, tuple[int, int], str]] = []
        self.stores: list[tuple[str, int, str, tuple[int, int]]] = []
        self.notes: list[str] = []  # sentences of ``undo`` beside the paths it could not remove
        # The key made now: its path, the bytes made (None: no key made), whether it was linked, and its folders
        # as opened before and after it was written (``key_folder``).
        self.key_path, self.pem, self.key_written = "", None, False
        self.key_dirs: list[int] = []

    def covers(self, paths: Owned) -> bool:
        if self._covered is None or paths is not self._covered:
            for folder in api._store_folders(paths):
                if folder not in self.by_folder:
                    return False
            # Owned is frozen. Reuse only this run's folder membership check.
            if type(paths) is Owned:
                self._covered = paths
        return True

    def folder(self, folder: str) -> int:
        """The store folder ``folder``, opened (and the folders below its judged folder made) from the judged
        folder's descriptor; held open until the answer."""

        opened = self.folders.get(folder)
        if opened is not None:
            return opened[0]
        ground = self.by_folder[folder]
        if ground.fd < 0:
            raise _ground_changed(ground)
        fd, path = ground.fd, ground.where
        for name in ground.below:
            path = api.os.path.join(path, name)
            made = False
            try:
                below = api.os.open(name, api._FOLDER_OPEN, dir_fd=fd)
            except FileNotFoundError:
                try:
                    api._mkdir(name, api._DIR_MODE, dir_fd=fd)
                    made = True
                except FileExistsError:
                    pass  # another caller made it since the look: held to the same rules below
                except OSError as exc:
                    if exc.errno == errno.ENOENT:  # judged parent folder was removed while held
                        raise _ground_changed(ground) from None
                    raise  # real filesystem error (ENOSPC, EROFS, EACCES, etc.): propagate as raised
                try:
                    below = api.os.open(name, api._FOLDER_OPEN, dir_fd=fd)
                except OSError as exc:
                    if exc.errno in (*_RACE_ERRNOS, errno.ENOENT):
                        raise _ground_changed(ground) from None
                    raise
            except OSError as exc:
                if exc.errno in _RACE_ERRNOS:
                    raise _ground_changed(ground) from None
                raise
            self.held.callback(api.os.close, below)
            info = api.os.fstat(below)
            if made:
                self.made.append(("folder", fd, name, (info.st_dev, info.st_ino), path))
            if info.st_dev != ground.device:
                raise _ground_changed(ground)
            if api.os.name == "posix" and (info.st_uid != api.os.geteuid() or info.st_mode & 0o022):
                raise InstallRefused("folder_untrusted", f"{api._shown(path)} is another user's or writable by others, so "
                                     "no store is made in it: `chmod 700` it, or remove it, then run the command again")
            fd = below
        self.folders[folder] = (fd, ground)
        return fd

    def there(self, path: str) -> bool:
        folder, name = api.os.path.split(path)
        return _entry(path, self.folder(folder), name) is not None

    def store(self, path: str, magic: str, create) -> bool:
        """Find the store at ``path`` in its judged folder, or make it there with ``create``. True when made now."""

        from recursion_core.plugin_security import stores

        prefix = stores.KINDS[magic]
        folder, name = api.os.path.split(path)
        fd = self.folder(folder)
        entry = _entry(path, fd, name)
        if entry is not None:
            # The presence check already looked up the entry without following links.
            self._verify(path, folder, entry, None)
            del entry
            api._open_store(path, magic)
            self.stores.append((path, fd, name, self.proven(path, fd, name, None)))
            return False
        if create is None:
            raise InstallRefused(f"{prefix}_missing", f"{path}: {name}")
        for suffix in ("-wal", "-shm", "-journal"):  # a leftover side file would be replayed into the new store
            try:
                api.os.stat(name + suffix, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise InstallRefused(f"{prefix}_exists", f"{path}: {name}{suffix}")
        data = api._built(path, create, fd)
        part = f".{name}.{api.secrets.token_hex(8)}.tmp"
        flags = (api.os.O_WRONLY | api.os.O_CREAT | api.os.O_EXCL
                 | getattr(api.os, "O_NOFOLLOW", 0) | getattr(api.os, "O_CLOEXEC", 0))
        try:
            out = api.os.open(part, flags, 0o600, dir_fd=fd)
        except OSError as exc:
            raise InstallRefused("store_not_created", f"{path}: {type(exc).__name__}: {exc}") from None
        self.held.callback(api.os.close, out)  # the file made stays open until the answer: its identity is not reused
        mine = None
        try:
            info = api.os.fstat(out)
            mine = (info.st_dev, info.st_ino)
            api.write_all_fd(out, data)
            api.os.fsync(out)
            recorded = False
            try:
                try:
                    api.os.link(part, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
                except FileExistsError:
                    raise InstallRefused(f"{prefix}_exists", f"{path}: {name}") from None
                except OSError as exc:
                    raise InstallRefused("store_not_created", f"{path}: cannot link the new store: {type(exc).__name__}: "
                                         f"{exc}") from None
                self.made.append(("file", fd, name, mine, path))
                recorded = True
            except BaseException:
                if not recorded:
                    with contextlib.suppress(OSError):
                        now = api.os.stat(name, dir_fd=fd, follow_symlinks=False)
                        if (now.st_dev, now.st_ino) == mine:
                            self.made.append(("file", fd, name, mine, path))
                raise
            api.os.fsync(fd)
        except OSError as exc:
            raise InstallRefused("store_not_created", f"{path}: {type(exc).__name__}: {exc}") from None
        finally:
            api._remove_entry(fd, part, mine)
        self.proven(path, fd, name, mine)
        api._open_store(path, magic, check_only=True)  # the store and the folders above it, by the stores' own rules
        self.stores.append((path, fd, name, mine))
        return True

    def key_folder(self, folder: str) -> None:
        """Open the key's folder (never through a link at its own name) and hold it until the answer, so ``undo``
        finds the key this step made in it wherever the folder's path leads by then. Called before the key is
        written and after."""

        with contextlib.suppress(OSError):
            fd = api.os.open(folder, api._FOLDER_OPEN)
            self.held.callback(api.os.close, fd)
            self.key_dirs.append(fd)

    def _key_by_path(self) -> tuple[bool, list[str]]:
        """The key at its path, while the path still names the file read (``held_regular``) and that file holds the
        bytes this step made: removed through its folder, opened now, renamed aside and compared first
        (``_take_away``). Returns whether it was removed, and the path it could not remove."""

        folder, name = api.os.path.split(self.key_path)
        with contextlib.suppress(OSError, InstallRefused):
            fd = api.os.open(folder, api._FOLDER_OPEN)
            try:
                with api.held_regular(self.key_path) as (data, info):
                    entry = api.os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if data != self.pem or (entry.st_dev, entry.st_ino) != (info.st_dev, info.st_ino):
                        return False, []  # another file at the path now: kept
                    status, at = api._take_away(fd, name, (info.st_dev, info.st_ino))
                    return status == "removed", [api.os.path.join(folder, at)] if status == "left" else []
            finally:
                api.os.close(fd)
        return False, []

    def _key_in(self, fd: int) -> tuple[bool, list[str]]:
        """In an opened key folder the key's path no longer leads to: each file named as the key or as a temporary
        file of it that holds the bytes this step made (which no other caller holds) is removed (``_take_away``).
        Returns whether one was removed, and the paths it could not remove. A folder the path still leads to is
        left to ``_key_by_path``."""

        folder, name = api.os.path.split(self.key_path)
        try:
            here, there = api.os.fstat(fd), api.os.stat(folder)
            if (here.st_dev, here.st_ino) == (there.st_dev, there.st_ino):
                return False, []
        except OSError:
            pass
        try:
            names = api.os.listdir(fd)
        except OSError:
            return False, []
        try:
            where = api.os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            where = folder
        removed, left = False, []
        for entry in names:
            if entry != name and not (entry.startswith(f".{name}.") and entry.endswith(".tmp")):
                continue
            try:
                handle = api.os.open(entry, api.os.O_RDONLY | getattr(api.os, "O_NOFOLLOW", 0) | getattr(api.os, "O_NONBLOCK", 0)
                                 | getattr(api.os, "O_CLOEXEC", 0), dir_fd=fd)
            except OSError:
                continue
            try:
                info = api.os.fstat(handle)
                data = api.os.read(handle, len(self.pem) + 1) if stat.S_ISREG(info.st_mode) else b""
            except OSError:
                data = b""
            finally:
                api.os.close(handle)
            if data != self.pem:
                continue
            status, at = api._take_away(fd, entry, (info.st_dev, info.st_ino))
            if status == "removed":
                removed = True
            elif status == "left":
                left.append(api.os.path.join(where, at))
        return removed, left

    def proven(self, path: str, fd: int, name: str, mine: tuple[int, int] | None) -> tuple[int, int]:
        """The store's entry in its opened folder is on that folder's device, is the file at ``path``, and, made now
        or seen before (``mine``), is that same file; else ``store_ground_changed``."""

        try:
            entry = api.os.stat(name, dir_fd=fd, follow_symlinks=False)
        except OSError:
            entry = None
        return self._verify(path, api.os.path.dirname(path), entry, mine)

    def _verify(self, path: str, folder: str, entry, mine: tuple[int, int] | None) -> tuple[int, int]:
        ground = self.folders[folder][1]
        if entry is not None:
            try:
                there = api.os.stat(path, follow_symlinks=False)
            except OSError:
                pass
            else:
                identity = entry.st_dev, entry.st_ino
                if (entry.st_dev == ground.device == there.st_dev and entry.st_ino == there.st_ino
                        and (mine is None or identity == mine)):
                    return identity
        raise InstallRefused("store_ground_changed", api._CHANGED_AFTER.format(
            path=api._shown(path), where=api._shown(ground.where), kind=ground.kind or "a type that was not read",
            quoted=api._quoted(folder)))

    def made_at(self, path: str) -> None:
        """A folder made by path in this step (``ensure_dir``): removed by ``undo`` while it is that folder."""

        with contextlib.suppress(OSError):
            info = api.os.stat(path, follow_symlinks=False)
            self.made.append(("path", -1, path, (info.st_dev, info.st_ino), path))

    def undo(self) -> list[str]:
        """Remove what this step made, newest first; the paths it could not remove."""

        left = []
        ledger_kept = False
        for what, fd, name, mine, path in reversed(self.made):
            if what == "file":  # proven to be the very file made at the moment it is removed
                status, at = api._take_away(fd, name, mine)
                if status == "left":
                    left.append(api.os.path.join(api.os.path.dirname(path), at))
                    if name == api.LEDGER_FILE and at == name:
                        try:
                            cur = api.os.stat(name, dir_fd=fd, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        except OSError:
                            ledger_kept = True
                        else:
                            if (cur.st_dev, cur.st_ino) == mine:
                                ledger_kept = True
                continue
            try:
                info = api.os.stat(name, dir_fd=fd if fd >= 0 else None, follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError:
                left.append(path)
                continue
            if (info.st_dev, info.st_ino) != mine:
                continue  # another file or folder at the name now: not this step's, left as it is
            try:  # a folder: rmdir removes it only while it is empty
                api.os.rmdir(name, dir_fd=fd if fd >= 0 else None)
            except FileNotFoundError:
                pass
            except OSError:
                left.append(path)
        if self.pem is not None:  # the key made now, with the ledger made for it (removed above, newest first)
            if ledger_kept:
                if self.key_path and self.key_path not in left:
                    left.append(self.key_path)
            else:
                removed, kept = self._key_by_path()
                left += kept
                for fd in self.key_dirs:
                    found, kept = self._key_in(fd)
                    removed = removed or found
                    left += [where for where in kept if where not in left]
                if self.key_written and not removed:
                    self.notes.append(api._KEY_MOVED.format(path=api._shown(self.key_path)))
        return left

    def undone(self, exc: BaseException) -> BaseException:
        """``exc`` after ``undo``: an ``InstallRefused`` with one sentence naming what could not be removed."""

        left = self.undo()
        words = "".join(self.notes)
        if left:
            words = api._NOT_CLEANED.format(paths=", ".join(api._shown(path) for path in left),
                                        it="it" if len(left) == 1 else "them") + words
        if not words:
            return exc
        if isinstance(exc, InstallRefused):
            return InstallRefused(exc.kind, exc.detail + words)
        if hasattr(exc, "add_note"):
            exc.add_note(words.strip())
        return exc


def _kept_with_unit(exc: BaseException, paths: Owned) -> BaseException:
    """``exc`` raised after the unit was put at its name: nothing this step made is removed (a unit left naming a
    daemon whose stores, key or ledger were taken away would keep it from starting), and one sentence says so."""

    words = api._PUBLISHED.format(unit=api._shown(paths.unit))
    if isinstance(exc, InstallRefused):
        return InstallRefused(exc.kind, exc.detail + words)
    if hasattr(exc, "add_note"):
        exc.add_note(words.strip())
    return exc


@contextlib.contextmanager
def _in_run(paths: Owned):
    """The step ``ensure_stores`` and ``ensure_ledger`` make the stores in: the caller's (install, upgrade), or,
    called on their own, one of their own over the store folders (each judged, ``accept_risk``: they refuse no kind
    of disk themselves), whose stores are proven at its end and undone on a failure."""

    run = api._RUN.get()
    if run is not None and run.covers(paths):
        yield run
        return
    with contextlib.ExitStack() as held:
        api._lock_profile(paths, held)  # one step of this profile at a time
        run = api._Run(api._judge(api._store_folders(paths), "accept_risk", held)[1], held)
        token = api._RUN.set(run)
        try:
            yield run
            api._made_on_ground(run.grounds, run)
        except BaseException as exc:
            refusal = run.undone(exc)
            if refusal is exc:
                raise
            raise refusal from None
        finally:
            api._RUN.reset(token)


def ensure_stores(paths: Owned) -> tuple[tuple[str, str, bool], ...]:
    """Create the breaker store and the revocation store where the daemon opens them, or check them.

    A missing store is made by ``plugin_security.stores`` (built under a temporary name, linked into
    place exclusively, then checked with ``open_store``). A store already there must pass
    ``open_store`` and is left as it is. A refusal keeps the store's own code
    (``breaker_store_untrusted``, ``revocation_store_invalid``, ``breaker_store_exists`` for a
    leftover ``-wal`` beside a missing store, ...); a store that cannot be made at all (a full disk,
    a umask that takes the owner's own write bit, an I/O error at the final link: the helper's
    ``<store>_invalid`` for a new store, its code kept in the detail) is ``store_not_created``. Returns
    ``(kind, path, created now)`` for each. The ledger is not one of these: ``ensure_ledger`` is the
    step that would create it, and it has no anchor key unless the caller passes one. Each store is found or
    made through the folder its disk was read for (``_Run``: inside ``install`` or ``upgrade``, theirs; called
    on its own, one of its own that refuses no kind of disk), and a failure removes what was made.
    """

    # Imported here, not with this module: ``recursiond --help`` builds its parser from this package.
    from recursion_core.plugin_security import stores

    if type(paths) is not Owned:
        raise InstallRefused("paths", "ensure_stores takes owned_paths(roots)")
    with api._in_run(paths) as run:
        api._checked_way(paths)
        done = []
        for path, magic, create in ((paths.breaker_store, stores.BREAKER_MAGIC, stores.create_breaker_store),
                                    (paths.revocation_store, stores.REVOCATION_MAGIC, stores.create_revocation_store)):
            done.append((stores.KINDS[magic], path, run.store(path, magic, create)))
    return tuple(done)


def ensure_ledger(paths: Owned, anchor_public_key: str | None) -> tuple[str, bool, str]:
    """The ledger step. Returns ``(path, created now, detail)``.

    ``anchor_public_key`` is the key ``authority.create_ledger`` binds the new ledger to:
    ``install`` and ``upgrade`` pass the install's own key with ``make_anchor`` (``find_anchor``),
    or the key their caller passed. None, or an empty string, reports
    ``needs the anchor key, which recursiond install makes`` when the ledger is not there and creates nothing. A
    caller that has the key creates a missing ledger through ``plugin_security.stores.create_ledger``
    (that calls ``authority.create_ledger``). A ledger already there is checked with
    ``open_store`` and left as it is, whether or not a key was passed.
    """

    return api._ensure_ledger(paths, anchor_public_key, create=True)


def _ensure_ledger(paths: Owned, anchor_public_key: str | None, *, create: bool) -> tuple[str, bool, str]:
    """``ensure_ledger``. Without ``create`` (a key found with its ledger) a ledger not there now is
    ``authority_anchor_disagrees`` and nothing is created: a key that had a ledger never gets a new one."""

    from recursion_core.plugin_security import stores

    if type(paths) is not Owned:
        raise InstallRefused("paths", "ensure_ledger takes owned_paths(roots)")
    if anchor_public_key is not None and type(anchor_public_key) is not str:
        raise InstallRefused("anchor_public_key", "the anchor is the installer's public key, or absent")
    with api._in_run(paths) as run:  # found or made through the folder its disk was read for
        api._checked_way(paths)
        path = paths.ledger
        if not run.there(path):
            if not anchor_public_key:
                return (path, False, api.NEEDS_ANCHOR)
            if not create:
                raise InstallRefused("authority_anchor_disagrees", api._ledger_gone_detail(paths))
            run.store(path, stores.LEDGER_MAGIC, lambda built: stores.create_ledger(built, anchor_public_key))
            return (path, True, "")
        run.store(path, stores.LEDGER_MAGIC, None)
        return (path, False, "")


def _open_ledger(path: str) -> None:
    from recursion_core.plugin_security import stores

    api._open_store(path, stores.LEDGER_MAGIC)


# The package exports a function named install. Resolve the module after defining
# its re-exports so either module can be imported first.
api = import_module(".install", __package__)
