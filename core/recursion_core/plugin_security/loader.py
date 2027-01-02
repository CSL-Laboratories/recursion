"""In-process plugin loader (lane G2) with developer "doctor" findings per stage.

Stages, each reporting findings the developer sees (Q16 accept item 2):

* ``verify``: manifest bytes are canonical and well formed; the artifact bytes match the
  manifest's SHA-256; the signature is classified signed or unsigned against this install's trusted list,
  a finding by default (``CLASSIFY_ONLY``); ``load()`` enforces an explicit ``signature_policy``, ``doctor()`` never.
* ``admit`` checks grants against the digest and key, refuses reserved destinations and
  credentials, and reports process, network and install-script grants.
* ``stage``: the artifact compiles.
* ``active`` runs in the daemon. After every load attempt, even on error, the loader checks
  ``sys._is_gil_enabled()``. An enabled GIL poisons the core until restart.

What this does **not** do: contain the plugin. Plugin code runs as ordinary Python in
the daemon's interpreter, with the daemon's uid. It can import ``gc``, walk to any core
object and rewrite it, replace functions, read memory, open files and sockets, and spawn
processes. Every check here binds honest plugins and records what happened; none of it
holds against hostile in-process code (fleet F35, P1, measures that; B17 tracks the
same-uid authority anchor). Nothing here spawns a process, so there is no cleanup path;
any later spawn must use cgroup plus pidfd, never ``preexec_fn`` or ``PR_SET_PDEATHSIG``.
"""

from __future__ import annotations

import errno
import hashlib
import importlib.machinery
import os
import stat
import sys
import threading
import types
from collections import deque
from dataclasses import dataclass, replace
from pathlib import Path

from ._signature_policy import CLASSIFY_ONLY, enforce_signature_policy, validate_signature_policy
from .canonical import _type_name
from .errors import Refused
from .manifest import (
    ENTRY_FILE, RUNTIME_INPROCESS_RETIRING, Grant, Manifest, ReservedEffects, TrustStore,
    _bound_developer_key, effective_permissions, parse_manifest,
)
from .signing import key_id
from .runtime import GilProbe, should_run_pre_exec_gil_gate

__all__ = ["CoreHealth", "LoadedPlugin", "PluginLoader"]

_RUNTIME_SANDBOXED, _REAL_FILE_DIGEST, _REAL_COMPILE = "python-sandboxed/1", hashlib.file_digest, compile
_REAL_PARSE_MANIFEST = parse_manifest
_CODE_CACHE_LOCK, _CODE_CACHE, _CODE_CACHE_MAX = threading.Lock(), {}, 64
_MANIFEST_CACHE: dict[bytes, Manifest] = {}  # by the SHA-256 of the manifest's bytes

PACKAGE_FILE_MISSING_TEXT = ("%s is listed in the signed manifest but is not a regular file in the plugin's folder: "
                             "install the package again from its source, or ask its developer for a whole package.")
PACKAGE_FOLDER_NOT_A_FOLDER_TEXT = ("the plugin's folder is missing, is a symbolic link or is not a folder, and the loader "
                                    "follows no link in a package, so the plugin was not loaded and none of its code ran: "
                                    "give the folder itself, or install the package again from its source.")
PACKAGE_FILE_DIGEST_MISMATCH_TEXT = ("%s is listed in the signed manifest, but its SHA-256 is not the one the manifest "
                                     "names, so the plugin was not loaded and none of its code ran: install the package "
                                     "again from its source, or ask its developer for a package that matches its manifest.")
PACKAGE_FILE_UNTRUSTED_TEXT = ("%s is not owned by the user the daemon runs as, or a group or other users can write to "
                               "it, so the plugin was not loaded and none of its code ran: make it yours and writable "
                               "by you alone (chmod go-w), then load the plugin again.")
PACKAGE_FOLDER_UNREADABLE_TEXT = ("%s could not be read (%s), so the loader could not see that every file there is "
                                  "listed and checked; the plugin was not loaded and none of its code ran: make the "
                                  "folder readable by the user the daemon runs as, then load the plugin again.")
PACKAGE_FILE_UNREADABLE_TEXT = ("%s is listed in the signed manifest but could not be read (%s), so the plugin was not "
                                "loaded and none of its code ran: make it readable by the user the daemon runs as, or "
                                "install the package again from its source, then load the plugin again.")
PACKAGE_FOLDER_CHANGED_TEXT = ("%s was replaced by another folder while the loader checked the package, so the plugin was "
                               "not loaded and none of its code ran: leave the plugin's folder as it is while the daemon "
                               "loads it, then load the plugin again.")
PACKAGE_OPEN_FILES_EXHAUSTED_TEXT = ("the daemon ran out of open files (%s) while the loader checked the plugin's folder, so "
                                     "the plugin was not loaded and none of its code ran: raise the daemon's limit of open "
                                     "files (ulimit -n), then load the plugin again.")
PACKAGE_FILE_UNLISTED_TEXT = ("%s is in the plugin's folder but the signed manifest does not list it, and Python could "
                              "import it in place of a listed file, so the plugin was not loaded and none of its code "
                              "ran: remove it (a __pycache__ folder of compiled files too), or install the package "
                              "again from its source.")
PACKAGE_COMPILED_FILE_PREFIX_TEXT = ("the interpreter keeps its compiled files outside the plugin's folder, under %s "
                                     "(PYTHONPYCACHEPREFIX or -X pycache_prefix), and Python would import a compiled "
                                     "file from there in place of a checked listed file, so the plugin was not loaded "
                                     "and none of its code ran: start the daemon without that setting (unset "
                                     "PYTHONPYCACHEPREFIX, drop -X pycache_prefix), then load the plugin again.")
# The package's own names that a manifest cannot list: the signature's envelope, at the top of the folder only.
# The entry (plugin.py) is listed in every version 1 manifest, so needs no exemption. Nothing else is exempt: not
# a dot-file (no listed path starts with a dot), not __pycache__ (Python imports it in place of checked source).
PACKAGE_ENVELOPE = ("manifest.json", "manifest.sig")
GRANT_UNBOUND_TEXT = ("The grant for this plugin in install.json names no developer key ID (developer_key_id), so the "
                      "plugin was not loaded and none of its code ran. Make the grant again with developer_key_id set "
                      "to this plugin's developer key ID, then load the plugin again.")


class CoreHealth:
    """Shared poison flag. Once poisoned, only a daemon restart clears it."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._reason: str | None = None

    def poison(self, reason: str) -> None:
        with self._lock:
            if self._reason is None:  # an empty reason still poisons: ``poisoned`` is read as true or false
                self._reason = reason if type(reason) is str and reason else "unspecified"

    @property
    def poisoned(self) -> str | None:
        return self._reason

    def require_healthy(self) -> None:
        if self._reason is not None:
            raise Refused("core_poisoned_restart_required", self._reason)


@dataclass(frozen=True)
class LoadedPlugin:
    plugin_id: str
    artifact_sha256: str
    trust: str
    signer_key_id: str | None
    registry_label: str
    permissions: tuple
    module: types.ModuleType
    findings: tuple
    developer_key_id: str | None = None
    # True when, before any plugin code ran, every file the signed version 1 manifest lists was read and matched
    # its SHA-256 and nothing unlisted stood in the package folder (``_verify_package``).
    package_verified: bool = False


def _finding(stage: str, code: str, severity: str, detail: str = "") -> dict:
    return {"stage": stage, "code": code, "severity": severity, "detail": detail}


# Where the system opens a folder relative to another without following a link (POSIX), the walk holds
# each folder open, so a folder swapped for a link between two steps is not followed either.
_WALK_BY_FD = (os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd
               and os.stat in os.supports_follow_symlinks and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"))


def _refuse_out_of_files(exc: OSError | ValueError) -> None:
    if getattr(exc, "errno", None) in (errno.EMFILE, errno.ENFILE):
        raise Refused("package_open_files_exhausted",
                      PACKAGE_OPEN_FILES_EXHAUSTED_TEXT % errno.errorcode[exc.errno]) from None


def _real_folder(info: os.stat_result) -> bool:
    """A folder of its own: not a Windows junction, which ``lstat`` calls a folder (a reparse tag that names another)."""
    return stat.S_ISDIR(info.st_mode) and not getattr(info, "st_reparse_tag", 0) & 0x20000000


def _close_all(fds: list[int]) -> None:
    """Close each descriptor once; one that fails to close, or an interrupt, never leaves the others open."""
    try:
        while fds:
            os.close(fds.pop())
    finally:
        if fds:
            _close_all(fds)


def _package_folder_present(directory: Path) -> bool:
    try:
        return _real_folder(os.fstat(directory) if isinstance(directory, int) else directory.lstat())
    except (OSError, ValueError) as exc:  # ValueError: a NUL, or text no path can hold
        _refuse_out_of_files(exc)
        return False


def _package_file_present(directory: Path, path: str) -> bool:
    """Check a listed path for a regular file, following no link: not the package folder itself and none within it.

    With ``_WALK_BY_FD`` each folder is opened relative to the one before it with ``O_NOFOLLOW`` and held open, so a
    folder replaced by a link between two steps is not followed. Elsewhere each step is an ``lstat`` of the path, the
    package folder included; a folder replaced between two of them is then the caller's to rule out (the daemon loads
    only an operator-owned folder that is not group or other writable).
    """
    *parents, name = path.split("/")
    if _WALK_BY_FD or isinstance(directory, int):  # a held folder: by descriptor
        return _package_file_present_by_fd(directory, parents, name)
    if not _package_folder_present(directory):
        return False
    try:
        for part in parents:
            directory = directory / part
            if not _real_folder(directory.lstat()):
                return False
        return stat.S_ISREG((directory / name).lstat().st_mode)
    except OSError as exc:
        _refuse_out_of_files(exc)
        return False


def _package_file_present_by_fd(directory: Path, parents: list, name: str) -> bool:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    opened: list[int] = []
    try:
        opened.append(os.dup(directory) if isinstance(directory, int) else os.open(directory, flags))  # held: a copy
        for part in parents:
            opened.append(os.open(part, flags, dir_fd=opened[-1]))
        return stat.S_ISREG(os.stat(name, dir_fd=opened[-1], follow_symlinks=False).st_mode)
    except OSError as exc:
        _refuse_out_of_files(exc)
        return False
    finally:
        _close_all(opened)


# Listing a held folder by its descriptor as well: then the content and the unlisted checks below read the
# same folders the presence check walked, and a folder swapped for a link between two steps is not followed.
_LIST_BY_FD = _WALK_BY_FD and os.listdir in os.supports_fd
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
_FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
_OS_SEP, _PATH_JOIN = os.sep, os.path.join


def _owned_by_operator(info: os.stat_result) -> bool:
    return True if not hasattr(os, "geteuid") else (info.st_uid == os.geteuid() and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH))


def _compiled_file_prefix() -> str | None:
    return getattr(sys, "pycache_prefix", None)


def _named(rel: str) -> str:
    return rel + "/" if rel else "the plugin's folder"


class _FolderTree:
    """The package folder read one held folder at a time, following no link (see ``_package_file_present``).

    ``root`` is the folder's path, or the descriptor of the folder already opened (then a copy of it is held
    and the folder is never looked up by its path again).

    Only the folder in use and the folders above it are held open, so the walk holds at most the tree's depth
    plus two descriptors (the package folder, each folder on the path in use, and the file it reads), however
    many folders the package has. A folder opened again is compared with the one first opened at that path
    (device and inode): one replaced in between is refused ``package_folder_changed``, so every step still
    reads the folders the first visit saw.
    """

    def __init__(self, root: Path) -> None:
        self._root = root
        self._fds: dict[str, int] = {}
        self._seen: dict[str, tuple] = {}

    def folder(self, rel: str) -> int:
        fd = self._fds.get(rel)
        if fd is None:
            parent, _, name = rel.rpartition("/")
            try:
                if rel:
                    fd = os.open(name, _DIR_FLAGS, dir_fd=self.folder(parent))
                else:
                    fd = os.dup(self._root) if isinstance(self._root, int) else os.open(self._root, _DIR_FLAGS)
            except OSError as exc:
                _refuse_out_of_files(exc)
                raise
            try:
                info = os.fstat(fd)
            except BaseException:
                os.close(fd)
                raise
            if self._seen.setdefault(rel, (info.st_dev, info.st_ino)) != (info.st_dev, info.st_ino):
                os.close(fd)
                raise Refused("package_folder_changed", PACKAGE_FOLDER_CHANGED_TEXT % _named(rel))
            # A new folder, held before any close can fail: let go of every held one that is not above it.
            self._fds[rel] = fd
            _close_all([self._fds.pop(held) for held in list(self._fds) if held and not (rel + "/").startswith(held + "/")])
        return fd

    def folder_info(self, rel: str) -> os.stat_result:
        return os.fstat(self.folder(rel))

    def names(self, rel: str) -> list:
        return sorted(os.listdir(self.folder(rel)))

    def is_folder(self, rel: str) -> bool:
        parent, _, name = rel.rpartition("/")
        return stat.S_ISDIR(os.stat(name, dir_fd=self.folder(parent), follow_symlinks=False).st_mode)

    def open_file(self, rel: str) -> int:
        parent, _, name = rel.rpartition("/")
        return os.open(name, _FILE_FLAGS, dir_fd=self.folder(parent))

    def close(self) -> None:
        fds = list(self._fds.values())
        self._fds.clear()  # first: a second close never closes a number another file has by then
        _close_all(fds)


def read_verified_posix_file(tree: _FolderTree, rel: str, max_bytes: int, *, missing_ok: bool = False) -> bytes | None:
    """Read an operator-owned, non-symlink regular file relative to a held ``_FolderTree`` fd."""
    try:
        fd = tree.open_file(rel)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise Refused("plugin_file_missing", rel) from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise Refused("plugin_file_untrusted", f"{rel}: symbolic link refused") from None
        raise Refused("plugin_file_unreadable", f"{rel}: {type(exc).__name__}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not _owned_by_operator(info):
            raise Refused("plugin_file_untrusted", f"{rel}: untrusted or non-regular file")
        if info.st_size > max_bytes:
            raise Refused("plugin_file_too_large", f"{rel}: exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while chunk := os.read(fd, min(65536, max_bytes + 1 - total)):
            total += len(chunk)
            if total > max_bytes:
                raise Refused("plugin_file_too_large", f"{rel}: exceeds {max_bytes} bytes")
            chunks.append(chunk)
        return chunks[0] if len(chunks) == 1 else b"".join(chunks)
    except OSError as exc:
        raise Refused("plugin_file_unreadable", f"{rel}: {type(exc).__name__}") from None
    finally:
        os.close(fd)


def _entry_is_dir(entry: os.DirEntry[str]) -> bool:
    try:
        return entry.is_dir(follow_symlinks=False) and not (hasattr(entry, "is_junction") and entry.is_junction())
    except OSError:
        return False


class _PathTree:
    """The same reads by path where a folder cannot be held by its descriptor: each step is an ``lstat``, a
    link is never followed, and a file is read only when the opened file is the one ``lstat`` saw."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._root_str = os.fspath(root)

    def _path(self, rel: str) -> str:
        return _PATH_JOIN(self._root_str, rel.replace("/", _OS_SEP)) if rel else self._root_str

    def folder_info(self, rel: str) -> os.stat_result:
        info = os.lstat(self._path(rel))
        if not _real_folder(info):
            raise NotADirectoryError(rel)
        return info

    def iter_entries(self, rel: str) -> list[tuple[str, bool]]:
        self.folder_info(rel)
        with os.scandir(self._path(rel)) as it:
            return sorted(((entry.name, _entry_is_dir(entry)) for entry in it), key=lambda item: item[0])

    def open_file(self, rel: str) -> int:
        target = self._path(rel)
        seen = os.lstat(target)
        if not stat.S_ISREG(seen.st_mode):
            raise FileNotFoundError(rel)
        fd = os.open(target, _FILE_FLAGS)
        try:
            opened = os.fstat(fd)
        except BaseException:
            os.closerange(fd, fd + 1)  # Keep the original error if cleanup also fails.
            raise
        if (opened.st_dev, opened.st_ino) != (seen.st_dev, seen.st_ino):
            os.close(fd)
            raise FileNotFoundError(rel)
        return fd

    def close(self) -> None:
        pass


@dataclass(frozen=True, slots=True)
class _Win32PackageSnapshot:
    """Kernel-verified Win32 package file bytes and directory listings from ``_load_plugins_win32``."""
    files_bytes: dict[str, bytes]
    dir_entries: dict[str, list[tuple[str, bool]]]


def _check_unlisted(listed: dict, folders: set[str], get_entries) -> None:
    pending = deque([""])
    while pending:
        rel = pending.popleft()
        for name, is_folder in get_entries(rel):
            child = rel + "/" + name if rel else name
            if child in listed or (not rel and name in PACKAGE_ENVELOPE):
                continue
            if child in folders and is_folder:
                pending.append(child)
                continue
            raise Refused("package_file_unlisted", PACKAGE_FILE_UNLISTED_TEXT % (child + "/" if is_folder else child))


def _cache_put(cache: dict, key: object, value: object, limit: int) -> None:
    with _CODE_CACHE_LOCK:
        if key not in cache and len(cache) >= limit:
            cache.pop(next(iter(cache)))
        cache[key] = value


def _parse_manifest_cached(manifest_bytes: bytes) -> Manifest:
    if parse_manifest is not _REAL_PARSE_MANIFEST or type(manifest_bytes) is not bytes:
        return parse_manifest(manifest_bytes)
    if (manifest := _MANIFEST_CACHE.get(key := hashlib.sha256(manifest_bytes).digest())) is None:
        manifest = _REAL_PARSE_MANIFEST(manifest_bytes)
        _cache_put(_MANIFEST_CACHE, key, manifest, _CODE_CACHE_MAX)
    return manifest


def _compile_artifact(plugin_id: str, artifact: bytes, artifact_sha256: str) -> types.CodeType:
    if compile is not _REAL_COMPILE:
        return compile(artifact, "<plugin %s>" % plugin_id, "exec", dont_inherit=True)
    key = (plugin_id, artifact_sha256)  # the digest _verify_admit held the artifact to, never its up to 8 MiB
    if (code := _CODE_CACHE.get(key)) is None:
        code = _REAL_COMPILE(artifact, "<plugin %s>" % plugin_id, "exec", dont_inherit=True)
        _cache_put(_CODE_CACHE, key, code, _CODE_CACHE_MAX)
    return code


def _verify_snapshot(snapshot: _Win32PackageSnapshot, files: tuple, listed: dict, folders: set[str],
                     verified_entry: bytes | None = None) -> None:
    for path, digest in files:
        data = snapshot.files_bytes.get(path)
        if data is None:
            raise Refused("package_file_missing", PACKAGE_FILE_MISSING_TEXT % path)
        if not (path == ENTRY_FILE and verified_entry is not None and data is verified_entry):
            if hashlib.sha256(data).hexdigest() != digest:
                raise Refused("package_file_digest_mismatch", PACKAGE_FILE_DIGEST_MISMATCH_TEXT % path)
    def _snap_entries(rel: str) -> list[tuple[str, bool]]:
        if (entries := snapshot.dir_entries.get(rel)) is None:
            raise Refused("package_file_untrusted", PACKAGE_FOLDER_UNREADABLE_TEXT % (_named(rel), "OSError"))
        return entries
    _check_unlisted(listed, folders, _snap_entries)


def _verify_package(directory: Path | int | _Win32PackageSnapshot, files: tuple, *, verified_entry: bytes | None = None) -> None:
    """Refuse a signed version 1 package unless its folder holds exactly what the manifest lists, unchanged.

    Runs after the presence check and before any plugin code. Every listed file is read through a walk that
    follows no link; it and every folder on its path must be owned by the user the loader runs as and not
    writable by a group or other users (``package_file_untrusted``), and its SHA-256 must be the manifest's
    (``package_file_digest_mismatch``). Then every name in the package folder and in the folders on a listed
    path must be a listed file, a folder on a listed path, or at the top one of ``PACKAGE_ENVELOPE``
    (``package_file_unlisted``, which names the first such name in sorted order). Each refusal names the path.

    The caller refuses the load as well while the interpreter keeps its compiled files outside the package
    (``_compiled_file_prefix``), since Python would import one from there in place of a checked file.

    What this does not hold: the files are read again by Python when the plugin imports them itself, after
    this check. Only a writer with the daemon user's own rights can change them in between (the files and
    their folders are that user's alone), and that writer is not contained in any case.
    """
    listed = dict(files)
    folders = {"/".join(path.split("/")[:depth]) for path in listed for depth in range(1, path.count("/") + 1)}
    if isinstance(directory, _Win32PackageSnapshot):
        _verify_snapshot(directory, files, listed, folders, verified_entry=verified_entry)
        return
    tree = _FolderTree(directory) if _LIST_BY_FD or isinstance(directory, int) else _PathTree(directory)
    verified_folders: set[str] = set()
    try:
        for path, digest in files:
            parts = path.split("/")
            for depth in range(len(parts)):
                rel = "/".join(parts[:depth])
                if rel in verified_folders:
                    continue
                try:
                    info = tree.folder_info(rel)
                except OSError:
                    raise Refused("package_file_missing", PACKAGE_FILE_MISSING_TEXT % path) from None
                if not _owned_by_operator(info):
                    raise Refused("package_file_untrusted", PACKAGE_FILE_UNTRUSTED_TEXT % _named(rel))
                verified_folders.add(rel)
            try:
                fd = tree.open_file(path)
            except OSError as exc:
                _refuse_out_of_files(exc)
                raise Refused("package_file_missing", PACKAGE_FILE_MISSING_TEXT % path) from None
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise Refused("package_file_missing", PACKAGE_FILE_MISSING_TEXT % path)
                if not _owned_by_operator(info):
                    raise Refused("package_file_untrusted", PACKAGE_FILE_UNTRUSTED_TEXT % path)
                if hashlib.file_digest is _REAL_FILE_DIGEST:
                    hasher = hashlib.sha256()
                    while chunk := os.read(fd, 65536):
                        hasher.update(chunk)
                    actual = hasher.hexdigest()
                else:
                    with os.fdopen(fd, "rb") as handle:
                        fd = -1
                        actual = hashlib.file_digest(handle, "sha256").hexdigest()
            except OSError as exc:
                raise Refused("package_file_unreadable", PACKAGE_FILE_UNREADABLE_TEXT % (path, type(exc).__name__)) from None
            finally:
                if fd >= 0:
                    os.close(fd)
            if actual != digest:
                raise Refused("package_file_digest_mismatch", PACKAGE_FILE_DIGEST_MISMATCH_TEXT % path)
        iter_entries = getattr(tree, "iter_entries", None)
        def _tree_entries(rel: str) -> list[tuple[str, bool]]:
            try:
                if iter_entries is not None:
                    return iter_entries(rel)
                names = tree.names(rel)
            except OSError as exc:
                _refuse_out_of_files(exc)
                raise Refused("package_file_untrusted", PACKAGE_FOLDER_UNREADABLE_TEXT % (_named(rel), type(exc).__name__)) from None
            out: list[tuple[str, bool]] = []
            for name in names:
                child = rel + "/" + name if rel else name
                if child in listed or (not rel and name in PACKAGE_ENVELOPE):
                    out.append((name, False))
                    continue
                try:
                    out.append((name, tree.is_folder(child)))
                except OSError:
                    out.append((name, False))
            return out
        _check_unlisted(listed, folders, _tree_entries)
    finally:
        tree.close()


_REAL_VERIFY_PACKAGE = _verify_package


class PluginLoader:
    def __init__(self, trust: TrustStore, grants: dict[str, Grant], reserved: ReservedEffects,
                 health: CoreHealth, gil_probe: GilProbe | None = None, *, signature_policy: str = CLASSIFY_ONLY) -> None:
        self._signature_policy = validate_signature_policy(signature_policy)
        self._trust = trust
        self._grants = dict(grants)
        self._reserved = reserved
        self._health = health
        self._gil = gil_probe if gil_probe is not None else GilProbe()
        self._lock = threading.Lock()
        self._active: dict[str, LoadedPlugin] = {}
        self._verified_manifests: dict[tuple[bytes, str], tuple[frozenset, Manifest, str, str | None, str]] = {}
        self.last_findings: tuple = ()

    def permissions(self, plugin_id: str) -> tuple:
        plugin = self._active.get(plugin_id)
        return () if plugin is None or self._health.poisoned else plugin.permissions

    def active_plugins(self) -> tuple[LoadedPlugin, ...]:
        """Snapshot of currently active loaded plugins (empty when core is poisoned)."""
        with self._lock:
            return () if self._health.poisoned else tuple(self._active.values())

    def revoke_key(self, kid: str) -> list[str]:
        """Revoke a developer key now (PRODUCT.md 4.4) and return the plugin ids it turned off.

        Later loads treat the key as unsigned. Every active plugin whose manifest names that developer key loses
        ``order`` at once, signed or manually granted, so a stolen key cannot keep trading until the next restart. Its
        other grants stay (O12 open). Turning order back on is the user's step: a fresh grant that names the revoked
        key in ``order_after_revoked_key``, then a load; never this call. The first revocation is generation 1, and
        naming the key is enough for that one. Each later call advances the generation, and the new grant has to set
        ``order_after_revocation_generation`` to the value ``revoke`` stored. The revocation is stored durably
        (``TrustStore``), so a restart keeps the key revoked, and every later load keeps order off for a grant that
        does not cite the current generation, signed or manual, on the trusted list or not. Order is turned off before
        the durable write, so if that write fails the running plugins are already off and ``revocation_not_durable``
        is raised.
        """
        if type(kid) is not str or not kid.startswith("ed25519:"):
            raise Refused("invalid_key_id")
        with self._lock:
            self._verified_manifests.clear()
            turned_off = self._order_off(kid)
            self._trust.revoke(kid)
            return turned_off

    def verify_signed_manifest(self, manifest_bytes: bytes, signature: object) -> tuple[Manifest, str, str | None, str]:
        """Parse ``manifest_bytes`` and classify ``signature`` against this loader's TrustStore."""
        revoked_before = self._trust.revoked
        manifest = _parse_manifest_cached(manifest_bytes)
        trust, kid, reason = self._trust.classify(manifest, signature)
        if type(manifest_bytes) is bytes and type(signature) is str:
            with self._lock:
                if self._trust.revoked is revoked_before:
                    if len(self._verified_manifests) >= 8:
                        self._verified_manifests.pop(next(iter(self._verified_manifests)))
                    self._verified_manifests[(manifest_bytes, signature)] = (revoked_before, manifest, trust, kid, reason)
        return manifest, trust, kid, reason

    def revocation_generation(self, kid: str) -> int | None:
        return self._trust.generation(kid)

    def _order_off(self, kid: str) -> list[str]:
        turned_off = []
        for plugin_id, plugin in sorted(self._active.items()):
            if plugin.developer_key_id == kid and "order" in plugin.permissions:
                perms = tuple(p for p in plugin.permissions if p != "order")
                finding = _finding("active", "signer_key_revoked_order_off", "warn", kid)
                self._active[plugin_id] = replace(plugin, permissions=perms, findings=plugin.findings + (finding,))
                turned_off.append(plugin_id)
        return turned_off

    def artifact(self, plugin_id: str) -> str | None:
        plugin = self._active.get(plugin_id)
        return None if plugin is None else plugin.artifact_sha256

    def doctor(self, manifest_bytes: bytes, signature: object, artifact: bytes | None,
               registry_label: str | None = None, *, package_dir: Path | None = None) -> list[dict]:
        """Run verify and admit only (no code executes) and return every finding."""
        findings: list[dict] = []
        try:
            self._verify_admit(manifest_bytes, signature, artifact, registry_label, findings, package_dir)
        except Refused as exc:
            stage = "admit" if exc.code in ("reserved_destination", "reserved_credential", "grant_unbound") else (
                findings[-1]["stage"] if findings else "verify")
            findings.append(_finding(stage, exc.code, "refuse", exc.detail))
        return findings

    def _verify_admit(self, manifest_bytes, signature, artifact, registry_label, findings, package_dir, *, enforce_policy=False):
        if isinstance(package_dir, (str, os.PathLike)) and package_dir != "":  # "" is no folder, never the working one
            package_dir = Path(package_dir)
        elif not (package_dir is None or type(package_dir) is int or isinstance(package_dir, _Win32PackageSnapshot)):
            raise Refused("package_file_missing", PACKAGE_FOLDER_NOT_A_FOLDER_TEXT)  # a bool is no descriptor
        package_verified = False
        if type(artifact) is not bytes and (artifact is not None or package_dir is None):
            raise Refused("artifact_not_bytes")
        cached = self._verified_manifests.get((manifest_bytes, signature)) if (
            type(manifest_bytes) is bytes and type(signature) is str) else None
        manifest, cached_trust = (cached[1], cached[2:]) if (
            cached is not None and cached[0] is self._trust.revoked) else (_parse_manifest_cached(manifest_bytes), None)
        findings.append(_finding("verify", "manifest_ok", "info", manifest.plugin_id))
        if manifest.runtime == RUNTIME_INPROCESS_RETIRING:
            findings.append(_finding("verify", "runtime_inprocess_retiring", "warn",
                                     "python-inprocess/1 retires and is refused from 1.1.0; until then it runs "
                                     "the same way as python-sandboxed/1, in the daemon's own process"))
        if manifest.runtime == _RUNTIME_SANDBOXED:
            # No host contains a python-sandboxed/1 plugin in this build; the warning says so and changes no verdict.
            findings.append(_finding("verify", "runtime_not_yet_contained", "warn",
                                     "python-sandboxed/1 is not contained in this build: the plugin runs in "
                                     "the daemon's own process, with the daemon's rights, until the host that "
                                     "contains it is built"))
        if artifact is not None and hashlib.sha256(artifact).hexdigest() != manifest.artifact_sha256:
            raise Refused("artifact_digest_mismatch")
        trust, kid, reason = self._trust.classify(manifest, signature) if cached_trust is None else cached_trust
        findings.append(_finding("verify", reason, "info" if trust == "signed" else "warn", trust))
        if enforce_policy:
            enforce_signature_policy(policy=self._signature_policy, signature_present=signature is not None,
                                     trust_state=trust, reason=reason)
        if trust == "signed":
            is_snap = isinstance(package_dir, _Win32PackageSnapshot)
            if package_dir is not None and not is_snap and not _package_folder_present(package_dir):
                raise Refused("package_file_missing", PACKAGE_FOLDER_NOT_A_FOLDER_TEXT)
            for path, _ in manifest.files:
                # Bytes alone can supply the entry. With a directory, require the listed file there too.
                if package_dir is None:
                    present = path == ENTRY_FILE and artifact is not None
                elif is_snap:
                    present = (path != ENTRY_FILE or artifact is not None) and path in package_dir.files_bytes
                else:
                    present = (path != ENTRY_FILE or artifact is not None) and _package_file_present(package_dir, path)
                if not present:
                    raise Refused("package_file_missing", PACKAGE_FILE_MISSING_TEXT % path)
            # Presence first, so a missing file is named first; then content and no unlisted file, before any code runs.
            if package_dir is not None and manifest.names_every_file:
                if is_snap and _verify_package is _REAL_VERIFY_PACKAGE:
                    _verify_package(package_dir, manifest.files, verified_entry=artifact)
                else:
                    _verify_package(package_dir, manifest.files)
                prefix = _compiled_file_prefix()
                if prefix is not None:
                    raise Refused("package_compiled_file_prefix", PACKAGE_COMPILED_FILE_PREFIX_TEXT % prefix)
                package_verified = True
        if artifact is None:
            raise Refused("plugin_file_missing", ENTRY_FILE)
        label = registry_label if type(registry_label) is str and registry_label in ("verified", "non_verified") else "unlisted"
        findings.append(_finding("verify", "registry_label", "info", label + " (a label, not a gate)"))
        for dest in manifest.network_destinations:
            if self._reserved.host_reserved(dest):
                raise Refused("reserved_destination", dest)
        for ref in manifest.credential_refs:
            if self._reserved.credential_reserved(ref):
                raise Refused("reserved_credential", ref)
        dev_kid = key_id(manifest.developer_key)
        revoked = dev_kid if dev_kid in self._trust.revoked else None
        generation = None if revoked is None else self._trust.generation(dev_kid)
        grant = self._grants.get(manifest.plugin_id)
        perms, dropped = effective_permissions(manifest, trust, kid, grant, revoked, generation)
        for code, detail in dropped:
            findings.append(_finding("admit", code, "warn", detail))
        # A manual grant bound to no developer key, signed manifest or not: refused before any code runs.
        if (grant is not None and grant.signer_key_id is None
                and _bound_developer_key(grant) is None and manifest.permissions and not perms):
            raise Refused("grant_unbound", GRANT_UNBOUND_TEXT)
        for perm in ("process", "network", "credential"):
            if perm in perms:
                findings.append(_finding("admit", perm + "_granted", "warn", "in-process code is not confined to this grant"))
        if manifest.install_scripts:
            findings.append(_finding("admit", "install_scripts_present", "warn", "re-consent on change; scripts are not run by the loader"))
        if manifest.dependency_lock_sha256 is None:
            findings.append(_finding("admit", "no_dependency_lock", "warn"))
        findings.append(_finding("admit", "effective_permissions", "info", ",".join(perms)))
        return manifest, trust, kid, label, perms, package_verified, dev_kid

    def load(self, manifest_bytes: bytes, signature: object, artifact: bytes | None,
             registry_label: str | None = None, *, package_dir: Path | None = None) -> LoadedPlugin:
        """Load an entry artifact and check signed manifests' listed files in package_dir.

        Entry bytes supply the entry file when no directory is given. package_dir itself must be
        a folder, not a symbolic link, and no link inside it is followed. package_dir may be the open
        descriptor of the folder (an int, the caller's to close): the presence check and the verification
        then read through copies of it and never look the folder up by a path. For a signed version 1
        manifest every listed file must be there, unchanged and the operator's alone, and nothing
        unlisted may stand in the folder (``_verify_package``), and the interpreter may keep no compiled
        files outside it (``_compiled_file_prefix``). With a package folder the interpreter writes no
        compiled file from then on (``sys.dont_write_bytecode``), so the plugin's own imports leave no
        ``__pycache__`` in its package. The loader's ``signature_policy`` is enforced here, before compile.
        """
        with self._lock:
            self.last_findings = ()  # a refusal below never reports an earlier candidate's findings
            self._health.require_healthy()
            findings: list[dict] = []
            try:
                manifest, trust, kid, label, perms, package_verified, dev_kid = self._verify_admit(
                    manifest_bytes, signature, artifact, registry_label, findings, package_dir, enforce_policy=True)
                if manifest.plugin_id in self._active:
                    raise Refused("plugin_already_active", manifest.plugin_id)
                code = _compile_artifact(manifest.plugin_id, artifact, manifest.artifact_sha256)
                findings.append(_finding("stage", "compiled", "info"))
            except (Refused, SyntaxError, ValueError, RecursionError, MemoryError) as exc:
                # No plugin code ran, but the rule is a GIL read after every load attempt.
                if self._gil_gate("refused_load", findings):
                    raise Refused("core_poisoned_gil_enabled", "refused_load") from exc
                self.last_findings = tuple(findings)
                if isinstance(exc, Refused):
                    raise
                raise Refused("plugin_compile_failed", type(exc).__name__) from None
            if package_dir is not None:
                # A compiled file written into the package would be unlisted next load and imported in place of the
                # checked source. The setting is the interpreter's and stays on: later plugin imports are its own.
                sys.dont_write_bytecode = True
            return self._activate(manifest, trust, kid, label, perms, code, findings, package_verified, dev_kid)

    def refuse_invalid_signature(self, code: str, detail: str = "") -> None:
        """Route a pre-decode signature refusal through the health and GIL gates without running plugin code."""
        with self._lock:
            self.last_findings = ()
            self._health.require_healthy()
            findings: list[dict] = []
            exc = Refused(code, detail)
            if self._gil_gate("refused_load", findings):
                raise Refused("core_poisoned_gil_enabled", "refused_load") from exc
            self.last_findings = tuple(findings)
            raise exc

    def _gil_gate(self, name: str, findings: list) -> bool:
        """Read the GIL; if it is on, poison the core and drop every active plugin."""
        if self._gil.gil_enabled() is False:  # any other answer is no reading of a GIL that is off
            return False
        self._health.poison("gil_enabled_after_load:" + name)
        self._active.clear()
        findings.append(_finding("active", "gil_enabled_after_load", "refuse"))
        self.last_findings = tuple(findings)
        return True

    def _activate(self, manifest: Manifest, trust, kid, label, perms, code, findings,
                  package_verified: bool = False, dev_kid: str | None = None) -> LoadedPlugin:
        if should_run_pre_exec_gil_gate(self._gil) and self._gil_gate(manifest.plugin_id, findings):
            raise Refused("core_poisoned_gil_enabled", manifest.plugin_id)
        before = set(sys.modules)
        module = types.ModuleType("csl_plugin_" + manifest.plugin_id.replace(".", "_").replace("-", "_"))
        failure: BaseException | None = None
        try:
            exec(code, module.__dict__)
        except BaseException as exc:  # noqa: BLE001 - the GIL check must follow any outcome
            failure = exc
        finally:
            try:  # the plugin chose the keys and the values: code of theirs that runs here cannot stop the GIL check
                for name in sorted(key for key in set(sys.modules) - before if type(key) is str):
                    try:
                        mapping = object.__getattribute__(sys.modules.get(name), "__dict__")
                        origin = mapping.get("__file__") if type(mapping) is dict else None
                    except Exception:
                        origin = None
                    if type(origin) is str and origin.endswith(tuple(importlib.machinery.EXTENSION_SUFFIXES)):
                        findings.append(_finding("active", "extension_module_loaded", "warn", name))
            except BaseException as exc:  # noqa: BLE001 - as above: a failed load, after the check
                failure = exc if failure is None else failure
            gil_on = self._gil_gate(manifest.plugin_id, findings)
            self.last_findings = tuple(findings)
        if gil_on:
            raise Refused("core_poisoned_gil_enabled", manifest.plugin_id) from failure
        if failure is not None:
            kind = ascii(_type_name(failure)[:100])[1:-1]  # the plugin's own text: no code of it runs, no line is forged
            findings.append(_finding("active", "plugin_import_failed", "refuse", kind))
            self.last_findings = tuple(findings)
            raise Refused("plugin_import_failed", kind) from None
        findings.append(_finding("active", "active", "info", "in_process_not_contained"))
        loaded = LoadedPlugin(manifest.plugin_id, manifest.artifact_sha256, trust, kid, label,
                              perms, module, tuple(findings), dev_kid or key_id(manifest.developer_key), package_verified)
        self._active[manifest.plugin_id] = loaded
        self.last_findings = loaded.findings
        return loaded
