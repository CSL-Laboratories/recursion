"""One read of a checkout root into an immutable base map of interned blobs.

``capture_tree(root)`` reads every regular file under ``root`` once and returns a ``BaseSnapshot``: the
host root and its ``(st_dev, st_ino)`` identity, a read-only map (``types.MappingProxyType``) of canonical
virtual name to ``BlobRef(sha256, size, data)``, the sorted names, a case index and one tree digest. Equal
contents share one ``BlobRef``. Any mutation of the map raises ``TypeError``; a ``BlobRef`` is frozen.

Nothing is followed. A capture is refused (``CaptureRefused``) on:

* ``link``          a symbolic link, a junction or any other reparse point, at the root or below it;
* ``special``       a FIFO, a socket, a device or anything else that is neither a directory nor a regular file;
* ``hardlink``      a regular file with more than one link, which another name could change behind the map;
* ``changed``       an entry whose identity (``st_dev``, ``st_ino``) or type moved between the look and the open;
* ``name``          a name that ``names.check_component`` refuses (traversal, a stream, a device name, a
                    trailing dot or space, a byte outside printable ASCII); ``name_code`` keeps its code;
* ``case_conflict`` two names that differ only in case;
* ``too_many_files``, ``too_many_dirs``, ``file_too_large``, ``too_large`` over the given bounds;
* ``unreadable``    an ``OSError`` on the way; ``not_directory`` when the root is not a directory.

On POSIX hosts that offer ``dir_fd`` the walk holds each directory open by descriptor
(``O_RDONLY | O_DIRECTORY | O_NOFOLLOW``) and stats and opens every entry relative to it with
``follow_symlinks=False`` and ``O_NOFOLLOW | O_NONBLOCK``, then checks the held descriptor is the entry it
looked at. Elsewhere (Windows) the walk is by path: every entry is ``lstat``-ed, refused when it is a link,
a junction or carries ``FILE_ATTRIBUTE_REPARSE_POINT``, opened, and the opened handle's ``fstat`` identity
compared with the ``lstat``; a reparse point swapped in between shows as another identity and is refused.
NTFS alternate data streams are never named: a name with a colon is refused, and a plain open reads only
the unnamed stream.

The path walk holds one handle for each directory until it ends, so ``max_dirs`` (directories below the
root, empty ones included) bounds the handles as well as the walk. It does not follow ``max_files``: a
small file bound says nothing about how many directories hold those files.

Top-level names in ``exclude`` (``.git`` by default) are left out of the map. On Windows any spelling of
``.git`` in ``exclude`` covers every spelling on disk, which NTFS opens as the same directory; an empty
``exclude`` hides nothing. A capture writes nothing.
"""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import threading
from dataclasses import dataclass, field
from types import MappingProxyType

from recursion_core.vfs import names
from recursion_core.vfs.guard import PathGuard

MAX_FILES = 32768
MAX_DIRS = 32768
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
DEFAULT_EXCLUDE = (".git",)
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_TREE_TAG = b"lazy_vfs.tree.v1\n"


class CaptureRefused(Exception):
    """The checkout was not captured. ``code`` is one stable word; no file byte is carried."""

    def __init__(self, code: str, detail: str, name_code: str = "") -> None:
        super().__init__("%s: %s" % (code, detail))
        self.code = code
        self.detail = detail
        self.name_code = name_code


@dataclass(frozen=True, slots=True)
class BlobRef:
    """One file content: its SHA-256 (lower hex), its size and its bytes."""

    sha256: str
    size: int
    data: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if type(self.sha256) is not str or len(self.sha256) != 64 or type(self.data) is not bytes:
            raise TypeError("a BlobRef holds a 64-character digest and bytes")
        if type(self.size) is not int or self.size != len(self.data):
            raise TypeError("a BlobRef size is the length of its bytes")


def make_blob(data) -> BlobRef:
    """A ``BlobRef`` for ``data`` (bytes, or a bytearray or memoryview copied to bytes)."""
    if type(data) is not bytes:
        if type(data) is not bytearray and type(data) is not memoryview:
            raise TypeError("file content must be bytes, not %s" % type(data).__name__)
        data = bytes(data)
    return BlobRef(hashlib.sha256(data).hexdigest(), len(data), data)


class BlobTable:
    """Interns blobs by digest so equal contents share one ``BlobRef``. Safe to share between threads."""

    def __init__(self, seed=()) -> None:
        self._lock = threading.Lock()
        self._blobs = {}
        for blob in seed:
            self._blobs.setdefault(blob.sha256, blob)

    def intern(self, data) -> BlobRef:
        blob = make_blob(data)
        with self._lock:
            return self._blobs.setdefault(blob.sha256, blob)

    def __len__(self) -> int:
        with self._lock:
            return len(self._blobs)


def tree_digest(items, *, already_sorted: bool = False) -> str:
    """The SHA-256 of a tree given as ``(name, BlobRef)`` pairs, in name order."""
    digest = hashlib.sha256(_TREE_TAG)
    ordered = items if already_sorted else sorted(items, key=lambda pair: pair[0])
    for name, blob in ordered:
        digest.update(b"%s\0%s\0%d\n" % (name.encode("ascii"), blob.sha256.encode("ascii"), blob.size))
    return digest.hexdigest()


@dataclass(frozen=True)
class BaseSnapshot:
    """The captured base of one mount. Every field is immutable; ``files`` is a read-only mapping.

    ``dirs`` holds the case-folded name of every directory the walk counted, empty ones included. The tree
    digest does not cover it.
    """

    root: object
    identity: tuple
    files: MappingProxyType
    names: tuple
    case_index: MappingProxyType
    tree_digest: str
    exclude: tuple
    dirs: frozenset = frozenset()


def _freeze(root, identity, found: dict, exclude, dirs=()) -> BaseSnapshot:
    ordered = tuple(sorted(found))
    try:
        names.check_case_unique(ordered)
    except names.NameRefused as exc:
        raise CaptureRefused("case_conflict", exc.detail, exc.code) from None
    case_index = {}
    for name in ordered:
        ancestors = names.ancestors(name)
        if name == names.ROOT or any(parent in found for parent in ancestors):
            raise CaptureRefused("not_directory", "%s conflicts with a directory" % name)
        for spelled in ancestors + (name,):
            case_index.setdefault(spelled.lower(), spelled)
    files = MappingProxyType(found)
    return BaseSnapshot(root, identity, files, ordered, MappingProxyType(case_index),
                        tree_digest(found.items()), tuple(exclude), frozenset(dirs))


def snapshot_from_files(files, *, root=None) -> BaseSnapshot:
    """A base built in memory from ``{name: bytes}``, for a mount that has no host checkout."""
    table = BlobTable()
    found = {}
    for name, data in dict(files).items():
        found[names.canonical(name)] = table.intern(data)
    return _freeze(root, (), found, ())


def _is_link(info, path=None) -> bool:
    if stat.S_ISLNK(info.st_mode):
        return True
    if getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    if getattr(info, "st_reparse_tag", 0):
        return True
    if path is not None:
        if os.path.islink(path):
            return True
        isjunction = getattr(os.path, "isjunction", None)
        if isjunction is not None and isjunction(path):
            return True
    return False


def _same(a, b) -> bool:
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) and stat.S_IFMT(a.st_mode) == stat.S_IFMT(b.st_mode)


class _Budget:
    def __init__(self, max_files: int, max_file_bytes: int, max_total_bytes: int, max_dirs: int = MAX_DIRS) -> None:
        for value in (max_files, max_file_bytes, max_total_bytes, max_dirs):
            if type(value) is not int or value < 0:
                raise TypeError("capture bounds are non-negative ints")
        self.max_files, self.max_file_bytes, self.max_total_bytes = max_files, max_file_bytes, max_total_bytes
        self.max_dirs = max_dirs
        self.files = 0
        self.dirs = set()
        self.total = 0
        self.spellings = {}

    def encounter(self, vname):
        key = vname.lower()
        previous = self.spellings.setdefault(key, vname)
        if previous != vname:
            raise CaptureRefused("case_conflict", "encountered conflicting spellings", "case_conflict")

    def enter_dir(self, vname: str) -> None:
        """Count one directory below the root, before it is opened or pinned."""
        self.dirs.add(vname.lower())
        if len(self.dirs) > self.max_dirs:
            raise CaptureRefused("too_many_dirs", "more than %d directories" % self.max_dirs)

    def admit(self, vname: str, size: int) -> None:
        self.files += 1
        if self.files > self.max_files:
            raise CaptureRefused("too_many_files", "more than %d files" % self.max_files)
        if size > self.max_file_bytes:
            raise CaptureRefused("file_too_large", "%s is over %d bytes" % (vname, self.max_file_bytes))
        self.total += size
        if self.total > self.max_total_bytes:
            raise CaptureRefused("too_large", "the tree is over %d bytes" % self.max_total_bytes)


def _read_fd(fd: int, vname: str, size: int, budget: _Budget) -> bytes:
    chunks = []
    total = 0
    limit = min(budget.max_file_bytes, size, budget.max_total_bytes - budget.total + size)
    while True:
        block = os.read(fd, 1 << 20)
        if not block:
            break
        total += len(block)
        if total > limit:
            raise CaptureRefused("changed", "%s grew while it was read" % vname)
        chunks.append(block)
    if total != size:
        raise CaptureRefused("changed", "%s changed size while it was read" % vname)
    return b"".join(chunks)


def _settled(fd: int, before, vname: str) -> None:
    """Refuse a file written while it was read: its bytes may mix two contents of one size."""
    after = os.fstat(fd)
    if ((after.st_size, after.st_nlink, after.st_mtime_ns, after.st_ctime_ns)
            != (before.st_size, before.st_nlink, before.st_mtime_ns, before.st_ctime_ns)):
        raise CaptureRefused("changed", "%s changed while it was read" % vname)


def _child(vdir: str, entry: str) -> str:
    try:
        names.check_component(entry)
        return names.join(vdir, entry)
    except names.NameRefused as exc:
        shown = entry.encode("ascii", "backslashreplace").decode("ascii")
        raise CaptureRefused("name", "%r under %s: %s" % (shown[:80], vdir, exc.detail), exc.code) from None


def _excluded(entry: str, exclude) -> bool:
    """True when top-level ``entry`` is left out; on Windows every spelling of ``.git`` is the same directory."""
    return entry in exclude or (os.name == "nt" and entry.lower() == ".git"
                                and any(name.lower() == ".git" for name in exclude))


def _by_fd_supported() -> bool:
    if os.name == "nt":
        return False
    for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"):
        if not hasattr(os, flag):
            return False
    return (os.open in os.supports_dir_fd and os.stat in os.supports_dir_fd
            and os.listdir in os.supports_fd)


def _capture_by_fd(root: str, exclude, budget: _Budget, table: BlobTable):
    cloexec = getattr(os, "O_CLOEXEC", 0)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | cloexec
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | cloexec
    looked = os.lstat(root)
    if _is_link(looked):
        raise CaptureRefused("link", "the root is a link")
    if not stat.S_ISDIR(looked.st_mode):
        raise CaptureRefused("not_directory", "the root is not a directory")
    root_fd = os.open(root, dir_flags)
    stack = [(root_fd, names.ROOT, None)]
    found = {}
    try:
        held = os.fstat(root_fd)
        if not _same(held, looked):
            raise CaptureRefused("changed", "the root moved while it was opened")
        identity = (held.st_dev, held.st_ino)
        stack[0] = (root_fd, names.ROOT, iter(sorted(os.listdir(root_fd))))
        while stack:
            dir_fd, vdir, entries = stack[-1]
            entry = next(entries, None)
            if entry is None:
                stack.pop()
                os.close(dir_fd)
                continue
            if vdir == names.ROOT and _excluded(entry, exclude):
                continue
            vname = _child(vdir, entry)
            budget.encounter(vname)
            info = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
            if _is_link(info):
                raise CaptureRefused("link", "%s is a link" % vname)
            if stat.S_ISDIR(info.st_mode):
                budget.enter_dir(vname)
                try:
                    child = os.open(entry, dir_flags, dir_fd=dir_fd)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise CaptureRefused("changed", "%s changed while it was opened" % vname) from None
                    raise
                try:
                    if not _same(os.fstat(child), info):
                        raise CaptureRefused("changed", "%s moved while it was opened" % vname)
                    child_entries = iter(sorted(os.listdir(child)))
                except BaseException:
                    os.close(child)
                    raise
                stack.append((child, vname, child_entries))
                continue
            if not stat.S_ISREG(info.st_mode):
                raise CaptureRefused("special", "%s is not a regular file" % vname)
            if info.st_nlink != 1:
                raise CaptureRefused("hardlink", "%s has %d links" % (vname, info.st_nlink))
            try:
                fd = os.open(entry, file_flags, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENXIO, errno.EWOULDBLOCK):
                    raise CaptureRefused("changed", "%s changed while it was opened" % vname) from None
                raise
            try:
                now = os.fstat(fd)
                if not _same(now, info) or now.st_nlink != 1:
                    raise CaptureRefused("changed", "%s moved while it was opened" % vname)
                if now.st_size != info.st_size:
                    raise CaptureRefused("changed", "file size changed before opening")
                budget.admit(vname, now.st_size)
                data = _read_fd(fd, vname, now.st_size, budget)
                _settled(fd, now, vname)
                found[vname] = table.intern(data)
            finally:
                os.close(fd)
    finally:
        for dir_fd, _, _ in reversed(stack):
            os.close(dir_fd)
    return identity, found


def _capture_by_path(root: str, exclude, budget: _Budget, table: BlobTable):
    # Keep the ordinary link refusal stable before opening the root guard.
    if _is_link(os.lstat(root), root):
        raise CaptureRefused("link", "the root is a link or a junction")
    with PathGuard(root) as guard:
        return _capture_path_guarded(root, exclude, budget, table, guard)


def _capture_path_guarded(root, exclude, budget, table, guard):
    binary = getattr(os, "O_BINARY", 0) | getattr(os, "O_NOINHERIT", 0) | getattr(os, "O_CLOEXEC", 0)
    looked = os.lstat(root)
    if _is_link(looked, root):
        raise CaptureRefused("link", "the root is a link or a junction")
    if not stat.S_ISDIR(looked.st_mode):
        raise CaptureRefused("not_directory", "the root is not a directory")
    identity = (looked.st_dev, looked.st_ino)
    pending = [(root, names.ROOT, looked)]
    found = {}
    while pending:
        path, vdir, seen = pending.pop()
        guard.pin(path)
        entries = sorted(os.listdir(path))
        again = os.lstat(path)
        if _is_link(again, path) or not _same(again, seen):
            raise CaptureRefused("changed", "%s moved while it was listed" % vdir)
        for entry in entries:
            if vdir == names.ROOT and _excluded(entry, exclude):
                continue
            vname = _child(vdir, entry)
            budget.encounter(vname)
            child = os.path.join(path, entry)
            info = os.lstat(child)
            if _is_link(info, child):
                raise CaptureRefused("link", "%s is a link or a junction" % vname)
            if stat.S_ISDIR(info.st_mode):
                budget.enter_dir(vname)
                guard.pin(child)
                pending.append((child, vname, info))
                continue
            if not stat.S_ISREG(info.st_mode):
                raise CaptureRefused("special", "%s is not a regular file" % vname)
            if info.st_nlink != 1:
                raise CaptureRefused("hardlink", "%s has %d links" % (vname, info.st_nlink))
            fd = os.open(child, os.O_RDONLY | binary)
            try:
                guard.verify_fd(fd)
                now = os.fstat(fd)
                if (not _same(now, info) or now.st_nlink != 1
                        or getattr(now, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT):
                    raise CaptureRefused("changed", "%s moved while it was opened" % vname)
                if now.st_size != info.st_size:
                    raise CaptureRefused("changed", "file size changed before opening")
                budget.admit(vname, now.st_size)
                data = _read_fd(fd, vname, now.st_size, budget)
                _settled(fd, now, vname)
                found[vname] = table.intern(data)
            finally:
                os.close(fd)
    return identity, found


def _nameable(root: str) -> bool:
    """False for a NUL or a surrogate this host cannot encode: both fail as a ``ValueError``, not an ``OSError``."""
    try:
        return "\0" not in root and bool(os.fsencode(root))
    except UnicodeEncodeError:
        return False


def capture_tree(root, *, exclude=DEFAULT_EXCLUDE, max_files=MAX_FILES, max_file_bytes=MAX_FILE_BYTES,
                 max_total_bytes=MAX_TOTAL_BYTES, max_dirs=MAX_DIRS, by_fd=None) -> BaseSnapshot:
    """Read the checkout at ``root`` once into a ``BaseSnapshot``, or raise ``CaptureRefused``.

    ``by_fd`` forces the descriptor walk (True) or the path walk (False); by default the descriptor walk
    is taken wherever the platform offers it.
    """
    if type(root) is not str or not os.path.isabs(root) or not _nameable(root):
        raise CaptureRefused("not_directory", "the root must be an absolute str path")
    if isinstance(exclude, (str, bytes)):  # its characters would each count as a name
        raise TypeError("exclude holds top-level names as str")
    exclude = tuple(exclude)
    for entry in exclude:
        if type(entry) is not str:
            raise TypeError("exclude holds top-level names as str")
    root = os.path.abspath(root)
    budget = _Budget(max_files, max_file_bytes, max_total_bytes, max_dirs)
    table = BlobTable()
    walk_by_fd = _by_fd_supported() if by_fd is None else bool(by_fd)
    try:
        if walk_by_fd:
            identity, found = _capture_by_fd(root, exclude, budget, table)
        else:
            identity, found = _capture_by_path(root, exclude, budget, table)
    except CaptureRefused:
        raise
    except OSError as exc:
        code = errno.errorcode.get(exc.errno, "error")
        raise CaptureRefused("unreadable", "%s while the tree was read" % code) from None
    return _freeze(root, identity, found, exclude, budget.dirs)
