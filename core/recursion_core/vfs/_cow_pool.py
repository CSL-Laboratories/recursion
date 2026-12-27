"""Confined source scans, clone manifests and warm workspace ownership."""
from __future__ import annotations

import errno
import hashlib
import ntpath
import os
import stat
import threading
from collections import defaultdict, deque
from contextlib import ExitStack
from pathlib import Path


def _win32_handles() -> bool:
    import ctypes
    return os.name == "nt" and hasattr(ctypes, "WinDLL")


def _source_fd(path, parent_fd, directory):
    from .cow_substrate import CowRefused, _has_openat2_number, _openat2

    if _win32_handles():
        from .cow_win32 import _open_source
        return _open_source(path)
    if os.name == "nt":
        # Simulated Windows has POSIX descriptors but no Win32 handles.
        if "\0" in str(path) or (hasattr(os.path, "isreserved") and os.path.isreserved(path)):
            raise CowRefused("E_COW_ESCAPE")
        return os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise CowRefused("E_COW_BACKEND_UNAVAILABLE")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_NOCTTY", 0)
    if directory:
        flags |= os.O_DIRECTORY
    if parent_fd is None:
        return os.open(path, flags)
    if _has_openat2_number():
        try:
            return _openat2(parent_fd, path.name, flags | os.O_CLOEXEC, 0)
        except OSError as exc:
            if exc.errno == errno.EXDEV:
                raise CowRefused("E_COW_CROSS_VOLUME") from exc
            if exc.errno != errno.ENOSYS:
                raise
    return os.open(path.name, flags, dir_fd=parent_fd)


def _source_root(src):
    from .cow_substrate import CowRefused

    try:
        root = src.lstat()
    except (OSError, ValueError) as exc:
        raise CowRefused("E_COW_ESCAPE") from exc
    if not stat.S_ISDIR(root.st_mode) or getattr(root, "st_file_attributes", 0) & 0x400:
        raise CowRefused("E_COW_ESCAPE")
    return root


def _metadata(info):
    return (info.st_size, info.st_mtime_ns, info.st_ctime_ns, stat.S_IMODE(info.st_mode),
            getattr(info, "st_file_attributes", 0))


def _change_time(fd, info):
    if _win32_handles():
        from .cow_win32 import _change_time_ns
        return _change_time_ns(fd, info.st_ctime_ns)
    return info.st_ctime_ns


def _check_scan_id(info, *, checked_link=False):
    # FindFirstFileW can return attributes without an ID for delete-pending children.
    if os.name == "nt" and info.st_dev == 0 and getattr(info, "st_ino", 0) == 0:
        from .cow_substrate import CowRefused
        if checked_link:
            if not stat.S_ISLNK(info.st_mode):
                raise CowRefused("E_COW_ESCAPE")
        elif stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise CowRefused("E_COW_ESCAPE")
        raise CowRefused("E_COW_TIER_UNAVAILABLE", "source changed during scan")


def _link_parts(target):
    from .cow_substrate import CowRefused

    text = target.replace("\\", "/")
    if not text or "\0" in text or text.startswith("/") or ntpath.splitdrive(target)[0]:
        raise CowRefused("E_COW_ESCAPE")
    return text.split("/")


def _link_target(src, rel, parent_fd, *, root_dev=None):
    from .cow_substrate import CowRefused

    if parent_fd is not None and os.name == "posix":
        target = os.readlink(rel.name, dir_fd=parent_fd)
    else:
        target = os.readlink(src / rel)
    # Expand each link before interpreting a later "..", even on Windows.
    pending = deque(_link_parts(target))
    current = list(rel.parent.parts)
    if root_dev is None:
        root_dev = os.lstat(src).st_dev
    hops = 0
    while pending:
        part = pending.popleft()
        if part in ("", "."):
            continue
        if part == "..":
            if not current:
                raise CowRefused("E_COW_ESCAPE")
            current.pop()
            continue
        current.append(part)
        candidate = src.joinpath(*current)
        try:
            info = os.lstat(candidate)
        except (FileNotFoundError, NotADirectoryError):
            continue
        _check_scan_id(info)
        if info.st_dev != root_dev:
            raise CowRefused("E_COW_CROSS_VOLUME")
        if stat.S_ISLNK(info.st_mode):
            hops += 1
            if hops > 40:
                raise CowRefused("E_COW_ESCAPE")
            current.pop()
            pending.extendleft(reversed(_link_parts(os.readlink(candidate))))
        elif getattr(info, "st_file_attributes", 0) & 0x400:
            raise CowRefused("E_COW_ESCAPE")
    return os.fsencode(target)


def _visit_source(src, visit, *, allow_in_tree_symlinks=True):
    """Pass a checked descriptor or a confined (link target, change time) pair."""
    from .cow_substrate import CowRefused, _check_component, _parts

    def scan_lstat(path, rel, *, checked_link=False):
        info = path.lstat()
        if rel.parts:
            _check_scan_id(info, checked_link=checked_link)
        return info

    def visit_link(rel, info, parent_fd):
        # OPEN_REPARSE_POINT pins the link itself on Windows. POSIX uses the
        # parent descriptor for readlink and the link's own lstat change time.
        path = src / rel
        fd = _source_fd(path, parent_fd, False) if _win32_handles() else None
        try:
            change = _change_time(fd, os.fstat(fd)) if fd is not None else None
            target = _link_target(src, rel, parent_fd, root_dev=root.st_dev)
            current = scan_lstat(path, rel, checked_link=True)
            if not stat.S_ISLNK(current.st_mode):
                raise CowRefused("E_COW_ESCAPE")
            if current.st_dev != root.st_dev:
                raise CowRefused("E_COW_CROSS_VOLUME")
            if (not os.path.samestat(info, current) or _metadata(info) != _metadata(current)
                    or (fd is not None and change != _change_time(fd, os.fstat(fd)))):
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "source changed during scan")
            if not allow_in_tree_symlinks:
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "in-tree symlink unsupported on ReFS pool")
            visit(rel, info, (target, change))
        finally:
            if fd is not None:
                os.close(fd)

    def descend(rel, parent_fd):
        try:
            visit_entry(rel, parent_fd)
        except OSError as exc:
            # Windows can report delete-pending children as access denied.
            # Access denied on the root itself must still fail closed.
            winerror = getattr(exc, "winerror", None)
            if (isinstance(exc, FileNotFoundError) or exc.errno in (errno.ENOENT, getattr(errno, "ESTALE", -1))
                    or winerror in (2, 3, 32, 33) or (winerror == 5 and rel.parts)):
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "source changed during scan") from exc
            raise CowRefused("E_COW_ESCAPE") from exc

    def visit_entry(rel, parent_fd):
        path = src / rel
        info = scan_lstat(path, rel) if rel.parts else root
        if info.st_dev != root.st_dev:
            raise CowRefused("E_COW_CROSS_VOLUME")
        if stat.S_ISLNK(info.st_mode):
            visit_link(rel, info, parent_fd)
            return
        _check_component(info, root.st_dev)
        directory = stat.S_ISDIR(info.st_mode)
        if not directory and not stat.S_ISREG(info.st_mode):
            raise CowRefused("E_COW_ESCAPE")
        fd = _source_fd(path, parent_fd, directory)
        try:
            opened = os.fstat(fd)
            _check_component(opened, root.st_dev)
            if stat.S_IFMT(info.st_mode) != stat.S_IFMT(opened.st_mode):
                raise CowRefused("E_COW_ESCAPE")
            if not os.path.samestat(info, opened):
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "source changed during scan")
            change = _change_time(fd, opened)
            visit(rel, info, fd)
            if directory:
                # Windows pins ancestors without delete sharing. POSIX
                # enumerates each directory through its open descriptor.
                with os.scandir(path if os.name == "nt" else fd) as entries:
                    names = sorted(item.name for item in entries)
                for name in names:
                    if _parts(name) != [name]:
                        raise CowRefused("E_COW_ESCAPE")
                    descend(rel / name, fd)
            after = os.fstat(fd)
            current = scan_lstat(path, rel)
            _check_component(current, root.st_dev)
            # Windows derives execute bits from extensions only for named paths.
            if (not os.path.samestat(opened, current) or _metadata(info) != _metadata(current)
                    or _metadata(opened) != _metadata(after) or change != _change_time(fd, after)):
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "source changed during scan")
        finally:
            os.close(fd)

    try:
        src = Path(src).absolute()
        root = _source_root(src)
        descend(Path("."), None)
    except (OSError, ValueError, RecursionError) as exc:
        raise CowRefused("E_COW_ESCAPE") from exc


def _tree_digests(src, *, include_mode=False):
    """Hash each file once for both the source key and the portable clone layout."""
    key, layout = hashlib.sha256(), hashlib.sha256()

    def record(rel, info, entry):
        if stat.S_ISLNK(info.st_mode):
            target, change = entry
            kind, payload = b"link", target + b"\0"
        else:
            change = _change_time(entry, info)
            if stat.S_ISDIR(info.st_mode):
                # Directory sizes describe the host's allocation, not the children.
                kind, payload = b"dir", b""
            else:
                with os.fdopen(entry, "rb", closefd=False) as stream:
                    digest = hashlib.file_digest(stream, "sha256").digest()
                kind, payload = b"file", str(info.st_size).encode("ascii") + b"\0" + digest
        encoded = os.fsencode(rel.as_posix()) + b"\0" + kind + b"\0" + payload
        key.update(encoded)
        key.update(f"{_metadata(info)}\0".encode("ascii"))
        if os.name == "nt":
            key.update(f"{change}\0".encode("ascii"))
        layout.update(encoded)
        if include_mode:
            layout.update(f"{stat.S_IMODE(info.st_mode)}\0".encode("ascii"))

    _visit_source(src, record)
    return "sha256:" + key.hexdigest(), layout.digest()


def source_tree_fingerprint(src: Path) -> str:
    """Hash a confined tree in traversal order, including empty directories."""
    return _tree_digests(src)[0]


def _pool_source(src):
    """Keep the caller's absolute path for source checks and backends."""
    from .cow_substrate import CowRefused

    if not src:
        raise CowRefused("E_COW_TIER_UNAVAILABLE")
    try:
        path = Path(src).absolute()
        if "\0" in str(path):
            raise CowRefused("E_COW_ESCAPE")
        if ".." in path.parts:
            normalized = Path(os.path.abspath(path))
            if not os.path.samestat(path.lstat(), normalized.lstat()):
                raise CowRefused("E_COW_ESCAPE")
            path = normalized
        return path
    except (OSError, ValueError) as exc:
        raise CowRefused("E_COW_ESCAPE") from exc


def _slot_source(src):
    parent = Path(os.path.realpath(src.parent))
    return parent / src.name if src.parent != src and parent != src.parent else src


class _WarmPool:
    """Only queue ownership changes under the lock. Closing is terminal."""

    _include_mode = False

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._slots = defaultdict(deque)
        self._lock = threading.Lock()
        self._closed = False

    def _check_open(self):
        from .cow_substrate import CowRefused

        if self._closed:
            raise CowRefused("E_COW_TIER_UNAVAILABLE")

    def _warm(self, src, n_files):
        with self._lock:
            self._check_open()
        snapshot = _tree_digests(src, include_mode=self._include_mode)
        self._clone_checked(src, n_files, snapshot, enqueue=True)

    def _clone_checked(self, src, n_files, snapshot, *, enqueue):
        from .cow_substrate import CowRefused

        fingerprint, expected = snapshot
        slot = self._make(src, n_files)
        try:
            if self._verify_clone:
                _, actual = _tree_digests(slot.workspace, include_mode=self._include_mode)
                if actual != expected:
                    raise CowRefused("E_COW_TIER_UNAVAILABLE", "clone mismatch")
            if source_tree_fingerprint(src) != fingerprint:
                raise CowRefused("E_COW_TIER_UNAVAILABLE", "source changed during clone")
            key = (_slot_source(src), n_files, fingerprint) if enqueue else None
            with self._lock:
                self._check_open()
                if key is None:
                    return slot
                self._slots[key].append(slot)
        except BaseException:
            slot.release()
            raise

    def _warm_count(self, src):
        from .cow_substrate import CowRefused

        with self._lock:
            self._check_open()
            if src is None:
                return sum(map(len, self._slots.values()))
        root, source = _source_root(src), _slot_source(src)
        with self._lock:
            self._check_open()
            if not any(path == source for path, _, _ in self._slots):
                return 0
        try:
            fingerprint = source_tree_fingerprint(src)
        except CowRefused as exc:
            if exc.code != "E_COW_TIER_UNAVAILABLE":
                raise
            current_root = _source_root(src)
            if current_root.st_dev != root.st_dev:
                raise CowRefused("E_COW_CROSS_VOLUME") from exc
            with self._lock:
                self._check_open()
                return 0
        with self._lock:
            self._check_open()
            return sum(len(q) for (path, _, fp), q in self._slots.items()
                       if path == source and fp == fingerprint)

    @staticmethod
    def _release_queues(queues):
        with ExitStack() as cleanup:
            for queue in queues:
                for slot in queue:
                    cleanup.callback(slot.release)

    def _take_warm(self, src, n_files):
        while True:
            source = _slot_source(src)
            with self._lock:
                self._check_open()
                # Popping from the left cannot change the tail of a live queue.
                tails = {k: q[-1] for k, q in self._slots.items() if k[0] == source}
            snapshot = _tree_digests(src, include_mode=self._include_mode)
            key = source, n_files, snapshot[0]
            with self._lock:
                self._check_open()
                # A newer clone may represent a change that our scan missed.
                if any(tails.get(k) is not q[-1] for k, q in self._slots.items() if k[0] == source):
                    continue
                stale = [self._slots.pop(k) for k in tails if k[2] != snapshot[0] and k in self._slots]
                if not stale:
                    if not (queue := self._slots.get(key)):
                        return None, snapshot
                    slot = queue.popleft()
                    if not queue:
                        del self._slots[key]
                    slot.src = src
                    return slot, snapshot
            # Release can block or fail. Refresh before transferring a slot.
            self._release_queues(stale)

    def close(self):
        with self._lock:
            self._closed = True
            queues, self._slots = self._slots, defaultdict(deque)
        self._release_queues(queues.values())
