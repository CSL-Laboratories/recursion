"""Stand-ins for what ``routes._mcp_fs`` reads of the platform, and interrupts at every place one can come."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import errno
import functools
import itertools
import os
import posixpath
import stat
import sys
import types

from recursion_core.win32.paths import Probe, protected_sddl

SID = "S-1-5-21-1-2-3-1001"
UID = 1000


def interrupts(call: Callable[[], object], *modules: types.ModuleType) -> Iterator[str]:
    """Run ``call()`` with one ``KeyboardInterrupt`` in ``modules``, once for each place, and yield after each run.

    A place is a C call as it comes back, before its answer is stored, which is where CPython runs a signal handler:
    ``fd = os.open(...)`` has opened a descriptor by then and ``fd`` is not set. A place is also the start of each line.
    The last run gets no interrupt and does not yield: the caller reads what a whole run left.
    """
    mon, homes, left, where = sys.monitoring, {module.__file__ for module in modules}, [-1], [""]
    tool = next(number for number in (3, 4) if mon.get_tool(number) is None)

    def strike(kind: str, code: types.CodeType, place: int, *_: object) -> None:
        if left[0] < 0 or code.co_filename not in homes:
            return
        left[0] -= 1
        if left[0] < 0:
            where[0] = f"{kind} {code.co_name}:{place}"
            raise KeyboardInterrupt(where[0])

    mon.use_tool_id(tool, "routes-interrupts")
    try:
        mon.register_callback(tool, mon.events.C_RETURN, functools.partial(strike, "return"))
        mon.register_callback(tool, mon.events.LINE, functools.partial(strike, "line"))
        mon.set_events(tool, mon.events.CALL | mon.events.LINE)  # C_RETURN comes with CALL
        for place in itertools.count():
            left[0] = place
            try:
                call()
            except KeyboardInterrupt as exc:
                if exc.args != (where[0],):
                    raise
            else:
                break
            finally:
                left[0] = -1
            yield where[0]
    finally:
        mon.set_events(tool, 0)
        mon.register_callback(tool, mon.events.C_RETURN, None)
        mon.register_callback(tool, mon.events.LINE, None)
        mon.free_tool_id(tool)


class Node:
    def __init__(self, kind: int, mode: int, *, uid: int = UID, target: str = "", data: bytes = b"") -> None:
        self.kind, self.mode, self.uid, self.target, self.data = kind, mode, uid, target, data
        self.children: dict[str, Node] = {}


def folder(mode: int = 0o700, uid: int = UID, **children: Node) -> Node:
    node = Node(stat.S_IFDIR, mode, uid=uid)
    node.children.update(children)
    return node


def regular(data: bytes = b"", mode: int = 0o600) -> Node:
    return Node(stat.S_IFREG, mode, data=data)


def link(target: str) -> Node:
    return Node(stat.S_IFLNK, 0o777, target=target)


class MemoryPosix:
    """The part of ``os`` the POSIX branch reads, over nodes in memory, for one user who is not root.

    As on Linux: a link named last is followed when the path ends in ``/`` or ``/.``, whatever ``O_NOFOLLOW`` says; a
    folder is listed with its read bit and changed with its write bit; a NUL in a path is a ``ValueError``.
    The calls that make or end something are partials, so a call to one is a call to C, as it is for the real ones, and
    ``interrupts`` can come as it returns.
    """

    path = posixpath
    O_RDONLY, O_WRONLY, O_CREAT, O_EXCL = 0, 1, 0x40, 0x80
    O_NONBLOCK, O_DIRECTORY, O_NOFOLLOW, O_CLOEXEC = 0x800, 0x10000, 0x20000, 0x80000

    def __init__(self, **base: Node) -> None:
        self.base = folder(**base)
        self.root = folder(0o755, 0, base=self.base)
        self.fds: dict[int, list] = {}
        self.count, self.chunk = 100, 1 << 20
        for name in ("open", "close", "mkdir", "rmdir", "unlink"):
            setattr(self, name, functools.partial(getattr(self, "do_" + name)))

    @property
    def supports_fd(self) -> tuple:
        return (self.listdir,)

    def geteuid(self) -> int:
        return UID

    def walk(self, path: str, dir_fd: int | None, follow: bool = False) -> tuple[Node, str, Node | None]:
        """``(parent, name, node)``; the node is None when only the last name is missing."""
        if "\0" in path:
            raise ValueError("embedded null byte")
        parts = [part for part in path.split("/") if part]
        if ".." in parts:
            raise AssertionError(path)
        follow = follow or path.endswith("/") or parts[-1] == "."
        names = [part for part in parts if part != "."]
        node = self.root if path.startswith("/") else self.fds[dir_fd][0]
        parent, name = node, ""
        for index, name in enumerate(names):
            parent = node
            if parent.kind != stat.S_IFDIR:
                raise NotADirectoryError(path)
            if not parent.mode & 0o100 and parent.uid:
                raise PermissionError(path)
            last = index == len(names) - 1
            found = parent.children.get(name)
            if found is None:
                if last:
                    return parent, name, None
                raise FileNotFoundError(path)
            node = found
            if node.kind == stat.S_IFLNK and (follow or not last):
                _parent, _name, target = self.walk(node.target, None, True)
                if target is None:
                    raise FileNotFoundError(path)
                node = target
        return parent, name, node

    def existing(self, path: str, dir_fd: int | None, follow: bool = False) -> tuple[Node, str, Node]:
        parent, name, node = self.walk(path, dir_fd, follow)
        if node is None:
            raise FileNotFoundError(path)
        return parent, name, node

    def add(self, path: str, dir_fd: int | None, new: Node) -> Node:
        parent, name, node = self.walk(path, dir_fd)
        if node is not None:
            raise FileExistsError(path)
        if not parent.mode & 0o200:
            raise PermissionError(path)
        parent.children[name] = new
        return new

    def info(self, node: Node):
        return types.SimpleNamespace(st_mode=node.kind | node.mode, st_uid=node.uid, st_nlink=1,
                                     st_size=len(node.data))

    def lstat(self, path: str, *, dir_fd: int | None = None):
        return self.info(self.existing(path, dir_fd)[2])

    def fstat(self, fd: int):
        return self.info(self.fds[fd][0])

    def do_open(self, path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        if flags & self.O_CREAT:
            node = self.add(path, dir_fd, regular(mode=mode))
        else:
            node = self.existing(path, dir_fd, not flags & self.O_NOFOLLOW)[2]
            if node.kind == stat.S_IFLNK:
                raise OSError(errno.ELOOP, path)
            if flags & self.O_DIRECTORY and node.kind != stat.S_IFDIR:
                raise NotADirectoryError(path)
            if not node.mode & 0o400:
                raise PermissionError(path)
        self.count += 1
        self.fds[self.count] = [node, 0]
        return self.count

    def do_close(self, fd: int) -> None:
        del self.fds[fd]

    def read(self, fd: int, size: int) -> bytes:
        node, start = self.fds[fd]
        out = node.data[start:start + min(size, self.chunk)]
        self.fds[fd][1] += len(out)
        return out

    def write(self, fd: int, data) -> int:
        self.fds[fd][0].data += bytes(data)
        return len(data)

    def listdir(self, fd: int) -> list[str]:
        return list(self.fds[fd][0].children)

    def do_mkdir(self, path: str, mode: int, *, dir_fd: int | None = None) -> None:
        self.add(path, dir_fd, folder(mode))

    def fchmod(self, fd: int, mode: int) -> None:
        self.fds[fd][0].mode = stat.S_IMODE(mode)

    def chmod(self, path: str, mode: int, *, dir_fd: int | None = None, follow_symlinks: bool = True) -> None:
        node = self.existing(path, dir_fd, follow_symlinks)[2]
        if node.kind == stat.S_IFLNK:  # CPython's answer when the C library reports ENOTSUP for a link
            raise ValueError("chmod: cannot use dir_fd and follow_symlinks together")
        if node.uid != UID:
            raise PermissionError(path)
        node.mode = mode

    def remove(self, path: str, dir_fd: int | None, is_dir: bool) -> None:
        parent, name, node = self.existing(path, dir_fd)
        if (node.kind == stat.S_IFDIR) is not is_dir:
            raise OSError(errno.ENOTDIR if is_dir else errno.EISDIR, path)
        if node.children:
            raise OSError(errno.ENOTEMPTY, path)
        if not parent.mode & 0o200:
            raise PermissionError(path)
        del parent.children[name]

    def do_rmdir(self, path: str, *, dir_fd: int | None = None) -> None:
        self.remove(path, dir_fd, True)

    def do_unlink(self, path: str, *, dir_fd: int | None = None) -> None:
        self.remove(path, dir_fd, False)


class DiskWindows:
    """The Windows backend over real folders. A handle is a number, and ``held`` has the path of each open one.

    A handle released twice is a ``KeyError``: by then the number can be another object's.
    """

    FILE_READ_ATTRIBUTES = READ_CONTROL = GENERIC_READ = SYNCHRONIZE = FILE_OPEN = 0
    FILE_NON_DIRECTORY_FILE = FILE_SYNCHRONOUS_IO_NONALERT = FILE_OPEN_REPARSE_POINT = 0

    def __init__(self) -> None:
        self.held: dict[int, str] = {}
        self.count = 0

    def hold(self, path: str) -> int:
        self.count += 1
        self.held[self.count] = path
        return self.count

    def current_user_sid(self) -> str:
        return SID

    def open_root(self, root: str) -> int:
        return self.hold(root)

    def open_dir(self, parent: int, name: str) -> int | None:
        path = os.path.join(self.held[parent], name)
        return self.hold(path) if os.path.isdir(path) else None

    def create_dir(self, parent: int, name: str, _sddl: str) -> int:
        path = os.path.join(self.held[parent], name)
        os.mkdir(path)
        return self.hold(path)

    def open_lock(self, parent: int, name: str, _sddl: str) -> int:
        path = os.path.join(self.held[parent], name)
        with open(path, "ab"):
            return self.hold(path)

    def _nt_open(self, parent: int, name: str, *_access: int) -> tuple[int, int | None]:
        path = os.path.join(self.held[parent], name)
        return (0, self.hold(path)) if os.path.isfile(path) else (0xC0000034, None)

    def probe_attributes(self, handle: int) -> Probe:
        return self.describe(handle)

    def describe(self, handle: int) -> Probe:
        return Probe(os.path.isdir(self.held[handle]), False, SID, protected_sddl(SID))

    def links(self, handle: int) -> int:
        return os.stat(self.held[handle]).st_nlink

    def file_info_with_id(self, handle: int) -> tuple:
        info = os.stat(self.held[handle])
        return False, False, info.st_nlink, (info.st_dev, info.st_ino)

    def read_handle_bounded(self, handle: int, _limit: int, *, strict_limit: bool) -> bytes:
        with open(self.held[handle], "rb") as file:
            return file.read()

    def release_handle(self, handle: int) -> None:
        del self.held[handle]
