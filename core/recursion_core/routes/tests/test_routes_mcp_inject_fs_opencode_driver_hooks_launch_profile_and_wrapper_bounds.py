"""MCP run directories, carriers and options, OpenCode clocks and argv, hook clocks, serving tiers, wrapper routes.

Each test outside ``UnchangedContractTests`` pins one defect the modules had. Nothing here starts a process, opens a
socket or needs a package outside the standard library. The POSIX branch of ``_mcp_fs`` runs on every host against
``MemoryPosix``, a small file system in memory with links, modes and descriptors; where the host is the real platform,
the same rule is checked on real files as well.
"""

from __future__ import annotations

import collections
import dataclasses
import errno
import functools
import json
import os
import posixpath
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.routes import _mcp_fs as fs
from recursion_core.routes import _mcp_inject as inject
from recursion_core.routes import _mcp_options as options
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks, launch, wrapper_route
from recursion_core.routes import serving_profile as sp
from recursion_core.routes.engines import opencode as oc
from recursion_core.subscription_routes import AntigravityPin, PackagePin, WrapperInstall

SOCK = "/run/user/1000/recursion/control.sock"
RUN_NAME = "recursion-mcp-" + "0123456789ab" * 2
HEX = "a" * 64
SID = "S-1-5-21-1-2-3-1001"
UID = 1000


class DashBlind(str):
    """Text that denies how it starts."""

    def startswith(self, *_args) -> bool:
        return False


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
    ``interrupt`` names a call that leaves a signal ``pending`` once it has done its work; ``Case.signals`` delivers it.
    ``open`` and ``mkdir`` are partials, so a call to them is a call to C, as it is for the real ones.
    """

    path = posixpath
    O_RDONLY, O_WRONLY, O_CREAT, O_EXCL = 0, 1, 0x40, 0x80
    O_NONBLOCK, O_DIRECTORY, O_NOFOLLOW, O_CLOEXEC = 0x800, 0x10000, 0x20000, 0x80000

    def __init__(self, **base: Node) -> None:
        self.base = folder(**base)
        self.root = folder(0o755, 0, base=self.base)
        self.fds: dict[int, list] = {}
        self.count, self.chunk, self.interrupt, self.pending = 100, 1 << 20, "", False
        self.open, self.mkdir = functools.partial(self.do_open), functools.partial(self.do_mkdir)

    @property
    def supports_fd(self) -> tuple:
        return (self.listdir,)

    def done(self, call: str) -> None:
        if self.interrupt == call:
            self.interrupt, self.pending = "", True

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
        self.done("open:" + posixpath.basename(path))
        return self.count

    def close(self, fd: int) -> None:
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
        self.done("mkdir")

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

    def rmdir(self, path: str, *, dir_fd: int | None = None) -> None:
        self.remove(path, dir_fd, True)

    def unlink(self, path: str, *, dir_fd: int | None = None) -> None:
        self.remove(path, dir_fd, False)


class Case(unittest.TestCase):
    def refused(self, detail: str, call, *args, **kwargs) -> None:
        with self.assertRaises(c.RouteError) as caught:
            call(*args, **kwargs)
        self.assertEqual((c.LAUNCH_REFUSED, detail), (caught.exception.code, caught.exception.detail))

    def tmpdir(self) -> str:
        path = os.path.realpath(tempfile.mkdtemp(prefix="routes-tier2-"))
        self.addCleanup(shutil.rmtree, path, True)
        return path

    def platform(self, *, posix: bool) -> None:
        self.enterContext(mock.patch.object(fs, "_is_native_posix", return_value=posix))
        self.enterContext(mock.patch.object(fs, "_is_native_win32", return_value=not posix))

    def memory(self, **base: Node) -> MemoryPosix:
        fake = MemoryPosix(**base)
        self.platform(posix=True)
        self.enterContext(mock.patch.object(fs, "os", fake))
        return fake

    def signals(self, sources: list) -> None:
        """Raise the ``pending`` interrupt of any of ``sources`` where CPython runs a signal handler.

        That is as a call from ``_mcp_fs`` into C comes back, before its answer is stored: ``fd = os.open(...)`` has
        opened a descriptor by then and ``fd`` is not set. An interrupt raised inside the fake would hide that.
        """
        mon, home = sys.monitoring, fs._write_all.__code__.co_filename
        tool = next(number for number in (3, 4) if mon.get_tool(number) is None)

        def returned(code, _offset, _call, _first) -> None:
            for source in sources if code.co_filename == home else ():
                if source.pending:
                    source.pending = False
                    raise KeyboardInterrupt

        mon.use_tool_id(tool, "routes-tier2")
        self.addCleanup(mon.free_tool_id, tool)
        mon.register_callback(tool, mon.events.C_RETURN, returned)
        self.addCleanup(mon.register_callback, tool, mon.events.C_RETURN, None)
        mon.set_events(tool, mon.events.CALL)  # C_RETURN comes with CALL and cannot be asked for alone
        self.addCleanup(mon.set_events, tool, 0)


# ------------------------------------------------------------------------------------------ removal of a run directory
class CleanupTests(Case):
    def test_a_link_spelled_as_a_folder_is_not_followed(self) -> None:
        """``open("link/", O_NOFOLLOW)`` opens what the link names, so the files of another folder were removed."""
        if fs._is_native_posix():
            base = self.tmpdir()
            os.mkdir(os.path.join(base, "victim"))
            with open(os.path.join(base, "victim", "keep"), "wb"):
                pass
            os.symlink(os.path.join(base, "victim"), os.path.join(base, RUN_NAME))
            for end in ("", "/", "//", "/."):
                with self.subTest(end=end, host="real"):
                    fs.cleanup_ephemeral_paths(os.path.join(base, RUN_NAME) + end, None)
                    self.assertEqual(["keep"], os.listdir(os.path.join(base, "victim")))
        for end in ("", "/", "//", "/."):
            with self.subTest(end=end):
                victim = folder(keep=regular())
                fake = self.memory(victim=victim, **{RUN_NAME: link("/base/victim")})
                fs.cleanup_ephemeral_paths(f"/base/{RUN_NAME}{end}", None)
                self.assertEqual(["keep"], list(victim.children))
                self.assertEqual({}, fake.fds)

    def test_a_folder_the_run_closed_to_its_owner_is_still_removed(self) -> None:
        if fs._is_native_posix():
            for name, mode in (("run", 0o500), ("run", 0), ("sub", 0), ("sub", 0o300), ("sub", 0o500)):
                with self.subTest(name=name, mode=oct(mode), host="real"):
                    run = os.path.join(self.tmpdir(), RUN_NAME)
                    os.makedirs(os.path.join(run, "sub"))
                    for path in (os.path.join(run, "lineage.grant"), os.path.join(run, "sub", "f")):
                        with open(path, "wb"):
                            pass
                    os.chmod(run if name == "run" else os.path.join(run, "sub"), mode)
                    fs.cleanup_ephemeral_paths(run, None)
                    self.assertFalse(os.path.lexists(run))
        for name in ("run", "sub"):
            for mode in (0, 0o100, 0o300, 0o400, 0o500):
                with self.subTest(name=name, mode=oct(mode)):
                    sub = folder(f=regular())
                    run = folder(sub=sub, **{"lineage.grant": regular(HEX.encode())})
                    (run if name == "run" else sub).mode = mode
                    fake = self.memory(**{RUN_NAME: run})
                    fs.cleanup_ephemeral_paths(f"/base/{RUN_NAME}", None)
                    self.assertEqual(({}, {}), (fake.base.children, fake.fds))

    def test_a_read_only_folder_is_removed_on_windows(self) -> None:
        """``RemoveDirectory`` refuses a folder with the read-only attribute, as ``DeleteFile`` refuses such a file."""
        if fs._is_native_win32():
            run = os.path.join(self.tmpdir(), RUN_NAME)
            os.makedirs(os.path.join(run, "sub", "deep"))
            for path in (os.path.join(run, "sub", "deep"), os.path.join(run, "sub"), run):
                os.chmod(path, stat.S_IREAD)
            fs.cleanup_ephemeral_paths(run, None)
            self.assertFalse(os.path.lexists(run))
        self.platform(posix=False)
        run = os.path.join(self.tmpdir(), RUN_NAME)
        os.makedirs(os.path.join(run, "sub"))
        read_only = {run, os.path.join(run, "sub")}
        rmdir = os.rmdir

        def refusing(path: str) -> None:
            if path in read_only:
                raise PermissionError(errno.EACCES, path)
            rmdir(path)

        with mock.patch.object(fs.os, "rmdir", refusing), \
                mock.patch.object(fs.os, "chmod", lambda path, _mode: read_only.discard(path)):
            fs.cleanup_ephemeral_paths(run, None)
        self.assertFalse(os.path.lexists(run))


# ------------------------------------------------------------------------------------------ interrupted writes
class InterruptTests(Case):
    """A signal handler runs as a call returns: the thing exists, and the caller never got its answer."""

    REQUEST = {"mcp_socket": SOCK, "mcp_config_dir": "/base", "_mcp_caller_grant": HEX}

    def test_a_folder_or_file_made_as_the_interrupt_came_is_removed(self) -> None:
        """No descriptor is left either: the two folders and the two files are each interrupted as they open."""
        fakes: list[MemoryPosix] = []
        self.signals(fakes)
        self.enterContext(mock.patch.object(fs.secrets, "token_hex", return_value=RUN_NAME.rpartition("-")[2]))
        for call in ("open:base", "mkdir", "open:" + RUN_NAME, "open:lineage.grant", "open:codex-mcp.json"):
            with self.subTest(call=call):
                fake = self.memory()
                fake.interrupt = call
                fakes.append(fake)
                with self.assertRaises(KeyboardInterrupt):
                    inject.prepare_engine_mcp("codex", self.REQUEST, {})
                self.assertEqual(("", False, {}, {}), (fake.interrupt, fake.pending, fake.base.children, fake.fds))

    def test_a_windows_descriptor_opened_as_the_interrupt_came_is_closed(self) -> None:
        """Left open it also kept the file, and the grant in it, from being removed."""
        base, real, opened, really_open = self.tmpdir(), mock.Mock(), [], os.open
        source = types.SimpleNamespace(pending=False)
        with open(os.path.join(base, "a.json"), "wb"):
            pass

        def opening(*args, **kwargs) -> int:
            opened.append(really_open(*args, **kwargs))
            source.pending = True
            return opened[-1]

        real.links.return_value = 1
        self.signals([source])
        with mock.patch.object(fs.os, "open", functools.partial(opening)), self.assertRaises(KeyboardInterrupt):
            fs._write_win32_file(real, mock.Mock(), "dir", SID, "sddl", base, "a.json", b"{}")
        with self.assertRaises(OSError):
            os.fstat(opened[0])
        real.release_handle.assert_called_once_with(real.open_lock.return_value)

    def test_a_windows_folder_made_as_the_interrupt_came_is_removed(self) -> None:
        base = self.tmpdir()
        made: list[str] = []

        def create_dir(_parent: object, name: str, _sddl: str) -> None:
            os.mkdir(os.path.join(base, name))
            made.append(name)
            raise KeyboardInterrupt

        real = mock.Mock()
        real.current_user_sid.return_value = SID
        real.probe_attributes.return_value = types.SimpleNamespace(is_reparse=False, is_dir=True)
        real.create_dir.side_effect = create_dir
        self.platform(posix=False)
        paths = "recursion_core.win32.paths."
        with mock.patch(paths + "backend", return_value=real), \
                mock.patch(paths + "normalize_windows_path", return_value=base), \
                mock.patch(paths + "split_root", return_value=("root", [])):
            with self.assertRaises(KeyboardInterrupt):
                fs.write_ephemeral_config(base, "a.json", b"{}")
        self.assertEqual((1, []), (len(made), os.listdir(base)))
        real.release_handle.assert_called_once_with(real.open_root.return_value)

    def test_the_files_of_a_config_nobody_holds_are_removed(self) -> None:
        for error in (KeyboardInterrupt, MemoryError):
            with self.subTest(error=error.__name__):
                fake = self.memory()
                with mock.patch.object(inject.EphemeralMcpConfig, "__init__", side_effect=error):
                    with self.assertRaises(error):
                        inject.prepare_engine_mcp("codex", self.REQUEST, {})
                self.assertEqual(({}, {}), (fake.base.children, fake.fds))

    def test_a_bridge_that_was_not_built_closes_the_connection_it_opened(self) -> None:
        from recursion_core.control.mcp import _local_client, extension_tools

        class Api(_local_client.CheckedLocalControlAPI):
            def __init__(self, call: object) -> None:
                self.closed, self.call = 0, call

            def close(self) -> None:
                self.closed += 1

        steps = ((extension_tools, "make_dispatcher"), (inject.weakref, "finalize"), (inject, "DirectLoopMcpBridge"))
        for error in (KeyboardInterrupt, MemoryError, RuntimeError):
            for owner, step in steps:
                api, given = Api(lambda *_: {}), Api(lambda *_: {})
                with self.subTest(error=error.__name__, step=step), \
                        mock.patch.object(_local_client, "check_local", return_value=api), \
                        mock.patch.object(owner, step, side_effect=error):
                    with self.assertRaises(error):
                        inject.build_direct_loop_mcp_bridge(socket_path=SOCK)
                    self.assertTrue(api.closed)
                    if step == "finalize":  # it is for a connection opened here only
                        inject.build_direct_loop_mcp_bridge(api=given)
                    else:
                        with self.assertRaises(error):
                            inject.build_direct_loop_mcp_bridge(api=given)
                    self.assertEqual(0, given.closed, "a connection the caller gave is the caller's to close")
        api = Api(None)
        with mock.patch.object(_local_client, "check_local", return_value=api):
            self.refused("mcp_api_invalid", inject.build_direct_loop_mcp_bridge, socket_path=SOCK)
        self.assertEqual(1, api.closed)


# ------------------------------------------------------------------------------------------ reads and writes
class FileTests(Case):
    PATH = f"/base/{RUN_NAME}/a.json"

    def test_a_config_is_not_read_through_a_link_spelled_as_a_folder(self) -> None:
        if fs._is_native_posix():
            base = self.tmpdir()
            _run_dir, path = fs.write_ephemeral_config(base, "a.json", b"{}")
            os.symlink(os.path.dirname(path), os.path.join(base, "link"))
            self.refused("mcp_config_untrusted", fs.read_verified_ephemeral_file, os.path.join(base, "link/./a.json"))
        fake = self.memory(link=link(f"/base/{RUN_NAME}"), **{RUN_NAME: folder(**{"a.json": regular(b"{}")})})
        self.assertEqual(b"{}", fs.read_verified_ephemeral_file(self.PATH))
        for middle in ("/", "/./", "//./", "/.//"):
            with self.subTest(middle=middle):
                self.refused("mcp_config_untrusted", fs.read_verified_ephemeral_file, "/base/link" + middle + "a.json")
        self.assertEqual({}, fake.fds)

    def test_a_path_no_config_can_have_is_a_typed_refusal(self) -> None:
        paths = (f"/base/{RUN_NAME}\0/a.json", f"/base/{RUN_NAME}/a\0.json", f"/base/{RUN_NAME}/a" + chr(0xD800),
                 f"{RUN_NAME}/a.json", f"/base/x/../{RUN_NAME}/a.json")
        for host in ("real", "memory"):
            if host == "memory":
                fake = self.memory(**{RUN_NAME: folder(**{"a.json": regular(b"{}")})})
            elif not fs._is_native_posix():
                continue
            for path in paths:
                with self.subTest(path=path, host=host):
                    self.refused("mcp_config_path_invalid", fs.read_verified_ephemeral_file, path)
        self.assertEqual({}, fake.fds)

    def test_a_short_read_is_not_the_end_of_the_file(self) -> None:
        text = json.dumps({"mcp": {}}).encode()
        fake = self.memory(**{RUN_NAME: folder(**{"a.json": regular(text), "big": regular(b"x" * 65536)})})
        for chunk in (1, 7, 65536):
            with self.subTest(chunk=chunk):
                fake.chunk = chunk
                self.assertEqual(text, fs.read_verified_ephemeral_file(self.PATH))
        fake.chunk = 60000
        self.assertEqual(65536, len(fs.read_verified_ephemeral_file(f"/base/{RUN_NAME}/big")))

    def test_a_config_past_the_limit_is_refused_however_it_is_read(self) -> None:
        fake = self.memory(**{RUN_NAME: folder(**{"a.json": regular(b"x" * 65536)})})
        node = fake.base.children[RUN_NAME].children["a.json"]
        fake.chunk = 60000
        with mock.patch.object(fake, "info", lambda _node, info=fake.info: types.SimpleNamespace(
                **{**vars(info(_node)), "st_size": 2})):  # the file grew after its size was read
            self.assertEqual(65536, len(fs.read_verified_ephemeral_file(self.PATH)))
            node.data += b"x"
            self.refused("mcp_config_untrusted", fs.read_verified_ephemeral_file, self.PATH)

    def test_a_file_that_already_has_the_name_is_not_removed(self) -> None:
        """The name was listed for removal before the exclusive open refused it, so the rollback deleted that file."""
        def bundle(base: str, put) -> None:
            def render(lineage_path: str) -> bytes:
                put(os.path.dirname(lineage_path))
                return b"{}"

            self.refused("mcp_config_write_failed", fs.write_ephemeral_bundle, base, "a.json", render, lineage_grant=HEX)

        if fs._is_native_posix():
            base, runs = self.tmpdir(), []

            def put_real(run: str) -> None:
                runs.append(run)
                with open(os.path.join(run, "a.json"), "wb") as out:
                    out.write(b"theirs")

            bundle(base, put_real)
            self.assertEqual(["a.json"], os.listdir(runs[0]))
            with open(os.path.join(runs[0], "a.json"), "rb") as kept:
                self.assertEqual(b"theirs", kept.read())
        for error in (None, errno.EMFILE):  # with no descriptor left the open fails before it looks at the name
            with self.subTest(error=error):
                fake, theirs = self.memory(), regular(b"theirs")

                def put(_run: str, fake=fake, theirs=theirs, error=error) -> None:
                    next(iter(fake.base.children.values())).children["a.json"] = theirs
                    if error:
                        fake.open = mock.Mock(side_effect=OSError(error, "a.json"))

                bundle("/base", put)
                (run,) = fake.base.children.values()
                self.assertEqual(({"a.json": theirs}, b"theirs", {}), (run.children, theirs.data, fake.fds))

    def test_nothing_is_written_to_a_file_with_a_second_name(self) -> None:
        """The refusal came after the write, so the other name kept the grant that cleanup then removed here."""
        base = self.tmpdir()
        target = os.path.join(base, "lineage.grant")
        with open(target, "wb"):
            pass
        info = os.stat(target)
        real = mock.Mock()
        real.links.return_value = 2
        real.file_info_with_id.return_value = (False, False, 2, (info.st_dev, info.st_ino))
        self.refused("mcp_config_file_hardlinked", fs._write_win32_file, real, mock.Mock(), "dir", SID, "sddl", base,
                     "lineage.grant", HEX.encode())
        self.assertEqual(0, os.stat(target).st_size)
        real.release_handle.assert_called_once_with(real.open_lock.return_value)

    def test_a_host_without_a_temporary_folder_is_a_typed_refusal(self) -> None:
        with mock.patch.object(tempfile, "gettempdir", side_effect=FileNotFoundError(errno.ENOENT, "no usable folder")):
            self.refused("mcp_config_dir_missing", inject.prepare_engine_mcp, "codex", {"mcp_socket": SOCK}, {})


# ------------------------------------------------------------------------------------------ carriers and options
class CarrierTests(Case):
    def spec(self, **changes) -> inject.McpServerSpec:
        return inject.McpServerSpec(**{"name": "recursion", "command": "/usr/bin/python3", "args": ("-m", "x"),
                                       "env": {"LANG": "C"}, "socket_path": SOCK, **changes})

    def test_a_number_that_is_not_finite_is_not_json(self) -> None:
        for number in ("NaN", "Infinity", "-Infinity", "1e999", "-1e999"):
            for text in (number, '{"a": [' + number + "]}"):
                with self.subTest(text=text), self.assertRaises(ValueError):
                    options.loads_unique(text)
            with self.subTest(number=number), mock.patch.object(
                    fs, "read_verified_ephemeral_file", return_value=('{"mcp": ' + number + "}").encode()):
                self.refused("mcp_opencode_config_invalid_json", inject.validate_ephemeral_opencode_config,
                             f"/tmp/{RUN_NAME}/opencode-mcp.json")
        self.assertEqual({"a": [1.5, -2e10, 7]}, options.loads_unique('{"a": [1.5, -2e10, 7]}'))

    def test_one_command_given_as_text_is_not_a_list_of_letters(self) -> None:
        spec = self.spec()
        held = {
            "inactive": inject.EphemeralMcpConfig(engine="codex", active=False),
            "codex": inject.EphemeralMcpConfig(engine="codex", active=True, spec=spec, config_path="/r/c.json"),
            "claude_code": inject.EphemeralMcpConfig(engine="claude_code", active=True, spec=spec, config_path="/r/c.json"),
            "pi": inject.EphemeralMcpConfig(engine="pi", active=True, spec=spec, config_path="/r/c.json"),
        }
        self.addCleanup(lambda: [config._finalizer.detach() for config in held.values() if config._finalizer])
        for argv in ("codex", b"codex", bytearray(b"codex"), memoryview(b"codex"), collections.UserString("codex"),
                     {"codex": 1}, {"codex"}, None):
            for name, config in held.items():
                with self.subTest(argv=argv, name=name):
                    self.refused("mcp_command_invalid", config.apply_argv, argv)
        for kind in (list, tuple, collections.UserList, collections.deque):  # any other sequence of texts is an argv
            argv = kind(("codex", "app-server"))
            for name, config in held.items():
                with self.subTest(kind=kind.__name__, name=name):
                    got = config.apply_argv(argv)
                    self.assertEqual((list, config.apply_argv(["codex", "app-server"])), (type(got), got))
                    self.assertEqual(["codex", "app-server"], [text for text in got if text in argv])
                    self.assertEqual(kind(("codex", "app-server")), argv)
        self.assertEqual(("-m", "x"), self.spec(args=collections.UserList(["-m", "x"])).args)

    def test_a_spec_takes_no_single_text_for_its_arguments(self) -> None:
        for args in ("-m", b"-m", ("-m", 1), ("-m", DashBlind("x")), None):
            with self.subTest(args=args):
                self.refused("mcp_command_invalid", self.spec, args=args)
        for command in (None, DashBlind("/usr/bin/python3"), b"/usr/bin/python3"):
            with self.subTest(command=command):
                self.refused("mcp_command_invalid", self.spec, command=command)

    def test_a_spec_name_or_key_cannot_write_its_own_override(self) -> None:
        """Codex reads ``-c <dotted key>=<TOML>``: a dot or an ``=`` in a name is another setting."""
        for name in ('x.command="/tmp/evil"#', "a.b", "a=b", "a\n", "", 7):
            with self.subTest(name=name):
                self.refused("mcp_command_invalid", self.spec, name=name)
        for key in ("A.B", 'A="x"#', "A\n", "", "0A", 7):
            with self.subTest(key=key):
                self.refused("mcp_env_key_invalid", self.spec, env={key: "v"})
        for value in ("a\0b", 7, None, DashBlind("v")):
            with self.subTest(value=value):
                self.refused("mcp_env_value_invalid", self.spec, env={"LANG": value})

    def test_a_spec_and_a_request_hold_their_own_copies(self) -> None:
        env, args = {"LANG": "C"}, ["-m", "x"]
        spec = self.spec(env=env, args=args)
        request = inject.McpLaunchRequest(socket_path=SOCK, extra_env=env)
        env["LD_PRELOAD"] = "/tmp/evil.so"
        args.append("--evil")
        self.assertEqual({"LANG": "C"}, dict(spec.env))
        self.assertEqual({"LANG": "C"}, dict(request.extra_env))
        self.assertEqual(("-m", "x"), spec.args)
        self.assertEqual({"mcpServers": {"recursion": {
            "command": "/usr/bin/python3", "args": ["-m", "x"], "env": {"LANG": "C"}}}}, spec.to_claude_config())
        with self.assertRaises(TypeError):
            spec.env["LD_PRELOAD"] = "/tmp/evil.so"
        with self.assertRaises(dataclasses.FrozenInstanceError):
            request.extra_env = env

    def test_a_request_can_be_copied_to_a_dict(self) -> None:
        """``asdict`` deep-copies a field it does not know, and a ``mappingproxy`` cannot be copied."""
        env = {"LANG": "C"}
        request = inject.resolve_mcp_request({"mcp_socket": SOCK, "mcp_env": env}, {})
        env["TZ"] = "UTC"
        got = dataclasses.asdict(request)
        self.assertEqual({"socket_path": SOCK, "config_dir": None, "python_executable": None, "extensions_enabled": True,
                          "extra_env": {"LANG": "C"}, "caller_grant": None}, got)
        self.assertIs(dict, type(got["extra_env"]))
        got["extra_env"]["TZ"] = "UTC"
        self.assertEqual({"LANG": "C"}, request.extra_env)


# ------------------------------------------------------------------------------------------ OpenCode
class OpenCodeTests(Case):
    LIMIT = (b'{"type": "error", "sessionID": "s", "error": {"type": "provider.rate-limit", "message": "m", '
             b'"status": 429, "retryAfterMs": 30000}}\n')
    HEADERS = (b'{"type": "error", "sessionID": "s", "error": {"name": "APIError", "data": {"message": "m", '
               b'"statusCode": 429, "responseHeaders": {"retry-after": "Fri, 06 Nov 2026 12:00:30 GMT"}}}}\n')

    def resets(self, line: bytes, wall: object, clock: object) -> tuple:
        parser = oc.Parser(connection_id="api_key:k", model="a/b", wall=lambda: wall, clock=lambda: clock)
        (limit,) = [draft["payload"] for draft in parser.feed(line) if draft["type"] == "limit"]
        parser.end(1)
        result = parser.route_result("r1")
        self.assertEqual(c.PLAN_LIMIT, result["code"])
        json.dumps(result, allow_nan=False)
        return limit["reset_at"], result["limit"]["reset_at"]

    def test_a_clock_that_gives_no_number_gives_no_reset(self) -> None:
        """A wall reading of True was one second past 1970, and None ended the drive with a TypeError."""
        odd = (None, True, "5", float("nan"), float("inf"), float("-inf"), 10 ** 400)
        for line in (self.LIMIT, self.HEADERS):
            for reading in odd:
                with self.subTest(wall=repr(reading)[:20], line=line[:60]):
                    self.assertEqual((None, None), self.resets(line, reading, 5.0))

    def test_the_draft_and_the_breaker_agree_when_the_breaker_clock_gives_no_number(self) -> None:
        for reading in (None, True, "5", float("nan"), float("inf"), 10 ** 400):
            with self.subTest(clock=repr(reading)[:20]):
                self.assertEqual((None, None), self.resets(self.LIMIT, 1_000_000_000.0, reading))
        self.assertEqual(("2001-09-09T01:47:10.000Z", 35.0), self.resets(self.LIMIT, 1_000_000_000, 5))

    def test_a_text_subclass_cannot_answer_for_a_model_or_a_binary(self) -> None:
        self.assertFalse(oc.model_ok(DashBlind("--config/x")))
        with self.assertRaisesRegex(ValueError, "model"):
            oc.build_argv(DashBlind("--config/x"))
        with self.assertRaisesRegex(ValueError, "binary"):
            oc.build_argv("a/b", binary=DashBlind("opencode"))

    def test_a_binary_no_system_can_be_asked_for_is_refused(self) -> None:
        for half in (0xD800, 0xDFFF):
            with self.subTest(half=hex(half)), self.assertRaisesRegex(ValueError, "binary"):
                oc.build_argv("a/b", binary="/opt/opencode" + chr(half))
        self.assertEqual("/opt/" + chr(0xE9), oc.build_argv("a/b", binary="/opt/" + chr(0xE9))[0])


# ------------------------------------------------------------------------------------------ hooks and wrapper routes
CURSOR_PIN = WrapperInstall("/opt/cursor", "/opt", PackagePin(HEX, (("a", HEX),)))
AGY_PIN = ("1.0", "/opt/agy", "/opt/agy-launch", AntigravityPin("1.0", HEX, HEX))


class HookTests(Case):
    def test_a_wall_clock_that_cannot_be_called_is_refused_before_a_launch(self) -> None:
        """It was read for the first time by the drive, with the engine already running."""
        base = (mock.Mock(), lambda: 0.0, lambda *_: "", {})
        for name in driver_hooks.FLEET_ENGINES:
            for value in (0, 5.0, True, float("nan"), "now"):
                with self.subTest(name=name, value=value), self.assertRaisesRegex(TypeError, "wall_clock"):
                    driver_hooks.FACTORIES[name](*base, wall_clock=value)
            with self.subTest(name=name):
                clock = lambda: 7.0  # noqa: E731
                self.assertIs(clock, driver_hooks.FACTORIES[name](*base, wall_clock=clock)._wall)
                self.assertTrue(callable(driver_hooks.FACTORIES[name](*base)._wall))

    def test_a_wrapper_route_without_a_driver_or_an_argv_is_refused(self) -> None:
        for engine, pin in (("cursor", CURSOR_PIN), ("antigravity", AGY_PIN)):
            for name in ("argv", "driver"):
                for value in (None, "run", ["run"], {}):
                    parts = {"argv": list, "driver": dict, name: value}
                    with self.subTest(engine=engine, name=name, value=value), \
                            self.assertRaisesRegex(TypeError, "argv and driver must be callable"):
                        wrapper_route.WrapperRouteAdapter(
                            engine, mock.Mock(), lambda: 0.0, lambda *_: "", {}, pin=pin, **parts)


# ------------------------------------------------------------------------------------------ serving tiers
class ServingTests(Case):
    HEAD = {"system": "s", "tools": [], "facts": {}, "rules": []}

    def test_facts_and_a_tail_that_are_not_mappings_are_refused(self) -> None:
        """``dict(["ab"])`` is ``{"a": "b"}``, and a list of pairs keeps only the last of two equal names."""
        for value in (["ab"], "", [], [("a", 1), ("a", 2)], None):
            with self.subTest(value=value, tier="facts"), self.assertRaisesRegex(ValueError, "the facts are a mapping"):
                sp.compile_head(**{**self.HEAD, "facts": value})
            with self.subTest(value=value, tier="tail"), self.assertRaisesRegex(ValueError, "the tail is a mapping"):
                sp.compile_prompt(**self.HEAD, history=[], tail=value)

    def test_rules_with_no_order_of_their_own_are_refused(self) -> None:
        """A set is written in an order that differs from one process to the next, so the cached prefix would too."""
        for rules in ({"never push", "ask"}, frozenset(("ask",)), {"never push": False}, {}.keys(), {}):
            with self.subTest(rules=rules), self.assertRaisesRegex(ValueError, "rules are a list of texts"):
                sp.compile_head(**{**self.HEAD, "rules": rules})

    def test_counts_that_are_not_a_mapping_bill_nothing(self) -> None:
        for counts in (None, [], "input_tokens", 5):
            for profile in sp.PROFILES.values():
                with self.subTest(counts=counts, profile=profile.profile_id):
                    self.assertIsNone(sp.billed_reuse(profile, counts))


class UnchangedContractTests(Case):
    """What the fixes above must leave as it was."""

    def test_a_run_directory_round_trips_in_memory(self) -> None:
        fake = self.memory()
        with inject.prepare_engine_mcp("opencode", InterruptTests.REQUEST, {}) as held:
            (name,) = fake.base.children
            run = fake.base.children[name]
            self.assertEqual((0o700, ["lineage.grant", "opencode-mcp.json"]), (run.mode, list(run.children)))
            self.assertEqual([0o600] * 2, [node.mode for node in run.children.values()])
            self.assertEqual(held.config_path, inject.validate_ephemeral_opencode_config(
                held.config_path, expected_socket=SOCK, expected_extensions="1"))
        self.assertEqual((True, {}, {}), (held.cleaned, fake.base.children, fake.fds))

    def test_a_name_already_taken_is_never_removed(self) -> None:
        taken = folder(keep=regular())
        fake = self.memory(**{RUN_NAME: taken})
        with mock.patch.object(fs.secrets, "token_hex", return_value=RUN_NAME.rpartition("-")[2]):
            self.refused("mcp_config_dir_create_failed", fs.write_ephemeral_config, "/base", "a.json", b"{}")
        self.assertEqual(({RUN_NAME: taken}, ["keep"], {}), (fake.base.children, list(taken.children), fake.fds))

    def test_a_link_inside_a_run_is_removed_and_what_it_names_is_not(self) -> None:
        victim = folder(0o500, keep=regular())
        fake = self.memory(victim=victim, **{RUN_NAME: folder(out=link("/base/victim"))})
        fs.cleanup_ephemeral_paths(f"/base/{RUN_NAME}", None)
        self.assertEqual((["victim"], ["keep"], 0o500), (list(fake.base.children), list(victim.children), victim.mode))

    def test_the_folder_of_another_user_is_left_as_it_was(self) -> None:
        for mode in (0, 0o700, 0o755):
            with self.subTest(mode=oct(mode)):
                other = folder(mode, 1001, keep=regular())
                fake = self.memory(**{RUN_NAME: other})
                fs.cleanup_ephemeral_paths(f"/base/{RUN_NAME}", f"/base/{RUN_NAME}/keep")
                self.assertEqual((mode, ["keep"], {}), (other.mode, list(other.children), fake.fds))

    def test_a_folder_that_is_not_a_run_loses_only_its_config(self) -> None:
        mine = folder(0o500, keep=regular())
        plain = folder(0o755, keep=regular(), **{"a.json": regular()})
        fake = self.memory(mine=mine, plain=plain)
        fs.cleanup_ephemeral_paths("/base/mine", "/base/mine/keep")
        fs.cleanup_ephemeral_paths("/base/plain", "/base/plain/a.json")
        self.assertEqual((0o500, ["keep"]), (mine.mode, list(mine.children)))
        self.assertEqual((0o755, ["keep"], {}), (plain.mode, list(plain.children), fake.fds))

    def test_rules_may_be_any_ordered_texts(self) -> None:
        want = sp.compile_head(**{**ServingTests.HEAD, "rules": ["b", "a"]})
        for rules in (("b", "a"), (rule for rule in "ba"), iter(["b", "a"])):
            self.assertEqual(want, sp.compile_head(**{**ServingTests.HEAD, "rules": rules}))

    def test_the_child_environment_still_holds_the_allowlist_and_the_credential(self) -> None:
        got = launch.child_env({"PATH": "/bin", "SECRET": "x"}, credential=("API_KEY", "k"))
        self.assertEqual({"PATH": "/bin", "API_KEY": "k"}, got)
        with self.assertRaises(launch.InvalidEnvError):
            launch.child_env({}, extra_names="PATH")


if __name__ == "__main__":
    unittest.main()
