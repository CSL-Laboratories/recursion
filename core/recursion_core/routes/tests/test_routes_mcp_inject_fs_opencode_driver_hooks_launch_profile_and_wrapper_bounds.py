"""MCP run directories, carriers and options, OpenCode clocks and argv, hook clocks, serving tiers, wrapper routes.

Each test outside ``UnchangedContractTests`` pins one defect the modules had. Nothing here starts a process, opens a
socket or needs a package outside the standard library. Both platform branches of ``_mcp_fs`` run on every host: the
POSIX one against ``MemoryPosix``, a small file system in memory with links, modes and descriptors, and the Windows one
against ``DiskWindows``; where the host is the real platform, the same rule is checked on real files as well.
"""

from __future__ import annotations

import collections
import copy
import dataclasses
import errno
import functools
import gc
import json
import os
import pickle
import shutil
import stat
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
from recursion_core.routes.tests.fake_mcp_fs import (
    SID, DiskWindows, MemoryPosix, Node, folder, interrupts, link, regular,
)
from recursion_core.subscription_routes import AntigravityPin, PackagePin, WrapperInstall
from recursion_core.win32.paths import Win32Refused

SOCK = "/run/user/1000/recursion/control.sock"
RUN_NAME = "recursion-mcp-" + "0123456789ab" * 2
HEX = "a" * 64


class DashBlind(str):
    """Text that denies how it starts."""

    def startswith(self, *_args) -> bool:
        return False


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

    def windows(self, base: str) -> DiskWindows:
        """The Windows branch over the existing folder ``base``."""
        real, paths, root = DiskWindows(), "recursion_core.win32.paths.", os.path.dirname(base)
        self.platform(posix=False)
        self.enterContext(mock.patch(paths + "backend", return_value=real))
        self.enterContext(mock.patch(paths + "normalize_windows_path", lambda path: path))
        self.enterContext(mock.patch(paths + "split_root", lambda path: (root, path[len(root):].split(os.sep)[1:])))
        self.enterContext(mock.patch("recursion_core.win32._api", real, create=True))
        return real

    def struck(self, call, *modules, least: int):
        """``interrupts``, and a failure when there were so few that the modules cannot have been watched."""
        count = 0
        for count, where in enumerate(interrupts(call, *modules), 1):
            yield where
        self.assertGreaterEqual(count, least)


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

    def test_an_interrupt_anywhere_in_a_write_leaves_nothing(self) -> None:
        """Files and descriptors were left by one in the notes for the rollback, or as the finished run was closed."""
        self.memory()
        for request in (self.REQUEST, {**self.REQUEST, "_mcp_caller_grant": None}):
            made: list = []

            def write(made=made, request=request) -> None:
                made[:] = [MemoryPosix()]
                fs.os = made[0]  # until the next run: a finalizer may come after this one
                made.append(inject.prepare_engine_mcp("codex", request, {}))

            for where in self.struck(write, fs, inject, least=300):
                (fake,) = made
                self.assertEqual(({}, {}), (fake.base.children, fake.fds), where)
            fake, held = made
            self.assertEqual((1, {}), (len(fake.base.children), fake.fds))
            held.cleanup()
            self.assertEqual({}, fake.base.children)

    def test_an_interrupt_in_the_rollback_of_a_refused_write_leaves_only_their_file(self) -> None:
        state: list = []

        def write() -> None:
            fake, theirs = MemoryPosix(), regular(b"theirs")
            state[:] = [fake, theirs, False]

            def render(_lineage_path: str) -> bytes:
                next(iter(fake.base.children.values())).children["a.json"] = theirs
                state[2] = True
                return b"{}"

            with mock.patch.object(fs, "os", fake):
                self.refused("mcp_config_write_failed", fs.write_ephemeral_bundle, "/base", "a.json", render,
                             lineage_grant=HEX)

        self.platform(posix=True)
        for where in self.struck(write, fs, least=200):
            fake, theirs, there = state
            left = [run.children for run in fake.base.children.values()]
            self.assertEqual(([{"a.json": theirs}] * there, {}), (left, fake.fds), where)
        self.assertTrue(state[2])

    def test_an_interrupt_anywhere_in_a_removal_leaves_no_descriptor(self) -> None:
        """The run's folder was opened before the block that closes it began; a second removal does finish."""
        self.platform(posix=True)
        for mode, sub in ((0o700, 0o700), (0, 0), (0o500, 0o300)):
            fakes: list[MemoryPosix] = []

            def remove(fakes=fakes, mode=mode, sub=sub) -> None:
                run = folder(mode, f=regular(), sub=folder(sub, g=regular()))
                fakes[:] = [MemoryPosix(plain=folder(**{"a.json": regular()}), **{RUN_NAME: run})]
                with mock.patch.object(fs, "os", fakes[0]):
                    fs.cleanup_ephemeral_paths(f"/base/{RUN_NAME}", None)
                    fs.cleanup_ephemeral_paths("/base/plain", "/base/plain/a.json")

            for where in self.struck(remove, fs, least=100):
                self.assertEqual({}, fakes[0].fds, where)
                with mock.patch.object(fs, "os", fakes[0]):
                    fs.cleanup_ephemeral_paths(f"/base/{RUN_NAME}", None)
                self.assertNotIn(RUN_NAME, fakes[0].base.children, where)
            self.assertEqual(({}, {}), (fakes[0].base.children, fakes[0].fds))

    def test_an_interrupt_anywhere_in_a_read_leaves_no_descriptor(self) -> None:
        fake = self.memory(**{RUN_NAME: folder(**{"a.json": regular(b"{}")})})
        for where in self.struck(lambda: fs.read_verified_ephemeral_file(f"/base/{RUN_NAME}/a.json"), fs, least=60):
            self.assertEqual({}, fake.fds, where)
        self.assertEqual({}, fake.fds)

    def test_an_interrupt_anywhere_on_windows_leaves_nothing(self) -> None:
        """No file, no handle and no descriptor: an open one also kept the file, and the grant in it."""
        base, opened, really_open, state = self.tmpdir(), [], os.open, []
        real = self.windows(base)

        def opening(*args, **kwargs) -> int:
            opened.append(really_open(*args, **kwargs))
            return opened[-1]

        def write() -> None:
            opened.clear()
            state[:] = fs.write_ephemeral_bundle(base, "a.json", lambda _path: b"{}", lineage_grant=HEX)

        with mock.patch.object(fs.os, "open", functools.partial(opening)):
            for where in self.struck(write, fs, least=200):
                self.assertEqual(({}, []), (real.held, os.listdir(base)), where)
                for fd in opened:
                    self.assertRaises(OSError, os.fstat, fd)
        run_dir, path, _lineage = state
        self.assertEqual((2, {}, ["a.json", "lineage.grant"]), (len(opened), real.held, sorted(os.listdir(run_dir))))
        for where in self.struck(lambda: fs.read_verified_ephemeral_file(path), fs, least=60):
            self.assertEqual({}, real.held, where)
        self.assertEqual((b"{}", {}), (fs.read_verified_ephemeral_file(path), real.held))

    def test_a_folder_the_run_did_not_make_is_never_removed(self) -> None:
        """Its name was noted before the folder was made, so a call that failed first removed the one already there."""
        errors = (KeyboardInterrupt, MemoryError, PermissionError, OSError)
        self.enterContext(mock.patch.object(fs.secrets, "token_hex", return_value=RUN_NAME.rpartition("-")[2]))
        for error in (*errors, Win32Refused("path_refused")):
            for files in ([], ["keep"]):
                with self.subTest(error=error, files=files, host="windows"):
                    base = self.tmpdir()
                    real, run = self.windows(base), os.path.join(base, RUN_NAME)
                    os.makedirs(os.path.join(run, *files))
                    real.create_dir = mock.Mock(side_effect=error)
                    with self.assertRaises(error if error in errors[:2] else c.RouteError):
                        fs.write_ephemeral_config(base, "a.json", b"{}")
                    self.assertEqual((1, files, {}), (real.create_dir.call_count, os.listdir(run), real.held))
        for error in errors:
            for files in ({}, {"keep": regular()}):
                with self.subTest(error=error, files=list(files), host="posix"):
                    theirs = folder(**files)
                    fake = self.memory(**{RUN_NAME: theirs})
                    fake.mkdir = mock.Mock(side_effect=error)
                    with self.assertRaises(error if error in errors[:2] else c.RouteError):
                        fs.write_ephemeral_config("/base", "a.json", b"{}")
                    self.assertEqual(({RUN_NAME: theirs}, files, {}), (fake.base.children, theirs.children, fake.fds))

    def test_a_windows_folder_made_as_the_interrupt_came_is_removed(self) -> None:
        """The backend is Python, so one can come inside it, once the folder is there. With a file in it, it is kept."""
        for files in ([], ["keep"]):
            with self.subTest(files=files):
                base, made = self.tmpdir(), []
                real = self.windows(base)

                def create_dir(_parent: int, name: str, _sddl: str, base=base, files=files, made=made) -> None:
                    made.append(name)
                    os.makedirs(os.path.join(base, name, *files))
                    raise KeyboardInterrupt

                real.create_dir = create_dir
                with self.assertRaises(KeyboardInterrupt):
                    fs.write_ephemeral_config(base, "a.json", b"{}")
                self.assertEqual((1, made if files else [], {}), (len(made), os.listdir(base), real.held))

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
                    gc.collect()  # a finalizer registered before the failure has run by now
                    self.assertEqual(1, api.closed)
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
        tried: list[Api] = []
        built: list = []

        def connect(_env: dict) -> Api:
            built.append(Api(lambda *_: {}))
            tried.append(built[-1])
            return built[-1]

        def build() -> None:
            built.clear()
            built.append(inject.build_direct_loop_mcp_bridge(socket_path=SOCK))

        with mock.patch.object(_local_client, "check_local", connect):
            for where in self.struck(build, inject, least=30):
                gc.collect()
                self.assertEqual([1] * len(built), [api.closed for api in built], where)
        api, bridge = built
        self.assertEqual(0, api.closed, "the bridge has it open")
        del bridge
        built.clear()
        gc.collect()
        self.assertEqual({1}, {api.closed for api in tried})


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

    def test_a_write_that_fails_as_it_is_closed_is_a_refusal(self) -> None:
        """A full or remote disk may say so only then. The other descriptors are closed all the same."""
        for failing in range(4):  # the two files, then the run's folder and its base
            with self.subTest(failing=failing):
                fake, calls = self.memory(), []

                def close(fd: int, fake=fake, calls=calls, failing=failing) -> None:
                    calls.append(fd)
                    fake.do_close(fd)
                    if len(calls) == failing + 1:
                        raise OSError(errno.ENOSPC, "late")

                fake.close = close
                self.refused("mcp_config_write_failed", fs.write_ephemeral_bundle, "/base", "a.json",
                             lambda _path: b"{}", lineage_grant=HEX)
                self.assertEqual(({}, {}), (fake.base.children, fake.fds))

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
        with self.assertRaises(dataclasses.FrozenInstanceError):
            request.extra_env = env

    def test_nothing_writes_to_the_environment_of_a_spec_or_a_request(self) -> None:
        """The request held a plain dict, so ``request.extra_env["LANG"] = ...`` changed it. A copy is as closed."""
        request = inject.McpLaunchRequest(socket_path=SOCK, extra_env={"LANG": "C"}, caller_grant=HEX)
        for held, name in ((request, "extra_env"), (self.spec(), "env")):
            for how in (lambda item: item, copy.copy, copy.deepcopy, dataclasses.replace,
                        lambda item: pickle.loads(pickle.dumps(item))):
                got = how(held)
                env = getattr(got, name)
                with self.subTest(name=name, how=how):
                    for key in ("LANG", "LD_PRELOAD"):
                        with self.assertRaises(TypeError):
                            env[key] = "changed"
                    with self.assertRaises(TypeError):
                        del env["LANG"]
                    for write in ("update", "pop", "popitem", "clear", "setdefault", "__ior__"):
                        self.assertFalse(hasattr(env, write), write)
                    self.assertEqual((held, {"LANG": "C"}, "{'LANG': 'C'}"), (got, env, repr(env)))
                    self.assertEqual({"LANG": "C"}, json.loads(json.dumps(dataclasses.asdict(got)))[name])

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
