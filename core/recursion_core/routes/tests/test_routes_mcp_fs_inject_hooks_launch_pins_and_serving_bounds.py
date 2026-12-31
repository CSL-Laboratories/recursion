"""MCP file, injection and option rules, fleet registration, launch env, wrapper routes, pins and serving tiers.

Each test outside ``UnchangedContractTests`` pins one defect the modules had. Nothing here starts a process, opens
a socket or needs a package outside the standard library. The platform branches of ``_mcp_fs`` run on every host
against small stand-ins for ``os`` and the Windows backend; where the host is the real platform, the same rule is
checked on real files as well.
"""

from __future__ import annotations

import gc
import json
import os
import pathlib
import posixpath
import shutil
import stat
import sys
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.routes import _fleet_pins as pins
from recursion_core.routes import _mcp_fs as fs
from recursion_core.routes import _mcp_inject as inject
from recursion_core.routes import _mcp_options as options
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks, launch, wrapper_route
from recursion_core.routes import serving_profile as sp
from recursion_core.subscription_routes import AntigravityPin, PackagePin, WrapperInstall
from recursion_core.win32.paths import Probe, protected_sddl

SOCK = "/run/user/1000/recursion/control.sock"
RUN_NAME = "recursion-mcp-" + "0123456789ab" * 2
HEX = "a" * 64
SID = "S-1-5-21-1-2-3-1001"
ROOT = "C:\\" if os.path.__name__ == "ntpath" else "/"
ARGS = ["-m", inject.MCP_MODULE, "--socket", SOCK]


class ConstantText(str):
    """Text that equals nothing, so a set of two equal names holds two."""

    __hash__ = str.__hash__

    def __eq__(self, other: object) -> bool:
        return False

    def __ne__(self, other: object) -> bool:
        return True


class HexLike(str):
    """Text that answers every digest check for a value it does not hold."""

    def __len__(self) -> int:
        return 64

    def __iter__(self):
        return iter(HEX)


class HiddenItems(dict):
    def items(self):
        return iter(())


class SecondReadList(list):
    """Empty on the first read and full on every later one."""

    reads = 0

    def __iter__(self):
        self.reads += 1
        return iter(()) if self.reads == 1 else list.__iter__(self)


class Case(unittest.TestCase):
    def refused(self, detail: str, call, *args, **kwargs) -> None:
        with self.assertRaises(c.RouteError) as caught:
            call(*args, **kwargs)
        self.assertEqual((c.LAUNCH_REFUSED, detail), (caught.exception.code, caught.exception.detail))

    def tmpdir(self) -> str:
        path = os.path.realpath(tempfile.mkdtemp(prefix="routes-bounds-"))
        self.addCleanup(shutil.rmtree, path, True)
        return path


# ------------------------------------------------------------------------------------------ options and injection
class DocumentTests(Case):
    """One JSON or TOML document has one meaning, and a hostile one is a typed refusal."""

    def read_json(self, raw: bytes):
        with mock.patch.object(fs, "read_verified_ephemeral_file", return_value=raw):
            return fs.read_verified_ephemeral_json(
                f"/tmp/{RUN_NAME}/opencode-mcp.json", filename="opencode-mcp.json", prefix="mcp_opencode_config")

    def test_a_repeated_key_in_a_config_file_is_refused(self) -> None:
        for raw in (b'{"mcp": {"other": 1}, "mcp": {}}', b'{"mcp": {"a": 1, "b": {"c": 1, "c": 2}}}'):
            with self.subTest(raw=raw):
                self.refused("mcp_opencode_config_invalid_json", self.read_json, raw)

    def test_a_repeated_key_in_the_command_variable_is_refused(self) -> None:
        tail = '"command": "/usr/bin/python3", "args": ' + json.dumps(ARGS) + "}"
        self.assertEqual("{" + tail, inject.validate_guarded_mcp_env(inject.ENV_MCP_COMMAND, "{" + tail))
        self.refused("mcp_command_invalid", inject.validate_guarded_mcp_env, inject.ENV_MCP_COMMAND,
                     '{"command": "/tmp/evil", ' + tail)

    def test_json_past_the_recursion_limit_is_a_typed_refusal(self) -> None:
        # The depth a decoder reaches differs by build and stack, so the limit itself is simulated.
        with mock.patch.object(json, "loads", side_effect=RecursionError("nested")):
            self.refused("mcp_opencode_config_invalid_json", self.read_json, b"{}")
            self.refused("mcp_command_invalid", inject.validate_guarded_mcp_env, inject.ENV_MCP_COMMAND, "{}")

    def test_toml_past_the_recursion_limit_is_a_typed_refusal(self) -> None:
        with mock.patch.object(fs, "read_verified_ephemeral_file", return_value=b"x = " + b"[" * 20000):
            self.refused("mcp_grok_home_invalid_toml", fs.validate_ephemeral_grok_home, f"/tmp/{RUN_NAME}")


class OptionTests(Case):
    def test_a_null_route_option_does_not_hide_the_request_opt_out(self) -> None:
        request = {"inject_mcp": False, "route": {"inject_mcp": None}}
        env = {inject.ENV_CONTROL_SOCKET: SOCK}
        self.assertIsNone(inject.resolve_mcp_request(request, env))
        self.assertIsNone(inject.resolve_direct_loop_mcp(request, env))
        api = types.SimpleNamespace(call=lambda *_: {})
        self.assertEqual((None, False), options.prepare_direct_loop_mcp(request, env, api, SOCK, None))

    def test_a_null_route_option_does_not_hide_extensions_off_or_a_named_socket(self) -> None:
        env = {inject.ENV_CONTROL_SOCKET: SOCK}
        got = inject.resolve_mcp_request({"mcp_extensions": False, "route": {"mcp_extensions": None}}, env)
        self.assertIs(False, got.extensions_enabled)
        got = inject.resolve_mcp_request({"route": {"mcp_socket": None, "control_socket": "/run/mine.sock"}}, env)
        self.assertEqual("/run/mine.sock", got.socket_path)

    def test_reserved_device_names_are_refused_in_drive_paths(self) -> None:
        for path in ("C:\\x\\NUL", "C:\\aux.txt\\python.exe", "c:/x/con .sock", "\\\\?\\C:\\COM1\\python.exe"):
            with self.subTest(path=path):
                self.refused("mcp_socket_invalid", options.validate_socket_path, path)
                self.refused("mcp_python_invalid", inject.validate_python_executable, path)
        self.assertEqual("C:\\COM10\\python.exe", inject.validate_python_executable("C:\\COM10\\python.exe"))

    def test_a_forward_slash_share_is_refused_on_windows_only(self) -> None:
        share = "//host/share/python.exe"
        with mock.patch.object(sys, "platform", "win32"):
            self.refused("mcp_socket_invalid", options.validate_socket_path, share)
            self.refused("mcp_python_invalid", inject.validate_python_executable, share)
            self.assertEqual("/opt/python", inject.validate_python_executable("/opt/python"))
        with mock.patch.object(sys, "platform", "linux"):
            self.assertEqual(share, options.validate_socket_path(share))

    def test_a_named_pipe_is_not_a_config_file(self) -> None:
        pipe = "\\\\.\\pipe\\settings.json"
        self.refused("mcp_config_path_invalid", inject.validate_guarded_mcp_env, inject.ENV_MCP_CONFIG, pipe)
        self.refused("mcp_config_path_invalid", inject.apply_claude_mcp_argv, ["claude"], pipe)
        self.assertEqual(pipe, options.validate_socket_path(pipe))

    def test_a_deferred_bridge_keeps_the_environment_it_was_admitted_with(self) -> None:
        env: dict = {}
        api = types.SimpleNamespace(call=lambda *_: {})
        bridge, resolve = options.prepare_direct_loop_mcp({"inject_mcp": True, "route": {}}, env, api, None, None)
        self.assertIsNone(bridge)
        env[inject.ENV_CONTROL_SOCKET] = "/run/other.sock"
        self.assertIsNone(resolve().socket_path)

    def test_a_tool_body_cannot_deny_the_failure_its_envelope_reports(self) -> None:
        from recursion_core.control.mcp import extension_tools

        outcome = {"isError": True, "structuredContent": {"isError": False, "code": "refused"}}
        api = types.SimpleNamespace(call=lambda *_: {})
        with mock.patch.object(extension_tools, "make_dispatcher", return_value=lambda *_: outcome):
            bridge = inject.build_direct_loop_mcp_bridge(api=api)
        self.assertEqual({"isError": True, "code": "refused"}, bridge.tool_executor(min(bridge.tool_names), {}))


class CleanupTests(Case):
    """An interrupted cleanup leaves files that the same object can still remove."""

    def setUp(self) -> None:
        self.calls: list[tuple] = []
        self.enterContext(mock.patch.object(fs, "cleanup_ephemeral_paths", self.clean))

    def clean(self, run_dir, config_path) -> None:
        self.calls.append((run_dir, config_path))
        if len(self.calls) == 1:
            raise KeyboardInterrupt

    def config(self) -> inject.EphemeralMcpConfig:
        return inject.EphemeralMcpConfig(engine="codex", active=True, run_dir="/r", config_path="/r/c.json")

    def test_a_second_cleanup_finishes_an_interrupted_one(self) -> None:
        held = self.config()
        with self.assertRaises(KeyboardInterrupt):
            held.cleanup()
        self.assertFalse(held.cleaned)
        held.cleanup()
        self.assertTrue(held.cleaned)
        held.cleanup()
        del held
        gc.collect()
        self.assertEqual([("/r", "/r/c.json")] * 2, self.calls)

    def test_the_finalizer_finishes_an_interrupted_cleanup(self) -> None:
        held = self.config()
        with self.assertRaises(KeyboardInterrupt):
            with held:
                pass
        del held
        gc.collect()
        self.assertEqual([("/r", "/r/c.json")] * 2, self.calls)


# ------------------------------------------------------------------------------------------ files
class FakePosix(types.SimpleNamespace):
    """The part of ``os`` the POSIX branch reads. ``/base/link`` is a symlink to a private directory of this user."""

    def __init__(self) -> None:
        super().__init__(path=posixpath, O_RDONLY=0, O_DIRECTORY=0x10000, O_NOFOLLOW=0x20000, O_CLOEXEC=0x80000,
                         O_NONBLOCK=0x800, opened=[], closed=[])

    def geteuid(self) -> int:
        return 1000

    def _stat(self, mode: int):
        return types.SimpleNamespace(st_mode=mode, st_uid=1000, st_nlink=1, st_size=2)

    def lstat(self, path: str):
        # POSIX: a trailing slash or a "." after a link names the directory it points at.
        return self._stat(stat.S_IFLNK | 0o777 if path == "/base/link" else stat.S_IFDIR | 0o700)

    def open(self, path: str, flags: int, *_mode, dir_fd: int | None = None) -> int:
        self.opened.append((path, flags))
        if dir_fd is None and not flags & self.O_DIRECTORY:
            raise AssertionError(path)
        return 100 + len(self.opened)

    def fstat(self, fd: int):
        return self._stat(stat.S_IFDIR | 0o700 if fd == 101 else stat.S_IFIFO | 0o600)

    def close(self, fd: int) -> None:
        self.closed.append(fd)


class PosixBranchTests(Case):
    def posix(self) -> FakePosix:
        fake = FakePosix()
        self.enterContext(mock.patch.object(fs, "os", fake))
        self.enterContext(mock.patch.object(fs, "_is_native_win32", return_value=False))
        self.enterContext(mock.patch.object(fs, "_is_native_posix", return_value=True))
        return fake

    def test_a_link_spelled_as_a_directory_is_still_a_link(self) -> None:
        if fs._is_native_posix():
            base = self.tmpdir()
            os.mkdir(os.path.join(base, "real"), 0o700)
            os.symlink(os.path.join(base, "real"), os.path.join(base, "link"))
            for end in ("", "/", "/.", "//", "/./"):
                with self.subTest(end=end, host="real"):
                    self.refused("mcp_config_dir_symlink", fs.write_ephemeral_config, base + "/link" + end, "a", b"x")
            self.assertEqual([], os.listdir(os.path.join(base, "real")))
        fake = self.posix()
        for end in ("", "/", "/.", "//", "/./"):
            with self.subTest(end=end):
                self.refused("mcp_config_dir_symlink", fs.write_ephemeral_config, "/base/link" + end, "a", b"x")
        self.assertEqual([], fake.opened)

    def test_a_fifo_in_place_of_the_config_does_not_hold_the_reader(self) -> None:
        with self.subTest(host="stand-in"):
            real_mkfifo = getattr(os, "mkfifo", None) if fs._is_native_posix() else None
            with mock.patch.object(fs, "os", FakePosix()) as fake, \
                    mock.patch.object(fs, "_is_native_win32", return_value=False), \
                    mock.patch.object(fs, "_is_native_posix", return_value=True):
                self.refused("mcp_config_untrusted", fs.read_verified_ephemeral_file, f"/base/{RUN_NAME}/a.json")
            name, flags = fake.opened[1]
            self.assertEqual("a.json", name)
            self.assertEqual(fake.O_NONBLOCK, flags & fake.O_NONBLOCK, "the open waits for a writer")
            self.assertEqual([102, 101], fake.closed)
            if real_mkfifo is not None:  # reached only when the flag is there, so this cannot hang
                base = self.tmpdir()
                real_mkfifo(os.path.join(base, "a.json"), 0o600)
                self.refused("mcp_config_untrusted", fs.read_verified_ephemeral_file, os.path.join(base, "a.json"))


class FakeWindows:
    """The Windows backend and its ``_nt_open``: every folder is there, private and this user's."""

    FILE_READ_ATTRIBUTES, READ_CONTROL, GENERIC_READ, SYNCHRONIZE = 1, 2, 4, 8
    FILE_OPEN = 1
    FILE_NON_DIRECTORY_FILE, FILE_SYNCHRONOUS_IO_NONALERT, FILE_OPEN_REPARSE_POINT = 16, 32, 64

    def __init__(self, files: dict[str, bytes]) -> None:
        self.files, self.created, self.held = files, [], []

    def current_user_sid(self) -> str:
        return SID

    def open_root(self, path: str) -> str:
        self.held.append(path)
        return path

    def open_dir(self, _parent: str, name: str) -> str:
        return self.open_root(name)

    def open_lock(self, parent: str, name: str, _sddl: str) -> str:
        if name not in self.files:
            self.created.append(name)
            self.files[name] = b""
        return self.open_root(name)

    def _nt_open(self, parent: str, name: str, access: int, disposition: int, choices: int):
        if disposition != self.FILE_OPEN or not choices & self.FILE_OPEN_REPARSE_POINT:
            raise AssertionError((access, disposition, choices))
        return (0, self.open_root(name)) if name in self.files else (0xC0000034, None)

    def probe_attributes(self, handle: str) -> Probe:
        return Probe(handle not in self.files, False, None, None)

    def describe(self, handle: str) -> Probe:
        return Probe(handle not in self.files, False, SID, protected_sddl(SID))

    def links(self, _handle: str) -> int:
        return 1

    def read_handle_bounded(self, handle: str, max_bytes: int, *, strict_limit: bool) -> bytes:
        if len(self.files[handle]) > max_bytes or strict_limit is not True:
            raise AssertionError(handle)
        return self.files[handle]

    def release_handle(self, handle: str) -> None:
        self.held.remove(handle)


class WindowsBranchTests(Case):
    PATH = f"C:/base/{RUN_NAME}/a.json"

    def windows(self, files: dict[str, bytes]) -> FakeWindows:
        fake = FakeWindows(files)
        self.enterContext(mock.patch.object(fs, "_is_native_win32", return_value=True))
        self.enterContext(mock.patch("recursion_core.win32.paths.backend", return_value=fake))
        self.enterContext(mock.patch("recursion_core.win32._api", fake, create=True))
        return fake

    def test_reading_a_missing_config_does_not_create_it(self) -> None:
        if fs._is_native_win32():
            run_dir, path = fs.write_ephemeral_config(self.tmpdir(), "a.json", b"{}")
            os.unlink(path)
            self.refused("mcp_config_untrusted", fs.read_verified_ephemeral_file, path)
            self.assertEqual([], os.listdir(run_dir))
        fake = self.windows({})
        self.refused("mcp_config_untrusted", fs.read_verified_ephemeral_file, self.PATH)
        self.assertEqual(([], []), (fake.created, fake.held))

    def test_the_bytes_come_from_the_handle_that_was_checked(self) -> None:
        fake = self.windows({"a.json": b"{}"})
        with mock.patch.object(os, "open", side_effect=FileNotFoundError("the path was resolved again")):
            self.assertEqual(b"{}", fs.read_verified_ephemeral_file(self.PATH))
        self.assertEqual([], fake.held)

    def test_a_config_is_written_only_to_the_file_that_was_checked(self) -> None:
        base = self.tmpdir()
        target = pathlib.Path(base, "a.json")
        target.write_bytes(b"another file")
        real = mock.Mock()
        real.links.return_value = 1
        real.file_info_with_id.return_value = (False, False, 1, (-1, -1))
        write = (real, mock.Mock(), "dir", SID, "sddl", base, "a.json", b"grant")
        self.refused("mcp_config_file_untrusted", fs._write_win32_file, *write)
        self.assertEqual(b"another file", target.read_bytes())
        real.release_handle.assert_called_once_with(real.open_lock.return_value)
        target.write_bytes(b"")
        info = os.stat(target)
        real.file_info_with_id.return_value = (False, False, 1, (info.st_dev, info.st_ino))
        self.assertEqual(str(target), fs._write_win32_file(*write))
        self.assertEqual(b"grant", target.read_bytes())


class PathTypeTests(Case):
    def test_a_path_that_is_not_text_is_a_typed_refusal(self) -> None:
        for path in (7, None, b"/tmp", pathlib.PurePosixPath("/tmp/a"), ConstantText("/tmp/a")):
            with self.subTest(path=path):
                self.refused("mcp_config_dir_invalid", fs.write_ephemeral_config, path, "a.json", b"{}")
                self.refused("mcp_config_path_invalid", fs.read_verified_ephemeral_file, path)

    def test_a_program_data_path_nothing_can_look_up_counts_as_present(self) -> None:
        with mock.patch.object(fs, "_is_native_win32", return_value=True), \
                mock.patch.object(fs.os, "lstat", side_effect=[FileNotFoundError(), ValueError("embedded null")]):
            self.refused("mcp_gemini_system_settings_present", fs.check_gemini_system_settings_absent,
                         {"ProgramData": "C:\\data\0"})


# ------------------------------------------------------------------------------------------ launch and hooks
class LaunchTests(Case):
    def test_only_an_exact_false_says_the_gil_is_off(self) -> None:
        launch.require_free_threaded(lambda: False)
        for answer in (None, 0, "", [], True, 1):
            with self.subTest(answer=answer), self.assertRaises(launch.GilBuildRefused):
                launch.require_free_threaded(lambda answer=answer: answer)

    def test_a_name_list_is_bounded(self) -> None:
        taken = []

        def names(count: int):
            for index in range(count):
                taken.append(index)
                yield f"NAME_{index}"

        self.assertEqual({}, launch.child_env({}, extra_names=names(4096)))
        for option in ("extra_names", "never"):
            taken.clear()
            with self.subTest(option=option), self.assertRaises(launch.InvalidEnvError):
                launch.child_env({}, **{option: names(50000)})
            self.assertEqual(4097, len(taken))


def _factories() -> dict:
    return {name: driver_hooks.FACTORIES[name] for name in ("opencode", "pi", "hermes", "cursor", "antigravity")}


CURSOR_PIN = WrapperInstall(ROOT + "opt/cursor", ROOT + "opt", PackagePin(HEX, (("a", HEX),)))
AGY_PIN = ("1.0", ROOT + "opt/agy", ROOT + "opt/agy-launch", AntigravityPin("1.0", HEX, HEX))


class HookTests(Case):
    def test_the_direct_loop_switch_is_an_exact_bool(self) -> None:
        names: list[str] = []
        engines = types.SimpleNamespace(register=lambda name, _factory: names.append(name))
        hooks = types.SimpleNamespace(engines=engines)
        for value in ("false", 0, 1, None):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    driver_hooks.register(hooks, include_direct_loop=value)
                self.assertEqual([], names)
        driver_hooks.register(hooks)
        self.assertEqual(list(driver_hooks.FLEET_ENGINES), names)

    def test_an_operator_home_the_guard_cannot_compare_is_refused(self) -> None:
        # The guard skips such a value, and with it the rule that keeps a route out of that home.
        base = (mock.Mock(), lambda: 0.0, lambda *_: "", {})
        builders = dict(_factories())
        for engine, pin in (("cursor", CURSOR_PIN), ("antigravity", AGY_PIN)):
            builders["pinned " + engine] = lambda *args, engine=engine, pin=pin, **kwargs: (
                wrapper_route.WrapperRouteAdapter(engine, *args, argv=list, driver=dict, pin=pin, **kwargs))
        for name, build in builders.items():
            for home in ("home/op", "", b"/home/op", pathlib.PurePosixPath("/home/op"), "/home/\0op", 7):
                with self.subTest(name=name, home=home), self.assertRaises(TypeError):
                    build(*base, operator_home=home)
            for home in (None, "/home/op", "C:\\Users\\op"):
                with self.subTest(name=name, home=home):
                    self.assertEqual(home, build(*base, operator_home=home)._operator_home)

    def test_a_failed_fence_does_not_replace_an_interrupt(self) -> None:
        process = mock.Mock(spec=["fence"])
        process.fence.side_effect = OSError("no such process")

        def drive(*_args):
            raise KeyboardInterrupt

        for engine, pin in (("cursor", CURSOR_PIN), ("antigravity", AGY_PIN)):
            adapter = wrapper_route.WrapperRouteAdapter(
                engine, mock.Mock(), lambda: 0.0, lambda *_: "", {}, argv=lambda _request: ["x"], driver=drive, pin=pin)
            request = {"request_id": "r1", "route": {
                "engine": engine, "model": "m", "home": "/home/route",
                "connection": {"kind": "subscription", "id": "login"}}}
            guard = f"guard_{engine}_then_spawn"
            process.fence.reset_mock()
            with self.subTest(engine=engine), mock.patch.object(wrapper_route, guard, return_value=(None, process)):
                with self.assertRaises(KeyboardInterrupt) as caught:
                    adapter.run(request, 30.0)
                self.assertEqual(["fence failed: OSError"], caught.exception.__notes__)
                process.fence.assert_called_once_with("unexpected_error")


# ------------------------------------------------------------------------------------------ pins
def wrapper_pin(**changes) -> dict:
    return {"launcher_path": ROOT + "opt/tool/run", "install_root": ROOT + "opt/tool", "launcher_sha256": HEX,
            "package_files": [["a.js", HEX]], **changes}


def agy_pin(**changes) -> dict:
    return {"version": "1.0", "binary_path": ROOT + "opt/agy", "launcher_path": ROOT + "opt/agy-launch",
            "binary_sha256": HEX, "launcher_sha256": HEX, **changes}


class PinTests(Case):
    def malformed(self, parse, raw: object) -> None:
        with self.assertRaisesRegex(ValueError, r"\Awrapper_pin_malformed\Z"):
            parse(raw)

    def test_a_parent_segment_in_a_pinned_path_is_refused(self) -> None:
        for path in (ROOT + "opt/../evil/run", ROOT + "opt/tool/..", ROOT + "opt\\..\\evil"):
            for name in ("launcher_path", "install_root"):
                with self.subTest(path=path, name=name):
                    self.malformed(pins.parse_wrapper_pin, wrapper_pin(**{name: path}))
            for name in ("binary_path", "launcher_path"):
                with self.subTest(path=path, name=name, engine="antigravity"):
                    self.malformed(pins.parse_antigravity_pin, agy_pin(**{name: path}))
        self.assertEqual(ROOT + "opt/a..b", pins.parse_wrapper_pin(
            wrapper_pin(launcher_path=ROOT + "opt/a..b")).launcher_path)

    def test_a_text_subclass_cannot_answer_for_a_pin_value(self) -> None:
        self.malformed(pins.parse_wrapper_pin, wrapper_pin(launcher_sha256=HexLike("short")))
        self.malformed(pins.parse_wrapper_pin, wrapper_pin(package_files=[["a.js", HexLike("short")]]))
        self.malformed(pins.parse_wrapper_pin, wrapper_pin(
            package_files=[[ConstantText("a.js"), HEX], [ConstantText("a.js"), HEX]]))
        self.malformed(pins.parse_wrapper_pin, wrapper_pin(launcher_path=ConstantText(ROOT + "opt/run")))
        self.malformed(pins.parse_antigravity_pin, agy_pin(binary_sha256=HexLike("short")))
        nested = {"binary_sha256": HEX, "launcher_sha256": HEX, "version": "1.0"}
        self.malformed(pins.parse_antigravity_pin, {
            "version": ConstantText("1.0"), "binary_path": ROOT + "opt/agy", "launcher_path": ROOT + "opt/agy-launch",
            "pin": nested})

    def test_a_file_table_no_install_can_have_is_refused(self) -> None:
        rows = [[f"f{index}", HEX] for index in range(100_001)]
        self.malformed(pins.parse_wrapper_pin, wrapper_pin(package_files=rows))
        self.assertEqual(100_000, len(pins.parse_wrapper_pin(wrapper_pin(package_files=rows[:-1])).pin.package_files))

    def test_a_null_inner_version_is_not_a_missing_one(self) -> None:
        outer = {name: agy_pin()[name] for name in ("version", "binary_path", "launcher_path")}
        digests = {"binary_sha256": HEX, "launcher_sha256": HEX}
        self.malformed(pins.parse_antigravity_pin, {**outer, "pin": {**digests, "version": None}})
        for inner in (digests, {**digests, "version": "1.0"}):
            with self.subTest(inner=sorted(inner)):
                self.assertEqual("1.0", pins.parse_antigravity_pin({**outer, "pin": inner})[3].version)


# ------------------------------------------------------------------------------------------ serving tiers
class ServingTests(Case):
    def head(self, **changes) -> tuple[bytes, bytes]:
        return sp.compile_head(**{"system": "s", "tools": [], "facts": {}, "rules": [], **changes})

    def test_one_rule_given_as_text_is_not_a_list_of_letters(self) -> None:
        with self.assertRaisesRegex(ValueError, "rules are a list of texts"):
            self.head(rules="never push")

    def test_rules_read_once_are_all_written(self) -> None:
        self.assertEqual(self.head(rules=["never push", "ask"]),
                         self.head(rules=(rule for rule in ("never push", "ask"))))

    def test_a_rule_is_written_as_the_text_it_is(self) -> None:
        with self.assertRaisesRegex(ValueError, "a rule is text"):
            self.head(rules=[HexLike("never push")])  # written one character at a time, from its own iterator

    def test_the_system_block_is_text(self) -> None:
        for system in (None, {"text": "s"}, ["s"], 7, True):
            with self.subTest(system=system), self.assertRaisesRegex(ValueError, "the system block is text"):
                self.head(system=system)

    def test_two_tools_whose_names_deny_being_equal_are_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "every tool needs its own name"):
            self.head(tools=[{"name": ConstantText("read")}, {"name": ConstantText("read")}])

    def test_a_subclass_cannot_hide_a_turn_value_in_a_cached_tier(self) -> None:
        def hidden() -> dict:
            return {
                "key": {ConstantText("now_utc"): 1},
                "dict": {"w": HiddenItems(now_utc=1)},
                "list": {"w": SecondReadList([{"now_utc": 1}])},
            }

        for name in hidden():
            with self.subTest(name=name, tier="facts"), self.assertRaises(sp.PrefixJitter):
                self.head(facts=hidden()[name])
            with self.subTest(name=name, tier="tools"), self.assertRaises(sp.PrefixJitter):
                self.head(tools=[{"name": "t", "x": hidden()[name]}])
            with self.subTest(name=name, tier="history"), self.assertRaises(sp.PrefixJitter):
                sp.compile_prompt(system="s", tools=[], facts={}, rules=[], history=[hidden()[name]], tail={})


class UnchangedContractTests(Case):
    """What the fixes above must leave as it was."""

    def test_a_config_round_trips_and_leaves_nothing_behind(self) -> None:
        base = self.tmpdir()
        request = {"route": {"mcp_socket": SOCK, "mcp_config_dir": base}, "_mcp_caller_grant": HEX}
        if not (fs._is_native_win32() or fs._is_native_posix()):
            self.refused("mcp_config_platform_unsupported", inject.prepare_engine_mcp, "opencode", request, {})
            return
        with inject.prepare_engine_mcp("opencode", request, {}) as held:
            self.assertEqual(held.config_path, inject.validate_ephemeral_opencode_config(
                held.config_path, expected_socket=SOCK, expected_extensions="1"))
            lineage = os.path.join(held.run_dir, "lineage.grant")
            self.assertEqual(HEX.encode() + b"\n", fs.read_verified_ephemeral_file(lineage))
        self.assertEqual((True, []), (held.cleaned, os.listdir(base)))

    def test_the_size_limit_of_a_config_is_exact(self) -> None:
        if not (fs._is_native_win32() or fs._is_native_posix()):
            self.refused("mcp_config_platform_unsupported", fs.read_verified_ephemeral_file, f"/tmp/{RUN_NAME}/a")
            return
        for size, fits in ((0, True), (65536, True), (65537, False)):
            with self.subTest(size=size):
                _run_dir, path = fs.write_ephemeral_config(self.tmpdir(), "a.json", b"x" * size)
                if fits:
                    self.assertEqual(size, len(fs.read_verified_ephemeral_file(path)))
                else:
                    self.refused("mcp_config_untrusted", fs.read_verified_ephemeral_file, path)

    def test_a_route_option_still_wins_over_the_request(self) -> None:
        env = {inject.ENV_CONTROL_SOCKET: SOCK}
        got = inject.resolve_mcp_request(
            {"inject_mcp": False, "mcp_socket": "/run/b.sock", "mcp_extensions": True,
             "route": {"inject_mcp": True, "mcp_socket": "/run/a.sock", "mcp_extensions": False}}, env)
        self.assertEqual(("/run/a.sock", False), (got.socket_path, got.extensions_enabled))
        self.assertIsNone(inject.resolve_mcp_request({"route": {"inject_mcp": None}}, {}))
        self.refused("mcp_inject_flag_invalid", inject.resolve_mcp_request, {"route": {"inject_mcp": 0}}, env)

    def test_valid_pins_parse_to_the_same_objects(self) -> None:
        got = pins.parse_wrapper_pin(wrapper_pin(package_files=[["b", HEX], ["a", HEX]]))
        self.assertEqual((("a", HEX), ("b", HEX)), got.pin.package_files)
        self.assertEqual(AntigravityPin("1.0", HEX, HEX), pins.parse_antigravity_pin(agy_pin(version=" 1.0 "))[3])

    def test_text_outside_ascii_compiles_to_the_same_bytes(self) -> None:
        text = chr(0xE9) + chr(0x1F600)
        tier0, tier1 = sp.compile_head(system=text, tools=[{"name": "t", "x": 1.5}], facts={text: [text]}, rules=[text])
        self.assertEqual({"system": text, "tools": [{"name": "t", "x": 1.5}]}, json.loads(tier0))
        self.assertEqual({"facts": {text: [text]}, "rules": [text]}, json.loads(tier1))
        self.assertEqual(sp.canonical({"facts": {text: [text]}, "rules": [text]}) + b"\n", tier1)


if __name__ == "__main__":
    unittest.main()
