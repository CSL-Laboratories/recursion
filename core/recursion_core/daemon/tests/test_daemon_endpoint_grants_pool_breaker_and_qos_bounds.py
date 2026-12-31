"""Bounds of the local endpoint files, MCP grants, plugin pool, route breaker, Windows QoS and run slots.

The cases fail on the code before each fix; the few that also passed there keep a fix from refusing too much.
No case needs its own operating system: the POSIX files are ``PosixFolder``, the Windows ones the recording fake
of ``win32`` or ``FastWapi``, so every host runs every case.
"""
from __future__ import annotations

import ctypes
import errno
import gc
import logging
import math
import ntpath
import os
import posixpath
import shutil
import sqlite3
import stat
import struct
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.control_transport.errors import InsecureSocketPath, RemoteBindRefused
from recursion_core.daemon import _local_endpoint as ep
from recursion_core.daemon import _local_endpoint_win32 as fast
from recursion_core.daemon import _mcp_grants as grants
from recursion_core.daemon import _plugin_pool as plugin_pool
from recursion_core.daemon import _win32_qos as qos
from recursion_core.daemon import _win32_run_slots as slots
from recursion_core.daemon import breaker as daemon_breaker
from recursion_core.plugin_security import ConnectionBreaker as StoredBreaker
from recursion_core.plugin_security import create_breaker_store
from recursion_core.routes import ConnectionBreaker as RouteBreaker
from recursion_core.routes import contract as c
from recursion_core.routes._mcp_options import McpInjectionError
from recursion_core.win32 import paths as wpaths
from recursion_core.win32.fake import RecordingFake

SID = "S-1-5-21-111-222-333-1001"
ADMINS = "S-1-5-32-544"
SDDL = wpaths.protected_sddl(SID)
WAIT = 10.0


def outcome(call, *args, **kwargs):
    """The result, the text of a typed refusal, or the name of another exception."""
    try:
        return call(*args, **kwargs)
    except (InsecureSocketPath, RemoteBindRefused) as exc:
        return f"{type(exc).__name__}: {exc}"
    except BaseException as exc:  # noqa: BLE001  the name is what the case compares
        return type(exc).__name__


def wait_until(check) -> bool:
    end = time.monotonic() + WAIT
    while not check() and time.monotonic() < end:
        time.sleep(0.002)
    return bool(check())


def host(name: str) -> SimpleNamespace:
    """The ``os`` a module reads on that system, as far as path text goes."""
    return SimpleNamespace(name=name, path=ntpath if name == "nt" else posixpath, fspath=os.fspath, PathLike=os.PathLike)


class Liar(str):
    """Text that answers questions about itself as a harmless name would."""

    __contains__ = startswith = lambda self, *_args: False


class Anything:
    __eq__ = lambda self, _other: True  # noqa: E731
    __hash__ = lambda self: 0  # noqa: E731


class PathTextTests(unittest.TestCase):
    def on(self, name: str):
        self.enterContext(mock.patch.dict(ep._VALIDATED_PATH_CACHE, clear=True))
        self.enterContext(mock.patch.object(ep, "os", host(name)))

    def test_a_windows_endpoint_name_stays_one_file_of_its_folder(self):
        self.on("nt")
        # ntpath.join("C:\\rt", "D:x") is "D:x": another drive. "x:y" is a stream of x, and NUL is a device.
        for name in ("D:evil.json", "control.endpoint.json:ads", "NUL", "con.json", "x.", "x ", "a\nb", "a*b", "a|b"):
            with self.subTest(name=name):
                got = outcome(ep.local_endpoint_path, "C:\\rt", transport="loopback_auth", name=name)
                self.assertEqual("InsecureSocketPath: endpoint name must be a single safe path component", got)
        for name in ("control.endpoint.json", "control.sock", ".hidden", "console.json", "gui-device-token"):
            self.assertEqual("C:\\rt\\" + name, ep.local_endpoint_path("C:\\rt", transport="unix", name=name))

    def test_a_posix_name_may_still_hold_a_colon_and_a_path_two_slashes(self):
        self.on("posix")
        self.assertEqual("/rt/a:1.sock", ep.local_endpoint_path("/rt", transport="unix", name="a:1.sock"))
        self.assertEqual("//run/rt", ep.validate_local_path("//run/rt"))

    def test_a_str_subclass_cannot_answer_for_its_text(self):
        self.on("posix")
        self.assertIn("single safe path component", str(outcome(ep.validate_single_name, Liar("../evil"))))
        self.assertIn("UNC", str(outcome(ep.validate_local_path, Liar("\\\\server\\share"))))
        self.assertIs(str, type(ep.validate_single_name(Liar("a.sock"))))
        self.assertIs(str, type(ep.validate_local_path(Liar("/run/rt"))))

    def test_a_lone_surrogate_is_refused_where_the_text_is_checked(self):
        self.on("posix")
        # os.open raises UnicodeEncodeError for it, which no caller of the endpoint helpers expects.
        self.assertIn("InsecureSocketPath", str(outcome(ep.validate_local_path, "/run/\ud800")))
        self.assertIn("InsecureSocketPath", str(outcome(ep.validate_single_name, "a\udfff")))
        self.assertEqual("/run/\udcff", ep.validate_local_path("/run/\udcff"), "an undecodable byte of a real path")

    def test_windows_reads_either_slash_as_a_unc_path(self):
        self.on("nt")
        for path in ("//server/share/rt", "\\/server/share", "//./pipe/rt", "//?/UNC/server/share"):
            with self.subTest(path=path):
                self.assertIn("RemoteBindRefused", str(outcome(ep.validate_local_path, path)))
        self.assertEqual("C:/rt", ep.validate_local_path("C:/rt"))

    def test_the_transport_kind_is_text(self):
        for kind in (Anything(), Liar("unix"), b"unix", None, 1):
            with self.subTest(kind=type(kind).__name__):
                self.assertEqual("ValueError", outcome(ep.select_transport_kind, kind))
        self.assertEqual("unix", ep.select_transport_kind("unix"))


class PosixFolder(SimpleNamespace):
    """The ``os`` of a POSIX host over one owner-only folder, in memory. ``fds`` holds what is still open."""

    O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_EXCL, O_NOFOLLOW, O_DIRECTORY, O_NONBLOCK, O_CLOEXEC = (
        0, 1, 2, 0o100, 0o200, 0o400000, 0o200000, 0o4000, 0o2000000)

    def __init__(self):
        super().__init__(name="posix", path=posixpath, getpid=lambda: 77, urandom=os.urandom, geteuid=lambda: 1000)
        self.folder = self.node(stat.S_IFDIR | 0o700)
        self.files, self.fds, self.written, self.modes = {}, {}, 0, []

    def node(self, mode=stat.S_IFREG | 0o600, data=b"", links=1):
        self.serial = getattr(self, "serial", 0) + 1
        return SimpleNamespace(st_mode=mode, st_uid=1000, st_nlink=links, st_dev=1, st_ino=self.serial, data=data)

    def mkdir(self, _path, _mode):
        raise FileExistsError

    def open(self, name, flags, _mode=0o777, dir_fd=None):
        if dir_fd is None:
            node = self.folder
        else:
            node = self.files.get(name)
            if node is None:
                if not flags & self.O_CREAT:
                    raise FileNotFoundError(name)
                node = self.files[name] = self.node()
            if stat.S_ISFIFO(node.st_mode) and not flags & (self.O_NONBLOCK | self.O_RDWR | self.O_WRONLY):
                raise AssertionError("this open waits for a writer")
        fd = 10 + len(self.fds)
        self.fds[fd] = node
        return fd

    def close(self, fd):
        del self.fds[fd]

    def fstat(self, fd):
        return self.fds[fd]

    def lstat(self, name, dir_fd=None):
        if name not in self.files:
            raise FileNotFoundError(name)
        return self.files[name]

    def read(self, fd, _size):
        data, self.fds[fd].data = self.fds[fd].data, b""
        return data

    def write(self, fd, view):
        self.fds[fd].data += bytes(view)
        return len(view)

    def fchmod(self, fd, mode):
        self.modes.append(mode)

    def replace(self, name, to, src_dir_fd=None, dst_dir_fd=None):
        self.files[to] = self.files.pop(name)

    def unlink(self, name, dir_fd=None):
        del self.files[name]


class PosixFileTests(unittest.TestCase):
    def setUp(self):
        self.os = PosixFolder()
        self.fcntl = mock.Mock(LOCK_EX=2, LOCK_NB=4)
        self.enterContext(mock.patch.object(ep, "os", self.os))
        self.enterContext(mock.patch.object(ep, "fcntl", self.fcntl))
        self.enterContext(mock.patch.object(ep, "_check_socket_ancestors"))

    def assert_refused(self, reason, call, *args):
        self.assertEqual("InsecureSocketPath: " + reason, outcome(call, *args))
        self.assertEqual({}, self.os.fds, "every descriptor is closed")

    def test_a_windows_path_is_not_absolute_here(self):
        for path in ("C:\\rt", "\\\\?\\C:\\rt", "rt"):
            with self.subTest(path=path):
                self.assert_refused("local directory must be absolute",
                                    lambda path=path: ep.posix_open_verified_dir(path, create=False))

    def test_a_published_name_cannot_leave_the_checked_folder(self):
        for call in (lambda: ep.posix_write_endpoint("/rt", "../evil", b"x"),
                     lambda: ep.posix_acquire_endpoint_lock("/rt", "../evil"),
                     lambda: ep.win32_write_endpoint("C:\\Local\\rt", "..\\evil", b"x", api=RecordingFake(SID, "C:\\Local")),
                     lambda: ep.win32_acquire_endpoint_lock("C:\\Local\\rt", "a/b", api=RecordingFake(SID, "C:\\Local"))):
            self.assert_refused("endpoint name must be a single safe path component", call)
        self.assertEqual({}, self.os.files)

    def test_a_fifo_at_the_endpoint_is_refused_and_not_waited_on(self):
        self.os.files["control.endpoint.json"] = self.os.node(stat.S_IFIFO | 0o600)
        self.assert_refused("endpoint_not_a_file", ep.posix_read_verified_endpoint, "/rt/control.endpoint.json")

    def test_a_write_without_progress_ends(self):
        def write(_fd, _view):
            self.os.written += 1
            if self.os.written > 20:
                raise AssertionError("the loop does not end")
            return 0

        self.os.write = write
        self.assert_refused("endpoint_write_failed:OSError", ep.posix_write_endpoint, "/rt", "token", b"secret")
        self.assertEqual({}, self.os.files, "the part-written file is gone")

    def test_a_failed_publish_is_typed_and_leaves_nothing(self):
        for error, want in ((PermissionError(errno.EPERM, "no"), "InsecureSocketPath: endpoint_write_failed:PermissionError"),
                            (KeyboardInterrupt(), "KeyboardInterrupt")):
            with self.subTest(want=want), mock.patch.object(self.os, "replace", side_effect=error):
                self.assertEqual(want, outcome(ep.posix_write_endpoint, "/rt", "token", b"secret"))
                self.assertEqual(({}, {}), (self.os.files, self.os.fds))
        self.assertEqual((1, self.os.serial + 1), ep.posix_write_endpoint("/rt", "token", b"secret"))
        self.assertEqual(b"secret", self.os.files["token"].data)

    def test_a_hard_linked_lock_file_is_neither_changed_nor_locked(self):
        self.os.files["x.lock"] = self.os.node(stat.S_IFREG | 0o644, links=2)
        self.assert_refused("endpoint_hard_linked", ep.posix_acquire_endpoint_lock, "/rt", "x.lock")
        self.assertEqual([], self.os.modes)
        self.fcntl.flock.assert_not_called()

    def test_a_lock_on_a_file_that_was_replaced_is_not_the_lock(self):
        # Two servers would each hold "the" lock: one on the old file, one on the file the name has now.
        for name, swap in (("replaced", lambda *_: self.os.files.update({"x.lock": self.os.node()})),
                           ("removed", lambda *_: self.os.files.pop("x.lock"))):
            with self.subTest(name):
                self.fcntl.flock.side_effect = swap
                got = outcome(ep.posix_acquire_endpoint_lock, "/rt", "x.lock")
                self.assertIn("InsecureSocketPath: endpoint_lock_", str(got))
                self.assertEqual({}, self.os.fds)

    def test_a_lock_that_cannot_be_asked_for_is_a_typed_refusal(self):
        self.fcntl.flock.side_effect = OSError(errno.ENOLCK, "no locks")
        self.assert_refused("endpoint_lock_failed:OSError", ep.posix_acquire_endpoint_lock, "/rt", "x.lock")
        self.fcntl.flock.side_effect = BlockingIOError()
        self.assertIn("is held", str(outcome(ep.posix_acquire_endpoint_lock, "/rt", "x.lock")))
        self.fcntl.flock.side_effect = None
        fd = ep.posix_acquire_endpoint_lock("/rt", "x.lock")
        self.assertIs(self.os.fds[fd], self.os.files["x.lock"])


class Backend(RecordingFake):
    """The recording fake with one planned failure: ``fail(method, call number, exception)``."""

    def __init__(self):
        super().__init__(SID, "C:\\Local")
        self.plan, self.counts = {}, {}

    def fail(self, method, number, error):
        self.plan, self.counts = {method: (number, error)}, {}

    def step(self, method):
        self.counts[method] = self.counts.get(method, 0) + 1
        number, error = self.plan.get(method, (0, None))
        if self.counts[method] == number:
            raise error

    def current_user_sid(self):
        self.step("current_user_sid")
        return super().current_user_sid()

    def current_owner_sid(self):
        self.step("current_owner_sid")
        return ADMINS

    def release_handle(self, handle):
        super().release_handle(handle)
        self.step("release_handle")

    def lock(self, handle):
        held = super().lock(handle)
        if self.plan.get("lock") == "unlinked":
            self._handles[handle][0].links = 0
        return held


class Win32LockTests(unittest.TestCase):
    RT = "C:\\Local\\rt"

    def setUp(self):
        self.api = Backend()

    def acquire(self):
        return ep.win32_acquire_endpoint_lock(self.RT, "x.lock", api=self.api)

    def assert_free(self):
        self.assertEqual([], self.api.open_handles())
        self.api.plan = {}
        real, held = self.acquire()
        real.release_handle(held)

    def test_the_folder_is_released_when_the_owner_cannot_be_read_again(self):
        self.acquire()[0].kill()
        for error, want in ((OSError("token"), "InsecureSocketPath"), (KeyboardInterrupt(), "KeyboardInterrupt")):
            for call in (self.acquire, lambda: ep.win32_read_verified_endpoint(self.RT + "\\x", api=self.api)):
                with self.subTest(want=want), mock.patch.object(ep, "os", host("nt")):
                    self.api.fail("current_owner_sid", 2, error)
                    self.assertIn(want, str(outcome(call)))
                    self.assertEqual([], self.api.open_handles())

    def test_the_folder_of_an_unlink_is_released_on_an_interrupt(self):
        opened = self.api, self.api.open_root("C:\\"), SID, SDDL, True
        with (mock.patch.dict(sys.modules, {"msvcrt": mock.Mock(), "recursion_core.win32._api": mock.Mock()}),
              mock.patch.object(ep, "win32_open_verified_dir", return_value=opened),
              mock.patch.object(ep, "win32_allowed_owners", side_effect=KeyboardInterrupt)):
            self.assertEqual("KeyboardInterrupt", outcome(ep.win32_unlink_owned_file, self.RT, "x", (1, 2)))
        self.assertEqual([], self.api.open_handles())

    def test_a_lock_that_is_not_returned_is_not_kept(self):
        self.acquire()[0].kill()
        releases = self.api.counts["release_handle"]
        for error, want in ((OSError("close"), "InsecureSocketPath: endpoint_lock_failed:OSError"),
                            (KeyboardInterrupt(), "KeyboardInterrupt")):
            with self.subTest(want=want):
                # The last release of a good call is the first handle of the lock file, after the lock is held.
                self.api.fail("release_handle", releases, error)
                self.assertEqual(want, outcome(self.acquire))
                self.assert_free()

    def test_a_lock_file_unlinked_before_it_was_locked_is_refused(self):
        self.api.plan = {"lock": "unlinked"}
        self.assertEqual("InsecureSocketPath: lock_hard_linked", outcome(self.acquire))
        self.assertEqual([], self.api.open_handles())

    def test_the_walk_strands_no_handle_when_a_release_fails(self):
        self.api.fail("release_handle", 1, KeyboardInterrupt())
        self.assertEqual("KeyboardInterrupt", outcome(self.acquire))
        self.assertEqual([], self.api.open_handles())

    def test_a_user_that_cannot_be_read_is_a_typed_refusal(self):
        self.api.fail("current_user_sid", 1, PermissionError("token"))
        self.assertEqual("InsecureSocketPath: directory_unavailable:PermissionError", outcome(self.acquire))


class FastApi:
    """What the fast reader asks of an opened object: handles 1 and 2 are folders on C: and on a removable E:."""

    PATHS = {1: "\\\\?\\C:\\rt", 2: "\\\\?\\E:\\rt"}
    meta_error: BaseException | None = None

    def __init__(self):
        self.released = []

    def file_meta(self, handle):
        if self.meta_error is not None:
            raise self.meta_error
        return handle < 10, False, 1, 7, 0  # one serial for both volumes: a copied or chosen number

    def final_path_dos(self, handle):
        return self.PATHS[handle]

    def current_user_sid(self):
        return SID

    def read_security_cached(self, _handle):
        return SID, SDDL

    def local_volume(self, handle):
        return handle != 2

    file_info_with_id = lambda self, _handle: (False, False, 1, (7, 99))  # noqa: E731
    read_handle_bounded = lambda self, _handle, _limit, **_options: b"{}"  # noqa: E731

    def release_handle(self, handle):
        self.released.append(handle)


class FastReaderTests(unittest.TestCase):
    def setUp(self):
        self.closed, self.opened = [], []
        self.wapi = mock.MagicMock(_INVALID=-1, _NATIVE_WIN32_DLLS=True, Api=FastApi)
        self.wapi._release = self.closed.append
        self.wapi._nt_open.return_value = (0, 11)
        self.wapi._kernel32.CreateFileW.side_effect = lambda path, *_rest: self.open(path)
        self.api = FastApi()
        for name, value in (("_WAPI_MOD", self.wapi), ("_SHARED_API", self.api), ("_PROCESS_TOKEN_OWNER_SID", ADMINS),
                            ("_REAL_LOCAL_VOLUME", FastApi.local_volume)):
            self.enterContext(mock.patch.object(fast, name, value, create=True))
        for name in ("_NATIVE_OWNERS_CACHE", "_DACL_CACHE", "_PAYLOAD_CACHE"):
            self.enterContext(mock.patch.dict(getattr(fast, name), clear=True))

    def open(self, path):
        self.opened.append(1 if path.startswith("C:") else 2)
        return self.opened[-1]

    def read(self, folder):
        return fast.fast_win32_read_verified_endpoint(folder, "x.json", lambda _raw: {"ok": 1}, 64)

    def test_a_volume_is_not_local_because_its_serial_number_was_seen(self):
        self.assertEqual(({"ok": 1}, (7, 99)), self.read("C:\\rt"))
        self.assertEqual("InsecureSocketPath: volume_not_local", outcome(self.read, "E:\\rt"))
        self.assertEqual("InsecureSocketPath: volume_not_local", outcome(fast.win32_open_verified_directory, "E:\\rt"))
        self.assertEqual([1, 2, 2], sorted(one for one in self.closed if one < 10))

    def test_nothing_is_opened_before_the_backend_is_there(self):
        for call in (self.read, fast.win32_open_verified_directory):
            with mock.patch.object(fast, "_get_native_api", side_effect=KeyboardInterrupt):
                self.assertEqual("KeyboardInterrupt", outcome(call, "C:\\rt"))
            self.assertEqual(self.opened, self.closed)

    def test_the_folder_of_the_slow_walk_is_released_on_an_interrupt(self):
        self.api.meta_error = KeyboardInterrupt()
        self.wapi._kernel32.CreateFileW.side_effect = lambda *_args: -1
        walk = SimpleNamespace(win32_open_verified_dir=lambda *_a, **_k: (self.api, 50, SID, SDDL, True))
        with mock.patch.object(fast, "_EP_MOD", walk):
            self.assertEqual("KeyboardInterrupt", outcome(fast.win32_open_verified_directory, "C:\\rt"))
        self.assertEqual([50], self.api.released)

    def test_an_owner_that_could_not_be_read_once_is_asked_for_again(self):
        with mock.patch.object(fast, "_process_token_owner_sid", side_effect=[None, ADMINS]) as asked:
            self.assertEqual({SID}, fast.cached_native_allowed_owners(SID))
            self.assertEqual({SID, ADMINS}, fast.cached_native_allowed_owners(SID))
            self.assertEqual({SID, ADMINS}, fast.cached_native_allowed_owners(SID))
        self.assertEqual(2, asked.call_count)

    def test_a_cached_dacl_verdict_is_not_given_to_a_text_that_only_compares_equal(self):
        class Twin(str):
            __hash__ = lambda self: hash(SDDL)  # noqa: E731
            __eq__ = lambda self, _other: True  # noqa: E731

        self.assertIs(True, fast.cached_user_only_dacl(SDDL, SID))
        self.assertIs(False, fast.cached_user_only_dacl(Twin("D:P(A;;FA;;;WD)"), SID))
        self.assertEqual("InsecureSocketPath: win32_dir_refused:path_refused", outcome(self.read, ["C:\\rt"]))

    def test_final_paths_compare_as_windows_names_do(self):
        def same(asked, final):
            return fast._final_path_matches(self.api, asked, "\\\\?\\" + final)

        self.assertIs(False, same("C:\\kit\\rt", "C:\\\u212ait\\rt"))  # KELVIN SIGN: lower() makes it "k"
        self.assertIs(False, same("C:\\\u00e9\\kit", "C:\\\u00e9\\\u212ait"))
        self.assertIs(True, same("C:\\Kit\\rt", "C:\\kIT\\RT"))
        self.assertIs(True, same("C:\\\u00c9t\u00e9", "C:\\\u00e9T\u00c9"))

    def test_a_component_is_one_stored_name(self):
        for name in ("plugin.json:evil", "a?", "a\x01", "\ud800", "a<b", Liar("..\\x"), "", "..", None):
            with self.subTest(name=ascii(name)):
                self.assertEqual("InsecureSocketPath: invalid_path_component", outcome(fast._check_win32_component, name))
        self.assertEqual("plugin.json", fast._check_win32_component("plugin.json"))

    def test_a_name_with_an_unpaired_unit_does_not_end_the_listing(self):
        class Status(ctypes.Structure):
            _fields_ = [("Information", ctypes.c_size_t)]

        raw = b"".join(struct.pack("<I", 80 if more else 0) + bytes(52) + struct.pack("<III", 0x10, 4, 0)
                       + name.encode("utf-16-le", "surrogatepass") + bytes(8 if more else 0)
                       for name, more in (("ok", True), ("a\ud800", False)))
        tls = SimpleNamespace(dir_buf=ctypes.create_string_buffer(4096), iosb=Status(len(raw)))
        answers = iter((0, fast._STATUS_NO_MORE_FILES))

        def query(*args):
            ctypes.memmove(args[5], raw, len(raw))
            return next(answers)

        self.wapi._ntdll.NtQueryDirectoryFile = query
        self.wapi.FILE_ATTRIBUTE_REPARSE_POINT, self.wapi.FILE_ATTRIBUTE_DIRECTORY = 0x400, 0x10
        with mock.patch.object(fast, "_ensure_nt_extras", return_value=(ctypes, tls)):
            self.assertEqual([("a\ud800", True, False), ("ok", True, False)], outcome(fast.win32_list_verified_dir, 5))

    def test_an_interrupted_set_up_of_the_thread_buffers_starts_over(self):
        made = mock.Mock(side_effect=[MemoryError, "obj", "dir"])
        ct = SimpleNamespace(create_unicode_buffer=lambda _n: "dos", create_string_buffer=made, c_ulong=lambda n: n)
        with mock.patch.multiple(fast, _NT_EXTRA_INIT=True, _CTYPES_MOD=ct, _NT_TLS=threading.local()):
            self.assertEqual("MemoryError", outcome(fast._ensure_nt_extras, self.wapi))
            _ct, tls = fast._ensure_nt_extras(self.wapi)
            self.assertEqual(("dos", "obj", "dir"), (tls.dos_buf, tls.obj_buf, getattr(tls, "dir_buf", None)))


class GrantPathTests(unittest.TestCase):
    LEAF = "recursion-mcp-" + "a" * 24

    def check(self, system, folder, expected):
        path = folder + "\\" + self.LEAF + "\\lineage.grant"
        with (mock.patch.object(grants, "os", SimpleNamespace(name=system)),
              mock.patch.object(grants, "sys", SimpleNamespace(platform="win32" if system == "nt" else "linux"))):
            try:
                return grants.validate_ephemeral_lineage_path(path, expected_dir=expected + "\\" + self.LEAF) == path
            except McpInjectionError as exc:
                return exc.detail

    def test_two_folders_of_windows_are_not_one(self):
        self.assertEqual("mcp_lineage_untrusted_path", self.check("nt", "C:\\stra\u00dfe", "C:\\strasse"))
        self.assertEqual("mcp_lineage_untrusted_path", self.check("nt", "C:\\\u212ait", "C:\\kit"))

    def test_case_is_ignored_on_windows_only(self):
        self.assertIs(True, self.check("nt", "C:\\Users\\Me", "c:/users/ME"))
        self.assertIs(True, self.check("nt", "C:\\\u00c9t\u00e9", "C:\\\u00e9t\u00e9"))
        self.assertEqual("mcp_lineage_untrusted_path", self.check("posix", "C:\\Users\\Me", "C:\\users\\me"))


class PluginPoolTests(unittest.TestCase):
    def setUp(self):
        self.died = []
        self.enterContext(mock.patch.object(threading, "excepthook", lambda args: self.died.append(args.exc_type)))

    def test_the_limits_are_plain_numbers_in_range(self):
        for name, values in (("max_workers", (math.nan, math.inf, True, 1.5, 0, 10 ** 9, "2", None)),
                             ("idle_timeout_s", (math.nan, math.inf, True, -1, "1", None))):
            for value in values:
                with self.subTest(**{name: value}):
                    self.assertEqual("ValueError", outcome(plugin_pool._Win32PluginPool, **{name: value}))

    def test_a_worker_outlives_a_very_long_idle_time(self):
        pool = plugin_pool._Win32PluginPool(max_workers=1, idle_timeout_s=1e300)
        self.assertLessEqual(pool._idle_timeout_s, threading.TIMEOUT_MAX, "a longer wait raises in the worker")
        results, errors, done = [None, None], [None, None], threading.Semaphore(0)
        pool.submit(lambda: "one", (), results, errors, 0, done)
        self.assertTrue(done.acquire(timeout=WAIT) and wait_until(lambda: pool._idle))
        pool._idle_timeout_s = 0.0  # the same worker takes the next task, then ends
        pool.submit(lambda: "two", (), results, errors, 1, done)
        self.assertTrue(done.acquire(timeout=WAIT) and wait_until(lambda: pool._workers == 0))
        self.assertEqual((["one", "two"], []), (results, self.died))

    def test_a_callers_bad_index_does_not_fail_the_task_of_another(self):
        pool = plugin_pool._Win32PluginPool(max_workers=1, idle_timeout_s=0.01)
        gate, bad, good = threading.Event(), threading.Semaphore(0), threading.Semaphore(0)
        results, errors = [None], [None]
        pool.submit(gate.wait, (WAIT,), [], [], 3, bad)
        pool.submit(lambda: "mine", (), results, errors, 0, good)
        gate.set()
        self.assertTrue(bad.acquire(timeout=WAIT) and good.acquire(timeout=WAIT))
        self.assertEqual((["mine"], [None], []), (results, errors, self.died))

    def handle(self, fn):
        results, errors, done = [None], [None], threading.Semaphore(0)
        return plugin_pool._TaskHandle(fn, (), results, errors, 0, done), results, errors, done

    def test_a_running_task_is_not_settled_by_a_second_run(self):
        def fn():
            task.run()
            seen.append(done.acquire(blocking=False))
            return "value"

        seen = []
        task, results, errors, done = self.handle(fn)
        task.run()
        self.assertEqual(([False], ["value"], [None]), (seen, results, errors))
        self.assertEqual([True, False], [done.acquire(blocking=False) for _ in range(2)])

    def test_a_result_that_comes_after_the_end_is_dropped(self):
        def fn():
            task.fail(RuntimeError("given up"))
            return "late"

        task, results, errors, done = self.handle(fn)
        task.run()
        self.assertEqual(([None], "RuntimeError"), (results, type(errors[0]).__name__))
        self.assertEqual([True, False], [done.acquire(blocking=False) for _ in range(2)])


class BreakerTests(unittest.TestCase):
    CONN, MODEL = "subscription:login-a", "model-x"

    def setUp(self):
        self.enterContext(mock.patch.object(daemon_breaker, "log", mock.create_autospec(logging.Logger, instance=True)))
        self.tmp = Path(tempfile.mkdtemp(prefix="rc-bounds-breaker-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        path = str(self.tmp / "store.sqlite3")
        create_breaker_store(path)
        self.now = self.store_now = 1000.0
        self.stored = StoredBreaker(path, clock=lambda: self.store_now)
        self.addCleanup(self.stored.close)
        self.run = SimpleNamespace(admitted=None)
        self.enterContext(mock.patch.object(daemon_breaker, "_current", SimpleNamespace(ctx=self.run)))
        self.durable = daemon_breaker.DurableRouteBreaker(RouteBreaker(lambda: self.now), self.stored)
        self.stored.report(self.CONN, "plan_limit")
        self.assertFalse(self.admit()["admitted"], "the stored trip is taken over")
        self.pass_time(301)

    def pass_time(self, seconds):
        self.now += seconds
        self.store_now = self.now

    def admit(self):
        return self.durable.admit(self.CONN, self.MODEL, "tenant", deadline_s=60)

    def record(self, probe, **answer):
        return self.durable.record(self.CONN, self.MODEL, "tenant", {"code": None, **answer}, probe)

    def assert_probe_closes(self, probe):
        self.assertEqual("closed", self.record(probe))
        self.assertEqual((False, "closed"), (self.stored.tripped(self.CONN), self.durable.state(self.CONN)))

    def test_a_model_limit_gives_back_the_lease_of_a_connection_probe(self):
        limit = c.limit_signal("model", "test.typed", model="other")
        self.assertEqual("opened", self.record(self.admit()["probe"], code=c.PLAN_LIMIT, limit=limit))
        self.assertTrue(self.stored.tripped(self.CONN))
        self.assert_probe_closes(self.admit()["probe"])

    def test_a_probe_that_never_reported_does_not_fence_the_next_one(self):
        first = self.admit()["probe"]
        self.pass_time(91)  # past the route's lease (deadline plus grace), inside the store's 300 s
        second = self.admit()["probe"]
        self.assertNotIn(second, (None, first))
        self.assert_probe_closes(second)
        self.assertEqual("none", self.record(first), "the late one changes nothing")

    def test_probes_that_never_report_do_not_add_up(self):
        for _ in range(20):
            self.assertTrue(self.admit()["admitted"])
            self.pass_time(91)
        self.assertEqual(1, len(self.durable._probes))

    def test_a_clock_the_store_cannot_lease_on_admits_nothing_and_strands_no_probe(self):
        for bad in (math.nan, math.inf, 1e300, "now"):
            with self.subTest(bad=bad):
                self.store_now = bad
                self.assertEqual({"admitted": False, "code": c.BREAKER_OPEN, "probe": None, "retry_at": None,
                                  "key": self.CONN}, outcome(self.admit))
        self.assertEqual(({}, None), (self.durable._probes, self.run.admitted))
        self.store_now = self.now
        self.assert_probe_closes(self.admit()["probe"])
        self.assertEqual((self.CONN, self.MODEL), self.run.admitted)

    def test_a_result_is_booked_when_the_store_clock_fails(self):
        probe = self.admit()["probe"]
        self.store_now = math.nan
        self.assertEqual("none", outcome(self.record, probe))
        self.assertEqual((True, "open"), (self.stored.tripped(self.CONN), self.durable.state(self.CONN)))

    def open_store(self, **options):
        with (mock.patch.object(daemon_breaker, "require_launcher_platform"),
              mock.patch.object(daemon_breaker, "private_dir", lambda path: path.mkdir(exist_ok=True)),
              mock.patch.object(daemon_breaker, "_require_own_file")):
            return outcome(daemon_breaker.open_breaker_store, self.tmp, clock=lambda: 0.0, **options)

    def test_a_store_that_could_not_be_made_leaves_no_file(self):
        def make(path, error):
            for suffix in ("", "-wal", "-shm"):
                Path(path + suffix).write_bytes(b"part")
            raise error

        for error in (sqlite3.OperationalError("disk full"), KeyboardInterrupt()):
            with mock.patch.object(daemon_breaker, "create_breaker_store", lambda path, error=error: make(path, error)):
                self.assertEqual(type(error).__name__, self.open_store())
            self.assertEqual([], list(daemon_breaker.store_path(self.tmp).parent.iterdir()))

    def test_the_probe_lease_is_the_number_given(self):
        path = daemon_breaker.store_path(self.tmp)
        path.parent.mkdir()
        create_breaker_store(str(path))
        for lease in (True, "300", math.nan):
            with self.subTest(lease=lease):
                got = self.open_store(probe_lease_seconds=lease)
                if isinstance(got, tuple):
                    got[0].close()
                self.assertEqual("ValueError", got)


class RuntimeTuningTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(gc.set_threshold, *gc.get_threshold())
        self.enterContext(mock.patch.multiple(qos, _GC_ACTIVE=0, _GC_SAVED_THRESHOLD=None, _GC_MODIFIED=False,
                                              _GIL_ACTIVE=0, _GIL_SAVED_INTERVAL=None, _GIL_MODIFIED=False))
        self.enterContext(mock.patch.object(qos, "_gil_tuning_eligible", return_value=True))
        self.enterContext(mock.patch.object(sys, "setswitchinterval"))

    def held(self):
        return qos._GC_ACTIVE, qos._GIL_ACTIVE

    def test_a_token_released_twice_leaves_the_other_runtime_tuned(self):
        first, second = qos.enter_daemon_runtime_tuning(), qos.enter_daemon_runtime_tuning()
        self.assertEqual((True, True), first)
        qos.leave_daemon_runtime_tuning(first)
        qos.leave_daemon_runtime_tuning(first)
        self.assertEqual((1, 1), self.held())
        qos.leave_daemon_runtime_tuning(second)
        self.assertEqual((0, 0), self.held())

    def test_what_is_not_a_token_releases_nothing(self):
        token = qos.enter_daemon_runtime_tuning()
        for value in ("x", [], 1.0, object(), (), (True,), (1, 1), ("no", False), (True, True, True)):
            with self.subTest(value=repr(value)[:20]):
                self.assertEqual("TypeError", outcome(qos.leave_daemon_runtime_tuning, value))
                self.assertEqual((1, 1), self.held())
        qos.leave_daemon_runtime_tuning(tuple(token))
        self.assertEqual((0, 0), self.held())


class RunSlotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rc-bounds-slots-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.closed, self.deleted = [], []
        for name, value in (("_win32_create_slot_tmp", lambda _folder: 22), ("_win32_close_handle", self.closed.append),
                            ("_win32_delete_and_close", self.deleted.append)):
            self.enterContext(mock.patch.object(slots, name, value))

    def make(self, run_id):
        folder = self.tmp / run_id
        folder.mkdir()
        return folder, True, 11

    def pool(self, creator=None, **options):
        pool = slots._Win32RunSlotPool(creator or self.make, **options)
        self.addCleanup(pool.close)
        return pool

    def test_the_limits_are_plain_finite_numbers(self):
        for names, values in ((("size", "low_water"), (True, 2.0, math.nan, math.inf, "3", None)),
                              (("quiet_window_s", "publish_defer_s", "debt_defer_s"), (True, math.nan, math.inf, "1", None))):
            for name in names:
                for value in values:
                    with self.subTest(name=name, value=value):
                        self.assertEqual("ValueError", outcome(self.pool, **{name: value}))

    def test_a_huge_limit_is_cut_to_one_the_pool_can_keep(self):
        self.assertEqual([64, 8, 0], [self.pool(size=size)._size for size in (10 ** 9, 8, -1)])
        pool = self.pool(publish_defer_s=1e300, debt_defer_s=10 ** 400, quiet_window_s=-1)
        self.assertEqual((60.0, 60.0, 0.0), (pool._publish_defer_s, pool._debt_defer_s, pool._quiet_window_s))

    def test_an_interrupted_mint_keeps_neither_folder_nor_handle(self):
        with mock.patch.object(slots, "_win32_create_slot_tmp", side_effect=KeyboardInterrupt):
            self.assertEqual("KeyboardInterrupt", outcome(self.pool()._mint))
        self.assertEqual(([11], []), (self.closed, list(self.tmp.iterdir())))

    def test_the_first_failure_of_a_mint_is_the_one_raised(self):
        with (mock.patch.object(slots, "_win32_create_slot_tmp", side_effect=KeyboardInterrupt),
              mock.patch.object(slots, "_win32_close_handle", side_effect=SystemExit) as close):
            self.assertEqual("KeyboardInterrupt", outcome(self.pool()._mint))
        close.assert_called_once_with(11)

    def test_a_new_folder_without_a_handle_is_removed(self):
        self.assertIsNone(self.pool(lambda run_id: (*self.make(run_id)[:2], None))._mint())
        self.assertEqual([], list(self.tmp.iterdir()))

    def test_a_folder_the_mint_did_not_make_is_kept(self):
        with mock.patch.object(slots, "_win32_close_handle", side_effect=OSError) as close:
            self.assertIsNone(outcome(self.pool(lambda run_id: (self.make(run_id)[0], False, 11))._mint))
        close.assert_called_once_with(11)
        self.assertEqual(1, len(list(self.tmp.iterdir())))

    def test_the_pool_starts_again_after_its_thread_ended(self):
        calls = []

        def creator(run_id):
            calls.append(run_id)
            if len(calls) == 1:
                raise SystemExit
            return self.make(run_id)

        pool = self.pool(creator, size=1)
        pool.activate()
        self.assertTrue(wait_until(lambda: calls and not getattr(pool._thread, "is_alive", bool)()))
        pool.activate()
        self.assertTrue(wait_until(lambda: pool._ready), "no thread refills the pool")
        self.assertIsNotNone(pool.acquire())

    def test_an_interrupted_close_still_releases_every_slot(self):
        def join(seconds):
            if seconds == 5.0:
                raise KeyboardInterrupt
            if seconds > threading.TIMEOUT_MAX:
                raise OverflowError

        for timeout, want in ((5.0, "KeyboardInterrupt"), (math.inf, None), (10 ** 400, "OverflowError")):
            with self.subTest(timeout=str(timeout)[:8]):
                self.closed.clear()
                self.deleted.clear()
                pool = slots._Win32RunSlotPool(self.make)
                pool._claimed["run-a"] = (self.make("run-a")[0], 31, 32)
                pool._ready.append(("run-b", self.make("run-b")[0], 33, 34))
                pool._thread = mock.Mock(is_alive=lambda: False, join=join)
                self.assertEqual(want, outcome(pool.close, timeout))
                self.assertEqual(([31, 33], [32, 34]), (sorted(self.closed), sorted(self.deleted)))
                self.assertEqual([], list(self.tmp.iterdir()))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
