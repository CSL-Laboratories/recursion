"""S4-W1: whose folders the relay trusts, what an ack tells before its grant is checked, the SSH client's bounds.

Every test runs on every host. The folder rules are POSIX ones, so they run against a made-up file system
(``FakeTree``) that stands for the module's ``os``, and where the host is POSIX on real folders as well. The
times are hang detectors, or the bounds the fixes promise.
"""

from __future__ import annotations

import dataclasses
import errno
import os
import posixpath
import random
import re
import stat
import sys
import threading
import time
import types
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest import mock

from recursion_core.control_transport.errors import InsecureSocketPath
from recursion_core.remote import codec, relay_store, ssh_transport
from recursion_core.remote import relay as relay_module
from recursion_core.remote.broker import GENESIS_HASH, BrokerRefused, CapabilityBroker
from recursion_core.remote.hand_frames import encode_snapshot
from recursion_core.remote.relay import Relay, check_socket_directory
from recursion_core.remote.relay_store import RelayStateRefused, relay_folder
from recursion_core.remote.ssh_transport import HostKeyNotPinned, RelayAPI, RelayNotDelivered, pinned_fingerprints
from recursion_core.remote.tests import support

POSIX = os.name != "nt"
REMOTE_DIR = Path(__file__).resolve().parents[1]
ME, OTHER = 1000, 1001
DIR, LINK, FILE, FIFO = stat.S_IFDIR, stat.S_IFLNK, stat.S_IFREG, stat.S_IFIFO
TYPE, BLOB, FINGERPRINT = support.made_up_key("far-host")
LINE = f"far.example {TYPE} {BLOB}\n"


def _real_windows() -> bool:
    """Whether the kernel is Windows' own. The simulated-Windows check only names a POSIX host ``nt``: its kernel
    still renames an open file and keeps owners and modes, and its ``sys`` has no ``getwindowsversion``."""
    return os.name == "nt" and hasattr(sys, "getwindowsversion")


def info_of(kind: int, mode: int, uid: int, ino: int = 1, attributes: int = 0) -> types.SimpleNamespace:
    return types.SimpleNamespace(st_mode=kind | mode, st_uid=uid, st_ino=ino, st_dev=7, st_file_attributes=attributes)


def host(**changes) -> types.SimpleNamespace:
    """This host's ``os`` with some of it changed, to stand for a module's own."""
    return types.SimpleNamespace(**{**vars(os), **changes})


class FakeTree:
    """A POSIX file system of folders and links for ``relay_store``, on any host.

    ``nodes`` maps a path to its lstat, ``links`` a link to its target. A link a path goes through is followed
    as the kernel does, so ``lstat("/link/.")`` is of the link's target. ``on_open`` runs just before a folder
    is opened: another process, between the look and the open."""

    FLAGS = {"O_DIRECTORY": 1 << 20, "O_NOFOLLOW": 1 << 21}

    def __init__(self) -> None:
        self.nodes, self.links, self.open_fds = {}, {}, {}
        self.made, self.opened = [], []  # folders and their mode; folders opened and the flags
        self.on_open = lambda: None
        for path, mode in (("/", 0o755), ("/tmp", 0o1777), ("/run", 0o755)):
            self.folder(path, mode, 0)

    def folder(self, path: str, mode: int = 0o700, uid: int = ME, **more) -> None:
        self.links.pop(path, None)
        self.nodes[path] = info_of(DIR, mode, uid, ino=len(self.nodes) + 10, **more)

    def link(self, path: str, target: str, uid: int = ME) -> None:
        self.nodes[path], self.links[path] = info_of(LINK, 0o777, uid), target

    def _resolve(self, path: str) -> str:
        """The node a path names, every link on the way followed, but for one that is its last word."""
        todo, here = [part for part in path.split("/") if part][::-1], ""
        while todo:
            name = todo.pop()
            if name in (".", ".."):
                here = here if name == "." else here.rpartition("/")[0]
                continue
            here = f"{here}/{name}"
            if here not in self.nodes:
                raise FileNotFoundError(errno.ENOENT, "no such file", here)
            if here in self.links and (todo or path.endswith("/")):
                target = self.links[here]
                here = "" if target.startswith("/") else here.rpartition("/")[0]
                todo.extend([part for part in target.split("/") if part][::-1])
        return here or "/"

    def lstat(self, path):
        return self.nodes[self._resolve(path)]

    def lexists(self, path):
        try:
            return bool(self.lstat(path))
        except FileNotFoundError:
            return False

    def mkdir(self, path, mode=0o777):
        if self.lexists(path):
            raise FileExistsError(errno.EEXIST, "exists", path)
        self.made.append((path, mode))
        self.folder(path, mode)

    def open(self, path, flags):
        self.on_open()
        where = self._resolve(path)
        self.opened.append((where, flags))
        if where in self.links:
            raise OSError(errno.ELOOP, "a link", path)
        self.open_fds[900 + len(self.opened)] = self.nodes[where]
        return 900 + len(self.opened)

    def patched(self, *, flags: bool = True):
        path = types.SimpleNamespace(**{**vars(posixpath), "lexists": self.lexists})
        made = host(sep="/", path=path, lstat=self.lstat, readlink=lambda path: self.links[self._resolve(path)],
                    mkdir=self.mkdir, open=self.open, fstat=self.open_fds.__getitem__,
                    close=self.open_fds.__delitem__, **self.FLAGS)
        if not flags:
            del made.O_DIRECTORY, made.O_NOFOLLOW
        return mock.patch.multiple(relay_store, os=made, fcntl=relay_store.fcntl or mock.Mock())


class SocketDirectoryTrustTests(unittest.TestCase):
    """S4-01: the socket's directory, by the name it was given and through every folder above it."""

    def setUp(self) -> None:
        self.tree = FakeTree()
        self.tree.folder("/run/recursion")

    def check(self, path: str, **how) -> None:
        with self.tree.patched(**how):
            try:
                check_socket_directory(path, uid=ME)
            finally:
                self.assertEqual(self.tree.open_fds, {}, "a directory was left open")

    def refused(self, path: str, words: str, **how) -> None:
        with self.assertRaises(InsecureSocketPath) as caught:
            self.check(path, **how)
        self.assertIn(words, str(caught.exception))

    def test_a_trusted_directory_passes_and_a_missing_one_is_missing(self) -> None:
        self.check("/run/recursion")
        self.check("/run//recursion/")
        self.check("/run/recursion", flags=False)  # a host without the open flags: the lstat alone
        both = sum(FakeTree.FLAGS.values())
        self.assertEqual([(where, flags & both) for where, flags in self.tree.opened], [("/run/recursion", both)] * 2)
        with self.assertRaises(FileNotFoundError):
            self.check("/run/absent")

    def test_a_link_is_refused_by_every_name_it_can_be_given(self) -> None:
        self.tree.folder("/run/mine", 0o755)
        for uid in (ME, 0):  # the directory itself is never a link, root's neither
            self.tree.link("/run/mine/link", "/run/recursion", uid=uid)
            for name in ("/run/mine/link", "/run/mine/link/", "/run/mine/link//"):
                with self.subTest(name=name, uid=uid):
                    self.refused(name, "not a real directory")
        for name in ("/run/mine/link/.", "/run/mine/link/./", "/run/recursion/.", "/run/mine/../recursion",
                     "/run/recursion/..", "/run/./recursion"):
            with self.subTest(name=name):
                self.refused(name, "segment")

    def test_the_directory_itself_is_the_owners_and_exactly_0700(self) -> None:
        for mode, uid, words in ((0o755, ME, "mode 0755"), (0o1700, ME, "mode 1700"), (0o1777, 0, "uid 0"),
                                 (0o500, ME, "mode 0500"), (0o700, OTHER, f"uid {OTHER}"), (0o700, 0, "uid 0")):
            with self.subTest(mode=oct(mode), uid=uid):
                self.tree.folder("/run/recursion", mode, uid)
                self.refused("/run/recursion", words)
        self.tree.nodes["/run/recursion"] = info_of(FILE, 0o700, ME)
        self.refused("/run/recursion", "not a real directory")
        self.tree.folder("/run/recursion", attributes=0x400)  # a junction: a directory to lstat's mode
        self.refused("/run/recursion", "not a real directory")

    def test_a_folder_above_that_another_user_can_change_is_refused(self) -> None:
        for mode, uid, passes in ((0o755, ME, True), (0o755, 0, True), (0o1777, 0, True), (0o1775, 0, True),
                                  (0o777, 0, False), (0o777, ME, False), (0o775, ME, False), (0o702, ME, False),
                                  (0o1777, ME, False), (0o1777, OTHER, False), (0o755, OTHER, False)):
            with self.subTest(mode=oct(mode), uid=uid):
                self.tree.folder("/run/above", mode, uid)
                self.tree.folder("/run/above/deep", 0o755)
                self.tree.folder("/run/above/deep/recursion")
                if passes:
                    self.check("/run/above/deep/recursion")
                else:
                    self.refused("/run/above/deep/recursion", "/run/above ")
        self.tree.nodes["/"] = info_of(DIR, 0o777, 0)
        self.refused("/run/recursion", "/ has mode 0777")

    def test_only_a_link_of_roots_in_a_folder_of_roots_is_followed(self) -> None:
        # macOS: /var -> private/var and /tmp -> private/tmp, both root's, in the root folder.
        self.tree.folder("/private", 0o755, 0)
        self.tree.folder("/private/tmp", 0o1777, 0)
        self.tree.folder("/private/tmp/recursion")
        for target in ("private/tmp", "/private/tmp", "./private/../private/tmp", "../private//tmp/"):
            with self.subTest(target=target):
                self.tree.link("/tmp", target, uid=0)
                self.check("/tmp/recursion")
        for uid in (ME, OTHER):
            self.tree.link("/tmp", "private/tmp", uid=uid)
            self.refused("/tmp/recursion", "/tmp is a link")
        self.tree.link("/private/tmp/alias", "/run", uid=0)  # root's, but where anyone can put a name
        self.refused("/private/tmp/alias/recursion", "alias is a link")
        self.tree.folder("/run/mine", 0o755)
        self.tree.link("/run/mine/alias", "/run", uid=0)  # root's, in a folder that is not
        self.refused("/run/mine/alias/recursion", "alias is a link")
        self.tree.folder("/open", 0o777, 0)  # what a link of root's leads to is held to the same rule
        self.tree.folder("/open/recursion")
        self.tree.link("/alias", "/open", uid=0)
        self.refused("/alias/recursion", "/open has mode 0777")

    def test_links_are_followed_forty_times_and_no_more(self) -> None:
        for n in range(41):
            self.tree.link(f"/l{n}", f"/l{n + 1}" if n < 40 else "/run", uid=0)
        self.check("/l1/recursion")
        self.refused("/l0/recursion", "more than 40 links")

    def test_a_link_put_in_its_place_after_the_look_is_refused(self) -> None:
        self.tree.folder("/run/theirs")
        self.tree.on_open = lambda: self.tree.link("/run/recursion", "/run/theirs")
        self.refused("/run/recursion", "not a real directory")
        self.tree.folder("/run/recursion")
        self.tree.on_open = lambda: self.tree.folder("/run/recursion", 0o755)
        self.refused("/run/recursion", "mode 0755")  # the open directory has the last word

    def test_the_relay_refuses_a_dot_segment_at_start_and_checks_before_each_connection(self) -> None:
        self.tree.link("/run/link", "/run/recursion")
        connected: list[str] = []

        def relay(path: str) -> Relay:
            return Relay(path, environ={}, uid=ME, cap_scope="session", record_max=0,
                         connect=lambda path, timeout_s: connected.append(path) or mock.Mock(
                             request=lambda message: {"ok": True, "result": {"code": "ok"}}))

        with self.tree.patched(), mock.patch.object(relay_module, "require_unix_transport", lambda: None), \
                mock.patch.object(relay_module, "refuse_remote_bind", lambda path: path):
            for path in ("/run/link/./control.sock", "/run/link/.//control.sock", "/run/x/../link/control.sock",
                         "/run/recursion/..", "/absent/./control.sock", "/run/link/control.sock"):
                with self.subTest(path=path), self.assertRaises(InsecureSocketPath):
                    relay(path)
            started = relay("/run/recursion/control.sock")
            ask = {"op": "control", "method": "run.list", "params": {}}
            self.assertEqual(started.handle(ask), {"ok": True, "result": {"code": "ok"}})
            self.tree.folder("/run", 0o777, 0)  # loosened after the start
            self.assertEqual(started.handle(ask)["error"]["detail"], "connect:InsecureSocketPath")
        self.assertEqual(connected, ["/run/recursion/control.sock"])

    def test_on_real_folders_of_this_host(self) -> None:
        scratch = support.scratch_dir(self)
        real, link = os.path.join(scratch, "real"), os.path.join(scratch, "link")
        os.mkdir(real, 0o700)
        if not POSIX:  # Windows keeps no owner and no mode, so nothing there is ever trusted
            # A simulated one keeps the owner, who may be ME: there the folder is asked for as another uid's.
            with self.assertRaises(InsecureSocketPath):
                check_socket_directory(real, uid=ME if _real_windows() else os.lstat(real).st_uid + 1)
            return
        check_socket_directory(real)  # under the host's own sticky /tmp, or TMPDIR
        os.symlink(real, link)
        for name in (link, link + "/", link + "/.", real + "/../link"):
            with self.subTest(name=name), self.assertRaises(InsecureSocketPath):
                check_socket_directory(name)
        os.chmod(scratch, 0o777)
        with self.assertRaises(InsecureSocketPath):
            check_socket_directory(real)
        with self.assertRaises(RelayStateRefused):
            relay_folder(os.path.join(scratch, "state"))
        self.assertEqual(sorted(os.listdir(scratch)), ["link", "real"])
        os.chmod(scratch, 0o700)
        self.assertEqual(relay_folder(os.path.join(scratch, "state")), os.path.join(scratch, "state", "relay"))
        os.rmdir(os.path.join(scratch, "state", "relay"))
        os.symlink(real, os.path.join(scratch, "state", "relay"))
        with self.assertRaises(RelayStateRefused):
            relay_folder(os.path.join(scratch, "state"))


class RelayFolderTrustTests(unittest.TestCase):
    """S4-01: the relay's state folder. Nothing is made before every folder that is there is trusted."""

    def setUp(self) -> None:
        self.tree = FakeTree()
        self.tree.folder("/run/me")

    def refused(self, state_dir: str, words: str) -> None:
        with self.tree.patched(), self.assertRaises(RelayStateRefused) as caught:
            relay_folder(state_dir, uid=ME)
        self.assertIn(words, str(caught.exception))
        self.assertEqual(self.tree.made, [])
        self.assertEqual(self.tree.open_fds, {})

    def test_missing_folders_are_made_owner_only_once(self) -> None:
        with self.tree.patched():
            for _ in range(2):
                self.assertEqual(relay_folder("/run/me/state/recursion", uid=ME), "/run/me/state/recursion/relay")
        self.assertEqual(self.tree.made, [("/run/me/state", 0o700), ("/run/me/state/recursion", 0o700),
                                          ("/run/me/state/recursion/relay", 0o700)])

    def test_dot_segments_links_and_loose_folders_are_refused_before_anything_is_made(self) -> None:
        for path in ("/run/me/.", "/run/me/../me/state", "/run/me/state/.."):
            self.refused(path, "segment")
        self.tree.link("/run/me/link", "/run/me")
        self.refused("/run/me/link", "is a link")
        self.refused("/run/me/link/state", "is a link")
        for mode, uid, words in ((0o777, ME, "mode 0777"), (0o770, ME, "mode 0770"), (0o700, OTHER, f"uid {OTHER}")):
            with self.subTest(mode=oct(mode), uid=uid):
                self.tree.folder("/run/me", mode, uid)
                self.refused("/run/me", words)  # the state folder itself
                self.refused("/run/me/a/b", words)  # and above the first that is missing

    def test_the_folder_itself_is_a_real_one_of_mode_0700(self) -> None:
        self.tree.folder("/run/me/theirs")
        self.tree.link("/run/me/relay", "/run/me/theirs", uid=0)
        self.refused("/run/me", "not a real directory")
        self.tree.folder("/run/me/relay", 0o750)
        self.refused("/run/me", "mode 0750")
        self.tree.folder("/run/me/relay")
        self.tree.on_open = lambda: self.tree.link("/run/me/relay", "/run/me/theirs")
        self.refused("/run/me", "not a real directory")


class ReplaceTests(unittest.TestCase):
    """S4-01: the folder a file is replaced in is held open; the rename is taken in it, then made to last."""

    def replace(self, same: list[bool]) -> tuple[mock.Mock, list]:
        """``_replace`` on a stand-in for a host that takes names in an open folder (51; the file is 52), and the
        calls that change something, in order. ``same``: whether the folder is still the one that is open."""
        made = mock.Mock(O_RDONLY=0, O_CLOEXEC=0, O_EXCL=os.O_EXCL, **FakeTree.FLAGS)
        made.open.side_effect, made.write.side_effect = [51, 52], lambda fd, data: len(data)
        made.path.split, made.path.join, made.path.samestat.side_effect = posixpath.split, posixpath.join, same
        made.supports_dir_fd = {made.open, made.unlink, made.rename}  # as CPython has it: no replace
        ends = nullcontext() if all(same) else self.assertRaisesRegex(RelayStateRefused, "was replaced while")
        with mock.patch.multiple(relay_store, os=made, fcntl=mock.Mock()), ends:
            relay_store._replace("/state/relay/window.json", b"[1]")
        return made, [call for call in made.mock_calls if call[0] in ("replace", "fsync", "close", "unlink")]

    def test_every_name_is_taken_in_the_open_folder_and_the_rename_is_synced(self) -> None:
        made, calls = self.replace([True, True])
        folder, file = made.open.call_args_list
        self.assertEqual(folder, mock.call("/state/relay", sum(FakeTree.FLAGS.values())))
        temporary, flags, mode = file.args
        self.assertNotIn("/", temporary)
        self.assertEqual((flags & os.O_EXCL, mode, file.kwargs), (os.O_EXCL, 0o600, {"dir_fd": 51}))
        self.assertEqual(calls, [mock.call.fsync(52),
                                 mock.call.replace(temporary, "window.json", src_dir_fd=51, dst_dir_fd=51),
                                 mock.call.fsync(51), mock.call.close(52), mock.call.close(51)])

    def test_a_folder_put_in_its_place_is_refused_and_nothing_is_renamed(self) -> None:
        made, calls = self.replace([False])  # before the file is made
        self.assertEqual((made.open.call_count, calls), (1, [mock.call.close(51)]))
        made, calls = self.replace([True, False])  # and after
        self.assertEqual(calls, [mock.call.fsync(52), mock.call.close(52),
                                 mock.call.unlink(made.open.call_args.args[0], dir_fd=51), mock.call.close(51)])

    def test_a_real_file_is_replaced_whole_or_not_at_all_and_leaves_nothing_behind(self) -> None:
        folder = support.scratch_dir(self)
        path = Path(folder, "window.json")
        path.write_bytes(b"[1, 2, 3]")
        with mock.patch.object(relay_store, "fcntl", relay_store.fcntl or mock.Mock()), \
                mock.patch.object(os, "replace", wraps=os.replace) as replaced:
            if _real_windows():  # it renames no file that is open, so the relay does not run there
                with self.assertRaises(PermissionError):
                    relay_store._replace(str(path), b"[9]")
            else:
                relay_store._replace(str(path), b"[9]")
                if POSIX:  # really taken in the open folder
                    self.assertIs(type(replaced.call_args.kwargs["src_dir_fd"]), int)
                    self.assertIs(type(replaced.call_args.kwargs["dst_dir_fd"]), int)
                else:  # simulated Windows lacks the flags to open a folder, so the whole paths are taken
                    self.assertIsNone(replaced.call_args.kwargs["src_dir_fd"])
                    self.assertIsNone(replaced.call_args.kwargs["dst_dir_fd"])
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(path.read_bytes(), b"[1, 2, 3]" if _real_windows() else b"[9]")
        self.assertEqual(os.listdir(folder), ["window.json"])

    def test_a_refused_rename_keeps_the_old_file_and_only_a_real_windows_is_taken_for_one(self) -> None:
        folder = support.scratch_dir(self)
        path = Path(folder, "window.json")
        path.write_bytes(b"[1, 2, 3]")
        with mock.patch.object(relay_store, "fcntl", relay_store.fcntl or mock.Mock()), \
                mock.patch.object(os, "replace", side_effect=PermissionError("busy")) as replaced:
            with self.assertRaisesRegex(PermissionError, "busy"):
                relay_store._replace(str(path), b"[9]")
        replaced.assert_called_once()
        self.assertEqual(path.read_bytes(), b"[1, 2, 3]")
        self.assertEqual(os.listdir(folder), ["window.json"])
        for name, has, real in (("posix", (), False), ("posix", ("getwindowsversion",), False), ("nt", (), False),
                                ("nt", ("getwindowsversion",), True)):
            with self.subTest(name=name, has=has), mock.patch.multiple(
                    __name__, os=types.SimpleNamespace(name=name), sys=mock.Mock(spec_set=has)):
                self.assertIs(_real_windows(), real)


class AckOrderTests(unittest.TestCase):
    """S4-02: an ack's grant is checked before anything is said of the Stop or of an epoch."""

    def setUp(self) -> None:
        self.clock = support.FakeClock()
        self.broker = CapabilityBroker(["read", "run"], key=b"k" * 32, clock=self.clock)
        self.grant = self.broker.issue_grant("hand-1", "sid-1", "job-1", "run", 4)
        self.other = self.broker.issue_grant("hand-2", "sid-2", "job-2", "run", 4)

    def ack(self, grant, *, epoch: int = 1, seq: int = 1, job: str = "job-1") -> str:
        """The status of the ack, or the code it was refused with. The ledger is never written here."""
        try:
            return self.broker.ack(job, seq, encode_snapshot(epoch, seq, b"r"), grant=grant)["status"]
        except BrokerRefused as exc:
            return exc.code
        finally:
            self.assertEqual(self.broker.ledger(), ())

    def words(self, **changes) -> dict:
        return {**dataclasses.asdict(self.grant), **changes}

    def states(self):
        """Before any Stop, with Stop latched, and after a resume: an epoch-1 frame is retired in the last two."""
        yield "running"
        self.broker.stop()
        yield "stopped"
        self.broker.resume(2)
        yield "resumed"

    def test_a_bad_grant_reads_the_same_whatever_the_stop_and_the_epoch(self) -> None:
        bad = {"forged": (self.words(mac="0" * 64), "bad_mac"), "changed": (self.words(chunks=9), "bad_mac"),
               "raised": (self.words(epoch=2), "bad_mac"), "none": (None, "bad_grant"), "empty": ({}, "bad_grant"),
               "more": (self.words(extra=1), "bad_grant")}
        for state in self.states():
            for name, (grant, code) in bad.items():
                for epoch in (1, 2, 3, 99):
                    with self.subTest(state=state, grant=name, epoch=epoch):
                        self.assertEqual(self.ack(grant, epoch=epoch), code)
            with self.subTest(state=state, grant="of another job"):
                self.assertEqual(self.ack(self.other), "call_mismatch")
                self.assertEqual(self.ack(self.grant, seq=4), "chunk_out_of_range")

    def test_a_revoked_hand_and_an_expired_grant_are_refused_under_a_stop_and_after_it(self) -> None:
        self.broker.apply_revocation_head(self.broker.sign_revocation_head(1, GENESIS_HASH, ["hand-1"]))
        for state in self.states():
            with self.subTest(state=state):
                self.assertEqual(self.ack(self.grant), "hand_revoked")
                self.clock.now += 3600.0
                self.assertEqual(self.ack(self.other, job="job-2"), "grant_expired")
                self.clock.now -= 3600.0

    def test_a_sound_grant_is_told_of_its_own_epoch_only(self) -> None:
        self.assertEqual(self.ack(self.grant, epoch=3), "epoch_mismatch")
        self.broker.stop()
        self.assertEqual(self.ack(self.grant), "discarded")
        self.assertEqual([self.ack(self.grant, epoch=epoch) for epoch in (2, 3, 99)], ["epoch_mismatch"] * 3)
        self.broker.resume(5)
        self.assertEqual(self.ack(self.grant), "discarded")
        self.assertEqual(self.ack(self.grant, epoch=5), "epoch_retired")
        fresh = self.broker.issue_grant("hand-1", "sid-1", "job-1", "run", 4)
        self.assertEqual(self.ack(fresh, epoch=1), "epoch_mismatch")  # a new grant asks of no old epoch
        self.broker.stop()
        self.assertEqual(self.ack(fresh, epoch=5), "discarded")
        self.assertEqual(self.ack(fresh, epoch=1), "epoch_mismatch")
        self.assertEqual(self.ack(self.grant, epoch=5), "epoch_mismatch")


class GlobTests(unittest.TestCase):
    """S4-03: a host pattern is matched in bounded work."""

    def test_many_stars_take_no_time(self) -> None:
        for pattern, name in (("*" * 30 + "x", "a" * 30), ("*a" * 30 + "x", "a" * 250), ("*?" * 100 + "x", "a" * 253)):
            started = time.perf_counter()
            self.assertFalse(ssh_transport._glob(pattern, name))
            self.assertLess(time.perf_counter() - started, 0.05)

    def test_it_reads_as_the_pattern_it_replaces(self) -> None:
        def before(pattern: str, name: str) -> bool:
            words = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern.lower())
            return re.fullmatch(words, name) is not None

        cases = [("", ""), ("", "a"), ("*", ""), ("?", ""), ("**", "a"), ("*.EXAMPLE", "far.example"), ("a*b", "ab"),
                 ("a*b*", "axbx"), ("*ab", "aab"), ("[ab]", "a"), ("[ab]", "[ab]"), ("[far]:22?2", "[far]:2222"),
                 ("a.c", "abc"), ("a?c", "ac"), ("a", "ab"), ("ab", "a"), ("*a*b", "ba"), ("a**", "a")]
        rng = random.Random(4)
        cases += [("".join(rng.choices("ab*?[.", k=rng.randrange(7))), "".join(rng.choices("ab[.", k=rng.randrange(8))))
                  for _ in range(4000)]
        for pattern, name in cases:
            self.assertIs(ssh_transport._glob(pattern, name), before(pattern, name), (pattern, name))


class KnownHostsFileTests(unittest.TestCase):
    """S4-03: what the known_hosts file may be."""

    def setUp(self) -> None:
        self.path = os.path.join(support.scratch_dir(self), "pinned")
        self.write(LINE.encode("ascii"))

    def write(self, data: bytes) -> None:
        Path(self.path).write_bytes(data)

    def refused(self, words: str) -> None:
        with self.assertRaises(HostKeyNotPinned) as caught:
            pinned_fingerprints(self.path, "far.example")
        self.assertIn(words, str(caught.exception))

    def shown(self, *, lstat=(), fstat=(), **changes):
        """The module's ``os``, where ``lstat`` and ``fstat`` of the real file have those fields changed."""
        def look(real, fields):
            def looked(path):
                info = real(path)
                return types.SimpleNamespace(**{"st_mode": info.st_mode, "st_ino": info.st_ino, "st_dev": info.st_dev,
                                                **dict(fields)})
            return looked
        return mock.patch.object(ssh_transport, "os", host(lstat=look(os.lstat, lstat), fstat=look(os.fstat, fstat),
                                                           **changes))

    def test_a_plain_file_is_read_whole_with_any_line_end(self) -> None:
        for end in (b"\n", b"\r\n", b"\r"):  # and no byte ends the file early on Windows
            self.write(b"# a comment \x1a \xff" + end + LINE.encode("ascii").strip() + end)
            self.assertEqual(pinned_fingerprints(self.path, "far.example"), {FINGERPRINT})
        with self.assertRaises(FileNotFoundError):
            pinned_fingerprints(self.path + ".absent", "far.example")

    def test_a_link_or_a_file_of_another_kind_is_never_opened(self) -> None:
        for name, changes in {"link": {"st_mode": LINK | 0o777}, "fifo": {"st_mode": FIFO | 0o600},
                              "folder": {"st_mode": DIR | 0o700}, "device": {"st_mode": stat.S_IFCHR | 0o600},
                              "reparse point": {"st_file_attributes": 0x400}}.items():
            opened = mock.Mock(side_effect=AssertionError("it was opened"))
            with self.subTest(kind=name), self.shown(lstat=changes, open=opened):
                self.refused("is a link or no regular file")
        real = self.path
        if POSIX:
            os.symlink(real, real + ".link")
            os.mkfifo(real + ".fifo", 0o600)
        for self.path in [os.path.dirname(real)] + [real + ".link", real + ".fifo"] * POSIX:
            self.refused("is a link or no regular file")

    def test_a_file_put_in_its_place_after_the_look_is_refused(self) -> None:
        for changes, words in (({"st_mode": FIFO | 0o600}, "no regular file"), ({"st_ino": -5}, "was replaced")):
            with self.subTest(words=words), self.shown(fstat=changes):
                self.refused(words)
        with self.shown(open=mock.Mock(side_effect=OSError(errno.ELOOP, "a link"))):
            self.refused("is a link")

    def test_a_file_everyone_can_write_is_refused_on_posix(self) -> None:
        for before, opened, passes in ((0o600, 0o600, True), (0o644, 0o644, True), (0o602, 0o602, False),
                                       (0o666, 0o600, False), (0o600, 0o666, False)):
            with self.subTest(before=oct(before), opened=oct(opened)), self.shown(
                    name="posix", lstat={"st_mode": FILE | before}, fstat={"st_mode": FILE | opened}):
                if passes:
                    self.assertEqual(pinned_fingerprints(self.path, "far.example"), {FINGERPRINT})
                else:
                    self.refused("written by everyone")
        if POSIX:
            os.chmod(self.path, 0o606)
            self.refused("written by everyone")

    def test_a_file_over_four_mebibytes_is_refused(self) -> None:
        limit = 4 * 1024 * 1024
        self.assertEqual(ssh_transport._MAX_KNOWN_HOSTS_BYTES, limit)
        padding = b"#" * (limit - len(LINE) - 1) + b"\n"
        self.write(padding + LINE.encode("ascii"))
        self.assertEqual(os.path.getsize(self.path), limit)
        self.assertEqual(pinned_fingerprints(self.path, "far.example"), {FINGERPRINT})
        self.write(LINE.encode("ascii") + padding + b"#")
        self.refused("is larger than")


class Session:
    """A session of the far relay that blocks in ``request`` until it is closed, when ``blocks``."""

    def __init__(self, blocks: bool = False) -> None:
        self.blocks, self.closed, self.asked = blocks, False, 0
        self.entered, self.ended = threading.Event(), threading.Event()

    def request(self, message):
        self.asked += 1
        self.entered.set()
        if self.blocks:
            self.ended.wait(support.WATCHDOG_S)
        if self.closed:
            raise RelayNotDelivered("session_ended")
        return {"ok": True, "result": {"code": "ok"}}

    def close(self) -> None:
        self.closed = True
        self.ended.set()


class RelayAPICloseTests(unittest.TestCase):
    """S4-03: ``close()`` never waits for a call, and no session outlives it."""

    CLOSED = {"code": codec.UNAVAILABLE, "delivered": False, "detail": "connect:session_closed"}

    def calling(self, api: RelayAPI, answers: list) -> threading.Thread:
        worker = threading.Thread(target=lambda: answers.append(api.call("run.list")), daemon=True)
        worker.start()
        self.addCleanup(worker.join, support.WATCHDOG_S)
        return worker

    def closes_at_once(self, api: RelayAPI) -> None:
        """Within 0.1 s, in a thread of its own so that a close that waits fails here and never hangs the test."""
        times: list[float] = []
        closer = threading.Thread(target=lambda: times.extend(
            (time.perf_counter(), api.close() or time.perf_counter())), daemon=True)
        closer.start()
        closer.join(5.0)
        self.assertTrue(times, "close() waited for the call in the session")
        self.assertLess(times[1] - times[0], 0.1)

    def test_close_ends_a_call_blocked_in_the_session_and_one_waiting_its_turn(self) -> None:
        blocked, later = sessions = Session(blocks=True), Session()
        self.addCleanup(blocked.close)
        api = RelayAPI(persistent=True, connect=mock.Mock(side_effect=sessions))
        answers: list[dict] = []
        first = self.calling(api, answers)
        self.assertTrue(blocked.entered.wait(support.WATCHDOG_S))
        waiting, real = threading.Event(), api._call_lock
        api._call_lock = mock.MagicMock()  # the same lock, which tells when the second call waits for it
        api._call_lock.__enter__.side_effect = lambda: (waiting.set(), real.acquire())
        api._call_lock.__exit__.side_effect = lambda *exc: real.release()
        second = self.calling(api, answers)
        self.assertTrue(waiting.wait(support.WATCHDOG_S))
        self.closes_at_once(api)
        for worker in (first, second):
            worker.join(support.WATCHDOG_S)
            self.assertFalse(worker.is_alive())
        self.assertEqual(answers, [self.CLOSED, self.CLOSED])
        self.assertEqual((blocked.closed, blocked.asked, api._connect.call_count), (True, 1, 1))  # none in its place
        self.assertEqual(api.call("run.list"), {"code": "ok"})  # a call begun after the close opens one again
        api.close()
        self.assertEqual((later.closed, later.asked), (True, 1))

    def test_a_session_that_was_still_opening_is_closed_and_sent_nothing(self) -> None:
        opening, go, session = threading.Event(), threading.Event(), Session()
        self.addCleanup(go.set)
        api = RelayAPI(persistent=True, connect=lambda: (opening.set(), go.wait(support.WATCHDOG_S)) and session)
        answers: list[dict] = []
        worker = self.calling(api, answers)
        self.assertTrue(opening.wait(support.WATCHDOG_S))
        self.closes_at_once(api)
        go.set()
        worker.join(support.WATCHDOG_S)
        self.assertEqual(answers, [self.CLOSED])
        self.assertEqual((session.closed, session.asked), (True, 0))
        self.assertIsNone(api._session)

    def test_closes_and_calls_at_the_same_time_leave_no_session_open(self) -> None:
        opened: list[Session] = []
        api = RelayAPI(persistent=True, connect=lambda: opened.append(Session()) or opened[-1])
        answers: list[dict] = []
        barrier = threading.Barrier(5, timeout=support.WATCHDOG_S)

        def work(act) -> None:
            barrier.wait()
            for _ in range(200):
                act()

        workers = [threading.Thread(target=work, args=(act,), daemon=True)
                   for act in [lambda: answers.append(api.call("run.list"))] * 3 + [api.close] * 2]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(support.WATCHDOG_S)
            self.assertFalse(worker.is_alive())
        api.close()
        self.assertEqual(len(answers), 600)
        self.assertTrue(opened)
        self.assertEqual([session for session in opened if not session.closed], [])


class SizeTests(unittest.TestCase):
    def test_the_modules_stay_within_their_sizes(self) -> None:
        for name, most in {"relay.py": 800, "relay_store.py": 380, "broker.py": 510, "ssh_transport.py": 800}.items():
            with self.subTest(module=name):
                self.assertLessEqual(len((REMOTE_DIR / name).read_bytes().splitlines()), most)
