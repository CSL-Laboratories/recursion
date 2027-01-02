"""S1-W2: the socket folder is never reached through a link, and the refusals it keeps are bounded.

* A folder spelled with a trailing ``/`` or ``/.`` names what a link points to on POSIX. Such a spelling is checked as
  the bare name, one that ends in ``..`` is refused, and the lock file is opened in the checked folder held open.
* ``refused`` keeps the newest reasons only, ``refused_count`` counts them all, and a reader gets its own copy.

The contracts run on every host over the in-memory POSIX of the framing and bounds contracts. The real file system
cases at the end repeat the path ones where the host has links and ``dir_fd``.
"""

from __future__ import annotations

import errno
import os
import posixpath
import shutil
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from recursion_core.control_transport import _unix_server_lifecycle as lifecycle, framing, unix
from recursion_core.control_transport.errors import InsecureSocketPath, PlatformNotSupported
from recursion_core.control_transport.tests import test_control_transport_framing_and_bounds_contracts as base

HOME, LOCK, EVIL = base.HOME, base.LOCK, "/run/evil"
THROUGH = ("/", "//", "/.", "/./", "//.", "/./.")  # every one of these names the folder a link points to
UPWARD = ("/..", "/../", "/../.", "/..//")
REAL_POSIX = (os.name == "posix" and hasattr(os, "O_NOFOLLOW")
              and {os.open, os.stat, os.unlink} <= os.supports_dir_fd)


class _Kernel(base._Posix):
    """The in-memory POSIX with links and ``openat``: a last component that is a link is followed when the path
    goes on after it (``link/``, ``link/.``), as the kernel does, whatever the call says about links."""

    def __init__(self) -> None:
        super().__init__()
        self.links, self.opened = {}, []
        self.supports_dir_fd = (self.stat, self.unlink, self.open)

    def link(self, path, target) -> None:
        self.add(path, base.LINK | 0o777)
        self.links[path] = target

    def at(self, path, dir_fd) -> str:
        full = super().at(path, dir_fd)
        bare = posixpath.normpath(full)
        return self.links.get(bare, bare) if full.endswith(("/", "/.")) else bare

    def readlink(self, path) -> str:
        return self.links[path]

    def mkdir(self, path, mode) -> None:
        super().mkdir(self.at(path, None), mode)

    def open(self, path, flags, mode=0o777, *, dir_fd=None) -> int:
        target = self.at(path, dir_fd)
        if target in self.links and flags & self.O_NOFOLLOW:
            raise OSError(errno.ELOOP, "a link", path)
        self.opened.append((path, None if dir_fd is None else self.fds[dir_fd]))
        return super().open(target, flags, mode)


class _Case(base._Case):
    def setUp(self) -> None:
        with mock.patch.object(base, "_Posix", _Kernel):
            super().setUp()

    def plant(self) -> None:
        """Our own 0700 folder, and a link to it where the socket folder should be."""
        self.posix.add(EVIL, base.DIR | 0o700)
        self.posix.link(HOME, EVIL)

    def made(self, directory) -> unix.UnixControlServer:
        srv = unix.UnixControlServer(directory, self.handler, peer_cred=lambda sock: sock.cred)
        self.addCleanup(srv.release_lock)
        return srv


class SocketFolderSpellings(_Case):
    def test_a_linked_folder_is_refused_however_it_is_spelled(self) -> None:
        self.plant()
        for suffix in ("", *THROUGH):
            with self.subTest(suffix=suffix):
                self.refuses("^InsecureSocketPath: .*not a real directory", unix.ensure_private_dir, HOME + suffix)
                srv = self.made(HOME + suffix)
                for begin in (srv.acquire_lock, srv.start):
                    self.refuses("^InsecureSocketPath: ", begin)
                self.assertIsNone(srv._lock_fd)
        self.assertEqual(([], {}), (self.posix.opened, self.posix.fds))
        self.assertNotIn(EVIL + "/control.sock.lock", self.posix.nodes)

    def test_a_real_folder_is_served_however_it_is_spelled(self) -> None:
        for suffix in ("", *THROUGH):
            with self.subTest(suffix=suffix):
                self.assertIsNone(base.outcome(unix.ensure_private_dir, HOME + suffix))
                srv = self.made(HOME + suffix)
                self.assertEqual((HOME, base.SOCK), (srv.directory, srv.path))
        self.assertEqual(base.DIR | 0o700, self.posix.nodes[HOME].st_mode)

    def test_a_folder_that_ends_going_up_is_refused_before_anything_is_made(self) -> None:
        before = set(self.posix.nodes)
        for suffix in UPWARD:
            with self.subTest(suffix=suffix):
                for call in (unix.ensure_private_dir, unix._check_socket_ancestors, self.made):
                    self.refuses("^InsecureSocketPath: .*traversal", call, HOME + suffix)
        self.assertEqual(before, set(self.posix.nodes))

    def test_the_folders_above_are_the_same_ones_for_every_spelling(self) -> None:
        for suffix in ("", *THROUGH):
            with self.subTest(suffix=suffix), mock.patch.object(unix.os, "lstat", wraps=self.posix.lstat) as seen:
                self.posix.add(HOME, base.DIR | 0o700, base.THEIRS)  # the folder itself is no folder above it
                self.assertIsNone(base.outcome(unix._check_socket_ancestors, HOME + suffix))
                self.assertEqual(["/", "/run"], [call.args[0] for call in seen.call_args_list])


class PinnedLock(_Case):
    def test_the_lock_file_is_opened_in_the_folder_held_open_and_only_the_lock_stays_open(self) -> None:
        srv = self.made(HOME)
        self.assertIsNone(base.outcome(srv.acquire_lock))
        want = [(HOME, None), ("control.sock.lock", HOME)]
        self.assertEqual((want, [LOCK]), (self.posix.opened, list(self.posix.fds.values())))
        srv.acquire_lock()  # held already: nothing is opened again
        self.assertEqual(want, self.posix.opened)
        srv.release_lock()
        self.assertEqual({}, self.posix.fds)

    def test_a_start_that_takes_its_own_lock_takes_it_in_the_folder_it_binds_in(self) -> None:
        self.next_sock.bind = lambda path: self.posix.add(path, base.SOCKET | 0o755)
        srv = self.made(HOME)
        srv._accept_loop = lambda _selector: None
        self.addCleanup(srv.close)
        self.assertIsNone(base.outcome(srv.start))
        self.assertEqual([(HOME, None), ("control.sock.lock", HOME)], self.posix.opened)
        self.assertEqual([LOCK], list(self.posix.fds.values()))

    def test_a_lock_another_server_holds_leaves_nothing_open(self) -> None:
        for begin in ("acquire_lock", "start"):
            with self.subTest(begin=begin), mock.patch.object(unix.fcntl, "flock", side_effect=BlockingIOError):
                srv = self.made(HOME)
                self.refuses("^InsecureSocketPath: .*control.sock.lock is held", getattr(srv, begin))
                self.assertEqual((None, {}), (srv._lock_fd, self.posix.fds))

    def test_a_host_that_does_not_say_what_takes_dir_fd_opens_the_lock_by_its_path(self) -> None:
        bare = SimpleNamespace(open=mock.Mock(return_value=7), path=posixpath)  # no supports_dir_fd at all
        with mock.patch.object(lifecycle, "os", bare):
            self.assertEqual(7, lifecycle.open_lock_file(LOCK, 2, 5))
        bare.open.assert_called_once_with(LOCK, 2, 0o600)


class BoundedRefusals(_Case):
    def test_only_the_newest_refusals_are_kept_and_all_are_counted(self) -> None:
        srv = self.server(max_refused_history=64)
        self.assertEqual(([], 0), (srv.refused, srv.refused_count))
        for uid in range(1000, 1500):
            self.take(srv, base._Sock(uid=uid))
        want = [f"peer uid {uid} is not {base.OURS}" for uid in range(1436, 1500)]
        self.assertEqual((64, 500, want), (len(srv.refused), srv.refused_count, srv.refused))
        srv.refused.clear()  # a reader's own copy
        self.assertEqual(want, srv.refused)

    def test_the_default_bound_is_4096_and_a_bound_that_does_not_hold_is_refused(self) -> None:
        srv = self.server()
        for number in range(5000):
            srv._refuse(str(number))
        self.assertEqual((4096, "904", 5000), (len(srv.refused), srv.refused[0], srv.refused_count))
        for bad in (0, -1, True, 1.5, None, "64"):
            self.refuses("^ValueError: max_refused_history", self.server, max_refused_history=bad)

    def test_reasons_from_a_generator_are_counted_and_ones_that_raise_change_nothing(self) -> None:
        srv = self.server(max_refused_history=2)
        srv.refused = (str(number) for number in range(3))
        self.assertEqual((["1", "2"], 3), (srv.refused, srv.refused_count))

        def failing():
            yield "lost"
            raise OSError("no more reasons")

        for bad, error in ((failing(), OSError), (None, TypeError)):
            with self.subTest(error=error.__name__):
                with self.assertRaises(error):
                    srv.refused = bad
                self.assertEqual((["1", "2"], 3), (srv.refused, srv.refused_count))
        srv._refuse("next")
        self.assertEqual((["2", "next"], 4), (srv.refused, srv.refused_count))

    def test_readers_beside_refusers_see_whole_ordered_snapshots(self) -> None:
        srv, writers, each = self.server(max_refused_history=64), 4, 500
        done, wrong = threading.Event(), []

        def write(writer) -> None:
            for number in range(each):
                srv._refuse(f"{writer}:{number}")

        def read() -> None:
            while True:
                last = done.is_set()
                kept, seen = srv.refused, {}
                for reason in kept:
                    writer, number = map(int, reason.split(":"))
                    if seen.get(writer, number - 1) != number - 1:
                        wrong.append(reason)
                    seen[writer] = number
                if len(kept) > 64:
                    wrong.append(len(kept))
                if last:
                    return

        def write_all() -> None:
            try:
                self.assertEqual([None] * writers, base.together(*[lambda w=w: write(w) for w in range(writers)]))
            finally:
                done.set()

        self.assertEqual([None] * 3, base.together(write_all, read, read))
        self.assertEqual(([], 64, writers * each), (wrong, len(srv.refused), srv.refused_count))

    def test_a_large_first_request_is_held_to_the_servers_own_limit(self) -> None:
        big = {"pad": "x" * (framing.MAX_FRAME_BYTES + 1)}
        for limit, want in ((2 * framing.MAX_FRAME_BYTES, base.PONG),
                            (framing.MAX_FRAME_BYTES, {"code": "bad_frame", "detail": "frame_too_large"})):
            srv = self.server(max_frame_bytes=limit)
            sock = self.take(srv, base._Sock(base.wire(big), b""))
            self.settle(srv)
            self.assertEqual(([want], 1), (sock.frames(), sock.closed))


class RefusalBoundOnAnyHost(unittest.TestCase):
    def test_a_bound_that_does_not_hold_is_refused_before_the_platform_is(self) -> None:
        home = os.path.abspath(HOME)  # absolute on Windows too
        unsupported = mock.Mock(side_effect=PlatformNotSupported("platform_unsupported"))
        with mock.patch.object(unix, "require_unix_transport", unsupported):
            for bad in (0, -1, True):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "^max_refused_history"):
                    unix.UnixControlServer(home, mock.Mock(), max_refused_history=bad)
            unsupported.assert_not_called()
            with self.assertRaises(PlatformNotSupported):  # a bound that holds goes on to the platform check
                unix.UnixControlServer(home, mock.Mock(), max_refused_history=1)


@unittest.skipUnless(REAL_POSIX, "a real file system with links and dir_fd")
class RealFolders(unittest.TestCase):
    def setUp(self) -> None:
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="s1w2-", dir="/tmp"))  # short sun_path
        self.addCleanup(shutil.rmtree, self.base, True)
        self.run, self.held, self.victim = (os.path.join(self.base, name) for name in ("run", "held", "victim"))
        os.mkdir(self.victim, 0o700)

    def swap(self) -> None:
        """The checked folder moves away, and a link to another folder of ours takes its name."""
        os.rename(self.run, self.held)
        os.symlink(self.victim, self.run)

    def test_a_linked_folder_is_refused_however_it_is_spelled(self) -> None:
        os.symlink(self.victim, self.run)
        for suffix in ("", *THROUGH):
            with self.subTest(suffix=suffix):
                with self.assertRaises(InsecureSocketPath):
                    unix.ensure_private_dir(self.run + suffix)
                srv = unix.UnixControlServer(self.run + suffix, mock.Mock())
                self.addCleanup(srv.close)
                for begin in (srv.acquire_lock, srv.start):
                    with self.assertRaises(InsecureSocketPath):
                        begin()
        self.assertEqual([], os.listdir(self.victim))

    def test_a_folder_swapped_after_it_was_checked_does_not_move_the_lock(self) -> None:
        for begin in ("acquire_lock", "start"):
            with self.subTest(begin=begin):
                srv, real = unix.UnixControlServer(self.run, mock.Mock()), os.open
                self.addCleanup(srv.close)

                def swapping(path, *args, real=real, **kwargs):
                    if str(path).endswith(".lock"):
                        self.swap()
                    return real(path, *args, **kwargs)

                with mock.patch.multiple(os, open=swapping, supports_dir_fd=os.supports_dir_fd | {swapping}):
                    if begin == "start":  # the bind that follows is refused by the check after it
                        with self.assertRaises(InsecureSocketPath):
                            srv.start()
                    else:
                        srv.acquire_lock()
                self.assertNotIn("control.sock.lock", os.listdir(self.victim))
                self.assertEqual(["control.sock.lock"], os.listdir(self.held))
                os.unlink(self.run)
                shutil.rmtree(self.held)
                shutil.rmtree(self.victim)
                os.mkdir(self.victim, 0o700)


if __name__ == "__main__":
    unittest.main()
