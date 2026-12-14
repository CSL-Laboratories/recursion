"""F-04 and F-06: a paired peer's doomed Stop never holds a reserved slot; the socket folder is checked and pinned.

* F-04a: a paired peer's Stop that needs a reserved slot is held to the peer's share BEFORE it takes the slot, so a
  peer over its share never holds a slot a Stop from this machine needs.
* F-04b: any failure while ``_dispatch`` hands a connection to its worker (``MemoryError`` included) gives back the
  slot and forgets the socket.
* F-06: every folder above the socket folder is root's or ours and, if others may write it, sticky; the bind, the
  chmod and the stale-socket unlink act through the checked folder held open, never through a path swapped since.
"""
import errno
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import recursion_core.control_transport as ct
from recursion_core.control_transport import unix
from recursion_core.control_transport.framing import read_frame
from recursion_core.control_transport.unix import InsecureSocketPath, PeerCred, UnixControlServer

LINUX = sys.platform.startswith("linux")


class _Case(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="rt4a-", dir="/tmp" if os.path.isdir("/tmp") else None)  # short sun_path
        self.addCleanup(shutil.rmtree, self.base, True)
        self.sock_dir = os.path.join(self.base, "run")
        self.release = threading.Event()
        self.addCleanup(self.release.set)

    def handler(self, message, conn=None):
        if message.get("op") == "stop" and message.get("peer") == "k1":
            self.release.wait(10)  # the first peer Stop holds its reserved slot until the test lets it go
        if message.get("op") == "stop":
            return {"ok": True, "op": "stop", "run_id": message.get("run_id"), "state": "stop_requested"}
        return ct.handlers.unknown_op(message)

    def server(self):
        srv = UnixControlServer(self.sock_dir, ct.with_ping_health(self.handler), max_connections=1,
                                priority=lambda r: r.get("op") == "stop", reserved_connections=2,
                                reserved_local=1, reserved_per_peer=1, peer_of=lambda r: r.get("peer"))
        srv.start()
        self.addCleanup(srv.close)
        self.addCleanup(self.release.set)  # cleanups run last first: held workers go before close() joins them
        return srv

    def dispatch(self, srv, request):
        """Hand ``request`` to ``_dispatch`` as the reading stage would; the client end of the pair."""
        mine, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(mine.close)
        staged = unix._Staged(1, theirs, PeerCred(os.getpid(), os.geteuid(), os.getegid()), time.monotonic() + 5)
        srv._dispatch(staged, request, priority=srv._is_priority(request))
        return mine

    @staticmethod
    def free(semaphore):
        if semaphore.acquire(blocking=False):
            semaphore.release()
            return True
        return False


@unittest.skipUnless(LINUX, "the AF_UNIX transport with peer credentials is Linux's")
class StopReserveTests(_Case):
    def test_a_paired_peers_doomed_stop_holds_no_reserved_slot(self):
        srv = self.server()
        self.assertTrue(srv._slots.acquire(blocking=False))  # the one ordinary slot is taken
        self.addCleanup(srv._slots.release)
        served = []
        real = srv._serve

        def watched(conn, connection, slots, first=None, **kwargs):
            served.append((first.get("run_id"), self.free(srv._reserved)))  # a reserved permit left at worker start?
            return real(conn, connection, slots, first, **kwargs)

        srv._serve = watched
        self.dispatch(srv, {"op": "stop", "peer": "k1", "run_id": "r1"})  # holds k1's share and a reserved slot
        self.assertTrue(unix_wait(lambda: len(served) == 1))
        second = self.dispatch(srv, {"op": "stop", "peer": "k1", "run_id": "r2"})
        second.settimeout(5)
        refusal = read_frame(second, max_bytes=1 << 16)
        self.assertEqual(refusal["error"]["reason"], unix.SHARE_REASONS[0], refusal)
        self.assertEqual([run for run, _ in served], ["r1"], "the doomed Stop got a worker and a reserved slot")
        self.assertTrue(self.free(srv._reserved), "a Stop from this machine has no reserved slot left")

    def test_a_local_stop_is_served_while_a_peer_is_over_its_share(self):
        srv = self.server()
        self.assertTrue(srv._slots.acquire(blocking=False))
        self.addCleanup(srv._slots.release)
        held = threading.Event()
        real = srv._serve

        def slow(conn, connection, slots, first=None, **kwargs):
            if first.get("peer") == "k2":  # a worker that has not reached its share check yet
                held.set()
                self.release.wait(10)
            return real(conn, connection, slots, first, **kwargs)

        srv._serve = slow
        self.dispatch(srv, {"op": "stop", "peer": "k1", "run_id": "r1"})  # the peers' one reserved slot
        self.dispatch(srv, {"op": "stop", "peer": "k2", "run_id": "r2"})  # over the peers' shares
        local = self.dispatch(srv, {"op": "stop", "run_id": "r3"})  # this machine's Stop
        local.settimeout(5)
        answer = read_frame(local, max_bytes=1 << 16)
        self.assertEqual(answer.get("state"), "stop_requested", answer)
        self.assertFalse(held.is_set(), "a peer over its share got a worker on a reserved slot")

    def test_a_worker_start_that_raises_memoryerror_frees_its_slot(self):
        srv = self.server()
        mine, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(mine.close)
        staged = unix._Staged(1, theirs, PeerCred(os.getpid(), os.geteuid(), os.getegid()), time.monotonic() + 5)
        with mock.patch.object(unix.threading.Thread, "start", side_effect=MemoryError):
            with self.assertRaises(MemoryError):
                srv._dispatch(staged, {"op": "ping"}, priority=False)
        self.assertTrue(self.free(srv._slots), "the slot leaked")
        self.assertEqual(srv._conns, set())
        self.assertEqual(theirs.fileno(), -1, "the socket was left open")


def unix_wait(predicate, timeout_s=5.0):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


@unittest.skipUnless(LINUX and os.geteuid() != 0, "Linux file modes and a non-root uid")
class PinnedSocketFolderTests(_Case):
    def test_a_parent_writable_by_others_without_sticky_is_refused(self):
        open_dir = os.path.join(self.base, "open")
        os.mkdir(open_dir)
        os.chmod(open_dir, 0o777)
        sock_dir = os.path.join(open_dir, "sock")
        with self.assertRaises(InsecureSocketPath):
            UnixControlServer(sock_dir, ct.with_ping_health(self.handler)).start()
        self.assertFalse(os.path.lexists(sock_dir))

    def test_a_socket_dir_swapped_after_the_check_is_never_chmodded_through(self):
        srv = UnixControlServer(self.sock_dir, ct.with_ping_health(self.handler))
        self.addCleanup(srv.close)
        real_bind = socket.socket.bind
        moved = self.sock_dir + ".held"

        def swapped_bind(sock, address):
            if address == srv._path:
                os.rename(self.sock_dir, moved)  # the checked folder moves away; a fresh 0700 one takes its name
                os.mkdir(self.sock_dir, 0o700)
            return real_bind(sock, address)

        with mock.patch.object(socket.socket, "bind", swapped_bind):
            with self.assertRaises(InsecureSocketPath):
                srv.start()
        self.assertFalse(os.path.lexists(os.path.join(moved, unix.DEFAULT_SOCKET_NAME)))

    def test_a_stale_socket_replaced_during_its_probe_is_not_unlinked(self):
        os.mkdir(self.sock_dir, 0o700)
        path = os.path.join(self.sock_dir, unix.DEFAULT_SOCKET_NAME)
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale.bind(path)
        stale.close()  # a socket file nobody listens on
        replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(replacement.close)
        aside = os.path.join(self.sock_dir, "aside.sock")
        replacement.bind(aside)  # made while the stale one still exists: another inode, whatever the file system reuses
        expected = os.lstat(aside).st_ino
        real_connect = socket.socket.connect

        def replacing_connect(sock, address):
            if address == path:
                os.rename(aside, path)  # another socket inode takes the name while the probe runs
                raise ConnectionRefusedError(errno.ECONNREFUSED, "refused")
            return real_connect(sock, address)

        srv = UnixControlServer(self.sock_dir, ct.with_ping_health(self.handler))
        self.addCleanup(srv.close)
        with mock.patch.object(socket.socket, "connect", replacing_connect):
            with self.assertRaises(InsecureSocketPath):
                srv.start()
        self.assertEqual(os.lstat(path).st_ino, expected)  # the other socket is still there, not unlinked


    def test_an_owner_only_dir_through_symlink_and_dotdot_starts_cleanly(self):
        # Lexical abspath collapses link/.. to self.base/realdir (absent), whereas kernel
        # path resolution resolves .. relative to link's target (self.base/a/b/c/.. == self.base/a/b).
        real_parent = os.path.join(self.base, "a", "b")
        real_sub = os.path.join(real_parent, "c")
        real_dir = os.path.join(real_parent, "realdir")
        sock_real = os.path.join(real_dir, "sock")
        os.makedirs(real_sub, mode=0o700)
        os.mkdir(real_dir, 0o700)
        os.mkdir(sock_real, 0o700)
        link = os.path.join(self.base, "link")
        os.symlink(real_sub, link)
        via_link = os.path.join(link, "..", "realdir", "sock")
        self.assertFalse(os.path.lexists(os.path.join(self.base, "realdir")))
        srv = UnixControlServer(via_link, ct.with_ping_health(self.handler))
        self.addCleanup(srv.close)
        srv.start()
        self.assertTrue(os.path.exists(srv.path))

    def test_a_writable_parent_reached_through_symlink_and_dotdot_is_refused(self):
        # Lexical abspath collapses link/.. to self.base (0700), hiding bad_parent (0777).
        bad_parent = os.path.join(self.base, "bad_parent")
        os.mkdir(bad_parent)
        os.chmod(bad_parent, 0o777)
        sub = os.path.join(bad_parent, "sub")
        sock_real = os.path.join(bad_parent, "sock")
        os.mkdir(sub, 0o700)
        os.mkdir(sock_real, 0o700)
        link = os.path.join(self.base, "link_bad")
        os.symlink(sub, link)
        via_link = os.path.join(link, "..", "sock")
        with self.assertRaises(InsecureSocketPath):
            UnixControlServer(via_link, ct.with_ping_health(self.handler)).start()

    def test_a_writable_dir_reached_through_symlink_and_dotdot_is_refused(self):
        real_parent = os.path.join(self.base, "p")
        real_sub = os.path.join(real_parent, "sub")
        bad_dir = os.path.join(real_parent, "bad_dir")
        os.makedirs(real_sub, mode=0o700)
        os.mkdir(bad_dir)
        os.chmod(bad_dir, 0o777)
        link = os.path.join(self.base, "link_dir")
        os.symlink(real_sub, link)
        via_link = os.path.join(link, "..", "bad_dir")
        with self.assertRaises(InsecureSocketPath):
            UnixControlServer(via_link, ct.with_ping_health(self.handler)).start()

if __name__ == "__main__":
    unittest.main()
