"""Offline regression tests for VFS and local control transport hardening."""

import contextlib
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from recursion_core.control_transport.framing import encode_frame
from recursion_core.control_transport.handlers import Connection, with_ping_health
from recursion_core.control_transport.peercred import PeerCred
from recursion_core.daemon import _local_endpoint as endpoint
from recursion_core.daemon import _local_transport as local
from recursion_core.vfs import capture, escalate, ops, overlay

_NATIVE_WIN32 = endpoint.is_native_win32()
_POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid") and endpoint.fcntl is not None
_HAS_REAL_OS_LOCK = _NATIVE_WIN32 or _POSIX_HOST
_LOCK_SKIP_REASON = "requires native Win32 or POSIX OS lock backend"


class _LockProbe:
    """Let a competing call reach the lock (or finish without it) before resuming."""

    def __init__(self, lock):
        self.lock = lock
        self.reached = threading.Event()

    def __enter__(self):
        if not self.lock.acquire(blocking=False):
            self.reached.set()
            self.lock.acquire()
        return self

    def __exit__(self, *exc):
        self.lock.release()

    def race(self, pool, action):
        future = pool.submit(action)
        future.add_done_callback(lambda _: self.reached.set())
        if not self.reached.wait(5):
            raise AssertionError("competing call did not reach the lock")
        return future


def _mount(files):
    return overlay.Mount(capture.snapshot_from_files(files))


class VfsHardeningTests(unittest.TestCase):
    def test_c01_unterminated_line_must_be_last(self):
        header = b"--- a/f\n+++ b/f\n"
        marker = b"\\ No newline at end of file\n"
        cases = (
            (b"a\n", b"@@ -1 +1,2 @@\n-a\n+x\n" + marker + b"+y\n"),
            (b"a\nb\n", b"@@ -1 +1 @@\n-a\n+x\n" + marker),
            (b"a\n", b"@@ -1 +1 @@\n-a\n+x\n" + marker + b"@@ -1,0 +2 @@\n+y\n"),
            (b"a", b"@@ -1,0 +2 @@\n+y\n"),
        )
        for data, body in cases:
            with self.subTest(data=data, body=body):
                branch = _mount({"/f": data}).main
                before = branch.head
                with self.assertRaises(overlay.VfsError) as caught:
                    ops.apply_patch(branch, header + body, expected_generation=0)
                self.assertIn(caught.exception.code, ("bad_patch", "context_mismatch"))
                self.assertIs(branch.head, before)
        branch = _mount({"/f": b"a"}).main
        patch = header + b"@@ -1 +1,2 @@\n-a\n" + marker + b"+x\n+y\n" + marker
        ops.apply_patch(branch, patch, expected_generation=0)
        self.assertEqual(ops.cat(branch, "/f"), b"x\ny")

    def test_c14_oversized_hunk_integers(self):
        for index in range(4):
            with self.subTest(index=index):
                fields = [b"1"] * 4
                fields[index] = b"0" * 5000 + b"1"
                patch = b"--- a/f\n+++ b/f\n@@ -%s,%s +%s,%s @@\n-a\n+b\n" % tuple(fields)
                with self.assertRaises(overlay.VfsError) as caught:
                    ops.parse_patch(patch)
                self.assertEqual(caught.exception.code, "bad_patch")

    def test_c04_failed_import_leaves_no_branch(self):
        mount = _mount({"/a": b"file"})
        before = mount.main.head
        with self.assertRaises(overlay.VfsError):
            escalate.import_result(mount, mount.main, {"/a/b": b"bad"})
        self.assertEqual(mount._branches, {0: mount.main})
        self.assertIs(mount.main.head, before)

    def test_c04_branch_lookup_during_initial_commit(self):
        mount = _mount({})
        mount._id_lock = probe = _LockProbe(mount._id_lock)
        commit = overlay.Branch.commit
        observed = None

        def pause(child, changes, expected_generation):
            nonlocal observed
            observed = probe.race(pool, lambda: mount.branch(child.id).view())
            return commit(child, changes, expected_generation)

        with ThreadPoolExecutor(max_workers=1) as pool, mock.patch.object(overlay.Branch, "commit", pause):
            child = escalate.import_result(mount, mount.main, {"/out": b"done"})
            view = observed.result(timeout=5)
        self.assertEqual((view.generation, child.generation), (1, 1))
        self.assertEqual(view.lookup("/out").data, b"done")
        self.assertIs(mount.branch(child.id), child)
        self.assertEqual(mount.main.generation, 0)

    def test_c06_file_directory_conflicts_and_unbounded_memory_snapshot(self):
        for files in ({"/": b"x"}, {"/a": b"x", "/a/b": b"y"}, {"/a/b/c": b"y", "/a": b"x"}):
            with self.subTest(files=files), self.assertRaises(capture.CaptureRefused):
                capture.snapshot_from_files(files)
        files = {"/f%d" % i: b"" for i in range(capture.MAX_FILES + 1)}
        self.assertEqual(len(capture.snapshot_from_files(files).files), len(files))

    def test_c08_rejected_batch_never_interns_earlier_writes(self):
        mount = _mount({"/old": b"old", "/z": b"file"})
        before, count = mount.main.head, len(mount._blobs)
        for conflict in ("/a/b", "/z/b"):
            with self.subTest(conflict=conflict), mock.patch.object(mount, "intern", wraps=mount.intern) as intern:
                with self.assertRaises(overlay.VfsError) as caught:
                    mount.main.commit({"/old": None, "/a": b"unreachable", conflict: b"more"}, 0)
                self.assertEqual(caught.exception.code, "not_a_directory")
                intern.assert_not_called()
                self.assertEqual(len(mount._blobs), count)
                self.assertIs(mount.main.head, before)
        mount.main.commit({"/a": b"ok", "/b": b"ok"}, 0)
        view = mount.main.view()
        self.assertIs(view.lookup("/a"), view.lookup("/b"))
        self.assertEqual(view.lookup("/a").data, b"ok")

    def test_c13_batch_limit_stops_at_first_excess_item(self):
        def changes():
            for i in range(overlay.MAX_BATCH + 1):
                yield ("/f%d" % i, b"")
            self.fail("read past MAX_BATCH + 1")

        branch = _mount({}).main
        with self.assertRaises(overlay.VfsError) as caught:
            branch.commit(changes(), 0)
        self.assertEqual(caught.exception.code, "batch_too_large")
        self.assertEqual(branch.generation, 0)

    def test_c12_record_size_boundary_matches_decoder(self):
        plan = dict(verb="run", executable="wasm", native_code=False, needs_gpu=False, memory_mib=64,
                    network="none", privileged=False, escape=False, scan_bytes=0, files=0)
        record = escalate.build_record(_mount({}).main, plan, grants=["apply_patch"], expected_writes=["/a"])
        encoded = escalate.encode_record(record)
        with mock.patch.object(escalate, "MAX_RECORD_BYTES", len(encoded)):
            self.assertEqual(escalate.decode_record(escalate.encode_record(record)), record)
            record["expected_writes"] = ["/ab"]
            with self.assertRaises(escalate.RecordRefused) as caught:
                escalate.encode_record(record)
            self.assertEqual(caught.exception.code, "bad_record")


@unittest.skipUnless(_HAS_REAL_OS_LOCK, _LOCK_SKIP_REASON)
class ServerStartupTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.server = local._LoopbackAuthServer(os.path.join(tmp, "rt"), with_ping_health())
        self.addCleanup(self.server.close)

    def assert_stopped(self, *, prelocked=False):
        server = self.server
        self.assertIsNone(server.address)
        self.assertIsNone(server._thread)
        self.assertEqual((server._sock, server._wake_r, server._wake_w), (None, None, None))
        self.assertEqual((server._token_bytes, server._endpoint_identity, server._wake_users), (b"", None, 0))
        self.assertFalse(os.path.exists(server.path))
        self.assertEqual(server._has_lock_locked(), prelocked)

    @contextlib.contextmanager
    def fake_listener(self):
        listener, reader, writer = mock.Mock(), mock.Mock(), mock.Mock()
        listener.getsockname.return_value = ("127.0.0.1", 12345)
        with (
            mock.patch.object(local.socket, "socket", return_value=listener),
            mock.patch.object(local.socket, "socketpair", return_value=(reader, writer)),
            mock.patch.object(local.selectors, "DefaultSelector") as factory,
        ):
            yield factory
        for sock in (listener, reader, writer):
            sock.close.assert_called_once_with()

    def test_c02_selector_setup_fails_synchronously_and_rolls_back(self):
        for stage in ("create", "listener", "wake"):
            with self.subTest(stage=stage), self.fake_listener() as factory:
                error = OSError("selector unavailable")
                selector = factory.return_value
                if stage == "create":
                    factory.side_effect = error
                else:
                    selector.register.side_effect = [error] if stage == "listener" else [None, error]
                with mock.patch.object(threading.Thread, "start") as start, self.assertRaises(OSError) as caught:
                    self.server.start()
                self.assertIs(caught.exception, error)
                start.assert_not_called()
                if stage != "create":
                    selector.close.assert_called_once_with()
                self.assert_stopped()

    def test_c03_socket_creation_failure_releases_only_new_lock(self):
        for prelocked in (False, True):
            with self.subTest(prelocked=prelocked):
                if prelocked:
                    self.server.acquire_lock()
                with mock.patch.object(local.socket, "socket", side_effect=OSError("no socket")):
                    with self.assertRaisesRegex(OSError, "no socket"):
                        self.server.start()
                self.assert_stopped(prelocked=prelocked)

    def test_c03_thread_failure_removes_publication_and_allows_retry(self):
        for stage in ("construct", "start"):
            for prelocked in (False, True):
                with self.subTest(stage=stage, prelocked=prelocked), self.fake_listener() as factory:
                    if prelocked:
                        self.server.acquire_lock()
                    locks = self.server._posix_lock_fd, self.server._win32_lock

                    def fail(*args, **kwargs):
                        self.assertTrue(os.path.isfile(self.server.path))
                        raise RuntimeError("thread unavailable")

                    with mock.patch.object(threading, "Thread") as thread:
                        target = thread if stage == "construct" else thread.return_value.start
                        target.side_effect = fail
                        with self.assertRaisesRegex(RuntimeError, "thread unavailable"):
                            self.server.start()
                    factory.return_value.close.assert_called_once_with()
                    self.assert_stopped(prelocked=prelocked)
                    self.assertEqual((self.server._posix_lock_fd, self.server._win32_lock), locks)
                    self.server.release_lock()
        self.server.start()
        self.assertIsNotNone(self.server.address)
        self.server.close()
        self.assert_stopped()

    def test_c03_interrupted_start_after_thread_creation(self):
        started = []
        real_start = threading.Thread.start

        def interrupt(thread):
            real_start(thread)
            started.append(thread)
            raise InterruptedError("startup interrupted")

        with mock.patch.object(threading.Thread, "start", interrupt):
            with self.assertRaisesRegex(InterruptedError, "startup interrupted"):
                self.server.start()
        started[0].join(timeout=5)
        self.assertFalse(started[0].is_alive())
        self.assert_stopped()

    def test_c05_close_races_accept_thread_start(self):
        server = self.server
        server._lock = probe = _LockProbe(server._lock)
        closing = None

        class PausedThread(threading.Thread):
            def start(self):
                nonlocal closing
                closing = probe.race(pool, server.close)
                if server._stop.is_set():
                    raise AssertionError("close signaled before startup completed")
                super().start()

        with ThreadPoolExecutor(max_workers=1) as pool, mock.patch.object(local, "threading", wraps=threading) as mod:
            mod.Thread = PausedThread
            server.start()
            closing.result(timeout=5)
        self.assert_stopped()
        with self.assertRaises(RuntimeError):
            server.start()


class LocalControlTests(unittest.TestCase):
    def test_c07_short_first_write_spends_the_original_request_budget(self):
        for delay in (0.75, 1.0):
            with self.subTest(delay=delay):
                now = [10.0]
                sock = mock.Mock()
                client = object.__new__(local.LocalControlClient)
                client._unix, client._sock, client._lock = None, sock, threading.Lock()
                client._timeout_s, client._max_frame_bytes = 1.0, 4096
                client._sock_timeout_dirty = False
                client._rbuf = bytearray()
                message = {"op": "ping"}
                frame = encode_frame(message)
                reply = {"ok": True, "op": "pong"}

                def send(data):
                    if len(data) == len(frame):
                        now[0] += delay
                        return 1
                    self.assertEqual(bytes(data), frame[1:])
                    self.assertEqual(sock.settimeout.call_args, mock.call(0.25))
                    now[0] += 0.125
                    return len(data)

                sock.send.side_effect = send
                sock.recv.return_value = encode_frame(reply)
                with mock.patch.object(local.time, "monotonic", side_effect=lambda: now[0]):
                    if delay == 1.0:
                        with self.assertRaises(TimeoutError):
                            client._request_encoded(message, frame, track_first=True)
                        sock.send.assert_called_once_with(frame)
                        sock.recv.assert_not_called()
                        sock.close.assert_called_once_with()
                    else:
                        self.assertEqual(client._request_encoded(message, frame, track_first=True), reply)
                        self.assertEqual(sock.settimeout.call_args, mock.call(0.125))
                        self.assertEqual(sock.send.call_count, 2)

    def test_c11_random_failure_precedes_directory_acquisition(self):
        for platform in ("posix", "win32"):
            write = getattr(endpoint, platform + "_write_endpoint")
            with (
                self.subTest(platform=platform),
                mock.patch.object(endpoint, platform + "_open_verified_dir") as open_dir,
                mock.patch.object(endpoint.os, "urandom", side_effect=OSError("entropy unavailable")),
            ):
                with self.assertRaisesRegex(OSError, "entropy unavailable"):
                    write(os.getcwd(), "endpoint", b"data")
                open_dir.assert_not_called()

    def test_c15_health_uses_connection_transport(self):
        handle = with_ping_health()
        for state, expected in (({}, "unix"), ({"transport": 1}, "unix"), ({"transport": "unix"}, "unix"),
                                ({"transport": "loopback_auth"}, "loopback_auth")):
            with self.subTest(state=state):
                conn = Connection(conn_id=1, peer=PeerCred(pid=None, uid=0, gid=None), state=state)
                reply = handle({"op": "health"}, conn)
                self.assertEqual(reply["transport"], expected)
                self.assertEqual(handle({"op": "ping"}, conn), {"ok": True, "op": "pong"})


if __name__ == "__main__":
    unittest.main()
