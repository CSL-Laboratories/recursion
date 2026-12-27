"""Hardening regression tests for remote relay, relay_store, and ssh_transport."""

from __future__ import annotations

import errno
import io
import os
import queue
import subprocess
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.remote import codec, relay, relay_store, ssh_transport
from recursion_core.remote.relay import Relay
from recursion_core.remote.ssh_transport import (
    HostKeyNotPinned,
    RelayDeliveryUnknown,
    SshRelayClient,
    pinned_fingerprints,
)
from recursion_core.remote.tests import support, test_ssh_transport as pipes

POSIX = os.name != "nt" and hasattr(os, "geteuid")


class _FakeFcntl:
    LOCK_EX = 2
    LOCK_SH = 1
    LOCK_UN = 8

    @staticmethod
    def flock(_fd, _op) -> None:
        return None


class RelayRelayedForTests(unittest.TestCase):
    def test_client_supplied_relayed_for_is_refused_before_rights_and_forward(self) -> None:
        r = object.__new__(Relay)
        r.rights = frozenset({"read", "run.stop"})
        noted: list[dict] = []
        r._note = noted.append
        forwarded: list[dict] = []
        r._forward = lambda req: (forwarded.append(req) or {"ok": True}, True)

        for value in ("label-x", "bad key!", None, 1):
            with self.subTest(relayed_for=value):
                req = {"op": "control", "method": "run.status", "params": {}, "id": 7, "relayed_for": value}
                reply, delivered = r._handle(req)
                self.assertFalse(delivered)
                self.assertEqual(reply["error"]["code"], "bad_frame")
                self.assertEqual(reply["error"]["layer"], codec.RELAY_LAYER)
                self.assertEqual(reply["error"]["detail"], "relayed_for_reserved")
                self.assertIs(reply["error"]["delivered"], False)
                self.assertEqual(reply["id"], 7)
        self.assertEqual(forwarded, [])
        self.assertEqual(len(noted), 4)
        self.assertTrue(all(n == {"refused": "bad_frame", "member": "relayed_for"} for n in noted))

        ok_req = {"op": "control", "method": "run.status", "params": {}, "id": 8}
        ok_reply, ok_delivered = r._handle(ok_req)
        self.assertTrue(ok_delivered)
        self.assertEqual(ok_reply, {"ok": True})
        self.assertEqual(forwarded, [ok_req])

    @unittest.skipUnless(POSIX, "Relay socket integration requires POSIX AF_UNIX")
    def test_posix_relay_refuses_relayed_for_and_forwards_clean_frame(self) -> None:
        daemon = support.SocketDaemon(self)
        r = Relay(environ=daemon.environ, max_frames=None, record_max=0)
        for value in ("label-x", "bad key!", None, 1):
            with self.subTest(relayed_for=value):
                reply = r.handle({"op": "control", "method": "run.status", "params": {}, "id": 7,
                                  "relayed_for": value})
                self.assertEqual(reply["error"]["code"], "bad_frame")
                self.assertEqual(reply["error"]["layer"], codec.RELAY_LAYER)
                self.assertEqual(reply["error"]["detail"], "relayed_for_reserved")
                self.assertIs(reply["error"]["delivered"], False)
                self.assertEqual(reply["id"], 7)
        self.assertEqual(daemon.seen, [])

        clean = {"op": "control", "method": "run.status", "params": {}, "id": 9}
        reply = r.handle(clean)
        self.assertTrue(reply.get("ok"))
        self.assertEqual(daemon.seen, [clean])


class RelayStoreDurabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = support.scratch_dir(self)

    def _with_lock_stub(self):
        if relay_store.fcntl is not None:
            return mock.patch.object(relay_store, "fcntl", relay_store.fcntl)
        return mock.patch.object(relay_store, "fcntl", _FakeFcntl())

    def test_failed_append_truncates_partial_write_in_both_modes(self) -> None:
        for max_entries in (None, 5):
            with self.subTest(max_entries=max_entries):
                sub = os.path.join(self.folder, f"rec_{max_entries}")
                os.makedirs(sub, exist_ok=True)
                with self._with_lock_stub():
                    rec = relay_store.RefusalRecord(sub, max_entries)
                    rec.add({"n": 1})
                    path = Path(sub) / relay_store.RECORD_FILE
                    before = path.read_bytes()

                    def partial_fail(fd: int, data: bytes) -> None:
                        os.write(fd, data[:5])
                        raise OSError(errno.ENOSPC, "No space left on device")

                    with mock.patch.object(relay_store, "_write_at_end", partial_fail):
                        with self.assertRaises(OSError) as caught:
                            rec.add({"n": 2})
                    self.assertEqual(caught.exception.errno, errno.ENOSPC)
                    self.assertEqual(path.read_bytes(), before)

                    rec.add({"n": 3})
                    self.assertEqual(relay_store.read_refusals(sub), [{"n": 1}, {"n": 3}])

    def test_bounded_record_drops_preexisting_incomplete_tail_fragment(self) -> None:
        sub = os.path.join(self.folder, "torn")
        os.makedirs(sub, exist_ok=True)
        path = Path(sub) / relay_store.RECORD_FILE
        path.write_bytes(b'{"n":1}\n{"torn')
        with self._with_lock_stub():
            rec = relay_store.RefusalRecord(sub, 5)
            if POSIX:
                rec.add({"n": 2})
                self.assertEqual(relay_store.read_refusals(sub), [{"n": 1}, {"n": 2}])
            else:
                written: list[bytes] = []
                with mock.patch.object(relay_store, "_replace", side_effect=lambda _p, d: written.append(d)):
                    rec.add({"n": 2})
                self.assertEqual(written, [b'{"n":1}\n{"n": 2}\n'])

    def test_unbounded_record_drops_preexisting_incomplete_tail_fragment(self) -> None:
        sub = os.path.join(self.folder, "torn_unbounded")
        os.makedirs(sub, exist_ok=True)
        path = Path(sub) / relay_store.RECORD_FILE
        path.write_bytes(b'{"n":1}\n{"torn')
        with self._with_lock_stub():
            rec = relay_store.RefusalRecord(sub, None)
            rec.add({"n": 2})
            self.assertEqual(relay_store.read_refusals(sub), [{"n": 1}, {"n": 2}])

    def test_reader_ignores_uncommitted_tail_after_failed_rollback_in_both_modes(self) -> None:
        for max_entries in (None, 5):
            for label, cut in (("json_without_newline", lambda d: d[:-1]), ("fragment", lambda d: d[:3])):
                with self.subTest(max_entries=max_entries, tail=label):
                    sub = os.path.join(self.folder, f"rb_{max_entries}_{label}")
                    os.makedirs(sub, exist_ok=True)
                    path = Path(sub) / relay_store.RECORD_FILE
                    with self._with_lock_stub():
                        rec = relay_store.RefusalRecord(sub, max_entries)
                        rec.add({"n": 1})
                        before = path.read_bytes()

                        def partial_fail(fd: int, data: bytes) -> None:
                            os.write(fd, cut(data))
                            raise OSError(errno.ENOSPC, "No space left on device")

                        with (
                            mock.patch.object(relay_store, "_write_at_end", partial_fail),
                            mock.patch.object(relay_store.os, "ftruncate", side_effect=OSError(errno.EIO, "rollback")),
                        ):
                            with self.assertRaises(OSError) as caught:
                                rec.add({"n": 2})
                        self.assertEqual(caught.exception.errno, errno.ENOSPC)
                        self.assertNotEqual(path.read_bytes(), before)  # torn tail really is on disk
                        self.assertEqual(relay_store.read_refusals(sub), [{"n": 1}])
                        if POSIX or max_entries is None:  # bounded repair uses POSIX _replace
                            rec.add({"n": 3})
                            self.assertEqual(relay_store.read_refusals(sub), [{"n": 1}, {"n": 3}])

    def test_committed_lines_split_on_lf_alone(self) -> None:
        for raw, expected in (
            (b"", ([], False)),
            (b'{"n"', ([], True)),
            (b"\n", ([b"\n"], False)),
            (b'{"n":\r0}\n', ([b'{"n":\r0}\n'], False)),
            (b'{"n":1}\r\n{"n":2}\n{"t', ([b'{"n":1}\r\n', b'{"n":2}\n'], True)),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(relay_store._committed_lines(raw), expected)

    def test_cr_inside_a_committed_record_is_json_whitespace_not_a_line_end(self) -> None:
        for mode, max_entries in (("bounded", 2), ("unbounded", None)):
            with self.subTest(mode=mode):
                sub = os.path.join(self.folder, f"cr_{mode}")
                os.makedirs(sub, exist_ok=True)
                path = Path(sub) / relay_store.RECORD_FILE
                path.write_bytes(b'{"n":\r0}\n')
                with self._with_lock_stub():
                    self.assertEqual(relay_store.read_refusals(sub), [{"n": 0}])
                    relay_store.RefusalRecord(sub, max_entries).add({"n": 2})
                    self.assertEqual(path.read_bytes(), b'{"n":\r0}\n{"n": 2}\n')
                    self.assertEqual(relay_store.read_refusals(sub), [{"n": 0}, {"n": 2}])

    def test_bounded_repair_keeps_cr_and_crlf_records_byte_for_byte(self) -> None:
        sub = os.path.join(self.folder, "cr_repair")
        os.makedirs(sub, exist_ok=True)
        path = Path(sub) / relay_store.RECORD_FILE
        path.write_bytes(b'{"n":\r0}\n{"n":1}\r\n{"torn')
        want = b'{"n":\r0}\n{"n":1}\r\n{"n": 2}\n'
        with self._with_lock_stub():
            rec = relay_store.RefusalRecord(sub, 5)
            if POSIX:
                rec.add({"n": 2})
                self.assertEqual(path.read_bytes(), want)
            else:
                written: list[bytes] = []
                with mock.patch.object(relay_store, "_replace", side_effect=lambda _p, d: written.append(d)):
                    rec.add({"n": 2})
                self.assertEqual(written, [want])

    def test_unbounded_tail_repair_scans_backwards_without_reading_full_history(self) -> None:
        sub = os.path.join(self.folder, "big_unbounded")
        os.makedirs(sub, exist_ok=True)
        path = Path(sub) / relay_store.RECORD_FILE
        path.write_bytes(b'{"n":1}\n' * 20000 + b'{"torn')  # >160 KiB history + torn tail
        read_bytes = 0
        real_read = os.read

        def counting_read(fd: int, n: int) -> bytes:
            nonlocal read_bytes
            chunk = real_read(fd, n)
            read_bytes += len(chunk)
            return chunk

        with self._with_lock_stub():
            with mock.patch.object(relay_store.os, "read", counting_read):
                relay_store.RefusalRecord(sub, None).add({"n": 2})
            self.assertLess(read_bytes, 70000)  # scanned only the final 64 KiB chunk, not >160 KiB
            self.assertTrue(path.read_bytes().endswith(b'{"n":1}\n{"n": 2}\n'))

        # Cross-chunk scan when >70 KiB has no newline at all truncates to 0 cleanly.
        sub2 = os.path.join(self.folder, "no_lf_big")
        os.makedirs(sub2, exist_ok=True)
        path2 = Path(sub2) / relay_store.RECORD_FILE
        path2.write_bytes(b"x" * 70000)
        with self._with_lock_stub():
            relay_store.RefusalRecord(sub2, None).add({"n": 9})
            self.assertEqual(relay_store.read_refusals(sub2), [{"n": 9}])

    def test_key_window_ignores_oversized_int_without_overflow_error(self) -> None:
        self.assertFalse(relay_store._finite_number(10**400))
        self.assertFalse(relay_store._finite_number(True))
        self.assertTrue(relay_store._finite_number(99.5))
        sub = os.path.join(self.folder, "win")
        os.makedirs(sub, exist_ok=True)
        with self._with_lock_stub():
            win = relay_store.KeyWindow(sub, "k1")
            Path(win.path).write_bytes(f"[{10**400}, 99.5]".encode("ascii"))
            if POSIX:
                self.assertIsNone(win.take(lambda: 100.0, 2, 10.0))
            else:
                written: list[bytes] = []
                with mock.patch.object(relay_store, "_replace", side_effect=lambda _p, d: written.append(d)):
                    self.assertIsNone(win.take(lambda: 100.0, 2, 10.0))
                self.assertEqual(written, [b"[99.5, 100.0]"])


class _ControlledStream:
    """Fake unbuffered stream that can block inside read/write and record mid-op close."""

    def __init__(self, *, initial: bytes = b"", block_on_read: bool = False, block_on_write: bool = False) -> None:
        self._buf = io.BytesIO(initial)
        self._block_on_read = block_on_read
        self._block_on_write = block_on_write
        self._first_write_done = False
        self.in_op = threading.Event()
        self.release = threading.Event()
        self.closed = False
        self.closed_during_op = False
        self._lock = threading.Lock()
        self._in_op_now = False

    def read(self, n: int = -1) -> bytes:
        chunk = self._buf.read(n)
        if chunk:
            return chunk
        if self._block_on_read:
            with self._lock:
                self._in_op_now = True
            self.in_op.set()
            try:
                self.release.wait(timeout=10.0)
            finally:
                with self._lock:
                    self._in_op_now = False
        return b""

    def write(self, data) -> int:
        if self._block_on_write and self._first_write_done:
            with self._lock:
                self._in_op_now = True
            self.in_op.set()
            try:
                self.release.wait(timeout=10.0)
            finally:
                with self._lock:
                    self._in_op_now = False
            raise BrokenPipeError("released after timeout")
        self._first_write_done = True
        return len(data)

    def flush(self) -> None:
        return None

    def close(self) -> None:
        with self._lock:
            if self._in_op_now and not self.release.is_set():
                self.closed_during_op = True
            self.closed = True


class _ControlledProc:
    def __init__(self, stdin: _ControlledStream, stdout: _ControlledStream, stderr: _ControlledStream) -> None:
        self.stdin = stdin
        self.stdout = stdout
        self.stderr = stderr
        self.returncode: int | None = None

    def wait(self, timeout: float | None = None) -> int:
        self.returncode = 0
        return 0

    def kill(self) -> None:
        self.returncode = -9


class _KillFails(pipes.PipeProc):
    """A child whose kill fails; it exits only once ``exit`` is set."""

    def __init__(self, **options) -> None:
        super().__init__(**options)
        self.exit = threading.Event()

    def kill(self) -> None:
        raise PermissionError(errno.EPERM, "kill refused")

    def wait(self, timeout=None) -> int:
        if not self.exit.wait(timeout):
            raise subprocess.TimeoutExpired("ssh", timeout)
        return super().wait()


class _KillFailsMidWrite(_KillFails):
    """A child whose kill fails and whose request write blocks until ``resume`` is set."""

    def __init__(self, **options) -> None:
        super().__init__(**options)
        self.resume, self.in_write = threading.Event(), threading.Event()

    def write(self, data):
        if not self._hello_seen:
            return super().write(data)
        self.in_write.set()
        self.resume.wait(10.0)
        raise BrokenPipeError("released by test")


class _KillFailsShortWrite(_KillFails):
    """Accepts 1 byte of the first request write after ``resume`` is set, tracking post-close writes."""

    def __init__(self, **options) -> None:
        super().__init__(**options)
        self.resume, self.in_write = threading.Event(), threading.Event()
        self.req_writes: list[int] = []

    def write(self, data):
        if not self._hello_seen:
            return super().write(data)
        self.req_writes.append(len(data))
        if len(self.req_writes) == 1:
            self.in_write.set()
            self.resume.wait(10.0)
            self._unread += bytes(data[:1])
            return 1
        return super().write(data)


def _queue_noting_reply_wait(waiting: threading.Event) -> types.SimpleNamespace:
    class Noting(queue.Queue):
        gets = 0

        def get(self, block=True, timeout=None):
            self.gets += 1
            if self.gets > 1:
                waiting.set()
            return super().get(block, timeout)

    return types.SimpleNamespace(Queue=Noting, Empty=queue.Empty, Full=queue.Full)


class _DeadlineOnceWriterIsIn:
    """Deterministic time stub: request deadline at 0.0, then times out once writer enters write()."""

    def __init__(self, entered: threading.Event) -> None:
        self.entered, self.calls = entered, 0

    def monotonic(self) -> float:
        self.calls += 1
        if self.calls == 1:
            return 0.0
        self.entered.wait(5.0)
        return 1e9


def _hello_frame() -> bytes:
    return codec.encode_frame({
        "ok": True,
        "op": codec.HELLO_OP,
        "relay": {"version": codec.RELAY_VERSION, "transport": "ssh", "key_label": "test", "client_address": None},
    })


class SshTransportHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = support.scratch_dir(self)
        self.hosts = support.write_known_hosts(self.folder, [f"far.example {pipes.TYPE} {pipes.BLOB}"])
        self.target = pipes.target_for(self.hosts)

    def test_close_does_not_close_stdout_while_reader_is_mid_read(self) -> None:
        stdin = _ControlledStream()
        stdout = _ControlledStream(initial=_hello_frame(), block_on_read=True)
        stderr = _ControlledStream()
        proc = _ControlledProc(stdin, stdout, stderr)
        client = SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        self.addCleanup(stdout.release.set)
        self.assertTrue(stdout.in_op.wait(timeout=5.0))

        started = time.monotonic()
        client.close()
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertFalse(stdout.closed_during_op)
        self.assertFalse(stdout.closed)

        stdout.release.set()
        client._reader.join(timeout=5.0)
        self.assertFalse(client._reader.is_alive())
        self.assertTrue(stdout.closed)
        self.assertTrue(stdin.closed)
        client._drain.join(timeout=5.0)
        self.assertFalse(client._drain.is_alive())
        self.assertTrue(stderr.closed)

    def test_close_does_not_close_stderr_while_drain_is_mid_read(self) -> None:
        stdin = _ControlledStream()
        stdout = _ControlledStream(initial=_hello_frame())
        stderr = _ControlledStream(block_on_read=True)
        proc = _ControlledProc(stdin, stdout, stderr)
        client = SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        self.addCleanup(stderr.release.set)
        self.assertTrue(stderr.in_op.wait(timeout=5.0))

        client.close()
        self.assertFalse(stderr.closed_during_op)
        self.assertFalse(stderr.closed)

        stderr.release.set()
        client._drain.join(timeout=5.0)
        self.assertFalse(client._drain.is_alive())
        self.assertTrue(stderr.closed)

    def test_writer_timeout_does_not_close_stdin_mid_write(self) -> None:
        stdin = _ControlledStream(block_on_write=True)
        stdout = _ControlledStream(initial=_hello_frame(), block_on_read=True)
        stderr = _ControlledStream()
        proc = _ControlledProc(stdin, stdout, stderr)
        client = SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        self.addCleanup(stdin.release.set)
        self.addCleanup(stdout.release.set)
        clock = _DeadlineOnceWriterIsIn(stdin.in_op)
        with mock.patch.object(ssh_transport, "time", clock):
            asker, outcome = self._ask_in_background(client)
            asker.join(10.0)
        self.assertFalse(asker.is_alive())
        self.assertTrue(stdin.in_op.is_set())
        self.assertEqual(clock.calls, 2)
        self.assertIsInstance(outcome[0], RelayDeliveryUnknown)
        self.assertEqual(outcome[0].detail, "request:write_unknown")
        self.assertFalse(stdin.closed_during_op)
        self.assertFalse(stdin.closed)

        stdin.release.set()
        stdout.release.set()
        deadline = time.monotonic() + 5.0
        while not stdin.closed and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(stdin.closed)
        self.assertFalse(stdin.closed_during_op)

    def _interrupt_start_of(self, name: str, ready: threading.Event):
        real_start = threading.Thread.start
        spawned: list[threading.Thread] = []

        def start(thread):
            real_start(thread)
            if thread.name == name:
                spawned.append(thread)
                self.assertTrue(ready.wait(5.0))  # running, owning its stream, inside a read/write
                raise RuntimeError("interrupted after spawn")

        return mock.patch.object(threading.Thread, "start", start), spawned

    def test_interrupted_reader_start_leaves_stdout_to_the_running_reader(self) -> None:
        stdin, stdout, stderr = _ControlledStream(), _ControlledStream(block_on_read=True), _ControlledStream()
        proc = _ControlledProc(stdin, stdout, stderr)
        self.addCleanup(stdout.release.set)
        patch, spawned = self._interrupt_start_of("remote-ssh-replies", stdout.in_op)
        with patch, self.assertRaisesRegex(RuntimeError, "after spawn"):
            SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        self.assertFalse(stdout.closed)
        self.assertTrue(stdin.closed and stderr.closed)  # never claimed: _close_locked closed them
        stdout.release.set()
        spawned[0].join(5.0)
        self.assertFalse(spawned[0].is_alive())
        self.assertTrue(stdout.closed)
        self.assertFalse(stdout.closed_during_op)

    def test_interrupted_drain_start_leaves_stderr_to_the_running_drain(self) -> None:
        stdin, stdout, stderr = _ControlledStream(), _ControlledStream(), _ControlledStream(block_on_read=True)
        proc = _ControlledProc(stdin, stdout, stderr)
        self.addCleanup(stderr.release.set)
        patch, spawned = self._interrupt_start_of("remote-ssh-stderr", stderr.in_op)
        with patch, self.assertRaisesRegex(RuntimeError, "after spawn"):
            SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        self.assertFalse(stderr.closed)
        self.assertTrue(stdin.closed)
        stderr.release.set()
        spawned[0].join(5.0)
        self.assertFalse(spawned[0].is_alive())
        self.assertTrue(stderr.closed)
        self.assertFalse(stderr.closed_during_op)

    def test_interrupted_writer_start_leaves_stdin_to_the_running_writer(self) -> None:
        stdin = _ControlledStream(block_on_write=True)
        stdout = _ControlledStream(initial=_hello_frame(), block_on_read=True)
        client = SshRelayClient(
            self.target,
            close_grace_s=0,
            spawn=lambda *a, **kw: _ControlledProc(stdin, stdout, _ControlledStream()),
        )
        self.addCleanup(stdin.release.set)
        self.addCleanup(stdout.release.set)
        patch, spawned = self._interrupt_start_of("remote-ssh-writer", stdin.in_op)
        with patch, self.assertRaisesRegex(RuntimeError, "after spawn"):
            client.request({"op": "control", "method": "run.status", "params": {}, "id": 1})
        self.assertTrue(client.closed)
        self.assertFalse(stdin.closed)
        stdin.release.set()
        spawned[0].join(5.0)
        self.assertFalse(spawned[0].is_alive())
        self.assertTrue(stdin.closed)
        self.assertFalse(stdin.closed_during_op)
        self.assertFalse(client._stdin_writing)

    def test_writer_construction_failure_reserves_nothing(self) -> None:
        stdin, stdout = _ControlledStream(), _ControlledStream(initial=_hello_frame(), block_on_read=True)
        client = SshRelayClient(
            self.target,
            close_grace_s=0,
            spawn=lambda *a, **kw: _ControlledProc(stdin, stdout, _ControlledStream()),
        )
        self.addCleanup(stdout.release.set)
        with (
            mock.patch.object(ssh_transport.threading, "Thread", side_effect=RuntimeError("can't start new thread")),
            self.assertRaisesRegex(RuntimeError, "can't start"),
        ):
            client.request({"op": "control", "method": "run.status", "params": {}, "id": 1})
        self.assertTrue(client.closed)
        self.assertFalse(client._stdin_writing)
        self.assertTrue(stdin.closed)

    def test_close_is_bounded_when_the_kill_fails_and_a_reaper_still_reaps(self) -> None:
        proc = _KillFails()
        self.addCleanup(proc.exit.set)
        client = SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        before = set(threading.enumerate())
        with mock.patch.object(ssh_transport, "KILL_REAP_S", 0.05):
            closer = threading.Thread(target=client.close, daemon=True)
            started = time.monotonic()
            closer.start()
            closer.join(5.0)
        self.assertFalse(closer.is_alive(), "close() hung on a child its kill did not end")
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertTrue(client.closed)
        self.assertIsNone(proc.returncode)
        reapers = [t for t in threading.enumerate() if t.name == "remote-ssh-reaper" and t not in before]
        self.assertEqual(len(reapers), 1)
        proc.exit.set()
        reapers[0].join(5.0)
        self.assertFalse(reapers[0].is_alive())
        self.assertEqual(proc.returncode, 0)
        client._reader.join(5.0)
        self.assertTrue(proc.stdout.closed)

    def _interrupt_bootstrap_of(self, name: str):
        if not isinstance(getattr(threading.Thread(), "_started", None), threading.Event):
            self.skipTest("this interpreter's Thread has no startup event to hold")
        real_start, arrived, resume, spawned = threading.Thread.start, threading.Event(), threading.Event(), []

        class HeldNotice(threading.Event):
            def set(self) -> None:
                arrived.set()
                resume.wait(10.0)
                super().set()

            def wait(self, timeout=None) -> bool:
                arrived.wait(10.0)
                raise KeyboardInterrupt("cancelled while starting " + name)

        def start(thread):
            if thread.name == name:
                thread._started = HeldNotice()
                spawned.append(thread)
            return real_start(thread)

        self.addCleanup(resume.set)
        return mock.patch.object(threading.Thread, "start", start), spawned, resume

    def test_cancelled_reader_bootstrap_is_never_joined_and_every_stream_closes(self) -> None:
        stdin, stdout, stderr = _ControlledStream(), _ControlledStream(initial=_hello_frame()), _ControlledStream()
        proc = _ControlledProc(stdin, stdout, stderr)
        patch, spawned, resume = self._interrupt_bootstrap_of("remote-ssh-replies")
        with patch, self.assertRaises(KeyboardInterrupt):
            SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        self.assertIsNotNone(spawned[0].ident)
        self.assertTrue(stdin.closed and stdout.closed and stderr.closed)
        resume.set()
        threading.Event.wait(spawned[0]._started, 5.0)
        spawned[0].join(5.0)
        self.assertFalse(spawned[0].is_alive())
        self.assertFalse(stdout.closed_during_op)

    def test_cancelled_drain_bootstrap_is_never_joined_and_every_stream_closes(self) -> None:
        stdin, stdout, stderr = _ControlledStream(), _ControlledStream(initial=_hello_frame()), _ControlledStream()
        proc = _ControlledProc(stdin, stdout, stderr)
        patch, spawned, resume = self._interrupt_bootstrap_of("remote-ssh-stderr")
        with patch, self.assertRaises(KeyboardInterrupt):
            SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        self.assertIsNotNone(spawned[0].ident)
        self.assertTrue(stdin.closed and stderr.closed)
        resume.set()
        threading.Event.wait(spawned[0]._started, 5.0)
        spawned[0].join(5.0)
        self.assertFalse(spawned[0].is_alive())
        deadline = time.monotonic() + 5.0
        while not stdout.closed and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(stdout.closed)
        self.assertFalse(stderr.closed_during_op or stdout.closed_during_op)

    def test_a_reaper_that_cannot_be_had_still_closes_every_unclaimed_stream(self) -> None:
        proc = _KillFails()
        self.addCleanup(lambda: (proc.exit.set(), proc.wait()))
        client = SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        client._drain.join(5.0)
        self.assertFalse(proc.stderr.closed)
        real_thread = threading.Thread

        def no_reaper(*args, **kwargs):
            if kwargs.get("name") == "remote-ssh-reaper":
                raise RuntimeError("can't start new thread")
            return real_thread(*args, **kwargs)

        with (
            mock.patch.object(ssh_transport, "KILL_REAP_S", 0.05),
            mock.patch.object(ssh_transport.threading, "Thread", no_reaper),
        ):
            client.close()
        self.assertTrue(client.closed)
        self.assertTrue(proc.stderr.closed)
        self.assertFalse(proc.stdout.closed)
        proc.exit.set()
        proc.wait()
        client._reader.join(5.0)
        self.assertFalse(client._reader.is_alive())
        self.assertTrue(proc.stdout.closed)

    def test_an_interrupted_reap_still_closes_every_unclaimed_stream(self) -> None:
        proc = _KillFails()
        self.addCleanup(lambda: (proc.exit.set(), proc.wait()))
        client = SshRelayClient(self.target, spawn=lambda *a, **kw: proc, close_grace_s=0)
        client._drain.join(5.0)
        with (
            mock.patch.object(proc, "wait", side_effect=KeyboardInterrupt("reap interrupted")),
            self.assertRaises(KeyboardInterrupt),
        ):
            client.close()
        self.assertTrue(client.closed)
        self.assertTrue(proc.stderr.closed)

    def _ask_in_background(self, client):
        outcome: list = []

        def ask() -> None:
            try:
                outcome.append(client.request({"op": "control", "method": "run.status", "params": {}, "id": 1}))
            except BaseException as exc:  # noqa: BLE001 - handed back to test
                outcome.append(exc)

        asker = threading.Thread(target=ask, daemon=True)
        asker.start()
        return asker, outcome

    def _close_promptly(self, client, *joined: threading.Thread) -> None:
        started = time.monotonic()
        with mock.patch.object(ssh_transport, "KILL_REAP_S", 0.05):
            closer = threading.Thread(target=client.close, daemon=True)
            closer.start()
            for thread in (closer, *joined):
                thread.join(5.0)
                self.assertFalse(thread.is_alive(), "request deadline still governed close()")
        self.assertLess(time.monotonic() - started, 2.0)

    def test_close_wakes_a_reply_wait_its_failed_kill_cannot_end(self) -> None:
        proc, waiting = _KillFails(), threading.Event()
        self.addCleanup(lambda: (proc.exit.set(), proc.wait()))
        with mock.patch.object(ssh_transport, "queue", _queue_noting_reply_wait(waiting)):
            client = SshRelayClient(self.target, spawn=lambda *a, **kw: proc, timeout_s=60.0, close_grace_s=0)
        asker, outcome = self._ask_in_background(client)
        self.assertTrue(waiting.wait(5.0))
        self.assertEqual(proc.requests, 1)
        self._close_promptly(client, asker)
        self.assertIsInstance(outcome[0], RelayDeliveryUnknown)
        self.assertEqual(outcome[0].detail, "request:session_closed")
        self.assertTrue(client.closed)

    def test_close_wakes_a_write_wait_its_failed_kill_cannot_end(self) -> None:
        proc = _KillFailsMidWrite()
        self.addCleanup(lambda: (proc.resume.set(), proc.exit.set(), proc.wait()))
        client = SshRelayClient(self.target, spawn=lambda *a, **kw: proc, timeout_s=60.0, close_grace_s=0)
        asker, outcome = self._ask_in_background(client)
        self.assertTrue(proc.in_write.wait(5.0))
        self._close_promptly(client, asker)
        self.assertIsInstance(outcome[0], RelayDeliveryUnknown)
        self.assertEqual(outcome[0].detail, "request:write_unknown")
        self.assertTrue(client.closed)

    def test_writer_stops_sending_remaining_bytes_after_close_returns(self) -> None:
        proc = _KillFailsShortWrite()
        self.addCleanup(lambda: (proc.resume.set(), proc.exit.set(), proc.wait()))
        client = SshRelayClient(self.target, spawn=lambda *a, **kw: proc, timeout_s=60.0, close_grace_s=0)
        asker, outcome = self._ask_in_background(client)
        self.assertTrue(proc.in_write.wait(5.0))
        self._close_promptly(client, asker)
        self.assertIsInstance(outcome[0], RelayDeliveryUnknown)
        self.assertEqual(outcome[0].detail, "request:write_unknown")
        self.assertTrue(client.closed)
        self.assertEqual(proc.requests, 0)

        proc.resume.set()
        deadline = time.monotonic() + 5.0
        while not client._stdin_closed and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(client._stdin_closed)
        self.assertEqual(proc.requests, 0)  # never completed the frame after close()
        self.assertEqual(len(proc.req_writes), 1)  # no second write after shutdown

    def test_pinned_fingerprints_refuses_unparseable_matching_host_key(self) -> None:
        bad_matching = support.write_known_hosts(
            self.folder,
            [f"far.example {pipes.TYPE} {pipes.BLOB}", "far.example ssh-ed25519 not-valid-base64!!!"],
        )
        with self.assertRaises(HostKeyNotPinned):
            pinned_fingerprints(bad_matching, "far.example", None)

        bad_other = support.write_known_hosts(
            self.folder,
            [f"far.example {pipes.TYPE} {pipes.BLOB}", "other.example ssh-ed25519 not-valid-base64!!!"],
        )
        self.assertEqual(pinned_fingerprints(bad_other, "far.example", None), {pipes.FINGERPRINT})


if __name__ == "__main__":
    unittest.main()
