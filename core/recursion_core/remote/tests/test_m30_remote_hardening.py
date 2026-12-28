"""SSH framing, file publication, and remote input boundaries."""
import os
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from recursion_core.remote import codec, device_state, hand_frames, relay, relay_store, ssh_transport as ssh
from recursion_core.remote.tests import support, test_ssh_transport as pipes


class RemoteTests(unittest.TestCase):
    def setUp(self):
        self.folder = support.scratch_dir(self)

    def client(self, proc):
        self.addCleanup(proc.stdout.close)
        self.addCleanup(proc.stderr.close)
        self.addCleanup(proc.wait)
        hosts = support.write_known_hosts(self.folder, [f"far.example {pipes.TYPE} {pipes.BLOB}"])
        client = ssh.SshRelayClient(pipes.target_for(hosts), spawn=lambda *a, **kw: proc, timeout_s=5)
        self.addCleanup(client.close)
        return client

    def test_idle_reply_during_request_encoding(self):
        proc = pipes.PipeProc()
        client = self.client(proc)
        encode = ssh.encode_frame

        def inject(*args, **kwargs):
            client._put(("frame", {"ok": True, "id": 1}))
            return encode(*args, **kwargs)

        with patch.object(ssh, "encode_frame", inject), self.assertRaises(ssh.RelayNotDelivered):
            client.request({"id": 1})
        self.assertTrue(client._out_of_step.is_set())
        self.assertTrue(client.closed)
        self.assertEqual(proc.requests, 0)

    def test_one_unsolicited_frame_is_enough(self):
        client = self.client(pipes.PipeProc())
        self.assertFalse(client._put(("frame", {"ok": True})))
        self.assertTrue(client._out_of_step.is_set())

    def test_interrupt_waiting_for_reply_closes_session(self):
        client = self.client(pipes.PipeProc(answers=[{"ok": True}]))
        with patch.object(client._replies, "get", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            client.request({"op": "control"})
        self.assertTrue(client.closed)

    def test_refused_json_is_unknown_and_terminal(self):
        class BadReply(pipes.PipeProc):
            def flush(self):
                if self.requests:
                    body = b'{"id":1,"result":NaN}'
                    os.write(self._write_end, codec.HEADER.pack(len(body)) + body)

        client = self.client(BadReply())
        with self.assertRaises(ssh.RelayDeliveryUnknown) as caught:
            client.request({"id": 1})
        self.assertIn("frame_not_json", caught.exception.detail)
        self.assertTrue(client.closed)

    def test_boolean_transport_shapes_are_exact(self):
        for frame in (codec.BUSY_MESSAGE, codec.NOT_ADMITTED_MESSAGE):
            reply = {**frame, "error": {**frame["error"], "delivered": 0}}
            client = self.client(pipes.PipeProc(answers=[reply]))
            self.assertEqual(client.request({"op": "control"}), reply)

    def test_thread_start_rollback(self):
        start = threading.Thread.start
        for name in ("remote-ssh-replies", "remote-ssh-stderr"):
            proc = pipes.PipeProc()

            def fail(thread):
                if thread.name == name:
                    raise RuntimeError("no thread")
                start(thread)

            with self.subTest(name=name):
                with patch.object(threading.Thread, "start", fail), self.assertRaisesRegex(RuntimeError, "no thread"):
                    self.client(proc)
                self.assertIsNotNone(proc.returncode)
                self.assertTrue(proc.stdout.closed and proc.stderr.closed)

    def test_representable_timeouts(self):
        with patch.object(relay, "require_unix_transport"), self.assertRaises(ValueError):
            relay.Relay("/tmp/relay.sock", window_s=10**500)
        for check in (ssh._positive, relay._positive_number):
            for bad in (float("inf"), float("nan"), 10**500, True, threading.TIMEOUT_MAX + 1):
                with self.subTest(check=check, bad=bad), self.assertRaises(ValueError):
                    check(bad, "seconds")

    def test_failed_write_preserves_window_and_record(self):
        window = relay_store.KeyWindow(self.folder, "demo")
        record = relay_store.RefusalRecord(self.folder, 1)
        for path, data, change in [(window.path, b"[1]", lambda: window.take(lambda: 2, 3, 5)),
                                   (record.path, b'{"n":1}\n', lambda: record.add({"n": 2}))]:
            Path(path).write_bytes(data)
            with (self.subTest(path=path), patch.object(relay_store, "fcntl", relay_store.fcntl or Mock()),
                  patch.object(relay_store, "_write_at_end", side_effect=OSError("full")) as write):
                with self.assertRaisesRegex(OSError, "full"):
                    change()
                write.assert_called_once()
                self.assertEqual(Path(path).read_bytes(), data)

    def test_reader_requires_file_locks_even_for_absent_record(self):
        with patch.object(relay_store, "fcntl", None), self.assertRaises(relay_store.RelayStateRefused):
            relay_store.read_refusals(self.folder)

    def test_reader_locks_record_without_creating_it(self):
        with patch.object(relay_store, "fcntl") as locks:
            self.assertEqual(relay_store.read_refusals(self.folder), [])
            path = Path(self.folder) / relay_store.RECORD_FILE
            self.assertFalse(path.exists())
            path.write_bytes(b'{"n":1}\n')
            self.assertEqual(relay_store.read_refusals(self.folder), [{"n": 1}])
            self.assertTrue(locks.flock.called)
            if hasattr(os, "O_NOFOLLOW"):
                link = path.with_suffix(".other")
                path.rename(link)
                path.symlink_to(link)
                with self.assertRaises(OSError):
                    relay_store.read_refusals(self.folder)

    def test_control_frame_uses_checked_snapshot(self):
        message = {"v": 1, "kind": "stop", "epoch": 4}
        original = dict(message)
        check = hand_frames._field

        def mutate(*args):
            message["epoch"] = 0
            return check(*args)

        with patch.object(hand_frames, "_field", mutate):
            self.assertEqual(hand_frames.encode_control(message), hand_frames.canonical_json(original))

    def test_incomplete_relay_error_is_an_ordinary_reply(self):
        reply = {"ok": False, "error": {"layer": codec.RELAY_LAYER, "delivered": True}}
        self.assertEqual(codec.fitted(reply), reply)
        for bad in ("", None, 7):
            reply["error"]["code"] = bad
            self.assertIsNone(codec.relay_error_of(reply))

    def test_invalid_views_are_refused(self):
        released = memoryview(b"x")
        released.release()
        book = device_state.DeviceBook()
        for key in (released, memoryview(bytearray(1))):
            self.assertEqual(book.check_connection(key, "read").code, "connection_invalid")


if __name__ == "__main__":
    unittest.main()
