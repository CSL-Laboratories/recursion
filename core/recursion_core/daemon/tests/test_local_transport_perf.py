"""Fragmentation, short writes and refusal boundaries of the local RPC transport."""

import json
import threading
import unittest
from unittest.mock import Mock, patch

from recursion_core.daemon import _local_transport as local


def wire(body):
    return len(body).to_bytes(4, "big") + body


class StagedAuthTests(unittest.TestCase):
    def setUp(self):
        self.server = object.__new__(local._LoopbackAuthServer)
        self.server._token_bytes = b"01" * 32
        self.server._lock = threading.Lock()
        self.server.refused = []
        self.server._dispatch_authenticated = Mock()
        self.sock, self.selector = Mock(), Mock()
        self.stage = local._AuthStaged(1, self.sock, float("inf"))
        self.stage.registered = True
        self.server._auth_stage = {1: self.stage}

    def read(self):
        return self.server._read_auth_staged(self.stage, self.selector)

    def test_bytewise_auth_parses_once_and_leaves_pipelined_request(self):
        import hmac

        nonce = "9a" * 16

        def proof(role):
            data = f"recursion-lct-v1:{role}:{nonce}".encode("ascii")
            return hmac.digest(self.server._token_bytes, data, "sha256").hex()

        body = json.dumps({"op": "auth", "nonce": nonce, "proof": proof("client")}).encode()
        auth, rpc = wire(body), wire(b'{"op":"ping"}')
        stream = bytearray(auth + rpc)

        def recv(size):
            remaining = len(stream) - len(rpc)
            self.assertEqual(size, remaining - len(body) if remaining > len(body) else remaining)
            return bytes([stream.pop(0)])

        self.sock.recv.side_effect = recv
        header = Mock(size=4, unpack_from=Mock(wraps=local.HEADER.unpack_from))
        with patch.object(local, "HEADER", header):
            for _ in range(len(auth) - 2):
                self.assertTrue(self.read())
            self.assertFalse(self.read())
        header.unpack_from.assert_called_once()
        self.assertEqual(stream, rpc)
        self.selector.unregister.assert_called_once_with(self.sock)
        expected = wire(b'{"ok":true,"op":"auth","proof":"' + proof("server").encode() + b'"}')
        self.server._dispatch_authenticated.assert_called_once_with(self.sock, expected)

    def test_complete_body_reaches_decoder_directly_after_would_block(self):
        body = b'{"op":"other"}'
        self.sock.recv.side_effect = [len(body).to_bytes(4, "big"), BlockingIOError(), body]
        self.assertTrue(self.read())
        with patch.object(local, "decode_body", wraps=local.decode_body) as decode:
            self.assertFalse(self.read())
        self.assertIs(decode.call_args.args[0], body)
        self.assertEqual(self.server.refused, ["auth_refused"])

    def test_invalid_header_never_reads_body(self):
        self.sock.recv.return_value = b"\x00\x00\x02\x01"
        self.assertFalse(self.read())
        self.sock.recv.assert_called_once_with(4)
        self.assertEqual(self.server.refused, ["auth_frame_too_large"])
        self.sock.close.assert_called_once()

    def test_deadline_before_validation_of_last_chunk(self):
        self.sock.recv.side_effect = [b"\0\0\0\1", b"{"]
        self.stage.deadline = 2.0
        with patch.object(local.time, "monotonic", side_effect=[1.0, 2.0]):
            self.assertFalse(self.read())
        self.assertEqual(self.server.refused, ["auth_timeout"])
        self.assertFalse(self.server._auth_stage)


class ReplyTests(unittest.TestCase):
    def setUp(self):
        self.server = object.__new__(local._LoopbackAuthServer)
        self.server._idle_timeout_s, self.server._max_frame_bytes = 3.0, 1 << 20
        self.sock = Mock()
        self.sock.recv.return_value = wire(b'{"id":null}')

    def serve(self, reply):
        self.server._handler = lambda msg, conn: reply
        return self.server._serve_one(self.sock, None, bytearray(), False, nonblocking=True)

    def test_short_write_sends_view_of_unsent_tail(self):
        self.sock.send.return_value = 7
        reply = {"text": "a" * 131072}
        self.assertEqual(self.serve(reply), (True, False))
        frame = self.sock.send.call_args.args[0]
        tail = self.sock.sendall.call_args.args[0]
        self.assertIsInstance(tail, memoryview)
        self.assertIs(tail.obj, frame)
        self.assertEqual(frame[:7] + tail, wire(b'{"text":"' + b"a" * 131072 + b'","id":null}'))
        self.assertNotIn("id", reply)
        self.sock.settimeout.assert_called_once_with(3.0)
        self.sock.setblocking.assert_called_once_with(False)

    def test_encoding_refusals_echo_request_id_even_if_reply_has_id(self):
        self.server._max_frame_bytes = 64
        for value, code in (("x" * 65, "reply_too_large"), (float("nan"), "internal_error")):
            with self.subTest(code=code):
                self.sock.reset_mock()
                self.assertEqual(self.serve({"id": 99, "v": value}), (False, False))
                body = b'{"ok":false,"error":{"code":"' + code.encode() + b'"},"id":null}'
                self.sock.sendall.assert_called_once_with(wire(body))
                self.sock.send.assert_not_called()


class ClientTests(unittest.TestCase):
    def test_partial_send_uses_original_deadline_and_never_signals_stale(self):
        client = object.__new__(local.LocalControlClient)
        client._req_deadline = 7.0
        sock = Mock()
        sock.send.side_effect = [1, 0]
        with patch.object(local.time, "monotonic", return_value=6.25):
            with self.assertRaisesRegex(ConnectionError, "^socket connection broken$"):
                client._send_encoded(sock, b"hello", track_first=True)
        sock.settimeout.assert_called_once_with(0.75)
        self.assertEqual(sock.send.call_args.args[0], b"ello")

    def test_retry_rechecks_endpoint_reuses_frame_and_stops_at_two_attempts(self):
        first, second = Mock(), Mock()
        for client in (first, second):
            client._request_encoded.side_effect = local._StaleBeforeSendError()
        original, rotated = {"path": "one"}, {"path": "two"}
        with local.CheckedLocalControlAPI("endpoint") as api:
            with (patch.object(local, "check_local_endpoint", side_effect=[original, rotated]),
                  patch.object(api, "_checkout", return_value=(first, 0)),
                  patch.object(api, "_open_verified", return_value=second) as opened):
                result = api.call("ping")
        opened.assert_called_once_with(rotated)
        self.assertEqual(result["delivered"], "unknown")
        sent = first._request_encoded.call_args
        self.assertTrue(sent.kwargs["track_first"])
        retried = second._request_encoded.call_args
        self.assertFalse(retried.kwargs["track_first"])
        self.assertIs(sent.args[1], retried.args[1])
        first.close.assert_called_once()
        second.close.assert_called_once()
