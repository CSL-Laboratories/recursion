"""#397 C6: the client reads the relay's hello under the handshake's own bound, and every later frame under its
own limit.

(H) A relay set to ``--max-frame-bytes 128`` writes its hello whole: about 250 bytes for a key labelled ``laptop``
over SSH, with its grant. A client set to 128 bytes reads it (under ``codec.HELLO_MAX_FRAME_BYTES``), comes up, and
its next small request is answered. A hello of exactly the bound is read at any smaller client limit.
(L) After the hello every answer is held to the client's own limit: an answer one byte above it, as long as the
hello was, or as long as the bound, is refused unread (``frame_too_large``), delivery unknown, and the session ends.
(B) A hello above the bound is refused unread (``stream:frame_too_large``), the handshake fails, nothing is sent.
A client set above the bound reads under its own limit, hello included, as before.
(R) With a real relay: a relay and a client both at 128 bytes come up and answer; the longest hello the relay's
command line can make fits the bound and is read by a client at 128 bytes; a relay whose hello would be longer
refuses to start.

The far side here is an in-memory stand-in for the ssh child (``FarSide``), not an OS pipe: a hello as long as the
bound is longer than a Windows pipe holds before it is read.
"""

from __future__ import annotations

import io
import json
import os
import sys
import threading
import unittest
from unittest import skipUnless

from recursion_core.control_transport import UnixControlServer, with_ping_health
from recursion_core.control_transport.framing import HEADER, encode_frame
from recursion_core.remote import codec
from recursion_core.remote.relay import Relay
from recursion_core.remote.rights import METHOD_RIGHTS, RIGHTS
from recursion_core.remote.ssh_transport import (RelayAPI, RelayDeliveryUnknown, RelayHandshakeFailed,
                                                 SshRelayClient, SshTarget)
from recursion_core.remote.tests import support

POSIX = os.name != "nt"
LIMIT = 128
BOUND = codec.HELLO_MAX_FRAME_BYTES
HOST_KEY = support.made_up_key("far-host")  # (key type, base64 blob, SHA256 fingerprint), made up
SSH_CONNECTION = "198.51.100.7 52000 192.0.2.1 22"
# What a relay set to --max-frame-bytes 128 answers to the hello for a key labelled laptop over SSH, with its
# first caps and rights (the real relay's own hello is checked against it where a relay can run).
RELAY_HELLO_AT_128 = {
    "ok": True,
    "op": codec.HELLO_OP,
    "relay": {"version": codec.RELAY_VERSION, "transport": "ssh", "key_label": "laptop",
              "client_address": "198.51.100.7"},
    "grant": {"device": None, "rights": ["read", "run.stop"],
              "caps": {"max_frames": 300, "window_s": 60.0, "max_frame_bytes": 128, "max_stop_frames": 30}},
}
REQUEST = {"op": "control", "method": "run.list", "params": {}, "id": 1}


class FarSideTestCase(unittest.TestCase):
    """What the tests below share: an in-memory ssh child and a client spawned on it. No test of its own."""

    class FarSide:
        """The ssh child: each whole frame the client writes is handed to ``answer(frame) -> bytes``, and those
        bytes are what the client reads, as written. ``stdout`` blocks as a pipe does until bytes come or the
        child ends, and holds any number of bytes."""

        def __init__(self, answer) -> None:
            self._answer, self._pending = answer, bytearray()
            self._cond = threading.Condition()
            self._out, self._ended = bytearray(), False
            self.stdin = self.stdout = self
            self.stderr = io.BytesIO()
            self.frames: list = []
            self.returncode = None

        def write(self, data) -> int:
            self._pending += bytes(data)
            while len(self._pending) >= HEADER.size:
                (size,) = HEADER.unpack(bytes(self._pending[:HEADER.size]))
                if len(self._pending) < HEADER.size + size:
                    break
                frame = bytes(self._pending[:HEADER.size + size])
                del self._pending[:HEADER.size + size]
                self.frames.append(json.loads(frame[HEADER.size:]))
                out = self._answer(frame)
                with self._cond:
                    if not self._ended:
                        self._out += out
                        self._cond.notify_all()
            return len(data)

        def flush(self) -> None:
            pass

        def read(self, n: int) -> bytes:
            with self._cond:
                self._cond.wait_for(lambda: self._out or self._ended)
                chunk = bytes(self._out[:n])
                del self._out[:n]
                return chunk

        def close(self) -> None:
            pass

        def wait(self, timeout=None) -> int:
            with self._cond:
                self._ended = True
                self._cond.notify_all()
            self.returncode = 0
            return 0

        def kill(self) -> None:
            self.wait()

    @staticmethod
    def scripted(hello: bytes, answers=()):
        """An ``answer`` that writes ``hello`` (bytes, as given) for the client's hello and then ``answers`` (one
        frame's bytes each) for its requests in turn."""
        queued = list(answers)

        def answer(frame: bytes) -> bytes:
            if json.loads(frame[HEADER.size:]).get("op") == codec.HELLO_OP:
                return hello
            return queued.pop(0) if queued else b""

        return answer

    def setUp(self) -> None:
        directory = support.scratch_dir(self)
        key_type, blob, fingerprint = HOST_KEY
        known_hosts = support.write_known_hosts(directory, [f"far.example {key_type} {blob}"])
        self.target = SshTarget(host="far.example", known_hosts=known_hosts, host_key_fingerprint=fingerprint)

    def client(self, answer, **options) -> SshRelayClient:
        far = self.FarSide(answer)
        self.far = far
        client = SshRelayClient(self.target, spawn=lambda argv, **kwargs: far, **options)
        self.addCleanup(client.close)
        return client

    def coming_up(self, answer, **options) -> SshRelayClient:
        """The client, or a failure (never an error) when its handshake is refused."""
        try:
            return self.client(answer, **options)
        except RelayHandshakeFailed as exc:
            self.fail(f"the handshake was refused: {exc.detail}")

    def padded(self, message: dict, key: str, size: int) -> dict:
        """``message`` with a ``pad`` in ``message[key]`` so long that its frame's body is exactly ``size`` bytes."""
        base = len(encode_frame({**message, key: {**message[key], "pad": ""}})) - HEADER.size
        grown = {**message, key: {**message[key], "pad": "p" * (size - base)}}
        self.assertEqual(len(encode_frame(grown)) - HEADER.size, size)
        return grown


class ClientReadsTheRelaysHello(FarSideTestCase):
    def test_a_hello_above_the_clients_limit_is_read_and_the_next_small_request_is_answered(self) -> None:
        hello = encode_frame(RELAY_HELLO_AT_128)
        self.assertGreater(len(hello) - HEADER.size, LIMIT, "the relay's hello is above the setting")
        self.assertLessEqual(len(hello) - HEADER.size, BOUND)
        answer = encode_frame({"ok": True, "result": {"code": "ok", "method": "run.list"}, "id": 1})
        self.assertLessEqual(len(answer) - HEADER.size, LIMIT)
        client = self.coming_up(self.scripted(hello, [answer]), max_frame_bytes=LIMIT)
        self.assertEqual(client.label["relay"]["key_label"], "laptop")
        self.assertEqual(client.grant["caps"]["max_frame_bytes"], LIMIT)
        self.assertEqual(client.request(REQUEST)["result"], {"code": "ok", "method": "run.list"})
        self.assertFalse(client.closed)
        # As a surface calls it: RelayAPI over a session set to 128 bytes.
        api = RelayAPI(connect=lambda: self.client(
            self.scripted(hello, [encode_frame({"ok": True, "result": {"code": "ok", "method": "run.list"}})]),
            max_frame_bytes=LIMIT))
        self.assertEqual(api.call("run.list"), {"code": "ok", "method": "run.list"})
        self.assertEqual(api.label["relay"]["key_label"], "laptop")

    def test_a_hello_of_exactly_the_bound_is_read_at_any_smaller_limit(self) -> None:
        hello = encode_frame(self.padded(RELAY_HELLO_AT_128, "relay", BOUND))
        for limit in (1, LIMIT, BOUND - 1):
            with self.subTest(limit=limit):
                client = self.coming_up(self.scripted(hello), max_frame_bytes=limit)
                self.assertEqual(client.label["relay"]["pad"], "p" * len(client.label["relay"]["pad"]))
                self.assertFalse(client.closed)

    def test_after_the_hello_every_answer_is_held_to_the_clients_limit(self) -> None:
        hello = encode_frame(RELAY_HELLO_AT_128)
        answer = {"ok": True, "result": {"code": "ok"}, "id": 1}
        fits = encode_frame(self.padded(answer, "result", LIMIT))
        client = self.coming_up(self.scripted(hello, [fits]), max_frame_bytes=LIMIT)
        self.assertEqual(client.request(REQUEST)["result"]["code"], "ok")
        for size in (LIMIT + 1, len(hello) - HEADER.size, BOUND):
            with self.subTest(size=size):
                too_long = encode_frame(self.padded(answer, "result", size))
                client = self.coming_up(self.scripted(hello, [too_long]), max_frame_bytes=LIMIT)
                with self.assertRaises(RelayDeliveryUnknown) as caught:
                    client.request(REQUEST)
                self.assertEqual(caught.exception.detail, "request:frame_too_large")
                self.assertTrue(client.closed)

    def test_a_hello_above_the_bound_is_refused_unread(self) -> None:
        over = encode_frame(self.padded(RELAY_HELLO_AT_128, "relay", BOUND + 1))
        claimed = HEADER.pack(2 ** 32 - 1) + b"{"  # a length no relay writes, and almost no body behind it
        for limit, hello in ((1, over), (LIMIT, over), (BOUND, over), (LIMIT, claimed)):
            with self.subTest(limit=limit, length=HEADER.unpack(hello[:HEADER.size])[0]):
                with self.assertRaises(RelayHandshakeFailed) as caught:
                    self.client(self.scripted(hello), max_frame_bytes=limit, hello_timeout_s=10.0)
                self.assertEqual(caught.exception.detail, "stream:frame_too_large")
                self.assertEqual(self.far.returncode, 0, "the session was ended")
                self.assertEqual([frame["op"] for frame in self.far.frames], [codec.HELLO_OP], "nothing but the hello")

    def test_a_client_set_above_the_bound_reads_under_its_own_limit_hello_included(self) -> None:
        limit = 2 * BOUND
        hello = encode_frame(self.padded(RELAY_HELLO_AT_128, "relay", limit))
        answer = {"ok": True, "result": {"code": "ok"}, "id": 1}
        client = self.coming_up(self.scripted(hello, [encode_frame(self.padded(answer, "result", limit))]),
                                max_frame_bytes=limit)
        self.assertEqual(client.request(REQUEST)["result"]["code"], "ok")
        with self.assertRaises(RelayHandshakeFailed) as caught:
            self.client(self.scripted(encode_frame(self.padded(RELAY_HELLO_AT_128, "relay", limit + 1))),
                        max_frame_bytes=limit)
        self.assertEqual(caught.exception.detail, "stream:frame_too_large")


@skipUnless(POSIX, "the relay needs the AF_UNIX control socket (POSIX)")
class RealRelayHelloAtASmallFrameSize(FarSideTestCase):
    def setUp(self) -> None:
        super().setUp()
        # Under /tmp where the host has one: the socket path must fit sun_path on the macOS runners too.
        self.runtime = support.short_scratch_dir(self)
        self.environ = {"XDG_RUNTIME_DIR": self.runtime, "XDG_STATE_HOME": os.path.join(self.runtime, "state"),
                        "SSH_CONNECTION": SSH_CONNECTION}

    def daemon(self) -> list:
        """A real owner-only control socket where the relay looks for the daemon's; what its handler saw."""
        seen: list = []

        def handler(message, conn):
            seen.append(message)
            return {"ok": True, "result": {"code": "ok", "method": message.get("method"),
                                           "params": message.get("params")}}

        server = UnixControlServer(os.path.join(self.runtime, "recursion"), with_ping_health(handler))
        server.start()
        self.addCleanup(server.close)
        return seen

    @staticmethod
    def serving(relay: Relay):
        """An ``answer`` that is the relay's own ``serve`` for each frame, the hello included."""

        def answer(frame: bytes) -> bytes:
            out = io.BytesIO()
            relay.serve(io.BytesIO(frame), out)
            return out.getvalue()

        return answer

    def test_a_relay_and_a_client_both_at_128_bytes_come_up_and_answer(self) -> None:
        seen = self.daemon()
        relay = Relay(environ=self.environ, key_label="laptop", max_frame_bytes=LIMIT, cap_scope="session",
                      record_max=0)
        self.assertEqual(relay.hello(), RELAY_HELLO_AT_128, "the stand-in hello is the real relay's")
        api = RelayAPI(connect=lambda: self.client(self.serving(relay), max_frame_bytes=LIMIT))
        self.assertEqual(api.call("run.list"), {"code": "ok", "method": "run.list", "params": {}})
        self.assertEqual(api.label["relay"]["key_label"], "laptop")
        self.assertEqual(api.grant["caps"]["max_frame_bytes"], LIMIT)
        self.assertEqual([message["method"] for message in seen], ["run.list"])

    def test_the_longest_hello_the_relays_command_line_can_make_fits_the_bound(self) -> None:
        whole = 10 ** 18 - 1  # the most digits a count takes on the command line
        widest = {**self.environ, "SSH_CONNECTION": "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 52000 ::1 22"}
        read_methods = [method for method, right in METHOD_RIGHTS.items() if right == "read"]
        keys = (("every right", None, [*RIGHTS, *METHOD_RIGHTS]),
                ("a device", "d" * 64, ["read", *read_methods, "run.stop"]))
        for name, device, rights in keys:
            with self.subTest(key=name):
                relay = Relay(environ=widest, key_label="k" * 64, device_id=device, rights=rights, max_frames=whole,
                              max_frame_bytes=whole, max_stop_frames=whole, window_s=sys.float_info.max,
                              cap_scope="session", record_max=0)
                size = len(encode_frame(relay.hello())) - HEADER.size
                self.assertGreater(size, LIMIT)
                self.assertLessEqual(size, BOUND)
                client = self.coming_up(self.serving(relay), max_frame_bytes=LIMIT)
                self.assertEqual(client.label["relay"]["key_label"], "k" * 64)
                self.assertEqual(client.grant["rights"], list(relay.rights))

    def test_a_relay_whose_hello_would_be_longer_than_the_bound_refuses_to_start(self) -> None:
        with self.assertRaises(ValueError) as caught:
            Relay(environ=self.environ, key_label="laptop", max_frames=10 ** 4000, cap_scope="session", record_max=0)
        self.assertIn(f"above {BOUND}", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
