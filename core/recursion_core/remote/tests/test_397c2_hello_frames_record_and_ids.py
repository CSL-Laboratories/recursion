"""#397 C2: the handshake fits any size setting, no frame above the socket's is read, each key keeps its own
record, and a reply id as deep as JSON allows is compared.

(H) With ``--max-frame-bytes 128``, a key labelled ``laptop`` over SSH: the answer to ``relay_hello`` (above 128
bytes with its grant) is written whole, and the next small request is forwarded. A hello whose id makes its answer
longer than both the setting and the relay's own hello is still ``response_too_large``.
(F) With a setting above the socket's frame (or ``none``), a length above the socket's frame is refused before
one byte of its body is read.
(R) Two keys sharing the record: a key set to keep one line trims only its own lines; the lines of a key that
keeps every line stay.
(I) ``_same_id`` compares ids nested thousands of levels deep (equal and not) without ``RecursionError``.
"""

from __future__ import annotations

import io
import os
import sys
import unittest

from recursion_core.control_transport.framing import HEADER, MAX_FRAME_BYTES, encode_frame
from recursion_core.remote import codec
from recursion_core.remote.tests import support

POSIX = os.name != "nt"
DEPTH = max(5000, sys.getrecursionlimit() * 5)


def _frames(*messages) -> bytes:
    return b"".join(encode_frame(message) for message in messages)


def _read_all(data: bytes) -> list:
    stream, out = io.BytesIO(data), []
    while (message := codec.read_message(stream)) is not None:
        out.append(message)
    return out


def _control(method: str, n: int) -> dict:
    return {"op": "control", "method": method, "params": {}, "id": n}


class _Counting(io.RawIOBase):
    """A stream that counts the bytes read from it."""

    def __init__(self, data: bytes) -> None:
        self._data, self.read_bytes = io.BytesIO(data), 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        chunk = self._data.read(len(buffer))
        buffer[:len(chunk)] = chunk
        self.read_bytes += len(chunk)
        return len(chunk)


@unittest.skipUnless(POSIX, "the relay needs the AF_UNIX control socket (POSIX)")
class HandshakeFitsAnySize(unittest.TestCase):
    def ssh_environ(self, daemon) -> dict:
        return {**daemon.environ, "SSH_CONNECTION": "198.51.100.7 52000 192.0.2.1 22"}

    def test_a_small_size_setting_still_answers_the_hello_and_forwards_the_next_request(self) -> None:
        from recursion_core.remote.relay import EXIT_OK, HELLO_OP, Relay

        daemon = support.SocketDaemon(self)
        relay = Relay(environ=self.ssh_environ(daemon), key_label="laptop", max_frame_bytes=128,
                      rights=["read"], max_frames=None, record_max=0)
        hello = {"op": HELLO_OP, "relay_version": 1}
        self.assertGreater(len(encode_frame(relay.hello(hello))) - HEADER.size, 128, "the hello is above the setting")
        out = io.BytesIO()
        self.assertEqual(EXIT_OK, relay.serve(io.BytesIO(_frames(hello, _control("run.list", 1))), out))
        answers = _read_all(out.getvalue())
        self.assertEqual(2, len(answers), answers)
        self.assertEqual((True, HELLO_OP), (answers[0].get("ok"), answers[0].get("op")), answers[0])
        self.assertEqual("laptop", answers[0]["relay"]["key_label"])
        self.assertEqual(128, answers[0]["grant"]["caps"]["max_frame_bytes"])
        self.assertEqual("run.list", answers[1]["result"]["method"])
        self.assertEqual(1, len(daemon.seen))

    def test_a_hello_whose_id_makes_it_longer_than_both_is_still_too_large(self) -> None:
        from recursion_core.remote.relay import EXIT_OK, HELLO_OP, Relay

        daemon = support.SocketDaemon(self)
        relay = Relay(environ=self.ssh_environ(daemon), key_label="laptop", max_frame_bytes=128,
                      max_frames=None, record_max=0)
        hello = {"op": HELLO_OP, "relay_version": 1, "id": "i" * 40}
        out = io.BytesIO()
        self.assertEqual(EXIT_OK, relay.serve(io.BytesIO(_frames(hello)), out))
        (answer,) = _read_all(out.getvalue())
        self.assertEqual(("response_too_large", False), (answer["error"]["code"], answer["error"]["delivered"]))
        self.assertLessEqual(len(encode_frame(answer)) - HEADER.size, 128)
        self.assertEqual([], daemon.seen)


@unittest.skipUnless(POSIX, "the relay needs the AF_UNIX control socket (POSIX)")
class NoFrameAboveTheSocketsIsRead(unittest.TestCase):
    def test_a_setting_above_the_sockets_frame_reads_no_longer_frame(self) -> None:
        from recursion_core.remote.relay import EXIT_STREAM, Relay

        daemon = support.SocketDaemon(self)
        body = b'{"op":"control","method":"run.list","params":{"x":"' + b"y" * MAX_FRAME_BYTES + b'"},"id":1}'
        for cap in (2 * MAX_FRAME_BYTES, None):
            with self.subTest(cap=cap):
                stream, out = _Counting(HEADER.pack(len(body)) + body), io.BytesIO()
                relay = Relay(environ=daemon.environ, max_frame_bytes=cap, max_frames=None, record_max=0)
                self.assertEqual(EXIT_STREAM, relay.serve(stream, out))
                self.assertEqual(HEADER.size, stream.read_bytes, "not one byte of the body is read")
                (answer,) = _read_all(out.getvalue())
                self.assertEqual(("bad_frame", "frame_too_large", False),
                                 (answer["error"]["code"], answer["error"]["detail"], answer["error"]["delivered"]))
        self.assertEqual(0, daemon.server.accepted)

    def test_a_frame_of_the_sockets_size_is_still_read_under_a_larger_setting(self) -> None:
        from recursion_core.remote.relay import EXIT_OK, Relay

        daemon = support.SocketDaemon(self)
        relay = Relay(environ=daemon.environ, max_frame_bytes=2 * MAX_FRAME_BYTES, max_frames=None, record_max=0)
        out = io.BytesIO()
        self.assertEqual(EXIT_OK, relay.serve(io.BytesIO(_frames(_control("run.list", 7))), out))
        self.assertEqual("run.list", _read_all(out.getvalue())[0]["result"]["method"])


@unittest.skipUnless(POSIX, "the relay's record needs POSIX file locks")
class EachKeyKeepsItsOwnRecord(unittest.TestCase):
    def test_a_key_that_keeps_one_line_never_trims_another_keys_lines(self) -> None:
        from recursion_core.remote import relay_store
        from recursion_core.remote.relay import Relay

        daemon = support.SocketDaemon(self)
        laptop = Relay(environ=daemon.environ, key_label="laptop", rights=["read"], max_frames=None,
                       record_max=None)
        tablet = Relay(environ=daemon.environ, key_label="tablet", rights=["read"], max_frames=None, record_max=1)
        for n in range(3):
            laptop.handle(_control("config.set", n))
        for n in range(3, 5):
            tablet.handle(_control("config.set", n))
        record = relay_store.read_refusals(laptop.state_folder)
        self.assertEqual(["label-laptop"] * 3 + ["label-tablet"], [entry["key"] for entry in record])

    def test_the_lines_left_are_the_other_keys_and_the_newest_of_this_one(self) -> None:
        from recursion_core.remote import relay_store
        from recursion_core.remote.relay import Relay

        daemon = support.SocketDaemon(self)
        laptop = Relay(environ=daemon.environ, key_label="laptop", rights=["read"], max_frames=None,
                       record_max=None)
        tablet = Relay(environ=daemon.environ, key_label="tablet", rights=["read"], max_frames=None, record_max=2)
        laptop.handle(_control("config.set", 0))
        for n in range(1, 5):
            tablet.handle(_control(f"m{n}", n))
        laptop.handle(_control("config.set", 5))
        record = relay_store.read_refusals(laptop.state_folder)
        self.assertEqual(["label-laptop", "label-tablet", "label-tablet", "label-laptop"],
                         [entry["key"] for entry in record])
        self.assertEqual(["m3", "m4"], [entry["method"] for entry in record if entry["key"] == "label-tablet"])

    def test_a_record_with_no_key_counts_every_line(self) -> None:
        from recursion_core.remote import relay_store

        folder = support.scratch_dir(self)
        os.chmod(folder, 0o700)
        record = relay_store.RefusalRecord(folder, 2)
        for n, key in enumerate(("a", "b", "a", "b")):
            record.add({"refused": "scope_refused", "key": key, "n": n})
        self.assertEqual([2, 3], [entry["n"] for entry in relay_store.read_refusals(folder)])


class DeepIdsAreCompared(unittest.TestCase):
    @staticmethod
    def nested(depth: int, leaf, kind=list):
        value = leaf
        for _ in range(depth):
            value = [value] if kind is list else {"k": value}
        return value

    def test_an_id_deeper_than_the_recursion_limit_is_compared_both_ways(self) -> None:
        from recursion_core.remote.ssh_transport import _same_id

        for kind in (list, dict):
            with self.subTest(kind=kind.__name__):
                self.assertTrue(_same_id(self.nested(DEPTH, 1, kind), self.nested(DEPTH, 1, kind)))
                self.assertFalse(_same_id(self.nested(DEPTH, 1, kind), self.nested(DEPTH, 2, kind)))
                self.assertFalse(_same_id(self.nested(DEPTH, 1, kind), self.nested(DEPTH, True, kind)))
                self.assertFalse(_same_id(self.nested(DEPTH, 1, kind), self.nested(DEPTH - 1, 1, kind)))

    def test_the_type_and_value_rule_is_unchanged(self) -> None:
        from recursion_core.remote.ssh_transport import _same_id

        for got, sent, same in ((1, 1, True), (True, 1, False), (1.0, 1, False), ([1, [2]], [1, [2]], True),
                                ([1, [2]], [1, [2, 3]], False), ({"a": [1]}, {"a": [1]}, True),
                                ({"a": 1}, {"b": 1}, False), ("x", "x", True), (None, None, True)):
            with self.subTest(got=got, sent=sent):
                self.assertIs(same, _same_id(got, sent))


if __name__ == "__main__":
    unittest.main()
