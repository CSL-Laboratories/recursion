"""Edge contracts for control transport framing deadlines and chunk decoding."""

from __future__ import annotations

import socket
import time
import unittest

from recursion_core.control_transport import framing
from recursion_core.control_transport.errors import FrameError


class FramingEdgeContractTests(unittest.TestCase):
    def test_try_decode_chunk_does_not_corrupt_buf_on_malformed_body(self) -> None:
        bad_body = b'{"a":1,"a":2}'
        trailing = framing.encode_frame({"op": "ping", "id": 1})
        chunk = framing.HEADER.pack(len(bad_body)) + bad_body + trailing
        buf = bytearray()

        with self.assertRaises(FrameError) as caught:
            framing.try_decode_chunk(chunk, buf)
        self.assertEqual(str(caught.exception), "frame_not_json")
        self.assertEqual(buf, bytearray())

    def test_try_decode_chunk_keeps_trailing_bytes_only_after_valid_decode(self) -> None:
        first = framing.encode_frame({"op": "ping", "id": 1})
        second = framing.encode_frame({"op": "health", "id": 2})
        buf = bytearray()

        done, msg = framing.try_decode_chunk(first + second, buf)
        self.assertTrue(done)
        self.assertEqual(msg, {"op": "ping", "id": 1})
        self.assertEqual(bytes(buf), second)

    def test_read_frame_rejects_non_finite_and_invalid_deadlines(self) -> None:
        a, b = socket.socketpair()
        with a, b:
            a.sendall(framing.encode_frame({"op": "ping"}))
            for bad_deadline in (float("nan"), float("inf"), float("-inf"), True, False, "10.0"):
                with self.subTest(bad_deadline=bad_deadline):
                    with self.assertRaises(TimeoutError) as caught:
                        framing.read_frame(b, deadline=bad_deadline)  # type: ignore[arg-type]
                    self.assertEqual(str(caught.exception), "frame_deadline")
            # Frame remained unread on the socket and decodes under a valid deadline.
            self.assertEqual(framing.read_frame(b, deadline=time.monotonic() + 2.0), {"op": "ping"})

    def test_out_of_range_deadlines_leave_socket_and_buffer_untouched(self) -> None:
        queued = framing.encode_frame({"op": "ping", "id": 1})
        buffered = framing.encode_frame({"op": "health", "id": 2})
        for deadline in (10**400, -(10**400), 1e300, 10**19, 2**63, time.monotonic() + 1e9):
            for initial in (None, b"", buffered):
                with self.subTest(deadline=deadline, initial=initial):
                    a, b = socket.socketpair()
                    with a, b:
                        a.sendall(queued)
                        a.shutdown(socket.SHUT_WR)
                        buf = bytearray(initial) if initial is not None else None
                        with self.assertRaisesRegex(TimeoutError, "^frame_deadline$"):
                            if buf is None:
                                framing.read_frame(b, deadline=deadline)
                            else:
                                framing.read_frame_buffered(b, buf, deadline=deadline)
                        self.assertEqual(buf, initial)
                        with b.makefile("rb") as unread:
                            self.assertEqual(unread.read(), queued)

    def test_read_frame_buffered_enforces_deadline_even_when_frame_already_buffered(self) -> None:
        encoded = framing.encode_frame({"op": "ping", "id": 7})
        a, b = socket.socketpair()
        with a, b:
            for bad_deadline in (float("nan"), float("inf"), float("-inf"), time.monotonic() - 1.0):
                buf = bytearray(encoded)
                with self.subTest(bad_deadline=bad_deadline):
                    with self.assertRaises(TimeoutError) as caught:
                        framing.read_frame_buffered(b, buf, deadline=bad_deadline)
                    self.assertEqual(str(caught.exception), "frame_deadline")
                    self.assertEqual(bytes(buf), encoded)

            buf = bytearray(encoded)
            msg = framing.read_frame_buffered(b, buf, deadline=time.monotonic() + 2.0)
            self.assertEqual(msg, {"op": "ping", "id": 7})
            self.assertEqual(buf, bytearray())


if __name__ == "__main__":
    unittest.main()
