import threading
import unittest
from unittest.mock import Mock

from recursion_core.control_transport import unix


class ReplyIdentity(unittest.TestCase):
    def test_missing_or_boolean_alias_is_not_an_echo(self):
        for sent, reply in ((None, {}), (1, {"id": True}), (False, {"id": 0})):
            with self.subTest(sent=sent):
                client = object.__new__(unix.UnixControlClient)
                client._lock = threading.Lock()
                client._timeout_s, client._max_frame_bytes = 5, 1024
                sock = client._sock = Mock()
                frame = unix.encode_frame({"ok": True, **reply})
                sock.recv.side_effect = [frame[:4], frame[4:]]
                with self.assertRaisesRegex(unix.FrameError, "reply_id_mismatch"):
                    client.request({"id": sent})
                sock.close.assert_called_once()
                with self.assertRaises(ConnectionError):
                    client.request({"id": "next"})
