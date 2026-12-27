"""Regression tests for socket control client teardown and error preservation."""

import unittest
from unittest import mock

from recursion_core.control import client
from recursion_core.control_transport import TransportRefused


class SocketClientTeardownTests(unittest.TestCase):
    def test_teardown_error_preserves_success_and_os_error(self):
        transport = mock.Mock()
        transport.close.side_effect = OSError()
        transport.request.side_effect = [{"ok": True, "result": {"code": "ok"}}, TimeoutError()]
        api = client.SocketAPI(path="test", connect=mock.Mock(return_value=transport))
        self.assertEqual(api.call("run.list"), {"code": "ok"})
        self.assertEqual(api.call("run.list")["detail"], "request:TimeoutError")
        self.assertEqual(transport.close.call_count, 2)

    def test_teardown_error_preserves_transport_refusal(self):
        transport = mock.Mock()
        transport.close.side_effect = OSError()
        transport.request.side_effect = TransportRefused("peer_uid", "refused")
        api = client.SocketAPI(path="test", connect=mock.Mock(return_value=transport))
        answer = api.call("run.list")
        self.assertEqual(answer["code"], client.UNAVAILABLE)
        self.assertEqual(answer["detail"], "request:TransportRefused")
        transport.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
