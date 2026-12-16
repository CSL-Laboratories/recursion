import unittest
from unittest.mock import Mock, patch

from recursion_core import hostos


class ServiceOutputTests(unittest.TestCase):
    def test_probe_reports_unreadable_service_output(self):
        err = UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid byte")
        call = Mock(side_effect=err)
        env = {"XPC_SERVICE_NAME": "example.agent"}
        with patch.object(hostos.os, "getuid", return_value=501, create=True):
            with self.assertRaisesRegex(RuntimeError, "LaunchAgent") as caught:
                hostos.select("darwin").check_operator("operator", call, env)
        self.assertIs(caught.exception.__cause__, err)
