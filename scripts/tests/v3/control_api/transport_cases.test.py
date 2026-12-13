"""Regression cases for the loopback transport and its command line."""

import io
import json
import linecache
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from importlib.util import find_spec
from pathlib import Path
from types import ModuleType
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).absolute().parents[4]))
with patch.dict(sys.modules):
    # These transport tests never construct a schema validator.
    if find_spec("jsonschema") is None:
        sys.modules["jsonschema"] = ModuleType("jsonschema")
    from scripts.v3.control_api import __main__ as cli
    from scripts.v3.control_api import http_server as http
    from scripts.v3.control_api.client import ControlClient


class TransportTests(unittest.TestCase):
    def test_ids(self):
        client = ControlClient("http://localhost:8000", None)
        together = threading.Event()
        ready = threading.Barrier(2, action=together.set, timeout=5)

        # Pause both callers after allocation, before they build the message.
        def sync(frame, event, arg):
            if event == "line" and frame.f_code is ControlClient.exchange.__code__:
                line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                if line.lstrip().startswith("message ="):
                    ready.wait()
            return sync

        def send(method, path, body):
            return 200, {}, body

        def call():
            previous = sys.gettrace()
            try:
                sys.settrace(sync)
                return client.exchange("service.info")[1]["id"]
            finally:
                sys.settrace(previous)

        with patch.object(client, "request", send), ThreadPoolExecutor(2) as pool:
            calls = [pool.submit(call) for _ in range(2)]
            ids = sorted(f.result() for f in calls)
            self.assertTrue(together.is_set())
            self.assertEqual(ids, [1, 2])

    def test_head(self):
        def reply(method):
            handler = object.__new__(http._Handler)
            handler.rfile = io.BytesIO(method + b" /v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
            handler.wfile = io.BytesIO()
            with patch.object(http, "_drain_after_shutdown"):
                handler.connection = None
                handler.handle_one_request()
            headers, body = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
            self.assertIn(b" 405 ", headers)
            return body

        self.assertEqual(reply(b"HEAD"), b"")
        self.assertEqual(json.loads(reply(b"OPTIONS")), {"error": "method_not_allowed"})

    def test_start(self):
        with patch.object(http._Server, "server_bind"), patch.object(http._Server, "server_activate"):
            server = http.ControlHTTPServer(None)
        with server._server.socket as sock:
            with patch.object(threading.Thread, "start", side_effect=RuntimeError("unavailable")):
                with self.assertRaisesRegex(RuntimeError, "unavailable"):
                    with server:
                        self.fail("unexpected startup")
            self.assertEqual(sock.fileno(), -1)
            self.assertIsNone(server._thread)

    def test_params(self):
        args = ["call", "--url", "http://localhost:8000", "--token-file", "unused", "service.info"]
        client = ControlClient("http://localhost:8000", None)
        with patch.object(cli, "_client", return_value=client), redirect_stdout(io.StringIO()):
            client.request = Mock(return_value=(200, {}, b'{"result": {}}'))
            with redirect_stderr(io.StringIO()):
                for value in ("[]", "false", "0", "null", '""', ""):
                    self.assertEqual(cli.main(args + [value]), 2, value)
            client.request.assert_not_called()
            self.assertEqual(cli.main(args), 0)
            self.assertEqual(json.loads(client.request.call_args.args[2])["params"], {})


if __name__ == "__main__":
    unittest.main()
