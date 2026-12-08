#!/usr/bin/env python3
"""Control API over loopback HTTP: auth negatives, request hygiene, both engines, CLI.

Provider-free. Servers bind 127.0.0.1 on an ephemeral port. The one real
subprocess is this package's own ``serve-fake`` entry point.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import http.client
import io
import json
import os
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock as mock
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# The gate runs this file with -B. Children do not inherit that flag.
# Bytecode goes to a temp directory so it stays out of the repo.
_PYCACHE = tempfile.TemporaryDirectory(prefix="control-api-pyc-")

from scripts.v3.control_api import errors as err  # noqa: E402
from scripts.v3.control_api.auth import SCOPE_CONTROL, SCOPE_OBSERVE  # noqa: E402
from scripts.v3.control_api.client import (  # noqa: E402
    ControlClient,
    ControlRpcError,
    TokenFileRefused,
    create_token_file,
    read_token_file,
    unlink_created_token,
    write_token_file,
)
from scripts.v3.control_api.fake_engines import ENGINES, build_fake_stack  # noqa: E402
from scripts.v3.control_api.http_server import ControlHTTPServer, RemoteBindRefused  # noqa: E402

PROMPT = "Review the change and answer with a verdict."

# Windows does not preserve POSIX owner/group/other bits, and read_token_file
# skips that check when os.name == "nt". Creating a symlink there also needs
# privileges this suite does not have. Both checks stay enforced on POSIX.
_SKIP_POSIX_TOKEN_MODE = (
    "POSIX permission modes are not meaningful on Windows; "
    "read_token_file skips the mode check when os.name == 'nt'"
)
_SKIP_TOKEN_SYMLINK = (
    "symbolic links need extra privileges on Windows and are unsupported for this token-file check"
)
_SKIP_SIGTERM_STOP = (
    "Windows terminate() uses TerminateProcess and does not deliver a catchable SIGTERM"
)
_SKIP_POSIX_UNLINK_WHILE_OPEN = (
    "POSIX shutdown unlinks the token file while its descriptor stays open; "
    "Windows has to close that descriptor first"
)
_SKIP_WINDOWS_INODE_PIN = (
    "inode pinning holds a spare descriptor across os.unlink; native Windows "
    "raises a sharing violation and the replacement is never installed. "
    "POSIX runs this check with os.name pinned to 'nt'"
)


class Live:
    """A running fake stack with tokens for two tenants and a viewer."""

    def __init__(self) -> None:
        self.stack = build_fake_stack()
        self.server = ControlHTTPServer(self.stack.service).start()
        self.control = self.stack.issue("op-a", "tenant-a", {SCOPE_CONTROL, SCOPE_OBSERVE})
        self.viewer = self.stack.issue("viewer-a", "tenant-a", {SCOPE_OBSERVE})
        self.other = self.stack.issue("op-b", "tenant-b", {SCOPE_CONTROL, SCOPE_OBSERVE})

    def client(self, token: str | None) -> ControlClient:
        return ControlClient(self.server.url, token)

    def close(self) -> None:
        self.server.stop()


class HttpTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.live = Live()
        self.addCleanup(self.live.close)

    def raw(self, method: str, path: str, *, body: bytes | None = None, headers: dict | None = None):
        connection = http.client.HTTPConnection("127.0.0.1", self.live.server.port, timeout=10)
        try:
            sent = {"Host": f"127.0.0.1:{self.live.server.port}"}
            sent.update(headers or {})
            connection.request(method, path, body=body, headers=sent)
            response = connection.getresponse()
            return response.status, {k.lower(): v for k, v in response.getheaders()}, response.read()
        finally:
            connection.close()

    def rpc_bytes(self, method: str = "service.info") -> bytes:
        return json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}}).encode()


class BothEnginesOverHttpTests(HttpTestCase):
    def test_codex_and_claude_runs_complete_and_are_observable(self) -> None:
        client = self.live.client(self.live.control)
        for engine in ENGINES:
            client.call("session.open", {"engine": engine, "session": f"{engine}-one"})
            out = client.call("session.run", {"engine": engine, "session": f"{engine}-one", "prompt": PROMPT})
            self.assertEqual("ok", out["result"]["status"], engine)
            self.assertEqual(engine, out["request"]["engine_id"])
        page = client.poll(0)
        kinds = [(e["engine"], e["kind"]) for e in page["events"]]
        self.assertEqual(
            [("claude", "session.opened"), ("claude", "run.started"), ("claude", "run.finished"),
             ("codex", "session.opened"), ("codex", "run.started"), ("codex", "run.finished")],
            sorted(kinds, key=lambda item: (item[0], ["session.opened", "run.started", "run.finished"].index(item[1]))),
        )
        self.assertFalse(page["reset"])

    def test_long_poll_wakes_on_a_new_event(self) -> None:
        client = self.live.client(self.live.control)
        head = client.poll(0)["next_after"]
        out: list[dict] = []
        thread = threading.Thread(target=lambda: out.append(self.live.client(self.live.control).poll(head, wait_s=10)))
        thread.start()
        time.sleep(0.2)
        client.call("session.open", {"engine": "claude", "session": "s-one"})
        thread.join(10)
        self.assertEqual(["session.opened"], [e["kind"] for e in out[0]["events"]])

    def test_tenants_are_isolated_over_http(self) -> None:
        a, b = self.live.client(self.live.control), self.live.client(self.live.other)
        a.call("session.open", {"engine": "codex", "session": "shared"})
        with self.assertRaises(ControlRpcError) as raised:
            b.call("session.get", {"engine": "codex", "session": "shared"})
        self.assertEqual(err.UNKNOWN_SESSION, raised.exception.code)
        self.assertEqual([], b.poll(0)["events"])


class AuthNegativeTests(HttpTestCase):
    def post(self, token_header: str | None, body: bytes | None = None):
        headers = {"Content-Type": "application/json"}
        if token_header is not None:
            headers["Authorization"] = token_header
        return self.raw("POST", "/v1/rpc", body=body or self.rpc_bytes(), headers=headers)

    def test_missing_malformed_and_wrong_credentials_are_401(self) -> None:
        wrong = "x" * 43
        for header in (None, "", "Bearer", "Basic dXNlcjpwYXNz", f"Bearer {wrong}", f"Token {self.live.control}"):
            status, headers, body = self.post(header)
            self.assertEqual(401, status, header)
            self.assertEqual("Bearer", headers["www-authenticate"])
            self.assertEqual(err.UNAUTHENTICATED, json.loads(body)["error"]["code"])
            self.assertNotIn(self.live.control, body.decode())

    def test_a_token_in_the_url_or_body_is_not_a_credential(self) -> None:
        token = self.live.control
        status, _, _ = self.raw("GET", f"/v1/events?after=0&token={token}")
        self.assertEqual(400, status)
        status, _, _ = self.raw("GET", "/v1/events?after=0", headers={"X-Api-Key": token, "Cookie": f"t={token}"})
        self.assertEqual(401, status)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "service.info", "params": {"token": token}}).encode()
        status, _, _ = self.raw("POST", "/v1/rpc", body=body, headers={"Content-Type": "application/json"})
        self.assertEqual(401, status)

    def test_unauthenticated_callers_learn_nothing_about_methods(self) -> None:
        results = {
            self.post(None, body)[2]
            for body in (self.rpc_bytes("service.info"), self.rpc_bytes("admin.shell"), b"{garbage")
        }
        self.assertEqual(1, len(results))

    def test_a_viewer_token_cannot_control_over_http(self) -> None:
        viewer = self.live.client(self.live.viewer)
        for method, params in (
            ("session.open", {"engine": "claude", "session": "s-one"}),
            ("session.run", {"engine": "claude", "session": "s-one", "prompt": PROMPT}),
        ):
            status, response = viewer.exchange(method, params)
            self.assertEqual(403, status)
            self.assertEqual(err.FORBIDDEN, response["error"]["code"])
        self.assertEqual(200, viewer.exchange("service.info")[0])

    def test_revoked_token_stops_working_immediately(self) -> None:
        client = self.live.client(self.live.control)
        self.assertEqual("tenant-a", client.call("service.info")["tenant"])
        self.live.stack.tokens.revoke("op-a")
        status, _ = client.exchange("service.info")
        self.assertEqual(401, status)


class RequestHygieneTests(HttpTestCase):
    def auth(self, **extra) -> dict:
        return {"Authorization": f"Bearer {self.live.control}", "Content-Type": "application/json", **extra}

    def test_host_header_must_be_the_loopback_authority(self) -> None:
        for host in ("evil.example", "evil.example:80", "127.0.0.1", f"127.0.0.1.evil.example:{self.live.server.port}", "0.0.0.0:1"):
            status, _, _ = self.raw("POST", "/v1/rpc", body=self.rpc_bytes(), headers=self.auth(Host=host))
            self.assertEqual(403, status, host)
        status, _, _ = self.raw("POST", "/v1/rpc", body=self.rpc_bytes(), headers=self.auth(Host=f"localhost:{self.live.server.port}"))
        self.assertEqual(200, status)

    def test_any_origin_header_is_refused(self) -> None:
        for origin in ("https://evil.example", "null", f"http://127.0.0.1:{self.live.server.port}"):
            status, _, _ = self.raw("POST", "/v1/rpc", body=self.rpc_bytes(), headers=self.auth(Origin=origin))
            self.assertEqual(403, status, origin)
            status, _, _ = self.raw("GET", "/v1/events?after=0", headers=self.auth(Origin=origin))
            self.assertEqual(403, status, origin)

    def test_content_type_length_and_size_are_enforced(self) -> None:
        status, _, _ = self.raw("POST", "/v1/rpc", body=self.rpc_bytes(), headers=self.auth(**{"Content-Type": "text/plain"}))
        self.assertEqual(415, status)
        status, _, _ = self.raw("POST", "/v1/rpc", body=self.rpc_bytes(), headers=self.auth(**{"Transfer-Encoding": "chunked"}))
        self.assertEqual(411, status)
        connection = http.client.HTTPConnection("127.0.0.1", self.live.server.port, timeout=10)
        connection.putrequest("POST", "/v1/rpc", skip_host=True)
        for name, value in {"Host": f"127.0.0.1:{self.live.server.port}", **self.auth(), "Content-Length": str(10 * 1024 * 1024)}.items():
            connection.putheader(name, value)
        connection.endheaders()
        self.assertEqual(413, connection.getresponse().status)
        connection.close()
        status, _, _ = self.raw("POST", "/v1/rpc", body=b" " * (65 * 1024), headers=self.auth())
        self.assertEqual(413, status)
        client = self.live.client(self.live.control)
        with self.assertRaises(ControlRpcError) as raised:
            client.call(
                "session.run",
                {"engine": "claude", "session": "s-one", "prompt": "p" * (65 * 1024)},
            )
        self.assertEqual(err.TOO_LARGE, raised.exception.code)
        self.assertEqual("body_too_large", raised.exception.message)

    def test_methods_and_paths_are_closed(self) -> None:
        for method, path, expected in (
            ("GET", "/v1/rpc", 404),
            ("POST", "/v1/events", 404),
            ("GET", "/", 404),
            ("GET", "/v1/../etc/passwd", 404),
            ("PUT", "/v1/rpc", 405),
            ("DELETE", "/v1/rpc", 405),
            ("OPTIONS", "/v1/rpc", 405),
            ("HEAD", "/v1/events", 405),
        ):
            status, _, _ = self.raw(method, path, headers=self.auth())
            self.assertEqual(expected, status, (method, path))

    def test_bad_query_strings_are_400(self) -> None:
        for query in ("after=abc", "after=1&after=2", "after=1&x=2", "after=-1", "limit=x", "wait=nan"):
            status, _, _ = self.raw("GET", f"/v1/events?{query}", headers=self.auth())
            self.assertIn(status, (400,), query)

    def test_responses_are_not_cacheable_and_do_not_name_the_runtime(self) -> None:
        status, headers, _ = self.raw("POST", "/v1/rpc", body=self.rpc_bytes(), headers=self.auth())
        self.assertEqual(200, status)
        self.assertEqual("no-store", headers["cache-control"])
        self.assertEqual("nosniff", headers["x-content-type-options"])
        self.assertEqual("control-api", headers["server"])
        self.assertNotIn("access-control-allow-origin", headers)

    def test_errors_never_echo_request_text(self) -> None:
        marker = "unique-marker-5521"
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": marker, "params": {marker: marker}}).encode()
        for payload in (body, marker.encode()):
            _, _, text = self.raw("POST", "/v1/rpc", body=payload, headers=self.auth())
            self.assertNotIn(marker, text.decode())


class BindTests(unittest.TestCase):
    def test_only_loopback_may_be_bound(self) -> None:
        stack = build_fake_stack()
        for host in ("0.0.0.0", "", "::", "::1", "192.0.2.1", "example.com", "127.0.0.2", "LOCALHOST"):
            with self.assertRaises(RemoteBindRefused, msg=host):
                ControlHTTPServer(stack.service, host)
        with ControlHTTPServer(stack.service, "localhost") as server:
            self.assertTrue(server.url.startswith("http://127.0.0.1:"))

    def test_a_busy_port_refuses_a_second_server(self) -> None:
        stack = build_fake_stack()
        blocker = ControlHTTPServer(stack.service).start()
        self.addCleanup(blocker.stop)
        _assert_port_refuses_a_second_server(self, stack.service, blocker.port)

    def test_windows_binds_exclusively_and_never_sets_reuseaddr(self) -> None:
        # Windows SO_REUSEADDR lets a second socket bind a listening port, so
        # serve-fake --port <busy> served forever instead of exiting 2.
        # The socket option is what the server branches on, not os.name.
        self.assertEqual(
            [(socket.SOL_SOCKET, "SO_EXCLUSIVEADDRUSE", 1)], _bind_options(windows=True)
        )

    def test_posix_keeps_reuseaddr_for_restarts(self) -> None:
        self.assertEqual([(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)], _bind_options(windows=False))

    def test_the_client_refuses_a_non_loopback_url(self) -> None:
        for url in ("http://example.com:80", "https://127.0.0.1:1", "http://192.0.2.1:1", "http://127.0.0.1"):
            with self.assertRaises(ValueError, msg=url):
                ControlClient(url, "t" * 40)


class TokenFileTests(unittest.TestCase):
    def test_owner_only_create_exclusive_and_strict_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "token"
            identity = write_token_file(path, "t" * 40)
            info = path.lstat()
            self.assertEqual((info.st_dev, info.st_ino), identity)
            self.assertEqual("t" * 40, read_token_file(path))
            with self.assertRaises(FileExistsError):
                write_token_file(path, "other")
            with self.assertRaises(TokenFileRefused):
                read_token_file(Path(directory) / "missing")

    @unittest.skipIf(os.name == "nt", _SKIP_POSIX_TOKEN_MODE)
    def test_posix_owner_mode_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "token"
            write_token_file(path, "t" * 40)
            self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
            os.chmod(path, 0o644)
            with self.assertRaises(TokenFileRefused) as raised:
                read_token_file(path)
            self.assertEqual("token_file_mode", str(raised.exception))

    @unittest.skipIf(os.name == "nt", _SKIP_TOKEN_SYMLINK)
    def test_a_symlink_token_path_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "token"
            write_token_file(path, "t" * 40)
            link = Path(directory) / "link"
            if os.name == "posix":
                # A POSIX failure to create the link fails the test. Skipping it
                # would drop the refusal check this platform is required to enforce.
                link.symlink_to(path)
            else:
                if not hasattr(os, "symlink"):
                    self.skipTest("os.symlink is unavailable")
                try:
                    link.symlink_to(path)
                except (OSError, NotImplementedError) as exc:
                    self.skipTest(f"symlinks unsupported: {exc}")
            with self.assertRaises(TokenFileRefused) as raised:
                read_token_file(link)
            self.assertEqual("token_file_not_regular", str(raised.exception))

    def test_a_fifo_token_path_is_refused(self) -> None:
        if not hasattr(os, "mkfifo"):
            self.skipTest("os.mkfifo is unavailable")
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(TokenFileRefused):
                read_token_file(fifo)

    def test_bind_failure_removes_the_token_file_this_invocation_created(self) -> None:
        from scripts.v3.control_api.__main__ import main

        stack = build_fake_stack()
        blocker = ControlHTTPServer(stack.service).start()
        self.addCleanup(blocker.stop)
        # signal.signal raises ValueError off the main thread, so a worker
        # that calls main() never reaches stop.wait() and cannot catch a
        # Windows co-bind. Refuse the port on this thread first. If that
        # passes, main() on the busy port fails before it serves.
        _assert_port_refuses_a_second_server(self, stack.service, blocker.port)
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                code = main(
                    [
                        "serve-fake",
                        "--token-file",
                        str(token_file),
                        "--port",
                        str(blocker.port),
                    ]
                )
            self.assertEqual(2, code)
            self.assertIn("OSError", stderr.getvalue())
            self.assertFalse(token_file.exists())

    def test_excess_connections_are_refused(self) -> None:
        stack = build_fake_stack()
        server = ControlHTTPServer(stack.service, max_connections=1).start()
        self.addCleanup(server.stop)
        token = stack.issue("op-a", "tenant-a", {SCOPE_CONTROL, SCOPE_OBSERVE})
        held = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
        self.addCleanup(held.close)
        held.request(
            "GET",
            "/v1/events?after=0&wait=10",
            headers={"Authorization": f"Bearer {token}", "Host": f"127.0.0.1:{server.port}"},
        )
        time.sleep(0.2)
        client = ControlClient(server.url, token)
        with self.assertRaises(ControlRpcError) as raised:
            client.call("service.info")
        self.assertEqual(err.BUSY, raised.exception.code)
        self.assertEqual("too_many_connections", raised.exception.message)
        # A reset instead of the 503 must fail here. Windows aborts a close
        # that still has unread request bytes, and that RST can hide the body.
        raw = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        self.addCleanup(raw.close)
        raw.sendall(
            (
                f"POST /v1/rpc HTTP/1.1\r\nHost: 127.0.0.1:{server.port}\r\n"
                "Content-Type: application/json\r\nContent-Length: 2\r\n"
                "Connection: close\r\n\r\n{}"
            ).encode("ascii")
        )
        chunks: list[bytes] = []
        while True:
            try:
                piece = raw.recv(4096)
            except ConnectionResetError as exc:
                self.fail(f"over-limit refusal reset the socket before the 503: {exc}")
            if not piece:
                break
            chunks.append(piece)
        observed = b"".join(chunks)
        self.assertIn(b"HTTP/1.1 503", observed)
        self.assertIn(b"too_many_connections", observed)

    def test_a_slow_refusal_does_not_hold_the_accept_loop(self) -> None:
        # A peer that dribbles a byte before each recv timeout must not keep
        # the accept thread in the refusal drain. The next caller still gets
        # the 503 within the one-second deadline.
        stack = build_fake_stack()
        server = ControlHTTPServer(stack.service, max_connections=1).start()
        self.addCleanup(server.stop)
        token = stack.issue("op-a", "tenant-a", {SCOPE_CONTROL, SCOPE_OBSERVE})
        held = http.client.HTTPConnection("127.0.0.1", server.port, timeout=10)
        self.addCleanup(held.close)
        held.request(
            "GET",
            "/v1/events?after=0&wait=10",
            headers={"Authorization": f"Bearer {token}", "Host": f"127.0.0.1:{server.port}"},
        )
        time.sleep(0.2)
        slow = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        self.addCleanup(slow.close)
        slow.sendall(b"POST /v1/rpc HTTP/1.1\r\nHost: x\r\n")
        time.sleep(0.3)

        def drip() -> None:
            for _ in range(30):
                time.sleep(0.2)
                try:
                    slow.sendall(b"X")
                except OSError:
                    return

        threading.Thread(target=drip, daemon=True).start()
        started = time.monotonic()
        client = ControlClient(server.url, token)
        with self.assertRaises(ControlRpcError) as raised:
            client.call("service.info")
        self.assertEqual(err.BUSY, raised.exception.code)
        self.assertEqual("too_many_connections", raised.exception.message)
        self.assertLess(time.monotonic() - started, 3.0)


class CliTests(unittest.TestCase):
    def test_serve_fake_call_and_events_without_printing_the_token(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            env = _child_env()
            server = subprocess.Popen(
                _child_cmd("serve-fake", "--token-file", str(token_file)),
                cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                line = _stdout_line(server)
                if not line:
                    self.fail(_ready_failure(server))
                info = json.loads(line)
                self.assertFalse(info["live_calls"])
                token = token_file.read_text().strip()
                self.assertNotIn(token, line)

                def cli(*args: str) -> subprocess.CompletedProcess:
                    return subprocess.run(
                        _child_cmd(*args, "--url", info["url"], "--token-file", str(token_file)),
                        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
                    )

                opened = cli("call", "session.open", json.dumps({"engine": "codex", "session": "s-one"}))
                ran = cli("call", "session.run", json.dumps({"engine": "codex", "session": "s-one", "prompt": PROMPT}))
                self.assertEqual(0, ran.returncode, ran.stderr)
                payload = json.loads(ran.stdout)
                self.assertEqual(200, payload["http_status"])
                self.assertEqual("ok", payload["response"]["result"]["result"]["status"])
                events = cli("events")
                self.assertEqual(0, events.returncode)
                self.assertEqual(
                    ["session.opened", "run.started", "run.finished"],
                    [e["kind"] for e in json.loads(events.stdout)["events"]],
                )
                for completed in (opened, ran, events):
                    self.assertNotIn(token, completed.stdout + completed.stderr)
                again = subprocess.run(
                    _child_cmd("serve-fake", "--token-file", str(token_file)),
                    cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(2, again.returncode)
            finally:
                server.terminate()
                try:
                    server.wait(10)
                except subprocess.TimeoutExpired:
                    server.kill()
                server.stdout.close()
                server.stderr.close()

    @unittest.skipIf(os.name == "nt", _SKIP_POSIX_TOKEN_MODE)
    def test_cli_refuses_a_loose_token_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            env = _child_env()
            server = subprocess.Popen(
                _child_cmd("serve-fake", "--token-file", str(token_file)),
                cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                ready_line = _stdout_line(server)
                if not ready_line:
                    self.fail(_ready_failure(server))
                info = json.loads(ready_line)
                token = token_file.read_text().strip()
                bad = Path(directory) / "loose"
                bad.write_text(token)
                os.chmod(bad, 0o644)
                refused = subprocess.run(
                    _child_cmd("call", "--url", info["url"], "--token-file", str(bad), "service.info"),
                    cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
                )
                self.assertEqual(2, refused.returncode)
                self.assertIn("TokenFileRefused", refused.stderr)
                self.assertNotIn(token, refused.stdout + refused.stderr)
            finally:
                server.terminate()
                try:
                    server.wait(10)
                except subprocess.TimeoutExpired:
                    server.kill()
                server.stdout.close()
                server.stderr.close()

    @unittest.skipIf(os.name == "nt", _SKIP_SIGTERM_STOP)
    def test_sigterm_unlinks_the_token_file_and_the_path_can_be_reused(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            env = _child_env()
            command = _child_cmd("serve-fake", "--token-file", str(token_file))

            def launch() -> subprocess.Popen[str]:
                return subprocess.Popen(
                    command,
                    cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )

            def finish(proc: subprocess.Popen[str]) -> None:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                    try:
                        proc.wait(10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(10)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

            server = launch()
            restarted: subprocess.Popen[str] | None = None
            try:
                ready_line = _stdout_line(server)
                if not ready_line:
                    self.fail(_ready_failure(server))
                info = json.loads(ready_line)
                self.assertFalse(info["live_calls"])
                self.assertTrue(token_file.is_file())
                self.assertIsNone(server.poll())
                server.send_signal(signal.SIGTERM)
                try:
                    code = server.wait(10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait(10)
                    self.fail("serve-fake did not exit after SIGTERM")
                stderr = _stderr_text(server)
                self.assertEqual(0, code, stderr)
                self.assertFalse(token_file.exists())

                restarted = launch()
                again_line = _stdout_line(restarted)
                if not again_line:
                    self.fail(_ready_failure(restarted))
                again = json.loads(again_line)
                self.assertFalse(again["live_calls"])
                self.assertTrue(token_file.is_file())
                self.assertNotIn("token_file_exists", again_line)
            finally:
                finish(server)
                if restarted is not None:
                    finish(restarted)

    @unittest.skipIf(os.name == "nt", _SKIP_SIGTERM_STOP)
    def test_sigterm_leaves_a_replaced_token_file_in_place(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            env = _child_env()
            command = _child_cmd("serve-fake", "--token-file", str(token_file))

            def launch() -> subprocess.Popen[str]:
                return subprocess.Popen(
                    command,
                    cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )

            def ready(proc: subprocess.Popen[str]) -> None:
                line = _stdout_line(proc)
                if not line:
                    if proc.poll() is None:
                        proc.kill()
                    self.fail(_ready_failure(proc))
                info = json.loads(line)
                self.assertFalse(info["live_calls"])

            def finish(proc: subprocess.Popen[str]) -> None:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                    try:
                        proc.wait(10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(10)
                if proc.stdout is not None:
                    proc.stdout.close()
                if proc.stderr is not None:
                    proc.stderr.close()

            first = launch()
            second: subprocess.Popen[str] | None = None
            try:
                ready(first)
                original = token_file.lstat()
                token_file.unlink()
                second = launch()
                ready(second)
                replaced = token_file.lstat()
                self.assertNotEqual(
                    (original.st_dev, original.st_ino), (replaced.st_dev, replaced.st_ino)
                )
                replacement = read_token_file(token_file)
                self.assertIsNone(first.poll())
                first.send_signal(signal.SIGTERM)
                try:
                    code = first.wait(10)
                except subprocess.TimeoutExpired:
                    first.kill()
                    first.wait(10)
                    self.fail("serve-fake did not exit after SIGTERM")
                stderr = _stderr_text(first)
                self.assertEqual(0, code, stderr)
                self.assertEqual((replaced.st_dev, replaced.st_ino), _file_id(token_file))
                self.assertEqual(replacement, read_token_file(token_file))
                self.assertIsNone(second.poll())
                second.send_signal(signal.SIGTERM)
                try:
                    second_code = second.wait(10)
                except subprocess.TimeoutExpired:
                    second.kill()
                    second.wait(10)
                    self.fail("replacement serve-fake did not exit after SIGTERM")
                second_err = _stderr_text(second)
                self.assertEqual(0, second_code, second_err)
                self.assertFalse(token_file.exists())
            finally:
                finish(first)
                if second is not None:
                    finish(second)

    def test_clean_stop_removes_an_open_token_file_and_restart_reuses_the_path(self) -> None:
        # Windows denies unlink while the exclusive-create descriptor is open
        # and serve-fake ignores that OSError. Simulate that denial on every
        # platform so a close-after-unlink regression fails here, not only in
        # Windows CI. POSIX coverage for unlink-while-open is the next test.
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            with self._token_unlink_guard(token_file, windows=True) as events:
                code, stdout, stderr = self._drive_clean_stop(token_file)
                self.assertEqual(0, code, stderr)
                self.assertIn('"live_calls": false', stdout)
                self.assertNotIn("token_file_exists", stderr)
                self.assertFalse(token_file.exists())
                self.assertEqual(["lstat", "close", "lstat", "unlink"], events)
                events.clear()
                again, again_out, again_err = self._drive_clean_stop(token_file)
                self.assertEqual(0, again, again_err)
                self.assertIn('"live_calls": false', again_out)
                self.assertNotIn("token_file_exists", again_err)
                self.assertEqual(["lstat", "close", "lstat", "unlink"], events)
                self.assertFalse(token_file.exists())

    @unittest.skipIf(os.name == "nt", _SKIP_POSIX_UNLINK_WHILE_OPEN)
    def test_posix_clean_stop_unlinks_while_the_token_descriptor_is_open(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            with self._token_unlink_guard(token_file, windows=False) as events:
                code, stdout, stderr = self._drive_clean_stop(token_file)
                self.assertEqual(0, code, stderr)
                self.assertIn('"live_calls": false', stdout)
                self.assertFalse(token_file.exists())
                self.assertEqual(["lstat", "unlink", "close"], events)
                events.clear()
                again, again_out, again_err = self._drive_clean_stop(token_file)
                self.assertEqual(0, again, again_err)
                self.assertIn('"live_calls": false', again_out)
                self.assertNotIn("token_file_exists", again_err)
                self.assertFalse(token_file.exists())

    def test_windows_startup_failure_removes_an_open_token_file(self) -> None:
        import scripts.v3.control_api.__main__ as cli

        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"

            def fail_start(server: object) -> None:
                raise OSError(98, "address already in use")

            with self._token_unlink_guard(token_file, windows=True) as events:
                with mock.patch.object(cli.ControlHTTPServer, "start", fail_start):
                    stderr = io.StringIO()
                    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                        code = cli.main(["serve-fake", "--token-file", str(token_file), "--port", "0"])
                self.assertIn("OSError", stderr.getvalue())
                self.assertEqual(2, code)
                self.assertFalse(token_file.exists())
                self.assertEqual(["lstat", "close", "lstat", "unlink"], events)
                events.clear()
                again, again_out, again_err = self._drive_clean_stop(token_file)
                self.assertEqual(0, again, again_err)
                self.assertIn('"live_calls": false', again_out)
                self.assertNotIn("token_file_exists", again_err)
                self.assertFalse(token_file.exists())

    @unittest.skipIf(os.name == "nt", _SKIP_WINDOWS_INODE_PIN)
    def test_windows_cleanup_keeps_a_token_replaced_after_the_descriptor_closes(self) -> None:
        # Closing the held descriptor lets another server replace the path
        # before unlink. The second identity check must leave that file alone.
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            device, inode, descriptor = create_token_file(token_file, "original-token")
            replacement = b"replacement-token\n"
            real_close = os.close
            swapped = {"done": False}
            # Keep the original inode allocated so the replacement cannot reuse
            # the number the second check compares. That reuse is the remaining
            # Windows limit this check cannot close.
            spare = os.open(os.fspath(token_file), os.O_RDONLY)

            def close_and_replace(fd: int) -> None:
                real_close(fd)
                if fd != descriptor or swapped["done"]:
                    return
                swapped["done"] = True
                os.unlink(os.fspath(token_file))
                replacement_fd = os.open(
                    os.fspath(token_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                )
                os.write(replacement_fd, replacement)
                real_close(replacement_fd)

            try:
                with (
                    mock.patch.object(os, "name", "nt"),
                    mock.patch.object(os, "close", close_and_replace),
                ):
                    unlink_created_token(token_file, (device, inode), descriptor)
            finally:
                for held in (spare, descriptor):
                    try:
                        real_close(held)
                    except OSError:
                        pass
            self.assertTrue(swapped["done"])
            self.assertEqual(replacement, token_file.read_bytes())
            self.assertNotEqual((device, inode), _file_id(token_file))

    def test_a_failed_token_write_removes_the_file_and_the_path_can_be_reused(self) -> None:
        # os.write raising, returning 0, or writing only part of the token
        # used to leave the O_EXCL file in place. serve-fake never received
        # the identity, so the next start on that path exited token_file_exists.
        import scripts.v3.control_api.__main__ as cli

        real_write = os.write

        def raising(descriptor: int, data: object) -> int:
            raise OSError(28, "No space left on device")

        def short(descriptor: int, data: object) -> int:
            return 0

        def partial_factory():
            sent = {"n": 0}

            def partial(descriptor: int, data: object) -> int:
                sent["n"] += 1
                if sent["n"] == 1:
                    view = data if isinstance(data, memoryview) else memoryview(data)
                    return real_write(descriptor, view[:1])
                raise OSError(28, "No space left on device")

            return partial

        cases = (
            ("raise", raising, False, ["lstat", "unlink", "close"]),
            ("short", short, False, ["lstat", "unlink", "close"]),
            ("partial", partial_factory(), False, ["lstat", "unlink", "close"]),
            ("raise-windows", raising, True, ["lstat", "close", "lstat", "unlink"]),
        )
        for label, fail_write, windows, expected in cases:
            with self.subTest(label=label):
                self._assert_failed_write_removes_token(
                    cli, fail_write, windows=windows, expected=expected
                )

    def _assert_failed_write_removes_token(
        self,
        cli: object,
        fail_write: object,
        *,
        windows: bool,
        expected: list[str],
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            token_file = Path(directory) / "token"
            target = os.fspath(token_file)
            events: list[str] = []
            held: list[int] = []
            deferred: list[str] = []
            real_open = os.open
            real_lstat = os.lstat
            real_unlink = os.unlink
            real_close = os.close

            def tracking_open(path: str, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
                if dir_fd is None:
                    descriptor = real_open(path, flags, mode)
                else:
                    descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
                if os.fspath(path) == target and flags & os.O_CREAT:
                    held.append(descriptor)
                return descriptor

            def descriptor_open(descriptor: int) -> bool:
                try:
                    os.fstat(descriptor)
                except OSError:
                    return False
                return True

            def watching_lstat(path: str):
                if os.fspath(path) == target:
                    events.append("lstat")
                    self.assertTrue(held, "identity check ran before the exclusive create")
                    open_now = descriptor_open(held[-1])
                    if windows and "close" in events:
                        self.assertFalse(open_now, "re-check ran before the descriptor was closed")
                    else:
                        self.assertTrue(
                            open_now,
                            "identity check ran after the descriptor was closed",
                        )
                return real_lstat(path)

            def guarded_unlink(path: str) -> None:
                if os.fspath(path) != target:
                    real_unlink(path)
                    return
                if windows and any(descriptor_open(descriptor) for descriptor in held):
                    raise PermissionError(
                        13,
                        "The process cannot access the file because it is being used by another process",
                    )
                events.append("unlink")
                try:
                    real_unlink(path)
                except OSError:
                    if windows or not any(descriptor_open(descriptor) for descriptor in held):
                        raise
                    # os.name is pinned to posix. A Windows host still refuses
                    # to unlink an open file, so drop the name after close.
                    deferred.append(os.fspath(path))

            def tracking_close(descriptor: int) -> None:
                if descriptor in held:
                    events.append("close")
                real_close(descriptor)
                if deferred and not any(descriptor_open(item) for item in held):
                    pending = deferred[:]
                    deferred.clear()
                    for path in pending:
                        real_unlink(path)

            patches = [
                mock.patch.object(os, "open", tracking_open),
                mock.patch.object(os, "lstat", watching_lstat),
                mock.patch.object(os, "unlink", guarded_unlink),
                mock.patch.object(os, "close", tracking_close),
                mock.patch.object(os, "write", fail_write),
                # raise/short/partial pin posix even on the Windows runner.
                # raise-windows keeps the nt close-then-unlink order.
                mock.patch.object(os, "name", "nt" if windows else "posix"),
            ]
            stderr = io.StringIO()
            with contextlib.ExitStack() as stack:
                for patch in patches:
                    stack.enter_context(patch)
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(stderr):
                    code = cli.main(["serve-fake", "--token-file", target, "--port", "0"])
            self.assertEqual(2, code, stderr.getvalue())
            self.assertIn("OSError", stderr.getvalue())
            self.assertFalse(token_file.exists())
            self.assertEqual(expected, events)
            again, again_out, again_err = self._drive_clean_stop(token_file)
            self.assertEqual(0, again, again_err)
            self.assertIn('"live_calls": false', again_out)
            self.assertNotIn("token_file_exists", again_err)
            self.assertFalse(token_file.exists())

    def _drive_clean_stop(self, token_file: Path) -> tuple[int, str, str]:
        import scripts.v3.control_api.__main__ as cli

        saved = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
        stop = threading.Event()
        found = threading.Event()

        def watch() -> None:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if token_file.is_file():
                    found.set()
                    stop.set()
                    return
                time.sleep(0.01)
            stop.set()

        threading.Thread(target=watch, daemon=True).start()
        stdout, stderr = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = cli._serve(
                    argparse.Namespace(token_file=str(token_file), port=0, tenant="tenant-demo"),
                    stop,
                )
        finally:
            for sig, handler in saved.items():
                signal.signal(sig, handler)
        self.assertTrue(found.is_set(), stderr.getvalue() or "serve-fake did not create the token file")
        return code, stdout.getvalue(), stderr.getvalue()

    @contextlib.contextmanager
    def _token_unlink_guard(self, token_file: Path, *, windows: bool):
        """Record identity-check, close, and unlink order for one token path.

        When ``windows`` is set, unlink raises if that path still names an open
        descriptor, which is what Windows does, and ``os.name`` is ``nt``.
        """

        import scripts.v3.control_api.__main__ as cli

        events: list[str] = []
        opened: list[int] = []
        real_lstat = cli.os.lstat
        real_unlink = cli.os.unlink
        real_close = cli.os.close
        real_create = cli.create_token_file
        target = os.fspath(token_file)

        def still_open(descriptor: int) -> bool:
            # Use the saved lstat. os.lstat is patched to watching_lstat below,
            # and calling it from here would recurse.
            try:
                held = os.fstat(descriptor)
                current = real_lstat(target)
            except OSError:
                return False
            return (held.st_dev, held.st_ino) == (current.st_dev, current.st_ino)

        def tracking_create(path: str, token: str):
            device, inode, descriptor = real_create(path, token)
            opened.append(descriptor)
            return device, inode, descriptor

        def watching_lstat(path: str):
            if os.fspath(path) == target:
                events.append("lstat")
                held_open = bool(opened) and still_open(opened[-1])
                # Windows re-checks the path after close, immediately before unlink.
                if "close" in events:
                    self.assertFalse(held_open)
                else:
                    self.assertTrue(held_open)
            return real_lstat(path)

        def guarded_unlink(path: str) -> None:
            if os.fspath(path) != target:
                real_unlink(path)
                return
            if windows and any(still_open(descriptor) for descriptor in opened):
                raise PermissionError(
                    13, "The process cannot access the file because it is being used by another process"
                )
            if not windows:
                self.assertTrue(any(still_open(descriptor) for descriptor in opened))
            events.append("unlink")
            real_unlink(path)

        def tracking_close(descriptor: int) -> None:
            if descriptor in opened:
                events.append("close")
            real_close(descriptor)

        patches = [
            mock.patch.object(cli.os, "lstat", watching_lstat),
            mock.patch.object(cli.os, "unlink", guarded_unlink),
            mock.patch.object(cli.os, "close", tracking_close),
            mock.patch.object(cli, "create_token_file", tracking_create),
        ]
        if windows:
            patches.append(mock.patch.object(cli.os, "name", "nt"))
        with contextlib.ExitStack() as stack:
            for patch in patches:
                stack.enter_context(patch)
            try:
                yield events
            finally:
                for descriptor in opened:
                    try:
                        os.close(descriptor)
                    except OSError:
                        pass


def _child_env() -> dict[str, str]:
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "PYTHONPYCACHEPREFIX": _PYCACHE.name,
        "PYTHONUNBUFFERED": "1",
    }
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    return env


def _child_cmd(*args: str) -> list[str]:
    return [sys.executable, "-X", "utf8", "-m", "scripts.v3.control_api", *args]


def _assert_port_refuses_a_second_server(case: unittest.TestCase, service: Any, port: int) -> None:
    try:
        second = ControlHTTPServer(service, port=port)
    except OSError:
        return
    second.close()
    case.fail(f"a second server bound busy port {port}")


def _bind_options(*, windows: bool) -> list[tuple[int, object, int]]:
    """Socket options a ControlHTTPServer sets before bind.

    Only Windows defines socket.SO_EXCLUSIVEADDRUSE. Add or remove it to pick
    the platform branch the server takes. The option is not taken from os.name.
    """

    stack = build_fake_stack()
    recorded: list[tuple[int, object, int]] = []
    real_setsockopt = socket.socket.setsockopt
    exclusive = "SO_EXCLUSIVEADDRUSE"

    def recording(sock: socket.socket, level: int, option: object, value: int) -> None:
        recorded.append((level, option, value))
        if isinstance(option, int):
            real_setsockopt(sock, level, option, value)

    with contextlib.ExitStack() as patches:
        if windows:
            # A marker the recorder swallows, so the Windows-only option is
            # observed on every platform without reaching the OS.
            patches.enter_context(
                mock.patch.object(socket, "SO_EXCLUSIVEADDRUSE", exclusive, create=True)
            )
        elif hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            # None, not delattr: patch cleanup must restore the original.
            patches.enter_context(mock.patch.object(socket, "SO_EXCLUSIVEADDRUSE", None))
        patches.enter_context(mock.patch.object(socket.socket, "setsockopt", recording))
        server = ControlHTTPServer(stack.service)
    server.close()
    return recorded


# Own budget for one serve-fake process to print its ready line. This is not
# the suite cap. A child that never prints used to sit in readline until the
# 180s gate killed the file.
_SERVE_FAKE_READY_S = 25.0


def _stdout_line(proc: subprocess.Popen[str], timeout: float = _SERVE_FAKE_READY_S) -> str:
    """Read one stdout line on this thread, or "" if none arrives within ``timeout``.

    The read matches the passing ``serve-fake`` test: ``readline`` on the
    caller. A watchdog kills the child when the startup deadline passes so
    this wait cannot consume the suite cap. stderr is drained beside the
    read so a full pipe cannot stall the ready line.
    """

    _capture_stderr(proc)
    stdout = proc.stdout
    if stdout is None:
        return ""
    done = threading.Event()

    def watchdog() -> None:
        if not done.wait(timeout):
            proc.kill()

    started = time.perf_counter()
    threading.Thread(target=watchdog, daemon=True).start()
    try:
        return stdout.readline()
    finally:
        done.set()
        setattr(proc, "_ready_wait_s", time.perf_counter() - started)


def _ready_failure(proc: subprocess.Popen[str]) -> str:
    """stderr plus how long this thread waited for the ready line."""

    waited = getattr(proc, "_ready_wait_s", None)
    detail = _stderr_text(proc).strip()
    prefix = f"ready wait {waited:.1f}s" if isinstance(waited, float) else "ready wait unknown"
    return f"{prefix}\n{detail}" if detail else prefix or "serve-fake produced no ready line"


def _capture_stderr(proc: subprocess.Popen[str]) -> None:
    if getattr(proc, "_stderr_thread", None) is not None:
        return
    parts: list[str] = []
    setattr(proc, "_stderr_parts", parts)

    def drain() -> None:
        stderr = proc.stderr
        if stderr is None:
            return
        parts.append(stderr.read())

    reader = threading.Thread(target=drain, daemon=True)
    setattr(proc, "_stderr_thread", reader)
    reader.start()


def _stderr_text(proc: subprocess.Popen[str], timeout: float = 2) -> str:
    """stderr captured while waiting for the ready line, or a bounded read."""

    reader = getattr(proc, "_stderr_thread", None)
    parts = getattr(proc, "_stderr_parts", None)
    if reader is not None:
        reader.join(timeout)
        return "".join(parts or [])
    holder: dict[str, str] = {}

    def read() -> None:
        stderr = proc.stderr
        holder["text"] = stderr.read() if stderr is not None else ""

    fallback = threading.Thread(target=read, daemon=True)
    fallback.start()
    fallback.join(timeout)
    return holder.get("text", "")


def _file_id(path: Path) -> tuple[int, int]:
    info = path.lstat()
    return info.st_dev, info.st_ino



class EarlyErrorResponseTests(unittest.TestCase):
    """RFC 9112 section 9.6 early HTTP error responses while a request body is in flight."""

    def _start_early_reply_server(
        self,
        response_bytes: bytes | None,
        *,
        drain: bool = False,
    ) -> tuple[socket.socket, int, threading.Event]:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        port = listener.getsockname()[1]
        handled = threading.Event()

        def serve() -> None:
            try:
                listener.settimeout(5.0)
                conn, _ = listener.accept()
                try:
                    conn.settimeout(5.0)
                    buf = bytearray()
                    while b"\r\n\r\n" not in buf and len(buf) < 16384:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        buf += chunk
                    if response_bytes is not None:
                        conn.sendall(response_bytes)
                    try:
                        conn.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    if drain:
                        # RFC 9112 section 9.6: half-close write side, then drain unread peer bytes
                        # for up to 0.5 s before closing so TCP avoids RST on teardown.
                        deadline = time.monotonic() + 0.5
                        while True:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                break
                            conn.settimeout(remaining)
                            try:
                                if not conn.recv(65536):
                                    break
                            except (TimeoutError, OSError):
                                break
                finally:
                    conn.close()
            except OSError:
                pass
            finally:
                handled.set()
                listener.close()

        threading.Thread(target=serve, daemon=True).start()
        return listener, port, handled

    def test_client_reads_early_413_response_after_peer_reset_during_body_write(self) -> None:
        payload = b'{"error":"body_too_large"}'
        reply = (
            b"HTTP/1.1 413 Request Entity Too Large\r\n"
            b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(payload)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + payload
        )

        # Deterministic check for ConnectionResetError, BrokenPipeError, and ConnectionAbortedError
        # raised while sending the request body after headers were flushed.
        for exc_cls, err_no in (
            (ConnectionResetError, errno.ECONNRESET),
            (BrokenPipeError, errno.EPIPE),
            (ConnectionAbortedError, errno.ECONNABORTED),
        ):
            with self.subTest(exc=exc_cls.__name__):
                _, port, handled = self._start_early_reply_server(reply)
                real_send = http.client.HTTPConnection.send
                send_calls = 0

                def fail_on_body_send(conn: http.client.HTTPConnection, data: Any) -> None:
                    nonlocal send_calls
                    send_calls += 1
                    if send_calls == 1:
                        real_send(conn, data)
                        return
                    self.assertTrue(handled.wait(2.0))
                    raise exc_cls(err_no, "simulated write reset after early 413")

                client = ControlClient(f"http://127.0.0.1:{port}", "t" * 40)
                with mock.patch.object(http.client.HTTPConnection, "send", fail_on_body_send):
                    with self.assertRaises(ControlRpcError) as raised:
                        client.call(
                            "session.run",
                            {"engine": "claude", "session": "s-one", "prompt": "p" * (65 * 1024)},
                        )
                self.assertEqual(err.TOO_LARGE, raised.exception.code)
                self.assertEqual("body_too_large", raised.exception.message)
                self.assertGreaterEqual(send_calls, 2)

        # Cross-platform real socket end-to-end check with a 4 MiB body against a peer
        # that half-closes and drains unread bytes per RFC 9112 section 9.6.
        _, port, handled = self._start_early_reply_server(reply, drain=True)
        client = ControlClient(f"http://127.0.0.1:{port}", "t" * 40)
        status, _, body = client.request("POST", "/v1/rpc", b"x" * (4 * 1024 * 1024))
        self.assertTrue(handled.wait(2.0))
        self.assertEqual(413, status)
        self.assertEqual(payload, body)

        # Zero-drain abrupt-reset raw-socket check: Winsock discards unread client
        # receive-buffer bytes on a zero-drain peer RST, whereas POSIX preserves
        # buffered response bytes for getresponse().
        if os.name != "nt":
            _, port, handled = self._start_early_reply_server(reply, drain=False)
            client = ControlClient(f"http://127.0.0.1:{port}", "t" * 40)
            status, _, body = client.request("POST", "/v1/rpc", b"x" * (4 * 1024 * 1024))
            self.assertTrue(handled.wait(2.0))
            self.assertEqual(413, status)
            self.assertEqual(payload, body)

    def test_client_reraises_write_error_when_peer_sends_no_or_truncated_response(self) -> None:
        truncated = (
            b"HTTP/1.1 413 Request Entity Too Large\r\n"
            b"Content-Type: application/json\r\n"
            b"Content-Length: 100\r\n"
            b"Connection: close\r\n\r\n"
            b'{"error":'
        )
        for label, reply in (("empty_close", None), ("truncated_body", truncated)):
            with self.subTest(case=label):
                _, port, handled = self._start_early_reply_server(reply)
                real_send = http.client.HTTPConnection.send
                send_calls = 0

                def fail_on_body_send(conn: http.client.HTTPConnection, data: Any) -> None:
                    nonlocal send_calls
                    send_calls += 1
                    if send_calls == 1:
                        real_send(conn, data)
                        return
                    self.assertTrue(handled.wait(2.0))
                    raise ConnectionResetError(errno.ECONNRESET, "peer reset without valid response")

                client = ControlClient(f"http://127.0.0.1:{port}", "t" * 40)
                with mock.patch.object(http.client.HTTPConnection, "send", fail_on_body_send):
                    with self.assertRaises(ConnectionResetError) as raised:
                        client.request("POST", "/v1/rpc", b"x" * (65 * 1024))
                self.assertEqual(errno.ECONNRESET, raised.exception.errno)

    def test_server_413_sends_connection_close_and_drains_oversized_body_cleanly(self) -> None:
        live = Live()
        self.addCleanup(live.close)
        raw = socket.create_connection(("127.0.0.1", live.server.port), timeout=5)
        self.addCleanup(raw.close)
        body = b"x" * (70 * 1024)
        header = (
            f"POST /v1/rpc HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{live.server.port}\r\n"
            f"Authorization: Bearer {live.control}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode("ascii")
        raw.sendall(header)
        readable, _, _ = select.select([raw], [], [], 2.0)
        self.assertTrue(readable, "server did not emit early 413 after oversized Content-Length")
        chunk_size = 16 * 1024
        for offset in range(0, len(body), chunk_size):
            try:
                raw.sendall(body[offset : offset + chunk_size])
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError) as exc:
                self.fail(f"server reset socket during oversized body write before drain: {exc}")
        try:
            raw.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        chunks: list[bytes] = []
        while True:
            try:
                piece = raw.recv(4096)
            except ConnectionResetError as exc:
                self.fail(f"server reset socket before client read 413 response: {exc}")
            if not piece:
                break
            chunks.append(piece)
        observed = b"".join(chunks)
        self.assertIn(b"HTTP/1.1 413", observed)
        self.assertIn(b"connection: close", observed.lower())
        self.assertIn(b"body_too_large", observed)

    def test_server_early_close_drain_is_bounded_against_slow_or_huge_peer(self) -> None:
        stack = build_fake_stack()
        server = ControlHTTPServer(stack.service, max_connections=2).start()
        self.addCleanup(server.stop)
        token = stack.issue("op-a", "tenant-a", {SCOPE_CONTROL, SCOPE_OBSERVE})

        slow = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        self.addCleanup(slow.close)
        slow.sendall(
            (
                f"POST /v1/rpc HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                f"Content-Type: application/json\r\n"
                f"Content-Length: {10 * 1024 * 1024}\r\n\r\n"
            ).encode("ascii")
        )
        readable, _, _ = select.select([slow], [], [], 2.0)
        self.assertTrue(readable)
        first = slow.recv(4096)
        self.assertIn(b"HTTP/1.1 413", first)
        self.assertIn(b"connection: close", first.lower())

        started = time.monotonic()
        saw_close = False
        while time.monotonic() - started < 2.5:
            time.sleep(0.05)
            try:
                slow.sendall(b"X" * 1024)
            except OSError:
                saw_close = True
                break
        self.assertTrue(saw_close, "server did not bound early-close drain against slowloris peer")
        self.assertLess(time.monotonic() - started, 2.0)

        client = ControlClient(server.url, token)
        with self.assertRaises(ControlRpcError) as raised:
            client.call(
                "session.run",
                {"engine": "claude", "session": "s-one", "prompt": "p" * (512 * 1024)},
            )
        self.assertEqual(err.TOO_LARGE, raised.exception.code)
        self.assertEqual("body_too_large", raised.exception.message)
        self.assertEqual("tenant-a", client.call("service.info")["tenant"])

if __name__ == "__main__":
    unittest.main()
