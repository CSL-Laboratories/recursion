"""Unit and integration tests for zero-custody ``child_env.egress_broker``."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import socket
import stat
import tempfile
import threading
import types
import unittest
from unittest import mock

from recursion_core.child_env import egress_broker as eb
from recursion_core.child_env import policy as child_policy
from recursion_core.control_transport.peercred import PeerCred

HAS_POSIX_UDS = os.name != "nt" and hasattr(socket, "AF_UNIX") and hasattr(os, "geteuid")


class _FakeStat:
    def __init__(self, mode: int, uid: int) -> None:
        self.st_mode = mode
        self.st_uid = uid


class _FakeSock:
    def __init__(self) -> None:
        self.sent = bytearray()
        self.closed = False

    def sendall(self, data: bytes) -> None:
        self.sent.extend(data)

    def close(self) -> None:
        self.closed = True


class EgressUrlAndSsrfTests(unittest.TestCase):
    def test_loopback_http_targets_allowed_and_canonicalized(self) -> None:
        cases = (
            ("http://127.0.0.1:8080/v1/chat/completions", "127.0.0.1", 8080, "127.0.0.1"),
            ("http://localhost:11434/v1", "localhost", 11434, "127.0.0.1"),
            ("http://[::1]:8000/v1/chat/completions", "::1", 8000, "::1"),
        )
        for url, host, port, dial in cases:
            with self.subTest(url=url):
                target = eb.validate_egress(url)
                self.assertEqual(target.transport, "loopback_http")
                self.assertEqual((target.host, target.port, target.resolved_ips), (host, port, (dial,)))
        no_loop = eb.EgressPolicy(allow_loopback_http=False)
        with self.assertRaises(eb.EgressRefused) as ctx:
            eb.validate_egress("http://127.0.0.1:8080/v1", policy=no_loop)
        self.assertEqual(ctx.exception.cause, "loopback_http_disabled")

    def test_plaintext_non_loopback_http_always_refused(self) -> None:
        for url in (
            "http://api.openai.com/v1/chat/completions",
            "http://example.com/v1",
            "http://10.0.0.1:8080/v1",
            "http://169.254.169.254/latest/meta-data",
            "http://192.168.1.10:8000/v1",
        ):
            with self.subTest(url=url), self.assertRaises(eb.EgressRefused) as ctx:
                eb.validate_egress(url)
            self.assertEqual(ctx.exception.cause, "plaintext_http_refused")

    def test_https_allowlist_and_ssrf_ip_blocks(self) -> None:
        for host in ("api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.x.ai"):
            target = eb.validate_egress(f"https://{host}/v1/chat/completions", resolver=lambda _h, _p: ("93.184.216.34",))
            self.assertEqual((target.transport, target.host, target.port), ("https", host, 443))

        for bad_url in (
            "https://evil.example/v1",
            "https://api.openai.com.evil.example/v1",
            "https://sub.api.openai.com/v1",
        ):
            with self.subTest(url=bad_url), self.assertRaises(eb.EgressRefused) as ctx:
                eb.validate_egress(bad_url)
            self.assertEqual(ctx.exception.cause, "https_host_not_allowlisted")

        # Cloud metadata hostnames stay refused even if mistakenly added to an allowlist.
        loose = eb.EgressPolicy(allowed_https_hosts=frozenset({
            "metadata.google.internal", "metadata.goog", "instance-data",
            "169.254.169.254", "10.0.0.1", "172.16.0.1", "192.168.1.1",
            "100.64.0.1", "127.0.0.1", "::1", "fe80::1", "fc00::1", "fd00:ec2::254",
            "::ffff:169.254.169.254", "64:ff9b::10.0.0.1", "0.0.0.0",
        }))
        ssrf_cases = (
            ("https://metadata.google.internal/computeMetadata/v1", "ssrf_metadata_refused"),
            ("https://metadata.goog/v1", "ssrf_metadata_refused"),
            ("https://instance-data/latest", "ssrf_metadata_refused"),
            ("https://169.254.169.254/latest", "ssrf_metadata_refused"),
            ("https://[fd00:ec2::254]/latest", "ssrf_metadata_refused"),
            ("https://[::ffff:169.254.169.254]/latest", "ssrf_metadata_refused"),
            ("https://169.254.10.20/v1", "ssrf_link_local_refused"),
            ("https://[fe80::1]/v1", "ssrf_link_local_refused"),
            ("https://100.64.0.1/v1", "ssrf_cgnat_refused"),
            ("https://10.0.0.1/v1", "ssrf_private_ip_refused"),
            ("https://172.16.0.1/v1", "ssrf_private_ip_refused"),
            ("https://192.168.1.1/v1", "ssrf_private_ip_refused"),
            ("https://[fc00::1]/v1", "ssrf_private_ip_refused"),
            ("https://127.0.0.1/v1", "ssrf_loopback_refused"),
            ("https://[::1]/v1", "ssrf_loopback_refused"),
            ("https://0.0.0.0/v1", "ssrf_reserved_ip_refused"),
            ("https://[64:ff9b::10.0.0.1]/v1", "ssrf_reserved_ip_refused"),
        )
        for url, expected in ssrf_cases:
            with self.subTest(url=url), self.assertRaises(eb.EgressRefused) as ctx:
                eb.validate_egress(url, policy=loose)
            self.assertEqual(ctx.exception.cause, expected)

    def test_obfuscated_ip_and_malformed_urls_refused(self) -> None:
        for url in (
            "http://127.1:8080/v1",
            "http://0x7f.0.0.1:8080/v1",
            "http://2130706433:8080/v1",
            "https://0xa9fea9fe/v1",
        ):
            with self.subTest(url=url), self.assertRaises(eb.EgressRefused) as ctx:
                eb.validate_egress(url)
            self.assertEqual(ctx.exception.cause, "host_obfuscated")

        for bad in (
            "", None, 123, "ftp://api.openai.com/v1", "file:///etc/passwd",
            "https://user:secretpass@api.openai.com/v1",
            "https://api.openai.com/v1?api_key=leak",
            "https://api.openai.com/v1#frag",
            "https://api.openai.com/v1/../secret",
            "https://[:::]", "https://api.openai.com:0/v1",
            "https://api.openai.com/v1\r\nX-Inject: 1",
        ):
            with self.subTest(bad=repr(bad)[:48]), self.assertRaises(eb.EgressRefused) as ctx:
                eb.validate_egress(bad)
            self.assertNotIn("secretpass", str(ctx.exception))
            self.assertNotIn("leak", str(ctx.exception))

    def test_dns_rebinding_guard_blocks_private_answers_and_pins_public_ip(self) -> None:
        for bad_ip, cause in (
            ("169.254.169.254", "ssrf_metadata_refused"),
            ("10.0.0.5", "ssrf_private_ip_refused"),
            ("100.64.1.2", "ssrf_cgnat_refused"),
            ("127.0.0.1", "ssrf_loopback_refused"),
            ("::ffff:10.1.2.3", "ssrf_private_ip_refused"),
        ):
            with self.subTest(ip=bad_ip), self.assertRaises(eb.EgressRefused) as ctx:
                eb.validate_egress("https://api.openai.com/v1", resolver=lambda _h, _p, ip=bad_ip: (ip,))
            self.assertEqual(ctx.exception.cause, cause)
        with self.assertRaises(eb.EgressRefused) as ctx:
            eb.validate_egress("https://api.openai.com/v1", resolver=lambda _h, _p: ())
        self.assertEqual(ctx.exception.cause, "dns_lookup_empty")
        pinned = eb.validate_egress("https://api.openai.com/v1", resolver=lambda _h, _p: ("93.184.216.34",))
        self.assertEqual(pinned.resolved_ips, ("93.184.216.34",))


class ProxyAndZeroCustodyTests(unittest.TestCase):
    def test_proxy_and_no_proxy_policy_enforced_without_echoing_entries(self) -> None:
        bad_envs = (
            ({"HTTPS_PROXY": "http://u:secretpw@proxy.local:8080"}, "proxy_userinfo"),
            ({"ALL_PROXY": "gopher://proxy.local:1080"}, "proxy_malformed"),
            ({"HTTPS_PROXY": "http://127.0.0.1:3128", "NO_PROXY": "*"}, "no_proxy_wildcard"),
            ({"HTTPS_PROXY": "http://127.0.0.1:3128", "NO_PROXY": "0.0.0.0/1,128.0.0.0/1"}, "no_proxy_wildcard"),
            ({"HTTPS_PROXY": "http://127.0.0.1:3128", "NO_PROXY": "api.openai.com"}, "no_proxy_engine_host"),
            ({"HTTPS_PROXY": "http://127.0.0.1:3128", "NO_PROXY": "10.0.0.0/8/8"}, "no_proxy_unparseable"),
        )
        for env, cause in bad_envs:
            with self.subTest(cause=cause, env=sorted(env)), self.assertRaises(eb.EgressRefused) as ctx:
                eb.validate_egress("https://api.openai.com/v1", env=env)
            self.assertEqual(ctx.exception.cause, cause)
            self.assertNotIn("secretpw", str(ctx.exception))
            self.assertNotIn("10.0.0.0/8/8", str(ctx.exception))

        safe_env = {"HTTPS_PROXY": "http://127.0.0.1:3128", "NO_PROXY": "localhost,127.0.0.1"}
        ok_https = eb.validate_egress("https://api.openai.com/v1", env=safe_env, resolver=lambda _h, _p: ("93.184.216.34",))
        ok_loop = eb.validate_egress("http://127.0.0.1:8080/v1", env=safe_env)
        self.assertEqual((ok_https.transport, ok_loop.transport), ("https", "loopback_http"))

    def test_zero_custody_auth_injection_strictly_at_socket_write_boundary(self) -> None:
        secret = "tok-ephemeral-00001"
        calls = 0

        def read_secret() -> str:
            nonlocal calls
            calls += 1
            return secret

        broker = eb.EgressBroker()
        provider = eb.bearer_auth_provider(read_secret)
        target = broker.validate("http://127.0.0.1:8080/v1/chat/completions")
        self.assertEqual(calls, 0)
        self.assertNotIn(secret, repr(broker))
        self.assertNotIn(secret, repr(target))
        self.assertNotIn(secret, repr(broker.policy))

        sock = _FakeSock()
        broker.write_http_request(
            sock, target, "POST", "/v1/chat/completions",
            {"content-type": "application/json"}, b'{"model":"m"}', auth_provider=provider,
        )
        self.assertEqual(calls, 1)
        wire = sock.sent.decode("ascii")
        self.assertIn(f"authorization: Bearer {secret}\r\n", wire)
        self.assertNotIn(secret, repr(broker))
        self.assertNotIn(secret, repr(target))

        # Raw Authorization in base headers is refused; subscription OAuth mark is refused.
        with self.assertRaises(eb.EgressRefused) as ctx1:
            broker.write_http_request(sock, target, "POST", "/v1", {"Authorization": "Bearer raw"}, b"{}")
        self.assertEqual(ctx1.exception.cause, "credential_header_must_use_provider")

        bad_provider = eb.bearer_auth_provider(lambda: "sk-ant-oat-fake-sub-token")
        with self.assertRaises(eb.EgressRefused) as ctx2:
            broker.write_http_request(sock, target, "POST", "/v1", {}, b"{}", auth_provider=bad_provider)
        self.assertEqual(ctx2.exception.cause, "subscription_token_refused")
        self.assertNotIn("sk-ant-oat", str(ctx2.exception))

        crlf_provider = eb.bearer_auth_provider(lambda: "ok\r\nX-Evil: 1")
        with self.assertRaises(eb.EgressRefused) as ctx3:
            broker.write_http_request(sock, target, "POST", "/v1", {}, b"{}", auth_provider=crlf_provider)
        self.assertEqual(ctx3.exception.cause, "header_value_invalid")

    def test_loopback_open_socket_and_write_zero_leaks(self) -> None:
        received = bytearray()
        ready = threading.Event()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        def accept_one() -> None:
            ready.set()
            conn, _addr = srv.accept()
            with conn:
                conn.settimeout(2.0)
                received.extend(conn.recv(4096))

        thread = threading.Thread(target=accept_one, daemon=True)
        thread.start()
        ready.wait(2.0)
        broker = eb.EgressBroker()
        try:
            sock, target = broker.open_socket(f"http://127.0.0.1:{port}/v1/chat/completions", timeout_s=2.0)
            try:
                broker.write_http_request(sock, target, "POST", "/v1/chat/completions",
                                          {"content-type": "application/json"}, b"{}")
            finally:
                sock.close()
            thread.join(2.0)
        finally:
            srv.close()
        self.assertIn(b"POST /v1/chat/completions HTTP/1.1", bytes(received))


class UdsValidationAndPeerCredTests(unittest.TestCase):
    def test_uds_structural_and_mocked_posix_security_checks(self) -> None:
        for bad, cause in (
            ("unix://relative/path.sock", "uds_path_unsafe"),
            ("unix:///tmp/../etc/x.sock", "uds_path_unsafe"),
            ("unix:///proc/self/fd/3", "uds_path_perspective"),
            ("unix:///tmp/a.sock?k=v", "uds_path_malformed"),
            ("unix:///tmp/a.sock#frag", "uds_path_malformed"),
        ):
            with self.subTest(bad=bad), self.assertRaises(eb.EgressRefused) as ctx:
                eb.validate_egress(bad)
            self.assertEqual(ctx.exception.cause, cause)

        with self.assertRaises(eb.EgressRefused) as dis:
            eb.validate_egress("unix:///tmp/a.sock", policy=eb.EgressPolicy(allow_uds=False))
        self.assertEqual(dis.exception.cause, "uds_disabled")

        if not HAS_POSIX_UDS:
            with self.assertRaises(eb.EgressRefused) as unsup:
                eb.validate_egress("unix:///tmp/local.sock")
            self.assertEqual(unsup.exception.cause, "uds_unsupported")

        # Simulated POSIX stat/UID checks run on every OS including Windows.
        fake_os = types.SimpleNamespace(
            name="posix", geteuid=lambda: 1000, path=os.path,
            lstat=lambda _p: _FakeStat(stat.S_IFSOCK | 0o600, 1000),
        )
        with (
            mock.patch.object(eb, "os", fake_os),
            mock.patch.object(eb, "socket", types.SimpleNamespace(AF_UNIX=1)),
            mock.patch.object(child_policy, "_resolve", return_value=("/run/user/1000", False, None)),
            mock.patch.object(child_policy, "_owned_chain", return_value=True),
        ):
            ok = eb.validate_egress("unix:///run/user/1000/llm.sock")
            self.assertEqual((ok.transport, ok.uds_path), ("uds", os.path.join("/run/user/1000", "llm.sock")))

            for mode, uid, cause in (
                (stat.S_IFLNK | 0o777, 1000, "uds_symlink_refused"),
                (stat.S_IFREG | 0o600, 1000, "uds_not_socket"),
                (stat.S_IFSOCK | 0o666, 1000, "uds_permissions_unsafe"),
                (stat.S_IFSOCK | 0o620, 1000, "uds_permissions_unsafe"),
                (stat.S_IFSOCK | 0o600, 2000, "uds_uid_mismatch"),
            ):
                fake_os.lstat = lambda _p, m=mode, u=uid: _FakeStat(m, u)
                with self.subTest(cause=cause), self.assertRaises(eb.EgressRefused) as ctx:
                    eb.validate_egress("unix:///run/user/1000/llm.sock")
                self.assertEqual(ctx.exception.cause, cause)

        # PeerCred verification: matching UID passes, wrong UID or OSError refuses.
        with mock.patch.object(eb, "get_peer_cred", return_value=PeerCred(pid=123, uid=1000, gid=1000)):
            cred = eb.verify_uds_peer(mock.Mock(), expected_uid=1000)
            self.assertEqual(cred.uid, 1000)
            with self.assertRaises(eb.EgressRefused) as mismatch:
                eb.verify_uds_peer(mock.Mock(), expected_uid=1001)
            self.assertEqual(mismatch.exception.cause, "uds_peer_uid_mismatch")
        with mock.patch.object(eb, "get_peer_cred", side_effect=OSError("unsupported")):
            with self.assertRaises(eb.EgressRefused) as failed:
                eb.verify_uds_peer(mock.Mock(), expected_uid=1000)
            self.assertEqual(failed.exception.cause, "uds_peercred_failed")

    @unittest.skipUnless(HAS_POSIX_UDS, "requires POSIX AF_UNIX and os.geteuid")
    def test_real_posix_af_unix_socket_validation_and_peercred(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="gv5-uds-"))
        os.chmod(tmp, 0o700)
        self.addCleanup(shutil.rmtree, tmp, True)
        sock_path = tmp / "engine.sock"
        link_path = tmp / "link.sock"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(sock_path))
            os.chmod(sock_path, 0o600)
            srv.listen(2)
            os.symlink(sock_path, link_path)

            # Symlink refused before connect.
            with self.assertRaises(eb.EgressRefused) as sym:
                eb.validate_egress(f"unix://{link_path}")
            self.assertEqual(sym.exception.cause, "uds_symlink_refused")

            # Owner-only socket passes validation and live peercred connect.
            accepted = threading.Event()

            def serve_one() -> None:
                conn, _ = srv.accept()
                accepted.set()
                conn.close()

            t = threading.Thread(target=serve_one, daemon=True)
            t.start()
            broker = eb.EgressBroker()
            client, target = broker.open_socket(f"unix://{sock_path}", timeout_s=2.0)
            try:
                self.assertEqual(target.transport, "uds")
                self.assertTrue(accepted.wait(2.0))
            finally:
                client.close()
                t.join(2.0)

            # World-writable socket refused.
            os.chmod(sock_path, 0o666)
            with self.assertRaises(eb.EgressRefused) as perms:
                eb.validate_egress(f"unix://{sock_path}")
            self.assertEqual(perms.exception.cause, "uds_permissions_unsafe")
        finally:
            srv.close()

    @unittest.skipUnless(os.name == "posix", "POSIX fd >= 1024 test")
    def test_posix_high_fd_above_1024_polls_without_select_range_error(self) -> None:
        import resource
        import selectors

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        if hard != resource.RLIM_INFINITY and hard < 1100:
            self.skipTest("RLIMIT_NOFILE hard limit < 1100")
        target_soft = 1200 if hard == resource.RLIM_INFINITY else min(1200, hard)
        if soft < target_soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target_soft, hard))
            self.addCleanup(resource.setrlimit, resource.RLIMIT_NOFILE, (soft, hard))

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(2)
        received = bytearray()

        def serve() -> None:
            conn, _ = srv.accept()
            try:
                conn.settimeout(2.0)
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    received.extend(chunk)
                    if b'{"high_fd":true}' in received:
                        break
            finally:
                conn.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        filler_fds: list[int] = []
        sock = None
        try:
            while not filler_fds or filler_fds[-1] < 1050:
                filler_fds.append(os.open(os.devnull, os.O_RDONLY))
            broker = eb.EgressBroker()
            cancel = threading.Event()
            sock, target = broker.open_socket(
                f"http://127.0.0.1:{port}/v1/chat/completions", timeout_s=2.0, cancel_event=cancel,
            )
            self.assertGreaterEqual(sock.fileno(), 1024)
            self.assertTrue(eb._wait_socket(sock, selectors.EVENT_WRITE, 0.05, connect=True))
            eb._wait_socket(sock, selectors.EVENT_READ, 0.01)
            broker.write_http_request(
                sock, target, "POST", "/v1/chat/completions", {}, b'{"high_fd":true}',
                cancel_event=cancel, timeout_s=2.0,
            )
        finally:
            if sock is not None:
                sock.close()
            thread.join(2.0)
            srv.close()
            for fd in filler_fds:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self.assertIn(b'{"high_fd":true}', bytes(received))


if __name__ == "__main__":
    unittest.main()
