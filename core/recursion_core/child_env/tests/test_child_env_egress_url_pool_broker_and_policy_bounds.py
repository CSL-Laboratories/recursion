"""Bounds and type contracts for the egress URL, pool and broker modules, ``launch`` and ``policy``.

Every case runs on every host, with no skip: the POSIX builder and ``spawn`` run against an in-memory ``os`` whose
folders are all root's, and no test opens a network connection, looks up a name or starts a process. Values that look
like secrets are made up.
"""

from __future__ import annotations

import os
import posixpath
import socket
import ssl
import stat
import threading
import types
import unittest
from unittest import mock

from recursion_core.child_env import _egress_pool as ep
from recursion_core.child_env import _egress_url as eu
from recursion_core.child_env import egress_broker as eb
from recursion_core.child_env import launch, policy

PUBLIC_IP = "93.184.216.34"
CHAT_URL = "https://api.openai.com/v1/chat/completions"
LOOP_URL = "http://127.0.0.1:8080/v1"
KEY_A = ("https", "https://a.example", (PUBLIC_IP,), 443, None, None, "default")
KEY_B = ("https", "https://b.example", (PUBLIC_IP,), 443, None, None, "default")
NAN, INF = float("nan"), float("inf")
HUGE = 10 ** 400  # an int no float can hold
SURROGATE = "\ud800"
HOME = "/home/route"
NT_HOME = os.path.join(os.path.abspath(os.sep), "Users", "someone", "route-home")
OAUTH, BEDROCK = "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK"


class Posing(str):
    """Text that compares equal to ``like`` while the process would be given the real characters."""

    def __new__(cls, text: str, like: str):
        self = super().__new__(cls, text)
        self.like = like
        return self

    def __eq__(self, other: object) -> bool:
        return other == self.like

    def __ne__(self, other: object) -> bool:
        return other != self.like

    __hash__ = str.__hash__


class Formatted(str):
    """Text that writes something else when it is put into an f-string."""

    def __format__(self, _spec: str) -> str:
        return "GET / HTTP/1.1\r\nx-planted: 1\r\n\r\nPOST"


class FakeSock:
    """An open socket with no file descriptor. ``send`` takes everything."""

    def __init__(self) -> None:
        self.sent, self.closed, self.timeouts = bytearray(), 0, []

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)

    def send(self, data) -> int:
        self.sent.extend(data)
        return len(data)

    def sendall(self, data) -> None:
        self.sent.extend(data)

    def close(self) -> None:
        self.closed += 1


class _Case(unittest.TestCase):
    def setUp(self) -> None:
        for owner, name in ((socket, "getaddrinfo"), (socket.socket, "connect"), (socket.socket, "connect_ex")):
            guard = mock.patch.object(owner, name, side_effect=AssertionError(f"live I/O: {name}"))
            guard.start()
            self.addCleanup(guard.stop)

    def cause(self, expected: str, call, *args, **kwargs) -> Exception:
        """The refusal ``call`` raises; any other result or error is a plain failure that shows it."""

        try:
            got = call(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - what master raised instead of a refusal is the finding
            got = exc
        self.assertEqual(expected, getattr(got, "cause", None), f"{type(got).__name__}: {ascii(got)[:300]}")
        return got

    def times_out(self, call, *args, **kwargs) -> None:
        try:
            got = call(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001
            got = exc
        self.assertIs(eb.EgressTimeout, type(got), ascii(got)[:300])


class EgressUrlTests(_Case):
    def test_metadata_and_credential_endpoints_have_the_metadata_cause(self) -> None:
        endpoints = (
            "169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200", "168.63.129.16",
            "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "fd00:c1::a9fe:a9fe", "fd00:42::42",
        )
        for text in endpoints:
            spellings = [text]
            if ":" in text:
                spellings += [text.upper(), f"[{text}]"]
            else:
                spellings += [f"::ffff:{text}", f"[::FFFF:{text}]"]
            for spelling in spellings:
                with self.subTest(spelling=spelling):
                    self.assertEqual("ssrf_metadata_refused", eu.validate_ip_address(spelling))
        # Allowlisted by mistake, or the answer to a lookup of an allowlisted name: still refused as metadata.
        loose = eb.EgressPolicy(allowed_https_hosts=frozenset(endpoints))
        for text in endpoints:
            host = f"[{text}]" if ":" in text else text
            with self.subTest(host=host):
                self.cause("ssrf_metadata_refused", eb.validate_egress, f"https://{host}/v1", policy=loose)
                self.cause("ssrf_metadata_refused", eb.validate_egress, CHAT_URL, resolver=lambda _h, _p, ip=text: (ip,))

    def test_deprecated_site_local_and_relay_ranges_are_not_public(self) -> None:
        cases = (
            ("fec0::1", "ssrf_private_ip_refused"), ("[fec0:0:0:ffff::1]", "ssrf_private_ip_refused"),
            ("feff:ffff::1", "ssrf_private_ip_refused"), ("192.88.99.1", "ssrf_reserved_ip_refused"),
            ("::ffff:192.88.99.1", "ssrf_reserved_ip_refused"),
        )
        for text, expected in cases:
            with self.subTest(ip=text):
                self.assertEqual(expected, eu.validate_ip_address(text))
                self.cause(expected, eb.validate_egress, CHAT_URL, resolver=lambda _h, _p, ip=text: (PUBLIC_IP, ip))
        for text in (PUBLIC_IP, "192.88.98.255", "192.88.100.0", "2606:2800:220:1:248:1893:25c8:1946"):
            with self.subTest(public=text):
                self.assertIsNone(eu.validate_ip_address(text))

    def test_ipv4_carried_in_ipv6_and_special_ranges_stay_refused(self) -> None:
        for text in ("::ffff:0:169.254.169.254", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "::169.254.169.254",
                     "2002:a9fe:a9fe::1", "2001::1", "2001:db8::1", "5f00::1", "100::1", "fe80::1", "ff02::1", "::", "::1",
                     "fe80::1%eth0", "fd00:ec2::254%1", "169.254.169.254.", "0xa9fea9fe", "169.254.169.254\n", "8.8.8.8 "):
            with self.subTest(ip=text):
                self.assertIsNotNone(eu.validate_ip_address(text))

    def test_hosts_in_other_spellings_never_reach_a_lookup(self) -> None:
        asked: list = []
        for url in ("https://0xa9fea9fe/", "https://0251.0376.0251.0376/", "https://2852039166/", "https://169.254.43518/",
                    "https://[fe80::1%25eth0]/", "https://u@169.254.169.254/", "https://api.openai.com\\@evil.example/",
                    "https://api.openai.com\x00.evil.example/", "https://api.openai.com/\r\nx: 1",
                    "https://api.openai.com%2eevil.example/", "https://169.254.169.254../"):
            with self.subTest(url=ascii(url)), self.assertRaises(eb.EgressRefused):
                eb.validate_egress(url, resolver=lambda *args: asked.append(args) or (PUBLIC_IP,))
        self.assertEqual([], asked)

    def test_a_target_is_an_exact_str(self) -> None:
        class Short(str):
            def __len__(self) -> int:
                return 1

        target = Short(CHAT_URL + "/" + "a" * 5000)  # over the length limit, which asked the object itself
        self.cause("target_malformed", eb.validate_egress, target, resolver=lambda _h, _p: (PUBLIC_IP,))

    def test_a_name_idna_cannot_encode_is_a_dns_refusal(self) -> None:
        for error in (UnicodeError("label too long"), UnicodeEncodeError("idna", "a..b", 2, 3, "label empty"),
                      socket.gaierror("no such name")):
            with self.subTest(error=type(error).__name__), mock.patch.object(socket, "getaddrinfo", side_effect=error):
                self.cause("dns_lookup_failed", eb.validate_egress, CHAT_URL)


class EgressPolicyTests(_Case):
    def test_the_allowlist_is_copied_when_the_policy_is_made(self) -> None:
        hosts = {"api.openai.com"}
        rules = eb.EgressPolicy(allowed_https_hosts=hosts)
        hosts.add("evil.example")
        self.cause("https_host_not_allowlisted", eb.validate_egress, "https://evil.example/", policy=rules,
                   resolver=lambda _h, _p: (PUBLIC_IP,))
        self.assertEqual("https", eb.validate_egress(CHAT_URL, policy=rules, resolver=lambda _h, _p: (PUBLIC_IP,)).transport)
        self.assertEqual(rules, eb.EgressPolicy(allowed_https_hosts=["api.openai.com"]))
        self.assertIsInstance(hash(rules), int)

    def test_a_no_proxy_name_unset_during_the_check_is_absent(self) -> None:
        class Racing(dict):
            """Another thread unsets NO_PROXY right after the membership test."""

            def __contains__(self, name: object) -> bool:
                present = super().__contains__(name)
                if name == "NO_PROXY" and self.armed:
                    self.pop("NO_PROXY", None)
                return present

        env = Racing(HTTPS_PROXY="http://127.0.0.1:3128", NO_PROXY="localhost")
        env.armed = False
        self.assertTrue(eb._check_proxy_env(env, "api.openai.com", "https", is_loopback=False))
        env.armed = True
        try:
            required = eb._check_proxy_env(env, "api.openai.com", "https", is_loopback=False)
        except KeyError as exc:
            self.fail(f"KeyError instead of an answer: {exc}")
        self.assertTrue(required)
        self.cause("no_proxy_unparseable", eb._check_proxy_env, {"NO_PROXY": None}, "api.openai.com", "https", is_loopback=False)


class TimeoutBoundsTests(_Case):
    BAD = (NAN, INF, -INF, 0, 0.0, -1, True, HUGE, -HUGE, "5")

    def setUp(self) -> None:
        self.pair = socket.socketpair()  # before the guard: on Windows the pair is made by a loopback connect
        for end in self.pair:
            self.addCleanup(end.close)
        super().setUp()

    def test_only_a_finite_positive_number_is_a_timeout(self) -> None:
        dialled: list = []
        broker = eb.EgressBroker()
        self.addCleanup(broker.close)
        target = eb.validate_egress(LOOP_URL, env={})
        with mock.patch.object(eb, "_dial_pinned_ips", side_effect=lambda *a, **k: dialled.append(a) or FakeSock()):
            for bad in (*self.BAD, None):
                with self.subTest(open=ascii(bad)[:12]):
                    self.times_out(broker.open_socket, LOOP_URL, env={}, timeout_s=bad)
        self.assertEqual([], dialled)
        for bad in self.BAD:
            for cancel in (None, threading.Event()):
                sock = FakeSock()
                with self.subTest(write=ascii(bad)[:12], cancel=cancel is not None):
                    self.times_out(broker.write_http_request, sock, target, "POST", "/v1", {}, b"{}", timeout_s=bad,
                                   cancel_event=cancel)
                    self.times_out(eb._send_all_cancellable, sock, b"x", cancel_event=cancel, timeout_s=bad, clock=lambda: 0.0)
                    self.assertEqual(b"", bytes(sock.sent))
            with self.subTest(dns=ascii(bad)[:12]):
                self.times_out(eb.validate_egress, CHAT_URL, resolver=lambda _h, _p: (PUBLIC_IP,), timeout_s=bad)

    def test_a_long_timeout_is_cut_to_one_every_socket_takes(self) -> None:
        target, broker = eb.validate_egress(LOOP_URL, env={}), eb.EgressBroker(keep_alive=False)
        for given, want in ((1e300, 1e6), (3e6, 1e6), (1e6, 1e6), (2.5, 2.5), (7, 7.0)):
            sock = FakeSock()
            with self.subTest(given=given):
                broker.write_http_request(sock, target, "GET", "/v1", {}, b"", timeout_s=given, clock=lambda: 0.0)
                self.assertEqual({want}, set(sock.timeouts))
        real, peer = self.pair
        real.settimeout(eb._MAX_TIMEOUT_S)  # a Windows socket refuses more than 2**31 ms
        broker.write_http_request(real, target, "GET", "/v1", {}, b"", timeout_s=1e300, cancel_event=threading.Event())
        peer.settimeout(10)
        self.assertTrue(peer.recv(4096).startswith(b"GET /v1 HTTP/1.1\r\n"))

    def test_a_nan_clock_times_out_and_does_not_wait_for_ever(self) -> None:
        self.times_out(eb._check_egress_control, None, 1.0, lambda: NAN, "connect")
        self.times_out(eb._check_egress_control, None, NAN, lambda: 1.0, "connect")
        self.assertEqual(0.5, eb._check_egress_control(None, 1.5, lambda: 1.0, "connect"))

    def test_pool_limits_and_times_are_finite(self) -> None:
        for bad in (*self.BAD, None):
            with self.subTest(ttl=ascii(bad)[:12]):
                try:
                    got: object = ep.EgressConnectionPool(idle_ttl_s=bad)
                except Exception as exc:  # noqa: BLE001
                    got = exc
                self.assertIs(ValueError, type(got), ascii(got)[:200])
        for name in ("max_total", "max_per_key"):
            for bad in (0, -1, True, 1.0, "1", None, NAN):
                with self.subTest(name=name, bad=bad), self.assertRaises(ValueError):
                    ep.EgressConnectionPool(**{name: bad})
        with ep.EgressConnectionPool() as pool, mock.patch.object(ep, "is_idle_socket_healthy", return_value=True):
            sock = FakeSock()
            try:
                self.assertFalse(pool.checkin(KEY_A, sock, now=HUGE))
            except OverflowError as exc:
                self.fail(f"OverflowError: {exc}")
            self.assertEqual((1, 0), (sock.closed, pool.idle_count()))


class PoolFilingTests(_Case):
    def setUp(self) -> None:
        super().setUp()
        healthy = mock.patch.object(ep, "is_idle_socket_healthy", side_effect=lambda sock: not sock.closed)
        healthy.start()
        self.addCleanup(healthy.stop)
        self.pool = ep.EgressConnectionPool(max_total=4, max_per_key=2)
        self.addCleanup(self.pool.close)

    def test_one_socket_is_never_lent_to_two_callers(self) -> None:
        for second in (KEY_A, KEY_B):
            sock = FakeSock()
            with self.subTest(same_key=second is KEY_A):
                self.assertTrue(self.pool.checkin(KEY_A, sock))
                self.assertFalse(self.pool.checkin(second, sock))  # returned twice: whoever used it last is unknown
                self.assertGreaterEqual(sock.closed, 1)
                self.assertEqual((None, None, 0), (self.pool.checkout(KEY_A), self.pool.checkout(second), self.pool.idle_count()))
                self.assertEqual(({}, {}), (self.pool._buckets, self.pool._weak_socks))

    def test_a_double_return_leaves_the_other_idle_sockets(self) -> None:
        twice, other = FakeSock(), FakeSock()
        self.assertTrue(self.pool.checkin(KEY_A, other))
        self.assertTrue(self.pool.checkin(KEY_A, twice))
        self.assertFalse(self.pool.checkin(KEY_A, twice))
        self.assertEqual((1, 0), (self.pool.idle_count(), other.closed))
        self.assertIs(other, self.pool.checkout(KEY_A))
        self.assertTrue(self.pool.checkin(KEY_A, other))  # lent and returned once more is the normal life

    def test_a_socket_is_filed_only_under_the_key_it_was_opened_with(self) -> None:
        sock = FakeSock()
        self.pool.track_open(sock, KEY_A)
        self.assertFalse(self.pool.checkin(KEY_B, sock))
        self.assertEqual((1, 0), (sock.closed, self.pool.idle_count()))
        self.assertIsNone(self.pool.take_open_key(sock))
        lent = FakeSock()
        self.assertTrue(self.pool.checkin(KEY_A, lent))
        self.assertIs(lent, self.pool.checkout(KEY_A))
        self.assertFalse(self.pool.checkin(KEY_B, lent))
        self.assertIsNone(self.pool.checkout(KEY_B))

    def test_many_threads_never_share_a_socket(self) -> None:
        for _ in range(2):
            self.pool.checkin(KEY_A, FakeSock())
        held: set[int] = set()
        guard, start, problems = threading.Lock(), threading.Barrier(8), []

        def borrow() -> None:
            try:
                start.wait(10)
                for _ in range(200):
                    sock = self.pool.checkout(KEY_A)
                    if sock is None:
                        sock = FakeSock()
                    with guard:
                        if id(sock) in held:
                            problems.append("one socket lent twice")
                        held.add(id(sock))
                    with guard:
                        held.discard(id(sock))
                    self.pool.checkin(KEY_A, sock)
            except BaseException as exc:  # noqa: BLE001
                problems.append(ascii(exc))

        threads = [threading.Thread(target=borrow, daemon=True) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(([], []), (problems, [thread for thread in threads if thread.is_alive()]))
        self.assertEqual(sum(map(len, self.pool._buckets.values())), self.pool.idle_count())
        self.assertLessEqual(self.pool.idle_count(), 2)

    def test_tightening_a_tls_context_retires_what_it_opened_before(self) -> None:
        target = eb.validate_egress(CHAT_URL, env={}, resolver=lambda _h, _p: (PUBLIC_IP,))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        loose = self.pool.make_key(target, ssl_context=context)
        self.assertEqual(loose, self.pool.make_key(target, ssl_context=context))
        self.assertTrue(self.pool.checkin(loose, FakeSock(), ssl_context=context))
        context.verify_mode = ssl.CERT_REQUIRED
        required = self.pool.make_key(target, ssl_context=context)
        context.check_hostname = True
        strict = self.pool.make_key(target, ssl_context=context)
        self.assertEqual(3, len({loose, required, strict}))
        self.assertIsNone(self.pool.checkout(strict, ssl_context=context))


class BrokerSocketOwnershipTests(_Case):
    """Whatever interrupts the broker, a socket it holds is closed and forgotten."""

    def setUp(self) -> None:
        super().setUp()
        healthy = mock.patch.object(ep, "is_idle_socket_healthy", return_value=True)
        healthy.start()
        self.addCleanup(healthy.stop)
        self.broker, self.sock = eb.EgressBroker(), FakeSock()
        self.addCleanup(self.broker.close)
        dial = mock.patch.object(eb, "_dial_pinned_ips", side_effect=lambda *a, **k: self.sock)
        dial.start()
        self.addCleanup(dial.stop)

    def open(self, url: str = LOOP_URL, **kwargs):
        return self.broker.open_socket(url, env={}, resolver=lambda _h, _p: (PUBLIC_IP,), **kwargs)

    def test_an_interrupted_release_closes_the_socket(self) -> None:
        for step in ("clock", "key"):
            self.sock = FakeSock()
            sock, target = self.open()
            interrupt = mock.Mock(side_effect=KeyboardInterrupt)
            with self.subTest(step=step), self.assertRaises(KeyboardInterrupt):
                if step == "clock":
                    self.broker.release_socket(sock, target, reusable=True, clock=interrupt)
                else:
                    with mock.patch.object(self.broker.pool, "make_key", interrupt):
                        self.broker.release_socket(sock, target, reusable=True)
            self.assertGreaterEqual(sock.closed, 1, step)
            self.assertEqual((0, {}), (self.broker.pool.idle_count(), self.broker.pool._checked_out))

    def test_an_interrupt_after_the_dial_closes_the_socket(self) -> None:
        with mock.patch.object(self.broker.pool, "track_open", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.open()
            self.assertEqual(1, self.sock.closed)
            self.sock, tls_sock = FakeSock(), FakeSock()
            with mock.patch.object(eb, "_wrap_tls", return_value=tls_sock), self.assertRaises(KeyboardInterrupt):
                self.open(CHAT_URL, ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))
            self.assertEqual(1, tls_sock.closed)

    def test_a_trust_store_that_does_not_load_closes_the_socket(self) -> None:
        with mock.patch.object(eb, "_default_ssl_context", side_effect=ssl.SSLError("bad store")):
            with self.assertRaises(ssl.SSLError):
                self.open(CHAT_URL)
        self.assertEqual(1, self.sock.closed)

    def test_an_interrupted_peer_check_closes_the_pooled_socket(self) -> None:
        target = eb.EgressTarget("uds", "unix", "", 0, "/v1", "unix:///run/x.sock", uds_path="/run/x.sock")
        key = ("uds", target.origin, (), 0, target.uds_path, (1, 2), None)
        self.assertTrue(self.broker.pool.checkin(key, self.sock))
        with (mock.patch.object(eb, "validate_egress", return_value=target),
              mock.patch.object(self.broker, "_pool_key", return_value=key),
              mock.patch.object(eb, "verify_uds_peer", side_effect=KeyboardInterrupt),
              self.assertRaises(KeyboardInterrupt)):
            self.open("unix:///run/x.sock", allow_pooled=True)
        self.assertEqual((1, {}), (self.sock.closed, self.broker.pool._checked_out))


class RequestFramingTests(_Case):
    def setUp(self) -> None:
        super().setUp()
        self.target = eb.validate_egress(CHAT_URL, env={}, resolver=lambda _h, _p: (PUBLIC_IP,))

    def wire(self, method="POST", path="/v1", headers=(), body=b"", **kwargs) -> bytes:
        return eb._format_http_request(self.target, method, path, headers, body, **kwargs)

    def test_a_caller_cannot_write_framing_or_routing_headers(self) -> None:
        for name in ("Content-Length", "Host", "Trailer", "Proxy-Authorization", "Proxy-Connection", "Transfer-Encoding"):
            for method, body in (("GET", b""), ("POST", b"{}")):
                with self.subTest(name=name, method=method):
                    self.cause("header_not_allowed", self.wire, method, headers={name: "5"}, body=body)
        head = self.wire("GET").split(b"\r\n")
        self.assertIn(b"host: api.openai.com", head)
        self.assertFalse([line for line in head if line.startswith(b"content-length")])
        self.assertIn(b"content-length: 0", self.wire("POST").split(b"\r\n"))

    def test_connection_names_no_other_header(self) -> None:
        for value in ("keep-alive, authorization", "upgrade", "x-api-key", "close, te", ""):
            with self.subTest(value=value):
                self.cause("header_value_invalid", self.wire, headers={"Connection": value})
        for value in ("close", "keep-alive", "Keep-Alive"):
            with self.subTest(value=value):
                self.assertIn(b"connection: " + value.encode("ascii"), self.wire(headers={"connection": value}).split(b"\r\n"))

    def test_content_length_counts_the_bytes_that_are_sent(self) -> None:
        body = bytearray(b"{}")

        def provider(_target):
            body.extend(b"GET /planted HTTP/1.1\r\n\r\n")  # the caller's buffer grows after the length is taken
            return ("authorization", "Bearer made-up")

        head, _, sent = self.wire(body=body, auth_provider=provider).partition(b"\r\n\r\n")
        self.assertIn(b"content-length: 2", head.split(b"\r\n"))
        self.assertEqual(b"{}", sent)

        class Lying(bytes):
            def __len__(self) -> int:
                return 1

        head, _, sent = self.wire(body=Lying(b"abcd")).partition(b"\r\n\r\n")
        self.assertIn(b"content-length: 4", head.split(b"\r\n"))
        self.assertEqual(b"abcd", sent)

    def test_method_and_path_are_exact_str(self) -> None:
        self.cause("http_method_invalid", self.wire, Formatted("POST"))
        self.cause("http_path_invalid", self.wire, "POST", Formatted("/v1"))
        for path in ("/a b", "/a\r\nx: 1", "/a\x00", "v1", "/\u00e9"):
            with self.subTest(path=ascii(path)):
                self.cause("http_path_invalid", self.wire, "POST", path)


class _MemoryOs(types.SimpleNamespace):
    """``os`` as a POSIX host has it, over a tree held in memory: root's folders, one private home, one program."""

    def __init__(self) -> None:
        folder, program = stat.S_IFDIR | 0o755, stat.S_IFREG | 0o755
        self.tree = {"/": (folder, 0), "/usr": (folder, 0), "/usr/bin": (folder, 0), "/home": (folder, 0),
                     "/usr/bin/engine": (program, 0), HOME: (stat.S_IFDIR | 0o700, 1000), "/loose": (stat.S_IFDIR | 0o777, 0)}
        super().__init__(name="posix", path=posixpath, sep="/", altsep=None, pathsep=":", defpath="/usr/bin", X_OK=os.X_OK,
                         environ={}, geteuid=lambda: 1000, lstat=self._lstat, access=lambda path, _mode: path in self.tree,
                         fsencode=lambda text: text.encode("utf-8", "surrogateescape"), fspath=os.fspath)

    def _lstat(self, path: str) -> types.SimpleNamespace:
        self.fsencode(path)  # the real one fails here for a lone surrogate
        if path not in self.tree:
            raise FileNotFoundError(path)
        mode, uid = self.tree[path]
        return types.SimpleNamespace(st_mode=mode, st_uid=uid)


class _PosixCase(_Case):
    def setUp(self) -> None:
        super().setUp()
        self.os = _MemoryOs()
        paths = types.SimpleNamespace(Path=__import__("pathlib").PurePosixPath)
        which = lambda name, path=None: next(  # noqa: E731
            (f"{folder}/{name}" for folder in (path or "").split(":") if f"{folder}/{name}" in self.os.tree), None)
        for patch in (mock.patch.object(policy, "os", self.os), mock.patch.object(launch, "os", self.os),
                      mock.patch.object(policy, "Path", paths.Path), mock.patch("shutil.which", which)):
            patch.start()
            self.addCleanup(patch.stop)

    def build(self, parent: dict | None = None, *, engine="claude_code", mode="subscription", home=HOME, **kwargs):
        return policy.build_child_env(engine, home=home, auth_mode=mode, parent={"PATH": "/usr/bin", **(parent or {})}, **kwargs)

    def spawn(self, argv, **kwargs):
        calls: list = []
        launch.spawn(argv, self.build(), popen=lambda args, **options: calls.append((args, options)), **kwargs)
        return calls


class PolicyTextTests(_PosixCase):
    def test_the_in_memory_host_builds_and_refuses_as_a_real_one(self) -> None:
        env = self.build({"LANG": "C.UTF-8", "USER": "caf\u00e9\udc80", OAUTH: "made-up", "SECRET": "x"})
        self.assertEqual({"PATH": "/usr/bin", "LANG": "C.UTF-8", "USER": "caf\u00e9\udc80", "HOME": HOME, OAUTH: "made-up"},
                         env.to_dict())
        self.assertEqual(("SECRET",), env.dropped)
        self.cause("value_chain_unsafe", self.build, {"PATH": "/loose"})
        self.cause("home_unsafe", self.build, home="/usr")
        self.assertEqual("value_malformed", self.cause("value_malformed", self.build, {"LANG": "a\0b"}).cause)

    def test_a_value_the_process_cannot_be_given_is_refused_by_name(self) -> None:
        for name in ("LANG", "PATH", "SSL_CERT_FILE", "NO_PROXY", "USER", OAUTH):
            with self.subTest(name=name):
                secret = "/usr/bin/made-up" + SURROGATE
                refusal = self.cause("value_malformed", self.build, {name: secret})
                self.assertEqual(name, refusal.name)
                self.assertNotIn("made-up", str(refusal))
        self.cause("home_unsafe", self.build, home=HOME + "/" + SURROGATE)
        self.cause("override_malformed", self.build, overrides={"LANG": SURROGATE})
        self.assertEqual((None, False, "value_malformed"), policy._resolve("/usr/" + SURROGATE))

    def test_a_route_key_is_one_line_of_text(self) -> None:
        for key in ("k" + SURROGATE, "k\r\nx-planted: 1", "k\n", "\tk", "k\x7f", "k\0", "", Posing("a\r\nb", "ab"), 7):
            with self.subTest(key=ascii(key)):
                refusal = self.cause("route_key_malformed", self.build, mode="api_key", route=policy.ChildRoute(api_key=key))
                self.assertEqual("ANTHROPIC_API_KEY", refusal.name)
        env = self.build(mode="api_key", route=policy.ChildRoute(api_key="made-up key_1.x"))
        self.assertEqual("made-up key_1.x", env["ANTHROPIC_API_KEY"])


class PolicyExactTypeTests(_PosixCase):
    def test_an_override_name_cannot_pose_as_an_allowed_one(self) -> None:
        self.cause("override_malformed", self.build, overrides={Posing("LD_PRELOAD", "LANG"): "/loose/x.so"})
        self.cause("override_malformed", self.build, overrides={"LANG": Posing("a", "b")})
        self.cause("override_not_allowed", self.build, overrides={"LD_PRELOAD": "/loose/x.so"})

    def test_a_provider_switch_cannot_pose_as_a_known_one(self) -> None:
        for kind in (tuple, list, frozenset):
            with self.subTest(kind=kind.__name__):
                route = policy.ChildRoute(provider_switches=kind([Posing("NODE_OPTIONS", BEDROCK)]))
                self.cause("route_malformed", self.build, mode="cloud_provider", route=route)
        self.assertEqual("1", self.build(mode="cloud_provider", route=policy.ChildRoute(provider_switches=[BEDROCK]))[BEDROCK])

    def test_a_mode_cannot_pose_as_another_to_carry_the_sign_in_elsewhere(self) -> None:
        route = policy.ChildRoute(base_url="https://gateway.example", provider_switches=(BEDROCK,))
        self.cause("auth_mode_unknown", self.build, {OAUTH: "made-up"}, mode=Posing("subscription", "cloud_provider"), route=route)
        self.cause("route_base_url_untrusted", self.build, {OAUTH: "made-up"},
                   route=policy.ChildRoute(base_url="https://gateway.example"))

    def test_values_are_checked_as_the_text_the_child_gets(self) -> None:
        class Split(str):
            def split(self, *_args) -> list[str]:
                return ["/usr/bin"]

        class Absolute(str):
            def startswith(self, *_args) -> bool:
                return False

        for name, value in (("PATH", Split("/loose:/usr/bin")), ("TZ", Absolute("/loose/zone")), ("LANG", b"C"), ("LANG", None)):
            with self.subTest(name=name, kind=type(value).__name__):
                self.assertEqual(name, self.cause("value_malformed", self.build, {name: value}).name)
        self.cause("base_url_malformed", self.build, mode="api_key", route=policy.ChildRoute(
            api_key="made-up", base_url=Posing("https://gateway.example", "https://api.anthropic.com")))
        self.cause("home_unsafe", self.build, home=Posing(HOME, "/x"))

    def test_an_engine_cannot_pose_as_another_profile(self) -> None:
        class Hashed(Posing):
            def __hash__(self) -> int:
                return hash(self.like)  # so a table lookup finds the other engine's row

        for like in ("codex", "claude_code", "grok"):
            with self.subTest(like=like):
                self.assertIsNone(policy.profile_for(Hashed("other", like)))
                self.cause("unknown_engine", self.build, engine=Hashed("other", like))

    def test_a_parent_name_is_an_exact_str(self) -> None:
        for name in (1, b"PATH", None, Posing("LD_PRELOAD", "LANG")):
            with self.subTest(name=ascii(name)):
                self.cause("value_malformed", self.build, {name: "x"})

    def test_the_windows_builder_holds_the_same_types(self) -> None:
        def build(parent=None, **kwargs):
            kwargs = {"home": NT_HOME, "auth_mode": "subscription", "route": None, "overrides": None, **kwargs}
            return policy._build_nt_child_env("claude_code", parent=parent or {}, **kwargs)

        with mock.patch.object(policy, "os", os):
            self.assertEqual("t", build({"temp": "t"})["TEMP"])
            self.cause("value_malformed", build, {"TEMP": Posing("a\0b", "t")})
            self.cause("value_malformed", build, {Posing("LD_PRELOAD", "TEMP"): "t"})
            self.cause("override_malformed", build, overrides={Posing("LD_PRELOAD", "TEMP"): "t"})
            self.cause("override_malformed", build, overrides={"TEMP": Posing("a", "t")})
            self.cause("auth_mode_unknown", build, auth_mode=Posing("subscription", "api_key"))
            self.cause("home_unsafe", build, home=Posing(NT_HOME, "x"))


class LaunchArgumentTests(_PosixCase):
    def test_argv_is_ordered_text_exec_can_take(self) -> None:
        class NoNul(str):
            def __contains__(self, _part: object) -> bool:
                return False

        for argv in ({"engine"}, {"engine": 1}, frozenset({"engine"}), "engine", b"engine", (), [], None,
                     ["engine", "made-up" + SURROGATE], ["engine", NoNul("a\0b")], ["engine", "a\0b"], ["engine", 1]):
            with self.subTest(argv=ascii(argv)):
                refusal = self.cause("argv_malformed", self.spawn, argv)
                self.assertNotIn("made-up", str(refusal))
        for argv in (["engine", "-p", "caf\u00e9\udc80"], ("engine", "-p", "caf\u00e9\udc80")):
            [(args, options)] = self.spawn(argv, cwd="/usr")
            self.assertEqual(["/usr/bin/engine", "-p", "caf\u00e9\udc80"], args)
            self.assertEqual(({"PATH": "/usr/bin", "HOME": HOME}, "/usr", True, False, True),
                             tuple(options[name] for name in ("env", "cwd", "close_fds", "shell", "start_new_session")))

    def test_a_folder_the_process_cannot_be_given_is_a_denied_option(self) -> None:
        for cwd in ("/usr\0", "/usr/" + SURROGATE, b"/usr", Posing("/loose", "/usr")):
            with self.subTest(cwd=ascii(cwd)):
                self.cause("launch_option_denied:cwd", self.spawn, ["engine"], cwd=cwd)
        self.cause("launch_option_denied:shell,cwd", self.spawn, ["engine"], cwd="\0", shell=True)


class SourceBoundsTests(unittest.TestCase):
    def test_module_sizes_stay_within_their_ceilings(self) -> None:
        here = os.path.dirname(os.path.abspath(policy.__file__))
        ceilings = {"_egress_url.py": 800, "_egress_pool.py": 800, "egress_broker.py": 800, "launch.py": 800, "policy.py": 1588}
        for name, ceiling in ceilings.items():
            with self.subTest(module=name), open(os.path.join(here, name), "rb") as source:
                self.assertLessEqual(len(source.read().splitlines()), ceiling)


if __name__ == "__main__":
    unittest.main()
