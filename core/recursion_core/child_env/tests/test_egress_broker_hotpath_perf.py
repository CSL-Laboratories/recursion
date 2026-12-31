"""Egress validation and request allocation contracts, without network or timing dependencies."""

from __future__ import annotations

import copy
import tracemalloc
import unittest
from unittest import mock

from recursion_core.child_env import egress_broker as eb


def _peak(call):
    call()
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        call()
        return tracemalloc.get_traced_memory()[1] - before
    finally:
        if not tracing:
            tracemalloc.stop()


class PolicyTests(unittest.TestCase):
    def test_repeated_validation_does_not_rebuild_the_allowlist(self):
        hosts = frozenset(f"Gateway-{n}.example.org." for n in range(1024))
        policy = eb.EgressPolicy(hosts, resolve_dns=False)
        url = "https://Gateway-923.example.org.:443/v1"
        validate = eb.EgressBroker(policy).validate
        self.assertLess(_peak(lambda: validate(url)), 16384)
        self.assertEqual(validate(url).origin, "https://gateway-923.example.org")
        self.assertEqual(policy.allowed_https_hosts, hosts)

    def test_normalization_is_outside_record_state(self):
        policy = eb.EgressPolicy({"API.Example.org..", "api.example.org", "", "."})
        before = policy.__reduce__(), repr(policy), hash(policy)
        self.assertEqual(policy.normalized_https_hosts(), {"api.example.org", ""})
        self.assertEqual((policy.__reduce__(), repr(policy), hash(policy)), before)
        self.assertEqual(copy.copy(policy), policy)
        changed = policy._replace(allowed_https_hosts={"New.example.org."})
        self.assertEqual(changed.normalized_https_hosts(), {"new.example.org"})
        self.assertEqual(policy.normalized_https_hosts(), {"api.example.org", ""})

    def test_custom_normalization_is_rechecked_between_calls(self):
        class Host(str):
            def lower(self):
                return next(values)

        values = iter(("api.example.org.", "other.example.org"))
        policy = eb.EgressPolicy({Host("api.example.org"), None}, resolve_dns=False)
        url = "https://api.example.org/v1"
        self.assertEqual(eb.validate_egress(url, policy=policy).path, "/v1")
        with self.assertRaises(eb.EgressRefused) as caught:
            eb.validate_egress(url, policy=policy)
        self.assertEqual(caught.exception.cause, "https_host_not_allowlisted")

    def test_whitespace_precedes_url_grammar(self):
        for char in (" ", "\t", "\x1f", "\x7f", "\x85", "\xa0", "\u2007", "\u3000", "\ud800"):
            with self.subTest(char=ascii(char)), self.assertRaises(eb.EgressRefused) as caught:
                eb.validate_egress("http://localhost/v1" + char)
            self.assertEqual(caught.exception.cause, "target_malformed")

    def test_proxy_rules_are_read_afresh_and_keep_refusal_order(self):
        env = {"ALL_PROXY": "http://proxy.example.org:3128", "NO_PROXY": "localhost,10.0.0.0/8"}
        check = eb._check_proxy_env
        self.assertTrue(check(env, "api.example.org", "https", is_loopback=False))
        self.assertFalse(check(env, "localhost", "http", is_loopback=True))
        for host, cause, extra in (("10.2.3.4", "no_proxy_route_host", ""),
                                   ("localhost", "no_proxy_engine_host", ""),
                                   ("localhost", "no_proxy_unparseable", "  https://bad\0entry, *")):
            env["no_proxy"] = extra
            with self.subTest(host=host, cause=cause), self.assertRaises(eb.EgressRefused) as caught:
                check(env, host, "https", is_loopback=False)
            self.assertEqual((caught.exception.cause, caught.exception.target), (cause, "no_proxy"))


class RequestTests(unittest.TestCase):
    target = eb.EgressTarget("loopback_http", "http", "::1", 8080, "/", "http://[::1]:8080")

    def test_bytes_request_only_allocates_one_body_sized_buffer(self):
        body = b"x" * (128 * 1024)
        headers = (("Content-Type", "application/json"), ("Connection", "keep-alive"))

        def request():
            return eb._format_http_request(self.target, "POST", "/v1", headers, body)

        self.assertLess(_peak(request), len(body) + 16384)
        self.assertTrue(request().endswith(b"\r\n\r\n" + body))

    def test_snapshot_precedes_header_iteration_and_auth_is_last(self):
        body = bytearray(b"\x00\xff")

        def headers():
            body.clear()
            yield "X-Z", "last"
            yield "Accept", "application/json"

        wire = eb._format_http_request(self.target, "POST", "/v1", headers(), body,
                                       auth_provider=lambda target: ("X-Api-Key", "example"))
        self.assertEqual(wire, b"POST /v1 HTTP/1.1\r\naccept: application/json\r\nconnection: close\r\n"
                               b"content-length: 2\r\nhost: [::1]:8080\r\nuser-agent: recursion-core/1.0\r\n"
                               b"x-z: last\r\nx-api-key: example\r\n\r\n\x00\xff")

    def test_subscription_marks_are_checked_before_duplicate_headers(self):
        headers = (("X-Test", "first"), ("x-test", "Other-MARK"))
        with mock.patch.object(eb, "_SUBSCRIPTION_MARKS", ("absent", "other-mark")):
            with self.assertRaises(eb.EgressRefused) as caught:
                eb._format_http_request(self.target, "GET", "/", headers, b"")
        self.assertEqual((caught.exception.cause, caught.exception.target), ("subscription_token_refused", "x-test"))


if __name__ == "__main__":
    unittest.main()
