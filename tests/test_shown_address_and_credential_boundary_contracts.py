"""Offline display and credential contracts. All private values here are synthetic."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
from itertools import product
import json
import os
from pathlib import Path
import sys
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
try:
    from recursion_core import shown_address as display
    from recursion_core.child_env import egress_broker as broker
    from recursion_core.child_env.policy import ChildRoute
    from recursion_core.control import credentials as creds
    from recursion_core.plugin_security.registry_list import Registry
    from recursion_core.plugin_security.registry_source import InstallRefused, split_registry
    from recursion_core.setup import value_rule
    from recursion_core.shown_address import holds_sign_in, shown_address
    from recursion_core.subscription_routes import own_loop
    from recursion_core.workspace._flight_schema import _redact_ambient
    from recursion_core.workspace._types import AmbientBoundary
finally:
    sys.path.pop(0)


HTTP = ("http", "https")
HOST = "Books.Example"
ACE = "xn--bcher-kva.example"
OFFLINE = broker.EgressPolicy(frozenset((HOST, ACE)), resolve_dns=False)
USER, PASS, PATH, QUERY, FRAG = ("UserMark", "PassMark", "PathMark", "QueryMark", "FragMark")
TAIL = f"?key={QUERY}#{FRAG}"
NOTES = " <query not shown> <fragment not shown>"
HIDDEN = " <sign-in hidden>"
NO_PATH = " <path not shown>"
ROUTE = dict(engine="nous", auth="subscription", method="hermes_local_proxy")


class BoundaryCase(unittest.TestCase):
    def assert_clean(self, value, *extra):
        surfaces = [str(value), repr(value)]
        if isinstance(value, (dict, list, tuple)):
            surfaces.append(json.dumps(value, sort_keys=True))
        if isinstance(value, BaseException):
            self.assertIsNone(value.__cause__)
            self.assertIsNone(value.__context__)
            surfaces.extend([repr(value.args), json.dumps(vars(value), sort_keys=True)])
        rendered = "\n".join(surfaces).casefold()
        for mark in (USER, PASS, PATH, QUERY, FRAG, *extra):
            self.assertNotIn(mark.casefold(), rendered)

    def assert_refused(self, raw, reason, **kwargs):
        with self.assertRaises(broker.EgressRefused) as caught:
            broker.validate_egress(raw, policy=OFFLINE, **kwargs)
        exc = caught.exception
        self.assertEqual(exc.cause, reason)
        self.assertIn(reason, str(exc))
        self.assert_clean(exc)
        return exc


class AddressTests(BoundaryCase):
    def test_display_preserves_spelling_and_canonicalizes_only_the_port(self):
        for host, port, suffix in product(
            (HOST + ".", ACE.upper(), "127.0.0.1", "[2001:0DB8:0:0::A]", "[::FFFF:127.0.0.1]"),
            ("", ":", ":00000", ":00001", ":00443", ":65535"),
            ("", "/v1/a-b_C.2"),
        ):
            raw = f"HtTpS://{host}{port}{suffix}"
            origin = f"HtTpS://{host}" + (f":{int(port[1:])}" if port[1:] else "")
            with self.subTest(raw=raw):
                self.assertEqual(shown_address(raw, schemes=HTTP), origin + (NO_PATH if suffix else ""))
                clean = shown_address(" \t" + raw + "\r\n", schemes=iter(HTTP), plain_path=True)
                self.assertEqual(clean, origin + suffix)
                self.assertEqual(shown_address(clean, schemes=HTTP, plain_path=True), clean)
                self.assertEqual(shown_address(raw, plain_path=True), "<scheme not shown>" + clean[5:])
        for port in ("-1", "+1", "65536", "1.0", "\uff14\uff14\uff13", "4" * 300):
            raw = f"https://{USER}:{PASS}@{HOST}:{port}"
            self.assertEqual(shown_address(raw, schemes=HTTP),
                             "<an address with a port that is not a number from 0 to 65535; the address is not shown>")

    def test_hidden_parts_can_change_independently_without_changing_output(self):
        parts = (USER, PASS, "ZoneMark", PATH, QUERY, FRAG)
        for index, size, plain in product(range(len(parts)), (1, 19, 64, 255, 256, 257, 4096), (False, True)):
            values = list(parts)
            values[index] = "x" * size
            user, password, zone, param, query, fragment = values
            raw = f"https://{user}:{password}@[fe80::A%25{zone}]:00443/v1;k={param}/p?{query}#{fragment}"
            path = "/v1" if plain else ""
            note = " <path parameters not shown>" if plain else NO_PATH
            with self.subTest(part=index, size=size, plain=plain):
                self.assertTrue(holds_sign_in(raw))
                self.assertEqual(shown_address(raw, schemes=HTTP, plain_path=plain),
                                 f"https://[fe80::A]:443{path}{HIDDEN} <zone id not shown>{note}{NOTES}")

    def test_cache_admission_at_length_boundary_and_no_hidden_values_in_keys(self):
        # Observe admission without clearing or depending on the process-wide cache's history.
        base = "https://books.example/"
        with patch.object(display, "_shown_plain_cached", wraps=display._shown_plain_cached) as cache:
            for n in (255, 256, 257):
                raw = base.ljust(n, "p")
                self.assertEqual(shown_address(raw, schemes=HTTP, plain_path=True), raw)
                self.assertEqual(shown_address(raw, schemes=HTTP), base[:-1] + NO_PATH)
            self.assertEqual([call.args[0] for call in cache.call_args_list], [base.ljust(n, "p") for n in (255, 256)])
            cache.reset_mock()
            for raw, expected in (
                (f"https://{PASS}@h", "https://h" + HIDDEN),
                (f"https://[::1%25{PASS}]", "https://[::1] <zone id not shown>"),
                (base + TAIL, base + NOTES),
                (base + ";" + PASS, base + " <path parameters not shown>"),
                (base + "%2F" + PATH, base[:-1] + NO_PATH),
            ):
                self.assertEqual(shown_address(raw, schemes=HTTP, plain_path=True), expected)
            cache.assert_not_called()

    def test_control_and_bidi_insertion_before_url_parsing(self):
        odd = (*range(33), *range(127, 161), 0x61C, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
               *range(0x2028, 0x202F), *range(0x2066, 0x206A), 0xFEFF, 0xD800, 0xDFFF)
        raw = f"https://{USER}:{PASS}@{HOST}:443/{PATH}{TAIL}"
        expected = ("<an address with white space or a character that cannot be printed inside it"
                    "; the address is not shown>")
        for code in odd:
            for pos in range(1, len(raw)):
                dirty = raw[:pos] + chr(code) + raw[pos:]
                self.assertEqual(shown_address(dirty, schemes=HTTP, plain_path=True), expected, (code, pos))
                if code in (9, 10, 13):
                    self.assertTrue(holds_sign_in(dirty), (code, pos))
            malformed = code < 128 or chr(code).isspace() or 0xD800 <= code <= 0xDFFF
            self.assert_refused(f"https://bo{chr(code)}oks.example/{PATH}",
                                "target_malformed" if malformed else "base_url_malformed")

    def test_unicode_hosts_are_never_silently_mapped_to_ascii(self):
        for host in ("b\u00fccher.example", "bo\u043eks.example", "b\u03bfoks.example", "\uff42ooks.example",
                     "books\u3002example", "books\uff0eexample", "books\uff61example", "boo\u212as.example",
                     "bo%6Fks.example", "books.example%40elsewhere", "[:::]", "[127.0.0.1]", "[v1.ab]"):
            with self.subTest(host=ascii(host)):
                raw = f"https://{host}/{PATH}"
                shown = shown_address(raw, schemes=HTTP, plain_path=True)
                self.assertRegex(shown, r"^<an address with [^<>@]+; the address is not shown>$")
                self.assertTrue(shown.isascii())
                self.assertNotIn(host.lower(), shown.lower())
                self.assert_clean(shown)
                self.assert_refused(raw, "base_url_malformed")
        for mark in "\uff0f\uff1f\uff03\uff20\uff1a":
            raw = f"https://{USER}:{PASS}{mark}x@{HOST}{TAIL}"
            shown = shown_address(raw, schemes=HTTP)
            self.assertIn("NFKC normalization", shown)
            self.assert_clean(shown)
            self.assertTrue(holds_sign_in(raw))

    def test_last_at_in_authority_and_ambiguous_delimiters(self):
        for front, info in product(("https://", "//", "s+1.-://"),
                                   ("", ":", USER, ":" + PASS, USER + ":", "u%40x:%3A", "u:p@decoy", "@")):
            raw = f"{front}{info}@{HOST}/v1?#"
            self.assertIs(holds_sign_in(raw), info not in ("", ":"), raw)
            prefix = "//" if front == "//" else "<scheme not shown>://"
            self.assertEqual(shown_address(raw, plain_path=True), prefix + HOST + "/v1" + HIDDEN + NOTES)
            if front == "https://":
                cause = "base_url_malformed" if "@" in info else "base_url_userinfo"
                self.assert_refused(raw[:-2], cause)
            else:
                self.assertTrue(shown_address(raw, schemes=HTTP).endswith("; the address is not shown>"))
        for sep in "/?#\\":
            raw = f"https://{USER}:12{sep}{PASS}@{HOST}/v1"
            self.assertIs(holds_sign_in(raw), sep == "\\")
            reason = ("a backslash in its authority, which some readers take as the start of its path"
                      if sep == "\\" else "an at sign after its host, which may end a sign-in")
            self.assertEqual(shown_address(raw, schemes=HTTP, plain_path=True),
                             f"<an address with {reason}; the address is not shown>")

    def test_ill_behaved_inputs_do_not_disclose_their_text(self):
        class Broken(str):
            def strip(self, *args):
                raise ValueError(PASS)

        self.assertTrue(holds_sign_in(Broken(PASS)))
        self.assertEqual(shown_address(Broken(PASS)), "<an address that could not be read; the address is not shown>")
        for value in (None, 1, [PASS], {USER: PASS}, PASS.encode("ascii")):
            self.assertFalse(holds_sign_in(value))
            self.assertEqual(shown_address(value), f"<a value of type {type(value).__name__}, not an address text>")


class AddressConsumerTests(BoundaryCase):
    def test_https_origin_and_target_length(self):
        for host, port in product((HOST, ACE), ("", ":00443", ":1", ":65535")):
            raw = f"HtTpS://{host.upper()}.{port}/{PATH}"
            target = broker.validate_egress(raw, policy=OFFLINE)
            number = int(port[1:] or 443)
            origin = "https://" + host.lower() + ("" if number == 443 else f":{number}")
            self.assertEqual((target.host, target.port, target.origin), (host.lower(), number, origin))
            self.assertEqual(target.path, "/" + PATH)
            self.assertEqual(target.resolved_ips, ())
            self.assertIn(origin, repr(target))
            self.assert_clean(target)
        for port in ("0", "65536", "000443"):
            self.assert_refused(f"https://{HOST}:{port}/{PATH}", "base_url_malformed")
        origin = f"https://{HOST}"
        for size in (2047, 2048, 2049):
            raw = f"{origin}/{PATH}".ljust(size, "a")
            if size <= 2048:
                target = broker.validate_egress(raw, policy=OFFLINE)
                self.assertEqual(target.path, raw.removeprefix(origin))
                self.assert_clean(target)
            else:
                self.assertEqual(self.assert_refused(raw, "target_malformed").target, "")

    def test_idna_in_proxy_exclusions_is_checked_without_resolution(self):
        proxy = {"HTTPS_PROXY": "http://proxy.invalid:8080"}
        for host, entry, reason in (
            (HOST, "books\u3002example", "no_proxy_engine_host"),
            (HOST, "\uff42ooks.example", "no_proxy_engine_host"),
            (HOST, "bo\u200doks.example", "no_proxy_engine_host"),
            (ACE, ACE.upper(), "no_proxy_engine_host"),
            (ACE, "b\u00fccher.example", "no_proxy_unparseable"),
        ):
            url = f"https://{host}/{PATH}"
            with self.subTest(entry=ascii(entry)):
                good = broker.validate_egress(url, policy=OFFLINE, env=proxy | {"NO_PROXY": "other.invalid"})
                self.assertTrue(good.proxy_required)
                self.assertEqual(self.assert_refused(url, reason, env=proxy | {"NO_PROXY": entry}).target,
                                 "no_proxy")
        bad = {"HTTPS_PROXY": f"http://{USER}:{PASS}@proxy.invalid"}
        self.assert_clean(broker.EgressPolicy(proxy_env=bad))
        self.assertEqual(self.assert_refused(f"https://{HOST}", "proxy_userinfo", env=bad).target, "proxy")

    def test_mapped_and_native_addresses_have_the_same_ip_policy(self):
        for v4, hex_pair, expected in (
            ("127.0.0.1", "7f00:1", "ssrf_loopback_refused"),
            ("10.0.0.1", "a00:1", "ssrf_private_ip_refused"),
            ("169.254.169.254", "a9fe:a9fe", "ssrf_metadata_refused"),
            ("100.64.0.1", "6440:1", "ssrf_cgnat_refused"),
            ("8.8.8.8", "808:808", None),
        ):
            for host in (v4, f"[::ffff:{v4}]", f"[::FFFF:{hex_pair}]"):
                with self.subTest(host=host):
                    self.assertEqual(broker.validate_ip_address(host), expected)
                    self.assert_refused(f"https://{host}/{PATH}", expected or "https_host_not_allowlisted")
                    raw = f"http://{host}:0080/{PATH}"
                    if v4.startswith("127."):
                        target = broker.validate_egress(raw, policy=OFFLINE)
                        self.assertEqual(target.transport, "loopback_http")
                        self.assertEqual(target.port, 80)
                        self.assert_clean(target)
                    else:
                        self.assert_refused(raw, "plaintext_http_refused")
        for spelling in ("127.1", "0177.0.0.1", "2130706433", "0x7f000001"):
            self.assert_refused(f"http://{spelling}/{PATH}", "host_obfuscated")
        self.assertEqual(broker.validate_ip_address("[fe80::1%25zone]"), "ip_malformed")
        self.assert_refused(f"http://[::1%25{PASS}]/{PATH}", "base_url_malformed")

    def test_doctor_success_may_show_plain_path_but_decision_only_shows_origin(self):
        env = {"HOME": "HomeMark", "NOUS_TOKEN": PASS, "http_proxy": f"http://{USER}@proxy.invalid"}
        for host in ("127.0.0.1", "[::1]", "[::ffff:127.0.0.1]", "[::FFFF:7f00:1]"):
            raw = f"http://{host}:080/v1;{PATH}{TAIL}"
            origin = f"http://{host}:80"
            record = own_loop.nous_proxy_doctor(raw, interactive_users=())
            self.assertEqual(record, dict(ok=True, cause="", warnings=(),
                                          address=origin + "/v1 <path parameters not shown>" + NOTES))
            self.assert_clean(record)
            decision = own_loop.check_nous_own_loop(ROUTE | {"base_url": raw}, env)
            self.assertEqual(decision.base_url, raw)
            self.assertEqual(dict(decision.child_env), {"HOME": "HomeMark"})
            self.assertIn(origin + NO_PATH + NOTES, repr(decision))
            self.assert_clean(decision, "HomeMark")

    def test_doctor_and_route_refusals_keep_no_parser_exception_or_raw_address(self):
        for authority, cause in (
            (f"{USER}:{PASS}@127.0.0.1", "recursion_holds_no_token"),
            (f"{USER}:{PASS}\uff0f@127.0.0.1", "recursion_holds_no_token"),
            (f"127.0.0.1:{PASS}", "proxy_address_malformed"),
            (f"host\uff20{USER}", "proxy_address_malformed"),
            ("[::ffff:192.0.2.1]", "proxy_not_loopback"),
            ("localhost", "proxy_not_loopback"),
        ):
            raw = f"http://{authority}/{PATH}{TAIL}"
            with self.subTest(authority=ascii(authority)):
                record = own_loop.nous_proxy_doctor(raw, interactive_users=())
                self.assertEqual((record["ok"], record["cause"]), (False, cause))
                self.assertEqual(record["address"], shown_address(raw, schemes=HTTP))
                self.assert_clean(record)
                with self.assertRaises(own_loop.OwnLoopRouteRefused) as caught:
                    own_loop.check_nous_own_loop(ROUTE | {"base_url": raw}, {})
                self.assertEqual(caught.exception.cause, cause)
                self.assert_clean(caught.exception)

    def test_registry_address_and_missing_pin_error_with_sign_in(self):
        url = f"https://{USER}:{PASS}@{HOST}/repo{TAIL}"
        pin = "a" * 40
        registry = Registry("demo", "published", url, pin)
        shown = f"https://{HOST}/repo" + HIDDEN + NOTES
        self.assertEqual(registry.as_given(), shown + "@" + pin)
        self.assertIn(shown, repr(registry))
        self.assert_clean(registry)
        with self.assertRaises(InstallRefused) as caught:
            split_registry(url)
        self.assertEqual(caught.exception.code, "registry_commit_refused")
        self.assertIn(shown, caught.exception.detail)
        self.assert_clean(caught.exception)


class MaskingTests(BoundaryCase):
    def test_route_mask_is_independent_of_key_and_url_lengths(self):
        for n in (0, 1, 43, 64, 128, 2048, 8193):
            route = ChildRoute(api_key="k" * n, base_url=f"https://{USER}:{PASS}@{HOST}/{PATH}{TAIL}",
                               trusted_base_urls=("https://" + "a" * n, "https://elsewhere.invalid"))
            self.assertEqual(route.api_key, "k" * n)
            expected = ("ChildRoute(api_key=<set>, base_url=<set>, provider_switches=<0>, "
                        "trusted_base_urls=<2>, full_access_acknowledged=<no>)")
            self.assertEqual(repr(route), expected)
            self.assertEqual(str(route), expected)
        self.assertIn("api_key=<none>, base_url=<none>", repr(ChildRoute()))

    def test_credential_headers_are_injected_once_and_never_in_errors(self):
        target = broker.validate_egress("https://" + HOST, policy=OFFLINE)
        for name in ("Authorization", "X-API-Key", "Api-Key", "X-Goog-Api-Key"):
            with self.assertRaises(broker.EgressRefused) as caught:
                broker._format_http_request(target, "GET", "/", {name: PASS}, b"")
            self.assertEqual(caught.exception.cause, "credential_header_must_use_provider")
            self.assert_clean(caught.exception)
            for size in (8191, 8192, 8193):
                secret = PASS.ljust(size - len("Bearer "), "x")
                provider = broker.bearer_auth_provider(lambda: secret, header_name=name)
                if size <= 8192:
                    wire = broker._format_http_request(target, "GET", "/", {}, b"", auth_provider=provider)
                    self.assertEqual(wire.count(PASS.encode("ascii")), 1)
                    self.assertIn(f"\r\n{name.lower()}: Bearer {secret}\r\n".encode("ascii"), wire)
                else:
                    with self.assertRaises(broker.EgressRefused) as caught:
                        broker._format_http_request(target, "GET", "/", {}, b"", auth_provider=provider)
                    self.assertEqual(caught.exception.cause, "header_value_invalid")
                    self.assert_clean(caught.exception)
        for secret, reason in (("", "credential_missing"), (PASS + "\r\nExtra: x", "header_value_invalid"),
                               ("Sk-AnT-OaT-" + PASS, "subscription_token_refused")):
            provider = broker.bearer_auth_provider(lambda: secret)
            with self.assertRaises(broker.EgressRefused) as caught:
                broker._format_http_request(target, "GET", "/", {}, b"", auth_provider=provider)
            self.assertEqual(caught.exception.cause, reason)
            self.assert_clean(caught.exception)

    def test_ambient_masks_by_name_and_value_in_both_maps(self):
        keys = ("token secret password passwd credential private signing database_url db_url pgpass bearer "
                "connection_string conn_str session_id key auth dsn cookie pat jwt cert apikey pass").split()
        sensitive = {f"App-{key.title()}-v2": PASS + str(i) for i, key in enumerate(keys)}
        sensitive.update(remote=f"https://{USER}:{PASS}@{HOST}", one=" bEaReR\t" + QUERY, two="Basic " + FRAG)
        public = {"REGION": "west", "REMOTE_PUBLIC": "https://books.example", "PATCH": "public"}
        raw = sensitive | public
        source = AmbientBoundary.create(env_boundary=raw, target_constraints=raw)
        safe = _redact_ambient(source)
        expected = dict.fromkeys(sensitive, "<redacted>") | public
        self.assertEqual(safe.to_dict(), dict(permissions=[], feature_flags={}, env_boundary=expected,
                                              target_constraints=expected))
        self.assertEqual(_redact_ambient(safe), safe)
        self.assertEqual(source.env_dict(), raw)
        self.assertEqual(source.constraints_dict(), raw)
        self.assert_clean(safe)
        self.assert_clean(safe.to_dict())

    def test_key_shape_thresholds_and_allowed_neighbours(self):
        prefixes = ("sk- sk_ pk_ rk_ ghp_ gho_ ghu_ ghs_ ghr_ github_pat_ glpat- xoxa- xoxb- xoxp- xoxs- "
                    "aiza hf_ npm_ pypi- eyj xai- gsk_ r8_ pplx- nvapi- sg. ya29. glsa_ dop_v1_ shpat_ "
                    "whsec_ xapp- xoxe").split()
        for prefix in prefixes:
            key = prefix.upper() + "x"
            self.assertTrue(value_rule.credential_shaped(key))
            self.assertEqual(value_rule.name_value(key), "withheld")
            self.assertEqual(value_rule.model_value(key, []), "withheld")
            for sep, n in product("/:@?#&=, \t", (19, 20, 21)):
                value = "demo" + sep + key.ljust(n, "x")
                self.assertIs(value_rule.credential_shaped(value), n >= 20, (prefix, sep, n))
        for prefix in ("AKIA", "ASIA"):
            for n in (15, 16, 17):
                key = "demo-" + prefix + "Z" * n
                self.assertEqual(value_rule.name_value(key), key if n == 15 else "withheld")
        for size in (0, 1, 63, 64, 65):
            name = "a" * size
            expected = name if 1 <= size <= 64 else "withheld"
            self.assertEqual(value_rule.model_value(name, []), expected)
            self.assertEqual(value_rule.name_value(name), expected)
        self.assertEqual(value_rule.model_value("demo/model", ["dem"]), "demo/model")
        self.assertEqual(value_rule.model_value("demo/model", ["demo"]), "withheld")

    def test_random_shape_needs_long_token_long_run_and_short_class_runs(self):
        for run, size, expected in (
            ("a1" * 5, 19, False), ("a1" * 5, 20, True), ("a1" * 5, 21, True),
            ("a1" * 4 + "a", 20, False), ("aaaa1111bbb", 20, True), ("aaaa1111bbbb", 20, False),
        ):
            name = run.ljust(size, "_")
            self.assertIs(value_rule.credential_shaped(name), expected, name)
            self.assertEqual(value_rule.name_value(name), "withheld" if expected else name)


class CredentialTests(BoundaryCase):
    def test_every_scope_subset_and_unmintable_kinds(self):
        scopes = ("read", "run", "approve", "manage")
        for kind in ("device", "session", "plugin", "agent"):
            for flags in product((False, True), repeat=4):
                wanted = [s for s, take in zip(scopes, flags) if take]
                if not wanted:
                    detail = "scopes_invalid"
                elif "manage" in wanted:
                    detail = "manage_never_granted"
                elif "approve" in wanted and kind != "device":
                    detail = "approve_never_granted"
                else:
                    self.assertEqual(creds.check_grant(kind, wanted), frozenset(wanted))
                    continue
                with self.assertRaises(creds.CredentialRefused) as caught:
                    creds.check_grant(kind, wanted)
                self.assertEqual(caught.exception.detail, detail)
        for kind, requested, reason in (
            ("owner", ["read"], "kind_not_mintable"), ("internal", ["run"], "kind_not_mintable"),
            (PASS, ["read"], "kind_unknown"), ("device", [PASS], "scopes_invalid"),
            ("device", ["read", "read"], "scopes_invalid"),
        ):
            with self.assertRaises(creds.CredentialRefused) as caught:
                creds.check_grant(kind, requested)
            self.assertEqual(caught.exception.detail, reason)
            self.assert_clean(caught.exception)

    def test_concurrent_display_validation_and_shared_failure_count(self):
        workers, rounds = 8, 80
        start = Barrier(workers, timeout=5)
        now = 100
        limit = creds.FailedAuthLimit(max_failures=workers * rounds, window_s=10, clock=lambda: now)

        def exercise(i):
            start.wait()
            limited = 0
            for turn in range(rounds):
                origin = f"https://{HOST}:{443 + turn % 3}"
                path = f"/v1/{turn}"
                plain = (i + turn) % 2 == 0
                self.assertEqual(shown_address(origin + path, schemes=HTTP, plain_path=plain),
                                 origin + (path if plain else NO_PATH))
                raw = f"https://{USER}{i}:{PASS}{turn}@{HOST}/{PATH}{TAIL}"
                self.assertTrue(holds_sign_in(raw))
                self.assertEqual(shown_address(raw, schemes=HTTP), f"https://{HOST}" + HIDDEN + NO_PATH + NOTES)
                target = broker.validate_egress(origin + path, policy=OFFLINE)
                self.assertEqual((target.port, target.path), (443 + turn % 3, path))
                self.assert_refused(raw, "base_url_malformed")
                self.assertEqual(creds.check_grant("plugin", ["read"]), frozenset({"read"}))
                limited += limit.failed("shared")
            return limited

        with ThreadPoolExecutor(max_workers=workers) as pool:
            counts = list(pool.map(exercise, range(workers)))
        self.assertEqual(sum(counts), 1)
        self.assertTrue(limit.blocked("shared"))
        self.assertFalse(limit.blocked("other"))
        now += 10
        self.assertFalse(limit.blocked("shared"))

    def test_store_tokens_events_errors_and_logs(self):
        root = self.enterContext(tempfile.TemporaryDirectory())
        path = Path(root) / "state" / "credentials.json"
        if os.name == "nt" or not hasattr(os, "getuid") or not hasattr(os, "O_NOFOLLOW") or creds.fcntl is None:
            with self.assertRaisesRegex(creds.CredentialStoreError, "platform_unsupported"):
                creds.CredentialStore(str(path))
            self.assertFalse(path.exists())
            return

        with self.assertLogs(creds.__name__, level="DEBUG") as logs:
            private, reasons = self.exercise_store(path)
        self.assertEqual(len(logs.records), len(reasons))
        self.assert_clean(logs.output, *private)
        for record, reason in zip(logs.records, reasons):
            self.assertIn("demo-peer", record.getMessage())
            self.assertIn(reason, record.getMessage())
            self.assert_clean(vars(record), *private)

    def exercise_store(self, path):
        events = []
        now = 100
        store = creds.CredentialStore(str(path), wall=lambda: now, emit=lambda *event: events.append(event))
        for label in ("", "x" * 129, PASS + "\0"):
            with self.assertRaises(creds.CredentialRefused) as caught:
                store.mint("device", label, ["read"])
            self.assertEqual(caught.exception.detail, "principal_id_invalid")
            self.assert_clean(caught.exception)
        self.assertEqual(events, [])
        self.assertFalse(path.exists())

        # Replace only the store's entropy source. Use real serialization, locking and verification.
        with patch.object(creds, "secrets") as source:
            source.token_bytes.side_effect = (bytes(range(32)), bytes(range(32, 64)))
            source.token_urlsafe.side_effect = ("demoDevice", "demoSession")
            source.token_hex.return_value = "a" * 16
            device, first = store.mint("device", "d" * 128, ["run", "read"])
            session, second = store.mint("session", "s", ["read"], expires_at=101)
        self.assertRegex(device, r"^rct1_[A-Za-z0-9_-]{43}$")
        self.assertRegex(session, r"^rst1_[A-Za-z0-9_-]{43}$")
        bodies = (device[5:], session[5:])
        digests = tuple(hashlib.sha256(t.encode("ascii")).hexdigest() for t in (device, session))
        private = bodies + digests + tuple(part for x in bodies + digests for part in (x[:10], x[-10:]))
        disk = json.loads(path.read_text(encoding="ascii"))
        self.assertEqual([r["token_sha256"] for r in disk["credentials"]], list(digests))
        self.assert_clean(disk, *bodies)
        reader = creds.CredentialStore(str(path), wall=lambda: now)
        for token, grant in ((device, first), (session, second)):
            self.assertEqual(reader.verify(token, peer="reader"), grant)
            self.assert_clean(grant, *private)
            self.assert_clean(grant.public(), *private)
        self.assertEqual(first.public(), dict(token_id="ctk-demoDevice", kind="device", id="d" * 128,
                                              scopes=["read", "run"], issued_at=100, expires_at=None, revoked_at=None))

        start = Barrier(6, timeout=5)

        def verify(i):
            token, grant = (device, first) if i % 2 else (session, second)
            start.wait()
            for _ in range(20):
                self.assertEqual(reader.verify(token, peer=i), grant)

        with ThreadPoolExecutor(max_workers=6) as pool:
            list(pool.map(verify, range(6)))
        now = 101
        store.revoke(first.token_id)
        self.assertEqual([name for name, _ in events], ["credential.issued"] * 2 + ["credential.revoked"])
        self.assertEqual(events[-1][1]["token_id"], first.token_id)
        self.assert_clean(events, *private)
        self.assert_clean(json.loads(path.read_text(encoding="ascii")), *bodies)
        self.assertEqual([g.revoked_at for g in reader.grants()], [101, None])
        reasons = []
        for candidate, detail in (
            (device[:-1], "token_malformed"), (device + "x", "token_malformed"),
            (session[:-1] + "\u0430", "token_malformed"), (session + "\n", "token_malformed"),
            ("rst1_" + PASS.ljust(43, "_"), "token_unknown"),
            (device, "token_revoked"), (session, "token_expired"),
        ):
            with self.assertRaises(creds.CredentialRefused) as caught:
                reader.verify(candidate, peer="demo-peer")
            exc = caught.exception
            self.assertEqual((exc.code, exc.detail), ("scope_refused", detail))
            self.assert_clean(exc, *private)
            reasons.append(detail)
        return private, reasons


if __name__ == "__main__":
    unittest.main()
