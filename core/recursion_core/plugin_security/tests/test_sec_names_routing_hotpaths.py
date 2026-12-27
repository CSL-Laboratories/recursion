"""Deterministic scaling, canonical-name, capability, destination, and routing parity checks."""

from __future__ import annotations

import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from decimal import Decimal, Inexact, ROUND_DOWN, localcontext
from unittest.mock import patch

from recursion_core.plugin_security import capability_diff as cd
from recursion_core.plugin_security import destinations
from recursion_core.plugin_security.errors import Refused
from recursion_core.routing import privacy_cost_router as router
from recursion_core.vfs import names


def _parallel(task, count=4):
    start = threading.Barrier(count, timeout=30)

    def run(index):
        start.wait()
        return task(index)

    with ThreadPoolExecutor(max_workers=count) as pool:
        return list(pool.map(run, range(count)))


class CanonicalNameTests(unittest.TestCase):
    def test_ascii_and_refusal_precedence(self):
        for code in range(256):
            ch = chr(code)
            path = "/dir/a" + ch + "b"
            if code < 32 or code > 126:
                expected = "control"
            elif ch in '<>"|?*':
                expected = "forbidden"
            elif ch == "\\":
                expected = "backslash"
            elif ch == ":":
                expected = "colon"
            else:
                self.assertEqual(names.canonical(path), path)
                continue
            with self.assertRaises(names.NameRefused) as error:
                names.canonical(path)
            self.assertEqual(error.exception.code, expected)
        for value, expected in [("NUL.txt", "device"), ("x::y", "ads_stream"), ("a ", "trailing"),
                                ("..", "traversal"), ("x" * 256, "component_length"),
                                ("x/\x7f", "control"), ("", "empty_component"), (True, "type")]:
            with self.assertRaises(names.NameRefused) as error:
                names.check_component(value)
            self.assertEqual(error.exception.code, expected)

    def test_case_uniqueness_and_high_frequency_canonicalization(self):
        self.assertIsNone(names.check_case_unique(["/A/b", "/A/c"]))
        with self.assertRaises(names.NameRefused) as error:
            names.check_case_unique(["/A/b", "/a/c"])
        self.assertEqual(error.exception.code, "case_conflict")
        paths = [f"/g{i % 100:02}/src/pkg/f{i:05}.py" for i in range(5000)]
        self.assertEqual([names.canonical(p) for p in paths], paths)


def _record(seq, size):
    caps = dict(filesystem=[{"root": f"/srv/data/d{i:03}", "mode": "read" if seq == 1 else "read_write"}
                            for i in range(size)],
                network=[f"api{i:03}.example.com:{443 if seq == 1 else '*'}" for i in range(size)],
                env=[f"VAR_{seq}_{i:03}" for i in range(size)], surface_rings=[], secret_scopes=[],
                budgets=dict.fromkeys(cd.BUDGET_KEYS, 100))
    caps["exec"] = []
    return dict(schema=cd.SCHEMA, plugin_id="example", release_seq=seq,
                issued_at="2026-01-01T00:00:00Z", capabilities=caps)


def _covers(axis, grant, rule):
    """Independent pairwise definition for the small boundary corpus."""
    if axis == "filesystem":
        g, r = grant[0], rule[0]
        return (r == g or r.startswith(g.rstrip("/") + "/")) and (grant[1] == "read_write" or rule[1] == "read")
    if axis == "network":
        host, port = grant
        return port in ("*", rule[1]) and (host in ("*", rule[0]) or
                                          (host.startswith("*.") and rule[0].endswith(host[1:])))
    return grant == rule or grant == "*" or (grant.endswith("*") and rule.startswith(grant[:-1]))


class CapabilityTests(unittest.TestCase):
    def test_index_matches_pairwise_coverage_and_change_order(self):
        roots = ("/", "/a", "/a/B", "/a/b/c", "/a0", "C:/", "C:/a", "C:/a/b", "D:/a")
        hosts = ("*", "example.com", "*.example.com", "a.example.com", "*.a.example.com",
                 "b.a.example.com", "badexample.com", "bad.example.net")
        axes = {
            "filesystem": tuple((path, mode) for path in roots for mode in ("read", "read_write")),
            "network": tuple((host, port) for host in hosts for port in ("*", "80", "443")),
            "exec": ("*", "cc", "gcc", "gcc-2"),
            "env": ("*", "A", "A*", "A_", "A_*", "A_B", "A_B*", "A_B2", "AB", "B*"),
            "secret_scopes": ("*", "a", "a/*", "a/b", "a/b/*", "a/b/c", "aa/b", "b/*"),
            "surface_rings": ("S1", "S2", "S3"),
        }
        for axis, rules in axes.items():
            with self.subTest(axis=axis):
                covering = cd._covering(axis, rules)
                for rule in rules:
                    expected = [g for g in rules if _covers(axis, g, rule)]
                    self.assertCountEqual(covering(rule), expected)
                for before, after in [(rules[::2], rules[1::2]), (rules[1::2], rules[::2]), ((), rules)]:
                    gains, losses = cd._compare(axis, before, after)
                    for new, old, changes, gain in [(after, before, gains, True), (before, after, losses, False)]:
                        expected = []
                        for rule in new:
                            if any(_covers(axis, grant, rule) for grant in old):
                                continue
                            rows = tuple(cd._render(axis, g) for g in old if _covers(axis, rule, g))
                            single = (cd._render(axis, rule),)
                            if gain:
                                expected.append(cd.Change(axis, "broadened" if rows else "added", rows, single))
                            else:
                                expected.append(cd.Change(axis, "narrowed" if rows else "removed", single, rows))
                        self.assertEqual(changes, expected)

    def test_full_axes_scale_and_byte_identical_consent(self):
        old, new = _record(1, 256), _record(2, 256)
        visited = 0
        candidates = cd._possible_grants

        def counted(*args):
            nonlocal visited
            for grant in candidates(*args):
                visited += 1
                yield grant

        with patch.object(cd, "_possible_grants", counted):
            result = cd.diff_upgrade(old, new)
        self.assertGreater(visited, 0)
        self.assertLess(visited, 4 * 3 * 256 * 16)
        self.assertIs(result.decision, cd.Decision.EXPANDED)
        self.assertEqual((len(result.gains), len(result.losses)), (768, 256))
        # Pinned against the original pairwise implementation, including the consent item order.
        self.assertEqual(result.installed_sha256, "ec2d66c5b7a10aaea865a8be39cc22068638869202bb36f9698bd3a90b3b907c")
        self.assertEqual(result.candidate_sha256, "1c3b11d183c3fd651e175b8e9fdbfc59e9bab6c6cc54909ad2afa90f7075089a")
        self.assertEqual(result.digest, "bec478138fb2aca50649e9742ee3243dd473bf2fbe98779ef7f89d7e379b2008")
        for axis in ("filesystem", "network", "env"):
            new["capabilities"][axis].reverse()
        self.assertEqual(cd.diff_upgrade(old, new), result)

    def test_normalization_refusals_precede_redundancy(self):
        record = _record(1, 0)
        caps = record["capabilities"]
        caps.update(env=["ABC", "AB*", "AB", "ABC*", "X"], secret_scopes=["a", "a/*", "a/b/*", "aa/b"],
                    network=["*.example.com:443", "api.example.com:443", "example.com:443", "api.example.com:80"])
        caps["filesystem"] = [{"root": root, "mode": mode} for root, mode in
                              [("c:\\", "read"), ("C:/a", "read_write"), ("C:/a/b", "read"), ("/", "read")]]
        normal = cd.normalize_record(record)["capabilities"]
        self.assertEqual(normal["env"], ["AB*", "X"])
        self.assertEqual(normal["secret_scopes"], ["a", "a/*", "aa/b"])
        self.assertEqual(normal["network"], ["*.example.com:443", "api.example.com:80", "example.com:443"])
        self.assertEqual([entry["root"] for entry in normal["filesystem"]], ["/", "C:/", "C:/a"])
        for axis, value, code in [("env", ["*", "A", "A"], cd.AMBIGUOUS_RULE),
                                  ("surface_rings", ["S0"], cd.INVALID_HOST_RING),
                                  ("network", ["*:*", "bad:0"], cd.INVALID_RULE),
                                  ("filesystem", [{"root": "/x/../y", "mode": "read"}], cd.INVALID_RULE),
                                  ("env", [f"A{i}" for i in range(257)], cd.MALFORMED_RECORD)]:
            other = _record(2, 0)
            other["capabilities"][axis] = value
            result = cd.diff_upgrade(record, other)
            self.assertIs(result.decision, cd.Decision.REJECTED)
            self.assertEqual(result.reason, code)
            self.assertIsNone(result.candidate_sha256)

    def test_independent_concurrent_digests(self):
        records = [(_record(1, size), _record(2, size)) for size in (8, 16, 32, 64)]
        expected = [cd.diff_upgrade(*pair).digest for pair in records]

        def compare(index):
            return {cd.diff_upgrade(*records[index]).digest for _ in range(10)}

        self.assertEqual(_parallel(compare), [{digest} for digest in expected])


class DestinationTests(unittest.TestCase):
    def test_exact_grants_and_every_refusal_stage(self):
        check = destinations.check_destination
        host = "api.example.com"
        reserved = destinations.ReservedEffects()
        good = ("8.8.8.8",)
        for request, entry in [(host, host + ":443"), (host + ":443", host), (host + ":80", host + ":80")]:
            self.assertEqual(check(request, iter(["?", entry]), reserved, iter(good)), good[0])
        for request, grant in [(host, host + ":80"), (host + ":80", host), (host, host + ":0443"),
                               (host + ":0", host + ":0"), (host + ":99999", host + ":99999"),
                               (host + "\n", host), ("8.8.8.8", "8.8.8.8"), (host, host + "\n")]:
            with self.assertRaises(Refused) as error:
                check(request, [grant], reserved, ())
            self.assertEqual(error.exception.code, "destination_not_granted")
        with self.assertRaises(TypeError):
            check(host, [host, None], reserved, good)
        with self.assertRaises(ValueError):
            check(host, [host], reserved, [good[0], "invalid"])
        with self.assertRaises(Refused) as error:
            check(host, [host], destinations.ReservedEffects(frozenset({host})), ())
        self.assertEqual(error.exception.code, "destination_reserved")
        with self.assertRaises(Refused) as error:
            check(host, [host], reserved, ["::1", "127.0.0.1", "::ffff:169.254.169.254", "192.168.1.2"])
        self.assertEqual((error.exception.code, error.exception.detail),
                         ("address_refused", "loopback,platform_address,private"))

    def test_only_request_is_parsed_and_changed_grants_take_effect(self):
        grants = [f"api{i}.example.com:443" for i in range(256)]
        host = "api255.example.com"
        reserved = destinations.ReservedEffects()
        with patch.object(destinations, "_split", wraps=destinations._split) as split:
            destinations.check_destination(host, grants, reserved, ["8.8.8.8"])
            self.assertEqual(split.call_count, 1)
        grants.pop()
        with self.assertRaises(Refused) as error:
            destinations.check_destination(host, grants, reserved, ["8.8.8.8"])
        self.assertEqual(error.exception.code, "destination_not_granted")

    def test_ten_thousand_concurrent_destination_checks(self):
        grants = tuple(f"api{i}.example.com:443" for i in range(128))
        reserved = destinations.ReservedEffects()
        addresses = ("169.254.169.254", "10.0.0.1", "8.8.8.8")

        def check(index):
            private = bool(index % 2)
            expected = addresses[1] if private else addresses[2]
            for i in range(2500):
                host = f"api{i % 128}.example.com"
                actual = destinations.check_destination(host, grants, reserved, addresses,
                                                        allow_private_addresses=private)
                self.assertEqual(actual, expected)

        _parallel(check)


_WALL = datetime(2026, 1, 1, tzinfo=timezone.utc)
_LOCAL = router.LanePrivacy.LOCAL_ZERO_EGRESS
_PRIVATE = router.Sensitivity.PRIVATE_REPO


def _router(lanes, **kwargs):
    return router.PrivacyCostRouter(lanes, clock_ns=lambda: 0, wall_clock=lambda: _WALL, **kwargs)


class RoutingTests(unittest.TestCase):
    def test_quote_and_utility_parity_across_decimal_bounds(self):
        rates = [router.Rates(*row) for row in [
            ("99999.999999", "0.000001", "99999.999999"), ("0.000001", "0", "0.000001"),
            ("3.451", "0.05", "1.23"), ("0.12", "0.12", "1"), ("0.12", "0.12", "1")]]
        lanes = [router.Lane(f"l{i}", _LOCAL, "model", rate, context_window=2000000,
                             cold_p95_ms=max(50, 300 - i * 100)) for i, rate in enumerate(rates)]
        for weight in ("0", "0.000000000001", "0.00001", "0.1"):
            for tokens in (0, 1, 3000, 1000000):
                with self.subTest(weight=weight, tokens=tokens):
                    quotes = [router.quote(rate, tokens, 0, tokens, False) for rate in rates]
                    scores = [router.utility(price, lane.cold_p95_ms, weight)
                              for price, lane in zip(quotes, lanes)]
                    chosen = scores.index(min(scores))
                    instance = _router(reversed(lanes), session_budget_usd="999999", usd_per_ms=weight)
                    request = router.Request("req", _PRIVATE, tokens, tokens, per_request_max_usd="999999")
                    with localcontext(prec=1, rounding=ROUND_DOWN, Emax=2, Emin=-2, traps=[Inexact]) as ctx:
                        ctx.clear_flags()
                        receipt = instance.route(request)
                        self.assertFalse(any(ctx.flags.values()))
                    self.assertEqual(receipt.selected_lane, lanes[chosen].lane_id)
                    self.assertEqual(receipt.estimated_cost_usd.as_tuple(), quotes[chosen].as_tuple())
                    self.assertEqual(router.loads_receipt(receipt.canonical_json()), receipt.to_dict())
                    instance.complete(receipt, success=True)
                    self.assertEqual(instance.spent_usd, quotes[chosen])

    def test_cold_reserve_warm_settlement_and_privacy_order(self):
        rates = router.Rates("1", "0.25", "2")
        local = router.Lane("local", _LOCAL, "m", rates)
        remote = router.Lane("remote", router.LanePrivacy.SUBSCRIPTION_PUBLIC_ONLY, "m", router.Rates("0", "0", "0"))
        instance = _router([remote, local], session_budget_usd="0.002")
        request = router.Request("r", _PRIVATE, 1000, 0, kv_tokens=1000, kv_sha256="1" * 64)
        first = instance.route(request)
        self.assertEqual(first.rejected_lanes, (router.Rejection("remote", "SENSITIVITY_DENIED"),))
        self.assertFalse(first.kv_affinity_hit)
        instance.complete(first, success=True)
        capped = router.Request("c", _PRIVATE, 1000, 0, kv_tokens=1000, kv_sha256="1" * 64,
                                per_request_max_usd="0.00025")
        with self.assertRaises(router.NoCompliantLaneError) as error:
            instance.route(capped)
        self.assertEqual(error.exception.reasons["local"], "PER_REQUEST_BUDGET")
        warm = instance.route(request)
        self.assertTrue(warm.kv_affinity_hit)
        self.assertEqual(warm.estimated_cost_usd, Decimal("0.00025"))
        self.assertEqual(instance.spent_usd, Decimal("0.002"))
        instance.complete(warm, success=True, kv_hit_confirmed=True)
        self.assertEqual(instance.spent_usd, Decimal("0.00125"))
        with self.assertRaises(router.NoCompliantLaneError) as error:
            instance.route(request)
        self.assertEqual(error.exception.reasons["local"], "SESSION_BUDGET")
        self.assertEqual(instance.pending_count, 0)

    def test_validation_is_bounded_per_route_and_public_inputs_still_refuse(self):
        rates = router.Rates("1", "0", "1")
        lanes = [router.Lane(f"lane{i}", _LOCAL, "m", rates) for i in range(256)]
        instance = _router(lanes)
        request = router.Request("req", _PRIVATE, 1, 2)
        with patch.object(router, "money", wraps=router.money) as check:
            receipt = instance.route(request)
            self.assertLessEqual(check.call_count, 4)
        self.assertEqual(receipt.selected_lane, "lane0")
        self.assertEqual(len(receipt.rejected_lanes), 255)
        instance.complete(receipt, success=True)
        ledger = router.BudgetLedger("1")
        for bad in (True, 0.5, "-0", Decimal("-0"), Decimal("NaN"), Decimal("1e-13"), Decimal("1e6")):
            for call in (lambda: router.utility(bad, 0, "0"), lambda: router.utility("1", 0, bad),
                         lambda: ledger.rejection(bad, "1"), lambda: ledger.rejection("1", bad),
                         lambda: ledger.try_charge(bad, "1")):
                with self.assertRaises(ValueError):
                    call()
        self.assertEqual(ledger.spent, 0)

    def test_ten_thousand_concurrent_routes_exact_budget_and_receipts(self):
        rates = router.Rates("1", "0.5", "3")
        lanes = [router.Lane(f"l{i}", _LOCAL, "m", rates) for i in range(12)]
        instance = _router(lanes, session_budget_usd="4")
        request = router.Request("req", _PRIVATE, 100, 100, per_request_max_usd="0.0004")

        def run(index):
            with localcontext(prec=index + 1, traps=[Inexact]) as ctx:
                ctx.clear_flags()
                samples = set()
                for i in range(2500):
                    receipt = instance.route(request)
                    instance.complete(receipt, success=True)
                    if i % 100 == 0:
                        samples.add(receipt.canonical_json())
                self.assertFalse(any(ctx.flags.values()))
                return samples

        receipts = set.union(*_parallel(run))
        self.assertEqual(len(receipts), 1)
        decoded = router.loads_receipt(receipts.pop())
        self.assertEqual(decoded["selected_lane"], "l0")
        self.assertEqual(decoded["estimated_cost_usd"], "0.0004")
        self.assertEqual(instance.spent_usd, Decimal("4"))
        self.assertEqual((instance.pending_count, instance.cache_entries, instance.expired_count), (0, 0, 0))
        with self.assertRaises(router.NoCompliantLaneError) as error:
            instance.route(request)
        self.assertEqual(set(error.exception.reasons.values()), {"SESSION_BUDGET"})


if __name__ == "__main__":
    unittest.main()
