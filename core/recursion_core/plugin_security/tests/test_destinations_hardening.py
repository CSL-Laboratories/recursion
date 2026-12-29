"""Hardening, IANA/ISATAP/zone-ID security, and independent oracle tests for destinations."""

from __future__ import annotations

import ipaddress
import random
import traceback
import unittest

from recursion_core.plugin_security import destinations as dest
from recursion_core.plugin_security.errors import Refused
from recursion_core.plugin_security.manifest import ReservedEffects

HOST = "api.example.com"
GRANTS = (HOST,)
RESERVED = ReservedEffects()
PUBLIC_V4 = "93.184.216.34"
PUBLIC_V6 = "2606:2800:220:1:248:1893:25c8:1946"

# Independent policy specification for differential testing (does not import production tables).
_SPEC_PLATFORM = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "168.63.129.16",
    "fd00:ec2::254",
    "fd20:ce::254",
))
_SPEC_CLASSES = (
    ("unspecified", tuple(ipaddress.ip_network(c) for c in ("0.0.0.0/32", "::/128"))),
    ("loopback", tuple(ipaddress.ip_network(c) for c in ("127.0.0.0/8", "::1/128"))),
    ("link_local", tuple(ipaddress.ip_network(c) for c in ("169.254.0.0/16", "fe80::/10"))),
    ("private", tuple(ipaddress.ip_network(c) for c in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
    ))),
    ("carrier_grade_nat", (ipaddress.ip_network("100.64.0.0/10"),)),
    ("multicast", tuple(ipaddress.ip_network(c) for c in ("224.0.0.0/4", "ff00::/8"))),
    ("broadcast", (ipaddress.ip_network("255.255.255.255/32"),)),
    ("not_routable", tuple(ipaddress.ip_network(c) for c in (
        "0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
        "100::/64", "2001:2::/48", "2001:10::/28", "2001:20::/28",
        "2001:db8::/32", "3fff::/20", "fec0::/10",
    ))),
)
_SPEC_CARRIED_96 = tuple(ipaddress.ip_network(c) for c in (
    "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/96",
))
_SPEC_V4_COMPAT = ipaddress.ip_network("::/96")
_SPEC_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_SPEC_6TO4 = ipaddress.ip_network("2002::/16")
_SPEC_TEREDO = ipaddress.ip_network("2001::/32")


def _oracle_one_class(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    if ipaddress.ip_address(address.packed) in _SPEC_PLATFORM:
        return "platform_address"
    for name, nets in _SPEC_CLASSES:
        if any(address.version == n.version and address in n for n in nets):
            return name
    return None


def _is_isatap_bytes(packed: bytes) -> bool:
    """Byte-level RFC 5214 ISATAP IID check (independent of bitshift masks)."""
    return (packed[8] & 0xFC) == 0 and packed[9] == 0 and packed[10:12] == b"\x5e\xfe"


def _oracle_v6_class(raw: str, allow_private: bool) -> str | None:
    addr = ipaddress.IPv6Address(raw)
    base = ipaddress.IPv6Address(addr.packed)
    if base in _SPEC_PLATFORM:
        return "platform_address"
    b = addr.packed
    v4 = ipaddress.IPv4Address
    carried: tuple[ipaddress.IPv4Address, ...] = ()
    allow_isatap = False
    if any(base in net for net in _SPEC_CARRIED_96):
        carried = (v4(b[12:16]),)
    elif base in _SPEC_V4_COMPAT and int(base) > 1:
        carried = (v4(b[12:16]),)
    elif base in _SPEC_NAT64_LOCAL:
        carried = tuple(v4(x) for x in (b[6:8] + b[9:11], b[7:8] + b[9:12], b[9:13], b[12:16]))
    elif base in _SPEC_6TO4:
        carried = (v4(b[2:6]),)
        allow_isatap = True
    elif base in _SPEC_TEREDO:
        carried = addr.teredo
    else:
        allow_isatap = True

    candidates = list(carried or (base,))
    if allow_isatap and _is_isatap_bytes(b):
        embedded = v4(b[12:16])
        if _oracle_one_class(embedded) == "platform_address":
            return "platform_address"
        candidates.append(embedded)

    first = None
    name = None
    for one in candidates:
        cls = _oracle_one_class(one)
        if cls is not None and not (allow_private and cls == "private"):
            name = cls
            break
        if first is None:
            first = cls
    else:
        name = first

    if "%" in raw and (name is None or (allow_private and name == "private")):
        return "not_routable"
    return name


class DestinationsZoneAndSsrfHardeningTests(unittest.TestCase):
    def _assert_refused(self, detail: str, addresses, *, allow_private: bool = False) -> None:
        with self.assertRaises(Refused) as caught:
            dest.check_destination(
                HOST, GRANTS, RESERVED, addresses, allow_private_addresses=allow_private,
            )
        self.assertEqual((caught.exception.code, caught.exception.detail), ("address_refused", detail))

    def test_ipv6_zone_id_injections_and_scoped_addresses_are_refused(self) -> None:
        zone_cases = (
            (f"{PUBLIC_V6}%eth0", "not_routable", False),
            (f"{PUBLIC_V6}%eth0", "not_routable", True),
            (f"{PUBLIC_V6}%eth0\r\nX-Injected: 1", "not_routable", False),
            (f"{PUBLIC_V6}%eth0\r\nX-Injected: 1", "not_routable", True),
            (f"{PUBLIC_V6}%eth0\nHost: evil.example", "not_routable", False),
            (f"{PUBLIC_V6}%0\x00bad", "not_routable", False),
            (f"::ffff:{PUBLIC_V4}%lo", "not_routable", False),
            (f"::ffff:{PUBLIC_V4}%lo", "not_routable", True),
            ("2002:5db8:d822::%eth0", "not_routable", False),
            ("2001:0:5db8:d822::f7f7:f7f7%eth0", "not_routable", False),
            ("64:ff9b::5db8:d822%eth0", "not_routable", False),
            (f"2606::5efe:{PUBLIC_V4}%eth0", "not_routable", False),
            ("fd00::1%eth0", "private", False),
            ("fd00::1%eth0", "not_routable", True),
            ("fd00::1%eth0\r\nX-Injected: 1", "not_routable", True),
            ("::ffff:10.0.0.1%eth0", "private", False),
            ("::ffff:10.0.0.1%eth0", "not_routable", True),
            ("fe80::1%eth0", "link_local", False),
            ("fe80::1%eth0", "link_local", True),
            ("::1%lo", "loopback", True),
            ("::%eth0", "unspecified", True),
            ("fd20:ce::254%eth0", "platform_address", True),
            ("fd00:ec2::254%1", "platform_address", True),
            ("::ffff:169.254.169.254%eth0", "platform_address", True),
        )
        for address, expected_detail, allow_private in zone_cases:
            with self.subTest(address=address, allow_private=allow_private):
                self._assert_refused(expected_detail, [address], allow_private=allow_private)

        # Skipping a zone-scoped candidate still admits a subsequent clean public address.
        self.assertEqual(
            dest.check_destination(
                HOST, GRANTS, RESERVED, [f"{PUBLIC_V6}%eth0\r\nX-Injected: 1", PUBLIC_V4],
            ),
            PUBLIC_V4,
        )

        # Malformed zone syntax raises ValueError cleanly.
        for bad in (f"{PUBLIC_V6}%", f"{PUBLIC_V6}%a%b", f"{PUBLIC_V4}%eth0", "127.0.0.1%lo"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    dest.check_destination(HOST, GRANTS, RESERVED, [bad])

    def test_iana_special_purpose_non_routable_ranges_refused_under_every_setting(self) -> None:
        non_routable = (
            # IPv4 RFC 6890 / RFC 2544 / RFC 5737 / RFC 7526 (including fail-closed 192.0.0.9/10 anycasts)
            "192.0.0.0", "192.0.0.9", "192.0.0.10", "192.0.0.170", "192.0.0.255",
            "192.0.2.0", "192.0.2.1", "192.0.2.255",
            "192.88.99.0", "192.88.99.1", "192.88.99.255",
            "198.18.0.0", "198.18.0.1", "198.19.255.254", "198.19.255.255",
            "198.51.100.0", "198.51.100.1", "198.51.100.255",
            "203.0.113.0", "203.0.113.1", "203.0.113.255",
            # Carried IPv4 forms wrapping IANA special-purpose IPv4
            "::ffff:198.18.0.1",
            "::ffff:192.0.0.9",
            "64:ff9b::192.0.2.1",
            "2002:c612:1::",
            "2606::5efe:198.18.0.1",
            # IPv6 RFC 6666 / RFC 5180 / RFC 4843 / RFC 7343 / RFC 3849 / RFC 9637
            "100::", "100::1", "100::ffff:ffff:ffff:ffff",
            "2001:2::", "2001:2::1", "2001:2:0:ffff::1",
            "2001:10::", "2001:10::1", "2001:1f:ffff::1",
            "2001:20::", "2001:20::1", "2001:2f:ffff::1",
            "2001:db8::", "2001:db8::1", "2001:db8:ffff::1",
            "3fff::", "3fff::1", "3fff:fff:ffff::1",
        )
        for address in non_routable:
            for allow_private in (False, True):
                with self.subTest(address=address, allow_private=allow_private):
                    self._assert_refused("not_routable", [address], allow_private=allow_private)

        # Pin deliberate fail-closed refusal of protocol-assignment & ORCHIDv2 suballocations
        # even where stdlib ipaddress.is_global is True.
        for address in ("192.0.0.9", "192.0.0.10", "2001:20::1"):
            self.assertTrue(ipaddress.ip_address(address).is_global, address)
            for allow_private in (False, True):
                self._assert_refused("not_routable", [address], allow_private=allow_private)
                self._assert_refused("not_routable", [address, address], allow_private=allow_private)

        # Exact adjacent public boundaries MUST still pass.
        adjacent_public = (
            "191.255.255.255", "192.0.1.0", "192.0.1.255", "192.0.3.0",
            "192.88.98.255", "192.88.100.0",
            "198.17.255.255", "198.20.0.0",
            "198.51.99.255", "198.51.101.0",
            "203.0.112.255", "203.0.114.0",
            "100:0:0:1::1",
            "2001:2:1::1",
            "2001:f::1", "2001:30::1",
            "2001:db7::1", "2001:db9::1",
            "3ffe::1", "3fff:1000::1",
        )
        for address in adjacent_public:
            with self.subTest(adjacent=address):
                self.assertEqual(
                    dest.check_destination(HOST, GRANTS, RESERVED, [address]),
                    str(ipaddress.ip_address(address)),
                )

    def test_isatap_embedded_ipv4_and_outer_ipv6_both_enforced(self) -> None:
        refused_cases = (
            # Public outer prefix + restricted ISATAP embedded IPv4
            ("2606::5efe:169.254.169.254", "platform_address", False),
            ("2606::5efe:169.254.169.254", "platform_address", True),
            ("2606::200:5efe:169.254.169.254", "platform_address", True),
            ("2606::100:5efe:169.254.169.254", "platform_address", True),
            ("2606::300:5efe:169.254.169.254", "platform_address", True),
            ("2606::200:5efe:127.0.0.1", "loopback", False),
            ("2606::200:5efe:127.0.0.1", "loopback", True),
            ("::5efe:127.0.0.1", "loopback", True),
            ("2606::5efe:10.0.0.1", "private", False),
            ("2606::5efe:100.64.0.1", "carrier_grade_nat", True),
            ("2606::5efe:198.18.0.1", "not_routable", True),
            # 6to4 public outer + ISATAP restricted inner
            ("2002:5db8:d822::5efe:169.254.169.254", "platform_address", True),
            ("2002:5db8:d822::200:5efe:127.0.0.1", "loopback", True),
            # Restricted outer prefix + public ISATAP inner MUST NOT bypass outer check!
            (f"fe80::5efe:{PUBLIC_V4}", "link_local", False),
            (f"fe80::5efe:{PUBLIC_V4}", "link_local", True),
            (f"fd00::5efe:{PUBLIC_V4}", "private", False),
            (f"ff02::5efe:{PUBLIC_V4}", "multicast", True),
            (f"2001:db8::5efe:{PUBLIC_V4}", "not_routable", True),
            # Private outer + non-private-allowed inner MUST still refuse with switch on!
            ("fd00::5efe:169.254.169.254", "platform_address", False),
            ("fd00::5efe:169.254.169.254", "platform_address", True),
            ("fd00::5efe:127.0.0.1", "loopback", True),
        )
        for address, expected_detail, allow_private in refused_cases:
            with self.subTest(address=address, allow_private=allow_private):
                self._assert_refused(expected_detail, [address], allow_private=allow_private)

        # Public outer + public ISATAP inner passes; private outer + private/public inner passes with switch on.
        for address, allow_private in (
            (f"2606::5efe:{PUBLIC_V4}", False),
            (f"2606::200:5efe:{PUBLIC_V4}", False),
            ("2606::5efe:10.0.0.1", True),
            (f"fd00::5efe:{PUBLIC_V4}", True),
            ("fd00::5efe:10.0.0.1", True),
        ):
            with self.subTest(ok_address=address, allow_private=allow_private):
                self.assertEqual(
                    dest.check_destination(
                        HOST, GRANTS, RESERVED, [address], allow_private_addresses=allow_private,
                    ),
                    str(ipaddress.ip_address(address)),
                )

    def test_strict_ipv4_parser_matches_stdlib_ipaddress_on_all_edge_cases(self) -> None:
        invalid_v4 = (
            "", ".", "1.2.3", "1.2.3.4.5", "01.2.3.4", "1.02.3.4", "1.2.3.00",
            " 1.2.3.4", "1.2.3.4 ", "1.2.3.4\n", "+1.2.3.4", "-1.2.3.4",
            "1.2.3.256", "999.0.0.1", "1_0.0.0.1", "1.2.3.\u0661", "127.1", "0x7f.0.0.1",
        )
        for raw in invalid_v4:
            with self.subTest(raw=raw):
                self.assertIsNone(dest._parse_v4_int(raw))
                with self.assertRaises(ValueError):
                    ipaddress.IPv4Address(raw)
                with self.assertRaises(ValueError):
                    dest.check_destination(HOST, GRANTS, RESERVED, [raw])

        for sample in ("0.0.0.0", "1.2.3.4", "93.184.216.34", "169.254.169.254", "255.255.255.255"):
            self.assertEqual(dest._parse_v4_int(sample), int(ipaddress.IPv4Address(sample)))

    def test_malformed_addresses_never_echo_raw_input_in_value_error(self) -> None:
        secret = "s3cr3t-token-99182"
        samples = (
            secret,
            f"https://user:{secret}@api.example.com/path",
            f"{PUBLIC_V6}%{secret}%extra",
            f"::bad:{secret}",
        )
        for bad in samples:
            for candidates in ([bad], [PUBLIC_V4, bad]):
                with self.subTest(candidates=candidates):
                    with self.assertRaises(ValueError) as caught:
                        dest.check_destination(HOST, GRANTS, RESERVED, candidates)
                    rendered = "".join(traceback.format_exception(caught.exception))
                    self.assertNotIn(secret, str(caught.exception))
                    self.assertNotIn(secret, rendered)
                    self.assertIsNone(caught.exception.__cause__)

    def test_differential_equivalence_against_independent_policy_oracle(self) -> None:
        # Exhaustive boundaries derived strictly from the independent _SPEC_* tables.
        v4_ints: set[int] = set()
        v6_ints: set[int] = set()
        for _, nets in _SPEC_CLASSES:
            for net in nets:
                lo, hi = int(net.network_address), int(net.broadcast_address)
                target = v4_ints if net.version == 4 else v6_ints
                limit = (1 << 32) - 1 if net.version == 4 else (1 << 128) - 1
                for val in (lo - 1, lo, lo + 1, hi - 1, hi, hi + 1):
                    if 0 <= val <= limit:
                        target.add(val)
        for paddr in _SPEC_PLATFORM:
            val = int(paddr)
            target = v4_ints if paddr.version == 4 else v6_ints
            limit = (1 << 32) - 1 if paddr.version == 4 else (1 << 128) - 1
            for cand in (val - 1, val, val + 1):
                if 0 <= cand <= limit:
                    target.add(cand)

        rng = random.Random(20261229)
        for _ in range(1000):
            v4_ints.add(rng.getrandbits(32))
            v6_ints.add(rng.getrandbits(128))
        for _ in range(250):
            v4 = rng.getrandbits(32)
            v6_ints.add((0xFFFF << 32) | v4)
            v6_ints.add((0xFFFF0000 << 32) | v4)
            v6_ints.add(v4)
            v6_ints.add((0x0064FF9B << 96) | v4)
            v6_ints.add((0x0064FF9B0001 << 80) | rng.getrandbits(80))
            v6_ints.add((0x2002 << 112) | (v4 << 80) | rng.getrandbits(80))
            v6_ints.add((0x20010000 << 96) | (v4 << 64) | rng.getrandbits(64))
            v6_ints.add((0x2606 << 112) | (0x00005EFE << 32) | v4)
            v6_ints.add((0x2606 << 112) | (0x02005EFE << 32) | v4)
            v6_ints.add((0xFE80 << 112) | (0x00005EFE << 32) | v4)

        for val in v4_ints:
            addr = ipaddress.IPv4Address(val)
            self.assertEqual(dest._v4_class_int(val), _oracle_one_class(addr), str(addr))

        for val in v6_ints:
            raw = str(ipaddress.IPv6Address(val))
            for allow_private in (False, True):
                self.assertEqual(
                    dest._v6_class_int(val, False, allow_private),
                    _oracle_v6_class(raw, allow_private),
                    (raw, allow_private),
                )
                self.assertEqual(
                    dest._v6_class_int(val, True, allow_private),
                    _oracle_v6_class(raw + "%eth0", allow_private),
                    (raw + "%eth0", allow_private),
                )


if __name__ == "__main__":
    unittest.main()
