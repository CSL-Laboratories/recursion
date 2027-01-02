"""The integer fast paths of ``_egress_url`` decide as the ``ipaddress`` code they replaced, without its cost.

``_ref_*`` below is that earlier code. The cost checks count imports, calls and exceptions; none reads a clock.
"""

from __future__ import annotations

import ipaddress
import random
import re
import subprocess
import sys
import sysconfig
import textwrap
import threading
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.child_env import _egress_url as url

CORE = Path(url.__file__).resolve().parents[2]
NET = ipaddress.ip_network
METADATA_V4 = tuple(map(NET, ("169.254.169.254/32", "169.254.170.2/32", "169.254.170.23/32", "100.100.100.200/32",
                              "168.63.129.16/32")))
METADATA_V6 = tuple(map(NET, ("fd00:ec2::254/128", "fd20:ce::254/128", "fd00:ec2::23/128", "fd00:c1::a9fe:a9fe/128",
                              "fd00:42::42/128")))
RFC1918 = tuple(map(NET, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
NAT64 = tuple(map(NET, ("64:ff9b::/96", "64:ff9b:1::/48", "::/96")))
CGNAT, RELAY_V4, LINK_LOCAL_V4 = map(NET, ("100.64.0.0/10", "192.88.99.0/24", "169.254.0.0/16"))
ULA, LINK_LOCAL_V6 = map(NET, ("fc00::/7", "fe80::/10"))
LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")


class Text(str):
    """A ``str`` subclass: refused where only an exact ``str`` is taken."""


def _ref_validate(raw):
    if type(raw) is not str or not raw:
        return "ip_malformed"
    bracketed = raw.startswith("[") and raw.endswith("]")
    text = raw[1:-1] if bracketed else raw
    if not text or "[" in text or "]" in text or "%" in text:
        return "ip_malformed"
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "ip_malformed"
    if bracketed and addr.version != 6:
        return "ip_malformed"
    if addr.version == 6:
        if any(addr in net for net in METADATA_V6):
            return "ssrf_metadata_refused"
        if addr.ipv4_mapped is not None:
            return _ref_validate(str(addr.ipv4_mapped))
        if addr.is_loopback:
            return "ssrf_loopback_refused"
        if any(addr in net for net in NAT64):
            return "ssrf_reserved_ip_refused"
        if addr in LINK_LOCAL_V6 or addr.is_link_local:
            return "ssrf_link_local_refused"
        if addr in ULA or addr.is_site_local or addr.is_private:
            return "ssrf_private_ip_refused"
        special = addr.is_unspecified or addr.is_multicast or addr.is_reserved or not addr.is_global
        return "ssrf_reserved_ip_refused" if special else None
    if any(addr in net for net in METADATA_V4):
        return "ssrf_metadata_refused"
    if addr in LINK_LOCAL_V4 or addr.is_link_local:
        return "ssrf_link_local_refused"
    if addr in CGNAT:
        return "ssrf_cgnat_refused"
    if addr.is_loopback:
        return "ssrf_loopback_refused"
    if addr.is_unspecified or addr in RELAY_V4:
        return "ssrf_reserved_ip_refused"
    if any(addr in net for net in RFC1918) or addr.is_private:
        return "ssrf_private_ip_refused"
    return "ssrf_reserved_ip_refused" if addr.is_multicast or addr.is_reserved or not addr.is_global else None


def _ref_parse_host_ip(host):
    if type(host) is not str or not host:
        return None
    lower = (host[:-1] if host.endswith(".") else host).lower()
    try:
        return ipaddress.ip_address(lower)
    except ValueError:
        pass
    parts = lower.split(".")
    try:
        numbers = [int(part, 16 if part.startswith("0x") else 8 if part.startswith("0") and part != "0" else 10)
                   for part in parts]
        if len(parts) > 4 or not all(re.fullmatch(r"0x[0-9a-f]*|[0-9]+", part) for part in parts):
            return None
        if any(number > 255 for number in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
            return None
        return ipaddress.IPv4Address(
            sum(number << (8 * (3 - i)) for i, number in enumerate(numbers[:-1])) + numbers[-1])
    except ValueError:
        return None


def _ref_parse_ip(bare, *, literal=False):
    if literal and bare in LOOPBACK:
        return None if bare == "localhost" else bare
    try:
        return ipaddress.ip_address(bare)
    except ValueError:
        return None


def _ref_loopback(host, *, parsed_ip=None, _parsed_bare=None):
    lowered = host.lower()
    if lowered in LOOPBACK:
        return True
    if lowered.startswith("[") and lowered.endswith("]"):
        inner = lowered[1:-1]
        if "%" in inner:
            return False
        addr = parsed_ip if _parsed_bare is not None and inner == _parsed_bare else _ref_parse_ip(inner)
        if not isinstance(addr, ipaddress.IPv6Address):
            return False
        return (addr if addr.ipv4_mapped is None else addr.ipv4_mapped).is_loopback
    bare = lowered[:-1] if lowered.endswith(".") else lowered
    if bare == "localhost":
        return True
    addr = parsed_ip if _parsed_bare is not None and bare == _parsed_bare else _ref_parse_ip(bare)
    return isinstance(addr, ipaddress.IPv4Address) and addr.is_loopback


PAIRS = ((url.validate_ip_address, _ref_validate), (url._parse_host_ip, _ref_parse_host_ip),
         (url._parse_ip, _ref_parse_ip), (url._is_canonical_loopback, _ref_loopback))


def _v4(n):
    return str(ipaddress.IPv4Address(n))


def _edges(nets, top):
    found = set()
    for net in nets:
        low, high = int(net.network_address), int(net.broadcast_address)
        found.update(n for edge in (low, high) for n in (edge - 1, edge, edge + 1) if 0 <= n <= top)
    return found


def _stdlib_networks(constants):
    """Every network the running ``ipaddress`` classifies with, so a later stdlib range is compared too."""
    for value in vars(constants).values():
        for item in value if isinstance(value, (list, tuple)) else (value,):
            if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
                yield item


def _ipv4_boundaries():
    nets = {*_stdlib_networks(ipaddress.IPv4Address._constants), *METADATA_V4, *RFC1918, CGNAT, RELAY_V4}
    numbers = _edges(nets, 2 ** 32 - 1)
    for block in ("192.0.0.0", "192.88.99.0"):
        base = int(ipaddress.IPv4Address(block))
        numbers.update(range(base, base + 256))
    return sorted(numbers)


IPV6 = (
    "::", "::1", "::2", "::8.8.8.8", "::ffff:ffff", "::1:0:0", "64:ff9b::808:808", "64:ff9b::1:0:0", "64:ff9b:1::1",
    "64:ff9b:1:ffff::1", "64:ff9b:2::1", "::fffe:8.8.8.8", "::ffff:0:8.8.8.8", "fe80::1", "FE80::A", "fdff::1",
    "fc00::1", "fd12:3456::1", "fec0::1", "feff::1", "ff02::1", "FF0E::1", "2001:db8::1", "3fff::1", "100::1",
    "100:0:0:1::1", "2001::1", "2001:1::1", "2001:1::3", "2001:4:112::1", "2001:20::1", "2002:808:808::1",
    "4000::1", "2606:4700:4700::1111", "2606:4700:4700:0:0:0:0:1111", "2A00:1450:4001:82F::200E",
)
MALFORMED = (
    "", ".", "..", "[", "]", "[]", "[[::1]]", "[::1", "::1]", "[93.184.216.34]", "93.184.216.34]", "8.8.8.8.", "1.2.3",
    "127.0.0.1..", "01.2.3.4", "1.2.3.04", "00.0.0.0", "256.1.1.1", "1.2.3.256", "1.2.3.1000", "1.2.3.4.5", "1..2.3",
    "1..2", ".1.2.3.4", "+1.2.3.4", "-1.2.3.4", "1_0.2.3.4", " 1.2.3.4", "1.2.3.4 ", "1.2.3.4\n", "1.2.3.4\0",
    "1.2.3.4/32", "\u0661.2.3.4", "1.2.3.\u0664", "\uff11.2.3.4", "1.2.3.\u00b2", "fe80::1%eth0", "[fe80::1%eth0]",
    "::ffff:127.0.0.1%1", "[::ffff:127.0.0.1%eth0]", "1.2.3.4%eth0", ":::", "1:2:3", "::1/128", ":", "[:]", "[::1].",
    "::g", "::ffff:01.2.3.4", "::ffff:1.2.3.256", "12345::", "1.2.3.4:80", "localhost:80",
    "9" * 5000, "0" * 5000 + "1", "0x" + "0" * 5000 + "1", "1." * 5000,
)
HOSTS = (
    "localhost", "LOCALHOST", "localhost.", "localhost..", "[localhost]", "api.openai.com", "api.anthropic.com.",
    "API.X.AI", "123.example.com", "1password.com", "0xgg", "0x", "0x.1", "0X7F.1", "0x1_0", "0xabc.example", "x.1.2.3",
    "\u212aube.example", "\u0130.example", "127.1", "127.0.1", "127.1.", "2130706433", "4294967295", "4294967296",
    "0x7f000001", "0x7f.0.0.1", "0177.0.0.1", "0251.0376.0251.0376", "0xa9fea9fe", "0x08080808", "08.0.0.1", "0", "00",
    "0.0", "1.256.1", "1.16777215", "1.16777216", "1.2.65535", "1.2.65536", "127.0.0.2", "127.255.255.255.",
)


def _ipv6_texts():
    nets = {*_stdlib_networks(ipaddress.IPv6Address._constants), *METADATA_V6, *NAT64, ULA, LINK_LOCAL_V6}
    texts = {str(ipaddress.IPv6Address(n)) for n in _edges(nets, 2 ** 128 - 1)} | set(IPV6)
    texts |= {"::ffff:" + _v4(n) for n in _ipv4_boundaries()}
    texts |= {f"::ffff:{n >> 16:x}:{n & 0xffff:x}" for n in _edges(METADATA_V4, 2 ** 32 - 1)}
    return sorted(texts | {text.upper() for text in texts} | {f"[{text}]" for text in texts})


def _outcome(call, *args, **kwargs):
    try:
        return repr(call(*args, **kwargs))
    except Exception as exc:  # a wrong type must go on raising the same error
        return type(exc).__name__


class DifferentialTests(unittest.TestCase):
    def check(self, values, pairs=PAIRS):
        wrong = []
        for new, old in pairs:
            for value in values:
                got, want = _outcome(new, value), _outcome(old, value)
                if got != want:
                    wrong.append((new.__name__, ascii(value)[:60], got[:60], want[:60]))
        self.assertEqual([], wrong[:10], f"{len(wrong)} mismatches")

    def test_every_ipv4_boundary_and_special_block(self):
        numbers = _ipv4_boundaries()
        self.assertGreater(len(numbers), 560)
        self.check([_v4(n) for n in numbers])

    def test_ten_thousand_seeded_ipv4_addresses(self):
        rng = random.Random(225)
        texts = [_v4(rng.getrandbits(32)) for _ in range(10_000)]
        self.check(texts, PAIRS[:1])
        self.check(texts[:1500], PAIRS[1:])

    def test_every_ipv6_category(self):
        self.check(_ipv6_texts())
        rng = random.Random(226)
        prefixes = ("", "2001:", "2606:", "fe80:", "fec0:", "fd00:", "ff02:", "64:ff9b:1:")
        self.check([rng.choice(prefixes) + ":" + _v4(rng.getrandbits(32)) for _ in range(1000)])

    def test_malformed_text_subclasses_other_types_and_host_names(self):
        self.check((*MALFORMED, *HOSTS, *map(Text, (*MALFORMED[:-4], *HOSTS, *IPV6, "8.8.8.8", "127.0.0.2"))))
        self.check((None, 0, 1, 2130706433, -1, 2 ** 32, 1.5, b"", b"\x7f\0\0\1", b"127.0.0.1", b"\0" * 15 + b"\1",
                    True, ("127.0.0.1",), ipaddress.IPv4Address(1)))

    def test_seeded_ipv4_spellings(self):
        rng = random.Random(227)
        pieces = ("0", "1", "7", "08", "010", "0177", "127", "255", "256", "0x", "0x7f", "0XFF", "0x100", "65535",
                  "65536", "16777215", "16777216", "4294967295", "4294967296", "", "a", "1a", "0xg", " 1",
                  "+1", "1_0", "\u0661")
        self.check(sorted({".".join(rng.choices(pieces, k=rng.randint(1, 5))) + rng.choice(("", "", ".", ".."))
                           for _ in range(4000)}))

    def test_literal_and_reused_parse_arguments(self):
        addresses = tuple(map(ipaddress.ip_address, ("127.0.0.2", "::1", "8.8.8.8")))
        for bare in (*LOOPBACK, "127.0.0.2", "8.8.8.8", "::2", "api.openai.com", "::ffff:127.0.0.1", "127.1", ""):
            for literal in (False, True):
                self.assertEqual(repr(_ref_parse_ip(bare, literal=literal)), repr(url._parse_ip(bare, literal=literal)))
            for host in (bare, bare + ".", f"[{bare}]", bare.upper()):
                for parsed in (None, "127.0.0.1", "::1", *addresses):
                    for key in (None, bare, "other"):
                        with self.subTest(host=host, parsed=parsed, key=key):
                            self.assertIs(_ref_loopback(host, parsed_ip=parsed, _parsed_bare=key),
                                          url._is_canonical_loopback(host, parsed_ip=parsed, _parsed_bare=key))

    def test_precedence_is_spelled_out(self):
        # Literal answers, so the reference above cannot drift together with the code.
        for cause, texts in {
            "ssrf_reserved_ip_refused": ("0.0.0.0", "192.88.99.0", "192.88.99.255", "224.0.0.0", "239.255.255.255",
                                         "::", "::ffff:0.0.0.0", "::ffff:192.88.99.1"),
            "ssrf_private_ip_refused": ("0.0.0.1", "192.0.0.8", "192.0.0.11", "192.0.0.170", "192.0.2.1", "198.18.0.0",
                                        "198.19.255.255", "198.51.100.1", "203.0.113.1", "240.0.0.0", "255.255.255.255",
                                        "fec0::1", "::ffff:192.0.0.8"),
            "ssrf_metadata_refused": ("169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200",
                                      "168.63.129.16", "fd00:ec2::254", "::ffff:100.100.100.200"),
            "ssrf_link_local_refused": ("169.254.169.253", "fe80::1", "::ffff:169.254.0.1"),
            "ssrf_cgnat_refused": ("100.64.0.0", "100.127.255.255"),
            "ssrf_loopback_refused": ("127.0.0.0", "127.255.255.255", "::1", "::ffff:127.0.0.1"),
            None: ("192.0.0.9", "192.0.0.10", "192.88.98.255", "192.88.100.0", "100.63.255.255", "100.128.0.0",
                   "1.0.0.0", "172.15.255.255", "172.32.0.0", "198.17.255.255", "198.20.0.0",
                   "223.255.255.255", "::ffff:192.0.0.9"),
            "ip_malformed": ("8.8.8.8.", "01.2.3.4", "\u0661.2.3.4", "fe80::1%eth0", "[93.184.216.34]",
                             Text("8.8.8.8")),
        }.items():
            for text in texts:
                with self.subTest(text=ascii(text)):
                    self.assertEqual(cause, url.validate_ip_address(text))


class StructureTests(unittest.TestCase):
    def test_ipv4_checks_and_dns_names_never_load_ipaddress(self):
        code = textwrap.dedent("""
            import sys
            sys.path.insert(0, sys.argv[1])
            from recursion_core.child_env import _egress_url as url
            assert "ipaddress" not in sys.modules, "loaded by the import"
            assert url.validate_ip_address("93.184.216.34") is None
            assert url.validate_ip_address("169.254.169.254") == "ssrf_metadata_refused"
            assert url.validate_ip_address("127.0.0.1") == "ssrf_loopback_refused"
            assert url.validate_ip_address("api.openai.com") == "ip_malformed"
            assert url._parse_host_ip("api.openai.com") is None
            assert url._parse_host_ip("123.example.com") is None
            assert url._parse_ip("api.openai.com") is None
            assert url._is_canonical_loopback("api.openai.com") is False
            assert url._is_canonical_loopback("api.openai.com", parsed_ip=None, _parsed_bare="api.openai.com") is False
            assert url._is_canonical_loopback("127.0.0.2") is True
            assert "ipaddress" not in sys.modules, "loaded by a check"
            assert url._IP_TABLES is None
            assert str(url._parse_host_ip("127.1")) == "127.0.0.1" and url._IP_TABLES is not None
        """)
        gil = ["-X", "gil=0"] if sysconfig.get_config_var("Py_GIL_DISABLED") else []
        proc = subprocess.run([sys.executable, "-I", "-B", *gil, "-c", code, str(CORE)],
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(0, proc.returncode, proc.stderr)

    def test_canonical_ipv4_and_dns_names_never_call_ip_address(self):
        rng = random.Random(228)
        with mock.patch.object(ipaddress, "ip_address", wraps=ipaddress.ip_address) as spy:
            for index in range(200):
                url.validate_ip_address(_v4(rng.getrandbits(32)))
                host = f"api-{index}.example.com"
                self.assertIsNone(url._parse_host_ip(host))
                self.assertIsNone(url._parse_ip(host))
                self.assertFalse(url._is_canonical_loopback(host))
        self.assertEqual(0, spy.call_count)

    def test_host_names_are_refused_without_raising(self):
        raised = []

        def trace(frame, event, arg):
            if event == "exception":
                raised.append((frame.f_code.co_name, arg[0].__name__))
            return trace

        before = sys.gettrace()
        sys.settrace(trace)
        try:
            for host in ("api.openai.com", "localhost", "123.example.com", "0xgg", "1..2", "1.2.3.4.5", "."):
                for call in (url.validate_ip_address, url._parse_host_ip, url._parse_ip, url._is_canonical_loopback):
                    call(host)
        finally:
            sys.settrace(before)
        self.assertEqual([], raised)

    def test_integer_sets_match_the_published_networks_and_globals_are_immutable(self):
        for name, ints in (("_METADATA_V4", url._METADATA_V4_INTS), ("_METADATA_V6", url._METADATA_V6_INTS)):
            nets = url._get_ip_tables()[url._IP_NAMES.index(name)]
            self.assertIs(frozenset, type(ints))
            self.assertEqual({int(net.network_address) for net in nets}, ints)
            self.assertEqual({1}, {net.num_addresses for net in nets})
        for name in ("_IPV4_RE", "_IPV4_PART_RE"):
            self.assertIsInstance(getattr(url, name), re.Pattern)
        mutable = [name for name, value in vars(url).items()
                   if not name.startswith("__") and isinstance(value, (list, dict, set, bytearray))]
        self.assertEqual([], mutable)

    def test_eight_threads_agree_from_a_cold_table(self):
        texts = (*HOSTS, *MALFORMED[:-4], *IPV6, *map(_v4, _ipv4_boundaries()[::8]))
        want = [[_outcome(old, text) for text in texts] for _, old in PAIRS]
        start, wrong = threading.Barrier(8), []

        def work(offset):
            try:
                start.wait(30)
                for turn in range(8):
                    which = (offset + turn) % len(PAIRS)
                    if [_outcome(PAIRS[which][0], text) for text in texts] != want[which]:
                        wrong.append(PAIRS[which][0].__name__)
            except BaseException as exc:  # a thread's error must reach the test
                wrong.append(repr(exc))

        with mock.patch.object(url, "_IP_TABLES", None):
            threads = [threading.Thread(target=work, args=(n,), daemon=True) for n in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(60)
            self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual([], wrong)


if __name__ == "__main__":
    unittest.main()
