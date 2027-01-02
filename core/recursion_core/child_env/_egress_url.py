"""Base URL grammar and literal IP checks for the direct egress broker."""

from __future__ import annotations

import re
import sys
import threading

# A route base URL: http(s)://host[:port][/path]. No user name or password, no query, no fragment.
_BASE_URL = re.compile(
    r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<userinfo>[^@/?#]*@)?"
    r"(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::(?P<port>[0-9]{1,5}))?(?P<path>/[A-Za-z0-9._~/-]*)?\Z"
)

# A canonical dotted quad, as strict as ``ipaddress.IPv4Address``: ASCII digits, 0 to 255, no leading zero.
_IPV4_RE = re.compile(r"\.".join([r"(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"] * 4))
# One number of an alternate IPv4 spelling (see ``_parse_host_ip``).
_IPV4_PART_RE = re.compile(r"(?:0x[0-9a-f]*|[0-9]+)\Z")
# ``_METADATA_V4`` and ``_METADATA_V6`` of ``_get_ip_tables`` as integers, in the same order.
_METADATA_V4_INTS = frozenset((0xA9FEA9FE, 0xA9FEAA02, 0xA9FEAA17, 0x646464C8, 0xA83F8110))
_METADATA_V6_INTS = frozenset((
    0xFD000EC2 << 96 | 0x254, 0xFD2000CE << 96 | 0x254, 0xFD000EC2 << 96 | 0x23,
    0xFD0000C1 << 96 | 0xA9FEA9FE, 0xFD000042 << 96 | 0x42,
))

_IP_NAMES = ("ipaddress", "_METADATA_V4", "_METADATA_V6", "_CGNAT_NET", "_RFC1918_NETS",
             "_ULA_NET", "_LINK_LOCAL_V4", "_LINK_LOCAL_V6", "_NAT64_NETS", "_RELAY_V4")
_IP_LOCK = threading.Lock()
_IP_TABLES = None
_url = sys.modules[__name__]


def __getattr__(name):
    if name == "ipaddress":
        return globals().setdefault(name, _get_ip_tables()[0])
    raise AttributeError(name)


def _get_ip_tables():
    """Publish a single complete set of immutable networks, even on free-threaded builds."""
    global _IP_TABLES
    if _IP_TABLES is None:
        with _IP_LOCK:
            if _IP_TABLES is None:
                import ipaddress
                network = ipaddress.ip_network
                _IP_TABLES = (
                    ipaddress,
                    # Instance metadata, then container credentials: ECS (170.2) and EKS Pod Identity (170.23).
                    (network("169.254.169.254/32"), network("169.254.170.2/32"), network("169.254.170.23/32"),
                     network("100.100.100.200/32"), network("168.63.129.16/32")),
                    # EC2, GCP, EKS Pod Identity, Oracle and Scaleway.
                    (network("fd00:ec2::254/128"), network("fd20:ce::254/128"), network("fd00:ec2::23/128"),
                     network("fd00:c1::a9fe:a9fe/128"), network("fd00:42::42/128")),
                    network("100.64.0.0/10"),
                    (network("10.0.0.0/8"), network("172.16.0.0/12"), network("192.168.0.0/16")),
                    network("fc00::/7"), network("169.254.0.0/16"), network("fe80::/10"),
                    (network("64:ff9b::/96"), network("64:ff9b:1::/48"), network("::/96")),
                    network("192.88.99.0/24"),  # 6to4 relay anycast (RFC 7526); ``is_global`` still says True
                )
    return _IP_TABLES


def _parse_ipv4_int(text: str) -> int | None:
    """The 32-bit value of a canonical dotted quad, else None. Never raises and never loads ``ipaddress``."""
    match = _IPV4_RE.fullmatch(text)
    if match is None:
        return None
    a, b, c, d = match.groups()
    return int(a) << 24 | int(b) << 16 | int(c) << 8 | int(d)


def _classify_ipv4_int(n: int) -> str | None:
    """The refusal cause for a 32-bit IPv4 value, else None. The first matching range decides, so order matters."""
    if n in _METADATA_V4_INTS: return "ssrf_metadata_refused"
    b0, b1, b2 = n >> 24, n >> 16 & 0xFF, n >> 8 & 0xFF
    if b0 == 169 and b1 == 254: return "ssrf_link_local_refused"
    if b0 == 100 and 64 <= b1 <= 127: return "ssrf_cgnat_refused"
    if b0 == 127: return "ssrf_loopback_refused"
    if n == 0 or (b0 == 192 and b1 == 88 and b2 == 99): return "ssrf_reserved_ip_refused"  # 6to4 relay: ``_RELAY_V4``
    # RFC 1918, then the other blocks ``IPv4Address.is_private`` names; 240.0.0.0/4 includes the broadcast address.
    if (
        b0 == 10 or (b0 == 172 and 16 <= b1 <= 31) or (b0 == 192 and b1 == 168)
        or b0 == 0 or b0 >= 240
        or (b0 == 192 and b1 == 0 and (b2 == 2 or (b2 == 0 and n & 0xFF not in (9, 10))))
        or (b0 == 198 and (b1 in (18, 19) or (b1 == 51 and b2 == 100)))
        or (b0 == 203 and b1 == 0 and b2 == 113)
    ):
        return "ssrf_private_ip_refused"
    return "ssrf_reserved_ip_refused" if b0 >= 224 else None  # multicast, 224.0.0.0/4


def validate_ip_address(raw_ip: str) -> str | None:
    """Return an SSRF refusal cause when ``raw_ip`` is non-public or blocked, else None."""
    if type(raw_ip) is not str:
        return "ip_malformed"
    if ":" not in raw_ip:  # never IPv6, so a canonical IPv4 address or nothing; brackets are for IPv6 only
        n = _parse_ipv4_int(raw_ip)
        return "ip_malformed" if n is None else _classify_ipv4_int(n)
    text = raw_ip[1:-1] if raw_ip[0] == "[" and raw_ip[-1] == "]" else raw_ip
    if "[" in text or "]" in text or "%" in text:
        return "ip_malformed"
    try:
        addr = _get_ip_tables()[0].IPv6Address(text)
    except ValueError:
        return "ip_malformed"
    n = addr._ip
    if n in _METADATA_V6_INTS: return "ssrf_metadata_refused"
    top96 = n >> 32
    if top96 == 0xFFFF: return _classify_ipv4_int(n & 0xFFFFFFFF)  # IPv4-mapped, ::ffff:0:0/96
    if n == 1: return "ssrf_loopback_refused"
    # ``_NAT64_NETS``: ::/96, 64:ff9b::/96 and 64:ff9b:1::/48.
    if top96 == 0 or top96 == 0x0064FF9B0000000000000000 or n >> 80 == 0x0064FF9B0001: return "ssrf_reserved_ip_refused"
    top10 = n >> 118
    if top10 == 0x3FA: return "ssrf_link_local_refused"  # fe80::/10
    # fc00::/7, then fec0::/10, the older private range (RFC 3879); ``is_private`` is False for the latter.
    if n >> 121 == 0x7E or top10 == 0x3FB or addr.is_private: return "ssrf_private_ip_refused"
    if addr.is_unspecified or addr.is_multicast or addr.is_reserved or not addr.is_global:
        return "ssrf_reserved_ip_refused"
    return None


def _bad_bracket_host(host: str) -> bool:
    """A bracketed host that is not an IPv6 address (``[:::]``, ``[1:2:3]``): no engine could reach it.

    The patterns only limit the characters between the brackets, so the address is parsed here
    (Devin, "Invalid IPv6 gateway reaches child"). A zone id never gets this far: the patterns have no ``%``.
    """

    if host == "[::1]" or not host.startswith("["):
        return False
    try:
        _url.ipaddress.IPv6Address(host[1:-1])
    except ValueError:
        return True
    return False


def _base_url_problem(match: re.Match[str] | None) -> str | None:
    if match is None or match["scheme"].lower() not in ("http", "https"):
        return "base_url_malformed"
    if match["userinfo"] is not None:
        return "base_url_userinfo"
    if _bad_bracket_host(match["host"]):
        return "base_url_malformed"
    if match["port"] is not None and not 0 < int(match["port"]) < 65536:
        return "base_url_malformed"
    if ".." in (match["path"] or "").split("/"):
        return "base_url_malformed"
    return None


def _parse_host_ip(host: str) -> _url.ipaddress.IPv4Address | _url.ipaddress.IPv6Address | None:
    """Parse an IP literal without resolving names, returning None for other hosts.

    Recognize short, hexadecimal and octal IPv4 spellings so the broker can reject obfuscated hosts.
    """

    if type(host) is not str or not host:
        return None
    lower = (host[:-1] if host.endswith(".") else host).lower()
    if ":" in lower:
        return _parse_ip(lower)
    if not "0" <= lower[:1] <= "9":  # every IPv4 spelling starts with an ASCII digit; most DNS names do not
        return None
    packed = _parse_ipv4_int(lower)
    if packed is None:
        # One to four dot-separated numbers, decimal, 0x hex or 0-led octal; the last fills the bytes that remain.
        parts = lower.split(".")
        if len(parts) > 4 or not all(map(_IPV4_PART_RE.fullmatch, parts)):
            return None
        try:
            numbers = [int(part, 16 if part.startswith("0x") else 8 if part[0] == "0" else 10) for part in parts]
        except ValueError:  # a bare ``0x``, an 8 or 9 in an octal number, or more digits than ``int`` takes
            return None
        if any(number > 255 for number in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
            return None
        packed = sum(number << (8 * (3 - i)) for i, number in enumerate(numbers[:-1])) + numbers[-1]
    return _get_ip_tables()[0].IPv4Address(packed)


_LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")


def _parse_ip(
    bare_host: str, *, literal: bool = False,
) -> _url.ipaddress.IPv4Address | _url.ipaddress.IPv6Address | str | None:
    # A validated loopback URL can use the canonical text directly for pinning.
    if literal and bare_host in _LOOPBACK:
        return None if bare_host == "localhost" else bare_host
    exact = type(bare_host) is str
    if exact and ":" not in bare_host:  # an IPv6 address always has a colon
        n = _parse_ipv4_int(bare_host)
        return None if n is None else _get_ip_tables()[0].IPv4Address(n)
    ipaddress = _get_ip_tables()[0]
    try:
        return ipaddress.IPv6Address(bare_host) if exact else ipaddress.ip_address(bare_host)
    except ValueError:
        return None


def _is_canonical_loopback(
    host: str, *, parsed_ip: _url.ipaddress.IPv4Address | _url.ipaddress.IPv6Address | str | None = None,
    _parsed_bare: str | None = None,
) -> bool:
    """``parsed_ip`` is ``_parse_ip(_parsed_bare)``, reused only when the text parsed here is ``_parsed_bare``."""
    lowered = host.lower()
    if lowered in _LOOPBACK:
        return True
    if lowered.startswith("[") and lowered.endswith("]"):
        inner = lowered[1:-1]
        if "%" in inner:
            return False
        addr = parsed_ip if _parsed_bare is not None and inner == _parsed_bare else _parse_ip(inner)
        if addr is None or not isinstance(addr, _get_ip_tables()[0].IPv6Address):
            return False
        mapped = addr.ipv4_mapped
        return (mapped if mapped is not None else addr).is_loopback
    bare = lowered[:-1] if lowered.endswith(".") else lowered
    if bare == "localhost":
        return True
    if _parsed_bare is not None and bare == _parsed_bare:
        return (parsed_ip is not None and isinstance(parsed_ip, _get_ip_tables()[0].IPv4Address)
                and parsed_ip.is_loopback)
    n = _parse_ipv4_int(bare)
    return n is not None and n >> 24 == 127
