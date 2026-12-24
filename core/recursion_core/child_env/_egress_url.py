"""Shared base URL grammar and literal IP checks for child environments and direct egress."""

from __future__ import annotations

import re
import sys
import threading

# A route base URL: http(s)://host[:port][/path]. No user name or password, no query, no fragment.
_BASE_URL = re.compile(
    r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<userinfo>[^@/?#]*@)?"
    r"(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::(?P<port>[0-9]{1,5}))?(?P<path>/[A-Za-z0-9._~/-]*)?\Z"
)

_IP_NAMES = ("ipaddress", "_METADATA_V4", "_METADATA_V6", "_CGNAT_NET", "_RFC1918_NETS",
             "_ULA_NET", "_LINK_LOCAL_V4", "_LINK_LOCAL_V6", "_NAT64_NETS")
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
                    (network("169.254.169.254/32"), network("169.254.170.2/32"), network("100.100.100.200/32")),
                    (network("fd00:ec2::254/128"),),
                    network("100.64.0.0/10"),
                    (network("10.0.0.0/8"), network("172.16.0.0/12"), network("192.168.0.0/16")),
                    network("fc00::/7"), network("169.254.0.0/16"), network("fe80::/10"),
                    (network("64:ff9b::/96"), network("64:ff9b:1::/48"), network("::/96")),
                )
    return _IP_TABLES


def validate_ip_address(raw_ip: str) -> str | None:
    """Return an SSRF refusal cause when ``raw_ip`` is non-public or blocked, else None."""
    (ipaddress, _METADATA_V4, _METADATA_V6, _CGNAT_NET, _RFC1918_NETS, _ULA_NET,
     _LINK_LOCAL_V4, _LINK_LOCAL_V6, _NAT64_NETS) = _get_ip_tables()
    try:
        addr = ipaddress.ip_address(raw_ip.strip("[]"))
    except ValueError:
        return "ip_malformed"
    if isinstance(addr, ipaddress.IPv6Address):
        if any(addr in net for net in _METADATA_V6): return "ssrf_metadata_refused"
        if addr.ipv4_mapped is not None: return validate_ip_address(str(addr.ipv4_mapped))
        if addr.is_loopback: return "ssrf_loopback_refused"
        if any(addr in net for net in _NAT64_NETS): return "ssrf_reserved_ip_refused"
        if addr in _LINK_LOCAL_V6 or addr.is_link_local: return "ssrf_link_local_refused"
        if addr in _ULA_NET or addr.is_private: return "ssrf_private_ip_refused"
        return "ssrf_reserved_ip_refused" if (addr.is_unspecified or addr.is_multicast or addr.is_reserved or not addr.is_global) else None
    if any(addr in net for net in _METADATA_V4): return "ssrf_metadata_refused"
    if addr in _LINK_LOCAL_V4 or addr.is_link_local: return "ssrf_link_local_refused"
    if addr in _CGNAT_NET: return "ssrf_cgnat_refused"
    if addr.is_loopback: return "ssrf_loopback_refused"
    if addr.is_unspecified: return "ssrf_reserved_ip_refused"
    if any(addr in net for net in _RFC1918_NETS) or addr.is_private: return "ssrf_private_ip_refused"
    return "ssrf_reserved_ip_refused" if (addr.is_multicast or addr.is_reserved or not addr.is_global) else None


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


def _unsafe_base_url(value: object) -> str | None:
    """A route base URL is http(s)://host[:port][/path]: no user name or password, no query, no fragment."""

    if not isinstance(value, str):
        return "base_url_malformed"
    return _base_url_problem(_BASE_URL.match(value))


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


def _ip_forms(address: _url.ipaddress.IPv4Address | _url.ipaddress.IPv6Address) -> set:
    """An address and its other family's spelling: ``10.1.2.3`` and ``::ffff:10.1.2.3`` are one endpoint."""

    ipaddress = _get_ip_tables()[0]
    if address.version == 4:
        return {address, ipaddress.IPv6Address(f"::ffff:{address}")}
    return {address} | ({address.ipv4_mapped} if address.ipv4_mapped is not None else set())


def _host_addresses(host: str) -> set:
    """The addresses a base URL host names when it is an IP literal, else none. No name is resolved.

    An IPv4 host is read the way URL parsers read it (``127.1``, ``0x7f.0.0.1``, ``2130706433``), so a short or
    hex spelling of an address a NO_PROXY entry names is still that address.
    """

    ipaddress = _get_ip_tables()[0]
    try:
        return _ip_forms(ipaddress.ip_address(host))
    except ValueError:
        pass
    # One to four dot-separated numbers, decimal, 0x hex or 0-led octal; the last fills the bytes that remain.
    parts = host.split(".")
    try:
        numbers = [int(part, 16 if part.startswith("0x") else 8 if part.startswith("0") and part != "0" else 10)
                   for part in parts]
        if len(parts) > 4 or not all(re.fullmatch(r"0x[0-9a-f]*|[0-9]+", part) for part in parts):
            return set()
        if any(number > 255 for number in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
            return set()
        packed = sum(number << (8 * (3 - i)) for i, number in enumerate(numbers[:-1])) + numbers[-1]
        return _ip_forms(ipaddress.IPv4Address(packed))
    except ValueError:
        return set()


_LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")


def _parse_ip(bare_host: str, *, literal: bool = False) -> _url.ipaddress.IPv4Address | _url.ipaddress.IPv6Address | str | None:
    # A validated loopback URL can use the canonical text directly for pinning.
    if literal and bare_host in _LOOPBACK:
        return None if bare_host == "localhost" else bare_host
    try:
        return _get_ip_tables()[0].ip_address(bare_host)
    except ValueError:
        return None


def _is_canonical_loopback(host: str, *, parsed_ip: _url.ipaddress.IPv4Address | _url.ipaddress.IPv6Address | str | None = None,
                           _parsed_bare: str | None = None) -> bool:
    """``parsed_ip`` is ``_parse_ip(_parsed_bare)``, reused only when the text parsed here is exactly ``_parsed_bare``."""
    lowered = host.lower()
    if lowered in _LOOPBACK:
        return True
    ipaddress = _get_ip_tables()[0]
    if lowered.startswith("[") and lowered.endswith("]"):
        inner = lowered[1:-1]
        addr = parsed_ip if _parsed_bare is not None and inner == _parsed_bare else _parse_ip(inner)
        return isinstance(addr, ipaddress.IPv6Address) and addr.is_loopback
    bare = lowered[:-1] if lowered.endswith(".") else lowered
    if bare == "localhost":
        return True
    addr = parsed_ip if _parsed_bare is not None and bare == _parsed_bare else _parse_ip(bare)
    return isinstance(addr, ipaddress.IPv4Address) and addr.is_loopback
