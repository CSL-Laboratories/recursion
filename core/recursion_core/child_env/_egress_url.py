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


def validate_ip_address(raw_ip: str) -> str | None:
    """Return an SSRF refusal cause when ``raw_ip`` is non-public or blocked, else None."""
    if type(raw_ip) is not str or not raw_ip:
        return "ip_malformed"
    bracketed = raw_ip.startswith("[") and raw_ip.endswith("]")
    text = raw_ip[1:-1] if bracketed else raw_ip
    if not text or "[" in text or "]" in text or "%" in text:
        return "ip_malformed"
    (ipaddress, _METADATA_V4, _METADATA_V6, _CGNAT_NET, _RFC1918_NETS, _ULA_NET,
     _LINK_LOCAL_V4, _LINK_LOCAL_V6, _NAT64_NETS, _RELAY_V4) = _get_ip_tables()
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "ip_malformed"
    if bracketed and not isinstance(addr, ipaddress.IPv6Address):
        return "ip_malformed"
    if isinstance(addr, ipaddress.IPv6Address):
        if any(addr in net for net in _METADATA_V6): return "ssrf_metadata_refused"
        if addr.ipv4_mapped is not None: return validate_ip_address(str(addr.ipv4_mapped))
        if addr.is_loopback: return "ssrf_loopback_refused"
        if any(addr in net for net in _NAT64_NETS): return "ssrf_reserved_ip_refused"
        if addr in _LINK_LOCAL_V6 or addr.is_link_local: return "ssrf_link_local_refused"
        # fec0::/10 is the older private range (RFC 3879); ``is_private`` is False and ``is_global`` True for it.
        if addr in _ULA_NET or addr.is_site_local or addr.is_private: return "ssrf_private_ip_refused"
        return "ssrf_reserved_ip_refused" if (addr.is_unspecified or addr.is_multicast or addr.is_reserved or not addr.is_global) else None
    if any(addr in net for net in _METADATA_V4): return "ssrf_metadata_refused"
    if addr in _LINK_LOCAL_V4 or addr.is_link_local: return "ssrf_link_local_refused"
    if addr in _CGNAT_NET: return "ssrf_cgnat_refused"
    if addr.is_loopback: return "ssrf_loopback_refused"
    if addr.is_unspecified or addr in _RELAY_V4: return "ssrf_reserved_ip_refused"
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


def _valid_name(host: str) -> bool:
    name = host.removesuffix(".")
    return len(name) <= 253 and all(1 <= len(label) <= 63 for label in name.split("."))


def _base_url_problem(match: re.Match[str] | None) -> str | None:
    if match is None or match["scheme"].lower() not in ("http", "https"):
        return "base_url_malformed"
    if match["userinfo"] is not None:
        return "base_url_userinfo"
    host = match["host"]
    if host not in _LOOPBACK:
        if host.startswith("["):
            if _bad_bracket_host(host):
                return "base_url_malformed"
        elif not _valid_name(host):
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
    ipaddress = _get_ip_tables()[0]
    lower = (host[:-1] if host.endswith(".") else host).lower()
    try:
        return ipaddress.ip_address(lower)
    except ValueError:
        pass
    # One to four dot-separated numbers, decimal, 0x hex or 0-led octal; the last fills the bytes that remain.
    parts = lower.split(".")
    try:
        numbers = [int(part, 16 if part.startswith("0x") else 8 if part.startswith("0") and part != "0" else 10)
                   for part in parts]
        if len(parts) > 4 or not all(re.fullmatch(r"0x[0-9a-f]*|[0-9]+", part) for part in parts):
            return None
        if any(number > 255 for number in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
            return None
        packed = sum(number << (8 * (3 - i)) for i, number in enumerate(numbers[:-1])) + numbers[-1]
        return ipaddress.IPv4Address(packed)
    except ValueError:
        return None


_LOOPBACK = ("127.0.0.1", "localhost", "::1", "[::1]")


def _parse_ip(bare_host: str, *, literal: bool = False) -> _url.ipaddress.IPv4Address | _url.ipaddress.IPv6Address | str | None:
    # A validated loopback URL can use the canonical text directly for pinning.
    if type(bare_host) is not str or not bare_host:
        return None
    if literal and bare_host in _LOOPBACK:
        return None if bare_host == "localhost" else bare_host
    try:
        return _get_ip_tables()[0].ip_address(bare_host)
    except ValueError:
        return None


def _is_canonical_loopback(host: str, *, parsed_ip: _url.ipaddress.IPv4Address | _url.ipaddress.IPv6Address | str | None = None,
                           _parsed_bare: str | None = None) -> bool:
    """``parsed_ip`` is ``_parse_ip(_parsed_bare)``, reused only when the text parsed here is exactly ``_parsed_bare``."""
    if type(host) is not str:
        return False
    lowered = host.lower()
    if lowered in _LOOPBACK:
        return True
    ipaddress = _get_ip_tables()[0]
    if lowered.startswith("[") and lowered.endswith("]"):
        inner = lowered[1:-1]
        if "%" in inner:
            return False
        addr = parsed_ip if _parsed_bare is not None and inner == _parsed_bare else _parse_ip(inner)
        if not isinstance(addr, ipaddress.IPv6Address):
            return False
        mapped = addr.ipv4_mapped
        return (mapped if mapped is not None else addr).is_loopback
    bare = lowered[:-1] if lowered.endswith(".") else lowered
    if bare == "localhost":
        return True
    addr = parsed_ip if _parsed_bare is not None and bare == _parsed_bare else _parse_ip(bare)
    return isinstance(addr, ipaddress.IPv4Address) and addr.is_loopback


class _Frozen:
    __slots__ = ()

    def __setattr__(self, name, value): raise AttributeError(f"cannot assign to field {name!r}")
    def __delattr__(self, name): raise AttributeError(f"cannot delete field {name!r}")
    def _values(self): return tuple(getattr(self, name) for name in self.__slots__)
    def __hash__(self): return hash(self._values())
    def __reduce__(self): return type(self), self._values()
    def __eq__(self, other):
        return self._values() == other._values() if type(self) is type(other) else NotImplemented
    def _replace(self, **changes):
        values = {k: getattr(self, k) for k in self.__slots__}
        values.update(changes)
        return type(self)(**values)
    __replace__ = _replace


def _text_tuple(values, name):
    """Snapshot a collection of strings, never the characters of a single string."""
    if isinstance(values, (str, bytes, bytearray)):
        raise TypeError(name)
    items = tuple(values)
    for value in items:
        if type(value) is not str or not value:
            raise TypeError(name)
    return items


def _http_host(target) -> str | None:
    """Format the authority for Host, including for caller-constructed targets."""
    if target.transport == "uds":
        return "localhost"
    host, port = target.host, target.port
    if type(host) is not str:
        return None
    if type(port) is not int or not 1 <= port <= 65535:
        return None
    if host not in ("127.0.0.1", "localhost"):
        if ":" in host:
            if not re.fullmatch(r"[A-Fa-f0-9:.]+", host) or _bad_bracket_host(f"[{host}]"):
                return None
            host = f"[{host}]"
        elif not re.fullmatch(r"[A-Za-z0-9._-]+", host) or not _valid_name(host):
            return None
    return host if target.transport == "https" and port == 443 else f"{host}:{port}"
