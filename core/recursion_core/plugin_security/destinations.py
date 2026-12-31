"""The destination check of the network handle: may this plugin reach this place?

One pure function, ``check_destination``. It opens no socket and looks up no name: the
caller looks the name up and passes the addresses as data. It answers the one address
to use, or raises ``Refused`` with one of three codes:

* ``destination_not_granted``: the destination is not in the plugin's granted
  ``network_destinations``. Host and port must match a granted entry exactly. A
  destination with no port means port 443 only, in the grant and in the request. A port
  outside 1 to 65535 never matches (the manifest's host pattern accepts five digits, so
  ``example.com:99999`` parses there and is refused here). A destination that names an
  IP address is outside the manifest's host form, whose last label begins with a letter,
  so it is refused here too, under every setting.
* ``destination_reserved``: the host is one the core reserves for an effect owner,
  as ``ReservedEffects.host_reserved`` answers it (called, never copied).
* ``address_refused``, with the class as its detail: an address the plugin may not
  reach (``platform_address`` or a class of ``_CLASSES``). Every address given is checked
  in the order given; the first that passes is answered, so one refused address among
  good ones is skipped. When none passes, the detail names each refused class once, in
  the order met.

An IPv4 address carried inside IPv6 (``::ffff:0:0/96``, ``::ffff:0:0:0/96``, ``::/96``,
``64:ff9b::/96``, ``64:ff9b:1::/48``, 6to4 ``2002::/16``, Teredo ``2001::/32`` and
ISATAP ``*::0000:5efe:0:0`` / ``*::0200:5efe:0:0``) is checked as the IPv4 address it
carries, by the same rules; a form that carries several (Teredo's server and client,
the readings of a local NAT64 address, or ISATAP's outer IPv6 and embedded IPv4) passes
only if each of them passes. Non-routable IANA special-purpose ranges (``0.0.0.0/8``,
``192.0.0.0/24``, ``192.0.2.0/24``, ``192.88.99.0/24``, ``198.18.0.0/15``,
``198.51.100.0/24``, ``203.0.113.0/24``, ``240.0.0.0/4``, ``100::/64``,
``2001:2::/48``, ``2001:10::/28``, ``2001:20::/28``, ``2001:db8::/32``, ``3fff::/20``,
``5f00::/16`` and ``fec0::/10``) and any IPv6 address bearing a ``%zone_id`` are refused as
``not_routable`` unless already refused under a more specific class. Whole-block refusal
for ``192.0.0.0/24`` (including ``192.0.0.9`` and ``192.0.0.10`` protocol anycasts) and
``2001:20::/28`` (RFC 7343 ORCHIDv2 overlay identifiers) is a deliberate fail-closed
policy stricter than stdlib ``ipaddress.is_global``. A known cloud
platform address that holds secrets (``_PLATFORM_ADDRESSES``) is ``platform_address``,
looked at before every class and refused under every setting. The person's
``allow_private_addresses`` (default off; it loosens safety) lets the class ``private``
pass (without a zone id) and no other. The address ranges are written out here rather
than taken from ``ipaddress``'s ``is_private`` and similar properties, whose meaning has
changed between Python versions.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping

from .errors import Refused
from .manifest import _HOST, ReservedEffects

__all__ = ["check_destination"]

_DEFAULT_PORT = 443
_IPv6Address = ipaddress.IPv6Address
_OCTETS: dict[str, int] = {str(i): i for i in range(256)}


def _nets(*cidrs: str) -> tuple:
    return tuple(ipaddress.ip_network(c) for c in cidrs)


# Each class an address is refused for, with its ranges. The first class that holds the
# address names it.
_CLASSES = (
    ("unspecified", _nets("0.0.0.0/32", "::/128")),
    ("loopback", _nets("127.0.0.0/8", "::1/128")),
    ("link_local", _nets("169.254.0.0/16", "fe80::/10")),
    ("private", _nets("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")),
    ("carrier_grade_nat", _nets("100.64.0.0/10")),
    ("multicast", _nets("224.0.0.0/4", "ff00::/8")),
    ("broadcast", _nets("255.255.255.255/32")),
    # Looked at last, so 0.0.0.0 stays unspecified and 255.255.255.255 broadcast.
    ("not_routable", _nets(
        "0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
        "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
        "100::/64", "2001:2::/48", "2001:10::/28", "2001:20::/28",
        "2001:db8::/32", "3fff::/20", "5f00::/16", "fec0::/10",
    )),
)
# The known cloud platform addresses that hold secrets (instance metadata, credentials,
# the platform's own services). Each is refused as platform_address under every setting,
# before any class is looked at.
_PLATFORM_ADDRESSES = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254",  # instance metadata on several clouds
    "169.254.170.2",    # one cloud's container credentials and metadata
    "100.100.100.200",  # one cloud's instance metadata
    "168.63.129.16",    # one cloud's platform service, in public space
    "fd00:ec2::254",    # one cloud's IPv6 instance metadata
    "fd20:ce::254",     # another cloud's IPv6 instance metadata
    # Unique local addresses, so of the class ``private``: allow_private_addresses would let them pass.
    "fd00:ec2::23",     # one cloud's container credentials over IPv6 (169.254.170.23 is link_local)
    "fd00:42::42", "fd00:a9fe:a9fe::1", "fd00:c1::a9fe:a9fe",  # three more clouds' IPv6 instance metadata
))
_PLATFORM_V4 = frozenset(int(a) for a in _PLATFORM_ADDRESSES if a.version == 4)
_PLATFORM_V6 = frozenset(int(a) for a in _PLATFORM_ADDRESSES if a.version == 6)

# Integer prefix constants for carried IPv4-in-IPv6 forms.
_NAT64_HI96 = 0x0064FF9B0000000000000000
_NAT64_LOCAL_HI96 = 0x0064FF9B0001000000000000
_NAT64_LOCAL_HI48 = 0x0064FF9B0001
_DISCARD_V6_HI64 = 0x0100000000000000


def _split(destination: str) -> tuple | None:
    """``(host, port)`` of a destination in the manifest's form, or ``None``."""
    if type(destination) is not str or not _HOST.fullmatch(destination):
        return None
    if ":" not in destination:
        return destination, _DEFAULT_PORT
    host, _, port = destination.partition(":")
    if port[0] == "0":
        return None
    num = int(port)
    if not 1 <= num <= 65535:
        return None
    return host, num


def _parse_v4_int(text: str, _octets: dict[str, int] = _OCTETS) -> int | None:
    """Parse a strict canonical dotted-quad IPv4 string to a 32-bit int, or ``None``."""
    parts = text.split(".")
    if len(parts) != 4:
        return None
    a = _octets.get(parts[0])
    b = _octets.get(parts[1])
    c = _octets.get(parts[2])
    d = _octets.get(parts[3])
    if a is None or b is None or c is None or d is None:
        return None
    return (a << 24) | (b << 16) | (c << 8) | d


def _v4_class_int(ip: int, _platform: frozenset[int] = _PLATFORM_V4) -> str | None:
    """Classify a 32-bit IPv4 integer with zero ipaddress allocations."""
    if ip in _platform:
        return "platform_address"
    hi = ip >> 24
    if hi == 10:
        return "private"
    if hi == 127:
        return "loopback"
    if hi == 0:
        return "unspecified" if ip == 0 else "not_routable"
    if hi >= 224:
        if hi < 240:
            return "multicast"
        return "broadcast" if ip == 0xFFFFFFFF else "not_routable"
    if hi == 169:
        return "link_local" if (ip >> 16) == 0xA9FE else None
    if hi == 172:
        return "private" if (ip >> 20) == 0xAC1 else None
    if hi == 192:
        if (ip >> 16) == 0xC0A8:
            return "private"
        top24 = ip >> 8
        if top24 == 0xC00000 or top24 == 0xC00002 or top24 == 0xC05863:
            return "not_routable"
        return None
    if hi == 100:
        return "carrier_grade_nat" if (ip >> 22) == 0x191 else None
    if hi == 198:
        if (ip >> 17) == 0x6309 or (ip >> 8) == 0xC63364:
            return "not_routable"
        return None
    if hi == 203:
        return "not_routable" if (ip >> 8) == 0xCB0071 else None
    return None


def _v6_one_class_int(ip: int, _platform: frozenset[int] = _PLATFORM_V6) -> str | None:
    """Classify a 128-bit IPv6 integer itself (without carried-IPv4 extraction)."""
    if ip in _platform:
        return "platform_address"
    if ip <= 1:
        return "unspecified" if ip == 0 else "loopback"
    top16 = ip >> 112
    if top16 >= 0xFC00:
        if top16 >= 0xFF00:
            return "multicast"
        if top16 < 0xFE00:
            return "private"
        if top16 >= 0xFEC0:
            return "not_routable"
        return "link_local" if top16 >= 0xFE80 else None
    if top16 == 0x0100:
        return "not_routable" if (ip >> 64) == _DISCARD_V6_HI64 else None
    if top16 == 0x2001:
        top32 = ip >> 96
        if top32 == 0x20010DB8 or (ip >> 80) == 0x200100020000 or 0x20010010 <= top32 <= 0x2001002F:
            return "not_routable"
        return None
    if top16 == 0x5F00 or (top16 == 0x3FFF and (ip >> 108) == 0x3FFF0):  # 5f00::/16: SRv6 SIDs, RFC 9602
        return "not_routable"
    return None


def _judge_v4_many(v4s: tuple[int, ...], allow_private: bool) -> str | None:
    first = None
    for v4 in v4s:
        name = _v4_class_int(v4)
        if name is not None and not (allow_private and name == "private"):
            return name
        if first is None:
            first = name
    return first


def _v6_class_int(ip: int, has_zone: bool, allow_private: bool) -> str | None:
    """Classify a 128-bit IPv6 integer, all carried IPv4 forms, ISATAP, and %zone_id."""
    if ip in _PLATFORM_V6:
        return "platform_address"
    hi96 = ip >> 32
    check_isatap = False
    if (hi96 == 0xFFFF or hi96 == 0xFFFF0000 or hi96 == _NAT64_HI96
            or hi96 == _NAT64_LOCAL_HI96 or (hi96 == 0 and ip > 1)):
        name = _v4_class_int(ip & 0xFFFFFFFF)
    else:
        top16 = ip >> 112
        if top16 == 0x0064 and (ip >> 80) == _NAT64_LOCAL_HI48:
            name = _judge_v4_many((
                (((ip >> 64) & 0xFFFF) << 16) | ((ip >> 40) & 0xFFFF),
                (((ip >> 64) & 0xFF) << 24) | ((ip >> 32) & 0xFFFFFF),
                (ip >> 24) & 0xFFFFFFFF,
                ip & 0xFFFFFFFF,
            ), allow_private)
        elif top16 == 0x2002:
            name = _v4_class_int((ip >> 80) & 0xFFFFFFFF)
            check_isatap = True
        elif top16 == 0x2001 and (ip >> 96) == 0x20010000:
            name = _judge_v4_many(
                ((ip >> 64) & 0xFFFFFFFF, (ip & 0xFFFFFFFF) ^ 0xFFFFFFFF), allow_private,
            )
        else:
            name = _v6_one_class_int(ip)
            check_isatap = True
    if check_isatap and (hi96 & 0xFCFFFFFF) == 0x00005EFE:
        inner = _v4_class_int(ip & 0xFFFFFFFF)
        if inner == "platform_address":
            return "platform_address"
        if name is None or (allow_private and name == "private"):
            if inner is not None and not (allow_private and inner == "private"):
                name = inner
            elif name is None:
                name = inner
    if has_zone and (name is None or (allow_private and name == "private")):
        return "not_routable"
    return name


def check_destination(destination: str, granted, reserved: ReservedEffects, addresses, *,
                      allow_private_addresses: bool = False) -> str:
    """Answer the one address this plugin may use for ``destination``, or refuse.

    ``granted`` is the plugin's granted ``network_destinations``; ``reserved`` is the
    core's ``ReservedEffects``; ``addresses`` is the list of addresses a lookup of the
    name gave, as data (this function never looks a name up). Raises ``Refused`` with
    ``destination_not_granted``, ``destination_reserved`` or ``address_refused``.
    Arguments of the wrong type raise ``TypeError``; once the destination itself has
    passed (granted and not reserved), an empty or malformed address list raises
    ``ValueError`` (a caller's mistake, never an answer).
    """
    if type(destination) is not str or type(allow_private_addresses) is not bool:
        raise TypeError("destination is a string and allow_private_addresses a bool")
    if not isinstance(reserved, ReservedEffects):
        raise TypeError("reserved must be a ReservedEffects")
    # A mapping (a dict, a read-only view of one) would be read as its keys alone: {"api.example.com": False} is
    # no grant.
    if isinstance(granted, (str, bytes, Mapping)) or isinstance(addresses, (str, bytes, Mapping)):
        raise TypeError("granted and addresses are lists of strings")
    if type(granted) is not tuple:
        granted = tuple(granted)
    if type(addresses) is not tuple:
        addresses = tuple(addresses)
    for g in granted:
        if type(g) is not str:
            raise TypeError("granted and addresses are lists of strings")
    for a in addresses:
        if type(a) is not str:
            raise TypeError("granted and addresses are lists of strings")

    asked = _split(destination)
    # The grammar permits one spelling per port (no leading zeros). For
    # 443 only, either spelling of the validated host grants the same pair.
    if asked is None:
        raise Refused("destination_not_granted")
    if destination not in granted:
        host, port = asked
        alternate = host if destination != host else f"{host}:{_DEFAULT_PORT}"
        if port != _DEFAULT_PORT or alternate not in granted:
            raise Refused("destination_not_granted")
    if reserved.host_reserved(destination):
        raise Refused("destination_reserved")
    if not addresses:
        raise ValueError("no address given")

    if len(addresses) == 1:
        raw = addresses[0]
        v4 = _parse_v4_int(raw)
        if v4 is not None:
            name = _v4_class_int(v4)
            if name is None or (allow_private_addresses and name == "private"):
                return raw
            raise Refused("address_refused", name)
        if ":" not in raw:
            raise ValueError("invalid IP address")
        try:
            addr = _IPv6Address(raw)
        except ValueError:
            raise ValueError("invalid IP address") from None
        name = _v6_class_int(int(addr), "%" in raw, allow_private_addresses)
        if name is None or (allow_private_addresses and name == "private"):
            return str(addr)
        raise Refused("address_refused", name)

    parsed = []
    for raw in addresses:
        v4 = _parse_v4_int(raw)
        if v4 is not None:
            parsed.append((4, v4, False, raw))
        elif ":" in raw:
            try:
                addr = _IPv6Address(raw)
            except ValueError:
                raise ValueError("invalid IP address") from None
            parsed.append((6, int(addr), "%" in raw, addr))
        else:
            raise ValueError("invalid IP address")

    refused: list[str] = []
    for ver, ip_int, has_zone, raw_or_addr in parsed:
        name = _v4_class_int(ip_int) if ver == 4 else _v6_class_int(ip_int, has_zone, allow_private_addresses)
        if name is None or (allow_private_addresses and name == "private"):
            return raw_or_addr if ver == 4 else str(raw_or_addr)
        if name not in refused:
            refused.append(name)
    raise Refused("address_refused", ",".join(refused))
