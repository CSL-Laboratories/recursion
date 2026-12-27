"""Hybrid Ed25519 + ML-DSA-65 plugin trust: both signatures or no authority (csl-cj/v0 wire).

What this module decides, offline and from immutable bytes only:

* ``verify_hybrid``: an AND of RFC 8032 Ed25519 and FIPS 204 ML-DSA-65 (pure mode, empty context) over one
  domain-separated message that also names the exact trusted key pair. A classical-only, PQ-only, spliced,
  relabelled or otherwise downgraded envelope is refused; there is no negotiation and no weaker suite.
* RFC 9162 section 2.1 Merkle trees: SHA-256 with the 0x00 leaf and 0x01 node tags, an odd last node
  rising unpaired (never duplicated), inclusion proofs and consistency proofs.
* ``TrustDomain``: a tree head moves forward only on a quorum of distinct, unrevoked, trusted witnesses
  (two of three in the reference policy) and a valid consistency proof from the head it replaces; a
  signed revocation list moves forward only (a lower epoch, an equal epoch with other bytes, an older
  issue time or a removed item is refused); ``admit`` gives a point-in-time decision under one lock.

Verification backends form an exact set, matched by type (a subclass is refused):

* ``REFERENCE``: pure-stdlib Ed25519 (canonical encodings, S < L, A and R in the prime-order subgroup by
  an exact byte comparison) and pure-stdlib ML-DSA-65 (strict hint decoding and norm bounds).
* ``CRYPTOGRAPHY``: pyca ``cryptography`` through ``signing.verify`` and ``signing.mldsa65_verifier``, the
  one site where the product imports it. This module imports no ``cryptography`` itself, at import time or
  later; a missing or refused backend raises its typed ``Refused`` and never falls back to ``REFERENCE``.

Signing is not offered here. The pure code is variable-time Python: fine for public keys and signatures,
never for secret keys. Durable storage of the ratchets across restarts, the clock, and the trust anchors
belong to the host, and a signature proves who published the bytes, never that running them is safe.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from hashlib import sha256, sha512, shake_128, shake_256
from hmac import compare_digest

from . import signing
from .canonical import MAX_INT
from .canonical import canonical as _canonical
from .canonical import parse as _parse
from .errors import Refused

__all__ = [
    "ALGORITHM", "CRYPTOGRAPHY", "MLDSA65_PUBLIC_BYTES", "MLDSA65_SIGNATURE_BYTES", "PROFILE", "PURPOSES",
    "REFERENCE", "Admission", "CryptographyBackend", "HybridKey", "ReferenceBackend", "TrustDomain",
    "TrustPolicy", "consistency_proof", "decode", "ed25519_verify", "encode", "hybrid_envelope",
    "inclusion_proof", "log_leaf", "merkle_root", "mldsa65_verify", "parse_timestamp", "signing_input",
    "verify_consistency", "verify_hybrid", "verify_inclusion",
]

PROFILE = "csl-cj/v0"
ALGORITHM = "Ed25519+ML-DSA-65"
MAX_WIRE_BYTES = 1 << 20
MAX_WITNESSES = 16
MAX_REVOKED = 4096
_DOMAINS = {
    "manifest": b"recursion.plugin.hybrid.manifest/v1",
    "checkpoint": b"recursion.plugin.hybrid.checkpoint/v1",
    "revocations": b"recursion.plugin.hybrid.revocations/v1",
}
PURPOSES = tuple(sorted(_DOMAINS))

# ---------------------------------------------------------------------------------------------------------
# Wire values: canonical bytes with no DEL, exact types, strict UTC timestamps.

_HEX = re.compile(r"[0-9a-f]+")
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})")
_REVOKED = re.compile(r"(?:artifact|ed25519|mldsa65):[0-9a-f]{64}")
_TIMESTAMP = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")


def _no_del(value: object) -> None:
    """Refuse U+007F anywhere in a decoded value this module holds alone (keys and strings, raw or escaped)."""
    stack = [value]
    while stack:
        item = stack.pop()
        kind = type(item)
        if kind is str:
            if "\x7f" in item:
                raise Refused("noncanonical_value", "DEL")
        elif kind is dict:
            stack.extend(item)
            stack.extend(item.values())
        elif kind is list:
            stack.extend(item)


def encode(value: object) -> bytes:
    """Canonical csl-cj/v0 bytes of ``value``, refusing DEL and anything over the wire bound."""
    raw = _canonical(value)
    if len(raw) > MAX_WIRE_BYTES:
        raise Refused("noncanonical_value", "too large")
    _no_del(_parse(raw))
    return raw


def decode(raw: object) -> object:
    """Strictly decode bytes that are already canonical; refuse every other spelling."""
    if type(raw) is not bytes or len(raw) > MAX_WIRE_BYTES:
        raise Refused("noncanonical_value", "not bounded bytes")
    value = _parse(raw)
    _no_del(value)
    return value


def parse_timestamp(value: object) -> datetime:
    """RFC 3339 section 5.6, narrowed: UTC ``Z``, whole seconds, years 0001-9999, no leap second.

    Only ASCII digits match; the calendar (month lengths, 29 February) is the datetime constructor's.
    """
    if type(value) is not str:
        raise Refused("timestamp_invalid")
    match = _TIMESTAMP.fullmatch(value)
    if match is None:
        raise Refused("timestamp_invalid")
    try:
        return datetime(*(int(part) for part in match.groups()), tzinfo=timezone.utc)
    except ValueError:
        raise Refused("timestamp_invalid") from None


def _record(value: object, keys: frozenset[str], code: str) -> dict:
    if type(value) is not dict or value.keys() != keys:
        raise Refused(code, "fields")
    return value


def _hex(value: object, size: int, code: str) -> bytes:
    if type(value) is not str or len(value) != 2 * size or not _HEX.fullmatch(value):
        raise Refused(code, "hex")
    return bytes.fromhex(value)


def _text(value: object, pattern: re.Pattern, code: str) -> str:
    if type(value) is not str or not pattern.fullmatch(value):
        raise Refused(code, "text")
    return value


def _count(value: object, low: int, code: str) -> int:
    if type(value) is not int or not low <= value <= MAX_INT:
        raise Refused(code, "integer")
    return value


# ---------------------------------------------------------------------------------------------------------
# Ed25519, RFC 8032 section 5.1, verify only. Points are extended (X, Y, Z, T) with X*Y = Z*T.

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, -1, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_IDENTITY = (0, 1, 1, 0)
_ENCODED_IDENTITY = b"\x01" + bytes(31)


def _ed_decode(data: bytes) -> tuple:
    value = int.from_bytes(data, "little")
    y = value & ((1 << 255) - 1)
    sign = value >> 255
    if y >= _P:
        raise ValueError("noncanonical y")
    yy = y * y % _P
    xx = (yy - 1) * pow(_D * yy + 1, -1, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if x * x % _P != xx:
        x = x * _SQRT_M1 % _P
    if x * x % _P != xx or (x == 0 and sign):
        raise ValueError("not a curve point")
    if x & 1 != sign:
        x = _P - x
    return x, y, 1, x * y % _P


def _ed_encode(point: tuple) -> bytes:
    x, y, z, _ = point
    inv = pow(z, -1, _P)
    return (y * inv % _P | ((x * inv % _P) & 1) << 255).to_bytes(32, "little")


def _ed_add(left: tuple, right: tuple) -> tuple:
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * _D * t1 * t2 % _P
    d = 2 * z1 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _ed_doublings(point: tuple, count: int) -> tuple:
    out = []
    for _ in range(count):
        out.append(point)
        point = _ed_add(point, point)
    return tuple(out)


_ED_BASE = _ed_doublings(_ed_decode(b"\x58" + b"\x66" * 31), 256)


def _ed_multiply(scalar: int, table: tuple = _ED_BASE) -> tuple:
    acc = _IDENTITY
    for bit in range(scalar.bit_length()):
        if scalar >> bit & 1:
            acc = _ed_add(acc, table[bit])
    return acc


def _ed_scalar(data: bytes) -> int:
    return int.from_bytes(sha512(data).digest(), "little") % _L


def _ed_key_table(public: bytes) -> tuple | None:
    """Doublings of A when A is canonical, not the identity and of prime order L, else None."""
    if public == _ENCODED_IDENTITY:
        return None
    try:
        point = _ed_decode(public)
    except ValueError:
        return None
    table = _ed_doublings(point, _L.bit_length())
    if _ed_encode(_ed_multiply(_L, table)) != _ENCODED_IDENTITY:
        return None
    return table


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """The uncofactored equation, with R required to equal the canonical encoding of [S]B - [k]A.

    A and B have prime order, so that byte equality also refuses a noncanonical or small-order R.
    """
    if type(public) is not bytes or type(message) is not bytes or type(signature) is not bytes:
        return False
    if len(public) != 32 or len(signature) != 64:
        return False
    encoded_r = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    if encoded_r == _ENCODED_IDENTITY:
        return False
    table = _ed_key_table(public)
    if table is None:
        return False
    k = _ed_scalar(encoded_r + public + message)
    expected = _ed_add(_ed_multiply(s), _ed_multiply(-k % _L, table))
    return compare_digest(_ed_encode(expected), encoded_r)


# ---------------------------------------------------------------------------------------------------------
# ML-DSA-65, FIPS 204 (2024), Verify (Algorithms 3 and 8), pure mode with an empty context string.

_N, _Q, _DROP = 256, 8380417, 13
_K, _ELL, _TAU, _BETA, _OMEGA = 6, 5, 49, 196, 55
_GAMMA1, _GAMMA2 = 1 << 19, (8380417 - 1) // 32
_C_BYTES = 48
MLDSA65_PUBLIC_BYTES, MLDSA65_SIGNATURE_BYTES = 1952, 3309
_ZETAS = tuple(pow(1753, int(f"{i:08b}"[::-1], 2), _Q) for i in range(_N))
_N_INV = pow(_N, -1, _Q)


def _ntt(poly) -> list:
    """Algorithm 41 on a fresh local copy."""
    a = list(poly)
    index = 0
    width = _N // 2
    while width:
        for start in range(0, _N, 2 * width):
            index += 1
            zeta = _ZETAS[index]
            for j in range(start, start + width):
                t = zeta * a[j + width] % _Q
                a[j + width] = a[j] - t
                a[j] += t
        width //= 2
    return [x % _Q for x in a]


def _intt(transformed) -> list:
    """Algorithm 42."""
    a = list(transformed)
    index = _N
    width = 1
    while width < _N:
        for start in range(0, _N, 2 * width):
            index -= 1
            zeta = _ZETAS[index]
            for j in range(start, start + width):
                x, y = a[j], a[j + width]
                a[j] = x + y
                a[j + width] = zeta * (y - x) % _Q
        width *= 2
    return [x * _N_INV % _Q for x in a]


def _matvec(matrix, vector) -> list:
    out = []
    for row in matrix:
        acc = [0] * _N
        for a, b in zip(row, vector, strict=True):
            acc = [x + y * z for x, y, z in zip(acc, a, b)]
        out.append([x % _Q for x in acc])
    return out


def _center(x: int) -> int:
    return (x + _Q // 2) % _Q - _Q // 2


def _encode_polys(polys, width: int, top: int | None = None) -> bytes:
    """Algorithms 16 and 17 (simple or signed), little-endian coefficient order."""
    out = bytearray()
    for poly in polys:
        acc = 0
        for x in reversed(poly):
            acc = (acc << width) | (x if top is None else top - x)
        out.extend(acc.to_bytes(width * 32, "little"))
    return bytes(out)


def _decode_polys(data: bytes, width: int, top: int | None = None) -> list:
    """Algorithms 18 and 19. Callers check lengths and bounds."""
    size = width * 32
    mask = (1 << width) - 1
    out = []
    for i in range(0, len(data), size):
        acc = int.from_bytes(data[i:i + size], "little")
        poly = [(acc >> j) & mask for j in range(0, _N * width, width)]
        out.append(poly if top is None else [top - x for x in poly])
    return out


def _xof_stream(xof, size: int):
    # hashlib's SHAKE digest(n) restarts the output, so read longer outputs and skip what was read.
    offset = 0
    while True:
        yield from xof.digest(size)[offset:]
        offset, size = size, size * 2


def _sample_in_ball(seed: bytes) -> list:
    """Algorithm 29."""
    stream = _xof_stream(shake_256(seed), 136)
    signs = int.from_bytes(bytes(next(stream) for _ in range(8)), "little")
    poly = [0] * _N
    for i in range(_N - _TAU, _N):
        j = next(stream)
        while j > i:
            j = next(stream)
        poly[i] = poly[j]
        poly[j] = 1 - 2 * (signs & 1)
        signs >>= 1
    return poly


def _rej_uniform(seed: bytes) -> tuple:
    """Algorithm 30."""
    stream = _xof_stream(shake_128(seed), 840)
    poly = []
    while len(poly) < _N:
        x = next(stream) | (next(stream) << 8) | ((next(stream) & 127) << 16)
        if x < _Q:
            poly.append(x)
    return tuple(poly)


@lru_cache(maxsize=32)
def _expand_a(rho: bytes) -> tuple:
    """Algorithm 32. Only public, immutable matrices are cached."""
    return tuple(tuple(_rej_uniform(rho + bytes((j, i))) for j in range(_ELL)) for i in range(_K))


def _high_bits(x: int) -> int:
    """Algorithms 36 and 37 for gamma2 = (q - 1) / 32: the top cell wraps to zero."""
    return ((x % _Q + _GAMMA2 - 1) // (2 * _GAMMA2)) % 16


def _use_hint(x: int, hint: bool) -> int:
    """Algorithm 40."""
    high = _high_bits(x)
    if not hint:
        return high
    low = _center(x - high * (2 * _GAMMA2))
    return (high + (1 if low > 0 else -1)) % 16


def _hint_decode(data: bytes) -> list | None:
    """Algorithm 21, refusing every alternative encoding of the same hint."""
    hints = []
    start = 0
    for end in data[_OMEGA:]:
        if not start <= end <= _OMEGA:
            return None
        row = data[start:end]
        if any(x >= y for x, y in zip(row, row[1:])):
            return None
        hints.append(frozenset(row))
        start = end
    if any(data[start:_OMEGA]):
        return None
    return hints


def _mu(tr: bytes, message: bytes) -> bytes:
    """Algorithm 3 (pure mode, empty context) into Algorithm 8's mu."""
    xof = shake_256(tr + b"\x00\x00")
    xof.update(message)
    return xof.digest(64)


def mldsa65_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """FIPS 204 ML-DSA-65 Verify. No caller-supplied mu, no prehash, no result cache."""
    if type(public) is not bytes or type(message) is not bytes or type(signature) is not bytes:
        return False
    if len(public) != MLDSA65_PUBLIC_BYTES or len(signature) != MLDSA65_SIGNATURE_BYTES:
        return False
    c = signature[:_C_BYTES]
    hints = _hint_decode(signature[-(_OMEGA + _K):])
    if hints is None:
        return False
    z = _decode_polys(signature[_C_BYTES:-(_OMEGA + _K)], 20, _GAMMA1)
    if any(abs(x) >= _GAMMA1 - _BETA for poly in z for x in poly):
        return False
    mu = _mu(shake_256(public).digest(64), message)
    t1 = _decode_polys(public[32:], 10)
    c_hat = _ntt(_sample_in_ball(c))
    az_hat = _matvec(_expand_a(public[:32]), [_ntt(poly) for poly in z])
    w1 = []
    for az, t, hint in zip(az_hat, t1, hints, strict=True):
        t_hat = _ntt(x << _DROP for x in t)
        w = _intt((a - b * d) % _Q for a, b, d in zip(az, c_hat, t_hat))
        w1.append([_use_hint(x, i in hint) for i, x in enumerate(w)])
    return compare_digest(c, shake_256(mu + _encode_polys(w1, 4)).digest(_C_BYTES))


# ---------------------------------------------------------------------------------------------------------
# The hybrid AND-combiner.


@dataclass(frozen=True, slots=True)
class HybridKey:
    """One trusted pair, taken from the host's anchors, never from the wire. Both parts are checked here."""

    ed25519: bytes
    mldsa65: bytes

    def __post_init__(self) -> None:
        if type(self.ed25519) is not bytes or len(self.ed25519) != 32 or _ed_key_table(self.ed25519) is None:
            raise Refused("hybrid_key_invalid", "Ed25519 part")
        if type(self.mldsa65) is not bytes or len(self.mldsa65) != MLDSA65_PUBLIC_BYTES:
            raise Refused("hybrid_key_invalid", "ML-DSA-65 part")

    @property
    def key_id(self) -> str:
        return "hybrid:" + sha256(b"recursion.plugin.hybrid.key/v1\x00" + self.ed25519 + self.mldsa65).hexdigest()

    @property
    def ed25519_id(self) -> str:
        return "ed25519:" + sha256(self.ed25519).hexdigest()

    @property
    def mldsa65_id(self) -> str:
        return "mldsa65:" + sha256(self.mldsa65).hexdigest()


def signing_input(purpose: str, key: HybridKey, payload: bytes) -> bytes:
    """The one message both algorithms sign: purpose domain, profile, the full pair's id, then the payload."""
    if type(purpose) is not str or purpose not in _DOMAINS:
        raise Refused("hybrid_purpose_unknown")
    if type(key) is not HybridKey:
        raise Refused("hybrid_key_invalid")
    if type(payload) is not bytes:
        raise Refused("noncanonical_value", "payload")
    return b"\x00".join((_DOMAINS[purpose], PROFILE.encode("ascii"), key.key_id.encode("ascii"), payload))


_ENVELOPE_KEYS = frozenset({"algorithm", "ed25519", "key_id", "mldsa65", "profile"})


def hybrid_envelope(key: HybridKey, ed25519_signature: bytes, mldsa65_signature: bytes) -> bytes:
    """The detached wire form of one hybrid signature. Wire form alone confers no authority."""
    if type(key) is not HybridKey:
        raise Refused("hybrid_key_invalid")
    if type(ed25519_signature) is not bytes or len(ed25519_signature) != 64:
        raise Refused("hybrid_envelope_invalid", "Ed25519 signature")
    if type(mldsa65_signature) is not bytes or len(mldsa65_signature) != MLDSA65_SIGNATURE_BYTES:
        raise Refused("hybrid_envelope_invalid", "ML-DSA-65 signature")
    return encode({"algorithm": ALGORITHM, "ed25519": ed25519_signature.hex(), "key_id": key.key_id,
                   "mldsa65": mldsa65_signature.hex(), "profile": PROFILE})


def _read_envelope(raw: object) -> tuple[str, bytes, bytes]:
    obj = _record(decode(raw), _ENVELOPE_KEYS, "hybrid_envelope_invalid")
    if obj["algorithm"] != ALGORITHM or obj["profile"] != PROFILE:
        raise Refused("hybrid_envelope_invalid", "suite")
    key_id = obj["key_id"]
    if type(key_id) is not str:
        raise Refused("hybrid_envelope_invalid", "key id")
    return (key_id, _hex(obj["ed25519"], 64, "hybrid_envelope_invalid"),
            _hex(obj["mldsa65"], MLDSA65_SIGNATURE_BYTES, "hybrid_envelope_invalid"))


class ReferenceBackend:
    """Pure-stdlib verifiers of this module."""

    __slots__ = ()

    def ed25519(self, public: bytes, message: bytes, signature: bytes) -> bool:
        return ed25519_verify(public, message, signature)

    def mldsa65(self, public: bytes, message: bytes, signature: bytes) -> bool:
        return mldsa65_verify(public, message, signature)


class CryptographyBackend:
    """pyca ``cryptography`` through the ``signing`` seam, looked up on each call, never at import."""

    __slots__ = ()

    def ed25519(self, public: bytes, message: bytes, signature: bytes) -> bool:
        return signing.verify(public.hex(), signature.hex(), message) is True

    def mldsa65(self, public: bytes, message: bytes, signature: bytes) -> bool:
        return signing.mldsa65_verifier()(public, signature, message) is True


REFERENCE = ReferenceBackend()
CRYPTOGRAPHY = CryptographyBackend()
_BACKEND_TYPES = (ReferenceBackend, CryptographyBackend)


def _check_backend(backend: object) -> None:
    if type(backend) not in _BACKEND_TYPES:
        raise Refused("hybrid_backend_refused")


def verify_hybrid(key: HybridKey, purpose: str, payload: bytes, envelope: bytes, *,
                  backend: ReferenceBackend | CryptographyBackend = REFERENCE) -> bool:
    """True only when the envelope names ``key`` exactly and BOTH signatures verify over the same message.

    False for every malformed, foreign or invalid envelope. A backend outside the exact set, or one that
    cannot answer, raises ``Refused``: an unknown verdict never reads as valid.
    """
    _check_backend(backend)
    message = signing_input(purpose, key, payload)
    try:
        key_id, ed_signature, ml_signature = _read_envelope(envelope)
    except Refused:
        return False
    if key_id != key.key_id:
        return False
    ed_ok = backend.ed25519(key.ed25519, message, ed_signature) is True
    ml_ok = backend.mldsa65(key.mldsa65, message, ml_signature) is True
    return ed_ok and ml_ok


# ---------------------------------------------------------------------------------------------------------
# RFC 9162 section 2.1: Merkle tree hash, inclusion and consistency proofs over raw leaves.

_MAX_SIZE = MAX_INT


def _leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right).digest()


def _is_digest(value: object) -> bool:
    return type(value) is bytes and len(value) == 32


def _check_leaves(leaves: object) -> tuple:
    if type(leaves) is not tuple or any(type(item) is not bytes for item in leaves):
        raise Refused("merkle_input_invalid")
    return leaves


def _split(start: int, stop: int) -> int:
    """The end of the left subtree: the largest power of two strictly below the range length."""
    return start + (1 << ((stop - start - 1).bit_length() - 1))


def _tree(leaves: tuple, start: int, stop: int) -> bytes:
    if stop - start == 1:
        return _leaf_hash(leaves[start])
    mid = _split(start, stop)
    return _node_hash(_tree(leaves, start, mid), _tree(leaves, mid, stop))


def merkle_root(leaves: tuple) -> bytes:
    """MTH(D[n]); the empty tree is SHA-256 of nothing."""
    _check_leaves(leaves)
    return _tree(leaves, 0, len(leaves)) if leaves else sha256(b"").digest()


def inclusion_proof(leaves: tuple, index: int) -> tuple[bytes, ...]:
    """PATH(m, D[n]) in leaf-to-root order."""
    _check_leaves(leaves)
    if type(index) is not int or not 0 <= index < len(leaves):
        raise Refused("merkle_input_invalid", "index")
    start, stop = 0, len(leaves)
    path = []
    while stop - start > 1:
        mid = _split(start, stop)
        if index < mid:
            path.append(_tree(leaves, mid, stop))
            stop = mid
        else:
            path.append(_tree(leaves, start, mid))
            start = mid
    return tuple(reversed(path))


def verify_inclusion(leaf: bytes, index: int, size: int, path: tuple, root: bytes) -> bool:
    """Section 2.1.3.2 for a raw leaf against an authenticated size and root."""
    if (type(leaf) is not bytes or type(index) is not int or type(size) is not int
            or not 0 <= index < size <= _MAX_SIZE or not _is_digest(root) or type(path) is not tuple
            or len(path) > (size - 1).bit_length() or not all(map(_is_digest, path))):
        return False
    fn, sn = index, size - 1
    node = _leaf_hash(leaf)
    for sibling in path:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            node = _node_hash(sibling, node)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            node = _node_hash(node, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and compare_digest(node, root)


def _subproof(leaves: tuple, m: int, start: int, stop: int, whole: bool) -> list:
    n = stop - start
    if m == n:
        return [] if whole else [_tree(leaves, start, stop)]
    k = _split(start, stop) - start
    if m <= k:
        return _subproof(leaves, m, start, start + k, whole) + [_tree(leaves, start + k, stop)]
    return _subproof(leaves, m - k, start + k, stop, False) + [_tree(leaves, start, start + k)]


def consistency_proof(leaves: tuple, first: int) -> tuple[bytes, ...]:
    """PROOF(m, D[n]) from section 2.1.4.1; empty when m equals n."""
    _check_leaves(leaves)
    if type(first) is not int or not 1 <= first <= len(leaves):
        raise Refused("merkle_input_invalid", "size")
    return tuple(_subproof(leaves, first, 0, len(leaves), True))


def verify_consistency(first: int, second: int, first_root: bytes, second_root: bytes, path: tuple) -> bool:
    """Section 2.1.4.2: the tree of size ``second`` extends the tree of size ``first`` without rewriting it."""
    if (type(first) is not int or type(second) is not int or not 1 <= first <= second <= _MAX_SIZE
            or not _is_digest(first_root) or not _is_digest(second_root) or type(path) is not tuple
            or len(path) > second.bit_length() + 1 or not all(map(_is_digest, path))):
        return False
    if first == second:
        return path == () and compare_digest(first_root, second_root)
    if not path:
        return False
    nodes = (first_root, *path) if first & (first - 1) == 0 else path
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = nodes[0]
    for c in nodes[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = _node_hash(c, fr)
            sr = _node_hash(c, sr)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and compare_digest(fr, first_root) and compare_digest(sr, second_root)


def log_leaf(manifest: bytes, publisher_envelope: bytes) -> bytes:
    """The application leaf (before RFC 9162's 0x00 tag): the manifest and its publisher signature."""
    decode(manifest)
    decode(publisher_envelope)
    return b"\x00".join((b"recursion.plugin.hybrid.leaf/v1", manifest, publisher_envelope))


# ---------------------------------------------------------------------------------------------------------
# Policy, witnessed tree heads, the revocation ratchet and admission.


@dataclass(frozen=True, slots=True)
class TrustPolicy:
    """The host's anchors. Every key part is distinct across every role."""
    log_id: str
    publishers: tuple[HybridKey, ...]
    revoker: HybridKey
    witnesses: tuple[HybridKey, ...]
    quorum: int
    max_age_s: int

    def __post_init__(self) -> None:
        _text(self.log_id, _ID, "trust_policy_invalid")
        if type(self.publishers) is not tuple or not 1 <= len(self.publishers) <= 64:
            raise Refused("trust_policy_invalid", "publishers")
        if type(self.witnesses) is not tuple or not 2 <= len(self.witnesses) <= MAX_WITNESSES:
            raise Refused("trust_policy_invalid", "witnesses")
        if type(self.quorum) is not int or not len(self.witnesses) // 2 < self.quorum <= len(self.witnesses):
            raise Refused("trust_policy_invalid", "quorum must be a majority of the witnesses")
        _count(self.max_age_s, 1, "trust_policy_invalid")
        if self.max_age_s > timedelta.max.days * 86_400:
            raise Refused("trust_policy_invalid", "max_age_s")
        keys = (*self.publishers, self.revoker, *self.witnesses)
        if any(type(key) is not HybridKey for key in keys):
            raise Refused("trust_policy_invalid", "keys")
        if len({k.ed25519 for k in keys}) != len(keys) or len({k.mldsa65 for k in keys}) != len(keys):
            raise Refused("trust_policy_invalid", "a key part is reused across roles")


@dataclass(frozen=True, slots=True)
class _Revocations:
    epoch: int
    issued: datetime
    digest: bytes
    revoked: frozenset

    def key_revoked(self, key: HybridKey) -> bool:
        return key.ed25519_id in self.revoked or key.mldsa65_id in self.revoked


@dataclass(frozen=True, slots=True)
class _Head:
    size: int
    root: bytes
    issued: datetime
    witnesses: frozenset


@dataclass(frozen=True, slots=True)
class Admission:
    """A point-in-time decision. Ask again for each use; it is never a bearer grant."""

    plugin_id: str
    version: str
    publisher: str
    artifact_sha256: str
    tree_size: int
    revocation_epoch: int


_REVOCATION_KEYS = frozenset({"epoch", "issued_at", "log_id", "profile", "revoked"})
_CHECKPOINT_KEYS = frozenset({"issued_at", "log_id", "profile", "root", "size"})
_MANIFEST_KEYS = frozenset({"artifact_sha256", "plugin_id", "profile", "publisher", "version"})


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class TrustDomain:
    """One per trust policy, shared by every caller so each update has one linearization point.

    Signatures are checked outside the lock; every decision that reads or moves the ratchets is taken
    under it, so a call that commits after a revocation update is decided on that update.
    """

    def __init__(self, policy: TrustPolicy, *, clock=_utcnow,
                 backend: ReferenceBackend | CryptographyBackend = REFERENCE) -> None:
        if type(policy) is not TrustPolicy or not callable(clock):
            raise Refused("trust_policy_invalid")
        _check_backend(backend)
        self._policy = policy
        self._clock = clock
        self._backend = backend
        self._witnesses = {key.key_id: key for key in policy.witnesses}
        self._publishers = {key.key_id: key for key in policy.publishers}
        self._lock = threading.Lock()
        self._last_time: datetime | None = None
        self._revocations: _Revocations | None = None
        self._head: _Head | None = None

    @property
    def policy(self) -> TrustPolicy:
        return self._policy

    @property
    def state(self) -> tuple[int | None, int | None]:
        """(tree size, revocation epoch) of the current ratchets, None before the first update."""
        with self._lock:
            return (None if self._head is None else self._head.size,
                    None if self._revocations is None else self._revocations.epoch)

    def _now(self) -> datetime:
        """Called under the lock. A clock that is not aware UTC, or that goes backward, refuses."""
        now = self._clock()
        if type(now) is not datetime or now.tzinfo is not timezone.utc or (
                self._last_time is not None and now < self._last_time):
            raise Refused("trust_clock_invalid")
        self._last_time = now
        return now

    def _fresh(self, view: _Revocations, now: datetime) -> None:
        age = now - view.issued
        if not timedelta(0) <= age <= timedelta(seconds=self._policy.max_age_s):
            raise Refused("revocations_not_fresh")

    def observe_revocations(self, body: bytes, envelope: bytes) -> int:
        """Move the revocation ratchet to a signed full list; return its epoch."""
        obj = _record(decode(body), _REVOCATION_KEYS, "revocations_invalid")
        if obj["profile"] != PROFILE or obj["log_id"] != self._policy.log_id:
            raise Refused("revocations_invalid", "profile or log")
        epoch = _count(obj["epoch"], 1, "revocations_invalid")
        issued = parse_timestamp(obj["issued_at"])
        revoked = obj["revoked"]
        if type(revoked) is not list or len(revoked) > MAX_REVOKED:
            raise Refused("revocations_invalid", "entries")
        for item in revoked:
            _text(item, _REVOKED, "revocations_invalid")
        if any(a >= b for a, b in zip(revoked, revoked[1:])):
            raise Refused("revocations_invalid", "entries must be sorted and distinct")
        if not verify_hybrid(self._policy.revoker, "revocations", body, envelope, backend=self._backend):
            raise Refused("revocations_signature_invalid")
        view = _Revocations(epoch, issued, sha256(body).digest(), frozenset(revoked))
        with self._lock:
            now = self._now()
            self._fresh(view, now)
            prev = self._revocations
            if prev is not None:
                if view.epoch < prev.epoch or view.issued < prev.issued:
                    raise Refused("revocations_rollback")
                if view.epoch == prev.epoch:
                    if view.digest != prev.digest:
                        raise Refused("revocations_equivocation")
                    return epoch
                if not prev.revoked <= view.revoked:
                    raise Refused("revocations_shrank")
            self._revocations = view
            return epoch

    def observe_checkpoint(self, body: bytes, cosignatures: tuple, consistency: tuple = ()) -> int:
        """Move the tree head forward on a witness quorum and a consistency proof; return its size.

        Every cosignature must come from a distinct listed witness and verify. A revoked witness's
        signature does not count toward the quorum; the remaining unrevoked signers must still reach it.
        """
        obj = _record(decode(body), _CHECKPOINT_KEYS, "checkpoint_invalid")
        if obj["profile"] != PROFILE or obj["log_id"] != self._policy.log_id:
            raise Refused("checkpoint_invalid", "profile or log")
        size = _count(obj["size"], 1, "checkpoint_invalid")
        root = _hex(obj["root"], 32, "checkpoint_invalid")
        issued = parse_timestamp(obj["issued_at"])
        if type(cosignatures) is not tuple or not 1 <= len(cosignatures) <= MAX_WITNESSES:
            raise Refused("checkpoint_invalid", "cosignatures")
        signers: dict[str, HybridKey] = {}
        for envelope in cosignatures:
            try:
                key_id = _read_envelope(envelope)[0]
            except Refused:
                raise Refused("checkpoint_signature_invalid") from None
            witness = self._witnesses.get(key_id)
            if witness is None:
                raise Refused("checkpoint_unknown_witness")
            if key_id in signers:
                raise Refused("checkpoint_duplicate_witness")
            signers[key_id] = witness
            if not verify_hybrid(witness, "checkpoint", body, envelope, backend=self._backend):
                raise Refused("checkpoint_signature_invalid")
        with self._lock:
            now = self._now()
            if issued > now:
                raise Refused("checkpoint_from_future")
            counted = frozenset(key_id for key_id, key in signers.items()
                                if self._revocations is None or not self._revocations.key_revoked(key))
            if len(counted) < self._policy.quorum:
                raise Refused("checkpoint_quorum")
            head = self._head
            if head is not None:
                if size < head.size or issued < head.issued:
                    raise Refused("checkpoint_rollback")
                if not verify_consistency(head.size, size, head.root, root, consistency):
                    raise Refused("checkpoint_inconsistent")
            self._head = _Head(size, root, issued, counted)
            return size

    def admit(self, manifest: bytes, artifact: bytes, publisher_envelope: bytes, index: int,
              path: tuple) -> Admission:
        """Admit the exact bytes, or raise ``Refused``. Requires a fresh revocation list and a witnessed head."""
        obj = _record(decode(manifest), _MANIFEST_KEYS, "manifest_invalid")
        if obj["profile"] != PROFILE:
            raise Refused("manifest_invalid", "profile")
        plugin_id = _text(obj["plugin_id"], _ID, "manifest_invalid")
        version = _text(obj["version"], _VERSION, "manifest_invalid")
        artifact_hex = _hex(obj["artifact_sha256"], 32, "manifest_invalid").hex()
        publisher = self._publishers.get(obj["publisher"]) if type(obj["publisher"]) is str else None
        if publisher is None:
            raise Refused("manifest_publisher_unknown")
        if type(artifact) is not bytes or not compare_digest(sha256(artifact).hexdigest(), artifact_hex):
            raise Refused("artifact_mismatch")
        if not verify_hybrid(publisher, "manifest", manifest, publisher_envelope, backend=self._backend):
            raise Refused("manifest_signature_invalid")
        leaf = log_leaf(manifest, publisher_envelope)
        with self._lock:
            now = self._now()
            view = self._revocations
            if view is None:
                raise Refused("revocations_missing")
            self._fresh(view, now)
            head = self._head
            if head is None:
                raise Refused("checkpoint_missing")
            if sum(not view.key_revoked(self._witnesses[w]) for w in head.witnesses) < self._policy.quorum:
                raise Refused("checkpoint_quorum_revoked")
            if not verify_inclusion(leaf, index, head.size, path, head.root):
                raise Refused("inclusion_invalid")
            if view.key_revoked(publisher):
                raise Refused("revoked_publisher")
            if "artifact:" + artifact_hex in view.revoked:
                raise Refused("revoked_artifact")
            return Admission(plugin_id, version, publisher.key_id, artifact_hex, head.size, view.epoch)
