"""Public-key identifiers, arithmetic and encodings for hybrid trust.

The trust module owns the verification steps, domain separation and backend selection.
Only public data belongs here. These variable-time operations are unsuitable for signing.
"""

from __future__ import annotations

from functools import lru_cache
from hashlib import sha256


def _identifier(digest, prefix: str, public: bytes, pq: bytes | None) -> str:
    if pq is not None:
        public = b"recursion.plugin.hybrid.key/v1\x00" + public + pq
    return prefix + digest(public).hexdigest()


# Three identifiers for each of up to 64 publishers, 16 witnesses and a revoker.
_cached_id = lru_cache(maxsize=256)(_identifier)


def public_id(digest, prefix: str, public: bytes, pq: bytes | None = None) -> str:
    """Share identifiers across policies, without caching a replaced hash function."""
    if digest is sha256 and type(public) is bytes and (pq is None or type(pq) is bytes):
        return _cached_id(digest, prefix, public, pq)
    return _identifier(digest, prefix, public, pq)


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


def _high_bits(x: int) -> int:
    """Algorithms 36 and 37 for gamma2 = (q - 1) / 32: the top cell wraps to zero."""
    return ((x % _Q + _GAMMA2 - 1) // (2 * _GAMMA2)) % 16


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
