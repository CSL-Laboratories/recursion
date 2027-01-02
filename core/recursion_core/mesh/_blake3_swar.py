"""BLAKE3 hash mode with independent 32-bit words in 40-bit integer lanes."""
from __future__ import annotations

from functools import lru_cache
from itertools import batched, islice
from struct import Struct

BAO_GROUP_BYTES = 16384
_BATCH = 128
_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_MASK = 0xFFFFFFFF
_START, _END, _PARENT, _ROOT = 1, 2, 4, 8
_BLOCK = Struct("<16I")
_WORDS = Struct("<8I")
_PACK8 = _WORDS.pack
_PREFIX = Struct("<4I")
_CHECK_DOMAIN, _MAP_DOMAIN = b"csl.iblt.chk.v1\0", b"csl.iblt.map.v1\0"


@lru_cache(maxsize=_BATCH)
def _lanes(n):
    if type(n) is not int or not 1 <= n <= _BATCH:
        raise ValueError("invalid batch width")
    # One copy of each constant per lane. Struct padding is the carry guard.
    unit = ((1 << (40 * n)) - 1) // ((1 << 40) - 1)
    masks = tuple(unit * ((1 << width) - 1) for width in (32, 16, 12, 8, 7, 20, 24, 25))
    return unit, tuple(unit * word for word in _IV), masks, Struct("<" + "Ix" * n)


def _compress_packed(cv, m, c_lo, c_hi, blen, flags, lanes):
    unit, iv, masks, _ = lanes
    mask, low16, low12, low8, low7, low20, low24, low25 = masks

    def g(a, b, c, d, x, y):
        # Three summands need at most 34 bits. Keep exactly 32-n bits
        # of each right shift, since a rotation can exceed the guard.
        a = (a + b + x) & mask
        t = d ^ a
        d = ((t >> 16) & low16) | ((t & low16) << 16)
        c = (c + d) & mask
        t = b ^ c
        b = ((t >> 12) & low20) | ((t & low12) << 20)
        a = (a + b + y) & mask
        t = d ^ a
        d = ((t >> 8) & low24) | ((t & low8) << 24)
        c = (c + d) & mask
        t = b ^ c
        b = ((t >> 7) & low25) | ((t & low7) << 25)
        return a, b, c, d

    v0, v1, v2, v3, v4, v5, v6, v7 = cv
    v8, v9, v10, v11 = iv[:4]
    v12, v13, v14, v15 = c_lo, c_hi, blen * unit, flags * unit
    for r in range(7):
        v0, v4, v8, v12 = g(v0, v4, v8, v12, m[0], m[1])
        v1, v5, v9, v13 = g(v1, v5, v9, v13, m[2], m[3])
        v2, v6, v10, v14 = g(v2, v6, v10, v14, m[4], m[5])
        v3, v7, v11, v15 = g(v3, v7, v11, v15, m[6], m[7])
        v0, v5, v10, v15 = g(v0, v5, v10, v15, m[8], m[9])
        v1, v6, v11, v12 = g(v1, v6, v11, v12, m[10], m[11])
        v2, v7, v8, v13 = g(v2, v7, v8, v13, m[12], m[13])
        v3, v4, v9, v14 = g(v3, v4, v9, v14, m[14], m[15])
        if r < 6:
            m = (m[2], m[6], m[3], m[10], m[7], m[0], m[4], m[13],
                 m[1], m[11], m[12], m[5], m[9], m[14], m[15], m[8])
    return v0 ^ v8, v1 ^ v9, v2 ^ v10, v3 ^ v11, v4 ^ v12, v5 ^ v13, v6 ^ v14, v7 ^ v15


def _compress_words(cv, m, c_lo: int, c_hi: int, blen: int, flags: int):
    m = tuple(m)
    if len(m) != 16:
        raise ValueError("expected 16 message words")
    return _compress_packed(cv, m, c_lo, c_hi, blen, flags, _lanes(1))


def _compress(cv, block: bytes, counter: int, flags: int):
    words = _BLOCK.unpack(block if len(block) == 64 else block.ljust(64, b"\0"))
    return _compress_words(cv, words, counter & _MASK, counter >> 32, len(block), flags)


def _parent_cv(pair: bytes, root: bool) -> bytes:
    return _PACK8(*_compress_words(_IV, _BLOCK.unpack(pair), 0, 0, 64, _PARENT | (_ROOT if root else 0)))


def _columns(rows, layout):
    return tuple(int.from_bytes(layout.pack(*column), "little") for column in zip(*rows))


def _digests(cv, layout):
    columns = (layout.unpack(word.to_bytes(layout.size, "little")) for word in cv)
    return [_PACK8(*row) for row in zip(*columns)]


def _chunks(buf, off, n, counter):
    lanes = _lanes(n)
    _, cv, _, layout = lanes
    lo, hi = _columns(((i & _MASK, i >> 32) for i in range(counter, counter + n)), layout)
    for pos in range(0, 1024, 64):
        rows = (_BLOCK.unpack_from(buf, off + pos + i * 1024) for i in range(n))
        flags = _START if pos == 0 else _END if pos == 960 else 0
        cv = _compress_packed(cv, _columns(rows, layout), lo, hi, 64, flags, lanes)
    return _digests(cv, layout)


def _one_chunk(buf, off, size, counter, root):
    cv = _IV
    for pos in range(0, max(1, size), 64):
        length = min(64, size - pos)
        flags = _START if pos == 0 else 0
        if pos + 64 >= size:
            flags |= _END | (_ROOT if root else 0)
        if length == 64:
            words = _BLOCK.unpack_from(buf, off + pos)
        else:
            words = _BLOCK.unpack(bytes(buf[off + pos:off + size]).ljust(64, b"\0"))
        cv = _compress_words(cv, words, counter & _MASK, counter >> 32, length, flags)
    return _PACK8(*cv)


def _parents(pairs, root):
    lanes = _lanes(len(pairs))
    _, iv, _, layout = lanes
    words = _columns(map(_BLOCK.unpack, pairs), layout)
    cv = _compress_packed(iv, words, 0, 0, 64, _PARENT | (_ROOT if root else 0), lanes)
    return _digests(cv, layout)


def _split(size: int) -> int:
    return 1 << ((size - 1).bit_length() - 1)


def _hash_span(buf, off, size, counter, root, out):
    if size <= 1024:
        return _one_chunk(buf, off, size, counter, root)
    # Split large spans only at complete subtrees. This bounds temporary
    # storage even for a whole file and reserves the top pairs in pre-order.
    if size > _BATCH * 1024:
        cut = _split(size)
        if out is not None:
            slot = len(out)
            out.extend(bytes(64))
        left = _hash_span(buf, off, cut, counter, False, out)
        right = _hash_span(buf, off + cut, size - cut, counter + cut // 1024, False, out)
        pair = left + right
        if out is not None:
            out[slot:slot + 64] = pair
        return _parent_cv(pair, root)

    n, tail = divmod(size, 1024)
    level = _chunks(buf, off, n, counter)
    if tail:
        level.append(_one_chunk(buf, off + n * 1024, tail, counter + n, False))

    # An unmatched right edge is promoted unchanged, including its proof.
    # Above the group level prepend each pair to its children's proofs.
    width, proofs = 1024, None
    while len(level) > 1:
        pairs = [a + b for a, b in zip(level[::2], level[1::2])]
        if out is not None and width >= BAO_GROUP_BYTES:
            if proofs is None:
                proofs = [b""] * len(level)
            children = zip(pairs, proofs[::2], proofs[1::2])
            proofs = [pair + left + right for pair, left, right in children] + proofs[2 * len(pairs):]
        level = _parents(pairs, root and len(level) == 2) + level[2 * len(pairs):]
        width *= 2
    if proofs:
        out.extend(proofs[0])
    return level[0]


def _subtree_span(buf, off: int, size: int, counter: int, root: bool, out: bytearray | None) -> bytes:
    if (type(off) is not int or off < 0 or type(size) is not int or size < 0
            or type(counter) is not int or counter < 0 or counter + max(0, size - 1) // 1024 >= 1 << 64
            or type(root) is not bool):
        raise ValueError("invalid subtree span")
    if type(buf) is bytes:
        if off + size > len(buf):
            raise ValueError("invalid subtree span")
        return _hash_span(buf, off, size, counter, root, out)
    with memoryview(buf) as view:
        if off + size > view.nbytes:
            raise ValueError("invalid subtree span")
        # A read-only view can still alias a mutable exporter. Keep the zero-copy
        # path for immutable bytes and take one snapshot before building any pairs.
        if view.c_contiguous:
            with view.cast("B") as raw:
                if type(view.obj) is bytes:
                    return _hash_span(raw, off, size, counter, root, out)
                snapshot = raw[off:off + size].tobytes()
        else:
            snapshot = view.tobytes()[off:off + size]
    return _hash_span(snapshot, 0, size, counter, root, out)


def _subtree(data: memoryview, counter: int, root: bool, out: bytearray | None = None) -> bytes:
    if type(data) is bytes:
        return _subtree_span(data, 0, len(data), counter, root, out)
    with memoryview(data) as view:
        return _subtree_span(view, 0, view.nbytes, counter, root, out)


def _short_hashes(messages):
    """One batch of equal-length, single-chunk Merkle messages."""
    if type(messages) is not tuple:
        messages = tuple(islice(messages, _BATCH + 1))
    lanes = _lanes(len(messages))
    _, cv, _, layout = lanes
    if type(messages[0]) is not bytes:
        raise ValueError("invalid single-chunk batch")
    size = len(messages[0])
    if size > 1024 or any(type(m) is not bytes or len(m) != size for m in messages):
        raise ValueError("invalid single-chunk batch")
    for pos in range(0, max(1, size), 64):
        flags = _START if pos == 0 else 0
        if size - pos <= 64:
            flags |= _END | _ROOT
        rows = (_BLOCK.unpack(m[pos:pos + 64].ljust(64, b"\0")) for m in messages)
        cv = _compress_packed(cv, _columns(rows, layout), 0, 0, min(64, size - pos), flags, lanes)
    return _digests(cv, layout)


def _merkle_levels(keys, hash_one):
    def hashes(messages):
        if hash_one is not None:
            return list(map(hash_one, messages))
        return [h for batch in batched(messages, _BATCH) for h in _short_hashes(batch)]

    level = hashes(b"csl.merkle.leaf.v1\0" + key for key in keys)
    levels = [level]
    while len(level) > 1:
        children = iter(level)
        parents = hashes(b"csl.merkle.node.v1\0" + a + b for a, b in zip(children, children))
        if len(level) % 2:
            parents.append(level[-1])
        levels.append(parents)
        level = parents
    return levels


def _iblt_hashes(keys):
    # Both 48-byte messages have a word-aligned prefix and the same suffix.
    lanes = _lanes(len(keys))
    unit, iv, _, layout = lanes
    suffix = _columns(map(_WORDS.unpack, keys), layout) + (0,) * 4

    def digest(domain):
        prefix = tuple(unit * word for word in _PREFIX.unpack(domain))
        return _compress_packed(iv, prefix + suffix, 0, 0, 48, _START | _END | _ROOT, lanes)

    # Only the low 64 bits of each checksum are needed.
    lo, hi = (layout.unpack(word.to_bytes(layout.size, "little")) for word in digest(_CHECK_DOMAIN)[:2])
    checks = (a | (b << 32) for a, b in zip(lo, hi))
    return zip(checks, _digests(digest(_MAP_DOMAIN), layout))


def _peel_windows(pending, counts, key_xors, can_batch):
    # Cache only by key. A queued slot can be rewritten before it is read.
    while pending:
        index = pending.popleft()
        if not pending or abs(counts[index]) != 1 or not key_xors[index] or not can_batch():
            yield index, {}
            continue
        window = [index, *islice(pending, _BATCH - 1)]
        keys = dict.fromkeys(key_xors[i].to_bytes(32, "little") for i in window
                             if abs(counts[i]) == 1 and key_xors[i])
        cache = dict(zip(keys, _iblt_hashes(keys)))
        yield index, cache
        for _ in range(len(window) - 1):
            yield pending.popleft(), cache
