"""RFC 9162 proof walks over validated leaves and digests.

The caller checks bounds, supplies the tree and hash operations, and compares the
reconstructed roots to the authenticated ones. An impossible path yields None.
"""

from __future__ import annotations


def _is_digest(value: object) -> bool:
    return type(value) is bytes and len(value) == 32


def _split(start: int, stop: int) -> int:
    """The end of the left subtree: the largest power of two strictly below the range length."""
    return start + (1 << ((stop - start - 1).bit_length() - 1))


def inclusion_path(leaves: tuple, index: int, split, tree) -> tuple[bytes, ...]:
    start, stop = 0, len(leaves)
    path = []
    while stop - start > 1:
        mid = split(start, stop)
        if index < mid:
            path.append(tree(leaves, mid, stop))
            stop = mid
        else:
            path.append(tree(leaves, start, mid))
            start = mid
    return tuple(reversed(path))


def inclusion_root(node: bytes, index: int, size: int, path: tuple, node_hash) -> bytes | None:
    fn, sn = index, size - 1
    for sibling in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            node = node_hash(sibling, node)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            node = node_hash(node, sibling)
        fn >>= 1
        sn >>= 1
    return node if sn == 0 else None


def consistency_roots(first: int, second: int, first_root: bytes, path: tuple,
                      node_hash) -> tuple[bytes, bytes] | None:
    nodes = iter(path)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = first_root if first & (first - 1) == 0 else next(nodes)
    for c in nodes:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while fn and not fn & 1:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return (fr, sr) if sn == 0 else None
