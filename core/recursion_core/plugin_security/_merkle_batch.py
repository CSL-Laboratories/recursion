"""Shared RFC 9162 hash primitives and bottom-up inclusion proof construction."""

from __future__ import annotations

from hashlib import sha256

from .errors import Refused


def _leaf_hash(data: bytes) -> bytes:
    if type(data) is not bytes:  # a subclass can answer the join itself and drop the tag
        raise Refused("merkle_input_invalid", "leaf")
    return sha256(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    # The two halves are joined with nothing between them, so only their fixed length says where one ends.
    if type(left) is not bytes or type(right) is not bytes or len(left) != 32 or len(right) != 32:
        raise Refused("merkle_input_invalid", "digest")
    return sha256(b"\x01" + left + right).digest()


def _check_leaves(leaves: object) -> tuple:
    if type(leaves) is not tuple or any(type(item) is not bytes for item in leaves):
        raise Refused("merkle_input_invalid")
    return leaves


def _check_index(index: object, size: int) -> None:
    if type(index) is not int or type(size) is not int or not 0 <= index < size:
        raise Refused("merkle_input_invalid", "index")


class _Tree:
    """Build levels only from checked leaves, never from caller-supplied lists of digests."""

    __slots__ = ("size", "levels", "root")

    def __init__(self, leaves: tuple[bytes, ...]):
        self.size = len(leaves)
        levels = []
        level = list(map(_leaf_hash, leaves))
        while len(level) > 1:
            parents = [_node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
            if len(level) & 1:
                # The unpaired node rises unchanged. Pad only the lookup table
                # so every validated index has a sibling slot on every level.
                parents.append(level[-1])
                level.append(None)
            levels.append(tuple(level))
            level = parents
        self.levels = tuple(levels)
        self.root = level[0] if level else sha256(b"").digest()


def _path(tree: _Tree, index: int) -> tuple[bytes, ...]:
    if type(tree) is not _Tree:
        raise Refused("merkle_input_invalid")
    _check_index(index, tree.size)
    path = []
    for level in tree.levels:
        sibling = level[index ^ 1]
        if sibling is not None:
            path.append(sibling)
        index >>= 1
    return tuple(path)


def inclusion_proofs_batch(
    leaves: tuple[bytes, ...], indices: tuple[int, ...],
) -> tuple[bytes, tuple[tuple[bytes, ...], ...]]:
    """Return (root, paths) for a tuple of indices, preserving order and duplicates.

    Each path is in leaf-to-root order. An empty tree accepts only an empty query.
    Building the levels once costs O(N) space and O(N + Q log N) time including
    the Q path lookups. An index asked again shares the one path built for it, so
    repeats cost one reference each, never another path.
    """
    _check_leaves(leaves)
    if type(indices) is not tuple:
        raise Refused("merkle_input_invalid", "indices")
    for index in indices:
        _check_index(index, len(leaves))
    tree = _Tree(leaves)
    paths = {index: _path(tree, index) for index in set(indices)}
    return tree.root, tuple(paths[index] for index in indices)
