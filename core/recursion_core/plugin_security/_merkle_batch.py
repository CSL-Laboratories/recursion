"""Shared RFC 9162 hash primitives and bottom-up inclusion proof construction."""

from __future__ import annotations

from hashlib import sha256

from .errors import Refused


def _leaf_hash(data: bytes) -> bytes:
    return sha256(b"\x00" + data).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right).digest()


def _check_leaves(leaves: object) -> tuple:
    if type(leaves) is not tuple or any(type(item) is not bytes for item in leaves):
        raise Refused("merkle_input_invalid")
    return leaves


def _check_index(index: object, size: int) -> None:
    if type(index) is not int or not 0 <= index < size:
        raise Refused("merkle_input_invalid", "index")


def _path(levels: list[list[bytes]], index: int) -> tuple[bytes, ...]:
    path = []
    for level in levels:
        sibling = index ^ 1
        if sibling < len(level):
            path.append(level[sibling])
        index >>= 1
    return tuple(path)


def inclusion_proofs_batch(
    leaves: tuple[bytes, ...], indices: tuple[int, ...],
) -> tuple[bytes, tuple[tuple[bytes, ...], ...]]:
    """Return (root, paths) for a tuple of indices, preserving order and duplicates.

    Each path is in leaf-to-root order. An empty tree accepts only an empty query.
    Building the levels once costs O(N) space and O(N + Q log N) time including
    the Q path lookups.
    """
    _check_leaves(leaves)
    if type(indices) is not tuple:
        raise Refused("merkle_input_invalid", "indices")
    for index in indices:
        _check_index(index, len(leaves))
    if not leaves:
        return sha256(b"").digest(), ()

    levels = []
    level = list(map(_leaf_hash, leaves))
    while len(level) > 1:
        levels.append(level)
        parents = [_node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) & 1:
            # The unpaired node rises unchanged and contributes no sibling at this level.
            parents.append(level[-1])
        level = parents
    return level[0], tuple(_path(levels, index) for index in indices)
