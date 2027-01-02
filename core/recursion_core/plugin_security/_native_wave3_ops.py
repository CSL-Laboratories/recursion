"""Python references for the WAL, SHA-256 batch and tree digest bindings."""

from hashlib import sha256
from struct import unpack_from

from ._native_pure_ops import _dispatch, _FRAME, _MAX_OUTPUT


def _flag(value):
    if type(value) is not bool:
        raise TypeError("expected a bool")


def _buffer(data, cap):
    nd = _dispatch()
    if type(data) is bytes:
        nd._require(len(data) <= cap, "E_ALLOC_BOUND")
        return data
    return nd._bytes(data, cap)


def _wal_scan_frames(raw, page_size, big_endian, salt1, salt2, start_offset, s0, s1):
    from recursion_core.workspace._dwpd import wal_checksum

    _flag(big_endian)
    nd = _dispatch()
    for value in (page_size, salt1, salt2, s0, s1):
        nd._require(type(value) is int and 0 <= value < 1 << 32, "E_WAL_ARGS")
    nd._require(type(start_offset) is int and 0 <= start_offset < 1 << 64, "E_WAL_ARGS")
    data = memoryview(_buffer(raw, 64 * _FRAME))
    stride = 24 + page_size
    nd._require(512 <= page_size <= 65536 and not page_size & (page_size - 1)
                and 32 <= start_offset <= len(data) and (start_offset - 32) % stride == 0, "E_WAL_ARGS")
    committed, pending, checksums, hashes = [], [], [], []
    mx_page = 0
    offsets = range(start_offset, len(data) - stride + 1, stride)
    for off in offsets:
        pgno, db_size, a, b, c0, c1 = unpack_from(">6I", data, off)
        if not pgno or a != salt1 or b != salt2:
            break
        s0, s1 = wal_checksum(data[off:off + 8], s0, s1, big_endian=big_endian)
        s0, s1 = wal_checksum(data[off + 24:off + stride], s0, s1, big_endian=big_endian)
        if (s0, s1) != (c0, c1):
            break
        checksums.append((s0, s1))
        pending.append(pgno)
        if db_size:
            committed.extend(pending)
            pending.clear()
            mx_page = db_size
    # Match slots independently of the verified prefix, retaining absolute indices.
    for slot, off in enumerate(offsets, 1 + (start_offset - 32) // stride):
        if unpack_from(">2I", data, off + 8) == (salt1, salt2):
            hashes.append((slot, sha256(data[off:off + stride]).hexdigest()[:16]))
    return committed, checksums, mx_page, hashes


def _sha256_batch(items, *, hex=False):
    _flag(hex)
    nd = _dispatch()
    items = nd._batch_items(items)
    nd._require(len(items) * (64 if hex else 32) <= _MAX_OUTPUT, "E_BATCH_BOUND")
    hashes = (sha256(_buffer(item, _FRAME + 64)) for item in items)
    return [h.hexdigest() if hex else h.digest() for h in hashes]


def _vfs_tree_digest(tag, paths, digests, sizes, modes=None, *, already_sorted=False):
    _flag(already_sorted)
    nd = _dispatch()
    tag = _buffer(tag, 4096)
    paths, digests, sizes = map(nd._batch_items, (paths, digests, sizes))
    if modes is not None:
        modes = nd._batch_items(modes)
    n = len(paths)
    nd._require(len(digests) == len(sizes) == n and (modes is None or len(modes) == n), "E_WAL_ARGS")
    for i in range(n):
        for text in (paths[i], digests[i]):
            nd._require(type(text) is str and text.isascii(), "E_VFS_ASCII")
        for value in ((sizes[i],) if modes is None else (sizes[i], modes[i])):
            nd._require(type(value) is int and 0 <= value < 1 << 64, "E_VFS_INT")
    order = range(n) if already_sorted else sorted(range(n), key=paths.__getitem__)
    digest = sha256(tag)
    for i in order:
        record = f"{paths[i]}\0{digests[i]}\0{sizes[i]}"
        if modes is not None:
            record += f"\0{modes[i]}"
        digest.update((record + "\n").encode("ascii"))
    return digest.hexdigest()


OPS = {
    "wal_scan_frames": _wal_scan_frames,
    "sha256_batch": _sha256_batch,
    "vfs_tree_digest": _vfs_tree_digest,
}
