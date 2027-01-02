"""Independent Python references for the Wave 3 native bindings."""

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


def _tbw1_digest(value):
    nd = _dispatch()
    data = nd._bytes(value, 32, "E_TBW1_ARGS")
    nd._require(len(data) == 32, "E_TBW1_ARGS")
    return data


def _tbw1_encode_lz4_frame(canonical_json, prev_digest):
    from recursion_core.events import turn_codec as C

    nd = _dispatch()
    data = _buffer(canonical_json, _FRAME)
    nd._require(data, "E_TBW1_ARGS")
    prev = _tbw1_digest(prev_digest)
    body = nd._compress(data, max_out=_FRAME)
    frame = C._HEADER.pack(C.MAGIC, C.CODEC_LZ4, len(data), C.zlib.crc32(data), prev) + body
    return frame, sha256(frame).digest()


def _tbw1_record(C, data, genesis):
    nd = _dispatch()
    nd._require(not nd.re.search(rb"[^ -~]", data), "E_TBW1_CANONICAL")
    # Skip escaped quotes and backslashes. A digit in a timestamp or string
    # never starts a floating-point literal.
    quoted = over_limit = False
    depth = 0
    for match in nd.re.finditer(rb'\\(?:u[0-9a-fA-F]{4}|.)|"|[{}\[\]]|[0-9]+[.eE]?', data):
        token = match[0]
        if token == b'"':
            quoted = not quoted
        elif quoted:
            if len(token) == 6 and token.startswith(b"\\u"):
                return None
        elif token in (b"{", b"["):
            depth += 1
            over_limit |= depth > C.MAX_DEPTH + 2
        elif token in (b"}", b"]"):
            depth = max(0, depth - 1)
        elif token[:1].isdigit():
            if token[-1:] in (b".", b"e", b"E"):
                return None
            if len(token) >= 19 and not token.startswith(b"0"):
                negative = data[match.start() - 1:match.start()] == b"-"
                over_limit |= len(token) > 19 or int(token) > C.MAX_SEQ + negative
    nd._require(not over_limit, "E_TBW1_SCHEMA")
    try:
        record = C._strict_loads(data)
        nd._require(C.canonical(record) == data, "E_TBW1_CANONICAL")
    except (ValueError, RecursionError):
        raise nd.NativeDispatchError("E_TBW1_CANONICAL") from None
    try:
        C.validate_record(record)
    except C.TurnFrameError:
        raise nd.NativeDispatchError("E_TBW1_SCHEMA") from None
    nd._require((record["seq"] == 1) == genesis, "E_TBW1_GENESIS")
    return record["seq"], record["turn_id"], data


def _tbw1_verify_lz4_chain_batch(frames, expected_digests, genesis_prev):
    from recursion_core.events import turn_codec as C

    nd = _dispatch()
    prev = _tbw1_digest(genesis_prev)
    frames, digests = nd._batch_items(frames), nd._batch_items(expected_digests)
    nd._require(len(frames) == len(digests), "E_TBW1_ARGS")
    result, left = [], _MAX_OUTPUT
    for frame, digest in zip(frames, digests):
        try:
            frame = _buffer(frame, _FRAME + C.HEADER_SIZE)
        except nd.NativeDispatchError as exc:
            if exc.code == "E_ALLOC_BOUND":
                return None
            raise
        digest = _tbw1_digest(digest)
        nd._require(len(frame) >= C.HEADER_SIZE, "E_TBW1_TRUNCATED")
        magic, codec, length, crc, predecessor = C._HEADER.unpack_from(frame)
        nd._require(magic == C.MAGIC, "E_TBW1_MAGIC")
        if codec == C.CODEC_ZLIB:
            return None
        nd._require(codec == C.CODEC_LZ4, "E_TBW1_ARGS")
        if length > _FRAME:
            return None
        nd._require(predecessor == prev, "E_TBW1_PREV")
        nd._require(sha256(frame).digest() == digest, "E_TBW1_DIGEST")
        left -= length
        nd._require(left >= 0, "E_BATCH_BOUND")
        data = nd._decompress(frame[C.HEADER_SIZE:], expected_len=length)
        nd._require(C.zlib.crc32(data) == crc, "E_TBW1_CRC")
        record = _tbw1_record(C, data, prev == C.GENESIS)
        if record is None:
            return None
        result.append(record)
        prev = digest
    return result


OPS = {
    "tbw1_encode_lz4_frame": _tbw1_encode_lz4_frame,
    "tbw1_verify_lz4_chain_batch": _tbw1_verify_lz4_chain_batch,
    "wal_scan_frames": _wal_scan_frames,
    "sha256_batch": _sha256_batch,
    "vfs_tree_digest": _vfs_tree_digest,
}
