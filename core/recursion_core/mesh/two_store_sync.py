"""Verified immutable transfers, inventory reconciliation and mutable mesh state."""
from __future__ import annotations

import hashlib, importlib.util, json, os, re, struct, sys, threading
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from copy import deepcopy
from dataclasses import dataclass
from functools import wraps
from typing import NamedTuple, Never

from . import E_BAO_CHUNK_VERIFY, E_BAO_OUTBOARD_RATIO, E_IBLT_DECODE_POISON, E_IBLT_SPEEDUP, E_MESH_BANNED_CRYPTO, E_MESH_CHAR_CRDT_BANNED, E_MESH_PCS_UNAVAILABLE, E_MESH_STORE2_UNAVAILABLE, MeshError

BAO_GROUP_BYTES, IBLT_HASH_COUNT, MAX_IBLT_SYMBOLS, _ZERO = 16384, 3, 65_536, bytes(32)


def probe_store_engines() -> dict[str, bool]:
    return {name: importlib.util.find_spec(name) is not None for name in ("blake3", "automerge")}


def _emit(sink, event: str, code: str = "", **fields) -> None:
    if sink is not None: (sink if callable(sink) else sink.append)({"event": event, "code": code, "ok": not code, **fields})


def _reject(sink, code: str, detail: str) -> Never:
    _emit(sink, code[2:].lower(), code, detail=detail); raise MeshError(code, detail)


# The BLAKE3 hash mode needs only the first eight output words.
_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_IV0, _IV1, _IV2, _IV3 = _IV[:4]
_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_MASK, _WORDS = 0xFFFFFFFF, struct.Struct("<8I")
_BLOCK_STRUCT, _U3Q_STRUCT = struct.Struct("<16I"), struct.Struct("<3Q")
_U16, _U16_FROM, _PACK8, _U3Q = _BLOCK_STRUCT.unpack, _BLOCK_STRUCT.unpack_from, _WORDS.pack, _U3Q_STRUCT.unpack_from
_START, _END, _PARENT, _ROOT, _ZERO64 = 1, 2, 4, 8, bytes(64)


def _compress_words(cv, m, c_lo: int, c_hi: int, blen: int, flags: int):
    v0, v1, v2, v3, v4, v5, v6, v7 = cv
    v8, v9, v10, v11, v12, v13, v14, v15 = _IV0, _IV1, _IV2, _IV3, c_lo, c_hi, blen, flags
    m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15 = m
    for r in range(7):
        v0 = (v0 + v4 + m0) & 0xFFFFFFFF; t = v12 ^ v0; v12 = (t >> 16) | ((t & 0xFFFF) << 16); v8 = (v8 + v12) & 0xFFFFFFFF; t = v4 ^ v8; v4 = (t >> 12) | ((t & 0xFFF) << 20); v0 = (v0 + v4 + m1) & 0xFFFFFFFF; t = v12 ^ v0; v12 = (t >> 8) | ((t & 0xFF) << 24); v8 = (v8 + v12) & 0xFFFFFFFF; t = v4 ^ v8; v4 = (t >> 7) | ((t & 0x7F) << 25)
        v1 = (v1 + v5 + m2) & 0xFFFFFFFF; t = v13 ^ v1; v13 = (t >> 16) | ((t & 0xFFFF) << 16); v9 = (v9 + v13) & 0xFFFFFFFF; t = v5 ^ v9; v5 = (t >> 12) | ((t & 0xFFF) << 20); v1 = (v1 + v5 + m3) & 0xFFFFFFFF; t = v13 ^ v1; v13 = (t >> 8) | ((t & 0xFF) << 24); v9 = (v9 + v13) & 0xFFFFFFFF; t = v5 ^ v9; v5 = (t >> 7) | ((t & 0x7F) << 25)
        v2 = (v2 + v6 + m4) & 0xFFFFFFFF; t = v14 ^ v2; v14 = (t >> 16) | ((t & 0xFFFF) << 16); v10 = (v10 + v14) & 0xFFFFFFFF; t = v6 ^ v10; v6 = (t >> 12) | ((t & 0xFFF) << 20); v2 = (v2 + v6 + m5) & 0xFFFFFFFF; t = v14 ^ v2; v14 = (t >> 8) | ((t & 0xFF) << 24); v10 = (v10 + v14) & 0xFFFFFFFF; t = v6 ^ v10; v6 = (t >> 7) | ((t & 0x7F) << 25)
        v3 = (v3 + v7 + m6) & 0xFFFFFFFF; t = v15 ^ v3; v15 = (t >> 16) | ((t & 0xFFFF) << 16); v11 = (v11 + v15) & 0xFFFFFFFF; t = v7 ^ v11; v7 = (t >> 12) | ((t & 0xFFF) << 20); v3 = (v3 + v7 + m7) & 0xFFFFFFFF; t = v15 ^ v3; v15 = (t >> 8) | ((t & 0xFF) << 24); v11 = (v11 + v15) & 0xFFFFFFFF; t = v7 ^ v11; v7 = (t >> 7) | ((t & 0x7F) << 25)
        v0 = (v0 + v5 + m8) & 0xFFFFFFFF; t = v15 ^ v0; v15 = (t >> 16) | ((t & 0xFFFF) << 16); v10 = (v10 + v15) & 0xFFFFFFFF; t = v5 ^ v10; v5 = (t >> 12) | ((t & 0xFFF) << 20); v0 = (v0 + v5 + m9) & 0xFFFFFFFF; t = v15 ^ v0; v15 = (t >> 8) | ((t & 0xFF) << 24); v10 = (v10 + v15) & 0xFFFFFFFF; t = v5 ^ v10; v5 = (t >> 7) | ((t & 0x7F) << 25)
        v1 = (v1 + v6 + m10) & 0xFFFFFFFF; t = v12 ^ v1; v12 = (t >> 16) | ((t & 0xFFFF) << 16); v11 = (v11 + v12) & 0xFFFFFFFF; t = v6 ^ v11; v6 = (t >> 12) | ((t & 0xFFF) << 20); v1 = (v1 + v6 + m11) & 0xFFFFFFFF; t = v12 ^ v1; v12 = (t >> 8) | ((t & 0xFF) << 24); v11 = (v11 + v12) & 0xFFFFFFFF; t = v6 ^ v11; v6 = (t >> 7) | ((t & 0x7F) << 25)
        v2 = (v2 + v7 + m12) & 0xFFFFFFFF; t = v13 ^ v2; v13 = (t >> 16) | ((t & 0xFFFF) << 16); v8 = (v8 + v13) & 0xFFFFFFFF; t = v7 ^ v8; v7 = (t >> 12) | ((t & 0xFFF) << 20); v2 = (v2 + v7 + m13) & 0xFFFFFFFF; t = v13 ^ v2; v13 = (t >> 8) | ((t & 0xFF) << 24); v8 = (v8 + v13) & 0xFFFFFFFF; t = v7 ^ v8; v7 = (t >> 7) | ((t & 0x7F) << 25)
        v3 = (v3 + v4 + m14) & 0xFFFFFFFF; t = v14 ^ v3; v14 = (t >> 16) | ((t & 0xFFFF) << 16); v9 = (v9 + v14) & 0xFFFFFFFF; t = v4 ^ v9; v4 = (t >> 12) | ((t & 0xFFF) << 20); v3 = (v3 + v4 + m15) & 0xFFFFFFFF; t = v14 ^ v3; v14 = (t >> 8) | ((t & 0xFF) << 24); v9 = (v9 + v14) & 0xFFFFFFFF; t = v4 ^ v9; v4 = (t >> 7) | ((t & 0x7F) << 25)
        if r < 6: m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15 = m2, m6, m3, m10, m7, m0, m4, m13, m1, m11, m12, m5, m9, m14, m15, m8
    return (v0 ^ v8, v1 ^ v9, v2 ^ v10, v3 ^ v11, v4 ^ v12, v5 ^ v13, v6 ^ v14, v7 ^ v15)


def _compress(cv, block: bytes, counter: int, flags: int):
    return _compress_words(cv, _U16(block if len(block) == 64 else block.ljust(64, b"\0")), counter & _MASK, counter >> 32, len(block), flags)


def _parent_cv(pair: bytes, root: bool) -> bytes: return _PACK8(*_compress_words(_IV, _U16(pair), 0, 0, 64, _PARENT | (_ROOT if root else 0)))


def _split(size: int) -> int: return 1 << ((size - 1).bit_length() - 1)  # largest power of 2 < size


def _subtree_span(buf, off: int, size: int, counter: int, root: bool, out: bytearray | None) -> bytes:
    if size > 1024:
        cut = 1 << ((size - 1).bit_length() - 1)
        # Reserve the parent's slot before descending to get pre-order pairs.
        record = out is not None and size > BAO_GROUP_BYTES
        if record: slot = len(out); out.extend(_ZERO64)
        pair = _subtree_span(buf, off, cut, counter, False, out) + _subtree_span(buf, off + cut, size - cut, counter + (cut >> 10), False, out)
        if record: out[slot:slot + 64] = pair
        return _PACK8(*_compress_words(_IV, _U16(pair), 0, 0, 64, _PARENT | (_ROOT if root else 0)))
    cv, c_lo, c_hi = _IV, counter & _MASK, counter >> 32
    full = (size - 1) & ~63 if size else 0
    for pos in range(off, off + full, 64):
        cv = _compress_words(cv, _U16_FROM(buf, pos), c_lo, c_hi, 64, _START if pos == off else 0)
    tail_off, tail_len = off + full, size - full
    words = _U16_FROM(buf, tail_off) if tail_len == 64 else _U16(bytes(buf[tail_off:off + size]).ljust(64, b"\0"))
    cv = _compress_words(cv, words, c_lo, c_hi, tail_len, (_START if full == 0 else 0) | _END | (_ROOT if root else 0))
    return _PACK8(*cv)


def _subtree(data: memoryview, counter: int, root: bool, out: bytearray | None = None) -> bytes:
    if type(data) is not bytes and not (isinstance(data, memoryview) and data.c_contiguous and data.itemsize == 1 and data.ndim == 1):
        with memoryview(data) as view: data = view.tobytes()
    return _subtree_span(data, 0, len(data), counter, root, out)


_HASH_CACHE: tuple[object, ...] = ()
_ENV_FAST = (os.environ, os.environ._data, os.environ.encodekey("RECURSION_NATIVE"), os.environ.encodekey("RECURSION_NATIVE_SHADOW")) if hasattr(os.environ, "_data") and callable(getattr(os.environ, "encodekey", None)) else None


def _hash_engine(probe, enabled: bool, pid: int) -> Callable[[bytes], bytes]:
    global _HASH_CACHE
    mods, env, ef = sys.modules, os.environ, _ENV_FAST
    if (nd := mods.get("recursion_core.plugin_security._native_dispatch")) is None:
        from recursion_core.plugin_security import _native_dispatch as nd
    nat, miss = nd._native, nd._MISSING; fast = ef is not None and env is ef[0] and nat.SWITCH == "RECURSION_NATIVE"
    raw, shadow = (ef[1].get(ef[2]), ef[1].get(ef[3])) if fast else (env.get(nat.SWITCH), env.get("RECURSION_NATIVE_SHADOW"))
    p, tag = (nat.probe, None) if probe is None else (probe, bool(enabled))
    gil = getattr(sys, "_is_gil_enabled", None); gil_on = None if gil is None else gil()
    m_nat, m_b3, nd_c, ft_b, gil_r, sh_d = mods.get(nat.MODULE, miss), mods.get("blake3", miss), nd._CACHE, nat.free_threaded_build, nd._GIL_REENABLED, nd._SHADOW_DISABLED
    if (len(c := _HASH_CACHE) == 14 and c[0] == pid and c[1] == raw and c[2] == shadow and c[3] is p and c[4] is tag and c[5] is m_nat
            and c[6] is m_b3 and c[7] is nd_c and c[8] is ft_b and c[9] is gil_r and c[10] is sh_d and c[11] == gil_on and (c[12] is None or not nd._poisoned(c[12]))): return c[13]
    raw_str = None if raw is None else os.fsdecode(raw)
    norm = raw_str.strip() if raw_str else ""
    mode, via = (norm if norm in ("0", "1") else "auto"), (probe is None or probe is nat.probe)
    if probe is None: enabled = mode != "0"
    engine = fn = None; c_snap, b3_used = nd_c, False
    if enabled and via:
        engine = nd._probe_for(mode, raw_str); c_snap = nd._CACHE
        if engine is None:
            if mode == "1": raise nd.NativeDispatchError("E_NATIVE_REQUIRED", "blake3_hash")
        elif (fn := getattr(engine, "blake3_hash", None)) is None:
            if mode == "1" and nd._is_lockstep_module(engine): raise nd.NativeDispatchError(nd.E_NATIVE_UNAVAILABLE, "blake3_hash")
        elif c_snap[3] is not engine: return fn
    elif enabled:
        engine = nd._admit_probed(p())
        fn = engine.blake3_hash if callable(getattr(engine, "blake3_hash", None)) else None
    if fn is None:
        try: from blake3 import blake3; b3_used, fn = True, lambda data: blake3(data).digest()
        except ImportError as exc:
            if via and enabled and mode == "1": raise nd.NativeDispatchError("E_NATIVE_REQUIRED", "BLAKE3 unavailable") from exc
            fn = lambda data: _subtree(memoryview(data), 0, True)
    cur_env = (ef[1].get(ef[2]), ef[1].get(ef[3])) if fast else (env.get(nat.SWITCH), env.get("RECURSION_NATIVE_SHADOW"))
    m_nat_post, m_b3_post = mods.get(nat.MODULE, miss), mods.get("blake3", miss)
    if (cur_env == (raw, shadow) and nd._CACHE is c_snap and nat.free_threaded_build is ft_b and nd._GIL_REENABLED is gil_r
            and nd._SHADOW_DISABLED is sh_d and (None if gil is None else gil()) == gil_on
            and (m_nat_post is m_nat or (m_nat is miss and m_nat_post is engine)) and (m_b3_post is m_b3 or (m_b3 is miss and b3_used))
            and (not (via and enabled) or (c_snap[1] is p and c_snap[0] == (pid, raw_str, id(p), id(m_nat_post), gil_r, sh_d) and c_snap[3] is engine))):
        _HASH_CACHE = (pid, raw, shadow, p, tag, m_nat_post, m_b3_post, c_snap, ft_b, gil_r, sh_d, gil_on, engine, fn)
    return fn


def _blake3_hash(data: bytes) -> bytes: return _hash_engine(None, True, os.getpid())(data)


def _u64(*values): return all(type(v) is int and 0 <= v < 1 << 64 for v in values)


def _key(k, sink=None):
    if type(k) is not bytes or len(k) != 32: _reject(sink, E_IBLT_DECODE_POISON, "invalid inventory key")
    return k


def expected_outboard_bytes(payload_len: int) -> int:
    if not _u64(payload_len): raise MeshError(E_BAO_OUTBOARD_RATIO, "invalid payload size")
    return 0 if payload_len <= BAO_GROUP_BYTES else 64 * ((payload_len - 1) // BAO_GROUP_BYTES)


def check_outboard_ratio(payload_bytes: int, outboard_bytes: int, *, plane_b_sink=None) -> None:
    if not _u64(payload_bytes, outboard_bytes) or outboard_bytes * BAO_GROUP_BYTES > 64 * payload_bytes:
        _reject(plane_b_sink, E_BAO_OUTBOARD_RATIO, "outboard size exceeds budget")


def bao_chunk_group_cv(data: bytes, group_index: int = 0, *, is_root: bool = False) -> bytes:
    # Hash one group with its absolute file chunk counter.
    if type(data) is bytes:
        if len(data) > BAO_GROUP_BYTES or not _u64(group_index) or group_index >= 1 << 50 or (is_root and group_index): raise ValueError("invalid Bao group")
        return _subtree(data, group_index * (BAO_GROUP_BYTES // 1024), is_root)
    with memoryview(data) as view:
        if view.nbytes > BAO_GROUP_BYTES or not _u64(group_index) or group_index >= 1 << 50 or (is_root and group_index): raise ValueError("invalid Bao group")
        return _subtree(view, group_index * (BAO_GROUP_BYTES // 1024), is_root)


class BaoOutboard(NamedTuple):
    root: bytes
    outboard: bytes


def bao_create_outboard(data: bytes) -> BaoOutboard:
    pairs = bytearray()
    return BaoOutboard(_subtree(memoryview(data), 0, True, pairs), bytes(pairs))


def _bounds(root, total_len, start, end, sink):
    if (type(root) is not bytes or len(root) != 32 or not _u64(total_len, start, end)
            or not start <= end <= total_len or (not total_len and root != _blake3_hash(b""))):
        _reject(sink, E_BAO_CHUNK_VERIFY, "invalid root or byte range")
    # Partial groups include a proof down to the requested 1 KiB chunks.
    return start // 1024 * 1024, (end + 1023) // 1024 * 1024


def _nodes(pos: int, size: int, slot: int, lo: int, hi: int):
    # Pre-order traversal. Only pairs above the group level have outboard slots.
    if pos >= hi or pos + size <= lo:
        return
    parent = size > BAO_GROUP_BYTES or pos < lo or pos + size > hi
    yield pos, size, slot, parent
    if parent:
        left = _split(size)
        yield from _nodes(pos, left, slot + 64, lo, hi)
        right_slot = slot + 64 + expected_outboard_bytes(left)
        yield from _nodes(pos + left, size - left, right_slot, lo, hi)


def bao_encode_range(payload: bytes, root: bytes, outboard: bytes, start: int, end: int, *, plane_b_sink=None) -> bytes:
    # Encode [start, end) as pre-order pairs and leaves without a size prefix.
    total = len(payload)
    lo, hi = _bounds(root, total, start, end, plane_b_sink)
    check_outboard_ratio(total, len(outboard), plane_b_sink=plane_b_sink)
    if len(outboard) != expected_outboard_bytes(total): _reject(plane_b_sink, E_BAO_CHUNK_VERIFY, "invalid outboard length")
    if start == end: return b""
    encoded, view = bytearray(), memoryview(payload)
    for pos, size, slot, parent in _nodes(0, total, 0, lo, hi):
        if not parent:
            encoded.extend(view[pos:pos + size])
        elif size > BAO_GROUP_BYTES:
            encoded.extend(outboard[slot:slot + 64])
        else:
            mid = pos + _split(size)
            encoded.extend(_subtree(view[pos:mid], pos // 1024, False))
            encoded.extend(_subtree(view[mid:pos + size], mid // 1024, False))
    for _ in bao_stream_verified(root, total, encoded, start, end, plane_b_sink=plane_b_sink):
        pass
    return bytes(encoded)


def bao_stream_verified(root: bytes, total_len: int, encoded: bytes, start: int, end: int, *, plane_b_sink=None) -> Iterator[bytes]:
    # Authenticate pairs top down. Buffer partial leaves until the group is verified.
    def reject(detail: str) -> Never:
        _reject(plane_b_sink, E_BAO_CHUNK_VERIFY, detail)

    lo, hi = _bounds(root, total_len, start, end, plane_b_sink)
    if not isinstance(encoded, (bytes, bytearray)) or (start == end and encoded): reject("invalid encoding")
    if start == end: return
    expected, cursor, group, is_bytes = {0: root}, 0, bytearray(), type(encoded) is bytes
    for pos, size, _, parent in _nodes(0, total_len, 0, lo, hi):
        width = 64 if parent else size
        block = encoded[cursor:cursor + width] if is_bytes else bytes(encoded[cursor:cursor + width])
        cursor += width
        if len(block) != width: reject("truncated Bao encoding")
        is_root = size == total_len
        if parent:
            if _parent_cv(block, is_root) != expected.pop(pos): reject("parent pair mismatch")
            expected[pos], expected[pos + _split(size)] = block[:32], block[32:]
        else:
            if _subtree_span(block, 0, width, pos >> 10, is_root, None) != expected.pop(pos): reject("chunk group mismatch")
            group.extend(block[max(0, start - pos):end - pos])
            if (pos + size) % BAO_GROUP_BYTES == 0 or pos + size >= end:
                yield bytes(group)
                group.clear()
    if cursor != len(encoded): reject("trailing Bao bytes")


def bao_verify_range(root: bytes, total_len: int, encoded: bytes, start: int, end: int, *, plane_b_sink=None) -> bytes:
    return b"".join(bao_stream_verified(root, total_len, encoded, start, end, plane_b_sink=plane_b_sink))


def iblt_key_checksum(key: bytes) -> int: return int.from_bytes(_blake3_hash(b"csl.iblt.chk.v1\x00" + _key(key))[:8], "little")


def iblt_cell_indices(key: bytes, symbol_count: int) -> tuple[int, ...]:
    # Mirror the Rust mapper. Encoding and decoding require at least three cells.
    if not _u64(symbol_count):
        raise MeshError(E_IBLT_DECODE_POISON, "invalid symbol count")
    digest = _blake3_hash(b"csl.iblt.map.v1\x00" + _key(key))
    indices, counter = [], 0
    for word in _U3Q(digest)[:symbol_count]:
        index = word % symbol_count
        while index in indices:
            if counter == 0xFFFFFFFF:
                raise MeshError(E_IBLT_DECODE_POISON, "mapping retry overflow")
            counter += 1
            retry = _blake3_hash(digest + counter.to_bytes(4, "little"))
            index = int.from_bytes(retry[:8], "little") % symbol_count
        indices.append(index)
    return tuple(indices)


@dataclass(frozen=True)
class IbltCell:
    count: int = 0
    key_xor: bytes = _ZERO
    hash_xor: int = 0

    def add(self, count: int, key: bytes, checksum: int) -> IbltCell:
        return IbltCell(self.count + count, (int.from_bytes(_key(self.key_xor), "little") ^ int.from_bytes(_key(key), "little")).to_bytes(32, "little"), self.hash_xor ^ checksum)


@dataclass(frozen=True)
class IbltSketch:
    cells: tuple[IbltCell, ...]

    @property
    def symbol_count(self) -> int: return len(self.cells)


@dataclass(frozen=True)
class IbltDiff:
    local_only: tuple[bytes, ...]
    peer_only: tuple[bytes, ...]


def _bounded_sketch(fn):
    @wraps(fn)
    def guarded(*args, **kwargs):
        try: return fn(*args, **kwargs)
        except MemoryError: _reject(kwargs.get("plane_b_sink"), E_IBLT_DECODE_POISON, "sketch allocation failed")
    return guarded


@_bounded_sketch
def iblt_encode(keys: Sequence[bytes], symbol_count: int = 24, *, plane_b_sink=None) -> IbltSketch:
    if not _u64(symbol_count) or not IBLT_HASH_COUNT <= symbol_count <= MAX_IBLT_SYMBOLS:
        _reject(plane_b_sink, E_IBLT_DECODE_POISON, "invalid symbol count")
    seen, touched = set(), {}
    for key in keys:
        if _key(key, plane_b_sink) in seen:
            _reject(plane_b_sink, E_IBLT_DECODE_POISON, "invalid or repeated inventory key")
        seen.add(key)
        checksum, key_int = iblt_key_checksum(key), int.from_bytes(key, "little")
        for index in iblt_cell_indices(key, symbol_count):
            acc = touched.get(index)
            if acc is None: touched[index] = [1, key_int, checksum]
            else: acc[0] += 1; acc[1] ^= key_int; acc[2] ^= checksum
    if not touched: return IbltSketch((IbltCell(),) * symbol_count)
    cells = [IbltCell()] * symbol_count
    for index, (c, kx, hx) in touched.items():
        cells[index] = IbltCell(c, kx.to_bytes(32, "little"), hx)
    return IbltSketch(tuple(cells))


def _i64(count: int) -> bool: return -(1 << 63) <= count < 1 << 63


@_bounded_sketch
def iblt_decode(local_sketch: IbltSketch, peer_sketch: IbltSketch, *, plane_b_sink=None) -> IbltDiff:
    # Subtract into private cells. Peeling never changes either input sketch.
    def poison(detail: str) -> Never:
        _reject(plane_b_sink, E_IBLT_DECODE_POISON, detail)

    for sketch in (local_sketch, peer_sketch):
        if (not isinstance(sketch, IbltSketch) or not isinstance(sketch.cells, (list, tuple))
                or not IBLT_HASH_COUNT <= sketch.symbol_count <= MAX_IBLT_SYMBOLS):
            poison("invalid sketch size")
        for cell in sketch.cells:
            if (not isinstance(cell, IbltCell) or type(cell.count) is not int or not _i64(cell.count)
                    or type(cell.key_xor) is not bytes or len(cell.key_xor) != 32
                    or not _u64(cell.hash_xor)):
                poison("malformed cell")
    count = local_sketch.symbol_count
    if count != peer_sketch.symbol_count: poison("incompatible sketches")
    counts = [a.count - b.count for a, b in zip(local_sketch.cells, peer_sketch.cells)]
    if any(not _i64(c) for c in counts): poison("cell count overflow")
    key_xors = [int.from_bytes(a.key_xor, "little") ^ int.from_bytes(b.key_xor, "little")
                for a, b in zip(local_sketch.cells, peer_sketch.cells)]
    hash_xors = [a.hash_xor ^ b.hash_xor for a, b in zip(local_sketch.cells, peer_sketch.cells)]
    pending = deque(i for i, c in enumerate(counts) if c == 1 or c == -1)
    seen, local_only, peer_only = set(), [], []
    while pending:
        index = pending.popleft()
        c = counts[index]
        # A net count of one can hide several keys until other slots peel.
        if (c != 1 and c != -1) or not (kx := key_xors[index]): continue
        key, hx = kx.to_bytes(32, "little"), hash_xors[index]
        if iblt_key_checksum(key) != hx: continue
        indices = iblt_cell_indices(key, count)
        if index not in indices or key in seen or len(seen) >= count: poison("misplaced or duplicate key")
        seen.add(key)
        (local_only if c > 0 else peer_only).append(key)
        for i in indices:
            nc = counts[i] - c
            if not _i64(nc): poison("cell count overflow")
            counts[i] = nc; key_xors[i] ^= kx; hash_xors[i] ^= hx
            if nc == 1 or nc == -1: pending.append(i)
    if any(counts) or any(key_xors) or any(hash_xors): poison("nonzero residual")
    return IbltDiff(tuple(sorted(local_only)), tuple(sorted(peer_only)))


class _MerkleTree:
    def __init__(self, keys: Sequence[bytes]):
        self.keys = sorted({_key(k) for k in keys})
        hashes = [_blake3_hash(b"csl.merkle.leaf.v1\x00" + key) for key in self.keys]
        self.levels = [hashes]
        while len(hashes) > 1:
            hashes = [_blake3_hash(b"csl.merkle.node.v1\x00" + hashes[i] + hashes[i + 1])
                      if i + 1 < len(hashes) else hashes[i] for i in range(0, len(hashes), 2)]
            self.levels.append(hashes)
        self.root = hashes[0] if hashes else _blake3_hash(b"csl.merkle.empty.v1\x00")

    def node(self, height: int, index: int) -> bytes | None:
        level = self.levels[min(height, len(self.levels) - 1)]
        return level[index] if index < len(level) else None


def merkle_root_keys(keys: Sequence[bytes]) -> bytes: return _MerkleTree(keys).root


def merkle_walk_diff(local_keys, peer_keys) -> tuple[IbltDiff, bytes, bytes]:
    local, peer = _MerkleTree(local_keys), _MerkleTree(peer_keys)
    stack, left, right = [(max(len(local.levels), len(peer.levels)) - 1, 0)], set(), set()
    while stack:
        height, index = stack.pop()
        if local.node(height, index) == peer.node(height, index):
            continue
        if height:
            stack.extend(((height - 1, 2 * index + 1), (height - 1, 2 * index)))
        else:
            left.update(local.keys[index:index + 1])
            right.update(peer.keys[index:index + 1])
    # A shared key can move to a different leaf after an insertion.
    return IbltDiff(tuple(sorted(left - right)), tuple(sorted(right - left))), local.root, peer.root


@dataclass(frozen=True)
class ReconciliationResult:
    method: str
    diff: IbltDiff
    poison_detected: bool
    local_root: bytes
    peer_root: bytes


def reconcile_inventories(
    local_keys, peer_keys, *, local_sketch=None, peer_sketch=None, symbol_count=24,
    plane_b_sink=None, allow_fallback=True,
) -> ReconciliationResult:
    local, peer = (tuple(_key(k, plane_b_sink) for k in keys) for keys in (local_keys, peer_keys))
    expected = IbltDiff(tuple(sorted(set(local) - set(peer))), tuple(sorted(set(peer) - set(local))))
    try:
        lsk = iblt_encode(local, symbol_count, plane_b_sink=plane_b_sink) if local_sketch is None else local_sketch
        psk = iblt_encode(peer, symbol_count, plane_b_sink=plane_b_sink) if peer_sketch is None else peer_sketch
        diff = iblt_decode(lsk, psk, plane_b_sink=plane_b_sink)
        if diff != expected:
            _reject(plane_b_sink, E_IBLT_DECODE_POISON, "sketch does not match inventory")
        return ReconciliationResult("iblt", diff, False, merkle_root_keys(local), merkle_root_keys(peer))
    except MeshError as error:
        if error.code != E_IBLT_DECODE_POISON or not allow_fallback:
            raise
    diff, local_root, peer_root = merkle_walk_diff(local, peer)
    if local_root != merkle_root_keys(local) or peer_root != merkle_root_keys(peer) or diff != expected:
        _reject(plane_b_sink, E_IBLT_DECODE_POISON, "Merkle verification failed")
    return ReconciliationResult("merkle", diff, True, local_root, peer_root)


def check_iblt_speedup(merkle_bytes: int, iblt_bytes: int, *, plane_b_sink=None) -> float:
    if not _u64(merkle_bytes, iblt_bytes) or not iblt_bytes or merkle_bytes < 5 * iblt_bytes:
        _reject(plane_b_sink, E_IBLT_SPEEDUP, "inventory byte savings below target")
    return merkle_bytes / iblt_bytes


SOURCE_CODE_SUFFIXES = frozenset({".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".html", ".css", ".c", ".h", ".cc", ".cpp", ".go", ".java", ".mjs", ".cjs", ".mts", ".cts", ".kt", ".swift", ".rb", ".sh", ".ps1", ".toml", ".json", ".yml", ".yaml", ".sql", ".tla", ".cfg"})
_CODE_DIRS = frozenset({"core", "native", "desktop", "src", "tools", "tests", "schemas"})


def _code_path(path: str) -> bool:
    if type(path) is not str:
        return True
    parts = [s.strip(" \t\r\n\x0b\x0c\x00").rstrip(" \t\r\n\x0b\x0c\x00.") for s in path.lower().replace("\\", "/").split("/")]
    return bool(_CODE_DIRS.intersection(parts[:-1])) or parts[-1].endswith(tuple(SOURCE_CODE_SUFFIXES))


class Store2ShardManager:
    # Local bi-temporal mutations, with one Automerge document per shard.

    def __init__(self, automerge_engine=None, plane_b_sink=None):
        self._engine, self._sink, self._lock = automerge_engine, plane_b_sink, threading.Lock()
        self._shard_locks, self._shards, self._documents, self._sync_tids = {}, {}, {}, {}

    @staticmethod
    def shard_key(project_id: str, doc_kind: str) -> tuple[str, str]:
        if not all(type(s) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", s) for s in (project_id, doc_kind)):
            raise ValueError("invalid shard identifier")
        return project_id, doc_kind

    @property
    def shards(self):
        with self._lock:
            snapshot = {f"{p}/{d}": entries.copy() for (p, d), entries in self._shards.items()}
        return deepcopy(snapshot)

    def _shard_lock(self, key) -> threading.Lock:
        # Release the registry before waiting for a shard or calling the binding.
        with self._lock: return self._shard_locks.setdefault(key, threading.Lock())

    def apply_mutation(self, project_id: str, doc_kind: str, doc_path: str, *, op_kind: str,
                       valid_time_ms: int, record_time_ms: int, payload: object) -> dict[str, object]:
        if type(op_kind) is not str or type(doc_path) is not str:
            raise ValueError("invalid mutation field")
        op_kind = op_kind.strip().lower()
        if op_kind in ("char_crdt", "text_crdt", "text") and _code_path(doc_path):
            _reject(self._sink, E_MESH_CHAR_CRDT_BANNED, "character edits on source code")
        key = self.shard_key(project_id, doc_kind)
        entry = {"doc_path": doc_path, "op_kind": op_kind, "valid_time_ms": valid_time_ms,
                 "record_time_ms": record_time_ms, "payload": payload}
        snapshot = deepcopy(entry)
        with self._lock:
            self._shards.setdefault(key, []).append(snapshot)
        return entry

    def sync_shard(self, project_id: str, doc_kind: str):
        # Serialize per-shard syncs while letting apply_mutation and __deepcopy__ avoid _shard_lock.
        key, tid = self.shard_key(project_id, doc_kind), threading.get_ident()
        if self._engine is not None:
            sync = getattr(self._engine, "sync_shard", None) or getattr(self._engine, "sync", None)
            if not callable(sync): _reject(self._sink, E_MESH_STORE2_UNAVAILABLE, "missing Automerge sync adapter")
        else:
            try:
                if importlib.util.find_spec("automerge") is None: _reject(self._sink, E_MESH_STORE2_UNAVAILABLE, "Automerge unavailable")
                from automerge.core import Document, ROOT, ScalarType
            except (ImportError, OSError, ValueError):
                _reject(self._sink, E_MESH_STORE2_UNAVAILABLE, "Automerge binding unavailable")
        with self._lock: recursive = self._sync_tids.get(key) == tid
        if recursive: _reject(self._sink, E_MESH_STORE2_UNAVAILABLE, "recursive shard sync")
        with self._shard_lock(key):
            with self._lock: self._sync_tids[key] = tid
            try:
                if self._engine is not None:
                    with self._lock: raw = self._shards.get(key, []).copy()
                    return sync("/".join(key), deepcopy(raw))
                with self._lock:
                    entries, (doc, count) = self._shards.get(key, []).copy(), self._documents.get(key, (None, 0))
                doc = Document() if doc is None else doc
                # Store scalar records so a code payload cannot become a collaborative Text.
                batch = [json.dumps(e, separators=(",", ":"), sort_keys=True) for e in entries[count:]]
                if batch:
                    with doc.transaction() as tx:
                        for i, record in enumerate(batch, count):
                            # Concurrent writers may have the same local sequence number.
                            tx.put(ROOT, f"{i}/{hashlib.sha256(record.encode('utf-8')).hexdigest()}", ScalarType.Str, record)
                with self._lock: self._documents[key] = doc, count + len(batch)
                return doc.save()
            finally:
                with self._lock:
                    if self._sync_tids.get(key) == tid: del self._sync_tids[key]


BANNED_GROUP_PROTOCOLS = frozenset({"keyhive", "beekem"})


@dataclass(frozen=True)
class GroupEpochAnchor:
    epoch: int
    member_set_hash: bytes
    rsl_entry: dict[str, object] | None


class GroupKeyManager:
    # Publish membership and epoch together, only after external operations succeed.

    def __init__(
        self, protocol: str = "mls", members: Sequence[str] = (), mls_engine: object | None = None,
        rsl_anchor: Callable[[int, bytes], dict[str, object]] | None = None, plane_b_sink=None,
        *, allow_unanchored: bool = False,
    ):
        self._lock, self._in_flight, self._pending = threading.Lock(), False, None
        self._allow_unanchored, self._sink, self._sink_errors = allow_unanchored is True, plane_b_sink, deque(maxlen=64)
        self.select_protocol(protocol)
        self._mls_engine, self._rsl_anchor = mls_engine, rsl_anchor
        self._state = (0, tuple(sorted(set(members))))

    @property
    def epoch(self) -> int: return self._state[0]

    @property
    def members(self) -> tuple[str, ...]: return self._state[1]

    @property
    def sink_errors(self) -> tuple[tuple[str, Exception], ...]:
        with self._lock: return tuple(self._sink_errors)

    def select_protocol(self, protocol: str) -> None:
        if type(protocol) is not str:
            raise ValueError("unknown group protocol")
        name, err = protocol.strip().lower(), None
        with self._lock:
            if self._in_flight or self._pending is not None:
                err = (E_MESH_PCS_UNAVAILABLE, "epoch change pending")
            elif any(banned in name for banned in BANNED_GROUP_PROTOCOLS):
                err = (E_MESH_BANNED_CRYPTO, "banned group protocol")
            elif name not in ("mls", "dcgka"):
                raise ValueError("unknown group protocol")
            else:
                self.protocol = name
        if err is not None:
            _reject(self._sink, *err)

    def remove_member(self, member_id: str) -> GroupEpochAnchor:
        reject = None
        with self._lock:
            remaining = tuple(m for m in self.members if m != member_id)
            if (self._in_flight or self._mls_engine is None or (self._rsl_anchor is None and not self._allow_unanchored)
                    or (self._pending is not None and remaining != self._pending[0])):
                reject = "group change unavailable"
            elif member_id not in self.members:
                raise ValueError("inactive group member")
            else:
                self._in_flight = True
        if reject is not None:
            _reject(self._sink, E_MESH_PCS_UNAVAILABLE, reject)
        try:
            if self._pending is None:
                digest = hashlib.sha256(json.dumps(remaining, ensure_ascii=False, separators=(",", ":")).encode()).digest()
                epoch = self._mls_engine.advance_epoch(self.epoch, remaining)
                if type(epoch) is not int or epoch != self.epoch + 1:
                    raise ValueError("invalid epoch advance")
                with self._lock:
                    self._pending = remaining, epoch, digest
            remaining, epoch, digest = self._pending
            entry = None
            if self._rsl_anchor is not None:
                entry = self._rsl_anchor(epoch, digest)
                fields = ("member_set_hash", "membership_sha256")
                if (not isinstance(entry, dict) or entry.get("ok") is not True
                        or type(entry.get("epoch")) is not int or entry["epoch"] != epoch
                        or {entry[k] for k in fields if k in entry} != {digest.hex()}):
                    raise ValueError("invalid epoch receipt")
            with self._lock:
                self._state, self._pending = (epoch, remaining), None
        except Exception:
            rollback = getattr(self._mls_engine, "rollback_epoch", None)
            if self._pending is not None and callable(rollback):
                try:
                    if rollback(self._pending[1]) is not False:
                        with self._lock: self._pending = None
                except Exception:
                    pass  # Keep the intent until the existing epoch is anchored.
            _reject(self._sink, E_MESH_PCS_UNAVAILABLE, "epoch advance or anchor failed")
        finally:
            with self._lock: self._in_flight = False
        try:
            _emit(self._sink, "epoch_advance", epoch=epoch, member_set_hash=digest.hex())
        except Exception as exc:
            with self._lock: self._sink_errors.append(("epoch_advance", exc))
        return GroupEpochAnchor(epoch, digest, entry)
