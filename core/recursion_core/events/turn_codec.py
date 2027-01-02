"""The TBW1 turn frame: one hash-chained, checksummed, compressed record of one turn.

FRAME LAYOUT (all integers little-endian)::

    bytes 0-3     b"TBW1"
    byte  4       codec: 1 = stdlib zlib, 2 = the pure-Python LZ4 block codec below
    bytes 5-8     uint32 length of the canonical JSON bytes (at most 16 MiB)
    bytes 9-12    uint32 zlib.crc32 of the canonical JSON bytes
    bytes 13-44   SHA-256 of the previous frame (32 zero bytes for the genesis frame, seq 1)
    bytes 45..    the compressed canonical JSON bytes

A frame's own digest is the SHA-256 of all its bytes; the next frame carries it in bytes 13-44, so a change
to any byte of a frame breaks the link to its successor. The CRC catches a torn or flipped payload on its
own; the chain catches a payload rewritten together with its CRC.

THE RECORD is a closed JSON object, written as canonical JSON (sorted keys, no spaces, ASCII escapes)::

    seq      int, 1 .. 2**63 - 1 (a bool is refused)
    turn_id  text, ``turn-`` and 1 to 59 of A-Z a-z 0-9 _ -
    kind     one of KINDS
    at       text, ``YYYY-MM-DDTHH:MM:SS.mmmZ`` naming a real Gregorian date and time
    payload  object: field name -> JSON value (finite numbers only)
    refs     object: field name -> {"sha256": 64 lower-case hex, "size": int >= 0}; the field's text is a
             content-addressed side-blob kept outside the frame. A name is in payload or refs, never both.

Any other field, a missing field, a duplicate key, a non-canonical encoding, NaN or Infinity is refused
(``TurnFrameError``, its reason in ``.reason``). Python stdlib only; no I/O of any kind.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import zlib

__all__ = [
    'CODEC_LZ4', 'CODEC_ZLIB', 'GENESIS', 'HEADER_SIZE', 'KINDS', 'MAGIC', 'MAX_LENGTH', 'TurnFrameError',
    'canonical', 'decode_frame', 'encode_frame', 'frame_digest', 'lz4_block_compress', 'lz4_block_decompress',
    'validate_record',
]

MAGIC = b'TBW1'
CODEC_ZLIB = 1
CODEC_LZ4 = 2
_HEADER = struct.Struct('<4sBII32s')
HEADER_SIZE = 45
MAX_LENGTH = 16 * 1024 * 1024
GENESIS = b'\x00' * 32
MAX_SEQ = 2 ** 63 - 1
MAX_DEPTH = 32
MAX_FIELDS = 64
KINDS = frozenset({'turn', 'approval.open', 'approval.close', 'effect'})
RECORD_FIELDS = frozenset({'seq', 'turn_id', 'kind', 'at', 'payload', 'refs'})

_TURN_ID = re.compile(r'turn-[A-Za-z0-9_-]{1,59}')
_FIELD = re.compile(r'[a-z][a-z0-9_]{0,31}')
_HEX = re.compile(r'[0-9a-f]{64}')
_AT = re.compile(r'([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.([0-9]{3})Z', re.ASCII)
_DAYS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)

# LZ4 block format constants (the reference implementation's names).
LZ4_MINMATCH = 4
LZ4_LASTLITERALS = 5
LZ4_MFLIMIT = 12
LZ4_MAX_OFFSET = 65535
_LZ4_HASH_MUL = 2654435761
_LZ4_MAX_STEP = 16384
_LZ4_U32 = struct.Struct('<I').unpack_from
_NATIVE_LZ4_MAX_BYTES = 1 << 20


class TurnFrameError(ValueError):
    """A frame or record that is refused. ``reason`` is a short code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


# ------------------------------------------------------------------------------------- the record


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _leap(year: int) -> bool:
    return year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)


def _check_at(text) -> None:
    if not isinstance(text, str):
        raise TurnFrameError('at_not_text')
    match = _AT.fullmatch(text)
    if match is None:
        raise TurnFrameError('at_malformed')
    year, month, day, hour, minute, second, _milli = (int(part) for part in match.groups())
    if year < 1 or not 1 <= month <= 12:
        raise TurnFrameError('at_not_a_date')
    days = 29 if month == 2 and _leap(year) else _DAYS[month - 1]
    if not 1 <= day <= days:
        raise TurnFrameError('at_not_a_date')
    if hour > 23 or minute > 59 or second > 59:
        raise TurnFrameError('at_not_a_time')


def _charge(budget: list, cost: int) -> None:
    budget[0] -= cost
    if budget[0] < 0:
        raise TurnFrameError('frame_too_large')


def _check_value(value, depth: int, budget: list) -> None:
    """``budget`` holds the canonical bytes the values of one record may still need, counted at least one for each
    value and each character. A small graph of shared containers is refused before it is written out. Each value is
    charged as it is visited: a container subclass may yield, here and to the encoder, more than it stores."""
    if depth > MAX_DEPTH:
        raise TurnFrameError('value_too_deep')
    _charge(budget, 1)
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if depth > 1:                   # a field's own text may become a side-blob, outside the frame
            _charge(budget, str.__len__(value))
        return
    if isinstance(value, int):
        if not -MAX_SEQ - 1 <= value <= MAX_SEQ:
            raise TurnFrameError('int_out_of_range')
        return
    if isinstance(value, float):
        if value != value or value in (float('inf'), float('-inf')):
            raise TurnFrameError('float_not_finite')
        return
    if isinstance(value, dict):
        for key, inner in value.items():
            if not isinstance(key, str):
                raise TurnFrameError('key_not_text')
            _charge(budget, str.__len__(key))
            _check_value(inner, depth + 1, budget)
        return
    if isinstance(value, list):
        for inner in value:
            _check_value(inner, depth + 1, budget)
        return
    raise TurnFrameError('not_a_json_value')


def _check_ref(ref) -> None:
    if not isinstance(ref, dict) or set(ref) != {'sha256', 'size'}:
        raise TurnFrameError('ref_not_closed')
    if not isinstance(ref['sha256'], str) or not _HEX.fullmatch(ref['sha256']):
        raise TurnFrameError('ref_digest_invalid')
    if not _is_int(ref['size']) or not 0 <= ref['size'] <= MAX_LENGTH:
        raise TurnFrameError('ref_size_invalid')


def validate_record(record) -> None:
    """Refuse (``TurnFrameError``) anything that is not a closed, well-typed turn record."""
    if not isinstance(record, dict):
        raise TurnFrameError('record_not_an_object')
    if any(not isinstance(key, str) for key in record):
        raise TurnFrameError('key_not_text')
    unknown = set(record) - RECORD_FIELDS
    if unknown:
        raise TurnFrameError('unknown_field:' + sorted(unknown)[0])
    missing = RECORD_FIELDS - set(record)
    if missing:
        raise TurnFrameError('missing_field:' + sorted(missing)[0])
    seq = record['seq']
    if not _is_int(seq):
        raise TurnFrameError('seq_not_an_int')
    if not 1 <= seq <= MAX_SEQ:
        raise TurnFrameError('seq_out_of_range')
    if not isinstance(record['turn_id'], str) or not _TURN_ID.fullmatch(record['turn_id']):
        raise TurnFrameError('turn_id_invalid')
    if not isinstance(record['kind'], str) or record['kind'] not in KINDS:
        raise TurnFrameError('kind_unknown')
    _check_at(record['at'])
    payload, refs = record['payload'], record['refs']
    if not isinstance(payload, dict) or not isinstance(refs, dict):
        raise TurnFrameError('payload_not_an_object')
    if len(payload) + len(refs) > MAX_FIELDS:
        raise TurnFrameError('too_many_fields')
    for name in list(payload) + list(refs):
        if not isinstance(name, str) or not _FIELD.fullmatch(name):
            raise TurnFrameError('field_name_invalid')
    if set(payload) & set(refs):
        raise TurnFrameError('field_inline_and_ref')
    budget = [MAX_LENGTH]
    for value in payload.values():
        _check_value(value, 1, budget)
    for ref in refs.values():
        _check_ref(ref)


def canonical(value) -> bytes:
    """Canonical JSON bytes: sorted keys, no spaces, ASCII escapes, finite numbers only."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                      allow_nan=False).encode('ascii')


def _refuse_constant(name: str):
    raise TurnFrameError('json_constant_refused')


def _unique_pairs(pairs) -> dict:
    out = {}
    for key, value in pairs:
        if key in out:
            raise TurnFrameError('duplicate_key')
        out[key] = value
    return out


def _strict_loads(data: bytes):
    try:
        text = data.decode('ascii')
    except UnicodeDecodeError:
        raise TurnFrameError('json_not_ascii') from None
    try:
        return json.loads(text, parse_constant=_refuse_constant, object_pairs_hook=_unique_pairs)
    except TurnFrameError:
        raise
    except (ValueError, TypeError, RecursionError):
        raise TurnFrameError('json_malformed') from None


# -------------------------------------------------------------------------------------- the frame


_SHA256 = hashlib.sha256


def frame_digest(frame: bytes) -> bytes:
    if hashlib.sha256 is _SHA256 and type(frame) is bytes and len(frame) > HEADER_SIZE and frame[4] == CODEC_LZ4:
        from recursion_core.events import _tbw1_native
        if (digest := _tbw1_native.take_digest(frame)) is not None:
            return digest
    return hashlib.sha256(frame).digest()


def _lz4_frame_compress(data: bytes) -> bytes:
    if not data or len(data) > _NATIVE_LZ4_MAX_BYTES or (os.environ.get('RECURSION_NATIVE') or '').strip() == '0':
        return lz4_block_compress(data)
    from recursion_core.events import _lz4_native
    return _lz4_native.compress_frame_lz4(data)


def _lz4_frame_decompress(body: bytes, length: int) -> bytes:
    if (
        not body
        or length < 0
        or length > _NATIVE_LZ4_MAX_BYTES
        or len(body) > _NATIVE_LZ4_MAX_BYTES
        or (os.environ.get('RECURSION_NATIVE') or '').strip() == '0'
    ):
        return lz4_block_decompress(body, length)
    from recursion_core.events import _lz4_native
    return _lz4_native.decompress_frame_lz4(body, length)


def _checked_record(data: bytes) -> dict:
    record = _strict_loads(data)
    validate_record(record)
    if canonical(record) != data:
        raise TurnFrameError('not_canonical')
    return record


def encode_frame(record, prev_digest: bytes, codec: int = CODEC_ZLIB) -> bytes:
    """The TBW1 frame of ``record`` chained to the frame whose digest is ``prev_digest``.

    The checks that count are made on the written bytes, as ``decode_frame`` makes them: a subclass that answers
    a check one way and is written another, a surrogate pair that joins into a second copy of a key, or a record
    changed by another thread is refused here, not when the kept frame is read back."""
    validate_record(record)
    if type(prev_digest) is not bytes or len(prev_digest) != 32:
        raise TurnFrameError('prev_digest_invalid')
    if type(codec) is not int:
        raise TurnFrameError('codec_unknown')
    try:
        data = canonical(record)
    except (TypeError, ValueError, RecursionError, RuntimeError):
        raise TurnFrameError('not_a_json_value') from None
    if len(data) > MAX_LENGTH:
        raise TurnFrameError('frame_too_large')
    if (_checked_record(data)['seq'] == 1) != (prev_digest == GENESIS):
        raise TurnFrameError('genesis_mismatch')
    if codec == CODEC_ZLIB:
        body = zlib.compress(data, 6)
    elif codec == CODEC_LZ4:
        if lz4_block_compress is not _LZ4_COMPRESS or zlib.crc32 is not _CRC32:
            body = lz4_block_compress(data)
        else:
            if 0 < len(data) <= _NATIVE_LZ4_MAX_BYTES and (os.environ.get('RECURSION_NATIVE') or '').strip() != '0':
                from recursion_core.events import _tbw1_native
                result = _tbw1_native.encode_lz4_frame(data, prev_digest)
                if result is not None:
                    return result[0]
            body = _lz4_frame_compress(data)
    else:
        raise TurnFrameError('codec_unknown')
    return _HEADER.pack(MAGIC, codec, len(data), zlib.crc32(data), prev_digest) + body


def _decompress(codec: int, body: bytes, length: int) -> bytes:
    if codec == CODEC_ZLIB:
        inflater = zlib.decompressobj()
        try:
            data = inflater.decompress(body, length + 1)
        except zlib.error:
            raise TurnFrameError('frame_corrupt') from None
        if not inflater.eof or inflater.unconsumed_tail or inflater.unused_data:
            raise TurnFrameError('frame_truncated')
        return data
    if codec == CODEC_LZ4:
        return _lz4_frame_decompress(body, length)
    raise TurnFrameError('codec_unknown')


def decode_frame(frame, expected_prev: bytes) -> dict:
    """The record of a frame that is whole, checksummed, canonical and chained to ``expected_prev``."""
    if not isinstance(frame, (bytes, bytearray, memoryview)):
        raise TurnFrameError('frame_not_bytes')
    if type(frame) is not bytes:        # the buffer itself, which frame_digest reads, not a subclass's __bytes__
        try:
            frame = memoryview(frame).tobytes()
        except ValueError:              # a released view
            raise TurnFrameError('frame_not_bytes') from None
    if len(frame) < HEADER_SIZE:
        raise TurnFrameError('frame_truncated')
    magic, codec, length, crc, prev = _HEADER.unpack_from(frame)
    if magic != MAGIC:
        raise TurnFrameError('frame_magic')
    if length > MAX_LENGTH:
        raise TurnFrameError('frame_too_large')
    if type(expected_prev) is not bytes:
        raise TurnFrameError('predecessor_mismatch')
    if prev != expected_prev:
        raise TurnFrameError('predecessor_mismatch')
    data = _decompress(codec, frame[HEADER_SIZE:], length)
    if len(data) != length:
        raise TurnFrameError('frame_length_mismatch')
    if zlib.crc32(data) != crc:
        raise TurnFrameError('crc_mismatch')
    record = _checked_record(data)
    if (record['seq'] == 1) != (prev == GENESIS):
        raise TurnFrameError('genesis_mismatch')
    return record


# ------------------------------------------------------------------- LZ4 block codec (reference)


def _lz4_length(out: bytearray, value: int) -> None:
    if value >= 255:
        out += b'\xff' * (value // 255)
        value %= 255
    out.append(value)


def _lz4_sequence(out: bytearray, literals: bytes, offset: int, match_length: int) -> None:
    lit = len(literals)
    extra = match_length - LZ4_MINMATCH
    out.append((lit if lit < 15 else 15) << 4 | (extra if extra < 15 else 15))
    if lit >= 15:
        _lz4_length(out, lit - 15)
    out += literals
    out += offset.to_bytes(2, 'little')
    if extra >= 15:
        _lz4_length(out, extra - 15)


def _lz4_last(out: bytearray, literals: bytes) -> None:
    lit = len(literals)
    out.append(min(lit, 15) << 4)
    if lit >= 15:
        _lz4_length(out, lit - 15)
    out += literals


def _lz4_extend(src: bytes, ref: int, ip: int, length: int, limit: int) -> int:
    """Grow a match of ``length`` bytes between ``ref`` and ``ip`` as far as it goes before ``limit``.
    A match that already reaches ``limit`` keeps its length.

    Both slices are read from the finished input, never from decoder output, so a match that overlaps itself
    (offset < length) compares exactly as it would byte by byte."""
    room, step = limit - ip, 32
    while length < room:
        step = min(step, room - length)
        left = src[ref + length:ref + length + step]
        right = src[ip + length:ip + length + step]
        if left != right:
            diff = int.from_bytes(left, 'little') ^ int.from_bytes(right, 'little')
            return length + (((diff & -diff).bit_length() - 1) >> 3)
        length += step
        step = min(step * 2, _LZ4_MAX_STEP)
    return length


def lz4_block_compress(src: bytes) -> bytes:
    """A greedy LZ4 block encoder under the format's end rules: the last 5 bytes are literals and no match
    starts in the last 12 bytes, so any conforming LZ4 block decoder reads its output."""
    src = bytes(src)
    size = len(src)
    out = bytearray()
    if size < LZ4_MFLIMIT + 1:
        _lz4_last(out, src)
        return bytes(out)
    match_limit = size - LZ4_LASTLITERALS
    last_start = size - LZ4_MFLIMIT
    hash_log = 12 if size <= 4096 else 14
    shift = 32 - hash_log
    mask = (1 << hash_log) - 1
    table = [-1] * (1 << hash_log)
    unpack, from_bytes = _LZ4_U32, int.from_bytes
    hash_mul, max_offset = _LZ4_HASH_MUL, LZ4_MAX_OFFSET
    anchor = ip = 0
    while ip <= last_start:
        val = unpack(src, ip)[0]
        slot = (val * hash_mul >> shift) & mask
        ref = table[slot]
        table[slot] = ip
        if ref < 0 or ip - ref > max_offset or unpack(src, ref)[0] != val:
            ip += 1
            continue
        while ip > anchor and ref > 0 and src[ip - 1] == src[ref - 1]:
            ip -= 1
            ref -= 1
        length = 4
        # ip + 11 is inside src because ip <= last_start. That byte alone rules out most short matches.
        if src[ref + 11] == src[ip + 11] and src[ref + 4:ref + 11] == src[ip + 4:ip + 11]:
            diff = from_bytes(src[ref + 12:ref + 44], 'little') ^ from_bytes(src[ip + 12:ip + 44], 'little')
            if diff:
                length = 12 + (((diff & -diff).bit_length() - 1) >> 3)
            else:
                length = _lz4_extend(src, ref, ip, 44, match_limit)
        else:
            while src[ref + length] == src[ip + length]:    # bytes 4 to 11 hold a mismatch, so this stops
                length += 1
        # Both branches may count bytes past the limit, or past the end of src when the later slice is shorter.
        if ip + length > match_limit:
            length = match_limit - ip
        _lz4_sequence(out, src[anchor:ip], ip - ref, length)
        ip += length
        anchor = ip
    _lz4_last(out, src[anchor:])
    return bytes(out)


_LZ4_COMPRESS, _CRC32 = lz4_block_compress, zlib.crc32


def _lz4_read_length(src: bytes, pos: int) -> tuple:
    total = 0
    while True:
        if pos >= len(src):
            raise TurnFrameError('lz4_truncated')
        byte = src[pos]
        pos += 1
        total += byte
        if byte != 255:
            return total, pos


def lz4_block_decompress(src: bytes, size: int) -> bytes:
    """Decode one LZ4 block that must expand to exactly ``size`` bytes; every bound is checked."""
    src = bytes(src)
    out = bytearray()
    pos, end = 0, len(src)
    while True:
        if pos >= end:
            raise TurnFrameError('lz4_truncated')
        token = src[pos]
        pos += 1
        literal = token >> 4
        if literal == 15:
            more, pos = _lz4_read_length(src, pos)
            literal += more
        if pos + literal > end or len(out) + literal > size:
            raise TurnFrameError('lz4_overrun')
        out += src[pos:pos + literal]
        pos += literal
        if pos == end:
            break
        if pos + 2 > end:
            raise TurnFrameError('lz4_truncated')
        offset = src[pos] | (src[pos + 1] << 8)
        pos += 2
        if offset == 0 or offset > len(out):
            raise TurnFrameError('lz4_bad_offset')
        length = (token & 0x0F) + LZ4_MINMATCH
        if token & 0x0F == 15:
            more, pos = _lz4_read_length(src, pos)
            length += more
        if len(out) + length > size:
            raise TurnFrameError('lz4_overrun')
        start = len(out) - offset
        if offset >= length:
            out += out[start:start + length]
        elif offset == 1:
            out += bytes([out[start]]) * length
        else:
            chunk = out[start:]
            reps, rem = divmod(length, offset)
            out += chunk * reps
            if rem:
                out += chunk[:rem]
    if len(out) != size:
        raise TurnFrameError('lz4_size_mismatch')
    return bytes(out)
