"""One-slot CSLIPC01 snapshots and closed control messages for an outbound Hand (lane REMOTE, wave 3).

A Hand's result crosses to the broker as one CSLIPC01 queue image with exactly one slot: the 40-byte
queue header and the 24-byte slot header of ``plugin_host.polyglot_abi`` (``HEADER`` and ``SLOT``, used
from there and never defined again here), then the body. The image is the queue after its one frame was
published and before it was consumed:

* header: ``MAGIC``, the epoch, ``W = seq + 1``, ``R = seq``, ``slots = 1``, ``cap = len(body)``;
* slot: the same epoch, ``seq``, ``length = len(body)``, ``zlib.crc32(body) & 0xFFFFFFFF``;
* then exactly ``len(body)`` bytes, and nothing after them.

``decode_snapshot`` refuses every other shape (``FrameRefused`` with a stable ``code``): another magic,
a slot count other than one, cursors that are not ``seq + 1`` and ``seq``, a cap or a length that is not
the body's, a slot epoch that is not the header's (or not the one the caller expects), a CRC that does
not match the body, and any byte past the body. A valid CRC shows damage, not authorship: the broker
still checks the grant the frame is acknowledged under.

Control messages are one JSON object of a closed schema (``CONTROL_SCHEMAS``): exactly the fields of
their ``kind``, in the one canonical byte form (sorted keys, no spaces, ``allow_nan=False``, UTF-8), at
most ``MAX_CONTROL_BYTES`` bytes. A duplicate key, an unknown or missing field, a wrong type, NaN or
Infinity, invalid UTF-8 and any spelling other than the canonical one are refused.

The optional canonicalizer follows RECURSION_NATIVE. No network or clock is needed.
"""

from __future__ import annotations

import json
import os
import re
import sys
import zlib
from dataclasses import dataclass

from recursion_core.plugin_host.polyglot_abi import HEADER, MAGIC, MAX_FRAME_BYTES, SLOT, U64

SNAPSHOT_SLOTS = 1
CRC_MASK = 0xFFFFFFFF
_CRC32 = zlib.crc32
MAX_CONTROL_BYTES = 2048
CONTROL_VERSION = 1
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
ACK_STATUSES = ("recorded", "discarded")

# Field kinds: "id" (1 to 64 letters, digits, "_" or "-"), "seq" (an int from 0 to 2**64 - 2) and "length" (an
# int from 0 to MAX_FRAME_BYTES), both what a snapshot can carry and no more: a reader that makes room for an
# announced chunk is never asked for more than one frame. "epoch" (an int from 1 to 2**64 - 1), "code" (a lower
# case word), "status" (one of ACK_STATUSES), "text" (any string that is valid UTF-8; the byte cap bounds it).
CONTROL_SCHEMAS = {
    "stop": {"epoch": "epoch"},
    "resume": {"epoch": "epoch"},
    "chunk": {"job": "id", "seq": "seq", "length": "length"},
    "ack": {"job": "id", "seq": "seq", "status": "status"},
    "refusal": {"job": "id", "code": "code", "detail": "text"},
}
_COMMON = ("v", "kind")


class FrameRefused(ValueError):
    """A snapshot or control message refused, with a stable ``code`` and words for a person (``detail``)."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class Snapshot:
    """What a one-slot snapshot carries: its epoch, its sequence and a private copy of its body."""

    epoch: int
    seq: int
    body: bytes


def _whole(value, low: int, high: int, what: str) -> int:
    if type(value) is not int or not low <= value <= high:
        raise FrameRefused("bad_value", f"{what} must be an int from {low} to {high}")
    return value


def snapshot_size(length: int) -> int:
    """The bytes of a one-slot snapshot whose body is ``length`` bytes: 40 + 24 + length."""
    _whole(length, 0, MAX_FRAME_BYTES, "length")
    return HEADER.size + SLOT.size + length


def encode_snapshot(epoch, seq, body) -> bytes:
    """The one-slot CSLIPC01 image of ``body`` published as frame ``seq`` of ``epoch``."""
    _whole(epoch, 1, U64, "epoch")
    _whole(seq, 0, U64 - 1, "seq")
    if type(body) is not bytes:
        raise FrameRefused("bad_value", "a body is bytes")
    length = len(body)
    if length > MAX_FRAME_BYTES:
        raise FrameRefused("bad_length", f"a body is at most {MAX_FRAME_BYTES} bytes")
    header = HEADER.pack(MAGIC, epoch, seq + 1, seq, SNAPSHOT_SLOTS, length)
    slot = SLOT.pack(epoch, seq, length, zlib.crc32(body) & CRC_MASK)
    return b"".join((header, slot, body))


def decode_snapshot(frame, *, epoch=None) -> Snapshot:
    """Read a one-slot snapshot; refuse every image that is not exactly what ``encode_snapshot`` writes."""
    if type(frame) is not bytes:
        raise FrameRefused("bad_frame", "a snapshot is bytes")
    if epoch is not None:
        _whole(epoch, 1, U64, "epoch")
    at = HEADER.size + SLOT.size
    if len(frame) < at:
        raise FrameRefused("bad_length", f"a snapshot is at least {at} bytes")
    magic, head_epoch, w, r, slots, cap = HEADER.unpack_from(frame, 0)
    slot_epoch, seq, length, crc = SLOT.unpack_from(frame, HEADER.size)
    if magic != MAGIC:
        raise FrameRefused("bad_header", "the magic is not CSLIPC01")
    if head_epoch < 1 or slot_epoch != head_epoch:
        raise FrameRefused("stale_frame", "the slot's epoch is not the header's")
    if epoch is not None and head_epoch != epoch:
        raise FrameRefused("stale_frame", "the snapshot is of another epoch")
    if slots != SNAPSHOT_SLOTS:
        raise FrameRefused("bad_geometry", "a snapshot has exactly one slot")
    if w != seq + 1:
        raise FrameRefused("bad_geometry", "W is not the slot's sequence plus one")
    if r != seq:
        raise FrameRefused("bad_geometry", "R is not the slot's sequence")
    if cap > MAX_FRAME_BYTES or cap != len(frame) - at:
        raise FrameRefused("bad_length", "cap is not the number of body bytes (none may follow the body)")
    if length != cap:
        raise FrameRefused("bad_length", "the slot's length is not the body's")
    # Check a large immutable frame in place before paying for the private copy.
    body = memoryview(frame)[at:] if length >= 16384 and zlib.crc32 is _CRC32 else frame[at:]
    if (zlib.crc32(body) & CRC_MASK) != crc:
        raise FrameRefused("bad_crc", "the body does not match its CRC32")
    if type(body) is memoryview:
        body = body.tobytes()
    return Snapshot(epoch=head_epoch, seq=seq, body=body)


_DUMPS, _LOADS = json.dumps, json.loads
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
_NATIVE_TEXT = 1536
_NATIVE_ITEMS = 64


def _worth_dispatch(value):
    # Resolving a backend costs more than writing short controls. Inspect
    # a snapshot of the values without comparing untrusted keys to "detail".
    kind = type(value)
    if kind is str:
        return len(value) >= _NATIVE_TEXT and value.isascii()
    if kind is dict and len(value) < _NATIVE_ITEMS:
        for item in value.copy().values():
            if type(item) is str and len(item) >= _NATIVE_TEXT and item.isascii():
                return True
        return False
    return (kind is dict or kind is list or kind is tuple) and len(value) >= _NATIVE_ITEMS


def _dispatcher():
    mode = os.environ.get("RECURSION_NATIVE", "").strip()
    if mode == "0":
        return None
    nd = sys.modules.get("recursion_core.plugin_security._native_dispatch")
    if nd is not None and hasattr(nd, "impl"):
        return nd
    try:
        import recursion_core.plugin_security._native_dispatch as nd
    except ImportError:
        if mode == "1":
            raise
        return None
    return nd


def _encode_json(value):
    if _worth_dispatch(value) and (nd := _dispatcher()) is not None:
        write = nd.impl("jcs_canonicalize")
        if write is not nd._canonicalize:
            # V0 rejects non-ASCII text and floats. RFC 8785 alone would
            # change float spelling and Unicode key order on this wire.
            try:
                raw = write(value, profile=nd.V0)
            except (ValueError, nd.NativeDispatchError) as error:
                if not getattr(error, "code", "").startswith("E_JCS_"):
                    raise
            else:
                if type(raw) is bytes and raw:
                    return raw
    return _ENCODER.encode(value).encode("utf-8")


def canonical_json(value) -> bytes:
    """The one canonical byte form: sorted keys, no spaces, no NaN or Infinity, UTF-8."""
    try:
        if json.dumps is _DUMPS and json.JSONEncoder is type(_ENCODER):
            return _encode_json(value)
        text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        return text.encode("utf-8")
    except (TypeError, ValueError, RecursionError) as error:  # a lone surrogate's error is a ValueError
        raise FrameRefused("bad_control", f"not canonical JSON ({type(error).__name__})") from None


def holds_exactly(body: dict, fields) -> bool:
    """Whether the keys of ``body`` are exactly ``fields``, each an exact ``str``: a subclass could equal a
    field it does not spell."""
    for key in body:
        if type(key) is not str:
            return False
    if type(body) is not dict:
        return set(body) == set(fields)
    if type(fields) is not set and type(fields) is not frozenset:
        fields = set(fields)
    return body.keys() == fields


def _pairs(pairs):
    if type(pairs) is list:
        result = dict(pairs)
        if len(result) == len(pairs):
            return result
    else:
        keys = [key for key, _ in pairs]
        if len(set(keys)) == len(keys):
            return dict(pairs)
    raise FrameRefused("duplicate_key", "a key is written twice")


def _no_constant(name):
    raise FrameRefused("bad_control", f"{name} is not a JSON value")


_DECODER = json.JSONDecoder(object_pairs_hook=_pairs, parse_constant=_no_constant)


def _decode_json(text):
    if (json.loads is _LOADS and json.JSONDecoder is type(_DECODER)
            and _pairs is _DECODER.object_pairs_hook and _no_constant is _DECODER.parse_constant):
        return _DECODER.decode(text)
    return json.loads(text, object_pairs_hook=_pairs, parse_constant=_no_constant)


def _field(kind: str, value, what: str):
    if kind == "id":
        if type(value) is not str or not _ID.fullmatch(value):
            raise FrameRefused("bad_control", f"{what} is 1 to 64 letters, digits, '_' or '-'")
    elif kind == "seq":
        if type(value) is not int or not 0 <= value <= U64 - 1:
            raise FrameRefused("bad_control", f"{what} is an int from 0 to {U64 - 1}")
    elif kind == "length":
        if type(value) is not int or not 0 <= value <= MAX_FRAME_BYTES:
            raise FrameRefused("bad_control", f"{what} is an int from 0 to {MAX_FRAME_BYTES}")
    elif kind == "epoch":
        if type(value) is not int or not 1 <= value <= U64:
            raise FrameRefused("bad_control", f"{what} is an int from 1 to {U64}")
    elif kind == "code":
        if type(value) is not str or not _CODE.fullmatch(value):
            raise FrameRefused("bad_control", f"{what} is a lower case word")
    elif kind == "status":
        if type(value) is not str or value not in ACK_STATUSES:
            raise FrameRefused("bad_control", f"{what} is one of {', '.join(ACK_STATUSES)}")
    elif type(value) is not str:
        raise FrameRefused("bad_control", f"{what} is a string")
    elif len(value) > MAX_CONTROL_BYTES:  # a character is a byte or more: refused before it is written out
        raise FrameRefused("control_too_large", f"a control message is at most {MAX_CONTROL_BYTES} bytes")
    return value


def _checked(message) -> dict:
    if type(message) is not dict:
        raise FrameRefused("bad_control", "a control message is one JSON object")
    message = message.copy()
    for key in message:
        if type(key) is not str:
            raise FrameRefused("bad_fields", "a control message's field names are strings")
    kind = message.get("kind")
    if type(kind) is not str or kind not in CONTROL_SCHEMAS:
        raise FrameRefused("unknown_kind", "the control message's kind is not one this codec knows")
    schema = CONTROL_SCHEMAS[kind]
    if not holds_exactly(message, (*_COMMON, *schema)):
        raise FrameRefused("bad_fields", f"a {kind} message holds exactly v, kind and {', '.join(sorted(schema))}")
    if type(message["v"]) is not int or message["v"] != CONTROL_VERSION:
        raise FrameRefused("bad_version", f"a control message is version {CONTROL_VERSION}")
    for name, field_kind in schema.items():
        _field(field_kind, message[name], name)
    return message


def encode_control(message) -> bytes:
    """The canonical bytes of one control message of a known kind, at most ``MAX_CONTROL_BYTES``."""
    raw = canonical_json(_checked(message))
    if len(raw) > MAX_CONTROL_BYTES:
        raise FrameRefused("control_too_large", f"a control message is at most {MAX_CONTROL_BYTES} bytes")
    return raw


def decode_control(raw) -> dict:
    """Read one control message from its canonical bytes; any other spelling is refused."""
    if type(raw) is not bytes:
        raise FrameRefused("bad_control", "a control message is bytes")
    if len(raw) > MAX_CONTROL_BYTES:
        raise FrameRefused("control_too_large", f"a control message is at most {MAX_CONTROL_BYTES} bytes")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise FrameRefused("bad_utf8", "a control message is UTF-8") from None
    try:
        message = _decode_json(text)
    except FrameRefused:
        raise
    except (ValueError, RecursionError) as error:
        raise FrameRefused("bad_control", f"not one JSON object ({type(error).__name__})") from None
    checked = _checked(message)
    if canonical_json(checked) != raw:
        raise FrameRefused("not_canonical", "the control message is not in its one canonical byte form")
    return checked
