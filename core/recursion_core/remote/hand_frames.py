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

Pure: nothing here opens a socket, reads a file, the clock or the environment.
"""

from __future__ import annotations

import json
import re
import zlib
from dataclasses import dataclass

from recursion_core.plugin_host.polyglot_abi import HEADER, MAGIC, MAX_FRAME_BYTES, SLOT, U64

SNAPSHOT_SLOTS = 1
CRC_MASK = 0xFFFFFFFF
MAX_CONTROL_BYTES = 2048
CONTROL_VERSION = 1
_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
ACK_STATUSES = ("recorded", "discarded")

# Field kinds: "id" (1 to 64 letters, digits, "_" or "-"), "u64" (an int from 0 to 2**64 - 1), "epoch"
# (an int from 1 to 2**64 - 1), "code" (a lower case word), "status" (one of ACK_STATUSES), "text" (any
# string that is valid UTF-8; the byte cap bounds it).
CONTROL_SCHEMAS = {
    "stop": {"epoch": "epoch"},
    "resume": {"epoch": "epoch"},
    "chunk": {"job": "id", "seq": "u64", "length": "u64"},
    "ack": {"job": "id", "seq": "u64", "status": "status"},
    "refusal": {"job": "id", "code": "code", "detail": "text"},
}
_COMMON = ("v", "kind")
_DEFAULT_COMMON = _COMMON
_DEFAULT_ID = _ID
_DEFAULT_CODE = _CODE
_DEFAULT_ACK_STATUSES = ACK_STATUSES
_SCHEMA_ONLY_KEYS = {kind: frozenset(schema) for kind, schema in CONTROL_SCHEMAS.items()}
_SCHEMA_KEYS = {kind: frozenset(_COMMON) | frozenset(schema) for kind, schema in CONTROL_SCHEMAS.items()}
_ACK_STATUS_SET = frozenset(ACK_STATUSES)
_ID_MATCH = _ID.fullmatch
_CODE_MATCH = _CODE.fullmatch
_CANONICAL_ENCODE = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
).encode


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
    if len(body) > MAX_FRAME_BYTES:
        raise FrameRefused("bad_length", f"a body is at most {MAX_FRAME_BYTES} bytes")
    header = HEADER.pack(MAGIC, epoch, seq + 1, seq, SNAPSHOT_SLOTS, len(body))
    slot = SLOT.pack(epoch, seq, len(body), zlib.crc32(body) & CRC_MASK)
    return header + slot + body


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
    body = bytes(frame[at:at + length])
    if (zlib.crc32(body) & CRC_MASK) != crc:
        raise FrameRefused("bad_crc", "the body does not match its CRC32")
    return Snapshot(epoch=head_epoch, seq=seq, body=body)


def canonical_json(value) -> bytes:
    """The one canonical byte form: sorted keys, no spaces, no NaN or Infinity, UTF-8."""
    try:
        return _CANONICAL_ENCODE(value).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as error:
        raise FrameRefused("bad_control", f"not canonical JSON ({type(error).__name__})") from None


def _pairs(pairs):
    if type(pairs) is list:
        mapping = dict(pairs)
        if len(mapping) != len(pairs):
            raise FrameRefused("duplicate_key", "a key is written twice")
        return mapping
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise FrameRefused("duplicate_key", "a key is written twice")
    return dict(pairs)


def _no_constant(name):
    raise FrameRefused("bad_control", f"{name} is not a JSON value")


_DEFAULT_PAIRS = _pairs
_DEFAULT_PAIRS_CODE = _pairs.__code__
_DEFAULT_NO_CONSTANT = _no_constant
_CONTROL_DECODE = json.JSONDecoder(object_pairs_hook=_pairs, parse_constant=_no_constant).decode


def _field(kind: str, value, what: str):
    if kind == "id":
        if type(value) is not str or not (_ID_MATCH if _ID is _DEFAULT_ID else _ID.fullmatch)(value):
            raise FrameRefused("bad_control", f"{what} is 1 to 64 letters, digits, '_' or '-'")
    elif kind == "u64":
        if type(value) is not int or not 0 <= value <= U64:
            raise FrameRefused("bad_control", f"{what} is an int from 0 to {U64}")
    elif kind == "epoch":
        if type(value) is not int or not 1 <= value <= U64:
            raise FrameRefused("bad_control", f"{what} is an int from 1 to {U64}")
    elif kind == "code":
        if type(value) is not str or not (_CODE_MATCH if _CODE is _DEFAULT_CODE else _CODE.fullmatch)(value):
            raise FrameRefused("bad_control", f"{what} is a lower case word")
    elif kind == "status":
        allowed = _ACK_STATUS_SET if ACK_STATUSES is _DEFAULT_ACK_STATUSES else ACK_STATUSES
        if type(value) is not str or value not in allowed:
            raise FrameRefused("bad_control", f"{what} is one of {', '.join(ACK_STATUSES)}")
    elif type(value) is not str:
        raise FrameRefused("bad_control", f"{what} is a string")
    return value


_DEFAULT_FIELD = _field
_DEFAULT_FIELD_CODE = _field.__code__


def _checked_copy(message, *, copy: bool = True) -> dict:
    if type(message) is not dict:
        raise FrameRefused("bad_control", "a control message is one JSON object")
    if copy:
        message = dict(message)
    kind = message.get("kind")
    if type(kind) is not str or kind not in CONTROL_SCHEMAS:
        raise FrameRefused("unknown_kind", "the control message's kind is not one this codec knows")
    schema = CONTROL_SCHEMAS[kind]
    expected_only = _SCHEMA_ONLY_KEYS.get(kind)
    if (type(schema) is dict and _COMMON is _DEFAULT_COMMON
            and expected_only is not None and schema.keys() == expected_only):
        bad_fields = message.keys() != _SCHEMA_KEYS[kind]
    else:
        bad_fields = set(message) != set(_COMMON) | set(schema)
    if bad_fields:
        raise FrameRefused("bad_fields", f"a {kind} message holds exactly v, kind and {', '.join(sorted(schema))}")
    version = message["v"]
    if type(version) is not int or version != CONTROL_VERSION:
        raise FrameRefused("bad_version", f"a control message is version {CONTROL_VERSION}")
    if (type(schema) is dict
            and _field is _DEFAULT_FIELD and _field.__code__ is _DEFAULT_FIELD_CODE
            and _ID is _DEFAULT_ID and _CODE is _DEFAULT_CODE
            and ACK_STATUSES is _DEFAULT_ACK_STATUSES):
        for name, field_kind in schema.items():
            value = message[name]
            if type(field_kind) is not str:
                _field(field_kind, value, name)
            elif field_kind == "id":
                if type(value) is not str or not _ID_MATCH(value):
                    raise FrameRefused("bad_control", f"{name} is 1 to 64 letters, digits, '_' or '-'")
            elif field_kind == "u64":
                if type(value) is not int or not 0 <= value <= U64:
                    raise FrameRefused("bad_control", f"{name} is an int from 0 to {U64}")
            elif field_kind == "epoch":
                if type(value) is not int or not 1 <= value <= U64:
                    raise FrameRefused("bad_control", f"{name} is an int from 1 to {U64}")
            elif field_kind == "code":
                if type(value) is not str or not _CODE_MATCH(value):
                    raise FrameRefused("bad_control", f"{name} is a lower case word")
            elif field_kind == "status":
                if type(value) is not str or value not in _ACK_STATUS_SET:
                    raise FrameRefused("bad_control", f"{name} is one of {', '.join(ACK_STATUSES)}")
            elif type(value) is not str:
                raise FrameRefused("bad_control", f"{name} is a string")
    else:
        for name, field_kind in schema.items():
            _field(field_kind, message[name], name)
    return message


def _checked(message) -> dict:
    return _checked_copy(message, copy=True)


_DEFAULT_CHECKED = _checked
_DEFAULT_CHECKED_CODE = _checked.__code__


def encode_control(message) -> bytes:
    """The canonical bytes of one control message of a known kind, at most ``MAX_CONTROL_BYTES``."""
    encode = canonical_json
    raw = encode(
        _checked_copy(message, copy=True)
        if _checked is _DEFAULT_CHECKED and _checked.__code__ is _DEFAULT_CHECKED_CODE
        else _checked(message)
    )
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
    default_pairs = _pairs is _DEFAULT_PAIRS and _pairs.__code__ is _DEFAULT_PAIRS_CODE
    try:
        if default_pairs and _no_constant is _DEFAULT_NO_CONSTANT:
            message = _CONTROL_DECODE(text)
        else:
            message = json.loads(text, object_pairs_hook=_pairs, parse_constant=_no_constant)
    except FrameRefused:
        raise
    except (ValueError, RecursionError) as error:
        raise FrameRefused("bad_control", f"not one JSON object ({type(error).__name__})") from None
    need_copy = not default_pairs or _pairs is not _DEFAULT_PAIRS or _pairs.__code__ is not _DEFAULT_PAIRS_CODE
    checked = (_checked_copy(message, copy=need_copy)
               if _checked is _DEFAULT_CHECKED and _checked.__code__ is _DEFAULT_CHECKED_CODE
               else _checked(message))
    if canonical_json(checked) != raw:
        raise FrameRefused("not_canonical", "the control message is not in its one canonical byte form")
    return checked
