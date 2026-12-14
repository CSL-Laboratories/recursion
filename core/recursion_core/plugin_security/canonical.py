"""Restricted canonical JSON for digests and signatures (candidate form ``csl-cj/v0``).

The approval digest, the plugin manifest signature and the authority profile signature
are all taken over these bytes, so a later Rust core must produce the same bytes from
the same value. The form is deliberately narrower than RFC 8785 so the two coincide on
everything it accepts (O49 is still open; this is not a decision on the digest form):

* objects with ASCII string keys, sorted by code point, no duplicate keys;
* arrays, ASCII strings, ``true``, ``false``, ``null``;
* integers in ``[-(2**53 - 1), 2**53 - 1]``. No floats, NaN, infinities or exponents,
  so money is always integer minor units;
* no whitespace; ``bool`` is never accepted where an integer is expected;
* a string is written as RFC 8785 writes it: the short escapes, a lower-case ``\\u00xx``
  for the other characters below U+0020, and every other character as itself, U+007F (DEL)
  included. The encoder's ``ensure_ascii`` spelling of DEL (``\\u007f``) is not this form,
  so on everything the form accepts its bytes are the RFC 8785 bytes.

``parse`` is the strict reader for bytes that arrive over the protocol: it refuses
duplicate keys, floats, non-finite numbers, out-of-range integers, non-ASCII text and
any input that does not round-trip to the identical bytes (an escaped DEL among them).

``CANONICAL_PROFILE_V0`` names this form as an approval record's ``digest_form`` carries it;
``CANONICAL_PROFILE_JCS`` names the full RFC 8785 form over UTF-8 text that it is a subset of.
"""

from __future__ import annotations

import json

from .errors import Refused

__all__ = ["CANONICAL_PROFILE_JCS", "CANONICAL_PROFILE_V0", "MAX_INT", "canonical", "parse", "check_value"]

CANONICAL_PROFILE_V0 = "csl-cj/v0"
CANONICAL_PROFILE_JCS = "rfc8785/v1"
MAX_INT = 2**53 - 1
_MAX_DEPTH = 32
_BACKSLASH = 0x5C  # every escape the encoder writes starts with one, and most canonical bytes hold none
_DEL_ESCAPE = b"\\u007f"  # how ensure_ascii writes DEL; RFC 8785 writes DEL as itself


def check_value(value: object, depth: int = 0) -> None:
    """Raise ``Refused('noncanonical_value')`` unless ``value`` fits the form."""
    if depth > _MAX_DEPTH:
        raise Refused("noncanonical_value", "too deep")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if -MAX_INT <= value <= MAX_INT:
            return
        raise Refused("noncanonical_value", "integer out of range")
    if type(value) is str:
        if value.isascii():
            return
        raise Refused("noncanonical_value", "non-ASCII text")
    if type(value) in (list, tuple):
        for item in value:
            check_value(item, depth + 1)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str or not key.isascii():
                raise Refused("noncanonical_value", "key")
            check_value(item, depth + 1)
        return
    raise Refused("noncanonical_value", type(value).__name__)


def _snapshot(value: object, depth: int = 0) -> object:
    """A private copy of ``value`` for the C encoder: no caller can reach its containers.

    Refuses as ``check_value`` does. An accepted leaf one level down is checked in the loop and kept as
    it is; anything else is passed down, so every refusal is ``check_value``'s own.
    """
    kind = type(value)
    if depth > _MAX_DEPTH or (kind is not dict and kind is not list and kind is not tuple):
        check_value(value, depth)
        return value
    leaf = depth < _MAX_DEPTH
    if kind is dict:
        out = value.copy()
        for key, item in out.items():
            if type(key) is not str or not key.isascii():
                raise Refused("noncanonical_value", "key")
            if not (leaf and (item is None or type(item) is bool or (type(item) is str and item.isascii())
                              or (type(item) is int and -MAX_INT <= item <= MAX_INT))):
                out[key] = _snapshot(item, depth + 1)
        return out
    return [item if leaf and (item is None or type(item) is bool or (type(item) is str and item.isascii())
                              or (type(item) is int and -MAX_INT <= item <= MAX_INT))
            else _snapshot(item, depth + 1)
            for item in (value.copy() if kind is list else value)]


def _check_private(value: object, depth: int = 0) -> None:
    """``check_value`` for a value this module has just decoded and holds alone.

    No caller can reach its containers, so they are walked in place, not copied. An accepted leaf one
    level down is checked in the loop; anything else is passed down, so every refusal is ``check_value``'s.
    """
    kind = type(value)
    if depth > _MAX_DEPTH or (kind is not dict and kind is not list):
        check_value(value, depth)
        return
    leaf = depth < _MAX_DEPTH
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str or not key.isascii():
                raise Refused("noncanonical_value", "key")
            if not (leaf and (item is None or type(item) is bool or (type(item) is str and item.isascii())
                              or (type(item) is int and -MAX_INT <= item <= MAX_INT))):
                _check_private(item, depth + 1)
        return
    for item in value:
        if not (leaf and (item is None or type(item) is bool or (type(item) is str and item.isascii())
                          or (type(item) is int and -MAX_INT <= item <= MAX_INT))):
            _check_private(item, depth + 1)


def canonical(value: object) -> bytes:
    """Return the canonical bytes of ``value`` or refuse."""
    try:
        check_value(value)
        if type(value) not in (dict, list, tuple):
            # An exact checked scalar cannot change while it is encoded.
            raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                             allow_nan=False).encode("ascii")
            if _BACKSLASH in raw and raw.find(_DEL_ESCAPE) >= 0:  # DEL: see _as_written
                raw = _as_written(value)
            return raw
        # A caller can mutate its containers after check_value on a free-threaded build, and the C
        # encoder must never walk a container another thread can change: encode a private copy. Then
        # validate the captured bytes too, using a private decoded value; do not validate the caller's
        # live object again or recurse through parse.
        private = _snapshot(value)
        raw = json.dumps(private, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                         allow_nan=False).encode("ascii")
        if _BACKSLASH in raw and raw.find(_DEL_ESCAPE) >= 0:  # DEL: see _as_written
            raw = _as_written(private)
        captured = json.loads(raw, object_pairs_hook=_no_duplicates, parse_float=_no_float,
                              parse_constant=_no_constant)
        _check_private(captured)
        # The copy has only exact string keys: the encoder cannot stringify racing numeric keys or
        # change their order.
    except (TypeError, ValueError, RecursionError, RuntimeError):
        raise Refused("noncanonical_value", "changed or unencodable value") from None
    return raw


def _no_duplicates(pairs: list) -> dict:
    out: dict = {}
    for key, item in pairs:
        if key in out:
            raise Refused("noncanonical_value", "duplicate key")
        out[key] = item
    return out


def _no_float(text: str) -> object:
    raise Refused("noncanonical_value", "float")


def _no_constant(text: str) -> object:
    raise Refused("noncanonical_value", "non-finite")


def parse(raw: bytes) -> object:
    """Strictly parse canonical bytes; refuse anything that is not exactly canonical."""
    if type(raw) is not bytes:
        raise Refused("noncanonical_value", "not bytes")
    try:
        text = raw.decode("ascii")
        value = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_no_float,
                           parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, Refused):
            raise
        raise Refused("noncanonical_value", "not JSON") from None
    if _decoded_canonical(value) != raw:
        raise Refused("noncanonical_value", "not in canonical form")
    return value


def _decoded_canonical(value: object) -> bytes:
    """``canonical`` of a value ``parse`` has just decoded and holds alone: the same check, the same dump and the
    same refusals. No caller can reach its containers, so the captured-bytes recheck in ``canonical`` (the
    defence against a caller mutating them on a free-threaded build) has nothing to catch. Never call this with
    a value a caller passed in: use ``canonical``."""
    try:
        _check_private(value)
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                         allow_nan=False).encode("ascii")
        if _BACKSLASH in raw and raw.find(_DEL_ESCAPE) >= 0:  # DEL: see _as_written
            raw = _as_written(value)
        return raw
    except (TypeError, ValueError, RecursionError, RuntimeError):
        raise Refused("noncanonical_value", "changed or unencodable value") from None


def _as_written(value: object) -> bytes:
    """The bytes of a checked, private, ASCII-only value with DEL written as itself, as RFC 8785 writes it.

    ``ensure_ascii`` writes DEL as ``\\u007f``; without it the encoder escapes exactly what RFC 8785
    escapes, and the text is ASCII already. The escaping encoder stays the fast path: this second pass runs only
    when its bytes hold ``\\u007f`` (a DEL, or a backslash written before the text ``u007f``). The search for
    that is gated on one byte search for a backslash, which most canonical bytes do not hold."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("ascii")
