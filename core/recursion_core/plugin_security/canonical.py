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

``canonical`` writes a container once for each place that holds it, so a few nested lists that share
their members can stand for more output than memory holds. It refuses a value of more than
``_MAX_ITEMS`` items, counted as written; ``check_value`` and ``parse`` hold the same limit, so ``parse``
never returns a value ``canonical`` would refuse to write.

``parse`` is the strict reader for bytes that arrive over the protocol: it refuses
duplicate keys, floats, non-finite numbers, out-of-range integers, non-ASCII text and
any input that does not round-trip to the identical bytes (an escaped DEL among them).

``CANONICAL_PROFILE_V0`` names this form as an approval record's ``digest_form`` carries it;
``CANONICAL_PROFILE_JCS`` names the full RFC 8785 form over UTF-8 text that it is a subset of.
"""

from __future__ import annotations

import json, os, sys
from functools import wraps
from itertools import islice

from .errors import Refused

__all__ = ["CANONICAL_PROFILE_JCS", "CANONICAL_PROFILE_V0", "MAX_INT", "canonical", "parse", "check_value"]

CANONICAL_PROFILE_V0 = "csl-cj/v0"
CANONICAL_PROFILE_JCS = "rfc8785/v1"
MAX_INT = 2**53 - 1
_MIN_INT = -MAX_INT
_MAX_DEPTH = 32
_MAX_ITEMS = 2**20  # list items and dict members one value may hold as written, shared ones counted each time
_BACKSLASH = 0x5C  # every escape the encoder writes starts with one, and most canonical bytes hold none
_DEL_ESCAPE = b"\\u007f"  # how ensure_ascii writes DEL; RFC 8785 writes DEL as itself


def _type_name(value: object) -> str:
    """The name of ``value``'s type as ``type`` keeps it; a metaclass can make ``__name__`` raise."""
    return type.__dict__["__name__"].__get__(type(value))


def check_value(value: object, depth: int = 0) -> None:
    """Raise ``Refused('noncanonical_value')`` unless ``value`` fits the form, ``_MAX_ITEMS`` included."""
    if depth > _MAX_DEPTH:
        raise Refused("noncanonical_value", "too deep")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if _MIN_INT <= value <= MAX_INT:
            return
        raise Refused("noncanonical_value", "integer out of range")
    if type(value) is str:
        if value.isascii():
            return
        raise Refused("noncanonical_value", "non-ASCII text")
    if type(value) is list or type(value) is tuple or type(value) is dict:
        _check_items(value, depth, [_MAX_ITEMS])
        return
    raise Refused("noncanonical_value", _type_name(value))


def _check_items(value: object, depth: int, left: list) -> None:
    """``check_value`` for a container the caller may still hold; ``left`` holds how many more items it may visit.

    Each item is counted as it is reached, not by ``len`` beforehand: another thread can make a list longer
    while it is walked.
    """
    if depth > _MAX_DEPTH:
        raise Refused("noncanonical_value", "too deep")
    is_dict = type(value) is dict
    try:
        for item in (value.items() if is_dict else value):
            left[0] -= 1
            if left[0] < 0:
                raise Refused("noncanonical_value", "too many items")
            if is_dict:
                key, item = item
                if type(key) is not str or not key.isascii():
                    raise Refused("noncanonical_value", "key")
            if type(item) is list or type(item) is tuple or type(item) is dict:
                _check_items(item, depth + 1, left)
            else:
                check_value(item, depth + 1)
    except RuntimeError:
        raise Refused("noncanonical_value", "changed or unencodable value") from None


def _take(value: object, left: list) -> None:
    """Count every item of a private container against ``left``, before any of them is visited."""
    left[0] -= len(value)
    if left[0] < 0:
        raise Refused("noncanonical_value", "too many items")


def _snapshot(value: object, depth: int = 0, left: list | None = None) -> object:
    """A private copy of ``value`` for the C encoder: no caller can reach its containers.

    The one read of a caller's containers: each copy stops at the limit, however large the container is by then, and
    only the copy is counted and checked, so no change by another thread gets work past ``_MAX_ITEMS``. ``left``
    holds how many more items this copy may take. Refuses as ``check_value`` does. An accepted leaf one level
    down is checked in the loop and kept as it is; anything else is passed down.
    """
    kind = type(value)
    if depth > _MAX_DEPTH or (kind is not dict and kind is not list and kind is not tuple):
        check_value(value, depth)
        return value
    left = [_MAX_ITEMS] if left is None else left
    if kind is list:
        value = value[:left[0] + 1]  # one item over is enough to refuse, however long the list is by now
    elif kind is dict:
        if len(value) > left[0]:  # not worth a copy
            raise Refused("noncanonical_value", "too many items")
        # The dict can grow after that check, and ``value.copy()`` would copy all of it. The copy is a list of pairs
        # until each key is known to be a ``str``: building a dict would run another type's own ``__hash__``.
        try:
            entries = iter(value.items())
            value = list(islice(entries, left[0]))
            for _ in entries:  # a member past the limit is reached, never kept
                raise Refused("noncanonical_value", "too many items")
        except RuntimeError:
            raise Refused("noncanonical_value", "changed or unencodable value") from None
    _take(value, left)
    leaf = depth < _MAX_DEPTH
    if kind is dict:
        out = {}
        for key, item in value:
            if type(key) is not str or not key.isascii():
                raise Refused("noncanonical_value", "key")
            out[key] = (item if leaf and (item is None or type(item) is bool or (type(item) is str and item.isascii())
                                          or (type(item) is int and _MIN_INT <= item <= MAX_INT))
                        else _snapshot(item, depth + 1, left))
        return out
    return [item if leaf and (item is None or type(item) is bool or (type(item) is str and item.isascii())
                              or (type(item) is int and _MIN_INT <= item <= MAX_INT))
            else _snapshot(item, depth + 1, left)
            for item in value]


def _check_private(value: object, depth: int = 0, left: list | None = None) -> None:
    """``check_value`` for a value this module has just decoded and holds alone.

    No caller can reach its containers, so they are walked in place, not copied, and counted against
    ``_MAX_ITEMS`` as ``_snapshot`` counts them. An accepted leaf one level down is checked in the loop;
    anything else is passed down.
    """
    kind = type(value)
    if depth > _MAX_DEPTH or (kind is not dict and kind is not list):
        check_value(value, depth)
        return
    left = [_MAX_ITEMS] if left is None else left
    _take(value, left)
    leaf = depth < _MAX_DEPTH
    if kind is dict:
        for key, item in value.items():
            if type(key) is not str or not key.isascii():
                raise Refused("noncanonical_value", "key")
            if not (leaf and (item is None or type(item) is bool or (type(item) is str and item.isascii())
                              or (type(item) is int and _MIN_INT <= item <= MAX_INT))):
                _check_private(item, depth + 1, left)
        return
    for item in value:
        if not (leaf and (item is None or type(item) is bool or (type(item) is str and item.isascii())
                          or (type(item) is int and _MIN_INT <= item <= MAX_INT))):
            _check_private(item, depth + 1, left)


def _canonical_py(value: object) -> bytes:
    """Return the canonical bytes of ``value`` or refuse."""
    try:
        scalar = type(value) is not dict and type(value) is not list and type(value) is not tuple
        # ``_snapshot`` alone reads a caller's container, and once. A replaced ``check_value`` (see
        # ``_dispatch``) is still given the caller's value first.
        if scalar or check_value is not _ORIG_CHECK_VALUE:
            check_value(value)
        if scalar:
            # An exact checked scalar cannot change while it is encoded.
            raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                             allow_nan=False).encode("ascii")
            if _BACKSLASH in raw and raw.find(_DEL_ESCAPE) >= 0:  # DEL: see _as_written
                raw = _as_written(value)
            return raw
        # Another thread can change a caller's containers at any time, so nothing learned by walking them
        # holds afterwards, and the C encoder must never walk one: count, check and encode one private
        # copy. Then validate the captured bytes too, using a private decoded value; do not read the
        # caller's live object again or recurse through parse.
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


def _parse_py(raw: bytes) -> object:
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


_ORIG_CHECK_VALUE, _ORIG_JSON_DUMPS, _ORIG_JSON_LOADS = check_value, json.dumps, json.loads
_ND_NAME = (__package__ or "recursion_core.plugin_security") + "._native_dispatch"
_E_JCS_DETAIL = {"E_JCS_NONCANONICAL": "not in canonical form", "E_JCS_DUP_KEY": "duplicate key", "E_JCS_FLOAT": "float",
                 "E_JCS_NONFINITE": "non-finite", "E_JCS_DEPTH": "too deep", "E_JCS_INT_RANGE": "integer out of range",
                 "E_JCS_NON_ASCII": "non-ASCII text", "E_JCS_LONE_SURROGATE": "non-ASCII text",
                 "E_JCS_ID_NOT_STRING": "key", "E_JCS_SYNTAX": "not JSON", "E_JCS_BOM": "not JSON"}


class _StrictNativeUnavailable(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}" if detail else code)


_ND = None


def _load_nd():
    global _ND
    mod = _ND
    if mod is not None and sys.modules.get(_ND_NAME) is mod:
        return mod
    try:
        from . import _native_dispatch as mod
    except ImportError:
        return None
    _ND = mod
    return mod


def _dispatch(operation, value, profile, fallback):
    if type(profile) is not str:  # a subclass answers ``==`` itself, and could name one form and get the other
        raise Refused("noncanonical_value", "E_JCS_PROFILE")
    is_v0 = profile == CANONICAL_PROFILE_V0
    _nd = _load_nd()
    if _nd is None:
        if os.environ.get("RECURSION_NATIVE", "").strip() == "1":
            raise _StrictNativeUnavailable("E_NATIVE_REQUIRED", operation)
        if is_v0: return fallback(value)
        if profile == CANONICAL_PROFILE_JCS:
            raise Refused("noncanonical_value", "E_NATIVE_UNAVAILABLE")
        raise Refused("noncanonical_value", "E_JCS_PROFILE")
    raw, mode = _nd._raw_and_mode()
    if is_v0 and (check_value is not _ORIG_CHECK_VALUE or json.dumps is not _ORIG_JSON_DUMPS
                  or json.loads is not _ORIG_JSON_LOADS):
        if mode == "auto" and os.environ.get("RECURSION_NATIVE_SHADOW") != "1":
            return fallback(value)
    try:
        if mode == "1" or (mode == "auto" and getattr(sys, "_is_gil_enabled", None) is _nd._REAL_GIL):
            fn = _nd._native_or_none(operation, mode, raw)
            if fn is not None: return fn(value, profile=profile)
        if is_v0: return fallback(value)
        return _nd._PURE[operation](value, profile=profile)
    except Exception as exc:
        reason = getattr(exc, "code", None)
        if isinstance(reason, str) and reason.startswith("E_JCS_"):
            if is_v0:
                if reason == "E_JCS_SIZE": return fallback(value)  # V0 callers enforce their own size limits.
                fallback(value)  # Preserve the pure refusal detail, even for ambiguous native codes.
                raise Refused("noncanonical_value", _E_JCS_DETAIL.get(reason, reason)) from exc
            raise Refused("noncanonical_value", reason) from exc
        raise


# Preserve the public V0 introspection contract for existing callers.
@wraps(_canonical_py, assigned=("__doc__",))
def canonical(value: object, *, profile=CANONICAL_PROFILE_V0) -> bytes:
    return _dispatch("jcs_canonicalize", value, profile, _canonical_py)


@wraps(_parse_py, assigned=("__doc__",))
def parse(raw: bytes, *, profile=CANONICAL_PROFILE_V0) -> object:
    if type(raw) is not bytes:
        raise Refused("noncanonical_value", "not bytes")
    return _dispatch("jcs_parse_strict", raw, profile, _parse_py)
