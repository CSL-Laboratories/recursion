"""The turn log's one-pass check and copy of an ordinary turn (for ``TurnLog._prepare``).

The reference, ``TurnLog._owned``, validates a turn, writes it as canonical JSON and reads that back for an owned
copy; the copy is then validated again. ``owned`` gives the same copy from one walk that checks each value as it
copies the container that holds it, and shares the texts and numbers, which cannot change.

It answers only for a turn it can prove: exact ``dict``, ``list``, ``str``, ``int``, ``float``, ``bool`` and None,
every rule of ``turn_codec.validate_record`` kept, and no surrogate in any text (the JSON round trip joins a pair
of them, which can merge or reorder keys). For anything else, a refusal included, it returns None and the caller
runs the reference, so every refusal, its reason and its order stay the reference's own. A type is compared by
``is`` alone, never by ``==`` or a set's lookup: a metaclass may answer those as it likes.

Free-threaded builds: nothing here is written after import. Each container is copied by one ``dict.copy`` or
``list.copy`` before it is read, and only the copy is checked and kept, so a caller that changes its turn in
another thread cannot put an unchecked value into the log. Python stdlib only; no I/O.
"""

from __future__ import annotations

import json
from math import isfinite

from recursion_core.events import turn_codec as C

__all__ = ['canonical', 'owned']

_LOW, _HIGH = -C.MAX_SEQ - 1, C.MAX_SEQ
# ``turn_codec.canonical``'s options, less the circular-reference markers.
_ENCODER = json.JSONEncoder(sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False,
                            check_circular=False)


class _NotPlain(ValueError):
    """The turn is the reference's to answer."""


def _own(value, depth: int, budget: list):
    """An owned copy of a container, keys sorted as the canonical text has them; ``depth`` is its own depth."""
    kind = type(value)
    names = None
    if kind is dict:
        value = value.copy()
        if not all([type(name) is str for name in value]):
            raise _NotPlain
        C._charge(budget, sum(map(len, value)))
        if not all(map(str.isascii, value)):
            ''.join(value).encode('utf-8')          # refuses a surrogate (UnicodeEncodeError, a ValueError)
        names = sorted(value)
        out = [value[name] for name in names]
    elif kind is list:
        out = value.copy()
    else:
        raise _NotPlain
    if out and depth >= C.MAX_DEPTH:
        raise _NotPlain
    # Match _check_value, charging each occurrence even for shared containers.
    C._charge(budget, len(out))
    kind = type(out[0]) if out else None
    if kind is int and all([type(inner) is int for inner in out]):
        if min(out) < _LOW or max(out) > _HIGH:
            raise _NotPlain
    elif kind is str and all([type(inner) is str and inner.isascii() for inner in out]):
        C._charge(budget, sum(map(len, out)))
    else:
        for index, inner in enumerate(out):
            kind = type(inner)
            if kind is str:
                C._charge(budget, len(inner))
                if not inner.isascii():
                    inner.encode('utf-8')
            elif kind is int:
                if not _LOW <= inner <= _HIGH:
                    raise _NotPlain
            elif kind is float:
                if not isfinite(inner):
                    raise _NotPlain
            elif kind is not bool and inner is not None:
                out[index] = _own(inner, depth + 1, budget)
    return out if names is None else dict(zip(names, out))


def _turn(turn: dict) -> dict:
    turn = turn.copy()
    if len(turn) != 3 or not all([type(name) is str for name in turn]):
        raise _NotPlain
    turn_id, kind, payload = turn['turn_id'], turn['kind'], turn['payload']
    if (type(turn_id) is not str or type(kind) is not str or type(payload) is not dict or kind not in C.KINDS
            or not C._TURN_ID.fullmatch(turn_id)):
        raise _NotPlain
    payload = payload.copy()
    if len(payload) > C.MAX_FIELDS or not all([type(name) is str for name in payload]):
        raise _NotPlain
    field, own = C._FIELD.fullmatch, {}
    budget = [C.MAX_LENGTH]
    C._charge(budget, len(payload))
    for name in sorted(payload):
        if not field(name):
            raise _NotPlain
        value = payload[name]
        what = type(value)
        if what is str:
            # Any text may become a side-blob, whose size is bounded. An ASCII text has a byte for each character.
            if (len(value) if value.isascii() else len(value.encode('utf-8'))) > C.MAX_LENGTH:
                raise _NotPlain
        elif what is int:
            if not _LOW <= value <= _HIGH:
                raise _NotPlain
        elif what is float:
            if not isfinite(value):
                raise _NotPlain
        elif what is not bool and value is not None:
            value = _own(value, 1, budget)
        own[name] = value
    return {'kind': kind, 'payload': own, 'turn_id': turn_id}


def owned(turn) -> dict | None:
    """The turn as the reference (``TurnLog._owned``) reads it back, or None: ask the reference."""
    if type(turn) is not dict:
        return None
    try:
        return _turn(turn)
    except (KeyError, ValueError, RecursionError):
        return None


def canonical(body: dict) -> bytes:
    """``turn_codec.canonical`` of a body made from an owned turn, which holds no circular reference."""
    return _ENCODER.encode(body).encode('ascii')
