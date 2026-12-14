"""plugin_security.canonical.parse: one private pass gives master's answer for every input (Rex-3).

``canonical`` keeps its dumps, loads, check, dumps sequence for caller-owned values; only ``parse``, whose value
it has just decoded and holds alone, skips the recheck. The oracle is master's ``parse``, frozen here.
"""

from __future__ import annotations

import importlib
import json
import random
import unittest
from unittest import mock

from recursion_core.plugin_security.canonical import MAX_INT, canonical, parse
from recursion_core.plugin_security.errors import Refused

# The package exports a function named ``canonical`` over the submodule attribute (as test_r4_validation notes).
module = importlib.import_module("recursion_core.plugin_security.canonical")


def master_parse(raw):
    if type(raw) is not bytes:
        raise Refused("noncanonical_value", "not bytes")
    try:
        text = raw.decode("ascii")
        value = json.loads(text, object_pairs_hook=module._no_duplicates, parse_float=module._no_float,
                           parse_constant=module._no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, Refused):
            raise
        raise Refused("noncanonical_value", "not JSON") from None
    if canonical(value) != raw:
        raise Refused("noncanonical_value", "not in canonical form")
    return value


def outcome(read, raw):
    try:
        return ("ok", read(raw))
    except Refused as exc:
        return ("refused", exc.code, exc.detail)


def values(rnd, depth=0):
    kind = rnd.randrange(9 if depth < 6 else 6)
    if kind == 0:
        return None
    if kind == 1:
        return rnd.choice((True, False))
    if kind == 2:
        return rnd.choice((0, 1, -1, MAX_INT, -MAX_INT, MAX_INT + 1, -(MAX_INT + 1), 10 ** 30))
    if kind == 3:
        return rnd.choice(("", "a", "key", "\u00e9", "tab\there", "q\"uote", "\U0001f600"))
    if kind == 4:
        return rnd.choice((0.5, 1.0, -0.0))
    if kind == 5:
        return rnd.choice(("x" * 300, "y"))
    if kind in (6, 7):
        return {rnd.choice(("a", "b", "B", "10", "2", "\u00e9", "z")): values(rnd, depth + 1) for _ in range(rnd.randrange(4))}
    return [values(rnd, depth + 1) for _ in range(rnd.randrange(4))]


def spellings(value):
    out = []
    for keys, sep, ascii_only in ((True, (",", ":"), True), (False, (",", ":"), True), (True, (", ", ": "), True),
                                  (True, (",", ":"), False)):
        try:
            text = json.dumps(value, sort_keys=keys, separators=sep, ensure_ascii=ascii_only)
        except (TypeError, ValueError):
            continue
        out.append(text.encode("utf-8"))
    return out


class ParseSinglePassTest(unittest.TestCase):
    def test_random_values_and_their_spellings_get_masters_answer(self):
        rnd = random.Random(20261208)
        checked = 0
        for _ in range(4000):
            for raw in spellings(values(rnd)):
                self.assertEqual(outcome(parse, raw), outcome(master_parse, raw), raw[:200])
                checked += 1
        self.assertGreater(checked, 10000)

    def test_hand_written_edges_get_masters_answer(self):
        deep = lambda n: b"[" * n + b"]" * n
        cases = [b"", b" ", b"{}", b"[]", b"null", b"0", b"-0", b"1.0", b"1e3", b"NaN", b"Infinity",
                 b'{"a":1,"a":2}', b'{"b":1,"a":2}', b'{"a":1}', b'{"a": 1}', b'"\xc3\xa9"', b'"\\u00e9"',
                 b"9007199254740991", b"9007199254740992", b"-9007199254740992", b"true", b"[true,false,null]",
                 b"\xff", b"[1,]", deep(32), deep(33), deep(34), deep(2000), b'{"2":1,"10":2}', b'{"10":2,"2":1}']
        for raw in cases:
            self.assertEqual(outcome(parse, raw), outcome(master_parse, raw), raw[:60])
        for raw in ("{}", bytearray(b"{}"), memoryview(b"{}"), None):
            self.assertEqual(outcome(parse, raw), outcome(master_parse, raw), type(raw).__name__)

    def test_canonical_still_rechecks_and_parse_decodes_once(self):
        value = {"a": [1, "b", None], "c": {"d": True}}
        with mock.patch.object(module.json, "loads", wraps=json.loads) as loads:
            raw = canonical(value)
        self.assertEqual(loads.call_count, 1)  # the captured-bytes recheck of a caller's value stays
        with mock.patch.object(module.json, "loads", wraps=json.loads) as loads:
            self.assertEqual(parse(raw), value)
        self.assertEqual(loads.call_count, 1)  # parse's own decode only


if __name__ == "__main__":
    unittest.main()
