"""``csl-cj/v0`` writes U+007F (DEL) as RFC 8785 does, so on everything it accepts its bytes are the RFC 8785 bytes.

The C encoder, with ``ensure_ascii``, writes DEL as ``\\u007f``; RFC 8785 writes it raw. DEL was the one ASCII
character the two spelled differently, so a digest over ``csl-cj/v0`` bytes could not be recomputed by an RFC 8785
implementation. The form now writes DEL as itself. Held here: for every ASCII character, DEL included, in a key and
in a string, at every depth, ``canonical`` and the published ``canonical_v0`` give the bytes of
``conformance.rules.text_of``, the published RFC 8785 writer; ``parse`` takes those bytes back and refuses the
escaped spelling as not canonical; non-ASCII text is still refused; and the two profile names are the ones an
approval record already carries. A field that refuses DEL (a manifest version, a profile's model) still refuses it
with its own code, since the bytes now reach its check.
"""

from __future__ import annotations

import importlib
import inspect
import json
import os
import random
import sys
import unittest
from pathlib import Path

ROOT = Path(os.path.abspath(__file__)).parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from conformance import rules  # noqa: E402
from recursion_core.approvals.effects import DIGEST_FORMS  # noqa: E402
from recursion_core.plugin_security.errors import Refused  # noqa: E402

# The package exports a function named ``canonical`` over the submodule attribute (as test_r4_validation notes).
cj = importlib.import_module("recursion_core.plugin_security.canonical")

DEL = chr(0x7F)
ASCII = tuple(chr(point) for point in range(0x80))


def jcs(value: object) -> bytes:
    return rules.text_of(value).encode("utf-8")


class DelSpellingTests(unittest.TestCase):
    def test_del_is_the_one_character_the_escaping_encoder_spells_differently(self) -> None:
        differs = [ch for ch in ASCII if json.dumps(ch, ensure_ascii=True).encode("ascii") != jcs(ch)]
        self.assertEqual(differs, [DEL])

    def test_del_is_written_as_itself_at_every_depth(self) -> None:
        cases = (
            (DEL, b'"\x7f"'),
            ("a" + DEL + "b", b'"a\x7fb"'),
            (["x", DEL], b'["x","\x7f"]'),
            ({"k": DEL}, b'{"k":"\x7f"}'),
            ({DEL: 1}, b'{"\x7f":1}'),
            ({"a": [{"b": {DEL + "c": "q" + DEL}}]}, b'{"a":[{"b":{"\x7fc":"q\x7f"}}]}'),
            ([[[[DEL]]]], b'[[[["\x7f"]]]]'),
            ("\\" + "u007f", b'"\\\\u007f"'),
        )
        for value, raw in cases:
            with self.subTest(value=repr(value)):
                self.assertEqual(cj.canonical(value), raw)
                self.assertEqual(jcs(value), raw)
                self.assertEqual(rules.canonical_v0(value), raw)
        self.assertEqual(cj.canonical(("t", DEL)), b'["t","\x7f"]')

    def test_parse_takes_the_raw_spelling_back(self) -> None:
        for raw, value in ((b'"\x7f"', DEL), (b'{"\x7f":["\x7f"]}', {DEL: [DEL]}), (b'"\\\\u007f"', "\\u007f")):
            with self.subTest(raw=raw):
                self.assertEqual(cj.parse(raw), value)

    def test_parse_refuses_the_escaped_spelling(self) -> None:
        for raw in (b'"\\u007f"', b'{"a":"\\u007f"}', b'{"a":"x\\u007fy"}', b'["\\u007f"]', b'[["\\u007f"]]',
                    b'{"\\u007f":1}', b'{"a":{"\\u007f":1}}', b'"\\u007F"'):
            with self.subTest(raw=raw):
                with self.assertRaises(Refused) as ctx:
                    cj.parse(raw)
                self.assertEqual(ctx.exception.code, "noncanonical_value")
                self.assertEqual(ctx.exception.detail, "not in canonical form")

    def test_non_ascii_text_is_still_refused(self) -> None:
        for value in ("\x80", "\xe9", {"k": "\u2028"}, {"\U0001f600": 1}, ["\ud800"]):
            with self.subTest(value=repr(value)):
                with self.assertRaises(Refused) as ctx:
                    cj.canonical(value)
                self.assertEqual(ctx.exception.code, "noncanonical_value")
                with self.assertRaises(rules.Refused):
                    rules.canonical_v0(value)


class JcsSubsetTests(unittest.TestCase):
    def test_every_ascii_character_gives_the_rfc8785_bytes(self) -> None:
        for char in ASCII:
            for value in (char, "a" + char + "b", {"k": char}, {char: char}, {"x" + char: [char, {char: 1}]}):
                with self.subTest(point=ord(char), value=repr(value)):
                    raw = cj.canonical(value)
                    self.assertEqual(raw, jcs(value))
                    self.assertEqual(raw, rules.canonical_v0(value))
                    self.assertEqual(cj.parse(raw), json.loads(raw))

    def test_random_accepted_values_give_the_rfc8785_bytes_and_parse_back(self) -> None:
        rnd = random.Random(0x7F)

        def text():
            return "".join(rnd.choice(ASCII) for _ in range(rnd.randrange(0, 12)))

        def value(depth):
            pick = rnd.randrange(7 if depth < 4 else 4)
            if pick == 0:
                return text()
            if pick == 1:
                return rnd.randint(-cj.MAX_INT, cj.MAX_INT)
            if pick == 2:
                return rnd.choice((True, False, None))
            if pick == 3:
                return rnd.choice((0, -1, 1, cj.MAX_INT, -cj.MAX_INT))
            if pick in (4, 5):
                return {text(): value(depth + 1) for _ in range(rnd.randrange(0, 5))}
            return [value(depth + 1) for _ in range(rnd.randrange(0, 5))]

        for _ in range(1500):
            item = value(0)
            raw = cj.canonical(item)
            self.assertEqual(raw, jcs(item))
            self.assertEqual(raw, rules.canonical_v0(item))
            self.assertEqual(cj.parse(raw), item)


class ProfileNameTests(unittest.TestCase):
    def test_the_profile_names_are_the_ones_a_record_carries(self) -> None:
        self.assertEqual(cj.CANONICAL_PROFILE_V0, "csl-cj/v0")
        self.assertEqual(cj.CANONICAL_PROFILE_JCS, "rfc8785/v1")
        self.assertEqual(DIGEST_FORMS, {"engine_tool": cj.CANONICAL_PROFILE_JCS,
                                        "plugin_effect": cj.CANONICAL_PROFILE_V0})
        self.assertEqual(rules.DIGEST_FORMS, DIGEST_FORMS)
        self.assertIn("CANONICAL_PROFILE_V0", cj.__all__)
        self.assertIn("CANONICAL_PROFILE_JCS", cj.__all__)

    def test_the_signatures_are_unchanged(self) -> None:
        self.assertEqual(str(inspect.signature(cj.canonical)), "(value: 'object') -> 'bytes'")
        self.assertEqual(str(inspect.signature(cj.parse)), "(raw: 'bytes') -> 'object'")
        self.assertEqual(str(inspect.signature(cj.check_value)), "(value: 'object', depth: 'int' = 0) -> 'None'")


if __name__ == "__main__":
    unittest.main()
