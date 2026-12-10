"""control.methods._string: the prebuilt-encoder path writes what master's per-character loop wrote (Rex-3).

The oracle is master's loop, frozen here. Every code point is checked alone, in context and in blocks of 4096
consecutive code points, and a lone surrogate is refused with the same ``NoCanonicalText('surrogate')``.
"""

from __future__ import annotations

import json
import unittest

from recursion_core.control import methods
from recursion_core.control.methods import NoCanonicalText, _string, canonical_text

_SHORT = {0x08: '\\b', 0x09: '\\t', 0x0A: '\\n', 0x0C: '\\f', 0x0D: '\\r', 0x22: '\\"', 0x5C: '\\\\'}


def oracle(text):
    out = ['"']
    for ch in text:
        point = ord(ch)
        if 0xD800 <= point <= 0xDFFF:
            raise NoCanonicalText('surrogate')
        out.append(_SHORT.get(point) or ('\\u%04x' % point if point < 0x20 else ch))
    out.append('"')
    return ''.join(out)


def outcome(write, text):
    try:
        return write(text)
    except NoCanonicalText as exc:
        return ('refused', type(exc).__name__, str(exc))


class StringFastPathTest(unittest.TestCase):
    def test_every_code_point_alone_and_between_ascii(self):
        differ = [hex(point) for point in range(0x110000)
                  for text in (chr(point), 'a' + chr(point) + 'z') if outcome(_string, text) != outcome(oracle, text)]
        self.assertEqual(differ, [])

    def test_every_code_point_in_blocks_of_4096(self):
        for start in range(0, 0x110000, 4096):
            text = ''.join(chr(point) for point in range(start, start + 4096) if not 0xD800 <= point <= 0xDFFF)
            self.assertEqual(_string(text), oracle(text), hex(start))

    def test_a_lone_surrogate_anywhere_is_refused_as_before(self):
        for text in ('\ud800', 'abc\udfff', '\u00e9\udc00', '\U0001f600\ud83d', 'x' * 5000 + '\udbff'):
            with self.assertRaises(NoCanonicalText) as refused:
                _string(text)
            self.assertEqual(str(refused.exception), 'surrogate')

    def test_a_str_subclass_is_written_as_before(self):
        class Text(str):
            pass

        for text in ('plain', 'e\u00e9\n\t', '\U0001f600"\\', '\u2028\u007f'):
            self.assertEqual(_string(Text(text)), oracle(text))

    def test_canonical_text_of_long_values_is_unchanged(self):
        long = ''.join(chr(point) for point in range(0x20, 0x3000)) * 4
        self.assertEqual(canonical_text({'k': long, 'e': '\u2029\x00'}),
                         '{"e":' + oracle('\u2029\x00') + ',"k":' + oracle(long) + '}')

    def test_one_encoder_built_once_and_not_ascii_only(self):
        self.assertIsInstance(methods._TEXT, json.JSONEncoder)
        self.assertFalse(methods._TEXT.ensure_ascii)


if __name__ == '__main__':
    unittest.main()
