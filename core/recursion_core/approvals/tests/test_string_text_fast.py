"""approvals.effects._string_text: the encoder and generated-regex paths write what master's loop wrote (Rex-3).

The oracle is master's loop, frozen here, over the module's own ``_NOT_SHOWN_RAW``. Every code point is checked
alone and in blocks of 4096 for both ``display`` values; unlike control.methods, a lone surrogate is written,
not refused, and stays so.
"""

from __future__ import annotations

import unittest

from recursion_core.approvals import effects
from recursion_core.approvals.effects import _NOT_SHOWN_RAW, _SHORT_ESCAPES, _string_text, text_of


def _shown_raw(point):
    return not any(first <= point <= last for first, last in _NOT_SHOWN_RAW)


def _u_escape(point):
    if point >= 0x10000:
        point -= 0x10000
        return "\\u%04x\\u%04x" % (0xD800 + (point >> 10), 0xDC00 + (point & 0x3FF))
    return "\\u%04x" % point


def oracle(text, display):
    out = ['"']
    for ch in text:
        point = ord(ch)
        if point in _SHORT_ESCAPES:
            out.append(_SHORT_ESCAPES[point])
        elif point < 0x20:
            out.append("\\u%04x" % point)
        elif display and not _shown_raw(point):
            out.append(_u_escape(point))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


class StringTextFastPathTest(unittest.TestCase):
    def test_every_code_point_alone_for_both_display_values(self):
        for display in (False, True):
            differ = [hex(point) for point in range(0x110000)
                      if _string_text(chr(point), display) != oracle(chr(point), display)]
            self.assertEqual(differ, [], display)

    def test_every_code_point_between_ascii_without_display(self):
        differ = [hex(point) for point in range(0x110000)
                  if _string_text("a" + chr(point) + "z", False) != oracle("a" + chr(point) + "z", False)]
        self.assertEqual(differ, [])

    def test_every_code_point_in_blocks_of_4096_for_both_display_values(self):
        for display in (False, True):
            for start in range(0, 0x110000, 4096):
                text = "".join(chr(point) for point in range(start, start + 4096))
                self.assertEqual(_string_text(text, display), oracle(text, display), (display, hex(start)))

    def test_the_display_class_is_the_list_with_the_two_short_printables(self):
        for first, last in _NOT_SHOWN_RAW:
            for point in (first, last):
                self.assertIsNotNone(effects._DISPLAY_ESCAPED.fullmatch(chr(point)), hex(point))
            for point in (first - 1, last + 1):
                if 0 <= point < 0x110000:
                    hit = effects._DISPLAY_ESCAPED.fullmatch(chr(point)) is not None
                    self.assertEqual(hit, not _shown_raw(point) or point in (0x22, 0x5C), hex(point))

    def test_a_str_subclass_and_text_of_are_written_as_before(self):
        class Key(str):
            pass

        for display in (False, True):
            for text in ("plain", "\u202e\n\x7f", "\U000e0001\ud800", '"\\'):
                self.assertEqual(_string_text(Key(text), display), oracle(text, display))
            value = {"\u2028k": ["\ufeff", "ok", {"z": "\U0010ffff"}]}
            expected = ("{" + oracle("\u2028k", display) + ":[" + oracle("\ufeff", display) + "," + oracle("ok", display)
                        + ",{" + oracle("z", display) + ":" + oracle("\U0010ffff", display) + "}]}")
            self.assertEqual(text_of(value, display), expected)


if __name__ == "__main__":
    unittest.main()
