"""Byte equivalence and work counts for the turn, event, scanner and repaint paths."""

import random
import unittest
from unittest import mock

from recursion_core.events.tests import test_events_wire_and_prepare_rex_contracts as wire
from recursion_core.tui import damage, sanitize, swar, view

CASES = 1024
TEXT = ("", "abc", " ", "\x00", "\x1b[31m", "\x7f", "\x9b", "\u754c", "e\u0301", "\u20dd",
        "\u1161", "\U0001f44d\U0001f3fe", "\U0001f1eb", "\u202e", "\ud800", "\udfff", "\ufe0f")
STYLES = (None, "unknown", "header", "selected", "error", "STALE", "prompt")


def random_text(rng):
    return "".join(rng.choices(TEXT, k=rng.randrange(9)))


def scalar_spans(data):
    """Locate the starts one byte at a time, independent of word masks."""
    spans = []
    i = 0
    while i < len(data):
        if 32 <= data[i] < 127:
            i += 1
        else:
            end, kind = swar._classify(data, i, len(data))
            spans.append((i, end, kind))
            i = end
    return spans


def repaint(frame, color, width, height):
    """Full repaint from cell counts and the terminal erase rules."""
    rows = frame[:height]
    measured = [(sum(map(sanitize.cell_width, text)), view.has_uncertain_width(text)) for text, _ in rows]
    home = "\x1b[H"
    clear = "\x1b[J"
    if not rows:
        return home + clear
    last, uncertain = measured[-1]
    clear_screen = width is None or (height is None and (last >= width or uncertain))
    result = []
    for (text, style), (cells, unsure) in zip(rows, measured):
        code = view._SGR.get(style) if color else None
        line = view.inert(text)
        if code:
            line = f"\x1b[{code}m{line}\x1b[0m"
        if not clear_screen:
            if unsure or (cells >= width and not text.isascii()):
                line = "\x1b[K" + line
            elif cells < width:
                line += "\x1b[K"
        result.append(line)
    body = "\r\n".join(result)
    if clear_screen:
        return home + clear + body
    if last < width and not uncertain:
        return home + body + clear
    return home + body + ("\r\n" + clear if len(rows) < height else "")


def row_command(index, old, new, width):
    text, style = new
    layer = damage.layer_of(style)
    if old is None or new == old:
        return ("text", index, 0, text, style, layer)
    if not text:
        return ("clear", index, 0, "", None, layer)
    before, previous_style = old
    start = 0
    if (style == previous_style and not any(map(view.has_uncertain_width, (text, before)))
            and (text.isascii() or sum(map(sanitize.cell_width, text)) < width)):
        for left, right in zip(before, text):
            if left != right:
                break
            start += 1
        while start and any(start < len(t) and sanitize.cell_width(t[start]) == 0 for t in (before, text)):
            start -= 1
    return ("text", index, sum(map(sanitize.cell_width, text[:start])), text[start:], style, layer)


class EquivalenceTests(unittest.TestCase):
    def test_event_text_and_turn_blob_boundaries(self):
        rng = random.Random(210)
        for seq in range(1, CASES + 1):
            text = random_text(rng)
            payload = {"text": text, "index": seq, "values": [None, True, -0.0, text]}
            event = wire.event(payload)
            self.assertEqual(wire.answer(wire.new_event_text, event, seq), wire.answer(wire.old_event_text, event, seq))
            size = len(text.encode("utf-8", "surrogatepass"))
            limit = max(1, size + rng.randrange(-1, 2))
            turn = wire.turn(payload)
            prepared = wire.answer(lambda: tuple(wire.bare_log(limit)._prepare(turn)))
            self.assertEqual(prepared, wire.answer(wire.old_prepare, turn, limit))

    def test_every_byte_in_each_word_position(self):
        for offset in range(8):
            for byte in range(256):
                data = b" " * offset + bytes([byte]) + b"~" * 8
                self.assertEqual(swar.find_controls(data), scalar_spans(data))

    def test_mixed_streams(self):
        rng = random.Random(211)
        for _ in range(CASES):
            data = b"." * rng.randrange(32) + random_text(rng).encode("utf-8", "surrogatepass") + rng.randbytes(12)
            self.assertEqual(swar.find_controls(data), scalar_spans(data))
            cut = rng.randrange(len(data) + 1)
            stream = swar.SwarSanitizer()
            got = stream.feed(data[:cut]) + stream.feed(data[cut:]) + stream.flush()
            self.assertEqual(got, sanitize.sanitize(data))

    def test_frame_bytes_and_damage_commands(self):
        rng = random.Random(212)
        for i in range(CASES):
            height = rng.randrange(25)
            width = rng.randrange(1, 65)
            old = [(random_text(rng), rng.choice(STYLES)) for _ in range(height)]
            rows = old.copy()
            for j, (text, style) in enumerate(old):
                if rng.randrange(3):
                    prefix = text[:rng.randrange(len(text) + 1)]
                    rows[j] = (prefix + random_text(rng), style if i % 2 else rng.choice(STYLES))
            full = i % 11 == 0
            changed = [j for j in range(height) if full or old[j] != rows[j]]
            regions = damage.merge_regions(changed)
            commands = [row_command(j, None if full else old[j], rows[j], width)
                        for top, bottom in regions for j in range(top, bottom)]
            commands.sort(key=lambda c: (damage.PAINTERS.index(c[-1]), c[1]))
            if full:
                commands.insert(0, ("clear", None, 0, "", None, damage.CHROME))
            self.assertEqual(damage.plan(old, rows, width, height, full=full),
                             (width, height, tuple(regions), tuple(commands)))
            w = None if i % 7 == 0 else width
            h = rng.choice((None, height + 1, max(1, height - 1)))
            color = bool(i % 2)
            expected = repaint(rows, color, w, h).encode()
            self.assertEqual(view.to_ansi(rows, color, width=w, height=h).encode(), expected)


class WorkTests(unittest.TestCase):
    def test_unchanged_rows_need_no_merge(self):
        rows = [("same", None)] * 80
        with mock.patch.object(damage, "merge_regions", wraps=damage.merge_regions) as merge:
            self.assertEqual(damage.plan(rows, rows.copy(), 80, 80).commands, ())
            merge.assert_not_called()

    def test_sized_repaint_measures_wide_last_row_once(self):
        rows = [("abc", None), ("\u754c", "prompt")]
        with mock.patch.object(view, "_row_width", wraps=view._row_width) as measure:
            view.to_ansi(rows, True, width=4, height=2)
            measure.assert_called_once_with("\u754c")

    def test_adjacent_non_ascii_spans_need_no_word_load(self):
        data = "\u754c\U0001f642\x1b".encode() * 16
        with mock.patch.object(swar, "_WORD", wraps=swar._WORD) as word:
            self.assertEqual(swar.find_controls(data), scalar_spans(data))
            word.unpack_from.assert_not_called()


if __name__ == "__main__":
    unittest.main()
