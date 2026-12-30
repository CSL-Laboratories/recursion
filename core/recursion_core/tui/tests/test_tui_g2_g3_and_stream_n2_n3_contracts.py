"""Contracts for the plain-text sanitizer path, ASCII damage prefixes and GUI stream byte progress (CSL-238).

* G2: ``sanitize`` returns an exact ``str`` of printable ASCII and LF as it is; everything else still goes
  through ``OutputSanitizer``, which starts at the first other character.
* G3: ``damage`` finds an ASCII prefix by string equality and counts ASCII columns by length; region merging
  keeps the first-minimum removal order.
* N2: a poll that lands inside a record does not become the baseline for later byte progress, and LF and CRLF
  both stay possible until the bytes rule one out. Where a poll does not tell how many repeated records are new,
  the answer is corrected once later bytes rule out what was shown.
* N3: a completed Codex item leaves the live deltas, so its id can be used again.

The reference implementations below always run. The tests named ``baseline`` also load the modules as they were
before the change from git history, and skip where that history is not available. Benchmarks run only with
``RECURSION_RUN_BENCH=1``.
"""

from __future__ import annotations

import json
import os
import pickle
import random
import subprocess
import sys
import time
import tracemalloc
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon import control_adapter
from recursion_core.gui import workspace_stream
from recursion_core.tui import damage, sanitize

ROOT = Path(__file__).resolve().parents[4]
BASELINE = "13153c2faf36030ea379b24e051cab867550a920"  # the parent of this change
BEFORE_ITEM_FIX = "2138d6967d75596e5ef1406845fa1831a7f7c0ca"  # the last commit that doubled a reused item id
SANITIZE, DAMAGE = "core/recursion_core/tui/sanitize.py", "core/recursion_core/tui/damage.py"
STREAM = "core/recursion_core/gui/workspace_stream.py"
RUN_BENCH = os.environ.get("RECURSION_RUN_BENCH") == "1"


def load_at(rev: str, path: str) -> types.ModuleType:
    """The module at ``path`` as committed in ``rev``, loaded in memory; skips when git cannot supply it."""

    try:
        done = subprocess.run(["git", "-C", str(ROOT), "show", f"{rev}:{path}"], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise unittest.SkipTest(f"git is not available: {type(exc).__name__}") from exc
    if done.returncode != 0:
        raise unittest.SkipTest(f"{rev[:12]} is not in this checkout's history")
    module = types.ModuleType(f"baseline_{Path(path).stem}")
    exec(compile(done.stdout.decode("utf-8"), f"{rev[:12]}:{path}", "exec"), module.__dict__)
    return module


# -- reference implementations ----------------------------------------------------------------------
def reference_sanitize(text):
    s = sanitize.OutputSanitizer()
    return s.feed(text) + s.flush()


def reference_columns(text) -> int:
    return sum(sanitize.cell_width(ch) for ch in text)


def reference_prefix(old, new) -> int:
    width = sanitize.cell_width
    k, n = 0, min(len(old), len(new))
    while k < n and old[k] == new[k]:
        k += 1
    while k > 0 and ((k < len(new) and width(new[k]) == 0) or (k < len(old) and width(old[k]) == 0)):
        k -= 1
    return k


def reference_merge(changed, limit=damage.MAX_REGIONS):
    """The original rule: while there are too many runs, close the first of the smallest gaps."""

    runs: list[list[int]] = []
    for r in sorted(set(changed)):
        if runs and runs[-1][1] == r:
            runs[-1][1] = r + 1
        else:
            runs.append([r, r + 1])
    while len(runs) > max(1, limit):
        gaps = [runs[i + 1][0] - runs[i][1] for i in range(len(runs) - 1)]
        i = gaps.index(min(gaps))
        runs[i:i + 2] = [[runs[i][0], runs[i + 1][1]]]
    return [(a, b) for a, b in runs]


# -- inputs -----------------------------------------------------------------------------------------
class PlainSubclass(str):
    pass


class _EqualsStr(type):
    def __eq__(cls, other):
        return other is str or type.__eq__(cls, other)

    def __hash__(cls):
        return hash(str)


class SpoofedStr(str, metaclass=_EqualsStr):
    """Compares equal to ``str`` as a type and claims to be plain ASCII."""

    def isascii(self):
        return True

    def isprintable(self):
        return True


PLAIN = [chr(o) for o in range(0x20, 0x7F)] + ["\n"] * 6
HOSTILE = (
    "\x1b", "\x1b[31m", "\x1b[0m", "\x1b[2J", "\x1b[", "\x1b]0;title\x07", "\x1b]52;c;AAAA\x1b\\", "\x1b]8;;",
    "\x1bP1$r\x1b\\", "\x1b(B", "\r", "\r\n", "\t", "\x00", "\x07", "\x08", "\x0b", "\x0c", "\x18", "\x1a", "\x1f",
    "\x7f", "\x80", "\x85", "\x90", "\x9b31m", "\x9c", "\x9d", "\x9f", "\u200b", "\u202e", "\u2028", "\u2029",
    "\ufeff", "\ufe0f", "\u3164", "\ue000", "\ud800", "\udfff", "\u00e9", "e\u0301", "\u4e2d", "\U0001f600",
    "\U000e0001", "\u27e6CSI\u27e7",
)
ROW_POOL = (
    "a", "b", "c", " ", "-", "xy", "\u00e9", "e\u0301", "\u0301", "\u20dd", "\u4e2d", "\u65e5", "\uff21", "\u2026",
    "\u1100\u1161", "\u1160", "\ud7b0", "\U0001f44d\U0001f3fd", "\U0001f1e7\U0001f1f7", "\U0001f600",
)
STYLES = (None, None, None, "header", "error", "UNCERTAIN", "prompt", "selected", "STALE")


def plain_text(rng: random.Random, size: int) -> str:
    return "".join(rng.choice(PLAIN) for _ in range(size))


def hostile_text(rng: random.Random) -> str:
    parts = [plain_text(rng, rng.randrange(12)) for _ in range(rng.randrange(1, 5))]
    parts.insert(rng.randrange(len(parts) + 1), rng.choice(HOSTILE))
    if rng.random() < 0.5:
        parts.insert(rng.randrange(len(parts) + 1), rng.choice(HOSTILE))
    return "".join(parts)


def sanitize_cases() -> list:
    rng = random.Random(20261229)
    cases: list = ["", "\n", "~", " ", "\n\n\n", "x" * 5000, "\x1b" + "[" + "1" * (sanitize.MAX_SEQ + 5) + "m"]
    cases += [chr(o) for o in range(0x100)] + ["ab" + chr(o) + "cd\n" for o in range(0x100)] + list(HOSTILE)
    cases += [plain_text(rng, rng.randrange(1, 200)) for _ in range(400)]
    cases += [hostile_text(rng) for _ in range(600)]
    cases += [kind(text) for kind in (PlainSubclass, SpoofedStr)
              for text in [plain_text(rng, 30) for _ in range(60)] + [hostile_text(rng) for _ in range(60)]]
    cases += [text.encode("utf-8", "surrogatepass") for text in [hostile_text(rng) for _ in range(60)]]
    return cases


def random_row(rng: random.Random, width: int, ascii_only: bool):
    pool = ROW_POOL[:6] if ascii_only else ROW_POOL
    text = "".join(rng.choice(pool) for _ in range(rng.choice((0, 1, width // 2, width, width + 3))))
    text = sanitize.clip(text, width)
    if rng.random() < 0.05:
        text = PlainSubclass(text)
    return text, rng.choice(STYLES)


def edited(rng: random.Random, row, width: int, ascii_only: bool):
    text, style = row
    pool = ROW_POOL[:6] if ascii_only else ROW_POOL
    kind = rng.randrange(6)
    if kind == 0:
        return random_row(rng, width, ascii_only)
    if kind == 1:
        return text, rng.choice(STYLES)
    if kind == 2:
        return text[:rng.randint(0, len(text))], style
    if kind == 3 and text:  # only the rightmost cell changes
        return text[:-1] + rng.choice(pool[:6]), style
    cut = rng.randint(0, len(text))
    return sanitize.clip(text[:cut] + rng.choice(pool) + text[cut + (kind != 4):], width), style


def plan_cases(count: int):
    """``(previous, frame, width, height, full)``: first paints, resizes, forced repaints and edits."""

    rng = random.Random(238)
    for n in range(count):
        width, height, ascii_only = rng.choice((1, 2, 9, 20, 40)), rng.randrange(0, 26), n % 3 == 0
        before = [random_row(rng, width, ascii_only) for _ in range(height)]
        share = rng.choice((0.0, 0.1, 0.5, 1.0))
        after = [edited(rng, row, width, ascii_only) if rng.random() < share else row for row in before]
        if n % 25 == 0:
            before = None
        elif n % 25 == 1:
            before = before[1:]
        yield before, after, width, height, n % 25 == 2


class SanitizeContracts(unittest.TestCase):
    def test_plain_text_is_returned_as_the_same_object(self) -> None:
        for text in ("a", "a\nb", "".join(map(chr, range(0x20, 0x7F))) + "\n", "x" * 100_000):
            self.assertIs(sanitize.sanitize(text), text)
        with mock.patch.object(sanitize, "OutputSanitizer", side_effect=AssertionError("not needed")):
            self.assertEqual(sanitize.sanitize("plain\ntext"), "plain\ntext")

    def test_every_other_input_reaches_the_state_machine(self) -> None:
        inputs = [chr(o) for o in (*range(0x0A), *range(0x0B, 0x20), *range(0x7F, 0x120))]
        inputs += [*HOSTILE, PlainSubclass("plain"), SpoofedStr("plain"), SpoofedStr("\x1b[31mred"), b"plain"]
        real, used = sanitize.OutputSanitizer, []

        def counted():
            used.append(1)
            return real()

        with mock.patch.object(sanitize, "OutputSanitizer", counted):
            for i, text in enumerate(inputs, 1):
                sanitize.sanitize(text)
                self.assertEqual(len(used), i, ascii(text))

    def test_the_plain_start_is_scanned_once(self) -> None:
        real, starts = sanitize._next_marked, []

        def recorded(text, start):
            starts.append(start)
            return real(text, start)

        for size in (1, 80, 255, 256, 257, 4096, 65536):
            for tail in ("\x00", "\x1b[0m", "\x1b[0mred", "\u00e9", "\r"):
                text, starts[:] = "a" * size + tail, []
                with mock.patch.object(sanitize, "_next_marked", recorded):
                    got = sanitize.sanitize(text)
                self.assertEqual(got, reference_sanitize(text))
                self.assertEqual(min(starts), size)

    def test_a_decoder_is_made_only_for_bytes(self) -> None:
        s = sanitize.OutputSanitizer()
        self.assertEqual((s.feed("a\x00") + s.flush(), s._utf8), ("a\u27e6^@\u27e7", None))
        self.assertEqual((s.feed(b"\xc3"), s.feed("b"), s.flush()), ("", "b", "\ufffd"))
        self.assertEqual(s.feed(b"\xc3") + s.feed(b"\xa9") + s.flush(), "\u00e9")

    def check(self, reference) -> None:
        cases = sanitize_cases()
        self.assertGreaterEqual(len(cases), 1000)
        for text in cases:
            got, want = sanitize.sanitize(text), reference(text)
            self.assertEqual(got, want, ascii(text)[:200])
            self.assertIs(type(got), type(want))

    def test_parity_with_the_state_machine(self) -> None:
        self.check(reference_sanitize)

    def test_parity_with_baseline(self) -> None:
        self.check(load_at(BASELINE, SANITIZE).sanitize)


class DamageContracts(unittest.TestCase):
    def test_prefix_and_columns_match_the_per_character_reference(self) -> None:
        rng = random.Random(431)
        for n in range(4000):
            width = rng.choice((1, 5, 20, 80))
            row = random_row(rng, width, n % 2 == 0)
            old, new = row[0], edited(rng, row, width, n % 2 == 0)[0]
            self.assertEqual(damage._same_prefix(old, new), reference_prefix(old, new), (ascii(old), ascii(new)))
            self.assertEqual(damage._columns(new), reference_columns(new), ascii(new))

    def test_ascii_prefix_at_every_mismatch_position(self) -> None:
        for size in (1, 2, 3, 7, 8, 80):
            line = "a" * size
            for at in range(size):
                self.assertEqual(damage._same_prefix(line, line[:at] + "b" + line[at + 1:]), at)
                self.assertEqual(damage._same_prefix(line, line[:at]), at)
                self.assertEqual(damage._same_prefix(line[:at], line), at)
        self.assertEqual(damage._same_prefix("", ""), 0)
        # Every ASCII character is one cell, controls included, so a length is a column count.
        self.assertEqual({sanitize.cell_width(chr(o)) for o in range(0x80)}, {1})

    def test_ascii_prefix_around_every_span(self) -> None:
        for size in (15, 16, 17, 31, 32, 33, 47, 64, 65, 120, 1024):
            line = "a" * size
            for at in {*range(min(size, 70)), size // 2, size - 2, size - 1}:
                for new in (line[:at] + "b" + line[at + 1:], line[:at] + "b" + line[at:], line[:at]):
                    self.assertEqual(damage._same_prefix(line, new), at, (size, at, len(new)))
                    self.assertEqual(damage._same_prefix(new, line), at, (size, at, len(new)))
            self.assertEqual(damage._same_prefix(line, line + "b"), size)

    def test_a_combining_or_wide_character_keeps_its_cells(self) -> None:
        for old, new, want in (("abc", "abc\u0301", 2), ("ae\u0301x", "ae\u0300x", 1), ("abc", "ab\u4e2d", 2),
                               ("\u4e2d\u4e2da", "\u4e2d\u4e2db", 2), ("a\u0301b", "ab", 0)):
            self.assertEqual(damage._same_prefix(old, new), want, (ascii(old), ascii(new)))

    def test_rightmost_cell_is_written_and_not_erased(self) -> None:
        plan = damage.plan([("abcd", None)], [("abcX", None)], 4, 1)
        self.assertEqual([(c.col, c.text) for c in plan.commands], [(3, "X")])
        self.assertEqual(damage.apply_ansi(plan, False), "\x1b[1;4HX")

    def merge_cases(self):
        rng = random.Random(1078)
        yield from ([], [0], [3, 3, 3], [5, 1, 9, 1], list(range(0, 60, 2)), list(range(50)), [-4, -1, 2, 7])
        for _ in range(3000):
            span = rng.choice((8, 30, 60, 300))
            yield [rng.randrange(span) for _ in range(rng.randrange(0, 70))]  # duplicates, ties, any order

    def check_merge(self, reference) -> None:
        count = 0
        for changed in self.merge_cases():
            kept = list(changed)
            for limit in (-3, 0, 1, 2, 3, 8, 200):
                self.assertEqual(damage.merge_regions(changed, limit), reference(changed, limit), (changed, limit))
                count += 1
            self.assertEqual(damage.merge_regions(changed), reference(changed))
            self.assertEqual(changed, kept)
        self.assertGreaterEqual(count, 1000)

    def test_merge_keeps_the_first_minimum_removal_order(self) -> None:
        self.check_merge(reference_merge)
        # Equal gaps: the earliest close first, so the later ones stay open.
        self.assertEqual(damage.merge_regions([0, 2, 4, 6], 2), [(0, 5), (6, 7)])

    def test_merge_parity_with_baseline(self) -> None:
        self.check_merge(load_at(BASELINE, DAMAGE).merge_regions)

    def test_plan_and_paint_parity_with_baseline(self) -> None:
        base = load_at(BASELINE, DAMAGE)
        partial = 0
        for before, after, width, height, full in plan_cases(2500):
            got = damage.plan(before, after, width, height, full=full)
            want = base.plan(before, after, width, height, full=full)
            self.assertEqual(got, want)
            for color in (False, True):
                self.assertEqual(damage.apply_ansi(got, color), base.apply_ansi(want, color))
            partial += bool(got.commands) and not got.full
        self.assertGreater(partial, 1000)


def delta(text: str, ident: str | None = "m") -> str:
    params = {"delta": text} if ident is None else {"itemId": ident, "delta": text}
    return json.dumps({"method": "item/agentMessage/delta", "params": params})


def completed(text: str, ident: str | None = "m") -> str:
    item = {"type": "agentMessage", "text": text}
    if ident is not None:
        item["id"] = ident
    return json.dumps({"method": "item/completed", "params": {"item": item}})


def tail_of(data: bytes, live: bool) -> dict:
    """What ``DaemonControl._output`` reports: the whole file's size, but only whole records while live."""

    whole = data[:data.rfind(b"\n") + 1] if live else data
    lines = [line.decode() for line in whole.splitlines()[-control_adapter.OUTPUT_TAIL_LINES:]]
    return {"bytes": len(data), "lines": lines, "complete": not live}


def polled(module, record: bytes, polls) -> list[int]:
    """Record counts after each ``(whole records, bytes of the next one)`` poll of identical records."""

    acc = module.StreamAccumulator()
    return [acc.ingest(tail_of(record * count + record[:part], True))["lines"] for count, part in polls]


# At most 50 new records between polls: the daemon shows no more than that.
EARLY_PARTIAL_POLLS = (
    ((10, 20), (30, 20), (72, 0)),
    ((10, 20), (50, 20), (72, 0)),
    ((10, 20), (30, 5), (49, 33), (72, 0)),
    ((1, 40), (30, 60), (72, 0)),
    ((10, 20), (55, 0)),
)


def poll_at(records: list, count: int, part: int, live: bool = True) -> dict:
    """``tail_of`` for ``count`` whole records and ``part`` bytes of the next one, without joining the whole file."""

    first = max(0, count - control_adapter.OUTPUT_TAIL_LINES)
    data = b"".join(records[first:count]) + (records[count][:part] if part else b"")
    return {**tail_of(data, live), "bytes": sum(map(len, records[:first])) + len(data)}


def repeated_schedule(rng: random.Random):
    """``(deltas, records, polls)`` with runs of equal records and polls that mostly land inside a record.

    Many partial lengths grow by as much as the number of new records, or not at all: then the file grows by a
    length that the wrong terminator or the wrong count explains as well.
    """

    ending, chunks = rng.choice(("\n", "\r\n")), []
    shape = rng.randrange(3)
    while len(chunks) < 110:
        if shape == 0:
            chunks += ["xyz"[len(chunks) % 3] * rng.randrange(1, 70)] * rng.randrange(20, 80)
        elif shape == 1:
            chunks += [rng.choice("abc") * rng.randrange(1, 60)] * rng.randrange(1, 60)
        else:
            chunks += ["x" * 20] * rng.randrange(1, 100) + ["Y" * rng.randrange(1, 300)]
    records = [(delta(chunk) + ending).encode() for chunk in chunks]
    steady, polls, count, part = rng.random() < 0.6, [], 0, None
    while count < len(records):
        step = rng.randrange(1, 46)
        count = min(len(records), count + step)
        limit = len(records[count]) if count < len(records) else 1
        fresh = rng.randrange(limit)
        if steady and part is not None:
            fresh = rng.choice((part, part + step, part + step, part + step * len(ending), fresh))
        part = min(limit - 1, fresh)
        polls.append((count, part))
    return chunks, records, polls


def has_twin(records: list, polls) -> bool:
    """Whether another file gives one of these polls too: more of the older records, and no unfinished one."""

    ending, before = 2 if records[0].endswith(b"\r\n") else 1, 0
    for count, part in polls:
        for width in (1, 2):
            rest = part + count * (ending - width)
            for record in reversed(records[max(0, before - control_adapter.OUTPUT_TAIL_LINES):before]):
                if rest <= 0:
                    break
                rest -= len(record) - ending + width
                if rest == 0:
                    return True
        before = count
    return False


class StreamProgressContracts(unittest.TestCase):
    def records(self):
        return [(delta("x") + ending).encode() for ending in ("\n", "\r\n")]

    def test_early_partial_polls_do_not_drop_identical_records(self) -> None:
        for record in self.records():
            for polls in EARLY_PARTIAL_POLLS:
                with self.subTest(ending=record[-2:], polls=polls):
                    self.assertEqual(polled(workspace_stream, record, polls), [count for count, _ in polls])

    def test_baseline_counts_72_records_as_50(self) -> None:
        base = load_at(BASELINE, STREAM)
        for record in self.records():
            for polls in EARLY_PARTIAL_POLLS:
                with self.subTest(ending=record[-2:], polls=polls):
                    self.assertEqual(polled(base, record, polls)[-1], 50)

    def test_every_pair_of_early_partial_lengths(self) -> None:
        for record in self.records():
            size, wrong = len(record), []
            for first in range(1, size - 1, 3):
                for second in range(1, size - 1, 7):
                    if polled(workspace_stream, record, ((11, first), (30, second), (72, 0)))[-1] != 72:
                        wrong.append((first, second))
            # LF with as many partial bytes as records reads as CRLF until a poll contradicts it.
            self.assertEqual([pair for pair in wrong if pair[0] != 11 and pair[1] != 30], [], record[-2:])

    def test_a_proven_terminator_survives_a_coincident_partial(self) -> None:
        record = (delta("x") + "\n").encode()
        self.assertEqual(polled(workspace_stream, record, ((10, 0), (20, 20), (60, 0))), [10, 20, 60])
        self.assertEqual(polled(workspace_stream, record, ((10, 10), (20, 5), (60, 0))), [10, 20, 60])

    def test_known_crlf_is_not_reread_as_lf(self) -> None:
        # A CRLF record without its LF is as long as a whole LF record.
        record = (delta("x") + "\r\n").encode()
        polls = ((45, 0), (58, 0), (69, 0), (69, len(record) - 1), (77, 0))
        self.assertEqual(polled(workspace_stream, record, polls), [45, 58, 69, 69, 77])

    CRLF_AS_LF = ((49, 1), (78, 1), (79, 0), (80, 0), (81, 0), (82, 0))

    def test_a_crlf_file_that_also_adds_up_as_lf_loses_nothing(self) -> None:
        # 78 CRLF records and 1 byte are exactly as long as 79 LF records; 79 CRLF records as 80 LF ones.
        record = (delta("x") + "\r\n").encode()
        self.assertEqual(78 * len(record) + 1, 79 * (len(record) - 1))
        self.assertEqual(polled(workspace_stream, record, self.CRLF_AS_LF), [49, 78, 79, 80, 81, 82])
        self.assertEqual(polled(load_at(BASELINE, STREAM), record, self.CRLF_AS_LF), [49, 78, 79, 80, 81, 82])

    def test_the_same_bytes_again_are_no_new_evidence(self) -> None:
        record = (delta("x") + "\r\n").encode()
        for times in (2, 5):
            polls = [poll for poll in self.CRLF_AS_LF for _ in range(times)]
            self.assertEqual(polled(workspace_stream, record, polls), [count for count, _ in polls])

    def test_a_reading_with_too_long_an_unfinished_record_is_dropped(self) -> None:
        # Read as LF, 49 CRLF records and 32 bytes leave 81 bytes of a record that turns out to have 79.
        x, y = (delta("x") + "\r\n").encode(), (delta("Y" * 300) + "\r\n").encode()
        acc = workspace_stream.StreamAccumulator()
        got = [acc.ingest(tail_of(data, True))["lines"]
               for data in (x * 49 + x[:32], x * 50 + y[:1], x * 50 + y[:108], x * 50 + y)]
        self.assertEqual(got, [49, 50, 50, 51])

    def test_lf_with_a_steady_unfinished_record_is_not_reread_as_crlf(self) -> None:
        # 17 LF records and 17 bytes are exactly as long as 17 CRLF records.
        record = (delta("x") + "\n").encode()
        for polls in (((11, 17), (17, 17), (54, 17), (98, 17)), ((11, 17), (12, 17), (17, 17), (54, 17), (90, 0))):
            self.assertEqual(polled(workspace_stream, record, polls), [count for count, _ in polls])

    def test_completion_settles_an_open_terminator(self) -> None:
        for record in self.records():
            for polls in (self.CRLF_AS_LF[:1], self.CRLF_AS_LF[:2], ((49, 49), (78, 0))):
                acc = workspace_stream.StreamAccumulator()
                for count, part in polls:
                    acc.ingest(tail_of(record * count + record[:part], True))
                got = acc.ingest(tail_of(record * 90, False))
                self.assertEqual((got["lines"], got["text"]), (90, "x" * 90), (record[-2:], polls))

    def test_lf_that_first_adds_up_as_crlf_is_recovered(self) -> None:
        # 49 LF records and 49 bytes of the next one are exactly as long as 49 CRLF records.
        record = (delta("x") + "\n").encode()
        self.assertEqual(polled(workspace_stream, record, ((49, 49), (55, 0), (60, 0), (65, 0), (110, 0)))[3:], [65, 110])

    def test_an_unfinished_record_is_not_counted_as_an_old_one(self) -> None:
        x, y = (delta("x") + "\n").encode(), (delta("Y" * 100) + "\n").encode()
        polls = (x * 49, x * 50 + y[:1], x * 50 + y[:81], x * 50 + y)
        for module in (workspace_stream, load_at(BASELINE, STREAM)):
            acc = module.StreamAccumulator()
            got = [acc.ingest(tail_of(data, True)) for data in polls]
            self.assertEqual([snapshot["lines"] for snapshot in got], [49, 50, 50, 51])
            self.assertEqual(got[-1]["text"], "x" * 50 + "Y" * 100)

    def test_no_growth_of_an_unfinished_record_replays_after_a_proven_end(self) -> None:
        for x in self.records():
            y = (delta("Y" * 300)).encode() + x[len(x.rstrip(b"\r\n")):]
            for first in range(1, len(x), 7):
                for second in range(first, len(y)):
                    if second % len(x) == 0:
                        continue  # as long as whole x records: no poll can tell the two apart yet
                    acc = workspace_stream.StreamAccumulator()
                    got = [acc.ingest(tail_of(data, True))["lines"]
                           for data in (x * 49, x * 50 + y[:first], x * 50 + y[:second])]
                    self.assertEqual(got, [49, 50, 50], (x[-2:], first, second))

    def test_never_worse_than_baseline_on_random_polls(self) -> None:
        base, rng, better = load_at(BASELINE, STREAM), random.Random(507), 0
        for case in range(400):
            ending, size, chunks = rng.choice(("\n", "\r\n")), rng.randrange(1, 40), []
            while len(chunks) < 150:
                chunks += ["x" * size] * rng.randrange(1, 160) + ["Y" * rng.randrange(1, 200)]
            records = [(delta(chunk) + ending).encode() for chunk in chunks]
            fixed, polls, count = rng.choice((None, 0, 1, 7)), [], 0
            while count < len(records):
                count = min(len(records), count + rng.randrange(1, 46))
                limit = len(records[count]) if count < len(records) else 1
                part = min(limit - 1, rng.choice((0, 0, 1, rng.randrange(limit))) if fixed is None else fixed)
                polls.append((count, b"".join(records[:count]) + (records[count][:part] if part else b"")))
            right = []
            for module in (base, workspace_stream):
                acc = module.StreamAccumulator()
                seen = [acc.ingest(tail_of(data, True)) for _, data in polls]
                right.append(all(got["lines"] == count and got["text"] == "".join(chunks[:count])
                                 for got, (count, _) in zip(seen, polls)))
            self.assertGreaterEqual(right[1], right[0], case)
            better += right[1] > right[0]
        self.assertGreater(better, 40)

    XY = [(delta("x" * 32) + "\n").encode()] * 52 + [(delta("y" * 57) + "\n").encode()] * 38
    XY_TEXT = "x" * 32 * 52 + "y" * 57 * 38

    def test_partial_growth_that_defeats_byte_matching_drops_no_text(self) -> None:
        polls = ((17, 16), (42, 97), (73, 128), (90, 0))
        for module in (workspace_stream, load_at(BASELINE, STREAM)):
            for live in (False, True):
                acc = module.StreamAccumulator()
                got = [acc.ingest(poll_at(self.XY, *poll, live or poll[1] > 0)) for poll in polls]
                self.assertEqual([snapshot["lines"] for snapshot in got], [17, 42, 73, 90])
                self.assertEqual(got[-1]["text"], self.XY_TEXT)

    def test_every_partial_length_before_a_larger_record_is_recovered(self) -> None:
        wrong = []
        for part in range(1, len(self.XY[-1])):
            acc = workspace_stream.StreamAccumulator()
            for poll in ((17, 16), (42, 97), (73, part), (90, 0)):
                got = acc.ingest(poll_at(self.XY, *poll, poll[1] > 0))
            if (got["lines"], got["text"]) != (90, self.XY_TEXT):
                wrong.append(part)
        # 73 records and 110 bytes are exactly as long as 74 records with one more x.
        self.assertEqual((wrong, len(self.XY[0])), ([110], 110))

    def test_a_correction_keeps_the_reader_whole(self) -> None:
        records = self.XY + [(completed(self.XY_TEXT) + "\n").encode()]
        for ident in ("m", "other"):
            tail = records[:-1] + [(completed(self.XY_TEXT, ident) + "\n").encode()]
            acc = workspace_stream.StreamAccumulator()
            shown = [acc.ingest(poll_at(tail, *poll))["lines"] for poll in ((17, 16), (42, 97), (73, 50), (90, 0))]
            self.assertEqual(shown, [17, 42, 63, 90])
            got = acc.ingest(poll_at(tail, 91, 0, False))
            self.assertEqual(got["text"], self.XY_TEXT if ident == "m" else f"{self.XY_TEXT}\n\n{self.XY_TEXT}")
            self.assertEqual((got["lines"], got["complete"], acc._doubt), (91, True, None))

    def test_a_failed_poll_does_not_lose_the_records_in_doubt(self) -> None:
        for failed in range(17):
            acc = workspace_stream.StreamAccumulator()
            for poll in ((17, 16), (42, 97), (73, 50)):
                acc.ingest(poll_at(self.XY, *poll))
            feed, calls = acc._reader.feed, []

            def flaky(raw):
                calls.append(raw)
                if len(calls) > failed:
                    raise MemoryError("injected")
                feed(raw)

            last = poll_at(self.XY, 90, 0, False)
            with mock.patch.object(acc._reader, "feed", side_effect=flaky), self.assertRaises(MemoryError):
                acc.ingest(last)
            got = acc.ingest(last)
            self.assertEqual((got["lines"], got["text"], got["complete"]), (90, self.XY_TEXT, True), failed)

    def test_distinct_records_are_never_in_doubt(self) -> None:
        # The checkpoint costs a copy of the reader, so an ordinary stream must not make one.
        rng, count, acc = random.Random(91), 0, workspace_stream.StreamAccumulator()
        records = [(delta(f"{i} {'z' * rng.randrange(40)}") + "\n").encode() for i in range(600)]
        with mock.patch.object(workspace_stream._Reader, "copy", side_effect=AssertionError("copied")):
            while count < len(records):
                count = min(len(records), count + rng.randrange(1, 45))
                part = rng.randrange(len(records[count])) if count < len(records) else 0
                self.assertEqual(acc.ingest(poll_at(records, count, part, count < len(records)))["lines"], count)
                self.assertIsNone(acc._doubt)

    def replay(self, module, records, polls) -> list[dict]:
        acc = module.StreamAccumulator()
        return [acc.ingest(poll_at(records, *poll, poll[0] < len(records))) for poll in polls]

    def test_a_poll_that_fits_does_not_end_a_doubt(self) -> None:
        # 51 records and 79 bytes are exactly as long as 52 records with one more x.
        x, y = (delta("x") + "\n").encode(), (delta("y" * 100) + "\n").encode()
        polls = ((49, 1), (50, 82), (51, 79), (52, 0))
        self.assertEqual(len(x), 79)
        for live in (True, False):
            acc = workspace_stream.StreamAccumulator()
            got = [acc.ingest(poll_at([x] * 49 + [y] * 3, *poll, live or poll[1] > 0)) for poll in polls]
            self.assertEqual([snapshot["lines"] for snapshot in got], [49, 50, 51, 52])
            self.assertEqual((got[-1]["text"], acc._doubt), ("x" * 49 + "y" * 300, None))

    def test_a_doubt_that_stays_open_is_bounded(self) -> None:
        # One more x, or an unfinished record 79 bytes longer: distinct records after it never tell.
        chunks = ["x"] * 50 + [f"{i:04d}" + "z" * 896 for i in range(4097)]
        records = [(delta(chunk) + "\n").encode() for chunk in chunks]
        acc, sizes = workspace_stream.StreamAccumulator(), {}
        acc.ingest(poll_at(records, 49, 0))
        for count in range(51, len(records)):
            acc.ingest(poll_at(records, count, 1))
            self.assertIsNotNone(acc._doubt, count)
            if count - 50 in (128, 256, 1024, 4096):
                sizes[count - 50] = len(pickle.dumps(vars(acc)))  # everything retained, shared strings once
        self.assertLess(max(sizes.values()), 512 * 1024, sizes)
        self.assertLess(max(sizes.values()) - min(sizes.values()), 1024, sizes)
        got, whole = acc.ingest(poll_at(records, len(records), 0, False)), workspace_stream._Reader()
        for raw in records:
            whole.feed(raw)
        self.assertEqual((got, acc._doubt), (whole.snapshot(True), None))

    def test_random_repeated_polls_end_with_the_whole_text(self) -> None:
        rng, right, cases = random.Random(1199), 0, 1000
        for _ in range(cases):
            chunks, records, polls = repeated_schedule(rng)
            got = self.replay(workspace_stream, records, polls)[-1]
            right += (got["lines"], got["text"]) == (len(chunks), "".join(chunks))
        self.assertGreater(right, cases * 0.96)  # the rest has a twin; 0.3 before the correction

    def test_random_repeated_polls_keep_what_the_baseline_got_right(self) -> None:
        base, rng = load_at(BASELINE, STREAM), random.Random(565)
        kept = finals = better = twins = 0
        for case in range(5000):
            chunks, records, polls = repeated_schedule(rng)
            old, new = (self.replay(module, records, polls) for module in (base, workspace_stream))
            for at, (count, _) in enumerate(polls):
                if old[at] == new[at]:
                    if old[at]["lines"] == count:
                        kept += 1
                        continue
                    break
                if (old[at]["lines"], old[at]["text"]) != (count, "".join(chunks[:count])):
                    break  # wrong from here on
                # The bytes cannot tell the two files apart, and more whole records is the likelier one.
                self.assertTrue(has_twin(records, polls[:at + 1]), (case, polls[:at + 1]))
                twins += 1
                break
            text = "".join(chunks)
            was, now = (got[-1]["lines"] == len(chunks) and got[-1]["text"] == text for got in (old, new))
            self.assertTrue(now or not was or has_twin(records, polls), (case, polls))
            finals += was
            better += now and not was
        self.assertGreater(kept, 10000)
        self.assertGreater(finals, 300)
        self.assertGreater(better, 3500)
        self.assertLess(twins, 25)

    def test_new_records_and_an_unterminated_last_one_at_completion(self) -> None:
        for record in self.records():
            acc = workspace_stream.StreamAccumulator()
            last = record.rstrip(b"\r\n")
            acc.ingest(tail_of(record * 50, True))
            acc.ingest(tail_of(record * 51 + last, True))
            got = acc.ingest(tail_of(record * 51 + last, False))  # the file did not grow
            self.assertEqual((got["lines"], got["text"], got["complete"]), (52, "x" * 52, True))

    def test_distinct_records_are_never_replayed_or_dropped(self) -> None:
        rng = random.Random(428)
        for case in range(150):
            ending = rng.choice(("\n", "\r\n"))
            chunks = [f"{i}{'z' * rng.randrange(60)};" for i in range(rng.randrange(20, 160))]
            records = [(delta(chunk) + ending).encode() for chunk in chunks]
            acc, count = workspace_stream.StreamAccumulator(), 0
            while count < len(records):
                count = min(len(records), count + rng.randrange(1, 45))
                part = records[count][:rng.randrange(len(records[count]))] if count < len(records) else b""
                got = acc.ingest(tail_of(b"".join(records[:count]) + part, True))
                self.assertEqual((got["lines"], got["text"]), (count, "".join(chunks[:count])), case)

    def test_tail_limits_match_the_daemon(self) -> None:
        self.assertEqual((workspace_stream._TAIL_LINES, workspace_stream._TAIL_BYTES),
                         (control_adapter.OUTPUT_TAIL_LINES, control_adapter.OUTPUT_TAIL_BYTES))


class StreamItemContracts(unittest.TestCase):
    def texts(self, module, ident) -> list[str]:
        acc, lines, seen = module.StreamAccumulator(), [], []
        for raw in (delta("one", ident), completed("one", ident), delta("two", ident), completed("two", ident)):
            lines.append(raw)
            seen.append(acc.ingest({"lines": list(lines)})["text"])
        return seen

    def test_a_reused_or_omitted_item_id_does_not_double_text(self) -> None:
        for ident in ("m", None):
            with self.subTest(ident=ident):
                self.assertEqual(self.texts(workspace_stream, ident), ["one", "one", "one\n\ntwo", "one\n\ntwo"])

    def test_the_doubling_is_reproduced_before_the_item_fix(self) -> None:
        old = load_at(BEFORE_ITEM_FIX, STREAM)
        for ident in ("m", None):
            self.assertEqual(self.texts(old, ident)[2], "one\n\ntwo\n\ntwo")

    def test_completion_leaves_no_live_delta(self) -> None:
        reader = workspace_stream._Reader()
        for i in range(5):
            reader.feed(delta(f"part {i}"))
            self.assertEqual((list(reader.deltas), list(reader._delta_links)), (["m"], ["m"]))
            reader.feed(completed(f"part {i}"))
            self.assertEqual((reader.deltas, reader._delta_links), ({}, {}))
        self.assertEqual(reader._text_chars, sum(len(part) for part in reader.text))


def best_ns(fn, loops: int, rounds: int = 9) -> float:
    best = None
    for _ in range(rounds):
        start = time.perf_counter_ns()
        for _ in range(loops):
            fn()
        took = time.perf_counter_ns() - start
        best = took if best is None else min(best, took)
    return best / loops


def traced_peak(fn) -> int:
    fn()
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        tracemalloc.reset_peak()
        kept = fn()
        peak = tracemalloc.get_traced_memory()[1] - before
        del kept
        return peak
    finally:
        tracemalloc.stop()


@unittest.skipUnless(RUN_BENCH, "set RECURSION_RUN_BENCH=1 to run the benchmarks")
class Benchmarks(unittest.TestCase):
    def report(self, name: str, old, new, loops: int) -> float:
        before, after = best_ns(old, loops), best_ns(new, loops)
        print(f"BENCH {name}: {before:.0f} ns -> {after:.0f} ns ({before / after:.2f}x)", file=sys.stderr)
        return before / after

    def test_sanitize(self) -> None:
        base = load_at(BASELINE, SANITIZE).sanitize
        line = "daemon: run 42 finished in 1.25 s; 3 tools, 0 errors  "
        for name, text in (("field_12", "run.finished"), ("line_80", (line * 2)[:80]), ("block_4k", (line + "\n") * 75)):
            gain = self.report("sanitize " + name, lambda: base(text), lambda: sanitize.sanitize(text), 1500)
            old_peak, new_peak = traced_peak(lambda: base(text)), traced_peak(lambda: sanitize.sanitize(text))
            print(f"BENCH sanitize {name}: traced peak {old_peak} B -> {new_peak} B", file=sys.stderr)
            self.assertGreater(gain, 1.0)
            self.assertLess(new_peak, old_peak)

    def test_sanitize_with_a_marked_character(self) -> None:
        base = load_at(BASELINE, SANITIZE).sanitize
        for name, text, loops in (("trailing_nul_64k", "a" * 65536 + "\x00", 40), ("csi_reset", "\x1b[0m", 3000),
                                  ("trailing_csi_4k", "a" * 4096 + "\x1b[0m", 400), ("nul", "\x00", 3000),
                                  ("trailing_csi_80", "a" * 80 + "\x1b[0m", 3000)):
            gain = self.report("sanitize " + name, lambda: base(text), lambda: sanitize.sanitize(text), loops)
            self.assertGreaterEqual(gain, 1.0, name)

    def test_long_ascii_rows(self) -> None:
        base, width = load_at(BASELINE, DAMAGE), 1024
        before = [("A" * width, None)] * 40
        for at in (*range(18), 31, 33, width // 2, width - 1):
            after = [("A" * at + "B" + "A" * (width - at - 1), None)] * 40
            gain = self.report(f"plan col_{at}_of_{width}", lambda: base.plan(before, after, width, 40),
                               lambda: damage.plan(before, after, width, 40), 20 if at < 40 else 3)
            if at:  # at column 0 neither version compares more than one character
                self.assertGreaterEqual(gain, 7.0 if at >= width // 2 else 1.0, at)

    def test_incremental_plan(self) -> None:
        base = load_at(BASELINE, DAMAGE)
        width, height = 120, 40
        before = [((f"row {i:02d} " + "output text " * 12)[:width], None) for i in range(height)]
        for name, at in (("late", width - 2), ("middle", width // 2), ("first", 0)):
            after = [(text[:at] + "#" + text[at + 1:], style) for text, style in before]
            gain = self.report(f"plan {name}_mismatch", lambda: base.plan(before, after, width, height),
                               lambda: damage.plan(before, after, width, height), 60)
            if at:
                self.assertGreater(gain, 1.0)
            plan = damage.plan(before, after, width, height)
            self.report(f"apply_ansi {name}_mismatch", lambda: base.apply_ansi(plan, True),
                        lambda: damage.apply_ansi(plan, True), 60)

    def test_region_merge(self) -> None:
        base = load_at(BASELINE, DAMAGE)
        for rows in (64, 256):
            changed = list(range(0, rows * 2, 2))
            self.report(f"merge {rows}_runs vs quadratic", lambda: reference_merge(changed),
                        lambda: damage.merge_regions(changed), 40)
            self.report(f"merge {rows}_runs vs baseline", lambda: base.merge_regions(changed),
                        lambda: damage.merge_regions(changed), 40)


if __name__ == "__main__":
    unittest.main()
