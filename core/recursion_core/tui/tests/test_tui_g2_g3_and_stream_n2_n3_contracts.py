"""Contracts for the plain-text sanitizer path, ASCII damage prefixes and GUI stream byte progress (CSL-238).

* G2: ``sanitize`` returns an exact ``str`` of printable ASCII and LF as it is; everything else still goes
  through ``OutputSanitizer``.
* G3: ``damage`` finds an ASCII prefix by string equality and counts ASCII columns by length; region merging
  keeps the first-minimum removal order.
* N2: a poll that lands inside a record does not become the baseline for later byte progress.
* N3: a completed Codex item leaves the live deltas, so its id can be used again.

The reference implementations below always run. The tests named ``baseline`` also load the modules as they were
before the change from git history, and skip where that history is not available. Benchmarks run only with
``RECURSION_RUN_BENCH=1``.
"""

from __future__ import annotations

import json
import os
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
