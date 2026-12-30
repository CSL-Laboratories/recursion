"""Contracts for code-mode resource bounds, story banner dedupe and bounded progress prose.

Every hostile cell here is refused before it holds much: no test needs more memory than the default
allocation budget, and the timing limits are far above what a bounded call takes.
"""

from __future__ import annotations

import ast
import json
import random
import time
import unittest

from recursion_core.gui import _codemode_guards as guards
from recursion_core.gui import codemode
from recursion_core.gui.agent_stories import QuietWindowScheduler, banner_identity
from recursion_core.gui.codemode import CellBudget, run_cell
from recursion_core.gui.codemode_bridge import MAX_PROSE_CHARS, WidgetBridge
from recursion_core.gui.codemode_worker import CodeModeWorker
from recursion_core.gui.surface_ir import SurfaceAuthority
from recursion_core.plugin_host.polyglot_abi import HostGrant

BUSY = {"typing": True}
TWINS = "a = 'x' * 4000000 + 'a'\nb = 'x' * 4000000 + 'b'\n"


def cell(source, inputs=None, **budget):
    grant = HostGrant(capabilities=frozenset("kv." + key for key in inputs or {}))
    return run_cell(source, inputs or {}, grant=grant, tools={}, budget=CellBudget(**budget), day="2026-12-29")


def value(source, **kw):
    outcome = cell(source, **kw)
    if outcome.refused is not None:
        raise AssertionError(f"refused {outcome.refused}: {source}")
    return json.loads(outcome.payload)


def fastest(call, runs=3):
    """The best of a few runs, so that one descheduled run on a busy host does not count."""
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        call()
        times.append(time.perf_counter() - start)
    return min(times)


class RoundTests(unittest.TestCase):
    def setUp(self):
        self.meter = guards._CellGuards(8 << 20, 1 << 40)

    def test_round_matches_python_everywhere_it_answers(self):
        rng = random.Random(20261229)
        cases = 0

        def check(number, *ndigits):
            nonlocal cases
            cases += 1
            want, got = round(number, *ndigits), self.meter.bounded_round(number, *ndigits)
            if type(want) is not type(got) or repr(want) != repr(got):
                self.fail(f"round{(number, *ndigits)}: {want!r} != {got!r}")

        for bits in (0, 1, 2, 3, 4, 5, 7, 10, 11, 14, 20, 27, 33, 34, 64, 101, 333, 1024):
            for _ in range(250):
                magnitude = rng.getrandbits(bits) if bits else 0
                for number in (magnitude, -magnitude, (1 << bits) - 1, bool(magnitude & 1),
                               rng.uniform(-1, 1) * 10.0 ** rng.randint(-30, 30)):
                    check(number)
                    check(number, None)
                    # Both sides of the shortcut to 0, then anything.
                    for ndigits in (-(bits // 3), -(bits // 3) - 1, rng.randint(-40, 40)):
                        check(number, ndigits)
        for power in range(1, 60):
            half = 5 * 10 ** (power - 1)
            for number in (half - 1, half, half + 1, 3 * half - 1, 3 * half, 3 * half + 1, 5 * half):
                check(number, -power)
                check(-number, -power)
        for number in (0, 7, -7, True, 2.5, -0.0, 1e300):
            for ndigits in (True, False, 10 ** 30, 400):
                check(number, ndigits)
        for ndigits in (-400, -10 ** 30):
            check(1e300, ndigits)
        self.assertGreater(cases, 50_000)

    def test_huge_negative_ndigits_is_constant_time(self):
        for number in (1, -1, 0, True, 10 ** 300):
            for ndigits in (-30_000_000, -10 ** 40):
                result = self.meter.bounded_round(number, ndigits)
                self.assertEqual((type(result), result), (int, 0))
        self.assertLess(fastest(lambda: self.meter.bounded_round(1, -30_000_000)), 0.05)
        for source in ("result = round(1, -30000000)", "result = round(True, -30000000)"):
            self.assertEqual(value(source), 0)
            self.assertLess(fastest(lambda: cell(source)), 0.05)

    def test_power_beyond_the_digit_budget_refused(self):
        big = 1 << 200_000
        with self.assertRaises(guards._Refusal) as caught:
            self.meter.bounded_round(big, -guards.MAX_ROUND_DIGITS - 1)
        self.assertEqual(caught.exception.code, "ARITH_LIMIT")
        self.assertEqual(self.meter.bounded_round(big, -5000), round(big, -5000))
        self.assertEqual(cell("x = 1 << 60000\nresult = round(x * x * x * x, -20000)").refused, "ARITH_LIMIT")

    def test_bad_round_arguments_stay_cell_errors(self):
        for call in ("round('a')", "round(1, 'a')", "round([1], -30000000)", "round(1, -2.0)", "round()"):
            self.assertEqual(cell("result = " + call).refused, "CELL_ERROR", call)


class ComparisonTests(unittest.TestCase):
    def test_aliased_long_strings_refused_before_the_c_call(self):
        # 1,600 references to two 4 MB strings: the values are small, comparing them is not.
        for call in ("sorted(rows)", "sorted(rows, reverse=True)", "min(rows)", "max(rows)",
                     "sorted([[a], [b]] * 800)", "[a] * 1600 == [a + ''] * 1600", "'z' in rows",
                     "top_k_numeric([{'v': 1 << 65000}] * 60000, 'v', 1)"):
            source = TWINS + "rows = [a, b] * 800\nresult = " + call
            with self.subTest(call=call):
                outcome = cell(source)
                self.assertEqual((outcome.refused, outcome.payload), ("ARITH_LIMIT", b""))
                self.assertLess(fastest(lambda: cell(source)), 0.25)

    def test_ordinary_ordering_is_unchanged(self):
        rng = random.Random(7)
        words = ["w%d" % rng.randrange(10 ** 6) for _ in range(20_000)]
        source = "w = inputs['w']\nresult = [sorted(w)[0], sorted(w, reverse=True)[0], min(w), max(w)]"
        self.assertEqual(value(source, inputs={"w": words}), [min(words), max(words), min(words), max(words)])
        self.assertEqual(value(TWINS + "result = [max(a, b) == b, min([a, b]) == a, len(sorted([b, a]))]"),
                         [True, True, 2])
        self.assertEqual(value("result = [sorted('bca'), sorted({3, 1}), min(2, 1.5), max((1, 2), (1, 3))]"),
                         [["a", "b", "c"], [1, 3], 1.5, [1, 3]])
        for call in ("min([])", "max()", "sorted([1, 'a'])", "min(3)", "max([1], default=2)"):
            self.assertEqual(cell("result = " + call).refused, "CELL_ERROR", call)

    def test_top_k_keeps_input_order_for_ties(self):
        rows = [{"i": i, "v": v} for i, v in enumerate([1, 3, 3.0, 2, 3, -1])]
        got = value("result = top_k_numeric(inputs['rows'], 'v', 4)", inputs={"rows": rows})
        self.assertEqual([row["i"] for row in got], [1, 2, 4, 3])


class AllocationTests(unittest.TestCase):
    def test_default_budget_is_below_the_reported_hold(self):
        self.assertEqual(CellBudget().max_alloc_bytes, guards.MAX_ALLOC_BYTES)
        self.assertLess(guards.MAX_ALLOC_BYTES, 64 * 8_000_000)
        for bad in (0, -1, True, 1.5, (4 << 30) + 1):
            with self.assertRaises(ValueError):
                CellBudget(max_alloc_bytes=bad)

    def test_sixty_four_eight_megabyte_values_refused(self):
        for expression in ("'x' * 8000000", "s + 'y'", "s[:]", "s[1:]", "s[::-1]", "s[0:7999999]"):
            source = f"s = 'x' * 8000000\nheld = []\nfor i in range(64):\n    held += [{expression}]\nresult = len(held)"
            with self.subTest(expression=expression):
                outcome = cell(source)
                self.assertEqual((outcome.refused, outcome.payload), ("ARITH_LIMIT", b""))
                self.assertLess(outcome.receipt["steps"], 64)

    def test_every_other_way_to_hold_copies_is_charged(self):
        prefix = ("n = 1 << 60000\nrow = [0] * 1000\nkeys = set(range(1000))\nbox = {'n': n}\nd = {}\n"
                  "sd = {'k': 'v'}\nfor i in range(100):\n    d[str(i)] = i\nheld = []\n"
                  "for i in range(400):\n    ")
        wide = ", ".join(["[]"] * 100)
        for made in ("row[:]", "list(row)", "tuple(row)", "sorted(row)", "row + [1]", "keys | {1}", "keys - {1}",
                     "set(keys)", "d | {}", "dict(d)", "{**d}", "str(row)", "sum([row], [])", "~n", "-n",
                     "abs(0 - n)", "n - i", "n | 1", "n // 3", "n >> 1", "project_fields([d], ['1', '2', '3', '4', '5', '6'])",
                     "filter_substr([sd] * 400, 'k', 'v')", "top_k_numeric([{'v': 1}] * 400, 'v', 400)",
                     "group_by([sd] * 400, 'k')", f"[{wide}]"):
            self.assert_metered(prefix + f"held += [{made}]\nresult = 1")
        self.assert_metered(prefix + "box['n'] -= 1\n    held += [box['n']]\nresult = 1")
        self.assert_metered(prefix + "row += [0] * 400\nresult = 1")

    def assert_metered(self, source):
        with self.subTest(source=source.rsplit("\n    ", 1)[-1]):
            self.assertEqual(cell(source, max_alloc_bytes=150_000).refused, "ARITH_LIMIT")
            self.assertEqual(value(source), 1)

    def test_small_values_are_free_and_growth_is_charged_once(self):
        source = ("total = 0\nrows = []\nfor i in range(4000):\n    total = total + i * 2 - 1\n"
                  "    rows += [i]\nresult = total")
        self.assertEqual(value(source, max_alloc_bytes=200_000), 15_992_000)

    def test_budget_is_per_cell(self):
        source = "held = ['x' * 8000000, 'y' * 8000000]\nresult = len(held)"
        for _ in range(3):
            self.assertEqual(value(source, max_alloc_bytes=20_000_000), 2)

    def test_worker_applies_the_same_budget(self):
        with CodeModeWorker() as worker:
            hold = "held = []\nfor i in range(64):\n    held += ['x' * 8000000]\nresult = len(held)"
            budget = CellBudget(deadline_s=30)
            self.assertEqual(worker.run(hold, {}, grant=HostGrant(), budget=budget).refused, "ARITH_LIMIT")
            small = CellBudget(max_alloc_bytes=1000, deadline_s=30)
            self.assertEqual(worker.run("result = 'x' * 2000", {}, grant=HostGrant(), budget=small).refused,
                             "ARITH_LIMIT")
            self.assertEqual(worker.run("result = 7", {}, grant=HostGrant(), budget=budget).payload, b"7")
            self.assertEqual(worker.kills, 0)


class SemanticsTests(unittest.TestCase):
    """The guards change what a cell may cost, never what it computes."""

    def test_slices_match_python(self):
        ends = (None, 0, 2, -1, -9, 9)
        meter = guards._CellGuards(1 << 20)
        for obj in ("abcdef", [1, 2, 3, 4, 5], (1, 2, 3), "", [], b"abc", bytearray(b"abc"), range(7)):
            for low in ends:
                for high in ends:
                    for step in (None, 1, 2, -1, -3):
                        got = meter.bounded_slice(obj, low, high, step)
                        self.assertEqual((type(got), got), (type(obj), obj[low:high:step]))
        self.assertEqual(value("a = [1, 2, 3, 4]\nresult = [a[1:3], a[::-1], a[None:1], 'abc'[1:], list(range(9)[2:8:3])]"),
                         [[2, 3], [4, 3, 2, 1], [1], "bc", [2, 5]])
        for bad in ("[1, 2][::0]", "[1]['a':]", "{'a': 1}[0:1]", "x[0:1]"):
            self.assertEqual(cell("x = 5\nresult = " + bad).refused, "CELL_ERROR", bad)

    def test_augmented_assignment_keeps_aliases_and_order(self):
        self.assertEqual(value("a = [1]\nb = a\na += [2]\na *= 2\nresult = b"), [1, 2, 1, 2])
        self.assertEqual(value("a = {1, 2}\nb = a\na |= {3}\na -= {1}\na &= {2, 3, 4}\na ^= {2}\nresult = sorted(b)"),
                         [3])
        self.assertEqual(value("a = {'x': 1}\nb = a\na |= {'y': 2}\nresult = b"), {"x": 1, "y": 2})
        self.assertEqual(value("d = {'k': 9}\nd['k'] -= 2\nd['k'] //= 2\nr = [[8]]\nr[0][-1] >>= 1\nresult = [d, r]"),
                         [{"k": 3}, [[4]]])
        # The object and the key are each evaluated once, and before the operand.
        calls = []

        def tool(name, answer):
            return lambda args: calls.append(name) or answer

        outcome = run_cell("r = [5]\nr[call('idx', {})] -= call('val', {})\nresult = r", {},
                           grant=HostGrant(capabilities=frozenset(("tool.idx", "tool.val"))),
                           tools={"idx": tool("idx", 0), "val": tool("val", 1)})
        self.assertEqual((outcome.payload, calls), (b"[4]", ["idx", "val"]))
        self.assertEqual(cell("d = {'k': 1}\nd['k'] += 1").refused, "LINT_NODE")

    def test_wrapped_builtins_still_name_their_types(self):
        self.assertEqual(value("result = [isinstance(1, int), isinstance('a', (int, str)), isinstance(1.0, int), "
                               "isinstance(True, int), int('ff', base=16), int(2.9), abs(-3), -(-2), ~5]"),
                         [True, True, False, True, 255, 2, 3, 2, -6])

    def test_literal_cost_counts_each_statement_once(self):
        wide = "[" + ", ".join(["0"] * 100) + "]"
        loop = ast.parse(f"for i in {wide}:\n    x = {wide}\n    y = [1]").body[0]
        self.assertEqual([guards._literal_cost(stmt) for stmt in (loop, *loop.body)], [6464, 6464, 0])

    def test_dead_reducers_are_gone_and_guards_live_in_one_place(self):
        for name in codemode.REDUCERS:
            self.assertFalse(hasattr(codemode, name), name)
        for name in ("_arith_guard", "_aug_guard", "_Refusal"):
            self.assertIs(getattr(codemode, name), getattr(guards, name))


class BannerTests(unittest.TestCase):
    @staticmethod
    def raise_banner(scheduler, **banner):
        return scheduler.enqueue(dict(banner, blocking=True), ui_state=BUSY, now_s=0)

    def test_noisy_repeats_never_evict_real_decisions(self):
        scheduler = QuietWindowScheduler()
        for i in (1, 2, 3):
            self.raise_banner(scheduler, id=f"real-{i}")
        for i in range(300):
            last = self.raise_banner(scheduler, id="noisy", title=f"try {i}")
        self.assertEqual([banner_identity(b) for b in scheduler.header_needs_you],
                         ["real-1", "real-2", "real-3", "noisy"])
        self.assertEqual((last["count"], last["title"], last["state"]), (300, "try 299", "HEADER_COUNT"))
        self.assertEqual(scheduler.header_needs_you_snapshot()[-1], last)

    def test_identity_is_the_story_then_the_id(self):
        scheduler = QuietWindowScheduler()
        self.raise_banner(scheduler, id="real-1")
        for i in range(300):
            self.raise_banner(scheduler, id=f"attempt-{i}", story_id="st_noisy")
        self.assertEqual([(b["id"], b["count"]) for b in scheduler.header_needs_you],
                         [("real-1", 1), ("attempt-299", 300)])
        self.assertTrue(scheduler.retire_header("st_noisy"))
        self.assertEqual([b["id"] for b in scheduler.header_needs_you], ["real-1"])
        self.assertEqual(self.raise_banner(scheduler, id="again", story_id="st_noisy")["count"], 1)

    def test_distinct_decisions_stay_bounded_and_replies_are_copies(self):
        scheduler = QuietWindowScheduler()
        for i in range(300):
            self.raise_banner(scheduler, id=str(i))
        self.assertEqual([b["id"] for b in scheduler.header_needs_you], [str(i) for i in range(44, 300)])
        for _ in range(2):
            self.raise_banner(scheduler, id="299")["title"] = "changed by the caller"
        self.assertNotIn("title", scheduler.header_needs_you[-1])


class ProgressTests(unittest.TestCase):
    def prose(self, **kit):
        bridge = WidgetBridge(SurfaceAuthority(allowed_capabilities=(), max_surfaces=1))
        reply = bridge.publish({"kind": "progress", **kit}, run_id="run", human="human", expected_reuse=2)
        self.assertEqual(reply["status"], "DEGRADED_TO_PROSE")
        return reply["prose"]

    def test_huge_counts_are_bounded(self):
        # Past 4300 digits the text form is itself refused, so these raised or filled the terminal.
        for total in (10 ** 18, 10 ** 600, 10 ** 4299, 1 << 1_000_000):
            for done in (0, 7, total):
                prose = self.prose(title="t" * 900, unit="u" * 900, done=done, total=total)
                self.assertLessEqual(len(prose), MAX_PROSE_CHARS)
                self.assertIn(" of 10^18+ ", prose)
        self.assertIn(": 7 of 10^18+ steps", self.prose(done=7, total=10 ** 4000))

    def test_ordinary_counts_are_exact(self):
        self.assertEqual(self.prose(title="Index", done=3, total=10, unit="files"), "Index: 3 of 10 files")
        top = 10 ** 18 - 1
        self.assertEqual(self.prose(done=top, total=top), f"Progress: {top} of {top} steps")


if __name__ == "__main__":
    unittest.main()
