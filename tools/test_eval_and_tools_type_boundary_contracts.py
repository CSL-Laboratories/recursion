#!/usr/bin/env python3
"""Exact-type and numeric boundary contracts for five eval and tools modules.

A class whose metaclass defines __eq__ can claim to equal int, str or OSError,
so ``type(x) in (int, float)`` accepts it. Only ``type(x) is int`` does not.
Each probe below takes the module it checks. The same probes run against the
live modules and against scratch copies with one check reverted, which must fail.
"""
from __future__ import annotations

import ast
import contextlib
import importlib.util
import io
import json
import math
import shutil
import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval.flywheel import stage_controller, verifier_quarantine
from eval.scorecard import sequential_savi
from tools import _ci_discovery, perf_runtime_matrix

STAGE = "eval/flywheel/stage_controller.py"
QUARANTINE = "eval/flywheel/verifier_quarantine.py"
SAVI = "eval/scorecard/sequential_savi.py"
DISCOVERY = "tools/_ci_discovery.py"
PERF = "tools/perf_runtime_matrix.py"
LIVE = {STAGE: stage_controller, QUARANTINE: verifier_quarantine, SAVI: sequential_savi,
        DISCOVERY: _ci_discovery, PERF: perf_runtime_matrix}

INF, NAN, MAX = math.inf, math.nan, sys.float_info.max


class EqualsEveryType(type):
    """A metaclass whose classes compare equal to every other class."""

    def __eq__(cls, other):
        return True

    def __hash__(cls):
        return hash(int)


FakeFloat, FakeInt, FakeOSError, FakeList, FakeTuple = (
    EqualsEveryType("Fake" + base.__name__, (base,), {}) for base in (float, int, OSError, list, tuple))


class Tattler(metaclass=EqualsEveryType):
    """Records any attempt to run caller code while a value is being refused."""

    def __init__(self):
        self.calls = []

    def __str__(self):
        self.calls.append("str")
        return "leaked"

    def __iter__(self):
        self.calls.append("iter")
        return iter(("leaked",))


# Values that no numeric guard may accept, whatever its range is.
NEVER = (True, False, NAN, INF, -INF, 10**400, -10**400, Decimal("Infinity"), Decimal("-Infinity"),
         Decimal("NaN"), Decimal("sNaN"), Decimal("0.5"), "0.5", None)


def never(fake=0.5):
    return (*NEVER, FakeFloat(fake), FakeInt(1))


def expect(condition, detail):
    if not condition:
        raise AssertionError(detail)


def refused(error, call, *args, detail="", **kwargs):
    """Require the documented exception type. Any other exception propagates."""
    try:
        result = call(*args, **kwargs)
    except error as exc:
        expect(detail in str(exc), f"{exc!r} lacks {detail!r}")
        return exc
    raise AssertionError(f"accepted {args!r:.200} {kwargs!r:.200} -> {result!r:.200}")


def trace(**extra):
    return dict(tenant="t", training_opt_in=True, zdr_enabled=False, **extra)


def probe_fingerprint(m):
    for fake in (FakeList("ab"), FakeTuple("ab")):
        expect(m._fingerprint_parts(fake) == ["unsupported"], type(fake))
    expect(m._fingerprint_parts([1, (2,)]) == ["array", [["int", "1"], ["array", [["int", "2"]]]]], "plain")
    tattler = Tattler()
    expect(m._fingerprint_parts(tattler) == ["unsupported"], "tattler")
    expect(tattler.calls == [], tattler.calls)
    for value in (FakeInt(1), FakeFloat(1), Decimal("sNaN"), Decimal("Infinity")):
        expect(m._fingerprint_parts(value) == ["unsupported"], type(value))
    for value, parts in ((True, ["bool", "True"]), (1, ["int", "1"]), (NAN, ["float", "nan"]),
                         (-INF, ["float", "-inf"]), ("x", ["str", "x"]), (None, ["NoneType", "None"]),
                         (-10**400, ["int", str(-10**400)])):
        expect(m._fingerprint_parts(value) == parts, parts)


def probe_snapshot(m):
    for cls, fake in ((list, FakeList), (tuple, FakeTuple)):
        refused(m.FlywheelError, m.ingest_trace, trace(payload=fake((1, 2))), detail=m.E_ZDR_TRACE_REFUSED)
        plain = m.ingest_trace(trace(payload=cls((1, [2]))))["payload"]
        expect(type(plain) is cls and plain == cls((1, [2])), cls)
    # A fake number holding NaN must not enter a training batch as a valid int.
    for value in (FakeFloat(NAN), FakeFloat(1), FakeInt(1), NAN, INF, -INF, Decimal("1"),
                  Decimal("sNaN"), Decimal("Infinity")):
        for payload in (value, [value], {"deep": (value,)}):
            seen = []
            refused(m.FlywheelError, m.ingest_trace, trace(payload=payload), refusal_sink=seen,
                    detail=m.E_ZDR_TRACE_REFUSED)
            expect(len(seen) == 1 and len(seen[0]["trace_digest"]) == 64, "one opaque refusal")
    for value in (True, 0, -0.0, MAX, 10**400, -10**400, "s", None):
        kept = m.ingest_trace(trace(payload=value))["payload"]
        expect(type(kept) is type(value) and kept == value, type(value))


def probe_anchor_fraction(m):
    batch = [trace()] * 85
    anchors = [{"domain": name} for name in ("a", "b", "c") * 5]
    for value in never(0.15):
        if value is not None:
            refused(m.FlywheelError, m.build_epoch_batch, batch, anchors, anchor_fraction=value,
                    detail=m.E_FLYWHEEL_ANCHOR_FLOOR)
    for value in (0.15, None):
        expect(len(m.build_epoch_batch(batch, anchors, anchor_fraction=value)) == 100, value)


def probe_trace_volume(m):
    for value in (True, 1e3, NAN, INF, Decimal("1000"), Decimal("sNaN"), FakeInt(1000), "1000"):
        refused(TypeError, m.select_stage, value)
    expect(m.select_stage(-10**400) is None, "huge negative volume")
    expect(m.select_stage(10**400).stage == "S3", "huge volume")


def pipeline_at(m, stage):
    """A pipeline whose verifier "v" is ready for the given stage number."""
    pipe = m.VerifierQuarantinePipeline()
    steps = (lambda: pipe.q1_weak_tests("v", lambda patch: False, ["x"]), lambda: pipe.q2_awe_margin("v", 0.05),
             lambda: pipe.q3_debias("v", [1, 0.5]),
             lambda: pipe.q4_counterfactual("v", prefix="p", sibling_prefix="p", outcome=1, sibling_outcome=0.5),
             lambda: pipe.q5_subagent("v", consumed_on_critical_path=True, steps_without=3, steps_with=1),
             lambda: pipe.q6_promote("v"))
    for step in steps[:stage - 1]:
        step()
    return pipe


def probe_quarantine_stages(m):
    for value in never():
        expect(m._finite(value) is False, type(value))
    for value in (0, -1, 0.5, -MAX, MAX, int(MAX)):
        expect(m._finite(value) is True, type(value))

    def refuse(stage, reason, call):
        pipe = pipeline_at(m, stage)
        refused(m.QuarantineError, call, pipe, detail=reason)
        expect(pipe.record("v").reason == reason and not pipe.trusted_pool, reason)
    fork = dict(prefix="p", sibling_prefix="p")
    for bad in never():
        refuse(2, "awe_margin", lambda p: p.q2_awe_margin("v", bad))
        refuse(3, "invalid_rewards", lambda p: p.q3_debias("v", [1.0, bad]))
        if bad is not None:
            refuse(3, "invalid_baseline", lambda p: p.q3_debias("v", [1.0], baseline=bad))
        refuse(4, "invalid_outcomes", lambda p: p.q4_counterfactual("v", **fork, outcome=bad, sibling_outcome=0))
        refuse(4, "invalid_outcomes", lambda p: p.q4_counterfactual("v", **fork, outcome=0, sibling_outcome=bad))
        for steps in ((bad, 1), (1, bad)):
            refuse(5, "invalid_steps", lambda p: p.q5_subagent(
                "v", consumed_on_critical_path=True, steps_without=steps[0], steps_with=steps[1]))
        promoted = pipeline_at(m, 7)
        refused(m.QuarantineError, promoted.reward, "v", bad, detail="invalid_reward")
        expect(promoted.reward("v", 1) == 1.0, "a refused reward keeps the verifier")
    # Each operand is finite. Only the difference leaves the float range.
    refuse(4, "invalid_outcomes",
           lambda p: p.q4_counterfactual("v", **fork, outcome=int(MAX), sibling_outcome=-int(MAX)))
    refuse(3, "invalid_advantages", lambda p: p.q3_debias("v", [int(MAX)], baseline=-int(MAX)))


def invalid(m, call, *args, **kwargs):
    refused(m.SaviError, call, *args, detail=m.E_SAVI_INVALID_INPUT, **kwargs)


def probe_real(m):
    for value in (*never(), int(MAX) + 1, -int(MAX) - 1, 2**1024):  # The last three are just out of range.
        expect(m._real(value) is False, type(value))
    for value in (0, 0.0, -0.0, 5e-324, MAX, -MAX, int(MAX), -int(MAX), 10**308):
        expect(m._real(value) is True, type(value))


def probe_statistics_inputs(m):
    pair = ([1.0, 2.0, 3.0], [1.0, 2.0, 4.0])
    for bad in never():
        invalid(m, m.combine_e_processes, [1.0, bad])
        invalid(m, m.hodges_lehmann, [1.0, bad])
        invalid(m, m.delta_mde, 10, g=bad)
        invalid(m, m.safe_t_test, *pair, hl_rel_min=bad)
        invalid(m, m.safe_t_test, [bad] * 3, pair[1])
        invalid(m, m.safe_t_test, pair[0], [bad] * 3)
        # Equal invalid scores cancel to a zero shift, so check them directly.
        invalid(m, m.safe_t_test, [bad] * 3, [bad] * 3)
        for fn in (m.safe_t_two_sided_closed, m.safe_t_two_sided_quadrature, m.safe_t_one_sided_pair):
            invalid(m, fn, 1.0, bad)
            invalid(m, fn, 1.0, 10, bad)
            if type(bad) is not float or math.isnan(bad):
                invalid(m, fn, bad, 10)
    # An infinite statistic is the documented limit of a constant shift.
    expect(m.safe_t_two_sided_closed(INF, 10) == m.safe_t_two_sided_closed(-INF, 10) > 1, "t limit")


def probe_error_rates(m):
    for bad in never():
        invalid(m, m.delta_mde, 10, alpha=bad)
        invalid(m, m.ErtcMonitor, "unpaired", p_0=bad)
        for name in ("alpha_roll", "c", "delta_0"):
            invalid(m, m.ErtcMonitor, **{name: bad})


def probe_large_integers(m):
    # Two representable integers whose sum is not: the median must not overflow.
    expect(m.hodges_lehmann([10**308] * 2) == 1e308, "integer Walsh average")
    ints = m.safe_t_test([10**308] * 6, [10**308] * 5 + [0])
    expect(ints == m.safe_t_test([1e308] * 6, [1e308] * 5 + [0.0]), "integer and float scores agree")
    # Exact integer differences survive although the scores exceed 2**53.
    expect(m.safe_t_test([2**60] * 6, [2**60 + 1] * 6).dbar == 1.0, "exact integer shift")


def probe_monitor_paths(m):
    def primed(**options):
        monitor = m.ErtcMonitor(**options)
        monitor.consume_diffs([1, 0, 1], stop_on_cross=False)
        return monitor
    crossed = primed()
    crossed.consume_diffs([1] * 50)
    bad_steps = (*never(), 2, -2, 1.0, -1.0, 0.0, Decimal(1), Decimal(0), FakeInt(0), FakeInt(-1))
    for bad in bad_steps:
        # The fast path, both reasons to leave it, and a monitor that already crossed.
        for monitor, stop in ((primed(), True), (primed(), False), (primed(delta_0=0.01), True), (crossed, True)):
            before = dict(vars(monitor))
            invalid(m, monitor.consume_diffs, [0, bad], stop_on_cross=stop)
            expect(vars(monitor) == before, "a refused batch must not change the monitor")
    paired, unpaired = m.ErtcMonitor(), m.ErtcMonitor("unpaired", p_0=0.1)
    for bad in bad_steps:
        invalid(m, paired.update, bad, 0)
        invalid(m, paired.update, 0, bad)
        invalid(m, unpaired.update_unpaired, bad)
    expect((paired.n, unpaired.n, paired.update(1, 0), unpaired.update_unpaired(1)) == (0, 0, 1.0, 1.0), "state")


def probe_promotion_gates(m):
    for bad in never():
        record = m.VerifierRecord("v", bad)
        expect(m.filter_verifiers_p3([record]) == ((), ("v",)), type(bad))
        result = m.evaluate_p1(1000, bad, False, "VERIFIED")
        expect(not result.passed and result.reasons == ("P1",), type(bad))
    for bad in (True, 1e3, INF, FakeInt(1000), Decimal(1000), "1000", None):
        expect(not m.evaluate_p1(bad, 0.5, False, "VERIFIED").passed, type(bad))
    expect(m.filter_verifiers_p3([m.VerifierRecord("v", 0.05)]) == (("v",), ()), "boundary")
    expect(m.evaluate_p1(1000, 0, False, "VERIFIED").passed, "zero evidence")


def probe_safety_margins(m):
    zeros = [0] * 400
    for bad in never():
        expect(m.evaluate_p2(zeros, zeros, p_base=0.0, margin_safety=bad)
               == m.GateResult(False, (m.E_SAVI_UNCONFIGURED,)), type(bad))
    for bad in (2, -1):
        invalid(m, m.evaluate_p2, zeros, zeros, p_base=0, margin_safety=bad)
    for bad in (*never(), 2, -1):
        invalid(m, m.evaluate_p2, zeros, zeros, p_base=bad, margin_safety=0.05)
    expect(m.evaluate_p2(zeros, zeros, p_base=0, margin_safety=0.05).passed, "integers are valid bounds")


def probe_decision_record(m):
    for bad in (*never(), -1, -5e-324, int(MAX) + 1):
        invalid(m, m.serialize_decision_record, "P1", "PASS", bad)
    for value in (0, -0.0, 1, MAX, int(MAX)):
        text = json.loads(m.serialize_decision_record("P1", "PASS", value))["e_value_str"]
        expect(float(text) == value and not text.startswith("-"), text)


def probe_walk_errors(m):
    def raised(exc):
        got = refused(OSError, m.raise_walk_error, exc, Path("x"), "inspect", detail="test inventory cannot inspect")
        expect(got.__cause__ is exc, "context")
        return got
    got = raised(FakeOSError(5, "io", "where"))
    expect(type(got) is OSError and got.errno == 5 and got.filename == "where", type(got))
    for cls, number in ((PermissionError, 13), (FileNotFoundError, 2), (NotADirectoryError, 20), (OSError, 5)):
        expect(type(raised(cls(number, "text"))) is cls, cls)
    expect(type(raised(IsADirectoryError(5, "text"))) is OSError, "other subclasses stay generic")
    for number in (True, 10**400, -10**400, NAN, INF, -INF, Decimal("Infinity"), Decimal("sNaN"), None):
        expect(raised(OSError(number, "text")).errno is number, type(number))

    def scan(path):
        raise FakeOSError(5, "io")
    exc = refused(OSError, m.walk_test_entries, Path("base"), skip_dir_names=(), scandir=scan,
                  detail="read directory base")
    expect(type(exc) is OSError, type(exc))


def report(m, ns):
    row = dict(case="c", size=1, payload_bytes=1, native_mode="python", result_digest="a" * 64, median_ns=ns)
    return dict(schema=m.SCHEMA, benchmarks=[row])


def probe_median(m):
    good = report(m, 10)
    for bad in (*never(), 0, -1, -0.0, int(MAX) + 1):
        for pair in ((good, report(m, bad)), (report(m, bad), good)):
            refused(ValueError, m.compare_reports, *pair, detail="invalid median_ns")
    for value in (1, 5e-324, MAX, int(MAX)):
        same = m.compare_reports(report(m, value), report(m, value))
        expect(same["comparisons"][0]["speedup"] == 1, "same report")
    refused(ValueError, m.compare_reports, report(m, MAX), report(m, 0.5), detail="speedup out of range")


def probe_counts(m):
    for bad in (*never(), 0, -1, 1.0, FakeInt(3), sys.maxsize + 1):
        for counts in ((bad, 1), (1, bad)):
            refused(ValueError, m._validate, ["jcs_canonical"], "python", *counts, detail="positive integers")
    m._validate(["jcs_canonical"], "python", 1, sys.maxsize)


PROBES = {
    STAGE: (probe_fingerprint, probe_snapshot, probe_anchor_fraction, probe_trace_volume),
    QUARANTINE: (probe_quarantine_stages,),
    SAVI: (probe_real, probe_statistics_inputs, probe_error_rates, probe_large_integers, probe_monitor_paths,
           probe_promotion_gates, probe_safety_margins, probe_decision_record),
    DISCOVERY: (probe_walk_errors,),
    PERF: (probe_median, probe_counts),
}

# (file, current text, reverted text, probe that must fail, whether the revert
# is a type membership test that the source scan must also report)
EXACT = "(type(x) is int or type(x) is float) and"
MUTANTS = (
    (STAGE, "if kind is tuple or kind is list:", "if kind in (tuple, list):", probe_fingerprint, True),
    (STAGE, "if kind is str or kind is int or kind is float or kind is bool or value is None:",
     "if type(value) in (str, int, float, bool) or value is None:", probe_fingerprint, True),
    (STAGE, "if kind is list or kind is tuple:", "if type(value) in (list, tuple):", probe_snapshot, True),
    (STAGE, "value is None or kind is str or kind is int or kind is bool",
     "value is None or kind in (str, int, bool)", probe_snapshot, True),
    (STAGE, "not (kind is int or kind is float) or", "type(anchor_fraction) not in (int, float) or",
     probe_anchor_fraction, True),
    (QUARANTINE, "(type(value) is float or type(value) is int)", "type(value) in (float, int)",
     probe_quarantine_stages, True),
    (QUARANTINE, "except OverflowError:\n        return False", "except ZeroDivisionError:\n        return False",
     probe_quarantine_stages, False),
    (SAVI, EXACT, "type(x) in (int, float) and", probe_decision_record, True),
    (SAVI, f"{EXACT} -_MAX_FLOAT <= x <= _MAX_FLOAT", f"{EXACT} math.isfinite(x)", probe_statistics_inputs, False),
    (SAVI, "all(_real(x) and x >= 0 for x in values)", "all(math.isfinite(x) and x >= 0 for x in values)",
     probe_statistics_inputs, False),
    (SAVI, "-_MAX_FLOAT <= (total := a + b) <= _MAX_FLOAT", "math.isfinite(total := a + b)",
     probe_large_integers, False),
    (SAVI, "_real(hl_rel_min) and all(map(_real, (*score_a, *score_b))))", "_real(hl_rel_min))",
     probe_statistics_inputs, False),
    (SAVI, "_require(_real(alpha) and 0 < alpha < 1)", "_require(0 < alpha < 1)", probe_error_rates, False),
    (SAVI, "all(map(_real, (delta_0, alpha_roll, c))) and delta_0 >= 0", "0 <= delta_0 < math.inf",
     probe_error_rates, False),
    (SAVI, "all(type(x) is int and x in (0, 1) for x in (x_c, x_b))", "x_c in (0, 1) and x_b in (0, 1)",
     probe_monitor_paths, False),
    (SAVI, "if type(d) is not int or not -1 <= d <= 1:", "if d not in (-1, 0, 1):", probe_monitor_paths, False),
    (SAVI, "            _require(type(d) is int and -1 <= d <= 1)", "            _require(d in (-1, 0, 1))",
     probe_monitor_paths, False),
    (SAVI, "_real(v.awe_margin) and v.awe_margin >= 0.05", "0.05 <= v.awe_margin < math.inf",
     probe_promotion_gates, False),
    (SAVI, "not _real(e_minus) or not 0 <= e_minus < 20", "not 0 <= e_minus < 20", probe_promotion_gates, False),
    (SAVI, "if not _real(margin_safety):", "if margin_safety is None or not math.isfinite(margin_safety):",
     probe_safety_margins, False),
    (SAVI, "_real(p_base) and 0 <= p_base <= 1", "0 <= p_base <= 1", probe_safety_margins, False),
    (DISCOVERY, "exact = kind is PermissionError or kind is FileNotFoundError or kind is NotADirectoryError",
     "exact = kind in (PermissionError, FileNotFoundError, NotADirectoryError)", probe_walk_errors, True),
    (PERF, "not (type(ns) is int or type(ns) is float) or", "type(ns) not in (int, float) or", probe_median, True),
    (PERF, "not 0 < ns <= sys.float_info.max", "not math.isfinite(ns) or ns <= 0", probe_median, False),
    (PERF, "if not math.isfinite(speedup):", "if False:", probe_median, False),
    (PERF, "any(type(count) is not int or not 1 <= count <= sys.maxsize for count in (rounds, iterations))",
     "min(rounds, iterations) < 1", probe_counts, False),
)


def type_equality_lines(source):
    """Lines that compare or look up a type by equality, directly or through a name."""
    tree = ast.parse(source)

    def is_type_call(node):
        node = node.value if isinstance(node, ast.NamedExpr) else node
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "type"
    aliases = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and node.value and is_type_call(node.value):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            aliases.update(target.id for target in targets if isinstance(target, ast.Name))

    def is_type(node):
        return is_type_call(node) or (isinstance(node, ast.Name) and node.id in aliases)
    lines = set()
    for node in ast.walk(tree):
        hit = False
        if isinstance(node, ast.Compare):
            by_equality = any(isinstance(op, (ast.In, ast.NotIn, ast.Eq, ast.NotEq)) for op in node.ops)
            hit = by_equality and any(map(is_type, (node.left, *node.comparators)))
        elif isinstance(node, ast.Subscript):
            hit = is_type(node.slice)
        elif isinstance(node, ast.Call):
            lookup = isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "index", "count")
            mapped = isinstance(node.func, ast.Name) and node.func.id == "map"
            names = [arg.id for arg in node.args if isinstance(arg, ast.Name)]
            hit = (lookup and any(map(is_type, node.args))) or (mapped and "type" in names)
        if hit:
            lines.add(node.lineno)
    return sorted(lines)


def byte_faults(raw, blob=b""):
    """Faults in a file that may be checked out as LF or CRLF. Its HEAD blob, if the text is the same, must be LF."""
    text = raw.replace(b"\r\n", b"\n")
    checks = {"not ASCII": text.isascii(), "BOM": not text.startswith(b"\xef\xbb\xbf"), "bare CR": b"\r" not in text,
              "no final LF": text.endswith(b"\n"), "trailing space": all(x == x.rstrip() for x in text.splitlines()),
              "CR in blob": b"\r" not in blob or blob.replace(b"\r\n", b"\n") != text}
    return [fault for fault, passed in checks.items() if not passed]


class LiveContracts(unittest.TestCase):
    def test_every_probe_on_the_live_modules(self):
        self.assertEqual(PROBES.keys(), LIVE.keys())
        for name, probes in PROBES.items():
            for probe in probes:
                with self.subTest(name=name, probe=probe.__name__):
                    probe(LIVE[name])

    def test_the_spoofer_defeats_membership_but_not_identity(self):
        for value in (FakeFloat(1), FakeInt(1), Tattler()):
            self.assertIn(type(value), (int, float))
            self.assertIn(type(value), {int: "found"})
            self.assertFalse(type(value) is int or type(value) is float)


class SourceContracts(unittest.TestCase):
    def test_no_type_equality_remains(self):
        for name in LIVE:
            self.assertEqual(type_equality_lines((ROOT / name).read_text(encoding="ascii")), [], name)

    def test_the_scan_finds_each_spelling(self):
        for bad in ("type(x) in (int, float)", "type(x) not in (int,)", "type(x) == int", "int != type(x)",
                    "t = type(x)\nt in (int, float)", "(t := type(x)) in (int,)", "{int: 1}[type(x)]",
                    "t = type(x)\nd[t]", "d.get(type(x))", "set(map(type, xs)) <= {int}"):
            self.assertTrue(type_equality_lines(bad), bad)
        for good in ("type(x) is int", "t = type(x)\nt is int or t is float", "x in (0, 1)", "d[x]"):
            self.assertEqual(type_equality_lines(good), [], good)

    def test_the_byte_check_finds_each_fault(self):
        for raw, blob, faults in (
                (b"a\n", b"a\n", []), (b"a\r\n", b"a\n", []), (b"a\n", b"old\r\n", []), (b"a\rb\n", b"", ["bare CR"]),
                (b"a\n", b"a\r\n", ["CR in blob"]), (b"a\r\n", b"a\r\n", ["CR in blob"]), (b"a", b"", ["no final LF"]),
                (b"a \r\n", b"", ["trailing space"]), (b"\xef\xbb\xbfa\n", b"", ["not ASCII", "BOM"])):
            self.assertEqual(byte_faults(raw, blob), faults, (raw, blob))

    def test_bytes_and_line_budgets(self):
        git = shutil.which("git")
        for name in (*LIVE, "tools/test_eval_and_tools_type_boundary_contracts.py"):
            with self.subTest(name=name):
                raw = (ROOT / name).read_bytes()
                # Outside a repository git prints no blob, and only the working-tree checks apply.
                out = git and subprocess.run([git, "cat-file", "-p", f"HEAD:./{name}"], cwd=ROOT, capture_output=True)
                self.assertEqual(byte_faults(raw, out.stdout if out else b""), [])
                self.assertLessEqual(len(raw.decode("ascii").splitlines()), 800)
        # The W3.0c workflow caps this file at 450 lines, not counting blanks and comments.
        code = [x for x in (ROOT / SAVI).read_text(encoding="ascii").splitlines() if x.strip()[:1] not in ("", "#")]
        self.assertLessEqual(len(code), 450)


class ScratchTests(unittest.TestCase):
    def setUp(self):
        self.scratch = Path(tempfile.mkdtemp(prefix="w4u-evtl-"))
        self.addCleanup(shutil.rmtree, self.scratch)

    def load(self, name, source, label):
        """Load source from the scratch directory beside, not over, the live module."""
        path = self.scratch / label / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source.encode("ascii"))
        dotted = name[:-3].replace("/", ".") + "_w4u_" + label
        spec = importlib.util.spec_from_file_location(dotted, path)
        module = importlib.util.module_from_spec(spec)
        # Dataclasses look their module up while the class body runs.
        sys.modules[dotted] = module
        self.addCleanup(sys.modules.pop, dotted, None)
        spec.loader.exec_module(module)
        self.assertEqual(Path(module.__file__), path)
        return module

    def test_every_reverted_check_is_caught(self):
        sources = {name: (ROOT / name).read_bytes().replace(b"\r\n", b"\n").decode("ascii") for name in LIVE}
        pristine = {name: self.load(name, text, "pristine") for name, text in sources.items()}
        for name, module in pristine.items():
            for probe in PROBES[name]:
                probe(module)
        for index, (name, current, reverted, probe, scanned) in enumerate(MUTANTS):
            with self.subTest(index=index, name=name, reverted=reverted):
                self.assertEqual(sources[name].count(current), 1)
                source = sources[name].replace(current, reverted)
                self.assertEqual(bool(type_equality_lines(source)), scanned)
                # Load outside the assertion, so a broken mutant is not a caught one.
                module = self.load(name, source, f"mutant{index}")
                with self.assertRaises((AssertionError, ArithmeticError, TypeError, ValueError)):
                    probe(module)

    def test_compare_cli_refuses_non_finite_reports(self):
        good = self.scratch / "good.json"
        good.write_text(json.dumps(report(perf_runtime_matrix, 10)), encoding="ascii")
        for index, literal in enumerate(("NaN", "Infinity", "-Infinity", "1e999", "true", "1" + "0" * 400)):
            with self.subTest(literal=literal[:9]):
                bad = self.scratch / f"bad{index}.json"
                bad.write_text(good.read_text(encoding="ascii").replace('"median_ns": 10', f'"median_ns": {literal}'),
                               encoding="ascii")
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = perf_runtime_matrix.main(["--compare", str(good), str(bad)])
                self.assertEqual((code, out.getvalue()), (1, ""))
                self.assertIn("invalid median_ns", err.getvalue())


if __name__ == "__main__":
    unittest.main()
