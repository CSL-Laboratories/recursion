#!/usr/bin/env python3
"""Check C for PR-W2.1b (CW21B): physical one-line mutants of the daemon's dependency-injection ports.

Each mutant replaces exactly one line of ``core/recursion_core/daemon/ports.py`` with another and names the one
test that must kill it. ``CW21B-M0`` is the control: a behaviour-preserving rewrite of one line, which every named
test must let pass (SURVIVED / OK). Run from the repository root:

    python -X utf8 -B tools/check_c_w2_1b_ports.py
    python -X utf8 -B -X gil=0 tools/check_c_w2_1b_ports.py      (a free-threaded 3.14t)
    python -X utf8 -B tools/check_c_w2_1b_ports.py --self-test   (the report classifier only; starts nothing)

How a mutant is run:

* each mutant runs in its own lightweight temporary overlay of ``core/``; every mutant is written there,
  never in this tree. The live tree is hashed (SHA-256 of every file under ``core/`` and of this file)
  before and after, and the check fails if one byte differs.
* The original line must appear exactly once in its file; the mutated file must differ from it.
* The named test runs in a fresh interpreter (``-B -X pycache_prefix=<fresh> -W error::ResourceWarning``,
  ``-X gil=0/1`` matching this interpreter's GIL state) with the overlay's ``core/`` as its only added path.

How a run is read (the complete report, failures by their traceback):

* the report must be complete: a ``Ran N tests`` line with N at least 1, and a final ``OK`` or
  ``FAILED (...)`` line;
* KILLED: the run failed, every failure block is a ``FAIL`` (no ``ERROR``), every block's exception is
  ``AssertionError``, and the named test is among them;
* SURVIVED: the run passed, with the named test reported ``ok``;
* anything else (an ``ERROR`` block, a crash, an incomplete report, another exception) is INVALID: a
  mutant that breaks the import or raises is not a mutant that a test caught.

The classifier's self-test runs first on every run. The check passes when the self-test passes, M0 SURVIVED,
all twelve of M1..M12 are KILLED, and the live tree is unchanged. Provider-free and deterministic; nothing here
touches a network.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util as _ilu
from collections import Counter
import pathlib
import re
import shutil
import sys


def _load_common():
    path = pathlib.Path(__file__).resolve().with_name("_check_c_common.py")
    mod = sys.modules.get("_check_c_common")
    if mod is not None and pathlib.Path(getattr(mod, "__file__", "")).resolve() == path:
        return mod
    if not path.is_file():
        raise FileNotFoundError(f"missing sibling Check-C helper: {path}")
    spec = _ilu.spec_from_file_location("_check_c_common", path)
    assert spec and spec.loader
    loaded = _ilu.module_from_spec(spec)
    spec.loader.exec_module(loaded)
    sys.modules["_check_c_common"] = loaded
    return loaded


_COMMON = _load_common()

ROOT = pathlib.Path(__file__).resolve().parents[1]
CORE = ROOT / "core"
SELF = pathlib.Path(__file__).resolve()
RUN_TIMEOUT_S = 300
TAG = "CW21B"

T = "recursion_core.daemon.tests.test_ports.PortsTests."
PORTS = "recursion_core/daemon/ports.py"

# (id, file under core/, the original line, its replacement, the test that must kill it, what the cut does)
MUTANTS = (
    ("CW21B-M1", PORTS, "    if not isinstance(ports, DaemonPorts):", "    if False:",
     T + "test_ports_validation_fail_closed", "skip the validate_ports type check"),
    ("CW21B-M2", PORTS, "        if delta_ns < 0:", "        if delta_ns < 0 and False:",
     T + "test_sim_clock_monotonic_refuses_rewind", "let SimClockPort run backwards"),
    ("CW21B-M3", PORTS, "                if existing[1:] != (kind, body):", "                if False:",
     T + "test_durable_port_contiguous_seq_idempotent_and_conflict", "skip the intent body-conflict check"),
    ("CW21B-M4", PORTS, "            records = list(self._records)", "            return len(self._records)",
     T + "test_durable_port_contiguous_seq_idempotent_and_conflict", "return the length before the chain check"),
    ("CW21B-M5", PORTS, "        if len(frame) > self._max_frame:", "        if len(frame) > self._max_frame * 2:",
     T + "test_wire_port_frame_bound_and_stop_priority", "raise the frame bound past MAX_PORT_FRAME_BYTES"),
    ("CW21B-M6", PORTS, "            lane = self._stop_lane if stop else self._lane", "            lane = self._lane",
     T + "test_wire_port_frame_bound_and_stop_priority", "drop the reserved Stop lane"),
    ("CW21B-M7", PORTS, "            if not approval or approval.get('approved') is not True:",
     "            if False:",
     T + "test_effect_sink_requires_durable_approval_before_dispatch", "dispatch without a durable approval"),
    ("CW21B-M8", PORTS, "            if self._stopped:", "            if False:",
     T + "test_effect_sink_stop_dominance_and_late_effect_refused", "dispatch after stop()"),
    ("CW21B-M9", PORTS, "            if stop_epoch != current:", "            if False:",
     T + "test_effect_sink_stop_dominance_and_late_effect_refused", "ignore a stale stop_epoch"),
    ("CW21B-M10", PORTS, "            if effect_id in self._executed:", "            if False:",
     T + "test_effect_sink_execution_uniqueness_16_threads", "disable execution-uniqueness deduplication"),
    ("CW21B-M11", PORTS, "        return z ^ (z >> 31)", "        return __import__('random').getrandbits(64)",
     T + "test_deterministic_fault_simulation_reproducible", "draw from module random, not the seeded generator"),
    ("CW21B-M12", PORTS, "            if self._partitioned:  # a partitioned link carries no data frame",
     "            if False:  # a partitioned link carries no data frame",
     T + "test_deterministic_fault_simulation_reproducible", "let data frames through a partition"),
)
# The control: the same value written another way, run against every test the mutants name.
CONTROL = ("CW21B-M0", PORTS, "            self._ns += delta_ns", "            self._ns = self._ns + delta_ns",
           tuple(dict.fromkeys(mutant[4] for mutant in MUTANTS)), "behaviour-preserving rewrite (NOOP)")

_SEPARATOR = "=" * 70
_DASH = "-" * 70


def tree_digest() -> str:
    """SHA-256 over every file under core/ (caches left out) and this file: names and bytes."""
    digest = hashlib.sha256()
    files = sorted(path for path in CORE.rglob("*") if path.is_file() and "__pycache__" not in path.parts)
    for path in [*files, SELF]:
        digest.update(path.relative_to(ROOT).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def mutate(text: str, old: str, new: str) -> str:
    """``text`` with its one line ``old`` replaced by ``new``; refuses a line that is missing or repeated.

    A checkout may end lines with CRLF (``core.autocrlf``): a line is compared without its ``\\r`` and keeps it."""
    lines = text.split("\n")
    hits = [index for index, line in enumerate(lines) if line.removesuffix("\r") == old]
    if len(hits) != 1:
        raise SystemExit(f"{TAG} CONFIG ERROR: expected the line exactly once, found {len(hits)}: {old!r}")
    lines[hits[0]] = new + ("\r" if lines[hits[0]].endswith("\r") else "")
    mutated = "\n".join(lines)
    if mutated == text:
        raise SystemExit(f"{TAG} CONFIG ERROR: the mutant changes nothing: {old!r}")
    return mutated


def classify(returncode: int, report: str, tests: tuple[str, ...]) -> tuple[str, str]:
    """Consume the complete verbose unittest grammar; unknown output fails closed.

    Assertion continuations are limited to unittest's diff rendering. Arbitrary
    exception messages/output are deliberately not evidence of a mutation kill.
    """
    report = _COMMON.strip_ansi(report)
    invalid = ("INVALID", f"unrecognized or inconsistent report (exit {returncode})")
    # Reject diagnostic syntax even when someone indents it into a source/diff line.
    forbidden = ("Traceback (most recent call last):", "During handling of the above exception",
                 "The above exception was the direct cause", "ExceptionGroup", "BaseExceptionGroup")
    for line in report.splitlines():
        if any(word in line for word in forbidden) and line != forbidden[0]:
            return invalid
        if re.match(r"\s*(?:[\w.]+(?:Error|Exception)|KeyboardInterrupt|SystemExit)(?::|$)", line):
            if not line.startswith("AssertionError:") and line != "AssertionError":
                return invalid
    lines = report.split("\n")
    pos = 0

    def take(pattern):
        nonlocal pos
        match = re.fullmatch(pattern, lines[pos]) if pos < len(lines) else None
        if match:
            pos += 1
        return match

    outcomes = {}
    expected_failures = Counter()
    while True:
        row = take(r"(test\w+) \(([\w.]+)\) \.\.\. (ok|FAIL|)")
        if row is None:
            break
        name, ident, outcome = row.groups()
        if ident in outcomes or ident.rsplit(".", 1)[-1] != name:
            return invalid
        outcomes[ident] = outcome or "FAIL"
        if outcome == "FAIL":
            expected_failures[(ident, "")] += 1
        # unittest prints subtest failures on their own indented rows.
        subtests = 0
        while True:
            sub = take(r"  (test\w+) \(([\w.]+)\) (\(.*\)) \.\.\. FAIL")
            if sub is None:
                break
            if outcome or sub[1] != name or sub[2] != ident:
                return invalid
            expected_failures[(ident, sub[3])] += 1
            subtests += 1
        if not outcome and not subtests:
            return invalid
    if not outcomes or not take(""):
        return invalid
    failures = []
    actual_failures = Counter()
    while take(_SEPARATOR):
        head = take(r"FAIL: (test\w+) \(([\w.]+)\)(?: (\(.*\)))?")
        if head is None or not take(_DASH) or not take(r"Traceback \(most recent call last\):"):
            return invalid
        name, ident, subtest = head.groups()
        actual_failures[(ident, subtest or "")] += 1
        if ident not in outcomes or ident.rsplit(".", 1)[-1] != name:
            return invalid
        frames = 0
        while take(r'  File "[^"\n]+", line [0-9]+, in [\w<>]+'):
            frames += 1
            while take(r"    +\S.*"):  # Python 3.14 can display a multiline expression
                take(r"    [ ~^]+")  # expression location, not another exception
        if not frames or not take(r"AssertionError(?::[^\n]*)?"):
            return invalid
        while pos < len(lines):
            if lines[pos] in (_SEPARATOR, _DASH):
                break
            if (take("") or take(r"[ +\-] +(?:['\"\[({}\])0-9].*|None|True|False)")
                    or take(r"\? [ +^~\-]*")):
                continue
            if take(r"(?:First|Second) (?:list|tuple) contains [0-9]+ additional elements\."):
                continue
            differing = take(r"First differing element [0-9]+:")
            extra = None if differing else take(r"First extra element [0-9]+:")
            if differing or extra:
                for _ in range(2 if differing else 1):
                    if not take(r"(?:['\"\[({].*|None|True|False|-?[0-9]+(?:\.[0-9]+)?)"):
                        return invalid
                continue
            return invalid
        if pos == 0 or lines[pos - 1] != "":
            return invalid
        failures.append(ident)
    if actual_failures != expected_failures:
        return invalid
    if not take(_DASH):
        return invalid
    ran = take(r"Ran ([1-9][0-9]*) tests? in [0-9]+(?:\.[0-9]+)?s")
    if ran is None or int(ran[1]) != len(outcomes) or not take(""):
        return invalid
    final = take(r"OK|FAILED \(failures=([1-9][0-9]*)\)")
    if final is None or lines[pos:] != [""] or set(tests) != set(outcomes):
        return invalid
    if returncode == 0 and final[0] == "OK" and not failures and set(outcomes.values()) == {"ok"}:
        return "SURVIVED", "OK"
    if (returncode == 1 and final[1] is not None and int(final[1]) == len(failures)
            and failures and any(name in tests for name in failures)
            and {name for name, status in outcomes.items() if status == "FAIL"} == set(failures)):
        return "KILLED", f"{final[0]}, AssertionError"
    return invalid


def self_test() -> list[str]:
    """Run the classifier on written reports: each must get its known verdict. Returns what went wrong."""
    ident = "pkg.tests.test_x.Case.test_a"
    row = "test_a (pkg.tests.test_x.Case.test_a) ... "
    frame = '  File "x.py", line 3, in test_a\n    self.assertEqual(1, 2)\n'
    tail = "Ran 1 test in 0.001s\n\n"
    ok = f"{row}ok\n\n{_DASH}\n{tail}OK\n"
    fail = (f"{row}FAIL\n\n{_SEPARATOR}\nFAIL: test_a (pkg.tests.test_x.Case.test_a)\n{_DASH}\n"
            f"Traceback (most recent call last):\n{frame}AssertionError: 1 != 2\n\n{_DASH}\n{tail}"
            "FAILED (failures=1)\n")
    error = fail.replace("FAIL: test_a", "ERROR: test_a").replace(f"{row}FAIL", f"{row}ERROR")
    other = fail.replace("AssertionError: 1 != 2", "TypeError: boom")
    chained = fail.replace("AssertionError: 1 != 2\n", "AssertionError: 1 != 2\n"
                           "During handling of the above exception, another exception occurred:\n")
    block = fail[fail.index(_SEPARATOR):fail.index(_DASH + "\nRan")]
    duplicate = fail.replace(block, block + block).replace("failures=1", "failures=2")
    subtest = fail.replace(row + "FAIL", row + "\n  " + row.replace(" ... ", " (n=1) ... ") + "FAIL")
    subtest = subtest.replace("FAIL: test_a (" + ident + ")", "FAIL: test_a (" + ident + ") (n=1)")
    cases = (
        ("passing report", 0, ok, ("SURVIVED", "OK")),
        ("assertion failure", 1, fail, ("KILLED", "FAILED (failures=1), AssertionError")),
        ("duplicate ordinary failure", 1, duplicate, ("INVALID",)),
        ("subtest failure", 1, subtest, ("KILLED",)),
        ("subtest identity mismatch", 1, subtest.replace("(n=1)\n", "(n=2)\n"), ("INVALID",)),
        ("ERROR block", 1, error, ("INVALID",)),
        ("non-assertion exception", 1, other, ("INVALID",)),
        ("chained exception", 1, chained, ("INVALID",)),
        ("incomplete report", 1, fail.split(_DASH + "\nRan")[0], ("INVALID",)),
        ("exit code disagrees", 0, fail, ("INVALID",)),
        ("named test missing", 0, ok.replace("test_x", "test_y"), ("INVALID",)),
        ("empty report", 1, "", ("INVALID",)),
    )
    problems = []
    for what, code, report, expected in cases:
        got = classify(code, report, (ident,))
        if got[:len(expected)] != expected:
            problems.append(f"{what}: expected {expected}, got {got}")
    return problems


def interpreter_flags(*, pycache_prefix: str | pathlib.Path | None = None) -> list[str]:
    return _COMMON.interpreter_flags(pycache_prefix=pycache_prefix)


def run_tests(copy_core: pathlib.Path, tests: tuple[str, ...]) -> tuple[int, str, str]:
    import subprocess  # only the runner starts children

    env = _COMMON.child_env(pythonpath=copy_core, strip_all_python=True)
    with _COMMON.temp_dir("cw21b-pycache-") as prefix:
        done = subprocess.run([sys.executable, *interpreter_flags(pycache_prefix=prefix),
                               "-m", "unittest", "-v", *tests],
                              capture_output=True, text=True, encoding="utf-8", errors="strict",
                              timeout=RUN_TIMEOUT_S, env=env, cwd=str(copy_core), check=False)
    return done.returncode, done.stdout, _COMMON.strip_ansi(done.stderr)


def _stage_ports_overlay(copy_core: pathlib.Path) -> None:
    _COMMON.write_pkg_overlay(copy_core / "recursion_core", CORE / "recursion_core")
    _COMMON.write_pkg_overlay(copy_core / "recursion_core" / "daemon", CORE / "recursion_core" / "daemon")
    shutil.copy2(CORE / PORTS, copy_core / PORTS)


def run_one(copy_core: pathlib.Path, mutant: tuple) -> tuple[str, str]:
    ident, relative, old, new, tests, _ = mutant
    tests = (tests,) if isinstance(tests, str) else tuple(tests)
    target = copy_core / relative
    original = target.read_bytes()
    try:
        target.write_bytes(mutate(original.decode("utf-8"), old, new).encode("utf-8"))
        for cache in target.parent.glob("__pycache__"):
            _COMMON.rmtree_safe(cache)
        returncode, stdout, report = run_tests(copy_core, tests)
    finally:
        target.write_bytes(original)
    if target.read_bytes() != original:
        raise SystemExit(f"{TAG}: {ident}: the copy of {relative} was not restored")
    if stdout:
        return "INVALID", "unexpected stdout"
    return classify(returncode, report, tests)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog=SELF.name, add_help=False, allow_abbrev=False)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--jobs", "-j", type=int, default=None)
    try:
        args = parser.parse_args(argv)
        jobs = _COMMON.parse_jobs_or_error(parser, args.jobs)
    except SystemExit:
        print(f"usage: {SELF.name} [--self-test] [--jobs N]")
        return 2
    problems = self_test()
    for problem in problems:
        print(f"{TAG} SELF-TEST FAIL: {problem}")
    print(f"{TAG} classifier self-test: {'PASS' if not problems else 'FAIL'}")
    if args.self_test:
        return 0 if not problems else 1
    if problems:
        return 1
    before = tree_digest()
    for mutant in (CONTROL, *MUTANTS):  # every line is checked before anything runs
        mutate((CORE / mutant[1]).read_bytes().decode("utf-8"), mutant[2], mutant[3])
    print(f"{TAG} interpreter: {sys.version.split()[0]} {' '.join(interpreter_flags())}")

    def _exec_mutant(idx: int, mutant: tuple) -> tuple:
        with _COMMON.temp_dir(f"cw21b-m{idx}-") as scratch:
            copy_core = scratch / "core"
            _stage_ports_overlay(copy_core)
            verdict, reason = run_one(copy_core, mutant)
            return mutant, verdict, reason

    ordered = _COMMON.run_parallel_ordered((CONTROL, *MUTANTS), _exec_mutant, jobs=jobs)
    results = {}
    for mutant, verdict, reason in ordered:
        results[mutant[0]] = verdict
        target = f"all {len(CONTROL[4])} named tests" if mutant is CONTROL else mutant[4].rsplit(".", 1)[1]
        print(f"{mutant[0]:<10} {verdict:<9} {mutant[5]} -> {target}: {reason}")
    after = tree_digest()
    killed = sum(1 for mutant in MUTANTS if results.get(mutant[0]) == "KILLED")
    control_ok = results.get(CONTROL[0]) == "SURVIVED"
    print(f"{CONTROL[0]} {'SURVIVED / OK' if control_ok else 'NOT SURVIVED: ' + str(results.get(CONTROL[0]))}")
    print(f"{TAG} killed {killed}/{len(MUTANTS)}")
    print(f"{TAG} live tree byte-identical: {'yes' if before == after else 'NO'} (sha256 {after[:16]})")
    ok = control_ok and killed == len(MUTANTS) and before == after
    print(f"{TAG} PASS" if ok else f"{TAG} FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
