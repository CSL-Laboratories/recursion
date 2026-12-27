#!/usr/bin/env python3
"""Check C for PR-W4.1 (CW41): physical one-line mutants of the competition runner and the scorecard.

Each mutant replaces exactly one line of one file under ``eval/`` and names the one test that must kill it.
``CW41-M0`` is the control: a behaviour-preserving rewrite of one line, which every named test must let pass
(SURVIVED / OK). Run from the repository root:

    python -X utf8 -B tools/check_c_w4_1_eval.py
    python -X utf8 -B -X gil=0 tools/check_c_w4_1_eval.py      (a free-threaded 3.14t)

How a mutant is run:

* ``eval/`` is copied once into a temporary folder; every mutant is written there, never in this tree. The
  live tree is hashed (SHA-256 of every file under ``eval/`` and of this file) before and after, and the
  check fails if one byte differs.
* The original line must appear exactly once in its file; the mutated file must differ from it.
* The named test runs in a fresh interpreter (``-B -W error::ResourceWarning``, ``-X gil=0`` when this one
  runs with the GIL off) with the copy as its only added path and its working folder.

How a run is read (the complete report, failures by their traceback):

* stdout must be empty; the report (stderr) must be complete: one progress row per test, a ``Ran N tests``
  line with N equal to the rows, and a final ``OK`` or ``FAILED (failures=N)`` line;
* every traceback frame is a strict ``File "...", line N, in name`` line, and the exception is
  ``AssertionError``; the rows marked FAIL and the FAIL blocks name the same tests, N of them;
* KILLED: the run failed that way and the named test is among the failures;
* SURVIVED: the run passed, with every named test reported ``ok``;
* anything else (an ``ERROR`` block, a crash, an incomplete report, another exception, stray stdout) is
  INVALID: a mutant that breaks the import or raises is not a mutant that a test caught.

The classifier is self-tested on well-formed and malformed reports before any mutant runs. The check passes
when M0 SURVIVED, all twelve of M1..M12 are KILLED, and the live tree is unchanged. Provider-free and
deterministic; nothing here touches a network.
"""
from __future__ import annotations

import hashlib
import os
import pathlib
import re
import shutil
import sys
import sysconfig
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
EVAL = ROOT / "eval"
SELF = pathlib.Path(__file__).resolve()
RUN_TIMEOUT_S = 600

T_RUN = "eval.tests.tests_competition_runner.CompetitionTests."
T_CARD = "eval.tests.tests_scorecard_bundle.ScorecardTests."
RECEIPT = "competition/receipt.py"
SUPERVISOR = "competition/supervisor.py"
ATTRIBUTION = "competition/attribution.py"
STATS = "scorecard/stats.py"
REGISTER = "scorecard/register.py"
VERIFY = "scorecard/verify_bundle.py"

# (id, file under eval/, the original line, its replacement, the test that must kill it, what the cut does)
MUTANTS = (
    ("CW41-M1", RECEIPT, "    return 1 - Fraction(math.comb(n - c, k), math.comb(n, k))",
     "    return 1 - Fraction(math.comb(c, k), math.comb(n, k))",
     T_RUN + "tests_competition_passk_unbiased", "pass-at-k numerator counts passes"),
    ("CW41-M2", RECEIPT, "    return ordered[rank - 1]",
     '    return __import__("statistics").quantiles(ordered, n=100, method="inclusive")[pct - 1]',
     T_RUN + "tests_competition_nearest_rank_p99", "p99 interpolates instead of nearest rank"),
    ("CW41-M3", SUPERVISOR, '    workdir = Path(tempfile.mkdtemp(prefix="attempt-", dir=scratch))',
     "    workdir = Path(scratch)",
     T_RUN + "tests_competition_workdir_isolation", "reuse one workdir across attempts"),
    ("CW41-M4", SUPERVISOR, "    fields = (task.recipe_digest, task.id, task.suite, str(attempt_index), replay_kind)",
     "    fields = (task.id, task.suite, str(attempt_index), replay_kind)",
     T_RUN + "tests_competition_seed_derivation", "seed omits the task digest"),
    ("CW41-M5", SUPERVISOR, "        for turn in range(task.turns):", "        for turn in range(task.turns + 1):",
     T_RUN + "tests_competition_turn_cap", "turn cap off by one"),
    ("CW41-M6", SUPERVISOR, "        passed = bool(grader.grade(task, snapshot))", "        passed = claim is True",
     T_RUN + "tests_competition_verdict_file_tamper", "grade from an agent-writable verdict file"),
    ("CW41-M7", ATTRIBUTION, '    control = run_replay("control")', "    control = primary_passed",
     T_RUN + "tests_competition_labels", "skip the unmodified same-seed replay"),
    ("CW41-M8", STATS, "    discordant = [(a, b) for a, b in pairs if a != b]", "    discordant = list(pairs)",
     T_CARD + "tests_scorecard_mcnemar_hand_values", "McNemar includes concordant pairs"),
    ("CW41-M9", STATS, "            total += ia[i] - ib[i]", "            total += ia[i] - ib[stream.below(n)]",
     T_CARD + "tests_scorecard_bootstrap_paired", "bootstrap resamples unpaired"),
    ("CW41-M10", REGISTER, "    missing = sorted(planned - present)", "    missing = []",
     T_CARD + "tests_scorecard_missing_primary_refused", "audit accepts a missing primary"),
    ("CW41-M11", VERIFY, "        if entries[name] != replayed[name]:", "        if False:",
     T_CARD + "tests_scorecard_table_edit_detected", "verifier skips the replay comparison"),
    ("CW41-M12", VERIFY, '        raise VerifyError("manifest_unsigned")', "        return",
     T_CARD + "tests_scorecard_signature_bypass_refused", "verifier accepts an unsigned final manifest"),
)
# The control: the same value written another way, run against every test the mutants name.
CONTROL = ("CW41-M0", RECEIPT, '    total = sum(receipt["cost_micros"] for receipt in receipts)',
           '    total = sum([receipt["cost_micros"] for receipt in receipts])',
           tuple(mutant[4] for mutant in MUTANTS), "behaviour-preserving rewrite (NOOP)")

_SEPARATOR = "=" * 70
_DASH = "-" * 70
_SKIP = ("__pycache__", "results", "artifacts")


def tree_digest() -> str:
    """SHA-256 over every file under eval/ (caches left out) and this file: names and bytes."""
    digest = hashlib.sha256()
    files = sorted(path for path in EVAL.rglob("*") if path.is_file() and "__pycache__" not in path.parts)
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
        raise SystemExit(f"CW41 CONFIG ERROR: expected the line exactly once, found {len(hits)}: {old!r}")
    lines[hits[0]] = new + ("\r" if lines[hits[0]].endswith("\r") else "")
    mutated = "\n".join(lines)
    if mutated == text:
        raise SystemExit(f"CW41 CONFIG ERROR: the mutant changes nothing: {old!r}")
    return mutated


_FORBIDDEN = ("Traceback (most recent call last):", "During handling of the above exception",
              "The above exception was the direct cause", "ExceptionGroup", "BaseExceptionGroup")
_EXC_NAME = re.compile(r"\s*(?:[\w.]+(?:Error|Exception|Warning)|KeyboardInterrupt|SystemExit|GeneratorExit)(?::|$)")


def classify(returncode: int, stdout: str, report: str, tests: tuple) -> tuple:
    """Consume the complete verbose unittest grammar; anything unknown is INVALID (fails closed)."""
    invalid = ("INVALID", f"unrecognized or inconsistent report (exit {returncode})")
    if stdout != "":
        return ("INVALID", "unexpected stdout")
    for line in report.splitlines():
        if any(word in line for word in _FORBIDDEN) and line != _FORBIDDEN[0]:
            return invalid
        if _EXC_NAME.match(line) and not (line.startswith("AssertionError:") or line == "AssertionError"):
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
    while True:
        row = take(r"(test\w+) \(([\w.]+)\) \.\.\. (ok|FAIL|)")
        if row is None:
            break
        name, ident, outcome = row.groups()
        if ident in outcomes or ident.rsplit(".", 1)[-1] != name:
            return invalid
        outcomes[ident] = outcome or "FAIL"
        subtests = 0
        while take(r"  (test\w+) \(([\w.]+)\) \(.*\) \.\.\. FAIL") is not None:
            if outcome or lines[pos - 1].split()[0] != name:
                return invalid
            subtests += 1
        if not outcome and not subtests:
            return invalid
    if not outcomes or not take(""):
        return invalid
    failures = []
    while take(_SEPARATOR):
        head = take(r"FAIL: (test\w+) \(([\w.]+)\)(?: \(.*\))?")
        if head is None or not take(_DASH) or not take(r"Traceback \(most recent call last\):"):
            return invalid
        name, ident = head.groups()
        if ident not in outcomes or ident.rsplit(".", 1)[-1] != name or outcomes[ident] != "FAIL":
            return invalid
        frames = 0
        while take(r'  File "[^"\n]+", line [1-9][0-9]*, in [\w<>.]+'):
            frames += 1
            while take(r" {4,}\S.*"):  # the source line; 3.14 may show a multiline expression
                take(r"    [ ~^]*[~^][ ~^]*")  # the expression's location marks
        if not frames or not take(r"AssertionError(?:: .*)?"):
            return invalid
        while pos < len(lines) and lines[pos] not in (_SEPARATOR, _DASH):
            if take("") or take(r"[-+? ] .*|[-+?]") or take(r" : .*"):  # diff lines; a test's own message
                continue
            if take(r"(?:First|Second) (?:list|tuple) contains [0-9]+ additional elements?\.") or take(
                    r"Diff is [0-9]+ characters long\. Set self\.maxDiff to None to see it\."):
                continue
            differing = take(r"First differing element [0-9]+:")
            extra = None if differing else take(r"(?:First|Second) extra element [0-9]+:")
            if differing or extra:
                for _ in range(2 if differing else 1):
                    if not take(r"\S.*"):
                        return invalid
                continue
            if take(r"Items in the (?:first|second) set but not the (?:first|second):"):
                while take(r"(?!Items in the )['\"\[({0-9a-zA-Z-].*"):  # the set's items, one per line
                    pass
                continue
            return invalid
        if lines[pos - 1] != "":
            return invalid
        failures.append(ident)
    if not take(_DASH):
        return invalid
    ran = take(r"Ran ([1-9][0-9]*) tests? in [0-9]+(?:\.[0-9]+)?s")
    if ran is None or int(ran[1]) != len(outcomes) or not take(""):
        return invalid
    final = take(r"OK|FAILED \(failures=([1-9][0-9]*)\)")
    if final is None or lines[pos:] != [""] or set(tests) != set(outcomes):
        return invalid
    failed_rows = {ident for ident, status in outcomes.items() if status == "FAIL"}
    if returncode == 0 and final[0] == "OK" and not failures and not failed_rows:
        return "SURVIVED", "OK"
    if (returncode == 1 and final[1] is not None and int(final[1]) == len(failures) == len(set(failures))
            and failed_rows == set(failures) and any(name in tests for name in failures)):
        return "KILLED", f"{final[0]}, AssertionError"
    return invalid


def _report(rows, blocks, final, ran=None) -> str:
    text = "".join(f"{name} ({ident}) ... {status}\n" for name, ident, status in rows) + "\n"
    for ident, body in blocks:
        text += f"{_SEPARATOR}\nFAIL: {ident.rsplit('.', 1)[1]} ({ident})\n{_DASH}\n{body}\n"
    return text + f"{_DASH}\nRan {len(rows) if ran is None else ran} tests in 0.010s\n\n{final}\n"


def self_test() -> list:
    """The classifier on well-formed and malformed reports; returns the cases it got wrong."""
    a, b = "eval.tests.m.C.tests_a", "eval.tests.m.C.tests_b"
    frame = ('Traceback (most recent call last):\n  File "x.py", line 3, in tests_a\n    self.assertEqual(1, 2)\n'
             "    ~~~~^^^\n")
    good_fail = frame + "AssertionError: 1 != 2\n- harness_tool\n+ env_flakiness\n"
    ok_rows = [("tests_a", a, "ok"), ("tests_b", b, "ok")]
    fail_rows = [("tests_a", a, "FAIL"), ("tests_b", b, "ok")]
    cases = [
        ("survived", 0, "", _report(ok_rows, [], "OK"), (a, b), "SURVIVED"),
        ("killed", 1, "", _report(fail_rows, [(a, good_fail)], "FAILED (failures=1)"), (a, b), "KILLED"),
        ("stdout", 0, "noise\n", _report(ok_rows, [], "OK"), (a, b), "INVALID"),
        ("error block", 1, "", _report(fail_rows, [(a, good_fail)], "FAILED (failures=1)").replace("FAIL: ", "ERROR: "),
         (a,), "INVALID"),
        ("other exception", 1, "", _report(fail_rows, [(a, frame + "KeyError: 'x'\n")], "FAILED (failures=1)"),
         (a,), "INVALID"),
        ("bad frame", 1, "", _report(fail_rows, [(a, good_fail.replace("line 3", "line x"))], "FAILED (failures=1)"),
         (a,), "INVALID"),
        ("no frame", 1, "", _report(fail_rows, [(a, "Traceback (most recent call last):\nAssertionError\n")],
                                    "FAILED (failures=1)"), (a,), "INVALID"),
        ("count mismatch", 1, "", _report(fail_rows, [(a, good_fail)], "FAILED (failures=2)"), (a,), "INVALID"),
        ("ran mismatch", 0, "", _report(ok_rows, [], "OK", ran=3), (a, b), "INVALID"),
        ("row without block", 1, "", _report([("tests_a", a, "FAIL"), ("tests_b", b, "FAIL")], [(a, good_fail)],
                                              "FAILED (failures=1)"), (a,), "INVALID"),
        ("incomplete", 0, "", _report(ok_rows, [], "OK").rsplit("Ran", 1)[0], (a, b), "INVALID"),
        ("named test absent", 0, "", _report(ok_rows, [], "OK"), ("eval.tests.m.C.tests_z",), "INVALID"),
        ("chained", 1, "", _report(fail_rows, [(a, good_fail + "\nDuring handling of the above exception, x\n")],
                                   "FAILED (failures=1)"), (a,), "INVALID"),
        ("exit code", 0, "", _report(fail_rows, [(a, good_fail)], "FAILED (failures=1)"), (a,), "INVALID"),
        ("trailing", 0, "", _report(ok_rows, [], "OK") + "extra\n", (a, b), "INVALID"),
    ]
    return [name for name, code, out, report, tests, want in cases if classify(code, out, report, tests)[0] != want]


def interpreter_flags() -> list:
    flags = ["-B", "-X", "utf8", "-W", "error::ResourceWarning"]
    if sysconfig.get_config_var("Py_GIL_DISABLED") and hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled():
        flags += ["-X", "gil=0"]
    return flags


def run_tests(copy_root: pathlib.Path, tests: tuple) -> tuple:
    import subprocess  # only the runner starts children

    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env.update(PYTHONPATH=str(copy_root), PYTHONIOENCODING="utf-8", PYTHON_COLORS="0", NO_COLOR="1")
    done = subprocess.run([sys.executable, *interpreter_flags(), "-m", "unittest", "-v", *tests],
                          capture_output=True, text=True, encoding="utf-8", errors="strict",
                          timeout=RUN_TIMEOUT_S, env=env, cwd=str(copy_root), check=False)
    return done.returncode, done.stdout, done.stderr


def run_one(copy_root: pathlib.Path, mutant: tuple) -> tuple:
    ident, relative, old, new, tests, _ = mutant
    tests = (tests,) if isinstance(tests, str) else tuple(tests)
    target = copy_root / "eval" / relative
    original = target.read_bytes()
    try:
        target.write_bytes(mutate(original.decode("utf-8"), old, new).encode("utf-8"))
        for cache in (copy_root / "eval").rglob("__pycache__"):
            shutil.rmtree(cache, ignore_errors=True)
        returncode, stdout, report = run_tests(copy_root, tests)
    finally:
        target.write_bytes(original)
    if target.read_bytes() != original:
        raise SystemExit(f"CW41: {ident}: the copy of {relative} was not restored")
    verdict, reason = classify(returncode, stdout, report, tests)
    expected = "SURVIVED" if ident == CONTROL[0] else "KILLED"
    if verdict != expected:
        print(f"{ident}: expected {expected}, got {verdict}, returncode={returncode}\n"
              f"--- stdout tail ---\n{stdout[-1000:]}\n--- report tail ---\n{report[-4000:]}", file=sys.stderr)
    return verdict, reason


def main() -> int:
    wrong = self_test()
    print(f"CW41 classifier self-test: {'ok' if not wrong else 'WRONG on ' + ', '.join(wrong)}")
    if wrong:
        return 1
    before = tree_digest()
    for mutant in (CONTROL, *MUTANTS):  # every line is checked before anything runs
        mutate((EVAL / mutant[1]).read_bytes().decode("utf-8"), mutant[2], mutant[3])
    print(f"CW41 interpreter: {sys.version.split()[0]} {' '.join(interpreter_flags())}")
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="cw41-"))
    results = {}
    try:
        copy_root = scratch / "tree"
        shutil.copytree(EVAL, copy_root / "eval", ignore=shutil.ignore_patterns(*_SKIP, "*.pyc"))
        for mutant in (CONTROL, *MUTANTS):
            verdict, reason = run_one(copy_root, mutant)
            results[mutant[0]] = verdict
            target = "all twelve named tests" if mutant is CONTROL else mutant[4].rsplit(".", 1)[1]
            print(f"{mutant[0]:<9} {verdict:<9} {mutant[5]} -> {target}: {reason}")
    finally:
        shutil.rmtree(scratch)
    after = tree_digest()
    killed = sum(1 for mutant in MUTANTS if results.get(mutant[0]) == "KILLED")
    control_ok = results.get(CONTROL[0]) == "SURVIVED"
    print(f"CW41-M0 {'SURVIVED / OK' if control_ok else 'NOT SURVIVED: ' + str(results.get(CONTROL[0]))}")
    print(f"CW41 killed {killed}/{len(MUTANTS)}")
    print(f"CW41 live tree byte-identical: {'yes' if before == after else 'NO'} (sha256 {after[:16]})")
    ok = control_ok and killed == len(MUTANTS) and before == after
    print("CW41 PASS" if ok else "CW41 FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
