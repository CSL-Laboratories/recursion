#!/usr/bin/env python3
"""Check C for PR-W1.3 (CW13): physical one-line mutants of the resident client and the lean CLI path.

Each mutant replaces exactly one line of one product file with another and names the one test that must
kill it. ``CW13-M0`` is the control: a behaviour-preserving rewrite of one line, which every named test must
let pass (SURVIVED / OK). Run from the repository root:

    python -X utf8 -B tools/check_c_w1_3_rex_cli.py
    python -X utf8 -B -X gil=0 tools/check_c_w1_3_rex_cli.py      (a free-threaded 3.14t)

How a mutant is run:

* ``core/`` is copied once into a temporary folder; every mutant is written there, never in this tree.
  The live tree is hashed (SHA-256 of every file under ``core/`` and of this file) before and after, and
  the check fails if one byte differs.
* The original line must appear exactly once in its file; the mutated file must differ from it.
* The named test runs in a fresh interpreter (``-B -W error::ResourceWarning``, ``-X gil=0`` when this one
  runs with the GIL off) with the copy's ``core/`` as its only added path.

How a run is read (the complete report, failures by their traceback):

* the report must be complete: a ``Ran N tests`` line with N at least 1, and a final ``OK`` or
  ``FAILED (...)`` line;
* KILLED: the run failed, every failure block is a ``FAIL`` (no ``ERROR``), every block's exception is
  ``AssertionError``, and the named test is among them;
* SURVIVED: the run passed, with the named test reported ``ok``;
* anything else (an ``ERROR`` block, a crash, an incomplete report, another exception) is INVALID: a
  mutant that breaks the import or raises is not a mutant that a test caught.

The check passes when M0 SURVIVED, all twelve of M1..M12 are KILLED, and the live tree is unchanged.
Provider-free and deterministic; nothing here touches a network.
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
CORE = ROOT / "core"
SELF = pathlib.Path(__file__).resolve()
RUN_TIMEOUT_S = 300

T_RES = "recursion_core.control.tests.test_resident.ResidentTests."
T_LEAN = "recursion_core.control.tests.test_lean_parity.LeanParityTests."
T_BUDGET = "recursion_core.control.tests.test_cli_import_budget.ImportBudgetTests."
RESIDENT = "recursion_core/control/resident.py"
LEAN = "recursion_core/control/_lean.py"
TUI_INIT = "recursion_core/tui/__init__.py"

# (id, file under core/, the original line, its replacement, the test that must kill it, what the cut does)
MUTANTS = (
    ("CW13-M1", RESIDENT, "        if uid != expected:", "        if uid != uid:",
     T_RES + "test_resident_peer_uid_refused", "accept a peer with a different uid"),
    ("CW13-M2", RESIDENT,
     "                if written == 0 and not reconnected and err.errno in RECONNECT_ERRNOS:",
     "                if not reconnected and err.errno in RECONNECT_ERRNOS:",
     T_RES + "test_resident_no_retry_after_write", "retry after a request byte was written"),
    ("CW13-M3", RESIDENT, "FRAME_LIMIT = MAX_FRAME_BYTES", "FRAME_LIMIT = MAX_FRAME_BYTES * 2",
     T_RES + "test_resident_oversized_frame_refused", "raise the frame limit above MAX_FRAME_BYTES"),
    ("CW13-M4", RESIDENT, "        return current is None or current != self._epoch", "        return False",
     T_RES + "test_resident_stale_epoch_fails_closed", "reuse the connection across daemon epochs"),
    ("CW13-M5", LEAN, '        raise _Unavailable(False, f"connect:{type(err).__name__}") from None',
     '        return {"ok": True, "result": {"code": "ok", "runs": []}}',
     T_LEAN + "test_lean_daemon_down_unavailable", "print a local answer when the daemon is down"),
    ("CW13-M6", LEAN, "import struct", "import struct, argparse",
     T_BUDGET + "test_cli_import_budget", "import argparse in _lean"),
    ("CW13-M7", TUI_INIT, "import sys as _sys", "import sys as _sys, json",
     T_BUDGET + "test_tui_package_import_is_json_free", "import json eagerly in tui/__init__.py"),
    ("CW13-M8", LEAN, "    argv = list(argv)  # a local copy only; nothing of argv outlives this call",
     "    argv = globals().update(_argv=list(argv)) or list(argv)",
     T_LEAN + "test_lean_no_argv_retention", "copy argv into a module global"),
    ("CW13-M9", LEAN,
     'EXIT = {"ok": EXIT_OK, "started": EXIT_OK, "stopped": EXIT_OK, "pending": EXIT_PENDING, '
     '"run_unknown": EXIT_UNKNOWN}',
     'EXIT = {"ok": EXIT_OK, "started": EXIT_OK, "stopped": EXIT_OK, "pending": EXIT_OK, '
     '"run_unknown": EXIT_UNKNOWN}',
     T_LEAN + "test_lean_exit_table", "map pending to exit 0"),
    ("CW13-M10", RESIDENT, "            self._next_id = request_id", "            self._next_id = self._next_id",
     T_RES + "test_resident_16_thread_ids_unique", "never advance the shared request id counter"),
    ("CW13-M11", LEAN, '        message = {"op": "control", "method": method, "params": dict(params)}',
     '        message = {"op": "control", "method": method, "params": dict(params), "env": dict(host.environ)}',
     T_LEAN + "test_lean_frame_has_no_environment", "echo the environment into the frame"),
    ("CW13-M12", LEAN, '_RUN_VERBS = ("status", "stop")', '_RUN_VERBS = ("status", "stop", "start")',
     T_LEAN + "test_lean_only_three_verbs", "dispatch run.start through _lean"),
)
# The control: the same value written another way, run against every test the mutants name.
CONTROL = ("CW13-M0", RESIDENT, "        self.connections += 1", "        self.connections = self.connections + 1",
           tuple(mutant[4] for mutant in MUTANTS), "behaviour-preserving rewrite (NOOP)")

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
        raise SystemExit(f"CW13 CONFIG ERROR: expected the line exactly once, found {len(hits)}: {old!r}")
    lines[hits[0]] = new + ("\r" if lines[hits[0]].endswith("\r") else "")
    mutated = "\n".join(lines)
    if mutated == text:
        raise SystemExit(f"CW13 CONFIG ERROR: the mutant changes nothing: {old!r}")
    return mutated


def classify(returncode: int, report: str, tests: tuple[str, ...]) -> tuple[str, str]:
    """Consume the complete verbose unittest grammar; unknown output fails closed.

    Assertion continuations are limited to unittest's diff rendering. Arbitrary
    exception messages/output are deliberately not evidence of a mutation kill.
    """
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
    while True:
        row = take(r"(test\w+) \(([\w.]+)\) \.\.\. (ok|FAIL|)")
        if row is None:
            break
        name, ident, outcome = row.groups()
        if ident in outcomes or ident.rsplit(".", 1)[-1] != name:
            return invalid
        outcomes[ident] = outcome or "FAIL"
        # unittest prints subtest failures on their own indented rows.
        subtests = 0
        while True:
            sub = take(r"  (test\w+) \(([\w.]+)\) \(.*\) \.\.\. FAIL")
            if sub is None:
                break
            if outcome or sub[1] != name or sub[2] != ident:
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


def interpreter_flags() -> list[str]:
    flags = ["-B", "-X", "utf8", "-W", "error::ResourceWarning"]
    if sysconfig.get_config_var("Py_GIL_DISABLED") and hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled():
        flags += ["-X", "gil=0"]
    return flags


def run_tests(copy_core: pathlib.Path, tests: tuple[str, ...]) -> tuple[int, str, str]:
    import subprocess  # only the runner starts children

    env = {key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}
    env.update(PYTHONPATH=str(copy_core), PYTHONIOENCODING="utf-8", PYTHON_COLORS="0", NO_COLOR="1")
    done = subprocess.run([sys.executable, *interpreter_flags(), "-m", "unittest", "-v", *tests],
                          capture_output=True, text=True, encoding="utf-8", errors="strict",
                          timeout=RUN_TIMEOUT_S, env=env, cwd=str(copy_core), check=False)
    return done.returncode, done.stdout, done.stderr


def run_one(copy_core: pathlib.Path, mutant: tuple) -> tuple[str, str]:
    ident, relative, old, new, tests, _ = mutant
    tests = (tests,) if isinstance(tests, str) else tuple(tests)
    target = copy_core / relative
    original = target.read_bytes()
    try:
        target.write_bytes(mutate(original.decode("utf-8"), old, new).encode("utf-8"))
        for cache in target.parent.glob("__pycache__"):
            shutil.rmtree(cache, ignore_errors=True)
        returncode, stdout, report = run_tests(copy_core, tests)
    finally:
        target.write_bytes(original)
    if target.read_bytes() != original:
        raise SystemExit(f"CW13: {ident}: the copy of {relative} was not restored")
    if stdout:
        return "INVALID", "unexpected stdout"
    return classify(returncode, report, tests)


def main() -> int:
    before = tree_digest()
    for mutant in (CONTROL, *MUTANTS):  # every line is checked before anything runs
        mutate((CORE / mutant[1]).read_bytes().decode("utf-8"), mutant[2], mutant[3])
    print(f"CW13 interpreter: {sys.version.split()[0]} {' '.join(interpreter_flags())}")
    scratch = pathlib.Path(tempfile.mkdtemp(prefix="cw13-"))
    results = {}
    try:
        copy_core = scratch / "core"
        shutil.copytree(CORE, copy_core, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for mutant in (CONTROL, *MUTANTS):
            verdict, reason = run_one(copy_core, mutant)
            results[mutant[0]] = verdict
            target = "all twelve named tests" if mutant is CONTROL else mutant[4].rsplit(".", 1)[1]
            print(f"{mutant[0]:<9} {verdict:<9} {mutant[5]} -> {target}: {reason}")
    finally:
        shutil.rmtree(scratch)
    after = tree_digest()
    killed = sum(1 for mutant in MUTANTS if results.get(mutant[0]) == "KILLED")
    control_ok = results.get(CONTROL[0]) == "SURVIVED"
    print(f"CW13-M0 {'SURVIVED / OK' if control_ok else 'NOT SURVIVED: ' + str(results.get(CONTROL[0]))}")
    print(f"CW13 killed {killed}/{len(MUTANTS)}")
    print(f"CW13 live tree byte-identical: {'yes' if before == after else 'NO'} (sha256 {after[:16]})")
    ok = control_ok and killed == len(MUTANTS) and before == after
    print("CW13 PASS" if ok else "CW13 FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
