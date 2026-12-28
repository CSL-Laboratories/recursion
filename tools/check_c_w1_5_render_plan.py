#!/usr/bin/env python3
"""Check C for the S1 desktop render-plan compiler (CW15): physical one-line mutants.

Each mutant replaces exactly one line of ``core/recursion_core/gui/surface_render_plan.py`` with
another and names the one test that must kill it. ``CW15-M0`` is the control: a behaviour-preserving
rewrite of one line, which every named test must let pass (SURVIVED / OK). Run from the repository
root:

    python -X utf8 -B tools/check_c_w1_5_render_plan.py
    python -X utf8 -B -X gil=0 tools/check_c_w1_5_render_plan.py      (a free-threaded 3.14t)
    python -X utf8 -B tools/check_c_w1_5_render_plan.py --self-test    (the classifier only)

How a mutant is run:

* each mutant runs in its own lightweight temporary overlay of ``core/``; every mutant is written there,
  never in this tree. The live tree (every file under ``core/`` and this file) is hashed before and after,
  and the check fails if one byte differs.
* The original line must appear exactly once in the file; the mutated file must differ from it.
* The named test runs in a fresh interpreter (``-B -X pycache_prefix=<fresh> -W error::ResourceWarning``,
  ``-X gil=0/1`` matching this interpreter's GIL state) with the overlay's ``core/`` as its only added path.

How a run is read (the complete verbose unittest report, failures by their traceback):

* the report must be complete: one row per test, a ``Ran N tests`` line that matches, and a final
  ``OK`` or ``FAILED (failures=N)`` line;
* KILLED: the run failed, every failure block is a ``FAIL`` (no ``ERROR``), each block ends in one
  ``AssertionError`` line, and the named test is among them;
* SURVIVED: the run passed, every test reported ``ok``;
* anything else (an ``ERROR`` row, another exception, a crash, an incomplete report) is INVALID: a
  mutant that breaks the import or raises is not a mutant that a test caught.

The check passes when the classifier self-test passes, M0 SURVIVED, all twelve of M1..M12 are KILLED
and the live tree is unchanged. Provider-free and deterministic; nothing here touches a network.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util as _ilu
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
RUN_TIMEOUT_S = 600

PLAN = "recursion_core/gui/surface_render_plan.py"
T = "recursion_core.gui.tests.test_surface_render_plan.SurfaceRenderPlanTests."
T_ALL5 = T + "test_compile_all_five_live_archetypes_both_targets"
T_CLAMP = T + "test_scissor_rects_strictly_clamped_to_viewport"
T_LAYER = T + "test_painter_layer_order_strict"
T_DAMAGE = T + "test_damage_patch_coalesces_to_8_and_matches_full_repaint"
T_STOP = T + "test_stop_epoch_dominance_and_full_repaint"
T_SAN = T + "test_sanitizes_control_and_rejects_unadmitted_docs"
T_BOUNDS = T + "test_plan_bounds_and_wire_roundtrip"
T_THREADS = T + "test_16_threads_deterministic_digest_314t"

# (id, the original line, its replacement, the test that must kill it, what the cut does)
MUTANTS = (
    ("CW15-M1", "        snapshot = admit_document(doc)", "        snapshot = doc",
     T_SAN, "skip admit_document"),
    ("CW15-M2", "    if type(target) is not str or target not in TARGETS:", "    if type(target) is not str:",
     T_SAN, "allow an unknown target"),
    ("CW15-M3", "    return _clamp(rect, region)", "    return list(rect)",
     T_CLAMP, "skip scissor clamping"),
    ("CW15-M4", "    commands = sorted(out.commands, key=_paint_key)",
     "    commands = sorted(out.commands, key=_paint_key, reverse=True)",
     T_LAYER, "invert painter layer order"),
    ("CW15-M5", "    while len(rects) > max_regions:", "    while len(rects) > MAX_PLAN_BYTES:",
     T_DAMAGE, "allow more than 8 damage regions"),
    ("CW15-M6",
     "    if (prev.viewport.width, prev.viewport.height) != (curr.viewport.width, curr.viewport.height):",
     "    if False:",
     T_DAMAGE, "skip the full repaint on a viewport change"),
    ("CW15-M7", "    if prev.stop_epoch != curr.stop_epoch:", "    if False:",
     T_STOP, "skip the full repaint on a stop_epoch bump"),
    ("CW15-M8", "    if live:", "    if False:",
     T_STOP, "skip the STOPPED refusal"),
    ("CW15-M9", "    text = sanitize(value)", "    text = value",
     T_SAN, "skip the sanitize escape strip"),
    ("CW15-M10", "        if len(self.commands) >= MAX_DRAW_COMMANDS:", "        if False:",
     T_BOUNDS, "drop the MAX_DRAW_COMMANDS check"),
    ("CW15-M11", "    if digest != _digest_of(body):", "    if False:",
     T_BOUNDS, "skip plan_digest verification on decode"),
    ("CW15-M12", "    if len(out) != len(pairs):", "    if False:",
     T_BOUNDS, "allow duplicate keys on decode"),
)
# The control: the same value written another way, run against every test the mutants name.
CONTROL = ("CW15-M0", "LAYER_ORDER = {name: index for index, name in enumerate(LAYERS)}",
           "LAYER_ORDER = dict((name, index) for index, name in enumerate(LAYERS))",
           (T_ALL5, T_CLAMP, T_LAYER, T_DAMAGE, T_STOP, T_SAN, T_BOUNDS, T_THREADS),
           "behaviour-preserving rewrite (NOOP)")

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

    A checkout may end lines with CRLF (``core.autocrlf``): a line is compared without its CR and keeps it.
    """
    lines = text.split("\n")
    hits = [index for index, line in enumerate(lines) if line.removesuffix("\r") == old]
    if len(hits) != 1:
        raise SystemExit(f"CW15 CONFIG ERROR: expected the line exactly once, found {len(hits)}: {old!r}")
    lines[hits[0]] = new + ("\r" if lines[hits[0]].endswith("\r") else "")
    mutated = "\n".join(lines)
    if mutated == text:
        raise SystemExit(f"CW15 CONFIG ERROR: the mutant changes nothing: {old!r}")
    return mutated


def classify(returncode: int, report: str, tests: tuple) -> tuple:
    """Read the complete verbose unittest report; anything outside its grammar is INVALID."""
    report = _COMMON.strip_ansi(report)
    invalid = ("INVALID", f"unrecognized or inconsistent report (exit {returncode})")
    chained = ("During handling of the above exception", "The above exception was the direct cause",
               "ExceptionGroup")
    for line in report.splitlines():
        if any(word in line for word in chained):
            return invalid
        if ("Error: " in line or "Exception: " in line) and not line.startswith("AssertionError: "):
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
        row = take(r"(test\w+) \(([\w.]+)\) \.\.\. (ok|FAIL)")
        if row is None:
            break
        name, ident, outcome = row.groups()
        if ident in outcomes or ident.rsplit(".", 1)[-1] != name:
            return invalid
        outcomes[ident] = outcome
    if not outcomes or not take(""):
        return invalid
    failures = []
    while take(_SEPARATOR):
        head = take(r"FAIL: (test\w+) \(([\w.]+)\)")
        if head is None or not take(_DASH) or not take(r"Traceback \(most recent call last\):"):
            return invalid
        name, ident = head.groups()
        if (ident in failures or ident not in outcomes or outcomes[ident] != "FAIL"
                or ident.rsplit(".", 1)[-1] != name):
            return invalid
        frames = 0
        while take(r'  File "[^"\n]+", line [0-9]+, in [\w<>]+'):
            frames += 1
            while take(r"    +\S.*"):  # a source line; 3.13+ can show a multiline expression
                take(r"    [ ~^]+")  # its location marks, not another exception
        if not frames or not take(r"AssertionError(?:: [^\n]*)?") or not take(""):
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
            and len(failures) == sum(status == "FAIL" for status in outcomes.values())
            and any(name in tests for name in failures)
            and {name for name, status in outcomes.items() if status == "FAIL"} == set(failures)):
        return "KILLED", f"{final[0]}, AssertionError"
    return invalid


def _report(rows, blocks, ran, final):
    out = [*rows, ""]
    for ident, last in blocks:
        name = ident.rsplit(".", 1)[-1]
        out += [_SEPARATOR, f"FAIL: {name} ({ident})", _DASH, "Traceback (most recent call last):",
                '  File "x.py", line 3, in ' + name, "    self.assertTrue(False)", last, ""]
    return "\n".join([*out, _DASH, f"Ran {ran} test{'s' if ran != 1 else ''} in 0.012s", "", final, ""])


def self_test() -> bool:
    """The classifier and the line cutter on known reports; True when every case reads as expected."""
    ident = T_STOP
    name = ident.rsplit(".", 1)[-1]
    ok_row, fail_row = f"{name} ({ident}) ... ok", f"{name} ({ident}) ... FAIL"
    cases = (
        ("survived", 0, _report([ok_row], [], 1, "OK"), "SURVIVED"),
        ("killed", 1, _report([fail_row], [(ident, "AssertionError: False is not true")], 1,
                              "FAILED (failures=1)"), "KILLED"),
        ("bare assertion", 1, _report([fail_row], [(ident, "AssertionError")], 1, "FAILED (failures=1)"),
         "KILLED"),
        ("duplicate failure blocks", 1,
         _report([fail_row], [(ident, "AssertionError: x")] * 2, 1, "FAILED (failures=2)"), "INVALID"),
        ("missing failure block", 1, _report([fail_row], [], 1, "FAILED (failures=1)"), "INVALID"),
        ("other exception", 1, _report([fail_row], [(ident, "KeyError: 'x'")], 1, "FAILED (failures=1)"),
         "INVALID"),
        ("error row", 1, _report([f"{name} ({ident}) ... ERROR"], [], 1, "FAILED (errors=1)"), "INVALID"),
        ("wrong count", 0, _report([ok_row], [], 2, "OK"), "INVALID"),
        ("exit mismatch", 0, _report([fail_row], [(ident, "AssertionError: x")], 1, "FAILED (failures=1)"),
         "INVALID"),
        ("incomplete", 1, "\n".join([fail_row, "", _SEPARATOR, f"FAIL: {name} ({ident})"]), "INVALID"),
        ("chained", 1, _report([fail_row], [(ident, "AssertionError: During handling of the above exception")],
                               1, "FAILED (failures=1)"), "INVALID"),
        ("empty", 1, "", "INVALID"),
    )
    good = True
    for label, code, report, expected in cases:
        verdict = classify(code, report, (ident,))[0]
        if verdict != expected:
            print(f"CW15 self-test {label}: {verdict}, expected {expected}")
            good = False
    other = T_SAN
    if classify(1, _report([fail_row], [(ident, "AssertionError: x")], 1, "FAILED (failures=1)"),
                (other,))[0] != "INVALID":
        print("CW15 self-test: a report for another test read as a verdict")
        good = False
    for text, line in (("a\nb\n", "c"), ("a\na\n", "a")):
        try:
            mutate(text, line, "z")
        except SystemExit:
            continue
        print(f"CW15 self-test: mutate accepted {line!r} in {text!r}")
        good = False
    if mutate("a\r\nb\r\n", "b", "c") != "a\r\nc\r\n":
        print("CW15 self-test: mutate lost a CR")
        good = False
    print(f"CW15 self-test {'OK' if good else 'FAILED'}")
    return good


def interpreter_flags(*, pycache_prefix: str | pathlib.Path | None = None) -> list:
    return _COMMON.interpreter_flags(pycache_prefix=pycache_prefix)


def run_tests(copy_core: pathlib.Path, tests: tuple) -> tuple:
    import subprocess  # only the runner starts children

    env = _COMMON.child_env(pythonpath=copy_core, strip_all_python=True)
    with _COMMON.temp_dir("cw15-pycache-") as prefix:
        done = subprocess.run([sys.executable, *interpreter_flags(pycache_prefix=prefix),
                               "-m", "unittest", "-v", *tests],
                              capture_output=True, text=True, encoding="utf-8", errors="strict",
                              timeout=RUN_TIMEOUT_S, env=env, cwd=str(copy_core), check=False)
    return done.returncode, done.stdout, _COMMON.strip_ansi(done.stderr)


def _stage_plan_overlay(copy_core: pathlib.Path) -> None:
    _COMMON.write_pkg_overlay(copy_core / "recursion_core", CORE / "recursion_core")
    _COMMON.write_pkg_overlay(copy_core / "recursion_core" / "gui", CORE / "recursion_core" / "gui")
    shutil.copy2(CORE / PLAN, copy_core / PLAN)


def run_one(copy_core: pathlib.Path, mutant: tuple) -> tuple:
    ident, old, new, tests, _ = mutant
    tests = (tests,) if isinstance(tests, str) else tuple(tests)
    target = copy_core / PLAN
    original = target.read_bytes()
    try:
        target.write_bytes(mutate(original.decode("utf-8"), old, new).encode("utf-8"))
        for cache in target.parent.glob("__pycache__"):
            _COMMON.rmtree_safe(cache)
        returncode, stdout, report = run_tests(copy_core, tests)
    finally:
        target.write_bytes(original)
    if target.read_bytes() != original:
        raise SystemExit(f"CW15: {ident}: the copy of {PLAN} was not restored")
    if stdout:
        return "INVALID", "unexpected stdout"
    return classify(returncode, report, tests)


def main(argv) -> int:
    parser = argparse.ArgumentParser(prog="check_c_w1_5_render_plan.py", add_help=False, allow_abbrev=False)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--jobs", "-j", type=int, default=None)
    try:
        args = parser.parse_args(argv)
        jobs = _COMMON.parse_jobs_or_error(parser, args.jobs)
    except SystemExit:
        print("usage: check_c_w1_5_render_plan.py [--self-test] [--jobs N]")
        return 2
    if not self_test():
        return 1
    if args.self_test:
        return 0
    before = tree_digest()
    source = (CORE / PLAN).read_bytes().decode("utf-8")
    for mutant in (CONTROL, *MUTANTS):  # every line is checked before anything runs
        mutate(source, mutant[1], mutant[2])
    print(f"CW15 interpreter: {sys.version.split()[0]} {' '.join(interpreter_flags())}")

    def _exec_mutant(idx: int, mutant: tuple) -> tuple:
        with _COMMON.temp_dir(f"cw15-m{idx}-") as scratch:
            copy_core = scratch / "core"
            _stage_plan_overlay(copy_core)
            verdict, reason = run_one(copy_core, mutant)
            return mutant, verdict, reason

    ordered = _COMMON.run_parallel_ordered((CONTROL, *MUTANTS), _exec_mutant, jobs=jobs)
    results = {}
    for mutant, verdict, reason in ordered:
        results[mutant[0]] = verdict
        target = "all eight named tests" if mutant is CONTROL else mutant[3].rsplit(".", 1)[1]
        print(f"{mutant[0]:<9} {verdict:<9} {mutant[4]} -> {target}: {reason}")
    after = tree_digest()
    killed = sum(1 for mutant in MUTANTS if results.get(mutant[0]) == "KILLED")
    control_ok = results.get(CONTROL[0]) == "SURVIVED"
    print(f"CW15-M0 {'SURVIVED / OK' if control_ok else 'NOT SURVIVED: ' + str(results.get(CONTROL[0]))}")
    print(f"CW15 killed {killed}/{len(MUTANTS)}")
    print(f"CW15 live tree byte-identical: {'yes' if before == after else 'NO'} (sha256 {after[:16]})")
    ok = control_ok and killed == len(MUTANTS) and before == after
    print("CW15 PASS" if ok else "CW15 FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
