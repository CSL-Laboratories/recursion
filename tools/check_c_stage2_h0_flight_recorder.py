#!/usr/bin/env python3
"""Check C for Stage-2 H-0 (causal flight recorder): physical one-line mutants under core/recursion_core/workspace.

Each mutant replaces exactly one unique line in a temporary copy of ``core/recursion_core/workspace/``,
never in the live tree. A child interpreter loads that copy as ``recursion_core.workspace`` (while the
rest of ``recursion_core`` comes from ``core/``), proves every imported ``recursion_core.workspace``
module lives inside the copy, and runs only the mapped test(s). Run from the repository root:

    python -X utf8 -B tools/check_c_stage2_h0_flight_recorder.py
    python -X utf8 -B -X gil=0 tools/check_c_stage2_h0_flight_recorder.py

``CH0-M0`` is a behaviour-preserving one-line control: every mapped test must pass (``SURVIVED / OK``).
``CH0-M1`` to ``CH0-M12`` must each be ``KILLED`` cleanly by an ``AssertionError``: empty stdout,
complete strict unittest stderr ending in its summary, zero errors/skips, and strict ``FAIL`` blocks
with valid ``File "...", line N, in ...`` frames ending in ``AssertionError``. Before and after,
SHA-256 over live ``core/recursion_core/workspace/`` and this script must be byte-identical.
Stdlib only, pure 7-bit ASCII LF, zero network calls.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import sys
import sysconfig
import tempfile
import time
from pathlib import Path

ROOT = Path(os.path.abspath(__file__)).parent.parent
CORE = ROOT / "core"
WORKSPACE = CORE / "recursion_core" / "workspace"
SELF = Path(os.path.abspath(__file__))
TIMEOUT_SECONDS = 300
SEP1 = "=" * 70
SEP2 = "-" * 70

_T = "recursion_core.workspace.tests."
_T_REP = _T + "test_flight_recorder_replay."
_T_P1 = _T + "test_flight_recorder_p1_cures.FlightRecorderP1CureTests."
_T_R2 = _T + "test_flight_recorder_r2_cures.FlightRecorderRound2CureTests."
_T_R5 = _T + "test_flight_recorder_r5_cures.FlightRecorderRound5CureTests."
_T_R8 = _T + "test_flight_recorder_r8_cures.FlightRecorderRound8CureTests."

TESTS = {
    "test_r2_1_atomic_patch_ram": _T_R2 + "test_r2_1_atomic_apply_patch_ram_reservation_leaves_branch_unmutated",
    "test_r21_uncaptured_list_dir": _T_R2 + "test_r21_detached_list_dir_rejects_uncaptured_dirs_and_allows_proven_new_dirs",
    "test_stratified_promotion": _T_REP + "LazyBoundaryAndRecorderTests.test_stratified_promotion_rates_and_determinism",
    "test_lazy_capture_zdr": _T_REP + "LazyBoundaryAndRecorderTests.test_lazy_capture_is_proportional_to_readset_and_writeset",
    "test_r8_5_boundary_tamper": _T_R8 + "test_r8_5_legacy_v1_provenance_boundary_hash_backward_compatible_and_tamper_rejected",
    "test_r5_5_dwpd_boundary": _T_R5 + "test_r5_5_strict_less_than_0_01_dwpd_constructor_boundary",
    "test_r6_3_wal_shm_db_sum": _T_R5 + "test_r6_3_sum_independent_wal_shm_and_db_checkpoint_writes",
    "test_wrong_node_replay": _T_REP + "SplitRubricAndReplayTests.test_wrong_node_deterministic_replay_and_counterfactual_flip",
    "test_r2_4_step_digest_drift": _T_R2 + "test_r2_4_detached_vfs_ls_replay_and_step_output_digest_drift_detection",
    "test_r20_iterator_actions": _T_P1 + "test_r20_iterator_and_generator_actions_preserved_across_replay_and_fixture",
    "test_cot_stripped_rubric": _T_REP + "SplitRubricAndReplayTests.test_cot_stripped_rubric_catches_false_positive_cot_and_scores_triage",
    "test_hooks_strict_register": _T_REP + "SplitRubricAndReplayTests.test_patch_search_list_drain_and_cold_boundary_replay",
}

# (id, description, file under workspace/, exact original line, replacement line, [mapped test keys])
MUTANTS = (
    ("CH0-M0", "control: behaviour-preserving rewrite of DEFAULT_MAX_RAM_BYTES", "_types.py",
     "DEFAULT_MAX_RAM_BYTES = 32 * 1024 * 1024", "DEFAULT_MAX_RAM_BYTES = 33554432", sorted(TESTS)),
    ("CH0-M1", "skip live RAM budget check before branch mutation", "flight_recorder.py",
     "            self._session_key, self.run_id, projected, atomic_budget=track_evicted,",
     "            self._session_key, self.run_id, 0, atomic_budget=track_evicted,", ["test_r2_1_atomic_patch_ram"]),
    ("CH0-M2", "bypass uncaptured partial-workspace list_dir refusal", "flight_recorder.py",
     '                    raise VfsError("uncaptured_listing", f"{canon} listing was not captured in partial boundary")',
     "                    pass", ["test_r21_uncaptured_list_dir"]),
    ("CH0-M3", "promote 100pct of hard passes instead of stratified sampling", "_types.py",
     "            picked = self.sample_bucket(bundle.run_id) < float(self.hard_pass_sample_rate)",
     "            picked = True", ["test_stratified_promotion"]),
    ("CH0-M4", "disable ZDR secret env-key redaction on bundle export", "_persistence.py",
     '        "ambient_boundary": bundle.ambient_boundary.to_dict(redact_env_secrets=redact_env_secrets),',
     '        "ambient_boundary": bundle.ambient_boundary.to_dict(redact_env_secrets=False),',
     ["test_lazy_capture_zdr"]),
    ("CH0-M5", "accept tampered boundary_pre_hash on cold TBW1 load", "_persistence.py",
     '            raise ValueError("boundary_pre_hash_mismatch")', "            pass",
     ["test_r8_5_boundary_tamper"]),
    ("CH0-M6", "allow exact 0.01 DWPD instead of strict < 0.01 wear cap", "_dwpd.py",
     "            or max_ssd_bytes_per_day * 100 >= ssd_capacity_bytes):",
     "            or max_ssd_bytes_per_day * 100 > ssd_capacity_bytes):", ["test_r5_5_dwpd_boundary"]),
    ("CH0-M7", "take max instead of summing WAL, SHM, and DB checkpoint writes", "_dwpd.py",
     "    return wal_written + shm_growth + max(db_growth, backfilled)",
     "    return max(wal_written, shm_growth, db_growth, backfilled)", ["test_r6_3_wal_shm_db_sum"]),
    ("CH0-M8", "skip t0 state hash verification in reset_to_t0", "replay.py",
     "    if restored_hash != expected_hash:", "    if False:", ["test_wrong_node_replay"]),
    ("CH0-M9", "ignore step output digest mismatch in replay drift check", "replay.py",
     "            and orig_step.output_digest == rep_step.output_digest", "            and True",
     ["test_r2_4_step_digest_drift"]),
    ("CH0-M10", "skip iterator materialization before RAM sizing in execute_trajectory", "replay.py",
     "    action_seq = tuple(actions)", "    action_seq = actions", ["test_r20_iterator_actions"]),
    ("CH0-M11", "let persuasive assistant success claim override failed rubric checks", "split_rubric.py",
     "        passed = all(item.passed for item in outcomes)",
     "        passed = all(item.passed for item in outcomes) or bool(_SUCCESS_CLAIM_RE.search(bundle.assistant_claim))",
     ["test_cot_stripped_rubric"]),
    ("CH0-M12", "accept non-hook object in install() instead of raising TypeError", "hooks.py",
     '        raise TypeError("hooks")', "        return service", ["test_hooks_strict_register"]),
)

CHILD = r'''
import importlib.util, os, sys, unittest
copy, wanted = os.path.realpath(sys.argv[1]), sys.argv[2:]
import recursion_core
if "recursion_core.workspace" in sys.modules:
    raise SystemExit("live workspace already loaded")
spec = importlib.util.spec_from_file_location(
    "recursion_core.workspace", os.path.join(copy, "__init__.py"), submodule_search_locations=[copy],
)
module = importlib.util.module_from_spec(spec)
sys.modules["recursion_core.workspace"] = module
spec.loader.exec_module(module)
recursion_core.workspace = module
suite = unittest.TestLoader().loadTestsFromNames(wanted)
def _check_copy():
    for name, mod in list(sys.modules.items()):
        if name == "recursion_core.workspace" or name.startswith("recursion_core.workspace."):
            where = getattr(mod, "__file__", None) or ""
            if not os.path.realpath(where).startswith(copy + os.sep):
                raise SystemExit("not the copy: %s at %s" % (name, where))
_check_copy()
result = unittest.TextTestRunner(stream=sys.stderr, verbosity=0).run(suite)
_check_copy()
sys.exit(0 if result.wasSuccessful() else 1)
'''


class Unclassifiable(Exception):
    """A child run whose report is not a complete, strict unittest report."""


_SUMMARY = re.compile(SEP2 + r"\nRan (\d+) tests? in \d+\.\d+s\n\n(OK|FAILED)"
                      r"(?: \(([a-z ]+=\d+(?:, [a-z ]+=\d+)*)\))?\n\Z")
_HEADER = re.compile(r"(FAIL|ERROR): (test_\w+) \(([\w.]+)\)(?: .*)?\Z")
_FRAME = re.compile(r'  File "[^"\n]+", line [1-9][0-9]*, in [^\n]+')
_CARET = re.compile(r"    [ ~^]*[~^][ ~^]*")
_STR_DIFF = re.compile(r"(?:[-+?] [^\n]*\n|[-+?]\n|  [^\n]*\n)+\n*")
_DIFF = re.compile(r"\nFirst differing element [0-9]+:\n[^\n]+\n[^\n]+\n\n"
                   r"(?:[-+] [^\n]*\n(?:\? [ ^+\-]*\n\n)?)+\n*")
_EXTRA_DIFF = re.compile(r"\nFirst (?:list|tuple) contains [1-9][0-9]* additional elements\.\n"
                         r"First extra element [0-9]+:\n[^\n]+\n\n"
                         r"(?:(?:[-+] [^\n]*\n(?:\? [ ^+\-]*\n\n)?)+|"
                         r"Diff is [1-9][0-9]* characters long\. Set self\.maxDiff to None to see it\.)\n*")
_EXC_LINE = re.compile(r"\s*(?:[\w.]+(?:Error|Exception|Warning)|KeyboardInterrupt|SystemExit|GeneratorExit)(?::|$)")
_FORBIDDEN = ("During handling of the above exception", "The above exception was the direct cause",
              "ExceptionGroup", "BaseExceptionGroup", "Exception Group Traceback")


def classify_report(stdout: str, stderr: str, returncode: int, wanted) -> tuple:
    """Return ``("SURVIVED", n)`` or ``("KILLED", failures)``; raise ``Unclassifiable`` otherwise."""
    if stdout:
        raise Unclassifiable("the child wrote to stdout")
    for marker in _FORBIDDEN:
        if marker in stderr:
            raise Unclassifiable("forbidden traceback marker: %s" % marker)
    found = _SUMMARY.search(stderr)
    if found is None:
        raise Unclassifiable("no unittest summary at the very end of the report")
    ran, verdict, counts_text = int(found.group(1)), found.group(2), found.group(3) or ""
    counts = {}
    for item in filter(None, counts_text.split(", ")):
        key, _, value = item.partition("=")
        if key in counts:
            raise Unclassifiable("duplicate summary counter: %s" % key)
        counts[key] = int(value)
    if ran != len(wanted):
        raise Unclassifiable("the report ran %d tests, not the %d asked for" % (ran, len(wanted)))
    if set(counts) - {"failures", "errors", "skipped"} or counts.get("errors") or counts.get("skipped"):
        raise Unclassifiable("errors, skips, or unknown counts are not a kill: %s" % counts_text)
    body = stderr[:found.start()]
    if verdict == "OK":
        if body or counts or returncode != 0:
            raise Unclassifiable("an OK report with text before it or a nonzero exit")
        return "SURVIVED", ran
    if returncode != 1 or not counts.get("failures") or not body.startswith(SEP1 + "\n"):
        raise Unclassifiable("invalid FAILED report shape or exit %d" % returncode)
    identities, seen = set(wanted), set()
    blocks = body[len(SEP1) + 1:].split("\n" + SEP1 + "\n")
    if len(blocks) != counts["failures"]:
        raise Unclassifiable("%d blocks for %d failures" % (len(blocks), counts["failures"]))
    for block in blocks:
        lines = block.split("\n")
        header = _HEADER.match(lines[0])
        if (header is None or header.group(1) != "FAIL" or header.group(3) not in identities
                or header.group(2) != header.group(3).rsplit(".", 1)[-1] or header.group(3) in seen):
            raise Unclassifiable("block is not a unique FAIL of an asked test: %r" % lines[0][:80])
        seen.add(header.group(3))
        if len(lines) < 5 or lines[1] != SEP2 or lines[2] != "Traceback (most recent call last):":
            raise Unclassifiable("block traceback does not start cleanly")
        index, frames = 3, 0
        while index < len(lines) and _FRAME.fullmatch(lines[index]):
            frames += 1
            index += 1
            while index < len(lines) and lines[index].startswith("    "):
                if not lines[index].strip() or "Traceback" in lines[index] or _CARET.fullmatch(lines[index]):
                    raise Unclassifiable("invalid source line")
                index += 1
                if index < len(lines) and _CARET.fullmatch(lines[index]):
                    index += 1
        if not frames or index >= len(lines):
            raise Unclassifiable("traceback missing frame or exception")
        final = lines[index]
        if final != "AssertionError" and not final.startswith("AssertionError: "):
            raise Unclassifiable("not an assertion: %r" % final[:80])
        tail_lines = lines[index + 1:]
        if any("Traceback" in ln or ln.startswith("  File ") or _FRAME.fullmatch(ln) or _EXC_LINE.match(ln)
               for ln in tail_lines):
            raise Unclassifiable("stray traceback, frame, or exception after assertion")
        tail = "\n".join(tail_lines)
        if tail.strip("\n") and not (_STR_DIFF.fullmatch(tail) or _DIFF.fullmatch(tail) or _EXTRA_DIFF.fullmatch(tail)):
            raise Unclassifiable("trailing text after assertion")
        if lines[-1] != "":
            raise Unclassifiable("unterminated block")
    return "KILLED", counts["failures"]


def _self_check() -> int:
    """Verify the classifier accepts clean kills/OKs and refuses every malformed report."""
    name = "recursion_core.workspace.tests.test_x.X.test_a"
    fail = (SEP1 + "\nFAIL: test_a (" + name + ")\n" + SEP2
            + '\nTraceback (most recent call last):\n  File "t.py", line 1, in test_a\n    self.fail()\n'
            "AssertionError: boom\n\n")
    s_fail = SEP2 + "\nRan 1 test in 0.010s\n\nFAILED (failures=1)\n"
    s_ok = SEP2 + "\nRan 1 test in 0.010s\n\nOK\n"
    good = [
        ("clean fail", "", fail + s_fail, 1, ("KILLED", 1)),
        ("clean ok", "", s_ok, 0, ("SURVIVED", 1)),
        ("str diff", "", fail.replace("AssertionError: boom", "AssertionError: 'PASS' != 'FAIL'\n- PASS\n+ FAIL")
         + s_fail, 1, ("KILLED", 1)),
        ("multiline", "", fail.replace("    self.fail()\n", "    self.fail(\n    ~~~~~~~~~~^\n        )\n        ^\n")
         + s_fail, 1, ("KILLED", 1)),
        ("extra diff", "", fail.replace(
            "AssertionError: boom",
            "AssertionError: Lists differ: ['err'] != []\n\nFirst list contains 1 additional elements.\n"
            "First extra element 0:\n'err'\n\n- ['err']\n+ []",
        ) + s_fail, 1, ("KILLED", 1)),
    ]
    for label, out, err, code, expect in good:
        if classify_report(out, err, code, [name]) != expect:
            raise SystemExit("classifier self-check failed on valid case: %s" % label)
    bad = {
        "invented frame": ("", fail.replace('  File "t.py", line 1, in test_a', "  garbage") + s_fail, 1),
        "trailing exc": ("", fail.replace("AssertionError: boom", "AssertionError: boom\nValueError: stray") + s_fail, 1),
        "wrong class": ("", fail.replace(".X.test_a)", ".Y.test_a)") + s_fail, 1),
        "wrong module": ("", fail.replace(".test_x.X.", ".test_other.X.") + s_fail, 1),
        "whitespace stdout": (" ", fail + s_fail, 1),
        "stdout": ("noise\n", fail + s_fail, 1),
        "trailing text": ("", fail + s_fail + "extra\n", 1),
        "stray traceback": ("", "Traceback (most recent call last):\n" + fail + s_fail, 1),
        "indented traceback": ("", fail.replace("AssertionError: boom\n",
                                                "AssertionError: boom\n  Traceback (most recent call last):\n") + s_fail, 1),
        "spoofed frame": ("", fail.replace("AssertionError: boom\n",
                                           'AssertionError: boom\n  File "f.py", line 9, in fake\n') + s_fail, 1),
        "chaining": ("", fail.replace("AssertionError: boom\n",
                                      "AssertionError: boom\n\nDuring handling of the above exception:\n") + s_fail, 1),
        "exception group": ("", fail.replace("AssertionError: boom", "ExceptionGroup: x") + s_fail, 1),
        "error block": ("", fail.replace("FAIL:", "ERROR:") + SEP2 + "\nRan 1 test in 0.010s\n\nFAILED (errors=1)\n", 1),
        "not assertion": ("", fail.replace("AssertionError: boom", "KeyError: 'x'") + s_fail, 1),
        "duplicate block": ("", fail + fail + SEP2 + "\nRan 1 test in 0.010s\n\nFAILED (failures=2)\n", 1),
        "incomplete": ("", fail + s_fail, 1, [name, name + "2"]),
        "no summary": ("", fail, 1),
        "skipped": ("", SEP2 + "\nRan 1 test in 0.010s\n\nOK (skipped=1)\n", 0),
        "dup fail counter": ("", fail + SEP2 + "\nRan 1 test in 0.010s\n\nFAILED (failures=1, errors=1, errors=0)\n", 1),
        "dup ok counter": ("", SEP2 + "\nRan 1 test in 0.010s\n\nOK (skipped=1, skipped=0)\n", 0),
    }
    for label, case in bad.items():
        wanted = case[3] if len(case) > 3 else [name]
        try:
            classify_report(case[0], case[1], case[2], wanted)
        except Unclassifiable:
            continue
        raise SystemExit("classifier self-check: malformed report was classified: %s" % label)
    return len(good) + len(bad)


def mutate_line(text: str, old: str, new: str, ident: str, rel: str) -> str:
    """Replace exactly one matching line ``old`` with ``new``; refuse missing, duplicate, or no-op cuts."""
    lines = text.split("\n")
    hits = [idx for idx, line in enumerate(lines) if line.removesuffix("\r") == old]
    if len(hits) != 1:
        raise SystemExit("%s: expected 1 match in %s, found %d: %r" % (ident, rel, len(hits), old))
    lines[hits[0]] = new + ("\r" if lines[hits[0]].endswith("\r") else "")
    mutated = "\n".join(lines)
    if mutated == text:
        raise SystemExit("%s: replacement changes nothing in %s" % (ident, rel))
    return mutated


def tree_digest(path: Path) -> str:
    """SHA-256 over every file under ``path`` plus this harness script."""
    digest = hashlib.sha256()
    for dirpath, dirs, files in os.walk(path):
        dirs.sort()
        for name in sorted(files):
            full = Path(dirpath) / name
            digest.update(full.relative_to(path).as_posix().encode("utf-8") + b"\0")
            digest.update(hashlib.sha256(full.read_bytes()).digest())
    digest.update(SELF.relative_to(ROOT).as_posix().encode("utf-8") + b"\0")
    digest.update(hashlib.sha256(SELF.read_bytes()).digest())
    return digest.hexdigest()


def interpreter_flags() -> list[str]:
    gil_off = (sys._xoptions.get("gil") == "0" or (sysconfig.get_config_var("Py_GIL_DISABLED")
               and hasattr(sys, "_is_gil_enabled") and not sys._is_gil_enabled()))
    return ["-B", "-W", "error::ResourceWarning"] + (["-X", "gil=0"] if gil_off else [])


def run_mutant(mutant: tuple, workdir: Path, show: bool = False) -> tuple:
    """Copy workspace into ``workdir``, apply one-line cut, run mapped tests in a child, classify."""
    import subprocess

    ident, _, rel, old, new, tests = mutant
    copy = workdir / ident / "workspace"
    shutil.copytree(WORKSPACE, copy, ignore=shutil.ignore_patterns("__pycache__"))
    target = copy / rel
    raw = target.read_bytes().decode("ascii")
    target.write_bytes(mutate_line(raw, old, new, ident, rel).encode("ascii"))
    wanted = [TESTS[name] for name in tests]
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON") and k != "FORCE_COLOR"}
    env.update(PYTHONPATH=str(CORE), PYTHONDONTWRITEBYTECODE="1", PYTHON_COLORS="0", NO_COLOR="1",
               PYTHONIOENCODING="utf-8")
    child = subprocess.run(
        [sys.executable, *interpreter_flags(), "-c", CHILD, str(copy), *wanted],
        cwd=str(workdir / ident), env=env, capture_output=True, timeout=TIMEOUT_SECONDS, check=False,
    )
    stdout = child.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
    stderr = child.stderr.decode("utf-8", "replace").replace("\r\n", "\n")
    if show:
        print("--- %s report ---\n%s--- end of %s report ---" % (ident, stderr, ident))
    try:
        return classify_report(stdout, stderr, child.returncode, wanted)
    except Unclassifiable as exc:
        raise SystemExit("%s: unclassifiable run (%s)\n--- stdout ---\n%s\n--- stderr tail ---\n%s"
                         % (ident, exc, stdout[-1000:], stderr[-3000:])) from None


def main(argv=None) -> int:
    t0 = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", action="append", default=[], help="run only these mutant ids")
    parser.add_argument("--show", action="store_true", help="print each child's unittest report")
    args = parser.parse_args(argv)
    checked = _self_check()
    print("classifier self-check: %d reports classified as expected" % checked)
    flags = interpreter_flags()
    runtime = ("free-threaded, GIL %s" % ("on" if sys._is_gil_enabled() else "off")
               if hasattr(sys, "_is_gil_enabled") else "GIL build")
    print("interpreter: %s %s (%s) flags=%s" % (sys.implementation.name, sys.version.split()[0], runtime, " ".join(flags)))
    before = tree_digest(WORKSPACE)
    try:
        for ident, _, rel, old, new, _ in MUTANTS:
            mutate_line((WORKSPACE / rel).read_bytes().decode("ascii"), old, new, ident, rel)
        unknown = sorted(set(args.only) - {m[0] for m in MUTANTS})
        if unknown:
            raise SystemExit("unknown mutant id(s): %s" % ", ".join(unknown))
        chosen = [m for m in MUTANTS if not args.only or m[0] in args.only]
        killed, survived_control = 0, False
        with tempfile.TemporaryDirectory(prefix="check-c-stage2-h0-") as stage:
            for mutant in chosen:
                ident, what, rel, _, _, tests = mutant
                mt0 = time.monotonic()
                verdict, count = run_mutant(mutant, Path(stage), args.show)
                dt = time.monotonic() - mt0
                if ident == "CH0-M0":
                    shown = "SURVIVED / OK" if verdict == "SURVIVED" else "KILLED (control must survive)"
                    survived_control = verdict == "SURVIVED"
                    print("%-8s %-14s %5.2fs  %s (%s), %d tests" % (ident, shown, dt, what, rel, count))
                else:
                    killed += int(verdict == "KILLED")
                    shown = "KILLED" if verdict == "KILLED" else "SURVIVED"
                    print("%-8s %-14s %5.2fs  %s (%s) -> %s, %s" % (
                        ident, shown, dt, what, rel, ", ".join(tests),
                        "%d assertion failure(s)" % count if verdict == "KILLED" else "all passed"))
    finally:
        after = tree_digest(WORKSPACE)
        identical = before == after
        print("live tree core/recursion_core/workspace sha256 before %s" % before)
        print("live tree core/recursion_core/workspace sha256 after  %s (%s)" % (
            after, "byte-identical" if identical else "CHANGED"))
        if not identical:
            raise SystemExit("Check-C Stage-2 H-0: live tree CHANGED during run")
    cuts = [m for m in chosen if m[0] != "CH0-M0"]
    control_ran = any(m[0] == "CH0-M0" for m in chosen)
    ok = identical and killed == len(cuts) and (survived_control or not control_ran)
    print("Check-C Stage-2 H-0: %s; %d/%d killed; live tree %s; elapsed=%.2fs -> %s" % (
        "CH0-M0 SURVIVED / OK" if survived_control else ("CH0-M0 not run" if not control_ran else "CH0-M0 FAILED"),
        killed, len(cuts), "byte-identical" if identical else "CHANGED", time.monotonic() - t0, "PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
