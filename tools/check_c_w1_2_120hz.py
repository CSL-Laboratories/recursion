#!/usr/bin/env python3
"""Check C for W1.2 (CSL-238): physical one-line mutants of the 120 Hz frame budget slice, each killed by its test.

Run from the repository root with the interpreter under test (add ``-X gil=0`` on a free-threaded build):

    python -X utf8 -B tools/check_c_w1_2_120hz.py [--json]

The check stages isolated per-worker overlays of ``core/recursion_core`` (less ``__pycache__``) in temporary
folders and runs mutants in parallel. For each mutant it replaces exactly one line of one module in its copy
(the line must occur exactly once), runs the mutant's one test there in a child interpreter (the same
interpreter and ``-X gil`` setting, ``-B -X utf8 -X pycache_prefix=<fresh> -W error::ResourceWarning -m
unittest -v``), then puts the copied file's bytes back. The live tree is never written; its bytes are hashed
before and after and must be the same.

``CW12-M0`` changes nothing and runs all twelve tests: it must come back ``SURVIVED / OK``. ``CW12-M1`` to
``CW12-M12`` must each be ``KILLED``, and a mutant counts as killed only when the child's complete report is an
assertion-only failure of its own test:

* the report ends with ``Ran 1 test in ...s``, a blank line and ``FAILED (failures=N)``, with no trailing text;
* every failure block names the mutant's test, holds exactly one ``Traceback (most recent call last):`` at
  column 0, indented frames from the test's own file, and an ``AssertionError`` as its exception line;
* there is no ``ERROR:`` block, no indented or chained traceback (``During handling ...``, ``The above
  exception ...``) and no traceback outside a failure block.

Anything else (an import or syntax error, a timeout, a crash, extra output) is ``INVALID``, never killed. The
classifier checks itself on fixed reports before any mutant runs. Exit 0 when M0 survived with OK, 12/12
mutants were killed and the live tree is unchanged; 1 otherwise. Standard library only; no network.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util as _ilu
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import NamedTuple


def _load_common():
    path = Path(__file__).resolve().with_name("_check_c_common.py")
    mod = sys.modules.get("_check_c_common")
    if mod is not None and Path(getattr(mod, "__file__", "")).resolve() == path:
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

ROOT = Path(os.path.abspath(__file__)).parent.parent
CORE = ROOT / "core"
PACKAGE = "recursion_core"
TESTS = "recursion_core.tui.tests."
TIMEOUT_S = 600
RULE = "-" * 70
BANNER = "=" * 70


class Mutant(NamedTuple):
    id: str
    path: str  # under core/recursion_core/tui
    old: str  # the whole line, stripped of its indentation
    new: str  # what replaces it, at the same indentation
    test: str  # module.Class.method under recursion_core.tui.tests
    what: str


MUTANTS = (
    Mutant("CW12-M1", "frame_budget.py",
           "SLOT_NS_120HZ = 8_333_333  # one 120 Hz slot in nanoseconds (a 60 Hz slot would be 16_666_667)",
           "SLOT_NS_120HZ = 16_666_667  # CW12-M1", "test_frame_budget.BudgetTests.test_budget_120hz_not_60hz",
           "period 16_666_667 (60 Hz)"),
    Mutant("CW12-M2", "frame_budget.py",
           "LANES = (INPUT_ECHO, STOP_CONFIRM, VIEWPORT, PREFETCH, HOUSEKEEPING)  # strict priority, first served first",
           "LANES = (STOP_CONFIRM, VIEWPORT, INPUT_ECHO, PREFETCH, HOUSEKEEPING)  # CW12-M2",
           "test_frame_budget.BudgetTests.test_input_and_stop_served_first", "input lane after viewport"),
    Mutant("CW12-M3", "frame_budget.py",
           "self._lanes[work.lane].appendleft(work)  # continuation: the lane's head, offset kept",
           "self._lanes[work.lane].append(work)  # CW12-M3",
           "test_frame_budget.BudgetTests.test_continuation_keeps_offset", "continuation re-queued at the tail"),
    Mutant("CW12-M4", "projection.py", "start = self._seek(offset + self._dropped_rows)",
           "start = self._seek_linear(offset + self._dropped_rows)  # CW12-M4",
           "test_projection.ProjectionTests.test_projection_constant_warm_ops", "Fenwick seek replaced by a linear scan"),
    Mutant("CW12-M5", "projection.py", "s, i = 0, count", "s, i = 0, count + 1  # CW12-M5",
           "test_projection.ProjectionTests.test_projection_first_row_exact", "off by one in the Fenwick index"),
    Mutant("CW12-M6", "frame_budget.py", "if self._patch_pending:", "if False:  # CW12-M6",
           "test_frame_budget.BudgetTests.test_burst_coalesces_to_one_patch", "one patch per token, not per frame"),
    Mutant("CW12-M7", "damage.py", "regions = merge_regions(changed)",
           "regions = [(0, height)] if changed else []  # CW12-M7",
           "test_damage.DamageTests.test_damage_bounded_regions", "damage union is the full surface"),
    Mutant("CW12-M8", "damage.py", "PAINTERS = (CHROME, TRANSCRIPT, PINS, OVERLAYS)  # the order commands are painted in",
           "PAINTERS = (OVERLAYS, PINS, TRANSCRIPT, CHROME)  # CW12-M8",
           "test_damage.DamageTests.test_painter_order", "painter order reversed"),
    Mutant("CW12-M9", "frame_budget.py", "self._epochs += 1", "self._retired.discard(self._epochs)  # CW12-M9",
           "test_frame_budget.BudgetTests.test_stopped_epoch_never_reopens", "resume reopens the stopped epoch"),
    Mutant("CW12-M10", "projection.py", "self._tree.pop()", "pass  # CW12-M10",
           "test_projection.ProjectionTests.test_rollback_leaves_no_row", "the rejected row stays in the tree"),
    Mutant("CW12-M11", "frame_oracle.py", "observed = p99(ops)", "observed = sum(ops) // len(ops)  # CW12-M11",
           "test_frame_oracle.FrameOracleTests.test_p99_not_mean", "gate on the mean, not the p99"),
    Mutant("CW12-M12", "app.py", "FRAME_HZ_DEFAULT = 0", "FRAME_HZ_DEFAULT = 120  # CW12-M12",
           "test_frame_budget.FrameHzWiringTests.test_frame_hz_zero_is_byte_identical", "frame_hz defaults to 120"),
)
NOOP = "CW12-M0"


# -- the classifier ---------------------------------------------------------------------------------
_RAN = re.compile(r"Ran (\d+) tests? in \d+\.\d+s")
_FAILED = re.compile(r"FAILED \(failures=(\d+)\)")
_ASSERTION = re.compile(r"AssertionError(?:: .*)?")
_CHAINED = ("During handling of the above exception", "The above exception was the direct cause")
TRACEBACK = "Traceback (most recent call last):"


def classify(returncode: int | None, report: str, test_id: str, stdout: str = "") -> tuple[str, str]:
    """``("KILLED", ...)`` for a complete, assertion-only failure report of ``test_id`` (one test run),
    ``("SURVIVED", "OK")`` for a clean pass, ``("INVALID", why)`` for anything else."""

    if stdout:
        return "INVALID", "non-empty child stdout"
    report = _COMMON.strip_ansi(report)
    if any(word in report for word in ("ExceptionGroup", "BaseExceptionGroup", "Exception in thread")):
        return "INVALID", "an exception group or background exception"
    body = report[:-1] if report.endswith("\n") else report
    lines = body.split("\n")
    if any(line.lstrip(" \t") == TRACEBACK and line != TRACEBACK for line in lines):
        return "INVALID", "an indented traceback"
    if any(marker in line for line in lines for marker in _CHAINED):
        return "INVALID", "a chained traceback"
    if any(line.startswith("ERROR: ") for line in lines):
        return "INVALID", "an ERROR block (not an assertion)"
    if returncode == 0:
        ran = _RAN.fullmatch(lines[-3]) if len(lines) >= 4 else None
        if ran and lines[-1] == "OK" and lines[-2] == "" and lines[-4] == RULE \
                and _progress(lines[:-4], "ok", int(ran.group(1))):
            return "SURVIVED", "OK"
        return "INVALID", "exit 0 without a clean OK report"
    if returncode != 1:
        return "INVALID", f"exit {returncode}"
    if len(lines) < 4:
        return "INVALID", "a short report"
    failed = _FAILED.fullmatch(lines[-1])
    if not failed:
        return "INVALID", "the report does not end with FAILED (failures=N): trailing text or another ending"
    ran = _RAN.fullmatch(lines[-3])
    if lines[-2] != "" or not ran or lines[-4] != RULE:
        return "INVALID", "no closing rule, Ran line and blank line before FAILED"
    if ran.group(1) != "1":
        return "INVALID", "more than one test ran"
    method = test_id.rsplit(".", 1)[-1]
    module_file = test_id.split(".")[0] + ".py"
    header = re.compile(rf"FAIL: {re.escape(method)} \({re.escape(TESTS + test_id)}\)(?: \(.*\))?")
    starts = [i for i, line in enumerate(lines) if line == BANNER]
    if not starts or len(starts) != int(failed.group(1)):
        return "INVALID", "the failure blocks do not match the failure count"
    labels = [lines[start + 1].removeprefix("FAIL: ") for start in starts]
    prefix = lines[:starts[0]]
    base = f"{method} ({TESTS + test_id})"
    progress = [line for line in prefix if line != base + " ... "]
    expected = [(("  " if label != base else "") + label + " ... FAIL") for label in labels] + [""]
    if progress != expected or prefix.count(base + " ... ") > 1:
        return "INVALID", "unexpected text before failure blocks"
    if lines.count(TRACEBACK) != len(starts):
        return "INVALID", "a traceback outside a failure block, or more than one in a block"
    ends = [*starts[1:], len(lines) - 4]
    for start, end in zip(starts, ends):
        block = lines[start + 1:end]
        if len(block) < 4 or not header.fullmatch(block[0]) or block[1] != RULE or block[2] != TRACEBACK:
            return "INVALID", f"a failure block that is not {method}'s traceback"
        i = 3
        while i < len(block) and block[i].startswith("  "):
            i += 1
        frames = block[3:i]
        if not frames or i >= len(block):
            return "INVALID", "a traceback with no frames or no exception line"
        if not _ASSERTION.fullmatch(block[i]):
            return "INVALID", f"the exception is not an AssertionError: {block[i][:80]}"
        if not any(line.startswith("  File ") and module_file in line for line in frames):
            return "INVALID", f"no frame from {module_file}"
        file_line = re.compile(rf'  File "[^"\n]*[/\\]{re.escape(module_file)}", line \d+, in \w+')
        if not file_line.fullmatch(frames[0]) or any(
                not (file_line.fullmatch(line) or line.startswith("    ")) for line in frames):
            return "INVALID", "unexpected traceback frame text"
        tail = block[i + 1:]
        if not tail or tail[-1] != "":
            return "INVALID", "failure block lacks its closing blank line"
        if not _diff_tail(tail):
            return "INVALID", "unexpected text after AssertionError"
    return "KILLED", f"assertion-only ({failed.group(1)} failure{'s' if failed.group(1) != '1' else ''})"


def _representation(line: str) -> bool:
    # unittest shortens long repr strings with a [N chars] marker.
    text = re.sub(r"\[\d+ chars\]", "", line)
    try:
        ast.literal_eval(text)
    except (ValueError, SyntaxError, RecursionError):
        return False
    return True


def _diff_tail(lines: list[str]) -> bool:
    """Consume unittest's sequence diagnostic, then its diff or exact maxDiff notice."""
    rows = [line for line in lines if line]
    i = 0
    if rows and re.fullmatch(r"First differing element \d+:", rows[0]):
        if len(rows) < 3 or not all(_representation(line) for line in rows[1:3]):
            return False
        i = 3
    if i < len(rows) and re.fullmatch(r"(?:First|Second) (?:list|tuple|sequence) contains \d+ additional elements?\.", rows[i]):
        if (i + 2 >= len(rows) or not re.fullmatch(r"First extra element \d+:", rows[i + 1])
                or not _representation(rows[i + 2])):
            return False
        i += 3
    diff = rows[i:]
    if len(diff) == 1 and re.fullmatch(r"Diff is \d+ characters long\. Set self\.maxDiff to None to see it\.", diff[0]):
        return True
    if not diff:
        return i == 0
    return (any(line.startswith(("- ", "+ ")) for line in diff)
            and all(line.startswith(("- ", "+ ", "? ", "  ")) for line in diff))


def _progress(lines: list[str], status: str, count: int) -> bool:
    """Consume the verbose unittest progress prefix and its single blank separator."""
    if not lines or lines[-1] != "":
        return False
    rows = lines[:-1]
    done = 0
    i = 0
    name = r"\w+(?: \([\w.]+\))?"
    while i < len(rows):
        if re.fullmatch(name + rf" \.\.\. {status}", rows[i]):
            i += 1
        elif re.fullmatch(r"test_\w+ \([\w.]+\)", rows[i]) and i + 1 < len(rows) and re.fullmatch(
                rf"[^\n]+ \.\.\. {status}", rows[i + 1]):
            i += 2  # unittest puts a test's one-line docstring on the second line
        else:
            return False
        done += 1
    return done == count


def _sample(test_id: str, exception: str = "AssertionError: 1 != 2", tail: str = "",
            frame_indent: str = "  ", traceback: str = TRACEBACK) -> str:
    method = test_id.rsplit(".", 1)[-1]
    module_file = test_id.split(".")[0] + ".py"
    return (f"{method} ({TESTS}{test_id}) ... FAIL\n\n{BANNER}\nFAIL: {method} ({TESTS}{test_id})\n{RULE}\n"
            f"{traceback}\n{frame_indent}File \"/x/{module_file}\", line 1, in {method}\n"
            f"{frame_indent}  self.assertEqual(1, 2)\n{exception}\n\n{RULE}\nRan 1 test in 0.001s\n\n"
            f"FAILED (failures=1)\n{tail}")


def classifier_faults() -> list[str]:
    """The classifier, checked on fixed reports: what it got wrong (nothing, when it is right)."""

    t = MUTANTS[0].test
    cases = [
        (_sample(t), 1, "KILLED"),
        (_sample(t, tail="extra text\n"), 1, "INVALID"),  # trailing text
        (_sample(t, traceback="  " + TRACEBACK), 1, "INVALID"),  # an indented traceback
        (_sample(t, exception="ValueError: no"), 1, "INVALID"),  # not an assertion
        (_sample(t, exception="AssertionErrorX"), 1, "INVALID"),
        (_sample(t).replace("FAIL: ", "ERROR: "), 1, "INVALID"),
        (_sample(t).replace("FAILED (failures=1)", "FAILED (errors=1)"), 1, "INVALID"),
        (_sample(t).replace("\n  File", "\nDuring handling of the above exception\n  File"), 1, "INVALID"),
        (_sample(t).replace(t.rsplit(".", 1)[-1] + " (", "test_other ("), 1, "INVALID"),  # another test
        (_sample(t).replace(t.split(".")[0] + ".py", "elsewhere.py"), 1, "INVALID"),  # no frame of its file
        (_sample(t), 2, "INVALID"),
        ("x ... ok\n\n" + RULE + "\nRan 1 test in 0.001s\n\nOK\n", 0, "SURVIVED"),
        ("x ... ok\n\n" + RULE + "\nRan 1 test in 0.001s\n\nOK\nmore\n", 0, "INVALID"),
    ]
    faults = []
    for n, (report, code, want) in enumerate(cases):
        got = classify(code, report, t)[0]
        if got != want:
            faults.append(f"classifier case {n}: {got}, expected {want}")
    return faults


# -- running ----------------------------------------------------------------------------------------
def tree_digest(root: Path) -> dict[str, str]:
    """sha256 of every file under ``root``, less ``__pycache__``."""

    out = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts:
            out[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return out


def interpreter_flags(*, pycache_prefix: str | Path | None = None) -> list[str]:
    return _COMMON.interpreter_flags(pycache_prefix=pycache_prefix)


def run_tests(tree: Path, tests: list[str]) -> tuple[int | None, str, str]:
    """Run ``tests`` in a child interpreter; return its exit code, stderr and stdout."""

    import subprocess  # only the runner starts a child

    env = _COMMON.child_env(pythonpath=tree)
    with _COMMON.temp_dir("cw12-pycache-") as prefix:
        argv = [sys.executable, *interpreter_flags(pycache_prefix=prefix),
                "-m", "unittest", "-v", *(TESTS + t for t in tests)]
        try:
            done = subprocess.run(argv, cwd=tree, env=env, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", timeout=TIMEOUT_S)
        except subprocess.TimeoutExpired:
            return None, "timeout", ""
    return done.returncode, _COMMON.strip_ansi(done.stderr), done.stdout


def mutate(source: str, mutant: Mutant) -> str:
    lines = source.split("\n")
    hits = [i for i, line in enumerate(lines) if line.strip() == mutant.old]
    if len(hits) != 1:
        raise ValueError(f"{mutant.id}: the line occurs {len(hits)} times in {mutant.path}, not once")
    line = lines[hits[0]]
    lines[hits[0]] = line[:len(line) - len(line.lstrip())] + mutant.new + ("\r" if line.endswith("\r") else "")
    return "\n".join(lines)


def _stage_tui_overlay(tree: Path, live: Path) -> None:
    _COMMON.write_pkg_overlay(tree / PACKAGE, live)
    shutil.copytree(live / "tui", tree / PACKAGE / "tui", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


def check(*, jobs: int | None = None) -> dict:
    faults = classifier_faults()
    live = CORE / PACKAGE
    before = tree_digest(live)
    tasks: list[Mutant | None] = [None, *MUTANTS]

    def _run_task(idx: int, mutant: Mutant | None) -> dict:
        with _COMMON.temp_dir(f"cw12-m{idx}-") as tree:
            _stage_tui_overlay(tree, live)
            if mutant is None:
                code, report, stdout = run_tests(tree, [m.test for m in MUTANTS])
                verdict, detail = classify(code, report, "", stdout)
                if verdict == "SURVIVED":  # a clean OK report ends with its Ran line, two lines up
                    ran = _RAN.fullmatch(report.rstrip("\n").split("\n")[-3])
                    if not ran or int(ran.group(1)) != len(MUTANTS):
                        verdict, detail = "INVALID", "the control did not run every test"
                return {"id": NOOP, "what": "no change (all 12 tests)", "test": "*", "verdict": verdict,
                        "detail": detail, "expected": "SURVIVED"}
            target = tree / PACKAGE / "tui" / mutant.path
            original = target.read_bytes()
            try:
                target.write_bytes(mutate(original.decode("utf-8"), mutant).encode("utf-8"))
                code, report, stdout = run_tests(tree, [mutant.test])
                verdict, detail = classify(code, report, mutant.test, stdout)
            except ValueError as err:
                verdict, detail = "INVALID", str(err)
            finally:
                target.write_bytes(original)
            return {"id": mutant.id, "what": mutant.what, "test": mutant.test.rsplit(".", 1)[-1],
                    "verdict": verdict, "detail": detail, "expected": "KILLED"}

    rows = _COMMON.run_parallel_ordered(tasks, _run_task, jobs=jobs)
    after = tree_digest(live)
    killed = sum(1 for row in rows[1:] if row["verdict"] == "KILLED")
    control_ok = rows[0]["verdict"] == "SURVIVED" and rows[0]["detail"] == "OK"
    unchanged = before == after
    return {"classifier_faults": faults, "rows": rows, "killed": killed, "mutants": len(MUTANTS),
            "control_ok": control_ok, "live_tree_unchanged": unchanged, "live_files": len(before),
            "live_sha256": hashlib.sha256(json.dumps(before, sort_keys=True).encode("ascii")).hexdigest(),
            "interpreter": sys.version.split()[0], "gil_flag": sys._xoptions.get("gil"),
            "ok": not faults and control_ok and killed == len(MUTANTS) and unchanged}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check C for W1.2: physical one-line mutants, each killed.")
    parser.add_argument("--json", action="store_true", help="print the result as one JSON object")
    parser.add_argument("--jobs", "-j", type=int, default=None, help="parallel mutant workers")
    args = parser.parse_args(argv)
    jobs = _COMMON.parse_jobs_or_error(parser, args.jobs)
    result = check(jobs=jobs)
    if args.json:
        print(json.dumps(result, sort_keys=True, indent=1))
    else:
        gil = result["gil_flag"]
        print(f"check C W1.2 on Python {result['interpreter']}" + (f" -X gil={gil}" if gil is not None else ""))
        for fault in result["classifier_faults"]:
            print(f"  classifier fault: {fault}")
        for row in result["rows"]:
            shown = "SURVIVED / OK" if row["id"] == NOOP and result["control_ok"] else row["verdict"]
            print(f"  {row['id']:<9} {shown:<14} {row['what']} -> {row['test']} ({row['detail']})")
        control = "SURVIVED / OK" if result["control_ok"] else "NOT OK"
        tree = "unchanged" if result["live_tree_unchanged"] else "CHANGED"
        print(f"  killed {result['killed']}/{result['mutants']}; control {control}; live tree {tree} "
              f"({result['live_files']} files, sha256 {result['live_sha256'][:16]})")
        print("PASS" if result["ok"] else "FAIL")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
