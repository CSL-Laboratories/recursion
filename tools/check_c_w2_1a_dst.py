#!/usr/bin/env python3
"""Check C for the DST harness (core/tests/dst): physical one-line mutants, each killed by its own test.

Run from the repository root, under each interpreter the harness supports:

    python -B tools/check_c_w2_1a_dst.py
    python -X gil=0 -B tools/check_c_w2_1a_dst.py

Each mutant replaces exactly one whole line of one harness file (the original line must occur exactly
once), runs one named test in a child interpreter of the same build and flags in an isolated
temporary copy, never writing the live tree. ``CW21-M0`` is a behavior-preserving control: the whole DST module
must still pass under it (SURVIVED / OK), which shows the mutation runner itself breaks nothing.
``CW21-M1`` .. ``CW21-M12`` must each be KILLED by an assertion and nothing else: the child's report
must be one complete unittest report whose every failure block is a single top-level traceback that
ends in ``AssertionError``, with no error blocks, no chained or grouped exceptions, no stray or
indented traceback, no "Exception ignored" line and nothing after the final ``FAILED`` line.

The children run with ``-B``, ``PYTHONDONTWRITEBYTECODE`` and a fresh ``pycache_prefix``, so no stale
compiled file can hide a mutant and nothing is written into the tree. The live tree (core/ and tools/,
without __pycache__) is hashed before and after; the check fails unless it is byte-identical.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util as _ilu
import os
import re
import shutil
import sys
from pathlib import Path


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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = os.path.join(ROOT, "core")
DST = os.path.join(CORE, "tests", "dst")
MODULE = "tests.dst.test_dst_campaign"
CASE = MODULE + ".DstCampaignTests."
EXPECTED_TESTS = 20
TIMEOUT_S = 900

# (id, file under core/tests/dst, the exact original line, its replacement, the test that must kill it)
MUTANTS = (
    ("CW21-M0", "faults.py", "    return z ^ (z >> 31)", "    return (z >> 31) ^ z", None),
    ("CW21-M1", "faults.py", "        return _mix(self._state)",
     '        return __import__("random").getrandbits(64)', "test_dst_corpus_digest_pinned"),
    ("CW21-M2", "guard.py", '    "sleep",', '    # "sleep" allowed', "test_dst_guard_blocks_real_io"),
    ("CW21-M3", "sim.py", '        persist_first = self.sim.recipe.defect != "lost_approval"',
     "        persist_first = False", "test_dst_reproduces_known_defects"),
    ("CW21-M4", "ports.py", "        head = parts[0][1]", "        return True", "test_dst_torn_group_rejected"),
    ("CW21-M5", "ports.py", '        if len(self.inflight) > 1 and faults.draw("reorder"):', "        if False:",
     "test_dst_reorder_defect_found"),
    ("CW21-M6", "ports.py", "        self.inflight.extend(self.held)", "        pass",
     "test_dst_partition_heal_keeps_packets"),
    ("CW21-M7", "sim.py", "        self.sink.stop()", "        pass", "test_dst_late_stop_first_step"),
    ("CW21-M8", "sim.py", "                    check_now = True", "                    check_now = False",
     "test_dst_violation_reported_at_first_step"),
    ("CW21-M9", "invariants.py", "            if count > 1:", "            if False:",
     "test_dst_duplicate_execution_caught"),
    ("CW21-M10", "reduce.py", "    steps = base.violation.step", "    steps = base.violation.step - 1",
     "test_dst_reducer_local_minimal"),
    ("CW21-M11", "campaign.py", "    return faults.SeedStream(seed)",
     '    return globals().setdefault("_SHARED_RNG", faults.SeedStream(seed))', "test_dst_serial_equals_parallel"),
    ("CW21-M12", "reduce.py", "    if set(obj) != keys:", "    if not keys <= set(obj):",
     "test_dst_recipe_closed_schema"),
)

SEP_EQ = "=" * 70
SEP_DASH = "-" * 70
# A verbose result line: the test, or (indented two spaces) one of its subtests with its parameters.
_VERBOSE = re.compile(r"test_\w+ \([\w.]+\) \.\.\. ?(ok|FAIL)?|  test_\w+ \([\w.]+\) \(.*\) \.\.\. FAIL")
_RAN = re.compile(r"Ran (\d+) tests? in \d+\.\d+s")
_FAILED = re.compile(r"FAILED \(failures=(\d+)\)")
_BANNED = ("During handling of the above exception", "The above exception was the direct cause",
           "ExceptionGroup", "Exception ignored", "+-+-", "+---")


def tree_digest() -> dict:
    """SHA-256 of every file under core/ and tools/ (no __pycache__), keyed by its path from the root."""
    out = {}
    for top in ("core", "tools"):
        for folder, dirs, files in os.walk(os.path.join(ROOT, top)):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for name in sorted(files):
                path = os.path.join(folder, name)
                with open(path, "rb") as handle:
                    out[os.path.relpath(path, ROOT).replace(os.sep, "/")] = hashlib.sha256(handle.read()).hexdigest()
    return out



def assertion_detail(line: str) -> bool:
    """Accept unittest's diff explanation, not arbitrary exception or diagnostic output."""
    if not line or line.startswith(("- ", "+ ", "? ", " : ")):
        return True
    if re.fullmatch(r"(?:First differing element|First extra element) [0-9]+:", line):
        return True
    if re.fullmatch(r"(?:First|Second) (?:list|tuple|sequence) contains [0-9]+ additional elements\.", line):
        return True
    try:
        # The element reprs emitted by sequence comparisons are data, never exception lines.
        ast.literal_eval(line)
    except (ValueError, SyntaxError):
        return False
    return True


def classify_killed(returncode: int, stdout: str, stderr: str, expected: str | None = None) -> str | None:
    """None when the report is one complete, assertion-only failure report; otherwise why not."""
    stderr = _COMMON.strip_ansi(stderr)
    if returncode != 1:
        return "exit status %d, not 1" % returncode
    if stdout != "":
        return "unexpected output on stdout"
    if "\r" in stderr:
        return "carriage return in the report"
    lines = stderr.split("\n")
    if lines[-1] != "":
        return "the report does not end with a newline"
    lines = lines[:-1]
    if any(banned in line for line in lines for banned in _BANNED):
        return "chained, grouped or ignored exception in the report"
    if SEP_EQ not in lines:
        return "no failure block"
    first = lines.index(SEP_EQ)
    progress = [line for line in lines[:first] if line]
    for line in progress:
        if line and not _VERBOSE.fullmatch(line):
            return "stray text before the first failure block: %r" % line[:80]
    if len(lines) < 4 or lines[-1] == "" or not _FAILED.fullmatch(lines[-1]) or lines[-2] != "" \
            or not _RAN.fullmatch(lines[-3]) or lines[-4] != SEP_DASH:
        return "the report does not end with the summary and FAILED (failures=N)"
    if _RAN.fullmatch(lines[-3]).group(1) != "1":
        return "the report did not run exactly one test"
    failures = int(_FAILED.fullmatch(lines[-1]).group(1))
    parents = [line for line in progress if not line.startswith("  ")]
    if not parents or len(parents) > 2:
        return "progress does not describe one test"
    parent = parents[0].split(" ...", 1)[0]
    if expected is not None and parent != f"{expected.rsplit('.', 1)[-1]} ({expected})":
        return "the report names a different test"
    if any(line.split(" ...", 1)[0] != parent for line in parents) or parents[0].endswith("ok"):
        return "inconsistent parent progress"
    if len(parents) == 2 and (parents[0].endswith("FAIL") or not parents[1].endswith("FAIL")):
        return "duplicate parent progress"
    if any(not line.strip().startswith(parent + " (") for line in progress if line.startswith("  ")):
        return "subtest progress belongs to a different test"
    markers = [line.strip().rsplit(" ...", 1)[0] for line in progress if line.endswith("FAIL")]
    if len(markers) != failures:
        return "progress markers disagree with the failure count"
    body = lines[first:-4]
    blocks, current = [], None
    for line in body:
        if line == SEP_EQ:
            current = []
            blocks.append(current)
        else:
            current.append(line)
    if len(blocks) != failures:
        return "%d failure blocks for failures=%d" % (len(blocks), failures)
    if [block[0] for block in blocks if block] != ["FAIL: " + marker for marker in markers]:
        return "failure blocks disagree with progress markers"
    for block in blocks:
        while block and block[-1] == "":
            block.pop()
        if len(block) < 5 or not block[0].startswith("FAIL: ") or block[1] != SEP_DASH \
                or block[2] != "Traceback (most recent call last):":
            return "a block is not FAIL / separator / one traceback: %r" % (block[:3],)
        if any("Traceback (most recent call last)" in line for line in block[3:]):
            return "embedded or indented traceback header"
        if any(re.match(r"\s*(?!AssertionError\b)[\w.]*(?:Error|Exception):", line) for line in block[3:]):
            return "unrelated exception line"
        at = 3
        frames = 0
        while at < len(block) and re.fullmatch(r'  File "[^"\n]+", line [1-9][0-9]*, in .+', block[at]):
            frames += 1
            at += 1
            if at >= len(block) or not re.fullmatch(r"    \S.*", block[at]):
                return "a frame has no indented source line"
            at += 1
            # Newer tracebacks can show several source/caret pairs for a multiline expression.
            while at < len(block) and re.fullmatch(r"    [ ~^]*[~^][ ~^]*", block[at]):
                at += 1
                if at < len(block) and re.fullmatch(r"     +\S.*", block[at]):
                    at += 1
        if not frames:
            return "a traceback has no valid frames"
        if at >= len(block) or not re.fullmatch(r"AssertionError(?:: .*)?", block[at]):
            return "a failure must end in AssertionError"
        details = block[at + 1:]
        if details and (" != " not in block[at] or not any(line.startswith("- ") for line in details)
                        or not any(line.startswith("+ ") for line in details)):
            return "trailing text is not an assertion comparison diff"
        for line in details:
            if not assertion_detail(line):
                return "unrelated trailing text in an assertion report"
    return None


def classify_ok(returncode: int, stdout: str, stderr: str) -> str | None:
    stderr = _COMMON.strip_ansi(stderr)
    if returncode != 0:
        return "exit status %d" % returncode
    if stdout != "" or "Traceback" in stderr or any(b in stderr for b in _BANNED):
        return "unexpected output in a passing report"
    lines = stderr.split("\n")
    if len(lines) < 5 or lines[-1] != "" or lines[-2] != "OK" or lines[-3] != "" or not _RAN.fullmatch(lines[-4]):
        return "the report does not end with the summary and OK"
    if int(_RAN.fullmatch(lines[-4]).group(1)) != EXPECTED_TESTS:
        return "ran %s tests, not %d" % (_RAN.fullmatch(lines[-4]).group(1), EXPECTED_TESTS)
    progress = lines[:-5]
    if lines[-5] != SEP_DASH or any(
            line and not re.fullmatch(r"test_\w+ \([\w.]+\) \.\.\. ok", line) for line in progress):
        return "unexpected passing progress"
    if sum(bool(line) for line in progress) != EXPECTED_TESTS:
        return "passing progress count disagrees with the summary"
    return None


def run_child(target: str, core: str):
    """One unittest run of ``target`` in a fresh child of this interpreter, build and GIL flag."""
    import subprocess

    with _COMMON.temp_dir("cw21-pycache-") as prefix:
        env = _COMMON.child_env(pythonpath=core, io_encoding="ascii:backslashreplace")
        flags = _COMMON.interpreter_flags(utf8=False, pycache_prefix=str(prefix))
        command = [sys.executable, *flags, "-m", "unittest", "-v", target]
        done = subprocess.run(command, cwd=core, env=env, capture_output=True, text=True, encoding="ascii",
                              errors="replace", timeout=TIMEOUT_S)
    return done.returncode, done.stdout, _COMMON.strip_ansi(done.stderr)


def apply(path: str, original: str, replacement: str) -> bytes:
    """Replace the one whole line ``original`` (LF or CRLF); return the file's original bytes."""
    with open(path, "rb") as handle:
        data = handle.read()
    lines = data.decode("ascii").split("\n")
    hits = [index for index, line in enumerate(lines) if line.removesuffix("\r") == original]
    if len(hits) != 1:
        raise SystemExit("cw21: %s holds %d copies of the mutant line %r, not 1"
                         % (os.path.basename(path), len(hits), original))
    idx = hits[0]
    lines[idx] = replacement + ("\r" if lines[idx].endswith("\r") else "")
    with open(path, "wb") as handle:
        handle.write("\n".join(lines).encode("ascii"))
    return data


def stage_core(scratch):
    core = os.path.join(scratch, "core")
    src_dst = Path(CORE, "tests", "dst")
    dst_copy = Path(core, "tests", "dst")
    dst_copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src_dst, dst_copy, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    src_tests_init = Path(CORE, "tests", "__init__.py")
    if src_tests_init.is_file():
        shutil.copy2(src_tests_init, Path(core, "tests", "__init__.py"))
    live_pkg = Path(CORE, "recursion_core")
    if live_pkg.is_dir():
        _COMMON.write_pkg_overlay(Path(core, "recursion_core"), live_pkg)
    _COMMON.copy_tool_pair(__file__, Path(scratch, "tools"))
    return core


def run_staged(core, name, original, replacement, target):
    """Restore the shared copy even if the mutation write or child fails."""
    path = Path(core, "tests", "dst", name)
    saved = path.read_bytes()
    try:
        apply(path, original, replacement)
        return run_child(target, core)
    finally:
        path.write_bytes(saved)
        if path.read_bytes() != saved:
            raise RuntimeError(f"cw21: {name} was not restored in the copy")


def run_mutant(name, original, replacement, target):
    """Only temporary copies are writable, even if mutation writing fails partway through."""
    before = tree_digest()
    try:
        with _COMMON.temp_dir("cw21-mutant-") as scratch:
            core = stage_core(str(scratch))
            apply(os.path.join(core, "tests", "dst", name), original, replacement)
            return run_child(target, core)
    finally:
        if tree_digest() != before:
            raise RuntimeError("cw21: live tree changed during mutant execution")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check C for the DST harness (core/tests/dst).")
    parser.add_argument("--jobs", "-j", type=int, default=None, help="parallel mutant workers")
    args = parser.parse_args(argv)
    jobs = _COMMON.parse_jobs_or_error(parser, args.jobs)
    gil = getattr(sys, "_is_gil_enabled", lambda: True)()
    print("cw21: %s %s gil=%s" % (sys.implementation.name, sys.version.split()[0], "on" if gil else "off"))
    before = tree_digest()
    killed, failures = 0, []

    def _exec_mutant(idx: int, item: tuple):
        ident, name, original, replacement, test = item
        target = MODULE if test is None else CASE + test
        with _COMMON.temp_dir(f"cw21-m{idx}-") as scratch:
            core = stage_core(str(scratch))
            code, out, err = run_staged(core, name, original, replacement, target)
        return ident, name, test, target, code, out, err

    try:
        ordered = _COMMON.run_parallel_ordered(MUTANTS, _exec_mutant, jobs=jobs)
        for ident, name, test, target, code, out, err in ordered:
            if test is None:
                why = classify_ok(code, out, err)
                verdict = "SURVIVED / OK" if why is None else "BROKEN (%s)" % why
            else:
                why = classify_killed(code, out, err, expected=target)
                verdict = "KILLED" if why is None else "NOT KILLED (%s)" % why
                killed += why is None
            if why is not None:
                failures.append((ident, err))
            print("%-9s %-15s %-44s %s" % (ident, name, test or "(whole module, control)", verdict), flush=True)
    finally:
        after = tree_digest()
        if before != after:
            raise RuntimeError("cw21: live tree changed during mutant execution")
    print("cw21: %d/%d mutants killed" % (killed, len(MUTANTS) - 1))
    print("cw21: live tree byte-identical before and after (%d files under core/ and tools/)" % len(after))
    for ident, err in failures:
        print("---- %s report tail ----\n%s" % (ident, "\n".join(err.split("\n")[-25:])))
    ok = not failures and killed == len(MUTANTS) - 1
    print("cw21: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
