#!/usr/bin/env python3
"""Check C for slice W1.4: physical one-line cuts of the leased ring, the SWAR scan and the native probe.

Run from the repository root with the interpreter to check (add -X gil=0 on a free-threaded build):

    python -X utf8 -B tools/check_c_w1_4_ring_swar.py

The check copies ``core/recursion_core`` (``__pycache__`` left out) to a temporary folder once and cuts
that copy, never the live tree. Each cut replaces exactly one line, found by its exact text, which must
occur exactly once in its file, and the copy is put back byte for byte before the next cut. A child interpreter of the same kind (with ``-X gil=0`` when this one runs with the GIL off) then runs
the cut's one target test with ``unittest -v`` and ``-W error::ResourceWarning``.

* ``CW14-M0`` is a behavior-preserving cut (``_HIGH = ... | 0``). All twelve target tests must pass on
  it, and the report must be a complete ``OK`` report: it SURVIVES, as a control must.
* ``CW14-M1`` to ``CW14-M12`` must each be KILLED by its target test, and only by an assertion. The report
  must be complete and hold nothing else: one ``... FAIL`` line, one FAIL block whose traceback is
  frames and then one ``AssertionError`` line at the left margin, then ``Ran 1 test`` and
  ``FAILED (failures=N)`` with N at least 1 and no ``errors=``. A report with an ``ERROR:`` block, a
  stray or indented traceback, a chained exception (``During handling ...``, ``The above exception was
  the direct cause ...``), an exception group, ``Exception ignored``, text after the last line, output on
  stdout, or ``failures=0`` does not count as a kill.

The live tree (every file under ``core/recursion_core`` and ``tools``, ``__pycache__`` left out) is
hashed before and after, and must be byte-identical. Exit status 0 only when the control survives, all
twelve cuts are killed and the tree is unchanged. Standard library only; no network.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(os.path.abspath(__file__)).parent.parent
CORE = ROOT / "core"
PACKAGE = CORE / "recursion_core"
RING = "recursion_core/plugin_host/ring_lease.py"
SWAR = "recursion_core/tui/swar.py"
NATIVE = "recursion_core/_native.py"
RING_TESTS = "recursion_core.plugin_host.tests.test_ring_lease.LeasedRingTest."
SWAR_TESTS = "recursion_core.tui.tests.test_swar_diff.SwarDiffTest."
RUN_SECONDS = 600
RULE_EQ = "=" * 70
RULE_DASH = "-" * 70

# (id, file, exact line text without its indent, the replacement, target test)
CUTS = (
    ("CW14-M1", SWAR, "high = word & _HIGH", "high = 0", SWAR_TESTS + "test_swar_invalid_byte_replaced"),
    ("CW14-M2", SWAR, "if 0xC2 <= lead <= 0xDF:", "if 0xC0 <= lead <= 0xDF:",
     SWAR_TESTS + "test_swar_overlong_nul"),
    ("CW14-M3", SWAR, "out.append(_C1_MARKS[mv[start + 1]])", "pass", SWAR_TESTS + "test_swar_raw_c1_marked"),
    ("CW14-M4", SWAR, "return inner._state == _GROUND and not inner._cr", "return not inner._cr",
     SWAR_TESTS + "test_swar_osc_hidden"),
    ("CW14-M5", RING, "staged.extend(piece)", "staged.extend(piece); self._guarded(self._put, (bytes(staged),), deadline)",
     RING_TESTS + "test_ring_lease_interrupted_copy_no_commit"),
    ("CW14-M6", RING, "return HEADER.size + (seq % self.slots) * (SLOT.size + self.cap)",
     "return HEADER.size + (seq % (self.slots + 1)) * (SLOT.size + self.cap)",
     RING_TESTS + "test_ring_lease_wrap_slot"),
    ("CW14-M7", RING, "self._unpin(lease)", "pass", RING_TESTS + "test_ring_lease_release_allows_close"),
    ("CW14-M8", RING, "if magic != MAGIC or epoch != self.epoch or slots != self.slots or cap != self.cap:",
     "if magic != MAGIC or slots != self.slots or cap != self.cap:", RING_TESTS + "test_ring_lease_stop_fence"),
    ("CW14-M9", RING, "self._generations[slot_id] += 1",
     "self._generations[slot_id] += 0", RING_TESTS + "test_slab_stale_free_refused"),
    ("CW14-M10", RING, "crc = _crc32(raw)", "crc = _crc32(bytes(raw))",
     RING_TESTS + "test_ring_lease_no_full_frame_copy"),
    ("CW14-M11", RING, "self._side = sidecar_offset(offset, cap, slots) - offset", "self._side = HEADER.size",
     RING_TESTS + "test_ring_lease_wire_bytes_equal_ring"),
    ("CW14-M12", NATIVE, 'if os.environ.get(SWITCH) == "0":', "if False:",
     RING_TESTS + "test_native_disable_switch"),
)
CONTROL = ("CW14-M0", SWAR, "_HIGH = 0x8080808080808080", "_HIGH = 0x8080808080808080 | 0",
           tuple(cut[4] for cut in CUTS))

_RAN = re.compile(r"Ran (\d+) tests? in \d+\.\d+s")
_FAILED = re.compile(r"FAILED \(failures=([1-9]\d*)\)")
_HEAD = re.compile(r"(test_\w+) \(([\w.]+)\) \.\.\. (ok|FAIL|ERROR)")
_BARRED = ("During handling of the above exception", "The above exception was the direct cause",
           "ExceptionGroup", "Exception ignored", "ERROR:", "errors=", "failures=0")
_STRAY_TRACEBACK = re.compile(r"^\s*Traceback \(most recent call last\):")
_GROUP_ART = re.compile(r"^\s*[+|]-")


def _split(stderr: str):
    if not stderr.endswith("\n"):
        return None
    return stderr[:-1].split("\n")


def classify_ok(returncode: int, stdout: str, stderr: str, tests) -> str:
    """'OK' for a complete passing report of exactly ``tests``; otherwise the reason it is not one."""
    if returncode != 0:
        return f"exit status {returncode}"
    if stdout:
        return "output on stdout"
    lines = _split(stderr)
    if lines is None:
        return "the report does not end with a line end"
    count = len(tests)
    if len(lines) != count + 5:
        return "the report has lines beyond the test lines and the summary"
    heads = [_HEAD.fullmatch(line) for line in lines[:count]]
    if any(head is None or head.group(3) != "ok" or not head.group(2).endswith("." + head.group(1))
           for head in heads):
        return "a test line is not a plain ok"
    if sorted(head.group(2) for head in heads) != sorted(tests):
        return "the report ran other tests than the ones asked for"
    if lines[count] != "" or lines[count + 1] != RULE_DASH or lines[count + 3] != "" or lines[count + 4] != "OK":
        return "the summary is not a plain OK"
    ran = _RAN.fullmatch(lines[count + 2])
    if ran is None or int(ran.group(1)) != count:
        return "the Ran line does not count the tests asked for"
    return "OK"


def classify_kill(returncode: int, stdout: str, stderr: str, test: str) -> str:
    """'KILLED' for a complete report of one test that failed by assertions only; otherwise the reason."""
    if returncode != 1:
        return f"exit status {returncode}"
    if stdout:
        return "output on stdout"
    lines = _split(stderr)
    if lines is None:
        return "the report does not end with a line end"
    if len(lines) < 12:
        return "the report is not complete"
    name = test.rsplit(".", 1)[1]
    if lines[0] != f"{name} ({test}) ... FAIL" or lines[1] != "":
        return "the test line is not one FAIL of the target test"
    failed = _FAILED.fullmatch(lines[-1])
    if failed is None:
        return "the last line is not FAILED (failures=N) alone"
    if lines[-2] != "" or _RAN.fullmatch(lines[-3]) is None or int(_RAN.fullmatch(lines[-3]).group(1)) != 1:
        return "the summary does not say one test ran"
    if lines[-4] != RULE_DASH:
        return "the summary rule is missing"
    body = lines[2:-4]
    for line in body:
        for barred in _BARRED:
            if barred in line:
                return f"the report holds {barred!r}"
        if _GROUP_ART.match(line):
            return "the report draws an exception group"
    blocks = []
    for line in body:
        if line == RULE_EQ:
            blocks.append([])
        elif not blocks:
            return "text before the first FAIL block"
        else:
            blocks[-1].append(line)
    if len(blocks) != int(failed.group(1)):
        return "the FAIL blocks do not match the failure count"
    for block in blocks:
        reason = _check_block(block, name, test)
        if reason:
            return reason
    return "KILLED"


def _check_block(block, name: str, test: str) -> str:
    if len(block) < 5:
        return "a FAIL block is cut short"
    if not (block[0] == f"FAIL: {name} ({test})" or block[0].startswith(f"FAIL: {name} ({test}) (")):
        return "a block is not a FAIL of the target test"
    if block[1] != RULE_DASH or block[2] != "Traceback (most recent call last):":
        return "a FAIL block does not open with its traceback"
    at = 3
    if not re.fullmatch(r'  File "[^"\r\n]+", line [1-9][0-9]*, in .+', block[at]):
        return "invalid first traceback frame"
    while at < len(block) and block[at].startswith("  "):
        if _STRAY_TRACEBACK.match(block[at]):
            return "an indented traceback inside a traceback"
        at += 1
    if at >= len(block) or not (block[at] == "AssertionError" or block[at].startswith("AssertionError: ")):
        return "the exception is not an AssertionError at the left margin"
    diff_seen = False
    values_left = 0
    for line in block[at + 1:]:
        if values_left:
            # unittest prints repr() values after these exact diagnostic headers.
            try:
                ast.literal_eval(line)
            except (ValueError, SyntaxError):
                return "invalid value in unittest comparison details"
            values_left -= 1
        elif not line:
            continue
        elif re.fullmatch(r"First differing element \d+:", line):
            values_left = 2
        elif re.fullmatch(r"First extra element \d+:", line):
            values_left = 1
        elif re.fullmatch(r"(?:First|Second) (?:list|tuple|sequence) contains \d+ additional elements?\.", line):
            continue
        elif re.fullmatch(r"Diff is \d+ characters long\. Set self\.maxDiff to None to see it\.", line):
            continue
        elif line.startswith(("- ", "+ ")):
            diff_seen = True
        elif line.startswith("? ") and diff_seen and re.fullmatch(r"[ +^\-]*", line[2:]):
            continue
        elif line.startswith("  ") and diff_seen:
            # ndiff context has exactly the same two-character prefix as its changes.
            if re.match(r"[\w.]+(?:Error|Exception|Warning):", line[2:].lstrip()):
                return "an exception after the assertion"
        else:
            return "unrecognized diagnostic after the assertion"
    if values_left:
        return "incomplete unittest comparison details"
    if block[-1] != "":
        return "a FAIL block does not end with a blank line"
    return ""


def _self_check() -> None:
    """The classifier accepts a clean report and refuses every damaged one."""
    def must(ok: bool, msg: str = "") -> None:
        if not ok:
            raise AssertionError(msg)

    test = "pkg.mod.Case.test_x"
    frame = ['  File "x.py", line 1, in test_x', "    self.assertEqual(1, 2)"]
    good = ["test_x (pkg.mod.Case.test_x) ... FAIL", "", RULE_EQ, "FAIL: test_x (pkg.mod.Case.test_x)", RULE_DASH,
            "Traceback (most recent call last):", *frame, "AssertionError: 1 != 2", "", RULE_DASH,
            "Ran 1 test in 0.001s", "", "FAILED (failures=1)"]

    def text(lines):
        return "\n".join(lines) + "\n"

    must(classify_kill(1, "", text(good), test) == "KILLED")
    diff = good[:9] + ["- old", "+ new", "? ^^^"] + good[9:]
    must(classify_kill(1, "", text(diff), test) == "KILLED")
    details = good[:9] + ["", "First differing element 0:", "1", "2", "",
                          "- (1,)", "+ (2,)"] + good[9:]
    must(classify_kill(1, "", text(details), test) == "KILLED")
    damaged = {
        "error block": [line.replace("FAIL", "ERROR") for line in good],
        "errors count": good[:-1] + ["FAILED (failures=1, errors=1)"],
        "zero failures": good[:-1] + ["FAILED (failures=0)"],
        "trailing text": good + ["more"],
        "chained": good[:8] + ["", "During handling of the above exception, another exception occurred:", ""]
        + good[8:],
        "stray traceback": good[:9] + ["Traceback (most recent call last):"] + good[9:],
        "indented traceback": good[:7] + ["  Traceback (most recent call last):"] + good[7:],
        "group": good[:8] + ["  | ExceptionGroup: two (2 sub-exceptions)"] + good[8:],
        "not an assertion": good[:8] + ["ValueError: no"] + good[9:],
        "exception after diff": diff[:12] + ["RuntimeError: unexpected teardown failure"] + diff[12:],
        "unknown after diff": diff[:12] + ["unexpected diagnostic"] + diff[12:],
        "indented exception": good[:9] + ["  RuntimeError: unexpected teardown failure"] + good[9:],
        "trailing exception": good[:9] + ["RuntimeError: unexpected teardown failure"] + good[9:],
        "diagnostic": good[:9] + ["unexpected teardown failure"] + good[9:],
        "ignored": good[:9] + ["Exception ignored in: x"] + good[9:],
    }
    for why, lines in damaged.items():
        must(classify_kill(1, "", text(lines), test) != "KILLED", why)
    must(classify_kill(1, "noise", text(good), test) != "KILLED", "stdout")
    must(classify_kill(1, "", text(good)[:-1], test) != "KILLED", "no line end")
    passing = ["test_x (pkg.mod.Case.test_x) ... ok", "", RULE_DASH, "Ran 1 test in 0.001s", "", "OK"]
    must(classify_ok(0, "", text(passing), (test,)) == "OK")
    must(classify_ok(0, "", text(passing + ["x"]), (test,)) != "OK")
    must(classify_ok(0, "", text(passing[:-1] + ["OK (skipped=1)"]), (test,)) != "OK")
    must(classify_ok(1, "", text(passing), (test,)) != "OK")


def _tree_digest() -> str:
    digest = hashlib.sha256()
    root_abs = os.path.abspath(ROOT)
    lead = root_abs.rstrip("/\\") + os.sep
    for top in (PACKAGE, ROOT / "tools"):
        for item in sorted(top.rglob("*")):
            if "__pycache__" in item.parts or not item.is_file():
                continue
            rel = os.path.abspath(item)[len(lead):].replace(os.sep, "/")
            digest.update(rel.encode("utf-8") + b"\0")
            digest.update(hashlib.sha256(item.read_bytes()).digest())
    return digest.hexdigest()


def _copy_package(into: Path) -> Path:
    core = into / "core"
    shutil.copytree(PACKAGE, core / "recursion_core", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    return core


def _cut(core: Path, rel: str, line: str, replacement: str) -> bytes:
    """Cut one line of the copy in place and return the file's bytes from before the cut."""
    path = core / rel
    raw = path.read_bytes()
    parts = raw.decode("ascii").splitlines(keepends=True)
    endings = ["\r\n" if p.endswith("\r\n") else ("\n" if p.endswith("\n") else "") for p in parts]
    rows = [p[:-len(e)] if e else p for p, e in zip(parts, endings)]
    hits = [index for index, row in enumerate(rows) if row.strip() == line]
    if len(hits) != 1:
        raise SystemExit(f"check-c: {rel} holds {line!r} {len(hits)} times, not once")
    idx = hits[0]
    row = rows[idx]
    indent = row[:len(row) - len(row.lstrip(" \t"))]
    parts[idx] = indent + replacement + endings[idx]
    cut = "".join(parts).encode("ascii")
    if cut == raw:
        raise SystemExit(f"check-c: the cut of {rel} changes nothing")
    path.write_bytes(cut)
    return raw


def _child_flags() -> list:
    gil_off = getattr(sys, "_is_gil_enabled", None) is not None and not sys._is_gil_enabled()
    return ["-X", "gil=0"] if gil_off else []


def _run(core: Path, tests) -> tuple:
    import subprocess

    env = {key: value for key, value in os.environ.items()
           if key not in ("RECURSION_NATIVE", "PYTHONWARNINGS", "PYTHONSTARTUP", "PYTHONINSPECT")}
    env.update({"PYTHONPATH": str(core), "PYTHONDONTWRITEBYTECODE": "1", "NO_COLOR": "1", "PYTHON_COLORS": "0"})
    command = [sys.executable, *_child_flags(), "-B", "-X", "utf8", "-W", "error::ResourceWarning",
               "-m", "unittest", "-v", *tests]
    done = subprocess.run(command, cwd=str(core.parent), env=env, capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=RUN_SECONDS)
    return done.returncode, done.stdout, done.stderr


def main() -> int:
    _self_check()
    before = _tree_digest()
    results = []
    with tempfile.TemporaryDirectory(prefix="check-c-w14-") as scratch:
        core = _copy_package(Path(scratch))
        for mutant_id, rel, line, replacement, target in (CONTROL, *CUTS):
            original = _cut(core, rel, line, replacement)
            tests = target if isinstance(target, tuple) else (target,)
            try:
                code, out, err = _run(core, tests)
            finally:
                (core / rel).write_bytes(original)
            if (core / rel).read_bytes() != (PACKAGE.parent / rel).read_bytes():
                raise SystemExit(f"check-c: the copy of {rel} was not restored after {mutant_id}")
            if mutant_id == CONTROL[0]:
                verdict = classify_ok(code, out, err, tests)
                passed = verdict == "OK"
                shown = "SURVIVED / OK" if passed else f"BROKEN / {verdict}"
            else:
                verdict = classify_kill(code, out, err, target)
                passed = verdict == "KILLED"
                shown = "KILLED" if passed else f"NOT KILLED / {verdict}"
            results.append((mutant_id, passed))
            label = "all 12 targets" if isinstance(target, tuple) else target.rsplit(".", 1)[1]
            print(f"{mutant_id:<9} {rel.rsplit('/', 1)[1]:<14} {label:<44} {shown}")
            if not passed:
                sys.stdout.write(err[-4000:])
    after = _tree_digest()
    killed = sum(1 for mutant_id, passed in results if passed and mutant_id != CONTROL[0])
    control = results[0][1]
    same = before == after
    print(f"control {CONTROL[0]}: {'SURVIVED / OK' if control else 'FAILED'}")
    print(f"killed {killed}/{len(CUTS)}")
    print(f"live tree {'byte-identical before and after' if same else 'CHANGED'} (sha256 {after[:16]})")
    ok = control and killed == len(CUTS) and same
    print("check-c w1.4: PASS" if ok else "check-c w1.4: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
