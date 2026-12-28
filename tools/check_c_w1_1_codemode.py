"""Check-C for slice W1.1 (code-mode cells and widget bridge): physical one-line mutants.

Each mutant replaces exactly one whole line of one source file in a private copy of ``core/`` and
runs the one test that must catch it. A mutant counts as killed only when that run's report is the
complete unittest report of exactly one test that failed on one plain ``AssertionError``: one
traceback, no chained or grouped exception, no ``ERROR:``, no ``errors=``, the right test count and
nothing after the last line. ``CW11-M0`` is a behavior-preserving control (a comment on one line);
it must survive with every new test passing. The live tree is hashed before and after and must be
byte-identical; nothing in it is ever written.

Usage: ``python tools/check_c_w1_1_codemode.py`` (add ``-X gil=0`` on a free-threaded build; the
flag is passed on to every test run). Exit 0 when the control survives, all 12 mutants are killed
and the live tree is unchanged; 1 otherwise.
"""

from __future__ import annotations

import ast
import hashlib
import os
import pathlib
import re
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PKG = "recursion_core/gui"
T = "recursion_core.gui.tests."
CM = PKG + "/codemode.py"
BR = PKG + "/codemode_bridge.py"
TEST_MODULES = (T + "test_codemode", T + "test_codemode_bridge", T + "test_codemode_314t")

# (id, file under core/, the exact old line, its replacement, the test that must catch it)
MUTANTS = (
    ("CW11-M0", CM, "PAYLOAD_MIN = 192", "PAYLOAD_MIN = 192  # CW11-M0 control", None),
    ("CW11-M1", CM, '            if node.attr.startswith("_"):', "            if False:",
     T + "test_codemode.LintTests.test_cell_private_attribute_refused"),
    ("CW11-M2", CM, '    "abs", "round", "int", "float",', '    "abs", "round", "int", "float", "open",',
     T + "test_codemode.LintTests.test_cell_builtins_subset_exact"),
    ("CW11-M3", CM, '        if "tool." + name not in self.caps:', "        if False:",
     T + "test_codemode.CapabilityTests.test_cell_undeclared_tool_zero_calls"),
    ("CW11-M4", CM, '    ast.For: ("body", "orelse"), ast.While: ("body", "orelse"),',
     '    ast.For: ("orelse",), ast.While: ("orelse",),',
     T + "test_codemode.BudgetTests.test_cell_step_limit"),
    ("CW11-M5", CM, "PAYLOAD_CAP = 511", "PAYLOAD_CAP = 512",
     T + "test_codemode.BudgetTests.test_cell_payload_bound"),
    ("CW11-M6", CM, "    digest = hashlib.sha256(raw).hexdigest()", "    digest = hashlib.sha256(raw[:cap]).hexdigest()",
     T + "test_codemode.BudgetTests.test_cell_span_retrieval"),
    ("CW11-M7", CM, "        if len(requests) > self.budget.max_parallel:", "        if False:",
     T + "test_codemode.BudgetTests.test_cell_fanout_cap"),
    ("CW11-M8", CM, "        g = {}", '        g = run_cell.__dict__.setdefault("shared", {})',
     T + "test_codemode_314t.ThreadStormTests.test_cells_16_threads_no_bleed"),
    ("CW11-M9", BR, '    "progress": PROSE,', '    "progress": "DataChart",',
     T + "test_codemode_bridge.BridgeTests.test_bridge_progress_degrades_to_prose"),
    ("CW11-M10", BR, '    "approval": S0_APPROVAL,', '    "approval": "DiffAndFormCard",',
     T + "test_codemode_bridge.BridgeTests.test_bridge_approval_never_emits_s1"),
    ("CW11-M11", BR, "        stopped = self._authority.stop_epoch", "        stopped = 0",
     T + "test_codemode_bridge.BridgeTests.test_bridge_after_stop_refused"),
    ("CW11-M12", CM, '                raise _Refusal("RESERVED_CAPABILITY")', "                pass",
     T + "test_codemode.CapabilityTests.test_cell_reserved_capability_refused"),
)

RULE_EQ, RULE_DASH = "=" * 70, "-" * 70
_HEAD = re.compile(r"\AF\n" + RULE_EQ + r"\nFAIL: (\w+) \(([\w.]+)\)\n" + RULE_DASH
                   + r"\nTraceback \(most recent call last\):\n")
_FOOT_FAIL = re.compile(r"\n\n" + RULE_DASH + r"\nRan 1 test in [0-9]+\.[0-9]+s\n\nFAILED \(failures=1\)\n\Z")
_BANNED = ("During handling of the above exception", "The above exception was the direct cause",
           "ExceptionGroup", "Exception Group", "ERROR:", "errors=", "failures=0", "Exception ignored",
           "ResourceWarning", "skipped=", "expected failures", "unexpected successes")


def tree_digest(root: pathlib.Path) -> str:
    """SHA-256 over every file's relative path and bytes, outside .git and bytecode caches."""
    h = hashlib.sha256()
    root_abs = os.path.abspath(root)
    lead = root_abs.rstrip("/\\") + os.sep
    for folder, dirs, files in os.walk(root_abs):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__"))
        rel_dir = "" if folder == root_abs else folder[len(lead):].replace(os.sep, "/")
        for name in sorted(files):
            if name.endswith(".pyc"):
                continue
            rel = f"{rel_dir}/{name}" if rel_dir else name
            h.update(rel.encode("utf-8") + b"\0")
            h.update(hashlib.sha256(pathlib.Path(folder, name).read_bytes()).digest())
    return h.hexdigest()


def count_tests(core: pathlib.Path) -> int:
    total = 0
    for module in TEST_MODULES:
        tree = ast.parse((core / (module.replace(".", "/") + ".py")).read_text(encoding="ascii"))
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                total += sum(1 for f in node.body if isinstance(f, ast.FunctionDef) and f.name.startswith("test"))
    return total


def classify_killed(code: int, out: str, err: str, test_id: str) -> str | None:
    """None when the report is one test failing on one plain AssertionError; else why not."""
    if code != 1 or out:
        return f"exit {code}, stdout {len(out)} chars"
    for word in _BANNED:
        if word in err:
            return f"report holds {word!r}"
    if err.count("Traceback (most recent call last):") != 1:
        return "not exactly one traceback"
    head, foot = _HEAD.match(err), _FOOT_FAIL.search(err)
    if head is None or foot is None:
        return "not a complete one-test FAIL report"
    if head.group(2) != test_id or head.group(1) != test_id.rsplit(".", 1)[1]:
        return f"failed test is {head.group(2)}"
    body = err[head.end():foot.start()].split("\n")
    if not re.fullmatch(r'  File "[^"\r\n]+", line [1-9][0-9]*, in .+', body[0]):
        return "invalid first traceback frame"
    frames = 0
    while frames < len(body) and body[frames].startswith("  "):
        if re.match(r"\s*[|+]", body[frames]):
            return "grouped traceback"
        if re.match(r"\s*[\w.]+(?:Error|Exception):", body[frames]):
            return "extra exception in traceback"
        frames += 1
    if frames == 0 or frames == len(body) or not re.match(r"AssertionError(: |\Z)", body[frames]):
        return "the exception is not a plain AssertionError"
    if not _assertion_message(body[frames:]):
        return "unrecognized text after AssertionError"
    return None


def _assertion_message(lines):
    """Consume standard unittest diffs by reproducing their exact assertion message."""
    if len(lines) == 1:
        return True
    import unittest

    message = "\n".join(lines).removeprefix("AssertionError: ")
    first = message.split("\n", 1)[0]
    set_header = "Items in the first set but not the second:"
    if first == set_header:
        # Set diagnostics contain only literal repr items, one per line.
        # No blank lines, exception text or arbitrary continuation is accepted.
        try:
            items = [ast.literal_eval(line) for line in lines[1:]]
            return bool(items) and all(repr(item) == line for item, line in zip(items, lines[1:]))
        except (ValueError, SyntaxError):
            return False
    for prefix in ("Tuples differ: ", "Lists differ: ", ""):
        candidate = first.removeprefix(prefix)
        for match in re.finditer(" != ", candidate):
            try:
                left = ast.literal_eval(candidate[:match.start()])
                right = ast.literal_eval(candidate[match.end():])
            except (ValueError, SyntaxError):
                continue
            try:
                unittest.TestCase().assertEqual(left, right)
            except AssertionError as error:
                if str(error) == message:
                    return True
    return False


def classify_ok(code: int, out: str, err: str, expected: int) -> str | None:
    if code != 0 or out:
        return f"exit {code}, stdout {len(out)} chars"
    want = re.compile(r"\A\.{%d}\n%s\nRan %d tests in [0-9]+\.[0-9]+s\n\nOK\n\Z" % (expected, RULE_DASH, expected))
    return None if want.match(err) else "not a clean all-OK report of every new test"


def run_tests(core: pathlib.Path, tests) -> tuple:
    import subprocess

    argv = [sys.executable, "-B", "-W", "error::ResourceWarning"]
    if getattr(sys.flags, "gil", None) == 0:
        argv += ["-X", "gil=0"]
    env = dict(os.environ, PYTHONPATH=str(core), PYTHONDONTWRITEBYTECODE="1", NO_COLOR="1",
               PYTHON_COLORS="0", PYTHONIOENCODING="ascii:backslashreplace")
    env.pop("PYTHONSTARTUP", None)
    proc = subprocess.run(argv + ["-m", "unittest", *tests], cwd=str(core.parent), env=env,
                          capture_output=True, timeout=600)
    norm = [stream.decode("ascii", "backslashreplace").replace("\r\n", "\n") for stream in (proc.stdout,
                                                                                           proc.stderr)]
    return proc.returncode, norm[0], norm[1]


def mutate(path: pathlib.Path, old: str, new: str) -> bytes:
    original = path.read_bytes()
    parts = original.decode("ascii").splitlines(keepends=True)
    endings = ["\r\n" if p.endswith("\r\n") else ("\n" if p.endswith("\n") else "") for p in parts]
    lines = [p[:-len(e)] if e else p for p, e in zip(parts, endings)]
    at = [i for i, line in enumerate(lines) if line == old]
    if len(at) != 1 or "\n" in new or "\r" in new or new == old:
        raise SystemExit(f"harness: {path.name}: the line {old!r} occurs {len(at)} times")
    idx = at[0]
    parts[idx] = new + endings[idx]
    path.write_bytes("".join(parts).encode("ascii"))
    return original


def main() -> int:
    before = tree_digest(ROOT)
    results = []
    with tempfile.TemporaryDirectory(prefix="cw11-") as tmp:
        core = pathlib.Path(tmp, "core")
        shutil.copytree(ROOT / "core", core, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        # Classifier regressions import this runner from the isolated tree too.
        (core.parent / "tools").mkdir()
        shutil.copyfile(__file__, core.parent / "tools" / pathlib.Path(__file__).name)
        expected = count_tests(core)
        for mid, rel, old, new, test_id in MUTANTS:
            path = core / rel
            original = mutate(path, old, new)
            try:
                code, out, err = run_tests(core, TEST_MODULES if test_id is None else (test_id,))
            finally:
                path.write_bytes(original)
            if path.read_bytes() != original:
                raise SystemExit(f"harness: {rel} was not restored in the copy")
            if test_id is None:
                why = classify_ok(code, out, err, expected)
                verdict = f"SURVIVED / OK ({expected} tests)" if why is None else f"BAD CONTROL: {why}"
            else:
                why = classify_killed(code, out, err, test_id)
                verdict = (f"KILLED by {test_id.rsplit('.', 1)[1]} (AssertionError)" if why is None
                           else f"NOT KILLED: {why}")
            print(f"{mid:<9} {rel.rsplit('/', 1)[1]:<19} {verdict}")
            if why is not None:
                print("    " + err.strip().replace("\n", "\n    ")[-1500:])
            results.append(why is None)
    after = tree_digest(ROOT)
    same = after == before
    passed = all(results) and same
    print(f"live tree sha256 before {before}")
    print(f"live tree sha256 after  {after}")
    print(f"CHECK-C {'PASS' if passed else 'FAIL'}: CW11-M0 {'SURVIVED / OK' if results[0] else 'BAD CONTROL'}, "
          f"{sum(results[1:])}/{len(results) - 1} killed, live tree "
          f"{'byte-identical' if same else 'CHANGED'}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
