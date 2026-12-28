#!/usr/bin/env python3
"""Check C for W3.1 (the lazy virtual filesystem): physical mutants of core/recursion_core/vfs, each killed.

Each mutant is a cut written into a temporary copy of core/recursion_core/vfs/, never into the live tree.
A child interpreter loads that copy as ``recursion_core.vfs`` (the rest of ``recursion_core`` comes from
core/ as it stands) and runs only the tests mapped to the cut. Run from the repository root:

    python -X utf8 -B tools/check_c_w3_1_vfs.py
    python -X utf8 -B -X gil=0 tools/check_c_w3_1_vfs.py      (free-threaded 3.14t; children run so too)

``CW31-M0`` is a behaviour-preserving control (a comment): its tests must pass (``SURVIVED / OK``).
``CW31-M1`` to ``CW31-M12`` must each be ``KILLED``. A kill counts only on a complete, strict report:

* the child writes nothing to stdout, and its stderr is exactly unittest's report, ending in its summary;
* the summary ran exactly the tests asked for, with ``failures`` only (no errors, no unexpected success);
* every block is a ``FAIL`` of an asked test whose traceback starts the block, has only indented frame
  lines, and ends in ``AssertionError``; a second, stray or indented traceback, exception chaining and
  any text after the summary make the run unclassifiable, and the check fails.

Before and after, the SHA-256 of every file under the live core/recursion_core/vfs/ is taken; the check
fails unless both are byte-identical. Every cut's text must occur exactly as often as it says, so a stale
cut fails the check instead of passing as a survivor. Exit status 0 means: M0 survived, 12/12 killed,
the live tree unchanged.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util as _ilu
import os
import re
import shutil
import sys
import sysconfig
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

ROOT = Path(os.path.abspath(__file__)).parent.parent
CORE = ROOT / "core"
VFS = CORE / "recursion_core" / "vfs"
TIMEOUT_SECONDS = 900
SEP1 = "=" * 70
SEP2 = "-" * 70

_T_VFS = "recursion_core.vfs.tests.test_vfs."
_T_CP = "recursion_core.vfs.tests.test_classify_publish."
TESTS = {
    "test_vfs_base_readonly": _T_VFS + "CaptureTests.test_vfs_base_readonly",
    "test_vfs_names_refusals": _T_VFS + "NamesTests.test_vfs_names_refusals",
    "test_vfs_capture_refuses_links": _T_VFS + "CaptureTests.test_vfs_capture_refuses_links",
    "test_vfs_whiteout_ends_lookup": _T_VFS + "OverlayTests.test_vfs_whiteout_ends_lookup",
    "test_vfs_fork_isolation_16_threads": _T_VFS + "OverlayTests.test_vfs_fork_isolation_16_threads",
    "test_vfs_patch_exact_position": _T_VFS + "PatchTests.test_vfs_patch_exact_position",
    "test_vfs_no_host_fallback": _T_VFS + "VerbTests.test_vfs_no_host_fallback",
    "test_classify_80_plans": _T_CP + "ClassifyTests.test_classify_80_plans",
    "test_publish_requires_literal_true_approval": _T_CP + "PublishTests.test_publish_requires_literal_true_approval",
    "test_vfs_search_bounds": _T_VFS + "VerbTests.test_vfs_search_bounds",
}

_HOST_READ = '''    blob = view.lookup(name)
    if blob is None and type(view.base.root) is str:
        host = __import__("os").path.join(view.base.root, *name[1:].split("/"))
        if __import__("os").path.isfile(host):
            with open(host, "rb") as handle:
                from recursion_core.vfs.capture import make_blob
                return make_blob(handle.read())
    if blob is None:
'''

# (id, what the cut does, file under vfs/, [(old text, new text, occurrences)], [mapped test names])
MUTANTS = (
    ("CW31-M0", "control: a comment only, no behaviour changes", "names.py",
     [("MAX_DEPTH = 128\n", "MAX_DEPTH = 128  # CW31-M0: a comment only\n", 1)], sorted(TESTS)),
    ("CW31-M1", "make the base map writable", "capture.py",
     [("    files = MappingProxyType(found)\n", "    files = found\n", 1)], ["test_vfs_base_readonly"]),
    ("CW31-M2", "accept a '..' segment", "names.py",
     [('    if component in (".", ".."):\n', '    if component == ".":\n', 1)], ["test_vfs_names_refusals"]),
    ("CW31-M3", "remove capture link confinement so outside content is read", "capture.py",
     [("def _is_link(info, path=None) -> bool:\n",
       "def _is_link(info, path=None) -> bool:\n    return False\n", 1),
      ("os.O_NOFOLLOW |", "0 |", 2),
      ("follow_symlinks=False", "follow_symlinks=True", 2),
      ("os.lstat(", "os.stat(", 5),
      ("with PathGuard(root) as guard:", "with PathGuard(root, enabled=False) as guard:", 1)],
     ["test_vfs_capture_refuses_links"]),
    ("CW31-M4", "a whiteout does not end the lookup", "overlay.py",
     [("        if hit is WHITEOUT:\n            return None\n",
       "        if hit is WHITEOUT:\n            hit = _MISSING\n", 1)],
     ["test_vfs_whiteout_ends_lookup"]),
    ("CW31-M5", "a fork shares the parent's mutable head", "overlay.py",
     [("_HeadCell(Head(head.root, head.case_root, 0)), parent=parent.id)", "parent._cell, parent=parent.id)", 1)],
     ["test_vfs_fork_isolation_16_threads"]),
    ("CW31-M6", "apply a patch at offset +1", "ops.py",
     [("        start = hunk.old_start if hunk.old_count == 0 else hunk.old_start - 1\n",
       "        start = (hunk.old_start if hunk.old_count == 0 else hunk.old_start - 1) + 1\n", 1)],
     ["test_vfs_patch_exact_position"]),
    ("CW31-M7", "fall back to the host file on a miss", "ops.py",
     [("    blob = view.lookup(name)\n    if blob is None:\n", _HOST_READ, 1)], ["test_vfs_no_host_fallback"]),
    ("CW31-M8", "classify an unknown executable IN_PROCESS", "classify.py",
     [('        return OS_SANDBOX, "unknown_executable"\n', '        return IN_PROCESS, "unknown_executable"\n', 1)],
     ["test_classify_80_plans"]),
    ("CW31-M9", "ignore needs_gpu", "classify.py",
     [('    if plan["needs_gpu"]:\n', "    if False:\n", 1)], ["test_classify_80_plans"]),
    ("CW31-M10", "publish without the approval token", "publish.py",
     [("    _consume(plan, token)\n", "    pass\n", 1)], ["test_publish_requires_literal_true_approval"]),
    ("CW31-M11", "remove the search byte cap", "ops.py",
     [('raise VfsError("byte_budget", "the search set is over %d bytes" % max_bytes)', "pass", 2)],
     ["test_vfs_search_bounds"]),
    ("CW31-M12", "accept the NTFS stream name::stream (the Windows stream rule)", "names.py",
     [('    if "::" in component:\n', "    if False:\n", 1),
      ('    if ":" in component:\n', '    if ":" in component and "::" not in component:\n', 1)],
     ["test_vfs_names_refusals"]),
)

# The child: load the copy as recursion_core.vfs, check it is the copy, run the named tests, report on stderr.
CHILD = r'''
import importlib.util, os, sys, unittest
copy, wanted = os.path.realpath(sys.argv[1]), sys.argv[2:]
import recursion_core
spec = importlib.util.spec_from_file_location("recursion_core.vfs", os.path.join(copy, "__init__.py"),
                                              submodule_search_locations=[copy])
module = importlib.util.module_from_spec(spec)
sys.modules["recursion_core.vfs"] = module
spec.loader.exec_module(module)
recursion_core.vfs = module
suite = unittest.TestLoader().loadTestsFromNames(wanted)
for name in [m for m in sys.modules if m.startswith("recursion_core.vfs")]:
    where = getattr(sys.modules[name], "__file__", None) or ""
    if not os.path.realpath(where).startswith(copy + os.sep):
        raise SystemExit("not the copy: %s at %s" % (name, where))
result = unittest.TextTestRunner(stream=sys.stderr, verbosity=0).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
'''


class Unclassifiable(Exception):
    """A child run whose report is not a complete, strict unittest report."""


_SUMMARY = re.compile(SEP2 + r"\nRan (\d+) tests? in \d+\.\d+s\n\n(OK|FAILED)"
                      r"(?: \(([a-z ]+=\d+(?:, [a-z ]+=\d+)*)\))?\n\Z")
_HEADER = re.compile(r"(FAIL|ERROR): (test_\w+) \(([\w.]+)\)(?: .*)?\Z")
_FRAME = re.compile(r'  File "[^"\n]+", line [1-9][0-9]*, in [^\n]+')
_CARET = re.compile(r"    [ ~^]*[~^][ ~^]*")
_DIFF = re.compile(r"\nFirst differing element [0-9]+:\n[^\n]+\n[^\n]+\n\n"
                   r"(?:[-+] [^\n]*\n(?:\? [ ^+\-]*\n\n)?)+\n*")
_EXTRA_DIFF = re.compile(r"\nFirst (?:list|tuple) contains [1-9][0-9]* additional elements\.\n"
                         r"First extra element [0-9]+:\n[^\n]+\n\n"
                         r"(?:(?:[-+] [^\n]*\n(?:\? [ ^+\-]*\n\n)?)+|"
                         r"Diff is [1-9][0-9]* characters long\. Set self\.maxDiff to None to see it\.)\n*")


def classify_report(stdout: str, stderr: str, returncode: int, wanted) -> tuple:
    """``("SURVIVED", n)`` or ``("KILLED", failures)``; ``Unclassifiable`` for anything else."""
    if stdout:
        raise Unclassifiable("the child wrote to stdout")
    stderr = _COMMON.strip_ansi(stderr)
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
    if set(counts) - {"failures", "errors", "skipped"}:
        raise Unclassifiable("the summary counts %s" % ", ".join(sorted(counts)))
    if counts.get("errors") or counts.get("skipped"):
        raise Unclassifiable("errors or skips are not a kill: %s" % counts_text)
    body = stderr[:found.start()]
    if verdict == "OK":
        if body or counts or returncode != 0:
            raise Unclassifiable("an OK report with text before it or a nonzero exit")
        return "SURVIVED", ran
    if returncode != 1 or not counts.get("failures"):
        raise Unclassifiable("a FAILED report without failures, or exit %d" % returncode)
    if not body.startswith(SEP1 + "\n"):
        raise Unclassifiable("text before the first report block")
    identities = set(wanted)
    blocks = body[len(SEP1) + 1:].split("\n" + SEP1 + "\n")
    if len(blocks) != counts["failures"]:
        raise Unclassifiable("%d blocks for %d failures" % (len(blocks), counts["failures"]))
    for block in blocks:
        lines = block.split("\n")
        header = _HEADER.match(lines[0])
        if (header is None or header.group(1) != "FAIL" or header.group(3) not in identities
                or header.group(2) != header.group(3).rsplit(".", 1)[-1]):
            raise Unclassifiable("a block that is not a FAIL of an asked test: %r" % lines[0][:80])
        if len(lines) < 5 or lines[1] != SEP2 or lines[2] != "Traceback (most recent call last):":
            raise Unclassifiable("a block whose traceback does not start it")
        index = 3
        frames = 0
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
            raise Unclassifiable("a traceback with no frame or exception")
        final = lines[index]
        if final != "AssertionError" and not final.startswith("AssertionError: "):
            raise Unclassifiable("not an assertion")
        tail = "\n".join(lines[index + 1:])
        if tail.strip("\n") and not (_DIFF.fullmatch(tail) or _EXTRA_DIFF.fullmatch(tail)):
            raise Unclassifiable("trailing text after the assertion")
        if lines[-1] != "":
            raise Unclassifiable("unterminated block")
    return "KILLED", counts["failures"]


def _self_check() -> int:
    """The classifier refuses each malformed report it is meant to refuse; returns the count checked."""
    name = "recursion_core.vfs.tests.test_vfs.X.test_a"
    fail = (SEP1 + "\nFAIL: test_a (recursion_core.vfs.tests.test_vfs.X.test_a)\n" + SEP2
            + "\nTraceback (most recent call last):\n  File \"t.py\", line 1, in test_a\n    self.fail()\n"
            "AssertionError: boom\n\n")
    summary_fail = SEP2 + "\nRan 1 test in 0.010s\n\nFAILED (failures=1)\n"
    summary_ok = SEP2 + "\nRan 1 test in 0.010s\n\nOK\n"
    if classify_report("", fail + summary_fail, 1, [name]) != ("KILLED", 1):
        raise SystemExit("classifier self-check: a clean assertion failure is not classified KILLED")
    if classify_report("", summary_ok, 0, [name]) != ("SURVIVED", 1):
        raise SystemExit("classifier self-check: a clean OK is not classified SURVIVED")
    unicode_fail = fail.replace("t.py", "t\u00e9.py")
    if classify_report("", unicode_fail + summary_fail, 1, [name]) != ("KILLED", 1):
        raise SystemExit("classifier self-check: Unicode filename rejected")
    multiline = fail.replace("    self.fail()\n", "    self.fail(\n    ~~~~~~~~~~^\n"
                             "        )\n        ^\n")
    if classify_report("", multiline + summary_fail, 1, [name]) != ("KILLED", 1):
        raise SystemExit("classifier self-check: multiline source frame rejected")
    extra_expanded = fail.replace(
        "AssertionError: boom",
        "AssertionError: Lists differ: ['err'] != []\n\n"
        "First list contains 1 additional elements.\n"
        "First extra element 0:\n'err'\n\n- ['err']\n+ []",
    )
    if classify_report("", extra_expanded + summary_fail, 1, [name]) != ("KILLED", 1):
        raise SystemExit("classifier self-check: expanded list-extra diff rejected")
    bad = {
        "invented frame": ("", fail.replace('  File "t.py", line 1, in test_a', "  garbage")
                           + summary_fail, 1),
        "trailing exception": ("", fail.replace("AssertionError: boom", "AssertionError: boom\nValueError: stray")
                               + summary_fail, 1),
        "wrong class": ("", fail.replace(".X.test_a)", ".Y.test_a)") + summary_fail, 1),
        "wrong module": ("", fail.replace(".test_vfs.X.", ".test_other.X.") + summary_fail, 1),
        "whitespace stdout": (" ", fail + summary_fail, 1),
        "stdout": ("noise\n", fail + summary_fail, 1),
        "trailing garbage": ("", fail + summary_fail + "garbage\n", 1),
        "stray traceback": ("", "Traceback (most recent call last):\n" + fail + summary_fail, 1),
        "indented traceback": ("", fail.replace("AssertionError: boom\n",
                                                "AssertionError: boom\n  Traceback (most recent call last):\n")
                               + summary_fail, 1),
        "chaining": ("", fail.replace("AssertionError: boom\n", "AssertionError: boom\n\nDuring handling of the "
                                      "above exception, another exception occurred:\n") + summary_fail, 1),
        "error": ("", fail.replace("FAIL:", "ERROR:") + SEP2 + "\nRan 1 test in 0.010s\n\nFAILED (errors=1)\n", 1),
        "not an assertion": ("", fail.replace("AssertionError: boom", "KeyError: 'x'") + summary_fail, 1),
        "incomplete": ("", fail + summary_fail, 1, [name, name + "2"]),
        "no summary": ("", fail, 1),
        "skipped": ("", SEP2 + "\nRan 1 test in 0.010s\n\nOK (skipped=1)\n", 0),
    }
    for label, case in bad.items():
        wanted = case[3] if len(case) > 3 else [name]
        try:
            classify_report(case[0], case[1], case[2], wanted)
        except Unclassifiable:
            continue
        raise SystemExit("classifier self-check: the %s report was classified" % label)
    return len(bad) + 5


def tree_digest(path: Path) -> str:
    digest = hashlib.sha256()
    for dirpath, dirs, files in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for name in sorted(files):
            full = Path(dirpath) / name
            digest.update(full.relative_to(path).as_posix().encode("utf-8") + b"\0")
            digest.update(hashlib.sha256(full.read_bytes()).digest())
    return digest.hexdigest()


def _run_mutant_capture(mutant, workdir: Path) -> tuple:
    """Write one mutant into a fresh copy, run its tests, return (verdict, count, stderr, err_msg)."""
    import subprocess

    ident, _, rel, cuts, tests = mutant
    copy = workdir / ident / "vfs"
    shutil.copytree(VFS, copy, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    pycache = workdir / ident / "_pycache"
    pycache.mkdir(parents=True, exist_ok=True)
    target = copy / rel
    raw_bytes = target.read_bytes()
    crlf = b"\r\n" in raw_bytes
    text = raw_bytes.decode("ascii").replace("\r\n", "\n")
    for old, new, count in cuts:
        if text.count(old) != count:
            raise SystemExit("%s: the cut text occurs %d times in %s, not %d (a stale cut)"
                             % (ident, text.count(old), rel, count))
        text = text.replace(old, new)
    target.write_bytes((text.replace("\n", "\r\n") if crlf else text).encode("ascii"))
    wanted = [TESTS[name] for name in tests]
    flags = _COMMON.interpreter_flags(utf8=False, pycache_prefix=pycache)
    env = _COMMON.child_env(pythonpath=CORE, strip_all_python=True)
    child = subprocess.run([sys.executable, *flags, "-c", CHILD, str(copy), *wanted], cwd=str(workdir / ident),
                           env=env, capture_output=True, timeout=TIMEOUT_SECONDS)
    stdout = child.stdout.decode("utf-8", "replace").replace("\r\n", "\n")
    stderr = _COMMON.strip_ansi(child.stderr.decode("utf-8", "replace").replace("\r\n", "\n"))
    try:
        verdict, count = classify_report(stdout, stderr, child.returncode, wanted)
    except Unclassifiable as exc:
        tail = stderr[-3000:]
        err_msg = "%s: unclassifiable run (%s)\n--- stdout ---\n%s\n--- stderr tail ---\n%s" % (
            ident, exc, stdout[-1000:], tail,
        )
        return None, 0, stderr, err_msg
    return verdict, count, stderr, None


def run_mutant(mutant, workdir: Path, show=False) -> tuple:
    """Write one mutant into a fresh copy, run its tests in a child, classify the report."""
    verdict, count, stderr, err_msg = _run_mutant_capture(mutant, workdir)
    if show:
        print("--- %s report ---\n%s--- end of %s report ---" % (mutant[0], stderr, mutant[0]))
    if err_msg is not None:
        raise SystemExit(err_msg)
    return verdict, count


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", action="append", default=[], help="run only these mutant ids")
    parser.add_argument("--show", action="store_true", help="print each child's unittest report")
    parser.add_argument("--jobs", "-j", type=int, default=None, help="parallel mutant workers")
    args = parser.parse_args(argv)
    jobs = _COMMON.parse_jobs_or_error(parser, args.jobs)
    unknown = set(args.only) - {m[0] for m in MUTANTS}
    if unknown:
        parser.error("unknown mutant ids: " + ", ".join(sorted(unknown)))
    chosen = [m for m in MUTANTS if not args.only or m[0] in args.only]
    if not chosen:
        parser.error("no mutants selected")
    checked = _self_check()
    print("classifier self-check: %d reports classified as expected" % checked)
    if sysconfig.get_config_var("Py_GIL_DISABLED") and hasattr(sys, "_is_gil_enabled"):
        runtime = "free-threaded, GIL %s" % ("on" if sys._is_gil_enabled() else "off")
    else:
        runtime = "GIL build"
    print("interpreter: %s %s (%s)" % (sys.implementation.name, sys.version.split()[0], runtime))
    before = tree_digest(VFS)
    killed = 0
    survived_control = False

    def _exec_mutant(idx: int, mutant: tuple) -> tuple:
        with _COMMON.temp_dir(f"check-c-w3-1-m{idx}-") as workdir:
            verdict, count, stderr, err_msg = _run_mutant_capture(mutant, workdir)
        return mutant, verdict, count, stderr, err_msg

    ordered = _COMMON.run_parallel_ordered(chosen, _exec_mutant, jobs=jobs)
    for mutant, verdict, count, stderr, err_msg in ordered:
        ident, what, rel, _, tests = mutant
        if args.show:
            print("--- %s report ---\n%s--- end of %s report ---" % (ident, stderr, ident))
        if err_msg is not None:
            raise SystemExit(err_msg)
        if ident == "CW31-M0":
            shown = "SURVIVED / OK" if verdict == "SURVIVED" else "KILLED (the control must survive)"
            survived_control = verdict == "SURVIVED"
            print("%-9s %-14s %s (%s), %d tests" % (ident, shown, what, rel, count))
        else:
            killed += verdict == "KILLED"
            shown = "KILLED" if verdict == "KILLED" else "SURVIVED"
            print("%-9s %-14s %s (%s) -> %s, %s" % (ident, shown, what, rel, ", ".join(tests),
                                                   "%d assertion failure(s)" % count if verdict == "KILLED"
                                                   else "all passed"))
    after = tree_digest(VFS)
    identical = before == after
    print("live tree core/recursion_core/vfs sha256 before %s" % before)
    print("live tree core/recursion_core/vfs sha256 after  %s (%s)" % (after, "byte-identical" if identical
                                                                         else "CHANGED"))
    cuts = [m for m in chosen if m[0] != "CW31-M0"]
    control_ran = any(m[0] == "CW31-M0" for m in chosen)
    ok = identical and killed == len(cuts) and (survived_control or not control_ran)
    print("Check-C W3.1: %s; %d/%d killed; live tree %s -> %s" % (
        "CW31-M0 SURVIVED / OK" if survived_control else ("CW31-M0 not run" if not control_ran else "CW31-M0 FAILED"),
        killed, len(cuts), "byte-identical" if identical else "CHANGED", "PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
