"""Refusals that apply_wall promises before its first change, each shown in a CHILD interpreter, never in the runner.

The child reads its own state (no-new-privileges and seccomp, by prctl, which Landlock does not refuse) and whether
it can read a file outside the paths it names, then calls apply_wall, then reads both again: a refusal before any
change leaves both as they were and names no step applied.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest

from recursion_core.plugin_host import wall_linux
from recursion_core.plugin_host.tests.test_wall_linux import (CHILD_TIMEOUT_S, CORE, _install_paths, _interpreter,
                                                              _why_not_here)

MAX_OPTIONS_ADDED = 400  # a bound on the search for the widened list below; test-side only, not a product figure

CHILD = r'''
import ctypes, errno, json, os, sys
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w

def status():
    libc = ctypes.CDLL(None, use_errno=True)
    zero = ctypes.c_ulong(0)
    return {"no_new_privs": libc.prctl(39, zero, zero, zero, zero), "seccomp": libc.prctl(21, zero, zero, zero, zero)}

def read(path):
    try:
        with open(path, "rb") as handle:
            handle.read(1)
        return "read"
    except OSError as exc:
        return errno.errorcode.get(exc.errno, str(exc.errno))

if spec.get("landlock_errno"):  # a stand-in Landlock query: the kernel's call answers -1 with this errno
    real_call, answer = w._call, getattr(errno, spec["landlock_errno"])
    w._call = lambda libc, number, *args: ((-1, answer) if number == w._SYS_LANDLOCK_CREATE_RULESET
                                           else real_call(libc, number, *args))
out = {"before": status(), "outside_before": read(spec["outside"])}
try:
    w.apply_wall(spec["paths"], keep_descriptors=w._descriptors_now(), allow_list=spec.get("allow_list"))
    out["apply"] = "applied"
except w.WallRefused as exc:
    out["apply"], out["detail"] = exc.code, exc.detail
except Exception as exc:
    out["apply"], out["detail"] = type(exc).__name__, str(exc)
out["after"] = status()
out["outside_after"] = read(spec["outside"])
out["applied"], out["failed"] = list(w._STATE["applied"]), w._STATE["failed"]
print(json.dumps(out), flush=True)
'''


def run_before_change_child(folder: str, **spec) -> dict:
    """The child's JSON line for one call of apply_wall over the install paths (and ``extra_paths``)."""
    outside = os.path.join(folder, "outside.txt")
    with open(outside, "w", encoding="utf-8") as handle:
        handle.write("outside the paths the wall names")
    spec = {"core": str(CORE), "outside": outside, "paths": _install_paths() + spec.pop("extra_paths", []), **spec}
    child = subprocess.run(_interpreter() + ["-c", CHILD, json.dumps(spec)], capture_output=True, text=True,
                           timeout=CHILD_TIMEOUT_S, cwd=folder, env={"HOME": folder, "TMPDIR": folder})
    lines = child.stdout.strip().splitlines()
    if child.returncode != 0 or not lines:
        raise AssertionError(f"the child ended {child.returncode}: {child.stderr[-1500:]}")
    return json.loads(lines[-1])


def widened_list_that_overflows(folder: str) -> tuple[str, int, str]:
    """An allow list written in ``folder``: the shipped list with the fewest distinct prctl options added that make
    the program's jumps unable to reach their targets on this host. (path, options added, build_filter's error)."""
    with open(wall_linux.ALLOW_LIST_FILE, encoding="utf-8") as handle:
        shipped = json.load(handle)
    arch, abi = wall_linux._arch(), wall_linux._landlock_abi(wall_linux._libc())  # a query only
    base = list(shipped.get("prctl_options", []))
    used = {entry["option"] for entry in base} | set(wall_linux.DENIED_PRCTL_OPTIONS.values())
    path, added, option = os.path.join(folder, "widened-list.json"), [], 100000
    for count in range(1, MAX_OPTIONS_ADDED + 1):
        while option in used:
            option += 1
        used.add(option)
        entry = dict.fromkeys(wall_linux._ALLOW_OPTION_KEYS)
        entry.update(option=option, name=f"TEST_{option}", reason="an option of this test only")
        added.append(entry)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(dict(shipped, prctl_options=base + added), handle)
        try:
            wall_linux.build_filter(arch, abi, wall_linux.load_allow_list(path)["rows"])
        except ValueError as exc:
            return path, count, str(exc)
    raise AssertionError(f"no list of up to {MAX_OPTIONS_ADDED} added options overflows the program")


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class AListWhoseProgramCannotBeBuiltIsRefusedBeforeAnyChangeTests(unittest.TestCase):

    def test_a_widened_list_whose_jumps_overflow_is_refused_with_nothing_changed(self):
        with tempfile.TemporaryDirectory() as folder:
            path, added, error = widened_list_that_overflows(folder)
            result = run_before_change_child(folder, allow_list=path)
        self.assertIn("cannot reach", error, "the list is one build_filter cannot turn into a program")
        self.assertEqual(result["apply"], "wall_allow_list_refused", result.get("detail"))
        self.assertIn(path, result["detail"])
        self.assertIn("cannot be handed", result["detail"])
        self.assertEqual((result["applied"], result["failed"]), ([], None), "no step of the wall was applied")
        self.assertEqual(result["after"], result["before"], "no no-new-privileges and no filter")
        self.assertEqual((result["outside_before"], result["outside_after"]), ("read", "read"), "no Landlock")
        self.assertGreater(added, 0)


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class APathHoldingANulByteIsRefusedBeforeAnyChangeTests(unittest.TestCase):
    """The kernel reads a path up to its first NUL byte, so a path holding one would have the wall grant the folder
    before it, which the caller did not name."""

    def test_a_path_holding_a_nul_byte_is_refused_with_nothing_changed(self):
        with tempfile.TemporaryDirectory() as folder:
            granted = os.path.join(folder, "granted")
            os.mkdir(granted)
            cases = {"after a folder, before a name": granted + "\0/no-such-name",
                     "in the middle of the path": folder + "/\0granted",
                     "at the end": granted + "\0"}
            for case, path in cases.items():
                with self.subTest(case=case):
                    result = run_before_change_child(folder, extra_paths=[path])
                    self.assertEqual(result["apply"], "ValueError", result.get("detail"))
                    self.assertIn("NUL byte", result["detail"])
                    self.assertEqual((result["applied"], result["failed"]), ([], None), "no step of the wall was applied")
                    self.assertEqual(result["after"], result["before"], "no no-new-privileges and no filter")
                    self.assertEqual((result["outside_before"], result["outside_after"]), ("read", "read"), "no Landlock")


KERNEL_CAUSE = "this kernel gives no Landlock"
FILTER_CAUSE = "a filter around Recursion refuses it"


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class NoLandlockNamesBothCausesAndTheErrnoTests(unittest.TestCase):
    """A Landlock query that gives no ABI reads the same from a kernel without Landlock and from a filter around the
    process that refuses the call (it can answer ENOSYS as well as EPERM): the refusal names both, and the errno."""

    def test_a_query_answered_enosys_or_eperm_is_refused_naming_both_causes_and_its_errno(self):
        for name in ("ENOSYS", "EPERM"):
            with self.subTest(errno=name), tempfile.TemporaryDirectory() as folder:
                result = run_before_change_child(folder, landlock_errno=name)
                self.assertEqual(result["apply"], "landlock_unavailable", result.get("detail"))
                self.assertIn(KERNEL_CAUSE, result["detail"])
                self.assertIn(FILTER_CAUSE, result["detail"])
                self.assertIn(name, result["detail"])
                self.assertEqual((result["applied"], result["failed"]), ([], None), "no step of the wall was applied")
                self.assertEqual(result["after"], result["before"], "no no-new-privileges and no filter")

    def test_no_words_of_the_module_give_the_kernel_alone_as_the_cause(self):
        for key, words in wall_linux.WORDS.items():
            if "no Landlock" in words:
                with self.subTest(words=key):
                    self.assertIn("a filter around Recursion", words)
