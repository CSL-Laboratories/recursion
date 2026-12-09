"""The filter is an allow list read from data: what it names is let through, everything else is refused.

Walls are applied in CHILD processes only, each in a temporary folder of the test's own; every allow list a test
gives the wall is a copy of the shipped one that the test wrote in its own temporary folder.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.plugin_host import wall_linux
from recursion_core.plugin_host.tests.test_wall_linux import CORE, _interpreter, _why_not_here
from recursion_core.plugin_host.tests.test_wall_linux_proof import _run_program

CHILD_TIMEOUT_S = 120  # a bound on one child process of this test; test-side only, not a product figure
# Ten calls the refusals by name do not name, that neither the wall's tests nor the interpreter need, each harmless
# with these arguments and answered without EPERM where nothing refuses it (x86_64 number, aarch64 number, arguments).
TEN = {
    "personality": (135, 92, (0xFFFFFFFF,)),          # read the persona only
    "kcmp": (312, 272, ("pid", "pid", 1, 0, 0)),      # KCMP_VM of this process with itself
    "statmount": (457, 457, (0, 0, 0, 0)),            # a mount-listing call below the tables' top: EFAULT (ENOSYS before 6.8)
    "listmount": (458, 458, (0, 0, 0, 0)),            # the other one: EFAULT (ENOSYS before 6.8)
    "memfd_create": (319, 279, (0, 0)),               # no name: EFAULT
    "set_mempolicy": (238, 237, (0, 0, 0)),           # MPOL_DEFAULT: what the process has already
    "munlockall": (152, 231, ()),                     # the process locks nothing
    "sched_rr_get_interval": (148, 127, (0, 0)),      # no place for the answer: EFAULT
    "ioprio_get": (252, 31, (1, 0)),                  # the caller's own priority
    "cachestat": (451, 451, (-1, 0, 0, 0)),           # no descriptor: EBADF (ENOSYS before Linux 6.5)
}
PLANTED = {"call": "kcmp", "x86_64": 312, "aarch64": 272, "reason": "planted by the test: a row the shipped list does not hold",
           "recorded": [], "beyond_recording": "planted by the test"}

CHILD = r'''
import ctypes, json, os, socket, sys, threading, time
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
ARCH = 0 if w._arch() == "x86_64" else 1

def call(numbers, args):
    args = [os.getpid() if a == "pid" else a for a in args]
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(numbers[ARCH]), *(ctypes.c_long(a) for a in args))
    return 0 if result >= 0 else ctypes.get_errno()

def step(act):
    try:
        act()
        return 0
    except OSError as exc:
        return exc.errno or -1

out = {}
here, there = socket.socketpair()  # the channel, made before the wall and kept
if spec["mode"] != "control":
    try:
        w.apply_wall(spec["paths"], keep_descriptors=(1, 2, here.fileno(), there.fileno()),
                     **({"allow_list": spec["list"]} if spec.get("list") else {}))
        out["apply"] = "applied"
        out["allow_list"] = w._STATE.get("allow_list")
    except w.WallRefused as exc:
        out["apply"], out["detail"], out["applied"] = exc.code, exc.detail, list(w._STATE["applied"])
        with open("/proc/self/status") as handle:
            out["status"] = {k: v.strip() for k, v in (l.split(":", 1) for l in handle) if k in ("NoNewPrivs", "Seccomp")}
        print(json.dumps(out))
        sys.exit(0)
out["ten"] = {name: call(numbers, args) for name, numbers, args in spec["ten"]}
if spec.get("planted"):
    out["planted"] = call(spec["planted"], ("pid", "pid", 1, 0, 0))

def imports():
    import decimal, email.parser, fractions, json as _j, statistics, xml.dom.minidom  # noqa: F401
    xml.dom.minidom.parseString("<a><b/></a>")
    str(decimal.Decimal(1) / 7)

def threads():
    done = threading.Event()
    worker = threading.Thread(target=done.set)
    worker.start()
    worker.join(5)
    if not done.is_set():
        raise OSError(-2, "the thread did not run")

def fork():
    pid = os.fork()
    if pid == 0:
        os._exit(7)
    if os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) != 7:
        raise OSError(-3, "the child did not end as asked")

def pipe():
    r, wr = os.pipe()
    os.write(wr, b"through")
    if os.read(r, 16) != b"through":
        raise OSError(-4, "the pipe lost its bytes")
    os.close(r)
    os.close(wr)

def channel():
    here.sendall(b"question")
    if there.recv(16) != b"question":
        raise OSError(-5, "the channel lost its bytes")

def waits():
    import selectors
    time.sleep(0.01)
    with selectors.DefaultSelector() as sel:
        sel.register(there, selectors.EVENT_READ)
        sel.select(0)
    time.monotonic()
    os.getrandom(8)

out["steps"] = {name: step(act) for name, act in (("imports", imports), ("threads", threads), ("fork", fork),
                                                     ("pipe", pipe), ("channel", channel), ("waits", waits))}
print(json.dumps(out))
'''


def _shipped() -> dict:
    with open(wall_linux.ALLOW_LIST_FILE, encoding="utf-8") as handle:
        return json.load(handle)


def run_child(mode: str, rows=None, planted=False) -> dict:
    """Run CHILD in ``mode`` (control: no wall), with the allow list ``rows`` written to a file of the test's own
    (None: the shipped list); the child's last line of output (JSON)."""
    with tempfile.TemporaryDirectory() as top:
        spec = {"core": str(CORE), "mode": mode, "paths": sorted({sys.base_prefix, sys.prefix}),
                "ten": [[name, [x, a], list(args)] for name, (x, a, args) in TEN.items()]}
        if rows is not None:
            spec["list"] = os.path.join(top, "allow.json")
            with open(spec["list"], "w", encoding="utf-8") as handle:
                json.dump(dict(_shipped(), rows=rows), handle)
        if planted:
            spec["planted"] = [PLANTED["x86_64"], PLANTED["aarch64"]]
        child = subprocess.run(_interpreter() + ["-c", CHILD, json.dumps(spec)], capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, timeout=CHILD_TIMEOUT_S, cwd=top, env={"HOME": top, "TMPDIR": top})
    lines = child.stdout.strip().splitlines()
    if child.returncode != 0 or not lines:
        raise AssertionError(f"the child ({mode}) ended {child.returncode}: {child.stderr[-1500:]}")
    return json.loads(lines[-1])


class TheAllowListIsDataTests(unittest.TestCase):

    def test_the_shipped_list_loads_and_every_row_carries_its_reason(self):
        allow = wall_linux.load_allow_list()
        self.assertEqual((allow["shipped"], allow["added"], allow["removed"]), (True, [], []))
        self.assertEqual(len(allow["rows"]), 187)
        for row in allow["rows"]:
            with self.subTest(call=row["call"]):
                self.assertTrue(row["reason"].strip())
                self.assertEqual(row.get("check"), wall_linux._required_check(row["call"]))
                self.assertNotIn(row["call"], wall_linux._refused_by_name())

    def test_the_list_is_not_wider_than_the_recording_and_the_rows_with_a_written_reason(self):
        rows = wall_linux.load_allow_list()["rows"]
        recorded = [row["call"] for row in rows if row["recorded"]]
        wider = [row["call"] for row in rows if not row["recorded"]]
        self.assertEqual((len(recorded), len(wider)), (66, 121))
        for row in rows:
            with self.subTest(call=row["call"]):
                if row["recorded"]:
                    self.assertTrue(set(row["recorded"]) <= {"cpython-3.12-x86_64", "cpython-3.14t-x86_64"})
                else:
                    self.assertTrue(row["beyond_recording"].strip(), "a row wider than the recording says why")
        for name in TEN:
            self.assertNotIn(name, {row["call"] for row in rows}, "the ten calls are off the list")

    def test_a_list_that_cannot_be_used_is_refused_with_words(self):
        shipped = _shipped()
        rows = shipped["rows"]
        by = {row["call"]: row for row in rows}
        bad = {
            "missing": None,
            "not json": "{",
            "other form": json.dumps({"format": "something else", "rows": rows}),
            "emptied": json.dumps(dict(shipped, rows=[])),
            "no reason": json.dumps(dict(shipped, rows=rows + [dict(PLANTED, reason="")])),
            "reason left out": json.dumps(dict(shipped, rows=rows + [{k: v for k, v in PLANTED.items() if k != "reason"}])),
            "wider without a written reason": json.dumps(dict(shipped, rows=rows + [dict(PLANTED, beyond_recording="")])),
            "a call refused by name": json.dumps(dict(shipped, rows=rows + [dict(PLANTED, call="socket", x86_64=41, aarch64=198)])),
            "the number of a call refused by name": json.dumps(dict(shipped, rows=rows + [dict(PLANTED, x86_64=41)])),
            "a check dropped": json.dumps(dict(shipped, rows=[dict(r, check=None) if r["call"] == "clone" else r for r in rows])),
            "a number above the tables": json.dumps(dict(shipped, rows=rows + [dict(PLANTED, x86_64=470)])),
            "a number not the table's": json.dumps(dict(shipped, rows=[dict(r, x86_64=73) if r["call"] == "fcntl" else r for r in rows])),
            "a call twice": json.dumps(dict(shipped, rows=rows + [by["read"]])),
            "no number": json.dumps(dict(shipped, rows=rows + [dict(PLANTED, x86_64=None, aarch64=None)])),
            "an unknown key": json.dumps(dict(shipped, rows=rows + [dict(PLANTED, allow_everything=True)])),
        }
        with tempfile.TemporaryDirectory() as top:
            for name, text in bad.items():
                path = os.path.join(top, name.replace(" ", "-") + ".json")
                if text is not None:
                    with open(path, "w", encoding="utf-8") as handle:
                        handle.write(text)
                with self.subTest(case=name):
                    with self.assertRaises(wall_linux.WallRefused) as caught:
                        wall_linux.load_allow_list(path)
                    self.assertEqual(caught.exception.code, "wall_allow_list_refused")
                    self.assertIn(path, caught.exception.detail)
                    self.assertIn("so it changed nothing in this process", caught.exception.detail)
                    self.assertIn("Give the sandbox the list shipped beside it", caught.exception.detail)

    def test_a_widened_list_is_named_as_not_the_shipped_one(self):
        with tempfile.TemporaryDirectory() as top:
            path = os.path.join(top, "allow.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(dict(_shipped(), rows=_shipped()["rows"] + [PLANTED]), handle)
            allow = wall_linux.load_allow_list(path)
        self.assertEqual((allow["shipped"], allow["added"], allow["removed"], len(allow["rows"])), (False, ["kcmp"], [], 188))


class TheProgramIsTheListTests(unittest.TestCase):

    def test_what_the_list_names_is_let_through_and_nothing_else(self):
        rows = wall_linux.load_allow_list()["rows"]
        for arch in ("x86_64", "aarch64"):
            program = wall_linux._filter(arch, 3)
            with self.subTest(arch=arch):
                for row in rows:
                    if row[arch] is not None and row.get("check") in (None, "landlock_truncate"):
                        self.assertEqual(_run_program(program, row[arch], arch=arch), "allow", row["call"])
                for name, (x86, arm, _) in TEN.items():
                    self.assertEqual(_run_program(program, x86 if arch == "x86_64" else arm, arch=arch), "eperm", name)
                read = {"x86_64": 0, "aarch64": 63}[arch]
                self.assertEqual(_run_program(program, read, arch=arch), "allow")
                for other in (0x40000003, 0x40000028, 0xC00000B7 if arch == "x86_64" else 0xC000003E):
                    self.assertEqual(_run_program(program, read, arch=arch, audit_arch=other), "eperm", hex(other))
                top = wall_linux._newest_call(arch)
                for number in (top + 1, 0x3FFFFFFF):
                    self.assertEqual(_run_program(program, number, arch=arch), "eperm", number)

    def test_an_added_row_is_let_through_by_the_program(self):
        rows = wall_linux.load_allow_list()["rows"] + (PLANTED,)
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                self.assertEqual(_run_program(wall_linux._filter(arch, 3, rows), PLANTED[arch], arch=arch), "allow")
                self.assertEqual(_run_program(wall_linux._filter(arch, 3), PLANTED[arch], arch=arch), "eperm")


# Each call whose arguments the wall checks, with arguments its check refuses (x86_64 and aarch64 alike): a row that
# renames the call keeps the number, and the number alone must bring the check.
CHECKED = {
    "prctl": (wall_linux.DENIED_PRCTL_OPTIONS["PR_SET_DUMPABLE"], 1, 0),
    "futex": (0, 1, 1),                                      # FUTEX_WAKE without the private flag: a shared wake
    "fcntl": (0, wall_linux.DENIED_FCNTL_COMMANDS["F_SETOWN"], 1),
    "clone": (wall_linux.NAMESPACE_CLONE_FLAGS, 0, 0),
    "prlimit64": (4242, 7, 0),                               # another process's limits
    "setpriority": (0, 4242, 0),                             # another process's priority
    "ioctl": (0, wall_linux.DENIED_IOCTL_COMMANDS["FIOASYNC"], 0),
    "sendto": (3, 0, 0, 0, 4096),                            # a datagram to an address of its choosing
    "openat": (-100, 0, wall_linux._O_TRUNC | 1),            # truncation where Landlock cannot refuse it
}
# The shipped program for both arches, below and from Landlock ABI 3: (digest, instructions).
SHIPPED_PROGRAM = {
    ("x86_64", 1): ("sha256:63fdcab104b699b399df00900d0c02a27a351e1bc6a24622a4d78a64028706f1", 410),
    ("x86_64", 3): ("sha256:2f49cd34d978e01253f12ef96ae598011ba12b5f103eea807fc9f3788e0638e4", 405),
    ("aarch64", 1): ("sha256:ef572f87c94fa015f786c1f3a7e18c51d9e2b1c30917193db95c2f76dded755a", 373),
    ("aarch64", 3): ("sha256:af5c61a489f3d6c782e4a91d83a719ca34486e5b0300fec0134cbf2e2e79582e", 369),
}


def _renamed(rows, call, **change) -> list:
    """``rows`` with ``call``'s row renamed ``unchecked_<call>`` and its check taken away (its numbers kept)."""
    return [dict(row, call=f"unchecked_{call}", check=None, **change) if row["call"] == call else row for row in rows]


class TheNumberIsTheCallTests(unittest.TestCase):
    """A call is its number: a row cannot rename a call the wall checks and so take the check away."""

    def test_renamed_checked_syscall_is_refused_in_allow_list(self):
        rows = _shipped()["rows"]
        by = {row["call"]: row for row in rows}
        cases = {f"{call} renamed": (call, _renamed(rows, call))
                 for call in ("prctl", "futex", "fcntl", "clone", "openat")}
        cases["prctl renamed with its x86_64 number only"] = ("prctl", _renamed(rows, "prctl", aarch64=None))
        cases["prctl renamed with its aarch64 number only"] = ("prctl", _renamed(rows, "prctl", x86_64=None))
        planted = dict(PLANTED, call="planted_by_the_test", x86_64=by["prctl"]["x86_64"], aarch64=None)
        cases["the number of prctl on a row of another name"] = (
            "prctl", [row for row in rows if row["call"] != "prctl"] + [planted])
        with tempfile.TemporaryDirectory() as top:
            for name, (call, changed) in cases.items():
                path = os.path.join(top, name.replace(" ", "-") + ".json")
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(dict(_shipped(), rows=changed), handle)
                with self.subTest(case=name):
                    with self.assertRaises(wall_linux.WallRefused) as caught:
                        wall_linux.load_allow_list(path)
                    self.assertEqual(caught.exception.code, "wall_allow_list_refused")
                    self.assertIn(f"which must be named {call!r}", caught.exception.detail)
                    self.assertIn(path, caught.exception.detail)

    def test_filter_enforces_checks_by_number_even_for_renamed_synthetic_rows(self):
        rows = _shipped()["rows"]
        for call, args in CHECKED.items():
            renamed = _renamed(rows, call)
            for arch in ("x86_64", "aarch64"):
                number = dict(wall_linux._NR[arch], **wall_linux._NR_MORE[arch])[call]
                for abi in (1, 3):
                    with self.subTest(call=call, arch=arch, abi=abi):
                        program = wall_linux._filter(arch, abi, renamed)
                        # the renamed row compiles to the very program of the row under its own name: the check is
                        # bound by number and the number never joins the calls let through whole
                        self.assertEqual(program, wall_linux._filter(arch, abi, rows))
                        if call != "openat" or abi < wall_linux._TRUNCATE_ABI:
                            self.assertEqual(_run_program(program, number, args=args, arch=arch), "eperm")

    def test_shipped_allow_list_filter_unchanged(self):
        self.assertTrue(wall_linux.load_allow_list()["shipped"])
        for (arch, abi), (digest, instructions) in SHIPPED_PROGRAM.items():
            with self.subTest(arch=arch, abi=abi):
                record = wall_linux.build_filter(arch, abi)["filter_program"]
                self.assertEqual((record["digest"], record["instructions"]), (digest, instructions))
                program = wall_linux._filter(arch, abi)
                numbers = dict(wall_linux._NR[arch], **wall_linux._NR_MORE[arch])
                self.assertEqual(_run_program(program, numbers["prctl"], args=CHECKED["prctl"], arch=arch), "eperm")
                self.assertEqual(_run_program(program, numbers["futex"], args=CHECKED["futex"], arch=arch), "eperm")
                self.assertEqual(_run_program(program, numbers["prctl"], args=(1, 0, 0), arch=arch), "allow")
                self.assertEqual(_run_program(program, numbers["futex"], args=(0, 129, 1), arch=arch), "allow")


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class TheAllowListBehindTheWallTests(unittest.TestCase):

    def test_ten_calls_off_the_list_are_refused_after_the_wall_and_answered_in_the_control(self):
        control, walled = run_child("control"), run_child("walled")
        self.assertEqual(walled["apply"], "applied")
        self.assertEqual({name: errno_ != 1 for name, errno_ in control["ten"].items()}, dict.fromkeys(TEN, True),
                         f"the control answers without EPERM: {control['ten']}")
        self.assertEqual(walled["ten"], dict.fromkeys(TEN, 1), "each refused EPERM by the wall")

    def test_ordinary_python_works_behind_the_allow_list(self):
        walled = run_child("walled")
        self.assertEqual(walled["apply"], "applied")
        self.assertEqual(walled["steps"], dict.fromkeys(("imports", "threads", "fork", "pipe", "channel", "waits"), 0))
        self.assertEqual(walled["allow_list"], {"file": wall_linux.ALLOW_LIST_FILE, "shipped": True, "added": [],
                                                "removed": [], "rows": 187})

    def test_a_list_without_a_row_the_run_needs_fails_loudly(self):
        rows = [row for row in _shipped()["rows"] if row["call"] not in ("pipe", "pipe2")]
        walled = run_child("walled", rows)
        self.assertEqual(walled["apply"], "applied")
        self.assertEqual(walled["steps"]["pipe"], 1, "the pipe is refused EPERM: the run fails, and says so")
        self.assertEqual((walled["allow_list"]["shipped"], walled["allow_list"]["removed"]), (False, ["pipe", "pipe2"]))

    def test_an_emptied_list_refuses_the_wall_before_any_change(self):
        walled = run_child("walled", [])
        self.assertEqual((walled["apply"], walled["applied"]), ("wall_allow_list_refused", []))
        self.assertEqual(walled["status"], {"NoNewPrivs": "0", "Seccomp": "0"})
        self.assertIn("cannot be used", walled["detail"])

    def test_one_row_added_lets_its_call_through_and_the_list_is_named_as_not_shipped(self):
        walled = run_child("walled", _shipped()["rows"] + [PLANTED], planted=True)
        self.assertEqual(walled["apply"], "applied")
        self.assertEqual(walled["planted"], 0, "the planted call is let through by its row")
        self.assertEqual(walled["ten"]["personality"], 1)
        self.assertEqual((walled["allow_list"]["shipped"], walled["allow_list"]["added"]), (False, ["kcmp"]))


def _refusal(path) -> tuple:
    """(code, detail) of the refusal of the list at ``path``, read with no list checked before it."""
    with mock.patch.dict(wall_linux._ALLOW_SEEN, clear=True):
        try:
            wall_linux.load_allow_list(path)
        except wall_linux.WallRefused as exc:
            return exc.code, exc.detail
    raise AssertionError(f"{path} was not refused")


def _state(file) -> tuple:
    """What a read of the list at ``file`` leaves beside the rows: its prctl options, futex operations, row digests."""
    return wall_linux._ALLOW_OPTIONS[file], wall_linux._ALLOW_FUTEX[file], dict(wall_linux._ALLOW_DIGESTS[file])


class TheListIsReadAfreshTests(unittest.TestCase):
    """A list checked once is not checked again in full while its bytes and the wall's tables are the same, and that
    changes nothing a caller can see: the file is read on every call, a caller holds rows no other call returns, and a
    list changed on disk in any byte is checked whole again and refused in the same words."""

    def setUp(self):
        patcher = mock.patch.dict(wall_linux._ALLOW_SEEN, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_repeated_reads_give_the_same_list_and_digests(self):
        first = wall_linux.load_allow_list()
        first_state = _state(wall_linux.ALLOW_LIST_FILE)
        self.assertEqual(len(wall_linux._ALLOW_SEEN), 1, "the shipped list is checked once and kept by its bytes")
        for _ in range(3):
            again = wall_linux.load_allow_list()
            self.assertEqual(again, first)
            self.assertEqual(_state(wall_linux.ALLOW_LIST_FILE), first_state)
            self.assertEqual((again["shipped"], again["added"], again["removed"], len(again["rows"])), (True, [], [], 187))
            self.assertEqual(json.dumps(again["rows"], sort_keys=True), json.dumps(first["rows"], sort_keys=True))
            self.assertTrue(all(a is not b for a, b in zip(again["rows"], first["rows"])), "no row is shared")
        self.assertEqual(len(wall_linux._ALLOW_SEEN), 1)
        for (arch, abi), (digest, instructions) in SHIPPED_PROGRAM.items():
            with self.subTest(arch=arch, abi=abi):
                record = wall_linux.build_filter(arch, abi)["filter_program"]
                self.assertEqual((record["digest"], record["instructions"]), (digest, instructions))

    def test_a_list_given_by_path_reads_the_same_as_the_list_beside_the_wall(self):
        with tempfile.TemporaryDirectory() as top:
            path = os.path.join(top, "allow.json")
            with open(wall_linux.ALLOW_LIST_FILE, "rb") as source, open(path, "wb") as copy:
                copy.write(source.read())
            beside, given = wall_linux.load_allow_list(), wall_linux.load_allow_list(path)
            self.assertEqual(len(wall_linux._ALLOW_SEEN), 1, "the same bytes are one list, wherever they lie")
            self.assertEqual({k: v for k, v in given.items() if k != "file"},
                             {k: v for k, v in beside.items() if k != "file"})
            self.assertEqual((given["file"], _state(path)), (path, _state(wall_linux.ALLOW_LIST_FILE)))

    def test_a_caller_changing_what_it_was_given_changes_no_later_read(self):
        fresh = wall_linux.load_allow_list()
        expected = json.loads(json.dumps(fresh))
        for _ in range(2):
            given = wall_linux.load_allow_list()
            for row in given["rows"]:
                row["call"], row["reason"] = "changed_by_the_caller", ""
                row.pop("check", None)
                if isinstance(row.get("options"), tuple):
                    row["options"] = ()
                if isinstance(row.get("operations"), tuple):
                    row["operations"] = ()
            given["added"].append("changed_by_the_caller")
            given["removed"].append("read")
            for row in wall_linux._read_allow_list(wall_linux.ALLOW_LIST_FILE):
                row.clear()
            wall_linux._ALLOW_DIGESTS[wall_linux.ALLOW_LIST_FILE]["read"] = "changed by the caller"
            wall_linux._ALLOW_DIGESTS[wall_linux.ALLOW_LIST_FILE].pop("write")
            again = wall_linux.load_allow_list()
            self.assertEqual(json.loads(json.dumps(again)), expected)
            self.assertEqual((again["shipped"], again["added"], again["removed"]), (True, [], []))
            self.assertEqual(again["digest"], fresh["digest"])

    def test_a_list_changed_on_disk_is_checked_again_and_refused_in_the_same_words(self):
        shipped = _shipped()
        rows = shipped["rows"]
        with tempfile.TemporaryDirectory() as top:
            path = os.path.join(top, "allow.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(shipped, handle)
            self.assertTrue(wall_linux.load_allow_list(path)["shipped"])
            with open(path, "rb") as handle:
                good = handle.read()
            # a reason changed by one letter is still a usable list, and no longer the shipped one
            widened = good.replace(b'"reason": "', b'"reason": "X', 1)
            self.assertNotEqual(widened, good)
            with open(path, "wb") as handle:
                handle.write(widened)
            changed = wall_linux.load_allow_list(path)
            self.assertFalse(changed["shipped"])
            self.assertEqual(len(changed["added"]), 1)
            tampered = {
                "cut short": good[: len(good) // 2],
                "one byte not UTF-8": good[:-2] + b"\xff" + good[-1:],
                "emptied": json.dumps(dict(shipped, rows=[])).encode(),
                "a call refused by name": json.dumps(dict(shipped, rows=rows + [
                    dict(PLANTED, call="socket", x86_64=41, aarch64=198)])).encode(),
                "the number of a call refused by name": json.dumps(dict(shipped, rows=rows + [
                    dict(PLANTED, x86_64=41)])).encode(),
                "a number above the tables": json.dumps(dict(shipped, rows=rows + [dict(PLANTED, x86_64=470)])).encode(),
                "a check dropped": json.dumps(dict(shipped, rows=[
                    dict(r, check=None) if r["call"] == "clone" else r for r in rows])).encode(),
                "renamed prctl": json.dumps(dict(shipped, rows=_renamed(rows, "prctl"))).encode(),
            }
            for name, text in tampered.items():
                with self.subTest(case=name):
                    with open(path, "wb") as handle:
                        handle.write(good)
                    self.assertTrue(wall_linux.load_allow_list(path)["shipped"], "the good bytes, checked before")
                    with open(path, "wb") as handle:
                        handle.write(text)
                    expected = _refusal(path)
                    self.assertEqual(expected[0], "wall_allow_list_refused")
                    for _ in range(2):
                        with self.assertRaises(wall_linux.WallRefused) as caught:
                            wall_linux.load_allow_list(path)
                        self.assertEqual((caught.exception.code, caught.exception.detail), expected)
            os.remove(path)
            with self.assertRaises(wall_linux.WallRefused) as caught:
                wall_linux.load_allow_list(path)
            self.assertIn("it cannot be read", caught.exception.detail)

    def test_a_list_checked_against_other_tables_is_checked_again(self):
        self.assertTrue(wall_linux.load_allow_list()["shipped"])
        with mock.patch.object(wall_linux, "DENIED_CALLS", wall_linux.DENIED_CALLS + ("read",)):
            with self.assertRaises(wall_linux.WallRefused) as caught:
                wall_linux.load_allow_list()
        self.assertIn("names a call the wall refuses by name", caught.exception.detail)
        self.assertTrue(wall_linux.load_allow_list()["shipped"])

    def test_the_lists_kept_are_bounded(self):
        with tempfile.TemporaryDirectory() as top:
            for number in range(wall_linux._ALLOW_SEEN_MAX + 5):
                path = os.path.join(top, f"allow-{number}.json")
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(dict(_shipped(), rows=_shipped()["rows"] + [dict(PLANTED, reason=f"planted {number}")]),
                              handle)
                self.assertEqual(wall_linux.load_allow_list(path)["added"], ["kcmp"])
                self.assertLessEqual(len(wall_linux._ALLOW_SEEN), wall_linux._ALLOW_SEEN_MAX)
        self.assertEqual(len(wall_linux._ALLOW_SEEN), wall_linux._ALLOW_SEEN_MAX)

    def test_concurrent_readers_on_same_path_do_not_poison_cache(self):
        shipped = _shipped()
        self.assertGreaterEqual(len(shipped["prctl_options"]), 2)
        self.assertGreaterEqual(len(shipped["futex_operations"]), 2)
        original_bytes = json.dumps(shipped, separators=(",", ":")).encode("utf-8")
        with open(wall_linux.ALLOW_LIST_FILE, "rb") as handle:
            self.assertNotEqual(original_bytes, handle.read())
        alternate = dict(
            shipped,
            rows=shipped["rows"] + [PLANTED],
            prctl_options=shipped["prctl_options"][:-1],
            futex_operations=shipped["futex_operations"][:-1],
        )
        alternate_bytes = json.dumps(alternate, separators=(",", ":")).encode("utf-8")

        def by_call(loaded, name):
            return next(row for row in loaded["rows"] if row["call"] == name)

        with tempfile.TemporaryDirectory() as top:
            path = os.path.join(top, "allow.json")
            with open(path, "wb") as handle:
                handle.write(original_bytes)
            expected = wall_linux.load_allow_list(path)
            expected_state = _state(path)
            expected_options = by_call(expected, "prctl")["options"]
            expected_operations = by_call(expected, "futex")["operations"]
            self.assertTrue(expected["shipped"])

            with open(path, "wb") as handle:
                handle.write(alternate_bytes)
            alt_loaded = wall_linux.load_allow_list(path)
            self.assertNotEqual(by_call(alt_loaded, "prctl")["options"], expected_options)
            self.assertNotEqual(by_call(alt_loaded, "futex")["operations"], expected_operations)
            self.assertNotEqual(alt_loaded["digest"], expected["digest"])

            with open(path, "wb") as handle:
                handle.write(original_bytes)

            reader_a_ident = [None]
            paused_once = [False]
            a_paused = threading.Event()
            b_finished = threading.Event()
            wait_ok = [False]

            class PausingSeen(dict):
                def __len__(self):
                    if reader_a_ident[0] is not None and threading.get_ident() == reader_a_ident[0] and not paused_once[0]:
                        paused_once[0] = True
                        a_paused.set()
                        wait_ok[0] = b_finished.wait(timeout=10.0)
                    return super().__len__()

            pausing_seen = PausingSeen()
            reader_a_out = []
            reader_a_err = []

            def reader_a():
                try:
                    reader_a_ident[0] = threading.get_ident()
                    reader_a_out.append(wall_linux.load_allow_list(path))
                except BaseException as exc:
                    reader_a_err.append(exc)

            with mock.patch.object(wall_linux, "_ALLOW_SEEN", pausing_seen):
                # Warm ALLOW_LIST_FILE first so reader A only misses on ``path``.
                wall_linux.load_allow_list()
                thread_a = threading.Thread(target=reader_a)
                thread_a.start()
                self.assertTrue(a_paused.wait(timeout=10.0), "reader A did not pause before cache insert")
                try:
                    with open(path, "wb") as handle:
                        handle.write(alternate_bytes)
                    during_b = wall_linux.load_allow_list(path)
                    self.assertFalse(during_b["shipped"])
                    self.assertEqual(during_b["digest"], alt_loaded["digest"])
                finally:
                    b_finished.set()
                thread_a.join(timeout=10.0)
                self.assertFalse(thread_a.is_alive())
                self.assertTrue(wait_ok[0])
                self.assertEqual(reader_a_err, [])
                self.assertEqual(len(reader_a_out), 1)

                # Restore original bytes and verify later single-threaded reads are unpoisoned.
                with open(path, "wb") as handle:
                    handle.write(original_bytes)
                after = wall_linux.load_allow_list(path)
                self.assertTrue(after["shipped"])
                self.assertEqual((after["added"], after["removed"]), ([], []))
                self.assertEqual(after["digest"], expected["digest"])
                self.assertEqual(by_call(after, "prctl")["options"], expected_options)
                self.assertEqual(by_call(after, "futex")["operations"], expected_operations)
                self.assertEqual(_state(path), expected_state)
                self.assertTrue(reader_a_out[0]["shipped"])
                self.assertEqual(reader_a_out[0]["digest"], expected["digest"])
                self.assertEqual(by_call(reader_a_out[0], "prctl")["options"], expected_options)
                self.assertEqual(by_call(reader_a_out[0], "futex")["operations"], expected_operations)


if __name__ == "__main__":
    unittest.main()
