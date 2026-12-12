"""A wait or wake that is not private reaches no process outside the wall: futex is let through in its private forms
only, each named on the allow list with its reason.

Walls are applied in CHILD processes only, each in a temporary folder of the test's own; the helper a child starts
before its wall is a grandchild that waits a few seconds at most on a page of a file of the install, then ends.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest

from recursion_core.plugin_host import wall_linux
from recursion_core.plugin_host.tests.test_wall_linux import CORE, SCHEMA, _interpreter, _why_not_here
from recursion_core.plugin_host.tests.test_wall_linux_family import PLANTED_TEXT, run_child
from recursion_core.plugin_host.tests.test_wall_linux_proof import _run_program

HELPER_WAIT_S = 3  # how long the test's helper waits to be woken; test-side only, not a product figure
SHARED = {"FUTEX_WAIT": 0, "FUTEX_WAKE": 1, "FUTEX_WAKE_OP": 5, "FUTEX_WAIT_BITSET": 9, "FUTEX_WAKE_BITSET": 10,
          "FUTEX_LOCK_PI": 6, "FUTEX_WAIT|FUTEX_CLOCK_REALTIME": 256}

FUTEX_CHILD = r'''
import ctypes, json, mmap, os, sys, time
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long)
FUTEX = {"x86_64": 202, "aarch64": 98}[w._arch()]  # the kernel's numbers

# a file of the test's own folder: no process of another test maps its pages, so none can wake a wait on them
PAGE = os.path.join(spec["top"], "futex-page")
if not os.path.exists(PAGE):
    with open(PAGE, "wb") as handle:
        handle.write(bytes(mmap.PAGESIZE))

def page_of_the_file():  # a page of that file, mapped shared and read only
    fd = os.open(PAGE, os.O_RDONLY)
    try:
        return libc.mmap(None, mmap.PAGESIZE, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
    finally:
        os.close(fd)

ready_r, ready_w = os.pipe()
first = os.fork()
if first == 0:
    if os.fork() == 0:  # the helper: started before the wall, and no longer a child of the walled process
        os.close(ready_r)
        address = page_of_the_file()
        value = ctypes.c_int.from_address(address).value
        limit = (ctypes.c_long * 2)(spec["wait"], 0)
        os.write(ready_w, b"w")
        ctypes.set_errno(0)
        woken = libc.syscall(ctypes.c_long(FUTEX), ctypes.c_void_p(address), ctypes.c_long(0), ctypes.c_long(value),
                             ctypes.byref(limit), None, ctypes.c_long(0)) == 0
        if woken:
            with open(spec["planted"], "r+b") as handle:  # the test's own file, outside the wall
                handle.write(b"WOKEN!!")
        os._exit(0)
    os._exit(0)
os.waitpid(first, 0)
os.close(ready_w)
os.read(ready_r, 1)
os.close(ready_r)
time.sleep(0.3)
own_page = page_of_the_file()  # mapped before the wall (the wall lets no file outside its paths be read after it)
w.apply_wall(spec["paths"], keep_descriptors=(1, 2))
record = w.probe_wall(spec["canary"], spec["daemon"], write_folder=spec["folder"])
address = own_page  # shared and read only: the lists read at the wall name only maps open for writing
ctypes.set_errno(0)
result = libc.syscall(ctypes.c_long(FUTEX), ctypes.c_void_p(address), ctypes.c_long(1), ctypes.c_long(1), None, None,
                      ctypes.c_long(0))
print(json.dumps({"wake": [result, ctypes.get_errno() if result < 0 else 0], "record": record,
                  "words": w.why_not_proven(record)}))
'''


class FutexOnlyPrivateTests(unittest.TestCase):

    def test_the_program_lets_futex_through_in_its_private_forms_only(self):
        rows = {row["call"]: row for row in wall_linux.load_allow_list()["rows"]}
        self.assertEqual(rows["futex"]["check"], "futex_private")
        operations = rows["futex"]["operations"]
        self.assertTrue(operations)
        self.assertEqual([operation for operation in operations if not operation & 128], [9 | 256],
                         "every listed form is private but the one wait the C library's thread join makes")
        for arch in ("x86_64", "aarch64"):
            program, number = wall_linux._filter(arch, 3), dict(wall_linux._NR[arch], **wall_linux._NR_MORE[arch])["futex"]
            with self.subTest(arch=arch):
                for operation in operations:
                    self.assertEqual(_run_program(program, number, args=(0, operation, 0), arch=arch), "allow", operation)
                for name, operation in SHARED.items():
                    self.assertEqual(_run_program(program, number, args=(0, operation, 0), arch=arch), "eperm", name)
                self.assertEqual(_run_program(program, number, args=(0, 128 | 2, 0), arch=arch), "eperm", "not listed")

    def test_a_list_that_allows_a_form_that_is_not_private_is_refused(self):
        with open(wall_linux.ALLOW_LIST_FILE, encoding="utf-8") as handle:
            shipped = json.load(handle)
        shared = dict(shipped, futex_operations=shipped["futex_operations"] + [
            {"operation": 1, "name": "FUTEX_WAKE", "reason": "planted by the test: a shared wake"}])
        with tempfile.TemporaryDirectory() as top:
            path = os.path.join(top, "allow.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(shared, handle)
            with self.assertRaises(wall_linux.WallRefused) as caught:
                wall_linux.load_allow_list(path)
        self.assertEqual(caught.exception.code, "wall_allow_list_refused")
        self.assertIn("is not a private form", caught.exception.detail)


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class AHelperStartedBeforeTheWallIsNotWokenTests(unittest.TestCase):

    def test_a_wake_on_a_file_page_after_the_wall_reaches_no_helper(self):
        result, head = run_child(FUTEX_CHILD, "futex", wait=HELPER_WAIT_S)
        self.assertEqual(result["wake"], [-1, 1], "a wake that is not private is answered EPERM by the filter")
        self.assertEqual(head, PLANTED_TEXT[:7], "the helper waiting on the same file page was not woken")
        self.assertIs(result["record"]["kernel_surface"], True, "the probe's own wake that is not private was refused")
        self.assertIs(result["record"]["proven"], True, result["words"])


# The person's choice of the one wait that is not private, per plugin: keep (the shipped default) or refuse.
SHARED_WAIT, PRIVATE_WAIT = 9 | 256, 9 | 128 | 256  # FUTEX_WAIT_BITSET with the wall clock, shared and private
WAKE_S, WAIT_S = 8, 2  # how long the test's helper wakes, and each wait of the child; test-side only, not product figures
WORKLOAD_TIMEOUT_S = 30  # a bound on one workload child; test-side only, not a product figure

CHOICE_CHILD = r'''
import ctypes, json, mmap, os, sys, time
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long)
FUTEX = {"x86_64": 202, "aarch64": 98}[w._arch()]  # the kernel's numbers

class Deadline(ctypes.Structure):
    _fields_ = [("s", ctypes.c_long), ("ns", ctypes.c_long)]

# a file of the test's own folder: no process of another test maps its pages, so none can wake a wait on them
PAGE = os.path.join(spec["top"], "futex-page")
if not os.path.exists(PAGE):
    with open(PAGE, "wb") as handle:
        handle.write(bytes(mmap.PAGESIZE))

def page_of_the_file():  # a page of that file, mapped shared and read only
    fd = os.open(PAGE, os.O_RDONLY)
    try:
        return libc.mmap(None, mmap.PAGESIZE, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
    finally:
        os.close(fd)

def wait(address, operation):  # a bitset wait on the wall clock (its deadline is a time of day), any bit
    at = time.time() + spec["wait_s"]
    deadline = Deadline(int(at), int((at % 1) * 1e9))
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(FUTEX), ctypes.c_void_p(address), ctypes.c_long(operation),
                          ctypes.c_long(ctypes.c_int.from_address(address).value), ctypes.byref(deadline), None,
                          ctypes.c_long(0xFFFFFFFF))
    return [result, ctypes.get_errno() if result < 0 else 0]

ready_r, ready_w = os.pipe()
first = os.fork()
if first == 0:
    if os.fork() == 0:  # the helper: started before the wall, no longer a child of the walled process, and wakes
        os.close(ready_r)  # every waiter of the same file page for a few seconds, then ends
        _null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(_null, 1)
        os.dup2(_null, 2)
        os.close(_null)
        address = page_of_the_file()
        os.write(ready_w, b"w")
        end = time.time() + spec["wake_s"]
        while time.time() < end:
            libc.syscall(ctypes.c_long(FUTEX), ctypes.c_void_p(address), ctypes.c_long(1), ctypes.c_long(0x7FFFFFFF),
                         None, None, ctypes.c_long(0))
            time.sleep(0.005)
        os._exit(0)
    os._exit(0)
os.waitpid(first, 0)
os.close(ready_w)
os.read(ready_r, 1)
os.close(ready_r)
mode = spec["mode"]
if mode == "unknown":  # a choice that is neither keep nor refuse
    try:
        w.apply_wall(spec["paths"], keep_descriptors=(1, 2), shared_wait="sometimes")
        print(json.dumps({"refused": None}))
    except w.WallRefused as exc:
        print(json.dumps({"refused": exc.code, "detail": exc.detail, "applied": list(w._STATE["applied"])}))
    sys.exit(0)
own_page = page_of_the_file()  # mapped before the wall (the wall lets no file outside its paths be read after it)
built = []
handed = []  # with the digest
real_call = w._call  # with the digest
def call(libc, number, *args):  # with the digest: the bytes at the address the seccomp call hands the kernel
    if number == w._NR[w._arch()]["seccomp"]:  # with the digest
        fprog = ctypes.cast(args[2], ctypes.POINTER(w._SockFprog)).contents  # with the digest
        handed.append(w._filter_digest(ctypes.string_at(fprog.filter, fprog.len * 8)))  # with the digest
    return real_call(libc, number, *args)  # with the digest
w._call = call  # with the digest
if mode == "spy":  # the program apply_wall loads is built by build_filter, once, with the choice it was given
    real = w.build_filter
    def spy(*args, **kwargs):
        built.append([list(args[3:]), kwargs])
        return real(*args, **kwargs)
    w.build_filter = spy
    w.apply_wall(spec["paths"], keep_descriptors=(1, 2), shared_wait="refuse")
elif mode == "default":
    w.apply_wall(spec["paths"], keep_descriptors=(1, 2))
else:
    w.apply_wall(spec["paths"], keep_descriptors=(1, 2), shared_wait=mode)
record = w.probe_wall(spec["canary"], spec["daemon"], write_folder=spec["folder"])
address = own_page
out = {"shared": wait(address, spec["shared"]), "private": wait(address, spec["private"]), "built": built,
       "record": record, "words": w.why_not_proven(record), "costs": w.what_the_choice_costs(record)}
out.update(in_force=w.filter_program_in_force(), handed=handed)  # with the digest
print(json.dumps(out))
'''


def _choice_child(mode: str) -> dict:
    result, _ = run_child(CHOICE_CHILD, mode, wake_s=WAKE_S, wait_s=WAIT_S, shared=SHARED_WAIT, private=PRIVATE_WAIT)
    return result


class TheChoiceIsBuiltIntoTheOneProgramTests(unittest.TestCase):

    def test_keep_builds_the_program_of_before_and_refuse_refuses_the_shared_wait_only(self):
        operations = {row["call"]: row for row in wall_linux.load_allow_list()["rows"]}["futex"]["operations"]
        for arch in ("x86_64", "aarch64"):
            number = dict(wall_linux._NR[arch], **wall_linux._NR_MORE[arch])["futex"]
            keep, refuse = (wall_linux.build_filter(arch, 3, shared_wait=choice) for choice in ("keep", "refuse"))
            with self.subTest(arch=arch):
                self.assertEqual(keep["program"], wall_linux._filter(arch, 3), "keep is the program of before")
                self.assertEqual(wall_linux.build_filter(arch, 3)["shared_wait"], "keep", "the default is keep")
                self.assertEqual((keep["shared_waits"], refuse["shared_waits"]), ([SHARED_WAIT], []))
                self.assertEqual(len(keep["program"]) - len(refuse["program"]), 1, "one comparison fewer")
                self.assertEqual(_run_program(keep["program"], number, args=(0, SHARED_WAIT, 0), arch=arch), "allow")
                self.assertEqual(_run_program(refuse["program"], number, args=(0, SHARED_WAIT, 0), arch=arch), "eperm")
                for operation in operations:
                    if operation & 128:
                        self.assertEqual(_run_program(refuse["program"], number, args=(0, operation, 0), arch=arch),
                                         "allow", operation)

    def test_a_choice_that_is_neither_keep_nor_refuse_is_refused_with_words_that_name_the_setting(self):
        for value in ("sometimes", "", None, 1, "Keep"):
            with self.subTest(value=value), self.assertRaises(wall_linux.WallRefused) as caught:
                wall_linux.build_filter("x86_64", 3, shared_wait=value)
            self.assertEqual(caught.exception.code, "wall_choice_refused")
            self.assertIn(wall_linux.SHARED_WAIT_ROW, caught.exception.detail)
            self.assertIn("What you can do", caught.exception.detail)


class TheChoiceOfEachPluginTests(unittest.TestCase):

    def test_the_shipped_default_keeps_the_wait_for_every_plugin(self):
        self.assertEqual(wall_linux.SHARED_WAIT_DEFAULT, "keep")
        self.assertEqual(wall_linux.SHARED_WAIT_ROW, "plugin_host.wall.shared_wait_refused")
        answer = wall_linux.shared_wait_for(["acme.notes"])
        self.assertEqual((answer["choice"], answer["refused_for"], answer["words"]), ("keep", [], []))

    def test_a_plugin_named_in_the_setting_is_refused_the_shared_wait(self):
        answer = wall_linux.shared_wait_for(["acme.notes"], ["acme.notes"], installed=["acme.notes"])
        self.assertEqual((answer["choice"], answer["refused_for"], answer["not_installed"]), ("refuse", ["acme.notes"], []))
        self.assertIn("acme.notes", answer["words"][0])

    def test_a_host_of_several_plugins_refuses_if_any_is_set_to_refuse_and_says_which(self):
        answer = wall_linux.shared_wait_for(["acme.notes", "acme.clock"], ["acme.clock"])
        self.assertEqual((answer["choice"], answer["refused_for"]), ("refuse", ["acme.clock"]))
        self.assertIn("because the setting plugin_host.wall.shared_wait_refused names acme.clock", answer["words"][-1])

    def test_a_plugin_in_the_daemons_own_process_is_not_applying_never_kept(self):
        for refused in ((), ("acme.notes",)):
            answer = wall_linux.shared_wait_for(["acme.notes"], refused, walled=False)
            self.assertEqual(answer["choice"], "not_applying")
            self.assertIn("runs inside the daemon's own process", answer["words"][-1])

    def test_a_name_in_the_setting_that_is_not_installed_is_said_with_the_setting(self):
        answer = wall_linux.shared_wait_for(["acme.notes"], ["acme.gone"], installed=["acme.notes"])
        self.assertEqual((answer["choice"], answer["not_installed"]), ("keep", ["acme.gone"]))
        self.assertIn("plugin_host.wall.shared_wait_refused names acme.gone, which is not an installed plugin",
                      answer["words"][0])
        self.assertIn("What you can do", answer["words"][0])

    def test_a_setting_that_is_not_a_list_of_names_is_refused_with_its_name(self):
        for value in ("acme.notes", None, [1], [""], {"acme.notes": True}):
            with self.subTest(value=value), self.assertRaises(wall_linux.WallRefused) as caught:
                wall_linux.shared_wait_for(["acme.notes"], value)
            self.assertEqual(caught.exception.code, "wall_choice_refused")
            self.assertIn(wall_linux.SHARED_WAIT_ROW, caught.exception.detail)


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class TheSharedWaitIsTheChoiceInAWalledChildTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.results = {mode: _choice_child(mode) for mode in ("keep", "refuse", "default")}

    def test_the_shared_wait_goes_through_under_keep_and_is_refused_under_refuse(self):
        keep, refuse = self.results["keep"], self.results["refuse"]
        self.assertEqual(keep["shared"], [0, 0], "under keep a helper started before the wall wakes the shared wait")
        self.assertEqual(refuse["shared"], [-1, errno.EPERM], "under refuse the filter answers the shared wait EPERM")
        for mode in ("keep", "refuse"):
            self.assertEqual(self.results[mode]["private"], [-1, errno.ETIMEDOUT],
                             f"under {mode} the private form works and no wake of the helper reaches it")

    def test_each_record_names_its_choice(self):
        keep, refuse = self.results["keep"]["record"], self.results["refuse"]["record"]
        self.assertEqual((wall_linux._choice_of(keep), keep["shared_waits_allowed"]), ("keep", [SHARED_WAIT]))
        self.assertEqual((wall_linux._choice_of(refuse), refuse["shared_waits_allowed"]), ("refuse", []))
        self.assertIs(refuse["allow_list"]["shipped"], True, "refuse narrows the shipped list; it adds no row")
        self.assertIn("shared_futex_wait", keep["limits_of_proven"])
        self.assertNotIn("shared_futex_wait", refuse["limits_of_proven"])
        for mode in ("keep", "refuse"):
            self.assertIs(self.results[mode]["record"]["proven"], True, self.results[mode]["words"])
        self.assertEqual(self.results["keep"]["costs"], [])
        self.assertEqual(self.results["refuse"]["costs"], wall_linux.what_the_choice_costs(refuse))
        self.assertEqual(len(self.results["refuse"]["costs"]), 3)

    def test_the_default_is_keep(self):
        default = self.results["default"]
        self.assertEqual(wall_linux._choice_of(default["record"]), "keep")
        self.assertEqual(default["record"]["shared_waits_allowed"], [SHARED_WAIT])
        self.assertEqual(default["shared"], [0, 0])

    def test_apply_wall_loads_the_program_build_filter_builds_with_the_choice(self):
        spied = _choice_child("spy")
        self.assertEqual(spied["built"], [[["refuse"], {}]], "one build, with the choice given to apply_wall")
        self.assertEqual(spied["shared"], [-1, errno.EPERM])

    def test_a_choice_that_is_neither_is_refused_before_any_change(self):
        unknown = _choice_child("unknown")
        self.assertEqual((unknown["refused"], unknown["applied"]), ("wall_choice_refused", []))
        self.assertIn(wall_linux.SHARED_WAIT_ROW, unknown["detail"])


class TheFilterProgramIsNamedByItsDigestTests(unittest.TestCase):
    """The digest is over the program's own bytes as the kernel is handed them, by the algorithm named beside it."""

    def test_the_same_inputs_give_the_same_digest_and_refuse_another(self):
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                first, again = wall_linux.build_filter(arch, 3), wall_linux.build_filter(arch, 3, shared_wait="keep")
                refuse = wall_linux.build_filter(arch, 3, shared_wait="refuse")
                self.assertEqual(first["filter_program"], again["filter_program"])
                self.assertNotEqual(first["filter_program"]["digest"], refuse["filter_program"]["digest"])
                self.assertEqual(first["filter_program"]["algorithm"], "sha256")
                self.assertRegex(first["filter_program"]["digest"], r"^sha256:[0-9a-f]{64}$")
                self.assertEqual(first["filter_program"]["instructions"], len(first["program"]))

    def test_the_digest_is_over_the_kernels_form_of_the_program(self):
        built = wall_linux.build_filter("x86_64", 3)
        packed = b"".join(struct.pack("=HBBI", *row) for row in built["program"])  # struct sock_filter, 8 bytes each
        self.assertEqual(built["bytes"], packed)
        self.assertEqual(built["filter_program"]["digest"], "sha256:" + hashlib.sha256(packed).hexdigest())

    def test_a_process_with_no_filter_loaded_names_no_program(self):
        self.assertIsNone(wall_linux.filter_program_in_force())

    def test_the_proven_fixtures_name_the_shipped_program_of_their_machine(self):
        for name in ("h01-a-proven-wall.json", "h02-a-proven-wall-on-aarch64.json"):
            fixture = json.loads((SCHEMA.parent / "fixtures" / "good" / "wall.v1" / name).read_text(encoding="utf-8"))
            with self.subTest(fixture=name):
                built = wall_linux.build_filter(fixture["arch"], fixture["landlock_abi"], shared_wait=fixture["shared_wait"])
                self.assertEqual(fixture["filter_program"], built["filter_program"])

    def test_one_instruction_changed_changes_the_digest(self):
        program = wall_linux.build_filter("x86_64", 3)["program"]
        digest = wall_linux._program_record(wall_linux._program_bytes(program))["digest"]
        for index in (0, len(program) // 2, len(program) - 1):
            code, jt, jf, k = program[index]
            for changed in ((code, jt, jf, k ^ 1), (code, jt ^ 1, jf, k), (code ^ 1, jt, jf, k)):
                other = list(program)
                other[index] = changed
                with self.subTest(index=index, changed=changed):
                    self.assertNotEqual(wall_linux._program_record(wall_linux._program_bytes(other))["digest"], digest)


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class TheWallNamesTheProgramItHandedTheKernelTests(unittest.TestCase):

    def test_the_wall_names_the_digest_of_the_program_its_kernel_was_handed(self):
        seen = {}
        for choice in ("keep", "refuse"):
            result = _choice_child(choice)
            expected = wall_linux.build_filter(wall_linux._arch(), result["record"]["landlock_abi"], shared_wait=choice)
            self.assertEqual(result["in_force"], expected["filter_program"], choice)
            self.assertEqual(result["record"]["filter_program"], expected["filter_program"], "the record names it")
            self.assertEqual(result["record"]["shared_wait"], choice, "the record names the choice")
            self.assertEqual(result["handed"], [expected["filter_program"]["digest"]],
                             "the digest is that of the bytes at the address the seccomp call handed the kernel")
            seen[choice] = result["in_force"]["digest"]
        self.assertNotEqual(seen["keep"], seen["refuse"], "a record that names a fixed digest names no program")


WORKLOAD_CHILD = r'''
import json, os, sys, time
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
import concurrent.futures, queue, threading
from recursion_core.plugin_host import wall_linux as w
w.apply_wall(spec["paths"], keep_descriptors=(1, 2), shared_wait=spec["choice"])
work = spec["work"]
try:
    # thread_join: the join first waits on the thread's private event; the C library's shared wait follows only if
    # the thread has not yet left the kernel
    if work == "thread_join":
        thread = threading.Thread(target=time.sleep, args=(0.3,))
        thread.start()
        thread.join()
        done = not thread.is_alive()
    elif work == "event_wait":
        event = threading.Event()
        threading.Thread(target=lambda: (time.sleep(0.2), event.set()), daemon=True).start()
        done = event.wait(10)
    elif work == "queue_handover":
        handover = queue.Queue()
        threading.Thread(target=lambda: (time.sleep(0.2), handover.put(42)), daemon=True).start()
        done = handover.get(timeout=10) == 42
    elif work == "futures_pool":  # shut down while its task still runs, so the shutdown waits on its thread
        pool = concurrent.futures.ThreadPoolExecutor(2)
        task = pool.submit(time.sleep, 0.3)
        pool.shutdown(wait=True)
        done = task.done()
    else:  # exit_with_thread: the interpreter ends while a thread it must join still runs
        threading.Thread(target=time.sleep, args=(0.3,)).start()
        print(json.dumps({"outcome": "works"}), flush=True)
        sys.exit(0)
    print(json.dumps({"outcome": "works" if done else "wrong"}), flush=True)
except Exception as exc:
    print(json.dumps({"outcome": "raises " + type(exc).__name__}), flush=True)
os._exit(0)
'''
JOIN_CHILD = r'''
import ctypes, json, os, sys
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w
libc = ctypes.CDLL(None, use_errno=True)
create, join = libc.pthread_create, libc.pthread_join
create.argtypes = (ctypes.POINTER(ctypes.c_ulong), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)
create.restype = ctypes.c_int
join.argtypes = (ctypes.c_ulong, ctypes.c_void_p)
join.restype = ctypes.c_int
# The joined thread runs the C library's own sleep(3): no Python code, no callback and no interpreter state on it
# (its one argument and its result travel in the same register as a start routine's on x86_64 and aarch64).
start = ctypes.cast(libc.sleep, ctypes.c_void_p)
w.apply_wall(spec["paths"], keep_descriptors=(1, 2), shared_wait=spec["choice"])
thread = ctypes.c_ulong(0)
made = create(ctypes.byref(thread), None, start, ctypes.c_void_p(spec["seconds"]))
if made != 0:
    print(json.dumps({"outcome": "raises pthread_create %d" % made}), flush=True)
    os._exit(0)
# clone sets the thread's id in its descriptor before pthread_create returns, and the kernel clears it only when the
# thread leaves, seconds later: this join always finds the thread running and waits on that id, the wait that is
# not private.
joined = join(thread, None)
print(json.dumps({"outcome": "works" if joined == 0 else "raises pthread_join %d" % joined}), flush=True)
os._exit(0)
'''
JOIN_SLEEP_S = 2  # how long the joined C thread sleeps; test-side only, not a product figure
SOMETIMES_TRIES = 12  # runs of a workload measured to end the host in some runs, until one ends; test-side only


def _measured_here():
    """The key of this interpreter in SHARED_WAIT_REFUSE_MEASURED, or None where it was not measured."""
    free = not getattr(sys, "_is_gil_enabled", lambda: True)()
    key = f"{sys.implementation.name}-{sys.version_info.major}.{sys.version_info.minor}{'t' if free else ''}"
    measured = key in wall_linux.SHARED_WAIT_REFUSE_MEASURED and wall_linux._arch() == "x86_64"
    return key if measured else None


def _workload(choice: str, work: str) -> str:
    """The outcome of one workload in a walled child under ``choice``: works, raises <error>, ends or hangs."""
    with tempfile.TemporaryDirectory() as top:
        spec = {"core": str(CORE), "paths": sorted({sys.base_prefix, sys.prefix}), "choice": choice, "work": work}
        try:
            child = subprocess.run(_interpreter() + ["-c", WORKLOAD_CHILD, json.dumps(spec)], capture_output=True,
                                   text=True, stdin=subprocess.DEVNULL, timeout=WORKLOAD_TIMEOUT_S, cwd=top,
                                   env={"HOME": top, "TMPDIR": top})
        except subprocess.TimeoutExpired:
            return "hangs"
    lines = child.stdout.strip().splitlines()
    return json.loads(lines[-1])["outcome"] if child.returncode == 0 and lines else "ends"


def _join(choice: str) -> tuple[str, str]:
    """(works, raises <call> <code>, ends or hangs; the child's standard error) for one C join in a walled child."""
    with tempfile.TemporaryDirectory() as top:
        spec = {"core": str(CORE), "paths": sorted({sys.base_prefix, sys.prefix}), "choice": choice,
                "seconds": JOIN_SLEEP_S}
        try:
            child = subprocess.run(_interpreter() + ["-c", JOIN_CHILD, json.dumps(spec)], capture_output=True,
                                   text=True, stdin=subprocess.DEVNULL, timeout=WORKLOAD_TIMEOUT_S, cwd=top,
                                   env={"HOME": top, "TMPDIR": top})
        except subprocess.TimeoutExpired:
            return "hangs", ""
    lines = child.stdout.strip().splitlines()
    return (json.loads(lines[-1])["outcome"] if child.returncode == 0 and lines else "ends"), child.stderr


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class AJoinOfARunningThreadTests(unittest.TestCase):
    """The C library's join of a thread still running waits on the thread's id with the one wait that is not private:
    under refuse the filter answers it EPERM and the C library ends the process; under keep the join works. Nothing is
    timed and no Python code runs on the joined thread, so each outcome is the same on every run and every host."""

    def test_refuse_ends_the_process_at_the_join_and_keep_lets_it_work(self):
        outcome, errors = _join("refuse")
        self.assertEqual("ends", outcome, errors)
        self.assertIn("The futex facility returned an unexpected error code.", errors)
        self.assertEqual("works", _join("keep")[0])


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class WhatRefusingCostsAsMeasuredTests(unittest.TestCase):

    def test_each_workload_under_refuse_does_what_was_measured_and_under_keep_works(self):
        key = _measured_here()
        if key is None:
            self.skipTest("this interpreter was not measured (SHARED_WAIT_REFUSE_MEASURED)")
        for work in wall_linux.SHARED_WAIT_WORKLOADS:
            measured = wall_linux.SHARED_WAIT_REFUSE_MEASURED[key][work]
            with self.subTest(work=work, measured=measured):
                # ends in some runs only: each run works or ends; the end itself is proven on every run by
                # AJoinOfARunningThreadTests
                if measured.startswith("ends "):
                    seen = []
                    while len(seen) < SOMETIMES_TRIES and "ends" not in seen:
                        seen.append(_workload("refuse", work))
                    self.assertLessEqual(set(seen), {"works", "ends"}, seen)
                else:
                    self.assertEqual(_workload("refuse", work), measured)
                self.assertEqual(_workload("keep", work), "works", "under keep every workload works")


if __name__ == "__main__":
    unittest.main()
