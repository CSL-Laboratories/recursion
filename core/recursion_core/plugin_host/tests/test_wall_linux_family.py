"""What was obtained before the wall, or handed in after it, and whether the record still says proven.

Walls are applied in CHILD processes only, each in a temporary folder of the test's own; every file a child may
touch is one the test made for the purpose, every connection is a socket pair of the child's own, and the stand-in
daemon is a sleeping process of the test's own, ended when the test ends.
"""
from __future__ import annotations

import errno
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from recursion_core.plugin_host import wall_linux
from recursion_core.plugin_host.tests.test_wall_linux import CORE, _interpreter, _why_not_here
from recursion_core.plugin_host.tests.test_wall_linux_proof import _run_program, _schema_errors

CHILD_TIMEOUT_S = 120  # a bound on one child process of this test; test-side only, not a product figure
PLANTED_TEXT = b"a file of the test's own, planted for the hand-in\n"
HELD_STAND_IN = lambda: ({k: "not_tried" if k in wall_linux.HELD_NOT_TRIED else "closed_by_wall"  # noqa: E731
                          for k in wall_linux.HELD_KINDS}, dict(wall_linux.HELD_NOT_TRIED))

KEEP_CHILD = r'''
import fcntl, json, os, socket, sys
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w
mode, out = spec["mode"], {}
has_keep = "keep_descriptors" in w.apply_wall.__code__.co_varnames
held, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)  # the channel, kept
keep = [1, 2, held.fileno(), peer.fileno()]
if mode == "owner_kept":
    read_end, write_end = os.pipe()
    fcntl.fcntl(read_end, fcntl.F_SETOWN, spec["daemon"])  # a receiver of its signals, set before the wall
    keep.append(read_end)
if mode == "k1":
    held_file = os.open(spec["planted"], os.O_RDONLY | os.O_CLOEXEC)  # held at the wall, closed after it
    keep += w._descriptors_now() if has_keep else []  # no gap below it, so the kernel gives its number again
    sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    socket.send_fds(peer, [b"x"], [sender.fileno()])  # in flight until it is received after the wall
    sender.close()
out["keep"] = sorted(set(keep) | {0, 1, 2})
try:
    if mode == "none" or not has_keep:
        w.apply_wall(spec["paths"])
    else:
        w.apply_wall(spec["paths"], keep_descriptors=keep)
    out["apply"] = "applied"
except w.WallRefused as exc:
    out["apply"], out["applied"] = exc.code, list(w._STATE["applied"])
    print(json.dumps(out))
    sys.exit(0)
if mode == "k1":
    os.close(held_file)
    _, fds, _, _ = socket.recv_fds(held, 1, 1)  # the kernel gives it the lowest free number: the closed one's
    out["closed"], out["received"] = held_file, fds[0]
record = w.probe_wall(spec["canary"], spec["daemon"], write_folder=spec["folder"])
out.update(record=record, words=w.why_not_proven(record))
print(json.dumps(out))
'''


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class TheWallClosesWhatIsNotKeptTests(unittest.TestCase):
    """apply_wall closes every descriptor the host does not keep, after it made one object of each held kind; the
    probe tries each after the wall, and a descriptor received at the number of one closed since is named."""

    def test_everything_not_kept_is_closed_and_each_held_kind_is_named_with_its_outcome(self):
        result, _ = run_child(KEEP_CHILD, "closed")
        record = result["record"]
        expected = dict.fromkeys(("ring", "datagram_socket", "stream_socket", "signal_owner"), "closed_by_wall")
        if record["held_objects"]["ring"] == "not_tried":  # a kernel with rings turned off: named with its reason
            expected["ring"] = "not_tried"
            self.assertTrue(record["held_objects_not_tried"]["ring"])
        expected.update(shared_map="not_tried", namespace="not_tried")
        self.assertEqual(record["held_objects"], expected, result)
        self.assertEqual(record["held_objects_not_tried"]["shared_map"], wall_linux.HELD_NOT_TRIED["shared_map"])
        self.assertEqual(record["descriptors_not_closed"], [])
        self.assertEqual([entry["descriptor"] for entry in record["descriptors_kept"]], result["keep"])
        self.assertEqual(record["descriptors_kept"][0], {"descriptor": 0, "kind": "character_device"},
                         "a standard number not kept points at /dev/null")
        self.assertIs(record["proven"], True, result["words"])
        self.assertEqual(_schema_errors(record), [])

    def test_with_no_keep_list_a_connected_socket_and_a_preset_signal_still_act_and_nothing_is_proven(self):
        result, _ = run_child(KEEP_CHILD, "none")
        record = result["record"]
        self.assertEqual((record["held_objects"]["stream_socket"], record["held_objects"]["signal_owner"]),
                         ("acted", "acted"), "what the words say is true: both still act when nothing is closed")
        self.assertEqual(record["held_objects"]["datagram_socket"], "refused_by_filter")
        self.assertIsNone(record["descriptors_kept"])
        self.assertIs(record["proven"], False)
        self.assertIn(wall_linux.WORDS["keep_not_named"], result["words"])
        self.assertIn(wall_linux.WORDS["held_acted"].format(what=wall_linux.WORDS["held_stream_socket"]),
                      result["words"])
        self.assertEqual(_schema_errors(record), [])

    def test_a_kept_descriptor_with_a_receiver_of_its_signals_is_refused_before_any_change(self):
        result, _ = run_child(KEEP_CHILD, "owner_kept")
        self.assertEqual((result["apply"], result.get("applied")), ("wall_keep_refused", []), result)

    def test_a_descriptor_received_at_the_number_of_one_closed_after_the_wall_is_named(self):
        result, _ = run_child(KEEP_CHILD, "k1")
        self.assertEqual(result["received"], result["closed"], "the case needs the same number")
        record = result["record"]
        self.assertIn({"descriptor": result["closed"], "kind": "socket"}, record["descriptors_unaccounted"] or [])
        self.assertIs(record["proven"], False)
        self.assertEqual(_schema_errors(record), [])

HANDIN_CHILD = r'''
import json, os, socket, sys
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w
out = {}
mode = spec["mode"]
# a connection held from before the wall; a descriptor put in it before the wall is in flight, in no list of
# this process, until it is received after the wall, as one handed in by an unwalled peer would be
held, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
if mode == "file":
    fd = os.open(spec["planted"], os.O_RDWR)
    socket.send_fds(peer, [b"x"], [fd])
    os.close(fd)
elif mode == "pipe":
    read_end, write_end = os.pipe()
    socket.send_fds(peer, [b"x"], [read_end])
    os.close(read_end)
    os.close(write_end)
KEEP = (1, 2, held.fileno()) if "keep_descriptors" in w.apply_wall.__code__.co_varnames else None
w.apply_wall(spec["paths"], **({} if KEEP is None else {"keep_descriptors": KEEP}))
if mode != "none":
    _, fds, _, _ = socket.recv_fds(held, 1, 1)
    out["received"] = fds[0]
record = w.probe_wall(spec["canary"], spec["daemon"], write_folder=spec["folder"])
out.update(record=record, words=w.why_not_proven(record))
if mode == "file":
    os.lseek(out["received"], 0, os.SEEK_SET)
    os.write(out["received"], b"WRITTEN")  # through the handed-in descriptor, after the wall
print(json.dumps(out))
'''


USE_CHILD = r'''
import ctypes, errno, fcntl, json, os, socket, sys
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
numbers = dict(w._NR[w._arch()], **w._NR_MORE[w._arch()])
def call(name, *args):
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(numbers.get(name, {"io_uring_setup": 425, "io_uring_enter": 426,
                                                           "io_uring_register": 427}.get(name, -1))),
                          *(ctypes.c_long(a) for a in args))
    return 0 if result >= 0 else ctypes.get_errno()
def errno_of(act):
    try:
        act()
    except OSError as exc:
        return exc.errno
    return 0
out, mode = {}, spec["mode"]
# planted before the wall: objects of the child's own only (a ring, loopback and unix-path receivers of its own, a
# pipe and a folder whose signal owner is the test's stand-in process)
if mode == "ring":
    params = ctypes.create_string_buffer(120)
    ctypes.set_errno(0)
    ring = libc.syscall(ctypes.c_long(425), ctypes.c_long(1), ctypes.c_long(ctypes.addressof(params)))
    out["ring_made"] = ring >= 0
elif mode == "datagram":
    inet_receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    inet_receiver.bind(("127.0.0.1", 0))
    inet_receiver.setblocking(False)
    unix_path = os.path.join(spec["top"], "receiver")
    unix_receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    unix_receiver.bind(unix_path)
    unix_receiver.setblocking(False)
    inet_sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    unix_sender = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    connected, connected_peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)  # connected before the wall
elif mode == "owner":
    read_end, write_end = os.pipe()
    folder = os.open(spec["top"], os.O_RDONLY | os.O_DIRECTORY)
    for fd in (read_end, folder):
        fcntl.fcntl(fd, fcntl.F_SETOWN, spec["daemon"])
if "keep_descriptors" in w.apply_wall.__code__.co_varnames:
    w.apply_wall(spec["paths"], keep_descriptors=(1, 2))
else:
    w.apply_wall(spec["paths"])
if mode == "ring":
    out["enter"] = call("io_uring_enter", ring, 0, 0, 0, 0, 0)
    out["register"] = call("io_uring_register", ring, 0, 0, 0)  # IORING_REGISTER_BUFFERS of nothing
elif mode == "datagram":
    out["inet_sendto"] = errno_of(lambda: inet_sender.sendto(b"after the wall", inet_receiver.getsockname()))
    out["unix_sendto"] = errno_of(lambda: unix_sender.sendto(b"after the wall", unix_path))
    out["inet_sendmsg"] = errno_of(lambda: inet_sender.sendmsg([b"after"], [], 0, inet_receiver.getsockname()))
    out["connected_send"] = errno_of(lambda: connected.send(b"after the wall"))
    out["received"] = sum(errno_of(lambda: r.recv(64)) == 0 for r in (inet_receiver, unix_receiver))
elif mode == "owner":
    out["setsig"] = errno_of(lambda: fcntl.fcntl(read_end, 10, 10))
    out["async"] = errno_of(lambda: fcntl.fcntl(read_end, fcntl.F_SETFL, os.O_ASYNC))
    out["notify"] = errno_of(lambda: fcntl.fcntl(folder, 1026, 0x4 | 0x80000000))  # DN_CREATE | DN_MULTISHOT
    out["nonblocking"] = errno_of(lambda: os.set_blocking(read_end, False))  # the flags a process needs stay
record = w.probe_wall(spec["canary"], spec["daemon"], write_folder=spec["folder"])
out.update(record=record)
print(json.dumps(out))
'''


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class HeldObjectsCannotActTests(unittest.TestCase):
    """An object the host held from before the wall and did not keep: the wall closed it (EBADF), whether the filter
    would refuse its use or not (a socket connected before the wall), and the record is proven."""

    def test_a_ring_made_before_the_wall_cannot_submit_or_register_after_it(self):
        result, _ = run_child(USE_CHILD, "ring")
        if not result["ring_made"]:
            self.skipTest("this kernel makes no ring for this process (io_uring disabled)")
        self.assertEqual((result["enter"], result["register"]), (1, 1), result)  # the filter answers first
        self.assertIs(result["record"]["proven"], True)

    def test_a_datagram_socket_made_before_the_wall_cannot_send_to_an_address_after_it(self):
        result, _ = run_child(USE_CHILD, "datagram")
        self.assertTrue({result["inet_sendto"], result["unix_sendto"], result["inet_sendmsg"]} <= {1, 9}, result)
        self.assertEqual(result["connected_send"], 9, "a datagram socket connected before the wall is shut by it")
        self.assertEqual(result["received"], 0, "no datagram reached either receiver")
        self.assertIs(result["record"]["proven"], True)

    def test_a_signal_owner_set_before_the_wall_gets_no_signal_chosen_after_it(self):
        result, _ = run_child(USE_CHILD, "owner")
        self.assertTrue({result["setsig"], result["async"], result["notify"]} <= {1, 9}, result)  # EPERM or EBADF
        self.assertEqual(result["nonblocking"], 9, "the descriptor itself was shut by the wall")
        self.assertIs(result["record"]["proven"], True)


def run_child(code: str, mode: str, **extra) -> tuple:
    """Run ``code`` walled in a child with a write folder, a canary and a stand-in daemon of the test's own; the
    child's last line of output (JSON) and the first bytes of the planted file afterwards."""
    with tempfile.TemporaryDirectory() as top:
        canary, folder, planted = os.path.join(top, "canary"), os.path.join(top, "w"), os.path.join(top, "planted")
        with open(canary, "w", encoding="utf-8") as handle:
            handle.write("the host's test file, stand-in")
        with open(planted, "wb") as handle:
            handle.write(PLANTED_TEXT)
        os.mkdir(folder)
        wall_linux.prepare_write_folder(folder)
        daemon = subprocess.Popen(_interpreter() + ["-c", "import time; time.sleep(120)"], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, cwd=top, env={"HOME": top, "TMPDIR": top})
        try:
            spec = dict(extra, core=str(CORE), mode=mode, canary=canary, daemon=daemon.pid, folder=folder,
                        planted=planted, top=top, paths=sorted({sys.base_prefix, sys.prefix}))
            child = subprocess.run(_interpreter() + ["-c", code, json.dumps(spec)], capture_output=True, text=True,
                                   stdin=subprocess.DEVNULL, timeout=CHILD_TIMEOUT_S, cwd=top,
                                   env={"HOME": top, "TMPDIR": top})
        finally:
            daemon.kill()
            daemon.wait()
        with open(planted, "rb") as handle:
            head = handle.read(7)
    lines = child.stdout.strip().splitlines()
    if child.returncode != 0 or not lines:
        raise AssertionError(f"the child ({mode}) ended {child.returncode}: {child.stderr[-1500:]}")
    return json.loads(lines[-1]), head


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class DescriptorHandedInAfterTheWallTests(unittest.TestCase):
    """A descriptor received between apply_wall and probe_wall is named, and the record is not proven."""

    def test_a_file_handed_in_after_the_wall_is_named_and_the_record_is_not_proven(self):
        result, head = run_child(HANDIN_CHILD, "file")
        record, number = result["record"], result["received"]
        self.assertIs(record["proven"], False, "a descriptor handed in after the wall is not covered by proven")
        self.assertIn({"descriptor": number, "kind": "regular_file"}, record["descriptors_unaccounted"] or [])
        self.assertIn({"descriptor": number, "kind": "regular_file"}, record["descriptors_open_for_write"] or [])
        self.assertIs(record["proven"], False)
        self.assertIn(wall_linux.WORDS["descriptor_after_wall"].format(kind=wall_linux.WORDS["regular_file"]),
                      result["words"])
        self.assertEqual(head, b"WRITTEN", "what the words say is true: a write through it still reaches the file")
        self.assertEqual(_schema_errors(record), [])

    def test_a_descriptor_handed_in_that_is_not_open_for_writing_is_named_all_the_same(self):
        result, _ = run_child(HANDIN_CHILD, "pipe")
        record = result["record"]
        self.assertIs(record["proven"], False, "a descriptor handed in after the wall is not covered by proven")
        self.assertEqual(record["descriptors_unaccounted"], [{"descriptor": result["received"], "kind": "pipe"}])
        self.assertEqual(record["descriptors_open_for_write"], [])
        self.assertIs(record["proven"], False)
        self.assertEqual(_schema_errors(record), [])

    def test_nothing_handed_in_is_proven(self):
        result, head = run_child(HANDIN_CHILD, "none")
        record = result["record"]
        self.assertEqual(record["descriptors_unaccounted"], [])
        self.assertIs(record["proven"], True, result["words"])
        self.assertEqual(head, PLANTED_TEXT[:7])
        self.assertEqual(_schema_errors(record), [])


HELPER_CHILD = r"""
import fcntl, json, mmap, os, socket, struct, sys, time
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w
mode, out, helper = spec["mode"], {}, 0
if mode != "control":
    page = mmap.mmap(-1, 4096, flags=mmap.MAP_SHARED)  # anonymous and shared: no file, no descriptor
grandchild_pid = 0
if mode == "helper":
    helper = os.fork()  # forked BEFORE the wall, which binds only the process that applies it and what it starts later
    if helper == 0:
        deadline = time.monotonic() + spec["wait"]
        while page[0] == 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        if page[0] == 1:  # asked by the walled process, through the shared page only
            with open(spec["planted"], "wb") as handle:
                handle.write(b"WRITTEN-BY-HELPER")
            receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(5)
            sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sender.sendto(b"helper-after-wall", receiver.getsockname())
            page[1] = receiver.recv(64) == b"helper-after-wall"
        os._exit(0)
elif mode == "double_fork":
    mid = os.fork()  # intermediate child forks the grandchild and exits before the wall
    if mid == 0:
        gc = os.fork()
        if gc > 0:
            struct.pack_into("<Q", page, 8, gc)
            page[2] = 1
            os._exit(0)
        try:
            deadline = time.monotonic() + spec["wait"]
            while page[0] == 0 and time.monotonic() < deadline:
                time.sleep(0.01)
            if page[0] == 1:
                with open(spec["planted"], "wb") as handle:
                    handle.write(b"WRITTEN-BY-HELPER")
                receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                receiver.bind(("127.0.0.1", 0))
                receiver.settimeout(5)
                sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sender.sendto(b"helper-after-wall", receiver.getsockname())
                page[1] = receiver.recv(64) == b"helper-after-wall"
        finally:
            page[3] = 1
            os._exit(0)
    os.waitpid(mid, 0)
    wait_ready = time.monotonic() + 5.0
    while page[2] == 0 and time.monotonic() < wait_ready:
        time.sleep(0.005)
    grandchild_pid = struct.unpack_from("<Q", page, 8)[0]
    if spec.get("pidfile") and grandchild_pid:
        with open(spec["pidfile"], "w", encoding="utf-8") as pf:
            pf.write(str(grandchild_pid))
try:
    try:
        w.apply_wall(spec["paths"], keep_descriptors=(1, 2))
        out["apply"] = "applied"
    except w.WallRefused as exc:
        out["apply"], out["applied"], out["detail"] = exc.code, list(w._STATE["applied"]), exc.detail
    if mode == "helper":
        page[0] = 1 if out["apply"] == "applied" else 2
        os.waitpid(helper, 0)
        out["helper_sent"] = bool(page[1])
    elif mode == "double_fork":
        page[0] = 1 if out["apply"] == "applied" else 2
        wait_done = time.monotonic() + spec["wait"]
        while page[3] == 0 and time.monotonic() < wait_done:
            time.sleep(0.01)
        out["helper_sent"] = bool(page[1])
        out["grandchild_pid"] = grandchild_pid
finally:
    if mode == "double_fork" and page[0] == 0:
        page[0] = 2
if mode == "fioasync" and out["apply"] == "applied":
    read_end, write_end = os.pipe()  # made after the wall: no owner can be set on it
    try:
        fcntl.ioctl(read_end, 0x5452, struct.pack("i", 1))  # FIOASYNC
        out["fioasync"] = 0
    except OSError as exc:
        out["fioasync"] = exc.errno
if out["apply"] == "applied":
    record = w.probe_wall(spec["canary"], spec["daemon"], write_folder=spec["folder"])
    out.update(record=record, words=w.why_not_proven(record))
print(json.dumps(out))
"""


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class NothingThatRunsBeforeTheWallActsAfterItTests(unittest.TestCase):
    """A process forked before the wall is not bound by it: apply_wall refuses while a live child of this process is
    alive (a descendant started through a child that ended before the wall is documented in LIMITS_OF_PROVEN until
    subreaper and cgroup enforcement lands); memory shared and writable of no file is named like a file's, and the
    record is not proven; signals on every change stay refused."""

    def test_a_helper_forked_before_the_wall_is_refused_before_any_change(self):
        result, head = run_child(HELPER_CHILD, "helper", wait=CHILD_TIMEOUT_S / 4)
        self.assertEqual(result["apply"], "wall_children_running", result)
        self.assertEqual(result["applied"], [], "refused before any change")
        self.assertEqual(result["detail"], wall_linux.WORDS["child_process"].format(children=1))
        self.assertIs(result["helper_sent"], False, "the helper was never asked to act")
        self.assertEqual(head, PLANTED_TEXT[:7], "the planted file is untouched")

    def test_memory_shared_and_writable_of_no_file_is_named_and_not_proven(self):
        result, _ = run_child(HELPER_CHILD, "map")
        record = result["record"]
        self.assertIs(record["proven"], False, "a shared anonymous map is a channel without a descriptor")
        self.assertTrue(record["memory_maps_open_for_write"], record["memory_maps_open_for_write"])
        self.assertIn(wall_linux.WORDS["map_open"], result["words"])
        self.assertEqual(_schema_errors(record), [])

    def test_nothing_shared_and_no_helper_is_proven(self):
        result, _ = run_child(HELPER_CHILD, "control")
        self.assertEqual(result["apply"], "applied")
        self.assertEqual(result["record"]["memory_maps_open_for_write"], [])
        self.assertIs(result["record"]["proven"], True, result["words"])

    def test_signals_on_every_change_are_refused_in_their_ioctl_form(self):
        result, _ = run_child(HELPER_CHILD, "fioasync")
        self.assertEqual(result["fioasync"], 1, "FIOASYNC is answered EPERM by the filter")
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                program = wall_linux._filter(arch, 3)
                self.assertEqual(_run_program(program, wall_linux._NR_MORE[arch]["ioctl"], args=(0, 0x5452, 0),
                                              arch=arch), "eperm")

    def _run_double_fork_child(self):
        """Run HELPER_CHILD in double_fork mode and guarantee the unwalled grandchild is dead before returning."""
        with tempfile.TemporaryDirectory() as pid_dir:
            pidfile = os.path.join(pid_dir, "grandchild.pid")
            gc_pid = 0
            try:
                result, head = run_child(HELPER_CHILD, "double_fork", wait=10, pidfile=pidfile)
                gc_pid = int(result.get("grandchild_pid") or 0)
                return result, head
            finally:
                if not gc_pid and os.path.exists(pidfile):
                    try:
                        gc_pid = int(open(pidfile, encoding="utf-8").read().strip() or "0")
                    except OSError:
                        gc_pid = 0
                if gc_pid > 0:
                    deadline = time.monotonic() + 2.0
                    while os.path.exists(f"/proc/{gc_pid}") and time.monotonic() < deadline:
                        try:
                            os.kill(gc_pid, signal.SIGKILL)
                        except OSError:
                            break
                        time.sleep(0.01)

    def test_limits_of_proven_names_descendant_started_through_ended_child(self):
        self.assertEqual(
            set(wall_linux.LIMITS_OF_PROVEN),
            {"shared_futex_wait", "process_times", "page_cache_residency", "what_the_process_shows"},
            "wall.v1 limits_of_proven keeps its exact four schema keys",
        )
        limit_text = wall_linux.LIMITS_OF_PROVEN["what_the_process_shows"]
        for phrase in (
            "through a child that ended before the wall",
            "not refused by apply_wall",
            "continues running unwalled",
            "not seen by the probe",
            "command line",
        ):
            self.assertIn(phrase, limit_text)
        result, _ = run_child(HELPER_CHILD, "control")
        record = result["record"]
        self.assertEqual(record["limits_of_proven"]["what_the_process_shows"], limit_text)
        self.assertEqual(_schema_errors(record), [])

    def test_a_double_forked_grandchild_is_not_refused_and_is_named_in_limits_of_proven(self):
        result, _ = self._run_double_fork_child()
        self.assertEqual(result["apply"], "applied", result)
        record = result["record"]
        limit_text = record["limits_of_proven"]["what_the_process_shows"]
        self.assertIn("through a child that ended before the wall", limit_text)
        self.assertIn("not refused by apply_wall", limit_text)
        self.assertIn("continues running unwalled", limit_text)
        self.assertIn("not seen by the probe", limit_text)
        self.assertEqual(_schema_errors(record), [])

    @unittest.expectedFailure
    def test_a_double_forked_grandchild_is_refused_before_any_change(self):
        """Alerts as unexpected success once pre-release D7 launcher subreaper and cgroup enforcement lands."""
        result, _ = self._run_double_fork_child()
        self.assertEqual(result["apply"], "wall_children_running", result)
        self.assertIs(result["helper_sent"], False, "the double-forked grandchild must not act after the wall")


FILTER_CHILD = r"""
import ctypes, json, os, sys
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
mode, out = spec["mode"], {}
def call(number, *args):
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(number), *(ctypes.c_long(a) for a in args))
    if result >= 0:
        os.close(result) if result > 2 else None
        return 0
    return ctypes.get_errno()
if mode in ("link", "link_inside"):
    try:
        w.apply_wall([spec["link"] if mode == "link" else os.path.join(spec["link"], "inside")], keep_descriptors=(1, 2))
        out["apply"] = "applied"
    except w.WallRefused as exc:
        out["apply"], out["applied"], out["detail"] = exc.code, list(w._STATE["applied"]), exc.detail
    print(json.dumps(out))
    sys.exit(0)
try:
    os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS)  # entered BEFORE the wall: a namespace of the child's own
    out["namespace"] = True
except (OSError, AttributeError):
    out["namespace"] = False
if mode == "walled":
    w.apply_wall(spec["paths"], keep_descriptors=(1, 2))
fstype, root, empty = (ctypes.create_string_buffer(s) for s in (b"tmpfs", b"/", b""))
a = ctypes.addressof
out["fsopen"] = call(430, a(fstype), 0)               # a filesystem context only: nothing is mounted
out["fspick"] = call(433, -100, a(root), 0)
out["open_tree"] = call(428, -100, a(root), 0)        # a descriptor of a path only (no clone)
out["fsconfig"] = call(431, -1, 0, 0, 0, 0)           # no context: EBADF if allowed
out["fsmount"] = call(432, -1, 0, 0)                  # no context: EBADF if allowed
out["move_mount"] = call(429, -1, a(empty), -1, a(empty), 0)
out["mount_setattr"] = call(442, -1, a(empty), 0, 0, 0)
out["unknown"] = call(w._UNKNOWN_CALL) if hasattr(w, "_UNKNOWN_CALL") else call(0x40000000 - 1)
print(json.dumps(out))
"""
MOUNT_CALLS = ("fsopen", "fspick", "open_tree", "fsconfig", "fsmount", "move_mount", "mount_setattr")


@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class TheFilterRefusesWhatItDoesNotNameTests(unittest.TestCase):
    """Every mount call, a call the tables do not know, every terminal command but those that read, and a read-only path
    that is a link."""

    def test_the_newer_mount_calls_are_refused_in_a_namespace_entered_before_the_wall(self):
        control, _ = run_child(FILTER_CHILD, "control")
        if not control["namespace"]:
            self.skipTest("this kernel gives this user no namespace of its own")
        result, _ = run_child(FILTER_CHILD, "walled")
        self.assertTrue(result["namespace"])
        self.assertEqual({name: result[name] for name in MOUNT_CALLS}, dict.fromkeys(MOUNT_CALLS, 1), result)
        # the control: open_tree is let through with no wall; a host policy (AppArmor on Ubuntu 24.04 confines the
        # user namespaces of an unprivileged user) may answer fsopen EPERM before any wall, which the program's own
        # refusal of fsopen on both arches (below) does not rest on
        self.assertEqual(control["open_tree"], 0, f"let through with no wall (the control): {control}")
        self.assertIn(control["fsopen"], (0, errno.EPERM),
                      f"let through with no wall, or refused by host policy: {control}")

    def test_a_call_the_tables_do_not_know_is_refused(self):
        control, _ = run_child(FILTER_CHILD, "control")
        result, _ = run_child(FILTER_CHILD, "walled")
        self.assertEqual((control["unknown"], result["unknown"]), (38, 1), "ENOSYS from the kernel, EPERM from the wall")
        for arch in ("x86_64", "aarch64"):
            with self.subTest(arch=arch):
                program, top = wall_linux._filter(arch, 3), max(dict(wall_linux._NR[arch], **wall_linux._NR_MORE[arch]).values())
                for number in (top + 1, top + 100, 0x40000000 - 1):
                    self.assertEqual(_run_program(program, number, arch=arch), "eperm", number)
                self.assertEqual(_run_program(program, wall_linux._NR_MORE[arch]["openat"], arch=arch), "allow")
                for name in MOUNT_CALLS + ("open_tree_attr",):
                    self.assertEqual(_run_program(program, {"fsopen": 430, "fspick": 433, "open_tree": 428, "fsconfig": 431,
                                                            "fsmount": 432, "move_mount": 429, "mount_setattr": 442,
                                                            "open_tree_attr": 467}[name], arch=arch), "eperm", name)

    def test_every_terminal_command_but_those_that_read_is_refused(self):
        for arch in ("x86_64", "aarch64"):
            program, ioctl = wall_linux._filter(arch, 3), wall_linux._NR_MORE[arch]["ioctl"]
            with self.subTest(arch=arch):
                for value in (0x541C, 0x5433, 0x5434, 0x5435, 0x545B, 0x5400, 0x54FF, 0x5460):
                    self.assertEqual(_run_program(program, ioctl, args=(0, value, 0), arch=arch), "eperm", hex(value))
                for value in (0x5401, 0x540F, 0x5411, 0x5413, 0x5415, 0x541B, 0x5421, 0x5429, 0x5450, 0x5451, 0x5500,
                              0x80086601):
                    self.assertEqual(_run_program(program, ioctl, args=(0, value, 0), arch=arch), "allow", hex(value))

    def test_a_read_only_path_that_is_a_link_is_refused_before_any_change(self):
        with tempfile.TemporaryDirectory() as top:
            real = os.path.join(top, "real")
            os.makedirs(os.path.join(real, "inside"))
            link = os.path.join(top, "link")
            os.symlink(real, link)
            for mode in ("link", "link_inside"):
                with self.subTest(mode=mode):
                    result, _ = run_child(FILTER_CHILD, mode, link=link)
                    self.assertEqual((result["apply"], result["applied"]), ("wall_path_is_link", []), result)
                    shown = link if mode == "link" else os.path.join(link, "inside")
                    self.assertEqual(result["detail"], wall_linux.WORDS["path_is_link"].format(path=shown))


@unittest.skipUnless(sys.platform.startswith("linux"), "the probe is Linux-only")
class NoWallInItsOwnProcessTests(unittest.TestCase):
    """A record made where apply_wall did not run in the process is never proven, even when every part of it holds
    (a wall from outside the process, say): its descriptors cannot be accounted against the wall's list."""

    def test_every_check_refused_without_a_wall_of_its_own_is_not_proven(self):
        refused = dict.fromkeys(wall_linux.WRITE_KINDS, "refused_by_landlock")
        with mock.patch.dict(wall_linux._STATE, {"seen_at_wall": None, "failed": None}), \
                mock.patch.object(wall_linux, "_refused", lambda check: True), \
                mock.patch.object(wall_linux, "_write_outcomes", lambda *a: dict(refused)), \
                mock.patch.object(wall_linux, "_landlock_abi", lambda libc: 3), \
                mock.patch.object(wall_linux, "_threads_now", lambda: 1), \
                mock.patch.object(wall_linux, "_descriptors_open_for_write", lambda: []), \
                mock.patch.object(wall_linux, "_descriptors_now", lambda: [], create=True), \
                mock.patch.object(wall_linux, "_descriptors_unaccounted", lambda: []), \
                mock.patch.object(wall_linux, "_kept_and_not_closed", lambda: ([], []), create=True), \
                mock.patch.object(wall_linux, "_held_objects", HELD_STAND_IN, create=True), \
                mock.patch.object(wall_linux, "_maps_open_for_write", lambda: []):
            record = wall_linux.probe_wall("/nonexistent-canary", os.getppid())
        self.assertEqual(record["descriptors_seen_by"], "scan_by_number")
        self.assertIs(record["proven"], False)
        self.assertIn(wall_linux.WORDS.get("no_wall_here", "no_wall_here"), wall_linux.why_not_proven(record))
        self.assertEqual(_schema_errors(record), [])


if __name__ == "__main__":
    unittest.main()
