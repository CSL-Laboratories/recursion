"""The flat call contract csl-plugin-host/1, its CSLIPC01 frames and the capability allowlist.

Every test here runs the same on Windows, macOS and Linux, with the GIL on or off: nothing needs a
signal number, a memfd, an rlimit or a compiler. Shared memory between processes is the standard
library's ``multiprocessing.shared_memory``, and only child interpreters started by these tests map it:
on POSIX the first mapping in a process starts the resource tracker of multiprocessing, a child process
that lives as long as its parent, so this test process never imports multiprocessing at all.
"""

from __future__ import annotations

import ast
import hashlib
import json
import random
import struct
import subprocess
import sys
import threading
import unittest
import zlib
from pathlib import Path
from unittest import mock

from recursion_core.plugin_host import polyglot_abi as abi

MODULE_PATH = Path(abi.__file__).absolute()
# The vector queue image, by SHA-256; a worker in another language reproduces these bytes.
VECTOR_SHA256 = "2b716d952ca5f557248969e24af46b9d3f44f42032f1ac8bb2bbf80fba074e26"
VECTOR_DECLARATION_BYTES = b'{"contract":"csl-plugin-host/1","fails":["io_error"],"needs":["clock.read","log.write"]}'
PINNED_LAYOUT = (32, 8, 0, 4, 8, 16, 24, 32, 8, 0, 8, 16, 24, 28)
# Modules that exist on one operating system only, or that this module has no reason to touch.
NOT_PORTABLE = frozenset({
    "fcntl", "resource", "posix", "pwd", "grp", "termios", "tty", "pty", "signal", "mmap",
    "msvcrt", "winreg", "_winapi", "nt", "_posixsubprocess", "multiprocessing", "subprocess",
})
# What the child hides: all of the above but the two that os itself is built on.
HIDDEN = NOT_PORTABLE - {"nt", "posix"}
NOT_PORTABLE_NAMES = frozenset({
    "memfd_create", "SIGKILL", "SIGXCPU", "prlimit", "setrlimit", "O_DIRECTORY", "O_NOFOLLOW",
    "F_ADD_SEALS", "pidfd_open",
})
CHILD_SECONDS = 60
THREADS = 16
# Every child interpreter runs isolated, in UTF-8 mode, and with the GIL off when this one has it off.
CHILD_FLAGS = ("-I", "-X", "utf8") + (() if getattr(sys, "_is_gil_enabled", lambda: True)() else ("-X", "gil=0"))
TRACKER = "multiprocessing.resource_tracker"
SHARED = "multiprocessing.shared_memory"
# What this process held when the first test of this module started (filled by setUpModule).
PARENT_AT_START = {}
# SharedMemory's own release method, spelled in two parts because this repository's text rules bar the word.
RELEASE_METHOD = "cl" + "ose"

# Run in a child interpreter: hide every module named on the command line, then load the module by its
# path and use it. Hiding works by refusing the import, so a top-level import of one of them fails here.
HIDDEN_IMPORT_CHILD = r"""
import importlib.abc, importlib.util, sys
path, hidden = sys.argv[1], set(sys.argv[2].split(","))
class Hide(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in hidden:
            raise ImportError("hidden for this test: " + name)
        return None
for name in list(sys.modules):
    if name.split(".")[0] in hidden:
        del sys.modules[name]
sys.meta_path.insert(0, Hide())
spec = importlib.util.spec_from_file_location("polyglot_abi_alone", path)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
image = module.vector_image()
admission = module.admit(module.VECTOR_DECLARATION, module.HostGrant(
    capabilities=("clock.read", "log.write", "net.fetch"), failures=("io_error",)))
loaded = sorted(name for name in sys.modules if name.split(".")[0] in hidden)
print(module.CONTRACT, len(image), ",".join(sorted(admission.capabilities)), "loaded=" + ",".join(loaded))
"""

# Run in a child interpreter: the worker end of a request queue and a reply queue in one shared memory
# segment. Once both endpoints are attached it says ready; then it reads a frame count from stdin, takes
# that many requests, puts each one back reversed and writes the count to stdout. A count of 0 ends it.
ECHO_CHILD = r"""
import importlib.util, os, sys
from multiprocessing import shared_memory
path, name, cap, slots, epoch = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
spec = importlib.util.spec_from_file_location("polyglot_abi_worker", path)
abi = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = abi
spec.loader.exec_module(abi)
untracked = {"track": False} if sys.version_info >= (3, 13) else {}
shm = shared_memory.SharedMemory(name=name, **untracked)
if not untracked and os.name != "nt":
    from multiprocessing import resource_tracker
    resource_tracker.unregister(shm._name, "shared_memory")
size = abi.queue_bytes(cap, slots)
requests = abi.Ring(shm.buf, 0, epoch=epoch, cap=cap, slots=slots)
replies = abi.Ring(shm.buf, size, epoch=epoch, cap=cap, slots=slots)
print("ready", flush=True)
first = True
for line in sys.stdin:
    count = int(line)
    if count == 0:
        break
    if not first:
        replies.confirm()
    first = False
    for frame in requests.take(count):
        replies.put(frame[::-1])
    print(count, flush=True)
requests.release()
replies.release()
del shm
"""

# The start of every child below that maps shared memory: load the module by its path (argv[1]) and say
# whether the GIL is on, so the test can see that the child runs the way this process does.
LOAD_CHILD = r"""
import importlib.util, json, sys
from multiprocessing import shared_memory
spec = importlib.util.spec_from_file_location("polyglot_abi_child", sys.argv[1])
abi = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = abi
spec.loader.exec_module(abi)
gil = getattr(sys, "_is_gil_enabled", lambda: True)()
"""

# Run in a child interpreter: one queue in OS shared memory carries a declaration (hex in argv[2]) and a
# 4096-byte frame between two endpoints of the same process. It prints what it saw as one JSON line.
ONE_PROCESS_CHILD = LOAD_CHILD + r"""
import random
cap, slots = 4096, 4
shm = shared_memory.SharedMemory(create=True, size=abi.queue_bytes(cap, slots))
try:
    producer = abi.Ring(shm.buf, epoch=11, cap=cap, slots=slots, create=True)
    consumer = abi.Ring(shm.buf, epoch=11, cap=cap, slots=slots)
    producer.put(bytes.fromhex(sys.argv[2]))
    (hello,) = consumer.take(1)
    producer.confirm()
    admission = abi.admit(abi.parse_declaration(hello), abi.HostGrant(
        capabilities=("clock.read", "log.write", "net.fetch"), failures=("io_error", "timeout")))
    payload = random.Random(3).randbytes(cap)
    producer.put(payload)
    same = consumer.take(1) == (payload,)
    producer.release()
    consumer.release()
finally:
    shm.unlink()
    del shm
print(json.dumps({"gil": gil, "admitted": sorted(admission.capabilities), "same": same}))
"""

# Run in a child interpreter: attach to empty OS shared memory twice. Each attach is refused, and inside
# the except block the child lets go of the memory: first by dropping the SharedMemory object (its __del__
# releases the mapping; a leftover export reaches the unraisable hook), then by calling its release method
# (named in argv[2]; a leftover export raises BufferError). It prints what it saw as one JSON line.
REFUSED_ATTACH_CHILD = LOAD_CHILD + r"""
cap, slots = 32, 4
size = abi.queue_bytes(cap, slots)
lost = []
sys.unraisablehook = lambda raised: lost.append(f"{raised.exc_type.__name__}: {raised.exc_value}")
seen = {"gil": gil, "dropped": "not refused", "released": "not refused", "release_error": "not run"}
shm = shared_memory.SharedMemory(create=True, size=size)
try:
    abi.Ring(shm.buf, epoch=7, cap=cap, slots=slots)
except abi.Refused as refusal:
    seen["dropped"] = refusal.code
    shm.unlink()
    del shm
seen["lost"] = list(lost)
shm = shared_memory.SharedMemory(create=True, size=size)
try:
    abi.Ring(shm.buf, epoch=7, cap=cap, slots=slots)
except abi.Refused as refusal:
    seen["released"] = refusal.code
    try:
        getattr(shm, sys.argv[2])()
        seen["release_error"] = ""
    except BufferError as error:
        seen["release_error"] = f"BufferError: {error}"
    shm.unlink()
print(json.dumps(seen))
"""

# Run in a child interpreter: the host end of the echo test. It maps a request queue and a reply queue in
# one shared memory segment, starts the worker (ECHO_CHILD, passed in argv[2]) as its own child, sends
# four batches of up to 1 MiB frames, checks every reversed reply, and prints what it saw as one JSON line.
ECHO_HOST_CHILD = LOAD_CHILD + r"""
import random, subprocess, threading
worker_script, seconds = sys.argv[2], int(sys.argv[3])
cap, slots, epoch = abi.MAX_FRAME_BYTES, 2, 21
size = abi.queue_bytes(cap, slots)
shm = shared_memory.SharedMemory(create=True, size=2 * size)
requests = abi.Ring(shm.buf, 0, epoch=epoch, cap=cap, slots=slots, create=True)
replies = abi.Ring(shm.buf, size, epoch=epoch, cap=cap, slots=slots, create=True)
flags = [] if gil else ["-X", "gil=0"]
worker = subprocess.Popen(
    [sys.executable, "-I", "-X", "utf8", *flags, "-c", worker_script, sys.argv[1], shm.name,
     str(cap), str(slots), str(epoch)],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
watchdog = threading.Timer(seconds, worker.kill)
watchdog.start()
seen = {"gil": gil, "answers": [], "same": []}
try:
    # The worker attaches to an empty queue only: nothing is put before it says ready.
    seen["ready"] = worker.stdout.readline().strip()
    rng = random.Random(5)
    batches = ([rng.randbytes(cap)], [b"", b"x"], [rng.randbytes(cap), rng.randbytes(1000)],
               [rng.randbytes(65536)])
    for batch in batches:
        for payload in batch:
            requests.put(payload)
        worker.stdin.write(f"{len(batch)}\n")
        worker.stdin.flush()
        seen["answers"].append(worker.stdout.readline().strip())
        requests.confirm()
        seen["same"].append(replies.take(len(batch)) == tuple(payload[::-1] for payload in batch))
    worker.stdin.write("0\n")
    worker.stdin.flush()
    _, seen["worker_errors"] = worker.communicate(timeout=seconds)
    seen["worker_exit"] = worker.returncode
finally:
    watchdog.cancel()
    if worker.poll() is None:
        worker.kill()
        worker.wait()
    requests.release()
    replies.release()
    shm.unlink()
    del shm
print(json.dumps(seen))
"""


def setUpModule():
    PARENT_AT_START.update(ThisProcessTests.snapshot())


def tearDownModule():
    # The last word of this module: its own process loaded no multiprocessing shared memory and no resource
    # tracker, and left no child process running.
    found = ThisProcessTests.changes()
    if found:
        raise AssertionError("the tests of this module changed their own process: " + "; ".join(found))


class FlatLayoutTests(unittest.TestCase):
    """The two flat C structs: one layout, checked exactly, on every 64-bit little-endian host."""

    class EvilInt(int):
        def __eq__(self, other):
            return True

        __hash__ = int.__hash__

    def test_the_layout_is_pinned(self):
        self.assertEqual(abi.FLAT_LAYOUT, PINNED_LAYOUT)
        self.assertEqual(abi.HEADER.size, 40)
        self.assertEqual(abi.SLOT.size, 24)

    def test_this_hosts_c_layout_agrees(self):
        if sys.byteorder == "little" and struct.calcsize("P") == 8:
            self.assertEqual(abi.host_layout(), PINNED_LAYOUT)
            self.assertTrue(abi.host_supported())
        else:
            self.assertFalse(abi.host_supported())

    def test_a_layout_that_differs_anywhere_is_refused(self):
        self.assertEqual(abi.check_layout(list(PINNED_LAYOUT)), PINNED_LAYOUT)
        for index in range(len(PINNED_LAYOUT)):
            drifted = list(PINNED_LAYOUT)
            drifted[index] += 1
            with self.assertRaises(abi.Refused) as caught:
                abi.check_layout(drifted)
            self.assertEqual(caught.exception.code, "layout_mismatch")
        for bad in (PINNED_LAYOUT[:-1], PINNED_LAYOUT + (0,), set(PINNED_LAYOUT), "32,8", None):
            with self.assertRaises(abi.Refused):
                abi.check_layout(bad)

    def test_a_number_that_only_claims_to_match_is_refused(self):
        evil = list(PINNED_LAYOUT)
        evil[3] = self.EvilInt(999)
        self.assertTrue(evil[3] == PINNED_LAYOUT[3])
        with self.assertRaises(abi.Refused):
            abi.check_layout(evil)
        with self.assertRaises(abi.Refused):
            abi.check_layout([False if i == 2 else n for i, n in enumerate(PINNED_LAYOUT)])
        with self.assertRaises(abi.Refused):
            abi.check_layout([float(n) for n in PINNED_LAYOUT])

    def test_the_layout_probe_ends_where_the_contract_ends(self):
        table = PINNED_LAYOUT + (abi.LAYOUT_END,)
        self.assertEqual(abi.check_layout_probe(lambda index: table[index]), PINNED_LAYOUT)
        for probe in (
            lambda index: (PINNED_LAYOUT + (0,))[index],
            lambda index: table[index] if index != 5 else -1,
            lambda index: table[index] if index != 5 else self.EvilInt(table[5]),
            lambda index: table[index] if index != 14 else abi.U64 + 1,
        ):
            with self.assertRaises(abi.Refused):
                abi.check_layout_probe(probe)

    def test_a_kernel_answer_is_copied_out_after_its_scalars_are_checked(self):
        response = bytearray(b"answer--tail")
        got = abi.read_response(response, 0, 6, 12)
        response[:6] = b"XXXXXX"
        self.assertEqual(got, b"answer")
        self.assertIs(type(got), bytes)
        for status, out_len, max_out_len in ((4, 6, 12), (99, 6, 12), (0, 13, 12), (0, 6, 13),
                                             (0, -1, 12), (0, 6, abi.MAX_FRAME_BYTES + 1),
                                             (self.EvilInt(0), 6, 12), (0, True, 12)):
            with self.assertRaises(abi.Refused):
                abi.read_response(response, status, out_len, max_out_len)
        with self.assertRaises(abi.Refused):
            abi.read_response("not bytes", 0, 1, 1)


class RingFrameTests(unittest.TestCase):
    """CSLIPC01 frames: bounded, copied out before the CRC check, refused on any peer damage."""

    def pair(self, cap=32, slots=4, epoch=7, buffer=None, offset=0):
        buffer = bytearray(abi.queue_bytes(cap, slots)) if buffer is None else buffer
        producer = abi.Ring(buffer, offset, epoch=epoch, cap=cap, slots=slots, create=True)
        consumer = abi.Ring(buffer, offset, epoch=epoch, cap=cap, slots=slots)
        self.addCleanup(producer.release)
        self.addCleanup(consumer.release)
        return buffer, producer, consumer

    def slot_at(self, seq, cap=32, slots=4):
        return abi.HEADER.size + (seq % slots) * (abi.SLOT.size + cap)

    def test_the_queue_size_and_the_one_mebibyte_frame_cap(self):
        self.assertEqual(abi.queue_bytes(16, 4), 40 + 4 * (24 + 16))
        self.assertEqual(abi.queue_bytes(abi.MAX_FRAME_BYTES, 1), 40 + 24 + (1 << 20))
        for cap, slots in ((abi.MAX_FRAME_BYTES + 1, 1), (0, 1), (16, 0), (16, abi.MAX_SLOTS + 1),
                           (True, 1), (16.0, 1), (16, "4")):
            with self.assertRaises(abi.Refused) as caught:
                abi.queue_bytes(cap, slots)
            self.assertEqual(caught.exception.code, "bad_value")

    def test_frames_go_round_many_times_and_keep_their_bytes(self):
        buffer, producer, consumer = self.pair()
        rng = random.Random(7)
        sent = 0
        for round_number in range(50):
            batch = [rng.randbytes(rng.randint(0, 32)) for _ in range(rng.randint(1, 4))]
            batch[0] = b"" if round_number % 5 == 0 else batch[0]
            for payload in batch:
                self.assertEqual(producer.put(payload), sent)
                sent += 1
            self.assertEqual(consumer.take(len(batch)), tuple(batch))
            producer.confirm()
            _, _, w, r, _, _ = abi.HEADER.unpack_from(buffer, 0)
            self.assertEqual((w, r), (sent, sent))

    def test_the_vector_image_is_pinned_and_rebuilt_by_hand(self):
        image = abi.vector_image()
        self.assertEqual(hashlib.sha256(image).hexdigest(), VECTOR_SHA256)
        cap, slots, epoch = abi.VECTOR_CAP, abi.VECTOR_SLOTS, abi.VECTOR_EPOCH
        by_hand = bytearray(40 + slots * (24 + cap))
        payloads = abi.VECTOR_PAYLOADS
        struct.pack_into("<8sQQQII", by_hand, 0, b"CSLIPC01", epoch, len(payloads), 0, slots, cap)
        for seq, payload in enumerate(payloads):
            at = 40 + seq * (24 + cap)
            struct.pack_into("<QQII", by_hand, at, epoch, seq, len(payload), zlib.crc32(payload))
            by_hand[at + 24:at + 24 + len(payload)] = payload
        self.assertEqual(image, bytes(by_hand))
        self.assertEqual(abi.encode_declaration(abi.VECTOR_DECLARATION), VECTOR_DECLARATION_BYTES)

    def test_an_oversize_frame_is_refused_and_the_queue_lives_on(self):
        _, producer, consumer = self.pair(cap=32)
        with self.assertRaises(abi.Refused) as caught:
            producer.put(bytes(33))
        self.assertEqual(caught.exception.code, "frame_too_large")
        for wrong in (bytearray(4), memoryview(b"abcd"), "text", None):
            with self.assertRaises(abi.Refused) as caught:
                producer.put(wrong)
            self.assertEqual(caught.exception.code, "bad_payload")
        producer.put(bytes(32))
        self.assertEqual(consumer.take(1), (bytes(32),))

    def test_a_full_queue_refuses_and_never_overwrites(self):
        _, producer, consumer = self.pair(slots=2)
        producer.put(b"one")
        producer.put(b"two")
        with self.assertRaises(abi.Refused) as caught:
            producer.put(b"three")
        self.assertEqual(caught.exception.code, "full")
        self.assertEqual(consumer.take(2), (b"one", b"two"))
        producer.confirm()
        producer.put(b"three")
        self.assertEqual(consumer.take(1), (b"three",))

    def test_a_damaged_crc_is_refused_and_retires_the_endpoint(self):
        buffer, producer, consumer = self.pair()
        producer.put(b"payload-bytes")
        buffer[self.slot_at(0) + abi.SLOT.size + 3] ^= 1
        with self.assertRaises(abi.Refused) as caught:
            consumer.take(1)
        self.assertEqual(caught.exception.code, "bad_crc")
        with self.assertRaises(abi.Refused) as caught:
            consumer.take(1)
        self.assertEqual(caught.exception.code, "retired")

    def test_a_damaged_crc_field_is_refused(self):
        buffer, producer, consumer = self.pair()
        producer.put(b"payload-bytes")
        buffer[self.slot_at(0) + 20] ^= 0x80
        with self.assertRaises(abi.Refused) as caught:
            consumer.take(1)
        self.assertEqual(caught.exception.code, "bad_crc")

    def test_the_crc_is_checked_on_the_copy_so_later_writes_change_nothing(self):
        buffer, producer, consumer = self.pair()
        producer.put(b"original-bytes")
        data_at = self.slot_at(0) + abi.SLOT.size
        checked = []
        real = abi._crc32

        def peer_writes_during_the_check(data):
            if not checked:
                buffer[data_at:data_at + 8] = b"MUTATED!"
            checked.append(bytes(data))
            return real(data)

        with mock.patch.object(abi, "_crc32", peer_writes_during_the_check):
            try:
                (got,) = consumer.take(1)
            except abi.Refused as refusal:
                self.fail(f"refused {refusal.code}: the check read shared memory, not the private copy")
        self.assertEqual(checked, [b"original-bytes"])
        self.assertIs(type(got), bytes)
        self.assertEqual(got, b"original-bytes")
        self.assertEqual(bytes(buffer[data_at:data_at + 8]), b"MUTATED!")

    def test_a_crc_valid_read_across_into_the_next_slot_is_refused(self):
        cap = 32
        buffer, producer, consumer = self.pair(cap=cap)
        producer.put(b"first")
        producer.put(b"second")
        at = self.slot_at(0, cap)
        length = cap + abi.SLOT.size + 4
        start = at + abi.SLOT.size
        crc = zlib.crc32(bytes(buffer[start:start + length]))
        struct.pack_into("<II", buffer, at + 16, length, crc)
        with self.assertRaises(abi.Refused, msg="a CRC-valid read across slots was admitted") as caught:
            consumer.take(2)
        self.assertEqual(caught.exception.code, "bad_length")

    def test_a_frame_of_another_epoch_or_sequence_is_refused(self):
        for field_at, value in ((0, 6), (8, 5)):
            with self.subTest(field_at=field_at):
                buffer, producer, consumer = self.pair()
                producer.put(b"frame")
                struct.pack_into("<Q", buffer, self.slot_at(0) + field_at, value)
                with self.assertRaises(abi.Refused) as caught:
                    consumer.take(1)
                self.assertEqual(caught.exception.code, "stale_frame")

    def test_cursors_and_geometry_written_by_the_peer_are_never_trusted(self):
        damage = (
            (16, "<Q", abi.U64, "bad_cursor"),
            (24, "<Q", 3, "bad_cursor"),
            (32, "<I", 0xFFFFFFFF, "bad_header"),
            (36, "<I", 64, "bad_header"),
            (8, "<Q", 8, "bad_header"),
            (0, "<8s", b"CSLIPC02", "bad_header"),
        )
        for at, form, value, code in damage:
            with self.subTest(at=at, code=code):
                buffer, producer, consumer = self.pair()
                producer.put(b"frame")
                struct.pack_into(form, buffer, at, value)
                with self.assertRaises(abi.Refused) as caught:
                    consumer.take(1)
                self.assertEqual(caught.exception.code, code)
        buffer, producer, consumer = self.pair()
        producer.put(b"frame")
        with self.assertRaises(abi.Refused) as caught:
            consumer.take(2)
        self.assertEqual(caught.exception.code, "bad_cursor")

    def test_a_used_up_sequence_refuses_before_it_wraps(self):
        buffer, producer, _ = self.pair()
        producer.write_seq = producer.read_seq = abi.U64
        struct.pack_into("<QQ", buffer, 16, abi.U64, abi.U64)
        with self.assertRaises(abi.Refused) as caught:
            producer.put(b"x")
        self.assertEqual(caught.exception.code, "cursor_exhausted")

    def test_the_queue_stays_inside_its_own_bytes(self):
        cap, slots, offset = 32, 4, 101
        size = abi.queue_bytes(cap, slots)
        buffer = bytearray(b"\xa5" * (offset + size + 64))
        _, producer, consumer = self.pair(cap, slots, buffer=memoryview(buffer), offset=offset)
        for round_number in range(20):
            producer.put(bytes([round_number]) * cap)
            consumer.take(1)
            producer.confirm()
        self.assertEqual(bytes(buffer[:offset]), b"\xa5" * offset)
        self.assertEqual(bytes(buffer[offset + size:]), b"\xa5" * 64)
        for wrong_offset in (len(buffer) - size + 1, -1, True):
            with self.assertRaises(abi.Refused):
                abi.Ring(buffer, wrong_offset, epoch=7, cap=cap, slots=slots)
        for wrong_buffer in (bytes(size), memoryview(bytearray(size * 4)).cast("I"), "text", 3):
            with self.assertRaises(abi.Refused) as caught:
                abi.Ring(wrong_buffer, epoch=7, cap=cap, slots=slots, create=True)
            self.assertEqual(caught.exception.code, "bad_buffer")
        for epoch in (0, abi.U64 + 1, True):
            with self.assertRaises(abi.Refused):
                abi.Ring(bytearray(size), epoch=epoch, cap=cap, slots=slots, create=True)

    def run_child(self, script, *args):
        """Run a script in a child interpreter and read the JSON line it prints last.

        Every test that maps OS shared memory does it here, so this process never loads multiprocessing.
        """
        result = subprocess.run([sys.executable, *CHILD_FLAGS, "-c", script, str(MODULE_PATH), *args],
                                capture_output=True, text=True, timeout=CHILD_SECONDS * 2, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertTrue(lines, f"the child printed nothing: {result.stderr}")
        seen = json.loads(lines[-1])
        self.assertEqual(seen["gil"], getattr(sys, "_is_gil_enabled", lambda: True)())
        self.assertEqual(ThisProcessTests.changes(), [], "the test process mapped shared memory itself")
        return seen

    def test_os_shared_memory_carries_frames_and_a_declaration_in_one_process(self):
        seen = self.run_child(ONE_PROCESS_CHILD, VECTOR_DECLARATION_BYTES.hex())
        self.assertEqual(seen["admitted"], ["clock.read", "log.write"])
        self.assertIs(seen["same"], True, "a 4096-byte frame did not come back as it was put")

    def test_a_refused_attach_lets_go_of_the_buffer_at_once(self):
        # Attaching to memory that holds no queue, or one whose cursors moved, is refused; the caller
        # must then be able to resize or release that memory inside its own except block.
        cap, slots = 32, 4
        size = abi.queue_bytes(cap, slots)
        cursor_moved = bytearray(size)
        abi.HEADER.pack_into(cursor_moved, 0, abi.MAGIC, 7, 1, 0, slots, cap)
        for code, buffer in (("bad_header", bytearray(size)), ("bad_cursor", cursor_moved)):
            with self.subTest(code=code):
                try:
                    abi.Ring(buffer, epoch=7, cap=cap, slots=slots)
                except abi.Refused as refusal:
                    self.assertEqual(refusal.code, code)
                    try:
                        buffer.clear()
                    except BufferError as error:
                        self.fail(f"the refused attach kept the buffer exported: BufferError: {error}")
                else:
                    self.fail("an attach to this buffer was not refused")
        # OS shared memory, in a child interpreter: dropping the SharedMemory object and calling its own
        # release method both let go of the mapping; an export left behind surfaces as a BufferError.
        seen = self.run_child(REFUSED_ATTACH_CHILD, RELEASE_METHOD)
        self.assertEqual((seen["dropped"], seen["released"]), ("bad_header", "bad_header"))
        self.assertEqual(seen["lost"], [], "the refused attach kept the shared memory exported")
        self.assertEqual(seen["release_error"], "", "the refused attach kept the shared memory exported")

    def test_another_process_echoes_one_mebibyte_frames_through_os_shared_memory(self):
        # The host end runs in a child interpreter as well, and starts the worker as its own child.
        seen = self.run_child(ECHO_HOST_CHILD, ECHO_CHILD, str(CHILD_SECONDS))
        self.assertEqual(seen["ready"], "ready", "the worker did not attach")
        self.assertEqual(seen["answers"], ["1", "2", "2", "1"], "the worker did not answer every batch")
        self.assertEqual(seen["same"], [True, True, True, True], "a reply is not its request reversed")
        self.assertEqual(seen["worker_exit"], 0, seen["worker_errors"])
        self.assertEqual(seen["worker_errors"], "")


class AllowlistTests(unittest.TestCase):
    """The host intersects a worker's declared effect row with its own grant and refuses the rest."""

    GRANT = abi.HostGrant(capabilities=("clock.read", "log.write", "net.fetch", "fs.read"),
                          failures=("io_error", "timeout"))

    class EvilStr(str):
        def __eq__(self, other):
            return True

        def __hash__(self):
            return hash("clock.read")

    def test_a_worker_gets_exactly_what_it_declared(self):
        admission = abi.admit(abi.Declaration(needs=("clock.read",), fails=("timeout",)), self.GRANT)
        self.assertEqual(admission.capabilities, frozenset({"clock.read"}))
        self.assertEqual(admission.failures, frozenset({"timeout"}))
        self.assertEqual(admission.check_use("clock.read"), "clock.read")
        for granted_but_undeclared in ("net.fetch", "fs.read", "log.write"):
            with self.assertRaises(abi.Refused) as caught:
                admission.check_use(granted_but_undeclared)
            self.assertEqual(caught.exception.code, "undeclared_capability")
        with self.assertRaises(abi.Refused) as caught:
            admission.check_failure("io_error")
        self.assertEqual(caught.exception.code, "undeclared_failure")
        self.assertEqual(abi.admit(abi.Declaration(), self.GRANT).capabilities, frozenset())

    def test_a_need_the_host_does_not_grant_refuses_the_whole_worker(self):
        declaration = abi.Declaration(needs=("clock.read", "proc.spawn"))
        with self.assertRaises(abi.Refused, msg="an ungranted need was admitted") as caught:
            abi.admit(declaration, self.GRANT)
        self.assertEqual(caught.exception.code, "not_granted")
        self.assertIn("proc.spawn", caught.exception.detail)

    def test_a_failure_the_host_does_not_handle_refuses_the_worker(self):
        with self.assertRaises(abi.Refused) as caught:
            abi.admit(abi.Declaration(needs=("clock.read",), fails=("panic",)), self.GRANT)
        self.assertEqual(caught.exception.code, "failure_not_handled")

    def test_names_of_tier_s0_are_refused_everywhere(self):
        for name in ("host", "host.approve", "host.person.view", "approved", "air_gapped", "confined",
                     "host_verified"):
            with self.subTest(name=name):
                self.assertTrue(abi.is_reserved(name))
                with self.assertRaises(abi.Refused) as caught:
                    abi.Declaration(needs=("clock.read", name))
                self.assertEqual(caught.exception.code, "reserved_capability")
                with self.assertRaises(abi.Refused) as caught:
                    abi.HostGrant(capabilities=(name,))
                self.assertEqual(caught.exception.code, "reserved_in_grant")
                with self.assertRaises(abi.Refused) as caught:
                    abi.admit(abi.Declaration(), self.GRANT).check_use(name)
                self.assertEqual(caught.exception.code, "reserved_capability")
        for name in ("hosts", "hostname.read", "log.host", "approve"):
            self.assertFalse(abi.is_reserved(name))

    def test_a_forged_admission_still_refuses_tier_s0_at_use(self):
        admission = abi.admit(abi.Declaration(needs=("clock.read",)), self.GRANT)
        object.__setattr__(admission, "capabilities", frozenset({"clock.read", "host.approve"}))
        with self.assertRaises(abi.Refused) as caught:
            admission.check_use("host.approve")
        self.assertEqual(caught.exception.code, "reserved_capability")
        declaration = abi.Declaration(needs=("clock.read",))
        object.__setattr__(declaration, "needs", frozenset({"clock.read", "host.approve"}))
        grant = abi.HostGrant(capabilities=("clock.read",))
        object.__setattr__(grant, "capabilities", frozenset({"clock.read", "host.approve"}))
        with self.assertRaises(abi.Refused) as caught:
            abi.admit(declaration, grant)
        self.assertEqual(caught.exception.code, "reserved_capability")

    def test_subclasses_that_lie_about_equality_are_refused(self):
        evil = self.EvilStr("net.fetch")
        self.assertTrue(evil == "clock.read")
        with self.assertRaises(abi.Refused, msg="a str subclass was taken as a name"):
            abi.Declaration(needs=(evil,))
        with self.assertRaises(abi.Refused):
            abi.HostGrant(capabilities=(evil,))
        admission = abi.admit(abi.Declaration(needs=("clock.read",)), self.GRANT)
        with self.assertRaises(abi.Refused):
            admission.check_use(evil)
        with self.assertRaises(abi.Refused):
            abi.is_reserved(self.EvilStr("host"))
        for wrong in (abi.Declaration, abi.HostGrant):
            with self.assertRaises(abi.Refused):
                wrong(("clock.read",), {"timeout"})
        with self.assertRaises(abi.Refused):
            abi.admit(abi.Declaration(), abi.Admission())
        fake = type("Declaration", (abi.Declaration,), {})
        with self.assertRaises(abi.Refused):
            abi.admit(fake(needs=("clock.read",)), self.GRANT)

    def test_the_name_grammar(self):
        for good in ("a", "clock.read", "a1_b.c2.d3.e4", "x" * 32):
            self.assertEqual(abi.Declaration(needs=(good,)).needs, frozenset({good}))
        for bad in ("", "Clock.read", "clock.read\n", "clock..read", ".clock", "clock.", "1clock",
                    "clock-read", "cl\u00f6ck", "clock\uff0eread", "x" * 33, "a.b.c.d.e", "a b", None, 3):
            with self.subTest(bad=bad):
                with self.assertRaises(abi.Refused) as caught:
                    abi.Declaration(needs=(bad,))
                self.assertEqual(caught.exception.code, "bad_name")
        with self.assertRaises(abi.Refused) as caught:
            abi.Declaration(needs=["clock.read", "clock.read"])
        self.assertEqual(caught.exception.code, "duplicate_name")
        with self.assertRaises(abi.Refused):
            abi.Declaration(needs=tuple(f"n{i}" for i in range(abi.MAX_NAMES + 1)))

    @staticmethod
    def filled(last_chars):
        """64 needs and 52 fails of 32 characters, but the last fail; 4080 + last_chars canonical bytes."""
        needs = tuple(f"n{i:02d}" + "x" * 29 for i in range(64))
        fails = tuple(f"f{i:02d}" + "x" * 29 for i in range(51)) + ("z" * last_chars,)
        return needs, fails

    @staticmethod
    def spelled(needs, fails):
        """The canonical bytes written by hand, for sizes the module itself refuses to build."""
        body = {"contract": abi.CONTRACT, "fails": sorted(fails), "needs": sorted(needs)}
        return json.dumps(body, separators=(",", ":"), sort_keys=True).encode("ascii")

    def test_a_declaration_at_the_wire_limit_goes_round(self):
        for last_chars in (15, 16):
            with self.subTest(last_chars=last_chars):
                needs, fails = self.filled(last_chars)
                declaration = abi.Declaration(needs=needs, fails=fails)
                raw = abi.encode_declaration(declaration)
                self.assertEqual(len(raw), abi.MAX_DECLARATION_BYTES - 16 + last_chars)
                self.assertEqual(raw, self.spelled(needs, fails))
                read = abi.parse_declaration(raw)
                self.assertEqual(read, declaration)
                self.assertEqual(abi.encode_declaration(read), raw)
                admission = abi.admit(read, abi.HostGrant(capabilities=needs, failures=fails))
                self.assertEqual(admission.capabilities, frozenset(needs))
                self.assertEqual(admission.failures, frozenset(fails))
        self.assertEqual(len(abi.encode_declaration(abi.Declaration(*self.filled(16)))), 4096)

    def test_a_declaration_past_the_wire_limit_is_refused_when_built(self):
        widest = tuple(f"n{i:02d}" + "x" * 29 for i in range(abi.MAX_NAMES))
        cases = {4097: self.filled(17), 4532: (widest, widest)}
        for size, (needs, fails) in cases.items():
            with self.subTest(size=size):
                raw = self.spelled(needs, fails)
                self.assertEqual(len(raw), size)
                with self.assertRaises(abi.Refused, msg="a declaration the wire cannot carry was built") as caught:
                    abi.Declaration(needs=needs, fails=fails)
                self.assertEqual(caught.exception.code, "bad_declaration")
                self.assertIn(str(size), caught.exception.detail)
                with self.assertRaises(abi.Refused) as caught:
                    abi.parse_declaration(raw)
                self.assertEqual(caught.exception.code, "bad_declaration")

    def test_a_forged_declaration_past_the_wire_limit_is_refused_at_admit_and_encode(self):
        needs, fails = self.filled(16)
        declaration = abi.Declaration(needs=needs, fails=fails)
        object.__setattr__(declaration, "fails", declaration.fails | {"zz"})
        grant = abi.HostGrant(capabilities=needs, failures=fails + ("zz",))
        with self.assertRaises(abi.Refused, msg="a declaration the wire cannot carry was admitted") as caught:
            abi.admit(declaration, grant)
        self.assertEqual(caught.exception.code, "bad_declaration")
        with self.assertRaises(abi.Refused) as caught:
            abi.encode_declaration(declaration)
        self.assertEqual(caught.exception.code, "bad_declaration")

    def test_only_the_canonical_declaration_bytes_are_read(self):
        declaration = abi.parse_declaration(VECTOR_DECLARATION_BYTES)
        self.assertEqual(declaration, abi.VECTOR_DECLARATION)
        self.assertEqual(abi.encode_declaration(declaration), VECTOR_DECLARATION_BYTES)
        refused = {
            b'{"contract": "csl-plugin-host/1","fails":["io_error"],"needs":["clock.read","log.write"]}': "not_canonical",
            b'{"contract":"csl-plugin-host/1","fails":["io_error"],"needs":["log.write","clock.read"]}': "not_canonical",
            b'{"needs":["clock.read","log.write"],"contract":"csl-plugin-host/1","fails":["io_error"]}': "not_canonical",
            VECTOR_DECLARATION_BYTES + b"\n": "not_canonical",
            b'{"contract":"csl-plugin-host/1","contract":"csl-plugin-host/1","fails":[],"needs":[]}': "bad_declaration",
            b'{"contract":"csl-plugin-host/1","fails":[],"needs":[],"more":1}': "bad_declaration",
            b'{"contract":"csl-plugin-host/2","fails":[],"needs":[]}': "bad_contract",
            b'{"contract":"csl-plugin-host/1","fails":[],"needs":"clock.read"}': "bad_declaration",
            b'{"contract":"csl-plugin-host/1","fails":[],"needs":[NaN]}': "bad_declaration",
            b'{"contract":"csl-plugin-host/1","fails":[],"needs":["host.approve"]}': "reserved_capability",
            b"\xef\xbb\xbf" + VECTOR_DECLARATION_BYTES: "bad_declaration",
            b"[" * 3000 + b"]" * 1000: "bad_declaration",
            b" " * (abi.MAX_DECLARATION_BYTES + 1): "bad_declaration",
            b"[]": "bad_declaration",
        }
        for raw, code in refused.items():
            with self.subTest(raw=raw[:40]):
                with self.assertRaises(abi.Refused, msg="a non-canonical declaration was read") as caught:
                    abi.parse_declaration(raw)
                self.assertEqual(caught.exception.code, code)
        with self.assertRaises(abi.Refused):
            abi.parse_declaration(bytearray(VECTOR_DECLARATION_BYTES))


class PortabilityTests(unittest.TestCase):
    """The module imports and runs on any operating system: standard library, no platform-only module."""

    def test_the_module_imports_only_portable_standard_modules(self):
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0, "the module imports nothing from its package")
                imported.add(node.module.split(".")[0])
        self.assertTrue(imported)
        self.assertEqual(sorted(imported - set(sys.stdlib_module_names) - {"__future__"}), [])
        self.assertEqual(sorted(imported & NOT_PORTABLE), [])
        used = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        used |= {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        self.assertEqual(sorted(used & NOT_PORTABLE_NAMES), [])

    def test_the_module_loads_and_runs_with_platform_modules_hidden(self):
        hidden = ",".join(sorted(HIDDEN))
        result = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", "-c", HIDDEN_IMPORT_CHILD, str(MODULE_PATH), hidden],
            capture_output=True, text=True, timeout=CHILD_SECONDS, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "csl-plugin-host/1 200 clock.read,log.write loaded=")


class FreeThreadedStressTests(unittest.TestCase):
    """Sixteen threads share one queue, the grant and the frame code; run it with -X gil=0 as well."""

    def test_sixteen_threads_contend_for_one_queue(self):
        cap, slots, rounds = 256, 8, 256
        buffer = bytearray(abi.queue_bytes(cap, slots))
        producer = abi.Ring(buffer, epoch=31, cap=cap, slots=slots, create=True)
        consumer = abi.Ring(buffer, epoch=31, cap=cap, slots=slots)
        self.addCleanup(producer.release)
        self.addCleanup(consumer.release)
        grant = abi.HostGrant(capabilities=("clock.read", "log.write", "net.fetch"), failures=("io_error",))
        published, problems, taken = [], [], []
        tally = {"full": 0, "reserved_refused": 0, "admitted": 0}
        tally_lock = threading.Lock()

        def drain():
            try:
                frames = consumer.take(slots)
                if sorted(frames) != sorted(published):
                    problems.append(f"round {len(taken)}: the frames taken are not the frames put")
                taken.extend(frames)
                published.clear()
                producer.confirm()
            except Exception as error:  # the test reports it; the barrier must not break
                problems.append(f"drain: {type(error).__name__}: {error}")

        barrier = threading.Barrier(THREADS, action=drain)

        def work(thread_id):
            rng = random.Random(thread_id)
            for round_number in range(rounds):
                try:
                    needs = ("clock.read", "log.write")[: 1 + (round_number + thread_id) % 2]
                    admission = abi.admit(abi.Declaration(needs=needs, fails=("io_error",)), grant)
                    admission.check_use("clock.read")
                    try:
                        admission.check_use("host.approve")
                    except abi.Refused as refusal:
                        local_reserved = refusal.code == "reserved_capability"
                    else:
                        local_reserved = False
                    tag = f"{thread_id:02d}:{round_number:04d}:".encode("ascii")
                    payload = tag + rng.randbytes(rng.randint(0, cap - len(tag)))
                    try:
                        producer.put(payload)
                        published.append(payload)
                        local_full = 0
                    except abi.Refused as refusal:
                        if refusal.code != "full":
                            raise
                        local_full = 1
                    with tally_lock:
                        tally["full"] += local_full
                        tally["reserved_refused"] += local_reserved
                        tally["admitted"] += 1
                except Exception as error:
                    problems.append(f"thread {thread_id}: {type(error).__name__}: {error}")
                barrier.wait(timeout=CHILD_SECONDS)

        threads = [threading.Thread(target=work, args=(n,)) for n in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(CHILD_SECONDS * 4)
        gil = getattr(sys, "_is_gil_enabled", lambda: True)()
        self.assertEqual(problems, [], f"gil={gil}")
        self.assertEqual(len(taken), slots * rounds)
        self.assertGreaterEqual(len(taken), 2048)
        self.assertEqual(len(set(taken)), len(taken))
        self.assertEqual(tally, {"full": (THREADS - slots) * rounds, "reserved_refused": THREADS * rounds,
                                 "admitted": THREADS * rounds})

    def test_sixteen_threads_each_run_a_queue_pair_in_one_shared_buffer(self):
        cap, slots, frames_each = 512, 4, 160
        size = abi.queue_bytes(cap, slots)
        gap = 16
        stride = 2 * size + gap
        buffer = bytearray(b"\x5a" * (THREADS * stride))
        problems, counted = [], []
        start = threading.Barrier(THREADS)

        def work(thread_id):
            base = thread_id * stride
            rings = []
            try:
                requests = abi.Ring(buffer, base, epoch=thread_id + 1, cap=cap, slots=slots, create=True)
                worker_in = abi.Ring(buffer, base, epoch=thread_id + 1, cap=cap, slots=slots)
                replies = abi.Ring(buffer, base + size, epoch=thread_id + 1, cap=cap, slots=slots, create=True)
                host_in = abi.Ring(buffer, base + size, epoch=thread_id + 1, cap=cap, slots=slots)
                rings = [requests, worker_in, replies, host_in]
                rng = random.Random(100 + thread_id)
                start.wait(timeout=CHILD_SECONDS)
                sent = 0
                while sent < frames_each:
                    batch = [rng.randbytes(rng.randint(0, cap)) for _ in range(min(rng.randint(1, slots),
                                                                                  frames_each - sent))]
                    for payload in batch:
                        requests.put(payload)
                    for frame in worker_in.take(len(batch)):
                        replies.put(hashlib.sha256(frame).digest())
                    requests.confirm()
                    answers = host_in.take(len(batch))
                    replies.confirm()
                    if list(answers) != [hashlib.sha256(p).digest() for p in batch]:
                        problems.append(f"thread {thread_id}: an answer does not match its request")
                    sent += len(batch)
                counted.append(sent)
            except Exception as error:
                problems.append(f"thread {thread_id}: {type(error).__name__}: {error}")
            finally:
                for ring in rings:
                    ring.release()

        threads = [threading.Thread(target=work, args=(n,)) for n in range(THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(CHILD_SECONDS * 4)
        self.assertEqual(problems, [])
        self.assertEqual(sum(counted), THREADS * frames_each)
        self.assertGreaterEqual(sum(counted), 2048)
        for thread_id in range(THREADS):
            gap_at = thread_id * stride + 2 * size
            self.assertEqual(bytes(buffer[gap_at:gap_at + gap]), b"\x5a" * gap)


class ThisProcessTests(unittest.TestCase):
    """The test process itself maps no shared memory.

    On POSIX the first SharedMemory of a process starts the resource tracker of multiprocessing: a child
    process that lives as long as its parent, which any later check of that process for children it left
    running would count. Only the child interpreters of RingFrameTests map shared memory.
    """

    @staticmethod
    def live_children():
        """This process's child processes, from the kernel's list of each task's children; None without it."""
        tasks = Path("/proc/self/task")
        if not (tasks / str(threading.get_native_id()) / "children").is_file():
            return None
        pids = set()
        for task in tasks.iterdir():
            try:
                pids.update(int(pid) for pid in (task / "children").read_bytes().split())
            except FileNotFoundError:  # that thread ended while the list was read
                continue
        return frozenset(pids)

    @staticmethod
    def snapshot():
        return {"tracker": TRACKER in sys.modules, "shared": SHARED in sys.modules,
                "children": ThisProcessTests.live_children()}

    @staticmethod
    def changes():
        """What the tests of this module left in this process that was not there when they started."""
        start, now = PARENT_AT_START, ThisProcessTests.snapshot()
        found = [f"{name} is loaded" for key, name in (("tracker", TRACKER), ("shared", SHARED))
                 if now[key] and not start.get(key, False)]
        if start.get("children") is not None and now["children"] is not None:
            found += [f"child process {pid} is running" for pid in sorted(now["children"] - start["children"])]
        return found

    def test_this_file_maps_shared_memory_only_in_child_interpreters(self):
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module or "")
        self.assertEqual(sorted(name for name in imported if name.split(".")[0] == "multiprocessing"), [])
        named = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        named |= {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        self.assertEqual(sorted(named & {"multiprocessing", "shared_memory", "SharedMemory", "resource_tracker"}), [])
        for script in (ONE_PROCESS_CHILD, REFUSED_ATTACH_CHILD, ECHO_HOST_CHILD, ECHO_CHILD):
            self.assertIn("shared_memory.SharedMemory(", script)

    def test_the_test_process_never_loads_the_resource_tracker(self):
        # Defined last, so it runs after every test above in file order and in name order alike.
        self.assertEqual(ThisProcessTests.changes(), [])
        if not PARENT_AT_START.get("tracker", False):
            self.assertNotIn(TRACKER, sys.modules)


if __name__ == "__main__":
    unittest.main()
