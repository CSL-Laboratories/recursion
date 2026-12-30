"""Worker and framing contracts of the plugin host, all in this process.

The real channel framing and host program run over byte streams, and the ring bridge and the queues over plain
bytearrays: no socket, no child process, no file. The native module is switched off, so every host checks the
same Python code. Every thread is joined, and a test that leaves one running fails.
"""

import array
import base64
import io
import json
import struct
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core import plugin_host as host
from recursion_core.plugin_host import _ring_host_bridge as bridge
from recursion_core.plugin_host import polyglot_abi as abi
from recursion_core.plugin_host import ring_lease, shm_ring, wall_linux
from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.limits import ARTIFACT

JOIN_SECONDS = 30
REGION = shm_ring.DATA_OFF + shm_ring.MIN_DATA_LEN
HELLO = {"type": "hello", "channel": hc.CHANNEL}
BYE = {"type": "bye", "reason": "done"}
SOURCE = b"""
core = None

def bind_core(relay):
    global core
    core = relay

def registry():
    return {'served': True}

def operator(command):
    do = command.get('do')
    if do == 'core':
        return core(b'ask').decode('ascii')
    if do == 'exit':
        raise SystemExit(3)
    if do == 'interrupt':
        raise KeyboardInterrupt
    if do == 'error':
        raise LookupError('private words')
    if do == 'opaque':
        return object()
    return command
"""


def attempt(work, *args, **kwargs):
    """("ok", value), or the refusal's code (the exception's type name when it has none)."""
    try:
        return "ok", work(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - the outcome is what each test compares
        return getattr(exc, "code", None) or type(exc).__name__


def together(count, work):
    """Run work(0) .. work(count - 1) on threads that start at one barrier; return the outcomes in order."""
    barrier, outcomes = threading.Barrier(count), [None] * count

    def run(index):
        barrier.wait(JOIN_SECONDS)
        outcomes[index] = attempt(work, index)

    threads = [threading.Thread(target=run, args=(index,), daemon=True) for index in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(JOIN_SECONDS)
    return outcomes


def resizable(buffer):
    """Whether every view of the bytearray was let go."""
    try:
        buffer.append(0)
        buffer.pop()
    except BufferError:
        return False
    return True


def b64(data):
    return base64.b64encode(data).decode("ascii")


def load(id_, source=SOURCE):
    return {"type": "load", "id": id_, "plugin_id": "demo.plugin", "manifest_b64": b64(b"{}"),
            "files": {ARTIFACT: b64(source)}}


def call(id_, name="operator", **args):
    return {"type": "call", "id": id_, "name": name, "args": args}


def core(id_, data):
    return {"type": "core", "id": id_, "bytes_b64": b64(data)}


def result(id_, value):
    return {"type": "result", "id": id_, "value": value}


def proven(**changes):
    record = dict.fromkeys(wall_linux.RECORD_CHECKS, True)
    record.update(landlock_abi=6, landlock_scopes=list(wall_linux.EXPECTED_SCOPES_ABI6), proven=True,
                  writes=dict.fromkeys(wall_linux.WRITE_KINDS, "refused_by_landlock"))
    record.update(changes)
    return record


class ShortReader(io.BytesIO):
    """A stream that gives at most three bytes a read and keeps the size of every read asked of it."""

    def __init__(self, data):
        super().__init__(data)
        self.asked = []

    def read(self, size=-1):
        self.asked.append(size)
        return super().read(min(size, 3) if size >= 0 else size)


class ContractCase(unittest.TestCase):
    def setUp(self):
        before = set(threading.enumerate())
        self.addCleanup(lambda: self.assertEqual([], [t for t in threading.enumerate() if t not in before]))
        native = mock.patch.object(shm_ring._native, "probe", return_value=None)
        native.start()
        self.addCleanup(native.stop)

    def refusal_of(self, work, *args):
        try:
            outcome = work(*args)
        except Exception as exc:  # noqa: BLE001 - any other exception fails the assertion below
            outcome = exc
        self.assertIsInstance(outcome, hc.ChannelRefusal)
        return outcome.code, outcome.detail


class ChannelFramingTests(ContractCase):
    BYE_FRAME = hc.encode(BYE)

    def test_an_oversize_frame_is_drained_to_the_next_frame_boundary(self):
        body = self.BYE_FRAME[host.HEADER.size:]
        with mock.patch.object(hc, "frame_limit", return_value=len(body)):
            over = host.HEADER.pack(len(body) + 1) + b"x" * (len(body) + 1)
            channel = host._Channel(ShortReader(over + over + self.BYE_FRAME), None)
            for _ in range(2):
                self.assertEqual(("message_invalid", "frame_too_large"), self.refusal_of(channel.receive))
            self.assertEqual(("ok", BYE), attempt(channel.receive))  # exactly the limit is taken
            self.assertEqual(("ok", None), attempt(channel.receive))
        reader = ShortReader(b"\xff" * host.HEADER.size + b"only this")  # a claim of 4 GiB sizes no read
        channel = host._Channel(reader, None)
        self.assertEqual(("message_invalid", "frame_too_large"), self.refusal_of(channel.receive))
        self.assertLessEqual(max(reader.asked), io.DEFAULT_BUFFER_SIZE)
        self.assertEqual(("ok", None), attempt(channel.receive))

    def test_every_cut_of_a_frame_is_truncated_and_only_a_clean_end_is_none(self):
        for cut in range(1, len(self.BYE_FRAME)):
            with self.subTest(cut=cut):
                channel = host._Channel(io.BytesIO(self.BYE_FRAME[:cut]), None)
                self.assertEqual(("message_invalid", "frame_truncated"), self.refusal_of(channel.receive))
        self.assertEqual(("ok", None), attempt(host._Channel(io.BytesIO(), None).receive))
        nothing_yet = mock.Mock(read=mock.Mock(return_value=None))
        self.assertEqual("BlockingIOError", attempt(host._Channel(nothing_yet, None).receive))

    def test_send_writes_nothing_of_a_message_the_daemon_may_not_be_sent(self):
        writer = mock.Mock(wraps=io.BytesIO())
        channel = host._Channel(None, writer)
        self.assertEqual("message_wrong_side", attempt(channel.send, load(1)))
        self.assertEqual("message_invalid", attempt(channel.send, dict(result(1, None), id=-1)))
        writer.write.assert_not_called()
        self.assertEqual(("ok", None), attempt(channel.send, result(1, "v")))
        self.assertEqual(hc.encode(result(1, "v")), b"".join(bytes(c.args[0]) for c in writer.write.mock_calls))
        writer.flush.assert_called_once_with()


class HostLifecycleTests(ContractCase):
    def run_host(self, *items, wall=None):
        """Serve the messages (raw bytes go in as they are); return the program, its answers and its input."""
        reader = io.BytesIO(b"".join(i if type(i) is bytes else hc.encode(i) for i in items))
        writer = io.BytesIO()
        probe = SimpleNamespace(gil_enabled=lambda: False)
        program = host._Program(host._Channel(reader, writer), probe, (proven() if wall is None else wall, None))
        self.assertEqual(("ok", None), attempt(program.serve))
        output, answers = writer.getvalue(), []
        while output:
            (length,) = host.HEADER.unpack_from(output)
            answers.append(json.loads(output[host.HEADER.size:host.HEADER.size + length]))
            output = output[host.HEADER.size + length:]
        self.assertEqual("hello", answers[0]["type"])
        return program, answers[1:], reader

    def short(self, answers):
        return [(a["id"], a["code"]) if a["type"] == "refusal" else (a["id"], a["type"]) for a in answers]

    def test_nothing_is_served_before_the_one_hello(self):
        late = {"type": "refusal", "id": None, "code": "a_later_code", "detail": ""}
        program, answers, _ = self.run_host(
            late, load(1), call(2, "registry"), dict(HELLO, gil_check="off"), HELLO, load(3), call(4, "registry"), BYE)
        self.assertEqual([(1, "message_invalid"), (2, "message_invalid"), (None, "message_invalid"),
                          (3, "result"), (4, "result")], self.short(answers))
        self.assertEqual("hello: already received", answers[2]["detail"])
        self.assertEqual({"offers": ["operator", "registry"], "bind_core": "bound"}, answers[3]["value"])
        # The refused second hello did not put the default policy back.
        self.assertEqual({"gil_check": "off", "gil": "disabled", "accepting_work": True}, program.status())

    def test_no_byte_after_a_bye_is_read(self):
        rest = hc.encode(load(1)) + b"\xff\xff"
        for before, count in (((), 0), ((HELLO, load(7)), 1)):
            with self.subTest(count=count):
                _, answers, reader = self.run_host(*before, BYE, rest)
                self.assertEqual(count, len(answers))
                self.assertEqual(rest, reader.read())

    def test_a_crash_or_a_bad_frame_costs_one_answer_and_the_next_call_is_served(self):
        kinds = (("error", "LookupError"), ("exit", "SystemExit"), ("interrupt", "KeyboardInterrupt"),
                 ("opaque", "object"))
        for do, name in kinds:
            with self.subTest(do=do):
                bad = host.HEADER.pack(1) + b"{"
                _, answers, _ = self.run_host(
                    HELLO, load(1), call(2, command={"do": do}), bad, call(3, command={"n": 3}), BYE)
                self.assertEqual([(1, "result"), (2, "call_failed"), (None, "message_invalid"), (3, "result")],
                                 self.short(answers))
                self.assertIn(name, answers[1]["detail"])
                self.assertNotIn("private", answers[1]["detail"])
                self.assertEqual({"n": 3}, answers[3]["value"])

    def test_calls_that_arrive_during_a_core_request_are_served_after_it_in_order(self):
        _, answers, _ = self.run_host(
            HELLO, load(1), call(2, command={"do": "core"}), call(3, command={"n": 3}), core(99, b"stray"),
            call(4, command={"n": 4}), core(0, b"yes"), call(5, command={"n": 5}), BYE)
        self.assertEqual(core(0, b"ask"), answers[1])
        self.assertEqual((99, "message_invalid"), self.short(answers)[2])
        self.assertEqual([result(2, "yes"), result(3, {"n": 3}), result(4, {"n": 4}), result(5, {"n": 5})],
                         answers[3:])

    def test_the_end_of_input_during_a_core_request_ends_the_host_with_no_answer(self):
        for ending in ((), (BYE, core(0, b"late"))):
            with self.subTest(ending=len(ending)):
                program, answers, _ = self.run_host(
                    HELLO, load(1), call(2, command={"do": "core"}), call(3, command={"n": 3}), *ending)
                self.assertEqual([(1, "result"), (0, "core")], self.short(answers))
                self.assertEqual("EOFError", attempt(program._relay_core, b"again"))

    def test_each_part_the_wall_did_not_prove_is_named_alone(self):
        self.assertEqual([], host._wall_missing(proven(), None))
        self.assertEqual(["why"], host._wall_missing(proven(), "why"))
        self.assertEqual(["why", "no_record"], host._wall_missing(None, "why"))
        for name in wall_linux.RECORD_CHECKS + ("proven",):
            self.assertEqual([name], host._wall_missing(proven(**{name: 1}), None))  # only True itself proves
        for kind in wall_linux.WRITE_KINDS:
            writes = dict(proven()["writes"], **{kind: "refused_elsewhere"})
            self.assertEqual(["writes." + kind], host._wall_missing(proven(writes=writes), None))
        self.assertEqual(["landlock_scopes"], host._wall_missing(proven(landlock_scopes=[]), None))
        old = dict(proven()["writes"], truncate="refused_by_filter")
        self.assertEqual(["writes.truncate"], host._wall_missing(proven(writes=old), None))
        self.assertNotIn("writes.truncate", host._wall_missing(proven(writes=old, landlock_abi=2), None))

    def test_a_host_with_an_unproven_wall_runs_no_plugin_byte_and_says_why_within_the_limit(self):
        nothing = {"proven": False, "landlock_abi": 6}
        for wall, last in (({}, "proven"), (nothing, "proven"), (proven(signal_other=False), "signal_other")):
            with self.subTest(wall=len(wall)):
                program, answers, _ = self.run_host(HELLO, load(1), load(2), call(3, "registry"), BYE, wall=wall)
                self.assertEqual([(1, "plugin_wall_unproven"), (2, "plugin_wall_unproven"), (3, "call_not_offered")],
                                 self.short(answers))
                self.assertFalse(program._plugin_code_ran)
                missing = host._wall_missing(wall, None)
                self.assertEqual(last, missing[-1])
                for answer in answers[:2]:
                    self.assertTrue(answer["detail"].endswith("issing: " + ", ".join(missing)), answer["detail"])
                    self.assertLessEqual(len(answer["detail"]), 1000)


class BridgeLifecycleTests(ContractCase):
    def setUp(self):
        super().setUp()
        self.host = SimpleNamespace(_ring_bridge=None)
        self.ended = []
        self.addCleanup(lambda: bridge.detach(self.host))

    def provider(self, plugin_id, *, epoch):
        return SimpleNamespace(token="t", live=True, valid=True, expired=False, revoked=False, granted=True,
                               expires_at=float("inf"), epoch=epoch, plugin_id=plugin_id,
                               release=lambda: self.ended.append("release"),
                               revoke=lambda: self.ended.append("revoke"))

    def attach(self, **options):
        options = {"plugin_id": "p", "lease_provider": self.provider, **options}
        return bridge.attach(self.host, **options)

    def test_an_attachment_goes_from_attached_to_detached_and_back(self):
        first = self.attach()
        self.assertEqual((bridge.ATTACHED, first), (first.state, self.host._ring_bridge))
        self.assertEqual(("ok", 0), attempt(first.push, 1, b"one"))
        self.assertEqual(b"one", first.pop().data)
        self.assertEqual("E_RING_LEASE_REFUSED", attempt(self.attach))
        self.assertEqual(bridge.ATTACHED, first.state)  # a refused second attach leaves the first alone
        bridge.detach(self.host)
        self.assertEqual((bridge.DETACHED, None, ["release"]), (first.state, self.host._ring_bridge, self.ended))
        self.assertEqual("E_RING_LEASE_REFUSED", attempt(first.push, 1, b"late"))
        second = self.attach()
        bridge.detach(self.host, expected=first)  # a late detach of the old one does not end the new one
        self.assertEqual((bridge.ATTACHED, second), (second.state, self.host._ring_bridge))
        self.assertEqual(["release"], self.ended)

    def test_a_lease_that_stops_being_current_fences_before_any_byte_moves(self):
        ends = dict(live=False, valid=False, expired=True, revoked=True, granted=1, expires_at=0.0, epoch=2,
                    plugin_id="q")
        for field, value in ends.items():
            with self.subTest(field=field):
                self.ended.clear()
                region = bytearray(REGION)
                attachment = self.attach(buf=region)
                setattr(attachment.lease, field, value)
                self.assertEqual("E_RING_LEASE_REFUSED", attempt(attachment.push, 1, b"x"))
                self.assertEqual((bridge.FENCED, True, "lease_expired_or_epoch_changed", ["revoke"]),
                                 (attachment.state, attachment.revoked, attachment.reason, self.ended))
                self.assertEqual("E_RING_LEASE_REFUSED", attempt(attachment.pop))
                self.assertEqual(0, struct.unpack_from("<Q", region, 64)[0])
                self.assertTrue(resizable(region))
                bridge.detach(self.host)
                self.assertEqual(["revoke"], self.ended)  # ended once

    def test_a_damaged_record_fences_the_epoch_and_a_fresh_region_serves_again(self):
        region = bytearray(REGION)
        attachment = self.attach(buf=region)
        attachment.push(1, b"payload")
        region[shm_ring.DATA_OFF + 32] ^= 1
        self.assertEqual("E_RING_FRAME_CRC", attempt(attachment.pop))
        self.assertEqual((bridge.FENCED, "crc_tamper"), (attachment.state, attachment.reason))
        self.assertEqual(shm_ring.STATE_DEAD, struct.unpack_from("<Q", region, 208)[0])
        self.assertEqual("E_RING_LEASE_REFUSED", attempt(self.attach))  # fenced is not yet detached
        bridge.detach(self.host)
        again = self.attach()
        again.push(1, b"payload")
        self.assertEqual(b"payload", again.pop().data)

    def test_the_frame_limit_counts_bytes_and_a_bad_kind_costs_only_the_call(self):
        region = bytearray(REGION)
        attachment = self.attach(buf=region)
        self.assertEqual("E_RING_BAD_KIND", attempt(attachment.push, 7, b"x"))
        self.assertEqual(bridge.ATTACHED, attachment.state)
        self.assertEqual(("ok", 0), attempt(attachment.push, 1, bytes(shm_ring.MAX_FRAME_BYTES)))
        head = struct.unpack_from("<Q", region, 64)[0]
        words = array.array("I", bytes(shm_ring.MAX_FRAME_BYTES + 4))
        self.assertEqual("E_RING_FRAME_OVERSIZE", attempt(attachment.push, 1, words))
        self.assertEqual((bridge.FENCED, "oversize"), (attachment.state, attachment.reason))
        self.assertEqual(head, struct.unpack_from("<Q", region, 64)[0])

    def test_a_refused_binding_gives_the_lease_back_and_only_that_refusal_falls_back(self):
        seam, willing = mock.Mock(return_value=False), mock.Mock(return_value=True)
        for options in (dict(seam_binder=seam, ring_fd=5), dict(seam_binder=willing, ring_fd=-1),
                        dict(seam_binder=willing, ring_fd=True), dict(epoch=0)):
            with self.subTest(options=sorted(options)):
                self.ended.clear()
                self.assertEqual("E_RING_LEASE_REFUSED", attempt(self.attach, **options))
                self.assertIsNone(self.host._ring_bridge)
                self.assertEqual([] if "epoch" in options else ["release"], self.ended)
        seam.assert_called_once_with(child_spec=None, ring_fd=5, lease_token="t")
        willing.assert_not_called()
        self.assertEqual("E_RING_DESCRIPTOR", attempt(self.attach, data_len=1 << 21, fallback_to_pipe=True))
        self.assertIsNone(self.host._ring_bridge)
        pipe = self.attach(ring_fd=-1, fallback_to_pipe=True)
        self.assertEqual((bridge.DETACHED, "CSLIPC01", None), (pipe.state, pipe.fallback_transport, pipe.lease))

    def test_one_of_many_attaches_wins_also_while_it_is_still_attaching(self):
        inner = []

        def acquire(plugin_id, *, epoch):
            inner.extend(together(1, lambda _: self.attach()))  # another thread, in the middle of this attach
            return self.provider(plugin_id, epoch=epoch)

        outcomes = together(8, lambda _: self.attach(lease_provider=acquire))
        self.assertEqual(7, outcomes.count("E_RING_LEASE_REFUSED"), outcomes)
        self.assertEqual(["E_RING_LEASE_REFUSED"], inner)
        self.assertEqual(bridge.ATTACHED, self.host._ring_bridge.state)
        self.assertEqual(set(), bridge._PENDING_HOSTS)

    def test_many_producers_get_one_sequence_with_no_gap_and_no_mixed_frame(self):
        attachment = self.attach()

        def produce(index):
            return [attachment.push(1, bytes([index]) * (index + 1)) for _ in range(20)]

        outcomes = together(6, produce)
        self.assertEqual(["ok"] * 6, [outcome[0] for outcome in outcomes])
        self.assertEqual(list(range(120)), sorted(seq for _, seqs in outcomes for seq in seqs))
        for expected in range(120):
            record = attachment.pop()
            self.assertEqual((expected, bytes([record.data[0]]) * (record.data[0] + 1)), (record.seq, record.data))
        self.assertIsNone(attachment.pop())


class QueueContractTests(ContractCase):
    def test_roles_and_run_states_say_who_may_move_a_frame(self):
        region = bytearray(REGION)
        producer = shm_ring.ShmRing.create(region, role="producer")
        consumer = shm_ring.ShmRing.attach(region, role="consumer")
        self.addCleanup(consumer.close)
        self.addCleanup(producer.close)
        self.assertEqual([("ok", 0), ("ok", 1)], [attempt(producer.push, 1, b"a"), attempt(producer.push, 1, b"b")])
        self.assertEqual("E_RING_FRAME_CORRUPT", attempt(producer.pop))
        self.assertEqual("E_RING_FRAME_CORRUPT", attempt(consumer.push, 1, b"c"))
        struct.pack_into("<Q", region, 208, shm_ring.STATE_DRAIN)
        self.assertEqual("E_RING_FRAME_CORRUPT", attempt(producer.push, 1, b"c"))
        self.assertEqual(b"a", consumer.pop().data)  # what was published still drains
        struct.pack_into("<Q", region, 208, shm_ring.STATE_DEAD)
        self.assertEqual("E_RING_DEAD", attempt(consumer.pop))
        struct.pack_into("<Q", region, 208, shm_ring.STATE_DEAD + 1)
        self.assertEqual("E_SHM_BAD_HEADER", attempt(shm_ring.ShmRing.attach, region))

    def test_a_descriptor_is_taken_at_each_bound_and_refused_one_past_it(self):
        base = shm_ring.build_descriptor(1)
        section = shm_ring.build_descriptor(1, transport="win32_section", section_name_nonce="0f" * 16)
        top = str((1 << 64) - 1)
        good = (dict(ring_id="0"), dict(ring_id=top), dict(epoch_base=top), dict(data_len=shm_ring.MAX_DATA_LEN),
                dict(consumer_principal="agent:" + "a" * 64))
        bad = (dict(ring_id=str(1 << 64)), dict(ring_id="+1"), dict(ring_id=1), dict(epoch_base="-1"),
               dict(data_len=shm_ring.MIN_DATA_LEN // 2), dict(data_len=shm_ring.MAX_DATA_LEN * 2),
               dict(data_len=shm_ring.MIN_DATA_LEN + 64), dict(consumer_principal="agent:" + "a" * 65),
               dict(consumer_principal="root:a"), dict(max_frame_bytes=shm_ring.MAX_FRAME_BYTES + 1),
               dict(rec_align=64.0), dict(flags=dict(base["flags"], more=True)), dict(schema="csl.causal-ring/v1"),
               dict(seals=base["seals"][:2]))
        for change in good:
            self.assertEqual("ok", attempt(shm_ring.validate_descriptor, dict(base, **change))[0], change)
        for change in bad:
            self.assertEqual("E_RING_DESCRIPTOR", attempt(shm_ring.validate_descriptor, dict(base, **change)), change)
        for nonce in ("0f" * 16 + "0", "0F" * 16, "0f" * 15):
            self.assertEqual("E_RING_DESCRIPTOR",
                             attempt(shm_ring.validate_descriptor, dict(section, section_name_nonce=nonce)), nonce)

    def test_a_tampered_leased_frame_is_never_lent_and_retires_the_endpoint(self):
        cap, slots = 16, 2
        commit = ring_lease.sidecar_offset(0, cap, slots) + ring_lease.LINE
        cases = ((0, b"X", "bad_header"), (16, b"\x05", "bad_cursor"), (40, b"\x09", "stale_frame"),
                 (48, b"\x01", "stale_frame"), (56, b"\x11", "bad_length"), (56, b"\x02", "bad_crc"),
                 (60, b"\x00\x00\x00\x00", "bad_crc"), (64, b"X", "bad_crc"), (commit, b"\x00", "unsealed"))
        for at, value, code in cases:
            with self.subTest(at=at, code=code):
                region = bytearray(ring_lease.leased_bytes(cap, slots))
                ring = ring_lease.LeasedRing(region, epoch=1, cap=cap, slots=slots, create=True)
                ring.put(b"abc")
                region[at:at + len(value)] = value
                self.assertEqual(code, attempt(ring.lease))
                self.assertEqual(["retired", "retired"], [attempt(ring.lease), attempt(ring.put, b"d")])
                self.assertEqual((0, (0, 0)), (ring.leases, ring.sidecar()["pins"]))
                self.assertEqual(("ok", None), attempt(ring.close))
                self.assertTrue(resizable(region))

    def test_a_leased_queue_fits_its_own_size_exactly_and_not_one_byte_less(self):
        for cap, slots, offset in ((1, 1, 0), (16, 2, 0), (40, 3, 7), (100, 8, 64)):
            with self.subTest(cap=cap, slots=slots, offset=offset):
                end, side = offset + 40 + slots * (24 + cap), ring_lease.sidecar_offset(offset, cap, slots)
                self.assertEqual((0, True), (side % 64, end <= side < end + 64))
                total = offset + ring_lease.leased_bytes(cap, slots, offset)
                self.assertEqual(side + 256, total)  # control, commits, pins and generations: a line each
                make = dict(epoch=1, cap=cap, slots=slots, create=True)
                short, whole = bytearray(total - 1), bytearray(total)
                self.assertEqual("bad_buffer", attempt(ring_lease.LeasedRing, short, offset, **make))
                self.assertTrue(resizable(short))
                state, ring = attempt(ring_lease.LeasedRing, whole, offset, **make)
                self.assertEqual("ok", state)
                self.assertEqual([("ok", seq) for seq in range(slots)] + ["full"],
                                 [attempt(ring.put, b"z" * cap) for _ in range(slots + 1)])
                self.assertEqual(bytes(offset), bytes(whole[:offset]))
                ring.close()

    def test_a_stop_wakes_a_blocked_reader_and_a_blocked_producer(self):
        blocked = {"_ready": lambda ring: ring.lease(wait=2), "_space": lambda ring: ring.put(b"b", wait=2)}
        for name, work in blocked.items():
            with self.subTest(waits_on=name):
                region = bytearray(ring_lease.leased_bytes(4, 1))
                ring = ring_lease.LeasedRing(region, epoch=1, cap=4, slots=1, create=True)
                if name == "_space":
                    ring.put(b"a")
                condition, waiting, woken = getattr(ring, name), threading.Event(), []

                def wait(seconds, condition=condition, waiting=waiting, woken=woken):
                    waiting.set()  # the lock is still held, so a stop cannot run before the wait begins
                    woken.append(condition.wait(seconds))

                setattr(ring, name, SimpleNamespace(wait=wait, notify_all=condition.notify_all))

                def run(index, ring=ring, work=work, waiting=waiting):
                    return work(ring) if index == 0 else (waiting.wait(JOIN_SECONDS), ring.stop())

                self.assertEqual(["stopped", ("ok", (True, None))], together(2, run))
                self.assertEqual([True], woken)  # by the stop, not by its own deadline
                self.assertEqual(("ok", None), attempt(ring.close))

    def test_a_slab_has_one_holder_and_is_given_back_once(self):
        pool = ring_lease.SlabPool(4, 8)
        for generation in range(3):
            outcomes = together(8, lambda _: pool.alloc())
            self.assertEqual(4, outcomes.count("exhausted"))
            held = [outcome[1] for outcome in outcomes if outcome != "exhausted"]
            self.assertEqual([(slot, generation) for slot in range(4)], sorted(held))
            freed = together(8, lambda index, held=held: pool.free(*held[index % 4]))
            for index in range(4):
                self.assertCountEqual([("ok", None), "stale_generation"], [freed[index], freed[index + 4]])
                self.assertEqual("stale_generation", attempt(pool.free, index, generation + 1))  # free, so not held

    def test_a_bad_count_costs_nothing_and_a_bad_frame_in_a_batch_ends_the_reader(self):
        region = bytearray(abi.queue_bytes(4, 2))
        producer = abi.Ring(region, epoch=1, cap=4, slots=2, create=True)
        consumer = abi.Ring(region, epoch=1, cap=4, slots=2)
        producer.put(b"one")
        for count in (0, 3, True, -1, 1.0):
            self.assertEqual("bad_value", attempt(consumer.take, count))
        self.assertEqual(("ok", (b"one",)), attempt(consumer.take, 1))
        self.assertEqual(("ok", None), attempt(producer.confirm))
        producer.put(b"two")
        producer.put(b"bad")
        region[40 + 24] ^= 1  # the second frame of the batch is in slot 0
        self.assertEqual("bad_crc", attempt(consumer.take, 2))
        self.assertEqual("retired", attempt(consumer.take, 1))
        self.assertEqual(["bad_cursor", "retired"], [attempt(producer.confirm), attempt(producer.put, b"x")])


if __name__ == "__main__":
    unittest.main()
