"""Bounds of ``broker``, ``codec``, ``device_state``, ``hand_frames``, ``pairing``, ``relay`` and ``rights``.

Each test holds one defect shut: rights read from a mapping's keys, an admission under a scope that only equals
the one held, a revocation a broken clock could stop, a pairing kept alive by a clock that started again, a code
or a MAC in a ``repr``, an answer or an interrupt lost to a failing ``close``, a frame of any size under a NaN
limit, a chunk announced longer than any frame, and maps and lists that grew without a bound.

Pure: no socket, no file, no sleep. The clocks are moved by hand, and the relay's POSIX checks are stood in for.
"""

from __future__ import annotations

import io
import json
import math
import struct
import sys
import unittest
from unittest import mock

from recursion_core.control_transport.errors import PeerNotAdmitted, TransportBusy
from recursion_core.remote import codec, device_state, hand_frames, pairing, relay, rights
from recursion_core.remote.broker import BrokerRefused, CapabilityBroker
from recursion_core.remote.device_state import DeviceBook
from recursion_core.remote.hand_frames import FrameRefused, decode_control, encode_control, encode_snapshot
from recursion_core.remote.pairing import (AssertionBook, AttemptLimiter, OfferBook, PairingGrant, PairingRefused,
                                           device_label, device_scopes, pairing_lapsed, pairing_link)
from recursion_core.remote.rights import METHOD_RIGHTS, RIGHTS, RightsRefused, key_rights
from recursion_core.remote.tests import support

KEY = bytes(range(32))
FAR = 1_000_000.0
DIGIT_LIMIT = 4300  # the interpreter's default, set by the tests that need it
LONG_INT = 10 ** 5000  # past that limit: repr() raises ValueError
VOCABULARY = len(RIGHTS) + len(METHOD_RIGHTS)
CALL = {"op": "control", "method": "run.list", "params": {}, "id": 1}


def nested(depth: int = 100_000) -> list:
    """A list so deep that its ``repr`` raises ``RecursionError``."""
    value: list = []
    for _ in range(depth):
        value = [value]
    return value


class Posing(str):
    """Spells one word and equals another."""

    poses: str

    @classmethod
    def of(cls, spelled: str, poses: str) -> Posing:
        made = cls(spelled)
        made.poses = poses
        return made

    def __eq__(self, other: object) -> bool:
        return other is self or (type(other) is str and other == self.poses)

    def __ne__(self, other: object) -> bool:
        return not self == other

    def __hash__(self) -> int:
        return hash(self.poses)


class Rewritten(str):
    """Matches a pattern as it is spelled and writes something else into every f-string."""

    def __format__(self, spec: str) -> str:
        return "../../elsewhere"


class NoHash(str):
    __hash__ = None  # type: ignore[assignment]


class EqualToAll:
    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False

    __hash__ = object.__hash__


class YesFloat(float):
    """A float by inheritance whose comparisons are always true, whatever it holds."""

    def __gt__(self, other: object) -> bool:
        return True

    __lt__ = __le__ = __ge__ = __gt__


class Counted:
    """An iterator that counts what is taken from it and may claim any length."""

    def __init__(self, items, hint: int = 0) -> None:
        self.items, self.hint, self.taken = iter(items), hint, 0

    def __iter__(self) -> Counted:
        return self

    def __next__(self):
        item = next(self.items)
        self.taken += 1
        return item

    def __length_hint__(self) -> int:
        return self.hint


class Clock(support.FakeClock):
    """``support.FakeClock`` that raises ``error`` while one is set."""

    error: Exception | None = None

    def __call__(self) -> float:
        if self.error is not None:
            raise self.error
        return self.now


def grant(device_id="dev_one", scopes=("read",), label="phone") -> PairingGrant:
    return PairingGrant("offer", device_id, label, scopes, 1000.0)


def pin_digit_limit(test: unittest.TestCase) -> None:
    test.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
    sys.set_int_max_str_digits(DIGIT_LIMIT)


class Refusals(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Clock()

    def refused(self, code: str, call, *args, **kwargs) -> Exception:
        with self.assertRaises((BrokerRefused, FrameRefused, PairingRefused)) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception


class RightsListTests(Refusals):
    def test_a_mapping_of_scopes_grants_nothing(self) -> None:
        # Read by its keys, {"read": False} was a grant of read.
        for scopes in ({"read": False}, {"read": False, "run.stop": False}, dict.fromkeys(("run.list",)),
                       rights.TRANSPORT_OPS):
            with self.subTest(scopes=scopes):
                self.refused("scope_invalid", device_scopes, scopes)
                self.refused("scope_invalid", pairing.split_grant, scopes)
                self.refused("scope_invalid", OfferBook(clock=self.clock).issue, scopes=scopes, label="phone")
                self.refused("scope_invalid", DeviceBook(clock=self.clock).add, grant(scopes=scopes), expires_at=FAR)
        self.assertEqual(device_scopes({"run.stop", "read"}), ("read", "run.stop"))

    def test_a_scope_with_no_repr_is_a_typed_and_short_refusal(self) -> None:
        pin_digit_limit(self)
        for scope in (LONG_INT, nested(), {"deep": nested()}):
            with self.subTest(kind=type(scope).__name__):
                refusal = self.refused("scope_invalid", device_scopes, ["read", scope])
                self.assertLess(len(str(refusal)), 200)

    def test_a_list_of_words_is_not_read_past_the_vocabulary(self) -> None:
        def endless():
            while True:
                yield "read"

        for name, call in (("key_rights", key_rights), ("device_scopes", device_scopes),
                           ("broker", lambda words: CapabilityBroker(words, key=KEY))):
            with self.subTest(call=name):
                source = Counted(word for _, word in zip(range(VOCABULARY * 10), endless()))
                with self.assertRaises((RightsRefused, PairingRefused, BrokerRefused)):
                    call(source)
                self.assertEqual(source.taken, VOCABULARY + 1)
        everything = (*RIGHTS, *METHOD_RIGHTS)
        self.assertEqual(key_rights(iter(everything)), everything)
        # Nor is the length an iterator claims believed: tuple() asked for it, and raised, before Python 3.14.
        for hint in (sys.maxsize + 1, -1):
            with self.subTest(hint=hint):
                self.assertEqual(key_rights(Counted(["run", "read"], hint)), ("read", "run"))
                self.assertEqual(device_scopes(Counted(["run.stop", "read"], hint)), ("read", "run.stop"))
                made = CapabilityBroker(Counted(["run"], hint), key=KEY)
                self.assertEqual(made.capabilities, frozenset({"run"}))


class SecretsInReprTests(Refusals):
    def test_the_repr_of_an_issued_offer_has_no_code(self) -> None:
        offer = OfferBook(clock=self.clock).issue(scopes=("read",), label="phone")
        for text in (repr(offer), str(offer), f"{[offer]}"):
            self.assertNotIn(offer.code, text)
            self.assertIn(offer.offer_id, text)

    def test_the_repr_of_a_grant_has_no_mac(self) -> None:
        broker = CapabilityBroker(("run",), key=KEY, clock=self.clock)
        made = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 1)
        self.assertNotIn(made.mac, repr(made))
        self.assertIn("job-1", repr(made))
        self.assertEqual(made.as_dict()["mac"], made.mac)  # the wire form carries it as before
        call = {"hand": "hand-1", "sid": "sid-1", "job": "job-1", "capability": "run", "chunk": 0}
        self.assertTrue(broker.check(made.as_dict(), call)["ok"])


class OfferTests(Refusals):
    def setUp(self) -> None:
        super().setUp()
        self.book = OfferBook(clock=self.clock)

    def issue(self, book: OfferBook | None = None):
        return (book or self.book).issue(scopes=("read",), label="phone")

    def test_an_offer_is_not_redeemed_on_a_clock_behind_its_issue(self) -> None:
        offer = self.issue()
        for now in (0, 5.0, 999.5):
            with self.subTest(now=now):
                self.clock.now = now
                self.refused("pairing_code_expired", self.book.redeem, offer.offer_id, offer.code, source=f"s{now}")
        self.clock.now = 1000.0  # its issue instant is in its life
        self.assertEqual(self.book.redeem(offer.offer_id, offer.code, source="peer").scopes, ("read",))

    def test_a_clock_that_raises_does_not_stop_a_cancel(self) -> None:
        offer = self.issue()
        self.clock.error = OSError("no clock")
        self.assertTrue(self.book.cancel(offer.offer_id))
        self.assertFalse(self.book.cancel(offer.offer_id))
        self.clock.error = None
        self.refused("pairing_offer_cancelled", self.book.redeem, offer.offer_id, offer.code, source="peer")

    def test_a_short_random_source_issues_no_code_one_can_guess(self) -> None:
        for name, draw in (("empty", lambda n: b""), ("short", lambda n: b"\x00" * (n - 1)),
                           ("long", lambda n: b"\x00" * (n + 1)), ("list", lambda n: [0] * n),
                           ("array", bytearray), ("none", lambda n: None)):
            with self.subTest(source=name):
                book = OfferBook(clock=self.clock, random_bytes=draw)
                self.refused("pairing_busy", self.issue, book)
                self.assertEqual(book._offers, {})
                assertions = AssertionBook(clock=self.clock, random_bytes=draw)
                self.refused("assertion_busy", assertions.issue, "run")
                self.assertEqual(assertions._by_id, {})

    def test_a_source_that_runs_short_at_the_redemption_leaves_the_offer_open(self) -> None:
        draws = {9: b"o" * 9, 16: b"c" * 16, 12: b""}
        book = OfferBook(clock=self.clock, random_bytes=lambda n: draws[n])
        offer = self.issue(book)
        self.refused("pairing_busy", book.redeem, offer.offer_id, offer.code, source="peer")
        self.assertEqual(book.state(offer.offer_id), "open")
        draws[12] = b"d" * 12
        self.assertTrue(book.redeem(offer.offer_id, offer.code, source="peer").device_id.startswith("dev_"))

    def test_a_source_is_counted_by_an_exact_and_bounded_name(self) -> None:
        offer = self.issue()
        for source in (NoHash("peer"), Posing.of("peer", "another"), "p" * 257, "p" * 1_000_000):
            with self.subTest(kind=type(source).__name__, size=len(source)):
                self.refused("source_invalid", self.book.redeem, offer.offer_id, "wrong", source=source)
        self.assertEqual(self.book.limiter._by_source, {})
        self.assertEqual(self.book._offers[offer.offer_id].wrong, 0)
        self.book.redeem(offer.offer_id, offer.code, source="p" * 256)

    def test_a_code_longer_than_any_code_is_counted_wrong_and_never_hashed(self) -> None:
        offer = self.issue()
        hashed = []
        digest = pairing._digest

        def watched(code: str) -> bytes:
            hashed.append(len(code))
            return digest(code)

        with mock.patch.object(pairing, "_digest", watched):
            for n, size in enumerate((65, 100_000)):
                self.refused("pairing_code_invalid", self.book.redeem, offer.offer_id, "c" * size, source=f"s{n}")
            self.assertEqual(hashed, [])
            self.assertEqual(self.book._offers[offer.offer_id].wrong, 2)
            self.book.redeem(offer.offer_id, offer.code, source="peer")
        self.assertEqual(hashed, [len(offer.code)])

    def test_a_code_of_another_type_is_a_wrong_code_and_runs_none_of_its_own(self) -> None:
        class Loud(str):
            def encode(self, *args, **kwargs):
                raise RuntimeError("its own code ran")

        offer = self.issue()
        self.refused("pairing_code_invalid", self.book.redeem, offer.offer_id, Loud(offer.code), source="peer")
        self.assertEqual(self.book._offers[offer.offer_id].wrong, 1)

    def test_a_label_and_the_parts_of_a_link_are_exact_strings(self) -> None:
        self.refused("label_invalid", device_label, Rewritten("phone"))
        origin = "https://far.example"
        self.refused("origin_invalid", pairing_link, Rewritten(origin), "off1", "code")
        self.refused("offer_invalid", pairing_link, origin, Rewritten("off1"), "code")
        self.refused("offer_invalid", pairing_link, origin, "off1", Rewritten("code"))
        self.assertEqual(pairing_link(origin, "off1", "code"), f"{origin}/pair#offer=off1&code=code")


class LimiterTests(unittest.TestCase):
    def test_failures_past_the_limits_are_not_kept(self) -> None:
        limiter = AttemptLimiter(per_source=2, overall=3, window_s=60.0)
        for n in range(1000):
            limiter.record_failure("peer", 1000.0 + n / 100)
        self.assertEqual((len(limiter._all), len(limiter._by_source["peer"])), (3, 2))
        # The newest are the ones kept, so the limits hold until those leave the window.
        self.assertFalse(limiter.allow("peer", 1069.9))
        self.assertTrue(limiter.allow("peer", 1070.0))
        limiter = AttemptLimiter(per_source=10 ** 30, overall=10 ** 30)  # a limit no list could reach is one too
        limiter.record_failure("peer", 1.0)
        self.assertTrue(limiter.allow("peer", 1.0))


class AssertionTests(Refusals):
    def test_an_assertion_is_not_accepted_on_a_clock_behind_its_issue(self) -> None:
        book = AssertionBook(clock=self.clock)
        held = book.issue("run")
        for now in (0, 999.5):
            self.clock.now = now
            self.refused("assertion_expired", book.accept, held, "run")
        self.clock.now = 1000.0
        book.accept(held, "run")

    def test_an_action_that_only_equals_a_dangerous_one_is_refused(self) -> None:
        book = AssertionBook(clock=self.clock)
        self.refused("action_not_dangerous", book.issue, Posing.of("read", "run"))
        held = book.issue("run")
        self.refused("action_invalid", book.accept, held, Posing.of("approve", "run"))
        book.accept(held, "run")


class DeviceTests(Refusals):
    def setUp(self) -> None:
        super().setUp()
        self.book = DeviceBook(clock=self.clock)
        self.book.add(grant(), expires_at=FAR)

    def test_a_scope_that_only_equals_the_one_held_is_refused(self) -> None:
        self.assertTrue(self.book.connect("dev_one", "c1").ok)
        before = self.book._devices["dev_one"]
        self.clock.now += 1
        for spelled in ("manage", "run", "approve"):
            scope = Posing.of(spelled, "read")
            for name, decide in (("admit", lambda: self.book.admit("dev_one", scope)),
                                 ("peek", lambda: self.book.peek("dev_one", scope)),
                                 ("connect", lambda: self.book.connect("dev_one", "c2", scope=scope)),
                                 ("check", lambda: self.book.check_connection("c1", scope))):
                with self.subTest(call=name, spelled=spelled):
                    decision = decide()
                    self.assertEqual((decision.ok, decision.code), (False, "scope_refused"))
        self.assertIs(self.book._devices["dev_one"], before)  # no refused call renewed the unused bound
        self.assertTrue(self.book.admit("dev_one", "read").ok)

    def test_a_refused_scope_is_shown_short_whatever_it_is(self) -> None:
        pin_digit_limit(self)
        for scope in (LONG_INT, nested(), None, "\x00" * 1_000_000, "\ud800" * 1000):
            with self.subTest(kind=type(scope).__name__):
                decision = self.book.admit("dev_one", scope)
                self.assertEqual((decision.ok, decision.code), (False, "scope_refused"))
                self.assertTrue(decision.detail.isascii() and len(decision.detail) < 500, len(decision.detail))
        self.assertEqual(self.book.admit("dev_one", "run").detail, "the device was not granted 'run'")

    def test_only_an_exact_device_id_vouches_for_a_connection(self) -> None:
        self.assertTrue(self.book.connect("dev_one", "c1").ok)
        for expected in (EqualToAll(), Posing.of("dev_two", "dev_one"), 0, b"dev_one"):
            with self.subTest(kind=type(expected).__name__):
                decision = self.book.check_connection("c1", "read", expected_device_id=expected)
                self.assertEqual((decision.ok, decision.code), (False, "connection_mismatch"))
                self.book.disconnect("c1", expected_device_id=expected)
                self.assertEqual(self.book.connection_owner("c1"), "dev_one")
        self.assertTrue(self.book.check_connection("c1", "read", expected_device_id="dev_one").ok)
        self.assertEqual(self.book.revoke("dev_one"), ("c1",))
        self.book.disconnect("c1", expected_device_id=EqualToAll())
        self.assertIsNone(self.book._revoked["c1"].released_at)
        self.book.disconnect("c1", expected_device_id="dev_one")
        self.assertEqual(self.book._revoked["c1"].released_at, 1000.0)

    def test_a_device_id_is_one_a_relay_key_can_name(self) -> None:
        for bad in ("dev two", "dev_two\n", " dev_two", "dev\x00two", "dev\u202etwo", "\ud800", "../dev", "d" * 65):
            with self.subTest(device_id=ascii(bad)):
                self.refused("grant_invalid", self.book.add, grant(bad), expires_at=FAR)
                with self.assertRaises(ValueError):
                    relay.check_device_id(bad)
        for good in ("dev-two", "D" * 64, "7"):
            self.assertEqual(relay.check_device_id(good), good)
            self.assertEqual(self.book.add(grant(good), expires_at=FAR).device_id, good)

    def test_a_grant_that_changes_between_two_readings_is_refused(self) -> None:
        readings = []

        class Turning(PairingGrant):
            def __getattribute__(self, name):
                if name != "device_id":
                    return super().__getattribute__(name)
                readings.append(name)
                return "dev_new" if len(readings) < 3 else "dev_other"

        self.refused("grant_invalid", self.book.add, Turning("offer", "dev_new", "phone", ("read",), 0.0),
                     expires_at=FAR)
        self.assertEqual([row["device_id"] for row in self.book.list()], ["dev_one"])

    def test_a_clock_that_raises_does_not_stop_a_revocation(self) -> None:
        self.assertTrue(self.book.connect("dev_one", "c1").ok)
        self.clock.error = OSError("no clock")
        self.assertEqual(self.book.revoke("dev_one"), ("c1",))
        self.clock.error = None
        self.clock.now = 1001.0
        self.assertEqual(self.book.admit("dev_one", "read").code, "device_revoked")
        self.assertEqual(self.book.check_connection("c1", "read").code, "device_revoked")
        self.assertEqual(self.book._devices["dev_one"].revoked_at, 1000.0)  # the last time known of the device

    def test_a_pairing_has_lapsed_on_a_clock_behind_it(self) -> None:
        self.assertTrue(pairing_lapsed(1000.0, None, 999.5))
        self.assertTrue(pairing_lapsed(1000.0, 2000.0, 1999.5))
        self.assertFalse(pairing_lapsed(1000.0, None, 1000.0))
        self.assertFalse(pairing_lapsed(1000.0, 2000.0, 2000.0))
        self.assertTrue(self.book.connect("dev_one", "c1").ok)
        self.clock.now = 5.0
        self.assertEqual(self.book.admit("dev_one", "read").code, "device_expired")
        self.assertEqual(self.book.check_connection("c1", "read").code, "device_expired")
        self.assertEqual([row["state"] for row in self.book.list()], ["expired"])
        self.assertEqual(self.book.revoke("dev_one"), ("c1",))  # such a clock stops no revocation either

    def test_the_number_of_devices_is_bounded_and_a_revoked_id_still_counts(self) -> None:
        with mock.patch.object(device_state, "MAX_DEVICES", 3, create=True):
            self.book.add(grant("dev_two"), expires_at=FAR)
            self.book.add(grant("dev_three"), expires_at=FAR)
            self.book.revoke("dev_two")
            self.refused("pairing_busy", self.book.add, grant("dev_four"), expires_at=FAR)
            self.refused("device_exists", self.book.add, grant("dev_two"), expires_at=FAR)
        self.assertEqual(len(self.book._devices), 3)
        self.assertGreaterEqual(device_state.MAX_DEVICES, 1024)
        self.assertTrue(self.book.admit("dev_one", "read").ok)

    def test_one_device_cannot_fill_the_book_with_connections(self) -> None:
        self.book.add(grant("dev_two"), expires_at=FAR)
        with mock.patch.object(device_state, "MAX_DEVICE_CONNECTIONS", 3, create=True):
            for conn in range(3):
                self.assertTrue(self.book.connect("dev_one", conn).ok)
            decision = self.book.connect("dev_one", 3)
            self.assertEqual((decision.ok, decision.code), (False, "pairing_busy"))
            self.assertIsNone(self.book.connection_owner(3))
            self.assertTrue(self.book.connect("dev_two", 3).ok)  # another device still has its own share
            self.book.disconnect(0)
            self.assertTrue(self.book.connect("dev_one", 4).ok)
        self.assertEqual(self.book.revoke("dev_one"), (1, 2, 4))
        self.assertGreaterEqual(device_state.MAX_DEVICE_CONNECTIONS, 1024)


class HandFrameTests(Refusals):
    def test_a_chunk_no_frame_can_carry_is_not_announced(self) -> None:
        chunk = {"v": 1, "kind": "chunk", "job": "job-1", "seq": 0, "length": 1}
        ack = {"v": 1, "kind": "ack", "job": "job-1", "seq": 0, "status": "recorded"}
        top = hand_frames.MAX_FRAME_BYTES
        for bad in ({**chunk, "length": top + 1}, {**chunk, "length": hand_frames.U64},
                    {**chunk, "seq": hand_frames.U64}, {**ack, "seq": hand_frames.U64}):
            with self.subTest(bad=bad):
                self.refused("bad_control", encode_control, bad)
                raw = json.dumps(bad, sort_keys=True, separators=(",", ":")).encode("ascii")
                self.refused("bad_control", decode_control, raw)
        # The last sequence and the longest body of a snapshot are announced as before.
        last = hand_frames.U64 - 1
        self.assertEqual(hand_frames.decode_snapshot(encode_snapshot(1, last, b"")).seq, last)
        for good in ({**chunk, "seq": last, "length": top}, {**ack, "seq": last}, {**chunk, "length": 0}):
            self.assertEqual(decode_control(encode_control(good)), good)

    def test_a_detail_over_the_cap_is_refused_before_it_is_written_out(self) -> None:
        message = {"v": 1, "kind": "refusal", "job": "job-1", "code": "bad_crc", "detail": "\x00" * 100_000}
        with mock.patch.object(hand_frames, "canonical_json", wraps=hand_frames.canonical_json) as written:
            self.refused("control_too_large", encode_control, message)
            written.assert_not_called()  # six bytes for each NUL, were it written


class NoBytesYet(io.RawIOBase):
    """A non-blocking pipe: it gives ``data`` and then ``None``, which is not its end."""

    def __init__(self, data: bytes = b"") -> None:
        super().__init__()
        self.data = data

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int | None:
        if not self.data:
            return None
        taken = min(len(buffer), len(self.data))
        buffer[:taken], self.data = self.data[:taken], self.data[taken:]
        return taken


class CodecTests(unittest.TestCase):
    def test_a_stream_with_no_bytes_yet_has_not_ended(self) -> None:
        for data in (b"", b"\x00\x00", codec.encode_frame({"op": "ping"})[:-3]):
            with self.subTest(data=data), self.assertRaises(BlockingIOError):
                codec.read_message(NoBytesYet(data))
        self.assertIsNone(codec.read_message(io.BytesIO(b"")))

    def test_a_limit_that_is_no_whole_number_reads_and_writes_nothing(self) -> None:
        body = b'{"pad":"' + b"x" * 100 + b'"}'
        for limit in (math.nan, math.inf, 1e9, True, 0, -1, None):
            with self.subTest(limit=limit):
                source, sink = io.BytesIO(struct.pack(">I", len(body)) + body), io.BytesIO()
                with self.assertRaisesRegex(ValueError, "max_bytes"):
                    codec.read_message(source, max_bytes=limit)
                self.assertEqual(source.tell(), 0)
                with self.assertRaisesRegex(ValueError, "max_bytes"):
                    codec.write_message(sink, {"op": "ping"}, max_bytes=limit)
                self.assertEqual(sink.getvalue(), b"")


class Client:
    """What the relay connects to: it answers with ``outcome`` (or raises it), and its ``close`` always fails."""

    def __init__(self, outcome) -> None:
        self.outcome, self.closes = outcome, 0

    def __call__(self, path: str, *, timeout_s: float) -> Client:
        return self

    def request(self, message: dict) -> dict:
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome

    def close(self) -> None:
        self.closes += 1
        raise OSError("close failed")


class RelayTests(unittest.TestCase):
    def setUp(self) -> None:
        for name in ("require_unix_transport", "check_socket_directory"):
            self.stand_in(name, lambda *args, **kwargs: None)
        self.stand_in("refuse_remote_bind", lambda address: address)

    def stand_in(self, name: str, value) -> None:
        patcher = mock.patch.object(relay, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def door(self, client=None, **options) -> relay.Relay:
        return relay.Relay("/run/recursion/control.sock", environ={}, connect=client or Client({"ok": True}), uid=0,
                           cap_scope="session", record_max=0, **options)

    def test_a_close_that_fails_does_not_change_the_answer(self) -> None:
        reply = {"ok": True, "result": {"runs": []}, "id": 1}
        for outcome, answer in ((reply, reply), (TransportBusy("busy"), codec.BUSY_MESSAGE),
                                (PeerNotAdmitted("no"), codec.NOT_ADMITTED_MESSAGE)):
            with self.subTest(outcome=type(outcome).__name__):
                client = Client(outcome)
                self.assertEqual(self.door(client).handle(CALL), answer)
                self.assertEqual(client.closes, 1)
        error = self.door(Client(OSError("gone"))).handle(CALL)["error"]
        self.assertEqual((error["code"], error["delivered"], error["detail"]),
                         (codec.UNAVAILABLE, "unknown", "request:OSError"))

    def test_a_close_that_fails_does_not_swallow_an_interrupt(self) -> None:
        for stop in (KeyboardInterrupt(), SystemExit(3)):
            with self.subTest(stop=type(stop).__name__):
                client = Client(stop)
                with self.assertRaises(type(stop)):
                    self.door(client).handle(CALL)
                self.assertEqual(client.closes, 1)

    def test_a_key_label_is_an_exact_string(self) -> None:
        # The key's window is kept in a file of this name.
        with self.assertRaises(ValueError):
            self.door(key_label=Rewritten("laptop"))
        self.assertEqual(self.door(key_label="laptop").key, "label-laptop")

    def test_a_time_that_only_compares_as_a_number_is_refused(self) -> None:
        for held in (math.nan, math.inf, -1.0):
            for name in ("timeout_s", "window_s"):
                with self.subTest(name=name, held=held), self.assertRaisesRegex(ValueError, name):
                    self.door(**{name: YesFloat(held)})
        self.assertEqual(self.door(window_s=5, timeout_s=0.5).window_s, 5.0)

    def test_a_session_whose_stdin_is_closed_or_has_no_bytes_ends_as_broken(self) -> None:
        closed = io.BytesIO()
        closed.close()
        for name, stdin in (("closed", closed), ("no bytes yet", NoBytesYet())):
            with self.subTest(stdin=name):
                stdout = io.BytesIO()
                self.assertEqual(self.door().serve(stdin, stdout), relay.EXIT_STREAM)
                self.assertEqual(stdout.getvalue(), b"")
        self.assertEqual(self.door().serve(io.BytesIO(b""), io.BytesIO()), relay.EXIT_OK)


if __name__ == "__main__":
    unittest.main()
