"""Contracts of the relay's frames, the pairing books, revocation and the rate limits, on every host.

The relay's other tests need a POSIX control socket and are skipped on Windows. These put a fake client
where the socket is and move every clock by hand, so the same decisions are checked everywhere: no socket,
no subprocess, no file, no wait on the wall clock.
"""

from __future__ import annotations

import io
import math
import os
import threading
import time
import unittest
from unittest import mock

from recursion_core.control_transport.errors import FrameError
from recursion_core.control_transport.framing import HEADER, decode_body, encode_frame
from recursion_core.remote import codec, pairing, relay
from recursion_core.remote.device_state import DeviceBook
from recursion_core.remote.pairing import (PAIRING_MAX_AGE_S, PAIRING_UNUSED_AGE_S, AssertionBook, AttemptLimiter,
                                           OfferBook, PairingGrant, PairingRefused)

WATCHDOG_S = 60.0
WORKERS = 8
SOCKET = os.path.abspath(os.path.join(os.sep, "w4aa-no-such-folder", "control.sock"))
LIST = {"op": "control", "method": "run.list"}
STOP = {"op": "control", "method": "run.stop"}


class Clock:
    """A clock moved by hand. It counts the calls that overlap: a book reads its clock under its lock."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now, self.linger_s, self.overlaps = now, 0.0, 0
        self._inside = threading.Lock()

    def __call__(self) -> float:
        if not self._inside.acquire(blocking=False):
            self.overlaps += 1
            return self.now
        try:
            if self.linger_s:
                time.sleep(self.linger_s)  # long enough for a caller that takes no lock to walk in
            return self.now
        finally:
            self._inside.release()


class Client:
    """Stands where UnixControlClient does: records what reaches the socket, answers or raises as told."""

    def __init__(self, reply: object = None, *, refuse: Exception | None = None) -> None:
        self.reply, self.refuse = {"ok": True, "result": "done"} if reply is None else reply, refuse
        self.sent: list[object] = []
        self.opened: list[str] = []
        self.closed: list[int] = []

    def __call__(self, path: str, *, timeout_s: float) -> Client:
        if self.refuse is not None:
            raise self.refuse
        self.opened.append(path)
        return self

    def request(self, message: dict) -> object:
        self.sent.append(message)
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply

    def close(self) -> None:
        self.closed.append(1)


def counting_bytes():
    """A random source with no chance in it: every draw is a new number."""
    drawn = iter(range(1, 1 << 20))
    return lambda n: next(drawn).to_bytes(n, "big")


def device_grant(device_id: str) -> PairingGrant:
    return PairingGrant("offer", device_id, "phone", ("read",), 0.0)


class ContractCase(unittest.TestCase):
    def code_of(self, call, *args, **kwargs) -> str:
        """The typed word a pairing step was refused with; "ok" when it was not refused."""
        try:
            call(*args, **kwargs)
        except PairingRefused as exc:
            return exc.code
        return "ok"

    def together(self, work) -> list:
        """work(n) in 8 threads let go at once; every answer, with no error and no thread left behind."""
        barrier, answers, errors = threading.Barrier(WORKERS), [], []

        def run(n: int) -> None:
            try:
                barrier.wait(WATCHDOG_S)
                answers.append(work(n))
            except Exception as exc:  # noqa: BLE001 - told to the test below
                errors.append(repr(exc))

        threads = [threading.Thread(target=run, args=(n,), daemon=True) for n in range(WORKERS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(WATCHDOG_S)
        self.assertEqual([], [thread.name for thread in threads if thread.is_alive()])
        self.assertEqual([], errors)
        self.assertEqual(WORKERS, len(answers))
        return answers


class FramingContracts(ContractCase):
    def test_a_length_is_judged_before_its_body_and_the_bound_itself_is_allowed(self) -> None:
        frame = encode_frame({"op": "ping", "pad": "x" * 40})
        size = len(frame) - HEADER.size
        try:
            message = codec.read_message(io.BytesIO(frame), max_bytes=size)
        except FrameError as exc:
            self.fail(f"a frame of exactly the bound was refused: {exc}")
        self.assertEqual({"op": "ping", "pad": "x" * 40}, message)
        stream = io.BytesIO(frame)
        with self.assertRaises(FrameError) as caught:
            codec.read_message(stream, max_bytes=size - 1)
        self.assertEqual("frame_too_large", str(caught.exception))
        self.assertEqual(HEADER.size, stream.tell())  # not one byte of the body was read
        for data, word in ((HEADER.pack(0), "frame_not_json"), (HEADER.pack(5), "frame_truncated"),
                           (HEADER.pack(2) + b"[]", "frame_not_object"), (frame[:2], "frame_truncated")):
            with self.subTest(word=word, data=data):
                with self.assertRaises(FrameError) as caught:
                    codec.read_message(io.BytesIO(data))
                self.assertEqual(word, str(caught.exception))

    def test_a_write_is_whole_or_an_error_and_a_frame_over_the_bound_writes_nothing(self) -> None:
        for taken in (0, None):
            with self.subTest(taken=taken):
                stalled = mock.Mock()
                stalled.write.side_effect = [3, taken, AssertionError("written to after it stalled")]
                with self.assertRaises(OSError):
                    codec.write_message(stalled, {"ok": True})
                stalled.flush.assert_not_called()
        out = io.BytesIO()
        with self.assertRaises(FrameError):
            codec.write_message(out, {"pad": "x" * 64}, max_bytes=32)
        self.assertEqual(b"", out.getvalue())

    def test_a_relay_error_takes_only_the_three_delivery_words_and_no_field_replaces_them(self) -> None:
        for value in (0, 1, None, "", "true", 0.0):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    codec.relay_error("busy", delivered=value)
                forged = {"ok": False, "error": {"code": "busy", "layer": "relay", "delivered": value}}
                self.assertIsNone(codec.relay_error_of(forged))
        fields = {"code": "ok", "layer": "handler", "delivered": "true", "detail": "none", "method": "\u00e9" * 40}
        error = codec.relay_error("busy", delivered=False, detail="d" * 300, fields=fields)["error"]
        self.assertEqual({"code": "busy", "layer": "relay", "delivered": False, "detail": "d" * 200,
                          "method": ("\\xe9" * 40)[:64]}, error)

    def test_an_answer_gives_up_its_id_then_its_fields_then_its_detail_and_never_its_verdict(self) -> None:
        whole = codec.relay_error("scope_refused", delivered=False, detail="d" * 60, request={"id": "i" * 60},
                                  fields={"needs": "n" * 60})
        bare = {"code": "scope_refused", "layer": "relay", "delivered": False}
        detailed = {**bare, "detail": "d" * 60 + ";id_left_out"}
        ladder = [{"ok": False, "id": "i" * 60, "error": {**bare, "detail": "d" * 60, "needs": "n" * 60}},
                  {"ok": False, "error": {**detailed, "needs": "n" * 60}},
                  {"ok": False, "error": detailed}, {"ok": False, "error": bare}]
        for step, following in zip(ladder, [*ladder[1:], None]):
            size = len(encode_frame(step)) - HEADER.size
            self.assertEqual(step, codec.fitted(whole, max_bytes=size))
            self.assertEqual(following, codec.fitted(whole, max_bytes=size - 1))
        self.assertEqual(ladder[0], whole)  # the answer given is not changed on the way down


class RelayContracts(ContractCase):
    def setUp(self) -> None:
        # The two checks that need POSIX; their own refusals are tested in test_relay.py.
        for name in ("require_unix_transport", "check_socket_directory"):
            patch = mock.patch.object(relay, name)
            patch.start()
            self.addCleanup(patch.stop)
        self.clock, self.events = Clock(), []

    def relay(self, client: Client, **options) -> relay.Relay:
        settings = {"environ": {}, "uid": 0, "cap_scope": "session", "record_max": 0, "clock": self.clock,
                    "record": self.events.append, "connect": client, **options}
        return relay.Relay(SOCKET, **settings)

    def test_the_window_lets_the_cap_through_and_opens_at_exactly_its_length(self) -> None:
        client = Client()
        door = self.relay(client, max_frames=2, max_stop_frames=1, window_s=10.0)
        steps = ((0, LIST, None), (4, LIST, None), (4, LIST, "max_frames:2:window_s:10"),
                 (4, STOP, None),  # a full window never holds back the Stop
                 (4, STOP, "max_stop_frames:1:window_s:10"), (9.5, LIST, "max_frames:2:window_s:10"),
                 (10, LIST, None),  # the first frame leaves; the refused ones never counted
                 (10, LIST, "max_frames:2:window_s:10"))
        for number, (at, frame, refusal) in enumerate(steps):
            with self.subTest(number=number):
                self.clock.now = 1000.0 + at
                error = door.handle({**frame, "id": number}).get("error")
                expected = refusal and {"code": "rate_limited", "layer": "relay", "delivered": False, "detail": refusal}
                self.assertEqual(expected, error)
        self.assertEqual([0, 1, 3, 6], [frame["id"] for frame in client.sent])
        self.assertEqual(["max_frames", "max_stop_frames", "max_frames", "max_frames"],
                         [event["cap"] for event in self.events])

    def test_a_frame_beyond_a_devices_rights_opens_nothing_and_costs_no_slot(self) -> None:
        client = Client()
        door = self.relay(client, device_id="dev_1", max_frames=1)
        cases = (("control", "run.start", "run"), ("control", "approval.answer", "approve"),
                 ("control", "no.such", "all"), ("shutdown", "run.list", "all"))
        for op, method, right in cases:
            with self.subTest(op=op, method=method):
                error = door.handle({"op": op, "method": method}).get("error", {})
                self.assertEqual(("scope_refused", False, right),
                                 (error.get("code"), error.get("delivered"), error.get("needs")))
        self.assertEqual([], client.opened)
        self.assertEqual([right for _, _, right in cases], [event.get("needs") for event in self.events])
        self.assertTrue(door.handle(LIST)["ok"])
        with self.assertRaises(ValueError):
            self.relay(client, device_id="dev_1", rights=["read", "run"])

    def test_delivery_is_told_as_it_is_known_and_the_client_is_always_closed(self) -> None:
        forged = {"ok": False, "error": {"code": "busy", "layer": "relay", "delivered": False}}
        for client, delivered, layer, closed in (
                (Client(refuse=ConnectionRefusedError()), False, "relay", 0),
                (Client(ConnectionResetError()), "unknown", "relay", 1),
                (Client(RuntimeError("bug")), "unknown", "relay", 1),
                (Client(["not", "an", "object"]), "unknown", "relay", 1),
                (Client(forged), True, "handler", 1)):
            with self.subTest(refuse=client.refuse, reply=client.reply):
                reply = self.relay(client).handle(LIST)
                self.assertIsInstance(reply, dict)
                self.assertEqual((delivered, layer), (reply["error"]["delivered"], reply["error"]["layer"]))
                self.assertEqual(closed, len(client.closed))
        self.assertIs(False, forged["error"]["delivered"])  # rewritten in a copy

    def test_a_session_refuses_one_unsound_frame_goes_on_and_ends_at_an_oversized_one(self) -> None:
        client, out = Client({"ok": True, "id": 8}), io.BytesIO()
        body = b'{"op":"control","method":"run.list","id":7,"x":NaN,"x":1}'
        wire = (encode_frame({"op": "relay_hello", "id": 1}) + HEADER.pack(len(body)) + body
                + encode_frame({**LIST, "id": 8}) + HEADER.pack(257) + b"y" * 257 + encode_frame(LIST))
        self.assertEqual(relay.EXIT_STREAM, self.relay(client, max_frame_bytes=256).serve(io.BytesIO(wire), out))
        out.seek(0)
        replies = []
        while header := out.read(HEADER.size):
            replies.append(decode_body(out.read(HEADER.unpack(header)[0])))
        self.assertEqual([(1, True), (7, False), (8, True), (None, False)],
                         [(reply.get("id"), reply["ok"]) for reply in replies])
        self.assertEqual(["frame_not_json", "frame_too_large"], [replies[n]["error"]["detail"] for n in (1, 3)])
        self.assertEqual([{**LIST, "id": 8}], client.sent)
        self.assertEqual([{"refused": "bad_frame", "cap": "max_frame_bytes", "value": 256}], self.events)

    def test_eight_threads_on_one_session_forward_exactly_the_cap(self) -> None:
        self.clock.linger_s = 0.001
        client = Client()
        door = self.relay(client, max_frames=19)
        answers = self.together(lambda n: [door.handle({**LIST, "id": f"{n}-{k}"}) for k in range(4)])
        replies = [reply for batch in answers for reply in batch]
        self.assertEqual(0, self.clock.overlaps)
        self.assertEqual((19, 19), (len(client.sent), sum(reply["ok"] for reply in replies)))
        self.assertEqual({"rate_limited"}, {reply["error"]["code"] for reply in replies if not reply["ok"]})


class PairingContracts(ContractCase):
    def setUp(self) -> None:
        self.clock = Clock()

    def book(self, **options) -> OfferBook:
        return OfferBook(clock=self.clock, random_bytes=counting_bytes(), **options)

    def test_a_failure_leaves_the_window_at_exactly_its_length_and_a_limited_try_adds_none(self) -> None:
        book = self.book(limiter=AttemptLimiter(per_source=2, overall=3, window_s=60.0))
        tries = ((0, "a"), (10, "a"), (59.5, "a"), (59.5, "b"), (59.5, "c"), (60, "a"), (60, "a"), (69.5, "c"),
                 (70, "c"))
        seen = []
        for at, source in tries:
            self.clock.now = 1000.0 + at
            seen.append(self.code_of(book.redeem, "missing", "x", source=source))
        wrong, limited = "pairing_code_invalid", "pairing_rate_limited"
        self.assertEqual([wrong, wrong, limited, wrong, limited, wrong, limited, limited, wrong], seen)

    def test_a_source_seen_again_is_not_the_one_forgotten_and_the_overall_limit_outlives_all(self) -> None:
        limiter = AttemptLimiter(per_source=2, overall=5, window_s=60.0, max_sources=2)
        for source in ("a", "b", "a", "c"):  # "b" is now the least recently seen of three
            limiter.record_failure(source, 1.0)
        self.assertFalse(limiter.allow("a", 1.0))
        self.assertTrue(limiter.allow("b", 1.0))
        limiter.record_failure("d", 1.0)
        self.assertFalse(limiter.allow("never-seen", 1.0))
        self.assertTrue(limiter.allow("never-seen", 61.0))

    def test_a_limited_source_cannot_lock_the_offer_but_malformed_codes_are_wrong_tries(self) -> None:
        book = self.book(limiter=AttemptLimiter(per_source=2, overall=100))
        offer = book.issue(scopes=["read"], label="phone")
        for _ in range(20):
            self.code_of(book.redeem, offer.offer_id, "wrong", source="flood")
        self.assertEqual(pairing.OPEN, book.state(offer.offer_id))  # two wrong tries, eighteen not looked at
        for n, code in enumerate((None, offer.code.encode("ascii"), "\u00e9")):
            self.assertEqual(pairing.OPEN, book.state(offer.offer_id))
            self.assertEqual("pairing_code_invalid", self.code_of(book.redeem, offer.offer_id, code, source=f"s{n}"))
        self.assertEqual("pairing_offer_locked", self.code_of(book.redeem, offer.offer_id, offer.code, source="s3"))

    def test_a_full_offer_book_forgets_the_oldest_ended_offer_and_never_an_open_one(self) -> None:
        with mock.patch.object(pairing, "_MAX_RETAINED_OFFERS", 3):
            book = self.book()
            first, used, cancelled = (book.issue(scopes=["read"], label=f"p{n}") for n in range(3))
            self.assertEqual("pairing_busy", self.code_of(book.issue, scopes=["read"], label="full"))
            book.redeem(used.offer_id, used.code, source="s")
            self.assertTrue(book.cancel(cancelled.offer_id))
            self.assertEqual("ok", self.code_of(book.issue, scopes=["read"], label="next"))
        self.assertEqual([pairing.OPEN, None, pairing.CANCELLED],
                         [book.state(offer.offer_id) for offer in (first, used, cancelled)])
        self.assertEqual("pairing_code_invalid", self.code_of(book.redeem, used.offer_id, used.code, source="s"))
        self.assertEqual("ok", self.code_of(book.redeem, first.offer_id, first.code, source="s"))

    def test_an_assertion_survives_a_wrong_action_and_a_full_book_forgets_only_a_spent_one(self) -> None:
        with mock.patch.object(pairing, "_MAX_RETAINED_ASSERTIONS", 2):
            book = AssertionBook(clock=self.clock, random_bytes=counting_bytes())
            fresh, spent = book.issue("run"), book.issue("approve")
            self.assertEqual("assertion_busy", self.code_of(book.issue, "run"))
            self.assertEqual("assertion_wrong_action", self.code_of(book.accept, spent, "run"))
            self.assertEqual("ok", self.code_of(book.accept, spent, "approve"))
            self.assertEqual("assertion_replayed", self.code_of(book.accept, spent, "approve"))
            self.assertEqual("ok", self.code_of(book.issue, "run"))  # takes the place of the spent one
        self.assertEqual("assertion_invalid", self.code_of(book.accept, spent, "approve"))
        self.clock.now += pairing.DANGEROUS_ASSERTION_TTL_S - 0.5
        self.assertEqual("ok", self.code_of(book.accept, fresh, "run"))
        self.clock.now += 0.5
        self.assertEqual("assertion_expired", self.code_of(book.accept, fresh, "run"))

    def test_eight_wrong_codes_at_once_are_counted_one_by_one(self) -> None:
        self.clock.linger_s = 0.002
        book = self.book(max_wrong=3, limiter=AttemptLimiter(per_source=1, overall=5))
        offer = book.issue(scopes=["read"], label="phone")
        codes = self.together(lambda n: self.code_of(book.redeem, offer.offer_id, "wrong", source=f"s{n}"))
        self.assertEqual(0, self.clock.overlaps)
        self.assertEqual(["pairing_code_invalid"] * 3 + ["pairing_offer_locked"] * 2 + ["pairing_rate_limited"] * 3,
                         sorted(codes))


class RevocationContracts(ContractCase):
    def setUp(self) -> None:
        self.clock = Clock()

    def book(self, *device_ids: str, **options) -> DeviceBook:
        book = DeviceBook(clock=self.clock, **options)
        for device_id in device_ids:
            book.add(device_grant(device_id), expires_at=self.clock.now + PAIRING_MAX_AGE_S)
        return book

    def test_a_time_that_is_not_a_finite_number_has_lapsed(self) -> None:
        self.assertFalse(pairing.pairing_lapsed(0.0, None, 1.0))
        for bad in (math.nan, math.inf, -math.inf, True, 10 ** 400, "1"):
            for times in ((bad, None, 1.0), (0.0, bad, 1.0), (0.0, None, bad)):
                with self.subTest(times=[repr(value)[:8] for value in times]):
                    self.assertTrue(pairing.pairing_lapsed(*times))
        book = self.book("dev")
        self.clock.now = math.nan
        self.assertEqual("device_expired", book.admit("dev", "read").code)

    def test_a_second_revocation_names_nothing_and_an_expired_device_stays_revoked(self) -> None:
        book = self.book("dev", "peer")
        for conn, device_id in (("c1", "dev"), ("c2", "peer"), ("c3", "dev")):
            self.assertTrue(book.connect(device_id, conn).ok)
        self.clock.now += PAIRING_UNUSED_AGE_S  # both have lapsed; their connections are still open
        self.assertEqual("device_expired", book.check_connection("c1", "read").code)
        self.assertEqual(("c1", "c3"), book.revoke("dev"))
        self.assertEqual((), book.revoke("dev"))
        self.assertEqual(["revoked", "expired"], [row["state"] for row in book.list()])
        self.assertEqual("device_revoked", book.admit("dev", "read").code)
        self.assertEqual((None, "peer"), (book.connection_owner("c1"), book.connection_owner("c2")))
        self.assertEqual((False, True), (book.has_live_connections("dev"), book.has_live_connections("peer")))
        self.assertEqual("device_exists", self.code_of(book.add, device_grant("dev"), expires_at=self.clock.now + 1))

    def test_another_devices_teardown_releases_nothing_and_a_second_one_buys_no_time(self) -> None:
        book = self.book("dev", "peer", revoked_connection_keep_s=10.0)
        book.connect("dev", "c")
        book.disconnect("c", expected_device_id="peer")
        self.assertEqual("dev", book.connection_owner("c"))
        self.assertEqual(("c",), book.revoke("dev"))
        book.disconnect("c", expected_device_id="peer")
        self.clock.now += 100  # never released by its own door: still held, however late
        self.assertEqual("connection_exists", book.connect("peer", "c").code)
        book.disconnect("c", expected_device_id="dev")
        self.clock.now += 9.5
        book.disconnect("c")
        self.assertEqual("device_revoked", book.check_connection("c", "read").code)
        self.clock.now += 0.5
        self.assertEqual("connection_unknown", book.check_connection("c", "read").code)
        self.assertTrue(book.connect("peer", "c").ok)

    def test_a_request_under_another_devices_name_is_refused_and_keeps_no_one_paired(self) -> None:
        book = self.book("dev", "peer")
        book.connect("dev", "c")
        self.clock.now += PAIRING_UNUSED_AGE_S - 1
        self.assertEqual("connection_mismatch", book.check_connection("c", "read", expected_device_id="peer").code)
        self.assertEqual("scope_refused", book.check_connection("c", "run.stop", expected_device_id="dev").code)
        self.assertEqual("connection_exists", book.connect("dev", "c").code)
        self.clock.now += 1  # none of the three was an accepted call
        self.assertEqual("device_expired", book.check_connection("c", "read", expected_device_id="dev").code)

    def test_eight_revocations_at_once_name_each_connection_once(self) -> None:
        book = self.book("dev", *(f"peer{n}" for n in range(WORKERS)))
        self.clock.linger_s = 0.002
        codes = self.together(lambda n: book.connect(f"peer{n}", "shared").code)
        self.assertEqual((1, 7), (codes.count(None), codes.count("connection_exists")))
        conns = {f"c{n}" for n in range(5)}
        self.assertEqual({None}, {book.connect("dev", conn).code for conn in conns})
        closing = self.together(lambda n: (book.revoke("dev"), book.admit("dev", "read").code))
        self.assertEqual(0, self.clock.overlaps)
        self.assertEqual([0] * 7 + [5], sorted(len(named) for named, _ in closing))
        self.assertEqual(conns, {conn for named, _ in closing for conn in named})
        self.assertEqual({"device_revoked"}, {code for _, code in closing})


if __name__ == "__main__":
    unittest.main()
