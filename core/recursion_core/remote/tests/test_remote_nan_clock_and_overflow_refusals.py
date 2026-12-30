"""A clock or a number that is not finite is refused with a typed word at the remote/ boundaries.

Three defects, each held shut here on every host (the file locks and the socket client are stood in):
a NaN clock whose offer or assertion never expired, an int no float holds that escaped as a raw
``OverflowError``, and an ``AttemptLimiter`` that took a window no failed try could ever leave.
"""

from __future__ import annotations

import json
import math
import os
import unittest
from decimal import Decimal
from pathlib import Path
from unittest import mock

from recursion_core.remote import relay, relay_store
from recursion_core.remote.device_state import DeviceBook
from recursion_core.remote.pairing import (PAIRING_MAX_AGE_S, AssertionBook, AttemptLimiter, OfferBook, PairingGrant,
                                           PairingRefused)
from recursion_core.remote.tests import support

HUGE = 10 ** 400  # an int that no float holds: float() and math.isfinite() raise OverflowError
NOT_FINITE = (math.nan, math.inf, -math.inf, HUGE, -HUGE)
BAD_TIMES = NOT_FINITE + (True, None, "1000")
FAR = 1e12


class _EqualToAll(type):
    """A metaclass whose classes equal every type, so ``type(value) in (int, float)`` is true of them."""

    def __eq__(cls, other: object) -> bool:
        return True

    __hash__ = type.__hash__


class Spoof(metaclass=_EqualToAll):
    """Passes for the float 1000.0 in ``==``, ``isinstance`` and ``math.isfinite``, and is past no deadline."""

    __class__ = float  # type: ignore[assignment]
    __hash__ = object.__hash__

    def __float__(self) -> float:
        return 1000.0

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False

    def __lt__(self, other: object) -> bool:
        return False

    __le__ = __gt__ = __ge__ = __lt__


class SubFloat(float):
    """A float by inheritance only: its comparisons could be its own."""


NOT_EXACT = (Decimal("Infinity"), Decimal("-Infinity"), Decimal("NaN"), Decimal("sNaN"), Decimal("10"), Spoof(),
             SubFloat(1000.0))


class Refusals(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = support.FakeClock()

    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(PairingRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class OfferClockTests(Refusals):
    def setUp(self) -> None:
        super().setUp()
        self.book = OfferBook(clock=self.clock)

    def issue(self):
        return self.book.issue(scopes=("read",), label="phone")

    def test_an_offer_is_never_issued_at_a_time_that_is_not_finite(self) -> None:
        for now in BAD_TIMES:
            with self.subTest(now=type(now).__name__, text=str(now)[:8]):
                self.clock.now = now
                self.refused("bad_clock", self.issue)
        self.assertEqual(self.book._offers, {})

    def test_a_bad_clock_redeems_nothing_and_the_offer_still_ends_at_its_deadline(self) -> None:
        offer = self.issue()
        for now in BAD_TIMES:
            with self.subTest(now=type(now).__name__, text=str(now)[:8]):
                self.clock.now = now
                self.refused("bad_clock", self.book.redeem, offer.offer_id, offer.code, source="peer")
                self.refused("bad_clock", self.book.state, offer.offer_id)
        self.clock.now = offer.deadline
        self.refused("pairing_code_expired", self.book.redeem, offer.offer_id, offer.code, source="peer")

    def test_a_bad_clock_locks_no_source_out(self) -> None:
        offer = self.issue()
        self.clock.now = math.nan
        for _ in range(40):  # more than the limit of one source, and of all together
            self.refused("bad_clock", self.book.redeem, offer.offer_id, "wrong", source="peer")
        self.clock.now = 1001.0
        grant = self.book.redeem(offer.offer_id, offer.code, source="peer")
        self.assertEqual((grant.offer_id, grant.redeemed_at), (offer.offer_id, 1001.0))

    def test_a_bad_clock_does_not_stop_a_cancel(self) -> None:
        for now in BAD_TIMES:
            with self.subTest(now=type(now).__name__, text=str(now)[:8]):
                self.clock.now = 1000.0
                offer = self.issue()
                self.clock.now = now
                self.assertTrue(self.book.cancel(offer.offer_id))
                self.assertFalse(self.book.cancel(offer.offer_id))
                self.clock.now = 1000.0
                self.assertEqual(self.book.state(offer.offer_id), "cancelled")

    def test_the_caps_of_a_book_are_whole_numbers(self) -> None:
        for name in ("max_wrong", "max_open"):
            for bad in (math.nan, math.inf, True, 2.5, "5", None, -1):
                with self.subTest(name=name, bad=bad), self.assertRaises(ValueError):
                    OfferBook(**{name: bad})
        with self.assertRaises(ValueError):
            OfferBook(max_wrong=0)
        self.refused("pairing_busy", OfferBook(max_open=0).issue, scopes=("read",), label="phone")


class AssertionClockTests(Refusals):
    def test_an_assertion_is_never_issued_or_accepted_at_a_time_that_is_not_finite(self) -> None:
        book = AssertionBook(clock=self.clock)
        held = book.issue("run")
        for now in BAD_TIMES:
            with self.subTest(now=type(now).__name__, text=str(now)[:8]):
                self.clock.now = now
                self.refused("bad_clock", book.issue, "run")
                self.refused("bad_clock", book.accept, held, "run")
        self.assertEqual(list(book._by_id), [held])
        self.clock.now = 1059.0
        book.accept(held, "run")
        self.refused("assertion_replayed", book.accept, held, "run")

    def test_an_unused_assertion_expires_after_the_clock_was_bad(self) -> None:
        book = AssertionBook(clock=self.clock)
        held = book.issue("approve")
        self.clock.now = math.nan
        self.refused("bad_clock", book.accept, held, "approve")
        self.clock.now = FAR
        self.refused("assertion_expired", book.accept, held, "approve")


class AttemptLimiterTests(Refusals):
    def test_a_window_that_is_not_a_positive_finite_number_is_refused(self) -> None:
        for bad in NOT_FINITE + (True, False, 0, -1.0, "60", None):
            with self.subTest(kind=type(bad).__name__, text=str(bad)[:8]), self.assertRaises(ValueError):
                AttemptLimiter(window_s=bad)

    def test_a_count_that_is_not_a_positive_whole_number_is_refused(self) -> None:
        for name in ("per_source", "overall", "max_sources"):
            for bad in (math.nan, math.inf, True, 1.5, 0, -1, "5", None):
                with self.subTest(name=name, bad=bad), self.assertRaises(ValueError):
                    AttemptLimiter(**{name: bad})

    def test_a_failure_is_never_recorded_at_a_time_it_could_not_leave(self) -> None:
        limiter = AttemptLimiter(per_source=1, overall=2, window_s=60)
        for now in BAD_TIMES:
            with self.subTest(now=type(now).__name__, text=str(now)[:8]):
                self.refused("bad_clock", limiter.record_failure, "peer", now)
                self.refused("bad_clock", limiter.allow, "peer", now)
        limiter.record_failure("peer", 0.0)
        self.assertFalse(limiter.allow("peer", 59.0))
        self.assertTrue(limiter.allow("peer", 60.0))


class DeviceBookTests(Refusals):
    def grant(self, device_id: str = "dev_phone") -> PairingGrant:
        return PairingGrant("offer", device_id, "phone", ("read",), 1000.0)

    def held_book(self, keep) -> DeviceBook:
        """A book whose one device was revoked while it held the connection ``c1``."""
        book = DeviceBook(clock=self.clock, revoked_connection_keep_s=keep)
        book.add(self.grant(), expires_at=FAR)
        book.add(self.grant("dev_other"), expires_at=FAR)
        self.assertTrue(book.connect("dev_phone", "c1").ok)
        self.assertEqual(book.revoke("dev_phone"), ("c1",))
        return book

    def test_an_expiry_no_float_holds_is_a_typed_refusal(self) -> None:
        book = DeviceBook(clock=self.clock)
        for bad in BAD_TIMES:
            with self.subTest(kind=type(bad).__name__, text=str(bad)[:8]):
                self.refused("expiry_invalid", book.add, self.grant(), expires_at=bad)
        self.assertEqual(book.list(), [])
        self.assertEqual(book.add(self.grant(), expires_at=10 ** 300).expires_at, 1000.0 + PAIRING_MAX_AGE_S)

    def test_a_keep_no_float_holds_is_a_typed_refusal(self) -> None:
        for bad in (HUGE, -HUGE, math.nan, -math.inf, True, "30"):
            with self.subTest(kind=type(bad).__name__, text=str(bad)[:8]):
                self.refused("setting_invalid", DeviceBook, revoked_connection_keep_s=bad)
        for keep in (None, 0, 30, 10 ** 300, math.inf):
            self.assertEqual(DeviceBook(revoked_connection_keep_s=keep).revoked_connection_keep_s, keep)

    def test_no_device_is_added_or_admitted_on_a_bad_clock(self) -> None:
        book = DeviceBook(clock=self.clock)
        book.add(self.grant(), expires_at=FAR)
        for now in NOT_FINITE:
            with self.subTest(text=str(now)[:8]):
                self.clock.now = now
                self.refused("bad_clock", book.add, self.grant("dev_new"), expires_at=FAR)
                self.assertEqual(book.admit("dev_phone", "read").code, "device_expired")
                self.assertEqual([row["state"] for row in book.list()], ["expired"])
        self.clock.now = 1001.0
        self.assertTrue(book.admit("dev_phone", "read").ok)

    def test_a_bad_clock_never_stops_a_revocation(self) -> None:
        for now in BAD_TIMES:
            with self.subTest(kind=type(now).__name__, text=str(now)[:8]):
                self.clock.now = 1000.0
                book = DeviceBook(clock=self.clock, revoked_connection_keep_s=30)
                book.add(self.grant(), expires_at=FAR)
                self.assertTrue(book.connect("dev_phone", "c1").ok)
                self.clock.now = now
                self.assertEqual(book.revoke("dev_phone"), ("c1",))
                self.assertEqual(book._devices["dev_phone"].revoked_at, 1000.0)
                self.clock.now = 1001.0
                self.assertEqual(book.admit("dev_phone", "read").code, "device_revoked")
                self.assertEqual(book.check_connection("c1", "read").code, "device_revoked")

    def test_a_bad_clock_never_lets_a_revoked_connection_go(self) -> None:
        for now in NOT_FINITE:
            with self.subTest(text=str(now)[:8]):
                self.clock.now = 1000.0
                book = self.held_book(30)
                self.clock.now = now
                self.refused("bad_clock", book.disconnect, "c1")  # not timed: still held as if not disconnected
                self.clock.now = 5000.0
                self.assertEqual(book.connect("dev_other", "c1").code, "connection_exists")
                book.disconnect("c1")
                self.clock.now = now
                self.assertEqual(book.check_connection("c1", "read").code, "device_revoked")
                self.clock.now = 5029.0
                self.assertEqual(book.connect("dev_other", "c1").code, "connection_exists")
                self.clock.now = 5030.0
                self.assertTrue(book.connect("dev_other", "c1").ok)

    def test_a_keep_is_an_exact_int_or_float_before_it_is_compared(self) -> None:
        for bad in NOT_EXACT + (SubFloat("inf"), True, False):
            with self.subTest(kind=type(bad).__name__, text=str(bad)[:9]):
                self.refused("setting_invalid", DeviceBook, revoked_connection_keep_s=bad)
        self.assertEqual(DeviceBook(revoked_connection_keep_s=float("inf")).revoked_connection_keep_s, math.inf)

    def test_every_bad_clock_lists_a_device_as_expired(self) -> None:
        book = DeviceBook(clock=self.clock)
        book.add(self.grant(), expires_at=FAR)
        for now in BAD_TIMES + (False,) + NOT_EXACT:
            with self.subTest(kind=type(now).__name__, text=str(now)[:9]):
                self.clock.now = now
                self.assertEqual([row["state"] for row in book.list()], ["expired"])
        self.clock.now = 1001.0
        self.assertEqual([row["state"] for row in book.list()], ["active"])

    def test_every_bad_clock_admits_nothing(self) -> None:
        book = DeviceBook(clock=self.clock)
        book.add(self.grant(), expires_at=FAR)
        self.assertTrue(book.connect("dev_phone", "c1").ok)
        before = book._devices["dev_phone"]
        calls = {"admit": lambda: book.admit("dev_phone", "read"), "peek": lambda: book.peek("dev_phone", "read"),
                 "connect": lambda: book.connect("dev_phone", "c2"),
                 "check_connection": lambda: book.check_connection("c1", "read")}
        for now in BAD_TIMES + (False,) + NOT_EXACT:
            self.clock.now = now
            for name, call in calls.items():
                with self.subTest(call=name, kind=type(now).__name__, text=str(now)[:9]):
                    decision = call()
                    self.assertEqual((decision.ok, decision.code), (False, "device_expired"))
            with self.subTest(call="add", kind=type(now).__name__, text=str(now)[:9]):
                self.refused("bad_clock", book.add, self.grant("dev_new"), expires_at=FAR)
        self.assertIs(book._devices["dev_phone"], before)  # no refused call moved the unused bound
        self.clock.now = 1001.0
        self.assertTrue(book.check_connection("c1", "read").ok)

    def test_a_clock_of_another_type_stops_no_revocation_and_no_cancel(self) -> None:
        for now in NOT_EXACT:
            with self.subTest(kind=type(now).__name__, text=str(now)[:9]):
                self.clock.now = 1000.0
                offers = OfferBook(clock=self.clock)
                offer = offers.issue(scopes=("read",), label="phone")
                book = DeviceBook(clock=self.clock)
                book.add(self.grant(), expires_at=FAR)
                self.assertTrue(book.connect("dev_phone", "c1").ok)
                self.clock.now = now
                self.assertTrue(offers.cancel(offer.offer_id))
                self.assertEqual(book.revoke("dev_phone"), ("c1",))
                self.assertEqual([row["state"] for row in book.list()], ["revoked"])
                self.assertIs(type(book._devices["dev_phone"].revoked_at), float)
                self.assertEqual(book.check_connection("c1", "read").code, "device_revoked")


class KeyWindowTests(unittest.TestCase):
    """The window's own logic on every host: where fcntl is absent a mock stands for it, and the file is
    written in place, since Windows replaces no file that is open."""

    def setUp(self) -> None:
        self.window = relay_store.KeyWindow(support.scratch_dir(self, "w4q-rem-"), "demo")
        self.path = Path(self.window.path)
        for name, value in (("fcntl", relay_store.fcntl or mock.Mock()),
                            ("_replace", lambda path, data: Path(path).write_bytes(data))):
            patcher = mock.patch.object(relay_store, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def refused(self, code: str, *args) -> None:
        with self.assertRaises(relay_store.RelayStateRefused) as caught:
            self.window.take(*args)
        self.assertEqual(caught.exception.code, code)

    def test_a_kept_time_no_float_holds_is_dropped_and_the_cap_still_holds(self) -> None:
        self.path.write_text(f"[{HUGE}, -{HUGE}, NaN, Infinity, 99.0]", encoding="ascii")
        self.assertIsNone(self.window.take(lambda: 100.0, 2, 10.0))
        self.assertEqual(json.loads(self.path.read_bytes()), [99.0, 100.0])
        self.assertEqual(self.window.take(lambda: 100.0, 2, 10.0), 2)

    def test_a_bad_clock_lets_no_frame_through_and_writes_nothing(self) -> None:
        self.path.write_bytes(b"[99.0]")
        for now in BAD_TIMES:
            with self.subTest(kind=type(now).__name__, text=str(now)[:8]):
                self.refused("relay_clock_invalid", lambda: now, 1, 10.0)
                self.assertEqual(self.path.read_bytes(), b"[99.0]")

    def test_a_cap_or_a_length_that_is_no_finite_number_is_refused_before_a_file_is_made(self) -> None:
        for bad in NOT_FINITE + (True, 0, -1.0, "10", None):
            with self.subTest(window_s=str(bad)[:8]):
                self.refused("relay_window_invalid", lambda: 100.0, 1, bad)
        for bad in (math.nan, math.inf, True, 1.5, -1, None):
            with self.subTest(max_frames=bad):
                self.refused("relay_window_invalid", lambda: 100.0, bad, 10.0)
        self.assertFalse(self.path.exists())


class RelayClockTests(unittest.TestCase):
    def test_a_bad_clock_sends_nothing_says_so_and_locks_nothing_out(self) -> None:
        clock, events, sent = support.FakeClock(), [], []

        def request(message):
            sent.append(message["id"])
            return {"ok": True}

        for name in ("require_unix_transport", "check_socket_directory"):
            patcher = mock.patch.object(relay, name, lambda *args, **kwargs: None)
            patcher.start()
            self.addCleanup(patcher.stop)
        door = relay.Relay(os.path.join(support.short_scratch_dir(self, "w4q-rem-"), "recursion", "control.sock"),
                           environ={}, uid=1000, cap_scope="session", record_max=0, max_frames=1, clock=clock,
                           record=events.append, connect=lambda path, timeout_s: mock.Mock(request=request))
        frame = {"op": "control", "method": "run.list", "params": {}}
        for number, now in enumerate(NOT_FINITE):
            clock.now = now
            error = door.handle({**frame, "id": number})["error"]
            self.assertEqual((error["code"], error["delivered"]), ("rate_limited", False))
        self.assertEqual((sent, len(events)), ([], len(NOT_FINITE)))
        clock.now = 1000.0
        self.assertTrue(door.handle({**frame, "id": 9})["ok"])
        self.assertEqual(sent, [9])


if __name__ == "__main__":
    unittest.main()
