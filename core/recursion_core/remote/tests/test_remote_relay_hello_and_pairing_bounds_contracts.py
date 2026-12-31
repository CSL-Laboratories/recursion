"""Contracts of the relay's hello allowance, the pairing caps, the offer ids and the connection ids.

(H) Only the hello the relay itself wrote may pass its frame limit; a daemon's reply that calls itself
    ``relay_hello`` is held to the limit like any other reply.
(B) The caps of ``AttemptLimiter`` and ``OfferBook`` are exact whole numbers: NaN, an infinity or a bool never
    turns one off. ``max_open`` may be 0 (the book issues nothing); every other cap is at least 1.
(O) ``OfferBook.cancel`` and ``state`` refuse an offer id that is not exactly a ``str`` with the code ``redeem`` uses.
(C) ``DeviceBook`` takes an exact ``str`` or ``int`` as a connection id, so ``True`` or ``1.0`` never reaches the
    connection named ``1``.

Nothing here opens a socket: the relay's POSIX checks are stood in for, so every test runs on every host.
"""

from __future__ import annotations

import io
import math
import unittest
from unittest.mock import patch

from recursion_core.control_transport.framing import HEADER, encode_frame
from recursion_core.remote import codec, relay as relay_module
from recursion_core.remote.device_state import DeviceBook
from recursion_core.remote.pairing import AttemptLimiter, OfferBook, PairingGrant, PairingRefused
from recursion_core.remote.tests import support

FAR = 1_000_000.0
LIMIT = 128
HELLO = {"op": codec.HELLO_OP, "relay_version": 1}
CALL = {"op": "control", "method": "run.list", "params": {}, "id": 1}


class SubStr(str):
    """Equal to its text, and not exactly a ``str``."""


class UnhashableStr(str):
    __hash__ = None  # type: ignore[assignment]


class SubInt(int):
    pass


NOT_COUNTS = (math.nan, math.inf, -math.inf, True, False, 1.0, 2.5, "5", None, -1, SubInt(3))
NOT_STR = ([], {}, set(), None, 1, True, b"offer", ("offer",), UnhashableStr("offer"))


def size(message: dict) -> int:
    return len(encode_frame(message)) - HEADER.size


class DaemonStandIn:
    """What ``Relay`` connects to: it answers every request with one fixed reply."""

    def __init__(self, reply: dict) -> None:
        self.reply, self.requests = reply, []

    def __call__(self, _path, *, timeout_s):
        return self

    def request(self, message: dict) -> dict:
        self.requests.append(message)
        return self.reply

    def close(self) -> None:
        pass


class RelayHelloLimitTests(unittest.TestCase):
    def setUp(self) -> None:
        for name in ("require_unix_transport", "check_socket_directory"):
            stand_in = patch.object(relay_module, name, lambda *args, **kwargs: None)
            stand_in.start()
            self.addCleanup(stand_in.stop)
        path = patch.object(relay_module, "refuse_remote_bind", lambda address: address)
        path.start()
        self.addCleanup(path.stop)

    def exchange(self, reply: dict, *requests: dict):
        """The relay, its stand-in daemon and the answers to ``requests`` under a limit of ``LIMIT`` bytes."""
        daemon = DaemonStandIn(reply)
        relay = relay_module.Relay("/run/recursion/control.sock", environ={}, connect=daemon, uid=0, rights=["read"],
                                   max_frame_bytes=LIMIT, max_frames=None, max_stop_frames=None, record_max=0)
        out = io.BytesIO()
        code = relay.serve(io.BytesIO(b"".join(encode_frame(request) for request in requests)), out)
        self.assertEqual(code, relay_module.EXIT_OK)
        out.seek(0)
        answers = []
        while (answer := codec.read_message(out)) is not None:
            answers.append(answer)
        self.assertEqual(len(answers), len(requests))
        return relay, daemon, answers

    def test_a_daemon_reply_that_claims_the_hello_is_held_to_the_frame_limit(self) -> None:
        claimed = {"ok": True, "op": codec.HELLO_OP, "id": 1, "pad": "x" * 100}
        relay, daemon, (answer,) = self.exchange(claimed, CALL)
        self.assertTrue(LIMIT < size(claimed) <= size(relay.hello()), "the reply is inside the hello's allowance only")
        self.assertEqual(daemon.requests, [CALL])
        self.assertEqual((answer["ok"], answer["error"]["code"], answer["error"]["delivered"]),
                         (False, "response_too_large", True))
        self.assertLessEqual(size(answer), LIMIT)

    def test_a_daemon_reply_that_claims_the_hello_and_fits_is_passed_on(self) -> None:
        claimed = {"ok": True, "op": codec.HELLO_OP, "id": 1}
        _, _, (answer,) = self.exchange(claimed, CALL)
        self.assertEqual(answer, claimed)

    def test_the_relays_own_hello_is_still_written_whole_above_the_limit(self) -> None:
        small = {"ok": True, "id": 1}
        relay, daemon, answers = self.exchange(small, HELLO, CALL)
        self.assertGreater(size(relay.hello()), LIMIT)
        self.assertEqual(answers, [relay.hello(), small])
        self.assertEqual(daemon.requests, [CALL])


class Refusals(unittest.TestCase):
    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(PairingRefused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class PairingCapTests(Refusals):
    def test_every_cap_is_an_exact_whole_number(self) -> None:
        for make, names in ((AttemptLimiter, ("per_source", "overall", "max_sources")),
                            (OfferBook, ("max_wrong", "max_open"))):
            for name in names:
                for bad in NOT_COUNTS:
                    with self.subTest(make=make.__name__, name=name, bad=repr(bad)), self.assertRaises(ValueError):
                        make(**{name: bad})

    def test_zero_is_refused_wherever_it_would_not_mean_closed(self) -> None:
        for make, name in ((AttemptLimiter, "per_source"), (AttemptLimiter, "overall"),
                           (AttemptLimiter, "max_sources"), (OfferBook, "max_wrong")):
            with self.subTest(make=make.__name__, name=name), self.assertRaises(ValueError):
                make(**{name: 0})
        self.refused("pairing_busy", OfferBook(max_open=0).issue, scopes=("read",), label="phone")

    def test_the_least_caps_hold(self) -> None:
        clock = support.FakeClock()
        book = OfferBook(clock=clock, max_wrong=1, max_open=1, limiter=AttemptLimiter(per_source=1, overall=1))
        offer = book.issue(scopes=("read",), label="phone")
        self.refused("pairing_busy", book.issue, scopes=("read",), label="tablet")
        self.refused("pairing_code_invalid", book.redeem, offer.offer_id, "wrong", source="peer")
        self.assertEqual(book.state(offer.offer_id), "locked")
        self.refused("pairing_rate_limited", book.redeem, offer.offer_id, offer.code, source="another")


class OfferIdTests(Refusals):
    def setUp(self) -> None:
        self.book = OfferBook(clock=support.FakeClock(), limiter=AttemptLimiter(per_source=100, overall=100))
        self.offer = self.book.issue(scopes=("read",), label="phone")

    def test_an_id_that_is_not_a_string_is_the_same_refusal_everywhere(self) -> None:
        for bad in NOT_STR:
            with self.subTest(kind=type(bad).__name__):
                self.refused("pairing_code_invalid", self.book.redeem, bad, self.offer.code, source="peer")
                self.refused("pairing_code_invalid", self.book.cancel, bad)
                self.refused("pairing_code_invalid", self.book.state, bad)
        self.assertEqual(self.book.state(self.offer.offer_id), "open")

    def test_a_subclass_of_str_equal_to_the_id_reaches_no_offer(self) -> None:
        look = SubStr(self.offer.offer_id)
        self.assertEqual(look, self.offer.offer_id)
        self.refused("pairing_code_invalid", self.book.cancel, look)
        self.refused("pairing_code_invalid", self.book.state, look)
        self.refused("pairing_code_invalid", self.book.redeem, look, self.offer.code, source="peer")
        self.assertEqual(self.book.state(self.offer.offer_id), "open")

    def test_an_unknown_string_keeps_its_plain_answer(self) -> None:
        self.assertFalse(self.book.cancel("unknown"))
        self.assertIsNone(self.book.state("unknown"))
        self.assertTrue(self.book.cancel(self.offer.offer_id))
        self.assertEqual(self.book.state(self.offer.offer_id), "cancelled")


class ConnectionIdTests(unittest.TestCase):
    LOOKALIKES = (True, 1.0, 1 + 0j, SubInt(1))

    def setUp(self) -> None:
        self.book = DeviceBook(clock=support.FakeClock(), revoked_connection_keep_s=0)
        for device_id in ("dev_one", "dev_two"):
            self.book.add(PairingGrant("offer", device_id, "phone", ("read",), 1000.0), expires_at=FAR)

    def test_an_id_equal_to_a_live_one_does_not_reach_its_connection(self) -> None:
        self.assertTrue(self.book.connect("dev_one", 1).ok)
        for look in self.LOOKALIKES:
            with self.subTest(kind=type(look).__name__):
                self.assertEqual(look, 1)
                self.assertIsNone(self.book.connection_owner(look))
                self.assertEqual(self.book.check_connection(look, "read").code, "connection_invalid")
                self.assertEqual(self.book.connect("dev_two", look).code, "connection_invalid")
                self.book.disconnect(look)
                self.assertEqual(self.book.connection_owner(1), "dev_one")

    def test_an_id_equal_to_a_revoked_one_does_not_release_it(self) -> None:
        self.assertTrue(self.book.connect("dev_one", 1).ok)
        self.assertEqual(self.book.revoke("dev_one"), (1,))
        for look in self.LOOKALIKES:
            with self.subTest(kind=type(look).__name__):
                self.book.disconnect(look)
                self.assertEqual(self.book.connect("dev_two", 1).code, "connection_exists")
        self.book.disconnect(1)
        self.assertTrue(self.book.connect("dev_two", 1).ok)

    def test_only_an_exact_str_or_int_names_a_connection(self) -> None:
        for bad in (None, False, 0.5, math.nan, b"c", ("c", 1), frozenset(), object(), SubStr("c"), [], {}):
            with self.subTest(kind=type(bad).__name__):
                self.assertEqual(self.book.connect("dev_one", bad).code, "connection_invalid")
        self.assertFalse(self.book.has_any_live_connections())
        for conn_id in ("c", "1", 1, 0):
            with self.subTest(conn_id=repr(conn_id)):
                self.assertTrue(self.book.connect("dev_one", conn_id).ok)
                self.assertTrue(self.book.check_connection(conn_id, "read").ok)
                self.assertEqual(self.book.connection_owner(conn_id), "dev_one")
        self.assertEqual(self.book.revoke("dev_one"), ("c", "1", 1, 0))


if __name__ == "__main__":
    unittest.main()
