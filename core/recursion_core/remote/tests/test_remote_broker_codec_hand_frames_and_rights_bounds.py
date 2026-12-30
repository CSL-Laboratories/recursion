"""Type, size, clock and authority bounds of ``broker``, ``codec``, ``hand_frames`` and ``rights`` (lane REMOTE).

Each test holds one defect shut: a grant honoured on a clock that started again, a head signed and then
refused, a field name that only equals the one it stands for, a right spelled ``all``, a raw ``RecursionError``,
``TypeError`` or ``ValueError`` in place of a refusal, and one long int that ended a whole relay session.

Pure: no socket, no file. The clocks are stand-ins.
"""

from __future__ import annotations

import io
import json
import struct
import sys
import unittest

from recursion_core.remote import codec, hand_frames, rights
from recursion_core.remote.broker import GENESIS_HASH, MAX_REVOKED, BrokerRefused, CapabilityBroker, head_hash
from recursion_core.remote.hand_frames import FrameRefused, encode_snapshot
from recursion_core.remote.rights import NEEDS_ALL, RightsRefused, key_rights, needs

KEY = bytes(range(32))
DIGIT_LIMIT = 4300  # the interpreter's default; a test that needs it sets it (``pin_digit_limit``)
LONG_INT = 10 ** 5000  # past that limit: str() and repr() raise ValueError
CALL = {"hand": "hand-1", "sid": "sid-1", "job": "job-1", "capability": "run", "chunk": 0}


def nested(depth: int = 100_000) -> list:
    value: list = []
    for _ in range(depth):
        value = [value]
    return value


class Posing(str):
    """Spells one word and equals another: ``Posing.of("admin", "nonce")`` is found under ``"nonce"``."""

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


def renamed(body: dict, field: str, spelled: str) -> dict:
    """``body`` with ``field`` held under a key that is spelled otherwise and equals it."""
    return {(Posing.of(spelled, field) if name == field else name): value for name, value in body.items()}


def pin_digit_limit(test: unittest.TestCase) -> None:
    """Run ``test`` under ``DIGIT_LIMIT``, whatever ``-X int_max_str_digits`` says, and put the old limit back."""
    test.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
    sys.set_int_max_str_digits(DIGIT_LIMIT)


class Counted:
    """An iterator over ``items`` that counts what is taken from it, and may claim any length."""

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


def framed(body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + body


class Refusals(unittest.TestCase):
    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises((BrokerRefused, FrameRefused)) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class BrokerBoundsTests(Refusals):
    def setUp(self) -> None:
        self.now = 1000.0
        self.broker = CapabilityBroker(("read", "run"), key=KEY, clock=lambda: self.now)
        self.grant = self.broker.issue_grant("hand-1", "sid-1", "job-1", "run", 2)

    def test_a_grant_is_refused_on_a_clock_behind_its_issue(self) -> None:
        # The same key after the host started again: the monotonic clock is back near zero, and the grant would
        # be honoured until it reached the old expiry, long past the 300 seconds a grant may live.
        frame = encode_snapshot(1, 0, b"r")
        for now in (0, 5.0, 999.999):
            with self.subTest(now=now):
                self.now = now
                self.refused("grant_expired", self.broker.check, self.grant, CALL)
                self.refused("grant_expired", self.broker.check, self.grant.as_dict(), CALL)
                self.refused("grant_expired", self.broker.ack, "job-1", 0, frame, grant=self.grant)
        self.assertEqual(self.broker.ledger(), ())
        for now in (1000.0, 1059.999):  # its issue instant is in its life, and its expiry instant is not
            self.now = now
            self.assertTrue(self.broker.check(self.grant, CALL)["ok"])
        self.now = 1060.0
        self.refused("grant_expired", self.broker.check, self.grant, CALL)

    def test_a_field_name_that_only_equals_its_field_is_refused(self) -> None:
        wire = self.grant.as_dict()
        for field in wire:
            with self.subTest(grant=field):
                self.refused("bad_grant", self.broker.check, renamed(wire, field, "admin"), CALL)
        for field in CALL:
            with self.subTest(call=field):
                self.refused("bad_call", self.broker.check, self.grant, renamed(CALL, field, "root"))
        head = self.broker.sign_revocation_head(1, GENESIS_HASH, ["hand-9"])
        settled = self.broker.state()
        for field in head:
            with self.subTest(head=field):
                self.refused("bad_revocation_head", self.broker.apply_revocation_head, renamed(head, field, "extra"))
                self.refused("bad_revocation_head", head_hash, renamed(head, field, "extra"))
        self.assertEqual(self.broker.state(), settled)
        self.assertTrue(self.broker.check(wire, dict(CALL))["ok"])

    def test_no_head_is_signed_that_the_chain_refuses(self) -> None:
        hands = [f"hand-{n}" for n in range(MAX_REVOKED + 1)]
        self.refused("bad_revocation_head", self.broker.sign_revocation_head, 1, GENESIS_HASH, hands)
        # The cap counts hands, not words: a hand named twice is one hand.
        full = self.broker.sign_revocation_head(1, GENESIS_HASH, hands[:-1] + hands[:1])
        self.assertEqual(len(full["revoked"]), MAX_REVOKED)
        self.assertEqual(self.broker.apply_revocation_head(full), 1)
        self.assertEqual(self.broker.state()["revocation_hash"], head_hash(full))

    def test_revoked_hands_are_a_list_of_words(self) -> None:
        for bad in (None, 7, {"hand-1": False}, "hand-1", b"hand-1"):
            with self.subTest(bad=type(bad).__name__):
                self.refused("bad_revocation_head", self.broker.sign_revocation_head, 1, GENESIS_HASH, bad)
        signed = self.broker.sign_revocation_head(1, GENESIS_HASH, (hand for hand in ("hand-b", "hand-a")))
        self.assertEqual(signed["revoked"], ["hand-a", "hand-b"])

    def test_no_hand_is_read_past_the_first_that_is_refused(self) -> None:
        hands = [f"hand-{n}" for n in range(MAX_REVOKED + 50)]
        for bad in ("not a hand", 7, None, [], Posing.of("hand-1", "hand-2")):
            with self.subTest(bad=type(bad).__name__):
                source = Counted([bad, *hands])
                self.refused("bad_id", self.broker.sign_revocation_head, 1, GENESIS_HASH, source)
                self.assertEqual(source.taken, 1)
        source = Counted(hands)
        self.refused("bad_revocation_head", self.broker.sign_revocation_head, 1, GENESIS_HASH, source)
        self.assertEqual(source.taken, MAX_REVOKED + 1)  # the first hand over the cap, and none after it

    def test_the_length_an_iterator_claims_is_not_believed(self) -> None:
        for hint in (sys.maxsize + 1, 2 ** 100, -1):
            with self.subTest(hint=hint):
                source = Counted(["hand-b", "hand-a", "hand-b"], hint)
                signed = self.broker.sign_revocation_head(1, GENESIS_HASH, source)
                self.assertEqual(signed["revoked"], ["hand-a", "hand-b"])
                source = Counted(["not a hand", "hand-a"], hint)
                self.refused("bad_id", self.broker.sign_revocation_head, 1, GENESIS_HASH, source)
                self.assertEqual(source.taken, 1)

    def test_only_a_well_formed_head_has_a_hash(self) -> None:
        head = self.broker.sign_revocation_head(1, GENESIS_HASH, ["hand-a", "hand-b"])
        for bad in (None, 7, {}, [], {**head, "revoked": nested()}, {**head, "revoked": None},
                    {**head, "revoked": ["hand-b", "hand-a"]}, {**head, "v": True}, {**head, "extra": 1}):
            with self.subTest(bad=type(bad).__name__), self.assertRaises(BrokerRefused):
                head_hash(bad)
        self.assertRegex(head_hash(head), r"\A[0-9a-f]{64}\Z")

    def test_capabilities_that_are_no_list_of_words_are_refused(self) -> None:
        for bad in (None, 7, {"run": False}, [LONG_INT], [nested()], [None]):
            with self.subTest(bad=type(bad).__name__):
                self.refused("unknown_capability", CapabilityBroker, bad, key=KEY)
        self.assertEqual(CapabilityBroker(iter(("run",)), key=KEY).capabilities, frozenset({"run"}))


class RightsBoundsTests(unittest.TestCase):
    def test_a_refused_word_is_always_a_typed_and_short_refusal(self) -> None:
        pin_digit_limit(self)
        for word in (LONG_INT, nested(), "x" * 100_000, "\ud800", Posing.of("nothing", "run")):
            with self.subTest(word=type(word).__name__), self.assertRaises(RightsRefused) as caught:
                key_rights([word])
            self.assertIs(caught.exception.word, word)
            text = str(caught.exception)
            self.assertTrue(text.isascii() and len(text) < 200, text[:200])
        with self.assertRaises(RightsRefused) as caught:
            key_rights(["admin"])
        self.assertEqual(str(caught.exception), "unknown right 'admin'")

    def test_a_mapping_is_not_read_as_the_rights_it_names(self) -> None:
        for words in ({"manage": False}, rights.METHOD_RIGHTS):
            with self.subTest(words=type(words).__name__), self.assertRaises(RightsRefused):
                key_rights(words)
        self.assertEqual(key_rights({"run", "read"}), ("read", "run"))

    def test_a_mapping_covers_no_frame(self) -> None:
        start = {"op": "control", "method": "run.start"}
        for held in ({"run": False}, {"run": True}, {"run.start": False}, dict.fromkeys(rights.RIGHTS, False),
                     rights.METHOD_RIGHTS, {}):
            with self.subTest(held=held), self.assertRaises(RightsRefused) as caught:
                needs(held, start)
            self.assertIs(caught.exception.word, held)
        for held in (["run"], ("run",), {"run"}, frozenset({"run.start"}), iter(("run",))):
            self.assertIsNone(needs(held, start))

    def test_the_word_all_is_not_a_right(self) -> None:
        for frame in ({"op": "x"}, {"op": "control", "method": "config.set"}, {"op": "control", "method": 7}):
            with self.subTest(frame=frame):
                for held in ((NEEDS_ALL,), ("read", NEEDS_ALL), ("read", "run", "approve", NEEDS_ALL)):
                    missing = needs(held, frame)
                    self.assertIsNotNone(missing, held)
                    self.assertEqual(missing[1], NEEDS_ALL)
                self.assertIsNone(needs(rights.FULL_RIGHTS, frame))

    def test_a_held_word_that_only_equals_a_right_covers_nothing(self) -> None:
        start = {"op": "control", "method": "run.start"}
        self.assertEqual(needs((Posing.of("nothing", "run"),), start), ("run.start", "run"))
        self.assertEqual(needs((Posing.of("nothing", "run.start"),), start), ("run.start", "run"))
        full = tuple(Posing.of("nothing", word) for word in rights.RIGHTS)
        self.assertEqual(needs(full, {"op": "x"}), ("op:x", NEEDS_ALL))
        self.assertEqual(needs(([],), {"op": "ping"}), ("ping", "read"))  # a word with no hash: refused, not raised
        self.assertIsNone(needs(("run",), start))

    def test_the_table_of_transport_ops_is_read_only(self) -> None:
        with self.assertRaises(TypeError):
            rights.TRANSPORT_OPS["shutdown"] = "read"
        self.assertEqual(dict(rights.TRANSPORT_OPS), {"ping": "read", "health": "read"})


class HandFrameBoundsTests(Refusals):
    def test_a_deep_or_cyclic_value_has_no_canonical_form(self) -> None:
        cyclic: list = []
        cyclic.append(cyclic)
        for value in (nested(), {"detail": nested()}, cyclic):
            self.refused("bad_control", hand_frames.canonical_json, value)

    def test_a_control_message_is_written_under_its_own_field_names_only(self) -> None:
        message = {"epoch": 4, "kind": "stop", "v": 1}
        for field in message:
            with self.subTest(field=field):
                self.refused("bad_fields", hand_frames.encode_control, renamed(message, field, field + "x"))
        self.refused("bad_fields", hand_frames.encode_control, {**message, 7: 7})
        self.assertEqual(hand_frames.decode_control(hand_frames.encode_control(message)), message)


class CodecBoundsTests(unittest.TestCase):
    def read_two(self, body: bytes) -> dict:
        """The first of two frames; the second must be read as it was sent."""
        after = {"op": "ping", "id": 99}
        stream = io.BytesIO(framed(body) + framed(json.dumps(after).encode("ascii")))
        first = codec.read_message(stream)
        self.assertEqual(codec.read_message(stream), after)
        self.assertIsNone(codec.read_message(stream))
        return first

    def test_an_int_past_the_digit_limit_refuses_one_frame_and_not_the_session(self) -> None:
        pin_digit_limit(self)
        digits = b"9" * (DIGIT_LIMIT + 1)
        for value in (digits, b"-" + digits, b"[{\"id\":" + digits + b"}]"):
            first = self.read_two(b'{"id":7,"op":"control","x":' + value + b"}")
            self.assertIsInstance(first, codec.RefusedFrame)
            self.assertEqual(dict(first), {"id": 7})
        # Such an int as the id itself cannot be framed again: the answer goes out with no id.
        first = self.read_two(b'{"id":' + digits + b"}")
        self.assertIsInstance(first, codec.RefusedFrame)
        self.assertEqual(codec.copyable_id(first), (False, None))
        answer = codec.relay_error("bad_frame", delivered=False, detail=first.detail, request=first)
        self.assertNotIn("id", answer)
        self.assertIsNone(codec.frame_refusal(answer))

    def test_the_digit_limit_test_holds_under_any_limit_of_the_interpreter(self) -> None:
        self.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
        for limit in (0, 640, 4300, 6000):
            with self.subTest(limit=limit):
                sys.set_int_max_str_digits(limit)
                result = unittest.TestResult()
                type(self)("test_an_int_past_the_digit_limit_refuses_one_frame_and_not_the_session").run(result)
                self.assertEqual((result.testsRun, result.failures, result.errors), (1, [], []))
                self.assertEqual(sys.get_int_max_str_digits(), limit)

    def test_an_id_with_a_key_written_twice_inside_is_not_kept(self) -> None:
        cases = ((b'{"id":{"a":1,"a":2}}', {}),
                 (b'{"id":{"a":1,"\\u0061":1}}', {}),  # one key, spelled two ways
                 (b'{"id":[0,{"b":[{"a":1,"a":2}]}],"op":"relay_hello"}', {"op": "relay_hello"}),
                 (b'{"id":{"a":{"b":1,"b":2},"a":3}}', {}),  # the inner object is overwritten
                 (b'{"id":{"a":1,"a":2},"x":{"b":1}}', {}),
                 (b'{"id":"req-1","extra":{"a":1,"a":2}}', {"id": "req-1"}),
                 (b'{"extra":[{"a":1,"a":2}],"id":{"a":[{"b":1},{"b":2}]}}', {"id": {"a": [{"b": 1}, {"b": 2}]}}))
        for body, kept in cases:
            with self.subTest(body=body):
                first = self.read_two(body)
                self.assertIsInstance(first, codec.RefusedFrame)
                self.assertEqual(dict(first), kept)
                answer = codec.relay_error("bad_frame", delivered=False, detail=first.detail, request=first)
                self.assertEqual("id" in answer, "id" in kept)
                self.assertEqual(answer.get("id"), kept.get("id"))

    def test_an_id_or_op_written_twice_is_not_kept(self) -> None:
        cases = ((b'{"id":7,"id":8}', {}),
                 (b'{"id":7,"op":"control","op":"relay_hello"}', {"id": 7}),
                 (b'{"id":7,"op":"relay_hello","op":"relay_hello"}', {"id": 7}),
                 # Written twice elsewhere, the id and the op stand once each and are kept.
                 (b'{"x":{"id":1,"id":2},"id":7,"op":"relay_hello"}', {"id": 7, "op": "relay_hello"}),
                 (b'{"id":{"a":1},"x":1,"x":2}', {"id": {"a": 1}}))
        for body, kept in cases:
            with self.subTest(body=body):
                first = self.read_two(body)
                self.assertIsInstance(first, codec.RefusedFrame)
                self.assertEqual(dict(first), kept)

    def test_delivered_is_one_of_its_three_words_exactly(self) -> None:
        for bad in (Posing.of("nope", "unknown"), 0, 1, "true", None):
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                codec.relay_error("x", delivered=bad)
        for good in codec.DELIVERED_VALUES:
            reply = codec.relay_error("x", delivered=good)
            self.assertEqual(codec.relay_error_of(reply), reply["error"])


if __name__ == "__main__":
    unittest.main()
