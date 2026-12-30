"""encode_frame refuses an object key that is not an exact str, so no frame leaves with a repeated key."""

from __future__ import annotations

import enum
import json
import random
import tempfile
import unittest
from collections import OrderedDict
from unittest import mock

from recursion_core.control_transport import framing, unix
from recursion_core.control_transport.errors import FrameError
from recursion_core.daemon import _local_endpoint as endpoint
from recursion_core.daemon._local_transport import CheckedLocalControlAPI, LocalControlClient, LocalControlServer


class _Text(str):
    """A str subclass: json.dumps writes its text, whatever its own equality says."""

    __hash__ = object.__hash__

    def __eq__(self, other: object) -> bool:
        return self is other


class _Name(str, enum.Enum):
    A = "a"


BAD_KEYS = (1, 0, -7, True, False, None, 1.5, float("nan"), float("inf"), (1, 2), b"a", _Text("a"), _Name.A)


def _round_trip(message: dict) -> dict:
    frame = framing.encode_frame(message)
    (length,) = framing.HEADER.unpack(frame[:framing.HEADER.size])
    body = frame[framing.HEADER.size:]
    assert length == len(body)
    return framing.decode_body(body)


class NonStringKeyTests(unittest.TestCase):
    def refused(self, message: dict) -> None:
        with self.assertRaises(TypeError) as caught:
            framing.encode_frame(message)
        self.assertEqual(str(caught.exception), "frame_key_not_string")

    def test_the_colliding_keys_of_the_bug_are_refused(self) -> None:
        colliding = {1: "a", "1": "b"}
        # The fault this guards: json.dumps repeats the key, and the reader refuses the frame.
        body = json.dumps(colliding).encode("utf-8")
        self.assertEqual(body.count(b'"1"'), 2)
        with self.assertRaisesRegex(FrameError, "frame_not_json"):
            framing.decode_body(body)
        for message in (colliding, {True: 1, "true": 2}, {None: 1, "null": 2}, {1.5: 1, "1.5": 2},
                        {_Text("a"): 1, "a": 2}):
            with self.subTest(message=repr(message)):
                self.refused(message)

    def test_every_other_key_type_is_refused_at_every_place(self) -> None:
        for key in BAD_KEYS:
            bad = {"ok": 1, key: "x"}
            for place, message in {
                "top": bad,
                "dict": {"a": {"b": bad}},
                "list": {"a": [0, [bad]]},
                "tuple": {"a": (0, (bad,))},
                "dict subclass": {"a": OrderedDict([(key, 1)])},
                "last of many": {"a": [{"k": i} for i in range(50)] + [bad]},
            }.items():
                with self.subTest(key=repr(key), place=place):
                    self.refused(message)

    def test_a_lone_non_string_key_is_refused_though_nothing_collides(self) -> None:
        self.refused({1: "a"})

    def test_the_error_does_not_quote_the_payload(self) -> None:
        with self.assertRaises(TypeError) as caught:
            framing.encode_frame({("secret", 1): "secret"})
        self.assertNotIn("secret", str(caught.exception))

    def test_a_bad_key_shared_or_beside_a_cycle_is_still_found(self) -> None:
        shared = {1: "x"}
        self.refused({"a": shared, "b": shared})
        cyclic: dict = {"z": shared}
        cyclic["self"] = cyclic
        self.refused(cyclic)


class UnchangedRefusalTests(unittest.TestCase):
    def test_a_cycle_ends_in_the_json_refusal(self) -> None:
        cyclic: dict = {}
        cyclic["a"] = [cyclic]
        with self.assertRaises((ValueError, FrameError)):
            framing.encode_frame(cyclic)

    def test_a_deep_payload_is_too_deep_and_a_bad_key_under_it_is_found(self) -> None:
        for bottom, error, text in (({}, FrameError, "frame_too_deep"), ({1: 1}, TypeError, "frame_key_not_string")):
            for wrap in (lambda inner: {"a": inner}, lambda inner: [inner]):
                nested: object = bottom
                for _ in range(200_000):
                    nested = wrap(nested)
                with self.assertRaises(error) as caught:
                    framing.encode_frame({"a": nested})
                self.assertEqual(str(caught.exception), text)

    def test_shared_containers_are_walked_once(self) -> None:
        node: list = []
        for _ in range(60):  # 2**60 paths, 61 containers
            node = [node, node]
        framing._require_string_keys({"a": node})

    def test_the_other_refusals_stand(self) -> None:
        with self.assertRaisesRegex(FrameError, "frame_not_object"):
            framing.encode_frame([{1: 1}])  # type: ignore[arg-type]
        with self.assertRaisesRegex(FrameError, "frame_too_large"):
            framing.encode_frame({"x": "y" * 100}, max_bytes=10)
        for value, error in ((object(), TypeError), (float("nan"), ValueError), ("\ud800", UnicodeEncodeError)):
            with self.subTest(value=repr(value)), self.assertRaises(error):
                framing.encode_frame({"x": value})


class _Rows(list):
    """A list whose rows can be read once: every ``iter()`` gives the same iterator."""

    def __init__(self, rows: list) -> None:
        super().__init__(rows)
        self.once = iter(rows)
        self.reads = 0

    def __iter__(self):  # type: ignore[no-untyped-def]
        self.reads += 1
        return self.once


class _Turns(dict):
    """A dict whose ``items()`` gives the next of ``turns`` at each call, and the last one from then on."""

    def __init__(self, *turns: list) -> None:
        super().__init__({"stored": True})
        self.turns = turns
        self.reads = 0

    def items(self):  # type: ignore[no-untyped-def, override]
        turn = self.turns[min(self.reads, len(self.turns) - 1)]
        self.reads += 1
        return turn


class SingleReadTests(unittest.TestCase):
    """What was checked is what is written: a container subclass is read once."""

    def test_a_list_that_can_be_read_once_keeps_its_rows(self) -> None:
        for rows in ([1, 2, 3], [{"id": 1}, [2, (3,)]], []):
            with self.subTest(rows=rows):
                once = _Rows(rows)
                self.assertEqual(framing.encode_frame({"rows": once})[framing.HEADER.size:],
                                 json.dumps({"rows": rows}, separators=(",", ":")).encode("ascii"))
                self.assertEqual(once.reads, 1)

    def test_a_dict_whose_second_items_differ_is_written_as_first_read(self) -> None:
        later = [(1, 0), ("1", 1)]  # json.dumps would write {"1":0,"1":1}
        nested = _Turns([("1", 0)], later)
        self.assertEqual(_round_trip({"a": [nested]}), {"a": [{"1": 0}]})
        self.assertEqual(nested.reads, 1)
        top = _Turns([("1", 0)], later)
        self.assertEqual(_round_trip(top), {"1": 0})
        self.assertEqual(top.reads, 1)

    def test_one_items_call_with_a_bad_or_repeated_key_is_refused(self) -> None:
        for pairs, text in (
            ([(1, 0), ("1", 1)], "frame_key_not_string"),
            ([("a", 0), (_Name.A, 1)], "frame_key_not_string"),  # equal to "a", so a dict would hide it
            ([("a", 0), ([], 1)], "frame_key_not_string"),
            ([("a", 0), ("a", 1)], "frame_key_repeated"),
        ):
            for message in (_Turns(pairs), {"x": [_Turns(pairs)]}):
                with self.subTest(pairs=repr(pairs)), self.assertRaises(TypeError) as caught:
                    framing.encode_frame(message)
                self.assertEqual(str(caught.exception), text)

    def test_containers_made_while_reading_are_not_mixed_up(self) -> None:
        class Fresh(list):
            def __iter__(self):  # type: ignore[no-untyped-def]
                return ([{"n": i}] for i in range(500))  # nothing else holds a row, so its id could be reused

        rows = [[{"n": i}] for i in range(500)]
        self.assertEqual(_round_trip({"a": Fresh(), "b": Fresh()}), {"a": rows, "b": rows})

    def test_an_ordered_dict_keeps_its_own_order(self) -> None:
        ordered = OrderedDict([("a", 1), ("b", OrderedDict([("y", 1), ("x", [])])), ("c", 3)])
        ordered.move_to_end("a")  # the order of the dict under it is still a, b, c
        ordered["b"].move_to_end("y")
        for message, body in ((ordered, b'{"b":{"x":[],"y":1},"c":3,"a":1}'),
                              ({"o": [ordered]}, b'{"o":[{"b":{"x":[],"y":1},"c":3,"a":1}]}')):
            self.assertEqual(framing.encode_frame(message)[framing.HEADER.size:], body)
        self.assertEqual(list(ordered), ["b", "c", "a"])
        self.assertIs(type(ordered["b"]), OrderedDict)

    def test_a_cycle_through_a_subclass_ends_in_the_json_refusal(self) -> None:
        cyclic = OrderedDict(a=[])
        cyclic["a"].append(cyclic)
        with self.assertRaises((ValueError, FrameError)):
            framing.encode_frame(cyclic)


class RoundTripTests(unittest.TestCase):
    def test_valid_payloads_round_trip(self) -> None:
        for message in (
            {}, {"": ""}, {"1": 1, "true": True, "null": None, "1.5": 1.5},
            {"a": {}, "b": [], "c": [[], {}, [{}]]}, {"\u00e9\U0001f600": "\u2028", 'q"\\\n': "\x00"},
            {"big": 2 ** 200, "neg": -1.5e-300},
        ):
            with self.subTest(message=ascii(message)):
                self.assertEqual(_round_trip(message), message)
        self.assertEqual(_round_trip({"a": (1, (2,)), "b": OrderedDict(x=1)}), {"a": [1, [2]], "b": {"x": 1}})

    def test_a_frame_that_encodes_always_decodes_to_the_same_message(self) -> None:
        rng = random.Random(20261229)
        keys = ("a", "1", "true", "null", "1.5", 1, True, None, 1.5)

        def make(depth: int, allowed: tuple) -> object:
            kind = rng.randrange(4) if depth else 3
            if kind == 0:
                return [make(depth - 1, allowed) for _ in range(rng.randrange(4))]
            if kind == 1 or kind == 2:
                return {rng.choice(allowed): make(depth - 1, allowed) for _ in range(rng.randrange(4))}
            return rng.choice((None, True, 0, 2.5, "s", "\u00e9"))

        def clean(value: object) -> bool:
            if isinstance(value, dict):
                return all(type(k) is str and clean(v) for k, v in value.items())
            return all(map(clean, value)) if isinstance(value, list) else True

        seen = {True: 0, False: 0}
        for i in range(3000):
            message = {"m": make(4, keys[:5] if i % 2 else keys)}
            seen[clean(message)] += 1
            if clean(message):
                self.assertEqual(_round_trip(message), message)
            else:
                with self.assertRaisesRegex(TypeError, "frame_key_not_string"):
                    framing.encode_frame(message)
        self.assertGreater(min(seen.values()), 300, seen)

    def test_the_payload_is_not_changed(self) -> None:
        message = {"a": [{"b": (1, 2)}]}
        framing.encode_frame(message)
        self.assertEqual(message, {"a": [{"b": (1, 2)}]})


class CallerTests(unittest.TestCase):
    def test_nothing_is_written_for_a_refused_message(self) -> None:
        sock = mock.Mock()
        with self.assertRaises(TypeError):
            framing.write_frame(sock, {"a": {1: 2}})
        sock.sendall.assert_not_called()
        unix._send_quietly(sock, {1: 2})  # best effort: it must not raise
        sock.sendall.assert_not_called()

    @unittest.skipUnless(endpoint.is_native_win32() or endpoint.fcntl is not None, "needs an OS lock backend")
    def test_a_handler_reply_with_such_a_key_is_an_internal_error_not_an_oversized_one(self) -> None:
        # A FrameError would be answered as reply_too_large, which sends the reader after the wrong fault.
        def handler(request: dict, _connection: object) -> dict:
            key = 1 if request["method"] == "bad" else "1"
            return {"ok": True, "result": {"code": "ok", "counts": {key: "a"}}}

        with tempfile.TemporaryDirectory() as tmp:
            with LocalControlServer(tmp, handler, transport="loopback_auth") as server:
                with LocalControlClient(server.endpoint_path) as client:
                    good = client.request({"op": "control", "method": "good", "params": {}, "id": 1})
                    self.assertEqual(good["result"]["counts"], {"1": "a"})
                    bad = client.request({"op": "control", "method": "bad", "params": {}, "id": 2})
                    self.assertEqual(bad, {"ok": False, "error": {"code": "internal_error"}, "id": 2})
                with CheckedLocalControlAPI(server.endpoint_path) as api:
                    refused = api.call("good", {"map": {1: "a"}})
                    self.assertEqual((refused["code"], refused["delivered"]), ("control_api_unavailable", False))
                    self.assertIn("frame_unencodable:TypeError", refused["detail"])


if __name__ == "__main__":
    unittest.main()
