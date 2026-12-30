"""The stored text of events.db and the prepared turn of the turn log, held to what they were (CSL-238, Rex).

``db._row`` serialises an event's payload once and writes the envelope around it; ``TurnLog._prepare`` takes an
ordinary turn from ``_wire_fast.owned``, one walk, and serialises its body once. ``old_event_text`` and
``old_prepare`` below are the code both replaced, frozen here: every answer and every refusal is compared with
theirs. The work-count tests hold the saving itself, by counts and not by a clock.
"""

from __future__ import annotations

import enum
import hashlib
import json
import random
import threading
import time
import unittest
from unittest import mock

from recursion_core.events import _wire_fast as W
from recursion_core.events import db as D
from recursion_core.events import turn_codec as C
from recursion_core.events import turnlog as T
from recursion_core.events.tests import turnlog_support as S

_NEED_LOCK = unittest.skipIf(T.fcntl is None and T.msvcrt is None, "needs POSIX fcntl or Windows msvcrt file locking")
CLOCK = 1_700_000_000.123
AT = "2000-01-01T00:00:00.000Z"
HIGH, LOW = chr(0xD83D), chr(0xDE00)        # a surrogate pair written as two characters
LIMIT = 64


class Text(str):
    def __str__(self):
        return "loud"

    def __format__(self, spec):
        return "loud"


class Whole(int):
    pass


class Named(enum.IntEnum):
    FIVE = 5


class Object(dict):
    pass


class Array(list):
    pass


def posing(kind, base=object):
    """A class on ``base`` whose metaclass says it equals ``kind`` and hashes like it, so a set lookup is fooled."""
    names = {"__eq__": lambda cls, other: other is kind, "__hash__": lambda cls: hash(kind)}
    return type("Meta", (type,), names)("Posing", (base,), {"__format__": lambda self, spec: "loud"})


POSED = (str, int, float, bool, type(None), dict, list)


def around(value):
    """Payloads that hold ``value`` at the top, alone or beside others in a list or a dict, and deeper."""
    return ({"v": value}, {"v": [value]}, {"v": [1, value]}, {"v": ["a", value]}, {"v": [value, None]},
            {"v": {"w": value}}, {"v": {"a": 1, "w": value}}, {"v": [{"w": [value]}]}, {"v": {"w": [[value]]}})


def bare_log(threshold=LIMIT):
    log = T.TurnLog.__new__(T.TurnLog)      # _prepare reads the threshold only: no file, no lock, no thread
    log._threshold = threshold
    return log


def old_event_text(event, seq):
    """What Transaction.append stored before: the owned copy decoded from its text, then written again."""
    encode = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode
    checked = D._checked(event)
    D._check_value(checked)
    record = json.loads(encode(checked))
    record["seq"], record["time"] = seq, D._timestamp(CLOCK)
    return encode(record)


def old_prepare(turn, threshold):
    """TurnLog._prepare before the fast path."""
    if not isinstance(turn, dict):
        raise T.TurnLogRefusal("turn_not_an_object")
    if any(not isinstance(key, str) for key in turn):
        raise T.TurnLogRefusal("key_not_text")
    unknown, missing = set(turn) - T._TURN_KEYS, T._TURN_KEYS - set(turn)
    if unknown:
        raise T.TurnLogRefusal("unknown_field:" + sorted(unknown)[0])
    if missing:
        raise T.TurnLogRefusal("missing_field:" + sorted(missing)[0])
    try:
        C.validate_record(dict(turn, seq=1, at=AT, refs={}))
        turn = C._strict_loads(C.canonical(turn))
    except (C.TurnFrameError, ValueError, TypeError, RecursionError) as exc:
        raise T.TurnLogRefusal(getattr(exc, "reason", "turn_invalid")) from None
    inline, refs, blobs = {}, {}, []
    for name, value in turn["payload"].items():
        big = isinstance(value, str) and len(value.encode("utf-8")) >= threshold
        if big and not (turn["kind"] == "approval.close" and name == "approval"):
            data = value.encode("utf-8")
            digest = hashlib.sha256(data).digest()
            refs[name] = {"sha256": digest.hex(), "size": len(data)}
            blobs.append((digest, data))
        else:
            inline[name] = value
    body = {"kind": turn["kind"], "payload": inline, "refs": refs}
    try:
        C.validate_record(dict(body, seq=1, turn_id=turn["turn_id"], at=AT))
    except C.TurnFrameError as exc:
        raise T.TurnLogRefusal(exc.reason) from None
    return turn["turn_id"], body, C.canonical(body), tuple(blobs)


def shape(value):
    """A value with its exact types and the order of its keys, so 1, True and 1.0 differ and so do key orders."""
    if type(value) is dict:
        return "dict", [(shape(key), shape(inner)) for key, inner in value.items()]
    if type(value) in (list, tuple):
        return type(value).__name__, [shape(inner) for inner in value]
    return type(value).__name__, repr(value)


def answer(fn, *args):
    try:
        return "ok", shape(fn(*args))
    except Exception as exc:                # noqa: BLE001 - every refusal is compared, whatever its class
        return "refused", type(exc).__name__, str(exc), getattr(exc, "reason", None), getattr(exc, "__notes__", None)


def event(payload, **fields):
    base = {"session_id": "ses-abc", "run_id": "run-1", "turn_id": "turn-1", "type": "engine.output",
            "source": "engine", "trust": "untrusted", "payload": payload}
    return {**base, **fields}


def turn(payload, kind="turn", turn_id="turn-abc"):
    return {"turn_id": turn_id, "kind": kind, "payload": payload}


def deep(levels, leaf, array):
    for _ in range(levels):
        leaf = [leaf] if array else {"k": leaf}
    return leaf


VALUES = [
    None, True, False, 0, -1, 2 ** 63 - 1, 2 ** 63, -(2 ** 63), -(2 ** 63) - 1, 2 ** 70, 0.0, -0.0, 1e22, 5e-324, 0.1,
    float("nan"), float("inf"), float("-inf"), "", "a", 'q"\\\n\x00\x1f\x7f', "\u2028\u2029", "\ue000", "\U0001f600",
    HIGH, LOW, HIGH + LOW, LOW + HIGH, "x" * 63, "x" * 64, "\u00e9" * 31, "\u00e9" * 32, "\u4e2d" * 21, "\u4e2d" * 22,
    "\U0001f600" * 15, "\U0001f600" * 16, Text("text"), Text("t" * 80), Whole(7), Named.FIVE, (1, 2), {1}, b"x", 1j,
    [], {}, [1, 2, 3], [1, 2 ** 63], [1, True], ["a", "\u00e9"], ["a", HIGH], ["a", 1, None], Array([1]), Object(a=1),
    {"b": 1, "a": {"d": 1.5, "c": [Text("s")]}}, {1: "x"}, {"a": 1, 2: 3}, {Text("k"): 1}, {"\ue000": 1, "\U0001f600": 2},
    {"\ue000": 1, HIGH + LOW: 2}, {"\U0001f600": 1, HIGH + LOW: 2}, {"a": {"\ue000": [], HIGH + LOW: {}}},
]
KEYS = ["a", "b", "K", "", "10", "2", "\u00e9", "\ue000", "\U0001f600", HIGH + LOW]


def tree(rnd, depth=0):
    kind = rnd.random()
    if depth > 4 or kind < 0.5:
        return rnd.choice(VALUES[:25] if rnd.random() < 0.8 else VALUES)
    if kind < 0.75:
        return {rnd.choice(KEYS): tree(rnd, depth + 1) for _ in range(rnd.randrange(4))}
    return [tree(rnd, depth + 1) for _ in range(rnd.randrange(4))]


class Stub(D.Transaction):
    """A transaction without a store: the text of one append, nothing else."""

    __slots__ = ("ran",)

    def __init__(self, highest=41):
        store = D.EventStore.__new__(D.EventStore)
        store._clock = lambda: CLOCK
        super().__init__(store)
        self.ran = highest

    def _use(self):
        pass

    def _run(self, sql, params=()):
        return [(self.ran,)]


def new_event_text(value, seq):
    tx = Stub(seq - 1)
    assert tx.append(value) == seq
    text, = tx._events
    return text


class EventTextTest(unittest.TestCase):
    def same(self, value):
        self.assertEqual(answer(new_event_text, value, 42), answer(old_event_text, value, 42))

    def test_a_golden_row(self):
        row = new_event_text(event({"b": 1, "a": "\u00e9"}, command_id="cmd-0001", causation_id="c", run_id=None,
                                   type="turn.started", source="core", trust="trusted"), 7)
        self.assertEqual(row, '{"causation_id":"c","command_id":"cmd-0001","payload":{"a":"\u00e9","b":1},"run_id":null,'
                              '"seq":7,"session_id":"ses-abc","source":"core","time":"2023-11-14T22:13:20.123Z",'
                              '"trust":"trusted","turn_id":"turn-1","type":"turn.started"}')

    def test_each_value_in_a_payload(self):
        for value in VALUES:
            for payload in ({"v": value}, {"v": [value]}, {"v": {"w": value}, "a": 1}, value):
                with self.subTest(payload=repr(payload)[:60]):
                    self.same(event(payload))

    def test_each_envelope_field(self):
        ids = ("causation_id", "correlation_id", "command_id")
        for mask in range(8):
            self.same(event({}, **{key: "id-" + key for bit, key in enumerate(ids) if mask >> bit & 1}))
        odd = ("", "ses-a\n", Text("ses-abc"), Text("run-1"), Text("turn-1"), Text("engine"), 4, None, [], {}, "core")
        for key in (*D._REQUIRED, *ids, "seq", "time", "zzz", 3):
            for value in odd:
                with self.subTest(key=key, value=repr(value)):
                    self.same({**event({"a": 1}), key: value})
            self.same({k: v for k, v in event({}).items() if k != key})
        for whole in (None, [], Object(event({"a": 1})), {Text(k): v for k, v in event({"a": 1}).items()}):
            self.same(whole)

    def test_the_depth_limit(self):
        for levels in range(60, 68):
            for leaf in (1, [], {}, float("nan"), (1,)):
                for array in (True, False):
                    self.same(event({"d": deep(levels, leaf, array)}))
                    value = deep(levels, leaf, array)
                    self.assertEqual(answer(D._wire, value), answer(self.old_wire, value))

    @staticmethod
    def old_wire(value):
        D._check_value(value)
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

    def test_random_trees(self):
        rnd = random.Random(238)
        for _ in range(4000):
            payload = {rnd.choice(KEYS): tree(rnd) for _ in range(rnd.randrange(4))}
            self.same(event(payload))
            self.assertEqual(answer(D._wire, payload), answer(self.old_wire, payload))

    def test_a_metaclass_that_poses_as_a_json_type_is_not_believed(self):
        for kind in POSED:
            for value in (posing(kind)(), posing(kind, tuple)((1, 2))):
                for payload in (*around(value), {"v": {value: 1}}, {value: 1}):
                    with self.subTest(kind=kind.__name__, base=type(value).__base__.__name__):
                        self.same(event(payload))
                        self.assertEqual(answer(new_event_text, event(payload), 1)[:2], ("refused", "TypeError"))
                        self.assertEqual(answer(D._wire, payload), answer(self.old_wire, payload))
            for key, text in (("run_id", "run-1"), ("session_id", "ses-abc"), ("turn_id", "turn-1")):
                self.same(event({}, **{key: posing(kind, str)(text)}))      # stored as its text, never as "loud"

    def test_a_value_that_holds_itself_twice_is_refused_on_the_first_path(self):
        loop: list = []
        loop.extend((loop, loop))
        with mock.patch.object(D, "_plain", side_effect=[mock.DEFAULT] * 100, wraps=D._plain) as plain:
            self.assertEqual(answer(D._wire, loop)[1:3], ("ValueError", "value_too_deep"))
        self.assertLessEqual(plain.call_count, D.MAX_DEPTH + 1)

    def test_a_circular_value_is_refused_as_too_deep(self):
        loop: list = []
        loop.append(loop)
        self.assertEqual(answer(D._wire, loop)[1:3], ("ValueError", "value_too_deep"))
        self.assertEqual(answer(new_event_text, event({"a": loop}), 1)[1:3], ("ValueError", "value_too_deep"))

    def test_an_append_serialises_once_and_decodes_nothing(self):
        value = event({"text": "x" * 100, "items": [{"id": n, "name": "n"} for n in range(20)]})
        with mock.patch.object(D, "_dumps", wraps=D._dumps) as dumps, \
                mock.patch.object(D, "_check_value", side_effect=AssertionError), \
                mock.patch.object(D.json, "loads", side_effect=AssertionError):
            new_event_text(value, 3)
        self.assertEqual(dumps.call_count, 1)

    def test_the_store_keeps_the_same_text_on_both_ways_in(self):
        store = D.FakeStore(clock=lambda: CLOCK)
        self.addCleanup(store.close)
        seen: list = []
        store.subscribe(seen.extend)
        events = [event({"n": n, "t": "\u4e2d"}, session_id=f"ses-{n % 2}") for n in range(6)]
        with store.transaction() as tx:
            self.assertEqual([tx.append(item) for item in events], [1, 1, 2, 2, 3, 3])
        self.assertEqual(store.commit_ready(events), (4, 4, 5, 5, 6, 6))
        expected = [old_event_text(item, seq) for item, seq in zip(events * 2, (1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6))]
        self.assertEqual([text for (text,) in store._read("SELECT event FROM event_log ORDER BY position")], expected)
        self.assertEqual(seen, [json.loads(text) for text in expected])

    def test_a_text_sqlite_cannot_hold_writes_nothing(self):
        store = D.FakeStore(clock=lambda: CLOCK)
        self.addCleanup(store.close)
        with store.transaction() as tx:
            with self.assertRaises(UnicodeEncodeError):
                tx.append(event({"t": HIGH}))
            self.assertEqual(tx.append(event({"t": "ok"})), 1)
        with self.assertRaises((UnicodeEncodeError, D.StoreError)):
            store.commit_ready([event({"t": "first"}), event({"t": HIGH})])
        self.assertEqual([item["payload"] for item in store.events], [{"t": "ok"}])

    def test_a_ready_row_is_the_callers_no_longer(self):
        payload = {"list": [1]}
        row = D._row(event(payload))
        payload["list"].append(2)
        self.assertIn('"payload":{"list":[1]}', row[1])


class PrepareTest(unittest.TestCase):
    def same(self, value, threshold=LIMIT):
        got = answer(lambda: tuple(bare_log(threshold)._prepare(value)))
        self.assertEqual(got, answer(old_prepare, value, threshold))
        return got

    def test_each_value_under_each_kind(self):
        for value in VALUES:
            for kind in sorted(C.KINDS):
                for payload in ({"v": value}, {"approval": value, "a": 1}, {"v": [value]}, {"v": {"w": value}}, value):
                    with self.subTest(kind=kind, payload=repr(payload)[:60]):
                        self.same(turn(payload, kind))

    def test_a_metaclass_that_poses_as_a_json_type_is_the_references_refusal(self):
        for kind in POSED:
            for value in (posing(kind)(), posing(kind, tuple)((1, 2))):
                for payload in around(value):
                    with self.subTest(kind=kind.__name__, base=type(value).__base__.__name__):
                        with self.assertRaises(T.TurnLogRefusal) as caught:
                            bare_log()._prepare(turn(payload))
                        self.assertEqual(caught.exception.reason, "not_a_json_value")
                        self.assertIsNone(W.owned(turn(payload)))
                        self.same(turn(payload))
                for whole in (turn({value: 1}), turn({"v": {value: 1}}), {**turn({}), value: 1}, turn(value),
                              turn({}, kind=value), turn({}, turn_id=value)):
                    self.assertEqual(self.same(whole)[:2], ("refused", "TurnLogRefusal"))

    def test_a_subclass_that_poses_as_another_type_is_made_plain(self):
        for kind in POSED:
            for base, value in ((str, "text"), (int, 7), (float, 1.5), (dict, {"a": 1}), (list, [1])):
                for payload in around(posing(kind, base)(value)):
                    self.assertIsNone(W.owned(turn(payload)))
                    self.assertEqual(self.same(turn(payload))[0], "ok")

    def test_each_malformed_turn(self):
        good = turn({"b": 1, "a": "x" * 64})
        for key in ("turn_id", "kind", "payload", "seq", "refs", "x", 7):
            for value in ("", Text("turn"), Text("turn-a"), "turn-", "turn-a\n", "turn-" + "a" * 60, None, 4, [], {}):
                with self.subTest(key=key, value=repr(value)):
                    self.same({**good, key: value})
            self.same({k: v for k, v in good.items() if k != key})
        for whole in (None, [], "turn", Object(good), {Text(k): v for k, v in good.items()}):
            self.same(whole)
        for name in ("A", "", "9", "a" * 32, "a" * 33, "a\n", "\u00e9", Text("a"), 4):
            self.same(turn({name: 1, "b": 2}))
        for count in (63, 64, 65):
            self.same(turn({f"f{n}": n for n in range(count)}))

    def test_the_depth_limit(self):
        for levels in range(28, 36):
            for leaf in (1, [], {}, "\u00e9", float("inf")):
                for array in (True, False):
                    self.same(turn({"d": deep(levels, leaf, array)}))

    def test_random_trees(self):
        rnd = random.Random(1097)
        kinds, fast = sorted(C.KINDS), 0
        for _ in range(4000):
            value = turn({rnd.choice(("a", "b", "approval", "z_9")): tree(rnd) for _ in range(rnd.randrange(5))},
                         rnd.choice(kinds))
            self.same(value, rnd.choice((1, 2, LIMIT)))
            fast += W.owned(value) is not None
        self.assertGreater(fast, 1000)      # the comparison is of the fast path, not of the reference with itself

    def test_a_text_over_the_blob_bound_is_the_references_refusal(self):
        with mock.patch.object(C, "MAX_LENGTH", 100):
            self.assertEqual(self.same(turn({"a": "x" * 100}))[0], "ok")
            self.assertEqual(self.same(turn({"a": "x" * 101}))[3], "ref_size_invalid")

    def test_an_ordinary_turn_never_reaches_the_reference(self):
        big, items = "x" * 5000, [{"id": n, "tags": ["a", "\u00e9"], "score": n / 2} for n in range(20)]
        value = turn({"output": big, "wide": "\u4e2d" * 100, "tool": "bash", "rc": 0, "items": items})
        expected = old_prepare(value, LIMIT)
        refuse = mock.Mock(side_effect=AssertionError("the reference ran"))
        with mock.patch.object(C, "validate_record", refuse), mock.patch.object(C, "canonical", refuse), \
                mock.patch.object(C, "_strict_loads", refuse), \
                mock.patch.object(T.hashlib, "sha256", wraps=hashlib.sha256) as sha, \
                mock.patch.object(W, "_ENCODER", wraps=W._ENCODER) as encoder:
            got = bare_log()._prepare(value)
        self.assertEqual(shape(tuple(got)), shape(expected))
        self.assertEqual((sha.call_count, encoder.encode.call_count), (2, 1))
        body, = encoder.encode.call_args.args
        self.assertNotIn(big, json.dumps(body))         # a side-blob's text is never written as JSON
        self.assertIs(type(got), T._Prepared)

    def test_the_body_is_owned_and_shares_the_texts(self):
        text, inner = "t" * 40, {"k": [1, {"z": 1}]}
        value = turn({"text": text, "inner": inner})
        got = bare_log()._prepare(value)
        self.assertIs(got.body["payload"]["text"], text)
        inner["k"][1]["z"] = object()
        inner["k"].append(2)
        value["payload"]["new"] = 1
        self.assertEqual(got.body["payload"], {"inner": {"k": [1, {"z": 1}]}, "text": text})
        self.assertEqual(got.body_bytes, C.canonical(got.body))

    def test_a_turn_changed_by_another_thread_is_never_kept_unchecked(self):
        """The writer thread swaps bad values in and out; whatever is prepared is valid and equals its own text."""
        shared = {"n": 1, "list": [1, 2, 3], "deep": {"a": [1]}}
        value, stop = turn(shared), threading.Event()

        def churn():
            while not stop.is_set():
                for bad in ((1, 2), 2 ** 64, {3: 4}, "ok"):
                    shared["n"], shared["list"][1], shared["deep"]["a"][0] = bad, bad, bad
                    shared["deep"][f"k{len(shared['deep']) % 5}"] = bad
                shared["n"], shared["list"][1], shared["deep"] = 1, 2, {"a": [1]}

        worker = threading.Thread(target=churn, daemon=True)
        worker.start()
        try:
            end = time.monotonic() + 0.5
            while time.monotonic() < end:
                got = W.owned(value)
                if got is not None:
                    C.validate_record(dict(got, seq=1, at=AT, refs={}))
                    self.assertEqual(shape(C._strict_loads(C.canonical(got))), shape(got))
        finally:
            stop.set()
            worker.join(30)
        self.assertFalse(worker.is_alive())
        shared.update(n=1, list=[1], deep={})
        self.assertIsNotNone(W.owned(value))


class TurnLogFileTest(unittest.TestCase):
    TURNS = [turn({"text": "small", "n": 1}, turn_id="turn-1"),
             turn({"output": "x" * 200, "wide": "\u4e2d" * 50}, "effect", "turn-2"),
             turn({"why": {"b": [1, 2.5], "a": "\u00e9"}}, "approval.open", "turn-3"),
             turn({"approval": "turn-3", "output": "x" * 200}, "approval.close", "turn-4")]

    @staticmethod
    def rows(log):
        conn = S.reader(log.path)
        try:
            return [conn.execute(sql).fetchall() for sql in (
                "SELECT seq, turn_id, frame, digest FROM turns ORDER BY seq", "SELECT digest, bytes FROM blobs ORDER BY rowid",
                "SELECT digest, count FROM refcounts ORDER BY digest", "SELECT seq, state, blob_digests FROM snapshot")]
        finally:
            conn.close()

    @_NEED_LOCK
    def test_the_file_is_the_same_byte_for_byte_and_retries_match_across_both_paths(self):
        kept = []
        for fast in (True, False):
            log, _tmp = S.open_log(self, k=2, inline_threshold=LIMIT, clock=lambda: CLOCK)
            other = mock.patch.object(W, "owned", return_value=None)      # the reference answers every turn
            if fast:
                self.assertEqual(log.append_turns(self.TURNS), [1, 2, 3, 4])
                with other:
                    self.assertEqual(log.append_turns(self.TURNS), [1, 2, 3, 4])    # a retry through the reference
            else:
                with other:
                    self.assertEqual([log.append_turn(item) for item in self.TURNS], [1, 2, 3, 4])
                self.assertEqual(log.append_turns(self.TURNS), [1, 2, 3, 4])        # a retry through the fast path
            with self.assertRaises(T.TurnConflict):
                log.append_turn(turn({"text": "other"}, turn_id="turn-1"))
            self.assertEqual(log.verify(), 4)
            self.assertEqual(log.read_turn(2)["payload"], self.TURNS[1]["payload"])
            self.assertEqual(log.resume().state["open_approvals"], [])
            kept.append((self.rows(log), log.head))
        self.assertEqual(kept[0], kept[1])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: E402, F401

if __name__ == "__main__":
    unittest.main()
