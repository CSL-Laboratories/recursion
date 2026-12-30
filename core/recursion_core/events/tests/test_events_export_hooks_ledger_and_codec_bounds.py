"""Bounds of the compliance export, the turn-log hooks, the Plane B ledger and the TBW1 frame codec.

No test needs ``cryptography`` or a file lock: signatures and log handles are stand-ins where one is needed."""

from __future__ import annotations

import base64
from collections.abc import Mapping
import gc
import hashlib
import json
from pathlib import Path
import tempfile
import tracemalloc
import unittest
from unittest import mock

from recursion_core.events import compliance_export as export
from recursion_core.events import hooks
from recursion_core.events import plane_b_ledger as ledger
from recursion_core.events import turn_codec as codec
from recursion_core.events import turnlog
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.canonical import canonical


def record(**changes) -> dict:
    return {"seq": 1, "turn_id": "turn-a", "kind": "turn", "at": "2026-01-01T00:00:00.000Z",
            "payload": {}, "refs": {}, **changes}


class YesInt(int):
    """An int in every range, and equal to every number."""

    def __le__(self, other):
        return True

    __ge__ = __eq__ = __le__
    __hash__ = int.__hash__


class QuietNaN(float):
    def __ne__(self, other):
        return False

    def __eq__(self, other):
        return False

    __hash__ = float.__hash__


class YesText(str):
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    __hash__ = str.__hash__


class CodecBounds(unittest.TestCase):
    def refused(self, reason, call, *args, **kwargs):
        with self.assertRaises(codec.TurnFrameError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)

    def test_plain_records_still_round_trip(self):
        plain = record(payload={"text": "a\x00\u20ac\ud800", "deep": [{"a": [1, 2.5, None, True]}], "low": -2 ** 63})
        for number in (codec.CODEC_ZLIB, codec.CODEC_LZ4):
            frame = codec.encode_frame(plain, codec.GENESIS, number)
            for view in (frame, bytearray(frame), memoryview(frame)):
                self.assertEqual(codec.decode_frame(view, codec.GENESIS), plain)

    def test_a_spoofed_number_is_not_written(self):
        # The reflected comparison of a subclass runs first, so the range test of validate_record passes.
        class Huge(int):
            def __ge__(self, other):
                return True

            __le__ = __ge__

        self.refused("int_out_of_range", codec.encode_frame, record(payload={"n": Huge(10 ** 40)}), codec.GENESIS)
        self.refused("not_a_json_value", codec.encode_frame, record(payload={"n": QuietNaN("nan")}), codec.GENESIS)

    def test_the_written_seq_decides_the_genesis_rule(self):
        self.refused("genesis_mismatch", codec.encode_frame, record(seq=YesInt(5)), codec.GENESIS)

    def test_a_pair_that_joins_into_a_second_key_is_refused_before_it_is_kept(self):
        keys = {chr(0xD83D) + chr(0xDE00): 1, chr(0x1F600): 2}
        self.refused("duplicate_key", codec.encode_frame, record(payload={"v": keys}), codec.GENESIS)

    def test_codec_and_predecessor_are_exact(self):
        class Wide(bytes):
            def __len__(self):
                return 32

        for number in (1.0, True, 2.0, None):
            with self.subTest(codec=number):
                self.refused("codec_unknown", codec.encode_frame, record(), codec.GENESIS, number)
        self.refused("prev_digest_invalid", codec.encode_frame, record(seq=2), Wide(b"x"))

    def test_the_decoded_bytes_are_the_digested_bytes(self):
        good = codec.encode_frame(record(), codec.GENESIS)

        class Two(bytes):
            def __bytes__(self):
                return good

        bad = Two(b"other bytes")
        self.assertNotEqual(codec.frame_digest(bad), codec.frame_digest(good))
        self.refused("frame_truncated", codec.decode_frame, bad, codec.GENESIS)
        view = memoryview(good)
        view.release()
        self.refused("frame_not_bytes", codec.decode_frame, view, codec.GENESIS)

    def test_a_spoofed_expected_digest_does_not_match(self):
        class Any(bytes):
            def __ne__(self, other):
                return False

        frame = codec.encode_frame(record(seq=2), b"\x01" * 32)
        self.refused("predecessor_mismatch", codec.decode_frame, frame, Any(b"\x02" * 32))

    def test_shared_containers_are_charged_for_each_time_they_are_written(self):
        graph: list = []
        for _ in range(14):
            graph = [graph, graph]          # 14 lists, 2 ** 15 written values
        texts = ["x" * 1000] * 9
        for name, value in (("graph", graph), ("texts", texts), ("keys", [{"k" * 1000: 1}] * 9)):
            with self.subTest(name), mock.patch.object(codec, "MAX_LENGTH", 8192):
                self.refused("frame_too_large", codec.validate_record, record(payload={"v": value}))
        codec.validate_record(record(payload={"v": graph}))
        with mock.patch.object(codec, "MAX_LENGTH", 8192):      # a field's own text may leave the frame
            codec.validate_record(record(payload={"v": "x" * 9000}))

    def test_a_container_is_charged_for_what_it_yields(self):
        visited = []

        def many(item):
            for _ in range(50_000):
                visited.append(1)
                yield item

        class List(list):
            def __iter__(self):
                return many(None)

        class Dict(dict):
            def items(self):
                return many(("", 7))

        with mock.patch.object(codec, "MAX_LENGTH", 8192):
            for value in (List(), Dict(), [List()], {"a": Dict()}):
                visited.clear()
                with self.subTest(value=type(value).__name__):
                    self.refused("frame_too_large", codec.encode_frame, record(payload={"v": value}), codec.GENESIS)
                    self.assertLessEqual(len(visited), 8192)
            codec.validate_record(record(payload={"v": [None] * 8191}))
            self.refused("frame_too_large", codec.validate_record, record(payload={"v": [None] * 8192}))


class Handle:
    def __init__(self):
        self.closed = 0

    def close(self):
        self.closed += 1


class Equal:
    """Hooks that compare equal to each other."""

    def __eq__(self, other):
        return isinstance(other, Equal)

    def __hash__(self):
        return 1


class HooksBounds(unittest.TestCase):
    def setUp(self):
        self.dir = self.enterContext(tempfile.TemporaryDirectory())

    def test_a_turn_log_never_opens_as_another_file(self):
        class Text(str):
            pass

        names = ("NUL", "con", "Aux.tbw1", "com1.sqlite3", "LPT9", "flight.", "events.sqlite3", "EVENTS.SQLITE3",
                 "events.sqlite3.lock", "events.sqlite3-wal", "a.sqlite3-shm", "a-journal", "a.lock", Text("a.db"))
        with mock.patch.object(turnlog, "TurnLog") as opened:
            for name in names:
                with self.subTest(name=name), self.assertRaises(turnlog.TurnLogRefusal) as caught:
                    hooks.open_turnlog(self.dir, filename=name)
                self.assertEqual(caught.exception.reason, "turnlog_name_invalid")
            opened.assert_not_called()
            for name in (hooks.TURNLOG_FILE, "console.db", "com10.db", "nul-1.db", "my.events.sqlite3", "turnlog.db"):
                hooks.open_turnlog(self.dir, filename=name)
            self.assertEqual(opened.call_count, 6)

    def test_equal_hooks_do_not_share_or_close_each_others_log(self):
        one, two = Equal(), Equal()
        with mock.patch.object(hooks, "open_turnlog", side_effect=lambda *a, **k: Handle()):
            first = hooks.bind_turnlog(one, self.dir)
            self.assertIsNone(hooks.turnlog_of(two))
            second = hooks.bind_turnlog(two, self.dir)
            self.assertIsNot(first, second)
            self.assertIs(hooks.bind_turnlog(one, self.dir), first)
            hooks.unbind_turnlog(two)
            self.assertEqual((first.closed, second.closed), (0, 1))
            self.assertIs(hooks.turnlog_of(one), first)
            third = hooks.bind_turnlog(one, self.dir, filename="other.db", replace=True)
            self.assertEqual((first.closed, third.closed), (1, 0))
            self.assertIs(hooks.turnlog_of(one), third)
            before = len(hooks._TURNLOGS)
            del one
            gc.collect()
            self.assertEqual((len(hooks._TURNLOGS), third.closed), (before - 1, 1))


class LedgerBounds(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.keys = {"agent:a": "KA", "host:b": "KB"}
        self.enterContext(mock.patch.object(signing, "key_id", side_effect=lambda key: key))
        # The signature b"KA" is valid for the key "KA" alone.
        self.enterContext(mock.patch.object(signing, "verify", side_effect=lambda key, sig, _: key.encode().hex() == sig))

    def envelope(self, names=("agent:a", "host:b")):
        return {"payloadType": ledger.IN_TOTO_PAYLOAD_TYPE, "payload": ledger._b64(b"{}"),
                "signatures": [{"keyid": n, "sig": ledger._b64(self.keys[n].encode())} for n in names]}

    def refused(self, code, call, *args):
        with self.assertRaises(ledger.PlaneBError) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_a_prefix_is_bytes(self):
        ledger.verify_prefix_continuity(b"ab", b"abc")
        for parent, current in (((b"zz", b""), b"abc"), (None, b"abc"), (b"a", memoryview(b"abc")), (b"a", "abc")):
            with self.subTest(parent=parent):
                self.refused(ledger.E_PLANE_B_TRUNCATED, ledger.verify_prefix_continuity, parent, current)

    def test_one_key_cannot_vote_twice_through_a_changing_signature(self):
        class Changing(Mapping):
            """``host:b`` when the two names are compared, ``agent:a`` when the signature is checked."""

            def __init__(self):
                self.reads = 0

            def __getitem__(self, key):
                if key == "sig":
                    return ledger._b64(b"KA")
                self.reads += 1
                return "host:b" if self.reads <= 2 else "agent:a"

            def __iter__(self):
                return iter(("keyid", "sig"))

            def __len__(self):
                return 2

        self.assertEqual(ledger.verify_dsse_threshold(self.envelope(), self.keys), ("agent:a", "host:b", b"{}"))
        forged = self.envelope()
        forged["signatures"][1] = Changing()
        self.refused(ledger.E_PLANE_B_THRESHOLD, ledger.verify_dsse_threshold, forged, self.keys)

    def test_a_spoofed_payload_type_is_refused(self):
        envelope = dict(self.envelope(), payloadType=YesText("text/plain"))
        self.refused(ledger.E_PLANE_B_THRESHOLD, ledger.verify_dsse_threshold, envelope, self.keys)

    def test_a_deep_envelope_is_a_typed_refusal(self):
        deep: list = []
        for _ in range(200_000):
            deep = [deep]
        with ledger.PlaneBLedger(self.root, self.keys) as log:
            self.refused(ledger.E_PLANE_B_THRESHOLD, log.append_entry, dict(self.envelope(), payload=deep))
            self.assertEqual(log.append_entry(self.envelope()).seq, 1)
        while deep:                 # taken apart in a loop, not by one recursive deallocation
            deep = deep.pop()

    def test_a_timestamp_that_only_equals_the_index_is_damage(self):
        for text in (b"true", b"1.0"):
            with self.subTest(text=text), ledger.PlaneBLedger(self.root / text.decode(), self.keys) as log:
                log.append_entry(self.envelope(), created_ms=1)
                self.assertEqual(log.verify_ledger().entry_count, 1)
                line = log.log_path.read_bytes().replace(b'"created_ms":1,', b'"created_ms":' + text + b",")
                log.log_path.write_bytes(line)
                with log._conn as conn:
                    conn.execute("DROP TRIGGER pb_entry_no_upd")
                    conn.execute("UPDATE pb_entry SET entry_sha256 = ?", (hashlib.sha256(line).digest(),))
                self.refused(ledger.E_PLANE_B_TRUNCATED, log.verify_ledger)

    def test_an_endless_line_is_not_read_into_memory(self):
        with ledger.PlaneBLedger(self.root, self.keys) as log:
            with log.log_path.open("wb") as stream:
                stream.truncate(32 << 20)
            tracemalloc.start()
            try:
                self.refused(ledger.E_PLANE_B_TRUNCATED, log.verify_ledger)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            self.assertLess(peak, 4 << 20)

    def test_the_largest_envelope_still_reads_back(self):
        envelope = self.envelope()
        room = 262144 - len(ledger._encode(dict(envelope, payload="")))
        envelope["payload"] = ledger._b64(b"x" * (room // 4 * 3))
        with ledger.PlaneBLedger(self.root, self.keys) as log:
            log.append_entry(envelope, created_ms=-(1 << 63))
            self.assertEqual(log.verify_ledger().entry_count, 1)


class ExportBounds(unittest.TestCase):
    def setUp(self):
        self.out = Path(self.enterContext(tempfile.TemporaryDirectory()))
        # Unsigned evidence on every interpreter, whether or not it has a signing backend.
        self.enterContext(mock.patch.object(signing, "backend_available", return_value=False))

    def refused(self, code, call, *args, **kwargs):
        with self.assertRaises(export.ComplianceExportError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_one_event_or_one_text_is_not_a_sequence_of_events(self):
        for events in ({"kind": "stop", "seq": 1}, "stop", b"stop", bytearray(b"stop"), memoryview(b"stop")):
            for call in (export.export_bundle, hooks.export_compliance_bundle):
                with self.subTest(events=events, call=call.__name__):
                    self.refused(export.E_COMPLIANCE_SEAL_MISMATCH, call, "run", self.out, events=events)
            self.refused(export.E_COMPLIANCE_SEAL_MISMATCH, hooks.export_compliance_bundle, "run", self.out, ledger=events)
        folder = hooks.export_compliance_bundle("run", self.out, events=iter([{"kind": "stop"}]))
        self.assertEqual(export.verify_bundle(folder, allow_unsigned=True)["line_count"], 1)

    def test_a_limit_or_clock_that_is_not_a_number_does_not_pass(self):
        folder = export.export_bundle("slow", self.out, events=[{"a": 1}])

        def verify(end, **limit):
            return export.verify_bundle(folder, allow_unsigned=True, clock=iter((0.0, end)).__next__, **limit)

        self.assertTrue(verify(0.1)["ok"])
        self.assertTrue(verify(1e9, max_ms_per_10k=float("inf"))["ok"])
        self.refused(export.E_COMPLIANCE_VERIFY_SLOW, verify, 1e9, max_ms_per_10k=float("nan"))
        self.refused(export.E_COMPLIANCE_VERIFY_SLOW, verify, float("nan"))

    def test_a_ci_statement_has_one_reading(self):
        registry = {"agent:ci": "12" * 32, "host:build": "34" * 32}
        root = export._make_root(registry)
        options = dict(signers=list(registry), key_registry=registry, trusted_root=root)
        good = json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "a"}],
                           "predicateType": "urn:ci", "predicate": {"ok": True}}).encode("ascii")

        def publish(run_id, body):
            signatures = [{"keyid": name, "sig": base64.b64encode(bytes(64)).decode()} for name in registry]
            envelope = {"payloadType": "application/vnd.in-toto+json", "signatures": signatures,
                        "payload": base64.b64encode(body).decode()}
            bundle = export._provenance(envelope, hashlib.sha256(canonical(root)).hexdigest(), registry)
            return export.export_bundle(run_id, self.out, provenance_bundle=bundle, **options)

        self.assertTrue(publish("good", good).is_dir())
        bad = {"twice": good[:-1] + b', "predicate": {"ok": false}}', "nested": good.replace(b"true", b'true, "ok": 1'),
               "nan": good.replace(b"true", b"NaN"), "subject": good.replace(b'[{"name": "a"}]', b'"a"'),
               "type": good.replace(b'"urn:ci"', b"7")}
        for run_id, body in bad.items():
            with self.subTest(run_id):
                self.assertNotEqual(body, good)
                self.refused(export.E_COMPLIANCE_SEAL_MISMATCH, publish, run_id, body)


if __name__ == "__main__":
    unittest.main()
