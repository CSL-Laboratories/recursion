"""Offline contracts for the control stream, TBW1 event bytes and cold flight replay."""

from __future__ import annotations

import hashlib
import json
import random
import sqlite3
import struct
import sys
import tempfile
import threading
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "core") not in sys.path:
    sys.path.insert(0, str(ROOT / "core"))

from recursion_core.control.hooks import ServiceContext
from recursion_core.control_transport import framing
from recursion_core.control_transport.errors import FrameError
from recursion_core.events import db, turn_codec, turnlog
from recursion_core.events.hooks import TURNLOG_FILE, encode_flight_frame
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import replay
from recursion_core.workspace._durable_io import DurableIOError
from recursion_core.workspace.flight_recorder import (
    CausalFlightRecorder, export_zdr_bundle, load_bundle_from_turnlog,
)
from recursion_core.workspace.hooks import WorkspaceFlightService

SEED = 0xC051238
TEXT = 'e\u0301 \u00e9 \u6771\U0001f680\n"\\\x00'


def payload(rng):
    """Keep all scalar families present even when a generated subtree is empty."""
    def tree(depth):
        if not depth or rng.randrange(4) == 0:
            return rng.choice([None, True, False, rng.randrange(-2**63, 2**63), TEXT, ""])
        items = [tree(depth - 1) for _ in range(rng.randrange(4))]
        if rng.randrange(2):
            return items
        return {f"\u03b1{i}": v for i, v in enumerate(items)}

    return {"z": [TEXT, None, True, False, -2**63, 2**63 - 1],
            "a": {"\U0001f680": tree(5), "\ue000": tree(4), "id": rng.getrandbits(48)}}


def reverse_keys(obj):
    if isinstance(obj, dict):
        return {k: reverse_keys(obj[k]) for k in reversed(obj)}
    if isinstance(obj, list):
        return [reverse_keys(v) for v in obj]
    return obj


def prefixed(body):
    return len(body).to_bytes(4, "big") + body


class Stream:
    """Socket-shaped byte source. Each recv stops at the next split or caller limit."""

    def __init__(self, data, width, *, allow_eof=True):
        self.data = data
        self.pos = self.end = 0
        self.width = width
        self.allow_eof = allow_eof
        self.rng = random.Random(SEED)

    def recv(self, size):
        if size <= 0:
            raise AssertionError("invalid recv size")
        if self.pos == len(self.data) and not self.allow_eof:
            raise AssertionError("oversized header must fail before a body read")
        if self.pos == self.end:
            self.end += self.width or self.rng.randint(1, 97)
        start = self.pos
        self.pos = min(start + size, self.end, len(self.data))
        return self.data[start:self.pos]


def reader(stream, buffered):
    if buffered:
        buf = bytearray()
        return lambda: framing.read_frame_buffered(stream, buf)
    return lambda: framing.read_frame(stream)


class ControlFrames(unittest.TestCase):
    def test_seeded_stream_framing_and_clean_eof(self):
        rng = random.Random(SEED)
        messages = [{}] + [{"id": i, "params": payload(rng)} for i in range(32)]
        wire = b"".join(map(framing.encode_frame, messages))
        expected = [json.dumps(m, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    for m in messages]
        self.assertEqual(wire, b"".join(map(prefixed, expected)))
        for width in (1, 3, 17, 127, None, len(wire)):
            for buffered in (False, True):
                with self.subTest(width=width, buffered=buffered):
                    stream = Stream(wire, width)
                    read = reader(stream, buffered)
                    for i, message in enumerate(messages):
                        self.assertEqual(read(), message)
                        if buffered and width == len(wire) and i == 0:
                            self.assertEqual(stream.pos, len(wire))
                    self.assertIsNone(read())
                    self.assertEqual(stream.pos, len(wire))

    def test_schema_limit_counts_utf8_body_bytes(self):
        path = ROOT / "schemas/control/v2/causal-ring.v2.json"
        limit = json.loads(path.read_bytes())["properties"]["max_frame_bytes"]["const"]
        self.assertEqual(limit, 1 << 20)
        self.assertEqual(framing.MAX_FRAME_BYTES, limit)
        text = "\u00e9" * ((limit - len(b'{"x":""}')) // 2)
        body = b'{"x":"' + text.encode("utf-8") + b'"}'
        self.assertEqual(len(body), limit)
        self.assertEqual(framing.encode_frame({"x": text}), prefixed(body))
        with self.assertRaisesRegex(FrameError, "^frame_too_large$"):
            framing.encode_frame({"x": text + "!"})
        for buffered in (False, True):
            read = reader(Stream(prefixed(body), 4093), buffered)
            self.assertEqual(read(), {"x": text})
            self.assertIsNone(read())
            header = (limit + 1).to_bytes(4, "big")
            for width in (1, 4):
                with self.assertRaisesRegex(FrameError, "^frame_too_large$"):
                    reader(Stream(header, width, allow_eof=False), buffered)()

    def test_every_partial_prefix_is_truncated_even_after_a_complete_frame(self):
        frame = framing.encode_frame({"text": TEXT})
        for cut in range(1, len(frame)):
            for buffered in (False, True):
                with self.subTest(cut=cut, buffered=buffered):
                    read = reader(Stream(prefixed(b"{}") + frame[:cut], 97), buffered)
                    self.assertEqual(read(), {})
                    with self.assertRaisesRegex(FrameError, "^frame_truncated$"):
                        read()

    def test_bad_lengths_and_strict_json(self):
        invalid = (b"", b'{"x":"\xff"}', b'{"x":"\xc0\x80"}', b"{", b"{}{}", b'{"x":}',
                   b'{"x":[NaN]}', b'{"x":Infinity}', b'{"x":-1e999}', br'{"x":"\ud800"}',
                   br'{"x":{"a":0,"\u0061":1}}')
        cases = [(prefixed(b), "frame_not_json") for b in invalid]
        cases += [(prefixed(b), "frame_not_object") for b in (b"null", b"[]", b"1")]
        cases += [(b"\xff" * 4, "frame_too_large"), (b"\x02\x00\x00\x00{}", "frame_too_large")]
        for data, reason in cases:
            for buffered in (False, True):
                for width in (1, len(data)):
                    with self.subTest(data=data, buffered=buffered, width=width):
                        with self.assertRaisesRegex(FrameError, f"^{reason}$"):
                            reader(Stream(data, width), buffered)()

    def test_surrogate_pair_and_literal_escape_are_distinct(self):
        body = br'{"pair":"\ud83d\ude80","literal":"\\ud800"}'
        self.assertEqual(framing.decode_body(body), {"pair": "\U0001f680", "literal": r"\ud800"})


def turn(seq, data):
    return {"seq": seq, "turn_id": f"turn-{seq}", "kind": "turn",
            "at": "2024-02-29T12:34:56.123Z", "payload": data, "refs": {}}


def raw_frame(data):
    """Build a valid TBW1 container around deliberately noncanonical event bytes."""
    header = struct.pack("<4sBII32s", b"TBW1", 1, len(data), zlib.crc32(data), bytes(32))
    return header + zlib.compress(data)


class EventWire(unittest.TestCase):
    def test_known_unicode_order_and_escapes(self):
        obj = {"z": {"\U0001f680": True, "\ue000": None}, "a": ["\u00e9\n", -1, False]}
        self.assertEqual(db._wire(obj), '{"a":["\u00e9\\n",-1,false],"z":{"\ue000":null,"\U0001f680":true}}')
        self.assertEqual(turn_codec.canonical(obj),
                         br'{"a":["\u00e9\n",-1,false],"z":{"\ue000":null,"\ud83d\ude80":true}}')

    def test_seeded_canonical_round_trips_and_digest_chain(self):
        rng = random.Random(SEED)
        codecs = (turn_codec.CODEC_LZ4, turn_codec.CODEC_ZLIB)
        frames = {codec: [] for codec in codecs}
        records = []
        for seq in range(1, 49):
            with self.subTest(seq=seq):
                data = payload(rng)
                stored = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                self.assertEqual(db._wire(data), stored)
                self.assertEqual(db._wire(reverse_keys(data)), stored)
                self.assertEqual(json.loads(stored), data)
                record = turn(seq, data)
                expected = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")
                self.assertEqual(turn_codec.canonical(record), expected)
                for codec in codecs:
                    chain = frames[codec]
                    prev = hashlib.sha256(chain[-1]).digest() if chain else bytes(32)
                    frame, digest = encode_flight_frame(record, prev, codec=codec)
                    self.assertEqual(frame, turn_codec.encode_frame(reverse_keys(record), prev, codec))
                    self.assertEqual(frame[:45], struct.pack("<4sBII32s", b"TBW1", codec,
                                                            len(expected), zlib.crc32(expected), prev))
                    self.assertEqual(digest, hashlib.sha256(frame).digest())
                    self.assertEqual(turn_codec.frame_digest(frame), digest)
                    decoded = turn_codec.decode_frame(frame, prev)
                    self.assertEqual(decoded, record)
                    self.assertEqual(turn_codec.canonical(decoded), expected)
                    self.assertEqual(turn_codec.encode_frame(decoded, prev, codec), frame)
                    chain.append(frame)
                records.append(record)
        for chain in frames.values():
            self.assertEqual(replay.verify_tbw1_chain(chain), records)

    def test_nested_nonfinite_and_non_json_values_are_refused(self):
        for bad in (float("nan"), float("inf"), -float("inf"), b"bytes", (), {1}, object(), {1: "x"}):
            with self.subTest(bad=bad):
                data = {"x": [{"nested": bad}]}
                reason = "not_a_json_value"
                if isinstance(bad, float):
                    reason = "float_not_finite"
                    with self.assertRaises(ValueError):
                        turn_codec.canonical(data)
                elif isinstance(bad, dict):
                    reason = "key_not_text"
                with self.assertRaises(ValueError if isinstance(bad, float) else TypeError):
                    db._wire(data)
                with self.assertRaisesRegex(turn_codec.TurnFrameError, f"^{reason}$"):
                    turn_codec.encode_frame(turn(1, data), bytes(32))

    def test_turn_integer_bounds_and_bool_sequence(self):
        for bad in (2**63, -(2**63) - 1):
            with self.assertRaisesRegex(turn_codec.TurnFrameError, "^int_out_of_range$"):
                turn_codec.encode_frame(turn(1, {"n": bad}), bytes(32))
        with self.assertRaisesRegex(turn_codec.TurnFrameError, "^seq_not_an_int$"):
            turn_codec.encode_frame(turn(True, {}), bytes(32))

    def test_decoder_validates_json_even_with_correct_length_and_crc(self):
        record = turn(1, {"x": 1})
        data = turn_codec.canonical(record)
        self.assertEqual(turn_codec.decode_frame(raw_frame(data), bytes(32)), record)
        for replacement, reason in (
            (b'"x":NaN', "json_constant_refused"),
            (b'"x":Infinity', "json_constant_refused"),
            (b'"x":-Infinity', "json_constant_refused"),
            (b'"x":1e999', "float_not_finite"),
            (b'"x":1,"x":2', "duplicate_key"),
            (b'"x": 1', "not_canonical"),
            (b'"z":0,"x":1', "not_canonical"),
        ):
            with self.subTest(replacement=replacement):
                changed = data.replace(b'"x":1', replacement)
                with self.assertRaisesRegex(turn_codec.TurnFrameError, f"^{reason}$"):
                    turn_codec.decode_frame(raw_frame(changed), bytes(32))


@contextmanager
def flight_service(state):
    service = WorkspaceFlightService()
    context = ServiceContext(state_dir=state)
    try:
        service.start(context)
        yield service
    finally:
        service.stop(context)


CONFIG = "/app/config.json"
CACHE = "/app/index.bin"


def config(shard, replicas):
    return f'{{"shard":{shard},"name":"\u6771","replicas":{replicas}}}\n'


def update(shard, replicas):
    return {"tool": "vfs.write", "path": CONFIG, "args": {"content_utf8": config(shard, replicas)}}


def record_request(shard):
    return {
        "run_id": "resize",
        "base_files": {CONFIG: config(shard, 1), CACHE: {"b64": "AP8="}, "/untouched": "outside"},
        "ambient": {"permissions": ["vfs.read", "vfs.write"], "target_constraints": {"region": "east"}},
        "failed": True,
        "steps": [
            {"tool": "vfs.ls", "path": "/app"},
            {"tool": "vfs.cat", "path": CONFIG},
            {"tool": "vfs.cat", "path": CACHE},
            update(shard, 2),
            {"tool": "vfs.delete", "path": CACHE},
            {"tool": "vfs.cat", "path": CONFIG},
            {"tool": "vfs.ls", "path": "/app"},
            {"tool": "deploy.check", "span_id": "check", "parent_span_id": "span-root",
             "args": {"shard": shard, "checks": ["capacity", "cache"]},
             "output": f"underprovisioned shard {shard} \u26a0\n" + "capacity below target\n" * 200,
             "exit_code": 2},
        ],
        "rubric": {"checks": [
            {"check_id": "capacity", "kind": "file_json_equals", "path": CONFIG,
             "key_path": "replicas", "expected": 3},
            {"check_id": "cache", "kind": "file_absent", "path": CACHE},
            {"check_id": "tools", "kind": "all_tool_exits_ok"},
        ]},
    }


def cold_replay(state, shard):
    with flight_service(state) as service:
        return service.dispatch("flight.replay", {
            "bundle_id": "resize", "cold_reload": True,
            "corrected_actions": [update(shard, 3), {"tool": "vfs.delete", "path": CACHE}],
        })


def tree_hash(shard, replicas):
    files = {CONFIG: config(shard, replicas).encode("utf-8")}
    if replicas == 1:
        files[CACHE] = b"\x00\xff"
    return snapshot_from_files(files).tree_digest


class FlightReplay(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def record(self, shard):
        with flight_service(self.state) as service:
            result = service.dispatch("flight.record", record_request(shard))
        self.assertEqual(result["code"], "ok", result)
        self.assertTrue(result["promoted"])
        self.assertTrue(result["zdr_local_only"])
        self.assertEqual(result["step_count"], 8)
        self.assertEqual(result["touched_paths"], [CONFIG, CACHE])
        self.assertEqual(result["boundary_pre_hash"], tree_hash(shard, 1))
        self.assertEqual(result["boundary_post_hash"], tree_hash(shard, 2))
        self.assertNotEqual(result["t0_hash"], result["boundary_pre_hash"])
        return self.state / "flight" / "bundles" / "resize.json"

    def check_replay(self, answer, shard):
        self.assertEqual(answer["code"], "ok", answer)
        self.assertEqual((answer["run_id"], answer["bundle_id"]), ("resize", "resize"))
        self.assertIs(answer["detached_replay"], True)
        self.assertEqual(answer["exit_code"], 0)
        self.assertEqual(answer["trajectory_exit_codes"], [0] * 7 + [2])
        self.assertEqual(answer["drift"], 0.0)
        self.assertEqual(answer["t0_hash"], tree_hash(shard, 1))
        self.assertEqual(answer["post_hash"], tree_hash(shard, 2))
        report = answer["report"]
        self.assertTrue(report["t0_reset_before_original_verified"])
        self.assertTrue(report["t0_reset_before_corrected_verified"])
        self.assertTrue(report["step_output_digests_matched"])
        self.assertEqual(report["original_post_state_hash"], answer["post_hash"])
        self.assertEqual(report["replayed_original_post_state_hash"], answer["post_hash"])
        self.assertEqual(report["corrected_post_state_hash"], tree_hash(shard, 3))
        for key in ("original_verdict", "replayed_original_verdict"):
            self.assertEqual(report[key]["verdict"], "FAIL")
            self.assertEqual([c["passed"] for c in report[key]["checks"]], [False, True, False])
        self.assertEqual(report["corrected_verdict"]["verdict"], "PASS")

    def test_persisted_step_bytes_and_turn_log_agree(self):
        stored = json.loads(self.record(7).read_bytes())["bundle"]
        self.assertEqual(stored["network_calls"], 0)
        steps = stored["steps"]
        self.assertEqual([s["step_index"] for s in steps], list(range(1, 9)))
        self.assertEqual(steps[2]["output"], "AP8=")
        self.assertEqual(steps[5]["output"], config(7, 2))
        self.assertEqual(steps[-1]["output"], record_request(7)["steps"][-1]["output"])
        for step in steps:
            digest = hashlib.sha256(step["output"].encode("utf-8")).hexdigest()
            self.assertEqual(step["output_digest"], digest)

        # The service always saves the envelope. SQLite also stores turns when
        # a platform lock and a WAL-safe runtime are available.
        log = self.state / "flight" / f"daemon-{TURNLOG_FILE}"
        locking = turnlog.fcntl is not None or turnlog.msvcrt is not None
        if locking and not db.sqlite_wal_affected(sqlite3.sqlite_version):
            loaded = load_bundle_from_turnlog(log, "resize")
            self.assertGreater(len(loaded.persisted_turn_seqs), len(steps))
            self.assertEqual(export_zdr_bundle(loaded), stored)
        else:
            self.assertFalse(log.exists())
            self.assertEqual(stored["persisted_turn_seqs"], [])

    def test_two_clean_services_replay_identical_control_bytes(self):
        path = self.record(7)
        original = path.read_bytes()
        first = cold_replay(self.state, 7)
        second = cold_replay(self.state, 7)
        self.check_replay(first, 7)
        self.check_replay(second, 7)
        self.assertEqual(framing.encode_frame(first), framing.encode_frame(second))
        self.assertEqual(path.read_bytes(), original)

    def test_single_byte_changes_to_stored_digest_and_output_are_refused(self):
        path = self.record(9)
        original = path.read_bytes()
        self.check_replay(cold_replay(self.state, 9), 9)
        for marker in (b'"envelope_hmac":"', b'"output_digest":"', b'"output":"underprovisioned '):
            with self.subTest(marker=marker):
                index = original.index(marker) + len(marker)
                changed = bytearray(original)
                changed[index] = ord("1") if changed[index] == ord("0") else ord("0")
                self.assertNotEqual(json.loads(changed), json.loads(original))
                path.write_bytes(changed)
                refused = cold_replay(self.state, 9)
                self.assertEqual(refused["code"], "bundle_corrupt", refused)
                self.assertEqual(refused["detail"], "envelope_hmac_mismatch")
                self.assertNotIn("report", refused)
        path.write_bytes(original)
        self.check_replay(cold_replay(self.state, 9), 9)

    def test_parallel_state_directories_with_the_same_run_id(self):
        workers = 4
        barrier = threading.Barrier(workers, timeout=5)

        def worker(shard):
            state = self.state / str(shard)
            state.mkdir()
            with flight_service(state) as service:
                barrier.wait()
                response = service.dispatch("flight.record", record_request(shard))
            barrier.wait()
            return response, cold_replay(state, shard), cold_replay(state, shard)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(worker, range(workers)))
        for shard, (response, first, second) in enumerate(results):
            with self.subTest(shard=shard):
                self.assertEqual(response["code"], "ok", response)
                self.assertEqual(response["boundary_post_hash"], tree_hash(shard, 2))
                self.check_replay(first, shard)
                self.assertEqual(framing.encode_frame(first), framing.encode_frame(second))

    def test_overlapping_sessions_on_one_recorder_keep_separate_branches(self):
        mount = Mount(snapshot_from_files({"/output": b"base"}))
        workers = 6
        barrier = threading.Barrier(workers, timeout=5)

        def capture(i):
            branch = mount.fork(mount.main)
            with recorder.start_session(f"run-{i}", mount, branch) as session:
                session.read_file("/output")
                barrier.wait()
                session.write_file("/output", bytes([0, 255, i]))
                barrier.wait()
                data = session.read_file("/output")
                bundle, _ = session.finish()
                return data, bundle

        with CausalFlightRecorder() as recorder:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(capture, range(workers)))
            recent = recorder.recent_bundles()
            self.assertCountEqual([b.run_id for b in recent], [f"run-{i}" for i in range(workers)])
            self.assertEqual(mount.main.view().lookup("/output").data, b"base")
            for i, (data, bundle) in enumerate(results):
                expected = bytes([0, 255, i])
                self.assertEqual(bundle.run_id, f"run-{i}")
                self.assertEqual(data, expected)
                self.assertEqual(bundle.post_view().lookup("/output").data, expected)
                self.assertCountEqual(bundle.boundary.content_blobs.values(), [b"base", expected])
                self.assertEqual(bundle.steps[2].post_blob_sha256, hashlib.sha256(expected).hexdigest())

    def test_replay_chain_rejects_corrupted_predecessor_and_payload(self):
        mount = Mount(snapshot_from_files({CONFIG: b"{}"}))
        with CausalFlightRecorder() as recorder:
            with recorder.start_session("upgrade", mount, mount.fork(mount.main)) as session:
                session.read_file(CONFIG)
                session.write_file(CONFIG, config(3, 2))
                session.read_file(CONFIG)
                bundle, _ = session.finish()
        prev = bytes(32)
        frames, records = [], []
        for step in bundle.steps:
            record = turn(step.step_index, step.to_turn_payload(bundle.run_id))
            record["turn_id"] = step.turn_id
            frame, prev = encode_flight_frame(record, prev)
            frames.append(frame)
            records.append(record)
        self.assertEqual(len(frames), 3)
        self.assertEqual(replay.verify_tbw1_chain(frames), records)
        middle = frames[1]
        broken_link = bytearray(middle)
        broken_link[13] ^= 1
        raw = zlib.decompress(middle[45:])
        changed = raw.replace(b'"/app/config.json"', b'"/app/config.jsom"', 1)
        self.assertNotEqual(raw, changed)
        stale_crc = middle[:45] + zlib.compress(changed)
        # A well-formed replacement still disagrees with its successor.
        replacement = turn_codec.encode_frame(json.loads(changed), hashlib.sha256(frames[0]).digest())
        for damaged, reason in (
            (bytes(broken_link), "index 1: predecessor_mismatch"),
            (stale_crc, "index 1: crc_mismatch"),
            (replacement, "index 2: predecessor_mismatch"),
        ):
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(DurableIOError, reason) as caught:
                    replay.verify_tbw1_chain([frames[0], damaged, frames[2]])
                self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")


if __name__ == "__main__":
    unittest.main()
