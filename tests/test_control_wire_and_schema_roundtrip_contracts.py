"""Offline control contracts. The v2 files describe records, not RPC methods.

Exercise the real service registry with a test-only echo method. Check schema
declarations and the product's validators even on stdlib-only installs. With
requirements-ci.txt, also compare every verdict against Draft 2020-12.
Signature-shaped values here are test data, never proofs of authorization.
"""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import random
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

try:
    from jsonschema import Draft202012Validator
except ModuleNotFoundError as exc:
    if exc.name != "jsonschema":
        raise
    Draft202012Validator = None

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas/control/v2"
sys.path.insert(0, str(ROOT / "core"))
try:
    from recursion_core.approvals import effect_card
    from recursion_core.control.api import ControlAPI, control_params
    from recursion_core.control.client import SocketAPI
    from recursion_core.control.mcp import framing as lines, jsonrpc
    from recursion_core.control.registry import InMemoryRunRegistry
    from recursion_core.control.resident import ResidentAPI
    from recursion_core.control_transport import Connection, FrameError, PeerCred, framing
    from recursion_core.daemon import control_adapter
    from recursion_core.gui import agent_stories, supervisory_rungs
    from recursion_core.mesh import MeshError, hw_dsse_multisig, storm_rsl
    from recursion_core.plugin_host import shm_ring
finally:
    sys.path.pop(0)


def check_card(obj):
    effect_card._schema(effect_card.parse_strict_jcs(framing.encode_frame(obj)[4:]))


STORY, RING, DSSE = "agent-story.v1", "causal-ring.v2", "dsse-multisig.v1"
CARD, STORM, RUNG = "effect-card.v1", "storm-contract.v1", "supervisory-rung.v1"
CHECKS = {
    STORY: (agent_stories.validate_story, agent_stories.AgentStoryError),
    RING: (shm_ring.validate_descriptor, shm_ring.ShmRingError),
    DSSE: (hw_dsse_multisig._validate_envelope, MeshError),
    CARD: (check_card, effect_card.EffectCardError),
    STORM: (storm_rsl.validate_storm_contract, ValueError),
    RUNG: (supervisory_rungs.validate_rung_state, supervisory_rungs.SupervisoryRungError),
}
DIGEST = "sha256:" + "a" * 64
TEXT = "caf\u00e9 e\u0301 \u96ea \U0001f680\n\x00\\\""
PEER = PeerCred(pid=123, uid=42, gid=10)


def records():
    """Minimal records, including each discriminated body and both ring transports."""
    bodies = {
        "digest_list": dict(items=[dict(event_id="e1", label=TEXT)]),
        "live_progress": dict(done=0, total=1, unit=TEXT),
        "evidence_converge_eureka": dict(sources=[dict(span_ref="s")], finding_ref="f"),
        "source_quote_in_place": dict(source_ref="src", line_start=1, line_end=2, quote_digest=DIGEST),
        "conflict_overlap_decision": dict(effect_card_ref="c", options=[
            dict(option_id=k, params_digest=DIGEST, cost=[],
                 gain=[dict(kind="tests_delta", value=1, source_event_id="e")]) for k in ("a", "b")]),
        "verify_check": dict(check_id="check", predicate_ref="p"),
    }
    for kind, body in bodies.items():
        yield STORY, dict(id="st_" + "1" * 16, project_id="p", author_principal="agent:a",
                          archetype=kind, body=body, ring_state="unseen", created_at_ms=0)
    yield RING, shm_ring.build_descriptor(0)
    yield RING, shm_ring.build_descriptor(2**64 - 1, transport="win32_section", section_name_nonce="f" * 32)
    yield DSSE, dict(payloadType="application/json", payload_jcs_b64="e30",
                     policy=dict(m=2, n=2, principals=["human:a", "human:b"], policy_rsl_entry="a" * 64),
                     signatures=[dict(principal="human:a", keyid="testkey1", authenticator="piv",
                                      alg="ed25519", sig_b64="A" * 86)])
    yield CARD, dict(
        schema="csl.effect-card/v1", canon="rfc8785/v1", card_id="12", issued_at_ms=1,
        proposer=dict(principal_kind="agent", principal_id="agent:a", key_alg="ed25519", pubkey_b64u="A" * 43),
        effect=dict(action="file.read", target=dict(kind="file", ref=TEXT), params={},
                    params_digest=DIGEST, call_digest=DIGEST, reversible=False),
        gate=dict(kind="filesystem", risk="low"), prose=dict(policy="collapsed", line_count=0, digest=DIGEST),
        plan_assumptions=[dict(id="A1", code="ABC", subject="file:test", expected=None,
                               check_id="exists", status="held")],
        binding=dict(session_id="0", branch_id="2", fork_nonce="b" * 32, epoch_id="3",
                     verdict_binding_digest=DIGEST),
        card_digest=DIGEST, signatures=[dict(principal_id="agent:a", key_alg="ed25519", sig_b64u="A" * 86)])
    yield STORM, dict(contract_id="sc_" + "c" * 16, agent_principal="agent:a", base_commit="b" * 40,
                      paths=["src/\u96ea"], symbols=["fn"], invariants=["api_stable"], expires_at_ms=2**53 - 1)
    yield RUNG, dict(rung="R3_semantic_zoom", n_agents=1, visible_nodes=0, alarm_rate_per_hr=0.125, pinned=True)


def packet(body):
    return len(body).to_bytes(4, "big") + body


def expected_frame(obj):
    return packet(json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8"))


class Stream(BytesIO):
    """A fragmented reply stream, also capturing ResidentAPI's short writes."""

    def __init__(self, data, chunk=65536):
        super().__init__(data)
        self.chunk = chunk
        self.sent = bytearray()

    def recv(self, size):
        return self.read(min(self.chunk, size))

    def send(self, data):
        piece = data[:self.chunk]
        self.sent.extend(piece)
        return len(piece)

    def settimeout(self, timeout):
        pass


def resident(stream):
    return ResidentAPI("memory", expected_uid=42, peer_uid_check=lambda sock: PEER,
                       epoch_of=lambda path: 1, connect=lambda *a, **kw: stream)


def through_wire(message):
    return framing.read_frame(Stream(framing.encode_frame(message)))


def objects(value, path=()):
    if isinstance(value, dict):
        yield path, value
        for key, child in value.items():
            yield from objects(child, path + (key,))
    elif isinstance(value, list):
        for i, child in enumerate(value):
            yield from objects(child, path + (i,))


def replace_at(record, path, key, replacement=...):
    copy = parent = deepcopy(record)
    for part in path:
        parent = parent[part]
    if replacement is ...:
        del parent[key]
    else:
        parent[key] = replacement
    return copy


class RecordContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schemas = {p.stem: json.loads(p.read_bytes()) for p in sorted(SCHEMAS.glob("*.json"))}
        cls.validators = {}
        if Draft202012Validator is not None:
            for name, schema in cls.schemas.items():
                Draft202012Validator.check_schema(schema)
                cls.validators[name] = Draft202012Validator(schema)

    def accepted(self, name, obj):
        before = expected_frame(obj)
        if self.validators:
            self.validators[name].validate(obj)
        checked = CHECKS[name][0](obj)
        if checked is not None:
            self.assertEqual(expected_frame(checked), before)
        self.assertEqual(framing.encode_frame(obj), before)

    def refused(self, name, obj):
        received = through_wire({"method": "test.echo", "op": "control", "params": obj})["params"]
        self.assertEqual(expected_frame(received), expected_frame(obj))
        if self.validators:
            self.assertFalse(self.validators[name].is_valid(received), (name, received))
        check, error = CHECKS[name]
        with self.assertRaises(error) as caught:
            check(received)
        return caught.exception

    def test_exact_schema_inventory_and_required_sets(self):
        self.assertEqual(set(self.schemas), set(CHECKS))
        self.assertEqual({name for name, _ in records()}, set(CHECKS))
        kinds = {obj["archetype"] for name, obj in records() if name == STORY}
        self.assertCountEqual(self.schemas[STORY]["properties"]["archetype"]["enum"], kinds)
        optional = {STORY: {"read", "pinned", "blocking_decision_ref", "helpers", "synthesis_links"},
                    RING: {"seals", "section_name_nonce"}, RUNG: {"escalations_per_agent_hr"}}
        for name, obj in records():
            with self.subTest(name=name):
                schema = self.schemas[name]
                self.assertEqual(schema["$id"], f"csl:schemas/control/v2/{name}.json")
                self.assertEqual(schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
                self.assertEqual(schema["type"], "object")
                self.assertIs(schema["additionalProperties"], False)
                extras = optional.get(name, set())
                self.assertCountEqual(schema["required"], obj.keys() - extras)
                self.assertEqual(set(schema["properties"]), obj.keys() | extras)
                for field in ("schema", "canon"):
                    if field in obj:
                        self.assertEqual(schema["properties"][field]["const"], obj[field])
                self.accepted(name, obj)

    def test_required_and_closed_objects_at_every_level(self):
        for name, obj in records():
            for path, node in objects(obj):
                if path == ("effect", "params"):  # An intentionally open object.
                    continue
                with self.subTest(name=name, path=path, mutation="extra"):
                    self.refused(name, replace_at(obj, path, "unexpected", True))
                for key in node:
                    with self.subTest(name=name, path=path, missing=key):
                        self.refused(name, replace_at(obj, path, key))

    def test_nulls_and_numeric_aliases(self):
        for name, obj in records():
            for path, node in objects(obj):
                for key, value in node.items():
                    if key in ("expected", "value"):  # Nullable or unrestricted.
                        continue
                    wrong = [None]
                    if type(value) is bool:
                        wrong.append(int(value))
                    elif type(value) in (int, float):
                        wrong.extend([True, False])
                        if type(value) is int:
                            wrong.append(0.25)
                    for bad in wrong:
                        with self.subTest(name=name, path=path, key=key, bad=bad):
                            self.refused(name, replace_at(obj, path, key, bad))

    def test_numeric_limits_and_adjacent_outliers(self):
        samples = dict(records())
        for name, path, key, low, high in (
            (STORY, (), "created_at_ms", 0, 2**53 - 1),
            (RING, (), "data_len", 2**22, 2**28),
            (DSSE, ("policy",), "n", 2, 16),
            (CARD, (), "issued_at_ms", 1 - 2**53, 2**53 - 1),
            (STORM, (), "expires_at_ms", 1, 2**53 - 1),
            (RUNG, (), "visible_nodes", 0, 15),
            (RUNG, (), "alarm_rate_per_hr", 0, 6),
        ):
            with self.subTest(name=name, field=key):
                for value in (low, high):
                    self.accepted(name, through_wire(replace_at(samples[name], path, key, value)))
                for value in (low - 1, high + 1):
                    self.refused(name, replace_at(samples[name], path, key, value))

    def test_optional_and_conditional_fields(self):
        samples = dict(records())
        story = samples[STORY]
        story.update(read=False, pinned=True, blocking_decision_ref=None,
                     helpers=[dict(helper_id="h", fate="used")],
                     synthesis_links=[dict(to_project_id="q", basis_event_id="a", target_basis_event_id="b")])
        story["body"]["result"] = None
        self.accepted(STORY, through_wire(story))
        for path in (("helpers", 0), ("synthesis_links", 0)):
            self.refused(STORY, replace_at(story, path, "extra", 1))
        self.refused(STORY, dict(story, read=0))
        self.refused(STORY, dict(story, archetype="digest_list"))
        card = samples[CARD]
        card["effect"]["target"]["oid"] = None
        card["effect"]["params"] = {"key": [False, 0, None]}
        self.accepted(CARD, through_wire(card))
        envelope = samples[DSSE]
        sig = envelope["signatures"][0]
        sig.update(authenticator="fido2", authenticator_data_b64="A" * 52, client_data_json_b64="B" * 32)
        self.accepted(DSSE, through_wire(envelope))
        for key in ("authenticator_data_b64", "client_data_json_b64"):
            self.refused(DSSE, replace_at(envelope, ("signatures", 0), key))
        for name, ring in records():
            if name == RING:
                self.refused(RING, dict(ring, transport="memfd" if "seals" not in ring else "win32_section"))

    def test_version_mismatches_have_typed_refusals(self):
        samples = dict(records())
        for name, field, bad, code in (
            (RING, "schema", "csl.causal-ring/v1", "E_RING_DESCRIPTOR"),
            (CARD, "schema", "csl.effect-card/v2", "E_CARD_SCHEMA_VIOLATION"),
            (CARD, "canon", "rfc8785/v2", "E_CARD_SCHEMA_VIOLATION"),
        ):
            with self.subTest(name=name, field=field):
                error = self.refused(name, {**samples[name], field: bad})
                self.assertEqual(error.code, code)

    def test_concurrent_shared_validators_and_finite_decoder_isolation(self):
        samples = list(records())
        barrier = threading.Barrier(6, timeout=5)

        def worker(index):
            barrier.wait()
            for offset in range(len(samples) * 2):
                name, record = samples[(offset + index) % len(samples)]
                self.accepted(name, through_wire(record))
                self.refused(name, dict(record, unexpected=index))
                finite = (index + offset) % 2 == 0
                line = b'{"x":[1e30]}' if finite else b'{"x":[1e399]}'
                frame, ok = lines.decode_line_with_finite(line)
                self.assertIsNone(frame.error)
                self.assertIs(ok, finite)
                self.assertEqual(lines.decode_line_with_finite(b'{"x":0.5}'), (lines.Frame({"x": 0.5}), True))
            return threading.get_ident()

        with ThreadPoolExecutor(max_workers=6) as pool:
            self.assertEqual(len(set(pool.map(worker, range(6)))), 6)


class Loopback:
    def __init__(self, daemon):
        self.daemon = daemon
        self.closed = False

    def request(self, message):
        self.request_bytes = framing.encode_frame(message)
        request = framing.read_frame(Stream(self.request_bytes, 3))
        response = self.daemon.handle(request, Connection(1, PEER))
        self.reply_bytes = framing.encode_frame(response)
        return framing.read_frame_buffered(Stream(self.reply_bytes, 7), bytearray())

    def close(self):
        self.closed = True


class ClientContracts(unittest.TestCase):
    def setUp(self):
        registry = InMemoryRunRegistry()
        api = ControlAPI(registry, None, None, lambda: 0)
        self.daemon = control_adapter.DaemonControl(api, registry, None, None, ".")
        self.daemon.register_control_method("test.echo", lambda method, params: dict(code="ok", record=params))
        self.enterContext(patch.object(control_adapter, "peer_is_engine", return_value=False))

    def exchange(self, method, params, result):
        peer = Loopback(self.daemon)
        api = SocketAPI("memory", connect=lambda *a, **kw: peer)
        expected = expected_frame(result)
        request = dict(op="control", method=method, params=params)
        reply = dict(ok=True, result=result)
        request_bytes, reply_bytes = expected_frame(request), expected_frame(reply)
        self.assertEqual(expected_frame(api.call(method, params)), expected)
        self.assertTrue(peer.closed)
        self.assertEqual(peer.request_bytes, request_bytes)
        self.assertEqual(peer.reply_bytes, reply_bytes)

    def test_service_and_resident_round_trips(self):
        for name, obj in records():
            with self.subTest(name=name):
                self.exchange("test.echo", obj, dict(code="ok", record=obj))
        replies = b"".join(expected_frame(dict(ok=True, result=dict(code="ok", record=obj), id=i))
                           for i, (_, obj) in enumerate(records(), 1))
        stream = Stream(replies, 5)
        with resident(stream) as api:
            for i, (name, obj) in enumerate(records(), 1):
                with self.subTest(name=name, request_id=i):
                    request = dict(op="control", method="test.echo", params=obj, id=i)
                    result = api.call("test.echo", obj)
                    self.assertEqual(stream.sent, expected_frame(request))
                    stream.sent.clear()
                    self.assertEqual(expected_frame(result), expected_frame(dict(code="ok", record=obj)))
            self.assertEqual(api.connections, 1)
            self.assertEqual(stream.tell(), len(replies))
        self.assertTrue(stream.closed)

    def test_real_run_argument_errors_survive_both_frames(self):
        methods = {"run.start": dict(tenant="t", engine="e", prompt=TEXT),
                   "run.status": dict(run_id=TEXT), "run.stop": dict(run_id=TEXT), "run.list": {}}
        for method, valid in methods.items():
            self.assertEqual(control_params(method, through_wire(valid)), valid)
            self.exchange(method, dict(valid, extra=True), dict(code="request_invalid", detail="arguments_invalid"))
            for field in valid:
                for bad in (replace_at(valid, (), field), {**valid, field: None}, {**valid, field: 1}):
                    with self.subTest(method=method, params=bad):
                        self.exchange(method, bad, dict(code="request_invalid", detail=field))
        for bad in (False, True, 1.0, 0, 1001):
            self.exchange("run.list", dict(limit=bad), dict(code="request_invalid", detail="limit"))
        for limit in (1, 1000, None):
            self.exchange("run.list", dict(limit=limit), dict(code="ok", runs=[]))
        self.exchange("run.status", dict(run_id=TEXT), dict(code="run_unknown", run_id=TEXT))

    def test_malformed_request_envelopes_never_reach_the_service(self):
        base = dict(op="control", method="test.echo", params={})
        with patch.object(self.daemon, "_answer", side_effect=AssertionError("dispatched")):
            for key, bad in (("method", None), ("method", True), ("params", []), ("params", 0)):
                reply = self.daemon.handle(through_wire({**base, key: bad}), Connection(1, PEER))
                self.assertEqual(through_wire(reply), dict(ok=False, error=dict(code="request_invalid")))
            reply = self.daemon.handle(through_wire(dict(base, op="other")), Connection(1, PEER))
            self.assertEqual(through_wire(reply), dict(ok=False, error=dict(code="unknown_op", op="other")))

    def test_mcp_request_result_and_version_error_envelopes(self):
        for index, (name, record) in enumerate(records()):
            rid = str(index) if index % 2 else index
            request = dict(jsonrpc="2.0", method="test.echo", id=rid, params=record)
            response = jsonrpc.result(rid, record)
            with self.subTest(name=name, rid=rid):
                wire = lines.encode(request) + lines.encode(response)
                first, second = lines.read_frames(BytesIO(wire))
                self.assertEqual(jsonrpc.classify(first.message), jsonrpc.Request(rid, "test.echo", record))
                self.assertEqual(second.message, {"jsonrpc": "2.0", "id": rid, "result": record})
                self.assertIsInstance(jsonrpc.classify(second.message), jsonrpc.Response)
                self.assertEqual(lines.encode(first.message) + lines.encode(second.message), wire)
        for key, bad, code in (("jsonrpc", "1.0", -32600), ("jsonrpc", 2.0, -32600),
                               ("jsonrpc", None, -32600), ("id", True, -32600), ("id", None, -32600),
                               ("id", 1.0, -32600), ("params", None, -32602)):
            with self.subTest(key=key, bad=bad):
                obj = {"jsonrpc": "2.0", "method": "tools/list", "id": 1, key: bad}
                refusal = jsonrpc.classify(lines.decode_line(lines.encode(obj)).message)
                self.assertIsInstance(refusal, jsonrpc.Invalid)
                error = jsonrpc.error(refusal.id, refusal.code, refusal.message)
                self.assertEqual(lines.decode_line(lines.encode(error)).message, {
                    "jsonrpc": "2.0", "id": None if key == "id" else 1,
                    "error": {"code": code, "message": refusal.message}})

    def test_sent_but_unusable_reply_never_reports_success(self):
        good = dict(ok=True, result=dict(code="stopped"), id=1)
        encoded = expected_frame(good)
        for raw in (encoded[:2], encoded[:4], encoded[:-1], packet(b'{"ok":true,"id":1,"id":1}'),
                    packet(b'{"id":1,"result":"\xff"}'), expected_frame(dict(good, id=True)),
                    expected_frame(dict(good, id=None)), expected_frame(dict(good, id="1"))):
            with self.subTest(raw=raw):
                stream = Stream(raw, 2)
                with resident(stream) as api:
                    result = api.call("run.stop", {"run_id": "x"})
                    self.assertEqual(result, dict(code="control_api_unavailable", delivered="unknown",
                                                  detail="request:FrameError"))
                    self.assertTrue(stream.closed)
                    self.assertEqual(stream.sent, expected_frame(dict(op="control", method="run.stop",
                                                                      params={"run_id": "x"}, id=1)))

    def test_malformed_success_and_daemon_error_are_distinct(self):
        good = dict(ok=True, result=dict(code="ok"), id=1)
        for reply, reason in ((dict(good, ok=1), "invalid_reply"), (dict(good, result=None), "invalid_reply"),
                              (dict(good, result={"code": 0}), "invalid_reply"), (dict(id=1), "invalid_reply"),
                              (dict(good, ok=False, error=dict(code="request_invalid")), "request_invalid")):
            with self.subTest(reply=reply), resident(Stream(expected_frame(reply))) as api:
                result = api.call("run.list")
                self.assertEqual(result, dict(code="control_api_unavailable", delivered=True, detail="daemon:" + reason))
                self.assertIs(result["delivered"], True)


class FrameContracts(unittest.TestCase):
    def rejected(self, raw, code):
        for chunk in (3, 65536):
            for read, args in ((framing.read_frame, ()), (framing.read_frame_buffered, (bytearray(),))):
                with self.subTest(reader=read.__name__, chunk=chunk):
                    with self.assertRaises(FrameError) as caught:
                        read(Stream(raw, chunk), *args)
                    self.assertEqual(str(caught.exception), code)

    def not_sent(self, value, reason):
        def forbidden(*args, **kwargs):
            self.fail("invalid request reached connect")

        for client in (SocketAPI, ResidentAPI):
            result = client("memory", connect=forbidden).call("test.echo", {"x": value})
            self.assertEqual(result, dict(code="control_api_unavailable", delivered=False, detail="not_sent:" + reason))
            self.assertIs(result["delivered"], False)

    def test_exact_utf8_byte_cap_and_oversize_header(self):
        cap = 1 << 20
        self.assertEqual(framing.MAX_FRAME_BYTES, cap)
        text = "\u00e9" * ((cap - len(b'{"x":""}')) // 2)
        exact = expected_frame({"x": text})
        self.assertEqual(len(exact), cap + 4)
        self.assertEqual(framing.encode_frame({"x": text}), exact)
        self.assertEqual(framing.read_frame_buffered(Stream(exact), bytearray()), {"x": text})
        with self.assertRaisesRegex(FrameError, "^frame_too_large$"):
            framing.encode_frame({"x": text + "!"})
        self.not_sent(text, "frame_too_large")  # The envelope counts too.
        for size in (cap + 1, 2**32 - 1):
            self.rejected(size.to_bytes(4, "big"), "frame_too_large")

    def test_deep_but_complete_json_refused_in_both_directions(self):
        depth = 100_000
        body = b'{"x":' + b"[" * depth + b"0" + b"]" * depth + b"}"
        self.assertLess(len(body), framing.MAX_FRAME_BYTES)
        self.rejected(packet(body), "frame_too_deep")
        value = 0
        for _ in range(depth):
            value = [value]
        self.not_sent(value, "frame_too_deep")

    def test_nonfinite_numbers_and_overflow(self):
        for token in (b"NaN", b"Infinity", b"-Infinity", b"1e999", b"-9.9e500"):
            with self.subTest(token=token):
                self.rejected(packet(b'{"result":{"value":' + token + b"}}"), "frame_not_json")
                self.not_sent(float(token), "frame_not_json")
                with self.assertRaises(ValueError):
                    lines.encode({"value": float(token)})
        self.assertEqual(through_wire({"value": 1e308}), {"value": 1e308})

    def test_invalid_utf8_raw_controls_and_escaped_key_collisions(self):
        for bad in (b"\x80", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80", b"\xe2\x82"):
            with self.subTest(bad=bad):
                body = b'{"method":"' + bad + b'"}'
                self.rejected(packet(body), "frame_not_json")
                self.assertEqual(lines.decode_line(body), lines.Frame(error="not_utf8"))
        for byte in range(32):
            with self.subTest(byte=byte):
                self.rejected(packet(b'{"method":"x' + bytes([byte]) + b'y"}'), "frame_not_json")
                value = {"method": "x" + chr(byte) + "y"}
                self.assertEqual(through_wire(value), value)
        for body in (br'{"params":{"id":1,"\u0069d":2}}', br'{"\uD800":1}', br'{"x":"\udfff"}', b"{}{}"):
            self.rejected(packet(body), "frame_not_json")
        self.assertEqual(framing.decode_body(br'{"x":"\ud83d\ude80"}'), {"x": "\U0001f680"})
        for body in (b"null", b"[]", b"true", b"1"):
            self.rejected(packet(body), "frame_not_object")

    def test_every_incomplete_prefix_after_a_complete_frame(self):
        first = expected_frame({"ok": True, "id": 1})
        second = expected_frame({"ok": True, "result": {"code": "ok", "text": TEXT}, "id": 2})
        for cut in range(1, len(second)):
            with self.subTest(cut=cut):
                self.rejected(second[:cut], "frame_truncated")
                buf = bytearray()
                stream = Stream(first + second[:cut])
                self.assertEqual(framing.read_frame_buffered(stream, buf), {"ok": True, "id": 1})
                self.assertEqual(buf, second[:cut])
                with self.assertRaisesRegex(FrameError, "^frame_truncated$"):
                    framing.read_frame_buffered(stream, buf)

    def test_seeded_mixed_frames_and_fragment_boundaries(self):
        rng = random.Random(0xC51238)
        messages = []
        for i in range(128):
            alphabet = TEXT + "\r\t{}[]" + chr(rng.randrange(32))
            s = "".join(rng.choices(alphabet, k=rng.randrange(1, 60)))
            values = [s, rng.randrange(-(2**53), 2**53), rng.uniform(-1, 1), -0.0, True, False, None]
            rng.shuffle(values)
            messages.append({"id": i, "params": {s: values}} if i % 2 else
                            {"id": i, "ok": True, "result": {"code": "ok", s: values}})
        wire = b"".join(map(expected_frame, messages))
        for width in (1, 4, 31, 65536):
            stream, buf = Stream(wire, width), bytearray()
            for message in messages:
                stream.chunk = rng.randint(1, width)
                actual = framing.read_frame_buffered(stream, buf)
                self.assertEqual(framing.encode_frame(actual), expected_frame(message))
            self.assertIsNone(framing.read_frame_buffered(stream, buf))
            self.assertEqual(buf, b"")

    def test_mode_parity_and_idempotency_for_both_codecs(self):
        corpus = []
        for i, (_, record) in enumerate(records()):
            corpus.extend([dict(op="control", method="test.echo", params=record, id=i),
                           dict(ok=True, result=dict(code="ok", record=record), id=i)])
        expected = b"".join(expected_frame(obj) + json.dumps(
            obj, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n" for obj in corpus)
        probe = """
import json, sys
sys.path.insert(0, 'core')
from recursion_core.control_transport import framing
from recursion_core.control.mcp import framing as lines
if sys.flags.utf8_mode != int(sys.argv[1]):
    raise RuntimeError('wrong utf8 mode')
for obj in json.load(sys.stdin.buffer):
    frame, line = framing.encode_frame(obj), lines.encode(obj)
    if framing.encode_frame(framing.decode_body(frame[4:])) != frame:
        raise ValueError('unstable frame')
    if lines.encode(lines.decode_line(line).message) != line:
        raise ValueError('unstable line')
    sys.stdout.buffer.write(frame + line)
"""
        for mode, flag in ((1, "utf8"), (0, "utf8=0")):
            with self.subTest(mode=mode):
                out = subprocess.run([sys.executable, "-I", "-B", "-X", flag, "-c", probe, str(mode)],
                                     cwd=ROOT, input=json.dumps(corpus).encode("ascii"), capture_output=True,
                                     timeout=5)
                self.assertEqual(out.returncode, 0, out.stderr)
                self.assertEqual(out.stdout, expected)


if __name__ == "__main__":
    unittest.main()
