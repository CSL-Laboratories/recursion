"""Wire boundaries, offline capability probes, admission and package isolation."""

import ast
import ctypes
import dataclasses
import hashlib
import json
import os
import stat
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

from recursion_core import fleet
from recursion_core.approvals import effect_card
from recursion_core.events.plane_a_telemetry import NullTelemetry
from recursion_core.events.split_plane import SplitPlane
from recursion_core.fleet import wire_admission as wire
from recursion_core.fleet.tests.test_taint_airlock import public_key, verified_override
from recursion_core.plugin_host import shm_ring
from recursion_core.plugin_security import signing
from recursion_core.routes.claude_code import ClaudeCodeAdapter
from recursion_core.routes.codex import CodexAdapter

IS_REAL_WINDOWS = os.name == "nt" and hasattr(ctypes, "WinDLL")
PACKAGE = Path(__file__).resolve().parents[2]
SCHEMA = {"tools": True, "revision": 2}
EPOCH = hashlib.sha256(b'{"revision":2,"tools":true}').hexdigest()
ROUTES = ("acp_adapter", "local_serving_guard", "claude_code", "codex")


def sources():
    yield from sorted((PACKAGE / "fleet").rglob("*.py"))
    for name in ROUTES:
        yield PACKAGE / "routes" / (name + ".py")


def fake_cli(root, failure=None):
    """A real child, restricted to identification and a single initialization."""
    helper = root / "probe.py"
    helper.write_text(f"""#!{sys.executable}
import json
import sys
from pathlib import Path

failure = {failure!r}
data = sys.stdin.read()
args = sys.argv[1:]
with Path(__file__).with_name("calls").open("a", encoding="utf-8") as log:
    print(json.dumps([args, data]), file=log)
if args == ["--version"] and not data:
    print(" " if failure == "version" else "  fixture 1.2.3  ")
elif not args:
    msg = json.loads(data)
    if msg["method"] != "initialize" or "prompt" in data:
        raise SystemExit(2)
    reply = dict(id=1, jsonrpc="2.0", result=dict(protocolVersion=2, agentCapabilities={SCHEMA!r}))
    if failure == "handshake":
        reply = dict(id=1, error=dict(code=-32600))
    print(json.dumps(reply))
else:
    raise SystemExit(3)
""", encoding="utf-8", newline="\n")
    if IS_REAL_WINDOWS:
        launcher = root / "probe.cmd"
        launcher.write_bytes(f'@echo off\r\n"{sys.executable}" "{helper}" %*\r\n'.encode())
        return launcher
    os.chmod(helper, 0o755)
    return helper


class WireCase(unittest.TestCase):
    def refused(self, code, fn, *args, **kwargs):
        with self.assertRaises(wire.WireAdmissionError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)


class ProbeTests(WireCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.binary = fake_cli(self.root)
        self.pin = hashlib.sha256(self.binary.read_bytes()).hexdigest()

    def probe(self, **options):
        options.setdefault("binary_path", self.binary)
        options.setdefault("pinned_fingerprints", {self.pin})
        options.setdefault("pinned_schema_epoch", EPOCH)
        return wire.probe_cli_binary(**options)

    def calls(self):
        return [json.loads(line) for line in (self.root / "calls").read_text().splitlines()]

    def test_four_stages_no_prompt_or_tokens(self):
        report = self.probe()
        self.assertEqual(report, wire.ProbeReport(
            "acp", str(self.binary), self.pin, "fixture 1.2.3", True, EPOCH, tokens_spent=0,
        ))
        version, handshake = self.calls()
        self.assertEqual(version, [["--version"], ""])
        self.assertEqual(handshake[0], [])
        self.assertEqual(json.loads(handshake[1]), dict(
            jsonrpc="2.0", id=1, method="initialize", params=dict(protocolVersion=2, clientCapabilities={}),
        ))
        decision = wire.FleetAdmissionController().admit_turn("acp", probe_report=report)
        self.assertEqual(decision.schema_epoch, EPOCH)

    def test_stage_one_precedes_execution(self):
        for options in (dict(pinned_fingerprints={"0" * 64}), dict(binary_path=self.binary.name),
                        dict(binary_path=self.root), dict(binary_path=self.root / "absent")):
            with self.subTest(options=options):
                self.refused(wire.E_WIRE_FINGERPRINT, self.probe, **options)
        self.assertFalse((self.root / "calls").exists())

    def test_symlink_or_reparse_point_refused_before_read(self):
        if IS_REAL_WINDOWS:
            def reparse(handle, info):
                info[0] = 0x400
                return True

            with mock.patch.object(ctypes, "WinDLL") as dll:
                api = dll.return_value
                api.CreateFileW.return_value = 123
                api.GetFileInformationByHandle.side_effect = reparse
                self.refused(wire.E_WIRE_FINGERPRINT, self.probe)
                api.ReadFile.assert_not_called()
                api.CloseHandle.assert_called_once()
        else:
            with mock.patch.object(os, "lstat", return_value=types.SimpleNamespace(st_mode=stat.S_IFLNK)):
                self.refused(wire.E_WIRE_FINGERPRINT, self.probe)
        link = self.root / ("link" + self.binary.suffix)
        try:
            link.symlink_to(self.binary)
        except (OSError, NotImplementedError):
            if not IS_REAL_WINDOWS:
                raise
        else:
            self.refused(wire.E_WIRE_FINGERPRINT, self.probe, binary_path=link)
        self.assertFalse((self.root / "calls").exists())

    def test_new_pin_requires_verified_matching_approval(self):
        def override(pin, decision="approve"):
            return verified_override(self.root / "ledger", "wire.pin", {"fingerprint": pin}, decision)

        for card in (override("f" * 64), override(self.pin, "deny"),
                     dict(decision="approve", fingerprint=self.pin),
                     dict(verified=False, decision="approve", fingerprint=self.pin)):
            self.refused(wire.E_WIRE_FINGERPRINT, self.probe, pinned_fingerprints=set(), override_card=card)
        self.assertFalse((self.root / "calls").exists())
        result = self.probe(pinned_fingerprints=set(), override_card=override(self.pin))
        self.assertEqual(result.binary_sha256, self.pin)

    def test_version_handshake_and_epoch_fail_at_distinct_stages(self):
        for failure, code, count in (("version", wire.E_WIRE_VERSION, 1),
                                     ("handshake", wire.E_WIRE_HANDSHAKE, 2),
                                     ("epoch", wire.E_WIRE_SCHEMA_EPOCH, 2)):
            with self.subTest(stage=failure):
                binary = fake_cli(self.root, failure)
                pin = hashlib.sha256(binary.read_bytes()).hexdigest()
                self.refused(code, self.probe, pinned_fingerprints={pin},
                             pinned_schema_epoch="0" * 64 if failure == "epoch" else EPOCH)
                self.assertEqual(len(self.calls()), count)
                (self.root / "calls").unlink()


class AdmissionTests(WireCase):
    def test_oversize_and_unknown_version(self):
        self.assertEqual(wire.MAX_FRAME_BYTES, 1_048_576)
        for schema in ("csl.effect-card/v1", "csl.causal-ring/v2"):
            frame = {"schema": schema}
            raw = json.dumps(frame).encode().ljust(1_048_576)
            self.assertEqual(wire.admit_wire_frame(raw), frame)
            self.refused(wire.E_WIRE_ADMISSION, wire.admit_wire_frame, raw + b" ")
        for raw in (b"", b"{bad", b"\xff", b"[]", b"null", b"42", b"{}", b'{"schema":[]}',
                    b'{"schema":"bad","schema":"csl.effect-card/v1"}'):
            with self.subTest(frame=raw):
                self.refused(wire.E_WIRE_ADMISSION, wire.admit_wire_frame, raw)
        for schema in ("csl.effect-card/v2", "csl.causal-ring/v1", "unknown/v1"):
            self.refused(wire.E_WIRE_ADMISSION, wire.admit_wire_frame, json.dumps({"schema": schema}).encode())

    def test_route_bypass_refused(self):
        controller = wire.FleetAdmissionController()
        claude = ClaudeCodeAdapter(None, lambda: 0, None, {}, require_admission=True)
        codex = CodexAdapter(None, lambda: 0, None, {}, require_admission=True)
        decisions = [controller.admit_turn(a.engine, cwnd_sum=2) for a in (claude, codex)]
        route = dict(connection=dict(kind="api_key", id="local"), model="test")
        request = dict(route=route, request_id="1", prompt="offline")
        for i, (adapter, drive, terminal) in enumerate((
            (claude, claude.drive_duplex, dict(type="result", subtype="success")),
            (codex, codex.drive_fleet, dict(method="turn/completed", params={"turn": {"status": "completed"}})),
        )):
            valid = decisions[i]
            for invalid in (None, decisions[1-i], dataclasses.replace(valid, token_hex="f" * 96),
                            dataclasses.replace(valid, agent_count=10), dataclasses.replace(valid, admitted=False)):
                with self.subTest(engine=adapter.engine, decision=invalid):
                    process = mock.Mock()
                    req = dict(request, admission=invalid)
                    self.refused(wire.E_WIRE_NOT_ADMITTED, adapter.argv, req)
                    self.refused(wire.E_WIRE_NOT_ADMITTED, adapter.drive, process, req, 10, [])
                    self.assertEqual(process.mock_calls, [])
                    self.refused(wire.E_WIRE_NOT_ADMITTED, drive, [terminal], admission=invalid)
            req = dict(request, admission=valid)
            self.assertTrue(adapter.argv(req))
            self.assertTrue(drive([terminal], admission=valid).ok)
            process = mock.Mock()
            replies = [dict(id=j, result=result) for j, result in enumerate(
                ({}, {}, {"thread": {"id": "t"}}, {"turn": {"id": "q"}}), 1)]
            process.read_line.side_effect = map(json.dumps, (replies if i else []) + [terminal])
            self.assertIsNone(adapter.drive(process, req, 10, [])["code"])

    def test_release_and_issuer_binding(self):
        controller = wire.FleetAdmissionController()
        other = wire.FleetAdmissionController()
        ticket = controller.admit_turn("acp")
        self.refused(wire.E_WIRE_NOT_ADMITTED, other.verify_admission, ticket, "acp")
        self.refused(wire.E_WIRE_NOT_ADMITTED, other.release_turn, ticket)
        self.assertIs(controller.verify_admission(ticket, "acp"), ticket)
        controller.release_turn(ticket)
        self.assertEqual(controller.inflight, 0)
        self.refused(wire.E_WIRE_NOT_ADMITTED, wire.verify_admission, ticket, "acp")

    def test_crossover_evidence_at_threshold(self):
        self.assertTrue(wire.check_crossover(1))
        record = dict(schema="csl.savi-decision/v1", e_value=20, alpha=0.05)
        for evidence in (None, dict(record, e_value=19.999), dict(record, schema="unrelated"),
                         dict(record, alpha=0), dict(record, e_value=float("inf"))):
            self.refused(wire.E_WIRE_CROSSOVER, wire.check_crossover, 2, savi_record=evidence)
        for value in (20, 21):
            self.assertTrue(wire.check_crossover(3, savi_record=dict(record, e_value=value)))
        with tempfile.TemporaryDirectory() as tmp:
            card = verified_override(Path(tmp) / "ledger", "wire.crossover", {"agent_count": 3})
            self.assertTrue(wire.check_crossover(3, override_card=card))
        for count in (True, 0, -2, 1.5):
            self.refused(wire.E_WIRE_ADMISSION, wire.check_crossover, count)

    def test_aiflow_concurrency_and_queue_limits(self):
        self.assertEqual(wire.Q_MAX, 64)
        for cwnd, cap, limit in ((2.99, 8, 2), (9, 3, 3), (0.99, 8, 0)):
            controller = wire.FleetAdmissionController()
            opts = dict(cwnd_sum=cwnd, t_max=cap)
            active = [controller.admit_turn("acp", **opts) for _ in range(limit)]
            self.assertEqual(controller.inflight, limit)
            self.refused(wire.E_WIRE_BACKPRESSURE, controller.admit_turn, "acp", **opts)
            for decision in active:
                controller.release_turn(decision)
        controller.queued = 63
        decision = controller.admit_turn("acp")
        controller.release_turn(decision)
        controller.queued = 64
        self.refused(wire.E_WIRE_BACKPRESSURE, controller.admit_turn, "acp")

    def test_probe_report_cannot_spend_or_cross_adapters(self):
        controller = wire.FleetAdmissionController()
        report = wire.ProbeReport("acp", "fixture", "0" * 64, "1", True, EPOCH)
        for changes in (dict(tokens_spent=1), dict(handshake_ok=False), dict(adapter_name="codex")):
            self.refused(wire.E_WIRE_ADMISSION, controller.admit_turn, "acp",
                         probe_report=dataclasses.replace(report, **changes))
        self.assertEqual(controller.inflight, 0)

    def test_blocking_wait_does_not_poll(self):
        event = threading.Event()
        with mock.patch.object(event, "wait", wraps=event.wait) as wait:
            self.assertEqual(wire.blocking_idle_wait(event, 0), (False, 0))
            event.set()
            self.assertEqual(wire.blocking_idle_wait(event), (True, 0))
            self.assertEqual(wait.call_args_list, [mock.call(0), mock.call(None)])


class BridgeTests(WireCase):
    def test_crc_and_canonical_encoding(self):
        raw = wire._canonicalize_bytes({"z": [True, None], "a": 5})
        self.assertEqual(raw, b'{"a":5,"z":[true,null]}')
        self.assertEqual(wire.validate_ring_frame_crc(raw), shm_ring.crc32c_masked(raw))

    def test_spawn_sanitizes_environment(self):
        env = {"LD_PRELOAD": "bad", "LANG": "C"}
        spec = wire.prepare_wire_spawn(["worker", "arg"], slot=wire.SpawnSlot("one", env=env))
        self.assertEqual(spec.argv, ("worker", "arg"))
        self.assertNotIn("LD_PRELOAD", spec.env)
        self.assertEqual(spec.env["LANG"], "C")
        self.assertEqual(env["LD_PRELOAD"], "bad")
        self.refused(wire.E_WIRE_ADMISSION, wire.prepare_wire_spawn, [], slot=wire.SpawnSlot("one"))

    def test_only_plane_a_receives_telemetry(self):
        ledger = mock.Mock()
        with NullTelemetry() as telemetry:
            plane = SplitPlane(telemetry, ledger)
            self.assertTrue(wire.record_wire_telemetry(plane, ts_ms=5, kind=1))
            wire.record_wire_telemetry(plane.plane_a_handle(), ts_ms=6, kind=2)
            self.assertEqual(telemetry._ring, [
                ("pa_event", dict(ts_ms=5, kind=1)), ("pa_event", dict(ts_ms=6, kind=2)),
            ])
            self.assertEqual(ledger.mock_calls, [])

    def test_permission_card_binds_complete_call(self):
        key = signing.signing_backend()[0].generate()
        params = {"tool": "read", "input": {"item": 3}}
        doc = wire.build_permission_effect_card(params, signer=key)
        self.assertEqual(doc["schema"], "csl.effect-card/v1")
        call = dict(kind="engine_tool", engine="acp", run_id=doc["card_id"], session_id=None,
                    tool="tool.request", cwd=None, input=params)
        card = effect_card.verify(
            effect_card.jcs_bytes(doc), trusted_proposers={"agent:wire": ("ed25519", public_key(key))},
            expected_call_digest=effect_card.bound_call_digest("engine_tool", call),
        )
        self.assertEqual(card.effect["params"], params)


class Entry533Tests(unittest.TestCase):
    def test_source_fence(self):
        documents = tuple(".".join((stem, "md")) for stem in ("agents", "claude"))
        for path in sources():
            tree = ast.parse(path.read_bytes(), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    names = [alias.name for alias in node.names]
                    names.append(getattr(node, "module", None) or "")
                    for name in names:
                        self.assertNotIn("liaison", name.casefold(), (path, node.lineno))
                if isinstance(node, ast.Call) and node.args:
                    fn = getattr(node.func, "attr", getattr(node.func, "id", None))
                    if fn in ("import_module", "__import__") and isinstance(node.args[0], ast.Constant):
                        self.assertNotIn("liaison", str(node.args[0].value).casefold(), (path, node.lineno))
                if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                    for document in documents:
                        self.assertNotIn(document, str(node.value).casefold(), (path, node.lineno))

    def test_public_surface_is_frozen(self):
        records = ("AdmissionDecision", "ArbitrationResult", "OracleResult", "TaintEvent")
        modules = ("wire_admission", "quota_broker", "blackboard", "taint_airlock", "arbitration")
        self.assertCountEqual(fleet.__all__, records + modules)
        for name in modules:
            module = getattr(fleet, name)
            self.assertIsInstance(module, types.ModuleType)
            self.assertEqual(module.__name__, "recursion_core.fleet." + name)
        for name in records:
            record = getattr(fleet, name)
            self.assertTrue(dataclasses.is_dataclass(record))
            self.assertTrue(record.__dataclass_params__.frozen)


if __name__ == "__main__":
    unittest.main()
