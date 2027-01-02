"""Three live flows that cross subsystem boundaries. Nothing of ``recursion_core`` is replaced or patched.

1. ``local-serve`` in its own process, its framed control protocol, two command-line clients, a clean
   stop, a restart that still holds the recorded state, and a restart after a hard kill.
2. A signed plugin manifest, an operator approval that is used once, the flight recorder's turn log on
   disk, and a deterministic replay of what was recorded.
3. The native dispatch table in two processes, ``RECURSION_NATIVE=0`` and ``auto``, compared value by
   value and with published vectors. Where the optional extension is not installed both are the Python
   reference; ``RECURSION_REQUIRE_NATIVE=1`` makes that a failure.

One fact about the host is adjusted. Recursion refuses to open a store on a SQLite release with the WAL
reset bug, and many Python builds carry one. ``test_an_affected_sqlite_is_refused`` checks that refusal as
it is. The other flows then report a repaired version number, as ``events/tests/sqlite_wal_stub.py`` does,
because their stores are temporary and have one writer.
"""
from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import importlib.util
import json
import os
import queue
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
CORE = REPO / "core"
for _root in (str(REPO), str(CORE)):
    if _root not in sys.path:
        sys.path.insert(0, _root)

from recursion_core import _native
from recursion_core.daemon._local_transport import CheckedLocalControlAPI, LocalControlClient
from recursion_core.events import db as events_db
from recursion_core.plugin_security import (
    ApprovalGate, CoreHealth, Grant, PluginLoader, ReservedEffects, TrustStore, canonical,
    create_revocation_store, parse_manifest, signing,
)
from recursion_core.plugin_security._native_dispatch import _PURE
from recursion_core.plugin_security.errors import Refused
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace.flight_recorder import AmbientBoundary, CausalFlightRecorder, load_bundle_from_turnlog
from recursion_core.workspace.replay import ReplayDriftError, TrajectoryAction, replay_and_grade
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric
from tests._isolated_subproc import IsolatedSubprocess

REPAIRED_SQLITE = "3.53.1"
SQLITE_AFFECTED = events_db.sqlite_wal_affected(sqlite3.sqlite_version)
GIL_OFF = getattr(sys, "_is_gil_enabled", lambda: True)() is False
PYTHON = [sys.executable, *(["-X", "gil=0"] if GIL_OFF else []), "-X", "utf8", "-B"]
HAS_SIGNER = signing.backend_available()


def child_env(*, shim: Path | None = None, **extra: str) -> dict[str, str]:
    env = {key: value for key, value in os.environ.items()
           if not key.upper().startswith(("PYTHON", "RECURSION", "XDG_"))}
    env["PYTHONPATH"] = os.pathsep.join([str(shim), str(CORE)] if shim is not None else [str(CORE)])
    return {**env, **extra}


class TemporaryFolderCase(unittest.TestCase):
    def setUp(self) -> None:
        # A short path: a Unix socket address holds about 100 bytes.
        self.tmp = Path(tempfile.mkdtemp(prefix="rec-x-", dir="/tmp" if sys.platform == "darwin" else None)).resolve()
        self.addCleanup(self.remove_folder)

    def remove_folder(self) -> None:
        deadline = time.monotonic() + 5.0
        while True:  # Windows lets go of a dead process's files a moment after it ends
            try:
                return shutil.rmtree(self.tmp)
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)


class DaemonLifecycleFlow(TemporaryFolderCase):
    """Flow 1."""

    def setUp(self) -> None:
        super().setUp()
        self.xdg = self.tmp / "run"
        self.xdg.mkdir(mode=0o700)
        self.runtime, self.state = self.xdg / "recursion", self.tmp / "state"
        self.shim = None
        if SQLITE_AFFECTED:
            self.shim = self.tmp / "shim"
            self.shim.mkdir()
            (self.shim / "sitecustomize.py").write_text(
                f"import sqlite3\nsqlite3.sqlite_version = {REPAIRED_SQLITE!r}\n", encoding="ascii")
        self.env = child_env(shim=self.shim, XDG_RUNTIME_DIR=str(self.xdg))

    def serve_args(self, *extra: str) -> list[str]:
        return [*PYTHON, "-m", "recursion_core._entrypoints", "local-serve", "--state-dir", str(self.state),
                "--runtime-dir", str(self.runtime), *extra]

    def start(self) -> tuple[IsolatedSubprocess, dict]:
        daemon = IsolatedSubprocess(self.serve_args(), env=self.env)
        self.addCleanup(self.end, daemon)
        try:
            line = daemon.stdout_q.get(timeout=60)
        except queue.Empty:
            line = None
        self.assertTrue(line, f"no ready line: {daemon.stderr_snippet()}")
        ready = json.loads(line)
        self.assertEqual(ready["code"], "ok", ready)
        self.assertEqual(ready["transport"], "loopback_auth" if os.name == "nt" else "unix")
        self.assertEqual(ready["gil_enabled"], not GIL_OFF)
        self.assertTrue(Path(ready["endpoint_path"]).is_relative_to(self.runtime))
        return daemon, ready

    def end(self, daemon: IsolatedSubprocess) -> None:
        running = daemon.proc.poll() is None
        gone = daemon.hard_crash(force_close_job=True)
        self.assertIsNotNone(daemon.proc.poll(), "the daemon outlived its test")
        if running:
            self.assertTrue(gone, "a process of the daemon's tree outlived its test")

    def stop(self, daemon: IsolatedSubprocess, ready: dict) -> None:
        daemon.proc.stdin.close()  # the owner is gone: the documented clean stop on every system
        self.assertEqual(daemon.proc.wait(timeout=30), 0, daemon.stderr_snippet())
        self.assertFalse(os.path.exists(ready["endpoint_path"]), "a clean stop removes its endpoint")

    def client(self, module: str, *args: str, stdin: str = "", **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([*PYTHON, "-m", module, *args], input=stdin, env={**self.env, **env}, cwd=self.tmp,
                              capture_output=True, text=True, encoding="utf-8", timeout=60, check=False)

    def control_ping(self) -> tuple[int, dict]:
        done = self.client("recursion_core.control", "ping")
        return done.returncode, json.loads(done.stdout)

    def mcp_run_list(self, endpoint: str) -> dict:
        """List the runs through the MCP client, the one command-line client that every system has."""
        messages = [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                                         "clientInfo": {"name": "e2e", "version": "0"}}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/call", "params": {"name": "recursion_run_list", "arguments": {}}},
        ]
        done = self.client("recursion_core.control.mcp", RECURSION_LOCAL_ENDPOINT=endpoint,
                           stdin="".join(json.dumps({"jsonrpc": "2.0", **message}) + "\n" for message in messages))
        self.assertEqual(done.returncode, 0, done.stderr)
        replies = {reply["id"]: reply for reply in map(json.loads, done.stdout.splitlines())}
        return replies[2]["result"]

    def test_an_affected_sqlite_is_refused(self) -> None:
        done = subprocess.run(self.serve_args("--once"), env=child_env(XDG_RUNTIME_DIR=str(self.xdg)),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60, check=False)
        answer = json.loads(done.stdout or done.stderr)
        self.assertNotIn("Traceback", done.stderr)
        expected = (1, "store_sqlite_wal_bug") if SQLITE_AFFECTED else (0, "ok")
        self.assertEqual((done.returncode, answer["code"]), expected)
        stores = [path.name for path in self.tmp.rglob("*.sqlite3")]
        self.assertEqual(bool(stores), not SQLITE_AFFECTED, stores)

    def test_serve_record_stop_restart_replay_and_recover(self) -> None:
        daemon, ready = self.start()
        endpoint = ready["endpoint_path"]

        # Framing: several requests on one connection, and an unknown one does not end it.
        with contextlib.closing(LocalControlClient(endpoint, timeout_s=20)) as client:
            self.assertEqual(client.request({"op": "ping"}), {"ok": True, "op": "pong"})
            self.assertEqual(client.request({"op": "no-such-op"})["error"]["code"], "unknown_op")
            self.assertEqual(client.request({"op": "ping"}), {"ok": True, "op": "pong"})

        # Command-line clients, each in its own process.
        status, answer = self.control_ping()
        if os.name == "nt":  # this client speaks only the Unix socket, and says so
            self.assertEqual((status, answer), (1, {"code": "control_api_unavailable", "delivered": False,
                                                    "detail": "platform_unsupported"}))
        else:
            self.assertEqual((status, answer), (0, {"code": "ok", "op": "pong"}))
        listed = self.mcp_run_list(endpoint)
        self.assertFalse(listed.get("isError", False), listed)
        self.assertEqual(json.loads(listed["content"][0]["text"]), {"code": "ok", "runs": []})

        # One daemon owns a state folder.
        rival = subprocess.run(self.serve_args("--once"), env=self.env, stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=60, check=False)
        self.assertEqual(rival.returncode, 1, rival.stdout)
        self.assertNotIn("Traceback", rival.stderr)
        self.assertNotEqual(json.loads(rival.stdout or rival.stderr)["code"], "ok")

        with contextlib.closing(CheckedLocalControlAPI(endpoint, timeout_s=20)) as api:
            self.assertEqual(api.call("run.status", {"run_id": "none"})["code"], "run_unknown")
            recorded = api.call("flight.record", {
                "bundle_id": "before-restart", "base_files": {"/app/main.py": "print('hello')\n"},
                "steps": [{"tool": "vfs.cat", "path": "/app/main.py", "output": "print('hello')\n", "exit_code": 0},
                          {"tool": "vfs.write", "path": "/app/out.txt", "args": {"content": "verified\n"},
                           "output": "ok", "exit_code": 0}]})
            self.assertEqual(recorded["code"], "ok", recorded)
            before = self.replay(api)
        self.stop(daemon, ready)
        with contextlib.closing(CheckedLocalControlAPI(endpoint, timeout_s=5)) as api:
            gone = api.call("run.list", {})
        self.assertEqual((gone["code"], gone["delivered"]), ("control_api_unavailable", False))
        self.assertEqual(self.control_ping()[0], 1)

        # A new process on the same folders answers the same replay.
        second, ready = self.start()
        self.assertNotEqual(second.proc.pid, daemon.proc.pid)
        with contextlib.closing(CheckedLocalControlAPI(ready["endpoint_path"], timeout_s=20)) as api:
            self.assertEqual(self.replay(api), before)

        # A daemon that is killed leaves its endpoint file. The next one takes the folders over.
        self.assertTrue(second.hard_crash(force_close_job=True), "the killed daemon left a process")
        third, ready = self.start()
        with contextlib.closing(CheckedLocalControlAPI(ready["endpoint_path"], timeout_s=20)) as api:
            self.assertEqual(self.replay(api), before)
        self.stop(third, ready)

    def replay(self, api: CheckedLocalControlAPI) -> tuple[str, str]:
        listed = api.call("flight.list", {"limit": 10})
        self.assertEqual([row["bundle_id"] for row in listed["bundles"]], ["before-restart"])
        answer = api.call("flight.replay", {"bundle_id": "before-restart"})
        self.assertEqual((answer["code"], answer["exit_code"], answer["drift"]), ("ok", 0, 0.0), answer)
        return answer["report"]["t0_boundary_pre_hash"], answer["report"]["original_verdict"]["verdict"]


PLUGIN_SOURCE = b"ANSWER = 6 * 7\n"
OPERATOR_CREDENTIAL, PLUGIN_CREDENTIAL = "operator-credential-for-this-test", "plugin-credential-for-this-test"
CONFIG, OTHER = "/configs/node.json", "/configs/other.json"


class PluginApprovalReplayFlow(TemporaryFolderCase):
    """Flow 2."""

    def setUp(self) -> None:
        super().setUp()
        if SQLITE_AFFECTED:
            self.addCleanup(setattr, sqlite3, "sqlite_version", sqlite3.sqlite_version)
            sqlite3.sqlite_version = REPAIRED_SQLITE

    def refused(self, code: str, call, *args, **kwargs) -> None:
        with self.assertRaises(Refused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def approve_once(self, plugin_id: str) -> tuple[str, dict]:
        """Ask for one effect, answer as the operator and use the approval. Returns its digest and the effect."""
        drawn = []
        gate = ApprovalGate(lambda *shown: drawn.append(shown),
                            {OPERATOR_CREDENTIAL: "operator_ui", PLUGIN_CREDENTIAL: "plugin"}.get,
                            lambda: int(time.time()))
        effect = {"schema": "csl-effect/vNext", "kind": "config.write", "plugin_id": plugin_id, "run_id": "run-1",
                  "connection": "conn-1", "currency": "USD", "amount_minor": 0,
                  "scope": {"account": "test", "venue": "local", "contract_family": "none", "adapter": "vfs",
                            "environment": "test"},
                  "payload": {"path": CONFIG, "sha256": hashlib.sha256(b'{"drain":true}').hexdigest()}}
        approval_id, digest = gate.request(effect)
        self.assertEqual(drawn, [(approval_id, digest, canonical(effect))])
        self.assertEqual(digest, hashlib.sha256(canonical(effect)).hexdigest())
        self.refused("approval_not_granted", gate.take, approval_id, effect)
        self.refused("approval_requires_operator", gate.decide, approval_id, digest, PLUGIN_CREDENTIAL, True)
        self.assertEqual(gate.decide(approval_id, digest, OPERATOR_CREDENTIAL, True), "approved")
        changed = {**effect, "payload": {**effect["payload"], "path": OTHER}}
        self.refused("approval_digest_mismatch", gate.take, approval_id, changed)
        self.assertEqual(gate.take(approval_id, effect), digest)
        self.refused("approval_replayed", gate.take, approval_id, effect)
        vetoed, digest_vetoed = gate.request(changed)
        self.assertEqual(gate.decide(vetoed, digest_vetoed, OPERATOR_CREDENTIAL, False), "vetoed")
        self.refused("approval_vetoed", gate.request, changed)
        return digest, effect

    def record_and_replay(self, digest: str, effect: dict, facts: dict) -> None:
        """Record a run that wrote the wrong file, load it from disk alone, and replay it exactly."""
        before, after = b'{"drain":false}', b'{"drain":true}'
        mount = Mount(snapshot_from_files({CONFIG: before, OTHER: before, "/README.md": b"two nodes\n"}))
        boundary = AmbientBoundary.create(permissions=("vfs.read", "vfs.write"),
                                          target_constraints={"approved_effect_sha256": digest})
        with CausalFlightRecorder(turnlog_dir=self.tmp, inline_threshold=256) as recorder:
            session = recorder.start_session("run-1", mount, mount.fork(mount.main), ambient_boundary=boundary)
            session.record_tool_output("approval.take", digest, args={"effect": effect, "plugin": facts})
            session.read_file(CONFIG)
            session.write_file(OTHER, after)
            live, receipt = session.finish(failed=True, hard_task=True, assistant_claim=f"Updated {CONFIG}.",
                                           cot_trace="<thought>The right file, surely.</thought>")
            self.assertTrue(receipt.promoted)
            log_path = Path(recorder.turnlog.path)
        stored = load_bundle_from_turnlog(log_path, "run-1")
        self.assertEqual(stored.boundary.boundary_pre_hash, live.boundary.boundary_pre_hash)
        step = stored.steps[0]
        self.assertEqual((step.tool, step.output, step.args), ("approval.take", digest,
                                                                {"effect": effect, "plugin": facts}))
        rubric = SplitRubric((
            RubricCheck("drained", "file_json_equals", path=CONFIG, key_path="drain", expected=True),
            RubricCheck("other_kept", "file_unchanged", path=OTHER),
            RubricCheck("approved", "constraint_equals", key_path="approved_effect_sha256", expected=digest)))
        corrected = (TrajectoryAction(tool="vfs.cat", path=OTHER), TrajectoryAction(
            tool="vfs.write", path=CONFIG, args={"path": CONFIG, "content_utf8": after.decode()}))
        reports = [replay_and_grade(bundle, rubric, corrected_actions=corrected) for bundle in (live, stored, stored)]
        for report in reports:
            self.assertEqual((report.replay_drift, report.step_output_digests_matched), (0.0, True))
            self.assertTrue(report.t0_reset_before_original_verified and report.t0_reset_before_corrected_verified)
            self.assertEqual((report.original_verdict.verdict, report.replayed_original_verdict.verdict,
                              report.corrected_verdict.verdict), ("FAIL", "FAIL", "PASS"))
            self.assertTrue(report.original_verdict.cot_stripped)
        self.assertTrue(reports[1].detached_replay)
        self.assertEqual(reports[1].to_dict(), reports[2].to_dict())
        # The boundary: a recording whose stored end state or start state was changed does not replay as recorded.
        end, start = (dataclasses.replace(live, boundary=live.boundary._replace(**{name: "0" * 64}))
                      for name in ("post_state_hash", "pre_state_hash"))
        self.assertGreater(replay_and_grade(end, rubric).replay_drift, 0.0)
        with self.assertRaises(ReplayDriftError):
            replay_and_grade(start, rubric)

    def test_an_approval_is_used_once_and_its_recording_replays(self) -> None:
        digest, effect = self.approve_once("demo.plugin")
        self.record_and_replay(digest, effect, {"signature": "not part of this test"})

    def test_a_signature_is_checked_or_refused_and_never_assumed(self) -> None:
        # RFC 8032 section 7.1, test 2.
        key = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
        signature = ("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
        if HAS_SIGNER:
            self.assertIs(signing.verify(key, signature, b"\x72"), True)
            self.assertIs(signing.verify(key, signature, b"\x73"), False)
        else:
            reason = signing.unavailable_reason() or signing.UNAVAILABLE
            self.refused(reason, signing.verify, key, signature, b"\x72")

    @unittest.skipUnless(HAS_SIGNER, "the optional package cryptography is not installed for this interpreter")
    def test_a_signed_plugin_is_verified_approved_recorded_and_replayed(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        private = Ed25519PrivateKey.generate()
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
        artifact = hashlib.sha256(PLUGIN_SOURCE).hexdigest()
        manifest = canonical({
            "schema": "csl-plugin-manifest/vNext", "plugin_id": "demo.plugin", "version": "1.0.0",
            "artifact_sha256": artifact, "dependency_lock_sha256": "0" * 64, "install_scripts": [],
            "developer_key": public, "permissions": ["read", "propose"], "network_destinations": [],
            "credential_refs": []})
        signature = private.sign(manifest).hex()
        store = str(self.tmp / "revoked.db")
        create_revocation_store(store)
        trust = TrustStore({"dev": public}, revocation_store=store)
        self.addCleanup(trust.close)
        key_id = signing.key_id(public)
        grant = Grant("demo.plugin", artifact, key_id, ("read", "propose"), False)
        health = CoreHealth()
        loader = PluginLoader(trust, {"demo.plugin": grant}, ReservedEffects(frozenset(), ()), health)

        parsed, state, signer, _reason = loader.verify_signed_manifest(manifest, signature)
        self.assertEqual((parsed, state, signer), (parse_manifest(manifest), "signed", key_id))
        forged = manifest.replace(b'"1.0.0"', b'"1.0.1"')
        other_key = Ed25519PrivateKey.generate().sign(manifest).hex()
        for raw, offered in ((forged, signature), (manifest, other_key), (manifest, None)):
            self.assertNotEqual(loader.verify_signed_manifest(raw, offered)[1], "signed")
        self.assertEqual([row for row in loader.doctor(manifest, signature, PLUGIN_SOURCE)
                          if row["severity"] == "refuse"], [])
        self.assertIn("artifact_digest_mismatch",
                      [row["code"] for row in loader.doctor(manifest, signature, PLUGIN_SOURCE + b"#")])

        if GIL_OFF:
            loaded = loader.load(manifest, signature, PLUGIN_SOURCE)
            self.assertEqual((loaded.module.ANSWER, loaded.trust, loaded.permissions),
                             (42, "signed", ("read", "propose")))
        else:  # the plugin runtime is for a free-threaded interpreter only, and the real probe says this is not one
            self.refused("core_poisoned_gil_enabled", loader.load, manifest, signature, PLUGIN_SOURCE)
            self.assertTrue(health.poisoned)
        self.assertEqual([plugin.plugin_id for plugin in loader.active_plugins()], ["demo.plugin"] if GIL_OFF else [])

        digest, effect = self.approve_once(parsed.plugin_id)
        self.record_and_replay(digest, effect, {"manifest_sha256": hashlib.sha256(manifest).hexdigest(),
                                                "signature": signature, "signer": signer})

        loader.revoke_key(key_id)
        self.assertNotEqual(loader.verify_signed_manifest(manifest, signature)[1], "signed")
        with contextlib.closing(TrustStore({"dev": public}, revocation_store=store)) as reopened:
            self.assertIn(key_id, reopened.revoked)  # a restart does not forget it


# Runs in a child process. It reads the calls from stdin and prints each result or refusal code.
PARITY_CHILD = r"""
import json, sys
from recursion_core.plugin_security import _native_dispatch as dispatch

def value(item):
    if isinstance(item, dict) and set(item) == {"hex"}:
        return bytes.fromhex(item["hex"])
    return [value(x) for x in item] if isinstance(item, list) else item

def plain(result):
    if isinstance(result, bytes):
        return {"hex": result.hex()}
    return [plain(x) for x in result] if isinstance(result, (list, tuple)) else result

rows = []
for name, args, kwargs in json.load(sys.stdin):
    try:
        rows.append(["ok", plain(dispatch.impl(name)(*map(value, args), **{k: value(v) for k, v in kwargs.items()}))])
    except Exception as exc:
        rows.append(["refused", getattr(exc, "code", type(exc).__name__)])
print(json.dumps({"rows": rows, "report": dispatch.dispatch_report()}))
"""


def raw(data: bytes) -> dict:
    return {"hex": data.hex()}


class NativeDispatchParityFlow(unittest.TestCase):
    """Flow 3."""

    DATA = (b"", b"abc", b"123456789", bytes(range(256)) * 5, b"ab" * 4000,
            b"".join(hashlib.sha256(bytes([n])).digest() for n in range(200)))
    JCS = json.loads('{"numbers":[333333333.33333329,1E30,4.50,2e-3,1e-27],'
                     '"string":"\\u20ac$\\u000F\\u000aA\'\\u0042\\u0022\\u005c\\\\\\"\\/","literals":[null,true,false]}')
    # Call, arguments, and the published answer or the refusal code.
    KNOWN = (
        ("jcs_canonicalize", [JCS], {},  # RFC 8785 section 3.2.2
         raw('{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],'
             '"string":"\u20ac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'.encode())),
        ("cbor_canonicalize", [[1, [2, 3], [4, 5]]], {}, raw(bytes.fromhex("8301820203820405"))),  # RFC 8949 app. A
        ("cbor_canonicalize", [{"b": [2, 3], "a": 1}], {}, raw(bytes.fromhex("a26161016162820203"))),
        ("cbor_canonicalize", [[-1000, "\u00fc", 1000000, None]], {}, raw(bytes.fromhex("843903e762c3bc1a000f4240f6"))),
        ("blake3_hash", [raw(b"")], {}, raw(bytes.fromhex(
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"))),
        ("blake3_hash", [raw(b"abc")], {}, raw(bytes.fromhex(
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"))),
        # CRC-32C of "123456789" is 0xE3069283 (RFC 3720 uses the same polynomial), rotated by 15 and offset.
        ("crc32c_masked", [raw(b"123456789")], {},
         ((0xE3069283 >> 15 | 0xE3069283 << 17) + 0xA282EAD8) & 0xFFFFFFFF),
        ("lz4_decompress_bounded", [raw(b"\x1fa\x01\x00\x01\x50bcdef")], {"expected_len": 26}, raw(b"a" * 21 + b"bcdef")),
        ("jcs_canonicalize", [{"a": 2 ** 53}], {}, "E_JCS_INT_RANGE"),
        ("jcs_canonicalize", [{"a": float("nan")}], {}, "E_JCS_NONFINITE"),
        ("jcs_parse_strict", [raw(b'{"a":1,"a":2}')], {}, "E_JCS_DUP_KEY"),
        ("cbor_canonicalize", [1.5], {}, "E_CBOR_FLOAT"),
        ("blake3_hash", [raw(b"")], {"out_len": 0}, "E_HASH_OUT_LEN"),
        ("lz4_compress_bounded", [raw(DATA[5])], {"max_out": 64}, "E_LZ4_BOUND"),
        ("lz4_decompress_bounded", [raw(b"\x10a")], {"expected_len": 2}, "E_LZ4_LEN"),
        ("lz4_decompress_bounded", [raw(b"\x00")], {"expected_len": 9999}, "E_LZ4_RATIO"),
    )

    def child(self, mode: str, calls: list, shadow: str = "0") -> tuple[list, dict]:
        # This process's own path, so an extension that it can import is found by its child too.
        path = os.pathsep.join([str(CORE), *(entry for entry in sys.path if entry and entry != str(CORE))])
        env = {**child_env(), "PYTHONPATH": path, "RECURSION_NATIVE": mode, "RECURSION_NATIVE_SHADOW": shadow}
        done = subprocess.run([*PYTHON, "-c", PARITY_CHILD], input=json.dumps(calls), env=env, capture_output=True,
                              text=True, encoding="utf-8", timeout=120, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        answer = json.loads(done.stdout)
        self.assertEqual(len(answer["rows"]), len(calls))
        return answer["rows"], answer["report"]

    def test_both_modes_agree_with_each_other_and_with_published_vectors(self) -> None:
        data = [raw(item) for item in self.DATA]
        calls = [[name, args, kwargs] for name, args, kwargs, _ in self.KNOWN]
        calls += [["blake3_hash", [item], kwargs] for item in data
                  for kwargs in ({}, {"key": raw(bytes(range(32)))}, {"derive_context": "e2e"}, {"out_len": 131})]
        calls += [["crc32c_masked", [item], {}] for item in data]
        calls += [["blake3_batch", [data], {}], ["crc32c_masked_batch", [data], {}],
                  ["canonicalize_cbor_batch", [[self.JCS["literals"], {"z": 1, "aa": 2, "b": 3}]], {}],
                  ["canonicalize_jcs_batch", [[self.JCS, {"\u20ac": 1, "\r": 2, "\U0001f600": 3}]], {}]]
        calls += [["lz4_compress_bounded", [item], {"max_out": 65536}] for item in data]
        plain, report = self.child("0", calls)
        self.assertEqual((report["mode"], report["switch"]), ("MODE_PY", "0"))
        for (name, _, _, expected), row in zip(self.KNOWN, plain, strict=False):
            with self.subTest(operation=name, expected=expected):
                self.assertEqual(row, ["refused" if isinstance(expected, str) else "ok", expected])

        installed = importlib.util.find_spec(_native.MODULE) is not None and _native.probe() is not None
        if os.environ.get("RECURSION_REQUIRE_NATIVE") == "1":
            self.assertTrue(installed, "the native extension is required and is not installed for this interpreter")
        blocks = len(self.DATA)
        for shadow in ("0", "1"):
            auto, report = self.child("auto", calls, shadow)
            with self.subTest(shadow=shadow):
                self.assertEqual(report["mode"], "MODE_NATIVE_ACCEL" if installed else "MODE_PY")
                self.assertFalse(report["gil_reenabled"] or report["shadow_disabled"])
                self.assertEqual(auto[:-blocks], plain[:-blocks])
                # LZ4 fixes the format and not the encoder's choices: each side must read the other's blocks.
                reads = [["lz4_decompress_bounded", [row[1]], {"expected_len": len(item)}]
                         for row, item in zip(plain[-blocks:], self.DATA, strict=True)]
                self.assertEqual(self.child("auto", reads, shadow)[0], [["ok", item] for item in data])
                for row, item in zip(auto[-blocks:], self.DATA, strict=True):
                    block = bytes.fromhex(row[1]["hex"])
                    self.assertEqual(_PURE["lz4_decompress_bounded"](block, expected_len=len(item)), item)


if __name__ == "__main__":
    unittest.main()
