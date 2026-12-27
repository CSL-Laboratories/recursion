"""Offline acceptance tests for PQ admission and relay-first delivery."""

import inspect
import io
import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, call, patch

from recursion_core import mesh
from recursion_core.mesh import E_MESH_PQ_DEGRADED, E_RELAY_FIRST_STALL, MeshError
from recursion_core.mesh.pq_transport import (
    PeerState,
    PqTransportSession,
    QuicHandshake,
    RelayPathOutcome,
    RosenpassStatus,
    probe_transport_engines,
)
from recursion_core.remote import __main__ as remote_cli
from recursion_core.remote import relay


PEER_KEY = "ab" * 32
OTHER_KEY = "cd" * 32
STRICT = RosenpassStatus(
    active=True, mode="strict", psk_age_s=10.0, rotation_interval_s=120.0, wireguard_pq=True,
)
HYBRID = QuicHandshake(
    iroh_version="1.7.0", key_exchange_group="X25519MLKEM768", peer_key_hex=PEER_KEY,
)
SYMMETRIC_NAT = RelayPathOutcome(
    relay_first_byte_ms=49.999, waited_for_hole_punch=False, direct_punch_ok=False,
)


class PqTransportTests(unittest.TestCase):
    def _open_session(self, status=STRICT, sink=None):
        session = PqTransportSession("peer", expected_peer_key_hex=PEER_KEY, plane_b_sink=sink)
        session.complete_pq_handshake(status, HYBRID)
        self.assertIs(session.state, PeerState.PQ_HANDSHAKE_OK)
        self.assertIs(session.tunnel_open, True)
        self.assertIsNone(session.active_path)
        self.assertEqual(session.sent_frames, [])
        return session

    @contextmanager
    def _degraded(self, session, *, committed=(), relay_first=False):
        start = len(session.plane_b_events)
        with self.assertRaises(MeshError) as raised:
            yield
        self.assertEqual(raised.exception.code, E_MESH_PQ_DEGRADED)
        self.assertIs(session.tunnel_open, False)
        self.assertIs(session.state, PeerState.DEGRADED_CLOSED)
        self.assertIsNone(session.active_path)
        self.assertEqual(session.sent_frames, list(committed))

        events = session.plane_b_events[start:]
        expected = ["relay_up", "pq_degraded"] if relay_first else ["pq_degraded"]
        self.assertEqual([event["event"] for event in events], expected)
        self.assertEqual(events[-1]["state"], PeerState.DEGRADED_CLOSED.value)
        self.assertEqual(events[-1]["code"], E_MESH_PQ_DEGRADED)
        self.assertIs(events[-1]["ok"], False)

    def test_rosenpass_stall_no_downgrade(self):
        """AT-W32C-01. A stalled PSK closes even an already open tunnel."""
        grace = STRICT.rotation_interval_s + 60.0
        overdue = replace(STRICT, psk_age_s=grace + 0.001)
        classical = replace(HYBRID, key_exchange_group="X25519")
        events = []
        session = self._open_session(replace(STRICT, psk_age_s=grace), events.append)
        with self._degraded(session):
            session.complete_pq_handshake(overdue, classical)
        self.assertEqual(events, session.plane_b_events)
        self.assertEqual(events[-1]["detail"], "PSK rotation overdue")
        with self._degraded(session):
            session.send_relay_first(b"blocked", SYMMETRIC_NAT, watchdog=STRICT)

        for case, status, handshake in (
            ("overdue PSK alone", overdue, HYBRID),
            ("permissive", replace(STRICT, mode="permissive"), HYBRID),
            ("inactive", replace(STRICT, active=False), HYBRID),
            ("classical WireGuard", replace(STRICT, wireguard_pq=False), HYBRID),
            ("classical QUIC", STRICT, classical),
            ("early data requested", STRICT, replace(HYBRID, zero_rtt_requested=True)),
            ("early data attempted", STRICT, replace(HYBRID, zero_rtt_attempted=True)),
            ("wrong QUIC peer", STRICT, replace(HYBRID, peer_key_hex=OTHER_KEY)),
        ):
            with self.subTest(case=case):
                session = PqTransportSession("peer", expected_peer_key_hex=PEER_KEY)
                with self._degraded(session):
                    session.complete_pq_handshake(status, handshake)

        session = self._open_session()
        with self._degraded(session):
            session.send_relay_first(b"early", SYMMETRIC_NAT, watchdog=STRICT, zero_rtt=True)

        # Exercise each send guard with an otherwise usable authenticated path.
        session = self._open_session()
        session.send_relay_first(b"first", SYMMETRIC_NAT, watchdog=STRICT)
        with self._degraded(session, committed=[b"first"]):
            session.send_data(b"early", watchdog=STRICT, zero_rtt=True)

        session = self._open_session()
        session.send_relay_first(b"first", SYMMETRIC_NAT, watchdog=STRICT)
        with self._degraded(session, committed=[b"first"]):
            session.send_data(b"blocked", watchdog=overdue)

        # The relay commits before the direct identity check. No direct frame may follow.
        session = self._open_session()
        wrong_peer = replace(SYMMETRIC_NAT, direct_punch_ok=True, direct_peer_key_hex=OTHER_KEY)
        with self._degraded(session, committed=[b"relay"], relay_first=True):
            session.send_relay_first(b"relay", wrong_peer, watchdog=STRICT)
        with self._degraded(session, committed=[b"relay"]):
            session.send_data(b"blocked", watchdog=STRICT)

    def test_relay_watchdog_and_terminal_closure(self):
        for options in ({}, {"watchdog": object()}, {"watchdog": replace(STRICT, active=False)},
                        {"watchdog": replace(STRICT, psk_age_s=181)}):
            session = self._open_session()
            with self._degraded(session):
                session.send_relay_first(b"blocked", SYMMETRIC_NAT, **options)
            with self._degraded(session):
                session.complete_pq_handshake(STRICT, HYBRID)
        for interval in (False, True, 0, -1, float("nan"), float("inf"), 3600.001):
            session = self._open_session()
            with self._degraded(session):
                session.send_relay_first(b"x", SYMMETRIC_NAT, watchdog=replace(STRICT, rotation_interval_s=interval))
        self._open_session(replace(STRICT, rotation_interval_s=3600))

    def test_input_types_and_peer_keys(self):
        for key in (None, PEER_KEY.upper(), PEER_KEY[:-1], "z" * 64, PEER_KEY + "\n", b"a" * 64):
            with self.assertRaises(MeshError) as raised:
                PqTransportSession("peer", key)
            self.assertEqual(raised.exception.code, E_MESH_PQ_DEGRADED)
            session = self._open_session()
            with self._degraded(session):
                session.complete_pq_handshake(STRICT, replace(HYBRID, peer_key_hex=key))
            session = self._open_session()
            with self._degraded(session, committed=[b"x"], relay_first=True):
                path = replace(SYMMETRIC_NAT, direct_peer_key_hex=key, direct_punch_ok=True)
                session.send_relay_first(b"x", path, watchdog=STRICT)
        session = self._open_session()
        with self._degraded(session):
            session.complete_pq_handshake(STRICT, object())
        for payload, path in ((b"x", object()), (bytearray(b"x"), SYMMETRIC_NAT)):
            session = self._open_session()
            with self._degraded(session):
                session.send_relay_first(payload, path, watchdog=STRICT)
        session = self._open_session()
        session.send_relay_first(b"x", SYMMETRIC_NAT, watchdog=STRICT)
        with self._degraded(session, committed=[b"x"]):
            session.send_data(bytearray(b"x"), watchdog=STRICT)

    def test_symmetric_nat_relay_first(self):
        """AT-W32C-02. A failed punch never delays or fails relay delivery."""
        events = []
        session = self._open_session(sink=events.append)
        payload = b"first byte over relay"
        self.assertLess(SYMMETRIC_NAT.relay_first_byte_ms, 50.0)
        self.assertIs(session.send_relay_first(payload, SYMMETRIC_NAT, watchdog=STRICT), PeerState.RELAY_ONLY)
        self.assertIs(session.state, PeerState.RELAY_ONLY)
        self.assertIs(session.tunnel_open, True)
        self.assertEqual(session.active_path, "relay")
        self.assertEqual(session.sent_frames, [payload])
        self.assertEqual(events, session.plane_b_events)
        self.assertEqual([e["event"] for e in events], ["pq_handshake_ok", "relay_up", "relay_only"])
        for event in events:
            self.assertIs(event["ok"], True)
            self.assertEqual(event["code"], "")
        session.send_data(b"next", watchdog=STRICT)
        self.assertEqual(session.sent_frames, [payload, b"next"])

        for path in (
            replace(SYMMETRIC_NAT, waited_for_hole_punch=True),
            replace(SYMMETRIC_NAT, relay_first_byte_ms=50.0),
            replace(SYMMETRIC_NAT, relay_first_byte_ms=50.001),
        ):
            with self.subTest(stall=path):
                session = self._open_session()
                with self.assertRaises(MeshError) as raised:
                    session.send_relay_first(payload, path, watchdog=STRICT)
                self.assertEqual(raised.exception.code, E_RELAY_FIRST_STALL)
                self.assertEqual(session.sent_frames, [])
                self.assertIsNone(session.active_path)
                self.assertIs(session.state, PeerState.PQ_HANDSHAKE_OK)
                self.assertEqual([e["event"] for e in session.plane_b_events],
                                 ["pq_handshake_ok", "relay_first_stall"])
                event = session.plane_b_events[-1]
                self.assertEqual(event["code"], E_RELAY_FIRST_STALL)
                self.assertIs(event["ok"], False)

        session = self._open_session()
        direct = replace(SYMMETRIC_NAT, direct_punch_ok=True, direct_peer_key_hex=PEER_KEY)
        self.assertIs(session.send_relay_first(payload, direct, watchdog=STRICT), PeerState.DIRECT_UP)
        self.assertIs(session.state, PeerState.DIRECT_UP)
        self.assertEqual(session.active_path, "direct")
        self.assertEqual(session.sent_frames, [payload])
        self.assertEqual([e["event"] for e in session.plane_b_events],
                         ["pq_handshake_ok", "relay_up", "direct_up"])
        session.send_data(b"direct", watchdog=STRICT)
        self.assertEqual(session.sent_frames, [payload, b"direct"])

        for key in (OTHER_KEY, None):
            with self.subTest(direct_peer_key_hex=key):
                session = self._open_session()
                with self._degraded(session, committed=[payload], relay_first=True):
                    session.send_relay_first(payload, replace(direct, direct_peer_key_hex=key), watchdog=STRICT)

    def test_watchdog_closes_while_relay_sink_yields(self):
        failed = replace(STRICT, active=False)

        def sink(record):
            delivered.append(record)
            if record["event"] == "relay_up":
                # Keep the sender inside its callback until the watchdog returns.
                gate.wait()
                gate.wait()

        with ThreadPoolExecutor(max_workers=1) as workers:
            for trial in range(100):
                gate = threading.Barrier(2, timeout=5)
                delivered = []
                session = self._open_session(sink=sink)
                sender = workers.submit(session.send_relay_first, b"first", SYMMETRIC_NAT, watchdog=STRICT)
                gate.wait()
                with self.assertRaises(MeshError) as raised:
                    session.check_rosenpass_watchdog(failed)
                gate.wait()
                self.assertEqual(raised.exception.code, E_MESH_PQ_DEGRADED)
                self.assertIs(sender.result(), PeerState.RELAY_ONLY)
                self.assertEqual((session.state, session.tunnel_open, session.active_path),
                                 (PeerState.DEGRADED_CLOSED, False, None), trial)
                self.assertEqual(session.sent_frames, [b"first"])
                self.assertEqual(delivered, session.plane_b_events)
                self.assertEqual([e["event"] for e in delivered],
                                 ["pq_handshake_ok", "relay_up", "relay_only", "pq_degraded"])

    def test_lazy_engine_probe_and_remote_cli_relay_untouched(self):
        available = {"netbird": "netbird", "iroh": "iroh"}
        which = Mock(side_effect=available.get)
        with (
            patch("shutil.which", side_effect=AssertionError("unexpected PATH lookup")),
            patch("subprocess.run", side_effect=AssertionError("unexpected engine invocation")),
        ):
            self.assertEqual(probe_transport_engines(which=which),
                             {"netbird": True, "rosenpass": False, "iroh": True})
            self.assertCountEqual(which.call_args_list, [call("netbird"), call("rosenpass"), call("iroh")])
            available.clear()
            self.assertEqual(probe_transport_engines(which=which),
                             {"netbird": False, "rosenpass": False, "iroh": False})

        self.assertIn("from .relay import main", inspect.getsource(remote_cli).splitlines())
        self.assertEqual(inspect.getsource(remote_cli._relay_main),
                         "def _relay_main(argv: list[str]) -> int:\n    return main(argv)\n")
        self.assertIs(remote_cli.main, relay.main)
        self.assertIn('RELAY_COMMAND = "recursiond relay"', inspect.getsource(relay).splitlines())
        self.assertEqual(
            inspect.getsource(relay.main).splitlines()[-1],
            "    return relay.serve(sys.stdin.buffer if stdin is None else stdin, "
            "sys.stdout.buffer if stdout is None else stdout)",
        )

        output = io.StringIO()
        with (
            patch("shutil.which", return_value=None),
            patch("subprocess.run", side_effect=AssertionError("unexpected engine invocation")),
            patch.object(mesh, "cli_main", wraps=mesh.cli_main) as cli_main,
            patch.object(remote_cli, "main", return_value=relay.EXIT_STREAM) as relay_main,
            redirect_stdout(output),
        ):
            self.assertEqual(remote_cli._dispatch(["mesh", "--status"]), 0)
            cli_main.assert_called_once_with(["--status"])
            relay_main.assert_not_called()
            status = json.loads(output.getvalue())
            self.assertEqual(set(status), {"transport", "store", "storm"})
            self.assertEqual(status["transport"], {"netbird": False, "rosenpass": False, "iroh": False})
            argv = ["relay", "--key-label", "test"]
            self.assertEqual(remote_cli._dispatch(argv), relay.EXIT_STREAM)
            relay_main.assert_called_once_with(argv)
            cli_main.assert_called_once_with(["--status"])


class MeshCliOperationsTests(unittest.TestCase):
    USAGE = "E_MESH_CLI_USAGE"

    def _dispatch(self, command, doc, error=None, *, from_file=False):
        raw = doc if isinstance(doc, bytes) else json.dumps(doc, ensure_ascii=False).encode("utf-8")
        output = io.StringIO()
        with redirect_stdout(output):
            if from_file:
                with TemporaryDirectory() as tmp:
                    path = Path(tmp) / "request.json"
                    path.write_bytes(raw)
                    rc = remote_cli._dispatch(["mesh", command, str(path)])
            else:
                with io.TextIOWrapper(io.BytesIO(raw), encoding="utf-8") as stdin, patch("sys.stdin", stdin):
                    rc = remote_cli._dispatch(["mesh", command, "-"])
                    self.assertFalse(stdin.closed)
        expected = 0 if error is None else (2 if error == self.USAGE else 1)
        self.assertEqual(rc, expected, output.getvalue())
        result = json.loads(output.getvalue())
        self.assertIs(result["ok"], error is None)
        if error is not None:
            self.assertEqual(result["code"], error)
            self.assertIsInstance(result["detail"], str)
        return result

    def test_status_aliases_and_command_arity(self):
        with patch("shutil.which", return_value=None), patch("importlib.util.find_spec", return_value=None):
            for option in ("status", "--status"):
                with self.subTest(option=option), redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(remote_cli._dispatch(["mesh", option]), 0)
                    self.assertEqual(json.loads(output.getvalue()), {
                        "transport": {"netbird": False, "rosenpass": False, "iroh": False},
                        "store": {"automerge": False, "blake3": False},
                        "storm": {"git": False, "gittuf": False, "etcdctl": False},
                    })
        for args in ([], ["unknown", "-"], ["status", "-"], ["sync-status"], ["check-fence", "-", "-"]):
            with self.subTest(args=args), patch("sys.stdin", io.StringIO("unread")) as stdin:
                self.assertEqual(remote_cli._dispatch(["mesh", *args]), 2)
                self.assertEqual(stdin.tell(), 0)

    def _probe(self):
        return {"peer_id": "peer", "expected_peer_key_hex": PEER_KEY,
                "rosenpass": asdict(STRICT), "quic": asdict(HYBRID)}

    def test_transport_probe_handshake_and_relay_first(self):
        doc = self._probe()
        result = self._dispatch("transport-probe", doc)
        self.assertEqual(result["state"], "pq_handshake_ok")
        self.assertIsNone(result["active_path"])
        direct = replace(SYMMETRIC_NAT, direct_punch_ok=True, direct_peer_key_hex=PEER_KEY)
        for path, state, active in ((SYMMETRIC_NAT, "relay_only", "relay"), (direct, "direct_up", "direct")):
            with self.subTest(state=state):
                doc["relay"] = asdict(path)
                if path.direct_punch_ok:
                    doc["payload_hex"] = b"first".hex()
                result = self._dispatch("transport-probe", doc, from_file=path.direct_punch_ok)
                self.assertEqual(result["peer_id"], "peer")
                self.assertIs(result["tunnel_open"], True)
                self.assertEqual((result["state"], result["active_path"]), (state, active))
                self.assertEqual([e["event"] for e in result["events"]], ["pq_handshake_ok", "relay_up", state])

    def test_transport_probe_requires_boolean_flags(self):
        for section, field, value in (
            ("rosenpass", "active", 1),
            ("rosenpass", "wireguard_pq", "yes"),
            ("quic", "zero_rtt_requested", "yes"),
            ("quic", "zero_rtt_attempted", 0),
            ("relay", "waited_for_hole_punch", "no"),
            ("relay", "direct_punch_ok", "yes"),
        ):
            with self.subTest(section=section, field=field):
                doc = dict(self._probe(), relay=asdict(SYMMETRIC_NAT))
                doc[section][field] = value
                self._dispatch("transport-probe", doc, self.USAGE)

    def test_transport_probe_optional_flags(self):
        doc = dict(self._probe(), relay=None)
        del doc["quic"]["zero_rtt_requested"], doc["quic"]["zero_rtt_attempted"]
        self.assertEqual(self._dispatch("transport-probe", doc)["state"], "pq_handshake_ok")

    def test_transport_probe_degraded(self):
        for change in ({"rosenpass": asdict(replace(STRICT, active=False))},
                       {"quic": asdict(replace(HYBRID, key_exchange_group="X25519"))}):
            with self.subTest(change=change):
                self._dispatch("transport-probe", self._probe() | change, E_MESH_PQ_DEGRADED)

    def _shard(self):
        return {"project_id": "demo", "doc_kind": "notes", "mutations": [
            {"doc_path": "notes/plan.txt", "op_kind": "char_crdt", "valid_time_ms": 1,
             "record_time_ms": 2, "payload": {"text": "caf\u00e9"}},
        ]}

    def test_sync_status_unavailable_stdin(self):
        for stdin in (None, object()):
            with self.subTest(stdin=stdin), patch("sys.stdin", stdin):
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(mesh.cli_main(["sync-status", "-"]), 2)
                self.assertEqual(json.loads(output.getvalue()), {
                    "ok": False, "code": self.USAGE, "detail": "stdin unavailable",
                })
                result = self._dispatch("sync-status", self._shard(), from_file=True)
                self.assertEqual(result["mutations"], 1)

    def test_sync_status_mutation_types(self):
        invalid_times = ("yesterday", True, False, None, 1.5)
        for field, values in (
            ("valid_time_ms", invalid_times),
            ("record_time_ms", invalid_times),
            ("payload", (None, "text", 1, [])),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    doc = self._shard()
                    doc["mutations"][0][field] = value
                    self._dispatch("sync-status", doc, self.USAGE)

    def test_sync_status_mutations_and_inventory(self):
        a, b, c = ("11" * 32, "22" * 32, "33" * 32)
        doc = self._shard()
        doc["mutations"].append(dict(doc["mutations"][0], record_time_ms=3, payload={"text": "next"}))
        doc.update(local_keys=[a, b], peer_keys=[b, c])
        result = self._dispatch("sync-status", doc, from_file=True)
        self.assertEqual((result["shard"], result["mutations"]), ("demo/notes", 2))
        self.assertEqual(set(result["engines"]), {"blake3", "automerge"})
        self.assertNotIn("synced_bytes", result)
        self.assertEqual(result["reconcile"], {
            "method": "iblt", "poison_detected": False, "local_only": [a], "peer_only": [c],
        })

    def test_sync_status_source_refusal_and_unavailable_binding(self):
        doc = self._shard()
        doc["mutations"][0]["doc_path"] = "module.py"
        self._dispatch("sync-status", doc, mesh.E_MESH_CHAR_CRDT_BANNED)
        with patch("importlib.util.find_spec", return_value=None):
            self._dispatch("sync-status", dict(self._shard(), sync=True), mesh.E_MESH_STORE2_UNAVAILABLE)

    def test_sync_status_reports_export_length(self):
        from recursion_core.mesh.two_store_sync import Store2ShardManager

        with patch.object(Store2ShardManager, "sync_shard", autospec=True, return_value=b"snapshot") as sync:
            result = self._dispatch("sync-status", dict(self._shard(), sync=True))
        self.assertEqual(sync.call_args.args[1:], ("demo", "notes"))
        self.assertEqual(result["synced_bytes"], len(b"snapshot"))

    def _chain(self, ref, *entries):
        return {"ref_key": ref, "mtls_verified": True, "entries": [
            {"seq": e.seq, "epoch": e.epoch, "ref_name_hash_hex": e.ref_name_hash.hex(),
             "target_oid_hex": e.target_oid.hex(), "prev_digest_hex": e.prev_digest.hex()}
            for e in entries
        ]}

    def test_check_fence_golden_chain(self):
        from recursion_core.mesh import storm_rsl
        from recursion_core.mesh.tests.test_storm_rsl import GENESIS, GOLDEN_RSL_STEP2_DIGEST_HEX, STEP2

        ref = "refs/heads/golden"
        doc = self._chain(ref, GENESIS, STEP2)
        # The vectors specify a synthetic 0x11 hash. Only supply that name binding for this vector.
        self._dispatch("check-fence", doc, mesh.E_RSL_FENCE_STALE)
        with patch.object(storm_rsl, "_ref_hash", side_effect={ref: GENESIS.ref_name_hash}.__getitem__):
            self.assertEqual(self._dispatch("check-fence", doc, from_file=True), {
                "ok": True, "ref_key": ref, "revision": 2, "entries": 2,
                "head_digest_hex": GOLDEN_RSL_STEP2_DIGEST_HEX,
            })

    def test_check_fence_real_ref_binding_sequence_and_mtls(self):
        from recursion_core.mesh.storm_rsl import rsl_entry_digest
        from recursion_core.mesh.tests.test_storm_rsl import GENESIS, STEP2

        ref = "refs/heads/main"
        first = replace(GENESIS, ref_name_hash=sha256(ref.encode()).digest())
        second = replace(STEP2, ref_name_hash=first.ref_name_hash, prev_digest=rsl_entry_digest(first))
        doc = self._chain(ref, first, second)
        self.assertEqual(self._dispatch("check-fence", doc), {
            "ok": True, "ref_key": ref, "revision": 2, "entries": 2,
            "head_digest_hex": rsl_entry_digest(second).hex(),
        })
        missing = doc.copy()
        del missing["mtls_verified"]
        self._dispatch("check-fence", missing, self.USAGE)
        for value in ("yes", 1, None):
            with self.subTest(mtls_verified=value):
                self._dispatch("check-fence", dict(doc, mtls_verified=value), self.USAGE)
        self._dispatch("check-fence", dict(doc, mtls_verified=False), mesh.E_RSL_FENCE_STALE)
        self._dispatch("check-fence", dict(doc, ref_key="refs/heads/other"), mesh.E_RSL_FENCE_STALE)
        self._dispatch("check-fence", self._chain(ref, first, replace(second, seq=3)), mesh.E_RSL_FENCE_STALE)

    def test_verify_dsse_quorum(self):
        from recursion_core.mesh import hw_dsse_multisig
        from recursion_core.mesh.tests.test_hw_dsse_multisig import GOLDEN_PAE_SHA256_HEX, _quorum
        from recursion_core.plugin_security import signing

        envelope, record = _quorum()
        doc = {"envelope": envelope, "policies": [asdict(record)]}
        native_verify = getattr(hw_dsse_multisig._engine(), "ed25519_verify_strict", None)
        if not callable(native_verify) and not signing.backend_available():
            self._dispatch("verify-dsse", doc, mesh.E_MULTISIG_BACKEND_UNAVAILABLE)
            return
        self.assertEqual(self._dispatch("verify-dsse", doc, from_file=True), {
            "ok": True, "policy_rsl_entry": record.policy_rsl_entry, "m": 3, "n": 5,
            "verified_principals": list(record.principals[:3]),
            "verified_keyids": [key.keyid for key in record.pinned_keys],
            "pae_sha256_hex": GOLDEN_PAE_SHA256_HEX,
        })

    def test_verify_dsse_refuses_threshold_and_unsigned_policy(self):
        from recursion_core.mesh.tests.test_hw_dsse_multisig import _quorum

        envelope, record = _quorum()
        doc = {"envelope": envelope, "policies": [asdict(record)]}
        banned = dict(envelope, threshold_scheme="frost")
        self._dispatch("verify-dsse", dict(doc, envelope=banned), mesh.E_MULTISIG_BANNED_THRESHOLD)
        self._dispatch("verify-dsse", dict(doc, policies=doc["policies"] * 2), self.USAGE)
        policy = doc["policies"][0]
        del policy["signature_verified"]
        self._dispatch("verify-dsse", doc, self.USAGE)
        for value in ("yes", 1, None):
            with self.subTest(signature_verified=value):
                policy["signature_verified"] = value
                self._dispatch("verify-dsse", doc, self.USAGE)
        policy["signature_verified"] = False
        self._dispatch("verify-dsse", doc, mesh.E_MULTISIG_THRESHOLD_UNMET)

    def test_strict_json_and_byte_limit(self):
        # An otherwise valid shard makes acceptance of ignored fields observable.
        prefix = b'{"project_id":"demo","doc_kind":"notes","extra":'
        for invalid in (b'{"k":1,"k":2}', b"NaN", b"Infinity", b"-Infinity", b"1e999", b'"\xff"', b""):
            with self.subTest(invalid=invalid):
                self._dispatch("sync-status", prefix + invalid + b"}", self.USAGE)
        for raw in (b"{", b"[]", b"null", b'{"envelope":{},"policies":[],"envelope":{}}'):
            with self.subTest(raw=raw):
                self._dispatch("verify-dsse", raw, self.USAGE)
        exact = (prefix + b'"\xc3\xa9"}').ljust(1_048_576)
        for file_input in (False, True):
            with self.subTest(file_input=file_input):
                result = self._dispatch("sync-status", exact, from_file=file_input)
                self.assertEqual(result["mutations"], 0)
                self.assertNotIn("reconcile", result)
                self._dispatch("sync-status", exact + b" ", self.USAGE, from_file=file_input)

    def test_missing_input_file(self):
        with TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()) as output:
            rc = remote_cli._dispatch(["mesh", "sync-status", str(Path(tmp) / "missing.json")])
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(output.getvalue())["code"], self.USAGE)

    def test_usage_errors(self):
        probe = dict(self._probe(), relay=asdict(SYMMETRIC_NAT))
        for command, doc, changes in (
            ("transport-probe", probe, [
                {"peer_id": ""}, {"peer_id": 1}, {"expected_peer_key_hex": 3}, {"quic": []},
                {"rosenpass": None}, {"relay": []}, {"payload_hex": 4}, {"payload_hex": "xy"},
            ]),
            ("sync-status", self._shard(), [
                {"project_id": ""}, {"doc_kind": []}, {"mutations": {}}, {"mutations": [1]},
                {"mutations": [{}]}, {"sync": 1}, {"local_keys": []}, {"peer_keys": []},
                {"local_keys": "", "peer_keys": []}, {"local_keys": [], "peer_keys": ["xy"]},
                {"local_keys": [1], "peer_keys": []},
            ]),
            ("check-fence", {"ref_key": "main", "mtls_verified": True, "entries": [{}]}, [
                {"ref_key": 3}, {"entries": []}, {"entries": {}}, {"entries": [1]},
            ]),
            ("verify-dsse", {"envelope": {}, "policies": []}, [
                {"envelope": []}, {"policies": {}}, {"policies": [1]}, {"enforce_perf_budget": 0},
            ]),
        ):
            for change in changes:
                with self.subTest(command=command, change=change):
                    self._dispatch(command, doc | change, self.USAGE)


if __name__ == "__main__":
    unittest.main()
