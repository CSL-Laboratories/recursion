"""Deterministic, in-memory transport and policy-bound envelope contracts."""

import base64
import math
import sys
import unittest
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
from itertools import permutations
from pathlib import Path
from unittest.mock import Mock, patch

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from recursion_core.mesh import MeshError, hw_dsse_multisig as dsse
from recursion_core.mesh.pq_transport import (
    PeerState, PqTransportSession, QuicHandshake, RelayPathOutcome, RosenpassStatus,
)
from recursion_core.mesh.tests import test_hw_dsse_multisig as vectors


KEY = "0123456789abcdef" * 4
QUIC = QuicHandshake("1.7.0", "X25519MLKEM768", KEY)
STRICT = RosenpassStatus(True, "strict", 0, 120, True)
RELAY = RelayPathOutcome(0, False, False)
DIRECT = RelayPathOutcome(math.nextafter(50.0, 0), False, True, KEY)
INVALID_TIMES = (math.nan, math.inf, -math.inf, -1, -math.ulp(0.0), True, False, "1", None, 1 << 1024)


class Text(str):
    """Equal in value to a plain string, but not an exact wire type."""


def connected():
    session = PqTransportSession("peer", KEY)
    session.complete_pq_handshake(STRICT, QUIC)
    return session


class TransportContracts(unittest.TestCase):
    def assert_session(self, session, state, path, frames):
        self.assertIs(session.state, state)
        self.assertIs(session.tunnel_open, state not in (PeerState.PROBING, PeerState.DEGRADED_CLOSED))
        self.assertEqual(session.active_path, path)
        self.assertEqual(session.sent_frames, frames)

    @contextmanager
    def closed(self, session, detail, frames=(), *, relay_commit=False):
        start = len(session.plane_b_events)
        with self.assertRaises(MeshError) as caught:
            yield
        self.assertEqual(caught.exception.code, "E_MESH_PQ_DEGRADED")
        self.assertEqual(caught.exception.detail, detail)
        self.assert_session(session, PeerState.DEGRADED_CLOSED, None, list(frames))
        events = session.plane_b_events[start:]
        if relay_commit:
            self.assertEqual(events[:1], [{
                "event": "relay_up", "state": "relay_up", "peer_id": "peer",
                "ok": True, "code": "", "detail": "first frame sent",
            }])
            events = events[1:]
        self.assertEqual(events, [{
            "event": "pq_degraded", "state": "degraded_closed", "peer_id": "peer",
            "ok": False, "code": "E_MESH_PQ_DEGRADED", "detail": detail,
        }])

    def test_authentication_prerequisites_and_terminal_state(self):
        session = PqTransportSession("peer", KEY)
        session.check_rosenpass_watchdog(STRICT)
        self.assert_session(session, PeerState.PROBING, None, [])
        self.assertEqual(session.plane_b_events, [])
        with self.closed(session, "PQ handshake required"):
            session.send_relay_first(b"x", DIRECT, watchdog=STRICT)
        for session in (PqTransportSession("peer", KEY), connected()):
            with self.closed(session, "no authenticated path"):
                session.send_data(b"x", watchdog=STRICT)
            for _ in range(2):
                session.check_rosenpass_watchdog(STRICT)
                with self.closed(session, "session closed"):
                    session.complete_pq_handshake(STRICT, QUIC)
                with self.closed(session, "PQ handshake required"):
                    session.send_relay_first(b"x", RELAY, watchdog=STRICT)

    def test_rehandshake_revokes_path_without_losing_frames(self):
        for path, state, active in ((DIRECT, PeerState.DIRECT_UP, "direct"),
                                    (RELAY, PeerState.RELAY_ONLY, "relay")):
            with self.subTest(path=active):
                session = connected()
                self.assertIs(session.send_relay_first(b"a", path, watchdog=STRICT), state)
                session.send_data(b"b", watchdog=STRICT)
                self.assert_session(session, state, active, [b"a", b"b"])
                for _ in range(2):
                    session.complete_pq_handshake(STRICT, QUIC)
                    self.assert_session(session, PeerState.PQ_HANDSHAKE_OK, None, [b"a", b"b"])
                self.assertEqual([e["event"] for e in session.plane_b_events],
                                 ["pq_handshake_ok", "relay_up", state.value, "pq_handshake_ok", "pq_handshake_ok"])
                with self.closed(session, "no authenticated path", [b"a", b"b"]):
                    session.send_data(b"c", watchdog=STRICT)

    def test_reentrant_sink_sees_committed_order_and_cannot_edit_history(self):
        delivered = []

        def sink(event):
            delivered.append(event.copy())
            if event["event"] == "relay_up":
                with self.closed(session, "Rosenpass inactive", [b"a"]):
                    session.check_rosenpass_watchdog(replace(STRICT, active=False))
                self.assertEqual(len(delivered), 2)
            event.clear()

        session = PqTransportSession("peer", KEY, sink)
        session.complete_pq_handshake(STRICT, QUIC)
        session.send_relay_first(b"a", DIRECT, watchdog=STRICT)
        self.assertEqual(delivered, session.plane_b_events)
        self.assertEqual([e["state"] for e in delivered],
                         ["pq_handshake_ok", "relay_up", "direct_up", "degraded_closed"])
        self.assert_session(session, PeerState.DEGRADED_CLOSED, None, [b"a"])

    def test_watchdog_grace_is_inclusive_and_healthy_checks_are_silent(self):
        for interval in (math.ulp(0.0), 0.25, 120, 3600):
            for path, state, active in ((RELAY, PeerState.RELAY_ONLY, "relay"),
                                        (DIRECT, PeerState.DIRECT_UP, "direct")):
                with self.subTest(interval=interval, path=active):
                    limit = interval + 60.0
                    status = replace(STRICT, rotation_interval_s=interval, psk_age_s=limit)
                    session = PqTransportSession("peer", KEY)
                    session.complete_pq_handshake(status, QUIC)
                    session.send_relay_first(b"a", path, watchdog=status)
                    history = deepcopy(session.plane_b_events)
                    for age in (math.nextafter(limit, 0), limit, limit, 0):
                        session.check_rosenpass_watchdog(replace(status, psk_age_s=age))
                        self.assert_session(session, state, active, [b"a"])
                        self.assertEqual(session.plane_b_events, history)
                    session.send_data(b"b", watchdog=status)
                    late = replace(status, psk_age_s=math.nextafter(limit, math.inf))
                    with self.closed(session, "PSK rotation overdue", [b"a", b"b"]):
                        session.check_rosenpass_watchdog(late)
                    with self.closed(session, "session closed", [b"a", b"b"]):
                        session.complete_pq_handshake(STRICT, QUIC)

    def test_bad_psk_timings_refused_at_admission_and_on_live_path(self):
        for field, values in (
            ("psk_age_s", INVALID_TIMES),
            ("rotation_interval_s", (*INVALID_TIMES, 0.0, math.nextafter(3600.0, math.inf))),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    bad = replace(STRICT, **{field: value})
                    session = PqTransportSession("peer", KEY)
                    with self.closed(session, "invalid PSK rotation timing"):
                        session.complete_pq_handshake(bad, QUIC)
                    session = connected()
                    session.send_relay_first(b"a", DIRECT, watchdog=STRICT)
                    with self.closed(session, "invalid PSK rotation timing", [b"a"]):
                        session.send_data(b"b", watchdog=bad)

    def test_stall_preserves_path_and_allows_retry(self):
        for value in (*INVALID_TIMES, 50.0, math.nextafter(50.0, math.inf)):
            with self.subTest(elapsed=value):
                session = connected()
                bad = replace(RELAY, relay_first_byte_ms=value)
                for state, active, frames in ((PeerState.PQ_HANDSHAKE_OK, None, []),
                                              (PeerState.DIRECT_UP, "direct", [b"a"])):
                    start = len(session.plane_b_events)
                    with self.assertRaises(MeshError) as caught:
                        session.send_relay_first(b"bad", bad, watchdog=STRICT)
                    self.assertEqual(caught.exception.code, "E_RELAY_FIRST_STALL")
                    self.assert_session(session, state, active, frames)
                    events = session.plane_b_events[start:]
                    self.assertEqual([(e["event"], e["state"], e["code"], e["ok"]) for e in events],
                                     [("relay_first_stall", state.value, "E_RELAY_FIRST_STALL", False)])
                    if active is None:
                        self.assertIs(session.send_relay_first(b"a", DIRECT, watchdog=STRICT), PeerState.DIRECT_UP)
                session.send_relay_first(b"b", RELAY, watchdog=STRICT)
                self.assert_session(session, PeerState.RELAY_ONLY, "relay", [b"a", b"b"])

    def test_exact_peer_key_at_each_boundary_even_without_punch(self):
        for key in (KEY[:-1], KEY + "0", KEY.upper(), KEY[:-1] + "F", KEY + "\n", " " + KEY,
                    KEY[:-1] + "\x00", "\uff10" + KEY[1:], KEY[:-1] + "g", Text(KEY), KEY.encode()):
            with self.subTest(key=ascii(key), kind=type(key).__name__):
                with self.assertRaises(MeshError) as caught:
                    PqTransportSession("peer", key)
                self.assertEqual(caught.exception.code, "E_MESH_PQ_DEGRADED")
                session = PqTransportSession("peer", KEY)
                with self.closed(session, "QUIC peer key mismatch"):
                    session.complete_pq_handshake(STRICT, replace(QUIC, peer_key_hex=key))
                for path in (RELAY, DIRECT):
                    session = connected()
                    with self.closed(session, "invalid direct peer key", [b"a"], relay_commit=True):
                        session.send_relay_first(b"a", replace(path, direct_peer_key_hex=key), watchdog=STRICT)

    def test_canonical_but_unpinned_peer_refused_before_and_after_relay_commit(self):
        for key in ("f" + KEY[1:], KEY[:-1] + "0"):
            with self.subTest(key=key):
                session = PqTransportSession("peer", KEY)
                with self.closed(session, "QUIC peer key mismatch"):
                    session.complete_pq_handshake(STRICT, replace(QUIC, peer_key_hex=key))
                session = connected()
                with self.closed(session, "direct peer key mismatch", [b"a"], relay_commit=True):
                    session.send_relay_first(b"a", replace(DIRECT, direct_peer_key_hex=key), watchdog=STRICT)
                with self.closed(session, "no authenticated path", [b"a"]):
                    session.send_data(b"x", watchdog=STRICT)

    def test_iroh_release_grammar_and_floor(self):
        for version in ("1.7", "v1.7.0", "1.7.0+build.4-a", "2.0", "999999999.0.0"):
            with self.subTest(version=version):
                session = PqTransportSession("peer", KEY)
                session.complete_pq_handshake(STRICT, replace(QUIC, iroh_version=version))
                self.assert_session(session, PeerState.PQ_HANDSHAKE_OK, None, [])
        for version in ("1.6.999999999", "0.9.9", "1.7.0-rc1", "1.7+", "1.7.0.0", "1.7\n",
                        "1000000000.0", "1.\u0667", Text("1.7"), None, b"1.7"):
            with self.subTest(version=ascii(version)):
                session = PqTransportSession("peer", KEY)
                with self.closed(session, "unsupported Iroh version"):
                    session.complete_pq_handshake(STRICT, replace(QUIC, iroh_version=version))

    def test_early_data_requires_literal_false_at_all_four_guards(self):
        for flag in (True, 0, None, "", 1):
            with self.subTest(flag=flag):
                for field in ("zero_rtt_requested", "zero_rtt_attempted"):
                    session = PqTransportSession("peer", KEY)
                    with self.closed(session, "QUIC early data refused"):
                        session.complete_pq_handshake(STRICT, replace(QUIC, **{field: flag}))
                session = connected()
                with self.closed(session, "QUIC early data refused"):
                    session.send_relay_first(b"x", DIRECT, watchdog=STRICT, zero_rtt=flag)
                session = connected()
                session.send_relay_first(b"a", DIRECT, watchdog=STRICT)
                with self.closed(session, "QUIC early data refused", [b"a"]):
                    session.send_data(b"x", watchdog=STRICT, zero_rtt=flag)

    def test_strict_observation_types_and_refusal_precedence(self):
        for changes, detail in (
            (dict(active=1), "Rosenpass inactive"),
            (dict(mode=Text("strict")), "strict Rosenpass required"),
            (dict(wireguard_pq=1), "WireGuard peer lacks PQ protection"),
        ):
            with self.subTest(changes=changes):
                session = connected()
                with self.closed(session, detail):
                    session.send_relay_first(b"x", None, watchdog=replace(STRICT, **changes))
        session = connected()
        with self.closed(session, "hybrid QUIC group required"):
            session.complete_pq_handshake(STRICT, replace(QUIC, key_exchange_group=Text(QUIC.key_exchange_group)))
        session = connected()
        with self.assertRaises(MeshError) as caught:
            session.send_relay_first(b"x", replace(DIRECT, waited_for_hole_punch=0), watchdog=STRICT)
        self.assertEqual(caught.exception.code, "E_RELAY_FIRST_STALL")
        session.send_relay_first(b"a", replace(DIRECT, direct_punch_ok=1), watchdog=STRICT)
        self.assert_session(session, PeerState.RELAY_ONLY, "relay", [b"a"])


class WireContracts(unittest.TestCase):
    def test_base64url_prefixes_round_trip_against_stdlib(self):
        data = bytes(range(256))
        for length in range(len(data) + 1):
            with self.subTest(length=length):
                raw = data[:length]
                text = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
                self.assertEqual(dsse.b64url_encode_nopad(raw), text)
                self.assertEqual(dsse.b64url_decode(text), raw)
                self.assertEqual(dsse.b64url_encode_nopad(dsse.b64url_decode(text)), text)

    def test_noncanonical_base64url_including_unused_bits(self):
        # For one or two zero bytes, all these alternate endings decode to the same bytes.
        aliases = ["A" + c for c in "BCDEFGHIJKLMNOP"] + ["AA" + c for c in "BCD"]
        for text in (*aliases, "A", "AA=", "AA==", "AAAA\n\n\n\n", "AA!!AA", "+w", "/w",
                     "AA\x00\x00", "\u00e9A", None, b"AA", Text("AA")):
            with self.subTest(text=ascii(text)), self.assertRaises(ValueError):
                dsse.b64url_decode(text)

    def test_pae_lengths_count_octets_and_preserve_binary_data(self):
        self.assertEqual(dsse.dsse_pae("", b""), b"DSSEv1 0  0 ")
        for size in (0, 1, 9, 10, 99, 100, 256):
            with self.subTest(size=size):
                payload = bytes(range(size))
                expected = b"DSSEv1 6 \xc3\xa9\xf0\x9f\x8c\x90 " + str(size).encode("ascii") + b" " + payload
                self.assertEqual(dsse.dsse_pae("\u00e9\U0001f310", payload), expected)

    def test_policy_pae_sorts_fields_but_preserves_principal_order(self):
        entry = "a" * 64
        policy = dict(principals=["human:a", "human:b"], policy_rsl_entry=entry, n=2, m=2)
        record = dsse.PolicyRslRecord(entry, 2, 2, ("human:a", "human:b"), ())
        expected = (b'DSSEv1 24 csl.dsse.policy-bound.v1 134 {"m":2,"n":2,"policy_rsl_entry":"'
                    + b"a" * 64 + b'","principals":["human:a","human:b"]}DSSEv1 1 t 2 {}')
        self.assertEqual(dsse.dsse_policy_pae("t", b"{}", record), expected)
        for order in permutations(policy):
            with self.subTest(order=order):
                shuffled = {k: policy[k] for k in order}
                self.assertEqual(dsse.dsse_policy_pae("t", b"{}", shuffled), expected)
        policy["principals"].reverse()
        self.assertEqual(dsse.dsse_policy_pae("t", b"{}", policy),
                         expected.replace(b'"human:a","human:b"', b'"human:b","human:a"'))

    def test_pin_policy_round_trip_and_site_precedence(self):
        _, record = vectors._quorum()
        for pin in record.pinned_keys:
            fields = asdict(pin)
            self.assertEqual(dsse.PinnedHardwareKey.from_policy_dict(fields), pin)
            fields.update(origin=pin.expected_site, expected_site="unused")
            del fields["alg"], fields["authenticator"]
            before = fields.copy()
            restored = dsse.PinnedHardwareKey.from_policy_dict(fields)
            self.assertEqual(restored, pin)
            self.assertEqual(fields, before)
            self.assertNotIn(pin.expected_site, repr(restored))


class EnvelopeContracts(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(dsse, "_engine", lambda: None))
        clock = self.enterContext(patch.object(dsse, "time"))
        clock.perf_counter_ns.return_value = 1000
        self.envelope, self.record = vectors._quorum()
        self.verifier = Mock(side_effect=lambda *triple: triple in vectors.GOLDEN_VALID_TRIPLES)

    def verify(self, envelope, record, **options):
        self.events = []
        return dsse.verify_dsse_multisig(
            envelope, {record.policy_rsl_entry: record}, ed25519_verify=self.verifier,
            plane_b_sink=self.events.append, **options,
        )

    def refused(self, code, envelope, record, calls=0, **options):
        before = deepcopy((envelope, record))
        self.verifier.reset_mock()
        with self.assertRaises(MeshError) as caught:
            self.verify(envelope, record, **options)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(self.events, [{"event": "dsse_multisig", "code": code, "ok": False}])
        self.assertEqual(self.verifier.call_count, calls)
        self.assertEqual((envelope, record), before)

    def test_repeated_verification_preserves_wire_order_and_inputs(self):
        for order in permutations(range(3)):
            with self.subTest(order=order):
                signatures = [self.envelope["signatures"][i] for i in order]
                envelope = dict(self.envelope, signatures=signatures)
                before = deepcopy((envelope, self.record))
                expected = dsse.QuorumVerifyReceipt(
                    self.record.policy_rsl_entry, 3, 5, tuple(self.record.principals[i] for i in order),
                    tuple(self.record.pinned_keys[i].keyid for i in order), vectors.GOLDEN_PAE_SHA256_HEX, 0.0,
                )
                for _ in range(2):
                    self.verifier.reset_mock()
                    self.assertEqual(self.verify(envelope, self.record), expected)
                    self.assertEqual(self.verifier.call_count, 3)
                    self.assertEqual((envelope, self.record), before)
                    self.assertEqual(self.events, [{
                        "event": "dsse_multisig", "code": "", "ok": True,
                        "policy_rsl_entry": expected.policy_rsl_entry,
                        "verified_principals": expected.verified_principals,
                        "pae_sha256_hex": expected.pae_sha256_hex,
                    }])

    def test_refusals_before_verification(self):
        env, record = self.envelope, self.record
        policy = env["policy"]
        unmet = "E_MULTISIG_THRESHOLD_UNMET"
        mismatch = "E_DSSE_JCS_CANONICAL_MISMATCH"
        hardware = "E_DSSE_KEY_NOT_HW_ATTESTED"
        for field, value, code in (
            ("policy", dict(policy, m=3.0), unmet),
            ("policy", dict(policy, n=5.0), unmet),
            ("policy", dict(policy, principals=record.principals), unmet),
            ("signatures", tuple(env["signatures"]), unmet),
            ("signatures", [*env["signatures"], None], unmet),
            ("payloadType", Text(env["payloadType"]), mismatch),
            ("payload_jcs_b64", dsse.b64url_encode_nopad(b'{"n":NaN}'), mismatch),
            ("scheme", ["nested", ["x+BlS"]], "E_MULTISIG_BANNED_THRESHOLD"),
        ):
            with self.subTest(field=field, value=value):
                self.refused(code, dict(env, **{field: value}), record)
        for changes in (dict(signature_verified=1), dict(m=3.0), dict(n=5.0)):
            with self.subTest(record=changes):
                self.refused(unmet, env, replace(record, **changes))
        first, *rest = env["signatures"]
        for field, value, code in (
            ("keyid", Text(first["keyid"]), hardware),
            ("authenticator_data_b64", "A" * 51 + "!", hardware),
            ("attestation_b64", "A" * 17, hardware),
            ("client_data_json_b64", dsse.b64url_encode_nopad(b'{"a":1,"a":2,' + vectors.CLIENT[1:]), hardware),
        ):
            with self.subTest(field=field):
                changed = dict(first, **{field: value})
                self.refused(code, dict(env, signatures=[changed, *rest]), record)

    def test_unused_bits_refused_even_when_decoded_bytes_match_valid_envelope(self):
        for field, code in (
            ("payload_jcs_b64", "E_DSSE_JCS_CANONICAL_MISMATCH"),
            ("sig_b64", "E_MULTISIG_THRESHOLD_UNMET"),
            ("attestation_b64", "E_DSSE_KEY_NOT_HW_ATTESTED"),
            ("authenticator_data_b64", "E_DSSE_KEY_NOT_HW_ATTESTED"),
            ("client_data_json_b64", "E_DSSE_KEY_NOT_HW_ATTESTED"),
        ):
            with self.subTest(field=field):
                env = deepcopy(self.envelope)
                target = env if field in env else env["signatures"][0]
                original = target[field]
                target[field] = original[:-1] + {"A": "B", "Q": "R"}[original[-1]]
                self.assertEqual(base64.urlsafe_b64decode(target[field] + "=="), dsse.b64url_decode(original))
                self.refused(code, env, self.record)

    def test_exact_client_bytes_reach_verifier(self):
        raw = b" \n" + vectors.CLIENT + b"\t"
        self.envelope["signatures"][0]["client_data_json_b64"] = dsse.b64url_encode_nopad(raw)
        self.refused("E_MULTISIG_THRESHOLD_UNMET", self.envelope, self.record, calls=3)
        self.assertEqual(self.verifier.call_args_list[0].args[2], vectors.AUTH_DATA + sha256(raw).digest())

    def test_distinct_pins_cannot_share_a_verified_keyid(self):
        a, b, c = self.record.pinned_keys
        record = replace(self.record, pinned_keys=(a, b, replace(c, keyid=a.keyid)))
        self.envelope["signatures"][2]["keyid"] = a.keyid
        self.refused("E_DSSE_DUPLICATE_PRINCIPAL", self.envelope, record, calls=3)

    def test_verifier_requires_literal_true_and_maps_backend_errors(self):
        for result in (1, "yes", None, False):
            with self.subTest(result=result):
                self.verifier.side_effect = [True, result, True]
                self.refused("E_MULTISIG_THRESHOLD_UNMET", self.envelope, self.record, calls=3)
        for error in (OSError, ValueError, RuntimeError, TypeError, ImportError):
            with self.subTest(error=error):
                self.verifier.side_effect = [True, error()]
                self.refused("E_MULTISIG_BACKEND_UNAVAILABLE", self.envelope, self.record, calls=2)

    def test_unavailable_offline_guard_precedes_even_banned_metadata(self):
        guard = Mock(side_effect=OSError)
        self.refused("E_MESH_OFFLINE_EGRESS", {"scheme": "FROST"}, self.record, egress_guard=guard)
        guard.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
