"""Offline acceptance tests for PQ admission and relay-first delivery."""

import inspect
import io
import json
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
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


if __name__ == "__main__":
    unittest.main()
