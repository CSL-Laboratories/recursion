"""The daemon's Stop connections are kept per peer: a paired key cannot take them all, and a Stop from this
machine always has one.

Every case runs the real control socket the daemon serves (``control_adapter.control_server`` over
``UnixControlServer``) in a temporary folder, with clients of the test's own, one connection each. The
handler is a stand-in: a Stop that names a paired key (the request member ``relayed_for``) waits until the
case lets it go, so the slots it holds stay held while the case looks; a Stop with no such member (this
machine's) is answered at once. The settings rows are read by the one reader from a settings file in the
temporary folder.
"""
from __future__ import annotations

import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

if sys.platform.startswith("linux"):
    from recursion_core import settings
    from recursion_core.control_transport import TransportBusy, UnixControlClient
    from recursion_core.control_transport.unix import MAX_CONNECTIONS, UnixControlServer
    from recursion_core.daemon import control_adapter

LINUX_ONLY = "the control socket and its peer check run on Linux"
FLOOD = 50
SETTLE_S = 20.0
ROWS = ("daemon.stop_reserved_connections", "daemon.stop_reserved_local", "daemon.stop_reserved_per_peer")


def _stop(i, key=None):
    message = {"op": "control", "method": "run.stop", "params": {"run_id": f"r{i}"}, "id": f"q{i}"}
    if key is not None:
        message["relayed_for"] = key
    return message


class _StandIn:
    """Holds every Stop that names a key until ``release``; answers a Stop of this machine at once."""

    def __init__(self):
        self.lock = threading.Condition()
        self.held = []      # the keys of the Stops the handler is holding (None: this machine's)
        self.local = 0
        self.hold_local = False
        self.go = threading.Event()

    def __call__(self, request, conn):
        key = request.get("relayed_for")
        if key is None and not self.hold_local:
            with self.lock:
                self.local += 1
            return {"ok": True, "result": {"code": "stopped"}}
        with self.lock:
            self.held.append(key)
            self.lock.notify_all()
        self.go.wait(SETTLE_S + 10.0)
        return {"ok": True, "result": {"code": "pending"}}


def _daemon_socket(directory, handler, loaded):
    """The socket as the daemon composes it. A base with no per-peer shares served it this way, so these
    cases also show what such a base allows."""
    serve = getattr(control_adapter, "control_server", None)
    if serve is not None:
        return serve(directory, handler, loaded)
    return UnixControlServer(directory, handler, admit=control_adapter.admit_peer,
                             priority=control_adapter.is_stop_request,
                             reserved_connections=control_adapter.STOP_RESERVED_CONNECTIONS)


@unittest.skipUnless(sys.platform.startswith("linux"), LINUX_ONLY)
class _Socket(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.environ = {"XDG_CONFIG_HOME": str(self.tmp / "config"), "HOME": str(self.tmp)}
        self.sock_dir = str(self.tmp / "s")
        self.handler = _StandIn()
        self.addCleanup(self.handler.go.set)
        self.replies = []
        self.reply_lock = threading.Lock()
        self.threads = []

    def rows(self, text=None):
        if text is not None:
            folder = self.tmp / "config" / "recursion"
            folder.mkdir(parents=True, exist_ok=True)
            path = folder / "settings.toml"
            path.write_text("version = 1\n\n[daemon]\n" + text, encoding="utf-8")
            os.chmod(path, 0o600)
        return settings.load(self.environ)

    def serve(self, loaded=None):
        server = _daemon_socket(self.sock_dir, self.handler, self.rows() if loaded is None else loaded)
        server.start()
        self.addCleanup(server.close)
        self.addCleanup(self.join)
        return server

    def join(self):
        self.handler.go.set()
        for thread in self.threads:
            thread.join(SETTLE_S)

    def send(self, server, message):
        def run():
            try:
                with UnixControlClient(server.path, timeout_s=SETTLE_S + 15.0) as client:
                    reply = client.request(message)
            except TransportBusy as exc:
                reply = exc
            except Exception as exc:  # noqa: BLE001 - a case reads every outcome
                reply = exc
            with self.reply_lock:
                self.replies.append((message.get("relayed_for"), reply))
            with self.handler.lock:
                self.handler.lock.notify_all()

        thread = threading.Thread(target=run, daemon=True)
        self.threads.append(thread)
        thread.start()

    def flood(self, server, keys, count=FLOOD):
        for i in range(count):
            self.send(server, _stop(i, keys[i % len(keys)]))
        deadline = time.monotonic() + SETTLE_S
        with self.handler.lock:
            # Settled: every Stop of the flood is held by the handler or has its answer.
            while len(self.handler.held) + len(self.replies) < count:
                left = deadline - time.monotonic()
                self.assertGreater(left, 0, "the flood did not settle")
                self.handler.lock.wait(min(left, 0.2))
        time.sleep(0.2)  # a reply on its way would show here; none may come while the handler holds
        with self.handler.lock:
            return list(self.handler.held)

    def local_stop(self, server):
        with UnixControlClient(server.path, timeout_s=10.0) as client:
            return client.request(_stop("local"))

    def refusals(self):
        with self.reply_lock:
            return [reply for _, reply in self.replies if isinstance(reply, TransportBusy)]


class OnePairedKeyCannotTakeEveryStopSlot(_Socket):
    def test_d1_fifty_stops_of_one_key_hold_one_reserved_slot_and_a_local_stop_is_delivered(self):
        server = self.serve()
        held = self.flood(server, ["device-a"])
        reply = self.local_stop(server)  # TransportBusy here is the fault: every reserved slot was the key's
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "qlocal"}, reply)
        self.assertEqual(1, self.handler.local)
        self.assertEqual(MAX_CONNECTIONS + 1, len(held), "the ordinary slots and the key's one reserved slot")
        self.assertEqual({"device-a": 1}, server.peer_shares)
        self.assertEqual(FLOOD - MAX_CONNECTIONS - 1, len(self.refusals()))

    def test_d1_stops_of_four_keys_leave_this_machines_share_and_a_local_stop_is_delivered(self):
        server = self.serve()
        held = self.flood(server, ["device-a", "device-b", "device-c", "device-d"])
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "qlocal"}, self.local_stop(server))
        self.assertEqual(MAX_CONNECTIONS + 2, len(held), "the keys together hold only what is not this machine's")
        self.assertEqual(2, sum(server.peer_shares.values()))
        self.assertTrue(all(count == 1 for count in server.peer_shares.values()), server.peer_shares)

    def test_a_refused_stop_says_what_is_in_use_the_setting_and_that_a_local_stop_is_not_affected(self):
        server = self.serve()
        self.flood(server, ["device-a"])
        words = str(self.refusals()[0])
        self.assertIn("device-a", words)
        self.assertIn("daemon.stop_reserved_per_peer", words)
        self.assertIn("not delivered", words)
        self.assertIn("a Stop from this machine is not affected", words)
        self.assertNotIn("stopped", words)


class EachKeyGetsItsShare(_Socket):
    def test_d2_two_keys_each_hold_their_one_reserved_slot(self):
        server = self.serve()
        held = self.flood(server, ["device-a", "device-b"])
        self.assertEqual({"device-a": 1, "device-b": 1}, server.peer_shares)
        self.assertEqual(MAX_CONNECTIONS + 2, len(held))
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "qlocal"}, self.local_stop(server))


class TheRowsSetTheCounts(_Socket):
    def test_d3_the_three_rows_are_read_and_change_the_counts(self):
        loaded = self.rows("stop_reserved_connections = 6\nstop_reserved_local = 1\nstop_reserved_per_peer = 2\n")
        self.assertEqual((6, 1, 2), tuple(loaded[name] for name in ROWS))
        server = self.serve(loaded)
        held = self.flood(server, ["device-a", "device-b", "device-c"])
        self.assertEqual(5, sum(server.peer_shares.values()))
        self.assertTrue(all(count <= 2 for count in server.peer_shares.values()), server.peer_shares)
        self.assertEqual(MAX_CONNECTIONS + 5, len(held))
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "qlocal"}, self.local_stop(server))

    def test_d3_with_no_file_the_shipped_defaults_are_in_force(self):
        loaded = self.rows()
        self.assertEqual((4, 2, 1), tuple(loaded[name] for name in ROWS))
        for name in ROWS:
            self.assertEqual(settings.SOURCE_DEFAULT, loaded.values[name].source)

    def test_d3_a_per_peer_share_of_none_keeps_every_relayed_stop_off_the_reserved_slots(self):
        server = self.serve(self.rows("stop_reserved_per_peer = 0\n"))
        held = self.flood(server, ["device-a"])
        self.assertEqual(MAX_CONNECTIONS, len(held))
        self.assertEqual({}, server.peer_shares)


class AnImpossibleSetOfRowsIsRefused(_Socket):
    def test_d4_local_and_one_peer_above_the_total_keep_the_defaults_with_words_naming_the_three_rows(self):
        loaded = self.rows("stop_reserved_connections = 2\nstop_reserved_local = 2\nstop_reserved_per_peer = 1\n")
        self.assertEqual((4, 2, 1), tuple(loaded[name] for name in ROWS))
        notes = [note for note in loaded.notes if note.code == settings.DO_NOT_FIT]
        self.assertEqual(1, len(notes), loaded.notes)
        self.assertTrue(notes[0].warns)
        for name in ROWS:
            self.assertIn(name, notes[0].detail)
            self.assertEqual(settings.SOURCE_DEFAULT, loaded.values[name].source)
        self.assertIn("the defaults 4, 2 and 1 stay in force", notes[0].detail)

    def test_d4_the_socket_itself_refuses_shares_that_do_not_fit(self):
        with self.assertRaises(ValueError) as caught:
            UnixControlServer(self.sock_dir, self.handler, priority=lambda request: True, reserved_connections=2,
                              reserved_local=2, reserved_per_peer=1)
        for name in ("reserved_connections", "reserved_local", "reserved_per_peer"):
            self.assertIn(name, str(caught.exception))


class StopsOfThisMachineAreAsBefore(_Socket):
    def test_d5_an_untagged_flood_takes_every_reserved_slot_as_today(self):
        self.handler.hold_local = True  # this machine's own processes: no member names a key
        server = self.serve()
        held = self.flood(server, [None])
        self.assertEqual(MAX_CONNECTIONS + 4, len(held))
        self.assertEqual({}, getattr(server, "peer_shares", {}))
        self.assertEqual(FLOOD - MAX_CONNECTIONS - 4, len(self.refusals()))


class TheMemberIsAKeyId(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), LINUX_ONLY)
    def test_relayed_for_is_read_only_in_the_key_ids_shape(self):
        of = control_adapter.relayed_for
        self.assertIsNone(of({"op": "control"}))
        self.assertEqual("device-Ab_9", of({"relayed_for": "device-Ab_9"}))
        self.assertEqual("label-home.laptop", of({"relayed_for": "label-home.laptop"}))
        for wrong in ("", " device-a", "device a", "-a", "a" * 129, 7, None, ["device-a"], "device-\N{LATIN SMALL LETTER E WITH ACUTE}"):
            with self.subTest(wrong=wrong):
                # Present but not a key id: still a paired key's request, never this machine's.
                self.assertEqual(control_adapter.RELAYED_FOR_UNREADABLE, of({"relayed_for": wrong}))

    @unittest.skipUnless(sys.platform.startswith("linux"), LINUX_ONLY)
    def test_a_request_whose_relayed_for_is_not_a_key_id_is_refused_with_words(self):
        class Peer:
            pid = os.getpid()

        class Conn:
            peer = Peer()

        reply = control_adapter.DaemonControl.handle(object(), {**_stop(1), "relayed_for": "no spaces"}, Conn())
        self.assertEqual("request_invalid", reply["error"]["code"])
        self.assertIn("relayed_for", reply["error"]["detail"])


if __name__ == "__main__":
    unittest.main()
