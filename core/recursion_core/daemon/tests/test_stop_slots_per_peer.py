"""The daemon's Stop connections are kept per peer: a paired key cannot take them all, and a Stop from this
machine finds one while paired keys flood. A key's share comes back however its Stop ends, and a connection
kept for Stop that stays silent is cut after the row that says how long.

Every case runs the real control socket the daemon serves (``control_adapter.control_server`` over
``UnixControlServer``) in a temporary folder, with clients of the test's own, one connection each. The
handler is a stand-in: a Stop that names a paired key (the request member ``relayed_for``) waits until the
case lets it go, so the slots it holds stay held while the case looks; a Stop with no such member (this
machine's) is answered at once. The settings rows are read by the one reader from a settings file in the
temporary folder.
"""
from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

if sys.platform.startswith("linux"):
    from recursion_core import settings
    from recursion_core.control_transport import TransportBusy, UnixControlClient
    from recursion_core.control_transport.framing import MAX_FRAME_BYTES, read_frame, write_frame
    from recursion_core.control_transport import unix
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

    def test_the_socket_refuses_its_own_arguments_by_their_names_and_values_and_tells_no_person_what_to_change(self):
        loaded = {**dict(zip(ROWS, (2, 2, 1))), control_adapter.STOP_SILENT_ROW: 2000}  # handed past the settings
        with self.assertRaises(ValueError) as caught:
            control_adapter.control_server(self.sock_dir, self.handler, loaded)
        words = str(caught.exception)
        for part in ("reserved_local (2)", "reserved_per_peer (1)", "reserved_connections (2)"):
            self.assertIn(part, words)
        for advice in ("daemon.", "setting", "lower", "raise"):
            self.assertNotIn(advice, words)

    def test_values_in_the_file_that_do_not_fit_get_the_rules_words_and_never_reach_the_sockets_refusal(self):
        loaded = self.rows("stop_reserved_connections = 2\nstop_reserved_local = 2\nstop_reserved_per_peer = 1\n")
        notes = [note for note in loaded.notes if note.code == settings.DO_NOT_FIT]
        self.assertEqual(1, len(notes), loaded.notes)
        self.assertTrue(settings.TOGETHER)
        for rule in settings.TOGETHER:
            self.assertIn(rule.says, notes[0].detail)
        seen = []
        check = unix.check_reserved_shares

        def watched(*args, **kwargs):
            try:
                check(*args, **kwargs)
            except Exception as exc:
                seen.append(("refused", str(exc)))
                raise
            seen.append(("taken", args[:3]))

        with mock.patch.object(unix, "check_reserved_shares", watched):
            server = self.serve(loaded)
        self.assertEqual([("taken", (4, 2, 1))], seen, "the socket was handed counts the settings did not take")
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "qlocal"}, self.local_stop(server))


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


class WhenNoStopConnectionIsOpenToAPairedKeyTheWordsSaySo(_Socket):
    """With the per key row at 0, or the local row equal to the total, no connection kept for Stop is open to a
    paired key: a relayed Stop that meets full ordinary connections is told that, the rows and their values, and
    what to change; never that its key holds a share or that sending it again helps."""

    def words_and_retryable_agree(self, frame):
        """One assertion ties the busy frame's ``retryable`` to its words, so the two cannot part."""
        error = frame["error"]
        says_it_helps = ("so sending it again can help" in error["detail"]
                         and "does not help" not in error["detail"])
        self.assertEqual((True, True), (error["retryable"], says_it_helps),
                         f"the frame's retryable and its words part: {error!r}")

    def words_when(self, text, shown, advice):
        server = self.serve(self.rows(text))
        self.flood(server, ["device-a"], count=MAX_CONNECTIONS + 3)
        self.assertEqual(3, len(self.refusals()))
        words = str(self.refusals()[0])
        self.assertIn("no connection kept for Stop is open to a paired key", words)
        for part in shown:
            self.assertIn(part, words)
        self.assertIn("this Stop of paired key device-a was not delivered; it is served on an ordinary connection "
                      "as soon as one is free, so sending it again can help; a Stop from this machine is not "
                      "affected; so that a paired key's Stop gets a connection kept for Stop, raise " + advice, words)
        self.assertNotIn("already holds", words)
        self.assertNotIn("does not help", words)
        frame = _once(server.path, _stop_run("again", "device-a"))
        self.assertEqual("no_peer_share", frame["error"]["reason"])
        self.words_and_retryable_agree(frame)
        self.assertEqual({}, server.peer_shares)
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "qlocal"}, self.local_stop(server))

    def test_with_the_per_key_row_at_0_the_words_name_it_and_what_to_change(self):
        self.words_when("stop_reserved_per_peer = 0\n", ["daemon.stop_reserved_per_peer = 0"],
                        "daemon.stop_reserved_per_peer to 1 or more")

    def test_with_the_local_row_equal_to_the_total_the_words_name_the_three_rows(self):
        self.words_when("stop_reserved_connections = 4\nstop_reserved_local = 4\nstop_reserved_per_peer = 0\n",
                        ["daemon.stop_reserved_per_peer = 0", "daemon.stop_reserved_local = 4",
                         "daemon.stop_reserved_connections = 4"],
                        "daemon.stop_reserved_connections above daemon.stop_reserved_local and "
                        "daemon.stop_reserved_per_peer to 1 or more")

    def test_a_refused_stop_sent_again_once_an_ordinary_connection_is_free_is_served(self):
        server = self.serve(self.rows("stop_reserved_per_peer = 0\n"))
        held = self.flood(server, ["device-b"], count=MAX_CONNECTIONS)
        self.assertEqual(MAX_CONNECTIONS, len(held), "every ordinary connection is held")
        message = _stop_run("again", "device-a")
        refused = _once(server.path, message)
        self.assertEqual(("busy", "no_peer_share", False), tuple(refused["error"].get(k) for k in
                                                              ("code", "reason", "delivered")))
        self.words_and_retryable_agree(refused)
        self.assertEqual([], [key for key in self.handler.held if key == "device-a"])
        self.join()  # the held Stops are answered and their clients go: the ordinary connections are free
        deadline, tries = time.monotonic() + SETTLE_S, 0
        while True:
            tries += 1
            reply = _once(server.path, message, drain=False)
            if reply.get("ok") or time.monotonic() > deadline or tries >= 200:
                break
            self.assertEqual("no_peer_share", reply["error"]["reason"])
            time.sleep(0.05)
        self.assertEqual({"ok": True, "result": {"code": "pending"}, "id": "q-again"}, reply, f"after {tries} tries")
        self.assertIn("device-a", self.handler.held)


def _stop_run(run, key=None):
    message = {"op": "control", "method": "run.stop", "params": {"run_id": run}, "id": f"q-{run}"}
    if key is not None:
        message["relayed_for"] = key
    return message


def _once(path, message, close_early=False, drain=True):
    """One request on a connection of its own: its answer, read after the socket has closed the connection (so its
    reserved connection and its key's share are back by then; ``drain`` False: not waited for, as an ordinary
    connection stays open for a next request). ``close_early``: closed before any answer."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(SETTLE_S)
    try:
        sock.connect(path)
        write_frame(sock, message)
        if close_early:
            return None
        reply = read_frame(sock, deadline=time.monotonic() + SETTLE_S)
        while drain and sock.recv(4096):
            pass
        return reply
    finally:
        sock.close()


class _Ways:
    """A stand-in handler whose answer the Stop's run id chooses: ``hold``, ``late``, ``share`` and ``full`` wait on
    their own event; ``raise`` raises; ``list`` answers something that is no object; ``nan`` an answer that is not
    JSON; ``big`` an answer over the frame's size. Any other Stop is answered at once, and one whose relayed_for is
    not a key id is refused, as the daemon refuses it."""

    def __init__(self):
        self.lock = threading.Condition()
        self.waiting = 0
        self.events = {name: threading.Event() for name in ("hold", "late", "share", "full")}

    def __call__(self, request, conn):
        kind = request["params"]["run_id"].split("-")[0]
        if kind in self.events:
            with self.lock:
                self.waiting += 1
                self.lock.notify_all()
            self.events[kind].wait(SETTLE_S)
            with self.lock:
                self.waiting -= 1
                self.lock.notify_all()
            return {"ok": True, "result": {"code": "pending"}}
        if kind == "raise":
            raise RuntimeError("the stand-in handler fails")
        if kind == "list":
            return ["not", "an", "object"]
        if kind == "nan":
            return {"ok": True, "result": {"code": float("nan")}}
        if kind == "big":
            return {"ok": True, "result": {"code": "x" * (MAX_FRAME_BYTES + 1)}}
        if control_adapter.relayed_for(request) == control_adapter.RELAYED_FOR_UNREADABLE:
            return {"ok": False, "error": {"code": "request_invalid"}}
        return {"ok": True, "result": {"code": "stopped"}}

    def until(self, count):
        deadline = time.monotonic() + SETTLE_S
        with self.lock:
            while self.waiting != count:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise AssertionError(f"the stand-in holds {self.waiting} Stops, not {count}")
                self.lock.wait(min(left, 0.2))

    def release(self):
        for event in self.events.values():
            event.set()


@unittest.skipUnless(sys.platform.startswith("linux"), LINUX_ONLY)
class AKeysShareComesBackHoweverItsStopEnds(unittest.TestCase):
    """Every ordinary connection is held, so each keyed Stop here is served on a connection kept for Stop. Each
    fails in its own way; then no key holds a share, the count kept for Stop is whole, and a fresh keyed Stop is
    served on one of them. A share that is not given back would fill the paired keys' room for the life of the
    daemon, and every later relayed Stop would be answered busy."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        environ = {"XDG_CONFIG_HOME": str(Path(tmp.name) / "config"), "HOME": tmp.name}
        self.ways = _Ways()
        self.addCleanup(self.ways.release)
        self.server = _daemon_socket(str(Path(tmp.name) / "s"), self.ways, settings.load(environ))
        self.server.start()
        self.addCleanup(self.server.close)
        self.threads = []
        self.addCleanup(self.join)

    def join(self):
        self.ways.release()
        for thread in self.threads:
            thread.join(SETTLE_S)

    def held(self, message):
        thread = threading.Thread(target=_once, args=(self.server.path, message), kwargs={"drain": False},
                                  daemon=True)
        self.threads.append(thread)
        thread.start()

    def test_a_keys_share_is_given_back_after_every_way_its_stop_can_fail(self):
        path = self.server.path
        for i in range(MAX_CONNECTIONS):
            self.held(_stop_run(f"hold-{i}"))
        self.ways.until(MAX_CONNECTIONS)
        for run, key, code in (("raise", "device-k1", "internal_error"), ("list", "device-k2", "internal_error"),
                               ("nan", "device-k3", "internal_error"), ("big", "device-k4", "response_too_large")):
            answer = _once(path, _stop_run(run, key))
            self.assertEqual(code, answer.get("error", {}).get("code"), (run, answer))
            self.assertEqual({}, self.server.peer_shares, f"a share is still held after the Stop {run!r} ended")
        _once(path, _stop_run("late-1", "device-k5"), close_early=True)  # the client goes before the answer
        self.ways.until(MAX_CONNECTIONS + 1)
        self.ways.events["late"].set()
        self.ways.until(MAX_CONNECTIONS)
        self.settled("the Stop whose client went before the answer")
        self.held(_stop_run("share-1", "device-k6"))
        self.ways.until(MAX_CONNECTIONS + 1)
        over = _once(path, _stop_run("over-1", "device-k6"))  # over its key's share
        self.assertEqual("peer_share_in_use", over["error"]["reason"])
        self.ways.events["share"].set()
        self.ways.until(MAX_CONNECTIONS)
        self.settled("a refusal over the key's share")
        member = _once(path, _stop_run("member-1", "not a key!"))  # a malformed member
        self.assertEqual("request_invalid", member["error"]["code"])
        self.assertEqual({}, self.server.peer_shares, "a share is still held after the malformed member's Stop")
        fresh = _once(path, _stop_run("fresh-1", "device-k1"))
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "q-fresh-1"}, fresh)
        # The count kept for Stop is whole: two keys and two Stops of this machine hold all four, a fifth is busy.
        self.held(_stop_run("full-1", "device-x"))
        self.held(_stop_run("full-2", "device-y"))
        self.ways.until(MAX_CONNECTIONS + 2)
        self.held(_stop_run("full-3"))
        self.held(_stop_run("full-4"))
        self.ways.until(MAX_CONNECTIONS + 4)
        self.assertEqual({"device-x": 1, "device-y": 1}, self.server.peer_shares)
        with self.assertRaises(TransportBusy), UnixControlClient(path, timeout_s=SETTLE_S) as client:
            client.request(_stop_run("fifth-1"))

    def settled(self, what):
        """The worker of a Stop the case cannot read the close of ends on its own: wait for it, bounded."""
        deadline = time.monotonic() + SETTLE_S
        while self.server.peer_shares and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual({}, self.server.peer_shares, f"a share is still held after {what}")


SILENT_MS = 400                         # the row in these cases: a silent connection is cut after 0.4 s
SILENT_BOUND_S = SILENT_MS / 1000 + 1.0  # the named bound: a local Stop is served within the row and one second
COME_BACK_S = 0.1                       # a silent connection that was cut comes back after this long
TRY_EVERY_S = 0.02                      # the local Stop is sent again this often while it is answered busy
SILENT_ROUNDS = 60                      # the most times one silent connection comes back


class SilentConnectionsHoldAStopConnectionOnlyAsLongAsTheRowSays(_Socket):
    """Local connections that send nothing take every connection kept for Stop; the socket cuts each after
    ``daemon.stop_reserved_silent_ms`` and they come back. A local Stop sent again while it is answered busy is
    served within ``SILENT_BOUND_S`` of its first try, while they still come and go."""

    def test_the_row_is_read_with_its_default(self):
        loaded = self.rows()
        self.assertEqual(2000, loaded["daemon.stop_reserved_silent_ms"])
        self.assertEqual(settings.SOURCE_DEFAULT, loaded.values["daemon.stop_reserved_silent_ms"].source)
        self.assertEqual(SILENT_MS, self.rows(f"stop_reserved_silent_ms = {SILENT_MS}\n")[
            "daemon.stop_reserved_silent_ms"])
        self.assertEqual(2000, self.rows("stop_reserved_silent_ms = 0\n")["daemon.stop_reserved_silent_ms"])

    def test_a_local_stop_is_served_while_silent_local_connections_come_and_go(self):
        loaded = self.rows(f"stop_reserved_silent_ms = {SILENT_MS}\n")
        server = self.serve(loaded)
        self.flood(server, ["device-a"], count=MAX_CONNECTIONS)  # every ordinary connection held
        stop = threading.Event()
        self.addCleanup(stop.set)
        cuts = []
        cut_lock = threading.Lock()

        def silent():
            for _ in range(SILENT_ROUNDS):
                if stop.is_set():
                    return
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(SETTLE_S)
                try:
                    sock.connect(server.path)
                    while sock.recv(4096):  # it sends nothing and waits until the socket cuts it
                        pass
                    with cut_lock:
                        cuts.append(time.monotonic())
                except OSError:
                    pass
                finally:
                    sock.close()
                stop.wait(COME_BACK_S)

        silent_threads = [threading.Thread(target=silent, daemon=True)
                          for _ in range(loaded["daemon.stop_reserved_connections"])]
        for thread in silent_threads:
            thread.start()
        deadline = time.monotonic() + SETTLE_S
        while server.accepted < MAX_CONNECTIONS + len(silent_threads):
            self.assertLess(time.monotonic(), deadline, "the silent connections were not accepted")
            time.sleep(0.01)
        began = time.monotonic()
        first, reply = None, None
        while time.monotonic() - began < SETTLE_S:
            try:
                reply = self.local_stop(server)
                break
            except TransportBusy as exc:
                first = first or exc
                time.sleep(TRY_EVERY_S)
        took = time.monotonic() - began
        self.assertIsNotNone(first, "the silent connections did not hold every connection kept for Stop")
        self.assertEqual({"ok": True, "result": {"code": "stopped"}, "id": "qlocal"}, reply)
        self.assertLess(took, SILENT_BOUND_S, f"the local Stop was served after {took:.2f} s")
        deadline = time.monotonic() + SETTLE_S
        while len(cuts) < 2 * len(silent_threads) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertGreaterEqual(len(cuts), 2 * len(silent_threads), "they came back and were cut again")
        stop.set()
        for thread in silent_threads:
            thread.join(SETTLE_S)


if __name__ == "__main__":
    unittest.main()
