"""Contracts of pairing, device state, the relay's store, the relay's wire and the PQ session, on every host.

Nothing here opens a socket, starts a process or writes a file. ``relay_store`` needs POSIX file locks, which
Windows lacks, so its real code runs over ``MemoryPosix``: inodes, ``flock`` and an atomic rename kept in memory.
The PQ session policy is ``mesh/pq_transport.py``; the truncation and order of the bytes are ``remote/codec.py``.
"""

from __future__ import annotations

import errno
import io
import itertools
import json
import os
import posixpath
import stat
import threading
import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.control_transport.errors import FrameError
from recursion_core.mesh import E_MESH_PQ_DEGRADED, E_RELAY_FIRST_STALL, MeshError, pq_transport as pq
from recursion_core.remote import broker, codec, device_state, hand_frames, pairing, relay, relay_store

# Bounds a hang so that a broken build fails instead of waiting for ever; never a claim about speed.
WATCHDOG_S = 30.0
NAN, INF = float("nan"), float("inf")
WORKERS = 8
REFUSALS = (pairing.PairingRefused, broker.BrokerRefused, hand_frames.FrameRefused, MeshError)


def answer(call, *args, **kwargs):
    """What ``call`` returned, or the code of its typed refusal."""
    try:
        return call(*args, **kwargs)
    except REFUSALS as exc:
        return exc.code
    except FrameError as exc:
        return str(exc)


def race(work) -> list:
    """``work(n)`` on WORKERS threads released together; each result, or the exception it raised."""
    gate, results = threading.Barrier(WORKERS, timeout=WATCHDOG_S), [None] * WORKERS

    def run(n: int) -> None:
        try:
            gate.wait()
            results[n] = answer(work, n)
        except Exception as exc:  # the assertion on the results names it
            results[n] = exc

    threads = [threading.Thread(target=run, args=(n,), daemon=True) for n in range(WORKERS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WATCHDOG_S)
    if any(thread.is_alive() for thread in threads):
        raise AssertionError("a racing thread did not end")
    return results


class LingeringClock:
    """Each reading lingers for a second reader. Read under a lock, no two readings ever overlap."""

    def __init__(self) -> None:
        self._guard, self._inside, self.overlapped = threading.Lock(), 0, threading.Event()

    def __call__(self) -> float:
        with self._guard:
            self._inside += 1
            if self._inside > 1:
                self.overlapped.set()
        self.overlapped.wait(0.02)
        with self._guard:
            self._inside -= 1
        return 100.0


class MemoryPosix:
    """The part of ``os``, ``fcntl`` and ``tempfile`` that ``relay_store`` uses, over inodes in memory."""

    LOCK_EX, SEEK_SET, SEEK_END, O_RDONLY = 2, os.SEEK_SET, os.SEEK_END, os.O_RDONLY

    def __init__(self) -> None:
        self.guard, self.numbers, self.fds, self.opened, self.uid = threading.RLock(), itertools.count(3), {}, 0, 1000
        self.nodes = {"/": self.node(stat.S_IFDIR | 0o755)}
        self.path = SimpleNamespace(join=posixpath.join, isabs=posixpath.isabs, dirname=posixpath.dirname,
                                    lexists=self.nodes.__contains__, samestat=lambda a, b: a.st_ino == b.st_ino)

    def node(self, mode: int) -> SimpleNamespace:
        return SimpleNamespace(st_ino=next(self.numbers), st_mode=mode, st_uid=self.uid, data=b"",
                               lock=threading.Lock())

    def geteuid(self) -> int:
        return self.uid

    def mkdir(self, path: str, mode: int) -> None:
        with self.guard:
            if path in self.nodes:
                raise FileExistsError(errno.EEXIST, path)
            self.nodes[path] = self.node(stat.S_IFDIR | mode)

    def lstat(self, path: str) -> SimpleNamespace:
        return self.nodes[path]

    def stat(self, path: str, *, follow_symlinks: bool) -> SimpleNamespace:
        return self.nodes[path]

    def open(self, path: str, flags: int, mode: int = 0o777) -> int:
        with self.guard:
            if path not in self.nodes:
                if not flags & os.O_CREAT:
                    raise FileNotFoundError(errno.ENOENT, path)
                self.nodes[path] = self.node(stat.S_IFREG | mode)
            fd, self.opened = next(self.numbers), self.opened + 1
            self.fds[fd] = SimpleNamespace(node=self.nodes[path], at=0, locked=False)
            return fd

    def mkstemp(self, *, dir: str) -> tuple[int, str]:
        path = f"{dir}/tmp-{next(self.numbers)}"
        return self.open(path, os.O_CREAT, 0o600), path

    def flock(self, fd: int, operation: int) -> None:
        if not self.fds[fd].node.lock.acquire(timeout=WATCHDOG_S):
            raise TimeoutError("a lock was never let go")
        self.fds[fd].locked = True

    def close(self, fd: int) -> None:
        entry = self.fds.pop(fd)
        if entry.locked:
            entry.node.lock.release()

    def fstat(self, fd: int) -> SimpleNamespace:
        return self.fds[fd].node

    def fsync(self, fd: int) -> None:
        pass

    def lseek(self, fd: int, offset: int, whence: int) -> None:
        self.fds[fd].at = offset + (len(self.fds[fd].node.data) if whence == self.SEEK_END else 0)

    def read(self, fd: int, count: int) -> bytes:
        entry = self.fds[fd]
        chunk = entry.node.data[entry.at:entry.at + count]
        entry.at += len(chunk)
        return chunk

    def write(self, fd: int, data) -> int:
        entry, part = self.fds[fd], bytes(data[:7])  # a short write each time: the store must go on to the end
        entry.node.data = entry.node.data[:entry.at] + part + entry.node.data[entry.at + len(part):]
        entry.at += len(part)
        return len(part)

    def replace(self, source: str, target: str) -> None:
        with self.guard:
            self.nodes[target] = self.nodes.pop(source)

    def unlink(self, path: str) -> None:
        with self.guard:
            del self.nodes[path]


class PairingContracts(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 1000.0

    def book(self, **settings) -> pairing.OfferBook:
        return pairing.OfferBook(clock=lambda: self.now, **settings)

    def issue(self, book: pairing.OfferBook) -> pairing.IssuedOffer:
        return book.issue(scopes=pairing.DEVICE_SCOPES, label="Phone")

    def test_an_offer_lifetime_that_is_not_finite_and_positive_is_refused(self) -> None:
        for ttl in (NAN, INF, -INF, 0, -1.0, True, 10**400, None, "120"):
            with self.assertRaises(ValueError, msg=repr(ttl)):
                self.book(ttl_s=ttl)

    def test_a_rate_limited_try_costs_the_offer_nothing_and_does_not_extend_the_limit(self) -> None:
        book = self.book(max_wrong=3, limiter=pairing.AttemptLimiter(per_source=2, window_s=60.0))
        offer = self.issue(book)
        wrong = [answer(book.redeem, offer.offer_id, "wrong", source="a") for _ in range(2)]
        self.now += 59.0
        limited = [answer(book.redeem, offer.offer_id, offer.code, source="a") for _ in range(5)]
        self.assertEqual((wrong, limited), (["pairing_code_invalid"] * 2, ["pairing_rate_limited"] * 5))
        self.now += 1.0  # exactly one window after the failures, not after the limited tries
        self.assertIsInstance(answer(book.redeem, offer.offer_id, offer.code, source="a"), pairing.PairingGrant)

    def test_a_code_opens_only_the_offer_it_was_issued_with(self) -> None:
        book = self.book()
        first, second = self.issue(book), self.issue(book)
        self.assertEqual(answer(book.redeem, second.offer_id, first.code, source="a"), "pairing_code_invalid")
        self.assertEqual((book.state(first.offer_id), book.state(second.offer_id)), (pairing.OPEN, pairing.OPEN))
        self.assertEqual(book.redeem(second.offer_id, second.code, source="a").offer_id, second.offer_id)

    def test_a_full_offer_book_drops_an_ended_offer_and_never_an_open_one(self) -> None:
        with patch.object(pairing, "_MAX_RETAINED_OFFERS", 2):
            book = self.book()
            kept, ended = self.issue(book), self.issue(book)
            book.cancel(ended.offer_id)
            newest = self.issue(book)
            states = [book.state(offer.offer_id) for offer in (kept, ended, newest)]
            self.assertEqual(states, [pairing.OPEN, None, pairing.OPEN])
            self.assertEqual(answer(self.issue, book), "pairing_busy")
            self.assertEqual(book.redeem(kept.offer_id, kept.code, source="a").offer_id, kept.offer_id)

    def test_a_full_assertion_book_reclaims_used_and_expired_ones_only(self) -> None:
        with patch.object(pairing, "_MAX_RETAINED_ASSERTIONS", 2):
            book = pairing.AssertionBook(clock=lambda: self.now)
            live, used = book.issue("run"), book.issue("approve")
            self.assertEqual(answer(book.issue, "run"), "assertion_busy")
            book.accept(used, "approve")
            self.now += pairing.DANGEROUS_ASSERTION_TTL_S - 1.0
            book.issue("run")
            self.assertEqual(answer(book.accept, used, "approve"), "assertion_invalid")
            self.assertIsNone(answer(book.accept, live, "run"))

    def test_an_assertion_shown_for_another_action_is_refused_and_not_spent(self) -> None:
        book = pairing.AssertionBook(clock=lambda: self.now)
        token = book.issue("run")
        seen = [answer(book.accept, token, action) for action in ("approve", "run", "run")]
        self.assertEqual(seen, ["assertion_wrong_action", None, "assertion_replayed"])

    def test_racing_wrong_codes_get_exactly_the_allowed_guesses(self) -> None:
        clock = LingeringClock()
        book = pairing.OfferBook(clock=clock)
        offer = self.issue(book)
        seen = race(lambda n: book.redeem(offer.offer_id, "wrong", source=f"peer-{n}"))
        self.assertFalse(clock.overlapped.is_set(), "two redemptions were decided at once")
        self.assertEqual(sorted(map(str, seen)), ["pairing_code_invalid"] * pairing.MAX_WRONG_CODES
                         + ["pairing_offer_locked"] * (WORKERS - pairing.MAX_WRONG_CODES))


class DeviceContracts(unittest.TestCase):
    def setUp(self) -> None:
        self.now = 0.0

    def book(self, *devices: str, **settings) -> device_state.DeviceBook:
        book = device_state.DeviceBook(clock=lambda: self.now, **settings)
        for device_id in devices:
            book.add(self.grant(device_id), expires_at=pairing.PAIRING_MAX_AGE_S)
        return book

    @staticmethod
    def grant(device_id: object = "dev-a", label: str = "Phone", scopes=("read",)) -> pairing.PairingGrant:
        return pairing.PairingGrant("offer", device_id, label, scopes, 0.0)

    def test_a_corrupt_grant_is_a_typed_refusal_and_leaves_no_device(self) -> None:
        book = self.book()
        for grant, expiry, code in (
                ({"device_id": "dev-a"}, 60.0, "grant_invalid"), (self.grant(""), 60.0, "grant_invalid"),
                (self.grant(7), 60.0, "grant_invalid"), (self.grant(label="a\x07b"), 60.0, "label_invalid"),
                (self.grant(scopes=()), 60.0, "scope_invalid"),
                (self.grant(scopes=("read",) * 2), 60.0, "scope_invalid"),
                (self.grant(scopes=("read", "manage")), 60.0, "scope_refused"), (self.grant(), NAN, "expiry_invalid"),
                (self.grant(), INF, "expiry_invalid"), (self.grant(), -INF, "expiry_invalid"),
                (self.grant(), 0.0, "expiry_invalid")):
            self.assertEqual(answer(book.add, grant, expires_at=expiry), code, (grant, expiry))
            self.assertEqual(book.list(), [])
        self.assertEqual(book.add(self.grant(), expires_at=60.0).device_id, "dev-a")

    def test_a_clock_that_is_not_finite_admits_nobody_and_harms_no_record(self) -> None:
        book = self.book("dev-a")
        for bad in (NAN, INF, -INF):
            self.now = bad
            self.assertEqual(book.admit("dev-a", "read").code, "device_expired", bad)
        self.now = 1.0
        self.assertTrue(book.admit("dev-a", "read").ok)

    def test_another_devices_claim_neither_renews_nor_closes_a_connection(self) -> None:
        book = self.book("dev-a", "dev-b")
        self.assertTrue(book.connect("dev-a", "c").ok)
        self.now = pairing.PAIRING_UNUSED_AGE_S - 1.0
        self.assertEqual(book.check_connection("c", "read", expected_device_id="dev-b").code, "connection_mismatch")
        book.disconnect("c", expected_device_id="dev-b")
        self.assertEqual(book.connection_owner("c"), "dev-a")
        self.now += 1.0
        self.assertEqual(book.check_connection("c", "read", expected_device_id="dev-a").code, "device_expired")

    def test_a_revoked_connections_id_is_held_from_its_own_first_disconnect(self) -> None:
        book = self.book("dev-a", "dev-b", revoked_connection_keep_s=10.0)
        for conn in ("early", "late", "open"):
            book.connect("dev-a", conn)
        self.assertEqual(book.revoke("dev-a"), ("early", "late", "open"))
        book.disconnect("early")
        self.now = 5.0
        book.disconnect("late")
        book.disconnect("early")  # the door says it again: the keep is not started again
        self.now = 9.0
        self.assertEqual([book.connect("dev-b", c).ok for c in ("early", "late", "open")], [False] * 3)
        self.now = 10.0
        self.assertEqual([book.check_connection(c, "read").code for c in ("late", "early")],
                         ["device_revoked", "connection_unknown"])
        self.assertEqual([book.connect("dev-b", c).ok for c in ("early", "late", "open")], [True, False, False])
        self.now = 1000.0
        self.assertEqual(book.check_connection("open", "read").code, "device_revoked")

    def test_racing_revocations_name_each_connection_exactly_once(self) -> None:
        clock = LingeringClock()
        book = device_state.DeviceBook(clock=clock)
        book.add(self.grant(), expires_at=3600.0)
        names = [f"c-{n}" for n in range(WORKERS)]
        for name in names:
            book.connect("dev-a", name)
        named = race(lambda n: book.connect("dev-a", f"new-{n}") if n % 2 else book.revoke("dev-a"))
        self.assertFalse(clock.overlapped.is_set(), "two decisions were made at once")
        late = [f"new-{n}" for n in range(1, WORKERS, 2) if named[n].ok]
        self.assertEqual(sorted(conn for closed in named[::2] for conn in closed), sorted(names + late))
        self.assertFalse(book.has_live_connections("dev-a"))


class RelayStoreContracts(unittest.TestCase):
    def setUp(self) -> None:
        self.fs, self.now = MemoryPosix(), 100.0
        for name in ("os", "fcntl", "tempfile"):
            patcher = patch.object(relay_store, name, self.fs)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.folder = relay_store.relay_folder("/home/state")

    def tearDown(self) -> None:
        self.assertEqual((self.fs.fds, [p for p in self.fs.nodes if "/tmp-" in p]), ({}, []), "left open or behind")

    def take(self, window: relay_store.KeyWindow, cap: int = 2) -> int | None:
        return window.take(lambda: self.now, cap, 60.0)

    def test_the_folder_chain_is_made_owner_only_and_any_drift_is_refused(self) -> None:
        made = {p: stat.S_IMODE(node.st_mode) for p, node in self.fs.nodes.items() if p != "/"}
        self.assertEqual(made, {"/home": 0o700, "/home/state": 0o700, "/home/state/relay": 0o700})
        for field, bad in (("st_mode", stat.S_IFDIR | 0o750), ("st_mode", stat.S_IFLNK | 0o700), ("st_uid", 0)):
            with patch.object(self.fs.nodes[self.folder], field, bad):
                with self.assertRaises(relay_store.RelayStateRefused, msg=f"{field} {bad:o}"):
                    relay_store.relay_folder("/home/state")
        with self.assertRaises(relay_store.RelayStateRefused):
            relay_store.relay_folder("home/state")

    def test_a_full_window_opens_exactly_one_window_after_its_oldest_frame(self) -> None:
        window = relay_store.KeyWindow(self.folder, "k")
        first = self.take(window)
        self.now = 130.0
        self.assertEqual((first, self.take(window), self.take(window)), (None, None, 2))
        self.now = 159.0
        self.assertEqual(self.take(window), 2)
        self.now = 160.0
        self.assertEqual((self.take(window), self.take(window)), (None, 2))

    def test_corrupt_window_rows_are_dropped_and_sound_ones_still_count(self) -> None:
        window = relay_store.KeyWindow(self.folder, "k")
        self.now = 2.0
        self.assertIsNone(self.take(window))
        for raw, kept in ((b'[NaN, Infinity, true, "1", null, [1], 3.0, -58.0, 1.5]', [1.5]), (b"[1.5, 1", []),
                          (b'{"1": 1.5}', []), (b"\xff", []), (b"", [])):
            self.fs.nodes[window.path].data = raw
            self.assertIsNone(self.take(window), raw)
            self.assertEqual(json.loads(self.fs.nodes[window.path].data), [*kept, 2.0], raw)

    def test_a_keys_stops_and_other_keys_never_share_its_window(self) -> None:
        windows = [relay_store.KeyWindow(self.folder, key, stop=stop)
                   for key in ("label-a", "label-ab", "device-a") for stop in (False, True)]
        self.assertEqual([self.take(window, 1) for window in windows], [None] * 6)
        self.assertEqual([self.take(window, 1) for window in windows], [1] * 6)

    def test_a_record_limit_trims_only_its_own_keys_oldest_lines(self) -> None:
        foreign = [b'{"key": "other", "n": 0}\n', b"not json\n", b"[1]\n"]
        mine = relay_store.RefusalRecord(self.folder, 2, key="mine")
        relay_store.RefusalRecord(self.folder, None).add({"key": "mine", "n": 1})
        node = self.fs.nodes[mine.path]
        node.data += b"".join(foreign)
        for n in (2, 3):
            mine.add({"key": "mine", "n": n})
        self.assertEqual(self.fs.nodes[mine.path].data.splitlines(keepends=True),
                         [*foreign, b'{"key": "mine", "n": 2}\n', b'{"key": "mine", "n": 3}\n'])
        relay_store.RefusalRecord(self.folder, 1).add({"n": 4})  # with no key, every line counts
        self.assertEqual(relay_store.read_refusals(self.folder), [{"n": 4}])

    def test_an_event_that_is_not_json_and_a_limit_of_zero_write_nothing(self) -> None:
        relay_store.RefusalRecord(self.folder, 0).add({"n": 1})
        self.assertNotIn(f"{self.folder}/{relay_store.RECORD_FILE}", self.fs.nodes)
        for limit in (None, 5):
            with self.assertRaises(ValueError):
                relay_store.RefusalRecord(self.folder, limit).add({"seen": NAN})
        self.assertEqual(relay_store.read_refusals(self.folder), [])

    def test_a_failed_publish_keeps_the_old_window_and_leaves_no_file_behind(self) -> None:
        window = relay_store.KeyWindow(self.folder, "k")
        self.take(window)
        with patch.object(self.fs, "replace", side_effect=OSError(errno.EIO, "no rename")):
            with self.assertRaises(OSError):
                self.take(window)
        self.assertEqual(sorted(self.fs.nodes), ["/", "/home", "/home/state", self.folder, window.path])
        self.assertEqual(json.loads(self.fs.nodes[window.path].data), [100.0])
        self.assertEqual((self.take(window), self.take(window)), (None, 2))

    def test_racing_sessions_of_one_key_forward_exactly_the_cap(self) -> None:
        self.take(relay_store.KeyWindow(self.folder, "k"))
        start, deadline = self.fs.opened, time.monotonic() + WATCHDOG_S

        def clock() -> float:  # the lock's first holder waits until every session has opened the same inode
            while self.fs.opened < start + WORKERS and time.monotonic() < deadline:
                time.sleep(0.001)
            return 100.0

        seen = race(lambda n: relay_store.KeyWindow(self.folder, "k").take(clock, 4, 60.0))
        self.assertEqual(sorted(map(str, seen)), ["4"] * (WORKERS - 3) + ["None"] * 3)
        self.assertEqual(json.loads(self.fs.nodes[f"{self.folder}/window-k.json"].data), [100.0] * 4)


class PqSessionContracts(unittest.TestCase):
    KEY = "ab" * 32
    STRICT = pq.RosenpassStatus(True, "strict", 10.0, 120.0, True)
    HYBRID = pq.QuicHandshake("1.7.0", pq.REQUIRED_QUIC_GROUP, KEY)
    RELAYED = pq.RelayPathOutcome(10.0, False, False)

    def session(self) -> pq.PqTransportSession:
        session = pq.PqTransportSession("peer", self.KEY)
        session.complete_pq_handshake(self.STRICT, self.HYBRID)
        return session

    def send(self, session: pq.PqTransportSession, payload: object):
        return answer(session.send_data, payload, watchdog=self.STRICT)

    def test_frames_are_kept_in_send_order_and_a_refused_one_ends_the_stream(self) -> None:
        session = self.session()
        session.send_relay_first(b"0", self.RELAYED, watchdog=self.STRICT)
        for payload in (b"1", b"", b"1", b"2"):
            self.assertIsNone(self.send(session, payload))
        self.assertEqual([self.send(session, p) for p in (bytearray(b"3"), b"4")], [E_MESH_PQ_DEGRADED] * 2)
        self.assertEqual((session.sent_frames, session.active_path), ([b"0", b"1", b"", b"1", b"2"], None))

    def test_a_replayed_handshake_reopens_nothing_and_needs_a_new_relay_frame(self) -> None:
        session = self.session()
        session.send_relay_first(b"0", self.RELAYED, watchdog=self.STRICT)
        self.assertIsNone(answer(session.complete_pq_handshake, self.STRICT, self.HYBRID))
        self.assertEqual((self.send(session, b"1"), session.state), (E_MESH_PQ_DEGRADED, pq.PeerState.DEGRADED_CLOSED))
        self.assertEqual(answer(session.complete_pq_handshake, self.STRICT, self.HYBRID), E_MESH_PQ_DEGRADED)
        self.assertEqual((session.tunnel_open, session.sent_frames), (False, [b"0"]))

    def test_timings_that_are_not_finite_or_in_bounds_carry_no_frame(self) -> None:
        session = self.session()
        for first_byte in (NAN, INF, -1.0, pq.RELAY_FIRST_BUDGET_MS, True, 10**400):
            path = replace(self.RELAYED, relay_first_byte_ms=first_byte)
            seen = answer(session.send_relay_first, b"x", path, watchdog=self.STRICT)
            self.assertEqual((seen, session.state), (E_RELAY_FIRST_STALL, pq.PeerState.PQ_HANDSHAKE_OK), first_byte)
        for field, value in (("psk_age_s", NAN), ("psk_age_s", -1.0), ("rotation_interval_s", INF),
                             ("rotation_interval_s", NAN), ("psk_age_s", 10**400)):
            session, status = self.session(), replace(self.STRICT, **{field: value})
            seen = answer(session.send_relay_first, b"x", self.RELAYED, watchdog=status)
            self.assertEqual((seen, session.sent_frames), (E_MESH_PQ_DEGRADED, []), (field, value))

    def test_a_closure_racing_a_send_never_lands_inside_it(self) -> None:
        session, closed = self.session(), threading.Event()
        session.send_relay_first(b"0", self.RELAYED, watchdog=self.STRICT)
        inside = []

        def close() -> None:
            answer(session.check_rosenpass_watchdog, replace(self.STRICT, active=False))
            closed.set()

        closer = threading.Thread(target=close, daemon=True)

        class Watched(pq.RosenpassStatus):
            def __getattribute__(self, name: str):
                if name == "psk_age_s":  # the send is being decided: the closure must wait for it
                    closer.start()
                    inside.append(closed.wait(0.2))
                return super().__getattribute__(name)

        seen = answer(session.send_data, b"1", watchdog=Watched(True, "strict", 10.0, 120.0, True))
        closer.join(WATCHDOG_S)
        self.assertEqual((inside, seen, session.sent_frames), ([False], None, [b"0", b"1"]))
        self.assertEqual((self.send(session, b"2"), session.sent_frames), (E_MESH_PQ_DEGRADED, [b"0", b"1"]))


class WireAndGrantContracts(unittest.TestCase):
    def test_a_stream_cut_at_any_byte_gives_the_whole_frames_then_a_refusal(self) -> None:
        wire, ends = io.BytesIO(), []
        for n in (1, 2):
            codec.write_message(wire, {"id": n})
            ends.append(wire.tell())
        for cut in range(ends[1] + 1):
            stream = io.BytesIO(wire.getvalue()[:cut])
            whole = [{"id": n + 1} for n, end in enumerate(ends) if end <= cut]
            self.assertEqual([codec.read_message(stream) for _ in whole], whole, cut)
            self.assertEqual(answer(codec.read_message, stream), None if cut in (0, *ends) else "frame_truncated", cut)

    def test_a_length_over_the_limit_is_refused_with_its_body_unread(self) -> None:
        body = b'{"id":1}'
        for limit, seen, left in ((len(body), {"id": 1}, 0), (len(body) - 1, "frame_too_large", len(body))):
            stream = io.BytesIO(codec.HEADER.pack(len(body)) + body)
            self.assertEqual(answer(codec.read_message, stream, max_bytes=limit), seen)
            self.assertEqual(len(stream.read()), left)

    def test_a_snapshot_with_any_byte_changed_cut_or_added_is_refused(self) -> None:
        image = hand_frames.encode_snapshot(3, 5, b"result")
        self.assertEqual(hand_frames.decode_snapshot(image, epoch=3), hand_frames.Snapshot(3, 5, b"result"))
        flipped = [image[:n] + bytes([image[n] ^ 1]) + image[n + 1:] for n in range(len(image))]
        for bad in (*flipped, *(image[:n] for n in range(len(image))), image + b"\0"):
            self.assertIn(answer(hand_frames.decode_snapshot, bad),
                          {"bad_header", "stale_frame", "bad_geometry", "bad_length", "bad_crc"}, bad)
        self.assertEqual(answer(hand_frames.decode_snapshot, image, epoch=4), "stale_frame")

    def test_a_grant_serves_its_own_session_job_and_broker_only(self) -> None:
        door, other = (broker.CapabilityBroker(key=bytes([n]) * 32, clock=lambda: 10.0) for n in (1, 2))
        grant = door.issue_grant("hand-1", "sid-1", "job-1", "run.stop", 2).as_dict()
        call = {"hand": "hand-1", "sid": "sid-1", "job": "job-1", "capability": "run.stop", "chunk": 1}
        self.assertTrue(door.check(grant, call)["ok"])
        self.assertEqual(answer(other.check, grant, call), "bad_mac")
        for name, value in (("hand", "hand-2"), ("sid", "sid-2"), ("job", "job-2"), ("capability", "read")):
            self.assertEqual(answer(door.check, grant, {**call, name: value}), "call_mismatch", name)
            self.assertEqual(answer(door.check, {**grant, name: value}, {**call, name: value}), "bad_mac", name)
        self.assertEqual(answer(door.check, grant, {**call, "chunk": 2}), "chunk_out_of_range")

    def test_one_session_forwards_only_its_rights_and_keeps_stop_when_polling_is_capped(self) -> None:
        sent, wire, out = [], io.BytesIO(), io.BytesIO()
        daemon = SimpleNamespace(request=lambda m: sent.append(m["id"]) or {"ok": True, "id": m["id"]},
                                 close=lambda: None)
        for n, method in enumerate(("run.list", "run.start", "run.list", "run.stop", "config.set")):
            codec.write_message(wire, {"op": "control", "id": n, "method": method, "params": {}})
        wire.write(b"\0\0")  # the stream then breaks inside a header
        with (patch.object(relay, "require_unix_transport"), patch.object(relay, "check_socket_directory"),
              patch.object(relay, "refuse_remote_bind", side_effect=str)):
            session = relay.Relay("/run/none.sock", environ={}, uid=1000, device_id="dev-a", max_frames=1,
                                  cap_scope="session", record_max=0, connect=lambda path, timeout_s: daemon)
            self.assertEqual(session.serve(io.BytesIO(wire.getvalue()), out), relay.EXIT_STREAM)
        out.seek(0)
        replies = [(m.get("id"), m.get("error", {}).get("code")) for m in iter(lambda: codec.read_message(out), None)]
        self.assertEqual(replies, [(0, None), (1, "scope_refused"), (2, "rate_limited"), (3, None),
                                   (4, "scope_refused"), (None, "bad_frame")])
        self.assertEqual(sent, [0, 3])


if __name__ == "__main__":
    unittest.main()
