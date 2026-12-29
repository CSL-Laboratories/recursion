"""Cross-module contracts for paired devices, signed grants and local relay state.

DeviceBook retains records in memory. CredentialStore persists device tokens,
and the broker owns the versioned revocation chain. No daemon or socket is used.
"""

from __future__ import annotations

import hashlib
import io
import itertools
import json
import math
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

from recursion_core.control import credentials
from recursion_core.remote import broker, codec, hand_frames, pairing, relay, relay_store, ssh_transport
from recursion_core.remote.device_state import DeviceBook
from recursion_core.remote.tests.support import FakeClock

_NEED_LOCK = unittest.skipIf(
    os.name == "nt" or credentials.fcntl is None or relay_store.fcntl is None,
    "local stores and relay require POSIX file locks",
)
DAY = 86400


def draws():
    numbers = itertools.count(1)
    return lambda size: next(numbers).to_bytes(size, "big")


def paired(clock):
    offers = pairing.OfferBook(clock=clock, random_bytes=draws())
    offer = offers.issue(scopes=pairing.DEVICE_SCOPES, label="Phone")
    return offers.redeem(offer.offer_id, offer.code, source="peer")


def race(items, action):
    """Collect every worker result in input order, propagating worker failures."""
    gate = threading.Barrier(len(items), timeout=5)

    def worker(item):
        gate.wait()
        return action(item)

    with ThreadPoolExecutor(max_workers=len(items)) as pool:
        return list(pool.map(worker, items))


class DeviceContracts(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock(0.0)
        self.grant = paired(self.clock)
        self.device = self.grant.device_id

    def test_public_bytes_are_canonical_and_detached_for_all_scope_orders(self):
        scopes = ("read", "run.status", "run.stop")
        expected = json.dumps([{
            "device_id": self.device, "label": "Phone", "scopes": list(scopes),
            "paired_at": 0.0, "expires_at": 12.0, "state": "active",
        }], sort_keys=True, separators=(",", ":")).encode("ascii")
        for order in itertools.permutations(scopes):
            with self.subTest(order=order):
                book = DeviceBook(clock=self.clock)
                book.add(replace(self.grant, scopes=order), expires_at=12)
                view = book.list()
                self.assertEqual(hand_frames.canonical_json(view), expected)
                view[0]["scopes"].append("manage")
                view[0]["state"] = "revoked"
                self.assertEqual(hand_frames.canonical_json(book.list()), expected)
                self.assertEqual(book.peek(self.device, "manage").code, "scope_refused")

    def test_mixed_activity_traces_obey_the_earliest_deadline(self):
        # Four six-day intervals. An idle device may expire mid-trace.
        for trace in itertools.product(("peek", "deny", "call", "link"), repeat=4):
            with self.subTest(trace=trace):
                self.clock.now = 0.0
                book = DeviceBook(clock=self.clock)
                record = book.add(self.grant, expires_at=10**300)
                self.assertEqual(record.expires_at, 30 * DAY)
                self.assertTrue(book.connect(self.device, "line").ok)
                deadline = 7 * DAY
                for day, op in zip((6, 12, 18, 24), trace):
                    now = self.clock.now = day * DAY
                    if op == "link":
                        decision = book.check_connection("line", "read", expected_device_id=self.device)
                    elif op == "peek":
                        decision = book.peek(self.device, "read")
                    else:
                        decision = book.admit(self.device, "run" if op == "deny" else "run.stop")
                    if now >= deadline:
                        self.assertEqual(decision.code, "device_expired")
                    elif op == "deny":
                        self.assertEqual(decision.code, "scope_refused")
                    else:
                        self.assertTrue(decision.ok)
                        if op != "peek":
                            deadline = min(now + 7 * DAY, 30 * DAY)
                    state = "active" if now < deadline else "expired"
                    self.assertEqual(book.list()[0]["state"], state)
                if now < deadline:
                    self.clock.now = math.nextafter(deadline, -math.inf)
                    self.assertTrue(book.peek(self.device, "read").ok)
                    self.clock.now = deadline
                self.assertEqual(book.check_connection("line", "read").code, "device_expired")
                self.assertEqual(book.list()[0]["state"], "expired")

    def test_competing_grants_cannot_mix_or_replace_a_device(self):
        book = DeviceBook(clock=self.clock)
        grants = [replace(self.grant, offer_id=str(i), label=f"Phone {i}",
                          scopes=("run.stop",) if i % 2 else ("read",)) for i in range(8)]

        def add(i):
            try:
                return book.add(grants[i], expires_at=10 + i)
            except pairing.PairingRefused as error:
                self.assertEqual(error.code, "device_exists")
                return None

        results = race(range(len(grants)), add)
        winner, = [i for i, value in enumerate(results) if value is not None]
        grant = grants[winner]
        row, = book.list()
        self.assertEqual((row["label"], row["scopes"], row["expires_at"]),
                         (grant.label, list(grant.scopes), 10 + winner))
        for state in ("active", "expired", "revoked"):
            if state == "expired":
                self.clock.now = 20
            if state == "revoked":
                book.revoke(self.device)
            for candidate in (grant, grants[winner - 1]):
                with self.assertRaises(pairing.PairingRefused) as caught:
                    book.add(candidate, expires_at=100)
                self.assertEqual(caught.exception.code, "device_exists")
            self.assertEqual(book.list(), [dict(row, state=state)])

    def test_equal_release_times_and_stale_disconnects_across_many_owners(self):
        book = DeviceBook(clock=self.clock, revoked_connection_keep_s=2)
        keys = (7, "seven", (7,), b"seven")
        for i in range(24):
            owner = f"phone_{i}"
            book.add(replace(self.grant, device_id=owner), expires_at=200)
            for key in keys:
                self.assertTrue(book.connect(owner, key).ok)
                book.disconnect(key, expected_device_id=f"phone_{i - 1}")
                self.assertEqual(book.connection_owner(key), owner)
            self.assertCountEqual(book.revoke(owner), keys)
            self.assertFalse(book.has_any_live_connections())
            for key in keys:
                book.disconnect(key, expected_device_id=owner)
            self.clock.now += 1
            for key in keys:
                book.disconnect(key, expected_device_id=owner)
                self.assertEqual(book.check_connection(key, "read").code, "device_revoked")
            self.assertEqual(len(book._revoked_heap), len(keys))
            self.clock.now += 1
            self.assertIsNone(book.connection_owner(keys[0]))
            self.assertFalse(book._revoked_heap)
            self.assertFalse(book._revoked)
        for row in book.list():
            self.assertEqual(book.admit(row["device_id"], "read").code, "device_revoked")


class PairingContracts(unittest.TestCase):
    def test_concurrent_cancellation_and_redemption_agree_on_one_final_state(self):
        offers = pairing.OfferBook(clock=FakeClock(), random_bytes=draws())
        item = offers.issue(label="Phone", scopes=("read",))

        def claim(index):
            if index == 0:
                return offers.cancel(item.offer_id)
            try:
                return offers.redeem(item.offer_id, item.code, source=str(index))
            except pairing.PairingRefused as error:
                return error.code

        cancelled, *attempts = race(range(8), claim)
        grants = [value for value in attempts if isinstance(value, pairing.PairingGrant)]
        if cancelled:
            self.assertEqual(attempts, ["pairing_offer_cancelled"] * 7)
            self.assertEqual(offers.state(item.offer_id), "cancelled")
        else:
            self.assertEqual(len(grants), 1)
            self.assertEqual(grants[0].offer_id, item.offer_id)
            self.assertEqual(attempts.count("pairing_code_used"), 6)
            self.assertEqual(offers.state(item.offer_id), "redeemed")

    def test_offer_churn_preserves_live_offers_and_never_reopens_a_used_code(self):
        clock = FakeClock()
        offers = pairing.OfferBook(clock=clock, random_bytes=draws())
        live = offers.issue(label="kept", scopes=("read",))
        used = offers.issue(label="used", scopes=("read",))
        offers.redeem(used.offer_id, used.code, source="peer")
        for i in range(1024):
            last = offers.issue(label=str(i), scopes=("run.stop",))
            self.assertTrue(offers.cancel(last.offer_id))
            self.assertLessEqual(len(offers._offers), 1024)
        self.assertIsNone(offers.state(used.offer_id))
        self.assertEqual(offers.state(live.offer_id), "open")
        for item, reason in ((used, "pairing_code_invalid"), (last, "pairing_offer_cancelled")):
            with self.assertRaises(pairing.PairingRefused) as caught:
                offers.redeem(item.offer_id, item.code, source="peer")
            self.assertEqual(caught.exception.code, reason)
        grant = offers.redeem(live.offer_id, live.code, source="peer")
        self.assertEqual((grant.label, grant.scopes), ("kept", ("read",)))

    def test_full_assertion_book_reclaims_only_used_or_expired_slots(self):
        clock = FakeClock()
        book = pairing.AssertionBook(clock=clock, random_bytes=draws())
        ids = [book.issue("run") for _ in range(4096)]
        with self.assertRaises(pairing.PairingRefused) as caught:
            book.issue("approve")
        self.assertEqual(caught.exception.code, "assertion_busy")
        book.accept(ids[-1], "run")
        clock.now += 1
        fresh = book.issue("approve")
        self.assertEqual(set(book._by_id), {*ids[:-1], fresh})
        clock.now += 59
        other = book.issue("run")
        self.assertEqual(len(book._by_id), 4096)
        for token, code in ((ids[-1], "assertion_invalid"), (ids[0], "assertion_invalid"),
                            (ids[1], "assertion_expired")):
            with self.assertRaises(pairing.PairingRefused) as caught:
                book.accept(token, "run")
            self.assertEqual(caught.exception.code, code)
        book.accept(fresh, "approve")
        book.accept(other, "run")

    def test_global_limit_survives_source_eviction_until_exact_offer_deadline(self):
        clock = FakeClock()
        limit = pairing.AttemptLimiter(overall=8, window_s=10, max_sources=2)
        offers = pairing.OfferBook(clock=clock, random_bytes=draws(), ttl_s=10, limiter=limit)
        item = offers.issue(label="phone", scopes=("read",))
        for i in range(8):
            with self.assertRaises(pairing.PairingRefused) as caught:
                offers.redeem("missing", item.code, source=str(i))
            self.assertEqual(caught.exception.code, "pairing_code_invalid")
            self.assertNotIn(item.code, repr(caught.exception))
        self.assertEqual(list(limit._by_source), ["6", "7"])
        for now, reason in ((item.deadline - 1, "pairing_rate_limited"),
                            (item.deadline, "pairing_code_expired")):
            clock.now = now
            with self.assertRaises(pairing.PairingRefused) as caught:
                offers.redeem(item.offer_id, item.code, source="0")
            self.assertEqual(caught.exception.code, reason)
        self.assertEqual(list(limit._all), [item.deadline])


@_NEED_LOCK
class DeviceCredentialContracts(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(folder) / "devices.json"
        self.clock = FakeClock(100)
        self.events = []
        self.grant = paired(self.clock)
        self.device = self.grant.device_id
        self.book = DeviceBook(clock=self.clock)
        record = self.book.add(self.grant, expires_at=120)
        self.store = self.reader()
        with patch.object(credentials, "secrets") as source:
            source.token_bytes.side_effect = draws()
            source.token_urlsafe.return_value = "test-device"
            source.token_hex.return_value = "test-write"
            self.token, self.cred = self.store.mint(
                "device", self.device, self.grant.token_scopes, expires_at=int(record.expires_at))
        self.digest = hashlib.sha256(self.token.encode("ascii")).hexdigest()

    def reader(self):
        limit = credentials.FailedAuthLimit(clock=self.clock)
        return credentials.CredentialStore(str(self.path), wall=self.clock, limit=limit,
                                           emit=lambda kind, data: self.events.append((kind, data)))

    def refused(self, reader, token, reason):
        with self.assertLogs(credentials.log) as logs, self.assertRaises(credentials.CredentialRefused) as caught:
            reader.verify(token, peer="phone")
        self.assertEqual(caught.exception.detail, reason)
        surface = repr((logs.output, caught.exception, self.events, reader, self.book.list()))
        for secret in (self.token, self.digest, token):
            self.assertNotIn(secret, surface)

    def test_only_whole_rights_persist_and_both_clocks_expire_at_the_boundary(self):
        self.assertEqual(self.grant.relay_methods, ("run.stop",))
        self.assertEqual(self.cred.scopes, {"read"})
        self.assertEqual(self.cred.id, self.device)
        row = dict(self.cred.public(), token_sha256=self.digest)
        expected = hand_frames.canonical_json({"version": 1, "credentials": [row]})
        self.assertEqual(self.path.read_bytes(), expected)
        self.assertNotIn(self.token.encode("ascii"), expected)
        reader = self.reader()
        self.clock.now = 119
        self.assertTrue(self.book.admit(self.device, "run.stop").ok)
        self.assertEqual(reader.verify(self.token, peer="phone"), self.cred)
        self.clock.now = 120
        self.assertEqual(self.book.admit(self.device, "run.stop").code, "device_expired")
        self.refused(reader, self.token, "token_expired")
        self.assertEqual(self.reader().held("device", self.device), set())
        self.assertEqual(self.path.read_bytes(), expected)

    def test_malformed_and_revoked_tokens_leave_no_secret_in_logs_or_events(self):
        reader = self.reader()
        for bad in (self.token[:-1], self.token + "\n", self.token + "\u2603"):
            self.refused(reader, bad, "token_malformed")
        self.refused(reader, self.token[:-1] + "Z", "token_unknown")
        self.assertEqual(reader.verify(self.token, peer="phone"), self.cred)
        self.clock.now += 1
        self.book.revoke(self.device)
        revoked = self.store.revoke(self.cred.token_id)
        self.assertEqual(revoked.revoked_at, 101)
        data = self.path.read_bytes()
        for view in (reader, self.reader(), self.store):
            self.clock.now += 1
            self.refused(view, self.token, "token_revoked")
            self.assertEqual(view.revoke(self.cred.token_id), revoked)
            self.assertFalse(view.grant_scopes(self.cred.token_id, "device", self.device))
            self.assertEqual(self.book.peek(self.device, "read").code, "device_revoked")
        self.assertEqual([kind for kind, _ in self.events], ["credential.issued", "credential.revoked"])
        self.assertEqual(self.path.read_bytes(), data)

    def test_pending_revocation_survives_json_repair_and_retry(self):
        valid = self.path.read_bytes()
        self.clock.now = 105
        self.path.write_bytes(valid[:15])
        with self.assertRaises(credentials.CredentialStoreError):
            self.store.revoke(self.cred.token_id)
        self.refused(self.store, self.token, "store_unavailable")
        self.path.write_bytes(valid)
        self.clock.now = 110
        self.refused(self.store, self.token, "token_revoked")
        self.assertEqual(self.store.revoke(self.cred.token_id).revoked_at, 105)
        reader = self.reader()
        self.refused(reader, self.token, "token_revoked")
        self.assertEqual(reader.grants(), [replace(self.cred, revoked_at=105)])
        self.assertEqual([kind for kind, _ in self.events], ["credential.issued", "credential.revoked"])

    def test_corrupt_replacements_deny_cached_and_new_readers_until_repaired(self):
        valid = self.path.read_bytes()
        row, = json.loads(valid)["credentials"]
        bad_rows = [
            [dict(row, expires_at=100)], [dict(row, scopes=["manage"])],
            [row, dict(row, id="another", token_sha256="f" * 64)],
            [row, dict(row, id="another", token_id="ctk-other")],
        ]
        broken = [valid[:-1], b"\xff", b"null", b'{"version":0,' + valid[1:],
                  valid.replace(b'"revoked_at":null', b'"revoked_at":NaN')]
        broken.extend(hand_frames.canonical_json({"version": 1, "credentials": rows}) for rows in bad_rows)
        staging = self.path.parent / "replacement"

        def publish(data):
            staging.write_bytes(data)
            staging.chmod(0o600)
            staging.replace(self.path)

        for i, data in enumerate(broken):
            with self.subTest(case=i):
                self.assertEqual(self.store.verify(self.token, peer="phone"), self.cred)
                publish(data)
                self.refused(self.store, self.token, "store_unavailable")
                with self.assertRaises(credentials.CredentialStoreError):
                    self.reader()
                with self.assertRaises(credentials.CredentialStoreError):
                    self.store.grant_scopes(self.cred.token_id, "device", self.device)
                self.assertEqual(self.path.read_bytes(), data)
                publish(valid)
                self.assertEqual(self.store.verify(self.token, peer="phone"), self.cred)
                self.assertEqual(self.reader().grants(), [self.cred])


class SignedStateContracts(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.key = b"test-only-" * 4
        self.authority = broker.CapabilityBroker(key=self.key, clock=self.clock)
        self.device = paired(self.clock).device_id
        with patch.object(broker, "secrets") as source:
            source.token_hex.return_value = "ab" * 16
            self.grant = self.authority.issue_grant(self.device, "session", "job", "read", 2, ttl_s=1)
        self.call = dict(hand=self.device, sid="session", job="job", capability="read", chunk=0)
        self.frame = hand_frames.encode_snapshot(1, 0, b"sample")

    def ack(self, grant):
        return self.authority.ack("job", 0, self.frame, grant=grant)

    def test_cached_ack_still_requires_an_authentic_live_grant(self):
        wire = json.loads(hand_frames.canonical_json(self.grant.as_dict()))
        outcome = self.ack(wire)
        self.assertEqual(outcome["status"], "recorded")
        self.assertEqual(self.ack(self.grant), outcome)
        mac = wire["mac"]
        changed = ("a" if mac[0] != "a" else "b") + mac[1:]
        for change, code in (({"mac": changed}, "bad_mac"), ({"mac": mac[:-1]}, "bad_value"),
                             ({"nonce": "zz" * 16}, "bad_value"), ({"extra": mac}, "bad_grant"),
                             ({"expires_at_ms": wire["expires_at_ms"] + 1}, "bad_mac")):
            with self.subTest(field=list(change)):
                bad = dict(wire, **change)
                for action in (self.ack, lambda grant: self.authority.check(grant, self.call)):
                    with self.assertRaises(broker.BrokerRefused) as caught:
                        action(bad)
                    self.assertEqual(caught.exception.code, code)
                    surface = repr((caught.exception, self.authority, self.authority.state(), outcome))
                    for secret in (self.key.decode("ascii"), bad["mac"], bad["nonce"]):
                        self.assertNotIn(secret, surface)
        self.clock.now += 1
        with self.assertRaises(broker.BrokerRefused) as caught:
            self.ack(wire)
        self.assertEqual(caught.exception.code, "grant_expired")
        self.assertEqual(self.authority.ledger(), (outcome,))

    def test_competing_signed_heads_commit_one_complete_history(self):
        auth = self.authority
        previous = broker.GENESIS_HASH
        revoked = set()

        def apply(head):
            try:
                return auth.apply_revocation_head(head)
            except broker.BrokerRefused as error:
                return error.code

        for version in range(1, 9):
            names = [f"phone_{version}_{i}" for i in range(4)]
            heads = [auth.sign_revocation_head(version, previous, [*revoked, name]) for name in names]
            results = race(heads, apply)
            self.assertCountEqual(results, [version] + ["revocation_rollback"] * 3)
            winner = results.index(version)
            revoked.add(names[winner])
            previous = broker.head_hash(heads[winner])
            state = auth.state()
            self.assertEqual(state["revocation_version"], version)
            self.assertEqual(state["revocation_hash"], previous)
            self.assertEqual(state["revoked"], tuple(sorted(revoked)))
            # The next version must reject a valid signature from the losing branch.
            losing = broker.head_hash(heads[winner - 1])
            fork = auth.sign_revocation_head(version + 1, losing, revoked)
            shrink = auth.sign_revocation_head(version + 1, previous, revoked - {names[winner]})
            self.assertEqual(apply(fork), "revocation_fork")
            self.assertEqual(apply(shrink), "revocation_shrink")
            self.assertEqual(auth.state(), state)

    def test_revocation_wire_damage_leaves_the_last_good_version_usable(self):
        auth = self.authority
        first = auth.sign_revocation_head(1, broker.GENESIS_HASH, ["other"])
        auth.apply_revocation_head(first)
        state = auth.state()
        head = auth.sign_revocation_head(2, state["revocation_hash"], ["other", self.device])
        for delta, code in (({"revoked": ["other"]}, "bad_revocation_mac"),
                            ({"version": True}, "bad_value"), ({"mac": None}, "bad_value"),
                            ({"revoked": ["other", "other"]}, "bad_revocation_head")):
            with self.assertRaises(broker.BrokerRefused) as caught:
                auth.apply_revocation_head(json.loads(hand_frames.canonical_json(dict(head, **delta))))
            self.assertEqual(caught.exception.code, code)
            self.assertEqual(auth.state(), state)
            self.assertTrue(auth.check(self.grant, self.call)["ok"])
        self.assertEqual(auth.apply_revocation_head(json.loads(hand_frames.canonical_json(head))), 2)
        with self.assertRaises(broker.BrokerRefused) as caught:
            self.ack(self.grant)
        self.assertEqual(caught.exception.code, "hand_revoked")
        self.assertEqual(auth.ledger(), ())


class RelayContracts(unittest.TestCase):
    def test_transport_failures_never_echo_the_submitted_code_or_retry_unknown_delivery(self):
        offers = pairing.OfferBook(clock=FakeClock(), random_bytes=draws())
        offer = offers.issue(scopes=("read",), label="Phone")
        params = {"token": offer.code}
        for persistent in (True, False):
            for during in ("connect", "request"):
                with self.subTest(persistent=persistent, during=during):
                    client = Mock()
                    connect = Mock(return_value=client)
                    failing = connect if during == "connect" else client.request
                    failing.side_effect = OSError(offer.code)
                    api = ssh_transport.RelayAPI(connect=connect, persistent=persistent)
                    answer = api.call("run.status", params)
                    connect.assert_called_once_with()
                    if during == "request":
                        client.request.assert_called_once_with(
                            {"op": "control", "method": "run.status", "params": params})
                    else:
                        client.request.assert_not_called()
                    self.assertEqual(answer, {"code": "control_api_unavailable",
                                              "detail": f"{during}:OSError",
                                              "delivered": False if during == "connect" else "unknown"})
                    self.assertNotIn(offer.code, repr(answer))

    def test_invalid_json_values_drop_all_private_fields_even_after_reframing(self):
        secret = "test-only-private-data"
        for value in ("NaN", "-Infinity", "1e900", r'"\udfff"'):
            with self.subTest(value=value):
                body = ('{"op":"control","method":"run.status","id":[1,false],'
                        '"params":{"token":"' + secret + '","data":[' + value + ']}}').encode("ascii")
                wire = codec.HEADER.pack(len(body)) + body
                frame = codec.read_message(io.BytesIO(wire))
                self.assertIsInstance(frame, codec.RefusedFrame)
                self.assertEqual(frame, {"id": [1, False]})
                error = codec.relay_error("bad_frame", delivered=False, detail=frame.detail, request=frame)
                for size in (96, 128, 256):
                    fitted = codec.fitted(error, max_bytes=size)
                    output = io.BytesIO()
                    codec.write_message(output, fitted, max_bytes=size)
                    self.assertNotIn(secret.encode("ascii"), output.getvalue())
                    output.seek(0)
                    reply = codec.read_message(output, max_bytes=size)
                    self.assertIs(reply["error"]["delivered"], False)
                    self.assertEqual(reply["error"]["code"], "bad_frame")
                    if size == 256:
                        self.assertEqual(reply["id"], [1, False])

    @_NEED_LOCK
    def test_stream_refusals_spend_no_slots_and_logs_exclude_pairing_material(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        clock = FakeClock()
        grant = paired(clock)
        events = []
        client = Mock()
        client.request.return_value = {"ok": True, "id": 3}
        connect = Mock(return_value=client)
        server = relay.Relay(os.path.join(folder, "unused"), environ={}, connect=connect, clock=clock,
                             device_id=grant.device_id, rights=grant.scopes, state_dir=folder,
                             max_frames=1, record_max=2, record=events.append)
        secret = "test-only-private-data"
        request = {"op": "control", "method": "run.list", "id": 3, "params": {"token": secret}}
        invalid = json.dumps(dict(request, id=1, extra=math.nan)).encode("ascii")
        wire = codec.HEADER.pack(len(invalid)) + invalid
        denied = dict(request, id=2, method="run.start")
        wire += b"".join(codec.encode_frame(row) for row in (denied, request, dict(request, id=4)))
        output = io.BytesIO()
        self.assertEqual(server.serve(io.BytesIO(wire), output), relay.EXIT_OK)
        output.seek(0)
        answers = [codec.read_message(output) for _ in range(4)]
        self.assertIsNone(codec.read_message(output))
        self.assertEqual([row["id"] for row in answers], [1, 2, 3, 4])
        self.assertEqual(answers[2], {"ok": True, "id": 3})
        for index, code in ((0, "bad_frame"), (1, "scope_refused"), (3, "rate_limited")):
            self.assertEqual(answers[index]["error"]["code"], code)
            self.assertIs(answers[index]["error"]["delivered"], False)
        connect.assert_called_once()
        client.request.assert_called_once_with(request)
        stored = relay_store.read_refusals(server.state_folder)
        for rows in (events, stored):
            self.assertEqual([row["refused"] for row in rows], ["scope_refused", "rate_limited"])
        self.assertNotIn(secret, repr((events, stored, answers)))

    @_NEED_LOCK
    def test_reopened_key_windows_follow_independent_sliding_counts(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        clock = FakeClock()
        history = {False: [], True: []}
        for step in (0, 0, 1, 2, 2, 4, 5, 6, 7, 9, 10, 14):
            clock.now = 100 + step
            for stop, cap in ((True, 2), (False, 3)):
                window = relay_store.KeyWindow(folder, "device-phone", stop=stop)
                times = [stamp for stamp in history[stop] if clock.now - stamp < 5]
                full = len(times) == cap
                with self.subTest(step=step, stop=stop):
                    self.assertEqual(window.take(clock, cap, 5), cap if full else None)
                    if not full:
                        times.append(clock.now)
                    history[stop] = times
                    self.assertEqual(json.loads(Path(window.path).read_bytes()), times)
        self.assertEqual(len(os.listdir(folder)), 2)


if __name__ == "__main__":
    unittest.main()
