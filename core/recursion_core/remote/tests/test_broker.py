"""The L0 capability broker for outbound Hands (lane REMOTE, wave 3, ``broker``).

Pure: no socket, no file. The clocks are stand-ins the tests move by hand, except in the threaded trial.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import threading
import time
import unittest
from unittest.mock import patch

from recursion_core.plugin_host import polyglot_abi
from recursion_core.remote import broker as broker_module
from recursion_core.remote.broker import GENESIS_HASH, BrokerRefused, CapabilityBroker, Grant, head_hash
from recursion_core.remote.hand_frames import encode_snapshot

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
WATCHDOG_S = 60.0
SIGNED = ("v", "hand", "sid", "job", "capability", "chunks", "epoch", "issued_at_ms", "expires_at_ms", "nonce")


class Clock:
    """Seconds on a stand-in monotonic clock. When armed, the next reading runs ``hook`` first."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now
        self.hook = None

    def __call__(self) -> float:
        hook, self.hook = self.hook, None
        if hook is not None:
            hook()
        return self.now


def make(capabilities=("read", "run.stop", "run"), clock=None, key=KEY) -> CapabilityBroker:
    return CapabilityBroker(capabilities, key=key, clock=Clock() if clock is None else clock)


def code_of(work) -> str:
    try:
        work()
    except BrokerRefused as exc:
        return exc.code
    return "accepted"


def call_of(grant: Grant, chunk: int = 0, **changes) -> dict:
    return {"hand": grant.hand, "sid": grant.sid, "job": grant.job, "capability": grant.capability, "chunk": chunk,
            **changes}


def canonical_mac(key: bytes, domain: bytes, body: dict) -> str:
    # Written out here, apart from the broker: sorted keys, compact separators, ASCII, no NaN.
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return hmac.new(key, domain + b"\x00" + text.encode("ascii"), hashlib.sha256).hexdigest()


def forged(grant: Grant, key: bytes = KEY, **changes) -> dict:
    body = {name: getattr(grant, name) for name in SIGNED}
    body.update(changes)
    return {**body, "mac": canonical_mac(key, b"outbound_hand.v1/grant", body)}


def gil_off_requested() -> bool:
    return sys._xoptions.get("gil") == "0" or os.environ.get("PYTHON_GIL") == "0"


def mutate_during_mac(broker, work, mutate, *, after=True):
    """Pause the worker at MAC computation while the caller changes its input."""
    entered, proceed = threading.Event(), threading.Event()
    original = broker._mac
    results, errors = [], []

    def paused(domain, body):
        result = original(domain, body) if after else None
        entered.set()
        if not proceed.wait(WATCHDOG_S):
            raise AssertionError("input mutation did not complete")
        return result if after else original(domain, body)

    def worker():
        try:
            results.append(work())
        except BaseException as exc:
            errors.append(exc)

    with patch.object(broker, "_mac", paused):
        thread = threading.Thread(target=worker)
        thread.start()
        try:
            if not entered.wait(WATCHDOG_S):
                raise AssertionError("worker did not reach MAC computation")
            mutate()
        finally:
            proceed.set()
            thread.join(WATCHDOG_S)
        if thread.is_alive():
            raise AssertionError("worker did not finish")
    if errors:
        raise errors[0]
    return results[0]


class GrantTests(unittest.TestCase):
    def test_broker_check_and_ack_detach_inputs(self) -> None:
        for operation in ("check", "ack"):
            with self.subTest(operation=operation):
                broker = make()
                grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 2)
                wire, call = grant.as_dict(), call_of(grant)
                frame = encode_snapshot(1, 0, b"r")

                def mutate():
                    wire.clear()
                    call.clear()

                def work():
                    if operation == "check":
                        return broker.check(wire, call)
                    return broker.ack("job-1", 0, frame, grant=wire)

                result = mutate_during_mac(broker, work, mutate)
                self.assertEqual(result["job"], "job-1")
                if operation == "check":
                    self.assertEqual(result["chunk"], 0)
                    self.assertTrue(result["ok"])
                else:
                    self.assertEqual(result["status"], "recorded")
                    self.assertEqual(len(broker.ledger()), 1)

    def test_broker_grant_exclusive_expiry(self) -> None:
        clock = Clock(1000.0)
        broker = make(clock=clock)
        grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run.stop", 2)
        self.assertEqual((grant.issued_at_ms, grant.expires_at_ms), (1_000_000, 1_060_000))
        clock.now = 1059.999
        self.assertTrue(broker.check(grant, call_of(grant))["ok"])
        frame = encode_snapshot(grant.epoch, 0, b"r0")
        clock.now = 1060.0
        self.assertEqual(code_of(lambda: broker.check(grant, call_of(grant))), "grant_expired")
        self.assertEqual(code_of(lambda: broker.ack("job-1", 0, frame, grant=grant)), "grant_expired")
        clock.now = 1060.001
        self.assertEqual(code_of(lambda: broker.check(grant, call_of(grant))), "grant_expired")
        self.assertEqual(broker.ledger(), ())
        clock.now = 2000.0
        longest = broker.issue_grant("hand-1", "sid-1", "job-2", "run.stop", 1, ttl_s=300)
        self.assertEqual(longest.expires_at_ms - longest.issued_at_ms, 300_000)
        clock.now = 2299.999
        self.assertTrue(broker.check(longest, call_of(longest))["ok"])
        clock.now = 2300.0
        self.assertEqual(code_of(lambda: broker.check(longest, call_of(longest))), "grant_expired")
        for ttl in (0, -1, 300.001, 301, True, False, float("nan"), float("inf"), "60", None, 0.0001):
            self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-3", "read", 1, ttl_s=ttl)),
                             "bad_ttl", ttl)

    def test_broker_undeclared_capability(self) -> None:
        broker = make(("read", "run.stop"))
        self.assertEqual(broker.capabilities, frozenset({"read", "run.stop"}))
        for name in ("run", "approve", "manage", "workspace.publish", "run.start", "teleport", "Run", "", "run stop"):
            self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-1", name, 1)),
                             "undeclared_capability", name)
        self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-1", 7, 1)), "bad_capability")
        # A grant signed with this broker's key for a capability it was not given is refused at check.
        wider = make(("read", "run.stop", "run"))
        grant = wider.issue_grant("hand-1", "sid-1", "job-1", "run", 1)
        self.assertEqual(code_of(lambda: broker.check(grant, call_of(grant))), "undeclared_capability")
        self.assertEqual(code_of(lambda: CapabilityBroker(("teleport",), key=KEY)), "unknown_capability")
        self.assertEqual(code_of(lambda: CapabilityBroker("read", key=KEY)), "unknown_capability")
        self.assertEqual(code_of(lambda: CapabilityBroker((), key=KEY)), "unknown_capability")
        self.assertEqual(CapabilityBroker(key=KEY).capabilities, frozenset({"read", "run.stop"}))

    def test_broker_reserved_names_refused(self) -> None:
        broker = make(("read", "run.stop", "run", "approve", "manage"))
        for name in ("host", "host.exec", "host.approve", "host.policy.widen", "approved", "air_gapped",
                     "accept_risk", "policy.widen"):
            self.assertTrue(name in broker_module.REMOTE_REFUSED or polyglot_abi.is_reserved(name), name)
            self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-1", name, 1)),
                             "reserved_capability", name)
        for words in (("read", "host.exec"), ("accept_risk",), ("policy.widen", "read"), ("host",)):
            self.assertEqual(code_of(lambda: CapabilityBroker(words, key=KEY)), "reserved_capability", words)
        grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 1)
        for name in ("host.exec", "accept_risk", "policy.widen"):
            wire = forged(grant, capability=name)
            self.assertEqual(code_of(lambda: broker.check(wire, call_of(grant, capability=name))),
                             "reserved_capability", name)
        self.assertIs(broker_module.is_reserved, polyglot_abi.is_reserved)

    def test_broker_closed_schema(self) -> None:
        broker = make()
        grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 3)
        wire = grant.as_dict()
        self.assertEqual(set(wire), set(SIGNED) | {"mac"})
        self.assertTrue(broker.check(wire, call_of(grant))["ok"])
        self.assertEqual(code_of(lambda: broker.check({**wire, "admin": True}, call_of(grant))), "bad_grant")
        self.assertEqual(code_of(lambda: broker.check({**wire, "scope": "manage"}, call_of(grant))), "bad_grant")
        missing = {name: value for name, value in wire.items() if name != "nonce"}
        self.assertEqual(code_of(lambda: broker.check(missing, call_of(grant))), "bad_grant")
        self.assertEqual(code_of(lambda: broker.check(list(wire.items()), call_of(grant))), "bad_grant")
        self.assertEqual(code_of(lambda: broker.check({**wire, "v": 2}, call_of(grant))), "bad_grant")
        self.assertEqual(code_of(lambda: broker.check({**wire, "chunks": True}, call_of(grant))), "bad_value")
        self.assertEqual(code_of(lambda: broker.check({**wire, "mac": wire["mac"].upper()}, call_of(grant))),
                         "bad_value")
        self.assertEqual(code_of(lambda: broker.check(grant, {**call_of(grant), "extra": 1})), "bad_call")
        self.assertEqual(code_of(lambda: broker.check(grant, call_of(grant, chunk=3))), "chunk_out_of_range")
        self.assertEqual(code_of(lambda: broker.check(grant, call_of(grant, job="job-2"))), "call_mismatch")
        self.assertEqual(code_of(lambda: broker.check(grant, call_of(grant, capability="read"))), "call_mismatch")
        head = broker.sign_revocation_head(1, GENESIS_HASH, ["hand-9"])
        self.assertEqual(code_of(lambda: broker.apply_revocation_head({**head, "extra": 0})), "bad_revocation_head")

    def test_broker_mac_canonical(self) -> None:
        broker = make()
        grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 2)
        body = {name: getattr(grant, name) for name in SIGNED}
        self.assertEqual(grant.mac, canonical_mac(KEY, b"outbound_hand.v1/grant", body))
        self.assertNotEqual(grant.mac, hmac.new(KEY, b"outbound_hand.v1/grant\x00" + json.dumps(body).encode("ascii"),
                                                hashlib.sha256).hexdigest())
        reordered = dict(reversed(list(grant.as_dict().items())))
        self.assertTrue(broker.check(reordered, call_of(grant))["ok"])
        self.assertEqual(code_of(lambda: broker.check({**grant.as_dict(), "capability": "read"},
                                                      call_of(grant, capability="read"))), "bad_mac")
        self.assertEqual(code_of(lambda: broker.check({**grant.as_dict(), "chunks": 9}, call_of(grant))), "bad_mac")
        stranger = make(key=OTHER_KEY)
        self.assertEqual(code_of(lambda: stranger.check(grant, call_of(grant))), "bad_mac")
        self.assertEqual(code_of(lambda: broker.check(forged(grant, key=OTHER_KEY), call_of(grant))), "bad_mac")
        head = broker.sign_revocation_head(1, GENESIS_HASH, ["hand-9"])
        head_body = {name: head[name] for name in ("v", "version", "prev_hash", "revoked")}
        self.assertEqual(head["mac"], canonical_mac(KEY, b"outbound_hand.v1/revocation", head_body))
        self.assertNotIn(KEY.hex(), repr(broker))
        self.assertEqual(code_of(lambda: CapabilityBroker(key=b"short")), "bad_key")


class RevocationTests(unittest.TestCase):
    def test_broker_revocation_detaches_concurrent_input(self) -> None:
        for after in (False, True):
            for authentic in (False, True):
                with self.subTest(after=after, authentic=authentic):
                    broker = make()
                    first = broker.sign_revocation_head(1, GENESIS_HASH, ["hand-a"])
                    broker.apply_revocation_head(first)
                    head = broker.sign_revocation_head(2, head_hash(first), ["hand-a", "hand-b"])
                    expected_hash = head_hash(head)
                    settled = broker.state()
                    if not authentic:
                        head["revoked"].append("hand-c")

                    def mutate():
                        # Change the nested list in place, then the enclosing caller dict.
                        head["revoked"][:] = [] if authentic else ["hand-a", "hand-b"]
                        head["version"] = 99

                    result = mutate_during_mac(
                        broker, lambda: code_of(lambda: broker.apply_revocation_head(head)), mutate, after=after)
                    if authentic:
                        self.assertEqual(result, "accepted")
                        state = broker.state()
                        self.assertEqual(state["revocation_version"], 2)
                        self.assertEqual(state["revocation_hash"], expected_hash)
                        self.assertEqual(state["revoked"], ("hand-a", "hand-b"))
                    else:
                        self.assertEqual(result, "bad_revocation_mac")
                        self.assertEqual(broker.state(), settled)
                    self.assertEqual(code_of(lambda: broker.issue_grant("hand-a", "sid-1", "job-1", "run", 1)),
                                     "hand_revoked")

    def test_broker_revocation_hash_failure_leaves_state_unchanged(self) -> None:
        broker = make()
        head = broker.sign_revocation_head(1, GENESIS_HASH, ["hand-a"])
        settled = broker.state()
        with patch.object(broker_module, "head_hash", side_effect=ValueError("hash failed")):
            with self.assertRaises(ValueError):
                broker.apply_revocation_head(head)
        self.assertEqual(broker.state(), settled)

    def test_broker_revoked_no_resume(self) -> None:
        broker = make()
        grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 2)
        other = broker.issue_grant("hand-2", "sid-2", "job-2", "run", 2)
        self.assertEqual(broker.apply_revocation_head(broker.sign_revocation_head(1, GENESIS_HASH, ["hand-1"])), 1)
        self.assertEqual(code_of(lambda: broker.check(grant, call_of(grant))), "hand_revoked")
        self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-3", "run", 1)), "hand_revoked")
        self.assertEqual(code_of(lambda: broker.ack("job-1", 0, encode_snapshot(1, 0, b"r"), grant=grant)),
                         "hand_revoked")
        self.assertTrue(broker.check(other, call_of(other))["ok"])
        self.assertEqual(broker.stop(), 1)
        self.assertEqual(code_of(lambda: broker.resume(2, hand="hand-1")), "hand_revoked")
        state = broker.state()
        self.assertEqual((state["epoch"], state["stopped"]), (1, True))
        self.assertEqual(broker.resume(2, hand="hand-2"), 2)
        self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-4", "run", 1)), "hand_revoked")

    def test_broker_resume_opens_fresh_epochs_only(self) -> None:
        broker = make()
        self.assertEqual(code_of(lambda: broker.resume(2)), "not_stopped")
        self.assertEqual(broker.stop(), 1)
        self.assertEqual(broker.stop(), 1)
        self.assertEqual(code_of(lambda: broker.resume(1)), "epoch_retired")
        self.assertEqual(code_of(lambda: broker.resume(True)), "bad_value")
        self.assertEqual(broker.resume(5), 5)
        self.assertEqual(broker.stop(), 5)
        for epoch in (1, 2, 5):
            self.assertEqual(code_of(lambda: broker.resume(epoch)), "epoch_retired", epoch)
        self.assertEqual(broker.resume(6), 6)

    def test_broker_revocation_rollback_refused(self) -> None:
        broker = make()
        first = broker.sign_revocation_head(1, GENESIS_HASH, ["hand-a"])
        second = broker.sign_revocation_head(2, head_hash(first), ["hand-a", "hand-b"])
        self.assertEqual(broker.apply_revocation_head(first), 1)
        self.assertEqual(broker.apply_revocation_head(second), 2)
        settled = broker.state()
        self.assertEqual(settled["revocation_hash"], head_hash(second))
        self.assertEqual(settled["revocation_version"], 2)
        self.assertEqual(settled["revoked"], ("hand-a", "hand-b"))
        for replay in (first, second):
            refusal = code_of(lambda: broker.apply_revocation_head(replay))
            self.assertEqual(broker.state(), settled, "rejected replay changed revocation state")
            self.assertEqual(refusal, "revocation_rollback")
        gap = broker.sign_revocation_head(4, head_hash(second), ["hand-a", "hand-b"])
        self.assertEqual(code_of(lambda: broker.apply_revocation_head(gap)), "revocation_gap")
        sibling = broker.sign_revocation_head(2, head_hash(first), ["hand-a", "hand-c"])
        fork = broker.sign_revocation_head(3, head_hash(sibling), ["hand-a", "hand-b", "hand-c"])
        self.assertEqual(code_of(lambda: broker.apply_revocation_head(fork)), "revocation_fork")
        shrink = broker.sign_revocation_head(3, head_hash(second), ["hand-a"])
        self.assertEqual(code_of(lambda: broker.apply_revocation_head(shrink)), "revocation_shrink")
        nextone = broker.sign_revocation_head(3, head_hash(second), ["hand-a", "hand-b", "hand-c"])
        self.assertEqual(code_of(lambda: broker.apply_revocation_head({**nextone, "mac": "0" * 64})),
                         "bad_revocation_mac")
        stranger = make(key=OTHER_KEY).sign_revocation_head(3, head_hash(second), ["hand-a", "hand-b", "hand-c"])
        self.assertEqual(code_of(lambda: broker.apply_revocation_head(stranger)), "bad_revocation_mac")
        unsorted = {**nextone, "revoked": ["hand-c", "hand-b", "hand-a"]}
        self.assertEqual(code_of(lambda: broker.apply_revocation_head(unsorted)), "bad_revocation_head")
        self.assertEqual(broker.state(), settled)
        self.assertEqual(broker.apply_revocation_head(nextone), 3)
        self.assertEqual(broker.state()["revoked"], ("hand-a", "hand-b", "hand-c"))
        # A broker that never saw version 1 refuses version 2 as a gap.
        self.assertEqual(code_of(lambda: make().apply_revocation_head(second)), "revocation_gap")


class AckTests(unittest.TestCase):
    def test_broker_ack_idempotent_replay(self) -> None:
        broker = make()
        grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 2)
        frame = encode_snapshot(1, 0, b"r0")
        first = broker.ack("job-1", 0, frame, grant=grant)
        self.assertEqual((first["status"], first["ordinal"]), ("recorded", 1))
        self.assertEqual(broker.ack("job-1", 0, frame, grant=grant), first)
        self.assertEqual(len(broker.ledger()), 1)
        self.assertEqual(code_of(lambda: broker.ack("job-1", 0, encode_snapshot(1, 0, b"other"), grant=grant)),
                         "ack_conflict")
        self.assertEqual(code_of(lambda: broker.ack("job-1", 1, frame, grant=grant)), "frame_mismatch")
        self.assertEqual(code_of(lambda: broker.ack("job-1", 2, encode_snapshot(1, 2, b"r2"), grant=grant)),
                         "chunk_out_of_range")
        self.assertEqual(code_of(lambda: broker.ack("job-9", 1, encode_snapshot(1, 1, b"r1"), grant=grant)),
                         "call_mismatch")
        self.assertEqual(code_of(lambda: broker.ack("job-1", 1, encode_snapshot(1, 1, b"r1")[:-1], grant=grant)),
                         "bad_frame")
        self.assertEqual(code_of(lambda: broker.ack("job-1", 1, encode_snapshot(3, 1, b"r1"), grant=grant)),
                         "epoch_mismatch")
        self.assertEqual(len(broker.ledger()), 1)

    def test_broker_ack_after_stop_discarded(self) -> None:
        broker = make()
        grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 4)
        self.assertEqual(broker.ack("job-1", 0, encode_snapshot(1, 0, b"r0"), grant=grant)["status"], "recorded")
        before = broker.ledger()
        self.assertEqual(broker.stop(), 1)
        late = broker.ack("job-1", 1, encode_snapshot(1, 1, b"r1"), grant=grant)
        self.assertEqual(late, {"status": "discarded", "job": "job-1", "seq": 1, "epoch": 1})
        self.assertEqual(broker.ledger(), before)
        replay = broker.ack("job-1", 0, encode_snapshot(1, 0, b"r0"), grant=grant)
        self.assertEqual(replay["status"], "discarded")
        self.assertEqual(broker.ledger(), before)
        self.assertEqual(code_of(lambda: broker.check(grant, call_of(grant))), "stopped")
        self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-2", "run", 1)), "stopped")
        self.assertEqual(broker.resume(2), 2)
        older = broker.ack("job-1", 2, encode_snapshot(1, 2, b"r2"), grant=grant)
        self.assertEqual(older, {"status": "discarded", "job": "job-1", "seq": 2, "epoch": 1})
        self.assertEqual(broker.ledger(), before)
        self.assertEqual(code_of(lambda: broker.ack("job-1", 2, encode_snapshot(2, 2, b"r2"), grant=grant)),
                         "epoch_retired")
        fresh = broker.issue_grant("hand-1", "sid-1", "job-2", "run", 1)
        self.assertEqual(fresh.epoch, 2)
        recorded = broker.ack("job-2", 0, encode_snapshot(2, 0, b"n0"), grant=fresh)
        self.assertEqual((recorded["status"], recorded["epoch"]), ("recorded", 2))
        self.assertEqual(len(broker.ledger()), 2)

    def test_broker_stop_races_publish(self) -> None:
        # 1. Lock coupling: while the shared ledger lock is held, Stop cannot latch.
        broker = make()
        stopped = []
        with broker._lock:
            stopper = threading.Thread(target=lambda: stopped.append(broker.stop()))
            stopper.start()
            stopper.join(0.3)
            blocked = stopper.is_alive()
            latched_inside = broker._stopped
        stopper.join(WATCHDOG_S)
        self.assertTrue(blocked, "stop() latched while the ledger lock was held elsewhere")
        self.assertFalse(latched_inside)
        self.assertFalse(stopper.is_alive())
        self.assertEqual(stopped, [1])

        # 2. A deterministic race: Stop arrives while an ack is inside its critical section.
        clock = Clock()
        broker = make(clock=clock)
        grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 1)
        inside, stop_done = threading.Event(), threading.Event()
        seen = {}

        def hold() -> None:
            inside.set()
            seen["stop_finished_inside"] = stop_done.wait(0.3)

        clock.hook = hold
        outcome = {}
        acker = threading.Thread(target=lambda: outcome.update(broker.ack("job-1", 0, encode_snapshot(1, 0, b"r"),
                                                                          grant=grant)))
        acker.start()
        self.assertTrue(inside.wait(WATCHDOG_S))
        stopper = threading.Thread(target=lambda: (broker.stop(), stop_done.set()))
        stopper.start()
        acker.join(WATCHDOG_S)
        stopper.join(WATCHDOG_S)
        self.assertFalse(acker.is_alive() or stopper.is_alive())
        self.assertFalse(seen["stop_finished_inside"], "Stop latched while an ack held the ledger")
        self.assertEqual(outcome["status"], "recorded")
        self.assertGreaterEqual(broker.state()["stop_ordinal"], outcome["ordinal"], "a late ack was recorded")

        # 3. The trial: 16 threads, 256 jobs, a Stop in the middle.
        self._trial()

    def _trial(self) -> None:
        threads, per_thread = 16, 16
        broker = CapabilityBroker(("run",), key=KEY)
        grants = {f"job-{n}": broker.issue_grant(f"hand-{n % 4}", "sid-1", f"job-{n}", "run", 1, ttl_s=300)
                  for n in range(threads * per_thread)}
        jobs = sorted(grants)
        lanes = [jobs[n::threads] for n in range(threads)]
        counter_lock = threading.Lock()
        done = [0]
        half, stop_returned = threading.Event(), threading.Event()
        start = threading.Barrier(threads + 1)
        results, errors = [], []
        stop_epoch = []

        def worker(lane) -> None:
            try:
                start.wait(WATCHDOG_S)
                for index, job in enumerate(lane):
                    if index == 12:
                        stop_returned.wait(WATCHDOG_S)
                    after_stop = stop_returned.is_set()
                    frame = encode_snapshot(1, 0, job.encode("ascii"))
                    first = broker.ack(job, 0, frame, grant=grants[job])
                    again = broker.ack(job, 0, frame, grant=grants[job])
                    with counter_lock:
                        results.append((job, after_stop, first, again))
                        done[0] += 1
                        if done[0] >= 128:
                            half.set()
            except BaseException as exc:  # noqa: BLE001 - reported by the main thread
                errors.append(exc)

        def stopper() -> None:
            try:
                start.wait(WATCHDOG_S)
                half.wait(WATCHDOG_S)
                stop_epoch.append(broker.stop())
                stop_returned.set()
            except BaseException as exc:  # noqa: BLE001 - reported by the main thread
                errors.append(exc)

        interval = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        try:
            pool = [threading.Thread(target=worker, args=(lane,)) for lane in lanes]
            pool.append(threading.Thread(target=stopper))
            for thread in pool:
                thread.start()
            for thread in pool:
                thread.join(WATCHDOG_S)
        finally:
            sys.setswitchinterval(interval)
        self.assertFalse(any(thread.is_alive() for thread in pool))
        self.assertEqual(errors, [])
        self.assertEqual(stop_epoch, [1])
        self.assertEqual(len(results), 256)
        state = broker.state()
        ledger = broker.ledger()
        recorded = {job for job, _, first, _ in results if first["status"] == "recorded"}
        discarded = {job for job, _, first, _ in results if first["status"] == "discarded"}
        self.assertEqual(len(recorded) + len(discarded), 256)
        ledger_jobs = [entry["job"] for entry in ledger]
        ordinals = [entry["ordinal"] for entry in ledger]
        lost = len(recorded - set(ledger_jobs)) + len(set(ledger_jobs) - recorded)
        lost += sum(1 for job, _, first, again in results
                    if first["status"] == "recorded" and again != first and again["status"] != "discarded")
        duplicate = (len(ledger_jobs) - len(set(ledger_jobs))) + (len(ordinals) - len(set(ordinals)))
        duplicate += sum(1 for job, _, first, again in results
                         if first["status"] == "discarded" and again["status"] != "discarded")
        late = sum(1 for entry in ledger if entry["ordinal"] > state["stop_ordinal"])
        late += sum(1 for _, after_stop, first, _ in results if after_stop and first["status"] != "discarded")
        self.assertEqual({"lost": lost, "duplicate": duplicate, "late": late}, {"lost": 0, "duplicate": 0, "late": 0})
        self.assertGreaterEqual(len(recorded), 128)
        self.assertGreaterEqual(len(discarded), 64)
        self.assertEqual(state["ledger_size"], len(recorded))
        if gil_off_requested():
            self.assertIs(sys._is_gil_enabled(), False)


class BoundaryTests(unittest.TestCase):
    def test_broker_refuses_bad_words(self) -> None:
        broker = make()
        self.assertEqual(code_of(lambda: broker.issue_grant("hand 1", "sid-1", "job-1", "run", 1)), "bad_id")
        self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "", "job-1", "run", 1)), "bad_id")
        self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "j" * 65, "run", 1)), "bad_id")
        self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-1", "run", 0)), "bad_value")
        self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-1", "run", True)), "bad_value")
        self.assertEqual(code_of(lambda: broker.issue_grant("hand-1", "sid-1", "job-1", "run", 4097)), "bad_value")
        self.assertEqual(code_of(lambda: CapabilityBroker(key=KEY, clock=None)), "bad_clock")
        nan_clock = make(clock=lambda: float("nan"))
        self.assertEqual(code_of(lambda: nan_clock.issue_grant("hand-1", "sid-1", "job-1", "run", 1)), "bad_clock")
        self.assertEqual(code_of(lambda: broker.check("grant", {})), "bad_grant")
        self.assertGreater(time.monotonic(), 0)


if __name__ == "__main__":
    unittest.main()
