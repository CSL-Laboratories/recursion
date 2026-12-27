"""Hardening contracts for capability broker and relay rights enforcement."""

from __future__ import annotations

import threading
import unittest
from unittest.mock import Mock, patch

from recursion_core.remote import rights
from recursion_core.remote.broker import (
    GENESIS_HASH,
    MAX_REVOKED,
    BrokerRefused,
    CapabilityBroker,
)
from recursion_core.remote.hand_frames import encode_snapshot

_KEY = bytes(range(32))
_WATCHDOG_S = 15.0


def _refusal_code(call) -> str:
    try:
        call()
    except BrokerRefused as exc:
        return exc.code
    return "accepted"


class RightsSentinelGuardTests(unittest.TestCase):
    def test_needs_all_sentinel_never_authorizes_unknown_or_privileged_frames(self) -> None:
        unknown_frames = (
            {"op": "evil_op"},
            {"op": "control", "method": "config.set"},
            {"op": "control", "method": "daemon.shutdown"},
            {"op": "control", "method": 99},
            {"op": "control"},
        )
        for frame in unknown_frames:
            with self.subTest(frame=frame):
                missing = rights.needs((rights.NEEDS_ALL,), frame)
                self.assertIsNotNone(missing)
                self.assertEqual(missing[1], rights.NEEDS_ALL)

        self.assertEqual(
            rights.needs((rights.NEEDS_ALL, "read"), {"op": "control", "method": "workspace.publish"}),
            ("workspace.publish", "manage"),
        )
        self.assertIsNone(rights.needs((rights.NEEDS_ALL, "read"), {"op": "ping"}))
        self.assertIsNone(rights.needs(rights.FULL_RIGHTS, {"op": "evil_op"}))

    def test_str_subclass_cannot_authorize_by_its_type_name(self) -> None:
        class doctor(str):
            pass

        frame = {"op": "control", "method": doctor("workspace.publish")}
        self.assertEqual(rights.needs(("doctor",), frame), ("doctor", rights.NEEDS_ALL))
        self.assertIsNone(rights.needs(("doctor",), {"op": "control", "method": "doctor"}))
        self.assertIsNone(rights.needs(rights.FULL_RIGHTS, frame))


class BrokerClockMutationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Mock(return_value=1000.0)
        self.broker = CapabilityBroker(("run",), key=_KEY, clock=self.clock)
        self.grant = self.broker.issue_grant("hand-1", "sid-1", "job-1", "run", 1)
        self.call = {"hand": "hand-1", "sid": "sid-1", "job": "job-1", "capability": "run", "chunk": 0}
        self.frame = encode_snapshot(1, 0, b"payload")

    def test_clock_catching_stop_refusal_during_ack_cannot_latch_stop(self) -> None:
        refusals = []

        def stopping_clock() -> float:
            refusals.append(_refusal_code(self.broker.stop))
            return 1000.0

        self.clock.side_effect = stopping_clock
        outcome = self.broker.ack("job-1", 0, self.frame, grant=self.grant)
        self.assertEqual(refusals, ["reentrant_clock"])
        self.assertEqual(outcome["status"], "recorded")
        self.assertEqual(self.broker.ledger(), (outcome,))
        state = self.broker.state()
        self.assertFalse(state["stopped"])
        self.assertEqual(state["stop_ordinal"], 0)

    def test_clock_stop_during_issue_grant_refuses_before_signing(self) -> None:
        self.clock.side_effect = self.broker.stop
        with patch.object(self.broker, "_mac", wraps=self.broker._mac) as sign:
            with self.assertRaises(BrokerRefused) as caught:
                self.broker.issue_grant("hand-1", "sid-1", "job-2", "run", 1)
            self.assertEqual(caught.exception.code, "reentrant_clock")
            sign.assert_not_called()
        self.assertFalse(self.broker.state()["stopped"])
        self.assertEqual(self.broker.state()["stop_ordinal"], 0)
        # An exception from the clock must not leave the guard latched.
        self.assertEqual(self.broker.stop(), 1)

    def test_clock_cannot_apply_revocation_head_during_check(self) -> None:
        head = self.broker.sign_revocation_head(1, GENESIS_HASH, ["hand-1"])
        self.clock.side_effect = lambda: self.broker.apply_revocation_head(head)
        with self.assertRaises(BrokerRefused) as caught:
            self.broker.check(self.grant, self.call)
        self.assertEqual(caught.exception.code, "reentrant_clock")
        self.assertEqual(self.broker.state()["revoked"], ())
        self.assertEqual(self.broker.state()["revocation_version"], 0)

    def test_clock_cannot_resume_during_check_ack_or_issue_grant(self) -> None:
        self.clock.side_effect = lambda: self.broker.resume(2)
        for operation, call in (
            ("check", lambda: self.broker.check(self.grant, self.call)),
            ("ack", lambda: self.broker.ack("job-1", 0, self.frame, grant=self.grant)),
            ("issue_grant", lambda: self.broker.issue_grant("hand-1", "sid-1", "job-2", "run", 1)),
        ):
            with self.subTest(operation=operation):
                self.assertEqual(_refusal_code(call), "reentrant_clock")
                self.assertEqual(self.broker.state()["epoch"], 1)
                self.assertEqual(self.broker.ledger(), ())


class BrokerReentrantClockAndBoundsTests(unittest.TestCase):
    def test_reentrant_clock_observing_state_and_ledger_does_not_deadlock(self) -> None:
        holder: dict[str, CapabilityBroker] = {}
        observed: list[tuple[int, int]] = []

        def observing_clock() -> float:
            broker_ref = holder.get("broker")
            if broker_ref is not None:
                st = broker_ref.state()
                led = broker_ref.ledger()
                observed.append((st["epoch"], len(led)))
            return 1000.0

        broker = CapabilityBroker(("read", "run", "run.stop"), key=_KEY, clock=observing_clock)
        holder["broker"] = broker

        errors: list[BaseException] = []
        done = threading.Event()

        def exercise() -> None:
            try:
                grant = broker.issue_grant("hand-1", "sid-1", "job-1", "run", 2)
                checked = broker.check(
                    grant,
                    {"hand": "hand-1", "sid": "sid-1", "job": "job-1", "capability": "run", "chunk": 0},
                )
                assert checked["ok"] is True
                ack_out = broker.ack("job-1", 0, encode_snapshot(1, 0, b"payload"), grant=grant)
                assert ack_out["status"] == "recorded"
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)
            finally:
                done.set()

        worker = threading.Thread(target=exercise, daemon=True)
        worker.start()
        self.assertTrue(done.wait(_WATCHDOG_S), "re-entrant clock deadlocked CapabilityBroker")
        worker.join(_WATCHDOG_S)
        self.assertEqual(errors, [])
        self.assertGreaterEqual(len(observed), 3)

    def test_huge_ttl_and_out_of_range_clocks_raise_broker_refused(self) -> None:
        broker = CapabilityBroker(("read", "run"), key=_KEY, clock=lambda: 1000.0)
        for bad_ttl in (10**400, -(10**400), float("nan"), float("inf"), float("-inf")):
            with self.subTest(bad_ttl=bad_ttl):
                self.assertEqual(
                    _refusal_code(lambda ttl=bad_ttl: broker.issue_grant("hand-1", "sid-1", "job-1", "run", 1, ttl_s=ttl)),
                    "bad_ttl",
                )

        for bad_now in (1e308, 10**400, 2**55, float("inf"), float("nan"), -1.0, "1000"):
            with self.subTest(bad_now=bad_now):
                bad_broker = CapabilityBroker(("read", "run"), key=_KEY, clock=lambda now=bad_now: now)
                self.assertEqual(
                    _refusal_code(lambda b=bad_broker: b.issue_grant("hand-1", "sid-1", "job-1", "run", 1)),
                    "bad_clock",
                )

    def test_non_iterable_capabilities_and_revoked_and_revoked_cap_refuse_typed(self) -> None:
        for bad_caps in (None, 123, object()):
            with self.subTest(bad_caps=bad_caps):
                self.assertEqual(
                    _refusal_code(lambda c=bad_caps: CapabilityBroker(c, key=_KEY)),  # type: ignore[arg-type]
                    "unknown_capability",
                )

        broker = CapabilityBroker(("read", "run"), key=_KEY, clock=lambda: 1000.0)
        for bad_revoked in (None, 123, object()):
            with self.subTest(bad_revoked=bad_revoked):
                self.assertEqual(
                    _refusal_code(lambda r=bad_revoked: broker.sign_revocation_head(1, GENESIS_HASH, r)),
                    "bad_revocation_head",
                )

        too_many = [f"hand-{idx}" for idx in range(MAX_REVOKED + 1)]
        self.assertEqual(
            _refusal_code(lambda: broker.sign_revocation_head(1, GENESIS_HASH, too_many)),
            "bad_revocation_head",
        )

    def test_concurrent_reentrant_clock_and_stop_under_free_threading(self) -> None:
        holder: dict[str, CapabilityBroker] = {}

        def observing_clock() -> float:
            broker_ref = holder.get("broker")
            if broker_ref is not None:
                broker_ref.state()
            return 1000.0

        broker = CapabilityBroker(("read", "run"), key=_KEY, clock=observing_clock)
        holder["broker"] = broker
        barrier = threading.Barrier(8)
        errors: list[BaseException] = []

        def worker(idx: int) -> None:
            try:
                barrier.wait(_WATCHDOG_S)
                for step in range(25):
                    try:
                        grant = broker.issue_grant(f"hand-{idx}", "sid-1", f"job-{idx}-{step}", "run", 1)
                        broker.check(
                            grant,
                            {
                                "hand": f"hand-{idx}",
                                "sid": "sid-1",
                                "job": f"job-{idx}-{step}",
                                "capability": "run",
                                "chunk": 0,
                            },
                        )
                    except BrokerRefused as exc:
                        if exc.code != "stopped":
                            raise
                    if idx == 0 and step == 12:
                        broker.stop()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(_WATCHDOG_S)
        self.assertFalse(any(t.is_alive() for t in threads), "concurrent broker stress hung")
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
