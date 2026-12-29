"""Hardening tests for effect card replay publish ordering, per-path locks, and incremental replay state."""

from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from pathlib import Path
from unittest import mock

from recursion_core.approvals import effect_card as c
from recursion_core.approvals import effects
from recursion_core.plugin_security import signing
from recursion_core.workspace import replay

PERSON = "human:reviewer"
PARAMS = {"mode": "overwrite", "text": "new", "count": 1}
TREE, SPEC = "a1" * 32, "b2" * 32
CALL = dict(
    kind="engine_tool", engine="local", session_id=None, run_id="run-hardening",
    tool="file.write", cwd=None, input=PARAMS,
)


def _enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _digest(value) -> str:
    return "sha256:" + hashlib.sha256(effects.text_of(value).encode()).hexdigest()


def _principal(kind: str) -> dict:
    return dict(
        principal_id=PERSON if kind == "human" else "agent:writer",
        principal_kind=kind,
        key_alg="ed25519",
        pubkey_b64u=_enc(bytes([1 if kind == "human" else 2]) * 32),
    )


def _registry(who: dict) -> dict:
    return {who["principal_id"]: (who["key_alg"], who["pubkey_b64u"])}


def _unsigned_card(card_id: str = "1") -> dict:
    lines = ["Overwrite settings."]
    return dict(
        schema=c.CARD_SCHEMA, canon="rfc8785/v1", card_id=card_id, issued_at_ms=42,
        proposer=_principal("agent"),
        effect=dict(
            action="file.write", target=dict(kind="file", ref="settings.json", oid=TREE),
            params=PARAMS.copy(), params_digest=_digest(PARAMS), reversible=True,
            call_digest=c.bound_call_digest("engine_tool", CALL),
        ),
        gate=dict(kind="filesystem", risk="medium"),
        prose=dict(policy="collapsed", line_count=len(lines), lines=lines, digest=_digest(lines)),
        plan_assumptions=[dict(
            id="A1", code="FILE_EXISTS", subject="file:settings.json", expected=True,
            check_id="file.exists", status="held",
        )],
        binding=dict(
            session_id="17", branch_id="23", epoch_id="1", fork_nonce="f0" * 16,
            verdict_binding_digest=replay.compute_verdict_binding_digest(TREE, SPEC, 1),
        ),
    )


def _sign_test_message(message: bytes) -> bytes:
    return hashlib.sha512(message).digest()


def _verify_test_message(key: str, signature: str, message: bytes) -> bool:
    return signature == _sign_test_message(message).hex()


def _run_bounded_threads(fns, *, timeout: float = 10.0) -> list:
    """Run callables on daemon threads with a hard join deadline so deadlocks fail fast."""
    results = [None] * len(fns)
    errors: list[BaseException | None] = [None] * len(fns)

    def runner(idx, fn):
        try:
            results[idx] = fn()
        except BaseException as exc:
            errors[idx] = exc

    threads = [threading.Thread(target=runner, args=(i, fn), daemon=True) for i, fn in enumerate(fns)]
    for t in threads:
        t.start()
    deadline = time.monotonic() + timeout
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    hung = [i for i, t in enumerate(threads) if t.is_alive()]
    if hung:
        raise AssertionError(f"worker threads timed out (possible deadlock): {hung}")
    for err in errors:
        if err is not None:
            raise err
    return results


class ReplayOrderAndGovernorAtomicityTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(signing, "verify", side_effect=_verify_test_message))
        self.root = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory())))
        self.replay_path = self.root / "replay.json"
        self.gov_path = self.root / "fatigue.json"
        self.card = c.verify(
            c.sign_card(_unsigned_card(), _sign_test_message),
            trusted_proposers=_registry(_principal("agent")),
        )
        self.verify_approval = partial(
            c.verify_approval,
            trusted_approvers=_registry(_principal("human")),
        )

    def _approval(self, *, nonce: str | None = None, issued_at_ms: int = 100,
                  decision: str = "approve", reread_passed: bool = False) -> bytes:
        return c.sign_approval(
            self.card, _sign_test_message, approver=_principal("human"),
            decision=decision, issued_at_ms=issued_at_ms, nonce=nonce,
            reread_passed=reread_passed,
        )

    def test_failed_replay_publish_never_advances_fatigue_or_trips_cooldown(self):
        gate = c.ApprovalReplayGate(self.replay_path)
        gov = c.FatigueGovernor(self.gov_path)
        raw = self._approval(nonce="a" * 32, issued_at_ms=100)
        real_publish = c.publish_ledger
        publish_calls: list[Path] = []
        fail_replay = True

        def faulty_publish(path, state, latch, *, sync, replace):
            publish_calls.append(Path(path))
            if fail_replay and Path(path) == self.replay_path:
                raise c.DurableIOError("injected replay publish fault", "E_DIO_REPLACE_NONRETRYABLE")
            return real_publish(path, state, latch, sync=sync, replace=replace)

        with mock.patch.object(c, "publish_ledger", side_effect=faulty_publish):
            for step in range(5):
                gov.record_visible(PERSON, self.card.card_digest, now_ms=100 + step)
                with self.assertRaises(c.DurableIOError) as caught:
                    self.verify_approval(raw, self.card, governor=gov, replay_ledger=gate, now_ms=101 + step)
                self.assertEqual(caught.exception.code, "E_DIO_REPLACE_NONRETRYABLE")

            # Five failed replay publishes must leave both ledgers uncreated and fatigue READY.
            self.assertEqual(publish_calls, [self.replay_path] * 5)
            self.assertFalse(self.replay_path.exists())
            self.assertFalse(self.gov_path.exists())
            self.assertEqual(gov.state_of(PERSON, now_ms=110), "READY")

            # Once replay publish succeeds, replay commits first and fatigue advances exactly once.
            fail_replay = False
            publish_calls.clear()
            gov.record_visible(PERSON, self.card.card_digest, now_ms=200)
            result = self.verify_approval(raw, self.card, governor=gov, replay_ledger=gate, now_ms=201)
            self.assertEqual(result.hem05_state, "READY")
            self.assertEqual(publish_calls, [self.replay_path, self.gov_path])

        self.assertEqual(len(json.loads(self.replay_path.read_bytes())["consumed"]), 1)
        self.assertEqual(json.loads(self.gov_path.read_bytes()), {PERSON: {"fast": [201]}})

        # Replaying the persisted decision is rejected before touching fatigue.
        with self.assertRaises(c.EffectCardError) as rep:
            self.verify_approval(raw, self.card, governor=gov, replay_ledger=gate, now_ms=202)
        self.assertEqual(rep.exception.code, "E_CARD_APPROVAL_REPLAY")
        self.assertEqual(json.loads(self.gov_path.read_bytes()), {PERSON: {"fast": [201]}})

        # Two more distinct fast approvals advance fatigue normally into COOLDOWN.
        for idx, (nonce, expected) in enumerate((("b" * 32, "READY"), ("c" * 32, "COOLDOWN")), start=1):
            nxt = self._approval(nonce=nonce, issued_at_ms=200)
            gov.record_visible(PERSON, self.card.card_digest, now_ms=210 + idx)
            got = self.verify_approval(nxt, self.card, governor=gov, replay_ledger=gate, now_ms=211 + idx)
            self.assertEqual(got.hem05_state, expected)
        self.assertEqual(gov.state_of(PERSON, now_ms=220), "COOLDOWN")

    def test_fsync_fault_on_replay_leaves_governor_untouched(self):
        gov = c.FatigueGovernor(self.gov_path)
        raw = self._approval(nonce="d" * 32, issued_at_ms=100)
        with mock.patch.object(c.os, "fsync", side_effect=OSError(errno.EIO, "io fault")):
            for step in range(4):
                fresh_gate = c.ApprovalReplayGate(self.replay_path)
                gov.record_visible(PERSON, self.card.card_digest, now_ms=100 + step)
                with self.assertRaises(c.DurableIOError) as caught:
                    self.verify_approval(raw, self.card, governor=gov, replay_ledger=fresh_gate, now_ms=101 + step)
                self.assertEqual(caught.exception.code, "E_DIO_TAINTED_EIO")
        self.assertFalse(self.replay_path.exists())
        self.assertFalse(self.gov_path.exists())
        self.assertEqual(gov.state_of(PERSON, now_ms=120), "READY")

        # Recovery with healthy storage persists replay and advances fatigue once.
        got = self.verify_approval(raw, self.card, governor=gov, replay_ledger=self.replay_path, now_ms=121)
        self.assertEqual(got.hem05_state, "READY")
        self.assertEqual(len(json.loads(self.replay_path.read_bytes())["consumed"]), 1)
        self.assertEqual(json.loads(self.gov_path.read_bytes()), {PERSON: {"fast": [121]}})

    def test_custom_governor_callback_runs_only_after_replay_publish(self):
        gate = c.ApprovalReplayGate(self.replay_path)
        raw = self._approval(nonce="e" * 32, issued_at_ms=100)
        observed_on_disk: list[int] = []

        class CustomGovernor:
            def __init__(self):
                self.calls = 0

            def submit_decision(self, *args, **kwargs):
                self.calls += 1
                data = json.loads(gate._path.read_bytes())
                observed_on_disk.append(len(data["consumed"]))
                return "READY"

        custom = CustomGovernor()
        with mock.patch.object(c, "publish_ledger", side_effect=OSError("disk full")):
            for _ in range(3):
                with self.assertRaises(OSError):
                    self.verify_approval(raw, self.card, governor=custom, replay_ledger=gate, now_ms=101)
        self.assertEqual(custom.calls, 0)
        self.assertFalse(self.replay_path.exists())

        got = self.verify_approval(raw, self.card, governor=custom, replay_ledger=gate, now_ms=102)
        self.assertEqual(got.hem05_state, "READY")
        self.assertEqual(custom.calls, 1)
        self.assertEqual(observed_on_disk, [1])

    def test_corrupt_governor_and_cooldown_refusals_do_not_consume_replay_nonce(self):
        gate = c.ApprovalReplayGate(self.replay_path)
        gov = c.FatigueGovernor(self.gov_path)
        raw = self._approval(nonce="f" * 32, issued_at_ms=100)

        self.gov_path.write_bytes(b"{corrupt")
        with self.assertRaises(c.DurableIOError) as caught:
            self.verify_approval(raw, self.card, governor=gov, replay_ledger=gate, now_ms=101)
        self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")
        self.assertFalse(self.replay_path.exists())
        self.gov_path.unlink()

        # Drive governor into COOLDOWN via three other nonces.
        for i in range(3):
            other = self._approval(nonce=f"{i:032x}", issued_at_ms=100)
            self.verify_approval(other, self.card, governor=gov, replay_ledger=gate, now_ms=101 + i)
        self.assertEqual(gov.state_of(PERSON, now_ms=110), "COOLDOWN")

        # COOLDOWN refusal must not consume raw's nonce.
        before = self.replay_path.read_bytes()
        with self.assertRaises(c.EffectCardError) as cd:
            self.verify_approval(raw, self.card, governor=gov, replay_ledger=gate, now_ms=110)
        self.assertEqual(cd.exception.code, "E_HEM05_COOLDOWN")
        self.assertEqual(self.replay_path.read_bytes(), before)

        # Replay of an already-consumed nonce during COOLDOWN still raises E_CARD_APPROVAL_REPLAY.
        replayed = self._approval(nonce=f"{0:032x}", issued_at_ms=100)
        with self.assertRaises(c.EffectCardError) as rep:
            self.verify_approval(replayed, self.card, governor=gov, replay_ledger=gate, now_ms=110)
        self.assertEqual(rep.exception.code, "E_CARD_APPROVAL_REPLAY")

    def test_post_replace_dir_fsync_fault_preserves_replay_and_skips_fatigue(self):
        gate = c.ApprovalReplayGate(self.replay_path)
        gov = c.FatigueGovernor(self.gov_path)
        raw = self._approval(nonce="6" * 32, issued_at_ms=100)
        real_fsync = os.fsync
        fsync_calls = 0

        if os.name != "nt":
            # Exercise the real replace_atomic POSIX directory fsync step after os.replace succeeds.
            def fail_second_fsync(fd):
                nonlocal fsync_calls
                fsync_calls += 1
                if fsync_calls == 1:
                    return real_fsync(fd)
                raise OSError(errno.EIO, "dir fsync fault")

            with mock.patch.object(os, "fsync", side_effect=fail_second_fsync):
                with self.assertRaises(c.DurableIOError) as caught:
                    self.verify_approval(raw, self.card, governor=gov, replay_ledger=gate, now_ms=101)
            self.assertEqual(fsync_calls, 2)
        else:
            real_replace = c.replace_atomic

            def replace_then_fsync_eio(src, dst, *, latch):
                real_replace(src, dst, latch=latch)
                with mock.patch.object(os, "fsync", side_effect=OSError(errno.EIO, "dir fsync fault")):
                    c.fsync_or_taint(0, latch=latch)

            with mock.patch.object(c, "replace_atomic", side_effect=replace_then_fsync_eio):
                with self.assertRaises(c.DurableIOError) as caught:
                    self.verify_approval(raw, self.card, governor=gov, replay_ledger=gate, now_ms=101)

        self.assertEqual(caught.exception.code, "E_DIO_TAINTED_EIO")
        self.assertIsNotNone(gate._latch.taint_error)
        self.assertFalse(self.gov_path.exists())
        self.assertEqual(gov.state_of(PERSON, now_ms=110), "READY")
        self.assertEqual(len(json.loads(self.replay_path.read_bytes())["consumed"]), 1)

        # A fresh gate observes the already-published replay record and rejects replay.
        fresh = c.ApprovalReplayGate(self.replay_path)
        with self.assertRaises(c.EffectCardError) as rep:
            self.verify_approval(raw, self.card, governor=gov, replay_ledger=fresh, now_ms=111)
        self.assertEqual(rep.exception.code, "E_CARD_APPROVAL_REPLAY")
        self.assertFalse(self.gov_path.exists())

    def test_custom_governor_exception_after_replay_keeps_nonce_consumed(self):
        gate = c.ApprovalReplayGate(self.replay_path)
        raw = self._approval(nonce="7" * 32, issued_at_ms=100)

        class FailingGovernor:
            def __init__(self):
                self.calls = 0

            def submit_decision(self, *args, **kwargs):
                self.calls += 1
                raise RuntimeError("downstream governor failure")

        custom = FailingGovernor()
        with self.assertRaisesRegex(RuntimeError, "downstream governor failure"):
            self.verify_approval(raw, self.card, governor=custom, replay_ledger=gate, now_ms=101)
        self.assertEqual(custom.calls, 1)
        self.assertEqual(len(json.loads(self.replay_path.read_bytes())["consumed"]), 1)

        # Subsequent replays fail closed on both the same gate and a restarted gate without re-calling governor.
        for candidate in (gate, c.ApprovalReplayGate(self.replay_path)):
            with self.assertRaises(c.EffectCardError) as rep:
                self.verify_approval(raw, self.card, governor=custom, replay_ledger=candidate, now_ms=102)
            self.assertEqual(rep.exception.code, "E_CARD_APPROVAL_REPLAY")
        self.assertEqual(custom.calls, 1)

    def test_same_gate_retries_cleanly_after_recoverable_pre_replace_failure(self):
        gate = c.ApprovalReplayGate(self.replay_path)
        gov = c.FatigueGovernor(self.gov_path)
        first = self._approval(nonce="1" * 32, issued_at_ms=100)
        second = self._approval(nonce="2" * 32, issued_at_ms=100)

        self.assertEqual(self.verify_approval(first, self.card, governor=gov, replay_ledger=gate, now_ms=101).hem05_state, "READY")
        real_replace = c.replace_atomic
        fail_once = True

        def fail_before_replace(src, dst, *, latch):
            nonlocal fail_once
            if fail_once and Path(dst) == self.replay_path:
                fail_once = False
                raise c.DurableIOError("transient replace fault", "E_DIO_REPLACE_NONRETRYABLE")
            return real_replace(src, dst, latch=latch)

        with mock.patch.object(c, "replace_atomic", side_effect=fail_before_replace):
            with self.assertRaises(c.DurableIOError) as caught:
                self.verify_approval(second, self.card, governor=gov, replay_ledger=gate, now_ms=102)
            self.assertEqual(caught.exception.code, "E_DIO_REPLACE_NONRETRYABLE")
            self.assertEqual(len(json.loads(self.replay_path.read_bytes())["consumed"]), 1)
            self.assertEqual(json.loads(self.gov_path.read_bytes()), {PERSON: {"fast": [101]}})

            # Same gate rolls back cached key and succeeds on retry with clean latch.
            got = self.verify_approval(second, self.card, governor=gov, replay_ledger=gate, now_ms=103)
            self.assertEqual(got.hem05_state, "READY")

        self.assertEqual(len(json.loads(self.replay_path.read_bytes())["consumed"]), 2)
        self.assertEqual(json.loads(self.gov_path.read_bytes()), {PERSON: {"fast": [101, 103]}})

    def test_reread_refusal_leaves_replay_untouched_and_allows_retry(self):
        gate = c.ApprovalReplayGate(self.replay_path)
        gov = c.FatigueGovernor(self.gov_path)
        for i in range(3):
            raw = self._approval(nonce=f"{i + 10:032x}", issued_at_ms=100)
            self.verify_approval(raw, self.card, governor=gov, replay_ledger=gate, now_ms=101 + i)
        reread_now = 60_200
        self.assertEqual(gov.state_of(PERSON, now_ms=reread_now), "REREAD")

        suffix = self.card.effect["params_digest"][-6:]
        retryable = self._approval(nonce="8" * 32, issued_at_ms=60_150, reread_passed=True)
        no_reread_flag = self._approval(nonce="9" * 32, issued_at_ms=60_150, reread_passed=False)
        replay_before = self.replay_path.read_bytes()
        gov_before = self.gov_path.read_bytes()

        for payload, scrolled, typed in (
            (retryable, False, suffix),
            (retryable, True, "000000"),
            (no_reread_flag, True, suffix),
        ):
            with self.assertRaises(c.EffectCardError) as caught:
                self.verify_approval(
                    payload, self.card, governor=gov, replay_ledger=gate, now_ms=reread_now,
                    param_table_scrolled_end=scrolled, typed_digest_suffix=typed,
                )
            self.assertEqual(caught.exception.code, "E_HEM05_REREAD_REQUIRED")
            self.assertEqual(self.replay_path.read_bytes(), replay_before)
            self.assertEqual(self.gov_path.read_bytes(), gov_before)

        # Once reread requirements pass, the exact same signed approval succeeds and consumes its nonce.
        got = self.verify_approval(
            retryable, self.card, governor=gov, replay_ledger=gate, now_ms=reread_now + 1,
            param_table_scrolled_end=True, typed_digest_suffix=suffix,
        )
        self.assertEqual(got.hem05_state, "READY")
        self.assertEqual(len(json.loads(self.replay_path.read_bytes())["consumed"]), 4)
        with self.assertRaises(c.EffectCardError) as rep:
            self.verify_approval(
                retryable, self.card, governor=gov, replay_ledger=gate, now_ms=reread_now + 2,
                param_table_scrolled_end=True, typed_digest_suffix=suffix,
            )
        self.assertEqual(rep.exception.code, "E_CARD_APPROVAL_REPLAY")


class PerPathLockIsolationAndIncrementalReplayTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(signing, "verify", side_effect=_verify_test_message))
        self.root = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory())))
        self.card = c.verify(
            c.sign_card(_unsigned_card(), _sign_test_message),
            trusted_proposers=_registry(_principal("agent")),
        )

    def test_distinct_replay_ledgers_do_not_serialize_under_free_threading(self):
        path_a = self.root / "dir_a" / "replay.json"
        path_b = self.root / "dir_b" / "replay.json"
        gate_a = c.ApprovalReplayGate(path_a)
        gate_b = c.ApprovalReplayGate(path_b)
        self.assertIsNot(gate_a._lock, gate_b._lock)
        self.assertIs(gate_a._lock, c.ApprovalReplayGate(path_a)._lock)

        # A 2-party barrier inside publish_ledger deadlocks if a single global lock serializes both gates.
        barrier = threading.Barrier(2, timeout=5.0)
        real_publish = c.publish_ledger
        in_flight = 0
        max_concurrent = 0
        probe_lock = threading.Lock()

        def concurrent_publish(path, state, latch, *, sync, replace):
            nonlocal in_flight, max_concurrent
            if Path(path) in (path_a, path_b):
                with probe_lock:
                    in_flight += 1
                    max_concurrent = max(max_concurrent, in_flight)
                try:
                    barrier.wait()
                    return real_publish(path, state, latch, sync=sync, replace=replace)
                finally:
                    with probe_lock:
                        in_flight -= 1
            return real_publish(path, state, latch, sync=sync, replace=replace)

        with mock.patch.object(c, "publish_ledger", side_effect=concurrent_publish):
            with ThreadPoolExecutor(max_workers=2) as pool:
                fa = pool.submit(gate_a.consume, self.card.card_digest, PERSON, "1" * 32)
                fb = pool.submit(gate_b.consume, self.card.card_digest, PERSON, "2" * 32)
                fa.result(timeout=10.0)
                fb.result(timeout=10.0)

        self.assertEqual(max_concurrent, 2)
        self.assertEqual(len(json.loads(path_a.read_bytes())["consumed"]), 1)
        self.assertEqual(len(json.loads(path_b.read_bytes())["consumed"]), 1)

    def test_distinct_fatigue_governors_do_not_serialize(self):
        gov_a_path = self.root / "gov_a.json"
        gov_b_path = self.root / "gov_b.json"
        gov_a = c.FatigueGovernor(gov_a_path)
        gov_b = c.FatigueGovernor(gov_b_path)
        self.assertIsNot(gov_a._lock, gov_b._lock)
        self.assertIs(gov_a._lock, c.FatigueGovernor(gov_a_path)._lock)

        barrier = threading.Barrier(2, timeout=5.0)
        real_publish = c.publish_ledger

        def concurrent_publish(path, state, latch, *, sync, replace):
            if Path(path) in (gov_a_path, gov_b_path):
                barrier.wait()
            return real_publish(path, state, latch, sync=sync, replace=replace)

        with mock.patch.object(c, "publish_ledger", side_effect=concurrent_publish):
            with ThreadPoolExecutor(max_workers=2) as pool:
                fa = pool.submit(gov_a.submit_decision, PERSON, self.card, "approve", now_ms=100)
                fb = pool.submit(gov_b.submit_decision, PERSON, self.card, "approve", now_ms=100)
                self.assertEqual(fa.result(timeout=10.0), "READY")
                self.assertEqual(fb.result(timeout=10.0), "READY")

    def test_incremental_cache_avoids_redundant_reloads_and_detects_external_changes(self):
        ledger = self.root / "incremental.json"
        gate = c.ApprovalReplayGate(ledger)

        # Sequential consumptions from an absent ledger never re-parse JSON on cache hits.
        with mock.patch.object(c, "_parse_replay_consumed", wraps=c._parse_replay_consumed) as parser:
            for i in range(25):
                gate.consume(self.card.card_digest, PERSON, f"{i:032x}")
            self.assertEqual(parser.call_count, 0)

        self.assertEqual(len(json.loads(ledger.read_bytes())["consumed"]), 25)

        # A restarted gate parses an existing ledger once, then serves subsequent hits from cache.
        restarted = c.ApprovalReplayGate(ledger)
        with mock.patch.object(c, "_parse_replay_consumed", wraps=c._parse_replay_consumed) as parser:
            for i in range(25, 35):
                restarted.consume(self.card.card_digest, PERSON, f"{i:032x}")
            self.assertEqual(parser.call_count, 1)

        # Cross-instance visibility: an independent gate on the same path rejects replays and appends cleanly.
        peer = c.ApprovalReplayGate(ledger)
        with self.assertRaises(c.EffectCardError) as rep:
            peer.consume(self.card.card_digest, PERSON, f"{0:032x}")
        self.assertEqual(rep.exception.code, "E_CARD_APPROVAL_REPLAY")

        peer_nonce = f"{99:032x}"
        peer.consume(self.card.card_digest, PERSON, peer_nonce)

        # Original gate observes the external update via digest change and rejects the peer's nonce.
        with self.assertRaises(c.EffectCardError) as rep2:
            gate.consume(self.card.card_digest, PERSON, peer_nonce)
        self.assertEqual(rep2.exception.code, "E_CARD_APPROVAL_REPLAY")
        self.assertEqual(len(json.loads(ledger.read_bytes())["consumed"]), 36)

        # Corrupt overwrite invalidates cached state and fails closed with E_DIO_CHAIN_BREAK.
        for bad_bytes in (
            b"{broken",
            b'{"consumed":{"not-a-sha":true}}',
            b'{"consumed":{"sha256:' + b"0" * 64 + b'":1}}',
            b'{"consumed":{},"extra":true}',
        ):
            ledger.write_bytes(bad_bytes)
            with self.assertRaises(c.DurableIOError) as broken:
                gate.consume(self.card.card_digest, PERSON, f"{1234:032x}")
            self.assertEqual(broken.exception.code, "E_DIO_CHAIN_BREAK")

        # Concurrent distinct instances targeting the same path still enforce single-use consumption.
        shared = self.root / "shared_race.json"
        race_nonce = "9" * 32

        def race_worker(_):
            try:
                c.ApprovalReplayGate(shared).consume(self.card.card_digest, PERSON, race_nonce)
                return "ok"
            except c.EffectCardError as err:
                return err.code

        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(race_worker, range(16)))
        self.assertCountEqual(outcomes, ["ok"] + ["E_CARD_APPROVAL_REPLAY"] * 15)
        self.assertEqual(len(json.loads(shared.read_bytes())["consumed"]), 1)

    def test_equal_size_same_timestamp_rewrite_invalidates_cache(self):
        ledger = self.root / "in_place.json"
        gate = c.ApprovalReplayGate(ledger)
        gate.consume(self.card.card_digest, PERSON, "1" * 32)
        orig = ledger.read_bytes()
        st = os.stat(ledger)

        # Overwrite in place with an equal-length valid ledger containing a different nonce and identical timestamps.
        key_two = c._digest([self.card.card_digest, PERSON, "2" * 32])
        key_three = c._digest([self.card.card_digest, PERSON, "3" * 32])
        swapped = json.dumps({"consumed": {key_two: True}}, separators=(",", ":")).encode("ascii")
        self.assertEqual(len(swapped), len(orig))
        with open(ledger, "r+b") as handle:
            handle.write(swapped)
        os.utime(ledger, ns=(st.st_atime_ns, st.st_mtime_ns))

        with self.assertRaises(c.EffectCardError) as rep:
            gate.consume(self.card.card_digest, PERSON, "2" * 32)
        self.assertEqual(rep.exception.code, "E_CARD_APPROVAL_REPLAY")

        # Next valid consumption merges with the externally written key instead of clobbering it.
        gate.consume(self.card.card_digest, PERSON, "3" * 32)
        persisted = json.loads(ledger.read_bytes())["consumed"]
        self.assertEqual(set(persisted), {key_two, key_three})

        # Overwrite in place with an equal-length invalid-digest JSON payload and identical timestamps.
        orig2 = ledger.read_bytes()
        st2 = os.stat(ledger)
        pos = orig2.index(b"sha256:") + 7
        bad_key = orig2[:pos] + b"z" + orig2[pos + 1:]
        self.assertEqual(len(bad_key), len(orig2))
        with open(ledger, "r+b") as handle:
            handle.write(bad_key)
        os.utime(ledger, ns=(st2.st_atime_ns, st2.st_mtime_ns))

        with self.assertRaises(c.DurableIOError) as broken:
            gate.consume(self.card.card_digest, PERSON, "4" * 32)
        self.assertEqual(broken.exception.code, "E_DIO_CHAIN_BREAK")
        self.assertEqual(ledger.read_bytes(), bad_key)

        # Restore valid bytes, warm cache, then overwrite in place with equal-length malformed JSON syntax.
        with open(ledger, "r+b") as handle:
            handle.write(orig2)
        gate.consume(self.card.card_digest, PERSON, "5" * 32)
        orig3 = ledger.read_bytes()
        st3 = os.stat(ledger)
        malformed = b"{" + b"!" * (len(orig3) - 1)
        self.assertEqual(len(malformed), len(orig3))
        with open(ledger, "r+b") as handle:
            handle.write(malformed)
        os.utime(ledger, ns=(st3.st_atime_ns, st3.st_mtime_ns))

        with self.assertRaises(c.DurableIOError) as syntax_broken:
            gate.consume(self.card.card_digest, PERSON, "6" * 32)
        self.assertEqual(syntax_broken.exception.code, "E_DIO_CHAIN_BREAK")
        self.assertEqual(ledger.read_bytes(), malformed)

    def test_external_rewrite_during_publish_never_poisons_cache_digest(self):
        # Case 1: uncooperative external writer corrupts file right after publish_ledger returns.
        corrupt_ledger = self.root / "race_corrupt.json"
        gate1 = c.ApprovalReplayGate(corrupt_ledger)
        real_publish = c.publish_ledger

        def publish_then_corrupt(path, state, latch, *, sync, replace):
            real_publish(path, state, latch, sync=sync, replace=replace)
            Path(path).write_bytes(b"{corrupt")

        with mock.patch.object(c, "publish_ledger", side_effect=publish_then_corrupt):
            gate1.consume(self.card.card_digest, PERSON, "1" * 32)
        with self.assertRaises(c.DurableIOError) as caught:
            gate1.consume(self.card.card_digest, PERSON, "2" * 32)
        self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")
        self.assertEqual(corrupt_ledger.read_bytes(), b"{corrupt")

        # Case 2: external writer replaces file with a valid extra key right after publish_ledger returns.
        swap_ledger = self.root / "race_swap.json"
        gate2 = c.ApprovalReplayGate(swap_ledger)
        ext_nonce = "e" * 32
        ext_key = c._digest([self.card.card_digest, PERSON, ext_nonce])

        def publish_then_external_append(path, state, latch, *, sync, replace):
            real_publish(path, state, latch, sync=sync, replace=replace)
            merged = dict(state["consumed"])
            merged[ext_key] = True
            Path(path).write_bytes(json.dumps({"consumed": merged}, separators=(",", ":")).encode("ascii"))

        with mock.patch.object(c, "publish_ledger", side_effect=publish_then_external_append):
            gate2.consume(self.card.card_digest, PERSON, "3" * 32)
        with self.assertRaises(c.EffectCardError) as rep:
            gate2.consume(self.card.card_digest, PERSON, ext_nonce)
        self.assertEqual(rep.exception.code, "E_CARD_APPROVAL_REPLAY")
        gate2.consume(self.card.card_digest, PERSON, "4" * 32)
        self.assertIn(ext_key, json.loads(swap_ledger.read_bytes())["consumed"])

    def test_opposite_ledger_pairs_never_deadlock_and_aliases_refused(self):
        path_x = self.root / "alpha.json"
        path_y = self.root / "zeta.json"
        shared_latch = c.TaintLatch()
        for latches in ((c.TaintLatch(), c.TaintLatch()), (shared_latch, shared_latch)):
            latch_x, latch_y = latches
            barrier = threading.Barrier(2, timeout=5.0)

            def lock_pair(first, second, bar=barrier):
                for _ in range(30):
                    bar.wait()
                    with c._lock_ledgers(first, second):
                        time.sleep(0.0005)
                return "ok"

            out = _run_bounded_threads([
                lambda lx=latch_x, ly=latch_y: lock_pair((path_x, lx, False), (path_y, ly, False)),
                lambda lx=latch_x, ly=latch_y: lock_pair((path_y, ly, False), (path_x, lx, False)),
            ])
            self.assertEqual(out, ["ok", "ok"])

        # Built-in FatigueGovernor opposite (replay, governor) pairs complete without deadlock.
        pair_a = self.root / "pair_a.json"
        pair_b = self.root / "pair_b.json"
        start = threading.Barrier(2, timeout=5.0)
        raw_ab = c.sign_approval(self.card, _sign_test_message, approver=_principal("human"), issued_at_ms=100, nonce="a" * 32)
        raw_ba = c.sign_approval(self.card, _sign_test_message, approver=_principal("human"), issued_at_ms=100, nonce="b" * 32)
        verify = partial(c.verify_approval, trusted_approvers=_registry(_principal("human")))

        def run_opposite(raw, replay_p, gov_p, gov_cls, bar):
            gate = c.ApprovalReplayGate(replay_p)
            gov = gov_cls(gov_p)
            bar.wait()
            try:
                return verify(raw, self.card, governor=gov, replay_ledger=gate, now_ms=101).decision
            except c.DurableIOError as err:
                return err.code

        res_builtin = _run_bounded_threads([
            lambda: run_opposite(raw_ab, pair_a, pair_b, c.FatigueGovernor, start),
            lambda: run_opposite(raw_ba, pair_b, pair_a, c.FatigueGovernor, start),
        ])
        self.assertCountEqual(res_builtin, ["approve", "E_DIO_CHAIN_BREAK"])

        # Overridden FatigueGovernor.submit_decision delegating to super() runs outside replay lock (no deadlock).
        pair_c = self.root / "pair_c.json"
        pair_d = self.root / "pair_d.json"
        sub_start = threading.Barrier(2, timeout=5.0)
        cb_barrier = threading.Barrier(2, timeout=5.0)
        cb_check_done = threading.Barrier(2, timeout=5.0)
        observed_unlocked: list[bool] = []
        obs_lock = threading.Lock()

        class DelegatingGovernor(c.FatigueGovernor):
            def submit_decision(self, *args, **kwargs):
                # Both threads reach the custom callback after releasing their replay locks.
                cb_barrier.wait()
                c_free = not c._path_lock_for_key(c._canon_snapshot(pair_c)[1]).lock.locked()
                d_free = not c._path_lock_for_key(c._canon_snapshot(pair_d)[1]).lock.locked()
                with obs_lock:
                    observed_unlocked.extend((c_free, d_free))
                cb_check_done.wait()
                return super().submit_decision(*args, **kwargs)

        raw_cd = c.sign_approval(self.card, _sign_test_message, approver=_principal("human"), issued_at_ms=100, nonce="c" * 32)
        raw_dc = c.sign_approval(self.card, _sign_test_message, approver=_principal("human"), issued_at_ms=100, nonce="d" * 32)
        res_sub = _run_bounded_threads([
            lambda: run_opposite(raw_cd, pair_c, pair_d, DelegatingGovernor, sub_start),
            lambda: run_opposite(raw_dc, pair_d, pair_c, DelegatingGovernor, sub_start),
        ])
        self.assertEqual(res_sub, ["approve", "approve"])
        self.assertEqual(observed_unlocked, [True, True, True, True])

        # Re-entering the same replay gate inside after_commit never self-deadlocks and rejects replay.
        reenter_path = self.root / "reenter.json"
        reenter_gate = c.ApprovalReplayGate(reenter_path)
        reenter_nonce = "f" * 32
        reentry_codes: list[str] = []

        def reenter_callback():
            self.assertFalse(reenter_gate._lock.locked())
            try:
                reenter_gate.consume(self.card.card_digest, PERSON, reenter_nonce)
            except c.EffectCardError as err:
                reentry_codes.append(err.code)
            return "READY"

        self.assertEqual(
            reenter_gate.consume(self.card.card_digest, PERSON, reenter_nonce, after_commit=reenter_callback),
            "READY",
        )
        self.assertEqual(reentry_codes, ["E_CARD_APPROVAL_REPLAY"])

        # Canonical-path aliases (normalized dot-dot or symlink) cannot share replay and fatigue ledgers.
        sub = self.root / "sub"
        sub.mkdir()
        real_path = self.root / "same.json"
        dotdot_alias = sub / ".." / "same.json"
        with self.assertRaises(c.EffectCardError) as caught:
            verify(raw_ab, self.card, governor=c.FatigueGovernor(dotdot_alias), replay_ledger=real_path, now_ms=101)
        self.assertEqual(caught.exception.code, "E_CARD_APPROVAL_REPLAY")
        symlink_alias = self.root / "same_link.json"
        try:
            os.symlink(real_path, symlink_alias)
        except (OSError, NotImplementedError):
            symlink_alias = None
        if symlink_alias is not None:
            with self.assertRaises(c.EffectCardError) as sym_caught:
                verify(raw_ab, self.card, governor=c.FatigueGovernor(symlink_alias), replay_ledger=real_path, now_ms=101)
            self.assertEqual(sym_caught.exception.code, "E_CARD_APPROVAL_REPLAY")

    def test_concurrent_target_switch_never_leaks_uncommitted_key(self):
        ledger_a, ledger_b = self.root / "target_a.json", self.root / "target_b.json"
        for target in (ledger_a, ledger_b):
            target.write_bytes(b'{"consumed":{}}')
        gate = c.ApprovalReplayGate(self.root / "switching.json")
        key_x = c._digest([self.card.card_digest, PERSON, "a" * 32])
        key_y = c._digest([self.card.card_digest, PERSON, "b" * 32])
        targets = iter((c._canon_snapshot(ledger_a), c._canon_snapshot(ledger_b)))
        snap_lock, real_publish = threading.Lock(), c.publish_ledger
        a_entered, b_done = threading.Event(), threading.Event()

        def next_snap(_path):
            with snap_lock:
                return next(targets)

        def coord_publish(path, state, latch, *, sync, replace):
            if Path(path) == ledger_a:
                a_entered.set()
                self.assertTrue(b_done.wait(timeout=5.0))
                raise c.DurableIOError("pre-replace failure", "E_DIO_REPLACE_NONRETRYABLE")
            real_publish(path, state, latch, sync=sync, replace=replace)
            b_done.set()

        def op_a():
            try:
                gate.consume(self.card.card_digest, PERSON, "a" * 32)
                return "ok"
            except c.DurableIOError as err:
                return err.code

        def op_b():
            self.assertTrue(a_entered.wait(timeout=5.0))
            gate.consume(self.card.card_digest, PERSON, "b" * 32)
            return "ok"

        with mock.patch.object(c, "_canon_snapshot", side_effect=next_snap), \
                mock.patch.object(c, "publish_ledger", side_effect=coord_publish):
            self.assertEqual(_run_bounded_threads([op_a, op_b]), ["E_DIO_REPLACE_NONRETRYABLE", "ok"])
        self.assertEqual(json.loads(ledger_a.read_bytes())["consumed"], {})
        persisted_b = json.loads(ledger_b.read_bytes())["consumed"]
        self.assertEqual(persisted_b, {key_y: True})
        self.assertNotIn(key_x, persisted_b)


if __name__ == "__main__":
    unittest.main()
