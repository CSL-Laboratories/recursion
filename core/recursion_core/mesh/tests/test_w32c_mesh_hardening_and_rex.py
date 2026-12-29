"""Regression tests for W3.2c mesh concurrency, wire parity, and hotpath invariants.

Covers:
* Store2ShardManager: sync_shard holds _shard_lock(key) to serialize per-shard syncs and
  runs deepcopy(raw) outside _lock (under _shard_lock), while apply_mutation runs without
  _shard_lock so adapter and payload deepcopy callbacks never deadlock.
* GroupKeyManager: select_protocol and remove_member invoke plane_b_sink outside _lock.
* RslRefFence: append_ref_update uses non-blocking _in_flight state so CAS read/CAS
  callbacks read rsl_entries without deadlock while recursive/concurrent appends fail closed.
* PqTransportSession: _drain_plane_b continues draining remaining committed events when a
  sink callback raises Exception or asyncio.CancelledError, preserving CancelledError over
  earlier Exception failures without stranding events.
* Post-commit notification resilience: plane_b_sink failures in RslRefFence and
  GroupKeyManager return the committed result and record delivery failures in sink_errors.
* DSSE wire and pin parity: payloadType Unicode length (1..=128), keyid minimum length
  (8..=128), authenticator_data minimum length (37 bytes / 50 base64url chars), strict
  Ed25519 pin validation, and bounded point-check memoization pre-warmed at pin creation.
* Input and path guards: _code_path whitespace/NUL hardening, exact str checks on
  ActionCacheStore and PqTransportSession, StormCoordinator path normalization (including
  leading //), and non-finite now_ms refusal with arbitrary-precision int acceptance.
* Fork-safe native caches: lock-free PID-keyed and fork-poison-aware backend lookup in
  two_store_sync and hw_dsse_multisig.
* IBLT peel bound and RSL chain hashing: len(seen) >= count guard in iblt_decode and
  exact N-digest verification in verify_rsl_chain_offline.
"""
from __future__ import annotations

import asyncio
import hashlib
import math
import os
import threading
import unittest
from copy import deepcopy
from dataclasses import replace
from unittest.mock import patch

from recursion_core.mesh import (
    E_CACHE_POISON_REFUSED,
    E_DSSE_JCS_CANONICAL_MISMATCH,
    E_DSSE_KEY_NOT_HW_ATTESTED,
    E_IBLT_DECODE_POISON,
    E_MESH_CHAR_CRDT_BANNED,
    E_MESH_PCS_UNAVAILABLE,
    E_MESH_PQ_DEGRADED,
    E_MESH_STORE2_UNAVAILABLE,
    E_RSL_FENCE_STALE,
    MeshError,
    hw_dsse_multisig as dsse,
    pq_transport as pq,
    storm_rsl as rsl,
    two_store_sync as sync,
)
from recursion_core.mesh.tests import test_hw_dsse_multisig as dsse_vec
from recursion_core.mesh.tests import test_pq_transport as pq_vec


def _run_bounded(fn, timeout_s: float = 3.0) -> list[BaseException]:
    errors: list[BaseException] = []

    def target() -> None:
        try:
            fn()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout_s)
    if t.is_alive():
        raise AssertionError("deadlock detected: worker thread still blocked")
    return errors


class _EvilEq:
    def __eq__(self, _other: object) -> bool:
        return True


class W32cMeshHardeningTests(unittest.TestCase):
    def test_store2_adapter_reentry_monotonic_and_deepcopy_safe(self) -> None:
        observed: list[tuple[str, bool, int]] = []
        recursive_codes: list[str] = []

        class ReentrantAdapter:
            def sync(self, shard: str, rows: list[dict[str, object]]) -> int:
                observed.append((shard, mgr._lock.locked(), len(rows)))
                mgr.apply_mutation(
                    "p", "d", "docs/note.md", op_kind="set",
                    valid_time_ms=2, record_time_ms=2, payload={"reentered": True},
                )
                try:
                    mgr.sync_shard("p", "d")
                except MeshError as exc:
                    recursive_codes.append(exc.code)
                return len(rows)

        mgr = sync.Store2ShardManager(ReentrantAdapter())
        mgr.apply_mutation("p", "d", "docs/init.md", op_kind="set", valid_time_ms=1, record_time_ms=1, payload={})
        result: list[int] = []
        errors = _run_bounded(lambda: result.append(mgr.sync_shard("p", "d")))
        self.assertEqual(errors, [])
        self.assertEqual(result, [1])
        self.assertEqual(observed, [("p/d", False, 1)])
        self.assertEqual(recursive_codes, [E_MESH_STORE2_UNAVAILABLE])
        self.assertEqual(len(mgr.shards["p/d"]), 2)

        # Concurrent same-shard adapter syncs serialize monotonically ([1, 2], never [2, 1]).
        started, release, finished = threading.Event(), threading.Event(), []

        class OrderedAdapter:
            def sync(self, _shard: str, rows: list[dict[str, object]]) -> None:
                if len(rows) == 1:
                    started.set()
                    release.wait(2.0)
                finished.append(len(rows))

        mgr2 = sync.Store2ShardManager(OrderedAdapter())
        mgr2.apply_mutation("p", "d", "docs/a.md", op_kind="set", valid_time_ms=1, record_time_ms=1, payload=1)
        t1 = threading.Thread(target=mgr2.sync_shard, args=("p", "d"), daemon=True)
        t1.start()
        self.assertTrue(started.wait(2.0))
        mgr2.apply_mutation("p", "d", "docs/b.md", op_kind="set", valid_time_ms=2, record_time_ms=2, payload=2)
        t2 = threading.Thread(target=mgr2.sync_shard, args=("p", "d"), daemon=True)
        t2.start()
        release.set()
        t1.join(2.0)
        t2.join(2.0)
        self.assertFalse(t1.is_alive() or t2.is_alive())
        self.assertEqual(finished, [1, 2])

        # Payload __deepcopy__ mutating same or different shard never deadlocks.
        copied: list[int] = []

        class DeepcopyAdapter:
            def sync(self, _shard: str, rows: list[dict[str, object]]) -> int:
                copied.append(len(rows))
                return len(rows)

        mgr3 = sync.Store2ShardManager(DeepcopyAdapter())
        state = {"armed": False, "fired": False}

        class ReentrantPayload:
            def __deepcopy__(self, _memo: dict[int, object]) -> ReentrantPayload:
                if state["armed"] and not state["fired"]:
                    state["fired"] = True
                    mgr3.apply_mutation("p", "other", "docs/o.md", op_kind="set", valid_time_ms=2, record_time_ms=2, payload=0)
                    mgr3.apply_mutation("p", "d", "docs/s.md", op_kind="set", valid_time_ms=3, record_time_ms=3, payload=0)
                return self

        mgr3.apply_mutation("p", "d", "docs/p.md", op_kind="set", valid_time_ms=1, record_time_ms=1, payload=ReentrantPayload())
        state["armed"] = True
        errors3 = _run_bounded(lambda: mgr3.sync_shard("p", "d"))
        self.assertEqual(errors3, [])
        self.assertTrue(state["fired"])
        self.assertEqual(copied, [1])
        self.assertEqual(len(mgr3.shards["p/other"]), 1)
        self.assertEqual(len(mgr3.shards["p/d"]), 2)

    def test_group_key_manager_rejection_sink_reentry_does_not_deadlock(self) -> None:
        events: list[tuple[str, bool]] = []

        def sink(event: dict[str, object]) -> None:
            events.append((str(event["code"]), mgr._lock.locked()))
            if len(events) == 1:
                mgr.select_protocol("mls")

        mgr = sync.GroupKeyManager(members=("a",), plane_b_sink=sink)
        errors = _run_bounded(lambda: mgr.remove_member("a"))
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], MeshError)
        self.assertEqual(errors[0].code, E_MESH_PCS_UNAVAILABLE)
        self.assertEqual(events, [(E_MESH_PCS_UNAVAILABLE, False)])

        # Also verify select_protocol rejection invokes sink outside _lock.
        events.clear()
        errors2 = _run_bounded(lambda: mgr.select_protocol("keyhive"))
        self.assertEqual(len(errors2), 1)
        self.assertIsInstance(errors2[0], MeshError)
        self.assertEqual(events[0][1], False)

    def test_rsl_cas_callback_reads_mirror_and_rejects_recursive_write(self) -> None:
        seen_lens: list[tuple[int, bool]] = []
        recursive_codes: list[str] = []

        class InspectingCas(rsl.InMemoryEtcdCas):
            def read(self, ref_key: str) -> tuple[int, bytes | None]:
                seen_lens.append((len(fence.rsl_entries), fence._lock.locked()))
                try:
                    fence.append_ref_update(ref_key, 0, entry)
                except MeshError as exc:
                    recursive_codes.append(exc.code)
                # Cross-thread append joined inside CAS callback must also fail closed without deadlock.
                def worker() -> None:
                    try:
                        fence.append_ref_update(ref_key, 0, entry)
                    except MeshError as exc:
                        recursive_codes.append(exc.code)

                t = threading.Thread(target=worker, daemon=True)
                t.start()
                t.join(2.0)
                if t.is_alive():
                    raise AssertionError("cross-thread append inside CAS callback deadlocked")
                return super().read(ref_key)

        ref = "refs/heads/main"
        entry = rsl.RslEntry(1, 1, hashlib.sha256(ref.encode()).digest(), bytes(32), bytes(32))
        fence = rsl.RslRefFence(InspectingCas())
        out: list[tuple[int, bytes]] = []
        errors = _run_bounded(lambda: out.append(fence.append_ref_update(ref, 0, entry)))
        self.assertEqual(errors, [])
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0][0], 1)
        self.assertEqual(seen_lens, [(0, False)])
        self.assertEqual(recursive_codes, [E_RSL_FENCE_STALE, E_RSL_FENCE_STALE])
        self.assertEqual(fence.rsl_entries, (entry,))

    def test_pq_transport_sink_exception_drains_remaining_events(self) -> None:
        key = "11" * 32
        quic = pq.QuicHandshake("1.7.0", pq.REQUIRED_QUIC_GROUP, key)
        rp = pq.RosenpassStatus(True, "strict", 1.0, 30.0, True)
        path = pq.RelayPathOutcome(2.0, False, False)
        received: list[str] = []

        def sink(event: dict[str, object]) -> None:
            received.append(str(event["event"]))
            if event["event"] == "pq_handshake_ok":
                self.assertIs(session.send_relay_first(b"x", path, watchdog=rp), pq.PeerState.RELAY_ONLY)
                raise RuntimeError("sink failed")

        session = pq.PqTransportSession("p", key, sink)
        with self.assertRaisesRegex(RuntimeError, "sink failed"):
            session.complete_pq_handshake(rp, quic)
        self.assertEqual(received, ["pq_handshake_ok", "relay_up", "relay_only"])
        self.assertEqual(list(session._pending), [])
        self.assertEqual(session.sent_frames, [b"x"])
        self.assertFalse(session._notifying)

        # asyncio.CancelledError (BaseException) must also drain remaining events without stranding.
        cancelled_seen: list[str] = []

        def cancel_sink(event: dict[str, object]) -> None:
            cancelled_seen.append(str(event["event"]))
            if event["event"] == "relay_up":
                raise asyncio.CancelledError()

        s2 = pq.PqTransportSession("p2", key, cancel_sink)
        s2.complete_pq_handshake(rp, quic)
        with self.assertRaises(asyncio.CancelledError):
            s2.send_relay_first(b"y", path, watchdog=rp)
        self.assertEqual(cancelled_seen, ["pq_handshake_ok", "relay_up", "relay_only"])
        self.assertEqual(list(s2._pending), [])
        self.assertFalse(s2._notifying)

        # ValueError followed by asyncio.CancelledError must preserve CancelledError after draining.
        mixed_seen: list[str] = []

        def mixed_sink(event: dict[str, object]) -> None:
            mixed_seen.append(str(event["event"]))
            if event["event"] == "relay_up":
                raise ValueError("earlier exception")
            if event["event"] == "relay_only":
                raise asyncio.CancelledError()

        s3 = pq.PqTransportSession("p3", key, mixed_sink)
        s3.complete_pq_handshake(rp, quic)
        with self.assertRaises(asyncio.CancelledError):
            s3.send_relay_first(b"z", path, watchdog=rp)
        self.assertEqual(mixed_seen, ["pq_handshake_ok", "relay_up", "relay_only"])
        self.assertEqual(list(s3._pending), [])
        self.assertFalse(s3._notifying)

    def test_post_commit_sink_failure_returns_committed_result(self) -> None:
        def broken(_event: dict[str, object]) -> None:
            raise RuntimeError("sink down")

        # RslRefFence returns committed (revision, digest) and records sink error.
        ref = "refs/heads/main"
        entry = rsl.RslEntry(1, 1, hashlib.sha256(ref.encode()).digest(), bytes(32), bytes(32))
        fence = rsl.RslRefFence(rsl.InMemoryEtcdCas(), plane_b_sink=broken)
        rev, digest = fence.append_ref_update(ref, 0, entry)
        self.assertEqual(rev, 1)
        self.assertEqual(digest, rsl.rsl_entry_digest(entry))
        self.assertEqual(fence.rsl_entries, (entry,))
        self.assertEqual(len(fence.sink_errors), 1)
        self.assertEqual(fence.sink_errors[0][0], "rsl_append")
        self.assertIsInstance(fence.sink_errors[0][1], RuntimeError)

        # GroupKeyManager returns committed GroupEpochAnchor and records sink error.
        class Engine:
            def advance_epoch(self, prev: int, _remaining: tuple[str, ...]) -> int:
                return prev + 1

        def anchor(epoch: int, member_hash: bytes) -> dict[str, object]:
            return {"ok": True, "epoch": epoch, "member_set_hash": member_hash.hex()}

        mgr = sync.GroupKeyManager(members=("a", "b"), mls_engine=Engine(), rsl_anchor=anchor, plane_b_sink=broken)
        receipt = mgr.remove_member("a")
        self.assertEqual(receipt.epoch, 1)
        self.assertEqual(mgr.epoch, 1)
        self.assertEqual(mgr.members, ("b",))
        self.assertEqual(len(mgr.sink_errors), 1)
        self.assertEqual(mgr.sink_errors[0][0], "epoch_advance")

    def test_dsse_schema_and_bounds_parity(self) -> None:
        env, record = dsse_vec._quorum()
        # 65 non-ASCII chars (130 UTF-8 bytes) passes schema validation; 129 chars fails JCS canonical mismatch.
        dsse._validate_envelope(dict(env, payloadType="\u00e9" * 65))
        with self.assertRaises(MeshError) as raised:
            dsse._validate_envelope(dict(env, payloadType="a" * 129))
        self.assertEqual(raised.exception.code, E_DSSE_JCS_CANONICAL_MISMATCH)

        # 7-char keyid refused per dsse-multisig.v1.json pattern {8,128}.
        short_kid_env = deepcopy(env)
        short_kid_env["signatures"][0]["keyid"] = "key-001"
        with self.assertRaises(MeshError) as raised:
            dsse._validate_envelope(short_kid_env)
        self.assertEqual(raised.exception.code, E_DSSE_KEY_NOT_HW_ATTESTED)

        # 36-byte authenticator_data (48 b64url chars) refused even on non-fido2 signature.
        short_auth_env = deepcopy(env)
        short_auth_env["signatures"][0]["authenticator"] = "piv"
        short_auth_env["signatures"][0]["authenticator_data_b64"] = dsse.b64url_encode_nopad(bytes(36))
        with self.assertRaises(MeshError) as raised:
            dsse._validate_envelope(short_auth_env)
        self.assertEqual(raised.exception.code, E_DSSE_KEY_NOT_HW_ATTESTED)

        # Unused small-order, non-canonical, or off-curve Ed25519 pins are rejected.
        non_canonical = bytearray(b"\xff" * 32)
        non_canonical[31] = 0x7F
        off_curve = (2).to_bytes(32, "little")  # y=2 has no Edwards25519 x root
        for bad_pub in (bytes(32), (1).to_bytes(32, "little"), bytes(non_canonical), off_curve):
            unused = replace(
                record.pinned_keys[0], principal="human:d", keyid="hardware:human:d",
                ed25519_pubkey_b64=dsse.b64url_encode_nopad(bad_pub),
            )
            bad_rec = replace(record, pinned_keys=(*record.pinned_keys, unused))
            with self.subTest(bad_pub=bad_pub.hex()[:8]), self.assertRaises(MeshError) as raised:
                dsse.verify_dsse_multisig(
                    env, {bad_rec.policy_rsl_entry: bad_rec},
                    ed25519_verify=lambda *a: a in dsse_vec.GOLDEN_VALID_TRIPLES,
                )
            self.assertEqual(raised.exception.code, E_DSSE_KEY_NOT_HW_ATTESTED)

    def test_dsse_point_cache_and_deterministic_perf_budget(self) -> None:
        env, record = dsse_vec._quorum()
        store = {record.policy_rsl_entry: record}
        # Reconstruct pins after clearing cache: __post_init__ pre-warms _ED_POINT_CACHE.
        dsse._ED_POINT_CACHE.clear()
        fresh_pins = tuple(
            dsse.PinnedHardwareKey(
                principal=p.principal, keyid=p.keyid, ed25519_pubkey_b64=p.ed25519_pubkey_b64,
                attestation_sha256=p.attestation_sha256, rp_id=p.rp_id, expected_site=p.expected_site,
                alg=p.alg, authenticator=p.authenticator,
            )
            for p in record.pinned_keys
        )
        self.assertEqual(len(dsse._ED_POINT_CACHE), len(fresh_pins))
        fresh_store = {record.policy_rsl_entry: replace(record, pinned_keys=fresh_pins)}

        # Verify 0 uncached point-check computations across repeated verifications.
        with patch.object(dsse, "_ED_P", None):
            for _ in range(20):
                rc = dsse.verify_dsse_multisig(
                    env, fresh_store, ed25519_verify=lambda *a: True, enforce_perf_budget=False,
                )
                self.assertEqual(rc.verified_principals, record.principals[:3])

        # Deterministic mocked-clock budget check (zero wall-clock flakiness under parallel load).
        with patch.object(dsse, "_ED_P", None), patch.object(dsse, "time") as clock:
            clock.perf_counter_ns.side_effect = [0, 120_000, 0, 250_001]
            ok_rc = dsse.verify_dsse_multisig(
                env, fresh_store, ed25519_verify=lambda *a: True, enforce_perf_budget=True,
            )
            self.assertEqual(ok_rc.elapsed_us, 120.0)
            with self.assertRaises(MeshError) as raised:
                dsse.verify_dsse_multisig(
                    env, fresh_store, ed25519_verify=lambda *a: True, enforce_perf_budget=True,
                )
            self.assertEqual(raised.exception.code, dsse.E_PERF_DSSE_MULTISIG)

        # Cache remains bounded when flooded with distinct 32-byte keys.
        for i in range(1100):
            dsse._ed25519_valid_point(i.to_bytes(32, "little"))
        self.assertLessEqual(len(dsse._ED_POINT_CACHE), 1024)
        self.assertEqual(store[record.policy_rsl_entry].m, 3)

    def test_path_and_type_guards(self) -> None:
        mgr = sync.Store2ShardManager()
        fields = dict(valid_time_ms=1, record_time_ms=1, payload={})
        for bypass_path in ("docs/main.py\n", "docs/main.py\t", " src/a.txt", "core\t/a.txt", "docs/main.py . \r\n", "docs/main.py\x00"):
            with self.subTest(path=bypass_path), self.assertRaises(MeshError) as raised:
                mgr.apply_mutation("p", "d", bypass_path, op_kind="char_crdt", **fields)
            self.assertEqual(raised.exception.code, E_MESH_CHAR_CRDT_BANNED)

        # EvilEq rejected on ActionCacheStore.put and PqTransportSession.
        cache = rsl.ActionCacheStore()
        with self.assertRaises(MeshError) as raised:
            cache.put("k", b"v", caller_ref=_EvilEq())
        self.assertEqual(raised.exception.code, E_CACHE_POISON_REFUSED)

        sess = pq.PqTransportSession("peer", pq_vec.PEER_KEY)
        with self.assertRaises(MeshError) as raised:
            sess.complete_pq_handshake(replace(pq_vec.STRICT, mode=_EvilEq()), pq_vec.HYBRID)
        self.assertEqual(raised.exception.code, E_MESH_PQ_DEGRADED)

        sess2 = pq.PqTransportSession("peer", pq_vec.PEER_KEY)
        with self.assertRaises(MeshError) as raised:
            sess2.complete_pq_handshake(pq_vec.STRICT, replace(pq_vec.HYBRID, key_exchange_group=_EvilEq()))
        self.assertEqual(raised.exception.code, E_MESH_PQ_DEGRADED)

        # StormCoordinator normalizes ./core/foo.py == core/foo.py and rejects NaN/Inf/bool now_ms.
        storm = rsl.StormCoordinator()
        c1 = {
            "contract_id": "sc_" + "1" * 16, "agent_principal": "agent:one", "base_commit": "a" * 40,
            "paths": ["./core/foo.py"], "symbols": [], "invariants": ["api_stable"], "expires_at_ms": 5000,
        }
        c2 = dict(c1, contract_id="sc_" + "2" * 16, agent_principal="agent:two", paths=["core/foo.py"])
        for bad_now in (math.nan, math.inf, -math.inf, True, "1000"):
            with self.subTest(now_ms=bad_now), self.assertRaises(ValueError):
                storm.declare_contract(c1, now_ms=bad_now)
        self.assertTrue(storm.declare_contract(c1, now_ms=100)["accepted"])
        ans = storm.declare_contract(c2, now_ms=100)
        self.assertTrue(ans["overlap"])
        self.assertEqual(ans["conflict_overlap_decision"]["overlapping_paths"], ["core/foo.py"])
        # Repeated leading slashes (//core/foo.py, /core/foo.py) also normalize to core/foo.py.
        for idx, variant in enumerate(("//core/foo.py", "/core/foo.py", "\\\\core\\foo.py"), start=3):
            cv = dict(c1, contract_id=f"sc_{idx}" + "9" * 15, agent_principal=f"agent:v{idx}", paths=[variant])
            av = storm.declare_contract(cv, now_ms=100)
            self.assertTrue(av["overlap"], variant)
            self.assertEqual(av["conflict_overlap_decision"]["overlapping_paths"], ["core/foo.py"])
        # Huge arbitrary-precision int timestamp must not raise OverflowError in math.isfinite.
        huge = storm.declare_contract(c1, now_ms=10**400)
        self.assertFalse(huge["accepted"])
        self.assertTrue(huge["expired"])

    def test_fork_safe_pid_keyed_native_caches(self) -> None:
        sync._HASH_CACHE = ()
        dsse._NATIVE_CACHE = ()
        calls: list[int] = []

        class FakeNative:
            def __init__(self, poisoned: bool) -> None:
                self._poisoned = poisoned

            def is_fork_poisoned(self) -> bool:
                return self._poisoned

            def blake3_hash(self, data: bytes) -> bytes:
                calls.append(len(data))
                if self._poisoned:
                    raise RuntimeError("E_NATIVE_FORK_POISONED")
                return sync._subtree(memoryview(data), 0, True)

        state = {"poisoned": False}

        def probe() -> FakeNative:
            return FakeNative(state["poisoned"])

        # Parent PID uses healthy native handle; simulated child PID sees poisoned flag and falls back cleanly.
        with patch.object(os, "getpid", return_value=1000):
            h1 = sync._hash_engine(probe, True, os.getpid())(b"abc")
            self.assertIsNotNone(dsse._resolve_native(probe, True, os.getpid()))
        self.assertEqual(len(calls), 1)
        state["poisoned"] = True
        with patch.object(os, "getpid", return_value=2000):
            h2 = sync._hash_engine(probe, True, os.getpid())(b"abc")
            self.assertIsNone(dsse._resolve_native(probe, True, os.getpid()))
        self.assertEqual(h1, h2)
        self.assertEqual(len(calls), 1, "poisoned child handle must not be invoked")
        sync._HASH_CACHE = ()
        dsse._NATIVE_CACHE = ()

    def test_iblt_decode_peel_bound_and_rsl_chain_digest_count(self) -> None:
        # Verify IBLT decode still succeeds cleanly on valid diffs and rejects poisoned residual.
        keys = [i.to_bytes(32, "big") for i in range(1, 10)]
        diff = sync.iblt_decode(sync.iblt_encode(keys[:6], 16), sync.iblt_encode(keys[3:], 16))
        self.assertEqual(diff.local_only, tuple(sorted(keys[:3])))
        self.assertEqual(diff.peer_only, tuple(sorted(keys[6:])))
        bad = sync.IbltSketch(tuple(sync.IbltCell(count=1, key_xor=keys[0], hash_xor=1) for _ in range(3)))
        with self.assertRaises(MeshError) as raised:
            sync.iblt_decode(bad, sync.iblt_encode([], 3))
        self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)

        # Explicitly exercise the len(seen) >= count peel-bound guard on a 5-cell cyclic witness.
        def xor_bytes(a: bytes, b: bytes) -> bytes:
            return bytes(x ^ y for x, y in zip(a, b))

        k0, k1, k2, k3, k4 = (n.to_bytes(32, "big") for n in (10, 9, 21, 1, 12))
        witness = sync.IbltSketch((
            sync.IbltCell(1, k0, 0),
            sync.IbltCell(2, xor_bytes(k0, k1), 0),
            sync.IbltCell(2, xor_bytes(k0, k2), 0),
            sync.IbltCell(2, xor_bytes(k1, k3), 0),
            sync.IbltCell(0, xor_bytes(k1, k4), 0),
        ))
        empty5 = sync.IbltSketch(tuple(sync.IbltCell() for _ in range(5)))
        peeled_calls: list[bytes] = []
        orig_idx = sync.iblt_cell_indices

        def track_indices(key: bytes, sym_count: int) -> tuple[int, ...]:
            peeled_calls.append(key)
            return orig_idx(key, sym_count)

        with (
            patch.object(sync, "iblt_key_checksum", return_value=0),
            patch.object(sync, "iblt_cell_indices", side_effect=track_indices),
            self.assertRaises(MeshError) as raised,
        ):
            sync.iblt_decode(witness, empty5)
        self.assertEqual(raised.exception.code, E_IBLT_DECODE_POISON)
        self.assertEqual(len(peeled_calls), 6)
        self.assertEqual(len(set(peeled_calls)), 6)

        # verify_rsl_chain_offline executes exactly N rsl_entry_digest calls for an N-entry chain.
        ref_hash = hashlib.sha256(b"refs/heads/main").digest()
        chain = [rsl.RslEntry(1, 1, ref_hash, (1).to_bytes(32, "big"), bytes(32))]
        prev_d = rsl.rsl_entry_digest(chain[0])
        for seq in range(2, 129):
            e = rsl.RslEntry(seq, 1 + seq // 16, ref_hash, seq.to_bytes(32, "big"), prev_d)
            prev_d = rsl.rsl_entry_digest(e)
            chain.append(e)

        orig_digest = rsl.rsl_entry_digest
        count = 0

        def counting_digest(entry: rsl.RslEntry) -> bytes:
            nonlocal count
            count += 1
            return orig_digest(entry)

        with patch.object(rsl, "rsl_entry_digest", side_effect=counting_digest):
            got = rsl.verify_rsl_chain_offline(chain)
        self.assertEqual(got, prev_d)
        self.assertEqual(count, len(chain), f"expected exactly {len(chain)} digests, got {count}")


if __name__ == "__main__":
    unittest.main()
