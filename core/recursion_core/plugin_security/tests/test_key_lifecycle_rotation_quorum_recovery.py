"""Key rotation, quorum revocation, compromise recovery and the spend-preserving anchor change.

Signatures are made by the pure signers of test_hybrid_trust and checked through the signing seam. Where this Python
lacks cryptography or its ML-DSA-65, the pure verifier of hybrid_trust stands in, so nothing is skipped."""

from __future__ import annotations

import contextlib
import dataclasses
import os
import sqlite3
import subprocess
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from hashlib import sha256
from unittest import mock

from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.plugin_security import Authority, Refused, create_ledger, signing
from recursion_core.plugin_security import hybrid_trust as ht, key_lifecycle as kl
from recursion_core.plugin_security.authority import anchor_statement
from recursion_core.plugin_security.tests.support import PLUGIN_SOURCE, Clock, profile, scope_of, temp_dir
from recursion_core.plugin_security.tests.test_hybrid_trust import MLKey, ed_public, ed_sign

T0, DAY = 1_000_000, 86_400
CALL = dict(plugin_id="demo.plugin", artifact_sha256=sha256(PLUGIN_SOURCE).hexdigest(), kind="order.submit",
            provider="fake-provider", model_version="fake-model-1", currency="USD")


def setUpModule() -> None:
    sqlite_wal_stub.setUpModule()
    found = signing._resolve()
    signing._resolved = dataclasses.replace(
        found, refusal=None, mldsa65_refusal=None,
        verify=found.verify or (lambda key, signature, message: ht.ed25519_verify(key, message, signature)),
        mldsa65=found.mldsa65 or (lambda key, signature, message: ht.mldsa65_verify(key, message, signature)))
    unittest.addModuleCleanup(setattr, signing, "_resolved", found)


class Signer:
    def __init__(self, label: str, pq: bool) -> None:
        self.seed = sha256(b"key-lifecycle-test/" + label.encode()).digest()
        self.ml = MLKey(self.seed) if pq else None
        self.public = ed_public(self.seed).hex()
        self.key = kl.LifecycleKey(self.public, self.ml.public.hex() if pq else None)
        self.id = self.key.key_id

    def sign(self, message: bytes) -> str:
        return ed_sign(self.seed, message).hex()

    def seal(self, purpose: str, payload: bytes) -> str:
        message = kl.signing_message(purpose, self.key, payload)
        return "/".join((self.id, self.sign(message), *((self.ml.sign(message).hex(),) if self.ml else ())))


@lru_cache(maxsize=None)
def signer(label: str, pq: bool = False) -> Signer:
    return Signer(label, pq)


def keys(*labels: str) -> tuple:
    return tuple(signer(label).key for label in labels)


POLICY = kl.QuorumRevocationPolicy(
    "recursion.test", keys("r0", "r1", "r2"), 2, 3600, publishers=keys("p0"), witnesses=keys("w0", "w1", "w2"),
    witness_quorum=2, anchors=keys("a0"), max_overlap_s=DAY)
RECOVERY = kl.RecoveryPolicy(POLICY, keys("x0", "x1", "x2"), 2)


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Clock(T0)
        self.path = os.path.join(temp_dir(self), "keys.db")

    def refused(self, code: str, call, *args, detail: str = "", **kwargs) -> None:
        with self.assertRaises(Refused) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code, caught.exception)
        self.assertIn(detail, caught.exception.detail)

    def open(self, kind, policy=POLICY):
        made = kind(policy, clock=self.clock, db_path=self.path)
        self.addCleanup(made.close)
        return made

    def sealed(self, purpose: str, body: bytes, *labels: str) -> tuple:
        return tuple(signer(label).seal(purpose, body) for label in labels)


class RotationTests(Case):
    def setUp(self) -> None:
        super().setUp()
        kl.create_lifecycle_store(self.path, POLICY)
        self.manager = self.open(kl.KeyRotationManager)

    def statement(self, role="publisher", epoch=1, old="p0", new="p1", start=T0, end=T0 + 100, digest=POLICY.digest):
        return kl.RotationStatement(role, epoch, signer(old).id, signer(new).key, start, end, digest).encode()

    def rotate(self, old="p0", witnesses=("w0", "w1"), **fields) -> int:
        body = self.statement(old=old, **fields)
        return self.manager.rotate(body, *self.sealed("rotation-continuity", body, old),
                                   self.sealed("rotation-cosign", body, *witnesses))

    def uses(self, label: str) -> str:
        return self.manager.verify("publisher", b"payload", *self.sealed("publisher", b"payload", label))

    def test_both_keys_verify_until_the_last_second_and_then_only_the_new_one(self) -> None:
        self.refused("trust_policy_invalid", self.uses, "p1")
        self.assertEqual(self.rotate(start=T0 + 10), 1)
        self.refused("signer_key_revoked", self.uses, "p1", detail="not yet valid")  # accepted ahead of its window
        for now in (T0 + 10, T0 + 100):  # the end is inside the window
            self.clock.now = now
            self.assertEqual([self.uses("p0"), self.uses("p1")], [signer("p0").id, signer("p1").id])
        self.clock.now = T0 + 101
        self.refused("signer_key_revoked", self.uses, "p0", detail="retired")
        self.clock.now = T0 + 50  # set back: this handle refuses it, and after a restart the retirement stands
        self.refused("trust_clock_invalid", self.uses, "p1")
        self.manager.close()
        self.manager = self.open(kl.KeyRotationManager)
        self.refused("signer_key_revoked", self.uses, "p0", detail="retired")
        self.assertEqual(self.uses("p1"), signer("p1").id)

    def test_continuity_and_a_witness_majority_are_both_needed(self) -> None:
        body = self.statement()
        good, = self.sealed("rotation-continuity", body, "p0")
        cosigned = self.sealed("rotation-cosign", body, "w0", "w1")
        for code, proof, witnesses in (
                ("checkpoint_signature_invalid", signer("p0").seal("rotation-continuity", body + b" "), cosigned),
                ("checkpoint_signature_invalid", signer("p0").seal("rotation-cosign", body), cosigned),
                ("checkpoint_unknown_witness", signer("p1").seal("rotation-continuity", body), cosigned),
                ("hybrid_envelope_invalid", None, cosigned),
                ("checkpoint_quorum", good, cosigned[:1]),
                ("checkpoint_quorum", good, list(cosigned)),
                ("checkpoint_duplicate_witness", good, (cosigned[0], cosigned[0])),
                ("checkpoint_unknown_witness", good, (cosigned[0], signer("r0").seal("rotation-cosign", body))),
                ("checkpoint_signature_invalid", good, (cosigned[0], signer("w1").seal("witness", body)))):
            self.refused(code, self.manager.rotate, body, proof, witnesses)
        self.refused("trust_policy_invalid", self.uses, "p1")  # nothing was written by any of them
        self.assertEqual(self.manager.rotate(body, good, cosigned), 1)

    def test_epochs_windows_and_keys_only_move_forward(self) -> None:
        for start, end in ((T0, T0), (T0 + 1, T0), (T0, T0 + DAY + 1), (T0 - 50, T0 - 1)):
            self.refused("trust_policy_invalid", lambda: self.rotate(start=start, end=end), detail="window")
        self.refused("trust_policy_invalid", self.rotate, digest="0" * 64)
        self.refused("trust_policy_invalid", self.rotate, new="w0", detail="reused")
        self.rotate(epoch=5)
        self.refused("revocations_rollback", self.rotate, epoch=5)
        self.refused("revocations_equivocation", self.rotate, epoch=5, new="p2")
        self.refused("revocations_rollback", self.rotate, epoch=4, old="p1", new="p2")
        self.refused("trust_policy_invalid", self.rotate, epoch=6, new="p2")  # p0 is already rotated out
        self.refused("trust_policy_invalid", self.rotate, epoch=6, old="p1", new="p0", detail="reused")
        self.assertEqual(self.rotate(epoch=6, old="p1", new="p2"), 6)

    def test_one_rotated_witness_is_still_one_vote(self) -> None:
        self.rotate(role="witness", old="w0", new="w9", witnesses=("w1", "w2"))
        self.refused("checkpoint_duplicate_witness", self.rotate, witnesses=("w0", "w9"))
        self.clock.now = T0 + 101  # the retired key no longer counts; the new one holds the seat
        self.refused("checkpoint_quorum", self.rotate, end=T0 + 200, witnesses=("w0", "w1"))
        self.assertEqual(self.rotate(end=T0 + 200, witnesses=("w9", "w1")), 1)

    def test_a_hybrid_role_needs_both_signatures_and_never_goes_back_to_classical(self) -> None:
        old, new = signer("h0", True), signer("h1", True)
        self.assertEqual(old.key.ids, (ht.HybridKey(bytes.fromhex(old.public), old.ml.public).key_id,
                                       signing.key_id(old.public), "mldsa65:" + sha256(old.ml.public).hexdigest()))
        policy = dataclasses.replace(POLICY, publishers=(ht.HybridKey(bytes.fromhex(old.public), old.ml.public),))
        self.path = os.path.join(temp_dir(self), "hybrid.db")
        kl.create_lifecycle_store(self.path, policy)
        manager = self.open(kl.KeyRotationManager, policy)

        def proof(new_key):
            body = kl.RotationStatement("publisher", 1, old.id, new_key, T0, T0 + 9, policy.digest).encode()
            return body, old.seal("rotation-continuity", body), self.sealed("rotation-cosign", body, "w0", "w1")

        self.refused("hybrid_key_invalid", manager.rotate, *proof(signer("p1").key), detail="classical")
        body, seal, cosigned = proof(new.key)
        head, _, pq = seal.rpartition("/")
        self.refused("hybrid_envelope_invalid", manager.rotate, body, head, cosigned)
        self.refused("checkpoint_signature_invalid", manager.rotate, body, f"{head}/{pq[::-1]}", cosigned)
        with mock.patch.dict(sys.modules, {ht.__name__: None}):  # as in the wheel, which leaves that module out
            self.assertEqual(manager.rotate(body, seal, cosigned), 1)
            self.assertEqual(manager.verify("publisher", b"x", new.seal("publisher", b"x")), new.id)
            self.refused("hybrid_key_invalid", kl.signing_message, "recovery", object(), b"")


class RevocationTests(Case):
    def setUp(self) -> None:
        super().setUp()
        kl.create_lifecycle_store(self.path, POLICY)
        self.log = self.open(kl.QuorumRevocationLog)

    def observe(self, epoch, revoked=(), labels=("r0", "r1"), issued=T0) -> int:
        body = POLICY.revocation_list(epoch, issued, revoked)
        return self.log.observe(body, self.sealed("revocations", body, *labels))

    def test_no_single_revoker_decides(self) -> None:
        for quorum, revokers in ((1, keys("r0")), (1, keys("r0", "r1")), (2, keys("r0", "r1", "r2", "r3"))):
            self.refused("trust_policy_invalid", kl.QuorumRevocationPolicy, "recursion.test", revokers, quorum, 60)
        self.refused("trust_policy_invalid", dataclasses.replace, POLICY, publishers=keys("r0"), detail="reused")
        self.refused("checkpoint_quorum", self.observe, 1, labels=("r0",))
        self.refused("checkpoint_duplicate_witness", self.observe, 1, labels=("r0", "r0"))
        self.refused("checkpoint_unknown_witness", self.observe, 1, labels=("r0", "w0"))
        body = POLICY.revocation_list(1, T0, ())
        self.refused("revocations_signature_invalid", self.log.observe, body, self.sealed("recovery", body, "r0", "r1"))
        self.refused("revocations_missing", self.log.check, signer("p0").key)
        self.assertEqual(self.observe(1), 1)

    def test_a_revoked_revoker_no_longer_counts(self) -> None:
        full = "ed25519:" + sha256(bytes.fromhex(signer("r2").public)).hexdigest()  # the 64-digit spelling
        manager, seal = self.open(kl.KeyRotationManager), signer("r2").seal("revoker", b"x")
        self.assertEqual(manager.verify("revoker", b"x", seal), signer("r2").id)
        self.observe(1, [full])
        self.refused("signer_key_revoked", manager.verify, "revoker", b"x", seal)  # one store, so at once there too
        self.refused("signer_key_revoked", self.log.check, signer("r2").key)
        self.refused("signer_key_revoked", self.log.check, signer("r2").id)
        self.refused("checkpoint_quorum", self.observe, 2, [full], labels=("r0", "r2"))
        self.assertEqual(self.observe(2, [full], labels=("r0", "r1", "r2")), 2)

    def test_the_list_never_goes_back_across_a_restart(self) -> None:
        bad, worse = "artifact:" + "a" * 64, "mldsa65:" + "b" * 64
        self.observe(3, [bad])
        self.log.close()
        self.log = self.open(kl.QuorumRevocationLog)
        self.assertEqual(self.log.state, (POLICY, 3, frozenset({bad})))
        self.assertEqual(self.observe(3, [bad]), 3)  # the same bytes again
        self.refused("revocations_equivocation", self.observe, 3, [bad, worse])
        self.refused("revocations_rollback", self.observe, 2, [bad])
        self.refused("revocations_rollback", self.observe, 4, [bad], issued=T0 - 1)
        self.refused("revocations_shrank", self.observe, 4, [worse])
        self.refused("revocations_not_fresh", self.observe, 4, [bad], issued=T0 + 1)
        self.assertEqual(self.log.check(signer("p0").key), 3)
        self.clock.now = T0 + 3601
        self.refused("revocations_not_fresh", self.log.check, signer("p0").key)
        self.refused("signer_key_revoked", self.log.check, bad)  # a stale list still revokes
        self.refused("revocations_not_fresh", self.observe, 4, [bad, worse])
        self.assertEqual(self.observe(4, [bad, worse], issued=T0 + 3600), 4)

    def test_concurrent_lists_for_one_epoch_leave_one_winner(self) -> None:
        logs = self.log, self.open(kl.QuorumRevocationLog)
        bodies = [POLICY.revocation_list(1, T0, [f"artifact:{i:064x}"]) for i in range(12)]
        signed = [(body, self.sealed("revocations", body, "r0", "r1")) for body in bodies]
        codes = together(12, lambda i: logs[i % 2].observe(*signed[i]))
        self.assertEqual(sorted(map(str, codes)), ["1"] + ["revocations_equivocation"] * 11)
        self.assertEqual(self.log.state[2], frozenset({f"artifact:{codes.index(1):064x}"}))


def together(count: int, call) -> list:
    """Run ``call(i)`` in ``count`` threads at once: each result, or the code it was refused with."""
    barrier = threading.Barrier(count)

    def run(i: int):
        barrier.wait()
        try:
            return call(i)
        except Refused as refusal:
            return refusal.code

    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(run, range(count)))


class RecoveryTests(Case):
    NEXT = dataclasses.replace(POLICY, publishers=keys("p7"), policy_epoch=2)

    def setUp(self) -> None:
        super().setUp()
        kl.create_lifecycle_store(self.path, RECOVERY)
        self.ceremony = self.open(kl.CompromiseRecoveryCeremony, RECOVERY)

    def execute(self, policy=NEXT, epoch=1, revoked=(signer("p0").id,), labels=("x0", "x1"), prior=POLICY, issued=T0):
        body = kl.RecoveryPolicy.bundle(prior, policy, epoch, issued, revoked)
        return self.ceremony.execute(body, self.sealed("recovery", body, *labels))

    def test_recovery_keys_hold_no_other_role(self) -> None:
        for role in ("p0", "w0", "r0", "a0"):
            self.refused("trust_policy_invalid", kl.RecoveryPolicy, POLICY, keys("x0", "x1", role), 2, detail="reused")
        self.refused("trust_policy_invalid", kl.RecoveryPolicy, POLICY, keys("x0", "x1", "x2"), 1)
        self.refused("hybrid_key_invalid", kl.RecoveryPolicy,
                     dataclasses.replace(POLICY, publishers=(signer("h0", True).key,)), keys("x0", "x1"), 2)
        for field in ("publishers", "witnesses", "revokers"):
            self.refused("trust_policy_invalid", self.execute, detail="reused",
                         policy=dataclasses.replace(self.NEXT, **{field: keys("x2", "w8", "w9")}))
        self.assertEqual(self.ceremony.state, (POLICY, 0, frozenset()))

    def test_a_recovery_survives_a_restart_and_never_rolls_back(self) -> None:
        log, manager = self.open(kl.QuorumRevocationLog), self.open(kl.KeyRotationManager)
        self.assertEqual(self.execute(), (2, 1))
        seal, = self.sealed("publisher", b"x", "p7")
        for call in (lambda: log.state, lambda: manager.verify("publisher", b"x", seal)):
            self.refused("trust_policy_invalid", call, detail="active policy")  # handles of the old policy stop
        self.ceremony.close()
        self.ceremony = self.open(kl.CompromiseRecoveryCeremony, RECOVERY)  # the host's first configuration
        self.assertEqual(self.ceremony.state, (self.NEXT, 1, frozenset({signer("p0").id})))
        self.refused("revocations_rollback", self.execute)  # the same bundle again
        self.refused("trust_policy_invalid", self.open, kl.KeyRotationManager)
        self.assertEqual(self.open(kl.KeyRotationManager, self.NEXT).verify("publisher", b"x", seal), signer("p7").id)
        log = self.open(kl.QuorumRevocationLog, self.NEXT)
        body = self.NEXT.revocation_list(2, T0, ())
        self.refused("revocations_shrank", log.observe, body, self.sealed("revocations", body, "r0", "r1"))
        back = dataclasses.replace(self.NEXT, publishers=keys("p0"), policy_epoch=3)
        self.refused("signer_key_revoked", self.execute, back, 2, prior=self.NEXT, revoked=["artifact:" + "c" * 64])

    def test_every_wrong_bundle_changes_nothing(self) -> None:
        for code, change in (
                ("checkpoint_quorum", dict(labels=["x0"])), ("checkpoint_duplicate_witness", dict(labels=["x0"] * 2)),
                ("checkpoint_unknown_witness", dict(labels=("x0", "r0"))), ("revocations_rollback", dict(epoch=2)),
                ("revocations_rollback", dict(policy=dataclasses.replace(self.NEXT, policy_epoch=3))),
                ("trust_policy_invalid", dict(prior=self.NEXT)), ("trust_policy_invalid", dict(revoked=[])),
                ("revocations_not_fresh", dict(issued=T0 + 1)), ("signer_key_revoked", dict(revoked=[signer("p7").id]))
        ):
            self.refused(code, self.execute, **change)
        with mock.patch.object(self.ceremony, "_set", side_effect=sqlite3.OperationalError("disk I/O error")):
            self.refused("revocation_not_durable", self.execute)  # after the revoked rows were written
        self.assertEqual(self.ceremony.state, (POLICY, 0, frozenset()))
        self.assertEqual(together(6, lambda i: self.execute()).count((2, 1)), 1)

    def test_the_store_is_made_once_and_checked_on_open(self) -> None:
        self.refused("revocation_store_invalid", kl.create_lifecycle_store, self.path, RECOVERY)
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone(), ("wal",))
        self.assertEqual(self.ceremony._db.execute("PRAGMA synchronous").fetchone(), (2,))
        if os.name == "posix":
            self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        other = kl.RecoveryPolicy(POLICY, keys("x0", "x1", "x3"), 2)
        self.refused("trust_policy_invalid", self.open, kl.CompromiseRecoveryCeremony, other, detail="recovery keys")
        newer = kl.RecoveryPolicy(self.NEXT, keys("x0", "x1", "x2"), 2)  # a store restored from before the recovery
        self.refused("revocations_rollback", self.open, kl.CompromiseRecoveryCeremony, newer)
        with mock.patch.object(kl.stores, "_is_reparse", return_value=True):
            self.refused("revocation_store_invalid", self.open, kl.CompromiseRecoveryCeremony, RECOVERY)
        self.path += ".absent"
        self.refused("revocation_store_missing", self.open, kl.CompromiseRecoveryCeremony, RECOVERY)
        self.assertFalse(os.path.exists(self.path))


class AnchorTests(Case):
    def setUp(self) -> None:
        super().setUp()
        self.old, self.new = signer("a0"), signer("a1")
        create_ledger(self.path, self.old.public)
        self.auth = self.ledger(self.old)

    def ledger(self, anchor: Signer) -> Authority:
        made = Authority(anchor.public, self.path, self.clock)
        self.addCleanup(made.close)
        return made

    def charge(self, by: Signer, amount: int, key: str, auth=None, guard=None) -> int:
        return (auth or self.auth).charge(profile(by, total=100, max_effect=100), **CALL, scope=scope_of(),
                                          amount_minor=amount, idempotency_key=key, commit_guard=guard)["spent_minor"]

    def signed(self, change: str, by: Signer, incoming: Signer, *window, outgoing=None) -> tuple:
        raw = anchor_statement(change, self.auth.anchor_generation + (change != "enroll"), (outgoing or self.old).id,
                               incoming.public, *window)
        return by.sign(raw), incoming.sign(raw)

    def rotate(self, start=T0, end=T0 + 100, **kwargs) -> int:
        return self.auth.rotate_anchor(self.new.public, *self.signed("rotate", self.old, self.new, start, end),
                                       not_before=start, overlap_until=end, **kwargs)

    def enroll(self) -> None:
        self.auth.enroll_recovery_anchor(signer("x0").public, *self.signed("enroll", self.old, signer("x0")))

    def test_spend_survives_a_rotation_and_a_restart(self) -> None:
        self.assertEqual(self.charge(self.old, 60, "k1"), 60)
        self.assertEqual(self.rotate(), 1)
        self.auth.close()
        self.refused("ledger_anchor_mismatch", self.ledger, self.old)
        self.auth = self.ledger(self.new)
        for by in (self.new, self.old):
            self.refused("budget_total_exceeded", self.charge, by, 41, "k2")
            self.refused("effect_replayed", self.charge, by, 1, "k1")
        self.assertEqual(self.charge(self.new, 40, "k3"), 100)

    def test_the_old_anchor_signs_until_the_last_second_even_from_the_cache(self) -> None:
        self.charge(self.old, 1, "k0")
        self.rotate()
        self.clock.now = T0 + 100
        self.assertEqual(self.charge(self.old, 1, "k1"), 2)
        late = mock.MagicMock(__enter__=lambda _: setattr(self.clock, "now", T0 + 101), __exit__=lambda *_: None)
        self.refused("profile_signature_invalid", self.charge, self.old, 1, "k2", guard=late)  # ended while it waited
        self.refused("profile_signature_invalid", self.charge, self.old, 1, "k3")
        self.assertEqual(self.charge(self.new, 1, "k4"), 3)
        self.clock.now = T0 + 50  # set back, and opened again: the overlap was ended in the ledger
        self.refused("profile_signature_invalid", self.charge, self.old, 1, "k5", auth=self.ledger(self.new))

    def test_wrong_rotations_are_refused_and_change_nothing(self) -> None:
        self.refused("anchor_is_csl_key", self.rotate, csl_key_ids=frozenset({self.new.id}))
        for start, end in ((T0, T0), (T0 + 5, T0 + 9), (T0 - 9, T0 - 1), (T0, T0 + kl.MAX_OVERLAP_S + 1), (T0, True)):
            self.refused("trust_policy_invalid", self.rotate, start, end, detail="window")
        by_old, by_new = self.signed("rotate", self.old, self.new, T0, T0 + 100)
        window = dict(not_before=T0, overlap_until=T0 + 100)
        for pair in ((by_new, by_new), (by_old, by_old), (by_old, None), self.signed("revoke", self.old, self.new)):
            self.refused("checkpoint_signature_invalid", self.auth.rotate_anchor, self.new.public, *pair, **window)
        self.refused("malformed_public_key", self.auth.rotate_anchor, "zz", by_old, by_new, **window)
        self.assertEqual((self.auth.anchor_generation, self.charge(self.old, 1, "k1")), (0, 1))
        self.rotate()
        self.old, self.new = self.new, signer("a2")
        self.refused("trust_policy_invalid", self.rotate, detail="still open")
        self.clock.now = T0 - 1
        self.refused("trust_clock_invalid", self.rotate, T0 - 1)
        self.clock.now, self.new = T0 + 101, signer("a0")
        self.refused("signer_key_revoked", self.rotate, T0 + 101, T0 + 200)  # a retired anchor never returns

    def test_an_emergency_cuts_off_every_earlier_anchor_at_once(self) -> None:
        thief, safe, recovery = signer("thief"), signer("a5"), signer("x0")
        call = self.auth.emergency_revoke_anchor
        self.refused("trust_policy_invalid", call, recovery.public, safe.public,
                     *self.signed("revoke", recovery, safe), detail="enrolled")
        self.enroll()
        self.refused("trust_policy_invalid", self.auth.enroll_recovery_anchor, thief.public,
                     *self.signed("enroll", self.old, thief), detail="already")
        self.charge(self.old, 60, "k1")
        stale = self.ledger(self.old)
        self.new = thief
        self.rotate()  # the stolen anchor names the thief's key; both verify in the overlap
        self.refused("ledger_anchor_mismatch", self.charge, self.old, 1, "k2", auth=stale)
        self.refused("trust_policy_invalid", call, thief.public, safe.public,
                     *self.signed("revoke", thief, safe, outgoing=thief), detail="enrolled")
        self.refused("checkpoint_signature_invalid", call, recovery.public, safe.public,
                     *self.signed("revoke", thief, safe, outgoing=thief))
        self.assertEqual(call(recovery.public, safe.public, *self.signed("revoke", recovery, safe, outgoing=thief)), 2)
        self.auth = self.ledger(safe)
        for by in (self.old, thief):
            self.refused("profile_signature_invalid", self.charge, by, 1, "k3")
        self.refused("budget_total_exceeded", self.charge, safe, 41, "k4")
        self.assertEqual(self.charge(safe, 40, "k5"), 100)

    def test_an_emergency_the_ledger_cannot_record_still_stops_this_handle(self) -> None:
        self.enroll()
        real, recovery = self.auth._db, signer("x0")
        self.auth._db = mock.Mock(wraps=real, executemany=mock.Mock(side_effect=sqlite3.OperationalError("full")))
        self.refused("revocation_not_durable", self.auth.emergency_revoke_anchor, recovery.public, self.new.public,
                     *self.signed("revoke", recovery, self.new))
        self.auth._db = real
        self.refused("ledger_anchor_mismatch", self.charge, self.old, 1, "k1")

    def test_charges_racing_a_rotation_keep_one_total(self) -> None:
        envelopes = [profile(by, total=100, max_effect=100) for by in (self.old, self.new)]
        call = dict(CALL, scope=scope_of(), amount_minor=1)

        def work(i: int):
            if i == 0:
                return self.rotate()
            done = 0
            for n in range(20):
                with contextlib.suppress(Refused):
                    self.auth.charge(envelopes[i % 2], **call, idempotency_key=f"{i}-{n}")
                    done += 1
            return done

        generation, *charged = together(9, work)
        self.assertEqual(generation, 1)
        self.assertLessEqual(sum(charged), 100)
        self.assertEqual(self.auth._db.execute("SELECT SUM(amount_minor) FROM charges").fetchone()[0], sum(charged))
        self.assertGreaterEqual(sum(charged[1::2]), 20)  # the old anchor's charges passed before and after it


class ColdImportTests(unittest.TestCase):
    def test_the_lazy_names_load_without_cryptography_or_the_modules_the_wheel_leaves_out(self) -> None:
        code = ("import sys; base = 'recursion_core.plugin_security.'\n"
                "for name in ('hybrid_trust', '_hybrid_trust_primitives', '_hybrid_trust_merkle', '_merkle_batch'):\n"
                "    sys.modules[base + name] = None\n"
                "import recursion_core.plugin_security as ps\n"
                "names = 'KeyRotationManager QuorumRevocationLog CompromiseRecoveryCeremony RotationStatement'\n"
                "for name in (names + ' QuorumRevocationPolicy RecoveryPolicy').split():\n"
                "    assert name in ps.__all__ and getattr(ps, name).__module__ == base + 'key_lifecycle', name\n"
                "keys = tuple(c * 64 + '/' + c * 3904 for c in '12')\n"
                "policy = ps.QuorumRevocationPolicy('log', keys, 2, 60)\n"
                "assert ps.QuorumRevocationPolicy.decode(policy.encode()) == policy\n"
                "assert not [m for m in sys.modules if m.split('.')[0] == 'cryptography']\n")
        done = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120,
                              env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}, check=False)
        self.assertEqual((done.returncode, done.stderr), (0, ""))


if __name__ == "__main__":
    unittest.main()
