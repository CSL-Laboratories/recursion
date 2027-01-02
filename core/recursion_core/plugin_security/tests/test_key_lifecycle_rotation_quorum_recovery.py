"""Key rotation, quorum revocation, compromise recovery and the spend-preserving anchor change.

The pure signers of test_hybrid_trust sign, and hybrid_trust's pure verifier stands in where a backend is missing."""

from __future__ import annotations

import errno, os, sqlite3, subprocess, sys, threading, types, unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from dataclasses import replace
from functools import lru_cache
from hashlib import sha256
from unittest import mock

from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.plugin_security import Refused, hybrid_trust as ht, key_lifecycle as kl, signing
from recursion_core.plugin_security.authority import Authority, anchor_statement, create_ledger
from recursion_core.plugin_security.tests.support import PLUGIN_SOURCE, Clock, profile, scope_of, temp_dir
from recursion_core.plugin_security.tests.test_hybrid_trust import MLKey, ed_public, ed_sign

T0, DAY = 1_000_000, 86_400
CALL = dict(plugin_id="demo.plugin", artifact_sha256=sha256(PLUGIN_SOURCE).hexdigest(), kind="order.submit",
            provider="fake-provider", model_version="fake-model-1", currency="USD")


class LifecycleCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:  # not setUpModule: unittest never calls that for a module missing in sys.modules
        sqlite_wal_stub.setUpModule()
        found = signing._resolve()
        signing._resolved = replace(found, refusal=None, mldsa65_refusal=None,
                                    verify=found.verify or (lambda k, s, m: ht.ed25519_verify(k, m, s)),
                                    mldsa65=found.mldsa65 or (lambda k, s, m: ht.mldsa65_verify(k, m, s)))
        cls.addClassCleanup(setattr, signing, "_resolved", found)


@lru_cache(maxsize=None)
class signer:
    def __init__(self, label: str) -> None:
        self.seed = sha256(b"key-lifecycle-test/" + label.encode()).digest()
        self.ml = MLKey(self.seed) if label[0] in "hy" else None  # h0, h1, ... and y0, y1, ... are hybrid
        self.public = ed_public(self.seed).hex()
        self.key = kl.LifecycleKey(self.public, self.ml.public.hex() if self.ml else None)
        self.id = self.key.key_id
        self.long_id = "ed25519:" + sha256(bytes.fromhex(self.public)).hexdigest()  # the 64-digit spelling

    def sign(self, message: bytes) -> str:
        return ed_sign(self.seed, message).hex()

    def seal(self, purpose: str, payload: bytes) -> str:
        message = kl.signing_message(purpose, self.key, payload)
        return "/".join((self.id, self.sign(message), *((self.ml.sign(message).hex(),) if self.ml else ())))


def keys(*labels: str) -> tuple:
    return tuple(signer(label).key for label in labels)


def sealed(purpose: str, body: bytes, *labels: str) -> tuple:
    return tuple(signer(label).seal(purpose, body) for label in labels)


def attempt(call, *args, **kwargs) -> object:  # what the call returns, or the code it was refused with
    try:
        return call(*args, **kwargs)
    except Refused as refusal:
        return refusal.code


def together(count: int, call) -> list:  # attempt(call, i), each in its own thread, at once
    barrier = threading.Barrier(count)
    with ThreadPoolExecutor(count) as pool:
        return list(pool.map(lambda i: (barrier.wait(), attempt(call, i))[1], range(count)))


POLICY = kl.QuorumRevocationPolicy("recursion.test", keys("r0", "r1", "r2"), 2, 3600, keys("p0"),
                                   keys("w0", "w1", "w2"), witness_quorum=2, anchors=keys("a0"), max_overlap_s=DAY)
RECOVERY = kl.RecoveryPolicy(POLICY, keys("x0", "x1", "x2"), 2)
HYBRID = kl.RecoveryPolicy(replace(POLICY, publishers=keys("h0")), keys("y0", "y1", "y2"), 2)
NEXT = replace(POLICY, publishers=keys("p7"), policy_epoch=2)


class StoreTests(LifecycleCase):
    def setUp(self) -> None:
        self.clock = Clock(T0)
        self.start(RECOVERY)

    def start(self, made: kl.RecoveryPolicy) -> None:
        self.holders = ("y0", "y1") if made is HYBRID else ("x0", "x1")
        self.path = os.path.join(temp_dir(self), "keys.db")
        kl.create_lifecycle_store(self.path, made)
        self.ceremony = self.open(kl.CompromiseRecoveryCeremony, made)
        self.reopen(made.active)

    def reopen(self, policy=POLICY) -> None:
        self.policy, self.manager = policy, self.open(kl.KeyRotationManager, policy)
        self.log = self.open(kl.QuorumRevocationLog, policy)

    def open(self, kind, policy=None):
        made = kind(policy or self.policy, clock=self.clock, db_path=self.path)
        self.addCleanup(made.close)
        return made

    def refused(self, code: str, call, *args, detail: str = "", at: int | None = None, **kwargs) -> None:
        self.clock.now = self.clock.now if at is None else at
        with self.assertRaises(Refused) as caught:
            call(*args, **kwargs)
        self.assertEqual((caught.exception.code, detail in caught.exception.detail), (code, True), caught.exception)

    def statement(self, old="p0", new="p1", role="publisher", epoch=1, start=T0, end=T0 + 100, pin=None) -> bytes:
        pin = pin or self.policy.digest
        return kl.RotationStatement(role, epoch, signer(old).id, signer(new).key, start, end, pin).encode()

    def rotate(self, old="p0", new="p1", by=("w0", "w1"), **fields) -> int:
        body = self.statement(old, new, **fields)
        return self.manager.rotate(body, *sealed("rotation-continuity", body, old),
                                   sealed("rotation-cosign", body, *by))

    def uses(self, label: str) -> bool:
        return self.manager.verify("publisher", b"x", signer(label).seal("publisher", b"x")) == signer(label).id

    def observe(self, epoch, revoked=(), by=("r0", "r1"), issued=T0) -> int:
        body = self.policy.revocation_list(epoch, issued, revoked)
        return self.log.observe(body, sealed("revocations", body, *by))

    def execute(self, policy=NEXT, epoch=1, revoked=(signer("p0").id,), by=None, prior=None, issued=T0) -> tuple:
        body = kl.RecoveryPolicy.bundle(prior or self.policy, policy, epoch, issued, revoked)
        return self.ceremony.execute(body, sealed("recovery", body, *(by or self.holders)))

    def recover(self, *publishers: kl.LifecycleKey, revoked=("artifact:" + "c" * 64,), **fields) -> None:
        policy = replace(self.policy, publishers=publishers, policy_epoch=self.policy.policy_epoch + 1)
        self.execute(policy, self.ceremony.state[1] + 1, revoked, **fields)
        self.policy = policy

    def test_both_keys_verify_until_the_last_second_and_then_only_the_new_one(self) -> None:
        self.refused("trust_policy_invalid", self.uses, "p1")
        self.assertEqual(self.rotate(start=T0 + 10), 1)
        self.refused("signer_key_revoked", self.uses, "p1", detail="not yet valid")  # accepted ahead of its window
        for self.clock.now in (T0 + 10, T0 + 100):  # the end is inside the window
            self.assertTrue(self.uses("p0") and self.uses("p1"))
        self.refused("signer_key_revoked", self.uses, "p0", at=T0 + 101, detail="retired")
        self.refused("trust_clock_invalid", self.uses, "p1", at=T0 + 50)
        self.reopen()  # the clock is still set back, and the retirement stands
        self.refused("signer_key_revoked", self.uses, "p0", detail="retired")
        self.assertTrue(self.uses("p1"))
        self.clock = mock.Mock(side_effect=OSError("no clock"))
        self.refused("trust_clock_invalid", self.open, kl.KeyRotationManager)

    def test_continuity_and_a_witness_majority_are_both_needed(self) -> None:
        body = self.statement()
        good, stranger = sealed("rotation-continuity", body, "p0", "p1")
        one, two, other = sealed("rotation-cosign", body, "w0", "w1", "r0")
        for code, proof, witnesses in (
                ("checkpoint_signature_invalid", signer("p0").seal("rotation-continuity", body + b" "), (one, two)),
                ("checkpoint_signature_invalid", signer("p0").seal("rotation-cosign", body), (one, two)),
                ("checkpoint_unknown_witness", stranger, (one, two)), ("hybrid_envelope_invalid", None, (one, two)),
                ("checkpoint_quorum", good, (one,)), ("checkpoint_quorum", good, [one, two]),
                ("checkpoint_duplicate_witness", good, (one, one)), ("checkpoint_unknown_witness", good, (one, other)),
                ("checkpoint_signature_invalid", good, (one, signer("w1").seal("witness", body)))):
            self.refused(code, self.manager.rotate, body, proof, witnesses)
        self.refused("trust_policy_invalid", self.uses, "p1")  # nothing was written by any of them
        self.assertEqual(self.manager.rotate(body, good, (one, two)), 1)

    def test_epochs_windows_and_keys_only_move_forward(self) -> None:
        for start, end in ((T0, T0), (T0 + 1, T0), (T0, T0 + DAY + 1), (T0 - 50, T0 - 1)):
            self.refused("trust_policy_invalid", self.rotate, start=start, end=end, detail="window")
        self.refused("trust_policy_invalid", replace, POLICY, max_overlap_s=kl.MAX_OVERLAP_S + 1)
        self.refused("trust_policy_invalid", self.rotate, pin="0" * 64)
        self.refused("trust_policy_invalid", self.rotate, new="w0", detail="reused")
        self.rotate(epoch=5)
        for code, old, new, epoch in (
                ("revocations_rollback", "p0", "p1", 5), ("revocations_rollback", "p1", "p2", 4),
                ("revocations_equivocation", "p0", "p2", 5), ("trust_policy_invalid", "p0", "p2", 6)):
            self.refused(code, self.rotate, old, new, epoch=epoch)  # the last: p0 is already rotated out
        later = dict(epoch=6, old="p1", start=T0 + 101, end=T0 + 200)
        self.refused("trust_policy_invalid", self.rotate, new="p0", at=T0 + 101, detail="reused", **later)
        self.assertEqual(self.rotate(new="p2", **later), 6)

    def test_a_seat_has_one_open_overlap_at_a_time(self) -> None:
        self.rotate(end=T0 + 1000)
        for now, end in ((T0, T0 + 10), (T0 + 1000, T0 + 1100)):  # p0 signs until T0 + 1000, past the first one's end
            self.refused("trust_policy_invalid", self.rotate, "p1", "p2", epoch=2, end=end, at=now, detail="still open")
        self.observe(1, [signer("p0").id])  # a revoked key does not hold the seat up
        self.assertEqual(self.rotate("p1", "p2", epoch=2, end=T0 + 1100), 2)

    def test_one_rotated_witness_is_still_one_vote(self) -> None:
        self.rotate(role="witness", old="w0", new="w9", by=("w1", "w2"))
        self.refused("checkpoint_duplicate_witness", self.rotate, by=("w0", "w9"))
        self.refused("checkpoint_quorum", self.rotate, end=T0 + 200, by=("w0", "w1"), at=T0 + 101)  # w0 is retired
        self.assertEqual(self.rotate(end=T0 + 200, by=("w9", "w1")), 1)

    def late(self, handle, code: str, call, *args, detail: str = "", fail=()) -> list:
        """Refuse ``call`` after its BEGIN waited, past T0 + 100, for a real writer; return the statements it ran."""
        real, waiting, ran = handle._db, threading.Event(), []
        with closing(sqlite3.connect(self.path, isolation_level=None, check_same_thread=False)) as writer:
            def before(sql: str) -> None:
                ran.append(sql.split()[0])
                if sql == "BEGIN IMMEDIATE":
                    writer.execute(sql)
                    waiting.set()
                if ran[-len(fail):] == [*fail]:
                    raise sqlite3.OperationalError("disk I/O error")
            disk = mock.Mock(wraps=real, execute=lambda sql, *args: before(sql) or real.execute(sql, *args))
            type(disk).in_transaction = property(lambda _: real.in_transaction)
            self.clock.now = T0 + 50
            with mock.patch.object(handle, "_db", disk), ThreadPoolExecutor(1) as pool:
                done = pool.submit(self.refused, code, call, *args, detail=detail)
                self.assertTrue(waiting.wait(60))
                self.clock.now = T0 + 101
                writer.execute("COMMIT")
                done.result(60)
        return ran

    def stored(self) -> tuple:  # as another connection finds it: the retired flags, then everything else
        with closing(sqlite3.connect(self.path)) as db:
            return ([x for x, in db.execute("SELECT retired FROM rotations")], [db.execute(sql).fetchall() for sql in (
                "SELECT * FROM meta ORDER BY k", "SELECT * FROM revoked", "SELECT * FROM key_parts ORDER BY part",
                "SELECT role, epoch, outgoing, overlap_until, policy_digest, body FROM rotations")])

    def stays_over(self, label="p0", role="publisher") -> None:  # set back into the window, for a reopened handle
        self.assertEqual(self.stored()[0], [1])
        self.clock.now = T0 + 50
        self.reopen()
        self.refused("signer_key_revoked", self.manager.verify, role, b"x", signer(label).seal(role, b"x"),
                     detail="retired")

    def test_an_overlap_that_ends_while_a_use_waits_for_another_writer_stays_over(self) -> None:
        for code, detail, fail in (("signer_key_revoked", "retired", ()), ("revocation_not_durable", "", ["COMMIT"])):
            with self.subTest(code=code):
                self.setUp()
                self.rotate()
                self.late(self.manager, code, self.uses, "p0", detail=detail, fail=fail)
                self.stays_over()
                self.assertTrue(self.uses("p1"))

    def test_an_overlap_that_ends_while_a_refused_change_waits_stays_over_past_the_rollback(self) -> None:
        witness = dict(role="witness", old="w0", new="w9", by=("w1", "w2"))
        for handle, code, detail, call, first in (
                ("manager", "checkpoint_quorum", "1 of 2", lambda: self.rotate(epoch=2, end=T0 + 200), witness),
                ("log", "revocations_missing", "", lambda: self.log.check(signer("p1").key), {}),
                ("log", "revocations_not_fresh", "", lambda: self.observe(1, issued=T0 + 102), {}),
                ("ceremony", "signer_key_revoked", "new policy", lambda: self.execute(revoked=[signer("w1").id]), {})):
            with self.subTest(code=code, handle=handle):
                self.setUp()
                self.rotate(**first)
                flags, rest = self.stored()
                self.late(getattr(self, handle), code, call, detail=detail)
                self.assertEqual((flags, self.stored()), ([0], ([1], rest)))  # not p7, which the ceremony had claimed
                self.stays_over(*(("w0", "witness") if first else ()))

    def test_a_retirement_the_store_cannot_record_never_hides_the_refusal(self) -> None:
        for fail, end in ((("ROLLBACK", "UPDATE"), ["ROLLBACK", "UPDATE"]),  # the disk fails after the rollback
                          (("ROLLBACK",), ["SELECT", "ROLLBACK"])):  # still in the transaction: nothing is written
            with self.subTest(fail=fail):
                self.setUp()
                self.rotate()
                ran = self.late(self.log, "revocations_missing", self.log.check, signer("p1").key, fail=fail)
                self.assertEqual((ran[-2:], self.stored()[0], self.log._db.in_transaction), (end, [0], len(fail) == 1))
                if len(fail) == 1:  # the next use fails closed, and lets go of the store
                    self.refused("revocation_not_durable", self.log.check, signer("p1").key)
                self.refused("revocations_missing", self.log.check, signer("p1").key)  # and then it is recorded
                self.stays_over()
        self.manager.close()
        self.refused("revocation_not_durable", self.uses, "p1")  # a closed store has no transaction to ask about

    def test_a_hybrid_role_needs_both_signatures_and_never_goes_back_to_classical(self) -> None:
        old = signer("h0")
        pair, half = ht.HybridKey(bytes.fromhex(old.public), old.ml.public), sha256(old.ml.public).hexdigest()
        self.assertEqual(old.key.ids, (pair.key_id, signing.key_id(old.public), "mldsa65:" + half))
        self.assertEqual(replace(POLICY, publishers=(pair,)), HYBRID.active)
        self.start(HYBRID)
        self.refused("hybrid_key_invalid", self.rotate, "h0", "p1", detail="classical")
        body = self.statement("h0", "h1")
        seal, cosigned = old.seal("rotation-continuity", body), sealed("rotation-cosign", body, "w0", "w1")
        head, _, pq = seal.rpartition("/")
        self.refused("hybrid_envelope_invalid", self.manager.rotate, body, head, cosigned)
        self.refused("checkpoint_signature_invalid", self.manager.rotate, body, f"{head}/{pq[::-1]}", cosigned)
        with mock.patch.dict(sys.modules, {ht.__name__: None}):  # as in the wheel, which leaves that module out
            self.assertEqual(self.manager.rotate(body, seal, cosigned), 1)
            self.assertTrue(self.uses("h1"))
            self.refused("hybrid_key_invalid", kl.signing_message, "recovery", object(), b"")
        self.recover(*keys("h1"))  # a key rotated in is held, so a recovery can keep it

    def test_no_single_revoker_decides(self) -> None:
        for quorum, revokers in ((1, keys("r0")), (1, keys("r0", "r1")), (2, keys("r0", "r1", "r2", "r3"))):
            self.refused("trust_policy_invalid", kl.QuorumRevocationPolicy, "recursion.test", revokers, quorum, 60)
        self.refused("trust_policy_invalid", replace, POLICY, publishers=keys("r0"), detail="reused")
        for code, *by in (("checkpoint_quorum", "r0"), ("checkpoint_duplicate_witness", "r0", "r0"),
                          ("checkpoint_unknown_witness", "r0", "w0")):
            self.refused(code, self.observe, 1, by=by)
        body = POLICY.revocation_list(1, T0, ())
        self.refused("revocations_signature_invalid", self.log.observe, body, sealed("recovery", body, "r0", "r1"))
        self.refused("revocations_missing", self.log.check, signer("p0").key)
        self.assertEqual(self.observe(1), 1)

    def test_a_revoked_revoker_no_longer_counts(self) -> None:
        gone, use = signer("r2"), ("revoker", b"x", signer("r2").seal("revoker", b"x"))
        self.assertEqual(self.manager.verify(*use), gone.id)
        self.observe(1, [gone.long_id])
        self.refused("signer_key_revoked", self.manager.verify, *use)  # one store, so at once there too
        self.assertEqual([attempt(self.log.check, x) for x in (gone.key, gone.id)], ["signer_key_revoked"] * 2)
        self.refused("checkpoint_quorum", self.observe, 2, [gone.long_id], by=("r0", "r2"))
        self.assertEqual(self.observe(2, [gone.long_id], by=("r0", "r1", "r2")), 2)

    def test_the_list_never_goes_back_across_a_restart(self) -> None:
        bad, worse = "artifact:" + "a" * 64, "mldsa65:" + "b" * 64
        self.observe(3, [bad])
        self.reopen()
        self.assertEqual(self.log.state, (POLICY, 3, frozenset({bad})))
        self.assertEqual(self.observe(3, [bad]), 3)  # the same bytes again
        for code, epoch, revoked, issued in (
                ("revocations_equivocation", 3, [bad, worse], T0), ("revocations_rollback", 2, [bad], T0),
                ("revocations_rollback", 4, [bad], T0 - 1), ("revocations_shrank", 4, [worse], T0),
                ("revocations_not_fresh", 4, [bad], T0 + 1)):
            self.refused(code, self.observe, epoch, revoked, issued=issued)
        self.assertEqual(self.log.check(signer("p0").key), 3)
        self.refused("revocations_not_fresh", self.log.check, signer("p0").key, at=T0 + 3601)
        self.refused("signer_key_revoked", self.log.check, bad)  # a stale list still revokes
        self.refused("revocations_not_fresh", self.observe, 4, [bad, worse])
        self.assertEqual(self.observe(4, [bad, worse], issued=T0 + 3600), 4)

    def test_concurrent_lists_for_one_epoch_leave_one_winner(self) -> None:
        logs, listed = (self.log, self.open(kl.QuorumRevocationLog)), [[f"artifact:{i:064x}"] for i in range(12)]
        signed = [(body, sealed("revocations", body, "r0", "r1")) for body in
                  (POLICY.revocation_list(1, T0, items) for items in listed)]
        codes = together(12, lambda i: logs[i % 2].observe(*signed[i]))
        self.assertEqual(sorted(map(str, codes)), ["1"] + ["revocations_equivocation"] * 11)
        self.assertEqual(self.log.state[2], frozenset(listed[codes.index(1)]))

    def test_only_the_recovery_keys_can_revoke_one_of_them(self) -> None:
        for made, label in ((RECOVERY, "x0"), (HYBRID, "y0")):
            self.start(made)
            for item in {signer(label).long_id, *signer(label).key.ids}:
                self.refused("revocations_invalid", self.observe, 1, [item], detail="recovery key")
            self.refused("revocations_invalid", self.observe, kl.MAX_INT, detail="epoch")  # no epoch comes after it
            *online, gone = (key.key_id for key in made.recovery_keys)
            self.ceremony._db.executemany("INSERT INTO revoked VALUES (?, 0, 0)", [(x,) for x in (*online, gone)])
            self.recover(*keys("h7"), revoked=[gone])  # rows an online list wrote do not count, until revoked offline
            self.reopen(self.policy)
            self.assertEqual(self.observe(2, [*online, gone]), 2)  # the online list goes on, and undoes no offline row
            self.refused("checkpoint_quorum", self.recover, *keys("h8"), by=(label, label[0] + "2"))
            self.recover(*keys("h8"))

    def test_no_half_of_a_rotated_out_revoked_or_dropped_key_comes_back(self) -> None:
        (new, spare), gone, reused = keys("h2", "h4"), dict(revoked=[signer("h0").id]), "trust_policy_invalid"
        for old, whole, leave, fields in (
                (signer("p0").key, "hybrid_key_invalid", lambda: self.rotate("p0", "h1"), {}),
                (signer("h0").key, reused, lambda: self.rotate("h0", "h1"), {}),
                (signer("h0").key, "signer_key_revoked", lambda: self.observe(1, **gone), {}),  # the pair's id only
                (signer("h0").key, "signer_key_revoked", lambda: None, gone),  # by the bundle that brings a half back
                (signer("h0").key, "signer_key_revoked", lambda: self.recover(spare, **gone), {}),
                (signer("h0").key, reused, lambda: self.recover(spare), {})):  # dropped by a recovery, never revoked
            self.start(HYBRID if old.mldsa65 else RECOVERY)
            leave()
            for ed, pq in ((old, new), (new, old))[:2 if old.mldsa65 else 1]:  # each half beside a new one
                self.refused(reused, self.recover, kl.LifecycleKey(ed.ed25519, pq.mldsa65), detail="reused", **fields)
            self.refused(whole, self.recover, old, **fields)
            self.recover()  # the role is left empty; it became hybrid by the rotation at the latest, and stays so
            for publishers in (keys("p1"), keys("p1", "h2")):
                self.refused("hybrid_key_invalid", self.recover, *publishers)
            self.recover(new)

    def test_recovery_keys_hold_no_other_role(self) -> None:
        for role in ("p0", "w0", "r0", "a0"):
            self.refused("trust_policy_invalid", kl.RecoveryPolicy, POLICY, keys("x0", "x1", role), 2, detail="reused")
        self.refused("trust_policy_invalid", kl.RecoveryPolicy, POLICY, keys("x0", "x1", "x2"), 1)
        self.refused("hybrid_key_invalid", kl.RecoveryPolicy, HYBRID.active, keys("x0", "x1"), 2)
        for field in ("publishers", "witnesses", "revokers"):
            self.refused("trust_policy_invalid", self.execute, replace(NEXT, **{field: keys("x2", "w8")}))
        self.assertEqual(self.ceremony.state, (POLICY, 0, frozenset()))

    def test_a_recovery_survives_a_restart_and_never_rolls_back(self) -> None:
        self.assertEqual(self.execute(), (2, 1))
        for call in (lambda: self.log.state, lambda: self.uses("p7")):
            self.refused("trust_policy_invalid", call, detail="active policy")  # handles of the old policy stop
        self.ceremony = self.open(kl.CompromiseRecoveryCeremony, RECOVERY)  # the host's first configuration
        self.assertEqual(self.ceremony.state, (NEXT, 1, frozenset({signer("p0").id})))
        self.refused("revocations_rollback", self.execute)  # the same bundle again
        self.refused("trust_policy_invalid", self.open, kl.KeyRotationManager)
        self.reopen(NEXT)
        self.assertTrue(self.uses("p7"))
        self.refused("revocations_shrank", self.observe, 2)
        self.refused("signer_key_revoked", self.recover, *keys("p0"))

    def test_every_wrong_bundle_changes_nothing(self) -> None:
        for code, change in (
                ("checkpoint_quorum", dict(by=["x0"])), ("checkpoint_duplicate_witness", dict(by=["x0", "x0"])),
                ("checkpoint_unknown_witness", dict(by=("x0", "r0"))), ("revocations_rollback", dict(epoch=2)),
                ("revocations_rollback", dict(policy=replace(NEXT, policy_epoch=3))),
                ("revocations_not_fresh", dict(issued=T0 + 1)), ("trust_policy_invalid", dict(prior=NEXT)),
                ("trust_policy_invalid", dict(revoked=[])), ("signer_key_revoked", dict(revoked=[signer("p7").id]))):
            self.refused(code, self.execute, **change)
        with mock.patch.object(self.ceremony, "_set", side_effect=sqlite3.OperationalError("disk I/O error")):
            self.refused("revocation_not_durable", self.execute)
        self.assertEqual(self.ceremony.state, (POLICY, 0, frozenset()))
        self.assertEqual(together(6, lambda _: self.execute()).count((2, 1)), 1)

    def check_mode(self, path: str) -> None:  # os.name alone may be simulated, over a POSIX kernel's real modes
        real_windows = os.name == "nt" and hasattr(sys, "getwindowsversion")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o666 if real_windows else 0o600)

    def test_the_store_file_is_made_private_on_every_platform(self) -> None:
        flags, host_path = os.O_WRONLY | os.O_CREAT | os.O_EXCL, type(kl.Path())
        for name in (os.name, "nt"):  # as this host, then as the simulated-Windows run has it
            folder = temp_dir(self)
            path = os.path.join(folder, "keys.db")
            with (self.subTest(made_as=name), mock.patch.object(os, "name", name),
                  mock.patch.object(kl, "Path", host_path), mock.patch.object(kl.os, "open", wraps=os.open) as opened):
                kl.create_lifecycle_store(path, POLICY)
                self.check_mode(path)
                (made, *how), options = opened.call_args_list[0]  # its mode is given as it is made, not set later
                synced = [mock.call(folder, os.O_RDONLY | os.O_DIRECTORY)] if hasattr(os, "O_DIRECTORY") else []
                self.assertEqual((os.path.dirname(made), how, options, opened.call_args_list[1:]),
                                 (folder, [flags, 0o600], {}, synced))

    def test_only_a_real_windows_host_may_report_the_wider_mode(self) -> None:
        for name, version, right, wrong in (("posix", [], 0o600, 0o666), ("nt", [], 0o600, 0o666),
                                            ("nt", ["getwindowsversion"], 0o666, 0o600)):
            with (self.subTest(name=name, version=version), mock.patch.object(os, "name", name),
                  mock.patch.dict(globals(), sys=mock.Mock(spec=version)), mock.patch.object(os, "stat") as stat):
                stat.return_value.st_mode = 0o100000 | right
                self.check_mode("keys.db")
                stat.return_value.st_mode = 0o100000 | wrong
                self.assertRaises(AssertionError, self.check_mode, "keys.db")

    def test_the_store_is_made_once_and_checked_on_open(self) -> None:
        self.refused("revocation_store_invalid", kl.create_lifecycle_store, self.path, RECOVERY)
        for pragma, value in (("journal_mode", "wal"), ("synchronous", 2)):
            self.assertEqual(self.ceremony._db.execute(f"PRAGMA {pragma}").fetchone(), (value,))
        self.check_mode(self.path)
        other = kl.RecoveryPolicy(POLICY, keys("x0", "x1", "x3"), 2)
        newer = kl.RecoveryPolicy(NEXT, RECOVERY.recovery_keys, 2)  # a store restored from before the recovery
        self.refused("trust_policy_invalid", self.open, kl.CompromiseRecoveryCeremony, other, detail="recovery keys")
        self.refused("revocations_rollback", self.open, kl.CompromiseRecoveryCeremony, newer)
        with mock.patch.object(kl.stores, "_is_reparse", return_value=True):
            self.refused("revocation_store_invalid", self.open, kl.CompromiseRecoveryCeremony, RECOVERY)
        for name in ("issued", "epoch", "policy", "clock"):  # damaged, in the reverse of the order they are read in
            self.ceremony._set(**{name: "\u00e9"})
            self.refused("revocation_store_invalid", self.execute, detail=name)
        self.path += ".absent"
        self.refused("revocation_store_missing", self.open, kl.CompromiseRecoveryCeremony, RECOVERY)
        self.assertFalse(os.path.exists(self.path))

    def test_a_store_is_made_whole_at_a_trusted_path_or_not_at_all(self) -> None:
        folder, make, bad = temp_dir(self), kl.create_lifecycle_store, "revocation_store_invalid"
        path, link = os.path.join(folder, "keys.db"), os.path.join(temp_dir(self), "link")
        odd = [path + ".", path + ":s"] if os.name == "nt" else [os.symlink(folder, link) or os.path.join(link, "k.db")]
        with mock.patch.object(kl.os, "open", side_effect=AssertionError("a file was made")):
            for wrong in (None, b"keys.db", kl.Path(path), "", "keys.db", *odd):
                self.refused(bad, make, wrong, POLICY)
            self.refused("revocation_store_missing", make, os.path.join(folder, "none", "keys.db"), POLICY)
            with mock.patch.object(kl.stores, "_is_reparse", return_value=True):
                self.refused(bad, make, path, POLICY)
        with mock.patch.object(kl, "_TABLES", kl._TABLES + "not sql;"):
            self.refused(bad, make, path, POLICY)
        self.assertEqual(os.listdir(folder), [])
        self.assertEqual(sorted(map(str, together(4, lambda i: make(path, POLICY)))), ["None"] + [bad] * 3)
        self.assertEqual(os.listdir(folder), ["keys.db"])

    def make_watched(self, name: str, number: int = 0) -> None:
        """Make a store over an os of kl's own, every call checked; a host that opens no folder lends devnull's fd."""
        folder, fds, real, lent = temp_dir(self), [], hasattr(os, "O_DIRECTORY"), (os.devnull, os.O_RDONLY)
        path, flag, call = os.path.join(folder, "keys.db"), getattr(os, "O_DIRECTORY", 0x10000), mock.call
        act = dict(open=lambda *how: fds.append(os.open(*(how if real or how[0] != folder else lent))) or fds[-1],
                   fsync=OSError(number, "no sync") if number else os.fsync if real else os.fstat,
                   link=os.link, unlink=os.unlink, close=os.close)
        log = mock.Mock(**{f"{key}.side_effect": act[key] for key in act})
        host = types.SimpleNamespace(**dict(vars(os), name=name, O_DIRECTORY=flag, **{k: getattr(log, k) for k in act}))
        if name == "nt":
            del host.O_DIRECTORY
        with mock.patch.object(kl, "os", host), self.assertRaisesRegex(OSError, "no sync") if number else nullcontext():
            kl.create_lifecycle_store(path, POLICY)
        made, fd = log.open.call_args_list[0].args[0], fds[-1]
        self.assertEqual((os.listdir(folder), log.mock_calls), (["keys.db"], [
            call.open(made, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), call.close(fds[0]),
            call.link(made, path, follow_symlinks=False), *(call.unlink(made + end) for end in kl._FILES),
            *([call.open(folder, os.O_RDONLY | flag), call.fsync(fd), call.close(fd)] if name == "posix" else [])]))
        kl.KeyRotationManager(POLICY, clock=self.clock, db_path=path).close()  # whole, a failed sync or not
        self.refused("revocation_store_invalid", kl.create_lifecycle_store, path, POLICY, detail="the path is taken")

    def test_the_folder_is_synced_after_the_link_and_the_removal_where_the_host_can_open_it(self) -> None:
        for name in ("posix", "nt"):
            self.make_watched(name)

    def test_a_folder_sync_that_fails_is_raised_and_leaves_the_whole_store(self) -> None:
        for number in (errno.EIO, errno.EBADF, errno.EINVAL):
            self.make_watched("posix", number)


class AnchorTests(LifecycleCase):
    refused = StoreTests.refused

    def setUp(self) -> None:
        self.clock, self.path = Clock(T0), os.path.join(temp_dir(self), "ledger.db")
        self.old, self.new = signer("a0"), signer("a1")
        create_ledger(self.path, self.old.public)
        self.auth = self.ledger(self.old)

    def ledger(self, anchor: signer) -> Authority:
        made = Authority(anchor.public, self.path, self.clock)
        self.addCleanup(made.close)
        return made

    def charge(self, by: signer, amount: int, key: str, auth=None, guard=None) -> int:
        return (auth or self.auth).charge(profile(by, total=100, max_effect=100), **CALL, scope=scope_of(),
                                          amount_minor=amount, idempotency_key=key, commit_guard=guard)["spent_minor"]

    def signed(self, change: str, by: signer, incoming: signer, *window) -> tuple:
        generation = self.auth.anchor_generation + (change != "enroll")
        raw = anchor_statement(change, generation, self.old.id, incoming.public, *window)
        return by.sign(raw), incoming.sign(raw)

    def rotate(self, start=T0, end=T0 + 100, **kwargs) -> int:
        return self.auth.rotate_anchor(self.new.public, *self.signed("rotate", self.old, self.new, start, end),
                                       not_before=start, overlap_until=end, **kwargs)

    def enroll(self, label="x0") -> None:
        self.auth.enroll_recovery_anchor(signer(label).public, *self.signed("enroll", self.old, signer(label)))

    def revoke(self, by="x0", named="x0") -> int:
        return self.auth.emergency_revoke_anchor(signer(named).public, self.new.public,
                                                 *self.signed("revoke", signer(by), self.new))

    def late(self, leave=lambda *_: None) -> mock.MagicMock:  # a commit guard whose wait outlives the overlap
        return mock.MagicMock(__enter__=lambda _: setattr(self.clock, "now", T0 + 101), __exit__=leave)

    def recorded(self) -> tuple:  # how many overlap rows, profiles and charges another connection finds
        overlap = "meta WHERE k IN ('anchor_prev', 'anchor_prev_key', 'anchor_not_before', 'anchor_overlap_until')"
        with closing(sqlite3.connect(self.path)) as db:
            return tuple(n for t in (overlap, "profiles", "charges") for n, in db.execute(f"SELECT COUNT(*) FROM {t}"))

    def stays_over(self) -> None:  # the clock is set back into the window: for this handle and for a reopened one
        self.assertEqual(self.recorded(), (0, 0, 0))
        for spent, auth in enumerate((self.auth, self.ledger(self.new)), 1):
            self.refused("profile_signature_invalid", self.charge, self.old, 1, "old", auth=auth, at=T0 + 50)
            self.assertEqual(self.charge(self.new, 1, f"new{spent}", auth=auth), spent)

    def test_spend_survives_a_rotation_and_a_restart(self) -> None:
        self.assertEqual(self.charge(self.old, 60, "k1"), 60)
        self.assertEqual(self.rotate(), 1)
        self.refused("ledger_anchor_mismatch", self.ledger, self.old)
        self.auth = self.ledger(self.new)
        for by in (self.new, self.old):
            self.refused("budget_total_exceeded", self.charge, by, 41, "k2")
            self.refused("effect_replayed", self.charge, by, 1, "k1")
        self.assertEqual(self.charge(self.new, 40, "k3"), 100)

    def test_the_old_anchor_signs_until_the_last_second_even_from_the_cache(self) -> None:
        self.charge(self.old, 1, "k0")
        self.rotate()
        self.clock.now, other = T0 + 100, self.ledger(self.new)
        self.assertEqual(self.charge(self.old, 1, "k1"), 2)
        self.refused("profile_signature_invalid", self.charge, self.old, 1, "k2", guard=self.late())  # ended by then
        with mock.patch.object(self.auth, "_db", mock.Mock(**{"execute.side_effect": sqlite3.OperationalError("io")})):
            self.refused("profile_signature_invalid", self.charge, self.old, 1, "k3")  # over already, so no write
        self.refused("profile_signature_invalid", self.charge, self.old, 1, "k3", at=T0 + 50)  # and it stays over
        for auth in (other, self.ledger(self.new)):  # also for a handle that read the overlap before it was over
            self.refused("profile_signature_invalid", self.charge, self.old, 1, "k5", auth=auth)
        self.assertEqual(self.charge(self.new, 1, "k4"), 3)

    def test_an_overlap_that_ends_inside_the_commit_guard_stays_over_past_the_rollback(self) -> None:
        for error, end in ((Refused, mock.Mock(return_value=False)), (Refused, mock.Mock(return_value=True)),
                           (OSError, mock.Mock(side_effect=OSError("fence")))):  # True swallows the refusal
            with self.subTest(end=end):
                self.setUp()
                self.rotate()
                self.clock.now, seen = T0 + 50, []
                guard = self.late(lambda *_: seen.append(self.recorded()) or end())
                with self.assertRaises(error) as caught:
                    self.charge(self.old, 1, "k1", guard=guard)
                refusal = caught.exception.__context__ if error is OSError else caught.exception
                self.assertEqual((refusal.code, self.clock.now), ("profile_signature_invalid", T0 + 101))
                self.assertEqual(seen, [(4, 0, 0)])  # it is retired once the guard has let go
                self.stays_over()

    def test_an_overlap_that_ends_while_a_charge_waits_for_the_lock_stays_over(self) -> None:
        self.rotate()
        self.clock.now, lock, waiting = T0 + 50, self.auth._lock, threading.Event()
        gate = mock.MagicMock(__enter__=lambda _: waiting.set() or lock.acquire(), __exit__=lambda *_: lock.release())
        with mock.patch.object(self.auth, "_lock", gate), ThreadPoolExecutor(1) as pool:
            with lock:
                refused = pool.submit(attempt, self.charge, self.old, 1, "k1")
                self.assertTrue(waiting.wait(60))  # its signature has passed by now
                self.clock.now = T0 + 101
            self.assertEqual(refused.result(60), "profile_signature_invalid")
        self.stays_over()

    def test_a_retirement_the_ledger_cannot_record_is_held_and_tried_again(self) -> None:
        self.rotate()
        real, full = self.auth._db, mock.Mock(side_effect=sqlite3.OperationalError("disk I/O error"))
        disk = mock.Mock(execute=lambda sql, *args: (full if sql.startswith("DELETE") else real.execute)(sql, *args))
        type(disk).in_transaction = property(lambda _: real.in_transaction)
        with mock.patch.object(self.auth, "_db", disk):
            for tries, guard in enumerate((self.late(), None), 1):  # at the recheck, then before the lock
                self.refused("profile_signature_invalid", self.charge, self.old, 1, "k1", guard=guard, at=T0 + 50)
                self.assertEqual((full.call_count, self.recorded()), (tries, (4, 0, 0)))
        self.refused("profile_signature_invalid", self.charge, self.old, 1, "k1", at=T0 + 50)
        self.stays_over()

    def test_a_late_charge_ends_its_own_overlap_whatever_it_comes_to_and_no_newer_one(self) -> None:
        for amount, outcome, charges in ((40, 100, 2), (41, "budget_total_exceeded", 1)):
            self.setUp()
            self.charge(self.old, 60, "k1")
            self.rotate()
            self.assertEqual(attempt(self.charge, self.new, amount, "k2", guard=self.late()), outcome)
            self.assertEqual(self.recorded(), (0, 1, charges))
        self.setUp()
        self.rotate()
        late, self.auth, self.old, self.new = self.auth, self.ledger(self.new), self.new, signer("a2")
        guard = self.late(lambda *_: self.rotate(T0 + 101, T0 + 200) and None)  # by another handle, as the guard exits
        self.refused("profile_signature_invalid", self.charge, signer("a0"), 1, "k1", auth=late, guard=guard)
        self.assertEqual((self.recorded(), self.charge(self.old, 1, "k2")), ((4, 0, 0), 1))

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
        self.refused("trust_clock_invalid", self.rotate, T0 - 1, at=T0 - 1)
        self.new = signer("a0")  # a retired anchor never returns
        self.refused("signer_key_revoked", self.rotate, T0 + 101, T0 + 200, at=T0 + 101)
        sound, previous, clock = [*self.auth._db.execute("SELECT k, v FROM meta")], "anchor_prev_key", "anchor_clock"
        for row in ((previous, "zz"), (previous, self.old.public), (clock, "soon"), (clock, "-1")):  # damaged
            self.auth._db.executemany("REPLACE INTO meta VALUES (?, ?)", [*sound, row])
            self.refused("ledger_invalid", self.rotate)
            self.refused("ledger_invalid", self.ledger, self.old)

    def test_an_emergency_cuts_off_every_earlier_anchor_at_once(self) -> None:
        first, thief, safe = self.old, signer("thief"), signer("a5")
        self.refused("trust_policy_invalid", self.revoke, detail="enrolled")
        self.enroll()
        self.refused("trust_policy_invalid", self.enroll, "thief", detail="already")
        self.charge(first, 60, "k1")
        stale, self.new = self.ledger(first), thief
        self.rotate()  # the stolen anchor names the thief's key; both verify in the overlap
        self.refused("ledger_anchor_mismatch", self.charge, first, 1, "k2", auth=stale)
        self.old, self.new = thief, safe
        self.refused("trust_policy_invalid", self.revoke, "thief", "thief", detail="enrolled")
        self.refused("checkpoint_signature_invalid", self.revoke, "thief")
        full = mock.Mock(side_effect=sqlite3.OperationalError("full"))
        with mock.patch.object(self.auth, "_db", mock.Mock(wraps=self.auth._db, executemany=full)):
            self.refused("revocation_not_durable", self.revoke)
        self.refused("ledger_anchor_mismatch", self.charge, thief, 1, "k2")  # unrecorded, it still stops this handle
        self.auth = self.ledger(thief)
        self.assertEqual(self.revoke(), 2)
        self.auth = self.ledger(safe)
        for by in (first, thief):
            self.refused("profile_signature_invalid", self.charge, by, 1, "k3")
        self.refused("budget_total_exceeded", self.charge, safe, 41, "k4")
        self.assertEqual(self.charge(safe, 40, "k5"), 100)

    def test_charges_racing_a_rotation_keep_one_total(self) -> None:
        generation, *charged = together(9, lambda i: self.rotate() if i == 0 else sum(type(attempt(
            self.charge, (self.old, self.new)[i % 2], 1, f"{i}-{n}")) is int for n in range(20)))
        spent, = self.auth._db.execute("SELECT SUM(amount_minor) FROM charges").fetchone()
        self.assertEqual((generation, spent, spent <= 100), (1, sum(charged), True))
        self.assertGreaterEqual(sum(charged[1::2]), 20)  # the old anchor's charges passed before and after it

    def test_the_lazy_names_load_without_cryptography_or_the_modules_the_wheel_leaves_out(self) -> None:
        code = ("import sys; base = 'recursion_core.plugin_security.'\n"
                "for name in ('hybrid_trust', '_hybrid_trust_primitives', '_hybrid_trust_merkle', '_merkle_batch'):\n"
                "    sys.modules[base + name] = None\n"
                "import recursion_core.plugin_security as ps\n"
                "for name in ('KeyRotationManager QuorumRevocationLog CompromiseRecoveryCeremony RotationStatement'"
                " ' QuorumRevocationPolicy RecoveryPolicy create_lifecycle_store').split():\n"
                "    assert name in ps.__all__ and getattr(ps, name).__module__ == base + 'key_lifecycle', name\n"
                "policy = ps.QuorumRevocationPolicy('log', tuple(c * 64 + '/' + c * 3904 for c in '12'), 2, 60)\n"
                "assert ps.QuorumRevocationPolicy.decode(policy.encode()) == policy\n"
                "assert not [m for m in sys.modules if m.split('.')[0] == 'cryptography']\n")
        done = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=120,
                              env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}, check=False)
        self.assertEqual((done.returncode, done.stderr), (0, ""))
