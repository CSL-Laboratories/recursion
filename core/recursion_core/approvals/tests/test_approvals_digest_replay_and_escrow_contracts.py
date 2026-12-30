"""Contracts of an approval as an escrow: what is approved is exactly what is carried out, once, in time.

Three stores of authority are held to the same rules: the signed effect card with its replay ledger, the
approval record with its private binding, and a human sign-off in the principal registry. The expected
canonical digests are taken here from bytes written out by hand. Time is always passed in or moved by hand;
signatures are a keyed hash standing in for Ed25519, so no optional package is needed.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.approvals import effect_card as cards
from recursion_core.approvals import effects, model, principal_registry
from recursion_core.approvals import store as rows
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.control.tests.test_seams import FakeStore
from recursion_core.plugin_security import signing

THREADS = 8
JOIN_S = 60.0
START = 1_789_000_000.0
OWNER = {"kind": "owner", "id": "local"}
PHONE = {"kind": "device", "id": "phone-1"}
HUMAN, SECOND, AGENT = "human:reviewer", "human:second", "agent:writer"
NFC, NFD = "caf\u00e9", "cafe\u0301"
ENGINE = {"kind": "engine_tool", "engine": "local", "session_id": "ses-1", "run_id": "run-1",
          "tool": "file.write", "cwd": None, "input": {"path": NFC}}
PLUGIN = {"schema": "csl-effect/vNext", "kind": "order.place", "plugin_id": "sample.plug", "run_id": "run-1",
          "connection": "conn-1", "currency": "USD", "amount_minor": 100, "payload": {"note": "x"},
          "scope": {"account": "acct-1", "venue": "paper", "contract_family": "eq", "adapter": "sim",
                    "environment": "paper"}}


def outcome(fn, *args, **kwargs):
    """``"ok"``, or the typed code of the refusal; an untyped exception is reported by its type's name."""
    try:
        fn(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - an untyped escape must fail the comparison, not hide in it
        return getattr(exc, "code", None) or type(exc).__name__
    return "ok"


def with_input(value, **changes) -> dict:
    return dict(copy.deepcopy(ENGINE), input=value, **changes)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def key_of(name: str) -> bytes:
    return hashlib.sha256(name.encode("ascii")).digest()


def signer(name: str):
    return lambda message: hashlib.sha512(key_of(name) + message).digest()


def check_signature(key_hex: str, sig_hex: str, message: bytes) -> bool:
    return hashlib.sha512(bytes.fromhex(key_hex) + message).hexdigest() == sig_hex


def principal(name: str) -> dict:
    return {"principal_kind": name.split(":")[0], "principal_id": name, "key_alg": "ed25519",
            "pubkey_b64u": b64u(key_of(name))}


def pins(*names: str) -> dict:
    return {name: ("ed25519", b64u(key_of(name))) for name in names}


def approved_record() -> dict:
    record = model.new_request(approval_id="apr-1", source="engine_tool", effect=ENGINE, session_id="ses-1",
                               run_id="run-1", turn_id=None, requested_at="2026-12-11T00:00:00.000Z",
                               expires_at="2026-12-11T00:05:00.000Z")
    return dict(record, state="approved", answered_by=dict(OWNER), answer="approve",
                answered_at="2026-12-11T00:01:00.000Z")


def binding_for(record: dict) -> dict:
    return {"approval_id": record["approval_id"], "run_id": record["effect"]["run_id"],
            "engine": record["effect"]["engine"], "engine_request_id": "toolu_1", "bound_at": record["requested_at"]}


class ContractCase(unittest.TestCase):
    """No socket, no child process and no thread outlives any test here."""

    def setUp(self) -> None:
        before = set(threading.enumerate())
        self.addCleanup(lambda: self.assertEqual(set(threading.enumerate()) - before, set(), "leaked threads"))
        for owner, name in ((socket, "socket"), (subprocess, "Popen")):
            self.enterContext(mock.patch.object(owner, name, side_effect=AssertionError(name + " is not allowed")))
        self.root = Path(os.path.realpath(self.enterContext(tempfile.TemporaryDirectory(prefix="appr-escrow-"))))

    def race(self, work) -> list:
        """``outcome(work, i)`` of eight threads let go together by one barrier."""
        barrier, results = threading.Barrier(THREADS), [None] * THREADS

        def run(index: int) -> None:
            barrier.wait(JOIN_S)
            results[index] = outcome(work, index)

        threads = [threading.Thread(target=run, args=(i,), daemon=True) for i in range(THREADS)]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + JOIN_S
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        self.assertEqual([t for t in threads if t.is_alive()], [], "a racing thread never finished")
        return results


class DigestBindingTests(ContractCase):
    def test_engine_digest_is_of_the_hand_written_canonical_bytes(self) -> None:
        # U+1F600 is D83D DE00 in UTF-16, so it sorts before U+FB33 although its code point is higher.
        effect = with_input({"\ufb33": 1.0, "\U0001f600": -0.0, "a": "\u20ac\n", "n": [1.5, 1e-7, 0.5]})
        text = ('{"cwd":null,"engine":"local","input":{"a":"\u20ac\\n","n":[1.5,1e-7,0.5],"\U0001f600":0,'
                '"\ufb33":1},"kind":"engine_tool","run_id":"run-1","session_id":"ses-1","tool":"file.write"}')
        bound = effects.bind("engine_tool", effect)
        self.assertEqual(bound.canonical, text.encode("utf-8"))
        self.assertEqual((bound.digest, bound.digest_form), (sha(text), "rfc8785/v1"))

    def test_minus_zero_and_whole_floats_are_bound_as_what_is_dispatched(self) -> None:
        plain = effects.bind("engine_tool", with_input({"n": 0, "m": [7]}))
        for value in ({"n": -0.0, "m": [7.0]}, {"m": [7], "n": 0.0}):
            self.assertEqual(outcome(effects.bind, "engine_tool", with_input(value)), "ok")
            bound = effects.bind("engine_tool", with_input(value))
            self.assertEqual((bound.digest, bound.rendered), (plain.digest, plain.rendered))
            self.assertEqual([type(bound.effect["input"]["n"]), type(bound.effect["input"]["m"][0])], [int, int])
        for token in ("-0.0", "-0", "0e5", "0"):
            call = effects.read_call("file.write", '{"n":%s,"m":[7]}' % token, None)
            self.assertEqual(effects.bind("engine_tool", with_input(call["input"])).digest, plain.digest, token)

    def test_values_that_only_look_alike_never_share_a_digest(self) -> None:
        looks = [NFC, NFD, "CAF\u00c9", "\ufb01", "fi", "\u212b", "\u00c5", "A\u030a", "a", "a ", "a\u200b", "\u0430",
                 "1", 1, True, 1.5, None, "null", [], {}, "", [1, 2], [2, 1], [[1], 2], {"a": None}, 0, False]
        as_value = [effects.bind("engine_tool", with_input({"v": look})).digest for look in looks]
        self.assertEqual(len(set(as_value)), len(looks))
        texts = [look for look in looks if type(look) is str]
        as_key = [effects.bind("engine_tool", with_input({look: 1})).digest for look in texts]
        self.assertEqual(len(set(as_key)), len(texts))
        both = effects.bind("engine_tool", with_input({NFC: 1, NFD: 2}))
        self.assertEqual(both.effect["input"], {NFC: 1, NFD: 2})

    def test_an_added_or_missing_member_is_refused_and_an_added_input_key_is_bound(self) -> None:
        for source, effect in (("engine_tool", ENGINE), ("plugin_effect", PLUGIN)):
            self.assertEqual(outcome(effects.bind, source, dict(effect, approved=True)), "effect")
            for member in effect:
                short = {k: v for k, v in effect.items() if k != member}
                self.assertEqual(outcome(effects.bind, source, short), "effect", member)
        wide = dict(PLUGIN, scope=dict(PLUGIN["scope"], region="any"))
        self.assertEqual(outcome(effects.bind, "plugin_effect", wide), "effect")
        two = effects.bind("engine_tool", with_input({"path": NFC, "force": None}))
        self.assertNotEqual(two.digest, effects.bind("engine_tool", ENGINE).digest)
        self.assertIn({"text": '"force": null', "trust": "untrusted"}, two.rendered)

    def test_every_member_of_a_plugin_effect_is_bound_and_values_with_two_forms_are_refused(self) -> None:
        changed = {"kind": "order.cancel", "plugin_id": "sample.plug2", "run_id": "run-2", "connection": "conn-2",
                   "currency": "EUR", "amount_minor": 101, "payload": {"note": "y"}}
        variants = [PLUGIN] + [dict(PLUGIN, **{name: value}) for name, value in changed.items()]
        variants += [dict(PLUGIN, scope=dict(PLUGIN["scope"], **{name: "other"})) for name in PLUGIN["scope"]]
        bound = [effects.bind("plugin_effect", item) for item in variants]
        self.assertEqual(len({item.digest for item in bound}), 13)
        self.assertEqual({item.digest_form for item in bound}, {"csl-cj/v0"})
        for value in (-0.0, 1.0, 0.5, NFC, NFD):  # this form takes no float and no text beyond ASCII at all
            self.assertEqual(outcome(effects.bind, "plugin_effect", dict(PLUGIN, payload={"n": value})),
                             "noncanonical_value")

    def test_a_record_altered_after_its_approval_is_never_carried_out(self) -> None:
        record = approved_record()
        kept = binding_for(record)
        tampers = {
            "effect": lambda r: r["effect"]["input"].update(path=NFD),
            "minus zero": lambda r: r["effect"]["input"].update(path=-0.0),
            "lines": lambda r: r["rendered"][-1].update(text='"path": "other"'),
            "trust": lambda r: r["rendered"][-1].update(trust="trusted"),
            "digest": lambda r: r.update(digest="0" * 64),
            "envelope": lambda r: r.update(session_id="ses-2"),
        }
        for name, tamper in tampers.items():
            changed = copy.deepcopy(record)
            tamper(changed)
            self.assertEqual(outcome(model.consume, changed, kept, 1, changed["digest"], kept), "record_invalid", name)
        self.assertEqual(outcome(model.consume, record, kept, 1, record["digest"], kept), "ok")


class SignedCardTests(ContractCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(mock.patch.object(signing, "verify", side_effect=check_signature))
        self.ledger = self.root / "replay.json"
        self.card = self.verified()

    def unsigned(self, **effect) -> dict:
        body = dict(action="file.write", target={"kind": "file", "ref": "notes.txt"}, reversible=True,
                    params={"path": NFC, "count": 1}, call_digest=cards.bound_call_digest("engine_tool", ENGINE))
        return dict(schema=cards.CARD_SCHEMA, canon="rfc8785/v1", card_id="1", issued_at_ms=42,
                    proposer=principal(AGENT), effect=dict(body, **effect),
                    gate={"kind": "filesystem", "risk": "medium"}, plan_assumptions=[],
                    prose={"policy": "collapsed", "line_count": 0, "digest": "sha256:" + sha("[]")},
                    binding={"session_id": "17", "branch_id": "23", "epoch_id": "1", "fork_nonce": "f0" * 16,
                             "verdict_binding_digest": "sha256:" + "a1" * 32})

    def verified(self, **effect):
        return cards.verify(cards.sign_card(self.unsigned(**effect), signer(AGENT)), trusted_proposers=pins(AGENT))

    def approval(self, card=None, *, who=HUMAN, **fields) -> bytes:
        options = dict(nonce="a" * 32, issued_at_ms=1000, ttl_ms=500)
        return cards.sign_approval(card or self.card, signer(who), approver=principal(who), **dict(options, **fields))

    def redeem(self, raw: bytes, *, card=None, now_ms=1000, ledger=None):
        return cards.verify_approval(raw, card or self.card, trusted_approvers=pins(HUMAN, SECOND),
                                     replay_ledger=ledger or self.ledger, now_ms=now_ms)

    def spent(self) -> list:
        return sorted(json.loads(self.ledger.read_bytes())["consumed"]) if self.ledger.exists() else []

    def test_a_card_is_of_one_call_one_spelling_and_one_signer(self) -> None:
        raw = cards.sign_card(self.unsigned(), signer(AGENT))
        call, other = ("sha256:" + effects.bind("engine_tool", with_input({"path": p})).digest for p in (NFC, NFD))

        def check(text, **options):
            return outcome(cards.verify, text, **dict(dict(trusted_proposers=pins(AGENT)), **options))

        self.assertEqual(check(raw, expected_call_digest=call), "ok")
        self.assertEqual(check(raw, expected_call_digest=other), "E_CARD_CALL_MISMATCH")
        count, path = b'"count":1', NFC.encode("utf-8")
        for spelling in (b'"count":1.0', b'"count":1e0', b'"count":-0.0'):
            self.assertEqual(check(raw.replace(count, spelling)), "E_CARD_SCHEMA_VIOLATION", spelling)
        self.assertEqual(check(raw.replace(count, b'"count":1,"\\u0063ount":1')), "E_CARD_DUP_KEY")
        self.assertEqual(check(raw.replace(path, NFD.encode("utf-8"))), "E_CARD_CALL_MISMATCH")
        self.assertEqual(check(raw.replace(count, count + b',"force":true')), "E_CARD_CALL_MISMATCH")
        self.assertEqual(check(raw.replace(b"notes.txt", b"other.txt")), "E_CARD_HASH_MISMATCH")
        self.assertEqual(check(raw.replace(b'"ref"', b'"by":"x","ref"')), "E_CARD_SCHEMA_VIOLATION")
        self.assertEqual(check(cards.sign_card(self.unsigned(), signer("agent:other"))), "E_CARD_BAD_SIGNATURE")
        self.assertEqual(check(raw, trusted_proposers=pins("agent:other")), "E_CARD_UNKNOWN_PROPOSER")

    def test_every_field_of_a_decision_is_signed_and_the_field_set_is_closed(self) -> None:
        signed = json.loads(self.approval(decision="deny"))
        changes = dict(decision="approve", nonce="b" * 32, issued_at_ms=999, ttl_ms=501, dwell_ms=1,
                       reread_passed=True, hem05_state="REREAD")
        for name, value in changes.items():
            self.assertEqual(outcome(self.redeem, cards.jcs_bytes(dict(signed, **{name: value}))),
                             "E_CARD_BAD_SIGNATURE", name)
        self.assertEqual(outcome(self.redeem, cards.jcs_bytes(dict(signed, note="x"))), "E_CARD_SCHEMA_VIOLATION")
        for name in signed:
            short = {k: v for k, v in signed.items() if k != name}
            self.assertEqual(outcome(self.redeem, cards.jcs_bytes(short)), "E_CARD_SCHEMA_VIOLATION", name)
        body = {k: v for k, v in signed.items() if k != "sig_b64u"}
        wrong_domain = b64u(signer(HUMAN)(b"csl.effect-card.v1\x00" + cards.jcs_bytes(body)))
        self.assertEqual(outcome(self.redeem, cards.jcs_bytes(dict(body, sig_b64u=wrong_domain))),
                         "E_CARD_BAD_SIGNATURE")
        self.assertEqual(self.spent(), [])
        self.assertEqual(self.redeem(cards.jcs_bytes(signed)).decision, "deny")

    def test_a_decision_for_one_card_or_by_an_unpinned_human_opens_no_other(self) -> None:
        other = self.verified(target={"kind": "file", "ref": "other.txt"})
        self.assertEqual(outcome(self.redeem, self.approval(other)), "E_CARD_HASH_MISMATCH")
        self.assertEqual(outcome(self.redeem, self.approval(who="human:third")), "E_CARD_UNKNOWN_APPROVER")
        self.assertEqual(outcome(self.redeem, self.approval(who=AGENT)), "E_CARD_AGENT_APPROVER")
        proposer_key = dict(principal(AGENT), principal_kind="human", principal_id=HUMAN)
        raw = cards.sign_approval(self.card, signer(AGENT), approver=proposer_key, nonce="a" * 32, issued_at_ms=1000)
        self.assertEqual(outcome(self.redeem, raw), "E_CARD_AGENT_APPROVER")
        unverified = cards.verify(self.card.canonical, verify_signatures=False)
        self.assertEqual(outcome(self.redeem, self.approval(), card=unverified), "E_CARD_BAD_SIGNATURE")
        self.assertEqual(self.spent(), [])

    def test_a_decision_out_of_its_time_is_refused_and_leaves_its_nonce_unspent(self) -> None:
        raw = self.approval()
        for now in (999, 1501, 10**12):
            self.assertEqual(outcome(self.redeem, raw, now_ms=now), "E_CARD_EXPIRED", now)
        self.assertEqual(self.spent(), [])
        self.assertEqual(outcome(self.redeem, raw, now_ms=1500), "ok")
        self.assertEqual(outcome(self.redeem, raw, now_ms=1500), "E_CARD_APPROVAL_REPLAY")
        for ttl in (0, 86_400_001, True):
            self.assertEqual(outcome(self.redeem, self.approval(nonce="c" * 32, ttl_ms=ttl)),
                             "E_CARD_SCHEMA_VIOLATION", ttl)

    def test_the_spent_key_is_the_unambiguous_triple_and_outlives_the_gate(self) -> None:
        digest = self.card.card_digest
        self.redeem(self.approval())
        keys = ["sha256:" + sha('["%s","%s","%s"]' % (digest, HUMAN, "a" * 32))]
        self.assertEqual(self.spent(), keys)
        self.assertEqual(outcome(self.redeem, self.approval(who=SECOND)), "ok")
        keys.append("sha256:" + sha('["%s","%s","%s"]' % (digest, SECOND, "a" * 32)))
        self.assertEqual(self.spent(), sorted(keys))
        # Freshly signed with other times: still the same nonce of the same person on the same card.
        again = self.approval(issued_at_ms=5000, ttl_ms=9000)
        self.assertEqual(outcome(self.redeem, again, now_ms=6000), "E_CARD_APPROVAL_REPLAY")
        for parts in (("a", "bc", "d"), ("ab", "c", "d"), ("a", "b", "cd")):
            twice = [outcome(cards.ApprovalReplayGate(self.root / "parts.json").consume, *parts) for _ in range(2)]
            self.assertEqual(twice, ["ok", "E_CARD_APPROVAL_REPLAY"])

    def test_a_refused_precondition_or_a_damaged_ledger_spends_nothing_and_opens_nothing(self) -> None:
        self.assertEqual(outcome(self.redeem, self.approval(hem05_state="COOLDOWN")), "E_HEM05_COOLDOWN")
        self.assertEqual(self.spent(), [])
        self.assertEqual(outcome(self.redeem, self.approval(decision="deny", hem05_state="COOLDOWN")), "ok")
        good = "sha256:" + "0" * 64
        for damage in ({"consumed": {good: False}}, {"consumed": {good: 1}}, {"consumed": {good + "\n": True}},
                       {"consumed": [good]}, {"consumed": {}, "more": 1}, []):
            data = json.dumps(damage).encode("ascii")
            self.ledger.write_bytes(data)
            self.assertEqual(outcome(self.redeem, self.approval(nonce="d" * 32)), "E_DIO_CHAIN_BREAK", damage)
            self.assertEqual(self.ledger.read_bytes(), data)

    def test_eight_threads_redeem_one_decision_once_through_separate_gates(self) -> None:
        raw = self.approval()
        gates = [cards.ApprovalReplayGate(self.ledger) for _ in range(THREADS)]
        publish = cards.publish_ledger

        def slowly(*args, **kwargs):
            time.sleep(0.05)  # between the check and the write: a second thread let in here would also win
            return publish(*args, **kwargs)

        # Without the lock file, as where there is none to take: the gates of one path still share one lock.
        with mock.patch.object(cards, "_ledger_file_lock", lambda path, latch: contextlib.nullcontext()), \
                mock.patch.object(cards, "publish_ledger", slowly):
            results = self.race(lambda index: self.redeem(raw, ledger=gates[index]))
        self.assertEqual(sorted(results), ["E_CARD_APPROVAL_REPLAY"] * (THREADS - 1) + ["ok"])
        self.assertEqual(len(self.spent()), 1)

    def test_eight_threads_with_their_own_nonces_all_redeem_and_none_is_lost(self) -> None:
        raws = [self.approval(nonce="%032x" % index) for index in range(THREADS)]
        gate = cards.ApprovalReplayGate(self.ledger)
        self.assertEqual(self.race(lambda index: self.redeem(raws[index], ledger=gate)), ["ok"] * THREADS)
        self.assertEqual(len(self.spent()), THREADS)
        for raw in raws:
            self.assertEqual(outcome(self.redeem, raw), "E_CARD_APPROVAL_REPLAY")


class EscrowTests(ContractCase):
    def setUp(self) -> None:
        super().setUp()
        self.store = FakeStore()
        self.addCleanup(self.store.close)
        self.now = START
        numbers = iter(range(1, 100))
        self.queue = ApprovalQueue(clock=lambda: self.now, mint=lambda: "apr-%d" % next(numbers),
                                   deadlines={"engine_tool": 60, "plugin_effect": 60})
        self.queue.attach(self.store)

    def ask(self, effect=ENGINE, request_id: str = "toolu_1") -> str:
        if effect["kind"] == "engine_tool":
            return self.queue.ask(effect, {"engine_request_id": request_id})
        return self.queue.request("plugin_effect", effect, run_id=effect["run_id"])

    def held(self, approval_id: str) -> dict:
        with self.store.transaction() as tx:
            return rows.load(tx, approval_id)

    def open(self, approval_id: str, who=OWNER, surface: str = "cli") -> str:
        with self.store.transaction() as tx:
            return self.queue.open_in(tx, who, {"approval_id": approval_id, "surface": surface})["code"]

    def answer(self, approval_id: str, answer: str = "approve", who=OWNER, surface: str = "cli", **changes) -> str:
        record = self.held(approval_id)
        params = dict({"approval_id": approval_id, "surface": surface, "expected_revision": record["revision"],
                       "digest": record["digest"], "answer": answer}, **changes)
        with self.store.transaction() as tx:
            reply = self.queue.answer_in(tx, who, params, lambda told: None)
        return reply["detail"] if reply["code"] == "conflict" else reply["code"]

    def approved(self, effect=ENGINE, request_id: str = "toolu_1") -> tuple:
        approval_id = self.ask(effect, request_id)
        self.assertEqual((self.open(approval_id), self.answer(approval_id)), ("ok", "ok"))
        with self.store.transaction() as tx:
            return approval_id, rows.load(tx, approval_id)["digest"], rows.binding_of(tx, approval_id)

    def events(self, approval_id: str) -> list:
        return [event["payload"]["state"] for event in self.store.events
                if event["type"] == "approval.answered" and event["payload"]["approval_id"] == approval_id]

    def test_only_who_saw_it_where_they_saw_it_may_answer(self) -> None:
        approval_id = self.ask()
        self.assertEqual(self.answer(approval_id), "prompt_not_shown")
        self.assertEqual(self.open(approval_id, PHONE, "phone"), "ok")
        for who, surface in ((OWNER, "phone"), (PHONE, "cli"), (dict(PHONE, id="phone-2"), "phone"),
                             (dict(PHONE, kind="owner"), "phone")):
            self.assertEqual(self.answer(approval_id, who=who, surface=surface), "prompt_not_shown")
        for who in (dict(PHONE, kind="agent"), dict(PHONE, scope="approve"), {"kind": "device"}, None):
            self.assertEqual(self.answer(approval_id, who=who, surface="phone"), "scope_refused")
            self.assertEqual(self.open(approval_id, who, "phone"), "scope_refused")
        self.assertEqual(self.answer(approval_id, who=PHONE, surface="phone", digest="0" * 64), "digest_mismatch")
        self.assertEqual(self.answer(approval_id, who=PHONE, surface="phone", expected_revision=2), "stale_revision")
        self.assertEqual((self.held(approval_id)["state"], self.events(approval_id)), ("pending", []))
        self.assertEqual(self.answer(approval_id, who=PHONE, surface="phone"), "ok")
        self.assertEqual(self.held(approval_id)["answered_by"], PHONE)

    def test_the_private_binding_must_match_whole_and_is_not_shared_by_twins(self) -> None:
        first, digest, binding = self.approved()
        twin, twin_digest, twin_binding = self.approved(request_id="toolu_2")
        self.assertEqual(digest, twin_digest)
        wrong = [dict(binding, **{name: "x1"}) for name in (*binding, "extra")]
        for candidate in [twin_binding, None, {}, *wrong]:
            self.assertEqual(outcome(self.queue.consume, first, 1, digest, candidate), "binding_mismatch", candidate)
        for revision, named in ((2, digest), (1, "0" * 64), (True, digest), (1.0, digest), (1, None)):
            self.assertEqual(outcome(self.queue.consume, first, revision, named, binding), "approval_mismatch")
        self.assertEqual(outcome(self.queue.consume, "apr-99", 1, digest, binding), "approval_unknown")
        self.assertEqual(outcome(self.queue.consume, first, 1, digest, binding), "ok")
        self.assertEqual(outcome(self.queue.consume, first, 1, digest, binding), "already_consumed")
        self.assertEqual((self.held(first)["state"], self.held(twin)["state"]), ("consumed", "approved"))
        record = approved_record()
        for name, value in dict(approval_id="apr-2", run_id="run-2", engine="remote", bound_at="now", more=1).items():
            both = dict(binding_for(record), **{name: value})  # what is kept and what is shown agree, and are wrong
            self.assertEqual(outcome(model.consume, record, both, 1, record["digest"], both), "binding_mismatch", name)
        approval_id, digest, _ = self.approved(PLUGIN)
        self.assertEqual(outcome(self.queue.consume, approval_id, 1, digest, binding_for(record)), "binding_mismatch")
        self.assertEqual(outcome(self.queue.consume, approval_id, 1, digest, None), "ok")

    def test_changed_content_keeps_its_target_and_needs_a_new_look(self) -> None:
        record = self.held(self.ask())
        opening = {"approval_id": record["approval_id"], "surface": "cli"}
        record, _ = model.open_prompt(record, OWNER, opening, record["requested_at"])
        for name, value in (("engine", "remote"), ("session_id", "ses-2"), ("run_id", "run-2")):
            self.assertEqual(outcome(model.change, record, with_input({}, **{name: value})), "target", name)
        self.assertEqual(outcome(model.change, record), "nothing_to_change")
        changed = model.change(record, with_input({"path": NFD}))
        self.assertEqual(changed["digest"], effects.bind("engine_tool", with_input({"path": NFD})).digest)
        params = dict(opening, expected_revision=2, digest=changed["digest"], answer="approve")
        same, reply = model.answer_prompt(changed, OWNER, params, record["requested_at"])
        self.assertEqual((reply["code"], same["state"]), ("prompt_not_shown", "pending"))
        seen, _ = model.open_prompt(changed, OWNER, opening, record["requested_at"])
        done, reply = model.answer_prompt(seen, OWNER, params, record["requested_at"])
        self.assertEqual((reply["code"], done["state"]), ("ok", "approved"))
        self.assertEqual(outcome(model.change, done, ENGINE), "resolved")

    def test_the_deadline_itself_is_too_late_to_answer(self) -> None:
        early, late = self.ask(), self.ask(request_id="toolu_2")
        self.assertEqual((self.open(early), self.open(late)), ("ok", "ok"))
        self.now = START + 59.5
        self.assertEqual(self.answer(early), "ok")
        self.now = START + 60
        self.assertEqual(self.answer(late), "already_resolved")
        record = self.held(late)
        self.assertEqual([record[name] for name in ("state", "answer", "answered_by", "answered_at")],
                         ["expired", None, None, None])
        self.assertEqual((self.events(early), self.events(late)), (["approved"], ["expired"]))

    def test_an_approval_unused_at_its_deadline_expires_once_and_stays_expired(self) -> None:
        used, digest, binding = self.approved()
        unused, _, other = self.approved(request_id="toolu_2")
        self.now = START + 59.5
        self.assertEqual(outcome(self.queue.consume, used, 1, digest, binding), "ok")
        self.now = START + 60
        self.assertEqual(outcome(self.queue.consume, unused, 1, digest, other), "approval_expired")
        self.now = START  # a clock set back revives nothing
        self.assertEqual(outcome(self.queue.consume, unused, 1, digest, other), "not_approved")
        self.assertEqual(outcome(self.queue.consume, used, 1, digest, binding), "already_consumed")
        self.assertEqual((self.events(used), self.events(unused)), (["approved"], ["approved", "expired"]))

    def test_a_veto_is_final_for_its_exact_intent_and_no_other(self) -> None:
        intent, lookalike = (dict(PLUGIN, payload={"note": note}) for note in ("x", "x "))
        taken, digest, _ = self.approved(intent)
        waiting, refused = self.ask(intent), self.ask(intent)
        self.assertEqual((self.open(waiting), self.open(refused)), ("ok", "ok"))
        self.assertEqual(self.answer(refused, "deny"), "ok")
        self.assertEqual(self.answer(waiting), "approval_vetoed")
        self.assertEqual(outcome(self.queue.consume, taken, 1, digest, None), "approval_vetoed")
        self.assertEqual((self.held(waiting)["state"], self.held(taken)["state"]), ("pending", "approved"))
        other, other_digest, _ = self.approved(lookalike)
        self.assertEqual(outcome(self.queue.consume, other, 1, other_digest, None), "ok")

    def test_eight_threads_carry_an_approved_effect_out_once(self) -> None:
        approval_id, digest, binding = self.approved()
        results = self.race(lambda index: self.queue.consume(approval_id, 1, digest, dict(binding)))
        self.assertEqual(sorted(results), ["already_consumed"] * (THREADS - 1) + ["ok"])
        self.assertEqual((self.held(approval_id)["state"], self.events(approval_id)), ("consumed", ["approved"]))

    def test_eight_threads_answering_leave_one_answer_and_one_event(self) -> None:
        approval_id, people = self.ask(), [dict(PHONE, id="phone-%d" % index) for index in range(THREADS)]
        self.assertEqual({self.open(approval_id, who, "phone") for who in people}, {"ok"})
        replies = [None] * THREADS

        def reply(index: int) -> None:
            replies[index] = self.answer(approval_id, ("approve", "deny")[index % 2], people[index], "phone")

        self.assertEqual(self.race(reply), ["ok"] * THREADS)
        self.assertEqual(sorted(replies), ["already_resolved"] * (THREADS - 1) + ["ok"])
        winner, record = replies.index("ok"), self.held(approval_id)
        self.assertEqual((record["answered_by"], record["answer"]), (people[winner], ("approve", "deny")[winner % 2]))
        self.assertEqual(self.events(approval_id), [("approved", "denied")[winner % 2]])


class SignOffTests(ContractCase):
    CARD, OTHER = "sha256:" + "c" * 64, "sha256:" + "d" * 64

    def registry(self) -> principal_registry.PrincipalRegistry:
        registry = principal_registry.PrincipalRegistry(replay_path=self.root / "signoffs.json")
        for name in (HUMAN, SECOND):
            registry.register_human(name, principal(name)["pubkey_b64u"], key_id_override="key-" + name)
        return registry

    def sign_off(self, registry, *, who=HUMAN, card=CARD, now_ms=1000, before_commit=None, signed=()):
        """Present one sign-off; ``signed`` is where what was signed differs from what is presented."""
        shown = dict(principal_id=who, card_digest=card, decision="approve", nonce="n-1")
        message = registry.signoff_message(**{**shown, "issued_at_ms": 1000, "ttl_ms": 500, **dict(signed)})
        return registry.verify_human_signoff(
            sig_b64u=b64u(signer(who)(message)), user_presence_attested=True, issued_at_ms=1000, ttl_ms=500,
            now_ms=now_ms, verifier=check_signature, before_commit=before_commit, **shown)

    def test_a_sign_off_is_of_its_fields_in_its_time_and_once_across_a_restart(self) -> None:
        registry, refused = self.registry(), "E_CARD_AGENT_APPROVER"
        for signed in (dict(card_digest=self.OTHER), dict(decision="deny"), dict(nonce="n-2"),
                       dict(principal_id=SECOND), dict(ttl_ms=501), dict(issued_at_ms=1001),
                       dict(user_presence_attested=False), dict(params_digest=self.OTHER)):
            self.assertEqual(outcome(self.sign_off, registry, signed=signed), refused, signed)
        self.assertEqual(outcome(self.sign_off, registry, now_ms=1501), refused)
        self.assertEqual(outcome(self.sign_off, registry, now_ms=1500), "ok")
        for again in (registry, self.registry()):
            self.assertEqual(outcome(self.sign_off, again, now_ms=1500), refused)
        self.assertEqual(outcome(self.sign_off, registry, who=SECOND, now_ms=1500), "ok")
        self.assertEqual(outcome(self.sign_off, registry, card=self.OTHER, now_ms=1500), "ok")

    def test_eight_threads_sign_off_once_and_run_the_effect_once(self) -> None:
        registry, ran = self.registry(), []
        results = self.race(lambda index: self.sign_off(registry, before_commit=lambda: ran.append(index)))
        self.assertEqual(sorted(results), ["E_CARD_AGENT_APPROVER"] * (THREADS - 1) + ["ok"])
        self.assertEqual(ran, [results.index("ok")])


if __name__ == "__main__":
    unittest.main()
