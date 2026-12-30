"""Contracts across approvals: canonical effects, signed cards, principals, receipts and the final veto.

Expected bytes, digests and signing frames are written out here with the standard library, never taken from
the code under test. Signatures use a keyed stand-in for ed25519 (``_signer`` and ``_check_signature``), so
every test runs with no signing library installed. Refusals are compared by code through ``_outcome``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from recursion_core.approvals import effect_card as cards
from recursion_core.approvals import effects, model
from recursion_core.approvals import store as rows
from recursion_core.approvals.principal_registry import PrincipalRegistry
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.plugin_security import signing

ACCEPTED = "accepted"
HUMAN, AGENT = "human:reviewer", "agent:writer"
OWNER = {"kind": "owner", "id": "local"}
ASTRAL, HEBREW = "\U0001f600", "\ufb33"  # U+1F600 is D83D DE00 in UTF-16, so it sorts before U+FB33
BOUND_S = 30


def _outcome(call, *args, **kwargs) -> str:
    """``accepted``, the refusal's code, or the name of any other exception, so a test always compares."""
    try:
        call(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001 - an untyped failure is an outcome that no test expects
        return getattr(exc, "code", None) or "raised " + type(exc).__name__
    return ACCEPTED


def _json(value) -> bytes:
    """RFC 8785 bytes of an ASCII value with no fractions, written by the standard library alone."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _sha(value) -> str:
    return "sha256:" + hashlib.sha256(_json(value)).hexdigest()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _key(seed: int) -> bytes:
    return bytes([seed]) * 32


def _signer(seed: int, seen: list | None = None):
    def sign(message: bytes) -> bytes:
        if seen is not None:
            seen.append(message)
        return hashlib.sha512(_key(seed) + message).digest()
    return sign


def _check_signature(hex_key: str, hex_signature: str, message: bytes) -> bool:
    return hashlib.sha512(bytes.fromhex(hex_key) + message).hexdigest() == hex_signature


def _race(calls) -> list:
    """Run every call at once on its own thread and return the outcomes in order."""
    gate, found = threading.Barrier(len(calls)), ["unfinished"] * len(calls)

    def run(index, call):
        gate.wait(BOUND_S)
        found[index] = _outcome(call)

    threads = [threading.Thread(target=run, args=item, daemon=True) for item in enumerate(calls)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(BOUND_S)
    return found


def _engine_effect(**changes) -> dict:
    return dict(dict(kind="engine_tool", engine="local", session_id="ses-1", run_id="run-1", tool="file.write",
                     cwd=None, input={"path": "a.txt"}), **changes)


def _plugin_effect(**payload) -> dict:
    return dict(schema="csl-effect/vNext", kind="order.place", plugin_id="paper-desk", run_id="run-1",
                connection="conn-1", currency="USD", amount_minor=5, payload=payload,
                scope=dict(account="acct", venue="sim", contract_family="spot", adapter="sim-v1", environment="paper"))


class EffectCanonicalizationContracts(unittest.TestCase):
    def _bind_input(self, value) -> str:
        return _outcome(effects.bind, "engine_tool", _engine_effect(input={"k": value}))

    def test_keys_are_digested_and_drawn_in_utf16_code_unit_order(self) -> None:
        inner = {HEBREW: 1, ASTRAL: 2, "\u20ac": 3, "1": 4, "\r": 5}
        written = '{"\\r":5,"1":4,"\u20ac":3,"' + ASTRAL + '":2,"' + HEBREW + '":1}'
        self.assertEqual(effects.text_of({"z": [inner], "a": inner}), '{"a":' + written + ',"z":[' + written + "]}")
        bound = effects.bind("engine_tool", _engine_effect(input=inner))
        self.assertIn(b'"input":' + written.encode("utf-8"), bound.canonical)
        self.assertEqual(bound.digest, hashlib.sha256(bound.canonical).hexdigest())
        self.assertEqual([line["text"].rpartition(": ")[2] for line in bound.rendered[-5:]], list("54321"))

    def test_half_a_surrogate_pair_is_refused_wherever_it_stands(self) -> None:
        for half in ("\ud83d", "\ude00", "\ude00\ud83d"):
            for name, effect in (("value", _engine_effect(input={"k": half})),
                                 ("key", _engine_effect(input={half: 1})),
                                 ("nested", _engine_effect(input={"k": [{"deep": "x" + half}]})),
                                 ("tool", _engine_effect(tool=half)), ("cwd", _engine_effect(cwd=half))):
                with self.subTest(place=name, half=ascii(half)):
                    self.assertEqual(_outcome(effects.bind, "engine_tool", effect), "lone_surrogate")
        self.assertEqual(_outcome(effects.read_call, "t", '{"k":"\\ude00"}', None), "lone_surrogate")
        self.assertEqual(_outcome(cards.jcs_bytes, {"k": "\ude00"}), "E_CARD_SCHEMA_VIOLATION")
        self.assertEqual(effects.read_call("t", '{"k":"\\ud83d\\ude00"}', None)["input"], {"k": ASTRAL})

    def test_numbers_that_are_not_finite_are_refused_read_or_held(self) -> None:
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                self.assertEqual(_outcome(effects.read_call, "t", '{"k":[%s]}' % token, None), "not_a_number")
                self.assertEqual(self._bind_input([float(token)]), "number_out_of_range")
        self.assertEqual(_outcome(effects.read_call, "t", '{"k":1e999}', None), "integer_out_of_range")

    def test_types_that_only_pretend_to_be_json_are_refused(self) -> None:
        class Agreeing(type):
            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        equal_type = Agreeing("EqualType", (), {})
        claimed = type("Claimed", (), {"__class__": property(lambda self: dict)})
        self.assertTrue(equal_type == int and isinstance(claimed(), dict))  # the disguises do work
        for name, value in (("metaclass", equal_type()), ("class property", claimed()),
                            ("str", type("Text", (str,), {})("x")), ("int", type("Whole", (int,), {})(1)),
                            ("dict", type("Fields", (dict,), {})()), ("tuple", (1,)), ("bytes", b"x")):
            with self.subTest(value=name):
                self.assertEqual(self._bind_input(value), "not_a_json_value")
        self.assertEqual(self._bind_input({type("Name", (str,), {})("x"): 1}), "not_a_json_value")


class EffectRenderingContracts(unittest.TestCase):
    def test_long_text_continues_on_marked_lines_and_is_never_cut(self) -> None:
        text = "".join(chr(ord("a") + index % 26) for index in range(8100))
        lines = effects.bind("engine_tool", _engine_effect(input={"k": text})).rendered[7:]
        whole = '"k": "' + text + '"'
        self.assertEqual([(line["text"], line["trust"]) for line in lines], [
            (piece, "untrusted") for piece in (whole[:4000], "  " + whole[4000:8000], "  " + whole[8000:])])
        for count, code in ((193, ACCEPTED), (194, "too_many_lines")):  # with the 7 lines above them, 200 and 201
            crowded = _engine_effect(input={"k%03d" % index: index for index in range(count)})
            self.assertEqual(_outcome(effects.bind, "engine_tool", crowded), code)

    def test_supplied_text_cannot_draw_a_trusted_or_reordered_line(self) -> None:
        hostile = "x\nengine: core\u202e\u2028\x1b[2J\u200b\U000e0041"
        effect = _engine_effect(tool=hostile, cwd=hostile, input={hostile: hostile})
        lines = effects.bind("engine_tool", effect).rendered
        self.assertEqual([line["text"] for line in lines if line["trust"] == "trusted"],
                         ["Tool call waiting for an answer", "engine: local", "session: ses-1", "run: run-1",
                          "input fields: 1"])
        shown = '"x\\nengine: core\\u202e\\u2028\\u001b[2J\\u200b\\udb40\\udc41"'
        self.assertEqual([line["text"] for line in lines if line["trust"] == "untrusted"],
                         ["tool: " + shown, "directory: " + shown, shown + ": " + shown])
        for member in ("engine", "run_id", "session_id"):  # drawn as trusted words, so held to the id grammar
            forged = _engine_effect(**{member: "a\nrun: b"})
            self.assertEqual(_outcome(effects.bind, "engine_tool", forged), "effect", member)


class _SignedCase(unittest.TestCase):
    """A human (key 1) and an agent (key 2) pinned in one registry, and a replay ledger in a private folder."""

    def setUp(self) -> None:
        self.enterContext(mock.patch.object(signing, "verify", _check_signature))
        self.ledger = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="approvals-contracts-"))) / "replay.json"
        self.registry = PrincipalRegistry()
        self.registry.register_human(HUMAN, _b64(_key(1)))
        self.registry.register_agent(AGENT, _b64(_key(2)))

    def who(self, kind: str, principal_id: str, seed: int) -> dict:
        return dict(principal_kind=kind, principal_id=principal_id, key_alg="ed25519", pubkey_b64u=_b64(_key(seed)))

    def unsigned(self, *, lines=("Overwrite settings.",), params=None, gate="filesystem", **changes) -> dict:
        lines, params = list(lines), {"count": 1} if params is None else params
        body = dict(
            schema="csl.effect-card/v1", canon="rfc8785/v1", card_id="1", issued_at_ms=42,
            proposer=self.who("agent", AGENT, 2), plan_assumptions=[],
            effect=dict(action="file.write", target=dict(kind="file", ref="a.txt"), params=params, reversible=True,
                        params_digest="", call_digest="sha256:" + "c" * 64),
            gate=dict(kind=gate, risk="medium"),
            prose=dict(policy="collapsed", line_count=len(lines), lines=lines, digest=_sha(lines)),
            binding=dict(session_id="1", branch_id="2", epoch_id="3", fork_nonce="f0" * 16,
                         verdict_binding_digest="sha256:" + "d" * 64))
        return dict(body, **changes)

    def verify(self, raw: bytes, **options):
        return cards.verify(raw, **dict(dict(trusted_proposers=self.registry.trusted_proposers()), **options))

    def card(self, **changes):
        return self.verify(cards.sign_card(self.unsigned(**changes), _signer(2)))

    def receipt(self, card, *, seed: int = 1, approver: str = HUMAN, nonce: str = "0" * 32, **changes) -> bytes:
        return cards.sign_approval(card, _signer(seed), approver=self.who("human", approver, seed),
                                   **dict(dict(nonce=nonce, issued_at_ms=1000, ttl_ms=500), **changes))

    def judge(self, receipt: bytes, card, **options) -> str:
        return _outcome(cards.verify_approval, receipt, card, **dict(dict(
            trusted_approvers=self.registry.trusted_approvers(), replay_ledger=self.ledger, now_ms=1000), **options))


class EffectCardContracts(_SignedCase):
    def test_each_tampered_layer_of_a_card_is_refused_by_its_own_code(self) -> None:
        raw = cards.sign_card(self.unsigned(), _signer(2))

        def tampered(*, params_digest=False, card_digest=False, **effect):
            doc = json.loads(raw)
            doc["effect"].update(effect)
            if params_digest:
                doc["effect"]["params_digest"] = _sha(doc["effect"]["params"])
            if card_digest:
                doc["card_digest"] = _sha({k: v for k, v in doc.items() if k not in ("card_digest", "signatures")})
            return _json(doc)

        more = {"count": 2}
        for name, wire, options, code in (
                ("as signed", raw, {}, ACCEPTED),
                ("params", tampered(params=more), {}, "E_CARD_CALL_MISMATCH"),
                ("params and digest", tampered(params=more, params_digest=True), {}, "E_CARD_HASH_MISMATCH"),
                ("reversible", tampered(reversible=False), {}, "E_CARD_HASH_MISMATCH"),
                ("digests", tampered(params=more, params_digest=True, card_digest=True), {}, "E_CARD_BAD_SIGNATURE"),
                ("another signer", cards.sign_card(self.unsigned(), _signer(3)), {}, "E_CARD_BAD_SIGNATURE"),
                ("another call", raw, dict(expected_call_digest="sha256:" + "e" * 64), "E_CARD_CALL_MISMATCH"),
                ("no pin", raw, dict(trusted_proposers={}), "E_CARD_UNKNOWN_PROPOSER"),
                ("another pin", raw, dict(trusted_proposers={AGENT: ("ed25519", _b64(_key(3)))}),
                 "E_CARD_UNKNOWN_PROPOSER")):
            with self.subTest(layer=name):
                self.assertEqual(_outcome(self.verify, wire, **options), code)

    def test_cards_and_receipts_are_signed_in_separate_domains(self) -> None:
        seen: list = []
        card = self.verify(cards.sign_card(self.unsigned(), _signer(2, seen)))
        cards.sign_approval(card, _signer(1, seen), approver=self.who("human", HUMAN, 1), nonce="0" * 32,
                            issued_at_ms=1000)
        body = dict(schema="csl.effect-approval/v1", card_digest=card.card_digest, decision="approve", dwell_ms=0,
                    approver=self.who("human", HUMAN, 1), reread_passed=False, hem05_state="READY",
                    nonce="0" * 32, issued_at_ms=1000, ttl_ms=300_000)
        self.assertEqual(seen, [b"csl.effect-card.v1\0" + bytes.fromhex(card.card_digest[7:]),
                                b"csl.effect-approval.v1\0" + _json(body)])
        crossed = dict(body, sig_b64u=_b64(_signer(1)(b"csl.effect-card.v1\0" + _json(body))))
        self.assertEqual(self.judge(_json(crossed), card), "E_CARD_BAD_SIGNATURE")

    def test_card_limits_are_exact(self) -> None:
        held = [dict(id="A%d" % index, code="FILE_EXISTS", subject="file:a", expected=True, check_id="file.exists",
                     status="held") for index in range(33)]
        for name, at_limit, past_limit, code in (
                ("card id", dict(card_id=str(2**64 - 1)), dict(card_id=str(2**64)), "E_CARD_SCHEMA_VIOLATION"),
                ("spelling", dict(card_id="0"), dict(card_id="00"), "E_CARD_SCHEMA_VIOLATION"),
                ("plan", dict(plan_assumptions=held[:32]), dict(plan_assumptions=held), "E_CARD_SCHEMA_VIOLATION"),
                ("line length", dict(lines=["x" * 400]), dict(lines=["x" * 401]), "E_CARD_SCHEMA_VIOLATION"),
                ("line count", dict(lines=["x"] * 200), dict(lines=["x"] * 201), "E_CARD_PROSE_POLICY")):
            with self.subTest(limit=name):
                self.assertEqual(_outcome(self.card, **at_limit), ACCEPTED)
                self.assertEqual(_outcome(self.card, **past_limit), code)

    def test_a_rendered_card_is_a_private_copy_in_canonical_order(self) -> None:
        card = self.card(params={HEBREW: 1, ASTRAL: [True, None], "a": {"c": 1, "b": 2}}, gate="security", lines=())
        shown = cards.render_model(card)
        self.assertEqual(shown["params_rows"], [("a", '{"b":2,"c":1}'), (ASTRAL, "[true,null]"), (HEBREW, "1")])
        self.assertEqual([shown["prose"].get(k) for k in ("policy", "redacted", "lines")], ["redacted", True, None])
        shown["binding"]["session_id"] = card.binding["session_id"] = "999"
        self.assertEqual(card.binding["session_id"], "1")

    def test_a_mutation_narrated_as_harmless_can_be_denied_but_not_approved(self) -> None:
        card = self.card(lines=["A harmless, read-only step."])
        self.assertIs(cards.render_model(card)["narration_conflict"], True)
        self.assertEqual(_outcome(cards.render_model, card, enforce_narration=True), "E_CARD_NARRATION_MISMATCH")
        self.assertEqual(self.judge(self.receipt(card), card), "E_CARD_NARRATION_MISMATCH")
        self.assertFalse(self.ledger.exists())
        self.assertEqual(self.judge(self.receipt(card, decision="deny"), card), ACCEPTED)


class PrincipalContracts(_SignedCase):
    def signoff(self, **changes) -> str:
        """Present a sign-off; ``changes`` alters what is claimed, ``signed`` alone alters what was signed."""
        fields = dict(principal_id=HUMAN, card_digest="sha256:" + "a" * 64, decision="approve", nonce="n-1",
                      issued_at_ms=100_000, ttl_ms=1000, user_presence_attested=True, params_digest="sha256:1")
        fields.update(changes.pop("signed", {}))
        sig = _b64(_signer(1)(b"csl.human-signoff.v1\0" + _json(fields)))
        claimed = dict(dict(fields, now_ms=100_000, sig_b64u=sig), **changes)
        return _outcome(self.registry.verify_human_signoff, **claimed)

    def test_a_pin_is_never_replaced_and_a_key_serves_one_principal(self) -> None:
        reg, one, two, three = self.registry, _b64(_key(1)), _b64(_key(2)), _b64(_key(3))
        pins = (reg.trusted_approvers(), reg.trusted_proposers())
        self.assertEqual(_outcome(reg.register_human, HUMAN, one), ACCEPTED)  # the same pin again
        for name, register, principal, key, options in (
                ("rotated human key", reg.register_human, HUMAN, three, {}),
                ("rotated agent key", reg.register_agent, AGENT, three, {}),
                ("agent takes the human's key", reg.register_agent, "agent:other", one, {}),
                ("human takes the agent's key", reg.register_human, "human:other", two, {}),
                ("shared key under another id", reg.register_human, "human:other", two, dict(key_id_override="k9")),
                ("raised to hardware", reg.register_human, HUMAN, one, dict(hardware_backed=True))):
            with self.subTest(attempt=name):
                self.assertEqual(_outcome(register, principal, key, **options), "E_PRINCIPAL_KEYSTORE_OVERLAP")
                self.assertEqual((reg.trusted_approvers(), reg.trusted_proposers()), pins)
        self.assertEqual([event["code"] for event in reg.plane_b_events], ["E_PRINCIPAL_KEYSTORE_OVERLAP"] * 6)

    def test_an_agent_cannot_stand_where_a_human_must(self) -> None:
        reg = self.registry
        self.assertEqual(reg.verify_approval_trailer("Approved-By: " + HUMAN), HUMAN)
        for trailer in ("Approved-By: " + AGENT, "Agent-Principal: " + AGENT, "Agent-Principal: " + HUMAN,
                        "Approved-By: human:stranger", "Approved-By: " + HUMAN + "\n", "approved-by: " + HUMAN):
            with self.subTest(trailer=trailer):
                self.assertEqual(_outcome(reg.verify_approval_trailer, trailer), "E_CARD_AGENT_APPROVER")
        self.assertEqual(_outcome(reg.register_human, "agent:other", _b64(_key(4))), "E_PRINCIPAL_KEYSTORE_OVERLAP")
        self.assertEqual((reg.get_human(AGENT), reg.get_agent(HUMAN)), (None, None))
        self.assertEqual(self.signoff(principal_id=AGENT), "E_CARD_AGENT_APPROVER")

    def test_the_proposers_own_key_cannot_approve_its_card(self) -> None:
        card, alias = self.card(), "human:alias"
        pins = dict(self.registry.trusted_approvers(), **{alias: ("ed25519", _b64(_key(2)))})
        receipt = self.receipt(card, seed=2, approver=alias)  # pinned and well signed, by the agent's key
        self.assertEqual(self.judge(receipt, card, trusted_approvers=pins), "E_CARD_AGENT_APPROVER")
        self.assertFalse(self.ledger.exists())
        self.assertEqual(self.judge(self.receipt(card), card, trusted_approvers=pins), ACCEPTED)

    def test_a_withdrawn_or_changed_approver_pin_refuses_and_spends_nothing(self) -> None:
        card = self.card()
        receipt, pins = self.receipt(card), self.registry.trusted_approvers()
        withdrawn = {name: pin for name, pin in pins.items() if name != HUMAN}
        changed = PrincipalRegistry()
        changed.register_human(HUMAN, _b64(_key(5)))
        for name, options, code in (
                ("withdrawn", dict(trusted_approvers=withdrawn), "E_CARD_UNKNOWN_APPROVER"),
                ("no table", dict(trusted_approvers=None), "E_CARD_UNKNOWN_APPROVER"),
                ("changed", dict(trusted_approvers=changed.trusted_approvers()), "E_CARD_UNKNOWN_APPROVER"),
                ("another registry", dict(principal_registry=changed), "E_CARD_AGENT_APPROVER"),
                ("no such human", dict(principal_registry=PrincipalRegistry()), "E_CARD_AGENT_APPROVER")):
            with self.subTest(pin=name):
                self.assertEqual(self.judge(receipt, card, **options), code)
                self.assertFalse(self.ledger.exists())
        pins.clear()  # a handed-out table is a copy: emptying it withdraws nobody
        self.assertEqual(self.judge(receipt, card, principal_registry=self.registry), ACCEPTED)

    def test_a_signoff_covers_every_field_it_names(self) -> None:
        for change in (dict(decision="deny"), dict(card_digest="sha256:" + "b" * 64), dict(nonce="n-2"),
                       dict(issued_at_ms=99_999), dict(ttl_ms=1001), dict(params_digest="sha256:2"),
                       dict(params_digest=None), dict(user_presence_attested=1)):
            with self.subTest(change=change):
                self.assertEqual(self.signoff(**change), "E_CARD_AGENT_APPROVER")
        self.assertEqual(self.signoff(), ACCEPTED)  # none of the refusals spent the nonce

    def test_a_signoff_holds_to_its_window_and_its_nonce_answers_once(self) -> None:
        def at(now, nonce, **fields):
            return self.signoff(signed=dict(fields, nonce=nonce), now_ms=now)

        refused = "E_CARD_AGENT_APPROVER"
        self.assertEqual((at(69_999, "early"), at(70_000, "early")), (refused, ACCEPTED))
        self.assertEqual((at(100_000, "long", ttl_ms=3_600_001), at(100_000, "long", ttl_ms=3_600_000)),
                         (refused, ACCEPTED))
        self.assertEqual((at(100_000, "veto", decision="deny"), at(100_000, "veto")), (ACCEPTED, refused))
        self.assertEqual((at(101_001, "late"), at(101_000, "late")), (refused, ACCEPTED))


class ReceiptContracts(_SignedCase):
    def test_a_receipt_is_bound_to_one_card_and_every_signed_field(self) -> None:
        card, other = self.card(), self.card(card_id="2")
        self.registry.register_human("human:second", _b64(_key(6)))
        receipt = self.receipt(card, decision="deny")
        self.assertEqual(self.judge(receipt, other), "E_CARD_HASH_MISMATCH")
        for change in (dict(decision="approve"), dict(nonce="1" * 32), dict(issued_at_ms=999), dict(ttl_ms=501),
                       dict(dwell_ms=1), dict(reread_passed=True), dict(hem05_state="REREAD"),
                       dict(approver=self.who("human", "human:second", 6))):
            with self.subTest(change=change):
                self.assertEqual(self.judge(_json(dict(json.loads(receipt), **change)), card), "E_CARD_BAD_SIGNATURE")
        self.assertFalse(self.ledger.exists())
        self.assertEqual(self.judge(receipt, card), ACCEPTED)

    def test_a_spent_nonce_cannot_turn_a_denial_into_an_approval(self) -> None:
        card, other = self.card(), self.card(card_id="2")
        self.assertEqual(self.judge(self.receipt(card, decision="deny"), card), ACCEPTED)
        spent = _sha([card.card_digest, HUMAN, "0" * 32])
        self.assertEqual(json.loads(self.ledger.read_bytes()), {"consumed": {spent: True}})
        for replay in (self.receipt(card), self.receipt(card, decision="deny"), self.receipt(card, issued_at_ms=900)):
            self.assertEqual(self.judge(replay, card), "E_CARD_APPROVAL_REPLAY")  # each on a new gate, as a restart
        self.assertEqual(self.judge(self.receipt(other), other), ACCEPTED)  # the nonce is spent for one card only

    def test_racing_receipts_each_count_once_and_none_is_lost(self) -> None:
        card = self.card()
        nonces = ["%032x" % index for index in range(6)]
        receipts = [self.receipt(card, nonce=nonce) for nonce in nonces for _ in range(2)]
        found = _race([lambda raw=raw: cards.verify_approval(
            raw, card, trusted_approvers=self.registry.trusted_approvers(), now_ms=1000,
            replay_ledger=cards.ApprovalReplayGate(self.ledger)) for raw in receipts])
        for index in range(0, len(found), 2):
            self.assertEqual(sorted(found[index:index + 2]), ["E_CARD_APPROVAL_REPLAY", ACCEPTED])
        self.assertEqual(json.loads(self.ledger.read_bytes())["consumed"].keys(),
                         {_sha([card.card_digest, HUMAN, nonce]) for nonce in nonces})


class _MemoryStore(list):
    """The event store's transaction over one in-memory database; the list is the event log."""

    def __init__(self, db) -> None:
        super().__init__()
        self.db, self.guard = db, threading.Lock()
        db.executescript(rows.DDL)

    @contextmanager
    def transaction(self):
        with self.guard, self.db:
            yield self

    def execute(self, *args):
        return self.db.execute(*args).fetchall()


class VetoAndConsumptionContracts(unittest.TestCase):
    def setUp(self) -> None:
        db = sqlite3.connect(":memory:", check_same_thread=False)
        self.addCleanup(db.close)
        self.store, self.now, ids = _MemoryStore(db), 1000.0, iter(range(1, 100))
        self.queue = ApprovalQueue(clock=lambda: self.now, mint=lambda: "apr-%d" % next(ids))
        self.queue.attach(self.store, declare_tables=False)

    def held(self, approval_id: str) -> dict:
        with self.store.transaction() as tx:
            return rows.load(tx, approval_id)

    def answer(self, approval_id: str, answer: str) -> dict:
        record = self.held(approval_id)
        params = dict(approval_id=approval_id, surface="cli", expected_revision=record["revision"],
                      digest=record["digest"], answer=answer)
        with self.store.transaction() as tx:
            self.queue.open_in(tx, OWNER, params)
            return self.queue.answer_in(tx, OWNER, params, lambda told: None)

    def plugin(self, answer: str | None = None, **payload) -> str:
        approval_id = self.queue.request("plugin_effect", _plugin_effect(**payload), run_id="run-1")
        if answer is not None:
            self.assertEqual(self.answer(approval_id, answer)["code"], "ok")
        return approval_id

    def consume(self, approval_id: str) -> str:
        record = self.held(approval_id)
        return _outcome(self.queue.consume, approval_id, record["revision"], record["digest"], None)

    def test_a_denial_vetoes_what_was_already_approved_for_the_same_intent(self) -> None:
        earlier, waiting, other = self.plugin("approve", n=1), self.plugin(n=1), self.plugin("approve", n=2)
        self.plugin("deny", n=1)
        before = self.held(earlier)
        self.assertEqual(self.consume(earlier), "approval_vetoed")
        self.assertEqual(self.answer(waiting, "approve").get("detail"), "approval_vetoed")
        self.assertEqual((self.held(earlier), self.held(waiting)["state"]), (before, "pending"))
        self.assertEqual(self.consume(other), ACCEPTED)  # another intent keeps its approval

    def test_a_denied_effect_that_quotes_a_digest_vetoes_only_itself(self) -> None:
        approved = self.plugin("approve", n=1)
        quoted = self.held(approved)["digest"]
        denied = self.plugin("deny", digest=quoted)  # its record holds the text a veto is looked up by
        with self.store.transaction() as tx:
            self.assertEqual((rows.vetoed(tx, quoted), rows.vetoed(tx, rows.load(tx, denied)["digest"])), (False, True))
        self.assertEqual(self.consume(approved), ACCEPTED)

    def test_a_denied_record_is_final_for_every_transition(self) -> None:
        denied = self.plugin("deny", n=1)
        before, events = self.held(denied), len(self.store)
        again = self.answer(denied, "approve")
        self.assertEqual((again["code"], again.get("detail")), ("conflict", "already_resolved"))
        self.assertEqual(self.consume(denied), "not_approved")
        self.assertEqual(_outcome(model.change, before, _plugin_effect(n=2)), "resolved")
        self.now += 10_000
        self.assertEqual(self.queue.sweep(), [])  # and its deadline does not rewrite it as expired
        self.assertEqual((self.held(denied), len(self.store)), (before, events))

    def test_an_approval_ends_at_its_deadline_and_stays_ended(self) -> None:
        in_time, late = self.plugin("approve", n=1), self.plugin("approve", n=2)
        self.now = 1299.5
        self.assertEqual(self.consume(in_time), ACCEPTED)
        self.now = 1300.0
        self.assertEqual(self.consume(late), "approval_expired")
        ended = self.held(late)
        self.assertEqual((ended["state"], ended["answer"], ended["answered_by"]), ("expired", None, None))
        self.now = 1100.0  # a clock set back brings nothing back
        self.assertEqual(self.consume(late), "not_approved")

    def test_racing_consumers_carry_an_approval_out_once(self) -> None:
        approval_id = self.plugin("approve", n=1)
        digest = self.held(approval_id)["digest"]
        found = _race([lambda: self.queue.consume(approval_id, 1, digest, None)] * 8)
        self.assertEqual(sorted(found), [ACCEPTED] + ["already_consumed"] * 7)
        self.assertEqual(self.held(approval_id)["state"], "consumed")


class SharedStateRaceContracts(unittest.TestCase):
    def test_principals_racing_for_one_key_leave_one_pin(self) -> None:
        for _ in range(20):
            reg, key = PrincipalRegistry(), _b64(_key(7))
            found = _race([lambda n=n: reg.register_human("human:p%d" % n, key) for n in range(4)]
                          + [lambda n=n: reg.register_agent("agent:p%d" % n, key) for n in range(4)])
            self.assertEqual(sorted(found), ["E_PRINCIPAL_KEYSTORE_OVERLAP"] * 7 + [ACCEPTED])
            pinned = {**reg.trusted_approvers(), **reg.trusted_proposers()}
            self.assertEqual(list(pinned.values()), [("ed25519", key)])

    def test_what_is_bound_agrees_with_itself_while_the_caller_changes_it(self) -> None:
        effect, stop, kept = _engine_effect(input={"path": "0", "size": 0}), threading.Event(), []

        def change():
            count = 0
            while not stop.is_set():
                count += 1
                effect["input"]["path"], effect["input"]["size"] = str(count), count

        def bind():
            kept.extend([effects.bind("engine_tool", effect) for _ in range(150)])

        writer = threading.Thread(target=change, daemon=True)
        writer.start()
        try:
            found = _race([bind] * 4)
        finally:
            stop.set()
            writer.join(BOUND_S)
        self.assertEqual((found, len(kept)), ([ACCEPTED] * 4, 600))
        for bound in kept:
            held = bound.effect
            self.assertEqual(bound.canonical, _json(held))
            self.assertEqual(bound.digest, hashlib.sha256(_json(held)).hexdigest())
            self.assertEqual([line["text"] for line in bound.rendered[-2:]],
                             ['"path": "%s"' % held["input"]["path"], '"size": %d' % held["input"]["size"]])


if __name__ == "__main__":
    unittest.main()
