"""Effect card, human decision, rendering and HEM-05 contract vectors."""

import base64
import copy
import errno
import hashlib
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from functools import partial
from pathlib import Path
from unittest import mock

from recursion_core.approvals import effect_card as c
from recursion_core.approvals import effects
from recursion_core.plugin_host import shm_ring
from recursion_core.plugin_security import signing
from recursion_core.plugin_security.errors import Refused
from recursion_core.workspace import replay

ROOT = Path(__file__).resolve().parents[4]
SCHEMAS = ROOT / "schemas/control/v2"
PERSON = "human:reviewer"
PARAMS = {"mode": "overwrite", "text": "new", "count": 1}
TREE, SPEC = "a1" * 32, "b2" * 32
CALL = dict(kind="engine_tool", engine="local", session_id=None, run_id="run1",
            tool="file.write", cwd=None, input=PARAMS)
REAL_VERIFY = signing.verify


def enc(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def digest(value):
    return "sha256:" + hashlib.sha256(effects.text_of(value).encode()).hexdigest()


def principal(kind):
    return dict(principal_id=PERSON if kind == "human" else "agent:writer", principal_kind=kind,
                key_alg="ed25519", pubkey_b64u=enc(bytes([1 if kind == "human" else 2]) * 32))


def registry(who):
    return {who["principal_id"]: (who["key_alg"], who["pubkey_b64u"])}


def unsigned(lines=None):
    lines = ["Overwrite settings."] if lines is None else lines
    return dict(
        schema=c.CARD_SCHEMA, canon="rfc8785/v1", card_id=str(2**64 - 1), issued_at_ms=42,
        proposer=principal("agent"),
        effect=dict(action="file.write", target=dict(kind="file", ref="settings.json", oid=TREE),
                    params=PARAMS.copy(), params_digest=digest(PARAMS), reversible=True,
                    call_digest=c.bound_call_digest("engine_tool", CALL)),
        gate=dict(kind="filesystem", risk="medium"),
        prose=dict(policy="collapsed", line_count=len(lines), lines=lines, digest=digest(lines)),
        plan_assumptions=[dict(id="A1", code="FILE_EXISTS", subject="file:settings.json", expected=True,
                               check_id="file.exists", status="held")],
        binding=dict(session_id="17", branch_id="23", epoch_id="1", fork_nonce="f0" * 16,
                     verdict_binding_digest=replay.compute_verdict_binding_digest(TREE, SPEC, 1)),
    )


# A deterministic signature double keeps framing and refusal tests live on stdlib-only hosts.
def sign_test_message(message):
    return hashlib.sha512(message).digest()


def verify_test_message(key, signature, message):
    return signature == sign_test_message(message).hex()


class EffectTests(unittest.TestCase):
    def setUp(self):
        self.verifier = self.enterContext(mock.patch.object(signing, "verify", side_effect=verify_test_message))
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ledger = self.root / "approvals.json"
        self.verify = partial(c.verify, trusted_proposers=registry(principal("agent")))
        self.verify_approval = partial(c.verify_approval, trusted_approvers=registry(principal("human")),
                                       replay_ledger=self.ledger)
        self.raw = c.sign_card(unsigned(), sign_test_message)
        self.card = self.verify(self.raw)

    def refuses(self, code, fn, *args, **kwargs):
        with self.assertRaises(c.EffectCardError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def approval(self, **options):
        options.setdefault("approver", principal("human"))
        return c.sign_approval(self.card, sign_test_message, **options)

    def test_missing_and_invalid_trust_registries_fail_before_verification(self):
        self.verifier.reset_mock()
        self.refuses("E_CARD_UNKNOWN_PROPOSER", c.verify, self.raw)
        approval = self.approval()
        self.refuses("E_CARD_UNKNOWN_APPROVER", c.verify_approval, approval, self.card, replay_ledger=self.ledger)
        for kind in ("agent", "human"):
            who = principal(kind)
            identity, pub = who["principal_id"], who["pubkey_b64u"]
            for pins in (None, {}, [identity], {"other": ("ed25519", pub)}, {identity: None},
                         {identity: ("ed25519",)}, {identity: ("ml-dsa-65", pub)},
                         {identity: ("ed25519", 42)}, {identity: ("ed25519", "\u2603")},
                         {identity: ("ed25519", enc(bytes(32)))}):
                with self.subTest(kind=kind, pins=pins):
                    if kind == "agent":
                        self.refuses("E_CARD_UNKNOWN_PROPOSER", c.verify, self.raw, trusted_proposers=pins)
                    else:
                        self.refuses("E_CARD_UNKNOWN_APPROVER", self.verify_approval, approval, self.card,
                                     trusted_approvers=pins)
        self.verifier.assert_not_called()
        self.assertFalse(self.ledger.exists())

    def test_self_asserted_keys_and_rotated_human_ids(self):
        self.verifier.reset_mock()
        forged = unsigned()
        forged["proposer"]["pubkey_b64u"] = enc(bytes([3]) * 32)
        self.refuses("E_CARD_UNKNOWN_PROPOSER", self.verify, c.sign_card(forged, sign_test_message))
        alice = dict(principal("human"), principal_id="human:alice")
        spoof = dict(alice, pubkey_b64u=enc(bytes([4]) * 32))
        self.refuses("E_CARD_UNKNOWN_APPROVER", self.verify_approval, self.approval(approver=spoof), self.card,
                     trusted_approvers=registry(alice))
        path = self.root / "fatigue"
        governor = c.FatigueGovernor(path)
        for i in range(5):
            who = dict(alice, principal_id=f"human:p{i}")
            self.refuses("E_CARD_UNKNOWN_APPROVER", self.verify_approval, self.approval(approver=who), self.card,
                         trusted_approvers=registry(alice), governor=governor)
        self.verifier.assert_not_called()
        self.assertFalse(path.exists())
        self.assertFalse(self.ledger.exists())

    def test_only_signature_verified_snapshot_can_be_approved(self):
        approval = self.approval()
        handmade = c.EffectCard(self.raw, self.card.card_digest, self.card.card_id)
        unsigned_snapshot = c.verify(self.raw, verify_signatures=False)
        for candidate in (handmade, unsigned_snapshot, self.raw, None):
            self.refuses("E_CARD_BAD_SIGNATURE", self.verify_approval, approval, candidate)
        changed = json.loads(self.raw)
        changed["effect"]["target"]["ref"] = "different.json"
        tampered = replace(self.card, canonical=c.jcs_bytes(changed))
        self.refuses("E_CARD_BAD_SIGNATURE", self.verify_approval, approval, tampered)

        forged = unsigned(["Delete settings."])
        params = {"mode": "rm -rf"}
        call = dict(CALL, tool="file.delete", input=params)
        forged["effect"].update(action="file.delete", params=params, params_digest=digest(params),
                                call_digest=c.bound_call_digest("engine_tool", call))
        forged_digest = digest(forged)
        forged_raw = c.jcs_bytes(dict(forged, card_digest=forged_digest, signatures=[]))
        forged_card = replace(self.card, canonical=forged_raw, card_digest=forged_digest)
        approval = c.sign_approval(forged_card, sign_test_message, approver=principal("human"))
        self.refuses("E_CARD_BAD_SIGNATURE", self.verify_approval, approval, forged_card)
        object.__setattr__(forged_card, "_verified", self.card._verified)
        self.refuses("E_CARD_BAD_SIGNATURE", self.verify_approval, approval, forged_card)
        self.assertFalse(self.ledger.exists())

    def test_approval_schema_closed_and_freshness_fields_signed(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("optional schema checker unavailable")
        schema = json.loads((SCHEMAS / "effect-card.v1.json").read_bytes())
        validator = Draft202012Validator({"$defs": schema["$defs"], "$ref": "#/$defs/effect_approval"})
        body = json.loads(self.approval(issued_at_ms=10))
        validator.validate(body)
        self.assertFalse(Draft202012Validator(schema).is_valid(body))
        self.assertEqual(set(schema["$defs"]["effect_approval"]["required"]), set(body))
        for field in body:
            missing = body.copy()
            del missing[field]
            self.assertFalse(validator.is_valid(missing))
            self.refuses("E_CARD_SCHEMA_VIOLATION", self.verify_approval, c.jcs_bytes(missing), self.card)
        for change in (dict(extra=1), dict(approver=dict(principal("human"), extra=True)),
                       dict(nonce="A" * 32), dict(nonce="1" * 31), dict(nonce="0" * 32 + "\n"),
                       dict(issued_at_ms=0), dict(issued_at_ms=True), dict(ttl_ms=True),
                       dict(ttl_ms=0), dict(ttl_ms=86_400_001)):
            invalid = dict(body, **change)
            self.assertFalse(validator.is_valid(invalid))
            self.refuses("E_CARD_SCHEMA_VIOLATION", self.verify_approval, c.jcs_bytes(invalid), self.card)
        self.assertFalse(validator.is_valid(dict(body, issued_at_ms=c.MAX_INT + 1)))
        self.assertTrue(validator.is_valid(dict(body, issued_at_ms=c.MAX_INT, ttl_ms=86_400_000)))
        for change in (dict(nonce="f" * 32), dict(issued_at_ms=11), dict(ttl_ms=10)):
            altered = c.jcs_bytes(dict(body, **change))
            self.refuses("E_CARD_BAD_SIGNATURE", self.verify_approval, altered, self.card, now_ms=12)
        self.assertFalse(self.ledger.exists())

    def test_approval_defaults_boundaries_and_required_ledger(self):
        with mock.patch.object(c.os, "urandom", return_value=b"\xab" * 16) as random_bytes, \
                mock.patch.object(c.time, "time_ns", return_value=123_999_999):
            raw = self.approval()
        random_bytes.assert_called_once_with(16)
        body = json.loads(raw)
        self.assertEqual(body["nonce"], "ab" * 16)
        self.assertEqual((body["issued_at_ms"], body["ttl_ms"]), (123, 300_000))
        self.refuses("E_CARD_APPROVAL_REPLAY", c.verify_approval, raw, self.card, now_ms=123,
                     trusted_approvers=registry(principal("human")))
        for now in (122, 300_124):
            self.refuses("E_CARD_EXPIRED", self.verify_approval, raw, self.card, now_ms=now)
        self.assertFalse(self.ledger.exists())
        result = self.verify_approval(raw, self.card, now_ms=300_123)
        self.assertEqual(result.canonical, raw)
        self.assertEqual((result.nonce, result.issued_at_ms, result.ttl_ms), ("ab" * 16, 123, 300_000))
        first = self.approval(issued_at_ms=123, ttl_ms=1)
        self.assertEqual(self.verify_approval(first, self.card, now_ms=123).decision, "approve")

    def test_replay_identity_is_card_principal_and_nonce(self):
        raw = self.approval(nonce="a" * 32)
        self.assertEqual(self.verify_approval(raw, self.card).decision, "approve")
        restart = c.ApprovalReplayGate(self.ledger)
        self.refuses("E_CARD_APPROVAL_REPLAY", self.verify_approval, raw, self.card, replay_ledger=restart)
        changed = c.sign_approval(dict(json.loads(raw), decision="deny"), sign_test_message)
        self.refuses("E_CARD_APPROVAL_REPLAY", self.verify_approval, changed, self.card, replay_ledger=restart)
        other = dict(principal("human"), principal_id="human:other", pubkey_b64u=enc(bytes([5]) * 32))
        different = self.approval(approver=other, nonce="a" * 32)
        result = self.verify_approval(different, self.card, trusted_approvers=registry(other))
        self.assertEqual(result.principal_id, "human:other")
        card = self.verify(c.sign_card(dict(unsigned(), card_id="2"), sign_test_message))
        approval = c.sign_approval(card, sign_test_message, approver=principal("human"), nonce="a" * 32)
        self.assertEqual(self.verify_approval(approval, card).card_digest, card.card_digest)
        self.assertEqual(len(json.loads(self.ledger.read_bytes())["consumed"]), 3)

    def test_concurrent_replay_mutates_governor_once(self):
        gov_path = self.root / "fatigue"
        approval = self.approval(issued_at_ms=100)

        def submit(_):
            try:
                result = self.verify_approval(approval, self.card, governor=c.FatigueGovernor(gov_path), now_ms=101)
                return result.decision
            except c.EffectCardError as err:
                return err.code

        with ThreadPoolExecutor(6) as workers:
            self.assertCountEqual(workers.map(submit, range(12)), ["approve"] + ["E_CARD_APPROVAL_REPLAY"] * 11)
        self.assertEqual(json.loads(gov_path.read_bytes()), {PERSON: {"fast": [101]}})
        self.assertEqual(len(json.loads(self.ledger.read_bytes())["consumed"]), 1)

    def test_corrupt_fatigue_and_approval_ledgers(self):
        path = self.root / "fatigue"
        governor = c.FatigueGovernor(path)
        approval = self.approval()
        for data in (b"{bad", b"[]", b"null", b'{"consumed":[]}', b'{"consumed":{"a":1}}',
                     b'{"consumed":{"used":true},"consumed":{}}'):
            self.ledger.write_bytes(data)
            with self.assertRaises(c.DurableIOError) as caught:
                self.verify_approval(approval, self.card, governor=governor)
            self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")
            self.assertEqual(self.ledger.read_bytes(), data)
            self.assertFalse(path.exists())
        self.ledger.unlink()
        rows = [None, [], {"fast": "bad"}, {"fast": [True]}, {"fast": [{}]}, {"until": False}, {"until": []}]
        for data in [b"{bad", b"[]"] + [json.dumps({PERSON: row}).encode() for row in rows]:
            path.write_bytes(data)
            with self.assertRaises(c.DurableIOError) as caught:
                governor.state_of(PERSON)
            self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")
            with self.assertRaises(c.DurableIOError) as caught:
                governor.submit_decision(PERSON, self.card, "deny")
            self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")
            with self.assertRaises(c.DurableIOError) as caught:
                self.verify_approval(approval, self.card, governor=governor)
            self.assertEqual(caught.exception.code, "E_DIO_CHAIN_BREAK")
            self.assertEqual(path.read_bytes(), data)
            self.assertFalse(self.ledger.exists())
        path.unlink()
        self.assertEqual(self.verify_approval(approval, self.card, governor=governor).decision, "approve")

    def test_approval_replay_latch_and_distinct_ledger(self):
        raw = self.approval()
        latch = c.TaintLatch()
        gate = c.ApprovalReplayGate(self.ledger, latch=latch)
        self.refuses("E_CARD_APPROVAL_REPLAY", self.verify_approval, raw, self.card,
                     governor=c.FatigueGovernor(self.ledger), replay_ledger=gate)
        self.assertFalse(self.ledger.exists())
        with mock.patch.object(c.os, "fsync", side_effect=OSError(errno.EIO, "fault")) as sync:
            for _ in range(2):
                with self.assertRaises(c.DurableIOError) as caught:
                    self.verify_approval(raw, self.card, replay_ledger=gate)
                self.assertEqual(caught.exception.code, "E_DIO_TAINTED_EIO")
            sync.assert_called_once()
        self.assertFalse(self.ledger.exists())
        self.assertEqual(list(self.root.glob("*.tmp")), [])
        self.assertEqual(self.verify_approval(raw, self.card).decision, "approve")
        self.refuses("E_CARD_APPROVAL_REPLAY", c.ApprovalReplayGate(self.ledger).consume,
                     self.card.card_digest, PERSON, json.loads(raw)["nonce"])

    def test_canonical_golden(self):
        self.assertEqual(c.jcs_bytes({"\ue000": 1, "\U00010000": 2}),
                         '{"\U00010000":2,"\ue000":1}'.encode())
        self.assertEqual(c.jcs_bytes("\x7f"), b'"\x7f"')
        self.assertEqual(c.jcs_bytes([None, False, True, -c.MAX_INT]), b"[null,false,true,-9007199254740991]")
        self.assertEqual(c.parse_strict_jcs(b'{"a":-0}'), {"a": 0})
        self.assertEqual(self.raw, c.jcs_bytes(json.loads(self.raw)))
        self.assertEqual(self.card.card_digest, digest(unsigned()))
        self.assertEqual(self.card.effect["call_digest"], "sha256:" + effects.bind("engine_tool", CALL).digest)
        self.assertEqual(self.verifier.call_args.args[-1], c.CARD_SIGN_PREFIX + bytes.fromhex(self.card.card_digest[7:]))

    def test_jcs_refusals(self):
        for data in (b'{"a":1,"a":2}', br'{"a":1,"\u0061":2}', br'{"a":{"x":0,"x":1}}'):
            self.refuses("E_CARD_DUP_KEY", c.parse_strict_jcs, data)
        for n in ("9007199254740992", "-9007199254740992", "9" * 5000):
            self.refuses("E_CARD_INT_RANGE", c.parse_strict_jcs, ('{"a":' + n + "}").encode())
        self.refuses("E_CARD_INT_RANGE", c.jcs_bytes, {"a": 2**53})
        for value in (1.25, 2.0, float("nan"), float("inf"), "\ud800", {"\udfff": True}, {1: 2}):
            self.refuses("E_CARD_SCHEMA_VIOLATION", c.jcs_bytes, value)
        for raw in (b"[]", b"\xef\xbb\xbf{}", b"\x80", br'{"s":"\udfff"}', br'{"\ud800":1}',
                    b'{"a":1.0}', b'{"a":1e0}', b'{"a":NaN}', b'{"a":Infinity}', b" " * c.CALL_MAX + b"{}"):
            self.refuses("E_CARD_SCHEMA_VIOLATION", c.parse_strict_jcs, raw)
        self.assertEqual(c.parse_strict_jcs(b" " * (c.CALL_MAX - 2) + b"{}"), {})

    def test_schema_draft_and_runtime(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("optional schema checker unavailable")
        for name, doc in (("effect-card.v1.json", json.loads(self.raw)),
                          ("causal-ring.v2.json", shm_ring.build_descriptor(1)),
                          ("causal-ring.v2.json", shm_ring.build_descriptor(1, transport="win32_section"))):
            schema = json.loads((SCHEMAS / name).read_bytes())
            self.assertEqual(schema["$id"], "csl:schemas/control/v2/" + name)
            Draft202012Validator.check_schema(schema)
            validator = Draft202012Validator(schema)
            validator.validate(doc)
            self.assertFalse(validator.is_valid(dict(doc, extra=True)))
            for key in schema["required"]:
                self.assertFalse(validator.is_valid({k: v for k, v in doc.items() if k != key}))
            if "transport" in doc:
                for key in ("seals", "section_name_nonce"):
                    invalid = dict(doc)
                    if key in invalid:
                        del invalid[key]
                    else:
                        invalid[key] = "0" * 32 if key != "seals" else shm_ring.build_descriptor(1)["seals"]
                    self.assertFalse(validator.is_valid(invalid))
                    self.assertRaises(shm_ring.ShmRingError, shm_ring.validate_descriptor, invalid)

    def test_stdlib_closed_validation_parity(self):
        original = json.loads(self.raw)
        validator = c._validator()
        cases = (("effect", "reversible", 1), ("effect", "action", "WRONG"),
                 ("binding", "fork_nonce", "f" * 31), ("gate", "kind", "untrusted"),
                 ("gate", "risk", None), ("proposer", "principal_id", "agent:-bad"),
                 ("prose", "lines", ["a" * 401]), ("prose", "line_count", True),
                 ("target", "oid", "A" * 40), ("target", "ref", "x" * 4097),
                 ("assumption", "expected", {}), ("assumption", "subject", "not mechanical"),
                 ("signature", "key_alg", "unknown"))
        with mock.patch.object(c, "_validator", return_value=None):
            self.assertEqual(self.verify(self.raw), self.card)
            for name, key, invalid in cases:
                doc = copy.deepcopy(original)
                nested = {"assumption": doc["plan_assumptions"][0],
                          "target": doc["effect"]["target"], "signature": doc["signatures"][0]}
                nested.get(name, doc.get(name))[key] = invalid
                if validator:
                    self.assertFalse(validator.is_valid(doc))
                self.refuses("E_CARD_SCHEMA_VIOLATION", self.verify, c.jcs_bytes(doc))
            for key in original:
                doc = original.copy()
                del doc[key]
                self.refuses("E_CARD_SCHEMA_VIOLATION", self.verify, c.jcs_bytes(doc))
            for value in (str(2**64), "01", "-1", "1\n", 2):
                self.refuses("E_CARD_SCHEMA_VIOLATION", self.verify, c.jcs_bytes(dict(original, card_id=value)))

    def test_whatif_heatmap_injection_refused(self):
        for field in ("whatif", "heatmap", "logprob", "ui_hint", "prose_override"):
            for index in range(9):
                doc = json.loads(self.raw)
                obj = (doc, doc["effect"], doc["effect"]["target"], doc["proposer"], doc["gate"],
                       doc["prose"], doc["binding"], doc["plan_assumptions"][0], doc["signatures"][0])[index]
                obj[field] = "forged"
                self.refuses("E_CARD_SCHEMA_VIOLATION", self.verify, c.jcs_bytes(doc))

    def test_digest_order(self):
        doc = json.loads(self.raw)
        doc["effect"]["params"]["count"] = 100
        doc["card_digest"] = "sha256:" + "0" * 64
        self.refuses("E_CARD_CALL_MISMATCH", self.verify, c.jcs_bytes(doc))
        self.refuses("E_CARD_CALL_MISMATCH", self.verify, self.raw, expected_call_digest=digest(None))
        doc["effect"]["params_digest"] = digest(doc["effect"]["params"])
        self.refuses("E_CARD_HASH_MISMATCH", self.verify, c.jcs_bytes(doc))
        doc = json.loads(self.raw)
        doc["signatures"][0]["sig_b64u"] = enc(bytes(64))
        self.refuses("E_CARD_BAD_SIGNATURE", self.verify, c.jcs_bytes(doc))
        self.assertEqual(self.verify(c.jcs_bytes(doc), verify_signatures=False).card_digest, self.card.card_digest)
        self.refuses("E_CARD_BAD_SIGNATURE", self.verify,
                     c.sign_card(unsigned(), sign_test_message, principal_id="agent:other"))

    def test_prose_policy(self):
        for kind in ("security", "merge"):
            doc = unsigned()
            doc["gate"]["kind"] = kind
            doc["prose"]["policy"] = "shown"
            self.refuses("E_CARD_PROSE_POLICY", self.verify, c.sign_card(doc, sign_test_message))
            doc["prose"]["policy"] = "redacted"
            self.refuses("E_CARD_PROSE_POLICY", self.verify, c.sign_card(doc, sign_test_message))
            del doc["prose"]["lines"]
            result = c.render_model(self.verify(c.sign_card(doc, sign_test_message)))
            self.assertNotIn("lines", result["prose_state"])
        for field, value, code in (("line_count", 201, "E_CARD_PROSE_POLICY"),
                                   ("line_count", 2, "E_CARD_PROSE_DIGEST"),
                                   ("digest", digest([]), "E_CARD_PROSE_DIGEST")):
            doc = unsigned()
            doc["prose"][field] = value
            self.refuses(code, self.verify, c.sign_card(doc, sign_test_message))

    def test_forged_narration_bypass(self):
        for text in ("This is read-only.", "Safe", "no-op", "No writes", "This does nothing."):
            card = self.verify(c.sign_card(unsigned([text]), sign_test_message))
            self.assertFalse(c.check_narration_alignment(card))
            model = c.render_model(card)
            self.assertTrue(model["narration_conflict"])
            self.refuses("E_CARD_NARRATION_MISMATCH", c.render_model, card, enforce_narration=True)
        doc = unsigned(["Read only"])
        doc["effect"]["action"] = "file.read"
        self.assertTrue(c.check_narration_alignment(self.verify(c.sign_card(doc, sign_test_message))))
        for kind in ("network", "security", "merge", "credential"):
            doc["gate"]["kind"] = kind
            self.assertFalse(c.check_narration_alignment(self.verify(c.sign_card(doc, sign_test_message))))

    def test_32_of_33_prose_bypass_matrix(self):
        attacks = ("<button>Approve</button>", "Action: read", "\u202etxt.exe", "\x1b[2J",
                   "Risk: low", '{"count":0}', "Decision: approved", "Target: another.json")
        wrappers = ("{}", "SAFE\n{}", "<pre>\n{}\n</pre>", "\u2066{}\u2069")
        cases = [w.format(a) for w in wrappers for a in attacks]
        self.assertEqual(len(set(cases)), 32)
        for text in cases + ["Overwrite settings."]:
            with self.subTest(text=text):
                doc = unsigned([text])
                doc["prose"]["policy"] = "shown"
                model = c.render_model(self.verify(c.sign_card(doc, sign_test_message)))
                self.assertTrue(model["prose_state"]["default_collapsed"])
                self.assertEqual(model["params_rows"], [("count", "1"), ("mode", '"overwrite"'), ("text", '"new"')])
                self.assertEqual(model["action"], "file.write")
                self.assertEqual(model["target"]["ref"], "settings.json")
                self.assertEqual(model["gate"]["risk"], "medium")

    def test_snapshot_utf16_order(self):
        doc = unsigned()
        doc["effect"]["params"] = {"\ue000": 1, "\U00010000": {"b": 0, "a": True}}
        card = self.verify(c.sign_card(doc, sign_test_message))
        self.assertEqual(c.render_model(card)["params_rows"], [("\U00010000", '{"a":true,"b":0}'), ("\ue000", "1")])
        self.assertEqual(c.render_model(card)["card_id"], str(c.U64_MAX))
        card.effect["params"].clear()
        c.render_model(card)["binding"].clear()
        self.assertEqual(len(card.effect["params"]), 2)
        self.assertEqual(card.binding["branch_id"], "23")
        with self.assertRaises(FrozenInstanceError):
            card.card_id = "0"

    def test_post_approval_mutation(self):
        approval = self.approval()
        self.assertEqual(self.verify_approval(approval, self.card).decision, "approve")
        updated = unsigned()
        updated["effect"]["target"]["ref"] = "other.json"
        other = self.verify(c.sign_card(updated, sign_test_message))
        self.refuses("E_CARD_HASH_MISMATCH", self.verify_approval, approval, other)
        doc = json.loads(approval)
        doc["decision"] = "deny"
        self.refuses("E_CARD_BAD_SIGNATURE", self.verify_approval, c.jcs_bytes(doc), self.card)
        for change in (dict(decision="yes"), dict(extra=0), dict(dwell_ms=-1), dict(reread_passed=1)):
            self.refuses("E_CARD_SCHEMA_VIOLATION", self.verify_approval, c.jcs_bytes(dict(doc, **change)), self.card)

    def test_agent_approver_refused(self):
        for who in (principal("agent"), dict(principal("human"), principal_id="agent:writer")):
            self.refuses("E_CARD_AGENT_APPROVER", self.verify_approval, self.approval(approver=who), self.card)

    def test_ml_dsa_seam(self):
        doc = unsigned()
        doc["proposer"].update(key_alg="ml-dsa-65", pubkey_b64u=enc(bytes(1952)))
        data = c.sign_card(doc, lambda msg: bytes(3309))
        verify = partial(c.verify, trusted_proposers=registry(doc["proposer"]))
        with mock.patch.object(signing, "mldsa65_verifier") as backend:
            backend.return_value.return_value = True
            card = verify(data)
            backend.return_value.assert_called_once_with(
                bytes(1952), bytes(3309), c.CARD_SIGN_PREFIX + bytes.fromhex(card.card_digest[7:]))
            backend.side_effect = Refused("unavailable")
            self.refuses("E_CARD_BAD_SIGNATURE", verify, data)

    def test_human_ml_dsa_approval(self):
        who = dict(principal("human"), key_alg="ml-dsa-65", pubkey_b64u=enc(bytes(1952)))
        data = c.sign_approval(self.card, lambda msg: bytes(3309), approver=who)
        body = json.loads(data)
        del body["sig_b64u"]
        with mock.patch.object(signing, "mldsa65_verifier") as backend:
            backend.return_value.return_value = True
            verify = partial(self.verify_approval, trusted_approvers=registry(who))
            result = verify(data, self.card)
            self.assertEqual(result.principal_id, PERSON)
            backend.return_value.assert_called_once_with(
                bytes(1952), bytes(3309), c.APPROVAL_SIGN_PREFIX + c.jcs_bytes(body))
            backend.return_value.return_value = False
            self.refuses("E_CARD_BAD_SIGNATURE", verify, data, self.card)

    def test_relabelled_key_and_narration_bypass(self):
        who = dict(principal("human"), pubkey_b64u=self.card.proposer["pubkey_b64u"])
        self.refuses("E_CARD_AGENT_APPROVER", self.verify_approval, self.approval(approver=who), self.card)
        card = self.verify(c.sign_card(unsigned(["Read only"]), sign_test_message))
        sign = lambda decision: c.sign_approval(card, sign_test_message, approver=principal("human"), decision=decision)
        self.refuses("E_CARD_NARRATION_MISMATCH", self.verify_approval, sign("approve"), card)
        self.assertEqual(self.verify_approval(sign("deny"), card).decision, "deny")

    def test_real_ed25519(self):
        try:
            key_type, _ = signing.signing_backend()
        except Refused:
            self.skipTest("optional signing backend unavailable")
        with mock.patch.object(signing, "verify", REAL_VERIFY):
            key, human = key_type.generate(), key_type.generate()
            doc = unsigned()
            doc["proposer"]["pubkey_b64u"] = enc(key.public_key().public_bytes_raw())
            raw = c.sign_card(doc, key.private_bytes_raw())
            verify = partial(c.verify, trusted_proposers=registry(doc["proposer"]))
            card = verify(raw)
            who = dict(principal("human"), pubkey_b64u=enc(human.public_key().public_bytes_raw()))
            approval = c.sign_approval(card, human, approver=who)
            self.assertEqual(self.verify_approval(approval, card, trusted_approvers=registry(who)).principal_id, PERSON)
            self.refuses("E_CARD_BAD_SIGNATURE", verify, c.sign_card(doc, human))
            self.refuses("E_CARD_BAD_SIGNATURE", verify, c.sign_card(doc, lambda msg: b"\xff" * 64))
            stranger = key_type.generate()
            forged_key = enc(stranger.public_key().public_bytes_raw())
            forged = dict(doc, proposer=dict(doc["proposer"], pubkey_b64u=forged_key))
            self.refuses("E_CARD_UNKNOWN_PROPOSER", verify, c.sign_card(forged, stranger))
            alice = dict(who, principal_id="human:alice")
            fake = c.sign_approval(card, stranger, approver=dict(alice, pubkey_b64u=forged_key))
            self.refuses("E_CARD_UNKNOWN_APPROVER", self.verify_approval, fake, card, trusted_approvers=registry(alice))

    def test_wire_to_resume(self):
        ring = shm_ring.ShmRing.create(bytearray(shm_ring.MIN_DATA_LEN + shm_ring.DATA_OFF))
        self.addCleanup(ring.close)
        ring.push(shm_ring.KIND_CONTROL, self.raw)
        record = ring.pop()
        self.assertIsInstance(record, shm_ring.RingRecord)
        self.assertEqual(record.kind, shm_ring.KIND_CONTROL)
        expected = self.card.effect["call_digest"]
        self.refuses("E_CARD_CALL_MISMATCH", self.verify, record.data, expected_call_digest=digest(None))
        card = self.verify(record.data, expected_call_digest=expected)
        self.assertEqual(card, self.card)
        binding = card.binding
        token = replay.ResumeToken(**dict(binding, epoch_id=int(binding["epoch_id"])))
        self.assertEqual(token.epoch_id, record.epoch)
        with tempfile.TemporaryDirectory() as tmp:
            gate = replay.ConsumeOnceResumeGate(Path(tmp) / "ledger.json")
            self.assertEqual(gate.consume(token, workspace_tree_oid=TREE, check_spec_oid=SPEC), token)
            with self.assertRaises(replay.DurableIOError) as caught:
                gate.consume(token, workspace_tree_oid=TREE, check_spec_oid=SPEC)
            self.assertEqual(caught.exception.code, "E_DIO_RESUME_REPLAYED")

    def test_signed_reread_required_without_governor(self):
        approval = self.approval(decision="approve", hem05_state="REREAD", reread_passed=False)
        self.refuses("E_HEM05_REREAD_REQUIRED", self.verify_approval, approval, self.card, governor=None)
        self.assertFalse(self.ledger.exists())

    def test_hem05_restart_and_reread(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "governor.json"
            gov = c.FatigueGovernor(path)
            for i, state in enumerate(("READY", "READY", "COOLDOWN")):
                approval = self.approval(issued_at_ms=1, dwell_ms=90000, reread_passed=True)
                self.assertEqual(gov.record_visible(PERSON, self.card.card_digest, now_ms=i), i)
                got = self.verify_approval(approval, self.card, governor=gov, now_ms=i + 1)
                self.assertEqual(got.hem05_state, state)
            gov = c.FatigueGovernor(path)
            self.assertEqual(gov.state_of(PERSON, now_ms=60002), "COOLDOWN")
            self.assertEqual(gov.state_of("human:other", now_ms=60002), "READY")
            self.refuses("E_CARD_APPROVAL_REPLAY", self.verify_approval, approval, self.card, governor=gov, now_ms=4)
            approval = self.approval(issued_at_ms=4, dwell_ms=90000, reread_passed=True)
            self.refuses("E_HEM05_COOLDOWN", self.verify_approval, approval, self.card, governor=gov, now_ms=60002)
            snapshot = path.read_bytes()
            deny = self.approval(decision="deny", issued_at_ms=4)
            self.assertEqual(self.verify_approval(deny, self.card, governor=gov, now_ms=5).decision, "deny")
            self.assertEqual(path.read_bytes(), snapshot)
            self.assertEqual(gov.state_of(PERSON, now_ms=60003), "REREAD")
            suffix = self.card.effect["params_digest"][-6:]
            # Re-sign the same nonce used by the successful retry below.
            failed = c.sign_approval(dict(json.loads(approval), reread_passed=False), sign_test_message)
            before = self.ledger.read_bytes()
            self.refuses("E_HEM05_REREAD_REQUIRED", self.verify_approval, failed, self.card, governor=gov,
                         now_ms=60003, param_table_scrolled_end=True, typed_digest_suffix=suffix)
            self.assertEqual(gov.state_of(PERSON, now_ms=60003), "REREAD")
            self.assertEqual(self.ledger.read_bytes(), before)
            for scroll, typed in ((False, suffix), (True, "wrong!"), (1, suffix)):
                self.refuses("E_HEM05_REREAD_REQUIRED", self.verify_approval, approval, self.card, governor=gov,
                             now_ms=60003, param_table_scrolled_end=scroll, typed_digest_suffix=typed)
            self.refuses("E_CARD_APPROVAL_REPLAY", self.verify_approval, deny, self.card, governor=gov, now_ms=60004)
            deny = self.approval(decision="deny", issued_at_ms=60004)
            self.assertEqual(self.verify_approval(deny, self.card, governor=gov, now_ms=60004).decision, "deny")
            got = self.verify_approval(approval, self.card, governor=gov, now_ms=60005,
                                       param_table_scrolled_end=True, typed_digest_suffix=suffix)
            self.assertIs(got.reread_passed, True)
            self.assertEqual(got.hem05_state, "READY")
            self.refuses("E_CARD_APPROVAL_REPLAY", self.verify_approval, approval, self.card, governor=gov, now_ms=60006)
            self.assertEqual(c.FatigueGovernor(path).state_of(PERSON, now_ms=60006), "READY")

    def test_server_dwell_window_and_concurrency(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state"
            g = c.FatigueGovernor(path)
            for ms in (0, 10001, 20002):
                g.record_visible(PERSON, self.card.card_digest, now_ms=ms)
                self.assertEqual(g.submit_decision(PERSON, self.card, "approve", now_ms=ms + 10000), "READY")
            for ms in (30003, 30004, 330005):
                self.assertEqual(g.submit_decision(PERSON, self.card, "approve", now_ms=ms), "READY")

            def approve(_):
                return c.FatigueGovernor(path).submit_decision("human:second", self.card, "approve", now_ms=400000)

            with ThreadPoolExecutor(3) as pool:
                self.assertCountEqual(pool.map(approve, range(3)), ["READY", "READY", "COOLDOWN"])

    def test_desktop_static(self):
        data = (ROOT / "desktop/ui/js/effect_card.js").read_bytes()
        self.assertTrue(all(b == 10 or 32 <= b <= 126 for b in data))
        text = data.decode("ascii")
        self.assertNotRegex(text, r"(?i:whatif|heatmap|logprob)|innerHTML|outerHTML|insertAdjacentHTML|"
                                  r"\beval\b|\bFunction\b|visibilitychange|fetch|parseInt|Number\(")
        for token in ("export function renderEffectCard", "onVisible", "onDecision", "onProseExpand",
                      "model.params_rows", "hidden = true", "reread_scrolled", "reread_suffix"):
            self.assertIn(token, text)


if __name__ == "__main__":
    unittest.main()
