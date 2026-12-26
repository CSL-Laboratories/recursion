"""Standalone reproducer for B-14: HEM-05 COOLDOWN approval must fail closed when governor is None."""

from __future__ import annotations

import base64
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.approvals import effect_card as ec
from recursion_core.approvals import effects
from recursion_core.plugin_security import signing
from recursion_core.workspace import replay


def _enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _digest(value: object) -> str:
    return "sha256:" + hashlib.sha256(effects.text_of(value).encode()).hexdigest()


def _sign(message: bytes) -> bytes:
    return hashlib.sha512(message).digest()


def _verify(_key: object, signature: str, message: bytes) -> bool:
    return signature == _sign(message).hex()


class B14CooldownWithoutGovernorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(mock.patch.object(signing, "verify", side_effect=_verify))
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="b14-")))
        self.ledger = self.tmp / "approvals.json"
        self.agent = {
            "principal_id": "agent:writer", "principal_kind": "agent",
            "key_alg": "ed25519", "pubkey_b64u": _enc(b"\x02" * 32),
        }
        self.human = {
            "principal_id": "human:reviewer", "principal_kind": "human",
            "key_alg": "ed25519", "pubkey_b64u": _enc(b"\x01" * 32),
        }
        params = {"mode": "overwrite", "count": 1}
        call = {
            "kind": "engine_tool", "engine": "local", "session_id": None,
            "run_id": "run1", "tool": "file.write", "cwd": None, "input": params,
        }
        tree, spec = "a1" * 32, "b2" * 32
        lines = ["Overwrite settings."]
        doc = {
            "schema": ec.CARD_SCHEMA, "canon": "rfc8785/v1", "card_id": "42", "issued_at_ms": 100,
            "proposer": self.agent,
            "effect": {
                "action": "file.write",
                "target": {"kind": "file", "ref": "settings.json", "oid": tree},
                "params": params, "params_digest": _digest(params), "reversible": True,
                "call_digest": ec.bound_call_digest("engine_tool", call),
            },
            "gate": {"kind": "filesystem", "risk": "medium"},
            "prose": {"policy": "collapsed", "line_count": 1, "lines": lines, "digest": _digest(lines)},
            "plan_assumptions": [{
                "id": "A1", "code": "FILE_EXISTS", "subject": "file:settings.json",
                "expected": True, "check_id": "file.exists", "status": "held",
            }],
            "binding": {
                "session_id": "17", "branch_id": "23", "epoch_id": "1", "fork_nonce": "f0" * 16,
                "verdict_binding_digest": replay.compute_verdict_binding_digest(tree, spec, 1),
            },
        }
        raw = ec.sign_card(doc, _sign)
        self.card = ec.verify(raw, trusted_proposers={self.agent["principal_id"]: ("ed25519", self.agent["pubkey_b64u"])})
        self.approvers = {self.human["principal_id"]: ("ed25519", self.human["pubkey_b64u"])}

    def test_cooldown_approve_refused_when_governor_is_none(self) -> None:
        approval = ec.sign_approval(
            self.card, _sign, approver=self.human,
            decision="approve", hem05_state="COOLDOWN", reread_passed=True, issued_at_ms=101,
        )
        with self.assertRaises(ec.EffectCardError) as caught:
            ec.verify_approval(
                approval, self.card, governor=None,
                trusted_approvers=self.approvers, replay_ledger=self.ledger, now_ms=102,
            )
        self.assertEqual(caught.exception.code, "E_HEM05_COOLDOWN")
        self.assertFalse(self.ledger.exists())

    def test_cooldown_deny_still_permitted_when_governor_is_none(self) -> None:
        denial = ec.sign_approval(
            self.card, _sign, approver=self.human,
            decision="deny", hem05_state="COOLDOWN", reread_passed=False, issued_at_ms=101,
        )
        got = ec.verify_approval(
            denial, self.card, governor=None,
            trusted_approvers=self.approvers, replay_ledger=self.ledger, now_ms=102,
        )
        self.assertEqual(got.decision, "deny")
        self.assertEqual(got.hem05_state, "COOLDOWN")


if __name__ == "__main__":
    unittest.main()
