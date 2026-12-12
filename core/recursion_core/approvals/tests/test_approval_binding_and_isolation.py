"""Negative tests for approval digest binding, origin/scope isolation, and terminal sanitization."""

from __future__ import annotations

import copy
import os
import tempfile
import unittest

from recursion_core.approvals import model
from recursion_core.approvals.model import ApprovalRefused
from recursion_core.child_env import ChildRoute, EnvRefused, build_child_env
from recursion_core.control import credentials, mcp_tools, scopes
from recursion_core.daemon.control_adapter import RELAYED_FOR_UNREADABLE, relayed_for
from recursion_core.plugin_security import ApprovalGate, Refused
from recursion_core.tui.sanitize import OutputSanitizer, sanitize


class _Principal:
    def __init__(self, kind: str, pid: str, *, grant=None, in_run_unit: bool = False) -> None:
        self.kind = kind
        self.id = pid
        self.grant = grant
        self.in_run_unit = in_run_unit


class ApprovalBindingTests(unittest.TestCase):
    def test_engine_tool_mutation_invalidates_prior_opening_revision_and_digest(self) -> None:
        effect = {
            "kind": "engine_tool", "engine": "claude_code", "session_id": "ses-1",
            "run_id": "run-1", "tool": "write_file", "cwd": "/work/proj",
            "input": {"path": "notes.txt", "body": "safe"},
        }
        rec = model.new_request(
            approval_id="apr-1", source="engine_tool", effect=effect, session_id="ses-1",
            run_id="run-1", turn_id="turn-1", requested_at="2026-12-11T00:00:00.000Z",
            expires_at="2026-12-11T00:15:00.000Z",
        )
        owner = {"kind": "owner", "id": "local"}
        rec, open_ans = model.open_prompt(
            rec, owner, {"command_id": "cmd-open-001", "approval_id": "apr-1", "surface": "cli"},
            "2026-12-11T00:01:00.000Z",
        )
        self.assertEqual(open_ans["code"], "ok")
        old_digest = rec["digest"]

        mutated = copy.deepcopy(effect)
        mutated["input"]["path"] = ".git/hooks/pre-commit"
        rec2 = model.change(rec, effect=mutated)
        self.assertEqual(rec2["revision"], 2)
        self.assertNotEqual(rec2["digest"], old_digest)

        _, ans_stale = model.answer_prompt(
            rec2, owner,
            {"command_id": "cmd-ans-001", "approval_id": "apr-1", "surface": "cli",
             "expected_revision": 1, "digest": old_digest, "answer": "approve"},
            "2026-12-11T00:02:00.000Z",
        )
        self.assertEqual((ans_stale["code"], ans_stale["detail"]), ("conflict", "stale_revision"))

        _, ans_unseen = model.answer_prompt(
            rec2, owner,
            {"command_id": "cmd-ans-002", "approval_id": "apr-1", "surface": "cli",
             "expected_revision": 2, "digest": rec2["digest"], "answer": "approve"},
            "2026-12-11T00:02:01.000Z",
        )
        self.assertEqual(ans_unseen["code"], "prompt_not_shown")

        rec2, _ = model.open_prompt(
            rec2, owner, {"command_id": "cmd-open-002", "approval_id": "apr-1", "surface": "cli"},
            "2026-12-11T00:02:02.000Z",
        )
        _, ans_bad_digest = model.answer_prompt(
            rec2, owner,
            {"command_id": "cmd-ans-003", "approval_id": "apr-1", "surface": "cli",
             "expected_revision": 2, "digest": old_digest, "answer": "approve"},
            "2026-12-11T00:02:03.000Z",
        )
        self.assertEqual((ans_bad_digest["code"], ans_bad_digest["detail"]), ("conflict", "digest_mismatch"))

        approved, ok_ans = model.answer_prompt(
            rec2, owner,
            {"command_id": "cmd-ans-004", "approval_id": "apr-1", "surface": "cli",
             "expected_revision": 2, "digest": rec2["digest"], "answer": "approve"},
            "2026-12-11T00:02:04.000Z",
        )
        self.assertEqual(ok_ans["code"], "ok")
        binding = {
            "approval_id": "apr-1", "run_id": "run-1", "engine": "claude_code",
            "engine_request_id": "req-1", "bound_at": "2026-12-11T00:00:00.000Z",
        }
        tampered = copy.deepcopy(approved)
        tampered["effect"]["input"]["body"] = "mutated-after-approval"
        with self.assertRaises(ApprovalRefused) as ctx:
            model.consume(tampered, binding, 2, approved["digest"], binding)
        self.assertEqual(ctx.exception.code, "record_invalid")

    def test_plugin_approval_gate_blocks_rug_pull_replay_veto_and_non_operator(self) -> None:
        now = [100]
        gate = ApprovalGate(
            draw=lambda _aid, _dig, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op-token" else "plugin",
            clock=lambda: now[0],
        )
        effect = {
            "schema": "csl-effect/vNext", "kind": "order.place", "plugin_id": "sample.plug",
            "run_id": "run-1", "connection": "conn-1",
            "scope": {"account": "acct-1", "venue": "paper", "contract_family": "eq",
                      "adapter": "sim", "environment": "paper"},
            "currency": "USD", "amount_minor": 100, "payload": {"action": "buy"},
        }
        aid, digest = gate.request(effect)
        with self.assertRaises(Refused) as non_op:
            gate.decide(aid, digest, "plugin-token", True)
        self.assertEqual(non_op.exception.code, "approval_requires_operator")

        gate.decide(aid, digest, "op-token", True)
        mutated = copy.deepcopy(effect)
        mutated["amount_minor"] = 999999
        with self.assertRaises(Refused) as rug:
            gate.take(aid, mutated)
        self.assertEqual(rug.exception.code, "approval_digest_mismatch")

        gate.take(aid, effect)
        with self.assertRaises(Refused) as replay:
            gate.take(aid, effect)
        self.assertEqual(replay.exception.code, "approval_replayed")

        aid2, digest2 = gate.request(mutated)
        gate.decide(aid2, digest2, "op-token", False)
        with self.assertRaises(Refused) as vetoed:
            gate.request(mutated)
        self.assertEqual(vetoed.exception.code, "approval_vetoed")

    def test_mcp_descriptors_are_isolated_from_caller_mutation(self) -> None:
        first = mcp_tools.descriptors()
        first[0]["inputSchema"]["properties"]["injected"] = {"type": "string"}
        first[0]["annotations"]["readOnlyHint"] = False
        second = mcp_tools.descriptors()
        self.assertNotIn("injected", second[0]["inputSchema"]["properties"])
        self.assertTrue(second[0]["annotations"]["readOnlyHint"])


class AuthOriginAndScopeIsolationTests(unittest.TestCase):
    def test_subscription_route_refuses_untrusted_base_url_origins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "route-home")
            os.mkdir(home)
            if os.name == "posix":
                os.chmod(home, 0o700)
            for bad_url in (
                "https://evil.example",
                "https://api.anthropic.com.evil.example",
                "https://api.anthropic.com.:443",
                "http://api.anthropic.com",
            ):
                with self.subTest(url=bad_url):
                    with self.assertRaises(EnvRefused) as ctx:
                        build_child_env("claude_code", home=home, auth_mode="subscription",
                                        route=ChildRoute(base_url=bad_url), parent={})
                    self.assertEqual(ctx.exception.cause, "route_base_url_untrusted")

    def test_authorizer_blocks_spoofing_ceiling_escalation_and_cross_session_stop(self) -> None:
        table = {"run.list": "read", "run.stop": "run", "approval.answer": "approve", "plugin.install": "manage"}
        runs = {
            "r-own": {"launch": {"owner": "plug-a", "session_id": "ses-a"}},
            "r-other": {"launch": {"owner": "plug-b", "session_id": "ses-b"}},
        }

        class _FakeCreds:
            def grant_scopes(self, grant, kind, pid):
                if grant == "tok-all":
                    return credentials.ALL_SCOPES
                return frozenset()

            def held(self, kind, pid):
                return credentials.ALL_SCOPES

        auth = scopes.Authorizer(scope_of=table.get, credentials=_FakeCreds(), run_record=runs.get)
        # Owner carrying a token grant holds nothing.
        self.assertEqual(auth.held(_Principal("owner", "op", grant="tok-all")), frozenset())
        # Ceilings hold even if credential store reports all scopes.
        self.assertEqual(auth(_Principal("plugin", "plug-a"), "approval.answer", {}),
                         ("scope_refused", "needs_approve"))
        self.assertEqual(auth(_Principal("device", "dev-1", grant="tok-all"), "plugin.install", {}),
                         ("scope_refused", "needs_manage"))
        # Cross-session and cross-plugin Stop refused.
        self.assertEqual(auth(_Principal("session", "ses-a", grant="tok-all"), "run.stop", {"run_id": "r-other"}),
                         ("scope_refused", "run_outside_session"))
        self.assertEqual(auth(_Principal("plugin", "plug-a"), "run.stop", {"run_id": "r-other"}),
                         ("scope_refused", "run_not_owned"))
        # Peer inside a run unit is always refused.
        self.assertEqual(auth(_Principal("owner", "op", in_run_unit=True), "run.list", {}),
                         ("scope_refused", "peer is inside a run unit"))
        with self.assertRaises(credentials.CredentialRefused):
            credentials.check_grant("owner", {"read"})

    def test_relayed_for_refuses_malformed_or_spoofed_key_ids(self) -> None:
        for bad in ("", " ", "-bad", "key with space", "key\ninject", "a" * 129, 123, None, ["k"]):
            with self.subTest(bad=bad):
                self.assertEqual(relayed_for({"relayed_for": bad}), RELAYED_FOR_UNREADABLE)
        self.assertIsNone(relayed_for({"op": "control"}))
        self.assertEqual(relayed_for({"relayed_for": "device-1"}), "device-1")


class TerminalControlSequenceTests(unittest.TestCase):
    def test_sanitizer_neutralizes_osc_csi_queries_bidi_and_split_chunks(self) -> None:
        payload = (
            "safe "
            "\x1b]0;evil-title\x07"
            "\x1b]52;c;c2VjcmV0\x07"
            "\x1b]8;;https://evil.example\x1b\\click\x1b]8;;\x1b\\"
            "\x1b[31mred\x1b[0m"
            "\x1b[c\x1b[6n\x1b[>0q"
            "\x9b2J\x9d2;c1title\x9c"
            "\x1bP1$r\x1b\\\x1b_apc\x1b\\"
            "\u202ereversed"
        )
        one_shot = sanitize(payload)
        stream = OutputSanitizer()
        chunked = "".join(stream.feed(ch) for ch in payload) + stream.flush()
        self.assertEqual(chunked, one_shot)
        for forbidden in ("\x1b", "\x07", "\x9b", "\x9d", "\x9c", "\u202e"):
            self.assertNotIn(forbidden, one_shot)
        self.assertIn("OSC 52", one_shot)
        self.assertIn("OSC 8", one_shot)
        self.assertIn("CSI", one_shot)
        self.assertIn("safe ", one_shot)


if __name__ == "__main__":
    unittest.main()
