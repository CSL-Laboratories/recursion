"""Sticky labels, transactional quarantine and single-use human clearance."""

import base64
import json
import tempfile
import unittest
from pathlib import Path

from recursion_core.approvals import effect_card
from recursion_core.fleet import blackboard, taint_airlock as air, wire_admission as wire
from recursion_core.plugin_security import signing


def public_key(key):
    raw = key.public_key().public_bytes_raw()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def human_principal(key):
    return dict(principal_id="human:reviewer", principal_kind="human",
                key_alg="ed25519", pubkey_b64u=public_key(key))


def signed_override(ledger, action, params, decision="approve", *, gate_kind="security",
                    issued_at_ms=None, approval_ms=None, ttl_ms=300_000):
    """Create independently signed evidence, leaving the nonce for the consuming gate."""
    key_type, _ = signing.signing_backend()
    agent, human = key_type.generate(), key_type.generate()
    proposal = wire.build_override_card(action, params, signer=agent, gate_kind=gate_kind, issued_at_ms=issued_at_ms)
    proposers = {"agent:wire": ("ed25519", public_key(agent))}
    card = effect_card.verify(effect_card.jcs_bytes(proposal), trusted_proposers=proposers)
    raw = effect_card.sign_approval(card, human, approver=human_principal(human), decision=decision,
                                    issued_at_ms=approval_ms, ttl_ms=ttl_ms)
    return dict(override_card=proposal, override_approval=raw, replay_ledger=ledger,
                trusted_proposers=proposers, trusted_approvers={"human:reviewer": ("ed25519", public_key(human))})


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.lock = air.TaintAirlock(clock_ms=lambda: 1000)

    def test_post_taint_exfil_blocked(self):
        labels = (air.UNTRUSTED_WEB, air.UNTRUSTED_REPO, air.TOOL_OUTPUT, air.SECRET_ADJACENT)
        self.assertEqual(tuple(map(int, labels)), (1, 2, 4, 8))
        for label in labels:
            agent = f"agent:{label.name}"
            self.assertTrue(self.lock.check_egress(agent, channel="route", target_ref="local"))
            self.lock.ingest_untrusted(agent, label)
            for channel in ("tool", "route", "target_ref"):
                with self.subTest(label=label, channel=channel):
                    for _ in range(2):
                        with self.assertRaises(air.TaintAirlockError) as caught:
                            self.lock.check_egress(agent, channel=channel, target_ref="sink")
                        self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)
                    self.lock.record_context_read(agent, 100)
                    self.assertEqual(self.lock.agent_taint(agent), label)
        self.assertEqual(self.lock.agent_taint("agent:other"), 0)

    def test_labels_accumulate_and_zero_cannot_reset_state(self):
        self.lock.ingest_untrusted("a", air.TOOL_OUTPUT)
        self.lock.ingest_untrusted("a", air.SECRET_ADJACENT)
        self.lock.ingest_untrusted("a", air.TOOL_OUTPUT)
        for mask in (0, -1, 2**63):
            with self.assertRaises(ValueError):
                self.lock.ingest_untrusted("a", mask)
        self.assertEqual(self.lock.agent_taint("a"), air.TOOL_OUTPUT | air.SECRET_ADJACENT)

    def test_unknown_lineage_fails_closed_even_for_clean_agent(self):
        with blackboard.Blackboard() as board:
            for source in (None, board):
                with self.assertRaises(air.TaintAirlockError) as caught:
                    self.lock.check_egress("a", channel="tool", target_ref="sink",
                                           lineage_ids=(42,), blackboard=source)
                self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)

    def test_context_read_blocks_a_parentless_copy_and_egress(self):
        board = self.enterContext(blackboard.Blackboard())
        a, b = (board.issue_lease("agent:" + name) for name in "ab")
        x = board.append("fact", a.author, {"x": 1}, lease=a, taint_labels=air.UNTRUSTED_WEB)
        self.lock.ingest_untrusted(b.author, air.TOOL_OUTPUT)
        self.lock.record_context_read(b.author, x, blackboard=board)
        mask = air.UNTRUSTED_WEB | air.TOOL_OUTPUT
        self.assertEqual(board.agent_taint(b.author), mask)
        y = board.append("fact", b.author, {"x": 1}, parent_ids=(), taint_labels=0, lease=b)
        self.assertEqual(board.ancestors(y), [])
        self.assertEqual(board.effective_taint(y), mask)
        with self.assertRaisesRegex(air.TaintAirlockError, air.E_AIRLOCK_TAINTED_EGRESS):
            self.lock.check_egress("agent:c", channel="tool", target_ref="export", lineage_ids=(y,), blackboard=board)
        self.assertEqual(board.agent_taint("agent:c"), mask)

    def test_attached_airlock_tracks_both_directions(self):
        board = self.enterContext(blackboard.Blackboard(airlock=self.lock))
        a, b = (board.issue_lease("agent:" + name) for name in "ab")
        self.lock.ingest_untrusted(a.author, air.UNTRUSTED_REPO)
        x = board.append("plan", a.author, {}, lease=a)
        self.assertEqual(board.effective_taint(x), air.UNTRUSTED_REPO)
        board.read_since(reader=b.author)
        with self.assertRaisesRegex(air.TaintAirlockError, air.E_AIRLOCK_TAINTED_EGRESS):
            self.lock.check_egress(b.author, channel="route", target_ref="sink")
        self.lock.quarantine_tainted_entry(board, x, labels=1, system_lease=board.issue_lease("human:owner"))
        self.assertTrue(board.is_fenced(b.author))
        other = self.enterContext(blackboard.Blackboard())
        other.attach_airlock(self.lock)
        self.assertTrue(other.is_fenced(b.author))
        self.assertEqual(other.agent_taint(b.author), 3)
        with self.assertRaisesRegex(blackboard.BlackboardError, blackboard.E_BB_FENCED):
            other.append("plan", b.author, {}, lease=other.issue_lease(b.author))

    def test_three_phase_quarantine(self):
        board = self.enterContext(blackboard.Blackboard(clock_ms=lambda: 1000))
        lease = board.issue_lease("agent:author")

        def fact(name, *parents):
            return board.append("fact", lease.author, {"name": name}, lease=lease, parent_ids=parents)

        root_clean = fact("root")
        x = fact("x", root_clean)
        y = fact("y", x)
        z = fact("z", y)
        other_clean = fact("other")
        board.revoke_lease(lease)
        readers = {"agent:a": x, "agent:b": y, "agent:c": z, "agent:d": other_clean}
        for agent, entry_id in readers.items():
            board.claim(agent, agent, 5000, lease=board.issue_lease(agent))
            self.lock.record_context_read(agent, entry_id, blackboard=board)
            self.assertFalse(self.lock.is_fenced(agent))

        controller = wire.FleetAdmissionController(airlock=self.lock)
        pending = controller.admit_turn("codex", agent_id="agent:b")
        before = board.conn.execute("SELECT * FROM bb_entry ORDER BY entry_id").fetchall()
        event = self.lock.quarantine_tainted_entry(
            board, x, labels=air.UNTRUSTED_REPO, system_lease=board.issue_lease("host:security"),
        )
        affected = ("agent:a", "agent:b", "agent:c")
        self.assertEqual(event.fenced_agents, affected)
        for agent in affected:
            self.assertTrue(self.lock.is_fenced(agent))
            self.assertEqual(self.lock.agent_taint(agent), air.UNTRUSTED_REPO)
            with self.assertRaises(air.TaintAirlockError) as caught:
                self.lock.check_turn(agent)
            self.assertEqual(caught.exception.code, air.E_AIRLOCK_FENCED)
        with self.assertRaisesRegex(air.TaintAirlockError, air.E_AIRLOCK_FENCED):
            controller.verify_admission(pending, "codex")
        with self.assertRaisesRegex(air.TaintAirlockError, air.E_AIRLOCK_FENCED):
            controller.admit_turn("acp", agent_id="agent:a", cwnd_sum=2)
        c = board.issue_lease("agent:c")
        self.assertEqual(board.agent_taint(c.author), air.UNTRUSTED_REPO)
        self.assertTrue(board.is_fenced(c.author))
        with self.assertRaisesRegex(blackboard.BlackboardError, blackboard.E_BB_FENCED):
            board.append("fact", c.author, {}, lease=c)
        with self.assertRaisesRegex(blackboard.BlackboardError, blackboard.E_BB_FENCED):
            board.claim("new", c.author, 100, lease=c)
        self.assertFalse(self.lock.is_fenced("agent:d"))
        self.lock.check_turn("agent:d")
        self.assertEqual(board.conn.execute(
            "SELECT holder FROM bb_claim WHERE holder IS NOT NULL").fetchall(), [("agent:d",)])
        self.assertEqual(board.conn.execute(
            "SELECT count(*) FROM bb_claim WHERE holder IS NULL AND lease_until_ms=0").fetchone(), (3,))

        self.assertEqual(event.retracted_ids, (x, y, z))
        self.assertEqual((event.phase, event.at_ms, event.entry_id), ("PRUNE", 1000, x))
        after = board.conn.execute("SELECT * FROM bb_entry ORDER BY entry_id").fetchall()
        self.assertEqual(after[:len(before)], before)
        added = board.read_since(before[-1][0])
        self.assertEqual([e["type"] for e in added], ["claim_audit"] * 3 + ["retraction"] * 3)
        self.assertCountEqual([e["body"]["holder"] for e in added[:3]], affected)
        for item, entry in zip((x, y, z), added[3:], strict=True):
            self.assertEqual(entry["body"], {"retracts": item, "source": x})
            self.assertEqual(entry["author"], "host:security")
            self.assertIn(item, board.ancestors(entry["entry_id"]))
            self.assertEqual(board.effective_taint(item), air.UNTRUSTED_REPO)
        self.assertEqual(air.untainted_ancestors(board, (x, y, z)), [root_clean])
        self.assertEqual(board.effective_taint(other_clean), 0)

        # A reader joining after the closure still inherits the fence.
        self.lock.record_context_read("agent:late", z)
        self.assertTrue(self.lock.is_fenced("agent:late"))
        self.assertEqual(self.lock.agent_taint("agent:late"), air.UNTRUSTED_REPO)
        self.lock.record_context_read("agent:late", other_clean, blackboard=board)
        self.assertTrue(board.is_fenced("agent:late"))
        self.assertEqual(board.agent_taint("agent:late"), air.UNTRUSTED_REPO)

    def test_invalid_system_lease_cannot_start_quarantine(self):
        with blackboard.Blackboard() as board:
            lease = board.issue_lease("agent:a")
            entry = board.append("fact", lease.author, {}, lease=lease)
            self.lock.record_context_read(lease.author, entry)
            board.revoke_lease(lease)
            with self.assertRaisesRegex(blackboard.BlackboardError, blackboard.E_BB_LEASE):
                self.lock.quarantine_tainted_entry(board, entry, labels=1, system_lease=lease)
            self.assertFalse(self.lock.is_fenced(lease.author))
            self.assertEqual(board.effective_taint(entry), 0)
            self.assertEqual(board.read_since(entry), [])


class ClearanceTests(unittest.TestCase):
    def setUp(self):
        self.now = 10_000
        self.agent_id = "agent:worker"
        key_type, _ = signing.signing_backend()
        self.agent, self.human = key_type.generate(), key_type.generate()
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "decisions.json"
        self.proposers = {"agent:wire": ("ed25519", public_key(self.agent))}
        self.request = dict(channel="tool", target_ref="export")
        self.lock = self.new_lock(self.human)

    def new_lock(self, approver):
        lock = air.TaintAirlock(
            clock_ms=lambda: self.now, trusted_proposers=self.proposers,
            trusted_approvers={"human:reviewer": ("ed25519", public_key(approver))},
            replay_ledger=effect_card.ApprovalReplayGate(self.path),
        )
        lock.ingest_untrusted(self.agent_id, air.UNTRUSTED_WEB)
        return lock

    def proposal(self, **changes):
        raw = air.build_security_card(
            self.agent_id, signer=self.agent, issued_at_ms=self.now, **(self.request | changes),
        )
        return effect_card.verify(effect_card.jcs_bytes(raw), trusted_proposers=self.proposers)

    def sign(self, card, key=None, **options):
        key = key or self.human
        return effect_card.sign_approval(card, key, approver=human_principal(key),
                                         issued_at_ms=self.now, **options)

    def blocked(self, card, approval, *, lock=None, **changes):
        with self.assertRaises(air.TaintAirlockError) as caught:
            (lock or self.lock).check_egress(
                self.agent_id, security_card=card, approval=approval, **(self.request | changes),
            )
        self.assertEqual(caught.exception.code, air.E_AIRLOCK_TAINTED_EGRESS)
        return caught.exception

    def test_verified_security_card_authorizes_one_effect_only(self):
        card = self.proposal()
        self.assertEqual(json.loads(card.canonical)["schema"], "csl.effect-card/v1")
        self.assertEqual(card.gate["kind"], "security")
        self.assertEqual(card.effect["action"], "wire.egress")
        self.assertEqual(card.effect["params"], dict(agent_id=self.agent_id, lineage_ids=[], **self.request))
        approval = self.sign(card)
        self.assertTrue(self.lock.check_egress(
            self.agent_id, security_card=card, approval=approval, **self.request,
        ))
        self.assertEqual(self.lock.agent_taint(self.agent_id), air.UNTRUSTED_WEB)
        self.assertEqual(len(json.loads(self.path.read_bytes())["consumed"]), 1)
        self.blocked(None, None)
        error = self.blocked(card, approval)
        self.assertEqual(error.__cause__.code, "E_CARD_APPROVAL_REPLAY")
        self.blocked(card, approval, lock=self.new_lock(self.human))

    def test_approval_cannot_be_redirected_or_rebound(self):
        card = self.proposal()
        approval = self.sign(card)
        self.blocked(card, approval, target_ref="different")
        self.blocked(card, approval, channel="route")
        other_lineage = self.proposal(lineage_ids=(9,))
        self.blocked(other_lineage, self.sign(other_lineage))
        self.blocked(self.proposal(), approval)
        self.blocked(card, None)
        self.blocked(None, approval)
        self.assertFalse(self.path.exists())

    def test_signed_network_gate_and_unrelated_action_do_not_clear_taint(self):
        params = self.proposal().effect["params"]
        for gate, action in (("network", "wire.egress"), ("security", "tool.request")):
            with self.subTest(gate=gate, action=action):
                raw = wire.build_permission_effect_card(
                    params, signer=self.agent, gate_kind=gate, action=action,
                    target_ref="export", issued_at_ms=self.now,
                )
                card = effect_card.verify(effect_card.jcs_bytes(raw), trusted_proposers=self.proposers)
                self.blocked(card, self.sign(card))
                self.assertFalse(self.path.exists())

    def test_agent_key_cannot_serve_as_the_trusted_human(self):
        card = self.proposal()
        error = self.blocked(card, self.sign(card, self.agent), lock=self.new_lock(self.agent))
        self.assertEqual(error.__cause__.code, "E_CARD_AGENT_APPROVER")

    def test_stale_card_precedes_new_discovery(self):
        old = self.proposal()
        self.now += 1
        self.lock.ingest_untrusted(self.agent_id, air.SECRET_ADJACENT)
        self.blocked(old, self.sign(old))
        self.assertFalse(self.path.exists())

    def test_expired_approval_on_fresh_card(self):
        card = self.proposal()
        approval = self.sign(card, ttl_ms=2)
        self.now += 3
        self.assertEqual(self.blocked(card, approval).__cause__.code, "E_CARD_EXPIRED")

    def test_deny_and_tampered_decision(self):
        card = self.proposal()
        denial = self.sign(card, decision="deny")
        changed = dict(json.loads(denial), decision="approve")
        self.assertEqual(self.blocked(card, changed).__cause__.code, "E_CARD_BAD_SIGNATURE")
        self.blocked(card, denial)
        self.assertEqual(len(json.loads(self.path.read_bytes())["consumed"]), 1)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
