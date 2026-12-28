"""Supervisory rung transitions, card admission and workspace dispatch."""

import hashlib, json, os, shutil, subprocess, unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import patch

from recursion_core.approvals import effect_card, principal_registry
from recursion_core.plugin_security import signing
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.gui import agent_stories, supervisory_rungs
from recursion_core.gui.supervisory_rungs import (
    SupervisoryRungController, SupervisoryRungError, check_card_payload_affordances, cluster_nodes,
)
from recursion_core.gui.workspace import VIEW_MODELS, Workspace
from recursion_core.gui.workspace_bridge import BadInput, WorkspaceBridge
from recursion_core.remote.device_state import DeviceBook
from recursion_core.remote.pairing import PairingGrant

SCHEMAS = Path(__file__).resolve().parents[4] / "schemas/control/v2"
RUNGS = ("R1_chat", "R2_exception_feed", "R3_semantic_zoom", "R4_mission_board")


def _story():
    return dict(id="st_0123456789abcdef", project_id="demo", author_principal="agent:builder",
                archetype="live_progress", body=dict(done=2, total=3, unit="checks"),
                created_at_ms=1, ring_state="needs_you", blocking_decision_ref="decision-1")


def _validator(schema):
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return None
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


class SupervisoryRungs(unittest.TestCase):
    def setUp(self):
        self.plane_b = []

    @contextmanager
    def _refused(self, error, code, snapshot):
        before, start = deepcopy(snapshot()), len(self.plane_b)
        with self.assertRaises(error) as caught:
            yield
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(snapshot(), before)
        self.assertEqual([event["code"] for event in self.plane_b[start:]], [code])

    def test_whatif_heatmap_logprob_rejected(self):
        """AT-W32B-02. Refuse banned keys before changing a card or publishing a story."""
        schema = json.loads((SCHEMAS / "agent-story.v1.json").read_text(encoding="ascii"))
        validator = _validator(schema)
        story = _story()
        if validator is not None:
            validator.validate(story)
        else:
            # With no patterns and a closed object, only listed keys can be admitted.
            self.assertIs(schema["additionalProperties"], False)
            self.assertFalse(schema.get("patternProperties"))
            self.assertLessEqual(set(story), schema["properties"].keys())
        feed = agent_stories.AgentStoryFeed(on_plane_b=self.plane_b.append)
        feed.publish(story)
        valid = {"plan_assumptions": [{"statement": "Tests run locally", "source_event_id": "e1"}]}
        self.assertEqual(check_card_payload_affordances(valid, on_plane_b=self.plane_b.append),
                         valid["plan_assumptions"])
        effect_card.assert_no_banned_affordances(valid, on_plane_b=self.plane_b.append)
        self.assertEqual(self.plane_b, [])

        code = "E_CARD_BANNED_AFFORDANCE"
        for key in ("whatif", "WhatIf", "heatmap", "logprob", "logprobs", "extraLOGprobDebug"):
            with self.subTest(key=key):
                for payload in ({**valid, key: True}, {"plan_assumptions": [{key: 1}]}):
                    with self._refused(SupervisoryRungError, code, lambda: payload):
                        check_card_payload_affordances(payload, on_plane_b=self.plane_b.append)
                    with self._refused(effect_card.EffectCardError, code, lambda: payload):
                        effect_card.assert_no_banned_affordances(payload, on_plane_b=self.plane_b.append)
                candidate = {**story, key: True}
                with self._refused(agent_stories.AgentStoryError, code, lambda: feed.stories):
                    feed.publish(candidate)
                if validator is None:
                    self.assertNotIn(key, schema["properties"])
                else:
                    self.assertFalse(validator.is_valid(candidate))

    def test_semantic_zoom_node_cap(self):
        """AT-W32B-09. The previous view survives overflow and Plane B carries a recovery cluster."""
        controller = SupervisoryRungController(initial_rung="R3_semantic_zoom", on_plane_b=self.plane_b.append)
        nodes = [{"id": f"agent:{i}"} for i in range(18)]
        rendered = controller.render_semantic_zoom(nodes[:12])
        self.assertEqual(rendered["visible_nodes"], 12)
        self.assertEqual(controller.snapshot()["visible_nodes"], 12)
        self.assertEqual(self.plane_b, [])
        with self._refused(SupervisoryRungError, "E_UX_NODE_CAP", controller.snapshot):
            controller.render_semantic_zoom(nodes)
        self.assertEqual(controller.snapshot()["visible_nodes"], 12)
        event = self.plane_b[-1]
        self.assertEqual((event["requested"], event["cap"]), (18, 15))
        self.assertLessEqual(len(event["clustered"]), 12)
        clustered = cluster_nodes(nodes)
        self.assertLessEqual(len(clustered), 12)
        self.assertEqual(clustered, cluster_nodes(deepcopy(nodes)))
        self.assertEqual(event["clustered"], clustered)
        self.assertEqual(clustered[:-1], nodes[:11])
        self.assertEqual(clustered[-1], {"kind": "cluster", "count": 7, "members": nodes[11:]})
        self.assertEqual(controller.render_semantic_zoom(nodes[:15])["visible_nodes"], 15)

    def test_rung_topology_and_hysteresis(self):
        self.assertEqual(supervisory_rungs.RUNG_ORDER, RUNGS)
        self.assertEqual(supervisory_rungs.RUNG_MAX_N, dict(zip(RUNGS, (1, 5, 20, 50))))
        controller = SupervisoryRungController()
        self.assertEqual(controller.observe(1, 0)["rung"], RUNGS[0])
        now = 1
        for count, target, hold in ((5, 1, 120), (20, 2, 120), (50, 3, 120),
                                    (20, 2, 600), (5, 1, 600), (1, 0, 600)):
            with self.subTest(count=count, hold=hold):
                previous = controller.telemetry_rung
                self.assertEqual(controller.observe(count, now)["rung"], previous)
                self.assertEqual(controller.observe(count, now + hold - 1)["rung"], previous)
                state = controller.observe(count, now + hold)
                self.assertEqual((state["rung"], state["n_agents"]), (RUNGS[target], count))
            now += hold + 1

    def test_diagnostic_windows_keep_newest_events_without_losing_callbacks(self):
        controller = SupervisoryRungController(on_plane_b=self.plane_b.append)
        for _ in range(520):
            with self.assertRaises(SupervisoryRungError):
                controller.pin("invalid")
        self.assertTrue(controller.observe(1, 1, alarm_rate_per_hr=7)["alarm_budget_exceeded"])
        self.assertEqual(len(self.plane_b), 521)
        self.assertEqual(controller.plane_b_events, self.plane_b[-512:])
        self.assertEqual(controller.plane_b_events[-1]["code"], "E_UX_ALARM_BUDGET")
        self.assertEqual(controller.active_rung, RUNGS[0])

    def test_over_budget_metrics_do_not_freeze_escalation(self):
        controller = SupervisoryRungController(on_plane_b=self.plane_b.append)
        for i, rung in enumerate(RUNGS):
            state = controller.observe(30 + i, i * 120, alarm_rate_per_hr=7, escalations_per_agent_hr=0.14)
            self.assertTrue(state.pop("alarm_budget_exceeded"))
            self.assertEqual(state, controller.snapshot())
            self.assertEqual((state["rung"], state["n_agents"]), (rung, 30 + i))
            self.assertEqual((state["alarm_rate_per_hr"], state["escalations_per_agent_hr"]), (6, 0.12))
            self.assertEqual(self.plane_b[-1], dict(code="E_UX_ALARM_BUDGET", alarm_rate_per_hr=7,
                                                    escalations_per_agent_hr=0.14, over_budget=True))
            for key, value in (("alarm_rate_per_hr", 7), ("escalations_per_agent_hr", 0.14)):
                with self.assertRaisesRegex(SupervisoryRungError, "E_UX_ALARM_BUDGET"):
                    supervisory_rungs.validate_rung_state(dict(state, **{key: value}))
        for invalid in (dict(n_agents=True), dict(n_agents=51), dict(now_s=359), dict(ut_ratio=-1),
                        dict(alarm_rate_per_hr=float("inf")), dict(escalations_per_agent_hr=False)):
            with self.assertRaises(SupervisoryRungError):
                controller.observe(**dict({"n_agents": 1, "now_s": 500}, **invalid))
            self.assertEqual(controller.snapshot(), state)
        self.assertEqual(controller.observe(33, 361), controller.snapshot())

    def test_interrupted_holds_restart_in_both_directions(self):
        controller = SupervisoryRungController()
        for now, count, index in ((0, 5, 0), (119, 1, 0), (120, 5, 0), (239, 5, 0), (240, 5, 1),
                                  (241, 1, 1), (840, 5, 1), (841, 1, 1), (1440, 1, 1), (1441, 1, 0)):
            self.assertEqual(controller.observe(count, now)["rung"], RUNGS[index], now)

    def test_lease_snapshot_counts_distinct_live_agents(self):
        controller = SupervisoryRungController(lease_window_s=60)
        leases = [
            {"agent_id": "agent:a", "last_seen_s": 40}, {"agent_id": "agent:a", "last_seen_s": 100},
            {"agent_id": "agent:b", "last_seen_ms": 99_000}, {"agent_id": "agent:c", "last_seen_s": 39},
            {"agent_id": "agent:d", "last_seen_s": 101}, {"agent_id": "agent:e", "last_seen_s": 90, "revoked": True},
            {"agent_id": "agent:f", "last_seen_s": 90, "expires_at_s": 99},
        ]
        self.assertEqual(controller.count_live_leases(leases, 100), 2)
        self.assertEqual(controller.count_live_leases(lambda: leases, 100), 2)

    def test_lease_objects_mix_with_dicts_and_refuse_malformed_samples(self):
        from recursion_core.fleet.blackboard import BBLease

        controller = SupervisoryRungController(on_plane_b=self.plane_b.append)
        lease = BBLease("agent:a", 1, 100_000, "first")
        leases = [lease, asdict(lease), BBLease("human:b", 1, 101_000, "second"),
                  SimpleNamespace(author="agent:c", expires_at_ms=101_000, last_seen_ms=40_000)]
        for flag in (dict(revoked=True), dict(live=False), dict(active=False), dict(last_seen_s=39)):
            leases.append(SimpleNamespace(author="agent:d", expires_at_ms=101_000, **flag))
        self.assertEqual(controller.count_live_leases(leases, 100), 2)
        self.assertEqual(controller.count_live_leases(lambda: iter(leases), 100.001), 0)
        for item in (1, "agent:a", None, {}, {"author": "agent:a"}, {"last_seen_s": 3},
                     SimpleNamespace(author="agent:a"), SimpleNamespace(expires_at_ms=123),
                     BBLease("agent:b", 1, True, "bad"), BBLease("agent:c", 1, float("nan"), "bad"),
                     SimpleNamespace(author="agent:z", expires_at_ms=123, last_seen_s=float("inf"))):
            with self.subTest(item=item), self._refused(SupervisoryRungError, "E_UX_NODE_CAP", controller.snapshot):
                controller.count_live_leases([lease, item], 100)

    @unittest.skipUnless(os.environ.get("WAVE3B_CONTRACT_OVERLAY") == "1", "requires W3.2a fleet contract overlay")
    def test_fleet_bus_lease_snapshot_overlay(self):
        from recursion_core.fleet.blackboard import Blackboard

        controller = SupervisoryRungController()
        now = 0
        with Blackboard(clock_ms=lambda: now * 1000) as board:
            def snapshot():
                return [asdict(lease) for lease in board._leases.values()]

            for author in ("agent:a", "agent:b", "agent:c", "agent:d", "agent:e", "agent:a", "human:reviewer"):
                board.issue_lease(author, ttl_ms=120_000)
            board.revoke_lease(board.issue_lease("agent:retired"))
            for now, expected, index in ((0, 5, 0), (119, 5, 0), (120, 5, 1), (121, 0, 1), (721, 0, 0)):
                count = controller.count_live_leases(snapshot, now)
                self.assertEqual(count, expected)
                self.assertEqual(controller.count_live_leases(board, now), expected)
                self.assertEqual(controller.count_live_leases(lambda: board._leases.values(), now), expected)
                self.assertEqual(controller.observe(count, now)["rung"], RUNGS[index])

    def test_pin_up_and_down_preserves_exception_header_and_telemetry(self):
        controller = SupervisoryRungController(initial_rung=RUNGS[1])
        for index in (3, 0):
            state = controller.pin(RUNGS[index])
            self.assertEqual(state["rung"], RUNGS[index])
            self.assertIs(state["pinned"], True)
            self.assertIs(controller.exception_header_visible, True)
            self.assertEqual(controller.telemetry_rung, RUNGS[1])
        controller.observe(20, 0)
        self.assertEqual(controller.observe(20, 120)["rung"], RUNGS[0])
        restored = controller.unpin()
        self.assertIs(restored["pinned"], False)
        self.assertEqual(restored["rung"], RUNGS[2])
        self.assertIs(controller.exception_header_visible, True)

    def test_r4_shed_load_cue_does_not_pause(self):
        controller = SupervisoryRungController(initial_rung=RUNGS[3], on_plane_b=self.plane_b.append)
        for now, utilization in ((0, 0.71), (899, 0.70), (900, 0.71), (1799, 0.71)):
            controller.observe(50, now, ut_ratio=utilization)
            self.assertIs(controller.shed_load_cue, False)
        self.assertEqual(self.plane_b, [])
        controller.observe(50, 1800, ut_ratio=0.71)
        self.assertIs(controller.shed_load_cue, True)
        self.assertIs(controller.auto_paused, False)
        self.assertEqual(len(self.plane_b), 1)
        event = self.plane_b[0]
        self.assertEqual(event["code"], "E_JHM3_UT_CEILING")
        self.assertIs(event["shed_load_cue"], True)
        self.assertIs(event["auto_paused"], False)
        controller.observe(50, 1801, ut_ratio=0.71)
        self.assertEqual(len(self.plane_b), 1)
        controller.observe(50, 1802, ut_ratio=0.70)
        self.assertIs(controller.shed_load_cue, False)

    def test_rung_snapshots_match_schema(self):
        schema = json.loads((SCHEMAS / "supervisory-rung.v1.json").read_text(encoding="ascii"))
        validator = _validator(schema)
        if validator is None:
            self.skipTest("optional jsonschema is required for Draft 2020-12 rung validation")
        controller = SupervisoryRungController()
        for rung in RUNGS:
            validator.validate(controller.pin(rung))
        self.assertFalse(validator.is_valid(dict(controller.snapshot(), visible_nodes=16)))


class SupervisoryWorkspace(unittest.TestCase):
    def setUp(self):
        self.bridge = WorkspaceBridge(None)
        self.workspace = Workspace(None, bridge=self.bridge)

    def test_supervisory_view_model_and_pin(self):
        self.assertEqual(VIEW_MODELS, ("runs", "sessions", "start", "approvals", "plugins", "supervisory"))
        self.assertEqual(self.workspace.view_models(), VIEW_MODELS)
        initial = self.bridge.dispatch("supervisory.snapshot", {})
        self.assertEqual(initial["code"], "ok")
        self.assertEqual((initial["rung"]["rung"], initial["stories"]), (RUNGS[0], []))
        self.assertEqual(initial["header"], "Nothing needs you")
        self.assertIs(initial["exception_header_visible"], True)
        self.assertEqual(self.workspace.supervisory_view_model(), dict(initial, view="supervisory"))
        pinned = self.bridge.dispatch("supervisory.pin", {"rung": RUNGS[2]})
        self.assertIs(pinned["rung"]["pinned"], True)
        model = self.workspace.supervisory_view_model()
        self.assertEqual(model["rung"]["rung"], RUNGS[2])
        self.assertIs(model["exception_header_visible"], True)
        with self.assertRaises(BadInput) as caught:
            self.bridge.dispatch("supervisory.pin", {"rung": "invalid"})
        self.assertEqual(caught.exception.code, "E_UX_NODE_CAP")
        self.assertEqual(self.workspace.supervisory_view_model(), model)
        self.assertEqual(self.bridge._rungs.plane_b_events[-1]["code"], "E_UX_NODE_CAP")
        self.bridge.dispatch("supervisory.pin", {"rung": None})
        self.assertEqual(self.bridge.dispatch("supervisory.snapshot", {}), initial)

    def test_story_reply_and_phone_projection(self):
        story = _story()
        published = self.bridge.dispatch("supervisory.story.publish", {"story": story})
        self.assertEqual(published["story"], story)
        model = self.workspace.supervisory_view_model()
        self.assertEqual(model["header"], "One thing needs you")
        model["stories"][0]["body"]["done"] = 99
        self.assertEqual(self.workspace.supervisory_view_model()["stories"], [story])
        self.bridge._principals.register_human("human:reviewer", "A" * 43)
        reply = self.bridge.dispatch("supervisory.story.reply", {
            "story_id": story["id"], "text": "approve", "author_principal": "human:reviewer",
        })
        self.assertEqual(reply["kind"], "user_message")
        self.assertIs(reply["is_approval"], False)
        self.assertFalse(self.bridge._principals._consumed_signoffs)
        book = self.bridge._mobile.device_book
        grant = PairingGrant("offer", "phone", "Phone", ("read",), book.clock())
        book.add(grant, expires_at=grant.redeemed_at + 60)
        projected = self.bridge.dispatch("supervisory.mobile.project", {
            "device_id": "phone", "cards": [{"gate_kind": "merge"}],
        })
        self.assertEqual(projected["stories"], [story])
        self.assertIs(projected["cards"][0]["can_decide"], False)

    def test_workspace_story_actions_and_injected_services(self):
        posts, events = [], []
        book = DeviceBook(clock=lambda: 10)
        book.add(PairingGrant("offer", "phone", "Phone", ("read",), 10), expires_at=70)
        bridge = WorkspaceBridge(None, blackboard=posts, device_book=book, on_plane_b=events.append,
                                 default_human_principal="human:reader")
        story = _story()
        key = {"story_id": story["id"]}
        dispatch = bridge.dispatch
        self.assertIsNone(dispatch("supervisory.story.open", key)["story"])
        self.assertEqual(dispatch("supervisory.story.pin", dict(key, pinned=True)),
                         dict(key, code="ok", pinned=True, updated=False))
        dispatch("supervisory.story.publish", {"story": story})
        opened = dispatch("supervisory.story.open", key)
        self.assertEqual(opened, dict(key, code="ok", story=story))
        opened["story"]["body"]["done"] = 999
        self.assertEqual(dispatch("supervisory.story.pin", dict(key, pinned=True)),
                         dict(key, code="ok", pinned=True, updated=True))
        self.assertTrue(dispatch("supervisory.story.open", key)["story"]["pinned"])
        self.assertTrue(dispatch("supervisory.mobile.action", dict(device_id="phone", requested_scope="read"))["accepted"])
        self.assertEqual(dispatch("supervisory.observe", dict(n_agents=8, now_s=0))["n_agents"], 8)
        self.assertEqual(dispatch("supervisory.quiet.schedule", dict(banner={"id": "a"}, ui_state={}, now_s=0))["state"], "SHOWN")
        projected = dispatch("supervisory.mobile.project", {"device_id": "phone", "now_s": 10})
        self.assertEqual(projected["stories"], [dict(story, pinned=True)])
        reply = dict(key, text="approve", is_approval=True)
        answer = dispatch("supervisory.story.reply", reply)
        self.assertEqual(answer["author"], "human:reader")
        self.assertFalse(answer["is_approval"])
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
            dispatch("supervisory.story.reply", dict(reply, author_principal="human:other"))
        bridge._principals.register_human("human:other", "A" * 43)
        bridge._principals.register_agent("agent:writer", "B" * 42 + "A")
        self.assertEqual(dispatch("supervisory.story.reply", dict(reply, author_principal="agent:writer"))["author"],
                         "agent:writer")
        self.assertEqual(dispatch("supervisory.story.reply", dict(reply, author_principal="human:other"))["author"],
                         "human:other")
        self.assertEqual(dispatch("supervisory.feed.save", key), dict(key, code="ok", saved=True))
        self.assertEqual(bridge._stories.bookmarks, {story["id"]})
        post = {"project_id": "demo", "body": {"note": "review"}}
        self.assertEqual(dispatch("supervisory.feed.post", post), {"code": "ok", "project_id": "demo", "posted": True})
        self.assertEqual(posts, [post["body"]])
        self.assertIsNot(posts[0], post["body"])
        self.assertEqual(events, [])
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
            self.bridge.dispatch("supervisory.story.reply", reply)
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
            dispatch("supervisory.story.reply", dict(reply, author_principal="human:-"))
        with self.assertRaisesRegex(BadInput, "E_UX_NODE_CAP"):
            dispatch("supervisory.pin", {"rung": "missing"})
        self.assertEqual([event["code"] for event in events], ["E_UX_NODE_CAP"])
        for op, params, field in (("story.open", {"story_id": "bad"}, "story_id"),
                                  ("story.pin", dict(key, pinned=1), "pinned"), ("feed.save", {}, "story_id"),
                                  ("feed.post", dict(post, project_id="Bad"), "project_id"),
                                  ("feed.post", dict(post, body=[]), "body")):
            with self.subTest(op=op), self.assertRaisesRegex(BadInput, field):
                dispatch("supervisory." + op, params)

    def test_workspace_decisions_bind_reread_aliases_and_forward_refusals(self):
        events = []
        now = 10
        bridge = WorkspaceBridge(None, clock=lambda: now, on_plane_b=events.append, signoff_verifier=lambda *a: True)
        digest = "sha256:" + "a" * 64
        binding = dict(principal_id="human:reader", card_digest=digest, params_digest=digest)
        bridge._principals.register_human("human:reader", "A" * 43)
        nonces = iter(map(str, range(20)))

        def decide(**fields):
            sample = dict(binding, decision="approve", dwell_ms=1, sig_b64u="A" * 86, nonce=next(nonces),
                          user_presence_attested=True)
            return bridge.dispatch("supervisory.card.decide", dict(sample, **fields))

        with self.assertRaisesRegex(BadInput, "E_HEM05_REREAD_REQUIRED"):
            decide()
        for expected in ("ARMED", "ARMED", "COOLDOWN"):
            bridge.dispatch("supervisory.card.visible", dict(binding, now_ms=0))
            self.assertEqual(decide(dwell_ms=99999, now_ms=9999999)["state"], expected)
        now = 69.999
        with self.assertRaisesRegex(BadInput, "E_HEM05_SURGE_COOLDOWN"):
            decide(now_ms=9999999)
        now = 70
        self.assertEqual(decide(reread_scrolled=True, reread_suffix="aaaaaa")["state"], "ARMED")
        now = 71
        changed = dict(reread_scrolled=True, params_digest="sha256:" + "b" * 64)
        for aliases in ({"typed_digest_suffix": "bbbbbb", "reread_suffix": "aaaaaa"},
                        {"reread_suffix": 123456}, {"reread_suffix": "aaaaaa"}):
            with self.assertRaisesRegex(BadInput, "E_CARD_DIGEST_MISMATCH"):
                decide(**changed, **aliases)
        with self.assertRaisesRegex(BadInput, "E_CARD_DIGEST_MISMATCH"):
            decide(**changed, typed_digest_suffix="bbbbbb")
        now = 72
        self.assertEqual(decide(reread_scrolled=True, reread_suffix="aaaaaa",
                                typed_digest_suffix="aaaaaa")["code"], "ok")
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
            decide(principal_id="agent:writer")
        self.assertEqual([e["code"] for e in events], ["E_HEM05_REREAD_REQUIRED", "E_HEM05_SURGE_COOLDOWN"] +
                         ["E_CARD_DIGEST_MISMATCH"] * 4 + ["E_CARD_AGENT_APPROVER"])

    def test_signoff_nonce_commits_only_after_fatigue_admission(self):
        now, events, decide, digest = 10, [], "supervisory.card.decide", "sha256:" + "a" * 64
        bridge = WorkspaceBridge(None, clock=lambda: now, on_plane_b=events.append, signoff_verifier=lambda *a: True)
        bridge._principals.register_human("human:reader", "A" * 43)
        bridge._principals.register_agent("agent:writer", "B" * 42 + "A")
        card = dict(principal_id="human:reader", card_digest=digest, params_digest=digest)
        approve = lambda nonce, **extra: dict(card, decision="approve", dwell_ms=1, sig_b64u="A" * 86, nonce=nonce,
                                              user_presence_attested=True, issued_at_ms=10000, **extra)
        with self.assertRaisesRegex(BadInput, "E_HEM05_REREAD_REQUIRED"): bridge.dispatch(decide, approve("vis-1"))
        self.assertEqual(len(bridge._principals._consumed_signoffs), 0)
        bridge.dispatch("supervisory.card.visible", card)
        self.assertEqual(bridge.dispatch(decide, approve("vis-1"))["state"], "ARMED")
        self.assertEqual(len(bridge._principals._consumed_signoffs), 1)
        rows_after_one = deepcopy(bridge._hem05._rows)
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"): bridge.dispatch(decide, approve("vis-1"))
        self.assertEqual(bridge._hem05._rows, rows_after_one)
        for nonce, expected in (("fast-2", "ARMED"), ("fast-3", "COOLDOWN")):
            bridge.dispatch("supervisory.card.visible", card)
            self.assertEqual(bridge.dispatch(decide, approve(nonce))["state"], expected)
        now = 69.999
        with self.assertRaisesRegex(BadInput, "E_HEM05_SURGE_COOLDOWN"): bridge.dispatch(decide, approve("retry-cd"))
        now = 70
        for bad, code in ((dict(reread_scrolled=False, reread_suffix="aaaaaa"), "E_HEM05_REREAD_REQUIRED"),
                          (dict(reread_scrolled=True, reread_suffix="bbbbbb"), "E_CARD_DIGEST_MISMATCH")):
            with self.assertRaisesRegex(BadInput, code): bridge.dispatch(decide, approve("retry-cd", **bad))
        self.assertEqual(len(bridge._principals._consumed_signoffs), 3)
        self.assertEqual(bridge.dispatch(decide, approve("retry-cd", reread_scrolled=True, reread_suffix="aaaaaa"))["state"], "ARMED")
        self.assertEqual(len(bridge._principals._consumed_signoffs), 4)
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
            bridge.dispatch(decide, approve("retry-cd", reread_scrolled=True, reread_suffix="aaaaaa"))
        bad_bridge = WorkspaceBridge(None, clock=lambda: 10, signoff_verifier=lambda *a: False)
        bad_bridge._principals.register_human("human:reader", "A" * 43)
        bad_bridge._principals.register_agent("agent:writer", "B" * 42 + "A")
        bad_bridge.dispatch("supervisory.card.visible", card)
        before = deepcopy((bad_bridge._hem05._rows, bad_bridge._hem05._visible, bad_bridge._hem05._last_now_ms))
        for bad in (approve("bad-sig"), dict(approve("agent"), principal_id="agent:writer"),
                    dict(approve("no-pres"), user_presence_attested=False), dict(approve("who"), principal_id="human:ghost")):
            with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"): bad_bridge.dispatch(decide, bad)
        self.assertEqual((bad_bridge._hem05._rows, bad_bridge._hem05._visible, bad_bridge._hem05._last_now_ms), before)
        self.assertFalse(bad_bridge._principals._consumed_signoffs)
        gate_bar = Barrier(4, timeout=10)
        race = WorkspaceBridge(None, clock=lambda: 10, signoff_verifier=lambda *a: (gate_bar.wait(), True)[1])
        race._principals.register_human("human:reader", "A" * 43)
        race.dispatch("supervisory.card.visible", card)
        def submit(_):
            try: return race.dispatch(decide, approve("race-1"))["state"]
            except BadInput as exc: return exc.code
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertCountEqual(pool.map(submit, range(4)), ["ARMED"] + ["E_CARD_AGENT_APPROVER"] * 3)
        self.assertEqual((len(race._principals._consumed_signoffs), len(race._hem05._rows["human:reader"][0])), (1, 1))

    def test_card_registration_digest_and_default_human_boundaries(self):
        events = []
        bridge = WorkspaceBridge(None, default_human_principal="human:local", on_plane_b=events.append)
        visible, decide = "supervisory.card.visible", "supervisory.card.decide"
        card = dict(card_digest="sha256:" + "a" * 64, params_digest="sha256:" + "b" * 64)
        gate = bridge._hem05
        for pid in [f"human:alice{i}" for i in range(6)] + ["human:nobody", "agent:alice", None]:
            for op, decision in [(visible, None), (decide, "approve"), (decide, "deny")]:
                with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
                    bridge.dispatch(op, dict(card, principal_id=pid, decision=decision))
        self.assertEqual([e["code"] for e in events], ["E_CARD_AGENT_APPROVER"] * 27)
        self.assertFalse(gate._rows or gate._visible or gate._last_now_ms)
        local = dict(card, principal_id="human:local")
        for op in (visible, decide):
            for digest in (None, "", " ", "bad", "sha256:" + "A" * 64):
                sample = dict(local, decision="deny")
                if digest is None:
                    del sample["params_digest"]
                else:
                    sample["params_digest"] = digest
                with self.assertRaisesRegex(BadInput, "E_CARD_DIGEST_MISMATCH"):
                    bridge.dispatch(op, sample)
        self.assertFalse(gate._rows or gate._visible or gate._last_now_ms)
        bridge.dispatch(visible, local)
        self.assertEqual(bridge.dispatch(decide, dict(local, decision="deny"))["decision"], "deny")
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
            bridge.dispatch(decide, dict(local, decision="approve"))
        bridge._principals.register_human("human:local", "A" * 43)
        for signoff in (None, {}, [], dict(sig_b64u="A" * 86, user_presence_attested=True, nonce="a")):
            with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
                bridge.dispatch(decide, dict(local, decision="approve", signoff=signoff, dwell_ms=1))
        self.assertFalse(gate._rows)

    def test_default_gate_uses_monotonic_elapsed_time(self):
        with patch("time.time", return_value=200) as wall, patch("time.monotonic", return_value=10) as elapsed:
            bridge = WorkspaceBridge(None, signoff_verifier=lambda *a: True)
            bridge._principals.register_human("human:reader", "A" * 43)
            card = dict(principal_id="human:reader", card_digest="sha256:" + "a" * 64, params_digest="sha256:" + "b" * 64)
            bridge.dispatch("supervisory.card.visible", card)
            wall.return_value, elapsed.return_value = 100, 11
            approve = dict(card, decision="approve", dwell_ms=50000, user_presence_attested=True, nonce="a",
                           sig_b64u="A" * 86, issued_at_ms=100000)
            self.assertEqual(bridge.dispatch("supervisory.card.decide", approve)["state"], "ARMED")
            self.assertEqual(bridge._hem05._rows["human:reader"], ([11000], None))

    def test_desktop_card_round_trip(self):
        from recursion_core.gui.tests.test_agent_stories_bridge import _decision
        if shutil.which("node") is None:
            self.skipTest("node is required for desktop card round-trip")
        pid, now = "human:reader", 10
        registry, verifier, events = principal_registry.PrincipalRegistry(), None, []
        if signing.backend_available():
            _, secret = registry.generate_keypair(pid)
        else:
            registry.register_human(pid, "A" * 43)
            secret = lambda msg: hashlib.sha512(msg).digest()
            verifier = lambda key, sig, msg: hashlib.sha512(msg).hexdigest() == sig
        bridge = WorkspaceBridge(None, principals=registry, clock=lambda: now, signoff_verifier=verifier,
                                 on_plane_b=events.append)
        feed = bridge._stories
        sid = feed.publish(_decision())["id"]
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["header"], "One thing needs you")
        model = dict(story_id=sid, card_id="card-1", card_digest="sha256:" + "a" * 64,
                     params_digest="sha256:" + "b" * 58 + "12abcd")
        signoffs = []
        for nonce in ("one", "two", "three", "four"):
            frame = registry.signoff_message(pid, model["card_digest"], "approve", nonce,
                                             issued_at_ms=10000, params_digest=model["params_digest"])
            signoffs.append(dict(sig_b64u=registry.sign_bytes(secret, frame), nonce=nonce, issued_at_ms=10000,
                                 user_presence_attested=True))
        script = """
          import { readFileSync } from "node:fs";
          import { fakeDocument as doc } from "./desktop/tests/js/support.mjs";
          import { renderEffectCard } from "./desktop/ui/js/effect_card.js";
          import { makeSupervisoryActions, toWorkspaceSupervisoryDispatch } from "./desktop/ui/js/actions.js";
          globalThis.document = doc;
          const [principal_id, model, signatures] = JSON.parse(readFileSync(0, "utf8"));
          const actions = makeSupervisoryActions(() => "cmd"), requests = [];
          const send = (name, data) => requests.push(toWorkspaceSupervisoryDispatch(actions[name]({ principal_id, ...data })));
          for (const hem05_state of ["ARMED", "ARMED", "ARMED", "REREAD"]) {
            const root = doc.createElement("aside");
            renderEffectCard({ ...model, hem05_state, action: "Apply", target: {}, binding: {}, params_rows: [] }, root, {
              onVisible: (data) => send("card.visible", data),
              onDecision: (data) => send("card.decide", { ...data, signoff: data.decision === "approve" ? signatures.shift() : undefined }),
            });
            const children = root.children[0].children, [deny, approve] = children.at(-1).children;
            if (hem05_state === "REREAD") {
              await deny.click();
              const table = children.find((el) => el.listeners.has("scroll"));
              Object.assign(table, { scrollTop: 20, clientHeight: 80, scrollHeight: 100 });
              table.listeners.get("scroll")[0]();
              const input = children.find((el) => el.tagName === "LABEL").children[0];
              input.value = model.params_digest.slice(-6);
              input.listeners.get("input")[0]();
            }
            await approve.click();
          }
          process.stdout.write(JSON.stringify(requests));
        """
        raw = subprocess.check_output(["node", "--input-type=module", "-e", script], cwd=SCHEMAS.parents[2],
                                      input=json.dumps([pid, model, signoffs]).encode(), timeout=30)
        requests, states = json.loads(raw), []
        self.assertEqual(len(requests), 9)
        for i, request in enumerate(requests):
            now = 10 if i < 6 else 70
            result = bridge.dispatch(**request)
            if i == 1:
                self.assertIs(result["story_resolved"], True)
                self.assertEqual(feed.get(sid)["ring_state"], "seen")
                self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["header"], "Nothing needs you")
            if "state" in result:
                states.append(result["state"])
        self.assertEqual(states, ["ARMED", "ARMED", "COOLDOWN", "REREAD", "ARMED"])
        self.assertEqual(requests[-1]["params"]["typed_digest_suffix"], "12abcd")
        self.assertEqual(len(registry._consumed_signoffs), 4)
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
            bridge.dispatch(**requests[-1])
        self.assertEqual([e["code"] for e in events], ["E_CARD_AGENT_APPROVER"])
        for i in range(512):
            feed.publish(dict(_story(), id=f"st_{i:016x}"))
        self.assertIsNone(feed.get(sid))

    def test_stories_need_real_provenance_through_bridge(self):
        def story(index, **changes):
            return dict(_story(), id=f"st_{index:016x}", **changes)

        line = b"source text"
        quote = story(1, archetype="source_quote_in_place", body=dict(source_ref="path", line_start=1, line_end=1,
                       quote_digest="sha256:" + hashlib.sha256(line).hexdigest()))
        link = story(2, synthesis_links=[dict(to_project_id="peer", basis_event_id="e1", target_basis_event_id="e2")])
        finding = story(3, ring_state="eureka", archetype="evidence_converge_eureka",
                        body=dict(finding_ref="f", sources=[{"span_ref": "s"}]))
        calls = []

        def read(ref, start, end):
            calls.append((ref, start, end, backed._lock._is_owned(), backed._stories._lock._is_owned()))
            return line

        backed = WorkspaceBridge(None, source_reader=read, convergence_records={"f"},
                                 project_events={"demo": {"e1"}, "peer": {"e2"}})
        for item, code in ((quote, "E_CARD_UNSOURCED_FIELD"), (link, "E_STORY_SYNTHESIS_UNBACKED"),
                           (finding, "E_STORY_STATE_UNBOUND")):
            with self.subTest(code=code), self.assertRaisesRegex(BadInput, code):
                self.bridge.dispatch("supervisory.story.publish", {"story": item})
            result = backed.dispatch("supervisory.story.publish", {"story": item})
            self.assertEqual(result["story"], item)
        self.assertEqual(calls, [("path", 1, 1, False, False)])
        self.assertEqual(self.bridge.dispatch("supervisory.snapshot", {})["stories"], [])

    def test_phone_admission_runs_outside_locks_on_a_snapshot(self):
        ownership = []

        def admit(device, scope):
            ownership.append([obj._lock._is_owned() for obj in (bridge, bridge._mobile, bridge._stories)])
            bridge.dispatch("supervisory.story.pin", {"story_id": _story()["id"], "pinned": True})
            return device == "phone" and scope == "read"

        bridge = WorkspaceBridge(None, device_book=SimpleNamespace(admit=admit))
        bridge.dispatch("supervisory.story.publish", {"story": _story()})
        projected = bridge.dispatch("supervisory.mobile.project", {"device_id": "phone"})
        self.assertEqual(ownership, [[False] * 3])
        self.assertEqual(projected["stories"], [_story()])
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["stories"], [dict(_story(), pinned=True)])

    def test_verdict_requires_all_factors(self):
        metrics = dict(merged_changes=10, surviving_changes=10, changed_lines=100, rework_lines=0,
                       reviewed=1000, injected=30, detected=30, operator_alarms_per_hr=6,
                       agent_escalations_per_hr=[0.1])
        self.assertIs(self.bridge.dispatch("supervisory.jhm3.verdict", metrics)["passed"], True)
        for key in ("s_min", "r_max", "aor_min", "alpha_aor", "survival_horizon_s", "unknown"):
            with self.subTest(key=key), self.assertRaisesRegex(BadInput, "^params$"):
                self.bridge.dispatch("supervisory.jhm3.verdict", {**metrics, key: 0.5})
        metrics["operator_alarms_per_hr"] = 7
        verdict = self.bridge.dispatch("supervisory.jhm3.verdict", metrics)
        self.assertIs(verdict["passed"], False)
        self.assertEqual(verdict["reasons"], ["F3"])
