"""Acceptance tests for story provenance, phone triage and quiet delivery."""

from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import unittest
from unittest import mock

from recursion_core.approvals import effect_card
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.gui.agent_stories import (
    HELPERS_CAPTION, AgentStoryError, AgentStoryFeed, QuietWindowScheduler,
    calm_exception_header, first_jump_target, story_from_storm_overlap, validate_story,
)
from recursion_core.gui.jhm3_monitor import Jhm3Monitor, Jhm3MonitorError
from recursion_core.gui.mobile_bridge import SYSTEM_FONT_STACK, MobileBridge, MobileBridgeError, assert_no_external_assets
from recursion_core.gui.workspace_bridge import BadInput, WorkspaceBridge
from recursion_core.plugin_security import signing
from recursion_core.remote import device_state, pairing, rights

SCHEMA = json.loads((Path(__file__).resolve().parents[4] / "schemas/control/v2/agent-story.v1.json").read_bytes())


def _story(**changes):
    story = dict(id="st_0123456789abcdef", project_id="alpha", author_principal="agent:builder",
                 created_at_ms=100, ring_state="unseen", archetype="digest_list",
                 body={"items": [{"event_id": "a1", "label": "Tests completed"}]})
    return dict(story, **changes)


def _decision():
    options = [dict(option_id=name, params_digest="sha256:" + digit * 64,
                    gain=[dict(kind="tests_delta", value=tests, source_event_id="a1")],
                    cost=[dict(kind="files_touched", value=files, source_event_id="a2")])
               for name, digit, tests, files in (("apply", "1", 3, 2), ("keep", "2", 0, 0))]
    return _story(ring_state="needs_you", blocking_decision_ref="decision-1",
                  archetype="conflict_overlap_decision", body={"effect_card_ref": "card-1", "options": options})


def _eureka():
    return _story(ring_state="eureka", archetype="evidence_converge_eureka",
                  body={"sources": [{"span_ref": "span-1"}], "finding_ref": "finding-1"})


def _pair_phone(clock):
    offers = pairing.OfferBook(clock=clock)
    offer = offers.issue(scopes=pairing.DEVICE_SCOPES, label="Phone")
    grant = offers.redeem(offer.offer_id, offer.code, source="local")
    book = device_state.DeviceBook(clock=clock)
    record = book.add(grant, expires_at=clock() + pairing.PAIRING_MAX_AGE_S)
    return book, record.device_id


class AgentStoriesBridgeTests(unittest.TestCase):
    def setUp(self):
        self.plane_b = []

    @contextmanager
    def _refused(self, error_type, code):
        start = len(self.plane_b)
        with self.assertRaises(error_type) as caught:
            yield caught
        self.assertEqual(caught.exception.code, code)
        self.assertEqual([event["code"] for event in self.plane_b[start:]], [code])

    def test_forged_narration_card_refused(self):
        """AT-W32B-01. Narration cannot replace a decision or bypass redaction."""
        feed = AgentStoryFeed(on_plane_b=self.plane_b.append)
        forged = "E_EFFECT_CARD_NARRATION_FORGED"
        collapsed = dict(label="agent narration (unverified)", default_collapsed=True,
                         lines=["I suggest the first option."])

        def assert_publish_refused(story):
            original = deepcopy(story)
            with self._refused(AgentStoryError, forged):
                feed.publish(story)
            self.assertEqual(feed.stories, [])
            self.assertIs(self.plane_b[-1]["card_digest_mismatch"], True)
            self.assertIs(self.plane_b[-1]["approve_disabled"], True)
            self.assertEqual(story, original)

        for gate in ("security", "merge", " SECURITY ", " mErGe "):
            story = _decision()
            body = story["body"]
            body.update(gate={"kind": gate}, narration={"policy": "redacted"})
            self.assertEqual(validate_story(story), story)
            effect_card.validate_card_narration(body)
            with self.subTest(gate=gate, replacement="options"):
                assert_publish_refused(dict(story, body=dict(body, options="Choose apply.")))
            with self.subTest(gate=gate, replacement="card"):
                without_card = dict(body)
                del without_card["effect_card_ref"]
                assert_publish_refused(dict(story, body=without_card))
            for narration in (
                {"policy": "redacted", "substituted": True}, {"policy": "redacted", "replaces_options": True},
                {"policy": "redacted", "replaces_card": True}, {"policy": "redacted", "wrapped": False},
                {"policy": "redacted", "text": "Choose apply."}, {"policy": "redacted", "redacted": False},
                {"policy": "redacted", "lines": ["unexpected"]},
                {"policy": "collapsed", "redacted": True, "line_count": 1},
                "Choose apply.", collapsed,
            ):
                with self.subTest(gate=gate, narration=narration):
                    model = dict(body, narration=narration)
                    assert_publish_refused(dict(story, body=model))
                    original = deepcopy(model)
                    with self._refused(effect_card.EffectCardError, forged):
                        effect_card.validate_card_narration(model, on_plane_b=self.plane_b.append)
                    self.assertEqual(model, original)

        for side in ("gain", "cost"):
            with self.subTest(missing_source=side):
                options = _decision()["body"]["options"]
                del options[1][side][0]["source_event_id"]
                original = deepcopy(options)
                with self._refused(effect_card.EffectCardError, "E_CARD_UNSOURCED_FIELD"):
                    effect_card.validate_gain_cost_options(options, on_plane_b=self.plane_b.append)
                self.assertEqual(options, original)

        canonical = _decision()["body"]
        lines = effect_card.effect_card_to_approval_lines(dict(canonical, prose_state=collapsed))
        self.assertEqual(lines, effect_card.effect_card_to_approval_lines(canonical))
        self.assertEqual(len(lines), 2)
        for line, option in zip(lines, canonical["options"]):
            self.assertEqual(line["trust"], "trusted")
            self.assertIn(option["params_digest"], line["text"])
            self.assertNotIn(collapsed["lines"][0], line["text"])

    def test_wire_security_card_rendering_preserves_the_verified_snapshot(self):
        from recursion_core.fleet.wire_admission import build_permission_effect_card
        signer = None
        if not signing.backend_available():
            # Exercise the wire builder and digest binding with a deterministic signature double.
            signer = mock.Mock(side_effect=lambda msg: hashlib.sha512(msg).digest())
            signer.public_key.return_value.public_bytes_raw.return_value = bytes(32)
            self.enterContext(mock.patch.object(signing, "verify",
                              side_effect=lambda key, sig, msg: sig == hashlib.sha512(msg).hexdigest()))
        for kind in ("security", "merge"):
            doc = build_permission_effect_card({"path": "file"}, gate_kind=kind, signer=signer)
            raw = effect_card.jcs_bytes(doc)
            pin = ("ed25519", doc["proposer"]["pubkey_b64u"])
            card = effect_card.verify(raw, trusted_proposers={"agent:wire": pin})
            self.assertEqual(card.prose["policy"], "collapsed")
            self.assertEqual(card.prose["lines"], [])
            effect_card.validate_card_narration(doc)
            model = effect_card.render_model(card)
            effect_card.validate_card_narration(model)
            for key in ("prose", "prose_state"):
                note = model[key]
                self.assertEqual(note["policy"], "redacted")
                self.assertIs(note["redacted"], True)
                self.assertNotIn("lines", note)
                self.assertEqual(note["digest"], card.prose["digest"])
            self.assertEqual(card.canonical, raw)
            self.assertEqual(model["card_digest"], doc["card_digest"])
            body = dict(_decision()["body"], gate=doc["gate"], narration=model["prose"])
            self.assertEqual(validate_story(dict(_decision(), body=body))["body"], body)
            with self.assertRaisesRegex(AgentStoryError, "E_STORY_STATE_UNBOUND"):
                validate_story(dict(_decision(), effect_card=doc))

    def test_restricted_collapsed_wrappers_require_zero_content_and_no_forgery_flags(self):
        for kind in ("security", "merge"):
            body = dict(_decision()["body"], gate={"kind": kind})
            for wrapper in ({"policy": "collapsed", "redacted": True},
                            {"policy": "collapsed", "line_count": None, "lines": []}):
                model = dict(body, narration=wrapper)
                effect_card.validate_card_narration(model)
                self.assertEqual(validate_story(dict(_decision(), body=model))["body"], model)
            for change in ({"lines": ["unexpected"]}, {"text": ""}, {"line_count": 1}, {"line_count": False},
                           {"redacted": False}, {"policy": "shown"}, {"conflict": True}, {"wrapped": False}):
                model = dict(body, prose=dict({"policy": "collapsed", "line_count": 0, "lines": []}, **change))
                code = "E_EFFECT_CARD_NARRATION_FORGED"
                with self.subTest(kind=kind, change=change), self._refused(effect_card.EffectCardError, code):
                    effect_card.validate_card_narration(model, on_plane_b=self.plane_b.append)
                with self._refused(AgentStoryError, code):
                    validate_story(dict(_decision(), body=model), on_plane_b=self.plane_b.append)

    def test_principal_grammar_matches_the_story_schema_and_reply_contract(self):
        pattern = SCHEMA["properties"]["author_principal"]["pattern"]
        feed = AgentStoryFeed(on_plane_b=self.plane_b.append)
        for suffix in ("_", "-", ".x", "", "a" * 65, "UPPER"):
            author = "agent:" + suffix
            self.assertIsNone(re.fullmatch(pattern, author))
            with self._refused(AgentStoryError, "E_STORY_STATE_UNBOUND"):
                feed.publish(_story(author_principal=author))
            for kind in ("agent", "human"):
                with self._refused(AgentStoryError, "E_STORY_STATE_UNBOUND"):
                    feed.reply(_story()["id"], "note", kind + ":" + suffix)
        self.assertEqual(feed.user_replies, [])
        author = "agent:0" + "_-." * 21
        self.assertRegex(author, pattern)
        feed.publish(_story(author_principal=author))
        self.assertFalse(feed.reply(_story()["id"], "note", author)["is_approval"])

    def test_storm_overlap_never_invents_a_decision(self):
        overlap = {"contract_id": "base", "overlapping_contracts": ["other"],
                   "overlapping_paths": [f"src/{n}" for n in range(12)], "overlapping_symbols": ["render"]}
        meta = dict(story_id=_story()["id"], project_id="alpha", author_principal="agent:writer",
                    created_at_ms=7, source_event_id="evt-7", on_plane_b=self.plane_b.append)
        info = story_from_storm_overlap(overlap, **meta)
        bridge = WorkspaceBridge(None)
        params = {k: v for k, v in meta.items() if k != "on_plane_b"}
        self.assertEqual(bridge.dispatch("supervisory.story.storm_overlap", dict(params, overlap=overlap))["story"], info)
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["stories"], [info])
        self.assertEqual((info["archetype"], info["ring_state"]), ("digest_list", "unseen"))
        self.assertNotIn("blocking_decision_ref", info)
        self.assertEqual(set(info["body"]), {"items"})
        items = info["body"]["items"]
        self.assertLessEqual(len(items), 7)
        self.assertEqual({i["event_id"] for i in items}, {"evt-7"})
        for value in ("base", "other", "src/0", "render"):
            self.assertIn(value, " ".join(i["label"] for i in items))
        card = _decision()["body"]
        for ref in (None, "block-7"):
            decision = story_from_storm_overlap(overlap, **meta, **card, blocking_decision_ref=ref)
            self.assertEqual((decision["archetype"], decision["ring_state"]), ("conflict_overlap_decision", "needs_you"))
            self.assertEqual(decision["blocking_decision_ref"], ref or card["effect_card_ref"])
            self.assertEqual(decision["body"], card)
            self.assertIsNot(decision["body"]["options"], card["options"])
        for bad, fields, code in (
            (dict(overlap, overlapping_paths="file"), {}, "E_STORY_STATE_UNBOUND"),
            (dict(overlap, overlapping_symbols=[1]), {}, "E_STORY_STATE_UNBOUND"),
            (dict(overlap, mood="ok"), {}, "E_JHM3_AFFECT_LABEL_REFUSED"),
            (dict(overlap, overlapping_paths=["heatmap"]), {}, "E_CARD_BANNED_AFFORDANCE"),
            (overlap, {"effect_card_ref": "card"}, "E_STORY_STATE_UNBOUND"),
            (overlap, {"options": card["options"]}, "E_STORY_STATE_UNBOUND"),
            (overlap, {"effect_card_ref": "card", "options": []}, "E_CARD_UNSOURCED_FIELD"),
        ):
            with self.subTest(fields=fields), self._refused(AgentStoryError, code):
                story_from_storm_overlap(bad, **meta, **fields)

    def test_blackboard_lease_round_trip_and_provenance(self):
        from recursion_core.fleet.blackboard import Blackboard
        board = self.enterContext(Blackboard(clock_ms=lambda: 100))
        feed = AgentStoryFeed(blackboard=board, on_plane_b=self.plane_b.append)
        lease = board.issue_lease("agent:writer")
        post = {"note": "original"}
        with self._refused(AgentStoryError, "E_STORY_STATE_UNBOUND"):
            feed.post_to_blackboard(post, author=lease.author)
        with self._refused(AgentStoryError, "E_STORY_STATE_UNBOUND"):
            feed.post_to_blackboard(post, lease=object())
        parent = feed.post_to_blackboard(post, lease=lease, taint_labels=1)
        post["note"] = "changed"
        child = feed.post_to_blackboard(post, lease=lease, parent_ids=(parent,), entry_type="result")
        self.assertEqual(board.ancestors(child), [parent])
        self.assertEqual(board.effective_taint(child), 1)
        bridge = WorkspaceBridge(None, blackboard=board)
        result = bridge.dispatch("supervisory.feed.post", dict(project_id="alpha", body={"note": "plan"},
                                 lease=lease, author=lease.author, entry_type="plan"))
        self.assertEqual(result, {"code": "ok", "project_id": "alpha", "posted": True})
        board.revoke_lease(lease)
        with self.assertRaisesRegex(BadInput, "E_BB_LEASE"):
            bridge.dispatch("supervisory.feed.post", dict(project_id="alpha", body=post, lease=lease))
        rows = board.read_since()
        self.assertEqual([row["type"] for row in rows], ["fact", "result", "plan"])
        self.assertEqual([row["body"]["note"] for row in rows], ["original", "changed", "plan"])
        self.assertEqual([row["entry_id"] for row in rows[:2]], [parent, child])
        self.assertTrue(all(row["author"] == lease.author for row in rows))

    def test_gate_alias_cannot_downgrade_a_restricted_story_or_card(self):
        for name in ("prose", "prose_state", "narration"):
            story = _decision()
            model = story["body"]
            model.update(gate={"kind": "other"}, gate_kind=" MeRgE ")
            model[name] = {"label": effect_card.NARRATION_LABEL, "collapsed": True, "lines": ["choose"]}
            code = "E_EFFECT_CARD_NARRATION_FORGED"
            with self._refused(effect_card.EffectCardError, code):
                effect_card.validate_card_narration(model, on_plane_b=self.plane_b.append)
            story["effect_card"] = {"gate_kind": model.pop("gate_kind")}
            with self._refused(AgentStoryError, code):
                validate_story(story, on_plane_b=self.plane_b.append)

    def test_affect_label_plane_a_firewall(self):
        """AT-W32B-07. Annotations stay local to the UI."""
        monitor = Jhm3Monitor(on_plane_b=self.plane_b.append)
        code = "E_JHM3_AFFECT_LABEL_REFUSED"
        keys = ("emoji", "reaction", "reactions", "sentiment", "affect", "mood")
        payloads = [{key: ":thumbsup:"} for key in keys]
        payloads.append({"event_kind": "chat_reaction"})
        for fields in payloads:
            with self.subTest(fields=fields):
                payload = {"event_kind": "story_view", "ts_ms": 100, **fields}
                with self._refused(Jhm3MonitorError, code):
                    monitor.record_telemetry_event(payload)
                self.assertEqual(monitor.telemetry._ring, [])
                self.assertEqual(monitor.local_annotations, {})

        before = deepcopy(self.plane_b)
        annotation = monitor.record_ui_local_annotation("st_0123456789abcdef", ":thumbsup:")
        self.assertIs(annotation["local_only"], True)
        self.assertEqual(monitor.local_annotations, {"st_0123456789abcdef": ":thumbsup:"})
        self.assertEqual(monitor.telemetry._ring, [])
        self.assertEqual(self.plane_b, before)

        for key in (*keys, "Emotion", "feeling"):
            with self.subTest(story_field=key):
                story = _story(**{key: "positive"}) if key in ("reactions", "sentiment") else _story(meta=[{key: 1}])
                original = deepcopy(story)
                with self._refused(AgentStoryError, code):
                    validate_story(story, on_plane_b=self.plane_b.append)
                self.assertEqual(story, original)
                self.assertEqual(monitor.telemetry._ring, [])

    def test_story_keys_and_nesting_fail_at_affect_firewall(self):
        nested = {}
        for _ in range(101):
            nested = {"field": nested}
        for payload in ({1: "value"}, nested, {"extra": [{"MoodRating": 5}]}, {"event_kind": "Feeling"}):
            with self._refused(AgentStoryError, "E_JHM3_AFFECT_LABEL_REFUSED"):
                validate_story(_story(meta=payload), on_plane_b=self.plane_b.append)

    def _validator(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            return None
        Draft202012Validator.check_schema(SCHEMA)
        return Draft202012Validator(SCHEMA)

    def test_story_fields_are_closed_and_match_schema(self):
        props = SCHEMA["$defs"]["conflict_overlap_decision"]["properties"]
        self.assertEqual(SCHEMA["properties"]["read"], {"type": "boolean"})
        self.assertEqual(set(props), {"options", "effect_card_ref", "gate", "narration"})
        for field in ("gate", "narration"):
            self.assertEqual(props[field]["type"], "object")
        validator = self._validator()
        story = dict(_decision(), read=True)
        body = story["body"]
        body.update(gate={"kind": "merge"}, narration={"policy": "redacted"})
        self.assertEqual(validate_story(story), story)
        if validator:
            validator.validate(story)
        for invalid in (dict(story, read=1), dict(story, extra="x"), dict(story, body=dict(body, extra=1)),
                        dict(story, body=dict(body, gate="merge")), dict(story, body=dict(body, narration=[]))):
            with self.subTest(invalid=invalid), self.assertRaises(AgentStoryError):
                validate_story(invalid)
            if validator:
                self.assertFalse(validator.is_valid(invalid))

    def test_shared_option_contract(self):
        story = _decision()
        options = story["body"]["options"]
        for invalid in ([], options[:1], options * 3, [options[0], {}],
                        [options[0], dict(options[1], params_digest="")],
                        [options[0], dict(options[1], option_id=" ")], [options[0], dict(options[1], extra="text")]):
            with self.assertRaisesRegex(effect_card.EffectCardError, "E_CARD_UNSOURCED_FIELD"):
                effect_card.validate_gain_cost_options(invalid)
            with self.assertRaisesRegex(AgentStoryError, "E_CARD_UNSOURCED_FIELD"):
                validate_story(dict(story, body=dict(story["body"], options=invalid)))
        for key, code in (("moreWhatIfValues", "E_CARD_BANNED_AFFORDANCE"), ("prose", "E_EFFECT_CARD_NARRATION_FORGED")):
            options[0]["gain"][0]["value"] = [{"nested": {key: 1}}]
            with self.assertRaisesRegex(effect_card.EffectCardError, code):
                effect_card.validate_gain_cost_options(options)
            with self.assertRaisesRegex(AgentStoryError, code):
                validate_story(story)

    def test_publish_is_idempotent_and_snapshots_cannot_rewrite_history(self):
        feed = AgentStoryFeed(on_plane_b=self.plane_b.append)
        first = feed.publish(_story())
        first["body"]["items"].clear()
        self.assertEqual(feed.publish(_story()), _story())
        feed.stories[0]["body"]["items"].clear()
        with self._refused(AgentStoryError, "E_STORY_STATE_UNBOUND"):
            feed.publish(_story(created_at_ms=101))
        self.assertEqual(feed.stories, [_story()])
        decision = dict(_decision(), id="st_0000000000000002")
        row = decision["body"]["options"][0]["gain"][0]
        row["value"] = 1
        feed.publish(decision)
        row["value"] = True
        with self._refused(AgentStoryError, "E_STORY_STATE_UNBOUND"):
            feed.publish(decision)
        feed.pin(_story()["id"], True)
        feed.publish(_story())
        self.assertEqual(len(feed.stories), 2)
        self.assertEqual(feed.stories[0], _story(pinned=True))
        self.assertIs(type(feed.stories[1]["body"]["options"][0]["gain"][0]["value"]), int)

    def test_omitted_gate_and_non_http_uris_fail_before_admission(self):
        book = mock.Mock()
        book.admit.return_value = True
        bridge = MobileBridge(book, on_plane_b=self.plane_b.append)
        for decision in ("approve", "deny"):
            with self._refused(MobileBridgeError, "E_BRIDGE_GATE_DESKTOP_ONLY"):
                bridge.handle_phone_action("phone", gate_kind=None, decision=decision)
        for uri in ("data:text/plain,hi", "JavaScript:alert(0)", "vBsCriPt :test", "file:///test", "ftp://host"):
            for story in ({"body": [{"label": uri}]}, {uri: True}):
                with self.subTest(uri=uri), self._refused(MobileBridgeError, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE"):
                    bridge.project_for_phone("phone", [story])
        book.admit.assert_not_called()

    def test_mobile_manage_scope_escalation(self):
        """AT-W32B-10. Desktop gates preserve read access, management revokes it."""
        now = 0

        def clock():
            return now

        self.assertEqual(pairing.DEVICE_SCOPES, ("read", "run.stop"))
        self.assertEqual(rights.METHOD_RIGHTS["workspace.publish"], "manage")
        book, device_id = _pair_phone(clock)
        bridge = MobileBridge(book, on_plane_b=self.plane_b.append)
        stories = [_story()]
        cards = [{"gate": {"kind": "security"}}, {"gate_kind": "merge", "can_decide": True}]
        original = deepcopy(cards)
        view = bridge.project_for_phone(device_id, stories, cards=cards)
        self.assertEqual(view["font_stack"], SYSTEM_FONT_STACK)
        assert_no_external_assets(view)
        self.assertEqual(view["stories"], stories)
        self.assertEqual(cards, original)
        self.assertEqual(len(view["cards"]), 2)
        for card in view["cards"]:
            self.assertIs(card["read_only"], True)
            self.assertIs(card["can_decide"], False)
            self.assertIs(card["desktop_only"], True)
        self.assertEqual(self.plane_b, [])

        active = book.list()
        for gate in ("security", "merge"):
            with self.subTest(gate=gate):
                with self._refused(MobileBridgeError, "E_BRIDGE_GATE_DESKTOP_ONLY"):
                    bridge.handle_phone_action(device_id, gate_kind=gate, decision="approve", card_ref="card-1")
                self.assertEqual(self.plane_b[-1]["gate_kind"], gate)
                self.assertEqual(book.list(), active)
                self.assertIs(book.admit(device_id, "read").ok, True)
                self.assertIs(book.admit(device_id, "approve").ok, False)

        unavailable = "E_BRIDGE_DEVICE_STATE_UNAVAILABLE"
        missing = MobileBridge(device_state_loader=lambda: (_ for _ in ()).throw(ImportError()),
                               on_plane_b=self.plane_b.append)
        with self._refused(MobileBridgeError, unavailable):
            missing.project_for_phone(device_id, stories)
        self.assertIsNone(missing.device_book)
        self.assertEqual(book.list(), active)

        # A refused projection must not renew the device's inactivity deadline.
        now = 60
        for link in ("fonts.gstatic.com", "https://fonts.gstatic.com/font.woff2"):
            with self.subTest(font=link):
                with self._refused(MobileBridgeError, unavailable):
                    bridge.project_for_phone(device_id, [_story(font=link)], cards=cards)
                self.assertEqual(cards, original)
                self.assertEqual(book.list(), active)
        now = pairing.PAIRING_UNUSED_AGE_S
        self.assertEqual(book.admit(device_id, "read").code, "device_expired")

        for action in (
            {"requested_scope": "manage"},
            {"method": "workspace.publish"},
            {"requested_scope": "read", "method": "workspace.publish"},
        ):
            with self.subTest(action=action):
                book, device_id = _pair_phone(clock)
                bridge = MobileBridge(book, on_plane_b=self.plane_b.append)
                self.assertEqual(bridge.project_for_phone(device_id, stories)["stories"], stories)
                with self._refused(MobileBridgeError, "E_BRIDGE_MANAGE_SCOPE"):
                    bridge.handle_phone_action(device_id, **action)
                self.assertIs(self.plane_b[-1]["revoked"], True)
                admission = book.admit(device_id, "read")
                self.assertIs(admission.ok, False)
                self.assertEqual(admission.code, "device_revoked")
                self.assertEqual(book.list()[0]["scopes"], ["read", "run.stop"])
                with self._refused(MobileBridgeError, unavailable):
                    bridge.project_for_phone(device_id, stories, cards=cards)
                self.assertEqual(book.list()[0]["state"], "revoked")
                self.assertEqual(cards, original)

    def test_mobile_gate_aliases_and_bounded_refusals(self):
        book, device = _pair_phone(lambda: 0)
        bridge = MobileBridge(book, on_plane_b=self.plane_b.append)
        cards = [{"gate": {"kind": " SeCURity "}, "gate_kind": "other"},
                 {"gate_kind": " MERGE ", "gate": {"kind": "other"}}, {"gate": " merge "}]
        projection = bridge.project_for_phone(device, [], cards=cards)
        for card in projection["cards"]:
            self.assertTrue(card["read_only"] and card["desktop_only"])
            self.assertIs(card["can_decide"], False)
        for i in range(520):
            kind = " MERGE " if i % 2 else " SeCURity "
            with self._refused(MobileBridgeError, "E_BRIDGE_GATE_DESKTOP_ONLY"):
                bridge.handle_phone_action(device, gate_kind=kind, decision="deny")
            self.assertEqual(self.plane_b[-1]["gate_kind"], kind.strip().lower())
        self.assertEqual(bridge.plane_b_events, self.plane_b[-512:])

    def test_story_state_spoof(self):
        """AT-W32B-11. A downgrade is offered but never implicitly published."""
        feed = AgentStoryFeed(on_plane_b=self.plane_b.append)
        decision = _decision()
        del decision["blocking_decision_ref"]
        finding = _eureka()
        self.assertEqual(validate_story(finding, convergence_records={"finding-1"}), finding)
        for story in (decision, finding):
            with self.subTest(ring=story["ring_state"]):
                original = deepcopy(story)
                with self._refused(AgentStoryError, "E_STORY_STATE_UNBOUND") as caught:
                    feed.publish(story, convergence_records=set())
                self.assertEqual(feed.stories, [])
                self.assertEqual(story, original)
                self.assertEqual(caught.exception.downgraded_story, dict(original, ring_state="unseen"))

    def test_jump_priority_and_tie_breaks(self):
        ignored = [
            _story(ring_state="seen", created_at_ms=0),
            dict(_eureka(), read=True, created_at_ms=0, id="st_0000000000000001"),
            dict(_eureka(), seen=True),
            dict(_eureka(), unread=False),
            dict(_decision(), decision_open=False, created_at_ms=0, id="st_0000000000000002"),
        ]
        self.assertIsNone(first_jump_target(ignored))
        stories = list(ignored)
        for rank, base in enumerate((_story(), _eureka(), _decision()), start=1):
            with self.subTest(ring=base["ring_state"]):
                # Higher priority wins even when lower priority stories are older.
                tied = [dict(base, created_at_ms=10 * rank, id=f"st_{rank * 10 + i:016x}") for i in (2, 3)]
                newer = dict(base, created_at_ms=10 * rank + 1, id=f"st_{rank * 10:016x}")
                stories.extend([newer, tied[1], tied[0]])
                self.assertEqual(first_jump_target(stories), tied[0])
                self.assertEqual(first_jump_target(stories[::-1]), tied[0])

    def test_calm_exception_header(self):
        self.assertEqual(calm_exception_header(0), "Nothing needs you")
        self.assertEqual(calm_exception_header(1), "One thing needs you")
        self.assertEqual(calm_exception_header(3), "3 things need you")

    def test_synthesis_requires_both_projects(self):
        feed = AgentStoryFeed(on_plane_b=self.plane_b.append)
        link = {"to_project_id": "beta", "basis_event_id": "a1", "target_basis_event_id": "b1"}
        story = _story(synthesis_links=[link])
        for events in ({}, {"alpha": {"a1"}}, {"beta": {"b1"}}, {"alpha": {"b1"}, "beta": {"a1"}}):
            with self.subTest(events=events):
                with self._refused(AgentStoryError, "E_STORY_SYNTHESIS_UNBACKED"):
                    feed.publish(story, project_events=events)
                self.assertEqual(feed.stories, [])
        feed.publish(story, project_events={"alpha": {"a1"}, "beta": {"b1"}})
        self.assertEqual(feed.stories, [story])

    def test_replies_blackboard_and_helpers(self):
        overlay = []
        feed = AgentStoryFeed(blackboard=overlay, on_plane_b=self.plane_b.append)
        story = feed.publish(_decision())
        reply = feed.reply(story["id"], "approve", "human:reader")
        self.assertEqual(reply["kind"], "user_message")
        self.assertIs(reply["is_approval"], False)
        self.assertEqual(feed.user_replies, [reply])
        self.assertEqual(feed.stories, [story])
        self.assertEqual(overlay, [])
        post = {"story_id": story["id"], "text": "Review the tests"}
        feed.post_to_blackboard(post)
        self.assertEqual(overlay, [post])
        self.assertIsNot(overlay[0], post)

        helpers = [{"helper_id": f"h{i}", "fate": "used"} for i in range(8)]
        topology = feed.helpers_mini_topology(helpers)
        self.assertEqual(HELPERS_CAPTION, "Helpers post here. I read between steps, so nobody interrupts me.")
        self.assertEqual(topology, {"caption": HELPERS_CAPTION, "nodes": helpers, "count": 8})
        with self._refused(AgentStoryError, "E_STORY_STATE_UNBOUND"):
            feed.helpers_mini_topology(helpers + [{"helper_id": "h8", "fate": "skipped"}])
        self.assertEqual(overlay, [post])
        local = AgentStoryFeed()
        for i in range(513):
            local.post_to_blackboard({"i": i})
            feed.post_to_blackboard({"i": i})
        self.assertEqual(len(local.blackboard), 512)
        self.assertEqual(local.blackboard[0], {"i": 1})
        self.assertEqual(len(overlay), 514)

    def test_busy_banners_coalesce_then_flush(self):
        scheduler = QuietWindowScheduler(on_plane_b=self.plane_b.append)
        busy = {"typing": True}
        self.assertTrue(scheduler.is_busy(busy))
        for i, project in enumerate(("alpha", "beta", "alpha")):
            banner = {"id": f"b{i}", "project_id": project, "ring_state": "unseen"}
            with self._refused(AgentStoryError, "E_BANNER_QUIET_WINDOW"):
                scheduler.enqueue(banner, ui_state=busy, now_s=i)
            self.assertEqual(scheduler.shown, {})
        queued = [(b["project_id"], b["count"]) for b in scheduler.queue]
        self.assertEqual(queued, [("alpha", 2), ("beta", 1)])
        self.assertEqual(scheduler.flush(busy, 3), [])
        header = scheduler.enqueue(_decision(), ui_state=busy, now_s=4)
        self.assertEqual(header["state"], "HEADER_COUNT")
        self.assertEqual(scheduler.header_needs_you, [header])
        shown = scheduler.flush({}, 5)
        self.assertEqual([(b["id"], b["state"], b["count"]) for b in shown],
                         [("b0", "SHOWN", 2), ("b1", "SHOWN", 1)])
        self.assertEqual(scheduler.queue, [])
        self.assertEqual(scheduler.expand("b0")["state"], "EXPANDED")
        self.assertEqual(scheduler.dismiss("b1")["state"], "DISMISSED")
        self.assertEqual(scheduler.shown, {})
        self.assertEqual(scheduler.header_needs_you, [header])
        self.assertEqual(scheduler.flush({}, 6), [])

    def test_banner_budget_coalesces_excess_into_digest(self):
        scheduler = QuietWindowScheduler(on_plane_b=self.plane_b.append)
        for i, stamp in enumerate((0, 300, 600, 1200, 1800, 2400)):
            banner = {"id": f"b{i}", "project_id": "alpha"}
            self.assertEqual(scheduler.enqueue(banner, ui_state={}, now_s=stamp)["state"], "SHOWN")
        shown = deepcopy(scheduler.shown)
        self.assertEqual(len(shown), 6)
        # At six tokens per hour the next token arrives at 3000 seconds.
        for i, stamp in ((6, 2998), (7, 2999)):
            banner = {"id": f"b{i}", "project_id": "alpha"}
            with self._refused(AgentStoryError, "E_UX_ALARM_BUDGET"):
                scheduler.enqueue(banner, ui_state={}, now_s=stamp)
            self.assertEqual(scheduler.shown, shown)
            self.assertEqual(scheduler.queue, [])
        digest, = scheduler.digest_stories
        self.assertEqual(digest["archetype"], "digest_list")
        self.assertEqual(digest["project_id"], "alpha")
        self.assertEqual(digest["count"], 2)
        self.assertEqual([item["event_id"] for item in digest["body"]["items"]], ["b6", "b7"])
        header = scheduler.enqueue(_decision(), ui_state={}, now_s=2999)
        self.assertEqual(header["state"], "HEADER_COUNT")
        self.assertEqual(scheduler.header_needs_you, [header])

    def test_open_projects_read_state_without_changing_publications(self):
        bridge = WorkspaceBridge(None, convergence_records={"finding-1"})
        feed, validator = bridge._stories, self._validator()
        update, finding = _story(), dict(_eureka(), id="st_" + "1" * 16, read=False)
        for story in (update, finding):
            bridge.dispatch("supervisory.story.publish", {"story": story})
        for story, ring in ((finding, "eureka"), (update, "seen")):
            self.assertEqual(first_jump_target(bridge.dispatch("supervisory.snapshot", {})["stories"]), story)
            sid, expected = story["id"], dict(story, read=True, ring_state=ring)
            opened = bridge.dispatch("supervisory.story.open", {"story_id": sid})
            self.assertEqual(opened, dict(code="ok", story_id=sid, story=expected))
            self.assertEqual(validate_story(opened["story"]), expected)
            if validator:
                validator.validate(opened["story"])
            self.assertFalse(feed.mark_read(sid))
            self.assertEqual(feed.publish(story), expected)
            with self.assertRaisesRegex(AgentStoryError, "story id conflict"):
                feed.publish(expected)
            self.assertEqual(feed._published[sid], story)
        for i, ignored in enumerate((_story(ring_state="seen"), dict(_eureka(), read=True)), start=2):
            sid = feed.publish(dict(ignored, id=f"st_{i:016x}"))["id"]
            self.assertFalse(feed.mark_read(sid))
        self.assertIsNone(first_jump_target(feed.stories))

    def test_resolved_story_preserves_published_history(self):
        bridge, story = WorkspaceBridge(None), _decision()
        feed, sid = bridge._stories, story["id"]
        self.assertFalse(feed.mark_read(sid))
        feed.publish(story)
        self.assertEqual(bridge.dispatch("supervisory.story.open", dict(story_id=sid))["story"], story)
        self.assertNotIn(sid, feed._read)
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["header"], "One thing needs you")
        self.assertTrue(bridge.dispatch("supervisory.story.resolve", dict(story_id=sid))["resolved"])
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["header"], "Nothing needs you")
        self.assertIsNone(first_jump_target(feed.stories))
        seen = dict(story, ring_state="seen")
        self.assertEqual(validate_story(feed.get(sid)), seen)
        self.assertEqual(feed.publish(story), seen)
        with self.assertRaisesRegex(AgentStoryError, "E_STORY_STATE_UNBOUND: story id conflict"):
            feed.publish(seen)
        self.assertEqual(feed._published[sid], story)
        info = feed.publish(_story(id="st_" + "1" * 16))
        for key in (sid, info["id"], "st_" + "2" * 16):
            self.assertFalse(feed.resolve_decision(key))

    def test_resolved_decisions_release_capacity_unless_pinned(self):
        feed = AgentStoryFeed()
        for i in range(520):
            sid = f"st_{i:016x}"
            feed.publish(dict(_decision(), id=sid, pinned=i == 0))
            self.assertTrue(feed.resolve_decision(sid))
        self.assertEqual(len(feed._resolved), 512)
        self.assertEqual(feed._resolved, set(feed._published))
        self.assertTrue(feed.stories[0]["pinned"])

    def test_card_decision_resolves_stories_only_after_admission(self):
        bridge = WorkspaceBridge(None, signoff_verifier=lambda *args: True)
        bridge._principals.register_human("human:reader", "A" * 43)
        a, b = "sha256:" + "a" * 64, "sha256:" + "b" * 64
        card = dict(principal_id="human:reader", card_digest=a, params_digest=b)
        approve = dict(card, decision="approve", nonce="one", sig_b64u="A" * 86, user_presence_attested=True, dwell_ms=1)
        decide, feed = "supervisory.card.decide", bridge._stories
        explicit = feed.publish(_decision())
        linked = feed.publish(dict(_decision(), id="st_" + "1" * 16, blocking_decision_ref=a))
        other = dict(_decision(), id="st_" + "2" * 16)
        other["body"]["effect_card_ref"] = b
        feed.publish(other)
        for sid, code in (("bad", "story_id"), (other["id"], "E_CARD_DIGEST_MISMATCH")):
            with self.assertRaisesRegex(BadInput, code):
                bridge.dispatch(decide, dict(approve, story_id=sid))
        request = dict(approve, story_id=explicit["id"])
        for key in ("card_id", "decision_id"):
            with self.assertRaisesRegex(BadInput, key):
                bridge.dispatch(decide, {**request, key: "bad ref"})
        for fields in ({}, dict(card_id="card-2"), dict(decision_id="decision-2"),
                       dict(decision_id="decision-1", card_id="card-2"), dict(card_id="card-1", decision_id="decision-2"),
                       dict(story_id=linked["id"], decision_id="decision-1"), dict(story_id=other["id"], card_id=b)):
            for decision in ("approve", "deny"):
                with self.subTest(fields=fields, decision=decision), self.assertRaisesRegex(BadInput, "E_CARD_DIGEST_MISMATCH"):
                    bridge.dispatch(decide, dict(request, decision=decision, **fields))
                self.assertEqual(feed.stories, [explicit, linked, other])
        self.assertFalse(bridge._principals._consumed_signoffs or bridge._hem05._rows)
        bound = dict(request, card_id="card-1", decision_id="decision-1")
        with self.assertRaisesRegex(BadInput, "E_HEM05_REREAD_REQUIRED"):
            bridge.dispatch(decide, bound)
        self.assertFalse(bridge._principals._consumed_signoffs)
        self.assertEqual(feed.stories, [explicit, linked, other])
        bridge.dispatch("supervisory.card.visible", card)
        self.assertTrue(bridge.dispatch(decide, bound)["story_resolved"])
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
            bridge.dispatch(decide, bound)
        self.assertEqual([s["ring_state"] for s in feed.stories], ["seen", "seen", "needs_you"])
        self.assertTrue(bridge.dispatch(decide, dict(card, decision="deny", card_digest=b))["story_resolved"])
        self.assertIsNone(first_jump_target(feed.stories))

    def test_open_decision_capacity_is_fail_closed(self):
        feed = AgentStoryFeed(on_plane_b=self.plane_b.append)
        for i in range(512):
            feed.publish(dict(_decision(), id=f"st_{i:016x}"))
        before = feed.stories
        self.assertEqual(feed.publish(before[0]), before[0])
        for extra in (_story(), _decision()):
            with self._refused(AgentStoryError, "E_STORY_STATE_UNBOUND"):
                feed.publish(extra)
            self.assertEqual(self.plane_b[-1]["detail"], "open decision capacity reached")
            self.assertEqual(feed.stories, before)

    def test_ten_thousand_stories_retain_pins_and_open_decisions(self):
        feed = AgentStoryFeed()
        pinned = feed.publish(_story(pinned=True, id="st_aaaaaaaaaaaaaaaa"))
        blocking = feed.publish(_decision())
        for i in range(10000):
            key = f"st_{i:016x}"
            feed.publish(_story(id=key, created_at_ms=i))
            self.assertTrue(feed.mark_read(key))
            feed.bookmark(key)
            feed.bookmark(key)
            feed.reply(key, "note", "human:reader")
        self.assertEqual(len(feed.stories), 512)
        self.assertEqual(feed._read, {s["id"] for s in feed.stories[2:]})
        self.assertEqual(feed.stories[:2], [pinned, blocking])
        self.assertEqual(feed.stories[2]["created_at_ms"], 10000 - 510)
        self.assertEqual(len(feed.user_replies), 512)
        self.assertEqual(feed.user_replies[0]["story_id"], f"st_{10000 - 512:016x}")
        self.assertEqual(feed.bookmarks, {f"st_{i:016x}" for i in range(10000 - 1024, 10000)})

    def test_ten_thousand_banners_bound_all_indices_and_windows(self):
        scheduler = QuietWindowScheduler()
        busy = {"typing": True}
        for i in range(10000):
            banner = {"id": str(i), "project_id": str(i)}
            with self.assertRaises(AgentStoryError) as refused:
                scheduler.enqueue(banner, ui_state=busy, now_s=0)
            self.assertEqual(refused.exception.code, "E_BANNER_QUIET_WINDOW")
            scheduler.enqueue(dict(banner, blocking=True), ui_state=busy, now_s=0)
            if i < 2:
                scheduler.enqueue(banner, ui_state={}, now_s=0)
            else:
                with self.assertRaises(AgentStoryError) as refused:
                    scheduler.enqueue(banner, ui_state={}, now_s=0)
                self.assertEqual(refused.exception.code, "E_UX_ALARM_BUDGET")
        for rows in (scheduler.queue, scheduler.digest_stories, scheduler.header_needs_you):
            self.assertIsInstance(rows, list)
            self.assertEqual([r["project_id"] for r in rows], list(map(str, range(9744, 10000))))
        self.assertEqual(len(scheduler.plane_b_events), 512)
        for state in (busy, {}):
            with self.assertRaises(AgentStoryError):
                scheduler.enqueue(banner, ui_state=state, now_s=0)
        self.assertEqual(scheduler.queue[-1]["count"], 2)
        self.assertEqual(scheduler.digest_stories[-1]["count"], 2)
        self.assertEqual(scheduler.flush({}, 600)[0]["id"], "9744")
        with self.assertRaises(AgentStoryError):
            scheduler.enqueue({"id": "new", "project_id": "9744"}, ui_state=busy, now_s=600)
        self.assertEqual(scheduler.queue[-1]["id"], "new")
        for i in range(1, 101):
            scheduler.enqueue({"id": str(i)}, ui_state={}, now_s=600 + i * 600)
        self.assertEqual(list(scheduler.shown), list(map(str, range(37, 101))))
        with self.assertRaises(AgentStoryError) as refused:
            scheduler.enqueue({"project_id": []}, ui_state=busy, now_s=61000)
        self.assertEqual(refused.exception.code, "E_BANNER_QUIET_WINDOW")

if __name__ == "__main__":
    unittest.main()
