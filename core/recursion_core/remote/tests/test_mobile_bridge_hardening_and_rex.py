"""Hardening and performance regression tests for MobileBridge and DeviceBook."""

from __future__ import annotations

import time
import unittest
from unittest import mock

from recursion_core.gui import mobile_bridge
from recursion_core.gui.mobile_bridge import MobileBridge, MobileBridgeError
from recursion_core.gui.workspace_bridge import BadInput, WorkspaceBridge
from recursion_core.remote import device_state, pairing
from recursion_core.remote.device_state import DeviceBook
from recursion_core.remote.pairing import PairingGrant


def _pair_two(clock):
    book = DeviceBook(clock=clock)
    book.add(PairingGrant("o1", "dev-phone", "Phone", ("read", "run.stop"), clock()), expires_at=clock() + 3600)
    book.add(PairingGrant("o2", "dev-victim", "Victim", ("read", "run.stop"), clock()), expires_at=clock() + 3600)
    return book


class ApprovingBook:
    """Custom book granting read and approve to exercise server gate resolution."""

    def __init__(self, active: set[str]):
        self.active = set(active)
        self.admit_calls = 0

    def peek(self, device_id, scope):
        return device_id in self.active and scope in ("read", "approve")

    def admit(self, device_id, scope):
        self.admit_calls += 1
        return device_id in self.active and scope in ("read", "approve")

    def revoke(self, device_id):
        self.active.discard(device_id)
        return ()


class LegacyTwoArgBook(DeviceBook):
    """Subclass exposing only the legacy two-argument check_connection signature."""

    def check_connection(self, conn_id, scope):  # type: ignore[override]
        return super().check_connection(conn_id, scope)


class MobileBridgeHardeningTests(unittest.TestCase):
    def test_connection_bound_revocation_protects_victim_and_closes_caller_connections(self):
        now = 10.0
        book = _pair_two(lambda: now)
        book.add(PairingGrant("o3", "dev-offline", "Offline", ("read",), now), expires_at=now + 3600)
        self.assertTrue(book.connect("dev-phone", "conn-phone").ok)
        self.assertTrue(book.connect("dev-victim", "conn-victim").ok)
        closed, events = [], []
        bridge = MobileBridge(book, on_plane_b=events.append, on_close_connection=closed.append)

        # Spoofing another device_id from caller's connection refuses without revoking the target.
        with self.assertRaises(MobileBridgeError) as caught:
            bridge.handle_phone_action("dev-victim", method="workspace.publish", conn_id="conn-phone")
        self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")
        self.assertTrue(book.check_connection("conn-victim", "read").ok)
        self.assertEqual(closed, [])

        # Calling without conn_id refuses for both connected and offline targets while any connection is active.
        for victim in ("dev-victim", "dev-offline"):
            with self.assertRaises(MobileBridgeError) as caught:
                bridge.handle_phone_action(victim, method="workspace.publish")
            self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")
            self.assertTrue(book.admit(victim, "read").ok)
        self.assertEqual(closed, [])

        # Phone projection also enforces connection binding and refuses spoofed device_id without renewal.
        for kw in ({"conn_id": "conn-phone"}, {}):
            with self.assertRaises(MobileBridgeError) as caught:
                bridge.project_for_phone("dev-victim", [], **kw)
            self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")

        # Required mobile connection mode rejects untrusted params['conn_id'] without authenticated_conn_id.
        ws_req = WorkspaceBridge(None, device_book=book, require_mobile_connection=True)
        for op, payload in (
            ("supervisory.mobile.action", {"conn_id": "conn-victim", "requested_scope": "read"}),
            ("supervisory.mobile.project", {"conn_id": "conn-victim"}),
        ):
            with self.assertRaises(BadInput) as caught:
                ws_req.dispatch(op, payload)
            self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")
        with self.assertRaises(BadInput) as caught:
            ws_req.dispatch("supervisory.mobile.action",
                            {"device_id": "dev-victim", "conn_id": "conn-victim", "requested_scope": "read"},
                            authenticated_conn_id="conn-phone")
        self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")
        self.assertEqual(
            ws_req.dispatch("supervisory.mobile.project", {}, authenticated_conn_id="conn-victim")["device_id"],
            "dev-victim",
        )

        # Authenticated caller attempting manage revokes only itself and closes its live connection.
        with self.assertRaises(MobileBridgeError) as caught:
            bridge.handle_phone_action("dev-phone", method="workspace.publish", conn_id="conn-phone")
        self.assertEqual(caught.exception.code, "E_BRIDGE_MANAGE_SCOPE")
        self.assertEqual(closed, ["conn-phone"])
        self.assertEqual((events[-1]["revoked"], events[-1]["closed_connections"]), (True, 1))
        self.assertEqual(book.admit("dev-phone", "read").code, "device_revoked")
        self.assertIsNotNone(book._revoked["conn-phone"].released_at)
        self.assertTrue(book.check_connection("conn-victim", "read").ok)

    def test_connection_reassignment_legacy_check_and_teardown_reuse_safety(self):
        now = 10.0
        # Mid-projection connection transfer fails closed both directly and through WorkspaceBridge.
        book2 = _pair_two(lambda: now)
        self.assertTrue(book2.connect("dev-phone", "shared-c").ok)
        mb2 = MobileBridge(book2)
        orig_snap = mb2._snapshot

        def reassign_mid_projection(payload):
            book2.disconnect("shared-c")
            self.assertTrue(book2.connect("dev-victim", "shared-c").ok)
            return orig_snap(payload)

        mb2._snapshot = reassign_mid_projection
        with self.assertRaises(MobileBridgeError) as caught:
            mb2.project_for_phone("dev-phone", [], conn_id="shared-c")
        self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")
        self.assertEqual(book2.check_connection("shared-c", "read", expected_device_id="dev-phone").code,
                         "connection_mismatch")

        # WorkspaceBridge carries the initial owner from peek_device into project_for_phone.
        book3 = _pair_two(lambda: now)
        self.assertTrue(book3.connect("dev-phone", "ws-c").ok)
        ws = WorkspaceBridge(None, device_book=book3)
        orig_stories_prop = type(ws._stories).stories

        def swap_during_stories(feed_self):
            book3.disconnect("ws-c")
            self.assertTrue(book3.connect("dev-victim", "ws-c").ok)
            return orig_stories_prop.fget(feed_self)

        with mock.patch.object(type(ws._stories), "stories", property(swap_during_stories)):
            with self.assertRaises(BadInput) as caught:
                ws.dispatch("supervisory.mobile.project", {}, authenticated_conn_id="ws-c")
            self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")

        # Books lacking owner-aware check_connection fail closed for connection-bound calls.
        legacy = LegacyTwoArgBook(clock=lambda: now)
        legacy.add(PairingGrant("o1", "dev-phone", "Phone", ("read",), now), expires_at=now + 3600)
        self.assertTrue(legacy.connect("dev-phone", "leg-c").ok)
        with self.assertRaises(MobileBridgeError) as caught:
            MobileBridge(legacy).project_for_phone("dev-phone", [], conn_id="leg-c")
        self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")

        # With keep=0, teardown callback disconnecting and allowing reuse of either current or later
        # revoked connections must not close or disconnect the new device's live connection.
        book4 = DeviceBook(clock=lambda: now, revoked_connection_keep_s=0)
        book4.add(PairingGrant("o1", "dev-phone", "Phone", ("read",), now), expires_at=now + 3600)
        book4.add(PairingGrant("o2", "dev-victim", "Victim", ("read",), now), expires_at=now + 3600)
        self.assertTrue(book4.connect("dev-phone", "reuse-c1").ok)
        self.assertTrue(book4.connect("dev-phone", "reuse-c2").ok)
        closed_seen = []

        def close_and_reuse(cid):
            closed_seen.append(cid)
            book4.disconnect(cid)
            self.assertTrue(book4.connect("dev-victim", cid).ok)
            if cid == "reuse-c1":
                book4.disconnect("reuse-c2")
                self.assertTrue(book4.connect("dev-victim", "reuse-c2").ok)

        mb4 = MobileBridge(book4, on_close_connection=close_and_reuse)
        with self.assertRaises(MobileBridgeError) as caught:
            mb4.handle_phone_action("dev-phone", method="workspace.publish", conn_id="reuse-c1")
        self.assertEqual(caught.exception.code, "E_BRIDGE_MANAGE_SCOPE")
        self.assertEqual(closed_seen, ["reuse-c1"])
        self.assertTrue(book4.check_connection("reuse-c1", "read", expected_device_id="dev-victim").ok)
        self.assertTrue(book4.check_connection("reuse-c2", "read", expected_device_id="dev-victim").ok)

    def test_desktop_only_gate_enforcement_across_actions_and_projected_cards(self):
        book = ApprovingBook({"phone"})
        events = []
        bridge = WorkspaceBridge(None, device_book=book, on_plane_b=events.append)
        story = {
            "id": "st_0000000000000001", "project_id": "alpha", "author_principal": "agent:builder",
            "created_at_ms": 1, "ring_state": "needs_you", "blocking_decision_ref": "dec-sec",
            "archetype": "conflict_overlap_decision",
            "body": {
                "effect_card_ref": "card-sec", "gate": {"kind": "security"}, "narration": {"policy": "redacted"},
                "options": [
                    {"option_id": "a", "params_digest": "sha256:" + "1" * 64,
                     "gain": [{"kind": "tests_delta", "value": 1, "source_event_id": "e1"}],
                     "cost": [{"kind": "files_touched", "value": 1, "source_event_id": "e2"}]},
                    {"option_id": "b", "params_digest": "sha256:" + "2" * 64,
                     "gain": [{"kind": "tests_delta", "value": 0, "source_event_id": "e1"}],
                     "cost": [{"kind": "files_touched", "value": 0, "source_event_id": "e2"}]},
                ],
            },
        }
        bridge.dispatch("supervisory.story.publish", {"story": story})

        view = bridge.dispatch("supervisory.mobile.project", {
            "device_id": "phone", "cards": [{"card_ref": "card-sec", "can_decide": True}],
        })
        for item in (view["stories"][0], view["cards"][0]):
            self.assertIs(item["read_only"], True)
            self.assertIs(item["can_decide"], False)
            self.assertIs(item["desktop_only"], True)

        # Caller claiming gate_kind='other' cannot downgrade server-held 'security' card.
        with self.assertRaises(BadInput) as caught:
            bridge.dispatch("supervisory.mobile.action", {
                "device_id": "phone", "gate_kind": "other", "decision": "approve", "card_ref": "card-sec",
            })
        self.assertEqual(caught.exception.code, "E_BRIDGE_GATE_DESKTOP_ONLY")
        self.assertEqual(events[-1]["gate_kind"], "security")

        # method='approval.answer' alone (omitting both decision and gate_kind) fails desktop-only before admit.
        before_admits = book.admit_calls
        with self.assertRaises(BadInput) as caught:
            bridge.dispatch("supervisory.mobile.action", {"device_id": "phone", "method": "approval.answer"})
        self.assertEqual(caught.exception.code, "E_BRIDGE_GATE_DESKTOP_ONLY")
        self.assertEqual(book.admit_calls, before_admits)

        # Unknown card_ref fails closed without server confirmation.
        with self.assertRaises(BadInput) as caught:
            bridge.dispatch("supervisory.mobile.action", {
                "device_id": "phone", "gate_kind": "other", "decision": "approve", "card_ref": "card-unknown",
            })
        self.assertEqual(caught.exception.code, "E_BRIDGE_GATE_DESKTOP_ONLY")

        # Earlier benign story for the same card_ref cannot mask a later desktop-only story.
        benign = {**story, "id": "st_0000000000000000", "body": {**story["body"], "gate": {"kind": "filesystem"}}}
        del benign["body"]["narration"]
        bridge2 = WorkspaceBridge(None, device_book=book, on_plane_b=events.append)
        bridge2.dispatch("supervisory.story.publish", {"story": benign})
        bridge2.dispatch("supervisory.story.publish", {"story": story})
        with self.assertRaises(BadInput) as caught:
            bridge2.dispatch("supervisory.mobile.action", {
                "device_id": "phone", "gate_kind": "filesystem", "decision": "approve", "card_ref": "card-sec",
            })
        self.assertEqual(caught.exception.code, "E_BRIDGE_GATE_DESKTOP_ONLY")

        # Caller-projected cards cannot poison server-side gate resolution for non-restricted cards.
        direct = MobileBridge(book, card_gate_resolver=lambda ref: "filesystem" if ref == "card-fs" else None)
        direct.project_for_phone("phone", [], cards=[{"card_ref": "card-fs", "gate": {"kind": "merge"}}])
        accepted = direct.handle_phone_action("phone", gate_kind="filesystem", decision="approve", card_ref="card-fs")
        self.assertEqual((accepted["accepted"], accepted["gate_kind"]), (True, "filesystem"))

    def test_ordinary_prose_allowed_while_uri_variants_and_long_data_params_blocked_linearly(self):
        book = DeviceBook(clock=lambda: 0.0)
        book.add(PairingGrant("o1", "phone", "Phone", ("read",), 0.0), expires_at=3600.0)
        bridge = MobileBridge(book)
        prose_stories = [
            {"id": "st_1", "label": "Modified file: parser.c"},
            {"id": "st_2", "label": "Modified file: /src/parser.c"},
            {"id": "st_3", "label": "Data: 3/4 complete"},
            {"id": "st_4", "label": "No data: empty result set"},
        ]
        self.assertEqual(bridge.project_for_phone("phone", prose_stories)["stories"], prose_stories)

        # Repeated data:; markers without a comma must scan in linear time.
        t0 = time.perf_counter()
        self.assertIsNone(mobile_bridge._ExternalMatcher.search("data:;" * 512))
        self.assertLess((time.perf_counter() - t0) * 1000, 50.0)

        for uri in (
            "file:///etc/passwd", "file:/etc/passwd", r"file:\\server\share", "file:README.md",
            "ftp://host/file", "ftp:example.invalid", "https:", "https://evil.example/x",
            r"https:\\evil.example\x", "https:evil.example/x", "//[::1]/x", "//cdn.example/x.js",
            "data:text/plain,hi", "data: text/html,x", "data:;charset=utf-8,hi",
            "data:; charset=utf-8,hello", "data:;name=" + "a" * 160 + ",hello",
            "data:; charset=utf-8;name=" + "a" * 160 + ",text", "data:,hi", "data:;base64,AA==",
            "javascript:alert(1)", "vbscript:x", "fonts.gstatic.com", "@import 'x'",
            "<link rel=stylesheet>", "url(x)",
        ):
            with self.subTest(uri=uri), self.assertRaises(MobileBridgeError) as caught:
                bridge.project_for_phone("phone", [{"label": uri}])
            self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")

    def test_peek_is_non_renewing_and_rejects_unknown_device_before_scanning(self):
        now = 0.0
        book = DeviceBook(clock=lambda: now)
        book.add(PairingGrant("o1", "phone", "Phone", ("read",), 0.0), expires_at=pairing.PAIRING_MAX_AGE_S)
        now = 100.0
        self.assertTrue(book.peek("phone", "read").ok)
        now = pairing.PAIRING_UNUSED_AGE_S
        self.assertEqual(book.admit("phone", "read").code, "device_expired")

        bridge = MobileBridge(book)
        huge_stories = [{"id": f"st_{i:016x}", "body": {"text": "x" * 200_000}} for i in range(50)]
        with mock.patch.object(bridge, "_snapshot", wraps=bridge._snapshot) as spy:
            t0 = time.perf_counter()
            with self.assertRaises(MobileBridgeError) as caught:
                bridge.project_for_phone("unknown-dev", huge_stories)
            self.assertEqual(caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")
            spy.assert_not_called()
            self.assertLess((time.perf_counter() - t0) * 1000, 200.0)

        ws = WorkspaceBridge(None, device_book=book)
        with self.assertRaises(BadInput) as ws_caught:
            ws.dispatch("supervisory.mobile.project", {"device_id": "unknown-dev"})
        self.assertEqual(ws_caught.exception.code, "E_BRIDGE_DEVICE_STATE_UNAVAILABLE")

    def test_device_state_imported_directly_and_expired_heap_swept_on_reuse(self):
        self.assertIs(mobile_bridge.device_state, device_state)
        self.assertIsInstance(MobileBridge().device_book, DeviceBook)

        now = 0.0
        book = DeviceBook(clock=lambda: now, revoked_connection_keep_s=10.0)
        book.add(PairingGrant("o-bulk", "dev-bulk", "Phone", ("read",), now), expires_at=now + 3600)
        book.add(PairingGrant("o-peer", "dev-peer", "Peer", ("read",), now), expires_at=now + 3600)
        for i in range(1000):
            self.assertTrue(book.connect("dev-bulk", f"c-{i}").ok)
        book.revoke("dev-bulk")
        t0 = time.perf_counter()
        for i in range(1000):
            book.disconnect(f"c-{i}")
        self.assertLess((time.perf_counter() - t0) * 1000, 200.0)
        self.assertEqual(len(book._revoked), 1000)

        # Advancing past retention and performing an unrelated connection sweeps all expired heap entries.
        now = 11.0
        self.assertTrue(book.connect("dev-peer", "unrelated-conn").ok)
        self.assertEqual(len(book._revoked), 0)
        self.assertEqual(len(book._revoked_heap), 0)

    def test_digest_keyed_banner_deduplication_and_delayed_suppression(self):
        def decision_story(num: int, blocking_ref: str, card_ref: str = "card-ref") -> dict:
            options = [
                {
                    "option_id": name, "params_digest": "sha256:" + digit * 64,
                    "gain": [{"kind": "tests_delta", "value": tests, "source_event_id": "a1"}],
                    "cost": [{"kind": "files_touched", "value": files, "source_event_id": "a2"}],
                }
                for name, digit, tests, files in (("apply", "1", 3, 2), ("keep", "2", 0, 0))
            ]
            return {
                "id": f"st_{num:016x}", "project_id": "proj", "author_principal": "agent:a1",
                "archetype": "conflict_overlap_decision", "ring_state": "needs_you",
                "blocking_decision_ref": blocking_ref, "created_at_ms": num,
                "body": {"effect_card_ref": card_ref, "options": options},
            }

        digest = "sha256:" + "d" * 64
        other_digest = "sha256:" + "e" * 64
        bridge = WorkspaceBridge(None, clock=lambda: 10.0)
        bridge._principals.register_human("human:reader", "A" * 43)

        # Pending digest-keyed banner without story_id must not double-count the same story decision.
        story = decision_story(1, digest, card_ref="card-001")
        bridge.dispatch("supervisory.story.publish", {"story": story})
        bridge.dispatch("supervisory.quiet.schedule", {
            "banner": {"id": digest, "blocking": True}, "ui_state": {"typing": True}, "now_s": 1,
        })
        snap = bridge.dispatch("supervisory.snapshot", {})
        self.assertEqual(snap["header"], "One thing needs you")
        self.assertEqual(len(snap["header_needs_you"]), 1)

        # A banner keyed by effect_card_ref also deduplicates, while an unrelated banner increments to 2.
        bridge.dispatch("supervisory.quiet.schedule", {
            "banner": {"id": "card-001", "blocking": True}, "ui_state": {"typing": True}, "now_s": 2,
        })
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["header"], "One thing needs you")
        bridge.dispatch("supervisory.quiet.schedule", {
            "banner": {"id": other_digest, "blocking": True}, "ui_state": {"typing": True}, "now_s": 3,
        })
        self.assertEqual(bridge.dispatch("supervisory.snapshot", {})["header"], "2 things need you")

        # Denying the card retires both digest/card-ref banners and suppresses delayed copies without story_id.
        bridge.dispatch("supervisory.card.decide", dict(
            principal_id="human:reader", card_digest=digest, params_digest=digest, decision="deny",
        ))
        bridge.dispatch("supervisory.card.decide", dict(
            principal_id="human:reader", card_digest=other_digest, params_digest=other_digest, decision="deny",
        ))
        snap_after = bridge.dispatch("supervisory.snapshot", {})
        self.assertEqual((snap_after["header"], snap_after["header_needs_you"]), ("Nothing needs you", []))

        for idx, late_id in enumerate((digest, "card-001", other_digest), start=4):
            bridge.dispatch("supervisory.quiet.schedule", {
                "banner": {"id": late_id, "blocking": True}, "ui_state": {"typing": True}, "now_s": idx,
            })
        snap_late = bridge.dispatch("supervisory.snapshot", {})
        self.assertEqual((snap_late["header"], snap_late["header_needs_you"]), ("Nothing needs you", []))

        # Partial resolution of one story sharing a ref must not suppress a still-pending sibling story.
        bridge2 = WorkspaceBridge(None, clock=lambda: 20.0)
        s1 = decision_story(10, "shared-ref", card_ref="shared-card")
        s2 = decision_story(11, "shared-ref", card_ref="shared-card")
        bridge2.dispatch("supervisory.story.publish", {"story": s1})
        bridge2.dispatch("supervisory.story.publish", {"story": s2})
        bridge2.dispatch("supervisory.quiet.schedule", {
            "banner": {"id": "shared-ref", "blocking": True}, "ui_state": {"typing": True}, "now_s": 1,
        })
        bridge2.dispatch("supervisory.story.resolve", {"story_id": s1["id"]})
        snap_partial = bridge2.dispatch("supervisory.snapshot", {})
        self.assertEqual(snap_partial["header"], "One thing needs you")
        self.assertEqual(len(snap_partial["header_needs_you"]), 1)
        bridge2.dispatch("supervisory.story.resolve", {"story_id": s2["id"]})
        bridge2.dispatch("supervisory.quiet.schedule", {
            "banner": {"id": "shared-ref", "blocking": True}, "ui_state": {"typing": True}, "now_s": 2,
        })
        snap_done = bridge2.dispatch("supervisory.snapshot", {})
        self.assertEqual((snap_done["header"], snap_done["header_needs_you"]), ("Nothing needs you", []))


if __name__ == "__main__":
    unittest.main()
