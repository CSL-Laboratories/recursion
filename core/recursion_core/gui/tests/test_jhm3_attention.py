"""Offline acceptance tests for JHM3 attention limits and verdicts."""

import ast
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock

from recursion_core.events.plane_a_telemetry import NullTelemetry
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.gui.agent_stories import AgentStoryError, AgentStoryFeed, QuietWindowScheduler
from recursion_core.gui.mobile_bridge import MobileBridge, MobileBridgeError
from recursion_core.gui.supervisory_rungs import RUNG_ORDER, SupervisoryRungController, SupervisoryRungError
from recursion_core.gui.jhm3_monitor import (
    Jhm3Monitor, Jhm3MonitorError, build_plane_b_envelope, make_plane_b_ledger_sink,
)
from recursion_core.plugin_security import signing


def _metrics(**changes):
    baseline = {
        "merged_changes": 100,
        "surviving_changes": 98,
        "changed_lines": 1000,
        "rework_lines": 20,
        "reviewed": 1000,
        "injected": 30,
        "detected": 30,
        "aor_min": 0.70,
        "operator_alarms_per_hr": 6.0,
        "agent_escalations_per_hr": (0.1, 0.1),
        "agents_active": 2,
    }
    return dict(baseline, **changes)


class Jhm3AttentionTests(unittest.TestCase):
    def setUp(self):
        self.plane_b = []
        self.monitor = Jhm3Monitor(on_plane_b=self.plane_b.append)

    @contextmanager
    def _refused(self, code):
        start = len(self.plane_b)
        with self.assertRaises(Jhm3MonitorError) as caught:
            yield
        self.assertEqual(caught.exception.code, code)
        self.assertEqual([event["code"] for event in self.plane_b[start:]], [code])

    def test_isa182_alarm_flood_capped(self):
        """AT-W32B-08. Excess alarms go exclusively to the project digest."""
        monitor = self.monitor
        stamps = [0, 60, 120, 180, 240, 300]
        for count, stamp in enumerate(stamps, 1):
            result = monitor.record_alarm(stamp, "alpha", f"Alarm {count}")
            self.assertEqual(result["active_count"], count)
        self.assertEqual(monitor._alarm_times, stamps)
        self.assertEqual(monitor.shelved_digests, [])
        self.assertEqual(self.plane_b, [])

        for number, stamp in ((7, 360), (8, 420)):
            with self.subTest(alarm=number):
                with self._refused("E_UX_ALARM_BUDGET"):
                    monitor.record_alarm(stamp, "alpha", f"Alarm {number}")
                self.assertEqual(monitor._alarm_times, stamps)
                self.assertEqual(self.plane_b[-1]["active_count"], 6)
                self.assertEqual(len(monitor.shelved_digests), 1)
                digest = monitor.shelved_digests[0]
                self.assertEqual(digest["project_id"], "alpha")
                self.assertEqual(digest["archetype"], "digest_list")
                self.assertEqual(digest["count"], number - 6)
                self.assertEqual(digest["summaries"], [f"Alarm {i}" for i in range(7, number + 1)])

        # Only the first slot expires at the exact hour boundary.
        result = monitor.record_alarm(3600, "alpha", "New window")
        self.assertEqual(result["active_count"], 6)
        self.assertEqual(monitor._alarm_times, stamps[1:] + [3600])
        self.assertEqual(monitor.shelved_digests[0]["count"], 2)

    def test_ut_ceiling_defers(self):
        """AT-W32B-13. Only blocking stories remain active above the ceiling."""
        monitor = self.monitor
        stories = [
            {"id": "st_0000000000000001", "ring_state": "unseen"},
            {"id": "st_0000000000000002", "ring_state": "needs_you", "blocking_decision_ref": "d1"},
            {"id": "st_0000000000000003", "ring_state": "eureka"},
            {"id": "st_0000000000000004", "ring_state": "needs_you", "blocking": True},
        ]
        original = deepcopy(stories)
        result = monitor.check_utilization(0.70, stories)
        self.assertEqual(result["deferred_count"], 0)
        self.assertEqual(result["active_stories"], original)
        self.assertEqual(monitor.active_stories, original)
        self.assertEqual(monitor.deferred_stories, [])
        self.assertEqual(self.plane_b, [])

        with self._refused("E_JHM3_UT_CEILING"):
            monitor.check_utilization(0.75, stories)
        self.assertEqual(stories, original)
        self.assertEqual(monitor.active_stories, [original[1], original[3]])
        self.assertEqual(monitor.deferred_stories, [original[0], original[2]])
        self.assertEqual(self.plane_b[-1]["ut_ratio"], 0.75)
        self.assertEqual(self.plane_b[-1]["active_count"], 2)
        self.assertEqual(self.plane_b[-1]["deferred_count"], 2)

    def test_utilization_replaces_the_snapshot_and_blocking_wins(self):
        normal = {"id": "a", "ring_state": "unseen"}
        blocking = dict(normal, blocking=True)
        other = dict(normal, id="b")
        monitor = self.monitor
        for sample in ([normal, normal, other], [other, normal, other]):
            with self._refused("E_JHM3_UT_CEILING"):
                monitor.check_utilization(0.8, sample)
            self.assertEqual(monitor.active_stories, [])
            self.assertCountEqual(monitor.deferred_stories, [normal, other])
            self.assertEqual(self.plane_b[-1]["deferred_count"], 2)
        for sample in ([normal, blocking, other], [blocking, normal, other]):
            with self._refused("E_JHM3_UT_CEILING"):
                monitor.check_utilization(0.8, sample)
            self.assertEqual(monitor.active_stories, [blocking])
            self.assertEqual(monitor.deferred_stories, [other])
        monitor.check_utilization(0.7, [normal, other, other])
        self.assertEqual(monitor.active_stories, [normal, other])
        self.assertEqual(monitor.deferred_stories, [])

    def test_concurrent_supervisory_conservation_and_external_hooks(self):
        workers, rounds = 8, 48
        total = workers * rounds
        start = threading.Barrier(workers, timeout=30)
        calls, guard = Counter(), threading.Lock()
        objects = {}

        def outside(name):
            for obj in objects.values():
                self.assertFalse(obj._lock._is_owned(), name)
            with guard:
                calls[name] += 1

        def sink(name):
            def record(event):
                outside(name)
                event.clear()
                objects["rung"].snapshot()
            return record

        class Book:
            def admit(self, device, scope):
                outside("admit")
                return scope == "read"

            def revoke(self, device):
                outside("revoke")

        def leases():
            outside("leases")
            return [{"agent_id": "agent:a", "last_seen_s": 0}]

        rungs = objects["rung"] = SupervisoryRungController(on_plane_b=sink("rung"))
        feed = objects["feed"] = AgentStoryFeed(on_plane_b=sink("feed"))
        quiet = objects["quiet"] = QuietWindowScheduler(on_plane_b=sink("quiet"))
        monitor = objects["alarm"] = Jhm3Monitor(on_plane_b=sink("alarm"))
        mobile = objects["phone"] = MobileBridge(Book(), on_plane_b=sink("phone"))

        def work(worker):
            if sys._xoptions.get("gil") == "0":
                self.assertFalse(sys._is_gil_enabled())
            start.wait()
            for i in range(rounds):
                num = worker * rounds + i
                sid = f"st_{num:016x}"
                rung = RUNG_ORDER[num % len(RUNG_ORDER)]
                self.assertEqual(rungs.pin(rung)["rung"], rung)
                count = rungs.count_live_leases(leases, 0)
                self.assertEqual(rungs.observe(count, 0)["n_agents"], 1)
                self.assertFalse(rungs.unpin()["pinned"])
                with self.assertRaisesRegex(SupervisoryRungError, "E_UX_NODE_CAP"):
                    rungs.pin("bad")
                story = dict(id=sid, project_id="demo", author_principal="agent:a", created_at_ms=i,
                             archetype="digest_list", ring_state="unseen", body={"items": []})
                feed.publish(story)
                feed.publish(dict(story, id=f"st_{total + i:016x}"))
                with self.assertRaisesRegex(AgentStoryError, "E_STORY_STATE_UNBOUND"):
                    feed.publish(dict(story, read=True))
                feed.bookmark(sid)
                feed.reply(sid, "note", "human:reviewer")
                feed.post_to_blackboard(story)
                try:
                    quiet.enqueue(story, ui_state={}, now_s=0)
                except AgentStoryError as exc:
                    self.assertEqual(exc.code, "E_UX_ALARM_BUDGET")
                try:
                    monitor.record_alarm(0, "demo", sid)
                except Jhm3MonitorError as exc:
                    self.assertEqual(exc.code, "E_UX_ALARM_BUDGET")
                monitor.record_ui_local_annotation(sid, "ok")
                self.assertEqual(mobile.project_for_phone("phone", [story])["stories"], [story])
                with self.assertRaisesRegex(MobileBridgeError, "E_BRIDGE_MANAGE_SCOPE"):
                    mobile.handle_phone_action("phone", requested_scope="manage")

        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(work, range(workers)))
        ids = {f"st_{i:016x}" for i in range(total)}
        self.assertEqual(rungs.telemetry_rung, RUNG_ORDER[0])
        self.assertEqual(len(feed.stories), total + rounds)
        self.assertEqual(len({story["id"] for story in feed.stories}), total + rounds)
        self.assertEqual(feed.bookmarks, ids)
        self.assertCountEqual([row["story_id"] for row in feed.user_replies], ids)
        self.assertCountEqual([row["id"] for row in feed.blackboard], ids)
        self.assertEqual((quiet.tokens, len(quiet.shown)), (0, 2))
        digest, = quiet.digest_stories
        self.assertEqual((digest["count"], len(digest["body"]["items"])), (total - 2, 7))
        self.assertEqual(set(monitor.local_annotations), ids)
        self.assertEqual(monitor._alarm_times, [0] * 6)
        alarm, = monitor.shelved_digests
        self.assertEqual((alarm["count"], len(alarm["summaries"])), (total - 6, 7))
        self.assertEqual(calls, Counter(rung=total, feed=total, quiet=total - 2, alarm=total - 6, phone=total,
                                        admit=total, revoke=total, leases=total))
        for name, obj in objects.items():
            self.assertEqual(len(obj.plane_b_events), calls[name])
            self.assertTrue(all("code" in event for event in obj.plane_b_events))

    def test_alarm_and_annotation_retention_under_load(self):
        monitor = Jhm3Monitor()
        for i in range(10000):
            monitor.record_ui_local_annotation(str(i), "local")
            if i < 6:
                monitor.record_alarm(0, str(i), "initial")
            else:
                with self.assertRaises(Jhm3MonitorError) as refused:
                    monitor.record_alarm(0, str(i), "shelved")
                self.assertEqual(refused.exception.code, "E_UX_ALARM_BUDGET")
        self.assertEqual(list(monitor.local_annotations), list(map(str, range(8976, 10000))))
        self.assertEqual(len(monitor.plane_b_events), 512)
        self.assertEqual(monitor.telemetry._ring, [])
        self.assertIsInstance(monitor.shelved_digests, list)
        self.assertEqual([d["project_id"] for d in monitor.shelved_digests], list(map(str, range(9744, 10000))))
        for i in range(10):
            with self.assertRaises(Jhm3MonitorError):
                monitor.record_alarm(0, "9744", str(i))
        oldest = monitor.shelved_digests[0]
        self.assertEqual(oldest["count"], 11)
        self.assertEqual(oldest["summaries"], list(map(str, range(3, 10))))

    def test_large_utilization_sample_keeps_total_counts_and_bounded_copies(self):
        stories = [{"id": i, "blocking": i % 2 == 0} for i in range(10000)]
        result = self.monitor.check_utilization(0.7, stories)
        self.assertEqual(result["active_stories"], stories[-512:])
        for _ in range(2):
            with self._refused("E_JHM3_UT_CEILING"):
                self.monitor.check_utilization(0.8, stories)
            self.assertEqual(self.plane_b[-1]["active_count"], 5000)
            self.assertEqual(self.plane_b[-1]["deferred_count"], 5000)
            self.assertEqual(self.monitor.deferred_stories, stories[-1023::2])
            self.assertEqual(self.monitor.active_stories, stories[-1024::2])
        stories[-1]["id"] = -1
        self.assertEqual(self.monitor.deferred_stories[-1]["id"], 9999)

    def test_plane_b_sink_signs_statements_for_ledger_and_split_plane(self):
        from recursion_core.events import plane_b_ledger as pb
        from recursion_core.events.split_plane import SplitPlane

        names = ("agent:supervisor", "host:ledger")
        real = signing.backend_available()
        if real:
            pairs = [pb.generate_ed25519_keypair() for _ in names]
            signers = [(name, private) for name, (private, _) in zip(names, pairs)]
            registry = {name: public for name, (_, public) in zip(names, pairs)}
            folder = self.enterContext(tempfile.TemporaryDirectory())
            ledger = self.enterContext(pb.PlaneBLedger(Path(folder), registry))
        else:
            # Keep DSSE framing live on stdlib-only hosts. No simulated signature enters a real ledger.
            class ShapeSigner:
                def sign(self, message):
                    return hashlib.sha512(message).digest()

            self.enterContext(mock.patch.object(signing, "signing_backend", return_value=(ShapeSigner, None)))
            signers = [(name, ShapeSigner()) for name in names]
            ledger = mock.Mock(spec=pb.PlaneBLedger)

        direct = make_plane_b_ledger_sink(ledger, signers)
        split = make_plane_b_ledger_sink(SplitPlane(NullTelemetry(), ledger), signers, predicate_type="urn:test:alarm")
        event = {"code": "E_UX_ALARM_BUDGET", "active_count": 6}
        first = direct(event)
        second = split(event)
        if real:
            self.assertEqual((first.seq, second.seq), (1, 2))
            self.assertEqual(ledger.verify_ledger().entry_count, 2)
            envelopes = [json.loads(line)["dsse"] for line in ledger.log_path.read_bytes().splitlines()]
        else:
            envelopes = [call.args[0] for call in ledger.append_entry.call_args_list]
        self.assertEqual(len(envelopes), 2)
        types = ("https://csl.dev/attestations/supervisory-plane-b/v1", "urn:test:alarm")
        for envelope, predicate_type in zip(envelopes, types):
            self.assertEqual(envelope["payloadType"], pb.IN_TOTO_PAYLOAD_TYPE)
            self.assertEqual(tuple(s["keyid"] for s in envelope["signatures"]), names)
            raw = base64.b64decode(envelope["payload"], validate=True)
            if real:
                self.assertEqual(pb.verify_dsse_threshold(envelope, registry), (*names, raw))
            else:
                frame = pb.dsse_pae(pb.IN_TOTO_PAYLOAD_TYPE, raw)
                for sig in envelope["signatures"]:
                    self.assertEqual(base64.b64decode(sig["sig"], validate=True), hashlib.sha512(frame).digest())
            statement = json.loads(raw)
            self.assertEqual(statement["_type"], "https://in-toto.io/Statement/v1")
            self.assertEqual(statement["predicateType"], predicate_type)
            self.assertEqual(statement["predicate"], event)
            expected = hashlib.sha256(json.dumps(event, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            self.assertEqual(statement["subject"][0]["digest"], {"sha256": expected})

        from recursion_core.gui.workspace_bridge import BadInput, WorkspaceBridge
        events = []
        bridge = WorkspaceBridge(None, plane_b_ledger=ledger, plane_b_signers=signers, on_plane_b=events.append)
        with self.assertRaisesRegex(BadInput, "E_CARD_AGENT_APPROVER"):
            bridge.dispatch("supervisory.card.visible", {"principal_id": "human:nobody"})
        self.assertEqual(events[0]["code"], "E_CARD_AGENT_APPROVER")
        self.assertEqual(ledger.verify_ledger().entry_count if real else ledger.append_entry.call_count, 3)

    def test_plane_b_refuses_affect_labels_and_oversize_before_signing(self):
        from recursion_core.events import plane_b_ledger as pb
        with mock.patch.object(pb, "sign_dsse_envelope") as sign:
            for event in ({"detail": [{"mood": "x"}]}, {"event_kind": "reaction"}, {"emoji_label": "x"}):
                with self.assertRaisesRegex(Jhm3MonitorError, "E_JHM3_AFFECT_LABEL_REFUSED"):
                    build_plane_b_envelope(event, [])
            with self.assertRaisesRegex(Jhm3MonitorError, "E_PLANE_B_OVERSIZE"):
                build_plane_b_envelope({"detail": "x" * 262000}, [])
            with self.assertRaises(ValueError):
                build_plane_b_envelope({"ratio": float("nan")}, [])
            sign.assert_not_called()

    def test_monitor_import_firewall(self):
        path = Path(__file__).resolve().parents[1] / "jhm3_monitor.py"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        forbidden = {
            "socket", "http", "urllib", "ssl", "asyncio", "ftplib", "smtplib", "xmlrpc",
            "cryptography", "eval",
        }
        violations = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                prefix = (node.module + ".") if node.module else ""
                names = [prefix + alias.name for alias in node.names]
            else:
                continue
            for name in names:
                if forbidden.intersection(name.split(".")):
                    violations.append((node.lineno, name))
        self.assertEqual(violations, [])

    def test_verdict_requires_all_three_factors(self):
        from recursion_core.events import split_plane
        metrics = _metrics()
        result = self.monitor.evaluate_verdict(**metrics)
        for key in ("f1", "f2", "f3", "passed"):
            self.assertIs(result[key], True)
        self.assertEqual(result["reasons"], [])
        self.assertGreaterEqual(result["aor_lcb"], metrics["aor_min"])
        self.assertEqual(
            result["aor_lcb"],
            split_plane.anytime_bernoulli_lcb(metrics["detected"], metrics["injected"]),
        )

        for factor, changes in (
            ("F1", {"surviving_changes": 89}),
            ("F1", {"rework_lines": 151}),
            # The raw fraction 25/30 passes, but its lower confidence bound fails.
            ("F2", {"detected": 25}),
            ("F2", {"reviewed": 2000}),
            ("F3", {"operator_alarms_per_hr": 6.01}),
            ("F3", {"agent_escalations_per_hr": (3.01, 0.1)}),
        ):
            with self.subTest(factor=factor, changes=changes):
                result = self.monitor.evaluate_verdict(**_metrics(**changes))
                for key in ("f1", "f2", "f3"):
                    self.assertIs(result[key], key.upper() != factor)
                self.assertIs(result["passed"], False)
                self.assertEqual(result["reasons"], [factor])
                if "detected" in changes:
                    self.assertLess(result["aor_lcb"], metrics["aor_min"])

    def test_verdict_fails_closed_without_split_plane(self):
        monitor = Jhm3Monitor(split_plane_loader=lambda: (_ for _ in ()).throw(ImportError("missing")))
        result = monitor.evaluate_verdict(**_metrics())
        self.assertIs(result["f2"], False)
        self.assertIs(result["passed"], False)
        self.assertIn("F2", result["reasons"])
        self.assertIn("split_plane_unavailable", result["reasons"])

    def test_canary_rate_boundaries_and_isolation(self):
        for reviewed, injected, seed in (
            (0, 0, False),
            (24, 0, False),  # One more would exceed 4%.
            (25, 0, True),
            (50, 0, True),
            (51, 1, True),
            (100, 1, True),
            (100, 2, False),  # Already at the 2% floor.
            (100, 3, False),
            (100, 4, False),
        ):
            with self.subTest(reviewed=reviewed, injected=injected):
                card = self.monitor.seed_canary("card-1", reviewed_count=reviewed, injected_count=injected)
                if not seed:
                    self.assertIsNone(card)
                    continue
                self.assertIsNotNone(card)
                self.assertGreaterEqual((injected + 1) / reviewed, 0.02)
                self.assertLessEqual((injected + 1) / reviewed, 0.04)
                self.assertIs(card["canary"], True)
                self.assertIs(card["executable"], False)
                self.assertIsNone(card["effect"])
                self.assertEqual(card["plane"], "plane_a_only")
        self.assertEqual(self.plane_b, [])

    def test_dwpd_target_and_hard_cap(self):
        self.assertIs(self.monitor.check_dwpd(0.0045)["within_target"], True)
        self.assertIs(self.monitor.check_dwpd(0.008)["within_target"], False)
        self.assertEqual(self.plane_b, [])
        with self._refused("E_PLANE_A_DWPD"):
            self.monitor.check_dwpd(0.01)
        self.assertEqual(self.plane_b[-1]["hard_cap"], 0.01)
        self.assertEqual(self.monitor.telemetry._ring, [])

    def test_dwpd_exhaustion_preserves_previous_write(self):
        # Each event costs 0.005 drive writes. The second reaches the hard cap.
        telemetry = NullTelemetry(
            dwpd_ceiling=0.01, drive_capacity_bytes=200 * 4096, estimated_page_bytes=4096, clock=lambda: 0,
        )
        monitor = Jhm3Monitor(telemetry=telemetry, on_plane_b=self.plane_b.append)
        result = monitor.record_telemetry_event({"event_kind": "story_view", "ts_ms": 1})
        self.assertIs(result["recorded"], True)
        self.assertEqual(len(telemetry._ring), 1)
        before = deepcopy(telemetry._ring)
        self.assertEqual(self.plane_b, [])
        with self._refused("E_PLANE_A_DWPD"):
            monitor.record_telemetry_event({"event_kind": "card_view", "ts_ms": 2})
        self.assertEqual(telemetry.shed_count, 1)
        self.assertEqual(telemetry._ring, before)

if __name__ == "__main__":
    unittest.main()
