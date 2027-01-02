"""Checkpoint identity, causal history, state-only grading and atomic rewind."""

import hashlib
import json
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from threading import Barrier, Event
from unittest.mock import patch

from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount, StaleGeneration, VfsError, View
from recursion_core.workspace.flight_recorder import CausalFlightRecorder
from recursion_core.workspace.hooks import WorkspaceFlightService
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric
from recursion_core.workspace.time_travel import (
    CheckpointNode,
    TimeTravelEngine,
    TimeTravelError,
    WorkspaceTimeline,
)


def workspace():
    return Mount(snapshot_from_files({"/status": b"good", "/a": b"base"}))


def capture(mount, branch):
    with CausalFlightRecorder() as recorder:
        session = recorder.start_session("run-1", mount, branch)
        bundle, _ = session.finish(cot_trace="<think>private reasoning</think>",
                                   assistant_claim="Successfully updated the file.")
    return bundle


def rubric():
    return SplitRubric([RubricCheck("status", "file_contains", path="/status", expected="good")])


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.mount = workspace()
        self.main = self.mount.main
        self.engine = TimeTravelEngine("m")

    def snapshot(self):
        encoded = self.engine.timeline_snapshot("m")
        doc = json.loads(encoded)
        self.assertEqual(encoded, json.dumps(doc, sort_keys=True, separators=(",", ":")))
        return doc

    def test_replay_source_unchanged(self):
        # Pin the whole source including comments, with platform checkout line endings normalized.
        source = Path(__file__).resolve().parents[1] / "replay.py"
        self.assertEqual(hashlib.sha256(source.read_bytes().replace(b"\r\n", b"\n")).hexdigest(),
                         "fdb8d2d8ef413bbd4e65f7139efe76c9e37efddea348d91c98a2dde28a80449c")

    def test_fork_uses_immutable_head_even_after_both_live_branches_change(self):
        self.main.commit({"/a": None, "/A": b"new", "/dir/data": b"\x00\xff"}, 0)
        head = self.main.head
        node = self.engine.record_checkpoint(self.mount, 0, label="first")
        self.assertIsInstance(self.engine.timeline, WorkspaceTimeline)
        self.assertIsInstance(node, CheckpointNode)
        self.assertEqual(node.revision, 1)
        self.assertEqual(node.tree_digest, self.main.view().tree_digest())
        with self.assertRaises(FrozenInstanceError):
            node.label = "mutated"
        child = self.mount.branch(node.branch_id)
        self.assertIs(child.head.root, head.root)
        child.commit({"/A": b"child"}, 0)
        self.main.commit({"/dir/data": None}, 1)
        result = self.engine.restore_checkpoint(self.mount, node.checkpoint_id, expected_revision=1)
        restored = self.mount.branch(result["branch_id"])
        self.assertNotIn(restored.id, (0, child.id))
        self.assertIs(restored.head.root, head.root)
        self.assertIs(restored.head.case_root, head.case_root)
        self.assertIsNone(restored.view().lookup("/a"))
        self.assertEqual(restored.view().lookup("/dir/data").data, b"\x00\xff")
        self.assertEqual(restored.view().tree_digest(), node.tree_digest)
        self.assertEqual(child.view().lookup("/A").data, b"child")
        self.assertIsNone(self.main.view().lookup("/dir/data"))
        self.assertEqual(result["revision"], self.snapshot()["revision"])
        self.assertGreater(result["revision"], 1)
        next_node = self.engine.record_checkpoint(self.mount, restored.id)
        self.assertEqual(next_node.parent_checkpoint_id, node.checkpoint_id)

    def test_implicit_parents_follow_the_branch_and_explicit_parent_must_exist(self):
        root = self.engine.record_checkpoint(self.mount, 0)
        left = self.engine.record_checkpoint(self.mount, root.branch_id)
        right = self.engine.record_checkpoint(self.mount, 0)
        self.assertEqual(left.parent_checkpoint_id, root.checkpoint_id)
        self.assertEqual(right.parent_checkpoint_id, root.checkpoint_id)
        before = self.snapshot()
        with self.assertRaises(TimeTravelError):
            self.engine.record_checkpoint(self.mount, 0, parent_checkpoint_id="missing")
        with self.assertRaises(TimeTravelError):
            self.engine.restore_checkpoint(workspace(), root.checkpoint_id, expected_revision=3)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual([node["revision"] for node in before["nodes"]], [1, 2, 3])
        self.assertEqual(before["mount_id"], "m")

    def test_rewind_saves_exact_dirty_target_and_preserves_generation_guards(self):
        original = self.engine.record_checkpoint(self.mount, 0)
        branch = self.mount.branch(original.branch_id)
        branch.commit({"/a": b"dirty", "/status": None}, 0)
        dirty = branch.view()
        receipt = self.engine.restore_checkpoint(self.mount, original.checkpoint_id, mode="rewind",
                                                 target_branch_id=branch.id, expected_revision=1)
        self.assertEqual(receipt["branch_id"], branch.id)
        self.assertEqual(branch.view().tree_digest(), original.tree_digest)
        with self.assertRaises(StaleGeneration):
            branch.commit({"/a": b"straggler"}, dirty.generation)
        history = self.snapshot()
        self.assertEqual(history["revision"], receipt["revision"])
        self.assertEqual(history["head_checkpoint_id"], original.checkpoint_id)
        safety = history["nodes"][-1]
        self.assertEqual(safety["checkpoint_id"], receipt["safety_checkpoint_id"])
        self.assertEqual(safety["parent_checkpoint_id"], original.checkpoint_id)
        self.assertEqual(safety["tree_digest"], dirty.tree_digest())
        self.assertIsNone(safety["grade_passed"])
        undo = self.engine.restore_checkpoint(self.mount, safety["checkpoint_id"],
                                              expected_revision=history["revision"])
        self.assertIs(self.mount.branch(undo["branch_id"]).head.root, dirty.head.root)
        self.assertEqual(self.engine.record_checkpoint(self.mount, branch.id).parent_checkpoint_id,
                         original.checkpoint_id)

    def test_conflicts_and_invalid_requests_have_no_side_effects(self):
        node = self.engine.record_checkpoint(self.mount, 0)
        for revision in (0, 2, True, 1.0, None):
            with self.subTest(revision=revision), self.assertRaises(TimeTravelError) as caught:
                self.engine.restore_checkpoint(self.mount, node.checkpoint_id, expected_revision=revision)
            self.assertEqual((caught.exception.code, caught.exception.detail), ("conflict", "revision_mismatch"))
        for options in ({"mode": "unknown"}, {"mode": "fork", "target_branch_id": 0},
                        {"mode": "rewind", "target_branch_id": 42}, {"rubric": rubric()}):
            with self.assertRaises(TimeTravelError):
                self.engine.restore_checkpoint(self.mount, node.checkpoint_id, expected_revision=1, **options)
        self.assertEqual(self.snapshot()["revision"], 1)
        self.assertEqual(self.main.fork().id, node.branch_id + 1)

    def test_digest_mismatch_cannot_publish_or_move_a_head(self):
        node = self.engine.record_checkpoint(self.mount, 0)
        self.main.commit({"/a": b"pending"}, 0)
        before = self.snapshot()
        head = self.main.head
        for mode in ("fork", "rewind"):
            with patch.object(View, "tree_digest", return_value="corrupt"):
                with self.assertRaisesRegex(TimeTravelError, "E_TIMETRAVEL_DIGEST_MISMATCH"):
                    self.engine.restore_checkpoint(self.mount, node.checkpoint_id, expected_revision=1, mode=mode)
            self.assertEqual(self.snapshot(), before)
            self.assertIs(self.main.head, head)
        self.assertEqual(self.main.fork().id, node.branch_id + 1)

    def test_bad_fork_is_checked_again_before_it_becomes_visible(self):
        node = self.engine.record_checkpoint(self.mount, 0)
        self.main.commit({"/a": b"unexpected"}, 0)
        fork = self.mount.fork_head
        with patch.object(self.mount, "fork_head", side_effect=lambda parent, saved: fork(parent, self.main.head)):
            with self.assertRaisesRegex(TimeTravelError, "E_TIMETRAVEL_DIGEST_MISMATCH"):
                self.engine.restore_checkpoint(self.mount, node.checkpoint_id, expected_revision=1)
        with self.assertRaises(VfsError):
            self.mount.branch(node.branch_id + 1)
        self.assertEqual(self.engine.revision, 1)

    def test_invalid_regrade_cannot_move_the_workspace_or_publish_a_checkpoint(self):
        bundle = capture(self.mount, self.main)
        node = self.engine.record_checkpoint(self.mount, 0)
        self.main.commit({"/status": b"dirty"}, 0)
        head, before = self.main.head, self.snapshot()
        for bad in (replace(bundle, partial_workspace=True), replace(bundle, run_id=1)):
            with self.assertRaises(TimeTravelError):
                self.engine.restore_checkpoint(self.mount, node.checkpoint_id, expected_revision=1,
                                               mode="rewind", rubric=rubric(), bundle=bad)
            self.assertIs(self.main.head, head)
            self.assertEqual(self.snapshot(), before)

    def test_regrade_checks_the_restored_view_and_keeps_prose_out_of_history(self):
        self.main.commit({"/status": b"bad"}, 0)
        node = self.engine.record_checkpoint(self.mount, 0)
        self.main.commit({"/status": b"good"}, 1)
        bundle = capture(self.mount, self.main)
        self.assertTrue(rubric().grade(bundle).passed)
        receipt = self.engine.restore_checkpoint(self.mount, node.checkpoint_id, expected_revision=1,
                                                 rubric=rubric(), bundle=bundle)
        graded = receipt["verdict"]
        self.assertIs(graded["cot_stripped"], True)
        self.assertFalse(graded["passed"])
        self.assertTrue(graded["state_claim_divergence"])
        self.assertEqual(graded["post_state_hash"], node.tree_digest)
        self.assertNotIn("private reasoning", json.dumps(receipt))
        self.assertNotIn("Successfully", self.engine.timeline_snapshot("m"))
        updated = self.snapshot()["nodes"][0]
        self.assertIs(updated["grade_passed"], False)
        self.assertTrue(updated["state_claim_divergence"])

    def test_rewind_follows_causality_skipping_divergence_and_other_passes(self):
        grade = rubric().grade(capture(self.mount, self.main))
        passed = self.engine.record_checkpoint(self.mount, 0, verdict=grade, bundle_id="run-1")
        divergent = self.engine.record_checkpoint(self.mount, 0, verdict=replace(grade, state_claim_divergence=True))
        self.main.commit({"/status": b"bad"}, 0)
        failed = self.engine.record_checkpoint(self.mount, 0, verdict=rubric().grade(capture(self.mount, self.main)))
        self.assertEqual(failed.parent_checkpoint_id, divergent.checkpoint_id)
        sibling = self.engine.record_checkpoint(self.mount, passed.branch_id,
                                                parent_checkpoint_id=passed.checkpoint_id, verdict=grade)
        receipt = self.engine.rewind_to_last_passing(self.mount, from_checkpoint_id=failed.checkpoint_id,
                                                     expected_revision=sibling.revision)
        self.assertEqual(receipt["checkpoint_id"], passed.checkpoint_id)
        self.assertEqual(self.main.view().lookup("/status").data, b"good")
        safety = self.snapshot()["nodes"][-1]
        self.assertEqual(safety["parent_checkpoint_id"], failed.checkpoint_id)
        self.assertEqual(safety["tree_digest"], failed.tree_digest)

    def test_ungraded_or_invalid_evidence_cannot_authorize_rewind(self):
        node = self.engine.record_checkpoint(self.mount, 0)
        grade = rubric().grade(capture(self.mount, self.main))
        for invalid in (replace(grade, passed=1), replace(grade, state_claim_divergence=None),
                        replace(grade, post_state_hash="unrelated"), replace(grade, cot_stripped=False)):
            with self.assertRaises(TimeTravelError):
                self.engine.link_checkpoint_verdict(node.checkpoint_id, invalid)
        with self.assertRaisesRegex(TimeTravelError, "E_TIMETRAVEL_NO_PASSING_ANCESTOR"):
            self.engine.rewind_to_last_passing(self.mount, expected_revision=1)
        self.assertEqual(self.snapshot()["revision"], 1)
        self.assertEqual(self.main.generation, 0)

    def test_explicit_active_tip_after_fork_rewinds_only_the_fork(self):
        grade = rubric().grade(capture(self.mount, self.main))
        node = self.engine.record_checkpoint(self.mount, 0, verdict=grade)
        result = self.engine.restore_checkpoint(self.mount, node.checkpoint_id, expected_revision=1)
        branch = self.mount.branch(result["branch_id"])
        self.main.commit({"/a": b"main"}, 0)
        branch.commit({"/a": b"fork"}, 0)
        self.engine.rewind_to_last_passing(self.mount, expected_revision=result["revision"],
                                           from_checkpoint_id=node.checkpoint_id)
        self.assertEqual(branch.view().tree_digest(), node.tree_digest)
        self.assertEqual(self.main.view().lookup("/a").data, b"main")

    def test_concurrent_writers_and_restorers_share_one_revision_order(self):
        root = self.engine.record_checkpoint(self.mount, 0)
        barrier = Barrier(12)

        def worker(i):
            barrier.wait(timeout=10)
            if i % 2:
                return self.engine.record_checkpoint(self.mount, 0).revision
            try:
                result = self.engine.restore_checkpoint(self.mount, root.checkpoint_id, expected_revision=1)
                self.assertEqual(self.mount.branch(result["branch_id"]).view().tree_digest(), root.tree_digest)
                return result["revision"]
            except TimeTravelError as exc:
                self.assertEqual(exc.detail, "revision_mismatch")
                return None

        with ThreadPoolExecutor(12) as pool:
            revisions = list(filter(None, pool.map(worker, range(12))))
            self.assertIn(len(revisions), (6, 7))
            self.assertEqual(sorted(revisions), list(range(2, self.snapshot()["revision"] + 1)))
            rev = self.snapshot()["revision"]

            def rewind(_):
                barrier.wait(timeout=10)
                try:
                    return self.engine.restore_checkpoint(self.mount, root.checkpoint_id, mode="rewind",
                                                          expected_revision=rev)
                except TimeTravelError as exc:
                    self.assertEqual(exc.detail, "revision_mismatch")
                    return None

            winner, = filter(None, pool.map(rewind, range(12)))
        self.assertEqual(self.snapshot()["revision"], winner["revision"])
        self.assertEqual(len(self.snapshot()["nodes"]), 8)
        self.assertEqual(self.main.generation, 1)

    def test_writer_during_checkpoint_hashing_cannot_split_the_saved_state(self):
        started, resume = Event(), Event()
        digest = View.tree_digest
        original = self.main.view().tree_digest()

        def paused(view):
            started.set()
            self.assertTrue(resume.wait(10))
            return digest(view)

        with ThreadPoolExecutor(1) as pool, patch.object(View, "tree_digest", paused):
            pending = pool.submit(self.engine.record_checkpoint, self.mount, 0)
            self.assertTrue(started.wait(10))
            self.main.commit({"/status": b"racing write"}, 0)
            resume.set()
            checkpoint = pending.result(timeout=10)
        self.assertEqual(checkpoint.tree_digest, original)
        self.assertEqual(self.mount.branch(checkpoint.branch_id).view().tree_digest(), original)
        dirty = self.main.view().tree_digest()
        result = self.engine.restore_checkpoint(self.mount, checkpoint.checkpoint_id, expected_revision=1,
                                                mode="rewind")
        self.assertEqual(self.main.view().tree_digest(), original)
        self.assertEqual(self.engine.timeline.get(result["safety_checkpoint_id"]).tree_digest, dirty)

    def test_checkpoint_during_grading_invalidates_the_pending_rewind(self):
        bundle = capture(self.mount, self.main)
        original = self.engine.record_checkpoint(self.mount, 0)
        self.main.commit({"/status": b"later"}, 0)
        started, resume = Event(), Event()
        checks = rubric()
        grade = checks.grade

        def paused(*args, **kwargs):
            started.set()
            self.assertTrue(resume.wait(10))
            return grade(*args, **kwargs)

        with ThreadPoolExecutor(1) as pool, patch.object(checks, "grade", paused):
            pending = pool.submit(self.engine.restore_checkpoint, self.mount, original.checkpoint_id,
                                  mode="rewind", expected_revision=1, rubric=checks, bundle=bundle)
            self.assertTrue(started.wait(10))
            self.engine.record_checkpoint(self.mount, 0)
            resume.set()
            with self.assertRaisesRegex(TimeTravelError, "revision_mismatch"):
                pending.result(timeout=10)
        self.assertEqual(self.engine.revision, 2)
        self.assertEqual(self.main.view().lookup("/status").data, b"later")
        self.assertIsNone(self.engine.timeline.get(original.checkpoint_id).grade_passed)


class ServiceTests(unittest.TestCase):
    def test_service_imports_history_only_on_demand(self):
        script = """
import sys
sys.path.insert(0, sys.argv[1])
from recursion_core.workspace.hooks import WorkspaceFlightService
service = WorkspaceFlightService()
service.mount_files("m", {})
assert "recursion_core.workspace.time_travel" not in sys.modules
service.checkpoint("m")
assert "recursion_core.workspace.time_travel" in sys.modules
assert "recursion_core.workspace.flight_recorder" not in sys.modules
"""
        subprocess.run([sys.executable, "-S", "-B", "-c", script, str(Path(__file__).resolve().parents[3])],
                       check=True, timeout=30)

    def test_service_links_verdict_rewinds_and_restores_safety_copy(self):
        service = WorkspaceFlightService()
        mount = service.mount_files("project", {"/status": b"good"})
        node = service.checkpoint("project", label="start")
        bundle = capture(mount, mount.main)
        linked = service.link_checkpoint_verdict("project", node["checkpoint_id"],
                                                 rubric().grade(bundle), bundle_id=bundle.run_id)
        self.assertEqual(linked["bundle_id"], "run-1")
        self.assertIs(linked["grade_passed"], True)
        self.assertIsNone(node["grade_passed"])
        with self.assertRaisesRegex(TimeTravelError, "revision_mismatch"):
            service.rewind_to_last_passing("project", expected_revision=node["revision"])
        mount.main.commit({"/status": b"bad"}, 0)
        bad = service.checkpoint("project")
        self.assertEqual(bad["parent_checkpoint_id"], node["checkpoint_id"])
        history = service.timeline("project")
        history["nodes"].clear()
        self.assertEqual(len(service.timeline("project")["nodes"]), 2)
        result = service.rewind_to_last_passing("project", expected_revision=history["revision"])
        self.assertEqual(service.read_file("project", "/status"), b"good")
        undo = service.restore("project", result["safety_checkpoint_id"], expected_revision=result["revision"])
        self.assertEqual(service.read_file("project", "/status", branch_id=undo["branch_id"]), b"bad")

    def test_remount_cannot_reuse_an_old_checkpoint(self):
        service = WorkspaceFlightService()
        service.mount_files("m", {"/status": b"old"})
        old = service.checkpoint("m")
        service.mount_files("m", {"/status": b"new"})
        self.assertEqual(service.timeline("m")["nodes"], [])
        fresh = service.checkpoint("m")
        self.assertNotEqual(old["checkpoint_id"], fresh["checkpoint_id"])
        with self.assertRaises(TimeTravelError):
            service.restore("m", old["checkpoint_id"], expected_revision=fresh["revision"])


class ForkAncestryTests(unittest.TestCase):
    """A fork made outside the timeline keeps the checkpoint its parent held at fork time."""

    def setUp(self):
        self.service = WorkspaceFlightService()
        self.mount = self.service.mount_files("m", {"/status": b"good", "/a": b"base"})
        self.main = self.mount.main

    def grade(self, branch):
        return rubric().grade(capture(self.mount, branch))

    def passing(self):
        return self.service.checkpoint("m", verdict=self.grade(self.main))

    def parent_of(self, branch):
        return self.service.checkpoint("m", branch.id)["parent_checkpoint_id"]

    def assert_rewinds(self, branch, passed, **options):
        failed = self.service.checkpoint("m", branch.id, verdict=self.grade(branch))
        self.assertIs(failed["grade_passed"], False)
        self.assertEqual(failed["parent_checkpoint_id"], passed["checkpoint_id"])
        if options.pop("explicit", False):
            self.service.checkpoint("m", 0)  # the failing branch is no longer the active one
            options["from_checkpoint_id"] = failed["checkpoint_id"]
        main_head = self.main.head
        result = self.service.rewind_to_last_passing(
            "m", expected_revision=self.service.timeline("m")["revision"], **options)
        self.assertEqual((result["checkpoint_id"], result["branch_id"]), (passed["checkpoint_id"], branch.id))
        self.assertEqual(branch.view().tree_digest(), passed["tree_digest"])
        self.assertEqual(self.service.read_file("m", "/status", branch_id=branch.id), b"good")
        self.assertIs(self.main.head, main_head)

    def test_imported_escalation_rewinds_to_the_passing_source_checkpoint(self):
        for explicit in (False, True):
            with self.subTest(explicit=explicit):
                passed = self.passing()
                child = self.service.import_escalation("m", 0, {"/status": b"bad", "/out": b"x"})
                self.assert_rewinds(child, passed, explicit=explicit)
                self.assertIsNone(child.view().lookup("/out"))

    def test_direct_forks_rewind_to_the_passing_ancestor(self):
        forks = {
            "mount.fork": lambda: self.mount.fork(self.main),
            "branch.fork": self.main.fork,
            "mount.fork_head": lambda: self.mount.fork_head(self.main, self.main.head),
            "nested": lambda: self.main.fork().fork(),
        }
        for name, fork in forks.items():
            with self.subTest(fork=name):
                passed = self.passing()
                child = fork()
                child.commit({"/status": b"bad"}, 0)
                self.assert_rewinds(child, passed)

    def test_later_parent_checkpoints_do_not_change_fork_ancestry(self):
        early = [self.main.fork(), self.service.import_escalation("m", 0, {"/a": b"early"})]
        cp1 = self.passing()["checkpoint_id"]
        forks = [self.service.import_escalation("m", 0, {"/status": b"bad"}), self.main.fork()]
        nested = forks[1].fork()
        cp2 = self.service.checkpoint("m")["checkpoint_id"]
        late = self.main.fork()
        self.assertNotEqual(cp1, cp2)
        # The middle branch gains its own tip only after the nested fork was made.
        self.assertEqual([self.parent_of(b) for b in (*forks, nested)], [cp1] * 3)
        self.assertEqual(self.parent_of(late), cp2)
        self.assertEqual([self.parent_of(b) for b in early], [None, None])

    def test_forks_follow_the_parent_tip_across_restores(self):
        first = self.passing()["checkpoint_id"]
        self.main.commit({"/status": b"bad"}, 0)
        second = self.service.checkpoint("m")
        before = self.main.fork()
        result = self.service.restore("m", first, expected_revision=second["revision"], mode="rewind")
        after = self.main.fork()
        restored = self.service.restore("m", second["checkpoint_id"], expected_revision=result["revision"])
        sibling = self.mount.branch(restored["branch_id"]).fork()
        self.assertEqual([self.parent_of(b) for b in (before, after, sibling)],
                         [second["checkpoint_id"], first, second["checkpoint_id"]])

    def test_absent_or_cyclic_ancestors_start_a_new_root(self):
        self.passing()
        middle = self.main.fork()
        orphan, looped = middle.fork(), middle.fork()
        middle.parent = looped.id
        self.assertIsNone(self.parent_of(looped))
        del self.mount._branches[middle.id]
        self.assertIsNone(self.parent_of(orphan))

    def test_checkpoint_cannot_land_between_an_import_read_and_its_fork(self):
        passed = self.passing()
        fork = self.mount._fork_with_changes
        pending = []

        def racing(*args):
            self.main.commit({"/status": b"later"}, 0)
            pending.append(pool.submit(self.service.checkpoint, "m"))
            with self.assertRaises(TimeoutError):
                pending[0].result(timeout=0.2)
            return fork(*args)

        with ThreadPoolExecutor(1) as pool, patch.object(self.mount, "_fork_with_changes", racing):
            child = self.service.import_escalation("m", 0, {"/a": b"imported"})
            pending[0].result(timeout=10)
        self.assertEqual(child.view().lookup("/status").data, b"good")
        self.assertEqual(self.parent_of(child), passed["checkpoint_id"])


if __name__ == "__main__":
    unittest.main()
