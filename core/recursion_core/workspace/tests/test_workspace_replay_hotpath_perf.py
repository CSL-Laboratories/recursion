"""Replay contracts for detached evidence, per-step drift and bounded scratch space."""

from dataclasses import replace
import hashlib
import tracemalloc
import unittest
from unittest.mock import patch

from recursion_core.workspace import replay
from recursion_core.workspace.flight_recorder import ToolStep


def _peak_bytes(call, *args):
    tracing = tracemalloc.is_tracing()
    if not tracing:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        start = tracemalloc.get_traced_memory()[0]
        result = call(*args)
        return result, tracemalloc.get_traced_memory()[1] - start
    finally:
        if not tracing:
            tracemalloc.stop()


class ReplayHotPathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        mount = replay.Mount(replay.snapshot_from_files({"/z": b"same", "/a": b"same", "/m": b"old"}))
        actions = (
            replay.TrajectoryAction("vfs.cat", "/z"),
            replay.TrajectoryAction("vfs.cat", "/a"),
            replay.TrajectoryAction("vfs.write", "/m", {"content_utf8": "wrong"}),
            replay.TrajectoryAction("vfs.write", "/new", {"content_utf8": "added"}),
        )
        bundle = replay.execute_trajectory(mount, mount.fork(mount.main), iter(actions),
                                           run_id="capture", ambient_boundary=replay.AmbientBoundary.create())
        cls.bundle = replace(bundle, t0_mount=None, t0_head=None, post_head=None)
        cls.rubric = replay.SplitRubric((replay.RubricCheck("scope", "only_allowed_writes", expected=("/m",)),))
        cls.verdict = cls.rubric.grade(cls.bundle)

    def test_write_precedence_absence_and_blob_order(self):
        b = self.bundle.boundary
        reads = {**b.read_pre_values, "/new": b.read_pre_values["/a"], "/m": None, "/unknown": "missing"}
        bundle = replace(self.bundle, boundary=b._replace(read_pre_values=reads))
        prov = replay.provenance_from_bundle(bundle)
        same = hashlib.sha256(b"same").hexdigest()
        old = hashlib.sha256(b"old").hexdigest()
        self.assertEqual(prov.known_contents, (("/a", same), ("/m", old), ("/z", same)))
        self.assertEqual(prov.known_absent, ("/new",))
        self.assertEqual(prov.known_blobs, tuple(sorted(((same, b"same"), (old, b"old")))))
        self.assertIs(replay.provenance_from_bundle(replace(bundle, evidence_provenance=prov)), prov)

    def test_detached_replay_rechecks_changed_bytes_after_success(self):
        b = self.bundle.boundary
        captured = replace(self.bundle, evidence_provenance=replay.provenance_from_bundle(self.bundle))
        correction = (replay.TrajectoryAction("vfs.write", "/m", {"content_utf8": "fixed"}),)
        report = replay.replay_and_grade(captured, self.rubric, corrected_actions=correction)
        self.assertEqual(report.replay_drift, 0.0)
        self.assertTrue(report.step_output_digests_matched)
        self.assertEqual(report.replayed_original_verdict.verdict, "FAIL")
        self.assertEqual(report.corrected_verdict.verdict, "PASS")
        blobs = {**b.content_blobs, b.read_pre_values["/a"]: b"changed"}
        with self.assertRaisesRegex(replay.ReplayDriftError, "^t0 hash mismatch:"):
            replay.reset_to_t0(replace(captured, boundary=b._replace(content_blobs=blobs)))

    def test_length_is_one_check_and_each_paired_step_counts_once(self):
        a, z, m, _ = self.bundle.steps
        steps = (a._replace(tool="other", output="changed"), z._replace(exit_code=1), m._replace(output="x"))
        boundary = self.bundle.boundary._replace(write_post_values={})
        altered = replace(self.bundle, boundary=boundary, steps=steps)
        drift = replay._compute_replay_drift(self.bundle, altered, self.verdict, self.verdict)
        self.assertEqual(drift, (round(5 / 11, 6), False))

    def test_digest_override_and_encoding_errors_remain_observable(self):
        step = self.bundle.steps[0]
        left = replace(self.bundle, steps=(step,))
        right = replace(left, steps=(step._replace(span_id="different"),))
        with patch.object(ToolStep, "output_digest", property(lambda s: s.span_id)):
            result = replay._compute_replay_drift(left, right, self.verdict, self.verdict)
        self.assertEqual(result, (round(1 / 9, 6), False))
        malformed = replace(left, steps=(step._replace(output="\ud800"),))
        with self.assertRaises(UnicodeEncodeError):
            replay._compute_replay_drift(malformed, malformed, self.verdict, self.verdict)

    def test_matching_large_outputs_and_long_runs_use_bounded_scratch(self):
        step = self.bundle.steps[0]
        large = step._replace(output="a" * 262144)
        steps = (step,) * 8192 + (large,)
        left = replace(self.bundle, steps=steps)
        right = replace(left, steps=steps[:-1] + (large._replace(output="a" * 262144),))
        result, peak = _peak_bytes(replay._compute_replay_drift, left, right, self.verdict, self.verdict)
        self.assertEqual(result, (0.0, True))
        self.assertLess(peak, 64 * 1024)

    def test_tbw1_multibyte_boundary_and_repeated_diagnostics(self):
        text = "\u00e9" * 65536
        steps = tuple(ToolStep(i, f"turn-{i}", "diag", None, {}, text) for i in range(1, 17))
        bundle = replace(self.bundle, steps=steps)
        size = len(text.encode("utf-8"))
        (records, count), peak = _peak_bytes(replay._verify_memory_tbw1_chain, bundle, size)
        self.assertEqual(count, 1)
        self.assertLess(peak, 8 * size)
        for step, record in zip(steps, records, strict=True):
            self.assertEqual(record["refs"]["output"]["size"], size)
            self.assertEqual(record["payload"], step.to_turn_payload(bundle.run_id))
            self.assertEqual(list(record["payload"])[-1], "output")
        records[0]["payload"].clear()
        self.assertEqual(records[1]["payload"]["output"], text)


if __name__ == "__main__":
    unittest.main()
