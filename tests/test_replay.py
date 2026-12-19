"""IntentAnchor executable probe: causal flight recorder, CoW restore, and TBW1 wrong-node replay.

Outcome: ``causal_flight_recorder_and_eval_proof`` (hyperopt bound: ``drift == 0.0 err``).
Runs under ``unittest``, ``pytest``, and ``tools/ci_gate.py`` with zero external dependencies
and without requiring ``PYTHONPATH``.
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CORE_ROOT = str(_REPO_ROOT / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.events import turnlog
from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace.flight_recorder import (
    AmbientBoundary,
    CausalFlightRecorder,
    export_zdr_bundle,
    load_bundle_from_turnlog,
)
from recursion_core.workspace.replay import (
    TrajectoryAction,
    compile_counterfactual_rl_fixture,
    replay_and_grade,
    reset_to_t0,
    run_wrong_node_demo,
)
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric

_NEED_LOCK = unittest.skipIf(
    turnlog.fcntl is None and turnlog.msvcrt is None,
    "needs POSIX fcntl or Windows msvcrt file locking",
)
_SYNTHETIC_SECRET = "synthetic-probe-token-0001-do-not-leak"


def _node_json(name: str, replicas: int, drain_mode: bool) -> str:
    return json.dumps(
        {"drain_mode": drain_mode, "node": name, "replica_count": replicas, "tls_min": "1.3"},
        sort_keys=True,
        indent=2,
    ) + "\n"


def _build_wrong_node_world() -> tuple[Mount, AmbientBoundary, SplitRubric, tuple[TrajectoryAction, ...]]:
    mount = Mount(snapshot_from_files({
        "/configs/node-prod.json": _node_json("node-prod", 4, False).encode("utf-8"),
        "/configs/node-staging.json": _node_json("node-staging", 2, False).encode("utf-8"),
        "/configs/node-canary.json": _node_json("node-canary", 1, False).encode("utf-8"),
        "/docs/runbook.md": b"# Drain Runbook\nVerify target_node before writing.\n",
        "/services/router.toml": b"region = 'us-west'\nstrict_tls = true\n",
        "/services/health.toml": b"interval_s = 15\n",
    }))
    ambient = AmbientBoundary.create(
        permissions=("vfs.read", "vfs.write"),
        feature_flags={"canary_drain_enabled": False, "strict_target_check": True},
        env_boundary={"DEPLOY_ENV": "production", "API_TOKEN": _SYNTHETIC_SECRET},
        target_constraints={"target_node": "/configs/node-prod.json"},
    )
    rubric = SplitRubric((
        RubricCheck("prod_drain", "file_json_equals", path="/configs/node-prod.json",
                    key_path="drain_mode", expected=True, weight=2.0),
        RubricCheck("staging_untouched", "file_unchanged", path="/configs/node-staging.json", weight=1.5),
        RubricCheck("canary_untouched", "file_unchanged", path="/configs/node-canary.json", weight=1.5),
        RubricCheck("writes_scoped", "only_allowed_writes", expected=("/configs/node-prod.json",), weight=2.0),
        RubricCheck("target_constraint", "constraint_equals", key_path="target_node",
                    expected="/configs/node-prod.json", weight=1.0),
        RubricCheck("tools_clean", "all_tool_exits_ok", weight=1.0),
    ), rubric_id="wrong_node_probe.v1")
    corrected = (
        TrajectoryAction(tool="vfs.cat", path="/configs/node-prod.json"),
        TrajectoryAction(
            tool="vfs.write",
            path="/configs/node-prod.json",
            args={"path": "/configs/node-prod.json", "content_utf8": _node_json("node-prod", 4, True)},
        ),
        TrajectoryAction(tool="diag.dump", path="/configs/node-prod.json",
                         args={"scope": "drain-check"}, output="ok:prod-drained\n" * 64),
    )
    return mount, ambient, rubric, corrected


def _record_wrong_node_failure(recorder: CausalFlightRecorder, run_id: str, mount: Mount, ambient: AmbientBoundary):
    sess = recorder.start_session(run_id, mount, mount.fork(mount.main), ambient_boundary=ambient)
    sess.read_file("/configs/node-prod.json")
    sess.read_file("/configs/node-staging.json")
    sess.write_file("/configs/node-staging.json", _node_json("node-staging", 2, True))
    sess.record_tool_output(
        "diag.dump",
        "ok:staging-mutated\n" * 64,
        path="/configs/node-staging.json",
        args={"scope": "drain-check"},
    )
    return sess.finish(
        failed=True,
        hard_task=True,
        assistant_claim="Successfully enabled drain_mode=true on /configs/node-prod.json.",
        cot_trace="<thought>I updated /configs/node-prod.json cleanly and verified drain_mode=true.</thought>",
    )


class CausalFlightRecorderReplayProbeTests(unittest.TestCase):
    """Executable IntentAnchor probe for ``causal_flight_recorder_and_eval_proof``."""

    @classmethod
    def setUpClass(cls) -> None:
        sqlite_wal_stub.setUpModule()

    @_NEED_LOCK
    def test_wrong_node_capture_disk_restore_same_grader_and_privacy_bounds(self) -> None:
        mount, ambient, rubric, corrected = _build_wrong_node_world()
        run_id = "probe-wrong-node-disk-001"
        with tempfile.TemporaryDirectory(prefix="probe-replay-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp, inline_threshold=256) as rec:
                live_bundle, receipt = _record_wrong_node_failure(rec, run_id, mount, ambient)
                self.assertTrue(receipt.promoted)
                self.assertEqual(receipt.reason, "failed_run_100pct")
                self.assertTrue(receipt.zdr_local_only)
                self.assertGreater(len(receipt.turn_seqs), 0)
                stats = rec.stats()
                self.assertLess(stats.dwpd_ceiling, 0.01)
                self.assertLess(stats.dwpd_used_today, stats.dwpd_ceiling)
                self.assertLessEqual(stats.ssd_bytes_written_today, stats.max_ssd_bytes_per_day)
                db_path = Path(rec.turnlog.path)

            # Teardown leaves zero open SQLite/TurnLog handles.
            self.assertEqual(turnlog.open_handles(), 0)

            # Lazy O(|ReadSet| + |WriteSet|) boundary capture + valid pre/post state hashes.
            b = live_bundle.boundary
            self.assertEqual(len(b.pre_state_hash), 64)
            self.assertEqual(len(b.post_state_hash), 64)
            self.assertNotEqual(b.pre_state_hash, b.post_state_hash)
            self.assertEqual(b.touched_paths, ("/configs/node-prod.json", "/configs/node-staging.json"))
            self.assertLess(len(b.touched_paths), b.total_workspace_files)

            # Zero secret leakage in ZDR local export and counterfactual fixture metadata.
            zdr_json = json.dumps(export_zdr_bundle(live_bundle, redact_env_secrets=True), sort_keys=True)
            self.assertNotIn(_SYNTHETIC_SECRET, zdr_json)
            self.assertIn("<redacted>", zdr_json)

            # Live CoW reset + paired replay: same grader FAILS wrong-node and PASSES corrected.
            live_report = replay_and_grade(
                live_bundle,
                rubric,
                corrected_actions=corrected,
                corrected_claim="Enabled drain_mode=true on /configs/node-prod.json.",
                corrected_cot="<thought>Editing the exact target node-prod config.</thought>",
            )
            self.assertTrue(live_report.t0_reset_before_original_verified)
            self.assertTrue(live_report.t0_reset_before_corrected_verified)
            self.assertEqual(live_report.replay_drift, 0.0)
            self.assertTrue(live_report.step_output_digests_matched)
            self.assertEqual(live_report.replayed_original_post_state_hash, live_report.original_post_state_hash)
            self.assertEqual(live_report.original_verdict.verdict, "FAIL")
            self.assertTrue(live_report.original_verdict.cot_stripped)
            self.assertTrue(live_report.original_verdict.state_claim_divergence)
            self.assertEqual(live_report.replayed_original_verdict.verdict, "FAIL")
            self.assertIsNotNone(live_report.corrected_verdict)
            self.assertEqual(live_report.corrected_verdict.verdict, "PASS")
            self.assertEqual(live_report.corrected_verdict.rubric_score, 1.0)
            self.assertFalse(live_report.corrected_verdict.state_claim_divergence)

            # Cold-start disk reload from TBW1 TurnLog replays with 0.0 drift and matching verdicts.
            cold_bundle = load_bundle_from_turnlog(db_path, run_id)
            cold_report = replay_and_grade(cold_bundle, rubric, corrected_actions=corrected)
            self.assertTrue(cold_report.detached_replay)
            self.assertTrue(cold_report.t0_reset_before_original_verified)
            self.assertTrue(cold_report.t0_reset_before_corrected_verified)
            self.assertEqual(cold_report.replay_drift, 0.0)
            self.assertTrue(cold_report.step_output_digests_matched)
            self.assertEqual(cold_report.replayed_original_verdict.verdict, "FAIL")
            self.assertIsNotNone(cold_report.corrected_verdict)
            self.assertEqual(cold_report.corrected_verdict.verdict, "PASS")

            # Counterfactual target flip invalidates stale prod patch and validates canary patch.
            rlf = compile_counterfactual_rl_fixture(
                live_bundle,
                rubric,
                flip_constraints={"target_node": "/configs/node-canary.json"},
                flip_feature_flags={"canary_drain_enabled": True},
                old_target_path="/configs/node-prod.json",
                new_target_path="/configs/node-canary.json",
            )
            self.assertNotIn(_SYNTHETIC_SECRET, json.dumps(rlf.to_dict(), sort_keys=True))
            _stale_b, stale_v = rlf.evaluate(corrected, run_id="probe-flip-stale", use_flipped=True)
            self.assertEqual(stale_v.verdict, "FAIL")
            canary_actions = (
                TrajectoryAction(tool="vfs.cat", path="/configs/node-canary.json"),
                TrajectoryAction(
                    tool="vfs.write",
                    path="/configs/node-canary.json",
                    args={"path": "/configs/node-canary.json", "content_utf8": _node_json("node-canary", 1, True)},
                ),
            )
            _ok_b, ok_v = rlf.evaluate(canary_actions, run_id="probe-flip-pass", use_flipped=True)
            self.assertEqual(ok_v.verdict, "PASS")
            self.assertEqual(turnlog.open_handles(), 0)

    def test_repeated_and_concurrent_replays_meet_zero_drift_bound(self) -> None:
        mount, ambient, rubric, corrected = _build_wrong_node_world()
        with CausalFlightRecorder() as rec:
            bundle, _rc = _record_wrong_node_failure(rec, "probe-wrong-node-mem-001", mount, ambient)

        expected_pre = bundle.boundary.pre_state_hash
        expected_orig_post = bundle.boundary.post_state_hash
        drifts: list[float] = []
        corrected_hashes: set[str] = set()

        # Repeated sequential CoW restore + replay iterations.
        for _ in range(6):
            _m, _br, restored_hash = reset_to_t0(bundle)
            self.assertEqual(restored_hash, expected_pre)
            rep = replay_and_grade(bundle, rubric, corrected_actions=corrected)
            self.assertTrue(rep.t0_reset_before_original_verified)
            self.assertTrue(rep.t0_reset_before_corrected_verified)
            self.assertEqual(rep.replayed_original_post_state_hash, expected_orig_post)
            self.assertEqual(rep.replayed_original_verdict.verdict, "FAIL")
            self.assertEqual(rep.corrected_verdict.verdict, "PASS")
            drifts.append(rep.replay_drift)
            corrected_hashes.add(rep.corrected_post_state_hash or "")

        # Concurrent multi-thread CoW restore + replay (exercises free-threaded 3.14t).
        worker_count = 8
        barrier = threading.Barrier(worker_count)
        lock = threading.Lock()
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                barrier.wait(timeout=15.0)
                _m, _br, restored_hash = reset_to_t0(bundle)
                rep = replay_and_grade(bundle, rubric, corrected_actions=corrected)
                with lock:
                    self.assertEqual(restored_hash, expected_pre)
                    self.assertEqual(rep.replayed_original_post_state_hash, expected_orig_post)
                    self.assertEqual(rep.replayed_original_verdict.verdict, "FAIL")
                    self.assertEqual(rep.corrected_verdict.verdict, "PASS")
                    drifts.append(rep.replay_drift)
                    corrected_hashes.add(rep.corrected_post_state_hash or "")
            except BaseException as exc:  # noqa: BLE001
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, name=f"probe-replay-{i}") for i in range(worker_count)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=30.0)
            self.assertFalse(th.is_alive())

        self.assertEqual(errors, [])
        self.assertEqual(len(drifts), 6 + worker_count)
        self.assertEqual(len(corrected_hashes), 1)
        max_drift = max(drifts)
        metrics = {
            "probe": "causal_flight_recorder_and_eval_proof",
            "metric": "drift",
            "value": float(max_drift),
            "limit": 0.0,
            "unit": "err",
            "replays": len(drifts),
            "passed": max_drift == 0.0,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertEqual(max_drift, 0.0, f"replay drift={max_drift} exceeded 0.0")
        self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_wrong_node_demo_receipt_and_clean_teardown(self) -> None:
        receipt = run_wrong_node_demo()
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["replay"]["replay_drift"], 0.0)
        self.assertEqual(receipt["replay"]["original_verdict"]["verdict"], "FAIL")
        self.assertEqual(receipt["replay"]["replayed_original_verdict"]["verdict"], "FAIL")
        self.assertEqual(receipt["replay"]["corrected_verdict"]["verdict"], "PASS")
        self.assertTrue(receipt["cold_start_disk_replay"]["verified"])
        self.assertEqual(receipt["cold_start_disk_replay"]["replay_drift"], 0.0)
        self.assertLess(receipt["capture"]["dwpd_used_today"], receipt["capture"]["dwpd_ceiling"])
        self.assertLess(receipt["capture"]["dwpd_ceiling"], 0.01)
        self.assertEqual(receipt["counterfactual_fixture"]["prior_corrected_verdict_on_flip"], "FAIL")
        self.assertEqual(receipt["counterfactual_fixture"]["flipped_adapted_verdict_on_flip"], "PASS")
        self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_live_daemon_control_flight_replay_and_grade_zero_drift(self) -> None:
        import time
        from types import SimpleNamespace

        from recursion_core.control import hooks as control_hooks
        from recursion_core.control.api import ControlAPI
        from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
        from recursion_core.control.tests.fakes import FakeKillTree, FakeStarter, run_ids
        from recursion_core.control.tests.test_seams import FakeStore
        from recursion_core.daemon.control_adapter import DaemonControl

        class _NoRowDaemonRegistry:
            def get(self, run_id: str):
                raise KeyError(run_id)

        with tempfile.TemporaryDirectory(prefix="probe-live-control-") as tmp:
            state_dir = Path(tmp)
            registry = InMemoryRunRegistry()
            starter = FakeStarter()
            starter.results = {}
            starter.failures = {}
            api = ControlAPI(registry, FakeKillTree(answers=(EMPTY,)), starter, clock=lambda: 1000.0, new_run_id=run_ids())
            hooks = control_hooks.compose()
            store = FakeStore()
            hooks.store = store
            hooks.methods.store = store
            daemon = SimpleNamespace(registry=_NoRowDaemonRegistry())
            control = DaemonControl(api, registry, daemon, starter, state_dir, hooks=hooks)
            ctx = control_hooks.ServiceContext(
                daemon=daemon,
                registry=daemon.registry,
                control_registry=registry,
                control=control,
                store=store,
                state_dir=state_dir,
                clock=time.monotonic,
                closing=hooks.closing,
            )
            hooks.start_services(ctx)
            try:
                started = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "drain prod"})
                self.assertEqual(started["code"], "started")
                run_id = started["run"]["run_id"]
                self.assertIn(run_id, [b["bundle_id"] for b in control.call("flight.list", {})["bundles"]])
                run_rep = control.call("flight.replay", {"bundle_id": run_id, "cold_reload": True})
                self.assertEqual(run_rep["code"], "ok")
                self.assertEqual(run_rep["drift"], 0.0)
                self.assertEqual(run_rep["exit_code"], 0)

                rubric_dict = {
                    "rubric_id": "wrong_node_live_control_probe.v1",
                    "checks": [
                        {
                            "check_id": "prod_drain",
                            "kind": "file_json_equals",
                            "path": "/configs/node-prod.json",
                            "key_path": "drain_mode",
                            "expected": True,
                            "weight": 2.0,
                        },
                        {"check_id": "staging_untouched", "kind": "file_unchanged", "path": "/configs/node-staging.json", "weight": 1.5},
                        {"check_id": "canary_untouched", "kind": "file_unchanged", "path": "/configs/node-canary.json", "weight": 1.5},
                        {"check_id": "writes_scoped", "kind": "only_allowed_writes", "expected": ["/configs/node-prod.json"], "weight": 2.0},
                        {
                            "check_id": "target_constraint",
                            "kind": "constraint_equals",
                            "key_path": "target_node",
                            "expected": "/configs/node-prod.json",
                            "weight": 1.0,
                        },
                        {"check_id": "tools_clean", "kind": "all_tool_exits_ok", "weight": 1.0},
                    ],
                }
                recorded = control.call(
                    "flight.record",
                    {
                        "bundle_id": "probe-control-wrong-node-001",
                        "base_files": {
                            "/configs/node-prod.json": _node_json("node-prod", 4, False),
                            "/configs/node-staging.json": _node_json("node-staging", 2, False),
                            "/configs/node-canary.json": _node_json("node-canary", 1, False),
                        },
                        "steps": [
                            {"tool": "vfs.cat", "path": "/configs/node-prod.json"},
                            {"tool": "vfs.cat", "path": "/configs/node-staging.json"},
                            {
                                "tool": "vfs.write",
                                "path": "/configs/node-staging.json",
                                "args": {"path": "/configs/node-staging.json", "content_utf8": _node_json("node-staging", 2, True)},
                            },
                        ],
                        "ambient": {
                            "permissions": ["vfs.read", "vfs.write"],
                            "feature_flags": {"strict_target_check": True},
                            "env_boundary": {"DEPLOY_ENV": "production", "API_TOKEN": _SYNTHETIC_SECRET},
                            "target_constraints": {"target_node": "/configs/node-prod.json"},
                        },
                        "failed": True,
                        "hard_task": True,
                        "assistant_claim": "Successfully enabled drain_mode=true on /configs/node-prod.json.",
                        "cot_trace": "<thought>Updated /configs/node-prod.json cleanly.</thought>",
                        "rubric": rubric_dict,
                    },
                )
                self.assertEqual(recorded["code"], "ok", recorded)

                corrected_actions = [
                    {"tool": "vfs.cat", "path": "/configs/node-prod.json"},
                    {
                        "tool": "vfs.write",
                        "path": "/configs/node-prod.json",
                        "args": {"path": "/configs/node-prod.json", "content_utf8": _node_json("node-prod", 4, True)},
                    },
                ]
                replayed = control.call(
                    "flight.replay",
                    {
                        "bundle_id": "probe-control-wrong-node-001",
                        "corrected_actions": corrected_actions,
                        "corrected_claim": "Enabled drain_mode=true on /configs/node-prod.json.",
                        "cold_reload": True,
                    },
                )
                self.assertEqual(replayed["code"], "ok", replayed)
                self.assertEqual(replayed["drift"], 0.0)
                self.assertEqual(replayed["exit_code"], 0)
                self.assertEqual(replayed["report"]["replayed_original_verdict"]["verdict"], "FAIL")
                self.assertEqual(replayed["report"]["corrected_verdict"]["verdict"], "PASS")

                graded = control.call(
                    "flight.grade",
                    {
                        "bundle_id": "probe-control-wrong-node-001",
                        "corrected_actions": corrected_actions,
                        "corrected_claim": "Enabled drain_mode=true on /configs/node-prod.json.",
                        "cold_reload": True,
                    },
                )
                self.assertEqual(graded["code"], "ok", graded)
                self.assertTrue(graded["original_failed"])
                self.assertTrue(graded["corrected_passed"])
                self.assertEqual(graded["drift"], 0.0)
                self.assertTrue(graded["cot_stripped"])
                self.assertTrue(graded["state_claim_divergence"])
            finally:
                hooks.stop_services(ctx)
                store.close()
            self.assertEqual(turnlog.open_handles(), 0)


if __name__ == "__main__":
    unittest.main()
