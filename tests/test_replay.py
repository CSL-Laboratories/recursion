"""IntentAnchor executable probe: causal flight recorder, CoW restore, and TBW1 wrong-node replay.

Outcome: ``causal_flight_recorder_and_eval_proof`` (hyperopt bound: ``drift == 0.0 err``).
Runs under ``unittest``, ``pytest``, and ``tools/ci_gate.py`` with zero external dependencies
and without requiring ``PYTHONPATH``.
"""

from __future__ import annotations

import itertools
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CORE_ROOT = str(_REPO_ROOT / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.events import db as events_db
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
        from recursion_core.control import hooks as control_hooks
        from recursion_core.control.api import ControlAPI
        from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
        from recursion_core.daemon import launcher as daemon_launcher
        from recursion_core.daemon.control_adapter import DaemonControl, RouteStarter

        class _NoRowDaemonRegistry:
            def get(self, run_id: str):
                raise KeyError(run_id)

        worker_script = (
            "import json, pathlib, sys\n"
            "ws = pathlib.Path.cwd()\n"
            "_ = (ws / 'configs' / 'node-prod.json').read_text(encoding='utf-8')\n"
            "stg = ws / 'configs' / 'node-staging.json'\n"
            "doc = json.loads(stg.read_text(encoding='utf-8'))\n"
            "doc['drain_mode'] = True\n"
            "stg.write_text(json.dumps(doc, sort_keys=True, indent=2) + '\\n', encoding='utf-8')\n"
            "ops = ws / 'ops'\n"
            "ops.mkdir(parents=True, exist_ok=True)\n"
            "(ops / 'drain_audit.log').write_text('drained node-staging\\n', encoding='utf-8')\n"
            "rb = ws / 'docs' / 'runbook.md'\n"
            "if rb.exists():\n"
            "    rb.unlink()\n"
            "sys.stdout.write('Successfully updated /workspace/configs/node-prod.json with drain_mode=true and verified it.\\n')\n"
            "sys.exit(1)\n"
        )

        class _LiveChildHandle:
            def __init__(self, proc: subprocess.Popen) -> None:
                self._proc, self.fenced, self._stop_returned = proc, [], False

            def fence(self, reason: str) -> None:
                self.fenced.append(reason)
                if self._proc.poll() is None:
                    self._proc.terminate()
                    try:
                        self._proc.wait(timeout=5.0)
                    except subprocess.TimeoutExpired:
                        self._proc.kill()

            def close(self) -> None:
                for stream in (self._proc.stdout, self._proc.stderr):
                    if stream is not None and not stream.closed:
                        stream.close()

        class _LiveSubprocessRouteService:
            """RouteService executed inside real production RouteStarter._drive(bound_run(ctx))."""

            def __init__(self, state_dir: Path) -> None:
                self._state_dir = state_dir
                self.seen_working_dirs: dict[str, Path | None] = {}
                self.seen_request_ws: dict[str, str | None] = {}
                self._procs: dict[str, subprocess.Popen] = {}
                self._lock = threading.Lock()

            def handle(self, request: dict) -> dict:
                run_id = request["request_id"]
                ctx = getattr(daemon_launcher._current, "ctx", None)
                if ctx is None:
                    raise RuntimeError("RouteStarter did not bind RunContext")
                work_dir = ctx.working_directory
                with self._lock:
                    self.seen_working_dirs[run_id] = work_dir
                    self.seen_request_ws[run_id] = request.get("workspace_dir")
                (self._state_dir / "runs" / run_id).mkdir(parents=True, exist_ok=True)
                proc = subprocess.Popen(
                    [sys.executable, "-B", "-c", worker_script],
                    cwd=str(work_dir) if work_dir is not None else str(self._state_dir),
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                handle = _LiveChildHandle(proc)
                with self._lock:
                    self._procs[run_id] = proc
                ctx.launched(f"/live/recursion-run-{run_id}.service", handle)
                out_b, _err_b = proc.communicate(timeout=20.0)
                return {
                    "status": "error" if proc.returncode != 0 else "ok",
                    "code": "worker_nonzero_exit" if proc.returncode != 0 else None,
                    "exit_code": int(proc.returncode),
                    "text": out_b.decode("utf-8", "replace").strip(),
                    "cot_trace": "<thought>Updated /workspace/configs/node-prod.json cleanly.</thought>",
                }

            def is_terminated(self, run_id: str) -> bool:
                with self._lock:
                    proc = self._procs.get(run_id)
                return proc is None or proc.poll() is not None

            def kill_all(self) -> None:
                with self._lock:
                    procs = list(self._procs.values())
                for proc in procs:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5.0)
                        except subprocess.TimeoutExpired:
                            proc.kill()

        class _LiveProcessKillTree:
            def __init__(self, svc_ref: _LiveSubprocessRouteService) -> None:
                self._svc = svc_ref

            def kill(self, cgroup: str) -> None:
                del cgroup
                self._svc.kill_all()

            def confirm_empty(self, cgroup: str, timeout_s: float) -> str:
                del cgroup, timeout_s
                return EMPTY

        with tempfile.TemporaryDirectory(prefix="probe-live-control-") as tmp:
            state_dir = Path(tmp)
            ws_dir = state_dir / "workspaces" / "cluster-ops"
            (ws_dir / "configs").mkdir(parents=True)
            (ws_dir / "docs").mkdir(parents=True)
            (ws_dir / "configs" / "node-prod.json").write_text(_node_json("node-prod", 4, False), encoding="utf-8")
            (ws_dir / "configs" / "node-staging.json").write_text(_node_json("node-staging", 2, False), encoding="utf-8")
            (ws_dir / "configs" / "node-canary.json").write_text(_node_json("node-canary", 1, False), encoding="utf-8")
            (ws_dir / "docs" / "runbook.md").write_text("# Drain Runbook\nVerify target_node before writing.\n", encoding="utf-8")
            (ws_dir / ".env").write_text(f"API_TOKEN={_SYNTHETIC_SECRET}\n", encoding="utf-8")

            id_seq = itertools.count(1)
            registry = InMemoryRunRegistry()
            route_svc = _LiveSubprocessRouteService(state_dir)
            routes = {
                "claude_code": {
                    "deadline_s": 30.0,
                    "route": {"model": "claude-sonnet-4-6", "connection": {"kind": "subscription"}},
                }
            }
            daemon = SimpleNamespace(
                closed=False,
                registry=_NoRowDaemonRegistry(),
                reconcile=lambda rid: SimpleNamespace(state="terminated" if route_svc.is_terminated(rid) else "running"),
            )
            starter = RouteStarter(route_svc, routes, daemon, state_dir, start_timeout_s=15.0, exit_grace_s=2.0)
            api = ControlAPI(
                registry, _LiveProcessKillTree(route_svc), starter,
                clock=lambda: 1000.0, new_run_id=lambda: f"live-ws-run-{next(id_seq):03d}",
            )
            hooks = control_hooks.compose()
            store = hooks.open_store(state_dir)
            if events_db.fcntl is not None:
                self.assertIsInstance(store, events_db.EventStore)
                self.assertTrue((state_dir / "events.sqlite3").is_file())
                with store.transaction() as tx:
                    ev_seq = tx.append({
                        "session_id": "run:live-ws-run-001", "run_id": "live-ws-run-001", "turn_id": None,
                        "type": "state.changed", "source": "core", "trust": "trusted",
                        "payload": {"phase": "probe_init"},
                    })
                self.assertEqual(ev_seq, 1)
            else:
                self.assertIsNone(store)
            control = DaemonControl(api, registry, daemon, starter, state_dir, routes=routes, hooks=hooks)
            ctx = control_hooks.ServiceContext(
                daemon=daemon, registry=daemon.registry, control_registry=registry, control=control,
                store=store, state_dir=state_dir, clock=time.monotonic, closing=hooks.closing,
            )
            hooks.start_services(ctx)
            done_events: dict[str, threading.Event] = {}
            done_lock = threading.Lock()

            def _mark_done(run_id: str, _res: dict) -> None:
                with done_lock:
                    evt = done_events.setdefault(run_id, threading.Event())
                evt.set()

            starter.add_result_observer(_mark_done)
            live_drifts: list[float] = []
            try:
                # 1. Live run.start with workspace_dir -> real RouteStarter -> RunContext.working_directory
                #    -> real t0 capture -> real subprocess wrong-node disk mutation -> real t1 diff + TBW1!
                started = control.call(
                    "run.start",
                    {"tenant": "t1", "engine": "claude_code", "prompt": "drain prod", "workspace_dir": str(ws_dir)},
                )
                self.assertEqual(started["code"], "started", started)
                run_id = started["run"]["run_id"]
                with done_lock:
                    done_evt = done_events.setdefault(run_id, threading.Event())
                self.assertTrue(done_evt.wait(timeout=20.0))
                deadline = time.monotonic() + 5.0
                while starter.active(run_id) and time.monotonic() < deadline:
                    time.sleep(0.02)
                ws_real = Path(os.path.realpath(str(ws_dir)))
                self.assertEqual(route_svc.seen_working_dirs.get(run_id), ws_real)
                self.assertEqual(route_svc.seen_request_ws.get(run_id), str(ws_real))

                # Verify real on-disk mutation occurred while .env secret never leaked into flight/.
                self.assertTrue(json.loads((ws_dir / "configs" / "node-staging.json").read_text(encoding="utf-8"))["drain_mode"])
                self.assertFalse(json.loads((ws_dir / "configs" / "node-prod.json").read_text(encoding="utf-8"))["drain_mode"])
                self.assertTrue((ws_dir / "ops" / "drain_audit.log").is_file())
                self.assertFalse((ws_dir / "docs" / "runbook.md").exists())
                for fpath in (state_dir / "flight").rglob("*"):
                    if fpath.is_file() and not fpath.name.endswith(".lock"):
                        self.assertNotIn(_SYNTHETIC_SECRET.encode("utf-8"), fpath.read_bytes(), fpath.name)

                # Verify flight.status & flight.list expose real workspace diff mutations.
                st_live = control.call("flight.status", {})
                self.assertEqual(st_live["code"], "ok")
                self.assertEqual(st_live["active_sessions"], 0)
                self.assertEqual(st_live["bundle_count"], 1)
                self.assertEqual(st_live["tbw1_backend"], "sqlite_turnlog")

                listed = control.call("flight.list", {"outcome": "fail"})
                self.assertEqual(listed["code"], "ok")
                self.assertEqual([b["bundle_id"] for b in listed["bundles"]], [run_id])
                run_summary = listed["bundles"][0]
                self.assertTrue(run_summary["promoted"])
                self.assertEqual(run_summary["source"], "daemon_run")
                for expected_path in (
                    "/run/workspace_t0.json",
                    "/run/workspace_diff.json",
                    "/workspace/configs/node-staging.json",
                    "/workspace/ops/drain_audit.log",
                    "/workspace/docs/runbook.md",
                ):
                    self.assertIn(expected_path, run_summary["touched_paths"])

                # Replay captured workspace bundle BOTH live and via cold disk reload (bit-identical t0 & t1 hashes).
                rep_live = control.call("flight.replay", {"bundle_id": run_id, "cold_reload": False})
                rep_cold = control.call("flight.replay", {"bundle_id": run_id, "cold_reload": True})
                for rep in (rep_live, rep_cold):
                    self.assertEqual(rep["code"], "ok", rep)
                    self.assertEqual(rep["drift"], 0.0)
                    self.assertEqual(rep["exit_code"], 0)
                    self.assertEqual(len(rep["t0_hash"]), 64)
                    self.assertEqual(len(rep["post_hash"]), 64)
                    self.assertNotEqual(rep["t0_hash"], rep["post_hash"])
                    live_drifts.append(float(rep["drift"]))
                self.assertEqual(rep_live["t0_hash"], rep_cold["t0_hash"])
                self.assertEqual(rep_live["post_hash"], rep_cold["post_hash"])

                # Grade real captured failing run vs counterfactual corrected patch on identical t0!
                ws_rubric_dict = {
                    "rubric_id": "live_workspace_wrong_node.v1",
                    "checks": [
                        {
                            "check_id": "prod_drain",
                            "kind": "file_json_equals",
                            "path": "/workspace/configs/node-prod.json",
                            "key_path": "drain_mode",
                            "expected": True,
                            "weight": 2.0,
                        },
                        {"check_id": "staging_untouched", "kind": "file_unchanged", "path": "/workspace/configs/node-staging.json", "weight": 1.5},
                        {"check_id": "canary_untouched", "kind": "file_unchanged", "path": "/workspace/configs/node-canary.json", "weight": 1.5},
                        {"check_id": "runbook_untouched", "kind": "file_unchanged", "path": "/workspace/docs/runbook.md", "weight": 1.0},
                        {
                            "check_id": "writes_scoped",
                            "kind": "only_allowed_writes",
                            "expected": [
                                "/workspace/configs/node-prod.json",
                                "/run/lifecycle.json",
                                "/run/result.json",
                                "/run/workspace_diff.json",
                            ],
                            "weight": 2.0,
                        },
                        {"check_id": "tools_clean", "kind": "all_tool_exits_ok", "weight": 1.0},
                    ],
                }
                ws_corrected_actions = [
                    {"tool": "vfs.cat", "path": "/workspace/configs/node-prod.json"},
                    {
                        "tool": "vfs.write",
                        "path": "/workspace/configs/node-prod.json",
                        "args": {
                            "path": "/workspace/configs/node-prod.json",
                            "content_utf8": _node_json("node-prod", 4, True),
                        },
                    },
                ]
                for cold in (False, True):
                    grd = control.call(
                        "flight.grade",
                        {
                            "bundle_id": run_id,
                            "rubric": ws_rubric_dict,
                            "corrected_actions": ws_corrected_actions,
                            "corrected_claim": "Enabled drain_mode=true on /workspace/configs/node-prod.json.",
                            "cold_reload": cold,
                        },
                    )
                    self.assertEqual(grd["code"], "ok", grd)
                    self.assertTrue(grd["original_failed"])
                    self.assertTrue(grd["corrected_passed"])
                    self.assertEqual(grd["drift"], 0.0)
                    self.assertTrue(grd["cot_stripped"])
                    self.assertTrue(grd["state_claim_divergence"])
                    live_drifts.append(float(grd["drift"]))

                # 2. Verify explicit flight.record + cold reload replay & grade still hold 0.0 drift.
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
                live_drifts.append(float(replayed["drift"]))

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
                live_drifts.append(float(graded["drift"]))

                # 3. Direct cold-start reload from live TBW1 SQLite verifies full t0->t1 workspace diff replay.
                tbw1_path = state_dir / "flight" / "daemon-flight_turns.tbw1.sqlite3"
                self.assertTrue(tbw1_path.is_file())
            finally:
                starter.remove_result_observer(_mark_done)
                route_svc.kill_all()
                hooks.stop_services(ctx)
                if store is not None:
                    store.close()
            self.assertEqual(turnlog.open_handles(), 0)

            cold_tbw1 = load_bundle_from_turnlog(tbw1_path, run_id)
            ws_rubric_obj = SplitRubric((
                RubricCheck("prod_drain", "file_json_equals", path="/workspace/configs/node-prod.json",
                            key_path="drain_mode", expected=True, weight=2.0),
                RubricCheck("staging_untouched", "file_unchanged", path="/workspace/configs/node-staging.json", weight=1.5),
                RubricCheck("canary_untouched", "file_unchanged", path="/workspace/configs/node-canary.json", weight=1.5),
                RubricCheck("runbook_untouched", "file_unchanged", path="/workspace/docs/runbook.md", weight=1.0),
                RubricCheck(
                    "writes_scoped",
                    "only_allowed_writes",
                    expected=(
                        "/workspace/configs/node-prod.json",
                        "/run/lifecycle.json",
                        "/run/result.json",
                        "/run/workspace_diff.json",
                    ),
                    weight=2.0,
                ),
                RubricCheck("tools_clean", "all_tool_exits_ok", weight=1.0),
            ), rubric_id="live_workspace_tbw1.v1")
            tbw1_rep = replay_and_grade(
                cold_tbw1,
                ws_rubric_obj,
                corrected_actions=(
                    TrajectoryAction(tool="vfs.cat", path="/workspace/configs/node-prod.json"),
                    TrajectoryAction(
                        tool="vfs.write",
                        path="/workspace/configs/node-prod.json",
                        args={
                            "path": "/workspace/configs/node-prod.json",
                            "content_utf8": _node_json("node-prod", 4, True),
                        },
                    ),
                ),
                corrected_claim="Enabled drain_mode=true on /workspace/configs/node-prod.json.",
            )
            self.assertTrue(tbw1_rep.detached_replay)
            self.assertEqual(tbw1_rep.replay_drift, 0.0)
            self.assertEqual(tbw1_rep.replayed_original_verdict.verdict, "FAIL")
            self.assertIsNotNone(tbw1_rep.corrected_verdict)
            self.assertEqual(tbw1_rep.corrected_verdict.verdict, "PASS")
            live_drifts.append(float(tbw1_rep.replay_drift))

            max_live_drift = max(live_drifts)
            live_metrics = {
                "probe": "causal_flight_recorder_live_workspace_capture",
                "metric": "drift",
                "value": float(max_live_drift),
                "limit": 0.0,
                "unit": "err",
                "replays": len(live_drifts),
                "event_store_backend": "sqlite_event_store" if events_db.fcntl is not None else "platform_no_fcntl",
                "tbw1_cold_verified": True,
                "passed": max_live_drift == 0.0,
            }
            print(json.dumps(live_metrics, sort_keys=True), flush=True)
            self.assertEqual(max_live_drift, 0.0)
            self.assertEqual(turnlog.open_handles(), 0)


if __name__ == "__main__":
    unittest.main()
