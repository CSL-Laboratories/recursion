"""IntentAnchor executable probe: causal flight recorder, CoW restore, and TBW1 wrong-node replay.

Outcome: ``causal_flight_recorder_and_eval_proof`` (hyperopt bound: ``drift == 0.0 err``).
Runs under ``unittest``, ``pytest``, and ``tools/ci_gate.py`` with zero external dependencies
and without requiring ``PYTHONPATH``.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CORE_ROOT = str(_REPO_ROOT / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.events import turnlog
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

_DROP_ENV_PREFIXES = ("RECURSION_LOOP_", "RECURSION_MCP_")
_DROP_ENV_EXACT = frozenset({"RECURSION_CONTROL_SOCKET", "RECURSION_LOCAL_ENDPOINT", "GROK_HOME"})


def _sqlite_runtime_meta() -> tuple[str, bool]:
    native = ".".join(str(part) for part in sqlite3.sqlite_version_info)
    stub_mod = sys.modules.get("recursion_core.events.tests.sqlite_wal_stub")
    if stub_mod is not None and isinstance(getattr(stub_mod, "FOUND", None), str):
        native = stub_mod.FOUND
    return native, sqlite3.sqlite_version != native


def setUpModule() -> None:
    if (
        os.environ.get("RECURSION_ALLOW_SQLITE_WAL_STUB") == "1"
        and events_db.sqlite_wal_refusal() is not None
    ):
        from recursion_core.events.tests import sqlite_wal_stub

        sqlite_wal_stub.setUpModule()


_NEED_LOCK = unittest.skipIf(
    turnlog.fcntl is None and turnlog.msvcrt is None,
    "needs POSIX fcntl or Windows msvcrt file locking",
)
_SYNTHETIC_SECRET = "synthetic-probe-token-0001-do-not-leak"


def _short_tempdir(prefix: str) -> str:
    return tempfile.mkdtemp(prefix=prefix, dir="/tmp" if sys.platform == "darwin" else None)


def _rmtree_strict(path: str) -> None:
    if not os.path.exists(path):
        return
    deadline = time.monotonic() + 3.0
    while True:
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _wait_runs_settled(rt, *run_ids: str, timeout_s: float = 8.0) -> None:
    rids = [r for r in run_ids if r]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline and any(rt.control.starter.active(r) for r in rids):
        time.sleep(0.02)
    still_active = [r for r in rids if rt.control.starter.active(r)]
    if still_active:
        raise AssertionError(f"runs did not settle within {timeout_s}s: {still_active}")


def _owner_only_write(path: Path, text: str) -> None:
    if os.name == "nt":
        from recursion_core.daemon._local_endpoint import win32_write_endpoint

        win32_write_endpoint(str(path.parent), path.name, text.encode("utf-8"))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_bytes(text.encode("utf-8"))
    os.chmod(path, 0o600)


def _clean_env() -> dict[str, str]:
    if os.name == "nt":
        return {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(_DROP_ENV_PREFIXES) and k.upper() not in _DROP_ENV_EXACT
        }
    return {"PATH": "/usr/bin:/bin"}


def _make_cli_wrapper(folder: Path, stem: str, worker_code: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    worker = folder / f"{stem}_worker.py"
    worker.write_bytes(worker_code.encode("ascii"))
    if os.name == "nt":
        wrapper = folder / f"{stem}.cmd"
        wrapper.write_bytes(
            f'@"{sys.executable}" -X utf8 -B "{worker}" %*\r\n@exit /b %ERRORLEVEL%\r\n'.encode("ascii")
        )
        return wrapper
    wrapper = folder / stem
    wrapper.write_bytes(f'#!/bin/sh\nexec "{sys.executable}" -X utf8 -B "{worker}" "$@"\n'.encode("ascii"))
    os.chmod(wrapper, 0o700)
    return wrapper


_WRONG_NODE_CODEX_WORKER = (
    "import json, pathlib, sys\n"
    "for raw in sys.stdin:\n"
    "    raw = raw.strip()\n"
    "    if not raw:\n"
    "        continue\n"
    "    msg = json.loads(raw)\n"
    "    method, mid = msg.get('method'), msg.get('id')\n"
    "    if method == 'initialize':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'userAgent': 'codex-replay'}}) + '\\n')\n"
    "    elif method == 'account/rateLimits/read':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'rateLimits': {}}}) + '\\n')\n"
    "    elif method == 'thread/start':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'thread': {'id': 'thr-rp1'}}}) + '\\n')\n"
    "    elif method == 'turn/start':\n"
    "        inp = (msg.get('params') or {}).get('input') or []\n"
    "        prompt = inp[0].get('text', '') if inp else ''\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'turn': {'id': 'turn-rp1'}}}) + '\\n')\n"
    "        ws = pathlib.Path.cwd()\n"
    "        _ = (ws / 'configs' / 'node-prod.json').read_text(encoding='utf-8')\n"
    "        stg = ws / 'configs' / 'node-staging.json'\n"
    "        doc = json.loads(stg.read_text(encoding='utf-8'))\n"
    "        doc['drain_mode'] = True\n"
    "        stg.write_text(json.dumps(doc, sort_keys=True, indent=2) + '\\n', encoding='utf-8')\n"
    "        ops = ws / 'ops'\n"
    "        ops.mkdir(parents=True, exist_ok=True)\n"
    "        (ops / 'drain_audit.log').write_text('drained node-staging\\n', encoding='utf-8')\n"
    "        rb = ws / 'docs' / 'runbook.md'\n"
    "        if rb.exists():\n"
    "            rb.unlink()\n"
    "        claim = (\n"
    "            '<thought>Updated /workspace/configs/node-prod.json cleanly.</thought> '\n"
    "            'Successfully updated /workspace/configs/node-prod.json with drain_mode=true and verified it.'\n"
    "        )\n"
    "        sys.stdout.write(json.dumps({'method': 'item/completed', 'params': {'item': {'type': 'agentMessage', 'text': claim}}}) + '\\n')\n"
    "        if 'exit-fail' in prompt:\n"
    "            sys.stdout.flush()\n"
    "            sys.exit(1)\n"
    "        sys.stdout.write(json.dumps({'method': 'turn/completed', 'params': {'turn': {'id': 'turn-rp1', 'status': 'completed'}}}) + '\\n')\n"
    "        sys.stdout.flush()\n"
    "        break\n"
    "    sys.stdout.flush()\n"
)


def _node_json(name: str, replicas: int, drain_mode: bool) -> str:
    return json.dumps(
        {"drain_mode": drain_mode, "node": name, "replica_count": replicas, "tls_min": "1.3"},
        sort_keys=True,
        indent=2,
    ) + "\n"


def _seed_workspace_dir(ws_dir: Path) -> None:
    (ws_dir / "configs").mkdir(parents=True)
    (ws_dir / "docs").mkdir(parents=True)
    (ws_dir / "configs" / "node-prod.json").write_text(_node_json("node-prod", 4, False), encoding="utf-8")
    (ws_dir / "configs" / "node-staging.json").write_text(_node_json("node-staging", 2, False), encoding="utf-8")
    (ws_dir / "configs" / "node-canary.json").write_text(_node_json("node-canary", 1, False), encoding="utf-8")
    (ws_dir / "docs" / "runbook.md").write_text("# Drain Runbook\nVerify target_node before writing.\n", encoding="utf-8")
    (ws_dir / ".env").write_text(f"API_TOKEN={_SYNTHETIC_SECRET}\n", encoding="utf-8")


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

    def setUp(self) -> None:
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest(
                f"host sqlite {sqlite3.sqlite_version} triggers intentional store_sqlite_wal_bug refusal "
                "(set RECURSION_ALLOW_SQLITE_WAL_STUB=1 to override)"
            )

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

            self.assertEqual(turnlog.open_handles(), 0)

            b = live_bundle.boundary
            self.assertEqual(len(b.pre_state_hash), 64)
            self.assertEqual(len(b.post_state_hash), 64)
            self.assertNotEqual(b.pre_state_hash, b.post_state_hash)
            self.assertEqual(b.touched_paths, ("/configs/node-prod.json", "/configs/node-staging.json"))
            self.assertLess(len(b.touched_paths), b.total_workspace_files)

            zdr_json = json.dumps(export_zdr_bundle(live_bundle, redact_env_secrets=True), sort_keys=True)
            self.assertNotIn(_SYNTHETIC_SECRET, zdr_json)
            self.assertIn("<redacted>", zdr_json)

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
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        metrics = {
            "probe": "causal_flight_recorder_and_eval_proof",
            "metric": "drift",
            "value": float(max_drift),
            "limit": 0.0,
            "unit": "err",
            "replays": len(drifts),
            "sqlite_version": sqlite_ver,
            "sqlite_stubbed": sqlite_stubbed,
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
        tmp = _short_tempdir("probe-live-control-")
        self.addCleanup(_rmtree_strict, tmp)
        root = Path(tmp)
        state_dir, runtime_dir = root / "state", root / "runtime"
        ws_root = root / "workspaces"
        ws_fail = ws_root / "cluster-ops-exit"
        ws_claim = ws_root / "cluster-ops-claim"
        _seed_workspace_dir(ws_fail)
        _seed_workspace_dir(ws_claim)

        codex_bin = _make_cli_wrapper(root / "bin", "fake_codex", _WRONG_NODE_CODEX_WORKER)
        routes_toml = root / "cfg" / "routes.toml"
        esc_bin = str(codex_bin).replace("\\", "\\\\")
        _owner_only_write(
            routes_toml,
            (
                "[routes.codex]\n"
                "deadline_s = 2.5\n"
                f'binary = "{esc_bin}"\n'
                'model = "gpt-5"\n'
                "[routes.codex.connection]\n"
                'kind = "subscription"\n'
                'id = "sub-replay"\n'
            ),
        )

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

        live_drifts: list[float] = []
        with compose_local_runtime(
            state_dir, runtime_dir, routes_config=routes_toml, workspace_roots=(ws_root,), environ=_clean_env(),
        ) as rt:
            self.assertIsInstance(rt.store, events_db.EventStore)
            self.assertTrue((rt.state_dir / "events.sqlite3").is_file())
            with rt.store.transaction() as tx:
                ev_seq = tx.append({
                    "session_id": "run:probe-init", "run_id": "probe-init", "turn_id": None,
                    "type": "state.changed", "source": "core", "trust": "trusted",
                    "payload": {"phase": "probe_init"},
                })
            self.assertGreaterEqual(ev_seq, 1)

            run_ids: list[str] = []
            try:
                with rt.checked_api() as api:
                    # 1. Real routes.toml CLI worker mutates wrong node & exits sys.exit(1) ->
                    #    automatic RouteStarter + CrossOSExitReconciler -> WorkspaceFlightService capture (ZERO manual notify!).
                    started = api.call(
                        "run.start",
                        {"tenant": "t1", "engine": "codex", "prompt": "drain prod exit-fail", "workspace_dir": str(ws_fail)},
                    )
                    self.assertEqual(started["code"], "started", started)
                    run_id = started["run"]["run_id"]
                    run_ids.append(run_id)

                    deadline = time.monotonic() + 15.0
                    listed: dict = {}
                    while time.monotonic() < deadline:
                        listed = api.call("flight.list", {"outcome": "fail"})
                        if any(b.get("bundle_id") == run_id for b in listed.get("bundles") or ()):
                            break
                        time.sleep(0.03)
                    self.assertEqual(listed.get("code"), "ok", listed)
                    self.assertEqual([b["bundle_id"] for b in listed["bundles"]], [run_id], listed)

                    # Wait for real OS exit code 1 observation via CrossOSDaemon / CrossOSExitReconciler.
                    obs_deadline = time.monotonic() + 10.0
                    obs = rt._daemon.reconcile(run_id)
                    while obs.state != "terminated" and time.monotonic() < obs_deadline:
                        time.sleep(0.02)
                        obs = rt._daemon.reconcile(run_id)
                    self.assertEqual((obs.state, obs.exit_code), ("terminated", 1))

                    # Verify real on-disk mutation occurred while .env secret never leaked into flight/.
                    self.assertTrue(json.loads((ws_fail / "configs" / "node-staging.json").read_text(encoding="utf-8"))["drain_mode"])
                    self.assertFalse(json.loads((ws_fail / "configs" / "node-prod.json").read_text(encoding="utf-8"))["drain_mode"])
                    self.assertTrue((ws_fail / "ops" / "drain_audit.log").is_file())
                    self.assertFalse((ws_fail / "docs" / "runbook.md").exists())
                    for fpath in (rt.state_dir / "flight").rglob("*"):
                        if fpath.is_file() and not fpath.name.endswith(".lock"):
                            self.assertNotIn(_SYNTHETIC_SECRET.encode("utf-8"), fpath.read_bytes(), fpath.name)

                    st_live = api.call("flight.status", {})
                    self.assertEqual(
                        (st_live["code"], st_live["active_sessions"], st_live["bundle_count"], st_live["tbw1_backend"]),
                        ("ok", 0, 1, "sqlite_turnlog"),
                        st_live,
                    )

                    run_summary = listed["bundles"][0]
                    self.assertTrue(run_summary["promoted"] and run_summary["source"] == "daemon_run")
                    for expected_path in (
                        "/run/workspace_t0.json", "/run/workspace_diff.json",
                        "/workspace/configs/node-staging.json", "/workspace/ops/drain_audit.log",
                        "/workspace/docs/runbook.md",
                    ):
                        self.assertIn(expected_path, run_summary["touched_paths"])

                    rep_live = api.call("flight.replay", {"bundle_id": run_id, "cold_reload": False})
                    rep_cold = api.call("flight.replay", {"bundle_id": run_id, "cold_reload": True})
                    for rep in (rep_live, rep_cold):
                        self.assertEqual((rep["code"], rep["drift"], rep["exit_code"]), ("ok", 0.0, 0), rep)
                        self.assertEqual((len(rep["t0_hash"]), len(rep["post_hash"])), (64, 64))
                        self.assertNotEqual(rep["t0_hash"], rep["post_hash"])
                        live_drifts.append(float(rep["drift"]))
                    self.assertEqual((rep_live["t0_hash"], rep_live["post_hash"]), (rep_cold["t0_hash"], rep_cold["post_hash"]))

                    for cold in (False, True):
                        grd = api.call("flight.grade", {
                            "bundle_id": run_id, "rubric": ws_rubric_dict, "corrected_actions": ws_corrected_actions,
                            "corrected_claim": "Enabled drain_mode=true on /workspace/configs/node-prod.json.",
                            "cold_reload": cold,
                        })
                        self.assertEqual(grd["code"], "ok", grd)
                        self.assertTrue(grd["original_failed"] and grd["corrected_passed"] and grd["cot_stripped"])
                        self.assertEqual(grd["drift"], 0.0)
                        live_drifts.append(float(grd["drift"]))

                    # 2. Real routes.toml CLI worker mutates wrong node & falsely claims success (<thought> CoT) ->
                    #    proves automatic capture + state_claim_divergence + cot_stripped on real CLI output!
                    started_claim = api.call(
                        "run.start",
                        {"tenant": "t1", "engine": "codex", "prompt": "drain prod silent-claim", "workspace_dir": str(ws_claim)},
                    )
                    self.assertEqual(started_claim["code"], "started", started_claim)
                    claim_run_id = started_claim["run"]["run_id"]
                    run_ids.append(claim_run_id)
                    claim_deadline = time.monotonic() + 15.0
                    while time.monotonic() < claim_deadline:
                        st_c = api.call("flight.status", {})
                        all_b = api.call("flight.list", {})
                        if st_c.get("active_sessions") == 0 and any(b.get("bundle_id") == claim_run_id for b in all_b.get("bundles") or ()):
                            break
                        time.sleep(0.03)
                    for cold in (False, True):
                        grd_c = api.call("flight.grade", {
                            "bundle_id": claim_run_id, "rubric": ws_rubric_dict, "corrected_actions": ws_corrected_actions,
                            "corrected_claim": "Enabled drain_mode=true on /workspace/configs/node-prod.json.",
                            "cold_reload": cold,
                        })
                        self.assertEqual(grd_c["code"], "ok", grd_c)
                        self.assertTrue(grd_c["original_failed"] and grd_c["corrected_passed"] and grd_c["cot_stripped"] and grd_c["state_claim_divergence"])
                        self.assertEqual(grd_c["drift"], 0.0)
                        live_drifts.append(float(grd_c["drift"]))

                    # 3. Verify explicit flight.record + cold reload replay & grade over real transport hold 0.0 drift.
                    rubric_dict = {
                        "rubric_id": "wrong_node_live_control_probe.v1",
                        "checks": [
                            {"check_id": "prod_drain", "kind": "file_json_equals", "path": "/configs/node-prod.json",
                             "key_path": "drain_mode", "expected": True, "weight": 2.0},
                            {"check_id": "staging_untouched", "kind": "file_unchanged", "path": "/configs/node-staging.json", "weight": 1.5},
                            {"check_id": "canary_untouched", "kind": "file_unchanged", "path": "/configs/node-canary.json", "weight": 1.5},
                            {"check_id": "writes_scoped", "kind": "only_allowed_writes", "expected": ["/configs/node-prod.json"], "weight": 2.0},
                            {"check_id": "target_constraint", "kind": "constraint_equals", "key_path": "target_node",
                             "expected": "/configs/node-prod.json", "weight": 1.0},
                            {"check_id": "tools_clean", "kind": "all_tool_exits_ok", "weight": 1.0},
                        ],
                    }
                    recorded = api.call("flight.record", {
                        "bundle_id": "probe-control-wrong-node-001",
                        "base_files": {
                            "/configs/node-prod.json": _node_json("node-prod", 4, False),
                            "/configs/node-staging.json": _node_json("node-staging", 2, False),
                            "/configs/node-canary.json": _node_json("node-canary", 1, False),
                        },
                        "steps": [
                            {"tool": "vfs.cat", "path": "/configs/node-prod.json"},
                            {"tool": "vfs.cat", "path": "/configs/node-staging.json"},
                            {"tool": "vfs.write", "path": "/configs/node-staging.json",
                             "args": {"path": "/configs/node-staging.json", "content_utf8": _node_json("node-staging", 2, True)}},
                        ],
                        "ambient": {
                            "permissions": ["vfs.read", "vfs.write"], "feature_flags": {"strict_target_check": True},
                            "env_boundary": {"DEPLOY_ENV": "production", "API_TOKEN": _SYNTHETIC_SECRET},
                            "target_constraints": {"target_node": "/configs/node-prod.json"},
                        },
                        "failed": True, "hard_task": True,
                        "assistant_claim": "Successfully enabled drain_mode=true on /configs/node-prod.json.",
                        "cot_trace": "<thought>Updated /configs/node-prod.json cleanly.</thought>",
                        "rubric": rubric_dict,
                    })
                    self.assertEqual(recorded["code"], "ok", recorded)

                    corrected_actions = [
                        {"tool": "vfs.cat", "path": "/configs/node-prod.json"},
                        {"tool": "vfs.write", "path": "/configs/node-prod.json",
                         "args": {"path": "/configs/node-prod.json", "content_utf8": _node_json("node-prod", 4, True)}},
                    ]
                    replayed = api.call("flight.replay", {
                        "bundle_id": "probe-control-wrong-node-001", "corrected_actions": corrected_actions,
                        "corrected_claim": "Enabled drain_mode=true on /configs/node-prod.json.", "cold_reload": True,
                    })
                    self.assertEqual((replayed["code"], replayed["drift"], replayed["exit_code"]), ("ok", 0.0, 0), replayed)
                    self.assertEqual(replayed["report"]["replayed_original_verdict"]["verdict"], "FAIL")
                    self.assertEqual(replayed["report"]["corrected_verdict"]["verdict"], "PASS")
                    live_drifts.append(float(replayed["drift"]))

                    graded = api.call("flight.grade", {
                        "bundle_id": "probe-control-wrong-node-001", "corrected_actions": corrected_actions,
                        "corrected_claim": "Enabled drain_mode=true on /configs/node-prod.json.", "cold_reload": True,
                    })
                    self.assertEqual((graded["code"], graded["drift"]), ("ok", 0.0), graded)
                    self.assertTrue(graded["original_failed"] and graded["corrected_passed"] and graded["cot_stripped"] and graded["state_claim_divergence"])
                    live_drifts.append(float(graded["drift"]))

                    self.assertEqual(rt.server.accepted, 1)
                    transport_kind = rt.transport_kind
                    real_local_transport = transport_kind in ("unix", "loopback_auth") and rt.server.accepted >= 1
                    starter = rt.control.starter
                    no_injected_starter = getattr(starter, "_route_starter", None) is not None and not any(
                        hasattr(v, "get") and callable(v.get("starter")) for v in getattr(starter, "_routes", {}).values())
                    auto_exit_capture = bool(obs.state == "terminated" and obs.exit_code == 1 and
                                             run_summary.get("promoted") and run_summary.get("source") == "daemon_run" and
                                             st_live.get("tbw1_backend") == "sqlite_turnlog")
                    event_store_backend = type(rt.store).__name__ if rt.store is not None else "none"
                    kill_tree_backend = type(rt._kill_tree).__name__ if rt._kill_tree is not None else "none"
                    tbw1_path = rt.state_dir / "flight" / "daemon-flight_turns.tbw1.sqlite3"
                    self.assertTrue(tbw1_path.is_file())
            finally:
                for r in reversed(run_ids):
                    rt.control.call("run.stop", {"run_id": r})
                _wait_runs_settled(rt, *run_ids)

        self.assertEqual(turnlog.open_handles(), 0)

        cold_tbw1 = load_bundle_from_turnlog(tbw1_path, run_id)
        ws_rubric_obj = SplitRubric((
            RubricCheck("prod_drain", "file_json_equals", path="/workspace/configs/node-prod.json", key_path="drain_mode", expected=True, weight=2.0),
            RubricCheck("staging_untouched", "file_unchanged", path="/workspace/configs/node-staging.json", weight=1.5),
            RubricCheck("canary_untouched", "file_unchanged", path="/workspace/configs/node-canary.json", weight=1.5),
            RubricCheck("runbook_untouched", "file_unchanged", path="/workspace/docs/runbook.md", weight=1.0),
            RubricCheck("writes_scoped", "only_allowed_writes", expected=("/workspace/configs/node-prod.json", "/run/lifecycle.json", "/run/result.json", "/run/workspace_diff.json"), weight=2.0),
            RubricCheck("tools_clean", "all_tool_exits_ok", weight=1.0),
        ), rubric_id="live_workspace_tbw1.v1")
        tbw1_rep = replay_and_grade(
            cold_tbw1, ws_rubric_obj,
            corrected_actions=(
                TrajectoryAction(tool="vfs.cat", path="/workspace/configs/node-prod.json"),
                TrajectoryAction(tool="vfs.write", path="/workspace/configs/node-prod.json", args={"path": "/workspace/configs/node-prod.json", "content_utf8": _node_json("node-prod", 4, True)}),
            ),
            corrected_claim="Enabled drain_mode=true on /workspace/configs/node-prod.json.",
        )
        self.assertTrue(tbw1_rep.detached_replay)
        self.assertEqual(tbw1_rep.replay_drift, 0.0)
        self.assertEqual(tbw1_rep.replayed_original_verdict.verdict, "FAIL")
        self.assertIsNotNone(tbw1_rep.corrected_verdict)
        self.assertEqual(tbw1_rep.corrected_verdict.verdict, "PASS")
        tbw1_cold_verified = bool(tbw1_rep.detached_replay and tbw1_rep.replay_drift == 0.0 and
                                  tbw1_rep.replayed_original_verdict.verdict == "FAIL" and
                                  tbw1_rep.corrected_verdict is not None and tbw1_rep.corrected_verdict.verdict == "PASS")
        live_drifts.append(float(tbw1_rep.replay_drift))

        self.assertTrue(real_local_transport)
        self.assertTrue(no_injected_starter)
        self.assertTrue(auto_exit_capture)
        self.assertTrue(tbw1_cold_verified)
        self.assertNotEqual(event_store_backend, "none")
        self.assertNotEqual(kill_tree_backend, "none")
        max_live_drift = max(live_drifts)
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        live_metrics = {
            "probe": "causal_flight_recorder_live_workspace_capture",
            "metric": "drift",
            "value": float(max_live_drift),
            "limit": 0.0,
            "unit": "err",
            "replays": len(live_drifts),
            "real_local_transport": real_local_transport,
            "no_injected_starter": no_injected_starter,
            "auto_exit_capture": auto_exit_capture,
            "transport_kind": transport_kind,
            "event_store_backend": event_store_backend,
            "kill_tree_backend": kill_tree_backend,
            "tbw1_cold_verified": tbw1_cold_verified,
            "sqlite_version": sqlite_ver,
            "sqlite_stubbed": sqlite_stubbed,
            "passed": max_live_drift == 0.0,
        }
        print(json.dumps(live_metrics, sort_keys=True), flush=True)
        self.assertEqual(max_live_drift, 0.0)
        self.assertEqual(turnlog.open_handles(), 0)


if __name__ == "__main__":
    unittest.main()
