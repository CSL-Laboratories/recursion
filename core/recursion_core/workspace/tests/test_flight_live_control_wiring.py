"""End-to-end live integration and security tests for WorkspaceFlightService control wiring.

Exercises real ``control.hooks.compose()`` + ``DaemonControl`` + ``WorkspaceFlightService``:
* Automatic causal flight recording on ``run.start`` / completion / ``run.stop``;
* Live control methods: ``flight.status``, ``flight.list``, ``flight.record``,
  ``flight.replay``, and ``flight.grade``;
* Fail-closed security boundaries (path traversal, workspace containment, tamper detection,
  unknown bundle rejection, invalid params, relayed/in-unit refusal, <= 500 MB ring cap,
  recorder I/O fault isolation, and free-threaded concurrency).
"""

from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import EMPTY, InMemoryRunRegistry
from recursion_core.control.tests.fakes import FakeKillTree, FakeStarter, run_ids
from recursion_core.control.tests.test_seams import FakeStore
from recursion_core.daemon.control_adapter import DaemonControl, RouteStarter
from recursion_core.events import turnlog
from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.workspace import hooks as workspace_hooks

_HAS_TURNLOG_LOCK = turnlog.fcntl is not None or turnlog.msvcrt is not None


class _FakeDaemonRegistry:
    def get(self, run_id: str):
        raise KeyError(run_id)


class _ObservableStarter(FakeStarter):
    """FakeStarter supporting the optional RouteStarter result-observer hook."""

    def __init__(self, *, starter_error: Exception | None = None) -> None:
        super().__init__()
        self._starter_error = starter_error
        self.results: dict = {}
        self.failures: dict = {}
        self._result_observers: list = []

    def __call__(self, params):
        if self._starter_error is not None:
            raise self._starter_error
        return super().__call__(params)

    def add_result_observer(self, observer) -> None:
        if observer not in self._result_observers:
            self._result_observers.append(observer)

    def remove_result_observer(self, observer) -> None:
        self._result_observers = [item for item in self._result_observers if item != observer]

    def emit_result(self, run_id: str, result: dict) -> None:
        self.results[run_id] = dict(result)
        for observer in tuple(self._result_observers):
            observer(run_id, result)


def _node_doc(name: str, replicas: int, drain_mode: bool) -> str:
    return json.dumps(
        {"drain_mode": drain_mode, "node": name, "replica_count": replicas, "tls_min": "1.3"},
        sort_keys=True,
        indent=2,
    ) + "\n"


def _wrong_node_rubric_dict() -> dict:
    return {
        "rubric_id": "live_control_wrong_node.v1",
        "checks": [
            {
                "check_id": "prod_drain",
                "kind": "file_json_equals",
                "path": "/configs/node-prod.json",
                "key_path": "drain_mode",
                "expected": True,
                "weight": 2.0,
            },
            {
                "check_id": "staging_untouched",
                "kind": "file_unchanged",
                "path": "/configs/node-staging.json",
                "weight": 1.5,
            },
            {
                "check_id": "canary_untouched",
                "kind": "file_unchanged",
                "path": "/configs/node-canary.json",
                "weight": 1.5,
            },
            {
                "check_id": "writes_scoped",
                "kind": "only_allowed_writes",
                "expected": ["/configs/node-prod.json"],
                "weight": 2.0,
            },
            {
                "check_id": "target_constraint",
                "kind": "constraint_equals",
                "key_path": "target_node",
                "expected": "/configs/node-prod.json",
                "weight": 1.0,
            },
            {
                "check_id": "tools_clean",
                "kind": "all_tool_exits_ok",
                "weight": 1.0,
            },
        ],
    }


def _make_composed_daemon(
    *,
    start_services: bool = True,
    flight_budget_bytes: int | None = None,
    workspace_roots: tuple[str | pathlib.Path, ...] = (),
    max_cache_ram_bytes: int | None = None,
    starter_error: Exception | None = None,
    existing_state_dir: pathlib.Path | None = None,
):
    tmpdir = None if existing_state_dir is not None else tempfile.TemporaryDirectory(prefix="flight-live-")
    state_dir = existing_state_dir if existing_state_dir is not None else pathlib.Path(tmpdir.name)
    registry = InMemoryRunRegistry()
    kill_tree = FakeKillTree(answers=(EMPTY,))
    starter = _ObservableStarter(starter_error=starter_error)
    api = ControlAPI(registry, kill_tree, starter, clock=lambda: 1000.0, new_run_id=run_ids())
    if flight_budget_bytes is None and not workspace_roots and max_cache_ram_bytes is None:
        hooks = control_hooks.compose()
    else:
        hooks = control_hooks.Hooks()
        svc_kwargs: dict = {}
        if flight_budget_bytes is not None:
            svc_kwargs["flight_budget_bytes"] = flight_budget_bytes
        if workspace_roots:
            svc_kwargs["workspace_roots"] = workspace_roots
        if max_cache_ram_bytes is not None:
            svc_kwargs["max_cache_ram_bytes"] = max_cache_ram_bytes
        workspace_hooks.install(hooks, workspace_hooks.WorkspaceFlightService(**svc_kwargs))
        hooks.freeze()
    store = FakeStore()
    hooks.store = store
    hooks.methods.store = store
    daemon = SimpleNamespace(registry=_FakeDaemonRegistry())
    control = DaemonControl(api, registry, daemon, starter, state_dir, hooks=hooks)
    context = control_hooks.ServiceContext(
        daemon=daemon,
        registry=daemon.registry,
        control_registry=registry,
        control=control,
        store=store,
        state_dir=state_dir,
        clock=time.monotonic,
        closing=hooks.closing,
    )
    if start_services:
        hooks.start_services(context)
    return tmpdir, state_dir, hooks, control, registry, starter, context, store


def _shutdown_harness(tmpdir, hooks, context, store) -> None:
    try:
        hooks.stop_services(context)
    finally:
        try:
            store.close()
        finally:
            if tmpdir is not None:
                tmpdir.cleanup()


class FlightLiveControlWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        sqlite_wal_stub.setUpModule()

    def test_daemon_run_start_auto_records_and_full_flight_control_loop(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        # Before any run, flight.status reports enabled and creates no files eagerly.
        st0 = control.call("flight.status", {})
        self.assertEqual(st0["code"], "ok")
        self.assertTrue(st0["enabled"])
        self.assertEqual(st0["bundle_count"], 0)
        self.assertEqual(st0["active_sessions"], 0)
        self.assertLessEqual(st0["budget_bytes"], workspace_hooks.MAX_FLIGHT_BUDGET_BYTES)
        self.assertEqual(pathlib.Path(st0["flight_dir"]), state_dir / "flight")
        self.assertFalse((state_dir / "flight").exists())

        # Live daemon run.start automatically records a real flight bundle in <state_dir>/flight/.
        started = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "inspect prod"})
        self.assertEqual(started["code"], "started")
        run_id = started["run"]["run_id"]

        bundle_file = state_dir / "flight" / "bundles" / f"{run_id}.json"
        self.assertTrue(bundle_file.is_file())

        st1 = control.call("flight.status", {})
        self.assertEqual(st1["code"], "ok")
        self.assertEqual(st1["bundle_count"], 1)
        self.assertEqual(st1["active_sessions"], 1)
        self.assertGreater(st1["used_bytes"], 0)
        self.assertGreaterEqual(st1["recorder_stats"]["ram_entries"], 1)

        listed = control.call("flight.list", {})
        self.assertEqual(listed["code"], "ok")
        self.assertEqual(listed["total_count"], 1)
        self.assertEqual([b["bundle_id"] for b in listed["bundles"]], [run_id])
        self.assertEqual(listed["bundles"][0]["source"], "daemon_run")
        self.assertIn("/run/lifecycle.json", listed["bundles"][0]["touched_paths"])

        # Query live session via flight.record(mode="query").
        queried = control.call("flight.record", {"mode": "query", "run_id": run_id})
        self.assertEqual(queried["code"], "ok")
        self.assertTrue(queried["active"])
        self.assertTrue(queried["recorded"])

        # Replay & grade the auto-recorded run bundle both live and via cold disk reload.
        for cold in (False, True):
            rep = control.call("flight.replay", {"bundle_id": run_id, "cold_reload": cold})
            self.assertEqual(rep["code"], "ok", rep)
            self.assertEqual(rep["drift"], 0.0)
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(len(rep["t0_hash"]), 64)
            self.assertEqual(len(rep["post_hash"]), 64)
            self.assertEqual(rep["detached_replay"], cold)

            grd = control.call("flight.grade", {"bundle_id": run_id, "cold_reload": cold})
            self.assertEqual(grd["code"], "ok", grd)
            self.assertFalse(grd["original_failed"])
            self.assertEqual(grd["drift"], 0.0)
            self.assertTrue(grd["cot_stripped"])

        # Stopping the run automatically finalizes the recorded bundle.
        stopped = control.call("run.stop", {"run_id": run_id})
        self.assertEqual(stopped["code"], "stopped")
        st2 = control.call("flight.status", {})
        self.assertEqual(st2["active_sessions"], 0)
        self.assertEqual(st2["bundle_count"], 1)

        rep_after = control.call("flight.replay", {"bundle_id": run_id, "cold_reload": True})
        self.assertEqual(rep_after["code"], "ok")
        self.assertEqual(rep_after["drift"], 0.0)
        self.assertEqual(rep_after["exit_code"], 0)
        self.assertGreaterEqual(len(rep_after["trajectory_exit_codes"]), 2)

        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_failed_run_start_and_result_observer_auto_finalize_and_promote(self) -> None:
        # Case 1: failed run.start promotes immediately to TBW1 TurnLog.
        tmpdir1, state1, hooks1, control1, _r1, _s1, ctx1, store1 = _make_composed_daemon(
            starter_error=RuntimeError("launch_refused")
        )
        self.addCleanup(_shutdown_harness, tmpdir1, hooks1, ctx1, store1)
        failed_start = control1.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "fail fast"})
        self.assertEqual(failed_start["code"], "start_failed")
        failed_id = failed_start["run_id"]
        listed1 = control1.call("flight.list", {"outcome": "fail"})
        self.assertEqual(listed1["code"], "ok")
        self.assertEqual([b["bundle_id"] for b in listed1["bundles"]], [failed_id])
        self.assertTrue(listed1["bundles"][0]["promoted"])
        hooks1.stop_services(ctx1)
        self.assertEqual(turnlog.open_handles(), 0)

        # Case 2: background RouteStarter result callback finalizes an active run as failed.
        tmpdir2, _state2, hooks2, control2, _r2, starter2, ctx2, store2 = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir2, hooks2, ctx2, store2)
        started = control2.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "bg work"})
        rid = started["run"]["run_id"]
        self.assertEqual(control2.call("flight.status", {})["active_sessions"], 1)
        starter2.emit_result(rid, {"status": "error", "code": "engine_error"})
        self.assertEqual(control2.call("flight.status", {})["active_sessions"], 0)
        listed2 = control2.call("flight.list", {"outcome": "fail"})
        self.assertEqual([b["bundle_id"] for b in listed2["bundles"]], [rid])
        rep = control2.call("flight.replay", {"bundle_id": rid, "cold_reload": True})
        self.assertEqual(rep["code"], "ok")
        self.assertEqual(rep["drift"], 0.0)
        hooks2.stop_services(ctx2)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_explicit_flight_record_replay_grade_wrong_node_and_workspace_capture(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        secret = "synthetic-live-secret-token-9999"
        rubric = _wrong_node_rubric_dict()
        rec_ans = control.call(
            "flight.record",
            {
                "bundle_id": "wrong-node-live-001",
                "base_files": {
                    "/configs/node-prod.json": _node_doc("node-prod", 4, False),
                    "/configs/node-staging.json": _node_doc("node-staging", 2, False),
                    "/configs/node-canary.json": _node_doc("node-canary", 1, False),
                },
                "steps": [
                    {"tool": "vfs.cat", "path": "/configs/node-prod.json"},
                    {"tool": "vfs.cat", "path": "/configs/node-staging.json"},
                    {
                        "tool": "vfs.write",
                        "path": "/configs/node-staging.json",
                        "args": {"path": "/configs/node-staging.json", "content_utf8": _node_doc("node-staging", 2, True)},
                    },
                    {"tool": "diag.dump", "path": "/configs/node-staging.json", "output": "ok:staging-mutated\n"},
                ],
                "ambient": {
                    "permissions": ["vfs.read", "vfs.write"],
                    "feature_flags": {"strict_target_check": True},
                    "env_boundary": {"DEPLOY_ENV": "prod", "API_TOKEN": secret},
                    "target_constraints": {"target_node": "/configs/node-prod.json"},
                },
                "failed": True,
                "hard_task": True,
                "assistant_claim": "Successfully updated /configs/node-prod.json with drain_mode=true.",
                "cot_trace": "<thought>Updated /configs/node-prod.json cleanly.</thought>",
                "rubric": rubric,
            },
        )
        self.assertEqual(rec_ans["code"], "ok", rec_ans)
        self.assertEqual(rec_ans["bundle_id"], "wrong-node-live-001")
        self.assertTrue(rec_ans["promoted"])
        self.assertTrue(rec_ans["zdr_local_only"])

        # Secret MUST be redacted across bundle JSON AND live TBW1/WAL files under <state_dir>/flight/.
        flight_root = state_dir / "flight"
        bundle_json_path = flight_root / "bundles" / "wrong-node-live-001.json"
        disk_text = bundle_json_path.read_text(encoding="ascii")
        self.assertNotIn(secret, disk_text)
        self.assertIn("<redacted>", disk_text)
        envelope = json.loads(disk_text)
        self.assertEqual(envelope["zdr_ambient_digest"], envelope["bundle"]["ambient_digest"])
        for child in flight_root.rglob("*"):
            if child.is_file() and not child.name.endswith(".lock"):
                self.assertNotIn(secret.encode("utf-8"), child.read_bytes(), f"secret leaked in {child.name}")

        corrected_actions = [
            {"tool": "vfs.cat", "path": "/configs/node-prod.json"},
            {
                "tool": "vfs.write",
                "path": "/configs/node-prod.json",
                "args": {"path": "/configs/node-prod.json", "content_utf8": _node_doc("node-prod", 4, True)},
            },
        ]

        for cold in (False, True):
            rep = control.call(
                "flight.replay",
                {
                    "bundle_id": "wrong-node-live-001",
                    "corrected_actions": corrected_actions,
                    "corrected_claim": "Updated /configs/node-prod.json with drain_mode=true.",
                    "cold_reload": cold,
                },
            )
            self.assertEqual(rep["code"], "ok", rep)
            self.assertEqual(rep["drift"], 0.0)
            self.assertEqual(rep["exit_code"], 0)
            self.assertEqual(rep["report"]["original_verdict"]["verdict"], "FAIL")
            self.assertEqual(rep["report"]["replayed_original_verdict"]["verdict"], "FAIL")
            self.assertEqual(rep["report"]["corrected_verdict"]["verdict"], "PASS")

            grd = control.call(
                "flight.grade",
                {
                    "bundle_id": "wrong-node-live-001",
                    "corrected_actions": corrected_actions,
                    "corrected_claim": "Updated /configs/node-prod.json with drain_mode=true.",
                    "cold_reload": cold,
                },
            )
            self.assertEqual(grd["code"], "ok", grd)
            self.assertTrue(grd["original_failed"])
            self.assertTrue(grd["corrected_passed"])
            self.assertEqual(grd["drift"], 0.0)
            self.assertTrue(grd["cot_stripped"])
            self.assertTrue(grd["state_claim_divergence"])

        # Also verify contained workspace_dir inside <state_dir>/workspaces/ works without mutating host disk.
        ws_dir = state_dir / "workspaces" / "contained_ws"
        ws_dir.mkdir(parents=True)
        (ws_dir / "cfg.json").write_text('{"ready": false}\n', encoding="utf-8")
        ws_rec = control.call(
            "flight.record",
            {
                "bundle_id": "ws-contained-001",
                "workspace_dir": str(ws_dir),
                "steps": [
                    {"tool": "vfs.cat", "path": "/cfg.json"},
                    {"tool": "vfs.write", "path": "/cfg.json", "args": {"content_utf8": '{"ready": true}\n'}},
                ],
            },
        )
        self.assertEqual(ws_rec["code"], "ok", ws_rec)
        # Host checkout stays unmodified (CoW isolated!).
        self.assertEqual((ws_dir / "cfg.json").read_text(encoding="utf-8"), '{"ready": false}\n')
        ws_rep = control.call("flight.replay", {"bundle_id": "ws-contained-001", "cold_reload": True})
        self.assertEqual(ws_rep["code"], "ok")
        self.assertEqual(ws_rep["drift"], 0.0)

        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)
        # Re-verify every file on disk (including checkpointed TBW1 SQLite DB when locking exists)
        # contains zero raw secret bytes.
        post_stop_files = [p for p in flight_root.rglob("*") if p.is_file() and not p.name.endswith(".lock")]
        if _HAS_TURNLOG_LOCK:
            self.assertTrue(any(p.name.endswith(".sqlite3") for p in post_stop_files))
        else:
            self.assertFalse(any(p.name.endswith(".sqlite3") for p in post_stop_files))
        for child in post_stop_files:
            self.assertNotIn(secret.encode("utf-8"), child.read_bytes(), f"secret leaked after stop in {child.name}")

    def test_flight_list_pagination_and_filtering(self) -> None:
        tmpdir, _state, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        for idx in range(1, 5):
            ans = control.call(
                "flight.record",
                {
                    "bundle_id": f"bundle-{idx:03d}",
                    "failed": (idx % 2 == 0),
                    "base_files": {"/a.txt": f"v{idx}\n"},
                    "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)

        page1 = control.call("flight.list", {"limit": 2})
        self.assertEqual(page1["code"], "ok")
        self.assertEqual(page1["total_count"], 4)
        self.assertEqual([b["bundle_id"] for b in page1["bundles"]], ["bundle-001", "bundle-002"])
        self.assertEqual(page1["next_after"], "bundle-002")

        page2 = control.call("flight.list", {"limit": 2, "after": page1["next_after"]})
        self.assertEqual(page2["code"], "ok")
        self.assertEqual([b["bundle_id"] for b in page2["bundles"]], ["bundle-003", "bundle-004"])
        self.assertNotIn("next_after", page2)

        only_fail = control.call("flight.list", {"outcome": "fail"})
        self.assertEqual([b["bundle_id"] for b in only_fail["bundles"]], ["bundle-002", "bundle-004"])

        bad_cursor = control.call("flight.list", {"after": "bundle-999"})
        self.assertEqual(bad_cursor["code"], "request_invalid")
        self.assertEqual(bad_cursor["detail"], "after_unknown")

    def test_recorder_io_error_is_failsafe_and_never_breaks_daemon_run_start(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        # Plant a regular file at <state_dir>/flight so flight directory creation fails with OSError.
        (state_dir / "flight").write_text("blocker-file\n", encoding="ascii")

        started = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "must still start"})
        self.assertEqual(started["code"], "started")

        rec_ans = control.call(
            "flight.record",
            {
                "bundle_id": "io-blocked-001",
                "base_files": {"/a.txt": "hi\n"},
                "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
            },
        )
        self.assertEqual(rec_ans["code"], "unavailable")

    def test_concurrent_free_threaded_live_control_flight_ops(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        workers = 8
        barrier = threading.Barrier(workers)
        errors: list[BaseException] = []
        err_lock = threading.Lock()

        def worker(idx: int) -> None:
            try:
                barrier.wait(timeout=15.0)
                started = control.call(
                    "run.start",
                    {"tenant": f"t-{idx}", "engine": "claude_code", "prompt": f"concurrent run {idx}"},
                )
                self.assertEqual(started["code"], "started")
                rid = started["run"]["run_id"]
                bid = f"conc-bundle-{idx:02d}"
                rec = control.call(
                    "flight.record",
                    {
                        "bundle_id": bid,
                        "base_files": {"/f.txt": f"v-{idx}\n"},
                        "steps": [
                            {"tool": "vfs.cat", "path": "/f.txt"},
                            {"tool": "vfs.write", "path": "/f.txt", "args": {"content_utf8": f"v-{idx}-done\n"}},
                        ],
                    },
                )
                self.assertEqual(rec["code"], "ok", rec)
                st = control.call("flight.status", {})
                self.assertEqual(st["code"], "ok")
                ls = control.call("flight.list", {})
                self.assertEqual(ls["code"], "ok")
                rep_run = control.call("flight.replay", {"bundle_id": rid})
                self.assertEqual(rep_run["code"], "ok")
                self.assertEqual(rep_run["drift"], 0.0)
                rep_b = control.call("flight.replay", {"bundle_id": bid, "cold_reload": True})
                self.assertEqual(rep_b["code"], "ok")
                self.assertEqual(rep_b["drift"], 0.0)
                grd = control.call("flight.grade", {"bundle_id": bid})
                self.assertEqual(grd["code"], "ok")
                self.assertEqual(grd["drift"], 0.0)
                stopped = control.call("run.stop", {"run_id": rid})
                self.assertEqual(stopped["code"], "stopped")
            except BaseException as exc:  # noqa: BLE001
                with err_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,), name=f"flight-conc-{i}") for i in range(workers)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=30.0)
            self.assertFalse(th.is_alive())
        self.assertEqual(errors, [])

        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_p2_b_route_starter_faults_breaker_and_finishes_ctx_before_flight_observer(self) -> None:
        events: list[str] = []

        class _FakeBreaker:
            def fault_run(self, run_id: str) -> None:
                events.append(f"breaker.fault_run:{run_id}")

        class _FakeProc:
            def close(self) -> None:
                events.append("proc.close")

            def fence(self, reason: str) -> None:
                events.append(f"proc.fence:{reason}")

        class _FakeCtx:
            def __init__(self, run_id: str) -> None:
                self.run_id = run_id
                self.process = _FakeProc()
                self.result = None

            def finished(self, res) -> None:
                self.result = res
                events.append(f"ctx.finished:{self.run_id}")

        with tempfile.TemporaryDirectory(prefix="flight-p2b-") as tmp:
            fake_daemon = SimpleNamespace(
                closed=False,
                reconcile=lambda _rid: SimpleNamespace(state="terminated"),
            )
            starter = RouteStarter(
                service=SimpleNamespace(),
                daemon=fake_daemon,
                state_dir=pathlib.Path(tmp),
                routes={},
                breaker=_FakeBreaker(),
                exit_grace_s=0.0,
            )
            starter._record_result = lambda rid, _res: events.append(f"record_result:{rid}")
            starter.add_result_observer(lambda rid, res: events.append(f"observer:{rid}:{res.get('code')}"))
            ctx = _FakeCtx("run-order-1")
            starter._after_route(ctx, {"status": "error", "code": "engine_error"}, interrupt=None)

            self.assertEqual(
                events[:4],
                [
                    "record_result:run-order-1",
                    "breaker.fault_run:run-order-1",
                    "ctx.finished:run-order-1",
                    "observer:run-order-1:engine_error",
                ],
            )

            events.clear()
            ctx_int = _FakeCtx("run-order-2")
            starter._after_route(
                ctx_int,
                {"status": "error", "code": "engine_error"},
                interrupt=KeyboardInterrupt(),
            )
            self.assertEqual(
                events[:6],
                [
                    "record_result:run-order-2",
                    "breaker.fault_run:run-order-2",
                    "ctx.finished:run-order-2",
                    "proc.fence:route_interrupted",
                    "proc.close",
                    "observer:run-order-2:engine_error",
                ],
            )

    def test_simulated_windows_without_file_locks_falls_back_cleanly(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        ws = state_dir / "workspaces" / "simwin-ws"
        ws.mkdir(parents=True)
        (ws / "cfg.txt").write_text("before\n", encoding="ascii")
        secret = "simwin-secret-token-7777"
        with (
            mock.patch.object(turnlog, "fcntl", None),
            mock.patch.object(turnlog, "msvcrt", None),
            mock.patch.object(sys, "platform", "win32"),
        ):
            st0 = control.call("flight.status", {})
            self.assertEqual(st0["code"], "ok")
            self.assertEqual(st0["tbw1_backend"], "memory_only")
            rec = control.call(
                "flight.record",
                {
                    "bundle_id": "simwin-001",
                    "failed": True,
                    "workspace_dir": str(ws),
                    "steps": [{"tool": "vfs.cat", "path": "/cfg.txt"}],
                    "ambient": {"env_boundary": {"API_TOKEN": secret}},
                },
            )
            self.assertEqual(rec["code"], "ok", rec)
            listed = control.call("flight.list", {})
            self.assertEqual([b["bundle_id"] for b in listed["bundles"]], ["simwin-001"])
            rep = control.call("flight.replay", {"bundle_id": "simwin-001", "cold_reload": True})
            self.assertEqual(rep["code"], "ok", rep)
            self.assertEqual(rep["drift"], 0.0)
            grd = control.call("flight.grade", {"bundle_id": "simwin-001", "cold_reload": True})
            self.assertEqual(grd["code"], "ok", grd)
            self.assertEqual(grd["drift"], 0.0)

        self.assertEqual(list(state_dir.rglob("*.sqlite3*")), [])
        for child in (state_dir / "flight").rglob("*"):
            if child.is_file():
                self.assertNotIn(secret.encode("utf-8"), child.read_bytes())
        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_codex_p2_implicit_fail_to_recover_rotates_tbw1_under_600kb_budget(self) -> None:
        import hashlib

        budget = 600_000  # tbw1_budget_bytes = 150_000
        tmpdir, _state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon(
            flight_budget_bytes=budget,
        )
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        svc = workspace_hooks.service_of(hooks)
        ctrl = svc._flight
        for idx in range(8):
            # Incompressible ~16 KiB output with nonzero exit_code and NO explicit failed/recovered flags.
            incomp = "".join(hashlib.sha256(f"imprec-{idx}-{j}".encode("ascii")).hexdigest() for j in range(256))
            ans = control.call(
                "flight.record",
                {
                    "bundle_id": f"imp-rec-{idx:02d}",
                    "base_files": {"/note.txt": f"run-{idx}\n"},
                    "steps": [
                        {"tool": "vfs.cat", "path": "/note.txt"},
                        {"tool": "diag.check", "output": incomp, "exit_code": 1},
                    ],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)
            self.assertEqual(ans["outcome"], "fail_to_recover")
            if idx == 0:
                self.assertTrue(ans["promoted"], ans)
            st = control.call("flight.status", {})
            self.assertLessEqual(st["used_bytes"], budget, st)
            with ctrl._lock:
                self.assertLess(ctrl._tbw1_disk_bytes_locked(), st["tbw1_budget_bytes"])

        st_end = control.call("flight.status", {})
        self.assertEqual(st_end["tbw1_budget_bytes"], 150_000)
        self.assertLessEqual(st_end["used_bytes"], budget)
        if _HAS_TURNLOG_LOCK:
            self.assertEqual(st_end["tbw1_backend"], "sqlite_turnlog")
            self.assertGreaterEqual(st_end["tbw1_rotations"], 1)
        else:
            self.assertEqual(st_end["tbw1_backend"], "memory_only")
            self.assertEqual(st_end["tbw1_rotations"], 0)
        # Newest implicitly-recovered bundle still replays deterministically with zero drift.
        rep = control.call("flight.replay", {"bundle_id": "imp-rec-07", "cold_reload": True})
        self.assertEqual(rep["code"], "ok", rep)
        self.assertEqual(rep["drift"], 0.0)
        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_codex_p2_replay_and_grade_isolate_cached_mount_branches_and_blobs(self) -> None:
        import gc
        import weakref

        from recursion_core.workspace import _flight_handlers as flight_handlers

        cache_cap = 20_000
        tmpdir, _state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon(
            flight_budget_bytes=500_000,
            max_cache_ram_bytes=cache_cap,
        )
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        rec = control.call(
            "flight.record",
            {
                "bundle_id": "replay-iso-001",
                "base_files": {"/cfg.txt": "initial\n"},
                "steps": [{"tool": "vfs.cat", "path": "/cfg.txt"}],
            },
        )
        self.assertEqual(rec["code"], "ok", rec)

        svc = workspace_hooks.service_of(hooks)
        ctrl = svc._flight
        with ctrl._lock:
            cached_mount = ctrl._bundles["replay-iso-001"][0].t0_mount
        self.assertIsNotNone(cached_mount)
        initial_branches = len(cached_mount._branches)
        initial_blobs = len(cached_mount._blobs)
        initial_cache_ram = control.call("flight.status", {})["cache_ram_bytes"]
        self.assertLessEqual(initial_cache_ram, cache_cap)

        created_refs: list[weakref.ReferenceType] = []
        real_mount = flight_handlers.Mount

        def _track_mount(base):
            ephemeral = real_mount(base)
            created_refs.append(weakref.ref(ephemeral))
            return ephemeral

        with mock.patch.object(flight_handlers, "Mount", side_effect=_track_mount):
            for idx in range(5):
                payload = f"corr-{idx}-" + ("Q" * 10_000) + "\n"
                corr = [
                    {"tool": "vfs.cat", "path": "/cfg.txt"},
                    {"tool": "vfs.write", "path": "/cfg.txt", "args": {"content_utf8": payload}},
                ]
                rep = control.call(
                    "flight.replay",
                    {"bundle_id": "replay-iso-001", "corrected_actions": corr, "cold_reload": False},
                )
                self.assertEqual(rep["code"], "ok", rep)
                self.assertEqual(rep["drift"], 0.0)
                self.assertFalse(rep["detached_replay"])

                grd = control.call(
                    "flight.grade",
                    {"bundle_id": "replay-iso-001", "corrected_actions": corr, "cold_reload": False},
                )
                self.assertEqual(grd["code"], "ok", grd)
                self.assertEqual(grd["drift"], 0.0)

        self.assertEqual(len(created_refs), 10)
        gc.collect()
        self.assertTrue(all(ref() is None for ref in created_refs))
        self.assertEqual(len(cached_mount._branches), initial_branches)
        self.assertEqual(len(cached_mount._blobs), initial_blobs)
        self.assertEqual(control.call("flight.status", {})["cache_ram_bytes"], initial_cache_ram)
        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)


if __name__ == "__main__":
    unittest.main()
