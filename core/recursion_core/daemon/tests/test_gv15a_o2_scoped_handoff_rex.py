"""GV-15a O2 scoped engine-MCP handoff latency & event-driven subagent completion tests.

Verifies:
1. A real spawned OS CLI (``grok``) using ONLY its daemon-issued ``RECURSION_MCP_LINEAGE_FILE``
   (zero private grant-minting helpers) executes >50 consecutive cross-family ``spawn_subagent``
   + ``send_thread_message`` handoffs across multiple ``MAX_THREAD_SUBAGENTS`` cycles over the
   restricted ``mcp.endpoint.json`` / ``mcp.sock`` listener with BOTH ``p95 <= 25.0 ms`` and
   ``p99 <= 25.0 ms``, daemon-pinned ``parent_run_id``, and zero grant leakage.
2. ``DaemonSessionsBridge.on_run_result`` completes subagents immediately upon natural route
   completion (eliminating the ``MAX_THREAD_SUBAGENTS`` reconciliation cliff), handles the
   early-result race (preserving ``stdout.jsonl`` output), respects ``stopping``/``stopped``
   states, cleans up on ``detach()``, and deduplicates primary-run observation during spawns.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.registry import InMemoryRunRegistry
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.daemon.tests.test_gv14a_o1_start_rex_and_o2_scoped_spawn import (
    _KeepAliveSseServer,
    _clean_env,
    _make_wrapper,
    _owner_only_write,
    _short_tempdir,
    _sse_http_response,
    _wait_result_file,
    _wait_runs_settled,
)
from recursion_core.events import db as events_db
from recursion_core.routes import contract as route_contract
from recursion_core.sessions import hooks as session_hooks
from recursion_core.sessions.store import MAX_THREAD_SUBAGENTS

_SQLITE_REFUSAL = events_db.sqlite_wal_refusal()
_CORE_ROOT = str(Path(__file__).resolve().parents[3])


def _percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return ordered[idx]


class _FakeDaemonRow:
    def __init__(self, state: str = "running", detail: str = "live", unit: str = "u") -> None:
        self.state = state
        self.detail = detail
        self.unit = unit
        self.stop_requested = False


class _FakeDaemonRegistry:
    def __init__(self) -> None:
        self._rows: dict[str, _FakeDaemonRow] = {}

    def set_row(self, run_id: str, state: str, detail: str = "") -> None:
        self._rows[run_id] = _FakeDaemonRow(state=state, detail=detail, unit=f"recursion-run-{run_id}.service")

    def get(self, run_id: str) -> _FakeDaemonRow:
        if run_id not in self._rows:
            raise KeyError(run_id)
        return self._rows[run_id]


class _FakeDaemon:
    def __init__(self) -> None:
        self.registry = _FakeDaemonRegistry()
        self.closed = False


class _NoopKillTree:
    def request_stop(self, _cgroup: str) -> None:
        return None

    def confirm(self, _cgroup: str, _timeout_s: float) -> str:
        return "empty"


class _ObserverStarter:
    """In-memory starter exposing ``add_result_observer`` / ``remove_result_observer``."""

    def __init__(self, daemon: _FakeDaemon, *, early_complete_engines: set[str] | None = None) -> None:
        self._daemon = daemon
        self._early = set(early_complete_engines or ())
        self._observers: list = []
        self.results: dict[str, dict] = {}
        self.failures: dict[str, dict] = {}
        self._active: set[str] = set()

    def add_result_observer(self, cb) -> None:
        if cb not in self._observers:
            self._observers.append(cb)

    def remove_result_observer(self, cb) -> None:
        if cb in self._observers:
            self._observers.remove(cb)

    def active(self, run_id: str) -> bool:
        return run_id in self._active

    def emit_result(self, run_id: str, payload: dict, *, terminal: bool = True) -> None:
        self.results[run_id] = dict(payload)
        if terminal:
            self._active.discard(run_id)
            self._daemon.registry.set_row(run_id, "terminated", "exit 0")
        for cb in list(self._observers):
            cb(run_id, dict(payload))

    def __call__(self, params: dict) -> dict[str, str]:
        rid = params["run_id"]
        self._active.add(rid)
        self._daemon.registry.set_row(rid, "running", "live")
        if params.get("engine") in self._early:
            # Simulate a subagent finishing BEFORE ControlAPI returns to DaemonSessionsBridge.
            early_term = params.get("prompt") != "early-undrained"
            if params.get("prompt") == "early-oversized":
                payload = route_contract.result(rid, None, text="X" * 1_100_000, events=[])
            else:
                payload = {"status": "ok", "code": "completed", "detail": "early-fast"}
            self.emit_result(rid, payload, terminal=early_term)
        return {"cgroup": f"in-process:recursion-run-{rid}.service"}


def _build_observed_unit_harness(*, early_complete_engines: set[str] | None = None):
    tmp = Path(tempfile.mkdtemp(prefix="gv15a_unit-"))
    state_dir = tmp / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    daemon = _FakeDaemon()
    registry = InMemoryRunRegistry()
    starter = _ObserverStarter(daemon, early_complete_engines=early_complete_engines)
    api = ControlAPI(registry, _NoopKillTree(), starter, time.monotonic)
    hooks = control_hooks.Hooks()
    session_hooks.register(hooks)
    hooks.freeze()
    control = DaemonControl(api, registry, daemon, starter, state_dir, hooks=hooks)
    context = control_hooks.ServiceContext(
        daemon=daemon, registry=daemon.registry, control_registry=registry,
        control=control, store=None, state_dir=state_dir, clock=time.monotonic, closing=hooks.closing,
    )
    hooks.start_services(context)
    return tmp, state_dir, hooks, control, starter, context


def _teardown_unit_harness(tmp: Path, hooks, context) -> None:
    try:
        hooks.stop_services(context)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


class TestGV15aEventDrivenBridgeAndDedup(unittest.TestCase):
    """Deterministic unit verification of event-driven subagent completion and observe dedup."""

    def test_on_run_result_completes_subagents_and_eliminates_swarm_cap_cliff(self) -> None:
        tmp, state_dir, hooks, control, starter, ctx = _build_observed_unit_harness()
        self.addCleanup(_teardown_unit_harness, tmp, hooks, ctx)
        orch = session_hooks.orchestrator_of(hooks)

        root = control.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": "root"})
        root_id = root["run"]["run_id"]

        orig_observe = control.observe_run
        full_calls: list[str] = []
        primary_calls_per_spawn: list[int] = []
        measuring_spawn = [False]

        def spy_observe(record, *, full=True):
            rid = str(record.get("run_id"))
            if full:
                full_calls.append(rid)
            if rid == root_id and measuring_spawn[0] and primary_calls_per_spawn:
                primary_calls_per_spawn[-1] += 1
            return orig_observe(record, full=full)

        control.observe_run = spy_observe
        try:
            # Spawn well past MAX_THREAD_SUBAGENTS (16 -> 24 sequential subagents), completing
            # each via starter's result observer. Zero full=True reads and <=1 parent observe/spawn.
            total_spawns = MAX_THREAD_SUBAGENTS + 8
            for idx in range(total_spawns):
                primary_calls_per_spawn.append(0)
                measuring_spawn[0] = True
                try:
                    sp = orch.spawn_subagent({
                        "parent_run_id": root_id,
                        "thread_id": root_id,
                        "target_engine": "recursion_loop",
                        "role": "worker",
                        "prompt": f"job-{idx}",
                    })
                finally:
                    measuring_spawn[0] = False
                self.assertEqual(sp["code"], "ok", sp)
                child_rid = sp["child_run_id"]
                starter.emit_result(child_rid, {"status": "ok", "code": "completed", "detail": f"done-{idx}"})
                aw = orch.await_subagent({"subagent_id": sp["subagent_id"], "timeout_ms": 0})
                self.assertEqual((aw["code"], aw["status"]), ("ok", "completed"))
                self.assertEqual(aw["result"]["detail"], f"done-{idx}")

            self.assertEqual(full_calls, [])
            self.assertEqual(primary_calls_per_spawn, [1] * total_spawns)
        finally:
            control.observe_run = orig_observe

        # Verify output capture on worker-thread on_run_result for in-process runs when stdout.jsonl exists.
        sp_out = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "recursion_loop", "role": "auditor", "prompt": "emit-stdout",
        })
        self.assertEqual(sp_out["code"], "ok", sp_out)
        out_rid = sp_out["child_run_id"]
        run_dir = state_dir / "runs" / out_rid
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "stdout.jsonl").write_text('{"line":"ok-out"}\n', encoding="utf-8")
        starter.emit_result(out_rid, {"status": "ok", "code": "completed", "detail": "with-stdout"})
        aw_out = orch.await_subagent({"subagent_id": sp_out["subagent_id"], "timeout_ms": 0})
        self.assertEqual(aw_out["status"], "completed")
        self.assertEqual(aw_out["result"]["output"]["lines"], ['{"line":"ok-out"}'])
        self.assertTrue(aw_out["result"]["output"]["complete"])

        # External OS subagents do NOT prematurely complete on on_run_result before OS exit refresh.
        sp_ext = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "codex", "role": "ext-worker", "prompt": "ext-job",
        })
        self.assertEqual(sp_ext["code"], "ok", sp_ext)
        starter.emit_result(sp_ext["child_run_id"], {"status": "ok", "code": "completed", "detail": "ext-done"})
        ext_before = orch.store.get_subagent(sp_ext["subagent_id"])
        self.assertIsNotNone(ext_before)
        self.assertEqual(ext_before.status, "running")
        aw_ext = orch.await_subagent({"subagent_id": sp_ext["subagent_id"], "timeout_ms": 0})
        self.assertEqual((aw_ext["code"], aw_ext["status"]), ("ok", "completed"))

    def test_early_result_race_and_stopping_and_detach_semantics(self) -> None:
        tmp, _state_dir, hooks, control, starter, ctx = _build_observed_unit_harness(
            early_complete_engines={"recursion_loop"},
        )
        self.addCleanup(_teardown_unit_harness, tmp, hooks, ctx)
        orch = session_hooks.orchestrator_of(hooks)
        svc = session_hooks.service_of(hooks)
        self.assertIsNotNone(svc)
        bridge = svc._bridge
        self.assertIsNotNone(bridge)

        root = control.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": "root"})
        root_id = root["run"]["run_id"]

        # 1. Early result arrives BEFORE _call_run_start registers _managed_runs: subagent completes cleanly.
        sp_fast = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "recursion_loop", "role": "fast", "prompt": "instant",
        })
        self.assertEqual(sp_fast["code"], "ok", sp_fast)
        self.assertEqual(sp_fast["status"], "completed")
        aw_fast = orch.await_subagent({"subagent_id": sp_fast["subagent_id"], "timeout_ms": 0})
        self.assertEqual(aw_fast["result"]["detail"], "early-fast")
        self.assertEqual(bridge._early_results, {})

        # 2. A subagent marked stopping/stopped is NOT overwritten to completed by on_run_result.
        starter._early.clear()
        sp_stop = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "recursion_loop", "role": "cancellable", "prompt": "hold",
        })
        self.assertEqual(sp_stop["code"], "ok", sp_stop)
        orch.store.mark_subagent_stopping(sp_stop["subagent_id"])
        starter.emit_result(sp_stop["child_run_id"], {"status": "ok", "code": "completed", "detail": "late"})
        sub_after = orch.store.get_subagent(sp_stop["subagent_id"])
        self.assertIsNotNone(sub_after)
        self.assertEqual(sub_after.status, "stopping")

        # 3. on_run_result wakes a blocked await_subagent immediately (well under polling interval).
        sp_wait = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "recursion_loop", "role": "waiter", "prompt": "wake-me",
        })
        self.assertEqual(sp_wait["code"], "ok", sp_wait)
        wait_rid = sp_wait["child_run_id"]

        def _finish_soon() -> None:
            time.sleep(0.02)
            starter.emit_result(wait_rid, {"status": "ok", "code": "completed", "detail": "woke-fast"})

        t0 = time.monotonic()
        th = threading.Thread(target=_finish_soon, daemon=True)
        th.start()
        aw_wait = orch.await_subagent({"subagent_id": sp_wait["subagent_id"], "timeout_ms": 2000})
        elapsed = time.monotonic() - t0
        th.join(timeout=5.0)
        self.assertEqual((aw_wait["code"], aw_wait["status"]), ("ok", "completed"))
        self.assertEqual(aw_wait["result"]["detail"], "woke-fast")
        self.assertLess(elapsed, 0.25)

        # 4. Terminal parent still blocks subsequent spawns.
        starter.emit_result(root_id, {"status": "ok", "code": "completed", "detail": "root-done"})
        blocked = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "codex", "role": "blocked", "prompt": "after-root",
        })
        self.assertEqual((blocked["code"], blocked["detail"]), ("conflict", "thread_stopped"))

        # 5. detach() removes the result observer and clears _early_results.
        self.assertIn(bridge.on_run_result, starter._observers)
        bridge.detach()
        self.assertNotIn(bridge.on_run_result, starter._observers)
        self.assertEqual(bridge._early_results, {})

    def test_event_driven_completion_bounds_large_results_and_defers_undrained_workers(self) -> None:
        """Oversized (>1 MiB) results stay framed within RESULT_STATUS_BYTES; undrained workers stay running."""
        from recursion_core.control_transport.framing import MAX_FRAME_BYTES, encode_frame
        from recursion_core.daemon.control_adapter import RESULT_STATUS_BYTES

        tmp, _state_dir, hooks, control, starter, ctx = _build_observed_unit_harness(
            early_complete_engines={"recursion_loop"},
        )
        self.addCleanup(_teardown_unit_harness, tmp, hooks, ctx)
        orch = session_hooks.orchestrator_of(hooks)

        root = control.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": "root"})
        root_id = root["run"]["run_id"]

        # 1. Early oversized (>1.1 MiB) result is normalized & bounded before caching/returning.
        sp_early_big = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "recursion_loop", "role": "big-early", "prompt": "early-oversized",
        })
        self.assertEqual((sp_early_big["code"], sp_early_big["status"]), ("ok", "completed"))
        aw_early_big = orch.await_subagent({"subagent_id": sp_early_big["subagent_id"], "timeout_ms": 0})
        self.assertEqual(aw_early_big["code"], "ok")
        self.assertLessEqual(len(aw_early_big["result"]["text"]), RESULT_STATUS_BYTES)
        encode_frame({"ok": True, "result": aw_early_big}, max_bytes=MAX_FRAME_BYTES)

        # 2. Early result while in-process tool workers remain live (daemon row still running) defers completion.
        sp_early_live = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "recursion_loop", "role": "undrained-early", "prompt": "early-undrained",
        })
        self.assertEqual((sp_early_live["code"], sp_early_live["status"]), ("ok", "running"))
        active_ids = [s.subagent_id for s in orch.store.descendant_subagents(root_id, active_only=True)]
        self.assertIn(sp_early_live["subagent_id"], active_ids)

        # 3. Ordinary on_run_result with >1.1 MiB text + non-finite float stays bounded & frameable.
        starter._early.clear()
        sp_big = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "recursion_loop", "role": "big-normal", "prompt": "normal",
        })
        self.assertEqual(sp_big["code"], "ok", sp_big)
        big_payload = route_contract.result(sp_big["child_run_id"], None, text="Y" * 1_100_000, events=[])
        big_payload["extra"] = float("nan")
        starter.emit_result(sp_big["child_run_id"], big_payload, terminal=True)
        aw_big = orch.await_subagent({"subagent_id": sp_big["subagent_id"], "timeout_ms": 0})
        self.assertEqual((aw_big["code"], aw_big["status"]), ("ok", "completed"))
        self.assertGreater(len(aw_big["result"]["text"]), 0)
        self.assertLessEqual(len(aw_big["result"]["text"]), RESULT_STATUS_BYTES)
        encode_frame({"ok": True, "result": aw_big}, max_bytes=MAX_FRAME_BYTES)

        # 4. Ordinary on_run_result while worker is still undrained (daemon row running) stays active
        # so cascading session Stop still reaches it and swarm cap still counts it.
        sp_live = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "recursion_loop", "role": "undrained-normal", "prompt": "hung-tool",
        })
        self.assertEqual(sp_live["code"], "ok", sp_live)
        starter.emit_result(
            sp_live["child_run_id"],
            {"status": "error", "code": "timeout", "detail": "tool_timeout"},
            terminal=False,
        )
        live_rec = orch.store.get_subagent(sp_live["subagent_id"])
        self.assertIsNotNone(live_rec)
        self.assertEqual(live_rec.status, "running")
        active_ids2 = [s.subagent_id for s in orch.store.descendant_subagents(root_id, active_only=True)]
        self.assertIn(sp_live["subagent_id"], active_ids2)
        # 4b. Verify an undrained subagent transitions cleanly to completed once its worker drains.
        sp_drain = orch.spawn_subagent({
            "parent_run_id": root_id, "thread_id": root_id,
            "target_engine": "recursion_loop", "role": "drains-later", "prompt": "slow-tool",
        })
        self.assertEqual(sp_drain["code"], "ok", sp_drain)
        starter.emit_result(
            sp_drain["child_run_id"],
            route_contract.result(sp_drain["child_run_id"], None, text="drained-ok", events=[]),
            terminal=False,
        )
        self.assertEqual(orch.store.get_subagent(sp_drain["subagent_id"]).status, "running")
        starter._active.discard(sp_drain["child_run_id"])
        starter._daemon.registry.set_row(sp_drain["child_run_id"], "terminated", "exit 0")
        aw_drain = orch.await_subagent({"subagent_id": sp_drain["subagent_id"], "timeout_ms": 0})
        self.assertEqual((aw_drain["code"], aw_drain["status"]), ("ok", "completed"))
        self.assertEqual(aw_drain["result"]["text"], "drained-ok")

        stopped = orch.stop_thread(root_id)
        self.assertEqual(stopped["code"], "stopped", stopped)
        self.assertIn(sp_live["subagent_id"], stopped["stopped_subagents"])
        self.assertIn(sp_early_live["subagent_id"], stopped["stopped_subagents"])


@unittest.skipIf(_SQLITE_REFUSAL is not None, _SQLITE_REFUSAL or "sqlite wal refusal")
class TestGV15aRealSpawnedCliO2HandoffLatency(unittest.TestCase):
    """End-to-end O2 latency proof from a real spawned CLI over restricted engine-MCP."""

    def test_real_spawned_cli_daemon_issued_grant_o2_handoff_p95_and_p99_under_25ms(self) -> None:
        """Real spawned grok CLI using ONLY daemon-issued RECURSION_MCP_LINEAGE_FILE hits <=25ms p95 & p99."""
        canned = _sse_http_response([
            {"choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": None}]},
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
        ])
        srv = _KeepAliveSseServer(lambda _req, _idx: canned)
        tmp = Path(_short_tempdir("gv15a_o2-"))
        report = tmp / "o2_report.json"

        worker_code = f"""
import json, os, pathlib, subprocess, sys, time, tomllib
sys.path.insert(0, {_CORE_ROOT!r})
from recursion_core.control.mcp.client import McpClient

req = json.loads(sys.stdin.readline())
rid = req["request_id"]
grok_home = pathlib.Path(os.environ["GROK_HOME"])
cfg_text = (grok_home / "config.toml").read_text(encoding="ascii")
cfg = tomllib.loads(cfg_text)
mcp_srv = cfg["mcp_servers"]["recursion"]
lineage_path = mcp_srv.get("env", {{}}).get("RECURSION_MCP_LINEAGE_FILE", "")
grant_secret = pathlib.Path(lineage_path).read_text(encoding="utf-8").strip() if lineage_path else ""
leaked = bool(grant_secret) and (
    grant_secret in cfg_text
    or any(grant_secret in str(a) for a in mcp_srv.get("args", []))
    or any(grant_secret in str(v) for v in os.environ.values())
)

child_env = dict(os.environ)
child_env.update(mcp_srv.get("env", {{}}))
child_env["PYTHONPATH"] = os.pathsep.join(
    p for p in ({_CORE_ROOT!r}, child_env.get("PYTHONPATH", "")) if p
)
proc = subprocess.Popen(
    [mcp_srv["command"], *mcp_srv["args"]],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env,
)
client = McpClient(proc.stdout, proc.stdin)
client.open(deadline_s=8.0)
samples = []
pinned_ok = True
all_ok = True
for idx in range(105):
    t0 = time.perf_counter()
    sp = client.call_tool("spawn_subagent", {{
        "parent_run_id": "forged-caller-id",
        "thread_id": rid,
        "target_engine": "recursion_loop",
        "role": "worker",
        "prompt": f"o2-{{idx}}",
    }})
    sc = sp.get("structuredContent", {{}})
    if sc.get("code") != "ok" or sc.get("parent_run_id") != rid:
        all_ok = False
        if sc.get("parent_run_id") != rid:
            pinned_ok = False
    sid = sc.get("subagent_id", "")
    sd = client.call_tool("send_thread_message", {{
        "thread_id": rid,
        "from_agent_id": rid,
        "to_agent_id": sid,
        "body": f"handoff-{{idx}}",
    }})
    t1 = time.perf_counter()
    if sd.get("structuredContent", {{}}).get("code") != "ok":
        all_ok = False
    samples.append(round((t1 - t0) * 1000.0, 3))
client.close()
proc.wait(timeout=5)
pathlib.Path({str(report)!r}).write_text(
    json.dumps({{
        "run_id": rid,
        "lineage_file_present": bool(lineage_path),
        "grant_leaked": leaked,
        "pinned_ok": pinned_ok,
        "all_ok": all_ok,
        "samples_ms": samples,
    }}),
    encoding="utf-8",
)
sys.stdout.write(json.dumps({{"type": "result", "text": "gv15a-ok"}}) + "\\n")
sys.stdout.flush()
"""
        try:
            gk = _make_wrapper(tmp / "bin", "gk_o2_rex", worker_code)
            rtoml = tmp / "cfg" / "routes.toml"
            _owner_only_write(
                rtoml,
                f'[routes.grok]\ndeadline_s = 30.0\nbinary = {json.dumps(str(gk))}\nmodel = "grok-4"\n'
                'inject_mcp = true\n[routes.grok.connection]\nkind = "subscription"\nid = "sub-o2"\n',
            )
            env = _clean_env(
                RECURSION_LOOP_ENDPOINT=srv.endpoint,
                RECURSION_LOOP_LOCAL_ENGINE="vllm",
                RECURSION_LOOP_MODEL="local-vllm",
            )
            with compose_local_runtime(tmp / "state", tmp / "runtime", routes_config=rtoml, environ=env) as rt:
                with rt.checked_api() as api:
                    started = api.call("run.start", {"tenant": "t1", "engine": "grok", "prompt": "measure-o2"})
                    self.assertEqual(started["code"], "started", started)
                    parent_id = started["run"]["run_id"]
                    res = _wait_result_file(rt.state_dir, parent_id, timeout_s=25.0)
                    self.assertEqual(res.get("text"), "gv15a-ok", res)
                    _wait_runs_settled(rt, parent_id)

            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertTrue(data["lineage_file_present"], data)
            self.assertFalse(data["grant_leaked"], data)
            self.assertTrue(data["pinned_ok"], data)
            self.assertTrue(data["all_ok"], data)

            measured = [float(x) for x in data["samples_ms"][5:]]
            self.assertEqual(len(measured), 100)
            p50 = _percentile(measured, 50.0)
            p95 = _percentile(measured, 95.0)
            p99 = _percentile(measured, 99.0)
            print(json.dumps({
                "probe": "gv15a_real_spawned_cli_o2_handoff",
                "samples": len(measured),
                "p50_ms": round(p50, 3),
                "p95_ms": round(p95, 3),
                "p99_ms": round(p99, 3),
                "sqlite_version": sqlite3.sqlite_version,
                "sqlite_stubbed": False,
            }, sort_keys=True))
            self.assertLessEqual(
                p95, 25.0, f"real spawned-CLI O2 handoff p95={p95:.2f}ms (p50={p50:.2f}, p99={p99:.2f})",
            )
            self.assertLessEqual(
                p99, 25.0, f"real spawned-CLI O2 handoff p99={p99:.2f}ms (p50={p50:.2f}, p95={p95:.2f})",
            )
        finally:
            srv.close()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
