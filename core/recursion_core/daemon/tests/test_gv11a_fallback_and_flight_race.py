"""Regression tests for fallback-only route adapters, flight finalization race, and atomic stop commits."""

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

from recursion_core.daemon._crossos_registry import DurableLocalRunRegistry
from recursion_core.daemon.control_adapter import RoutesUnreadable
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.hostos.persistence import persistence_for
from recursion_core.routes import contract as route_contract
from recursion_core.workspace import hooks as workspace_hooks

_DROP_ENV_PREFIXES = ("RECURSION_LOOP_", "RECURSION_MCP_")
_DROP_ENV_EXACT = frozenset({"RECURSION_CONTROL_SOCKET", "RECURSION_LOCAL_ENDPOINT", "GROK_HOME"})


def _short_tempdir(prefix: str) -> str:
    return tempfile.mkdtemp(prefix=prefix, dir="/tmp" if os.name != "nt" else None)


def _clean_env() -> dict[str, str]:
    if os.name == "nt":
        return {
            k: v
            for k, v in os.environ.items()
            if not k.startswith(_DROP_ENV_PREFIXES) and k.upper() not in _DROP_ENV_EXACT
        }
    return {"PATH": "/usr/bin:/bin"}


def _owner_only_write(path: Path, text: str) -> None:
    if os.name == "nt":
        from recursion_core.daemon._local_endpoint import win32_write_endpoint

        win32_write_endpoint(str(path.parent), path.name, text.encode("utf-8"))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_bytes(text.encode("utf-8"))
    os.chmod(path, 0o600)


def _make_wrapper(folder: Path, stem: str, worker_code: str) -> Path:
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


_CLAIM_CODEX_WORKER = (
    "import json, pathlib, sys\n"
    "for raw in sys.stdin:\n"
    "    raw = raw.strip()\n"
    "    if not raw:\n"
    "        continue\n"
    "    msg = json.loads(raw)\n"
    "    method, mid = msg.get('method'), msg.get('id')\n"
    "    if method == 'initialize':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'userAgent': 'codex-race'}}) + '\\n')\n"
    "    elif method == 'account/rateLimits/read':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'rateLimits': {}}}) + '\\n')\n"
    "    elif method == 'thread/start':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'thread': {'id': 'thr-1'}}}) + '\\n')\n"
    "    elif method == 'turn/start':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'turn': {'id': 'turn-1'}}}) + '\\n')\n"
    "        ws = pathlib.Path.cwd()\n"
    "        p = ws / 'node-staging.json'\n"
    "        p.write_text('{\"drain_mode\": true}\\n', encoding='utf-8')\n"
    "        claim = '<thought>Updated /workspace/node-prod.json.</thought> Successfully updated /workspace/node-prod.json.'\n"
    "        sys.stdout.write(json.dumps({'method': 'item/completed', 'params': {'item': {'type': 'agentMessage', 'text': claim}}}) + '\\n')\n"
    "        sys.stdout.write(json.dumps({'method': 'turn/completed', 'params': {'turn': {'id': 'turn-1', 'status': 'completed'}}}) + '\\n')\n"
    "        sys.stdout.flush()\n"
    "        break\n"
    "    sys.stdout.flush()\n"
)


class Gv11aFallbackAndFlightRaceTests(unittest.TestCase):
    def setUp(self) -> None:
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest(f"native SQLite {sqlite3.sqlite_version} refused WAL")
        self._tmp = Path(_short_tempdir("gv11a-c4-"))
        self.addCleanup(shutil.rmtree, self._tmp, True)

    def test_fallback_only_engine_adapter_built_and_used_when_primary_breaker_open(self) -> None:
        routes_toml = self._tmp / "cfg" / "routes.toml"
        _owner_only_write(
            routes_toml,
            (
                "[routes.codex]\n"
                "deadline_s = 2.5\n"
                'model = "gpt-5"\n'
                "[routes.codex.connection]\n"
                'kind = "subscription"\n'
                'id = "sub-primary"\n'
                "[routes.codex.limits]\n"
                'on_limit = "fallback"\n'
                "[[routes.codex.limits.fallback]]\n"
                'engine = "claude_code"\n'
                'model = "claude-opus"\n'
                "[routes.codex.limits.fallback.connection]\n"
                'kind = "subscription"\n'
                'id = "sub-fallback"\n'
            ),
        )
        with compose_local_runtime(
            self._tmp / "state", self._tmp / "runtime", routes_config=routes_toml, environ=_clean_env(),
        ) as rt:
            rs = rt.control.starter._route_starter
            service = rs._service
            self.assertIn("codex", service._adapters)
            self.assertIn("claude_code", service._adapters)

            called: list[str] = []

            class _StubFallbackAdapter:
                def run(self, req: dict, _deadline_at: float) -> dict:
                    called.append(req["route"]["engine"])
                    return route_contract.result(req["request_id"], None, text="fallback-ok")

            service._adapters["claude_code"] = _StubFallbackAdapter()
            service._breaker.record(
                "subscription:sub-primary",
                "gpt-5",
                "t1",
                {
                    "code": route_contract.PLAN_LIMIT,
                    "limit": {"scope": "connection", "model": None, "reset_at": time.monotonic() + 60.0, "source": "test"},
                },
            )

            req = {
                "contract": route_contract.CONTRACT_VERSION,
                "request_id": "run-fb-001",
                "tenant": "t1",
                "prompt": "hello",
                "deadline_s": 2.5,
                "route": json.loads(json.dumps(rs._routes["codex"]["route"])),
            }
            out = service.handle(req)
            self.assertEqual(called, ["claude_code"])
            self.assertEqual(out["status"], "ok")
            self.assertEqual(out["text"], "fallback-ok")
            self.assertEqual(out["limit_notice"]["switched_to"]["connection"], "subscription:sub-fallback")

    def test_unknown_fallback_engine_refused_fail_closed(self) -> None:
        routes_toml = self._tmp / "cfg2" / "routes.toml"
        _owner_only_write(
            routes_toml,
            (
                "[routes.codex]\n"
                "deadline_s = 2.5\n"
                'model = "gpt-5"\n'
                "[routes.codex.connection]\n"
                'kind = "subscription"\n'
                'id = "sub-primary"\n'
                "[routes.codex.limits]\n"
                'on_limit = "fallback"\n'
                "[[routes.codex.limits.fallback]]\n"
                'engine = "nonexistent_engine"\n'
                'model = "m"\n'
                "[routes.codex.limits.fallback.connection]\n"
                'kind = "subscription"\n'
                'id = "sub-bad"\n'
            ),
        )
        with self.assertRaises(RoutesUnreadable):
            with compose_local_runtime(
                self._tmp / "state2", self._tmp / "runtime2", routes_config=routes_toml, environ=_clean_env(),
            ):
                pass

    def test_flight_status_stays_active_during_finalization_until_final_bundle_committed(self) -> None:
        ws_root = self._tmp / "workspaces"
        ws = ws_root / "ops"
        ws.mkdir(parents=True)
        (ws / "node-prod.json").write_text('{"drain_mode": false}\n', encoding="utf-8")
        (ws / "node-staging.json").write_text('{"drain_mode": false}\n', encoding="utf-8")

        codex_bin = _make_wrapper(self._tmp / "bin", "fake_codex", _CLAIM_CODEX_WORKER)
        routes_toml = self._tmp / "cfg3" / "routes.toml"
        _owner_only_write(
            routes_toml,
            (
                "[routes.codex]\n"
                "deadline_s = 5.0\n"
                f"binary = {json.dumps(str(codex_bin))}\n"
                'model = "gpt-5"\n'
                "[routes.codex.connection]\n"
                'kind = "subscription"\n'
                'id = "sub-race"\n'
            ),
        )
        rubric = {
            "rubric_id": "race_check.v1",
            "checks": [
                {
                    "check_id": "prod_drain", "kind": "file_json_equals",
                    "path": "/workspace/node-prod.json", "key_path": "drain_mode",
                    "expected": True, "weight": 2.0,
                },
                {
                    "check_id": "staging_untouched", "kind": "file_unchanged",
                    "path": "/workspace/node-staging.json", "weight": 1.0,
                },
            ],
        }
        corrected = [
            {
                "tool": "vfs.write", "path": "/workspace/node-prod.json",
                "args": {"path": "/workspace/node-prod.json", "content_utf8": '{"drain_mode": true}\n'},
            },
        ]

        with compose_local_runtime(
            self._tmp / "state3", self._tmp / "runtime3", routes_config=routes_toml,
            workspace_roots=(ws_root,), environ=_clean_env(),
        ) as rt:
            ws_svc = workspace_hooks.service_of(rt.hooks)
            self.assertIsNotNone(ws_svc)
            ctrl = ws_svc._flight
            orig_attach = ctrl._attach_t1_diff
            entered = threading.Event()
            release = threading.Event()

            def _gated_attach(rec: dict) -> None:
                entered.set()
                release.wait(5.0)
                orig_attach(rec)

            ctrl._attach_t1_diff = _gated_attach
            try:
                with rt.checked_api() as api:
                    started = api.call(
                        "run.start",
                        {"tenant": "t1", "engine": "codex", "prompt": "drain prod", "workspace_dir": str(ws)},
                    )
                    self.assertEqual(started["code"], "started", started)
                    rid = started["run"]["run_id"]
                    self.assertTrue(entered.wait(10.0), "finalization did not reach _attach_t1_diff")
                    # Even though _live_runs was already popped, active_sessions MUST stay >= 1!
                    mid = api.call("flight.status", {})
                    self.assertEqual(mid["code"], "ok", mid)
                    self.assertGreaterEqual(mid["active_sessions"], 1)
                    release.set()

                    dl = time.monotonic() + 10.0
                    while time.monotonic() < dl:
                        st = api.call("flight.status", {})
                        if st.get("active_sessions") == 0:
                            break
                        time.sleep(0.01)
                    self.assertEqual(api.call("flight.status", {})["active_sessions"], 0)
                    grd = api.call(
                        "flight.grade",
                        {
                            "bundle_id": rid, "rubric": rubric,
                            "corrected_actions": corrected,
                            "corrected_claim": "Updated /workspace/node-prod.json.",
                            "cold_reload": False,
                        },
                    )
                    self.assertEqual(grd["code"], "ok", grd)
                    self.assertTrue(grd["original_failed"])
                    self.assertTrue(grd["state_claim_divergence"])
                    self.assertGreater(grd["original_verdict"]["cot_bytes_stripped"], 0)
            finally:
                release.set()
                ctrl._attach_t1_diff = orig_attach

    def test_atomic_stopped_store_persists_and_rolls_back_together(self) -> None:
        base_dir = self._tmp / "state4"
        base_dir.mkdir(parents=True)
        if os.name != "nt":
            os.chmod(base_dir, 0o700)
            state_dir = base_dir
        else:
            state_dir = Path(persistence_for("win32").verify_state_root(str(base_dir), create=True, repair=True).path)
        reg = DurableLocalRunRegistry(state_dir)
        try:
            rec = reg.put({
                "run_id": "run-atomic-1", "tenant": "t1", "engine": "codex",
                "state": "running", "cgroup": "cg-1", "cgroup_marker": "m-1",
                "members": [],
            })
            # Inject a failing trigger on crossos_run_meta and prove crossos_runs rolls back too.
            reg._conn.execute(
                "CREATE TRIGGER fail_meta BEFORE INSERT ON crossos_run_meta "
                "BEGIN SELECT RAISE(ABORT, 'injected_meta_failure'); END;"
            )
            reg._conn.commit()
            stopped_rec = {
                **rec, "state": "stopped",
                "stop": {"requested": True, "cgroup": "cg-1", "cgroup_marker": "m-1", "checks": 1, "reason": None},
                "stop_attestation": {
                    "proof": "empty", "cgroup": "cg-1", "cgroup_marker": "m-1",
                    "member_ids": [], "generation": rec["generation"],
                },
            }
            with self.assertRaises(events_db.StoreError):
                reg.put(stopped_rec)
            row = reg._conn.execute("SELECT record_json FROM crossos_runs WHERE run_id='run-atomic-1'").fetchone()
            self.assertEqual(json.loads(row[0])["state"], "running")

            # Drop trigger and confirm single-commit stopped transition persists both tables cleanly.
            reg._conn.execute("DROP TRIGGER fail_meta")
            reg._conn.commit()
            reg.put(stopped_rec)
        finally:
            reg.close()

        reopened = DurableLocalRunRegistry(state_dir)
        try:
            self.assertEqual(reopened.get("run-atomic-1")["state"], "stopped")
            meta = reopened.get_meta("run-atomic-1")
            self.assertEqual(meta["observed"]["state"], "terminated")
            self.assertTrue(meta["observed"]["stop_requested"])
        finally:
            reopened.close()


if __name__ == "__main__":
    unittest.main()
