"""Security, ring-cap, RAM-cache, redaction, and regression tests for live flight control.

Complements ``test_flight_live_control_wiring.py`` using the same real composed
``DaemonControl`` + ``WorkspaceFlightService`` harness.
"""

from __future__ import annotations

import gc
import json
import os
import pathlib
import tempfile
import threading
import time
import unittest
import weakref
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.daemon.control_adapter import RELAYED_PEER
from recursion_core.events import db as events_db
from recursion_core.events import turnlog
from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.workspace import _flight_control as flight_control
from recursion_core.workspace import _flight_schema as flight_schema
from recursion_core.workspace import hooks as workspace_hooks
from recursion_core.workspace.tests.test_flight_live_control_wiring import (
    _make_composed_daemon,
    _shutdown_harness,
)

_HAS_TURNLOG_LOCK = turnlog.fcntl is not None or turnlog.msvcrt is not None


class FlightControlSecurityAndRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        sqlite_wal_stub.setUpModule()

    def test_fail_closed_security_traversal_tamper_unknown_and_authorization(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        # 1. Path traversal / malformed bundle_id rejected everywhere.
        for bad_id in ("../escape", "a/b", "a\\b", "foo..bar", "x\x00y", "", ".hidden", 123):
            for method in ("flight.record", "flight.replay", "flight.grade"):
                ans = control.call(method, {"bundle_id": bad_id})
                self.assertEqual(ans["code"], "request_invalid", (method, bad_id, ans))
            ans_list = control.call("flight.list", {"after": bad_id})
            self.assertEqual(ans_list["code"], "request_invalid", (bad_id, ans_list))

        # 2. Workspace escape and protected state_dir capture rejected fail-closed.
        for protected_ws in (str(state_dir), str(state_dir / "flight")):
            ans = control.call("flight.record", {"bundle_id": "esc-prot", "workspace_dir": protected_ws})
            self.assertEqual(ans["code"], "scope_refused", (protected_ws, ans))
        with tempfile.TemporaryDirectory(prefix="flight-outside-") as outside_tmp:
            outside_path = pathlib.Path(outside_tmp)
            (outside_path / "secret.txt").write_text("do-not-read\n", encoding="utf-8")
            for bad_ws in (str(outside_path), str(state_dir / ".." / outside_path.name), "../outside"):
                ans = control.call("flight.record", {"bundle_id": "esc-1", "workspace_dir": bad_ws})
                self.assertEqual(ans["code"], "scope_refused", (bad_ws, ans))
            link_inside = state_dir / "sym_escape"
            symlink_created = False
            try:
                os.symlink(outside_path, link_inside, target_is_directory=True)
                symlink_created = True
            except (OSError, NotImplementedError):
                symlink_created = False
            if symlink_created:
                ans = control.call("flight.record", {"bundle_id": "esc-sym", "workspace_dir": str(link_inside)})
                self.assertEqual(ans["code"], "scope_refused", ans)

        # 3. Unknown bundle_id rejected cleanly.
        self.assertEqual(control.call("flight.replay", {"bundle_id": "no-such-bundle"})["code"], "bundle_unknown")
        self.assertEqual(control.call("flight.grade", {"bundle_id": "no-such-bundle"})["code"], "bundle_unknown")
        self.assertEqual(
            control.call("flight.record", {"mode": "query", "run_id": "no-such-bundle"})["code"],
            "bundle_unknown",
        )

        # 4. Invalid params rejected fail-closed.
        self.assertEqual(control.call("flight.status", {"extra": 1})["code"], "request_invalid")
        self.assertEqual(control.call("flight.status", ["not-a-dict"])["code"], "request_invalid")
        self.assertEqual(control.call("flight.list", {"limit": True})["code"], "request_invalid")
        self.assertEqual(control.call("flight.list", {"limit": 0})["code"], "request_invalid")
        self.assertEqual(control.call("flight.list", {"limit": 9999})["code"], "request_invalid")
        self.assertEqual(control.call("flight.list", {"outcome": "bogus"})["code"], "request_invalid")
        self.assertEqual(
            control.call("flight.record", {"bundle_id": "bad-rub", "rubric": {"checks": [{"check_id": "c1", "kind": "unknown"}]}})["code"],
            "request_invalid",
        )
        self.assertEqual(
            control.call(
                "flight.record",
                {"bundle_id": "bad-w", "rubric": {"checks": [{"check_id": "c1", "kind": "all_tool_exits_ok", "weight": float("nan")}]}},
            )["code"],
            "request_invalid",
        )
        self.assertEqual(
            control.call("flight.record", {"bundle_id": "bad-vfs", "base_files": {"/../etc/passwd": "x"}})["code"],
            "request_invalid",
        )
        self.assertEqual(
            control.call("flight.record", {"bundle_id": "both-src", "workspace_dir": str(state_dir), "base_files": {"/a": "1"}})["code"],
            "request_invalid",
        )

        # 5. Tampered bundle JSON on disk fails closed with bundle_corrupt across all envelope fields.
        ok = control.call(
            "flight.record",
            {
                "bundle_id": "tamper-target",
                "base_files": {"/a.txt": "original\n"},
                "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                "cot_trace": "original cot",
                "rubric": {
                    "rubric_id": "tamper.v1",
                    "checks": [{"check_id": "c1", "kind": "all_tool_exits_ok", "weight": 1.0}],
                },
            },
        )
        self.assertEqual(ok["code"], "ok")
        bundle_path = state_dir / "flight" / "bundles" / "tamper-target.json"
        original_raw = bundle_path.read_text(encoding="ascii")

        def _check_tamper(mutate) -> None:
            doc = json.loads(original_raw)
            mutate(doc)
            bundle_path.write_text(json.dumps(doc, sort_keys=True), encoding="ascii")
            self.assertEqual(
                control.call("flight.replay", {"bundle_id": "tamper-target", "cold_reload": True})["code"],
                "bundle_corrupt",
            )
            self.assertEqual(
                control.call("flight.grade", {"bundle_id": "tamper-target", "cold_reload": True})["code"],
                "bundle_corrupt",
            )
            listed_after = control.call("flight.list", {})
            self.assertEqual(listed_after["code"], "ok")
            self.assertNotIn("tamper-target", [row["bundle_id"] for row in listed_after["bundles"]])

        _check_tamper(lambda d: d["bundle"]["boundary"].__setitem__("boundary_pre_hash", "0" * 64))
        _check_tamper(lambda d: d["bundle"].__setitem__("outcome", "fail"))
        _check_tamper(lambda d: d.__setitem__("cot_trace", "tampered cot"))
        _check_tamper(lambda d: d["rubric"].__setitem__("rubric_id", "swapped.v1"))
        _check_tamper(lambda d: d["bundle"]["steps"][0].pop("output_digest", None))
        bundle_path.write_text(original_raw, encoding="ascii")

        # 6. Authorization: relayed peer and in-run-unit principal refused.
        relayed = control._answer("flight.status", {}, 0, RELAYED_PEER)
        self.assertEqual(relayed, {"code": "scope_refused", "detail": "relayed"})
        in_unit = control._answer("flight.status", {}, 0, control_hooks.Principal("owner", "local", in_run_unit=True))
        self.assertEqual(in_unit["code"], "scope_refused")

        # 7. Unstarted service answers service_starting; closing/stopped service answers daemon_closing.
        tmpdir_u, _st_u, hooks_u, control_u, _r_u, _s_u, ctx_u, store_u = _make_composed_daemon(start_services=False)
        self.addCleanup(_shutdown_harness, tmpdir_u, hooks_u, ctx_u, store_u)
        self.assertEqual(control_u.call("flight.status", {}), {"code": "unavailable", "detail": "service_starting"})
        hooks_u.begin_close()
        self.assertEqual(control_u.call("flight.status", {}), {"code": "unavailable", "detail": "daemon_closing"})
        hooks.stop_services(context)
        self.assertEqual(control.call("flight.status", {}), {"code": "unavailable", "detail": "daemon_closing"})

    def test_ssd_ring_cap_enforcement_eviction_and_oversized_refusal(self) -> None:
        with self.assertRaises(ValueError):
            workspace_hooks.WorkspaceFlightService(flight_budget_bytes=workspace_hooks.MAX_FLIGHT_BUDGET_BYTES + 1)
        with self.assertRaises(ValueError):
            workspace_hooks.WorkspaceFlightService(flight_budget_bytes=512)
        with self.assertRaises(ValueError):
            workspace_hooks.WorkspaceFlightService(flight_budget_bytes=True)  # type: ignore[arg-type]

        budget = 6500
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon(
            flight_budget_bytes=budget,
        )
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        for idx in range(1, 7):
            ans = control.call(
                "flight.record",
                {
                    "bundle_id": f"ring-{idx:03d}",
                    "base_files": {"/data.txt": f"payload-{idx}-" + ("x" * 180) + "\n"},
                    "steps": [{"tool": "vfs.cat", "path": "/data.txt"}],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)
            st = control.call("flight.status", {})
            self.assertLessEqual(st["used_bytes"], budget)

        st_final = control.call("flight.status", {})
        self.assertEqual(st_final["budget_bytes"], budget)
        self.assertLessEqual(st_final["used_bytes"], budget)
        self.assertGreaterEqual(st_final["evicted_count"], 1)

        listed = control.call("flight.list", {})
        kept_ids = [row["bundle_id"] for row in listed["bundles"]]
        self.assertNotIn("ring-001", kept_ids)
        self.assertIn("ring-006", kept_ids)
        self.assertFalse((state_dir / "flight" / "bundles" / "ring-001.json").exists())

        # Newest retained bundle replays cleanly with 0.0 drift.
        rep = control.call("flight.replay", {"bundle_id": "ring-006", "cold_reload": True})
        self.assertEqual(rep["code"], "ok")
        self.assertEqual(rep["drift"], 0.0)

        # Single bundle larger than entire budget is refused fail-closed.
        oversized = control.call(
            "flight.record",
            {
                "bundle_id": "ring-too-big",
                "base_files": {"/big.txt": "Z" * (budget + 1024)},
                "steps": [{"tool": "vfs.cat", "path": "/big.txt"}],
            },
        )
        self.assertEqual(oversized["code"], "budget_exceeded")
        self.assertLessEqual(control.call("flight.status", {})["used_bytes"], budget)

    def test_p1_2_non_evictable_preserves_existing_bundles_and_tbw1_rotates_under_cap(self) -> None:
        # Part A: non-evictable overhead refuses new write BEFORE evicting existing bundles.
        budget = 6500
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon(
            flight_budget_bytes=budget,
        )
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        first = control.call(
            "flight.record",
            {
                "bundle_id": "keep-existing-001",
                "base_files": {"/k.txt": "important\n"},
                "steps": [{"tool": "vfs.cat", "path": "/k.txt"}],
            },
        )
        self.assertEqual(first["code"], "ok", first)
        # Occupy almost the entire ring with a non-evictable file in flight/.
        (state_dir / "flight" / "non_evictable.bin").write_bytes(b"X" * 5800)
        denied = control.call(
            "flight.record",
            {
                "bundle_id": "cannot-fit-002",
                "base_files": {"/n.txt": "Y" * 1200},
                "steps": [{"tool": "vfs.cat", "path": "/n.txt"}],
            },
        )
        self.assertEqual(denied["code"], "budget_exceeded", denied)
        # Existing bundle MUST still be intact and replayable!
        self.assertTrue((state_dir / "flight" / "bundles" / "keep-existing-001.json").is_file())
        self.assertEqual(
            control.call("flight.replay", {"bundle_id": "keep-existing-001", "cold_reload": True})["code"],
            "ok",
        )

        # Part B: cumulative TBW1 sub-budget rotates cleanly while preserving daily DWPD spend and bundles.
        import hashlib

        rot_budget = 1_200_000  # tbw1_budget_bytes = 300_000
        tmpdir2, _state_dir2, hooks2, control2, _r2, _s2, ctx2, store2 = _make_composed_daemon(
            flight_budget_bytes=rot_budget,
        )
        self.addCleanup(_shutdown_harness, tmpdir2, hooks2, ctx2, store2)
        prev_dwpd_spent = 0
        for idx in range(6):
            # Incompressible deterministic hex stream (~16 KiB) so zlib cannot collapse TBW1 frames.
            incomp = "".join(hashlib.sha256(f"rot-{idx}-{j}".encode("ascii")).hexdigest() for j in range(256))
            ans = control2.call(
                "flight.record",
                {
                    "bundle_id": f"rot-fail-{idx:02d}",
                    "failed": True,
                    "base_files": {"/blob.txt": incomp + "\n"},
                    "steps": [
                        {"tool": "vfs.cat", "path": "/blob.txt"},
                        {"tool": "diag.log", "output": incomp},
                    ],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)
            if idx == 0:
                self.assertTrue(ans["promoted"], ans)
            st = control2.call("flight.status", {})
            self.assertLessEqual(st["used_bytes"], rot_budget)
            # Daily DWPD spend must be monotonically preserved across rotations (never reset to 0).
            self.assertGreaterEqual(st["recorder_stats"]["ssd_bytes_written_today"], prev_dwpd_spent)
            prev_dwpd_spent = st["recorder_stats"]["ssd_bytes_written_today"]
        st2 = control2.call("flight.status", {})
        if _HAS_TURNLOG_LOCK:
            self.assertEqual(st2["tbw1_backend"], "sqlite_turnlog")
            self.assertGreaterEqual(st2["tbw1_rotations"], 1)
        else:
            self.assertEqual(st2["tbw1_backend"], "memory_only")
            self.assertEqual(st2["tbw1_rotations"], 0)
        self.assertEqual(st2["bundle_count"], 6)
        self.assertLessEqual(st2["used_bytes"], rot_budget)
        self.assertLess(st2["recorder_stats"]["dwpd_used_today"], 0.01)
        hooks2.stop_services(ctx2)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_p2_1_wal_affected_never_writes_tbw1_to_state_dir_root(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        with mock.patch.object(events_db, "sqlite_wal_affected", return_value=True):
            st = control.call("flight.status", {})
            self.assertEqual(st["code"], "ok")
            self.assertEqual(st["tbw1_backend"], "memory_only")
            rec = control.call(
                "flight.record",
                {
                    "bundle_id": "wal-guard-001",
                    "failed": True,
                    "base_files": {"/a.txt": "safe\n"},
                    "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                },
            )
            self.assertEqual(rec["code"], "ok", rec)

        # ZERO .sqlite3 files in state_dir root OR flight/!
        sqlite_files = list(state_dir.rglob("*.sqlite3*"))
        self.assertEqual(sqlite_files, [], f"unexpected sqlite files: {sqlite_files}")
        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_p2_3_malformed_bundle_files_skipped_in_list_and_corrupt_on_replay(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        good = control.call(
            "flight.record",
            {
                "bundle_id": "good-001",
                "base_files": {"/a.txt": "ok\n"},
                "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
            },
        )
        self.assertEqual(good["code"], "ok")
        bdir = state_dir / "flight" / "bundles"
        # Malformed #1: non-list read_set triggers TypeError if unguarded.
        (bdir / "bad-type-001.json").write_text(
            json.dumps({
                "envelope_schema": "causal_flight_stored_bundle.v1",
                "bundle_id": "bad-type-001",
                "bundle": {
                    "schema": "causal_flight_bundle.v1",
                    "outcome": "pass",
                    "boundary": {"read_set": 123, "write_set": []},
                    "steps": [],
                },
            }),
            encoding="ascii",
        )
        # Malformed #2: missing keys.
        (bdir / "bad-missing-002.json").write_text('{"envelope_schema":"causal_flight_stored_bundle.v1"}', encoding="ascii")

        listed = control.call("flight.list", {})
        self.assertEqual(listed["code"], "ok")
        self.assertEqual([b["bundle_id"] for b in listed["bundles"]], ["good-001"])

        for bad_bid in ("bad-type-001", "bad-missing-002"):
            self.assertEqual(control.call("flight.replay", {"bundle_id": bad_bid, "cold_reload": True})["code"], "bundle_corrupt")
            self.assertEqual(control.call("flight.grade", {"bundle_id": bad_bid, "cold_reload": True})["code"], "bundle_corrupt")

    def test_p2_4_eviction_order_preserved_across_service_restart(self) -> None:
        budget = 6500
        with tempfile.TemporaryDirectory(prefix="flight-restart-") as tmp:
            state_dir = pathlib.Path(tmp)
            _t1, _s1, hooks1, control1, _r1, _st1, ctx1, store1 = _make_composed_daemon(
                flight_budget_bytes=budget,
                existing_state_dir=state_dir,
            )
            try:
                for idx in (1, 2, 3):
                    ans = control1.call(
                        "flight.record",
                        {
                            "bundle_id": f"old-{idx:03d}",
                            "base_files": {"/d.txt": f"v{idx}-" + ("x" * 200) + "\n"},
                            "steps": [{"tool": "vfs.cat", "path": "/d.txt"}],
                        },
                    )
                    self.assertEqual(ans["code"], "ok", ans)
            finally:
                _shutdown_harness(None, hooks1, ctx1, store1)

            # Restart a brand-new WorkspaceFlightService over the same state_dir.
            _t2, _s2, hooks2, control2, _r2, _st2, ctx2, store2 = _make_composed_daemon(
                flight_budget_bytes=budget,
                existing_state_dir=state_dir,
            )
            try:
                for idx in (4, 5):
                    ans = control2.call(
                        "flight.record",
                        {
                            "bundle_id": f"new-{idx:03d}",
                            "base_files": {"/d.txt": f"v{idx}-" + ("y" * 200) + "\n"},
                            "steps": [{"tool": "vfs.cat", "path": "/d.txt"}],
                        },
                    )
                    self.assertEqual(ans["code"], "ok", ans)
                kept = [row["bundle_id"] for row in control2.call("flight.list", {})["bundles"]]
                self.assertIn("new-004", kept)
                self.assertIn("new-005", kept)
                self.assertNotIn("old-001", kept)
                # Verify cold reload works across restart with persisted HMAC key.
                self.assertEqual(control2.call("flight.replay", {"bundle_id": "new-005", "cold_reload": True})["drift"], 0.0)
            finally:
                _shutdown_harness(None, hooks2, ctx2, store2)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_p2_5_early_run_result_before_run_start_observer_finalizes_cleanly(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        # Simulate RouteStarter finishing and firing result observer before run.start observer runs.
        starter.emit_result("run-1", {"status": "error", "code": "fast_fail"})
        started = control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": "fast run"})
        self.assertEqual(started["code"], "started")
        self.assertEqual(started["run"]["run_id"], "run-1")

        st = control.call("flight.status", {})
        self.assertEqual(st["active_sessions"], 0)
        listed = control.call("flight.list", {"outcome": "fail"})
        self.assertEqual([row["bundle_id"] for row in listed["bundles"]], ["run-1"])
        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_p2_6_concurrent_stop_during_active_recordings_leaks_zero_turnlog_handles(self) -> None:
        tmpdir, _state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(store.close)
        self.addCleanup(tmpdir.cleanup)

        stop_evt = threading.Event()
        errors: list[BaseException] = []
        err_lock = threading.Lock()

        def hammer(idx: int) -> None:
            try:
                for step in range(8):
                    if stop_evt.is_set():
                        break
                    control.call("run.start", {"tenant": "t1", "engine": "claude_code", "prompt": f"race-{idx}-{step}"})
                    control.call(
                        "flight.record",
                        {
                            "bundle_id": f"race-{idx}-{step}",
                            "failed": True,
                            "base_files": {"/r.txt": f"val-{idx}-{step}\n"},
                            "steps": [{"tool": "vfs.cat", "path": "/r.txt"}],
                        },
                    )
            except BaseException as exc:  # noqa: BLE001
                with err_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=hammer, args=(i,)) for i in range(4)]
        for th in threads:
            th.start()
        time.sleep(0.05)
        stop_evt.set()
        hooks.stop_services(context)
        for th in threads:
            th.join(timeout=30.0)
            self.assertFalse(th.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(turnlog.open_handles(), 0)

    def test_p2_a_windows_aliases_and_extra_root_cannot_escape_into_state_or_flight(self) -> None:
        with tempfile.TemporaryDirectory(prefix="flight-p2a-") as parent_tmp:
            parent_dir = pathlib.Path(parent_tmp)
            state_dir = parent_dir / "state"
            state_dir.mkdir()
            (state_dir / "plugin-security").mkdir()
            (state_dir / "plugin-security" / "ledger.json").write_text('{"secret":1}\n', encoding="ascii")
            (state_dir / "runs").mkdir()
            (state_dir / "sessions").mkdir()
            (state_dir / "workspaces" / "ok-proj").mkdir(parents=True)
            (state_dir / "workspaces" / "ok-proj" / "app.txt").write_text("clean\n", encoding="ascii")
            sibling_repo = parent_dir / "sibling_repo"
            sibling_repo.mkdir()
            (sibling_repo / "main.py").write_text("print(1)\n", encoding="ascii")

            # Deliberately include parent_dir AND state_dir as extra roots to prove post-realpath containment.
            _t, _s, hooks, control, _r, _st, ctx, store = _make_composed_daemon(
                existing_state_dir=state_dir,
                workspace_roots=(parent_dir, state_dir),
            )
            try:
                # Seed flight/ + .flight_hmac.key.
                seed = control.call(
                    "flight.record",
                    {
                        "bundle_id": "p2a-seed",
                        "base_files": {"/a.txt": "1\n"},
                        "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                    },
                )
                self.assertEqual(seed["code"], "ok", seed)
                self.assertTrue((state_dir / "flight" / ".flight_hmac.key").is_file())

                # Every alias, protected state subdir, and ancestor containing state_dir MUST be refused.
                forbidden_paths = [
                    "flight.",
                    "runs.",
                    "plugin-security.",
                    "flight ",
                    "workspaces/ok-proj.",
                    "workspaces/ok-proj:ads",
                    str(state_dir),
                    str(state_dir / "flight"),
                    str(state_dir / "flight."),
                    str(state_dir / "flight" / "bundles"),
                    str(state_dir / "runs"),
                    str(state_dir / "runs."),
                    str(state_dir / "plugin-security"),
                    str(state_dir / "plugin-security."),
                    str(state_dir / "sessions"),
                    str(parent_dir),
                ]
                for bad_ws in forbidden_paths:
                    ans = control.call(
                        "flight.record",
                        {"bundle_id": "p2a-refused", "workspace_dir": bad_ws},
                    )
                    self.assertEqual(ans["code"], "scope_refused", (bad_ws, ans))

                # Direct validator call with 8.3 short-name style resolution check when available.
                ws_ok = control.call(
                    "flight.record",
                    {
                        "bundle_id": "p2a-ws-ok",
                        "workspace_dir": str(state_dir / "workspaces" / "ok-proj"),
                        "steps": [{"tool": "vfs.cat", "path": "/app.txt"}],
                    },
                )
                self.assertEqual(ws_ok["code"], "ok", ws_ok)

                sib_ok = control.call(
                    "flight.record",
                    {
                        "bundle_id": "p2a-sib-ok",
                        "workspace_dir": str(sibling_repo),
                        "steps": [{"tool": "vfs.cat", "path": "/main.py"}],
                    },
                )
                self.assertEqual(sib_ok["code"], "ok", sib_ok)
            finally:
                _shutdown_harness(None, hooks, ctx, store)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_p2_c_bundle_ram_cache_enforces_byte_budget_and_falls_back_to_cold_reload(self) -> None:
        cache_cap = 20_000
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon(
            flight_budget_bytes=500_000,
            max_cache_ram_bytes=cache_cap,
        )
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        # Record 6 bundles (~10 KiB base files each) with t0_mount captured; cache must stay <= cache_cap.
        ws_root = state_dir / "workspaces"
        for idx in range(6):
            ws = ws_root / f"proj-{idx}"
            ws.mkdir(parents=True)
            (ws / "untouched.bin").write_text(f"pad-{idx}-" + ("A" * 9000) + "\n", encoding="ascii")
            (ws / "target.txt").write_text(f"v-{idx}\n", encoding="ascii")
            ans = control.call(
                "flight.record",
                {
                    "bundle_id": f"ramcap-{idx:02d}",
                    "workspace_dir": str(ws),
                    "steps": [{"tool": "vfs.cat", "path": "/target.txt"}],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)
            st = control.call("flight.status", {})
            self.assertLessEqual(st["cache_ram_bytes"], cache_cap, st)
            self.assertEqual(st["max_cache_ram_bytes"], cache_cap)

        # Oldest bundle was evicted from RAM cache, yet replays deterministically from disk (detached_replay=True)!
        st_all = control.call("flight.status", {})
        self.assertEqual(st_all["bundle_count"], 6)
        self.assertLessEqual(st_all["cache_ram_bytes"], cache_cap)
        rep_old = control.call("flight.replay", {"bundle_id": "ramcap-00", "cold_reload": False})
        self.assertEqual(rep_old["code"], "ok", rep_old)
        self.assertEqual(rep_old["drift"], 0.0)
        self.assertTrue(rep_old["detached_replay"])

        # Oversized single workspace exceeding cache_cap still persists to disk without bloating RAM cache.
        big_ws = ws_root / "proj-big"
        big_ws.mkdir(parents=True)
        (big_ws / "large.txt").write_text("B" * (cache_cap + 8000) + "\n", encoding="ascii")
        big_ans = control.call(
            "flight.record",
            {
                "bundle_id": "ramcap-oversized",
                "workspace_dir": str(big_ws),
                "steps": [{"tool": "vfs.cat", "path": "/large.txt"}],
            },
        )
        self.assertEqual(big_ans["code"], "ok", big_ans)
        self.assertLessEqual(control.call("flight.status", {})["cache_ram_bytes"], cache_cap)
        rep_big = control.call("flight.replay", {"bundle_id": "ramcap-oversized"})
        self.assertEqual(rep_big["code"], "ok", rep_big)
        self.assertEqual(rep_big["drift"], 0.0)
        self.assertTrue(rep_big["detached_replay"])

        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)

    def test_p3_redaction_oversized_write_and_bounded_finalized_guard(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        secrets_list = [
            "pg-secret-pass-9876",
            "sentry-dsn-secret-5432",
            "ghp-pat-secret-1111",
            "cookie-secret-2222",
            "pgpass-secret-3333",
            "constraint-url-pass-4444",
        ]
        rec = control.call(
            "flight.record",
            {
                "bundle_id": "p3-redact-001",
                "failed": True,
                "base_files": {"/a.txt": "ok\n"},
                "steps": [{"tool": "vfs.cat", "path": "/a.txt"}],
                "ambient": {
                    "env_boundary": {
                        "DEPLOY_ENV": "prod",
                        "TARGET_PATH": "/srv/app",
                        "DATABASE_URL": f"postgres://admin:{secrets_list[0]}@db.local:5432/app",
                        "SENTRY_DSN": f"https://pub:{secrets_list[1]}@sentry.local/9",
                        "GITHUB_PAT": secrets_list[2],
                        "SESSION_COOKIE": secrets_list[3],
                        "PGPASS": secrets_list[4],
                    },
                    "target_constraints": {
                        "target_node": "/configs/node-prod.json",
                        "upstream": f"https://svc:{secrets_list[5]}@api.local/v1",
                    },
                },
            },
        )
        self.assertEqual(rec["code"], "ok", rec)

        bundle_path = state_dir / "flight" / "bundles" / "p3-redact-001.json"
        envelope = json.loads(bundle_path.read_text(encoding="ascii"))
        env_out = envelope["bundle"]["ambient_boundary"]["env_boundary"]
        self.assertEqual(env_out["DEPLOY_ENV"], "prod")
        self.assertEqual(env_out["TARGET_PATH"], "/srv/app")
        for key in ("DATABASE_URL", "SENTRY_DSN", "GITHUB_PAT", "SESSION_COOKIE", "PGPASS"):
            self.assertEqual(env_out[key], "<redacted>", key)
        cons_out = envelope["bundle"]["ambient_boundary"]["target_constraints"]
        self.assertEqual(cons_out["target_node"], "/configs/node-prod.json")
        self.assertEqual(cons_out["upstream"], "<redacted>")

        # Bound check on FlightBundleStore.write_bundle for MAX_BUNDLE_FILE_BYTES.
        raw_store = flight_control.FlightBundleStore(state_dir, budget_bytes=flight_control.MAX_FLIGHT_BUDGET_BYTES)
        oversized_payload = b"0" * (flight_control.MAX_BUNDLE_FILE_BYTES + 1)
        ok_big, reason_big, _ev = raw_store.write_bundle("too-large", oversized_payload, recorded_seq=1)
        self.assertFalse(ok_big)
        self.assertEqual(reason_big, "bundle_exceeds_max_file_bytes")

        # Bounded OrderedDict eviction for _finalized_runs keeps newest entries intact (never wipes via clear()).
        svc = workspace_hooks.service_of(hooks)
        ctrl = svc._flight
        limit = flight_control.MAX_TRACKED_RUNS * 4
        with ctrl._lock:
            for idx in range(limit + 10):
                ctrl._mark_finalized_locked(f"fin-{idx}")
            self.assertEqual(len(ctrl._finalized_runs), limit)
            self.assertNotIn("fin-0", ctrl._finalized_runs)
            self.assertIn(f"fin-{limit + 9}", ctrl._finalized_runs)

        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)
        flight_root = state_dir / "flight"
        for child in flight_root.rglob("*"):
            if child.is_file() and not child.name.endswith(".lock"):
                blob = child.read_bytes()
                for sec in secrets_list:
                    self.assertNotIn(sec.encode("utf-8"), blob, f"{sec} leaked in {child.name}")

    def test_codex_p2_recorder_ring_releases_t0_mounts_under_tight_cache_cap(self) -> None:
        cache_cap = 20_000
        tmpdir, state_dir, hooks, control, _reg, _starter, context, store = _make_composed_daemon(
            flight_budget_bytes=500_000,
            max_cache_ram_bytes=cache_cap,
        )
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        svc = workspace_hooks.service_of(hooks)
        ctrl = svc._flight
        ws_root = state_dir / "workspaces"
        evicted_mount_ref = None
        for idx in range(5):
            ws = ws_root / f"codex-{idx}"
            ws.mkdir(parents=True)
            (ws / "untouched.bin").write_text(f"u-{idx}-" + ("X" * 10_000), encoding="ascii")
            (ws / "touched.txt").write_text(f"t-{idx}\n", encoding="ascii")
            ans = control.call(
                "flight.record",
                {
                    "bundle_id": f"codex-ring-{idx:02d}",
                    "workspace_dir": str(ws),
                    "steps": [{"tool": "vfs.cat", "path": "/touched.txt"}],
                },
            )
            self.assertEqual(ans["code"], "ok", ans)
            if idx == 0:
                with ctrl._lock:
                    first_entry = ctrl._bundles.get("codex-ring-00")
                self.assertIsNotNone(first_entry)
                self.assertIsNotNone(first_entry[0].t0_mount)
                evicted_mount_ref = weakref.ref(first_entry[0].t0_mount)
                del first_entry

        gc.collect()
        # Evicted workspace's Mount must be garbage-collected (not pinned in recorder._ring).
        self.assertIsNotNone(evicted_mount_ref)
        self.assertIsNone(evicted_mount_ref())

        with ctrl._tbw1_lock:
            rec = ctrl._daemon_recorder(ensure_disk=False)
            ring_bundles = rec.recent_bundles()
            ring_stats = rec.stats()
        self.assertEqual(len(ring_bundles), 5)
        for rb in ring_bundles:
            self.assertIsNone(rb.t0_mount)
            self.assertIsNone(rb.t0_head)
            self.assertIsNone(rb.post_head)
            self.assertTrue(rb.partial_workspace)
            # Zero unaccounted pinned base bytes: full cache-RAM cost equals approx_ram_bytes.
            self.assertEqual(flight_schema._bundle_cache_ram_bytes(rb), rb.approx_ram_bytes())

        st = control.call("flight.status", {})
        self.assertLessEqual(st["cache_ram_bytes"], cache_cap)
        self.assertLessEqual(
            sum(flight_schema._bundle_cache_ram_bytes(rb) for rb in ring_bundles),
            ring_stats.ram_bytes_used,
        )
        # Evicted bundle still replays cleanly from disk with zero drift.
        rep = control.call("flight.replay", {"bundle_id": "codex-ring-00"})
        self.assertEqual(rep["code"], "ok", rep)
        self.assertEqual(rep["drift"], 0.0)
        self.assertTrue(rep["detached_replay"])
        hooks.stop_services(context)
        self.assertEqual(turnlog.open_handles(), 0)


if __name__ == "__main__":
    unittest.main()
