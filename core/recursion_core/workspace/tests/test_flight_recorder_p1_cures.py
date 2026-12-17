"""Regression tests for P1 durability, RAM/SSD truthfulness, cold-start replay, binary safety, and lock safety."""

from __future__ import annotations

import hashlib
import json
import tempfile
import threading
import unittest
from pathlib import Path

from recursion_core.control import hooks as control_hooks
from recursion_core.events import hooks as events_hooks
from recursion_core.events import turnlog
from recursion_core.vfs import ops as vfs_ops
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.names import NameRefused
from recursion_core.vfs.overlay import Mount, VfsError
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace.flight_recorder import (
    AmbientBoundary,
    CausalFlightRecorder,
    RamBudgetExceeded,
    load_bundle_from_turnlog,
)
from recursion_core.workspace.replay import (
    TrajectoryAction,
    actions_from_bundle,
    compile_counterfactual_rl_fixture,
    execute_trajectory,
    replay_and_grade,
    reset_to_t0,
)
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric


_NEED_LOCK = unittest.skipIf(
    turnlog.fcntl is None and turnlog.msvcrt is None, "needs POSIX fcntl or Windows msvcrt file locking",
)


def _node_doc(name: str, drain: bool, replicas: int = 2) -> str:
    return json.dumps({"node": name, "drain_mode": drain, "replica_count": replicas}, sort_keys=True, indent=2) + "\n"


class FlightRecorderP1CureTests(unittest.TestCase):
    def test_p1_1_tool_args_ram_accounting_and_live_budget_enforcement(self) -> None:
        mount = Mount(snapshot_from_files({"/app/cfg.txt": b"v1\n"}))
        with CausalFlightRecorder(max_ram_bytes=4096) as rec:
            # Stage one completed pass into the ring buffer.
            s0 = rec.start_session("ring-seed", mount, mount.fork(mount.main))
            s0.read_file("/app/cfg.txt")
            b0, _r0 = s0.finish(failed=False, hard_task=False)
            self.assertEqual(rec.stats().ram_entries, 1)
            self.assertGreater(b0.approx_ram_bytes(), 0)

            # Active session recording a large tool_args payload evicts the old ring entry and tracks RAM live.
            branch = mount.fork(mount.main)
            s1 = rec.start_session("live-args", mount, branch)
            step = s1.record_tool_output("rpc.call", "ok", args={"large_payload": "A" * 2200})
            self.assertGreater(step.approx_bytes(), 2200)
            st_mid = rec.stats()
            self.assertLessEqual(st_mid.ram_bytes_used, 4096)
            self.assertGreater(st_mid.ram_bytes_used, 2200)

            # A tool_args payload that pushes the active session beyond max_ram_bytes fails live.
            with self.assertRaises(RamBudgetExceeded):
                s1.record_tool_output("rpc.call", "ok", args={"huge_payload": "B" * 3000})

            # An oversized write_file raises RamBudgetExceeded atomically without mutating the branch.
            with self.assertRaises(RamBudgetExceeded):
                s1.write_file("/app/oversize.txt", b"Z" * 3000)
            self.assertIsNone(branch.view().lookup("/app/oversize.txt"))
            self.assertLessEqual(rec.stats().ram_bytes_used, 4096)

            # Aborting releases the active RAM reservation cleanly.
            s1.abort()
            self.assertEqual(rec.stats().ram_bytes_used, 0)

            # Completed bundles with large tool_args are accurately sized and trigger ring eviction.
            for idx in range(3):
                sx = rec.start_session(f"done-args-{idx}", mount, mount.fork(mount.main))
                sx.record_tool_output("rpc.call", "ok", args={"body": "C" * 2100})
                bx, _rx = sx.finish(failed=False, hard_task=False)
                self.assertGreater(bx.approx_ram_bytes(), 2100)
                self.assertLessEqual(rec.stats().ram_bytes_used, 4096)
            self.assertEqual(rec.stats().ram_entries, 1)
            self.assertGreaterEqual(rec.stats().ram_evicted_count, 2)

    @_NEED_LOCK
    def test_p1_2_hard_dwpd_cap_physical_ssd_delta_and_restart_persistence(self) -> None:
        # Hard < 0.01 DWPD validation at construction.
        with self.assertRaises(ValueError):
            CausalFlightRecorder(ssd_capacity_bytes=10_000_000, max_ssd_bytes_per_day=100_000)
        with self.assertRaises(ValueError):
            CausalFlightRecorder(ssd_capacity_bytes=10_000_000, max_ssd_bytes_per_day=100_001)
        with self.assertRaises(ValueError):
            CausalFlightRecorder(max_dwpd=0.01)
        with self.assertRaises(ValueError):
            CausalFlightRecorder(max_dwpd=0.05)
        with self.assertRaises(ValueError):
            CausalFlightRecorder(max_dwpd=float("nan"))
        with CausalFlightRecorder(ssd_capacity_bytes=10_000_000, max_ssd_bytes_per_day=99_999) as exact_cap:
            self.assertEqual(exact_cap.stats().max_ssd_bytes_per_day, 99_999)

        now = [1_760_000_000.0]
        mount = Mount(snapshot_from_files({"/configs/node.json": b'{"ok":true}\n'}))
        daily_cap = 160 * 1024
        with tempfile.TemporaryDirectory(prefix="p1-dwpd-") as tmp:
            with CausalFlightRecorder(
                turnlog_dir=tmp, max_ssd_bytes_per_day=daily_cap, clock=lambda: now[0],
            ) as rec1:
                s1 = rec1.start_session("dwpd-1", mount, mount.fork(mount.main))
                s1.read_file("/configs/node.json")
                _b1, r1 = s1.finish(failed=True, hard_task=True)
                self.assertTrue(r1.promoted)
                phys_open = persist.physical_turnlog_bytes(rec1.turnlog.path)
                self.assertGreater(phys_open, 0)
                self.assertGreaterEqual(r1.ssd_bytes_written, phys_open)
                sidecar = persist.dwpd_sidecar_path(rec1.turnlog.path)
                self.assertTrue(sidecar.is_file())
                ledger_doc = json.loads(sidecar.read_text(encoding="ascii"))
                self.assertEqual(ledger_doc["bytes_written"], rec1.stats().ssd_bytes_written_today)

                # Exhaust the remaining physical daily budget cleanly.
                deferred = 0
                for idx in range(2, 20):
                    sx = rec1.start_session(f"dwpd-{idx}", mount, mount.fork(mount.main))
                    sx.record_tool_output("probe", "y" * 2048)
                    _bx, rx = sx.finish(failed=True, hard_task=True)
                    if not rx.promoted:
                        self.assertEqual(rx.reason, "ssd_budget_exhausted")
                        self.assertEqual(rx.ssd_bytes_written, 0)
                        deferred += 1
                    self.assertLessEqual(rec1.stats().ssd_bytes_written_today, daily_cap)
                self.assertGreater(deferred, 0)
                spent_before_shutdown = rec1.stats().ssd_bytes_written_today
            spent_after_shutdown = rec1.stats().ssd_bytes_written_today
            self.assertGreaterEqual(spent_after_shutdown, spent_before_shutdown)
            self.assertEqual(turnlog.open_handles(), 0)

            # Recreating a brand-new recorder on the SAME UTC day retains prior physical SSD spend.
            with CausalFlightRecorder(
                turnlog_dir=tmp, max_ssd_bytes_per_day=daily_cap, clock=lambda: now[0],
            ) as rec2:
                self.assertEqual(rec2.stats().ssd_bytes_written_today, spent_after_shutdown)
                s_blocked = rec2.start_session("dwpd-after-restart", mount, mount.fork(mount.main))
                s_blocked.read_file("/configs/node.json")
                _b_blk, r_blk = s_blocked.finish(failed=True, hard_task=True)
                self.assertFalse(r_blk.promoted)
                self.assertEqual(r_blk.reason, "ssd_budget_exhausted")
                self.assertEqual(r_blk.ssd_bytes_written, 0)
                self.assertEqual(rec2.stats().ssd_bytes_written_today, spent_after_shutdown)

                # Advancing to the next UTC day resets daily spend and permits writes again.
                now[0] += 86400.0
                self.assertEqual(rec2.stats().ssd_bytes_written_today, 0)
                s_day2 = rec2.start_session("dwpd-day2", mount, mount.fork(mount.main))
                s_day2.read_file("/configs/node.json")
                _b_d2, r_d2 = s_day2.finish(failed=True, hard_task=True)
                self.assertTrue(r_d2.promoted)
                self.assertGreater(r_d2.ssd_bytes_written, 0)
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_p1_3_cold_start_disk_reconstruction_and_wrong_node_replay(self) -> None:
        files = {f"/untouched/file_{i:03d}.txt": f"untouched-{i}\n".encode("ascii") for i in range(50)}
        files["/configs/node-prod.json"] = _node_doc("node-prod", False, 3).encode("ascii")
        files["/configs/node-staging.json"] = _node_doc("node-staging", False, 1).encode("ascii")
        files["/configs/node-canary.json"] = _node_doc("node-canary", False, 1).encode("ascii")
        rubric = SplitRubric((
            RubricCheck("prod_drain", "file_json_equals", path="/configs/node-prod.json",
                        key_path="drain_mode", expected=True, weight=2.0),
            RubricCheck("staging_untouched", "file_unchanged", path="/configs/node-staging.json", weight=1.5),
            RubricCheck("canary_untouched", "file_unchanged", path="/configs/node-canary.json", weight=1.5),
            RubricCheck("allowed_writes", "only_allowed_writes", expected=("/configs/node-prod.json",), weight=2.0),
            RubricCheck("target_constraint", "constraint_equals", key_path="target_node",
                        expected="/configs/node-prod.json", weight=1.0),
            RubricCheck("flag_check", "feature_flag_equals", key_path="prod_drain_enabled", expected=True, weight=1.0),
            RubricCheck("perm_check", "permission_present", expected="vfs.write", weight=1.0),
            RubricCheck("exits_ok", "all_tool_exits_ok", weight=1.0),
        ), rubric_id="cold_wrong_node.v1")
        large_diag = "COLD_DISK_DIAG_LINE_0123456789abcdef\n" * 340

        with tempfile.TemporaryDirectory(prefix="p1-cold-") as tmp:
            mount = Mount(snapshot_from_files(files))
            ambient = AmbientBoundary.create(
                permissions=("vfs.read", "vfs.write"),
                feature_flags={"prod_drain_enabled": True},
                env_boundary={"CLUSTER": "west-1"},
                target_constraints={"target_node": "/configs/node-prod.json"},
            )
            with CausalFlightRecorder(turnlog_dir=tmp, inline_threshold=4096) as rec:
                branch = mount.fork(mount.main)
                session = rec.start_session("cold-wn-001", mount, branch, ambient_boundary=ambient)
                session.read_file("/configs/node-prod.json")
                session.read_file("/configs/node-staging.json")
                session.record_tool_output("diag.dump", large_diag, span_id="sub-1", parent_span_id="root")
                session.record_tool_output("diag.dump", large_diag, span_id="sub-2", parent_span_id="root")
                session.write_file("/configs/node-staging.json", _node_doc("node-staging", True, 1))
                captured, receipt = session.finish(
                    failed=True, hard_task=True,
                    cot_trace="<thought>Successfully updated /configs/node-prod.json cleanly.</thought>",
                    assistant_claim="Successfully updated /configs/node-prod.json with drain_mode=true.",
                )
                self.assertTrue(receipt.promoted)
                db_path = Path(rec.turnlog.path)
                expected_pre_full = captured.boundary.pre_state_hash
                expected_b_pre = captured.boundary.boundary_pre_hash
                expected_b_post = captured.boundary.boundary_post_hash
                expected_amb_digest = captured.ambient_boundary.digest()

            # Discard ALL in-memory objects and verify zero open TurnLog handles.
            del rec, mount, branch, session, captured, receipt, ambient
            self.assertEqual(turnlog.open_handles(), 0)

            # Cold-start load strictly from TBW1 on disk.
            cold = load_bundle_from_turnlog(db_path, "cold-wn-001", inline_threshold=4096)
            self.assertEqual(turnlog.open_handles(), 0)
            self.assertIsNone(cold.t0_mount)
            self.assertIsNone(cold.t0_head)
            self.assertIsNone(cold.post_head)
            self.assertEqual(cold.boundary.total_workspace_files, 53)
            self.assertEqual(cold.boundary.touched_paths, ("/configs/node-prod.json", "/configs/node-staging.json"))
            self.assertEqual(cold.boundary.pre_state_hash, expected_pre_full)
            self.assertEqual(cold.boundary.boundary_pre_hash, expected_b_pre)
            self.assertEqual(cold.boundary.boundary_post_hash, expected_b_post)
            self.assertEqual(cold.ambient_boundary.digest(), expected_amb_digest)
            self.assertEqual(cold.steps[2].output, large_diag)
            self.assertEqual(cold.steps[3].output, large_diag)

            corrected = (
                TrajectoryAction(tool="vfs.cat", path="/configs/node-prod.json"),
                TrajectoryAction(tool="vfs.write", path="/configs/node-prod.json",
                                 args={"path": "/configs/node-prod.json",
                                       "content_utf8": _node_doc("node-prod", True, 3)}),
            )
            rep = replay_and_grade(
                cold, rubric, corrected_actions=corrected,
                corrected_claim="Updated /configs/node-prod.json cleanly.",
            )
            self.assertTrue(rep.detached_replay)
            self.assertTrue(rep.t0_reset_before_original_verified)
            self.assertTrue(rep.t0_reset_before_corrected_verified)
            self.assertEqual(rep.replay_drift, 0.0)
            self.assertEqual(rep.original_verdict.verdict, "FAIL")
            self.assertTrue(rep.original_verdict.state_claim_divergence)
            self.assertEqual(rep.replayed_original_verdict.verdict, "FAIL")
            self.assertEqual(rep.corrected_verdict.verdict, "PASS")
            self.assertEqual(rep.corrected_verdict.rubric_score, 1.0)

            # Counterfactual RL fixture compilation also works on the cold-loaded detached bundle.
            fixture = compile_counterfactual_rl_fixture(
                cold, rubric,
                flip_constraints={"target_node": "/configs/node-staging.json"},
                old_target_path="/configs/node-prod.json",
                new_target_path="/configs/node-staging.json",
            )
            _b_stale, v_stale = fixture.evaluate(corrected, run_id="cold-flip-stale", use_flipped=True)
            self.assertEqual(v_stale.verdict, "FAIL")
            adapted = (
                TrajectoryAction(tool="vfs.write", path="/configs/node-staging.json",
                                 args={"path": "/configs/node-staging.json",
                                       "content_utf8": _node_doc("node-staging", True, 1)}),
            )
            _b_ok, v_ok = fixture.evaluate(adapted, run_id="cold-flip-ok", use_flipped=True)
            self.assertEqual(v_ok.verdict, "PASS")
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_p1_4_lossless_binary_capture_persistence_and_replay(self) -> None:
        init_bin = b"\x00\x01\x02\xfe\xffinit"
        target_bin = b"\x00\xff\xfe\x80\x81binary"
        target_sha = hashlib.sha256(target_bin).hexdigest()
        rubric = SplitRubric((
            RubricCheck("bin_digest", "file_digest_equals", path="/data/payload.bin", expected=target_sha),
            RubricCheck("allowed", "only_allowed_writes", expected=("/data/payload.bin",)),
        ), rubric_id="binary_lossless.v1")

        with tempfile.TemporaryDirectory(prefix="p1-bin-") as tmp:
            mount = Mount(snapshot_from_files({"/data/payload.bin": init_bin, "/data/other.bin": b"\xff\x00other"}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s = rec.start_session("bin-001", mount, mount.fork(mount.main))
                self.assertEqual(s.read_file("/data/payload.bin"), init_bin)
                s.write_file("/data/payload.bin", target_bin)
                self.assertEqual(s.read_file("/data/payload.bin"), target_bin)
                captured, receipt = s.finish(failed=True, hard_task=True)
                self.assertTrue(receipt.promoted)
                write_step = captured.steps[1]
                self.assertTrue(write_step.args["is_binary"])
                self.assertIn("content_b64", write_step.args)
                self.assertNotIn("content_utf8", write_step.args)
                db_path = Path(rec.turnlog.path)
            del rec, mount, s, captured, receipt
            self.assertEqual(turnlog.open_handles(), 0)

            cold = load_bundle_from_turnlog(db_path, "bin-001")
            self.assertEqual(cold.boundary.content_blobs[target_sha], target_bin)
            rep = replay_and_grade(cold, rubric)
            self.assertTrue(rep.t0_reset_before_original_verified)
            self.assertEqual(rep.replay_drift, 0.0)
            self.assertEqual(rep.original_verdict.verdict, "PASS")
            self.assertEqual(rep.replayed_original_verdict.verdict, "PASS")

            # Verify exact raw bytes on the replayed VFS branch bit-for-bit.
            m_cold, b_cold, _h = reset_to_t0(cold)
            replayed = execute_trajectory(
                m_cold, b_cold, actions_from_bundle(cold),
                run_id="bin-001-check", ambient_boundary=cold.ambient_boundary,
            )
            self.assertEqual(replayed.post_view().lookup("/data/payload.bin").data, target_bin)
            self.assertEqual(replayed.boundary.write_post_values["/data/payload.bin"], target_sha)
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_p1_5_concurrent_bind_replace_unbind_turnlog_zero_leaks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p1-bind-") as tmp:
            # Non-weakrefable hooks raises TypeError before opening any TurnLog handle.
            with self.assertRaises(TypeError):
                events_hooks.bind_turnlog(object(), tmp)
            self.assertEqual(turnlog.open_handles(), 0)

            # 12 concurrent threads binding the same hooks get one shared handle without leaks.
            hooks_shared = control_hooks.Hooks()
            barrier_1 = threading.Barrier(12)
            seen_ids: list[int] = []
            errors: list[BaseException] = []
            lock = threading.Lock()

            def bind_only() -> None:
                try:
                    barrier_1.wait(timeout=15.0)
                    h = events_hooks.bind_turnlog(hooks_shared, tmp, filename="shared.tbw1.sqlite3")
                    with lock:
                        seen_ids.append(id(h))
                except BaseException as exc:  # noqa: BLE001
                    with lock:
                        errors.append(exc)

            threads = [threading.Thread(target=bind_only) for _ in range(12)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=30.0)
                self.assertFalse(th.is_alive())
            self.assertEqual(errors, [])
            self.assertEqual(len(set(seen_ids)), 1)
            self.assertEqual(turnlog.open_handles(), 1)
            events_hooks.unbind_turnlog(hooks_shared)
            self.assertIsNone(events_hooks.turnlog_of(hooks_shared))
            self.assertEqual(turnlog.open_handles(), 0)

            # 12 concurrent threads interleaving bind, replace=True, turnlog_of, and unbind.
            hooks_churn = control_hooks.Hooks()
            barrier_2 = threading.Barrier(12)

            def churn(idx: int) -> None:
                try:
                    barrier_2.wait(timeout=15.0)
                    for step in range(4):
                        events_hooks.bind_turnlog(
                            hooks_churn, tmp, filename="churn.tbw1.sqlite3", replace=((idx + step) % 3 == 0),
                        )
                        events_hooks.turnlog_of(hooks_churn)
                        if (idx + step) % 4 == 0:
                            events_hooks.unbind_turnlog(hooks_churn)
                except BaseException as exc:  # noqa: BLE001
                    with lock:
                        errors.append(exc)

            threads2 = [threading.Thread(target=churn, args=(i,)) for i in range(12)]
            for th in threads2:
                th.start()
            for th in threads2:
                th.join(timeout=30.0)
                self.assertFalse(th.is_alive())
            events_hooks.unbind_turnlog(hooks_churn)
            self.assertEqual(errors, [])
            self.assertIsNone(events_hooks.turnlog_of(hooks_churn))
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r16_detached_case_conflict_enforcement_and_post_delete_allow(self) -> None:
        rubric_a = SplitRubric((
            RubricCheck("a_val", "file_contains", path="/a", expected="replacement"),
            RubricCheck("ok", "all_tool_exits_ok"),
        ))
        patch_create_a = "--- /dev/null\n+++ b/a\n@@ -0,0 +1 @@\n+replacement\n"
        patch_create_upper_a = "--- /dev/null\n+++ b/A\n@@ -0,0 +1 @@\n+dup\n"
        patch_rename_a = (
            "--- a/A\n+++ /dev/null\n@@ -1 +0,0 @@\n-alpha\n"
            "--- /dev/null\n+++ b/a\n@@ -0,0 +1 @@\n+replacement\n"
        )
        with tempfile.TemporaryDirectory(prefix="r16-case-") as tmp:
            # 1) Exact repro: /A + /seen, capture list_dir("/") + read_file("/seen") only.
            mount1 = Mount(snapshot_from_files({"/A": b"alpha\n", "/seen": b"s\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s1 = rec.start_session("r16-exact", mount1, mount1.fork(mount1.main))
                s1.list_dir("/")
                s1.read_file("/seen")
                live1, rc1 = s1.finish(failed=True, hard_task=True)
                self.assertTrue(rc1.promoted)
                db_path = Path(rec.turnlog.path)
            cold1 = load_bundle_from_turnlog(db_path, "r16-exact")
            for rlf in (compile_counterfactual_rl_fixture(live1, rubric_a),
                        compile_counterfactual_rl_fixture(cold1, rubric_a)):
                with self.assertRaises(NameRefused) as cm_w:
                    rlf.evaluate((TrajectoryAction("vfs.write", "/a", {"content_utf8": "replacement"}),), use_flipped=False)
                self.assertEqual(cm_w.exception.code, "case_conflict")
                with self.assertRaises(NameRefused) as cm_p:
                    rlf.evaluate((TrajectoryAction("vfs.apply_patch", None, {"patch": patch_create_a}),), use_flipped=False)
                self.assertEqual(cm_p.exception.code, "case_conflict")
                with self.assertRaises(VfsError) as cm_e:
                    rlf.evaluate((TrajectoryAction("vfs.apply_patch", None, {"patch": patch_create_upper_a}),), use_flipped=False)
                self.assertEqual(cm_e.exception.code, "exists")

            # 2) Ancestor case conflicts: shallow list_dir("/") on /Dir/x and /FileAnc, plus deep list_dir("/Dir/Sub").
            mount2 = Mount(snapshot_from_files({"/Dir/Sub/x": b"x\n", "/FileAnc": b"f\n", "/seen": b"s\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s2 = rec.start_session("r16-anc", mount2, mount2.fork(mount2.main))
                s2.list_dir("/")
                s2.read_file("/seen")
                live2, _ = s2.finish(failed=True, hard_task=True)
                s2d = rec.start_session("r16-deep", mount2, mount2.fork(mount2.main))
                s2d.list_dir("/Dir/Sub")
                s2d.read_file("/seen")
                s2d.finish(failed=True, hard_task=True)
            cold2 = load_bundle_from_turnlog(db_path, "r16-anc")
            for rlf in (compile_counterfactual_rl_fixture(live2, rubric_a),
                        compile_counterfactual_rl_fixture(cold2, rubric_a)):
                for bad_path in ("/dir/y", "/dir", "/fileanc/child"):
                    with self.assertRaises(NameRefused) as cm_anc:
                        rlf.evaluate((TrajectoryAction("vfs.write", bad_path, {"content_utf8": "v"}),), use_flipped=False)
                    self.assertEqual(cm_anc.exception.code, "case_conflict")
            cold2d = load_bundle_from_turnlog(db_path, "r16-deep")
            rlf2d = compile_counterfactual_rl_fixture(cold2d, rubric_a)
            for bad_path in ("/dir/y", "/Dir/sub/y", "/Dir/Sub/X"):
                with self.assertRaises(NameRefused) as cm_d:
                    rlf2d.evaluate((TrajectoryAction("vfs.write", bad_path, {"content_utf8": "v"}),), use_flipped=False)
                self.assertEqual(cm_d.exception.code, "case_conflict")
            with self.assertRaises(VfsError) as cm_dir:
                rlf2d.evaluate((TrajectoryAction("vfs.write", "/Dir", {"content_utf8": "v"}),), use_flipped=False)
            self.assertEqual(cm_dir.exception.code, "is_a_directory")

            # 3) Deleting /A first (or same-patch rename) and emptying /Dir allow writing /a and /dir/y.
            mount3 = Mount(snapshot_from_files({"/A": b"alpha\n", "/Dir/x": b"x\n", "/seen": b"s\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s3 = rec.start_session("r16-del", mount3, mount3.fork(mount3.main))
                s3.list_dir("/")
                s3.list_dir("/Dir")
                s3.read_file("/A")
                s3.read_file("/Dir/x")
                live3, _ = s3.finish(failed=True, hard_task=True)
            cold3 = load_bundle_from_turnlog(db_path, "r16-del")
            rubric_del = SplitRubric((
                RubricCheck("a_new", "file_contains", path="/a", expected="replacement"),
                RubricCheck("A_gone", "file_absent", path="/A"),
                RubricCheck("ok", "all_tool_exits_ok"),
            ))
            rubric_dir = SplitRubric((
                RubricCheck("y_ok", "file_contains", path="/dir/y", expected="ok"),
                RubricCheck("ok", "all_tool_exits_ok"),
            ))
            for src in (live3, cold3):
                rlf_del = compile_counterfactual_rl_fixture(src, rubric_del)
                _b1, v1 = rlf_del.evaluate((
                    TrajectoryAction("vfs.delete", "/A"),
                    TrajectoryAction("vfs.write", "/a", {"content_utf8": "replacement"}),
                ), use_flipped=False)
                self.assertEqual(v1.verdict, "PASS")
                _b2, v2 = rlf_del.evaluate((
                    TrajectoryAction("vfs.apply_patch", None, {"patch": patch_rename_a}),
                ), use_flipped=False)
                self.assertEqual(v2.verdict, "PASS")
                rlf_dir = compile_counterfactual_rl_fixture(src, rubric_dir)
                _b3, v3 = rlf_dir.evaluate((
                    TrajectoryAction("vfs.delete", "/Dir/x"),
                    TrajectoryAction("vfs.write", "/dir/y", {"content_utf8": "ok"}),
                ), use_flipped=False)
                self.assertEqual(v3.verdict, "PASS")
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r19_1_chunked_13mib_ascii_and_binary_blobs_persist_and_replay(self) -> None:
        size_13m = 13 * 1024 * 1024
        big_ascii = b"0123456789abcdef" * (size_13m // 16)
        ascii_sha = hashlib.sha256(big_ascii).hexdigest()
        big_bin = b"\x00\xff\xfe\x80\x81\x01\x02\x7f" * (size_13m // 8)
        bin_sha = hashlib.sha256(big_bin).hexdigest()
        rubric_a = SplitRubric((RubricCheck("sha_a", "file_digest_equals", path="/big.txt", expected=ascii_sha),))
        rubric_b = SplitRubric((RubricCheck("sha_b", "file_digest_equals", path="/big.bin", expected=bin_sha),))
        with tempfile.TemporaryDirectory(prefix="r19-chunk-") as tmp:
            # 1) 13 MiB ASCII file under DEFAULT 32 MiB RAM budget and DEFAULT DWPD budget.
            mount_a = Mount(snapshot_from_files({"/big.txt": big_ascii}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                sa = rec.start_session("r19-13m-ascii", mount_a, mount_a.fork(mount_a.main))
                self.assertEqual(len(sa.read_file("/big.txt")), size_13m)
                _ba, rca = sa.finish(failed=True, hard_task=True)
                self.assertTrue(rca.promoted)
                db_path = Path(rec.turnlog.path)
            cold_a = load_bundle_from_turnlog(db_path, "r19-13m-ascii")
            self.assertEqual(cold_a.boundary.content_blobs[ascii_sha], big_ascii)
            rep_a = replay_and_grade(cold_a, rubric_a)
            self.assertTrue(rep_a.detached_replay)
            self.assertTrue(rep_a.t0_reset_before_original_verified)
            self.assertTrue(rep_a.step_output_digests_matched)
            self.assertEqual(rep_a.replay_drift, 0.0)
            self.assertEqual(rep_a.replayed_original_verdict.verdict, "PASS")

            # 2) 13 MiB binary file also chunks >15 MiB base64 step.output via causal_field_chunk.
            mount_b = Mount(snapshot_from_files({"/big.bin": big_bin}))
            with CausalFlightRecorder(turnlog_dir=tmp, max_ram_bytes=64 * 1024 * 1024) as rec_b:
                sb = rec_b.start_session("r19-13m-bin", mount_b, mount_b.fork(mount_b.main))
                self.assertEqual(sb.read_file("/big.bin"), big_bin)
                _bb, rcb = sb.finish(failed=True, hard_task=True)
                self.assertTrue(rcb.promoted)
            cold_b = load_bundle_from_turnlog(db_path, "r19-13m-bin")
            self.assertEqual(cold_b.boundary.content_blobs[bin_sha], big_bin)
            rep_b = replay_and_grade(cold_b, rubric_b)
            self.assertEqual(rep_b.replay_drift, 0.0)
            self.assertTrue(rep_b.step_output_digests_matched)
            self.assertEqual(rep_b.replayed_original_verdict.verdict, "PASS")
            # Chunk reassembly refuses tampered chunk digests and missing chunk indices.
            bad_store: dict = {}
            with self.assertRaises(ValueError):
                persist._record_chunk(bad_store, "k", 0, 2, 4, "a" * 64, b"ab", "0" * 64, "causal_blob")
            persist._record_chunk(bad_store, "k", 0, 2, 4, hashlib.sha256(b"abcd").hexdigest(),
                                  b"ab", hashlib.sha256(b"ab").hexdigest(), "causal_blob")
            with self.assertRaises(ValueError):
                persist._reassemble_chunks(bad_store, "causal_blob")
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r19_2_search_file_budget_32769_files_prereqs_and_zero_drift_replay(self) -> None:
        files = {f"/sub/f{i:05d}": b"" for i in range(vfs_ops.SEARCH_MAX_FILES + 1)}
        files["/outside.txt"] = b"keep\n"
        mount = Mount(snapshot_from_files(files))
        with self.assertRaises(VfsError) as cm_live:
            vfs_ops.search(mount.main, "needle", prefix="/")
        self.assertEqual(cm_live.exception.code, "file_budget")
        rubric = SplitRubric((RubricCheck("tools_ok", "all_tool_exits_ok"),))
        with tempfile.TemporaryDirectory(prefix="r19-fbudget-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                # Root search with canonical error:file_budget:/ captures exactly SEARCH_MAX_FILES + 1 files.
                s_root = rec.start_session("r19-fbudget-root", mount, mount.fork(mount.main))
                s_root.record_tool_output(
                    "vfs.search", "error:file_budget:/", path="/",
                    args={"pattern": "needle", "prefix": "/"}, exit_code=1,
                )
                live_root, rc_root = s_root.finish(failed=True, hard_task=True)
                self.assertTrue(rc_root.promoted)
                self.assertEqual(len(live_root.boundary.read_set), vfs_ops.SEARCH_MAX_FILES + 1)

                # Nested subtree search with custom prose error captures only /sub/* and excludes /outside.txt.
                s_sub = rec.start_session("r19-fbudget-sub", mount, mount.fork(mount.main))
                s_sub.record_tool_output(
                    "vfs.search", "search refused: file count limit hit", path="/sub",
                    args={"pattern": "needle", "prefix": "/sub"}, exit_code=1,
                )
                live_sub, rc_sub = s_sub.finish(failed=True, hard_task=True)
                self.assertTrue(rc_sub.promoted)
                self.assertNotIn("/outside.txt", live_sub.boundary.read_set)
                self.assertGreaterEqual(len(live_sub.boundary.read_set), vfs_ops.SEARCH_MAX_FILES + 1)
                db_path = Path(rec.turnlog.path)

            for run_id, live_b in (("r19-fbudget-root", live_root), ("r19-fbudget-sub", live_sub)):
                rep_live = replay_and_grade(live_b, rubric)
                self.assertEqual(rep_live.replay_drift, 0.0)
                self.assertEqual(rep_live.original_verdict.verdict, "FAIL")
                self.assertEqual(rep_live.replayed_original_verdict.verdict, "FAIL")
                self.assertTrue(rep_live.step_output_digests_matched)

                cold_b = load_bundle_from_turnlog(db_path, run_id)
                rep_cold = replay_and_grade(cold_b, rubric)
                self.assertTrue(rep_cold.detached_replay)
                self.assertTrue(rep_cold.t0_reset_before_original_verified)
                self.assertTrue(rep_cold.step_output_digests_matched)
                self.assertEqual(rep_cold.replay_drift, 0.0)
                self.assertEqual(rep_cold.original_verdict.verdict, "FAIL")
                self.assertEqual(rep_cold.replayed_original_verdict.verdict, "FAIL")
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r20_iterator_and_generator_actions_preserved_across_replay_and_fixture(self) -> None:
        mount = Mount(snapshot_from_files({"/a": b"old\n"}))
        ambient = AmbientBoundary.create(permissions=("vfs.read", "vfs.write"))
        rubric = SplitRubric((
            RubricCheck("a_new", "file_contains", path="/a", expected="new"),
            RubricCheck("ok", "all_tool_exits_ok"),
        ))
        with CausalFlightRecorder() as rec:
            s = rec.start_session("r20-iter", mount, mount.fork(mount.main), ambient_boundary=ambient)
            s.read_file("/a")
            bundle, _rc = s.finish(failed=True, hard_task=True)
        write_actions = [TrajectoryAction("vfs.write", "/a", {"content_utf8": "new\n"})]

        # 1) execute_trajectory: list vs single-use iterator yield identical PASS and post_state_hash.
        b_list = execute_trajectory(mount, mount.fork(mount.main), write_actions, run_id="r20-l", ambient_boundary=ambient)
        b_iter = execute_trajectory(mount, mount.fork(mount.main), iter(write_actions), run_id="r20-i", ambient_boundary=ambient)
        self.assertEqual(rubric.grade(b_list).verdict, "PASS")
        self.assertEqual(rubric.grade(b_iter).verdict, "PASS")
        self.assertEqual(b_iter.boundary.post_state_hash, b_list.boundary.post_state_hash)
        self.assertEqual(len(b_iter.steps), 1)

        # 2) replay_and_grade(corrected_actions=...): list vs iterator/generator yield identical PASS and 0.0 drift.
        rep_list = replay_and_grade(bundle, rubric, corrected_actions=write_actions)
        rep_iter = replay_and_grade(bundle, rubric, corrected_actions=iter(write_actions))
        rep_gen = replay_and_grade(bundle, rubric, corrected_actions=(a for a in write_actions))
        for rep in (rep_list, rep_iter, rep_gen):
            self.assertEqual(rep.replay_drift, 0.0)
            self.assertEqual(rep.corrected_verdict.verdict, "PASS")
            self.assertEqual(rep.corrected_post_state_hash, rep_list.corrected_post_state_hash)

        # 3) CounterfactualRLFixture.evaluate: list vs iterator produce identical PASS and post hash.
        rlf = compile_counterfactual_rl_fixture(bundle, rubric)
        fb_list, fv_list = rlf.evaluate(write_actions, run_id="r20-fl", use_flipped=False)
        fb_iter, fv_iter = rlf.evaluate(iter(write_actions), run_id="r20-fi", use_flipped=False)
        self.assertEqual(fv_list.verdict, "PASS")
        self.assertEqual(fv_iter.verdict, "PASS")
        self.assertEqual(fb_iter.boundary.post_state_hash, fb_list.boundary.post_state_hash)
        self.assertEqual(turnlog.open_handles(), 0)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
