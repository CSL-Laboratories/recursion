"""Round-2 regression tests for atomic patch RAM, live map accounting, crash-atomic DWPD, vfs.ls replay, and bounded TBW1 scan."""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.events import turnlog
from recursion_core.events.turnlog import TurnLogRefusal
from recursion_core.vfs.capture import snapshot_from_files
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
    compile_counterfactual_rl_fixture,
    provenance_from_bundle,
    replay_and_grade,
    reset_to_t0,
)
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric


_NEED_LOCK = unittest.skipIf(
    turnlog.fcntl is None and turnlog.msvcrt is None, "needs POSIX fcntl or Windows msvcrt file locking",
)


def _node_doc(name: str, drain: bool) -> str:
    return json.dumps({"node": name, "drain_mode": drain}, sort_keys=True, indent=2) + "\n"


class FlightRecorderRound2CureTests(unittest.TestCase):
    def test_r2_1_atomic_apply_patch_ram_reservation_leaves_branch_unmutated(self) -> None:
        # 100 lines (~5000 bytes): pre-image + post-image blobs exceed 7000 bytes even though patch is tiny (~110 bytes).
        lines = [f"line_{idx:03d}_" + ("x" * 40) + "\n" for idx in range(100)]
        original_bytes = "".join(lines).encode("ascii")
        self.assertGreater(len(original_bytes), 4800)
        small_patch = (
            "--- a/app/big.txt\n"
            "+++ b/app/big.txt\n"
            "@@ -1,3 +1,3 @@\n"
            f"-{lines[0]}"
            f"+line_000_PATCHED_" + ("x" * 32) + "\n"
            f" {lines[1]}"
            f" {lines[2]}"
        )
        self.assertLess(len(small_patch), 300)
        mount = Mount(snapshot_from_files({"/app/big.txt": original_bytes}))
        with CausalFlightRecorder(max_ram_bytes=7000) as rec_tight:
            branch = mount.fork(mount.main)
            sess = rec_tight.start_session("patch-oom", mount, branch)
            with self.assertRaises(RamBudgetExceeded):
                sess.apply_patch(small_patch)
            # Branch and generation MUST remain 100% untouched after RamBudgetExceeded.
            self.assertEqual(branch.generation, 0)
            self.assertEqual(branch.view().lookup("/app/big.txt").data, original_bytes)
            sess.abort()
            self.assertEqual(rec_tight.stats().ram_bytes_used, 0)

        # With sufficient RAM, the exact same patch succeeds and live RAM matches bundle.approx_ram_bytes().
        with CausalFlightRecorder(max_ram_bytes=32768) as rec_ok:
            branch_ok = mount.fork(mount.main)
            sess_ok = rec_ok.start_session("patch-ok", mount, branch_ok)
            sess_ok.apply_patch(small_patch)
            live_before_finish = rec_ok.stats().ram_bytes_used
            bundle, _rc = sess_ok.finish(failed=True, hard_task=True)
            self.assertEqual(live_before_finish, bundle.approx_ram_bytes())
            self.assertIn(b"PATCHED", branch_ok.view().lookup("/app/big.txt").data)

    def test_r2_2_live_active_ram_accounts_for_touched_maps_and_dir_listings(self) -> None:
        # 50 files with tiny 2-byte content: blobs total only 2 bytes (deduplicated), so map growth dominates RAM.
        files = {f"/many/entry_{idx:03d}.txt": b"ok" for idx in range(50)}
        mount = Mount(snapshot_from_files(files))
        with CausalFlightRecorder(max_ram_bytes=16384) as rec_wide:
            sess = rec_wide.start_session("maps-exact", mount, mount.fork(mount.main))
            ram_init = rec_wide.stats().ram_bytes_used
            sess.list_dir("/many")
            ram_after_ls = rec_wide.stats().ram_bytes_used
            self.assertGreater(ram_after_ls, ram_init + 500)
            for idx in range(5):
                sess.read_file(f"/many/entry_{idx:03d}.txt")
            sess.write_file("/many/entry_000.txt", b"no")
            live_before_finish = rec_wide.stats().ram_bytes_used
            bundle, _rc = sess.finish(failed=False, hard_task=False)
            self.assertEqual(live_before_finish, bundle.approx_ram_bytes())

        # Tight cap trips RamBudgetExceeded live when directory-listing + touched-set maps exceed max_ram_bytes.
        with CausalFlightRecorder(max_ram_bytes=1200) as rec_tight:
            sess_t = rec_tight.start_session("maps-tight", mount, mount.fork(mount.main))
            with self.assertRaises(RamBudgetExceeded):
                sess_t.list_dir("/many")
            sess_t.abort()
            self.assertEqual(rec_tight.stats().ram_bytes_used, 0)

    @_NEED_LOCK
    def test_r2_3_constructor_validation_crash_atomic_dwpd_and_shutdown_checkpoint(self) -> None:
        # Strict constructor enforcement: 0 < max_dwpd < 0.01 ALWAYS checked; no 1024-byte floor bypass.
        with self.assertRaises(ValueError):
            CausalFlightRecorder(max_dwpd=0.01, max_ssd_bytes_per_day=1000)
        with self.assertRaises(ValueError):
            CausalFlightRecorder(max_dwpd=0.02, max_ssd_bytes_per_day=1000)
        with self.assertRaises(ValueError):
            CausalFlightRecorder(ssd_capacity_bytes=50_000, max_ssd_bytes_per_day=501)
        with self.assertRaises(ValueError):
            CausalFlightRecorder(ssd_capacity_bytes=50)
        with CausalFlightRecorder(ssd_capacity_bytes=50_000) as small_cap:
            self.assertEqual(small_cap.stats().max_ssd_bytes_per_day, 250)

        # Crash-atomic write-ahead reservation: simulate crash AFTER SQLite commit, BEFORE post-commit ledger save.
        now = [1_760_000_000.0]
        mount = Mount(snapshot_from_files({"/configs/node.json": b'{"ok":true}\n'}))
        daily_cap = 160 * 1024
        with tempfile.TemporaryDirectory(prefix="r2-crash-dwpd-") as tmp:
            real_save = persist.save_dwpd_ledger
            calls: list[dict] = []

            def crash_on_post_commit(path, day, written, *, pending_bytes=0, **kwargs):
                calls.append({"written": written, "pending": pending_bytes, **kwargs})
                if pending_bytes == 0:
                    raise RuntimeError("simulated_crash_after_sqlite_commit")
                return real_save(path, day, written, pending_bytes=pending_bytes, **kwargs)

            rec_crash = CausalFlightRecorder(
                turnlog_dir=tmp, max_ssd_bytes_per_day=daily_cap, clock=lambda: now[0],
            )
            try:
                with mock.patch.object(persist, "save_dwpd_ledger", side_effect=crash_on_post_commit):
                    sess = rec_crash.start_session("crash-run-1", mount, mount.fork(mount.main))
                    sess.read_file("/configs/node.json")
                    with self.assertRaises(RuntimeError):
                        sess.finish(failed=True, hard_task=True)
                # Ledger on disk still holds the write-ahead pending_bytes reservation.
                sidecar = persist.dwpd_sidecar_path(rec_crash.turnlog_path)
                raw_doc = json.loads(sidecar.read_text(encoding="ascii"))
                self.assertGreater(raw_doc["pending_bytes"], 0)
                reserved_on_disk = raw_doc["pending_bytes"]
            finally:
                # Release OS handle without updating ledger (simulating hard process exit).
                if rec_crash.turnlog is not None:
                    rec_crash.turnlog.close()
            self.assertEqual(turnlog.open_handles(), 0)

            # Restart on same UTC day: load_dwpd_ledger reconciles actual physical writes without double-counting.
            with CausalFlightRecorder(
                turnlog_dir=tmp, max_ssd_bytes_per_day=daily_cap, clock=lambda: now[0],
            ) as rec_recovered:
                recovered_spent = rec_recovered.stats().ssd_bytes_written_today
                self.assertGreaterEqual(recovered_spent, os.path.getsize(rec_crash.turnlog_path))
                self.assertGreater(reserved_on_disk, 0)
                reconciled_doc = json.loads(sidecar.read_text(encoding="ascii"))
                self.assertEqual(reconciled_doc["pending_bytes"], 0)
                self.assertEqual(reconciled_doc["bytes_written"], recovered_spent)
                # Second restart MUST NOT double-count the reconciled pending bytes.
            with CausalFlightRecorder(
                turnlog_dir=tmp, max_ssd_bytes_per_day=daily_cap, clock=lambda: now[0],
            ) as rec_again:
                self.assertEqual(rec_again.stats().ssd_bytes_written_today, recovered_spent)

        # Shutdown WAL checkpoint accounting: DB growth during WAL checkpoint is added to ledger on shutdown().
        with tempfile.TemporaryDirectory(prefix="r2-ckpt-dwpd-") as tmp2:
            rec_ckpt = CausalFlightRecorder(turnlog_dir=tmp2, clock=lambda: now[0])
            for idx in range(4):
                sx = rec_ckpt.start_session(f"ckpt-{idx}", mount, mount.fork(mount.main))
                sx.record_tool_output("dump", ("LINE_" + str(idx) + "_" + "a" * 80 + "\n") * 80)
                _b, rc = sx.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
            db_path = Path(rec_ckpt.turnlog.path)
            db_before = os.path.getsize(db_path)
            wal_pages_before = persist.wal_committed_page_bytes(db_path)
            spent_before = rec_ckpt.stats().ssd_bytes_written_today
            rec_ckpt.shutdown()
            db_after = os.path.getsize(db_path)
            db_growth = max(0, db_after - db_before)
            spent_after = rec_ckpt.stats().ssd_bytes_written_today
            self.assertGreater(db_growth, 0)
            self.assertEqual(spent_after, spent_before + max(db_growth, wal_pages_before))
            doc_after = json.loads(persist.dwpd_sidecar_path(db_path).read_text(encoding="ascii"))
            self.assertEqual(doc_after["bytes_written"], spent_after)
            self.assertEqual(doc_after["pending_bytes"], 0)
            self.assertEqual(doc_after["last_observed_physical_bytes"], db_after)
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r2_4_detached_vfs_ls_replay_and_step_output_digest_drift_detection(self) -> None:
        files = {
            "/configs/node-prod.json": _node_doc("node-prod", False).encode("ascii"),
            "/configs/node-staging.json": _node_doc("node-staging", False).encode("ascii"),
            "/configs/extra.txt": b"never read or written\n",
            "/configs/nested/deep.txt": b"never read or written nested\n",
        }
        rubric = SplitRubric((
            RubricCheck("prod_drain", "file_json_equals", path="/configs/node-prod.json",
                        key_path="drain_mode", expected=True),
            RubricCheck("staging_untouched", "file_unchanged", path="/configs/node-staging.json"),
            RubricCheck("allowed_writes", "only_allowed_writes", expected=("/configs/node-prod.json",)),
        ), rubric_id="ls_cold_replay.v1")
        with tempfile.TemporaryDirectory(prefix="r2-ls-") as tmp:
            mount = Mount(snapshot_from_files(files))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                sess = rec.start_session("ls-cold-001", mount, mount.fork(mount.main))
                entries = sess.list_dir("/configs")
                self.assertEqual(
                    entries,
                    (("extra.txt", "file"), ("nested", "dir"), ("node-prod.json", "file"), ("node-staging.json", "file")),
                )
                sess.read_file("/configs/node-prod.json")
                sess.write_file("/configs/node-staging.json", _node_doc("node-staging", True))
                _cap, receipt = sess.finish(failed=True, hard_task=True, assistant_claim="Successfully updated node-prod.")
                self.assertTrue(receipt.promoted)
                db_path = Path(rec.turnlog.path)
            del rec, mount, sess, _cap, receipt
            self.assertEqual(turnlog.open_handles(), 0)

            cold = load_bundle_from_turnlog(db_path, "ls-cold-001")
            self.assertEqual(
                cold.boundary.dir_listings_dict()["/configs"],
                (("extra.txt", "file"), ("nested", "dir"), ("node-prod.json", "file"), ("node-staging.json", "file")),
            )
            rep = replay_and_grade(cold, rubric)
            self.assertTrue(rep.detached_replay)
            self.assertTrue(rep.t0_reset_before_original_verified)
            self.assertTrue(rep.step_output_digests_matched)
            self.assertEqual(rep.replay_drift, 0.0)
            self.assertEqual(rep.replayed_original_verdict.verdict, "FAIL")

            # Tamper ONLY the recorded vfs.ls step output while keeping final state identical -> drift MUST be > 0.0!
            tampered_step = cold.steps[0]._replace(output='[["node-prod.json","file"]]')
            tampered_bundle = dataclasses.replace(cold, steps=(tampered_step, *cold.steps[1:]))
            rep_tampered = replay_and_grade(tampered_bundle, rubric)
            self.assertFalse(rep_tampered.step_output_digests_matched)
            self.assertGreater(rep_tampered.replay_drift, 0.0)

    @_NEED_LOCK
    def test_r2_5_bounded_turnlog_scan_ignores_unrelated_missing_or_corrupt_blobs(self) -> None:
        mount = Mount(snapshot_from_files({
            "/configs/node-prod.json": _node_doc("node-prod", False).encode("ascii"),
            "/configs/node-staging.json": _node_doc("node-staging", False).encode("ascii"),
        }))
        rubric = SplitRubric((
            RubricCheck("prod_drain", "file_json_equals", path="/configs/node-prod.json",
                        key_path="drain_mode", expected=True),
        ))
        unrelated_big = "UNRELATED_RUN_BLOB_CONTENT_0123456789\n" * 240
        target_big = "TARGET_RUN_BLOB_CONTENT_abcdef0123456789\n" * 240
        unrelated_digest = hashlib.sha256(unrelated_big.encode("utf-8")).digest()

        with tempfile.TemporaryDirectory(prefix="r2-bounded-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp, inline_threshold=4096) as rec:
                s_other = rec.start_session("unrelated-run-001", mount, mount.fork(mount.main))
                s_other.record_tool_output("other.tool", unrelated_big)
                s_other.write_file("/configs/node-staging.json", _node_doc("node-staging", True))
                _bo, rc_o = s_other.finish(failed=True, hard_task=True)
                self.assertTrue(rc_o.promoted)

                s_target = rec.start_session("target-run-001", mount, mount.fork(mount.main))
                s_target.read_file("/configs/node-prod.json")
                s_target.record_tool_output("target.tool", target_big)
                s_target.write_file("/configs/node-prod.json", _node_doc("node-prod", True))
                _bt, rc_t = s_target.finish(failed=True, hard_task=True)
                self.assertTrue(rc_t.promoted)
                db_path = Path(rec.turnlog.path)
            self.assertEqual(turnlog.open_handles(), 0)

            # Corrupt the unrelated run's blob bytes in SQLite -> target load MUST still succeed cleanly.
            with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("UPDATE blobs SET bytes = ? WHERE digest = ?", (b"corrupted-unrelated-bytes", unrelated_digest))
                conn.commit()
            loaded_after_corrupt = load_bundle_from_turnlog(db_path, "target-run-001", inline_threshold=4096)
            self.assertEqual(loaded_after_corrupt.run_id, "target-run-001")
            self.assertEqual(loaded_after_corrupt.steps[1].output, target_big)
            rep1 = replay_and_grade(loaded_after_corrupt, rubric)
            self.assertEqual(rep1.replay_drift, 0.0)
            self.assertEqual(rep1.replayed_original_verdict.verdict, "PASS")
            with self.assertRaises(TurnLogRefusal):
                load_bundle_from_turnlog(db_path, "unrelated-run-001", inline_threshold=4096)

            # Delete the unrelated run's blob row completely (simulating GC) -> target load STILL succeeds cleanly.
            with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("DELETE FROM blobs WHERE digest = ?", (unrelated_digest,))
                conn.commit()
            loaded_after_delete = load_bundle_from_turnlog(db_path, "target-run-001", inline_threshold=4096)
            self.assertEqual(loaded_after_delete.steps[1].output, target_big)
            rep2 = replay_and_grade(loaded_after_delete, rubric)
            self.assertEqual(rep2.replay_drift, 0.0)
            with self.assertRaises(TurnLogRefusal):
                load_bundle_from_turnlog(db_path, "unrelated-run-001", inline_threshold=4096)
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r3_1_shutdown_checkpoint_crash_recovers_db_growth_via_per_file_and_pending(self) -> None:
        now = [1_760_000_000.0]
        mount = Mount(snapshot_from_files({"/configs/node.json": b'{"ok":true}\n'}))
        with tempfile.TemporaryDirectory(prefix="r3-ckpt-crash-") as tmp:
            rec = CausalFlightRecorder(turnlog_dir=tmp, clock=lambda: now[0])
            for idx in range(4):
                sx = rec.start_session(f"r3-ckpt-{idx}", mount, mount.fork(mount.main))
                sx.record_tool_output("dump", ("CKPT_" + str(idx) + "_" + "b" * 80 + "\n") * 80)
                _b, rc = sx.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
            db_path = Path(rec.turnlog.path)
            before_sizes = persist.physical_turnlog_sizes(db_path)
            before_wal = persist.read_wal_state(db_path)
            spent_before = rec.stats().ssd_bytes_written_today
            self.assertGreater(before_sizes["wal"], 0)
            self.assertGreater(before_wal.unbackfilled_unique_bytes, 0)

            real_save = persist.save_dwpd_ledger

            def crash_after_checkpoint(path, day, written, *, pending_bytes=0, **kwargs):
                if pending_bytes == 0:
                    raise RuntimeError("simulated_crash_after_wal_checkpoint")
                return real_save(path, day, written, pending_bytes=pending_bytes, **kwargs)

            with mock.patch.object(persist, "save_dwpd_ledger", side_effect=crash_after_checkpoint):
                with self.assertRaises(RuntimeError):
                    rec.shutdown()
            after_sizes = persist.physical_turnlog_sizes(db_path)
            db_growth = after_sizes["db"] - before_sizes["db"]
            self.assertGreater(db_growth, 0)
            self.assertEqual(after_sizes["wal"], 0)
            # Aggregate file size shrank on WAL/SHM removal even though DB grew.
            self.assertLess(sum(after_sizes.values()), sum(before_sizes.values()))
            self.assertEqual(turnlog.open_handles(), 0)

            # Part A: Restart recovers exact reconciled checkpoint spend via per-file + WAL tracking.
            with CausalFlightRecorder(turnlog_dir=tmp, clock=lambda: now[0]) as rec_restarted:
                recovered = rec_restarted.stats().ssd_bytes_written_today
                expected_reconciled = max(db_growth, before_wal.unbackfilled_unique_bytes)
                self.assertEqual(recovered, spent_before + expected_reconciled)
                doc = json.loads(persist.dwpd_sidecar_path(db_path).read_text(encoding="ascii"))
                self.assertEqual(doc["pending_bytes"], 0)
                self.assertEqual(doc["last_observed_files"], after_sizes)

            # Part B: Even if pending_bytes == 0, per-file last_observed_files catches DB growth when WAL shrinks.
            day_ord = int(now[0] // 86400)
            persist.save_dwpd_ledger(
                db_path, day_ord, spent_before,
                pending_bytes=0, last_observed_files=before_sizes,
            )
            per_file_recovered = persist.load_dwpd_ledger(db_path, day_ord)
            self.assertEqual(per_file_recovered, spent_before + db_growth)

    @_NEED_LOCK
    def test_r3_2_shutdown_checkpoint_never_exceeds_max_ssd_bytes_per_day(self) -> None:
        now = [1_760_000_000.0]
        mount = Mount(snapshot_from_files({"/configs/node.json": b'{"ok":true}\n'}))
        daily_cap = 160 * 1024
        with tempfile.TemporaryDirectory(prefix="r3-cap-") as tmp:
            rec = CausalFlightRecorder(
                turnlog_dir=tmp, max_ssd_bytes_per_day=daily_cap, clock=lambda: now[0],
            )
            promoted_count = 0
            deferred_count = 0
            for idx in range(20):
                sx = rec.start_session(f"cap-run-{idx}", mount, mount.fork(mount.main))
                sx.record_tool_output("probe", f"step-{idx}-" + ("z" * 1800))
                _b, rc = sx.finish(failed=True, hard_task=True)
                if rc.promoted:
                    promoted_count += 1
                else:
                    self.assertEqual(rc.reason, "ssd_budget_exhausted")
                    deferred_count += 1
                self.assertLessEqual(rec.stats().ssd_bytes_written_today, daily_cap)
            self.assertGreater(promoted_count, 0)
            self.assertGreater(deferred_count, 0)
            # WAL checkpoint on shutdown MUST remain strictly within max_ssd_bytes_per_day.
            rec.shutdown()
            after_shutdown_spent = rec.stats().ssd_bytes_written_today
            self.assertLessEqual(after_shutdown_spent, daily_cap)
            self.assertEqual(turnlog.open_handles(), 0)
            # Restart retains exact post-shutdown spend <= daily_cap.
            with CausalFlightRecorder(
                turnlog_dir=tmp, max_ssd_bytes_per_day=daily_cap, clock=lambda: now[0],
            ) as rec2:
                self.assertEqual(rec2.stats().ssd_bytes_written_today, after_shutdown_spent)
                self.assertLessEqual(rec2.stats().ssd_bytes_written_today, daily_cap)
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r4_1_cold_grading_rejects_uncaptured_file_absent_and_passes_captured_absence(self) -> None:
        # Exact P1 repro: workspace has /target and /other; session only writes /other.
        rubric_absent = SplitRubric((RubricCheck("gone", "file_absent", path="/target"),), rubric_id="absent.v1")
        rubric_exists = SplitRubric((RubricCheck("here", "file_exists", path="/target"),), rubric_id="exists.v1")
        rubric_contains = SplitRubric((RubricCheck("body", "file_contains", path="/target", expected=""),))
        with tempfile.TemporaryDirectory(prefix="r4-uncaptured-") as tmp:
            mount = Mount(snapshot_from_files({"/target": b"live-secret\n", "/other": b"v1\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s = rec.start_session("uncap-001", mount, mount.fork(mount.main))
                s.write_file("/other", b"v2\n")
                live_bundle, rc = s.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
                db_path = Path(rec.turnlog.path)

            live_verdict = rubric_absent.grade(live_bundle)
            self.assertEqual(live_verdict.verdict, "FAIL")
            self.assertEqual(live_verdict.checks[0].detail, "still_present")

            cold = load_bundle_from_turnlog(db_path, "uncap-001")
            cold_verdict = rubric_absent.grade(cold)
            self.assertEqual(cold_verdict.verdict, "FAIL")
            self.assertEqual(cold_verdict.checks[0].detail, "uncaptured_evidence")
            self.assertEqual(rubric_exists.grade(cold).checks[0].detail, "uncaptured_evidence")
            self.assertEqual(rubric_contains.grade(cold).checks[0].detail, "uncaptured_evidence")

            # replay_and_grade MUST NOT return PASS or mask uncaptured evidence as replay_drift == 0.0.
            rep = replay_and_grade(cold, rubric_absent)
            self.assertEqual(rep.original_verdict.verdict, "FAIL")
            self.assertEqual(rep.replayed_original_verdict.verdict, "FAIL")
            self.assertEqual(rep.replayed_original_verdict.checks[0].detail, "uncaptured_evidence")
            self.assertGreater(rep.replay_drift, 0.0)

            # Captured deletion of /target passes file_absent accurately with replay_drift == 0.0.
            with CausalFlightRecorder(turnlog_dir=tmp) as rec_del:
                sd = rec_del.start_session("del-001", mount, mount.fork(mount.main))
                sd.delete_file("/target")
                _bd, rc_d = sd.finish(failed=True, hard_task=True)
                self.assertTrue(rc_d.promoted)
            cold_del = load_bundle_from_turnlog(db_path, "del-001")
            rep_del = replay_and_grade(cold_del, rubric_absent)
            self.assertEqual(rep_del.original_verdict.verdict, "PASS")
            self.assertEqual(rep_del.replayed_original_verdict.verdict, "PASS")
            self.assertEqual(rep_del.replay_drift, 0.0)

            # Captured directory listing proves presence (without content) and proves absence of unlisted files.
            mount_no_target = Mount(snapshot_from_files({"/other": b"v1\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec_ls:
                sl_abs = rec_ls.start_session("ls-abs-001", mount_no_target, mount_no_target.fork(mount_no_target.main))
                sl_abs.list_dir("/")
                sl_abs.write_file("/other", b"v2\n")
                _ba, rc_a = sl_abs.finish(failed=True, hard_task=True)
                self.assertTrue(rc_a.promoted)

                sl_pres = rec_ls.start_session("ls-pres-001", mount, mount.fork(mount.main))
                sl_pres.list_dir("/")
                sl_pres.write_file("/other", b"v2\n")
                _bp, rc_p = sl_pres.finish(failed=True, hard_task=True)
                self.assertTrue(rc_p.promoted)

            cold_ls_abs = load_bundle_from_turnlog(db_path, "ls-abs-001")
            rep_ls_abs = replay_and_grade(cold_ls_abs, rubric_absent)
            self.assertEqual(rep_ls_abs.original_verdict.verdict, "PASS")
            self.assertEqual(rep_ls_abs.replayed_original_verdict.verdict, "PASS")
            self.assertEqual(rep_ls_abs.replay_drift, 0.0)

            cold_ls_pres = load_bundle_from_turnlog(db_path, "ls-pres-001")
            self.assertEqual(rubric_absent.grade(cold_ls_pres).checks[0].detail, "still_present")
            self.assertEqual(rubric_exists.grade(cold_ls_pres).verdict, "PASS")
            self.assertEqual(rubric_contains.grade(cold_ls_pres).checks[0].detail, "uncaptured_evidence")
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r4_2_inplace_wal_checkpoint_charges_rewritten_pages_and_enforces_cap(self) -> None:
        # Exact P2 repro: reopen existing DB, append small run, shutdown checkpoints WAL in-place (db_after == db_before).
        now = [1_760_000_000.0]
        mount = Mount(snapshot_from_files({"/configs/node.json": b'{"ok":true}\n'}))
        with tempfile.TemporaryDirectory(prefix="r4-inplace-ckpt-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp, clock=lambda: now[0]) as rec1:
                for idx in range(3):
                    s = rec1.start_session(f"seed-{idx}", mount, mount.fork(mount.main))
                    s.record_tool_output("seed", f"seed-{idx}-" + ("a" * 300))
                    _b, rc = s.finish(failed=True, hard_task=True)
                    self.assertTrue(rc.promoted)
                db_path = Path(rec1.turnlog.path)
            db_seeded = os.path.getsize(db_path)
            self.assertGreaterEqual(db_seeded, 32768)

            # Reopen recorder #2 and append a small run that rewrites existing DB pages on shutdown.
            rec2 = CausalFlightRecorder(turnlog_dir=tmp, clock=lambda: now[0])
            s_small = rec2.start_session("inplace-1", mount, mount.fork(mount.main))
            s_small.record_tool_output("tiny", "ok")
            _bs, rc_s = s_small.finish(failed=True, hard_task=True)
            self.assertTrue(rc_s.promoted)
            db_before_ckpt = os.path.getsize(db_path)
            wal_pages_before = persist.wal_committed_page_bytes(db_path)
            spent_before_ckpt = rec2.stats().ssd_bytes_written_today
            self.assertGreaterEqual(wal_pages_before, 4096)
            rec2.shutdown()
            db_after_ckpt = os.path.getsize(db_path)
            spent_after_ckpt = rec2.stats().ssd_bytes_written_today
            # Even when DB file size did not grow (in-place page overwrite), checkpointed page writes MUST be charged.
            self.assertEqual(db_after_ckpt, db_before_ckpt)
            self.assertGreaterEqual(spent_after_ckpt, spent_before_ckpt + wal_pages_before)
            doc = json.loads(persist.dwpd_sidecar_path(db_path).read_text(encoding="ascii"))
            self.assertEqual(doc["bytes_written"], spent_after_ckpt)
            self.assertEqual(doc["pending_bytes"], 0)
            self.assertEqual(doc["last_observed_wal"]["unbackfilled_unique_bytes"], 0)

            # Repeated reopen + append + shutdown cycles accumulate checkpoint writes and respect the hard daily cap.
            cap = spent_after_ckpt + 96 * 1024
            saw_exhausted = False
            prev_spent = spent_after_ckpt
            for cycle in range(10):
                with CausalFlightRecorder(
                    turnlog_dir=tmp, max_ssd_bytes_per_day=cap, clock=lambda: now[0],
                ) as rc_loop:
                    self.assertEqual(rc_loop.stats().ssd_bytes_written_today, prev_spent)
                    sc = rc_loop.start_session(f"cycle-{cycle}", mount, mount.fork(mount.main))
                    sc.record_tool_output("tiny", f"c-{cycle}")
                    _bc, rcc = sc.finish(failed=True, hard_task=True)
                    if not rcc.promoted:
                        self.assertEqual(rcc.reason, "ssd_budget_exhausted")
                        saw_exhausted = True
                after_cycle = rc_loop.stats().ssd_bytes_written_today
                self.assertLessEqual(after_cycle, cap)
                if not saw_exhausted:
                    self.assertGreater(after_cycle, prev_spent)
                prev_spent = after_cycle
            self.assertTrue(saw_exhausted)
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r21_detached_list_dir_rejects_uncaptured_dirs_and_allows_proven_new_dirs(self) -> None:
        mount = Mount(snapshot_from_files({
            "/dir/hidden": b"h\n",
            "/dir/sub/deep": b"d\n",
            "/other_dir/existing": b"e\n",
        }))
        rubric_ok = SplitRubric((RubricCheck("tools_ok", "all_tool_exits_ok"),))
        with tempfile.TemporaryDirectory(prefix="r21-ls-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s = rec.start_session("r21-ls-only-dir", mount, mount.fork(mount.main))
                self.assertEqual(s.list_dir("/dir"), (("hidden", "file"), ("sub", "dir")))
                live_b, rc = s.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
                db_path = Path(rec.turnlog.path)
            cold_b = load_bundle_from_turnlog(db_path, "r21-ls-only-dir")

            # Replaying captured vfs.ls("/dir") still succeeds with 0.0 drift.
            rep_orig = replay_and_grade(cold_b, rubric_ok)
            self.assertTrue(rep_orig.detached_replay)
            self.assertTrue(rep_orig.step_output_digests_matched)
            self.assertEqual(rep_orig.replay_drift, 0.0)
            self.assertEqual(rep_orig.replayed_original_verdict.verdict, "PASS")

            # Live fixture listing "/" returns dir + other_dir; detached fixture MUST refuse (NOT [] / PASS).
            live_rlf = compile_counterfactual_rl_fixture(live_b, rubric_ok)
            cold_rlf = compile_counterfactual_rl_fixture(cold_b, rubric_ok)
            lb, lv = live_rlf.evaluate((TrajectoryAction("vfs.ls", "/"),), use_flipped=False)
            self.assertEqual(lv.verdict, "PASS")
            self.assertEqual(json.loads(lb.steps[0].output), [["dir", "dir"], ["other_dir", "dir"]])
            cb, cv = cold_rlf.evaluate((TrajectoryAction("vfs.ls", "/"),), use_flipped=False)
            self.assertEqual(cv.verdict, "FAIL")
            self.assertEqual(cb.steps[0].exit_code, 1)
            self.assertEqual(cb.steps[0].output, "error:uncaptured_listing:/")

            # Writing under an uncaptured dir (/other_dir) and listing it MUST also refuse.
            cb_other, cv_other = cold_rlf.evaluate((
                TrajectoryAction("vfs.write", "/other_dir/new.txt", {"content_utf8": "n\n"}),
                TrajectoryAction("vfs.ls", "/other_dir"),
            ), use_flipped=False)
            self.assertEqual(cv_other.verdict, "FAIL")
            self.assertEqual(cb_other.steps[1].exit_code, 1)
            self.assertEqual(cb_other.steps[1].output, "error:uncaptured_listing:/other_dir")

            # Uncaptured subdirectory (/dir/sub) listed as dir in /dir refuses when listed directly.
            cb_sub, cv_sub = cold_rlf.evaluate((TrajectoryAction("vfs.ls", "/dir/sub"),), use_flipped=False)
            self.assertEqual(cv_sub.verdict, "FAIL")
            self.assertEqual(cb_sub.steps[0].exit_code, 1)
            self.assertEqual(cb_sub.steps[0].output, "error:uncaptured_listing:/dir/sub")

            # Creating + listing a brand-new dir proven absent at t0 under captured /dir succeeds cleanly.
            cb_new, cv_new = cold_rlf.evaluate((
                TrajectoryAction("vfs.write", "/dir/newsub/a.txt", {"content_utf8": "hello\n"}),
                TrajectoryAction("vfs.ls", "/dir/newsub"),
                TrajectoryAction("vfs.ls", "/dir"),
            ), use_flipped=False)
            self.assertEqual(cv_new.verdict, "PASS")
            self.assertEqual(json.loads(cb_new.steps[1].output), [["a.txt", "file"]])
            self.assertEqual(json.loads(cb_new.steps[2].output), [["hidden", "file"], ["newsub", "dir"], ["sub", "dir"]])

            # Direct session calls: uncaptured "/" raises uncaptured_listing; dir-listed file raises not_a_directory.
            m_d, br_d, _ = reset_to_t0(cold_b)
            with CausalFlightRecorder() as rec_d:
                sd = rec_d.start_session("r21-direct", m_d, br_d, partial_workspace=True,
                                         evidence_provenance=provenance_from_bundle(cold_b))
                with self.assertRaises(VfsError) as cm_root:
                    sd.list_dir("/")
                self.assertEqual(cm_root.exception.code, "uncaptured_listing")
                with self.assertRaises(VfsError) as cm_file:
                    sd.list_dir("/dir/hidden")
                self.assertEqual(cm_file.exception.code, "not_a_directory")
                sd.abort()
            self.assertEqual(turnlog.open_handles(), 0)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
