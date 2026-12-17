"""Round-8 regression tests for raw WAL tail hashing, same-content crash recovery, O(1) session RAM, emptied-dir capture, and legacy v1 provenance hashes."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import struct
import tempfile
import tracemalloc
import unittest
from dataclasses import replace
from pathlib import Path

from recursion_core.events import hooks as events_hooks
from recursion_core.events import turnlog
from recursion_core.vfs import capture as vfs_capture
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount, VfsError
from recursion_core.workspace import _dwpd as dwpd
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace.flight_recorder import (
    CausalFlightRecorder,
    RamBudgetExceeded,
    load_bundle_from_turnlog,
)
from recursion_core.workspace.replay import (
    TrajectoryAction,
    compile_counterfactual_rl_fixture,
    execute_trajectory,
    provenance_from_bundle,
    replay_and_grade,
    reset_to_t0,
)
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric

_NEED_LOCK = unittest.skipIf(
    turnlog.fcntl is None and turnlog.msvcrt is None, "needs POSIX fcntl or Windows msvcrt file locking",
)


def _build_wal_bytes(
    page_size: int,
    frames: list[tuple[int, int, bytes]],
    *,
    salt1: int = 0x11223344,
    salt2: int = 0x55667788,
) -> bytearray:
    hdr_prefix = struct.pack(">6I", 0x377F0682, 3007000, page_size, 0, salt1, salt2)
    hc0, hc1 = dwpd.wal_checksum(hdr_prefix, 0, 0, big_endian=False)
    out = bytearray(hdr_prefix + struct.pack(">2I", hc0, hc1))
    s0, s1 = hc0, hc1
    for pgno, db_size, page_data in frames:
        assert len(page_data) == page_size
        f_prefix = struct.pack(">2I", pgno, db_size)
        s0, s1 = dwpd.wal_checksum(f_prefix, s0, s1, big_endian=False)
        s0, s1 = dwpd.wal_checksum(page_data, s0, s1, big_endian=False)
        out.extend(f_prefix)
        out.extend(struct.pack(">4I", salt1, salt2, s0, s1))
        out.extend(page_data)
    return out


class FlightRecorderRound8CureTests(unittest.TestCase):
    def test_r8_1_raw_uncommitted_wal_frame_overwrite_with_deferred_checksum_charged(self) -> None:
        pgsz, stride, day_ord = 512, 536, 20_510
        with tempfile.TemporaryDirectory(prefix="r8-raw-wal-") as tmp:
            db_path = Path(tmp) / "deferred.sqlite3"
            wal_path = Path(f"{db_path}-wal")
            db_path.write_bytes(b"\x00" * (4 * pgsz))

            # Frame 1 committed + Frame 2 spilled uncommitted (both valid checksums, same salt).
            raw_v1 = _build_wal_bytes(
                pgsz, [(2, 4, b"\x01" * pgsz), (3, 0, b"\x02" * pgsz)], salt1=19, salt2=29,
            )
            wal_path.write_bytes(bytes(raw_v1))
            f1, st1 = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            self.assertEqual((st1.committed_frames, st1.valid_frames), (1, 2))
            self.assertEqual(len(st1.tail_frame_hashes), 1)
            dwpd.save_dwpd_ledger(db_path, day_ord, 3000, last_observed_files=f1, last_observed_wal=st1)

            # Overwrite spilled frame 2's payload in place WITHOUT repairing its checksum (valid_frames drops 2 -> 1!).
            raw_v2 = bytearray(raw_v1)
            f2_payload_off = 32 + stride + 24
            raw_v2[f2_payload_off:f2_payload_off + pgsz] = b"\xEE" * pgsz
            wal_path.write_bytes(bytes(raw_v2))
            f2, st2 = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            self.assertEqual(f2["wal"], f1["wal"])
            self.assertEqual((st2.committed_frames, st2.valid_frames), (1, 1))
            self.assertEqual(dwpd.wal_write_bytes(st1, st2, f1, f2), stride)
            self.assertEqual(dwpd.load_dwpd_ledger(db_path, day_ord), 3000 + stride)
            # Re-reading unchanged state charges 0.
            self.assertEqual(dwpd.wal_write_bytes(st2, st2, f2, f2), 0)

            # Later commit repairs frame 2 checksum + db_size -> charges the real rewrite (1 * stride).
            raw_v3 = _build_wal_bytes(
                pgsz, [(2, 4, b"\x01" * pgsz), (3, 4, b"\xEE" * pgsz)], salt1=19, salt2=29,
            )
            wal_path.write_bytes(bytes(raw_v3))
            f3, st3 = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            self.assertEqual(st3.committed_frames, 2)
            self.assertEqual(dwpd.wal_write_bytes(st2, st3, f2, f3), stride)

    def test_r8_2_distinguishable_vs_same_content_mid_checkpoint_crash_recovery(self) -> None:
        pgsz, day_ord = 512, 20_511
        with tempfile.TemporaryDirectory(prefix="r8-same-vs-diff-") as tmp:
            # Case A: pg 1 different-content + pg 2 same-content; BOTH written + mtime advanced -> 1024B charged!
            db_a = Path(tmp) / "case_a.sqlite3"
            wal_a = Path(f"{db_a}-wal")
            db_a.write_bytes(b"\x11" * pgsz + b"\x22" * pgsz + b"\x00" * (2 * pgsz))
            wal_a.write_bytes(bytes(_build_wal_bytes(
                pgsz, [(1, 4, b"\xAA" * pgsz), (2, 4, b"\x22" * pgsz)], salt1=41, salt2=42,
            )))
            files_a, st_a = dwpd.physical_turnlog_sizes(db_a), dwpd.read_wal_state(db_a)
            hashes_a = dwpd.snapshot_db_page_hashes(db_a, st_a)
            mtime_a = dwpd.db_file_mtime_ns(db_a)
            dwpd.save_dwpd_ledger(
                db_a, day_ord, 4000, pending_bytes=2 * pgsz, pending_kind="checkpoint",
                last_observed_files=files_a, last_observed_wal=st_a,
                pending_page_hashes=hashes_a, pending_db_mtime_ns=mtime_a,
            )
            doc_a = json.loads(dwpd.dwpd_sidecar_path(db_a).read_text(encoding="ascii"))
            self.assertEqual(doc_a["pending_same_content_pgnos"], [2])
            with open(db_a, "r+b") as fh:
                fh.seek(0)
                fh.write(b"\xAA" * pgsz)
                fh.write(b"\x22" * pgsz)
            st_os_a = os.stat(db_a)
            if st_os_a.st_mtime_ns <= mtime_a:
                os.utime(db_a, ns=(st_os_a.st_atime_ns, mtime_a + 10_000_000))
            spent_a, rec_wal_a = dwpd.load_dwpd_state(db_a, day_ord)
            self.assertEqual(spent_a, 4000 + 2 * pgsz)
            self.assertEqual(rec_wal_a.mid_ckpt_charged, ((1, 1), (2, 2)))
            self.assertEqual(dwpd.newly_backfilled_page_bytes(rec_wal_a, rec_wal_a._replace(backfilled_frames=2)), 0)

            # Case B: pg 1 different-content NOT written + pg 2 same-content WRITTEN -> 512B now + 512B on resume!
            db_b = Path(tmp) / "case_b.sqlite3"
            wal_b = Path(f"{db_b}-wal")
            db_b.write_bytes(b"\x11" * pgsz + b"\x22" * pgsz + b"\x00" * (2 * pgsz))
            wal_b.write_bytes(bytes(_build_wal_bytes(
                pgsz, [(1, 4, b"\xAA" * pgsz), (2, 4, b"\x22" * pgsz)], salt1=43, salt2=44,
            )))
            files_b, st_b = dwpd.physical_turnlog_sizes(db_b), dwpd.read_wal_state(db_b)
            hashes_b = dwpd.snapshot_db_page_hashes(db_b, st_b)
            mtime_b = dwpd.db_file_mtime_ns(db_b)
            dwpd.save_dwpd_ledger(
                db_b, day_ord, 4000, pending_bytes=2 * pgsz, pending_kind="checkpoint",
                last_observed_files=files_b, last_observed_wal=st_b,
                pending_page_hashes=hashes_b, pending_db_mtime_ns=mtime_b,
            )
            with open(db_b, "r+b") as fh:
                fh.seek(pgsz)
                fh.write(b"\x22" * pgsz)
            st_os_b = os.stat(db_b)
            if st_os_b.st_mtime_ns <= mtime_b:
                os.utime(db_b, ns=(st_os_b.st_atime_ns, mtime_b + 10_000_000))
            spent_b, rec_wal_b = dwpd.load_dwpd_state(db_b, day_ord)
            self.assertEqual(spent_b, 4000 + pgsz)
            self.assertEqual(rec_wal_b.mid_ckpt_charged, ((2, 2),))
            # Completing checkpoint later charges ONLY the remaining 512B for pg 1 (zero double-charge).
            self.assertEqual(dwpd.newly_backfilled_page_bytes(rec_wal_b, rec_wal_b._replace(backfilled_frames=2)), pgsz)
            self.assertEqual(dwpd.newly_backfilled_page_bytes(rec_wal_b, dwpd.WalState()), pgsz)

    @_NEED_LOCK
    def test_r8_3_uncaptured_sibling_survives_and_emptied_ancestors_captured_for_delete_and_patch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="r8-sibling-") as tmp:
            # (a) /d/f + /d/g: ls("/") -> delete /d/f -> ls("/") MUST keep "d" without capturing /d.
            m_sib = Mount(snapshot_from_files({"/d/f": b"one\n", "/d/g": b"two\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s_sib = rec.start_session("sib-keep", m_sib, m_sib.fork(m_sib.main))
                self.assertEqual(s_sib.list_dir("/"), (("d", "dir"),))
                s_sib.delete_file("/d/f")
                self.assertEqual(s_sib.list_dir("/"), (("d", "dir"),))
                b_sib, rc_sib = s_sib.finish(failed=True, hard_task=True)
                self.assertTrue(rc_sib.promoted)
                self.assertNotIn("/d", b_sib.boundary.dir_listings_dict())

                # (b) /d/f only deleted via apply_patch: ls("/") -> apply_patch(delete /d/f) -> ls("/") returns ().
                m_patch = Mount(snapshot_from_files({"/d/f": b"sole\n"}))
                del_patch = "--- a/d/f\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-sole\n"
                s_p = rec.start_session("patch-empty-dir", m_patch, m_patch.fork(m_patch.main))
                self.assertEqual(s_p.list_dir("/"), (("d", "dir"),))
                s_p.apply_patch(del_patch)
                self.assertEqual(s_p.list_dir("/"), ())
                live_ram = rec.stats().ram_bytes_used - b_sib.approx_ram_bytes()
                b_p, rc_p = s_p.finish(failed=True, hard_task=True)
                self.assertTrue(rc_p.promoted)
                self.assertEqual(live_ram, b_p.approx_ram_bytes())
                self.assertEqual(b_p.boundary.dir_listings_dict().get("/d"), (("f", "file"),))
                db_path = Path(rec.turnlog.path)

            cold_sib = load_bundle_from_turnlog(db_path, "sib-keep")
            rep_sib = replay_and_grade(cold_sib, SplitRubric((RubricCheck("gone", "file_absent", path="/d/f"),)))
            self.assertTrue(rep_sib.step_output_digests_matched)
            self.assertEqual(rep_sib.replay_drift, 0.0)
            self.assertEqual(rep_sib.replayed_original_verdict.verdict, "PASS")

            cold_p = load_bundle_from_turnlog(db_path, "patch-empty-dir")
            rep_p = replay_and_grade(cold_p, SplitRubric((RubricCheck("gone", "file_absent", path="/d/f"),)))
            self.assertTrue(rep_p.step_output_digests_matched)
            self.assertEqual(rep_p.replay_drift, 0.0)
            self.assertEqual(rep_p.replayed_original_verdict.verdict, "PASS")
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r8_4_ten_thousand_file_workspace_uses_o1_session_init_ram(self) -> None:
        files = {f"/dir_{i // 100:03d}/f_{i:05d}.txt": b"x" for i in range(10_000)}
        mount = Mount(snapshot_from_files(files))
        with CausalFlightRecorder(max_ram_bytes=512) as rec:
            branch = mount.fork(mount.main)
            sess = rec.start_session("big-10k", mount, branch)
            self.assertFalse(hasattr(sess, "_t0_files"))
            self.assertEqual(sess._total_workspace_files, 10_000)
            self.assertLess(rec.stats().ram_bytes_used, 256)
            sess.abort()
            self.assertEqual(rec.stats().ram_bytes_used, 0)
        # Atomic RAM check: delete_file capturing deep emptied ancestors fails BEFORE branch mutation on OOM.
        deep_path = "/a/b/c/d/e/f/g/h/i/j/k/sole_file.txt"
        m_deep = Mount(snapshot_from_files({deep_path: b"x" * 200}))
        with CausalFlightRecorder(max_ram_bytes=512) as rec_tight:
            br_deep = m_deep.fork(m_deep.main)
            s_deep = rec_tight.start_session("deep-oom", m_deep, br_deep)
            with self.assertRaises(RamBudgetExceeded):
                s_deep.delete_file(deep_path)
            self.assertEqual(br_deep.generation, 0)
            self.assertEqual(br_deep.view().lookup(deep_path).data, b"x" * 200)
            s_deep.abort()
            self.assertEqual(rec_tight.stats().ram_bytes_used, 0)

    @_NEED_LOCK
    def test_r8_5_legacy_v1_provenance_boundary_hash_backward_compatible_and_tamper_rejected(self) -> None:
        secret = b"legacy-v1-secret\n"
        rubric = SplitRubric((RubricCheck("body", "file_contains", path="/target", expected="legacy-v1-secret"),))
        with tempfile.TemporaryDirectory(prefix="r8-v1-compat-") as tmp_src, \
                tempfile.TemporaryDirectory(prefix="r8-v1-leg-") as tmp_leg, \
                tempfile.TemporaryDirectory(prefix="r8-v1-bad-") as tmp_bad:
            mount = Mount(snapshot_from_files({"/target": secret, "/other": b"v1\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp_src) as rec_src:
                s = rec_src.start_session("v1-src", mount, mount.fork(mount.main))
                s.read_file("/target")
                s.write_file("/other", b"v2\n")
                _b, rc = s.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
                src_db = Path(rec_src.turnlog.path)
            cold_1 = load_bundle_from_turnlog(src_db, "v1-src")
            m1, b1, _ = reset_to_t0(cold_1)
            empty_rep = execute_trajectory(
                m1, b1, (), run_id="v1-empty", ambient_boundary=cold_1.ambient_boundary,
                failed=True, hard_task=True, partial_workspace=True,
                source_provenance=provenance_from_bundle(cold_1),
            )
            # Build legacy v1 turns whose boundary_pre_hash/boundary_post_hash were computed with provenance=None.
            legacy_turns = persist.build_tbw1_turns(empty_rep)
            empty_tree_digest = persist.compute_touched_tree_digest({}, {})
            legacy_turns[-1]["payload"]["boundary_pre_hash"] = empty_tree_digest
            legacy_turns[-1]["payload"]["boundary_post_hash"] = empty_tree_digest
            tl_leg = events_hooks.open_turnlog(tmp_leg)
            try:
                tl_leg.append_turns(legacy_turns)
                leg_db = Path(tl_leg.path)
            finally:
                tl_leg.close()

            loaded_leg = load_bundle_from_turnlog(leg_db, "v1-empty")
            _ml, bl, _hl = reset_to_t0(loaded_leg)
            self.assertEqual(bl.view().lookup("/target").data, secret)
            rep_leg = replay_and_grade(loaded_leg, rubric, corrected_actions=(TrajectoryAction(tool="vfs.cat", path="/target"),))
            self.assertTrue(rep_leg.t0_reset_before_original_verified)
            self.assertEqual(rep_leg.replay_drift, 0.0)
            self.assertEqual(rep_leg.replayed_original_verdict.verdict, "PASS")
            self.assertEqual(rep_leg.original_post_state_hash, rep_leg.replayed_original_post_state_hash)
            self.assertEqual(rep_leg.corrected_verdict.verdict, "PASS")

            # Tampered hash MUST still be rejected with boundary_pre_hash_mismatch.
            tampered_turns = persist.build_tbw1_turns(empty_rep)
            tampered_turns[-1]["payload"]["boundary_pre_hash"] = hashlib.sha256(b"tampered").hexdigest()
            tl_bad = events_hooks.open_turnlog(tmp_bad)
            try:
                tl_bad.append_turns(tampered_turns)
                bad_db = Path(tl_bad.path)
            finally:
                tl_bad.close()
            with self.assertRaisesRegex(ValueError, "boundary_pre_hash_mismatch"):
                load_bundle_from_turnlog(bad_db, "v1-empty")
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r9_streaming_tree_digest_and_o1_tracemalloc_peak_on_10k_files(self) -> None:
        files = {f"/dir_{i // 100:03d}/f_{i:05d}.txt": b"x" for i in range(10_000)}
        mount = Mount(snapshot_from_files(files))
        base_branch = mount.fork(mount.main)
        mut_branch = mount.fork(mount.main)
        mut_branch.commit({"/dir_050/f_05000.txt": b"mutated-overlay-bytes"}, mut_branch.generation)
        mut_view = mut_branch.view()
        self.assertEqual(mut_view.tree_digest(), vfs_capture.tree_digest(list(mut_view.items())))
        self.assertEqual(base_branch.view().tree_digest(), mount.base.tree_digest)

        with CausalFlightRecorder(max_ram_bytes=512) as rec:
            for label, branch in (("base-10k", base_branch), ("overlay-10k", mut_branch)):
                tracemalloc.start()
                try:
                    sess = rec.start_session(label, mount, branch)
                    _cur, peak = tracemalloc.get_traced_memory()
                finally:
                    tracemalloc.stop()
                self.assertLess(peak, 64 * 1024)
                self.assertEqual(sess._total_workspace_files, 10_000)
                sess.abort()
            self.assertEqual(rec.stats().ram_bytes_used, 0)

    @_NEED_LOCK
    def test_r10_1_side_blob_run_id_ref_cold_load_and_replay(self) -> None:
        long_id = "run-12345678901234567890"
        other_long_id = "other-99999999999999999999"
        mount = Mount(snapshot_from_files({"/app/cfg.txt": b"before\n"}))
        rubric = SplitRubric((RubricCheck("cfg", "file_contains", path="/app/cfg.txt", expected="after"),))
        with tempfile.TemporaryDirectory(prefix="r10-runid-ref-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp, inline_threshold=16) as rec:
                s_other = rec.start_session(other_long_id, mount, mount.fork(mount.main))
                s_other.write_file("/app/cfg.txt", b"unrelated\n")
                self.assertTrue(s_other.finish(failed=True, hard_task=True)[1].promoted)

                s_target = rec.start_session(long_id, mount, mount.fork(mount.main))
                s_target.read_file("/app/cfg.txt")
                s_target.write_file("/app/cfg.txt", b"after\n")
                orig_bundle, rc = s_target.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
                db_path = Path(rec.turnlog.path)
            self.assertEqual(turnlog.open_handles(), 0)
            # Remove unrelated run_id blob row to verify target cold-load never hydrates unrelated run_id refs.
            other_digest = hashlib.sha256(other_long_id.encode("utf-8")).digest()
            with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("DELETE FROM blobs WHERE digest = ?", (other_digest,))
                conn.commit()
            loaded = load_bundle_from_turnlog(db_path, long_id, inline_threshold=16)
            self.assertEqual(loaded.run_id, long_id)
            self.assertEqual(len(loaded.steps), len(orig_bundle.steps))
            self.assertEqual(loaded.boundary.content_blobs, orig_bundle.boundary.content_blobs)
            rep = replay_and_grade(loaded, rubric)
            self.assertEqual(rep.replay_drift, 0.0)
            self.assertTrue(rep.step_output_digests_matched)
            self.assertEqual(rep.replayed_original_verdict.verdict, "PASS")
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r10_2_live_and_detached_replay_preserve_failed_vfs_steps(self) -> None:
        mount = Mount(snapshot_from_files({"/app.txt": b"ok\n"}))
        bad_patch = "--- a/app.txt\n+++ b/app.txt\n@@ -1,1 +1,1 @@\n-WRONG\n+NEW\n"
        rubric = SplitRubric((
            RubricCheck("app_ok", "file_contains", path="/app.txt", expected="ok"),
            RubricCheck("tools_ok", "all_tool_exits_ok"),
        ))
        with CausalFlightRecorder() as rec:
            sess = rec.start_session("live-failed-vfs", mount, mount.fork(mount.main))
            sess.record_tool_output("vfs.cat", "error:not_found:/missing", path="/missing",
                                    args={"path": "/missing"}, exit_code=1)
            sess.record_tool_output("vfs.cat", "missing file /missing", path="/missing",
                                    args={"path": "/missing"}, exit_code=1)
            sess.record_tool_output("vfs.ls", "error:not_found:/no_such_dir", path="/no_such_dir",
                                    args={"path": "/no_such_dir"}, exit_code=1)
            sess.record_tool_output("vfs.apply_patch", "error:context_mismatch:None", path=None,
                                    args={"patch": bad_patch}, exit_code=1)
            live_bundle, _rc = sess.finish(failed=True, hard_task=True)
        rep = replay_and_grade(live_bundle, rubric)
        self.assertTrue(rep.t0_reset_before_original_verified)
        self.assertTrue(rep.step_output_digests_matched)
        self.assertEqual(rep.replay_drift, 0.0)
        self.assertEqual(rep.replayed_original_verdict.verdict, "FAIL")
        fixture = compile_counterfactual_rl_fixture(live_bundle, rubric)
        _fb, f_verdict = fixture.evaluate((TrajectoryAction(tool="vfs.cat", path="/app.txt"),), use_flipped=True)
        self.assertEqual(f_verdict.verdict, "PASS")

        # If /missing unexpectedly EXISTS on replay when recorded step had exit_code=1, drift MUST be > 0.0.
        m_present = Mount(snapshot_from_files({"/app.txt": b"ok\n", "/missing": b"exists-now\n"}))
        rep_drift = execute_trajectory(
            m_present, m_present.fork(m_present.main),
            (TrajectoryAction(tool="vfs.cat", path="/missing", args={"path": "/missing"},
                              output="error:not_found:/missing", exit_code=1),),
            run_id="unexpected-ok", ambient_boundary=live_bundle.ambient_boundary,
        )
        self.assertEqual(rep_drift.steps[0].exit_code, 0)
        self.assertEqual(rep_drift.steps[0].output, "exists-now\n")

    @_NEED_LOCK
    def test_r11_failed_vfs_prerequisites_cold_replay_and_strict_canonical_error(self) -> None:
        mount = Mount(snapshot_from_files({"/app.txt": b"original\n", "/blocker": b"file-blocks-dir\n"}))
        bad_patch = "--- a/app.txt\n+++ b/app.txt\n@@ -1,1 +1,1 @@\n-WRONG\n+NEW\n"
        prose_err = "error: file /missing does not exist"
        rubric = SplitRubric((
            RubricCheck("app_ok", "file_contains", path="/app.txt", expected="original"),
            RubricCheck("tools_ok", "all_tool_exits_ok"),
        ))
        with tempfile.TemporaryDirectory(prefix="r11-failed-prereqs-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                sess = rec.start_session("r11-failed-cold", mount, mount.fork(mount.main))
                sess.record_tool_output("vfs.apply_patch", "error:context_mismatch:None", path=None,
                                        args={"patch": bad_patch}, exit_code=1)
                sess.record_tool_output("vfs.write", "error:not_a_directory:/blocker/child", path="/blocker/child",
                                        args={"path": "/blocker/child", "content_utf8": "nope\n"}, exit_code=1)
                sess.record_tool_output("vfs.cat", prose_err, path="/missing",
                                        args={"path": "/missing"}, exit_code=1)
                live_bundle, rc = sess.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
                db_path = Path(rec.turnlog.path)
            self.assertIn("/app.txt", live_bundle.boundary.read_pre_values)
            self.assertIn("/blocker", live_bundle.boundary.read_pre_values)

            # Live replay preserves prose_err verbatim and achieves replay_drift == 0.0.
            live_rep = replay_and_grade(live_bundle, rubric)
            self.assertEqual(live_rep.replay_drift, 0.0)
            self.assertTrue(live_rep.step_output_digests_matched)

            # Cold detached replay reproduces context_mismatch (NOT not_found), blocker conflict, and prose_err verbatim.
            cold = load_bundle_from_turnlog(db_path, "r11-failed-cold")
            cold_rep = replay_and_grade(cold, rubric)
            self.assertTrue(cold_rep.detached_replay)
            self.assertTrue(cold_rep.t0_reset_before_original_verified)
            self.assertTrue(cold_rep.step_output_digests_matched)
            self.assertEqual(cold_rep.replay_drift, 0.0)
            self.assertEqual(cold_rep.replayed_original_verdict.verdict, "FAIL")
            # Confirm exact prose_err was NOT rewritten to error:not_found:/missing.
            m_c, b_c, _ = reset_to_t0(cold)
            rep_exec = execute_trajectory(
                m_c, b_c, (TrajectoryAction(tool="vfs.cat", path="/missing", args={"path": "/missing"},
                                            output=prose_err, exit_code=1),),
                run_id="r11-prose-check", ambient_boundary=cold.ambient_boundary,
                partial_workspace=True, source_provenance=provenance_from_bundle(cold),
            )
            self.assertEqual(rep_exec.steps[0].output, prose_err)
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r12_surviving_dir_witness_case_peers_search_budget_and_single_head_read(self) -> None:
        # 1. Surviving directory witness after deleting /d/a + base ancestor case-conflict /Dir/a vs /dir/new.
        m1 = Mount(snapshot_from_files({"/d/a": b"a\n", "/d/b": b"b\n", "/Dir/a": b"dir\n"}))
        rub1 = SplitRubric((RubricCheck("tools_ok", "all_tool_exits_ok"),))
        with CausalFlightRecorder() as rec:
            sess = rec.start_session("r12-dir-case", m1, m1.fork(m1.main))
            sess.delete_file("/d/a")
            sess.record_tool_output("vfs.write", "error:is_a_directory:/d", path="/d",
                                    args={"path": "/d", "content_utf8": "x"}, exit_code=1)
            sess.record_tool_output("vfs.write", "error:case_conflict:/dir/new", path="/dir/new",
                                    args={"path": "/dir/new", "content_utf8": "x"}, exit_code=1)
            b1, _ = sess.finish(failed=True, hard_task=True)
        self.assertIn("/d/b", b1.boundary.read_pre_values)
        self.assertIn("/Dir/a", b1.boundary.read_pre_values)
        detached_b1 = replace(b1, t0_mount=None, t0_head=None)
        rep1 = replay_and_grade(detached_b1, rub1)
        self.assertEqual(rep1.replay_drift, 0.0)
        self.assertTrue(rep1.step_output_digests_matched)

        # 2. Overlay case-conflict /Name vs /name.
        m2 = Mount(snapshot_from_files({"/seed.txt": b"seed\n"}))
        br2 = m2.fork(m2.main)
        br2.commit({"/Name": b"overlay\n"}, expected_generation=0)
        with CausalFlightRecorder() as rec:
            sess = rec.start_session("r12-overlay-case", m2, br2)
            sess.record_tool_output("vfs.write", "error:case_conflict:/name", path="/name",
                                    args={"path": "/name", "content_utf8": "x"}, exit_code=1)
            b2, _ = sess.finish(failed=True, hard_task=True)
        self.assertIn("/Name", b2.boundary.read_pre_values)
        rep2 = replay_and_grade(replace(b2, t0_mount=None, t0_head=None), rub1)
        self.assertEqual(rep2.replay_drift, 0.0)

        # 3. Root vfs.search byte_budget failure (> 1 MiB) reproduces cleanly on detached replay.
        m3 = Mount(snapshot_from_files({"/big.bin": b"x" * (1024 * 1024 + 1)}))
        with CausalFlightRecorder(max_ram_bytes=8 * 1024 * 1024) as rec:
            sess = rec.start_session("r12-search-budget", m3, m3.fork(m3.main))
            sess.record_tool_output("vfs.search", "error:byte_budget:/", path="/",
                                    args={"pattern": "abc", "prefix": "/"}, exit_code=1)
            b3, _ = sess.finish(failed=True, hard_task=True)
        self.assertIn("/big.bin", b3.boundary.read_pre_values)
        rep3 = replay_and_grade(replace(b3, t0_mount=None, t0_head=None), rub1)
        self.assertEqual(rep3.replay_drift, 0.0)

        # 4. Single branch.head snapshot read on RecordedSession.__init__.
        m4 = Mount(snapshot_from_files({"/a.txt": b"a\n"}))
        br4 = m4.fork(m4.main)
        with CausalFlightRecorder() as rec:
            sess = rec.start_session("r12-single-head", m4, br4)
            self.assertIs(sess.t0_head, sess._t0_view.head)
            sess.abort()

    @_NEED_LOCK
    def test_r13_1_lossy_run_id_sanitization_avoids_turn_id_collisions(self) -> None:
        self.assertNotEqual(persist.sanitize_turn_id("batch/a", "s1"), persist.sanitize_turn_id("batch:a", "s1"))
        self.assertNotEqual(persist.sanitize_turn_id("a//b", "s1"), persist.sanitize_turn_id("a/b", "s1"))
        self.assertNotEqual(persist.sanitize_turn_id("-a", "s1"), persist.sanitize_turn_id("a", "s1"))
        mount = Mount(snapshot_from_files({"/app/val.txt": b"init\n"}))
        with tempfile.TemporaryDirectory(prefix="r13-turnid-uniq-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s1 = rec.start_session("batch/a", mount, mount.fork(mount.main))
                s1.write_file("/app/val.txt", b"slash\n")
                b1, rc1 = s1.finish(failed=True, hard_task=True)
                self.assertTrue(rc1.promoted)

                s2 = rec.start_session("batch:a", mount, mount.fork(mount.main))
                s2.write_file("/app/val.txt", b"colon\n")
                b2, rc2 = s2.finish(failed=True, hard_task=True)
                self.assertTrue(rc2.promoted)
                self.assertNotEqual(b1.steps[0].turn_id, b2.steps[0].turn_id)
                db_path = Path(rec.turnlog.path)

            for rid, expected in (("batch/a", "slash"), ("batch:a", "colon")):
                loaded = load_bundle_from_turnlog(db_path, rid)
                self.assertEqual(loaded.run_id, rid)
                rep = replay_and_grade(loaded, SplitRubric((RubricCheck("v", "file_contains", path="/app/val.txt", expected=expected),)))
                self.assertEqual(rep.replay_drift, 0.0)
                self.assertEqual(rep.replayed_original_verdict.verdict, "PASS")
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r13_2_search_captures_full_scanned_scope_for_counterfactual_replay(self) -> None:
        mount = Mount(snapshot_from_files({"/a": b"hidden\n", "/b": b"needle\n"}))
        rubric = SplitRubric((RubricCheck("b_ok", "file_contains", path="/b", expected="needle"),))
        cf_action = (TrajectoryAction(tool="vfs.search", path="/", args={"pattern": "hidden", "prefix": "/"}),)
        with tempfile.TemporaryDirectory(prefix="r13-search-scope-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s = rec.start_session("r13-search", mount, mount.fork(mount.main))
                res = s.search_files("needle", prefix="/")
                self.assertEqual([m.name for m in res.matches], ["/b"])
                live_b, rc = s.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)

                # Separate session that only lists "/" without searching or reading /a.
                s_un = rec.start_session("r13-uncap-search", mount, mount.fork(mount.main))
                s_un.list_dir("/")
                s_un.write_file("/b", b"v2\n")
                self.assertTrue(s_un.finish(failed=True, hard_task=True)[1].promoted)
                db_path = Path(rec.turnlog.path)

            self.assertIn("/a", live_b.boundary.read_pre_values)
            self.assertIn("/b", live_b.boundary.read_pre_values)
            cold_b = load_bundle_from_turnlog(db_path, "r13-search")
            self.assertEqual(replay_and_grade(cold_b, rubric).replay_drift, 0.0)

            # Counterfactual search for "hidden" returns /a identically on BOTH live and detached bundles.
            live_m, live_br, _ = reset_to_t0(live_b)
            live_cf = execute_trajectory(live_m, live_br, cf_action, run_id="cf-live", ambient_boundary=live_b.ambient_boundary)
            cold_m, cold_br, _ = reset_to_t0(cold_b)
            cold_cf = execute_trajectory(
                cold_m, cold_br, cf_action, run_id="cf-cold", ambient_boundary=cold_b.ambient_boundary,
                partial_workspace=True, source_provenance=provenance_from_bundle(cold_b),
            )
            self.assertEqual(json.loads(live_cf.steps[0].output), [{"line": 1, "name": "/a", "text": "hidden"}])
            self.assertEqual(cold_cf.steps[0].output, live_cf.steps[0].output)

            # Detached search over a prefix with uncaptured files fails with uncaptured_search_scope (never silent []).
            cold_un = load_bundle_from_turnlog(db_path, "r13-uncap-search")
            un_m, un_br, _ = reset_to_t0(cold_un)
            with CausalFlightRecorder() as rec_chk:
                s_chk = rec_chk.start_session(
                    "chk-uncap", un_m, un_br, partial_workspace=True,
                    evidence_provenance=provenance_from_bundle(cold_un),
                )
                with self.assertRaises(VfsError) as ctx:
                    s_chk.search_files("hidden", prefix="/")
                self.assertEqual(ctx.exception.code, "uncaptured_search_scope")
                s_chk.abort()
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r14_partial_replay_enforces_captured_dir_and_file_ancestor_write_conflicts(self) -> None:
        mount = Mount(snapshot_from_files({"/dir/hidden": b"h\n", "/seen": b"s\n", "/file_anc": b"f\n"}))
        create_dir_patch = "--- /dev/null\n+++ b/dir\n@@ -0,0 +1,1 @@\n+replacement\n"
        with tempfile.TemporaryDirectory(prefix="r14-partial-conflicts-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s = rec.start_session("r14-conflicts", mount, mount.fork(mount.main))
                s.list_dir("/")
                s.read_file("/seen")
                _b, rc = s.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
                db_path = Path(rec.turnlog.path)

            cold = load_bundle_from_turnlog(db_path, "r14-conflicts")
            cm, cbr, _ = reset_to_t0(cold)
            with CausalFlightRecorder() as rec_p:
                sp = rec_p.start_session(
                    "r14-replay", cm, cbr, partial_workspace=True,
                    evidence_provenance=provenance_from_bundle(cold),
                )
                with self.assertRaises(VfsError) as ctx_dir:
                    sp.write_file("/dir", b"replacement\n")
                self.assertEqual(ctx_dir.exception.code, "is_a_directory")
                with self.assertRaises(VfsError) as ctx_patch:
                    sp.apply_patch(create_dir_patch)
                self.assertEqual(ctx_patch.exception.code, "is_a_directory")
                with self.assertRaises(VfsError) as ctx_anc:
                    sp.write_file("/file_anc/child", b"nope\n")
                self.assertEqual(ctx_anc.exception.code, "not_a_directory")
                self.assertEqual(cbr.generation, 0)
                sp.abort()
            self.assertEqual(turnlog.open_handles(), 0)

    @_NEED_LOCK
    def test_r15_deleted_listed_file_raises_not_found_and_non_ascii_run_id_fixture(self) -> None:
        mount = Mount(snapshot_from_files({"/a": b"hello\n"}))
        rubric_del = SplitRubric((RubricCheck("gone", "file_absent", path="/a"),))
        with tempfile.TemporaryDirectory(prefix="r15-del-cat-") as tmp:
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s = rec.start_session("r15-del-cat", mount, mount.fork(mount.main))
                s.list_dir("/")
                s.delete_file("/a")
                s.record_tool_output("vfs.cat", "error:not_found:/a", path="/a", args={"path": "/a"}, exit_code=1)
                _b, rc = s.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
                db_path = Path(rec.turnlog.path)
            cold = load_bundle_from_turnlog(db_path, "r15-del-cat")
            rep = replay_and_grade(cold, rubric_del)
            self.assertTrue(rep.detached_replay)
            self.assertTrue(rep.step_output_digests_matched)
            self.assertEqual(rep.replay_drift, 0.0)
            self.assertEqual(rep.replayed_original_verdict.verdict, "PASS")

        # Non-ASCII run_id compiles CounterfactualRLFixture cleanly via UTF-8 hashing.
        with CausalFlightRecorder() as rec_u:
            su = rec_u.start_session("run-\u00e9", mount, mount.fork(mount.main))
            su.read_file("/a")
            bu, _ = su.finish(failed=True, hard_task=True)
        rubric_u = SplitRubric((RubricCheck("a_ok", "file_contains", path="/a", expected="hello"),))
        fixture = compile_counterfactual_rl_fixture(bu, rubric_u, flip_feature_flags={"utf8_ok": True})
        self.assertTrue(fixture.fixture_id.startswith("rlf-"))
        _fb, fv = fixture.evaluate((TrajectoryAction(tool="vfs.cat", path="/a"),), use_flipped=True)
        self.assertEqual(fv.verdict, "PASS")
        self.assertEqual(turnlog.open_handles(), 0)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
