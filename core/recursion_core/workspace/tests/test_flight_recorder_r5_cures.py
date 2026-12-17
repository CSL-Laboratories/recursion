"""Round-5 regression tests for partial replay provenance, WAL checksums/unique pages, backfill tracking, and crash safety."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path

from recursion_core.events import turnlog
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _dwpd as dwpd
from recursion_core.workspace import _persistence as persist
from recursion_core.workspace.flight_recorder import (
    CausalFlightRecorder,
    load_bundle_from_turnlog,
)
from recursion_core.workspace.replay import (
    TrajectoryAction,
    execute_trajectory,
    provenance_from_bundle,
    replay_and_grade,
    reset_to_t0,
)
from recursion_core.workspace.split_rubric import RubricCheck, SplitRubric


def _build_wal_bytes(
    page_size: int,
    frames: list[tuple[int, int, bytes]],
    *,
    big_endian: bool = False,
    salt1: int = 0x11223344,
    salt2: int = 0x55667788,
) -> bytearray:
    """Construct a valid SQLite WAL binary with exact header and cumulative frame checksums."""
    magic = 0x377F0683 if big_endian else 0x377F0682
    hdr_prefix = struct.pack(">6I", magic, 3007000, page_size, 0, salt1, salt2)
    hc0, hc1 = dwpd.wal_checksum(hdr_prefix, 0, 0, big_endian=big_endian)
    out = bytearray(hdr_prefix + struct.pack(">2I", hc0, hc1))
    s0, s1 = hc0, hc1
    for pgno, db_size, page_data in frames:
        assert len(page_data) == page_size
        f_prefix = struct.pack(">2I", pgno, db_size)
        s0, s1 = dwpd.wal_checksum(f_prefix, s0, s1, big_endian=big_endian)
        s0, s1 = dwpd.wal_checksum(page_data, s0, s1, big_endian=big_endian)
        out.extend(f_prefix)
        out.extend(struct.pack(">4I", salt1, salt2, s0, s1))
        out.extend(page_data)
    return out


class FlightRecorderRound5CureTests(unittest.TestCase):
    def test_r5_1_partial_replay_provenance_ls_cat_and_empty_trajectory(self) -> None:
        secret = b"real-target-content\n"
        secret_sha = hashlib.sha256(secret).hexdigest()
        empty_sha = hashlib.sha256(b"").hexdigest()
        rubric_absent = SplitRubric((RubricCheck("gone", "file_absent", path="/target"),))
        rubric_empty_digest = SplitRubric((RubricCheck("empty", "file_digest_equals", path="/target", expected=empty_sha),))
        rubric_real_content = SplitRubric((
            RubricCheck("contains", "file_contains", path="/target", expected="real-target"),
            RubricCheck("digest", "file_digest_equals", path="/target", expected=secret_sha),
        ))

        with tempfile.TemporaryDirectory(prefix="r5-prov-") as tmp:
            mount = Mount(snapshot_from_files({"/target": secret, "/other": b"v1\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                # (a) Capture ONLY /other (neither /target nor / directory listing captured).
                s_a = rec.start_session("prov-a", mount, mount.fork(mount.main))
                s_a.write_file("/other", b"v2\n")
                _ba, rc_a = s_a.finish(failed=True, hard_task=True)
                self.assertTrue(rc_a.promoted)

                # (b) Capture /target ONLY via dir_listings (list_dir("/"), never read_file("/target")).
                s_b = rec.start_session("prov-b", mount, mount.fork(mount.main))
                s_b.list_dir("/")
                s_b.write_file("/other", b"v2\n")
                _bb, rc_b = s_b.finish(failed=True, hard_task=True)
                self.assertTrue(rc_b.promoted)

                # (c) Capture /target real content bytes via read_file("/target").
                s_c = rec.start_session("prov-c", mount, mount.fork(mount.main))
                s_c.read_file("/target")
                s_c.write_file("/other", b"v2\n")
                _bc, rc_c = s_c.finish(failed=True, hard_task=True)
                self.assertTrue(rc_c.promoted)
                db_path = Path(rec.turnlog.path)
            self.assertEqual(turnlog.open_handles(), 0)

            # (a) Corrected trajectory calling ls("/") against partial VFS MUST NOT prove /target absent.
            cold_a = load_bundle_from_turnlog(db_path, "prov-a")
            rep_a = replay_and_grade(
                cold_a, rubric_absent,
                corrected_actions=(TrajectoryAction(tool="vfs.ls", path="/"),),
            )
            self.assertEqual(rep_a.corrected_verdict.verdict, "FAIL")
            self.assertEqual(rep_a.corrected_verdict.checks[0].detail, "uncaptured_evidence")

            # (b) Path known only via dir_listings is NEVER materialized as fake b"" in replay VFS.
            cold_b = load_bundle_from_turnlog(db_path, "prov-b")
            _m_b, branch_b, _h_b = reset_to_t0(cold_b)
            self.assertIsNone(branch_b.view().lookup("/target"))
            rep_b = replay_and_grade(
                cold_b, rubric_empty_digest,
                corrected_actions=(TrajectoryAction(tool="vfs.cat", path="/target"),),
            )
            self.assertEqual(rep_b.corrected_verdict.verdict, "FAIL")
            self.assertEqual(rep_b.corrected_verdict.checks[0].detail, "uncaptured_evidence")
            # Original trajectory replaying ls("/") STILL succeeds with replay_drift == 0.0 against rubric_other.
            rubric_other = SplitRubric((RubricCheck("other_ok", "file_contains", path="/other", expected="v2"),))
            rep_b_ls = replay_and_grade(cold_b, rubric_other)
            self.assertEqual(rep_b_ls.replay_drift, 0.0)
            self.assertTrue(rep_b_ls.step_output_digests_matched)

            # (c) Captured /target content evidence persists across an EMPTY corrected trajectory.
            cold_c = load_bundle_from_turnlog(db_path, "prov-c")
            rep_c = replay_and_grade(cold_c, rubric_real_content, corrected_actions=())
            self.assertEqual(rep_c.corrected_verdict.verdict, "PASS")
            self.assertEqual(rep_c.corrected_verdict.rubric_score, 1.0)
            self.assertEqual(rep_c.replay_drift, 0.0)

    def test_r5_2_wal_unique_pages_and_checksum_validation_le_and_be(self) -> None:
        pgsz = 512
        for big_endian in (False, True):
            with tempfile.TemporaryDirectory(prefix="r5-wal-") as tmp:
                db_path = Path(tmp) / "synth.sqlite3"
                wal_path = Path(f"{db_path}-wal")

                # (a) 3 committed 512B frames all updating page #2 -> 1 unique page = 512B (NOT 1536B).
                frames_dup = [
                    (2, 2, bytes([1]) * pgsz),
                    (2, 2, bytes([2]) * pgsz),
                    (2, 2, bytes([3]) * pgsz),
                ]
                wal_bytes = _build_wal_bytes(pgsz, frames_dup, big_endian=big_endian)
                wal_path.write_bytes(wal_bytes)
                st = dwpd.read_wal_state(db_path)
                self.assertEqual(st.committed_frames, 3)
                self.assertEqual(dwpd.wal_committed_page_bytes(db_path), 512)

                # (b) Corrupted header checksum -> 0 valid bytes.
                bad_hdr = bytearray(wal_bytes)
                bad_hdr[31] ^= 0xFF
                wal_path.write_bytes(bad_hdr)
                self.assertEqual(dwpd.wal_committed_page_bytes(db_path), 0)

                # (c) Corrupted frame-1 checksum -> stops immediately (0 valid bytes).
                bad_f1_ck = bytearray(wal_bytes)
                bad_f1_ck[32 + 20] ^= 0x01
                wal_path.write_bytes(bad_f1_ck)
                self.assertEqual(dwpd.wal_committed_page_bytes(db_path), 0)

                # (d) Corrupted frame-1 page payload byte -> stops immediately (0 valid bytes).
                bad_f1_data = bytearray(wal_bytes)
                bad_f1_data[32 + 24 + 7] ^= 0x80
                wal_path.write_bytes(bad_f1_data)
                self.assertEqual(dwpd.wal_committed_page_bytes(db_path), 0)

                # (e) Valid frame 1 (page 2) + corrupted frame 2 (page 3) -> stops at frame 2 (only 512B).
                two_pages = _build_wal_bytes(
                    pgsz, [(2, 3, bytes([4]) * pgsz), (3, 3, bytes([5]) * pgsz)], big_endian=big_endian,
                )
                wal_path.write_bytes(two_pages)
                self.assertEqual(dwpd.wal_committed_page_bytes(db_path), 1024)
                corrupt_f2 = bytearray(two_pages)
                corrupt_f2[32 + (24 + pgsz) + 24] ^= 0x01
                wal_path.write_bytes(corrupt_f2)
                self.assertEqual(dwpd.wal_committed_page_bytes(db_path), 512)

    def test_r5_3_partial_checkpoint_retained_wal_advances_backfilled_frames(self) -> None:
        now = [1_760_000_000.0]
        mount = Mount(snapshot_from_files({"/configs/node.json": b'{"ok":true}\n'}))
        with tempfile.TemporaryDirectory(prefix="r5-partial-ckpt-") as tmp:
            rec = CausalFlightRecorder(turnlog_dir=tmp, clock=lambda: now[0])
            for idx in range(3):
                s = rec.start_session(f"pckpt-{idx}", mount, mount.fork(mount.main))
                s.record_tool_output("dump", f"pckpt-{idx}-" + ("k" * 1200))
                _b, rc = s.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
            db_path = Path(rec.turnlog.path)
            wal_path = Path(f"{db_path}-wal")
            wal_size_before = os.path.getsize(wal_path)
            wal_before = dwpd.read_wal_state(db_path)
            spent_before = rec.stats().ssd_bytes_written_today
            self.assertEqual(wal_before.backfilled_frames, 0)
            self.assertGreater(wal_before.unbackfilled_unique_bytes, 0)

            # Run PASSIVE checkpoint from an external connection: backfills DB pages while RETAINING -wal file.
            with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                busy, log_frames, ckpt_frames = conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            self.assertEqual((busy, ckpt_frames), (0, log_frames))
            self.assertGreater(ckpt_frames, 0)
            self.assertEqual(os.path.getsize(wal_path), wal_size_before)
            self.assertEqual(dwpd.read_wal_state(db_path).backfilled_frames, ckpt_frames)
            # Recorder immediately detects newly backfilled unique pages and charges them once.
            spent_after_partial = rec.stats().ssd_bytes_written_today
            self.assertEqual(spent_after_partial, spent_before + wal_before.unbackfilled_unique_bytes)
            # Subsequent shutdown does NOT double-charge already-backfilled frames.
            rec.shutdown()
            self.assertEqual(rec.stats().ssd_bytes_written_today, spent_after_partial)
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r5_4_crash_before_checkpoint_clears_reservation_without_double_charging(self) -> None:
        now = [1_760_000_000.0]
        day_ord = int(now[0] // 86400)
        mount = Mount(snapshot_from_files({"/configs/node.json": b'{"ok":true}\n'}))
        with tempfile.TemporaryDirectory(prefix="r5-crash-pre-") as tmp:
            rec = CausalFlightRecorder(turnlog_dir=tmp, clock=lambda: now[0])
            for idx in range(3):
                s = rec.start_session(f"precrash-{idx}", mount, mount.fork(mount.main))
                s.record_tool_output("dump", f"precrash-{idx}-" + ("m" * 1000))
                _b, rc = s.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
            db_path = Path(rec.turnlog.path)
            before_sizes = dwpd.physical_turnlog_sizes(db_path)
            before_wal = dwpd.read_wal_state(db_path)
            spent_before = rec.stats().ssd_bytes_written_today
            self.assertGreater(before_wal.unbackfilled_unique_bytes, 0)

            # Simulate crash AFTER write-ahead checkpoint reservation but BEFORE checkpoint ran on disk.
            dwpd.save_dwpd_ledger(db_path, day_ord, spent_before, pending_bytes=before_sizes["wal"],
                                  pending_kind="checkpoint", last_observed_files=before_sizes, last_observed_wal=before_wal)
            self.assertEqual(dwpd.load_dwpd_ledger(db_path, day_ord), spent_before)
            cleared_doc = json.loads(dwpd.dwpd_sidecar_path(db_path).read_text(encoding="ascii"))
            self.assertEqual((cleared_doc["pending_bytes"], cleared_doc["bytes_written"]), (0, spent_before))
            # Now the real shutdown checkpoint runs and charges those writes ONCE (not twice).
            rec.shutdown()
            db_growth = max(0, dwpd.physical_turnlog_sizes(db_path)["db"] - before_sizes["db"])
            expected_once = max(db_growth, before_wal.unbackfilled_unique_bytes)
            self.assertEqual(rec.stats().ssd_bytes_written_today, spent_before + expected_once)
            with CausalFlightRecorder(turnlog_dir=tmp, clock=lambda: now[0]) as rec2:
                self.assertEqual(rec2.stats().ssd_bytes_written_today, spent_before + expected_once)
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r5_5_strict_less_than_0_01_dwpd_constructor_boundary(self) -> None:
        with self.assertRaises(ValueError):
            CausalFlightRecorder(ssd_capacity_bytes=10_000_000, max_ssd_bytes_per_day=100_000)
        with self.assertRaises(ValueError):
            CausalFlightRecorder(ssd_capacity_bytes=10_000_000, max_dwpd=0.01)
        with CausalFlightRecorder(ssd_capacity_bytes=10_000_000, max_ssd_bytes_per_day=99_999) as ok_rec:
            self.assertEqual(ok_rec.stats().max_ssd_bytes_per_day, 99_999)
            self.assertLess(ok_rec.stats().dwpd_ceiling, 0.01)

    def test_r6_1_provenance_attached_before_submit_and_persisted_across_cold_reload(self) -> None:
        secret = b"real-secret-payload\n"
        secret_sha = hashlib.sha256(secret).hexdigest()
        rubric_absent = SplitRubric((RubricCheck("gone", "file_absent", path="/target"),))
        rubric_content = SplitRubric((
            RubricCheck("contains", "file_contains", path="/target", expected="real-secret"),
            RubricCheck("digest", "file_digest_equals", path="/target", expected=secret_sha),
        ))
        with tempfile.TemporaryDirectory(prefix="r6-prov-src-") as tmp_src, tempfile.TemporaryDirectory(prefix="r6-prov-rep-") as tmp_rep:
            mount = Mount(snapshot_from_files({"/target": secret, "/other": b"v1\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp_src) as rec_src:
                s1 = rec_src.start_session("src-only-other", mount, mount.fork(mount.main))
                s1.write_file("/other", b"v2\n")
                _b1, rc1 = s1.finish(failed=True, hard_task=True)
                self.assertTrue(rc1.promoted)

                s2 = rec_src.start_session("src-read-target", mount, mount.fork(mount.main))
                s2.read_file("/target")
                s2.write_file("/other", b"v2\n")
                _b2, rc2 = s2.finish(failed=True, hard_task=True)
                self.assertTrue(rc2.promoted)
                src_db = Path(rec_src.turnlog.path)

            # Part A: Source captured only /other; detached replay runs ls("/") inside a persisting recorder.
            cold_1 = load_bundle_from_turnlog(src_db, "src-only-other")
            m1, b1, _ = reset_to_t0(cold_1)
            with CausalFlightRecorder(turnlog_dir=tmp_rep) as rec_rep:
                rep_bundle = execute_trajectory(
                    m1, b1, (TrajectoryAction(tool="vfs.ls", path="/"),), run_id="rep-ls-root",
                    ambient_boundary=cold_1.ambient_boundary, recorder=rec_rep, failed=True, hard_task=True,
                    partial_workspace=True, source_provenance=provenance_from_bundle(cold_1),
                )
                cached_bundle, rep_db = rec_rep.recent_bundles()[-1], Path(rec_rep.turnlog.path)
            cold_rep_1 = load_bundle_from_turnlog(rep_db, "rep-ls-root")
            for candidate in (rep_bundle, cached_bundle, cold_rep_1):
                verdict = rubric_absent.grade(candidate)
                self.assertEqual((verdict.verdict, verdict.checks[0].detail), ("FAIL", "uncaptured_evidence"))
            # Part B: Source captured /target content; empty detached replay persists & reloads provenance blobs cleanly.
            cold_2 = load_bundle_from_turnlog(src_db, "src-read-target")
            m2, b2, _ = reset_to_t0(cold_2)
            with CausalFlightRecorder(turnlog_dir=tmp_rep) as rec_rep2:
                rep_empty = execute_trajectory(
                    m2, b2, (), run_id="rep-empty-keep-target", ambient_boundary=cold_2.ambient_boundary,
                    recorder=rec_rep2, failed=True, hard_task=True,
                    partial_workspace=True, source_provenance=provenance_from_bundle(cold_2),
                )
                cached_empty = rec_rep2.recent_bundles()[-1]
            cold_rep_2 = load_bundle_from_turnlog(rep_db, "rep-empty-keep-target")
            for candidate in (rep_empty, cached_empty, cold_rep_2):
                verdict = rubric_content.grade(candidate)
                self.assertEqual((verdict.verdict, verdict.rubric_score), ("PASS", 1.0))
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r6_2_retained_wal_space_reuse_charges_rewritten_frames_without_file_growth(self) -> None:
        pgsz = 512
        stride = 24 + pgsz
        retained_size = 32 + 2 * stride
        with tempfile.TemporaryDirectory(prefix="r6-wal-reuse-") as tmp:
            db_path = Path(tmp) / "reuse.sqlite3"
            wal_path = Path(f"{db_path}-wal")
            db_path.write_bytes(b"\x00" * (4 * pgsz))

            # Write 1 committed frame padded to retained_size (simulating retained 2-frame WAL file).
            w1_raw = _build_wal_bytes(pgsz, [(2, 4, b"\x01" * pgsz)], salt1=100, salt2=200)
            wal_path.write_bytes(bytes(w1_raw) + b"\x00" * (retained_size - len(w1_raw)))
            files_1, st_1 = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            self.assertEqual(files_1["wal"], retained_size)
            self.assertEqual(st_1.committed_frames, 1)

            # Advance committed_frames 1 -> 2 within same salt generation at CONSTANT file size.
            w2_raw = _build_wal_bytes(pgsz, [(2, 4, b"\x01" * pgsz), (3, 4, b"\x02" * pgsz)], salt1=100, salt2=200)
            wal_path.write_bytes(bytes(w2_raw))
            files_2, st_2 = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            self.assertEqual(files_2["wal"], retained_size)
            self.assertEqual(dwpd.wal_write_bytes(st_1, st_2, files_1, files_2), stride)

            # Restart WAL with new salt generation writing 1 frame into retained space at CONSTANT file size.
            w3_raw = _build_wal_bytes(pgsz, [(4, 4, b"\x03" * pgsz)], salt1=101, salt2=201)
            wal_path.write_bytes(bytes(w3_raw) + b"\xFF" * (retained_size - len(w3_raw)))
            files_3, st_3 = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            self.assertEqual(files_3["wal"], retained_size)
            self.assertEqual(dwpd.wal_write_bytes(st_2, st_3, files_2, files_3), 32 + stride)

    def test_r6_3_sum_independent_wal_shm_and_db_checkpoint_writes(self) -> None:
        pgsz = 512
        stride = 24 + pgsz  # 536; header + 1 frame = 568
        day_ord = 20_500
        with tempfile.TemporaryDirectory(prefix="r6-sum-indep-") as tmp:
            db_path = Path(tmp) / "sum.sqlite3"
            wal_path = Path(f"{db_path}-wal")
            db_path.write_bytes(b"\x00" * (4 * pgsz))

            # Prior state: 1 unbackfilled 512B page in WAL gen (1, 10), wal file = 568B.
            wal_path.write_bytes(bytes(_build_wal_bytes(pgsz, [(2, 4, b"\x0A" * pgsz)], salt1=1, salt2=10)))
            files_prev, st_prev = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            dwpd.save_dwpd_ledger(db_path, day_ord, 1000, last_observed_files=files_prev, last_observed_wal=st_prev)

            # Transition: page 2 checkpointed in-place (db size unchanged) AND WAL restarted in-place with 1 new frame.
            wal_path.write_bytes(bytes(_build_wal_bytes(pgsz, [(3, 4, b"\x0B" * pgsz)], salt1=2, salt2=20)))
            files_cur, st_cur = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            self.assertEqual(files_cur["db"], files_prev["db"])
            self.assertEqual(files_cur["wal"], files_prev["wal"])
            # 568B WAL write + 512B in-place DB checkpoint = 1080B (NOT max(568, 512) == 568!).
            self.assertEqual(dwpd.combined_physical_writes(files_prev, files_cur, st_prev, st_cur), 568 + 512)
            # Independent SHM growth is also summed cleanly.
            files_with_shm = {**files_cur, "shm": files_prev["shm"] + 4096}
            self.assertEqual(dwpd.combined_physical_writes(files_prev, files_with_shm, st_prev, st_cur), 568 + 4096 + 512)
            # Ledger recovery reconciles the exact 1080B sum.
            self.assertEqual(dwpd.load_dwpd_ledger(db_path, day_ord), 1000 + 1080)

    def test_r6_4_mid_checkpoint_db_page_overwrite_detected_without_double_charging(self) -> None:
        pgsz = 512
        day_ord = 20_501
        with tempfile.TemporaryDirectory(prefix="r6-mid-ckpt-") as tmp:
            db_path = Path(tmp) / "midckpt.sqlite3"
            wal_path = Path(f"{db_path}-wal")
            db_path.write_bytes(b"\x11" * (4 * pgsz))
            wal_path.write_bytes(bytes(_build_wal_bytes(
                pgsz, [(2, 4, b"\x22" * pgsz), (3, 4, b"\x33" * pgsz)], salt1=77, salt2=88,
            )))
            files_0, wal_0 = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            hashes_0 = dwpd.snapshot_db_page_hashes(db_path, wal_0)
            self.assertEqual(sorted(hashes_0.keys()), ["2", "3"])

            # Case A: True crash BEFORE any DB page write -> 0 bytes charged, reservation cleared.
            dwpd.save_dwpd_ledger(db_path, day_ord, 5000, pending_bytes=1024, pending_kind="checkpoint",
                                  last_observed_files=files_0, last_observed_wal=wal_0, pending_page_hashes=hashes_0)
            spent_a, wal_a = dwpd.load_dwpd_state(db_path, day_ord)
            self.assertEqual((spent_a, wal_a.mid_ckpt_charged), (5000, ()))
            # Case B: Crash MID-checkpoint after overwriting page 2 in-place (nBackfill still 0, DB size unchanged).
            dwpd.save_dwpd_ledger(db_path, day_ord, 5000, pending_bytes=1024, pending_kind="checkpoint",
                                  last_observed_files=files_0, last_observed_wal=wal_0, pending_page_hashes=hashes_0)
            with open(db_path, "r+b") as fh:
                fh.seek((2 - 1) * pgsz)
                fh.write(b"\x22" * pgsz)
            spent_mid, wal_mid = dwpd.load_dwpd_state(db_path, day_ord)
            self.assertEqual((spent_mid, wal_mid.mid_ckpt_charged), (5000 + pgsz, ((2, 1),)))
            self.assertEqual((wal_mid.unbackfilled_pgnos, wal_mid.unbackfilled_unique_bytes), ((3,), pgsz))
            # Completing checkpoint later (same WAL gen advancing nBackfill 0 -> 2, or TRUNCATE) charges ONLY page 3.
            self.assertEqual(dwpd.newly_backfilled_page_bytes(wal_mid, wal_mid._replace(backfilled_frames=2)), pgsz)
            self.assertEqual(dwpd.newly_backfilled_page_bytes(wal_mid, dwpd.WalState()), pgsz)
            wal_redirty = dwpd.WalState(77, 88, pgsz, (2, 3, 2), backfilled_frames=3, mid_ckpt_charged=wal_mid.mid_ckpt_charged)
            self.assertEqual(dwpd.newly_backfilled_page_bytes(wal_mid, wal_redirty), 2 * pgsz)

    def test_r6_5_reader_limited_checkpoint_skips_superseded_pages_beyond_backfill(self) -> None:
        pgsz = 512
        # Frames (2, 2): reader pins backfill at 1, then releases to 2 -> 0 + 512 = 512B (NOT 1024B).
        w0 = dwpd.WalState(10, 20, pgsz, (2, 2), backfilled_frames=0)
        w1 = dwpd.WalState(10, 20, pgsz, (2, 2), backfilled_frames=1)
        w2 = dwpd.WalState(10, 20, pgsz, (2, 2), backfilled_frames=2)
        self.assertEqual(dwpd.newly_backfilled_page_bytes(w0, w1), 0)
        self.assertEqual(dwpd.newly_backfilled_page_bytes(w1, w2), 512)

        # Interleaved frames (2, 3, 2): 0->1 copies 0B, 1->2 copies page 3 (512B), 2->3 copies page 2 (512B).
        m0 = dwpd.WalState(10, 20, pgsz, (2, 3, 2), backfilled_frames=0)
        m1 = dwpd.WalState(10, 20, pgsz, (2, 3, 2), backfilled_frames=1)
        m2 = dwpd.WalState(10, 20, pgsz, (2, 3, 2), backfilled_frames=2)
        m3 = dwpd.WalState(10, 20, pgsz, (2, 3, 2), backfilled_frames=3)
        self.assertEqual(dwpd.newly_backfilled_page_bytes(m0, m1), 0)
        self.assertEqual(dwpd.newly_backfilled_page_bytes(m1, m2), 512)
        self.assertEqual(dwpd.newly_backfilled_page_bytes(m2, m3), 512)

        # Real SQLite verification: reader pinned between two updates to the same row/page.
        with tempfile.TemporaryDirectory(prefix="r6-sqlite-reader-") as tmp:
            db_path = Path(tmp) / "pinned.sqlite3"
            with contextlib.closing(sqlite3.connect(str(db_path))) as wconn, \
                    contextlib.closing(sqlite3.connect(str(db_path))) as rconn:
                wconn.execute("PRAGMA journal_mode=WAL")
                wconn.execute("PRAGMA wal_autocheckpoint=0")
                wconn.execute("CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT)")
                wconn.execute("INSERT INTO kv VALUES (1, 'v0')")
                wconn.commit()
                wconn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                # Tx 1 updates row 1 -> WAL frame(s) for table leaf page.
                wconn.execute("UPDATE kv SET v = 'v1' WHERE k = 1")
                wconn.commit()
                # Pin reader at snapshot after Tx 1.
                rconn.execute("BEGIN")
                self.assertEqual(rconn.execute("SELECT v FROM kv WHERE k = 1").fetchone()[0], "v1")
                # Tx 2 updates the SAME row 1 -> supersedes the same page in a later WAL frame.
                wconn.execute("UPDATE kv SET v = 'v2' WHERE k = 1")
                wconn.commit()
                st_before = dwpd.read_wal_state(db_path)
                self.assertGreater(st_before.committed_frames, 1)
                self.assertEqual(st_before.unique_committed_bytes, st_before.page_size)
                # Reader-limited PASSIVE checkpoint advances nBackfill partially, skipping superseded page.
                wconn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                st_pinned = dwpd.read_wal_state(db_path)
                charge_pinned = dwpd.newly_backfilled_page_bytes(st_before, st_pinned)
                self.assertEqual(charge_pinned, 0)
                # Release reader and complete checkpoint -> charges the single unique page ONCE.
                rconn.rollback()
                wconn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                st_done = dwpd.read_wal_state(db_path)
                charge_done = dwpd.newly_backfilled_page_bytes(st_pinned, st_done)
                self.assertEqual(charge_pinned + charge_done, st_before.unique_committed_bytes)

    def test_r6_6_deleting_last_child_prunes_empty_virtual_dir_on_cold_replay(self) -> None:
        cases = (
            ("prune-single", {"/d/f": b"hello\n"}, ("/", "/d"), "/d/f", ()),
            ("prune-nested", {"/a/b/c.txt": b"nested\n"}, ("/", "/a", "/a/b"), "/a/b/c.txt", ()),
            ("keep-sibling", {"/d/f": b"one\n", "/d/g": b"two\n"}, ("/", "/d"), "/d/f", (("d", "dir"),)),
        )
        with tempfile.TemporaryDirectory(prefix="r6-dir-prune-") as tmp:
            for run_id, init_files, ls_dirs, del_path, expected_root_after in cases:
                mount = Mount(snapshot_from_files(init_files))
                with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                    s = rec.start_session(run_id, mount, mount.fork(mount.main))
                    for d in ls_dirs:
                        s.list_dir(d)
                    s.delete_file(del_path)
                    root_after = s.list_dir("/")
                    self.assertEqual(root_after, expected_root_after)
                    _b, rc = s.finish(failed=True, hard_task=True)
                    self.assertTrue(rc.promoted)
                    db_path = Path(rec.turnlog.path)
                cold = load_bundle_from_turnlog(db_path, run_id)
                rubric = SplitRubric((RubricCheck("gone", "file_absent", path=del_path),))
                rep = replay_and_grade(cold, rubric)
                self.assertTrue(rep.detached_replay)
                self.assertTrue(rep.step_output_digests_matched)
                self.assertEqual(rep.replay_drift, 0.0)
                self.assertEqual(rep.replayed_original_verdict.verdict, "PASS")
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r7_1_provenance_only_contents_restored_in_second_detached_replay(self) -> None:
        secret = b"provenance-secret-bytes\n"
        rubric = SplitRubric((RubricCheck("body", "file_contains", path="/target", expected="provenance-secret"),))
        with tempfile.TemporaryDirectory(prefix="r7-prov-cat-") as tmp_src, tempfile.TemporaryDirectory(prefix="r7-prov-rep-") as tmp_rep:
            mount = Mount(snapshot_from_files({"/target": secret, "/other": b"v1\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp_src) as rec_src:
                s = rec_src.start_session("r7-src", mount, mount.fork(mount.main))
                s.read_file("/target")
                s.write_file("/other", b"v2\n")
                _b, rc = s.finish(failed=True, hard_task=True)
                self.assertTrue(rc.promoted)
                src_db = Path(rec_src.turnlog.path)
            cold_1 = load_bundle_from_turnlog(src_db, "r7-src")
            m1, b1, _ = reset_to_t0(cold_1)
            with CausalFlightRecorder(turnlog_dir=tmp_rep) as rec_rep:
                execute_trajectory(
                    m1, b1, (), run_id="r7-empty", ambient_boundary=cold_1.ambient_boundary,
                    recorder=rec_rep, failed=True, hard_task=True,
                    partial_workspace=True, source_provenance=provenance_from_bundle(cold_1),
                )
                rep_db = Path(rec_rep.turnlog.path)
            cold_2 = load_bundle_from_turnlog(rep_db, "r7-empty")
            m2, b2, _ = reset_to_t0(cold_2)
            self.assertEqual(b2.view().lookup("/target").data, secret)
            cat_bundle = execute_trajectory(
                m2, b2, (TrajectoryAction(tool="vfs.cat", path="/target"),),
                run_id="r7-cat", ambient_boundary=cold_2.ambient_boundary,
                partial_workspace=True, source_provenance=provenance_from_bundle(cold_2),
            )
            self.assertEqual(cat_bundle.steps[0].exit_code, 0)
            self.assertEqual(cat_bundle.steps[0].output, secret.decode("utf-8"))
            rep2 = replay_and_grade(cold_2, rubric, corrected_actions=(TrajectoryAction(tool="vfs.cat", path="/target"),))
            self.assertEqual(rep2.replay_drift, 0.0)
            self.assertEqual(rep2.corrected_verdict.verdict, "PASS")
            self.assertEqual(turnlog.open_handles(), 0)

    def test_r7_2_uncommitted_retained_wal_cache_spill_and_rollback_writes_charged(self) -> None:
        day_ord = 20_502
        with tempfile.TemporaryDirectory(prefix="r7-spill-") as tmp:
            db_path = Path(tmp) / "spill.sqlite3"
            with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("PRAGMA page_size=4096")
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA wal_autocheckpoint=0")
                conn.execute("CREATE TABLE blob_t(id INTEGER PRIMARY KEY, body BLOB)")
                conn.executemany("INSERT INTO blob_t VALUES (?, ?)", [(i, bytes([i % 251]) * 3000) for i in range(40)])
                conn.commit()
                conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                conn.execute("UPDATE blob_t SET body = ? WHERE id = 0", (b"a" * 3000,))
                conn.commit()
                files_before, wal_before = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
                dwpd.save_dwpd_ledger(db_path, day_ord, 2000, last_observed_files=files_before, last_observed_wal=wal_before)
                # Force SQLite cache spill into retained -wal without committing, then ROLLBACK.
                conn.execute("PRAGMA cache_size=-4")
                conn.execute("BEGIN")
                conn.executemany("UPDATE blob_t SET body = ? WHERE id = ?", [(b"z" * 3000, i) for i in range(1, 20)])
                conn.rollback()
                files_after, wal_after = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
                self.assertEqual(wal_after.committed_frames, wal_before.committed_frames)
                self.assertEqual(files_after["wal"], files_before["wal"])
                self.assertGreater(wal_after.valid_frames, wal_before.valid_frames)
                expected_spill = (wal_after.valid_frames - wal_before.valid_frames) * (24 + wal_after.page_size)
                self.assertEqual(dwpd.wal_write_bytes(wal_before, wal_after, files_before, files_after), expected_spill)
                self.assertEqual(dwpd.load_dwpd_ledger(db_path, day_ord), 2000 + expected_spill)

            # Rollback + overwrite of identical/shorter uncommitted frame slots in retained WAL.
            pgsz, stride = 512, 536
            s_db = Path(tmp) / "syn.sqlite3"
            s_wal = Path(f"{s_db}-wal")
            retained = 32 + 4 * stride
            f_a = _build_wal_bytes(pgsz, [(2, 4, b"\x01" * pgsz), (3, 0, b"\x02" * pgsz), (4, 0, b"\x03" * pgsz)], salt1=5, salt2=6)
            s_wal.write_bytes(bytes(f_a) + b"\x00" * (retained - len(f_a)))
            sz_a, st_a = dwpd.physical_turnlog_sizes(s_db), dwpd.read_wal_state(s_db)
            self.assertEqual(dwpd.wal_write_bytes(st_a, st_a, sz_a, sz_a), 0)
            f_b = _build_wal_bytes(pgsz, [(2, 4, b"\x01" * pgsz), (3, 0, b"\x09" * pgsz), (4, 0, b"\x0A" * pgsz)], salt1=5, salt2=6)
            s_wal.write_bytes(bytes(f_b) + b"\x00" * (retained - len(f_b)))
            sz_b, st_b = dwpd.physical_turnlog_sizes(s_db), dwpd.read_wal_state(s_db)
            self.assertEqual(dwpd.wal_write_bytes(st_a, st_b, sz_a, sz_b), 2 * stride)
            f_c = _build_wal_bytes(pgsz, [(2, 4, b"\x01" * pgsz), (3, 0, b"\x0B" * pgsz)], salt1=5, salt2=6)
            s_wal.write_bytes(bytes(f_c) + bytes(f_b)[len(f_c):] + b"\x00" * (retained - len(f_b)))
            sz_c, st_c = dwpd.physical_turnlog_sizes(s_db), dwpd.read_wal_state(s_db)
            self.assertEqual(dwpd.wal_write_bytes(st_b, st_c, sz_b, sz_c), stride)

    def test_r7_3_same_content_db_page_overwrite_detected_via_mtime_without_double_charge(self) -> None:
        pgsz, day_ord = 512, 20_503
        with tempfile.TemporaryDirectory(prefix="r7-mtime-") as tmp:
            db_path = Path(tmp) / "samebytes.sqlite3"
            wal_path = Path(f"{db_path}-wal")
            db_path.write_bytes(b"\x11" * (4 * pgsz))
            wal_path.write_bytes(bytes(_build_wal_bytes(pgsz, [(2, 4, b"\x11" * pgsz)], salt1=31, salt2=32)))
            files_0, wal_0 = dwpd.physical_turnlog_sizes(db_path), dwpd.read_wal_state(db_path)
            hashes_0 = dwpd.snapshot_db_page_hashes(db_path, wal_0)
            mtime_0 = dwpd.db_file_mtime_ns(db_path)
            dwpd.save_dwpd_ledger(
                db_path, day_ord, 5000, pending_bytes=pgsz, pending_kind="checkpoint",
                last_observed_files=files_0, last_observed_wal=wal_0,
                pending_page_hashes=hashes_0, pending_db_mtime_ns=mtime_0,
            )
            # Overwrite page 2 with net-identical bytes (hashes match, DB size unchanged, mtime advances).
            with open(db_path, "r+b") as fh:
                fh.seek((2 - 1) * pgsz)
                fh.write(b"\x11" * pgsz)
            st = os.stat(db_path)
            if st.st_mtime_ns <= mtime_0:
                os.utime(db_path, ns=(st.st_atime_ns, mtime_0 + 10_000_000))
            spent, wal_rec = dwpd.load_dwpd_state(db_path, day_ord)
            self.assertEqual(spent, 5000 + pgsz)
            self.assertEqual(wal_rec.mid_ckpt_charged, ((2, 1),))
            # Subsequent checkpoint completion (nBackfill or TRUNCATE) charges 0 (no double-charge).
            self.assertEqual(dwpd.newly_backfilled_page_bytes(wal_rec, wal_rec._replace(backfilled_frames=1)), 0)
            self.assertEqual(dwpd.newly_backfilled_page_bytes(wal_rec, dwpd.WalState()), 0)

    def test_r7_4_vacuum_shrink_applies_mx_page_filter_in_backfill_accounting(self) -> None:
        with tempfile.TemporaryDirectory(prefix="r7-vacuum-") as tmp:
            db_path = Path(tmp) / "vac.sqlite3"
            with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("PRAGMA page_size=4096")
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA wal_autocheckpoint=0")
                conn.execute("CREATE TABLE big_t(id INTEGER PRIMARY KEY, body BLOB)")
                conn.executemany("INSERT INTO big_t VALUES (?, ?)", [(i, b"x" * 2500) for i in range(40)])
                conn.commit()
                conn.execute("DELETE FROM big_t")
                conn.commit()
                conn.execute("VACUUM")
                st_before = dwpd.read_wal_state(db_path)
                self.assertGreater(st_before.mx_page, 0)
                self.assertGreater(max(st_before.committed_pgnos), st_before.mx_page)
                expected_live = len({p for p in st_before.committed_pgnos if p <= st_before.mx_page}) * st_before.page_size
                self.assertEqual(st_before.unique_committed_bytes, expected_live)
                self.assertLess(expected_live, len(set(st_before.committed_pgnos)) * st_before.page_size)
                conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                st_after = dwpd.read_wal_state(db_path)
                self.assertEqual(dwpd.newly_backfilled_page_bytes(st_before, st_after), expected_live)

    def test_r7_5_prune_empty_virtual_dir_without_intermediate_ls(self) -> None:
        with tempfile.TemporaryDirectory(prefix="r7-prune-nols-") as tmp:
            # Capture ONLY ls("/"), delete /d/f (without ls("/d")), then ls("/") -> [] with replay_drift == 0.0.
            m_empty = Mount(snapshot_from_files({"/d/f": b"hello\n"}))
            with CausalFlightRecorder(turnlog_dir=tmp) as rec:
                s1 = rec.start_session("prune-no-ls", m_empty, m_empty.fork(m_empty.main))
                self.assertEqual(s1.list_dir("/"), (("d", "dir"),))
                s1.delete_file("/d/f")
                self.assertEqual(s1.list_dir("/"), ())
                _b1, rc1 = s1.finish(failed=True, hard_task=True)
                self.assertTrue(rc1.promoted)
                # Untouched uncaptured dir /d stays visible when only /other is modified.
                m_keep = Mount(snapshot_from_files({"/d/f": b"keep\n", "/other": b"v1\n"}))
                s2 = rec.start_session("keep-untouched-dir", m_keep, m_keep.fork(m_keep.main))
                self.assertEqual(s2.list_dir("/"), (("d", "dir"), ("other", "file")))
                s2.write_file("/other", b"v2\n")
                self.assertEqual(s2.list_dir("/"), (("d", "dir"), ("other", "file")))
                _b2, rc2 = s2.finish(failed=True, hard_task=True)
                self.assertTrue(rc2.promoted)
                db_path = Path(rec.turnlog.path)
            cold_1 = load_bundle_from_turnlog(db_path, "prune-no-ls")
            rep_1 = replay_and_grade(cold_1, SplitRubric((RubricCheck("gone", "file_absent", path="/d/f"),)))
            self.assertTrue(rep_1.step_output_digests_matched)
            self.assertEqual(rep_1.replay_drift, 0.0)
            self.assertEqual(rep_1.replayed_original_verdict.verdict, "PASS")
            cold_2 = load_bundle_from_turnlog(db_path, "keep-untouched-dir")
            rep_2 = replay_and_grade(cold_2, SplitRubric((RubricCheck("ok", "file_contains", path="/other", expected="v2"),)))
            self.assertTrue(rep_2.step_output_digests_matched)
            self.assertEqual(rep_2.replay_drift, 0.0)
            self.assertEqual(turnlog.open_handles(), 0)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
