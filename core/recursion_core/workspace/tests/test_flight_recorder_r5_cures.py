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
from recursion_core.workspace.replay import TrajectoryAction, replay_and_grade, reset_to_t0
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
            self.assertEqual(busy, 0)
            self.assertGreater(ckpt_frames, 0)
            self.assertEqual(ckpt_frames, log_frames)
            # WAL file size on disk did NOT shrink, yet nBackfill advanced.
            self.assertEqual(os.path.getsize(wal_path), wal_size_before)
            wal_after_partial = dwpd.read_wal_state(db_path)
            self.assertEqual(wal_after_partial.backfilled_frames, ckpt_frames)

            # Recorder immediately detects newly backfilled unique pages and charges them once.
            spent_after_partial = rec.stats().ssd_bytes_written_today
            self.assertEqual(spent_after_partial, spent_before + wal_before.unbackfilled_unique_bytes)

            # Subsequent shutdown does NOT double-charge already-backfilled frames.
            rec.shutdown()
            spent_after_shutdown = rec.stats().ssd_bytes_written_today
            self.assertEqual(spent_after_shutdown, spent_after_partial)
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
            dwpd.save_dwpd_ledger(
                db_path, day_ord, spent_before,
                pending_bytes=before_sizes["wal"], pending_kind="checkpoint",
                last_observed_files=before_sizes, last_observed_wal=before_wal,
            )
            recovered = dwpd.load_dwpd_ledger(db_path, day_ord)
            self.assertEqual(recovered, spent_before)
            cleared_doc = json.loads(dwpd.dwpd_sidecar_path(db_path).read_text(encoding="ascii"))
            self.assertEqual(cleared_doc["pending_bytes"], 0)
            self.assertEqual(cleared_doc["bytes_written"], spent_before)

            # Now the real shutdown checkpoint runs and charges those writes ONCE (not twice).
            rec.shutdown()
            after_sizes = dwpd.physical_turnlog_sizes(db_path)
            db_growth = max(0, after_sizes["db"] - before_sizes["db"])
            expected_once = max(db_growth, before_wal.unbackfilled_unique_bytes)
            self.assertEqual(rec.stats().ssd_bytes_written_today, spent_before + expected_once)
            # Restart retains exact single-charged total.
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


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
