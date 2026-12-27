"""Additive 3.14t hardening tests for FlightRecorder, FlightStore, WireAdmission, and TurnLog."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import threading
import time
import traceback
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import Mock, patch

from recursion_core.events import turnlog as T
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.fleet import quota_broker as qb, taint_airlock as ta, wire_admission as wa
from recursion_core.vfs.capture import snapshot_from_files
from recursion_core.vfs import ops as vfs_ops
from recursion_core.vfs.overlay import Mount, VfsError
from recursion_core.workspace import (
    _flight_store as fstore, _persistence as fpersist, _types as wt, flight_recorder as fr, replay as freplay,
)

_NEED_LOCK = unittest.skipIf(
    T.fcntl is None and T.msvcrt is None,
    "needs POSIX fcntl or Windows msvcrt file locking",
)


def _memory_log(case: unittest.TestCase, k: int = 20001) -> T.TurnLog:
    td = tempfile.TemporaryDirectory()
    case.addCleanup(td.cleanup)
    db = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    for sql in T._DDL:
        db.execute(sql)
    db.executemany("INSERT INTO config VALUES (?,?)",
                   [("format", "TBW1"), ("k", str(k)), ("inline_threshold", "4096")])
    with patch.object(T, "_take_lock", return_value=None), \
         patch.object(T, "_header_application_id", return_value=None), \
         patch.object(T.TurnLog, "_open_writer", return_value=db):
        log = T.TurnLog(os.path.join(td.name, "mem.db"), k=k)
    case.addCleanup(log.close)
    return log


def _turn(i: int, kind: str = "turn", **payload) -> dict:
    return {"turn_id": f"turn-{i}", "kind": kind, "payload": payload}


class FlightRecorderAndStoreHardeningTests(unittest.TestCase):
    def test_w01_apply_patch_and_commit_bind_to_preview_generation(self) -> None:
        rec = fr.CausalFlightRecorder(max_ram_bytes=1024)
        self.addCleanup(rec.shutdown)
        mount = Mount(snapshot_from_files({"/x": b"a\n"}))
        sess = rec.start_session("r1", mount, mount.main)
        orig_res = sess._reserve_projected_locked
        before_ram = rec.stats().ram_bytes_used
        with ThreadPoolExecutor(1) as pool:
            def interleave(**kw):
                orig_res(**kw)
                pool.submit(sess.branch.commit, {"/x": b"a\n" + b"x" * 4096}, 0).result()
            with patch.object(sess, "_reserve_projected_locked", interleave), self.assertRaises(VfsError):
                sess.apply_patch("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n")
        self.assertEqual(rec.stats().ram_bytes_used, before_ram)

    def test_w02_w10_finalized_stopped_guards_and_failed_commit_ram_rollback(self) -> None:
        rec = fr.CausalFlightRecorder()
        self.addCleanup(rec.shutdown)
        mount = Mount(snapshot_from_files({}))
        sess = rec.start_session("r2", mount, mount.main)
        before_ram = rec.stats().ram_bytes_used
        self.assertRaises(VfsError, sess.delete_file, "/missing")
        self.assertEqual(rec.stats().ram_bytes_used, before_ram)
        sess.finish()
        self.assertRaises(RuntimeError, sess.write_file, "/late", "x")
        self.assertRaises(RuntimeError, sess.record_tool_output, "t", "x")
        sess2 = rec.start_session("r3", mount, mount.main)
        rec.shutdown()
        self.assertRaises(fr.RecorderStoppedError, sess2.write_file, "/late", "x")
        # Commit failure racing with shutdown must keep original VfsError rather than RecorderStoppedError.
        rec2 = fr.CausalFlightRecorder()
        self.addCleanup(rec2.shutdown)
        sess3 = rec2.start_session("r4", mount, mount.main)
        orig_commit = sess3.branch.commit
        def fail_and_stop(changes, gen):
            rec2.shutdown()
            return orig_commit(changes, gen)
        with patch.object(sess3.branch, "commit", side_effect=fail_and_stop), self.assertRaises(VfsError):
            sess3.delete_file("/missing")

    def test_w01_apply_patch_captures_committed_preview_not_later_generation(self) -> None:
        rec = fr.CausalFlightRecorder(max_ram_bytes=1024)
        self.addCleanup(rec.shutdown)
        mount = Mount(snapshot_from_files({"/x": b"a\n"}))
        sess = rec.start_session("r1-post", mount, mount.main)
        real_apply = vfs_ops.apply_patch

        def commit_gen2_after(branch, patch_text, *, expected_generation):
            res = real_apply(branch, patch_text, expected_generation=expected_generation)
            branch.commit({"/x": b"z" * 4096}, res.generation)
            return res

        with patch.object(vfs_ops, "apply_patch", side_effect=commit_gen2_after):
            res = sess.apply_patch("--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n")
        self.assertEqual(res.generation, 1)
        expected_sha = hashlib.sha256(b"b\n").hexdigest()
        self.assertEqual(sess._write_post["/x"], expected_sha)
        self.assertEqual(sess._steps[-1].post_blob_sha256, expected_sha)
        self.assertLessEqual(sum(len(v) for v in sess._content_blobs.values()), 1024)
        # Finalization preserves the generation-bound patch capture, post_head, and RAM bound even after external commits.
        bundle, _ = sess.finish()
        self.assertEqual(bundle.boundary.post_generation, 1)
        self.assertEqual(bundle.boundary.write_post_values["/x"], expected_sha)
        self.assertEqual(bundle.post_view().lookup("/x").data, b"b\n")
        self.assertEqual(bundle.boundary.post_state_hash, bundle.post_view().tree_digest())
        self.assertLessEqual(bundle.approx_ram_bytes(), 1024)
        self.assertNotIn(hashlib.sha256(b"z" * 4096).hexdigest(), bundle.boundary.content_blobs)
        # Interleaved out-of-band branch commit between two recorded writes must fail with StaleGeneration.
        rec_i = fr.CausalFlightRecorder()
        self.addCleanup(rec_i.shutdown)
        m_i = Mount(snapshot_from_files({"/x": b"zero"}))
        s_i = rec_i.start_session("r-interleave", m_i, m_i.main)
        s_i.write_file("/x", b"one")
        m_i.main.commit({"/x": b"two"}, 1)
        self.assertRaises(VfsError, s_i.write_file, "/y", b"y")
        b_i, _ = s_i.finish()
        self.assertEqual((b_i.boundary.post_generation, b_i.post_view().lookup("/x").data), (1, b"one"))

    def test_w01_apply_patch_add_preview_matches_exact_ram_budget(self) -> None:
        patch_text = "".join(f"--- /dev/null\n+++ b/f{i}\n@@ -0,0 +1 @@\n+x\n" for i in range(10))
        mount = Mount(snapshot_from_files({}))
        with fr.CausalFlightRecorder(max_ram_bytes=65536) as rec_probe:
            s_probe = rec_probe.start_session("r-add-probe", mount, mount.fork(mount.main))
            s_probe.apply_patch(patch_text)
            exact_cap = s_probe.finish()[0].approx_ram_bytes()
        with fr.CausalFlightRecorder(max_ram_bytes=exact_cap) as rec_exact:
            s_exact = rec_exact.start_session("r-add-probe", mount, mount.fork(mount.main))
            s_exact.apply_patch(patch_text)
            self.assertLessEqual(rec_exact.stats().ram_bytes_used, exact_cap)

    def test_w02_shutdown_coordinates_with_inflight_branch_mutations(self) -> None:
        for mode in ("write", "patch"):
            with self.subTest(mode=mode), fr.CausalFlightRecorder() as rec:
                mount = Mount(snapshot_from_files({"/x": b"a\n"}))
                sess = rec.start_session(f"r-coord-{mode}", mount, mount.main)
                entered, release = threading.Event(), threading.Event()
                orig_commit = sess.branch.commit

                def slow_commit(changes, gen):
                    entered.set()
                    self.assertTrue(release.wait(5))
                    return orig_commit(changes, gen)

                with patch.object(sess.branch, "commit", side_effect=slow_commit), ThreadPoolExecutor(2) as pool:
                    op_fut = (pool.submit(sess.write_file, "/x", b"b\n") if mode == "write"
                              else pool.submit(sess.apply_patch, "--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n"))
                    self.assertTrue(entered.wait(2))
                    stop_fut = pool.submit(rec.shutdown)
                    time.sleep(0.05)
                    self.assertFalse(stop_fut.done())
                    self.assertGreater(rec._active_ram_bytes.get(sess._session_key, 0), 0)
                    release.set()
                    op_fut.result(timeout=2)
                    stop_fut.result(timeout=2)
                self.assertEqual(rec._active_ram_bytes, {})
                self.assertRaises(fr.RecorderStoppedError, sess.write_file, "/y", b"c\n")

    def test_w10_failed_mutation_and_ram_exceeded_restore_evicted_bundles(self) -> None:
        with fr.CausalFlightRecorder(max_ram_bytes=1024) as rec:
            mount = Mount(snapshot_from_files({"/a": b"x" * 200}))
            s1 = rec.start_session("r-keep", mount, mount.main)
            s1.read_file("/a")
            s1.finish()
            s2 = rec.start_session("r-fail", mount, mount.main)
            before = rec.stats()
            for exc_cls, fn in (
                (VfsError, lambda: s2.delete_file("/missing")),
                (VfsError, lambda: s2.apply_patch("--- a/a\n+++ b/a\n@@ -1 +1 @@\n-mismatch\n+patched\n")),
                (fr.RamBudgetExceeded, lambda: s2.write_file("/huge", b"z" * 2048)),
            ):
                self.assertRaises(exc_cls, fn)
                after = rec.stats()
                self.assertEqual(len(rec.recent_bundles()), 1)
                self.assertEqual((after.ram_bytes_used, after.ram_evicted_count, after.trivial_dropped_count),
                                 (before.ram_bytes_used, before.ram_evicted_count, before.trivial_dropped_count))

    def test_w03_w04_concurrent_shutdown_single_charge_and_retryable_handle(self) -> None:
        rec = fr.CausalFlightRecorder()
        rec._turnlog_target_path = Path("db")
        handle = rec._turnlog = Mock(path=Path("db"))
        rec._last_wal_state = fr.persist.WalState(1, 2, 4096, (1,))
        rec._last_file_sizes = {"db": 4096, "wal": 4152, "shm": 32768}
        with patch.object(fr.persist, "read_wal_state", return_value=rec._last_wal_state) as rw, \
             patch.object(fr.persist, "physical_turnlog_sizes", return_value=rec._last_file_sizes) as pf, \
             patch.object(fr.persist, "snapshot_db_page_hashes", return_value={}), \
             patch.object(fr.persist, "save_dwpd_ledger"), ThreadPoolExecutor(1) as pool:
            def close_hook():
                rw.return_value = fr.persist.WalState()
                pf.return_value = {"db": 4096, "wal": 0, "shm": 0}
                pool.submit(rec.shutdown).result(timeout=2)
            handle.close.side_effect = close_hook
            rec.shutdown()
        self.assertEqual(rec.stats().ssd_bytes_written_today, 4096)

        rec_err = fr.CausalFlightRecorder()
        h_err = rec_err._turnlog = Mock(path=Path("db"))
        with patch.object(fr.persist, "read_wal_state", side_effect=OSError("wal read failed")):
            self.assertRaises(OSError, rec_err.shutdown)
        self.assertIs(rec_err.turnlog, h_err)
        self.assertFalse(rec_err._shutting_down)
        with patch.object(fr.persist, "read_wal_state", return_value=fr.persist.WalState(1, 2, 4096, (1,))), \
             patch.object(fr.persist, "snapshot_db_page_hashes", return_value={}), \
             patch.object(fr.persist, "save_dwpd_ledger", side_effect=OSError("ledger write failed")):
            self.assertRaises(OSError, rec_err.shutdown)
        self.assertIs(rec_err.turnlog, h_err)
        self.assertFalse(rec_err._shutting_down)

    def test_w04_failed_close_and_clean_ledger_retry_without_double_charge(self) -> None:
        # 1) Calling shutdown() from the TurnLog writer thread retains live handle for subsequent close.
        log = _memory_log(self)
        rec = fr.CausalFlightRecorder()
        rec._turnlog = log
        t_stop = T.EffectTicket(lambda _seq: rec.shutdown())
        log.append_turn(_turn(1, "effect"), ticket=t_stop)
        self.assertIsInstance(t_stop.error, T.TurnLogRefusal)
        self.assertEqual(t_stop.error.reason, "close_from_writer_thread")
        self.assertIs(rec.turnlog, log)
        self.assertTrue(log._writer.is_alive())
        rec.shutdown()
        self.assertIsNone(rec.turnlog)
        self.assertFalse(log._writer.is_alive())
        # 2) Failed final clean ledger save retries on next shutdown() without double-charging checkpoint.
        rec2 = fr.CausalFlightRecorder()
        rec2._turnlog_target_path = Path("db")
        handle = rec2._turnlog = Mock(path=Path("db"))
        rec2._last_wal_state = fr.persist.WalState(1, 2, 4096, (1,))
        rec2._last_file_sizes = {"db": 4096, "wal": 4152, "shm": 32768}
        calls: list[dict] = []
        def flaky_save(*args, **kwargs):
            calls.append(kwargs)
            if kwargs.get("pending_bytes") == 0 and sum(1 for c in calls if c.get("pending_bytes") == 0) == 1:
                raise OSError("clean ledger failed once")
        with patch.object(fr.persist, "read_wal_state", return_value=rec2._last_wal_state) as rw, \
             patch.object(fr.persist, "physical_turnlog_sizes", return_value=rec2._last_file_sizes) as pf, \
             patch.object(fr.persist, "snapshot_db_page_hashes", return_value={}), \
             patch.object(fr.persist, "save_dwpd_ledger", side_effect=flaky_save):
            def close_ckpt():
                rw.return_value = fr.persist.WalState()
                pf.return_value = {"db": 4096, "wal": 0, "shm": 0}
            handle.close.side_effect = close_ckpt
            self.assertRaises(OSError, rec2.shutdown)
            self.assertIsNone(rec2.turnlog)
            self.assertIsNotNone(rec2._pending_clean_ledger)
            self.assertEqual(rec2.stats().ssd_bytes_written_today, 4096)
            rec2.shutdown()
        self.assertIsNone(rec2._pending_clean_ledger)
        self.assertEqual(rec2.stats().ssd_bytes_written_today, 4096)
        self.assertEqual(sum(1 for c in calls if c.get("pending_bytes") == 0), 2)
        # 3) Delayed clean-ledger retry must fail closed on read error, concurrent replace, or DB growth.
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "turnlog.db"
            db_path.write_bytes(b"\x00" * 8192)
            rec_old = fr.CausalFlightRecorder(turnlog_dir=td, turnlog_filename="turnlog.db")
            day_ord = rec_old._ssd_day_ordinal
            rec_old._last_file_sizes = {"db": 4096, "wal": 0, "shm": 0}
            rec_old._pending_clean_ledger = (db_path, day_ord, 4096, {"db": 4096, "wal": 0, "shm": 0}, fr.persist.WalState())
            fr.persist.save_dwpd_ledger(db_path, day_ord, 62000, pending_bytes=0,
                                        last_observed_files={"db": 8192, "wal": 0, "shm": 0},
                                        last_observed_wal=fr.persist.WalState())
            # Transient read error must not overwrite 62000 with stale 4096.
            with patch.object(Path, "read_bytes", side_effect=OSError("transient read failure")):
                self.assertRaises(OSError, rec_old.shutdown)
            self.assertEqual(fr.persist.load_dwpd_ledger(db_path, day_ord), 62000)
            # Clean retry retires stale pending write without overwriting or double-charging DB growth.
            rec_old.shutdown()
            self.assertIsNone(rec_old._pending_clean_ledger)
            self.assertEqual(fr.persist.load_dwpd_ledger(db_path, day_ord), 62000)
            self.assertEqual(rec_old.stats().ssd_bytes_written_today, 62000)
            # Concurrent replacement between first and verification read must not overwrite 62000.
            rec_race = fr.CausalFlightRecorder(turnlog_dir=td, turnlog_filename="turnlog.db")
            rec_race._pending_clean_ledger = (db_path, day_ord, 4096, {"db": 4096, "wal": 0, "shm": 0}, fr.persist.WalState())
            fr.persist.save_dwpd_ledger(db_path, day_ord, 0, pending_bytes=4096, pending_kind="checkpoint",
                                        last_observed_files={"db": 4096, "wal": 4096, "shm": 0},
                                        last_observed_wal=fr.persist.WalState())
            orig_rb = Path.read_bytes
            n_reads = [0]
            def replace_after_first_read(p: Path) -> bytes:
                data = orig_rb(p)
                n_reads[0] += 1
                if n_reads[0] == 1 and str(p).endswith(".dwpd.json"):
                    fr.persist.save_dwpd_ledger(db_path, day_ord, 62000, pending_bytes=0,
                                                last_observed_files={"db": 8192, "wal": 0, "shm": 0},
                                                last_observed_wal=fr.persist.WalState())
                return data
            with patch.object(Path, "read_bytes", replace_after_first_read):
                rec_race.shutdown()
            self.assertEqual(fr.persist.load_dwpd_ledger(db_path, day_ord), 62000)

    @_NEED_LOCK
    def test_promoted_finish_and_writer_thread_shutdown_do_not_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as td, fr.CausalFlightRecorder(turnlog_dir=td) as rec3:
            mount = Mount(snapshot_from_files({"/k": b"v"}))
            s0 = rec3.start_session("seed-open", mount, mount.fork(mount.main))
            s0.read_file("/k")
            s0.finish(failed=True)
            log3 = rec3.turnlog
            self.assertIsNotNone(log3)
            entered, release = threading.Event(), threading.Event()
            cb_err: list[BaseException | None] = []
            def cb(_seq: int) -> None:
                entered.set()
                self.assertTrue(release.wait(5))
                try:
                    rec3.shutdown()
                except BaseException as exc:
                    cb_err.append(exc)
            t_cb = T.EffectTicket(cb)
            s_fin = rec3.start_session("promote-race", mount, mount.fork(mount.main))
            s_fin.read_file("/k")
            with ThreadPoolExecutor(2) as pool:
                f_eff = pool.submit(log3.append_turn, _turn(99, "effect"), ticket=t_cb)
                self.assertTrue(entered.wait(2))
                f_fin = pool.submit(s_fin.finish, failed=True)
                time.sleep(0.05)
                release.set()
                f_eff.result(timeout=3)
                f_fin.result(timeout=3)
            self.assertEqual(len(cb_err), 1)
            self.assertIsInstance(cb_err[0], T.TurnLogRefusal)
            self.assertEqual(cb_err[0].reason, "close_from_writer_thread")

    def test_w06_provenance_envelope_round_trip(self) -> None:
        rec = fr.CausalFlightRecorder()
        self.addCleanup(rec.shutdown)
        digest = hashlib.sha256(b"x").hexdigest()
        prov = wt.EvidenceProvenance(known_contents=(("/x", digest),), known_blobs=((digest, b"x"),))
        mount = Mount(snapshot_from_files({"/x": b"x"}))
        bundle = rec.start_session("r5", mount, mount.main, partial_workspace=True, evidence_provenance=prov).finish()[0]
        raw = fstore._serialize_bundle_envelope("r5", bundle, hmac_key=bytes(32), source="test",
                                                recorded_seq=1, recorded_at=1.0, promoted=False, promotion_reason="")
        restored = fstore._deserialize_bundle_envelope("r5", raw, hmac_key=bytes(32))[0]
        self.assertEqual(restored.evidence_provenance, prov)
        # Provenance-only touched content (blob stored solely in extra_blobs_b64) must also round-trip.
        pre_map = {"/x": digest}
        h = fpersist.compute_touched_tree_digest(pre_map, {}, (), provenance=prov)
        bnd = wt.BoundarySnapshot(h, h, h, h, 0, 0, 1, ("/x",), (), {"/x": digest}, {}, {}, {}, ())
        b_only = wt.FlightBundle(wt.BUNDLE_SCHEMA, "r5-extra", "pass", False, wt.AmbientBoundary.create(), bnd,
                                 (), "", "", partial_workspace=True, evidence_provenance=prov)
        raw2 = fstore._serialize_bundle_envelope("r5-extra", b_only, hmac_key=bytes(32), source="test",
                                                 recorded_seq=2, recorded_at=2.0, promoted=False, promotion_reason="")
        self.assertEqual(json.loads(raw2.decode("ascii"))["bundle"]["boundary"]["blobs_b64"], {})
        restored2 = fstore._deserialize_bundle_envelope("r5-extra", raw2, hmac_key=bytes(32))[0]
        self.assertEqual(restored2.evidence_provenance, prov)
        self.assertEqual(restored2.boundary.boundary_pre_hash, h)
        # Reconstructed provenance-only bundle must also replay via reset_to_t0().
        _m, _b, restored_h = freplay.reset_to_t0(restored2)
        self.assertEqual(restored_h, h)
        # Null boundary digests must be rejected even with a valid HMAC and no provenance.
        plain_bundle = rec.start_session("r5-null", mount, mount.main).finish()[0]
        raw_plain = fstore._serialize_bundle_envelope("r5-null", plain_bundle, hmac_key=bytes(32), source="test",
                                                      recorded_seq=3, recorded_at=3.0, promoted=False, promotion_reason="")
        doc_null = json.loads(raw_plain.decode("ascii"))
        doc_null["bundle"]["boundary"]["boundary_pre_hash"] = None
        doc_null["bundle"]["boundary"]["boundary_post_hash"] = None
        body_null = {k: v for k, v in doc_null.items() if k != "envelope_hmac"}
        doc_null["envelope_hmac"] = fstore._compute_envelope_hmac(bytes(32), body_null)
        with self.assertRaises(ValueError):
            fstore._deserialize_bundle_envelope("r5-null", (wt.canonical_json(doc_null) + "\n").encode("ascii"),
                                                hmac_key=bytes(32))


class WireAdmissionHardeningTests(unittest.TestCase):
    def test_concurrent_enqueue_preserves_crossover_nonce(self) -> None:
        from recursion_core.approvals import effect_card
        from recursion_core.fleet.tests.test_taint_airlock import signed_override
        from recursion_core.plugin_security import signing

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        broker = qb.QuotaBroker()
        broker.register_credential("k1", qb.CredKind.COMMERCIAL_API)
        self.assertEqual(broker.cwnd_sum(), 1)
        ctrl = wa.FleetAdmissionController(t_max=1, q_max=1, quota_broker=broker)
        try:
            signing.signing_backend()
        except signing.Refused:
            def consume(card, nonce, *, replay_ledger, **kwargs):
                effect_card.ApprovalReplayGate(replay_ledger).consume(card, "human:reviewer", nonce)
            self.enterContext(patch.object(wa, "verify_override_approval", consume))
            def evidence(path):
                return dict(override_card="crossover", override_approval=os.urandom(16).hex(), replay_ledger=path)
        else:
            def evidence(path):
                return signed_override(path, "wire.crossover_override", {"agent_count": 3})

        def check_admitted(decision, ev):
            self.assertTrue(decision.admitted)
            ctrl.release_turn(decision)
            self.assertTrue(ev["replay_ledger"].exists())
            with self.assertRaises(wa.WireAdmissionError) as replay:
                ctrl.admit_turn("acp", agent_count=3, **ev)
            self.assertEqual(replay.exception.code, wa.E_WIRE_CROSSOVER)

        pool = self.enterContext(ThreadPoolExecutor(1))
        crossover = wa.check_crossover
        def enqueue_during_crossover(*args, **kwargs):
            result = crossover(*args, **kwargs)
            pool.submit(ctrl.enqueue_turn, "q").result(timeout=2)
            return result
        ev = evidence(root / "forced")
        with patch.object(wa, "check_crossover", enqueue_during_crossover):
            decision = ctrl.admit_turn("acp", agent_count=3, **ev)
        self.assertEqual(ctrl.dequeue_turn(), "q")
        check_admitted(decision, ev)

        pause, started, stop = threading.Lock(), threading.Event(), threading.Event()
        def toggle():
            while not stop.is_set():
                with pause:
                    ctrl.enqueue_turn("q")
                    started.set()
                    time.sleep(0)
                    ctrl.dequeue_turn()
                time.sleep(0)
        worker = pool.submit(toggle)
        try:
            self.assertTrue(started.wait(2))
            for i in range(60):
                ev = evidence(root / str(i))
                try:
                    decision = ctrl.admit_turn("acp", agent_count=3, **ev)
                except wa.WireAdmissionError as exc:
                    self.assertEqual(exc.code, wa.E_WIRE_BACKPRESSURE)
                    self.assertFalse(ev["replay_ledger"].exists())
                    with pause:
                        decision = ctrl.admit_turn("acp", agent_count=3, **ev)
                with pause:
                    check_admitted(decision, ev)
        finally:
            stop.set()
            worker.result(timeout=2)

    def test_s08_fence_recheck_blocks_mid_admission_quarantine(self) -> None:
        air = ta.TaintAirlock()
        ctrl = wa.FleetAdmissionController(airlock=air)
        with patch.object(wa, "check_crossover", side_effect=lambda *a, **k: air._fenced.add("agent:x") or True), \
             self.assertRaises(ta.TaintAirlockError):
            ctrl.admit_turn("codex", agent_id="agent:x", cwnd_sum=2)
        self.assertEqual(ctrl.inflight, 0)
        # Final check_turn and issuer registration execute atomically under airlock._lock.
        air2 = ta.TaintAirlock()
        ctrl2 = wa.FleetAdmissionController(airlock=air2)
        calls, entered, q_ready, q_done = [0], threading.Event(), threading.Event(), threading.Event()
        orig_check, orig_add = air2.check_turn, ctrl2._active.add
        observed_before_unlock: list[bool] = []

        def fence_racing_check(aid):
            calls[0] += 1
            orig_check(aid)
            if calls[0] == 2:
                entered.set()
                self.assertTrue(q_ready.wait(2))
                time.sleep(0.05)

        def checked_add(item):
            observed_before_unlock.append(q_done.is_set() or air2.is_fenced("agent:y"))
            return orig_add(item)

        def concurrent_quarantine():
            self.assertTrue(entered.wait(2))
            q_ready.set()
            with air2._lock:
                air2._fenced.add("agent:y")
                q_done.set()

        with patch.object(air2, "check_turn", side_effect=fence_racing_check), \
             patch.object(ctrl2._active, "add", side_effect=checked_add), ThreadPoolExecutor(1) as pool:
            q_fut = pool.submit(concurrent_quarantine)
            decision = ctrl2.admit_turn("codex", agent_id="agent:y", cwnd_sum=2)
            q_fut.result(timeout=2)
        self.assertEqual(observed_before_unlock, [False])
        self.assertTrue(q_done.is_set())
        self.assertIn(decision, wa._issuers)
        ctrl2.release_turn(decision)

    def test_e12_shared_broker_reading_both_controllers_never_deadlocks(self) -> None:
        barrier = threading.Barrier(2, timeout=2.0)
        ctrls: list[wa.FleetAdmissionController] = []

        class SharedBroker:
            def cwnd_sum(self) -> int:
                barrier.wait()
                return max(1, 4 - sum(c.inflight for c in ctrls))

        broker = SharedBroker()
        a = wa.FleetAdmissionController(quota_broker=broker)
        b = wa.FleetAdmissionController(quota_broker=broker)
        ctrls.extend((a, b))
        with ThreadPoolExecutor(2) as pool:
            fa = pool.submit(a.admit_turn, "demo-a")
            fb = pool.submit(b.admit_turn, "demo-b")
            da, db = fa.result(timeout=3.0), fb.result(timeout=3.0)
        a.release_turn(da)
        b.release_turn(db)

    def test_e12_quota_backoff_cannot_admit_stale_cwnd_during_throttle(self) -> None:
        now = [1000.0]
        broker = qb.QuotaBroker(clock=lambda: now[0])
        broker.register_credential("k1", qb.CredKind.COMMERCIAL_API)
        ctrl = wa.FleetAdmissionController(t_max=1, quota_broker=broker)
        d1 = ctrl.admit_turn("demo")
        broker.record_throttle("k1", 429, retry_after_s=10.0)
        ctrl.release_turn(d1)
        self.assertEqual(broker.cwnd_sum(), 0)
        self.assertRaises(wa.WireAdmissionError, ctrl.admit_turn, "demo")
        # Even if a thread pauses inside cwnd_sum while another decision releases after a 429,
        # capacity at admission linearization cannot violate both inflight and cwnd_sum.
        broker2 = qb.QuotaBroker(clock=lambda: now[0])
        broker2.register_credential("k1", qb.CredKind.COMMERCIAL_API)
        ctrl2 = wa.FleetAdmissionController(t_max=2, quota_broker=broker2)
        d_hold = ctrl2.admit_turn("demo")
        orig_cwnd = broker2.cwnd_sum

        def throttle_and_release():
            val = orig_cwnd()
            broker2.record_throttle("k1", 429, retry_after_s=10.0)
            ctrl2.release_turn(d_hold)
            return val

        with patch.object(broker2, "cwnd_sum", side_effect=throttle_and_release), \
             self.assertRaises(wa.WireAdmissionError):
            ctrl2.admit_turn("demo")
        # Mid-crossover 429 throttle dropping cwnd from 2 -> 0 + release must still refuse at registration.
        broker3 = qb.QuotaBroker(clock=lambda: now[0])
        broker3.register_credential("k1", qb.CredKind.COMMERCIAL_API)
        broker3.register_credential("k2", qb.CredKind.COMMERCIAL_API)
        ctrl3 = wa.FleetAdmissionController(t_max=2, quota_broker=broker3)
        d_first = ctrl3.admit_turn("demo")
        orig_co = wa.check_crossover

        def throttle_during_crossover(*args, **kwargs):
            broker3.record_throttle("k1", 429, retry_after_s=10.0)
            broker3.record_throttle("k2", 429, retry_after_s=10.0)
            ctrl3.release_turn(d_first)
            return orig_co(*args, **kwargs)

        with patch.object(wa, "check_crossover", side_effect=throttle_during_crossover), \
             self.assertRaises(wa.WireAdmissionError):
            ctrl3.admit_turn("demo")
        self.assertEqual(ctrl3.inflight, 0)
        # Custom broker using non-reentrant threading.Lock must never self-deadlock on admit_turn.
        class NonReentrantBroker:
            def __init__(self) -> None:
                self._lock = threading.Lock()
            def cwnd_sum(self) -> int:
                with self._lock:
                    return 2

        ctrl_nr = wa.FleetAdmissionController(quota_broker=NonReentrantBroker())
        ctrl_nr.release_turn(ctrl_nr.admit_turn("demo"))

    def test_e12_per_controller_lock_isolates_unrelated_queues(self) -> None:
        entered, resume = threading.Event(), threading.Event()
        a = wa.FleetAdmissionController(quota_broker=NS(cwnd_sum=lambda: (entered.set(), resume.wait(5), 1)[2]))
        b = wa.FleetAdmissionController()
        with ThreadPoolExecutor(2) as pool:
            first = pool.submit(a.admit_turn, "demo")
            try:
                self.assertTrue(entered.wait(2))
                pool.submit(b.enqueue_turn, "t").result(timeout=1.0)
                self.assertEqual(b.queued, 1)
            finally:
                resume.set()
                a.release_turn(first.result(timeout=2.0))


class TurnLogHardeningTests(unittest.TestCase):
    def test_e01_e02_writer_thread_submit_and_close_never_deadlock(self) -> None:
        log = _memory_log(self)
        t_sub = T.EffectTicket(lambda _seq: log.gc())
        log.append_turn(_turn(1, "effect"), ticket=t_sub)
        self.assertIsInstance(t_sub.error, T.TurnLogRefusal)
        self.assertEqual(t_sub.error.reason, "submit_from_writer_thread")
        entered, joining = threading.Event(), threading.Event()
        t_close = T.EffectTicket(lambda _seq: (entered.set(), joining.wait(3) and log.close()))
        th = threading.Thread(target=log.append_turn, args=(_turn(2, "effect"),), kwargs={"ticket": t_close})
        th.start()
        self.assertTrue(entered.wait(3))
        orig_join = log._writer.join
        with patch.object(log._writer, "join", lambda: (joining.set(), orig_join(2), self.assertFalse(log._writer.is_alive()))):
            log.close()
        th.join(3)
        self.assertIsInstance(t_close.error, T.TurnLogRefusal)
        self.assertEqual(t_close.error.reason, "close_from_writer_thread")

    def test_e04_concurrent_ticket_settlement_executes_once_and_preserves_winner(self) -> None:
        a, b = _memory_log(self), _memory_log(self)
        b.append_turn(_turn(0))
        seen, entered, release = [], threading.Event(), threading.Event()
        shared = T.EffectTicket(lambda seq: (seen.append(seq), entered.set(), seq == 1 and release.wait(5)))
        th = threading.Thread(target=a.append_turn, args=(_turn(1, "effect"),), kwargs={"ticket": shared})
        th.start()
        try:
            self.assertTrue(entered.wait(2))
            b.append_turn(_turn(2, "effect"), ticket=shared)
        finally:
            release.set()
            th.join(3)
        self.assertEqual((seen, shared.seq, shared.error), ([1], 1, None))
        # asyncio.CancelledError (BaseException) in callback must record error, settle rest, keep writer alive.
        log_c = _memory_log(self)
        t1 = T.EffectTicket(lambda _seq: (_ for _ in ()).throw(asyncio.CancelledError("cancelled")))
        t2 = T.EffectTicket()
        seqs = log_c.append_turns([_turn(10, "effect"), _turn(11, "effect")], tickets=[t1, t2])
        self.assertEqual(seqs, [1, 2])
        self.assertTrue(t1.settled)
        self.assertIsInstance(t1.error, asyncio.CancelledError)
        self.assertTrue(t2.settled)
        self.assertIsNone(t2.error)
        self.assertEqual(t2.seq, 2)
        self.assertTrue(log_c._writer.is_alive())
        self.assertEqual(log_c.append_turn(_turn(12)), 3)
        # SystemExit / KeyboardInterrupt in first callback must not strand later tickets or kill writer.
        for fatal_exc in (SystemExit(1), KeyboardInterrupt("stop")):
            with self.subTest(exc=type(fatal_exc).__name__):
                log_f = _memory_log(self)
                tf1 = T.EffectTicket(lambda _seq, e=fatal_exc: (_ for _ in ()).throw(e))
                tf2 = T.EffectTicket()
                seqs_f = log_f.append_turns([_turn(20, "effect"), _turn(21, "effect")], tickets=[tf1, tf2])
                self.assertEqual(seqs_f, [1, 2])
                self.assertTrue(tf1.settled)
                self.assertIs(tf1.error, fatal_exc)
                self.assertTrue(tf2.settled)
                self.assertIsNone(tf2.error)
                self.assertEqual(tf2.seq, 2)
                self.assertTrue(log_f._writer.is_alive())
                self.assertEqual(log_f.append_turn(_turn(22)), 3)

    def test_e13_e14_e18_undo_rollback_open_map_dedup_and_tracebacks(self) -> None:
        log = _memory_log(self, k=5)
        with patch.object(T, "_copy_state", side_effect=AssertionError("must not copy whole state")):
            for i in range(64):
                log.append_turn(_turn(i, **{f"k{i}": i}))
        # Unhashable approval.close value must not raise TypeError.
        log.append_turn(_turn(200, "approval.close", approval={"bad": [1]}))
        # Savepoint rejection and fatal group rollback must restore state + open_map cleanly.
        log.append_turn(_turn(201, "approval.open"))
        log.append_turn(_turn(202, "approval.open"))
        with self.assertRaises(T.TurnConflict):
            log.append_turns([_turn(203, "approval.close", approval="turn-201"), _turn(201, "turn", x=9)])
        self.assertEqual(list(log._open_map), ["turn-201", "turn-202"])
        self.assertEqual(log._state["count"], log.head[0])
        # Group-level commit rollback restores open_map and count even across multiple turns.
        before_head = log.head
        with patch.object(log, "_before_commit", side_effect=RuntimeError("commit fail")):
            with self.assertRaises(T.TurnLogRefusal):
                log.append_turns([_turn(301, "approval.close", approval="turn-201"), _turn(302, "approval.open")])
        self.assertEqual(log.head, before_head)
        self.assertEqual(log._state["count"], before_head[0])
        self.assertEqual(list(log._open_map), ["turn-201", "turn-202"])
        # E-18: deduplicated tail blob hydration.
        log2 = _memory_log(self)
        log2.append_turns(_turn(i, out="a" * 4096) for i in range(16))
        with patch.object(log2, "_blob", wraps=log2._blob) as read_blob:
            log2._load(log2._conn, T._Counter(), materialize=True)
            self.assertEqual(read_blob.call_count, 1)
        # E-13: fresh TurnLogRefusal prevents unbounded traceback growth.
        with patch.object(log2, "_commit_group", side_effect=RuntimeError("boom")):
            self.assertRaises(T.TurnLogRefusal, log2.append_turn, _turn(999))
        for i in range(50):
            with contextlib.suppress(T.TurnLogRefusal):
                log2.append_turn(_turn(1000 + i))
        self.assertLess(len(traceback.extract_tb(log2._writer_error.__traceback__)), 50)

    @_NEED_LOCK
    def test_invalid_snapshot_open_approvals_trip_fault_latch(self) -> None:
        for bad_oa in ([{}], ["turn-1", "turn-1"], [""], [" "], ["x"], ["turn-" + "a" * 60]):
            with self.subTest(bad_oa=bad_oa), tempfile.TemporaryDirectory() as td:
                path = os.path.join(td, "snap.db")
                with contextlib.closing(T.TurnLog(path, k=1)) as lg:
                    lg.append_turn(_turn(1))
                    with contextlib.closing(sqlite3.connect(path)) as conn:
                        row = conn.execute("SELECT seq, state FROM snapshot ORDER BY seq DESC LIMIT 1").fetchone()
                        snap_obj = json.loads(zlib.decompress(bytes(row[1])).decode("utf-8"))
                        snap_obj["state"]["open_approvals"] = bad_oa
                        conn.execute("UPDATE snapshot SET state = ? WHERE seq = ?",
                                     (zlib.compress(json.dumps(snap_obj).encode("utf-8")), row[0]))
                        conn.commit()
                    with self.assertRaises(T.TurnLogRefusal) as ctx:
                        lg.resume()
                    self.assertEqual(ctx.exception.reason, "snapshot_state_invalid")
                    self.assertRaises(T.TurnLogRefusal, lg.verify)
                with self.assertRaises(T.TurnLogRefusal) as ctx_open:
                    T.TurnLog(path, k=1)
                self.assertEqual(ctx_open.exception.reason, "snapshot_state_invalid")

    @_NEED_LOCK
    def test_s03b_take_lock_refuses_symlink_or_reparse_point(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "real.txt"
            target.write_text("x", encoding="ascii")
            lock_path = root / "db.lock"
            try:
                os.symlink(target, lock_path)
            except OSError:
                if os.name != "nt":
                    self.skipTest("symlinks unavailable")
                target_dir = root / "realdir"
                target_dir.mkdir()
                subprocess.run(["cmd", "/c", "mklink", "/J", str(lock_path), str(target_dir)],
                               check=True, capture_output=True)
            with self.assertRaises(T.TurnLogRefusal) as ctx:
                T._take_lock(str(lock_path))
            self.assertEqual(ctx.exception.reason, "not_a_turn_log")
            # Platform ELOOP translates to not_a_turn_log; ENOSYS must propagate as OSError.
            plain = str(root / "plain.lock")
            with patch.object(os, "open", side_effect=OSError(errno.ELOOP, "loop")), \
                 self.assertRaises(T.TurnLogRefusal) as ctx_eloop:
                T._take_lock(plain)
            self.assertEqual(ctx_eloop.exception.reason, "not_a_turn_log")
            with patch.object(os, "open", side_effect=OSError(errno.ENOSYS, "nosys")), \
                 self.assertRaises(OSError) as ctx_enosys:
                T._take_lock(plain)
            self.assertEqual(ctx_enosys.exception.errno, errno.ENOSYS)

    @_NEED_LOCK
    def test_m47_turnlog_snapshot_fold_and_blob_integrity(self) -> None:
        big = "A" * 5000
        # 1) Tampered snapshot omitting live blob fails verify() and gc() even if later turn overwrites field.
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "m47.db")
            with contextlib.closing(T.TurnLog(path, k=2)) as lg:
                lg.append_turn(_turn(1, doc=big, flag=True))
                lg.append_turn(_turn(2, note="ok"))
                lg.append_turn(_turn(3, doc="small"))
                with contextlib.closing(sqlite3.connect(path)) as conn:
                    row = conn.execute("SELECT state FROM snapshot WHERE seq = 2").fetchone()
                    snap_obj = json.loads(zlib.decompress(bytes(row[0])).decode("utf-8"))
                    snap_obj["state"]["latest"] = {"flag": {"v": 1}, "note": {"v": "ok"}}
                    conn.execute("UPDATE snapshot SET state = ?, blob_digests = '[]' WHERE seq = 2",
                                 (zlib.compress(json.dumps(snap_obj).encode("utf-8")),))
                    conn.commit()
                with self.assertRaises(T.TurnLogRefusal) as ctx_gc:
                    lg.gc(retain=1)
                self.assertEqual(ctx_gc.exception.reason, "gc_failed")
                with contextlib.closing(sqlite3.connect(path)) as conn_chk:
                    self.assertEqual(conn_chk.execute("SELECT count(*) FROM blobs").fetchone()[0], 1)
            with contextlib.closing(T.TurnLog(path, k=2)) as lg_v:
                with self.assertRaises(T.TurnLogRefusal) as ctx_v:
                    lg_v.verify()
                self.assertEqual(ctx_v.exception.reason, "snapshot_state_mismatch")
        # 2) Missing GC horizon snapshot fails verify(); same-ID retry and duplicate append fail on damaged blob.
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "dup.db")
            with contextlib.closing(T.TurnLog(path, k=1)) as lg:
                lg.append_turn(_turn(1, "effect", doc=big))
                lg.append_turn(_turn(2, note="ok"))
                lg.gc(retain=1)
                with contextlib.closing(sqlite3.connect(path)) as conn:
                    conn.execute("DELETE FROM snapshot WHERE seq = 2")
                    conn.commit()
                with self.assertRaises(T.TurnLogRefusal) as ctx_miss:
                    lg.verify()
                self.assertEqual(ctx_miss.exception.reason, "snapshot_missing")
            path2 = os.path.join(td, "dup2.db")
            with contextlib.closing(T.TurnLog(path2, k=4)) as lg2:
                lg2.append_turn(_turn(1, "effect", doc=big))
                with contextlib.closing(sqlite3.connect(path2)) as conn:
                    conn.execute("UPDATE blobs SET bytes = ?", (b"corrupted",))
                    conn.commit()
                t_retry = T.EffectTicket()
                with self.assertRaises(T.TurnLogRefusal) as ctx_ret:
                    lg2.append_turn(_turn(1, "effect", doc=big), ticket=t_retry)
                self.assertEqual(ctx_ret.exception.reason, "blob_digest_mismatch")
                self.assertFalse(t_retry.settled)

    def test_snapshot_decode_rejects_trailing_bytes_nonfinite_values_and_nested_refs(self) -> None:
        log_d = _memory_log(self)
        raw_ok = zlib.compress(b'{"head":"00","state":{"count":0,"kinds":{},"latest":{},"open_approvals":[]}}')
        self.assertRaises(T.TurnLogRefusal, log_d._decode_snapshot, raw_ok + b"TRAILING")
        for bad_json in (
            b'{"head":"00","state":{"count":0,"kinds":{},"latest":{"x":{"v":1e999}},"open_approvals":[]}}',
            b'{"head":"00","state":{"count":0,"kinds":{"turn":1e999},"latest":{},"open_approvals":[]}}',
        ):
            self.assertRaises(T.TurnLogRefusal, log_d._decode_snapshot, zlib.compress(bad_json))
        self.assertRaises(T.TurnLogRefusal, T.TurnLog._parse_snapshot_refs, "[" * 5000 + "]" * 5000)


if __name__ == "__main__":
    unittest.main()
