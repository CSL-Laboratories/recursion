"""Stage-2 GV-13a Track-2 Rex regression tests: lazy output writer, O(1) flight store, lock-convoy cure."""

from __future__ import annotations

import json
import pathlib
import tempfile
import threading
import types
import unittest
from unittest import mock

from recursion_core.daemon import _in_process_launcher as inproc
from recursion_core.daemon import launcher as daemon_launcher
from recursion_core.events.tests import sqlite_wal_stub
from recursion_core.vfs import capture as vfs_capture
from recursion_core.vfs.overlay import Mount
from recursion_core.workspace import _flight_control as flight_control
from recursion_core.workspace import _flight_store as flight_store
from recursion_core.workspace import _types as wt
from recursion_core.workspace import flight_recorder
from recursion_core.workspace import hooks as workspace_hooks
from recursion_core.workspace.tests.test_flight_live_control_wiring import (
    _make_composed_daemon,
    _shutdown_harness,
)


class _StubRunContext:
    """Minimal RunContext double to exercise InProcessLoopLauncher under bound_run."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        self.cancelled = False
        self.launches = 0
        self.breaker = None
        self.admitted = None
        self.bound = False
        self.working_directory = None
        self.launched_calls: list[tuple[str, object]] = []

    def launched(self, cgroup: str, handle: object) -> bool:
        self.launched_calls.append((cgroup, handle))
        return True


class LazyBoundedOutputWriterRexTests(unittest.TestCase):
    def test_lazy_writer_defers_disk_io_until_first_delta_and_enforces_cap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv13a-lazy-out-") as tmp:
            state_dir = pathlib.Path(tmp)
            # 1. Close before any delta writes zero directories and zero files.
            idle = inproc._BoundedOutputWriter(None, state_dir=state_dir, run_id="run-idle-01", max_bytes=256)
            self.assertIsNone(idle._fd)
            self.assertFalse((state_dir / "runs").exists())
            idle.close()
            self.assertFalse((state_dir / "runs").exists())
            self.assertFalse(idle.write_delta("after-close"))
            self.assertFalse((state_dir / "runs").exists())

            # 2. First delta creates runs/<run_id>/stdout.jsonl immediately and enforces max_bytes.
            cap = 200
            writer = inproc._BoundedOutputWriter(None, state_dir=state_dir, run_id="run-lazy-02", max_bytes=cap)
            target = state_dir / "runs" / "run-lazy-02" / "stdout.jsonl"
            self.assertIsNone(writer._fd)
            self.assertFalse(target.exists())

            self.assertTrue(writer.write_delta("alpha "))
            self.assertIsNotNone(writer._fd)
            self.assertTrue(target.is_file())
            self.assertTrue(writer.write_delta("beta"))
            # Exceeding cap closes cleanly without writing a partial JSONL line.
            self.assertFalse(writer.write_delta("x" * 200))
            self.assertTrue(writer.capped)
            self.assertIsNone(writer._fd)
            writer.close()

            raw = target.read_bytes()
            self.assertLessEqual(len(raw), cap)
            lines = [json.loads(line) for line in raw.decode("utf-8").splitlines()]
            self.assertEqual([line["params"]["delta"] for line in lines], ["alpha ", "beta"])

            # 3. Direct run_dir caller retains eager backward-compatible open.
            eager_dir = state_dir / "runs" / "run-eager-03"
            eager_dir.mkdir(parents=True)
            eager = inproc._BoundedOutputWriter(eager_dir, max_bytes=256)
            try:
                self.assertIsNotNone(eager._fd)
                self.assertTrue((eager_dir / "stdout.jsonl").is_file())
            finally:
                eager.close()
                self.assertIsNone(eager._fd)

    def test_in_process_launcher_under_bound_run_creates_zero_files_on_start(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv13a-launch-lazy-") as tmp:
            state_dir = pathlib.Path(tmp)
            ln = inproc.InProcessLoopLauncher("recursion_loop", state_dir=state_dir, max_output_bytes=4096)

            # Launch with delta: no disk I/O during __call__(), file appears on first publish_delta().
            ctx1 = _StubRunContext("run-ctx-01")
            with daemon_launcher.bound_run(ctx1):
                h1 = ln(["recursion_loop"], env={})
            self.assertFalse((state_dir / "runs").exists())
            h1.enter_loop()
            h1.publish_delta("stream-chunk-1")
            out1 = state_dir / "runs" / "run-ctx-01" / "stdout.jsonl"
            self.assertTrue(out1.is_file())
            self.assertIn("stream-chunk-1", out1.read_text(encoding="utf-8"))
            h1.exit_loop()
            ln.release("run-ctx-01")

            # Launch with zero deltas: exit_loop creates run_dir for result.json without creating empty stdout.jsonl.
            ctx2 = _StubRunContext("run-ctx-02")
            with daemon_launcher.bound_run(ctx2):
                h2 = ln(["recursion_loop"], env={})
            self.assertFalse((state_dir / "runs" / "run-ctx-02").exists())
            h2.enter_loop()
            h2.exit_loop()
            ln.release("run-ctx-02")
            self.assertTrue((state_dir / "runs" / "run-ctx-02").is_dir())
            self.assertFalse((state_dir / "runs" / "run-ctx-02" / "stdout.jsonl").exists())

            # Startup failure BEFORE enter_loop() (e.g. max_turns=0 ValueError): mark_completed/release still creates run_dir.
            ctx3 = _StubRunContext("run-ctx-03")
            with daemon_launcher.bound_run(ctx3):
                h3 = ln(["recursion_loop"], env={})
            self.assertFalse((state_dir / "runs" / "run-ctx-03").exists())
            h3.mark_completed(1)
            ln.release("run-ctx-03")
            self.assertTrue((state_dir / "runs" / "run-ctx-03").is_dir())
            self.assertFalse((state_dir / "runs" / "run-ctx-03" / "stdout.jsonl").exists())


class FlightBundleStoreO1RexTests(unittest.TestCase):
    def test_exact_scandir_budget_enforces_in_place_growth_and_external_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gv13a-store-o1-") as tmp:
            sd = pathlib.Path(tmp)
            budget = 24_000
            store = flight_store.FlightBundleStore(sd, budget_bytes=budget)
            store.get_or_create_hmac_key()
            store.seed_from_disk()

            p400 = b'{"p":"' + (b"a" * 391) + b'"}\n'
            self.assertEqual(len(p400), 400)
            for idx in range(25):
                ok, reason, ev = store.write_bundle(f"b-{idx:03d}", p400, recorded_seq=idx + 1)
                self.assertTrue(ok, (idx, reason))
                self.assertEqual(ev, 0)
            p700 = b'{"p":"' + (b"b" * 691) + b'"}\n'
            p200 = b'{"p":"' + (b"c" * 191) + b'"}\n'
            self.assertTrue(store.write_bundle("b-005", p700, recorded_seq=26)[0])
            self.assertTrue(store.write_bundle("b-005", p200, recorded_seq=27)[0])

            # External file planted in flight/ -> budget enforced immediately without evicting existing bundles.
            assert store.flight_dir is not None and store.bundles_dir is not None
            ext_f = store.flight_dir / "external_flight.bin"
            ext_f.write_bytes(b"X" * (budget - 200))
            ok_ef, reason_ef, ev_ef = store.write_bundle("b-blocked-f", p400, recorded_seq=28)
            self.assertFalse(ok_ef)
            self.assertEqual(reason_ef, "flight_ring_budget_exhausted")
            self.assertEqual(ev_ef, 0)
            ext_f.unlink()

            # External file planted in bundles/ -> detected and refused before eviction.
            ext_b = store.bundles_dir / "external_bundles.bin"
            ext_b.write_bytes(b"Y" * (budget - 200))
            ok_eb, reason_eb, ev_eb = store.write_bundle("b-blocked-b", p400, recorded_seq=29)
            self.assertFalse(ok_eb)
            self.assertEqual(reason_eb, "flight_ring_budget_exhausted")
            self.assertEqual(ev_eb, 0)
            ext_b.unlink()

            # Codex P2 regression: in-place append to a DIFFERENT existing bundle never breaches budget.
            small_sd = pathlib.Path(tmp) / "small_budget"
            small_sd.mkdir()
            small_store = flight_store.FlightBundleStore(small_sd, budget_bytes=4096)
            small_store.get_or_create_hmac_key()
            small_store.seed_from_disk()
            assert small_store.bundles_dir is not None
            self.assertTrue(small_store.write_bundle("first", b"A" * 100, recorded_seq=1)[0])
            first_path = small_store.bundles_dir / "first.json"
            with open(first_path, "ab") as fh:
                fh.write(b"Z" * 3800)
            ok_second, _reason_second, evicted_second = small_store.write_bundle("second", b"B" * 300, recorded_seq=2)
            self.assertTrue(ok_second)
            self.assertEqual(evicted_second, 1)
            self.assertLessEqual(small_store.total_flight_bytes(), 4096)

            # Removal restores budget and eviction stays exact across rapid overwrites/evictions.
            p3000 = b'{"p":"' + (b"d" * 2991) + b'"}\n'
            for j in range(12):
                ok_ev, reason_ev, _ = store.write_bundle(f"big-{j:02d}", p3000, recorded_seq=40 + j)
                self.assertTrue(ok_ev, (j, reason_ev))
                self.assertLessEqual(store.total_flight_bytes(), budget)

    def test_single_pass_envelope_serialization_is_bit_identical_with_adversarial_prose(self) -> None:
        mount = Mount(vfs_capture.snapshot_from_files({"/a.txt": b"hello\n"}))
        rec = flight_recorder.CausalFlightRecorder(turnlog_dir=None)
        sess = rec.start_session("adv-run", mount, mount.fork(mount.main))
        sess.read_file("/a.txt")
        adv_claim = 'claimed ,"envelope_schema":"fake","envelope_hmac":"0000" ok'
        adv_cot = 'thought {"bundle_id":"spoof","envelope_schema":"x"}'
        bundle, _rcpt = sess.finish(assistant_claim=adv_claim, cot_trace=adv_cot, retain_mount_in_ring=False)

        key = b"k" * 32
        raw = flight_store._serialize_bundle_envelope(
            "adv-run", bundle, hmac_key=key, source="daemon_run", recorded_seq=7,
            recorded_at=1234.567891, promoted=False, promotion_reason="trivial_pass_dropped",
            rubric_dict={"rubric_id": "r1", "checks": [{"check_id": "c1", "kind": "all_tool_exits_ok", "weight": 1.0}]},
        )
        # Reconstruct reference envelope with full canonical_json + _compute_envelope_hmac.
        doc = json.loads(raw.decode("ascii"))
        body = {k: v for k, v in doc.items() if k != "envelope_hmac"}
        expected_mac = flight_store._compute_envelope_hmac(key, body)
        self.assertEqual(doc["envelope_hmac"], expected_mac)
        reference = (wt.canonical_json({**body, "envelope_hmac": expected_mac}) + "\n").encode("ascii")
        self.assertEqual(raw, reference)

        loaded, rubric, meta = flight_store._deserialize_bundle_envelope("adv-run", raw, hmac_key=key)
        self.assertEqual(loaded.assistant_claim, adv_claim)
        self.assertEqual(loaded.cot_trace, adv_cot)
        self.assertEqual(meta["recorded_seq"], 7)
        self.assertIsNotNone(rubric)


class FlightControllerConcurrencyAndRecorderRexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        sqlite_wal_stub.setUpModule()

    def test_concurrent_run_start_never_overwrites_finalized_run_result_bundle(self) -> None:
        tmpdir, state_dir, hooks, control, _reg, starter, context, store = _make_composed_daemon()
        self.addCleanup(_shutdown_harness, tmpdir, hooks, context, store)

        svc = workspace_hooks.service_of(hooks)
        ctrl = svc._flight
        orig_serialize = flight_control._serialize_bundle_envelope

        run_count = 16
        gates = {f"race-{i:02d}": (threading.Event(), threading.Event()) for i in range(run_count)}

        def _gated_serialize(bundle_id, bundle, **kwargs):
            # Hold the non-finalized run.start serialization until after on_run_result finishes committing.
            has_finish = any(step.tool == "daemon.run.finish" for step in bundle.steps)
            if not has_finish and bundle_id in gates:
                entered, release = gates[bundle_id]
                entered.set()
                release.wait(timeout=5.0)
            return orig_serialize(bundle_id, bundle, **kwargs)

        errors: list[BaseException] = []
        err_lock = threading.Lock()

        with mock.patch.object(flight_control, "_serialize_bundle_envelope", side_effect=_gated_serialize):
            def _drive_one(idx: int) -> None:
                rid = f"race-{idx:02d}"
                entered, release = gates[rid]

                def _slow_start() -> None:
                    try:
                        ctrl.on_run_event(
                            "run.start",
                            {"tenant": "t1", "engine": "recursion_loop", "prompt": f"p-{idx}"},
                            {"code": "started", "run": {"run_id": rid, "tenant": "t1", "engine": "recursion_loop", "state": "running"}},
                        )
                    except BaseException as exc:  # noqa: BLE001
                        with err_lock:
                            errors.append(exc)

                t_start = threading.Thread(target=_slow_start)
                t_start.start()
                self.assertTrue(entered.wait(timeout=5.0), f"run.start did not reach serialize for {rid}")
                # Finalize on_run_result while run.start is paused mid-serialization.
                ctrl.on_run_result(rid, {"status": "ok", "code": None, "text": f"final-claim-{idx}"})
                release.set()
                t_start.join(timeout=10.0)
                self.assertFalse(t_start.is_alive())

            workers = [threading.Thread(target=_drive_one, args=(i,)) for i in range(run_count)]
            for w in workers:
                w.start()
            for w in workers:
                w.join(timeout=15.0)
                self.assertFalse(w.is_alive())

        self.assertEqual(errors, [])
        for idx in range(run_count):
            rid = f"race-{idx:02d}"
            # Both RAM cache and cold disk reload must retain the finalized bundle, never the slower start bundle.
            b_ram, _r, _m, err_ram = ctrl._load_bundle(rid, cold_reload=False)
            b_disk, _r2, _m2, err_disk = ctrl._load_bundle(rid, cold_reload=True)
            self.assertIsNone(err_ram)
            self.assertIsNone(err_disk)
            assert b_ram is not None and b_disk is not None
            self.assertEqual(b_ram.assistant_claim, f"final-claim-{idx}")
            self.assertEqual(b_disk.assistant_claim, f"final-claim-{idx}")
            self.assertIn("daemon.run.finish", [s.tool for s in b_ram.steps])
            self.assertIn("daemon.run.finish", [s.tool for s in b_disk.steps])
            self.assertTrue((state_dir / "flight" / "bundles" / f"{rid}.json").is_file())

    def test_clone_json_value_and_recorded_session_maps_ram_exact_parity(self) -> None:
        # 1. clone_json_value matches json.loads(canonical_json(x)) and isolates mutations.
        nested = {"a": 1, "b": True, "c": None, "d": 2.5, "e": [1, ("x", {"k": "v"})]}
        cloned = wt.clone_json_value(nested)
        self.assertEqual(cloned, json.loads(wt.canonical_json(nested)))
        nested["e"][1] = "mutated"
        self.assertEqual(cloned["e"][1], ["x", {"k": "v"}])
        self.assertEqual(wt.clone_json_value({1: "numkey"}), {"1": "numkey"})
        with self.assertRaises(ValueError):
            wt.clone_json_value({"bad": float("nan")})
        with self.assertRaises(TypeError):
            wt.clone_json_value({"bad": object()})

        # 2. RecordedSession._maps_ram stays exact across all VFS ops.
        mount = Mount(vfs_capture.snapshot_from_files({"/dir/a.txt": b"one\n", "/dir/b.txt": b"two\n"}))
        rec = flight_recorder.CausalFlightRecorder(turnlog_dir=None)
        sess = rec.start_session("maps-parity", mount, mount.fork(mount.main))

        def _assert_maps_exact() -> None:
            expected = wt.boundary_maps_ram_bytes(
                sess._read_set, sess._write_set, sess._read_pre, sess._write_pre, sess._write_post, sess._dir_listings,
            )
            self.assertEqual(sess._maps_ram, expected)

        _assert_maps_exact()
        sess.read_file("/dir/a.txt")
        _assert_maps_exact()
        sess.list_dir("/dir")
        _assert_maps_exact()
        sess.search_files("one")
        _assert_maps_exact()
        sess.write_file("/dir/a.txt", "one-updated\n")
        _assert_maps_exact()
        sess.record_tool_output("custom.tool", "ok", path="/dir/a.txt", args=types.MappingProxyType({"n": 1}))
        _assert_maps_exact()
        sess.delete_file("/dir/b.txt")
        _assert_maps_exact()
        sess.finish(retain_mount_in_ring=False)

        # 3. RecorderStoppedError is a typed RuntimeError subclass raised after shutdown.
        rec.shutdown()
        self.assertTrue(issubclass(flight_recorder.RecorderStoppedError, RuntimeError))
        sess2 = rec.start_session("stopped-run", mount, mount.fork(mount.main))
        with self.assertRaises(flight_recorder.RecorderStoppedError):
            sess2.finish(retain_mount_in_ring=False)


if __name__ == "__main__":
    unittest.main()
