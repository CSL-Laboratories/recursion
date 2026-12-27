"""Hardening tests for workspace replay, _dwpd ledger recovery, and self-diff snapshots."""

from __future__ import annotations

import json
import os
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from recursion_core.workspace import _dwpd, hooks, replay
from recursion_core.workspace._durable_io import DurableIOError
from recursion_core.workspace.flight_recorder import AmbientBoundary, CausalFlightRecorder
from recursion_core.workspace.replay import Mount, snapshot_from_files


class ReplayHardeningTests(unittest.TestCase):
    def test_failed_trajectory_releases_caller_recorder_ram(self) -> None:
        mount = Mount(snapshot_from_files({"/a": b"hello"}))
        with CausalFlightRecorder(max_ram_bytes=4096) as rec:
            for idx in range(5):
                with self.assertRaises(KeyError):
                    replay.execute_trajectory(
                        mount,
                        mount.fork(mount.main),
                        (
                            replay.TrajectoryAction("vfs.cat", "/a"),
                            replay.TrajectoryAction("vfs.search"),
                        ),
                        run_id=f"fail-{idx}",
                        ambient_boundary=AmbientBoundary.create(),
                        recorder=rec,
                    )
            self.assertEqual(len(rec._active_ram_bytes), 0)

    def test_malformed_vfs_write_refuses_without_clobbering_file(self) -> None:
        mount = Mount(snapshot_from_files({"/a": b"keep"}))
        for bad_args in (
            {"is_binary": True}, {"content_b64": "YWJj\n"}, {"content_b64": "!!!!"},
            {"content_utf8": 5}, {"content": None}, {"content_b64": 123},
        ):
            with self.subTest(bad_args=bad_args):
                branch = mount.fork(mount.main)
                with self.assertRaises(ValueError):
                    replay.execute_trajectory(
                        mount,
                        branch,
                        (replay.TrajectoryAction("vfs.write", "/a", bad_args),),
                        run_id="bad-write",
                        ambient_boundary=AmbientBoundary.create(),
                    )
                self.assertEqual(branch.view().lookup("/a").data, b"keep")

    def test_vfs_write_without_content_writes_empty_bytes(self) -> None:
        mount = Mount(snapshot_from_files({"/a": b"keep"}))
        branch = mount.fork(mount.main)
        replay.execute_trajectory(
            mount,
            branch,
            (replay.TrajectoryAction("vfs.write", "/a", {}),),
            run_id="empty-write",
            ambient_boundary=AmbientBoundary.create(),
        )
        self.assertEqual(branch.view().lookup("/a").data, b"")

    def test_classify_terminal_status_rejects_non_bool_and_bool_exit(self) -> None:
        for bad_exit, bad_seen in ((False, True), (True, True), (0, "false"), (0, 1)):
            with self.subTest(bad_exit=bad_exit, bad_seen=bad_seen):
                with self.assertRaises(DurableIOError):
                    replay.classify_terminal_status(bad_exit, bad_seen, strict=True)  # type: ignore[arg-type]


class DwpdAndHooksHardeningTests(unittest.TestCase):
    def test_validate_dwpd_budget_numeric_inputs(self) -> None:
        class _F(float):
            pass

        with self.subTest(max_dwpd="float subclass"):
            self.assertEqual(_dwpd.validate_dwpd_budget(512, 1_000_000, _F(0.005), None), 5000)
        for invalid in (True, 10**400):
            with self.subTest(max_dwpd=invalid), self.assertRaises(ValueError):
                _dwpd.validate_dwpd_budget(512, 10**12, invalid, None)
        self.assertEqual(_dwpd.validate_dwpd_budget(512, 10**400, 0.005, None), _dwpd.DEFAULT_MAX_SSD_BYTES_PER_DAY)

    def test_load_dwpd_ledger_rejects_invalid_pending_page_keys_and_frame_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dbp = Path(td) / "turnlog.sqlite"
            sidecar = _dwpd.dwpd_sidecar_path(dbp)
            hdr_part = struct.pack(">6I", _dwpd._WAL_MAGIC_LE, _dwpd._WAL_FORMAT_VERSION, 4096, 0, 1, 2)
            hc0, hc1 = _dwpd.wal_checksum(hdr_part, 0, 0, big_endian=False)
            Path(f"{dbp}-wal").write_bytes(hdr_part + struct.pack(">2I", hc0, hc1))

            base_doc = {
                "schema": _dwpd.DWPD_LEDGER_SCHEMA,
                "date_utc": _dwpd.utc_date_for_day(20000),
                "day_ordinal": 20000,
                "bytes_written": 0,
                "pending_bytes": 4096,
                "pending_kind": "checkpoint",
                "last_observed_physical_bytes": 0,
                "last_observed_files": {"db": 0, "wal": 0, "shm": 0},
                "last_observed_wal": {
                    "salt1": 1, "salt2": 2, "page_size": 4096, "committed_frames": 1, "valid_frames": 1,
                    "last_valid_cksum": [0, 0], "mx_page": 1, "backfilled_frames": 0,
                    "unbackfilled_unique_bytes": 4096, "mid_ckpt_charged": [], "tail_frame_hashes": [],
                },
            }
            for bad_key in ("0", "-1", "abc", str(10**100)):
                with self.subTest(bad_key=bad_key):
                    sidecar.write_text(json.dumps({**base_doc, "pending_page_hashes": {bad_key: "deadbeef"}}), encoding="ascii")
                    with self.assertRaises(ValueError):
                        _dwpd.load_dwpd_ledger(dbp, 20000)

            bad_wal = dict(base_doc["last_observed_wal"], committed_frames=4, valid_frames=1)
            sidecar.write_text(json.dumps({**base_doc, "last_observed_wal": bad_wal}), encoding="ascii")
            with self.assertRaises(ValueError):
                _dwpd.load_dwpd_ledger(dbp, 20000)

    def test_load_dwpd_state_uses_single_reconciled_wal_read(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dbp = Path(td) / "turnlog.sqlite"
            calls = []
            orig = _dwpd.read_wal_state

            def counting_read(*args, **kwargs):
                calls.append(1)
                return orig(*args, **kwargs)

            _dwpd.save_dwpd_ledger(dbp, 20000, 100)
            with patch.object(_dwpd, "read_wal_state", side_effect=counting_read):
                spent, _wal = _dwpd.load_dwpd_state(dbp, 20000)
            self.assertEqual(spent, 100)
            self.assertEqual(len(calls), 1)

    def test_save_dwpd_ledger_unlinks_temp_on_replace_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dbp = Path(td) / "turnlog.sqlite"
            with patch.object(os, "replace", side_effect=PermissionError("denied")):
                with self.assertRaises(PermissionError):
                    _dwpd.save_dwpd_ledger(dbp, 20000, 10)
            leftovers = [p for p in Path(td).iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

    def test_workspace_service_self_diff_reuses_single_view(self) -> None:
        svc = hooks.WorkspaceFlightService()
        mount = svc.mount_files("m1", {"/a": b"v1"})
        branch = mount.branch(0)
        orig_view = branch.view
        entered = threading.Event()
        release = threading.Event()
        call_count = [0]

        def wrapped_view():
            call_count[0] += 1
            v = orig_view()
            if call_count[0] == 1:
                entered.set()
                release.wait(2.0)
            return v

        mutator_errors: list[BaseException] = []

        def mutator():
            try:
                if entered.wait(2.0):
                    branch.commit({"/a": b"v2"}, branch.generation)
            except BaseException as exc:  # noqa: BLE001
                mutator_errors.append(exc)
            finally:
                release.set()

        t = threading.Thread(target=mutator, daemon=True)
        t.start()
        try:
            with patch.object(branch, "view", side_effect=wrapped_view):
                res = svc.diff("m1", base_branch_id=0, target_branch_id=0)
        finally:
            release.set()
            t.join(2.0)
        self.assertEqual(mutator_errors, [])
        self.assertEqual(res["changes"], [])
        self.assertEqual(res["base_tree_digest"], res["target_tree_digest"])
        self.assertEqual(call_count[0], 1)


if __name__ == "__main__":
    unittest.main()
