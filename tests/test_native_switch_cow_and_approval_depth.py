"""Portable tests for native selection, workspace cleanup and approval event depth."""

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from unittest import mock

_CORE_ROOT = str(Path(__file__).resolve().parents[1] / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core import _native
from recursion_core.approvals import model
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.events import db
from recursion_core.vfs.cow_linux import LinuxBtrfsSnapshotBackend, LinuxOverlayUserxattrBackend
from recursion_core.vfs.cow_substrate import CowHandle, CowRefused, Isolation


class NativeProbeTests(unittest.TestCase):
    def test_only_a_stripped_zero_disables_the_module(self):
        module = ModuleType(_native.MODULE)
        module.BUILD_TAG = _native.build_tag()
        for expected, values in ((None, (" 0 ", "\t0\n", "0")), (module, (" 1 ", "", "   ", "00", "false"))):
            for value in values:
                with self.subTest(value=value), mock.patch.dict(os.environ, {_native.SWITCH: value}):
                    with mock.patch.object(_native.importlib, "import_module", return_value=module) as load:
                        self.assertIs(_native.probe(), expected)
                        if expected is None:
                            load.assert_not_called()
                        else:
                            load.assert_called_once_with(_native.MODULE)


class LinuxReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "root"
        self.workspace = self.root / "workspace"
        self.workspace.mkdir(parents=True)
        self.run_command = mock.Mock()

    def handle(self, backend):
        return CowHandle(backend.tier, self.root.parent / "source", self.workspace,
                         Isolation.ADVERSARIAL, 1, meta={"root": self.root}, _backend=backend)

    def test_overlay_retries_only_rmtree(self):
        handle = self.handle(LinuxOverlayUserxattrBackend(runner=self.run_command))
        with mock.patch.object(os.path, "ismount", return_value=False):
            with mock.patch.object(shutil, "rmtree", side_effect=OSError) as remove:
                with self.assertRaises(OSError):
                    handle.release()
                remove.assert_called_once_with(self.root)
            self.assertFalse(handle.released)
            self.assertTrue(self.root.exists())
            handle.release()
        self.run_command.assert_called_once_with(["/bin/umount", "-i", str(self.workspace)])
        self.assertTrue(handle.released)
        self.assertFalse(self.root.exists())

    def test_overlay_never_removes_a_mounted_workspace(self):
        for unmounted in (False, True):
            with self.subTest(unmounted=unmounted), mock.patch.object(os.path, "ismount", return_value=True):
                handle = self.handle(LinuxOverlayUserxattrBackend(runner=self.run_command))
                handle.meta["unmounted"] = unmounted
                with mock.patch.object(shutil, "rmtree") as remove:
                    with self.assertRaises(CowRefused) as error:
                        handle.release()
                    remove.assert_not_called()
                self.assertEqual(error.exception.args, ("E_COW_TIER_UNAVAILABLE", "/bin/umount"))
                self.assertFalse(handle.released)
                self.assertTrue(self.workspace.exists())
        self.assertEqual(self.run_command.call_count, 2)

    def test_overlay_recovers_after_completed_unmount(self):
        handle = self.handle(LinuxOverlayUserxattrBackend(runner=self.run_command))
        with mock.patch.object(os.path, "ismount", return_value=True) as mounted:
            def unmount_then_fail(args):
                mounted.return_value = False
                raise CowRefused("E_COW_TIER_UNAVAILABLE", args[0])

            self.run_command.side_effect = unmount_then_fail
            handle.release()
        self.run_command.assert_called_once_with(["/bin/umount", "-i", str(self.workspace)])
        self.assertTrue(handle.released)
        self.assertFalse(self.root.exists())

    def test_overlay_propagates_failure_without_a_mount_transition(self):
        failure = CowRefused("E_COW_TIER_UNAVAILABLE", "/bin/umount")
        self.run_command.side_effect = failure
        for mounted in (True, False):
            with self.subTest(mounted=mounted), mock.patch.object(os.path, "ismount", return_value=mounted):
                handle = self.handle(LinuxOverlayUserxattrBackend(runner=self.run_command))
                for _ in range(2):
                    with self.assertRaises(CowRefused) as error:
                        handle.release()
                    self.assertIs(error.exception, failure)
                    self.assertFalse(handle.released)
                    self.assertTrue(self.workspace.exists())

    def test_btrfs_retries_only_rmdir(self):
        handle = self.handle(LinuxBtrfsSnapshotBackend(runner=self.run_command))
        self.run_command.side_effect = lambda args: Path(args[-1]).rmdir()
        blocker = self.root / "busy"
        blocker.touch()
        with self.assertRaises(OSError):
            handle.release()
        self.assertFalse(handle.released)
        self.assertFalse(self.workspace.exists())
        blocker.unlink()
        handle.release()
        self.run_command.assert_called_once_with(["/usr/bin/btrfs", "subvolume", "delete", str(self.workspace)])
        self.assertTrue(handle.released)
        self.assertFalse(self.root.exists())

    def test_btrfs_never_removes_parent_of_existing_snapshot(self):
        for deleted in (False, True):
            with self.subTest(deleted=deleted):
                handle = self.handle(LinuxBtrfsSnapshotBackend(runner=self.run_command))
                handle.meta["deleted"] = deleted
                with mock.patch.object(Path, "rmdir") as remove:
                    with self.assertRaises(CowRefused) as error:
                        handle.release()
                    remove.assert_not_called()
                self.assertEqual(error.exception.args, ("E_COW_TIER_UNAVAILABLE", "/usr/bin/btrfs"))
                self.assertFalse(handle.released)
                self.assertTrue(self.workspace.exists())
        self.assertEqual(self.run_command.call_count, 2)

    def test_btrfs_recovers_after_completed_delete(self):
        def delete_then_fail(args):
            Path(args[-1]).rmdir()
            raise CowRefused("E_COW_TIER_UNAVAILABLE", args[0])

        self.run_command.side_effect = delete_then_fail
        handle = self.handle(LinuxBtrfsSnapshotBackend(runner=self.run_command))
        handle.release()
        self.assertTrue(handle.released)
        self.assertFalse(self.root.exists())

    def test_btrfs_propagates_failure_without_a_workspace_transition(self):
        failure = CowRefused("E_COW_TIER_UNAVAILABLE", "/usr/bin/btrfs")
        self.run_command.side_effect = failure
        for exists in (True, False):
            with self.subTest(exists=exists):
                if not exists:
                    self.workspace.rmdir()
                handle = self.handle(LinuxBtrfsSnapshotBackend(runner=self.run_command))
                with self.assertRaises(CowRefused) as error:
                    handle.release()
                self.assertIs(error.exception, failure)
                self.assertFalse(handle.released)
                self.assertTrue(self.root.exists())


class ApprovalDepthTests(unittest.TestCase):
    def setUp(self):
        # FakeStore runs EventStore's transaction and envelope checks on temporary SQLite.
        self.store = db.FakeStore()
        self.addCleanup(self.store.close)
        self.queue = ApprovalQueue(clock=lambda: 0, mint=lambda: "apr-test", deadlines={"engine_tool": 60})
        self.queue.attach(self.store)

    @staticmethod
    def effect(depth):
        # The event adds four levels above the nested value: payload, effect, input, value.
        value = "leaf"
        for _ in range(depth):
            value = [value]
        return {"kind": "engine_tool", "engine": "test", "session_id": "ses-test", "run_id": "run-test",
                "tool": "read", "cwd": ".", "input": {"value": value}}

    def new_request(self, effect):
        return model.new_request(approval_id="apr-test", source="engine_tool", effect=effect,
                                 session_id=effect["session_id"], run_id=effect["run_id"], turn_id=None,
                                 requested_at=self.queue.now(), expires_at="1970-01-01T00:01:00.000Z")

    def request(self, effect):
        return self.queue.request("engine_tool", effect, session_id=effect["session_id"],
                                  run_id=effect["run_id"], engine_request_id="request-1")

    def assert_depth_fits(self, depth):
        effect = self.effect(depth)
        record = self.new_request(effect)
        changed = model.change(self.new_request(self.effect(0)), effect=effect)
        self.assertEqual(changed, dict(record, revision=2))
        approval_id = self.request(effect)
        row = self.store.rows[("approvals_records", approval_id)]
        self.assertEqual(json.loads(row["record"]), record)
        event, = self.store.events
        self.assertEqual(event["type"], "approval.requested")
        self.assertEqual(event["payload"], record)

    def assert_depth_refused(self, depth):
        effect = self.effect(depth)
        original = self.new_request(self.effect(0))
        for operation, args in ((self.new_request, (effect,)), (model.change, (original, effect)),
                                (self.request, (effect,))):
            with self.subTest(operation=operation.__name__):
                with self.assertRaises(model.ApprovalRefused) as error:
                    operation(*args)
                self.assertEqual(error.exception.code, "too_deep")
                self.assertEqual(self.store.rows, {})
                self.assertEqual(self.store.events, [])

    def test_depth_60_commits(self):
        self.assert_depth_fits(60)

    def test_deeper_requests_leave_no_rows_or_events(self):
        for depth in (61, 62, 63):
            with self.subTest(depth=depth):
                self.assert_depth_refused(depth)

    def test_depth_tracks_the_event_store_limit(self):
        with mock.patch.object(db, "MAX_DEPTH", 10):
            self.assert_depth_refused(7)
            self.assert_depth_fits(6)


if __name__ == "__main__":
    unittest.main()
