"""A-3: delayed directory preparation, lazy bound launches, and pending flight reads."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.daemon import _in_process_launcher as inproc
from recursion_core.daemon.launcher import RunContext, bound_run
from recursion_core.workspace import _flight_control as flight_control
from recursion_core.workspace.hooks import WorkspaceFlightService


class LauncherRaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.queued = []
        self.enterContext(mock.patch.object(inproc, "is_native_win32", lambda: True))
        # Own each submitted task so the shared prep pool never outlives a test.
        self.enterContext(mock.patch.object(inproc, "_submit_dir_prep", self.queued.append))

    def _drain_prep(self):
        while self.queued:
            self.queued.pop(0)()

    def test_prep_timeout_falls_back_and_late_preopen_preserves_deltas(self) -> None:
        rid = "run-prep-timeout"
        target = self.state / "runs" / rid / "stdout.jsonl"
        entered, release = threading.Event(), threading.Event()
        directory_handle = object()
        closed, preopened, closed_fds = [], [], []
        real_close = os.close

        def track_close(fd):
            closed_fds.append(fd)
            return real_close(fd)

        def create(run_id):
            path, fresh = inproc._ensure_in_process_run_dir_ex(self.state, run_id)
            return path, fresh, directory_handle

        def preopen(_handle):
            # The worker has created the file but has not handed its fd to the
            # writer. The synchronous fallback must append to this same file.
            fd = os.open(target, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL, 0o600)
            preopened.append(fd)
            entered.set()
            release.wait(2.0)
            return fd

        self.enterContext(mock.patch.object(inproc, "_win32_open_stdout_fd", preopen))
        self.enterContext(mock.patch.object(inproc, "_win32_close_handle", closed.append))
        self.enterContext(mock.patch.object(inproc, "_win32_create_result_tmp", lambda dh: None))
        self.enterContext(mock.patch.object(os, "close", track_close))
        writer = inproc._BoundedOutputWriter(
            state_dir=self.state, run_id=rid, dir_creator=create, keep_dir_handle=True,
        )
        writer.start_async_dir_prep()
        prep_done = writer._dir_ev
        worker = threading.Thread(target=self.queued.pop(), daemon=True)
        worker.start()
        try:
            self.assertTrue(entered.wait(1.0), "prep did not preopen stdout")
            with (
                mock.patch.object(prep_done, "wait", return_value=False) as wait,
                mock.patch.object(writer, "_open_locked", wraps=writer._open_locked) as opened,
            ):
                accepted = [writer.write_delta(text) for text in ("first", "second")]
                wait.assert_called()
                self.assertFalse(prep_done.is_set())
                fallback_fd = writer._fd
                with self.subTest(stage="open"):
                    for call in opened.call_args_list:
                        path = call.args[0] if call.args else call.kwargs["run_dir"]
                        self.assertIsNotNone(path, "_open_locked received run_dir=None")
                with self.subTest(stage="fallback"):
                    self.assertFalse(writer._open_attempted and fallback_fd is None, f"open poisoned: {accepted=}")
                    self.assertEqual(accepted, [True, True])
                # Let the late worker finish even on Windows where an open
                # fallback descriptor could otherwise mask a mistaken unlink.
                writer.close()
                self.assertIsNone(writer._fd)
                self.assertIn(fallback_fd, closed_fds)
        finally:
            release.set()
            worker.join(1.0)
            writer.close()
            writer.close_result_handles()

        self.assertFalse(worker.is_alive())
        self.assertIn(preopened[0], closed_fds)
        self.assertEqual(closed, [directory_handle])
        self.assertTrue(target.is_file(), "late prep unlinked stdout.jsonl")
        rows = [json.loads(line) for line in target.read_bytes().splitlines()]
        self.assertEqual([row["params"]["delta"] for row in rows], ["first", "second"])

    def _launch(self, launcher, run_id):
        with bound_run(RunContext(run_id)):
            handle = launcher(["recursion_loop"], env={})
        self.addCleanup(handle.close)
        self.addCleanup(launcher.release, run_id)
        self._drain_prep()
        return handle

    def test_bound_launch_is_lazy_but_explicit_pre_prep_is_eager(self) -> None:
        launcher = inproc.InProcessLoopLauncher(state_dir=self.state)
        self.addCleanup(launcher.close)
        # Use the worker's real portable directory fallback on every OS.
        self.enterContext(mock.patch.object(launcher, "_win32_make_run_dir", lambda rid: None))
        runs = self.state / "runs"
        handle = self._launch(launcher, "run-lazy")
        with self.subTest(stage="bound launch"):
            self.assertFalse(runs.exists(), "bound launch created runs/ before loop entry")

        handle.enter_loop()
        try:
            self._drain_prep()
            handle.publish_delta("hello")
            self.assertTrue((runs / handle.run_id / "stdout.jsonl").is_file())
        finally:
            handle.exit_loop()

        direct = self._launch(launcher, "run-direct")
        with self.subTest(stage="before publish_delta"):
            self.assertFalse((runs / direct.run_id).exists())
        direct.publish_delta("direct")
        self.assertTrue((runs / direct.run_id / "stdout.jsonl").is_file())

        failed = self._launch(launcher, "run-early")
        with self.subTest(stage="before mark_completed"):
            self.assertFalse((runs / failed.run_id).exists())
        failed.mark_completed(1)
        self.assertTrue((runs / failed.run_id).is_dir())

        with self.subTest(stage="explicit prep"):
            launcher.begin_pre_prep("run-eager")
            self._drain_prep()
            self.assertTrue((runs / "run-eager").is_dir())


class FlightDrainTests(unittest.TestCase):
    def test_finalizing_bundle_is_unavailable_until_drain_succeeds(self) -> None:
        service = WorkspaceFlightService()
        service.start(None)
        self.addCleanup(service.stop)
        ctrl = service._flight
        rid = "run-finalizing"
        entered, release = threading.Event(), threading.Event()
        serialize = flight_control._serialize_bundle_envelope

        def stalled(bundle_id, bundle, **kwargs):
            entered.set()
            if not release.wait(2.0):
                raise AssertionError("serialization barrier was never released")
            return serialize(bundle_id, bundle, **kwargs)

        with mock.patch.object(flight_control, "_serialize_bundle_envelope", stalled):
            try:
                # Deliver the result first so only the final bundle is queued.
                ctrl.on_run_result(rid, {"status": "ok", "text": "final claim"})
                ctrl.on_run_event(
                    "run.start", {"engine": "recursion_loop"},
                    {"code": "started", "run": {"run_id": rid, "state": "running"}},
                )
                self.assertTrue(entered.wait(1.0), "flight worker did not reach serialization")
                self.assertIn(rid, ctrl._finalizing_runs)
                self.assertTrue(ctrl._prelim.has_pending())
                with self.subTest(stage="timed out"):
                    self.assertIs(ctrl._prelim.drain(timeout_s=0.05), False)

                # Shorten the loader's waits, preserving the real drain result.
                drain = ctrl._prelim.drain

                def short_drain(timeout_s=0.05):
                    return drain(timeout_s=min(timeout_s, 0.05))

                with mock.patch.object(ctrl._prelim, "drain", short_drain):
                    bundle, _, _, err = ctrl._load_bundle(rid)
                    query = ctrl.handle_record({"mode": "query", "run_id": rid})
                with self.subTest(stage="pending lookup"):
                    self.assertIsNone(bundle)
                    expected = {"code": "unavailable", "detail": "flight_drain_timeout", "bundle_id": rid}
                    self.assertEqual(err, expected)
                    self.assertEqual(query, expected)
            finally:
                release.set()
            with self.subTest(stage="drained"):
                self.assertIs(ctrl._prelim.drain(timeout_s=1.0), True)
            bundle, _, _, err = ctrl._load_bundle(rid)
            self.assertIsNone(err)
            self.assertEqual(bundle.assistant_claim, "final claim")
            query = ctrl.handle_record({"mode": "query", "run_id": rid})
            self.assertEqual(query["code"], "ok", query)
            self.assertIs(query["recorded"], True)


if __name__ == "__main__":
    unittest.main()
