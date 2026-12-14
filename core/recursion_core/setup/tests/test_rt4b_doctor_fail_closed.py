"""RT4-B tests for doctor fail-closed deny and absolute-only PATH for systemctl."""

from __future__ import annotations

import os
import tempfile
import types
import unittest
from unittest import mock

from recursion_core.setup import doctor, up


class DoctorFailClosedAndSystemctlPathTests(unittest.TestCase):
    def test_denied_fails_closed_without_a_home(self) -> None:
        with mock.patch.object(doctor.Path, "home", side_effect=RuntimeError("no home")):
            self.assertTrue(doctor._denied("/x"))

    def test_probe_store_does_not_read_a_denied_path(self) -> None:
        from recursion_core.plugin_security import stores

        with mock.patch.object(doctor, "_state_store_dir", return_value="/tmp/fake-state"), \
                mock.patch.object(doctor, "_denied", return_value=True), \
                mock.patch.object(stores, "check_store", side_effect=AssertionError("check_store must not run")):
            row = doctor._probe_store("ledger.sqlite3", stores.LEDGER_MAGIC)
        self.assertEqual(row["state"], "unknown")
        self.assertIn("not read", row["detail"])

    def test_systemctl_runs_with_absolute_path_only(self) -> None:
        abs_dir = os.path.abspath(self.enterContext(tempfile.TemporaryDirectory()))
        # Joined with os.pathsep and absolute by os.path, so the empty, "." and relative entries drop on every OS.
        path_value = os.pathsep.join(["", ".", "rel", abs_dir])
        fake_done = types.SimpleNamespace(returncode=0, stdout="running\n", stderr="")
        with mock.patch.dict(os.environ, {"PATH": path_value}, clear=False), \
                mock.patch.object(doctor, "_injected_home", return_value=(False, None)), \
                mock.patch.object(doctor.subprocess, "run", return_value=fake_done) as doc_run:
            doctor._probe_user_manager()
        self.assertEqual(doc_run.call_args.args[0][0], "systemctl")
        self.assertIn("env", doc_run.call_args.kwargs)
        self.assertEqual(doc_run.call_args.kwargs["env"]["PATH"], abs_dir)

        with mock.patch.dict(os.environ, {"PATH": path_value}, clear=False), \
                mock.patch.object(up.subprocess, "run", return_value=fake_done) as up_run:
            rc = up.run_systemctl(up.RELOAD)
        self.assertEqual(rc, 0)
        self.assertEqual(up_run.call_args.args[0][0], "systemctl")
        self.assertIn("env", up_run.call_args.kwargs)
        self.assertEqual(up_run.call_args.kwargs["env"]["PATH"], abs_dir)


if __name__ == "__main__":
    unittest.main()
