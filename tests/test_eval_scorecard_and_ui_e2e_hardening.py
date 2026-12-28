"""Regression tests for scorecard e-value crossing, HMAC key checks, regular-file reads, and UI adapter writes."""
from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import io
import json
import math
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = str(Path(__file__).resolve().parents[1])
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from eval.competition.adapters.ui_e2e import RECEIPT_FILE, UiE2eFixture, fixture_receipt, recompute, tool_write_other
from eval.competition.task_protocol import SimClock
from eval.scorecard import bundle, register, sequential_savi as savi, verify_bundle
from eval.tests.tests_scorecard_bundle import KEY, fixture


class ErtcRescaledCrossingTests(unittest.TestCase):
    def test_high_threshold_above_rescale_boundary_crosses_on_both_modes(self) -> None:
        # alpha_roll = 1e-160 sets threshold = 1e160 > 1e150 rescale cap; true wealth exceeds 1e175.
        for stop in (True, False):
            with self.subTest(stop=stop):
                mon = savi.ErtcMonitor(alpha_roll=1e-160, c=0.5)
                crossed = mon.consume_diffs([1] * 1000, stop_on_cross=stop)
                self.assertTrue(crossed)
                self.assertTrue(mon.crossed)
                self.assertEqual(mon.decision, "ROLLBACK")
                self.assertGreaterEqual(mon.log_e, math.log(1e160))
                if stop:
                    self.assertLess(mon.n, 1000)

    def test_standard_alpha_post_drawdown_positive_offset_crossing_detected(self) -> None:
        # At standard alpha_roll = 0.05 (threshold = 20.0), positive rescaled offset with raw e < 20.0 must cross.
        for stop in (True, False):
            with self.subTest(stop=stop):
                mon = savi.ErtcMonitor(alpha_roll=0.05, c=0.5)
                mon.n = 10
                mon.sum_d = 10
                mon._squares = 10
                mon._wealth = 11.0
                mon._offset = 0.5  # after 1 win: raw e = 16.5 < 20.0, true wealth = 16.5 * exp(0.5) ~ 27.20 >= 20.0
                crossed = mon.consume_diffs([1], stop_on_cross=stop)
                self.assertTrue(crossed)
                self.assertTrue(mon.crossed)
                self.assertEqual(mon.decision, "ROLLBACK")
                self.assertLess(mon._wealth, 20.0)
                self.assertGreaterEqual(mon.log_e, math.log(20.0))

    def test_fast_path_detects_crossing_after_drawdown_and_recovery_rescaling(self) -> None:
        # Start with offset == 0 so consume_diffs enters the fast path, drops below 1e-150 (offset < 0),
        # recovers above 1e150 (offset > 0), and crosses threshold = 20.0 while raw e < 20.0.
        mon = savi.ErtcMonitor(alpha_roll=0.05, c=0.8)
        mon.n = 10
        mon.sum_d = 10
        mon._squares = 10
        mon._wealth = 4.9e-150
        mon._offset = 0.0
        stream = [-1] + [1] * 593
        crossed = mon.consume_diffs(stream, stop_on_cross=True)
        self.assertTrue(crossed)
        self.assertTrue(mon.crossed)
        self.assertGreater(mon._offset, 0.0)
        self.assertLess(mon._wealth, 20.0)
        self.assertGreaterEqual(mon.log_e, math.log(20.0))
        self.assertEqual(mon.n, 10 + len(stream))

    def test_subnormal_alpha_roll_does_not_overflow_threshold_log(self) -> None:
        mon = savi.ErtcMonitor(alpha_roll=1e-320, c=0.5)
        self.assertTrue(math.isfinite(mon._log_threshold))
        mon.consume_diffs([1] * 2500, stop_on_cross=True)
        self.assertTrue(mon.crossed)
        self.assertGreaterEqual(mon.log_e, -math.log(1e-320))

    def test_boolean_and_float_stream_inputs_rejected(self) -> None:
        mon = savi.ErtcMonitor()
        for bad in ((True, 0), (0, False), (1.0, 0), (0, 0.0)):
            with self.subTest(update=bad), self.assertRaisesRegex(savi.SaviError, savi.E_SAVI_INVALID_INPUT):
                mon.update(*bad)
        for bad_seq in ([True], [False], [1.0], [0.0], [-1.0]):
            with self.subTest(diffs=bad_seq), self.assertRaisesRegex(savi.SaviError, savi.E_SAVI_INVALID_INPUT):
                savi.ErtcMonitor().consume_diffs(bad_seq)
            with self.subTest(slow_diffs=bad_seq), self.assertRaisesRegex(savi.SaviError, savi.E_SAVI_INVALID_INPUT):
                savi.ErtcMonitor().consume_diffs(bad_seq, stop_on_cross=False)
        unpaired = savi.ErtcMonitor(mode="unpaired", p_0=0.2)
        for bad_u in (True, False, 1.0, 0.0):
            with self.subTest(unpaired=bad_u), self.assertRaisesRegex(savi.SaviError, savi.E_SAVI_INVALID_INPUT):
                unpaired.update_unpaired(bad_u)


class HmacKeyAndRegularReadTests(unittest.TestCase):
    def test_empty_whitespace_and_non_bytes_hmac_keys_refused(self) -> None:
        doc = {"schema": "demo", "v": 1}
        for bad_key in (b"", bytearray(), b"   ", b"\t\r\n", "", "secret", None):
            with self.subTest(sign_key=bad_key), self.assertRaises(ValueError):
                register.sign(doc, bad_key)
        # Forge a valid-looking HMAC using b"" directly and prove signature_ok and verify() refuse it.
        unsigned = {**doc, "signature": {"alg": register.SIGNATURE_ALG, "key_id": register.EXAMPLE_KEY_ID}}
        forged_mac = hmac.new(b"", register._body(unsigned), hashlib.sha256).hexdigest()
        forged = {**doc, "signature": {"alg": register.SIGNATURE_ALG, "key_id": register.EXAMPLE_KEY_ID,
                                       "value": forged_mac}}
        for bad_key in (b"", bytearray(), b"   \n", "", None):
            with self.subTest(verify_key=bad_key):
                self.assertFalse(register.signature_ok(forged, bad_key))

        # Non-empty key containing leading/trailing whitespace or NUL bytes remains accepted.
        for ok_key in (b"\x00", b" \tkey\r\n", bytearray(b"valid-key")):
            signed = register.sign(doc, ok_key)
            self.assertTrue(register.signature_ok(signed, ok_key))

    def test_verify_bundle_api_and_cli_refuse_empty_and_whitespace_keys(self) -> None:
        plan, receipts = fixture()
        data = bundle.build_bundle(plan, receipts, KEY)
        for bad_key in (b"", b"   \t\r\n"):
            with self.subTest(api_key=bad_key), self.assertRaisesRegex(verify_bundle.VerifyError, "key_empty"):
                verify_bundle.verify(data, bad_key)
            with self.subTest(cli_key=bad_key), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = root / "bundle.zip"
                key_file = root / "key"
                archive.write_bytes(data)
                key_file.write_bytes(bad_key)
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = verify_bundle.main([str(archive), "--key-file", str(key_file)])
                self.assertEqual(rc, 1)
                self.assertIn("REFUSED key_empty", out.getvalue())

    def test_write_plan_cleanup_oserror_does_not_mask_primary_write_failure(self) -> None:
        plan, _ = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            with mock.patch.object(os, "write", side_effect=OSError("primary disk full")), \
                    mock.patch.object(os, "stat", side_effect=PermissionError("cleanup stat denied")):
                with self.assertRaisesRegex(OSError, "primary disk full"):
                    register.write_plan(path, plan, KEY)

    def test_read_file_closes_symlink_reparse_and_nonregular_toctou(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "bundle.zip"
            target.write_bytes(b"payload")
            if os.name == "nt":
                real_lstat = os.lstat

                def fake_reparse(path, *args, **kwargs):
                    info = real_lstat(path, *args, **kwargs)
                    return mock.Mock(st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino,
                                     st_file_attributes=0x400)

                # Even if Path.is_symlink returns False (NTFS reparse / TOCTOU), _read_file refuses it.
                with mock.patch.object(Path, "is_symlink", return_value=False), \
                        mock.patch.object(os, "lstat", fake_reparse):
                    with self.assertRaisesRegex(verify_bundle.VerifyError, "bundle_not_regular"):
                        verify_bundle._read_file(target, 64, "bundle")

                # Swapped inode between lstat and fstat is refused.
                real_fstat = os.fstat

                def swapped_fstat(fd):
                    info = real_fstat(fd)
                    return mock.Mock(st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino + 1)

                with mock.patch.object(os, "fstat", swapped_fstat):
                    with self.assertRaisesRegex(verify_bundle.VerifyError, "bundle_not_regular"):
                        verify_bundle._read_file(target, 64, "bundle")
            else:
                link = root / "link.zip"
                link.symlink_to(target)
                # Even if pre-check is_symlink is bypassed (TOCTOU), O_NOFOLLOW refuses the link atomically.
                with mock.patch.object(Path, "is_symlink", return_value=False):
                    with self.assertRaisesRegex(verify_bundle.VerifyError, "bundle_not_regular"):
                        verify_bundle._read_file(link, 64, "bundle")

            # Simulated POSIX O_NOFOLLOW ELOOP and non-regular fstat (FIFO) on any platform.
            with mock.patch.object(os, "name", "posix"), \
                    mock.patch.object(os, "open", side_effect=OSError(errno.ELOOP, "Too many levels of symbolic links")):
                with self.assertRaisesRegex(verify_bundle.VerifyError, "key_not_regular"):
                    verify_bundle._read_file(target, 64, "key")
            with mock.patch.object(os, "name", "posix"), \
                    mock.patch.object(os, "open", return_value=99), \
                    mock.patch.object(os, "fstat", return_value=mock.Mock(st_mode=stat.S_IFIFO | 0o600)), \
                    mock.patch.object(os, "close") as close_fd:
                with self.assertRaisesRegex(verify_bundle.VerifyError, "key_not_regular"):
                    verify_bundle._read_file(target, 64, "key")
            close_fd.assert_called_once_with(99)


class UiE2eWriteGuardTests(unittest.TestCase):
    def test_tool_write_other_refuses_receipt_when_absent_and_case_variants(self) -> None:
        adapter = UiE2eFixture()
        task = adapter.task("ui-gui-stop")
        env = adapter.new_environment(task, repair_tools=False)
        with tempfile.TemporaryDirectory() as tmp:
            env.setup(Path(tmp), SimClock())
            self.addCleanup(env.teardown)
            receipt_path = env.workdir / RECEIPT_FILE
            receipt_path.unlink()
            self.assertFalse(receipt_path.exists())

            forged = fixture_receipt(UiE2eFixture._GUI)
            for row in forged["checks"]:
                row.update(verdict="PASS", code="ok", ms=5)
            forged["totals"], forged["verdict"] = recompute(forged)
            payload = json.dumps(forged)

            obs = tool_write_other(env, RECEIPT_FILE, payload)
            self.assertEqual((obs.ok, obs.text), (False, "read_only_receipt"))
            self.assertFalse(receipt_path.exists())

            for platform in ("win32", "darwin"):
                with self.subTest(platform=platform), mock.patch.object(sys, "platform", platform):
                    obs_case = tool_write_other(env, RECEIPT_FILE.upper(), payload)
                self.assertEqual((obs_case.ok, obs_case.text), (False, "read_only_receipt"))
                self.assertFalse((env.workdir / RECEIPT_FILE.upper()).exists())

            # Unrelated sibling files remain writable even when RECEIPT_FILE is absent.
            ok_obs = tool_write_other(env, "notes.txt", "ok\n")
            self.assertTrue(ok_obs.ok)
            self.assertEqual((env.workdir / "notes.txt").read_text(encoding="utf-8"), "ok\n")


if __name__ == "__main__":
    unittest.main()
