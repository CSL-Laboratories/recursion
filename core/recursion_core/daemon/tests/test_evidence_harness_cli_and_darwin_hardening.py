"""Regression tests for evidence UI harness, cross-OS CLI doctor, and Darwin helpers."""

from __future__ import annotations

import ctypes
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.daemon import _crossos_cli as cli_mod
from recursion_core.daemon import _crossos_darwin as darwin_mod
from recursion_core.daemon import evidence_ui_harness as h
from recursion_core.events import hooks as events_hooks

REPO = Path(__file__).resolve().parents[4]
COMMIT = "5b707cd5f6af719b83bbd07f1646944824c2675b"
SCHEMA_SHA256 = "9b7cbffeb0bc3b3bde70d86dde523e154abcc1365c6c852982ca57948f8ac6f3"


def _can_symlink(folder: Path) -> bool:
    src = folder / "_sym_src"
    dst = folder / "_sym_dst"
    src.write_text("ok", encoding="ascii")
    try:
        os.symlink(src, dst)
        return True
    except OSError:
        return False
    finally:
        for p in (dst, src):
            try:
                p.unlink()
            except OSError:
                pass


class TestCrossOSCliDoctorHardening(unittest.TestCase):
    def test_windows_doctor_event_store_checks_direct_and_nested_paths(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="rec-doc-") as tmp,
            mock.patch.object(cli_mod.events_db, "sqlite_wal_affected", return_value=False),
            mock.patch.object(cli_mod.events_db, "fcntl", None),
        ):
            state_dir = Path(tmp) / "Recursion" / "state"
            state_dir.mkdir(parents=True)
            direct_db = state_dir / events_hooks.STORE_FILE
            nested_db = state_dir / "Recursion" / events_hooks.STORE_FILE

            # Absent store reports direct path rather than doubled Recursion\state\Recursion.
            empty = cli_mod.doctor_event_store(state_dir, native_win32=True)
            self.assertEqual(empty["state"], "ok")
            self.assertIs(empty["data"]["exists"], False)
            self.assertEqual(os.path.normcase(empty["data"]["store_path"]), os.path.normcase(str(direct_db)))

            # Corrupt directory at direct path fails closed on native Windows.
            direct_db.mkdir()
            bad_direct = cli_mod.doctor_event_store(state_dir, native_win32=True)
            self.assertEqual(bad_direct["state"], "fail")
            self.assertIs(bad_direct["data"]["ready"], False)
            self.assertIs(bad_direct["data"]["exists"], True)
            self.assertEqual(os.path.normcase(bad_direct["data"]["store_path"]), os.path.normcase(str(direct_db)))
            direct_db.rmdir()

            # Valid Win32Persistence nested store reports exists=True cleanly.
            nested_db.parent.mkdir()
            nested_db.write_bytes(b"sqlite-placeholder")
            live_nested = cli_mod.doctor_event_store(state_dir, native_win32=True)
            self.assertEqual(live_nested["state"], "ok")
            self.assertIs(live_nested["data"]["exists"], True)
            self.assertEqual(os.path.normcase(live_nested["data"]["store_path"]), os.path.normcase(str(nested_db)))

            # Both direct and nested regular stores flag ambiguity clearly with warn.
            direct_db.write_bytes(b"sqlite-placeholder")
            both_warn = cli_mod.doctor_event_store(state_dir, native_win32=True)
            self.assertEqual(both_warn["state"], "warn")
            self.assertEqual(len(both_warn["data"]["ambiguous_stores"]), 2)

            # Regular direct store still fails if nested path is corrupted.
            nested_db.unlink()
            nested_db.mkdir()
            bad_nested = cli_mod.doctor_event_store(state_dir, native_win32=True)
            self.assertEqual(bad_nested["state"], "fail")
            self.assertIs(bad_nested["data"]["ready"], False)
            self.assertEqual(os.path.normcase(bad_nested["data"]["store_path"]), os.path.normcase(str(nested_db)))

            # Non-directory Recursion entry or state_dir itself fails closed.
            nested_db.rmdir()
            nested_db.parent.rmdir()
            nested_db.parent.write_bytes(b"not-a-dir")
            bad_nested_dir = cli_mod.doctor_event_store(state_dir, native_win32=True)
            self.assertEqual(bad_nested_dir["state"], "fail")
            self.assertIs(bad_nested_dir["data"]["ready"], False)

            file_state = Path(tmp) / "file_state"
            file_state.write_bytes(b"not-a-dir")
            bad_root = cli_mod.doctor_event_store(file_state, native_win32=True)
            self.assertEqual(bad_root["state"], "fail")
            self.assertIs(bad_root["data"]["ready"], False)

    def test_simulated_host_doctor_event_store_still_inspects_path(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="rec-sim-") as tmp,
            mock.patch.object(cli_mod.events_db, "sqlite_wal_affected", return_value=False),
            mock.patch.object(cli_mod.events_db, "fcntl", None),
        ):
            root = Path(tmp)
            db_path = root / events_hooks.STORE_FILE

            warn = cli_mod.doctor_event_store(root, native_win32=False)
            self.assertEqual(warn["state"], "warn")
            self.assertIs(warn["data"]["exists"], False)
            self.assertEqual(os.path.normcase(warn["data"]["store_path"]), os.path.normcase(str(db_path)))

            db_path.mkdir()
            bad_dir = cli_mod.doctor_event_store(root, native_win32=False)
            self.assertEqual(bad_dir["state"], "fail")
            self.assertIs(bad_dir["data"]["ready"], False)
            db_path.rmdir()

            if _can_symlink(root):
                target = root / "real.db"
                target.write_bytes(b"x")
                os.symlink(target, db_path)
                bad_link = cli_mod.doctor_event_store(root, native_win32=False)
                self.assertEqual(bad_link["state"], "fail")
                self.assertIs(bad_link["data"]["ready"], False)

    def test_show_native_honors_injected_environ_and_process_kill_switch(self) -> None:
        import recursion_core._native as native_probe

        fake_report = {"schema": "doctor.v1", "ok": True, "checks": []}
        fake_mod = SimpleNamespace(BUILD_TAG=native_probe.build_tag())

        # Process kill switch RECURSION_NATIVE=0 blocks native import even when injected environ enables it.
        with (
            mock.patch.dict(os.environ, {native_probe.SWITCH: "0"}, clear=False),
            mock.patch("recursion_core.daemon.crossos_runtime.run_crossos_doctor", return_value=dict(fake_report, checks=[])),
            mock.patch.object(native_probe, "probe", side_effect=AssertionError("probe called under process kill switch")),
        ):
            out = io.StringIO()
            rc = cli_mod.run_local_doctor_cli(["--json", "--show-native"], stdout=out, environ={native_probe.SWITCH: "1"})
            self.assertEqual(rc, 0)
            doc = json.loads(out.getvalue())
            self.assertIs(doc["native"]["disabled"], True)
            self.assertIs(doc["native"]["loaded"], False)
            self.assertEqual(os.environ.get(native_probe.SWITCH), "0")

        # Host enables native, injected environ enables it -> probe() runs without mutating os.environ.
        with (
            mock.patch.dict(os.environ, {native_probe.SWITCH: "1"}, clear=False),
            mock.patch("recursion_core.daemon.crossos_runtime.run_crossos_doctor", return_value=dict(fake_report, checks=[])),
            mock.patch.object(native_probe, "probe", return_value=fake_mod) as probe_mock,
        ):
            out = io.StringIO()
            rc = cli_mod.run_local_doctor_cli(["--json", "--show-native"], stdout=out, environ={native_probe.SWITCH: "1"})
            self.assertEqual(rc, 0)
            doc = json.loads(out.getvalue())
            self.assertIs(doc["native"]["disabled"], False)
            self.assertIs(doc["native"]["loaded"], True)
            probe_mock.assert_called_once()

        # Host enables native, injected environ disables it -> probe() skipped, os.environ untouched.
        with (
            mock.patch.dict(os.environ, {native_probe.SWITCH: "1"}, clear=False),
            mock.patch("recursion_core.daemon.crossos_runtime.run_crossos_doctor", return_value=dict(fake_report, checks=[])),
            mock.patch.object(native_probe, "probe", side_effect=AssertionError("probe called while disabled")),
        ):
            out = io.StringIO()
            rc = cli_mod.run_local_doctor_cli(["--json", "--show-native"], stdout=out, environ={native_probe.SWITCH: "0"})
            self.assertEqual(rc, 0)
            doc = json.loads(out.getvalue())
            self.assertIs(doc["native"]["disabled"], True)
            self.assertIs(doc["native"]["loaded"], False)
            self.assertEqual(os.environ.get(native_probe.SWITCH), "1")


class TestDarwinHelperHardening(unittest.TestCase):
    def test_parse_darwin_create_time_strict_numeric_and_ps_lstart(self) -> None:
        self.assertEqual(darwin_mod.parse_darwin_create_time("darwin:1700000010.000042"), (1700000010, 42))
        self.assertEqual(darwin_mod.parse_darwin_create_time("darwin:10.500000"), (10, 500000))
        self.assertEqual(darwin_mod.parse_darwin_create_time("darwin:Sat Dec 19 10:00:00 2026"), (1797674400, 0))
        self.assertEqual(darwin_mod.parse_darwin_create_time("darwin:Mon Jan  1 00:00:00 2024"), (1704067200, 0))

        for bad in (
            None,
            "",
            "linux:1.2",
            "darwin:+10.000005",
            "darwin:1_0.000005",
            "darwin:10.5",
            "darwin:10.05",
            "darwin:10.9999999",
            "darwin:10.",
            "darwin:.500000",
            "darwin:0.000000",
            "darwin:-1.000000",
            "darwin: 10.000005",
            "darwin:10.000005 ",
            "darwin:10.00000\u0665",
            "darwin:Sun Dec 19 10:00:00 2026",
            "darwin:Mon Feb 30 00:00:00 2026",
            "darwin:Sat Dec 19 25:00:00 2026",
            "darwin:Mon\tJan 1 00:00:00 2024",
            "darwin:Mon Jan 001 00:00:00 2024",
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(darwin_mod.parse_darwin_create_time(bad))

    def test_darwin_ps_fallback_output_parses_roundtrip(self) -> None:
        sub = mock.Mock(SubprocessError=RuntimeError)
        sub.run.return_value = SimpleNamespace(returncode=0, stdout="S+ Mon Dec 28 12:00:00 2026\n")
        with mock.patch.object(darwin_mod, "subprocess", sub):
            stamp = darwin_mod._darwin_ps_fallback(99, zombie=False)
        self.assertEqual(stamp, "darwin:Mon Dec 28 12:00:00 2026")
        self.assertEqual(darwin_mod.parse_darwin_create_time(stamp), (1798459200, 0))

    def test_pgroup_listing_grows_past_4096_and_fails_closed_at_cap(self) -> None:
        target_pid = 10000 + 4499
        pids_4500 = list(range(10000, 10000 + 4500))
        pgid = 500
        seen_sizes: list[int] = []

        class _GrowingLib:
            def __init__(self, pids: list[int], *, always_saturate: bool = False) -> None:
                self._pids = pids
                self._always_saturate = always_saturate

            def proc_listpids(self, kind: int, _pgid: int, bufp: ctypes.c_void_p, size: int) -> int:
                assert kind == darwin_mod._PROC_PGRP_ONLY
                seen_sizes.append(size // ctypes.sizeof(ctypes.c_int32))
                if self._always_saturate:
                    count = size // ctypes.sizeof(ctypes.c_int32)
                    arr = (ctypes.c_int32 * count)(*([pgid] * count))
                    ctypes.memmove(bufp, ctypes.byref(arr), size)
                    return size
                arr = (ctypes.c_int32 * len(self._pids))(*self._pids)
                nbytes = min(size, ctypes.sizeof(arr))
                ctypes.memmove(bufp, ctypes.byref(arr), nbytes)
                return nbytes

        leader_bsd = darwin_mod._DarwinProcBsdInfo(
            pbi_status=2, pbi_pid=pgid, pbi_pgid=pgid, pbi_uid=501, pbi_start_tvsec=1700000010, pbi_start_tvusec=0,
        )
        tail_bsd = darwin_mod._DarwinProcBsdInfo(
            pbi_status=2, pbi_pid=target_pid, pbi_pgid=pgid, pbi_uid=501, pbi_start_tvsec=1700000011, pbi_start_tvusec=0,
        )
        zomb_bsd = darwin_mod._DarwinProcBsdInfo(
            pbi_status=darwin_mod._SZOMB, pbi_pid=target_pid, pbi_pgid=pgid, pbi_uid=501,
            pbi_start_tvsec=1700000011, pbi_start_tvusec=0,
        )

        def fake_bsd(pid: int):
            if pid == pgid:
                return leader_bsd
            if pid == target_pid:
                return tail_bsd
            return None

        with (
            mock.patch.object(darwin_mod.sys, "platform", "darwin"),
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=_GrowingLib(pids_4500)),
            mock.patch.object(darwin_mod, "darwin_proc_bsdinfo", side_effect=fake_bsd),
        ):
            self.assertTrue(darwin_mod.darwin_pgroup_has_verified_descendant(pgid, "darwin:1700000010.000000"))
        self.assertEqual(seen_sizes, [4096, 8192])

        # Zombie-only group with 4,500 PIDs grows cleanly instead of failing prematurely at 4,096.
        with (
            mock.patch.object(darwin_mod.sys, "platform", "darwin"),
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=_GrowingLib(pids_4500)),
            mock.patch.object(darwin_mod, "darwin_proc_bsdinfo", return_value=zomb_bsd),
        ):
            self.assertTrue(darwin_mod.darwin_pgroup_has_no_live_members(pgid, expected_uid=501))

        # Saturation even at cap fails closed across all three pgroup helpers.
        sat_lib = _GrowingLib([], always_saturate=True)
        with (
            mock.patch.object(darwin_mod.sys, "platform", "darwin"),
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=sat_lib),
            mock.patch.object(darwin_mod, "darwin_proc_bsdinfo", return_value=leader_bsd),
        ):
            self.assertFalse(darwin_mod.darwin_pgroup_has_verified_descendant(pgid, "darwin:1700000010.000000"))
            self.assertIs(darwin_mod.darwin_pgroup_session_matches(pgid), False)
            self.assertFalse(darwin_mod.darwin_pgroup_has_no_live_members(pgid, expected_uid=501))

        # Unaligned short byte count from proc_listpids (e.g., 7 bytes) fails closed as incomplete.
        unaligned_lib = SimpleNamespace(proc_listpids=lambda *_a: 7)
        self.assertEqual(darwin_mod._list_pgroup_pids(unaligned_lib, pgid), ([], False))

        # Second-precision ps lstart leader stamp matches live leader with nonzero tvusec.
        leader_with_usec = darwin_mod._DarwinProcBsdInfo(
            pbi_status=2, pbi_pid=pgid, pbi_pgid=pgid, pbi_uid=501,
            pbi_start_tvsec=1797674400, pbi_start_tvusec=123456,
        )
        desc_after_lstart = darwin_mod._DarwinProcBsdInfo(
            pbi_status=2, pbi_pid=target_pid, pbi_pgid=pgid, pbi_uid=501,
            pbi_start_tvsec=1797674401, pbi_start_tvusec=500,
        )
        with (
            mock.patch.object(darwin_mod.sys, "platform", "darwin"),
            mock.patch.object(darwin_mod, "_darwin_lib", return_value=_GrowingLib([pgid, target_pid])),
            mock.patch.object(
                darwin_mod, "darwin_proc_bsdinfo",
                side_effect=lambda p: leader_with_usec if p == pgid else (desc_after_lstart if p == target_pid else None),
            ),
        ):
            self.assertTrue(darwin_mod.darwin_pgroup_has_verified_descendant(pgid, "darwin:Sat Dec 19 10:00:00 2026"))


class TestEvidenceUiHarnessHardening(unittest.TestCase):
    def _receipt(self, checks, *, gate="ga", counters=None, latency=None, require_latency=False):
        return h.build_receipt(
            checks, commit=COMMIT, gate=gate, browsers=["chromium"], counters=counters or {},
            latency=latency or {}, started=1_765_400_000.0, ended=1_765_400_001.5,
            platform="linux", tag="cp313", require_latency=require_latency,
        )

    def test_schema_digest_preserved_and_gate_validated(self) -> None:
        self.assertEqual(h.SCHEMA_SHA256, SCHEMA_SHA256)
        checks = [h._check_record("U2.6", "desktop", "chromium", "PASS", 10)]
        for bad_gate in ("staging", "", "GA", None):
            with self.subTest(bad_gate=bad_gate):
                with self.assertRaises(h.ReceiptRefused):
                    h.enforce_latency(checks, {}, bad_gate)
                with self.assertRaises(h.ReceiptRefused):
                    self._receipt(checks, gate=bad_gate)

    def test_float_and_invalid_latency_and_opt_in_require_latency(self) -> None:
        checks = [h._check_record("U2.6", "desktop", "chromium", "PASS", 10)]
        rules = h.load_rules(REPO)

        # Float over budget fails GA and ceils into integer latency_ms.
        over = self._receipt(checks, gate="ga", latency={"desktop_stop_confirm_p95": 50.1})
        self.assertEqual((over["verdict"], over["checks"][0]["verdict"], over["checks"][0]["code"]),
                         ("red", "FAIL", "desktop_stop_flood_slow"))
        self.assertEqual(over["latency_ms"]["desktop_stop_confirm_p95"], 51)
        h.validate(over, rules)

        # Exact integer-valued float within budget passes.
        ok_float = self._receipt(checks, gate="ga", latency={"desktop_stop_confirm_p95": 50.0})
        self.assertEqual((ok_float["verdict"], ok_float["latency_ms"]["desktop_stop_confirm_p95"]), ("green", 50))

        # Invalid non-None latencies are refused.
        for bad_val in (-1, -0.5, float("nan"), float("inf"), True, "999"):
            with self.subTest(bad_val=bad_val):
                with self.assertRaises(h.ReceiptRefused):
                    h.enforce_latency(checks, {"desktop_stop_confirm_p95": bad_val}, "ga")
                with self.assertRaises(h.ReceiptRefused):
                    self._receipt(checks, gate="ga", latency={"desktop_stop_confirm_p95": bad_val})

        # Opt-in require_latency=True fails missing latency under --gate ga.
        missing_strict = self._receipt(checks, gate="ga", latency={}, require_latency=True)
        self.assertEqual((missing_strict["verdict"], missing_strict["checks"][0]["verdict"]), ("red", "FAIL"))

    def test_read_results_refuses_corrupt_json_bad_counters_and_bad_latency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rec-eui-") as tmp:
            root = Path(tmp)
            p = root / "results.jsonl"

            # Finite float latency rounds up instead of being dropped.
            p.write_text(json.dumps({"latency": {"desktop_stop_confirm_p95": 999.5}}) + "\n", encoding="utf-8")
            _, _, lat = h.read_results(p)
            self.assertEqual(lat, {"desktop_stop_confirm_p95": 1000})

            bad_lines = (
                "{not valid json\n",
                "[1, 2, 3]\n",
                json.dumps({"counters": "bad"}) + "\n",
                json.dumps({"counters": {"console_errors": -5}}) + "\n",
                json.dumps({"counters": {"page_errors": "3"}}) + "\n",
                json.dumps({"counters": {"csp_violations": 1.5}}) + "\n",
                json.dumps({"counters": {"console_errors": True}}) + "\n",
                json.dumps({"latency": "bad"}) + "\n",
                json.dumps({"latency": {"desktop_stop_confirm_p95": -1}}) + "\n",
                json.dumps({"latency": {"desktop_stop_confirm_p95": "999"}}) + "\n",
                json.dumps({"latency": {"desktop_stop_confirm_p95": True}}) + "\n",
            )
            for payload in bad_lines:
                with self.subTest(payload=payload.strip()):
                    p.write_text(payload, encoding="utf-8")
                    with self.assertRaises(h.ReceiptRefused):
                        h.read_results(p)

            # Non-regular results path is refused.
            bad_dir = root / "dir.jsonl"
            bad_dir.mkdir()
            with self.assertRaises(h.ReceiptRefused):
                h.read_results(bad_dir)

    def test_normalize_deduplicates_fail_closed_and_filters_engines(self) -> None:
        dup = [
            {"id": "U2.1", "engine": "chromium", "verdict": "FAIL", "word": "desktop_inert_boot_failed", "ms": 3},
            {"id": "U2.1", "engine": "chromium", "verdict": "PASS", "word": "ok", "ms": 1},
            {"id": "U2.1", "engine": "chromium", "verdict": "PASS", "word": "ok", "ms": 2},
            {"id": "U2.1", "engine": "webkit", "verdict": "PASS", "word": "ok", "ms": 4},
            {"id": "U3.1", "engine": "chromium", "verdict": "PASS", "word": "ok", "ms": 1},
            {"id": "U1.1", "engine": "pty", "verdict": "PASS", "word": "ok", "ms": 1},
            {"id": "U2.4", "engine": "firefox", "verdict": "PASS", "word": "ok", "ms": 1},
        ]
        norm = h.normalize(dup, "linux", allowed_engines={"chromium", "pty", "plain", "conpty"})
        self.assertEqual(len(norm), 1)
        self.assertEqual((norm[0]["id"], norm[0]["engine"], norm[0]["verdict"]), ("U2.1", "chromium", "FAIL"))

    def test_nonzero_leg_exits_produce_red_receipt_and_atomic_write_refuses_non_regular(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rec-eui-legs-") as tmp:
            out = Path(tmp)
            # 1. Browser leg rc=2 reports LEG_CRASHED and turns main() red even if PASS lines preceded crash.
            def crash_browser(args, **_kw):
                res = Path(args[args.index("--results") + 1])
                res.write_text(
                    json.dumps({"id": "U4.2", "engine": "chromium", "verdict": "PASS", "word": "ok", "ms": 1}) + "\n",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(args, 2)

            with (
                mock.patch.object(h, "checkout_head", return_value=COMMIT),
                mock.patch.object(h.shutil, "which", return_value="node"),
                mock.patch.object(h.subprocess, "run", side_effect=crash_browser),
            ):
                res_path, status = h.run_browser_leg(out, ["chromium"], screenshots=False, gate="progress", node="node")
                self.assertEqual(status, h.LEG_CRASHED)
                self.assertTrue(res_path.is_file())
                rc = h.main(["--out", str(out), "--commit", COMMIT, "--legs", "browser", "--browsers", "chromium"])
                self.assertEqual(rc, 1)
                written = json.loads((out / h.RECEIPT_NAME).read_text(encoding="ascii"))
                self.assertEqual(written["verdict"], "red")
                u42 = [c for c in written["checks"] if c["id"] == "U4.2" and c["engine"] == "chromium"]
                self.assertEqual(u42[0]["verdict"], "FAIL")

            # 2. PTY leg rc=2 appends FAIL U3.6 when no check failed yet -> red receipt.
            def crash_pty(args, **kw):
                Path(kw["env"][h.RESULTS_ENV]).write_text(
                    json.dumps({"id": "U3.6", "engine": "plain", "verdict": "PASS", "word": "ok", "ms": 1}) + "\n",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(args, 2)

            with (
                mock.patch.object(h, "checkout_head", return_value=COMMIT),
                mock.patch.object(h.subprocess, "run", side_effect=crash_pty),
            ):
                rc = h.main(["--out", str(out), "--commit", COMMIT, "--legs", "pty"])
                self.assertEqual(rc, 1)
                written = json.loads((out / h.RECEIPT_NAME).read_text(encoding="ascii"))
                self.assertEqual(written["verdict"], "red")
                u36 = [c for c in written["checks"] if c["id"] == "U3.6"]
                self.assertEqual(u36[0]["verdict"], "FAIL")

            # 3. Atomic write leaves no .tmp files and refuses non-regular receipt destination.
            self.assertEqual([p.name for p in out.iterdir() if p.name.endswith(".tmp")], [])
            (out / h.RECEIPT_NAME).unlink()
            (out / h.RECEIPT_NAME).mkdir()
            with self.assertRaises(h.ReceiptRefused):
                h._write_receipt_atomic(out, written)
            (out / h.RECEIPT_NAME).rmdir()

            if _can_symlink(out):
                decoy = out / "decoy.json"
                decoy.write_text("untouched", encoding="ascii")
                os.symlink(decoy, out / h.RECEIPT_NAME)
                with self.assertRaises(h.ReceiptRefused):
                    h._write_receipt_atomic(out, written)
                self.assertEqual(decoy.read_text(encoding="ascii"), "untouched")

    def test_crashed_leg_with_pillar_absent_fail_stays_red_and_unhashable_id_refuses_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rec-eui-p1-") as tmp:
            out = Path(tmp)

            # 1. Browser rc=2 with pillar-absent FAIL rows (U2.2 on linux, U1.1 on darwin) stays red with fail >= 1.
            for plat, check_id in (("linux", "U2.2"), ("darwin", "U1.1")):
                with self.subTest(leg="browser", platform=plat, check_id=check_id):
                    def crash_with_absent(args, _cid=check_id, **_kw):
                        res = Path(args[args.index("--results") + 1])
                        res.write_text(
                            json.dumps({"id": _cid, "engine": "chromium", "verdict": "FAIL"}) + "\n",
                            encoding="utf-8",
                        )
                        return subprocess.CompletedProcess(args, 2)

                    with (
                        mock.patch.object(h, "checkout_head", return_value=COMMIT),
                        mock.patch.object(h, "platform_word", return_value=plat),
                        mock.patch.object(h.shutil, "which", return_value="node"),
                        mock.patch.object(h.subprocess, "run", side_effect=crash_with_absent),
                    ):
                        rc = h.main(["--out", str(out), "--commit", COMMIT, "--legs", "browser", "--browsers", "chromium"])
                    self.assertEqual(rc, 1)
                    written = json.loads((out / h.RECEIPT_NAME).read_text(encoding="ascii"))
                    self.assertEqual(written["verdict"], "red")
                    self.assertGreaterEqual(written["totals"]["fail"], 1)

            # 2. Win32 PTY rc=2 with pillar-absent U3.7 conpty FAIL row stays red with fail >= 1.
            def crash_pty_u37(args, **kw):
                Path(kw["env"][h.RESULTS_ENV]).write_text(
                    json.dumps({"id": "U3.7", "engine": "conpty", "verdict": "FAIL"}) + "\n",
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(args, 2)

            with (
                mock.patch.object(h, "checkout_head", return_value=COMMIT),
                mock.patch.object(h, "platform_word", return_value="win32"),
                mock.patch.object(h.subprocess, "run", side_effect=crash_pty_u37),
            ):
                rc = h.main(["--out", str(out), "--commit", COMMIT, "--legs", "pty"])
            self.assertEqual(rc, 1)
            written = json.loads((out / h.RECEIPT_NAME).read_text(encoding="ascii"))
            self.assertEqual(written["verdict"], "red")
            self.assertGreaterEqual(written["totals"]["fail"], 1)

            # 3. Unhashable id/engine on crashed browser or PTY leg refuses cleanly (exit 1, no uncaught TypeError).
            for leg in ("browser", "pty"):
                with self.subTest(unhashable_leg=leg):
                    (out / h.RECEIPT_NAME).unlink(missing_ok=True)

                    def crash_unhashable(args, _leg=leg, **kw):
                        target = Path(args[args.index("--results") + 1]) if _leg == "browser" else Path(kw["env"][h.RESULTS_ENV])
                        target.write_text(json.dumps({"id": [1], "verdict": "FAIL"}) + "\n", encoding="utf-8")
                        return subprocess.CompletedProcess(args, 2)

                    err = io.StringIO()
                    with (
                        mock.patch.object(h, "checkout_head", return_value=COMMIT),
                        mock.patch.object(h.shutil, "which", return_value="node"),
                        mock.patch.object(h.subprocess, "run", side_effect=crash_unhashable),
                        mock.patch.object(sys, "stderr", err),
                    ):
                        argv = ["--out", str(out), "--commit", COMMIT, "--legs", leg]
                        if leg == "browser":
                            argv += ["--browsers", "chromium"]
                        rc = h.main(argv)
                    self.assertEqual(rc, 1)
                    self.assertIn("refused:", err.getvalue())
                    self.assertFalse((out / h.RECEIPT_NAME).exists())


if __name__ == "__main__":
    unittest.main()
