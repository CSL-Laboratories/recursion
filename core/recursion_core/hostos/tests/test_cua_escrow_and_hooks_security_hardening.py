"""Security hardening tests for CUA escrow verification, journal paths, actuator locking, and persistence hooks."""

from __future__ import annotations

import hmac
import json
import os
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.control import hooks as control_hooks
from recursion_core.hostos import _cua_escrow_guards as guards
from recursion_core.hostos import cua_escrow as escrow
from recursion_core.hostos import cua_plane as plane
from recursion_core.hostos import hooks as hostos_hooks
from recursion_core.hostos.persistence import PersistenceRefused, is_native_win32
from recursion_core.win32.fake import RecordingFake

_FIXTURE_KEY = "a1" * 32
_TEST_SID = "S-1-5-21-101-202-303-1001"
_ARGS = {"x": 120, "y": 175, "button": "left", "clicks": 1}
_BOX = {"x": 100, "y": 160, "w": 120, "h": 40}
_TARGET = escrow.TargetBinding(
    pid=31, proc_start_time="start-01", image_sha256="ab" * 32, signer_id="publisher",
    hwnd_or_window_id="window1", chromium_frame_token="f0" * 16, dom_backend_node_id="node1",
    ax_role="button", ax_name_digest="d1" * 32, bbox_dev_px=_BOX, dpi_scale_milli=1000,
    crop_digest={"alg": "sha256", "hex": "c3" * 32}, ssim_mask_ref="mask1",
)


def _token(key: str = "cap1", **kwargs) -> escrow.CapabilityToken:
    raw = escrow.CapabilityToken(
        cap_id=key, action="click", target=_TARGET, params_digest=escrow.params_digest(_ARGS),
        effect_card_digest="ef" * 32, issued_epoch="e1", issued_at_ms=1000, signer_pubkey_hex=_FIXTURE_KEY,
    )
    return replace(raw, **kwargs)


def _live(**changes) -> dict:
    return asdict(_TARGET) | {
        "os": "win32", "topmost_window_id": "window1",
        "win_verify_trust_ok": True, "cert_padding_check_enabled": 1,
    } | changes


def _sign(message: bytes) -> bytes:
    return hmac.digest(b"hermetic-test-key", message, "sha256")


def _verify(key: str, signature: str, message: bytes) -> bool:
    return key == _FIXTURE_KEY and hmac.compare_digest(signature, _sign(message).hex())


def _signed(key: str = "cap1", **kwargs) -> escrow.CapabilityToken:
    return escrow.sign_token(asdict(_token(key, **kwargs)), _sign)


def _make_ntfs_junction(link_path: Path, target_dir: Path) -> None:
    if not is_native_win32() or shutil.which("cmd") is None:
        raise unittest.SkipTest("mklink /J requires native Windows cmd")
    res = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
        capture_output=True, text=True, check=False,
    )
    if res.returncode != 0:
        raise unittest.SkipTest(f"mklink /J unavailable: {res.stderr.strip()}")


def _remove_ntfs_junction(link_path: Path) -> None:
    if is_native_win32() and shutil.which("cmd") is not None and os.path.lexists(link_path):
        subprocess.run(["cmd", "/c", "rmdir", str(link_path)], capture_output=True, check=False)


def _journal_payload(issued: int) -> bytes:
    return json.dumps({
        "counts": {
            "issued": issued, "avail": issued, "reserved": 0, "transit": 0,
            "quarantined": 0, "committed": 0, "forfeited": 0,
        },
        "states": {},
    }).encode("ascii")


class OsTrustVerificationHardeningTests(unittest.TestCase):
    def _assert_l1_refused(self, snapshot: dict, **kwargs) -> None:
        with self.assertRaises(escrow.EscrowError) as raised:
            escrow.verify_five_layers(_token(), snapshot, clock_ms=lambda: 1000, **kwargs)
        self.assertEqual((raised.exception.code, raised.exception.layer), ("E_CUA_L1_IDENTITY", 1))

    def test_windows_host_refuses_downgrade_bypass_and_enforces_expected_os_pin(self) -> None:
        base = asdict(_TARGET) | {"topmost_window_id": "window1"}
        with mock.patch.object(escrow.sys, "platform", "win32"):
            self._assert_l1_refused(base | {"os": "linux", "os_trust_verified": True, "cert_padding_check_enabled": 0})
            self._assert_l1_refused(base | {"os": "linux", "os_trust_verified": True})
            self._assert_l1_refused(base | {"os_trust_verified": True})
            self._assert_l1_refused(base | {"os": "linux", "wp_security_context_ok": True}, expected_os="win32")
            self._assert_l1_refused(base | {"os": "darwin", "seccode_valid": True}, expected_os="win32")
            escrow.verify_five_layers(_token(), base | {"os": "linux", "wp_security_context_ok": True}, clock_ms=lambda: 1000)

    def test_linux_and_darwin_reject_generic_os_trust_verified_fallback(self) -> None:
        base = asdict(_TARGET) | {"topmost_window_id": "window1", "os_trust_verified": True}
        for host_plat, os_name in (("linux", "linux"), ("darwin", "darwin")):
            with self.subTest(os_name=os_name), mock.patch.object(escrow.sys, "platform", host_plat):
                self._assert_l1_refused(base | {"os": os_name})
                self._assert_l1_refused(base)

    def test_conflicting_os_keys_negative_trust_signals_and_expected_os_pin(self) -> None:
        self._assert_l1_refused(_live(os="linux", platform="win32", wp_security_context_ok=True))
        self._assert_l1_refused(_live(os="linux", wp_security_context_ok=True, win_verify_trust_ok=False))
        self._assert_l1_refused(_live(os="linux", wp_security_context_ok=True, cert_padding_check_enabled=0))
        self._assert_l1_refused(
            _live(os="win32", win_verify_trust_ok=True, cert_padding_check_enabled=1, os_trust_verified=False)
        )
        self._assert_l1_refused(
            _live(os="win32", win_verify_trust_ok=True, cert_padding_check_enabled=1, enable_cert_padding_check=0)
        )
        self._assert_l1_refused(_live(os="win32"), expected_os="linux")
        escrow.verify_five_layers(_token(), _live(os="win32"), clock_ms=lambda: 1000, expected_os="win32")

    def test_expected_os_pin_refuses_cross_family_snapshots_across_all_hosts(self) -> None:
        base = asdict(_TARGET) | {"topmost_window_id": "window1"}
        win_generic = base | {"os": "win32", "os_trust_verified": True, "cert_padding_check_enabled": 1}
        win_native = base | {"os": "win32", "win_verify_trust_ok": True, "cert_padding_check_enabled": 1}
        linux_ok = base | {"os": "linux", "wp_security_context_ok": True}
        darwin_ok = base | {"os": "darwin", "seccode_valid": True}

        cases = (
            ("win32", win_native, (linux_ok, darwin_ok)),
            ("linux", linux_ok, (darwin_ok, win_generic, win_native)),
            ("darwin", darwin_ok, (linux_ok, win_generic, win_native)),
        )
        for host_plat, accepted, refused_list in cases:
            with self.subTest(host_plat=host_plat), mock.patch.object(escrow.sys, "platform", host_plat):
                escrow.verify_five_layers(_token(), accepted, clock_ms=lambda: 1000, expected_os=host_plat)
                for bad_snap in refused_list:
                    self._assert_l1_refused(bad_snap, expected_os=host_plat)
                ledger = escrow.EscrowLedger()
                ledger.mint(2)
                ledger.bind("cap-bad")
                ledger.bind("cap-ok")
                actuator = plane.ActuatorProcess(
                    ledger, lambda _a, _p: {"ok": True}, verifier=_verify,
                    clock_ms=lambda: 1001, expected_os=host_plat,
                )
                with self.assertRaises(escrow.EscrowError) as raised:
                    actuator.actuate(_signed("cap-bad"), refused_list[0], _ARGS)
                self.assertEqual((raised.exception.code, raised.exception.layer), ("E_CUA_L1_IDENTITY", 1))
                self.assertEqual(actuator.actuate(_signed("cap-ok"), accepted, _ARGS), {"ok": True})


class EscrowJournalPathHardeningTests(unittest.TestCase):
    def _assert_tainted(self, fn, *args, **kwargs) -> None:
        with self.assertRaises(escrow.EscrowError) as raised:
            fn(*args, **kwargs)
        self.assertEqual(raised.exception.code, "E_CUA_JOURNAL_TAINTED")

    @unittest.skipUnless(is_native_win32(), "NTFS ADS and junctions require native Windows")
    def test_windows_ntfs_ads_rejected_for_read_and_write(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="cua-ads-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        base = tmp / "journal.json"
        base.write_text("{}", encoding="ascii")
        ads = Path(f"{base}:hidden")
        payload = _journal_payload(5)
        with open(ads, "wb") as handle:
            handle.write(payload)

        self._assert_tainted(escrow.EscrowLedger, ads)
        self._assert_tainted(escrow.EscrowLedger, Path(f"{tmp / 'missing.json'}:stream"))
        self.assertFalse(guards.journal_bytes_match(ads, payload))

    @unittest.skipUnless(is_native_win32(), "NTFS junctions require native Windows")
    def test_windows_ntfs_junction_and_reserved_names_rejected(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="cua-junc-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        victim = tmp / "victim"
        victim.mkdir()
        junc = tmp / "junc_dir"
        _make_ntfs_junction(junc, victim)
        self.addCleanup(_remove_ntfs_junction, junc)

        self._assert_tainted(escrow.EscrowLedger, junc / "journal.json")
        self.assertFalse((victim / "journal.json").exists())

        victim_file = victim / "preexisting.json"
        victim_file.write_bytes(_journal_payload(2))
        self._assert_tainted(escrow.EscrowLedger, junc / "preexisting.json")
        self.assertFalse(guards.journal_bytes_match(junc / "preexisting.json", victim_file.read_bytes()))

        for bad_name in ("CON", "NUL.json", "COM0", "LPT0", "CLOCK$", "journal.json.", "journal.json "):
            with self.subTest(bad_name=bad_name):
                self._assert_tainted(escrow.EscrowLedger, tmp / bad_name)
        self._assert_tainted(escrow.EscrowLedger, Path(r"\\attacker\share\journal.json"))

    def test_windows_reserved_names_and_unc_rejected_without_cmd(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_paths = [(name, root / name) for name in (
                "CON", "NUL.json", "COM0", "LPT0", "CLOCK$", "journal.json.", "journal.json ", "a:ads",
            )]
            unc_path = Path(r"\\attacker\share\journal.json")
            with mock.patch.object(guards, "Path", type(root)), mock.patch.object(guards.os, "name", "nt"):
                for bad_name, bad_path in bad_paths:
                    with self.subTest(bad_name=bad_name):
                        self._assert_tainted(guards.validate_journal_path, bad_path, error_cls=escrow.EscrowError)
                self._assert_tainted(guards.validate_journal_path, unc_path, error_cls=escrow.EscrowError)

    @unittest.skipIf(is_native_win32(), "POSIX symlinked temp-ancestor test runs on POSIX hosts")
    def test_posix_symlinked_temp_ancestor_allowed_while_inner_symlinks_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as raw_base:
            base = Path(raw_base)
            real_root = base / "private_var" / "folders" / "T"
            real_root.mkdir(parents=True)
            link_var = base / "var"
            os.symlink(base / "private_var", link_var)
            sym_tmpdir = link_var / "folders" / "T"
            work = sym_tmpdir / "work"
            work.mkdir()
            journal = work / "journal.json"

            victim = base / "victim"
            victim.mkdir()
            inner_link = sym_tmpdir / "evil_link"
            os.symlink(victim, inner_link)
            nested_dir = victim / "nested"
            nested_dir.mkdir()
            file_link = work / "linked.json"
            os.symlink(victim / "target.json", file_link)

            journal.write_bytes(_journal_payload(1))
            with (
                mock.patch.object(guards, "Path", type(journal)),
                mock.patch.object(guards.os, "name", "nt"),
                mock.patch.object(tempfile, "gettempdir", return_value=str(sym_tmpdir)),
            ):
                guards.validate_journal_path(journal, error_cls=escrow.EscrowError)
                self.assertEqual(escrow.EscrowLedger(journal).issued, 1)
                self._assert_tainted(escrow.EscrowLedger, inner_link / "journal.json")
                self._assert_tainted(escrow.EscrowLedger, inner_link / "nested" / "journal.json")
                self._assert_tainted(escrow.EscrowLedger, file_link)

    def test_nul_path_and_posix_parent_fsync_flags(self) -> None:
        self._assert_tainted(escrow.EscrowLedger, Path("bad\x00journal.json"))
        seen_flags: list[int] = []
        real_open, real_fsync, real_close, real_lstat = os.open, os.fsync, os.close, os.lstat

        with tempfile.TemporaryDirectory() as tmp:
            journal = Path(tmp) / "journal.json"
            parent = journal.parent

            def _fake_open(p, flags, *args, **kwargs):
                if p == parent:
                    seen_flags.append(flags)
                    return 99999
                return real_open(p, flags, *args, **kwargs)

            with (
                mock.patch.object(tempfile, "NamedTemporaryFile", side_effect=lambda *_a, **_kw: open(parent / ".tmp-j", "wb")),
                mock.patch.object(guards, "Path", type(journal)),
                mock.patch.object(guards.os, "name", "posix"),
                mock.patch.object(guards.os, "O_NOFOLLOW", 0x20000, create=True),
                mock.patch.object(guards.os, "O_CLOEXEC", 0x80000, create=True),
                mock.patch.object(guards.os, "O_DIRECTORY", 0x10000, create=True),
                mock.patch.object(guards.os, "open", side_effect=_fake_open),
                mock.patch.object(guards.os, "fsync", side_effect=lambda fd: None if fd == 99999 else real_fsync(fd)),
                mock.patch.object(guards.os, "close", side_effect=lambda fd: None if fd == 99999 else real_close(fd)),
                mock.patch("importlib.import_module", side_effect=ModuleNotFoundError("no dio", name="recursion_core.workspace._durable_io")),
            ):
                guards.atomic_replace_journal(
                    journal, b"{}", escrow._EscrowTaintLatch(),
                    replace_with_retry=os.replace, bytes_match=guards.journal_bytes_match,
                    error_cls=escrow.EscrowError, taint_errnos=escrow._TAINT_ERRNOS,
                )
                self.assertEqual(len(seen_flags), 1)
                self.assertEqual(seen_flags[0] & 0xA0000, 0xA0000)

                fake_lnk = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
                with mock.patch.object(guards.os, "lstat", side_effect=lambda p: fake_lnk if p == parent else real_lstat(p)):
                    self._assert_tainted(guards.validate_journal_path, journal, error_cls=escrow.EscrowError)


class ActuatorLockAndValidationHardeningTests(unittest.TestCase):
    def test_verify_lock_released_during_executor_allows_concurrent_actuation(self) -> None:
        ledger = escrow.EscrowLedger()
        ledger.mint(4)
        ledger.bind("cap-slow")
        ledger.bind("cap-fast")

        entered, release, fast_done = threading.Event(), threading.Event(), threading.Event()
        lock_free: list[bool] = []
        errors: list[BaseException] = []

        def _executor(_action: str, args: dict) -> dict:
            if args.get("x") == 120:
                got = escrow._VERIFY_LOCK.acquire(blocking=False)
                if got:
                    escrow._VERIFY_LOCK.release()
                lock_free.append(got)
                entered.set()
                self.assertTrue(release.wait(5.0))
                return {"slot": "slow"}
            fast_done.set()
            return {"slot": "fast"}

        actuator = plane.ActuatorProcess(ledger, _executor, verifier=_verify, clock_ms=lambda: 1001)
        fast_args = _ARGS | {"x": 121}
        cap_slow = _signed("cap-slow")
        cap_fast = _signed("cap-fast", params_digest=escrow.params_digest(fast_args))

        def _run_slow() -> None:
            try:
                actuator.actuate(cap_slow, _live(), _ARGS)
            except BaseException as exc:  # noqa: BLE001 - capture worker error
                errors.append(exc)

        t_slow = threading.Thread(target=_run_slow)
        t_slow.start()
        try:
            self.assertTrue(entered.wait(5.0))
            self.assertEqual(lock_free, [True])
            self.assertEqual(actuator.actuate(cap_fast, _live(), fast_args), {"slot": "fast"})
            self.assertTrue(fast_done.is_set())
        finally:
            release.set()
            t_slow.join(5.0)

        self.assertEqual(errors, [])
        self.assertIs(ledger.state_of("cap-slow"), escrow.EscrowState.COMMITTED)
        self.assertIs(ledger.state_of("cap-fast"), escrow.EscrowState.COMMITTED)
        ledger.assert_conserved()

    def test_on_actuator_crash_does_not_deadlock_while_executor_runs(self) -> None:
        ledger = escrow.EscrowLedger()
        ledger.mint(1)
        ledger.bind("cap-crash")
        entered, crashed = threading.Event(), threading.Event()
        caught: list[BaseException] = []

        def _blocking_executor(_action: str, _args: dict) -> dict:
            entered.set()
            self.assertTrue(crashed.wait(5.0))
            raise RuntimeError("killed by watchdog")

        actuator = plane.ActuatorProcess(ledger, _blocking_executor, verifier=_verify, clock_ms=lambda: 1001)

        def _worker() -> None:
            try:
                actuator.actuate(_signed("cap-crash"), _live(), _ARGS)
            except BaseException as exc:  # noqa: BLE001 - capture worker error
                caught.append(exc)

        t = threading.Thread(target=_worker)
        t.start()
        try:
            self.assertTrue(entered.wait(5.0))
            self.assertIs(actuator.on_actuator_crash("cap-crash", "watchdog"), escrow.EscrowState.FORFEITED)
            crashed.set()
        finally:
            crashed.set()
            t.join(5.0)

        self.assertEqual(len(caught), 1)
        self.assertIsInstance(caught[0], RuntimeError)
        self.assertIs(ledger.state_of("cap-crash"), escrow.EscrowState.FORFEITED)
        ledger.assert_conserved()

    def test_non_mapping_args_constant_time_digest_and_downscale_validation(self) -> None:
        ledger = escrow.EscrowLedger()
        ledger.mint(2)
        ledger.bind("cap1")
        actuator = plane.ActuatorProcess(ledger, lambda _a, _p: {"ok": True}, verifier=_verify, clock_ms=lambda: 1001)
        with self.assertRaises(escrow.EscrowError) as bad_act:
            actuator.actuate(_signed("cap1"), _live(), ["not", "a", "mapping"])  # type: ignore[arg-type]
        self.assertEqual(bad_act.exception.code, "E_CUA_SCHEMA_INVALID")

        with mock.patch.object(plane.hmac, "compare_digest", wraps=hmac.compare_digest) as cmp_spy:
            actuator.actuate(_signed("cap1"), _live(), _ARGS)
        self.assertGreaterEqual(cmp_spy.call_count, 1)

        perception = plane.PerceptionProcess(mock.Mock(), cdp_reader=mock.Mock())
        with self.assertRaises(escrow.EscrowError) as bad_cdp:
            perception.cdp_read("Page.captureScreenshot", ["bad"])  # type: ignore[arg-type]
        self.assertEqual(bad_cdp.exception.code, "E_CUA_SCHEMA_INVALID")
        with self.assertRaises(escrow.EscrowError) as bad_obs:
            perception.observe("screenshot", ["bad"])  # type: ignore[arg-type]
        self.assertEqual(bad_obs.exception.code, "E_CUA_SCHEMA_INVALID")

        int_view = memoryview(bytes(range(16))).cast("I")
        with self.assertRaises(escrow.EscrowError) as bad_view:
            escrow.downscale_box_gray(int_view, 2, 2, 1, 1)  # type: ignore[arg-type]
        self.assertEqual(bad_view.exception.code, "E_CUA_SCHEMA_INVALID")
        with self.assertRaises(escrow.EscrowError) as huge:
            escrow.downscale_box_gray(b"\x00", 10000, 10000, 1, 1)
        self.assertEqual(huge.exception.code, "E_CUA_SCHEMA_INVALID")


class PersistenceHooksHardeningTests(unittest.TestCase):
    @unittest.skipUnless(is_native_win32(), "Live NTFS junction and Win32 path checks require native Windows")
    def test_win32_start_never_creates_subdir_through_ntfs_junction_and_wraps_path_refusal(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="hooks-junc-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        victim = tmp / "victim"
        victim.mkdir()
        junc = tmp / "junc"
        _make_ntfs_junction(junc, victim)
        self.addCleanup(_remove_ntfs_junction, junc)

        svc = hostos_hooks.HostPersistenceService(platform="win32")
        ctx = control_hooks.ServiceContext(state_dir=junc / "injected_subdir", clock=time.monotonic)
        with self.assertRaises(PersistenceRefused) as err:
            svc.start(ctx)
        self.assertEqual(err.exception.reason, "reparse_point")
        self.assertFalse((victim / "injected_subdir").exists())

        for bad_path in (r"\\attacker\share\state", str(tmp / "bad:ads"), str(tmp / "CON")):
            with self.subTest(bad_path=bad_path), self.assertRaises(PersistenceRefused) as p_err:
                svc.start(control_hooks.ServiceContext(state_dir=bad_path, clock=time.monotonic))
            self.assertEqual((p_err.exception.code, p_err.exception.reason), ("request_invalid", "path_refused"))

        fresh_parent = tmp / "fresh_parent"
        fresh_ctx = control_hooks.ServiceContext(state_dir=fresh_parent, clock=time.monotonic)
        svc.start(fresh_ctx)
        try:
            self.assertTrue(svc.ready)
            self.assertTrue(svc.status()["lock_held"])
            self.assertTrue((fresh_parent / "Recursion").is_dir())
        finally:
            svc.stop(fresh_ctx)

    def test_composition_owned_lock_is_not_released_by_start_none_or_state_switch(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="hooks-comp-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        dir_a, dir_b = tmp / "state_a", tmp / "state_b"
        dir_a.mkdir()
        dir_b.mkdir()
        shared_tree: dict = {}

        def _api_factory(state_abs: str) -> RecordingFake:
            return RecordingFake(user_sid=_TEST_SID, local_appdata=f"D:\\CompGuard\\{Path(state_abs).name}", tree=shared_tree)

        svc = hostos_hooks.HostPersistenceService(platform="win32", api_factory=_api_factory)
        ctx_a = control_hooks.ServiceContext(state_dir=dir_a, clock=time.monotonic)
        svc.acquire_for_composition(ctx_a)
        try:
            for bad_state in (None, dir_b):
                with self.subTest(bad_state=bad_state), self.assertRaises(PersistenceRefused) as err:
                    svc.start(control_hooks.ServiceContext(state_dir=bad_state, clock=time.monotonic))
                self.assertEqual((err.exception.code, err.exception.reason), ("request_invalid", "composition_lock_active"))
                self.assertTrue(svc.ready and svc.status()["lock_held"])

            svc.start(ctx_a)
            self.assertTrue(svc.ready and svc.status()["lock_held"])
        finally:
            svc.release_for_composition()

        self.assertFalse(svc.ready)
        self.assertFalse(svc.status()["lock_held"])

    def test_win32_parent_dir_release_error_never_leaks_or_double_releases_handle(self) -> None:
        released: list[str] = []

        class _BoomBackend:
            def current_user_sid(self) -> str:
                return _TEST_SID

            def open_root(self, _root: str) -> str:
                return "root-h"

            def open_dir(self, _handle: str, name: str) -> str:
                return f"child-{name}"

            def describe(self, _handle: str):
                return type("P", (), {"is_reparse": False, "is_dir": True})()

            def release_handle(self, handle: str) -> None:
                released.append(handle)
                if handle == "root-h":
                    raise OSError("simulated release failure")

        from recursion_core.win32 import paths as win32_paths

        with mock.patch.object(win32_paths, "backend", return_value=_BoomBackend()):
            with self.assertRaises(PersistenceRefused):
                hostos_hooks._ensure_win32_parent_dir(r"C:\parent\leaf")
        self.assertEqual(released, ["root-h", "child-parent"])


if __name__ == "__main__":
    unittest.main()
