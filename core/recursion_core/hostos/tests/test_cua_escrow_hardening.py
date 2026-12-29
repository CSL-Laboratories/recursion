"""Regression tests for CUA escrow atomicity, evidence checks, host bounds, and Win32 GDI/input cleanup."""

from __future__ import annotations

import contextlib
import ctypes as real_ctypes
import errno
import gc
import hmac
import json
import os
import tempfile
import threading
import unittest
import weakref
from dataclasses import asdict, replace
from pathlib import Path
from types import MappingProxyType
from unittest import mock

from recursion_core.hostos import _computer_use_host as host_mod
from recursion_core.hostos import _desktop_native as desktop_native
from recursion_core.hostos import _desktop_win32 as win32_mod
from recursion_core.hostos import computer_use as cu
from recursion_core.hostos import cua_escrow as escrow

FIXTURE_KEY = "a1" * 32
ARGS = {"x": 120, "y": 175, "button": "left", "clicks": 1}
BOX = {"x": 100, "y": 160, "w": 120, "h": 40}
TARGET = escrow.TargetBinding(
    pid=31,
    proc_start_time="start-01",
    image_sha256="ab" * 32,
    signer_id="publisher",
    hwnd_or_window_id="window1",
    chromium_frame_token="f0" * 16,
    dom_backend_node_id="node1",
    ax_role="button",
    ax_name_digest="d1" * 32,
    bbox_dev_px=BOX,
    dpi_scale_milli=1000,
    crop_digest={"alg": "sha256", "hex": "c3" * 32},
    ssim_mask_ref="mask1",
)


def _token(key: str = "cap1", **kwargs) -> escrow.CapabilityToken:
    raw = escrow.CapabilityToken(
        cap_id=key,
        action="click",
        target=TARGET,
        params_digest=escrow.params_digest(ARGS),
        effect_card_digest="ef" * 32,
        issued_epoch="e1",
        issued_at_ms=1000,
        signer_pubkey_hex=FIXTURE_KEY,
    )
    return replace(raw, **kwargs)


def _live(**changes) -> dict:
    return asdict(TARGET) | {
        "os": "win32",
        "topmost_window_id": "window1",
        "win_verify_trust_ok": True,
        "cert_padding_check_enabled": 1,
    } | changes


def _sign(message: bytes) -> bytes:
    return hmac.digest(b"hermetic-test-key", message, "sha256")


def _verify(key: str, signature: str, message: bytes) -> bool:
    return key == FIXTURE_KEY and hmac.compare_digest(signature, _sign(message).hex())


def _signed(key: str = "cap1", **kwargs) -> escrow.CapabilityToken:
    return escrow.sign_token(asdict(_token(key, **kwargs)), _sign)


class CuaEscrowHardeningTests(unittest.TestCase):
    def _refused(self, code: str, fn, *args, **kwargs) -> escrow.EscrowError:
        with self.assertRaises(escrow.EscrowError) as raised:
            fn(*args, **kwargs)
        self.assertEqual(raised.exception.code, code)
        return raised.exception

    def test_interrupted_ledger_mutations_preserve_conservation(self) -> None:
        for op in ("mint", "bind", "commit"):
            ledger = escrow.EscrowLedger()
            if op != "mint":
                ledger.mint(1)
            if op == "commit":
                ledger.bind("item")
                ledger.dispatch("item")
            before_counts = ledger.counts()
            before_states = dict(ledger._states)
            with mock.patch.object(ledger, "_publish_snapshot", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    getattr(ledger, op)(1 if op == "mint" else "item")
            ledger.assert_conserved()
            self.assertEqual(ledger.counts(), before_counts)
            self.assertEqual(ledger._states, before_states)

    def test_post_replace_failure_reconciles_memory_and_taints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal"
            ledger = escrow.EscrowLedger(path)
            ledger.mint(1)
            ledger.bind("cap1")

            class _FakeDioError(Exception):
                code = "E_DIO_DIR_OPEN"

            class _FakeLatch:
                taint_error = None

            def _replace_then_fail(tmp_path: Path, dst_path: Path, *, latch=None) -> None:
                os.replace(tmp_path, dst_path)
                raise OSError(errno.EMFILE, "too many open files")

            fake_dio = mock.Mock(
                DurableIOError=_FakeDioError,
                TaintLatch=_FakeLatch,
                fsync_or_taint=lambda fd, latch=None: os.fsync(fd),
                replace_atomic=_replace_then_fail,
            )
            with mock.patch("importlib.import_module", return_value=fake_dio):
                self._refused("E_CUA_JOURNAL_TAINTED", ledger.dispatch, "cap1")
            self.assertTrue(ledger._latch.tainted)
            self.assertIs(ledger.state_of("cap1"), escrow.EscrowState.TRANSIT)
            on_disk = json.loads(path.read_bytes())
            self.assertEqual(on_disk["states"]["cap1"], "TRANSIT")
            self.assertEqual(ledger.counts(), on_disk["counts"])

            # Persistent EMFILE during reconciliation itself must still taint fail-closed.
            path2 = Path(tmp) / "journal2"
            ledger2 = escrow.EscrowLedger(path2)
            ledger2.mint(1)
            with (
                mock.patch("importlib.import_module", return_value=fake_dio),
                mock.patch.object(escrow, "_journal_bytes_match", return_value=None),
            ):
                self._refused("E_CUA_JOURNAL_TAINTED", ledger2.bind, "cap2")
            self.assertTrue(ledger2._latch.tainted)

    def test_dio_latch_taint_propagates_despite_secondary_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "journal"
            ledger = escrow.EscrowLedger(path)

            class _FakeDioError(Exception):
                code = "E_DIO_OTHER"

            class _FakeLatch:
                taint_error = None

            def _taint_then_fail(_fd: int, latch=None) -> None:
                latch.taint_error = OSError(errno.EIO, "fsync failed")
                raise PermissionError("secondary stream error")

            fake_dio = mock.Mock(
                DurableIOError=_FakeDioError,
                TaintLatch=_FakeLatch,
                fsync_or_taint=_taint_then_fail,
            )
            with mock.patch("importlib.import_module", return_value=fake_dio):
                self._refused("E_CUA_JOURNAL_TAINTED", ledger.mint, 1)
            self.assertTrue(ledger._latch.tainted)

    def test_journal_rejects_duplicate_keys_empty_ids_and_nonregular(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dup_path = Path(tmp) / "dup.json"
            dup_path.write_bytes(
                b'{"counts":{"issued":1,"avail":1,"reserved":0,"transit":0,"quarantined":0,"committed":0,"forfeited":0},'
                b'"states":{"a":"RESERVED","a":"COMMITTED"}}'
            )
            self._refused("E_CUA_JOURNAL_TAINTED", escrow.EscrowLedger, dup_path)

            empty_id = Path(tmp) / "empty.json"
            empty_id.write_bytes(
                b'{"counts":{"issued":1,"avail":0,"reserved":1,"transit":0,"quarantined":0,"committed":0,"forfeited":0},'
                b'"states":{"":"RESERVED"}}'
            )
            self._refused("E_CUA_JOURNAL_TAINTED", escrow.EscrowLedger, empty_id)

            dir_path = Path(tmp) / "as_dir"
            dir_path.mkdir()
            self._refused("E_CUA_JOURNAL_TAINTED", escrow.EscrowLedger, dir_path)

            big_path = Path(tmp) / "oversized.json"
            valid_ledger = escrow.EscrowLedger(big_path)
            valid_ledger.mint(1)
            # Valid journal loads normally at default cap, but fails closed when exceeding _MAX_JOURNAL_BYTES.
            self.assertEqual(escrow.EscrowLedger(big_path).counts()["issued"], 1)
            with mock.patch.object(escrow, "_MAX_JOURNAL_BYTES", 64):
                self._refused("E_CUA_JOURNAL_TAINTED", escrow.EscrowLedger, big_path)
                self._refused("E_CUA_JOURNAL_TAINTED", valid_ledger.mint, 1)

            # Journal existing at stat that vanishes (or swaps to dangling link) at os.open must fail closed.
            with mock.patch.object(os, "open", side_effect=FileNotFoundError("vanished")):
                self._refused("E_CUA_JOURNAL_TAINTED", escrow.EscrowLedger, big_path)

    def test_future_token_and_invalid_clocks_rejected(self) -> None:
        cap = _signed(issued_at_ms=10_000, ttl_ms=5)
        self._refused("E_CUA_TOKEN_EXPIRED", escrow.verify_five_layers, cap, _live(), clock_ms=lambda: 9999)
        for bad_clock in (float("nan"), float("-inf"), True, "1000"):
            with self.subTest(bad_clock=bad_clock):
                self._refused("E_CUA_CHECK_BUDGET", escrow.verify_five_layers, _token(), _live(),
                              clock_ms=lambda v=bad_clock: v)
        self._refused("E_CUA_CHECK_BUDGET", escrow.verify_five_layers, _token(), _live(),
                      clock_ms=lambda: 1000, budget_ms=float("nan"))
        ticks = iter([1000, 1005, 1004, 1004, 1004])
        self._refused("E_CUA_CHECK_BUDGET", escrow.verify_five_layers, _token(), _live(),
                      clock_ms=lambda: next(ticks))

    def test_strict_target_evidence_and_contradictory_bbox_rejected(self) -> None:
        self._refused("E_CUA_L1_IDENTITY", escrow.verify_five_layers, _token(), _live(os="winter"), clock_ms=lambda: 1000)
        bad_img = replace(TARGET, image_sha256="?")
        self._refused("E_CUA_L1_IDENTITY", escrow.verify_five_layers, _token(target=bad_img),
                      _live(image_sha256="?"), clock_ms=lambda: 1000)
        bad_win = replace(TARGET, hwnd_or_window_id=1)  # type: ignore[arg-type]
        self._refused("E_CUA_L2_ZORDER", escrow.verify_five_layers, _token(target=bad_win),
                      _live(topmost_window_id=True), clock_ms=lambda: 1000)
        bad_crop = replace(TARGET, crop_digest={"alg": "sha256", "hex": "?"})
        self._refused("E_CUA_L5_PIXELS", escrow.verify_five_layers, _token(target=bad_crop),
                      _live(crop_digest={"alg": "sha256", "hex": "?"}), clock_ms=lambda: 1000)
        bad_mask = replace(TARGET, ssim_mask_ref=True)  # type: ignore[arg-type]
        self._refused(
            "E_CUA_L5_PIXELS",
            escrow.verify_five_layers,
            _token(target=bad_mask),
            _live(crop_digest={"alg": "sha256", "hex": "00" * 32}, masked_ssim=0.99,
                  global_changed_fraction=0.0, ssim_mask_ref=1),
            clock_ms=lambda: 1000,
        )
        self._refused(
            "E_CUA_L4_BBOX",
            escrow.verify_five_layers,
            _token(),
            _live(bbox_logical_px=BOX, bbox_dev_px=BOX | {"x": 2000}, dpi_scale_milli=False),
            clock_ms=lambda: 1000,
        )

        # Uppercase / mixed-case 64-hex digests in L1 image_sha256 and L5 crop_digest are normalized and accepted.
        upper_target = replace(
            TARGET,
            image_sha256="AB" * 32,
            crop_digest={"alg": "sha256", "hex": "C3" * 32},
        )
        escrow.verify_five_layers(
            _token(target=upper_target),
            _live(image_sha256="ab" * 32, crop_digest={"alg": "sha256", "hex": "c3" * 32}),
            clock_ms=lambda: 1000,
        )
        escrow.verify_five_layers(
            _token(),
            _live(image_sha256="AB" * 32, crop_digest={"alg": "sha256", "hex": "C3" * 32}),
            clock_ms=lambda: 1000,
        )

    def test_snapshot_isolation_state_of_validation_non_ascii_sig_and_downscale(self) -> None:
        ledger = escrow.EscrowLedger()
        self._refused("E_CUA_SCHEMA_INVALID", ledger.state_of, [])  # type: ignore[arg-type]
        self._refused("E_CUA_SCHEMA_INVALID", ledger.state_of, "")

        raw = asdict(_token())
        cap = escrow.sign_token(raw, _sign)
        raw["target"]["bbox_dev_px"]["x"] = 9999
        raw["target"]["crop_digest"]["hex"] = "00" * 32
        self.assertEqual(cap.target.bbox_dev_px["x"], 100)
        self.assertTrue(escrow.verify_token_signature(cap, verifier=_verify))

        proxy_live = MappingProxyType(_live())
        escrow.verify_five_layers(_token(), proxy_live, clock_ms=lambda: 1000)

        deep: list = []
        cur = deep
        for _ in range(80):
            nxt: list = []
            cur.append(nxt)
            cur = nxt
        self._refused("E_CUA_SCHEMA_INVALID", escrow.verify_five_layers, _token(),
                      _live(extra=deep), clock_ms=lambda: 1000)

        non_ascii_cap = replace(cap, signature_hex="\u00e9" * 16)
        self._refused("E_CUA_BAD_SIGNATURE", escrow.verify_token_signature, non_ascii_cap, verifier=_verify)

        self._refused("E_CUA_SCHEMA_INVALID", escrow.downscale_box_gray, b"a", 1, 1, True, 1)  # type: ignore[arg-type]
        self._refused("E_CUA_SCHEMA_INVALID", escrow.downscale_box_gray, b"a", 1, 1, 1.0, 1)  # type: ignore[arg-type]


class HostDesktopAndWin32HardeningTests(unittest.TestCase):
    def test_truncated_png_rejected_and_disabled_query_does_not_load_api(self) -> None:
        valid = cu._encode_grayscale_png(16, 16, 4, 4)
        self.assertEqual(host_mod._parse_png_dimensions(valid, max_dim=4096), (16, 16))
        self.assertIsNone(host_mod._parse_png_dimensions(valid[:24], max_dim=4096))
        self.assertIsNone(host_mod._parse_png_dimensions(valid[:-4], max_dim=4096))
        dup_ihdr = valid[:33] + valid[8:33] + valid[33:]
        self.assertIsNone(host_mod._parse_png_dimensions(dup_ihdr, max_dim=4096))

        with mock.patch.object(desktop_native, "create_win32_api", side_effect=AssertionError("must not load")):
            off = host_mod.HostDesktopBackend(platform="win32", native_desktop=False, width=640, height=480)
            self.assertEqual(off.query_screen_size(), (640, 480))

        backend = host_mod.HostDesktopBackend(trusted_bin_dirs=("/bad\x00dir",))
        self.assertIsNone(backend._resolve_binary("xdotool"))
        if os.name == "nt":
            self.assertIsNone(host_mod.HostDesktopBackend(trusted_bin_dirs=("C:\\Windows",))._resolve_binary("D:tool"))

    def test_bounds_generation_prevents_stale_capture_overwrite(self) -> None:
        entered = threading.Event()
        resume = threading.Event()
        png_old = cu._encode_grayscale_png(320, 200, 10, 10)
        size = [(320, 200)]

        class _Api:
            def is_interactive_station(self) -> bool:
                return True

            def screen_size(self) -> tuple[int, int]:
                return size[0]

        api = _Api()
        backend = host_mod.HostDesktopBackend(platform="win32", native_desktop=True, native_api=api)

        def _slow_capture(**_kwargs):
            entered.set()
            resume.wait(5.0)
            return png_old, (320, 200)

        with mock.patch.object(desktop_native, "win32_capture_screenshot_with_size", side_effect=_slow_capture):
            t = threading.Thread(target=backend.observe, args=("screenshot", {}))
            t.start()
            self.assertTrue(entered.wait(5.0))
            size[0] = (160, 100)
            self.assertEqual(backend.query_screen_size(), (160, 100))
            resume.set()
            t.join(5.0)
        self.assertEqual(backend.screen_bounds(), (160, 100))

    def test_win32_gdi_selection_aware_cleanup_retries_bitmap_delete_after_deletedc(self) -> None:
        class _FakeHeader(real_ctypes.Structure):
            _fields_ = [
                ("biSize", real_ctypes.c_uint32), ("biWidth", real_ctypes.c_int32),
                ("biHeight", real_ctypes.c_int32), ("biPlanes", real_ctypes.c_uint16),
                ("biBitCount", real_ctypes.c_uint16), ("biCompression", real_ctypes.c_uint32),
            ]

        class _FakeBMI(real_ctypes.Structure):
            _fields_ = [("bmiHeader", _FakeHeader)]

        alive: set[int] = set()
        selected_into_dc: dict[int, int] = {}

        class _U32:
            def GetDC(self, _hwnd):
                alive.add(0x1001)
                return 0x1001

            def ReleaseDC(self, _hwnd, hdc):
                alive.discard(hdc)
                return 1

        class _G32:
            def CreateCompatibleDC(self, _hdc):
                alive.add(0x2001)
                selected_into_dc[0x2001] = 0x9001
                return 0x2001

            def CreateCompatibleBitmap(self, _hdc, _w, _h):
                alive.add(0x3001)
                return 0x3001

            def SelectObject(self, hdc, obj):
                if obj == 0x9001:
                    return 0  # restore fails; bitmap stays selected!
                prev = selected_into_dc[hdc]
                selected_into_dc[hdc] = obj
                return prev

            def BitBlt(self, *_args):
                return 1

            def DeleteObject(self, obj):
                if obj in selected_into_dc.values():
                    return 0  # Microsoft GDI contract: cannot delete selected bitmap
                alive.discard(obj)
                return 1

            def DeleteDC(self, hdc):
                selected_into_dc.pop(hdc, None)
                alive.discard(hdc)
                return 1

        api = object.__new__(win32_mod._Win32NativeApi)
        api._u32, api._g32, api._ctypes = _U32(), _G32(), real_ctypes
        api._BITMAPINFO, api._BITMAPINFOHEADER = _FakeBMI, _FakeHeader
        api._dpi_aware = contextlib.nullcontext
        with self.assertRaises(cu.ComputerUseError):
            api.capture_bgra(2, 2)
        self.assertEqual(alive, set())

    def test_win32_input_bounds_validation_drag_interrupt_and_compensation_retry(self) -> None:
        class _Api:
            def __init__(self, *, size=(320, 200), interrupt_after_down=False) -> None:
                self.size = size
                self.interrupt_after_down = interrupt_after_down
                self.mouse_calls: list[list[tuple[int, int]]] = []
                self.kb_calls: list[list[tuple[int, int, int]]] = []
                self._kb_step = 0

            def is_interactive_station(self) -> bool:
                return True

            def screen_size(self) -> tuple[int, int]:
                return self.size

            def set_cursor_pos(self, _x: int, _y: int) -> bool:
                if self.interrupt_after_down and self.mouse_calls:
                    raise KeyboardInterrupt()
                return True

            def send_mouse(self, events: list[tuple[int, int]]) -> int:
                self.mouse_calls.append(list(events))
                return len(events)

            def send_keyboard(self, events: list[tuple[int, int, int]]) -> int:
                self.kb_calls.append(list(events))
                self._kb_step += 1
                if self._kb_step == 1:
                    return 2  # accepted 2 modifier downs
                if self._kb_step == 2:
                    return 1  # partial compensation: only 1 of 2 ups sent
                return len(events)

        api = _Api()
        for act, args, reason in (
            ("move", {"x": 320, "y": 10}, "coordinate_out_of_bounds"),
            ("click", {"x": 10, "y": 200, "button": "left", "clicks": 1}, "coordinate_out_of_bounds"),
            ("click", {"x": 10, "y": 10, "button": "bogus", "clicks": 1}, "disallowed_button"),
            ("scroll", {"dx": 0, "dy": 0}, "invalid_argument"),
            ("key_press", {"key": "nope", "modifiers": []}, "disallowed_key"),
            ("type_text", {"text": "\ud800"}, "invalid_argument"),
        ):
            with self.subTest(act=act, reason=reason), self.assertRaises(cu.ComputerUseError) as err:
                win32_mod.win32_execute_input(act, args, api=api)
            self.assertEqual(err.exception.reason, reason)

        # Partial compensating keyboard release retries the remaining held modifier.
        with self.assertRaises(cu.ComputerUseError):
            win32_mod.win32_execute_input("key_press", {"key": "a", "modifiers": ["ctrl", "shift"]}, api=api)
        self.assertEqual(len(api.kb_calls), 3)
        self.assertEqual(len(api.kb_calls[1]), 2)
        self.assertEqual(len(api.kb_calls[2]), 1)

        # Drag interrupted after mouse-down always sends compensating mouse-up.
        drag_api = _Api(interrupt_after_down=True)
        with self.assertRaises(KeyboardInterrupt):
            win32_mod.win32_execute_input("drag", {"x": 10, "y": 10, "to_x": 50, "to_y": 50, "button": "left"}, api=drag_api)
        self.assertEqual(
            drag_api.mouse_calls,
            [[(win32_mod._Win32NativeApi.MOUSEEVENTF_LEFTDOWN, 0)], [(win32_mod._Win32NativeApi.MOUSEEVENTF_LEFTUP, 0)]],
        )

        # Transient 0 return on drag mouse-up retries via bounded compensating dispatch.
        class _FlakyUpApi(_Api):
            def __init__(self) -> None:
                super().__init__()
                self._up_attempts = 0

            def send_mouse(self, events: list[tuple[int, int]]) -> int:
                self.mouse_calls.append(list(events))
                if events == [(win32_mod._Win32NativeApi.MOUSEEVENTF_LEFTUP, 0)]:
                    self._up_attempts += 1
                    return 0 if self._up_attempts == 1 else 1
                return len(events)

        flaky_api = _FlakyUpApi()
        self.assertTrue(
            win32_mod.win32_execute_input("drag", {"x": 10, "y": 10, "to_x": 50, "to_y": 50, "button": "left"}, api=flaky_api)["executed"]
        )
        self.assertEqual(flaky_api._up_attempts, 2)

    def test_win32_encode_errors_and_capture_no_cycle_retention(self) -> None:
        buf = bytearray(16 * 16 * 4)
        with self.assertRaises(cu.ComputerUseError):
            win32_mod.encode_bgra_png(buf, 16, 16, max_bytes=True)  # type: ignore[arg-type]
        with self.assertRaises(cu.ComputerUseError):
            win32_mod.encode_bgra_png(memoryview(buf)[::2], 16, 16, max_bytes=1024)

        class _TrackableByteArray(bytearray):
            __slots__ = ("__weakref__",)

        class _NoisyApi:
            def __init__(self) -> None:
                self.last_ref = None

            def is_interactive_station(self) -> bool:
                return True

            def screen_size(self) -> tuple[int, int]:
                return (640, 480)

            def capture_bgra(self, w: int, h: int) -> memoryview:
                raw = _TrackableByteArray(os.urandom(w * h * 4))
                self.last_ref = weakref.ref(raw)
                return memoryview(raw).cast("B")

        noisy = _NoisyApi()
        gc.disable()
        try:
            png, dims = win32_mod.win32_capture_screenshot_with_size(max_bytes=300_000, max_dim=4096, api=noisy)
            self.assertEqual(dims, (640, 480))
            self.assertLessEqual(len(png), 300_000)
            self.assertIsNone(noisy.last_ref())
            with self.assertRaises(cu.ComputerUseError) as err:
                win32_mod.win32_capture_screenshot_with_size(max_bytes=1024, max_dim=4096, api=noisy)
            self.assertEqual(err.exception.reason, "screenshot_too_large")
            self.assertIsNone(noisy.last_ref())
        finally:
            gc.enable()


if __name__ == "__main__":
    unittest.main()
