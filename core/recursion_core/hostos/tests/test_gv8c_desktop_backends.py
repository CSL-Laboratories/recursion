"""Stage-2 GV-8c live wiring tests: cross-OS HostDesktopBackend (Win32, macOS, Linux).

Verifies:
* Cross-OS ``HostDesktopBackend`` supports Linux, macOS (Darwin), and Windows (Win32) with
  API caching, zero-DLL-load when native desktop is off, live screen-bounds sync in
  ``apply_production_config`` (preserving explicit config bounds), single screen-size query
  per capture, adaptive Win32 downscaling within ``MAX_SCREENSHOT_BYTES``, and real native
  Windows detection + bounded PNG capture.
* Win32 input dispatch covers all 6 mutating actions with exact mouse/drag/Unicode events
  plus stuck-key and stuck-button recovery on partial ``SendInput``.
* macOS backend gates screenshots on ``CGPreflightScreenCaptureAccess``, aligns Retina 2x
  screenshots to logical CoreGraphics points via pinned ``sips``, uses non-variadic
  ``CGEventCreateScrollWheelEvent2`` for arm64 ABI safety, atomically pre-allocates
  ``CGEvent`` handles for click/drag/key_press (with modifier key-downs/ups) and ``type_text``
  (preventing partial double-typing on ``osascript`` fallback), and keeps ``osascript``
  strictly injection-free via ``on run argv``.
* Lazy-import hygiene for all new hostos/daemon/transport helper modules.
"""

from __future__ import annotations

import base64
import hashlib
import ntpath
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import recursion_core
from recursion_core.control.mcp._ext_computer_use import (
    COMPUTER_USE_CONNECTION,
    COMPUTER_USE_PLUGIN_ID,
    ComputerUseBridge,
    build_computer_use_effect,
)
from recursion_core.control.mcp._ext_host_config import (
    ComputerUseConfig,
    parse_computer_use_config,
)
from recursion_core.hostos import _desktop_darwin as desktop_darwin
from recursion_core.hostos import _desktop_native as desktop_native
from recursion_core.hostos import _desktop_win32 as desktop_win32
from recursion_core.hostos.computer_use import (
    ALLOWED_KEYS,
    ALLOWED_MODIFIERS,
    MAX_SCREENSHOT_BYTES,
    ComputerUseError,
    HostDesktopBackend,
    _encode_grayscale_png,
)
from recursion_core.hostos.persistence import is_native_win32
from recursion_core.plugin_security import (
    ApprovalGate,
    ConnectionBreaker,
    CoreHealth,
    create_breaker_store,
)

CORE_ROOT = str(Path(recursion_core.__file__).resolve().parent.parent)
NATIVE_WIN32 = is_native_win32() and os.path is ntpath


def _clean_display_env(**extra: str) -> dict[str, str]:
    """Build an environment patch preserving Windows system vars while stripping X11/Wayland vars."""

    kept = {k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC")}
    kept.update(extra)
    return kept


class _FakeWin32DesktopApi:
    def __init__(
        self,
        *,
        interactive: bool = True,
        size: tuple[int, int] = (320, 200),
        bgra: bytes | memoryview | None = None,
        allow_input: bool = True,
        fail_mouse_up: bool = False,
        partial_mouse_sent: int | None = None,
        partial_keyboard_sent: int | None = None,
    ) -> None:
        self.interactive = interactive
        self.size = size
        self.bgra = bgra
        self.allow_input = allow_input
        self.fail_mouse_up = fail_mouse_up
        self.partial_mouse_sent = partial_mouse_sent
        self._did_partial_mouse = False
        self.partial_keyboard_sent = partial_keyboard_sent
        self._did_partial_kb = False
        self.screen_size_calls = 0
        self.cursor_calls: list[tuple[int, int]] = []
        self.mouse_calls: list[list[tuple[int, int]]] = []
        self.keyboard_calls: list[list[tuple[int, int, int]]] = []

    def is_interactive_station(self) -> bool:
        return self.interactive

    def screen_size(self) -> tuple[int, int]:
        self.screen_size_calls += 1
        return self.size

    def capture_bgra(self, width: int, height: int) -> memoryview:
        if self.bgra is not None:
            return memoryview(self.bgra).cast("B")
        return memoryview(b"\x80\x40\x20\xff" * (width * height)).cast("B")

    def set_cursor_pos(self, x: int, y: int) -> bool:
        self.cursor_calls.append((x, y))
        return self.allow_input

    def send_mouse(self, events: list[tuple[int, int]]) -> int:
        self.mouse_calls.append(list(events))
        if self.partial_mouse_sent is not None and not self._did_partial_mouse:
            self._did_partial_mouse = True
            return self.partial_mouse_sent
        if self.fail_mouse_up and any(fl == desktop_win32._Win32NativeApi.MOUSEEVENTF_LEFTUP for fl, _ in events):
            return 0
        return len(events) if self.allow_input else 0

    def send_keyboard(self, events: list[tuple[int, int, int]]) -> int:
        self.keyboard_calls.append(list(events))
        if self.partial_keyboard_sent is not None and not self._did_partial_kb:
            self._did_partial_kb = True
            return self.partial_keyboard_sent
        return len(events) if self.allow_input else 0


class _FakeDarwinDesktopApi:
    def __init__(
        self,
        *,
        size: tuple[int, int] = (1440, 900),
        trusted: bool = True,
        screen_recording: bool = True,
        fail_cg_keyboard: str = "",
    ) -> None:
        self.size = size
        self.trusted = trusted
        self.screen_recording = screen_recording
        self.fail_cg_keyboard = fail_cg_keyboard
        self.screen_size_calls = 0
        self.events: list[tuple[str, tuple]] = []

    def screen_size(self) -> tuple[int, int]:
        self.screen_size_calls += 1
        return self.size

    def accessibility_trusted(self) -> bool:
        return self.trusted

    def screen_capture_access(self) -> bool:
        return self.screen_recording

    def post_move(self, x: int, y: int) -> None:
        self.events.append(("move", (x, y)))

    def post_click(self, x: int, y: int, button: str, clicks: int) -> None:
        self.events.append(("click", (x, y, button, clicks)))

    def post_drag(self, x: int, y: int, to_x: int, to_y: int, button: str) -> None:
        self.events.append(("drag", (x, y, to_x, to_y, button)))

    def post_scroll(self, dx: int, dy: int, x: int | None, y: int | None) -> None:
        self.events.append(("scroll", (dx, dy, x, y)))

    def post_key_press(self, key: str, modifiers: list[str]) -> None:
        if self.fail_cg_keyboard == "prealloc":
            raise desktop_darwin._prealloc_error()
        if self.fail_cg_keyboard == "midstream":
            raise ComputerUseError("unavailable", "host_desktop_unavailable", "midstream post failure")
        self.events.append(("key_press", (key, tuple(modifiers))))

    def post_type_text(self, text: str) -> None:
        if self.fail_cg_keyboard == "prealloc":
            raise desktop_darwin._prealloc_error()
        if self.fail_cg_keyboard == "midstream":
            raise ComputerUseError("unavailable", "host_desktop_unavailable", "midstream post failure")
        self.events.append(("type_text", (text,)))


class _FakeDarwinMouseOnlyApi:
    def __init__(self, *, size: tuple[int, int] = (1440, 900), trusted: bool = True, screen_recording: bool = True) -> None:
        self.size, self.trusted, self.screen_recording = size, trusted, screen_recording

    def screen_size(self) -> tuple[int, int]:
        return self.size

    def accessibility_trusted(self) -> bool:
        return self.trusted

    def screen_capture_access(self) -> bool:
        return self.screen_recording


class CrossOsHostDesktopBackendTests(unittest.TestCase):
    def test_win32_and_darwin_key_maps_cover_every_allowlisted_key_and_modifier(self) -> None:
        all_tokens = ALLOWED_KEYS | ALLOWED_MODIFIERS
        self.assertEqual(set(), all_tokens - set(desktop_native.WIN32_VK_MAP))
        self.assertEqual(set(), all_tokens - set(desktop_native.DARWIN_KEYCODES))
        self.assertEqual(ALLOWED_MODIFIERS, set(desktop_native.DARWIN_MODIFIER_FLAGS))

    def test_disabled_native_desktop_short_circuits_without_loading_os_api_and_enabled_caches_api(self) -> None:
        with (
            mock.patch.object(desktop_native, "create_win32_api", side_effect=AssertionError("must not load win32")) as w_fn,
            mock.patch.object(desktop_native, "create_darwin_api", side_effect=AssertionError("must not load darwin")) as d_fn,
        ):
            for plat in ("win32", "darwin"):
                off = HostDesktopBackend(platform=plat, native_desktop=False, trusted_bin_dirs=())
                self.assertFalse(off._display_available())
                caps = off.capabilities()
                self.assertFalse(caps["display_available"])
                self.assertFalse(caps["native_desktop_enabled"])
            self.assertEqual(0, w_fn.call_count)
            self.assertEqual(0, d_fn.call_count)

        fake_api = _FakeWin32DesktopApi(interactive=True, size=(800, 600))
        with mock.patch.object(desktop_native, "create_win32_api", return_value=fake_api) as cached_fn:
            on = HostDesktopBackend(platform="win32", native_desktop=True)
            self.assertTrue(on._display_available())
            self.assertTrue(on.capabilities()["display_available"])
            self.assertEqual((800, 600), on.query_screen_size())
            self.assertEqual(1, cached_fn.call_count)

    def test_win32_backend_headless_refusal_capture_cap_downscale_and_exact_input_events(self) -> None:
        sess0 = HostDesktopBackend(platform="win32", native_desktop=True, native_api=_FakeWin32DesktopApi(interactive=False))
        self.assertFalse(sess0._display_available())
        self.assertFalse(sess0.capabilities()["display_available"])
        for act in ("screenshot", "click", "type_text"):
            with self.assertRaises(ComputerUseError) as err:
                sess0.check_available(act)
            self.assertEqual(("unavailable", "host_desktop_unavailable"), (err.exception.code, err.exception.reason))
            self.assertIn("desktop_unavailable", err.exception.detail)

        zero_dim = HostDesktopBackend(platform="win32", native_desktop=True, native_api=_FakeWin32DesktopApi(size=(0, 0)))
        self.assertFalse(zero_dim._display_available())

        api = _FakeWin32DesktopApi(interactive=True, size=(320, 200))
        backend = HostDesktopBackend(platform="win32", native_desktop=True, native_api=api)
        self.assertTrue(backend._display_available())
        caps = backend.capabilities()
        self.assertEqual(("win32", "win32_gdi_user32", True, True), (
            caps["platform"], caps["desktop_backend"], caps["display_available"], caps["native_desktop_enabled"],
        ))
        self.assertEqual((320, 200), backend.query_screen_size())
        self.assertEqual((320, 200), backend.screen_bounds())

        # Single screen-size read during win32_capture_screenshot_with_size (no double-query skew).
        api.screen_size_calls = 0
        raw_direct, cap_dims = desktop_native.win32_capture_screenshot_with_size(
            max_bytes=MAX_SCREENSHOT_BYTES, max_dim=4096, api=api,
        )
        self.assertEqual(1, api.screen_size_calls)
        self.assertEqual((320, 200), cap_dims)
        self.assertTrue(raw_direct.startswith(b"\x89PNG\r\n\x1a\n"))

        shot = backend.observe("screenshot", {"format": "png"})
        raw_png = base64.b64decode(shot["data_base64"].encode("ascii"), validate=True)
        self.assertTrue(raw_png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual((320, 200), struct.unpack(">II", raw_png[16:24]))
        self.assertEqual((320, 200), (shot["width"], shot["height"]))
        self.assertEqual(hashlib.sha256(raw_png).hexdigest(), shot["sha256"])
        self.assertLessEqual(len(raw_png), MAX_SCREENSHOT_BYTES)

        noisy_bgra = memoryview(os.urandom(64 * 64 * 4))
        with self.assertRaises(ComputerUseError) as too_big:
            desktop_native.encode_bgra_png(noisy_bgra, 64, 64, max_bytes=256)
        self.assertEqual(("scope_refused", "screenshot_too_large"), (too_big.exception.code, too_big.exception.reason))

        full_hd_noise = bytearray(os.urandom(1920 * 1080 * 4))
        hd_api = _FakeWin32DesktopApi(interactive=True, size=(1920, 1080), bgra=full_hd_noise)
        hd_backend = HostDesktopBackend(platform="win32", native_desktop=True, native_api=hd_api)
        hd_shot = hd_backend.observe("screenshot", {"format": "png"})
        hd_raw = base64.b64decode(hd_shot["data_base64"].encode("ascii"), validate=True)
        self.assertLessEqual(len(hd_raw), MAX_SCREENSHOT_BYTES)
        self.assertEqual((1920, 1080), hd_backend.screen_bounds())
        self.assertEqual((1920, 1080), (hd_shot["screen_width"], hd_shot["screen_height"]))
        self.assertLess(hd_shot["width"], 1920)
        self.assertLess(hd_shot["scale_x"], 1.0)

        wapi = desktop_win32._Win32NativeApi
        partial_kb_api = _FakeWin32DesktopApi(interactive=True, partial_keyboard_sent=2)
        partial_kb_backend = HostDesktopBackend(platform="win32", native_desktop=True, native_api=partial_kb_api)
        with self.assertRaises(ComputerUseError) as kb_err:
            partial_kb_backend.execute("key_press", {"key": "a", "modifiers": ["ctrl", "shift"]})
        self.assertEqual(("unavailable", "host_desktop_unavailable"), (kb_err.exception.code, kb_err.exception.reason))
        self.assertEqual(2, len(partial_kb_api.keyboard_calls))
        self.assertEqual(
            [
                (desktop_native.WIN32_VK_MAP["shift"], 0, wapi.KEYEVENTF_KEYUP),
                (desktop_native.WIN32_VK_MAP["ctrl"], 0, wapi.KEYEVENTF_KEYUP),
            ],
            partial_kb_api.keyboard_calls[-1],
        )

        self.assertEqual({"executed": True, "action": "move", "platform": "win32"}, backend.execute("move", {"x": 12, "y": 34}))
        self.assertEqual((12, 34), api.cursor_calls[-1])

        self.assertTrue(backend.execute("click", {"x": 50, "y": 60, "button": "right", "clicks": 2})["executed"])
        self.assertEqual(
            [(wapi.MOUSEEVENTF_RIGHTDOWN, 0), (wapi.MOUSEEVENTF_RIGHTUP, 0)] * 2,
            api.mouse_calls[-1],
        )

        before_mouse = len(api.mouse_calls)
        self.assertTrue(backend.execute("drag", {"x": 10, "y": 20, "to_x": 100, "to_y": 120, "button": "left"})["executed"])
        self.assertEqual([(10, 20), (100, 120)], api.cursor_calls[-2:])
        self.assertEqual(
            [[(wapi.MOUSEEVENTF_LEFTDOWN, 0)], [(wapi.MOUSEEVENTF_MOVE, 0)], [(wapi.MOUSEEVENTF_LEFTUP, 0)]],
            api.mouse_calls[before_mouse:],
        )

        stuck_api = _FakeWin32DesktopApi(fail_mouse_up=True)
        stuck = HostDesktopBackend(platform="win32", native_desktop=True, native_api=stuck_api)
        with self.assertRaises(ComputerUseError) as stuck_err:
            stuck.execute("drag", {"x": 10, "y": 20, "to_x": 30, "to_y": 40, "button": "left"})
        self.assertEqual(("unavailable", "host_desktop_unavailable"), (stuck_err.exception.code, stuck_err.exception.reason))
        self.assertEqual([(wapi.MOUSEEVENTF_LEFTUP, 0)], stuck_api.mouse_calls[-1])

        # Partial mouse SendInput (1 of 2 events sent during click) sends compensating button-up before raising.
        for btn, up_flag in (("left", wapi.MOUSEEVENTF_LEFTUP), ("right", wapi.MOUSEEVENTF_RIGHTUP)):
            pm_api = _FakeWin32DesktopApi(interactive=True, partial_mouse_sent=1)
            pm_backend = HostDesktopBackend(platform="win32", native_desktop=True, native_api=pm_api)
            with self.assertRaises(ComputerUseError) as pm_err:
                pm_backend.execute("click", {"x": 15, "y": 25, "button": btn, "clicks": 1})
            self.assertEqual(("unavailable", "host_desktop_unavailable"), (pm_err.exception.code, pm_err.exception.reason))
            self.assertEqual(2, len(pm_api.mouse_calls))
            self.assertEqual([(up_flag, 0)], pm_api.mouse_calls[-1])

        self.assertTrue(backend.execute("scroll", {"x": 80, "y": 90, "dx": 200, "dy": -300})["executed"])
        self.assertEqual([(wapi.MOUSEEVENTF_WHEEL, 360), (wapi.MOUSEEVENTF_HWHEEL, 240)], api.mouse_calls[-1])

        self.assertTrue(backend.execute("key_press", {"key": "home", "modifiers": ["ctrl", "shift"]})["executed"])
        self.assertEqual(
            [
                (desktop_native.WIN32_VK_MAP["ctrl"], 0, 0),
                (desktop_native.WIN32_VK_MAP["shift"], 0, 0),
                (desktop_native.WIN32_VK_MAP["home"], 0, wapi.KEYEVENTF_EXTENDEDKEY),
                (desktop_native.WIN32_VK_MAP["home"], 0, wapi.KEYEVENTF_EXTENDEDKEY | wapi.KEYEVENTF_KEYUP),
                (desktop_native.WIN32_VK_MAP["shift"], 0, wapi.KEYEVENTF_KEYUP),
                (desktop_native.WIN32_VK_MAP["ctrl"], 0, wapi.KEYEVENTF_KEYUP),
            ],
            api.keyboard_calls[-1],
        )

        self.assertTrue(backend.execute("type_text", {"text": "Hi\t!\n"})["executed"])
        self.assertEqual(
            [
                (0, ord("H"), wapi.KEYEVENTF_UNICODE),
                (0, ord("H"), wapi.KEYEVENTF_UNICODE | wapi.KEYEVENTF_KEYUP),
                (0, ord("i"), wapi.KEYEVENTF_UNICODE),
                (0, ord("i"), wapi.KEYEVENTF_UNICODE | wapi.KEYEVENTF_KEYUP),
                (desktop_native.WIN32_VK_MAP["tab"], 0, 0),
                (desktop_native.WIN32_VK_MAP["tab"], 0, wapi.KEYEVENTF_KEYUP),
                (0, ord("!"), wapi.KEYEVENTF_UNICODE),
                (0, ord("!"), wapi.KEYEVENTF_UNICODE | wapi.KEYEVENTF_KEYUP),
                (desktop_native.WIN32_VK_MAP["enter"], 0, 0),
                (desktop_native.WIN32_VK_MAP["enter"], 0, wapi.KEYEVENTF_KEYUP),
            ],
            api.keyboard_calls[-1],
        )

        uipi = HostDesktopBackend(platform="win32", native_desktop=True, native_api=_FakeWin32DesktopApi(allow_input=False))
        with self.assertRaises(ComputerUseError) as blocked:
            uipi.execute("move", {"x": 1, "y": 2})
        self.assertEqual(("unavailable", "host_desktop_unavailable"), (blocked.exception.code, blocked.exception.reason))

    @unittest.skipUnless(NATIVE_WIN32, "runs real Win32 user32/gdi32 probes on native Windows")
    def test_native_windows_real_detection_screen_size_and_bounded_capture(self) -> None:
        backend = HostDesktopBackend(native_desktop=True)
        caps = backend.capabilities()
        self.assertEqual("win32", caps["platform"])
        self.assertEqual("win32_gdi_user32", caps["desktop_backend"])
        self.assertTrue(caps["native_desktop_enabled"])
        self.assertIsInstance(caps["display_available"], bool)
        if caps["display_available"]:
            w, h = backend.query_screen_size()
            self.assertGreater(w, 0)
            self.assertGreater(h, 0)
            self.assertEqual((w, h), backend.screen_bounds())
            shot = backend.observe("screenshot", {"format": "png"})
            raw = base64.b64decode(shot["data_base64"].encode("ascii"), validate=True)
            self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertLessEqual(len(raw), MAX_SCREENSHOT_BYTES)
            self.assertEqual((w, h), (shot["screen_width"], shot["screen_height"]))
            self.assertEqual((w, h), backend.screen_bounds())

    def test_darwin_backend_capture_retina_scroll2_atomic_events_and_zero_injection(self) -> None:
        tmp_bins = tempfile.mkdtemp(prefix="gv8c-mac-bins-")
        self.addCleanup(shutil.rmtree, tmp_bins, True)
        for name in ("screencapture", "osascript"):
            p = os.path.join(tmp_bins, name)
            with open(p, "wb") as fh:
                fh.write(b"#!/bin/sh\nexit 0\n")
            if os.name != "nt":
                os.chmod(p, 0o755)

        headless = HostDesktopBackend(
            platform="darwin", native_desktop=True, trusted_bin_dirs=(tmp_bins,),
            native_api=_FakeDarwinDesktopApi(size=(0, 0)),
        )
        self.assertFalse(headless._display_available())
        no_bin = HostDesktopBackend(
            platform="darwin", native_desktop=True, trusted_bin_dirs=(),
            native_api=_FakeDarwinDesktopApi(size=(1440, 900)),
        )
        self.assertFalse(no_bin._display_available())

        mac_api = _FakeDarwinDesktopApi(size=(1440, 900), trusted=True)
        mac = HostDesktopBackend(
            platform="darwin", native_desktop=True, trusted_bin_dirs=(tmp_bins,), native_api=mac_api,
        )
        self.assertTrue(mac._display_available())
        self.assertEqual((1440, 900), mac.query_screen_size())

        seen_tmp_dirs: list[str] = []
        valid_png = _encode_grayscale_png(1440, 900, 100, 100)

        def _fake_screencapture(argv: list[str], *, max_bytes: int | None = None) -> bytes:
            self.assertEqual(["-x", "-t", "png"], argv[1:4])
            seen_tmp_dirs.append(os.path.dirname(argv[4]))
            with open(argv[4], "wb") as fh:
                fh.write(valid_png)
            return b""

        with mock.patch.object(mac, "_run_pinned", side_effect=_fake_screencapture):
            shot = mac.observe("screenshot", {"format": "png"})
        self.assertEqual((1440, 900), (shot["width"], shot["height"]))
        self.assertFalse(os.path.exists(seen_tmp_dirs[-1]))

        def _oversized_screencapture(argv: list[str], *, max_bytes: int | None = None) -> bytes:
            seen_tmp_dirs.append(os.path.dirname(argv[4]))
            with open(argv[4], "wb") as fh:
                fh.write(b"\x89PNG\r\n\x1a\n" + (b"X" * (MAX_SCREENSHOT_BYTES + 128)))
            return b""

        with mock.patch.object(mac, "_run_pinned", side_effect=_oversized_screencapture), self.assertRaises(
            ComputerUseError
        ) as big:
            mac.observe("screenshot", {"format": "png"})
        self.assertEqual(("scope_refused", "screenshot_too_large"), (big.exception.code, big.exception.reason))
        self.assertFalse(os.path.exists(seen_tmp_dirs[-1]))

        # CGPreflightScreenCaptureAccess fails closed BEFORE screencapture runs.
        no_sr = HostDesktopBackend(
            platform="darwin", native_desktop=True, trusted_bin_dirs=(tmp_bins,),
            native_api=_FakeDarwinDesktopApi(size=(1440, 900), trusted=True, screen_recording=False),
        )
        self.assertFalse(no_sr.capabilities()["tools_detected"]["darwin_screen_recording"])
        with mock.patch.object(
            no_sr, "_run_pinned", side_effect=AssertionError("must not run screencapture without permission")
        ), self.assertRaises(ComputerUseError) as denied_preflight:
            no_sr.observe("screenshot", {"format": "png"})
        self.assertEqual(("unavailable", "host_desktop_unavailable"), (denied_preflight.exception.code, denied_preflight.exception.reason))
        self.assertIn("Screen Recording", denied_preflight.exception.detail)

        # Retina 2880x1800 -> 1440x900 via pinned sips preserves 1:1 point alignment.
        sips_path = os.path.join(tmp_bins, "sips")
        with open(sips_path, "wb") as fh:
            fh.write(b"#!/bin/sh\nexit 0\n")
        if os.name != "nt":
            os.chmod(sips_path, 0o755)
        retina_png = _encode_grayscale_png(2880, 1800, 100, 100)
        resampled_png = _encode_grayscale_png(1440, 900, 100, 100)
        sips_calls: list[list[str]] = []

        def _fake_retina_capture_and_sips(argv: list[str], *, max_bytes: int | None = None) -> bytes:
            exe = os.path.basename(argv[0])
            if exe == "screencapture":
                seen_tmp_dirs.append(os.path.dirname(argv[4]))
                with open(argv[4], "wb") as out_f:
                    out_f.write(retina_png)
                return b""
            self.assertEqual("sips", exe)
            sips_calls.append(list(argv))
            with open(argv[argv.index("--out") + 1], "wb") as out_f:
                out_f.write(resampled_png)
            return b""

        with mock.patch.object(mac, "_run_pinned", side_effect=_fake_retina_capture_and_sips):
            ret_shot = mac.observe("screenshot", {"format": "png"})
        self.assertEqual([["-z", "900", "1440"]], [c[1:4] for c in sips_calls])
        self.assertEqual((1440, 900, 1440, 900, 1.0, 1.0), (
            ret_shot["width"], ret_shot["height"], ret_shot["screen_width"], ret_shot["screen_height"],
            ret_shot["scale_x"], ret_shot["scale_y"],
        ))
        self.assertEqual((1440, 900), mac.screen_bounds())
        self.assertFalse(os.path.exists(seen_tmp_dirs[-1]))
        os.unlink(sips_path)

        # Accessibility permission gating & CoreGraphics input.
        untrusted = HostDesktopBackend(
            platform="darwin", native_desktop=True, trusted_bin_dirs=(tmp_bins,),
            native_api=_FakeDarwinDesktopApi(size=(1440, 900), trusted=False),
        )
        untrusted.check_available("screenshot")
        with self.assertRaises(ComputerUseError) as denied_ax:
            untrusted.check_available("click")
        self.assertIn("Accessibility", denied_ax.exception.detail)

        for act, args in (
            ("move", {"x": 10, "y": 20}),
            ("click", {"x": 30, "y": 40, "button": "left", "clicks": 1}),
            ("drag", {"x": 10, "y": 20, "to_x": 50, "to_y": 60, "button": "left"}),
            ("scroll", {"x": 30, "y": 40, "dx": 100, "dy": -200}),
            ("key_press", {"key": "c", "modifiers": ["cmd"]}),
            ("type_text", {"text": "hello mac"}),
        ):
            self.assertEqual({"executed": True, "action": act, "platform": "darwin"}, mac.execute(act, args))
        self.assertEqual(["move", "click", "drag", "scroll", "key_press", "type_text"], [item[0] for item in mac_api.events])

        # osascript fallback runs ONLY on absent poster or pre-alloc failure (never on midstream failure -> no double-typing).
        evil = '"; do shell script "id"; $(whoami) `uname`'
        for fallback_api in (
            _FakeDarwinMouseOnlyApi(size=(1440, 900), trusted=True),
            _FakeDarwinDesktopApi(size=(1440, 900), trusted=True, fail_cg_keyboard="prealloc"),
        ):
            captured_argvs: list[list[str]] = []
            mac_osa = HostDesktopBackend(
                platform="darwin", native_desktop=True, trusted_bin_dirs=(tmp_bins,), native_api=fallback_api,
            )
            with mock.patch.object(
                mac_osa, "_run_pinned", side_effect=lambda argv, _out=captured_argvs, **kw: _out.append(argv) or b""
            ):
                self.assertEqual({"executed": True, "action": "type_text", "platform": "darwin"}, mac_osa.execute("type_text", {"text": evil}))
                self.assertEqual(
                    {"executed": True, "action": "key_press", "platform": "darwin"},
                    mac_osa.execute("key_press", {"key": "c", "modifiers": ["cmd", "shift"]}),
                )
            sep_idx = captured_argvs[0].index("--")
            self.assertEqual(evil, captured_argvs[0][sep_idx + 1])
            for script_tok in captured_argvs[0][:sep_idx]:
                self.assertNotIn("do shell script", script_tok)
                self.assertNotIn("whoami", script_tok)
            self.assertIn("key code 8 using {command down, shift down}", captured_argvs[1][-1])

        midstream = HostDesktopBackend(
            platform="darwin", native_desktop=True, trusted_bin_dirs=(tmp_bins,),
            native_api=_FakeDarwinDesktopApi(size=(1440, 900), trusted=True, fail_cg_keyboard="midstream"),
        )
        with mock.patch.object(
            midstream, "_run_pinned", side_effect=AssertionError("must not fall back to osascript after midstream failure")
        ), self.assertRaises(ComputerUseError):
            midstream.execute("type_text", {"text": "once"})

        # Low-level _DarwinNativeApi checks: ScrollWheelEvent2 (non-variadic arm64), key_press modifiers + alloc fail, type_text alloc fail.
        posted: list[tuple] = []
        released: list[int] = []
        created_seq = iter([101, 102, 103, 104, 105, 106, 201, 202, 203, None, 301, 302, None, 304, 305, 306])
        fake_cg = mock.Mock()
        fake_cg.CGEventCreateScrollWheelEvent2.return_value = 99
        fake_cg.CGEventCreateKeyboardEvent.side_effect = lambda _src, kc, down: next(created_seq)
        fake_cg.CGEventPost.side_effect = lambda tap, evt: posted.append((tap, evt))
        fake_cf = mock.Mock()
        fake_cf.CFRelease.side_effect = lambda evt: released.append(evt)
        raw_darwin = object.__new__(desktop_darwin._DarwinNativeApi)
        raw_darwin._cg, raw_darwin._cf = fake_cg, fake_cf
        import ctypes as _ct  # test-only check of uint16 array creation

        raw_darwin._ctypes = _ct
        raw_darwin.post_scroll(200, -300, None, None)
        fake_cg.CGEventCreateScrollWheelEvent2.assert_called_once_with(
            None, desktop_darwin._DarwinNativeApi.kCGScrollEventUnitLine, 2, 3, -2, 0,
        )
        self.assertEqual([(0, 99)], posted)
        self.assertEqual([99], released)

        posted.clear()
        released.clear()
        raw_darwin.post_key_press("c", ["cmd", "shift"])
        self.assertEqual([101, 102, 103, 104, 105, 106], [e for _, e in posted])
        self.assertEqual([101, 102, 103, 104, 105, 106], released)

        posted.clear()
        released.clear()
        with self.assertRaises(ComputerUseError) as pre_err:
            raw_darwin.post_type_text("ab")
        self.assertTrue(getattr(pre_err.exception, "_no_event_posted", False))
        self.assertEqual([], posted, "upfront pre-alloc failure must post ZERO events")
        self.assertEqual([201, 202, 203], released, "every pre-allocated handle must be CFReleased")

        posted.clear()
        released.clear()
        with self.assertRaises(ComputerUseError) as kp_err:
            raw_darwin.post_key_press("c", ["cmd", "shift"])
        self.assertTrue(getattr(kp_err.exception, "_no_event_posted", False))
        self.assertEqual([], posted, "key_press pre-alloc failure must post ZERO events")
        self.assertEqual([301, 302, 304, 305, 306], released)

    def test_linux_backend_intact_bounds_sync_and_approval_observe_enforcement(self) -> None:
        with mock.patch.dict(os.environ, _clean_display_env(), clear=True):
            lin = HostDesktopBackend(platform="linux", trusted_bin_dirs=())
            self.assertFalse(lin._display_available())
        with mock.patch.dict(os.environ, _clean_display_env(DISPLAY=":99"), clear=True):
            lin2 = HostDesktopBackend(platform="linux", trusted_bin_dirs=())
            self.assertTrue(lin2._display_available())
            self.assertEqual("linux_x11_wayland", lin2.capabilities()["desktop_backend"])

        tmp = tempfile.mkdtemp(prefix="gv8c-prod-cu-")
        self.addCleanup(shutil.rmtree, tmp, True)
        health = CoreHealth()
        gate = ApprovalGate(
            draw=lambda _aid, _dig, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
            clock=lambda: 5000,
        )
        bpath = os.path.join(tmp, "breaker.sqlite3")
        create_breaker_store(bpath)
        breaker = ConnectionBreaker(bpath)
        self.addCleanup(breaker.close)
        breaker.bind_run("run-gv8c-1", COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, "host", "desktop-1")

        bridge = ComputerUseBridge(health=health, gate=gate, breaker=breaker)
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(desktop_native, "create_win32_api", return_value=_FakeWin32DesktopApi(size=(2560, 1440))),
        ):
            bridge.apply_production_config(parse_computer_use_config({"enabled": True, "allow_observe": False}))
            self.assertEqual((2560, 1440), bridge._driver.backend.screen_bounds())
            norm_wide = bridge._driver.normalize("click", {"x": 2200, "y": 1200})
            self.assertEqual((2200, 1200), (norm_wide["x"], norm_wide["y"]))
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(desktop_native, "create_win32_api", return_value=_FakeWin32DesktopApi(size=(1366, 768))),
        ):
            bridge.apply_production_config(parse_computer_use_config({"enabled": True, "allow_observe": False}))
            self.assertEqual((1366, 768), bridge._driver.backend.screen_bounds())
            with self.assertRaises(ComputerUseError) as oob:
                bridge._driver.normalize("click", {"x": 1500, "y": 100})
            self.assertEqual("request_invalid", oob.exception.code)
            cfg_explicit = parse_computer_use_config({"enabled": True, "width": 1600, "height": 900})
            self.assertTrue(cfg_explicit.explicit_bounds)
            self.assertNotEqual(cfg_explicit, parse_computer_use_config({"enabled": True}))
            bridge.apply_production_config(cfg_explicit)
            self.assertEqual((1600, 900), bridge._driver.backend.screen_bounds())

        bridge.apply_production_config(ComputerUseConfig(enabled=True, allow_observe=False))
        self.assertIsInstance(bridge._driver.backend, HostDesktopBackend)
        self.assertTrue(bridge._driver.backend.capabilities()["native_desktop_enabled"])
        self.assertEqual("observe_disabled", bridge.call({"action": "screenshot"})["reason"])
        self.assertEqual("approval_required", bridge.call({"action": "move", "arguments": {"x": 5, "y": 6}})["reason"])

        win_api = _FakeWin32DesktopApi(interactive=True, size=(640, 480))
        win_backend = HostDesktopBackend(platform="win32", native_desktop=True, native_api=win_api)
        bridge.configure(backend=win_backend, allow_observe=True)
        shot = bridge.call({"action": "screenshot"})
        self.assertEqual(("ok", 640, 480), (shot["code"], shot["result"]["width"], shot["result"]["height"]))

        norm = bridge._driver.normalize("click", {"x": 100, "y": 120})
        eff = build_computer_use_effect(action="click", arguments=norm, run_id="run-gv8c-1")
        aid, digest = gate.request(eff)
        gate.decide(aid, digest, "op-secret", True)
        ok = bridge.call({"action": "click", "arguments": {"x": 100, "y": 120}, "approval_id": aid, "effect": eff})
        self.assertEqual(("ok", "win32"), (ok["code"], ok["result"]["platform"]))
        self.assertEqual((100, 120), win_api.cursor_calls[-1])

    def test_lazy_import_hygiene_for_all_gv8c_modules(self) -> None:
        script = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "before = set(sys.modules)\n"
            "__import__(sys.argv[2])\n"
            "print(' '.join(sorted(set(sys.modules) - before)))\n"
        )
        for mod, forbid_subprocess in (
            ("recursion_core.hostos.hooks", True),
            ("recursion_core.hostos._desktop_native", True),
            ("recursion_core.hostos._desktop_win32", True),
            ("recursion_core.hostos._desktop_darwin", True),
            ("recursion_core.control_transport._unix_server_lifecycle", True),
            # daemon/__init__.py imports subprocess for SystemdUserManager; _compose_lifecycle loads no ctypes/win32 API.
            ("recursion_core.daemon._compose_lifecycle", False),
        ):
            with self.subTest(module=mod):
                proc = subprocess.run(
                    [sys.executable, "-I", "-S", "-B", "-c", script, CORE_ROOT, mod],
                    capture_output=True, text=True, timeout=60, check=False,
                )
                self.assertEqual(0, proc.returncode, proc.stderr)
                added = set(proc.stdout.split())
                self.assertIn(mod, added)
                if forbid_subprocess:
                    self.assertNotIn("subprocess", added)
                self.assertNotIn("ctypes", added)
                self.assertNotIn("recursion_core.win32._api", added)

    def test_win32_capture_bgra_deselects_bitmap_before_getdibits_and_cleans_up(self) -> None:
        import contextlib
        import ctypes as real_ctypes

        from recursion_core.hostos._desktop_win32 import _Win32NativeApi

        class _FakeHeader(real_ctypes.Structure):
            _fields_ = [
                ("biSize", real_ctypes.c_uint32), ("biWidth", real_ctypes.c_int32),
                ("biHeight", real_ctypes.c_int32), ("biPlanes", real_ctypes.c_uint16),
                ("biBitCount", real_ctypes.c_uint16), ("biCompression", real_ctypes.c_uint32),
            ]

        class _FakeBMI(real_ctypes.Structure):
            _fields_ = [("bmiHeader", _FakeHeader)]

        def _make_api(*, bitblt_ok: int = 1, restore_ok: int = 1, getdibits_lines: int | None = None):
            calls: list[tuple] = []
            selected = [0x9001]

            class _FakeU32:
                def GetDC(self, hwnd): calls.append(("GetDC", hwnd)); return 0x1001
                def ReleaseDC(self, hwnd, hdc): calls.append(("ReleaseDC", hwnd, hdc)); return 1

            class _FakeG32:
                def CreateCompatibleDC(self, hdc): calls.append(("CreateCompatibleDC", hdc)); return 0x2001
                def CreateCompatibleBitmap(self, hdc, w, h): calls.append(("CreateCompatibleBitmap", hdc, w, h)); return 0x3001
                def DeleteObject(self, obj): calls.append(("DeleteObject", obj)); return 1
                def DeleteDC(self, hdc): calls.append(("DeleteDC", hdc)); return 1
                def BitBlt(self, dst, dx, dy, w, h, src, sx, sy, rop):
                    calls.append(("BitBlt", dst, src, w, h, rop))
                    return bitblt_ok
                def SelectObject(self, hdc, obj):
                    calls.append(("SelectObject", hdc, obj))
                    prev = selected[0]
                    if obj == 0x9001 and not restore_ok:
                        return 0
                    selected[0] = obj
                    return prev
                def GetDIBits(self, hdc, hbm, start, lines, buf, bmi, usage):
                    calls.append(("GetDIBits", hdc, hbm, selected[0]))
                    if getdibits_lines is not None:
                        return getdibits_lines
                    buf.raw = b"\x11\x22\x33\xff" * (2 * lines)
                    return lines

            api = object.__new__(_Win32NativeApi)
            api._u32, api._g32, api._ctypes = _FakeU32(), _FakeG32(), real_ctypes
            api._BITMAPINFO, api._BITMAPINFOHEADER = _FakeBMI, _FakeHeader
            api._dpi_aware = contextlib.nullcontext
            return api, calls

        cleanup = [("DeleteObject", 0x3001), ("DeleteDC", 0x2001), ("ReleaseDC", None, 0x1001)]
        # 1. Happy path: restore old_obj after BitBlt and strictly before GetDIBits, called once.
        api, calls = _make_api()
        self.assertEqual(b"\x11\x22\x33\xff" * 4, bytes(api.capture_bgra(2, 2)))
        restore_idx = [i for i, c in enumerate(calls) if c == ("SelectObject", 0x2001, 0x9001)]
        dibits_idx = next(i for i, c in enumerate(calls) if c[0] == "GetDIBits")
        self.assertEqual(1, len(restore_idx), calls)
        self.assertGreater(restore_idx[0], next(i for i, c in enumerate(calls) if c[0] == "BitBlt"))
        self.assertLess(restore_idx[0], dibits_idx)
        self.assertEqual(0x9001, calls[dibits_idx][3])
        self.assertEqual(cleanup, calls[-3:])

        # 2. Failure paths: BitBlt, GetDIBits, and SelectObject restore all clean up without double-select.
        for label, kw, expect_dibits in (
            ("bitblt", {"bitblt_ok": 0}, False),
            ("getdibits", {"getdibits_lines": 0}, True),
            ("restore", {"restore_ok": 0}, False),
        ):
            with self.subTest(case=label):
                f_api, f_calls = _make_api(**kw)
                with self.assertRaises(ComputerUseError) as err:
                    f_api.capture_bgra(2, 2)
                self.assertEqual("host_desktop_unavailable", err.exception.reason)
                self.assertEqual(expect_dibits, any(c[0] == "GetDIBits" for c in f_calls))
                self.assertEqual(1, f_calls.count(("SelectObject", 0x2001, 0x9001)))
                self.assertLess(f_calls.index(("SelectObject", 0x2001, 0x9001)), f_calls.index(("DeleteObject", 0x3001)))
                self.assertEqual(cleanup, f_calls[-3:])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
