"""Native Windows (Win32 ctypes) desktop capture and guarded input helpers.

Importing this module performs no I/O, imports neither ``ctypes`` nor ``subprocess``,
and loads no Windows DLL. ``user32`` and ``gdi32`` are loaded lazily inside
``_Win32NativeApi`` only on native Windows CPython.

Scope note:
* Capture and input coordinates target the primary monitor ``[0, SM_CXSCREEN) x [0, SM_CYSCREEN)``
  under Per-Monitor DPI Awareness v2 (``SetThreadDpiAwarenessContext(-4)``); secondary monitors
  and negative virtual-screen coordinates are outside this primary-display backend.
* ``BitBlt`` uses ``SRCCOPY | CAPTUREBLT`` so layered/translucent windows are included in captures.
"""

from __future__ import annotations

import contextlib
import struct
import zlib
from collections.abc import Mapping
from typing import Any

from recursion_core.hostos.persistence import is_native_win32

__all__ = [
    "WIN32_EXTENDED_KEYS",
    "WIN32_VK_MAP",
    "create_win32_api",
    "encode_bgra_png",
    "is_native_win32",
    "win32_capture_screenshot_png",
    "win32_capture_screenshot_with_size",
    "win32_display_available",
    "win32_execute_input",
    "win32_screen_size",
]

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_MAX_CAPTURE_PIXELS = 33_554_432  # 32 MP cap (~128 MiB raw BGRA) before encoding
_PNG_CHUNK_OVERHEAD = 8 + (12 + 13) + 12 + 12  # sig + IHDR + IDAT wrapper + IEND
_WIN32_DOWNSCALE_STEPS: tuple[int, ...] = (2, 3, 4, 6, 8, 9, 10, 12, 14, 16, 20, 24, 32, 48, 64)
_MIN_DOWNSCALE_LONG_EDGE = 240

WIN32_VK_MAP: dict[str, int] = {
    **{chr(c): 0x41 + (c - ord("a")) for c in range(ord("a"), ord("z") + 1)},
    **{chr(c): 0x30 + (c - ord("0")) for c in range(ord("0"), ord("9") + 1)},
    **{f"f{n}": 0x6F + n for n in range(1, 13)},
    "enter": 0x0D,
    "return": 0x0D,
    "tab": 0x09,
    "escape": 0x1B,
    "esc": 0x1B,
    "space": 0x20,
    "backspace": 0x08,
    "delete": 0x2E,
    "insert": 0x2D,
    "home": 0x24,
    "end": 0x23,
    "page_up": 0x21,
    "page_down": 0x22,
    "up": 0x26,
    "down": 0x28,
    "left": 0x25,
    "right": 0x27,
    "caps_lock": 0x14,
    "print_screen": 0x2C,
    "pause": 0x13,
    "shift": 0x10,
    "ctrl": 0x11,
    "alt": 0x12,
    "meta": 0x5B,
    "cmd": 0x5B,
}

WIN32_EXTENDED_KEYS: frozenset[str] = frozenset({
    "delete", "insert", "home", "end", "page_up", "page_down",
    "up", "down", "left", "right", "print_screen", "meta", "cmd",
})


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    body = tag + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def _encode_bgra_png_strided(
    bgra: bytes | bytearray | memoryview,
    src_width: int,
    src_height: int,
    *,
    step: int = 1,
    snapshot: bool = False,
    max_bytes: int,
) -> bytes:
    """Encode top-down 32-bit BGRA pixels (optionally decimated by ``step``) into a bounded RGB PNG."""

    from recursion_core.hostos.computer_use import MAX_SCREEN_DIM, ComputerUseError

    if (
        type(src_width) is not int
        or type(src_height) is not int
        or type(step) is not int
        or step < 1
        or not (1 <= src_width <= MAX_SCREEN_DIM and 1 <= src_height <= MAX_SCREEN_DIM)
    ):
        raise ComputerUseError("engine_error", "invalid_screenshot_png", "invalid screenshot dimensions")
    try:
        mv = memoryview(bgra).cast("B")
    except (TypeError, ValueError):
        raise ComputerUseError("engine_error", "invalid_screenshot_png", "invalid BGRA pixel buffer") from None
    with mv:
        if len(mv) != src_width * src_height * 4:
            raise ComputerUseError("engine_error", "invalid_screenshot_png", "BGRA buffer size mismatch")
        if type(max_bytes) is not int:
            raise ComputerUseError("engine_error", "invalid_screenshot_png", "invalid screenshot byte limit")
        cap = max(0, max_bytes)
        if cap < _PNG_CHUNK_OVERHEAD:
            raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {cap} bytes")
        # Public callers retain their buffer across compression, which can
        # release the GIL. Native capture owns its pixels and needs no copy.
        if snapshot and type(mv.obj) is not bytes:
            with memoryview(bytes(mv)) as frozen:
                return _encode_rows(frozen, src_width, src_height, step, cap)
        return _encode_rows(mv, src_width, src_height, step, cap)


def _encode_rows(mv: memoryview, src_width: int, src_height: int, step: int, cap: int) -> bytes:
    from recursion_core.hostos.computer_use import ComputerUseError

    out_w = (src_width + step - 1) // step
    out_h = (src_height + step - 1) // step
    src_row_bytes = src_width * 4
    px_stride = step * 4
    row_rgb = out_w * 3
    row_stride = 1 + row_rgb
    comp = zlib.compressobj(level=6)
    idat_parts: list[bytes] = []
    idat_len = 0
    batch_rows = 32
    oy = 0
    while oy < out_h:
        take = min(batch_rows, out_h - oy)
        band = bytearray(take * row_stride)
        for i in range(take):
            sy = (oy + i) * step
            dst_start = i * row_stride + 1
            dst_end = dst_start + row_rgb
            with mv[sy * src_row_bytes : (sy + 1) * src_row_bytes] as src:
                band[dst_start:dst_end:3] = src[2::px_stride]
                band[dst_start + 1 : dst_end : 3] = src[1::px_stride]
                band[dst_start + 2 : dst_end : 3] = src[0::px_stride]
        chunk = comp.compress(band)
        if chunk:
            idat_parts.append(chunk)
            idat_len += len(chunk)
            if _PNG_CHUNK_OVERHEAD + idat_len > cap:
                raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {cap} bytes")
        oy += take
    tail = comp.flush()
    if tail:
        idat_parts.append(tail)
        idat_len += len(tail)
    if _PNG_CHUNK_OVERHEAD + idat_len > cap:
        raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {cap} bytes")
    ihdr = struct.pack(">IIBBBBB", out_w, out_h, 8, 2, 0, 0, 0)
    png = _PNG_SIG + _png_chunk(b"IHDR", ihdr) + _png_chunk(b"IDAT", b"".join(idat_parts)) + _png_chunk(b"IEND", b"")
    if len(png) > cap:
        raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {cap} bytes")
    return png


def encode_bgra_png(bgra: bytes | bytearray | memoryview, width: int, height: int, *, max_bytes: int) -> bytes:
    """Encode top-down 32-bit BGRA pixels into a bounded 8-bit RGB PNG using stdlib zlib."""

    return _encode_bgra_png_strided(bgra, width, height, snapshot=True, max_bytes=max_bytes)


class _Win32NativeApi:
    """Real Windows user32/gdi32 desktop API via ctypes (loaded only on native Windows)."""

    UOI_FLAGS = 1
    WSF_VISIBLE = 0x0001
    SM_CXSCREEN = 0
    SM_CYSCREEN = 1
    SRCCOPY = 0x00CC0020
    CAPTUREBLT = 0x40000000
    BI_RGB = 0
    DIB_RGB_COLORS = 0

    INPUT_MOUSE = 0
    INPUT_KEYBOARD = 1
    MOUSEEVENTF_MOVE = 0x0001
    MOUSEEVENTF_LEFTDOWN = 0x0002
    MOUSEEVENTF_LEFTUP = 0x0004
    MOUSEEVENTF_RIGHTDOWN = 0x0008
    MOUSEEVENTF_RIGHTUP = 0x0010
    MOUSEEVENTF_MIDDLEDOWN = 0x0020
    MOUSEEVENTF_MIDDLEUP = 0x0040
    MOUSEEVENTF_WHEEL = 0x0800
    MOUSEEVENTF_HWHEEL = 0x1000
    KEYEVENTF_EXTENDEDKEY = 0x0001
    KEYEVENTF_KEYUP = 0x0002
    KEYEVENTF_UNICODE = 0x0004
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self._ctypes = ctypes
        self._wintypes = wintypes
        ulong_ptr = ctypes.c_uint64 if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_uint32

        class _USEROBJECTFLAGS(ctypes.Structure):
            _fields_ = [("fInherit", wintypes.BOOL), ("fReserved", wintypes.BOOL), ("dwFlags", wintypes.DWORD)]

        class _BITMAPINFOHEADER(ctypes.Structure):
            _fields_ = [
                ("biSize", wintypes.DWORD),
                ("biWidth", wintypes.LONG),
                ("biHeight", wintypes.LONG),
                ("biPlanes", wintypes.WORD),
                ("biBitCount", wintypes.WORD),
                ("biCompression", wintypes.DWORD),
                ("biSizeImage", wintypes.DWORD),
                ("biXPelsPerMeter", wintypes.LONG),
                ("biYPelsPerMeter", wintypes.LONG),
                ("biClrUsed", wintypes.DWORD),
                ("biClrImportant", wintypes.DWORD),
            ]

        class _BITMAPINFO(ctypes.Structure):
            _fields_ = [("bmiHeader", _BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 3)]

        class _MOUSEINPUT(ctypes.Structure):
            _fields_ = [
                ("dx", wintypes.LONG),
                ("dy", wintypes.LONG),
                ("mouseData", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ulong_ptr),
            ]

        class _KEYBDINPUT(ctypes.Structure):
            _fields_ = [
                ("wVk", wintypes.WORD),
                ("wScan", wintypes.WORD),
                ("dwFlags", wintypes.DWORD),
                ("time", wintypes.DWORD),
                ("dwExtraInfo", ulong_ptr),
            ]

        class _HARDWAREINPUT(ctypes.Structure):
            _fields_ = [("uMsg", wintypes.DWORD), ("wParamL", wintypes.WORD), ("wParamH", wintypes.WORD)]

        class _INPUTUNION(ctypes.Union):
            _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT), ("hi", _HARDWAREINPUT)]

        class _INPUT(ctypes.Structure):
            _fields_ = [("type", wintypes.DWORD), ("u", _INPUTUNION)]

        self._USEROBJECTFLAGS = _USEROBJECTFLAGS
        self._BITMAPINFOHEADER = _BITMAPINFOHEADER
        self._BITMAPINFO = _BITMAPINFO
        self._INPUT = _INPUT

        u32 = ctypes.WinDLL("user32", use_last_error=True)
        g32 = ctypes.WinDLL("gdi32", use_last_error=True)
        u32.GetProcessWindowStation.argtypes = []
        u32.GetProcessWindowStation.restype = wintypes.HANDLE
        u32.GetUserObjectInformationW.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ]
        u32.GetUserObjectInformationW.restype = wintypes.BOOL
        u32.GetSystemMetrics.argtypes = [ctypes.c_int]
        u32.GetSystemMetrics.restype = ctypes.c_int
        u32.GetDC.argtypes = [wintypes.HWND]
        u32.GetDC.restype = wintypes.HDC
        u32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
        u32.ReleaseDC.restype = ctypes.c_int
        u32.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
        u32.SetCursorPos.restype = wintypes.BOOL
        u32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(_INPUT), ctypes.c_int]
        u32.SendInput.restype = wintypes.UINT
        self._set_dpi_ctx = getattr(u32, "SetThreadDpiAwarenessContext", None)
        if self._set_dpi_ctx is not None:
            self._set_dpi_ctx.argtypes = [ctypes.c_void_p]
            self._set_dpi_ctx.restype = ctypes.c_void_p

        g32.CreateCompatibleDC.argtypes = [wintypes.HDC]
        g32.CreateCompatibleDC.restype = wintypes.HDC
        g32.DeleteDC.argtypes = [wintypes.HDC]
        g32.DeleteDC.restype = wintypes.BOOL
        g32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
        g32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
        g32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
        g32.SelectObject.restype = wintypes.HGDIOBJ
        g32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
        g32.DeleteObject.restype = wintypes.BOOL
        g32.BitBlt.argtypes = [
            wintypes.HDC, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wintypes.HDC, ctypes.c_int, ctypes.c_int, wintypes.DWORD,
        ]
        g32.BitBlt.restype = wintypes.BOOL
        g32.GetDIBits.argtypes = [
            wintypes.HDC, wintypes.HBITMAP, wintypes.UINT, wintypes.UINT,
            ctypes.c_void_p, ctypes.POINTER(_BITMAPINFO), wintypes.UINT,
        ]
        g32.GetDIBits.restype = ctypes.c_int

        self._u32 = u32
        self._g32 = g32

    @contextlib.contextmanager
    def _dpi_aware(self):
        fn = self._set_dpi_ctx
        if fn is None:
            yield
            return
        from recursion_core.hostos.computer_use import ComputerUseError

        prev = fn(self._ctypes.c_void_p(self.DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
        if not prev:
            raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: SetThreadDpiAwarenessContext failed")
        exc_active = False
        try:
            yield
        except BaseException:
            exc_active = True
            raise
        finally:
            restored = fn(self._ctypes.c_void_p(prev))
            if not restored and not exc_active:
                raise ComputerUseError(
                    "unavailable", "host_desktop_unavailable", "desktop_unavailable: SetThreadDpiAwarenessContext restore failed",
                )

    def is_interactive_station(self) -> bool:
        hws = self._u32.GetProcessWindowStation()
        if not hws:
            return False
        flags = self._USEROBJECTFLAGS()
        needed = self._wintypes.DWORD(0)
        ok = self._u32.GetUserObjectInformationW(
            hws, self.UOI_FLAGS, self._ctypes.byref(flags), self._ctypes.sizeof(flags), self._ctypes.byref(needed),
        )
        return bool(ok and (flags.dwFlags & self.WSF_VISIBLE))

    def screen_size(self) -> tuple[int, int]:
        with self._dpi_aware():
            return int(self._u32.GetSystemMetrics(self.SM_CXSCREEN)), int(self._u32.GetSystemMetrics(self.SM_CYSCREEN))

    def capture_bgra(self, width: int, height: int) -> memoryview:
        from recursion_core.hostos.computer_use import MAX_SCREEN_DIM, ComputerUseError

        if (
            type(width) is not int
            or type(height) is not int
            or not (1 <= width <= MAX_SCREEN_DIM and 1 <= height <= MAX_SCREEN_DIM)
            or width * height > _MAX_CAPTURE_PIXELS
        ):
            raise ComputerUseError("engine_error", "invalid_screenshot_png", "invalid capture dimensions")
        with self._dpi_aware():
            hdc_screen = None
            hdc_mem = None
            hbm = None
            old_obj = None
            restore_attempted = False
            try:
                hdc_screen = self._u32.GetDC(None)
                if not hdc_screen:
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: GetDC failed")
                hdc_mem = self._g32.CreateCompatibleDC(hdc_screen)
                if not hdc_mem:
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: CreateCompatibleDC failed")
                hbm = self._g32.CreateCompatibleBitmap(hdc_screen, width, height)
                if not hbm:
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: CreateCompatibleBitmap failed")
                old_obj = self._g32.SelectObject(hdc_mem, hbm)
                if not old_obj:
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: SelectObject failed")
                if not self._g32.BitBlt(hdc_mem, 0, 0, width, height, hdc_screen, 0, 0, self.SRCCOPY | self.CAPTUREBLT):
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: BitBlt failed")
                # Microsoft's GetDIBits contract requires that hbm not be selected into any DC.
                restore_attempted = True
                if not self._g32.SelectObject(hdc_mem, old_obj):
                    raise ComputerUseError(
                        "unavailable", "host_desktop_unavailable", "desktop_unavailable: SelectObject restore failed",
                    )
                bmi = self._BITMAPINFO()
                bmi.bmiHeader.biSize = self._ctypes.sizeof(self._BITMAPINFOHEADER)
                bmi.bmiHeader.biWidth = width
                bmi.bmiHeader.biHeight = -height
                bmi.bmiHeader.biPlanes = 1
                bmi.bmiHeader.biBitCount = 32
                bmi.bmiHeader.biCompression = self.BI_RGB
                buf = self._ctypes.create_string_buffer(width * height * 4)
                lines = self._g32.GetDIBits(hdc_mem, hbm, 0, height, buf, self._ctypes.byref(bmi), self.DIB_RGB_COLORS)
                if lines != height:
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: GetDIBits failed")
                return memoryview(buf).cast("B")
            finally:
                try:
                    if hdc_mem and old_obj and not restore_attempted:
                        self._g32.SelectObject(hdc_mem, old_obj)
                finally:
                    deleted = False
                    try:
                        if hbm:
                            deleted = bool(self._g32.DeleteObject(hbm))
                    finally:
                        try:
                            if hdc_mem:
                                self._g32.DeleteDC(hdc_mem)
                        finally:
                            try:
                                if hbm and not deleted:
                                    self._g32.DeleteObject(hbm)
                            finally:
                                if hdc_screen:
                                    self._u32.ReleaseDC(None, hdc_screen)

    def set_cursor_pos(self, x: int, y: int) -> bool:
        with self._dpi_aware():
            return bool(self._u32.SetCursorPos(int(x), int(y)))

    def send_mouse(self, events: list[tuple[int, int]]) -> int:
        if not events:
            return 0
        arr = (self._INPUT * len(events))()
        for idx, (flags, mouse_data) in enumerate(events):
            arr[idx].type = self.INPUT_MOUSE
            arr[idx].u.mi.dwFlags = int(flags)
            arr[idx].u.mi.mouseData = int(mouse_data) & 0xFFFFFFFF
        with self._dpi_aware():
            return int(self._u32.SendInput(len(events), arr, self._ctypes.sizeof(self._INPUT)))

    def send_keyboard(self, events: list[tuple[int, int, int]]) -> int:
        if not events:
            return 0
        arr = (self._INPUT * len(events))()
        for idx, (vk, scan, flags) in enumerate(events):
            arr[idx].type = self.INPUT_KEYBOARD
            arr[idx].u.ki.wVk = int(vk)
            arr[idx].u.ki.wScan = int(scan)
            arr[idx].u.ki.dwFlags = int(flags)
        return int(self._u32.SendInput(len(events), arr, self._ctypes.sizeof(self._INPUT)))


def create_win32_api() -> Any | None:
    """Create one native Win32 desktop API handle on real Windows, or None elsewhere."""
    if not is_native_win32():
        return None
    try:
        return _Win32NativeApi()
    except (OSError, AttributeError):
        return None


def _resolve_win32_api(api: object | None) -> Any | None:
    return api if api is not None else create_win32_api()


def win32_display_available(api: object | None = None) -> bool:
    """True when an interactive Windows desktop station and non-zero screen are active."""

    real = _resolve_win32_api(api)
    if real is None:
        return False
    try:
        if real.is_interactive_station() is not True:
            return False
        w, h = real.screen_size()
        return type(w) is int and type(h) is int and w > 0 and h > 0
    except (OSError, AttributeError, ValueError, TypeError, RuntimeError):
        return False  # RuntimeError: the typed refusal of a Windows without per-monitor-v2 awareness (Server 2016)


def _raw_screen_size(real: Any) -> tuple[int, int]:
    from recursion_core.hostos.computer_use import ComputerUseError

    try:
        if real.is_interactive_station() is not True:
            raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: non-interactive Windows session")
        w, h = real.screen_size()
    except ComputerUseError:
        raise
    except (OSError, AttributeError, ValueError, TypeError, RuntimeError) as exc:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", f"desktop_unavailable: {type(exc).__name__}") from None
    if type(w) is not int or type(h) is not int or w <= 0 or h <= 0:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: no active Windows display")
    return w, h


def win32_screen_size(api: object | None = None) -> tuple[int, int]:
    """Query active Windows desktop screen dimensions (clamped to ``MAX_SCREEN_DIM``)."""

    from recursion_core.hostos.computer_use import MAX_SCREEN_DIM, ComputerUseError

    real = _resolve_win32_api(api)
    if real is None:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: Windows desktop API unavailable")
    w, h = _raw_screen_size(real)
    return min(w, MAX_SCREEN_DIM), min(h, MAX_SCREEN_DIM)


def win32_capture_screenshot_with_size(
    *, max_bytes: int, max_dim: int, api: object | None = None,
) -> tuple[bytes, tuple[int, int]]:
    """Capture the Windows primary desktop once and return ``(png_bytes, (screen_w, screen_h))``."""

    from recursion_core.hostos._computer_use_host import _check_capture_limits
    from recursion_core.hostos.computer_use import MAX_SCREEN_DIM, ComputerUseError

    _check_capture_limits(max_bytes, max_dim)
    real = _resolve_win32_api(api)
    if real is None:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: Windows desktop API unavailable")
    w, h = _raw_screen_size(real)
    if w > MAX_SCREEN_DIM or h > MAX_SCREEN_DIM or w * h > _MAX_CAPTURE_PIXELS:
        raise ComputerUseError("scope_refused", "screenshot_too_large", "capture resolution exceeds safety cap")
    bgra = real.capture_bgra(w, h)
    min_step = (max(w, h) + max_dim - 1) // max_dim
    try:
        return _encode_bgra_png_strided(bgra, w, h, step=min_step, max_bytes=max_bytes), (w, h)
    except ComputerUseError as first_err:
        if first_err.reason != "screenshot_too_large" or max(w, h) <= _MIN_DOWNSCALE_LONG_EDGE:
            raise
        last_detail = first_err.detail
    for step in _WIN32_DOWNSCALE_STEPS:
        if step <= min_step:
            continue
        out_w = (w + step - 1) // step
        out_h = (h + step - 1) // step
        if max(out_w, out_h) < _MIN_DOWNSCALE_LONG_EDGE:
            break
        try:
            return _encode_bgra_png_strided(bgra, w, h, step=step, max_bytes=max_bytes), (w, h)
        except ComputerUseError as exc:
            if exc.reason != "screenshot_too_large":
                raise
            last_detail = exc.detail
    raise ComputerUseError("scope_refused", "screenshot_too_large", last_detail)


def win32_capture_screenshot_png(*, max_bytes: int, max_dim: int, api: object | None = None) -> bytes:
    """Capture the Windows primary desktop via BitBlt and encode a bounded PNG (downscaling if needed)."""

    return win32_capture_screenshot_with_size(max_bytes=max_bytes, max_dim=max_dim, api=api)[0]


def _win32_button_flags(button: str) -> tuple[int, int]:
    from recursion_core.hostos.computer_use import ComputerUseError

    if button == "left":
        return _Win32NativeApi.MOUSEEVENTF_LEFTDOWN, _Win32NativeApi.MOUSEEVENTF_LEFTUP
    if button == "right":
        return _Win32NativeApi.MOUSEEVENTF_RIGHTDOWN, _Win32NativeApi.MOUSEEVENTF_RIGHTUP
    if button == "middle":
        return _Win32NativeApi.MOUSEEVENTF_MIDDLEDOWN, _Win32NativeApi.MOUSEEVENTF_MIDDLEUP
    raise ComputerUseError("request_invalid", "disallowed_button", f"unsupported button {button!r}")


_WIN32_MOUSE_DOWN_TO_UP: dict[int, int] = {
    _Win32NativeApi.MOUSEEVENTF_LEFTDOWN: _Win32NativeApi.MOUSEEVENTF_LEFTUP,
    _Win32NativeApi.MOUSEEVENTF_RIGHTDOWN: _Win32NativeApi.MOUSEEVENTF_RIGHTUP,
    _Win32NativeApi.MOUSEEVENTF_MIDDLEDOWN: _Win32NativeApi.MOUSEEVENTF_MIDDLEUP,
}


def _send_compensating(send_fn: Any, events: list[Any]) -> bool:
    """Release what is still held down. An error or an interruption is tried again like a refused call.

    A key or a button left down would act on everything the person does next, so an interruption is raised
    only after the last attempt.
    """
    rem = list(events)
    stalls = 0
    interrupted: BaseException | None = None
    while rem and stalls < 3:
        try:
            sent = send_fn(rem)
        except Exception:  # noqa: BLE001 - tried again below
            sent = 0
        except BaseException as exc:  # noqa: BLE001 - raised once nothing is held
            sent, interrupted = 0, interrupted or exc
        if type(sent) is not int or not 0 <= sent <= len(rem):
            break
        stalls = 0 if sent else stalls + 1
        rem = rem[sent:]
    if interrupted is not None:
        raise interrupted
    return not rem


def win32_execute_input(action: str, arguments: Mapping[str, Any], *, api: object | None = None) -> dict[str, Any]:
    """Dispatch one validated mutating input action through Win32 SetCursorPos and SendInput."""

    from recursion_core.hostos._computer_use_host import checked_input_arguments
    from recursion_core.hostos.computer_use import ComputerUseError

    real = _resolve_win32_api(api)
    if real is None:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: no interactive Windows desktop")
    arguments = checked_input_arguments(action, arguments, *_raw_screen_size(real))

    def _require_cursor(x: int, y: int) -> None:
        if real.set_cursor_pos(x, y) is not True:
            raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: SetCursorPos refused")

    def _send_batch(send, events, *, keyboard=False):
        # An interruption or malformed count leaves the accepted prefix unknown.
        # Send only possible releases, never repeat a down or a wheel event.
        try:
            sent = send(events)
            if type(sent) is int and 0 <= sent <= len(events):
                return sent
            raise ComputerUseError("unavailable", "host_desktop_unavailable", "invalid Win32 SendInput count")
        except BaseException:
            if keyboard:
                ups = [event for event in events if event[2] & _Win32NativeApi.KEYEVENTF_KEYUP]
            else:
                ups = [event for event in events if event[0] in _WIN32_MOUSE_DOWN_TO_UP.values()]
            if ups:
                _send_compensating(send, list(dict.fromkeys(ups)))
            raise

    def _require_mouse(events: list[tuple[int, int]]) -> None:
        sent = _send_batch(real.send_mouse, events)
        if sent == len(events):
            return
        if 0 < sent < len(events):
            held_ups: list[int] = []
            for flags, _data in events[:sent]:
                if flags in _WIN32_MOUSE_DOWN_TO_UP:
                    held_ups.append(_WIN32_MOUSE_DOWN_TO_UP[flags])
                elif flags in held_ups:
                    held_ups.remove(flags)
            if held_ups:
                _send_compensating(real.send_mouse, [(up_flag, 0) for up_flag in reversed(held_ups)])
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: Win32 SendInput blocked")

    def _require_keyboard(events: list[tuple[int, int, int]]) -> None:
        sent = _send_batch(real.send_keyboard, events, keyboard=True)
        if sent == len(events):
            return
        if 0 < sent < len(events):
            held_keys: list[tuple[int, int, int]] = []
            for vk, scan, flags in events[:sent]:
                base_flags = flags & ~_Win32NativeApi.KEYEVENTF_KEYUP
                key_id = (vk, scan, base_flags)
                if flags & _Win32NativeApi.KEYEVENTF_KEYUP:
                    for idx in range(len(held_keys) - 1, -1, -1):
                        if held_keys[idx] == key_id:
                            held_keys.pop(idx)
                            break
                else:
                    held_keys.append(key_id)
            if held_keys:
                ups = [(vk, scan, fl | _Win32NativeApi.KEYEVENTF_KEYUP) for vk, scan, fl in reversed(held_keys)]
                _send_compensating(real.send_keyboard, ups)
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: Win32 SendInput blocked")

    if action == "move":
        _require_cursor(arguments["x"], arguments["y"])
        return {"executed": True, "action": action, "platform": "win32"}
    if action == "click":
        down, up = _win32_button_flags(arguments["button"])
        _require_cursor(arguments["x"], arguments["y"])
        _require_mouse([(down, 0), (up, 0)] * arguments["clicks"])
        return {"executed": True, "action": action, "platform": "win32"}
    if action == "drag":
        down, up = _win32_button_flags(arguments["button"])
        _require_cursor(arguments["x"], arguments["y"])
        may_be_down = False
        drag_err: BaseException | None = None
        try:
            may_be_down = True
            sent = real.send_mouse([(down, 0)])
            if type(sent) is not int or sent != 1:
                may_be_down = not (type(sent) is int and sent == 0)
                raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: Win32 SendInput blocked")
            _require_cursor(arguments["to_x"], arguments["to_y"])
            _require_mouse([(_Win32NativeApi.MOUSEEVENTF_MOVE, 0)])
        except BaseException as exc:  # noqa: BLE001 - ensure mouse-up is always attempted before re-raising
            drag_err = exc
        finally:
            if may_be_down:
                if not _send_compensating(real.send_mouse, [(up, 0)]):
                    if drag_err is not None:
                        raise ComputerUseError(
                            "unavailable",
                            "host_desktop_unavailable",
                            "desktop_unavailable: drag failed and Win32 mouse-up SendInput was blocked",
                        ) from drag_err
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: Win32 mouse-up SendInput blocked")
        if drag_err is not None:
            raise drag_err
        return {"executed": True, "action": action, "platform": "win32"}
    if action == "scroll":
        dy, dx = arguments["dy"], arguments["dx"]
        if "x" in arguments:
            _require_cursor(arguments["x"], arguments["y"])
        events: list[tuple[int, int]] = []
        if dy != 0:
            notches = max(1, min(abs(dy) // 100 or 1, 20))
            delta = (-120 * notches) if dy > 0 else (120 * notches)
            events.append((_Win32NativeApi.MOUSEEVENTF_WHEEL, delta))
        if dx != 0:
            notches = max(1, min(abs(dx) // 100 or 1, 20))
            delta = (120 * notches) if dx > 0 else (-120 * notches)
            events.append((_Win32NativeApi.MOUSEEVENTF_HWHEEL, delta))
        _require_mouse(events)
        return {"executed": True, "action": action, "platform": "win32"}
    if action == "key_press":
        key, mods = arguments["key"], arguments["modifiers"]
        k_events: list[tuple[int, int, int]] = []
        for mod in mods:
            fl = _Win32NativeApi.KEYEVENTF_EXTENDEDKEY if mod in WIN32_EXTENDED_KEYS else 0
            k_events.append((WIN32_VK_MAP[mod], 0, fl))
        k_fl = _Win32NativeApi.KEYEVENTF_EXTENDEDKEY if key in WIN32_EXTENDED_KEYS else 0
        k_events.append((WIN32_VK_MAP[key], 0, k_fl))
        k_events.append((WIN32_VK_MAP[key], 0, k_fl | _Win32NativeApi.KEYEVENTF_KEYUP))
        for mod in reversed(mods):
            fl = _Win32NativeApi.KEYEVENTF_EXTENDEDKEY if mod in WIN32_EXTENDED_KEYS else 0
            k_events.append((WIN32_VK_MAP[mod], 0, fl | _Win32NativeApi.KEYEVENTF_KEYUP))
        _require_keyboard(k_events)
        return {"executed": True, "action": action, "platform": "win32"}
    if action == "type_text":
        k_events = []
        for ch in arguments["text"]:
            if ch == "\n":
                k_events.append((WIN32_VK_MAP["enter"], 0, 0))
                k_events.append((WIN32_VK_MAP["enter"], 0, _Win32NativeApi.KEYEVENTF_KEYUP))
            elif ch == "\t":
                k_events.append((WIN32_VK_MAP["tab"], 0, 0))
                k_events.append((WIN32_VK_MAP["tab"], 0, _Win32NativeApi.KEYEVENTF_KEYUP))
            else:
                encoded = ch.encode("utf-16-le")
                for offset in range(0, len(encoded), 2):
                    code_unit = struct.unpack_from("<H", encoded, offset)[0]
                    k_events.append((0, code_unit, _Win32NativeApi.KEYEVENTF_UNICODE))
                    k_events.append((0, code_unit, _Win32NativeApi.KEYEVENTF_UNICODE | _Win32NativeApi.KEYEVENTF_KEYUP))
        _require_keyboard(k_events)
        return {"executed": True, "action": action, "platform": "win32"}
    raise ComputerUseError("request_invalid", "unknown_action", action)
