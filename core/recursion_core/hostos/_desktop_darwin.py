"""Native macOS (CoreGraphics / screencapture / sips / osascript) desktop helpers.

Importing this module performs no I/O, imports neither ``ctypes`` nor ``subprocess``,
and loads no macOS framework. CoreGraphics, CoreFoundation, and ApplicationServices
are loaded lazily inside ``_DarwinNativeApi`` only when running on macOS.

Permission requirements (fail closed):
* Screenshots require ``CGPreflightScreenCaptureAccess()`` (macOS 10.15+; older macOS
  releases lacking that symbol fail closed on screenshots).
* Mutating input requires ``AXIsProcessTrusted()`` (Accessibility permission).
* Horizontal + vertical scroll uses non-variadic ``CGEventCreateScrollWheelEvent2``
  (macOS 10.13+) so arm64 Apple Silicon ABI passes ``wheel2`` cleanly without varargs.
* Keyboard ``key_press`` and ``type_text`` pre-allocate all ``CGEvent`` handles up front
  before posting any event, so an allocation failure never leaves partial text typed and
  never triggers a duplicate ``osascript`` fallback.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import stat
import struct
import sys
import tempfile
from collections.abc import Callable, Iterator, Mapping
from typing import Any

__all__ = [
    "DARWIN_KEYCODES",
    "DARWIN_MODIFIER_FLAGS",
    "build_darwin_osascript_argv",
    "create_darwin_api",
    "darwin_accessibility_trusted",
    "darwin_capture_screenshot_png",
    "darwin_capture_screenshot_with_size",
    "darwin_display_available",
    "darwin_execute_input",
    "darwin_screen_capture_access",
    "darwin_screen_size",
]

_MAX_RAW_MAC_CAPTURE_BYTES = 32 * 1024 * 1024
_MAX_TOOL_STDIO_BYTES = 65536
_DARWIN_DOWNSCALE_FACTORS: tuple[float, ...] = (1.0, 0.75, 0.5, 0.375, 0.25)
_MIN_DOWNSCALE_LONG_EDGE = 240

# Note: macOS has no dedicated hardware PrintScreen/Pause/Insert keys; Apple extended keyboards
# map F13 (105), F15 (113), and Help (114) to those positions respectively.
DARWIN_KEYCODES: dict[str, int] = {
    "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9,
    "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19,
    "3": 20, "4": 21, "6": 22, "5": 23, "9": 25, "7": 26, "8": 28, "0": 29, "o": 31,
    "u": 32, "i": 34, "p": 35, "enter": 36, "return": 36, "l": 37, "j": 38, "k": 40,
    "n": 45, "m": 46, "tab": 48, "space": 49, "backspace": 51, "escape": 53, "esc": 53,
    "cmd": 55, "meta": 55, "shift": 56, "caps_lock": 57, "alt": 58, "ctrl": 59,
    "f5": 96, "f6": 97, "f7": 98, "f3": 99, "f8": 100, "f9": 101, "f11": 103,
    "print_screen": 105, "f10": 109, "f12": 111, "pause": 113, "insert": 114,
    "home": 115, "page_up": 116, "delete": 117, "f4": 118, "end": 119, "f2": 120,
    "page_down": 121, "f1": 122, "left": 123, "right": 124, "down": 125, "up": 126,
}

DARWIN_MODIFIER_FLAGS: dict[str, int] = {
    "shift": 0x00020000,
    "ctrl": 0x00040000,
    "alt": 0x00080000,
    "cmd": 0x00100000,
    "meta": 0x00100000,
}

_DARWIN_OSASCRIPT_MODS: dict[str, str] = {
    "shift": "shift down",
    "ctrl": "control down",
    "alt": "option down",
    "cmd": "command down",
    "meta": "command down",
}


def _prealloc_error(detail: str = "desktop_unavailable: CGEvent creation failed") -> Exception:
    from recursion_core.hostos.computer_use import ComputerUseError

    err = ComputerUseError("unavailable", "host_desktop_unavailable", detail)
    err._no_event_posted = True  # type: ignore[attr-defined]
    return err


class _DarwinNativeApi:
    """Real macOS CoreGraphics + ApplicationServices API via ctypes (loaded only on darwin)."""

    _CG_PATH = "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"
    _CF_PATH = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
    _AS_PATH = "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"

    kCGHIDEventTap = 0
    kCGEventLeftMouseDown = 1
    kCGEventLeftMouseUp = 2
    kCGEventRightMouseDown = 3
    kCGEventRightMouseUp = 4
    kCGEventMouseMoved = 5
    kCGEventLeftMouseDragged = 6
    kCGEventRightMouseDragged = 7
    kCGEventOtherMouseDown = 25
    kCGEventOtherMouseUp = 26
    kCGEventOtherMouseDragged = 27
    kCGMouseEventClickState = 1
    kCGScrollEventUnitLine = 1

    def __init__(self) -> None:
        import ctypes

        self._ctypes = ctypes

        class _CGPoint(ctypes.Structure):
            _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]

        self._CGPoint = _CGPoint
        cg = ctypes.CDLL(self._CG_PATH)
        cf = ctypes.CDLL(self._CF_PATH)
        app_svc = ctypes.CDLL(self._AS_PATH)

        cg.CGMainDisplayID.argtypes = []
        cg.CGMainDisplayID.restype = ctypes.c_uint32
        cg.CGDisplayPixelsWide.argtypes = [ctypes.c_uint32]
        cg.CGDisplayPixelsWide.restype = ctypes.c_size_t
        cg.CGDisplayPixelsHigh.argtypes = [ctypes.c_uint32]
        cg.CGDisplayPixelsHigh.restype = ctypes.c_size_t

        cg.CGEventCreateMouseEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint32, _CGPoint, ctypes.c_uint32]
        cg.CGEventCreateMouseEvent.restype = ctypes.c_void_p
        cg.CGEventSetIntegerValueField.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int64]
        cg.CGEventSetIntegerValueField.restype = None
        cg.CGEventCreateKeyboardEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint16, ctypes.c_bool]
        cg.CGEventCreateKeyboardEvent.restype = ctypes.c_void_p
        cg.CGEventSetFlags.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        cg.CGEventSetFlags.restype = None
        cg.CGEventKeyboardSetUnicodeString.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_uint16)]
        cg.CGEventKeyboardSetUnicodeString.restype = None
        # Non-variadic CGEventCreateScrollWheelEvent2 (macOS 10.13+) avoids arm64 varargs ABI corruption.
        cg.CGEventCreateScrollWheelEvent2.argtypes = [
            ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
            ctypes.c_int32, ctypes.c_int32, ctypes.c_int32,
        ]
        cg.CGEventCreateScrollWheelEvent2.restype = ctypes.c_void_p
        cg.CGEventPost.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
        cg.CGEventPost.restype = None

        cf.CFRelease.argtypes = [ctypes.c_void_p]
        cf.CFRelease.restype = None

        app_svc.AXIsProcessTrusted.argtypes = []
        app_svc.AXIsProcessTrusted.restype = ctypes.c_bool
        self._preflight_screen_capture = getattr(cg, "CGPreflightScreenCaptureAccess", None)
        if self._preflight_screen_capture is not None:
            self._preflight_screen_capture.argtypes = []
            self._preflight_screen_capture.restype = ctypes.c_bool

        self._cg = cg
        self._cf = cf
        self._as = app_svc

    def screen_size(self) -> tuple[int, int]:
        did = int(self._cg.CGMainDisplayID())
        if did == 0:
            return 0, 0
        return int(self._cg.CGDisplayPixelsWide(did)), int(self._cg.CGDisplayPixelsHigh(did))

    def accessibility_trusted(self) -> bool:
        return bool(self._as.AXIsProcessTrusted())

    def screen_capture_access(self) -> bool:
        if self._preflight_screen_capture is None:
            return False
        return bool(self._preflight_screen_capture())

    def _release_all(self, events: list[Any]) -> None:
        failed = None
        for evt in events:
            if evt:
                try:
                    self._cf.CFRelease(evt)
                except BaseException as exc:
                    if failed is None:
                        failed = exc
        if failed is not None:
            raise failed

    @contextlib.contextmanager
    def _held(self) -> Iterator[list[Any]]:
        """The list a caller puts each new CGEvent in; every one is released, whatever ends the block."""
        events: list[Any] = []
        try:
            yield events
        finally:
            self._release_all(events)

    def _post_each(self, events: list[Any]) -> None:
        """Post every event, also after an error or an interruption; the first one is raised at the end."""
        failed: BaseException | None = None
        for evt in events:
            try:
                self._cg.CGEventPost(self.kCGHIDEventTap, evt)
            except BaseException as exc:  # noqa: BLE001 - a key or button left down outlives this call
                failed = failed or exc
        if failed is not None:
            raise failed

    def _post_pairs(self, events: list[Any]) -> None:
        """Post ``[down, up, down, up, ...]``: no down is ever left without its up, and none follows a failure."""
        if not all(events):
            raise _prealloc_error()
        for idx in range(0, len(events), 2):
            self._post_each(events[idx : idx + 2])

    def _post_sequence_atomic_alloc(
        self,
        events: list[Any],
        *,
        always_post_tail_count: int = 0,
    ) -> None:
        """Verify all CGEvents were created before posting any. The caller's ``_held`` block releases them."""

        if not all(events):
            raise _prealloc_error()
        tail_count = max(0, min(always_post_tail_count, len(events)))
        head = events[: len(events) - tail_count]
        try:
            for evt in head:
                self._cg.CGEventPost(self.kCGHIDEventTap, evt)
        finally:
            # For symmetric down/up tails (drag, chord), emit matching ups for anything pressed. An interrupted
            # post may have pressed it, also when it was the first one.
            self._post_each(events[len(head) :])

    def _mouse_types(self, button: str) -> tuple[int, int, int, int]:
        if button == "right":
            return self.kCGEventRightMouseDown, self.kCGEventRightMouseUp, self.kCGEventRightMouseDragged, 1
        if button == "middle":
            return self.kCGEventOtherMouseDown, self.kCGEventOtherMouseUp, self.kCGEventOtherMouseDragged, 2
        return self.kCGEventLeftMouseDown, self.kCGEventLeftMouseUp, self.kCGEventLeftMouseDragged, 0

    def post_move(self, x: int, y: int) -> None:
        pt = self._CGPoint(float(x), float(y))
        with self._held() as events:
            events.append(self._cg.CGEventCreateMouseEvent(None, self.kCGEventMouseMoved, pt, 0))
            self._post_sequence_atomic_alloc(events)

    def post_click(self, x: int, y: int, button: str, clicks: int) -> None:
        down, up, _drag, btn_num = self._mouse_types(button)
        pt = self._CGPoint(float(x), float(y))
        with self._held() as events:
            for count in range(1, clicks + 1):
                for kind in (down, up):
                    events.append(self._cg.CGEventCreateMouseEvent(None, kind, pt, btn_num))
                    if not events[-1]:
                        raise _prealloc_error()
                    self._cg.CGEventSetIntegerValueField(events[-1], self.kCGMouseEventClickState, count)
            self._post_pairs(events)

    def post_drag(self, x: int, y: int, to_x: int, to_y: int, button: str) -> None:
        down, up, drag, btn_num = self._mouse_types(button)
        p0, p1 = self._CGPoint(float(x), float(y)), self._CGPoint(float(to_x), float(to_y))
        with self._held() as events:
            for kind, pt in ((down, p0), (drag, p1), (up, p1)):
                events.append(self._cg.CGEventCreateMouseEvent(None, kind, pt, btn_num))
            self._post_sequence_atomic_alloc(events, always_post_tail_count=1)

    def post_scroll(self, dx: int, dy: int, x: int | None, y: int | None) -> None:
        v_lines = (-max(1, min(abs(dy) // 100 or 1, 20)) if dy > 0 else max(1, min(abs(dy) // 100 or 1, 20))) if dy else 0
        h_lines = (-max(1, min(abs(dx) // 100 or 1, 20)) if dx > 0 else max(1, min(abs(dx) // 100 or 1, 20))) if dx else 0
        with self._held() as events:
            if x is not None and y is not None:
                pt = self._CGPoint(float(x), float(y))
                events.append(self._cg.CGEventCreateMouseEvent(None, self.kCGEventMouseMoved, pt, 0))
            events.append(self._cg.CGEventCreateScrollWheelEvent2(None, self.kCGScrollEventUnitLine, 2, v_lines, h_lines, 0))
            self._post_sequence_atomic_alloc(events)

    def post_key_press(self, key: str, modifiers: list[str]) -> None:
        keycode = DARWIN_KEYCODES[key]
        flags = 0
        with self._held() as events:
            for mod in modifiers:
                flags |= DARWIN_MODIFIER_FLAGS[mod]
                events.append(self._cg.CGEventCreateKeyboardEvent(None, DARWIN_KEYCODES[mod], True))
            for is_down in (True, False):
                events.append(self._cg.CGEventCreateKeyboardEvent(None, keycode, is_down))
                if flags and events[-1]:
                    self._cg.CGEventSetFlags(events[-1], flags)
            for mod in reversed(modifiers):
                events.append(self._cg.CGEventCreateKeyboardEvent(None, DARWIN_KEYCODES[mod], False))
            self._post_sequence_atomic_alloc(events, always_post_tail_count=1 + len(modifiers))

    def post_type_text(self, text: str) -> None:
        """Pre-allocate all keyboard CGEvents for ``text`` before posting any event."""

        with self._held() as events:
            for ch in text:
                named = {"\n": "enter", "\t": "tab"}.get(ch)
                raw = b"" if named else ch.encode("utf-16-le")
                units = struct.unpack(f"<{len(raw) // 2}H", raw)
                for is_down in (True, False):
                    events.append(self._cg.CGEventCreateKeyboardEvent(None, DARWIN_KEYCODES[named] if named else 0, is_down))
                    if not events[-1]:
                        raise _prealloc_error()
                    if units:
                        arr = (self._ctypes.c_uint16 * len(units))(*units)
                        self._cg.CGEventKeyboardSetUnicodeString(events[-1], len(units), arr)
            self._post_pairs(events)


def create_darwin_api() -> Any | None:
    """Create one native macOS CoreGraphics/ApplicationServices handle on Darwin, or None elsewhere."""
    if sys.platform != "darwin":
        return None
    try:
        return _DarwinNativeApi()
    except (OSError, AttributeError):
        return None


def _resolve_darwin_api(api: object | None) -> Any | None:
    return api if api is not None else create_darwin_api()


def darwin_display_available(resolve_binary: Callable[[str], str | None], api: object | None = None) -> bool:
    """True on macOS when a non-zero CoreGraphics display and trusted screencapture binary exist."""

    if resolve_binary("screencapture") is None:
        return False
    real = _resolve_darwin_api(api)
    if real is None:
        return False
    try:
        w, h = real.screen_size()
        return type(w) is int and type(h) is int and w > 0 and h > 0
    except (OSError, AttributeError, ValueError, TypeError, RuntimeError):
        return False


def darwin_screen_size(api: object | None = None) -> tuple[int, int]:
    """Query active macOS main display dimensions in logical points without hanging in headless CI."""

    from recursion_core.hostos.computer_use import MAX_SCREEN_DIM, ComputerUseError

    real = _resolve_darwin_api(api)
    if real is None:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: CoreGraphics unavailable")
    try:
        w, h = real.screen_size()
    except (OSError, AttributeError, ValueError, TypeError, RuntimeError) as exc:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", f"desktop_unavailable: {type(exc).__name__}") from None
    if type(w) is not int or type(h) is not int or w <= 0 or h <= 0:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: no active macOS display")
    return min(w, MAX_SCREEN_DIM), min(h, MAX_SCREEN_DIM)


def darwin_accessibility_trusted(api: object | None = None) -> bool:
    """Return True only when macOS Accessibility permission is explicitly granted."""

    real = _resolve_darwin_api(api)
    if real is None:
        return False
    try:
        return real.accessibility_trusted() is True
    except (OSError, AttributeError, ValueError, TypeError, RuntimeError):
        return False


def darwin_screen_capture_access(api: object | None = None) -> bool:
    """Return True only when macOS Screen Recording permission is granted (CGPreflightScreenCaptureAccess)."""

    real = _resolve_darwin_api(api)
    if real is None:
        return False
    try:
        return real.screen_capture_access() is True
    except (OSError, AttributeError, ValueError, TypeError, RuntimeError):
        return False


def _read_bounded_regular_file(path: str, *, max_bytes: int) -> bytes:
    from recursion_core.hostos import _read_bounded_fd
    from recursion_core.hostos.computer_use import ComputerUseError

    if type(max_bytes) is not int or max_bytes < 0:
        raise ComputerUseError("engine_error", "invalid_screenshot_png", "invalid screenshot byte limit")
    # Open nonblocking in case the output is a FIFO. Only the final component must not be a link.
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0))
    try:
        fd = os.open(path, flags)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ComputerUseError("engine_error", "invalid_screenshot_png", "screenshot output is not a regular file")
            if info.st_size > max_bytes:
                raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {max_bytes} bytes")
            data = _read_bounded_fd(fd, max_bytes)
        finally:
            os.close(fd)
    except FileNotFoundError:
        raise ComputerUseError(
            "unavailable",
            "host_desktop_unavailable",
            "macOS screencapture produced no output (check Screen Recording permission)",
        ) from None
    except (OSError, ValueError) as exc:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", f"{type(exc).__name__}: {exc}") from None
    if len(data) > max_bytes:
        raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {max_bytes} bytes")
    if not data:
        raise ComputerUseError(
            "unavailable",
            "host_desktop_unavailable",
            "macOS screencapture produced empty output (check Screen Recording permission)",
        )
    return data


def darwin_capture_screenshot_with_size(
    resolve_binary: Callable[[str], str | None],
    run_pinned: Callable[..., bytes],
    *,
    max_bytes: int,
    max_dim: int,
    api: object | None = None,
) -> tuple[bytes, tuple[int, int]]:
    """Capture a bounded PNG via pinned ``screencapture`` and return ``(png_bytes, (point_w, point_h))``."""

    from recursion_core.hostos._computer_use_host import _check_capture_limits, _parse_png_dimensions
    from recursion_core.hostos.computer_use import ComputerUseError

    _check_capture_limits(max_bytes, max_dim)
    real = _resolve_darwin_api(api)
    if real is None or not darwin_screen_capture_access(real):
        raise ComputerUseError(
            "unavailable",
            "host_desktop_unavailable",
            "desktop_unavailable: macOS Screen Recording permission not granted",
        )
    pt_w, pt_h = darwin_screen_size(real)
    screencapture = resolve_binary("screencapture")
    if screencapture is None:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "native screencapture tool unavailable on darwin")
    sips = resolve_binary("sips")
    try:
        tmp_dir = tempfile.mkdtemp(prefix="recursion-cu-mac-")
    except OSError as exc:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "cannot create screenshot directory") from exc
    try:
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(tmp_dir, 0o700)
        shot_path = os.path.join(tmp_dir, "capture.png")
        try:
            run_pinned([screencapture, "-x", "-t", "png", shot_path], max_bytes=_MAX_TOOL_STDIO_BYTES)
        except ComputerUseError as exc:
            if exc.code == "engine_error":
                raise ComputerUseError(
                    "unavailable",
                    "host_desktop_unavailable",
                    "macOS screencapture failed (check Screen Recording permission)",
                ) from None
            raise
        raw_cap = max(max_bytes, _MAX_RAW_MAC_CAPTURE_BYTES) if sips is not None else max_bytes
        raw = _read_bounded_regular_file(shot_path, max_bytes=raw_cap)
        dims = _parse_png_dimensions(raw, max_dim=max_dim * 4 if sips is not None else max_dim)
        if dims is None:
            raise ComputerUseError("engine_error", "invalid_screenshot_png", "captured screenshot is not a valid bounded PNG")
        img_w, img_h = dims
        needs_resample = (
            img_w > pt_w or img_h > pt_h or img_w > max_dim or img_h > max_dim or len(raw) > max_bytes
        )
        if not needs_resample:
            return raw, (pt_w, pt_h)
        if sips is None:
            if len(raw) > max_bytes:
                raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {max_bytes} bytes")
            if img_w > max_dim or img_h > max_dim:
                raise ComputerUseError("engine_error", "invalid_screenshot_png", "captured screenshot exceeds max dimensions")
            return raw, (pt_w, pt_h)
        base_w = min(img_w, pt_w)
        base_h = min(img_h, pt_h)
        if max(base_w, base_h) > max_dim:
            clamp_scale = max_dim / float(max(base_w, base_h))
            base_w = max(1, round(base_w * clamp_scale))
            base_h = max(1, round(base_h * clamp_scale))
        scaled_path = os.path.join(tmp_dir, "scaled.png")
        for factor in _DARWIN_DOWNSCALE_FACTORS:
            tw = max(1, round(base_w * factor))
            th = max(1, round(base_h * factor))
            if factor < 1.0 and max(base_w, base_h) >= _MIN_DOWNSCALE_LONG_EDGE and max(tw, th) < _MIN_DOWNSCALE_LONG_EDGE:
                break
            if factor < 1.0 and max(base_w, base_h) < _MIN_DOWNSCALE_LONG_EDGE:
                break
            with contextlib.suppress(OSError):
                os.unlink(scaled_path)
            run_pinned(
                [sips, "-z", str(th), str(tw), shot_path, "--out", scaled_path],
                max_bytes=_MAX_TOOL_STDIO_BYTES,
            )
            scaled = _read_bounded_regular_file(scaled_path, max_bytes=raw_cap)
            if _parse_png_dimensions(scaled, max_dim=max_dim) is None:
                raise ComputerUseError("engine_error", "invalid_screenshot_png", "resampled screenshot is not a valid bounded PNG")
            if len(scaled) <= max_bytes:
                return scaled, (pt_w, pt_h)
        raise ComputerUseError("scope_refused", "screenshot_too_large", f"screenshot exceeds {max_bytes} bytes")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def darwin_capture_screenshot_png(
    resolve_binary: Callable[[str], str | None],
    run_pinned: Callable[..., bytes],
    *,
    max_bytes: int,
    max_dim: int,
    api: object | None = None,
) -> bytes:
    """Capture a bounded PNG screenshot via pinned ``screencapture -x -t png`` with Retina alignment."""

    return darwin_capture_screenshot_with_size(
        resolve_binary, run_pinned, max_bytes=max_bytes, max_dim=max_dim, api=api,
    )[0]


def build_darwin_osascript_argv(osascript: str, action: str, arguments: Mapping[str, Any]) -> list[str]:
    """Build a strictly injection-free ``osascript`` argv using ``on run argv`` (no string interpolation)."""

    from recursion_core.hostos._computer_use_host import checked_input_arguments
    from recursion_core.hostos.computer_use import ComputerUseError

    if type(action) is not str or action not in ("type_text", "key_press"):
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "unsupported osascript action")
    arguments = checked_input_arguments(action, arguments, 1, 1)
    if action == "type_text":
        return [
            osascript,
            "-e", "on run argv",
            "-e", 'tell application "System Events" to keystroke (item 1 of argv)',
            "-e", "end run",
            "--",
            arguments["text"],
        ]
    keycode = DARWIN_KEYCODES[arguments["key"]]
    mods = [_DARWIN_OSASCRIPT_MODS[m] for m in arguments["modifiers"]]
    using_clause = f" using {{{', '.join(mods)}}}" if mods else ""
    return [
        osascript,
        "-e",
        f'tell application "System Events" to key code {keycode}{using_clause}',
    ]


def darwin_execute_input(
    action: str,
    arguments: Mapping[str, Any],
    *,
    resolve_binary: Callable[[str], str | None],
    run_pinned: Callable[..., bytes],
    api: object | None = None,
) -> dict[str, Any]:
    """Dispatch one validated mutating action on macOS after verifying Accessibility permission."""

    from recursion_core.hostos._computer_use_host import checked_input_arguments
    from recursion_core.hostos.computer_use import ComputerUseError

    real = _resolve_darwin_api(api)
    if real is None:
        raise ComputerUseError("unavailable", "host_desktop_unavailable", "desktop_unavailable: CoreGraphics unavailable")
    if not darwin_accessibility_trusted(real):
        raise ComputerUseError(
            "unavailable",
            "host_desktop_unavailable",
            "desktop_unavailable: macOS Accessibility permission not granted",
        )
    arguments = checked_input_arguments(action, arguments, *darwin_screen_size(real))
    if action == "move":
        real.post_move(arguments["x"], arguments["y"])
        return {"executed": True, "action": action, "platform": "darwin"}
    if action == "click":
        real.post_click(arguments["x"], arguments["y"], arguments["button"], arguments["clicks"])
        return {"executed": True, "action": action, "platform": "darwin"}
    if action == "drag":
        real.post_drag(arguments["x"], arguments["y"], arguments["to_x"], arguments["to_y"], arguments["button"])
        return {"executed": True, "action": action, "platform": "darwin"}
    if action == "scroll":
        real.post_scroll(arguments["dx"], arguments["dy"], arguments.get("x"), arguments.get("y"))
        return {"executed": True, "action": action, "platform": "darwin"}
    if action in ("key_press", "type_text"):
        method_name = "post_key_press" if action == "key_press" else "post_type_text"
        poster = getattr(real, method_name, None)
        if callable(poster):
            try:
                if action == "key_press":
                    poster(arguments["key"], list(arguments["modifiers"]))
                else:
                    poster(arguments["text"])
                return {"executed": True, "action": action, "platform": "darwin"}
            except ComputerUseError as exc:
                # Only fall back to osascript when zero CGEvents were posted (prevents double-typing).
                if not getattr(exc, "_no_event_posted", False):
                    raise
                osascript = resolve_binary("osascript")
                if osascript is None:
                    raise
                run_pinned(build_darwin_osascript_argv(osascript, action, arguments), max_bytes=_MAX_TOOL_STDIO_BYTES)
                return {"executed": True, "action": action, "platform": "darwin"}
        osascript = resolve_binary("osascript")
        if osascript is None:
            raise ComputerUseError("unavailable", "host_desktop_unavailable", "native macOS keyboard backend unavailable")
        run_pinned(build_darwin_osascript_argv(osascript, action, arguments), max_bytes=_MAX_TOOL_STDIO_BYTES)
        return {"executed": True, "action": action, "platform": "darwin"}
    raise ComputerUseError("request_invalid", "unknown_action", action)
