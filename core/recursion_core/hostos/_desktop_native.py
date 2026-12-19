"""Cross-OS native desktop facade re-exporting Windows and macOS native helpers.

Importing this module performs no I/O, imports neither ``ctypes`` nor ``subprocess``,
and loads no OS dynamic libraries.
"""

from __future__ import annotations

from recursion_core.hostos._desktop_darwin import (
    DARWIN_KEYCODES,
    DARWIN_MODIFIER_FLAGS,
    build_darwin_osascript_argv,
    create_darwin_api,
    darwin_accessibility_trusted,
    darwin_capture_screenshot_png,
    darwin_capture_screenshot_with_size,
    darwin_display_available,
    darwin_execute_input,
    darwin_screen_capture_access,
    darwin_screen_size,
)
from recursion_core.hostos._desktop_win32 import (
    WIN32_EXTENDED_KEYS,
    WIN32_VK_MAP,
    create_win32_api,
    encode_bgra_png,
    is_native_win32,
    win32_capture_screenshot_png,
    win32_capture_screenshot_with_size,
    win32_display_available,
    win32_execute_input,
    win32_screen_size,
)

__all__ = [
    "DARWIN_KEYCODES",
    "DARWIN_MODIFIER_FLAGS",
    "WIN32_EXTENDED_KEYS",
    "WIN32_VK_MAP",
    "build_darwin_osascript_argv",
    "create_darwin_api",
    "create_win32_api",
    "darwin_accessibility_trusted",
    "darwin_capture_screenshot_png",
    "darwin_capture_screenshot_with_size",
    "darwin_display_available",
    "darwin_execute_input",
    "darwin_screen_capture_access",
    "darwin_screen_size",
    "encode_bgra_png",
    "is_native_win32",
    "win32_capture_screenshot_png",
    "win32_capture_screenshot_with_size",
    "win32_display_available",
    "win32_execute_input",
    "win32_screen_size",
]
