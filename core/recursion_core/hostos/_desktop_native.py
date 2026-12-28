"""Cross-OS native desktop facade re-exporting Windows and macOS native helpers.

Importing this module performs no I/O, imports neither ``ctypes`` nor ``subprocess``,
and loads no OS dynamic libraries.
"""

from __future__ import annotations

import sys as _sys

_EXPORTS = {
    "DARWIN_KEYCODES": "_desktop_darwin",
    "DARWIN_MODIFIER_FLAGS": "_desktop_darwin",
    "build_darwin_osascript_argv": "_desktop_darwin",
    "create_darwin_api": "_desktop_darwin",
    "darwin_accessibility_trusted": "_desktop_darwin",
    "darwin_capture_screenshot_png": "_desktop_darwin",
    "darwin_capture_screenshot_with_size": "_desktop_darwin",
    "darwin_display_available": "_desktop_darwin",
    "darwin_execute_input": "_desktop_darwin",
    "darwin_screen_capture_access": "_desktop_darwin",
    "darwin_screen_size": "_desktop_darwin",
    "WIN32_EXTENDED_KEYS": "_desktop_win32",
    "WIN32_VK_MAP": "_desktop_win32",
    "create_win32_api": "_desktop_win32",
    "encode_bgra_png": "_desktop_win32",
    "is_native_win32": "_desktop_win32",
    "win32_capture_screenshot_png": "_desktop_win32",
    "win32_capture_screenshot_with_size": "_desktop_win32",
    "win32_display_available": "_desktop_win32",
    "win32_execute_input": "_desktop_win32",
    "win32_screen_size": "_desktop_win32",
}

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


def _load(module: str):
    if module == "_desktop_darwin":
        import recursion_core.hostos._desktop_darwin  # noqa: F401
    elif module == "_desktop_win32":
        import recursion_core.hostos._desktop_win32  # noqa: F401
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {module!r}")
    return _sys.modules[f"recursion_core.hostos.{module}"]


def __getattr__(name: str):
    module = _EXPORTS.get(name)
    if module is not None:
        return getattr(_load(module), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
