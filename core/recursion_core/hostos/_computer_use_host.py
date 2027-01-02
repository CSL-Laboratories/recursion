"""Default-deny OS-native desktop backend for ``recursion_core.hostos.computer_use``.

Supports cross-OS native desktop observation and guarded input across:
* Linux (X11/Wayland): resolves ``grim``/``xdotool`` strictly from trusted absolute
  directories (never ``$PATH``), maps canonical keys to explicit keysyms, and streams
  subprocess stdout boundedly with hard deadline enforcement and child reaping.
* Windows (native Win32): detects interactive desktop station (failing closed in
  Session-0/headless), queries screen metrics, captures bounded PNG screenshots via
  ``gdi32``/``user32`` ``BitBlt`` + stdlib ``zlib``, and dispatches input via
  ``SetCursorPos``/``SendInput`` (Unicode keyboard + mouse/wheel).
* macOS (Darwin): detects non-hanging CoreGraphics displays + pinned ``screencapture``,
  captures bounded PNG screenshots via ``screencapture -x -t png`` with guaranteed temp
  cleanup, and dispatches guarded input via CoreGraphics/argv-only ``osascript`` after
  verifying Accessibility permission.

Importing this module starts no process, imports neither ``subprocess`` nor ``ctypes``,
and loads no OS dynamic libraries.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import math
import os
import stat
import struct
import sys
import threading
import time
from collections.abc import Mapping
from typing import Any

__all__ = [
    "TRUSTED_POSIX_BIN_DIRS",
    "XDOTOOL_KEYSYMS",
    "HostDesktopBackend",
    "checked_input_arguments",
]

TRUSTED_POSIX_BIN_DIRS: tuple[str, ...] = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
_STREAM_CHUNK_BYTES = 16384
_MAX_INPUT_OUTPUT_BYTES = 65536
_PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _check_capture_limits(max_bytes: int, max_dim: int) -> None:
    from recursion_core.hostos.computer_use import ComputerUseError

    if type(max_bytes) is not int or max_bytes <= 0 or type(max_dim) is not int or max_dim <= 0:
        raise ComputerUseError("engine_error", "invalid_screenshot_png", "invalid screenshot limits")


def _parse_png_dimensions(data: bytes, *, max_dim: int) -> tuple[int, int] | None:
    import zlib

    n = len(data)
    if n < 33 or data[:8] != _PNG_SIG or data[12:16] != b"IHDR":
        return None
    ihdr_len = struct.unpack(">I", data[8:12])[0]
    if ihdr_len != 13 or zlib.crc32(data[12:29]) != struct.unpack_from(">I", data, 29)[0]:
        return None
    w, h = struct.unpack(">II", data[16:24])
    if not (1 <= w <= max_dim and 1 <= h <= max_dim):
        return None
    view = memoryview(data)
    offset = 33
    saw_idat = False
    saw_iend = False
    while offset < n:
        if offset + 12 > n:
            return None
        chunk_len = struct.unpack(">I", data[offset : offset + 4])[0]
        chunk_type = data[offset + 4 : offset + 8]
        next_offset = offset + 12 + chunk_len
        if next_offset > n:
            return None
        if zlib.crc32(view[offset + 4:next_offset - 4]) != struct.unpack_from(">I", data, next_offset - 4)[0]:
            return None
        if chunk_type == b"IHDR":
            return None
        if chunk_type == b"IDAT":
            saw_idat = True
        elif chunk_type == b"IEND":
            if chunk_len != 0 or next_offset != n:
                return None
            saw_iend = True
            break
        offset = next_offset
    return (w, h) if (saw_idat and saw_iend) else None

_XDOTOOL_KEYSYMS: dict[str, str] = {
    **{chr(c): chr(c) for c in range(ord("a"), ord("z") + 1)},
    **{chr(c): chr(c) for c in range(ord("0"), ord("9") + 1)},
    **{f"f{n}": f"F{n}" for n in range(1, 13)},
    "enter": "Return",
    "return": "Return",
    "tab": "Tab",
    "escape": "Escape",
    "esc": "Escape",
    "space": "space",
    "backspace": "BackSpace",
    "delete": "Delete",
    "insert": "Insert",
    "home": "Home",
    "end": "End",
    "page_up": "Page_Up",
    "page_down": "Page_Down",
    "up": "Up",
    "down": "Down",
    "left": "Left",
    "right": "Right",
    "caps_lock": "Caps_Lock",
    "print_screen": "Print",
    "pause": "Pause",
    "shift": "shift",
    "ctrl": "ctrl",
    "alt": "alt",
    "meta": "Super_L",
    "cmd": "Super_L",
}
XDOTOOL_KEYSYMS = _XDOTOOL_KEYSYMS


def checked_input_arguments(action: str, arguments: Mapping[str, Any], width: int, height: int) -> dict[str, Any]:
    """A detached copy of one input action's arguments, held to the driver's own allowlists and bounds.

    The last gate before an OS event. The driver normalizes what a client sends, but an escrow actuator hands its
    caller's arguments straight to ``execute``, so a control character, a letter named as a modifier, or a huge click
    count must be refused here too. The copy is what is checked and what is sent, whatever the caller does meanwhile.
    """
    from recursion_core.hostos.computer_use import (
        MAX_SCREEN_DIM, MUTATING_ACTIONS, ComputerUseError, normalize_action_arguments,
    )

    if type(action) is not str or action not in MUTATING_ACTIONS:
        raise ComputerUseError("request_invalid", "unknown_action", "not an input action")
    try:
        raw = dict(arguments) if isinstance(arguments, Mapping) else None
    except Exception:  # noqa: BLE001 - a foreign mapping may raise anything
        raw = None
    if type(width) is not int or type(height) is not int or width <= 0 or height <= 0:
        raise ComputerUseError("request_invalid", "invalid_argument", "invalid screen dimensions")
    if raw is None or any(type(key) is not str for key in raw):
        raise ComputerUseError("request_invalid", "invalid_argument", "arguments must be an object")
    if action == "key_press" and type(raw.get("modifiers")) is list:
        raw["modifiers"] = raw["modifiers"].copy()
    pairs = [("x", "y")] if action in ("move", "click", "drag") or (action == "scroll" and ("x" in raw or "y" in raw)) else []
    if action == "drag":
        pairs.append(("to_x", "to_y"))
    for kx, ky in pairs:
        xv, yv = raw.get(kx), raw.get(ky)
        if type(xv) is not int or type(yv) is not int or not (0 <= xv < width and 0 <= yv < height):
            raise ComputerUseError(
                "request_invalid",
                "coordinate_out_of_bounds",
                f"{action} coordinates ({kx}, {ky}) outside active screen {width}x{height}",
            )
    try:
        return normalize_action_arguments(action, raw, max_width=MAX_SCREEN_DIM, max_height=MAX_SCREEN_DIM)
    except (TypeError, ValueError):  # a name that is no text, or a refused value too long to print (10**5000)
        raise ComputerUseError("request_invalid", "invalid_argument", f"invalid {action} argument") from None


class HostDesktopBackend:
    """Default-deny cross-OS native desktop probe, capture, and input adapter."""

    backend_name = "host_desktop"

    def __init__(
        self,
        *,
        width: int | None = None,
        height: int | None = None,
        timeout_s: float = 5.0,
        trusted_bin_dirs: tuple[str, ...] | None = None,
        native_desktop: bool | None = None,
        platform: str | None = None,
        native_api: object | None = None,
    ) -> None:
        from recursion_core.hostos.computer_use import MAX_SCREEN_DIM, ComputerUseError, _clamp_limit

        # Default-deny holds only for exact settings: bool("false") is True, and tuple("/opt/bin") trusts "/".
        if native_desktop is not None and type(native_desktop) is not bool:
            raise ComputerUseError("request_invalid", "invalid_argument", "native_desktop must be a bool or None")
        if type(timeout_s) is not int and not (type(timeout_s) is float and math.isfinite(timeout_s)):
            raise ComputerUseError("request_invalid", "invalid_argument", "timeout_s must be a finite number")
        if trusted_bin_dirs is not None and type(trusted_bin_dirs) is not tuple and type(trusted_bin_dirs) is not list:
            raise ComputerUseError("request_invalid", "invalid_argument", "trusted_bin_dirs must be a tuple of folders")
        if platform is not None and (type(platform) is not str or not platform.strip()
                                     or not platform.isascii() or not platform.isprintable()):
            raise ComputerUseError("request_invalid", "invalid_argument", "invalid desktop platform")
        self._bounds_explicit = (width is not None or height is not None)
        self._bounds_synced = False
        self._bounds_gen = 0
        self._next_bounds_gen = 0
        self._width = _clamp_limit(1920 if width is None else width, "width", MAX_SCREEN_DIM)
        self._height = _clamp_limit(1080 if height is None else height, "height", MAX_SCREEN_DIM)
        self._timeout_s = float(max(0.2, min(timeout_s, 30.0)))
        self._trusted_bin_dirs = TRUSTED_POSIX_BIN_DIRS if trusted_bin_dirs is None else tuple(trusted_bin_dirs)
        self._native_desktop = native_desktop
        self._platform_override = platform
        self._native_api = native_api
        self._cached_native_api: object | None = None
        self._cached_native_plat: str | None = None
        self._api_lock = threading.Lock()
        self._bounds_lock = threading.Lock()
        self._exec_lock = threading.Lock()

    def _get_native_api(self, plat: str) -> object | None:
        if self._native_api is not None:
            return self._native_api
        with self._api_lock:
            if self._cached_native_plat == plat:
                return self._cached_native_api
            from recursion_core.hostos import _desktop_native

            api = _desktop_native.create_win32_api() if plat == "win32" else (
                _desktop_native.create_darwin_api() if plat == "darwin" else None
            )
            self._cached_native_api = api
            self._cached_native_plat = plat
            return api

    def _effective_platform(self) -> str:
        raw = sys.platform if self._platform_override is None else self._platform_override
        return raw.strip().lower() if type(raw) is str and raw.strip() else sys.platform

    def _native_desktop_enabled(self) -> bool:
        if self._native_desktop is not None:
            return self._native_desktop
        if self._native_api is not None:
            return True
        return self._effective_platform().startswith("linux")

    def _desktop_backend_name(self) -> str:
        plat = self._effective_platform()
        if plat == "win32":
            return "win32_gdi_user32"
        if plat == "darwin":
            return "darwin_screencapture_coregraphics"
        if plat.startswith("linux"):
            return "linux_x11_wayland"
        return "unsupported"

    def screen_bounds(self) -> tuple[int, int]:
        with self._bounds_lock:
            need_sync = not self._bounds_explicit and not self._bounds_synced
        if need_sync and self._native_desktop_enabled():
            plat = self._effective_platform()
            if plat in ("win32", "darwin"):
                from recursion_core.hostos.computer_use import ComputerUseError

                with contextlib.suppress(ComputerUseError):
                    return self.query_screen_size()
        with self._bounds_lock:
            return self._width, self._height

    def _begin_measurement(self) -> int:
        with self._bounds_lock:
            self._next_bounds_gen += 1
            return self._next_bounds_gen

    def _publish_bounds(self, generation: int, width: int, height: int) -> tuple[int, int]:
        # Captures and queries may finish out of order. Only the most
        # recently started successful measurement owns the cached bounds.
        with self._bounds_lock:
            if generation > self._bounds_gen:
                self._width, self._height = width, height
                self._bounds_synced = True
                self._bounds_gen = generation
            return self._width, self._height

    def query_screen_size(self) -> tuple[int, int]:
        """Query live OS screen dimensions on Windows/macOS and update cached input bounds."""

        plat = self._effective_platform()
        if plat in ("win32", "darwin") and self._native_desktop_enabled():
            from recursion_core.hostos import _desktop_native

            generation = self._begin_measurement()
            w, h = (
                _desktop_native.win32_screen_size(self._get_native_api("win32"))
                if plat == "win32"
                else _desktop_native.darwin_screen_size(self._get_native_api("darwin"))
            )
            return self._publish_bounds(generation, w, h)
        with self._bounds_lock:
            return self._width, self._height

    def _resolve_binary(self, binary: str) -> str | None:
        if (
            type(binary) is not str
            or not binary
            or any(ch in binary for ch in "/\\\x00")
            or (os.name == "nt" and ":" in binary)
            or binary in (".", "..")
        ):
            return None
        resolved_trusted: list[str] = []
        if os.name != "nt":
            for raw_dir in self._trusted_bin_dirs:
                if type(raw_dir) is not str or "\x00" in raw_dir or not (raw_dir.startswith("/") or os.path.isabs(raw_dir)):
                    continue
                try:
                    resolved_trusted.append(os.path.realpath(raw_dir))
                except (OSError, ValueError):
                    continue
        for directory in self._trusted_bin_dirs:
            if type(directory) is not str or "\x00" in directory or not (directory.startswith("/") or os.path.isabs(directory)):
                continue
            try:
                dir_st = os.stat(directory)
            except (OSError, ValueError):
                continue
            if not stat.S_ISDIR(dir_st.st_mode):
                continue
            if os.name != "nt" and (dir_st.st_mode & stat.S_IWOTH):
                continue
            full = os.path.join(directory, binary)
            try:
                st = os.stat(full)
                real_full = os.path.realpath(full)
                resolved_parent = os.stat(os.path.dirname(real_full))
            except (OSError, ValueError):
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if os.name != "nt":
                in_trusted = False
                for tdir in resolved_trusted:
                    try:
                        if os.path.commonpath([tdir, real_full]) == tdir:
                            in_trusted = True
                            break
                    except ValueError:
                        continue
                if (
                    not in_trusted
                    or (st.st_mode & stat.S_IWOTH)
                    or (resolved_parent.st_mode & stat.S_IWOTH)
                    or not (st.st_mode & 0o111)
                    or not os.access(full, os.X_OK)
                ):
                    continue
            return full
        return None

    def _display_available(self) -> bool:
        plat = self._effective_platform()
        if plat.startswith("linux"):
            return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
        if not self._native_desktop_enabled():
            return False
        if plat == "win32":
            from recursion_core.hostos import _desktop_native

            return _desktop_native.win32_display_available(self._get_native_api("win32"))
        if plat == "darwin":
            from recursion_core.hostos import _desktop_native

            return _desktop_native.darwin_display_available(self._resolve_binary, self._get_native_api("darwin"))
        return False

    def capabilities(self) -> dict[str, Any]:
        plat = self._effective_platform()
        native_on = self._native_desktop_enabled()
        disp = self._display_available()
        tools: dict[str, bool] = {
            name: bool(self._resolve_binary(name))
            for name in ("xdotool", "scrot", "grim", "screencapture", "osascript")
        }
        if plat == "win32":
            tools["win32_gdi"] = disp
            tools["win32_user32"] = disp
        elif plat == "darwin":
            tools["darwin_coregraphics"] = disp
            if native_on:
                from recursion_core.hostos import _desktop_native

                api = self._get_native_api("darwin")
                tools["darwin_accessibility"] = _desktop_native.darwin_accessibility_trusted(api)
                tools["darwin_screen_recording"] = _desktop_native.darwin_screen_capture_access(api)
            else:
                tools["darwin_accessibility"] = False
                tools["darwin_screen_recording"] = False
        width, height = self.screen_bounds()
        return {
            "backend": self.backend_name,
            "platform": plat,
            "desktop_backend": self._desktop_backend_name(),
            "display_available": disp,
            "native_desktop_enabled": native_on,
            "width": width,
            "height": height,
            "tools_detected": tools,
        }

    def check_available(self, action: str) -> None:
        from recursion_core.hostos.computer_use import ALL_ACTIONS, MUTATING_ACTIONS, ComputerUseError

        if type(action) is not str or action not in ALL_ACTIONS:
            shown = action[:64] if type(action) is str else type(action).__name__
            raise ComputerUseError("request_invalid", "unknown_action", f"unsupported action {shown!r}")
        plat = self._effective_platform()
        if not self._native_desktop_enabled():
            raise ComputerUseError(
                "unavailable",
                "host_desktop_unavailable",
                f"desktop_unavailable: native desktop backend on {plat} requires explicit opt-in",
            )
        if not self._display_available():
            raise ComputerUseError(
                "unavailable",
                "host_desktop_unavailable",
                f"desktop_unavailable: no active desktop display on {plat}",
            )
        if plat == "win32":
            if action == "screenshot" or action in MUTATING_ACTIONS:
                return
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native backend for {action} unavailable on {plat}")
        if plat == "darwin":
            if action == "screenshot":
                from recursion_core.hostos import _desktop_native

                if not self._resolve_binary("screencapture"):
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "native screenshot backend unavailable on darwin")
                if not _desktop_native.darwin_screen_capture_access(self._get_native_api("darwin")):
                    raise ComputerUseError(
                        "unavailable",
                        "host_desktop_unavailable",
                        "desktop_unavailable: macOS Screen Recording permission not granted",
                    )
                return
            if action in MUTATING_ACTIONS:
                from recursion_core.hostos import _desktop_native

                if _desktop_native.darwin_accessibility_trusted(self._get_native_api("darwin")):
                    return
                raise ComputerUseError(
                    "unavailable",
                    "host_desktop_unavailable",
                    "desktop_unavailable: macOS Accessibility permission not granted",
                )
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native backend for {action} unavailable on {plat}")
        if action == "screenshot":
            if self._resolve_binary("grim") and os.environ.get("WAYLAND_DISPLAY"):
                return
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native screenshot backend unavailable on {plat}")
        if action in MUTATING_ACTIONS:
            if self._resolve_binary("xdotool") and os.environ.get("DISPLAY"):
                return
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native input tool unavailable on {plat}")
        raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native backend for {action} unavailable on {plat}")

    def _run_pinned(self, argv: list[str], *, max_bytes: int | None = None) -> bytes:
        import subprocess
        from recursion_core.hostos.computer_use import MAX_SCREENSHOT_BYTES, ComputerUseError

        cap = MAX_SCREENSHOT_BYTES if max_bytes is None else max_bytes
        if type(cap) is not int or cap < 0:
            raise ComputerUseError("request_invalid", "invalid_argument", "invalid output byte limit")
        if type(argv) is not list and type(argv) is not tuple:
            raise ComputerUseError("request_invalid", "invalid_argument", "expected an argument vector")
        argv = list(argv)
        if not argv or any(type(arg) is not str or "\0" in arg for arg in argv) or not argv[0]:
            raise ComputerUseError("unavailable", "host_desktop_unavailable", "invalid tool arguments")
        deadline = time.monotonic() + self._timeout_s
        timed_out = threading.Event()

        def _on_timeout() -> None:
            timed_out.set()
            if proc is not None:
                with contextlib.suppress(OSError):
                    proc.kill()

        proc = None
        timer = None
        started = False
        try:
            try:
                proc = subprocess.Popen(
                    argv, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    bufsize=0,
                )
            except (OSError, ValueError) as exc:  # ValueError: an argument with a NUL or a lone surrogate
                raise ComputerUseError("unavailable", "host_desktop_unavailable", f"{type(exc).__name__}: {exc}") from None
            timer = threading.Timer(self._timeout_s, _on_timeout)
            timer.daemon = True
            timer.start()
            started = True
            buf = bytearray()
            if proc.stdout is None:
                raise ComputerUseError("unavailable", "host_desktop_unavailable", "host desktop stdout pipe unavailable")
            # A descendant can keep the pipe open even after the timer kills the direct child.
            try:
                os.set_blocking(proc.stdout.fileno(), False)
            except (OSError, ValueError) as exc:
                raise ComputerUseError("unavailable", "host_desktop_unavailable", f"{type(exc).__name__}: {exc}") from None
            while True:
                if timed_out.is_set() or time.monotonic() >= deadline:
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "host desktop tool timed out")
                want = min(_STREAM_CHUNK_BYTES, (cap + 1) - len(buf))
                try:
                    chunk = proc.stdout.read(want)
                except OSError as exc:
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", f"{type(exc).__name__}: {exc}") from None
                if chunk is None:  # no bytes yet on the unbuffered, nonblocking pipe
                    timed_out.wait(min(0.01, max(0.0, deadline - time.monotonic())))
                    continue
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > cap:
                    raise ComputerUseError("scope_refused", "screenshot_too_large", f"tool output exceeds {cap} bytes")
            try:
                rc = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out.set()
                raise ComputerUseError("unavailable", "host_desktop_unavailable", "host desktop tool timed out") from None
            if timed_out.is_set() or time.monotonic() >= deadline:
                raise ComputerUseError("unavailable", "host_desktop_unavailable", "host desktop tool timed out")
            if rc != 0:
                raise ComputerUseError("engine_error", "host_desktop_failed", f"tool exited {rc}")
            return bytes(buf)
        finally:
            try:
                if timer is not None:
                    timer.cancel()
                    # start() may be interrupted after the worker has begun.
                    if started or timer.ident is not None:
                        timer.join()
            finally:
                if proc is not None:
                    try:
                        running = True
                        try:
                            with contextlib.suppress(OSError):
                                running = proc.poll() is None
                        finally:
                            if running:
                                try:
                                    with contextlib.suppress(OSError):
                                        proc.kill()
                                finally:
                                    with contextlib.suppress(OSError, subprocess.SubprocessError):
                                        proc.wait(timeout=2.0)
                    finally:
                        if proc.stdout is not None:
                            with contextlib.suppress(OSError):
                                proc.stdout.close()

    @staticmethod
    def _build_xdotool_argv(xdotool: str, action: str, arguments: Mapping[str, Any]) -> list[str]:
        from recursion_core.hostos.computer_use import ComputerUseError

        btn_map = {"left": "1", "middle": "2", "right": "3"}
        if action == "move":
            return [xdotool, "mousemove", "--", str(arguments["x"]), str(arguments["y"])]
        if action == "click":
            return [
                xdotool, "mousemove", "--", str(arguments["x"]), str(arguments["y"]),
                "click", "--repeat", str(arguments["clicks"]), btn_map[arguments["button"]],
            ]
        if action == "drag":
            btn = btn_map[arguments["button"]]
            return [
                xdotool, "mousemove", "--", str(arguments["x"]), str(arguments["y"]),
                "mousedown", btn, "mousemove", "--", str(arguments["to_x"]), str(arguments["to_y"]),
                "mouseup", btn,
            ]
        if action == "type_text":
            return [xdotool, "type", "--clearmodifiers", "--", arguments["text"]]
        if action == "key_press":
            combo = "+".join(_XDOTOOL_KEYSYMS[tok] for tok in (*arguments["modifiers"], arguments["key"]))
            return [xdotool, "key", "--clearmodifiers", "--", combo]
        if action == "scroll":
            argv = [xdotool]
            if "x" in arguments and "y" in arguments:
                argv.extend(["mousemove", "--", str(arguments["x"]), str(arguments["y"])])
            dy, dx = arguments["dy"], arguments["dx"]
            if dy != 0:
                argv.extend(["click", "--repeat", str(max(1, min(abs(dy) // 100 or 1, 20))), "5" if dy > 0 else "4"])
            if dx != 0:
                argv.extend(["click", "--repeat", str(max(1, min(abs(dx) // 100 or 1, 20))), "7" if dx > 0 else "6"])
            return argv
        raise ComputerUseError("request_invalid", "unknown_action", action)

    def observe(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]:
        from recursion_core.hostos.computer_use import MAX_SCREEN_DIM, MAX_SCREENSHOT_BYTES, ComputerUseError

        self.check_available(action)
        plat = self._effective_platform()
        if action != "screenshot":
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native backend for {action} unavailable on {plat}")
        bounds_gen = self._begin_measurement()
        screen_dims: tuple[int, int] | None = None
        if plat == "win32" and self._native_desktop_enabled():
            from recursion_core.hostos import _desktop_native

            raw, screen_dims = _desktop_native.win32_capture_screenshot_with_size(
                max_bytes=MAX_SCREENSHOT_BYTES, max_dim=MAX_SCREEN_DIM, api=self._get_native_api("win32"),
            )
        elif plat == "darwin" and self._native_desktop_enabled():
            from recursion_core.hostos import _desktop_native

            raw, screen_dims = _desktop_native.darwin_capture_screenshot_with_size(
                self._resolve_binary,
                self._run_pinned,
                max_bytes=MAX_SCREENSHOT_BYTES,
                max_dim=MAX_SCREEN_DIM,
                api=self._get_native_api("darwin"),
            )
        else:
            grim = self._resolve_binary("grim")
            if grim is None:
                raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native screenshot backend unavailable on {plat}")
            raw = self._run_pinned([grim, "-t", "png", "-"], max_bytes=MAX_SCREENSHOT_BYTES)
        dims = _parse_png_dimensions(raw, max_dim=MAX_SCREEN_DIM)
        if dims is None:
            raise ComputerUseError("engine_error", "invalid_screenshot_png", "captured screenshot is not a valid bounded PNG")
        width, height = dims
        scr_w, scr_h = dims if screen_dims is None else screen_dims
        self._publish_bounds(bounds_gen, scr_w, scr_h)
        return {
            "mime_type": "image/png",
            "width": width,
            "height": height,
            "screen_width": scr_w,
            "screen_height": scr_h,
            "scale_x": round(width / scr_w, 6),
            "scale_y": round(height / scr_h, 6),
            "bytes_len": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "data_base64": base64.b64encode(raw).decode("ascii"),
        }

    def execute(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]:
        from recursion_core.hostos.computer_use import ComputerUseError

        with self._exec_lock:
            self.check_available(action)
            plat = self._effective_platform()
            if plat == "win32" and self._native_desktop_enabled():
                from recursion_core.hostos import _desktop_native

                return _desktop_native.win32_execute_input(action, arguments, api=self._get_native_api("win32"))
            if plat == "darwin" and self._native_desktop_enabled():
                from recursion_core.hostos import _desktop_native

                scr_w, scr_h = self.query_screen_size()
                arguments = checked_input_arguments(action, arguments, scr_w, scr_h)
                return _desktop_native.darwin_execute_input(
                    action,
                    arguments,
                    resolve_binary=self._resolve_binary,
                    run_pinned=self._run_pinned,
                    api=self._get_native_api("darwin"),
                )
            xdotool = self._resolve_binary("xdotool")
            if xdotool is None:
                raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native input tool unavailable on {plat}")
            scr_w, scr_h = self.screen_bounds()
            arguments = checked_input_arguments(action, arguments, scr_w, scr_h)
            self._run_pinned(self._build_xdotool_argv(xdotool, action, arguments), max_bytes=_MAX_INPUT_OUTPUT_BYTES)
            return {"executed": True, "action": action}
