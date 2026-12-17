"""Default-deny OS-native desktop backend for ``recursion_core.hostos.computer_use``.

Resolves native desktop binaries strictly from trusted absolute directories (never ``$PATH``),
maps canonical key names to explicit X11/xdotool keysyms, and streams subprocess stdout
boundedly with hard deadline enforcement and child reaping. Importing this module starts no
process and imports no ``subprocess``.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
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
]

TRUSTED_POSIX_BIN_DIRS: tuple[str, ...] = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
_STREAM_CHUNK_BYTES = 16384
_MAX_INPUT_OUTPUT_BYTES = 65536
_PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _parse_png_dimensions(data: bytes, *, max_dim: int) -> tuple[int, int] | None:
    if len(data) < 24 or data[:8] != _PNG_SIG or data[12:16] != b"IHDR":
        return None
    if struct.unpack(">I", data[8:12])[0] < 13:
        return None
    w, h = struct.unpack(">II", data[16:24])
    return (w, h) if (1 <= w <= max_dim and 1 <= h <= max_dim) else None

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


class HostDesktopBackend:
    """Default-deny OS-native desktop probe and non-shell command adapter."""

    backend_name = "host_desktop"

    def __init__(
        self,
        *,
        width: int = 1920,
        height: int = 1080,
        timeout_s: float = 5.0,
        trusted_bin_dirs: tuple[str, ...] | None = None,
    ) -> None:
        from recursion_core.hostos.computer_use import MAX_SCREEN_DIM

        self._width = min(max(1, int(width)), MAX_SCREEN_DIM)
        self._height = min(max(1, int(height)), MAX_SCREEN_DIM)
        self._timeout_s = max(0.2, min(float(timeout_s), 30.0))
        self._trusted_bin_dirs = TRUSTED_POSIX_BIN_DIRS if trusted_bin_dirs is None else tuple(trusted_bin_dirs)
        self._bounds_lock = threading.Lock()
        self._exec_lock = threading.Lock()

    def screen_bounds(self) -> tuple[int, int]:
        with self._bounds_lock:
            return self._width, self._height

    def _resolve_binary(self, binary: str) -> str | None:
        if type(binary) is not str or not binary or any(ch in binary for ch in "/\\\x00") or binary in (".", ".."):
            return None
        for directory in self._trusted_bin_dirs:
            if type(directory) is not str or not (directory.startswith("/") or os.path.isabs(directory)):
                continue
            try:
                dir_st = os.stat(directory)
            except OSError:
                continue
            if not stat.S_ISDIR(dir_st.st_mode):
                continue
            if os.name != "nt" and (dir_st.st_mode & stat.S_IWOTH):
                continue
            full = os.path.join(directory, binary)
            try:
                st = os.stat(full)
                resolved_parent = os.stat(os.path.dirname(os.path.realpath(full)))
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if os.name != "nt":
                if (
                    (st.st_mode & stat.S_IWOTH)
                    or (resolved_parent.st_mode & stat.S_IWOTH)
                    or not (st.st_mode & 0o111)
                    or not os.access(full, os.X_OK)
                ):
                    continue
            return full
        return None

    def _display_available(self) -> bool:
        return bool(sys.platform.startswith("linux") and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")))

    def capabilities(self) -> dict[str, Any]:
        tools = {name: bool(self._resolve_binary(name)) for name in ("xdotool", "scrot", "grim", "screencapture")}
        width, height = self.screen_bounds()
        return {
            "backend": self.backend_name,
            "platform": sys.platform,
            "display_available": self._display_available(),
            "width": width,
            "height": height,
            "tools_detected": tools,
        }

    def check_available(self, action: str) -> None:
        from recursion_core.hostos.computer_use import ALL_ACTIONS, MUTATING_ACTIONS, ComputerUseError

        if action not in ALL_ACTIONS:
            raise ComputerUseError("request_invalid", "unknown_action", str(action))
        if not self._display_available():
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"no active desktop display on {sys.platform}")
        if action == "screenshot":
            if self._resolve_binary("grim") and os.environ.get("WAYLAND_DISPLAY"):
                return
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native screenshot backend unavailable on {sys.platform}")
        if action in MUTATING_ACTIONS:
            if self._resolve_binary("xdotool") and os.environ.get("DISPLAY"):
                return
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native input tool unavailable on {sys.platform}")
        raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native backend for {action} unavailable on {sys.platform}")

    def _run_pinned(self, argv: list[str], *, max_bytes: int | None = None) -> bytes:
        import subprocess
        from recursion_core.hostos.computer_use import MAX_SCREENSHOT_BYTES, ComputerUseError

        cap = MAX_SCREENSHOT_BYTES if max_bytes is None else max(0, int(max_bytes))
        deadline = time.monotonic() + self._timeout_s
        timed_out = threading.Event()
        try:
            proc = subprocess.Popen(
                argv, shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
        except OSError as exc:
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"{type(exc).__name__}: {exc}") from None

        def _drain_stderr() -> None:
            if proc.stderr is None:
                return
            with contextlib.suppress(OSError, ValueError):
                while proc.stderr.read(4096):
                    pass

        def _on_timeout() -> None:
            timed_out.set()
            with contextlib.suppress(OSError):
                proc.kill()

        err_thread = threading.Thread(target=_drain_stderr, daemon=True)
        err_thread.start()
        timer = threading.Timer(self._timeout_s, _on_timeout)
        timer.daemon = True
        timer.start()
        buf = bytearray()
        try:
            if proc.stdout is None:
                raise ComputerUseError("unavailable", "host_desktop_unavailable", "host desktop stdout pipe unavailable")
            while True:
                if timed_out.is_set() or time.monotonic() >= deadline:
                    raise ComputerUseError("unavailable", "host_desktop_unavailable", "host desktop tool timed out")
                want = min(_STREAM_CHUNK_BYTES, (cap + 1) - len(buf))
                chunk = proc.stdout.read(want)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > cap:
                    raise ComputerUseError("scope_refused", "screenshot_too_large", f"tool output exceeds {cap} bytes")
            try:
                rc = proc.wait(timeout=max(0.05, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out.set()
                raise ComputerUseError("unavailable", "host_desktop_unavailable", "host desktop tool timed out") from None
            if timed_out.is_set():
                raise ComputerUseError("unavailable", "host_desktop_unavailable", "host desktop tool timed out")
            if rc != 0:
                raise ComputerUseError("engine_error", "host_desktop_failed", f"tool exited {rc}")
            return bytes(buf)
        finally:
            timer.cancel()
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(OSError, subprocess.SubprocessError):
                    proc.wait(timeout=2.0)
            err_thread.join(timeout=1.0)
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    with contextlib.suppress(OSError):
                        stream.close()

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
        grim = self._resolve_binary("grim")
        if grim is None:
            raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native screenshot backend unavailable on {sys.platform}")
        raw = self._run_pinned([grim, "-t", "png", "-"], max_bytes=MAX_SCREENSHOT_BYTES)
        dims = _parse_png_dimensions(raw, max_dim=MAX_SCREEN_DIM)
        if dims is None:
            raise ComputerUseError("engine_error", "invalid_screenshot_png", "captured screenshot is not a valid bounded PNG")
        width, height = dims
        with self._bounds_lock:
            self._width, self._height = width, height
        return {
            "mime_type": "image/png",
            "width": width,
            "height": height,
            "bytes_len": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "data_base64": base64.b64encode(raw).decode("ascii"),
        }

    def execute(self, action: str, arguments: dict[str, Any]) -> dict[str, Any]:
        from recursion_core.hostos.computer_use import ComputerUseError

        with self._exec_lock:
            self.check_available(action)
            xdotool = self._resolve_binary("xdotool")
            if xdotool is None:
                raise ComputerUseError("unavailable", "host_desktop_unavailable", f"native input tool unavailable on {sys.platform}")
            self._run_pinned(self._build_xdotool_argv(xdotool, action, arguments), max_bytes=_MAX_INPUT_OUTPUT_BYTES)
            return {"executed": True, "action": action}
