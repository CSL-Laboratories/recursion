"""Live production LoopbackGUI loopback server helper for surface FPS measurement.

Starts the real ``recursion_core.daemon.gui.LoopbackGUI`` (backed by ``ControlClient``,
``gui.hooks``, ``Workspace``, ``WorkspaceBridge``, ``WorkspaceWidgets``,
``surface_render_plan.diff_render_plans``, and ``tui.frame_budget.FrameScheduler``)
bound on ``127.0.0.1:0`` behind a fail-closed per-run bearer/cookie token door.

Prints one JSON readiness object to stdout and serves until stdin closes.
Not a unittest module; pure stdlib + shipped ``recursion_core``.
"""

from __future__ import annotations

import hmac
import json
import secrets
import signal
import sys
import threading
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CORE_ROOT = str(_REPO_ROOT / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.control import hooks as control_hooks
from recursion_core.daemon.control_adapter import DEVICE_COOKIE
from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.gui import hooks as gui_hooks
from recursion_core.gui.client import ControlClient


class _LiveSurfaceDaemon:
    """Minimal loopback control backend so LoopbackGUI /workspace boots live."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.runs: dict[str, dict] = {}

    def transport(self, method: str, path: str, body: bytes | None):
        if (method, path) == ("GET", "/v1/routes"):
            payload = {
                "routes": [
                    {
                        "id": "engine:codex",
                        "engine": "codex",
                        "class": "engine",
                        "subject": "codex",
                        "maturity": "beta",
                        "configured": True,
                        "sign_in": "subscription",
                        "bars": {},
                        "blocker": "",
                    },
                ],
            }
            return 200, json.dumps(payload).encode("utf-8")
        if (method, path) == ("POST", "/v1/runs/stop"):
            run_id = json.loads(body or b"{}").get("run_id", "")
            return 200, json.dumps({"code": "pending", "run_id": run_id, "state": "pending"}).encode("utf-8")
        return 404, b'{"error":"not_found"}'

    def call(self, method: str, params: dict | None = None) -> dict:
        with self._lock:
            if method == "run.list":
                return {"code": "ok", "runs": list(self.runs.values())}
            if method == "session.list":
                return {"code": "unsupported", "detail": "bridged"}
            return {"code": "method_unknown", "detail": method}


class _TokenDoor:
    """Cross-platform constant-time Bearer/cookie door matching DeviceDoor semantics."""

    def __init__(self, secret: str) -> None:
        self._secret_bytes = secret.encode("ascii")

    def __call__(self, env: dict) -> bool:
        offered: list[str] = []
        auth = env.get("HTTP_AUTHORIZATION")
        if type(auth) is str and auth.startswith("Bearer "):
            offered.append(auth[len("Bearer "):])
        cookie = env.get("HTTP_COOKIE")
        if type(cookie) is str:
            for part in cookie.split(";"):
                name, _, value = part.strip().partition("=")
                if name == DEVICE_COOKIE:
                    offered.append(value)
        return any(
            hmac.compare_digest(val.encode("utf-8", "replace"), self._secret_bytes)
            for val in offered
        )


def main() -> int:
    secret = secrets.token_hex(24)
    hooks = control_hooks.Hooks()
    gui_hooks.register(hooks)
    hooks.freeze()
    daemon = _LiveSurfaceDaemon()
    client = ControlClient(daemon.transport)
    gui_hooks.bind_page(client, daemon, hooks)
    door = _TokenDoor(secret)

    stop_event = threading.Event()

    def _on_signal(_signum, _frame) -> None:
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _on_signal)
            except (OSError, ValueError):
                pass

    def _watch_stdin() -> None:
        try:
            sys.stdin.read()
        except Exception:
            pass
        finally:
            stop_event.set()

    with LoopbackGUI(client, door, port=0) as gui:
        port = gui.address[1]
        host = f"127.0.0.1:{port}"
        origin = f"http://{host}"
        ready = {
            "host": host,
            "origin": origin,
            "port": port,
            "workspace_url": f"{origin}/workspace",
            "token": secret,
            "cookie_name": DEVICE_COOKIE,
            "platform": sys.platform,
        }
        sys.stdout.write(json.dumps(ready, sort_keys=True) + "\n")
        sys.stdout.flush()
        watcher = threading.Thread(target=_watch_stdin, name="live-gui-stdin-watch", daemon=True)
        watcher.start()
        while not stop_event.is_set():
            stop_event.wait(0.1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
