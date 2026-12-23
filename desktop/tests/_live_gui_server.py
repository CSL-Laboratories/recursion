"""Live production CrossOSDaemonRuntime + LoopbackGUI helper for surface FPS measurement.

Boots the real ``recursion_core.daemon.crossos_runtime.compose_local_runtime(..., with_gui=True)``
(real ``CrossOSEventStore``, ``DurableLocalRunRegistry``, ``HostPersistenceService``,
``LocalControlServer``, ``DaemonControl``, ``gui.hooks``, ``Workspace``, ``WorkspaceBridge``,
``surface_render_plan.diff_render_plans``, ``tui.frame_budget.FrameScheduler``, and
``LoopbackGUI`` behind the production paired device-token door).

Prints one JSON readiness object to stdout and serves until stdin closes.
Not a unittest module; pure stdlib + shipped ``recursion_core``.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CORE_ROOT = str(_REPO_ROOT / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.daemon._win32_qos import opt_out_win32_ecoqos

opt_out_win32_ecoqos()

from recursion_core.daemon.control_adapter import DEVICE_COOKIE
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db


def _rmtree_strict(path: str) -> None:
    if not os.path.exists(path):
        return
    deadline = time.monotonic() + 3.0
    while True:
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _write_ready_file(payload: dict) -> None:
    ready_file = os.environ.get("RECURSION_GUI_READY_FILE")
    if not ready_file:
        return
    Path(ready_file).write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="ascii", newline="\n")


def _serve_until_stopped(ready: dict, stop_event: threading.Event, watch_stdin) -> None:
    _write_ready_file(ready)
    sys.stdout.write(json.dumps(ready, sort_keys=True) + "\n")
    sys.stdout.flush()
    watcher = threading.Thread(target=watch_stdin, name="live-gui-stdin-watch", daemon=True)
    watcher.start()
    while not stop_event.is_set():
        stop_event.wait(0.1)


def _gil_fields() -> dict:
    return {
        "gil_enabled": bool(sys._is_gil_enabled()) if hasattr(sys, "_is_gil_enabled") else True,
        "python_version": sys.version.split()[0],
    }


def main() -> int:
    native_sqlite = sqlite3.sqlite_version
    sqlite_wal_stub_applied = False
    if events_db.sqlite_wal_refusal() is not None:
        if os.environ.get("RECURSION_ALLOW_SQLITE_WAL_STUB") == "1":
            from recursion_core.events.tests import sqlite_wal_stub

            sqlite_wal_stub.setUpModule()
            sqlite_wal_stub_applied = True
        else:
            err = {
                "error": "store_sqlite_wal_bug",
                "runtime_mode": "refused",
                "sqlite_version": native_sqlite,
                "sqlite_stubbed": False,
                **_gil_fields(),
            }
            _write_ready_file(err)
            sys.stderr.write(json.dumps(err, sort_keys=True) + "\n")
            sys.stderr.flush()
            return 1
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

    tmp_base = "/tmp" if os.name != "nt" and len(tempfile.gettempdir()) > 24 else None
    tmp_dir = tempfile.mkdtemp(prefix="rgui-", dir=tmp_base)
    state_dir = Path(tmp_dir) / "s"
    runtime_dir = Path(tmp_dir) / "r"
    try:
        with compose_local_runtime(
            state_dir,
            runtime_dir,
            routes=None,
            with_gui=True,
            gui_port=0,
        ) as rt:
            assert rt.gui_address is not None and rt.gui_token is not None
            port = rt.gui_address[1]
            host = f"127.0.0.1:{port}"
            origin = f"http://{host}"
            ready = {
                "host": host,
                "origin": origin,
                "port": port,
                "workspace_url": f"{origin}/workspace",
                "token": rt.gui_token,
                "cookie_name": DEVICE_COOKIE,
                "platform": sys.platform,
                "runtime_mode": "compose_local_runtime",
                "transport_kind": rt.transport_kind,
                "sqlite_version": native_sqlite,
                "sqlite_stubbed": sqlite_wal_stub_applied,
                "native_sqlite_version": native_sqlite,
                "sqlite_wal_stub_applied": sqlite_wal_stub_applied,
                **_gil_fields(),
            }
            _serve_until_stopped(ready, stop_event, _watch_stdin)
    finally:
        _rmtree_strict(tmp_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
