"""UI-TEST-1 browser leg: the loopback servers the Playwright checks drive (started by run_ui_e2e.mjs).

* A static server on 127.0.0.1 serves ``desktop/ui/`` byte for byte under ``/ui/`` (nothing of it is edited), plus
  two pages that exist only in memory: ``/ui/__harness_live.html``, the shipped ``index.html`` with one more module
  script after ``js/app.js`` (its CSP meta, ``connect-src 'none'`` included, is the shipped one), and that script,
  which detaches the inert boot's listeners by cloning the body and calls the unmodified exported
  ``startWindow(document, transport)`` with a transport whose every call goes to the page's
  ``__recursionControlCall`` binding (the Playwright side answers it). ``/harness/csrf.html`` is a page of this
  other origin that posts a Stop form to the GUI.
* On Linux, the real loopback GUI (``daemon/gui.py`` ``LoopbackGUI`` with ``gui/surface.py``) on its own port, with
  the real ``DeviceDoor`` (a token file at 0600 in a 0700 folder of this run) and a ``ControlClient`` over a scripted
  transport: routes, O7 answers and Stops answered here and counted. ``POST /harness/mode`` switches it between
  ``normal``, ``offline`` (every call is control_api_unavailable) and ``hostile`` (markup, a non-string sign-in and
  an 80-deep answer); ``GET /harness/state`` reads the counts. Off Linux the GUI is not started (U1.x are pinned
  NOT_APPLICABLE on win32, and NOT_RUN pillar_absent on darwin until CHECK4_darwin_daemon).

It prints one JSON line (the ports and the device token) and serves until stdin closes. Standard library only;
not a test module (``ci_gate.py`` collects ``test_*.py`` only, and none stands in this folder).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
UI = REPO / "desktop" / "ui"
CORE = REPO / "core"
LIVE_PAGE, LIVE_SCRIPT = "/ui/__harness_live.html", "/ui/__harness_live.js"
CSRF_PAGE, STATE, MODE = "/harness/csrf.html", "/harness/state", "/harness/mode"
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8"}
APP_TAG = '<script type="module" src="js/app.js"></script>'
LIVE_JS = (
    'import { startWindow } from "./js/app.js";\n'
    "// The inert boot of app.js has run; a clone of the body carries none of its listeners.\n"
    "document.body.replaceWith(document.body.cloneNode(true));\n"
    "const bridge = Object.freeze({\n"
    '  kind: "bridge",\n'
    "  call(method, params) {\n"
    "    return globalThis.__recursionControlCall(method, params === undefined ? null : params);\n"
    "  },\n"
    "});\n"
    "globalThis.__recursionLive = startWindow(document, bridge);\n"
)
HOSTILE = "<script>window.__xss=1</script><img src=x onerror=window.__xss=2>"


def deep(levels: int, leaf):
    value = leaf
    for _ in range(levels):
        value = {"next": value}
    return value


def live_page() -> bytes:
    """The shipped index.html byte for byte, with its line ends as the checkout wrote them, plus one module."""
    index = (UI / "index.html").read_bytes()
    tag = APP_TAG.encode("ascii")
    if index.count(tag) != 1:
        raise SystemExit("desktop/ui/index.html no longer loads js/app.js as one module script")
    return index.replace(tag, tag + b'\n<script type="module" src="__harness_live.js"></script>')


class ScriptedControl:
    """The control API the GUI's ControlClient reaches, scripted here; every Stop asked is counted."""

    def __init__(self) -> None:
        self.mode, self.stops, self.calls = "normal", [], []
        self._lock = threading.Lock()

    def __call__(self, method, path, body):
        with self._lock:
            self.calls.append((method, path))
            mode = self.mode
            if path == "/v1/runs/stop":
                self.stops.append(json.loads(body or b"{}").get("run_id"))
        if mode == "offline":
            raise ConnectionRefusedError("control_api_unavailable")
        if path == "/v1/routes":
            blocker = HOSTILE if mode == "hostile" else ""
            routes = [{"id": "engine:codex", "class": "engine", "maturity": "beta", "bars": {}, "configured": True,
                       "blocker": blocker, "sign_in": 123 if mode == "hostile" else "subscription"}]
            return 200, json.dumps({"routes": routes}).encode()
        if path == "/v1/operator":
            command = json.loads(body).get("command")
            answer = {"api_version": "o7.operator.v0", "command": command, "status_code": "ok",
                      "visibility": {"uncertainty": "none", "refusal": "none", "stale_data": "fresh",
                                     "reconciliation": "not_needed"},
                      "result": {"order_submitted": False}}
            if mode == "hostile":
                answer["result"]["detail"] = deep(80, HOSTILE)
            return 200, json.dumps(answer).encode()
        if path == "/v1/runs/stop":
            return 200, json.dumps({"code": "stopped", "state": "stopped"}).encode()
        return 404, json.dumps({"error": "unknown"}).encode()


def static_handler(control: ScriptedControl | None, gui_port: int | None):
    page = live_page()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):  # the run's own log keeps nothing of each request
            pass

        def send(self, status: int, body: bytes, kind: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urlsplit(self.path).path
            if path == LIVE_PAGE:
                return self.send(200, page, TYPES[".html"])
            if path == LIVE_SCRIPT:
                return self.send(200, LIVE_JS.encode(), TYPES[".js"])
            if path == STATE:
                state = {"mode": None, "stops": [], "calls": 0} if control is None else {
                    "mode": control.mode, "stops": list(control.stops), "calls": len(control.calls)}
                return self.send(200, json.dumps(state).encode(), "application/json")
            if path == CSRF_PAGE and gui_port is not None:
                form = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>other origin</title>'
                        '</head><body><form id="f" method="POST" action="http://127.0.0.1:%d/stop">'
                        '<input name="run_id" value="run-csrf"><input name="confirm" value="explicit">'
                        '<button id="go" type="submit">go</button></form></body></html>' % gui_port)
                return self.send(200, form.encode(), TYPES[".html"])
            if path.startswith("/ui/"):
                target = (UI / path[len("/ui/"):]).resolve()
                if UI.resolve() in target.parents and target.is_file():
                    return self.send(200, target.read_bytes(), TYPES.get(target.suffix, "application/octet-stream"))
            return self.send(404, b"not here", "text/plain")

        def do_POST(self):
            path = urlsplit(self.path).path
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length) if 0 < length <= 4096 else b""
            if path == MODE and control is not None:
                mode = body.decode("ascii", "replace").strip()
                if mode in ("normal", "offline", "hostile"):
                    control.mode = mode
                    return self.send(200, b"ok", "text/plain")
            return self.send(404, b"not here", "text/plain")

    return Handler


def start_gui(runtime: Path):
    """The real loopback GUI with the real device door, on Linux only; (gui, door, control) or Nones."""
    if not sys.platform.startswith("linux"):
        return None, None, None
    sys.path.insert(0, str(CORE))
    from recursion_core.daemon.control_adapter import DeviceDoor
    from recursion_core.daemon.gui import LoopbackGUI
    from recursion_core.gui.client import ControlClient

    control = ScriptedControl()
    door = DeviceDoor(runtime / "recursion")
    gui = LoopbackGUI(ControlClient(control), door, port=0).__enter__()
    return gui, door, control


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="harness_bridge")
    parser.add_argument("--no-gui", action="store_true")
    args = parser.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="rc-ui-e2e-") as folder:
        runtime = Path(folder)
        os.chmod(runtime, 0o700)
        gui, door, control = (None, None, None) if args.no_gui else start_gui(runtime)
        gui_port = None if gui is None else gui.address[1]
        server = ThreadingHTTPServer(("127.0.0.1", 0), static_handler(control, gui_port))
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
        token = None
        if door is not None:
            token = (runtime / "recursion" / "gui-device-token").read_text(encoding="ascii").strip()
        print(json.dumps({"ui_port": server.server_address[1], "gui_port": gui_port, "token": token,
                          "platform": sys.platform}), flush=True)
        try:
            sys.stdin.read()  # serve until the runner closes stdin
        finally:
            server.shutdown()
            server.server_close()
            if gui is not None:
                gui.__exit__(None, None, None)
            if door is not None:
                door.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
