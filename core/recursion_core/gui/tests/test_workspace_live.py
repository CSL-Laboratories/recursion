"""GV-3: the Classic-Chatbot workspace, live over a real loopback socket.

Covers the GUI registrant (``gui.hooks.register`` + ``Hooks.freeze``), the page-method path it binds
(``bind_page``), and ``LoopbackGUI`` serving ``/workspace``, its two assets and the JSON bridge on a
real 127.0.0.1 socket: the shared door's fail-closed refusals, live session and run dispatch
(bridged to ``run.*`` on a daemon with no sessions lane), the hard Stop through the control API's
Stop with Stop's reserved threads, S1 widget compilation through ``surface_ir`` and
``surface_render_plan`` with hostile payloads, and the CSP of the page and the assets.

Run: ``PYTHONPATH=core python -X utf8 -B -m unittest core/recursion_core/gui/tests/test_workspace_live.py``.
No provider, engine or network beyond the loopback socket is touched.
"""

from __future__ import annotations

import hmac
import http.client
import json
import re
import socket
import threading
import unittest

from recursion_core.control import hooks as control_hooks
from recursion_core.daemon.gui import MAX_REQUEST_THREADS, STOP_PATHS, LoopbackGUI
from recursion_core.gui import hooks as gui_hooks
from recursion_core.gui.client import ControlClient, ControlError
from recursion_core.gui.workspace import CSP_PAGE, PATHS
from recursion_core.gui.workspace_assets import APP_JS
from recursion_core.gui.workspace_ui import APP_CSS, PAGE_HTML

SECRET = "device-secret-for-this-test-only"
HOSTILE = "<script>alert(1)</script><img src=x onerror=alert(2)>"


def s1_doc(title="Fares by mode", cell="Bus"):
    target = {"width": 44, "height": 44}
    return {
        "version": "s1.widgets/1", "scope": "#workspace",
        "theme": {"background": "#ffffff", "text": "#1a1a1a", "large_text": "#595959", "ui": "#767676",
                  "large_pt": 18, "large_bold": False},
        "widgets": [
            {"type": "ComparisonTable", "id": "fares", "title": title, "live": "off",
             "columns": [{"id": "mode", "label": "Mode", "kind": "text", "action_id": "sort_mode", "target": target},
                         {"id": "fare", "label": "Fare", "kind": "number", "action_id": "sort_fare", "target": target}],
             "sort_key": "fare", "direction": "asc",
             "rows": [{"id": "r1", "cells": [cell, 2.5], "provenance": "https://transit.example.org/r1"}]},
            {"type": "DiffAndFormCard", "id": "change", "title": "Proposed change", "live": "polite",
             "added_lines": 3, "removed_lines": 1, "reversibility": "reversible", "controls": [],
             "actions": [{"type": "ActionButton", "label": "Apply", "action_id": "apply", "target": target}]},
        ],
    }


class FakeDaemon:
    """A minimal daemon: the GUI transport (routes, Stop) and ``DaemonControl.call`` (run.*; session.* optional)."""

    def __init__(self, *, sessions=False):
        self.sessions, self.lock = sessions, threading.Lock()
        self.calls, self.stops, self.prompts, self.runs, self.results = [], [], {}, {}, {}
        self.stop_state = "pending"

    def transport(self, method, path, body):
        with self.lock:
            self.calls.append((method, path))
        if (method, path) == ("GET", "/v1/routes"):
            return 200, json.dumps({"routes": [{"id": "engine:claude_code:subscription", "class": "engine",
                                                "engine": "claude_code", "configured": True, "maturity": "beta",
                                                "bars": {}, "blocker": ""}]}).encode()
        if (method, path) == ("POST", "/v1/runs/stop"):
            run_id = json.loads(body)["run_id"]
            with self.lock:
                self.stops.append(run_id)
            return 200, json.dumps({"code": "pending", "run_id": run_id, "state": self.stop_state}).encode()
        return 404, b'{"error": "not_found"}'

    def call(self, method, params):
        with self.lock:
            self.calls.append(("call", method))
            if method == "run.start":
                run_id = "run-%04d" % (len(self.runs) + 1)
                self.prompts[run_id] = params["prompt"]
                self.runs[run_id] = {"run_id": run_id, "engine": params["engine"], "state": "running",
                                     "tenant": params["tenant"]}
                return {"code": "started", "run_id": run_id, "run": dict(self.runs[run_id])}
            if method == "run.status":
                run = self.runs.get(params["run_id"])
                if run is None:
                    return {"code": "run_unknown", "run_id": params["run_id"]}
                answer = dict(run)
                if params["run_id"] in self.results:
                    answer["result"] = self.results[params["run_id"]]
                    answer["output"] = {"lines": [], "complete": True, "bytes": 0}
                return {"code": "ok", "run": answer}
            if method == "run.list":
                return {"code": "ok", "runs": [dict(r) for r in self.runs.values()]}
            if not self.sessions:
                return {"code": "method_unknown", "detail": method}
            if method == "session.list":
                return {"code": "ok", "sessions": [{"session_id": "ses-live1", "state": "idle", "turns": [],
                                                    "revision": 3}]}
            if method == "session.start":
                return {"code": "ok", "session": {"session_id": "ses-live2", "state": "live", "turns": [],
                                                  "revision": 1}, "turn_id": "turn-1"}
            return {"code": "unsupported", "detail": "not_implemented"}

    def finish(self, run_id, text):
        with self.lock:
            self.runs[run_id]["state"] = "ended"
            self.results[run_id] = {"status": "ok", "code": None, "text": text, "detail": "", "events": [
                {"kind": "usage", "source": "fixture", "data": {"spans": {"turn": {
                    "span": "turn", "input_tokens": {"value": 300}, "output_tokens": {"value": 120},
                    "cache_read_tokens": {"value": 700}, "cost_usd": {"value": 0.0123}}}}}]}


def door(env):
    offered = env.get("HTTP_AUTHORIZATION")
    return type(offered) is str and hmac.compare_digest(offered.encode(), ("Bearer " + SECRET).encode())


def composed_hooks():
    hooks = control_hooks.Hooks()
    gui_hooks.register(hooks)
    hooks.freeze()
    return hooks


class Live(unittest.TestCase):
    sessions = False

    def setUp(self):
        self.daemon = FakeDaemon(sessions=self.sessions)
        self.client = ControlClient(self.daemon.transport)
        gui_hooks.bind_page(self.client, self.daemon, composed_hooks())
        self.gui = LoopbackGUI(self.client, door, port=0).__enter__()
        self.port = self.gui.address[1]
        self.host = "127.0.0.1:%d" % self.port
        self.origin = "http://" + self.host

    def tearDown(self):
        self.gui.__exit__(None, None, None)

    def request(self, method, path, body=None, *, headers=None, auth=True, raw=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            sent = {"Host": self.host}
            if auth:
                sent["Authorization"] = "Bearer " + SECRET
            if method == "POST":
                sent.update({"Origin": self.origin, "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json"})
            sent.update(headers or {})
            data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
            if method == "POST":
                sent["Content-Length"] = str(len(data))
            for name, value in sent.items():
                if value is not None:
                    conn.putheader(name, value)
            conn.endheaders(data if method == "POST" else None)
            res = conn.getresponse()
            return res.status, {k.lower(): v for k, v in res.getheaders()}, res.read()
        finally:
            conn.close()

    def dispatch(self, op, params=None):
        status, headers, raw = self.request("POST", "/api/workspace/dispatch", {"op": op, "params": params or {}})
        self.assertEqual(headers["content-type"], "application/json; charset=utf-8")
        self.assertNotIn(b"<", raw)
        return status, json.loads(raw)


class HooksComposition(unittest.TestCase):
    def test_register_declares_only_the_page_methods_and_freezes(self):
        hooks = composed_hooks()
        self.assertEqual(hooks.page_methods(), gui_hooks.PAGE_METHODS)
        self.assertNotIn("run.stop", hooks.page_methods())  # Stop keeps its own path
        self.assertEqual(len(hooks.methods.registered()), 0)
        self.assertFalse(hooks.gate.enabled)
        with self.assertRaises(control_hooks.HookError):
            gui_hooks.register(hooks)  # frozen

    def test_the_shipped_composition_reaches_the_gui_registrant(self):
        self.assertIn("recursion_core.gui.hooks", control_hooks.REGISTRANTS)
        self.assertEqual(control_hooks.compose().page_methods(), gui_hooks.PAGE_METHODS)
        self.assertEqual(gui_hooks.WIDGET_COMPILER.__module__, "recursion_core.gui.workspace_widgets")

    def test_page_transport_allows_listed_methods_only_and_passes_the_rest_through(self):
        daemon, hooks = FakeDaemon(), composed_hooks()
        send = gui_hooks.page_transport(daemon.transport, daemon.call, hooks)
        status, raw = send("POST", "/v1/control", json.dumps({"method": "run.list", "params": {}}).encode())
        self.assertEqual((status, json.loads(raw)["code"]), (200, "ok"))
        for name in ("run.stop", "doctor", "approval.answer"):
            self.assertEqual(send("POST", "/v1/control", json.dumps({"method": name}).encode())[0], 404)
        for body in (b"", b"[]", b'{"method": 1}', b'{"method": "run.list", "params": []}', b'{"x": 1}'):
            self.assertEqual(send("POST", "/v1/control", body)[0], 400)
        self.assertEqual(send("GET", "/v1/routes", None)[0], 200)
        self.assertEqual(send("POST", "/v1/runs/stop", b'{"run_id": "run-1"}')[0], 200)
        self.assertEqual(gui_hooks.page_transport(daemon.transport, daemon.call, None)(
            "POST", "/v1/control", b'{"method": "run.list"}')[0], 404)

    def test_an_authorizer_refusal_is_the_answer_and_nothing_is_called(self):
        daemon, hooks = FakeDaemon(), control_hooks.Hooks()
        gui_hooks.register(hooks)
        hooks.set("authorize", lambda principal, method, params: "scope_refused" if principal.kind == "device" else None)
        hooks.freeze()
        status, raw = gui_hooks.page_transport(daemon.transport, daemon.call, hooks)(
            "POST", "/v1/control", b'{"method": "run.start", "params": {}}')
        self.assertEqual((status, json.loads(raw)["code"]), (200, "scope_refused"))
        self.assertEqual(daemon.calls, [])

    def test_the_transport_is_attached_once(self):
        client = ControlClient(FakeDaemon().transport)
        gui_hooks.bind_page(client, FakeDaemon(), composed_hooks())
        with self.assertRaises(ControlError):
            gui_hooks.bind_page(client, FakeDaemon(), composed_hooks())


class PageAndAssets(Live):
    def test_page_and_assets_carry_a_strict_csp_and_no_inline_code(self):
        status, headers, raw = self.request("GET", "/workspace", headers={"Sec-Fetch-Site": "none"})
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "text/html; charset=utf-8")
        csp = headers["content-security-policy"]
        self.assertEqual(csp, CSP_PAGE)
        for directive in ("default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'",
                          "frame-ancestors 'none'", "base-uri 'none'", "require-trusted-types-for 'script'"):
            self.assertIn(directive, csp)
        for loose in ("unsafe-inline", "unsafe-eval", "unsafe-hashes", "*", "http:", "https:", "data:"):
            self.assertNotIn(loose, csp)
        page = raw.decode("ascii")
        self.assertEqual(re.findall(r"<script\b[^>]*>", page), ['<script type="module" src="/workspace/app.js">'])
        self.assertIsNone(re.search(r"<script[^>]*>[^<]", page))
        self.assertIsNone(re.search(r"\son[a-z]+\s*=", page, re.I))
        self.assertNotIn("style=", page)
        self.assertNotRegex(page, r"https?://")
        for landmark in ('<aside class="rail"', '<header class="topbar"', '<main id="stream"', '<form class="composer"'):
            self.assertIn(landmark, page)
        for path, kind in (("/workspace/app.css", "text/css"), ("/workspace/app.js", "text/javascript")):
            status, headers, body = self.request("GET", path, headers={"Origin": self.origin,
                                                                       "Sec-Fetch-Site": "same-origin"})
            self.assertEqual((status, headers["content-type"].split(";")[0]), (200, kind))
            self.assertEqual(headers["cache-control"], "no-store")
            self.assertEqual(headers["x-content-type-options"], "nosniff")
            self.assertIn("default-src 'none'", headers["content-security-policy"])
            self.assertIn("frame-ancestors 'none'", headers["content-security-policy"])
            self.assertNotRegex(body.decode("ascii"), r"https?://|@import|url\(")

    def test_the_module_has_no_html_sink_and_every_asset_is_ascii(self):
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                     "srcdoc", "javascript:", "import(", "localhost"):
            self.assertNotIn(sink, APP_JS)
        self.assertIn("textContent", APP_JS)
        for text in (PAGE_HTML, APP_CSS, APP_JS):
            self.assertTrue(text.isascii())
            self.assertNotIn("\r", text)
        status, headers, raw = self.request("GET", "/api/workspace/bootstrap")
        self.assertEqual((status, headers["cache-control"]), (200, "no-store"))
        self.assertEqual({e["name"] for e in json.loads(raw)["engines"]},
                         {"claude_code", "codex", "opencode", "antigravity", "grok", "gemini_cli", "cursor", "pi", "hermes"})

    def test_existing_routes_keep_their_policy(self):
        status, headers, raw = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'none'", headers["content-security-policy"])
        self.assertNotIn("script-src 'self'", headers["content-security-policy"])
        self.assertNotIn(b"<script", raw)


class DoorRefusals(Live):
    def test_every_workspace_path_fails_closed_before_dispatch(self):
        for path in sorted(PATHS):
            method = "POST" if path.startswith("/api/workspace/") and path != "/api/workspace/bootstrap" else "GET"
            body = {"op": "run.list", "params": {}} if method == "POST" else None
            cases = [({"Host": "evil.example:%d" % self.port}, True, 403, b"host_not_allowed"),
                     ({"Host": "localhost:%d" % self.port}, True, 403, b"host_not_allowed"),
                     ({"Origin": "http://evil.example"}, True, 403, b"origin_not_allowed"),
                     ({"Origin": "null"}, True, 403, b"origin_not_allowed"),
                     ({"Sec-Fetch-Site": "cross-site"}, True, 403, b"cross_site_request"),
                     ({"Sec-Fetch-Site": "same-site"}, True, 403, b"cross_site_request"),
                     ({}, False, 401, b"device_not_authenticated")]
            if method == "POST":
                cases.append(({"Origin": None}, True, 403, b"origin_required"))
            for headers, auth, want, code in cases:
                with self.subTest(path=path, headers=headers, auth=auth):
                    status, got, raw = self.request(method, path, body, headers=headers, auth=auth)
                    self.assertEqual(status, want)
                    self.assertIn(code, raw)
                    self.assertIn("default-src 'none'", got["content-security-policy"])
        self.assertEqual(self.daemon.calls, [])

    def test_malformed_requests_are_refused_and_never_dispatched(self):
        for raw, headers, want in ((b"{", {}, 400), (b"[]", {}, 400), (b'{"op": "run.list", "op": "x"}', {}, 400),
                                   (b'{"op": "run.list", "extra": 1}', {}, 400), (b'{"op": "nope"}', {}, 400),
                                   (b'{"op": "run.list"}', {"Content-Type": "text/plain"}, 415),
                                   (b'{"op": "run.start", "params": {"engine": "nope", "prompt": "x"}}', {}, 400),
                                   (b'{"op": "run.start", "params": {"engine": "codex", "prompt": " "}}', {}, 400),
                                   (b'{"op": "run.status", "params": {"run_id": "../etc"}}', {}, 400)):
            with self.subTest(raw=raw):
                self.assertEqual(self.request("POST", "/api/workspace/dispatch", raw=raw, headers=headers)[0], want)
        self.assertEqual(self.request("GET", "/api/workspace/dispatch")[0], 405)
        self.assertEqual(self.request("POST", "/workspace", raw=b"{}")[0], 405)
        self.assertEqual([c for c in self.daemon.calls if c[0] == "call"], [])

    def test_a_body_cut_short_is_refused_and_never_parsed(self):
        head = ("POST /api/workspace/stop HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nSec-Fetch-Site: same-origin\r\n"
                "Authorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: 200\r\n\r\n"
                % (self.host, self.origin, SECRET)).encode()
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as sock:
            sock.sendall(head + b'{"run_id": "run-12')
            sock.shutdown(socket.SHUT_WR)
            reply = b""
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                reply += part
        self.assertTrue(reply.startswith(b"HTTP/1.0 400") or reply.startswith(b"HTTP/1.1 400"), reply[:40])
        self.assertEqual(self.daemon.stops, [])


class Dispatch(Live):
    def test_bootstrap_lists_live_routes_and_labels_the_catalogue(self):
        status, _, raw = self.request("GET", "/api/workspace/bootstrap")
        data = json.loads(raw)
        self.assertEqual(status, 200)
        self.assertTrue(data["connection"]["live"])
        engines = {e["name"]: e for e in data["engines"]}
        self.assertEqual(sorted(engines), sorted(("claude_code", "codex", "opencode", "antigravity", "grok",
                                                  "gemini_cli", "cursor", "pi", "hermes")))
        self.assertEqual((engines["claude_code"]["source"], engines["claude_code"]["configured"]), ("route", True))
        self.assertEqual((engines["codex"]["source"], engines["codex"]["configured"]), ("catalogue", False))
        self.assertNotEqual(engines["claude_code"]["family"], engines["gemini_cli"]["family"])
        self.assertEqual(data["sessions"]["mode"], "bridged")
        self.assertEqual(self.request("GET", "/api/workspace/bootstrap?x=1")[0], 400)

    def test_sessions_bridge_to_runs_and_keep_their_state_visible(self):
        status, started = self.dispatch("session.start", {"engine": "claude_code", "prompt": "Plan the refactor"})
        self.assertEqual((status, started["mode"], started["code"]), (200, "bridged", "started"))
        first, session_id = started["run_id"], started["session"]["session_id"]
        self.assertRegex(session_id, r"^ses-[A-Za-z0-9_-]{1,60}$")
        self.assertEqual(self.daemon.prompts[first], "Plan the refactor")
        self.daemon.finish(first, "Split it in two.\n\n```diff\n--- a/x.py\n+++ b/x.py\n@@ -1 +1 @@\n-a\n+b\n```")
        _, done = self.dispatch("run.status", {"run_id": first})
        self.assertEqual((done["state"], done["live"]), ("ended", False))
        self.assertIn("+++ b/x.py", done["text"])
        self.assertEqual((done["usage"]["output_tokens"], done["usage"]["cache_hit_pct"]), (120, 70.0))
        _, turned = self.dispatch("session.turn", {"session_id": session_id, "engine": "codex", "prompt": "Now write tests"})
        second = turned["run_id"]
        self.assertNotEqual(first, second)
        self.assertIn("Plan the refactor", self.daemon.prompts[second])
        self.assertIn("Split it in two.", self.daemon.prompts[second])
        self.assertTrue(self.daemon.prompts[second].endswith("Now write tests"))
        _, listed = self.dispatch("session.list")
        session = next(s for s in listed["sessions"] if s["session_id"] == session_id)
        self.assertEqual([t["run_id"] for t in session["turns"]], [first, second])
        self.assertEqual(session["state"], "live")
        _, runs = self.dispatch("run.list")
        self.assertEqual({r["run_id"] for r in runs["runs"]}, {first, second})

    def test_cross_family_subagents_are_linked_to_their_parent(self):
        _, parent = self.dispatch("run.start", {"engine": "claude_code", "prompt": "Write the patch"})
        _, child = self.dispatch("subagent.spawn", {"engine": "gemini_cli", "prompt": "Review the patch",
                                                    "parent_run_id": parent["run_id"]})
        self.assertEqual(child["code"], "started")
        _, lineage = self.dispatch("lineage")
        rows = {r["run_id"]: r for r in lineage["lineage"]}
        self.assertEqual(rows[child["run_id"]]["parent_run_id"], parent["run_id"])
        self.assertEqual((rows[child["run_id"]]["role"], rows[child["run_id"]]["family"]), ("subagent", "google"))
        _, status = self.dispatch("run.status", {"run_id": parent["run_id"]})
        self.assertEqual(status["lineage"]["children"], [child["run_id"]])
        self.assertEqual(self.dispatch("subagent.spawn", {"engine": "codex", "prompt": "x"})[0], 400)

    def test_hard_stop_goes_through_the_control_api_and_pending_reads_pending(self):
        _, run = self.dispatch("run.start", {"engine": "claude_code", "prompt": "Long job"})
        status, _, raw = self.request("POST", "/api/workspace/stop", {"run_id": run["run_id"]})
        self.assertEqual(status, 400)  # no confirmation: nothing sent
        self.assertEqual(self.daemon.stops, [])
        status, _, raw = self.request("POST", "/api/workspace/stop", {"run_id": run["run_id"], "confirm": "explicit"})
        answer = json.loads(raw)
        self.assertEqual((status, answer["state"], answer["sent"]), (200, "pending", True))
        self.assertEqual(self.daemon.stops, [run["run_id"]])
        self.assertIn(("POST", "/v1/runs/stop"), self.daemon.calls)
        self.daemon.stop_state = "stopped"
        _, again = self.dispatch("run.stop", {"run_id": run["run_id"], "confirm": "explicit"})
        self.assertEqual(again["state"], "stopped")
        status, _, raw = self.request("POST", "/api/workspace/stop", {"run_id": "bad id", "confirm": "explicit"})
        self.assertEqual((status, json.loads(raw)["sent"]), (200, False))
        self.assertEqual(self.daemon.stops, [run["run_id"], run["run_id"]])

    def test_the_workspace_stop_has_stop_reserved_threads(self):
        self.assertEqual(STOP_PATHS, frozenset({"/stop", "/api/workspace/stop"}))
        server, fillers = self.gui.server, [object() for _ in range(MAX_REQUEST_THREADS)]
        with server._gate:
            for filler in fillers:
                server._working[filler] = False
        busy, stop = object(), object()
        try:
            with server._gate:
                server._reading[busy] = None
                server._reading[stop] = None
            self.assertFalse(server.headers_read(busy, "POST", "/api/workspace/dispatch"))
            self.assertTrue(server.headers_read(stop, "POST", "/api/workspace/stop"))
        finally:
            with server._gate:
                for item in (*fillers, busy, stop):
                    server._working.pop(item, None)
                    server._reading.pop(item, None)

    def test_concurrent_turns_keep_every_session(self):
        out, errors = [], []

        def start(n):
            try:
                out.append(self.dispatch("session.start", {"engine": "codex", "prompt": "task %d" % n})[1])
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)
        threads = [threading.Thread(target=start, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(errors, [])
        self.assertEqual(len({a["session"]["session_id"] for a in out}), 8)
        self.assertEqual(len({a["run_id"] for a in out}), 8)

    def test_concurrent_bridged_turns_cap_max_turns_and_keep_unique_ids(self):
        _, started = self.dispatch("session.start", {"engine": "claude_code", "prompt": "seed"})
        session_id = started["session"]["session_id"]
        bridge = self.gui.server.get_app()._workspace.bridge
        with bridge._lock:
            kept = bridge._sessions[session_id]
            while len(kept["turns"]) < 124:
                n = len(kept["turns"]) + 1
                kept["turns"].append({
                    "turn_id": "turn-ws%d" % n, "run_id": "run-seed-%d" % n, "engine": "claude_code",
                    "prompt": "p%d" % n, "context_turns": 0, "answer": "a", "started_at": 1.0, "state": "ended",
                })
            kept["_turn_seq"] = len(kept["turns"])
        barrier = threading.Barrier(10)
        out, errors = [], []

        def turn(i):
            try:
                barrier.wait(timeout=10)
                out.append(self.dispatch("session.turn", {"session_id": session_id, "engine": "codex",
                                                          "prompt": "race %d" % i})[1])
            except Exception as exc:  # noqa: BLE001 - reported below
                errors.append(exc)
        threads = [threading.Thread(target=turn, args=(i,)) for i in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(errors, [])
        started_replies = [a for a in out if a.get("code") == "started"]
        limited_replies = [a for a in out if a.get("detail") == "turn_limit"]
        self.assertEqual(len(started_replies), 4)
        self.assertEqual(len(limited_replies), 6)
        _, listed = self.dispatch("session.list")
        session = next(s for s in listed["sessions"] if s["session_id"] == session_id)
        self.assertEqual(len(session["turns"]), 128)
        self.assertEqual(len({t["turn_id"] for t in session["turns"]}), 128)
        self.assertNotIn("_inflight", session)
        self.assertNotIn("_turn_seq", session)

    def test_reloaded_lineage_subagents_remain_visible_for_stop_targeting(self):
        _, started = self.dispatch("session.start", {"engine": "claude_code", "prompt": "Build module"})
        parent_id, session_id = started["run_id"], started["session"]["session_id"]
        _, child = self.dispatch("subagent.spawn", {"engine": "gemini_cli", "prompt": "Audit module",
                                                    "parent_run_id": parent_id, "session_id": session_id})
        status, _, raw = self.request("GET", "/api/workspace/bootstrap")
        self.assertEqual(status, 200)
        boot = json.loads(raw)
        lineage = {row["run_id"]: row for row in boot["lineage"]}
        self.assertIn(child["run_id"], lineage)
        self.assertEqual(lineage[child["run_id"]]["parent_run_id"], parent_id)
        self.assertEqual(lineage[child["run_id"]]["session_id"], session_id)
        self.assertIn(lineage[child["run_id"]]["state"], ("starting", "running", "pending", "stop_pending"))
        # Verify bootstrap hydrates S.lineage before threadFromSession and liveRuns traverses lineage children
        self.assertLess(APP_JS.index("for (const row of d.lineage || [])"),
                        APP_JS.index("const t = threadFromSession(s);"))
        self.assertIn("lineageChildren(x.run_id)", APP_JS)
        self.assertIn("row.session_id === t.id", APP_JS)
        self.assertIn("stop_pending", APP_JS)
        # Verify active pollers rebind to recreated thread views and paint cached state immediately
        self.assertIn("polls: new Map()", APP_JS)
        self.assertIn("existing.view = view;", APP_JS)
        self.assertIn("paint(slot.view, st);", APP_JS)
        # Verify Stop confirmation binds threadId + runs and send() preserves navigation if user switches threads
        self.assertIn("function sameArmed(ids)", APP_JS)
        self.assertIn("S.stopArmed = { timer, threadId, runs };", APP_JS)
        self.assertIn("stillViewing = S.current === startThreadId && view.content.isConnected;", APP_JS)
        self.assertIn("if (slot.view && slot.view.content.isConnected)", APP_JS)
        self.assertIn('querySelectorAll("details.tool[open]")', APP_JS)
        self.assertIn('"data-tool-key"', APP_JS)
        self.assertIn("if (stillViewing || wasOnPending) S.current = t.id;", APP_JS)
        # Verify pending new-thread queue, reopened view reconciliation, and key-preserving turn merges
        self.assertIn("pendingSeq: 0", APP_JS)
        self.assertIn("const prevWait = thread.queue || Promise.resolve(thread.id);", APP_JS)
        self.assertIn("function findTurn(turns, turnId, runId)", APP_JS)
        self.assertIn("function mergeTurns(prevTurns, nextTurns)", APP_JS)
        self.assertIn("if (reopened) openThread(t.id);", APP_JS)
        self.assertIn("const cur = (t && S.threads.get(t.id)) || t;", APP_JS)

    def test_codex_app_server_notifications_stream_text_tools_and_usage(self):
        from recursion_core.gui.workspace_stream import read_stream
        lines = [
            json.dumps({"method": "item/started", "params": {
                "item": {"id": "cmd-1", "type": "commandExecution", "command": "pytest -q"}}}),
            json.dumps({"method": "item/completed", "params": {
                "item": {"id": "cmd-1", "type": "commandExecution", "aggregatedOutput": "12 passed", "exitCode": 0}}}),
            json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "m-1", "delta": "Checking "}}),
            json.dumps({"method": "item/completed", "params": {
                "item": {"id": "m-1", "type": "agentMessage", "text": "Checking done: 12 passed."}}}),
            json.dumps({"method": "item/agentMessage/delta", "params": {"itemId": "m-2", "delta": "Still streaming"}}),
            json.dumps({"method": "thread/tokenUsage/updated", "params": {"tokenUsage": {
                "last": {"inputTokens": 400, "outputTokens": 55, "cachedInputTokens": 300,
                         "cacheWriteInputTokens": 20}}}}),
        ]
        got = read_stream({"lines": lines, "complete": False})
        self.assertEqual(got["text"], "Checking done: 12 passed.\n\nStill streaming")
        self.assertEqual(len(got["tools"]), 1)
        self.assertEqual((got["tools"][0]["id"], got["tools"][0]["status"], got["tools"][0]["output"]),
                         ("cmd-1", "done", "12 passed"))
        self.assertEqual(got["usage"], {"input_tokens": 400, "output_tokens": 55,
                                        "cache_read_tokens": 300, "cache_write_tokens": 20})

    def test_overlapping_50_line_output_tails_preserve_earlier_text_and_tools(self):
        _, started = self.dispatch("run.start", {"engine": "codex", "prompt": "long stream"})
        run_id = started["run_id"]
        all_lines = [
            json.dumps({"method": "item/started", "params": {
                "item": {"id": "cmd-early", "type": "commandExecution", "command": "git status"}}}),
            json.dumps({"method": "item/completed", "params": {
                "item": {"id": "cmd-early", "type": "commandExecution", "aggregatedOutput": "clean", "exitCode": 0}}}),
        ]
        for i in range(65):
            all_lines.append(json.dumps({"method": "item/agentMessage/delta",
                                         "params": {"itemId": "m-long", "delta": "w%02d " % i}}))
        # First poll returns lines [0:50]; second poll returns sliding tail [17:67] overlapping 33 lines
        self.daemon.runs[run_id]["output"] = {"lines": all_lines[:50], "complete": False}
        _, first = self.dispatch("run.status", {"run_id": run_id})
        self.assertEqual(len(first["tools"]), 1)
        self.assertTrue(first["text"].startswith("w00 w01 "))
        self.daemon.runs[run_id]["output"] = {"lines": all_lines[17:67], "complete": True}
        _, second = self.dispatch("run.status", {"run_id": run_id})
        self.assertEqual(len(second["tools"]), 1)
        self.assertEqual(second["tools"][0]["id"], "cmd-early")
        expected = "".join("w%02d " % i for i in range(65))
        self.assertEqual(second["text"], expected)
        self.assertEqual(second["stream_lines"], 67)

    def test_overlapping_bridged_turns_preserve_admission_order(self):
        _, started = self.dispatch("session.start", {"engine": "claude_code", "prompt": "turn one"})
        session_id = started["session"]["session_id"]
        bridge = self.gui.server.get_app()._workspace.bridge
        orig_start = bridge._start_run
        turn2_entered = threading.Event()
        release_turn2 = threading.Event()

        def gated_start(engine, prompt, key, **kw):
            if kw.get("title") == "turn two":
                turn2_entered.set()
                self.assertTrue(release_turn2.wait(timeout=10))
            return orig_start(engine, prompt, key, **kw)

        bridge._start_run = gated_start
        t2_out, t2_err = [], []

        def run_t2():
            try:
                t2_out.append(self.dispatch("session.turn", {"session_id": session_id, "engine": "codex",
                                                             "prompt": "turn two"})[1])
            except Exception as exc:  # noqa: BLE001 - asserted below
                t2_err.append(exc)

        worker = threading.Thread(target=run_t2)
        worker.start()
        try:
            self.assertTrue(turn2_entered.wait(timeout=10))
            _, t3 = self.dispatch("session.turn", {"session_id": session_id, "engine": "codex",
                                                   "prompt": "turn three"})
            self.assertEqual(t3["turn"]["turn_id"], "turn-ws3")
            # Turn 3 finishes before Turn 2 even completes startup, yet Turn 2 holds index 1.
            self.assertEqual([t["turn_id"] for t in t3["session"]["turns"]],
                             ["turn-ws1", "turn-ws2", "turn-ws3"])
        finally:
            release_turn2.set()
            worker.join(timeout=10)
            bridge._start_run = orig_start

        self.assertEqual(t2_err, [])
        self.assertEqual(len(t2_out), 1)
        self.assertEqual(t2_out[0]["turn"]["turn_id"], "turn-ws2")
        _, status = self.dispatch("session.status", {"session_id": session_id})
        self.assertEqual([(t["turn_id"], t["prompt"]) for t in status["session"]["turns"]],
                         [("turn-ws1", "turn one"), ("turn-ws2", "turn two"), ("turn-ws3", "turn three")])
        # Turn 4's bridged context prompt must present turns 1, 2, 3 in submission order.
        full, count = bridge._context_prompt(bridge._bridged(session_id), "turn four")
        self.assertEqual(count, 3)
        self.assertLess(full.index("User: turn one"), full.index("User: turn two"))
        self.assertLess(full.index("User: turn two"), full.index("User: turn three"))


class LiveSessions(Live):
    sessions = True

    def test_a_daemon_with_sessions_is_used_as_it_is(self):
        _, listed = self.dispatch("session.list")
        self.assertEqual(listed["mode"], "live")
        self.assertIn("ses-live1", [s["session_id"] for s in listed["sessions"]])
        _, started = self.dispatch("session.start", {"engine": "claude_code", "prompt": "hello"})
        self.assertEqual((started["mode"], started["answer"]["session"]["session_id"]), ("live", "ses-live2"))
        self.assertNotIn(("call", "run.start"), self.daemon.calls)


class NoPagePath(unittest.TestCase):
    def test_an_unattached_client_reads_as_unsupported_never_as_a_start(self):
        daemon = FakeDaemon()
        client = ControlClient(daemon.transport)  # no bind_page: today's daemon transport
        with LoopbackGUI(client, door, port=0) as gui:
            conn = http.client.HTTPConnection("127.0.0.1", gui.address[1], timeout=10)
            body = json.dumps({"op": "session.start", "params": {"engine": "codex", "prompt": "hi"}})
            host = "127.0.0.1:%d" % gui.address[1]
            conn.request("POST", "/api/workspace/dispatch", body, {
                "Host": host, "Origin": "http://" + host, "Authorization": "Bearer " + SECRET,
                "Content-Type": "application/json"})
            answer = json.loads(conn.getresponse().read())
            conn.close()
        self.assertEqual((answer["mode"], answer["code"], answer["detail"]),
                         ("bridged", "unsupported", "page_methods_not_attached"))
        self.assertEqual(daemon.runs, {})


class HostileWidgets(Live):
    VARIANTS = (HOSTILE, "\uff1cscript\uff1ealert(1)", "javascript:alert(1)", "x onerror=alert(1)",
                "Click \u202eevil", "approved")

    def test_hostile_titles_are_refused_with_a_path_and_never_echoed(self):
        for hostile in self.VARIANTS:
            with self.subTest(hostile=hostile):
                status, answer = self.dispatch("surface.compile", {"doc": s1_doc(title=hostile)})
                self.assertEqual((status, answer["code"], answer["stage"]), (200, "refused", "admission"))
                self.assertTrue(answer["detail"].startswith("$.widgets[0].title"), answer["detail"])
                flat = json.dumps(answer, ensure_ascii=False)
                self.assertNotIn(hostile, flat)
                for word in ("<", ">", "onerror", "alert", "javascript:", "\uff1c", "\u202e", "approved"):
                    self.assertNotIn(word, flat)

    def test_an_admitted_document_compiles_into_inert_nodes_and_a_render_plan(self):
        _, answer = self.dispatch("surface.compile", {"doc": s1_doc(cell="&lt;b&gt; plain"),
                                                      "viewport": {"width": 800, "height": 600, "dpr_milli": 2000}})
        self.assertEqual(answer["code"], "ok")
        tags = set()

        def walk(node):
            tags.add(node["tag"])
            self.assertEqual(set(node), {"tag", "text", "attrs", "aria", "children"})
            for name in node["attrs"]:
                self.assertTrue(name.startswith("data-") or name == "type", name)
            for kid in node["children"]:
                walk(kid)
        for node in answer["nodes"]:
            walk(node)
        self.assertLessEqual(tags, {"section", "h2", "p", "table", "tr", "th", "td", "button", "output"})
        plan = answer["plan"]
        self.assertEqual((plan["schema"], plan["target"]), ("surface_render_plan.v1", "canvas2d"))
        self.assertEqual(plan["viewport"], {"width": 800, "height": 600, "dpr_milli": 2000})
        self.assertLessEqual({c["kind"] for c in plan["commands"]},
                             {"fill_rect", "stroke_rect", "text_run", "bar_series", "diff_row"})
        self.assertIn("&lt;b&gt; plain", json.dumps(answer["nodes"]))  # text, shown as text

    def test_agent_answers_with_markup_and_hostile_widgets_stay_text(self):
        _, run = self.dispatch("run.start", {"engine": "claude_code", "prompt": "Show fares"})
        good, bad = json.dumps(s1_doc()), json.dumps(s1_doc(title=HOSTILE))
        text = "Here you go " + HOSTILE + "\n\n```s1\n" + good + "\n```\n\n```s1.widgets\n" + bad + "\n```"
        self.daemon.finish(run["run_id"], text)
        status, headers, raw = self.request("POST", "/api/workspace/dispatch",
                                            {"op": "run.status", "params": {"run_id": run["run_id"]}})
        self.assertEqual(status, 200)
        for needle in (b"<script", b"<img", b"<", b">"):
            self.assertNotIn(needle, raw)
        answer = json.loads(raw)
        self.assertEqual(answer["text"], "Here you go " + HOSTILE)  # the same characters, for textContent
        self.assertEqual([w["code"] for w in answer["widgets"]], ["ok", "refused"])
        self.assertIn("default-src 'none'", headers["content-security-policy"])


if __name__ == "__main__":
    unittest.main()
