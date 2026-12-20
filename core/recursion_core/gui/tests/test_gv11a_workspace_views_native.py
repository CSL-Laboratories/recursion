"""GV-11a Track 2: native /workspace/{sanitize,model,views}.js ES module serving & parity."""

from __future__ import annotations

import hmac
import http.client
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from recursion_core.daemon.gui import LoopbackGUI
from recursion_core.gui import workspace_views, workspace_views_core
from recursion_core.gui.client import ControlClient
from recursion_core.gui.workspace import CSP_ASSET, PATHS
from recursion_core.gui.workspace_assets import APP_JS
from recursion_core.gui.workspace_views import MODEL_JS, SANITIZE_JS, VIEWS_JS

REPO_ROOT = Path(__file__).resolve().parents[4]
DESKTOP_JS_DIR = REPO_ROOT / "desktop" / "ui" / "js"
SECRET = "gv11a-workspace-views-native-token"
FORBIDDEN_SINKS = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "srcdoc",
    "javascript:",
    "import(",
    "localhost",
)
REEXPORT_LINE = 'export { renderTranscript } from "/workspace/views.js";'


def _door(env: dict) -> bool:
    offered = env.get("HTTP_AUTHORIZATION")
    return type(offered) is str and hmac.compare_digest(
        offered.encode("ascii"),
        f"Bearer {SECRET}".encode("ascii"),
    )


def _dummy_transport(method: str, path: str, body: bytes | None):
    if (method, path) == ("GET", "/v1/routes"):
        return 200, b'{"routes": []}'
    return 404, b'{"error": "not_found"}'


class NativeWorkspaceViewsTests(unittest.TestCase):
    def _request(
        self,
        port: int,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        auth: bool = True,
        body: bytes = b"",
    ) -> tuple[int, dict[str, str], bytes]:
        host = f"127.0.0.1:{port}"
        origin = f"http://{host}"
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            sent: dict[str, str] = {"Host": host}
            if auth:
                sent["Authorization"] = f"Bearer {SECRET}"
            if method == "POST":
                sent.update({
                    "Origin": origin,
                    "Sec-Fetch-Site": "same-origin",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body)),
                })
            if headers:
                sent.update(headers)
            for k, v in sent.items():
                conn.putheader(k, v)
            conn.endheaders(body if method == "POST" else None)
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        finally:
            conn.close()

    def test_parity_ascii_lf_and_zero_forbidden_sinks(self) -> None:
        self.assertEqual(workspace_views_core.__all__, ("SANITIZE_JS", "MODEL_JS"))
        self.assertEqual(workspace_views.__all__, ("SANITIZE_JS", "MODEL_JS", "VIEWS_JS"))
        self.assertIs(workspace_views.SANITIZE_JS, workspace_views_core.SANITIZE_JS)
        self.assertIs(workspace_views.MODEL_JS, workspace_views_core.MODEL_JS)

        for name, mod_text in (
            ("sanitize.js", SANITIZE_JS),
            ("model.js", MODEL_JS),
            ("views.js", VIEWS_JS),
        ):
            disk_path = DESKTOP_JS_DIR / name
            disk_bytes = disk_path.read_bytes()
            disk_text = disk_path.read_text(encoding="utf-8")
            with self.subTest(module=name):
                self.assertEqual(mod_text, disk_text)
                self.assertEqual(mod_text.encode("ascii"), disk_bytes)
                self.assertTrue(mod_text.isascii())
                self.assertNotIn("\r", mod_text)
                for sink in FORBIDDEN_SINKS:
                    self.assertNotIn(sink, mod_text)
                self.assertIsNone(re.search(r"https?://|@import|url\(", mod_text))

        self.assertIn(REEXPORT_LINE, APP_JS)
        self.assertTrue(APP_JS.isascii())
        self.assertNotIn("\r", APP_JS)
        for sink in FORBIDDEN_SINKS:
            self.assertNotIn(sink, APP_JS)

        for route in ("/workspace/sanitize.js", "/workspace/model.js", "/workspace/views.js"):
            self.assertIn(route, PATHS)

    def test_live_loopback_gui_serves_native_view_modules_behind_device_door(self) -> None:
        client = ControlClient(_dummy_transport)
        with LoopbackGUI(client, _door, port=0) as gui:
            port = gui.address[1]
            origin = f"http://127.0.0.1:{port}"
            same_origin = {"Origin": origin, "Sec-Fetch-Site": "same-origin"}

            for route, name, expected in (
                ("/workspace/sanitize.js", "sanitize.js", SANITIZE_JS),
                ("/workspace/model.js", "model.js", MODEL_JS),
                ("/workspace/views.js", "views.js", VIEWS_JS),
            ):
                with self.subTest(route=route):
                    status, hdrs, raw = self._request(port, "GET", route, headers=same_origin)
                    self.assertEqual(status, 200)
                    self.assertEqual(hdrs["content-type"], "text/javascript; charset=utf-8")
                    self.assertEqual(hdrs["content-security-policy"], CSP_ASSET)
                    self.assertEqual(hdrs["x-content-type-options"], "nosniff")
                    self.assertEqual(hdrs["cache-control"], "no-store")
                    self.assertEqual(hdrs["referrer-policy"], "same-origin")
                    self.assertEqual(hdrs["x-frame-options"], "DENY")
                    self.assertEqual(hdrs["cross-origin-resource-policy"], "same-origin")
                    self.assertEqual(hdrs["cross-origin-opener-policy"], "same-origin")
                    self.assertEqual(raw, expected.encode("ascii"))
                    self.assertEqual(raw, (DESKTOP_JS_DIR / name).read_bytes())

                    st_unauth, _, body_unauth = self._request(port, "GET", route, headers=same_origin, auth=False)
                    self.assertEqual(st_unauth, 401)
                    self.assertIn(b"device_not_authenticated", body_unauth)
                    self.assertNotIn(b"export function", body_unauth)

                    st_bad_tok, _, _ = self._request(
                        port, "GET", route,
                        headers={**same_origin, "Authorization": "Bearer wrong-token"},
                        auth=False,
                    )
                    self.assertEqual(st_bad_tok, 401)

                    st_host, _, _ = self._request(port, "GET", route, headers={"Host": f"evil.example:{port}"})
                    self.assertEqual(st_host, 403)
                    st_origin, _, _ = self._request(port, "GET", route, headers={"Origin": "http://evil.example"})
                    self.assertEqual(st_origin, 403)
                    st_xsite, _, _ = self._request(port, "GET", route, headers={"Sec-Fetch-Site": "cross-site"})
                    self.assertEqual(st_xsite, 403)

                    st_post, _, _ = self._request(port, "POST", route, body=b"{}")
                    self.assertEqual(st_post, 405)

            st_app, hdrs_app, raw_app = self._request(port, "GET", "/workspace/app.js", headers=same_origin)
            self.assertEqual(st_app, 200)
            self.assertEqual(hdrs_app["content-type"], "text/javascript; charset=utf-8")
            self.assertEqual(hdrs_app["content-security-policy"], CSP_ASSET)
            self.assertIn(REEXPORT_LINE.encode("ascii"), raw_app)

    def test_served_modules_pass_node_check_and_render_transcript_in_node(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("node runtime unavailable")

        client = ControlClient(_dummy_transport)
        served: dict[str, bytes] = {}
        with LoopbackGUI(client, _door, port=0) as gui:
            port = gui.address[1]
            same_origin = {"Origin": f"http://127.0.0.1:{port}", "Sec-Fetch-Site": "same-origin"}
            for name in ("sanitize.js", "model.js", "views.js", "app.js"):
                status, _, raw = self._request(port, "GET", f"/workspace/{name}", headers=same_origin)
                self.assertEqual(status, 200)
                served[name] = raw

        with tempfile.TemporaryDirectory(prefix="gv11a-views-node-") as tmp:
            tmp_dir = Path(tmp)
            (tmp_dir / "package.json").write_text('{"type":"module"}\n', encoding="ascii", newline="\n")
            for name, raw in served.items():
                mod_path = tmp_dir / name
                mod_path.write_bytes(raw)
                chk = subprocess.run([node, "--check", str(mod_path)], capture_output=True, text=True, timeout=30)
                self.assertEqual(chk.returncode, 0, f"node --check {name} failed: {chk.stderr}")

            driver = tmp_dir / "driver.mjs"
            driver.write_text(
                "\n".join([
                    'import { EPOCH_ADVANCED, FOLLOW_TIMED_OUT, renderTranscript } from "./views.js";',
                    "class Elem {",
                    "  constructor(tag) {",
                    "    this.tagName = tag.toUpperCase();",
                    "    this.attrs = new Map();",
                    "    this.children = [];",
                    "    this.childNodes = [];",
                    "    this.textContent = '';",
                    "    this.appendCalls = 0;",
                    "    this.replaceCalls = 0;",
                    "  }",
                    "  setAttribute(k, v) { this.attrs.set(k, String(v)); }",
                    "  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null; }",
                    "  appendChild(node) {",
                    "    this.appendCalls += 1;",
                    "    this.childNodes.push(node);",
                    "    if (node instanceof Elem) this.children.push(node);",
                    "    return node;",
                    "  }",
                    "  replaceChildren(...nodes) {",
                    "    this.replaceCalls += 1;",
                    "    this.childNodes = [...nodes];",
                    "    this.children = nodes.filter((n) => n instanceof Elem);",
                    "  }",
                    "}",
                    "const doc = {",
                    "  createElement: (tag) => new Elem(tag),",
                    "  createTextNode: (text) => ({ textContent: String(text) }),",
                    "};",
                    "const list = new Elem('ol');",
                    "const hostile = '\\u001b[31mred\\u001b[0m \\u001b]52;c;evil\\u0007 \\u202e <script>alert(1)</script>';",
                    "const initial = [",
                    "  { seq: 1, source: 'stdout', trust: 'trusted', text: 'boot-1' },",
                    "  { seq: 2, source: 'stdout', trust: 'trusted', text: 'boot-2' },",
                    "  { seq: 3, source: 'engine', trust: 'untrusted', text: hostile },",
                    "];",
                    "const c1 = renderTranscript(doc, list, { lines: initial });",
                    "const nodes1 = list.children.slice();",
                    "const untrustedNode = nodes1[2];",
                    "const untrustedTag = untrustedNode.children.find((n) => n.getAttribute('class') === 'tag')?.textContent || '';",
                    "const sanitizedText = untrustedNode.children.find((n) => n.getAttribute('class') === 'text')?.textContent || '';",
                    "const appendBeforeTail = list.appendCalls;",
                    "const replaceBeforeTail = list.replaceCalls;",
                    "const appended = [",
                    "  ...initial,",
                    "  { seq: 4, source: 'engine', trust: 'trusted', text: 'tail-4' },",
                    "  { seq: 5, source: 'engine', trust: 'trusted', text: 'tail-5' },",
                    "];",
                    "const c2 = renderTranscript(doc, list, { lines: appended });",
                    "const prefixReusedTail = nodes1.every((n, i) => list.children[i] === n);",
                    "const tailAppendedWithoutReplace = list.replaceCalls === replaceBeforeTail && list.appendCalls === appendBeforeTail + 2;",
                    "const rollover = [initial[0], initial[1], { seq: 6, source: 'engine', trust: 'trusted', text: 'roll-6' }];",
                    "const c3 = renderTranscript(doc, list, { lines: rollover });",
                    "const rolloverPrefixReused = list.children[0] === nodes1[0] && list.children[1] === nodes1[1];",
                    "const rolloverTailFresh = list.children[2] !== nodes1[2];",
                    "const noteList = new Elem('ol');",
                    "const c4 = renderTranscript(doc, noteList, { epoch_advanced: true, timed_out: true, lines: [] });",
                    "const notes = noteList.children.map((n) => n.textContent);",
                    "process.stdout.write(JSON.stringify({",
                    "  c1, c2, c3, c4, count1: nodes1.length, count2: list.children.length,",
                    "  untrustedTrust: untrustedNode.getAttribute('data-trust'), untrustedTag, sanitizedText,",
                    "  prefixReusedTail, tailAppendedWithoutReplace, rolloverPrefixReused, rolloverTailFresh,",
                    "  notes, epochConst: EPOCH_ADVANCED, timeoutConst: FOLLOW_TIMED_OUT,",
                    "}));",
                    "",
                ]),
                encoding="ascii",
                newline="\n",
            )
            run = subprocess.run([node, str(driver)], capture_output=True, text=True, timeout=30, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)
            out = json.loads(run.stdout)

        self.assertEqual((out["c1"], out["c2"], out["c3"], out["c4"]), (3, 5, 3, 0))
        self.assertEqual(out["untrustedTrust"], "untrusted")
        self.assertEqual(out["untrustedTag"], "untrusted")
        self.assertIn("red", out["sanitizedText"])
        self.assertIn("\u27e6CSI\u27e7", out["sanitizedText"])
        self.assertIn("\u27e6OSC 52\u27e7", out["sanitizedText"])
        self.assertIn("\u27e6U+202E\u27e7", out["sanitizedText"])
        self.assertIn("<script>alert(1)</script>", out["sanitizedText"])
        self.assertNotIn("\x1b", out["sanitizedText"])
        self.assertNotIn("\x07", out["sanitizedText"])
        self.assertNotIn("\u202e", out["sanitizedText"])
        self.assertTrue(out["prefixReusedTail"])
        self.assertTrue(out["tailAppendedWithoutReplace"])
        self.assertTrue(out["rolloverPrefixReused"])
        self.assertTrue(out["rolloverTailFresh"])
        self.assertEqual(out["notes"], [out["epochConst"], out["timeoutConst"]])


if __name__ == "__main__":
    unittest.main()
