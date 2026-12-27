"""Workspace contrast, keyboard access, request handling, and desktop parity."""

from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
import threading
import time
import unittest
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock

from recursion_core.gui import surface, workspace, workspace_views_core
from recursion_core.gui.client import ControlClient, ControlError
from recursion_core.gui.tests import test_surface
from recursion_core.gui.workspace_ui import APP_CSS, PAGE_HTML


def rules(css):
    for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
        declarations = dict(item.strip().split(":", 1) for item in body.split(";") if item.strip())
        for selector in selectors.split(","):
            yield selector.strip(), declarations


# Check defaults separately from media overrides, especially forced system colors.
BASE_CSS = re.sub(r"@media[^{]+\{(?:[^{}]|\{[^{}]*\})*\}", "", APP_CSS)


def rule(selector, css=BASE_CSS):
    result = {}
    for name, declarations in rules(css):
        if name == selector:
            result.update(declarations)
    if not result:
        raise AssertionError("Missing rule for " + selector)
    return result


def media(query):
    match = re.search(r"@media\s*\(" + re.escape(query) + r"\)\s*\{((?:[^{}]|\{[^{}]*\})*)\}", APP_CSS)
    if not match:
        raise AssertionError("Missing media query for " + query)
    return match[1]


def rgb(value, palette, under=None):
    if value.startswith("var("):
        value = palette[value[4:-1]]
    if value.startswith("#"):
        digits = value[1:]
        if len(digits) == 3:
            digits = "".join(c * 2 for c in digits)
        return tuple(bytes.fromhex(digits))
    if value == "transparent":
        return under
    if value.startswith("rgba("):
        r, g, b, alpha = map(float, value[5:-1].split(","))
        return tuple(alpha * c + (1 - alpha) * base for c, base in zip((r, g, b), under))
    raise AssertionError("Unsupported paint " + value)


def luminance(color):
    def linear(c):
        x = c / 255
        return x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4

    r, g, b = map(linear, color)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def ratio(foreground, background):
    low, high = sorted(map(luminance, (foreground, background)))
    return (high + 0.05) / (low + 0.05)


DARK = rule(":root")
LIGHT = DARK | rule(":root[data-theme=light]")
THEMES = {"dark": DARK, "light": LIGHT}
BASES = ("--bg", "--rail-bg", "--surface")


class ContrastTests(unittest.TestCase):
    def test_auto_and_explicit_light_palettes_agree(self):
        self.assertEqual(DARK | rule(":root:not([data-theme])", media("prefers-color-scheme:light")), LIGHT)

    def test_stop_states(self):
        # Compare the actual winning declarations, including the generic button hover.
        ordinary = {".btn", ".btn-stop"}
        hover = {".btn:hover:not(:disabled)", ".btn-stop:hover:not(:disabled)"}
        armed = {".btn-stop[data-confirm=true]"}
        both = {".btn-stop[data-confirm=true]:hover:not(:disabled)", ".btn-stop[data-confirm=true]:hover"}
        for theme, palette in THEMES.items():
            for state, selectors in (("hover", hover), ("armed", armed), ("armed hover", armed | hover | both)):
                with self.subTest(theme=theme, state=state):
                    matches = [(s, d) for s, d in rules(BASE_CSS)
                               if s in ordinary | selectors]
                    style = {}
                    # Each class, attribute and :hover or :disabled has the same weight.
                    for _, declarations in sorted(matches, key=lambda m: len(re.findall(r"[.\[]|:hover|:disabled", m[0]))):
                        style.update(declarations)
                    surface = rgb(palette["--surface"], palette)
                    bg = rgb(style["background"], palette, surface)
                    self.assertGreaterEqual(ratio(rgb(style["color"], palette, bg), bg), 4.5)

    def check_colors(self, theme, keys, backgrounds, minimum):
        palette = THEMES[theme]
        surface = rgb(palette["--surface"], palette)
        for key in keys:
            self.assertIn(key, palette)
            for base in backgrounds:
                with self.subTest(theme=theme, ink=key, background=base):
                    bg = rgb(palette[base], palette, surface)
                    self.assertGreaterEqual(ratio(rgb(palette[key], palette, bg), bg), minimum)

    def test_faint_text_including_diff_rows(self):
        for theme in THEMES:
            self.check_colors(theme, ["--faint"], BASES + ("--surface-2", "--hover", "--add", "--del"), 4.5)

    def test_light_status_text(self):
        self.check_colors("light", ["--ok", "--warn", "--err", "--accent"], BASES + ("--hover",), 4.5)

    def test_control_boundaries(self):
        for theme in THEMES:
            with self.subTest(theme=theme):
                self.check_colors(theme, ["--control-border"], BASES + ("--surface-2", "--hover"), 3.0)
        for selector in (".btn", ".search input", ".composer-box", ".picker select", ".switch-track", ".suggestion"):
            self.assertIn("var(--control-border)", " ".join(rule(selector).values()), selector)

    def test_active_thread_has_a_visible_edge(self):
        self.assertRegex(str(rule(".thread[aria-current=true]")), r"border[^,]+var\(--accent\)")


class WorkspaceTests(unittest.TestCase):
    def test_rail_visibility_tracks_mobile_state(self):
        css = media("max-width:900px")
        self.assertEqual(rule(".rail", css).get("visibility"), "hidden")
        self.assertEqual(rule(".app[data-rail=open] .rail", css).get("visibility"), "visible")

    def test_summary_focus_is_inside_the_card(self):
        self.assertEqual(rule(".card>summary:focus-visible")["outline-offset"], "-3px")

    def test_reduced_motion_includes_pseudo_elements(self):
        css = media("prefers-reduced-motion:reduce")
        for selector in ("*", "*::before", "*::after"):
            props = rule(selector, css)
            self.assertEqual(props["animation"], "none!important")
            self.assertEqual(props["transition"], "none!important")
            self.assertEqual(props["scroll-behavior"], "auto!important")

    def test_system_colors(self):
        css = media("forced-colors:active")
        self.assertEqual(rule(".picker select", css)["appearance"], "auto")
        for selector in (".switch-track", ".switch-track::after", ".btn", ".picker select", ".search input"):
            self.assertRegex(rule(selector, css)["border"], r"[12]px solid (ButtonText|CanvasText)")

    def test_more_contrast(self):
        self.assertIn("--faint", media("prefers-contrast:more"))

    def test_widget_prose_can_wrap(self):
        for selector in (".widget-set", ".widget", ".widget p", ".widget blockquote", ".metric-card"):
            style = rule(selector)
            self.assertEqual(style.get("overflow-wrap"), "anywhere", selector)
            self.assertEqual(style.get("min-width"), "0", selector)

    def test_skip_links_to_landmarks(self):
        for target in ("stream", "composer-input"):
            self.assertIn('<a class="skip" href="#' + target + '">', PAGE_HTML)
        self.assertRegex(PAGE_HTML, r'<main id="stream"[^>]*tabindex="-1"')

    def test_persistent_page_heading(self):
        self.assertEqual(PAGE_HTML.count("<h1"), 1)
        self.assertRegex(PAGE_HTML.split('id="empty"')[0], r'<h1 class="sr-only">[^<]+</h1>')

    def test_assets_are_local_and_separate(self):
        self.assertNotRegex(PAGE_HTML + APP_CSS, r"(?i)https?://|@import|url\(|(?:src|href)=['\"]//")
        self.assertNotRegex(PAGE_HTML, r"(?i)<style\b|\s(?:style|on[a-z]+)\s*=")
        self.assertEqual(re.findall(r"<script\b.*?</script>", PAGE_HTML, re.I | re.S),
                         ['<script type="module" src="/workspace/app.js"></script>'])
        self.assertEqual(PAGE_HTML.lower().count("<script"), 1)

    def test_desktop_module_bytes(self):
        directory = Path(__file__).absolute().parents[4] / "desktop" / "ui" / "js"
        for name in ("sanitize", "model"):
            asset = getattr(workspace_views_core, name.upper() + "_JS")
            self.assertEqual(asset.encode("ascii"), (directory / (name + ".js")).read_bytes())

    def test_desktop_model_sanitize(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is unavailable")
        repo_root = Path(__file__).resolve().parents[4]
        suite = repo_root / "desktop" / "tests" / "js" / "desktop_model_sanitize.test.mjs"
        self.assertTrue(suite.is_file(), str(suite))
        env = {k: v for k, v in os.environ.items() if k != "NODE_OPTIONS"}
        result = subprocess.run(
            [node, "--test", "--test-reporter=tap", str(suite)], cwd=repo_root, env=env, timeout=60,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertRegex(result.stdout, r"(?m)^# pass [1-9]\d*$")
        self.assertRegex(result.stdout, r"(?m)^# fail 0$")


class SurfaceTests(test_surface.GuiHarness):
    def post(self, content_type):
        form = {"run_id": "r1", "confirm": "explicit"}
        return self.request("POST", "/stop", form, headers={"CONTENT_TYPE": content_type})[0]

    def test_form_type_is_case_insensitive(self):
        self.assertEqual(self.post("APPLICATION/X-WWW-FORM-URLENCODED; charset=utf-8"), "200 OK")
        self.assertEqual(self.api.calls, [("POST", "/v1/runs/stop", {"run_id": "r1"})])

    def test_malformed_content_type(self):
        for value in (41, b"application/x-www-form-urlencoded", ["text"]):
            with self.subTest(value=value):
                self.assertEqual(self.post(value), "400 Bad Request")
        self.assertFalse(self.api.calls)

    def test_malformed_query(self):
        for value in (41, b"command=operator.health.inspect", ["text"], None):
            with self.subTest(value=value):
                status, _, page = self.request("GET", "/read", query=value)
                self.assertEqual(status, "400 Bad Request")
                self.assertIn("Bad request: query", page)
        self.assertFalse(self.api.calls)


class ClientTests(unittest.TestCase):
    def test_attach_allows_reentrant_reads_and_retry_after_failure(self):
        client = ControlClient(lambda *args: (200, b'{"routes":["base"]}'))
        with self.assertRaises(KeyboardInterrupt):
            client.attach(Mock(side_effect=KeyboardInterrupt))
        with self.assertRaisesRegex(ControlError, "^transport_invalid$"):
            client.attach(lambda base: None)

        def wrap(base):
            self.assertEqual(client.routes(), ["base"])
            with self.assertRaisesRegex(ControlError, "^transport_already_attached$"):
                client.attach(lambda transport: transport)
            return lambda *args: (200, b'{"routes":["wrapped"]}')

        # A lock regression must time out without keeping the test process alive.
        done = Future()

        def attach():
            try:
                client.attach(wrap)
            except BaseException as exc:
                done.set_exception(exc)
            else:
                done.set_result(None)

        threading.Thread(target=attach, daemon=True).start()
        done.result(timeout=10)
        self.assertEqual(client.routes(), ["wrapped"])

    def test_only_one_concurrent_attachment(self):
        client = ControlClient(lambda *args: (200, b"{}"))
        start = threading.Barrier(8, timeout=10)

        def wrap(transport):
            time.sleep(0.03)  # Yield during composition, even on a build with the GIL.
            return lambda *args: (200, b'{"wrapped":true}')

        def attach():
            start.wait()
            try:
                client.attach(wrap)
            except ControlError as exc:
                return exc.code
            return "attached"

        with ThreadPoolExecutor(max_workers=start.parties) as workers:
            jobs = [workers.submit(attach) for _ in range(start.parties)]
            results = [job.result() for job in jobs]
        self.assertCountEqual(results, ["attached"] + ["transport_already_attached"] * 7)
        self.assertEqual(client.control("run.list"), {"wrapped": True})

    def test_params_must_be_json(self):
        for value in (object(), float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=value):
                transport = Mock(return_value=(200, b"{}"))
                with self.assertRaisesRegex(ControlError, "^params_invalid$"):
                    ControlClient(transport).control("run.list", {"nested": [value]})
                transport.assert_not_called()

    def test_response_limit_in_bytes(self):
        raw = b"{}" + b" " * ((16 << 20) - 2)
        client = ControlClient(lambda *args: (200, raw))
        self.assertEqual(client.control("run.list"), {})
        raw += b" "
        with self.assertRaisesRegex(ControlError, "^control_api_unavailable$"):
            client.control("run.list")

    def test_response_requires_bytes_or_bytearray(self):
        client = ControlClient(lambda *args: (200, raw))
        for raw in ("{}", '{"data":"\u20ac"}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(ControlError, "^control_api_unavailable$"):
                client.control("run.list")
        for raw in (b"{}", bytearray(b"{}")):
            with self.subTest(raw=raw):
                self.assertEqual(client.control("run.list"), {})

    def test_nonstandard_response_constants(self):
        raw = b'{"data":[NaN,Infinity,-Infinity,1e999,-1e999]}'
        client = ControlClient(lambda *args: (200, raw))
        answer = client.control("run.list")
        self.assertTrue(math.isnan(answer["data"][0]))
        self.assertEqual(answer["data"][1:], [math.inf, -math.inf, math.inf, -math.inf])
        self.assertEqual(workspace._json_bytes(answer), b'{"data":[null,null,null,null,null]}')
        view = surface.Application._response_view(answer)
        self.assertIn("&quot;data&quot;", view)
        self.assertRegex(view, r"\[\s*NaN,\s*Infinity,\s*-Infinity,\s*Infinity,\s*-Infinity\s*\]")


if __name__ == "__main__":
    unittest.main()
