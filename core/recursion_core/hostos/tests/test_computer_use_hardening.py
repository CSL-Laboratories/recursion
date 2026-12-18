"""Hardening regression tests for ``recursion_core.hostos.computer_use``.

Covers:
* Accurate ``HostDesktopBackend`` scroll button mapping (X11 4/5/6/7), pointer move to (x, y),
  and rejection of zero-delta ``dx == 0 and dy == 0``.
* Unicode control/bidi/zero-width/line-separator rejection in ``type_text``.
* Recursive, descendant-inheriting, key-complete secret redaction in ``accessibility_tree``
  including string boolean flags, ``AXValue``/``valueText``/``description``/``items``, and
  node-budget enforcement across ALL nested dicts/lists.
* Trusted absolute binary directory resolution (ignoring ``$PATH``, refusing world-writable)
  and bounded ``Popen`` stdout streaming with immediate child termination/reaping and timeout.
* Complete explicit X11/xdotool keysym mapping for every allowlisted key and modifier.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest

from recursion_core.hostos.computer_use import (
    ALLOWED_KEYS,
    ALLOWED_MODIFIERS,
    MAX_SCREENSHOT_BYTES,
    XDOTOOL_KEYSYMS,
    ComputerUseError,
    HeadlessDesktopBackend,
    HostDesktopBackend,
    normalize_action_arguments,
    redact_accessibility_tree,
)


class ComputerUseHardeningTests(unittest.TestCase):
    def test_scroll_validation_and_xdotool_axes_and_pointer_move(self) -> None:
        with self.assertRaises(ComputerUseError) as zero:
            normalize_action_arguments("scroll", {"dx": 0, "dy": 0})
        self.assertEqual(("request_invalid", "invalid_argument"), (zero.exception.code, zero.exception.reason))

        # Horizontal-only left scroll at (40, 50) moves pointer and NEVER emits vertical button 4/5.
        horiz_left = HostDesktopBackend._build_xdotool_argv(
            "/usr/bin/xdotool", "scroll", {"x": 40, "y": 50, "dx": -300, "dy": 0},
        )
        self.assertEqual(
            ["/usr/bin/xdotool", "mousemove", "--", "40", "50", "click", "--repeat", "3", "6"],
            horiz_left,
        )

        # Horizontal-only right scroll without coordinates emits button 7 only.
        horiz_right = HostDesktopBackend._build_xdotool_argv("/usr/bin/xdotool", "scroll", {"dx": 200, "dy": 0})
        self.assertEqual(["/usr/bin/xdotool", "click", "--repeat", "2", "7"], horiz_right)

        # Vertical up / down map to X11 buttons 4 / 5; diagonal emits both axes after mousemove.
        vert_up = HostDesktopBackend._build_xdotool_argv("/usr/bin/xdotool", "scroll", {"dx": 0, "dy": -250})
        self.assertEqual(["/usr/bin/xdotool", "click", "--repeat", "2", "4"], vert_up)
        diag = HostDesktopBackend._build_xdotool_argv(
            "/usr/bin/xdotool", "scroll", {"x": 12, "y": 34, "dx": 200, "dy": 400},
        )
        self.assertEqual(
            [
                "/usr/bin/xdotool", "mousemove", "--", "12", "34",
                "click", "--repeat", "4", "5", "click", "--repeat", "2", "7",
            ],
            diag,
        )

    def test_type_text_rejects_c1_bidi_zero_width_and_line_separators(self) -> None:
        # Clean printable ASCII, tabs, newlines, and normal Unicode pass.
        clean = normalize_action_arguments("type_text", {"text": "cafe\u0301\tline1\nline2"})
        self.assertEqual("cafe\u0301\tline1\nline2", clean["text"])

        disallowed = (
            "nul\x00byte",
            "c0\x07bell",
            "del\x7fchar",
            "c1\u0080ctrl",
            "c1\u0085nel",
            "c1\u009fapc",
            "bidi\u202aembed",
            "bidi\u202erlo",
            "isolate\u2066lri",
            "isolate\u2069pdi",
            "mark\u200elrm",
            "mark\u200frlm",
            "zwsp\u200bzero",
            "zwj\u200djoin",
            "bom\ufeffhead",
            "lsep\u2028break",
            "psep\u2029break",
        )
        for sample in disallowed:
            with self.subTest(sample=repr(sample)), self.assertRaises(ComputerUseError) as exc:
                normalize_action_arguments("type_text", {"text": sample})
            self.assertEqual(("request_invalid", "control_char_refused"), (exc.exception.code, exc.exception.reason))

    def test_recursive_descendant_and_key_complete_accessibility_redaction(self) -> None:
        secret_a = "S3CR3T-A-VALUE"
        secret_b = "S3CR3T-B-CHILD"
        secret_c = "S3CR3T-C-AX"
        secret_d = "S3CR3T-D-PIN"
        tree = {
            "id": "win",
            "role": "window",
            "name": "Spinning Status",
            "children": [
                {"id": "normal_box", "role": "textbox", "name": "Spinning Query", "value": "visible-ok"},
                {
                    "id": "pwd_box",
                    "role": "group",
                    "secure": "true",
                    "AXValue": secret_a,
                    "valueText": secret_a,
                    "description": secret_a,
                    "items": [secret_a],
                    "children": [
                        {
                            "id": "child_span",
                            "role": "static_text",
                            "name": secret_b,
                            "text": secret_b,
                            "attributes": {"AXValue": secret_c, "customField": secret_c},
                        }
                    ],
                },
                {
                    "id": "pin_box",
                    "role": "textbox",
                    "name": "UserPin",
                    "protected": "YES",
                    "value": secret_d,
                },
            ],
        }
        redacted = redact_accessibility_tree(tree, max_depth=8, max_nodes=64)
        dump = json.dumps(redacted)
        for leaked in (secret_a, secret_b, secret_c, secret_d):
            self.assertNotIn(leaked, dump)

        by_id = {c["id"]: c for c in redacted["children"]}
        self.assertEqual("visible-ok", by_id["normal_box"]["value"])
        self.assertNotIn("redacted", by_id["normal_box"])

        pwd = by_id["pwd_box"]
        self.assertTrue(pwd["redacted"])
        self.assertEqual("[REDACTED]", pwd["AXValue"])
        self.assertEqual("[REDACTED]", pwd["valueText"])
        self.assertEqual("[REDACTED]", pwd["description"])
        self.assertEqual(["[REDACTED]"], pwd["items"])
        child = pwd["children"][0]
        self.assertTrue(child["redacted"])
        self.assertEqual("[REDACTED]", child["name"])
        self.assertEqual("[REDACTED]", child["text"])
        self.assertEqual("[REDACTED]", child["attributes"]["AXValue"])
        self.assertEqual("[REDACTED]", child["attributes"]["customField"])
        self.assertEqual("[REDACTED]", by_id["pin_box"]["value"])

        # Node budget counts EVERY nested dict across non-children keys (no uncounted deep copy).
        big = {
            "id": "root",
            "role": "window",
            "attributes": {f"k{i}": {"nested": i} for i in range(40)},
        }
        bounded = redact_accessibility_tree(big, max_depth=8, max_nodes=5)
        self.assertTrue(bounded.get("truncated"))
        real_nested = [v for v in bounded["attributes"].values() if isinstance(v, dict) and "nested" in v]
        self.assertLessEqual(len(real_nested), 4)

    def test_secret_node_redacts_numeric_scalars_and_detects_nested_attributes_and_states(self) -> None:
        # P2-B: numeric / bool scalar values on secret nodes are redacted while structural geometry stays intact.
        pin_node = {
            "id": "pin_entry", "role": "pin", "value": 1234, "AXValue": 987654,
            "score": 3.14, "flag": True, "digits": [1, 2, 3, 4],
            "bounds": [10, 20, 110, 50], "x": 10, "y": 20, "width": 100, "height": 30,
            "enabled": True, "visible": True, "count": 4,
        }
        r_pin = redact_accessibility_tree(pin_node)
        self.assertTrue(r_pin["redacted"])
        self.assertEqual("[REDACTED]", r_pin["value"])
        self.assertEqual("[REDACTED]", r_pin["AXValue"])
        self.assertEqual("[REDACTED]", r_pin["score"])
        self.assertEqual("[REDACTED]", r_pin["flag"])
        self.assertEqual(["[REDACTED]"] * 4, r_pin["digits"])
        self.assertEqual([10, 20, 110, 50], r_pin["bounds"])
        self.assertEqual((10, 20, 100, 30, True, True, 4),
                         (r_pin["x"], r_pin["y"], r_pin["width"], r_pin["height"], r_pin["enabled"], r_pin["visible"], r_pin["count"]))

        # P2-C: secret flags inside direct attributes dict or states list protect the parent node.
        attr_node = {"role": "text", "attributes": {"secure": "true"}, "value": "hunter2"}
        r_attr = redact_accessibility_tree(attr_node)
        self.assertTrue(r_attr["redacted"])
        self.assertEqual("[REDACTED]", r_attr["value"])
        self.assertNotIn("hunter2", json.dumps(r_attr))

        state_node = {"role": "text", "states": ["focused", "sensitive"], "value": "s3cr3t"}
        r_state = redact_accessibility_tree(state_node)
        self.assertTrue(r_state["redacted"])
        self.assertEqual("[REDACTED]", r_state["value"])
        self.assertNotIn("s3cr3t", json.dumps(r_state))

        # List-of-dict metadata pairs and states dicts also protect the parent; benign pairs stay unredacted.
        for sample, leaked in (
            ({"role": "text", "attributes": [{"name": "secure", "value": "true"}], "value": "pw1"}, "pw1"),
            ({"role": "text", "attributes": [{"name": "type", "value": "password"}], "value": "pw2"}, "pw2"),
            ({"role": "text", "attributes": [{"key": "isSecure", "value": "1"}], "value": "pw3"}, "pw3"),
            ({"role": "text", "states": [{"secure": True}], "value": "pw4"}, "pw4"),
        ):
            with self.subTest(leaked=leaked):
                out = redact_accessibility_tree(sample)
                self.assertTrue(out["redacted"])
                self.assertEqual("[REDACTED]", out["value"])
                self.assertNotIn(leaked, json.dumps(out))

        benign = {"role": "text", "attributes": [{"name": "role", "value": "button"}], "value": "ok-text"}
        r_benign = redact_accessibility_tree(benign)
        self.assertNotIn("redacted", r_benign)
        self.assertEqual("ok-text", r_benign["value"])

        # Deeply nested metadata (depth > 8) fails closed and redacts parent value.
        deep: dict = {"leaf": "x"}
        for _ in range(10):
            deep = {"nest": deep}
        r_deep = redact_accessibility_tree({"role": "text", "attributes": deep, "value": "deep-secret"})
        self.assertTrue(r_deep["redacted"])
        self.assertEqual("[REDACTED]", r_deep["value"])
        self.assertNotIn("deep-secret", json.dumps(r_deep))

        # Oversized metadata lists and mappings (> 64 entries) fail closed so trailing secret markers never leak.
        for label, node, leaked in (
            ("states_65", {"role": "text", "states": ["focused"] * 64 + ["protected"], "value": "should-not-leak"}, "should-not-leak"),
            ("attrs_list_65", {"role": "text", "attributes": [{"name": "k", "value": "v"}] * 64 + [{"name": "type", "value": "password"}], "value": "pw-at-64"}, "pw-at-64"),
            ("attrs_map_65", {"role": "text", "attributes": {f"k{i}": "v" for i in range(65)}, "value": "wide-map-secret"}, "wide-map-secret"),
        ):
            with self.subTest(case=label):
                out = redact_accessibility_tree(node)
                self.assertTrue(out["redacted"])
                self.assertEqual("[REDACTED]", out["value"])
                self.assertNotIn(leaked, json.dumps(out))

        # Non-secret parent window with a secret child must NOT redact a normal sibling.
        win = {
            "id": "root", "role": "window",
            "children": [
                {"id": "plain", "role": "text", "value": "keep-me"},
                {"id": "nested_secret", "role": "text", "attributes": {"secure": "true"}, "value": "hide-me"},
            ],
        }
        r_win = redact_accessibility_tree(win)
        by_id = {c["id"]: c for c in r_win["children"]}
        self.assertEqual("keep-me", by_id["plain"]["value"])
        self.assertEqual("[REDACTED]", by_id["nested_secret"]["value"])

    def test_host_desktop_missing_binary_raises_explicit_error_without_assert(self) -> None:
        from unittest import mock

        backend = HostDesktopBackend(trusted_bin_dirs=())
        with mock.patch.object(backend, "check_available", return_value=None):
            with self.assertRaises(ComputerUseError) as obs_err:
                backend.observe("screenshot", {"format": "png"})
            self.assertEqual(("unavailable", "host_desktop_unavailable"), (obs_err.exception.code, obs_err.exception.reason))
            with self.assertRaises(ComputerUseError) as exec_err:
                backend.execute("move", {"x": 1, "y": 2})
            self.assertEqual(("unavailable", "host_desktop_unavailable"), (exec_err.exception.code, exec_err.exception.reason))

    def test_trusted_bin_dirs_ignore_path_and_bounded_stdout_streaming_reaps_child(self) -> None:
        tmp = tempfile.mkdtemp(prefix="cu-bin-")
        self.addCleanup(shutil.rmtree, tmp, True)
        fake_tool = os.path.join(tmp, "xdotool")
        with open(fake_tool, "wb") as fh:
            fh.write(b"#!/bin/sh\nexit 0\n")
        if os.name != "nt":
            os.chmod(fake_tool, 0o755)

        # Even when temp dir is prepended to $PATH, default HostDesktopBackend ignores $PATH!
        old_path = os.environ.get("PATH", "")
        os.environ["PATH"] = tmp + os.pathsep + old_path
        try:
            default_backend = HostDesktopBackend(trusted_bin_dirs=())
            self.assertIsNone(default_backend._resolve_binary("xdotool"))
        finally:
            os.environ["PATH"] = old_path

        # Relative directories and path-traversal binary names are always rejected.
        self.assertIsNone(HostDesktopBackend(trusted_bin_dirs=("relative/bin",))._resolve_binary("xdotool"))
        trusted_backend = HostDesktopBackend(trusted_bin_dirs=(tmp,), timeout_s=0.4)
        self.assertIsNone(trusted_backend._resolve_binary("../xdotool"))
        self.assertEqual(fake_tool, trusted_backend._resolve_binary("xdotool"))

        if os.name != "nt":
            os.chmod(fake_tool, 0o777)
            self.assertIsNone(trusted_backend._resolve_binary("xdotool"))
            os.chmod(fake_tool, 0o755)

        # Bounded stdout streaming terminates oversized child immediately without buffering unbounded RAM.
        with self.assertRaises(ComputerUseError) as big:
            trusted_backend._run_pinned(
                [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'A' * 200000)"],
                max_bytes=1024,
            )
        self.assertEqual(("scope_refused", "screenshot_too_large"), (big.exception.code, big.exception.reason))

        # Wall-clock timeout kills and reaps hanging child cleanly.
        with self.assertRaises(ComputerUseError) as slow:
            trusted_backend._run_pinned(
                [sys.executable, "-c", "import time; time.sleep(10)"],
                max_bytes=1024,
            )
        self.assertEqual(("unavailable", "host_desktop_unavailable"), (slow.exception.code, slow.exception.reason))

    def test_xdotool_keysym_mapping_complete_for_every_allowlisted_key_and_modifier(self) -> None:
        all_tokens = ALLOWED_KEYS | ALLOWED_MODIFIERS
        missing = all_tokens - set(XDOTOOL_KEYSYMS)
        self.assertEqual(set(), missing)
        for tok in all_tokens:
            self.assertIsInstance(XDOTOOL_KEYSYMS[tok], str)
            self.assertTrue(XDOTOOL_KEYSYMS[tok])

        expected = {
            "enter": "Return",
            "esc": "Escape",
            "tab": "Tab",
            "backspace": "BackSpace",
            "delete": "Delete",
            "space": "space",
            "up": "Up",
            "down": "Down",
            "left": "Left",
            "right": "Right",
            "home": "Home",
            "end": "End",
            "page_up": "Page_Up",
            "page_down": "Page_Down",
            "caps_lock": "Caps_Lock",
            "print_screen": "Print",
            "cmd": "Super_L",
            "meta": "Super_L",
            "f12": "F12",
        }
        for key, sym in expected.items():
            self.assertEqual(sym, XDOTOOL_KEYSYMS[key])

        argv = HostDesktopBackend._build_xdotool_argv(
            "/usr/bin/xdotool", "key_press", {"key": "enter", "modifiers": ["cmd", "shift"]},
        )
        self.assertEqual(["/usr/bin/xdotool", "key", "--clearmodifiers", "--", "Super_L+shift+Return"], argv)

    def test_headless_screenshot_preserves_4k_dimensions_and_high_cursor_coords(self) -> None:
        backend = HeadlessDesktopBackend(width=4096, height=2160)
        self.assertEqual((4096, 2160), backend.screen_bounds())
        backend.execute("move", {"x": 3500, "y": 1800})
        res1 = backend.observe("screenshot", {"format": "png"})
        png1 = base64.b64decode(res1["data_base64"].encode("ascii"), validate=True)
        self.assertTrue(png1.startswith(b"\x89PNG\r\n\x1a\n"))
        ihdr_w, ihdr_h = struct.unpack(">II", png1[16:24])
        self.assertEqual((4096, 2160), (ihdr_w, ihdr_h))
        self.assertEqual((4096, 2160), (res1["width"], res1["height"]))
        self.assertLessEqual(len(png1), MAX_SCREENSHOT_BYTES)

        # Moving cursor beyond 2048 updates rendered pixels without silent clamping.
        backend.execute("move", {"x": 3600, "y": 1850})
        res2 = backend.observe("screenshot", {"format": "png"})
        self.assertNotEqual(res1["sha256"], res2["sha256"])

    @staticmethod
    def _approve_req(bridge, gate, action: str, raw: dict, run_id: str, note: str = "") -> dict:
        from recursion_core.control.mcp._ext_computer_use import build_computer_use_effect

        eff = build_computer_use_effect(
            action=action, arguments=bridge._driver.normalize(action, raw),
            run_id=run_id, extra_payload=({"n": note} if note else None),
        )
        aid, dig = gate.request(eff)
        gate.decide(aid, dig, "ok", True)
        return {"action": action, "arguments": raw, "approval_id": aid, "effect": eff}

    def test_concurrent_native_desktop_actions_serialize_through_completion(self) -> None:
        import threading, time
        from concurrent.futures import ThreadPoolExecutor
        from unittest import mock
        from recursion_core.control.mcp._ext_computer_use import ComputerUseBridge
        from recursion_core.plugin_security import ApprovalGate

        backend = HostDesktopBackend(width=1280, height=720)
        gate = ApprovalGate(draw=lambda *_: None, authenticate=lambda c: "operator_ui" if c == "ok" else None, clock=lambda: 1000)
        bridge = ComputerUseBridge(backend=backend, gate=gate)
        state, ctr_lock, barrier = {"active": 0, "max_active": 0, "runs": 0}, threading.Lock(), threading.Barrier(2)

        def _fake_run(argv: list[str], *, max_bytes: int | None = None) -> bytes:
            with ctr_lock:
                state["active"] += 1
                state["runs"] += 1
                state["max_active"] = max(state["max_active"], state["active"])
            try:
                time.sleep(0.06)
                return b""
            finally:
                with ctr_lock:
                    state["active"] -= 1

        req1 = self._approve_req(bridge, gate, "click", {"x": 50, "y": 60}, "run-ser", "c1")
        req2 = self._approve_req(bridge, gate, "drag", {"x": 10, "y": 20, "to_x": 300, "to_y": 400}, "run-ser", "d2")
        with (
            mock.patch.object(backend, "check_available", return_value=None),
            mock.patch.object(backend, "_resolve_binary", return_value="/usr/bin/xdotool"),
            mock.patch.object(backend, "_run_pinned", side_effect=_fake_run),
            ThreadPoolExecutor(max_workers=2) as pool,
        ):
            f1 = pool.submit(lambda: (barrier.wait(timeout=5.0), bridge.call(req1))[1])
            f2 = pool.submit(lambda: (barrier.wait(timeout=5.0), bridge.call(req2))[1])
            self.assertEqual(("ok", "ok"), (f1.result(timeout=5.0)["code"], f2.result(timeout=5.0)["code"]))
        self.assertEqual((2, 1), (state["runs"], state["max_active"]))

    def test_queued_action_rechecks_health_breaker_and_veto_inside_action_lock(self) -> None:
        import threading
        from concurrent.futures import ThreadPoolExecutor
        from recursion_core.control.mcp._ext_computer_use import (
            COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, ComputerUseBridge, build_computer_use_effect,
        )
        from recursion_core.plugin_security import ApprovalGate, ConnectionBreaker, CoreHealth, create_breaker_store

        class _ObservedLock:
            def __init__(self, inner: threading.Lock, waiting: threading.Event) -> None:
                self._inner, self._waiting = inner, waiting

            def __enter__(self) -> None:
                if self._inner.locked():
                    self._waiting.set()
                self._inner.acquire()

            def __exit__(self, *_: object) -> None:
                self._inner.release()

        for mode, want_reason in (
            ("poison", "core_poisoned_restart_required"),
            ("breaker", "connection_tripped"),
            ("veto", "approval_vetoed"),
        ):
            with self.subTest(mode=mode):
                tmp = tempfile.mkdtemp(prefix="cu-qcheck-")
                self.addCleanup(shutil.rmtree, tmp, True)
                bpath = os.path.join(tmp, "breaker.sqlite3")
                create_breaker_store(bpath)
                breaker = ConnectionBreaker(bpath)
                self.addCleanup(breaker.close)
                breaker.bind_run("run-q", COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, "host", "d1")
                health = CoreHealth()
                gate = ApprovalGate(draw=lambda *_: None, authenticate=lambda c: "operator_ui" if c == "ok" else None, clock=lambda: 1000)
                entered, waiting, release, calls = threading.Event(), threading.Event(), threading.Event(), []

                class _PauseDesktop(HeadlessDesktopBackend):
                    def execute(self, action: str, arguments: dict) -> dict:
                        calls.append(action); entered.set(); release.wait(timeout=5.0)
                        return super().execute(action, arguments)

                bridge = ComputerUseBridge(backend=_PauseDesktop(), health=health, gate=gate, breaker=breaker)
                bridge._action_lock = _ObservedLock(bridge._action_lock, waiting)
                r1 = self._approve_req(bridge, gate, "move", {"x": 10, "y": 20}, "run-q", "a1")
                eff2 = build_computer_use_effect(
                    action="click", arguments=bridge._driver.normalize("click", {"x": 50, "y": 50}),
                    run_id="run-q", extra_payload={"n": "a2"},
                )
                aid2, dig2 = gate.request(eff2)
                gate.decide(aid2, dig2, "ok", True)
                aid2_veto, _ = gate.request(eff2)
                r2 = {"action": "click", "arguments": {"x": 50, "y": 50}, "approval_id": aid2, "effect": eff2}
                with ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(bridge.call, r1)
                    self.assertTrue(entered.wait(timeout=5.0))
                    f2 = pool.submit(bridge.call, r2)
                    self.assertTrue(waiting.wait(timeout=5.0))
                    if mode == "poison":
                        health.poison("mid_flight_abort")
                    elif mode == "breaker":
                        breaker.report(COMPUTER_USE_CONNECTION, "rate_limit")
                    else:
                        gate.decide(aid2_veto, dig2, "ok", False)
                    release.set()
                    ans1, ans2 = f1.result(timeout=5.0), f2.result(timeout=5.0)
                self.assertEqual("ok", ans1["code"])
                self.assertEqual(("scope_refused", want_reason), (ans2["code"], ans2["reason"]))
                self.assertEqual(["move"], calls)
                self.assertEqual(1, bridge._driver.budget.snapshot()["steps_used"])

    def test_native_screenshot_updates_bounds_from_png_ihdr_and_rejects_bad_png(self) -> None:
        from unittest import mock
        from recursion_core.control.mcp._ext_computer_use import ComputerUseBridge
        from recursion_core.hostos.computer_use import _encode_grayscale_png
        from recursion_core.plugin_security import ApprovalGate

        backend = HostDesktopBackend(width=1920, height=1080)
        gate = ApprovalGate(draw=lambda *_: None, authenticate=lambda c: "operator_ui" if c == "ok" else None, clock=lambda: 1000)
        bridge = ComputerUseBridge(backend=backend, allow_observe=True, gate=gate)
        png_1440p = _encode_grayscale_png(2560, 1440, 100, 100)
        with (
            mock.patch.object(backend, "check_available", return_value=None),
            mock.patch.object(backend, "_resolve_binary", side_effect=lambda name: f"/usr/bin/{name}"),
            mock.patch.object(backend, "_run_pinned", side_effect=[png_1440p, b"", b"not-a-png"]),
        ):
            shot = bridge.call({"action": "screenshot"})
            self.assertEqual("ok", shot["code"], shot)
            self.assertEqual((2560, 1440), (shot["result"]["width"], shot["result"]["height"]))
            self.assertEqual((2560, 1440), backend.screen_bounds())
            clicked = bridge.call(self._approve_req(bridge, gate, "click", {"x": 2400, "y": 1300}, "run-1440p"))
            self.assertEqual("ok", clicked["code"], clicked)
            bad = bridge.call({"action": "screenshot"})
            self.assertEqual(("engine_error", "invalid_screenshot_png"), (bad["code"], bad["reason"]))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401, E402

if __name__ == "__main__":
    unittest.main()
