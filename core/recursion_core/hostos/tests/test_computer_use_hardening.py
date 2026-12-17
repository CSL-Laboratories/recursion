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

import json
import os
import shutil
import sys
import tempfile
import unittest

from recursion_core.hostos.computer_use import (
    ALLOWED_KEYS,
    ALLOWED_MODIFIERS,
    XDOTOOL_KEYSYMS,
    ComputerUseError,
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


if __name__ == "__main__":
    unittest.main()
