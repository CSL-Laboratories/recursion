"""Regression tests for panel mapping guards and core platform utility edge cases."""

from __future__ import annotations

import struct
import unittest
from collections import UserDict
from types import SimpleNamespace

from recursion_core.daemon_install.mountinfo import mount_lines
from recursion_core.gui.panels import READS, REFUSALS, panel_registry
from recursion_core.hostos import _desktop_win32 as win32
from recursion_core.hostos.computer_use import ComputerUseError
from recursion_core.tui.events import EventLog, from_jsonl, to_jsonl
from recursion_core.vfs.classify import plan_from_row


class PanelRegistryMappingGuardTests(unittest.TestCase):
    def test_mapping_keys_and_lookup_errors_stay_within_frozen_refusals(self) -> None:
        valid_read = next(iter(READS))

        class FailingGetItem(UserDict):
            def __getitem__(self, key):
                if key == "title":
                    raise OSError("mapping offline")
                return super().__getitem__(key)

        class FailingKeys(UserDict):
            def keys(self):
                raise OSError("keys offline")

        class FailingGet(UserDict):
            def get(self, key, default=None):
                if key == "venue":
                    raise OSError("venue offline")
                return super().get(key, default)

        for row in (
            FailingGetItem(id="demo", title="Demo", reads=[valid_read]),
            FailingKeys(id="demo", title="Demo", reads=[valid_read]),
            FailingGet(id="demo", title="Demo", reads=[valid_read]),
        ):
            with self.assertRaises(ValueError) as ctx:
                panel_registry([row])
            self.assertEqual(str(ctx.exception), REFUSALS[0])


class Win32ScreenshotDownsampleTests(unittest.TestCase):
    def test_max_dim_captures_full_screen_and_downsamples_proportionally(self) -> None:
        requested: list[tuple[int, int]] = []

        def capture_bgra(w: int, h: int) -> bytes:
            requested.append((w, h))
            return bytes(w * h * 4)

        fake_api = SimpleNamespace(
            is_interactive_station=lambda: True,
            screen_size=lambda: (1920, 1080),
            capture_bgra=capture_bgra,
        )
        png, screen_size = win32.win32_capture_screenshot_with_size(
            max_bytes=200_000,
            max_dim=1000,
            api=fake_api,
        )
        self.assertEqual(requested, [(1920, 1080)])
        self.assertEqual(screen_size, (1920, 1080))
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
        out_w, out_h = struct.unpack(">II", png[16:24])
        self.assertEqual((out_w, out_h), (960, 540))
        self.assertLessEqual(max(out_w, out_h), 1000)

    def test_non_positive_or_bool_max_dim_raises_computer_use_error(self) -> None:
        fake_api = SimpleNamespace(
            is_interactive_station=lambda: True,
            screen_size=lambda: (640, 480),
            capture_bgra=lambda w, h: bytes(w * h * 4),
        )
        for bad in (0, -10, True):
            with self.assertRaises(ComputerUseError) as ctx:
                win32.win32_capture_screenshot_with_size(
                    max_bytes=100_000,
                    max_dim=bad,
                    api=fake_api,
                )
            self.assertEqual(ctx.exception.reason, "invalid_screenshot_png")


class VfsMountinfoAndEventsTests(unittest.TestCase):
    def test_plan_from_row_keeps_oversized_digit_string_without_raising(self) -> None:
        huge = "9" * 5000
        plan = plan_from_row({"files": huge})
        self.assertEqual(plan["files"], huge)

    def test_mount_lines_rejects_empty_fstype_and_keeps_valid_rows(self) -> None:
        raw = (
            b"1 2 3:4 / / rw -  source rw\n"
            b"17 1 9:1 / /data rw - ext4 /dev/sda1 rw\n"
        )
        rows = list(mount_lines(raw))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].fstype, b"ext4")
        self.assertEqual(rows[0].mount_point, b"/data")

    def test_event_jsonl_escapes_nel_ls_and_ps_for_single_line_splitlines(self) -> None:
        for codepoint in (0x0085, 0x2028, 0x2029):
            log = EventLog()
            text = "A" + chr(codepoint) + "B"
            log.append(0, "notice", "recursion", "live", text, "", "")
            wire = to_jsonl(log)
            self.assertEqual(len(wire.splitlines()), 1)
            restored = from_jsonl(wire)
            self.assertEqual(len(restored), 1)
            self.assertEqual(restored[0].text, text)


if __name__ == "__main__":
    unittest.main()
