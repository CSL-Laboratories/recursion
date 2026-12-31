"""Portable regression checks for the Linux wall builder. No kernel changes are made."""
from __future__ import annotations

import ctypes
import hashlib
import os
import unittest
from unittest.mock import patch

from recursion_core.plugin_host import wall_linux as wall


# Captured from the original builder for a reordered subset, including both argument blocks.
_REDUCED = {
    ("x86_64", 2, "keep"): (232, "77fc70bb100b6164b0645861f12bd27f52e41572c3f79b1f5bfa54790b508c90"),
    ("x86_64", 6, "refuse"): (226, "ce2f6b9748b23ee575c85986068d11be00545565f8dd8907e1af3dd7b3b66d14"),
    ("aarch64", 2, "keep"): (223, "05d0bf32dc6720d902e3f681cdbaf33d7de83d7a6764eddf62ba26be18e262f9"),
    ("aarch64", 6, "refuse"): (218, "d302f3a1ee96e8b7585aecf4c54522bc5ebdd54dfa05fd3598de9be0fd0bda8c"),
}


def _native_bytes(rows):
    instruction = wall._SockFilter
    return bytes((instruction * len(rows))(*(instruction(*row) for row in rows)))


class ProgramTests(unittest.TestCase):
    def test_reordered_subset_matches_original_program_and_kernel_layout(self):
        calls = {"open", "openat", "getpid", "prctl", "fcntl", "futex", "write", "sendto", "truncate"}
        rows = [row for row in reversed(wall.load_allow_list()["rows"]) if row["call"] in calls]
        for (arch, abi, choice), (count, digest) in _REDUCED.items():
            with self.subTest(arch=arch, abi=abi, choice=choice):
                built = wall.build_filter(arch, abi, iter(rows), choice)
                self.assertEqual(built["bytes"], _native_bytes(built["program"]))
                self.assertEqual(hashlib.sha256(built["bytes"]).hexdigest(), digest)
                self.assertEqual(built["filter_program"], {
                    "instructions": count, "algorithm": "sha256", "digest": "sha256:" + digest,
                })
                self.assertEqual(built["shared_waits"], [265] if choice == "keep" else [])

    def test_native_unsigned_fields_and_short_initializers(self):
        self.assertEqual(ctypes.sizeof(wall._SockFilter), 8)
        self.assertEqual([getattr(wall._SockFilter, field).offset for field in ("code", "jt", "jf", "k")],
                         [0, 2, 3, 4])
        for rows in ([], [(0xFFFF, 255, 255, 0xFFFFFFFF)], [(6,), (0x10020, -1, 256, -1)]):
            with self.subTest(rows=rows):
                self.assertEqual(wall._program_bytes(rows), _native_bytes(rows))
                self.assertEqual(wall._program_bytes([iter(row) for row in rows]), _native_bytes(rows))
        with self.assertRaises(TypeError):
            wall._program_bytes([iter((6, 0, 0, None))])

    def test_comparison_runs_land_on_their_own_allow_and_skip_to_the_next_run(self):
        for arch in ("x86_64", "aarch64"):
            prefix = wall._filter(arch, 3, [])[:-1]
            for length in (0, 1, 249, 250, 251, 499, 500, 501):
                with self.subTest(arch=arch, length=length):
                    # Synthetic numbers isolate the plain comparisons from every argument check.
                    rows = [{arch: 1000 + i} for i in range(length)]
                    built = wall.build_filter(arch, 3, rows)
                    expected = prefix.copy()
                    for start in range(0, length, 250):
                        stop = min(start + 250, length)
                        expected.extend((0x15, stop - i, 0, 1000 + i) for i in range(start, stop))
                        expected.extend([(0x35, 1, 1, 0), (6, 0, 0, 0x7FFF0000)])
                    expected.append((6, 0, 0, 0x50001))
                    self.assertEqual(built["program"], expected)
                    self.assertEqual(built["bytes"], _native_bytes(expected))

    def test_first_unreachable_jump_refuses_the_policy_before_loading(self):
        prctl = next(row for row in wall.load_allow_list()["rows"] if row["call"] == "prctl")
        for arch, limit in (("x86_64", 76), ("aarch64", 83)):
            with self.subTest(arch=arch):
                row = dict(prctl, options=tuple(range(limit - 1)))
                allowed = wall.build_filter(arch, 3, [row])
                self.assertEqual(allowed["program"][4][1], 255)
                row["options"] += (limit - 1,)
                with self.assertRaises(wall.WallRefused) as caught:
                    wall._built_or_refused(arch, 3, {"file": "choices.json", "rows": [row]}, "keep")
                self.assertEqual((caught.exception.code, caught.exception.step), ("wall_allow_list_refused", ""))
                self.assertIn("choices.json", caught.exception.detail)
                self.assertIn("cannot reach row 4's target", caught.exception.detail)

    def test_build_does_not_reuse_a_callers_program_or_stale_options(self):
        rows = wall.load_allow_list()["rows"]
        original = wall.build_filter("aarch64", 6, rows)
        original["program"].clear()
        prctl = next(row for row in rows if row["call"] == "prctl")
        prctl["options"] += (0xFFFFFFFF,)
        changed = wall.build_filter("aarch64", 6, rows)
        self.assertNotEqual(changed["bytes"], original["bytes"])
        self.assertEqual(changed["bytes"], _native_bytes(changed["program"]))
        self.assertEqual(wall.build_filter("aarch64", 6)["bytes"], original["bytes"])


class PolicyTests(unittest.TestCase):
    def test_mask_restore_rejects_denied_or_checked_aliases(self):
        allow = wall.load_allow_list()
        for arch in ("x86_64", "aarch64"):
            for alias in ("socket", "prctl", "kill", "chmod", "msgsnd"):
                with self.subTest(arch=arch, alias=alias):
                    with patch.dict(wall._NR_MORE[arch], {alias: wall._SIGNAL_MASK_CALL[arch]}):
                        with self.assertRaises(wall.WallRefused) as caught:
                            wall._mask_restore_or_refused(arch, allow)
                    self.assertEqual(caught.exception.code, "wall_allow_list_refused")
                    self.assertIn("rt_sigprocmask", caught.exception.detail)
                    wall._mask_restore_or_refused(arch, allow)

    def test_changed_argument_check_invalidates_the_shipped_policy(self):
        original = wall._required_check
        shipped = wall.load_allow_list()
        with patch.object(wall, "_required_check", lambda name: "caller_only" if name == "read" else original(name)):
            with self.assertRaises(wall.WallRefused) as caught:
                wall.load_allow_list()
            self.assertEqual(caught.exception.code, "wall_allow_list_refused")
            self.assertIn("(read) must carry the check 'caller_only'", caught.exception.detail)
        self.assertEqual(wall.load_allow_list(), shipped)

    def test_invalid_paths_never_need_a_kernel_handle(self):
        for value, reason in (("relative", "absolute path"), (b"/file", "absolute path"),
                              (os.path.abspath("file") + "\0suffix", "NUL byte")):
            with self.subTest(path=value), self.assertRaisesRegex(ValueError, reason):
                wall._open_paths([value])


if __name__ == "__main__":
    unittest.main()
