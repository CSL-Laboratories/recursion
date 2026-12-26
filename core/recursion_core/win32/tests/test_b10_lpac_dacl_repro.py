"""Standalone reproducer for B-10: LPAC WindowStation/Desktop DACL must not grant GENERIC_ALL or WRITE_DAC/WRITE_OWNER."""

from __future__ import annotations

import ctypes
import os
import re
import unittest
from unittest import mock

from recursion_core.win32 import lpac_pool as lp

NATIVE = os.name == "nt" and hasattr(ctypes, "WinDLL")
_ACE_RE = re.compile(r"\(A;[^;]*;([^;]+);;;([^)]+)\)")

# Dangerous standard and object rights that must never be granted to the untrusted LPAC worker SID.
_FORBIDDEN_STANDARD = 0x00010000 | 0x00040000 | 0x00080000 | 0x10000000  # DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL
_FORBIDDEN_WINSTA = _FORBIDDEN_STANDARD | 0x0004 | 0x0008 | 0x0010 | 0x0040 | 0x0200
_FORBIDDEN_DESKTOP = _FORBIDDEN_STANDARD | 0x0008 | 0x0010 | 0x0020 | 0x0100
_FORBIDDEN_SDDL_TOKENS = ("GA", "WD", "WO", "SD")


def _parse_worker_mask(sddl: str, worker_sid: str) -> int:
    aces = _ACE_RE.findall(sddl)
    worker_rights = [rights for rights, sid in aces if sid == worker_sid]
    if len(worker_rights) != 1:
        raise AssertionError(f"expected exactly one ACE for {worker_sid} in {sddl!r}, got {worker_rights!r}")
    rights = worker_rights[0]
    for tok in _FORBIDDEN_SDDL_TOKENS:
        if tok in rights:
            raise AssertionError(f"forbidden SDDL token {tok!r} granted to LPAC worker in {sddl!r}")
    if not rights.startswith(("0x", "0X")):
        raise AssertionError(f"expected explicit numeric rights mask for LPAC worker, got {rights!r} in {sddl!r}")
    return int(rights, 16)


class B10LpacDesktopDaclReproTests(unittest.TestCase):
    def _mock_backend(self) -> tuple[lp.Win32LpacBackend, list[str]]:
        sddls: list[str] = []
        dlls = (ctypes, mock.Mock(), mock.Mock(), mock.Mock(), None, None)
        with mock.patch.object(lp, "_native", return_value=dlls):
            api = lp.Win32LpacBackend()
        api.u.GetProcessWindowStation.return_value = 10
        api.u.CreateWindowStationW.return_value = 11
        api.u.CreateDesktopW.return_value = 12

        def capture_descriptor(sddl: str) -> int:
            sddls.append(sddl)
            return 100 + len(sddls)

        api._descriptor = mock.Mock(side_effect=capture_descriptor)
        return api, sddls

    def test_create_desktop_uses_least_privilege_non_ga_dacl_for_lpac_worker(self) -> None:
        api, sddls = self._mock_backend()
        worker_sid = "S-1-15-2-10-20-30-40-50-60-70"
        slot = lp.LpacSlot(0, "local", appcontainer_sid=worker_sid)
        self.assertEqual(api.create_desktop(slot), (11, 12))
        self.assertGreaterEqual(len(sddls), 1)
        for sddl in sddls:
            self.assertTrue(sddl.startswith("D:P"), sddl)
            self.assertIn("(A;;GA;;;OW)", sddl)
            self.assertNotIn(f"(A;;GA;;;{worker_sid})", sddl)

        ws_mask = _parse_worker_mask(sddls[0], worker_sid)
        desk_mask = _parse_worker_mask(sddls[-1], worker_sid)
        self.assertEqual(ws_mask & _FORBIDDEN_WINSTA, 0, f"ws_mask={ws_mask:#x}")
        self.assertNotEqual(ws_mask, 0)
        self.assertEqual(desk_mask & _FORBIDDEN_DESKTOP, 0, f"desk_mask={desk_mask:#x}")
        self.assertEqual(desk_mask & 0x0080, 0x0080)  # DESKTOP_WRITEOBJECTS
        self.assertEqual(desk_mask & 0x0004, 0x0004)  # DESKTOP_CREATEMENU
        self.assertEqual(desk_mask, 0x200C7)

    @unittest.skipUnless(NATIVE, "requires live Windows advapi32")
    def test_native_windows_accepts_generated_worker_sddls(self) -> None:
        api_mock, sddls = self._mock_backend()
        worker_sid = "S-1-15-2-10-20-30-40-50-60-70"
        slot = lp.LpacSlot(0, "local", appcontainer_sid=worker_sid)
        api_mock.create_desktop(slot)
        real = lp.Win32LpacBackend()
        for sddl in sddls:
            self.assertNotIn(f"(A;;GA;;;{worker_sid})", sddl)
            ptr = real._descriptor(sddl)
            try:
                self.assertTrue(ptr)
            finally:
                real.k.LocalFree(ptr)


if __name__ == "__main__":
    unittest.main()
