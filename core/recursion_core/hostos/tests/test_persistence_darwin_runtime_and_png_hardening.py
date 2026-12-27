"""Darwin descriptor failures and screenshot framing, independent of the host OS."""

from __future__ import annotations

import os
import stat
import struct
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import hostos
from recursion_core.hostos import _desktop_darwin as desktop
from recursion_core.hostos.computer_use import ComputerUseError, _encode_grayscale_png


class DarwinDescriptorTests(unittest.TestCase):
    def test_runtime_fstat_refusal_closes_descriptor(self) -> None:
        loose = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=501)
        for create, recheck in ((False, False), (True, False), (True, True)):
            with self.subTest(create=create, recheck=recheck):
                error = PermissionError("metadata unavailable")
                fs = mock.Mock(O_RDONLY=0, O_DIRECTORY=1, O_NOFOLLOW=2, O_CLOEXEC=4, fsencode=os.fsencode)
                fs.open.return_value = 42
                fs.geteuid.return_value = 501
                fs.fstat.side_effect = [loose, error] if recheck else [error]
                with mock.patch.object(hostos, "os", fs), self.assertRaises(hostos.RuntimeDirRefused) as caught:
                    hostos.DarwinHooks().runtime_dir({"XDG_RUNTIME_DIR": "/tmp/runtime"}, create=create)
                self.assertEqual(str(caught.exception), "runtime directory must be a private 0700 path")
                self.assertIs(caught.exception.__cause__, error)
                fs.close.assert_called_once_with(42)
                if recheck:
                    fs.fchmod.assert_called_once_with(42, 0o700)
                else:
                    fs.fchmod.assert_not_called()
                if not create:
                    fs.mkdir.assert_not_called()

    def test_screenshot_io_failure_closes_descriptor(self) -> None:
        for operation in ("fstat", "fdopen", "read"):
            with self.subTest(operation=operation):
                fs = mock.Mock(O_RDONLY=0, O_NOFOLLOW=1, O_CLOEXEC=2)
                fs.open.return_value = 43
                fs.fstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG, st_size=8)
                handle = mock.MagicMock()
                fs.fdopen.return_value = handle
                failing_call = handle.__enter__.return_value.read if operation == "read" else getattr(fs, operation)
                failing_call.side_effect = OSError("output unavailable")
                with mock.patch.object(desktop, "os", fs), self.assertRaises(ComputerUseError) as caught:
                    desktop._read_bounded_regular_file("capture.png", max_bytes=16)
                self.assertEqual((caught.exception.code, caught.exception.reason),
                                 ("unavailable", "host_desktop_unavailable"))
                self.assertEqual(caught.exception.detail, "OSError: output unavailable")
                fs.close.assert_called_once_with(43)


def _chunk(kind: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


class DarwinScreenshotTests(unittest.TestCase):
    def _capture(self, raw: bytes, scaled: bytes | None = None) -> bytes:
        api = mock.Mock()
        api.screen_capture_access.return_value = True
        api.screen_size.return_value = (1, 1)
        tools = {"screencapture": raw}
        if scaled is not None:
            tools["sips"] = scaled

        def run_pinned(argv, *, max_bytes):
            Path(argv[-1]).write_bytes(tools[argv[0]])
            return b""

        return desktop.darwin_capture_screenshot_png(
            lambda name: name if name in tools else None, run_pinned, max_bytes=1024, max_dim=8, api=api,
        )

    def test_complete_png_and_all_truncated_prefixes(self) -> None:
        header = _encode_grayscale_png(1, 1, 0, 0)[:33]
        pixels = zlib.compress(b"\x00\xff")
        png = (header + _chunk(b"tEXt", b"comment\x00IDAT") + _chunk(b"IDAT", pixels[:2])
               + _chunk(b"IDAT", pixels[2:]) + _chunk(b"IEND", b""))
        self.assertEqual(self._capture(png), png)
        self.assertEqual(self._capture(_encode_grayscale_png(2, 2, 0, 0), png), png)
        for end in range(len(png)):
            with self.subTest(end=end):
                self.assertIsNone(desktop._parse_png_dims(png[:end], max_dim=8))

    def test_invalid_native_and_resampled_screenshots(self) -> None:
        png = _encode_grayscale_png(1, 1, 0, 0)
        retina = _encode_grayscale_png(2, 2, 0, 0)
        sig, ihdr, rest = png[:8], png[16:29], png[33:]
        malformed = {
            "signature": b"?" + png[1:],
            "missing header": sig + rest,
            "short header": sig + _chunk(b"IHDR", ihdr[:-1]) + rest,
            "long header": sig + _chunk(b"IHDR", ihdr + b"\x00") + rest,
            "duplicate header": png[:33] + png[8:],
            "zero width": sig + _chunk(b"IHDR", bytes(4) + ihdr[4:]) + rest,
            "zero height": sig + _chunk(b"IHDR", ihdr[:4] + bytes(4) + ihdr[8:]) + rest,
            "header only": png[:33],
            "oversized chunk": png[:33] + b"\xff\xff\xff\xff" + rest[4:],
            "missing data": png[:33] + _chunk(b"tEXt", b"comment\x00IDAT") + png[-12:],
            "missing end": png[:-12],
            "truncated CRC": png[:-1],
            "nonempty end": png[:-12] + _chunk(b"IEND", b"x"),
            "trailing data": png + b"x",
        }
        for name, bad in malformed.items():
            for resample in (False, True):
                with self.subTest(case=name, resample=resample):
                    with self.assertRaises(ComputerUseError) as caught:
                        self._capture(retina, bad) if resample else self._capture(bad)
                    self.assertEqual((caught.exception.code, caught.exception.reason),
                                     ("engine_error", "invalid_screenshot_png"))
