"""Portable boundary tests for startup, desktop input, capture and escrow journals."""

from __future__ import annotations

import errno
import json
import math
import os
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core import hostos
from recursion_core.hostos import _computer_use_host as host
from recursion_core.hostos import _cua_escrow_guards as guards
from recursion_core.hostos import _desktop_darwin as mac
from recursion_core.hostos import _desktop_native as native
from recursion_core.hostos import _desktop_win32 as win
from recursion_core.hostos import computer_use as cu
from recursion_core.hostos import cua_escrow as escrow
from recursion_core.workspace import _durable_io as dio


class StartHooks(unittest.TestCase):
    def test_unreadable_linger_probe_has_the_operator_refusal(self):
        probe = hostos.LinuxHooks().check_operator
        for reply in (UnicodeDecodeError("ascii", b"\xff", 0, 1, "bad"), SimpleNamespace(stdout=None)):
            with self.subTest(reply=type(reply).__name__), self.assertRaisesRegex(RuntimeError, "Linger=yes"):
                probe("operator", mock.Mock(side_effect=[reply]))

    def test_invalid_operator_never_reaches_loginctl(self):
        for name in ("", "--help", "a\0b", None):
            call = mock.Mock(return_value=SimpleNamespace(stdout="yes"))
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "Linger=yes"):
                hostos.LinuxHooks().check_operator(name, call)
            call.assert_not_called()

    def test_launch_agent_requires_the_exact_label_and_running_state(self):
        probe = hostos.DarwinHooks().check_operator
        with mock.patch.object(os, "getuid", return_value=42, create=True):
            def check(text, label="agent"):
                reply = SimpleNamespace(stdout=text)
                probe("op", mock.Mock(return_value=reply), {"XPC_SERVICE_NAME": label})

            good = "gui/42/agent = {\n\tstate = running\n}\n"
            check(good)
            for label in (None, 1, "agent\n", "\tagent", "\u00a0agent"):
                with self.subTest(label=label), self.assertRaisesRegex(RuntimeError, "LaunchAgent"):
                    check(good, label)
            for text in (good.replace("agent", "agent.beta"), good.replace("running", "running-late"),
                         good.replace("state", "previous state"), good.replace("state", "state = waiting\n\tchild = {\n\t\tstate")):
                with self.subTest(text=text), self.assertRaisesRegex(RuntimeError, "LaunchAgent"):
                    check(text)

    def test_invalid_runtime_paths_are_typed_before_io(self):
        with mock.patch.object(os, "getuid", return_value=42, create=True):
            for hooks in (hostos.LinuxHooks(), hostos.DarwinHooks()):
                for path in (False, [], 1, b"/runtime", "/bad\x00path"):
                    with self.subTest(host=type(hooks).__name__, path=path), self.assertRaises(hostos.RuntimeDirRefused):
                        hooks.runtime_dir({"XDG_RUNTIME_DIR": path}, create=False)

    def test_runtime_create_requires_an_exact_boolean(self):
        with (mock.patch.object(os, "O_DIRECTORY", 1, create=True),
              mock.patch.object(os, "O_NOFOLLOW", 2, create=True),
              mock.patch.object(os, "O_CLOEXEC", 4, create=True),
              mock.patch.object(os, "geteuid", return_value=42, create=True),
              mock.patch.object(os, "mkdir") as make, mock.patch.object(os, "open", side_effect=FileNotFoundError)):
            for create in ("false", 0, None):
                with self.subTest(create=create), self.assertRaises(hostos.RuntimeDirRefused):
                    hostos.DarwinHooks().runtime_dir({"XDG_RUNTIME_DIR": "/tmp/example"}, create=create)
            make.assert_not_called()

    def test_runtime_descriptor_errors_close_once_and_refuse(self):
        with (mock.patch.object(os, "O_DIRECTORY", 1, create=True),
              mock.patch.object(os, "O_NOFOLLOW", 2, create=True),
              mock.patch.object(os, "O_CLOEXEC", 4, create=True),
              mock.patch.object(os, "geteuid", return_value=42, create=True),
              mock.patch.object(os, "mkdir"), mock.patch.object(os, "open", return_value=17),
              mock.patch.object(os, "fstat") as info, mock.patch.object(os, "close") as close):
            info.return_value = SimpleNamespace(st_mode=0o40700, st_uid=42)
            for failure in ("fstat", "close"):
                info.side_effect = OSError("io") if failure == "fstat" else None
                close.side_effect = OSError("io") if failure == "close" else None
                for create in (False, True):
                    with self.subTest(create=create, failure=failure), self.assertRaises(hostos.RuntimeDirRefused):
                        hostos.DarwinHooks().runtime_dir({"XDG_RUNTIME_DIR": "/var/folders/example"}, create=create)
            self.assertEqual(close.call_args_list, [mock.call(17)] * 4)


class HostBounds(unittest.TestCase):
    def test_invalid_platform_does_not_fall_back_to_local_desktop(self):
        for platform in (False, b"linux", "", "  ", "linux\0", "linux\n", "linux\u00e9"):
            with self.subTest(platform=platform), self.assertRaises(cu.ComputerUseError) as err:
                host.HostDesktopBackend(platform=platform)
            self.assertEqual("invalid_argument", err.exception.reason)

    def test_argument_names_and_screen_dimensions_are_exact(self):
        class Name(str):
            pass

        for width, height in ((True, 2), (4.0, 2), (1, math.inf), (0, 1), (1, None)):
            with self.subTest(width=width, height=height), self.assertRaises(cu.ComputerUseError):
                host.checked_input_arguments("key_press", {"key": "a"}, width, height)
        with self.assertRaises(cu.ComputerUseError):
            host.checked_input_arguments("move", {Name("x"): 0, "y": 0}, 1, 1)

    def test_modifier_list_is_detached_before_normalization(self):
        mods = ["shift"]
        normalize = cu.normalize_action_arguments

        def mutate(*args, **kwargs):
            mods[:] = ["ctrl"]
            return normalize(*args, **kwargs)

        with mock.patch.object(cu, "normalize_action_arguments", mutate):
            result = host.checked_input_arguments("key_press", {"key": "x", "modifiers": mods}, 1, 1)
        self.assertEqual(["shift"], result["modifiers"])

    def test_stale_size_query_cannot_undo_a_newer_measurement(self):
        for measure in ("query", "capture"):
            with self.subTest(measure=measure):
                api = desktop()
                backend = host.HostDesktopBackend(platform="win32", native_api=api)
                entered, resume = threading.Event(), threading.Event()

                def sizes():
                    if entered.is_set():
                        return 2, 2
                    entered.set()
                    self.assertTrue(resume.wait(10))
                    return 800, 600

                api.screen_size.side_effect = sizes
                with ThreadPoolExecutor(1) as pool:
                    first = pool.submit(backend.query_screen_size)
                    try:
                        self.assertTrue(entered.wait(10))
                        if measure == "capture":
                            backend.observe("screenshot", {})
                        else:
                            self.assertEqual((2, 2), backend.query_screen_size())
                    finally:
                        resume.set()
                    first.result(timeout=10)
                self.assertEqual((2, 2), backend.screen_bounds())

    def test_pinned_runner_rejects_malformed_arguments_and_caps_before_launch(self):
        run = host.HostDesktopBackend()._run_pinned
        with mock.patch.object(subprocess, "Popen", side_effect=OSError("unexpected launch")) as launch:
            for argv in ("tool", b"tool", [], ["tool", 2], ["tool", "a\0b"]):
                with self.subTest(argv=argv), self.assertRaises(cu.ComputerUseError):
                    run(argv)
            for limit in (-1, True, "3", 1.5, math.nan, math.inf):
                with self.subTest(limit=limit), self.assertRaises(cu.ComputerUseError):
                    run(["tool"], max_bytes=limit)
            launch.assert_not_called()

    def process(self):
        proc = self.enterContext(mock.patch.object(subprocess, "Popen")).return_value
        proc.poll.return_value = None
        proc.stdout.read.return_value = b""
        proc.wait.return_value = 0
        self.enterContext(mock.patch.object(os, "set_blocking"))
        timer = self.enterContext(mock.patch.object(threading, "Timer")).return_value
        return proc, timer

    def test_interrupted_read_reaps_and_joins_watchdog(self):
        proc, timer = self.process()
        proc.stdout.read.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            host.HostDesktopBackend()._run_pinned(["tool"])
        proc.kill.assert_called_once()
        proc.wait.assert_called_once()
        proc.stdout.close.assert_called_once()
        timer.cancel.assert_called_once()
        timer.join.assert_called_once()

    def test_watchdog_started_before_an_interruption_is_joined(self):
        proc, timer = self.process()
        timer.ident = 37
        timer.start.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            host.HostDesktopBackend()._run_pinned(["tool"])
        timer.cancel.assert_called_once()
        timer.join.assert_called_once()
        proc.kill.assert_called_once()
        proc.wait.assert_called_once()

    def test_interrupted_poll_still_kills_and_waits(self):
        proc, _ = self.process()
        proc.poll.side_effect = KeyboardInterrupt
        proc.stdout.read.side_effect = OSError("pipe")
        with self.assertRaises(KeyboardInterrupt):
            host.HostDesktopBackend()._run_pinned(["tool"])
        proc.kill.assert_called_once()
        proc.wait.assert_called_once()
        proc.stdout.close.assert_called_once()

    def test_deadline_also_applies_after_eof_when_timer_is_delayed(self):
        proc, _ = self.process()
        proc.poll.return_value = 0
        clock = mock.Mock(return_value=0.0)

        def late_exit(timeout):
            clock.return_value = 6.0
            return 0

        proc.wait.side_effect = late_exit
        with mock.patch.object(host.time, "monotonic", clock), self.assertRaisesRegex(cu.ComputerUseError, "timed out"):
            host.HostDesktopBackend(timeout_s=5)._run_pinned(["tool"])

    def test_corrupt_png_cannot_publish_new_bounds(self):
        png = cu._encode_grayscale_png(8, 8, 1, 1)
        backend = host.HostDesktopBackend(platform="linux", width=4, height=4)
        backend.check_available = lambda action: None
        backend._resolve_binary = lambda name: name
        for index in (19, 29, -1):
            broken = bytearray(png)
            broken[index] ^= 1
            backend._run_pinned = mock.Mock(return_value=bytes(broken))
            with self.subTest(index=index), self.assertRaises(cu.ComputerUseError) as err:
                backend.observe("screenshot", {})
            self.assertEqual("invalid_screenshot_png", err.exception.reason)
            self.assertEqual((4, 4), backend.screen_bounds())


def desktop():
    api = mock.Mock()
    api.screen_size.return_value = (2, 2)
    api.capture_bgra.return_value = bytes(16)
    api.is_interactive_station.return_value = True
    api.set_cursor_pos.return_value = True
    api.accessibility_trusted.return_value = True
    api.screen_capture_access.return_value = True
    return api


class CaptureTests(unittest.TestCase):
    def test_invalid_limits_cannot_start_a_capture(self):
        for name in ("max_bytes", "max_dim"):
            for value in (True, -1, 0, math.inf, math.nan, "1", 2.0):
                limits = {"max_bytes": 4096, "max_dim": 10, name: value}
                for platform in ("win32", "darwin"):
                    with self.subTest(platform=platform, limit=name, value=value):
                        api = desktop()
                        run = mock.Mock()
                        with self.assertRaises(cu.ComputerUseError):
                            if platform == "darwin":
                                native.darwin_capture_screenshot_png(str, run, api=api, **limits)
                            else:
                                native.win32_capture_screenshot_png(api=api, **limits)
                        api.capture_bgra.assert_not_called()
                        run.assert_not_called()

    def test_oversized_integer_cap_is_not_formatted_or_preallocated(self):
        cap = 10**5000
        png = native.win32_capture_screenshot_png(api=desktop(), max_bytes=cap, max_dim=8)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "frame"
            path.write_bytes(png)
            self.assertEqual(png, mac._read_bounded_regular_file(str(path), max_bytes=cap))

    def test_darwin_refuses_truncated_raw_and_resampled_frames(self):
        for scale in (False, True):
            with self.subTest(scale=scale):
                paths = []

                def capture(argv, **kwargs):
                    path = Path(argv[-1])
                    paths.append(path)
                    png = cu._encode_grayscale_png(4, 4, 0, 0)
                    path.write_bytes(png if scale and len(paths) == 1 else png[:24])

                with self.assertRaises(cu.ComputerUseError) as err:
                    native.darwin_capture_screenshot_png(str, capture, api=desktop(), max_bytes=4096, max_dim=8)
                self.assertEqual("invalid_screenshot_png", err.exception.reason)
                self.assertFalse(paths[0].parent.exists())

    def test_darwin_output_cap_does_not_shrink_logical_screen(self):
        def capture(argv, **kwargs):
            Path(argv[-1]).write_bytes(cu._encode_grayscale_png(2 if len(argv) == 5 else 1, 1, 0, 0))

        _, screen = native.darwin_capture_screenshot_with_size(str, capture, api=desktop(), max_bytes=4096, max_dim=1)
        self.assertEqual((2, 2), screen)

    def test_darwin_io_errors_are_typed_and_close_the_descriptor(self):
        with self.assertRaises(cu.ComputerUseError):
            mac._read_bounded_regular_file("x\0y", max_bytes=42)
        with (mock.patch.object(os, "open", return_value=71), mock.patch.object(os, "close") as close,
              mock.patch.object(os, "fstat", side_effect=OSError("io")), self.assertRaises(cu.ComputerUseError)):
            mac._read_bounded_regular_file("frame", max_bytes=42)
        close.assert_called_once_with(71)

    def test_public_encoder_reads_one_snapshot_of_mutable_pixels(self):
        original = bytes(4 * 64)
        encode = native.encode_bgra_png
        expected = encode(original, 1, 64, max_bytes=1024)
        compress = win.zlib.compressobj
        for wrap in (lambda b: b, lambda b: memoryview(b).toreadonly()):
            buf = bytearray(original)
            encoder = compress(level=6)

            def change_after_first_band(data):
                buf[:] = b"\xff" * len(buf)
                return encoder.compress(data)

            fake = SimpleNamespace(compress=change_after_first_band, flush=encoder.flush)
            with mock.patch.object(win.zlib, "compressobj", return_value=fake):
                self.assertEqual(expected, encode(wrap(buf), 1, 64, max_bytes=1024))

    def test_darwin_mkdtemp_failure_has_a_desktop_refusal(self):
        run = mock.Mock()
        with (mock.patch.object(tempfile, "mkdtemp", side_effect=OSError("full")),
              self.assertRaises(cu.ComputerUseError) as err):
            native.darwin_capture_screenshot_png(str, run, api=desktop(), max_bytes=4096, max_dim=8)
        self.assertEqual("host_desktop_unavailable", err.exception.reason)
        run.assert_not_called()

    def test_win32_failed_encoding_releases_export_even_with_live_traceback(self):
        for cap in (60, 1024):
            buf = bytearray(16 if cap == 60 else 15)
            try:
                native.encode_bgra_png(buf, 2, 2, max_bytes=cap)
            except cu.ComputerUseError:
                buf.clear()
            else:
                self.fail("bad buffer or cap accepted")


class InputTests(unittest.TestCase):
    def test_native_probes_require_explicit_booleans(self):
        for value in ("false", 1, [], object()):
            with self.subTest(value=value):
                api = desktop()
                api.accessibility_trusted.return_value = api.screen_capture_access.return_value = value
                api.is_interactive_station.return_value = value
                self.assertEqual((False, False, False), (
                    native.darwin_accessibility_trusted(api), native.darwin_screen_capture_access(api),
                    native.win32_display_available(api),
                ))
                with self.assertRaises(cu.ComputerUseError):
                    native.win32_screen_size(api)

    def test_unavailable_native_probes_do_not_crash_capabilities(self):
        for platform in ("win32", "darwin"):
            with self.subTest(platform=platform):
                api = desktop()
                api.screen_size.side_effect = RuntimeError("display offline")
                api.screen_capture_access.side_effect = RuntimeError("unavailable")
                api.accessibility_trusted.side_effect = RuntimeError("unavailable")
                backend = host.HostDesktopBackend(platform=platform, native_api=api)
                backend._resolve_binary = str
                caps = backend.capabilities()
                self.assertFalse(caps["display_available"])
                self.assertEqual((1920, 1080), (caps["width"], caps["height"]))

    def test_direct_osascript_builder_validates_keyboard_arguments(self):
        build = native.build_darwin_osascript_argv
        for action, args in (("type_text", {"text": "a\0b"}), ("key_press", {"key": "a", "modifiers": "bad"}),
                             ("key_press", {"key": "unlisted", "modifiers": []})):
            with self.subTest(args=args), self.assertRaises(cu.ComputerUseError):
                build("osascript", action, args)
        self.assertIn("command down", build("osascript", "key_press", {"key": "A", "modifiers": "cmd"})[-1])

    def test_release_interruption_does_not_leak_remaining_mac_events(self):
        api = object.__new__(mac._DarwinNativeApi)
        api._cf = mock.Mock()
        api._cf.CFRelease.side_effect = [KeyboardInterrupt, None, None]
        with self.assertRaises(KeyboardInterrupt):
            with api._held() as held:
                held.extend([1, None, 2, 3])
        self.assertEqual(api._cf.CFRelease.call_args_list, [mock.call(i) for i in (1, 2, 3)])

    def test_interrupted_win32_dispatch_releases_possible_downs(self):
        flags, keys = win._Win32NativeApi, native.WIN32_VK_MAP
        for action, args, releases in (
            ("click", {"x": 0, "y": 1}, [(flags.MOUSEEVENTF_LEFTUP, 0)]),
            ("key_press", {"key": "a", "modifiers": ["ctrl"]},
             [(keys["a"], 0, flags.KEYEVENTF_KEYUP), (keys["ctrl"], 0, flags.KEYEVENTF_KEYUP)]),
        ):
            with self.subTest(action=action):
                api = desktop()
                send = api.send_mouse if action == "click" else api.send_keyboard
                send.side_effect = [KeyboardInterrupt, len(releases)]
                with self.assertRaises(KeyboardInterrupt):
                    native.win32_execute_input(action, args, api=api)
                self.assertEqual(2, send.call_count)
                self.assertEqual((releases,), send.call_args.args)

    def test_win32_input_rejects_non_integer_or_impossible_counts(self):
        for value in (True, 1.0, "1", None, -1, 3):
            for action, args in (("scroll", {"dy": 1}), ("key_press", {"key": "a"}),
                                 ("drag", {"x": 0, "y": 0, "to_x": 1, "to_y": 1})):
                with self.subTest(value=value, action=action):
                    api = desktop()
                    api.send_mouse.side_effect = [value, 1, 1]
                    api.send_keyboard.side_effect = [value, 1, 1]
                    with self.assertRaises(cu.ComputerUseError):
                        native.win32_execute_input(action, args, api=api)
                    if action == "drag":
                        api.set_cursor_pos.assert_called_once_with(0, 0)
                        self.assertEqual([(win._Win32NativeApi.MOUSEEVENTF_LEFTUP, 0)], api.send_mouse.call_args.args[0])

    def test_win32_compensation_cannot_claim_more_events_than_pending(self):
        send = mock.Mock(return_value=2)
        self.assertFalse(win._send_compensating(send, [(4, 0)]))

    def test_win32_cursor_requires_an_explicit_success(self):
        api = desktop()
        api.set_cursor_pos.return_value = "false"
        with self.assertRaises(cu.ComputerUseError):
            native.win32_execute_input("click", {"x": 1, "y": 1}, api=api)
        api.send_mouse.assert_not_called()


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "ledger"

    def read(self, limit, path=None):
        return guards.read_journal_payload(self.path if path is None else path, self.latch,
                                           max_bytes=limit, error_cls=escrow.EscrowError)

    def taints(self, call, *args):
        self.latch = escrow._EscrowTaintLatch()
        with self.assertRaises(escrow.EscrowError) as caught:
            call(*args)
        self.assertEqual("E_CUA_JOURNAL_TAINTED", caught.exception.code)
        self.assertTrue(self.latch.tainted)

    def test_nul_path_is_a_tainted_journal(self):
        path = self.path.with_name("a\0b")
        self.taints(self.read, 20, path)
        self.assertIsNone(guards.journal_bytes_match(path, b""))

    def test_invalid_caps_never_look_like_a_missing_journal(self):
        for value in (-1, True, math.inf, math.nan, "42"):
            with self.subTest(limit=value):
                self.taints(self.read, value)

    def test_large_limit_does_not_drive_read_allocation(self):
        self.latch = escrow._EscrowTaintLatch()
        self.path.write_bytes(b"ok")
        self.assertEqual(b"ok", self.read(10**100))

    def test_override_cannot_substitute_unbounded_path_read_for_open_file(self):
        class Different(type(self.path)):
            def read_bytes(self):
                return b"other"

        self.path.write_bytes(b"stored")
        self.latch = escrow._EscrowTaintLatch()
        self.assertEqual(b"stored", self.read(10, Different(self.path)))

    def test_incremental_reads_handle_short_reads_and_close_on_interrupt(self):
        self.path.write_bytes(b"ab")
        self.latch = escrow._EscrowTaintLatch()
        read = os.read
        close = os.close
        for mode in ("journal", "capture", "match"):
            for stop in (False, True):
                seen = []

                def short(fd, count):
                    self.assertGreater(count, 0)
                    self.assertLessEqual(count, 65536)
                    if seen:
                        if stop:
                            raise KeyboardInterrupt
                        return read(fd, count)
                    seen.append(fd)
                    return read(fd, 1)

                with (self.subTest(mode=mode, stop=stop),
                      mock.patch.object(os, "read", short), mock.patch.object(os, "close", wraps=close) as closed):
                    def run():
                        if mode == "journal":
                            return self.read(1000000)
                        if mode == "capture":
                            return mac._read_bounded_regular_file(str(self.path), max_bytes=1000000)
                        return guards.journal_bytes_match(self.path, b"ab")

                    if stop:
                        with self.assertRaises(KeyboardInterrupt):
                            run()
                    else:
                        self.assertEqual(True if mode == "match" else b"ab", run())
                    self.assertEqual(1, len(seen))
                    closed.assert_called_once_with(seen[0])

    def test_file_substitution_between_stat_and_open_is_refused(self):
        self.path.write_bytes(b"before")
        other = self.path.with_name("other")
        other.write_bytes(b"after!")
        real_open = os.open
        with mock.patch.object(os, "open", side_effect=lambda path, flags: real_open(other, flags)):
            self.taints(self.read, 6)
            self.assertFalse(guards.journal_bytes_match(self.path, b"after!"))

    def test_only_the_journal_envelope_is_accepted(self):
        counts = escrow.EscrowLedger().counts()
        data = json.dumps({"counts": counts, "states": {}}).encode()
        self.path.write_bytes(data)
        self.assertEqual(counts, escrow.EscrowLedger(self.path).counts())
        for extra in (b'"unknown":1', b'"other":NaN', b'"states":{}', b'"deep":' + b"[" * 3000 + b"]" * 3000):
            self.path.write_bytes(data[:-1] + b"," + extra + b"}")
            with self.subTest(extra=extra[:12]), self.assertRaises(escrow.EscrowError) as err:
                escrow.EscrowLedger(self.path)
            self.assertEqual("E_CUA_JOURNAL_TAINTED", err.exception.code)

    def test_short_write_does_not_publish_or_leave_a_temporary_file(self):
        ledger = escrow.EscrowLedger(self.path)
        ledger.mint(1)
        before = self.path.read_bytes()
        original = tempfile.NamedTemporaryFile

        def short_write(**kwargs):
            stream = original(**kwargs)
            write = stream.write
            stream.write = lambda data: write(data[:1])
            return stream

        with mock.patch.object(tempfile, "NamedTemporaryFile", short_write), self.assertRaises(escrow.EscrowError):
            ledger.mint(1)
        self.assertEqual(1, ledger.issued)
        self.assertEqual(before, self.path.read_bytes())
        self.assertTrue(ledger._latch.tainted)
        self.assertEqual([self.path], list(self.path.parent.iterdir()))

    def test_uncertain_replacement_taints_even_if_reconciliation_is_interrupted(self):
        ledger = escrow.EscrowLedger(self.path)

        def interrupted(src, dst, **kwargs):
            os.replace(src, dst)
            raise OSError(errno.EMFILE, "directory unavailable")

        with (mock.patch.object(dio, "replace_atomic", interrupted),
              mock.patch.object(escrow, "_journal_bytes_match", side_effect=KeyboardInterrupt),
              self.assertRaises(KeyboardInterrupt)):
            ledger.mint(1)
        self.assertTrue(ledger._latch.tainted)
        self.assertEqual(1, escrow.EscrowLedger(self.path).issued)
        with self.assertRaises(escrow.EscrowError):
            ledger.mint(2)

    def test_replacement_with_unreadable_temp_metadata_cannot_leave_latch_clean(self):
        ledger = escrow.EscrowLedger(self.path)

        def interrupted(src, dst, **kwargs):
            os.replace(src, dst)
            raise KeyboardInterrupt

        lstat = os.lstat

        def metadata(path):
            if path != self.path:
                raise OSError(errno.EIO, "metadata unavailable")
            return lstat(path)

        with (mock.patch.object(dio, "replace_atomic", interrupted),
              mock.patch.object(os, "lstat", metadata),
              self.assertRaises(KeyboardInterrupt)):
            ledger.mint(1)
        self.assertTrue(ledger._latch.tainted)
        self.assertEqual(1, ledger.issued)


class EvidenceTests(unittest.TestCase):
    def test_issuer_validation_precedes_deduplication(self):
        class Key(str):
            pass

        key = "ab" * 32
        for values in ([key, Key(key)], bytearray(), memoryview(b"")):
            with self.subTest(kind=type(values).__name__), self.assertRaises(escrow.EscrowError) as err:
                escrow._normalize_trusted_issuers(values)
            self.assertEqual("E_CUA_UNTRUSTED_ISSUER", err.exception.code)

    def test_unhashable_snapshot_key_has_a_schema_refusal(self):
        class Pairs(dict):
            def items(self):
                return [([], 1)]

        with self.assertRaises(escrow.EscrowError) as err:
            escrow._snapshot(Pairs())
        self.assertEqual("E_CUA_SCHEMA_INVALID", err.exception.code)

    def test_token_attributes_use_the_same_blocked_name_checks_as_mappings(self):
        target = escrow.TargetBinding(1, "t", "a", "s", "w", "f", "d", "r", "n", {}, 1, {}, "mask")
        vars(target)["client_phash"] = "bits"
        with self.assertRaises(escrow.EscrowError) as err:
            escrow.reject_client_hash(target)
        self.assertEqual("E_CUA_CLIENT_HASH", err.exception.code)

    def test_invalid_algorithm_and_contradictory_digest_aliases_cannot_pass(self):
        proof = {"alg": "sha256", "hex": "ab" * 32}
        for bad in ({"alg": 10**5000}, {"digest": "cd" * 32}, {"value": "01" * 32}):
            target = SimpleNamespace(crop_digest=proof | bad, ssim_mask_ref="mask")
            with self.subTest(field=next(iter(bad))), self.assertRaises(escrow.EscrowError) as err:
                escrow._pixels(target, {"crop_digest": dict(target.crop_digest)})
            self.assertEqual("E_CUA_L5_PIXELS", err.exception.code)

    def test_dpi_rounding_near_half_a_pixel_is_exact(self):
        # The scaled x is just over 1000000000.5, which float rounds to the tie.
        actual = {"x": 1000000000, "y": 0, "w": 10, "h": 10}
        dpi, scale = 2000000000, 1999999999
        escrow._check_box_match(dict(actual, x=999999999), dpi, actual, scale)
        with self.assertRaises(escrow.EscrowError) as err:
            escrow._check_box_match(dict(actual, x=999999998), dpi, actual, scale)
        self.assertEqual("E_CUA_L4_BBOX", err.exception.code)

    def test_bad_gray_buffer_is_not_pinned_by_the_error(self):
        buf = bytearray(3)
        try:
            escrow.downscale_box_gray(buf, 2, 2, 1, 1)
        except escrow.EscrowError as exc:
            self.assertEqual("E_CUA_SCHEMA_INVALID", exc.code)
            buf.clear()
        else:
            self.fail("short pixels accepted")


if __name__ == "__main__":
    unittest.main()
