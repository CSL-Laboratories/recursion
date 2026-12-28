"""Regressions for TUI burst paste, app/loop locking, setup lazy boot, and launchd hardening."""

from __future__ import annotations

import json
import os
import plistlib
import subprocess
import sys
import threading
import typing
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.commands import setup
from recursion_core.daemon_install import InstallRefused, Roots, launchd
from recursion_core.tui.app import Loop, TuiApp
from recursion_core.tui.tests.fakes import Clock, FakeDriver, RecordingAPI

CORE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(setup.__file__)))))


class _TrackingLock:
    def __init__(self, inner) -> None:
        self._inner = inner
        self.depth = 0
        self.entries = 0

    def __enter__(self):
        self._inner.acquire()
        self.depth += 1
        self.entries += 1
        return self

    def __exit__(self, *exc):
        self.depth -= 1
        self._inner.release()
        return False


def _fresh_app() -> tuple[TuiApp, RecordingAPI]:
    driver = FakeDriver()
    driver.start_run()
    api = RecordingAPI(driver.api)
    app = TuiApp(api, clock=Clock(), environ={"NO_COLOR": "1"})
    app.open()
    api.calls.clear()
    return app, api


class TuiBurstPasteAndLockTests(unittest.TestCase):
    def test_multiline_unbracketed_burst_paste_keeps_submit_guard_until_burst_drains(self) -> None:
        app, api = _fresh_app()
        app.press(":", burst=True)
        for ch in "stop run-1":
            app.press(ch, burst=True)
        app.press("enter", burst=True)
        self.assertIn("press Enter to send it", app.notice)
        app.press("enter", burst=True)
        self.assertEqual(api.calls, [])
        self.assertTrue(app._line_burst)
        self.assertEqual(app.mode, "command")
        self.assertIn("press Enter twice on its own to send it", app.notice)
        # First lone Enter after consecutive burst Enters clears the re-armed guard.
        app.press("enter", burst=False)
        self.assertEqual(api.calls, [])
        self.assertFalse(app._line_burst)
        self.assertEqual(app.mode, "command")
        self.assertIn("press Enter to send it", app.notice)
        # Second lone Enter sends the command.
        app.press("enter", burst=False)
        self.assertEqual(api.calls, [("run.stop", {"run_id": "run-1"})])

    def test_consecutive_burst_newlines_never_submit_command(self) -> None:
        app, api = _fresh_app()
        for ch in ":stop run-1":
            app.press(ch, burst=False)
        app.press("enter", burst=True)
        self.assertEqual(api.calls, [])
        app.press("enter", burst=True)
        self.assertTrue(app._line_burst)
        self.assertIn("press Enter twice on its own to send it", app.notice)
        app.press("enter", burst=False)
        self.assertEqual(api.calls, [])
        self.assertEqual(app.mode, "command")
        self.assertIn("press Enter to send it", app.notice)
        # Opening pager search clears any stale burst-enter mark.
        app._burst_enter = True
        app._page("pager.search", burst=False)
        self.assertFalse(app._burst_enter)
        self.assertEqual((app.mode, app.line_kind), ("command", "search"))

    def test_open_transcript_and_live_rows_hold_app_lock(self) -> None:
        app, api = _fresh_app()
        tracked = _TrackingLock(app._lock)
        app._lock = tracked

        depths: dict[str, int] = {}
        orig_status_row = app.status_row

        def spy_status_row() -> str:
            depths["live_rows"] = tracked.depth
            return orig_status_row()

        app.status_row = spy_status_row  # type: ignore[method-assign]
        rows = app.live_rows()
        self.assertTrue(rows)
        self.assertGreaterEqual(depths.get("live_rows", 0), 1)

        orig_setdefault = app.transcripts.setdefault

        class _TrackedDict(dict):
            def setdefault(self, key, default=None):
                depths["open_transcript"] = tracked.depth
                return super().setdefault(key, default)

        app.transcripts = _TrackedDict(app.transcripts)
        _ = orig_setdefault
        app.open_transcript("sess-1")
        self.assertGreaterEqual(depths.get("open_transcript", 0), 1)
        self.assertEqual(app.pane, "sess-1")

        api.calls.clear()
        app.close()
        app.open_transcript("sess-2")
        self.assertEqual(app.pane, "sess-1")
        self.assertEqual(api.calls, [])

    def test_loop_tick_synchronizes_dropped_events_and_concurrent_access(self) -> None:
        app, api = _fresh_app()
        loop = Loop(app, api, event_cap=1, sink=lambda frame: None)
        app_lock = _TrackingLock(app._lock)
        events_lock = _TrackingLock(loop._events_lock)
        paint_lock = _TrackingLock(loop._paint_lock)
        app._lock = app_lock
        loop._events_lock = events_lock
        loop._paint_lock = paint_lock

        loop.post_event({"run_id": "run-1", "text": "one\n"})
        loop.post_event({"run_id": "run-1", "text": "two\n"})
        self.assertEqual(loop.dropped_events, 1)

        seen_depth: list[int] = []
        orig_setattr = TuiApp.__setattr__

        def watch_setattr(target, name, value):
            if target is app and name == "skipped_events":
                seen_depth.append(app_lock.depth)
            return orig_setattr(target, name, value)

        before_events_entries = events_lock.entries
        with mock.patch.object(TuiApp, "__setattr__", watch_setattr):
            loop.tick()
        self.assertEqual(seen_depth, [1])
        self.assertGreater(events_lock.entries, before_events_entries)
        self.assertEqual(app.skipped_events, 1)
        self.assertEqual(loop.frames, 1)

        # Free-threaded concurrency check across resize, live_rows, open_transcript, post_event, and tick.
        errors: list[BaseException] = []
        stop_flag = threading.Event()

        def worker_resize() -> None:
            try:
                for i in range(60):
                    app.resize(60 + (i % 40), 18 + (i % 10))
                    app.live_rows()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def worker_events() -> None:
            try:
                for i in range(60):
                    loop.post_event({"run_id": "run-1", "text": f"line {i}\n"})
                    if i % 10 == 0:
                        app.open_transcript(f"sess-{i % 3}")
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def worker_ticks() -> None:
            try:
                while not stop_flag.is_set():
                    loop.tick()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [
            threading.Thread(target=worker_resize),
            threading.Thread(target=worker_events),
            threading.Thread(target=worker_ticks),
        ]
        for t in threads:
            t.start()
        threads[0].join()
        threads[1].join()
        stop_flag.set()
        threads[2].join()
        loop.tick()
        self.assertEqual(errors, [])
        self.assertEqual(app.skipped_events, loop.dropped_events)
        self.assertGreaterEqual(loop.frames, 2)
        self.assertIsNotNone(loop.frame)
        self.assertEqual(len(loop.frame), app.height)
        self.assertEqual(set(app.transcripts), set(app.transcript_rows))
        if app.pane is not None:
            self.assertIn(app.pane, app.transcripts)


class SetupLazyBootTests(unittest.TestCase):
    def _child_env(self) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = CORE_ROOT
        return env

    def test_importing_setup_and_help_defers_daemon_install_and_subprocess(self) -> None:
        probe = (
            "import contextlib, io, json, sys; "
            "from recursion_core import _entrypoints as e; "
            "out = io.StringIO()\n"
            "with contextlib.redirect_stdout(out):\n"
            "    code = e.main(['--help'])\n"
            "loaded = sorted(m for m in ('subprocess', 'sqlite3', 'recursion_core.daemon_install', "
            "'recursion_core.daemon_install.install', 'recursion_core.daemon_install.layout') if m in sys.modules)\n"
            "print(json.dumps({'code': code, 'loaded': loaded, 'has_install': 'install' in out.getvalue()}))"
        )
        done = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-c", probe],
            env=self._child_env(), capture_output=True, text=True, check=True, timeout=60,
        )
        info = json.loads(done.stdout.strip())
        self.assertEqual(info["code"], 0)
        self.assertTrue(info["has_install"])
        self.assertEqual(info["loaded"], [])

    def test_setup_lazy_exports_support_attribute_access_and_patching(self) -> None:
        expected = (
            "ANCHOR_MADE", "InstallRefused", "Roots", "chosen_state_home",
            "daemon_exec_args", "install", "owned_paths", "subprocess", "uninstall", "upgrade",
        )
        names = set(dir(setup))
        for attr in expected:
            self.assertIn(attr, names)
            self.assertIsNotNone(getattr(setup, attr))
        with self.assertRaises(AttributeError):
            getattr(setup, "_definitely_missing_setup_symbol")
        with mock.patch.object(setup, "install") as patched_install:
            self.assertIs(setup._attr("install"), patched_install)
        with mock.patch.object(setup.subprocess, "run") as patched_run:
            self.assertIs(setup._attr("subprocess").run, patched_run)
        # Postponed type hints resolve lazy exports even before attribute population.
        setup.__dict__.pop("Roots", None)
        self.assertIs(typing.get_type_hints(setup.default_roots)["return"], Roots)
        # Lazy loader never overwrites an existing patched binding.
        sentinel = object()
        with mock.patch.dict(setup.__dict__, {"install": sentinel}):
            self.assertIs(setup.__getattr__("install"), sentinel)
            self.assertIs(setup.install, sentinel)


class LaunchdHardeningTests(unittest.TestCase):
    def test_render_plist_sets_hardening_keys_and_handles_posix_paths_cross_os(self) -> None:
        args = ("/opt/recursion/venv/bin/python3.14t", "-I", "-X", "gil=0", "-m", "recursion_core.daemon")
        blob = launchd.render_plist(
            args, launchd.LABEL,
            state_home="/Users/alice/.local/state",
            log_dir="/Users/alice/Library/Logs/Recursion",
        )
        doc = plistlib.loads(blob)
        self.assertEqual(doc["Umask"], 0o077)
        self.assertEqual(doc["ExitTimeOut"], 90)
        self.assertEqual(doc["ThrottleInterval"], 2)
        self.assertEqual(doc["EnvironmentVariables"]["XDG_STATE_HOME"], "/Users/alice/.local/state")
        self.assertEqual(
            doc["EnvironmentVariables"]["PATH"],
            "/opt/recursion/venv/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        )
        self.assertEqual(doc["StandardOutPath"], "/Users/alice/Library/Logs/Recursion/daemon.log")
        self.assertEqual(doc["StandardErrorPath"], "/Users/alice/Library/Logs/Recursion/daemon.err.log")

    def test_render_plist_rejects_colon_in_program_path(self) -> None:
        with self.assertRaises(InstallRefused) as caught:
            launchd.render_plist(("/opt/a:./evil/python3",), launchd.LABEL)
        self.assertEqual(caught.exception.kind, "exec_arg")

    def test_plan_commands_darwin_rejects_flag_relative_and_traversal_plist_paths(self) -> None:
        bad_paths = (
            "../escape.plist",
            "--flag.plist",
            "-v.plist",
            "relative.plist",
            "//srv/recursiond.plist",
            "/Users/alice//Library/LaunchAgents/recursiond.plist",
            "/Users/alice/./Library/LaunchAgents/recursiond.plist",
            "/.plist",
            "/Users/alice/Library/LaunchAgents/.plist",
            "/Users/alice/../etc/x.plist",
            "/Users/alice/Library/LaunchAgents/not-a-plist",
            "/Users/alice/Library/LaunchAgents/a\x00b.plist",
        )
        for bad in bad_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(InstallRefused) as caught:
                    launchd.plan_commands_darwin("install", 501, launchd.LABEL, plist=bad)
                self.assertEqual(caught.exception.kind, "plist")
        valid = "/Users/alice/Library/LaunchAgents/recursiond.plist"
        self.assertEqual(
            launchd.plan_commands_darwin("install", 501, launchd.LABEL, plist=valid),
            (("launchctl", "bootstrap", "gui/501", valid),),
        )

    def test_state_elsewhere_normalizes_trailing_slash_and_checks_home(self) -> None:
        trailing = plistlib.dumps({
            "Label": launchd.LABEL,
            "EnvironmentVariables": {"XDG_STATE_HOME": "/Users/alice/.local/state/"},
        })
        self.assertIsNone(launchd._state_elsewhere(trailing, "/Users/alice/.local/state", "/Users/alice"))

        rogue_home = plistlib.dumps({
            "Label": launchd.LABEL,
            "EnvironmentVariables": {
                "XDG_STATE_HOME": "/Users/alice/.local/state",
                "HOME": "/srv/rogue",
            },
        })
        self.assertIsNotNone(launchd._state_elsewhere(rogue_home, "/Users/alice/.local/state", "/Users/alice"))
        self.assertIsNotNone(launchd._state_elsewhere(rogue_home, "/Users/alice/.local/state"))

        same_home = plistlib.dumps({
            "Label": launchd.LABEL,
            "EnvironmentVariables": {
                "XDG_STATE_HOME": "/Users/alice/.local/state",
                "HOME": "/Users/alice/",
            },
        })
        self.assertIsNone(launchd._state_elsewhere(same_home, "/Users/alice/.local/state", "/Users/alice"))

        for bad_env in (
            {"XDG_STATE_HOME": "/Users/bob/../alice/.local/state"},
            {"XDG_STATE_HOME": "/Users/alice/./.local/state"},
            {"XDG_STATE_HOME": "/Users/alice/.local/state/."},
            {"XDG_STATE_HOME": "//Users/alice/.local/state"},
            {"XDG_STATE_HOME": "/Users/alice/.local/state", "HOME": "/Users/bob/../alice"},
            {"XDG_STATE_HOME": "/Users/alice/.local/state", "HOME": "/Users/alice/."},
        ):
            with self.subTest(bad_env=bad_env):
                blob = plistlib.dumps({"Label": launchd.LABEL, "EnvironmentVariables": bad_env})
                self.assertIsNotNone(launchd._state_elsewhere(blob, "/Users/alice/.local/state", "/Users/alice"))

    def test_uninstall_and_leftovers_validate_roots_and_ignore_bad_state_home(self) -> None:
        for bad_roots in (None, "/Users/alice", SimpleNamespace(home="/Users/alice")):
            with self.subTest(bad_roots=bad_roots):
                with self.assertRaises(InstallRefused) as u_err:
                    launchd.uninstall_agent(bad_roots, 501, launchctl=lambda _argv: 113)  # type: ignore[arg-type]
                self.assertEqual(u_err.exception.kind, "roots")
                with self.assertRaises(InstallRefused) as l_err:
                    launchd.leftovers_agent(bad_roots)  # type: ignore[arg-type]
                self.assertEqual(l_err.exception.kind, "roots")

        bad_state = Roots(home="/Users/alice", state_home="relative/bad")
        fake_owned = SimpleNamespace(home="/Users/alice")
        with mock.patch.object(launchd, "owned_paths", return_value=fake_owned) as owned, \
                mock.patch.object(launchd, "check_dirs") as check_dirs, \
                mock.patch.object(launchd.os.path, "lexists", return_value=False):
            self.assertEqual(launchd.leftovers_agent(bad_state), ())
            owned.assert_called_once_with(Roots(home="/Users/alice"))
            check_dirs.assert_called_once()
            owned.reset_mock()
            check_dirs.reset_mock()
            plan = launchd.uninstall_agent(bad_state, 501, launchctl=lambda _argv: 113)
            self.assertFalse(plan.changed)
            owned.assert_called_once_with(Roots(home="/Users/alice"))
            check_dirs.assert_called_once()


if __name__ == "__main__":
    unittest.main()
