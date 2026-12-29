"""Regression checks for diagnostic delivery, setup refusals and local probes."""

from __future__ import annotations

import contextlib
import contextvars
import importlib
import io
import json
import os
import plistlib
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from recursion_core import _entrypoints
from recursion_core.control.commands import setup
from recursion_core.control.mcp.diagnostics import DiagnosticQueue
from recursion_core.daemon_install import InstallRefused, Roots, launchd
from recursion_core.routes.contract import ENGINES
from recursion_core.setup import doctor


def _bad_output():
    return UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")


class DiagnosticTests(unittest.TestCase):
    def test_drop_notice_and_event_must_fit_together(self):
        first, next_event = {"n": 1}, {"n": 2}
        notice = {"event": "diagnostics_dropped", "dropped": 10}
        exact = sum(len(json.dumps(item, separators=(",", ":"))) for item in (first, notice, next_event))
        for limit, fits in ((exact - 1, False), (exact, True)):
            with self.subTest(limit=limit):
                delivered = []
                queue = DiagnosticQueue(delivered.append, max_bytes=limit)
                # Delay delivery until close so the byte boundary is deterministic.
                self.assertTrue(queue.offer(first))
                for _ in range(10):
                    self.assertFalse(queue.offer({"large": "x" * limit}))
                self.assertEqual(queue.offer(next_event), fits)
                last = {"last": "x" * limit}
                self.assertTrue(queue.close(last, timeout=10))
                expected = [first, notice, next_event] if fits else [first, dict(notice, dropped=11)]
                self.assertEqual(delivered, expected + [last])

    def test_empty_queue_allows_one_oversized_event(self):
        delivered = []
        queue = DiagnosticQueue(delivered.append, max_bytes=1)
        self.assertTrue(queue.offer({"n": 1}))
        self.assertFalse(queue.offer({"n": 2}))
        self.assertTrue(queue.close(timeout=10))
        self.assertEqual(delivered, [{"n": 1}, {"event": "diagnostics_dropped", "dropped": 1}])

    def test_reusing_an_event_cannot_change_either_snapshot(self):
        delivered = []
        queue = DiagnosticQueue(delivered.append)
        event = {"n": 1, "items": ["first"]}
        self.assertTrue(queue.offer(event))
        event["n"] = 2
        event["items"].append("second")
        self.assertTrue(queue.offer(event))
        event["items"].clear()
        event.clear()
        self.assertTrue(queue.close(timeout=10))
        self.assertEqual(delivered, [{"n": 1, "items": ["first"]}, {"n": 2, "items": ["first", "second"]}])


class SetupTests(unittest.TestCase):
    def test_undecodable_interpreter_output_is_one_refusal_per_action(self):
        roots = Roots(home=os.path.abspath("home"))
        for action in ("install", "upgrade", "provision"):
            with (
                self.subTest(action=action),
                mock.patch("sys.platform", "linux"),
                mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "", "XDG_STATE_HOME": ""}),
                mock.patch.object(setup, "default_roots", return_value=roots),
                mock.patch.object(subprocess, "run", side_effect=_bad_output()),
                mock.patch.object(setup, "install") as install,
                mock.patch.object(setup, "upgrade") as upgrade,
                contextlib.redirect_stdout(io.StringIO()) as out,
            ):
                code = _entrypoints.main([action])
                install.assert_not_called()
                upgrade.assert_not_called()
                self.assertEqual(code, 1)
                self.assertEqual(len(out.getvalue().splitlines()), 1)
                reply = json.loads(out.getvalue())
                self.assertEqual((reply["action"], reply["code"]), (action, "interpreter_unknown"))
                self.assertIn("UnicodeDecodeError", reply["detail"])


class LaunchdTests(unittest.TestCase):
    args = ("/bin/python",)

    def test_non_xml_paths_are_refused_before_serialization(self):
        invalid = [chr(i) for i in range(32) if i not in (9, 10, 13)]
        invalid.extend(("\ud800", "\udfff", "\ufffe", "\uffff"))
        for key in ("state_home", "log_dir"):
            for char in invalid:
                with self.subTest(key=key, char=repr(char)), mock.patch.object(plistlib, "dumps") as dumps:
                    path = os.path.abspath("folder") + char
                    with self.assertRaises(InstallRefused) as caught:
                        launchd.render_plist(self.args, launchd.LABEL, **{key: path})
                    self.assertEqual(caught.exception.kind, key)
                    dumps.assert_not_called()

    def test_xml_safe_paths_round_trip(self):
        path = os.path.abspath("folder") + "\t&<\U0001f680"
        blob = launchd.render_plist(self.args, launchd.LABEL, state_home=path, log_dir=path)
        doc = plistlib.loads(blob)
        self.assertEqual(doc["EnvironmentVariables"]["XDG_STATE_HOME"], path)
        self.assertEqual(doc["StandardOutPath"], path + "/daemon.log")

    def test_serializer_value_error_is_a_clean_refusal(self):
        with mock.patch.object(plistlib, "dumps", side_effect=ValueError("raw\ferror")):
            with self.assertRaises(InstallRefused) as caught:
                launchd.render_plist(self.args, launchd.LABEL)
        self.assertEqual(caught.exception.kind, "plist")
        self.assertIn("XML", caught.exception.detail)
        self.assertNotIn("raw", caught.exception.detail)

    def test_agent_writes_refuse_invalid_roots_before_the_filesystem_walk(self):
        home = os.path.abspath("home")
        for action in (launchd.install_agent, launchd.upgrade_agent):
            for key in ("home", "state_home"):
                with self.subTest(action=action.__name__, key=key), mock.patch.object(launchd, "owned_paths") as walk:
                    roots = Roots(**{"home": home, key: home + "\ud800"})
                    with self.assertRaises(InstallRefused) as caught:
                        action(roots, self.args, 501)
                    self.assertEqual(caught.exception.kind, key)
                    walk.assert_not_called()

    def test_agent_writes_refuse_unrepresentable_resolved_paths(self):
        roots = Roots(home=os.path.abspath("home"))
        paths = SimpleNamespace(home=roots.home, state_home=roots.home + "\fstate")
        for action in (launchd.install_agent, launchd.upgrade_agent):
            with self.subTest(action=action.__name__), mock.patch.object(launchd, "owned_paths", return_value=paths):
                with self.assertRaises(InstallRefused) as caught:
                    action(roots, self.args, 501)
                self.assertEqual(caught.exception.kind, "state_home")


class DoctorTests(unittest.TestCase):
    def test_default_run_clears_then_restores_a_copied_root(self):
        context = contextvars.copy_context()
        previous = os.path.abspath("previous")
        context.run(doctor._ROOT.set, previous)
        seen = []

        def probe():
            seen.append(doctor._ROOT.get())
            return []

        probes = dict.fromkeys(doctor._IDS, list)
        probes["daemon.unit"] = probe
        context.run(doctor.run, probes)
        self.assertEqual(seen, [None])
        self.assertEqual(context.run(doctor._ROOT.get), previous)

    def test_store_mount_can_differ_from_its_parent(self):
        installer = importlib.import_module("recursion_core.daemon_install.install")
        with tempfile.TemporaryDirectory() as state:
            folder = os.path.join(state, "recursion")
            store = os.path.join(folder, "plugin-security")
            os.makedirs(folder)

            def ground(path):
                return installer.Ground(path, path, (), "nfs" if path == store else "ext4")

            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": state}), \
                    mock.patch.object(installer, "store_ground", side_effect=ground):
                row = doctor._probe_filesystem()
                self.assertEqual((row["state"], row["detail"]), ("ok", f"{folder} is on ext4"))
                os.mkdir(store)
                row = doctor._probe_filesystem()
                self.assertEqual((row["state"], row["detail"]), ("fail", f"{store} is on nfs"))

    def test_one_unreadable_version_leaves_other_engines_intact(self):
        directory = os.path.abspath("bin")

        def version(argv, **kwargs):
            if os.path.basename(argv[0]) == "codex":
                raise _bad_output()
            return subprocess.CompletedProcess(argv, 0, stdout="version 1\n")

        def which(command, search):
            return os.path.join(directory, command)

        with mock.patch.dict(os.environ, {"PATH": directory}), \
                mock.patch.object(doctor, "_which_no_cwd", which), mock.patch.object(subprocess, "run", version):
            rows = doctor._probe_engines()
        self.assertEqual([row["subject"] for row in rows], list(ENGINES))
        for row in rows:
            if row["subject"] == "codex":
                self.assertEqual(row["state"], "unknown")
                self.assertIn("unreadable", row["detail"])
            else:
                self.assertEqual((row["state"], row["detail"]), ("ok", "version 1"))


if __name__ == "__main__":
    unittest.main()
