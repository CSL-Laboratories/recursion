"""Offline contracts for the UI review bundle. Run directly or under unittest."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ui_taste_capture as capture
from recursion_core.gui import workspace_assets, workspace_ui, workspace_views
from recursion_core.tui import projection, sessions, view


class CaptureTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.out = Path(scratch.name)

    def invoke(self, *args, code=0):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = capture.main(["--out-dir", str(self.out), "--json", *args])
        self.assertEqual(result, code, stdout.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["ok"], code == 0)
        if not code:
            self.assertEqual(report, self.read_json("manifest.json"))
        return report

    def read(self, name):
        return (self.out / name).read_text(encoding="utf-8")

    def read_json(self, name):
        return json.loads(self.read(name))

    def fault(self, module, attr, old, new, message):
        source = getattr(module, attr)
        self.assertIn(old, source)
        with mock.patch.object(module, attr, source.replace(old, new)):
            failure = self.invoke("--surfaces", "mobile", code=1)
        self.assertIn(message, failure["error"])

    def test_theme_faults(self):
        self.fault(workspace_ui, "APP_CSS", "--accent:#2b63d9", "--accent:broken", "--accent")
        self.fault(workspace_ui, "APP_CSS", "--bg:#0c0e11;", "", "--bg")
        self.fault(workspace_ui, "APP_CSS", "--text:#e7e9ec", "--text:#0c0e11", "contrast --text")

    def test_parity_failure_process_exit(self):
        source = """
import sys
import ui_taste_capture as review
ui = review.workspace_ui
ui.PAGE_HTML = ui.PAGE_HTML.replace('id="stop-btn"', 'hidden id="stop-btn"')
sys.exit(review.main())
"""
        proc = subprocess.run([sys.executable, "-B", "-c", source, "--out-dir", str(self.out), "--json"],
                              cwd=HERE, capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 1, proc.stdout)
        self.assertEqual(proc.stderr, b"")
        self.assertIn("stop-btn visibility", json.loads(proc.stdout)["error"])
        self.assertEqual(list(self.out.iterdir()), [])

    def test_dropped_fields(self):
        self.fault(workspace_ui, "PAGE_HTML", 'id="stop-btn"', 'id="other"', "stop-btn")
        self.fault(workspace_ui, "PAGE_HTML", 'role="status"', 'role="none"', "status")
        self.fault(workspace_views, "VIEWS_JS", "field(line.text)", 'field("")', "line.text")
        self.fault(workspace_views, "VIEWS_JS", "workspace.path", "workspace.other", "workspace.path")
        self.fault(workspace_views, "VIEWS_JS", "[s.session_id, s.state,", "[s.state,", "s.session_id")

    def test_broken_assets(self):
        self.fault(workspace_ui, "PAGE_HTML", "/workspace/app.css", "/workspace/missing.css", "missing.css")
        self.fault(workspace_assets, "APP_JS", "/workspace/views.js", "/workspace/lost.js", "lost.js")
        self.fault(workspace_ui, "APP_CSS", "body{background:", "body{background:url(missing.png) ",
                   "missing.png")

    def test_overflow(self):
        self.fault(workspace_ui, "APP_CSS", "max-width:900px", "max-width:300px", "overflow")
        with mock.patch.object(view, "to_text", return_value="x" * 121):
            failure = self.invoke("--surfaces", "tui", code=1)
        self.assertIn("overflow", failure["error"])

    def test_session_fault(self):
        original = sessions.session_row
        with mock.patch.object(sessions, "session_row",
                               lambda row: original(row).replace("active_turn=", "")):
            failure = self.invoke("--surfaces", "tui", code=1)
        self.assertIn("active_turn", failure["error"])

    def test_cli_control_and_human_rendering(self):
        report = self.invoke("--surfaces", "cli")
        self.assertEqual(list(report["surfaces"]), ["cli"])
        self.assertEqual([p.name for p in self.out.iterdir() if p.is_dir()], ["cli"])
        self.assertIn("usage: recursion-control", self.read("cli/help.txt"))
        self.assertEqual(self.read_json("cli/status.json")["run"]["state"], "running")
        self.assertEqual(self.read_json("cli/stop.json")["code"], "pending")
        self.assertEqual(self.read_json("cli/list.json")["runs"][1]["state"], "stop_pending")
        self.assertEqual(self.read_json("cli/conditions.json")["conditions"][0]["label"], "UNRECONCILED")
        text = self.read("cli/approval.txt")
        self.assertIn('  | "path": "NOTES.md"', text)
        self.assertIn("session: ses-2", text)
        self.assertRegex(text, r"revision: 1\ndigest: [0-9a-f]{64}\nstate: pending\n$")

    def test_tui_projection_and_svg_match(self):
        project = projection.RowIndex.project
        with mock.patch.object(projection.RowIndex, "project", autospec=True, side_effect=project) as calls:
            report = self.invoke("--surfaces", "tui")
        self.assertEqual({call.args[-1] for call in calls.call_args_list}, {78, 118})
        frames = report["surfaces"]["tui"]["viewports"]
        self.assertEqual(len(frames), 4)
        for name, frame in frames.items():
            rows = self.read("tui/" + name + ".txt").splitlines()
            self.assertEqual(len(rows), frame["rows"])
            self.assertIn("s stop", rows[-1])
            self.assertTrue(all(row.isprintable() and view._row_width(row) <= frame["columns"] for row in rows))
            self.assertIn("UNRECONCILED", "\n".join(rows))
            svg = ElementTree.parse(self.out / "tui" / (name + ".svg"))
            self.assertEqual(rows, [(item.text or "").rstrip() for item in svg.findall(".//{*}text")])
            if name.startswith("sessions"):
                self.assertIn("session=ses-2", "".join(rows))
            else:
                self.assertIn("Release checklist", "".join(rows))

    def test_web_sources_and_viewport(self):
        with mock.patch.object(subprocess, "run", side_effect=AssertionError("external process")):
            report = self.invoke("--surfaces", "mobile,gui")
        for surface, width, height in (("gui", 1440, 900), ("mobile", 390, 844)):
            info = report["surfaces"][surface]
            self.assertEqual(info["broken_assets"], [])
            self.assertTrue(info["theme_tokens_complete"])
            self.assertEqual(info["session_fields"], list(capture.SESSION_FIELDS))
            for theme in ("dark", "light"):
                prefix = surface + "/" + theme + "/"
                audit = self.read_json(prefix + "audit.json")
                self.assertEqual(audit["dom"]["conn"]["role"], "status")
                self.assertEqual(audit["dom"]["stop-btn"]["tag"], "button")
                self.assertGreaterEqual(audit["contrast_on_bg"]["--text"], 4.5)
                self.assertEqual(audit["tokens"]["--bg"], "#faf8f4" if theme == "light" else "#0c0e11")
                self.assertEqual(audit["viewport"]["rail_collapsed"], surface == "mobile")
                self.assertFalse(audit["viewport"]["overflow"])
                self.assertEqual(self.read(prefix + "app.css"), workspace_ui.APP_CSS)
                page = self.read(prefix + "workspace.html")
                self.assertIn('data-theme="' + theme + '"', page)
                self.assertIn(workspace_assets.RENDER_JS, page)
                self.assertIn("connect-src 'none'", page)
                self.assertIn('src="workspace.html"', self.read(prefix + "index.html"))
                svg = ElementTree.parse(self.out / prefix / "shell.svg")
                self.assertEqual(svg.getroot().get("width"), str(width))
                self.assertEqual(svg.getroot().get("height"), str(height))
                for name in ("workspace.html", "index.html", "desktop.html"):
                    doc = capture.Document(self.read(prefix + name))
                    for link in doc.links:
                        if not link.startswith("#"):
                            self.assertTrue((self.out / prefix / link).is_file(), link)

    def test_full_bundle_without_browser(self):
        with mock.patch.object(capture, "browser_path", return_value=None):
            report = self.invoke("--screenshots")
        self.assertEqual(set(report["surfaces"]), {"cli", "tui", "gui", "mobile"})
        for name, surface in report["surfaces"].items():
            self.assertTrue(surface["stop_control_visible"])
            self.assertTrue(surface["status_indicators"])
            if name in ("gui", "mobile"):
                self.assertEqual(surface["viewports"]["light"]["screenshot"], "browser unavailable")
        files = {p.relative_to(self.out).as_posix() for p in self.out.rglob("*") if p.is_file()}
        self.assertEqual(files, set(report["sha256"]) | {"manifest.json"})
        links = capture.Document(self.read("index.html")).links
        self.assertIn("mobile/dark/index.html", links)
        self.assertIn("gui/light/desktop.html", links)
        self.assertTrue(set(links) <= files)
        for name, digest in report["sha256"].items():
            data = (self.out / name).read_bytes()
            self.assertNotIn(b"\r", data)
            self.assertEqual(hashlib.sha256(data).hexdigest(), digest)

    def test_theme_subset_and_invalid_arguments(self):
        self.invoke("--surfaces", "mobile", "--themes", "light")
        self.assertEqual([p.name for p in (self.out / "mobile").iterdir()], ["light"])
        for option in (["--surfaces", "all"], ["--themes", "dark,dark"], ["--surfaces", ""]):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
                capture.main(["--out-dir", str(self.out), *option])
            self.assertEqual(raised.exception.code, 2)

    def test_repeat_and_available_interpreters(self):
        # Always run both encoding modes and the current interpreter, including under simulation.
        # When installed together, compare the two builds in the same test, byte for byte.
        builds = [sys.executable]
        for name in ("python3.12", "python3.14t"):
            exe = shutil.which(name)
            if exe and not any(os.path.samefile(exe, other) for other in builds):
                builds.append(exe)
        expected = None
        for exe in builds:
            for flag, columns in (("utf8", "44"), ("utf8=0", "132")):
                folder = self.out / str(len(list(self.out.iterdir())))
                command = [exe, "-B", "-X", flag, str(HERE / "ui_taste_capture.py"),
                           "--out-dir", str(folder), "--json"]
                env = dict(os.environ, COLUMNS=columns, PYTHONHASHSEED=columns, FORCE_COLOR="1")
                proc = subprocess.run(command, capture_output=True, env=env, timeout=30)
                self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                self.assertTrue(json.loads(proc.stdout)["ok"])
                actual = {p.relative_to(folder).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                          for p in folder.rglob("*") if p.is_file()}
                if expected is None:
                    expected = actual
                self.assertEqual(expected, actual, (exe, flag))
        self.invoke()
        for name, digest in expected.items():
            self.assertEqual(hashlib.sha256((self.out / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
