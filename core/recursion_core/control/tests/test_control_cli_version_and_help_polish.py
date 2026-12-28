"""Regression tests for control CLI --version, leading-flag, help, and walkthrough polish."""

from __future__ import annotations

import io
import json
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.control import __main__ as control_main
from recursion_core.control import cli

REPO = Path(__file__).resolve().parents[4]


class ControlCliVersionAndHelpPolishTests(unittest.TestCase):
    def test_version_with_trailing_arguments_refuses_in_packaged_entry(self) -> None:
        for argv in (
            ["--version", "list"],
            ["--version", "--bogus"],
            ["--version", "-h"],
            ("--version", "status", "run-1"),
        ):
            with self.subTest(argv=argv):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                    code = control_main.main(argv)
                self.assertEqual(code, cli.EXIT_USAGE)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("--version takes no other arguments", err.getvalue())

    def test_version_with_trailing_arguments_refuses_in_cli_run_without_factory_or_table(self) -> None:
        for argv in (["--version", "list"], ["--version", "--bogus"], ("--version", "stop", "r1")):
            with self.subTest(argv=argv):
                factory = mock.Mock(side_effect=AssertionError("api_factory called"))
                commands = mock.Mock(side_effect=AssertionError("command table built"))
                out, err = io.StringIO(), io.StringIO()
                with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                    code = cli.run(argv, factory, commands=commands)
                self.assertEqual(code, cli.EXIT_USAGE)
                self.assertEqual(out.getvalue(), "")
                self.assertIn("--version takes no other arguments", err.getvalue())
                factory.assert_not_called()
                commands.assert_not_called()

    def test_version_with_trailing_arguments_refuses_in_cli_main(self) -> None:
        api = mock.Mock()
        out, err = io.StringIO(), io.StringIO()
        code = cli.main(["--version", "list"], api, out=out, err=err)
        self.assertEqual(code, cli.EXIT_USAGE)
        self.assertEqual(out.getvalue(), "")
        self.assertIn("--version takes no other arguments", err.getvalue())
        api.call.assert_not_called()

    def test_unknown_leading_flag_reports_unrecognized_not_missing_command(self) -> None:
        for flag in ("--unknown-flag", "-x", "--ver"):
            with self.subTest(flag=flag):
                factory = mock.Mock(side_effect=AssertionError("api_factory called"))
                out, err = io.StringIO(), io.StringIO()
                with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                    code = cli.run([flag], factory, commands=cli.shipped_commands)
                self.assertEqual(code, cli.EXIT_USAGE)
                self.assertEqual(out.getvalue(), "")
                stderr = err.getvalue()
                self.assertIn(f"unrecognized arguments: {flag}", stderr)
                self.assertNotIn("required: command", stderr)
                factory.assert_not_called()

    def test_top_help_includes_ping_epilog_and_all_five_subcommand_descriptions(self) -> None:
        factory = mock.Mock(side_effect=AssertionError("api_factory called"))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = cli.run(["--help"], factory, commands=cli.shipped_commands)
        self.assertEqual((code, err.getvalue()), (cli.EXIT_OK, ""))
        help_text = " ".join(out.getvalue().split())
        self.assertIn("Lean health probe: recursion-control ping (answers without loading argparse).", help_text)
        for desc in (
            "list all runs from the daemon",
            "show one run record by id",
            "request and confirm Stop for a run",
            "start a new supervised run",
            "summarize refused, uncertain, stale, or unreconciled runs",
        ):
            self.assertIn(desc, help_text)
        factory.assert_not_called()

    def test_approval_late_version_still_reaches_api_factory(self) -> None:
        factory = mock.Mock(side_effect=OSError("no daemon"))
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            code = cli.run(["approval", "--version"], factory, commands=cli.shipped_commands)
        factory.assert_called_once_with()
        self.assertEqual(code, cli.EXIT_ERROR)
        self.assertEqual(json.loads(out.getvalue())["code"], "control_api_unavailable")

    def test_demo_walkthrough_is_wheel_first_with_optional_source_proofs(self) -> None:
        doc = (REPO / "docs/BETA-DEMO-WALKTHROUGH.md").read_text(encoding="ascii")
        self.assertIn("runs directly from the installed", doc)
        self.assertNotIn("Open two terminals at the root of a matching", doc)
        self.assertGreaterEqual(doc.count("**Optional: source-checkout proof.**"), 4)
        for probe in (
            "tests/test_ext.py",
            "tests/test_replay.py",
            "tests/test_ui_surface.py",
            "desktop/tests/measure_surface_fps.mjs",
        ):
            self.assertIn(probe, doc)


if __name__ == "__main__":
    unittest.main()
