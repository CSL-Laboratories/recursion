"""Regression tests for CLI, approval, MCP, metadata, and transcript hardening."""

from __future__ import annotations

import importlib.metadata
import io
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import recursion_core
from recursion_core.control import cli
from recursion_core.control.mcp import __main__ as mcp_main
from recursion_core.control.mcp import _local_client as local_client
from recursion_core.control.mcp.extension_tools import PluginToolRegistry
from recursion_core.control.mcp.socket_check import SocketCheckFailed
from recursion_core.plugin_host.polyglot_abi import Declaration, HostGrant
from recursion_core.tui import sessions


class _EncodingStream:
    """Minimal text stream enforcing a strict target encoding like Windows cp1252."""

    def __init__(self, encoding: str = "cp1252") -> None:
        self.encoding = encoding
        self.chunks: list[str] = []

    def write(self, text: str) -> int:
        text.encode(self.encoding)
        self.chunks.append(text)
        return len(text)

    def flush(self) -> None:
        pass

    def getvalue(self) -> str:
        return "".join(self.chunks)


class _BrokenPipeStream:
    """Stream raising BrokenPipeError or Windows EINVAL on write/flush."""

    def __init__(self, exc: OSError) -> None:
        self._exc = exc

    def write(self, _text: str) -> int:
        raise self._exc

    def flush(self) -> None:
        raise self._exc


class CliHardeningTests(unittest.TestCase):
    """CLI parsing, exit codes, pipes, and approval rendering safety checks."""

    def test_abbreviated_version_option_never_dispatches_command(self) -> None:
        calls: list[tuple[str, dict]] = []
        factory_called = False

        def factory():
            nonlocal factory_called
            factory_called = True
            return SimpleNamespace(call=lambda m, p: (calls.append((m, p)), {"code": "ok"})[1])

        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err):
            rc = cli.run(["--ver", "stop", "abc"], factory, cli.shipped_commands)
        self.assertEqual(rc, cli.EXIT_USAGE)
        self.assertFalse(factory_called)
        self.assertEqual(calls, [])
        self.assertIn("--ver", err.getvalue())

    def test_double_dash_operand_still_uses_api_factory(self) -> None:
        calls: list[str] = []

        def factory():
            return SimpleNamespace(call=lambda m, _p: (calls.append(m), {"code": "ok", "runs": []})[1])

        out, err = io.StringIO(), io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err):
            rc = cli.run(["--", "list"], factory, cli.shipped_commands)
        self.assertEqual(rc, cli.EXIT_OK)
        self.assertEqual(calls, ["run.list"])

        for argv in (["--", "--version"], ["--", "-h"]):
            with self.subTest(argv=argv):
                api = SimpleNamespace(call=Mock())
                out, err = io.StringIO(), io.StringIO()
                rc = cli.main(argv, api, out=out, err=err, commands=cli.shipped_commands())
                self.assertEqual(rc, cli.EXIT_USAGE)
                api.call.assert_not_called()

    def test_empty_required_operands_fail_with_usage_code(self) -> None:
        calls: list[str] = []
        api = SimpleNamespace(call=lambda m, _p: (calls.append(m), {"code": "ok"})[1])
        for argv in (
            ["status", "   "],
            ["stop", "   "],
            ["start", "--tenant", "   ", "--engine", "codex", "--prompt", "hi"],
            ["start", "--tenant", "t", "--engine", "   ", "--prompt", "hi"],
            ["start", "--tenant", "t", "--engine", "codex", "--prompt", "   "],
            ["status", ""],
            ["stop", ""],
            ["start", "--tenant", "", "--engine", "codex", "--prompt", "hi"],
            ["start", "--tenant", "t", "--engine", "", "--prompt", "hi"],
            ["start", "--tenant", "t", "--engine", "codex", "--prompt", ""],
        ):
            out, err = io.StringIO(), io.StringIO()
            rc = cli.main(argv, api, out=out, err=err)
            self.assertEqual(rc, cli.EXIT_USAGE, argv)
            self.assertIn("must not be empty", err.getvalue())
        self.assertEqual(calls, [])

    def test_keyboard_interrupt_returns_130(self) -> None:
        def interrupt(_method, _params):
            raise KeyboardInterrupt

        out, err = io.StringIO(), io.StringIO()
        rc = cli.main(["list"], SimpleNamespace(call=interrupt), out=out, err=err)
        self.assertEqual(rc, 130)

    def test_closed_output_pipes_return_error_without_traceback(self) -> None:
        api = SimpleNamespace(call=lambda _m, _p: {"code": "ok", "runs": []})
        for exc in (BrokenPipeError("closed"), OSError(22, "Invalid argument")):
            rc = cli.main(["list"], api, out=_BrokenPipeStream(exc), err=io.StringIO())
            self.assertEqual(rc, cli.EXIT_ERROR)

    def test_api_pipe_errors_propagate(self) -> None:
        for exc in (BrokenPipeError("closed"), OSError(22, "Invalid argument")):
            with self.subTest(exc=exc):
                api = SimpleNamespace(call=Mock(side_effect=exc))
                with self.assertRaises(OSError) as caught:
                    cli.main(["status", "r1"], api, out=io.StringIO())
                self.assertIs(caught.exception, exc)

    def test_packaged_command_handles_output_flush_failure(self) -> None:
        out = Mock(flush=Mock(side_effect=BrokenPipeError("closed")))
        with patch("sys.stdout", out):
            self.assertEqual(cli.run(["--version"], None), cli.EXIT_ERROR)
        out.write.assert_called()
        out.flush.assert_called_once_with()
        out.close.assert_not_called()

    def test_approval_invalid_types_rejected_before_output(self) -> None:
        table = cli.shipped_commands()
        line = {"text": "first", "trust": "trusted"}
        valid = {"state": "pending", "revision": 1, "digest": "d", "rendered": [line]}
        for invalid in (
            {"state": 1}, {"revision": "1"}, {"revision": True}, {"digest": None},
            {"rendered": "text"}, {"rendered": [line, None]},
            {"rendered": [line, {"text": 1, "trust": "trusted"}]},
            {"rendered": [line, {"text": "second", "trust": False}]},
        ):
            with self.subTest(invalid=invalid):
                api = SimpleNamespace(call=Mock(return_value={"code": "ok", "approval": valid | invalid}))
                out, err = io.StringIO(), io.StringIO()
                rc = cli.main(["approval", "open", "apr-1"], api, out=out, err=err, commands=table)
                self.assertEqual(rc, 1)
                self.assertEqual(out.getvalue(), "")
                self.assertEqual(json.loads(err.getvalue())["detail"], "daemon:invalid_approval")

    def test_approval_cp1252_rendering_and_validation(self) -> None:
        table = cli.shipped_commands()
        # Non-ASCII approval text renders completely onto a strict cp1252 stream.
        rendered = [
            {"trust": "trusted", "text": "Tool call waiting"},
            {"trust": "untrusted", "text": "path: \u6771\u4eac"},
        ]
        good_api = SimpleNamespace(
            call=lambda _m, _p: {
                "code": "ok",
                "approval": {
                    "rendered": rendered,
                    "revision": 3,
                    "digest": "d" * 64,
                    "state": "pending",
                },
            }
        )
        cp_out = _EncodingStream("cp1252")
        err = io.StringIO()
        rc = cli.main(["approval", "open", "apr-1"], good_api, out=cp_out, err=err, commands=table)
        self.assertEqual(rc, 0)
        text = cp_out.getvalue()
        self.assertIn("\\u6771\\u4eac", text)
        self.assertIn("revision: 3", text)
        self.assertIn("digest: " + "d" * 64, text)
        self.assertIn("state: pending", text)

        # Incomplete ok answer without nested approval returns exit 1 instead of KeyError.
        bad_api = SimpleNamespace(call=lambda _m, _p: {"code": "ok"})
        for argv in (
            ["approval", "open", "apr-1"],
            ["approval", "answer", "apr-1", "deny", "--revision", "1", "--digest", "d" * 64],
        ):
            out2, err2 = io.StringIO(), io.StringIO()
            rc2 = cli.main(argv, bad_api, out=out2, err=err2, commands=table)
            self.assertEqual(rc2, 1)
            payload = json.loads(err2.getvalue())
            self.assertEqual(payload["detail"], "daemon:invalid_approval")

        # Both conversion and range errors should name the operand in plain language.
        for bad_rev in ("0", "-9", "abc"):
            out3, err3 = io.StringIO(), io.StringIO()
            rc3 = cli.main(
                ["approval", "answer", "apr-1", "deny", "--revision", bad_rev, "--digest", "d" * 64],
                good_api,
                out=out3,
                err=err3,
                commands=table,
            )
            self.assertEqual(rc3, cli.EXIT_USAGE)
            message = "revision must be a positive integer" if bad_rev == "abc" else "revision must be positive"
            self.assertIn(message, err3.getvalue())
            self.assertNotIn("_revision", err3.getvalue())


class McpMetadataAndTranscriptHardeningTests(unittest.TestCase):
    """MCP argument checks, plugin rename cleanup, metadata fallback, and transcript progress."""

    def test_whitespace_socket_override_refused(self) -> None:
        self.assertEqual(mcp_main.main(["--socket", "   "]), 2)
        with self.assertRaises(SocketCheckFailed) as ctx:
            local_client.default_local_endpoint({local_client.CONTROL_SOCKET_ENV: "   "})
        self.assertEqual(ctx.exception.reason, "socket_path_invalid")

    def test_corrupt_metadata_returns_unknown_version(self) -> None:
        for exc in (
            UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid"),
            OSError("unreadable"),
            ValueError("bad metadata"),
            importlib.metadata.PackageNotFoundError("csl-recursion"),
        ):
            with patch.object(importlib.metadata, "version", side_effect=exc):
                self.assertEqual(recursion_core._installed_version(), recursion_core.UNKNOWN_VERSION)

    def test_plugin_tool_rename_clears_previous_mcp_name(self) -> None:
        reg = PluginToolRegistry()
        for name in ("sample_old", "sample_new"):
            reg.register_tool(
                plugin_id="sample",
                tool_name="demo",
                mcp_name=name,
                handler=lambda _p: {},
                declaration=Declaration(),
                grant=HostGrant(),
            )
        self.assertEqual([t.name for t in reg.tool_descriptors()], ["sample_new"])
        self.assertEqual(reg.unregister_plugin("sample"), 1)
        self.assertEqual(list(reg.tool_descriptors()), [])

    def test_transcript_page_problem_stops_zero_progress_more_loop(self) -> None:
        asked = sessions.read_params(sessions.first_cursor("ses-1"))
        stalled = {
            "code": "ok",
            "cursor": dict(asked["cursor"]),
            "lines": [],
            "projection": "transcript",
            "epoch_advanced": False,
            "more": True,
        }
        self.assertEqual(sessions.page_problem(asked, stalled), "more")

        done = dict(stalled, more=False)
        self.assertIsNone(sessions.page_problem(asked, done))


if __name__ == "__main__":
    unittest.main()
