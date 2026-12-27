"""Boundary checks for control reads, MCP and terminal output."""

import argparse
import errno
import io
import json
import os
import sys
import unittest
from unittest import mock

from recursion_core.control import _lean, operator_reads as reads, tui
from recursion_core.control.commands import CommandTableError, FamilyParsers
from recursion_core.control.mcp import jsonrpc, socket_check, std_fds


class OperatorReadTest(unittest.TestCase):
    def test_clock_and_command_boundaries(self):
        api = reads.OperatorReads(clock=lambda: 1 << 1024)
        reply = api.call("operator.positions.inspect")
        self.assertEqual(reply["code"], "ok")
        self.assertIsNone(reply["served_at"])
        for command in ("a\n", "b\x7f", "\ud800", "\xe9", "x" * (reads._COMMAND_MAX + 1)):
            self.assertIsNone(api.call(command)["command"])
        self.assertEqual(api.call(" ~")["command"], " ~")

    def test_refusals_require_finite_profiles_on_both_copy_paths(self):
        for number in (float("nan"), float("inf"), -float("inf")):
            for nested in ([number], (number,)):
                with self.assertRaises(ValueError):
                    reads.refusal(reads.REQUEST_INVALID, profile={"nested": nested})


class CommandTest(unittest.TestCase):
    def test_alias_iterator_reaches_argparse(self):
        parser = argparse.ArgumentParser()
        family = FamilyParsers(parser.add_subparsers(dest="verb"), ("show", "s"))
        family.add_parser("show", aliases=iter(["s"]))
        self.assertEqual(parser.parse_args(["s"]).verb, "s")

    def test_invalid_alias_fails_before_registration(self):
        target = mock.Mock()
        family = FamilyParsers(target, ("show", "s"))
        for aliases in (["s", "s"], ["show"], [""], [False], [[]], None):
            with self.assertRaises(CommandTableError):
                family.add_parser("show", aliases=aliases)
        target.add_parser.assert_not_called()

    def test_aliases_cannot_be_bare_strings_or_bytes(self):
        target = mock.Mock()
        family = FamilyParsers(target, ("show", "s"))
        for aliases in ("s", "show", b"s", bytearray(b"s")):
            with self.subTest(aliases=aliases), self.assertRaisesRegex(CommandTableError, "^invalid command aliases$"):
                family.add_parser("show", aliases=aliases)
        target.add_parser.assert_not_called()


class MCPTest(unittest.TestCase):
    def test_reply_id_limits(self):
        for good in (0, -1, (1 << 256) - 1, "x" * 1024):
            self.assertTrue(jsonrpc.valid_id(good))
        for bad in (True, 1 << 256, -(1 << 256), 10**5000, "x" * 1025):
            self.assertFalse(jsonrpc.valid_id(bad))
            refused = jsonrpc.classify({"jsonrpc": "2.0", "method": "ping", "id": bad})
            self.assertIsInstance(refused, jsonrpc.Invalid)
            self.assertIsNone(refused.id)
            json.dumps(jsonrpc.error(refused.id, refused.code, refused.message))

    @unittest.skipUnless(hasattr(os, "geteuid"), "requires Unix sockets")
    def test_default_socket_path_checks(self):
        for path in ("/tmp/a\nb", "/tmp/\ud800", "/tmp/../x", "/tmp/sock/", "/" + "a" * 4096):
            with mock.patch.object(socket_check, "socket_path", return_value=path):
                with self.assertRaises(socket_check.SocketCheckFailed) as caught:
                    socket_check.locate({})
                self.assertEqual(caught.exception.reason, "socket_path_invalid")
        if sys.platform.startswith("linux"):
            with self.assertRaises(socket_check.SocketCheckFailed) as caught:
                socket_check.locate({"XDG_RUNTIME_DIR": "/tmp/bad\nname"})
            self.assertEqual(caught.exception.reason, "socket_path_invalid")

    def test_forward_checked_params(self):
        api = mock.Mock()
        client = socket_check.CheckedSocketAPI("test", socket_api=api)
        params = {"limit": 1}
        with mock.patch.object(socket_check, "check_path"), mock.patch.object(socket_check, "encode_frame") as encode:
            encode.side_effect = lambda frame: params.update(limit=2)
            client.call("run.list", params)
        api.call.assert_called_once_with("run.list", {"limit": 1})
        self.assertIs(api.call.call_args.args[1], encode.call_args.args[0]["params"])

    def test_forward_checked_nested_params(self):
        api = mock.Mock()
        client = socket_check.CheckedSocketAPI("test", socket_api=api)
        params = {"filters": [{"state": "active"}]}
        encode_frame = socket_check.encode_frame

        def encode_then_mutate(frame):
            encoded = encode_frame(frame)
            params["filters"][0]["state"] = "ended"
            params["filters"].append({"state": "pending"})
            return encoded

        with mock.patch.object(socket_check, "check_path"), \
                mock.patch.object(socket_check, "encode_frame", side_effect=encode_then_mutate) as encode:
            client.call("run.list", params)
        api.call.assert_called_once_with("run.list", {"filters": [{"state": "active"}]})
        self.assertIs(api.call.call_args.args[1], encode.call_args.args[0]["params"])

    def test_param_copy_failures_are_not_delivered(self):
        api = mock.Mock()
        client = socket_check.CheckedSocketAPI("test", socket_api=api)
        deep = None
        for _ in range(sys.getrecursionlimit() + 200):
            deep = [deep]
        with mock.patch.object(socket_check, "check_path"):
            reply = client.call("run.list", {"nested": deep})
            self.assertEqual(reply, {"code": socket_check.UNAVAILABLE, "delivered": False,
                                     "detail": "request:frame_too_deep"})
            for error in (TypeError, ValueError):
                with mock.patch("copy.deepcopy", side_effect=error):
                    reply = client.call("run.list", {"limit": 1})
                self.assertEqual(reply, {"code": socket_check.UNAVAILABLE, "delivered": False,
                                         "detail": f"request:frame_unencodable:{error.__name__}"})
        api.call.assert_not_called()

    def test_only_new_standard_descriptor_is_inheritable(self):
        with mock.patch.object(std_fds, "os", wraps=os) as host:
            host.fstat.side_effect = [object(), OSError(), object()]
            host.open.return_value = 1
            std_fds.occupy_standard_fds()
            host.open.assert_called_once_with(host.devnull, host.O_RDWR)
            host.set_inheritable.assert_called_once_with(1, True)


class OutputTest(unittest.TestCase):
    def test_short_options_flush_and_ignore_pipe_loss(self):
        for option in ("--help", "-h", "--version"):
            for stage in ("write", "flush"):
                stream = mock.Mock()
                getattr(stream, stage).side_effect = BrokenPipeError()
                original = sys.stdout
                self.assertEqual(tui.main([option], stdout=stream), 0)
                self.assertIs(sys.stdout, original)
                self.assertTrue(stream.write.call_args.args[0].endswith("\n"))
                if stage == "flush":
                    stream.flush.assert_called_once_with()

    def test_result_status_survives_pipe_loss(self):
        for code, status in (("pending", 3), ("run_unknown", 4), ("other", 1)):
            stream = mock.Mock()
            stream.flush.side_effect = BrokenPipeError()
            with mock.patch.object(_lean, "call", return_value={"code": code}), \
                    mock.patch.object(sys, "stdout", stream), \
                    mock.patch("builtins.open", return_value=io.StringIO()) as sink:
                self.assertEqual(_lean.try_run(["stop", "r"]), status)
                self.assertIs(sys.stdout, sink.return_value)
                stream.write.assert_called_once_with(json.dumps({"code": code}) + "\n")

    def test_windows_pipe_errors_only(self):
        stream = mock.Mock()
        with mock.patch.object(os, "name", "nt"):
            for number in (errno.EINVAL, errno.EPIPE):
                stream.write.side_effect = OSError(number, "pipe")
                self.assertEqual(tui.main(["--version"], stdout=stream), 0)
            stream.write.side_effect = OSError(errno.EIO, "disk")
            with self.assertRaises(OSError):
                tui.main(["--version"], stdout=stream)


if __name__ == "__main__":
    unittest.main()
