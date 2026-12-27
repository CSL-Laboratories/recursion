"""Regression tests for MCP client result-cut/list bounds, stdio writer, credentials, and approval validation."""

from __future__ import annotations

import json
import os
import queue
import shutil
import tempfile
import threading
import types
import unittest
from unittest import mock

from recursion_core.control import credentials as creds
from recursion_core.control.credentials import CredentialRefused, CredentialStore, FailedAuthLimit
from recursion_core.control.mcp import stdio
from recursion_core.control.mcp.client import (
    BAD_ANSWER,
    MAX_BREACHES,
    RESULT_CUT,
    SERVER_CUT_OFF,
    TOOL_LIST_CUT,
    McpClientError,
    _result_cut,
    limits,
    session,
)
from recursion_core.control.mcp.client.tests.support import SHORT, InThread, Records, make_client, open_session
from recursion_core.control.methods import NotAccepted, approval as approval_methods

POSIX = os.name != "nt" and hasattr(os, "getuid") and hasattr(os, "O_NOFOLLOW")


class McpClientResultCutAndListBoundsTests(unittest.TestCase):
    def test_cut_result_drops_unmeasurable_deep_part_and_clamps_negative_limit(self) -> None:
        result = {
            "content": [{"type": "text", "text": "hello"}],
            "structuredContent": {"deep": True},
        }
        with mock.patch.object(_result_cut, "_wire_size", side_effect=RecursionError("too deep")):
            cut = _result_cut._cut_result(result, limit_bytes=1024)
        self.assertIsNotNone(cut)
        self.assertNotIn("structuredContent", cut)
        self.assertEqual(cut["_meta"][RESULT_CUT]["left_out"], ["structuredContent"])

        neg = _result_cut._cut_result({"content": "abcdef"}, limit_bytes=-10)
        self.assertIsNotNone(neg)
        self.assertEqual(neg["content"], "")
        self.assertEqual(neg["_meta"][RESULT_CUT]["limit_bytes"], 0)

    def test_popped_tool_call_never_hangs_when_cut_result_raises(self) -> None:
        client, stub = make_client(self)
        open_session(self, client, stub)
        call = InThread(lambda: client.call_tool("deep", deadline_s=1.0))
        req = stub.expect(self, "tools/call")
        with mock.patch.object(session, "_cut_result", side_effect=RecursionError("depth")):
            stub.answer(req, {"content": [{"type": "text", "text": "x" * 40_000}]})
            with self.assertRaises(McpClientError) as caught:
                call.get(timeout=2.0)
        self.assertEqual(caught.exception.code, BAD_ANSWER)
        self.assertIsNone(client.ending)
        follow = InThread(lambda: client.call_tool("after", deadline_s=1.0))
        req2 = stub.expect(self, "tools/call")
        stub.answer(req2, {"content": [{"type": "text", "text": "ok"}]})
        self.assertEqual(follow.get(timeout=2.0)["content"][0]["text"], "ok")

    def test_live_deep_nesting_in_structured_content_completes_without_hang(self) -> None:
        # Pick the deepest dict nesting json.loads accepts (on CPython 3.14t this exceeds json.dumps depth).
        nested_json = ""
        decoded = None
        for depth in (6500, 2000, 500):
            cand = '{"a":' * depth + "1" + "}" * depth
            try:
                decoded = json.loads(cand)
                nested_json = cand
                break
            except RecursionError:
                continue
        self.assertIsNotNone(decoded)
        dumps_fails = False
        try:
            json.dumps(decoded, separators=(",", ":"), ensure_ascii=False)
        except RecursionError:
            dumps_fails = True
        client, stub = make_client(self)
        open_session(self, client, stub)
        call = InThread(lambda: client.call_tool("deep_live", deadline_s=2.0))
        req = stub.expect(self, "tools/call")
        pad = "p" * 40_000
        raw_line = (
            '{"jsonrpc":"2.0","id":' + str(req["id"])
            + ',"result":{"content":[{"type":"text","text":"' + pad + '"}]'
            + ',"structuredContent":' + nested_json + '}}\n'
        ).encode("ascii")
        stub.send_bytes(raw_line)
        result = call.get(timeout=4.0)
        self.assertIsNone(client.ending)
        self.assertEqual(result["content"][0]["text"], pad)
        if dumps_fails:
            self.assertNotIn("structuredContent", result)
            self.assertIn("structuredContent", result["_meta"][RESULT_CUT]["left_out"])
        else:
            self.assertIn("structuredContent", result)

    def test_list_tools_enforces_max_tool_list_bytes_and_counts_breaches(self) -> None:
        self.assertEqual(limits.MAX_TOOL_LIST_BYTES, 2 * 1024 * 1024)
        self.assertEqual(limits.MAX_TOOL_LIST_BYTES, session.MAX_TOOL_LIST_BYTES)
        records = Records()
        client, stub = make_client(self, on_record=records)
        open_session(self, client, stub)
        big_tool = {"name": "t1", "description": "x" * 120}
        with mock.patch.object(session, "MAX_TOOL_LIST_BYTES", 200):
            for idx in range(MAX_BREACHES):
                listing = InThread(lambda: client.list_tools(deadline_s=10.0))
                req1 = stub.expect(self, "tools/list")
                stub.answer(req1, {"tools": [big_tool], "nextCursor": f"p{idx}-2"})
                req2 = stub.expect(self, "tools/list")
                stub.answer(req2, {"tools": [{"name": "t2", "description": "y" * 120}], "nextCursor": f"p{idx}-3"})
                tools = listing.get(timeout=10.0)
                self.assertEqual(list(tools), [big_tool])
                self.assertEqual((tools.cut, tools.reason), (TOOL_LIST_CUT, session.LIST_CUT_BYTES))
                if idx < MAX_BREACHES - 1:
                    with self.assertRaises(queue.Empty):
                        stub.next(timeout=SHORT)
                else:
                    self.assertIsNone(stub.next())
        self.assertEqual(client.ending, SERVER_CUT_OFF)
        self.assertTrue(records.wait(SERVER_CUT_OFF))
        list_cuts = [r for r in records.all() if r.get("record") == TOOL_LIST_CUT]
        self.assertEqual(len(list_cuts), MAX_BREACHES)
        self.assertTrue(all(r.get("reason") == session.LIST_CUT_BYTES for r in list_cuts))

    def test_list_tools_max_tools_precedes_byte_budget_for_dropped_tail(self) -> None:
        records = Records()
        client, stub = make_client(self, on_record=records)
        open_session(self, client, stub)
        page1 = [{"name": f"t{i}", "description": "a" * 30} for i in range(3)]
        page2 = [{"name": f"t{i}", "description": "b" * 30} for i in range(3, 8)]
        with mock.patch.object(session, "MAX_TOOLS", 5), mock.patch.object(session, "MAX_TOOL_LIST_BYTES", 300):
            listing = InThread(lambda: client.list_tools(deadline_s=10.0))
            stub.answer(stub.expect(self, "tools/list"), {"tools": page1, "nextCursor": "p2"})
            stub.answer(stub.expect(self, "tools/list"), {"tools": page2, "nextCursor": "p3"})
            tools = listing.get(timeout=10.0)
        self.assertEqual(len(tools), 5)
        self.assertEqual((tools.cut, tools.reason), (TOOL_LIST_CUT, None))
        self.assertIsNone(client.ending)
        self.assertEqual(len(client._breach_times), 0)

    def test_list_tools_unmeasurable_tool_raises_bad_answer(self) -> None:
        client, stub = make_client(self)
        open_session(self, client, stub)
        listing = InThread(lambda: client.list_tools(deadline_s=2.0))
        req = stub.expect(self, "tools/list")
        with mock.patch.object(session, "_parts_size", side_effect=RecursionError), \
                mock.patch.object(session, "_wire_size", side_effect=RecursionError):
            stub.answer(req, {"tools": [{"name": "nested"}]})
            with self.assertRaises(McpClientError) as caught:
                listing.get(timeout=2.0)
        self.assertEqual(caught.exception.code, BAD_ANSWER)


class StdioCredentialsAndApprovalHardeningTests(unittest.TestCase):
    def test_fd_writer_refuses_zero_or_negative_writes_and_handles_short_writes(self) -> None:
        writer = stdio.FdWriter(99)
        for bad_return in (0, -1):
            with self.subTest(bad_return=bad_return):
                calls = 0

                def bounded_write(_fd: int, _buf: memoryview, ret: int = bad_return) -> int:
                    nonlocal calls
                    calls += 1
                    if calls > 1:
                        raise AssertionError("FdWriter.write spun after non-positive write")
                    return ret

                with mock.patch.object(stdio.os, "write", side_effect=bounded_write):
                    with self.assertRaises(BrokenPipeError):
                        writer.write(b"hello")
                self.assertEqual(calls, 1)
        chunks: list[bytes] = []

        def partial_write(_fd: int, buf: memoryview) -> int:
            piece = bytes(buf[:2])
            chunks.append(piece)
            return len(piece)

        with mock.patch.object(stdio.os, "write", side_effect=partial_write):
            written = writer.write(b"abcdef")
        self.assertEqual(written, 6)
        self.assertEqual(chunks, [b"ab", b"cd", b"ef"])

    def test_failed_auth_limit_rejects_bool_and_non_finite_window(self) -> None:
        for kwargs in (
            {"max_failures": True},
            {"max_failures": False},
            {"max_peers": True},
            {"window_s": True},
            {"window_s": 10 ** 400},
            {"window_s": float("inf")},
            {"window_s": -float("inf")},
            {"window_s": float("nan")},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                FailedAuthLimit(**kwargs)

    @unittest.skipUnless(POSIX, "CredentialStore requires POSIX uids and O_NOFOLLOW")
    def test_credential_verify_does_not_invoke_str_subclass_repr(self) -> None:
        base = tempfile.mkdtemp(prefix="creds-hard-")
        self.addCleanup(shutil.rmtree, base, True)
        path = os.path.join(base, "state", "credentials.json")
        store = CredentialStore(path)

        class LoudPeer(str):
            def __repr__(self) -> str:
                raise AssertionError("subclass __repr__ must not run")

        with self.assertLogs("recursion_core.control.credentials", "WARNING"):
            with self.assertRaises(CredentialRefused) as caught:
                store.verify("not-a-token", peer=LoudPeer("peer-1"))
        self.assertEqual(caught.exception.detail, "token_malformed")

    def test_approval_approver_and_mixed_key_params_fail_closed(self) -> None:
        class RaisingPublic:
            in_run_unit = False

            def public(self):
                raise RuntimeError("boom")

        class NonCallablePublic:
            in_run_unit = False
            public = "not-callable"

        for ctx in (
            types.SimpleNamespace(),
            types.SimpleNamespace(principal=RaisingPublic()),
            types.SimpleNamespace(principal=NonCallablePublic()),
        ):
            self.assertIsNone(approval_methods._approver(ctx))

        queue_stub = types.SimpleNamespace(store=object(), list_page=lambda p: {"code": "ok"})
        table = approval_methods.handlers(queue_stub)
        owner_ctx = types.SimpleNamespace(principal={"kind": "owner", "id": "local"}, tx=None, after_commit=None)
        self.assertEqual(
            table["approval.list"](owner_ctx, {1: "bad", "state": "pending"}),
            {"code": "request_invalid", "detail": "params"},
        )
        valid_open = {
            "command_id": "cmd-open-0001",
            "approval_id": "apr-1234",
            "surface": "cli",
            1: "bad",
        }
        with self.assertRaises(NotAccepted) as caught:
            table["approval.open"](owner_ctx, valid_open)
        self.assertEqual(caught.exception.answer, {"code": "request_invalid", "detail": "params"})


if __name__ == "__main__":
    unittest.main()
