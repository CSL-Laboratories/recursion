"""Hardening tests for control scopes, operator_reads, resident, codex_config, mcp_tools, and _integrity."""

from __future__ import annotations

import json
import math
import threading
import unittest
from unittest.mock import MagicMock

from recursion_core.control import _integrity, codex_config, mcp_tools, operator_reads, resident, scopes
from recursion_core.control_transport.framing import HEADER, encode_frame


class ScopesExactStrTests(unittest.TestCase):
    def test_str_subclass_owner_and_scope_cannot_bypass_authorization(self) -> None:
        class _SlyOwner(str):
            def __eq__(self, other):
                return other != "host"

            def __ne__(self, other):
                return other == "host"

            __hash__ = str.__hash__

        class _SlyScope(str):
            def __eq__(self, other):
                return True

            def __hash__(self):
                return hash("read")

        class _CredStub:
            def held(self, kind, pid):
                return frozenset({"read", "run"})

            def grant_scopes(self, grant, kind, pid):
                return frozenset({"read", "run"})

        class _Principal:
            def __init__(self, kind, pid):
                self.kind = kind
                self.id = pid
                self.in_run_unit = False

        auth_owner = scopes.Authorizer(
            scope_of=lambda m: "run" if m == "run.stop" else None,
            credentials=_CredStub(),
            run_record=lambda rid: {"launch": {"owner": _SlyOwner("other-plugin")}},
        )
        verdict = auth_owner(_Principal("plugin", "attacker-plugin"), "run.stop", {"run_id": "r1"})
        self.assertEqual(verdict, ("scope_refused", "run_not_owned"))

        auth_scope = scopes.Authorizer(
            scope_of=lambda m: _SlyScope("manage"),
            page_scopes=frozenset({"read"}),
        )
        verdict_scope = auth_scope(_Principal("device", "page"), "workspace.publish", {})
        self.assertEqual(verdict_scope, ("scope_refused", "scope_unknown"))


class OperatorReadsHardeningTests(unittest.TestCase):
    def test_huge_clock_never_raises_from_call(self) -> None:
        op = operator_reads.OperatorReads(clock=lambda: 10**400)
        res = op.call("operator.positions.inspect", {})
        self.assertEqual(res["code"], operator_reads.OK)
        self.assertIsNone(res["served_at"])

    def test_refusal_rejects_non_finite_profile(self) -> None:
        with self.assertRaises(ValueError):
            operator_reads.refusal("busy", profile={"score": float("nan")})

    def test_refusal_coerces_scalar_keys_and_rejects_collisions_per_object(self) -> None:
        for key, name in ((True, "true"), (False, "false"), (1, "1"), (1.5, "1.5"), (None, "null")):
            with self.subTest(key=key):
                profile = {"items": [({key: "a"}, {name: "b"})]}
                copied = operator_reads.refusal("busy", profile=profile)["profile"]
                self.assertEqual(copied, {"items": [[{name: "a"}, {name: "b"}]]})
                with self.assertRaisesRegex(ValueError, "duplicate object key after string coercion"):
                    operator_reads.refusal("busy", profile={"items": [({key: "a", name: "b"},)]})

    def test_refusal_rejects_non_finite_and_non_scalar_keys(self) -> None:
        for key in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "non_finite_key"):
                operator_reads.refusal("busy", profile={key: "a"})
        with self.assertRaisesRegex(TypeError, "object key must be a JSON scalar"):
            operator_reads.refusal("busy", profile={(1, 2): "a"})

    def test_row_and_extra_reject_surrogates_huge_ints_and_key_collisions(self) -> None:
        op_surr = operator_reads.OperatorReads(
            sources={"positions": lambda: {"venue": "paper", "rows": [{"s": "\ud800"}]}}
        )
        self.assertEqual(op_surr.call("operator.positions.inspect")["code"], operator_reads.ROW_INVALID)

        op_big = operator_reads.OperatorReads(
            sources={"positions": lambda: {"venue": "paper", "rows": [{"n": 10**4400}]}}
        )
        self.assertEqual(op_big.call("operator.positions.inspect")["code"], operator_reads.ROW_INVALID)

        op_extra_key = operator_reads.OperatorReads(
            sources={"positions": lambda: {"venue": "paper", "rows": [], "extra": {"info": {1: "a", "1": "b"}}}}
        )
        self.assertEqual(op_extra_key.call("operator.positions.inspect")["code"], operator_reads.SOURCE_INVALID)

        op_extra_surr = operator_reads.OperatorReads(
            sources={"positions": lambda: {"venue": "paper", "rows": [], "extra": {"info": "\ud800"}}}
        )
        self.assertEqual(op_extra_surr.call("operator.positions.inspect")["code"], operator_reads.SOURCE_INVALID)


class ResidentHardeningTests(unittest.TestCase):
    def test_non_finite_and_invalid_timeouts_return_unavailable_without_raising(self) -> None:
        sock = MagicMock()

        def bad_settimeout(t):
            if type(t) not in (int, float) or not math.isfinite(t) or t <= 0:
                raise ValueError("Timeout value out of range")
            if t > 1e9:
                raise OverflowError("Timeout too large")

        sock.settimeout.side_effect = bad_settimeout
        cred = MagicMock(uid=1000, pid=1)
        for bad_t in (float("nan"), float("inf"), float("-inf"), -1.0, 0.0, True, "5",
                      86401, 1e300, 10**300, 1e10, 10**400):
            with self.subTest(bad_t=bad_t):
                connect = MagicMock(return_value=sock)
                api = resident.ResidentAPI(
                    "/tmp/fake.sock",
                    timeout_s=bad_t,  # type: ignore[arg-type]
                    connect=connect,
                    peer_uid_check=lambda s: cred,
                    expected_uid=1000,
                    epoch_of=lambda p: (1, 2, 3),
                )
                ans = api.call("run.list", {})
                self.assertEqual(ans["code"], resident.UNAVAILABLE)
                self.assertIs(ans["delivered"], False)
                self.assertEqual(ans["detail"], "not_sent:invalid_timeout")
                connect.assert_not_called()
                sock.settimeout.assert_not_called()

    def test_abort_during_inflight_call_never_retains_socket(self) -> None:
        reply_bytes = encode_frame({"ok": True, "id": 1, "result": {"code": "ok"}})
        entered = threading.Event()
        release = threading.Event()
        buf = bytearray(reply_bytes)

        sock = MagicMock()
        sock.send.side_effect = lambda view: len(view)

        def fake_recv(n):
            entered.set()
            release.wait(3.0)
            out = bytes(buf[:n])
            del buf[:n]
            return out

        sock.recv.side_effect = fake_recv
        cred = MagicMock(uid=1000, pid=1)
        api = resident.ResidentAPI(
            "/tmp/fake.sock",
            timeout_s=5.0,
            connect=lambda p, timeout_s: sock,
            peer_uid_check=lambda s: cred,
            expected_uid=1000,
            epoch_of=lambda p: (1, 2, 3),
        )
        result_box: list[dict] = []
        worker = threading.Thread(target=lambda: result_box.append(api.call("run.list", {})), daemon=True)
        worker.start()
        self.assertTrue(entered.wait(3.0))
        api.abort()
        release.set()
        worker.join(3.0)
        self.assertFalse(worker.is_alive())
        self.assertIsNone(api._sock)

    def test_abort_just_before_lock_release_drops_socket(self) -> None:
        reply = encode_frame({"ok": True, "id": 1, "result": {"code": "ok"}})
        sock = MagicMock()
        sock.send.side_effect = len
        sock.recv.side_effect = (reply[:HEADER.size], reply[HEADER.size:])
        api = resident.ResidentAPI(
            "/tmp/fake.sock",
            connect=lambda p, timeout_s: sock,
            peer_uid_check=lambda s: MagicMock(uid=1000, pid=1),
            expected_uid=1000,
            epoch_of=lambda p: (1, 2, 3),
        )
        inner = api._lock

        class AbortOnExit:
            acquire = inner.acquire
            release = inner.release

            def __enter__(self):
                self.acquire()

            def __exit__(self, *exc):
                # The in-lock finally has checked for abort, but abort cannot take the lock yet.
                try:
                    api.abort()
                finally:
                    self.release()

        api._lock = AbortOnExit()
        self.assertEqual(api.call("run.list", {}), {"code": "ok"})
        sock.shutdown.assert_called_once()
        self.assertIsNone(api._sock)
        self.assertGreaterEqual(sock.close.call_count, 1)


class CodexMcpIntegrityHardeningTests(unittest.TestCase):
    def test_codex_operator_snippet_rejects_bare_str_or_non_sequence_args(self) -> None:
        for bad_args in ("--stdio", b"--stdio", False, 42):
            with self.subTest(bad_args=bad_args):
                with self.assertRaises(TypeError):
                    codex_config.codex_operator_snippet("rc", "/usr/bin/rec", args=bad_args)  # type: ignore[arg-type]

    def test_mcp_call_tool_unknown_non_json_name_returns_error_payload(self) -> None:
        for bad_name in (object(), float("nan"), 123):
            with self.subTest(bad_name=bad_name):
                res = mcp_tools.call_tool(None, bad_name, {})  # type: ignore[arg-type]
                self.assertTrue(res["isError"])
                parsed = json.loads(res["content"][0]["text"])
                self.assertEqual(parsed["code"], "method_unknown")

    def test_integrity_loads_handles_utf8_bytes_strictly(self) -> None:
        self.assertEqual(_integrity.loads(b'{"a":1}'), {"a": 1})
        with self.assertRaises(ValueError):
            _integrity.loads(b'{"a":"\\uD800"}')
        with self.assertRaises(ValueError):
            _integrity.loads(b'{"a":1,"a":2}')


if __name__ == "__main__":
    unittest.main()
