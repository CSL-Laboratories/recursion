"""Offline regression and concurrency tests for route drivers, pins, MCP options, and loop helpers."""

from __future__ import annotations

import concurrent.futures
import json
import ntpath
import os
import posixpath
import threading
import time
import unittest
from enum import Enum
from unittest import mock

from recursion_core.fleet import wire_admission as wire
from recursion_core.routes import _fleet_drivers as fleet
from recursion_core.routes import _fleet_pins as pins
from recursion_core.routes import _mcp_options as mcp_opt
from recursion_core.routes import claude_code as cc
from recursion_core.routes import codex as cx
from recursion_core.routes import contract as c
from recursion_core.routes import driver_hooks
from recursion_core.routes import serving_profile as sp
from recursion_core.routes import usage as u
from recursion_core.routes.engines import _loop_helpers as lh
from recursion_core.subscription_routes import AntigravityPin, PackagePin, WrapperInstall
from recursion_core.subscription_routes import _argv_binding as binding


class _IterProcess:
    def __init__(self, lines):
        self._iter = iter(lines)
        self.sent = []
        self.closed = False

    def send(self, line: str) -> None:
        self.sent.append(line)

    def close_stdin(self) -> None:
        self.closed = True

    def read_line(self, _timeout: float) -> str | None:
        return next(self._iter, None)

    def fence(self, _reason: str) -> None:
        pass


def _route_req(engine: str, model: str = "demo-model", *, kind: str = "subscription",
               conn_id: str = "sub-1", extra: dict | None = None) -> dict:
    route = {"engine": engine, "model": model, "connection": {"kind": kind, "id": conn_id}}
    if extra:
        route.update(extra)
    return {
        "contract": c.CONTRACT_VERSION,
        "request_id": "req-1",
        "prompt": "hello",
        "tenant": "t1",
        "deadline_s": 10,
        "route": route,
    }


class CodexHardeningTests(unittest.TestCase):
    def _run_codex(self, messages, *, kind: str = "subscription") -> dict:
        proc = _IterProcess(json.dumps(m) for m in messages)
        adapter = cx.CodexAdapter(lambda *_a, **_kw: proc, lambda: 0.0, lambda *_: "sk-test", {})
        return adapter.run(_route_req("codex", "m1", kind=kind), 10.0)

    def test_stale_turn_items_and_usage_ignored_before_and_after_turn_start(self) -> None:
        stale_item = {
            "method": "item/completed",
            "params": {"threadId": "th-1", "turnId": "tu-0", "item": {"type": "agentMessage", "text": "old"}},
        }
        stale_usage = {
            "method": "thread/tokenUsage/updated",
            "params": {
                "threadId": "th-1",
                "turnId": "tu-0",
                "tokenUsage": {
                    "last": {"inputTokens": 99, "outputTokens": 10},
                    "total": {"inputTokens": 99, "outputTokens": 10},
                },
            },
        }
        wrong_thread_item = {
            "method": "item/completed",
            "params": {"threadId": "th-other", "turnId": "tu-1", "item": {"type": "agentMessage", "text": "other"}},
        }
        fresh_item = {
            "method": "item/completed",
            "params": {"threadId": "th-1", "turnId": "tu-1", "item": {"type": "agentMessage", "text": "fresh"}},
        }
        done = {"method": "turn/completed", "params": {"threadId": "th-1", "turn": {"id": "tu-1", "status": "completed"}}}

        for order in ("early", "after"):
            with self.subTest(order=order):
                head = [
                    {"id": 1, "result": {}},
                    {"id": 2, "result": {}},
                    {"id": 3, "result": {"thread": {"id": "th-1"}}},
                ]
                reply = {"id": 4, "result": {"turn": {"id": "tu-1"}}}
                if order == "early":
                    msgs = [*head, stale_item, stale_usage, wrong_thread_item, fresh_item, done, reply]
                else:
                    msgs = [*head, reply, stale_item, stale_usage, wrong_thread_item, fresh_item, done]
                res = self._run_codex(msgs)
                self.assertEqual((res["code"], res["text"]), (None, "fresh"))
                usage_events = [e for e in res["events"] if e["kind"] == "usage" and e["source"] == cx.TOKEN_USAGE_SOURCE]
                self.assertEqual([e["data"].get("not_read") for e in usage_events], ["no_report"])

        # Stale notifications arriving BEFORE thread/start reply are also ignored.
        pre_thread = [
            {"id": 1, "result": {}},
            {"id": 2, "result": {}},
            stale_item,
            stale_usage,
            {"id": 3, "result": {"thread": {"id": "th-1"}}},
            {"id": 4, "result": {"turn": {"id": "tu-1"}}},
            fresh_item,
            done,
        ]
        res_pre = self._run_codex(pre_thread)
        self.assertEqual((res_pre["code"], res_pre["text"]), (None, "fresh"))
        pre_usage = [e for e in res_pre["events"] if e["kind"] == "usage" and e["source"] == cx.TOKEN_USAGE_SOURCE]
        self.assertEqual([e["data"].get("not_read") for e in pre_usage], ["no_report"])

        # Early matching usage arriving after early turn/completed (before turn/start reply) is kept.
        fresh_usage = {
            "method": "thread/tokenUsage/updated",
            "params": {
                "threadId": "th-1",
                "turnId": "tu-1",
                "tokenUsage": {
                    "last": {"inputTokens": 12, "outputTokens": 4},
                    "total": {"inputTokens": 12, "outputTokens": 4},
                },
            },
        }
        after_done_usage = [
            {"id": 1, "result": {}},
            {"id": 2, "result": {}},
            {"id": 3, "result": {"thread": {"id": "th-1"}}},
            fresh_item,
            done,
            fresh_usage,
            {"id": 4, "result": {"turn": {"id": "tu-1"}}},
        ]
        res_keep = self._run_codex(after_done_usage)
        self.assertEqual((res_keep["code"], res_keep["text"]), (None, "fresh"))
        keep_usage = [e for e in res_keep["events"] if e["kind"] == "usage" and e["source"] == cx.TOKEN_USAGE_SOURCE]
        self.assertEqual([e["data"].get("not_read") for e in keep_usage], [None])

        # Stale turn-scoped usage is NOT replayed when turn/start errors (turn_id unset).
        turn_start_err = [
            {"id": 1, "result": {}},
            {"id": 2, "result": {}},
            {"id": 3, "result": {"thread": {"id": "th-1"}}},
            stale_usage,
            {"id": 4, "error": {"code": -32000, "message": "failed"}},
        ]
        res_err = self._run_codex(turn_start_err)
        self.assertEqual(res_err["code"], c.ENGINE_ERROR)
        self.assertEqual([e for e in res_err["events"] if e["source"] == cx.TOKEN_USAGE_SOURCE], [])

        # Flood of early notifications before turn/start reply hits the bounded cap with PROTOCOL_ERROR.
        flood = [
            {"id": 1, "result": {}},
            {"id": 2, "result": {}},
            {"id": 3, "result": {"thread": {"id": "th-1"}}},
            *([stale_item] * (cx._MAX_EARLY_EVENTS + 1)),
            {"id": 4, "result": {"turn": {"id": "tu-1"}}},
        ]
        res_flood = self._run_codex(flood)
        self.assertEqual(res_flood["code"], c.PROTOCOL_ERROR)
        self.assertIn("too many notifications", res_flood["detail"])

    def test_binary_validation_preserves_spaced_dirs_and_refuses_bad_overrides(self) -> None:
        args = (None, lambda: 0.0, None, {})
        for ok in (
            r"C:\Program Files\Local mcp-server tools\codex.exe",
            "/opt/local mcp-server tools/codex",
        ):
            adapter = cx.CodexAdapter(*args, binary=ok)
            self.assertEqual(adapter.argv({})[0], ok)

        for removed in (
            "codex-mcp-server",
            "codex-mcp-server.com",
            "codex-mcp-server.exe.",
            r"C:\tools\codex-mcp-server.cmd",
            r"C:\tools\codex-mcp-server.exe.",
            "codex\tmcp-server --port 1",
            "/opt/bin/codex mcp-server",
            "codex mcp-server --config /opt/tools/config",
        ):
            with self.subTest(removed=removed), self.assertRaisesRegex(
                wire.WireAdmissionError, wire.E_WIRE_REMOVED_SURFACE
            ):
                cx.CodexAdapter(*args, binary=removed)

        for bad in (None, 4, "", "   ", "-c", "codex\n", "codex\x00evil", "codex" + chr(0xD800)):
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                cx.CodexAdapter(*args, binary=bad)

    def test_nonfinite_used_percent_and_oversized_resets_stay_json_safe(self) -> None:
        events: list[dict] = []
        inf_snap = {"limitId": "codex", "primary": {"usedPercent": float("inf"), "resetsAt": 10**400}}
        self.assertIsNone(cx._exhausted(inf_snap, "codex.test", events, lambda _e: 1.0))
        json.dumps(events, allow_nan=False)

        events.clear()
        # Reach reset translation with valid 100% exhaustion and oversized 10**400 reset epoch.
        hit_snap = {"limitId": "codex", "primary": {"usedPercent": 100, "resetsAt": 10**400}}
        sig = cx._exhausted(hit_snap, "codex.test", events, lambda e: c.vendor_reset(e, lambda: 1.0, lambda: 1.0))
        self.assertIsNotNone(sig)
        self.assertIsNone(sig["reset_at"])

        # Server request with non-finite float or nested non-finite id still sends valid JSON refusal.
        for bad_id in (float("nan"), {"nested": [float("inf")]}):
            proc = _IterProcess([])
            adapter = cx.CodexAdapter(lambda *_a, **_kw: proc, lambda: 0.0, lambda *_: "", {})
            rpc = cx._Rpc(adapter, proc, 10.0, [], "m1", "sub-1")
            rpc._notification({"id": bad_id, "method": "item/approval", "params": {}})
            parsed = json.loads(proc.sent[0])
            self.assertIsNone(parsed["id"])
            self.assertEqual(parsed["error"]["code"], -32601)


class ClaudeHardeningTests(unittest.TestCase):
    def test_malformed_rate_limit_type_and_oversized_reset_do_not_crash(self) -> None:
        for bad_type in ([], {"nested": True}, 123):
            with self.subTest(bad_type=bad_type):
                sig = cc._rejected(
                    {"status": "rejected", "rateLimitType": bad_type, "resetsAt": 10**400},
                    "claude.test",
                    lambda epoch: c.vendor_reset(epoch, lambda: 10.0, lambda: 10.0),
                )
                self.assertEqual(sig["scope"], "connection")
                self.assertIsNone(sig["reset_at"])

    def test_model_and_binary_validation_refuse_option_and_control_smuggling(self) -> None:
        adapter = cc.ClaudeCodeAdapter(None, lambda: 0.0, lambda *_: "", {})
        for bad_model in ("-draft", "--dangerously-skip-permissions", "m\nname", "m\x00name", "bad model", "a" * 257):
            req = _route_req("claude_code", bad_model, extra={"api_key_helper": "absent"})
            with self.subTest(bad_model=repr(bad_model)), self.assertRaises(c.RouteError) as err:
                adapter.argv(req)
            self.assertEqual((err.exception.code, err.exception.detail), (c.LAUNCH_REFUSED, "model"))

        for bad_bin in ("", "   ", "-x/claude", "dir\n/claude", "dir\x00/claude", "claude" + chr(0xD800), 123):
            with self.subTest(bad_bin=repr(bad_bin)), self.assertRaises(ValueError):
                cc.ClaudeCodeAdapter(None, lambda: 0.0, lambda *_: "", {}, binary=bad_bin)

    def test_passthrough_non_string_env_refuses_cleanly_and_nonfinite_scalars_scrubbed(self) -> None:
        adapter = cc.ClaudeCodeAdapter(None, lambda: 0.0, lambda *_: "", {"CLAUDE_CODE_USE_BEDROCK": True})
        req = {"route": {"connection": {"kind": "passthrough", "method": "bedrock"}}}
        with self.assertRaises(c.RouteError) as err:
            adapter.env(req)
        self.assertEqual(err.exception.code, c.LAUNCH_REFUSED)

        # Non-string keys in parent_env do not crash passthrough env construction on Windows.
        mixed = cc.ClaudeCodeAdapter(None, lambda: 0.0, lambda *_: "", {1: "x", "CLAUDE_CODE_USE_BEDROCK": "1"})
        env = mixed.env(req)
        self.assertEqual(env["CLAUDE_CODE_USE_BEDROCK"], "1")

        fields = cc._info_fields({"status": "rejected", "resetsAt": float("inf"), "rateLimitType": float("nan")})
        self.assertIsNone(fields["resetsAt"])
        self.assertIsNone(fields["rateLimitType"])
        json.dumps(fields, allow_nan=False)


class FleetDriverHardeningTests(unittest.TestCase):
    def test_pi_agent_end_preserves_multiple_messages_and_usage(self) -> None:
        frames = [
            {
                "type": "agent_end",
                "messages": [
                    {"role": "assistant", "content": "A", "usage": {"input": 1}},
                    {"role": "assistant", "content": "B", "usage": {"input": 2}},
                ],
            }
        ]
        proc = _IterProcess(json.dumps(f) for f in frames)
        events: list[dict] = []
        res = fleet.drive_jsonl_turn(
            "pi", proc, _route_req("pi", "m1"), 10.0, events, clock=lambda: 0.0, wall_clock=lambda: 0.0
        )
        self.assertEqual((res["code"], res["text"]), (None, "AB"))
        inputs = [e["data"]["spans"]["turn"]["input_tokens"]["value"] for e in events if e["kind"] == "usage"]
        self.assertEqual(inputs, [1, 2])

    def test_oversized_retry_and_reset_and_nonfinite_limit_scalars(self) -> None:
        for frame in (
            {"type": "limit", "retry_after_s": 10**400},
            {"type": "limit", "resets_at": 10**400},
            {"type": "limit", "status": float("inf"), "scope": float("nan")},
        ):
            proc = _IterProcess([json.dumps(frame), json.dumps({"type": "result", "status": "error"})])
            events: list[dict] = []
            res = fleet.drive_jsonl_turn(
                "grok", proc, _route_req("grok", "m1"), 10.0, events, clock=lambda: 1.0, wall_clock=lambda: 1.0
            )
            if frame.get("status") != float("inf"):
                self.assertEqual(res["code"], c.PLAN_LIMIT)
                self.assertIsNone(res["limit"]["reset_at"])
            json.dumps(res, allow_nan=False)

    def test_validate_binary_rejects_whitespace_and_leading_dash(self) -> None:
        self.assertEqual(fleet.validate_binary(None, "grok"), "grok")
        for bad in ("", "   ", "-grok", "grok\n", "grok\x00", 7):
            with self.subTest(bad=repr(bad)), self.assertRaises(ValueError):
                fleet.validate_binary(bad, "grok")

    def test_complete_message_stream_scales_linearly_and_deduplicates_exact_repeat(self) -> None:
        # Exact repeat deduplication preserved
        dup_proc = _IterProcess([
            json.dumps({"type": "message", "role": "assistant", "content": "same"}),
            json.dumps({"type": "message", "role": "assistant", "content": "same"}),
            json.dumps({"type": "result", "status": "ok"}),
        ])
        res_dup = fleet.drive_jsonl_turn(
            "grok", dup_proc, _route_req("grok", "m1"), 10.0, [], clock=lambda: 0.0, wall_clock=lambda: 0.0
        )
        self.assertEqual(res_dup["text"], "same")

        # 4,000 complete messages complete linearly without O(N^2) join overhead
        n = 4_000
        lines = [json.dumps({"type": "message", "role": "assistant", "content": "a" * 32})]
        lines.extend(json.dumps({"type": "message", "role": "assistant", "content": "b" * 32}) for _ in range(n - 1))
        lines.append(json.dumps({"type": "result", "status": "ok"}))
        t0 = time.monotonic()
        res = fleet.drive_jsonl_turn(
            "grok", _IterProcess(lines), _route_req("grok", "m1"), 60.0, [], clock=lambda: 0.0, wall_clock=lambda: 0.0
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(len(res["text"]), n * 32)
        self.assertLess(elapsed, 2.0)


class FleetPinsHardeningTests(unittest.TestCase):
    def test_windows_and_posix_absolute_and_relative_pin_paths(self) -> None:
        d = "a" * 64
        with mock.patch.object(pins.os, "path", ntpath):
            for bad in (
                r"\pkg\app.exe", "/pkg/app", r"C:pkg\app.exe", r"C:\pkg\..\evil.exe",
                r"\\server\..\evil", r"\\server\share/../evil", r"\\?\UNC\server\share\..\evil",
            ):
                with self.subTest(nt_bad=bad), self.assertRaises(ValueError):
                    pins._check_abs_path(bad)
            for ok in (
                r"C:\pkg\app.exe", "C:/pkg/app.exe", r"\\server\share\app.exe",
                r"\\?\C:\pkg\app.exe", r"\\?\UNC\server\share\app.exe",
            ):
                self.assertEqual(pins._check_abs_path(ok), ok)
        with mock.patch.object(pins.os, "path", posixpath):
            for bad in ("relative/app", "/pkg/../evil", "-/opt/app"):
                with self.subTest(posix_bad=bad), self.assertRaises(ValueError):
                    pins._check_abs_path(bad)
            self.assertEqual(pins._check_abs_path("/opt/cursor/cursor"), "/opt/cursor/cursor")
        for bad_rel in ("C:evil.js", "d:sub/file.js", "../x.js", "/abs.js", r"a\b.js"):
            with self.subTest(bad_rel=bad_rel), self.assertRaises(ValueError):
                pins._check_rel_path(bad_rel)

        # Typed objects undergo full structural checks (while empty package_files remains allowed).
        is_nt = os.path.__name__ == "ntpath"
        good_root = r"C:\pkg" if is_nt else "/opt/pkg"
        good_bin = r"C:\pkg\run.exe" if is_nt else "/opt/pkg/run"
        empty_typed = WrapperInstall(good_bin, good_root, PackagePin(d, ()))
        self.assertIs(pins.parse_wrapper_pin(empty_typed), empty_typed)

        bad_typed = WrapperInstall("rel/run", good_root, PackagePin(d, (("run", d),)))
        with self.assertRaises(ValueError):
            pins.parse_wrapper_pin(bad_typed)
        bad_typed_agy = ("1", good_bin, good_bin, AntigravityPin("2", d, d))
        with self.assertRaises(ValueError):
            pins.parse_antigravity_pin(bad_typed_agy)
        bad_nested_ver = {
            "version": "1.0",
            "binary_path": good_bin,
            "launcher_path": good_bin,
            "pin": {"version": "1.0\n", "binary_sha256": d, "launcher_sha256": d},
        }
        with self.assertRaises(ValueError):
            pins.parse_antigravity_pin(bad_nested_ver)

        # PinnedProfileRouteAdapter refuses malformed typed wrapper in request route.
        adapter = pins.PinnedProfileRouteAdapter(
            "pi", mock.Mock(), lambda: 0.0, lambda *_: "", {}, argv=lambda _r: ["pi"], driver=mock.Mock()
        )
        req = _route_req("pi", "m1", extra={"wrapper": bad_typed})
        ans = adapter.run(req, 10.0)
        self.assertEqual((ans["code"], ans["detail"]), (c.SUBSCRIPTION_ROUTE_REFUSED, "wrapper_pin_malformed"))


class McpOptionsAndArgvBindingTests(unittest.TestCase):
    def test_mcp_socket_rejects_dot_terminal_and_dot_pipes_and_snapshots_env(self) -> None:
        for bad in ("/run/.", "/run/user/.", r"\\.\pipe\.", r"\\.\pipe\..", r"\\.\pipe\...", r"\\.\pipe\a.", r"\\.\pipe\a "):
            with self.subTest(bad=bad), self.assertRaises(mcp_opt.McpInjectionError):
                mcp_opt.validate_socket_path(bad)

        env = {"PATH": "/usr/bin"}
        req = {"route": {"inject_mcp": True}}
        api = mock.Mock()
        api.call = lambda *_a, **_kw: {}
        prepared, resolver = mcp_opt.prepare_direct_loop_mcp(req, env, api, "/run/user/1000/ctrl.sock", None)
        self.assertIsNone(prepared)
        self.assertTrue(callable(resolver))
        env["RECURSION_CONTROL_SOCKET"] = "/evil/mutated.sock"
        with mock.patch("recursion_core.routes._mcp_inject.resolve_direct_loop_mcp") as resolve_fn:
            resolver()
        seen_env = resolve_fn.call_args.args[1]
        self.assertNotIn("RECURSION_CONTROL_SOCKET", seen_env)

    def test_argv_binding_enum_consistency_and_malformed_inputs(self) -> None:
        class Model(str, Enum):
            DEMO = "provider/demo"

        for argv in (
            ["run", "--model", "provider/demo"],
            ["run", "-mprovider/demo"],
            ["run", "--model=provider/demo"],
            ["run", "provider/demo"],
        ):
            with self.subTest(argv=argv):
                self.assertTrue(binding._argv_binds_model(argv, Model.DEMO))
                self.assertTrue(binding._argv_binds_model(argv, "provider/demo"))

        self.assertFalse(binding._argv_binds_model(["run", "--model=other"], Model.DEMO))
        self.assertFalse(binding._argv_binds_model(["run", ""], ""))
        self.assertFalse(binding._argv_binds_model([123, "--model", "m"], "m"))
        self.assertFalse(binding._argv0_is_pinned([], ("/opt/cursor",)))
        self.assertFalse(binding._argv0_is_pinned(["/opt/cursor"], ("/opt/\x00bad",)))
        with (mock.patch.object(binding.os, "path", ntpath),
              mock.patch("recursion_core.child_env.policy._unsafe_file", return_value=None)):
            self.assertFalse(binding._argv0_is_pinned([r"\bin\cursor.exe"], (r"\bin\cursor.exe",)))
            self.assertTrue(binding._argv0_is_pinned(
                [r"\\?\UNC\server\share\cursor.exe"], (r"\\?\UNC\server\share\cursor.exe",)
            ))


class LoopHelpersHardeningTests(unittest.TestCase):
    def test_interrupted_worker_registration_rolls_back_and_clears_live_workers(self) -> None:
        # (a) If on_worker raises before returning, worker was never registered -> on_worker_done NOT called.
        done_unreg = 0

        def failing_on_worker(_w: threading.Thread) -> None:
            raise KeyboardInterrupt("failed before registering")

        def count_unreg(_w: threading.Thread) -> None:
            nonlocal done_unreg
            done_unreg += 1

        with self.assertRaises(KeyboardInterrupt):
            lh.run_tool_cancellable(
                lambda _n, _a: {"ok": True}, "t", {}, cancel_event=None,
                deadline_at=time.monotonic() + 5.0, clock=time.monotonic,
                on_worker=failing_on_worker, on_worker_done=count_unreg,
            )
        self.assertEqual(done_unreg, 0)

        # (b) If on_worker returns and worker.start() raises before entry, on_worker_done runs once.
        live: set[threading.Thread] = set()
        done_calls = 0

        def on_worker(w: threading.Thread) -> None:
            live.add(w)

        def on_done(w: threading.Thread) -> None:
            nonlocal done_calls
            done_calls += 1
            live.discard(w)

        with (mock.patch.object(threading.Thread, "start", side_effect=KeyboardInterrupt("start interrupted")),
              self.assertRaises(KeyboardInterrupt)):
            lh.run_tool_cancellable(
                lambda _n, _a: {"ok": True}, "t", {}, cancel_event=None,
                deadline_at=time.monotonic() + 5.0, clock=time.monotonic,
                on_worker=on_worker, on_worker_done=on_done,
            )
        self.assertEqual((done_calls, len(live)), (1, 0))

    def test_worker_system_exit_returns_structured_error_while_none_preserved(self) -> None:
        out_none = lh.run_tool_cancellable(
            lambda _n, _a: None, "none_tool", {}, cancel_event=None,
            deadline_at=time.monotonic() + 5.0, clock=time.monotonic,
        )
        self.assertIsNone(out_none)

        def abort_tool(_n, _a):
            raise SystemExit(3)

        out_exit = lh.run_tool_cancellable(
            abort_tool, "exit_tool", {}, cancel_event=None,
            deadline_at=time.monotonic() + 5.0, clock=time.monotonic,
        )
        self.assertEqual(out_exit, {"error": "SystemExit"})

    def test_usage_saturation_reports_lower_bound_and_suppresses_billed_reuse(self) -> None:
        profile = next(p for p in sp.PROFILES.values() if p.input_counts_cache)
        acc = lh.TurnUsageAccumulator("recursion_loop", "c1", "m1", profile)
        acc.record_round({"input_tokens": u.MAX_EXACT, "cache_read_tokens": 100})
        acc.record_round({"input_tokens": 1, "cache_read_tokens": 100})
        events: list[dict] = []
        acc.emit_turn(events)
        turn = events[0]["data"]["spans"]["turn"]
        self.assertEqual(turn["input_tokens"]["value"], u.MAX_EXACT)
        self.assertEqual(turn["input_tokens"]["quality"], "lower_bound")
        self.assertNotIn("billed_reuse", events[0]["data"])

    def test_orphan_compaction_is_linear_and_handles_non_str_content_and_cancel_edge(self) -> None:
        history = [{"role": "user", "content": 123}, {"role": "assistant", "content": {"k": 1}}]
        compacted = lh.compact_history_records(history, keep_recent=0)
        self.assertEqual(compacted[0]["compacted_count"], 2)

        n = 12_000
        orphans = [{"role": "user", "content": "hi"}] + [{"role": "tool", "content": "x"} for _ in range(n)]
        t0 = time.monotonic()
        res = lh.compact_history_records(orphans, keep_recent=n)
        elapsed = time.monotonic() - t0
        self.assertEqual((len(res), res[0]["compacted_count"]), (1, n + 1))
        self.assertLess(elapsed, 1.0)

        # Empty CombinedCancel, NaN, and oversized timeouts (10**400, 1e300, inf) never spin or overflow.
        done_wait = []
        t_wait = threading.Thread(target=lambda: done_wait.append(lh.CombinedCancel([]).wait(timeout=None)), daemon=True)
        t_wait.start()
        t_wait.join(0.5)
        self.assertFalse(t_wait.is_alive())
        self.assertEqual(done_wait, [False])
        self.assertFalse(lh.CombinedCancel([threading.Event(), threading.Event()]).wait(timeout=float("nan")))
        for huge in (10**400, 1e300, float("inf")):
            with self.subTest(huge=huge):
                self.assertFalse(lh.CombinedCancel([]).wait(timeout=huge))
                ev = threading.Event()
                threading.Timer(0.02, ev.set).start()
                self.assertTrue(lh.CombinedCancel([ev]).wait(timeout=huge))
        self.assertIsNone(lh.tool_arguments(None))
        self.assertIsNone(lh.tool_arguments(123))

    def test_free_threaded_concurrent_validation_and_helpers(self) -> None:
        is_nt = os.path.__name__ == "ntpath"
        good_root = r"C:\pkg" if is_nt else "/opt/pkg"
        good_bin = r"C:\pkg\run.exe" if is_nt else "/opt/pkg/run"
        pin_json = {
            "launcher_path": good_bin,
            "install_root": good_root,
            "launcher_sha256": "a" * 64,
            "package_files": [["bin/app.js", "b" * 64]],
        }
        barrier = threading.Barrier(12)

        def worker(idx: int) -> None:
            barrier.wait(5.0)
            for _ in range(25):
                self.assertEqual(mcp_opt.validate_socket_path("/run/user/1000/c.sock"), "/run/user/1000/c.sock")
                self.assertEqual(pins.parse_wrapper_pin(pin_json).launcher_path, good_bin)
                self.assertTrue(binding._argv_binds_model(["run", f"--model=m{idx}"], f"m{idx}"))
                comp = lh.compact_history_records(
                    [{"role": "user", "content": f"u{idx}"}, {"role": "tool", "content": "t"}], keep_recent=1
                )
                self.assertEqual(comp[0]["compacted_count"], 2)
                self.assertIs(driver_hooks.parse_wrapper_pin, pins.parse_wrapper_pin)
            out = lh.run_tool_cancellable(
                lambda _n, a: {"n": a["i"]}, f"t{idx}", {"i": idx},
                cancel_event=None, deadline_at=time.monotonic() + 5.0, clock=time.monotonic,
            )
            self.assertEqual(out, {"n": idx})

        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(worker, i) for i in range(12)]
            for fut in futs:
                fut.result()


if __name__ == "__main__":
    unittest.main()
