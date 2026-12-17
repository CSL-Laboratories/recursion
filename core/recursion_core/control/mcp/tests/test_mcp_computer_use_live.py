"""Live end-to-end tests for approval-gated Computer-Use and cross-OS host persistence MCP tools.

Exercises:
* Default-deny observation (``allow_observe=False``) and default-deny mutating actions
  (missing gate, missing approval, unapproved, forged arguments_sha256, forged effect,
  vetoed, expired, replayed, wrong plugin_id/kind).
* Cryptographically bound ``ApprovalGate`` approval executing click, move, drag, type_text,
  key_press, and scroll on ``HeadlessDesktopBackend``.
* Real valid PNG screenshot bounds (``<= 720_000`` raw bytes, fitting the 1 MiB control frame
  after base64 + envelope) and mandatory password-node redaction in ``accessibility_tree``.
* Strict input validation, step/rate budgets, ``ConnectionBreaker``, ``CoreHealth`` poison,
  ``SystemExit`` containment, and fail-closed ``HostDesktopBackend`` on headless hosts.
* Live MCP stdio server (``entry.main`` + ``McpClient``) advertising and dispatching
  ``recursion_ext_computer_use`` and ``recursion_ext_host_persistence`` over ``DaemonControl``
  plus real out-of-process Unix socket verification on POSIX and multi-threaded concurrency.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import recursion_core
from recursion_core.control import hooks as control_hooks
from recursion_core.control import recovery
from recursion_core.control.mcp import __main__ as entry
from recursion_core.control.mcp import extension_tools, hooks as mcp_hooks
from recursion_core.control.mcp._ext_computer_use import (
    COMPUTER_USE_CONNECTION,
    COMPUTER_USE_PLUGIN_ID,
    ComputerUseBridge,
    build_computer_use_effect,
)
from recursion_core.control.mcp.client import McpClient, McpServerError
from recursion_core.control.tests.fakes import FakeKillTree, make_api
from recursion_core.control_transport import UnixControlServer
from recursion_core.control_transport.framing import MAX_FRAME_BYTES, encode_frame
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.hostos.computer_use import (
    MAX_SCREENSHOT_BYTES,
    HeadlessDesktopBackend,
    HostDesktopBackend,
)
from recursion_core.plugin_security import (
    ApprovalGate,
    ConnectionBreaker,
    CoreHealth,
    create_breaker_store,
)

CAN_SERVE = hasattr(socket, "AF_UNIX") and hasattr(socket, "SO_PEERCRED") and hasattr(os, "geteuid")
CORE_ROOT = str(Path(recursion_core.__file__).resolve().parent.parent)
HANG_GUARD_S = 15.0
_SECRET = "TOP-SECRET-API-PASSWORD-98765"


class _FakeDaemonRegistry:
    def get(self, run_id: str) -> object: raise KeyError(run_id)


class _FakeDaemon:
    def __init__(self) -> None: self.registry, self.closed = _FakeDaemonRegistry(), False


class _FakeStarter:
    def __init__(self) -> None: self.results, self.failures, self.calls = {}, {}, []
    def active(self, _run_id: str) -> bool: return False


def _make_composed_daemon(test: unittest.TestCase):
    tmp_dir = tempfile.mkdtemp(prefix="mcp-cu-daemon-")
    test.addCleanup(shutil.rmtree, tmp_dir, True)
    api, registry, _kill, _starter = make_api(FakeKillTree())
    daemon, starter = _FakeDaemon(), _FakeStarter()
    composed = control_hooks.compose()
    control = DaemonControl(api, registry, daemon, starter, Path(tmp_dir), hooks=composed)
    ctx = control_hooks.ServiceContext(
        daemon=daemon, registry=daemon.registry, control_registry=registry, control=control,
        store=None, state_dir=Path(tmp_dir), clock=time.monotonic, closing=composed.closing,
    )
    composed.start_services(ctx)
    test.addCleanup(lambda: (composed.begin_close(), composed.finish_close(ctx)))
    return control, composed, tmp_dir


class ComputerUseSecurityAndValidationTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="cu-sec-")
        self.addCleanup(shutil.rmtree, self.tmp_dir, True)
        self.now_s = [1000]
        self.mono_s = [10.0]
        self.health = CoreHealth()
        self.gate = ApprovalGate(
            draw=lambda _aid, _dig, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
            clock=lambda: self.now_s[0],
            ttl_seconds=60,
        )
        breaker_path = os.path.join(self.tmp_dir, "breaker.sqlite3")
        create_breaker_store(breaker_path)
        self.breaker = ConnectionBreaker(breaker_path)
        self.addCleanup(self.breaker.close)
        self.breaker.bind_run("run-cu-1", COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, "host", "desktop-1")
        self.desktop = HeadlessDesktopBackend(width=1280, height=720, secret_value=_SECRET)

    def _approve(self, action: str, arguments: dict, *, run_id: str = "run-cu-1", note: str = "") -> tuple[str, dict]:
        normalized = self.bridge._driver.normalize(action, arguments)
        effect = build_computer_use_effect(
            action=action, arguments=normalized, run_id=run_id,
            extra_payload=({"note": note} if note else None),
        )
        aid, digest = self.gate.request(effect)
        self.gate.decide(aid, digest, "op-secret", True)
        return aid, effect

    def _assert_renders_recovery(self, answer: dict) -> None:
        self.assertIn("errors", answer)
        own = answer["errors"][0]
        rendered = recovery.render_answer(answer)
        self.assertIn(f"What happened: {own['message']}", rendered)
        self.assertIn(f"1. {own['recovery']}", rendered)

    def test_default_deny_observe_unconfigured_gate_and_approval_attacks(self) -> None:
        # 1. Default bridge denies observe AND mutating calls without gate.
        bare = ComputerUseBridge(backend=self.desktop)
        obs_denied = bare.call({"action": "screenshot", "arguments": {}})
        self.assertEqual(("scope_refused", "observe_disabled"), (obs_denied["code"], obs_denied["reason"]))
        self._assert_renders_recovery(obs_denied)

        no_gate = bare.call({"action": "click", "arguments": {"x": 150, "y": 120}})
        self.assertEqual(("scope_refused", "approval_gate_unconfigured"), (no_gate["code"], no_gate["reason"]))
        self._assert_renders_recovery(no_gate)

        # 2. Bridge with gate refuses missing approval, pending, wrong plugin/kind, forged args, vetoed, expired, replay.
        self.bridge = ComputerUseBridge(
            backend=self.desktop, allow_observe=True, health=self.health,
            gate=self.gate, breaker=self.breaker, clock=lambda: self.mono_s[0],
        )
        missing = self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 120}})
        self.assertEqual(("scope_refused", "approval_required"), (missing["code"], missing["reason"]))
        self._assert_renders_recovery(missing)

        norm_click = self.bridge._driver.normalize("click", {"x": 150, "y": 120})
        eff = build_computer_use_effect(action="click", arguments=norm_click, run_id="run-cu-1")
        aid, digest = self.gate.request(eff)
        pending = self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 120}, "approval_id": aid, "effect": eff})
        self.assertEqual(("scope_refused", "approval_not_granted"), (pending["code"], pending["reason"]))

        self.gate.decide(aid, digest, "op-secret", True)

        # Attack A: substitute coordinates while reusing approved (approval_id, effect).
        sub_args = self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff})
        self.assertEqual(("scope_refused", "effect_arguments_mismatch"), (sub_args["code"], sub_args["reason"]))
        self._assert_renders_recovery(sub_args)

        # Attack B: forge effect matching new coordinates under the same approval_id.
        norm_evil = self.bridge._driver.normalize("click", {"x": 150, "y": 180})
        evil_eff = build_computer_use_effect(action="click", arguments=norm_evil, run_id="run-cu-1")
        forged = self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": evil_eff})
        self.assertEqual(("scope_refused", "approval_digest_mismatch"), (forged["code"], forged["reason"]))
        self._assert_renders_recovery(forged)

        # Attack C: wrong plugin_id and wrong effect kind.
        bad_pid = dict(eff, plugin_id="other.plugin")
        self.assertEqual("effect_plugin_mismatch", self.bridge.call(
            {"action": "click", "arguments": {"x": 150, "y": 120}, "approval_id": aid, "effect": bad_pid}
        )["reason"])
        bad_kind = dict(eff, kind="order.submit")
        self.assertEqual("effect_kind_mismatch", self.bridge.call(
            {"action": "click", "arguments": {"x": 150, "y": 120}, "approval_id": aid, "effect": bad_kind}
        )["reason"])

        # Exact approved call executes cleanly once, then replay is refused.
        ok = self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 120}, "approval_id": aid, "effect": eff})
        self.assertEqual("ok", ok["code"])
        self.assertEqual(digest, ok["approval_digest"])
        self.assertEqual({"x": 150, "y": 120}, ok["result"]["cursor"])

        replay = self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 120}, "approval_id": aid, "effect": eff})
        self.assertEqual(("scope_refused", "approval_replayed"), (replay["code"], replay["reason"]))
        self._assert_renders_recovery(replay)

        # Vetoed approval refused.
        v_eff = build_computer_use_effect(action="move", arguments={"x": 10, "y": 20}, run_id="run-cu-1", extra_payload={"n": "v"})
        v_id, v_dig = self.gate.request(v_eff)
        self.gate.decide(v_id, v_dig, "op-secret", False)
        vetoed = self.bridge.call({"action": "move", "arguments": {"x": 10, "y": 20}, "approval_id": v_id, "effect": v_eff})
        self.assertEqual(("scope_refused", "approval_not_granted"), (vetoed["code"], vetoed["reason"]))

        # Expired approval refused.
        e_id, e_eff = self._approve("move", {"x": 20, "y": 30}, note="exp")
        self.now_s[0] += 120
        expired = self.bridge.call({"action": "move", "arguments": {"x": 20, "y": 30}, "approval_id": e_id, "effect": e_eff})
        self.assertEqual(("scope_refused", "approval_expired"), (expired["code"], expired["reason"]))
        self._assert_renders_recovery(expired)

    def test_approved_input_transitions_screenshot_png_and_password_redaction(self) -> None:
        self.bridge = ComputerUseBridge(
            backend=self.desktop, allow_observe=True, health=self.health,
            gate=self.gate, breaker=self.breaker, clock=lambda: self.mono_s[0],
        )
        shot0 = self.bridge.call({"action": "screenshot", "arguments": {}})
        self.assertEqual("ok", shot0["code"])
        png0 = base64.b64decode(shot0["result"]["data_base64"].encode("ascii"), validate=True)
        self.assertTrue(png0.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(hashlib.sha256(png0).hexdigest(), shot0["result"]["sha256"])
        self.assertLessEqual(len(png0), MAX_SCREENSHOT_BYTES)

        # Accessibility tree redacts password field completely.
        tree = self.bridge.call({"action": "accessibility_tree", "arguments": {"max_depth": 6}})
        self.assertEqual("ok", tree["code"])
        serialized = json.dumps(tree)
        self.assertNotIn(_SECRET, serialized)
        pwd_node = next(c for c in tree["result"]["children"] if c["id"] == "api_password")
        self.assertEqual("[REDACTED]", pwd_node["value"])
        self.assertTrue(pwd_node["redacted"])

        # Execute full sequence: click search -> type_text -> key_press -> click submit -> drag -> scroll.
        for action, args, note in (
            ("click", {"x": 150, "y": 120}, "focus-search"),
            ("type_text", {"text": "hello\tworld!"}, "type-query"),
            ("key_press", {"key": "backspace", "modifiers": []}, "trim-bang"),
            ("click", {"x": 150, "y": 180, "button": "left", "clicks": 1}, "hit-submit"),
            ("drag", {"x": 150, "y": 180, "to_x": 300, "to_y": 240}, "drag-box"),
            ("scroll", {"dx": 0, "dy": -200, "x": 300, "y": 240}, "scroll-up"),
        ):
            aid, eff = self._approve(action, args, note=note)
            ans = self.bridge.call({"action": action, "arguments": args, "approval_id": aid, "effect": eff})
            self.assertEqual("ok", ans["code"], ans)

        snap = self.desktop.state_snapshot()
        self.assertEqual("hello\tworld", snap["search_value"])
        self.assertEqual(1, snap["submit_clicks"])
        self.assertEqual({"x": 300, "y": 240}, snap["cursor"])
        self.assertEqual({"dx": 0, "dy": -200}, snap["scroll"])

        # Screenshot reflects moved cursor with a distinct deterministic SHA-256.
        shot1 = self.bridge.call({"action": "screenshot", "arguments": {}})
        self.assertEqual("ok", shot1["code"])
        self.assertNotEqual(shot0["result"]["sha256"], shot1["result"]["sha256"])

    def test_strict_validation_budgets_oversized_screenshot_breaker_poison_and_crash_containment(self) -> None:
        self.bridge = ComputerUseBridge(
            backend=self.desktop, allow_observe=True, health=self.health,
            gate=self.gate, breaker=self.breaker, max_steps=3, max_actions_per_minute=2,
            clock=lambda: self.mono_s[0],
        )
        invalid_cases = (
            ("unknown_op", {}),
            ("click", {"x": -1, "y": 10}),
            ("click", {"x": 1281, "y": 10}),
            ("click", {"x": True, "y": 10}),
            ("click", {"x": 10, "y": 10, "button": "extra"}),
            ("type_text", {"text": ""}),
            ("type_text", {"text": "a" * 4097}),
            ("type_text", {"text": "bad\x00nul"}),
            ("type_text", {"text": "bell\x07char"}),
            ("key_press", {"key": "enter; rm -rf /"}),
            ("key_press", {"key": "a", "modifiers": ["badmod"]}),
            ("scroll", {"dx": 0, "dy": 5001}),
            ("move", {"x": 10, "y": 10, "unexpected": 1}),
        )
        for action, args in invalid_cases:
            with self.subTest(action=action, args=args):
                bad = self.bridge.call({"action": action, "arguments": args})
                self.assertEqual("request_invalid", bad["code"], bad)
                self._assert_renders_recovery(bad)
        self.assertEqual((), self.desktop.audit_log())

        # Rate cap (2/min) then step cap (3 total).
        self.assertEqual("ok", self.bridge.call({"action": "accessibility_tree"})["code"])
        self.assertEqual("ok", self.bridge.call({"action": "accessibility_tree"})["code"])
        rate_hit = self.bridge.call({"action": "accessibility_tree"})
        self.assertEqual(("scope_refused", "rate_budget_exceeded"), (rate_hit["code"], rate_hit["reason"]))
        self._assert_renders_recovery(rate_hit)

        self.mono_s[0] += 61.0
        self.assertEqual("ok", self.bridge.call({"action": "accessibility_tree"})["code"])
        step_hit = self.bridge.call({"action": "accessibility_tree"})
        self.assertEqual(("scope_refused", "step_budget_exceeded"), (step_hit["code"], step_hit["reason"]))
        self._assert_renders_recovery(step_hit)

        # Max-size screenshot fits the 1 MiB control frame; oversized PNGs and giant envelopes refuse cleanly inside the frame.
        class _SizedShot(HeadlessDesktopBackend):
            def __init__(self, size: int) -> None:
                super().__init__()
                self._size = size
            def observe(self, action: str, arguments: dict) -> dict:
                blob = b"A" * self._size
                return {"mime_type": "image/png", "width": 10, "height": 10, "bytes_len": len(blob),
                        "sha256": "0" * 64, "data_base64": base64.b64encode(blob).decode("ascii")}

        max_ok = ComputerUseBridge(backend=_SizedShot(MAX_SCREENSHOT_BYTES), allow_observe=True).call({"action": "screenshot"})
        self.assertEqual("ok", max_ok["code"], max_ok)
        framed_ok = encode_frame({"id": "req-shot-ok", "ok": True, "result": max_ok})
        self.assertLessEqual(len(framed_ok) - 4, MAX_FRAME_BYTES)

        for over_len in (MAX_SCREENSHOT_BYTES + 1, 1_049_988):
            huge = ComputerUseBridge(backend=_SizedShot(over_len), allow_observe=True).call({"action": "screenshot"})
            self.assertEqual(("scope_refused", "screenshot_too_large"), (huge["code"], huge["reason"]))
            self._assert_renders_recovery(huge)
            self.assertLessEqual(len(encode_frame({"id": "req-over", "ok": True, "result": huge})) - 4, MAX_FRAME_BYTES)

        class _HugeTree(HeadlessDesktopBackend):
            def observe(self, action: str, arguments: dict) -> dict:
                return {"id": "root", "role": "window", "blob": "X" * (MAX_FRAME_BYTES + 4096)}

        too_big = ComputerUseBridge(backend=_HugeTree(), allow_observe=True).call({"action": "accessibility_tree"})
        self.assertEqual(("scope_refused", "result_too_large"), (too_big["code"], too_big["reason"]))
        self.assertLessEqual(len(encode_frame({"id": "req-big", "ok": True, "result": too_big})) - 4, MAX_FRAME_BYTES)

        # Breaker trip blocks computer-use immediately.
        self.breaker.report(COMPUTER_USE_CONNECTION, "rate_limit")
        tripped = self.bridge.call({"action": "accessibility_tree", "run_id": "run-cu-1"})
        self.assertEqual(("scope_refused", "connection_tripped"), (tripped["code"], tripped["reason"]))

        # SystemExit inside backend is contained without raising and poisons CoreHealth.
        class _ExitingBackend(HeadlessDesktopBackend):
            def observe(self, action: str, arguments: dict) -> dict:
                raise SystemExit(2)

        exiting = ComputerUseBridge(backend=_ExitingBackend(), allow_observe=True)
        contained = exiting.call({"action": "screenshot"})
        self.assertEqual(("scope_refused", "computer_use_fatal_exit"), (contained["code"], contained["reason"]))
        self.assertIsNotNone(exiting.health.poisoned)
        after_poison = exiting.call({"action": "status"})
        self.assertEqual(("scope_refused", "core_poisoned_restart_required"), (after_poison["code"], after_poison["reason"]))

        # Headless HostDesktopBackend fails closed with unavailable when no display is set.
        saved_disp, saved_wl = os.environ.pop("DISPLAY", None), os.environ.pop("WAYLAND_DISPLAY", None)
        try:
            host_bridge = ComputerUseBridge(backend=HostDesktopBackend(), allow_observe=True)
            unavail = host_bridge.call({"action": "screenshot"})
            self.assertEqual(("unavailable", "host_desktop_unavailable"), (unavail["code"], unavail["reason"]))
            self._assert_renders_recovery(unavail)
        finally:
            if saved_disp is not None:
                os.environ["DISPLAY"] = saved_disp
            if saved_wl is not None:
                os.environ["WAYLAND_DISPLAY"] = saved_wl

    def test_preflight_budget_and_unavailable_do_not_burn_one_shot_approval(self) -> None:
        # 1. Exhausted rate budget refuses WITHOUT consuming the one-shot approval; later retry succeeds.
        self.bridge = ComputerUseBridge(
            backend=self.desktop, allow_observe=True, health=self.health,
            gate=self.gate, max_steps=5, max_actions_per_minute=1, clock=lambda: self.mono_s[0],
        )
        self.assertEqual("ok", self.bridge.call({"action": "accessibility_tree"})["code"])
        aid, eff = self._approve("click", {"x": 150, "y": 180}, note="preserve-on-budget")
        denied = self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff})
        self.assertEqual(("scope_refused", "rate_budget_exceeded"), (denied["code"], denied["reason"]))

        self.mono_s[0] += 61.0
        retried = self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff})
        self.assertEqual("ok", retried["code"], retried)
        self.assertEqual(1, retried["result"]["submit_clicks"])

        # 2. Unavailable host backend refuses WITHOUT burning the approval; switching backend succeeds with same approval.
        saved_disp, saved_wl = os.environ.pop("DISPLAY", None), os.environ.pop("WAYLAND_DISPLAY", None)
        try:
            host_bridge = ComputerUseBridge(backend=HostDesktopBackend(), gate=self.gate, clock=lambda: self.mono_s[0])
            norm = host_bridge._driver.normalize("move", {"x": 40, "y": 50})
            eff2 = build_computer_use_effect(action="move", arguments=norm, run_id="run-cu-1", extra_payload={"n": "unavail"})
            aid2, dig2 = self.gate.request(eff2)
            self.gate.decide(aid2, dig2, "op-secret", True)
            unavail = host_bridge.call({"action": "move", "arguments": {"x": 40, "y": 50}, "approval_id": aid2, "effect": eff2})
            self.assertEqual(("unavailable", "host_desktop_unavailable"), (unavail["code"], unavail["reason"]))
            host_bridge.configure(backend=self.desktop)
            ok2 = host_bridge.call({"action": "move", "arguments": {"x": 40, "y": 50}, "approval_id": aid2, "effect": eff2})
            self.assertEqual("ok", ok2["code"], ok2)
            self.assertEqual({"x": 40, "y": 50}, ok2["result"]["cursor"])
        finally:
            if saved_disp is not None:
                os.environ["DISPLAY"] = saved_disp
            if saved_wl is not None:
                os.environ["WAYLAND_DISPLAY"] = saved_wl

    def test_concurrent_observe_and_mutating_at_one_remaining_slot_never_burns_approval(self) -> None:
        # Stress 20 races between observe and approved mutating call with exactly 1 slot left:
        # either mutating wins and runs, or observe wins and mutating's one-shot approval remains unburned!
        for idx in range(20):
            desktop = HeadlessDesktopBackend(width=1280, height=720, secret_value=_SECRET)
            self.bridge = ComputerUseBridge(
                backend=desktop, allow_observe=True, health=self.health,
                gate=self.gate, max_steps=1, max_actions_per_minute=1, clock=lambda: self.mono_s[0],
            )
            aid, eff = self._approve("click", {"x": 150, "y": 180}, note=f"race-{idx}")
            barrier = threading.Barrier(2)

            def _do_observe() -> dict:
                barrier.wait(timeout=5.0)
                return self.bridge.call({"action": "accessibility_tree"})

            def _do_mutate() -> dict:
                barrier.wait(timeout=5.0)
                return self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff})

            with ThreadPoolExecutor(max_workers=2) as pool:
                f_obs = pool.submit(_do_observe)
                f_mut = pool.submit(_do_mutate)
                obs_ans, mut_ans = f_obs.result(timeout=5.0), f_mut.result(timeout=5.0)

            codes = sorted((obs_ans["code"], mut_ans["code"]))
            self.assertEqual(["ok", "scope_refused"], codes, (obs_ans, mut_ans))
            if mut_ans["code"] == "ok":
                self.assertEqual(1, desktop.state_snapshot()["submit_clicks"])
            else:
                self.assertIn(mut_ans["reason"], ("step_budget_exceeded", "rate_budget_exceeded"))
                self.assertEqual(0, desktop.state_snapshot()["submit_clicks"])
                # Prove the one-shot approval was NOT burned: re-running with a fresh step cap succeeds!
                self.bridge.configure(max_steps=5, max_actions_per_minute=5)
                retry = self.bridge.call({"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff})
                self.assertEqual("ok", retry["code"], retry)
                self.assertEqual(1, desktop.state_snapshot()["submit_clicks"])


class StdioMcpComputerUseLiveTest(unittest.TestCase):
    def test_stdio_mcp_advertises_and_dispatches_computer_use_and_host_persistence(self) -> None:
        control, composed, _tmp = _make_composed_daemon(self)
        provider = mcp_hooks.provider_of(composed)
        desktop = HeadlessDesktopBackend(secret_value=_SECRET)
        gate = ApprovalGate(
            draw=lambda _aid, _dig, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
            clock=lambda: 5000,
        )
        provider.runtime.computer_use.configure(backend=desktop, allow_observe=True, gate=gate)

        # ext.tools.list exposes host_persistence, computer_use status, and host_tools.
        listed_ext = control.call("ext.tools.list", {})
        self.assertEqual("ok", listed_ext["code"])
        self.assertIn("host_persistence", listed_ext)
        self.assertIn("computer_use", listed_ext)
        self.assertEqual(["recursion_ext_computer_use", "recursion_ext_host_persistence"], listed_ext["host_tools"])

        c2s_r, c2s_w = os.pipe()
        s2c_r, s2c_w = os.pipe()
        s_in, s_out = os.fdopen(c2s_r, "rb"), os.fdopen(s2c_w, "wb")
        c_in, c_out = os.fdopen(s2c_r, "rb"), os.fdopen(c2s_w, "wb")
        done = threading.Event()
        srv_t = threading.Thread(
            target=lambda: (
                entry.main([], environ={}, stdin=s_in, stdout=s_out, stderr=io.StringIO(), check=lambda _: control),
                done.set(),
            ),
            daemon=True,
        )
        srv_t.start()
        client = McpClient(c_in, c_out)

        def _shut_pipes() -> None:
            client.close()
            done.wait(HANG_GUARD_S)
            srv_t.join(timeout=HANG_GUARD_S)
            for st in (s_out, s_in, c_out, c_in):
                try:
                    st.close()
                except OSError:
                    pass

        self.addCleanup(_shut_pipes)
        client.open(deadline_s=5.0)
        tool_names = [t["name"] for t in client.list_tools(deadline_s=5.0)]
        self.assertIn("recursion_ext_computer_use", tool_names)
        self.assertIn("recursion_ext_host_persistence", tool_names)

        # 1. Host persistence is strictly READ-ONLY: describe + plan_service work; verify_state_root / path / create refused.
        hp_desc = client.call_tool("recursion_ext_host_persistence", {"action": "describe", "platform": "darwin"})
        self.assertFalse(hp_desc["isError"], hp_desc)
        self.assertEqual("launchd_agent", hp_desc["structuredContent"]["host"]["supervisor"])

        hp_win = client.call_tool(
            "recursion_ext_host_persistence",
            {"action": "plan_service", "platform": "win32", "service_action": "install",
             "local_appdata": "D:\\State\\Local", "user_sid": "S-1-5-21-1-2-3-1001"},
        )
        self.assertFalse(hp_win["isError"], hp_win)
        self.assertEqual("win32_state_dacl", hp_win["structuredContent"]["plan"]["artifact_kind"])

        hp_mut = client.call_tool("recursion_ext_host_persistence", {"action": "verify_state_root"})
        self.assertTrue(hp_mut["isError"], hp_mut)
        self.assertEqual(("request_invalid", "unknown_action"), (hp_mut["structuredContent"]["code"], hp_mut["structuredContent"]["reason"]))

        with self.assertRaises(McpServerError):
            client.call_tool("recursion_ext_host_persistence", {"action": "describe", "path": "/tmp/x", "create": "yes"})

        # 2. Computer-Use status + observe (redacted!) + unapproved refusal + approved click over MCP stdio.
        cu_status = client.call_tool("recursion_ext_computer_use", {"action": "status"})
        self.assertFalse(cu_status["isError"], cu_status)
        self.assertTrue(cu_status["structuredContent"]["approval_gate_configured"])

        cu_tree = client.call_tool("recursion_ext_computer_use", {"action": "accessibility_tree", "arguments": {}})
        self.assertFalse(cu_tree["isError"], cu_tree)
        self.assertNotIn(_SECRET, json.dumps(cu_tree))

        cu_denied = client.call_tool("recursion_ext_computer_use", {"action": "click", "arguments": {"x": 150, "y": 180}})
        self.assertTrue(cu_denied["isError"])
        self.assertEqual("approval_required", cu_denied["structuredContent"]["reason"])

        norm = provider.runtime.computer_use._driver.normalize("click", {"x": 150, "y": 180})
        eff = build_computer_use_effect(action="click", arguments=norm, run_id="run-stdio-1")
        aid, digest = gate.request(eff)
        gate.decide(aid, digest, "op-secret", True)
        cu_ok = client.call_tool(
            "recursion_ext_computer_use",
            {"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff},
        )
        self.assertFalse(cu_ok["isError"], cu_ok)
        self.assertEqual(1, cu_ok["structuredContent"]["result"]["submit_clicks"])
        self.assertEqual(digest, cu_ok["structuredContent"]["approval_digest"])

    def test_concurrent_multithreaded_computer_use_and_persistence_dispatch(self) -> None:
        desktop = HeadlessDesktopBackend(secret_value=_SECRET)
        bridge = ComputerUseBridge(backend=desktop, allow_observe=True, max_steps=100, max_actions_per_minute=100)
        runtime = extension_tools.ExtensionRuntime(computer_use=bridge)
        self.addCleanup(runtime.close)
        table = extension_tools.composed_extension_tool_table(runtime=runtime)
        dispatcher = extension_tools.make_dispatcher(runtime=runtime, tools=table)

        def _worker(idx: int) -> tuple[str, str, bool]:
            plat = ("linux", "darwin", "win32")[idx % 3]
            hp = dispatcher(None, "recursion_ext_host_persistence", {"action": "describe", "platform": plat})
            cu = dispatcher(None, "recursion_ext_computer_use", {"action": "accessibility_tree", "arguments": {}})
            return (
                hp["structuredContent"]["host"]["platform"],
                cu["structuredContent"]["code"],
                _SECRET not in json.dumps(cu),
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(_worker, range(24)))
        for idx, (plat, code, redacted) in enumerate(results):
            self.assertEqual(("linux", "darwin", "win32")[idx % 3], plat)
            self.assertEqual("ok", code)
            self.assertTrue(redacted)

    def test_host_tools_advertisement_gated_identically_for_socket_and_inprocess_clients(self) -> None:
        bare_rt = extension_tools.ExtensionRuntime()
        self.addCleanup(bare_rt.close)
        self.assertFalse(bare_rt.host_tools_enabled)
        listed_off = bare_rt.dispatch("ext.tools.list", {})
        self.assertEqual([], listed_off["host_tools"])

        class _SocketProxy:
            def call(self, method: str, params: dict) -> dict:
                return bare_rt.dispatch(method, params)

        inproc_off = {t.name for t in extension_tools.composed_extension_tool_table(runtime=bare_rt, environ={})}
        socket_off = {t.name for t in extension_tools.composed_extension_tool_table(_SocketProxy(), query_api=True, environ={})}
        self.assertEqual(inproc_off, socket_off)
        self.assertNotIn("recursion_ext_computer_use", socket_off)
        self.assertNotIn("recursion_ext_host_persistence", socket_off)

        bare_rt.enable_host_tools(True)
        listed_on = bare_rt.dispatch("ext.tools.list", {})
        self.assertEqual(["recursion_ext_computer_use", "recursion_ext_host_persistence"], listed_on["host_tools"])
        inproc_on = {t.name for t in extension_tools.composed_extension_tool_table(runtime=bare_rt, environ={})}
        socket_on = {t.name for t in extension_tools.composed_extension_tool_table(_SocketProxy(), query_api=True, environ={})}
        self.assertEqual(inproc_on, socket_on)
        self.assertIn("recursion_ext_computer_use", socket_on)
        self.assertIn("recursion_ext_host_persistence", socket_on)


@unittest.skipUnless(CAN_SERVE, "requires AF_UNIX, SO_PEERCRED and os.geteuid (POSIX/Linux)")
class OutOfProcessUnixSocketComputerUseTest(unittest.TestCase):
    def test_subprocess_mcp_advertises_and_dispatches_host_tools_over_socket(self) -> None:
        control, composed, _tmp = _make_composed_daemon(self)
        provider = mcp_hooks.provider_of(composed)
        provider.runtime.computer_use.configure(backend=HeadlessDesktopBackend(secret_value=_SECRET), allow_observe=True)

        runtime_dir = tempfile.mkdtemp(prefix="mcp-cu-unix-")
        self.addCleanup(shutil.rmtree, runtime_dir, True)
        sock_dir = os.path.join(runtime_dir, "recursion")

        def _handle(message, _conn):
            if message.get("op") != "control":
                return {"ok": False, "error": {"code": "unknown_op"}}
            return {"ok": True, "result": control._answer(message["method"], message.get("params"), 0, control_hooks.OWNER)}

        unix_srv = UnixControlServer(sock_dir, _handle)
        unix_srv.start()
        self.addCleanup(unix_srv.close)

        marker = os.path.join(sock_dir, "gui-device-token")
        fd = os.open(marker, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        try:
            os.write(fd, b"tok\n")
        finally:
            os.close(fd)

        env = dict(os.environ)
        env["XDG_RUNTIME_DIR"] = runtime_dir
        env["PYTHONPATH"] = os.pathsep.join(p for p in (CORE_ROOT, env.get("PYTHONPATH", "")) if p)
        proc = subprocess.Popen(
            [sys.executable, "-B", "-m", "recursion_core.control.mcp"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        def _cleanup_proc() -> None:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
            for st in (proc.stdin, proc.stdout, proc.stderr):
                try:
                    st.close()
                except OSError:
                    pass

        self.addCleanup(_cleanup_proc)
        client = McpClient(proc.stdout, proc.stdin)
        self.addCleanup(client.close)
        client.open(deadline_s=5.0)
        names = [t["name"] for t in client.list_tools(deadline_s=5.0)]
        self.assertIn("recursion_ext_computer_use", names)
        self.assertIn("recursion_ext_host_persistence", names)

        hp = client.call_tool("recursion_ext_host_persistence", {"action": "describe"})
        self.assertFalse(hp["isError"], hp)
        cu = client.call_tool("recursion_ext_computer_use", {"action": "accessibility_tree", "arguments": {}})
        self.assertFalse(cu["isError"], cu)
        self.assertNotIn(_SECRET, json.dumps(cu))

        client.close()
        self.assertEqual(0, proc.wait(timeout=5))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
