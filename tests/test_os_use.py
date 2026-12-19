"""Stage-2 executable probe: cross-OS persistence, real HostDesktopBackend, and resume_ms bound."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import ntpath
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CORE_ROOT = str(_REPO_ROOT / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp._ext_computer_use import (
    COMPUTER_USE_CONNECTION,
    COMPUTER_USE_PLUGIN_ID,
    build_computer_use_effect,
)
from recursion_core.control.mcp.client import McpClient, McpServerError
from recursion_core.control.mcp.extension_tools import HOST_TOOLS_ENV
from recursion_core.daemon._crossos_killtree import spawn_isolated_process
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.events import db as events_db
from recursion_core.events.db import EventStore
from recursion_core.hostos._computer_use_host import HostDesktopBackend
from recursion_core.hostos.computer_use import MAX_SCREENSHOT_BYTES, HeadlessDesktopBackend
from recursion_core.hostos.persistence import (
    DarwinPersistence,
    LinuxPersistence,
    PersistenceRefused,
    Win32Persistence,
    describe_host,
    is_native_win32,
    persistence_for,
)
from recursion_core.plugin_security import (
    ApprovalGate,
    ConnectionBreaker,
    CoreHealth,
    create_breaker_store,
)
from recursion_core.routes._mcp_inject import (
    ENV_CONTROL_SOCKET,
    ENV_MCP_EXTENSIONS,
    MCP_MODULE,
    prepare_engine_mcp,
)
from recursion_core.win32.fake import RecordingFake

NATIVE_WIN32 = is_native_win32() and os.path is ntpath
POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid")
_SECRET = "GV10B-DESKTOP-PASSWORD-TOKEN-7741"
_TEST_SID = "S-1-5-21-101-202-303-1001"
_TEST_LOCAL = "D:\\StateRoot\\Local"


def setUpModule() -> None:
    if events_db.sqlite_wal_refusal() is not None:
        from recursion_core.events.tests import sqlite_wal_stub

        sqlite_wal_stub.setUpModule()


_RESUME_CHILD_SCRIPT = (
    "import json, os, pathlib, sys; "
    "run_id, prompt, state_file = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3]); "
    "prior = json.loads(state_file.read_text(encoding='utf-8')) if state_file.is_file() else {}; "
    "rec = {'run_id': run_id, 'pid': os.getpid(), 'prompt': prompt, "
    "'prior_run_id': prior.get('run_id'), 'turn_count': int(prior.get('turn_count', 0)) + 1}; "
    "raw = json.dumps(rec, sort_keys=True) + '\\n'; "
    "(pathlib.Path.cwd() / 'marker.json').write_text(raw, encoding='utf-8'); "
    "tmp = state_file.with_suffix(f'.{os.getpid()}.tmp'); "
    "tmp.write_text(raw, encoding='utf-8'); "
    "os.replace(tmp, state_file)"
)


def _percentile(sorted_samples: list[float], q: float) -> float:
    idx = max(0, min(len(sorted_samples) - 1, math.ceil(q * len(sorted_samples)) - 1))
    return sorted_samples[idx]


def _cleanup_subproc(tc: unittest.TestCase, proc: subprocess.Popen) -> None:
    def _close() -> None:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5.0)

    tc.addCleanup(_close)


def _select_host_lock_probe(tmp_root: str):
    """Return host lock probe tuple using real OS locks natively, and RecordingFake only off-Win32."""
    if NATIVE_WIN32:
        local_dir = os.path.join(tmp_root, "Local")
        os.mkdir(local_dir)
        host = Win32Persistence()
        state_dir = Path(host.verify_state_root(local_dir, create=True).path)
        return "native_win32", state_dir, (lambda: host.acquire_instance_lock(local_dir))
    if sys.platform == "win32" or not POSIX_HOST:
        state_dir = Path(tmp_root) / "state"
        state_dir.mkdir(exist_ok=True)
        host = Win32Persistence()
        shared_tree: dict = {}
        return (
            "simulated_win32",
            state_dir,
            lambda: host.acquire_instance_lock(
                api=RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL, tree=shared_tree)
            ),
        )
    state_dir = Path(tmp_root) / "state"
    host = persistence_for("darwin" if sys.platform == "darwin" else "linux")
    host.verify_state_root(str(state_dir), create=True)
    return "posix", state_dir, (lambda: host.acquire_instance_lock(str(state_dir)))


def _make_resume_routes(state_root: Path, spawned: list[subprocess.Popen]) -> dict[str, dict]:
    """Production route starter spawning real isolated child processes writing session markers."""

    state_root.mkdir(parents=True, exist_ok=True)
    shared_state = state_root / "session_state.json"

    def _launch(params: dict) -> dict:
        run_id = str(params["run_id"])
        prompt = str(params.get("prompt", ""))
        run_dir = state_root / "runs" / run_id
        run_dir.mkdir(parents=True, exist_ok=True)
        iso = spawn_isolated_process(
            [sys.executable, "-X", "utf8", "-B", "-c", _RESUME_CHILD_SCRIPT, run_id, prompt, str(shared_state)],
            cwd=str(run_dir),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        spawned.append(iso.process)
        return {"isolated": iso, "pid": iso.process.pid, "cgroup": f"local-run:{run_id}"}

    return {
        "codex": {
            "deadline_s": 30.0,
            "route": {"engine": "codex", "model": "gpt-5", "connection": {"kind": "subscription"}},
            "starter": _launch,
        },
    }


def _expected_desktop_backend() -> str:
    if sys.platform == "win32":
        return "win32_gdi_user32"
    if sys.platform == "darwin":
        return "darwin_screencapture_coregraphics"
    if sys.platform.startswith("linux"):
        return "linux_x11_wayland"
    return "unsupported"


class CrossOsPersistenceAndComputerUseProbe(unittest.TestCase):
    def test_cross_os_persistence_descriptors_plans_and_native_locking(self) -> None:
        linux = persistence_for("linux")
        darwin = persistence_for("darwin")
        win32 = persistence_for("win32")
        self.assertIsInstance(linux, LinuxPersistence)
        self.assertIsInstance(darwin, DarwinPersistence)
        self.assertIsInstance(win32, Win32Persistence)

        self.assertEqual(
            ("systemd_user", "posix_flock", "posix_0700"),
            (describe_host("linux")["supervisor"], describe_host("linux")["lock_backend"], describe_host("linux")["acl_backend"]),
        )
        self.assertEqual(
            ("launchd_agent", "posix_flock", "posix_0700"),
            (describe_host("darwin")["supervisor"], describe_host("darwin")["lock_backend"], describe_host("darwin")["acl_backend"]),
        )
        self.assertEqual(
            ("win32_user_lock", "win32_lockfile_ex", "win32_protected_dacl"),
            (describe_host("win32")["supervisor"], describe_host("win32")["lock_backend"], describe_host("win32")["acl_backend"]),
        )

        l_plan = linux.plan_service("install", state_home="/var/lib/gv10b-state")
        self.assertEqual(l_plan.artifact_kind, "systemd_unit")
        self.assertIn("KillMode=control-group", l_plan.artifact_text)
        self.assertEqual(l_plan.commands[0][:2], ("systemctl", "--user"))

        d_plan = darwin.plan_service(
            "upgrade", uid=502, label="com.csl.recursiond",
            state_home="/opt/gv10b/state", log_dir="/opt/gv10b/logs",
        )
        self.assertEqual(d_plan.artifact_kind, "launchd_plist")
        plist = plistlib.loads(d_plan.artifact_text.encode("utf-8"))
        self.assertEqual((plist["Label"], plist["AbandonProcessGroup"]), ("com.csl.recursiond", True))
        self.assertEqual(d_plan.commands[0][:2], ("launchctl", "bootout"))

        # Native OS lock & ACL verification on disk (real Win32 LockFileEx + DACL on Windows; flock + 0700 on POSIX).
        tmp_dir = tempfile.mkdtemp(prefix="gv10b-native-lock-")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        if NATIVE_WIN32:
            local_dir = os.path.join(tmp_dir, "Local")
            os.mkdir(local_dir)
            checked = win32.verify_state_root(local_dir, create=True)
            self.assertTrue(checked.verified)
            self.assertTrue(os.path.isdir(checked.path))
            self.assertTrue(checked.owner.startswith("S-1-"), checked.owner)
            w_plan = win32.plan_service("install", local_appdata=local_dir, user_sid=checked.owner)
            self.assertEqual(w_plan.artifact_kind, "win32_state_dacl")
            self.assertEqual(w_plan.artifact_text, f"O:{checked.owner}G:{checked.owner}D:P(A;;FA;;;{checked.owner})")

            lock1 = win32.acquire_instance_lock(local_dir)
            self.addCleanup(lock1.release)
            self.assertTrue(lock1.held)
            with self.assertRaises(PersistenceRefused) as dup:
                win32.acquire_instance_lock(local_dir)
            self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
            lock1.release()
            self.assertFalse(lock1.held)
            lock2 = win32.acquire_instance_lock(local_dir)
            self.addCleanup(lock2.release)
            self.assertTrue(lock2.held)
            lock2.release()
        elif POSIX_HOST:
            state_dir = os.path.join(tmp_dir, "state")
            native_posix = persistence_for(sys.platform)
            checked = native_posix.verify_state_root(state_dir, create=True)
            self.assertTrue(checked.verified)
            lock1 = native_posix.acquire_instance_lock(state_dir)
            self.addCleanup(lock1.release)
            self.assertTrue(lock1.held)
            with self.assertRaises(PersistenceRefused) as dup:
                native_posix.acquire_instance_lock(state_dir)
            self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
            lock1.release()
            lock2 = native_posix.acquire_instance_lock(state_dir)
            self.addCleanup(lock2.release)
            self.assertTrue(lock2.held)
            lock2.release()

            # Off-Windows only: verify Win32 SDDL plan formatting via hermetic RecordingFake.
            fake = RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL)
            w_plan = win32.plan_service("install", api=fake)
            self.assertEqual(w_plan.artifact_kind, "win32_state_dacl")
            self.assertEqual(w_plan.artifact_text, f"O:{_TEST_SID}G:{_TEST_SID}D:P(A;;FA;;;{_TEST_SID})")
            self.assertTrue(win32.verify_state_root(create=True, api=fake).verified)
            self.assertEqual([], fake.open_handles())

    def test_simulated_windows_on_posix_selects_hermetic_recording_fake(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv10b-osuse-simwin-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(sys.modules[__name__], "NATIVE_WIN32", False),
            mock.patch.object(sys.modules[__name__], "POSIX_HOST", True),
        ):
            mode, state_dir, acquire_lock = _select_host_lock_probe(tmp)
            self.assertEqual(mode, "simulated_win32")
            self.assertTrue(state_dir.is_dir())
            lock1 = acquire_lock()
            self.addCleanup(lock1.release)
            self.assertTrue(lock1.held)
            with self.assertRaises(PersistenceRefused) as dup:
                acquire_lock()
            self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
            lock1.release()
            lock2 = acquire_lock()
            self.addCleanup(lock2.release)
            self.assertTrue(lock2.held)
            lock2.release()

    def test_mcp_host_persistence_real_host_desktop_readonly_and_computer_use_approval_gated(self) -> None:
        # Part A: Strictly read-only direct probe of real production HostDesktopBackend (NEVER injects input).
        host_backend = HostDesktopBackend(native_desktop=True)
        host_caps = host_backend.capabilities()
        self.assertEqual(host_caps["backend"], "host_desktop")
        self.assertEqual(host_caps["desktop_backend"], _expected_desktop_backend())
        self.assertIsInstance(host_caps["display_available"], bool)
        sw, sh = host_backend.screen_bounds()
        self.assertGreaterEqual(sw, 1)
        self.assertGreaterEqual(sh, 1)
        if host_caps["display_available"]:
            qw, qh = host_backend.query_screen_size()
            self.assertGreaterEqual(qw, 1)
            self.assertGreaterEqual(qh, 1)

        tmp_dir = tempfile.mkdtemp(prefix="gv10b-osuse-mcp-")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        state_dir, runtime_dir = Path(tmp_dir) / "state", Path(tmp_dir) / "runtime"

        health = CoreHealth()
        gate = ApprovalGate(
            draw=lambda _aid, _dig, _raw: None,
            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
            clock=lambda: 5000,
        )
        breaker_path = os.path.join(tmp_dir, "breaker.sqlite3")
        create_breaker_store(breaker_path)
        breaker = ConnectionBreaker(breaker_path)
        self.addCleanup(breaker.close)
        breaker.bind_run("run-gv10b-cu", COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, "host", "desktop-1")

        with compose_local_runtime(state_dir, runtime_dir) as rt:
            provider = mcp_hooks.provider_of(rt.hooks)

            with prepare_engine_mcp("claude_code", {"route": {"mcp_socket": rt.endpoint_path}}, {}) as mcp_inj:
                assert mcp_inj.config_path is not None
                srv_cfg = json.loads(Path(mcp_inj.config_path).read_text(encoding="ascii"))["mcpServers"]["recursion"]
                self.assertEqual(srv_cfg["args"], ["-m", MCP_MODULE, "--socket", rt.endpoint_path])
                self.assertEqual(srv_cfg["env"][ENV_CONTROL_SOCKET], rt.endpoint_path)
                self.assertEqual(srv_cfg["env"][ENV_MCP_EXTENSIONS], "1")
                env = dict(os.environ)
                env.update(srv_cfg["env"])
                env[HOST_TOOLS_ENV] = "1"
                env["PYTHONPATH"] = os.pathsep.join(p for p in (_CORE_ROOT, env.get("PYTHONPATH", "")) if p)
                proc = subprocess.Popen(
                    [srv_cfg["command"], "-X", "utf8", "-B", *srv_cfg["args"]],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
                )
                assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
                _cleanup_subproc(self, proc)

                client = McpClient(proc.stdout, proc.stdin)
                self.addCleanup(client.close)
                client.open(deadline_s=8.0)
                tools = {t["name"]: t for t in client.list_tools(deadline_s=8.0)}
                self.assertIn("recursion_ext_host_persistence", tools)
                self.assertIn("recursion_ext_computer_use", tools)
                hp_ann = tools["recursion_ext_host_persistence"]["annotations"]
                self.assertTrue(hp_ann["readOnlyHint"])
                self.assertFalse(hp_ann["destructiveHint"])

                # 1. Host persistence MCP tool over real local transport: strictly read-only across all 3 platforms.
                for plat, sup in (("linux", "systemd_user"), ("darwin", "launchd_agent"), ("win32", "win32_user_lock")):
                    ans = client.call_tool("recursion_ext_host_persistence", {"action": "describe", "platform": plat})
                    self.assertFalse(ans["isError"], ans)
                    self.assertEqual(ans["structuredContent"]["host"]["supervisor"], sup)

                live_hp = client.call_tool("recursion_ext_host_persistence", {"action": "status"})
                self.assertFalse(live_hp["isError"], live_hp)
                self.assertTrue(live_hp["structuredContent"]["host"]["lock_held"])
                self.assertTrue(live_hp["structuredContent"]["host"]["state_root_verified"])
                for redacted in ("state_root_owner", "state_dir", "lock_path"):
                    self.assertNotIn(redacted, live_hp["structuredContent"]["host"])

                plan_ans = client.call_tool(
                    "recursion_ext_host_persistence",
                    {"action": "plan_service", "platform": "win32", "service_action": "install",
                     "local_appdata": _TEST_LOCAL, "user_sid": _TEST_SID},
                )
                self.assertFalse(plan_ans["isError"], plan_ans)
                self.assertEqual(plan_ans["structuredContent"]["plan"]["artifact_kind"], "win32_state_dacl")

                for bad_act in ("verify_state_root", "acquire_instance_lock", "install"):
                    mut = client.call_tool("recursion_ext_host_persistence", {"action": bad_act})
                    self.assertTrue(mut["isError"], bad_act)
                    self.assertEqual(
                        (mut["structuredContent"]["code"], mut["structuredContent"]["reason"]),
                        ("request_invalid", "unknown_action"),
                    )
                with self.assertRaises(McpServerError):
                    client.call_tool(
                        "recursion_ext_host_persistence",
                        {"action": "describe", "path": "/tmp/x", "create": "yes"},
                    )

                # 2. Real HostDesktopBackend over live MCP stdio: strictly read-only status & default-deny refusals!
                cu_default_status = client.call_tool("recursion_ext_computer_use", {"action": "status", "arguments": {}})
                self.assertFalse(cu_default_status["isError"], cu_default_status)
                cu_st = cu_default_status["structuredContent"]
                self.assertFalse(cu_st["enabled"])
                self.assertEqual(cu_st["backend"]["backend"], "host_desktop")
                self.assertEqual(cu_st["backend"]["desktop_backend"], _expected_desktop_backend())

                cu_disabled_click = client.call_tool(
                    "recursion_ext_computer_use", {"action": "click", "arguments": {"x": 10, "y": 10}},
                )
                self.assertTrue(cu_disabled_click["isError"])
                self.assertIn(
                    cu_disabled_click["structuredContent"]["reason"],
                    ("approval_gate_unconfigured", "computer_use_disabled"),
                )

                provider.runtime.computer_use.configure(
                    backend=host_backend, allow_observe=False, health=health, gate=None, breaker=breaker,
                )
                cu_host_status = client.call_tool("recursion_ext_computer_use", {"action": "status", "arguments": {}})
                self.assertFalse(cu_host_status["isError"], cu_host_status)
                self.assertEqual(cu_host_status["structuredContent"]["backend"]["backend"], "host_desktop")
                self.assertFalse(cu_host_status["structuredContent"]["allow_observe"])

                cu_obs_refused = client.call_tool("recursion_ext_computer_use", {"action": "screenshot", "arguments": {}})
                self.assertTrue(cu_obs_refused["isError"])
                self.assertIn(
                    cu_obs_refused["structuredContent"]["reason"],
                    ("observe_disabled", "observe_not_enabled"),
                )

                cu_host_unapproved = client.call_tool(
                    "recursion_ext_computer_use", {"action": "click", "arguments": {"x": 10, "y": 10}},
                )
                self.assertTrue(cu_host_unapproved["isError"])
                self.assertIn(
                    cu_host_unapproved["structuredContent"]["reason"],
                    ("approval_gate_unconfigured", "approval_required"),
                )

                # 3. Part B: Deterministic click/type/approval/tamper/veto/replay checks via HeadlessDesktopBackend.
                desktop = HeadlessDesktopBackend(width=1280, height=720, secret_value=_SECRET)
                provider.runtime.computer_use.configure(
                    backend=desktop, allow_observe=True, health=health, gate=gate,
                    breaker=breaker, max_steps=20, max_actions_per_minute=20,
                )

                shot = client.call_tool("recursion_ext_computer_use", {"action": "screenshot", "arguments": {}})
                self.assertFalse(shot["isError"], shot)
                png = base64.b64decode(shot["structuredContent"]["result"]["data_base64"].encode("ascii"), validate=True)
                self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
                self.assertEqual(hashlib.sha256(png).hexdigest(), shot["structuredContent"]["result"]["sha256"])
                self.assertLessEqual(len(png), MAX_SCREENSHOT_BYTES)

                tree = client.call_tool(
                    "recursion_ext_computer_use", {"action": "accessibility_tree", "arguments": {"max_depth": 6}},
                )
                self.assertFalse(tree["isError"], tree)
                self.assertNotIn(_SECRET, json.dumps(tree))
                pwd = next(node for node in tree["structuredContent"]["result"]["children"] if node["id"] == "api_password")
                self.assertEqual((pwd["value"], pwd["redacted"]), ("[REDACTED]", True))

                unapproved = client.call_tool("recursion_ext_computer_use", {"action": "click", "arguments": {"x": 150, "y": 180}})
                self.assertTrue(unapproved["isError"])
                self.assertEqual(unapproved["structuredContent"]["reason"], "approval_required")

                norm_click = provider.runtime.computer_use._driver.normalize("click", {"x": 150, "y": 180})
                eff = build_computer_use_effect(action="click", arguments=norm_click, run_id="run-gv10b-cu")
                aid, digest = gate.request(eff)
                pending = client.call_tool(
                    "recursion_ext_computer_use",
                    {"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff},
                )
                self.assertTrue(pending["isError"])
                self.assertEqual(pending["structuredContent"]["reason"], "approval_not_granted")

                gate.decide(aid, digest, "op-secret", True)
                tampered = client.call_tool(
                    "recursion_ext_computer_use",
                    {"action": "click", "arguments": {"x": 150, "y": 120}, "approval_id": aid, "effect": eff},
                )
                self.assertTrue(tampered["isError"])
                self.assertEqual(tampered["structuredContent"]["reason"], "effect_arguments_mismatch")

                ok = client.call_tool(
                    "recursion_ext_computer_use",
                    {"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff},
                )
                self.assertFalse(ok["isError"], ok)
                self.assertEqual(ok["structuredContent"]["approval_digest"], digest)
                self.assertEqual(ok["structuredContent"]["result"]["submit_clicks"], 1)

                replay = client.call_tool(
                    "recursion_ext_computer_use",
                    {"action": "click", "arguments": {"x": 150, "y": 180}, "approval_id": aid, "effect": eff},
                )
                self.assertTrue(replay["isError"])
                self.assertEqual(replay["structuredContent"]["reason"], "approval_replayed")

                v_norm = provider.runtime.computer_use._driver.normalize("move", {"x": 20, "y": 30})
                v_eff = build_computer_use_effect(
                    action="move", arguments=v_norm, run_id="run-gv10b-cu", extra_payload={"n": "veto"},
                )
                v_id, v_dig = gate.request(v_eff)
                gate.decide(v_id, v_dig, "op-secret", False)
                vetoed = client.call_tool(
                    "recursion_ext_computer_use",
                    {"action": "move", "arguments": {"x": 20, "y": 30}, "approval_id": v_id, "effect": v_eff},
                )
                self.assertTrue(vetoed["isError"])
                self.assertEqual(vetoed["structuredContent"]["reason"], "approval_not_granted")

                for bad_action, bad_args in (
                    ("click", {"x": -1, "y": 10}),
                    ("click", {"x": 9999, "y": 10}),
                    ("type_text", {"text": "bad\x00nul"}),
                    ("scroll", {"dx": 0, "dy": 9999}),
                ):
                    bad = client.call_tool("recursion_ext_computer_use", {"action": bad_action, "arguments": bad_args})
                    self.assertTrue(bad["isError"], (bad_action, bad_args))
                    self.assertEqual(bad["structuredContent"]["code"], "request_invalid")

                self.assertGreaterEqual(rt.server.accepted, 1)

    def test_composed_daemon_lifecycle_acquires_and_releases_persistence_lock_automatically(self) -> None:
        if not (NATIVE_WIN32 or POSIX_HOST):
            self.skipTest("requires native Win32 or POSIX OS lock backend")
        tmp = tempfile.mkdtemp(prefix="gv10b-osuse-autolock-")
        self.addCleanup(shutil.rmtree, tmp, True)
        state_dir = Path(tmp) / "state"
        rt_dir1 = Path(tmp) / "runtime1"
        rt_dir2 = Path(tmp) / "runtime2"
        work_dir = Path(tmp) / "work"
        spawned: list[subprocess.Popen] = []
        routes = _make_resume_routes(work_dir, spawned)

        def _wait_and_reconcile(rt) -> None:
            for proc in spawned:
                try:
                    proc.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
            spawned.clear()
            if getattr(rt, "_reconciler", None) is not None:
                rt._reconciler.reconcile_all()

        with compose_local_runtime(state_dir, rt_dir1, routes=routes) as rt1:
            snap = rt1.control.host_persistence_status()
            self.assertTrue(snap["lock_held"], snap)
            self.assertTrue(snap["state_root_verified"], snap)
            self.assertEqual("service", snap["lock_owner"], snap)
            seed_epoch = rt1.store.epoch

            with rt1.checked_api() as api1:
                mcp_stat = api1.call("ext.host.persistence", {"action": "status"})
                started = api1.call(
                    "run.start",
                    {"tenant": "t1", "engine": "codex", "prompt": "seed-turn-1", "client_key": "k-autolock-seed"},
                )
            self.assertEqual("ok", mcp_stat["code"], mcp_stat)
            self.assertTrue(mcp_stat["host"]["lock_held"], mcp_stat)
            self.assertTrue(mcp_stat["host"]["state_root_verified"], mcp_stat)
            for redacted in ("state_root_owner", "state_dir", "lock_path"):
                self.assertNotIn(redacted, mcp_stat["host"])
            self.assertEqual("started", started["code"], started)
            seed_run_id = started["run"]["run_id"]
            _wait_and_reconcile(rt1)

            seed_marker_path = work_dir / "runs" / seed_run_id / "marker.json"
            self.assertTrue(seed_marker_path.is_file(), f"missing child marker {seed_marker_path}")
            seed_marker = json.loads(seed_marker_path.read_text(encoding="utf-8"))
            self.assertEqual(seed_marker["run_id"], seed_run_id)
            self.assertEqual(seed_marker["prompt"], "seed-turn-1")
            self.assertIsNone(seed_marker["prior_run_id"])
            self.assertEqual(seed_marker["turn_count"], 1)
            self.assertNotEqual(seed_marker["pid"], os.getpid())

            with rt1.store.transaction() as tx:
                tx.append({
                    "session_id": f"run:{seed_run_id}", "run_id": seed_run_id, "turn_id": None,
                    "type": "state.changed", "source": "core", "trust": "trusted",
                    "payload": {"phase": "seed_marker_committed", "marker_pid": seed_marker["pid"]},
                })
            events_before = rt1.store.read("SELECT position, log_id, seq, event FROM event_log ORDER BY position")
            self.assertGreaterEqual(len(events_before), 1)

            with self.assertRaises(PersistenceRefused) as dup_boot:
                compose_local_runtime(state_dir, rt_dir2)
            self.assertEqual(("scope_refused", "already_running"), (dup_boot.exception.code, dup_boot.exception.reason))

            with self.assertRaises(PersistenceRefused) as direct_dup:
                persistence_for(sys.platform).acquire_instance_lock(str(state_dir))
            self.assertEqual(("scope_refused", "already_running"), (direct_dup.exception.code, direct_dup.exception.reason))

        self.assertFalse(rt1.control.host_persistence_status()["lock_held"])

        with compose_local_runtime(state_dir, rt_dir2, routes=routes) as rt2:
            snap2 = rt2.control.host_persistence_status()
            self.assertTrue(snap2["lock_held"])
            self.assertTrue(snap2["state_root_verified"])
            self.assertGreater(rt2.store.epoch, seed_epoch)

            events_after = rt2.store.read("SELECT position, log_id, seq, event FROM event_log ORDER BY position")
            self.assertGreaterEqual(len(events_after), len(events_before))
            self.assertTrue(
                any("seed_marker_committed" in str(row[3]) and seed_run_id in str(row[3]) for row in events_after),
                events_after,
            )

            with rt2.checked_api() as api2:
                run_st = api2.call("run.status", {"run_id": seed_run_id})
                ses_st = api2.call("session.status", {"session_id": seed_run_id})
                turn2 = api2.call(
                    "session.turn",
                    {"command_id": "cmd-post-reboot", "session_id": seed_run_id, "prompt": "consume-persisted-state"},
                )
            self.assertEqual("ok", run_st["code"], run_st)
            self.assertEqual(seed_run_id, run_st["run"]["run_id"])
            self.assertEqual(("ok", seed_run_id), (ses_st["code"], ses_st["session"]["session_id"]), ses_st)
            self.assertEqual("ok", turn2["code"], turn2)
            _wait_and_reconcile(rt2)

            persisted_state = json.loads((work_dir / "session_state.json").read_text(encoding="utf-8"))
            self.assertEqual(persisted_state["prior_run_id"], seed_run_id)
            self.assertEqual(persisted_state["turn_count"], 2)
            self.assertEqual(persisted_state["prompt"], "consume-persisted-state")
            self.assertNotIn(persisted_state["pid"], (os.getpid(), seed_marker["pid"]))
            turn2_marker = json.loads((work_dir / "runs" / persisted_state["run_id"] / "marker.json").read_text(encoding="utf-8"))
            self.assertEqual(turn2_marker, persisted_state)

    def test_hyperopt_cross_os_session_resume_ms_bound(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv10b-osuse-resume-")
        self.addCleanup(shutil.rmtree, tmp, True)
        state_dir = Path(tmp) / "state"
        runtime_dir = Path(tmp) / "runtime"
        spawned: list[subprocess.Popen] = []
        routes = _make_resume_routes(Path(tmp) / "work", spawned)

        def _reap_spawned(rt) -> None:
            for proc in spawned:
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5.0)
            spawned.clear()
            if getattr(rt, "_reconciler", None) is not None:
                rt._reconciler.reconcile_all()

        # Seed boot: start a real run through compose_local_runtime + CheckedLocalControlAPI and verify lock contention.
        with compose_local_runtime(state_dir, runtime_dir, routes=routes) as rt0:
            self.assertIsInstance(rt0.store, EventStore)
            seed_epoch = rt0.store.epoch
            self.assertGreaterEqual(seed_epoch, 1)
            transport_kind = rt0.transport_kind
            lock_backend = describe_host(sys.platform)["lock_backend"]
            with rt0.checked_api() as api0:
                started = api0.call(
                    "run.start",
                    {"tenant": "t1", "engine": "codex", "prompt": "persist across restart", "client_key": "k-gv10b-seed"},
                )
            self.assertEqual(started["code"], "started", started)
            session_id = started["run"]["run_id"]
            self.assertEqual(rt0.server.accepted, 1)
            with self.assertRaises(PersistenceRefused) as contention:
                persistence_for(sys.platform).acquire_instance_lock(str(state_dir))
            self.assertEqual(contention.exception.reason, "already_running")
            _reap_spawned(rt0)

        prev_epoch = [seed_epoch]

        def _one_cold_resume(idx: int) -> float:
            t0 = time.perf_counter()
            with compose_local_runtime(state_dir, runtime_dir, routes=routes) as rt:
                try:
                    with rt.checked_api() as api:
                        status = api.call("session.status", {"session_id": session_id})
                        turn = api.call(
                            "session.turn",
                            {"command_id": f"cmd-resume-{idx}", "session_id": session_id, "prompt": f"resume-{idx}"},
                        )
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    self.assertGreater(rt.store.epoch, prev_epoch[0])
                    prev_epoch[0] = rt.store.epoch
                    self.assertEqual(rt.server.accepted, 1)
                    self.assertEqual((status["code"], status["session"]["session_id"]), ("ok", session_id))
                    self.assertEqual(turn["code"], "ok", turn)
                    return elapsed_ms
                finally:
                    _reap_spawned(rt)

        for warm_i in range(2):
            _one_cold_resume(warm_i)

        sample_count = 20
        rounds = 1
        samples_ms = sorted(_one_cold_resume(i + 100) for i in range(sample_count))
        p95_ms = _percentile(samples_ms, 0.95)
        median_ms = samples_ms[len(samples_ms) // 2]
        limit_ms = 250.0
        metrics = {
            "probe": "cross_os_persistent_and_computer_use",
            "metric": "resume_ms",
            "value": round(p95_ms, 3),
            "p95_ms": round(p95_ms, 3),
            "median_ms": round(median_ms, 3),
            "limit": limit_ms,
            "unit": "ms",
            "samples": sample_count,
            "warmups": 2,
            "rounds": rounds,
            "real_local_transport": True,
            "transport_kind": transport_kind,
            "lock_backend": lock_backend,
            "real_host_desktop_probed": True,
            "passed": p95_ms <= limit_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertLessEqual(p95_ms, limit_ms, f"resume_ms p95={p95_ms:.3f}ms exceeded {limit_ms}ms")


if __name__ == "__main__":
    unittest.main()
