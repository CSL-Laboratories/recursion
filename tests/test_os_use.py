"""Stage-2 executable probe: cross-OS persistence, real HostDesktopBackend, cascading Stop, and resume_ms bound."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import math
import ntpath
import os
import plistlib
import queue
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CORE_ROOT = str(_REPO_ROOT / "core")
if _CORE_ROOT not in sys.path: sys.path.insert(0, _CORE_ROOT)

from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp._ext_computer_use import COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, build_computer_use_effect
from recursion_core.control.mcp.client import McpClient, McpServerError
from recursion_core.control.mcp.extension_tools import HOST_TOOLS_ENV
from recursion_core.daemon.crossos_runtime import compose_local_runtime
from recursion_core.daemon._local_transport import CheckedLocalControlAPI
from recursion_core.events import db as events_db
from recursion_core.events.db import EventStore
from recursion_core.hostos._computer_use_host import HostDesktopBackend
from recursion_core.hostos.computer_use import MAX_SCREENSHOT_BYTES, HeadlessDesktopBackend
from recursion_core.hostos.persistence import (DarwinPersistence, LinuxPersistence, PersistenceRefused,
                                              Win32Persistence, describe_host, is_native_win32, persistence_for)
from recursion_core.plugin_security import ApprovalGate, ConnectionBreaker, CoreHealth, create_breaker_store
from recursion_core.routes._mcp_inject import ENV_CONTROL_SOCKET, ENV_MCP_EXTENSIONS, MCP_MODULE, prepare_engine_mcp
from recursion_core.win32.fake import RecordingFake

NATIVE_WIN32 = is_native_win32() and os.path is ntpath
POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid")
_SECRET = "GV11B-DESKTOP-PASSWORD-TOKEN-7741"
_TEST_SID = "S-1-5-21-101-202-303-1001"
_TEST_LOCAL = "D:\\StateRoot\\Local"
_DROP_ENV_PREFIXES = ("RECURSION_LOOP_", "RECURSION_MCP_")
_DROP_ENV_EXACT = frozenset({"RECURSION_CONTROL_SOCKET", "RECURSION_LOCAL_ENDPOINT", "GROK_HOME"})

def _sqlite_runtime_meta() -> tuple[str, bool]:
    native = ".".join(str(part) for part in sqlite3.sqlite_version_info)
    stub_mod = sys.modules.get("recursion_core.events.tests.sqlite_wal_stub")
    if stub_mod is not None and isinstance(getattr(stub_mod, "FOUND", None), str): native = stub_mod.FOUND
    return native, sqlite3.sqlite_version != native

def setUpModule() -> None:
    if os.environ.get("RECURSION_ALLOW_SQLITE_WAL_STUB") == "1" and events_db.sqlite_wal_refusal() is not None:
        from recursion_core.events.tests import sqlite_wal_stub
        sqlite_wal_stub.setUpModule()

def _short_tempdir(prefix: str) -> str:
    return tempfile.mkdtemp(prefix=prefix, dir="/tmp" if sys.platform == "darwin" else None)

def _rmtree_strict(path: str) -> None:
    if not os.path.exists(path): return
    deadline = time.monotonic() + 3.0
    while True:
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if time.monotonic() >= deadline: raise
            time.sleep(0.02)

def _wait_runs_settled(rt, *run_ids: str, timeout_s: float = 8.0) -> None:
    rids = [r for r in run_ids if r]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline and any(rt.control.starter.active(r) for r in rids):
        time.sleep(0.02)
    still_active = [r for r in rids if rt.control.starter.active(r)]
    if still_active: raise AssertionError(f"runs did not settle within {timeout_s}s: {still_active}")

def _stop_runs(rt, run_ids: list[str]) -> None:
    for r in reversed(run_ids): rt.control.call("run.stop", {"run_id": r})

def _owner_only_write(path: Path, text: str) -> None:
    if os.name == "nt":
        from recursion_core.daemon._local_endpoint import win32_write_endpoint
        win32_write_endpoint(str(path.parent), path.name, text.encode("utf-8"))
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_bytes(text.encode("utf-8"))
    os.chmod(path, 0o600)

def _clean_env(**extra: str) -> dict[str, str]:
    env = ({k: v for k, v in os.environ.items() if not k.startswith(_DROP_ENV_PREFIXES) and k.upper() not in _DROP_ENV_EXACT}
           if os.name == "nt" else {"PATH": "/usr/bin:/bin"})
    env.update(extra)
    return env

def _write_codex_routes_toml(root: Path, worker_code: str, *extra_args: str) -> Path:
    folder = root / "bin"
    folder.mkdir(parents=True, exist_ok=True)
    worker = folder / "fake_codex_worker.py"
    worker.write_bytes(worker_code.encode("ascii"))
    quoted = "".join(f' "{a}"' for a in extra_args)
    if os.name == "nt":
        wrapper = folder / "fake_codex.cmd"
        wrapper.write_bytes(f'@"{sys.executable}" -X utf8 -B "{worker}"{quoted} %*\r\n@exit /b %ERRORLEVEL%\r\n'.encode("ascii"))
    else:
        wrapper = folder / "fake_codex"
        wrapper.write_bytes(f'#!/bin/sh\nexec "{sys.executable}" -X utf8 -B "{worker}"{quoted} "$@"\n'.encode("ascii"))
        os.chmod(wrapper, 0o700)
    routes_toml = root / "cfg" / "routes.toml"
    esc_bin = str(wrapper).replace("\\", "\\\\")
    _owner_only_write(routes_toml,
        f'[routes.codex]\ndeadline_s = 60.0\nbinary = "{esc_bin}"\nmodel = "gpt-5"\n'
        '[routes.codex.connection]\nkind = "subscription"\nid = "sub-osuse"\n')
    return routes_toml

def _wait_result_file(state_dir: Path, run_id: str, timeout_s: float = 15.0) -> dict:
    target = state_dir / "runs" / run_id / "result.json"
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if target.is_file():
            with contextlib.suppress(ValueError): return json.loads(target.read_text(encoding="utf-8"))
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {target}")

def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.argtypes, k32.OpenProcess.restype = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD), wintypes.HANDLE
        k32.GetExitCodeProcess.argtypes, k32.GetExitCodeProcess.restype = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)), wintypes.BOOL
        k32.CloseHandle.argtypes, k32.CloseHandle.restype = (wintypes.HANDLE,), wintypes.BOOL
        handle = k32.OpenProcess(0x1000, False, pid)
        if not handle: return ctypes.get_last_error() != 87
        try:
            code = wintypes.DWORD(0)
            return bool(k32.GetExitCodeProcess(handle, ctypes.byref(code)) and code.value == 259)
        finally: k32.CloseHandle(handle)
    try: os.kill(pid, 0)
    except ProcessLookupError: return False
    except PermissionError: pass
    if sys.platform.startswith("linux"):
        try: raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        except (FileNotFoundError, ProcessLookupError): return False
        except OSError: return True
        rparen = raw.rfind(")")
        if rparen != -1:
            parts = raw[rparen + 1:].split()
            if parts and parts[0] in ("Z", "X"): return False
    return True

def _force_kill_pid(pid: int) -> None:
    if pid <= 0 or pid == os.getpid(): return
    if os.name == "nt":
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        h = k32.OpenProcess(0x0001, False, pid)
        if h:
            try: k32.TerminateProcess(h, 1)
            finally: k32.CloseHandle(h)
        return
    with contextlib.suppress(OSError): os.kill(pid, 9)

_CODEX_WORKER_HEAD = (
    "import json, os, pathlib, subprocess, sys, time\n" "arg1 = pathlib.Path(sys.argv[1])\n" "for raw in sys.stdin:\n" "    raw = raw.strip()\n" "    if not raw: continue\n" "    msg = json.loads(raw)\n"
    "    m, mid = msg.get('method'), msg.get('id')\n" "    if m == 'initialize':\n" "        sys.stdout.write(json.dumps({'id': mid, 'result': {'userAgent': 'codex-osuse'}}) + '\\n')\n"
    "    elif m == 'account/rateLimits/read':\n" "        sys.stdout.write(json.dumps({'id': mid, 'result': {'rateLimits': {}}}) + '\\n')\n" "    elif m == 'thread/start':\n"
    "        sys.stdout.write(json.dumps({'id': mid, 'result': {'thread': {'id': 'thr-1'}}}) + '\\n')\n" "    elif m == 'turn/start':\n" "        inp = (msg.get('params') or {}).get('input') or []\n"
    "        prompt = inp[0].get('text', '') if inp else ''\n" "        sys.stdout.write(json.dumps({'id': mid, 'result': {'turn': {'id': 'turn-1'}}}) + '\\n')\n"
)

_PERSIST_CODEX_WORKER = _CODEX_WORKER_HEAD + (
    "        prior = json.loads(arg1.read_text(encoding='utf-8')) if arg1.is_file() else {}\n"
    "        rec = {'pid': os.getpid(), 'prompt': prompt, 'prior_pid': prior.get('pid'), 'turn_count': int(prior.get('turn_count', 0)) + 1}\n"
    "        arg1.parent.mkdir(parents=True, exist_ok=True)\n" "        tmp = arg1.with_suffix(f'.{os.getpid()}.tmp')\n" "        tmp.write_text(json.dumps(rec, sort_keys=True) + '\\n', encoding='utf-8')\n"
    "        os.replace(tmp, arg1)\n" "        sys.stdout.write(json.dumps({'method': 'item/completed', 'params': {'item': {'type': 'agentMessage', 'text': json.dumps(rec, sort_keys=True)}}}) + '\\n')\n"
    "        sys.stdout.write(json.dumps({'method': 'turn/completed', 'params': {'turn': {'id': 'turn-1', 'status': 'completed'}}}) + '\\n')\n" "        sys.stdout.flush()\n" "        break\n" "    sys.stdout.flush()\n"
)

_GRANDCHILD_CODEX_WORKER = _CODEX_WORKER_HEAD + (
    "        sys.stdout.flush()\n"
    "        gc = subprocess.Popen([sys.executable, '-X', 'utf8', '-B', '-c', 'import time; time.sleep(120)'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
    "        tmp = arg1.with_suffix('.tmp')\n" "        tmp.write_text(json.dumps({'parent_pid': os.getpid(), 'grandchild_pid': gc.pid}), encoding='utf-8')\n"
    "        os.replace(tmp, arg1)\n" "        time.sleep(120)\n" "        break\n" "    sys.stdout.flush()\n"
)

class _FastLoopSseServer:
    """Minimal loopback SSE server for default recursion_loop cold-resume benchmarks."""

    def __init__(self) -> None:
        self._stop, self._lock, self.requests, self._conns = threading.Event(), threading.Lock(), 0, []
        body = (b'data: {"choices":[{"index":0,"delta":{"content":"ok"},"finish_reason":null}]}\n\n'
                b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n')
        self._resp = f"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.endpoint = f"http://127.0.0.1:{self._sock.getsockname()[1]}/v1/chat/completions"
        self._sock.listen(64)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._accept_loop, name="gv11b-osuse-sse", daemon=True)
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try: conn, _ = self._sock.accept()
            except (TimeoutError, socket.timeout): continue
            except OSError: break
            with self._lock: self._conns.append(conn)
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(5.0)
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(16384)
                if not chunk: return
                buf.extend(chunk)
            sep = buf.find(b"\r\n\r\n")
            hdrs = {k.strip().lower(): v.strip() for line in bytes(buf[:sep]).decode("latin-1").split("\r\n")[1:] if ":" in line for k, v in (line.split(":", 1),)}
            cl = int(hdrs.get("content-length", "0") or "0")
            while len(buf) < sep + 4 + cl:
                chunk = conn.recv(16384)
                if not chunk: return
                buf.extend(chunk)
            with self._lock: self.requests += 1
            conn.sendall(self._resp)
        except OSError: pass
        finally:
            with contextlib.suppress(OSError): conn.close()

    def shutdown(self) -> None:
        self._stop.set()
        with self._lock: conns, self._conns = list(self._conns), []
        for c in (*conns, self._sock):
            with contextlib.suppress(OSError): c.close()
        self._thread.join(2.0)

def _percentile(sorted_samples: list[float], q: float) -> float:
    return sorted_samples[max(0, min(len(sorted_samples) - 1, math.ceil(q * len(sorted_samples)) - 1))]

def _cleanup_subproc(tc: unittest.TestCase, proc: subprocess.Popen) -> None:
    def _close() -> None:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                with contextlib.suppress(OSError): stream.close()
        if proc.poll() is None:
            proc.terminate()
            try: proc.wait(timeout=5.0)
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
        host, shared_tree = Win32Persistence(), {}
        return "simulated_win32", state_dir, lambda: host.acquire_instance_lock(api=RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL, tree=shared_tree))
    state_dir = Path(tmp_root) / "state"
    host = persistence_for("darwin" if sys.platform == "darwin" else "linux")
    host.verify_state_root(str(state_dir), create=True)
    return "posix", state_dir, (lambda: host.acquire_instance_lock(str(state_dir)))

def _expected_desktop_backend() -> str:
    if sys.platform == "win32": return "win32_gdi_user32"
    if sys.platform == "darwin": return "darwin_screencapture_coregraphics"
    return "linux_x11_wayland" if sys.platform.startswith("linux") else "unsupported"

class CrossOsPersistenceAndComputerUseProbe(unittest.TestCase):
    def setUp(self) -> None:
        if events_db.sqlite_wal_refusal() is not None:
            self.skipTest(f"host sqlite {sqlite3.sqlite_version} triggers intentional store_sqlite_wal_bug refusal (set RECURSION_ALLOW_SQLITE_WAL_STUB=1 to override)")

    def _assert_wal_sync_full(self, rt) -> None:
        self.assertIsInstance(rt.store, EventStore)
        with rt.store._guard:
            self.assertEqual(rt.store._conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
            self.assertEqual(rt.store._conn.execute("PRAGMA synchronous").fetchone(), (2,))
        self.assertEqual(rt._run_registry._conn.execute("PRAGMA synchronous").fetchone(), (2,))

    def _exercise_lock_pair(self, acquire_lock) -> None:
        lock1 = acquire_lock()
        self.addCleanup(lock1.release)
        self.assertTrue(lock1.held)
        with self.assertRaises(PersistenceRefused) as dup: acquire_lock()
        self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
        lock1.release()
        self.assertFalse(lock1.held)
        lock2 = acquire_lock()
        self.addCleanup(lock2.release)
        self.assertTrue(lock2.held)
        lock2.release()

    def test_cross_os_persistence_descriptors_plans_and_native_locking(self) -> None:
        linux, darwin, win32 = persistence_for("linux"), persistence_for("darwin"), persistence_for("win32")
        self.assertIsInstance(linux, LinuxPersistence)
        self.assertIsInstance(darwin, DarwinPersistence)
        self.assertIsInstance(win32, Win32Persistence)
        for plat, expected in (("linux", ("systemd_user", "posix_flock", "posix_0700")),
            ("darwin", ("launchd_agent", "posix_flock", "posix_0700")),
            ("win32", ("win32_user_lock", "win32_lockfile_ex", "win32_protected_dacl"))):
            desc = describe_host(plat)
            self.assertEqual(expected, (desc["supervisor"], desc["lock_backend"], desc["acl_backend"]))
        l_plan = linux.plan_service("install", state_home="/var/lib/gv11b-state")
        self.assertEqual((l_plan.artifact_kind, l_plan.commands[0][:2]), ("systemd_unit", ("systemctl", "--user")))
        self.assertIn("KillMode=control-group", l_plan.artifact_text)
        d_plan = darwin.plan_service("upgrade", uid=502, label="com.csl.recursiond", state_home="/opt/gv11b/state", log_dir="/opt/gv11b/logs")
        plist = plistlib.loads(d_plan.artifact_text.encode("utf-8"))
        self.assertEqual((d_plan.artifact_kind, plist["Label"], plist["AbandonProcessGroup"], d_plan.commands[0][:2]), ("launchd_plist", "com.csl.recursiond", True, ("launchctl", "bootout")))
        tmp_dir = _short_tempdir("gv11b-native-lock-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        if NATIVE_WIN32:
            local_dir = os.path.join(tmp_dir, "Local")
            os.mkdir(local_dir)
            checked = win32.verify_state_root(local_dir, create=True)
            self.assertTrue(checked.verified and os.path.isdir(checked.path) and checked.owner.startswith("S-1-"))
            w_plan = win32.plan_service("install", local_appdata=local_dir, user_sid=checked.owner)
            self.assertEqual((w_plan.artifact_kind, w_plan.artifact_text), ("win32_state_dacl", f"O:{checked.owner}G:{checked.owner}D:P(A;;FA;;;{checked.owner})"))
            self._exercise_lock_pair(lambda: win32.acquire_instance_lock(local_dir))
        elif POSIX_HOST:
            state_dir = os.path.join(tmp_dir, "state")
            native_posix = persistence_for(sys.platform)
            self.assertTrue(native_posix.verify_state_root(state_dir, create=True).verified)
            self._exercise_lock_pair(lambda: native_posix.acquire_instance_lock(state_dir))
            fake = RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL)
            w_plan = win32.plan_service("install", api=fake)
            self.assertEqual((w_plan.artifact_kind, w_plan.artifact_text), ("win32_state_dacl", f"O:{_TEST_SID}G:{_TEST_SID}D:P(A;;FA;;;{_TEST_SID})"))
            self.assertTrue(win32.verify_state_root(create=True, api=fake).verified and fake.open_handles() == [])

    def test_simulated_windows_on_posix_selects_hermetic_recording_fake(self) -> None:
        tmp = _short_tempdir("gv11b-osuse-simwin-")
        self.addCleanup(_rmtree_strict, tmp)
        with mock.patch.object(sys, "platform", "win32"), mock.patch.object(sys.modules[__name__], "NATIVE_WIN32", False), mock.patch.object(sys.modules[__name__], "POSIX_HOST", True):
            mode, state_dir, acquire_lock = _select_host_lock_probe(tmp)
            self.assertEqual(mode, "simulated_win32")
            self.assertTrue(state_dir.is_dir())
            self._exercise_lock_pair(acquire_lock)

    def test_mcp_host_persistence_real_host_desktop_readonly_and_computer_use_approval_gated(self) -> None:
        host_backend = HostDesktopBackend(native_desktop=True)
        host_caps = host_backend.capabilities()
        self.assertEqual((host_caps["backend"], host_caps["desktop_backend"]), ("host_desktop", _expected_desktop_backend()))
        self.assertIsInstance(host_caps["display_available"], bool)
        sw, sh = host_backend.screen_bounds()
        self.assertGreaterEqual(min(sw, sh), 1)
        if host_caps["display_available"]:
            qw, qh = host_backend.query_screen_size()
            self.assertGreaterEqual(min(qw, qh), 1)
        tmp_dir = _short_tempdir("gv11b-osuse-mcp-")
        self.addCleanup(_rmtree_strict, tmp_dir)
        state_dir, runtime_dir = Path(tmp_dir) / "state", Path(tmp_dir) / "runtime"
        health = CoreHealth()
        gate = ApprovalGate(draw=lambda _aid, _dig, _raw: None,
                            authenticate=lambda cred: "operator_ui" if cred == "op-secret" else None,
                            clock=lambda: 5000)
        breaker_path = os.path.join(tmp_dir, "breaker.sqlite3")
        create_breaker_store(breaker_path)
        breaker = ConnectionBreaker(breaker_path)
        self.addCleanup(breaker.close)
        breaker.bind_run("run-gv11b-cu", COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, "host", "desktop-1")
        with compose_local_runtime(state_dir, runtime_dir) as rt:
            provider = mcp_hooks.provider_of(rt.hooks)
            with prepare_engine_mcp("claude_code", {"route": {"mcp_socket": rt.endpoint_path}}, {}) as mcp_inj:
                assert mcp_inj.config_path is not None
                srv_cfg = json.loads(Path(mcp_inj.config_path).read_text(encoding="ascii"))["mcpServers"]["recursion"]
                self.assertEqual(srv_cfg["args"], ["-m", MCP_MODULE, "--socket", rt.endpoint_path])
                self.assertEqual((srv_cfg["env"][ENV_CONTROL_SOCKET], srv_cfg["env"][ENV_MCP_EXTENSIONS]), (rt.endpoint_path, "1"))
                env = {**os.environ, **srv_cfg["env"], HOST_TOOLS_ENV: "1",
                       "PYTHONPATH": os.pathsep.join(p for p in (_CORE_ROOT, os.environ.get("PYTHONPATH", "")) if p)}
                proc = subprocess.Popen([srv_cfg["command"], "-X", "utf8", "-B", *srv_cfg["args"]],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
                assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
                _cleanup_subproc(self, proc)
                client = McpClient(proc.stdout, proc.stdin)
                self.addCleanup(client.close)
                client.open(deadline_s=8.0)
                tools = {t["name"]: t for t in client.list_tools(deadline_s=8.0)}
                self.assertTrue({"recursion_ext_host_persistence", "recursion_ext_computer_use"} <= set(tools))
                hp_ann = tools["recursion_ext_host_persistence"]["annotations"]
                self.assertTrue(hp_ann["readOnlyHint"] and not hp_ann["destructiveHint"])
                cu = lambda act, args=None, **kw: client.call_tool("recursion_ext_computer_use", {"action": act, "arguments": args or {}, **kw})
                hp = lambda **kw: client.call_tool("recursion_ext_host_persistence", kw)
                for plat, sup in (("linux", "systemd_user"), ("darwin", "launchd_agent"), ("win32", "win32_user_lock")):
                    ans = hp(action="describe", platform=plat)
                    self.assertFalse(ans["isError"], ans)
                    self.assertEqual(ans["structuredContent"]["host"]["supervisor"], sup)
                live_hp = hp(action="status")
                self.assertFalse(live_hp["isError"], live_hp)
                self.assertTrue(live_hp["structuredContent"]["host"]["lock_held"] and live_hp["structuredContent"]["host"]["state_root_verified"])
                for redacted in ("state_root_owner", "state_dir", "lock_path"):
                    self.assertNotIn(redacted, live_hp["structuredContent"]["host"])
                plan_ans = hp(action="plan_service", platform="win32", service_action="install", local_appdata=_TEST_LOCAL, user_sid=_TEST_SID)
                self.assertFalse(plan_ans["isError"], plan_ans)
                self.assertEqual(plan_ans["structuredContent"]["plan"]["artifact_kind"], "win32_state_dacl")
                for bad_act in ("verify_state_root", "acquire_instance_lock", "install"):
                    mut = hp(action=bad_act)
                    self.assertTrue(mut["isError"], bad_act)
                    self.assertEqual((mut["structuredContent"]["code"], mut["structuredContent"]["reason"]), ("request_invalid", "unknown_action"))
                with self.assertRaises(McpServerError): hp(action="describe", path="/tmp/x", create="yes")
                cu_st = cu("status")
                self.assertFalse(cu_st["isError"] or cu_st["structuredContent"]["enabled"], cu_st)
                self.assertEqual((cu_st["structuredContent"]["backend"]["backend"], cu_st["structuredContent"]["backend"]["desktop_backend"]), ("host_desktop", _expected_desktop_backend()))
                cu_dis = cu("click", {"x": 10, "y": 10})
                self.assertTrue(cu_dis["isError"] and cu_dis["structuredContent"]["reason"] in ("approval_gate_unconfigured", "computer_use_disabled"))
                provider.runtime.computer_use.configure(backend=host_backend, allow_observe=False, health=health, gate=None, breaker=breaker)
                cu_hst = cu("status")
                self.assertFalse(cu_hst["isError"] or cu_hst["structuredContent"]["allow_observe"])
                self.assertEqual(cu_hst["structuredContent"]["backend"]["backend"], "host_desktop")
                cu_obs = cu("screenshot")
                self.assertTrue(cu_obs["isError"] and cu_obs["structuredContent"]["reason"] in ("observe_disabled", "observe_not_enabled"))
                cu_hu = cu("click", {"x": 10, "y": 10})
                self.assertTrue(cu_hu["isError"] and cu_hu["structuredContent"]["reason"] in ("approval_gate_unconfigured", "approval_required"))
                desktop = HeadlessDesktopBackend(width=1280, height=720, secret_value=_SECRET)
                provider.runtime.computer_use.configure(backend=desktop, allow_observe=True, health=health, gate=gate,
                                                       breaker=breaker, max_steps=20, max_actions_per_minute=20)
                shot = cu("screenshot")
                self.assertFalse(shot["isError"], shot)
                png = base64.b64decode(shot["structuredContent"]["result"]["data_base64"].encode("ascii"), validate=True)
                self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n") and len(png) <= MAX_SCREENSHOT_BYTES)
                self.assertEqual(hashlib.sha256(png).hexdigest(), shot["structuredContent"]["result"]["sha256"])
                tree = cu("accessibility_tree", {"max_depth": 6})
                self.assertFalse(tree["isError"], tree)
                self.assertNotIn(_SECRET, json.dumps(tree))
                pwd = next(n for n in tree["structuredContent"]["result"]["children"] if n["id"] == "api_password")
                self.assertEqual((pwd["value"], pwd["redacted"]), ("[REDACTED]", True))
                unapproved = cu("click", {"x": 150, "y": 180})
                self.assertTrue(unapproved["isError"] and unapproved["structuredContent"]["reason"] == "approval_required")
                norm_click = provider.runtime.computer_use._driver.normalize("click", {"x": 150, "y": 180})
                eff = build_computer_use_effect(action="click", arguments=norm_click, run_id="run-gv11b-cu")
                aid, digest = gate.request(eff)
                pending = cu("click", {"x": 150, "y": 180}, approval_id=aid, effect=eff)
                self.assertTrue(pending["isError"] and pending["structuredContent"]["reason"] == "approval_not_granted")
                gate.decide(aid, digest, "op-secret", True)
                tampered = cu("click", {"x": 150, "y": 120}, approval_id=aid, effect=eff)
                self.assertTrue(tampered["isError"] and tampered["structuredContent"]["reason"] == "effect_arguments_mismatch")
                ok = cu("click", {"x": 150, "y": 180}, approval_id=aid, effect=eff)
                self.assertFalse(ok["isError"], ok)
                self.assertEqual((ok["structuredContent"]["approval_digest"], ok["structuredContent"]["result"]["submit_clicks"]), (digest, 1))
                replay = cu("click", {"x": 150, "y": 180}, approval_id=aid, effect=eff)
                self.assertTrue(replay["isError"] and replay["structuredContent"]["reason"] == "approval_replayed")
                v_norm = provider.runtime.computer_use._driver.normalize("move", {"x": 20, "y": 30})
                v_eff = build_computer_use_effect(action="move", arguments=v_norm, run_id="run-gv11b-cu", extra_payload={"n": "veto"})
                v_id, v_dig = gate.request(v_eff)
                gate.decide(v_id, v_dig, "op-secret", False)
                vetoed = cu("move", {"x": 20, "y": 30}, approval_id=v_id, effect=v_eff)
                self.assertTrue(vetoed["isError"] and vetoed["structuredContent"]["reason"] == "approval_not_granted")
                for bad_action, bad_args in (("click", {"x": -1, "y": 10}), ("click", {"x": 9999, "y": 10}),
                    ("type_text", {"text": "bad\x00nul"}), ("scroll", {"dx": 0, "dy": 9999}),
                ):
                    bad = cu(bad_action, bad_args)
                    self.assertTrue(bad["isError"] and bad["structuredContent"]["code"] == "request_invalid")
                self.assertGreaterEqual(rt.server.accepted, 1)
                client.close()
                self.assertEqual(proc.wait(timeout=8), 0)

    def test_cascading_stop_kills_parent_and_grandchild_via_real_runtime(self) -> None:
        if not (NATIVE_WIN32 or POSIX_HOST): self.skipTest("requires native Win32 Job Object or POSIX process group isolation")
        tmp = _short_tempdir("gv11b-osuse-cascade-")
        self.addCleanup(_rmtree_strict, tmp)
        root = Path(tmp)
        state_dir, runtime_dir, marker_path = root / "state", root / "runtime", root / "tree_pids.json"
        routes_toml = _write_codex_routes_toml(root, _GRANDCHILD_CODEX_WORKER, str(marker_path))
        recorded_pids: list[int] = []
        self.addCleanup(lambda: [_force_kill_pid(p) for p in recorded_pids if _pid_alive(p)])
        with compose_local_runtime(state_dir, runtime_dir, routes_config=routes_toml, environ=_clean_env()) as rt:
            run_ids: list[str] = []
            try:
                with rt.checked_api() as api:
                    started = api.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "spawn grandchild tree"})
                    self.assertEqual(started["code"], "started", started)
                    rid = started["run"]["run_id"]
                    run_ids.append(rid)
                    deadline = time.monotonic() + 12.0
                    while time.monotonic() < deadline and not marker_path.is_file(): time.sleep(0.02)
                    self.assertTrue(marker_path.is_file(), "grandchild marker file was never created")
                    pids = json.loads(marker_path.read_text(encoding="utf-8"))
                    parent_pid, grandchild_pid = int(pids["parent_pid"]), int(pids["grandchild_pid"])
                    recorded_pids.extend([parent_pid, grandchild_pid])
                    self.assertNotIn(os.getpid(), (parent_pid, grandchild_pid))
                    self.assertNotEqual(parent_pid, grandchild_pid)
                    self.assertTrue(_pid_alive(parent_pid) and _pid_alive(grandchild_pid))
                    stop_ans = api.call("run.stop", {"run_id": rid})
                    stop_deadline = time.monotonic() + 8.0
                    while stop_ans.get("code") == "pending" and time.monotonic() < stop_deadline:
                        time.sleep(0.05)
                        stop_ans = api.call("run.stop", {"run_id": rid})
                    self.assertEqual(stop_ans["code"], "stopped", stop_ans)
                    reap_deadline = time.monotonic() + 3.0
                    while time.monotonic() < reap_deadline and (_pid_alive(parent_pid) or _pid_alive(grandchild_pid)): time.sleep(0.03)
                    self.assertFalse(_pid_alive(parent_pid), f"parent pid {parent_pid} survived cascading run.stop")
                    self.assertFalse(_pid_alive(grandchild_pid), f"grandchild pid {grandchild_pid} survived cascading run.stop")
            except BaseException:
                _stop_runs(rt, run_ids)
                raise
            finally: _wait_runs_settled(rt, *run_ids)

    def test_composed_daemon_lifecycle_acquires_and_releases_persistence_lock_automatically(self) -> None:
        if not (NATIVE_WIN32 or POSIX_HOST): self.skipTest("requires native Win32 or POSIX OS lock backend")
        tmp = _short_tempdir("gv11b-osuse-autolock-")
        self.addCleanup(_rmtree_strict, tmp)
        root = Path(tmp)
        state_dir, rt_dir1, rt_dir2 = root / "state", root / "runtime1", root / "runtime2"
        shared_state = root / "work" / "session_state.json"
        routes_toml = _write_codex_routes_toml(root, _PERSIST_CODEX_WORKER, str(shared_state))
        with compose_local_runtime(state_dir, rt_dir1, routes_config=routes_toml, environ=_clean_env()) as rt1:
            run_ids1: list[str] = []
            try:
                snap = rt1.control.host_persistence_status()
                self.assertTrue(snap["lock_held"] and snap["state_root_verified"] and snap["lock_owner"] == "service", snap)
                self._assert_wal_sync_full(rt1)
                seed_epoch = rt1.store.epoch
                with rt1.checked_api() as api1:
                    mcp_stat = api1.call("ext.host.persistence", {"action": "status"})
                    started = api1.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "seed-turn-1", "client_key": "k-autolock-seed"})
                if started.get("code") == "started": run_ids1.append(started["run"]["run_id"])
                self.assertEqual("ok", mcp_stat["code"], mcp_stat)
                self.assertTrue(mcp_stat["host"]["lock_held"] and mcp_stat["host"]["state_root_verified"], mcp_stat)
                for redacted in ("state_root_owner", "state_dir", "lock_path"):
                    self.assertNotIn(redacted, mcp_stat["host"])
                self.assertEqual("started", started["code"], started)
                seed_run_id = started["run"]["run_id"]
                seed_res = _wait_result_file(rt1.state_dir, seed_run_id)
                self.assertEqual((seed_res["status"], seed_res["code"]), ("ok", None), seed_res)
                seed_marker = json.loads(seed_res["text"])
                self.assertEqual((seed_marker["prompt"], seed_marker["prior_pid"], seed_marker["turn_count"]), ("seed-turn-1", None, 1))
                self.assertNotEqual(seed_marker["pid"], os.getpid())
                with rt1.store.transaction() as tx:
                    tx.append({"session_id": f"run:{seed_run_id}", "run_id": seed_run_id, "turn_id": None, "type": "state.changed",
                               "source": "core", "trust": "trusted", "payload": {"phase": "seed_marker_committed", "marker_pid": seed_marker["pid"]}})
                events_before = rt1.store.read("SELECT position, log_id, seq, event FROM event_log ORDER BY position")
                self.assertGreaterEqual(len(events_before), 1)
                with self.assertRaises(PersistenceRefused) as dup_boot: compose_local_runtime(state_dir, rt_dir2)
                self.assertEqual(("scope_refused", "already_running"), (dup_boot.exception.code, dup_boot.exception.reason))
                with self.assertRaises(PersistenceRefused) as direct_dup: persistence_for(sys.platform).acquire_instance_lock(str(state_dir))
                self.assertEqual(("scope_refused", "already_running"), (direct_dup.exception.code, direct_dup.exception.reason))
            except BaseException:
                _stop_runs(rt1, run_ids1)
                raise
            finally: _wait_runs_settled(rt1, *run_ids1)
        self.assertFalse(rt1.control.host_persistence_status()["lock_held"])
        with compose_local_runtime(state_dir, rt_dir2, routes_config=routes_toml, environ=_clean_env()) as rt2:
            run_ids2: list[str] = []
            try:
                snap2 = rt2.control.host_persistence_status()
                self.assertTrue(snap2["lock_held"] and snap2["state_root_verified"] and rt2.store.epoch > seed_epoch)
                events_after = rt2.store.read("SELECT position, log_id, seq, event FROM event_log ORDER BY position")
                self.assertGreaterEqual(len(events_after), len(events_before))
                self.assertTrue(any("seed_marker_committed" in str(r[3]) and seed_run_id in str(r[3]) for r in events_after))
                with rt2.checked_api() as api2:
                    run_st = api2.call("run.status", {"run_id": seed_run_id})
                    ses_st = api2.call("session.status", {"session_id": seed_run_id})
                    turn2 = api2.call("session.turn", {"command_id": "cmd-post-reboot", "session_id": seed_run_id, "prompt": "consume-persisted-state"})
                if turn2.get("run_id"): run_ids2.append(turn2["run_id"])
                self.assertEqual(("ok", seed_run_id), (run_st["code"], run_st["run"]["run_id"]), run_st)
                self.assertEqual(("ok", seed_run_id), (ses_st["code"], ses_st["session"]["session_id"]), ses_st)
                self.assertEqual("ok", turn2["code"], turn2)
                turn2_res = _wait_result_file(rt2.state_dir, turn2["run_id"])
                self.assertEqual((turn2_res["status"], turn2_res["code"]), ("ok", None), turn2_res)
                persisted = json.loads(shared_state.read_text(encoding="utf-8"))
                self.assertEqual((persisted["prior_pid"], persisted["turn_count"], persisted["prompt"]), (seed_marker["pid"], 2, "consume-persisted-state"))
                self.assertNotIn(persisted["pid"], (os.getpid(), seed_marker["pid"]))
            except BaseException:
                _stop_runs(rt2, run_ids2)
                raise
            finally: _wait_runs_settled(rt2, *run_ids2)

    def test_hyperopt_cross_os_session_resume_ms_bound(self) -> None:
        tmp = _short_tempdir("gv11b-osuse-resume-")
        self.addCleanup(_rmtree_strict, tmp)
        state_dir, runtime_dir = Path(tmp) / "state", Path(tmp) / "runtime"
        sse = _FastLoopSseServer()
        self.addCleanup(sse.shutdown)
        resume_env = _clean_env(RECURSION_LOOP_ENDPOINT=sse.endpoint, RECURSION_LOOP_LOCAL_ENGINE="vllm", RECURSION_LOOP_MODEL="local-vllm")
        # Seed boot: default wired recursion_loop (ZERO custom routes or injected starter!).
        with compose_local_runtime(state_dir, runtime_dir, environ=resume_env) as rt0:
            seed_rids: list[str] = []
            try:
                self._assert_wal_sync_full(rt0)
                seed_epoch, transport_kind = rt0.store.epoch, rt0.transport_kind
                self.assertGreaterEqual(seed_epoch, 1)
                lock_backend = describe_host(sys.platform)["lock_backend"]
                with rt0.checked_api() as api0:
                    started = api0.call("run.start", {"tenant": "t1", "engine": "recursion_loop", "prompt": "persist across restart", "client_key": "k-gv11b-seed"})
                self.assertEqual(started["code"], "started", started)
                session_id = started["run"]["run_id"]
                seed_rids.append(session_id)
                self.assertEqual(rt0.server.accepted, 1)
                _wait_result_file(rt0.state_dir, session_id)
                with self.assertRaises(PersistenceRefused) as contention: persistence_for(sys.platform).acquire_instance_lock(str(state_dir))
                self.assertEqual(contention.exception.reason, "already_running")
            except BaseException:
                _stop_runs(rt0, seed_rids)
                raise
            finally: _wait_runs_settled(rt0, *seed_rids)
        prev_epoch = [seed_epoch]

        def _one_cold_resume(idx: int) -> float:
            t0 = time.perf_counter()
            with compose_local_runtime(state_dir, runtime_dir, environ=resume_env) as rt:
                turn_rids: list[str] = []
                try:
                    with rt.checked_api() as api:
                        status = api.call("session.status", {"session_id": session_id})
                        turn = api.call("session.turn", {"command_id": f"cmd-resume-{idx}", "session_id": session_id, "prompt": f"resume-{idx}"})
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    if turn.get("run_id"): turn_rids.append(turn["run_id"])
                    self.assertGreater(rt.store.epoch, prev_epoch[0])
                    prev_epoch[0] = rt.store.epoch
                    self.assertEqual((rt.server.accepted, status["code"], status["session"]["session_id"], turn["code"]), (1, "ok", session_id, "ok"))
                    _wait_result_file(rt.state_dir, turn["run_id"])
                    return elapsed_ms
                except BaseException:
                    _stop_runs(rt, turn_rids)
                    raise
                finally: _wait_runs_settled(rt, *turn_rids)
        for warm_i in range(2): _one_cold_resume(warm_i)
        sample_count, limit_ms = 20, 250.0
        samples_ms = sorted(_one_cold_resume(i + 100) for i in range(sample_count))
        self.assertGreaterEqual(sse.requests, 1 + 2 + sample_count)
        p95_ms, median_ms = _percentile(samples_ms, 0.95), samples_ms[len(samples_ms) // 2]
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        metrics = {
            "probe": "cross_os_persistent_and_computer_use", "metric": "resume_ms",
            "value": round(p95_ms, 3), "p95_ms": round(p95_ms, 3), "median_ms": round(median_ms, 3),
            "limit": limit_ms, "unit": "ms", "samples": sample_count, "warmups": 2, "rounds": 1,
            "real_local_transport": True, "no_injected_starter": True, "real_host_desktop_probed": True,
            "transport_kind": transport_kind, "lock_backend": lock_backend,
            "sqlite_version": sqlite_ver, "sqlite_stubbed": sqlite_stubbed, "passed": p95_ms <= limit_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertLessEqual(p95_ms, limit_ms, f"resume_ms p95={p95_ms:.3f}ms exceeded {limit_ms}ms")

    def test_real_os_process_crash_restart_durability_and_linux_bound(self) -> None:
        if not (NATIVE_WIN32 or POSIX_HOST): self.skipTest("requires native Win32 or POSIX OS lock backend")
        tmp = _short_tempdir("gv19-o5-crash-")
        self.addCleanup(_rmtree_strict, tmp)
        state_dir, runtime_dir = Path(tmp) / "state", Path(tmp) / "runtime"
        sse = _FastLoopSseServer()
        self.addCleanup(sse.shutdown)
        sub_env = _clean_env(RECURSION_LOOP_ENDPOINT=sse.endpoint, RECURSION_LOOP_LOCAL_ENGINE="vllm", RECURSION_LOOP_MODEL="local-vllm")
        sub_env["PYTHONPATH"] = os.pathsep.join(p for p in (_CORE_ROOT, os.environ.get("PYTHONPATH", "")) if p)
        sub_env.pop("PYTHONDONTWRITEBYTECODE", None)
        sub_env["PYTHONPYCACHEPREFIX"] = str(Path(tmp) / "pycache")
        sqlite_ver, sqlite_stubbed = _sqlite_runtime_meta()
        proc_io = {}

        def _hard_crash(proc) -> None:
            out_t, err_t = proc_io[proc][3], proc_io[proc][4]
            try:
                if proc.poll() is None:
                    if os.name != "nt":
                        with contextlib.suppress(OSError): os.killpg(proc.pid, 9)
                    proc.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired): proc.wait(timeout=5.0)
            finally:
                for t in (out_t, err_t): t.join(timeout=0.3)
                if out_t.is_alive() or err_t.is_alive():
                    if os.name != "nt":
                        with contextlib.suppress(OSError): os.killpg(proc.pid, 9)
                    else:
                        with contextlib.suppress(OSError, subprocess.SubprocessError):
                            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2.0)
                    for t in (out_t, err_t): t.join(timeout=0.3)
                for stream, rdr in ((proc.stdin, None), (proc.stdout, out_t), (proc.stderr, err_t)):
                    if stream is not None and not stream.closed and (rdr is None or not rdr.is_alive()):
                        with contextlib.suppress(OSError): stream.close()

        def _spawn_local_serve():
            bootstrap = ("import sys; from recursion_core.events.tests import sqlite_wal_stub; "
                         "sqlite_wal_stub.setUpModule(); from recursion_core._entrypoints import main; "
                         "raise SystemExit(main(sys.argv[1:]))")
            launch = ["-c", bootstrap] if sqlite_stubbed else ["-m", "recursion_core._entrypoints"]
            proc = subprocess.Popen([sys.executable, "-X", "utf8", *launch, "local-serve", "--state-dir", str(state_dir),
                                     "--runtime-dir", str(runtime_dir)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, env=sub_env, text=True, start_new_session=(os.name != "nt"))
            stdout_q, stderr_chunks, err_lock = queue.Queue(), [], threading.Lock()
            def _drain_stdout() -> None:
                try:
                    for line in proc.stdout: stdout_q.put(line)
                except OSError: pass
                finally: stdout_q.put(None)
            def _drain_stderr() -> None:
                captured = 0
                try:
                    while chunk := proc.stderr.read(1024):
                        with err_lock:
                            if captured < 8192:
                                stderr_chunks.append(chunk[:8192 - captured])
                                captured += len(stderr_chunks[-1])
                except OSError: pass
            out_t, err_t = threading.Thread(target=_drain_stdout, daemon=True), threading.Thread(target=_drain_stderr, daemon=True)
            proc_io[proc] = (stdout_q, stderr_chunks, err_lock, out_t, err_t)
            self.addCleanup(_hard_crash, proc)
            out_t.start(); err_t.start()
            return proc

        def _stderr_snippet(proc) -> str:
            with proc_io[proc][2]: return "".join(proc_io[proc][1])

        def _read_ready(proc, timeout_s: float = 15.0) -> dict:
            try: line = proc_io[proc][0].get(timeout=timeout_s)
            except queue.Empty: _hard_crash(proc); self.fail(f"local-serve readiness timed out after {timeout_s}s: {_stderr_snippet(proc)}")
            if line is None or not line.strip(): _hard_crash(proc); self.fail(f"local-serve exited without readiness: {_stderr_snippet(proc)}")
            try: ready = json.loads(line)
            except ValueError as exc: _hard_crash(proc); self.fail(f"local-serve invalid readiness JSON ({exc}): {line!r}; stderr={_stderr_snippet(proc)}")
            try:
                self.assertIsInstance(ready, dict)
                self.assertEqual(ready.get("code"), "ok", ready)
                self.assertIsInstance(ready.get("endpoint_path"), str)
                self.assertIsInstance(ready.get("state_dir"), str)
            except self.failureException:
                _hard_crash(proc); raise
            return ready

        proc0 = _spawn_local_serve()
        ready0 = _read_ready(proc0)
        pid1 = proc0.pid
        pids, prev_pid = [pid1], [pid1]
        with CheckedLocalControlAPI(ready0["endpoint_path"]) as api0:
            started = api0.call("run.start", {"tenant": "t1", "engine": "recursion_loop", "prompt": "persist across hard kill", "client_key": "k-gv19-o5-seed"})
        self.assertEqual(started["code"], "started", started)
        session_id = started["run"]["run_id"]
        seed_disk = _wait_result_file(Path(ready0["state_dir"]), session_id)
        self.assertEqual((seed_disk["status"], seed_disk["code"], seed_disk["text"]), ("ok", None, "ok"), seed_disk)
        _hard_crash(proc0)

        def _one_crash_restart(idx: int) -> float:
            t0 = time.perf_counter()
            proc = _spawn_local_serve()
            ready = _read_ready(proc)
            with CheckedLocalControlAPI(ready["endpoint_path"]) as api:
                st = api.call("session.status", {"session_id": session_id})
                turn = api.call("session.turn", {"command_id": f"cmd-crash-{idx}", "session_id": session_id, "prompt": f"crash-turn-{idx}"})
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self.assertNotEqual(proc.pid, prev_pid[0])
            self.assertNotEqual(proc.pid, pid1)
            self.assertNotEqual(proc.pid, os.getpid())
            prev_pid[0] = proc.pid
            pids.append(proc.pid)
            self.assertEqual(st["code"], "ok", st)
            self.assertEqual(st["session"]["session_id"], session_id)
            self.assertEqual(turn["code"], "ok", turn)
            self.assertTrue(bool(turn.get("run_id")), turn)
            disk = _wait_result_file(Path(ready["state_dir"]), turn["run_id"])
            self.assertEqual((disk["status"], disk["code"], disk["text"]), ("ok", None, "ok"), disk)
            _hard_crash(proc)
            return elapsed_ms

        warmups, sample_count = 1, 6
        _one_crash_restart(0)
        samples_ms = sorted(_one_crash_restart(i + 1) for i in range(sample_count))
        limit_ms = 250.0
        p95_ms, median_ms = _percentile(samples_ms, 0.95), samples_ms[len(samples_ms) // 2]
        self.assertEqual(len(samples_ms), sample_count)
        self.assertGreaterEqual(len(set(pids)), 2)
        self.assertGreaterEqual(sse.requests, 1 + 1 + sample_count)
        enforce_bound = sys.platform.startswith("linux")
        bound_passed = p95_ms <= limit_ms
        metrics = {
            "probe": "cross_os_process_crash_restart", "metric": "process_restart_p95_ms",
            "value": round(p95_ms, 3), "p95_ms": round(p95_ms, 3), "median_ms": round(median_ms, 3),
            "limit": limit_ms, "unit": "ms", "samples": sample_count, "warmups": warmups,
            "cycles_ok": len(samples_ms), "distinct_pids": len(set(pids)), "platform": sys.platform,
            "durability_passed": True, "bound_passed": bound_passed,
            "enforced_bound": enforce_bound, "passed": bound_passed if enforce_bound else True,
            "sqlite_version": sqlite_ver, "sqlite_stubbed": sqlite_stubbed,
        }
        if not enforce_bound: metrics["windows_cold_spawn_h1_note"] = "cpython_stdlib_dll_floor_pinned_to_stage3_h1_rust_entrypoint"
        print(json.dumps(metrics, sort_keys=True), flush=True)
        if enforce_bound: self.assertLessEqual(p95_ms, limit_ms, f"process_restart_p95_ms={p95_ms:.3f}ms exceeded {limit_ms}ms")


if __name__ == "__main__":
    unittest.main()
