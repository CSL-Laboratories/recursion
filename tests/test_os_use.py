"""GV-7 executable probe: cross-OS persistence, approval-gated computer-use, and resume_ms bound."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import ntpath
import os
import plistlib
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_CORE_ROOT = str(Path(__file__).resolve().parents[1] / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.mcp import __main__ as mcp_entry
from recursion_core.control.mcp import hooks as mcp_hooks
from recursion_core.control.mcp._ext_computer_use import (
    COMPUTER_USE_CONNECTION,
    COMPUTER_USE_PLUGIN_ID,
    build_computer_use_effect,
)
from recursion_core.control.mcp.client import McpClient, McpServerError
from recursion_core.control.tests.fakes import FakeKillTree, make_api
from recursion_core.daemon.control_adapter import DaemonControl, DurableRunRegistry
from recursion_core.events import db as events_db
from recursion_core.events.db import EventStore, StoreError
from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401
from recursion_core.hostos import hooks as hostos_hooks
from recursion_core.hostos.computer_use import MAX_SCREENSHOT_BYTES, HeadlessDesktopBackend
from recursion_core.hostos.persistence import (
    DarwinPersistence,
    LinuxPersistence,
    PersistenceRefused,
    Win32Persistence,
    describe_host,
    persistence_for,
)
from recursion_core.plugin_security import (
    ApprovalGate,
    ConnectionBreaker,
    CoreHealth,
    create_breaker_store,
)
from recursion_core.sessions import hooks as session_hooks
from recursion_core.win32.fake import RecordingFake

NATIVE_WIN32 = sys.platform == "win32" and os.name == "nt" and os.path is ntpath
POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid")
HANG_GUARD_S = 15.0
_SECRET = "GV7-DESKTOP-PASSWORD-TOKEN-7741"
_TEST_SID = "S-1-5-21-101-202-303-1001"
_TEST_LOCAL = "D:\\StateRoot\\Local"


class _Win32EventStore(EventStore):
    """Production ``EventStore`` on disk with Windows ``msvcrt`` exclusive file lock."""

    def __init__(self, path, *, clock=None) -> None:
        import msvcrt

        events_db._refuse_sqlite_wal_bug()
        self._setup(os.fspath(path), clock)
        lock_path = self._path + ".lock"
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                raise StoreError("store_in_use") from None
            self._lock_fd = fd
            if not os.path.exists(self._path):
                db_fd = os.open(self._path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(db_fd)
            self._reader_path = os.path.realpath(self._path)
            self._open()
        except BaseException:
            self._release_file_lock()
            raise

    def _release_file_lock(self) -> None:
        if self._lock_fd is not None:
            import msvcrt

            fd = self._lock_fd
            self._lock_fd = None
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            try:
                os.close(fd)
            except OSError:
                pass


def _open_real_event_store(db_path: Path) -> EventStore:
    if events_db.fcntl is not None:
        return EventStore(str(db_path))
    return _Win32EventStore(str(db_path))


class _EventStoreControlBridge:
    """``DurableRunRegistry`` backing adapter over the real production ``EventStore``."""

    _CONTROL_DDL = "CREATE TABLE control_runs (run_id TEXT PRIMARY KEY, record TEXT NOT NULL)"

    def __init__(self, store: EventStore) -> None:
        self.store = store
        self.store.register_tables("control", 1, self._CONTROL_DDL)

    def control_put(self, run_id: str, document: str) -> None:
        with self.store.transaction() as tx:
            tx.execute(
                "INSERT OR REPLACE INTO control_runs (run_id, record) VALUES (?, ?)",
                (run_id, document),
            )

    def control_all(self) -> list[tuple[str, str]]:
        return [
            (str(row[0]), str(row[1]))
            for row in self.store.read("SELECT run_id, record FROM control_runs ORDER BY run_id")
        ]


def _percentile(sorted_samples: list[float], q: float) -> float:
    idx = max(0, min(len(sorted_samples) - 1, math.ceil(q * len(sorted_samples)) - 1))
    return sorted_samples[idx]


class _StubDaemonRegistry:
    def __init__(self) -> None:
        self._rows: dict[str, object] = {}

    def get(self, run_id: str) -> object:
        return self._rows[run_id]


class _StubDaemon:
    def __init__(self) -> None:
        self.registry, self.closed = _StubDaemonRegistry(), False


class _StubStarter:
    def __init__(self) -> None:
        self.results, self.failures, self.calls = {}, {}, []

    def __call__(self, params: dict) -> dict:
        self.calls.append(dict(params))
        return {"cgroup": f"/sys/fs/cgroup/gv7/{params['run_id']}"}

    def active(self, _run_id: str) -> bool:
        return False


def _boot_durable_daemon(state_dir: Path, db_path: Path):
    composed = control_hooks.compose()
    hostos_svc = hostos_hooks.find_service(composed)
    pre_ctx = control_hooks.ServiceContext(
        daemon=None, registry=None, control_registry=None, control=None,
        store=None, state_dir=state_dir, clock=time.monotonic, closing=composed.closing,
    )
    if hostos_svc is not None:
        hostos_svc.acquire_for_composition(pre_ctx)
    store: EventStore | None = None
    try:
        store = _open_real_event_store(db_path)
        bridge = _EventStoreControlBridge(store)
        registry = DurableRunRegistry(bridge)
        starter = _StubStarter()
        api = ControlAPI(registry, FakeKillTree(), starter, clock=time.time)
        daemon = _StubDaemon()
        control = DaemonControl(api, registry, daemon, starter, state_dir, hooks=composed)
        ctx = control_hooks.ServiceContext(
            daemon=daemon, registry=daemon.registry, control_registry=registry, control=control,
            store=store, state_dir=state_dir, clock=time.monotonic, closing=composed.closing,
        )
        composed.start_services(ctx)
        return store, composed, control, ctx
    except BaseException:
        if store is not None:
            store.close()
        if hostos_svc is not None:
            hostos_svc.release_for_composition()
        raise


def _stop_durable_daemon(store: EventStore, composed, ctx) -> None:
    hostos_svc = hostos_hooks.find_service(composed)
    try:
        composed.begin_close()
        composed.finish_close(ctx)
    finally:
        try:
            store.close()
        finally:
            if hostos_svc is not None:
                hostos_svc.release_for_composition()


def _select_resume_host(tmp_root: str):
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


class CrossOsPersistenceAndComputerUseProbe(unittest.TestCase):
    def test_cross_os_persistence_descriptors_plans_and_hermetic_locking(self) -> None:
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

        l_plan = linux.plan_service("install", state_home="/var/lib/gv7-state")
        self.assertEqual(l_plan.artifact_kind, "systemd_unit")
        self.assertIn("KillMode=control-group", l_plan.artifact_text)
        self.assertEqual(l_plan.commands[0][:2], ("systemctl", "--user"))

        d_plan = darwin.plan_service(
            "upgrade", uid=502, label="com.csl.recursiond",
            state_home="/opt/gv7/state", log_dir="/opt/gv7/logs",
        )
        self.assertEqual(d_plan.artifact_kind, "launchd_plist")
        plist = plistlib.loads(d_plan.artifact_text.encode("utf-8"))
        self.assertEqual((plist["Label"], plist["AbandonProcessGroup"]), ("com.csl.recursiond", True))
        self.assertEqual(d_plan.commands[0][:2], ("launchctl", "bootout"))

        fake = RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL)
        w_plan = win32.plan_service("install", api=fake)
        self.assertEqual(w_plan.artifact_kind, "win32_state_dacl")
        self.assertEqual(w_plan.artifact_text, f"O:{_TEST_SID}G:{_TEST_SID}D:P(A;;FA;;;{_TEST_SID})")
        checked = win32.verify_state_root(create=True, api=fake)
        self.assertTrue(checked.verified)

        peer = RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL, tree=fake.tree)
        lock1 = win32.acquire_instance_lock(api=fake)
        self.addCleanup(lock1.release)
        with self.assertRaises(PersistenceRefused) as dup:
            win32.acquire_instance_lock(api=peer)
        self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
        lock1.release()
        lock2 = win32.acquire_instance_lock(api=peer)
        self.addCleanup(lock2.release)
        self.assertTrue(lock2.held)
        lock2.release()
        self.assertEqual([], fake.open_handles())
        self.assertEqual([], peer.open_handles())

    def test_mcp_host_persistence_read_only_and_computer_use_approval_gated(self) -> None:
        tmp_dir = tempfile.mkdtemp(prefix="gv7-osuse-mcp-")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        api, registry, _kill, _st = make_api(FakeKillTree())
        daemon, starter = _StubDaemon(), _StubStarter()
        composed = control_hooks.compose()
        control = DaemonControl(api, registry, daemon, starter, Path(tmp_dir), hooks=composed)
        ctx = control_hooks.ServiceContext(
            daemon=daemon, registry=daemon.registry, control_registry=registry, control=control,
            store=None, state_dir=Path(tmp_dir), clock=time.monotonic, closing=composed.closing,
        )
        composed.start_services(ctx)
        self.addCleanup(lambda: (composed.begin_close(), composed.finish_close(ctx)))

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
        breaker.bind_run("run-gv7-cu", COMPUTER_USE_CONNECTION, COMPUTER_USE_PLUGIN_ID, "host", "desktop-1")

        desktop = HeadlessDesktopBackend(width=1280, height=720, secret_value=_SECRET)
        provider = mcp_hooks.provider_of(composed)
        provider.runtime.computer_use.configure(
            backend=desktop, allow_observe=True, health=health, gate=gate,
            breaker=breaker, max_steps=20, max_actions_per_minute=20,
        )

        a_r, a_w = os.pipe()
        b_r, b_w = os.pipe()
        s_in, s_out = os.fdopen(a_r, "rb"), os.fdopen(b_w, "wb")
        c_in, c_out = os.fdopen(b_r, "rb"), os.fdopen(a_w, "wb")
        done = threading.Event()
        srv_t = threading.Thread(
            target=lambda: (
                mcp_entry.main([], environ={}, stdin=s_in, stdout=s_out, stderr=io.StringIO(), check=lambda _e: control),
                done.set(),
            ),
            name="gv7-osuse-mcp", daemon=True,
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
        tools = {t["name"]: t for t in client.list_tools(deadline_s=5.0)}
        self.assertIn("recursion_ext_host_persistence", tools)
        self.assertIn("recursion_ext_computer_use", tools)
        hp_ann = tools["recursion_ext_host_persistence"]["annotations"]
        self.assertTrue(hp_ann["readOnlyHint"])
        self.assertFalse(hp_ann["destructiveHint"])

        # Host persistence MCP tool: strictly read-only across all three platforms.
        for plat, sup in (("linux", "systemd_user"), ("darwin", "launchd_agent"), ("win32", "win32_user_lock")):
            ans = client.call_tool("recursion_ext_host_persistence", {"action": "describe", "platform": plat})
            self.assertFalse(ans["isError"], ans)
            self.assertEqual(ans["structuredContent"]["host"]["supervisor"], sup)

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
            self.assertEqual((mut["structuredContent"]["code"], mut["structuredContent"]["reason"]),
                             ("request_invalid", "unknown_action"))
        with self.assertRaises(McpServerError):
            client.call_tool("recursion_ext_host_persistence", {"action": "describe", "path": "/tmp/x", "create": "yes"})

        # Computer-use MCP tool: observation redacts secrets + stays within PNG byte caps.
        shot = client.call_tool("recursion_ext_computer_use", {"action": "screenshot", "arguments": {}})
        self.assertFalse(shot["isError"], shot)
        png = base64.b64decode(shot["structuredContent"]["result"]["data_base64"].encode("ascii"), validate=True)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(hashlib.sha256(png).hexdigest(), shot["structuredContent"]["result"]["sha256"])
        self.assertLessEqual(len(png), MAX_SCREENSHOT_BYTES)

        tree = client.call_tool("recursion_ext_computer_use", {"action": "accessibility_tree", "arguments": {"max_depth": 6}})
        self.assertFalse(tree["isError"], tree)
        self.assertNotIn(_SECRET, json.dumps(tree))
        pwd = next(node for node in tree["structuredContent"]["result"]["children"] if node["id"] == "api_password")
        self.assertEqual((pwd["value"], pwd["redacted"]), ("[REDACTED]", True))

        # Mutating actions fail closed without approval, with pending/tampered/vetoed/replayed approval, or bad bounds.
        unapproved = client.call_tool("recursion_ext_computer_use", {"action": "click", "arguments": {"x": 150, "y": 180}})
        self.assertTrue(unapproved["isError"])
        self.assertEqual(unapproved["structuredContent"]["reason"], "approval_required")

        norm_click = provider.runtime.computer_use._driver.normalize("click", {"x": 150, "y": 180})
        eff = build_computer_use_effect(action="click", arguments=norm_click, run_id="run-gv7-cu")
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
        v_eff = build_computer_use_effect(action="move", arguments=v_norm, run_id="run-gv7-cu", extra_payload={"n": "veto"})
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

    def test_simulated_windows_on_posix_selects_hermetic_recording_fake(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv7-osuse-simwin-")
        self.addCleanup(shutil.rmtree, tmp, True)
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(sys.modules[__name__], "NATIVE_WIN32", False),
            mock.patch.object(sys.modules[__name__], "POSIX_HOST", True),
        ):
            mode, state_dir, acquire_lock = _select_resume_host(tmp)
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

    def test_hyperopt_cross_os_session_resume_ms_bound(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv7-osuse-resume-")
        self.addCleanup(shutil.rmtree, tmp, True)
        _mode, state_dir, acquire_lock = _select_resume_host(tmp)

        db_path = state_dir / "events.sqlite3"
        lock0 = acquire_lock()
        try:
            store0, composed0, control0, ctx0 = _boot_durable_daemon(state_dir, db_path)
            try:
                self.assertIsInstance(store0, EventStore)
                seed_epoch = store0.epoch
                self.assertGreaterEqual(seed_epoch, 1)
                started = control0.call(
                    "run.start",
                    {"tenant": "t1", "engine": "codex", "prompt": "persist across restart", "client_key": "k-gv7-seed"},
                )
                self.assertEqual(started["code"], "started", started)
                session_id = started["run"]["run_id"]
                with self.assertRaises(PersistenceRefused) as contention:
                    acquire_lock()
                self.assertEqual(contention.exception.reason, "already_running")
            finally:
                _stop_durable_daemon(store0, composed0, ctx0)
        finally:
            lock0.release()

        prev_epoch = [seed_epoch]

        def _one_cold_resume(idx: int) -> float:
            t0 = time.perf_counter()
            lock = acquire_lock()
            try:
                store, composed, _control, ctx = _boot_durable_daemon(state_dir, db_path)
                try:
                    svc = session_hooks.service_of(composed)
                    status = svc.dispatch("session.status", {"session_id": session_id})
                    turn = svc.dispatch("session.turn", {"session_id": session_id, "prompt": f"resume-{idx}"})
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    self.assertGreater(store.epoch, prev_epoch[0])
                    prev_epoch[0] = store.epoch
                    self.assertEqual((status["code"], status["session"]["session_id"]), ("ok", session_id))
                    self.assertEqual(turn["code"], "ok")
                    return elapsed_ms
                finally:
                    _stop_durable_daemon(store, composed, ctx)
            finally:
                lock.release()

        for warm_i in range(2):
            _one_cold_resume(warm_i)

        sample_count = 20
        rounds = 1
        samples_ms = sorted(_one_cold_resume(i) for i in range(sample_count))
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
            "passed": p95_ms <= limit_ms,
        }
        print(json.dumps(metrics, sort_keys=True), flush=True)
        self.assertLessEqual(p95_ms, limit_ms, f"resume_ms p95={p95_ms:.3f}ms exceeded {limit_ms}ms")

    def test_composed_daemon_lifecycle_acquires_and_releases_persistence_lock_automatically(self) -> None:
        if not (NATIVE_WIN32 or POSIX_HOST):
            self.skipTest("requires native Win32 or POSIX OS lock backend")
        tmp = tempfile.mkdtemp(prefix="gv8c-osuse-autolock-")
        self.addCleanup(shutil.rmtree, tmp, True)
        if os.name != "nt":
            os.chmod(tmp, 0o700)
        state_dir = Path(tmp)
        db_path = state_dir / "control_runs.sqlite3"

        store1, composed1, control1, ctx1 = _boot_durable_daemon(state_dir, db_path)
        closed1 = False
        try:
            snap = control1.host_persistence_status()
            self.assertTrue(snap["lock_held"], snap)
            self.assertTrue(snap["state_root_verified"], snap)
            self.assertEqual("service", snap["lock_owner"], snap)

            mcp_stat = control1.call("ext.host.persistence", {"action": "status"})
            self.assertEqual("ok", mcp_stat["code"], mcp_stat)
            self.assertTrue(mcp_stat["host"]["lock_held"], mcp_stat)
            self.assertTrue(mcp_stat["host"]["state_root_verified"], mcp_stat)
            for redacted in ("state_root_owner", "state_dir", "lock_path"):
                self.assertNotIn(redacted, mcp_stat["host"])

            with self.assertRaises(PersistenceRefused) as dup_boot:
                _boot_durable_daemon(state_dir, db_path)
            self.assertEqual(("scope_refused", "already_running"), (dup_boot.exception.code, dup_boot.exception.reason))

            with self.assertRaises(PersistenceRefused) as direct_dup:
                persistence_for(sys.platform).acquire_instance_lock(str(state_dir))
            self.assertEqual(
                ("scope_refused", "already_running"),
                (direct_dup.exception.code, direct_dup.exception.reason),
            )

            _stop_durable_daemon(store1, composed1, ctx1)
            closed1 = True
            self.assertFalse(control1.host_persistence_status()["lock_held"])
        finally:
            if not closed1:
                _stop_durable_daemon(store1, composed1, ctx1)

        store2, composed2, control2, ctx2 = _boot_durable_daemon(state_dir, db_path)
        try:
            snap2 = control2.host_persistence_status()
            self.assertTrue(snap2["lock_held"])
            self.assertTrue(snap2["state_root_verified"])
        finally:
            _stop_durable_daemon(store2, composed2, ctx2)


if __name__ == "__main__":
    unittest.main()
