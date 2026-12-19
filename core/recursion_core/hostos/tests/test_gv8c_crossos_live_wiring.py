"""Stage-2 GV-8c live wiring tests: cross-OS host persistence service lifecycle.

Verifies:
* Live ``control_hooks.compose()`` + ``start_services(ctx)`` invokes ``persistence_for(sys.platform)``
  to verify ``state_dir`` and hold the real OS single-instance lock, blocks duplicate concurrent
  starts (same process and cross-process), exposes live read-only lock status via ``DaemonControl``
  and redacted Control MCP ``ext.host.persistence`` ``status`` (keeping ``describe`` static),
  and releases the lock cleanly in ``finish_close(ctx)``.
* Strict lock-vs-store teardown ordering: both ``finish_close(ctx)`` (for ``events.sqlite3``) and
  ``daemon._compose_lifecycle.teardown_composition`` (for ``events.sqlite3``, ``plugins``, and
  ``breaker.sqlite3``) keep the hostos instance lock and socket lock held until every store closes.
* ``state_dir == runtime_dir`` is refused explicitly (``state_dir_equals_runtime_dir``), a second
  ``Hooks.service(..., first=True)`` is refused, and ``status_of`` never deadlocks against ``start``/``stop``.
* Supervisor-held outer ``InstanceLock`` handoff revokes readiness and triggers ``hooks.begin_close()``
  if the outer lock is released early while the service is active.
* Off native Windows without an injected ``api_factory``, ``HostPersistenceService`` never fabricates
  a fake lock (reports ``ready=False``, ``lock_held=False``, ``unavailable_reason="platform_unsupported"``).
"""

from __future__ import annotations

import gc
import json
import ntpath
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import weakref
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

import recursion_core
from recursion_core.control import hooks as control_hooks
from recursion_core.control.mcp._ext_computer_use import dispatch_host_persistence
from recursion_core.control.mcp._ext_dispatch import ExtensionRuntime
from recursion_core.control.tests.fakes import FakeKillTree, make_api
from recursion_core.daemon._compose_lifecycle import (
    start_composition_locks,
    teardown_composition,
)
from recursion_core.daemon.control_adapter import DaemonControl
from recursion_core.hostos import hooks as hostos_hooks
from recursion_core.hostos.persistence import (
    PersistenceRefused,
    canonical_lock_key,
    is_native_win32,
    normalize_platform,
    persistence_for,
)
from recursion_core.win32.fake import RecordingFake

CORE_ROOT = str(Path(recursion_core.__file__).resolve().parent.parent)
NATIVE_WIN32 = is_native_win32() and os.path is ntpath
POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid")
_TEST_SID = "S-1-5-21-101-202-303-1001"

_EXPECTED_BY_PLATFORM: dict[str, tuple[str, str, str]] = {
    "linux": ("systemd_user", "posix_flock", "posix_0700"),
    "darwin": ("launchd_agent", "posix_flock", "posix_0700"),
    "win32": ("win32_user_lock", "win32_lockfile_ex", "win32_protected_dacl"),
}


class _StubDaemonRegistry:
    def get(self, run_id: str) -> object:
        raise KeyError(run_id)


class _StubDaemon:
    def __init__(self) -> None:
        self.registry = _StubDaemonRegistry()
        self.closed = False


class _StubStarter:
    def __init__(self) -> None:
        self.results: dict[str, dict] = {}
        self.failures: dict[str, dict] = {}
        self.calls: list[dict] = []

    def active(self, _run_id: str) -> bool:
        return False


def _boot_composed(state_dir: Path | None):
    api, registry, _kill, _st = make_api(FakeKillTree())
    daemon, starter = _StubDaemon(), _StubStarter()
    composed = control_hooks.compose()
    control = DaemonControl(
        api,
        registry,
        daemon,
        starter,
        state_dir if state_dir is not None else Path("."),
        hooks=composed,
    )
    ctx = control_hooks.ServiceContext(
        daemon=daemon,
        registry=daemon.registry,
        control_registry=registry,
        control=control,
        store=None,
        state_dir=state_dir,
        clock=time.monotonic,
        closing=composed.closing,
    )
    composed.start_services(ctx)
    return composed, control, ctx


def _close_composed(composed, ctx) -> None:
    composed.begin_close()
    composed.finish_close(ctx)


class LivePersistenceLifecycleTests(unittest.TestCase):
    def test_compose_start_services_acquires_real_lock_blocks_duplicate_and_releases_on_finish_close(self) -> None:
        if not (NATIVE_WIN32 or POSIX_HOST):
            self.skipTest("requires native Win32 or POSIX OS lock backend")
        tmp = tempfile.mkdtemp(prefix="gv8c-live-lock-")
        self.addCleanup(shutil.rmtree, tmp, True)
        if os.name != "nt":
            os.chmod(tmp, 0o700)
        state_dir = Path(tmp)
        want_triple = _EXPECTED_BY_PLATFORM[normalize_platform(sys.platform)]

        composed1, control1, ctx1 = _boot_composed(state_dir)
        closed1 = False
        try:
            self.assertTrue(composed1.service_ready(hostos_hooks.SERVICE_NAME))
            svc1 = hostos_hooks.service_of(composed1)
            for label, snap in (
                ("service.status", svc1.status()),
                ("hostos_hooks.status_of(composed)", hostos_hooks.status_of(composed1)),
                ("control.host_persistence_status", control1.host_persistence_status()),
            ):
                with self.subTest(source=label):
                    self.assertTrue(snap["lock_held"], snap)
                    self.assertTrue(snap["state_root_verified"], snap)
                    self.assertEqual("service", snap["lock_owner"], snap)
                    self.assertFalse(snap["lock_lost"], snap)
                    self.assertEqual(want_triple, (snap["supervisor"], snap["lock_backend"], snap["acl_backend"]))
                    self.assertTrue(snap["lock_path"])
                    self.assertTrue(snap["state_dir"])

            for label, mcp_snap in (
                ("ext.host.persistence.status", control1.call("ext.host.persistence", {"action": "status"})["host"]),
                ("ext.tools.list", control1.call("ext.tools.list", {})["host_persistence"]),
                ("ext.computer_use.status", control1.call("ext.computer_use", {"action": "status"})["host_persistence"]),
            ):
                with self.subTest(mcp_source=label):
                    self.assertTrue(mcp_snap["lock_held"], mcp_snap)
                    self.assertTrue(mcp_snap["state_root_verified"], mcp_snap)
                    self.assertEqual("service", mcp_snap["lock_owner"], mcp_snap)
                    self.assertEqual(want_triple, (mcp_snap["supervisor"], mcp_snap["lock_backend"], mcp_snap["acl_backend"]))
                    for redacted in ("state_root_owner", "state_dir", "lock_path"):
                        self.assertNotIn(redacted, mcp_snap)

            desc = control1.call("ext.host.persistence", {"action": "describe"})["host"]
            self.assertEqual(want_triple, (desc["supervisor"], desc["lock_backend"], desc["acl_backend"]))
            self.assertNotIn("lock_held", desc)

            with self.assertRaises(PersistenceRefused) as dup_boot:
                _boot_composed(state_dir)
            self.assertEqual(("scope_refused", "already_running"), (dup_boot.exception.code, dup_boot.exception.reason))

            host = persistence_for(sys.platform)
            with self.assertRaises(PersistenceRefused) as direct_dup:
                host.acquire_instance_lock(str(state_dir))
            self.assertEqual(("scope_refused", "already_running"), (direct_dup.exception.code, direct_dup.exception.reason))

            _close_composed(composed1, ctx1)
            closed1 = True
            self.assertFalse(svc1.ready)
            after_close = svc1.status()
            self.assertFalse(after_close["lock_held"])
            self.assertFalse(after_close["state_root_verified"])
        finally:
            if not closed1:
                _close_composed(composed1, ctx1)

        composed2, control2, ctx2 = _boot_composed(state_dir)
        try:
            snap2 = control2.host_persistence_status()
            self.assertTrue(snap2["lock_held"])
            self.assertTrue(snap2["state_root_verified"])
        finally:
            _close_composed(composed2, ctx2)

        direct = persistence_for(sys.platform).acquire_instance_lock(str(state_dir))
        try:
            self.assertTrue(direct.held)
        finally:
            direct.release()

    @unittest.skipUnless(NATIVE_WIN32 or POSIX_HOST, "requires real OS lock backend")
    def test_cross_process_lock_contention_blocks_second_daemon_process(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv8c-xproc-lock-")
        self.addCleanup(shutil.rmtree, tmp, True)
        if os.name != "nt":
            os.chmod(tmp, 0o700)
        state_dir = Path(tmp)

        child_script = (
            "import json, sys, time\n"
            "from pathlib import Path\n"
            "from recursion_core.control import hooks as ch\n"
            "from recursion_core.hostos import hooks as hh\n"
            "from recursion_core.hostos.persistence import PersistenceRefused\n"
            "composed = ch.compose()\n"
            "ctx = ch.ServiceContext(state_dir=Path(sys.argv[1]), clock=time.monotonic, closing=composed.closing)\n"
            "try:\n"
            "    composed.start_services(ctx)\n"
            "except PersistenceRefused as exc:\n"
            "    print(json.dumps({'ok': False, 'code': exc.code, 'reason': exc.reason}))\n"
            "    raise SystemExit(0)\n"
            "snap = hh.status_of(composed)\n"
            "composed.begin_close()\n"
            "composed.finish_close(ctx)\n"
            "print(json.dumps({'ok': True, 'lock_held': snap['lock_held'], 'verified': snap['state_root_verified']}))\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(p for p in (CORE_ROOT, env.get("PYTHONPATH", "")) if p)

        composed, _control, ctx = _boot_composed(state_dir)
        try:
            blocked = subprocess.run(
                [sys.executable, "-X", "utf8", "-B", "-c", child_script, str(state_dir)],
                capture_output=True, text=True, env=env, timeout=30, check=False,
            )
            self.assertEqual(0, blocked.returncode, blocked.stderr)
            payload = json.loads(blocked.stdout.strip())
            self.assertEqual({"ok": False, "code": "scope_refused", "reason": "already_running"}, payload)
        finally:
            _close_composed(composed, ctx)

        after = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-c", child_script, str(state_dir)],
            capture_output=True, text=True, env=env, timeout=30, check=False,
        )
        self.assertEqual(0, after.returncode, after.stderr)
        payload2 = json.loads(after.stdout.strip())
        self.assertEqual({"ok": True, "lock_held": True, "verified": True}, payload2)

    @unittest.skipUnless(NATIVE_WIN32 or POSIX_HOST, "requires real OS lock backend")
    def test_outer_supervisor_lock_early_release_revokes_readiness_and_closes_admission(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv8c-outer-loss-")
        self.addCleanup(shutil.rmtree, tmp, True)
        if os.name != "nt":
            os.chmod(tmp, 0o700)
        state_dir = Path(tmp)
        host = persistence_for(sys.platform)
        host.verify_state_root(str(state_dir), create=True)

        outer = host.acquire_instance_lock(str(state_dir))
        self.addCleanup(outer.release)
        composed, control, ctx = _boot_composed(state_dir)
        self.addCleanup(_close_composed, composed, ctx)

        svc = hostos_hooks.service_of(composed)
        snap = control.host_persistence_status()
        self.assertTrue(svc.ready)
        self.assertTrue(snap["lock_held"])
        self.assertEqual("process", snap["lock_owner"])
        self.assertFalse(snap["lock_lost"])

        with self.assertRaises(PersistenceRefused) as dup:
            _boot_composed(state_dir)
        self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))

        outer.release()
        self.assertFalse(svc.ready)
        after = control.host_persistence_status()
        self.assertFalse(after["lock_held"])
        self.assertTrue(after["lock_lost"])
        self.assertTrue(composed.closing.is_set())
        self.assertTrue(composed.gate.closed)

        # Even after the outer lock is released early, duplicate concurrent starts (in-process AND
        # direct OS lock) MUST remain blocked until finish_close() finishes draining open stores.
        with self.assertRaises(PersistenceRefused) as dup_after:
            _boot_composed(state_dir)
        self.assertEqual(("scope_refused", "already_running"), (dup_after.exception.code, dup_after.exception.reason))
        with self.assertRaises(PersistenceRefused) as direct_after:
            host.acquire_instance_lock(str(state_dir))
        self.assertEqual(("scope_refused", "already_running"), (direct_after.exception.code, direct_after.exception.reason))

        # Closing composed releases the emergency drain lock so a fresh boot succeeds cleanly.
        _close_composed(composed, ctx)
        composed2, control2, ctx2 = _boot_composed(state_dir)
        try:
            self.assertTrue(control2.host_persistence_status()["lock_held"])
        finally:
            _close_composed(composed2, ctx2)

    def test_locks_stay_held_until_event_plugin_and_breaker_stores_close_and_runtime_collision_refused(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv8c-teardown-order-")
        self.addCleanup(shutil.rmtree, tmp, True)
        state_dir = Path(tmp) / "state"
        rt_dir = Path(tmp) / "runtime"
        state_dir.mkdir()
        rt_dir.mkdir()
        shared_tree: dict = {}
        api_factory = lambda _p: RecordingFake(user_sid=_TEST_SID, local_appdata="D:\\CloseOrder\\Local", tree=shared_tree)

        # 1. Direct hooks.finish_close keeps first=True hostos lock held while event store.close() runs.
        events_log: list[tuple[str, bool]] = []

        class _WatchedEventStore:
            def __init__(self, svc) -> None:
                self._svc = svc

            def close(self) -> None:
                events_log.append(("event_store.close", self._svc.status()["lock_held"]))

        class _OrdinaryService:
            name = "ordinary.svc"
            ready = False

            def __init__(self, svc) -> None:
                self._svc = svc

            def start(self, _ctx) -> None:
                self.ready = True

            def stop(self, _ctx) -> None:
                events_log.append(("ordinary.stop", self._svc.status()["lock_held"]))
                self.ready = False

        h_direct = control_hooks.Hooks()
        svc_direct = hostos_hooks.install(h_direct, platform="win32", api_factory=api_factory)
        h_direct.service(_OrdinaryService(svc_direct))
        h_direct.set("event_store", lambda _dir: _WatchedEventStore(svc_direct))
        h_direct.freeze()
        ctx_direct = control_hooks.ServiceContext(state_dir=state_dir, clock=time.monotonic, closing=h_direct.closing)
        ctx_direct.store = h_direct.open_store(state_dir)
        h_direct.start_services(ctx_direct)
        h_direct.begin_close()
        h_direct.finish_close(ctx_direct)
        self.assertEqual([("ordinary.stop", True), ("event_store.close", True)], events_log)
        self.assertFalse(svc_direct.status()["lock_held"])

        # 2. Composition lifecycle keeps BOTH socket lock and hostos lock held across event/plugin/breaker closes.
        comp_log: list[tuple[str, bool, bool]] = []

        class _FakeLockServer:
            SUPPORTS_DEFERRED_LOCK_RELEASE = True

            def __init__(self) -> None:
                self.lock_held = False
                self.transport_closed = False

            def acquire_lock(self) -> None:
                self.lock_held = True

            def close(self, *, release_lock: bool = True) -> None:
                self.transport_closed = True
                if release_lock:
                    self.lock_held = False

            def release_lock(self) -> None:
                self.lock_held = False

        class _Closer:
            def __init__(self, label: str, svc, srv: _FakeLockServer) -> None:
                self._label, self._svc, self._srv = label, svc, srv

            def close(self) -> None:
                comp_log.append((self._label, self._svc.status()["lock_held"], self._srv.lock_held))

        srv = _FakeLockServer()
        h_comp = control_hooks.Hooks()
        svc_comp = hostos_hooks.install(h_comp, platform="win32", api_factory=api_factory)
        h_comp.set("event_store", lambda _dir: _Closer("event_store", svc_comp, srv))
        h_comp.freeze()
        ctx_comp = control_hooks.ServiceContext(state_dir=state_dir, clock=time.monotonic, closing=h_comp.closing)

        # state_dir colliding with runtime_dir OR UserLock's parent (<XDG_RUNTIME_DIR>/recursion -> <XDG_RUNTIME_DIR>) is refused.
        sock_dir = rt_dir / "recursion"
        sock_dir.mkdir()
        for bad_state in (sock_dir, rt_dir):
            with self.assertRaises(PersistenceRefused) as same_err:
                start_composition_locks(server=srv, hooks=h_comp, context=ctx_comp, runtime_dir=sock_dir, state_dir=bad_state)
            self.assertEqual(("request_invalid", "state_dir_equals_runtime_dir"), (same_err.exception.code, same_err.exception.reason))
            srv.release_lock()

        acquired_svc = start_composition_locks(server=srv, hooks=h_comp, context=ctx_comp, runtime_dir=sock_dir, state_dir=state_dir)
        self.assertIs(svc_comp, acquired_svc)
        self.assertTrue(srv.lock_held)
        self.assertTrue(svc_comp.status()["lock_held"])
        ctx_comp.store = h_comp.open_store(state_dir)
        h_comp.start_services(ctx_comp)

        teardown_composition(
            hooks=h_comp,
            context=ctx_comp,
            server=srv,
            door=_Closer("door", svc_comp, srv),
            plugins=_Closer("plugins", svc_comp, srv),
            breaker=_Closer("breaker", svc_comp, srv),
            hostos_svc=acquired_svc,
        )
        self.assertEqual(
            [
                ("event_store", True, True),
                ("door", True, True),
                ("plugins", True, True),
                ("breaker", True, True),
            ],
            comp_log,
        )
        self.assertTrue(srv.transport_closed)
        self.assertFalse(srv.lock_held)
        self.assertFalse(svc_comp.status()["lock_held"])

        # 3. Second Hooks.service(..., first=True) is refused cleanly.
        h_dup_first = control_hooks.Hooks()
        hostos_hooks.install(h_dup_first)
        with self.assertRaises(control_hooks.HookError):
            h_dup_first.service(_OrdinaryService(svc_direct), first=True)

        # 4. Failed later service start rollback keeps hostos lock held while open event store closes in finish_close,
        # refuses silent start_services retry, and stop_services stops ALL services and resets retry state.
        rb_log: list[tuple[str, bool]] = []

        class _FailingService:
            name = "failing.svc"
            ready = False

            def start(self, _ctx) -> None:
                raise RuntimeError("boom during start")

            def stop(self, _ctx) -> None:
                self.ready = False

        class _WatchedRbStore:
            def __init__(self, svc) -> None:
                self._svc = svc

            def close(self) -> None:
                rb_log.append(("rb_store.close", self._svc.status()["lock_held"]))

        h_rb = control_hooks.Hooks()
        svc_rb = hostos_hooks.install(h_rb, platform="win32", api_factory=api_factory)
        h_rb.service(_FailingService())
        h_rb.set("event_store", lambda _dir: _WatchedRbStore(svc_rb))
        h_rb.freeze()
        ctx_rb = control_hooks.ServiceContext(state_dir=state_dir, clock=time.monotonic, closing=h_rb.closing)
        ctx_rb.store = h_rb.open_store(state_dir)
        with self.assertRaises(RuntimeError):
            h_rb.start_services(ctx_rb)
        self.assertTrue(svc_rb.status()["lock_held"], "hostos lock must stay held while event store is still open")
        with self.assertRaises(control_hooks.HookError):
            h_rb.start_services(ctx_rb)
        h_rb.begin_close()
        h_rb.finish_close(ctx_rb)
        self.assertEqual([("rb_store.close", True)], rb_log)
        self.assertFalse(svc_rb.status()["lock_held"])

        # 5. compose -> start_services -> stop_services (no finish_close, even with store set) releases lock and restarts.
        h_cyc = control_hooks.Hooks()
        svc_cyc = hostos_hooks.install(h_cyc, platform="win32", api_factory=api_factory)
        h_cyc.service(_OrdinaryService(svc_cyc))
        h_cyc.store = _WatchedRbStore(svc_cyc)
        h_cyc.freeze()
        ctx_cyc = control_hooks.ServiceContext(state_dir=state_dir, store=h_cyc.store, clock=time.monotonic, closing=h_cyc.closing)
        h_cyc.start_services(ctx_cyc)
        self.assertTrue(svc_cyc.status()["lock_held"])
        h_cyc.stop_services(ctx_cyc)
        self.assertFalse(svc_cyc.status()["lock_held"], "stop_services must release lock when no finish_close follows")
        self.assertEqual([], h_cyc._started)
        h_cyc.start_services(ctx_cyc)
        self.assertTrue(svc_cyc.status()["lock_held"], "start_services after stop_services must fully restart")
        self.assertTrue(h_cyc.service_ready("ordinary.svc"))
        h_cyc.stop_services(ctx_cyc)
        self.assertFalse(svc_cyc.status()["lock_held"])

        # 6. Conflicting install() raises HookError, bare() hooks still lock in start_composition_locks, and Hooks GCs cleanly.
        h_conf = control_hooks.Hooks()
        hostos_hooks.install(h_conf, platform="linux")
        with self.assertRaises(control_hooks.HookError):
            hostos_hooks.install(h_conf, platform="darwin")

        if NATIVE_WIN32 or POSIX_HOST:
            bare_dir = Path(tmp) / "bare_state"
            bare_dir.mkdir()
            if os.name != "nt":
                os.chmod(bare_dir, 0o700)
            bare_hooks = control_hooks.bare()
            bare_ctx = control_hooks.ServiceContext(state_dir=bare_dir, clock=time.monotonic, closing=bare_hooks.closing)
            bare_srv = _FakeLockServer()
            bare_svc = start_composition_locks(
                server=bare_srv, hooks=bare_hooks, context=bare_ctx, runtime_dir=sock_dir, state_dir=bare_dir,
            )
            try:
                self.assertTrue(bare_svc.status()["lock_held"])
                with self.assertRaises(PersistenceRefused) as bare_dup:
                    persistence_for(sys.platform).acquire_instance_lock(str(bare_dir))
                self.assertEqual("already_running", bare_dup.exception.reason)
            finally:
                teardown_composition(
                    hooks=bare_hooks, context=bare_ctx, server=bare_srv, door=None, plugins=None, breaker=None, hostos_svc=bare_svc,
                )
            self.assertFalse(bare_svc.status()["lock_held"])

        weak_hooks = control_hooks.Hooks()
        hostos_hooks.install(weak_hooks)
        ref = weakref.ref(weak_hooks)
        del weak_hooks
        gc.collect()
        self.assertIsNone(ref(), "HostPersistenceService must not strongly pin Hooks in _SERVICES")

    def test_non_native_win32_never_fabricates_lock_and_explicit_api_factory_works(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv8c-simwin-svc-")
        self.addCleanup(shutil.rmtree, tmp, True)
        state_dir = Path(tmp) / "state"
        state_dir.mkdir()

        # 1. Without an injected api_factory, win32 off native Windows stays honestly NOT READY (zero fake lock).
        with mock.patch.object(hostos_hooks, "is_native_win32", return_value=False):
            h_off = control_hooks.Hooks()
            svc_off = hostos_hooks.install(h_off, platform="win32")
            h_off.freeze()
            ctx_off = control_hooks.ServiceContext(state_dir=state_dir, clock=time.monotonic, closing=h_off.closing)
            h_off.start_services(ctx_off)
            try:
                self.assertFalse(h_off.service_ready(hostos_hooks.SERVICE_NAME))
                snap = svc_off.status()
                self.assertFalse(snap["lock_held"])
                self.assertFalse(snap["state_root_verified"])
                self.assertEqual("platform_unsupported", snap["unavailable_reason"])
            finally:
                h_off.begin_close()
                h_off.finish_close(ctx_off)

        # 2. With an explicit test-injected api_factory (RecordingFake), Win32 DACL + lock lifecycle runs hermetically.
        shared_tree: dict = {}

        def _make_fake(_state_abs: str) -> RecordingFake:
            return RecordingFake(user_sid=_TEST_SID, local_appdata="D:\\Injected\\Local", tree=shared_tree)

        hooks1 = control_hooks.Hooks()
        svc1 = hostos_hooks.install(hooks1, platform="win32", api_factory=_make_fake)
        hooks1.freeze()
        ctx1 = control_hooks.ServiceContext(state_dir=state_dir, clock=time.monotonic, closing=hooks1.closing)
        hooks1.start_services(ctx1)
        try:
            snap1 = svc1.status()
            self.assertTrue(svc1.ready)
            self.assertTrue(snap1["lock_held"])
            self.assertTrue(snap1["state_root_verified"])
            self.assertEqual(
                _EXPECTED_BY_PLATFORM["win32"],
                (snap1["supervisor"], snap1["lock_backend"], snap1["acl_backend"]),
            )
            hooks2 = control_hooks.Hooks()
            hostos_hooks.install(hooks2, platform="win32", api_factory=_make_fake)
            hooks2.freeze()
            ctx2 = control_hooks.ServiceContext(state_dir=state_dir, clock=time.monotonic, closing=hooks2.closing)
            with self.assertRaises(PersistenceRefused) as dup:
                hooks2.start_services(ctx2)
            self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
        finally:
            hooks1.begin_close()
            hooks1.finish_close(ctx1)

        hooks3 = control_hooks.Hooks()
        svc3 = hostos_hooks.install(hooks3, platform="win32", api_factory=_make_fake)
        hooks3.freeze()
        ctx3 = control_hooks.ServiceContext(state_dir=state_dir, clock=time.monotonic, closing=hooks3.closing)
        hooks3.start_services(ctx3)
        try:
            self.assertTrue(svc3.status()["lock_held"])
        finally:
            hooks3.begin_close()
            hooks3.finish_close(ctx3)

    def test_canonical_lock_key_normalizes_win32_unc_and_concurrent_install_and_status_have_no_deadlock(self) -> None:
        self.assertEqual(
            canonical_lock_key("\\\\?\\C:\\Users\\Op\\Recursion\\recursion-daemon.lock"),
            canonical_lock_key("c:/Users/op//Recursion/recursion-daemon.lock"),
        )
        self.assertEqual(
            canonical_lock_key("\\\\?\\UNC\\FileSrv\\State\\Recursion\\recursion-daemon.lock"),
            canonical_lock_key("\\\\filesrv\\STATE\\\\recursion\\recursion-daemon.lock"),
        )

        hooks = control_hooks.Hooks()
        barrier = threading.Barrier(8)

        def _install(_i: int):
            barrier.wait(timeout=5.0)
            return hostos_hooks.install(hooks)

        with ThreadPoolExecutor(max_workers=8) as pool:
            instances = list(pool.map(_install, range(8)))
        self.assertEqual(1, len({id(item) for item in instances}))

        composed = control_hooks.compose()
        self.assertGreaterEqual(len(composed._services), 1)
        self.assertEqual(hostos_hooks.SERVICE_NAME, composed._services[0].name)

        tmp = tempfile.mkdtemp(prefix="gv8c-lock-order-")
        self.addCleanup(shutil.rmtree, tmp, True)
        shared_tree: dict = {}
        h_stress = control_hooks.Hooks()
        svc_stress = hostos_hooks.install(
            h_stress,
            platform="win32",
            api_factory=lambda _p: RecordingFake(user_sid=_TEST_SID, local_appdata="D:\\Stress\\Local", tree=shared_tree),
        )
        h_stress.freeze()
        ctx_stress = control_hooks.ServiceContext(state_dir=Path(tmp), clock=time.monotonic, closing=h_stress.closing)
        stop_flag = threading.Event()
        errors: list[BaseException] = []

        def _reader() -> None:
            try:
                while not stop_flag.is_set():
                    snap = hostos_hooks.status_of(h_stress)
                    self.assertIn("lock_held", snap)
            except BaseException as exc:  # noqa: BLE001 - propagate worker error to test thread
                errors.append(exc)

        def _cycler() -> None:
            try:
                for i in range(30):
                    if i % 3 == 0:
                        fake_api = RecordingFake(user_sid=_TEST_SID, local_appdata="D:\\Stress\\Local", tree=shared_tree)
                        outer = persistence_for("win32").acquire_instance_lock(api=fake_api)
                        svc_stress.start(ctx_stress)
                        outer.release()  # exercises outer-lock handoff callback racing status_of
                        svc_stress.stop(ctx_stress)
                    else:
                        svc_stress.start(ctx_stress)
                        svc_stress.stop(ctx_stress)
            except BaseException as exc:  # noqa: BLE001 - propagate worker error to test thread
                errors.append(exc)
            finally:
                stop_flag.set()

        threads = [threading.Thread(target=_reader, daemon=True) for _ in range(4)]
        cycler = threading.Thread(target=_cycler, daemon=True)
        for t in threads:
            t.start()
        cycler.start()
        cycler.join(timeout=15.0)
        stop_flag.set()
        for t in threads:
            t.join(timeout=15.0)
        self.assertFalse(cycler.is_alive(), "deadlock detected between start/stop and status_of")
        self.assertEqual([], [t for t in threads if t.is_alive()], "reader thread deadlocked")
        self.assertEqual([], errors)

    def test_first_service_blocks_duplicate_before_later_services_and_provider_errors_never_crash_mcp(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv8c-first-order-")
        self.addCleanup(shutil.rmtree, tmp, True)
        shared_tree: dict = {}
        api_factory = lambda _p: RecordingFake(user_sid=_TEST_SID, local_appdata="D:\\Order\\Local", tree=shared_tree)

        later_started: list[str] = []

        class _LaterService:
            name = "later.sentinel"
            ready = False

            def start(self, _ctx) -> None:
                later_started.append("started")
                self.ready = True

            def stop(self, _ctx) -> None:
                self.ready = False

        h1 = control_hooks.Hooks()
        hostos_hooks.install(h1, platform="win32", api_factory=api_factory)
        h1.freeze()
        ctx1 = control_hooks.ServiceContext(state_dir=Path(tmp), clock=time.monotonic, closing=h1.closing)
        h1.start_services(ctx1)
        try:
            h2 = control_hooks.Hooks()
            h2.service(_LaterService())
            hostos_hooks.install(h2, platform="win32", api_factory=api_factory)
            h2.freeze()
            self.assertEqual([hostos_hooks.SERVICE_NAME, "later.sentinel"], [s.name for s in h2._services])
            ctx2 = control_hooks.ServiceContext(state_dir=Path(tmp), clock=time.monotonic, closing=h2.closing)
            with self.assertRaises(PersistenceRefused) as dup:
                h2.start_services(ctx2)
            self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
            self.assertEqual([], later_started, "duplicate start must fail BEFORE any later lane service starts")
        finally:
            h1.begin_close()
            h1.finish_close(ctx1)

        def _boom() -> dict:
            raise RuntimeError("transient status failure")

        rt = ExtensionRuntime()
        self.addCleanup(rt.close)
        rt.bind_host_persistence(_boom)
        listed = rt.dispatch("ext.tools.list", {})
        self.assertEqual("ok", listed["code"])
        self.assertFalse(listed["host_persistence"]["lock_held"])
        self.assertEqual("status_provider_error", listed["host_persistence"]["unavailable_reason"])
        cu_stat = rt.computer_use.status()
        self.assertFalse(cu_stat["host_persistence"]["lock_held"])
        self.assertEqual("status_provider_error", cu_stat["host_persistence"]["unavailable_reason"])
        hp_stat = dispatch_host_persistence({"action": "status"}, status_provider=_boom)
        self.assertEqual(("ok", False, "status_provider_error"), (
            hp_stat["code"], hp_stat["host"]["lock_held"], hp_stat["host"]["unavailable_reason"],
        ))

    def test_host_persistence_mcp_status_and_describe_strictly_read_only_and_none_state_idle(self) -> None:
        composed, control, ctx = _boot_composed(None)
        try:
            self.assertFalse(composed.service_ready(hostos_hooks.SERVICE_NAME))
            idle = control.host_persistence_status()
            self.assertFalse(idle["lock_held"])
            self.assertFalse(idle["state_root_verified"])
            stat_ans = control.call("ext.host.persistence", {"action": "status"})
            self.assertEqual(("ok", "status", False), (stat_ans["code"], stat_ans["action"], stat_ans["host"]["lock_held"]))
            for plat, (sup, lock_b, acl_b) in _EXPECTED_BY_PLATFORM.items():
                ans = control.call("ext.host.persistence", {"action": "describe", "platform": plat})
                self.assertEqual(
                    ("ok", sup, lock_b, acl_b),
                    (ans["code"], ans["host"]["supervisor"], ans["host"]["lock_backend"], ans["host"]["acl_backend"]),
                )
            for bad_act in ("verify_state_root", "acquire_instance_lock", "install", "repair"):
                mut = control.call("ext.host.persistence", {"action": bad_act})
                self.assertEqual(("request_invalid", "unknown_action"), (mut["code"], mut["reason"]))
        finally:
            _close_composed(composed, ctx)

    @unittest.skipUnless(POSIX_HOST, "UnixControlServer requires POSIX AF_UNIX and flock")
    def test_unix_control_server_prelock_and_deferred_release_across_store_close(self) -> None:
        from recursion_core.control_transport import (
            InsecureSocketPath,
            UnixControlServer,
        )

        tmp = tempfile.mkdtemp(prefix="gv8c-unix-prelock-")
        self.addCleanup(shutil.rmtree, tmp, True)
        os.chmod(tmp, 0o700)
        sock_dir = os.path.join(tmp, "recursion")

        srv1 = UnixControlServer(sock_dir, lambda msg, _c: {"ok": True, "result": {}})
        self.addCleanup(srv1.close)
        srv1.acquire_lock()
        srv2 = UnixControlServer(sock_dir, lambda msg, _c: {"ok": True, "result": {}})
        self.addCleanup(srv2.close)
        with self.assertRaises(InsecureSocketPath):
            srv2.acquire_lock()
        srv1.start()
        # Closing transport with release_lock=False keeps the lock held until release_lock().
        srv1.close(release_lock=False)
        with self.assertRaises(InsecureSocketPath):
            srv2.acquire_lock()
        srv1.release_lock()
        srv2.acquire_lock()
        srv2.start()
        srv2.close()

    def test_win32_probe_attributes_and_single_walk_verify_and_acquire_lock(self) -> None:
        from recursion_core.win32.paths import Probe

        class _FastFake(RecordingFake):
            def probe_attributes(self, handle: int) -> Probe:
                obj, path = self._handles[handle]
                self.calls.append(("probe_attributes", path))
                return Probe(obj.is_dir, obj.is_reparse, None, None)

        local = "D:\\FastWalk\\Local"
        win32 = persistence_for("win32")
        fake = _FastFake(user_sid=_TEST_SID, local_appdata=local)
        checked, lock = win32.verify_and_acquire_lock(api=fake, service_owned=True)
        self.addCleanup(lock.release)
        self.assertTrue(checked.verified and lock.held)
        self.assertEqual(f"{local}\\Recursion", checked.path)
        described = [call[1] for call in fake.calls if call[0] == "describe"]
        # Ancestor dirs use probe_attributes (no GetSecurityInfo); state dir and lock file are described once each.
        self.assertEqual([f"{local}\\Recursion", f"{local}\\Recursion\\recursion-daemon.lock"], described)
        self.assertGreaterEqual(sum(1 for call in fake.calls if call[0] == "probe_attributes"), 3)
        with self.assertRaises(PersistenceRefused) as dup:
            win32.verify_and_acquire_lock(api=_FastFake(user_sid=_TEST_SID, local_appdata=local, tree=fake.tree))
        self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
        lock.release()
        self.assertFalse(lock.held)


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401

if __name__ == "__main__":
    unittest.main()
