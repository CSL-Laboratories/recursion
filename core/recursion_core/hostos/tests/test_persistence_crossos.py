"""Cross-OS host persistence, locking, and session.resume restart-persistence tests.

Covers:
* Linux systemd unit + ``systemctl --user`` plan, POSIX ``0o700`` state dir, ``fcntl.flock``.
* macOS ``launchd`` XML plist + ``launchctl`` plan, uid/label/path validation.
* Windows ``win32`` protected owner-only DACL state dir + ``UserLock`` (hermetic via
  ``RecordingFake`` on every OS, plus native ``kernel32``/``advapi32``/``ntdll`` on Windows).
* Cross-OS ``session.resume`` restart persistence across a simulated daemon restart with
  measured ``resume_ms <= 500``.
* Lazy import hygiene: importing ``hostos``, ``hostos.persistence``, ``hostos.computer_use``,
  and ``control.client`` loads neither ``subprocess`` nor ``win32._api``.
"""

from __future__ import annotations

import ntpath
import os
import plistlib
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import recursion_core
from recursion_core.control import hooks as control_hooks
from recursion_core.control.api import ControlAPI
from recursion_core.control.tests.fakes import FakeKillTree
from recursion_core.daemon.control_adapter import DaemonControl, DurableRunRegistry
from recursion_core.hostos import (
    DarwinPersistence,
    LinuxPersistence,
    PersistenceRefused,
    Win32Persistence,
    describe_host,
    persistence_for,
)
from recursion_core.sessions import hooks as session_hooks
from recursion_core.win32.fake import RecordingFake

CORE_ROOT = str(Path(recursion_core.__file__).resolve().parent.parent)
NATIVE_WIN32 = sys.platform == "win32" and os.name == "nt" and os.path is ntpath
POSIX_HOST = os.name != "nt" and hasattr(os, "geteuid")

_TEST_SID = "S-1-5-21-101-202-303-1001"
_OTHER_SID = "S-1-5-21-101-202-303-9999"
_TEST_LOCAL = "D:\\StateRoot\\Local"


class _DurableControlStore:
    """Minimal durable SQLite store implementing ``control_put`` / ``control_all``."""

    def __init__(self, db_path: str) -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("CREATE TABLE IF NOT EXISTS control_runs (run_id TEXT PRIMARY KEY, record TEXT NOT NULL)")
        self._conn.commit()

    def control_put(self, run_id: str, document: str) -> None:
        with self._lock:
            self._conn.execute("INSERT OR REPLACE INTO control_runs VALUES (?, ?)", (run_id, document))
            self._conn.commit()

    def control_all(self) -> list[tuple[str, str]]:
        with self._lock:
            return self._conn.execute("SELECT run_id, record FROM control_runs ORDER BY run_id").fetchall()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class _FakeDaemonRegistry:
    def __init__(self) -> None:
        self._rows: dict[str, object] = {}

    def get(self, run_id: str) -> object:
        return self._rows[run_id]


class _FakeDaemon:
    def __init__(self) -> None:
        self.registry = _FakeDaemonRegistry()
        self.closed = False


class _FakeStarter:
    def __init__(self) -> None:
        self.results: dict[str, dict] = {}
        self.failures: dict[str, dict] = {}
        self.calls: list[dict] = []

    def __call__(self, params: dict) -> dict:
        self.calls.append(dict(params))
        return {"cgroup": f"/sys/fs/cgroup/fake/{params['run_id']}"}

    def active(self, _run_id: str) -> bool:
        return False


def _boot_daemon(state_dir: Path, db_path: Path):
    store = _DurableControlStore(str(db_path))
    try:
        registry = DurableRunRegistry(store)
        starter = _FakeStarter()
        api = ControlAPI(registry, FakeKillTree(), starter, clock=time.time)
        daemon = _FakeDaemon()
        composed = control_hooks.compose()
        control = DaemonControl(api, registry, daemon, starter, state_dir, hooks=composed)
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
        return store, composed, control, ctx
    except BaseException:
        store.close()
        raise


def _shutdown_daemon(store: _DurableControlStore, composed, ctx) -> None:
    try:
        composed.begin_close()
        composed.finish_close(ctx)
    finally:
        store.close()


class CrossOsPersistenceDispatchTests(unittest.TestCase):
    def test_describe_host_and_selector_cover_linux_darwin_and_win32(self) -> None:
        linux = persistence_for("linux")
        darwin = persistence_for("darwin")
        win32 = persistence_for("win32")
        self.assertIsInstance(linux, LinuxPersistence)
        self.assertIsInstance(darwin, DarwinPersistence)
        self.assertIsInstance(win32, Win32Persistence)

        l_desc = describe_host("linux")
        d_desc = describe_host("darwin")
        w_desc = describe_host("win32")
        self.assertEqual(("systemd_user", "posix_flock", "posix_0700", "active"),
                         (l_desc["supervisor"], l_desc["lock_backend"], l_desc["acl_backend"], l_desc["cli_gate_status"]))
        self.assertEqual(("launchd_agent", "posix_flock", "posix_0700", "staged_via_hostos"),
                         (d_desc["supervisor"], d_desc["lock_backend"], d_desc["acl_backend"], d_desc["cli_gate_status"]))
        self.assertEqual(("win32_user_lock", "win32_lockfile_ex", "win32_protected_dacl", "staged_via_hostos"),
                         (w_desc["supervisor"], w_desc["lock_backend"], w_desc["acl_backend"], w_desc["cli_gate_status"]))
        with self.assertRaises(PersistenceRefused) as bad:
            persistence_for("")
        self.assertEqual(("request_invalid", "platform_invalid"), (bad.exception.code, bad.exception.reason))

    def test_linux_systemd_plan_renders_unit_and_refuses_bad_inputs(self) -> None:
        linux = persistence_for("linux")
        plan = linux.plan_service("install", state_home="/var/lib/op-state")
        self.assertEqual("systemd_unit", plan.artifact_kind)
        self.assertEqual("recursion-daemon.service", plan.unit_name)
        self.assertIn("KillMode=control-group", plan.artifact_text)
        self.assertIn('Environment="XDG_STATE_HOME=/var/lib/op-state"', plan.artifact_text)
        self.assertEqual((("systemctl", "--user", "daemon-reload"),
                          ("systemctl", "--user", "enable", "recursion-daemon.service")), plan.commands)
        self.assertEqual("/var/lib/op-state/recursion", plan.state_dir)

        upgrade = linux.plan_service("upgrade")
        self.assertEqual(("systemctl", "--user", "try-restart", "recursion-daemon.service"), upgrade.commands[1])
        with self.assertRaises(PersistenceRefused) as bad_action:
            linux.plan_service("bogus")
        self.assertEqual("request_invalid", bad_action.exception.code)
        with self.assertRaises(PersistenceRefused) as rel_home:
            linux.plan_service("install", state_home="relative/state")
        self.assertEqual("state_home_relative", rel_home.exception.reason)

    def test_darwin_launchd_plan_renders_valid_plist_and_checks_label_and_uid(self) -> None:
        darwin = persistence_for("darwin")
        plan = darwin.plan_service(
            "upgrade", uid=502, label="com.csl.recursiond",
            state_home="/opt/recursion/state", log_dir="/opt/recursion/logs",
        )
        self.assertEqual("launchd_plist", plan.artifact_kind)
        self.assertEqual("com.csl.recursiond.plist", plan.unit_name)
        doc = plistlib.loads(plan.artifact_text.encode("utf-8"))
        self.assertEqual("com.csl.recursiond", doc["Label"])
        self.assertEqual("/opt/recursion/state", doc["EnvironmentVariables"]["XDG_STATE_HOME"])
        self.assertEqual("/opt/recursion/logs/daemon.log", doc["StandardOutPath"])
        self.assertEqual(True, doc["AbandonProcessGroup"])
        self.assertEqual(
            (
                ("launchctl", "bootout", "gui/502/com.csl.recursiond"),
                ("launchctl", "bootstrap", "gui/502", "~/Library/LaunchAgents/com.csl.recursiond.plist"),
            ),
            plan.commands,
        )
        for kwargs, want_reason in (
            ({"label": "../escape"}, "label_invalid"),
            ({"uid": -1}, "uid"),
            ({"state_home": "relative/path"}, "state_home"),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(PersistenceRefused) as caught:
                darwin.plan_service("install", **kwargs)
            self.assertEqual(("request_invalid", want_reason), (caught.exception.code, caught.exception.reason))

    def test_win32_plan_acl_verification_and_single_instance_lock_hermetic(self) -> None:
        win = Win32Persistence()
        fake = RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL)
        plan = win.plan_service("install", api=fake)
        self.assertEqual("win32_state_dacl", plan.artifact_kind)
        self.assertEqual(f"{_TEST_LOCAL}\\Recursion", plan.state_dir)
        self.assertEqual(f"{_TEST_LOCAL}\\Recursion\\recursion-daemon.lock", plan.lock_path)
        self.assertEqual(f"O:{_TEST_SID}G:{_TEST_SID}D:P(A;;FA;;;{_TEST_SID})", plan.artifact_text)

        # Missing state directory refused cleanly when create=False.
        with self.assertRaises(PersistenceRefused) as missing:
            win.verify_state_root(create=False, repair=False, api=fake)
        self.assertEqual(("unavailable", "state_dir_missing"), (missing.exception.code, missing.exception.reason))

        # Create + verify owner-only protected DACL (repair=False default must NOT call apply_handle).
        created = win.verify_state_root(create=True, api=fake)
        self.assertTrue(created.verified)
        self.assertFalse(created.repaired)
        self.assertEqual(_TEST_SID, created.owner)
        self.assertEqual([], fake.open_handles())
        self.assertFalse(any(call[0] == "apply_handle" for call in fake.calls))

        # Read-only verify passes on clean dir; loose DACL refuses when repair=False (even with create=True!) without apply_handle.
        ro = win.verify_state_root(create=False, repair=False, api=fake)
        self.assertTrue(ro.verified)
        self.assertFalse(ro.repaired)
        fake.objects[plan.state_dir].dacl = f"D:P(A;;FA;;;{_TEST_SID})(A;;FA;;;WD)"
        for create_flag in (False, True):
            with self.subTest(create=create_flag), self.assertRaises(PersistenceRefused) as loose:
                win.verify_state_root(create=create_flag, repair=False, api=fake)
            self.assertEqual(("scope_refused", "dacl_refused"), (loose.exception.code, loose.exception.reason))
        self.assertFalse(any(call[0] == "apply_handle" for call in fake.calls))
        repaired = win.verify_state_root(create=False, repair=True, api=fake)
        self.assertTrue(repaired.repaired)
        self.assertTrue(any(call[0] == "apply_handle" for call in fake.calls))
        clean_again = win.verify_state_root(create=False, repair=True, api=fake)
        self.assertFalse(clean_again.repaired)

        # Foreign owner and reparse points are refused without mutation.
        foreign_fake = RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL)
        foreign_fake.plant(plan.state_dir, owner=_OTHER_SID, dacl=f"D:P(A;;FA;;;{_OTHER_SID})", is_dir=True)
        with self.assertRaises(PersistenceRefused) as foreign:
            win.verify_state_root(create=True, api=foreign_fake)
        self.assertEqual(("scope_refused", "owner_mismatch"), (foreign.exception.code, foreign.exception.reason))

        reparse_fake = RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL)
        reparse_fake.plant(plan.state_dir, owner=_TEST_SID, dacl=None, is_dir=True, is_reparse=True)
        with self.assertRaises(PersistenceRefused) as junction:
            win.verify_state_root(create=True, api=reparse_fake)
        self.assertEqual(("scope_refused", "reparse_point"), (junction.exception.code, junction.exception.reason))

        # Single-instance lock: second holder fails already_running; release hands lock off cleanly.
        peer = RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL, tree=fake.tree)
        lock1 = win.acquire_instance_lock(api=fake)
        self.addCleanup(lock1.release)
        self.assertTrue(lock1.held)
        with self.assertRaises(PersistenceRefused) as dup:
            win.acquire_instance_lock(api=peer)
        self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
        lock1.release()
        self.assertFalse(lock1.held)
        lock2 = win.acquire_instance_lock(api=peer)
        self.addCleanup(lock2.release)
        self.assertTrue(lock2.held)
        lock2.release()
        self.assertEqual([], fake.open_handles())
        self.assertEqual([], peer.open_handles())

    @unittest.skipUnless(NATIVE_WIN32, "runs real Win32 DACL and LockFileEx calls on native Windows")
    def test_native_windows_state_root_and_lock_roundtrip(self) -> None:
        win = Win32Persistence()
        tmp = tempfile.mkdtemp(prefix="gv6-win32-")
        self.addCleanup(shutil.rmtree, tmp, True)
        local_dir = os.path.join(tmp, "Local")
        os.mkdir(local_dir)
        checked = win.verify_state_root(local_dir, create=True)
        self.assertTrue(checked.verified)
        self.assertTrue(checked.owner.startswith("S-"))
        self.assertTrue(os.path.isdir(checked.path))

        lock1 = win.acquire_instance_lock(local_dir)
        self.addCleanup(lock1.release)
        with self.assertRaises(PersistenceRefused) as dup:
            win.acquire_instance_lock(local_dir)
        self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
        lock1.release()
        lock2 = win.acquire_instance_lock(local_dir)
        self.addCleanup(lock2.release)
        self.assertTrue(lock2.held)
        lock2.release()

    @unittest.skipUnless(POSIX_HOST, "POSIX 0700 mode and flock tests run on POSIX hosts")
    def test_posix_state_root_and_flock_enforcement(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv6-posix-")
        self.addCleanup(shutil.rmtree, tmp, True)
        state = os.path.join(tmp, "state")
        linux = LinuxPersistence()
        created = linux.verify_state_root(state, create=True)
        self.assertEqual(0o700, stat.S_IMODE(os.lstat(created.path).st_mode))

        os.chmod(state, 0o755)
        with self.assertRaises(PersistenceRefused) as loose:
            linux.verify_state_root(state, create=False, repair=False)
        self.assertEqual(("scope_refused", "state_dir_mode"), (loose.exception.code, loose.exception.reason))
        repaired = linux.verify_state_root(state, create=False, repair=True)
        self.assertTrue(repaired.repaired)

        link = os.path.join(tmp, "link")
        os.symlink(state, link)
        with self.assertRaises(PersistenceRefused) as sym:
            linux.verify_state_root(link, create=False)
        self.assertEqual(("scope_refused", "symlink_refused"), (sym.exception.code, sym.exception.reason))

        lock1 = linux.acquire_instance_lock(state)
        self.addCleanup(lock1.release)
        with self.assertRaises(PersistenceRefused) as dup:
            linux.acquire_instance_lock(state)
        self.assertEqual(("scope_refused", "already_running"), (dup.exception.code, dup.exception.reason))
        lock1.release()
        lock2 = linux.acquire_instance_lock(state)
        self.addCleanup(lock2.release)
        self.assertTrue(lock2.held)
        lock2.release()

    def test_cross_os_session_resume_across_simulated_daemon_restart_under_500ms(self) -> None:
        tmp = tempfile.mkdtemp(prefix="gv6-restart-")
        self.addCleanup(shutil.rmtree, tmp, True)
        if NATIVE_WIN32:
            local_dir = os.path.join(tmp, "Local")
            os.mkdir(local_dir)
            host = Win32Persistence()
            state_dir = Path(host.verify_state_root(local_dir, create=True).path)
            acquire_lock = lambda: host.acquire_instance_lock(local_dir)
        elif POSIX_HOST:
            state_dir = Path(tmp) / "state"
            host = persistence_for()
            host.verify_state_root(str(state_dir), create=True)
            acquire_lock = lambda: host.acquire_instance_lock(str(state_dir))
        else:
            state_dir = Path(tmp) / "state"
            state_dir.mkdir(exist_ok=True)
            host = Win32Persistence()
            shared_tree: dict = {}
            acquire_lock = lambda: host.acquire_instance_lock(
                api=RecordingFake(user_sid=_TEST_SID, local_appdata=_TEST_LOCAL, tree=shared_tree)
            )

        db_path = state_dir / "control_runs.sqlite3"
        # Daemon instance 1: acquire instance lock, launch session run, verify contention, shut down.
        lock1 = acquire_lock()
        self.addCleanup(lock1.release)
        store1, composed1, control1, ctx1 = _boot_daemon(state_dir, db_path)
        started = control1.call(
            "run.start",
            {"tenant": "t1", "engine": "codex", "prompt": "persist across restart", "client_key": "k-restart-1"},
        )
        self.assertEqual("started", started["code"])
        session_id = started["run"]["run_id"]
        svc1 = session_hooks.service_of(composed1)
        pre = svc1.dispatch("session.status", {"session_id": session_id})
        self.assertEqual("ok", pre["code"])
        self.assertEqual("codex", pre["session"]["engine"])

        with self.assertRaises(PersistenceRefused) as contention:
            acquire_lock()
        self.assertEqual("already_running", contention.exception.reason)

        _shutdown_daemon(store1, composed1, ctx1)
        lock1.release()

        # Daemon instance 2: measure full restart + lock handoff + durable hydration + session.resume turn.
        t0 = time.perf_counter()
        lock2 = acquire_lock()
        self.addCleanup(lock2.release)
        store2, composed2, _control2, ctx2 = _boot_daemon(state_dir, db_path)
        self.addCleanup(_shutdown_daemon, store2, composed2, ctx2)
        svc2 = session_hooks.service_of(composed2)
        resumed = svc2.dispatch("session.status", {"session_id": session_id})
        turn = svc2.dispatch("session.turn", {"session_id": session_id, "prompt": "continue after restart"})
        resume_ms = (time.perf_counter() - t0) * 1000.0

        self.assertEqual("ok", resumed["code"])
        self.assertEqual(session_id, resumed["session"]["session_id"])
        self.assertEqual("codex", resumed["session"]["engine"])
        self.assertEqual("ok", turn["code"])
        self.assertEqual(1, len(turn["session"]["turns"]))
        self.assertLessEqual(resume_ms, 500.0, f"cross-OS restart resume took {resume_ms:.2f} ms")

    def test_posix_acquire_instance_lock_uses_dir_fd_without_toctou(self) -> None:
        from types import SimpleNamespace
        from unittest import mock

        open_calls: list[tuple[tuple, dict]] = []
        closed_fds: list[int] = []
        flock_calls: list[tuple[int, int]] = []
        dir_fd, lock_fd = 701, 702

        def _fake_open(*args, **kwargs):
            open_calls.append((args, dict(kwargs)))
            if len(open_calls) == 1:
                return dir_fd
            return lock_fd

        def _fake_fstat(fd: int):
            if fd == dir_fd:
                return SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=1000)
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=1000)

        fake_fcntl = SimpleNamespace(
            LOCK_EX=2, LOCK_NB=4, LOCK_UN=8,
            flock=lambda fd, op: flock_calls.append((fd, op)),
        )
        with (
            mock.patch.dict(sys.modules, {"fcntl": fake_fcntl}),
            mock.patch.object(os, "geteuid", lambda: 1000, create=True),
            mock.patch.object(os, "O_NOFOLLOW", 0x20000, create=True),
            mock.patch.object(os, "O_DIRECTORY", 0x10000, create=True),
            mock.patch.object(os, "open", side_effect=_fake_open),
            mock.patch.object(os, "fstat", side_effect=_fake_fstat),
            mock.patch.object(os, "close", side_effect=lambda fd: closed_fds.append(fd)),
        ):
            held = LinuxPersistence().acquire_instance_lock("/var/lib/recursion", create=False)
            self.assertEqual(2, len(open_calls))
            self.assertEqual("/var/lib/recursion", open_calls[0][0][0])
            self.assertEqual("recursion-daemon.lock", open_calls[1][0][0])
            self.assertEqual(dir_fd, open_calls[1][1].get("dir_fd"))
            self.assertIn(dir_fd, closed_fds)
            self.assertNotIn(lock_fd, closed_fds)
            self.assertEqual([(lock_fd, 6)], flock_calls)
            held.release()
            self.assertIn(lock_fd, closed_fds)
            self.assertEqual((lock_fd, 8), flock_calls[-1])


class LazyImportInvariantTests(unittest.TestCase):
    """Importing hostos, persistence, computer_use, or control.client loads no subprocess or win32._api."""

    @staticmethod
    def _fresh_import(module: str) -> set[str]:
        script = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "before = set(sys.modules)\n"
            f"import {module}\n"
            "print(' '.join(sorted(set(sys.modules) - before)))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-B", "-c", script, CORE_ROOT],
            capture_output=True, text=True, timeout=60, check=False,
        )
        if proc.returncode != 0:
            raise AssertionError(f"fresh import of {module} failed:\n{proc.stderr[-2000:]}")
        return set(proc.stdout.split())

    def test_hostos_and_client_imports_load_no_subprocess_or_win32_dlls(self) -> None:
        for mod in (
            "recursion_core.hostos",
            "recursion_core.hostos.persistence",
            "recursion_core.hostos.computer_use",
            "recursion_core.hostos._computer_use_host",
            "recursion_core.control.client",
        ):
            with self.subTest(module=mod):
                added = self._fresh_import(mod)
                self.assertIn(mod, added)
                self.assertNotIn("subprocess", added)
                self.assertNotIn("recursion_core.win32._api", added)


if __name__ == "__main__":
    unittest.main()
