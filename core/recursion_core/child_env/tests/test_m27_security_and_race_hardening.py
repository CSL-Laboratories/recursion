"""Regression checks for egress, approvals, file confinement and launch cleanup."""

from concurrent.futures import ThreadPoolExecutor
import errno
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, PropertyMock, call, patch

from recursion_core import cgroup_leaf as leaf
from recursion_core.approvals import effects, model, soundgate as sg
from recursion_core.approvals.model import ApprovalRefused
from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.child_env import EnvRefused, _egress_pool as pool, _egress_url as url
from recursion_core.control.methods.approval import _approver
from recursion_core.events.db import FakeStore, LockOrderError
from recursion_core.hostos import _computer_use_host as host
from recursion_core.routes import _mcp_fs as mcp
from recursion_core.routes._mcp_options import McpInjectionError
from recursion_core.subscription_routes.validated_launch import launch_env
from recursion_core.vfs import guard
from recursion_core.win32 import paths


class EgressTests(unittest.TestCase):
    def test_metadata_literals_and_mapped_address(self):
        for host in ("168.63.129.16", "fd20:ce::254", "::ffff:168.63.129.16"):
            self.assertEqual(url.validate_ip_address(host), "ssrf_metadata_refused", host)
        self.assertIsNone(url.validate_ip_address("168.63.129.17"))

    def test_numeric_spellings(self):
        for host in ("0X7f000001", "0x7F000001", "127.0.0.1.", "127.1.", "2130706433."):
            self.assertEqual(str(url._parse_host_ip(host)), "127.0.0.1", host)
        for host in ("0xA9.0xFE.0xA9.0xFE", "0251.0376.0251.0376."):
            self.assertEqual(str(url._parse_host_ip(host)), "169.254.169.254", host)
        self.assertIsNone(url._parse_host_ip("example.org."))

    def test_all_early_checkin_refusals_forget_socket_before_close(self):
        key = ("https", "example.org", (), 443, None, None, None)
        with pool.EgressConnectionPool() as connections:
            class CheckedOut(dict):
                def pop(tracked, *args):
                    self.assertTrue(connections._lock.locked())
                    return super().pop(*args)

            connections._checked_out = CheckedOut()
            for returned, healthy, context in ((None, True, None), (key, False, None), (key, True, {}),
                                               (key, KeyboardInterrupt, None)):
                sock = Mock()
                connections.track_open(sock, key, from_pool=True)
                self.assertIn(id(sock), connections._checked_out)

                def on_close():
                    self.assertFalse(connections._lock.locked())
                    self.assertNotIn(id(sock), connections._checked_out)

                sock.close.side_effect = on_close
                with patch.object(pool, "is_idle_socket_healthy", side_effect=[healthy]):
                    if healthy is KeyboardInterrupt:
                        with self.assertRaises(KeyboardInterrupt):
                            connections.checkin(returned, sock)
                    else:
                        self.assertFalse(connections.checkin(returned, sock, ssl_context=context))
                sock.close.assert_called_once_with()
                self.assertEqual(connections.idle_count(), 0)

    def test_checkin_clock_failure_forgets_socket_before_close(self):
        key = ("https", "example.org", (), 443, None, None, None)
        for error in (RuntimeError(), KeyboardInterrupt()):
            clock = Mock(side_effect=error)
            with self.subTest(error=error), pool.EgressConnectionPool(clock=clock) as connections:
                sock = Mock()
                connections.track_open(sock, key)
                self.assertIn(id(sock), connections._checked_out)

                def on_close():
                    self.assertFalse(connections._lock.locked())
                    self.assertNotIn(id(sock), connections._checked_out)

                sock.close.side_effect = on_close
                with patch.object(pool, "is_idle_socket_healthy", return_value=True):
                    with self.assertRaises(type(error)) as raised:
                        connections.checkin(key, sock)
                self.assertIs(raised.exception, error)
                sock.close.assert_called_once_with()
                self.assertEqual(connections.idle_count(), 0)

    def test_route_credentials_are_single_line(self):
        home = self.enterContext(tempfile.TemporaryDirectory())
        for name in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY"):
            for code in (*range(32), 127):
                with self.subTest(name=name, code=code):
                    with self.assertRaises(EnvRefused) as raised:
                        launch_env({name: "a" + chr(code) + "b"}, route_home=home, credential_env=name)
                    self.assertEqual((raised.exception.name, raised.exception.cause), (name, "route_key_malformed"))
            key = "test-key_123.abc"
            _, launched = launch_env({name: key}, route_home=home, credential_env=name)
            self.assertEqual(launched[name], key)


class ConfigTests(unittest.TestCase):
    def test_bundle_and_both_writers_require_a_single_filename(self):
        render, api = Mock(), Mock()
        bad = (None, b"a", "", ".", "..", "a..b", "../a", "/a", "a/b", "a\\b", "c:a",
               "x" * 256, "a.", "a ", "\x1f", "\x7f", "\ud800")
        for name in bad:
            with self.subTest(name=name), self.assertRaisesRegex(McpInjectionError, "mcp_config_path_invalid"):
                mcp.write_ephemeral_bundle("", name, render)
        render.assert_not_called()
        with patch.object(mcp.os, "open") as opening:
            for name in ("../a", "/a"):
                with self.assertRaisesRegex(McpInjectionError, "mcp_config_path_invalid"):
                    mcp._write_posix_file(3, name, b"", [])
                with self.assertRaisesRegex(McpInjectionError, "mcp_config_path_invalid"):
                    mcp._write_win32_file(api, None, None, "", "", "", name, b"")
            opening.assert_not_called()
        api.open_lock.assert_not_called()
        self.assertEqual(mcp._validate_ephemeral_filename("a" * 250 + ".json"), "a" * 250 + ".json")
        self.assertEqual(mcp._validate_ephemeral_filename("COM10.json"), "COM10.json")

    def test_grok_checks_names_and_keys_before_rendering_or_sorting(self):
        def render(name, key):
            spec = SimpleNamespace(name=name, command="tool", args=(), env={"OK": "x", key: "v"})
            return mcp.render_grok_mcp_toml(spec)

        for name in (1, "", "a.b", "x]\n[other", "a\n", "a" * 65):
            with self.assertRaisesRegex(McpInjectionError, "mcp_grok_toml_invalid_key"):
                render(name, "GOOD")
        for key in (1, "", "0bad", "bad-key", "a.b", "bad\n", "x" * 129):
            with self.assertRaisesRegex(McpInjectionError, "mcp_grok_toml_invalid_key"):
                render("server", key)
        with self.assertRaisesRegex(McpInjectionError, "mcp_grok_toml_invalid_key"):
            mcp.render_grok_mcp_toml(SimpleNamespace(name="server", env=["KEY", "KEY"]))
        name, key = "x-" + "0" * 62, "_" + "0" * 127
        parsed = tomllib.loads(render(name, key).decode("ascii"))
        self.assertEqual(parsed["mcp_servers"][name]["env"][key], "v")


class WindowsPathTests(unittest.TestCase):
    def test_exactly_one_complete_ace(self):
        sid = "S-1-5-21-42"
        valid = paths.protected_sddl(sid)
        self.assertTrue(paths.user_only_dacl(valid, sid))
        for bad in (valid + "junk", valid + "\n", valid + "(", valid + ")", valid[:-1],
                    valid.replace("(A", "((A"), valid.replace("FA;", "FA;("), valid + "(A;;FA;;;WD)"):
            self.assertFalse(paths.user_only_dacl(bad, sid), bad)

    def test_devices_and_controls_in_any_component(self):
        devices = ["con", "pRn", "AUX", "nul", "conin$", "CONOUT$"]
        devices += [base + n for base in ("COM", "lpt") for n in "123456789\u00b9\u00b2\u00b3"]
        names = [d + suffix for d in devices for suffix in ("", ".log", "  .log")]
        for name in names:
            self.assertTrue(paths.is_device_name(name), name)
        names += ["a" + chr(n) + "z" for n in (*range(32), 127)]
        for name in names:
            with self.subTest(name=name), self.assertRaisesRegex(paths.Win32Refused, "path_refused"):
                paths.normalize_windows_path("C:\\base\\" + name + "\\file")
            with self.subTest(name=name), self.assertRaisesRegex(McpInjectionError, "mcp_config_path_invalid"):
                mcp._validate_ephemeral_filename(name)
        self.assertEqual(paths.normalize_windows_path("c:/COM10/auxiliary"), r"C:\COM10\auxiliary")

    def test_child_prefix(self):
        self.assertEqual(guard._child_prefix("c:\\"), "c:\\")
        self.assertEqual(guard._child_prefix("c:\\dir"), "c:\\dir\\")

    def test_interrupted_registration_and_close_failures(self):
        class Interrupted(dict):
            def __setitem__(self, key, value):
                super().__setitem__(key, value)
                raise KeyboardInterrupt

        held = guard.PathGuard("root")
        held.enabled, held.prefix = True, "root"
        held.handles, held.paths = {"root": 1, "a": 2}, Interrupted(root="root", a="a")
        first = OSError("first")
        with (patch.object(guard, "_api") as api, patch.object(guard, "_plain_handle"),
              patch.object(guard, "_final", return_value="root\\b")):
            api.return_value.CreateFileW.return_value = 3
            close = api.return_value.CloseHandle
            close.side_effect = [None, first, OSError("second")]
            with self.assertRaises(OSError) as raised, held:
                with self.assertRaises(KeyboardInterrupt):
                    held.pin("b")
                self.assertNotIn("b", held.handles)
                self.assertNotIn("b", held.paths)
        self.assertIs(raised.exception, first)
        self.assertEqual(close.call_args_list, [call(3), call(2), call(1)])
        self.assertEqual((held.handles, held.paths, held.prefix), ({}, {}, None))

    def test_guard_closes_remaining_handles_after_interrupt(self):
        for first in (True, False):
            held = guard.PathGuard("root")
            held.enabled, held.prefix = True, "root"
            held.handles = {"root": 1, "a": 2, "b": 3}
            held.paths = {path: path for path in held.handles}
            interrupt = KeyboardInterrupt()
            with self.subTest(interrupt_first=first), patch.object(guard, "_api") as api:
                close = api.return_value.CloseHandle
                close.side_effect = [interrupt, None, None] if first else [OSError(), interrupt, None]
                with self.assertRaises(KeyboardInterrupt) as raised, held:
                    pass
                self.assertIs(raised.exception, interrupt)
                self.assertEqual(close.call_args_list, [call(3), call(2), call(1)])
                self.assertEqual((held.handles, held.paths, held.prefix), ({}, {}, None))

    def test_guard_serializes_pin_and_verification(self):
        held = guard.PathGuard("root")
        held.enabled = True
        observed = []

        def check_lock(*args):
            acquired = probe.submit(held._lock.acquire, False).result(5)
            observed.append(acquired)
            if acquired:
                probe.submit(held._lock.release).result(5)

        with (ThreadPoolExecutor(1) as probe, patch.object(guard, "_api") as api,
              patch.object(guard, "_plain_handle", check_lock),
              patch.object(guard, "_final", return_value=guard._normalized(os.path.realpath("root")))):
            api.return_value.CreateFileW.return_value = 1
            api.return_value.CloseHandle.side_effect = check_lock
            with held:
                held.verify()
        self.assertEqual(observed, [False, False, False])

    @unittest.skipUnless(os.name == "nt", "requires native Win32 handles")
    def test_drive_root_pins_directory_and_verifies_real_file(self):
        path = Path(__file__).resolve()
        held = guard.PathGuard(path.anchor)
        self.assertTrue(held.enabled)
        for _ in range(2):
            with held, path.open("rb") as file:
                held.pin(str(path.parent))
                held.verify_fd(file.fileno())
                self.assertEqual(len(held.handles), 2)
            self.assertEqual((held.handles, held.paths, held.prefix), ({}, {}, None))


class ApprovalTests(unittest.TestCase):
    def test_approver_requires_definite_outside_status(self):
        owner = {"kind": "owner", "id": "local"}

        class Principal(dict):
            def public(self):
                return owner

        ctx = SimpleNamespace(principal=owner)
        self.assertEqual(_approver(ctx), owner)
        for principal in (Principal(owner), Principal(owner, in_run_unit=False)):
            self.assertEqual(_approver(SimpleNamespace(principal=principal)), owner)
        with patch.object(model, "principal_refusal", wraps=model.principal_refusal) as refusal:
            for status in (None, 0, "", True):
                for principal in (Principal(owner, in_run_unit=status),
                                  SimpleNamespace(public=lambda: owner, in_run_unit=status)):
                    self.assertIsNone(_approver(SimpleNamespace(principal=principal)))
            refusal.assert_not_called()
        ctx.principal = SimpleNamespace(public=lambda: owner)
        self.assertIsNone(_approver(ctx))
        ctx.principal.in_run_unit = False
        self.assertEqual(_approver(ctx), owner)
        ctx.principal = Mock()
        type(ctx.principal).in_run_unit = PropertyMock(side_effect=ValueError)
        self.assertIsNone(_approver(ctx))

    def test_unhashable_effect_sources_are_typed_refusals(self):
        for source in ([], {}):
            with self.assertRaisesRegex(effects.EffectRefused, "^source$"):
                effects.bind(source, {})

    def test_invalid_timeouts(self):
        for value in (10**309, float("inf"), float("nan"), True):
            with self.assertRaises(sg.SoundgateConfigError):
                sg.SoundgatePolicy(audit_timeout_s=value)

    def test_interrupted_final_release_lock_exit_restores_hold(self):
        audit = []
        barrier = sg.SoundgateBarrier(sg.PrincipalKind.REMOTE, audit.append)
        self.addCleanup(barrier.retire, 5)
        lock = barrier._lock

        class InterruptOnRelease:
            def __enter__(self):
                return lock.__enter__()

            def __exit__(self, *args):
                released = not barrier._held and barrier._releasing is None
                lock.__exit__(*args)
                if released:
                    barrier._lock = lock
                    raise KeyboardInterrupt

        with patch.object(barrier, "_lock", InterruptOnRelease()), self.assertRaises(KeyboardInterrupt):
            barrier.release_session_hold()
        self.assertTrue(barrier.snapshot().session_held)
        self.assertIsNone(barrier._releasing)
        self.assertTrue(barrier.release_session_hold())
        barrier.retire(5)
        self.assertEqual([r.kind for r in audit], ["release", "override", "release"])
        self.assertEqual((audit[1].verdict, audit[1].reason, audit[1].refers_to),
                         (sg.Verdict.DENY, sg.Reason.AUDIT_FAILED, audit[0].seq))

    def test_interrupted_audits_are_overridden_once_and_release_is_retryable(self):
        for phase in ("register", "wait", "finish", "confirm", "stop", "retire", "posted"):
            audit = []
            barrier = sg.SoundgateBarrier(sg.PrincipalKind.REMOTE, audit.append)
            self.addCleanup(barrier.retire, 5)

            def interrupt(timeout):
                if phase in ("stop", "posted"):
                    barrier.request_emergency_stop()
                if phase == "posted":
                    inbox = barrier._queue

                    def put(ticket):
                        inbox.put(ticket)
                        barrier._queue = inbox
                        raise KeyboardInterrupt

                    barrier._queue = Mock(wraps=inbox, put=put)
                    return True
                if phase == "retire":
                    barrier.retire()
                raise KeyboardInterrupt

            class Waiting(set):
                def add(self, ticket):
                    super().add(ticket)
                    if phase == "register":
                        raise KeyboardInterrupt
                    if phase != "finish":
                        ticket.done.wait = interrupt

                def discard(self, ticket):
                    if phase == "finish" and ticket in self:
                        self.remove(ticket)
                        raise KeyboardInterrupt
                    super().discard(ticket)

            with self.subTest(phase=phase), patch.object(barrier, "_waiting", Waiting()) as waiting:
                with self.assertRaises(KeyboardInterrupt):
                    if phase == "confirm":
                        barrier.evaluate(sg.EffectClass.WORKSPACE_WRITE, approved=True)
                    else:
                        barrier.release_session_hold()
                self.assertFalse(waiting)
                self.assertIsNone(barrier._releasing)
                self.assertTrue(barrier.snapshot().session_held)
            self.assertEqual(barrier.release_session_hold(), phase not in ("stop", "retire", "posted"))
            barrier.retire(5)
            self.assertEqual(barrier.snapshot().pending_audit, 0)
            reason = (sg.Reason.RETIRED if phase == "retire" else sg.Reason.STOPPED
                      if phase in ("stop", "posted") else sg.Reason.AUDIT_FAILED)
            self.assertEqual([(r.verdict, r.reason, r.refers_to) for r in audit if r.kind == "override"],
                             [(sg.Verdict.DENY, reason, audit[0].seq)])


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.queue = ApprovalQueue()
        self.store = FakeStore()
        self.addCleanup(self.store.close)
        self.queue.attach(self.store)
        self.ctx = SimpleNamespace(store=self.store)
        self.addCleanup(self.queue.stop)

    def test_unhashable_source_and_transaction_lock_order(self):
        with self.assertRaisesRegex(ApprovalRefused, "^source$"):
            self.queue.request([], {})
        with self.store.transaction(), patch.object(self.queue, "_lifecycle") as lock:
            for operation in (lambda: self.queue.start(self.ctx), self.queue.stop, self.queue.recover):
                with self.assertRaises(LockOrderError):
                    operation()
            lock.__enter__.assert_not_called()

    def test_direct_recovery_excludes_start_through_backlog(self):
        queue = self.queue
        entered, resume, attempted = threading.Event(), threading.Event(), threading.Event()

        def offer(*, only=None):
            entered.set()
            resume.wait(10)
            return []

        def start():
            attempted.set()
            return queue.start(self.ctx)

        with ThreadPoolExecutor(2) as workers, patch.object(queue, "_offer_unshown", side_effect=offer):
            recovering = workers.submit(queue.recover)
            try:
                self.assertTrue(entered.wait(5))
                self.assertFalse(queue._lifecycle.acquire(blocking=False))
                starting = workers.submit(start)
                self.assertTrue(attempted.wait(5))
                self.assertFalse(starting.done())
                self.assertIsNone(queue._worker)
            finally:
                resume.set()
            recovering.result(5)
            self.assertEqual(starting.result(5)["code"], "started")
        self.assertTrue(queue.recover()["running"])

    def test_recovery_from_worker_never_waits_for_stop(self):
        with patch.object(self.queue._on_a_worker, "marked", True, create=True), self.assertRaises(RuntimeError):
            self.queue.recover()

    def test_replacement_cannot_clear_outgoing_wake(self):
        queue = self.queue
        entered, release, cleared = threading.Event(), threading.Event(), threading.Event()
        wait, clear = queue._wake.wait, queue._wake.clear

        def waiting(timeout=None):
            if not entered.is_set():
                entered.set()
                release.wait(10)
            return wait(timeout)

        def clearing():
            clear()
            if threading.current_thread() is queue._worker:
                cleared.set()

        with patch.object(queue._wake, "wait", waiting), patch.object(queue._wake, "clear", clearing):
            queue.start(self.ctx)
            previous, signals = queue._worker, queue._generation
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(queue.start(self.ctx)["code"], "already_running")
                queue._wake.set()
                self.assertTrue(cleared.wait(5))
                self.assertTrue(signals.closing.is_set() and signals.wake.is_set())
                self.assertFalse(queue._generation.closing.is_set())
            finally:
                release.set()
                previous.join(5)
            self.assertFalse(previous.is_alive())
            self.assertTrue(queue._worker.is_alive())


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.os = self.enterContext(patch.object(leaf, "os"))
        self.enterContext(patch.object(leaf, "require_linux_calls"))
        self.os.path.realpath.side_effect = lambda path: path
        self.os.getuid = Mock(return_value=7)
        self.os.lstat.return_value.st_uid = 7
        self.os.O_RDONLY = self.os.O_DIRECTORY = self.os.O_NOFOLLOW = self.os.O_CLOEXEC = 0
        self.os.open.return_value = 42
        self.path = Path(__file__).resolve().parent
        self.fs = Mock(mount=self.path.parent)

    def test_only_missing_kill_file_becomes_permission_error(self):
        self.os.stat.side_effect = FileNotFoundError()
        with self.assertRaisesRegex(PermissionError, "cgroup.kill missing"):
            leaf.DelegatedRoot(self.path, self.fs)
        error = OSError(errno.EIO, "stat")
        self.os.stat.side_effect = error
        with self.assertRaises(OSError) as raised:
            leaf.DelegatedRoot(self.path, self.fs)
        self.assertIs(raised.exception, error)

    def test_pin_validation_failure_closes_descriptor(self):
        run = leaf.LeafRun(self.fs, self.path, 0)
        self.os.fstat.side_effect = OSError(errno.EIO, "fstat")
        with self.assertRaises(OSError):
            run._pin_leaf()
        self.os.close.assert_called_once_with(42)
        self.assertIsNone(run._pin)

    def test_interrupted_pin_assignment_respects_ownership(self):
        class Interrupted(leaf.LeafRun):
            def __setattr__(self, name, value):
                if name == "_pin" and value == 42:
                    if published:
                        super().__setattr__(name, value)
                    raise KeyboardInterrupt
                super().__setattr__(name, value)

        self.os.fstat.return_value.st_uid = 7
        for published in (False, True):
            with self.assertRaises(KeyboardInterrupt):
                Interrupted(self.fs, self.path, 0)._pin_leaf()
            self.os.close.assert_called_once_with(42)

    def test_sweep_releases_incomplete_and_interrupted_pins_only(self):
        self.os.stat.return_value = self.os.fstat.return_value = SimpleNamespace(st_uid=7, st_dev=1, st_ino=2)
        root = leaf.DelegatedRoot(self.path, self.fs)
        child = Mock()
        child.name = "run-test"
        child.is_symlink.return_value = False
        root.path = Mock()
        root.path.iterdir.return_value = [child]
        self.fs.populated.return_value = True
        with self.assertLogs(leaf.log, "ERROR"):
            self.assertEqual(root.sweep([], 0)[child.name].state, "running")
        self.os.close.assert_called_once_with(42)
        self.os.close.reset_mock()
        self.fs.kill.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            root.sweep([], 0)
        self.os.close.assert_called_once_with(42)
        self.os.close.reset_mock()
        run = leaf.LeafRun(self.fs, child, 0)
        run._pin_leaf()
        with self.assertRaises(KeyboardInterrupt):
            run.close()
        self.os.close.assert_not_called()
        run._unpin()


class PinnedProcessTests(unittest.TestCase):
    def test_interrupted_timer_start_cancels_kills_reaps_and_closes(self):
        with patch.object(subprocess, "Popen") as popen, patch.object(host, "threading") as threads:
            proc, timer = popen.return_value, threads.Timer.return_value
            proc.poll.return_value = None
            timer.start.side_effect = KeyboardInterrupt
            with self.assertRaises(KeyboardInterrupt):
                host.HostDesktopBackend()._run_pinned(["tool"])
            self.assertEqual(popen.call_args.kwargs["stderr"], subprocess.DEVNULL)
            timer.cancel.assert_called_once_with()
            proc.kill.assert_called_once_with()
            proc.wait.assert_called_once()
            proc.stdout.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
