"""Free-threaded lifecycle and channel concurrency tests with forced interleavings."""

import os
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from recursion_core.control.mcp._ext_computer_use import ComputerUseBridge, build_computer_use_effect
from recursion_core.control.mcp._ext_host_config import ComputerUseConfig
from recursion_core.daemon import _crossos_plugin_host as plugins
from recursion_core.daemon import _state, ports
from recursion_core.daemon._run_context import RunContext
from recursion_core.daemon._run_observers import RunObserverRegistry
from recursion_core.hostos.computer_use import ComputerUseError, HeadlessDesktopBackend
from recursion_core.plugin_security import ApprovalGate, CoreHealth, Refused
from recursion_core.plugin_security.host_channel import HostEnd

N = 16
BOUND = 15
READ = {"action": "accessibility_tree"}


def _count_waiters(condition, count):
    """Signal from inside Condition.wait, while the waiter still owns its lock."""
    ready = threading.Event()
    seen = set()
    wait = condition.wait

    def counted(*args, **kwargs):
        seen.add(threading.get_ident())
        if len(seen) == count:
            ready.set()
        return wait(*args, **kwargs)

    condition.wait = counted
    return ready


class LifecycleAndChannelRaces(unittest.TestCase):
    def race(self, fn, during=None):
        start = threading.Barrier(N, timeout=BOUND)
        results = [None] * N
        errors = [None] * N

        def worker(i):
            try:
                start.wait()
                results[i] = fn(i)
            except BaseException as exc:
                errors[i] = exc

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(N)]
        for thread in threads:
            thread.start()
        if during is not None:
            during()
        deadline = time.monotonic() + BOUND
        for thread in threads:
            thread.join(max(0, deadline - time.monotonic()))
        for error in errors:
            if error is not None:
                raise error
        self.assertFalse(any(t.is_alive() for t in threads), "worker deadlock")
        return results

    def test_stop_dequeued_before_other_pumps(self):
        ran = threading.Event()
        ctl = ports.DaemonPortController(ports.default_ports(handler=lambda *_: ran.set()))
        ctl.approve("one")
        self.assertTrue(ctl.request("one", {}))
        self.assertTrue(ctl.ports.wire.send(ports.make_stop_frame(1)))
        dequeued = threading.Event()
        entrants = threading.Barrier(N, timeout=BOUND)

        def pump(i):
            if i:
                self.assertTrue(dequeued.wait(BOUND))

            def trace(frame, event, arg):
                if event == "call":
                    if not i and frame.f_code is ctl.ports.sink.stop.__code__:
                        # Stop has left the wire, but the sink has not yet stopped.
                        dequeued.set()
                        entrants.wait()
                        ran.wait(0.1)  # Let competing pumps race into dispatch before stop commits.
                    elif i and frame.f_code is ctl.pump.__code__:
                        entrants.wait()

            sys.settrace(trace)
            try:
                return ctl.pump(1)
            finally:
                sys.settrace(None)

        results = self.race(pump)
        self.assertFalse(ran.is_set())
        self.assertEqual(results[0][0]["status"], "stopped")
        self.assertEqual([row.get("reason") for batch in results[1:] for row in batch], ["stopped"])
        self.assertEqual(ctl.ports.sink.executions(), 0)

    def test_reentrant_pump_refused_while_stop_waits(self):
        for caught in (True, False):
            for queued in (False, True):
                with self.subTest(caught=caught, queued=queued):
                    at_fence = threading.Barrier(N, timeout=BOUND)

                    def handler(effect_id, payload):
                        at_fence.wait()
                        if not caught:
                            return ctl.pump()
                        for _ in range(2):  # A refusal must leave the outer pump active.
                            with self.assertRaisesRegex(ports.PortError, "^reentrant_pump$"):
                                ctl.pump()
                        return "caught"

                    ctl = ports.DaemonPortController(ports.default_ports(handler=handler))
                    ctl.approve("one")
                    self.assertTrue(ctl.request("one", {}))
                    if queued:
                        self.assertTrue(ctl.request("two", {}))

                    def run(i):
                        if not i:
                            return ctl.pump(1)

                        def trace(frame, event, arg):
                            if event == "call" and frame.f_code is ctl.ports.sink.stop.__code__:
                                at_fence.wait()  # Stop is in flight while the handler owns the fence.

                        sys.settrace(trace)
                        try:
                            return ctl.stop()
                        finally:
                            sys.settrace(None)

                    batch, *epochs = self.race(run)
                    self.assertEqual(epochs, [1] * (N - 1))
                    self.assertEqual(ctl.ports.wire.pending(), (N - 1, int(queued)))
                    outcome, = batch
                    if caught:
                        self.assertEqual(outcome["status"], "executed")
                        self.assertEqual(outcome["result"], "caught")
                    else:
                        self.assertEqual(outcome["status"], "failed")
                        self.assertEqual(outcome["result"]["error"], "PortError")

    def test_intent_subclass_rejected_before_hash(self):
        durable = ports.InMemoryDurablePort()

        class Intent(str):
            def __hash__(self):
                raise AssertionError("intent hashed")

            def __eq__(self, other):
                raise AssertionError("intent compared")

        def submit(i):
            with self.assertRaises(ports.PortError):
                durable.append_intent(Intent(str(i)), "run", {})

        self.race(submit)
        self.assertEqual(durable.append_intent("valid", "run", {}), 1)

    def test_answer_iterators_survive_concurrent_settlement(self):
        host = HostEnd({})
        phase = threading.Barrier(N, timeout=BOUND)

        def settle(i):
            ident = host.call("registry")["id"]
            reply = {"type": "result", "id": ident, "value": i}
            self.assertIsNone(host.receive(reply))
            return reply

        def walk(i):
            reply = settle(i)
            phase.wait()
            snapshot = host.answers
            iterator = iter(snapshot)
            next(iterator)
            phase.wait()
            settle(i)
            phase.wait()
            self.assertEqual(len(list(iterator)), N - 1)
            self.assertIs(snapshot[reply["id"]], reply)
            snapshot.clear()

        self.race(walk)
        self.assertEqual(len(host.answers), 2 * N)

    def test_observer_equality_reenters_during_competing_edits(self):
        registry = RunObserverRegistry()
        phase = threading.Barrier(N, timeout=BOUND)
        local = threading.local()

        class Observer:
            def __init__(self, key):
                self.key = key

            def __eq__(self, other):
                len(registry)
                if local.sync:
                    local.sync = False
                    phase.wait()  # Force everyone to compare the same initial snapshot.
                return self.key == other.key

        registry.add(Observer(-1))

        def edit(i):
            local.sync = True
            registry.add(Observer(i))
            registry.add(Observer(i))
            phase.wait()
            self.assertEqual(len(registry), N + 1)
            phase.wait()
            local.sync = True
            registry.remove(Observer(i))

        self.race(edit)
        self.assertEqual(len(registry), 1)

    def test_reconfiguration_during_mutating_and_observe_probes(self):
        backend = HeadlessDesktopBackend()
        gate = ApprovalGate(draw=lambda *_: None, authenticate=lambda _: "operator_ui", clock=lambda: 1000)
        bridge = ComputerUseBridge(backend=backend, gate=gate, allow_observe=True)
        args = {"x": 1, "y": 2}
        effect = build_computer_use_effect(action="move", arguments=args, run_id="run-1")
        aid, digest = gate.request(effect)
        gate.decide(aid, digest, "ok", True)
        write = {"action": "move", "arguments": args, "approval_id": aid, "effect": effect}
        probes = threading.Barrier(N, timeout=BOUND)

        def probe(action):
            self.assertFalse(bridge._budget_gate_lock.locked())
            probes.wait()
            if action == "move":
                with self.assertRaises(ComputerUseError):
                    bridge.configure()
                with self.assertRaises(ComputerUseError):
                    bridge.apply_production_config(ComputerUseConfig())
            else:
                bridge.configure()

        backend.check_available = probe
        answers = self.race(lambda i: bridge.call(READ if i else write))
        self.assertEqual(answers[0]["code"], "ok", answers[0])
        for answer in answers[1:]:
            self.assertEqual(answer.get("reason"), "observe_disabled", answer)
        self.assertEqual(bridge.status()["budget"]["steps_used"], 1)

    def test_stale_reads_leave_shared_last_step_available(self):
        backend = HeadlessDesktopBackend()
        bridge = ComputerUseBridge(backend=backend, allow_observe=True, max_steps=1)
        budget = bridge._driver.budget
        phase = threading.Barrier(N, action=bridge.configure, timeout=BOUND)
        with mock.patch.object(backend, "check_available", lambda action: phase.wait()):
            answers = self.race(lambda _: bridge.call(READ))
        for answer in answers:
            self.assertEqual(answer.get("reason"), "observe_disabled", answer)
        self.assertIs(bridge._driver.budget, budget)
        self.assertEqual(budget.snapshot()["steps_used"], 0)
        self.assertEqual(bridge.call(READ)["code"], "ok")
        self.assertEqual(budget.snapshot()["steps_used"], 1)

    def test_disable_drains_admitted_reads_before_return(self):
        for production in (False, True):
            with self.subTest(production=production):
                backend = HeadlessDesktopBackend()
                bridge = ComputerUseBridge(backend=backend, allow_observe=True)
                admitted = threading.Barrier(N, timeout=BOUND)
                disable_returned = threading.Event()
                finished = [False] * N
                local = threading.local()

                def disable():
                    if production:
                        bridge.apply_production_config(ComputerUseConfig(enabled=False))
                    else:
                        bridge.configure(allow_observe=False)

                def observe(action, args):
                    admitted.wait()
                    deadline = time.monotonic() + BOUND
                    while bridge.status()["allow_observe"]:
                        self.assertLess(time.monotonic(), deadline, "observations still enabled")
                        time.sleep(0.001)
                    self.assertFalse(disable_returned.is_set())
                    with self.assertRaises(ComputerUseError):
                        disable()
                    self.assertEqual(bridge.call(READ)["reason"], "observe_disabled")
                    finished[local.index] = True
                    return {"role": "window"}

                backend.observe = observe

                def run(i):
                    if not i:
                        admitted.wait()
                        disable()
                        disable_returned.set()
                        self.assertTrue(all(finished[1:]))
                        return
                    local.index = i
                    return bridge.call(READ)

                for answer in self.race(run)[1:]:
                    self.assertEqual(answer["code"], "ok", answer)
                self.assertEqual(bridge.call(READ)["reason"], "observe_disabled")

    def test_nested_guard_checks_health_and_gil_at_both_levels(self):
        health, probe = mock.Mock(), mock.Mock()
        probe.gil_enabled.return_value = False
        host = plugins.CrossOSPluginLoaderHost(None, health, probe)
        result = self.race(lambda i: host._guarded(host._guarded, lambda: i))
        self.assertEqual(result, list(range(N)))
        self.assertEqual(health.require_healthy.call_count, 2 * N)
        self.assertEqual(probe.gil_enabled.call_count, 2 * N)

    def test_all_closers_wait_for_sqlite_and_reentrant_close_returns(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "store.sqlite"
            db = sqlite3.connect(path, check_same_thread=False)
            self.addCleanup(db.close)
            closed = threading.Event()
            early_return = threading.Event()

            def close_db():
                host.close()
                early_return.wait(0.05)
                db.close()
                closed.set()

            trust = SimpleNamespace(close=mock.Mock(side_effect=close_db))
            host = plugins.CrossOSPluginLoaderHost(None, CoreHealth(), None, trust=trust)

            def close(i):
                host.close()
                if not closed.is_set():
                    early_return.set()
                self.assertTrue(closed.is_set())
                if not i:
                    path.unlink()

            self.race(close)
            self.assertFalse(early_return.is_set())
            trust.close.assert_called_once_with()
            self.assertFalse(path.exists())

    def _check_store_creation(self, state, config):
        expected = state / plugins.STORE_DIR / plugins.REVOCATION_FILE
        self.assertFalse(expected.parent.exists())
        paths = self.race(lambda _: plugins.open_crossos_revocation_store(state, config))
        self.assertEqual(paths, [str(expected)] * N)
        self.assertTrue(expected.is_file())
        self.assertEqual(expected.stat().st_nlink, 1)
        self.assertEqual(list(expected.parent.glob("*.tmp")), [])

    @unittest.skipIf(sys.platform == "win32" and not plugins.is_native_win32(), "simulated Windows")
    def test_concurrent_revocation_store_creation(self):
        with tempfile.TemporaryDirectory(dir="/tmp" if sys.platform == "darwin" else None) as tmp:
            self._check_store_creation(Path(tmp) / "state", Path(tmp) / "config")

    @unittest.skipUnless(plugins.is_native_win32(), "native Win32 directory verification")
    def test_win32_concurrent_verified_directory_and_store_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            folder = state / plugins.STORE_DIR
            self.assertFalse(state.exists())

            def open_dir(_):
                real, dir_h, *_ = plugins._win32_open_store_dir(state, folder)
                try:
                    return real.describe(dir_h).is_dir
                finally:
                    real.release_handle(dir_h)

            self.assertEqual(self.race(open_dir), [True] * N)
            self.assertTrue(folder.is_dir())
            self._check_store_creation(Path(tmp) / "state2", Path(tmp) / "config2")

    @unittest.skipUnless(os.name == "posix", "POSIX directory ownership")
    def test_all_mkdir_losers_verify_the_winner(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            os.chmod(state, 0o2700)
            folder = state / plugins.STORE_DIR
            creators = threading.Barrier(N, timeout=BOUND)
            mkdir = os.mkdir

            def together(path, mode):
                creators.wait()
                mkdir(path, mode)

            with mock.patch.object(plugins.os, "mkdir", together):
                self.race(lambda _: plugins._ensure_store_dir(state, folder))
            mode = stat.S_IMODE(folder.stat().st_mode)
            self.assertEqual(mode & 0o777, 0o700)
            if sys.platform == "linux" and (os.stat(state).st_mode & 0o2000):
                self.assertEqual(mode, 0o2700)
            for unsafe in (0o755, 0o710, 0o701):
                with self.subTest(mode=oct(unsafe)):
                    folder.chmod(unsafe)
                    with self.assertRaises(Refused) as refused:
                        plugins._ensure_store_dir(state, folder)
                    self.assertEqual(refused.exception.code, "revocation_store_untrusted")
            folder.rmdir()
            folder.symlink_to(state, target_is_directory=True)
            with self.assertRaises(Refused) as refused:
                plugins._ensure_store_dir(state, folder)
            self.assertEqual(refused.exception.code, "revocation_store_untrusted")

    def test_user_lock_exit_takes_fd_once(self):
        lease = _state.UserLock(Path("."))
        lease.fd = 42
        close = mock.Mock()
        with mock.patch.object(_state, "os", SimpleNamespace(close=close)):
            self.race(lambda _: lease.__exit__(None, None, None))
            lease.__exit__(None, None, None)
        close.assert_called_once_with(42)
        self.assertIsNone(lease.fd)

    @unittest.skipUnless(os.name == "posix", "real flock")
    def test_concurrent_release_permits_new_kernel_lease(self):
        with tempfile.TemporaryDirectory() as tmp:
            with _state.UserLock(Path(tmp)) as lease:
                self.race(lambda _: lease.__exit__(None, None, None))
            with _state.UserLock(Path(tmp)) as fresh:
                self.assertIsNotNone(fresh.fd)

    def test_abandon_wakes_all_start_waiters(self):
        ctx = RunContext("run")
        sleeping = _count_waiters(ctx.changed, N)

        def abandon():
            self.assertTrue(sleeping.wait(BOUND))
            self.assertTrue(ctx.abandon())

        results = self.race(lambda _: ctx.wait_started(4 * BOUND), during=abandon)
        self.assertEqual(results, [False] * N)
        self.assertFalse(ctx.launched("late", object()))


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


if __name__ == "__main__":
    unittest.main()
