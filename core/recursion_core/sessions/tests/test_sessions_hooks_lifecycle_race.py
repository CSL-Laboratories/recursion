"""Regression tests for sessions/hooks.py start/stop lifecycle races."""
from __future__ import annotations

import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from recursion_core.sessions.hooks import SessionsService


_HOOKS = ("_starter", "_turn_starter", "_stopper", "_session_stopper", "_refresh_hook")


class _Context:
    def __init__(self, list_runs=list):
        self.runs = []
        self.results = []
        self.control_registry = SimpleNamespace(list=list_runs)
        self.control = SimpleNamespace(
            add_run_observer=self.runs.append,
            remove_run_observer=self.runs.remove,
            starter=SimpleNamespace(
                add_result_observer=self.results.append,
                remove_result_observer=self.results.remove,
            ),
        )


class _ObservedLock:
    """Signal each attempt to acquire the real lock, after reserving a generation."""

    def __init__(self, lock):
        self.lock = lock
        self.attempted = threading.Event()

    def __enter__(self):
        self.attempted.set()
        self.lock.acquire()

    def __exit__(self, *exc):
        self.lock.release()


class TestSessionsHooksLifecycleRace(unittest.TestCase):
    def _assert_live(self, service, ctx):
        bridge = service._bridge
        self.assertTrue(service.ready)
        self.assertIsNotNone(bridge)
        self.assertIs(service.control, ctx.control)
        self.assertIs(service.control_registry, ctx.control_registry)
        for name in _HOOKS:
            hook = getattr(service.orchestrator, name)
            self.assertIsNotNone(hook, name)
            self.assertIs(hook.__self__, bridge, name)
        self.assertEqual(ctx.runs, [bridge.on_run_event])
        self.assertEqual(ctx.results, [bridge.on_run_result])

    def _assert_stopped(self, service, ctx):
        self.assertFalse(service.ready)
        self.assertIsNone(service._bridge)
        self._assert_detached(ctx)
        for name in _HOOKS:
            self.assertIsNone(getattr(service.orchestrator, name), name)

    def _overlap(self, pool, *, stop, restart):
        service = SessionsService()
        gate = _ObservedLock(service._lifecycle_lock)
        service._lifecycle_lock = gate
        entered = threading.Event()
        release = threading.Event()

        def blocked_list():
            entered.set()
            release.wait(5)
            return []

        first, last = _Context(blocked_list), _Context()
        tasks = [pool.submit(service.start, first)]
        try:
            self.assertTrue(entered.wait(5), "start did not enter hydration")
            if stop:
                gate.attempted.clear()
                tasks.append(pool.submit(service.stop))
                self.assertTrue(gate.attempted.wait(5), "stop did not contend")
            if restart:
                gate.attempted.clear()
                tasks.append(pool.submit(service.start, last))
                self.assertTrue(gate.attempted.wait(5), "restart did not contend")
            self.assertFalse(service.ready)
        finally:
            release.set()
        for task in tasks:
            task.result(timeout=5)
        self._assert_detached(first)
        if restart:
            self._assert_live(service, last)
            service.stop()
        self._assert_stopped(service, last)

    def _assert_detached(self, ctx):
        self.assertEqual((ctx.runs, ctx.results), ([], []))

    def test_stop_during_start_detaches_observer_and_starter(self) -> None:
        with ThreadPoolExecutor(max_workers=2) as pool:
            self._overlap(pool, stop=True, restart=False)

    def test_stop_then_start_during_attach(self) -> None:
        with ThreadPoolExecutor(max_workers=3) as pool:
            for attempt in range(150):
                with self.subTest(attempt=attempt):
                    self._overlap(pool, stop=True, restart=True)

    def test_start_then_start_during_attach(self) -> None:
        with ThreadPoolExecutor(max_workers=2) as pool:
            for attempt in range(150):
                with self.subTest(attempt=attempt):
                    self._overlap(pool, stop=False, restart=True)

    def test_restart_during_live_bridge_detach(self) -> None:
        with ThreadPoolExecutor(max_workers=2) as pool:
            for attempt in range(150):
                with self.subTest(attempt=attempt):
                    service = SessionsService()
                    first, last = _Context(), _Context()
                    entered = threading.Event()
                    release = threading.Event()

                    def blocked_remove(callback):
                        first.runs.remove(callback)
                        entered.set()
                        release.wait(5)

                    first.control.remove_run_observer = blocked_remove
                    service.start(first)
                    self._assert_live(service, first)
                    gate = _ObservedLock(service._lifecycle_lock)
                    service._lifecycle_lock = gate
                    stop = pool.submit(service.stop)
                    try:
                        self.assertTrue(entered.wait(5))
                        gate.attempted.clear()
                        restart = pool.submit(service.start, last)
                        self.assertTrue(gate.attempted.wait(5))
                        self.assertFalse(service.ready)
                    finally:
                        release.set()
                    stop.result(timeout=5)
                    restart.result(timeout=5)
                    self._assert_detached(first)
                    self._assert_live(service, last)
                    service.stop()
                    self._assert_stopped(service, last)

    def test_delayed_start_cannot_replace_newer_live_bridge(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        class DelayedContext(_Context):
            @property
            def store(self):
                entered.set()
                release.wait(5)

        service = SessionsService()
        early, late = DelayedContext(), _Context()
        with ThreadPoolExecutor(max_workers=1) as pool:
            stale = pool.submit(service.start, early)
            try:
                self.assertTrue(entered.wait(5))
                service.start(late)
                bridge = service._bridge
            finally:
                release.set()
            stale.result(timeout=5)
        self.assertIs(service._bridge, bridge)
        self._assert_detached(early)
        self._assert_live(service, late)
        service.stop()
        self._assert_stopped(service, late)


if __name__ == "__main__":
    unittest.main()
