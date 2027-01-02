"""Cost and memory bounds of DaemonSessionsBridge: reads per status recompute, and runs kept after eviction."""

from __future__ import annotations

import itertools
import threading
import unittest
from pathlib import Path
from unittest import mock

from recursion_core.sessions import CrossFamilyOrchestrator, SessionStore
from recursion_core.sessions import _daemon_bridge as bridge_mod
from recursion_core.sessions._daemon_bridge import DaemonSessionsBridge

SID, TID, WAIT_S = "ses-root", "thr-root", 60


class _Registry:
    """A control registry that, like the daemon's, never forgets a run. Counts its reads."""

    def __init__(self):
        self.rows, self.gets, self._starts = {}, [], itertools.count(1)

    def add(self, run_id, state="ended", started_at=None):
        known = self.rows.get(run_id, {"started_at": float(next(self._starts))})["started_at"]
        self.rows[run_id] = {"run_id": run_id, "tenant": "default", "engine": "codex", "state": state,
                             "started_at": known if started_at is None else started_at}
        return dict(self.rows[run_id])

    def get(self, run_id):
        self.gets.append(run_id)
        row = self.rows.get(run_id)
        return dict(row) if row is not None else None

    def list(self):
        return [dict(row) for row in list(self.rows.values())]


def _bridge(**options):
    registry = _Registry()
    bridge = DaemonSessionsBridge(CrossFamilyOrchestrator(SessionStore(**options)), control_registry=registry)
    return bridge, bridge.orchestrator.store, registry


def _caps(runs, sessions):
    return mock.patch.multiple(bridge_mod, create=True, _MAX_TRACKED_RUNS=runs, _MAX_TRACKED_SESSIONS=sessions)


def _sizes(bridge):
    return len(bridge._managed_runs), len(bridge._run_states), len(bridge._session_runs)


class RecomputeCostTests(unittest.TestCase):
    def setUp(self):
        self.bridge, self.store, self.registry = _bridge()
        self.store.create_session(engine="codex", session_id=SID, thread_id=TID)

    def turn(self, run_id, state="ended"):
        self.bridge._managed_runs[run_id] = ("session_turn", SID, "default")
        self.bridge._session_runs.setdefault(SID, []).append(run_id)
        self.bridge.sync_run_record(self.registry.add(run_id, state))

    def test_finished_turns_are_not_read_again(self):
        for number in range(249):
            self.turn(f"run-{number}")
        before = len(self.registry.gets)
        self.turn("run-249")
        self.bridge._recompute_session_status(SID)
        self.assertLessEqual(len(self.registry.gets) - before, 5)
        self.assertLessEqual(before, 250)
        self.assertEqual(self.store.get_session(SID).status, "ended")

    def test_an_active_earlier_turn_is_still_read(self):
        self.turn("run-live", "running")
        self.turn("run-done")
        self.assertEqual((set(self.registry.gets), self.store.get_session(SID).status), ({"run-live"}, "active"))
        self.registry.add("run-live", "stopped")
        self.bridge._recompute_session_status(SID)
        self.assertEqual(self.store.get_session(SID).status, "stopped")
        reads = len(self.registry.gets)
        self.bridge._recompute_session_status(SID)
        self.assertEqual(len(self.registry.gets), reads)

    def test_the_status_of_every_mix_of_runs(self):
        for states, child, status in (
            (("ended", "ended"), False, "ended"), (("ended", "stopped"), False, "stopped"),
            (("failed", "lost_reboot"), False, "ended"), (("ended", "running"), False, "active"),
            (("stopped", "stop_pending"), False, "stopping"), (("ended", "ended"), True, "active"),
            (("ended", "stopped"), True, "stopping"),
        ):
            with self.subTest(states=states, child=child):
                self.setUp()
                if child:
                    self.store.register_subagent(
                        parent_run_id=SID, parent_thread_id=TID, target_engine="grok", role="r", prompt="p")
                for number, state in enumerate(states):
                    self.turn(f"run-{number}", state)
                self.assertEqual(self.store.get_session(SID).status, status)


class RetentionTests(unittest.TestCase):
    def finish(self, bridge, registry, count, prefix="run"):
        for number in range(count):
            bridge.sync_run_record(registry.add(f"{prefix}-{number:05d}"))

    def test_evicted_sessions_are_forgotten_at_the_real_caps(self):
        bridge, store, registry = _bridge(max_terminal_sessions=64)
        bridge.attach()
        self.finish(bridge, registry, 4200)
        self.assertLessEqual(max(_sizes(bridge)), 2048 + 1)
        for record in store.list_sessions()[0]:
            self.assertEqual(bridge.session_run_ids(record.session_id), [record.session_id])
            self.assertEqual(bridge._run_states[record.session_id], "ended")

    def test_what_is_live_pending_or_kept_by_the_store_stays(self):
        with _caps(16, 8):
            bridge, store, registry = _bridge(max_terminal_sessions=2)
            bridge.sync_run_record(registry.add("run-live", "running"))
            child = store.register_subagent(
                parent_run_id="run-live", parent_thread_id="run-live", target_engine="grok", role="r", prompt="p")
            kept = {
                "run-child": ("subagent", child.subagent_id, "default"),
                "run-aborted": ("aborted_turn", "ses-gone", "default"),
                "run-turn": ("session_turn", "ses-pending", "default"),
                "run-issued": ("session_turn", "ses-issued", "default"),
            }
            bridge._managed_runs.update(kept)
            bridge._managed_runs["run-old-child"] = ("subagent", "sub-gone", "default")
            bridge._run_states.update(dict.fromkeys((*kept, "run-old-child", "run-unmapped"), "ended"))
            bridge._session_runs.update({"ses-pending": ["run-turn"], "ses-issued": ["run-issued"]})
            bridge._pending_turn_sessions["ses-pending"] = 1
            bridge._pending_aborted_runs["ses-gone"] = ["run-aborted"]
            bridge._issued_keys["key"] = kept["run-issued"]
            self.finish(bridge, registry, 100)
            self.assertLessEqual(max(_sizes(bridge)), 17)
            self.assertEqual({run_id: bridge._managed_runs.get(run_id) for run_id in kept}, kept)
            self.assertEqual(bridge._run_states["run-live"], "running")
            self.assertEqual(bridge._session_runs["ses-pending"], ["run-turn"])
            for run_id in ("run-old-child", "run-unmapped", "run-00000"):
                self.assertNotIn(run_id, bridge._managed_runs)
                self.assertNotIn(run_id, bridge._run_states)
            before = dict(bridge._managed_runs), dict(bridge._run_states), dict(bridge._session_runs)
            bridge._attached = True
            bridge.detach()
            self.assertEqual((bridge._managed_runs, bridge._run_states, bridge._session_runs), before)

    def test_a_forgotten_run_the_registry_still_lists_does_not_come_back(self):
        with _caps(16, 8):
            bridge, store, registry = _bridge(max_terminal_sessions=2)
            for run_id, owner in (("run-child", "subagent"), ("run-abort", "aborted_turn")):
                bridge._managed_runs[run_id] = (owner, "gone", "default")
                bridge.sync_run_record(registry.add(run_id))
            self.finish(bridge, registry, 100)
            kept = [rec.session_id for rec in store.list_sessions()[0]]
            self.assertEqual(kept, ["run-00098", "run-00099"])
            sizes = _sizes(bridge)
            for _ in range(3):
                bridge.refresh_from_registry()
                bridge.refresh_from_registry("run-child")
                bridge.on_run_event("run.list", {}, {"runs": registry.list()})
            self.assertEqual(([rec.session_id for rec in store.list_sessions()[0]], _sizes(bridge)), (kept, sizes))
            registry.add("run-later")  # started after the last prune, so it is new though first seen finished
            bridge.refresh_from_registry()
            self.assertEqual(store.get_session("run-later").status, "ended")

    def test_hydration_past_the_caps_keeps_the_latest_sessions(self):
        with _caps(16, 8):
            bridge, store, registry = _bridge(max_terminal_sessions=2)
            for number in range(100):
                registry.add(f"run-{number:05d}", started_at=float(100 - number))
            bridge.attach()
            self.assertEqual([rec.session_id for rec in store.list_sessions()[0]], ["run-00000", "run-00001"])
            self.assertLessEqual(max(_sizes(bridge)), 8)

    def test_runs_that_cannot_be_forgotten_are_not_scanned_on_every_update(self):
        with _caps(16, 8):
            bridge, store, registry = _bridge(max_terminal_sessions=1000)
            with mock.patch.object(store, "get_session", wraps=store.get_session) as reads:
                self.finish(bridge, registry, 400)
            self.assertEqual(_sizes(bridge), (400, 400, 400))
            self.assertLess(reads.call_count, 400 * 30)  # a scan per update is about 160,000

    def test_concurrent_updates_eviction_and_pruning(self):
        with _caps(32, 16):
            bridge, store, registry = _bridge(max_terminal_sessions=4)
            bridge.sync_run_record(registry.add("run-live", "running"))
            workers, failed = 8, []
            barrier = threading.Barrier(workers)

            def work(number):
                try:
                    barrier.wait(WAIT_S)
                    for step in range(150):
                        run_id = f"run-{number}-{step}"
                        bridge.sync_run_record(registry.add(run_id, "running"), allow_reset=True)
                        bridge.sync_run_record(registry.add(run_id))
                        bridge._recompute_session_status(f"run-{(number + 1) % workers}-{step}")
                        bridge._recompute_session_status("run-live")
                        bridge._prune_evicted_terminal()
                except BaseException as exc:  # noqa: BLE001 - reported by the test's own thread
                    failed.append(exc)

            threads = [threading.Thread(target=work, args=(number,), daemon=True) for number in range(workers)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(WAIT_S)
            self.assertEqual((failed, any(thread.is_alive() for thread in threads)), ([], False))
            self.finish(bridge, registry, 40, prefix="last")
            self.assertLessEqual(max(_sizes(bridge)), 33)
            self.assertEqual((bridge._run_states["run-live"], store.get_session("run-live").status), ("running", "active"))


class ModuleSizeTests(unittest.TestCase):
    def test_the_bridge_stays_under_its_line_ceiling(self):
        self.assertLessEqual(len(Path(bridge_mod.__file__).read_text(encoding="utf-8").splitlines()), 798)


if __name__ == "__main__":
    unittest.main()
