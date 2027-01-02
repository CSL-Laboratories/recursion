"""Cost and memory bounds of DaemonSessionsBridge: reads per status recompute, and runs kept after eviction."""

from __future__ import annotations

import itertools
import math
import threading
import time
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

    def row(self, run_id, started_at, state="ended"):
        """Like add, with started_at taken as it is."""
        self.add(run_id, state)
        self.rows[run_id]["started_at"] = started_at
        return dict(self.rows[run_id])

    def list(self):
        return [dict(row) for row in list(self.rows.values())]


def _bridge(**options):
    registry = _Registry()
    bridge = DaemonSessionsBridge(CrossFamilyOrchestrator(SessionStore(**options)), control_registry=registry)
    return bridge, bridge.orchestrator.store, registry


def _caps(runs, sessions, pruned=16):
    return mock.patch.multiple(
        bridge_mod, create=True, _MAX_TRACKED_RUNS=runs, _MAX_TRACKED_SESSIONS=sessions, _MAX_PRUNED_IDS=pruned)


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
        self.turn("run-249")
        self.bridge._recompute_session_status(SID)
        self.assertEqual(self.registry.gets, [])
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
        self.assertEqual(set(bridge._run_gen), set(bridge._run_states))
        self.assertEqual(set(bridge._run_starts), set(bridge._run_states))
        self.assertEqual(len(bridge._pruned) + len(bridge._run_states), 4200)
        kept = [record.session_id for record in store.list_sessions()[0]]
        bridge.refresh_from_registry()
        self.assertEqual([record.session_id for record in store.list_sessions()[0]], kept)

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


class NewRunTests(unittest.TestCase):
    """What a prune forgets stays forgotten, and no other run is taken for it."""

    def setUp(self):
        caps = _caps(16, 8)
        caps.start()
        self.addCleanup(caps.stop)
        self.bridge, self.store, self.registry = _bridge(max_terminal_sessions=2)

    def finish(self, count, start=None, prefix="run"):
        """Report runs that are first seen finished. Returns those that got no session."""
        lost = []
        for number in range(count):
            run_id = f"{prefix}-{number:05d}"
            at = float(number + 1) if start is None else start(number)
            self.bridge.sync_run_record(self.registry.row(run_id, at))
            if self.store.get_session(run_id) is None:
                lost.append(run_id)
        return lost

    def sessions(self):
        return [record.session_id for record in self.store.list_sessions()[0]]

    def test_no_new_run_is_dropped_whatever_its_start_time(self):
        clocks = {
            "constant": lambda _: 1000.0, "missing": lambda _: None, "inf": lambda _: math.inf, "nan": lambda _: math.nan,
            "bool": lambda _: True, "huge": lambda _: 10**400, "text": lambda _: "1000", "wall": lambda _: time.time(),
            "ticks": lambda number: 1000.0 + number // 50, "backwards": lambda number: 1000.0 - number / 100,
            "one_inf": lambda number: math.inf if number == 0 else float(number),
        }
        for name, clock in clocks.items():
            with self.subTest(clock=name):
                self.bridge, self.store, self.registry = _bridge(max_terminal_sessions=2)
                self.assertEqual(self.finish(16, clock), [])
                kept = self.sessions()
                for _ in range(3):
                    self.bridge.refresh_from_registry()
                self.assertEqual(self.sessions(), kept)
                self.assertEqual(self.finish(500, clock, "more"), [])
                kept = self.sessions()
                for _ in range(3):
                    self.bridge.refresh_from_registry()
                self.assertEqual(self.sessions(), kept)
                self.assertLessEqual(max(_sizes(self.bridge)), 17)
                self.assertLessEqual(len(self.bridge._pruned), 16)

    def test_start_times_that_are_no_finite_number_are_unknown(self):
        for value in (None, True, False, math.inf, -math.inf, math.nan, 10**400, "5", [5]):
            self.assertIsNone(bridge_mod._started_at({"started_at": value}), repr(value)[:20])
        self.assertEqual([bridge_mod._started_at({"started_at": value}) for value in (0, 7, 2.5)], [0.0, 7.0, 2.5])

    def test_runs_that_share_a_clock_tick_do_not_come_back(self):
        self.assertEqual(self.finish(300, lambda number: float(number // 3)), [])
        kept = self.sessions()
        for _ in range(3):
            self.bridge.refresh_from_registry()
        self.assertEqual(self.sessions(), kept)

    def test_an_earlier_start_than_the_pruned_runs_have_is_still_new(self):
        with _caps(16, 8, pruned=1000):
            self.finish(900, lambda number: 1000.0 + number)
            self.assertNotIn("run-00000", self.bridge._run_states)
            for run_id, at in (("run-concurrent", 1000.5), ("run-clock-stepped-back", 3.0)):
                self.bridge.sync_run_record(self.registry.row(run_id, at))
                self.assertEqual(self.store.get_session(run_id).status, "ended")
            self.assertEqual(self.bridge._pruned_filters, [])  # none is made while the ids kept suffice

    def spill(self, *runs):
        """Report runs, then enough later ones that the first are no longer among the ids kept."""
        for run_id, at in runs:
            self.bridge.sync_run_record(self.registry.row(run_id, at))
        self.assertEqual(self.finish(100, lambda number: 1000.0 + number, "later"), [])
        self.assertTrue({run_id for run_id, _ in runs}.isdisjoint({*self.bridge._pruned, *self.bridge._run_states}))

    def made(self, run_id, at):
        """Whether the bridge makes a session of this record."""
        self.bridge.sync_run_record(self.registry.row(run_id, at))
        return self.store.get_session(run_id) is not None

    def test_a_backdated_run_is_new_after_the_ids_kept_overflow(self):
        self.bridge.attach()
        self.assertEqual(self.finish(100, lambda number: 1000.0 + number), [])
        self.assertNotIn("run-00000", self.bridge._pruned)
        self.assertLessEqual(len(self.bridge._pruned), 16)
        self.assertTrue(self.made("new-backdated", 3.0))
        self.assertEqual(self.store.get_session("new-backdated").status, "ended")
        self.bridge.detach()
        self.registry.row("new-detached", 3.0)
        self.bridge.attach()
        self.assertIn("new-detached", self.sessions())
        self.assertEqual(self.store.get_session("new-detached").status, "ended")
        for _ in range(3):
            self.bridge.refresh_from_registry()
        self.assertEqual(sorted(self.sessions()), ["new-backdated", "new-detached"])

    def test_a_spilled_run_is_told_from_a_later_launch_under_its_id(self):
        self.spill(("run-reused", 1000.0), ("run-zero", -0.0), ("run-undated", None))
        for run_id, at in (("run-reused", 1000.0), ("run-reused", 1000), ("run-reused", None), ("run-zero", 0.0),
                           ("run-zero", -0.0), ("run-undated", None), ("run-undated", 5.0)):
            self.assertFalse(self.made(run_id, at), (run_id, at))
        for run_id in ("run-reused", "run-zero"):
            self.assertTrue(self.made(run_id, 3.0), run_id)
            self.assertEqual(self.store.get_session(run_id).status, "ended")

    def test_a_spilled_id_that_is_no_valid_utf8_breaks_neither_prune_nor_refresh(self):
        self.bridge._managed_runs["run-\ud800"] = ("subagent", "gone", "default")
        self.spill(("run-\ud800", 1.0))
        kept = self.sessions()
        self.bridge.refresh_from_registry()
        self.assertNotIn("run-\ud800", self.bridge._run_states)
        self.assertEqual(self.sessions(), kept)

    def test_the_filters_are_bounded_and_drop_the_oldest_first(self):
        tokens = [b"run-%d" % number for number in range(40)]
        with mock.patch.multiple(bridge_mod, _PRUNED_FILTER_SLICE_CAP=4, _PRUNED_FILTER_MAX_SLICES=2):
            for count, token in enumerate(tokens, 1):
                self.assertFalse(self.bridge._bloom_has_locked(token))
                self.bridge._bloom_add_locked(token)
                self.assertTrue(self.bridge._bloom_has_locked(token))
                self.assertEqual(len(self.bridge._pruned_filters), min((count + 3) // 4, 2))
        self.assertEqual([token for token in tokens if self.bridge._bloom_has_locked(token)], tokens[-8:])
        self.assertEqual({len(part) for part in self.bridge._pruned_filters}, {256 * 1024})
        self.assertNotEqual(self.bridge._bloom_bits(b"run"), _bridge()[0]._bloom_bits(b"run"))  # keyed per bridge

    def probes(self, run_id, state, at):
        """The bridge's answer on whether the record is of a pruned run, and the filter lookups it took."""
        with mock.patch.object(self.bridge, "_bloom_has_locked", wraps=self.bridge._bloom_has_locked) as lookup:
            return self.bridge._is_pruned_locked(run_id, state, at), lookup.call_count

    def test_full_filters_drop_no_new_run(self):
        self.bridge._bloom_key = bytes(16)  # the same filters on every run of this test
        slices, cap = bridge_mod._PRUNED_FILTER_MAX_SLICES, bridge_mod._PRUNED_FILTER_SLICE_CAP
        for number in range(slices * cap):
            self.bridge._bloom_add_locked(b"spilled-%d" % number)
        self.assertEqual((len(self.bridge._pruned_filters), self.bridge._pruned_filter_inserts), (slices, cap))
        self.assertTrue(self.bridge._bloom_has_locked(b"spilled-0"))  # the oldest slice is still there
        for has_undated in (False, True):
            self.bridge._pruned_has_undated = has_undated
            for state in ("ended", "running"):
                dropped = sum(self.bridge._is_pruned_locked(f"new-{number}", state, 1000.0 + number) for number in range(5000))
                self.assertEqual(dropped, 0, f"{dropped} of 5000 new {state} runs dropped, has_undated={has_undated}")

    def test_the_filter_parameters_keep_wrong_matches_below_one_in_a_million(self):
        bits, cap = bridge_mod._PRUNED_FILTER_BITS, bridge_mod._PRUNED_FILTER_SLICE_CAP
        rows = [self.bridge._bloom_bits(b"run-%d" % number) for number in range(200)]
        self.assertEqual((cap, {len(row) for row in rows}), (50_000, {12}))
        self.assertTrue(all(0 <= bit < bits for row in rows for bit in row))
        for column in zip(*rows):  # every position has hash bits of its own, over the whole slice
            self.assertGreater(len(set(column)), 190)
            self.assertGreater(max(column), bits // 2)
        self.assertEqual(1 << bridge_mod._PRUNED_FILTER_SHIFT, bits)
        self.assertLessEqual(bits // 8 * bridge_mod._PRUNED_FILTER_MAX_SLICES, 2 * 1024 * 1024)
        wrong = (1 - math.exp(-12 * cap / bits)) ** 12
        self.assertLess(2 * bridge_mod._PRUNED_FILTER_MAX_SLICES * wrong, 1e-6)

    def test_a_running_run_is_never_dropped_by_the_filters(self):
        everything = b"\xff" * (bridge_mod._PRUNED_FILTER_BITS // 8)
        self.bridge._pruned_filters = [bytearray(everything) for _ in range(bridge_mod._PRUNED_FILTER_MAX_SLICES)]
        for at in (5.0, None):
            self.assertEqual(self.probes("new-run", "running", at), (False, 0))
            for state in ("ended", "starting", "stop_pending"):  # each can be the record of a pruned run
                self.assertEqual(self.probes("new-run", state, at), (True, 1), (state, at))
        self.assertEqual(sum(self.bridge._is_pruned_locked(f"new-{number}", "running", 5.0) for number in range(5000)), 0)
        for number in range(20):
            self.registry.row(f"live-{number}", float(number), "running")
        self.bridge.refresh_from_registry()
        self.assertEqual({(rec.session_id, rec.status) for rec in self.store.list_sessions()[0]},
                         {(f"live-{number}", "active") for number in range(20)})
        self.bridge._pruned["run-kept"] = 5.0  # an id still kept is known for certain, so its state says nothing
        self.assertTrue(self.bridge._is_pruned_locked("run-kept", "running", 5.0))

    def test_undated_runs_are_looked_up_only_after_one_was_spilled(self):
        self.spill(("run-dated", 5.0))
        self.assertEqual(self.probes("new-run", "ended", 7.0), (False, 1))
        self.assertEqual(self.probes("run-dated", "ended", 5.0), (True, 1))
        self.assertFalse(self.bridge._pruned_has_undated)
        self.bridge.sync_run_record(self.registry.row("run-undated", None))
        self.assertEqual(self.finish(100, lambda number: 2000.0 + number, "last"), [])
        self.assertNotIn("run-undated", self.bridge._pruned)
        self.assertTrue(self.bridge._pruned_has_undated)
        self.assertEqual(self.probes("new-run", "ended", 7.0), (False, 2))
        for at in (None, 5.0):
            self.assertFalse(self.made("run-undated", at), at)

    def test_an_id_pruned_again_is_spilled_after_the_ids_pruned_before_it(self):
        with _caps(16, 8, pruned=1000):
            self.finish(60)
            before = list(self.bridge._pruned)
            again = before[0]
            self.assertTrue(self.made(again, 5000.0))
            self.finish(60, lambda number: 6000.0 + number, "more")
            order = list(self.bridge._pruned)
            self.assertEqual(self.bridge._pruned[again], 5000.0)
        place = order.index(again)
        self.assertEqual(order[:len(before) - 1], before[1:])
        self.assertGreaterEqual(place, len(before) - 1)
        with _caps(16, 8, pruned=len(order) - place):
            self.bridge._trim_pruned_locked()
        self.assertEqual(list(self.bridge._pruned), order[place:])

    def test_a_trim_up_to_the_cap_does_not_go_through_the_ids(self):
        class Ids(dict):
            walks = 0

            def __iter__(self):
                self.walks += 1
                return super().__iter__()

        self.bridge._pruned = ids = Ids((f"run-{number}", float(number)) for number in range(16))
        self.bridge._trim_pruned_locked()
        self.assertEqual((ids.walks, len(ids), self.bridge._pruned_filters), (0, 16, []))
        ids["run-16"] = 16.0
        self.bridge._trim_pruned_locked()
        self.assertEqual((ids.walks, len(ids), "run-0" in ids, len(self.bridge._pruned_filters)), (1, 16, False, 1))

    def test_a_live_start_and_a_session_the_store_has_are_never_dropped(self):
        self.finish(100)
        for code, state in (("start_failed", "start_failed"), ("start_unconfirmed", "ended"), ("started", "ended")):
            for at in (100.0, 1.0):
                run_id = f"run-{code}-{at}"
                self.bridge.on_run_event("run.start", {"prompt": "p"}, {"code": code, "run": self.registry.row(run_id, at, state)})
                self.assertEqual(self.store.get_session(run_id).status, "ended")
        self.store.create_session(engine="codex", session_id="run-made", thread_id="run-made")
        self.bridge.sync_run_record(self.registry.row("run-made", 1.0))
        self.assertEqual(self.store.get_session("run-made").status, "ended")
        self.assertEqual(self.bridge.session_run_ids("run-made"), ["run-made"])

    def test_pruning_runs_that_had_no_session_says_nothing_of_other_runs(self):
        self.bridge.sync_run_record(self.registry.row("run-live", 50.0, "running"))
        for number in range(40):
            self.bridge.on_run_event("run.stop", {"run_id": f"stray-{number}"}, {"code": "ended"})
        self.assertNotIn("stray-0", self.bridge._run_states)
        for run_id, at in (("run-new", 10.0), ("stray-0", 11.0)):
            self.bridge.sync_run_record(self.registry.row(run_id, at))
            self.assertEqual(self.store.get_session(run_id).status, "ended")

    def test_a_forgotten_run_stopped_again_does_not_come_back(self):
        self.finish(20)
        self.bridge.on_run_event("run.stop", {"run_id": "run-00000"}, {"code": "ended"})
        self.finish(20, lambda number: 100.0 + number, "more")
        self.assertNotIn("run-00000", self.bridge._run_states)
        self.bridge.refresh_from_registry("run-00000")
        self.assertIsNone(self.store.get_session("run-00000"))

    def test_runs_of_an_unknown_engine_are_not_tracked(self):
        for number, state in itertools.product(range(50), ("running", "ended")):
            self.bridge.sync_run_record({**self.registry.add(f"run-{number}-{state}", state), "engine": "mystery"})
        self.assertEqual((_sizes(self.bridge), self.sessions()), ((0, 0, 0), []))

    def test_a_session_id_used_again_during_a_prune_keeps_its_runs(self):
        with _caps(100, 100):
            self.finish(6)
        evicted, get_session, reused = "run-00000", self.store.get_session, []

        def reuse():
            self.store.create_session(engine="codex", session_id=evicted, thread_id=evicted)
            self.bridge.sync_run_record(self.registry.add(evicted, "running"), allow_reset=True)
            self.bridge.sync_run_record(self.registry.add(evicted))

        def asked(session_id):
            found = get_session(session_id)
            if session_id == evicted and not reused:
                reused.append(found)
                thread = threading.Thread(target=reuse, daemon=True)
                thread.start()
                thread.join(WAIT_S)
                self.assertFalse(thread.is_alive())
            return found

        with _caps(4, 2), mock.patch.object(self.store, "get_session", side_effect=asked):
            self.bridge._prune_evicted_terminal()
        self.assertEqual((reused, get_session(evicted).status), ([None], "ended"))
        self.assertEqual(self.bridge.session_run_ids(evicted), [evicted])
        self.assertEqual(self.bridge._managed_runs.get(evicted), ("session", evicted, "default"))
        self.assertEqual(self.bridge._run_states.get(evicted), "ended")
        self.assertNotIn("run-00001", self.bridge._run_states)

    def test_an_aborted_turn_of_unconfirmed_start_does_not_become_a_session(self):
        for listed, state in ((True, "stopped"), (True, "starting"), (False, "stopped")):
            with self.subTest(listed=listed, state=state), _caps(16, 1000):
                _, self.store, self.registry = _bridge(max_terminal_sessions=2)
                answers = {"run.start": {"code": "start_unconfirmed", "run_id": "run-turn"}, "run.stop": {"code": "stopped"}}
                control = mock.Mock(spec=["call"], call=lambda method, _params: answers[method])
                self.bridge = DaemonSessionsBridge(
                    CrossFamilyOrchestrator(self.store), control=control, control_registry=self.registry)
                self.store.create_session(engine="codex", session_id=SID, thread_id=TID)
                turn = self.bridge.start_turn_run({"session_id": SID, "engine": "codex", "prompt": "p"})
                if listed:
                    self.registry.row("run-turn", 1e6, state)
                turn["abort"]()
                self.assertEqual(self.finish(100), [])
                tracked = "run-turn" in self.bridge._managed_runs
                self.registry.row("run-turn", 1e6, state)
                for _ in range(2):
                    self.bridge.refresh_from_registry()
                    self.bridge.refresh_from_registry("run-turn")
                self.assertIsNone(self.store.get_session("run-turn"))
                self.assertEqual((self.store.get_session(SID).status, tracked), ("active", not listed))

    def test_a_batch_inside_a_batch_does_not_prune(self):
        sync, seen = self.bridge.sync_run_record, []
        outer, inner = ([self.registry.add(f"{name}-{number}") for number in range(20)] for name in ("outer", "inner"))

        def nesting(run, **options):
            sync(run, **options)
            if run["run_id"] == "outer-9":
                self.bridge._sync_batch(inner)
            seen.append(len(self.bridge._run_states))

        with mock.patch.object(self.bridge, "sync_run_record", side_effect=nesting):
            self.bridge._sync_batch(outer)
        self.assertEqual((seen, max(seen)), (sorted(seen), 40))
        self.assertLessEqual(max(_sizes(self.bridge)), 8)


class ModuleSizeTests(unittest.TestCase):
    def test_the_bridge_stays_under_its_line_ceiling(self):
        self.assertLessEqual(len(Path(bridge_mod.__file__).read_text(encoding="utf-8").splitlines()), 798)


if __name__ == "__main__":
    unittest.main()
