"""Contracts of the daemon supervisor, its run registries, shutdown order, endpoint policy and locks.

Every case runs on every host: managers, stores and Win32 calls are stand-ins, and every thread is joined.
"""
from __future__ import annotations

import dataclasses
import logging
import os
import socket
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace as NS
from unittest import mock

from recursion_core import daemon
from recursion_core.control import hooks as control_hooks
from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN, StaleGeneration, StopUnattested
from recursion_core.daemon import Daemon, Run, UnitNotLoaded, _compose_lifecycle as lifecycle, _crossos_killtree as killtree
from recursion_core.daemon._crossos_daemon import CrossOSDaemon
from recursion_core.daemon._crossos_registry import CrossOSExitReconciler, CrossOSObservedRow
from recursion_core.daemon._local_endpoint import win32_acquire_endpoint_lock
from recursion_core.daemon._mcp_endpoint import RunLineageStore
from recursion_core.daemon._mcp_grants import RunCallerGrantStore
from recursion_core.daemon.crossos_runtime import CrossOSDaemonRuntime
from recursion_core.win32 import paths as wpaths

BASE = os.path.join(os.path.abspath(os.sep), "w4u-dsup-absent")  # never created
WAIT_S = 20.0
TrackedRun = killtree.TrackedRun


class Boom(Exception): """An injected fault."""


def unit(run_id):
    return f"recursion-run-{run_id}.service"


def stub(trace, name, *methods, fail=(), **attrs):
    """An object whose ``methods`` only log ``name.method``, and raise ``Boom`` when listed in ``fail``."""
    def make(label):
        def call(*_args, **kwargs):
            trace.append(label + (" keeping the lock" if kwargs.get("release_lock") is False else ""))
            if label in fail:
                raise Boom(label)
        return call
    return NS(**{method: make(f"{name}.{method}") for method in methods}, **attrs)


def outcome(call, *args, **kwargs):
    """The answer of ``call``, or ``Type: words`` of what it raised, so a wrong refusal is a failed assertion."""
    try:
        return call(*args, **kwargs)
    except Exception as exc:  # noqa: BLE001
        return f"{type(exc).__name__}: {exc}"


class Window:
    """A spot inside a critical section: the first visitor lingers, so an unlocked second one is seen beside it."""
    def __init__(self):
        self.inside, self.seen, self.crowd = [], [], threading.Event()

    def visit(self):
        self.inside.append(1)
        self.seen.append(len(self.inside))
        self.crowd.wait(0.25 if self.seen[-1] == 1 else 0)
        self.crowd.set()
        self.inside.pop()


class ContractCase(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        before = set(threading.enumerate())
        self.addCleanup(lambda: self.assertLessEqual(set(threading.enumerate()), before, "a thread was left"))
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)

        def refuse(*_args, **_kwargs):
            raise AssertionError("a real socket or subprocess was made")
        self.enterContext(mock.patch.object(daemon, "require_posix", lambda: None))
        for owner, name in ((socket, "socket"), (subprocess, "Popen")):
            self.enterContext(mock.patch.object(owner, name, type(name, (getattr(owner, name),), {"__init__": refuse})))

    def contend(self, count, work):
        """``work(i)`` on ``count`` threads released together; every one must return."""
        gate, out, bad = threading.Barrier(count), [None] * count, []

        def body(index):
            try:
                gate.wait(WAIT_S)
                out[index] = work(index)
            except BaseException as exc:  # noqa: BLE001
                bad.append(repr(exc))
        threads = [threading.Thread(target=body, args=(i,), daemon=True) for i in range(count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(WAIT_S)
        self.assertEqual(([], 0), (bad, sum(thread.is_alive() for thread in threads)))
        return out


class World:
    """The run registry and the service manager in one scripted stand-in; an exception in a script is raised."""
    def __init__(self):
        self.trace, self.rows, self.seen, self.walks, self.owned = [], {}, {}, {}, set()
        self.identity, self.attested, self.on_stop = (False, None), True, lambda: None
        self.start_result = self.stop_result = None

    def log(self, text, result=None):
        self.trace.append(text)
        if isinstance(result, BaseException):
            raise result
        return result

    def seed(self, run_id, state="running", stop=False, boot="boot-1"):
        self.rows[run_id] = Run(run_id, unit(run_id), stop, state, boot, "")
        return self.rows[run_id]

    def change(self, step, run_id, **values):
        self.log(f"{step} {run_id}")
        self.rows[run_id] = dataclasses.replace(self.rows[run_id], **values)

    def add(self, run_id, boot): return self.log(f"add {run_id}") or self.seed(run_id, "starting", boot=boot)
    def request_stop(self, run_id): self.change("intent", run_id, stop_requested=True)
    def state(self, run_id, value, detail=""): self.change(f"row {value}", run_id, state=value, detail=detail)
    def stop(self, name): return self.on_stop() or self.log(f"stop {name}", self.stop_result)
    def get(self, run_id): return self.rows[run_id]
    def all(self): return [self.rows[key] for key in sorted(self.rows)]
    def control_identity(self, _run_id): return self.identity
    def close(self): self.log("registry closed")
    def start(self, name, _argv): self.log(f"start {name}", self.start_result)
    def observe(self, name): return self.log(f"observe {name}", self.seen.get(name, "gone"))
    def recorded_cgroup_clear(self, _name, path): return self.log(f"walk {path}", self.walks.get(path, True))
    def processes_gone(self, _name): return self.log("attest", self.attested)
    def owned_units(self): return self.log("list", self.owned)


class SupervisorTests(ContractCase):
    def make(self, **seed):
        self.now, self.boot, self.w = 0.0, "boot-1", World()
        if seed:
            self.w.seed("r", **seed)
        return Daemon(self.w, self.w, boot_id=lambda: self.boot, clock=lambda: self.now)

    def steps(self, word):
        return [step for step in self.w.trace if step.startswith(word)]

    def test_start_records_the_run_first_and_a_failed_launch_is_unknown_not_ended(self):
        d, self.boot = self.make(), None
        self.assertEqual((True, []), ("boot_id unreadable" in str(outcome(d.start, "r", [])), self.w.trace))
        self.boot, self.w.seen = "boot-1", {unit("r"): "running", unit("g"): Boom("observe too")}
        self.assertEqual("running", d.start("r", []).state)
        self.assertEqual(["add r", f"start {unit('r')}"], self.w.trace[:2])
        self.w.start_result = Boom("no bus")
        for run_id, row in (("f", ("unknown", "launch error: Boom")), ("g", ("starting", ""))):
            self.assertEqual("Boom: no bus", outcome(d.start, run_id, []))  # the launch error is the one told
            self.assertEqual(row, (self.w.rows[run_id].state, self.w.rows[run_id].detail))

    def test_a_stop_ends_a_run_only_on_attested_evidence(self):
        held, alive = "the recorded cgroup still holds a process", "process still alive; termination not attested"
        lost, cg = UnitNotLoaded(unit("r")), (True, "/cg/r")
        cases = (  # stop, observed, control identity, walk, attested -> state, detail
            (None, "gone", (False, None), True, True, "terminated", ""),
            (lost, "gone", (False, None), True, True, "terminated", "stop: unit not loaded, unit gone"),
            (None, "gone", (True, None), True, True, "unknown", daemon.CGROUP_UNRECORDED),
            (None, "gone", cg, True, True, "terminated", ""),
            (None, "gone", cg, False, True, "stopping", "unit gone; " + held),
            (None, "gone", cg, None, True, "unknown", daemon.CGROUP_UNREAD),
            (None, "gone", cg, Boom("walk"), True, "unknown", daemon.CGROUP_UNREAD),
            (None, "gone", (1, None), True, True, "unknown", daemon.CGROUP_UNREAD),
            (None, "empty", cg, False, True, "stopping", held),
            (None, "empty", cg, None, True, "stopping", "the recorded cgroup could not be read"),
            (None, "running", cg, True, True, "stopping", ""),
            (None, "gone", cg, True, 1, "stopping", alive),
            (None, "gone", cg, True, Boom("ps"), "stopping", alive),
            (OSError("bus"), "gone", cg, True, True, "unknown", "OSError: bus"))
        for case in cases:
            d, (stop, observed, self.w.identity, walk, self.w.attested, state, detail) = self.make(state="running"), case
            self.w.stop_result, self.w.seen, self.w.walks = stop, {unit("r"): observed}, {"/cg/r": walk}
            row = d.stop("r")
            self.assertEqual((state, detail), (row.state, row.detail), case)
            self.assertEqual(["intent r", f"stop {unit('r')}"], self.w.trace[:2])  # durable before it is sent

    def test_every_known_cgroup_is_walked_and_only_under_a_recorded_stop(self):
        d = self.make(state="running")
        self.w.identity, self.w.walks = (True, "/cg/a"), {"/cg/a": None, "/cg/b": False}
        self.assertEqual((None, []), (d.cgroup_clear("r", "/cg/b"), self.w.trace))
        self.assertEqual("stopping", d.stop("r", cgroup="/cg/b").state)  # one live process outweighs an unread path
        self.assertEqual([None, None, False], [d.cgroup_clear("r", path) for path in (None, "/cg/a", "/cg/b")])
        self.assertEqual(["walk /cg/a", "walk /cg/b", "walk /cg/a", "walk /cg/a", "walk /cg/b"], self.steps("walk"))

    def test_without_a_stop_a_missing_unit_is_never_ended_and_an_unchanged_row_is_not_written(self):
        for observed, attested, state in (("running", True, "running"), ("gone", True, "unknown"), ("odd", True, "unknown"),
                                          ("empty", True, "terminated"), ("empty", False, "unknown"),
                                          (OSError("bus"), True, "unknown")):
            d = self.make(state="starting")
            self.w.seen, self.w.attested = {unit("r"): observed}, attested
            self.assertEqual([state, state], [d.reconcile("r").state for _ in range(2)], observed)
            self.assertEqual(([f"row {state} r"], []), (self.steps("row"), self.steps("stop")), observed)

    def test_a_failed_stop_is_resent_on_a_doubling_capped_wait_but_an_operator_stop_always_goes_out(self):
        d, sent = self.make(state="running", stop=True), []
        self.w.stop_result, self.w.seen = subprocess.SubprocessError("hung"), {unit("r"): "running"}
        self.w.on_stop = lambda: sent.append(int(self.now))
        for tick in range(0, 2200, 10):
            self.now = float(tick)
            d.sweep()
        self.assertEqual([30, 60, 120, 240, 480, 600, 600], [b - a for a, b in zip(sent, sent[1:])])
        self.w.stop_result = None
        d.stop("r")
        d.reconcile("r")  # the success dropped the wait
        self.assertEqual([2190, 2190], sent[8:])

    def test_a_reboot_or_a_terminal_row_never_reaches_the_service_manager(self):
        for row_boot, boot, state, detail in (("boot-0", "boot-1", "lost_reboot", "started in boot boot-0; not relaunched"),
                                              ("boot-1", None, "unknown", "OSError: boot_id unreadable")):
            d, self.boot = self.make(state="stopping", stop=True, boot=row_boot), boot
            row = [d.reconcile("r") for _ in range(2)][1]
            self.assertEqual((state, detail, [f"row {state} r"]), (row.state, row.detail, self.w.trace))

    def test_a_sweep_stops_only_reserved_orphans_and_outlives_each_failure(self):
        d = self.make()
        for run_id, state in (("a", "running"), ("b", "terminated"), ("c", "running"), ("d", "starting")):
            self.w.seed(run_id, state)
        self.w.seen = {unit("a"): Boom("odd manager"), unit("c"): "running", unit("d"): "running"}
        self.w.owned = {unit("a"), unit("b"), unit("ghost"), "sshd.service", unit("x y"), "x" + unit("z")}
        self.w.stop_result = OSError("bus")
        self.assertEqual(["running", "terminated", "running", "running"], [getattr(row, "state", row) for row in outcome(d.sweep)])
        self.assertEqual([f"stop {unit('b')}", f"stop {unit('ghost')}"], self.steps("stop"))
        self.w.owned = OSError("bus")
        self.assertEqual((4, 2), (len(outcome(d.sweep)), len(self.steps("stop"))))

    def test_close_waits_for_the_call_in_flight_then_refuses_everything_and_stops_no_unit(self):
        d, parked, go = self.make(state="running"), threading.Event(), threading.Event()
        self.w.on_stop = lambda: parked.set() or not go.wait(WAIT_S)

        def work(index):
            if index:
                return d.stop("r").state
            parked.wait(WAIT_S)
            closer = threading.Thread(target=d.close, daemon=True)
            closer.start()
            closer.join(0.1)  # an unlocked close would be through by now
            early = "registry closed" in self.w.trace
            go.set()
            closer.join(WAIT_S)
            return early
        self.assertEqual([False, "terminated"], self.contend(2, work))
        self.assertEqual("registry closed", self.w.trace.pop())
        self.w.trace.clear()
        for call in (lambda: d.start("n", []), lambda: d.stop("r"), lambda: d.reconcile("r"), d.sweep,
                     lambda: d.cgroup_clear("r", "/cg")):
            self.assertEqual("RuntimeError: Daemon closed", outcome(call))
        self.assertEqual([], self.w.trace)


class KillTreeTests(ContractCase):
    def track(self, tree, run_id="r", alive=lambda: True, **over):
        entry = TrackedRun(run_id, "/cg", is_alive_fn=alive, **{"terminate_fn": lambda: None, **over})
        tree.register(entry)
        return entry

    def test_a_cgroup_belongs_to_one_run_for_good_and_one_live_entry_at_a_time(self):
        tree, twice = killtree.CrossOSKillTree(), "ValueError: duplicate_cgroup:/cg"
        tree.reserve_cgroup_owner("/cg", "r")
        tree.reserve_cgroup_owner("/cg", "late")  # the first owner stays
        self.assertEqual(twice, outcome(self.track, tree, "late"))
        self.assertEqual((False, True), (tree.is_retired_cgroup("/cg", "r"), tree.is_retired_cgroup("/cg", "late")))
        entry = self.track(tree)
        self.assertEqual((False, twice), (tree.is_retired_cgroup("/cg", "late"), outcome(self.track, tree)))
        entry.confirmed_empty = True
        self.assertIsInstance(outcome(self.track, tree), TrackedRun)
        tree.unregister("/cg", run_id="late")
        self.assertEqual(POPULATED, tree.confirm("/cg", 0))
        tree.unregister("/cg", run_id="r")
        self.assertEqual(UNKNOWN, tree.confirm("/cg", 0))
        self.assertIsInstance(outcome(self.track, tree, "late"), TrackedRun)

    def test_stop_is_marked_before_the_signal_and_a_pending_poll_leaves_a_confirm_alone(self):
        tree, log, life = killtree.CrossOSKillTree(), [], [False]
        entry = self.track(tree, alive=lambda: life[0], terminate_fn=lambda: log.append(entry.stop_requested),
                           on_exit=lambda: log.append("exit"))
        self.assertEqual("LookupError: untracked_cgroup:/no", outcome(tree.request_stop, "/no"))
        self.assertEqual((False, None), tree.poll_pending_stop("/cg"))  # nobody asked for a stop
        life[0] = True
        tree.request_stop("/cg")
        self.assertEqual(([True], POPULATED), (log, tree.confirm("/cg", 0)))
        life[0], entry.confirm_in_flight = False, 1
        self.assertEqual((False, None), tree.poll_pending_stop("/cg"))
        entry.confirm_in_flight = 0
        self.assertEqual((True, None), tree.poll_pending_stop("/cg"))
        tree.request_stop("/cg")
        self.assertEqual(([True, "exit"], EMPTY), (log, tree.confirm("/cg", 0)))
        tree = killtree.CrossOSKillTree()
        entry = self.track(tree, alive=lambda: False, crash_unverified_tree=True, stop_requested=True)
        self.assertEqual((UNKNOWN, (False, None), False),  # adopted after a crash: never attested empty
                         (tree.confirm("/cg", 0), tree.poll_pending_stop("/cg"), entry.confirmed_empty))

    def test_contending_finalizers_end_a_run_exactly_once(self):
        exits = []
        for _ in range(20):
            tree = killtree.CrossOSKillTree()
            entry = self.track(tree, on_exit=lambda: exits.append(1))
            self.assertEqual(1, sum(self.contend(8, lambda _i: tree._finalize_empty(entry))))
        self.assertEqual(20, len(exits))


class Store:
    """The durable run registry's metadata and compare-and-swap surface, in memory."""
    def __init__(self, *records):
        self.trace, self.meta, self.window, self.put_errors = [], {}, Window(), []
        self.records = {rec["run_id"]: rec for rec in records}

    def get_meta_observed(self, run_id):
        row = self.meta.get(run_id, {}).get("observed")
        self.window.visit()  # between the read and whatever the caller decides on it
        return CrossOSObservedRow(**row) if row else None

    def _save(self, run_id, **values):
        self.meta.setdefault(run_id, {}).update({k: v for k, v in values.items() if v is not None})
        self.trace.append(f"save {run_id} {values['observed']['state']} stop={values['observed'].get('stop_requested', False)}")

    def put(self, record):
        if self.put_errors:
            raise self.put_errors.pop(0)
        self.records[record["run_id"]] = record
        return record

    save_process_meta = save_observation = _save

    def get_meta_field(self, run_id, field): return self.meta.get(run_id, {}).get(field)
    def get(self, run_id): return self.records.get(run_id)


class CrossOSRegistryTests(ContractCase):
    def bind(self, *records):
        self.store, self.tree, d = Store(*records), killtree.CrossOSKillTree(), CrossOSDaemon()
        d.bind(self.store, self.tree, None)
        return d

    def reconciler(self, *records):
        self.bind(*records)
        self.told = []
        return CrossOSExitReconciler(self.store, self.tree, NS(
            record_result_and_notify=lambda _run_id, result: self.told.append(result)))

    def test_one_id_is_added_once_and_a_stop_is_stored_before_the_signal(self):
        d = self.bind()
        rows = self.contend(6, lambda i: d.registry.add("r", "boot", unit=f"/cg/{i}"))
        self.assertEqual((1, 1, ["save r starting stop=False"]), (len(set(rows)), max(self.store.window.seen), self.store.trace))
        self.assertEqual("ValueError: run_id", outcome(d.start, "../r"))
        self.assertEqual("RuntimeError: daemon_unbound", outcome(CrossOSDaemon().stop, "r"))
        for answer, state in ((EMPTY, "terminated"), (POPULATED, "starting"), (UNKNOWN, "starting")):
            d = self.bind()
            d.start("r", unit="/cg")
            self.tree.register(TrackedRun("r", "/cg", terminate_fn=lambda: self.store.trace.append("signal")))
            with mock.patch.object(self.tree, "confirm", lambda _group, _timeout: answer):
                row = d.stop("r")
            self.assertEqual((state, True), (row.state, row.stop_requested), answer)
            self.assertEqual(["save r starting stop=True", "signal"], self.store.trace[1:3])
        d.close()
        self.assertEqual("RuntimeError: daemon_closed", outcome(d.start, "c"))

    def test_one_natural_exit_is_told_once_and_never_over_a_stop(self):
        live, result = {"run_id": "r", "state": "running"}, {"status": "ok", "detail": "exit_code=0", "exit_code": 0}
        for change, told in (({}, [result]), ({"state": "stop_pending"}, []), ({"stop": {}}, []), ({"state": "stopped"}, [])):
            rec = self.reconciler({**live, **change})
            self.contend(4, lambda _i: rec._record_natural_exit("r", "/cg", 0))
            self.assertEqual((told, ["save r terminated stop=False"] * len(told)), (self.told, self.store.trace), change)

    def test_a_pending_stop_settles_with_a_fresh_proof_or_not_at_all(self):
        stop = {"requested": True, "cgroup": "/cg", "cgroup_marker": "m", "checks": 2, "reason": "slow"}
        pending = {"run_id": "r", "state": "stop_pending", "generation": 4, "cgroup": "/cg", "cgroup_marker": "m",
                   "stop": stop, "members": [{"member_id": "z"}, {"member_id": "b"}]}
        stale, proof = StaleGeneration("r", 4, 5), {"proof": "empty", "cgroup": "/cg", "cgroup_marker": "m",
                                                    "member_ids": ["b", "z"], "generation": 4}
        for errors, change, settled in (([], {}, True), ([stale, stale], {}, True), ([stale] * 3, {}, False),
                                        ([StopUnattested("r")], {}, False), ([], {"cgroup_marker": "new"}, False),
                                        ([], {"cgroup": "/moved"}, False), ([], {"state": "running"}, False),
                                        ([], {"stop": {**stop, "requested": False}}, False)):
            rec, heard = self.reconciler({**pending, **change}), []
            rec.set_stop_settled_callback(heard.append)
            self.store.put_errors = list(errors)
            told, record = rec._settle_pending_stop("r", "/cg", None), self.store.records["r"]
            self.assertEqual((settled, ["r"] * settled), (told, heard), (errors, change))
            self.assertEqual((settled, proof if settled else None), (record["state"] == "stopped", record.get("stop_attestation")))


STORES = ["hooks.finish_close", "door.close", "plugins.close", "breaker.close", "host.release_for_composition"]
SERVER_CLOSE = "server.close keeping the lock"


class ShutdownOrderTests(ContractCase):
    def parts(self, *fail):
        self.trace = t = []
        self.host = stub(t, "host", "acquire_for_composition", "release_for_composition", fail=fail)
        self.enterContext(mock.patch.object(lifecycle.hostos_hooks, "find_service", lambda _hooks: self.host))
        server = stub(t, "server", "acquire_lock", "start", "close", "release_lock", fail=fail, path=BASE,
                      SUPPORTS_DEFERRED_LOCK_RELEASE=True, endpoint_path=BASE, transport_kind="unix")
        return dict(hooks=stub(t, "hooks", "begin_close", "finish_close", "open_store", "start_services", fail=fail),
                    context=NS(store=None), server=server, door=stub(t, "door", "publish", "close", fail=fail),
                    plugins=stub(t, "plugins", "close", fail=fail), breaker=stub(t, "breaker", "close", fail=fail))

    def test_teardown_releases_the_locks_last_whatever_fails_before(self):
        order = ["hooks.begin_close", "mcp.close keeping the lock", SERVER_CLOSE, *STORES, "mcp.release_lock", "server.release_lock"]
        for fail in (None, *(step for step in order if "keeping" not in step)):
            parts = self.parts(fail)
            mcp = stub(self.trace, "mcp", "close", "release_lock", fail=(fail,), SUPPORTS_DEFERRED_LOCK_RELEASE=True)
            told = outcome(lifecycle.teardown_composition, **parts, mcp_server=mcp)
            self.assertEqual((f"Boom: {fail}" if fail else None, order), (told, self.trace), fail)
        parts = self.parts("server.close")
        self.assertEqual("Boom: server.close", outcome(lifecycle.teardown_composition, **parts))
        self.assertEqual(STORES, self.trace[2:7])  # a server that will not close keeps no store open
        with self.assertRaises(Boom) as caught:  # two failing stores: the first is raised, the second noted
            lifecycle.teardown_composition(**self.parts("plugins.close", "breaker.close"))
        self.assertEqual(("plugins.close", ["breaker close also failed: Boom('breaker.close')"]),
                         (str(caught.exception), getattr(caught.exception, "__notes__", None)))

    def test_startup_takes_both_locks_before_a_store_and_publishes_the_door_last(self):
        order = ["server.acquire_lock", "host.acquire_for_composition", "hooks.open_store", "hooks.start_services",
                 "server.start", "starter.configure_mcp", "door.publish"]
        undo = ["hooks.begin_close", SERVER_CLOSE, *STORES, "server.release_lock"]
        for fail in (None, *order, "claim"):
            parts, told, steps = self.parts(fail), (self.host, None), order
            if fail == "claim":  # a composition fault, unlike a store that cannot be opened, does not start degraded
                parts["hooks"].open_store = mock.Mock(side_effect=control_hooks.HookError("two claims"))
                told, steps = "HookError: two claims", order[:2] + undo
            elif fail not in (None, "hooks.open_store"):  # without an event store, reads and Stop still work
                told, steps = f"Boom: {fail}", order[:order.index(fail) + 1] + undo
            starter = stub(self.trace, "starter", "configure_mcp", fail=(fail,))
            answer = outcome(lifecycle.start_composition_runtime, **parts, control=None, starter=starter, runtime_dir=BASE,
                             state_dir=BASE + "-s", log=mock.Mock())
            self.assertEqual((told, steps), (answer, self.trace), fail)

    def test_the_runtime_closes_once_in_order_and_past_every_side_failure(self):
        order = ["daemon.close", "mcp.close", "reconciler.stop", "reconciler.snapshot_before_shutdown", "gui.__exit__",
                 "control.unregister_control_method", "daemon.flush_pending", "wave.shutdown", "hooks.begin_close",
                 SERVER_CLOSE, *STORES, "server.release_lock", "tree.close"]
        for fail in ((), *((step,) for step in order[1:8]), ("breaker.close",), ("tree.close",), ("breaker.close", "tree.close")):
            parts = self.parts(*fail)

            def side(name, *methods):
                return stub(self.trace, name, *methods, fail=fail)
            runtime = CrossOSDaemonRuntime(
                state_dir=BASE, runtime_dir=BASE, hooks=parts["hooks"], context=parts["context"],
                control=side("control", "unregister_control_method"), daemon=side("daemon", "close", "flush_pending"),
                server=parts["server"], hostos_svc=self.host, store=1, gui=side("gui", "__exit__"), door=parts["door"],
                kill_tree=side("tree", "close"), run_registry=parts["breaker"], plugins=parts["plugins"],
                reconciler=side("reconciler", "stop", "snapshot_before_shutdown"), host_persistence_handler=print)
            runtime._engine_mcp_server, runtime._wave3b_runtime = side("mcp", "close"), side("wave", "shutdown")
            loud = [f"Boom: {step}" for step in fail if step in ("breaker.close", "tree.close")]
            self.assertEqual((loud[0] if loud else None, order), (outcome(runtime.close), self.trace), fail)
            self.assertEqual((None, True, None, order), (outcome(runtime.close), runtime.closed, runtime.store, self.trace))


class FakeWin32:
    """The handle walk's Win32 surface. ``lock`` and ``folder`` say how those two objects look."""
    SID = "S-1-5-21-1-2-3-1001"

    def __init__(self, *, lock=(), folder=(), links=1, local=True, busy=None, repairs=True):
        good = dict(is_dir=True, is_reparse=False, owner=self.SID, dacl=wpaths.protected_sddl(self.SID))
        self.look = {"C:\\": good, "state": good, "run": {**good, **dict(folder)}, "lock": {**good, "is_dir": False, **dict(lock)}}
        self.count, self.local, self.busy, self.repairs, self.open, self.calls = links, local, busy, repairs, [], []

    def _handle(self, name, call=None):
        self.calls += [call] if call else []
        if call == "lock" and self.busy:
            raise self.busy
        self.open.append(name)
        return name

    def apply_handle(self, handle, sddl):
        self.calls.append("repair")
        self.look[handle] = {**self.look[handle], "dacl": sddl} if self.repairs else self.look[handle]

    def current_user_sid(self): return self.SID
    def open_root(self, root): return self._handle(root)
    def open_dir(self, _parent, name): return self._handle(name)
    def open_lock(self, _parent, _leaf, _sddl): return self._handle("lock", "open")
    def lock(self, _handle): return self._handle("held", "lock")
    def describe(self, handle): return wpaths.Probe(**self.look[handle])
    def release_handle(self, handle): self.open.remove(handle)
    def links(self, _handle): return self.count
    def local_volume(self, handle): return self.local or handle != "lock"


class EndpointAndGrantTests(ContractCase):
    def test_the_win32_lock_is_taken_only_on_our_own_plain_file_and_no_handle_is_lost(self):
        foreign, wide = {"owner": "S-1-5-18"}, {"dacl": "D:P(A;;FA;;;WD)"}
        for look, refusal, calls in (
                ({}, None, ["open", "lock"]), ({"lock": wide}, None, ["open", "repair", "lock"]),
                ({"lock": {"is_reparse": True}}, "reparse_point", ["open"]), ({"lock": foreign}, "owner_mismatch", ["open"]),
                ({"lock": {"is_dir": True}}, "lock_is_directory", ["open"]), ({"links": 2}, "lock_hard_linked", ["open"]),
                ({"local": False}, "volume_not_local", ["open"]),
                ({"lock": wide, "repairs": False}, "dacl_refused", ["open", "repair"]),
                ({"busy": wpaths.SharingViolation()}, "endpoint lock is held", ["open", "lock"]),
                ({"folder": foreign}, "owner_mismatch", []), ({"folder": {"is_reparse": True}}, "reparse_point", []),
                ({"folder": {"is_dir": False}}, "not_a_directory", [])):
            api = FakeWin32(**look)
            told = outcome(win32_acquire_endpoint_lock, r"C:\state\run", "x.lock", api=api)
            self.assertEqual((calls, [] if refusal else ["held"]), (api.calls, api.open), look)
            self.assertRegex("held" if told == (api, "held") else str(told), f"^InsecureSocketPath: .*{refusal}" if refusal else "^held$")

    def test_a_run_holds_one_live_grant_and_a_revoked_one_opens_nothing(self):
        grants = RunCallerGrantStore()
        issued = self.contend(8, lambda _i: grants.issue("r"))
        live = [grant for grant in issued if grants.resolve(grant) == "r"]
        self.assertEqual((8, 1), (len(set(issued)), len(live)))
        self.assertEqual([None] * 5, [grants.resolve(g) for g in (live[0].upper(), live[0][:-1], live[0].encode(), None, "0" * 64)])
        other = grants.issue("other")
        self.assertEqual(1, sum(self.contend(8, lambda _i: grants.revoke("r"))))
        self.assertEqual((None, False, "other"), (grants.resolve(live[0]), grants.is_active("r"), grants.resolve(other)))
        self.assertEqual(["ValueError: invalid_run_id"] * 3, [outcome(grants.issue, bad) for bad in ("", "../r", 7)])

    def test_the_first_parent_wins_and_no_run_becomes_its_own_ancestor(self):
        store, window = RunLineageStore(), Window()
        walk = store.is_descendant
        with mock.patch.object(store, "is_descendant", lambda *a, **k: (window.visit(), walk(*a, **k))[1]):
            won = self.contend(6, lambda i: store.record_child(f"p{i}", "kid"))
        self.assertEqual((1, 1), (sum(won), max(window.seen)))
        top = f"p{won.index(True)}"
        self.assertEqual((top, True, True), (store.parent_of("kid"), store.record_child(top, "kid"), store.record_child("kid", "leaf")))
        self.assertEqual([False] * 4, [store.record_child(*pair) for pair in (("leaf", top), ("x", "x"), ("../x", "y"), ("x", None))])
        self.assertEqual((2, True, False), (store.depth_of("leaf"), store.is_descendant(top, "leaf"), store.is_descendant("leaf", top)))

    def test_a_free_threaded_build_still_has_no_gil_with_the_daemon_loaded(self):
        free = "free-threading" in sys.version and sys.flags.gil != 1
        self.assertEqual([not free] * 4, self.contend(4, lambda _i: getattr(sys, "_is_gil_enabled", lambda: True)()))


if __name__ == "__main__":
    unittest.main()
