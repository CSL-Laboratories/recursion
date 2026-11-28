"""Stop through the control API reaches a grandchild that left its session.

The run's process forks a child that forks a grandchild and exits; the grandchild calls setsid()
and lives on, so a kill of the main's process group misses it. ``run.stop`` answers ``stopped``
(with the record's proof ``empty``) only once that grandchild is gone, and it is gone after the
answer. With the kill of the tree made to spare the grandchild, the answer stays ``pending`` with
``cgroup_populated`` and the record says so.

The daemon composes control's KillTree only over its systemd units (``daemon.launcher.UnitKillTree``
in ``daemon.control_adapter``); nothing composes it over ``cgroup_leaf``. ``LeafKillTree`` here is
this test's own KillTree over ``cgroup_leaf.DelegatedRoot``. On every Linux host it runs over the
inherited-membership fake of the cgroup_leaf tests; with RECURSION_CGROUP_ROOT naming a delegated
cgroup v2 root that holds this process, it runs over the kernel's cgroup as well.
"""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from recursion_core.cgroup_leaf import Cgroup2, DelegatedRoot, Outcome
from recursion_core.cgroup_leaf.tests.test_cgroup_leaf import (InheritedCgroup, LINUX_ONLY, NOT_LINUX, alive,
                                                               assert_detached, close_run, detached_tree_argv,
                                                               end_marked, end_own, marked, reap, wait_exit,
                                                               wait_file)
from recursion_core.control import api as a
from recursion_core.control.registry import EMPTY, POPULATED, UNKNOWN, InMemoryRunRegistry

STOP_ANSWER_KEYS = {"code", "run_id", "state", "repeat", "reason", "recorded"}  # stop.result.v1, legacy answer
RUN_NUMBERS = itertools.count(1)  # one leaf name per run in this process, so a kept leaf never blocks a later test


class LeafKillTree:
    """control.registry.KillTree of this test over cgroup_leaf.DelegatedRoot, and the starter that
    launches each run into a leaf of its own. ``request_stop`` kills the leaf (cgroup.kill, then the
    main's pidfd). ``confirm`` is not a read-only check: it closes the run again, so it ends what is
    still in the leaf before it answers (a second kill, as ``daemon.launcher.UnitKillTree.confirm``
    ends what is left through ``cgroup_clear``), with ``timeout_s`` as that close's deadline in place
    of ``kill_timeout``; it answers EMPTY only for the outcome ``leaf_empty`` and POPULATED for
    ``running``. ``empty_with_grandchild_alive`` records, for every EMPTY it answers, whether the
    run's grandchild had not yet begun to exit at that moment: alive and still carrying the leaf's
    mark, read with no wait (a process that has begun to exit reads its command line empty, and the
    kernel reads a cgroup unpopulated only after that). ``cleanup`` registers each run's own cleanups
    the moment the run exists (unittest's addCleanup)."""

    def __init__(self, root: DelegatedRoot, work: Path, kill_timeout: float, cleanup) -> None:
        self.root, self.work, self.kill_timeout, self.cleanup = root, work, kill_timeout, cleanup
        self.runs: dict = {}
        self.grandchildren: dict[str, int] = {}
        self.requests: list[str] = []
        self.empty_with_grandchild_alive: list[bool] = []

    def start(self, params: dict) -> dict:
        name = params["run_id"]
        leaf = self.root.leaf(name)
        gc_file = self.work / f"{name}.gc"
        self.cleanup(end_marked, leaf)
        run = self.root.launch(name, detached_tree_argv(gc_file, leaf), cwd=self.work,
                               kill_timeout=self.kill_timeout)
        self.cleanup(close_run, run)
        self.runs[str(run.leaf)] = run
        self.grandchildren[str(run.leaf)] = int(wait_file(gc_file))
        return {"cgroup": str(run.leaf)}

    def request_stop(self, cgroup: str) -> None:
        self.requests.append(cgroup)
        self.runs[cgroup].close()

    def confirm(self, cgroup: str, timeout_s: float) -> str:
        run = self.runs[cgroup]
        run.kill_timeout, kept = timeout_s, run.kill_timeout  # this close waits timeout_s, not kill_timeout
        try:
            outcome = run.close()
        finally:
            run.kill_timeout = kept
        answer = {"leaf_empty": EMPTY, "running": POPULATED}.get(outcome.state, UNKNOWN)
        if answer == EMPTY:
            gc = self.grandchildren[cgroup]
            # Read at the answer, with no wait: alive and still marked is a grandchild that had not
            # begun to exit when the leaf was answered empty.
            self.empty_with_grandchild_alive.append(alive(gc) and marked(gc, run.leaf))
        return answer


class DetachedGrandchildStopCases:
    """The cases, over whichever cgroup filesystem ``make_root`` gives."""

    kill_timeout = 0.5  # test value: how long one kill of the leaf waits for it to read empty
    confirm_timeout = 0.5  # test value: the control API's deadline for one confirm (a close of the leaf)

    def make_root(self, base: Path) -> DelegatedRoot:
        raise NotImplementedError

    def setUp(self) -> None:
        # Each cleanup is registered as soon as its object exists, and every one runs even when an
        # earlier one raises: a failing close or launch leaves no folder, no open pidfd and no stand-in.
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(os.path.realpath(self.temp.name))
        self.work = base / "work"
        self.work.mkdir()
        self.root = self.make_root(base)
        self.tree = LeafKillTree(self.root, self.work, self.kill_timeout, self.addCleanup)
        self.registry = InMemoryRunRegistry()
        self.api = a.ControlAPI(self.registry, self.tree, self.tree.start, time.time,
                                confirm_timeout_s=self.confirm_timeout,
                                new_run_id=lambda: f"run-gc{os.getpid()}x{next(RUN_NUMBERS)}")

    def start(self) -> tuple[str, str, int, int]:
        run_id = self.api.call("run.start", {"tenant": "t1", "engine": "codex", "prompt": "p"})["run"]["run_id"]
        cgroup = self.registry.get(run_id)["cgroup"]
        gc, main = self.tree.grandchildren[cgroup], self.tree.runs[cgroup].pid
        assert_detached(self, gc, main)
        self.assertTrue(alive(gc))
        return run_id, cgroup, gc, main

    def test_stopped_only_once_the_detached_grandchild_is_gone(self) -> None:
        run_id, cgroup, gc, main = self.start()
        res = self.api.call("run.stop", {"run_id": run_id})
        self.assertEqual((res["code"], res["state"], res["repeat"]), (a.STOPPED, "stopped", False))
        self.assertLessEqual(set(res), STOP_ANSWER_KEYS)
        self.assertNotIn("reason", res)
        rec = self.registry.get(run_id)
        self.assertEqual(rec["state"], "stopped")
        self.assertEqual((rec["stop_attestation"]["proof"], rec["stop_attestation"]["cgroup"]), ("empty", cgroup))
        wait_exit(gc)
        self.assertFalse(alive(gc))
        self.assertFalse(alive(main))
        self.assertEqual(self.tree.empty_with_grandchild_alive, [False])
        self.assertFalse(Path(cgroup).exists())
        self.assertEqual(self.tree.requests, [cgroup])

    def test_spared_grandchild_keeps_stop_pending_until_it_is_gone(self) -> None:
        # The cut: the kill of the tree spares the grandchild; only the main's pidfd is signalled.
        run_id, cgroup, gc, main = self.start()
        with patch.object(self.root.fs, "kill", lambda leaf: None), \
                self.assertLogs("recursion_core.cgroup_leaf", level="ERROR"):
            for _ in range(2):
                res = self.api.call("run.stop", {"run_id": run_id})
                self.assertEqual((res["code"], res["state"], res["reason"]), (a.PENDING, "pending", "cgroup_populated"))
                self.assertNotIn("stopped", json.dumps(res))
                rec = self.registry.get(run_id)
                self.assertEqual((rec["state"], rec["stop"]["reason"]), ("stop_pending", "cgroup_populated"))
                self.assertFalse(rec.get("stop_attestation"))
                self.assertTrue(alive(gc))
                self.assertFalse(alive(main))
                self.assertTrue(Path(cgroup).is_dir())
        self.assertEqual(self.tree.empty_with_grandchild_alive, [])
        res = self.api.call("run.stop", {"run_id": run_id})  # the kill restored
        self.assertEqual((res["code"], res["state"], res["repeat"]), (a.STOPPED, "stopped", True))
        self.assertEqual(self.registry.get(run_id)["stop_attestation"]["proof"], "empty")
        wait_exit(gc)
        self.assertFalse(alive(gc))
        self.assertEqual(self.tree.empty_with_grandchild_alive, [False])
        self.assertEqual(self.tree.requests, [cgroup])  # one request; later Stops confirm again


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class FakeCgroupStopTests(DetachedGrandchildStopCases, unittest.TestCase):
    """Every Linux host: the inherited-membership fake keeps the setsid() grandchild in the leaf."""

    def make_root(self, base: Path) -> DelegatedRoot:
        mount = base / "cgroup"
        root_path = mount / "user.slice" / "delegated"
        root_path.mkdir(parents=True)
        for name in ("cgroup.procs", "cgroup.kill", "cgroup.controllers"):
            (root_path / name).touch()
        return DelegatedRoot(root_path, InheritedCgroup(mount))


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
@unittest.skipUnless(os.environ.get("RECURSION_CGROUP_ROOT"), "no delegated cgroup root")
class RealCgroupStopTests(DetachedGrandchildStopCases, unittest.TestCase):
    """Live cell: the kernel's cgroup under the delegated root RECURSION_CGROUP_ROOT names."""

    def make_root(self, base: Path) -> DelegatedRoot:
        return DelegatedRoot(os.environ["RECURSION_CGROUP_ROOT"], Cgroup2())


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class LeafKillTreeFixtureTests(unittest.TestCase):
    """The test's own KillTree keeps confirm's deadline, and a failing close leaves no folder."""

    # test value: confirm(cgroup, 0.01) answers within half the cases' kill_timeout, which it waited before
    CONFIRM_BOUND_S = DetachedGrandchildStopCases.kill_timeout / 2
    # test value: how long after a booked empty answer the grandchild is ended, inside EXIT_WAIT_S
    LATE_S = 0.3

    def inner(self):
        """A fresh FakeCgroupStopTests case, set up; this test runs its ending itself."""
        case = FakeCgroupStopTests("test_stopped_only_once_the_detached_grandchild_is_gone")
        case.setUp()
        self.addCleanup(case.doCleanups)  # a no-op once finish() ran them
        return case

    @staticmethod
    def finish(case):
        """What unittest does after a test: tearDown, then every cleanup the case registered."""
        try:
            case.tearDown()
        finally:
            case.doCleanups()

    def test_confirm_answers_within_its_timeout(self) -> None:
        case = self.inner()
        self.addCleanup(self.finish, case)
        _, cgroup, _, _ = case.start()
        with patch.object(case.root.fs, "kill", lambda leaf: None), \
                self.assertLogs("recursion_core.cgroup_leaf", level="ERROR"):
            began = time.monotonic()
            answer = case.tree.confirm(cgroup, 0.01)
            took = time.monotonic() - began
        self.assertEqual(answer, POPULATED)
        self.assertLess(took, self.CONFIRM_BOUND_S)

    def test_empty_booked_while_the_grandchild_runs_is_recorded_alive(self) -> None:
        # A close that books leaf_empty while the grandchild still runs, the shape of a kill sent and
        # not waited for: the main ends at once, the grandchild LATE_S later. The record of that
        # answer reads the grandchild alive, and wait_exit does not wait for a grandchild that had
        # not begun to exit, so the cases' alive(gc) assertion sees it alive.
        case = self.inner()
        self.addCleanup(self.finish, case)
        _, cgroup, gc, _ = case.start()
        run = case.tree.runs[cgroup]
        late = threading.Timer(self.LATE_S, end_own, (gc, run.leaf))
        self.addCleanup(late.join, 5)
        self.addCleanup(late.cancel)

        def booked_empty():
            late.start()
            reap(run)
            return Outcome("leaf_empty", run.proc.returncode, False, True)

        with patch.object(run, "close", booked_empty):
            answer = case.tree.confirm(cgroup, case.confirm_timeout)
        self.assertEqual(answer, EMPTY)
        self.assertEqual(case.tree.empty_with_grandchild_alive, [True])
        wait_exit(gc)
        self.assertTrue(alive(gc))

    def test_failing_run_cleanup_leaves_no_folder(self) -> None:
        case = self.inner()
        _, cgroup, _, _ = case.start()
        folder = Path(case.temp.name)
        run = case.tree.runs[cgroup]
        self.addCleanup(shutil.rmtree, folder, True)
        self.addCleanup(end_marked, Path(cgroup))
        self.addCleanup(reap, run)
        with patch.object(run, "close", side_effect=OSError("close refused by the test")):
            try:
                self.finish(case)
            except OSError:
                pass  # the fixture under test may let it out; the folder is what is checked
        self.assertFalse(folder.exists())


if __name__ == "__main__":
    unittest.main()
