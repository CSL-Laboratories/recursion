"""F-07: a launched or swept handle holds its own leaf; a handle ends its own child even with no pidfd yet.

* ``launch`` pins the leaf it made, so a stale handle never kills a later leaf that took the same name.
* ``sweep`` pins each leaf before it closes it (a leaf gone since the listing is closed by name, as before).
* A spawn that failed before its pidfd was opened still kills its own unreaped child.
Uses the test suite's ``FakeCgroup`` (by import), as ``test_cgroup_leaf.py`` does.
"""
import errno
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest
from unittest import mock

from recursion_core import cgroup_leaf
from recursion_core.cgroup_leaf import DelegatedRoot, LeafRun
from recursion_core.cgroup_leaf.tests.test_cgroup_leaf import LINUX_ONLY, NOT_LINUX, FakeCgroup


@unittest.skipIf(NOT_LINUX, LINUX_ONLY)
class LeafPinAndChildKillTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(os.path.realpath(self.temp.name))
        self.mount = base / "cgroup"
        self.root_path = self.mount / "user.slice" / "delegated"
        self.root_path.mkdir(parents=True)
        for name in ("cgroup.procs", "cgroup.kill", "cgroup.controllers"):
            (self.root_path / name).touch()
        self.work = base / "work"
        self.work.mkdir()
        self.fs = FakeCgroup(self.mount)
        self.root = DelegatedRoot(self.root_path, self.fs)
        self.pids = []
        self.addCleanup(self.kill_all)

    def kill_all(self):
        for pid in self.pids:
            try:
                os.killpg(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass

    def launch(self, name="run-a", kill_timeout=5.0):
        run = self.root.launch(name, ["/bin/sh", "-c", "sleep 60"], cwd=self.work, kill_timeout=kill_timeout)
        self.pids.append(run.pid)
        self.addCleanup(self.close_quietly, run)
        return run

    @staticmethod
    def reap(proc):
        if proc.poll() is None:
            proc.kill()
        proc.wait(5)

    @staticmethod
    def close_quietly(run):
        try:
            run.close()
        except Exception:  # noqa: BLE001 - cleanup only
            pass

    def test_a_launched_handle_pins_its_leaf(self):
        run = self.launch()
        self.assertIsNotNone(run._pin)
        held, named = os.fstat(run._pin), os.lstat(run.leaf)
        self.assertEqual((held.st_dev, held.st_ino), (named.st_dev, named.st_ino))

    def test_a_stale_launched_handle_never_kills_a_reused_leaf(self):
        run = self.launch(kill_timeout=0.2)
        self.fs.events_broken = True  # the first close cannot read the leaf: it keeps it, and the handle
        self.assertEqual(run.close().state, "unknown")
        self.fs.events_broken = False
        self.assertIsNotNone(run.proc.poll())  # its own child is gone; the leaf and the handle stay
        self.fs.remove(run.leaf)  # removed as a sweep would, and the name given to another run
        self.fs.make_leaf(run.leaf)
        sleeper = subprocess.Popen(["sleep", "60"], start_new_session=True)
        self.pids.append(sleeper.pid)
        self.addCleanup(self.reap, sleeper)
        (run.leaf / "cgroup.procs").write_text(str(sleeper.pid))
        run.close()  # the stale handle closes again
        time.sleep(0.1)
        self.assertIsNone(sleeper.poll(), "the stale handle killed the other run's process by the leaf's name")

    def test_a_spawn_that_fails_before_pidfd_open_still_kills_its_child(self):
        self.fs.kill_broken = True  # only the handle's own child kill can end it
        real_open, calls, made = os.pidfd_open, [], []
        real_popen = cgroup_leaf.subprocess.Popen

        def flaky_open(pid, *args):
            calls.append(pid)
            if len(calls) == 1:
                raise OSError(errno.EMFILE, "Too many open files")
            return real_open(pid, *args)

        def recording_popen(*args, **kwargs):
            proc = real_popen(*args, **kwargs)
            made.append(proc)
            self.pids.append(proc.pid)
            return proc

        with mock.patch.object(cgroup_leaf.os, "pidfd_open", flaky_open), \
                mock.patch.object(cgroup_leaf.subprocess, "Popen", recording_popen):
            with self.assertRaises(OSError) as caught:
                self.root.launch("run-a", ["/bin/sh", "-c", "sleep 60"], cwd=self.work, kill_timeout=0.5)
        self.assertEqual(caught.exception.errno, errno.EMFILE)
        (proc,) = made
        deadline = time.monotonic() + 5
        while proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIsNotNone(proc.poll(), "the child of the failed spawn was left running")

    def test_sweep_pins_each_leaf_before_its_close(self):
        for name in ("run-a", "run-b"):
            self.fs.make_leaf(self.root.leaf(name))
        pinned = []
        real = LeafRun._pin_leaf

        def recording(run):
            pinned.append(run.leaf.name)
            return real(run)

        with mock.patch.object(LeafRun, "_pin_leaf", recording):
            outcomes = self.root.sweep(keep=())
        self.assertEqual(sorted(pinned), ["run-a", "run-b"])
        self.assertEqual(sorted(outcomes), ["run-a", "run-b"])


if __name__ == "__main__":
    unittest.main()
