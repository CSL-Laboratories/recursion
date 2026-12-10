"""SystemdUserManager.observe_many and the sweep's use of it (Rex-4).

A scripted ``systemctl`` stands in for the subprocess the real ``_call`` runs, so ``observe``, ``observe_many``
and ``Daemon.sweep`` are the code under test. The sweep with one read must write what it writes with one read
per unit; a unit the read did not answer whole is read on its own; a stop-requested run is looked at after its
stop; a stand-in manager keeps being asked per unit.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import recursion_core.daemon as daemon_module
from recursion_core.daemon import Daemon, Run, SystemdUserManager

NL = "\n"


def unit(name):
    return f"recursion-run-{name}.service"


def shown(**props):
    base = {"LoadState": "loaded", "ActiveState": "active", "SubState": "running", "ControlGroup": "", "Job": "",
            "InvocationID": "", "ExecMainStartTimestampMonotonic": "0", "MainPID": "0"}
    base.update(props)
    return base


class Systemctl:
    def __init__(self, units, *, drop=(), twice=(), short=(), fail_many=False):
        self.units, self.drop, self.twice, self.short = units, set(drop), set(twice), set(short)
        self.fail_many, self.calls = fail_many, []

    def run(self, argv, **_options):
        self.calls.append(list(argv))
        if argv[:3] == ["systemctl", "--user", "show"]:
            names = argv[argv.index("--") + 1:]
            props = argv[3][len("--property="):].split(",")
            many = len(names) > 1
            if many and self.fail_many:
                raise subprocess.CalledProcessError(1, argv, "", "boom")
            blocks = []
            for name in names:
                if many and name in self.drop:
                    continue
                answer = self.units.get(name, shown(LoadState="not-found", ActiveState="inactive", SubState="dead"))
                lines = [f"{p}={name if p == 'Id' else answer.get(p, '')}" for p in props
                         if not (many and name in self.short and p == "MainPID")]
                blocks.extend([NL.join(lines)] * (2 if many and name in self.twice else 1))
            return subprocess.CompletedProcess(argv, 0, (NL + NL).join(blocks) + NL, "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def shows(self):
        return [call[call.index("--") + 1:] for call in self.calls if call[:3] == ["systemctl", "--user", "show"]]


class Registry:
    def __init__(self, runs, directory):
        self.runs, self.writes, self.directory = runs, [], directory

    def all(self):
        return list(self.runs)

    def state(self, run_id, value, detail=""):
        self.writes.append((run_id, value, detail))

    def control_identity(self, run_id):
        return False, None

    def close(self):
        pass


class ObserveManyTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="rex4-cg-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.root, True))
        group = self.root / "user.slice" / unit("a")
        group.mkdir(parents=True)
        (group / "cgroup.events").write_text("populated 1" + NL + "frozen 0" + NL)
        self.units = {
            unit("a"): shown(ControlGroup="/user.slice/" + unit("a")),
            unit("b"): shown(ActiveState="inactive", SubState="dead", InvocationID="0f1e"),
            unit("d"): shown(ActiveState="inactive", SubState="dead", Job="12"),
            unit("s"): shown(ControlGroup="/user.slice/" + unit("a")),
        }
        patcher = mock.patch.object(daemon_module, "require_posix", lambda: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def manager(self, systemctl, cls=SystemdUserManager):
        patcher = mock.patch.object(daemon_module.subprocess, "run", systemctl.run)
        patcher.start()
        self.addCleanup(patcher.stop)
        return cls(self.root)

    def test_each_answer_is_observes_answer_from_one_read(self):
        systemctl = Systemctl(self.units)
        manager = self.manager(systemctl)
        names = [unit(n) for n in "abcd"]
        many = manager.observe_many(names)
        self.assertEqual(len(systemctl.shows()), 1)
        self.assertEqual(systemctl.shows()[0], names)
        self.assertEqual(many, {name: manager.observe(name) for name in names})
        self.assertEqual(sorted(many.values()), ["empty", "gone", "running", "unknown"])

    def test_a_unit_missing_twice_or_short_is_left_out(self):
        manager = self.manager(Systemctl(self.units, drop=[unit("b")], twice=[unit("c")], short=[unit("d")]))
        self.assertEqual(manager.observe_many([unit(n) for n in "abcd"]), {unit("a"): "running"})

    def test_a_failed_read_answers_nothing(self):
        manager = self.manager(Systemctl(self.units, fail_many=True))
        self.assertEqual(manager.observe_many([unit("a"), unit("b")]), {})

    def test_a_stand_in_that_scripts_systemctl_or_observe_answers_nothing(self):
        class Scripted(SystemdUserManager):
            def _call(self, argv):
                raise AssertionError("not asked")

        systemctl = Systemctl(self.units)
        self.assertEqual(self.manager(systemctl, Scripted).observe_many([unit("a"), unit("b")]), {})
        for name in ("_call", "observe", "_observed"):
            manager = self.manager(systemctl)
            setattr(manager, name, lambda *args: "unknown")
            self.assertEqual(manager.observe_many([unit("a"), unit("b")]), {}, name)
        self.assertEqual(systemctl.shows(), [])

    def runs(self):
        return [Run("a", unit("a"), False, "running", "boot-1", ""),
                Run("b", unit("b"), False, "running", "boot-1", ""),
                Run("c", unit("c"), False, "running", "boot-1", ""),
                Run("d", unit("d"), False, "running", "boot-1", ""),
                Run("s", unit("s"), True, "stopping", "boot-1", ""),
                Run("t", unit("t"), False, "terminated", "boot-1", "ended")]

    def sweep(self, per_unit=False, **script):
        systemctl = Systemctl(self.units, **script)
        manager = self.manager(systemctl)
        if per_unit:  # master's sweep: no observe_many to ask
            manager.observe_many = None
        registry = Registry(self.runs(), str(self.root))
        Daemon(registry, manager, boot_id=lambda: "boot-1").sweep()
        return registry.writes, systemctl

    def test_the_sweep_writes_what_it_writes_with_one_read_per_unit(self):
        per_unit, before = self.sweep(per_unit=True)
        batched, after = self.sweep()
        self.assertEqual(batched, per_unit)
        self.assertEqual([w[:2] for w in batched], [("b", "terminated"), ("c", "unknown"), ("d", "unknown")])
        self.assertEqual(after.shows()[0], [unit(n) for n in "abcd"])  # one read; no Stop run, no terminal run
        self.assertLess(len(after.shows()), len(before.shows()))
        stop = after.calls.index(["systemctl", "--user", "stop", "--", unit("s")])
        self.assertIn([unit("s")], [call[call.index("--") + 1:] for call in after.calls[stop:]
                                    if call[:3] == ["systemctl", "--user", "show"]])

    def test_a_unit_the_read_left_out_or_did_not_decide_is_read_on_its_own(self):
        per_unit, _ = self.sweep(per_unit=True)
        batched, systemctl = self.sweep(drop=[unit("a")])
        self.assertEqual(batched, per_unit)
        self.assertIn([unit("a")], systemctl.shows())
        self.assertIn([unit("d")], systemctl.shows())  # unknown in the read: asked again on its own

    def test_a_failed_read_falls_back_to_one_read_per_unit(self):
        per_unit, _ = self.sweep(per_unit=True)
        batched, systemctl = self.sweep(fail_many=True)
        self.assertEqual(batched, per_unit)
        for name in "abcd":
            self.assertIn([unit(name)], systemctl.shows())

    def test_a_stand_in_manager_is_asked_per_unit(self):
        class StandIn:
            def __init__(self):
                self.seen = []

            def observe(self, name):
                self.seen.append(name)
                return "running"

            def stop(self, name):
                pass

            def processes_gone(self, name):
                return False

            def owned_units(self):
                return set()

        stand_in = StandIn()
        Daemon(Registry(self.runs(), str(self.root)), stand_in, boot_id=lambda: "boot-1").sweep()
        self.assertEqual(stand_in.seen, [unit(n) for n in "abcds"])


if __name__ == "__main__":
    unittest.main()
