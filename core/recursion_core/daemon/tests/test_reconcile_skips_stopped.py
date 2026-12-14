"""DaemonControl.reconcile skips ``stopped`` records before reading their daemon-registry row (Rex-3).

``_reconcile_one`` returns for a stopped record on every path, so neither the row read nor the call is needed.
The second test drives master's ``_reconcile_one`` with a ``self`` that fails on any use, for every row kind.
"""

from __future__ import annotations

import unittest
from types import SimpleNamespace

from recursion_core.daemon.control_adapter import DaemonControl


class Untouchable:
    def __getattr__(self, name):
        raise AssertionError(f"_reconcile_one used self.{name} for a stopped record")


def row(state, stop):
    return SimpleNamespace(state=state, stop_requested=stop, unit="recursion-run-x.service", detail="")


class ReconcileSkipsStoppedTest(unittest.TestCase):
    def test_stopped_records_are_neither_read_nor_reconciled(self):
        records = [{"run_id": "a", "state": "running", "cgroup": "/cg/a"},
                   {"run_id": "b", "state": "stopped", "cgroup": "/cg/b", "stop": {"by": "x"}},
                   {"run_id": "c", "state": "starting"},
                   {"run_id": "d", "state": "stopped"},
                   {"run_id": "e", "state": "stop_pending", "cgroup": "/cg/e"}]
        rows, calls = [], []
        fake = SimpleNamespace(registry=SimpleNamespace(list=lambda: [dict(r) for r in records]),
                               _row=lambda run_id: rows.append(run_id) or None,
                               _reconcile_one=lambda rec, found: calls.append(rec["run_id"]))
        DaemonControl.reconcile(fake)
        self.assertEqual(rows, ["a", "c", "e"])
        self.assertEqual(calls, ["a", "c", "e"])

    def test_reconcile_one_returns_for_a_stopped_record_on_every_path(self):
        for rec in ({"run_id": "x", "state": "stopped"},
                    {"run_id": "x", "state": "stopped", "cgroup": "/cg/x"},
                    {"run_id": "x", "state": "stopped", "cgroup": "/cg/x", "stop": {"generation": 3}}):
            for found in (None, False, row("running", False), row("running", True), row("terminated", True),
                          row("unknown", False), row("lost_reboot", False)):
                self.assertIsNone(DaemonControl._reconcile_one(Untouchable(), dict(rec), found), (rec, found))


if __name__ == "__main__":
    unittest.main()
