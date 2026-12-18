"""How a run stands, for approvals made through the approval queue on the gate's store, with or without a session.

An approval made with a session goes to that session's log, and one made without goes to its run's; the gate
finds a run's approvals by the run either way, and counts no approval of another run, in that session or any other.
Each case runs on the shared fake of the event store and on the real ``EventStore`` over a file in a temporary
folder (``test_approvals_reentry``). Time is a fake clock moved by hand; no thread or process is started.
"""

from __future__ import annotations

from recursion_core.approvals.queue import ApprovalQueue
from recursion_core.plugin_security import approval as gate_module
from recursion_core.plugin_security.tests.test_approvals_reentry import KINDS, _OnBothStores, _rows, _run


class ARunsApprovalsAreFoundByTheRunTests(_OnBothStores):
    def kept(self, kind: str):
        store, clock = self.store(kind)
        gate = self.gate(store, clock, [])
        queue = ApprovalQueue(clock=lambda: float(clock.now))
        queue.attach(store, declare_tables=False)
        return store, clock, gate, queue

    def says(self, state: str, approval_id: str) -> dict:
        return {"state": state, "approval_id": approval_id, "says": gate_module.SAYS[state]}

    def test_without_a_session_the_run_waits_then_stalls(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock, gate, queue = self.kept(kind)
                approval_id = queue.request("plugin_effect", _run("run-1", "a"), run_id="run-1")
                self.assertEqual(gate.run_state("run-1"), self.says("waiting_approval", approval_id))
                clock.now += gate_module.APPROVAL_DEADLINE_SECONDS
                self.assertEqual(gate.run_state("run-1"), self.says("stalled", approval_id))
                self.assertEqual(_rows(store)[approval_id], "expired")

    def test_with_a_session_the_run_waits_then_stalls(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock, gate, queue = self.kept(kind)
                approval_id = queue.request("plugin_effect", _run("run-1", "a"), session_id="ses-1", run_id="run-1")
                self.assertEqual(gate.run_state("run-1"), self.says("waiting_approval", approval_id))
                clock.now += gate_module.APPROVAL_DEADLINE_SECONDS
                self.assertEqual(gate.run_state("run-1"), self.says("stalled", approval_id))
                self.assertEqual(_rows(store)[approval_id], "expired")

    def test_another_runs_approval_in_the_same_session_is_not_counted(self) -> None:
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock, gate, queue = self.kept(kind)
                other = queue.request("plugin_effect", _run("run-2", "b"), session_id="ses-1", run_id="run-2")
                self.assertIsNone(gate.run_state("run-1"))
                mine = queue.request("plugin_effect", _run("run-1", "a"), session_id="ses-1", run_id="run-1")
                clock.now += 1
                newer = queue.request("plugin_effect", _run("run-2", "c"), session_id="ses-1", run_id="run-2")
                self.assertEqual(gate.run_state("run-1"), self.says("waiting_approval", mine))
                self.assertEqual(gate.run_state("run-2"), self.says("waiting_approval", newer))
                self.assertEqual(_rows(store)[other], "pending")

    def test_a_run_whose_id_a_pattern_would_match_is_not_counted(self) -> None:
        # The lookup may narrow its rows by a pattern of the record's text; the run is then compared exactly.
        for kind in KINDS:
            with self.subTest(store=kind):
                store, clock, gate, queue = self.kept(kind)
                queue.request("plugin_effect", _run("runa1", "a"), session_id="ses-1", run_id="runa1")
                queue.request("plugin_effect", _run("RUN-1", "b"), session_id="ses-1", run_id="RUN-1")
                self.assertIsNone(gate.run_state("run_1"))  # a pattern's _ stands for any one character
                self.assertIsNone(gate.run_state("run-1"))  # and a pattern compares letters in either case


from recursion_core.events.tests import sqlite_wal_stub; sqlite_wal_stub.setUpModule()  # noqa: E402, E702
