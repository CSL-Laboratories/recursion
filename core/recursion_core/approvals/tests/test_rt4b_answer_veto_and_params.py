"""RT4-B tests for approval sibling veto on answer_in and missing approval_id guards."""

from __future__ import annotations

import unittest

from recursion_core.approvals.tests.test_queue import _vector_effect, needs_fakes
from recursion_core.approvals.tests.test_review11 import _Shared

OWNER = {"kind": "owner", "id": "local"}


@needs_fakes
class ApprovalAnswerVetoAndParamsTests(_Shared):
    def test_a_sibling_of_a_denied_plugin_intent_cannot_be_approved(self) -> None:
        eff = _vector_effect("g03-a-plugin-effect.json")
        first_id = self.queue.request("plugin_effect", eff, run_id=eff["run_id"])
        second_id = self.queue.request("plugin_effect", eff, run_id=eff["run_id"])

        with self.store.transaction() as tx:
            opened1 = self.queue.open_in(tx, OWNER, {"approval_id": first_id, "surface": "cli"})
        self.assertEqual(opened1["code"], "ok")
        after1 = []
        with self.store.transaction() as tx:
            ans1 = self.queue.answer_in(
                tx, OWNER,
                {
                    "approval_id": first_id,
                    "surface": "cli",
                    "answer": "deny",
                    "expected_revision": opened1["approval"]["revision"],
                    "digest": opened1["approval"]["digest"],
                },
                after1.append,
            )
        self.assertEqual(ans1["code"], "ok")

        with self.store.transaction() as tx:
            opened2 = self.queue.open_in(tx, OWNER, {"approval_id": second_id, "surface": "cli"})
        self.assertEqual(opened2["code"], "ok")
        after2 = []
        with self.store.transaction() as tx:
            ans2 = self.queue.answer_in(
                tx, OWNER,
                {
                    "approval_id": second_id,
                    "surface": "cli",
                    "answer": "approve",
                    "expected_revision": opened2["approval"]["revision"],
                    "digest": opened2["approval"]["digest"],
                },
                after2.append,
            )
        self.assertEqual(ans2["code"], "conflict")
        self.assertEqual(ans2["detail"], "approval_vetoed")
        self.assertEqual(self.held(second_id)["state"], "pending")

    def test_open_in_and_answer_in_without_an_approval_id_are_request_invalid(self) -> None:
        with self.store.transaction() as tx:
            res_open = self.queue.open_in(tx, OWNER, {"surface": "cli"})
            res_ans = self.queue.answer_in(tx, OWNER, {}, lambda fn: None)
            res_ans_bad = self.queue.answer_in(tx, OWNER, "not-a-dict", lambda fn: None)
        self.assertEqual(res_open, {"code": "request_invalid", "detail": "approval_id"})
        self.assertEqual(res_ans, {"code": "request_invalid", "detail": "approval_id"})
        self.assertEqual(res_ans_bad, {"code": "request_invalid", "detail": "approval_id"})


if __name__ == "__main__":
    unittest.main()
