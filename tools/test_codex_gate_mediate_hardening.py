"""Regression checks for Codex gate MEDIATE delivery and subprocess timeouts."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.ci import codex_gate as gate


class GateTests(unittest.TestCase):
    def setUp(self):
        self.sha = "b" * 40
        self.repo = "example/project"
        self.event = {
            "review": {"user": {"login": gate.CODEX_REVIEW_LOGIN, "type": "Bot", "id": gate.CODEX_REVIEW_ID},
                       "commit_id": self.sha, "body": "CODEX-GATE: MEDIATE"},
            "pull_request": {"number": 42, "head": {"sha": self.sha, "repo": {"full_name": self.repo}}},
        }
        self.writes = []
        self.comments = []
        self.writer = {"login": "writer", "id": 17, "type": "User"}

    def deliver(self, *, fail=None):
        def gh(args, token, input_text=None):
            if args == ["api", "user"]:
                return json.dumps(self.writer)
            if "--paginate" in args:
                return json.dumps(self.comments)
            if args[:2] == ["workflow", "run"]:
                self.assertEqual(args[2], gate.MEDIATE_WORKFLOW)
                self.writes.append("dispatch")
                if fail == "dispatch":
                    raise subprocess.CalledProcessError(1, args)
            else:
                self.assertIn("--input", args)
                body = json.loads(input_text)["body"]
                self.assertEqual(body, gate.acted_comment_body(self.sha, "MEDIATE"))
                self.writes.append("marker")
                if fail == "marker":
                    raise OSError("comment unavailable")
                self.comments.append({"body": body, "user": self.writer, "id": 1})
            return ""

        with mock.patch.object(gate, "emit"), mock.patch.object(gate, "log"):
            return gate.run_verdict(self.event, self.repo, "write", "read", "main", gh=gh)

    def test_dispatch_failure_then_retry_and_deduplication(self):
        with mock.patch.object(gate, "notice") as notice:
            self.deliver(fail="dispatch")
            notice.assert_called_once()
        self.assertEqual(self.writes, ["dispatch"])
        self.assertEqual(self.deliver()["action"], "mediate")
        self.assertEqual(self.writes, ["dispatch", "dispatch", "marker"])
        self.assertEqual(self.deliver()["action"], "already-acted")
        self.assertEqual(len(self.writes), 3)

    def test_accepted_dispatch_with_unconfirmed_marker_is_reported(self):
        with mock.patch.object(gate, "notice") as notice:
            self.deliver(fail="marker")
        self.assertEqual(self.writes, ["dispatch", "marker"])
        self.assertIn("dispatch accepted", notice.call_args.args[0])
        self.assertIn("uncertain", notice.call_args.args[0])

    def test_gh_timeout_is_a_transport_error(self):
        with mock.patch.object(gate.subprocess, "run") as run:
            run.side_effect = [subprocess.TimeoutExpired(["gh"], 60),
                               subprocess.CompletedProcess(["gh"], 0, stdout="[]")]
            result = gate._retry_listing(lambda: gate._gh(["api", "user"], "read"), sleep=lambda _: None)
        self.assertEqual(result, "[]")
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertEqual(call.kwargs["timeout"], 60)
            self.assertEqual(call.kwargs["encoding"], "utf-8")
            self.assertEqual(call.kwargs["errors"], "replace")


if __name__ == "__main__":
    unittest.main()
