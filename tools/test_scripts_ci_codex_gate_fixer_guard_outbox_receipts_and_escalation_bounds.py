#!/usr/bin/env python3
"""Fail-closed bounds of the scripts/ci gate, guard, scan and escalation modules.

Every test outside ``FrozenModuleContractTests`` failed on the code it was written against.
That class pins behavior of the modules this change leaves alone. Offline, standard library only.
"""
from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / "scripts" / "ci"
REPO = "acme/example"
A, B, C = "a" * 40, "b" * 40, "c" * 40
DEEP = "[" * 500_000  # past the JSON scanner's nesting limit on every supported interpreter
BAD_JSON = {"deep": DEEP, "nan": '{"id": NaN}', "overflow": '{"id": 1e999}', "minus-infinity": '{"id": -Infinity}',
            "duplicate": '{"id": 1, "id": 2}', "nested-duplicate": '{"user": {"type": "Bot", "type": "User"}}'}


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"bounds_{name}", CI / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = load("codex_gate")
guard = load("claude_fixer_guard")
scan = load("claude_conflict_scan")
escalation = load("fixer_failure_escalation")
receipts = escalation.receipts
CODEX = {"login": gate.CODEX_REVIEW_LOGIN, "type": "Bot", "id": gate.CODEX_REVIEW_ID}
WRITER = {"login": "gate-writer", "id": 99, "type": "User"}
ACTIONS = {"login": "github-actions[bot]", "id": receipts.ACTIONS_ID, "type": "Bot"}


@contextlib.contextmanager
def quiet():
    """Capture stdout and stderr; never append to a real GITHUB_OUTPUT."""
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.dict(os.environ, {"GITHUB_OUTPUT": "", "GITHUB_STEP_SUMMARY": ""}), \
            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        yield out, err


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name).resolve()

    def write(self, name: str, text: str) -> Path:
        path = self.path / name
        path.write_text(text, encoding="utf-8", newline="\n")
        return path


class FakeGitHub:
    """The issue, label and event state codex_gate reads and writes through gh."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []
        self.comments: list[dict] = []
        self.events: list[dict] = []
        self.label = False
        self.pull = {"number": 7, "state": "open", "draft": False, "head": {"sha": A, "repo": {"full_name": REPO}}}

    def _event(self, kind: str, actor: dict) -> None:
        self.events.append({"id": len(self.events) + 1, "event": kind, "label": {"name": "ci:full"}, "actor": actor})

    def __call__(self, args, token, input_text=None) -> str:
        self.calls.append(list(args))
        path = next((a for a in args if a.startswith("repos/")), "")
        if args[:2] == ["workflow", "run"]:
            return ""
        if args == ["api", "user"]:
            return json.dumps(WRITER)
        if "DELETE" in args:
            self.label = False
            self._event("unlabeled", ACTIONS)
            return ""
        if input_text is not None and path.endswith("/labels"):
            self.label = True
            self._event("labeled", WRITER)
            return "{}"
        if input_text is not None:
            self.comments.append({"id": len(self.comments) + 1, "body": json.loads(input_text)["body"],
                                  "user": WRITER if token == "pat" else ACTIONS})
            return "{}"
        for part, rows in (("/comments?", self.comments), ("/events?", self.events), ("/reviews?", [])):
            if part in path:
                return json.dumps(rows)
        return json.dumps(self.pull)

    def dispatched(self) -> bool:
        return any(call[:2] == ["workflow", "run"] for call in self.calls)


def review_event(verdict: str, **review) -> dict:
    return {"review": {"user": dict(CODEX), "body": f"CODEX-GATE: {verdict}", "commit_id": A} | review,
            "pull_request": {"number": 7, "draft": False, "head": {"sha": A, "repo": {"full_name": REPO}}}}


class CodexGateTests(TempCase):
    def request(self, github: FakeGitHub, **pull) -> dict:
        with quiet():
            return gate.run_request({"pull_request": github.pull | pull}, REPO, "pat", "read", gh=github)

    def verdict(self, github: FakeGitHub, event: dict) -> dict:
        with quiet():
            return gate.run_verdict(event, REPO, "pat", "read", "master", gh=github)

    def test_quoted_fenced_verdict_is_not_a_verdict(self) -> None:
        for opening, closing in (("```", "```"), ("```diff", "```"), ("~~~", "~~~~"), ("   ````md", "````"), ("```", "")):
            body = f"The new file contains:\n{opening}\nCODEX-GATE: READY\n{closing}\nStill reviewing."
            for text in (body, body.replace("\n", "\r\n")):
                with self.subTest(opening=opening, crlf="\r" in text):
                    self.assertIsNone(gate.parse_verdict(text))
        # A fence of another kind or a shorter one does not close the block.
        self.assertIsNone(gate.parse_verdict("````\n```\nCODEX-GATE: READY\n~~~~\nCODEX-GATE: READY\n````"))
        github = FakeGitHub()
        got = self.verdict(github, review_event("", body="Quote:\n```\nCODEX-GATE: MEDIATE\n```\nPending."))
        self.assertEqual((got["action"], github.dispatched()), ("no-verdict", False))
        # The real line after a closed block, or after inline code, still counts.
        for text in ("```\nx\n```\nCODEX-GATE: READY", "```inline```\nCODEX-GATE: READY\r\n", "CODEX-GATE:READY \t"):
            self.assertEqual(gate.parse_verdict(text), "READY")

    def test_verdict_must_be_one_line(self) -> None:
        for text in ("CODEX-GATE:\nREADY", "CODEX-GATE:\n\n\nMEDIATE", "CODEX-GATE:\r\nREADY"):
            with self.subTest(text=text):
                self.assertIsNone(gate.parse_verdict(text))

    def test_listing_rejects_ambiguous_json_as_listing_error(self) -> None:
        for name, text in BAD_JSON.items():
            with self.subTest(name), self.assertRaises(gate.ListingError):
                gate._parse_json_list(DEEP if name == "deep" else f"[{text}]")

    def test_malformed_history_rows_are_not_dropped(self) -> None:
        for rows in ('["x"]', '[{"id": 1}, null]', '[{"id": 1}][[]]'):
            for read in (gate.list_comment_records, gate.list_reviews):
                with self.subTest(rows=rows, read=read.__name__), self.assertRaises(gate.ListingError):
                    read(REPO, "7", "read", gh=lambda *_args, rows=rows: rows)

    def test_ready_head_requires_an_explicit_non_draft(self) -> None:
        live = FakeGitHub().pull
        self.assertTrue(gate.current_ready_head(REPO, "7", A, "read", gh=lambda *_a: json.dumps(live)))
        without = {k: v for k, v in live.items() if k != "draft"}
        for pull in (without, live | {"draft": None}, live | {"draft": 0}, live | {"draft": ""}, [], None, "x",
                     live | {"head": "x"}, live | {"head": {"sha": A, "repo": "x"}}):
            with self.subTest(pull=pull):
                self.assertIs(gate.current_ready_head(REPO, "7", A, "read", gh=lambda *_a, p=pull: json.dumps(p)), False)

    def test_ready_head_refuses_a_repeated_draft_key(self) -> None:
        text = '{"draft": true, ' + json.dumps(FakeGitHub().pull)[1:]
        with self.assertRaises(ValueError):
            gate.current_ready_head(REPO, "7", A, "read", gh=lambda *_a: text)

    def test_main_skips_an_ambiguous_event_file(self) -> None:
        for name, text in BAD_JSON.items():
            env = {"GITHUB_REPOSITORY": REPO, "GITHUB_EVENT_PATH": str(self.write("event.json", text)),
                   "CODEX_GATE_MODE": "verdict", "GITHUB_OUTPUT": ""}
            with self.subTest(name), quiet() as (out, _err), mock.patch.dict(os.environ, env), \
                    mock.patch.object(gate, "run_verdict") as run:
                self.assertEqual(gate.main([]), 0)
                run.assert_not_called()
                self.assertIn("action=skip", out.getvalue())

    def test_only_the_trigger_account_can_mark_a_head_as_requested(self) -> None:
        forgers = ({"login": "mallory", "id": 5, "type": "User"}, WRITER | {"id": 5}, WRITER | {"id": 99.0},
                   WRITER | {"type": "Bot"}, None, "gate-writer")
        for body in (gate.gate_marker(A), gate.request_comment_body(A) + gate.acted_comment_body(A, "MEDIATE")):
            for user in forgers:
                with self.subTest(user=user):
                    github = FakeGitHub()
                    github.comments = [{"id": 1, "body": body, "user": user}]
                    self.assertEqual(self.request(github)["action"], "post")
                    self.assertIn("@codex review", github.comments[-1]["body"])
        github = FakeGitHub()
        github.comments = [{"id": 1, "body": gate.request_comment_body(A), "user": WRITER}]
        self.assertEqual(self.request(github)["action"], "already")
        self.assertEqual(len(github.comments), 1)

    def test_request_without_a_number_or_draft_state_never_proceeds(self) -> None:
        for change in ({"number": None}, {"number": "7;x"}, {"number": 0}, {"draft": None}, {"draft": 0}, {"head": "x"}):
            with self.subTest(change=change):
                github = FakeGitHub()
                got = self.request(github, **change)
                self.assertEqual((got["action"], got["proceed"]), ("skip", "false"))
                self.assertEqual(github.comments, [])

    def test_review_without_a_commit_never_acts_on_the_current_head(self) -> None:
        for commit in (None, ""):
            github = FakeGitHub()
            got = self.verdict(github, review_event("MEDIATE", commit_id=commit))
            self.assertEqual((got["action"], github.dispatched(), github.comments), ("skip", False, []))

    def test_verdict_needs_an_explicit_non_draft_event(self) -> None:
        for draft in (None, 0, "", []):
            github, event = FakeGitHub(), review_event("MEDIATE")
            event["pull_request"]["draft"] = draft
            self.assertEqual(self.verdict(github, event)["action"], "skip-fork")
            self.assertEqual(github.calls, [])

    def test_own_label_is_rolled_back_when_the_final_check_breaks(self) -> None:
        for error in (RecursionError("nested receipt"), TypeError("bad row"), AttributeError("bad user")):
            with self.subTest(error=type(error).__name__):
                github = FakeGitHub()
                with mock.patch.object(gate, "readiness_blocked", side_effect=[False, error]):
                    self.assertEqual(self.verdict(github, review_event("READY"))["action"], "skip-readiness")
                self.assertTrue(any("claude-fixer-ci-owned:" in c["body"] for c in github.comments))
                self.assertFalse(github.label)

    def test_interrupt_rolls_back_the_label_and_still_propagates(self) -> None:
        for error in (KeyboardInterrupt, SystemExit):
            with self.subTest(error=error.__name__):
                github = FakeGitHub()
                with mock.patch.object(gate, "readiness_blocked", side_effect=[False, error()]), self.assertRaises(error):
                    self.verdict(github, review_event("READY"))
                self.assertFalse(github.label)
                self.assertFalse(any("acted: READY" in c["body"] for c in github.comments))

    def test_malformed_reads_skip_the_verdict_instead_of_crashing(self) -> None:
        for error in (RecursionError("deep"), AttributeError("bad"), TypeError("bad")):
            github = FakeGitHub()
            with mock.patch.object(gate, "readiness_blocked", side_effect=error):
                self.assertEqual(self.verdict(github, review_event("READY"))["action"], "skip-listing")
            self.assertFalse(github.label)

    def test_gh_calls_are_time_bounded_and_a_timeout_is_a_failed_call(self) -> None:
        def run(args, **kwargs):
            self.assertGreater(kwargs.get("timeout") or 0, 0)
            raise subprocess.TimeoutExpired(args, kwargs["timeout"])
        with mock.patch.object(gate.subprocess, "run", side_effect=run), \
                self.assertRaises(subprocess.CalledProcessError) as caught:
            gate._gh(["api", "x"], "token")
        # Not a proven rejection, so a timed-out label write stays uncertain.
        self.assertIsNone(receipts.known_label_rejection(caught.exception))

    def test_retry_budget_must_be_a_positive_integer(self) -> None:
        for attempts in (0, -1, True, 1.0, float("nan")):
            read = mock.Mock(return_value=[])
            with self.subTest(attempts=attempts), self.assertRaises(ValueError):
                gate._retry_listing(read, attempts=attempts)
            read.assert_not_called()

    def test_login_subclass_and_option_like_ref_are_refused(self) -> None:
        class Spoof(str):
            __hash__ = str.__hash__

            def __ne__(self, other):
                return False
        self.assertFalse(gate.is_codex_reviewer(CODEX | {"login": Spoof("mallory")}))
        github = FakeGitHub()
        self.assertFalse(gate.dispatch_workflow(REPO, gate.MEDIATE_WORKFLOW, "--repo", {}, "pat", gh=github))
        self.assertEqual(github.calls, [])


CONFIG = {"repo": REPO, "number": "7", "base": A, "ref": "fix"}


def guard_pr(sha: str = A) -> dict:
    return {"state": "open", "labels": [], "head": {"sha": sha, "ref": "fix", "repo": {"full_name": REPO}}}


class FixerGuardTests(TempCase):
    def main(self, *argv: str, **env: str):
        """Run the installed hook's entry point from self.path."""
        self.write("context.json", json.dumps(CONFIG | {"receipts": env.pop("receipts", [])}))
        with quiet() as (out, err), mock.patch.object(guard, "__file__", str(self.path / "pre-push")), \
                mock.patch.object(sys, "argv", ["pre-push", *argv]), mock.patch.dict(os.environ, env), \
                mock.patch.object(sys, "stdin", io.StringIO(f"HEAD {B} refs/heads/fix {A}\n")):
            return guard.main(), out.getvalue(), err.getvalue()

    def test_ambiguous_execution_file_is_never_a_completed_model(self) -> None:
        good = '{"type": "result", "subtype": "success", "num_turns": 3%s}'
        self.assertEqual(guard.execution_reason(self.write("ok.json", good % ""), "success"), "model-completed")
        for name, text in {"deep": DEEP, "error": good % ', "is_error": true, "is_error": false',
                           "denied": good % ', "permission_denials": [1], "permission_denials": []',
                           "nan": good % ', "cost": NaN', "overflow": good % ', "cost": 1e999'}.items():
            with self.subTest(name):
                path = self.write("execution.json", text)
                self.assertEqual(guard.execution_reason(path, "success"), "execution-result-unavailable")
                self.assertEqual(guard.execution_reason(str(path), "failure"), "model-step-failed-or-timed-out")

    def test_terminal_state_must_be_small_and_unambiguous(self) -> None:
        def read(path):
            return guard_pr(B) if "/pulls/" in path else {"status": "ahead"}
        good = json.dumps({"candidate": B})
        for name, text, pushed in (("good", good, B), ("padded", good + " " * 5000, "unverified"), ("deep", DEEP, "unverified"),
                                   ("duplicate", '{"candidate": "%s", "candidate": "%s"}' % (C, B), "unverified")):
            with self.subTest(name):
                body = guard.terminal(CONFIG, self.write("attempt.json", text), "", "failure", read=read)
                self.assertIn(f"live PR: `{pushed}`", body)

    def test_execution_file_must_be_a_regular_file(self) -> None:
        result = '{"type": "result", "subtype": "success", "num_turns": 3}'
        target = self.write("real.json", result)
        if hasattr(os, "mkfifo"):
            link, fifo = self.path / "link.json", self.path / "fifo.json"
            link.symlink_to(target)
            self.assertEqual(guard.execution_reason(link, "success"), "execution-result-unavailable")
            os.mkfifo(fifo)
            writer = threading.Thread(target=lambda: fifo.write_text(result, encoding="utf-8"), daemon=True)
            writer.start()
            try:
                self.assertEqual(guard.execution_reason(fifo, "success"), "execution-result-unavailable")
            finally:
                if writer.is_alive():  # release a writer nobody read from
                    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
                    writer.join(10)
                    os.close(reader)
        # Portable form of the same rule: the name's own type is checked, not its target's.
        lstat = os.lstat

        def linked(path, **kwargs):
            info = lstat(path, **kwargs)
            return os.stat_result((0o120777, *tuple(info)[1:])) if Path(path) == target else info
        with mock.patch.object(os, "lstat", linked):
            self.assertEqual(guard.execution_reason(target, "success"), "execution-result-unavailable")

    def test_nested_receipt_leaves_the_audit_unverified(self) -> None:
        item = {"root": 1, "fingerprint": "f" * 64, "base": A}
        history = [{"id": 1, "user": ACTIONS, "body": "<!-- claude-fixer-observation:" + DEEP + " -->"}]
        root = {"id": 1, "body": "x", "user": {"login": "devin-ai-integration[bot]", "type": "Bot", "id": receipts.DEVIN_ID}}
        item["fingerprint"] = receipts.digest("x")

        def read(path):
            return history if "/issues/" in path else [root] if "/comments?" in path else guard_pr()
        self.assertIn("audit: unverified", guard.receipt_audit(CONFIG | {"receipts": [item]}, read, receipts))

    def test_half_loaded_receipt_consumer_is_not_used(self) -> None:
        self.write("receipts.py", "def terminal_receipts(*args, **kwargs):\n"
                   "    return [{'root': 1, 'status': 'verified-addressed'}]\nraise ValueError('truncated install')\n")

        def api(path, timeout=30):
            return [] if "/comments?" in path else guard_pr()
        with mock.patch.object(guard, "api", api), mock.patch.object(guard, "command", return_value=""):
            code, out, _err = self.main("terminal", MODEL_OUTCOME="failure", EXECUTION_FILE="",
                                        receipts=[{"root": 1, "fingerprint": "f" * 64, "base": A}])
        self.assertEqual(code, 0)
        self.assertIn("audit: unverified", out)
        self.assertNotIn("verified-addressed", out)

    def test_hook_reports_a_malformed_live_read_as_a_stop(self) -> None:
        for live in ([], None, guard_pr() | {"head": "x"}):
            with self.subTest(live=live), \
                    mock.patch.object(guard, "command", side_effect=lambda args, **_k: B if args[1] == "rev-parse" else A):
                (self.path / "attempt.json").unlink(missing_ok=True)
                with mock.patch.object(guard.current_pr, "__defaults__", (lambda _p, live=live: live, False)), \
                        mock.patch.object(guard.guard, "__defaults__", (lambda _p, live=live: live, guard.command, "")):
                    code, _out, err = self.main("origin", f"https://github.com/{REPO}.git")
                self.assertEqual(code, 1)
                self.assertIn("Stop this run", err)
                self.assertEqual(json.loads((self.path / "attempt.json").read_text(encoding="utf-8")), {})

    def test_replace_refs_and_grafts_cannot_forge_ancestry(self) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | {
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        for forge in ("replace", "graft"):
            repo = self.path / forge
            repo.mkdir()

            def git(*args, repo=repo):
                return subprocess.run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
                                      cwd=repo, env=env, check=True, capture_output=True, text=True, timeout=60).stdout.strip()
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "base")
            base = git("rev-parse", "HEAD")
            git("checkout", "-q", "--orphan", "other")
            git("commit", "-q", "--allow-empty", "-m", "unrelated")
            candidate = git("rev-parse", "HEAD")
            if forge == "replace":
                git("replace", "--graft", candidate, base)
            else:
                (repo / ".git" / "info").mkdir(exist_ok=True)
                (repo / ".git" / "info" / "grafts").write_text(f"{candidate} {base}\n", encoding="utf-8", newline="\n")
            self.assertEqual(git("merge-base", base, candidate), base)  # the forgery works on plain git
            state = self.path / f"{forge}.json"
            with self.subTest(forge), quiet(), mock.patch.dict(os.environ, env, clear=True), \
                    self.assertRaises((ValueError, subprocess.CalledProcessError)):
                guard.guard(CONFIG | {"base": base}, f"HEAD {candidate} refs/heads/fix {base}", "origin", state,
                            read=lambda _p, base=base: guard_pr(base), remote_url=f"https://github.com/{REPO}.git",
                            git=lambda args, repo=repo: guard.command(args, cwd=repo))
            self.assertEqual(json.loads(state.read_text(encoding="utf-8")), {})

    def test_hard_linked_reply_file_cannot_expose_another_file(self) -> None:
        (self.path / ".claude-fixer-replies").mkdir()
        secret = self.write(".env", "FIXTURE=1")
        os.link(secret, self.path / ".claude-fixer-replies" / "body.txt")
        run = mock.Mock(return_value="{}")
        args = ["comment", ".claude-fixer-replies/body.txt"]
        with mock.patch.object(guard.Path, "cwd", return_value=self.path):
            with self.assertRaises(ValueError):
                guard.model_api(CONFIG, args, run=run, read=lambda _p: guard_pr())
            run.assert_not_called()
            secret.unlink()  # an ordinary single-name file is still posted
            guard.model_api(CONFIG, args, run=run, read=lambda _p: guard_pr())
        run.assert_called_once()


class EscalationWorld:
    """Three reserved attempts on PR 1 and one attempt-1 run that failed in the pinned action."""

    def __init__(self) -> None:
        body = '<!-- devin-review-comment {"kind":"bug"} -->\nBug'
        self.threads = [{"id": "thread1", "isResolved": False, "isOutdated": False, "comments": {"nodes": [
            {"databaseId": 1, "body": body, "author": {"login": "devin-ai-integration", "__typename": "Bot"}}]}}]
        self.comments = [{"id": 1, "body": body,
                          "user": {"login": "devin-ai-integration[bot]", "type": "Bot", "id": receipts.DEVIN_ID}}]
        self.history: list[dict] = []
        items = receipts.prepare_observations(receipts.findings(self.threads, self.comments), [], [], lambda _l: "write", self.record)
        key = receipts.attempt_key(A, items)
        for run in (10, 11, 12):
            self.record(receipts.marker("attempt", key | {"run": str(run), "attempt": "1"}))
        self.pull = {"number": 1, "state": "open", "draft": False, "user": {"login": "owner", "type": "User"},
                     "head": {"sha": A, "ref": "fix", "repo": {"full_name": REPO}}}
        self.run = {"id": 10, "run_attempt": 1, "workflow_id": 1, "path": escalation.WORKFLOW, "event": "pull_request_review",
                    "status": "completed", "conclusion": "failure", "head_sha": A, "head_branch": "fix",
                    "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO}, "pull_requests": [{"number": 1}]}
        self.job = {"id": 123, "run_id": 10, "run_attempt": 1, "name": "devin-review-fix", "status": "completed",
                    "conclusion": "failure", "steps": [
                        {"number": 8, "name": f"{escalation.CONTEXT_PREFIX}{A}:{key['fingerprint']}", "conclusion": "success"},
                        {"number": 9, "name": f"Run {escalation.ACTION_USES}", "conclusion": "failure"}]}
        self.jobs_total: object = 1
        self.active: object = 0

    def record(self, body: str) -> None:
        self.history.append({"id": 100 + len(self.history), "user": ACTIONS, "body": body})

    def read(self, path, body=None, *, public=False):
        if path == "graphql":
            return {"data": {"repository": {"pullRequest": {"reviewThreads": {
                "nodes": copy.deepcopy(self.threads), "pageInfo": {"hasNextPage": False, "endCursor": None}}}}}}
        if "/actions/runs/" in path and "/jobs?" not in path:
            run = int(path.split("/runs/")[1].split("/")[0])
            return copy.deepcopy(self.run) if run == 10 else self.run | {"id": run, "conclusion": "success"}
        for part, value in (("/permission", {"permission": "write"}), ("/issues/1/comments?", self.history),
                            ("/pulls/1/comments?", self.comments), ("/pulls/1", self.pull), ("/contents/", {"sha": "trusted"}),
                            ("/jobs?", {"total_count": self.jobs_total, "jobs": [self.job]}),
                            ("/runs?", {"total_count": self.active}),
                            ("/actions/workflows/claude.yml", {"id": 1, "path": escalation.WORKFLOW})):
            if part in path:
                return copy.deepcopy(value)
        return {"private": False, "default_branch": "main"}

    def evidence(self):
        return escalation.Evidence(REPO, 1, self.read)


class EscalationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.world = EscalationWorld()
        evidence = self.world.evidence()
        self.assertEqual(set(evidence.collect()), {"thread1"})  # the unmodified fixture is complete proof
        self.assertTrue(evidence.fresh())

    def refused(self) -> bool:
        try:
            return self.world.evidence().collect() == {}
        except escalation.Unverified:
            return True

    def test_reader_refuses_ambiguous_json(self) -> None:
        for name, text in BAD_JSON.items():
            with self.subTest(name), mock.patch.object(escalation.subprocess, "run", return_value=mock.Mock(stdout=text)), \
                    self.assertRaises(escalation.ReadUnavailable):
                escalation.Reader().read("fixture")

    def test_failed_anonymous_read_closes_its_response(self) -> None:
        for status in (404, 503):
            bodies = [io.BytesIO(b"{}"), io.BytesIO(b"{}")]
            errors = [urllib.error.HTTPError("https://example.invalid", status, "x", {}, body) for body in bodies]
            with self.subTest(status=status), mock.patch.object(escalation.time, "sleep"), \
                    mock.patch.object(escalation.urllib.request, "urlopen", side_effect=errors) as opened:
                with self.assertRaises(escalation.ReadUnavailable) as caught:
                    escalation.Reader().read("fixture", public=True, anonymous=True)
                self.assertEqual(caught.exception.status, status)
                self.assertTrue(all(body.closed for body in bodies[:opened.call_count]))

    def test_listing_with_a_non_object_row_is_unverified(self) -> None:
        for row in (None, "x", 7, []):
            with self.subTest(row=row), self.assertRaises(escalation.Unverified):
                escalation.listing(lambda _p, row=row: [row], "fixture")

    def test_quiet_queue_needs_an_integer_zero(self) -> None:
        for active in (False, 0.0):
            with self.subTest(active=active):
                evidence = self.world.evidence()
                self.assertTrue(evidence.collect())
                self.world.active = active
                self.assertFalse(evidence.fresh())

    def test_boolean_or_float_identities_prove_nothing(self) -> None:
        clean = copy.deepcopy(self.world.__dict__)
        for name, field in (("run", "run_attempt"), ("run", "workflow_id"), ("job", "run_attempt"), ("pull", "number")):
            for value in (True, 1.0):
                with self.subTest(name=name, field=field, value=value):
                    self.world.__dict__.update(copy.deepcopy(clean))
                    getattr(self.world, name)[field] = value
                    self.assertTrue(self.refused())
        for value in (True, 1.0):
            self.world.__dict__.update(copy.deepcopy(clean))
            self.world.jobs_total = value
            self.assertTrue(self.refused())
        self.world.__dict__.update(copy.deepcopy(clean))
        self.world.run["pull_requests"] = [{"number": True}]
        self.assertTrue(self.refused())

    def test_job_identity_and_step_order_must_be_proven(self) -> None:
        clean = copy.deepcopy(self.world.job)
        for step, value in ((0, None), (0, True), (0, float("nan")), (0, -1), (1, float("inf"))):
            with self.subTest(step=step, value=value):
                self.world.job = copy.deepcopy(clean)
                self.world.job["steps"][step]["number"] = value
                self.assertTrue(self.refused())
        self.world.job = copy.deepcopy(clean)
        del self.world.job["steps"][0]["number"]
        self.assertTrue(self.refused())
        for value in (0, -5):
            self.world.job = clean | {"id": value}
            self.assertTrue(self.refused())

    def test_missing_head_branch_is_not_a_match(self) -> None:
        for ref in (None, ""):
            self.world.pull["head"]["ref"] = self.world.run["head_branch"] = ref
            self.assertTrue(self.refused())

    def test_nested_receipt_and_malformed_recheck_are_unverified(self) -> None:
        evidence = self.world.evidence()
        self.assertTrue(evidence.collect())
        self.world.record("<!-- claude-fixer-attempt:" + DEEP + " -->")
        with self.assertRaises(escalation.Unverified):
            self.world.evidence().collect()
        with self.assertRaises(escalation.Unverified):
            evidence.fresh()
        for broken in ([], None, "x"):
            evidence.read = lambda _path, *_a, broken=broken, **_k: broken
            with self.subTest(broken=broken), self.assertRaises(escalation.Unverified):
                evidence.fresh()


def conflicted(number=7, **change) -> dict:
    return {"number": number, "state": "open", "mergeable": False, "mergeable_state": "dirty", "labels": [],
            "user": {"login": "writer"}, "head": {"ref": f"f/{number}", "sha": A, "repo": {"full_name": REPO}},
            "base": {"ref": "main"}} | change


class ConflictScanTests(unittest.TestCase):
    def select(self, *prs, level: str = "write", **kwargs):
        return scan.select(list(prs), REPO, lambda _login: level, **kwargs)

    def main(self, gh, **env):
        with quiet() as (out, _err), mock.patch.object(scan.subprocess, "check_output", gh), \
                mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": REPO, "CLAUDE_FIXER_PAUSE": "", "PR_NUMBER": ""} | env):
            code = scan.main()
        return code, out.getvalue()

    def test_unreadable_run_counts_as_a_busy_fixer(self) -> None:
        for run in ("x", None, {}, {"event": "issue_comment"}, {"id": True, "event": "push"}, {"id": 2}, {"id": 2, "event": None}):
            for current in ("", "1"):
                with self.subTest(run=run, current=current):
                    self.assertTrue(scan.fixer_busy(REPO, current, lambda _p, run=run: {"workflow_runs": [run]}))
        self.assertFalse(scan.fixer_busy(REPO, "1", lambda _p: {"workflow_runs": [{"id": 1, "event": "issue_comment"}]}))

    def test_any_failed_run_lookup_counts_as_busy(self) -> None:
        for error in (RecursionError("deep"), subprocess.TimeoutExpired("gh", 1), AttributeError("x"), TypeError("x")):
            with self.subTest(error=type(error).__name__):
                self.assertTrue(scan.fixer_busy(REPO, "1", mock.Mock(side_effect=error)))

    def test_cap_must_be_a_real_count(self) -> None:
        for cap in (float("nan"), float("inf"), True, -1, 2.0, "3", None):
            with self.subTest(cap=cap), self.assertRaises(ValueError):
                self.select(*(conflicted(n) for n in range(1, 9)), max_prs=cap)
        self.assertEqual(self.select(conflicted(), max_prs=0)[0], [])

    def test_matrix_number_is_a_positive_integer(self) -> None:
        for number in (True, "7", "7;id", "7\ncount=9", 1.5, -4, 0, None, 10 ** 10):
            with self.subTest(number=number):
                chosen, audit = self.select(conflicted() | {"number": number})
                self.assertEqual((chosen, audit), ([], ["conflict-scan: pr=? skip=bad-number"]))

    def test_one_malformed_pr_does_not_stop_the_others(self) -> None:
        for bad in ("x", None, conflicted(1, head="x"), conflicted(1, base=["x"]), conflicted(1, user="x"),
                    conflicted(1, head={"ref": "f/1", "sha": A, "repo": "x"})):
            with self.subTest(bad=bad):
                self.assertEqual([c["number"] for c in self.select(bad, conflicted(2))[0]], ["2"])

    def test_option_like_refs_are_unsafe(self) -> None:
        head = conflicted()["head"]
        for pr in (conflicted(head=head | {"ref": "-f"}), conflicted(head=head | {"ref": "--detach"}), conflicted(base={"ref": "-x"})):
            chosen, audit = self.select(pr)
            self.assertEqual((chosen, audit), ([], ["conflict-scan: pr=7 skip=unsafe-ref"]))

    def test_permission_text_cannot_forge_a_log_command(self) -> None:
        for level in ("x\n::error::forged", "x\r::add-mask::y", "none " * 50):
            self.assertEqual(self.select(conflicted(), level=level)[1],
                             ["conflict-scan: pr=7 skip=author-permission-unreadable"])

    def test_window_size_is_checked_and_the_result_is_a_copy(self) -> None:
        numbers = ["1", "2", "3"]
        for size in (0, -1, True, 2.0):
            with self.subTest(size=size), self.assertRaises(ValueError):
                scan.rotate_window(numbers, 0.0, size)
        scan.rotate_window(numbers, 0.0).clear()
        self.assertEqual(numbers, ["1", "2", "3"])

    def test_dispatched_number_must_be_ascii_decimal(self) -> None:
        for value in ("\u00b2", "\uff17", "0", "007", "1" * 11):
            with self.subTest(value=ascii(value)):
                gh = mock.Mock(side_effect=lambda args, **_k: '{"workflow_runs": []}' if "/runs?" in args[-1] else "[]")
                code, out = self.main(gh, PR_NUMBER=value)
                self.assertEqual(code, 0)
                self.assertIn("bad-input", out)
                gh.assert_not_called()

    def test_main_selects_nothing_on_an_ambiguous_or_hung_read(self) -> None:
        def after_runs(answer):
            def gh(args, **kwargs):
                self.assertGreater(kwargs.get("timeout") or 0, 0)
                if "/runs?" in args[-1]:
                    return '{"workflow_runs": []}'
                if isinstance(answer, Exception):
                    raise answer
                return answer
            return gh
        cases = {name: DEEP if name == "deep" else f"[{text}]" for name, text in BAD_JSON.items()}
        for name, answer in (cases | {"hung": subprocess.TimeoutExpired("gh", 1)}).items():
            with self.subTest(name):
                code, out = self.main(after_runs(answer))
                self.assertEqual(code, 0)
                self.assertIn("fetch-failed", out)
                self.assertIn("count=0\nprs=[]", out)


class FrozenModuleContractTests(TempCase):
    """claude.yml and claude-conflict-writer.yml embed these four sources byte for byte; they are unchanged."""

    def test_pr_fixer_gate_authorizes_only_a_human_writer_on_a_writers_open_pr(self) -> None:
        module = load("claude_pr_fixer_gate")
        pr = conflicted()
        comment = {"body": "@claude fix", "user": {"login": "alice", "type": "User"}}

        def decide(level="write", pr=pr, **change):
            return module.evaluate("issue_comment", {"comment": comment | change}, REPO, pr=pr, permission_lookup=lambda _l: level)["mention"]
        self.assertEqual(decide(), "true")
        self.assertEqual({decide("read"), decide("Write"), decide(user={"login": "a\nb", "type": "User"}),
                          decide(user={"login": "alice", "type": "Bot"}), decide(body="@claudette"),
                          decide(pr=pr | {"state": "closed"}), decide(pr=pr | {"head": pr["head"] | {"repo": {"full_name": "x/y"}}})}, {"false"})

    def test_denials_report_masks_arguments(self) -> None:
        module = load("claude_denials")
        path = self.write("e.json", json.dumps({"type": "result", "permission_denials": [
            {"tool_name": "Bash", "tool_input": {"command": "curl -H token:abc https://example.invalid"}},
            {"tool_name": "x\n::error::y", "tool_input": {"file_path": "scripts/../.env"}}]}))
        self.assertEqual(module.report(str(path)), ["claude-denials: count=2", "claude-denials: tool=Bash input=curl [arg] [arg] [arg]",
                                                    "claude-denials: tool=[tool] input=[path]"])

    def test_outbox_refuses_bad_context_bodies_and_overflow(self) -> None:
        module = load("claude_fixer_outbox")
        config = CONFIG | {"mode": "mention"}
        module.validate(config)
        for change in ({"trigger": {"event": "issue_comment", "id": True}}, {"restored": 1}, {"ref": "a..b"}, {"mode": "x"}, {"base": A + "\n"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                module.validate(config | change)
        (self.path / ".claude-fixer-replies").mkdir()
        with mock.patch.object(module.Path, "cwd", return_value=self.path):
            for body in ("", "a<!-- b", "a\0b", "x" * (module.MAX_BODY + 1)):
                self.write(".claude-fixer-replies/b.txt", body)
                with self.assertRaises(ValueError):
                    module.read_body(".claude-fixer-replies/b.txt")
            for name in ("../.env", ".claude-fixer-replies/../.env", ".claude-fixer-replies/b.txt\n"):
                with self.assertRaises(ValueError):
                    module.read_body(name)
            for n in range(2):
                module.append({"n": n}, limit=2)
            with self.assertRaises(ValueError):
                module.append({"n": 2}, limit=2)
        self.assertEqual((self.path / module.OUTBOX).read_text(encoding="utf-8"), '{"n":0}\n{"n":1}\n')

    def test_receipts_refuse_conflicting_or_untyped_identities(self) -> None:
        row = {"id": 1, "body": "x"}
        self.assertEqual(receipts.unique_snapshot([row, dict(row)]), [row])
        for rows in ([row, row | {"body": "y"}], [{"id": True}], [{"id": 1.0}], [{"id": 0}], [row | {"n": float("nan")}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                receipts.unique_snapshot(rows)


if __name__ == "__main__":
    unittest.main()
