#!/usr/bin/env python3
"""Provider-free tests for Linear PR sync.

Acceptance:

    python -X utf8 -B tools/test_linear_pr_sync.py
"""
from __future__ import annotations

import importlib.util
import json
import traceback
from contextlib import redirect_stderr, redirect_stdout
import os
import sys
import unittest
from io import BytesIO, StringIO
from pathlib import Path
from typing import Any
from unittest import mock
from urllib.error import HTTPError
from urllib.request import Request
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / ".github" / "scripts" / "linear_pr_sync.py"
WORKFLOW = ROOT / ".github" / "workflows" / "linear-pr-sync.yml"
AGENTS = ROOT / "AGENTS.md"
CLAUDE = ROOT / "CLAUDE.md"
GOVERNANCE = ROOT / "docs" / "AGENT-GOVERNANCE.md"
CI = ROOT / ".github" / "workflows" / "ci.yml"


def load_mod():
    spec = importlib.util.spec_from_file_location("linear_pr_sync", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


mod = load_mod()
CODEX = "chatgpt-codex-connector[bot]"


def cfg(**kwargs: Any) -> mod.Config:
    values = dict(
        repo="CSL-Laboratories/recursion",
        github_token="gh-read",
        linear_api_key="lin_api_test",
        default_branch="master",
    )
    values.update(kwargs)
    return mod.Config(**values)


def pull(**kwargs: Any) -> mod.PullSnapshot:
    values = dict(
        number=191,
        title="CSL-87: Codex mediator stuck-thread workflow",
        body="Fixes CSL-87\n\n## Summary\n\nReplace the out-of-repo watch.\n",
        url="https://github.com/CSL-Laboratories/recursion/pull/191",
        author="NotSkittlz",
        state="open",
        draft=False,
        merged=False,
        mergeable_state="clean",
        head_sha="abc123def456",
        files=(".github/workflows/linear-pr-sync.yml", "AGENTS.md"),
        reviews=(),
        head_repo="CSL-Laboratories/recursion",
    )
    values.update(kwargs)
    return mod.PullSnapshot(**values)


class ParseTests(unittest.TestCase):
    def test_extracts_csl_key_from_title(self) -> None:
        self.assertEqual(mod.extract_csl_key("CSL-87: hello"), "CSL-87")
        self.assertEqual(mod.extract_csl_key("feat: CSL-12 and more"), "CSL-12")
        self.assertEqual(mod.extract_csl_key("no key here"), "")

    def test_marker_uses_short_repo_and_number(self) -> None:
        self.assertEqual(
            mod.sync_marker("CSL-Laboratories/recursion", 191),
            "<!-- pr-sync:recursion#191 -->",
        )

    def test_status_mapping(self) -> None:
        self.assertEqual(mod.pr_status(state="open", draft=True, merged=False), "draft")
        self.assertEqual(mod.pr_status(state="open", draft=False, merged=False), "open")
        self.assertEqual(mod.pr_status(state="closed", draft=False, merged=True), "merged")
        self.assertEqual(mod.pr_status(state="closed", draft=False, merged=False), "closed")

    def test_merge_flag_on_behind_and_dirty(self) -> None:
        self.assertEqual(
            mod.merge_flag("behind", "master"),
            "out of date / conflicts with master",
        )
        self.assertEqual(
            mod.merge_flag("dirty", "master"),
            "out of date / conflicts with master",
        )
        self.assertEqual(mod.merge_flag("clean", "master"), "")
        self.assertEqual(mod.merge_flag("unknown", "master"), "")

    def test_purpose_strips_html_comments_and_takes_first_lines(self) -> None:
        body = (
            "<!-- CURSOR_AGENT_PR_BODY_BEGIN -->\n"
            "Fixes CSL-87\n\n"
            "## Summary\n\n"
            "Do the thing.\n"
            "<!-- CURSOR_AGENT_PR_BODY_END -->\n"
            "more after the fold that should be ignored if we already have lines\n"
        )
        excerpt = mod.purpose_excerpt(body, max_lines=4)
        self.assertIn("Fixes CSL-87", excerpt)
        self.assertIn("Do the thing.", excerpt)
        self.assertNotIn("CURSOR_AGENT", excerpt)

    def test_review_on_head_requires_matching_sha(self) -> None:
        reviews = [
            {"user": {"login": CODEX}, "commit_id": "old", "state": "COMMENTED"},
            {"user": {"login": CODEX}, "commit_id": "abc123def456", "state": "COMMENTED"},
        ]
        self.assertTrue(mod.review_on_head(reviews, "abc123def456", CODEX))
        # The bare alias is an ordinary user login, not the Codex App.
        self.assertFalse(
            mod.review_on_head(
                [{"user": {"login": "chatgpt-codex-connector"}, "commit_id": "abc123def456", "state": "COMMENTED"}],
                "abc123def456",
                CODEX,
            )
        )
        # A [bot] login whose REST type is not Bot does not count either.
        self.assertFalse(
            mod.review_on_head(
                [{"user": {"login": CODEX, "type": "User"}, "commit_id": "abc123def456", "state": "COMMENTED"}],
                "abc123def456",
                CODEX,
            )
        )
        self.assertTrue(
            mod.review_on_head(
                [{"user": {"login": CODEX, "type": "Bot"}, "commit_id": "abc123def456", "state": "COMMENTED"}],
                "abc123def456",
                CODEX,
            )
        )
        self.assertFalse(mod.review_on_head(reviews, "other", CODEX))
        self.assertFalse(mod.review_on_head([], "abc123def456", CODEX))


class BodyTests(unittest.TestCase):
    def test_comment_includes_required_fields_and_marker(self) -> None:
        body = mod.comment_body(
            pull(
                reviews=(
                    {"user": {"login": CODEX}, "commit_id": "abc123def456", "state": "COMMENTED"},
                )
            ),
            cfg(),
        )
        self.assertIn("<!-- pr-sync:recursion#191 -->", body)
        self.assertIn("https://github.com/CSL-Laboratories/recursion/pull/191", body)
        self.assertIn("NotSkittlz", body)
        self.assertIn("**Status:** open", body)
        self.assertIn("`clean`", body)
        self.assertIn("abc123def456", body)
        self.assertIn("**Codex review on head:** yes", body)
        self.assertIn("Replace the out-of-repo watch.", body)
        self.assertIn("`.github/workflows/linear-pr-sync.yml`", body)
        self.assertIn("Linear-first (CSL-88)", body)
        self.assertIn("PR-sync comment", body)
        self.assertIn("Context7", body)
        self.assertIn("Parallel", body)
        self.assertNotIn("web research (Parallel)", body)
        self.assertIn("any deep-research source the team has", body)
        self.assertIn("Open Deep Research", body)
        self.assertIn("CSL-Laboratories/csl-research", body)
        self.assertIn("Research bodies go", body)
        self.assertIn("submissions/<record_id>/", body)
        self.assertIn("through a PR there", body)
        self.assertNotIn("submission record", body)
        self.assertIn("never to this repo", body)
        self.assertIn("digest on the Linear issue", body)
        self.assertIn("New non-public docs", body)
        self.assertIn("Existing files stay (CSL-536)", body)
        self.assertLess(body.index("<!-- pr-sync:recursion#191 -->"), body.index("Linear-first (CSL-88)"))
        self.assertNotIn("**Flag:**", body)

    def test_comment_flags_conflicts_with_default_branch(self) -> None:
        body = mod.comment_body(pull(mergeable_state="dirty"), cfg())
        self.assertIn("**Flag:** out of date / conflicts with master", body)


class FakeGitHub:
    def __init__(self, pulls: list[mod.PullSnapshot]) -> None:
        self.pulls = {p.number: p for p in pulls}

    def list_open_pr_numbers(self) -> list[int]:
        return [n for n, p in sorted(self.pulls.items()) if p.state == "open"]

    def load_pull(self, number: int, wait: bool = True) -> mod.PullSnapshot | None:
        return self.pulls.get(number)


class FakeLinear:
    def __init__(self) -> None:
        self.issues = {"CSL-87": "issue-uuid-87"}
        self.comments: dict[str, list[dict[str, str]]] = {"issue-uuid-87": []}
        self.created = 0
        self.updated = 0

    def resolve_issue(self, key: str) -> str:
        if key not in self.issues:
            raise RuntimeError(f"missing {key}")
        return self.issues[key]

    def find_comment_id(self, issue_id: str, marker: str) -> str:
        for comment in self.comments.get(issue_id, []):
            if marker in comment["body"]:
                return comment["id"]
        return ""

    def create_comment(self, issue_id: str, body: str) -> None:
        self.created += 1
        self.comments.setdefault(issue_id, []).append({"id": f"cmt-{self.created}", "body": body})

    def update_comment(self, comment_id: str, body: str) -> None:
        self.updated += 1
        for comments in self.comments.values():
            for comment in comments:
                if comment["id"] == comment_id:
                    comment["body"] = body
                    return
        raise RuntimeError("missing comment")


class UpsertTests(unittest.TestCase):
    def test_creates_then_edits_in_place(self) -> None:
        linear = FakeLinear()
        first = mod.sync_pull(pull(), cfg(), linear)
        second = mod.sync_pull(pull(head_sha="newsha"), cfg(), linear)
        self.assertEqual(first, "created")
        self.assertEqual(second, "updated")
        self.assertEqual(linear.created, 1)
        self.assertEqual(linear.updated, 1)
        bodies = [c["body"] for c in linear.comments["issue-uuid-87"]]
        self.assertEqual(len(bodies), 1)
        self.assertIn("newsha", bodies[0])
        self.assertIn("<!-- pr-sync:recursion#191 -->", bodies[0])

    def test_skips_title_without_csl_key(self) -> None:
        linear = FakeLinear()
        result = mod.sync_pull(pull(title="no key"), cfg(), linear)
        self.assertEqual(result, "skipped-no-key")
        self.assertEqual(linear.created, 0)

    def test_missing_linear_key_skips_without_writes(self) -> None:
        gh = FakeGitHub([pull()])
        linear = FakeLinear()
        code = mod.scan(cfg(linear_api_key=""), gh, None)  # type: ignore[arg-type]
        self.assertEqual(code, 0)
        self.assertEqual(linear.created, 0)

    def test_skips_fork_heads(self) -> None:
        linear = FakeLinear()
        result = mod.sync_pull(pull(head_repo="evil/fork"), cfg(), linear)
        self.assertEqual(result, "skipped-fork")
        self.assertEqual(linear.created, 0)

    def test_skips_empty_head_repo(self) -> None:
        linear = FakeLinear()
        result = mod.sync_pull(pull(head_repo=""), cfg(), linear)
        self.assertEqual(result, "skipped-fork")
        self.assertEqual(linear.created, 0)

    def test_missing_issue_does_not_abort_later_prs(self) -> None:
        class BoomThenOk(FakeLinear):
            def resolve_issue(self, key: str) -> str:
                if key == "CSL-9999":
                    raise RuntimeError("Linear issue CSL-9999 not found")
                return super().resolve_issue(key)

        gh = FakeGitHub(
            [
                pull(number=12, title="CSL-9999: missing"),
                pull(number=13, title="CSL-87: ok"),
            ]
        )
        linear = BoomThenOk()
        code = mod.scan(cfg(), gh, linear)  # type: ignore[arg-type]
        self.assertEqual(code, 0)
        self.assertEqual(linear.created, 1)
        self.assertIn("recursion#13", linear.comments["issue-uuid-87"][0]["body"])

    def test_push_path_syncs_every_open_pr(self) -> None:
        gh = FakeGitHub(
            [
                pull(number=191),
                pull(number=192, title="CSL-87: another", mergeable_state="behind"),
            ]
        )
        linear = FakeLinear()
        code = mod.scan(cfg(), gh, linear)  # type: ignore[arg-type]
        self.assertEqual(code, 0)
        self.assertEqual(linear.created, 2)
        bodies = [c["body"] for c in linear.comments["issue-uuid-87"]]
        self.assertTrue(any("recursion#192" in b for b in bodies))
        self.assertTrue(any("out of date / conflicts with master" in b for b in bodies))


class HttpGuardTests(unittest.TestCase):
    def test_refuses_merge_url(self) -> None:
        client = mod.GitHubClient(cfg())
        with self.assertRaises(RuntimeError):
            client._request("https://api.github.com/repos/a/b/pulls/1/merge")

    def test_http_error_does_not_include_token(self) -> None:
        def opener(req: Request, timeout: int = 0):
            raise HTTPError(
                req.full_url, 401, "nope", hdrs=None, fp=BytesIO(b'{"message":"bad"}')  # type: ignore[arg-type]
            )

        client = mod.GitHubClient(cfg(), opener=opener)
        with self.assertRaises(RuntimeError) as ctx:
            client._request("https://api.github.com/repos/a/b/pulls/1")
        self.assertNotIn("gh-read", str(ctx.exception))

    def test_retries_unknown_mergeable_state(self) -> None:
        payloads = [
            {
                "number": 191,
                "title": "CSL-87: x",
                "html_url": "https://github.com/CSL-Laboratories/recursion/pull/191",
                "user": {"login": "a"},
                "state": "open",
                "draft": False,
                "merged": False,
                "mergeable": None,
                "mergeable_state": "unknown",
                "head": {
                    "sha": "abc",
                    "repo": {"full_name": "CSL-Laboratories/recursion"},
                },
            },
            {
                "number": 191,
                "title": "CSL-87: x",
                "html_url": "https://github.com/CSL-Laboratories/recursion/pull/191",
                "user": {"login": "a"},
                "state": "open",
                "draft": False,
                "merged": False,
                "mergeable": False,
                "mergeable_state": "dirty",
                "head": {
                    "sha": "abc",
                    "repo": {"full_name": "CSL-Laboratories/recursion"},
                },
            },
        ]

        def fake_request(url: str, *, method: str = "GET", **_kwargs: Any) -> Any:
            if "/reviews" in url:
                return []
            if "/files" in url:
                return [{"filename": "AGENTS.md"}]
            return payloads.pop(0)

        client = mod.GitHubClient(cfg())
        with mock.patch.object(client, "_request", side_effect=fake_request), mock.patch.object(
            mod.time, "sleep"
        ) as slept:
            snap = client.load_pull(191)
        assert snap is not None
        self.assertEqual(snap.mergeable_state, "dirty")
        self.assertEqual(slept.call_count, 1)

    def test_load_pull_wait_false_does_not_sleep(self) -> None:
        pending = {
            "number": 191,
            "title": "CSL-87: x",
            "html_url": "https://github.com/CSL-Laboratories/recursion/pull/191",
            "user": {"login": "a"},
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": None,
            "mergeable_state": "unknown",
            "head": {
                "sha": "abc",
                "repo": {"full_name": "CSL-Laboratories/recursion"},
            },
        }

        def fake_request(url: str, *, method: str = "GET", **_kwargs: Any) -> Any:
            if "/reviews" in url or "/files" in url:
                return []
            return pending

        client = mod.GitHubClient(cfg())
        with mock.patch.object(client, "_request", side_effect=fake_request), mock.patch.object(
            mod.time, "sleep"
        ) as slept:
            snap = client.load_pull(191, wait=False)
        assert snap is not None
        self.assertEqual(snap.mergeable_state, "unknown")
        slept.assert_not_called()

    def test_later_prs_get_own_mergeable_retries(self) -> None:
        fetches: dict[int, int] = {n: 0 for n in range(1, 6)}

        def payload(number: int, state: str, mergeable: bool | None) -> dict[str, Any]:
            return {
                "number": number,
                "title": f"CSL-87: pr {number}",
                "html_url": f"https://github.com/CSL-Laboratories/recursion/pull/{number}",
                "user": {"login": "a"},
                "state": "open",
                "draft": False,
                "merged": False,
                "mergeable": mergeable,
                "mergeable_state": state,
                "head": {
                    "sha": "abc",
                    "repo": {"full_name": "CSL-Laboratories/recursion"},
                },
            }

        def fake_request(url: str, *, method: str = "GET", **_kwargs: Any) -> Any:
            if "/reviews" in url or "/files" in url:
                return []
            number = int(url.rstrip("/").rsplit("/", 1)[-1])
            fetches[number] = fetches.get(number, 0) + 1
            if fetches[number] == 1:
                return payload(number, "unknown", None)
            return payload(number, "dirty", False)

        client = mod.GitHubClient(cfg())
        with mock.patch.object(client, "_request", side_effect=fake_request), mock.patch.object(
            mod.time, "sleep"
        ) as slept:
            snaps = [client.load_pull(n, wait=False) for n in range(1, 6)]
            snaps = client.settle_mergeable(snaps)
        self.assertTrue(all(snap is not None and snap.mergeable_state == "dirty" for snap in snaps))
        self.assertTrue(all(count >= 2 for count in fetches.values()))
        self.assertEqual(slept.call_count, 5)
        self.assertLessEqual(slept.call_count * mod.MERGEABLE_WAIT_S, mod.MERGEABLE_DEADLINE_S)

    def test_settle_mergeable_deadline_caps_total_sleep(self) -> None:
        fetches: dict[int, int] = {}

        def payload(number: int) -> dict[str, Any]:
            return {
                "number": number,
                "title": f"CSL-87: pr {number}",
                "html_url": f"https://github.com/CSL-Laboratories/recursion/pull/{number}",
                "user": {"login": "a"},
                "state": "open",
                "draft": False,
                "merged": False,
                "mergeable": None,
                "mergeable_state": "unknown",
                "head": {
                    "sha": "abc",
                    "repo": {"full_name": "CSL-Laboratories/recursion"},
                },
            }

        def fake_request(url: str, *, method: str = "GET", **_kwargs: Any) -> Any:
            if "/reviews" in url or "/files" in url:
                return []
            number = int(url.rstrip("/").rsplit("/", 1)[-1])
            fetches[number] = fetches.get(number, 0) + 1
            return payload(number)

        now = [0.0]

        def sleep(sec: float) -> None:
            now[0] += sec

        client = mod.GitHubClient(cfg(), clock=lambda: now[0])
        client._mergeable_deadline_s = mod.MERGEABLE_WAIT_S * 2
        with mock.patch.object(client, "_request", side_effect=fake_request), mock.patch.object(
            mod.time, "sleep", side_effect=sleep
        ) as slept:
            snaps = [client.load_pull(n, wait=False) for n in (11, 12, 13)]
            snaps = client.settle_mergeable(snaps)
        self.assertEqual(slept.call_count, 2)
        self.assertEqual(fetches[11], 2)
        self.assertEqual(fetches[12], 1)
        self.assertEqual(fetches[13], 1)
        self.assertEqual([s.mergeable_state for s in snaps], ["unknown", "unknown", "unknown"])

    def test_load_pull_retries_are_per_pr(self) -> None:
        pending = {
            "number": 191,
            "title": "CSL-87: x",
            "html_url": "https://github.com/CSL-Laboratories/recursion/pull/191",
            "user": {"login": "a"},
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": None,
            "mergeable_state": "unknown",
            "head": {
                "sha": "abc",
                "repo": {"full_name": "CSL-Laboratories/recursion"},
            },
        }

        def fake_request(url: str, *, method: str = "GET", **_kwargs: Any) -> Any:
            if "/reviews" in url or "/files" in url:
                return []
            payload = dict(pending)
            payload["number"] = int(url.rstrip("/").rsplit("/", 1)[-1])
            return payload

        client = mod.GitHubClient(cfg())
        with mock.patch.object(client, "_request", side_effect=fake_request), mock.patch.object(
            mod.time, "sleep"
        ) as slept:
            first = client.load_pull(191)
            second = client.load_pull(192)
        assert first is not None and second is not None
        self.assertEqual(slept.call_count, 2 * mod.MERGEABLE_RETRIES)
        self.assertEqual(first.mergeable_state, "unknown")
        self.assertEqual(second.mergeable_state, "unknown")

    def test_settle_refresh_error_does_not_abort_later_prs(self) -> None:
        fetches: dict[int, int] = {}

        def payload(number: int, state: str, mergeable: bool | None) -> dict[str, Any]:
            return {
                "number": number,
                "title": f"CSL-87: pr {number}",
                "html_url": f"https://github.com/CSL-Laboratories/recursion/pull/{number}",
                "user": {"login": "a"},
                "state": "open",
                "draft": False,
                "merged": False,
                "mergeable": mergeable,
                "mergeable_state": state,
                "head": {
                    "sha": "abc",
                    "repo": {"full_name": "CSL-Laboratories/recursion"},
                },
            }

        def fake_request(url: str, *, method: str = "GET", **_kwargs: Any) -> Any:
            if "/reviews" in url or "/files" in url:
                return []
            number = int(url.rstrip("/").rsplit("/", 1)[-1])
            fetches[number] = fetches.get(number, 0) + 1
            if number == 11 and fetches[number] > 1:
                raise TimeoutError("timed out")
            if fetches[number] == 1:
                return payload(number, "unknown", None)
            return payload(number, "dirty", False)

        client = mod.GitHubClient(cfg())
        with mock.patch.object(client, "_request", side_effect=fake_request), mock.patch.object(
            mod.time, "sleep"
        ):
            snaps = [client.load_pull(n, wait=False) for n in (11, 12)]
            snaps = client.settle_mergeable(snaps)
        self.assertEqual(snaps[0].mergeable_state, "unknown")
        self.assertEqual(snaps[1].mergeable_state, "dirty")

    def test_settle_wall_clock_includes_request_time(self) -> None:
        now = [0.0]
        fetches: dict[int, int] = {}

        def payload(number: int) -> dict[str, Any]:
            return {
                "number": number,
                "title": f"CSL-87: pr {number}",
                "html_url": f"https://github.com/CSL-Laboratories/recursion/pull/{number}",
                "user": {"login": "a"},
                "state": "open",
                "draft": False,
                "merged": False,
                "mergeable": None,
                "mergeable_state": "unknown",
                "head": {
                    "sha": "abc",
                    "repo": {"full_name": "CSL-Laboratories/recursion"},
                },
            }

        def fake_request(url: str, *, method: str = "GET", timeout: float = 60, **_kwargs: Any) -> Any:
            if "/reviews" in url or "/files" in url:
                return []
            number = int(url.rstrip("/").rsplit("/", 1)[-1])
            fetches[number] = fetches.get(number, 0) + 1
            if fetches[number] > 1:
                now[0] += min(5.0, timeout)
            return payload(number)

        def sleep(sec: float) -> None:
            now[0] += sec

        client = mod.GitHubClient(cfg(), clock=lambda: now[0])
        client._mergeable_deadline_s = 12.0
        with mock.patch.object(client, "_request", side_effect=fake_request), mock.patch.object(
            mod.time, "sleep", side_effect=sleep
        ):
            snaps = [client.load_pull(n, wait=False) for n in range(1, 16)]
            snaps = client.settle_mergeable(snaps)
        self.assertEqual(len(snaps), 15)
        self.assertLess(sum(1 for count in fetches.values() if count > 1), 15)
        self.assertLessEqual(now[0], 12.0)

    def test_reviews_paginate_until_review_on_head(self) -> None:
        pr = {
            "number": 191,
            "title": "CSL-87: x",
            "html_url": "https://github.com/CSL-Laboratories/recursion/pull/191",
            "user": {"login": "a"},
            "state": "open",
            "draft": False,
            "merged": False,
            "mergeable": True,
            "mergeable_state": "clean",
            "head": {
                "sha": "deadbeef",
                "repo": {"full_name": "CSL-Laboratories/recursion"},
            },
        }
        page1 = [
            {"user": {"login": "human"}, "commit_id": "old", "state": "COMMENTED"}
        ] * 100
        page2 = [
            {
                "user": {"login": CODEX, "type": "Bot"},
                "commit_id": "deadbeef",
                "state": "COMMENTED",
            }
        ]

        def fake_request(url: str, *, method: str = "GET", **_kwargs: Any) -> Any:
            if url.endswith("/pulls/191"):
                return pr
            if "/files" in url:
                return []
            if "/reviews" in url and "page=2" in url:
                return page2
            if "/reviews" in url:
                return page1
            raise AssertionError(url)

        client = mod.GitHubClient(cfg())
        with mock.patch.object(client, "_request", side_effect=fake_request):
            snap = client.load_pull(191)
        assert snap is not None
        self.assertTrue(mod.review_on_head(list(snap.reviews), "deadbeef", CODEX))

    def test_from_env(self) -> None:
        env = {
            "GITHUB_REPOSITORY": "CSL-Laboratories/recursion",
            "GH_TOKEN": "t",
            "LINEAR_API_KEY": "k",
            "PR_NUMBER": "191",
            "DEFAULT_BRANCH": "master",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            got = mod.Config.from_env()
        self.assertEqual(got.pr_number, 191)
        self.assertEqual(got.default_branch, "master")


class WorkflowAndDocsTests(unittest.TestCase):
    def test_claude_points_to_agents_and_governance(self) -> None:
        claude = CLAUDE.read_text(encoding="utf-8")
        agents = AGENTS.read_text(encoding="utf-8")
        self.assertIn("AGENTS.md", claude)
        self.assertIn("docs/AGENT-GOVERNANCE.md", claude)
        self.assertIn("docs/AGENT-GOVERNANCE.md", agents)

    def test_docs_require_grok_bots_to_read_pr_sync_comments(self) -> None:
        text = GOVERNANCE.read_text(encoding="utf-8")
        self.assertIn("linear-pr-sync.yml", text)
        self.assertIn("Grok Bots", text)
        self.assertIn("pr-sync", text)
        self.assertIn("shared files", text)

    def test_workflow_is_light_and_not_a_required_check(self) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-latest", text)
        self.assertIn("timeout-minutes: 5", text)
        self.assertIn("cancel-in-progress: true", text)
        self.assertIn("LINEAR_API_KEY", text)
        self.assertIn("pull_request_target:", text)
        self.assertNotIn("\n  pull_request:\n", text)
        self.assertIn("github.event_name == 'pull_request_target'", text)
        self.assertIn("opened", text)
        self.assertIn("synchronize", text)
        self.assertIn("reopened", text)
        self.assertIn("ready_for_review", text)
        self.assertIn("closed", text)
        self.assertIn("linear_pr_sync.py", text)
        self.assertIn("github.event.repository.default_branch", text)
        self.assertIn("not on the default branch yet; skip", text)
        self.assertIn(
            "github.event.pull_request.head.repo.full_name == github.repository",
            text,
        )
        self.assertNotIn("blacksmith", text.lower())
        self.assertNotRegex(text, r"git push|--force|mergePullRequest")
        ci = CI.read_text(encoding="utf-8")
        self.assertNotIn("linear-pr-sync", ci)
        self.assertIn("name: linux", ci)


SHOWN_BEGIN = "# ---- shown form (begin) ----"
SHOWN_END = "# ---- shown form (end) ----"
OTHER_SCRIPT = ROOT / ".github" / "scripts" / "stuck_thread_watch.py"
# Made-up sign-ins and values; none of them is real.
FAKE_SIGN_IN_URL = "https://made-up-user:not-a-real-pass@github.com/CSL-Laboratories/recursion/pull/191"
FAKE_SECRETS = ("made-up-user", "not-a-real-pass")


def shown_block(source: str) -> str:
    start = source.index(SHOWN_BEGIN)
    end = source.index(SHOWN_END, start) + len(SHOWN_END)
    assert source.count(SHOWN_BEGIN) == 1 and source.count(SHOWN_END) == 1
    return source[start:end]


def query_keys_built(*paths: Path) -> set[str]:
    """The query keys of every URL the scripts build from GITHUB_API or LINEAR_API."""
    import ast
    import re as _re

    keys: set[str] = set()
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.JoinedStr):
                continue
            names = {
                part.value.id
                for part in node.values
                if isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Name)
            }
            if not names & {"GITHUB_API", "LINEAR_API"}:
                continue
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    keys.update(_re.findall(r"[?&]([A-Za-z_][A-Za-z0-9_]*)=", part.value))
    return keys


class _Answer:
    def __init__(self, body: bytes) -> None:
        self._body = body

    def __enter__(self) -> "_Answer":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def read(self) -> bytes:
        return self._body


SHOWN_TABLE = (
    ("https://api.github.com/repos/o/r", "https://api.github.com/repos/o/r"),
    ("https://made-up-user@h.example/p", "https://<sign-in hidden>@h.example/p"),
    ("https://made-up-user:not-a-real-pass@h.example/p", "https://<sign-in hidden>@h.example/p"),
    ("https://made-up-user:not-a@real@h.example/p", "https://<sign-in hidden>@h.example/p"),
    ("https://h.example/u/bob@mail.example", "https://h.example/u/bob@mail.example"),
    (
        "https://h.example/p?state=open&access_token=fake123&page=2&per_page=10",
        "https://h.example/p?state=open&<hidden>&page=2&per_page=10",
    ),
    ("https://h.example/p?fake-bare-value", "https://h.example/p?<hidden>"),
    ("https://h.example/p#fake-fragment", "https://h.example/p#<hidden>"),
    ("https://made-up-user:fake@[::1]:8080/x", "https://<sign-in hidden>@[::1]:8080/x"),
    (
        "see https://made-up-user:fake@a.example/x and https://b.example/y?k=fake9",
        "see https://<sign-in hidden>@a.example/x and https://b.example/y?<hidden>",
    ),
    ("no address here: bob@example.com is 100% done", "no address here: bob@example.com is 100% done"),
    ("https://made-up-user:fake://more@h.example/x", "https://<sign-in hidden>@h.example/x"),
    ("https://made-up-user:fake pass@h.example/x", "https://<sign-in hidden>@h.example/x"),
    ("one\nhttps://made-up-user:fake@h.example\ntwo", "one\nhttps://<sign-in hidden>@h.example\ntwo"),
    (
        "refusing a URL whose host is not api.github.com: made-up-user:fake@evil.example/x",
        "refusing a URL whose host is not api.github.com: <sign-in hidden>@evil.example/x",
    ),
    (
        "refusing a URL whose host is not api.github.com: https:made-up-user:fake@evil.example",
        "refusing a URL whose host is not api.github.com: <sign-in hidden>@evil.example",
    ),
    (
        "refusing a URL whose host is not api.github.com: //made-up-user:fake@evil.example/x",
        "refusing a URL whose host is not api.github.com: //<sign-in hidden>@evil.example/x",
    ),
)


class ShownFormTests(unittest.TestCase):
    """No text that leaves the script carries a URL's sign-in or a key-like query value."""

    def assert_none_of(self, text: str, *secrets: str) -> None:
        for secret in secrets:
            self.assertNotIn(secret, text)

    def test_refused_url_shows_no_sign_in(self) -> None:
        client = mod.GitHubClient(cfg())
        for url, secrets in (
            ("https://user:hunter2@api.github.com/repos/x/y", ("hunter2", "user:")),
            ("https://tok_abc@evil.example/x", ("tok_abc",)),
            ("user:hunter2@evil.example/x", ("hunter2", "user:")),
            ("//user:hunter2@evil.example/x", ("hunter2", "user:")),
        ):
            with self.subTest(url=url):
                with self.assertRaises(RuntimeError) as ctx:
                    client._request(url)
                text = str(ctx.exception)
                self.assert_none_of(text, *secrets)
                self.assertIn("refusing a URL whose host is not api.github.com:", text)

    def test_http_error_bodies_show_no_sign_in(self) -> None:
        body = b"see https://u:p@host.example/z?access_token=abc"
        long_body = b"x" * 280 + b" https://made-up-user:not-a-real-pass@host.example/"

        def opener_for(payload: bytes):
            def opener(req: Request, timeout: int = 0):
                raise HTTPError(req.full_url, 401, "nope", hdrs=None, fp=BytesIO(payload))  # type: ignore[arg-type]
            return opener

        for payload, secrets in ((body, ("u:p", "abc")), (long_body, ("made-up",))):
            with self.subTest(payload=payload[-40:]):
                github = mod.GitHubClient(cfg(), opener=opener_for(payload))
                with self.assertRaises(RuntimeError) as ctx:
                    github._request("https://api.github.com/repos/a/b/pulls/1")
                self.assert_none_of(str(ctx.exception), *secrets)
                linear = mod.LinearClient(cfg(), opener=opener_for(payload))
                with self.assertRaises(RuntimeError) as ctx:
                    linear.graphql("query { viewer { id } }")
                self.assert_none_of(str(ctx.exception), *secrets)

    def test_graphql_errors_show_no_sign_in(self) -> None:
        answer = json.dumps(
            {"errors": [{"message": "see https://u:p@host.example/z?access_token=abc"}]}
        ).encode("utf-8")
        linear = mod.LinearClient(cfg(), opener=lambda req, timeout=0: _Answer(answer))
        with self.assertRaises(RuntimeError) as ctx:
            linear.graphql("query { viewer { id } }")
        self.assert_none_of(str(ctx.exception), "u:p", "abc")
        self.assertIn("Linear GraphQL errors", str(ctx.exception))

    def test_posted_comment_shows_no_sign_in(self) -> None:
        linear = FakeLinear()
        mod.sync_pull(pull(url=FAKE_SIGN_IN_URL), cfg(), linear)
        body = linear.comments["issue-uuid-87"][0]["body"]
        self.assert_none_of(body, *FAKE_SECRETS)
        self.assertRegex(body, r"\*\*PR:\*\* " + GATE_MARK_RE + " " + GATE_MARK_RE + "\n")
        self.assert_none_of(mod.comment_body(pull(url=FAKE_SIGN_IN_URL), cfg()), *FAKE_SECRETS)

    def test_notice_and_log_print_the_shown_form(self) -> None:
        for printer in (mod.notice, mod.log):
            with self.subTest(printer=printer.__name__):
                out = StringIO()
                with redirect_stdout(out):
                    printer(f"PR #1 load skipped: GitHub said {FAKE_SIGN_IN_URL}?access_token=abc")
                self.assert_none_of(out.getvalue(), *FAKE_SECRETS, "abc")
                self.assertRegex(out.getvalue(), GATE_MARK_RE)

    def test_main_withholds_an_uncaught_error(self) -> None:
        boom = RuntimeError(f"boom at {FAKE_SIGN_IN_URL}?access_token=abc")
        out = StringIO()
        env = {"GITHUB_REPOSITORY": "CSL-Laboratories/recursion", "LINEAR_API_KEY": "lin_api_fake"}
        with mock.patch.dict(os.environ, env), mock.patch.object(mod, "scan", side_effect=boom), \
                redirect_stdout(out), redirect_stderr(out):
            try:
                code = mod.main([])
            except Exception as exc:  # what the interpreter prints for raise SystemExit(main())
                out.write("".join(traceback.format_exception(exc)))
                code = 1
        self.assertEqual(code, 1)
        self.assert_none_of(out.getvalue(), *FAKE_SECRETS, "abc")
        self.assertNotIn("Traceback", out.getvalue())
        self.assertIn("withheld", out.getvalue())

    def test_shown_form_table(self) -> None:
        for given, shown in SHOWN_TABLE:
            with self.subTest(given=given):
                self.assertEqual(mod.shown_text(given), shown)
                self.assertEqual(mod.shown_text(shown), shown)

    def test_text_with_no_url_is_unchanged(self) -> None:
        for text in ("", "plain words", "a@b c:d //e ?f=g #h", "GitHub HTTP 404 on /repos/a/b: {}"):
            with self.subTest(text=text):
                self.assertEqual(mod.shown_text(text), text)

    def test_both_scripts_hold_the_same_shown_form(self) -> None:
        mine = shown_block(SCRIPT.read_text(encoding="utf-8"))
        other = shown_block(OTHER_SCRIPT.read_text(encoding="utf-8"))
        self.assertEqual(mine, other)
        self.assertIn("def shown_text(", mine)

    def test_shown_query_keys_are_the_keys_the_scripts_build(self) -> None:
        built = query_keys_built(SCRIPT, OTHER_SCRIPT)
        self.assertTrue(built)
        self.assertEqual(built, set(mod.SHOWN_QUERY_KEYS))


# Made-up values for the joined-URL, query and generated tests; none is real.
MADE_UP_USER = "madeupuser"
MADE_UP_PASSWORD = "fakepw9"
MADE_UP_TOKEN = "faketok7"
MADE_UP_SECRETS = (MADE_UP_USER, MADE_UP_PASSWORD, MADE_UP_TOKEN)
SIGNED_PATH = "https://madeupuser:fakepw9@b.example/"
SIGNED_PATH_SHOWN = "https://<sign-in hidden>@b.example/"
SIGNED_BARE = "https://madeupuser:fakepw9@b.example"
SIGNED_BARE_SHOWN = "https://<sign-in hidden>@b.example"
# Each way one URL can follow another with no space between them.
URL_JOINERS = (
    "", ",", ";", '"', "'", "(", ")", "[", "]", "{", "}", "<", ">", "|", "\n", "\\n",
)
JOINED_INPUTS = (
    '{"a":"https://h.example/x","b":"https://madeupuser:fakepw9@h2.example/y"}',
    "https://a.example/x,https://madeupuser:fakepw9@b.example/",
    "(https://a.example/x)(https://madeupuser:fakepw9@b.example/)",
    '{"a":"https://h.example/x?page=1","b":"https://madeupuser:fakepw9@h2.example/y"}',
)
JOINED_TABLE = (
    (
        '{"a":"https://h.example/x","b":"https://madeupuser:fakepw9@h2.example/y"}',
        '{"a":"https://h.example/x","b":"https://<sign-in hidden>@h2.example/y"}',
    ),
    (
        "https://a.example/x,https://madeupuser:fakepw9@b.example/",
        "https://a.example/x,https://<sign-in hidden>@b.example/",
    ),
    (
        "(https://a.example/x)(https://madeupuser:fakepw9@b.example/)",
        "(https://a.example/x)(https://<sign-in hidden>@b.example/)",
    ),
    (
        '{"a":"https://h.example/x?page=1","b":"https://madeupuser:fakepw9@h2.example/y"}',
        '{"a":"https://h.example/x?page=<hidden>',
    ),
    (
        '{"a":"https://h.example","b":"https://madeupuser:fakepw9@h2.example/y"}',
        '{"a":"https://<sign-in hidden>@h2.example/y"}',
    ),
    (
        "[https://a.example/x][https://madeupuser:fakepw9@b.example/]",
        "[https://a.example/x][https://<sign-in hidden>@b.example/]",
    ),
    (
        "{https://a.example/x}{https://madeupuser:fakepw9@b.example/}",
        "{https://a.example/x}{https://<sign-in hidden>@b.example/}",
    ),
    (
        "<https://a.example/x><https://madeupuser:fakepw9@b.example/>",
        "<https://a.example/x><https://<sign-in hidden>@b.example/>",
    ),
    (
        "'https://a.example/x','https://madeupuser:fakepw9@b.example/'",
        "'https://a.example/x','https://<sign-in hidden>@b.example/'",
    ),
    (
        "(https://a.example/x?page=1)(https://madeupuser:fakepw9@b.example/)",
        "(https://a.example/x?page=<hidden>",
    ),
    (
        "'https://a.example/x?page=1','https://madeupuser:fakepw9@b.example/'",
        "'https://a.example/x?page=<hidden>",
    ),
    ("see https://h.example/wiki/A_(b)?k=faketok7 now", "see https://h.example/wiki/A_(b)?<hidden> now"),
    (
        "https://a.example/x?page=1;https://madeupuser:fakepw9@b.example/",
        "https://a.example/x?page=1;<hidden>",
    ),
    (
        "https://b.example/y?state=open;faketok7https://a.example",
        "https://b.example/y?state=open;<hidden>",
    ),
    (
        "https://a.example/x?q=faketok7https://madeupuser:fakepw9@b.example/",
        "https://a.example/x?<hidden>",
    ),
)
QUERY_TABLE = (
    (
        "https://h.example/p?page=2;access_token=fakepw9",
        "https://h.example/p?page=2;<hidden>",
    ),
    (
        "https://h.example/p?page=2&amp;access_token=fakepw9",
        "https://h.example/p?page=2&<hidden>;<hidden>",
    ),
    ("https://h.example/p?page=2;fakepw9", "https://h.example/p?page=2;<hidden>"),
    ("https://h.example/p?page=2=fakepw9", "https://h.example/p?page=<hidden>"),
    ("https://h.example/p?page=2%3Bfakepw9", "https://h.example/p?page=<hidden>"),
    ("https://h.example/p?page=2%26access_token%3Dfakepw9", "https://h.example/p?page=<hidden>"),
    ("https://h.example/p?per_page=access_token", "https://h.example/p?per_page=<hidden>"),
    ("https://h.example/p?page=fakepw9", "https://h.example/p?page=<hidden>"),
    ("https://h.example/p?state=closed", "https://h.example/p?state=<hidden>"),
    ("https://h.example/p?state=fakepw9", "https://h.example/p?state=<hidden>"),
    ("https://h.example/p?Page=2", "https://h.example/p?<hidden>"),
    (
        "https://h.example/p?state=open;per_page=100&page=3",
        "https://h.example/p?state=open;per_page=100&page=3",
    ),
    ("https://h.example/p?page=", "https://h.example/p?page="),
    ("https://h.example/p?pa%67e=2", "https://h.example/p?<hidden>"),
    ("https://h.example/p?faketok7=", "https://h.example/p?<hidden>"),
    ("https://h.example/p?state=open;faketok7=https://a.example", "https://h.example/p?state=open;<hidden>"),
    (
        "https://b.example/y?state=open;faketok7https://a.example/x?page=1",
        "https://b.example/y?state=open;<hidden>",
    ),
)
FRAGMENT_TABLE = (
    (
        "https://github.com/o/r/pull/1#discussion_r4298169520",
        "https://github.com/o/r/pull/1#discussion_r4298169520",
    ),
    ("https://github.com/o/r/pull/1#discussion_r", "https://github.com/o/r/pull/1#<hidden>"),
    ("https://github.com/o/r/pull/1#discussion_r12x", "https://github.com/o/r/pull/1#<hidden>"),
    (
        "https://github.com/o/r/pull/1#discussion_r1;access_token=fakepw9",
        "https://github.com/o/r/pull/1#<hidden>",
    ),
    ("https://github.com/o/r/pull/1#access_token=fakepw9", "https://github.com/o/r/pull/1#<hidden>"),
    ("https://github.com/o/r/pull/1#Discussion_r1", "https://github.com/o/r/pull/1#<hidden>"),
)


def query_values_built(*paths: Path) -> list[tuple[str, str | None]]:
    """(key, value) of every query member the scripts build from GITHUB_API or LINEAR_API.

    The value is the literal text the script writes, or None when the script
    writes a formatted value there.
    """
    import ast
    import re as _re

    found: list[tuple[str, str | None]] = []
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(node, ast.JoinedStr):
                continue
            names = {
                part.value.id
                for part in node.values
                if isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Name)
            }
            if not names & {"GITHUB_API", "LINEAR_API"}:
                continue
            for index, part in enumerate(node.values):
                if not (isinstance(part, ast.Constant) and isinstance(part.value, str)):
                    continue
                for member in _re.finditer(r"[?&]([A-Za-z_][A-Za-z0-9_]*)=([^&]*)", part.value):
                    key, value = member.group(1), member.group(2)
                    formatted = (
                        member.end() == len(part.value)
                        and not value
                        and index + 1 < len(node.values)
                        and isinstance(node.values[index + 1], ast.FormattedValue)
                    )
                    found.append((key, None if formatted else value))
    return found


def leak_inputs():
    """Texts with a made-up sign-in or token at every position among other URLs.

    Each URL that carries one stands first, in the middle and last among one,
    two, three or ten URLs, joined by each joining text, each URL inside each
    kind of bracket or quote. The passwords hold none of '/', '?', '#' or a
    line break, which end an authority by the rule.
    """
    user, password, token = MADE_UP_SECRETS
    neighbours = (
        "https://a.example/x",
        "https://a.example",
        "https://a.example/x?page=1",
        "https://github.com/o/r/pull/1#discussion_r12",
        "HTTP://A.EXAMPLE/X",
    )
    carriers = (
        f"https://{user}:{password}@b.example/y",
        f"https://{user}@b.example",
        f"https://{user}:{password}@b.example",
        f"https://b.example/y?page=2&access_token={token}",
        f"https://b.example/y?page=2;access_token={token}",
        f"https://b.example/y?state=open;{token}",
        f"https://b.example/y#access_token={token}",
        f"HTTPS://{user}:{password}@B.EXAMPLE/y?per_page={token}#f",
        f"https://{user}:{password}!$&'()*+,;=@b.example/y",
        f"https://b.example/y?page=2&{token}=1",
    )
    joiners = URL_JOINERS + (" ", '","', "','", "),(", '\\"', "&", "=", "%20")
    wraps = (("", ""), ("(", ")"), ("[", "]"), ("{", "}"), ("<", ">"), ('"', '"'), ("'", "'"), ("`", "`"))
    for joiner in joiners:
        for left, right in wraps:
            for carrier in carriers:
                for count in (1, 2, 3, 10):
                    for at in sorted({0, count // 2, count - 1}):
                        urls = [neighbours[(at + i) % len(neighbours)] for i in range(count)]
                        urls[at] = carrier
                        yield joiner.join(left + url + right for url in urls)


def query_leak_inputs():
    """Query strings built from every pair of separator and key, the made-up token in each place."""
    token = MADE_UP_TOKEN
    keys = ("page", "per_page", "state", "access_token", "token", "Page", "pa%67e", "")
    good = {"page": "2", "per_page": "100", "state": "open"}
    separators = ("&", ";", "&amp;", "&#38;", "%26", "&&", ";;", "&;")
    for separator in separators:
        for first in keys:
            one = good.get(first, "1")
            yield f"https://h.example/p?{first}={token}"
            yield f"https://h.example/p?{first}={one}{separator}{token}"
            yield f"https://h.example/p?{first}={one}{separator}{token}="
            yield f"https://h.example/p?{token}={one}{separator}{first}={one}"
            for second in keys:
                two = good.get(second, "1")
                yield f"https://h.example/p?{first}={one}{separator}{second}={token}"
                yield f"https://h.example/p?{first}={token}{separator}{second}={two}"
                yield f"https://h.example/p?{first}={one}{separator}{token}{separator}{second}={two}"
                yield f"https://h.example/p?{first}={one}{separator}{second}={two}#{token}"


# No test sends a request to any service. Every road that could reach an
# opener is given a stand-in, and the real opener of urllib is replaced for
# the whole suite by one that counts the call and raises; the guard test at
# the end of this file asks for a count of nought.
REAL_OPENER_CALLS: list[str] = []
_REAL_OPENER_OPEN = urllib.request.OpenerDirector.open


def _real_opener_called(self, fullurl, *args, **kwargs):
    REAL_OPENER_CALLS.append("called")
    raise AssertionError("a test reached the real opener of urllib; no test may send a request")


def setUpModule() -> None:
    urllib.request.OpenerDirector.open = _real_opener_called  # type: ignore[method-assign]


def tearDownModule() -> None:
    urllib.request.OpenerDirector.open = _REAL_OPENER_OPEN  # type: ignore[method-assign]
    if REAL_OPENER_CALLS:
        raise AssertionError(f"the real opener was called {len(REAL_OPENER_CALLS)} times")


def refused_opener(req: Request, timeout: float = 0):
    """The refusal road's opener: it sends nothing and answers 401 with no
    body, so that a text which passes the host check reaches no service."""
    raise HTTPError(req.full_url, 401, "stand-in", hdrs=None, fp=BytesIO(b""))  # type: ignore[arg-type]


def road_outputs(text: str) -> dict[str, str]:
    """What each road by which text leaves linear_pr_sync.py makes of the text."""
    outputs: dict[str, str] = {}

    def raised(call) -> str:
        try:
            call()
        except Exception as exc:  # every road raises; its text is what leaves
            return str(exc)
        return ""

    def http_error(req: Request, timeout: float = 0):
        raise HTTPError(req.full_url, 401, "nope", hdrs=None, fp=BytesIO(text.encode("utf-8")))  # type: ignore[arg-type]

    answer = json.dumps({"errors": [{"message": text}]}).encode("utf-8")
    outputs["refusal"] = raised(lambda: mod.GitHubClient(cfg(), opener=refused_opener)._request(text))
    outputs["github body"] = raised(
        lambda: mod.GitHubClient(cfg(), opener=http_error)._request("https://api.github.com/repos/a/b/pulls/1")
    )
    outputs["linear body"] = raised(
        lambda: mod.LinearClient(cfg(), opener=http_error).graphql("query { viewer { id } }")
    )
    outputs["linear errors"] = raised(
        lambda: mod.LinearClient(cfg(), opener=lambda req, timeout=0: _Answer(answer)).graphql("query { viewer { id } }")
    )
    for name, printer in (("notice", mod.notice), ("log", mod.log), ("stopped", lambda t: mod.stopped(RuntimeError(t)))):
        out = StringIO()
        with redirect_stdout(out):
            printer(text)
        outputs[name] = out.getvalue()
    outputs["comment"] = mod.comment_body(pull(url=text), cfg())
    return outputs


class JoinedUrlAndQueryTests(unittest.TestCase):
    """Every URL in a text loses its sign-in however URLs are joined, and an
    allowed query key shows only a value of the form the scripts write."""

    def test_joined_url_table(self) -> None:
        for given, shown in JOINED_TABLE:
            with self.subTest(given=given):
                self.assertEqual(mod.shown_text(given), shown)
                self.assertEqual(mod.shown_text(shown), shown)

    def test_each_joiner_between_two_urls(self) -> None:
        for joiner in URL_JOINERS:
            with self.subTest(joiner=joiner):
                given = "https://a.example/x" + joiner + SIGNED_PATH
                self.assertEqual(mod.shown_text(given), "https://a.example/x" + joiner + SIGNED_PATH_SHOWN)
                given = SIGNED_BARE + joiner + "https://a.example/x"
                self.assertEqual(mod.shown_text(given), SIGNED_BARE_SHOWN + joiner + "https://a.example/x")

    def test_three_and_ten_urls_with_the_sign_in_last(self) -> None:
        for count in (3, 10):
            for joiner in ("", ",", "|", "\\n"):
                with self.subTest(count=count, joiner=joiner):
                    urls = [f"https://a{i}.example/x" for i in range(count - 1)]
                    given = joiner.join(urls + [SIGNED_PATH])
                    self.assertEqual(mod.shown_text(given), joiner.join(urls + [SIGNED_PATH_SHOWN]))

    def test_query_table(self) -> None:
        for given, shown in QUERY_TABLE:
            with self.subTest(given=given):
                self.assertEqual(mod.shown_text(given), shown)
                self.assertEqual(mod.shown_text(shown), shown)

    def test_fragment_table(self) -> None:
        for given, shown in FRAGMENT_TABLE:
            with self.subTest(given=given):
                self.assertEqual(mod.shown_text(given), shown)
                self.assertEqual(mod.shown_text(shown), shown)

    def test_shown_query_values_are_the_forms_the_scripts_write(self) -> None:
        self.assertEqual(
            {key: shape.pattern for key, shape in mod.SHOWN_QUERY_VALUES.items()},
            {"page": "[0-9]+", "per_page": "[0-9]+", "state": "open"},
        )
        built = query_values_built(SCRIPT, OTHER_SCRIPT)
        self.assertIn(("state", "open"), built)
        for key, value in built:
            with self.subTest(key=key, value=value):
                if value is None:
                    self.assertIn(key, {"page", "per_page"})
                else:
                    self.assertTrue(mod.SHOWN_QUERY_VALUES[key].fullmatch(value))

    def test_joined_urls_through_every_road(self) -> None:
        for given in JOINED_INPUTS:
            for road, text in road_outputs(given).items():
                with self.subTest(road=road, given=given):
                    for secret in MADE_UP_SECRETS:
                        self.assertNotIn(secret, text)
                    self.assertRegex(text, GATE_MARK_RE)

    def test_generated_inputs_never_show_a_made_up_secret(self) -> None:
        leaks: list[tuple[str, str]] = []
        count = 0
        for given in list(leak_inputs()) + list(query_leak_inputs()):
            count += 1
            outputs = road_outputs(given)
            outputs["shown_text"] = mod.shown_text(given)
            for road, text in outputs.items():
                if any(secret in text for secret in MADE_UP_SECRETS):
                    leaks.append((road, given))
        self.assertEqual(count, GENERATED_COUNT)
        self.assertEqual(leaks[:5], [], f"{len(leaks)} leaks")



# The exact number of texts the generators build; a generator that quietly
# builds fewer goes red.
GENERATED_COUNT = 19_584
EARLY_END_GENERATED_COUNT = 6_840
# Characters at which a reading could take a URL to end before the next white
# space: an unopened closing bracket, characters that never stand in a URL, the
# URL's own opening quote, joining characters, and characters that repr writes
# as a backslash escape (DEL, NUL, a zero-width space).
EARLY_ENDS = (
    ")", "]", "(", "[", "{", "}", "|", "^", "\\", '"', "'", "`", "<", ">", ",", ";",
    "\x7f", "\x00", "\u200b",
)
# A URL that a reading could take to end early, with a made-up token after that
# point; each is shown with the token hidden by every road.
EARLY_END_INPUTS = (
    "https://h.example/x?q=a|b&access_token=faketok7",
    "https://h.example/x?q={a}&access_token=faketok7",
    "https://h.example/x?q=a^b&access_token=faketok7",
    "https://h.example/x?q=a\\b&access_token=faketok7",
    'https://h.example/x?q=a"b&access_token=faketok7',
    "https://h.example/a)b?access_token=faketok7",
    "https://h.example/a]b?access_token=faketok7",
    "https://h.example/a|b?access_token=faketok7",
    "'https://h.example/x?q=a'b&access_token=faketok7'",
    "https://h.example/x#a`b&access_token=faketok7",
    "https://h.example/x?q=a\x7f&access_token=faketok7",
    "https://h.example/x?q=a\x00&access_token=faketok7",
    "https://h.example/x?q=a\u200b&access_token=faketok7",
)
EARLY_END_TABLE = (
    ("https://h.example/x?q=a|b&access_token=faketok7", "https://h.example/x?<hidden>&<hidden>"),
    ("https://h.example/x?q={a}&access_token=faketok7", "https://h.example/x?<hidden>&<hidden>"),
    ("https://h.example/a)b?access_token=faketok7", "https://h.example/a)b?<hidden>"),
    ("https://h.example/a]b?access_token=faketok7", "https://h.example/a]b?<hidden>"),
    ("https://h.example/a|b?access_token=faketok7", "https://h.example/a|b?<hidden>"),
    ("'https://h.example/x?q=a'b&access_token=faketok7'", "'https://h.example/x?<hidden>&<hidden>"),
    ("https://h.example/x#a`b&access_token=faketok7", "https://h.example/x#<hidden>"),
    ("https://h.example/x?page=1\x7f&access_token=faketok7", "https://h.example/x?page=<hidden>&<hidden>"),
    ("https://h.example/x?page=1)&faketok7", "https://h.example/x?page=<hidden>&<hidden>"),
    ("https://h.example/x#discussion_r1)faketok7", "https://h.example/x#<hidden>"),
    (
        '{"url":"https://h.example/p?page=1\\u0026access_token=faketok7"}',
        '{"url":"https://h.example/p?page=<hidden>',
    ),
    (
        "https://madeupuser:fakepw9,https://faketok7@h.example/x",
        "https://<sign-in hidden>@h.example/x",
    ),
    ("https://h.example/x?page=2 and https://h.example/y", "https://h.example/x?page=2 and https://h.example/y"),
    ("(https://h.example/x)", "(https://h.example/x)"),
)
# A megabyte of text is read in less than this many seconds: a generous bound,
# more than ten times the slowest form measured on CPython 3.12 and the
# free-threaded 3.14t. The time grows with the length, so a smaller text gets
# its share of it, and a reading whose time grows faster goes red at the
# smaller size first.
SECONDS_PER_MEGABYTE = 2.0
MEGABYTE = 1 << 20


def early_end_inputs():
    """Each early-end character in the path, the query and the fragment, before
    and after a made-up token or sign-in, inside each kind of bracket or quote,
    alone, after another URL and before another URL."""
    user, password, token = MADE_UP_SECRETS
    templates = (
        "https://h.example/a{e}b?access_token={t}",
        "https://h.example/a{e}?{t}=1",
        "https://h.example/a{e}#access_token={t}",
        "https://h.example/a{e}https://{u}:{p}@b.example/",
        "https://h.example/x?q=a{e}b&access_token={t}",
        "https://h.example/x?access_token={t}{e}b",
        "https://h.example/x?page=1{e}&{t}",
        "https://h.example/x?state=open{e};{t}=1",
        "https://h.example/x?q={e}{t}",
        "https://h.example/x?page=2{e}https://{u}:{p}@b.example/",
        "https://h.example/x#a{e}b&access_token={t}",
        "https://h.example/x#{t}{e}b",
        "https://h.example/x#discussion_r1{e}{t}",
        "https://{u}:{p}{e}x@b.example/y",
        "https://h.example{e}?access_token={t}",
    )
    wraps = (("", ""), ("(", ")"), ("[", "]"), ("{", "}"), ("<", ">"), ('"', '"'), ("'", "'"), ("`", "`"))
    for early in EARLY_ENDS:
        for template in templates:
            url = template.format(e=early, t=token, u=user, p=password)
            for left, right in wraps:
                wrapped = left + url + right
                yield wrapped
                yield "https://a.example/x," + wrapped
                yield wrapped + "https://a.example/x?page=1"


def every_road(text: str) -> dict[str, str]:
    """The text through every road of this script, and as a foreign text read
    by shown_foreign alone, after the refusal's own words, and inside the repr
    of a GraphQL errors list; each of them ends in the last gate."""
    outputs = road_outputs(text)
    outputs["shown_text"] = mod.shown_foreign(text)
    outputs["refusal words"] = mod.shown_foreign(f"{mod.REFUSED_URL_WORDS} {text}")
    outputs["repr"] = mod.shown_foreign(repr([{"message": text}]))
    return outputs


def timed_texts(size: int):
    """(name, text of about size characters): URLs joined in each joining form,
    and the shapes that made an earlier reading slow."""
    user, password, token = MADE_UP_SECRETS
    signed = f"https://{user}:{password}@b.example/y"
    units = [signed + joiner for joiner in URL_JOINERS] + [
        "https://a.example/x",
        "https://a.example,",
        "=https://a ",
        "https:// ",
        "abcdefghij",
        f'"{signed}?page=1",',
        f"https://a.example/x?page=1&access_token={token}",
        "1://",
        "a://",
        f"https://{user}@h ",
    ]
    for unit in units:
        yield repr(unit), unit * (size // len(unit) + 1)
    yield "many URLs, then a long scheme", "https://a.example/x?q " * (size // 44) + "b" * (size // 2) + "://h"


class EarlyEndAndTimeTests(unittest.TestCase):
    """Where a URL ends is never a reason to show anything, and a text is read
    in time that grows with its length."""

    def test_early_end_table(self) -> None:
        for given, shown in EARLY_END_TABLE:
            with self.subTest(given=given):
                self.assertEqual(mod.shown_text(given), shown)
                self.assertEqual(mod.shown_text(shown), shown)

    def test_early_ends_through_every_road(self) -> None:
        for given in EARLY_END_INPUTS:
            outputs = every_road(given)
            self.assertEqual(len(outputs), ROAD_COUNT)
            for road, text in outputs.items():
                with self.subTest(road=road, given=given):
                    self.assertNotIn(MADE_UP_TOKEN, text)

    def test_generated_early_ends_never_show_a_made_up_secret(self) -> None:
        leaks: list[tuple[str, str]] = []
        count = 0
        for given in early_end_inputs():
            count += 1
            for road, text in every_road(given).items():
                if any(secret in text for secret in MADE_UP_SECRETS):
                    leaks.append((road, given))
        self.assertEqual(count, EARLY_END_GENERATED_COUNT)
        self.assertEqual(leaks[:5], [], f"{len(leaks)} leaks")

    def test_a_megabyte_is_read_in_time(self) -> None:
        import time

        slow: list[tuple[str, int, float]] = []
        for small, large in zip(timed_texts(MEGABYTE // 16), timed_texts(MEGABYTE)):
            for unit, text in (small, large):
                with mock.patch.object(mod, "SHOWN_TEXT_LIMIT", None, create=True):
                    began = time.perf_counter()
                    shown = mod.shown_text(text)
                    took = time.perf_counter() - began
                for secret in MADE_UP_SECRETS:
                    self.assertNotIn(secret, shown, unit)
                if took > SECONDS_PER_MEGABYTE * len(text) / MEGABYTE:
                    slow.append((unit, len(text), round(took, 2)))
                    break
        # Many URLs inside one long authority: a search done again for each of
        # them would still be quick at a megabyte, so these two are also read
        # at four.
        for unit in ("https:// ", "=https://a "):
            if slow:
                break
            text = unit * (4 * MEGABYTE // len(unit) + 1)
            with mock.patch.object(mod, "SHOWN_TEXT_LIMIT", None, create=True):
                began = time.perf_counter()
                mod.shown_text(text)
                took = time.perf_counter() - began
            if took > SECONDS_PER_MEGABYTE * len(text) / MEGABYTE:
                slow.append((unit, len(text), round(took, 2)))
        self.assertEqual(slow, [])

    def test_a_long_text_is_cut_before_it_is_read(self) -> None:
        signed = "https://madeupuser:fakepw9@b.example/y?page=2&access_token=faketok7#discussion_r12 "
        text = "x" * 20 + signed * 3
        for limit in range(len(text)):
            with self.subTest(limit=limit):
                shown = mod.shown_text(text, limit=limit)
                words = mod.SHOWN_TEXT_CUT.format(limit=limit, length=len(text))
                self.assertTrue(shown.endswith(words))
                self.assertNotIn("mad", shown)
                self.assertNotIn("fak", shown)
        self.assertEqual(mod.shown_text(text, limit=len(text)), mod.shown_text(text))
        self.assertNotIn("<cut:", mod.shown_text(text))

    def test_the_limit_is_a_named_value(self) -> None:
        self.assertIsInstance(mod.SHOWN_TEXT_LIMIT, int)
        self.assertEqual(mod.SHOWN_TEXT_LIMIT, 100_000)
        long_text = "a" * (mod.SHOWN_TEXT_LIMIT + 5)
        shown = mod.shown_text(long_text)
        self.assertEqual(
            shown,
            "a" * mod.SHOWN_TEXT_LIMIT
            + mod.SHOWN_TEXT_CUT.format(limit=mod.SHOWN_TEXT_LIMIT, length=len(long_text)),
        )
        self.assertIn("SHOWN_TEXT_LIMIT", mod.SHOWN_TEXT_CUT)
        with mock.patch.object(mod, "SHOWN_TEXT_LIMIT", None):
            self.assertEqual(mod.shown_text(long_text), long_text)
        with mock.patch.object(mod, "SHOWN_TEXT_LIMIT", 3):
            self.assertTrue(mod.shown_text("abcdef").startswith("abc <cut: only the first 3 of 6 "))
        with self.assertRaises(ValueError):
            mod.shown_text("abc", limit=-1)
# The roads every_road sends a text through in this file.
ROAD_COUNT = 11


# ---- the last gate: a property of what is shown ----
# The property below is written from the three shapes alone and uses nothing
# of the scripts' gate: a word of an output is shown only if it is a plain
# word, a URL of a form the scripts build, or one of the scripts' marks.
GATE_USER, GATE_PASSWORD, GATE_TOKEN = "zzuser", "zzpass42", "zztok42"
GATE_SECRETS = (GATE_USER, GATE_PASSWORD, GATE_TOKEN)
SHOWN_WORD_BOUND = 30
PROPERTY_WORD_ENDS = " \t\n\r"
PROPERTY_PROSE = frozenset(".,;:!?()[]'\"")
PROPERTY_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
PROPERTY_INSIDE = PROPERTY_ALNUM | frozenset("-_.")
PROPERTY_DIGITS = frozenset("0123456789")
GATE_MARK_RE = r"<[0-9]+-characters-hidden>"


def property_words(text: str) -> list[str]:
    """The words of a text, cut at the space, tab, line feed and carriage return only."""
    words, word = [], []
    for char in text:
        if char in PROPERTY_WORD_ENDS:
            if word:
                words.append("".join(word))
            word = []
        else:
            word.append(char)
    if word:
        words.append("".join(word))
    return words


def property_plain(word: str) -> bool:
    if not word or len(word) > SHOWN_WORD_BOUND:
        return False
    first, last = 0, len(word)
    while first < last and word[first] in PROPERTY_PROSE:
        first += 1
    while last > first and word[last - 1] in PROPERTY_PROSE:
        last -= 1
    core = word[first:last]
    return (
        bool(core) and core[0] in PROPERTY_ALNUM and core[-1] in PROPERTY_ALNUM
        and all(char in PROPERTY_INSIDE for char in core)
    )


def property_digits(text: str) -> bool:
    return 0 < len(text) <= SHOWN_WORD_BOUND and all(char in PROPERTY_DIGITS for char in text)


def property_built_url(word: str) -> bool:
    if not word.startswith("https://"):
        return False
    rest = word[len("https://"):]
    ends = [place for place in (rest.find("/"), rest.find("?"), rest.find("#")) if place >= 0]
    host_end = min(ends) if ends else len(rest)
    host, tail = rest[:host_end], rest[host_end:]
    ends = [place for place in (tail.find("?"), tail.find("#")) if place >= 0]
    path_end = min(ends) if ends else len(tail)
    path, extra = tail[:path_end], tail[path_end:]
    if path:
        if not path.startswith("/"):
            return False
        parts = path[1:].split("/")
        if parts[-1] == "":
            parts = parts[:-1]
        for part in parts:
            if not part or len(part) > SHOWN_WORD_BOUND or any(char not in PROPERTY_INSIDE for char in part):
                return False
    if host == "api.github.com":
        if not extra:
            return True
        if not extra.startswith("?"):
            return False
        for member in extra[1:].split("&"):
            key, _, value = member.partition("=")
            if member == "state=open":
                continue
            if key in ("page", "per_page") and member.startswith(key + "=") and property_digits(value):
                continue
            return False
        return True
    if host == "github.com":
        anchor = "#discussion_r"
        return not extra or (
            extra.startswith(anchor) and property_digits(extra[len(anchor):])
            and len(extra) - 1 <= SHOWN_WORD_BOUND
        )
    if host == "api.linear.app":
        return path == "/graphql" and not extra
    if host == "linear.app":
        return not extra
    return False


def property_mark(word: str) -> bool:
    if word == "<hidden>":
        return True
    head, tail = "<", "-characters-hidden>"
    return (
        word.startswith(head) and word.endswith(tail)
        and len(word) > len(head) + len(tail)
        and all(char in PROPERTY_DIGITS for char in word[len(head):-len(tail)])
    )


def property_breakers(text: str) -> list[str]:
    """The words of an output that are of none of the three shapes."""
    return [
        word for word in property_words(text)
        if not (property_plain(word) or property_built_url(word) or property_mark(word))
    ]


PIECE_OPEN, PIECE_SHUT, PIECE_SLOT = "\U000f0001", "\U000f0002", "\U000f0003"


def gated_roads(text: str) -> dict[str, tuple[str, list[str], str]]:
    """Every road's output for text as (the script's own frame, the pieces
    that came out of the last gate, the whole output). The gate's output is
    fenced so that the rest of the output can be told apart; the fences are
    taken out again before anything is judged."""
    gate = mod.last_gate
    with mock.patch.object(mod, "last_gate", lambda value: PIECE_OPEN + gate(value) + PIECE_SHUT):
        outputs = every_road(text)
    split: dict[str, tuple[str, list[str], str]] = {}
    for road, output in outputs.items():
        frame, pieces, rest = [], [], output
        while PIECE_OPEN in rest:
            before, _, rest = rest.partition(PIECE_OPEN)
            piece, shut, rest = rest.partition(PIECE_SHUT)
            if not shut or PIECE_OPEN in piece:
                raise AssertionError(f"{road}: unbalanced gate output")
            frame.append(before + PIECE_SLOT)
            pieces.append(piece)
        frame.append(rest)
        whole = output.replace(PIECE_OPEN, "").replace(PIECE_SHUT, "")
        split[road] = ("".join(frame), pieces, whole)
    return split


HARMLESS_FRAMES = None
# Harmless texts, one for each way a road may go: a plain word, and a pull
# request's page (from which the roll-up takes the repository's name).
HARMLESS_TEXTS = ("zzplain", "https://github.com/o/r/pull/1")


def property_failures(text: str) -> list[str]:
    """Each way the outputs of every road for text break the rule: a piece of
    gate output with a word of no shown shape, a frame that is none of the
    frames for the harmless texts (a foreign text outside the gate), or a made-up
    value anywhere other than as a plain word standing alone."""
    global HARMLESS_FRAMES
    if HARMLESS_FRAMES is None:
        HARMLESS_FRAMES = {}
        for harmless in HARMLESS_TEXTS:
            for road, parts in gated_roads(harmless).items():
                HARMLESS_FRAMES.setdefault(road, set()).add(parts[0])
    failures = []
    roads = gated_roads(text)
    if len(roads) != ROAD_COUNT:
        failures.append(f"{len(roads)} roads")
    for road, (frame, pieces, whole) in roads.items():
        if frame not in HARMLESS_FRAMES[road]:
            failures.append(f"{road}: foreign text outside the gate")
        for piece in pieces:
            for word in property_breakers(piece):
                failures.append(f"{road}: shape {word!r}")
        for word in property_words(whole):
            alone = word.strip("".join(PROPERTY_PROSE)) in GATE_SECRETS
            if any(secret in word for secret in GATE_SECRETS) and not alone:
                failures.append(f"{road}: made-up value in {word!r}")
    return failures


def check_inputs():
    """246 distinct inputs: early ends, white space, allowed forms as cover,
    authorities, joins, and a sign-in in the repository part of a pull
    request's URL."""
    user, password, token = GATE_SECRETS
    host = "https://h.example"
    signed = f"https://{user}:{password}@b.example/y"
    for char in [")", "]", "}", "{", "|", "^", "\\", '"', "'", "`", "<", ">", "\x7f", "\x00", "\u200b", "\x1b"]:
        yield f"{host}/x?q=a{char}b&access_token={token}"
        yield f"{host}/a{char}b?access_token={token}"
        yield f"{host}/x#a{char}b&access_token={token}"
        yield f"https://{user}{char}:{password}@h.example/x?q={token}"
    for quote in ("'", '"'):
        yield f"{quote}{host}/x?q=a{quote}b&access_token={token}{quote}"
        yield f"{quote}{host}/x#a{quote}b&access_token={token}{quote}"
    for space in ["\t", "\n", "\r\n", "\f", "\v", "\xa0", "\u2028", "\u2029", "\u200b", "\x1c", "\x1f", "\x85",
                  "\u3000", "\u202f", "\u180e", "\u2060", "\ufeff"]:
        yield f"{host}/x?q=a{space}access_token={token}"
        yield f"{host}/x?page=1{space}{signed}"
        yield f"https://{user}:zz{space}pass42@h.example/x"
        yield f"https://a.example{space}{signed}"
        yield f"{host}/x#discussion_r1{space}&access_token={token}"
    for tail in ["?page=1zztok42", "?page=1&zztok42", "?state=open%26token=zztok42", "?per_page=10;token=zztok42",
                 "#discussion_r1zztok42", "?page=1&page=zztok42", "?page=zztok42&page=1", "?PAGE=zztok42",
                 "?Page=1&State=zztok42", "?page=1?token=zztok42", "?page=1?page=1&zztok42",
                 "?page=1#discussion_r1#zztok42", "#discussion_r1#discussion_r2zztok42",
                 "#discussion_r1?page=1&zztok42",
                 "?page==zztok42", "?page=1=zztok42", "?=zztok42", "?&&page=1&&zztok42&", "?page=1;&zztok42",
                 "?zztok42&page=1", "?page=1\\u0026access_token=zztok42", "?page=\uff11zztok42", "?page=1%00zztok42",
                 "?per_page=10&amp;token=zztok42", "?page[]=zztok42", "?state=open&per_page=10&page=2",
                 "?page=1%26zztok42", "?page%3D1&zztok42", "?page=1\x00zztok42", "?page=1\u200bzztok42", "?page=1#",
                 "#?page=1&zztok42", "?page=0x1zztok42", "?page=\u0661zztok42", "?state=open\nzztok42"]:
        yield f"{host}/x{tail}"
    for given in [
        f"https://a@b@{user}:{password}@h.example/x", f"https://{user}:{password}%40h.example/x",
        f"https://{user}:{password}\\u0040h.example/x", f"https://{user}:{password}&#64;h.example/x",
        f"https://{user}:{password}\uff20h.example/x", f"https://{token}@h.example/x",
        f"https://{user}:zz/pass42@h.example/x", f"https://{user}:zz?pass42@h.example/x",
        f"https://{user}:zz#pass42@h.example/x", f"https://github.com/o/r:{password}@h/pull/1",
        f"https://{user}:zz\rpass42@h.example/x", f"HTTPS://{user}:{password}@h.example/x",
        f"HtTp://{user}:{password}@h.example/x", f"ftp://{user}:{password}@h.example/x",
        f"ssh://{user}:{password}@h.example/x", f"git+ssh://{user}:{password}@h.example/x",
        f"//{user}:{password}@h.example/x", f"https://[::1]/x?access_token={token}",
        f"https://{user}:{password}@[::1]:8080/x", f"https://[{user}:{password}@::1]/x",
        f"https:///{user}:{password}@h.example/x", f"https:/{user}:{password}@h.example/x",
        f"https:\\\\{user}:{password}@h.example/x", f"https:{user}:{password}@h.example/x",
        f"https://\\{user}:{password}@h.example/x", f"https:\\/\\/{user}:{password}@h.example\\/x",
        f"1://{user}:{password}@h.example/x", f"+://{user}:{password}@h.example/x",
        f"://{user}:{password}@h.example/x", f"h\u00e9://{user}:{password}@h.example/x",
        f"https\u200b://{user}:{password}@h.example/x", f"{host}/1://{user}:{password}@b.example/y",
        f"{host}//{user}:{password}@b.example/y", f"https://{user}:{password}@h.example:443?x",
        f"mailto:{user}:{password}@h.example", f"{user}:{password}@h.example/x",
    ]:
        yield given
    refusal = "refusing a URL whose host is not api.github.com:"
    for given in [
        f"{host}/x,{signed}", f"{host}/x{signed}", f"{host}/x?page=1,{signed}", f"{host}/x?page=1{signed}",
        f"({host}/x)({signed})", f'"{host}/x","{signed}"', f'{{"u":"https:\\/\\/{user}:{password}@b.example\\/y"}}',
        f"[t]({signed})", f"[{host}/x]({signed})", f"<{signed}>", f"<{host}/x?page=1><{signed}>", f"{host},{signed}",
        f"https://a.example,https://{user}:{password}@b.example", f"{host}/x#discussion_r1{signed}",
        f"{host}/x#discussion_r1,{signed}", f"[t]({host}/x?page=1)[u]({signed})",
        f'{{"a":"{host}/x?page=1","t":"{token}"}}', f"{host}/x?page=1)\n{token}",
        f"{refusal} {user}:{password}@h.example/x", f"{refusal} \n{user}:{password}@h.example/x",
        f"{refusal} https:/{user}:{password}@h.example/x", f"{refusal} ///{user}:{password}@h.example/x",
    ]:
        yield given


CHECK_INPUT_COUNT = 246
# The two inputs of the check in which a made-up token stands alone as a word
# after a line break: shown as that word, as 'Points to settle' says.
STANDING_ALONE = (
    "https://h.example/x?state=open\nzztok42",
    "https://h.example/x?page=1)\nzztok42",
)

# Every ASCII punctuation mark, the control characters, the no-break and
# zero-width spaces, the line and paragraph separators, the fullwidth at sign
# and colon, and the escapes and character references of '@', ':' and '/'.
BREAKERS = (
    [chr(code) for code in range(0x21, 0x7F) if not chr(code).isalnum()]
    + [chr(code) for code in range(0x20)] + ["\x7f", " "]
    + ["\xa0", "\u200b", "\u2028", "\u2029", "\uff20", "\uff1a"]
    + ["%40", "%3A", "%2F", "&#64;", "&#58;", "&#47;"]
)


def breaker_inputs():
    """The made-up values in sign-in shapes, each with one breaker put in at
    one place; every value keeps a ':', '@', '=', '&' or '#' on one side."""
    user, password, token = GATE_SECRETS
    for char in BREAKERS:
        yield f"https{char}//{user}:{password}@h.example/x"
        yield f"https:{char}/{user}:{password}@h.example/x"
        yield f"https://{char}{user}:{password}@h.example/x"
        yield f"https://{user}{char}:{password}@h.example/x"
        yield f"https://{user}:{char}{password}@h.example/x"
        yield f"https://{user}:{password}{char}@h.example/x"
        yield f"https://{user}:{password}{char}h.example/x"
        yield f"https://{user}{char}{password}@h.example/x"
        yield f"https://h.example/x?q=1{char}access_token={token}"
        yield f"https://h.example/x?access_token{char}{token}&page=1"
        yield f"https://h.example/x?access_token={char}{token}#discussion_r1"
        yield f"https://h.example/x#discussion_r1{char}{token}@"
        yield f"{user}:{password}{char}h.example"
        yield f"https:{char}{user}:{password}@h.example/x"
        yield f"{char}https://{user}:{password}@h.example/x{char}"
        yield f"token={token}{char}"
        yield f"{user}@{password}{char}"


BREAKER_COUNT = 1_326

# Harmless foreign words that the gate now hides (old: shown_text alone).
HARMLESS_TABLE = [
    ("No such file or directory: '/home/runner/work/x.log'",
     "No such file or directory: <25-characters-hidden>",
     "No such file or directory: '/home/runner/work/x.log'"),
    ("connect to h.example:8443 refused",
     "connect to <14-characters-hidden> refused",
     "connect to h.example:8443 refused"),
    ("Linear said: \u0444\u0430\u0439\u043b not found",
     "Linear said: <4-characters-hidden> not found",
     "Linear said: \u0444\u0430\u0439\u043b not found"),
]
OWN_FORMS = [
    "https://api.github.com/repos/o/r/pulls?state=open&per_page=100&page=2",
    "https://api.github.com/repos/o/r/pulls/7/reviews?per_page=100&page=1",
    "https://api.github.com/repos/o/r/pulls/7",
    "https://api.github.com/graphql",
    "https://api.github.com/user",
    "https://api.github.com/repos/o/r/issues/7/comments",
    "https://api.github.com/repos/o/r/issues/7/labels",
    "https://api.linear.app/graphql",
    "https://github.com/CSL-Laboratories/recursion/pull/191",
    "https://github.com/CSL-Laboratories/recursion/pull/212#discussion_r4298169520",
    "https://linear.app/csl-laboratories/issue/CSL-99",
]


SHAPED_WORDS = ["word", "(no", "failure).", "'ABC'", "a.b-c_d", "x" * 30, "<hidden>", "<12-characters-hidden>",
                *OWN_FORMS]
SHAPELESS_WORDS = [
    "x" * 31, "a:b", "a@b", "a/b", "a\\b", "a%b", "a&b", "a#b", "a=b", "a?b", "-a", "a\x1fb", "\u0444", "a\u200bb",
    "<hidden", "<-characters-hidden>", "zzuser:zzpass42", "zzuser@zzpass42", "https://zzuser@github.com/x",
    "https://zzuser:zzpass42@github.com/x", "https://zzuser:zzpass42@api.github.com/x",
    "https://github.com/x?page=1", "https://api.github.com/x?page=1&zztok42", "https://api.github.com/x?zztok42",
    "https://linear.app/x#discussion_r1", "https://h.example/x", "http://github.com/x", "https://github.com:443/x",
    "https://api.linear.app/other", "https://github.com//x", "https://github.com/" + "x" * 31,
    "https://api.github.com/x?page=" + "1" * 31,
]


class LastGateTests(unittest.TestCase):
    """What leaves the script is decided by the shape of what is shown."""

    def test_the_property_knows_its_shapes(self) -> None:
        for word in SHAPED_WORDS:
            with self.subTest(word=word):
                self.assertEqual(property_breakers(word), [])
        for word in SHAPELESS_WORDS:
            with self.subTest(word=word):
                self.assertEqual(property_breakers(word), [word])

    def test_the_gate_alone_agrees_with_the_property_word_by_word(self) -> None:
        for word in SHAPED_WORDS:
            with self.subTest(word=word):
                self.assertEqual(mod.last_gate(word), word)
        for word in SHAPELESS_WORDS:
            with self.subTest(word=word):
                self.assertEqual(mod.last_gate(word), f"<{len(word)}-characters-hidden>")

    def test_the_bound_and_the_forms(self) -> None:
        self.assertEqual(mod.SHOWN_WORD_LIMIT, SHOWN_WORD_BOUND)
        self.assertEqual(mod.ANSWER_SHOWN_LIMIT, 300)
        for form in OWN_FORMS:
            with self.subTest(form=form):
                self.assertEqual(mod.last_gate(form), form)
                self.assertEqual(mod.shown_foreign(form), form)

    def test_harmless_words_hidden_by_the_gate(self) -> None:
        for given, gated, old in HARMLESS_TABLE:
            with self.subTest(given=given):
                self.assertEqual(mod.shown_text(given), old)
                self.assertEqual(mod.shown_foreign(given), gated)

    def test_the_gate_cuts_at_four_characters_only(self) -> None:
        self.assertEqual(mod.last_gate("a b\tc\nd\re"), "a b\tc\nd\re")
        for char in ["\f", "\v", "\x1c", "\x1f", "\x85", "\xa0", "\u2028", "\u200b", "\x00"]:
            with self.subTest(char=char):
                self.assertEqual(mod.last_gate(f"ab{char}cd"), "<5-characters-hidden>")

    def test_the_cut_comes_before_the_gate(self) -> None:
        text = "word " * 30
        shown = mod.shown_foreign(text, limit=12)
        self.assertTrue(shown.startswith("word word wo <cut: only the first 12 of 150 "), shown)
        self.assertEqual(mod.shown_foreign("aa bbbb cc", shown=6), "aa ")
        self.assertEqual(mod.shown_foreign("aa bbbb cc", shown=7), "aa bbbb")

    def test_said_shows_its_own_words_and_gates_each_value(self) -> None:
        own = mod.said("PR #{} load skipped: {}", 7, RuntimeError(f"see https://{GATE_USER}:{GATE_PASSWORD}@h.example"))
        self.assertIsInstance(own, mod.Said)
        self.assertEqual(own, "PR #7 load skipped: see <16-characters-hidden> <17-characters-hidden>")
        inner = RuntimeError(mod.said("GitHub HTTP {} on {}: {}", 401, "/repos/a/b", "nope"))
        self.assertEqual(mod.said("{}", inner), "GitHub HTTP 401 on <10-characters-hidden>: nope")
        self.assertEqual(mod.shown_message("plain words"), "plain words")
        self.assertEqual(mod.shown_message("a/b c"), "<3-characters-hidden> c")

    def test_the_check_inputs_through_every_road(self) -> None:
        given = list(check_inputs())
        self.assertEqual(len(given), CHECK_INPUT_COUNT)
        self.assertEqual(len(set(given)), CHECK_INPUT_COUNT)
        failures = {text: property_failures(text) for text in given}
        broken = {text: found[:3] for text, found in failures.items() if found}
        self.assertEqual(broken, {})
        alone = [
            text for text in given
            if any(secret in output for output in every_road(text).values() for secret in GATE_SECRETS)
        ]
        self.assertEqual(alone, list(STANDING_ALONE))

    def test_the_generators_of_the_rounds_before_through_every_road(self) -> None:
        count = 0
        broken: list[tuple[str, list[str]]] = []
        for given in list(leak_inputs()) + list(query_leak_inputs()) + list(early_end_inputs()):
            count += 1
            found = property_failures(given)
            for road, output in every_road(given).items():
                if any(secret in output for secret in MADE_UP_SECRETS):
                    found.append(f"{road}: made-up value")
            if found:
                broken.append((given, found[:3]))
        self.assertEqual(count, GENERATED_COUNT + EARLY_END_GENERATED_COUNT)
        self.assertEqual(broken[:5], [], f"{len(broken)} inputs")

    def test_the_breaker_generator_through_every_road(self) -> None:
        count = 0
        broken: list[tuple[str, list[str]]] = []
        for given in breaker_inputs():
            count += 1
            found = property_failures(given)
            for road, output in every_road(given).items():
                if any(secret in output for secret in GATE_SECRETS):
                    found.append(f"{road}: made-up value")
            if found:
                broken.append((given, found[:3]))
        self.assertEqual(count, BREAKER_COUNT)
        self.assertEqual(broken[:5], [], f"{len(broken)} inputs")

    def test_a_megabyte_passes_the_gate_in_time(self) -> None:
        import time

        slow: list[tuple[str, int, float]] = []
        for unit, text in timed_texts(MEGABYTE):
            with mock.patch.object(mod, "SHOWN_TEXT_LIMIT", None):
                began = time.perf_counter()
                shown = mod.shown_foreign(text)
                took = time.perf_counter() - began
            for secret in MADE_UP_SECRETS:
                self.assertNotIn(secret, shown, unit)
            if took > SECONDS_PER_MEGABYTE * len(text) / MEGABYTE:
                slow.append((unit, len(text), round(took, 2)))
                break
        self.assertEqual(slow, [])


# Named to sort after every other test class, so that it runs last.
class ZzNoRequestGuardTests(unittest.TestCase):
    def test_no_test_called_the_real_opener(self) -> None:
        self.assertEqual(REAL_OPENER_CALLS, [])


if __name__ == "__main__":
    unittest.main()
