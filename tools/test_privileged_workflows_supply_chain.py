#!/usr/bin/env python3
"""Supply-chain and fork-PR guard tests for privileged GitHub workflows."""
from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
STUCK_SCRIPT = ROOT / ".github" / "scripts" / "stuck_thread_watch.py"
FORK_GUARD_SCRIPT = ROOT / ".github" / "scripts" / "_stuck_thread_fork_guard.py"

PINNED_SHA_RE = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})$")
USES_LINE_RE = re.compile(r"""^\s*(?:-\s*)?uses:\s*(?:["']([^"'\s#]+)["']|([^\s#]+))\s*(?:#.*)?$""")
PERSIST_FALSE_RE = re.compile(r"^\s+persist-credentials:\s+false\s*(?:#.*)?$")
ACTIONLINT_VER_RE = re.compile(r"""^\s+ACTIONLINT_VERSION:\s*["']?1\.7\.7["']?\s*(?:#.*)?$""")
ACTIONLINT_SHA = "023070a287cd8cccd71515fedc843f1985bf96c436b7effaecce67290e7e0757"
ACTIONLINT_SHA_RE = re.compile(rf"""^\s+ACTIONLINT_SHA256:\s*["']?{ACTIONLINT_SHA}["']?\s*(?:#.*)?$""")

AUDITED_ACTION_SHAS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "anthropics/claude-code-action": "a5a423f75c251dcbff8a74e99f83b2cb03c72bfa",
}
# Four references remain at @v4 because pre-existing tests assert those strings.
LEGACY_TEST_PINNED = frozenset({
    ("claude.yml", "claude-mention", "actions/checkout@v4"),
    ("claude.yml", "mention-publish", "actions/download-artifact@v4"),
    ("claude-conflict-writer.yml", "publish", "actions/download-artifact@v4"),
    ("stuck-thread-watch.yml", "watch", "actions/checkout@v4"),
})
PRIVILEGED_WORKFLOWS = (
    "claude.yml", "claude-conflict-writer.yml", "linear-pr-sync.yml",
    "stuck-thread-watch.yml", "codex-gate.yml", "pr-lint.yml",
)


def _load_stuck_module():
    name = "stuck_thread_watch_supply_chain"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, STUCK_SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _extract_uses_ref(line: str) -> str | None:
    m = USES_LINE_RE.match(line)
    return (m.group(1) or m.group(2)) if m else None


def _iter_job_steps(path: Path) -> list[tuple[str, int, list[str]]]:
    """Return (job_name, start_lineno, step_lines) for every step in a workflow."""
    steps: list[tuple[str, int, list[str]]] = []
    in_jobs, current_job, in_steps, step_indent = False, "", False, -1
    cur: tuple[str, int, list[str]] | None = None

    def flush() -> None:
        nonlocal cur
        if cur is not None:
            steps.append(cur)
            cur = None

    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if not stripped or stripped.startswith("#"):
            if cur is not None:
                cur[2].append(line)
            continue
        if indent == 0:
            flush()
            in_jobs = bool(re.match(r"^jobs:\s*(?:#.*)?$", line))
            current_job, in_steps = "", False
        elif in_jobs and indent == 2 and stripped.endswith(":"):
            flush()
            current_job, in_steps = stripped[:-1].strip(), False
        elif in_jobs and indent == 4 and re.match(r"^steps:\s*(?:#.*)?$", stripped):
            flush()
            in_steps, step_indent = True, -1
        elif in_jobs and indent <= 4:
            flush()
            in_steps = False
        elif in_jobs and in_steps:
            if stripped.startswith("- ") and (step_indent < 0 or indent == step_indent):
                flush()
                step_indent = indent
                cur = (current_job, lineno, [line])
            elif cur is not None and indent > step_indent:
                cur[2].append(line)
    flush()
    return steps


def _pr_lint_bypasses(author: str, author_type: str) -> bool:
    return author_type == "Bot" or author.endswith("[bot]") or author in {"dependabot[bot]", "app/dependabot"}


class PrivilegedWorkflowPinningTests(unittest.TestCase):
    def test_uses_parser_accepts_quoted_and_unquoted_yaml_refs(self) -> None:
        ref = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
        for line in (f"      - uses: {ref} # v7.0.1", f'      - uses: "{ref}"', f"        uses: '{ref}' # c"):
            self.assertEqual(_extract_uses_ref(line), ref)

    def test_all_privileged_actions_match_audited_shas_except_legacy_locks(self) -> None:
        pinned_count = 0
        legacy_seen: set[tuple[str, str, str]] = set()
        for name in PRIVILEGED_WORKFLOWS:
            for job, start, block in _iter_job_steps(WORKFLOWS / name):
                for offset, line in enumerate(block):
                    ref = _extract_uses_ref(line)
                    if not ref or ref.startswith("./"):
                        continue
                    m_pin = PINNED_SHA_RE.fullmatch(ref)
                    if m_pin:
                        action, sha = m_pin.group(1), m_pin.group(2)
                        self.assertEqual(AUDITED_ACTION_SHAS.get(action), sha, f"{name}:{start + offset} ({job}) {ref}")
                        pinned_count += 1
                        continue
                    key = (name, job, ref)
                    self.assertIn(key, LEGACY_TEST_PINNED, f"{name}:{start + offset} ({job}) unpinned {ref!r}")
                    legacy_seen.add(key)
        self.assertGreaterEqual(pinned_count, 9)
        self.assertEqual(legacy_seen, LEGACY_TEST_PINNED)

    def test_all_privileged_checkouts_disable_persisted_credentials(self) -> None:
        checkout_count = 0
        for name in PRIVILEGED_WORKFLOWS:
            for job, start, block in _iter_job_steps(WORKFLOWS / name):
                if any((ref := _extract_uses_ref(ln)) and ref.startswith("actions/checkout@") for ln in block):
                    checkout_count += 1
                    self.assertTrue(
                        any(PERSIST_FALSE_RE.match(ln) for ln in block),
                        f"{name}:{start} ({job}) actions/checkout lacks persist-credentials: false",
                    )
        self.assertEqual(checkout_count, 7)

    def test_claude_event_paths_verifies_actionlint_sha256_before_extraction(self) -> None:
        text = (WORKFLOWS / "claude.yml").read_text(encoding="utf-8")
        self.assertNotIn("bash <(curl", text)
        self.assertNotIn("download-actionlint.bash", text)
        self.assertNotRegex(text, r"curl[^\n]*\|\s*(?:ba)?sh\b")

        matches = [
            block for job, _, block in _iter_job_steps(WORKFLOWS / "claude.yml")
            if job == "event-paths" and re.match(r"""^\s*-\s+name:\s*["']?actionlint["']?\s*$""", block[0])
        ]
        self.assertEqual(len(matches), 1, "expected exactly one actionlint step in event-paths")
        step_lines = matches[0]
        step_text = "\n".join(step_lines)
        self.assertTrue(any(ACTIONLINT_VER_RE.match(ln) for ln in step_lines))
        self.assertTrue(any(ACTIONLINT_SHA_RE.match(ln) for ln in step_lines))
        idx_curl = step_text.index("curl -fsSL")
        idx_sha = step_text.index("sha256sum -c -")
        idx_tar = step_text.index('tar -xzf "${RUNNER_TEMP}/${archive}" -C "$RUNNER_TEMP" actionlint')
        idx_exec = step_text.index('"${RUNNER_TEMP}/actionlint"')
        self.assertTrue(idx_curl < idx_sha < idx_tar < idx_exec)

    def test_pr_lint_rejects_human_dependabot_lookalike_accounts(self) -> None:
        text = (WORKFLOWS / "pr-lint.yml").read_text(encoding="utf-8")
        self.assertNotIn("dependabot*", text)
        self.assertIn('[ "$PR_AUTHOR" = "dependabot[bot]" ]', text)
        self.assertIn('[ "$PR_AUTHOR" = "app/dependabot" ]', text)
        for login, kind, expected in (
            ("dependabot[bot]", "Bot", True), ("dependabot[bot]", "User", True),
            ("app/dependabot", "Bot", True), ("renovate[bot]", "Bot", True),
            ("dependabot-attacker", "User", False), ("dependabot123", "User", False),
            ("dependabot", "User", False), ("alice", "User", False),
        ):
            self.assertEqual(_pr_lint_bypasses(login, kind), expected, (login, kind))


class StuckThreadWatchForkGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_stuck_module()
        self.now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
        self.cfg = self.mod.Config(
            repo="CSL-Laboratories/recursion", github_token="gh-token", codex_pat="pat-token",
            linear_api_key="lin-key", mediator_login="maintainer", now=self.now,
        )

    def test_is_cross_repo_rejects_forks_and_incomplete_metadata(self) -> None:
        repo = self.cfg.repo
        for valid in (
            {"isCrossRepository": False, "headRepository": {"nameWithOwner": repo}},
            {"isCrossRepository": False, "headRepository": {"nameWithOwner": f" {repo.upper()} "}},
        ):
            self.assertFalse(self.mod._is_cross_repo(valid, repo), valid)
        for rejected in (
            None, {}, {"isCrossRepository": False},
            {"isCrossRepository": None, "headRepository": {"nameWithOwner": repo}},
            {"headRepository": {"nameWithOwner": repo}},
            {"isCrossRepository": True, "headRepository": {"nameWithOwner": repo}},
            {"isCrossRepository": False, "headRepository": None},
            {"isCrossRepository": False, "headRepository": {}},
            {"isCrossRepository": False, "headRepository": {"nameWithOwner": ""}},
            {"isCrossRepository": False, "headRepository": {"nameWithOwner": 123}},
            {"isCrossRepository": False, "headRepository": {"nameWithOwner": "attacker/recursion"}},
        ):
            self.assertTrue(self.mod._is_cross_repo(rejected, repo), rejected)

    def test_scan_refuses_fork_prs_and_orphan_fork_rollups_without_mutations(self) -> None:
        old = self.now - timedelta(hours=8)
        thread = self.mod.Thread(
            id="PRRT_fork_1", path="README.md", line=1,
            comments=(
                self.mod.Comment(login="devin-ai-integration[bot]", body="finding", created_at=old),
                self.mod.Comment(login="claude[bot]", body="needs human decision", created_at=old),
            ),
        )
        fork_999 = self.mod.Pull(
            number=999, url="https://github.com/CSL-Laboratories/recursion/pull/999",
            is_draft=False, state="OPEN", threads=(thread,), issue_comments=(),
            head_oid="a" * 40, head_sha="a" * 40, is_fork=True,
        )
        fork_1000 = self.mod.Pull(
            number=1000, url="https://github.com/CSL-Laboratories/recursion/pull/1000",
            is_draft=False, state="OPEN", threads=(), issue_comments=(),
            head_oid="b" * 40, head_sha="b" * 40, is_fork=True,
        )
        orphan = self.mod.LinearIssue(
            id="LIN-1000", url="https://linear.app/csl/issue/CSL-1000", identifier="CSL-1000",
            title="Stuck PR threads: recursion#1000", state_type="triage",
        )
        self.assertEqual(self.mod.skip_pr_reason(fork_999), "fork")

        class FakeGitHub:
            def __init__(self) -> None: self.writes: list[str] = []
            def list_open_pr_numbers(self) -> list[int]: return [999]
            def load_pr(self, number: int): return {999: fork_999, 1000: fork_1000}.get(number)
            def post_comment(self, number: int, body: str) -> None: self.writes.append(f"comment:{number}")
            def add_labels(self, number: int, labels: list[str]) -> None: self.writes.append(f"label:{number}")
            def reply_on_thread(self, *a, **kw) -> None: self.writes.append("reply")
            def resolve_thread(self, *a, **kw) -> None: self.writes.append("resolve")

        class FakeLinear:
            def __init__(self) -> None:
                self.global_reads: list[str] = []
                self.pr_reads: list[str] = []
                self.mutations: list[str] = []

            def find_by_marker(self, *a, **kw): self.pr_reads.append("find_by_marker"); return None
            def search_rollups(self): self.global_reads.append("search_rollups"); return [orphan]
            def create_triage_issue(self, *a, **kw): self.mutations.append("create"); return None
            def update_issue(self, *a, **kw): self.mutations.append("update")
            def cancel_issue(self, *a, **kw): self.mutations.append("cancel")

        gh, linear = FakeGitHub(), FakeLinear()
        counters = self.mod.scan(self.cfg, gh, linear, failure_collector=None)
        self.assertEqual(gh.writes, [])
        self.assertEqual(linear.global_reads, ["search_rollups"])
        self.assertEqual(linear.pr_reads, [])
        self.assertEqual(linear.mutations, [])
        self.assertEqual((counters.mediated, counters.resolved, counters.linear, counters.labeled), (0, 0, 0, 0))

    def test_graphql_list_open_pr_numbers_skips_forks_and_incomplete_nodes(self) -> None:
        client = self.mod.GitHubClient(self.cfg)
        payload = {
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                    "nodes": [
                        {"number": 10, "isDraft": False, "isCrossRepository": False, "headRepository": {"nameWithOwner": self.cfg.repo}},
                        {"number": 11, "isDraft": False, "isCrossRepository": True, "headRepository": {"nameWithOwner": "fork/recursion"}},
                        {"number": 12, "isDraft": False, "isCrossRepository": False, "headRepository": None},
                        {"number": 13, "isDraft": False, "headRepository": {"nameWithOwner": self.cfg.repo}},
                        {"number": 14, "isDraft": False, "isCrossRepository": False},
                    ],
                }
            }
        }
        client.graphql = lambda *_a, **_kw: payload
        self.assertEqual(client.list_open_pr_numbers(), [10])

    def test_fork_guard_extraction_keeps_watcher_size_bounded_and_importable(self) -> None:
        watcher_lines = len(STUCK_SCRIPT.read_text(encoding="utf-8").splitlines())
        guard_lines = len(FORK_GUARD_SCRIPT.read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(watcher_lines, 3558)
        self.assertLessEqual(guard_lines, 800)

        watch_wf = (WORKFLOWS / "stuck-thread-watch.yml").read_text(encoding="utf-8")
        sparse = watch_wf.split("          sparse-checkout: |\n", 1)[1].split(
            "          sparse-checkout-cone-mode:", 1
        )[0]
        self.assertIn("            .github/scripts/_stuck_thread_fork_guard.py\n", sparse)
        claude_wf = (WORKFLOWS / "claude.yml").read_text(encoding="utf-8")
        self.assertIn('".github/scripts/_stuck_thread_fork_guard.py"', claude_wf)

        # Direct CLI script invocation works without altering sys.path.
        help_res = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", str(STUCK_SCRIPT), "--help"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("--dry-run", help_res.stdout)

        # Standard script-directory import exposes the same fork validation.
        probe = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "import stuck_thread_watch as m; "
            "assert m._is_cross_repo({'isCrossRepository': True, 'headRepository': {'nameWithOwner': 'x/y'}}, 'a/b'); "
            "assert not m._is_cross_repo({'isCrossRepository': False, 'headRepository': {'nameWithOwner': 'a/b'}}, 'a/b')"
        )
        imp_res = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-c", probe, str(STUCK_SCRIPT.parent)],
            capture_output=True, text=True, check=False, timeout=30,
        )
        self.assertEqual(imp_res.returncode, 0, imp_res.stderr)


if __name__ == "__main__":
    unittest.main()
