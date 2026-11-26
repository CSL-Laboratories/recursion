#!/usr/bin/env python3
"""Upsert one Linear comment per GitHub PR (marker-stable, edit in place).

Not a required check. Missing LINEAR_API_KEY skips with a notice (exit 0).
Never prints secrets. Never merges, pushes, or resolves review threads.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, replace
from typing import Any, Callable
from urllib.parse import urlparse

GITHUB_API = "https://api.github.com"
LINEAR_API = "https://api.linear.app/graphql"
CSL_KEY_RE = re.compile(r"CSL-(\d+)")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
MARKER_PREFIX = "pr-sync"
REVIEWER_DEFAULT = "chatgpt-codex-connector[bot]"
TOP_FILES_DEFAULT = 10
PURPOSE_LINES = 8
PURPOSE_CHARS = 800
LINEAR_FIRST = (
    "Linear-first (CSL-88): Work from the CSL Linear issue. Check it and its "
    "PR-sync comment for overlap first. Post status and questions there. File "
    "new findings to Triage. Research may use any deep-research source the "
    "team has, such as Parallel, Exa, Claude Deep Research, Open Deep "
    "Research, ChatGPT Deep Research or the web. Current library docs "
    "(for example Context7) also count. Research bodies go to "
    "CSL-Laboratories/csl-research as a submissions/<record_id>/ record "
    "through a PR there, never to this repo; post a digest on the Linear "
    "issue. New non-public docs go there through a PR, except "
    "operational contracts and runbooks that this repository's code, a "
    "gate or CI reads; those stay here. This repo only links. Existing "
    "files stay (CSL-536). Each run records its tool, its "
    "run id and its cost (or unknown + reason) in its csl-research record."
)
BEHIND_STATES = frozenset({"dirty", "behind"})
PENDING_MERGEABLE = frozenset({"", "unknown"})
MERGEABLE_RETRIES = 3
MERGEABLE_WAIT_S = 2.0
# Run-wide wall-clock cap (sleep + requests) so settle cannot fill the
# 5-minute job. Each PR still has its own MERGEABLE_RETRIES allowance.
MERGEABLE_DEADLINE_S = 90.0
MERGEABLE_REFRESH_TIMEOUT_S = 10.0
REVIEW_PAGES = 10
FORBIDDEN_GITHUB_PATH = re.compile(
    r"/(merge|merge-upstream|resolve|dismissals)(/|$)",
    re.IGNORECASE,
)


# ---- shown form (begin) ----
# This block is the same text in both scripts under .github/scripts; a test in
# each of their test files compares the two copies, so they cannot drift.
# Every text that leaves the run (a printed line, an exception's text, a body
# posted to GitHub or Linear) passes the URLs it carries through shown_text.
SIGN_IN_HIDDEN = "<sign-in hidden>"
VALUE_HIDDEN = "<hidden>"
# The query keys these two scripts put into their own URLs, each with the exact
# shape of the values the scripts write for it. Any other value of these keys
# is hidden, and every other query member is hidden whole, key and all; a new
# key stays hidden until it is added here.
SHOWN_QUERY_VALUES = {
    "page": re.compile(r"[0-9]+"),
    "per_page": re.compile(r"[0-9]+"),
    "state": re.compile(r"open"),
}
SHOWN_QUERY_KEYS = frozenset(SHOWN_QUERY_VALUES)
# The one fragment shown as it is: the anchor of a review comment, which the
# thread links these scripts post carry. Every other fragment is hidden.
SHOWN_FRAGMENT_RE = re.compile(r"discussion_r[0-9]+")
REFUSED_URL_WORDS = "refusing a URL whose host is not api.github.com:"
# A URL starts after a scheme and '://', or after REFUSED_URL_WORDS (what
# follows those words is an authority, with or without a scheme before it).
SHOWN_URL_START_RE = re.compile(
    re.escape(REFUSED_URL_WORDS) + r" (?:(?:[A-Za-z][A-Za-z0-9+.-]*:)?//)?"
    r"|[A-Za-z][A-Za-z0-9+.-]*://"
)
# Characters that never stand in a URL: a URL's path, query and fragment end
# at the first of them.
_NEVER_IN_URL = frozenset('"<>\\^`{|}')
# Characters that join one URL to the next in a text: a scheme right after one
# of them starts a new URL, even inside the authority of the URL before.
_URL_JOINERS = frozenset("\"'(),;<>[]\\^`{|}")
_SCHEME_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_SCHEME_CHARS = _SCHEME_LETTERS | frozenset("0123456789+.-")


def shown_text(text: str) -> str:
    """Return the text as it may leave the run.

    Every URL in it loses its sign-in, however URLs are joined. Its authority
    runs from its start to the first '/', '?' or '#', a line break, or a new
    URL that starts after a joining character (a '://' inside it does not end
    it otherwise, since a password may hold one), and everything up to the
    LAST '@' of the authority becomes SIGN_IN_HIDDEN. Its path, query and
    fragment end at white space, a character that never stands in a URL, a
    closing bracket it did not open, its own opening quote, or the start of
    the next URL in its path (a URL that starts inside a query or a fragment
    is part of the value there, since its scheme may hold the end of that
    value). A query member is shown only when its key is in
    SHOWN_QUERY_VALUES and its value has that key's exact shape ('&' and ';'
    both part members); any other value of such a key becomes VALUE_HIDDEN,
    every other member becomes VALUE_HIDDEN whole, key and all (a token can
    stand where a key stands), and so does a fragment other than
    SHOWN_FRAGMENT_RE. A text with no URL comes back unchanged.
    """
    text = str(text)
    out: list[str] = []
    pos = 0
    while True:
        match = SHOWN_URL_START_RE.search(text, pos)
        if match is None:
            break
        start = match.end()
        out.append(text[pos:start])
        end = _authority_end(text, start)
        host = start
        at = text.rfind("@", start, end)
        if at >= 0:
            out.append(SIGN_IN_HIDDEN + "@")
            host = at + 1
        stop = host
        while stop < end and not text[stop].isspace():
            stop += 1
        out.append(text[host:stop])
        if stop < end:
            pos = stop
            continue
        tail = _rest_end(text, end, match.start())
        out.append(_shown_rest(text[end:tail]))
        pos = tail
    out.append(text[pos:])
    return "".join(out)


def _authority_end(text: str, start: int) -> int:
    """Where the authority that begins at start ends."""
    end = start
    while end < len(text):
        char = text[end]
        if char in "?#\r\n":
            break
        if char == "/":
            if end > start and text[end - 1] == ":" and text.startswith("/", end + 1):
                scheme = end - 1
                while scheme > start and text[scheme - 1] in _SCHEME_CHARS:
                    scheme -= 1
                if (
                    start < scheme < end - 1
                    and text[scheme] in _SCHEME_LETTERS
                    and (text[scheme - 1] in _URL_JOINERS or text[scheme - 1].isspace())
                ):
                    return scheme
                end += 2
                continue
            break
        end += 1
    return end


def _rest_end(text: str, end: int, url_start: int) -> int:
    """Where the path, query and fragment that begin at end stop."""
    quote = text[url_start - 1] if url_start > 0 and text[url_start - 1] == "'" else ""
    opened = {"(": 0, "[": 0}
    limit = end
    while limit < len(text):
        char = text[limit]
        if char.isspace() or char in _NEVER_IN_URL or char == quote:
            break
        if char in "([":
            opened[char] += 1
        elif char in ")]":
            partner = "(" if char == ")" else "["
            if not opened[partner]:
                break
            opened[partner] -= 1
        limit += 1
    nxt = SHOWN_URL_START_RE.search(text, end, limit)
    if nxt is None:
        return limit
    before = text[end:nxt.start()]
    if "?" in before or "#" in before:
        return limit
    return nxt.start()


def _shown_rest(rest: str) -> str:
    """The path, query and fragment of a URL as they may be shown."""
    path, hash_mark, fragment = rest.partition("#")
    path, question, query = path.partition("?")
    if question:
        parts = re.split(r"([&;])", query)
        for index in range(0, len(parts), 2):
            member = parts[index]
            key, equals, value = member.partition("=")
            shape = SHOWN_QUERY_VALUES.get(key) if equals else None
            if not member or (shape is not None and (not value or shape.fullmatch(value))):
                continue
            parts[index] = key + "=" + VALUE_HIDDEN if shape is not None else VALUE_HIDDEN
        path += "?" + "".join(parts)
    if hash_mark:
        if fragment and not SHOWN_FRAGMENT_RE.fullmatch(fragment):
            fragment = VALUE_HIDDEN
        path += "#" + fragment
    return path


def stopped(exc: BaseException) -> int:
    """Print an error nobody caught in its shown form and return the exit code 1."""
    print(
        f"::error::The run stopped on an error it did not expect: "
        f"{type(exc).__name__}: {shown_text(exc)}. The full error and its "
        "traceback are withheld because they may carry a sign-in; check the "
        "step's settings and the services' answers, then run it again.",
        flush=True,
    )
    return 1
# ---- shown form (end) ----


def notice(message: str) -> None:
    print(f"::notice::{shown_text(message)}", flush=True)


def log(message: str) -> None:
    print(shown_text(message), flush=True)


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw else default


def extract_csl_key(title: str) -> str:
    match = CSL_KEY_RE.search(title or "")
    return match.group(0) if match else ""


def csl_number(key: str) -> int:
    match = CSL_KEY_RE.search(key or "")
    if not match:
        raise ValueError(f"not a CSL key: {key!r}")
    return int(match.group(1))


def repo_short_name(repo: str) -> str:
    return (repo or "").split("/", 1)[-1]


def sync_marker(repo: str, number: int) -> str:
    return f"<!-- {MARKER_PREFIX}:{repo_short_name(repo)}#{number} -->"


def marker_in(body: str, marker: str) -> bool:
    return marker in (body or "")


def pr_status(*, state: str, draft: bool, merged: bool) -> str:
    if merged:
        return "merged"
    if (state or "").lower() == "closed":
        return "closed"
    if draft:
        return "draft"
    return "open"


def merge_flag(mergeable_state: str, default_branch: str) -> str:
    state = (mergeable_state or "").strip().lower()
    if state in BEHIND_STATES:
        branch = default_branch or "master"
        return f"out of date / conflicts with {branch}"
    return ""


def mergeable_pending(data: dict[str, Any]) -> bool:
    state = str(data.get("mergeable_state") or "").strip().lower()
    return data.get("mergeable") is None or state in PENDING_MERGEABLE


def purpose_excerpt(body: str, *, max_lines: int = PURPOSE_LINES, max_chars: int = PURPOSE_CHARS) -> str:
    cleaned = HTML_COMMENT_RE.sub("", body or "")
    lines = [ln.rstrip() for ln in cleaned.replace("\r\n", "\n").split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    chosen: list[str] = []
    nonempty = 0
    for line in lines:
        if line.strip():
            nonempty += 1
            chosen.append(line)
        elif chosen:
            chosen.append(line)
        if nonempty >= max_lines:
            break
    text = "\n".join(chosen).strip()
    if len(text) > max_chars:
        text = text[: max_chars - 3] + "..."
    return text or "_(no description)_"


def _norm_login(value: str | None) -> str:
    # GitHub logins are case-insensitive. The "[bot]" suffix is kept: a bare
    # alias like "chatgpt-codex-connector" is an ordinary user, not the App.
    return (value or "").strip().casefold()


def review_on_head(reviews: list[dict[str, Any]], head_sha: str, reviewer_login: str) -> bool:
    want = (head_sha or "").strip().lower()
    login = _norm_login(reviewer_login)
    if not want or not login:
        return False
    want_bot = login.endswith("[bot]")
    for review in reviews:
        user = review.get("user") or {}
        if _norm_login(user.get("login")) != login:
            continue
        if want_bot and "type" in user and user.get("type") != "Bot":
            continue
        commit = (review.get("commit_id") or "").strip().lower()
        state = (review.get("state") or "").upper()
        if commit == want and state in {"APPROVED", "CHANGES_REQUESTED", "COMMENTED"}:
            return True
    return False


@dataclass(frozen=True)
class PullSnapshot:
    number: int
    title: str
    body: str
    url: str
    author: str
    state: str
    draft: bool
    merged: bool
    mergeable_state: str
    head_sha: str
    files: tuple[str, ...]
    reviews: tuple[dict[str, Any], ...]
    head_repo: str = ""


@dataclass(frozen=True)
class Config:
    repo: str
    github_token: str
    linear_api_key: str
    linear_team_key: str = "CSL"
    default_branch: str = "master"
    pr_number: int | None = None
    reviewer_login: str = REVIEWER_DEFAULT
    top_files: int = TOP_FILES_DEFAULT
    dry_run: bool = False

    @property
    def owner(self) -> str:
        return self.repo.split("/", 1)[0]

    @property
    def name(self) -> str:
        return self.repo.split("/", 1)[-1]

    @classmethod
    def from_env(cls, *, dry_run: bool = False) -> "Config":
        repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
        if not repo or "/" not in repo:
            raise SystemExit("GITHUB_REPOSITORY is required (owner/name)")
        raw_pr = os.environ.get("PR_NUMBER", "").strip()
        return cls(
            repo=repo,
            github_token=os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "",
            linear_api_key=os.environ.get("LINEAR_API_KEY", "").strip(),
            linear_team_key=os.environ.get("LINEAR_TEAM_KEY", "CSL").strip() or "CSL",
            default_branch=os.environ.get("DEFAULT_BRANCH", "master").strip() or "master",
            pr_number=int(raw_pr) if raw_pr else None,
            reviewer_login=os.environ.get("REVIEWER_LOGIN", REVIEWER_DEFAULT).strip() or REVIEWER_DEFAULT,
            top_files=env_int("TOP_FILES", TOP_FILES_DEFAULT),
            dry_run=dry_run,
        )


def comment_body(pull: PullSnapshot, cfg: Config) -> str:
    marker = sync_marker(cfg.repo, pull.number)
    status = pr_status(state=pull.state, draft=pull.draft, merged=pull.merged)
    on_head = "yes" if review_on_head(list(pull.reviews), pull.head_sha, cfg.reviewer_login) else "no"
    flag = merge_flag(pull.mergeable_state, cfg.default_branch)
    files = pull.files[: cfg.top_files]
    file_lines = "\n".join(f"- `{path}`" for path in files) if files else "- _(none)_"
    flag_line = f"- **Flag:** {flag}\n" if flag else ""
    purpose = purpose_excerpt(pull.body)
    mergeable = pull.mergeable_state or "unknown"
    return (
        f"{marker}\n"
        f"{LINEAR_FIRST}\n\n"
        f"## GitHub PR {repo_short_name(cfg.repo)}#{pull.number}\n\n"
        f"- **PR:** {shown_text(pull.url)}\n"
        f"- **Author:** {pull.author or '(unknown)'}\n"
        f"- **Status:** {status}\n"
        f"- **Mergeable:** `{mergeable}`\n"
        f"{flag_line}"
        f"- **Head SHA:** `{pull.head_sha}`\n"
        f"- **Codex review on head:** {on_head}\n\n"
        f"### Purpose\n\n{purpose}\n\n"
        f"### Top changed files\n\n{file_lines}\n"
    )


class GitHubClient:
    def __init__(
        self,
        cfg: Config,
        opener: Callable[..., Any] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.cfg = cfg
        self._opener = opener or urllib.request.urlopen
        self._clock = clock or time.monotonic
        self._mergeable_deadline_s = MERGEABLE_DEADLINE_S

    def _request(self, url: str, *, method: str = "GET", timeout: float = 60) -> Any:
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.netloc != "api.github.com":
            raise RuntimeError(shown_text(f"{REFUSED_URL_WORDS} {url}"))
        if FORBIDDEN_GITHUB_PATH.search(parsed.path):
            raise RuntimeError("refusing GitHub merge/resolve endpoint")
        if method != "GET":
            raise RuntimeError(f"refusing GitHub method {method}")
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.cfg.github_token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "linear-pr-sync",
        }
        req = urllib.request.Request(url, headers=headers, method=method)
        try:
            with self._opener(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            # Shown before the cut: a cut inside a sign-in could drop its '@'.
            detail = shown_text(exc.read().decode("utf-8", errors="replace"))[:300]
            raise RuntimeError(f"GitHub HTTP {exc.code} on {parsed.path}: {detail}") from exc
        return json.loads(body) if body else {}

    def list_open_pr_numbers(self) -> list[int]:
        if self.cfg.pr_number:
            return [self.cfg.pr_number]
        numbers: list[int] = []
        page = 1
        while True:
            url = (
                f"{GITHUB_API}/repos/{self.cfg.owner}/{self.cfg.name}/pulls"
                f"?state=open&per_page=100&page={page}"
            )
            batch = self._request(url)
            if not isinstance(batch, list) or not batch:
                break
            numbers.extend(int(item["number"]) for item in batch if item.get("number"))
            if len(batch) < 100:
                break
            page += 1
        return numbers

    def _list_reviews(self, number: int, head_sha: str) -> tuple[dict[str, Any], ...]:
        reviews: list[dict[str, Any]] = []
        page = 1
        while page <= REVIEW_PAGES:
            url = (
                f"{GITHUB_API}/repos/{self.cfg.owner}/{self.cfg.name}/pulls/{number}/reviews"
                f"?per_page=100&page={page}"
            )
            batch = self._request(url)
            if not isinstance(batch, list) or not batch:
                break
            reviews.extend(item for item in batch if isinstance(item, dict))
            if review_on_head(reviews, head_sha, self.cfg.reviewer_login):
                break
            if len(batch) < 100:
                break
            page += 1
        return tuple(reviews)

    def load_pull(self, number: int, *, wait: bool = True) -> PullSnapshot | None:
        url = self._pr_url(number)
        try:
            data = self._request(url)
        except RuntimeError as exc:
            if "HTTP 404" in str(exc):
                return None
            raise
        if not data or not data.get("number"):
            return None
        tries = 0
        while wait and mergeable_pending(data) and tries < MERGEABLE_RETRIES:
            time.sleep(MERGEABLE_WAIT_S)
            data = self._request(url)
            tries += 1
        files_url = (
            f"{GITHUB_API}/repos/{self.cfg.owner}/{self.cfg.name}/pulls/{number}/files"
            f"?per_page={self.cfg.top_files}"
        )
        files_raw = self._request(files_url)
        files = tuple(
            str(item.get("filename") or "")
            for item in (files_raw or [])
            if item.get("filename")
        )
        head = data.get("head") or {}
        head_sha = str(head.get("sha") or "")
        reviews = self._list_reviews(number, head_sha)
        user = data.get("user") or {}
        head_repo = str(((head.get("repo") or {}).get("full_name")) or "")
        return PullSnapshot(
            number=int(data["number"]),
            title=str(data.get("title") or ""),
            body=str(data.get("body") or ""),
            url=str(data.get("html_url") or ""),
            author=str(user.get("login") or ""),
            state=str(data.get("state") or ""),
            draft=bool(data.get("draft")),
            merged=bool(data.get("merged")),
            mergeable_state=str(data.get("mergeable_state") or ""),
            head_sha=head_sha,
            files=files,
            reviews=reviews,
            head_repo=head_repo,
        )

    def _pr_url(self, number: int) -> str:
        return f"{GITHUB_API}/repos/{self.cfg.owner}/{self.cfg.name}/pulls/{number}"

    def settle_mergeable(self, pulls: list[PullSnapshot]) -> list[PullSnapshot]:
        """Give each pending PR its own mergeable retries, round-robin.

        First snapshots come from load_pull(wait=False). Each PR may retry up to
        MERGEABLE_RETRIES times. A wall-clock deadline (sleep plus request time)
        stops refresh work in time for Linear writes; it does not let early PRs
        spend later PRs' retry allowance.
        """
        out = list(pulls)
        pending = [
            i
            for i, pull in enumerate(out)
            if (pull.mergeable_state or "").strip().lower() in PENDING_MERGEABLE
        ]
        attempts = [0] * len(out)
        deadline = self._clock() + self._mergeable_deadline_s
        while pending:
            remaining = deadline - self._clock()
            if remaining <= 0:
                break
            index = pending.pop(0)
            time.sleep(min(MERGEABLE_WAIT_S, remaining))
            remaining = deadline - self._clock()
            if remaining <= 0:
                break
            timeout = min(MERGEABLE_REFRESH_TIMEOUT_S, remaining)
            try:
                data = self._request(self._pr_url(out[index].number), timeout=timeout)
            except Exception as exc:  # noqa: BLE001 — keep refreshing later PRs
                notice(f"PR #{out[index].number} mergeable refresh skipped: {exc}")
                continue
            if not isinstance(data, dict) or not data.get("number"):
                continue
            out[index] = replace(
                out[index],
                mergeable_state=str(data.get("mergeable_state") or ""),
            )
            attempts[index] += 1
            if mergeable_pending(data) and attempts[index] < MERGEABLE_RETRIES:
                pending.append(index)
        return out


class LinearClient:
    def __init__(self, cfg: Config, opener: Callable[..., Any] | None = None) -> None:
        self.cfg = cfg
        self._opener = opener or urllib.request.urlopen

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self.cfg.linear_api_key:
            raise RuntimeError("LINEAR_API_KEY missing")
        payload = json.dumps({"query": query, "variables": variables or {}}).encode("utf-8")
        req = urllib.request.Request(
            LINEAR_API,
            data=payload,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": self.cfg.linear_api_key,
                "User-Agent": "linear-pr-sync",
            },
        )
        try:
            with self._opener(req, timeout=60) as resp:
                body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            # Shown before the cut: a cut inside a sign-in could drop its '@'.
            detail = shown_text(exc.read().decode("utf-8", errors="replace"))[:300]
            raise RuntimeError(f"Linear HTTP {exc.code}: {detail}") from exc
        data = json.loads(body) if body else {}
        if data.get("errors"):
            raise RuntimeError(f"Linear GraphQL errors: {shown_text(repr(data['errors']))}")
        return data.get("data") or {}

    def resolve_issue(self, key: str) -> str:
        number = csl_number(key)
        data = self.graphql(
            """
            query($team: String!, $number: Float!) {
              issues(filter: { team: { key: { eq: $team } }, number: { eq: $number } }, first: 1) {
                nodes { id identifier }
              }
            }
            """,
            {"team": self.cfg.linear_team_key, "number": number},
        )
        nodes = ((data.get("issues") or {}).get("nodes")) or []
        if not nodes:
            raise RuntimeError(f"Linear issue {key} not found")
        return str(nodes[0]["id"])

    def list_comments(self, issue_id: str) -> list[dict[str, str]]:
        comments: list[dict[str, str]] = []
        cursor = None
        while True:
            data = self.graphql(
                """
                query($id: String!, $cursor: String) {
                  issue(id: $id) {
                    comments(first: 50, after: $cursor) {
                      pageInfo { hasNextPage endCursor }
                      nodes { id body }
                    }
                  }
                }
                """,
                {"id": issue_id, "cursor": cursor},
            )
            conn = ((data.get("issue") or {}).get("comments")) or {}
            for node in conn.get("nodes") or []:
                comments.append({"id": str(node.get("id") or ""), "body": str(node.get("body") or "")})
            page = conn.get("pageInfo") or {}
            if not page.get("hasNextPage"):
                break
            cursor = page.get("endCursor")
        return comments

    def find_comment_id(self, issue_id: str, marker: str) -> str:
        for comment in self.list_comments(issue_id):
            if comment["id"] and marker_in(comment["body"], marker):
                return comment["id"]
        return ""

    def create_comment(self, issue_id: str, body: str) -> None:
        if self.cfg.dry_run:
            log("dry-run: would create Linear comment")
            return
        data = self.graphql(
            """
            mutation($input: CommentCreateInput!) {
              commentCreate(input: $input) {
                success
                comment { id }
              }
            }
            """,
            {"input": {"issueId": issue_id, "body": body}},
        )
        if not ((data.get("commentCreate") or {}).get("success")):
            raise RuntimeError("Linear commentCreate failed")

    def update_comment(self, comment_id: str, body: str) -> None:
        if self.cfg.dry_run:
            log("dry-run: would update Linear comment")
            return
        data = self.graphql(
            """
            mutation($id: String!, $input: CommentUpdateInput!) {
              commentUpdate(id: $id, input: $input) {
                success
                comment { id }
              }
            }
            """,
            {"id": comment_id, "input": {"body": body}},
        )
        if not ((data.get("commentUpdate") or {}).get("success")):
            raise RuntimeError("Linear commentUpdate failed")


def upsert_comment(linear: LinearClient, issue_id: str, marker: str, body: str) -> str:
    existing = linear.find_comment_id(issue_id, marker)
    if existing:
        linear.update_comment(existing, body)
        return "updated"
    linear.create_comment(issue_id, body)
    return "created"


def sync_pull(pull: PullSnapshot, cfg: Config, linear: LinearClient) -> str:
    if pull.head_repo.casefold() != cfg.repo.casefold():
        log(f"skip PR #{pull.number}: fork head")
        return "skipped-fork"
    key = extract_csl_key(pull.title)
    if not key:
        log(f"skip PR #{pull.number}: no CSL key in title")
        return "skipped-no-key"
    marker = sync_marker(cfg.repo, pull.number)
    issue_id = linear.resolve_issue(key)
    action = upsert_comment(linear, issue_id, marker, comment_body(pull, cfg))
    log(f"{action} Linear comment on {key} for PR #{pull.number}")
    return action


def scan(cfg: Config, github: GitHubClient, linear: LinearClient | None) -> int:
    if not cfg.linear_api_key or linear is None:
        notice("LINEAR_API_KEY is missing; skipping Linear PR sync (no failure)")
        return 0
    if not cfg.github_token:
        raise SystemExit("GH_TOKEN / GITHUB_TOKEN is required to read pull requests")
    synced = 0
    loaded: list[PullSnapshot] = []
    for number in github.list_open_pr_numbers() if not cfg.pr_number else [cfg.pr_number]:
        try:
            pull = github.load_pull(number, wait=False)
            if pull is None:
                notice(f"PR #{number} not found")
                continue
            loaded.append(pull)
        except Exception as exc:  # noqa: BLE001 — keep refreshing later PRs
            notice(f"PR #{number} load skipped: {exc}")
            continue
    settle = getattr(github, "settle_mergeable", None)
    if callable(settle) and loaded:
        loaded = settle(loaded)
    for pull in loaded:
        try:
            result = sync_pull(pull, cfg, linear)
        except Exception as exc:  # noqa: BLE001 — keep refreshing later PRs
            notice(f"PR #{pull.number} sync skipped: {exc}")
            continue
        if result in {"created", "updated"}:
            synced += 1
    log(f"linear-pr-sync: synced={synced}")
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Linear PR sync")
    parser.add_argument("--dry-run", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        cfg = Config.from_env(dry_run=args.dry_run)
        github = GitHubClient(cfg)
        linear = LinearClient(cfg) if cfg.linear_api_key else None
        return scan(cfg, github, linear)
    except Exception as exc:  # noqa: BLE001 - no raw traceback leaves the run
        return stopped(exc)


if __name__ == "__main__":
    raise SystemExit(main())
