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
# SHOWN_TEXT_LIMIT (int, or None for no cut; default 100_000): the most
# characters of one text that shown_text reads. A longer text is cut to this
# length BEFORE it is read for URLs, and SHOWN_TEXT_CUT is put after what is
# shown, so that a long or hostile answer body cannot hold up the run. Reading
# takes time in step with the length of the text. These scripts run in a
# hosted job with no settings file of a person, so the value stands here; a
# caller may pass its own limit to shown_text.
SHOWN_TEXT_LIMIT: int | None = 100_000
SHOWN_TEXT_CUT = (
    " <cut: only the first {limit} of {length} characters were read and shown; "
    "the rest is withheld so that a long text cannot hold up the run; "
    "SHOWN_TEXT_LIMIT at the top of this script sets the length>"
)
_SCHEME_LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
_SCHEME_CHARS = _SCHEME_LETTERS | frozenset("0123456789+.-")
_SPACE_RE = re.compile(r"\s")


def shown_text(text: str, limit: int | None = None) -> str:
    """Return the text as it may leave the run.

    Where a URL ends is never a reason to show anything: whatever this
    reading is unsure of is hidden. A URL starts after a scheme and '://' (or
    after REFUSED_URL_WORDS). Its authority runs to the first '/' (other than
    the slashes of a '://'), '?', '#' or line break, and everything up to its
    LAST '@' becomes SIGN_IN_HIDDEN, however many URLs it spans. The URL then
    runs to the next white space or the end of the text. Its path is shown up
    to its first '?' or '#', or up to a new URL that starts in it, which is
    read the same way. From that '?' or '#' to the white space nothing is
    shown but what matches, whole and exactly, a form these scripts build: a
    query member whose key is in SHOWN_QUERY_VALUES with a value of that key's
    shape ('&' and ';' part members), or a fragment that matches
    SHOWN_FRAGMENT_RE. Any other value of such a key becomes VALUE_HIDDEN,
    every other member becomes VALUE_HIDDEN whole, key and all (a token can
    stand where a key stands), and so does any other fragment; no character
    inside that span ends the hiding. A text longer than limit (by default
    SHOWN_TEXT_LIMIT) is cut to it first, the part the cut may have split is
    hidden, and SHOWN_TEXT_CUT says so. A text with no URL that is not cut
    comes back unchanged. Every search moves forward only, so the time grows
    with the length of the text.
    """
    text = str(text)
    bound = SHOWN_TEXT_LIMIT if limit is None else limit
    if bound is not None and bound < 0:
        raise ValueError(f"the limit of shown_text is a length and cannot be negative: {bound}")
    note = ""
    if bound is not None and len(text) > bound:
        note = SHOWN_TEXT_CUT.format(limit=bound, length=len(text))
        text = text[:bound]
    return _ShownReading(text, cut=bool(note)).shown() + note


class _ShownReading:
    """One reading of a text by shown_text's rule.

    Every place it looks for (the next '://', the refusal's words, '?', '#',
    line break, '/' that ends an authority, '@' or white space) is kept with
    the place it was looked for from, and is looked for again only once the
    reading has passed it; so no part of the text is searched more than a few
    times.
    """

    def __init__(self, text: str, cut: bool) -> None:
        self.text = text
        self.cut = cut
        self.places: dict[str, tuple[int, int]] = {}
        self.slash = (-1, -1)
        self.sign = (-1, -1, -1)

    def next(self, needle: str, at: int) -> int:
        """The first place at or after at where needle stands, else the length.

        The needle ' ' stands for any white space.
        """
        begin, place = self.places.get(needle, (-1, -1))
        if not 0 <= begin <= at <= place:
            if needle == " ":
                match = _SPACE_RE.search(self.text, at)
                place = match.start() if match else len(self.text)
            else:
                place = self.text.find(needle, at)
                place = len(self.text) if place < 0 else place
            self.places[needle] = (at, place)
        return place

    def url_start(self, at: int) -> tuple[int, int] | None:
        """(where the next URL at or after at begins, where its authority begins).

        A '://' is walked back from only until the reading passes it, which it
        does after at most two calls, so this needs nothing kept of its own.
        """
        text = self.text
        refusal = self.next(REFUSED_URL_WORDS + " ", at)
        found = None
        search = at
        while True:
            colon = self.next("://", search)
            if colon >= refusal:
                break
            begin = colon
            while begin > at and text[begin - 1] in _SCHEME_CHARS:
                begin -= 1
            while begin < colon and text[begin] not in _SCHEME_LETTERS:
                begin += 1
            if begin < colon:
                found = (begin, colon + 3)
                break
            search = colon + 1
        if found is None and refusal < len(text):
            found = (refusal, SHOWN_URL_START_RE.match(text, refusal).end())
        return found

    def slash_end(self, start: int) -> int:
        """The first '/' at or after start that is not one of the slashes of a '://'."""
        text = self.text
        if text.startswith("/", start):
            return start
        begin, place = self.slash
        if 0 <= begin <= start <= place:
            return place
        place = start
        while True:
            place = text.find("/", place)
            if place < 0:
                place = len(text)
            elif place > start and text[place - 1] == ":" and text.startswith("/", place + 1):
                place += 2
                continue
            break
        self.slash = (start, place)
        return place

    def last_sign(self, start: int, end: int) -> int:
        """The last '@' in text[start:end], else -1."""
        begin, stop, place = self.sign
        if not (0 <= begin <= start and stop == end):
            place = self.text.rfind("@", start, end)
            self.sign = (start, end, place)
        return place if place >= start else -1

    def shown(self) -> str:
        text = self.text
        out: list[str] = []
        pos = 0
        while True:
            found = self.url_start(pos)
            if found is None:
                break
            out.append(text[pos:found[1]])
            pos = self.url(found[1], out)
        out.append(text[pos:])
        return "".join(out)

    def url(self, start: int, out: list[str]) -> int:
        """Show the URL whose authority begins at start; return where reading goes on."""
        text = self.text
        end = min(
            self.slash_end(start),
            self.next("?", start),
            self.next("#", start),
            self.next("\r", start),
            self.next("\n", start),
        )
        if self.cut and end == len(text):
            # The cut may have taken the authority's last '@' with it.
            if start < end:
                out.append(SIGN_IN_HIDDEN)
            return end
        host = start
        at = self.last_sign(start, end)
        if at >= 0:
            out.append(SIGN_IN_HIDDEN + "@")
            host = at + 1
        space = self.next(" ", host)
        if space < end:
            out.append(text[host:space])
            return space
        out.append(text[host:end])
        space = self.next(" ", end)
        stop = min(self.next("?", end), self.next("#", end), space)
        found = self.url_start(end)
        if found is not None and found[0] < stop:
            out.append(text[end:found[0]])
            return found[0]
        out.append(text[end:stop])
        if stop < space:
            out.append(_shown_rest(text[stop:space]))
        return space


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
