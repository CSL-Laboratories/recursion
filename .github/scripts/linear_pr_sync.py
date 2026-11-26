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
# Every foreign text that leaves the run (in a printed line, an exception's
# text, a body posted to GitHub or Linear) passes shown_foreign: shown_text's
# reading of its URLs, then the last gate. A text a script builds from its own
# words and numbers with foreign values in it is made by said.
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
# THE LAST GATE. A text these scripts did not build themselves (an
# exception's words, a service's answer, a URL or a name that came from
# outside) is read by shown_text and then passes last_gate: it is cut into
# words at the space, the tab, the line feed and the carriage return only, and
# a word is shown only if it has one of three shapes; any other word becomes
# WORD_HIDDEN, which says how many characters were hidden and nothing of them.
# The gate decides by the shape of what is shown, never by recognising what
# to hide. The three shapes:
#  (i) a plain word: ASCII letters and digits, with '-', '_' and '.' inside,
#      and only the punctuation of prose at its two ends (_PROSE), at most
#      SHOWN_WORD_LIMIT characters in all;
#  (ii) a URL of a form these scripts build or write (SHOWN_URL_FORMS), with
#      no sign-in, each path part at most SHOWN_WORD_LIMIT characters;
#  (iii) a mark of these scripts: VALUE_HIDDEN, or WORD_HIDDEN itself.
# SHOWN_WORD_LIMIT (int; default 30): the longest word the gate shows. A guess,
# named as one: words of prose and the names these scripts print are shorter,
# and a long run of letters and digits is what a token looks like (the tokens
# GitHub and Linear issue run to 40 characters and more), so a longer word is
# hidden. A secret of this length or less that stands alone as a plain word is
# still shown: no shape can tell it from a word.
SHOWN_WORD_LIMIT = 30
# ANSWER_SHOWN_LIMIT (int; default 300): the most characters of a service's
# error answer that are read after its hiding and shown with the HTTP status
# (the figure these scripts have always used); a word the cut splits is left
# out whole.
ANSWER_SHOWN_LIMIT = 300
WORD_HIDDEN = "<{count}-characters-hidden>"
_WORD_HIDDEN_RE = re.compile(r"<[0-9]+-characters-hidden>")
_PROSE = "[.,;:!?()\\[\\]'\"]"
_PLAIN_WORD_RE = re.compile(_PROSE + "*[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?" + _PROSE + "*")
_SHOWN_MEMBER = "(?:state=open|per_page=[0-9]+|page=[0-9]+)"
# Each form with the place that builds or writes it (both scripts unless named):
SHOWN_URL_FORMS = (
    # GITHUB_API and the pages built from it: the open pull requests
    # (?state=open&per_page=100&page=N), their reviews (?per_page=100&page=N)
    # and a pull request in linear_pr_sync.py; graphql, user, an issue's
    # comments and labels in stuck_thread_watch.py.
    re.compile(
        "https://api\\.github\\.com(?:/[A-Za-z0-9._-]+)*/?"
        "(?:\\?" + _SHOWN_MEMBER + "(?:&" + _SHOWN_MEMBER + ")*)?"
    ),
    # LINEAR_API, the one Linear page both scripts call.
    re.compile("https://api\\.linear\\.app/graphql"),
    # A pull request's page, and a review comment's link with its discussion
    # anchor, that the scripts write into their comments (comment_body;
    # mediation_body and linear_description); GitHub's answer gives them.
    re.compile("https://github\\.com(?:/[A-Za-z0-9._-]+)*/?(?:#discussion_r[0-9]+)?"),
    # A Linear issue's page that stuck_thread_watch.py writes into its
    # comment and its log (mediation_body, upsert_linear_rollup); Linear's
    # answer gives it.
    re.compile("https://linear\\.app(?:/[A-Za-z0-9._-]+)*/?"),
)
_URL_PART_RE = re.compile(r"[/?&=#]")
_WORD_END_RE = re.compile(r"([ \t\n\r]+)")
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
    hidden, note = _read(text, limit)
    return hidden + note


def _read(value: object, limit: int | None) -> tuple[str, str]:
    """(the text cut to its limit and read by shown_text's rule, the cut's words)."""
    text = str(value)
    bound = SHOWN_TEXT_LIMIT if limit is None else limit
    if bound is not None and bound < 0:
        raise ValueError(f"the limit of shown_text is a length and cannot be negative: {bound}")
    note = ""
    if bound is not None and len(text) > bound:
        note = SHOWN_TEXT_CUT.format(limit=bound, length=len(text))
        text = text[:bound]
    return _ShownReading(text, cut=bool(note)).shown(), note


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


def last_gate(text: str) -> str:
    """Show each word of an already hidden text only if it has a shown shape.

    Words end at the space, the tab, the line feed and the carriage return
    only; these stay as they are. Every other word becomes WORD_HIDDEN.
    """
    parts = _WORD_END_RE.split(text)
    for index in range(0, len(parts), 2):
        word = parts[index]
        if word and not _shown_shape(word):
            parts[index] = WORD_HIDDEN.format(count=len(word))
    return "".join(parts)


def _shown_shape(word: str) -> bool:
    if word == VALUE_HIDDEN or _WORD_HIDDEN_RE.fullmatch(word):
        return True
    if len(word) <= SHOWN_WORD_LIMIT and _PLAIN_WORD_RE.fullmatch(word):
        return True
    if any(form.fullmatch(word) for form in SHOWN_URL_FORMS):
        parts = _URL_PART_RE.split(word.partition("://")[2])
        return all(len(part) <= SHOWN_WORD_LIMIT for part in parts)
    return False


def shown_foreign(value: object, limit: int | None = None, shown: int | None = None) -> str:
    """A text these scripts did not build themselves, as it may leave the run.

    The text is cut to limit (by default SHOWN_TEXT_LIMIT) before anything
    else, read by shown_text's rule, cut to shown characters if shown is given
    (a word the cut splits is left out whole), and then passes last_gate;
    SHOWN_TEXT_CUT follows when the first cut was made.
    """
    hidden, note = _read(value, limit)
    if shown is not None and len(hidden) > shown:
        if _WORD_END_RE.match(hidden, shown):
            hidden = hidden[:shown]
        else:
            hidden = hidden[: max(hidden.rfind(end, 0, shown) for end in " \t\n\r") + 1]
    return last_gate(hidden) + note


class Said(str):
    """A text a script built itself, in which every foreign value has passed
    shown_foreign; made by said, and shown as it is."""


def said(template: str, *values: object) -> Said:
    """Fill the script's own template ('{}' for each value) with values.

    A whole number is shown in digits; a Said, or an exception made from one,
    is the script's own and shown as it is; every other value is a foreign
    text and passes shown_foreign.
    """
    parts: list[str] = []
    for value in values:
        if isinstance(value, int) and not isinstance(value, bool):
            parts.append(str(value))
        elif isinstance(value, Said):
            parts.append(value)
        elif isinstance(value, BaseException) and len(value.args) == 1 and isinstance(value.args[0], Said):
            parts.append(value.args[0])
        else:
            parts.append(shown_foreign(value))
    return Said(template.format(*parts))


def shown_message(message: object) -> str:
    """A message as notice and log print it: a Said as it is; any other text
    is taken as foreign and passes shown_foreign whole."""
    return message if isinstance(message, Said) else shown_foreign(message)


def stopped(exc: BaseException) -> int:
    """Print an error nobody caught in its shown form and return the exit code 1."""
    print(
        f"::error::The run stopped on an error it did not expect: "
        f"{type(exc).__name__}: {said('{}', exc)}. The full error and its "
        "traceback are withheld because they may carry a sign-in; check the "
        "step's settings and the services' answers, then run it again.",
        flush=True,
    )
    return 1
# ---- shown form (end) ----


def notice(message: str) -> None:
    print(f"::notice::{shown_message(message)}", flush=True)


def log(message: str) -> None:
    print(shown_message(message), flush=True)


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw else default


def extract_csl_key(title: str) -> str:
    match = CSL_KEY_RE.search(title or "")
    return match.group(0) if match else ""


def csl_number(key: str) -> int:
    match = CSL_KEY_RE.search(key or "")
    if not match:
        raise ValueError(said("not a CSL key: {}", repr(key)))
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
        f"- **PR:** {shown_foreign(pull.url)}\n"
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
        try:
            parsed = urlparse(url)
        except ValueError:  # its own words would carry the URL unread
            parsed = None
        if parsed is None or parsed.scheme != "https" or parsed.netloc != "api.github.com":
            raise RuntimeError(Said(shown_foreign(f"{REFUSED_URL_WORDS} {url}"))) from None
        if FORBIDDEN_GITHUB_PATH.search(parsed.path):
            raise RuntimeError(said("refusing GitHub merge/resolve endpoint"))
        if method != "GET":
            raise RuntimeError(said("refusing GitHub method {}", method))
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
            # Cut after the reading (a cut inside a sign-in could drop its '@')
            # and before the last gate, so that only whole words are shown.
            detail = Said(shown_foreign(exc.read().decode("utf-8", errors="replace"), shown=ANSWER_SHOWN_LIMIT))
            raise RuntimeError(said("GitHub HTTP {} on {}: {}", exc.code, parsed.path, detail)) from exc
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
                notice(said("PR #{} mergeable refresh skipped: {}", out[index].number, exc))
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
            raise RuntimeError(said("LINEAR_API_KEY missing"))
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
            # Cut after the reading (a cut inside a sign-in could drop its '@')
            # and before the last gate, so that only whole words are shown.
            detail = Said(shown_foreign(exc.read().decode("utf-8", errors="replace"), shown=ANSWER_SHOWN_LIMIT))
            raise RuntimeError(said("Linear HTTP {}: {}", exc.code, detail)) from exc
        data = json.loads(body) if body else {}
        if data.get("errors"):
            raise RuntimeError(said("Linear GraphQL errors: {}", repr(data['errors'])))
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
            raise RuntimeError(said("Linear issue {} not found", key))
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
            raise RuntimeError(said("Linear commentCreate failed"))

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
            raise RuntimeError(said("Linear commentUpdate failed"))


def upsert_comment(linear: LinearClient, issue_id: str, marker: str, body: str) -> str:
    existing = linear.find_comment_id(issue_id, marker)
    if existing:
        linear.update_comment(existing, body)
        return "updated"
    linear.create_comment(issue_id, body)
    return "created"


def sync_pull(pull: PullSnapshot, cfg: Config, linear: LinearClient) -> str:
    if pull.head_repo.casefold() != cfg.repo.casefold():
        log(said("skip PR #{}: fork head", pull.number))
        return "skipped-fork"
    key = extract_csl_key(pull.title)
    if not key:
        log(said("skip PR #{}: no CSL key in title", pull.number))
        return "skipped-no-key"
    marker = sync_marker(cfg.repo, pull.number)
    issue_id = linear.resolve_issue(key)
    action = upsert_comment(linear, issue_id, marker, comment_body(pull, cfg))
    log(said("{} Linear comment on {} for PR #{}", action, key, pull.number))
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
                notice(said("PR #{} not found", number))
                continue
            loaded.append(pull)
        except Exception as exc:  # noqa: BLE001 — keep refreshing later PRs
            notice(said("PR #{} load skipped: {}", number, exc))
            continue
    settle = getattr(github, "settle_mergeable", None)
    if callable(settle) and loaded:
        loaded = settle(loaded)
    for pull in loaded:
        try:
            result = sync_pull(pull, cfg, linear)
        except Exception as exc:  # noqa: BLE001 — keep refreshing later PRs
            notice(said("PR #{} sync skipped: {}", pull.number, exc))
            continue
        if result in {"created", "updated"}:
            synced += 1
    log(said("linear-pr-sync: synced={}", synced))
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
