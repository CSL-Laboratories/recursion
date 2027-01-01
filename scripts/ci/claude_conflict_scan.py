#!/usr/bin/env python3
"""Find same-repo open PRs with merge conflicts for the Claude conflict resolver.

Fail closed. Selects a PR only when GitHub reports it CONFLICTING (mergeable
false / mergeable_state dirty), its head is in this repository, its refs are
safe, its head is not a protected branch, it is not labelled needs-decision or
paused (claude:pause/hold, any case; unreadable labels count as paused), and
its author has write/maintain/admin permission. Repo variable
CLAUDE_FIXER_PAUSE=true selects nothing. Writes a JSON matrix to
GITHUB_OUTPUT. Import select() from tests.
"""
from __future__ import annotations

import json
import math
import os
import re
import subprocess
import time
from typing import Any, Callable

WRITE_PERMISSIONS = frozenset({"admin", "maintain", "write"})
SAFE_REF_RE = re.compile(r"^(?!.*\.\.)(?![/-])(?!.*//)[A-Za-z0-9._/-]{1,200}$")
SAFE_SHA_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")
SAFE_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
SAFE_PR_RE = re.compile(r"^[1-9][0-9]{0,9}$")  # ASCII only; str.isdigit() also takes superscripts
SAFE_PERMISSION_RE = re.compile(r"^[a-z]{1,20}$")
PROTECTED_REFS = frozenset({"master", "main", "HEAD"})
PROTECTED_PREFIXES = ("release/", "releases/", "hotfix/")
SKIP_LABEL = "needs-decision"
# Human pause shared with claude.yml (CSL-365): never select a paused PR.
PAUSE_LABELS = frozenset({"claude:pause", "hold"})
MAX_PRS = 3
MAX_PAGES = 100
MERGEABLE_ATTEMPTS = 4
MERGEABLE_BUDGET_SECONDS = 120.0
MAX_RETRY_REQUESTS = 100
MAX_DETAIL_PRS = 200  # per scan; the window rotates every scan so no PR starves
ROTATION_SECONDS = 7200
MAX_RUN_PAGES = 5
GH_TIMEOUT_SECONDS = 60
FIXER_EVENTS = frozenset(
    {
        "issue_comment",
        "pull_request_review",
        "pull_request_review_comment",
        "workflow_dispatch",
        "repository_dispatch",
    }
)
WORKFLOW_FILE = "claude.yml"
# A failed or malformed read: the scan then selects nothing.
READ_ERRORS = (OSError, ValueError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError)

PermissionLookup = Callable[[str], str]


def _pairs(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate JSON key")
    return value


def _number(text):
    value = float(text)  # NaN, Infinity and an overflowing 1e999 all arrive here
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


def strict_json(text):
    """json.loads where a repeated key, a non-finite number or runaway nesting is a ValueError."""
    try:
        return json.loads(text, object_pairs_hook=_pairs, parse_float=_number, parse_constant=_number)
    except RecursionError as error:
        raise ValueError("JSON nesting is too deep") from error


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def is_conflicted(pr: dict[str, Any]) -> bool:
    return pr.get("mergeable") is False and str(pr.get("mergeable_state") or "") == "dirty"


def open_bases(prs: list[dict[str, Any]]) -> set[str]:
    """Base branches targeted by any open PR (stacked review branches)."""
    return {
        str(_dict(pr.get("base")).get("ref") or "")
        for pr in prs
        if isinstance(pr, dict) and str(pr.get("state") or "open") == "open"
    }


def is_protected_head(head_ref: str, review_bases: set[str]) -> bool:
    """Default/release branches and any branch another open PR targets are off limits."""
    return (
        head_ref in PROTECTED_REFS
        or head_ref.startswith(PROTECTED_PREFIXES)
        or head_ref in review_bases
    )


def _ref(value: Any) -> str:
    text = str(value or "")
    return text if SAFE_REF_RE.fullmatch(text) else ""


def select(
    prs: list[dict[str, Any]],
    repository: str,
    permission_lookup: PermissionLookup | None,
    max_prs: int = MAX_PRS,
    review_bases: set[str] | None = None,
) -> tuple[list[dict[str, str]], list[str]]:
    """Return (matrix entries, audit lines)."""
    if type(max_prs) is not int or max_prs < 0:
        raise ValueError("max_prs must be a non-negative integer")  # NaN would lift the cap
    chosen: list[dict[str, str]] = []
    audit: list[str] = []
    cache: dict[str, str] = {}
    if review_bases is None:
        review_bases = open_bases(prs)
    for pr in prs:
        pr = _dict(pr)
        number = str(pr["number"]) if type(pr.get("number")) is int else ""
        if not SAFE_PR_RE.fullmatch(number):
            audit.append("conflict-scan: pr=? skip=bad-number")
            continue
        head, base = _dict(pr.get("head")), _dict(pr.get("base"))
        head_ref = _ref(head.get("ref"))
        base_ref = _ref(base.get("ref"))
        head_sha = str(head.get("sha") or "").lower()
        same_repo = (_dict(head.get("repo")).get("full_name") or "") == repository
        raw_labels = pr.get("labels")
        # Unreadable labels fail closed: a hold must not be missed.
        readable = isinstance(raw_labels, list) and all(isinstance(lb, dict) for lb in raw_labels)
        labels = {str(lb.get("name") or "").lower() for lb in raw_labels} if readable else set()
        author = str(_dict(pr.get("user")).get("login") or "")
        reason = ""
        if str(pr.get("state") or "") != "open":
            reason = "not-open"
        elif not same_repo:
            reason = "fork"
        elif not is_conflicted(pr):
            reason = "not-conflicted"
        elif not head_ref or not base_ref:
            reason = "unsafe-ref"
        elif is_protected_head(head_ref, review_bases):
            reason = "protected-head"
        elif not SAFE_SHA_RE.fullmatch(head_sha):
            reason = "unsafe-sha"
        elif SKIP_LABEL in labels:
            reason = "needs-decision"
        elif not readable or PAUSE_LABELS & labels:
            reason = "paused"
        elif not SAFE_LOGIN_RE.fullmatch(author):
            reason = "unsafe-login"
        if not reason:
            if author not in cache:
                try:
                    level = str((permission_lookup or (lambda _l: "none"))(author) or "none")
                    # The audit line prints it: a newline could forge a workflow command.
                    cache[author] = level if SAFE_PERMISSION_RE.fullmatch(level) else "unreadable"
                except Exception:
                    cache[author] = "error"
            if cache[author] not in WRITE_PERMISSIONS:
                reason = f"author-permission-{cache[author]}"
        if not reason and len(chosen) >= max_prs:
            reason = "over-cap"
        if reason:
            audit.append(f"conflict-scan: pr={number} skip={reason}")
            continue
        audit.append(f"conflict-scan: pr={number} select author_permission={cache[author]}")
        chosen.append(
            {"number": number, "head_ref": head_ref, "head_sha": head_sha, "base_ref": base_ref}
        )
    return chosen, audit


def _gh_json(path: str) -> Any:
    raw = subprocess.check_output(
        ["gh", "api", path], text=True, stderr=subprocess.DEVNULL, timeout=GH_TIMEOUT_SECONDS
    )
    return strict_json(raw)


def _list_open_prs_status(
    repository: str,
    get: Callable[[str], Any] | None = None,
    *,
    max_pages: int | None = None,
    strict: bool = False,
) -> tuple[list[dict[str, Any]], bool, str]:
    """Return ``(entries, incomplete, reason)`` up to ``max_pages`` x 100.

    Preserves every observed ``(number, state, base_ref)`` representation so
    stacked-branch protection never loses a retargeted PR's base across
    overlapping pages. Marks any non-list listing response (including page 1)
    incomplete; in strict mode also rejects malformed entries and invalid PR
    numbers before any detail request.
    """
    limit = MAX_PAGES if max_pages is None else max_pages
    if type(limit) is not int or limit < 1:
        raise ValueError("max_pages must be positive")
    get = get or _gh_json
    entries: list[dict[str, Any]] = []
    seen_keys: set[tuple[int, str, str]] = set()
    for page in range(1, limit + 1):
        listing = get(f"repos/{repository}/pulls?state=open&per_page=100&page={page}")
        if not isinstance(listing, list):
            return entries, True, f"invalid open PR listing response on page {page}"
        if not listing:
            return entries, False, ""
        for pr in listing:
            if not isinstance(pr, dict):
                if strict:
                    raise ValueError(f"invalid open PR entry on page {page}")
                continue
            num = pr.get("number")
            if type(num) is int and num > 0:
                base_obj = pr.get("base")
                raw_ref = base_obj.get("ref") if isinstance(base_obj, dict) else None
                if strict:
                    if not isinstance(base_obj, dict) or not isinstance(raw_ref, str) or not raw_ref.strip():
                        raise ValueError(f"invalid open PR entry on page {page}")
                    base_ref = raw_ref
                else:
                    base_ref = str(raw_ref or "") if isinstance(base_obj, dict) else ""
                key = (num, str(pr.get("state") or "open"), base_ref)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
            elif strict:
                raise ValueError(f"invalid open PR number on page {page}")
            entries.append(pr)
        if len(listing) < 100:
            return entries, False, ""
    extra = get(f"repos/{repository}/pulls?state=open&per_page=100&page={limit + 1}")
    if not isinstance(extra, list):
        return entries, True, f"invalid open PR listing response on page {limit + 1}"
    if extra:
        return entries, True, f"open PR listing incomplete at {limit}-page safety limit"
    return entries, False, ""


def list_open_prs_checked(
    repository: str,
    get: Callable[[str], Any] | None = None,
    *,
    max_pages: int | None = None,
) -> tuple[list[dict[str, Any]], bool]:
    """Return ``(open PR listing entries, incomplete)`` up to ``max_pages`` x 100."""
    entries, incomplete, _reason = _list_open_prs_status(repository, get, max_pages=max_pages)
    return entries, incomplete


def list_open_prs(
    repository: str,
    get: Callable[[str], Any] | None = None,
    *,
    max_pages: int | None = None,
    strict: bool = False,
) -> list[dict[str, Any]]:
    """All open PR listing entries, following pagination up to ``max_pages`` x 100."""
    entries, incomplete, reason = _list_open_prs_status(repository, get, max_pages=max_pages, strict=strict)
    if strict and incomplete:
        raise ValueError(reason or "incomplete open PR listing")
    return entries


def list_open_numbers(
    repository: str,
    get: Callable[[str], Any] | None = None,
    *,
    max_pages: int | None = None,
    strict: bool = False,
) -> list[str]:
    return list(dict.fromkeys(str(p.get("number")) for p in list_open_prs(repository, get, max_pages=max_pages, strict=strict)))


def rotate_window(numbers: list[str], epoch: float, size: int = MAX_DETAIL_PRS) -> list[str]:
    """Bounded slice of numbers whose start advances by `size` every ROTATION_SECONDS."""
    if type(size) is not int or size < 1:
        raise ValueError("window size must be positive")
    if len(numbers) <= size:
        return list(numbers)
    start = (int(epoch // ROTATION_SECONDS) * size) % len(numbers)
    return (numbers[start:] + numbers[:start])[:size]


def fetch_prs(
    repository: str,
    only: str = "",
    get: Callable[[str], Any] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    now: Callable[[], float] = time.time,
    *,
    max_pages: int | None = None,
    strict: bool = False,
) -> tuple[list[dict[str, Any]], set[str]]:
    """Return (PR details, bases of all open PRs).

    The open listing is always fetched so stacked-branch protection also holds
    for a single-PR dispatch. mergeable is only on the single-PR endpoint and is
    computed lazily: retries share one time budget, never sleep after the last
    attempt, and stop after the deadline or once MAX_RETRY_REQUESTS retries are
    spent. At most MAX_DETAIL_PRS PRs are fetched per scan, from a window that
    rotates with wall-clock time (one step per 2-hour schedule), so the scan
    stays bounded and every PR is reached within a few scans. Pending PRs are
    skipped.
    """
    get = get or _gh_json
    listing = list_open_prs(repository, get, max_pages=max_pages, strict=strict)
    bases = open_bases(listing)
    unique_numbers = list(dict.fromkeys(str(p.get("number")) for p in listing))
    numbers = [only] if only else rotate_window(unique_numbers, now())
    deadline = clock() + MERGEABLE_BUDGET_SECONDS
    retries = 0
    details: list[dict[str, Any]] = []
    for number in numbers:
        if not SAFE_PR_RE.fullmatch(number):
            continue
        pr: dict[str, Any] = {}
        for attempt in range(MERGEABLE_ATTEMPTS):
            if attempt:
                retries += 1
            pr = get(f"repos/{repository}/pulls/{number}")
            if not isinstance(pr, dict) or pr.get("mergeable") is not None:
                break
            if (
                attempt == MERGEABLE_ATTEMPTS - 1
                or retries >= MAX_RETRY_REQUESTS
                or clock() + 5 > deadline
            ):
                break
            sleep(5)
        if isinstance(pr, dict):
            details.append(pr)
    return details, bases


def fixer_busy(
    repository: str, current_run_id: str = "", get: Callable[[str], Any] | None = None
) -> bool:
    """True if an event-driven Claude fixer run (comment/review/dispatch) is queued or running.

    The resolver shares the per-PR claude-<N> concurrency group with the fixers, and
    GitHub keeps only one pending job per group. Not queueing resolvers while any
    fixer run is active means a scheduled resolver can never displace a pending,
    one-shot fixer. Fails closed: a lookup error counts as busy.
    """
    get = get or _gh_json
    try:
        for status in ("queued", "in_progress", "waiting", "pending"):
            for page in range(1, MAX_RUN_PAGES + 1):
                data = get(
                    f"repos/{repository}/actions/workflows/{WORKFLOW_FILE}/runs"
                    f"?status={status}&per_page=100&page={page}"
                )
                runs = data.get("workflow_runs") if isinstance(data, dict) else None
                if not isinstance(runs, list):
                    return True
                for run in runs:
                    run = _dict(run)
                    run_id, event = run.get("id"), run.get("event")
                    if type(run_id) is not int or not isinstance(event, str) or not event:
                        return True  # an unreadable run may be a fixer
                    if str(run_id) == current_run_id:
                        continue
                    if event in FIXER_EVENTS:
                        return True
                if len(runs) < 100:
                    break
            else:
                return True  # more pages than we inspect: fail closed
    except READ_ERRORS:
        return True
    return False


def gh_permission(repository: str) -> PermissionLookup:
    def lookup(login: str) -> str:
        data = _gh_json(f"repos/{repository}/collaborators/{login}/permission")
        return str(data.get("permission") or "none") if isinstance(data, dict) else "none"

    return lookup


def emit(chosen: list[dict[str, str]], audit: list[str]) -> None:
    for line in audit:
        print(line)
    lines = [f"count={len(chosen)}", "prs=" + json.dumps(chosen, separators=(",", ":"))]
    for line in lines:
        print(line)
    dest = os.environ.get("GITHUB_OUTPUT")
    if dest:
        with open(dest, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")


def main() -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    only = os.environ.get("PR_NUMBER", "").strip()
    if not repository or (only and not SAFE_PR_RE.fullmatch(only)):
        emit([], ["conflict-scan: bad-input"])
        return 0
    if os.environ.get("CLAUDE_FIXER_PAUSE") == "true":
        emit([], ["conflict-scan: skip=paused (repo variable CLAUDE_FIXER_PAUSE)"])
        return 0
    try:
        if fixer_busy(repository, os.environ.get("GITHUB_RUN_ID", "")):
            emit([], ["conflict-scan: skip=fixer-busy (an event-driven Claude run is active; next scan retries)"])
            return 0
        prs, bases = fetch_prs(repository, only, strict=True)
    except READ_ERRORS:
        emit([], ["conflict-scan: fetch-failed"])
        return 0
    chosen, audit = select(prs, repository, gh_permission(repository), review_bases=bases)
    emit(chosen, audit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
