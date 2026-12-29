#!/usr/bin/env python3
"""Fork-origin and pull-request eligibility guards for stuck_thread_watch."""
from __future__ import annotations

from typing import Any, Iterable


def _is_cross_repo(pr_node: dict[str, Any] | None, repo: str) -> bool:
    """Return True unless a GraphQL pullRequest node positively proves same-repo origin."""
    if not isinstance(pr_node, dict):
        return True
    if pr_node.get("isCrossRepository") is not False:
        return True
    head = pr_node.get("headRepository")
    if not isinstance(head, dict):
        return True
    name_with_owner = head.get("nameWithOwner")
    if not isinstance(name_with_owner, str):
        return True
    name_with_owner = name_with_owner.strip()
    if not name_with_owner or name_with_owner.casefold() != repo.casefold():
        return True
    return False


def open_same_repo_pr_numbers(
    nodes: Iterable[dict[str, Any] | None] | None,
    repo: str,
) -> list[int]:
    """Return open, non-draft, same-repo PR numbers from a GraphQL nodes page."""
    numbers: list[int] = []
    for node in nodes or ():
        if node and not node.get("isDraft") and not _is_cross_repo(node, repo):
            numbers.append(int(node["number"]))
    return numbers


def is_approved_on_head_with_green_checks(pull: Any) -> bool:
    """Skip only when the first query and the later head/checks snapshot agree."""
    if (pull.review_decision or "").upper() != "APPROVED":
        return False
    if (pull.checks_state or "").upper() != "SUCCESS":
        return False
    if not pull.head_oid or pull.head_oid not in pull.approved_head_oids:
        return False
    # load_pr reads review_decision/checks_state/head_oid first, then
    # _load_head_state. A push or check restart between those calls must
    # not skip stuck threads on the newer head.
    if not pull.head_sha or pull.head_sha != pull.head_oid:
        return False
    if not pull.required_checks_green:
        return False
    return True


def skip_pr_reason(pull: Any) -> str:
    """Return a non-empty skip reason when a PR must not be mutated."""
    if getattr(pull, "is_fork", False):
        return "fork"
    if pull.is_draft:
        return "draft"
    state = (pull.state or "").upper()
    if state in {"MERGED", "CLOSED"}:
        return "closed"
    if state and state != "OPEN":
        return "not-open"
    if is_approved_on_head_with_green_checks(pull):
        return "approved-green"
    return ""
