#!/usr/bin/env python3
"""Codex READY/MEDIATE router. Missing verdicts and legacy FIX never dispatch fixes.

Provider-free core (markers, verdicts, admit_resolve_pr) is imported by
tools/test_codex_gate.py. Live GitHub I/O uses `gh` and is stubbed in tests.

Never prints secret values. Missing CODEX_TRIGGER_PAT skips with a notice.
"""
from __future__ import annotations

from bisect import bisect_right
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

LISTING_ATTEMPTS = 3
LISTING_RETRY_SECONDS = 1.0
CI_FULL_LABEL = "ci:full"
MEDIATE_WORKFLOW = "stuck-thread-watch.yml"
GATE_MARKER_PREFIX = "codex-gate"
ACTED_PREFIX = "codex-gate-acted"
CODEX_REVIEW_LOGIN = "chatgpt-codex-connector[bot]"
# Codex GitHub App bot user id, verified from genuine Codex reviews.
CODEX_REVIEW_ID = 199175422
MENTION_EVENTS = frozenset({"issue_comment", "pull_request_review_comment"})
VERDICT_RE = re.compile(r"CODEX-GATE:[ \t]*(FIX|READY|MEDIATE)[ \t]*")
_FENCE_OPEN_RE = re.compile(r"(`{3,}|~{3,})(.*)")
_FENCE_CLOSE_RE = re.compile(r"(`{3,}|~{3,})[ \t]*")
_ATX_HEADING_RE = re.compile(r"#{1,6}(?:[ \t]|$)")
_SETEXT_RE = re.compile(r"(?:=+|-+)[ \t]*")
_LIST_MARKER_RE = re.compile(r"(?:([-+*])|([0-9]{1,9})([.)]))(?:[ \t]|$)")
_BQ_RUN_RE = re.compile(r">+")
_BQ_SP_RUN_RE = re.compile(r"(?:> )+")
_BULLET_RUN_RE = re.compile(r"(?:[-+*] )+")
_HTML1_OPEN_RE = re.compile(r"<(?:pre|script|style|textarea)(?:[ \t>]|$)", re.IGNORECASE | re.ASCII)
_HTML1_END_RE = re.compile(r"</(?:pre|script|style|textarea)>", re.IGNORECASE | re.ASCII)
_HTML1_OPEN_TAG_RE = re.compile(r"<(?:pre|script|style|textarea)(?:[ \t/>]|$)", re.IGNORECASE | re.ASCII)
_HTML4_OPEN_RE = re.compile(r"<![A-Za-z]")
_HTML6_OPEN_RE = re.compile(
    r"</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|dd|details|dialog|dir|"
    r"div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|iframe|legend|li|"
    r"link|main|menu|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|"
    r"th|thead|title|tr|track|ul)(?:[ \t>]|/>|$)", re.IGNORECASE | re.ASCII)
_HTML7_OPEN_RE = re.compile(
    r"(?:<[A-Za-z][A-Za-z0-9-]*(?:[ \t]+[A-Za-z_:][A-Za-z0-9_.:-]*"
    r"(?:[ \t]*=[ \t]*(?:[^ \t\r\n\"'=<>`]+|'[^']*'|\"[^\"]*\"))?)*[ \t]*/?>"
    r"|</[A-Za-z][A-Za-z0-9-]*[ \t]*>)[ \t]*")
SAFE_SHA_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$")
SAFE_PR_RE = re.compile(r"^[1-9][0-9]{0,9}$")
SAFE_REF_RE = re.compile(r"^(?!.*\.\.)[A-Za-z0-9._/-]+$")

# gh(args, token, input_text=None) -> stdout. Extra positional input is allowed.
GhCall = Callable[..., str]


def notice(message: str) -> None: print(f"::notice::{message}", flush=True)
def log(message: str) -> None: print(message, flush=True)
def login_of(value: str | None) -> str: return (value or "").strip()


def is_codex_reviewer(user: Any) -> bool:
    """Only the Codex App may author an actionable gate verdict (CSL-365)."""
    user = user if isinstance(user, dict) else {}
    if user.get("login") != CODEX_REVIEW_LOGIN: return False
    if "type" in user and user.get("type") != "Bot": return False
    return "id" not in user or (type(user.get("id")) is int and user["id"] == CODEX_REVIEW_ID)


def is_codex_login(login: str | None) -> bool: return is_codex_reviewer({"login": login})
def is_bot_type(user_type: str | None) -> bool: return (user_type or "") == "Bot"
def safe_head_sha(sha: str | None) -> str:
    value = (sha or "").strip().lower()
    return value if SAFE_SHA_RE.fullmatch(value) else ""
def safe_pr_number(value: str | int | None) -> str:
    text = str(value or "").strip()
    return text if SAFE_PR_RE.fullmatch(text) else ""
def safe_ref(value: str | None) -> str:
    text = (value or "").strip()
    return text if text and SAFE_REF_RE.fullmatch(text) else ""
def gate_marker(sha: str) -> str: return f"<!-- {GATE_MARKER_PREFIX}:{sha} -->"
def acted_marker(sha: str) -> str: return f"<!-- {ACTED_PREFIX}:{sha} -->"


def _cursor_indent(line: str, i: int, col: int, extra: int) -> tuple[int, int, int]:
    """Return (indent_cols, non_ws_idx, non_ws_col) from integer cursor with 4-col tab stops."""
    ind, c, j, n = extra, col + extra, i, len(line)
    while j < n:
        ch = line[j]
        if ch == " ": ind += 1; c += 1; j += 1
        elif ch == "\t": step = 4 - (c % 4); ind += step; c += step; j += 1
        else: break
    return ind, j, c


def _consume_cols(line: str, i: int, col: int, extra: int, need: int) -> tuple[bool, int, int, int]:
    if need <= 0: return True, i, col, extra
    ci, ccol, cextra, got, n = i, col, extra, 0, len(line)
    if cextra:
        if cextra >= need: return True, ci, ccol + need, cextra - need
        got, ccol, cextra = cextra, ccol + cextra, 0
    while got < need and ci < n:
        ch = line[ci]
        if ch == " ": got += 1; ccol += 1; ci += 1
        elif ch == "\t":
            step = 4 - (ccol % 4)
            if got + step >= need: return True, ci + 1, ccol + (need - got), (got + step) - need
            got += step; ccol += step; ci += 1
        else: return False, i, col, extra
    return (True, ci, ccol, 0) if got >= need else (False, i, col, extra)


def _try_bq(line: str, i: int, col: int, extra: int) -> tuple[bool, int, int, int]:
    n = len(line)
    if not extra and i < n and line[i] == ">":
        j, c = i + 1, col + 1
        if j < n and line[j] == " ": return True, j + 1, c + 1, 0
        if j < n and line[j] == "\t": return True, j + 1, c + 1, 4 - (c % 4) - 1
        return True, j, c, 0
    ind, j, c = _cursor_indent(line, i, col, extra)
    if ind > 3 or j >= n or line[j] != ">": return False, i, col, extra
    c += 1; j += 1
    if j < n and line[j] == " ": return True, j + 1, c + 1, 0
    if j < n and line[j] == "\t": return True, j + 1, c + 1, 4 - (c % 4) - 1
    return True, j, c, 0


def _thematic_tail(line: str) -> tuple[str, int]:
    end = len(line)
    while end > 0 and line[end - 1] in " \t": end -= 1
    if end == 0 or line[end - 1] not in "-*_": return "", end
    ch, k = line[end - 1], end - 1
    while k >= 0 and line[k] in (ch, " ", "\t"): k -= 1
    return ch, k + 1


def _is_thematic_at(line: str, pos: int, tb_ch: str, tb_start: int) -> bool:
    if not tb_ch or pos < tb_start or pos >= len(line) or line[pos] != tb_ch: return False
    cnt, k, n = 0, pos, len(line)
    while k < n:
        if line[k] == tb_ch:
            cnt += 1
            if cnt >= 3: return True
        k += 1
    return False


def _html_open(line: str, pos: int, *, in_para: bool) -> int:
    if pos >= len(line) or line[pos] != "<": return 0
    if _HTML1_OPEN_RE.match(line, pos): return 1
    if line.startswith("<!--", pos): return 2
    if line.startswith("<?", pos): return 3
    if _HTML4_OPEN_RE.match(line, pos): return 4
    if line.startswith("<![CDATA[", pos): return 5
    if _HTML6_OPEN_RE.match(line, pos): return 6
    return 7 if (not in_para and _HTML7_OPEN_RE.fullmatch(line, pos) and not _HTML1_OPEN_TAG_RE.match(line, pos)) else 0


def _html_ends(htype: int, line: str, pos: int) -> bool:
    if htype == 1: return _HTML1_END_RE.search(line, pos) is not None
    if htype == 2: return line.find("-->", pos) != -1
    if htype == 3: return line.find("?>", pos) != -1
    if htype == 4: return line.find(">", pos) != -1
    return htype == 5 and line.find("]]>", pos) != -1


def _try_list(
    line: str, i: int, col: int, extra: int, *, in_para: bool, sibling_delim: str, tb_ch: str, tb_start: int,
) -> tuple[int, str, int, int, int, bool] | None:
    n = len(line)
    if not extra and i < n and line[i] in "-+*":
        ch = line[i]
        if i + 2 < n and line[i + 1] == " " and line[i + 2] not in " \t":
            if tb_ch != ch or not _is_thematic_at(line, i, tb_ch, tb_start):
                return 2, ch, i + 2, col + 2, 0, False
    ind, j, c = _cursor_indent(line, i, col, extra)
    if ind > 3 or j >= n or _is_thematic_at(line, j, tb_ch, tb_start): return None
    m = _LIST_MARKER_RE.match(line, j)
    if not m: return None
    bullet, digits, delim = m.group(1), m.group(2), m.group(1) or m.group(3)
    mlen = 1 if bullet is not None else len(digits) + 1
    after_pos, after_col = j + mlen, c + mlen
    ws_cols, p, c_ws = _cursor_indent(line, after_pos, after_col, 0)
    is_empty = p >= n
    if in_para and not sibling_delim and (is_empty or (digits is not None and int(digits) != 1)): return None
    if is_empty: return ind + mlen + 1, delim, n, after_col + 1, 0, True
    if ws_cols <= 4: return ind + mlen + ws_cols, delim, p, c_ws, 0, False
    _, ni, ncol, nextra = _consume_cols(line, after_pos, after_col, 0, 1)
    return ind + mlen + 1, delim, ni, ncol, nextra, False


def _fence_open(line: str, pos: int) -> tuple[str, int] | None:
    fm = _FENCE_OPEN_RE.match(line, pos)
    return (fm.group(1)[0], len(fm.group(1))) if (fm and (fm.group(1)[0] == "~" or "`" not in fm.group(2))) else None


_BQ_FRAME = ("bq", 0, ">")
_BULLET_FRAMES = {"-": ("li", 2, "-"), "+": ("li", 2, "+"), "*": ("li", 2, "*")}


class _ContainerStack:
    def __init__(self) -> None:
        self.frames: list[tuple[str, int, str]] = []
        self._segs: list[list[Any]] = []

    def push_bq(self, count: int = 1) -> None:
        idx = len(self.frames)
        if count == 1: self.frames.append(_BQ_FRAME)
        else: self.frames.extend([_BQ_FRAME] * count)
        if self._segs and self._segs[-1][0] == "bq": self._segs[-1][2] += count
        else: self._segs.append(["bq", idx, count])

    def push_li(self, width: int, delim: str) -> None:
        idx = len(self.frames); self.frames.append(("li", width, delim))
        if self._segs and self._segs[-1][0] == "li": cum = self._segs[-1][2]; cum.append(cum[-1] + width)
        else: self._segs.append(["li", idx, [width]])

    def push_li_bullets(self, delims: str) -> None:
        idx, cnt, ch0 = len(self.frames), len(delims), delims[0]
        if delims.count(ch0) == cnt: self.frames.extend([_BULLET_FRAMES[ch0]] * cnt)
        else: self.frames.extend(map(_BULLET_FRAMES.__getitem__, delims))
        if self._segs and self._segs[-1][0] == "li":
            cum = self._segs[-1][2]; base = cum[-1]
            cum.extend(range(base + 2, base + 2 * cnt + 1, 2))
        else: self._segs.append(["li", idx, list(range(2, 2 * cnt + 1, 2))])

    def trim(self, depth: int) -> None:
        if depth >= len(self.frames): return
        del self.frames[depth:]
        while self._segs:
            seg = self._segs[-1]
            if seg[1] >= depth: self._segs.pop()
            elif seg[0] == "bq" and seg[1] + seg[2] > depth: seg[2] = depth - seg[1]; break
            elif seg[0] == "li" and seg[1] + len(seg[2]) > depth: del seg[2][depth - seg[1]:]; break
            else: break

    def match(self, line: str) -> tuple[int, int, int, int, bool]:
        i, col, extra, matched, n = 0, 0, 0, 0, len(line)
        for kind, _start, data in self._segs:
            if kind == "bq":
                got = 0
                while got < data:
                    if not extra and i + 1 < n and line[i] == ">":
                        if line[i + 1] == ">":
                            take = min(data - got, _BQ_RUN_RE.match(line, i).end() - i - 1)
                            if take > 0: i += take; col += take; got += take; continue
                        elif line[i + 1] == " ":
                            take = min(data - got, (_BQ_SP_RUN_RE.match(line, i).end() - i) // 2 - 1)
                            if take > 0: i += 2 * take; col += 2 * take; got += take; continue
                    ok, i, col, extra = _try_bq(line, i, col, extra)
                    if not ok: break
                    got += 1
                matched += got
                if got < data: break
            else:
                avail, pos, _c = _cursor_indent(line, i, col, extra)
                if pos >= n: matched += len(data); i, extra = n, 0; continue
                cnt = bisect_right(data, avail)
                if cnt > 0:
                    ok, i, col, extra = _consume_cols(line, i, col, extra, data[cnt - 1])
                    if ok: matched += cnt
                if cnt < len(data): break
        _ind, pos, _c = _cursor_indent(line, i, col, extra)
        return matched, i, col, extra, (pos >= n)


def parse_verdict(text: str | None) -> str | None:
    """Parse a terminal top-level CODEX-GATE verdict using CommonMark block structure."""
    if not isinstance(text, str) or not text: return None
    stack = _ContainerStack()
    leaf: tuple[Any, ...] | None = None
    last_verdict: str | None = None
    empty_li = False
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        matched, i, col, extra, is_blank = stack.match(raw_line)
        all_matched = matched == len(stack.frames)
        ind, pos, _c = _cursor_indent(raw_line, i, col, extra)
        if all_matched and leaf is not None:
            kind = leaf[0]
            if kind == "fence":
                if not is_blank:
                    last_verdict = None
                    cm = _FENCE_CLOSE_RE.fullmatch(raw_line, pos) if ind <= 3 else None
                    if cm and cm.group(1)[0] == leaf[1] and len(cm.group(1)) >= leaf[2]: leaf = None
                continue
            if kind == "html":
                if leaf[1] in (6, 7) and is_blank: leaf = None; continue
                if not is_blank: last_verdict = None
                if leaf[1] <= 5 and _html_ends(leaf[1], raw_line, i): leaf = None
                continue
            if kind == "indented":
                if is_blank: continue
                if ind >= 4: last_verdict = None; continue
                leaf = None
        if is_blank:
            if not all_matched: stack.trim(matched); leaf = None; empty_li = False
            elif leaf == ("para",): leaf = None
            if empty_li and stack.frames and stack.frames[-1][0] == "li":
                stack.trim(len(stack.frames) - 1); empty_li = False
            continue
        empty_li = False
        tb_ch, tb_start = _thematic_tail(raw_line)
        sibling_delim = stack.frames[matched][2] if (not all_matched and stack.frames[matched][0] == "li") else ""
        if not all_matched and leaf == ("para",):
            interrupts = ind <= 3 and (
                raw_line[pos] == ">" or _is_thematic_at(raw_line, pos, tb_ch, tb_start)
                or _ATX_HEADING_RE.match(raw_line, pos) is not None
                or bool(_html_open(raw_line, pos, in_para=True)) or _fence_open(raw_line, pos) is not None
                or _try_list(raw_line, i, col, extra, in_para=True, sibling_delim=sibling_delim,
                             tb_ch=tb_ch, tb_start=tb_start) is not None
            )
            if not interrupts: last_verdict = None; continue
        if not all_matched: stack.trim(matched); leaf = None
        cur_sib = sibling_delim
        n_line = len(raw_line)
        while True:
            if not extra and i + 1 < n_line and raw_line[i] == ">":
                if raw_line[i + 1] == ">":
                    k = _BQ_RUN_RE.match(raw_line, i).end() - i - 1
                    if k > 0: leaf = None; stack.push_bq(k); i += k; col += k; cur_sib = ""; continue
                elif raw_line[i + 1] == " ":
                    k = (_BQ_SP_RUN_RE.match(raw_line, i).end() - i) // 2 - 1
                    if k > 0: leaf = None; stack.push_bq(k); i += 2 * k; col += 2 * k; cur_sib = ""; continue
            ok_bq, bi, bcol, bextra = _try_bq(raw_line, i, col, extra)
            if ok_bq:
                leaf = None; stack.push_bq(); i, col, extra, cur_sib = bi, bcol, bextra, ""; continue
            if not extra and not tb_ch and i + 2 < n_line and raw_line[i] in "-+*" and raw_line[i + 1] == " ":
                bm = _BULLET_RUN_RE.match(raw_line, i)
                end_b = bm.end() if bm else i
                k = (end_b - i) // 2 - (1 if (end_b >= n_line or raw_line[end_b] in " \t") else 0)
                if k > 1:
                    leaf = None; stack.push_li_bullets(raw_line[i:i + 2 * k:2])
                    i += 2 * k; col += 2 * k; cur_sib = ""; continue
            lm = _try_list(raw_line, i, col, extra, in_para=(leaf == ("para",)), sibling_delim=cur_sib,
                           tb_ch=tb_ch, tb_start=tb_start)
            if lm is None: break
            width, delim, i, col, extra, li_empty = lm
            leaf = None; stack.push_li(width, delim); cur_sib = ""
            if li_empty: empty_li = True; break
        ind, pos, _c = _cursor_indent(raw_line, i, col, extra)
        if pos >= len(raw_line): leaf, last_verdict = None, None; continue
        if ind >= 4 and leaf != ("para",): leaf, last_verdict = ("indented",), None; continue
        if ind <= 3:
            if ((leaf == ("para",) and _SETEXT_RE.fullmatch(raw_line, pos))
                    or _is_thematic_at(raw_line, pos, tb_ch, tb_start)
                    or _ATX_HEADING_RE.match(raw_line, pos)):
                leaf, last_verdict = None, None; continue
            if htype := _html_open(raw_line, pos, in_para=(leaf == ("para",))):
                leaf = None if (htype <= 5 and _html_ends(htype, raw_line, pos)) else ("html", htype)
                last_verdict = None; continue
            if fo := _fence_open(raw_line, pos):
                leaf, last_verdict = ("fence", fo[0], fo[1]), None; continue
        leaf = ("para",)
        vm = VERDICT_RE.fullmatch(raw_line) if not stack.frames else None
        last_verdict = vm.group(1) if vm else None
    return last_verdict


def bodies_have(marker: str, bodies: list[str]) -> bool:
    return any(marker in (body or "") for body in bodies)


def admit_resolve_pr(event_name: str, event: dict[str, Any]) -> bool:
    """Mirror of claude.yml resolve-pr job-level `if:` (only human @claude comments)."""
    sender = event.get("sender") or {}
    if event_name not in MENTION_EVENTS: return False
    if event_name == "issue_comment" and not (event.get("issue") or {}).get("pull_request"): return False
    if is_bot_type(sender.get("type")): return False
    comment = event.get("comment") or {}
    if is_bot_type((comment.get("user") or {}).get("type")): return False
    return "@claude" in (comment.get("body") or "")


def request_comment_body(sha: str) -> str:
    return (
        f"{gate_marker(sha)}\n"
        "@codex review\n\n"
        "Follow **Code Review Rules** in AGENTS.md. When ready or needing human mediation, end with exactly "
        "one of these lines as the last line of the review body (not in a code fence):\n\n"
        "CODEX-GATE: READY\n"
        "CODEX-GATE: MEDIATE\n\n"
        "- READY: no fixer; the `ci:full` label should be applied.\n"
        "- MEDIATE: a review thread is stuck after Claude's reply; hand off to stuck-thread-watch.\n\n"
        "If findings still need fixing without human mediation, report pending without a verdict.\n"
        "Only human requests to Claude trigger fixes. Do not push, merge, or resolve threads.\n"
    )


def acted_comment_body(sha: str, verdict: str, extra: str = "") -> str:
    line = extra.strip()
    return f"{acted_marker(sha)}\nCodex gate acted: {verdict}." + (f"\n{line}\n" if line else "\n")


def has_terminal_action(sha: str, comments: list[str]) -> bool:
    """Only MEDIATE is terminal; READY is reconciled against live state."""
    prefix = acted_comment_body(sha, "MEDIATE").rstrip("\n")
    return any(body.startswith(prefix) for body in comments)


def sha_has_verdict(reviews: list[dict[str, Any]], sha: str) -> bool:
    want = safe_head_sha(sha)
    if not want: return False
    for review in reviews:
        if (isinstance(review, dict) and is_codex_reviewer(review.get("user"))
                and safe_head_sha(review.get("commit_id")) == want
                and parse_verdict(review.get("body")) in {"READY", "MEDIATE"}):
            return True
    return False


def decide_request(
    *, pat: str, same_repo: bool, draft: bool, sha: str, comments: list[str], reviews: list[dict[str, Any]],
) -> dict[str, str]:
    if not (pat or "").strip(): return {"action": "skip-pat", "proceed": "false"}
    if not same_repo or draft or not safe_head_sha(sha): return {"action": "skip", "proceed": "false"}
    if bodies_have(gate_marker(sha), comments):
        if sha_has_verdict(reviews, sha) or has_terminal_action(sha, comments):
            return {"action": "already-verdict", "proceed": "false"}
        return {"action": "already", "proceed": "true"}
    return {"action": "post", "proceed": "true"}


def decide_verdict(
    *, login: str | None, body: str | None, sha: str, comments: list[str], user: dict[str, Any] | None = None,
) -> dict[str, str]:
    # The REST/webhook user object (type/id) is authoritative when supplied.
    if not is_codex_reviewer(user if user is not None else {"login": login}) or not safe_head_sha(sha):
        return {"action": "skip", "verdict": ""}
    verdict = parse_verdict(body)
    if verdict == "FIX": return {"action": "ignored-fix", "verdict": "FIX"}
    if verdict == "MEDIATE" and has_terminal_action(sha, comments):
        return {"action": "already-acted", "verdict": verdict or ""}
    if verdict is None: return {"action": "no-verdict", "verdict": ""}
    return {"action": verdict.lower(), "verdict": verdict}


def _token_env(token: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    env["GH_TOKEN"] = token
    return env


def _gh(args: list[str], token: str, input_text: str | None = None) -> str:
    result = subprocess.run(
        ["gh", *args], check=False, capture_output=True, text=True, env=_token_env(token), input=input_text,
    )
    if result.returncode != 0:
        raise subprocess.CalledProcessError(result.returncode, ["gh", *args], stderr=result.stderr)
    return result.stdout


class ListingError(ValueError):
    """gh --paginate produced a listing we cannot parse. Fail closed."""


def _retry_listing(
    fn: Callable[[], Any], *, attempts: int = LISTING_ATTEMPTS, sleep: Callable[[float], None] = time.sleep,
) -> Any:
    """Retry transient gh failures. Do not retry ListingError (malformed history)."""
    last: BaseException | None = None
    for index in range(attempts):
        try:
            return fn()
        except (OSError, subprocess.CalledProcessError) as exc:
            last = exc
            if index == attempts - 1:
                raise
            sleep(LISTING_RETRY_SECONDS)
    raise last  # pragma: no cover


def _parse_json_list(raw: str) -> list[Any]:
    """Parse one JSON array or gh --paginate's concatenated/newline-separated pages.

    Fail closed on malformed input: callers must not treat a parse failure as
    an empty history (that would miss markers and blow the daily cap).
    """
    text = raw or ""
    if not text.strip():
        return []
    items: list[Any] = []
    decoder, idx, length = json.JSONDecoder(), 0, len(text)
    while idx < length:
        while idx < length and text[idx].isspace(): idx += 1
        if idx >= length: break
        try: data, idx = decoder.raw_decode(text, idx)
        except json.JSONDecodeError as exc: raise ListingError("malformed JSON listing") from exc
        if not isinstance(data, list): raise ListingError("listing is not a JSON array")
        items.extend(data)
    return items


def list_comment_records(repo: str, number: str, token: str, gh: GhCall = _gh) -> list[dict[str, Any]]:
    raw = gh(["api", "--paginate", f"repos/{repo}/issues/{number}/comments?per_page=100"], token)
    return [item for item in _parse_json_list(raw) if isinstance(item, dict)]


def list_comment_bodies(repo: str, number: str, token: str, gh: GhCall = _gh) -> list[str]:
    return [str(item.get("body") or "") for item in list_comment_records(repo, number, token, gh)]


def fixer_helpers():
    path = Path(__file__).with_name("claude_fixer_receipts.py")
    spec = importlib.util.spec_from_file_location("codex_fixer_receipts", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def current_ready_head(repo: str, number: str, sha: str, token: str, gh: GhCall = _gh) -> bool:
    pr = json.loads(gh(["api", f"repos/{repo}/pulls/{number}"], token))
    return (pr.get("state") == "open" and not pr.get("draft") and _head_repo(pr) == repo
            and (pr.get("head") or {}).get("sha") == sha)


def readiness_blocked(repo: str, number: str, sha: str, comments: list[dict[str, Any]], token: str, gh: GhCall = _gh) -> bool:
    return fixer_helpers().readiness_blocked(repo, number, sha, comments, read_api=lambda path: json.loads(gh(["api", path], token)),
        record=lambda body: post_comment(repo, number, body, token, gh=gh))


def comments_after_pause(sha: str, comments: list[dict[str, Any]], writer: dict[str, Any] | None = None) -> list[str]:
    """READY is live state; only authenticated MEDIATE comments deduplicate."""
    trusted = []
    for comment in comments:
        body = str(comment.get("body") or "")
        if body.startswith(acted_comment_body(sha, "READY").rstrip("\n")):
            continue
        terminal = body.startswith(acted_comment_body(sha, "MEDIATE").rstrip("\n"))
        author = comment.get("user") or {}
        authenticated = (writer is not None and type(writer.get("id")) is int
                         and writer["id"] > 0 and all(author.get(key) == writer.get(key) for key in ("id", "login", "type")))
        if not terminal or authenticated:
            trusted.append(body)
    return trusted


def list_reviews(repo: str, number: str, token: str, gh: GhCall = _gh) -> list[dict[str, Any]]:
    raw = gh(["api", "--paginate", f"repos/{repo}/pulls/{number}/reviews?per_page=100"], token)
    return [item for item in _parse_json_list(raw) if isinstance(item, dict)]


def post_comment(repo: str, number: str, body: str, token: str, gh: GhCall = _gh) -> None:
    gh(["api", f"repos/{repo}/issues/{number}/comments", "--input", "-"], token, json.dumps({"body": body}))


def add_label(repo: str, number: str, label: str, token: str, gh: GhCall = _gh) -> None:
    gh(["api", "--method", "POST", f"repos/{repo}/issues/{number}/labels", "--input", "-"], token, json.dumps({"labels": [label]}))


def dispatch_workflow(
    repo: str, workflow: str, ref: str, fields: dict[str, str], token: str, gh: GhCall = _gh,
) -> bool:
    branch = safe_ref(ref)
    if not branch: return False
    args = ["workflow", "run", workflow, "--repo", repo, "--ref", branch]
    for key, value in fields.items(): args.extend(["-f", f"{key}={value}"])
    try: gh(args, token); return True
    except (OSError, subprocess.CalledProcessError): return False


def emit(decision: dict[str, str]) -> None:
    dest = os.environ.get("GITHUB_OUTPUT")
    for key, value in decision.items():
        line = f"{key}={value}"
        print(line, flush=True)
        if dest:
            with open(dest, "a", encoding="utf-8") as handle: handle.write(line + "\n")


def _head_repo(pr: dict[str, Any]) -> str:
    return str(((pr.get("head") or {}).get("repo") or {}).get("full_name") or "")


def _load_event(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle: data = json.load(handle)
    if not isinstance(data, dict): raise ValueError("event JSON must be an object")
    return data


def run_request(
    event: dict[str, Any], repo: str, pat: str, read_token: str, *, gh: GhCall = _gh,
) -> dict[str, str]:
    pr = event.get("pull_request") or {}
    number, sha = safe_pr_number(pr.get("number")), safe_head_sha((pr.get("head") or {}).get("sha"))
    same_repo, draft = _head_repo(pr) == repo, bool(pr.get("draft"))
    comments, reviews = [], []
    if number and read_token:
        try:
            comments = _retry_listing(lambda: list_comment_bodies(repo, number, read_token, gh=gh))
            reviews = _retry_listing(lambda: list_reviews(repo, number, read_token, gh=gh))
        except (OSError, subprocess.CalledProcessError, json.JSONDecodeError, ListingError, ValueError):
            notice("failed to list PR comments/reviews; skipping (no failure)")
            out = {"proceed": "false", "pr_number": number, "head_sha": sha, "action": "skip-listing"}
            emit(out); return out
    decision = decide_request(pat=pat, same_repo=same_repo, draft=draft, sha=sha, comments=comments, reviews=reviews)
    if decision["action"] == "skip-pat":
        notice("CODEX_TRIGGER_PAT is missing; skipping Codex gate (no failure)")
    elif decision["action"] == "post" and pat and number:
        try:
            post_comment(repo, number, request_comment_body(sha), pat, gh=gh)
            log(f"posted @codex review for {sha[:12]}")
        except (OSError, subprocess.CalledProcessError):
            notice("failed to post @codex review; skipping (no failure)")
            decision = {"action": "skip", "proceed": "false"}
    elif decision["action"] == "already":
        log(f"codex-gate marker already present for {sha[:12]}")
    out = {"proceed": decision["proceed"], "pr_number": number, "head_sha": sha, "action": decision["action"]}
    emit(out); return out


def run_verdict(
    event: dict[str, Any], repo: str, pat: str, read_token: str, default_branch: str,
    *, gh: GhCall = _gh, day: str | None = None,
) -> dict[str, str]:
    review = event.get("review") or {}
    pr = event.get("pull_request") or {}
    number = safe_pr_number(pr.get("number"))
    sha = safe_head_sha(review.get("commit_id") or (pr.get("head") or {}).get("sha"))
    reviewer = review.get("user") if isinstance(review.get("user"), dict) else {}
    login = reviewer.get("login")
    codex = is_codex_reviewer(reviewer)
    if _head_repo(pr) != repo or bool(pr.get("draft")):
        notice("skipping Codex verdict on a fork or draft PR")
        emit({"action": "skip-fork", "pr_number": number, "head_sha": sha})
        return {"action": "skip-fork", "verdict": ""}
    def confirmation_permission(actor):
        if not current_ready_head(repo, number, sha, read_token, gh=gh):
            return "none"
        value = json.loads(gh(["api", f"repos/{repo}/collaborators/{actor}/permission"], read_token))
        return value.get("permission")
    records: list[dict[str, Any]] = []
    comments: list[str] = []
    if number and read_token:
        try:
            records = _retry_listing(
                lambda: list_comment_records(repo, number, read_token, gh=gh)
            )
            gate_writer = json.loads(gh(["api", "user"], pat)) if pat and codex and parse_verdict(review.get("body")) in {"READY", "MEDIATE"} else None
            if codex and parse_verdict(review.get("body")) == "READY":
                if not current_ready_head(repo, number, sha, read_token, gh=gh):
                    return {"action": "skip-stale-head", "verdict": "READY"}
                label_events = _parse_json_list(gh(["api", "--paginate", f"repos/{repo}/issues/{number}/events?per_page=100"], read_token))
                if pending_nonce := fixer_helpers().pending_ci_intent(label_events, records, head=sha, permission=confirmation_permission):
                    notice(f"Unverified prior ci:full write: inspect the label, then a current writer may post exactly /claude-fixer reconcile-label {pending_nonce} {sha}; this acknowledges uncertainty only")
                    return {"action": "unverified-ci-label", "verdict": "READY"}
            comments = comments_after_pause(sha, records, gate_writer)
            if codex and parse_verdict(review.get("body")) == "READY" and readiness_blocked(repo, number, sha, records, read_token, gh=gh):
                if not current_ready_head(repo, number, sha, read_token, gh=gh):
                    return {"action": "skip-stale-head", "verdict": "READY"}
                fixer_helpers().revoke_owned_ci(repo, number, sha,
                    get_pages=lambda path: _parse_json_list(gh(["api", "--paginate", path + "?per_page=100"], read_token)),
                    delete=lambda r, n: gh(["api", "-X", "DELETE", f"repos/{r}/issues/{n}/labels/ci:full"], read_token),
                    post_comment=lambda r, n, body: post_comment(r, n, body, read_token, gh=gh))
                emit({"action": "paused-findings", "pr_number": number, "head_sha": sha, "verdict": "READY"})
                return {"action": "paused-findings", "verdict": "READY"}
        except (OSError, subprocess.CalledProcessError, json.JSONDecodeError, ListingError, ValueError):
            notice("failed to list PR comments; skipping verdict (no failure)")
            emit({"action": "skip-listing", "pr_number": number, "head_sha": sha})
            return {"action": "skip-listing", "verdict": ""}
    decision = decide_verdict(login=login, body=review.get("body"), sha=sha, comments=comments, user=reviewer)
    action = decision["action"]
    if action in {"skip", "already-acted", "no-verdict", "ignored-fix"}:
        emit({"action": action, "pr_number": number, "head_sha": sha, "verdict": decision["verdict"]})
        return decision
    if not pat:
        notice("CODEX_TRIGGER_PAT is missing; skipping Codex gate (no failure)")
        emit({"action": "skip-pat", "pr_number": number, "head_sha": sha})
        return {"action": "skip-pat", "verdict": decision.get("verdict") or ""}
    if action == "ready" and number:
        owned_event = 0
        label_attempted = False
        rejection_recorded = False
        intent = None
        try:
            helper = fixer_helpers()
            get_pages = lambda path: _parse_json_list(gh(["api", "--paginate", path + "?per_page=100"], read_token))
            events = get_pages(f"repos/{repo}/issues/{number}/events")
            before = helper.label_event_id(events)
            ownership_comments = get_pages(f"repos/{repo}/issues/{number}/comments")
            if pending_nonce := helper.pending_ci_intent(events, ownership_comments, head=sha, permission=confirmation_permission):
                notice(f"Unverified prior ci:full write: inspect the label, then a current writer may post exactly /claude-fixer reconcile-label {pending_nonce} {sha}; this acknowledges uncertainty only")
                return {"action": "unverified-ci-label", "verdict": "READY"}
            if helper.ci_label_decision(events, ownership_comments, head=sha) == "preserve-human-removal":
                removal = max(e["id"] for e in events if e.get("event") == "unlabeled"
                    and (e.get("label") or {}).get("name") == CI_FULL_LABEL and type(e.get("id")) is int)
                observed = any(helper.bot(c.get("user") or {}, "github-actions[bot]", helper.ACTIONS_ID)
                    and any(r.get("head") == sha and r.get("event") == removal
                        for r in helper.records(str(c.get("body") or ""), "ci-removal")) for c in ownership_comments)
                if not observed:
                    if not current_ready_head(repo, number, sha, read_token, gh=gh):
                        return {"action": "skip-stale-head", "verdict": "READY"}
                    post_comment(repo, number, helper.marker("ci-removal", {"head": sha, "event": removal}), read_token, gh=gh)
                notice("ci:full was removed by a human or ownership is ambiguous; preserving manual control")
                return {"action": "preserve-human-removal", "verdict": "READY"}
            if before:
                return {"action": "ready-present", "verdict": "READY"}
            writer = gate_writer["login"]
            intent = helper.begin_ci_intent(repo, number, sha, events,
                lambda r, n, body: post_comment(r, n, body, read_token, gh=gh)) if not before else None
            label_attempted = True
            try:
                add_label(repo, number, CI_FULL_LABEL, pat, gh=gh)
            except (OSError, subprocess.CalledProcessError) as error:
                status = helper.known_label_rejection(error)
                if intent and status:
                    post_comment(repo, number, helper.marker("ci-rejected", {"nonce": intent["nonce"], "status": status}), read_token, gh=gh)
                    rejection_recorded = True
                raise
            def post_owned(r, n, body):
                nonlocal owned_event
                # The trusted helper calls this only after proving the exact new
                # label event belongs to this gate writer. Keep proof if POST fails.
                owned_event = helper.records(body, "ci-owned")[0]["event"]
                post_comment(r, n, body, read_token, gh=gh)
            helper.record_ci_ownership(repo, number, sha, before, writer, get_pages, post_owned, intent=intent)
            fresh = list_comment_records(repo, number, read_token, gh=gh)
            if not current_ready_head(repo, number, sha, read_token, gh=gh) or readiness_blocked(repo, number, sha, fresh, read_token, gh=gh):
                if owned_event:
                    post_comment(repo, number, helper.marker("ci-invalidated", {"head": sha, "event": owned_event, **({"nonce": intent["nonce"]} if intent else {})}), read_token, gh=gh)
                    helper.rollback_ci_event(repo, number, owned_event, get_pages,
                        lambda r, n: gh(["api", "-X", "DELETE", f"repos/{r}/issues/{n}/labels/ci:full"], read_token))
                emit({"action": "paused-findings", "pr_number": number, "head_sha": sha})
                return {"action": "paused-findings", "verdict": "READY"}
            post_comment(repo, number, acted_comment_body(sha, "READY"), pat, gh=gh)
            log(f"labeled PR #{number} {CI_FULL_LABEL}")
        except (OSError, subprocess.CalledProcessError, ValueError, KeyError):
            notice("failed to verify READY ownership or final pause state; no terminal READY")
            if owned_event:
                try:
                    if helper.label_event_id(get_pages(f"repos/{repo}/issues/{number}/events")) == owned_event:
                        try:
                            post_comment(repo, number, helper.marker("ci-invalidated", {"head": sha, "event": owned_event, **({"nonce": intent["nonce"]} if intent else {})}), read_token, gh=gh)
                        except (OSError, subprocess.CalledProcessError, ValueError):
                            notice("READY recovery receipt failed; a later retry may need explicit human approval")
                        gh(["api", "-X", "DELETE", f"repos/{repo}/issues/{number}/labels/ci:full"], read_token)
                except (OSError, subprocess.CalledProcessError, ValueError):
                    notice("READY cleanup could not be verified; inspect ci:full manually")
            elif rejection_recorded:
                notice("READY label POST was rejected; a later READY can safely retry")
            elif label_attempted:
                notice("READY label ownership could not be established; inspect ci:full manually")
            return {"action": "skip-readiness", "verdict": "READY"}
    elif action == "mediate" and number:
        try:
            post_comment(repo, number, acted_comment_body(sha, "MEDIATE"), pat, gh=gh)
        except (OSError, subprocess.CalledProcessError):
            notice("failed to post MEDIATE marker")
        if not dispatch_workflow(repo, MEDIATE_WORKFLOW, default_branch, {"pr_number": number}, pat, gh=gh):
            notice(f"{MEDIATE_WORKFLOW} dispatch failed; stuck-thread-watch may not be on the default branch yet")
        else:
            log(f"handed PR #{number} to {MEDIATE_WORKFLOW}")
    emit({"action": action, "pr_number": number, "head_sha": sha, "verdict": decision["verdict"]})
    return decision


def run_fallback(
    repo: str, number: str, sha: str, pat: str, read_token: str, default_branch: str,
    *, gh: GhCall = _gh, day: str | None = None,
) -> dict[str, str]:
    # Compatibility for a pre-rollout queued workflow: no reads, writes or dispatch.
    out = {"action": "ignored-fallback"}
    emit(out)
    return out


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    mode = os.environ.get("CODEX_GATE_MODE") or (args[0] if args else "")
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    pat = (os.environ.get("CODEX_TRIGGER_PAT") or "").strip()
    read_token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or pat).strip()
    default_branch = safe_ref(os.environ.get("DEFAULT_BRANCH") or "master") or "master"
    if mode not in {"request", "verdict", "fallback"} or not repo or (mode != "fallback" and not event_path):
        emit({"action": "skip", "proceed": "false"}); return 0
    if mode == "fallback":
        run_fallback(repo, os.environ.get("PR_NUMBER", ""), os.environ.get("HEAD_SHA", ""), pat, read_token, default_branch)
        return 0
    try: event = _load_event(event_path)
    except (OSError, ValueError, json.JSONDecodeError):
        emit({"action": "skip", "proceed": "false"}); return 0
    if mode == "request": run_request(event, repo, pat, read_token)
    else: run_verdict(event, repo, pat, read_token, default_branch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
