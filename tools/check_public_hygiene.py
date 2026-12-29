#!/usr/bin/env python3
"""Public-facing documentation hygiene checker for Recursion.

Pure standard library, 7-bit ASCII, deterministic, zero network calls.
Run from the repository root:

    python -X utf8 -B tools/check_public_hygiene.py
    python -X utf8 -B tools/check_public_hygiene.py --rev HEAD --json
    python -X utf8 -B tools/check_public_hygiene.py --paths docs/BETA-INSTALL.md
"""

from __future__ import annotations

import argparse, html.entities, json, os, posixpath, re, shutil, stat, subprocess, sys
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]

DEFAULT_PUBLIC_DOCS: tuple[str, ...] = (
    "CHANGELOG.md", "CODE_OF_CONDUCT.md", "CONTRIBUTING.md", "LICENSE", "NOTICE", "SECURITY.md",
    "conformance/README.md", "desktop/README.md", "docs/ARCHITECTURE.md",
    "docs/BETA-DEMO-WALKTHROUGH.md", "docs/BETA-INSTALL.md", "docs/README.md",
    "docs/several-machines.md", "eval/README.md", "native/README.md",
)

_BOMS: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xfe\x00\x00", "utf-32-le"), (b"\x00\x00\xfe\xff", "utf-32-be"),
    (b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"),
)

_GIT_REPO_ENV_VARS = frozenset({
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_SUPER_PREFIX",
})

_HOST_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/]Users[\\/]"
    r"|(?:file://|(?<![A-Za-z0-9/]))/(?:Users|home)/[A-Za-z0-9._-]+(?:/|(?![A-Za-z0-9._-]))"
    r"|\bwsl(?:\.exe)?\s+-d\b"
    r"|(?<![A-Za-z0-9._])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\."
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![0-9]|\.[0-9]))",
    re.IGNORECASE,
)

# Split internal-tracker and private-repo tokens to avoid embedding raw literals.
_INTERNAL_JARGON_RE = re.compile(
    r"(?:\bEntry\s+\d{3}\b"
    r"|\bM\d{2,3}\b"
    r"|\bPRRT" + r"_kw[A-Za-z0-9_-]*"
    r"|\bsw-" + r"push\d+\b"
    r"|\bliaison-" + r"alignment\b"
    r"|\bcsl-" + r"research\b"
    r"|\bCSL" + r"-\d+\b"
    r"|\bW3\.\d+[a-z]?\b)",
    re.IGNORECASE,
)

_FENCE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")
_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_MD_DEST_TOKEN_RE = re.compile(
    r"\\([!\"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])"
    r"|&(#[0-9]{1,7};|#[Xx][0-9A-Fa-f]{1,6};|[A-Za-z][A-Za-z0-9]{1,31};)"
)
_ATX_HEADING_RE = re.compile(r"^[ ]{0,3}#{1,6}(?:[ \t]|$)")
_THEMATIC_OR_SETEXT_RE = re.compile(
    r"^[ ]{0,3}(?:\*(?:[ \t]*\*){2,}|-(?:[ \t]*-){2,}|_(?:[ \t]*_){2,}|=+|-+)[ \t]*$"
)
_LIST_INTERRUPT_RE = re.compile(r"^[ ]{0,3}(?:[-+*]|0{0,8}1[.)])[ \t]+\S")
_HTML_INTERRUPT_RE = re.compile(r"^[ ]{0,3}(?:<!--|<\?|<![A-Za-z]|<!\[CDATA\[)")
_MAX_SYMLINK_HOPS = 16


class GitError(Exception):
    """Raised when git cannot read the requested commit or tree."""


class Violation(NamedTuple):
    path: str
    line: int
    code: str
    detail: str

    def to_dict(self) -> dict[str, object]:
        return {"path": self.path, "line": self.line, "code": self.code, "detail": self.detail}


def _git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k.upper() not in _GIT_REPO_ENV_VARS}


def _run_git(root: Path, args: list[str], *, stdin: bytes | None = None) -> bytes:
    safe_dir = root.resolve().as_posix()
    cmd = [
        "git", "--no-optional-locks", "-c", "core.longpaths=true",
        "-c", "core.quotePath=false", "-c", f"safe.directory={safe_dir}", *args,
    ]
    try:
        proc = subprocess.run(
            cmd, cwd=root, env=_git_env(), input=stdin,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=30,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise GitError(f"git command unavailable or timed out: {exc}") from exc
    if proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} exited {proc.returncode}"
        raise GitError(msg)
    return proc.stdout


def _resolve_commit(root: Path, rev: str) -> str:
    if not rev or rev.startswith("-"):
        raise GitError("commit revision must be non-empty and must not start with '-'")
    if not (root / ".git").exists():
        raise GitError(f"{root} is not a git repository root")
    return _run_git(root, ["rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"]).decode("ascii", "replace").strip()


def _commit_tree_index(root: Path, commit: str) -> tuple[dict[str, str], set[str], dict[str, str]]:
    raw = _run_git(root, ["ls-tree", "-r", "-z", "--full-tree", commit])
    blobs, symlinks, dirs = {}, {}, {""}
    for rec in raw.split(b"\0"):
        if not rec: continue
        meta, _, raw_path = rec.partition(b"\t")
        parts = meta.split(b" ")
        if len(parts) != 3 or parts[1] != b"blob": continue
        mode, oid, rel = parts[0], parts[2].decode("ascii"), raw_path.decode("utf-8", "surrogateescape")
        (symlinks if mode == b"120000" else blobs)[rel] = oid
        parent = posixpath.dirname(rel)
        while parent and parent not in dirs:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
    return blobs, dirs, symlinks


def _read_commit_blobs(root: Path, oids: list[tuple[str, str]]) -> dict[str, bytes]:
    if not oids: return {}
    batch = _run_git(root, ["cat-file", "--batch"], stdin="".join(f"{oid}\n" for _r, oid in oids).encode("ascii"))
    out, pos = {}, 0
    for rel, _oid in oids:
        end = batch.index(b"\n", pos)
        size = int(batch[pos:end].split(b" ")[2])
        out[rel] = batch[end + 1:end + 1 + size]
        pos = end + 2 + size
    return out


def _split_path_parts(raw: str, *, normalize_sep: bool) -> list[str]:
    norm = raw.replace("\\", "/") if normalize_sep else raw
    parts = [p for p in norm.split("/") if p]
    if norm.endswith("/"):
        parts.append(".")
    return parts


def _resolve_commit_path(
    rel: str, blobs: dict[str, str], dirs: set[str], symlinks: dict[str, str], sym_targets: dict[str, str],
) -> tuple[str | None, str]:
    """Resolve a repo-relative commit path sequentially with POSIX symlink semantics."""
    if "\x00" in rel or rel.startswith(("/", "\\")) or _DRIVE_RE.match(rel):
        return None, "path_escape"
    queue = _split_path_parts(rel, normalize_sep=True)
    if any(_DRIVE_RE.match(p) for p in queue):
        return None, "path_escape"
    resolved: list[str] = []
    hops = 0
    while queue:
        comp = queue.pop(0)
        if comp == ".":
            continue
        if comp == "..":
            if not resolved: return None, "path_escape"
            resolved.pop()
            continue
        resolved.append(comp)
        cur = "/".join(resolved)
        if cur in symlinks:
            hops += 1
            if hops > _MAX_SYMLINK_HOPS: return None, "broken_link"
            raw_target = sym_targets.get(cur, "")
            if "\x00" in raw_target or not raw_target or raw_target.startswith(("/", "\\")) or _DRIVE_RE.match(raw_target):
                return None, "path_escape"
            resolved.pop()
            t_parts = _split_path_parts(raw_target, normalize_sep=False)
            if any(_DRIVE_RE.match(p) for p in t_parts):
                return None, "path_escape"
            queue = t_parts + queue
        elif queue and cur not in dirs:
            return None, "missing"
    final = "/".join(resolved)
    if not final: return "", "dir"
    if final in blobs: return final, "blob"
    if final in dirs: return final, "dir"
    return None, "missing"


def _normalize_rel_path(raw_path: str) -> str | None:
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned or "\x00" in cleaned or cleaned.startswith("/") or _DRIVE_RE.match(cleaned): return None
    norm = posixpath.normpath(cleaned)
    return None if norm in ("", ".", "..") or norm.startswith("../") else norm


def _is_autocrlf_clean_checkout(root: Path, rel: str, raw: bytes) -> bool:
    if os.name != "nt" or not (root / ".git").exists() or shutil.which("git") is None: return False
    try:
        if _run_git(root, ["config", "--default", "false", "--get", "core.autocrlf"]).strip().lower() != b"true": return False
        if not _run_git(root, ["ls-tree", "--name-only", "HEAD", "--", rel]).strip(): return False
        if _run_git(root, ["status", "--porcelain", "--", rel]).strip(): return False
        blob = _run_git(root, ["show", f"HEAD:{rel}"])
    except GitError: return False
    return b"\r" not in blob and raw == blob.replace(b"\n", b"\r\n")


def _mask_inline_code(text: str) -> str:
    """Replace CommonMark inline code spans (honoring escaped openers) in strict O(N) time."""
    if "`" not in text: return text
    runs: list[tuple[int, int, bool]] = []
    i, n, bs = 0, len(text), 0
    while i < n:
        ch = text[i]
        if ch == "\\": bs += 1; i += 1
        elif ch == "`":
            s = i
            while i < n and text[i] == "`": i += 1
            runs.append((s, i, (bs & 1) == 1))
            bs = 0
        else: bs = 0; i += 1
    by_len: dict[int, list[int]] = {}
    for idx, (s, e, _esc) in enumerate(runs): by_len.setdefault(e - s, []).append(idx)
    cursors = {k: 0 for k in by_len}
    out, pos, r_idx, total = [], 0, 0, len(runs)
    while r_idx < total:
        s, e, escaped = runs[r_idx]
        if escaped: r_idx += 1; continue
        lst, c = by_len[e - s], cursors[e - s]
        while c < len(lst) and lst[c] <= r_idx: c += 1
        cursors[e - s] = c
        if c < len(lst):
            out.append(text[pos:s])
            end_pos = runs[lst[c]][1]
            out.append("".join("\n" if ch == "\n" else " " for ch in text[s:end_pos]))
            pos = end_pos
            r_idx = lst[c] + 1
        else: r_idx += 1
    out.append(text[pos:])
    return "".join(out)


def _extract_dest_with_end(inner: str) -> tuple[str | None, int]:
    i, n = 0, len(inner)
    while i < n and inner[i] in " \t\n": i += 1
    if i >= n: return None, i
    if inner[i] == "<":
        j = i + 1
        while j < n:
            if inner[j] == "\\" and j + 1 < n: j += 2; continue
            if inner[j] in "<\n": return None, j
            if inner[j] == ">": return inner[i + 1:j], j + 1
            j += 1
        return None, j
    j = i
    while j < n:
        if inner[j] == "\\" and j + 1 < n: j += 2; continue
        if inner[j] in " \t\n": break
        j += 1
    return (inner[i:j] or None), j


def _extract_dest(inner: str) -> str | None:
    return _extract_dest_with_end(inner)[0]


_BLOCK_FIRST_CHARS = frozenset("#>~`*-_=+01<")
_NON_PARA_FIRST_CHARS = frozenset("#*-_=<")
_LIST_FIRST_CHARS = frozenset("-+*01")


def _is_fence_opener(line: str) -> tuple[str, int] | None:
    fm = _FENCE_RE.match(line)
    if fm is None:
        return None
    mk = fm.group(1)
    if mk[0] == "~" or "`" not in line[fm.end():]:
        return mk[0], len(mk)
    return None


def _strip_blockquotes(line: str) -> tuple[int, int, str]:
    """Strip CommonMark blockquote prefixes, returning (depth, start_col, inner)."""
    depth, i, col, extra, n = 0, 0, 0, 0, len(line)
    while i < n:
        sp, c, j = extra, col + extra, i
        while j < n and sp <= 3:
            if line[j] == " ": sp += 1; c += 1; j += 1
            elif line[j] == "\t": step = 4 - (c % 4); sp += step; c += step; j += 1
            else: break
        if sp > 3 or j >= n or line[j] != ">": break
        depth += 1; col = c + 1; i = j + 1; extra = 0
        if i < n and line[i] == " ": col += 1; i += 1
        elif i < n and line[i] == "\t":
            pad = 4 - (col % 4)
            col += 1; i += 1; extra = pad - 1
    return depth, col, (" " * extra + line[i:]) if extra else line[i:]


def _leading_indent(line: str, start_col: int = 0) -> tuple[int, int]:
    """Return (indent_columns, first_non_ws_index) with CommonMark 4-column tab stops."""
    indent, col, i, n = 0, start_col, 0, len(line)
    while i < n:
        if line[i] == " ": indent += 1; col += 1; i += 1
        elif line[i] == "\t": step = 4 - (col % 4); indent += step; col += step; i += 1
        else: break
    return indent, i


def _is_block_interrupt(line: str, start_col: int = 0) -> bool:
    indent, pos = _leading_indent(line, start_col)
    if pos >= len(line): return True
    if indent > 3: return False
    body = line[pos:]
    ch = body[0]
    if ch not in _BLOCK_FIRST_CHARS: return False
    if ch in "`~": return _is_fence_opener(body) is not None
    if ch == "#": return _ATX_HEADING_RE.match(body) is not None
    if ch == ">": return True
    if ch == "<": return _HTML_INTERRUPT_RE.match(body) is not None
    if ch in "*-_=" and _THEMATIC_OR_SETEXT_RE.match(body) is not None: return True
    return ch in _LIST_FIRST_CHARS and _LIST_INTERRUPT_RE.match(body) is not None


def _match_ref_def_lines(
    parsed: list[tuple[int, int, str]], idx: int, no_close_before: dict[tuple[int, str], int],
) -> tuple[str | None, int]:
    """Match a single-line or multiline CommonMark link reference definition in strict O(N) time."""
    base_bq, base_col, line = parsed[idx]
    indent, pos = _leading_indent(line, base_col)
    if indent > 3 or pos >= len(line) or line[pos] != "[": return None, idx
    stripped = line[pos:]
    i, n = 1, len(stripped)
    while i < n:
        if stripped[i] == "\\" and i + 1 < n: i += 2; continue
        if stripped[i] == "[": return None, idx
        if stripped[i] == "]": break
        i += 1
    if i >= n - 1 or stripped[i + 1] != ":": return None, idx
    dest_idx, rest = idx, stripped[i + 2:]
    dest, end_pos = _extract_dest_with_end(rest)
    if dest is None:
        if rest.strip() or idx + 1 >= len(parsed): return None, idx
        nbq, ncol, nline = parsed[idx + 1]
        if nbq != base_bq or _is_block_interrupt(nline, ncol): return None, idx
        dest_idx, rest = idx + 1, nline
        dest, end_pos = _extract_dest_with_end(rest)
        if dest is None: return None, idx
    tail = rest[end_pos:].strip()
    if not tail: return dest, dest_idx + 1
    close_ch = {'"': '"', "'": "'", "(": ")"}.get(tail[0])
    if close_ch is None or dest_idx < no_close_before.get((base_bq, close_ch), -1): return None, idx
    cur_idx, seg = dest_idx, tail[1:]
    while True:
        if close_ch in seg or (close_ch == ")" and "(" in seg):
            j, m = 0, len(seg)
            while j < m:
                if seg[j] == "\\" and j + 1 < m: j += 2; continue
                if close_ch == ")" and seg[j] == "(": return None, idx
                if seg[j] == close_ch:
                    return (dest, cur_idx + 1) if not seg[j + 1:].strip() else (None, idx)
                j += 1
        cur_idx += 1
        if cur_idx >= len(parsed) or parsed[cur_idx][0] != base_bq or _is_block_interrupt(parsed[cur_idx][2], parsed[cur_idx][1]):
            no_close_before[(base_bq, close_ch)] = max(no_close_before.get((base_bq, close_ch), -1), cur_idx)
            return None, idx
        seg = parsed[cur_idx][2]


def _match_parens(text: str) -> dict[int, int]:
    """Build strict O(N) open->close parenthesis map skipping backslash escapes and valid <...> spans."""
    angle_end: dict[int, int] = {}
    open_lt: int | None = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n: i += 2; continue
        if ch == "<": open_lt = i
        elif ch == "\n": open_lt = None
        elif ch == ">" and open_lt is not None: angle_end[open_lt] = i; open_lt = None
        i += 1
    matches: dict[int, int] = {}
    stack: list[int] = []
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n: i += 2; continue
        if ch == "<" and stack and i in angle_end: i = angle_end[i] + 1; continue
        if ch == "(": stack.append(i)
        elif ch == ")" and stack: matches[stack.pop()] = i
        i += 1
    return matches


def _extract_paragraph_links(para_lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Extract inline Markdown links from a paragraph in strict O(N) time."""
    if not para_lines: return []
    raw_para = "\n".join(ln for _no, ln in para_lines)
    if "(" not in raw_para or "[" not in raw_para: return []
    masked = _mask_inline_code(raw_para)
    paren_match = _match_parens(masked)
    if not paren_match: return []
    line_nos = [no for no, _ in para_lines]
    starts, pos = [0], 0
    for _no, ln in para_lines[:-1]:
        pos += len(ln) + 1
        starts.append(pos)

    def _lineno_at(offset: int) -> int:
        lo, hi = 0, len(starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if starts[mid] <= offset: lo = mid
            else: hi = mid - 1
        return line_nos[lo]

    links: list[tuple[int, str]] = []
    brackets: list[int] = []
    i, n = 0, len(masked)
    while i < n:
        ch = masked[i]
        if ch == "\\" and i + 1 < n: i += 2; continue
        if ch == "[": brackets.append(i); i += 1; continue
        if ch == "]":
            if brackets:
                brackets.pop()
                if i + 1 < n and masked[i + 1] == "(":
                    close_idx = paren_match.get(i + 1)
                    if close_idx is not None:
                        if (dest := _extract_dest(masked[i + 2:close_idx])) is not None:
                            links.append((_lineno_at(i + 2), dest))
                        i = close_idx + 1
                        continue
            i += 1
            continue
        i += 1
    return links


def _iter_markdown_links(text: str) -> list[tuple[int, str]]:
    """Extract inline and reference links outside fenced and indented code blocks."""
    results: list[tuple[int, str]] = []
    para_lines: list[tuple[int, str]] = []
    fence_char, fence_len, fence_bq, in_para, para_bq = "", 0, 0, False, -1
    no_close_before: dict[tuple[int, str], int] = {}

    def _flush() -> None:
        nonlocal in_para, para_bq
        if para_lines:
            results.extend(_extract_paragraph_links(para_lines))
            para_lines.clear()
        in_para, para_bq = False, -1

    parsed = [_strip_blockquotes(ln) for ln in text.splitlines()]
    idx, total_lines = 0, len(parsed)
    while idx < total_lines:
        lineno = idx + 1
        bq_depth, start_col, inner = parsed[idx]
        indent, pos = _leading_indent(inner, start_col)
        is_blank = pos >= len(inner)
        body = "" if is_blank else inner[pos:]
        if fence_char:
            if bq_depth < fence_bq:
                fence_char, fence_len, fence_bq = "", 0, 0
            else:
                if bq_depth == fence_bq and indent <= 3 and not is_blank and (cm := _FENCE_RE.match(body)) is not None:
                    mk = cm.group(1)
                    if mk[0] == fence_char and len(mk) >= fence_len and not body[cm.end():].strip():
                        fence_char, fence_len, fence_bq = "", 0, 0
                idx += 1
                continue
        if is_blank:
            _flush(); idx += 1; continue
        if in_para and bq_depth > para_bq:
            _flush()
        ch = body[0]
        if indent <= 3 and ch in "`~" and (fence := _is_fence_opener(body)) is not None:
            _flush(); fence_char, fence_len, fence_bq = fence[0], fence[1], bq_depth; idx += 1; continue
        if not in_para and indent >= 4:
            idx += 1; continue
        if not in_para and indent <= 3 and ch == "[":
            ref_dest, next_idx = _match_ref_def_lines(parsed, idx, no_close_before)
            if ref_dest is not None:
                _flush(); results.append((lineno, ref_dest)); idx = next_idx; continue
        if indent <= 3:
            if ch in _NON_PARA_FIRST_CHARS and (
                (ch == "#" and _ATX_HEADING_RE.match(body) is not None)
                or (ch in "*-_=" and _THEMATIC_OR_SETEXT_RE.match(body) is not None)
                or (ch == "<" and _HTML_INTERRUPT_RE.match(body) is not None)
            ):
                _flush(); results.extend(_extract_paragraph_links([(lineno, body)])); idx += 1; continue
            if ch in _LIST_FIRST_CHARS and in_para and _LIST_INTERRUPT_RE.match(body) is not None:
                _flush()
        if not in_para: para_bq = bq_depth
        para_lines.append((lineno, inner)); in_para = True; idx += 1
    _flush()
    return results


def _resolve_worktree_path(root_resolved: Path, raw_joined: str) -> tuple[Path | None, str]:
    """Resolve a repo-relative working-tree path sequentially with POSIX symlink semantics."""
    if "\x00" in raw_joined or raw_joined.startswith(("/", "\\")) or _DRIVE_RE.match(raw_joined):
        return None, "path_escape"
    is_nt = os.name == "nt"
    queue = _split_path_parts(raw_joined, normalize_sep=is_nt)
    if any(_DRIVE_RE.match(p) for p in queue):
        return None, "path_escape"
    cur_parts: list[str] = []
    hops = 0
    while queue:
        comp = queue.pop(0)
        if comp == ".":
            continue
        if comp == "..":
            if not cur_parts: return None, "path_escape"
            cur_parts.pop()
            continue
        if _DRIVE_RE.match(comp):
            return None, "path_escape"
        if is_nt and ":" in comp:
            return None, "invalid"
        cand = root_resolved.joinpath(*cur_parts, comp)
        try:
            st = os.lstat(cand)
        except FileNotFoundError:
            return None, "missing"
        except (OSError, ValueError):
            return None, "invalid"
        if stat.S_ISLNK(st.st_mode) or (is_nt and getattr(st, "st_reparse_tag", 0) != 0):
            hops += 1
            if hops > _MAX_SYMLINK_HOPS: return None, "broken_link"
            try:
                raw_target = os.readlink(cand)
            except OSError:
                return None, "invalid"
            if "\x00" in raw_target or not raw_target or raw_target.startswith(("/", "\\")) or _DRIVE_RE.match(raw_target):
                return None, "path_escape"
            t_parts = _split_path_parts(raw_target, normalize_sep=is_nt)
            if any(_DRIVE_RE.match(p) for p in t_parts):
                return None, "path_escape"
            queue = t_parts + queue
            continue
        if queue and not stat.S_ISDIR(st.st_mode):
            return None, "missing"
        cur_parts.append(comp)
    final = root_resolved.joinpath(*cur_parts)
    try:
        resolved = final.resolve()
    except (OSError, ValueError):
        return None, "invalid"
    if not resolved.is_relative_to(root_resolved) or not resolved.exists():
        return None, "missing"
    return resolved, "ok"


def _decode_md_dest(dest: str) -> str:
    """Single-pass CommonMark backslash-escape and HTML5 character-reference decoder."""
    def _sub(m: re.Match[str]) -> str:
        if (esc := m.group(1)) is not None: return esc
        ent = m.group(2)
        if ent.startswith("#"):
            val = int(ent[2:-1], 16) if ent[1] in "xX" else int(ent[1:-1], 10)
            return "\ufffd" if val == 0 or val > 0x10FFFF or 0xD800 <= val <= 0xDFFF else chr(val)
        return html.entities.html5.get(ent, m.group(0))
    return _MD_DEST_TOKEN_RE.sub(_sub, dest)


def _check_dest_prefix(cand: str, orig: str, rel: str, lineno: int) -> tuple[Violation | None, bool]:
    if not cand or cand.startswith("#"): return None, True
    if cand.startswith(("//", "\\\\")):
        return Violation(rel, lineno, "broken_link", f"UNC or scheme-relative link not allowed: {orig}"), True
    if _DRIVE_RE.match(cand):
        return Violation(rel, lineno, "broken_link", f"drive-letter link not allowed: {orig}"), True
    if _URI_SCHEME_RE.match(cand):
        if cand.lower().startswith("file:"):
            return Violation(rel, lineno, "broken_link", f"file URI link not allowed: {orig}"), True
        return None, True
    return None, False


def _validate_link_dest(
    rel: str, lineno: int, dest: str, root: Path, root_resolved: Path, rel_dir: str,
    *, commit_blobs: dict[str, str] | None, commit_dirs: set[str] | None,
    commit_symlinks: dict[str, str] | None, sym_targets: dict[str, str] | None,
) -> Violation | None:
    if not dest: return None
    if "\x00" in dest:
        return Violation(rel, lineno, "broken_link", "NUL byte in link destination")
    vio, done = _check_dest_prefix(dest, dest, rel, lineno)
    if done: return vio
    unescaped = _decode_md_dest(dest)
    vio, done = _check_dest_prefix(unescaped, dest, rel, lineno)
    if done: return vio
    raw_part = unescaped.partition("#")[0].partition("?")[0]
    if not raw_part: return None
    target_part = unquote(raw_part)
    if "\x00" in target_part:
        return Violation(rel, lineno, "broken_link", "encoded NUL byte in link destination")
    if target_part.startswith(("/", "\\")) or _DRIVE_RE.match(target_part):
        return Violation(rel, lineno, "broken_link", f"rooted or drive-letter link not allowed: {dest}")
    norm_part = target_part.replace("\\", "/")
    norm_dest = posixpath.normpath(norm_part)
    if (norm_dest.startswith(("/", "//")) or _DRIVE_RE.match(norm_dest)
            or any(_DRIVE_RE.match(seg) for seg in norm_part.split("/"))):
        return Violation(rel, lineno, "broken_link", f"rooted, UNC, or drive-letter link not allowed: {dest}")
    raw_joined = f"{rel_dir}/{norm_part}" if rel_dir else norm_part
    joined = posixpath.normpath(raw_joined)
    if joined == ".." or joined.startswith("../"):
        return Violation(rel, lineno, "broken_link", f"link escapes repository root: {dest}")
    if joined.startswith(("/", "//")) or _DRIVE_RE.match(joined):
        return Violation(rel, lineno, "broken_link", f"rooted, UNC, or drive-letter link not allowed: {dest}")
    if commit_blobs is not None and commit_dirs is not None:
        _res, status = _resolve_commit_path(
            raw_joined, commit_blobs, commit_dirs, commit_symlinks or {}, sym_targets or {},
        )
        if status == "path_escape":
            return Violation(rel, lineno, "broken_link", f"symlink link target escapes repository root: {dest}")
        if status not in ("blob", "dir"):
            return Violation(rel, lineno, "broken_link", f"unresolved link target: {dest}")
        return None
    _target_path, status = _resolve_worktree_path(root_resolved, raw_joined)
    if status == "path_escape":
        return Violation(rel, lineno, "broken_link", f"symlink link target escapes repository root: {dest}")
    if status == "invalid":
        return Violation(rel, lineno, "broken_link", f"invalid link target: {dest}")
    if status != "ok":
        return Violation(rel, lineno, "broken_link", f"unresolved link target: {dest}")
    return None


def check_document_bytes(
    rel: str, raw: bytes, root: Path, *, from_commit: bool = False,
    commit_blobs: dict[str, str] | None = None, commit_dirs: set[str] | None = None,
    commit_symlinks: dict[str, str] | None = None, sym_targets: dict[str, str] | None = None,
) -> list[Violation]:
    """Run all public hygiene checks against raw document bytes."""
    if not raw:
        return [Violation(rel, 1, "empty_file", "document is empty")]
    violations: list[Violation] = []
    body = raw
    for bom, codec in _BOMS:
        if body.startswith(bom):
            violations.append(Violation(rel, 1, "bom", f"unexpected {codec} byte-order mark"))
            body = body[len(bom):]
            break
    if b"\r" in body:
        bare_cr = bool(re.search(rb"\r(?!\n)", body))
        if from_commit or bare_cr or not _is_autocrlf_clean_checkout(root, rel, raw):
            for idx, raw_line in enumerate(body.split(b"\n"), 1):
                if b"\r" in raw_line:
                    violations.append(Violation(rel, idx, "crlf_or_cr", "carriage return found (LF required)"))
                    break
    norm = body.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    if not norm.endswith(b"\n"):
        violations.append(Violation(rel, max(1, norm.count(b"\n") + 1), "missing_trailing_lf", "file must end with a trailing LF"))
    raw_lines = norm.split(b"\n")[:-1] if norm.endswith(b"\n") else norm.split(b"\n")
    for idx, raw_line in enumerate(raw_lines, 1):
        if not raw_line.isascii():
            violations.append(Violation(rel, idx, "non_ascii", "non-ASCII byte present"))
        if any((b < 0x20 and b != 0x09) or b == 0x7F for b in raw_line):
            violations.append(Violation(rel, idx, "control_char", "non-printable ASCII control character"))
    text = norm.decode("utf-8", "replace")
    for idx, line in enumerate(text.splitlines(), 1):
        if line != line.rstrip(" \t"):
            violations.append(Violation(rel, idx, "trailing_whitespace", "trailing whitespace at end of line"))
        for host_m in _HOST_PATH_RE.finditer(line):
            violations.append(Violation(rel, idx, "local_host_path", f"local host path or private IP: {host_m.group(0)}"))
        for jargon_m in _INTERNAL_JARGON_RE.finditer(line):
            violations.append(Violation(rel, idx, "internal_jargon", f"internal process token: {jargon_m.group(0)}"))
    if rel.lower().endswith(".md"):
        root_resolved, rel_dir = root.resolve(), posixpath.dirname(rel)
        for lineno, dest in _iter_markdown_links(text):
            if (vio := _validate_link_dest(
                rel, lineno, dest, root, root_resolved, rel_dir,
                commit_blobs=commit_blobs, commit_dirs=commit_dirs,
                commit_symlinks=commit_symlinks, sym_targets=sym_targets,
            )) is not None:
                violations.append(vio)
    return violations


def run_check(root: Path, paths: list[str] | None = None, *, rev: str | None = None) -> dict[str, object]:
    """Check selected public documents in working tree or git revision."""
    raw_paths = list(DEFAULT_PUBLIC_DOCS) if paths is None else list(paths)
    violations: list[Violation] = []
    checked, seen = [], set()
    for item in raw_paths:
        norm = _normalize_rel_path(item)
        if norm is None:
            violations.append(Violation(item, 0, "path_escape", "path must be relative and stay inside root"))
        elif norm not in seen:
            seen.add(norm)
            checked.append(norm)
    checked.sort()

    resolved_commit: str | None = None
    if rev is not None:
        resolved_commit = _resolve_commit(root, rev)
        commit_blobs, commit_dirs, commit_symlinks = _commit_tree_index(root, resolved_commit)
        sym_targets = {
            k: v.decode("utf-8", "surrogateescape")
            for k, v in _read_commit_blobs(root, list(commit_symlinks.items())).items()
        }
        present_oids: list[tuple[str, str]] = []
        for rel in checked:
            resolved_rel, status = _resolve_commit_path(rel, commit_blobs, commit_dirs, commit_symlinks, sym_targets)
            if status == "path_escape":
                violations.append(Violation(rel, 0, "path_escape", "symlink escapes repository root"))
            elif status == "blob" and resolved_rel is not None:
                present_oids.append((rel, commit_blobs[resolved_rel]))
            else:
                violations.append(Violation(rel, 0, "missing_file", f"not present in commit {resolved_commit}"))
        blob_map = _read_commit_blobs(root, present_oids)
        for rel, _oid in present_oids:
            violations.extend(
                check_document_bytes(
                    rel, blob_map[rel], root, from_commit=True,
                    commit_blobs=commit_blobs, commit_dirs=commit_dirs,
                    commit_symlinks=commit_symlinks, sym_targets=sym_targets,
                ),
            )
    else:
        root_resolved = root.resolve()
        for rel in checked:
            full = root / rel
            try: resolved = full.resolve()
            except (OSError, ValueError) as exc:
                violations.append(Violation(rel, 0, "missing_file", f"unreadable path: {type(exc).__name__}"))
                continue
            if not resolved.is_relative_to(root_resolved):
                violations.append(Violation(rel, 0, "path_escape", "symlink escapes repository root"))
                continue
            if not full.is_file():
                violations.append(Violation(rel, 0, "missing_file", "file does not exist"))
                continue
            try: raw = full.read_bytes()
            except OSError as exc:
                violations.append(Violation(rel, 0, "missing_file", f"read failed: {type(exc).__name__}"))
                continue
            violations.extend(check_document_bytes(rel, raw, root, from_commit=False))

    violations.sort(key=lambda v: (v.path, v.line, v.code, v.detail))
    return {
        "checked_count": len(checked), "checked_paths": checked, "ok": not violations,
        "rev": resolved_commit, "root": root.resolve().as_posix(),
        "violation_count": len(violations), "violations": [v.to_dict() for v in violations],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check public-facing documents for hygiene violations.")
    parser.add_argument("--root", type=Path, default=ROOT, help="repository root directory")
    parser.add_argument("--rev", metavar="COMMIT", help="check committed files at COMMIT instead of working tree")
    parser.add_argument("--paths", nargs="+", metavar="PATH", help="repo-relative document paths to check")
    parser.add_argument("--json", action="store_true", help="emit deterministic JSON report")
    args = parser.parse_args([] if argv is None else argv)

    try:
        report = run_check(args.root, args.paths, rev=args.rev)
    except GitError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif report["ok"]:
        print(f"PASS: public hygiene clean across {report['checked_count']} document(s)")
    else:
        print(f"FAIL: {report['violation_count']} public hygiene violation(s) across {report['checked_count']} document(s)")
        for item in report["violations"]:
            print(f" - {item['path']}:{item['line']}: [{item['code']}] {item['detail']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
