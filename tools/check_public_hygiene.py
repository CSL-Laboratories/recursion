#!/usr/bin/env python3
"""Public-facing documentation hygiene checker for Recursion.

Pure standard library, 7-bit ASCII, deterministic, zero network calls.
Run from the repository root:

    python -X utf8 -B tools/check_public_hygiene.py
    python -X utf8 -B tools/check_public_hygiene.py --rev HEAD --json
    python -X utf8 -B tools/check_public_hygiene.py --paths docs/BETA-INSTALL.md
"""

from __future__ import annotations

import argparse, importlib.util, json, os, posixpath, re, shutil, stat, subprocess, sys
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote


def _load_md():
    path = Path(__file__).resolve().with_name("_public_hygiene_md.py")
    mod = sys.modules.get("_public_hygiene_md")
    if mod is None or Path(getattr(mod, "__file__", "")).resolve() != path:
        spec = importlib.util.spec_from_file_location("_public_hygiene_md", path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules["_public_hygiene_md"] = mod
    return mod


_MD = _load_md()
_decode_md_dest = _MD._decode_md_dest
_iter_markdown_links = _MD._iter_markdown_links
_match_parens = _MD._match_parens
_strip_blockquotes = _MD._strip_blockquotes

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
    "GIT_NAMESPACE", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE", "GIT_REPLACE_REF_BASE",
})

_HOST_PATH_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])[A-Za-z]:[\\/]+Users[\\/]"
    r"|(?:file://(?:localhost)?|(?<![A-Za-z0-9/]))/(?:Users|home)/[A-Za-z0-9._-]+(?:/|(?![A-Za-z0-9._-]))"
    r"|(?<![A-Za-z0-9._/-])(?:/mnt)?/[A-Za-z]/Users/"
    r"|[\\/]{2}wsl(?:\$|\.localhost)[\\/]"
    r"|\bwsl(?:\.exe)?\s+(?:-d|--distribution)\b"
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

_URI_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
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


def _printable(text: object) -> str:
    """One line of printable ASCII, so that no document or path can break or forge a report line."""
    return "".join(c if " " <= c <= "~" else ascii(c)[1:-1] for c in str(text))


def _git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k.upper() not in _GIT_REPO_ENV_VARS}


def _safe_resolve(path: Path, *, strict: bool = True) -> Path | None:
    """Resolve a path while catching cyclic symlinks (RuntimeError on 3.12, OSError on 3.13+)."""
    try:
        return path.resolve(strict=strict)
    except (OSError, RuntimeError, ValueError):
        return None


def _run_git(root: Path, args: list[str], *, stdin: bytes | None = None) -> bytes:
    root_resolved = _safe_resolve(root, strict=True)
    if root_resolved is None or not root_resolved.is_dir():
        raise GitError(f"cannot read repository root: {root}")
    safe_dir = root_resolved.as_posix()
    cmd = [
        # A local refs/replace entry must not stand in for the bytes that were committed.
        "git", "--no-optional-locks", "--no-replace-objects", "-c", "core.longpaths=true",
        "-c", "core.quotePath=false", "-c", f"safe.directory={safe_dir}", *args,
    ]
    try:
        proc = subprocess.run(
            cmd, cwd=root_resolved, env=_git_env(), input=stdin,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False, timeout=30,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:  # ValueError: NUL in an argument
        raise GitError(f"git command unavailable or timed out: {exc}") from exc
    if proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} exited {proc.returncode}"
        raise GitError(msg)
    return proc.stdout


def _resolve_commit(root: Path, rev: str) -> str:
    if not rev or rev.startswith("-"):
        raise GitError("commit revision must be non-empty and must not start with '-'")
    root_resolved = _safe_resolve(root, strict=True)
    if root_resolved is None or not root_resolved.is_dir():
        raise GitError(f"cannot read repository root: {root}")
    try:
        has_git = (root_resolved / ".git").exists()
    except (OSError, RuntimeError, ValueError) as exc:
        raise GitError(f"cannot read repository root: {exc}") from exc
    if not has_git:
        raise GitError(f"{root} is not a git repository root")
    return _run_git(root_resolved, ["rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"]).decode("ascii", "replace").strip()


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
    for rel, oid in oids:
        # An absent or corrupt object yields "<oid> missing" with exit code 0, not a blob header.
        end = batch.find(b"\n", pos)
        header = batch[pos:end].split(b" ") if end >= 0 else []
        if len(header) != 3 or header[1] != b"blob" or not header[2].isdigit():
            raise GitError(f"git object {oid} for {rel!a} is missing or unreadable")
        size = int(header[2])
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


def _derive_commit_dirs(
    commit_blobs: dict[str, str], commit_symlinks: dict[str, str] | None = None,
) -> set[str]:
    dirs = {""}
    for rel in (*commit_blobs, *(commit_symlinks or ())):
        parent = posixpath.dirname(rel)
        while parent and parent not in dirs:
            dirs.add(parent)
            parent = posixpath.dirname(parent)
    return dirs


def _prepare_raw_rel_path(raw_path: str) -> tuple[str | None, str | None]:
    """Validate repo-relative input; return (raw_posix_with_dotdot, lexical_norm) or (None, None)."""
    if type(raw_path) is not str:  # a subclass may clean itself into the name of another file
        return None, None
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned or "\x00" in cleaned or cleaned.startswith("/") or _DRIVE_RE.match(cleaned):
        return None, None
    norm = posixpath.normpath(cleaned)
    if norm in ("", ".", "..") or norm.startswith("../"):
        return None, None
    parts = [p for p in cleaned.split("/") if p and p != "."]
    raw_posix = ("/".join(parts) + ("/" if cleaned.endswith("/") else "")) or norm
    return raw_posix, norm


def _normalize_rel_path(raw_path: str) -> str | None:
    return _prepare_raw_rel_path(raw_path)[1]


def _is_autocrlf_clean_checkout(root: Path, rel: str, raw: bytes) -> bool:
    if os.name != "nt" or shutil.which("git") is None: return False
    try:
        if not (root / ".git").exists(): return False
        if _run_git(root, ["config", "--default", "false", "--get", "core.autocrlf"]).strip().lower() != b"true": return False
        if not _run_git(root, ["ls-tree", "--name-only", "HEAD", "--", rel]).strip(): return False
        if _run_git(root, ["status", "--porcelain", "--", rel]).strip(): return False
        blob = _run_git(root, ["show", f"HEAD:{rel}"])
    except (GitError, OSError, RuntimeError, ValueError): return False
    return b"\r" not in blob and raw == blob.replace(b"\n", b"\r\n")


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
        if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
            return None, "invalid"  # a FIFO, socket or device is never a document or a link target
        if queue and not stat.S_ISDIR(st.st_mode):
            return None, "missing"
        cur_parts.append(comp)
    final = root_resolved.joinpath(*cur_parts)
    try:
        resolved = final.resolve(strict=True)
    except FileNotFoundError:
        return None, "missing"
    except (OSError, RuntimeError, ValueError):
        return None, "invalid"
    if not resolved.is_relative_to(root_resolved):
        return None, "missing"
    return resolved, "ok"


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
    if commit_blobs is not None:
        dirs_idx = commit_dirs if commit_dirs is not None else _derive_commit_dirs(commit_blobs, commit_symlinks)
        _res, status = _resolve_commit_path(
            raw_joined, commit_blobs, dirs_idx, commit_symlinks or {}, sym_targets or {},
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
    check_markdown: bool | None = None,
) -> list[Violation]:
    """Run all public hygiene checks against raw document bytes.

    ``rel`` must be the resolved canonical repo-relative document path; relative links are
    validated against its directory. ``check_markdown`` defaults to whether ``rel`` ends in
    ``.md``; callers pass True when any requested alias of the document ends in ``.md``.
    Supplying ``commit_blobs`` makes the commit index authoritative for every check, so the
    working tree is never consulted.
    """
    if check_markdown is None:
        check_markdown = rel.lower().endswith(".md")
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
        commit_mode = from_commit or commit_blobs is not None
        if commit_mode or bare_cr or not _is_autocrlf_clean_checkout(root, rel, raw):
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
    for idx, line in enumerate(_MD._split_md_lines(text), 1):
        if line != line.rstrip(" \t"):
            violations.append(Violation(rel, idx, "trailing_whitespace", "trailing whitespace at end of line"))
        for host_m in _HOST_PATH_RE.finditer(line):
            violations.append(Violation(rel, idx, "local_host_path", f"local host path or private IP: {host_m.group(0)}"))
        for jargon_m in _INTERNAL_JARGON_RE.finditer(line):
            violations.append(Violation(rel, idx, "internal_jargon", f"internal process token: {jargon_m.group(0)}"))
    if check_markdown:
        if commit_blobs is not None:
            if commit_dirs is None:
                commit_dirs = _derive_commit_dirs(commit_blobs, commit_symlinks)
            root_resolved = root
        else:
            root_resolved = _safe_resolve(root, strict=True)
            if root_resolved is None or not root_resolved.is_dir():
                violations.append(Violation(rel, 0, "missing_file", "unreadable repository root"))
                return violations
        rel_dir = posixpath.dirname(rel)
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
    candidates: list[str] = []
    if not raw_paths:
        violations.append(Violation("", 0, "missing_file", "no document was requested"))
    for item in raw_paths:
        raw_posix, norm = _prepare_raw_rel_path(item)
        if raw_posix is None or norm is None:
            label = item if type(item) is str else ascii(item)
            violations.append(Violation(label, 0, "path_escape", "path must be relative and stay inside root"))
        elif raw_posix not in candidates:
            candidates.append(raw_posix)
    candidates.sort()

    # Unresolvable requests are labelled by their raw path; resolved documents are labelled,
    # deduplicated, and link-checked by their canonical repo-relative path. Markdown eligibility
    # is merged across every requested alias before the single per-document check runs.
    checked: list[str] = []
    checked_seen: set[str] = set()
    md_wanted: dict[str, bool] = {}

    def _want_md(canonical: str, raw_posix: str) -> bool:
        alias_md = raw_posix.lower().endswith(".md") or canonical.lower().endswith(".md")
        first = canonical not in md_wanted
        md_wanted[canonical] = md_wanted.get(canonical, False) or alias_md
        return first

    def _record_checked(label: str) -> bool:
        if label in checked_seen:
            return False
        checked_seen.add(label)
        checked.append(label)
        return True

    resolved_commit: str | None = None
    root_resolved = _safe_resolve(root, strict=True)
    if rev is not None:
        resolved_commit = _resolve_commit(root, rev)
        commit_blobs, commit_dirs, commit_symlinks = _commit_tree_index(root, resolved_commit)
        sym_targets = {
            k: v.decode("utf-8", "surrogateescape")
            for k, v in _read_commit_blobs(root, list(commit_symlinks.items())).items()
        }
        present_oids: list[tuple[str, str]] = []
        for raw_posix in candidates:
            resolved_rel, status = _resolve_commit_path(raw_posix, commit_blobs, commit_dirs, commit_symlinks, sym_targets)
            if status == "path_escape":
                _record_checked(raw_posix)
                violations.append(Violation(raw_posix, 0, "path_escape", "symlink escapes repository root"))
            elif status == "blob" and resolved_rel is not None:
                if _want_md(resolved_rel, raw_posix) and _record_checked(resolved_rel):
                    present_oids.append((resolved_rel, commit_blobs[resolved_rel]))
            else:
                _record_checked(raw_posix)
                violations.append(Violation(raw_posix, 0, "missing_file", f"not present in commit {resolved_commit}"))
        blob_map = _read_commit_blobs(root, present_oids)
        for rel, _oid in present_oids:
            violations.extend(
                check_document_bytes(
                    rel, blob_map[rel], root, from_commit=True,
                    commit_blobs=commit_blobs, commit_dirs=commit_dirs,
                    commit_symlinks=commit_symlinks, sym_targets=sym_targets,
                    check_markdown=md_wanted[rel],
                ),
            )
    elif root_resolved is None or not root_resolved.is_dir():
        for raw_posix in candidates:
            _record_checked(raw_posix)
            violations.append(Violation(raw_posix, 0, "missing_file", "unreadable repository root"))
    else:
        targets: dict[str, Path] = {}
        for raw_posix in candidates:
            target_path, status = _resolve_worktree_path(root_resolved, raw_posix)
            if status == "path_escape":
                _record_checked(raw_posix)
                violations.append(Violation(raw_posix, 0, "path_escape", "symlink escapes repository root"))
                continue
            if status in ("broken_link", "invalid"):
                _record_checked(raw_posix)
                reason = "symlink loop" if status == "broken_link" else "invalid path"
                violations.append(Violation(raw_posix, 0, "missing_file", f"unreadable path: {reason}"))
                continue
            if status != "ok" or target_path is None:
                _record_checked(raw_posix)
                violations.append(Violation(raw_posix, 0, "missing_file", "file does not exist"))
                continue
            try:
                is_reg = stat.S_ISREG(os.stat(target_path).st_mode)
            except OSError as exc:
                _record_checked(raw_posix)
                violations.append(Violation(raw_posix, 0, "missing_file", f"unreadable path: {type(exc).__name__}"))
                continue
            if not is_reg:
                _record_checked(raw_posix)
                violations.append(Violation(raw_posix, 0, "missing_file", "file does not exist"))
                continue
            canonical = target_path.relative_to(root_resolved).as_posix()
            if _want_md(canonical, raw_posix) and _record_checked(canonical):
                targets[canonical] = target_path
        for canonical, target_path in targets.items():
            try: raw = target_path.read_bytes()
            except OSError as exc:
                violations.append(Violation(canonical, 0, "missing_file", f"read failed: {type(exc).__name__}"))
                continue
            violations.extend(check_document_bytes(
                canonical, raw, root_resolved, from_commit=False, check_markdown=md_wanted[canonical],
            ))

    checked.sort()
    violations.sort(key=lambda v: (v.path, v.line, v.code, v.detail))
    return {
        "checked_count": len(checked), "checked_paths": checked, "ok": not violations,
        "rev": resolved_commit, "root": (root_resolved if root_resolved is not None else root).as_posix(),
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
        if args.json:
            root_resolved = _safe_resolve(args.root, strict=True)
            err_report = {
                "checked_count": 0,
                "checked_paths": [],
                "error": str(exc),
                "ok": False,
                "rev": args.rev,
                "root": (root_resolved if root_resolved is not None else args.root).as_posix(),
                "violation_count": 0,
                "violations": [],
            }
            print(json.dumps(err_report, indent=2, sort_keys=True))
        print("ERROR: " + str(exc).encode("ascii", "backslashreplace").decode("ascii"), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    elif report["ok"]:
        print(f"PASS: public hygiene clean across {report['checked_count']} document(s)")
    else:
        print(f"FAIL: {report['violation_count']} public hygiene violation(s) across {report['checked_count']} document(s)")
        for item in report["violations"]:
            print(_printable(f" - {item['path']}:{item['line']}: [{item['code']}] {item['detail']}"))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
