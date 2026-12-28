#!/usr/bin/env python3
"""Public-scope gate: Recursion's public repository must not embed other projects.

Scans text files for identifiers that belong to other repositories or tracks with their own
lane. Deterministic and provider-free. Run from the repository root:

    python -X utf8 -B tools/check_public_scope.py
    python -X utf8 -B tools/check_public_scope.py --rev public/recursion-v3

With no option it walks the working tree. With --rev it reads exactly the files of that commit
(git ls-tree and git cat-file), with the same skip rules, and nothing of the working tree: an
untracked or uncommitted file is not read, a committed one is.

A pass certifies only that no known foreign identifier remains in the files it read.
It does not certify git history, which is a separate publication decision.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SELF = Path(__file__).resolve()

FORBIDDEN = [
    r"golden[- ]stallion",
    r"\bchiron\b",
    r"cubic[- ]castles",
    r"csl[- ]labs",
    r"\bGSC\b",
    r"\bphysics\b",
    r"syllabus",
    r"ai-investment-cockpit",
    r"\binvestment[- ]cockpit\b",
    r"\bcockpit\b",
    r"edgar-morning-brew",
    r"guerra-construction",
    r"santa-clara",
]


def _spellings(entry: str) -> str:
    """ENTRY widened to the spellings code uses: words joined by '-', '_', ' ' or nothing (snake_case,
    CamelCase, joined), and a word edge that only a letter or digit breaks, so '_' is an edge too."""
    core = entry.replace("[- ]", "-")
    lead, trail = core.startswith(r"\b"), core.endswith(r"\b")
    core = core.removeprefix(r"\b").removesuffix(r"\b").replace("-", "[-_ ]?")
    return (r"(?<![a-z0-9])" if lead else "") + core + (r"(?![a-z0-9])" if trail else "")


PATTERN = re.compile("|".join(_spellings(entry) for entry in FORBIDDEN), re.IGNORECASE)
_BOMS = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
         (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))

SKIP_DIRS = {".git", "__pycache__", ".ruff_cache", ".codex-tmp", "node_modules"}
SKIP_SUFFIX = {
    ".pyc", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf", ".zip",
}
GIT_TIMEOUT_SECONDS = 60
GIT_BASE = ["git", "-c", "core.longpaths=true", "-c", "core.quotePath=false"]


_REPARSE_ATTR = 0x400


class GitReadError(Exception):
    """git could not give the gate the commit or its files; the message says why."""


def _is_windows() -> bool:
    return os.name == "nt"


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    if _is_windows():
        try:
            st = os.lstat(path)
        except OSError:
            return False
        return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR)
    return False


def iter_files(unread: list[str] | None = None):
    def onerror(error: OSError) -> None:
        if unread is None:
            raise error
        unread.append(f"{error.filename or ROOT}: {type(error).__name__}")

    for dirpath, dirs, files in os.walk(ROOT, topdown=True, followlinks=False, onerror=onerror):
        kept_dirs: list[str] = []
        dir_links: list[Path] = []
        for name in dirs:
            if name in SKIP_DIRS:
                continue
            cand = Path(dirpath) / name
            if _is_link_or_junction(cand):
                dir_links.append(cand)
            else:
                kept_dirs.append(name)
        dirs[:] = kept_dirs
        for link in dir_links:
            yield link
        for name in files:
            path = Path(dirpath) / name
            is_link = _is_link_or_junction(path)
            if not is_link and path.resolve() == SELF:
                continue
            if not is_link and path.suffix.lower() in SKIP_SUFFIX:
                continue
            yield path


def git_output(args: list[str], stdin: bytes | None = None) -> bytes:
    try:
        result = subprocess.run([*GIT_BASE, *args], cwd=ROOT, input=stdin, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, timeout=GIT_TIMEOUT_SECONDS, check=False)
    except FileNotFoundError as error:
        raise GitReadError("git was not found on PATH") from error
    except subprocess.TimeoutExpired as error:
        cmd = args[0] if args else "git"
        raise GitReadError(f"git {cmd} timed out after {GIT_TIMEOUT_SECONDS}s") from error
    if result.returncode != 0:
        said = result.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} exited {result.returncode}"
        raise GitReadError(said)
    return result.stdout


def commit_id_of(rev: str) -> str:
    """The full id of the commit REV names in the repository at ROOT."""
    if not rev or rev.startswith("-"):
        raise GitReadError("a commit name may not be empty or begin with '-'")
    try:
        return git_output(["rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}"]).decode().strip()
    except GitReadError as error:
        said = str(error)
        detail = "" if said.startswith("git rev-parse exited") else f" (git: {said})"
        raise GitReadError(f"'{rev}' names no commit of this repository{detail}") from error


def iter_commit_files(commit: str):
    """(path, bytes) for every file of COMMIT that the working-tree walk would read."""
    self_rel = SELF.relative_to(ROOT).as_posix()
    entries: list[tuple[str, str]] = []
    for record in git_output(["ls-tree", "-r", "-z", "--full-tree", commit]).split(b"\0"):
        if not record:
            continue
        meta, _, raw_path = record.partition(b"\t")
        _mode, kind, oid = meta.split(b" ")
        if kind != b"blob":
            continue
        rel = raw_path.decode("utf-8", "surrogateescape")
        parts = rel.split("/")
        if any(part in SKIP_DIRS for part in parts[:-1]):
            continue
        if rel == self_rel or Path(rel).suffix.lower() in SKIP_SUFFIX:
            continue
        entries.append((rel, oid.decode()))
    if not entries:
        return
    batch = git_output(["cat-file", "--batch"], "".join(f"{oid}\n" for _, oid in entries).encode())
    pos = 0
    for rel, _oid in entries:
        header_end = batch.index(b"\n", pos)
        size = int(batch[pos:header_end].split(b" ")[2])
        start = header_end + 1
        yield rel, batch[start:start + size]
        pos = start + size + 1


def decode(data: bytes) -> str:
    """The text the scan reads from DATA, whatever its encoding: a UTF-32 or UTF-16 byte-order mark is
    honoured, NUL bytes are dropped (UTF-16 without a mark), and a byte that is not UTF-8 becomes U+FFFD,
    so every ASCII letter of the file is read and no text file is skipped."""
    for bom, codec in _BOMS:
        if data.startswith(bom):
            try:
                return data.decode(codec)
            except UnicodeDecodeError:
                break
    return data.replace(b"\0", b"").decode("utf-8", "replace")


def scan_path(rel: str, violations: list[str]) -> None:
    """The file's own path is scanned too: a module or folder name is an identifier."""
    match = PATTERN.search(rel)
    if match:
        violations.append(f"{rel}: '{match.group(0)}': in the path")


def scan_text(rel: str, text: str, violations: list[str]) -> None:
    for number, line in enumerate(text.splitlines(), 1):
        match = PATTERN.search(line)
        if match:
            violations.append(f"{rel}:{number}: '{match.group(0)}': {line.strip()[:100]}")


def main_working_tree() -> int:
    violations: list[str] = []
    unread: list[str] = []
    for path in iter_files(unread):
        rel = path.relative_to(ROOT).as_posix()
        scan_path(rel, violations)
        if _is_link_or_junction(path):
            try:
                target = os.readlink(path)
            except OSError as error:
                unread.append(f"{rel}: {type(error).__name__}")
                continue
            scan_text(rel, target, violations)
            continue
        try:
            data = path.read_bytes()
        except OSError as error:
            unread.append(f"{rel}: {type(error).__name__}")
            continue
        scan_text(rel, decode(data), violations)

    if unread:
        print(f"FAIL: {len(unread)} path(s) could not be read, so the scope gate cannot pass")
        for item in unread:
            print(" -", item)
    if violations:
        print("FAIL: other-project identifiers present in the public repository")
        for violation in violations:
            print(" -", violation)
        print(f"\n{len(violations)} violation(s)")
        return 1
    if unread:
        return 1

    print("PASS: no other-project identifiers found in repository text files")
    return 0


def main_commit(rev: str) -> int:
    try:
        commit = commit_id_of(rev)
        files = list(iter_commit_files(commit))
    except GitReadError as error:
        print(f"STOP: the scope gate could not read commit '{rev}': {error}. "
              "Name a commit of this repository (for example public/recursion-v3), "
              "or run the gate with no option to read the working tree.")
        return 2
    print(f"scope gate: reading the files of commit {commit} ('{rev}'), not the working tree")
    violations: list[str] = []
    for rel, data in files:
        scan_path(rel, violations)
        scan_text(rel, decode(data), violations)

    if violations:
        print(f"FAIL: other-project identifiers present in commit {commit}")
        for violation in violations:
            print(" -", violation)
        print(f"\n{len(violations)} violation(s)")
        return 1

    print(f"PASS: no other-project identifiers found in the {len(files)} files read from commit {commit}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Public-scope gate: no other project's identifiers.")
    parser.add_argument("--rev", metavar="COMMIT",
                        help="read exactly the files of this commit instead of the working tree")
    args = parser.parse_args([] if argv is None else argv)
    if args.rev is None:
        return main_working_tree()
    return main_commit(args.rev)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
