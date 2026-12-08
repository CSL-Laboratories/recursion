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
PATTERN = re.compile("|".join(FORBIDDEN), re.IGNORECASE)

SKIP_DIRS = {".git", "__pycache__", ".ruff_cache", ".codex-tmp", "node_modules"}
SKIP_SUFFIX = {
    ".pyc", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf", ".zip",
}


class GitReadError(Exception):
    """git could not give the gate the commit or its files; the message says why."""


def iter_files():
    for dirpath, dirs, files in os.walk(ROOT, topdown=True):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = Path(dirpath) / name
            if path.resolve() == SELF:
                continue
            if path.suffix.lower() in SKIP_SUFFIX:
                continue
            yield path


def git_output(args: list[str], stdin: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(["git", *args], cwd=ROOT, input=stdin, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, check=False)
    except FileNotFoundError as error:
        raise GitReadError("git was not found on PATH") from error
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


def scan_text(rel: str, text: str, violations: list[str]) -> None:
    for number, line in enumerate(text.splitlines(), 1):
        match = PATTERN.search(line)
        if match:
            violations.append(f"{rel}:{number}: '{match.group(0)}': {line.strip()[:100]}")


def main_working_tree() -> int:
    violations: list[str] = []
    for path in iter_files():
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scan_text(str(path.relative_to(ROOT)), text, violations)

    if violations:
        print("FAIL: other-project identifiers present in the public repository")
        for violation in violations:
            print(" -", violation)
        print(f"\n{len(violations)} violation(s)")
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
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        scan_text(rel, text, violations)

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
