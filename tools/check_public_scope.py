#!/usr/bin/env python3
"""Public-scope gate: Recursion's public repository must not embed other projects.

Scans text files for identifiers that belong to other repositories or tracks with their own
lane. Deterministic and provider-free. Run from the repository root:

    python -X utf8 -B tools/check_public_scope.py
    python -X utf8 -B tools/check_public_scope.py --rev public/recursion-v3

With no option it walks the working tree. With --rev it reads exactly the files of that commit
(git ls-tree and git cat-file), and nothing of the working tree: an untracked or uncommitted file is
not read, a committed one is, also in a folder the working-tree walk leaves out (SKIP_DIRS).

SKIP_SUFFIX leaves out a file's content only. Its path is always scanned.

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


def _core(entry: str) -> str:
    return entry.replace("[- ]", "-").removeprefix(r"\b").removesuffix(r"\b")


def _spellings(entry: str) -> str:
    """ENTRY widened to the spellings code uses: words joined by '-', '_', ' ' or nothing (snake_case,
    CamelCase, joined), and a word edge that only a letter or digit breaks, so '_' is an edge too."""
    lead, trail = entry.startswith(r"\b"), entry.endswith(r"\b")
    core = _core(entry).replace("-", "[-_ ]?")
    return (r"(?<![a-z0-9])" if lead else "") + core + (r"(?![a-z0-9])" if trail else "")


PATTERN = re.compile("|".join(_spellings(entry) for entry in FORBIDDEN), re.IGNORECASE)


def _literals(entry: str) -> tuple[str, ...]:
    """The words every match of ENTRY holds, longest first; none if ENTRY is more than plain words, so
    that the prefilter of scan_text never rules it out."""
    words = _core(entry).lower().split("-")
    if not all(re.fullmatch("[a-z0-9]+", word) for word in words):
        return ()
    return tuple(sorted(words, key=len, reverse=True))


LITERALS = tuple(dict.fromkeys(_literals(entry) for entry in FORBIDDEN))
_BOMS = ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
         (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"))

SKIP_DIRS = {".git", "__pycache__", ".ruff_cache", ".codex-tmp", "node_modules"}
SKIP_SUFFIX = {
    ".pyc", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf", ".zip",
}


class GitReadError(Exception):
    """git could not give the gate the commit or its files; the message says why."""


def iter_files(unread: list[str] | None = None):
    def onerror(error: OSError) -> None:
        if unread is None:
            raise error
        unread.append(f"{error.filename or ROOT}: {type(error).__name__}")

    for dirpath, dirs, files in os.walk(ROOT, topdown=True, onerror=onerror):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            path = Path(dirpath) / name
            if path.resolve() == SELF:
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
    """(path, bytes) for every path COMMIT tracks. The bytes are None where only the path is scanned: a
    submodule, this file, a SKIP_SUFFIX file, and a file in __pycache__ (interpreter output; the
    contract in scripts/tests/release/scope_gate_rev.test.py). No other folder is left out."""
    self_rel = SELF.relative_to(ROOT).as_posix()
    entries: list[tuple[str, str | None]] = []
    for record in git_output(["ls-tree", "-r", "-z", "--full-tree", commit]).split(b"\0"):
        if not record:
            continue
        meta, _, raw_path = record.partition(b"\t")
        _mode, kind, oid = meta.split(b" ")
        rel = raw_path.decode("utf-8", "surrogateescape")
        path_only = (kind != b"blob" or rel == self_rel or Path(rel).suffix.lower() in SKIP_SUFFIX
                     or "__pycache__" in rel.split("/")[:-1])
        entries.append((rel, None if path_only else oid.decode()))
    wanted = "".join(f"{oid}\n" for _, oid in entries if oid is not None)
    batch = git_output(["cat-file", "--batch"], wanted.encode()) if wanted else b""
    pos = 0
    for rel, oid in entries:
        if oid is None:
            yield rel, None
            continue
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
    # Only ASCII text may skip the regex: IGNORECASE also folds U+017F to 's' and U+212A to 'k'.
    if text.isascii():
        lowered = text.lower()
        if not any(all(word in lowered for word in words) for words in LITERALS):
            return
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
        if path.suffix.lower() in SKIP_SUFFIX:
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
        if data is not None:
            scan_text(rel, decode(data), violations)

    if violations:
        print(f"FAIL: other-project identifiers present in commit {commit}")
        for violation in violations:
            print(" -", violation)
        print(f"\n{len(violations)} violation(s)")
        return 1

    read = sum(data is not None for _, data in files)
    print(f"PASS: no other-project identifiers found in the {read} files read from commit {commit}")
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
