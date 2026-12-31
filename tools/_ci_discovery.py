#!/usr/bin/env python3
"""Fail-loud test discovery and inventory classification helpers for tools/ci_gate.py.

Walks repository trees with ``os.scandir`` so unreadable subtrees or stat failures
raise immediately with the affected path rather than silently dropping tests.
"""
from __future__ import annotations

import fnmatch
import os
from collections.abc import Callable, Collection, Iterable
from pathlib import Path
from typing import Any


def is_test_filename(name: str) -> bool:
    if name.startswith("test_") and name.endswith(".py"):
        return True
    return name.endswith((".test.py", "_test.py", "_tests.py"))


def glob_matches(rel_posix: str, pattern: str) -> bool:
    """Match a posix relative path against a Path.glob-style pattern across Python 3.12+."""
    parts = rel_posix.split("/")
    pat_parts = pattern.split("/")
    pi = ri = 0
    # Only the most recent ** needs to expand on a mismatch. Any longer
    # match of an earlier ** can instead be consumed by this one.
    resume = None
    while ri < len(parts):
        if pi < len(pat_parts) and pat_parts[pi] == "**":
            pi += 1
            resume, consumed = pi, ri
        elif pi < len(pat_parts) and fnmatch.fnmatchcase(parts[ri], pat_parts[pi]):
            pi += 1
            ri += 1
        elif resume is not None:
            consumed += 1
            pi, ri = resume, consumed
        else:
            return False
    return all(seg == "**" for seg in pat_parts[pi:])


def raise_walk_error(exc: OSError, fallback_path: Path, action: str) -> None:
    where = exc.filename or str(fallback_path)
    detail = f"test inventory cannot {action} {where}: {exc.strerror or exc}"
    exc_type = type(exc)
    if exc_type not in (PermissionError, FileNotFoundError, NotADirectoryError):
        exc_type = OSError
    raise exc_type(exc.errno, detail, where) from exc


def walk_test_entries(
    base: Path,
    *,
    skip_dir_names: Collection[str],
    is_test_filename_fn: Callable[[str], bool] = is_test_filename,
    scandir: Callable[[Any], Any] | None = None,
) -> list[tuple[str, bool]]:
    """Iteratively collect ``(posix_rel, is_file)`` for test-like entries under ``base``.

    Any directory read or stat error raises immediately with the affected path so
    unreadable subtrees can never omit tests silently from CI inventory.
    """
    skip_dir_names = frozenset([skip_dir_names] if isinstance(skip_dir_names, str) else skip_dir_names)
    scan = os.scandir if scandir is None else scandir
    found: list[tuple[str, bool]] = []
    stack: list[tuple[Path, tuple[str, ...]]] = [(base, ())]
    while stack:
        cur_dir, rel_parts = stack.pop()
        try:
            with scan(cur_dir) as entries:
                items = list(entries)
        except OSError as exc:
            raise_walk_error(exc, cur_dir, "read directory")
        child_dirs: list[tuple[Path, tuple[str, ...]]] = []
        for entry in items:
            name = entry.name
            entry_path = cur_dir / name
            try:
                if hasattr(entry, "is_junction") and entry.is_junction():
                    continue
                is_link = entry.is_symlink()
                is_real_dir = entry.is_dir(follow_symlinks=False)
            except OSError as exc:
                raise_walk_error(exc, entry_path, "inspect")
            if is_real_dir:
                if name not in skip_dir_names:
                    child_dirs.append((entry_path, (*rel_parts, name)))
                continue
            if not is_test_filename_fn(name):
                continue
            try:
                if is_link and entry.is_dir(follow_symlinks=True):
                    continue
                is_file = entry.is_file(follow_symlinks=True)
            except OSError as exc:
                raise_walk_error(exc, entry_path, "inspect")
            found.append(("/".join((*rel_parts, name)), is_file))
        if child_dirs:
            stack.extend(reversed(child_dirs))
    found.sort()
    return found


def glob_suite_tests_from(
    entries: Iterable[tuple[str, bool]],
    test_globs: Iterable[str],
    *,
    matcher: Callable[[str, str], bool] = glob_matches,
) -> list[str]:
    globs = (test_globs,) if isinstance(test_globs, str) else tuple(test_globs)
    if any(type(pattern) is not str or not pattern or "\0" in pattern for pattern in globs):
        raise ValueError("invalid test glob")
    matched = []
    for rel, is_file in entries:
        if type(is_file) is not bool or type(rel) is not str or not rel or "\0" in rel:
            raise ValueError("invalid test inventory entry")
        if is_file and any(matcher(rel, pattern) for pattern in globs):
            matched.append(rel)
    return sorted(matched)


def classify_tests(
    *,
    discovered: list[str],
    globbed: list[str],
    exclude: set[str],
    required: set[str],
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Return (run, unaccounted, stale_exclude, missing_required)."""
    if any(isinstance(paths, (str, bytes, bytearray)) for paths in (discovered, globbed, exclude, required)):
        raise ValueError("expected collections of test paths")
    inventory, exclude, required = set(discovered), set(exclude), set(required)
    run = [path for path in tuple(globbed) if path not in exclude]
    selected = set(run)
    unaccounted = sorted(inventory - selected - exclude)
    stale_exclude = sorted(exclude - inventory)
    missing_required = sorted(required - selected)
    return run, unaccounted, stale_exclude, missing_required


def format_inventory_errors(
    unaccounted: list[str],
    stale_exclude: list[str],
    missing_required: list[str],
) -> str | None:
    errors: list[str] = []
    if unaccounted:
        errors.append("neither run nor excluded:\n  " + "\n  ".join(unaccounted))
    if stale_exclude:
        errors.append("TEST_EXCLUDE missing from tree:\n  " + "\n  ".join(stale_exclude))
    if missing_required:
        errors.append("required suite tests missing:\n  " + "\n  ".join(missing_required))
    if not errors:
        return None
    return "test inventory: " + "; ".join(errors)
