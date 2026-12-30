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
    seen: set[tuple[int, int]] = set()

    def _match(pi: int, ri: int) -> bool:
        state = (pi, ri)
        if state in seen:
            return False
        seen.add(state)
        while pi < len(pat_parts):
            seg = pat_parts[pi]
            if seg == "**":
                while pi + 1 < len(pat_parts) and pat_parts[pi + 1] == "**":
                    pi += 1
                if pi + 1 == len(pat_parts):
                    return True
                for k in range(ri, len(parts) + 1):
                    if _match(pi + 1, k):
                        return True
                return False
            if ri >= len(parts) or not fnmatch.fnmatchcase(parts[ri], seg):
                return False
            pi += 1
            ri += 1
        return ri == len(parts)

    return _match(0, 0)


def raise_walk_error(exc: OSError, fallback_path: Path, action: str) -> None:
    where = exc.filename or str(fallback_path)
    detail = f"test inventory cannot {action} {where}: {exc.strerror or exc}"
    kind = type(exc)
    exact = kind is PermissionError or kind is FileNotFoundError or kind is NotADirectoryError
    exc_type = kind if exact else OSError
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
    globs = tuple(test_globs)
    return sorted(
        rel
        for rel, is_file in entries
        if is_file and any(matcher(rel, pattern) for pattern in globs)
    )


def classify_tests(
    *,
    discovered: list[str],
    globbed: list[str],
    exclude: set[str],
    required: set[str],
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Return (run, unaccounted, stale_exclude, missing_required)."""
    run = [path for path in globbed if path not in exclude]
    unaccounted = sorted(set(discovered) - set(run) - exclude)
    stale_exclude = sorted(exclude - set(discovered))
    missing_required = sorted(required - set(run))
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
