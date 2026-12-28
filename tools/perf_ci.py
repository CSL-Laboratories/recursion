#!/usr/bin/env python3
"""PR performance check. Warns above about 10%; does not fail the job for that.

Times the PR head against a detached worktree of the base commit. Both kernels
stay in one process and rounds alternate which side runs first, so a noisy
host does not look like a slowdown. The harness and the frozen workload come
from this checkout; each tree supplies only its planning kernel.

    python -X utf8 -B tools/perf_ci.py

CI sets CI_BASE_SHA to the pull request base. PERF_REGRESSION_RATIO overrides
the default 1.10 limit. PERF_ABSOLUTE_FLOOR_S overrides the default 25 us
floor. A warning requires both. Regressions print GitHub warning annotations
and a step summary, then exit 0. A harness crash, missing kernel, or invalid
report exits 1.
"""
from __future__ import annotations

import errno
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes
    import msvcrt

import perf_compare
from perf_bench import BenchError, HARNESS_ROOT, run_paired, run_suite

GIT = ["git", "-c", "core.longpaths=true", "-c", "core.quotePath=false"]
TOTAL_BUDGET_SECONDS = 48.0
CLEANUP_RESERVE_SECONDS = 10.0
MIN_GIT_TIMEOUT_SECONDS = 1.0
WORKTREE_TIMEOUT = 38
DEFAULT_RATIO = perf_compare.DEFAULT_RATIO_LIMIT
TREE_PREFIX = "perf-base-"
_REPARSE_ATTR = 0x400
_UNLINK_FUNCS = (os.unlink, os.remove, os.rmdir)
_SCAN_FUNCS = (os.scandir, os.listdir, os.open)


class PerfCIError(RuntimeError):
    """The check could not measure both sides."""


def _env_float(name: str, default: float) -> float:
    """Parse a finite float env override, or `default` when unset or blank.

    NaN and infinities parse as floats but slip past the callers' bound checks
    (every NaN comparison is false), so they are rejected here.
    """
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise PerfCIError(f"{name}={raw!r} is not a number") from exc
    if not math.isfinite(value):
        raise PerfCIError(f"{name}={raw!r} must be a finite number")
    return value


def _ratio_limit() -> float:
    value = _env_float("PERF_REGRESSION_RATIO", DEFAULT_RATIO)
    if value <= 1:
        raise PerfCIError("PERF_REGRESSION_RATIO must be greater than 1")
    return value


def _absolute_floor() -> float:
    value = _env_float("PERF_ABSOLUTE_FLOOR_S", perf_compare.DEFAULT_ABSOLUTE_FLOOR_S)
    if value < 0:
        raise PerfCIError("PERF_ABSOLUTE_FLOOR_S must be >= 0")
    return value


def _run(cmd: list[str], *, cwd: Path, timeout: float = 10) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=cwd,
        timeout=timeout,
        check=False,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
    )


def _remaining_timeout(deadline: float | None, *, cap: float, reserve: float = 0.0) -> float:
    if deadline is None:
        return cap
    avail = deadline - time.monotonic() - reserve
    if avail <= 0:
        if reserve > 0:
            raise PerfCIError("insufficient remaining time budget before cleanup reserve")
        return min(cap, MIN_GIT_TIMEOUT_SECONDS)
    return min(cap, max(MIN_GIT_TIMEOUT_SECONDS, avail))


def _is_link_or_reparse(target: str | Path) -> bool:
    try:
        st = os.lstat(target)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR)


def _within_root(root_abs: str, candidate: str) -> bool:
    try:
        cand_abs = os.path.abspath(candidate)
        return os.path.commonpath([root_abs, cand_abs]) == root_abs
    except ValueError:
        return False


def _make_writable_nonlink(target: str, *, root_abs: str, require_dir: bool = False) -> bool:
    if not _within_root(root_abs, target):
        return False
    try:
        st = os.lstat(target)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR):
        return False
    if stat.S_ISDIR(st.st_mode):
        mode = stat.S_IMODE(st.st_mode) | 0o700
    elif require_dir or not stat.S_ISREG(st.st_mode):
        return False
    else:
        mode = (stat.S_IWRITE | stat.S_IREAD) if os.name == "nt" else (stat.S_IMODE(st.st_mode) | 0o600)
    try:
        os.chmod(target, mode)
    except OSError:
        return False
    return True


def _rmtree_robust(path: Path) -> None:
    """Remove a temp worktree directory without following links or chmodding outside path."""
    if _is_link_or_reparse(path):
        raise PerfCIError("refusing to remove symlink or reparse point worktree path")
    root_abs = os.path.abspath(str(path))
    repaired_dir = False

    def _on_rmtree_error(func, target: str, exc: BaseException) -> None:
        nonlocal repaired_dir
        if not isinstance(exc, PermissionError):
            raise exc
        if func in _SCAN_FUNCS:
            if _make_writable_nonlink(target, root_abs=root_abs, require_dir=True):
                repaired_dir = True
            raise exc
        if func not in _UNLINK_FUNCS:
            raise exc
        parent = os.path.dirname(os.path.abspath(target))
        if parent and parent != os.path.abspath(target):
            _make_writable_nonlink(parent, root_abs=root_abs, require_dir=True)
        _make_writable_nonlink(target, root_abs=root_abs, require_dir=(func is os.rmdir))
        func(target)

    transient = 0
    for _ in range(64):
        repaired_dir = False
        try:
            shutil.rmtree(path, onexc=_on_rmtree_error)
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if repaired_dir:
                continue
            transient += 1
            if transient >= 4:
                raise
            time.sleep(0.05 * transient)
    shutil.rmtree(path, onexc=_on_rmtree_error)


def _common_git_dir(repo_root: Path) -> Path | None:
    dot_git = repo_root / ".git"
    if _is_link_or_reparse(dot_git):
        return None
    if dot_git.is_dir():
        return dot_git
    if not dot_git.is_file():
        return None
    try:
        line = dot_git.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
    except (OSError, IndexError):
        return None
    if not line.lower().startswith("gitdir:"):
        return None
    raw = line.split(":", 1)[1].strip()
    git_dir = Path(raw) if os.path.isabs(raw) else (repo_root / raw).resolve()
    commondir = git_dir / "commondir"
    if commondir.is_file() and not _is_link_or_reparse(commondir):
        try:
            rel = commondir.read_text(encoding="utf-8", errors="replace").strip()
            if rel:
                return Path(rel) if os.path.isabs(rel) else (git_dir / rel).resolve()
        except OSError:
            return None
    return git_dir


def _cleanup_worktree_admin(
    path: Path, *, repo_root: Path | None = None, expected_real: str | None = None,
) -> bool:
    """Remove only this benchmark's verified .git/worktrees/<name> registration."""
    if path.parent != Path(tempfile.gettempdir()) or not path.name.startswith(TREE_PREFIX):
        return False
    common = _common_git_dir(HARNESS_ROOT if repo_root is None else repo_root)
    if common is None:
        return False
    worktrees_dir = common / "worktrees"
    if not worktrees_dir.is_dir() or _is_link_or_reparse(worktrees_dir):
        return False
    targets = {
        os.path.normcase(os.path.abspath(str(path))),
        os.path.normcase(os.path.abspath(str(path / ".git"))),
    }
    if expected_real:
        targets.add(os.path.normcase(expected_real))
        targets.add(os.path.normcase(os.path.join(expected_real, ".git")))
    removed_any = False
    try:
        entries = list(worktrees_dir.iterdir())
    except OSError:
        return False
    for entry in entries:
        if _is_link_or_reparse(entry) or not entry.is_dir():
            continue
        gitdir_file = entry / "gitdir"
        if _is_link_or_reparse(gitdir_file) or not gitdir_file.is_file():
            continue
        try:
            raw = gitdir_file.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if not raw:
            continue
        resolved = raw if os.path.isabs(raw) else os.path.abspath(os.path.join(str(entry), raw))
        norm = os.path.normcase(os.path.abspath(resolved))
        norm_parent = os.path.normcase(os.path.dirname(norm))
        if norm in targets or norm_parent in targets:
            try:
                _rmtree_robust(entry)
                removed_any = True
            except (OSError, PerfCIError):
                pass
    return removed_any


def _worktree(sha: str, *, deadline: float | None = None) -> Path:
    if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
        raise PerfCIError("CI_BASE_SHA must be a full 40-digit hexadecimal commit ID")
    probe = _run(
        [*GIT, "cat-file", "-e", "--", f"{sha}^{{commit}}"],
        cwd=HARNESS_ROOT,
        timeout=_remaining_timeout(deadline, cap=10.0, reserve=CLEANUP_RESERVE_SECONDS),
    )
    if probe.returncode != 0:
        raise PerfCIError(
            f"base commit {sha} is not in this clone; use a full-history checkout"
        )
    # Git accepts an existing empty directory. Keep the reservation until removal.
    path = Path(tempfile.mkdtemp(prefix=TREE_PREFIX))
    try:
        added = _run(
            [*GIT, "worktree", "add", "--detach", "--", str(path), sha],
            cwd=HARNESS_ROOT,
            timeout=_remaining_timeout(
                deadline, cap=float(WORKTREE_TIMEOUT), reserve=CLEANUP_RESERVE_SECONDS,
            ),
        )
        if added.returncode != 0:
            raise PerfCIError(f"git worktree add failed for {sha[:12]}: {added.stderr.strip()}")
    except BaseException:
        _remove_worktree(path, partial=True, deadline=deadline)
        raise
    return path


def _remove_worktree(
    path: Path | None, *, partial: bool = False, deadline: float | None = None,
) -> None:
    if path is None:
        return
    try:
        expected_real = os.path.realpath(str(path))
    except OSError:
        expected_real = None
    remove_failed = False
    try:
        removed = _run(
            [*GIT, "worktree", "remove", "--force", "--", str(path)],
            cwd=HARNESS_ROOT,
            timeout=_remaining_timeout(deadline, cap=float(WORKTREE_TIMEOUT), reserve=0.0),
        )
        if removed.returncode:
            remove_failed = True
            if not partial:
                raise PerfCIError(f"git worktree remove failed: {removed.stderr.strip()}")
    except BaseException:
        remove_failed = True
        raise
    finally:
        # An interrupted checkout can leave files even without a Git registration.
        if (path.parent == Path(tempfile.gettempdir()) and path.name.startswith(TREE_PREFIX)
                and (path.exists() or _is_link_or_reparse(path))):
            _rmtree_robust(path)
        if remove_failed:
            _cleanup_worktree_admin(path, expected_real=expected_real)


def _command_text(text: str) -> str:
    return (
        text.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


if sys.platform == "win32":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.CreateFileW.argtypes = (
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    )
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def _open_summary_fd(path: str, flags: int) -> int:
    if sys.platform == "win32":
        handle = _kernel32.CreateFileW(
            os.fspath(path),
            0x0004 | 0x0080 | 0x00100000,  # FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
            0x0001 | 0x0002,  # FILE_SHARE_READ | FILE_SHARE_WRITE
            None,
            4,  # OPEN_ALWAYS
            0x0080 | 0x00200000,  # FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_APPEND)
        except BaseException:
            _kernel32.CloseHandle(handle)
            raise
    extra = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        return os.open(path, flags | extra, 0o600)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR, getattr(errno, "ENXIO", -1)):
            raise PerfCIError("GITHUB_STEP_SUMMARY must be a regular file") from exc
        raise


def _summary_opener(path: str, flags: int) -> int:
    fd = _open_summary_fd(path, flags)
    try:
        fst = os.fstat(fd)
        reparse = bool(getattr(fst, "st_file_attributes", 0) & _REPARSE_ATTR)
        if not stat.S_ISREG(fst.st_mode) or reparse or fst.st_nlink != 1:
            raise PerfCIError("GITHUB_STEP_SUMMARY must be a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _emit(report: dict, *, baseline_label: str, candidate_label: str) -> None:
    markdown = perf_compare.render_markdown(
        report, baseline_label=baseline_label, candidate_label=candidate_label,
    )
    print(markdown, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            st = os.lstat(summary)
        except FileNotFoundError:
            pass  # The first append may create the summary.
        else:
            reparse = bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR)
            if not stat.S_ISREG(st.st_mode) or reparse or st.st_nlink != 1:
                raise PerfCIError("GITHUB_STEP_SUMMARY must be a regular file")
        with open(summary, "a", encoding="utf-8", newline="\n", opener=_summary_opener) as handle:
            handle.write(markdown)
    warnings = perf_compare.warning_lines(report)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        for line in warnings:
            print(f"::warning title=Performance regression::{_command_text(line)}", flush=True)
    else:
        for line in warnings:
            print(f"WARNING: {line}", flush=True)


def _print_side(label: str, report: dict) -> None:
    for row in report["benchmarks"]:
        name = perf_compare.display_text(row["name"])
        for field in ("rounds", "repeats", "iterations_per_round"):
            count = row.get(field, 1 if field == "repeats" else None)
            if type(count) is not int or count < 1:
                raise PerfCIError(f"{label} benchmark {name} needs a positive {field} count")
        print(
            f"PERF_BENCH side={label} name={name} median_s={row['median_s']:.9f} "
            f"rounds={row['rounds']} repeats={row.get('repeats', 1)} "
            f"iters={row['iterations_per_round']}",
            flush=True,
        )


def main() -> int:
    started = time.perf_counter()
    deadline = time.monotonic() + TOTAL_BUDGET_SECONDS
    base_sha = os.environ.get("CI_BASE_SHA", "").strip()
    try:
        limit = _ratio_limit()
        floor = _absolute_floor()
        if not base_sha or base_sha == "0" * 40:
            head = run_suite(HARNESS_ROOT)
            perf_compare.report_medians(head, "head")
            _print_side("head", head)
            print("PERF_CI_NO_BASE no CI_BASE_SHA; recorded head only", flush=True)
            print(f"PERF_CI_SECONDS={time.perf_counter() - started:.3f}", flush=True)
            return job_ok()
        tree = _worktree(base_sha, deadline=deadline)
        try:
            baseline, head = run_paired(tree, HARNESS_ROOT)
        finally:
            _remove_worktree(tree, deadline=deadline)
        report = perf_compare.compare_reports(
            baseline, head, ratio_limit=limit, absolute_floor_s=floor,
        )
        _print_side("base", baseline)
        _print_side("head", head)
        _emit(report, baseline_label=base_sha[:12], candidate_label="head")
        print(f"PERF_CI_SECONDS={time.perf_counter() - started:.3f}", flush=True)
        print(f"PERF_REGRESSIONS={len(report['regressions'])}", flush=True)
        return job_ok()
    except (PerfCIError, BenchError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print(f"PERF_CI_FAIL: {perf_compare.display_text(str(exc))}", file=sys.stderr)
        return perf_compare.job_exit_code(bench_ok=False)


def job_ok() -> int:
    return perf_compare.job_exit_code(bench_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
