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

import perf_compare
from perf_bench import BenchError, HARNESS_ROOT, run_paired, run_suite

GIT = ["git", "-c", "core.longpaths=true", "-c", "core.quotePath=false"]
DEFAULT_RATIO = perf_compare.DEFAULT_RATIO_LIMIT
TREE_PREFIX = "perf-base-"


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


def _run(cmd: list[str], *, cwd: Path, timeout: int = 10) -> subprocess.CompletedProcess[str]:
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


def _worktree(sha: str) -> Path:
    if not re.fullmatch(r"[0-9a-fA-F]{40}", sha):
        raise PerfCIError("CI_BASE_SHA must be a full 40-digit hexadecimal commit ID")
    probe = _run([*GIT, "cat-file", "-e", "--", f"{sha}^{{commit}}"], cwd=HARNESS_ROOT)
    if probe.returncode != 0:
        raise PerfCIError(
            f"base commit {sha} is not in this clone; use a full-history checkout"
        )
    # Git accepts an existing empty directory. Keep the reservation until removal.
    path = Path(tempfile.mkdtemp(prefix=TREE_PREFIX))
    try:
        added = _run([*GIT, "worktree", "add", "--detach", "--", str(path), sha], cwd=HARNESS_ROOT)
        if added.returncode != 0:
            raise PerfCIError(f"git worktree add failed for {sha[:12]}: {added.stderr.strip()}")
    except BaseException:
        _remove_worktree(path, partial=True)
        raise
    return path


def _remove_worktree(path: Path | None, *, partial: bool = False) -> None:
    if path is None:
        return
    try:
        removed = _run([*GIT, "worktree", "remove", "--force", "--", str(path)], cwd=HARNESS_ROOT)
        if removed.returncode and not partial:
            raise PerfCIError(f"git worktree remove failed: {removed.stderr.strip()}")
    finally:
        # An interrupted checkout can leave files even without a Git registration.
        if (path.parent == Path(tempfile.gettempdir()) and path.name.startswith(TREE_PREFIX)
                and path.exists()):
            shutil.rmtree(path)


def _command_text(text: str) -> str:
    return (
        text.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _summary_opener(path: str, flags: int) -> int:
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)


def _emit(report: dict, *, baseline_label: str, candidate_label: str) -> None:
    markdown = perf_compare.render_markdown(
        report, baseline_label=baseline_label, candidate_label=candidate_label,
    )
    print(markdown, flush=True)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            mode = os.lstat(summary).st_mode
        except FileNotFoundError:
            pass  # The first append may create the summary.
        else:
            if not stat.S_ISREG(mode):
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
        tree = _worktree(base_sha)
        try:
            baseline, head = run_paired(tree, HARNESS_ROOT)
        finally:
            _remove_worktree(tree)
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
