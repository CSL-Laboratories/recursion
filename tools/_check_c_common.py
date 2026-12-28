#!/usr/bin/env python3
"""Shared subprocess, overlay, cleanup, and parallel-execution helpers for tools/check_c_w*.py."""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import os
import re
import shutil
import sys
import sysconfig
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import TypeVar

T = TypeVar("T")
R = TypeVar("R")

JOBS_ENV = "RECURSION_CHECK_C_JOBS"
DEFAULT_MAX_WORKERS = 4
# ECMA-48 CSI parameter bytes (0x30-0x3F, including ':' for colon-separated SGR params).
_ANSI_STR_RE = re.compile(r"\x1b\[[0-9:;<=>?]*[ -/]*[@-~]")
_ANSI_BYTES_RE = re.compile(rb"\x1b\[[0-9:;<=>?]*[ -/]*[@-~]")
_STRIP_ENV_KEYS = frozenset({
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONWARNINGS",
    "PYTHON_GIL",
    "PYTHON_COLORS",
    "FORCE_COLOR",
    "CLICOLOR_FORCE",
    "CLICOLOR",
})
_STRIP_ENV_KEYS_UPPER = frozenset(key.upper() for key in _STRIP_ENV_KEYS)
_OVERLAY_SHIM = (
    "import os as _overlay_os\n"
    "_overlay_live = {live!r}\n"
    "__path__ = [_overlay_os.path.dirname(__file__), _overlay_live]\n"
    "_overlay_init = _overlay_os.path.join(_overlay_live, '__init__.py')\n"
    "if _overlay_os.path.isfile(_overlay_init):\n"
    "    with open(_overlay_init, encoding='utf-8') as _overlay_f:\n"
    "        _overlay_src = _overlay_f.read()\n"
    "    _overlay_code = compile(_overlay_src, _overlay_init, 'exec')\n"
    "    del _overlay_os, _overlay_live, _overlay_f, _overlay_src\n"
    "    exec(_overlay_code, globals())\n"
    "    del _overlay_init, _overlay_code\n"
    "else:\n"
    "    del _overlay_os, _overlay_live, _overlay_init\n"
)


def strip_ansi(text: str) -> str:
    """Strip ANSI CSI escape sequences defensively from report text."""
    return _ANSI_STR_RE.sub("", text) if "\x1b" in text else text


def strip_ansi_bytes(raw: bytes) -> bytes:
    """Strip ANSI CSI escape sequences defensively from raw byte reports."""
    return _ANSI_BYTES_RE.sub(b"", raw) if b"\x1b" in raw else raw


def gil_flags() -> list[str]:
    """Propagate the host interpreter's effective GIL state (-X gil=0 or -X gil=1)."""
    if sysconfig.get_config_var("Py_GIL_DISABLED") and hasattr(sys, "_is_gil_enabled"):
        return ["-X", "gil=1" if sys._is_gil_enabled() else "gil=0"]
    gil = sys._xoptions.get("gil")
    if gil is not None:
        return ["-X", f"gil={gil}"]
    return []


def interpreter_flags(
    *,
    isolated: bool = False,
    utf8: bool = True,
    pycache_prefix: str | Path | None = None,
) -> list[str]:
    """Build deterministic interpreter flags for Check-C child processes."""
    flags: list[str] = []
    if isolated:
        flags.append("-I")
    flags.append("-B")
    flags.extend(gil_flags())
    if utf8:
        flags.extend(["-X", "utf8"])
    if pycache_prefix is not None:
        flags.extend(["-X", f"pycache_prefix={pycache_prefix}"])
    flags.extend(["-W", "error::ResourceWarning"])
    return flags


def child_env(
    *,
    pythonpath: str | Path | None = None,
    strip_all_python: bool = False,
    io_encoding: str = "utf-8",
    base_env: Mapping[str, str] | None = None,
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a colorless, bytecode-free child environment immune to PYTHON_COLORS/FORCE_COLOR."""
    source = os.environ if base_env is None else base_env
    case_insensitive = os.name == "nt"
    overrides: dict[str, str] = {
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHON_COLORS": "0",
        "NO_COLOR": "1",
        "FORCE_COLOR": "",
    }
    if io_encoding:
        overrides["PYTHONIOENCODING"] = io_encoding
    if pythonpath is not None:
        overrides["PYTHONPATH"] = str(pythonpath)
    if extra:
        overrides.update(extra)
    override_keys = {k.upper() for k in overrides} if case_insensitive else set(overrides)

    env: dict[str, str] = {}
    for key, value in source.items():
        cmp_key = key.upper() if case_insensitive else key
        if cmp_key in (_STRIP_ENV_KEYS_UPPER if case_insensitive else _STRIP_ENV_KEYS):
            continue
        if strip_all_python and cmp_key.startswith("PYTHON"):
            continue
        if cmp_key in override_keys:
            continue
        env[key] = value
    env.update(overrides)
    return env


def _is_absent(target: Path) -> tuple[bool, OSError | None]:
    """Return (True, None) only when lstat confirms target is gone; else (False, err)."""
    try:
        os.lstat(target)
    except (FileNotFoundError, NotADirectoryError):
        return True, None
    except OSError as exc:
        return False, exc
    return False, None


def rmtree_safe(path: str | Path, *, attempts: int = 8, delay_s: float = 0.05) -> None:
    """Remove a temp tree with bounded retries for transient locks; raise if not confirmed absent."""
    target = Path(path)
    absent, stat_err = _is_absent(target)
    if absent:
        return
    last_err: OSError | None = stat_err
    for attempt in range(attempts):
        try:
            shutil.rmtree(target)
        except OSError as exc:
            last_err = exc
        absent, stat_err = _is_absent(target)
        if absent:
            return
        if stat_err is not None:
            last_err = stat_err
        if attempt + 1 < attempts:
            time.sleep(delay_s * (attempt + 1))
    if last_err is not None:
        raise last_err
    raise OSError(f"failed to remove temporary directory: {target}")


@contextlib.contextmanager
def temp_dir(prefix: str) -> Iterator[Path]:
    """Yield a fresh temp directory and clean it up reliably, propagating persistent cleanup errors."""
    path = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        yield path
    finally:
        rmtree_safe(path)


def write_pkg_overlay(dest_pkg: Path, live_pkg: Path) -> None:
    """Create a lightweight __path__ overlay delegating unmutated modules to live_pkg."""
    dest_pkg.mkdir(parents=True, exist_ok=True)
    content = _OVERLAY_SHIM.format(live=str(live_pkg.resolve()))
    (dest_pkg / "__init__.py").write_text(content, encoding="utf-8", newline="\n")


def stage_overlay_file(copy_core: Path, live_core: Path, rel_path: str | Path) -> Path:
    """Stage ``rel_path`` and its ancestor package overlays from ``live_core`` into ``copy_core``."""
    raw = str(rel_path)
    rel = Path(rel_path)
    win_rel = PureWindowsPath(raw)
    posix_rel = PurePosixPath(raw)
    if (
        not raw
        or rel.anchor
        or rel.drive
        or rel.is_absolute()
        or win_rel.anchor
        or win_rel.drive
        or posix_rel.anchor
        or raw.startswith(("/", "\\"))
        or ".." in rel.parts
        or ".." in win_rel.parts
        or ".." in posix_rel.parts
        or not rel.parts
        or not win_rel.parts
        or not posix_rel.parts
    ):
        raise ValueError(f"invalid relative overlay path: {rel_path!r}")
    live_root = live_core.resolve()
    copy_root = copy_core.resolve()
    src = (live_root / rel).resolve()
    try:
        src.relative_to(live_root)
    except ValueError as exc:
        raise ValueError(f"overlay path escapes core root: {rel_path!r}") from exc
    if not src.is_file():
        raise FileNotFoundError(f"overlay target not found: {src}")
    dest = (copy_root / rel).resolve()
    try:
        dest.relative_to(copy_root)
    except ValueError as exc:
        raise ValueError(f"overlay destination escapes staging root: {rel_path!r}") from exc

    # Materialize ancestor package overlays top-down so Python resolves mutated modules first.
    parts = rel.parts[:-1]
    for depth in range(1, len(parts) + 1):
        anc_rel = Path(*parts[:depth])
        dest_dir = copy_root / anc_rel
        live_dir = live_root / anc_rel
        dest_dir.mkdir(parents=True, exist_ok=True)
        if (live_dir / "__init__.py").is_file() and not (dest_dir / "__init__.py").exists():
            if not (rel.name == "__init__.py" and depth == len(parts)):
                write_pkg_overlay(dest_dir, live_dir)

    dest.parent.mkdir(parents=True, exist_ok=True)
    if rel.name == "__init__.py":
        # Copying sibling files alongside a mutated __init__.py preserves subpackage imports.
        shutil.copytree(
            src.parent,
            dest.parent,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
    else:
        shutil.copy2(src, dest)
    return dest


def copy_tool_pair(tool_file: str | Path, dest_tools_dir: Path) -> None:
    """Copy a Check-C script and this shared helper into dest_tools_dir."""
    dest_tools_dir.mkdir(parents=True, exist_ok=True)
    src = Path(tool_file).resolve()
    shutil.copy2(src, dest_tools_dir / src.name)
    helper = Path(__file__).resolve()
    if helper.is_file():
        shutil.copy2(helper, dest_tools_dir / helper.name)


def default_jobs() -> int:
    """Default bounded worker count for parallel Check-C mutant execution."""
    return max(1, min(DEFAULT_MAX_WORKERS, os.cpu_count() or 1))


def resolve_jobs(cli_jobs: int | str | None = None, env: Mapping[str, str] | None = None) -> int:
    """Resolve worker count from --jobs, RECURSION_CHECK_C_JOBS, or default_jobs()."""
    if cli_jobs is not None:
        raw: int | str = cli_jobs
        label = "--jobs"
    else:
        source = os.environ if env is None else env
        text = source.get(JOBS_ENV, "").strip()
        if not text:
            return default_jobs()
        raw = text
        label = JOBS_ENV
    if isinstance(raw, bool):
        raise ValueError(f"invalid {label} value: {raw!r}")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {label} value: {raw!r}") from exc
    if value < 1:
        raise ValueError(f"{label} must be >= 1, got {value}")
    return value


def parse_jobs_or_error(parser: argparse.ArgumentParser, cli_jobs: int | str | None) -> int:
    """Validate effective worker count immediately after parsing, exiting 2 via parser.error()."""
    try:
        return resolve_jobs(cli_jobs)
    except ValueError as exc:
        parser.error(str(exc))


def run_parallel_ordered(
    items: Sequence[T],
    worker: Callable[[int, T], R],
    *,
    jobs: int | None = None,
) -> list[R]:
    """Execute worker(index, item) across bounded threads, returning results in exact input order."""
    resolved = resolve_jobs(jobs)
    seq = list(items)
    if not seq:
        return []
    workers = min(resolved, len(seq))
    if workers <= 1:
        return [worker(idx, item) for idx, item in enumerate(seq)]
    results: list[R | None] = [None] * len(seq)
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="check-c")
    futures: dict[concurrent.futures.Future[R], int] = {}
    try:
        for idx, item in enumerate(seq):
            futures[executor.submit(worker, idx, item)] = idx
        for fut in concurrent.futures.as_completed(futures):
            idx = futures[fut]
            results[idx] = fut.result()
    except BaseException:
        for fut in futures:
            fut.cancel()
        raise
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
    return results  # type: ignore[return-value]
