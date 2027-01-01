#!/usr/bin/env python3
"""Standalone repository checks. Run with --all, or select one or more gates.

Both manifests name paths relative to eval/. The frozen gate checks LF content
and reports raw drift separately. The eval gate still runs tests_frozen.py
with its original raw-byte assertion. Filters only affect eval file selection.
"""
from __future__ import annotations

import argparse
import ast
import codecs
from concurrent.futures import ThreadPoolExecutor
import errno
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import platform
import py_compile
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

if os.name == "nt":
    import ctypes
    from ctypes.wintypes import DWORD, HANDLE

    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    JobObjectExtendedLimitInformation = 9

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", DWORD),
            ("SchedulingClass", DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", ctypes.c_uint64 * 6),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    # Configure these once, before any desktop worker threads start.
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.CreateJobObjectW.restype = HANDLE
    kernel32.SetInformationJobObject.argtypes = (HANDLE, ctypes.c_int, ctypes.c_void_p, DWORD)
    kernel32.AssignProcessToJobObject.argtypes = (HANDLE, HANDLE)
    kernel32.TerminateJobObject.argtypes = (HANDLE, ctypes.c_uint)
    kernel32.CloseHandle.argtypes = (HANDLE,)

ROOT = Path(__file__).resolve().parents[1]
MAX_OUTPUT_BYTES = 262_144
MAX_FROZEN_BYTES = 16 * 1024 * 1024
MAX_TIMEOUT_S = 86400
_LOG_CHUNK_BYTES = 65_536
_LINE_SCAN_LIMIT = 256
_RAN_POSITIVE_RE = re.compile(r"^Ran [1-9][0-9]* tests? in ")
_RAN_ZERO_RE = re.compile(r"^Ran 0 tests in ")
# Pin membership independently of the digests. A truncated manifest must fail.
MANIFESTS = {
    "eval/FROZEN.sha256": ("PROTOCOL.md", "analyze.py", "passk.py"),
    "eval/competition/FROZEN.sha256": (
        "competition/COMPETITION-PROTOCOL.md",
        "competition/attribution.py",
        "competition/receipt.py",
        "competition/supervisor.py",
        "scorecard/stats.py",
    ),
}
PATTERNS = {
    "compile": ("eval/**/*.py", "desktop/tests/*.py"),
    "desktop": ("desktop/tests/check_*.py",),
    "eval": ("eval/tests/tests_*.py",),
    "check-c": ("tools/check_c_*.py",),
}


def gil_enabled() -> bool:
    # CPython before 3.13 has no runtime switch.
    probe = getattr(sys, "_is_gil_enabled", None)
    return probe() if probe is not None else True


def python_command() -> list[str]:
    flags = [] if gil_enabled() else ["-X", "gil=0"]
    return [sys.executable, *flags, "-X", "utf8", "-B"]


def discover(root: Path, gate: str) -> list[str]:
    """List the gate's files. A match it cannot run is an error, never a silent omission."""
    found, base = [], root.resolve()
    for pattern in PATTERNS[gate]:
        for path in root.glob(pattern):
            rel = path.relative_to(root).as_posix()
            if path.is_file():
                if not path.resolve().is_relative_to(base):
                    raise OSError(f"{rel}: resolves outside the checkout")
                found.append(rel)
            elif not path.is_dir():
                raise OSError(f"{rel}: broken link or not a regular file")
    return sorted(found)


def result(path, status, start=None, **details):
    duration = 0.0 if start is None else round(time.perf_counter() - start, 6)
    return dict(path=path, status=status, duration_s=duration, **details)


def read_frozen(root, rel):
    """Read one regular file under eval/, never through a link, a FIFO or a device."""
    path = root / rel
    if not path.resolve().is_relative_to(root.resolve() / "eval"):
        raise ValueError("path outside eval")
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise ValueError("not a regular file")
    flags = os.O_RDONLY
    for name in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, name, 0)
    with open(os.open(path, flags), "rb") as handle:
        # The name may have been replaced since lstat.
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("not a regular file")
        raw = handle.read(MAX_FROZEN_BYTES + 1)
    if len(raw) > MAX_FROZEN_BYTES:
        raise ValueError(f"larger than {MAX_FROZEN_BYTES} bytes")
    return raw


def verify_file(root, manifest, name, expected, strict):
    start = time.perf_counter()
    rel = "eval/" + name
    try:
        raw = read_frozen(root, rel)
    except (OSError, ValueError, RuntimeError) as exc:
        return result(rel, "failed", start, manifest=manifest, reason=str(exc))
    raw_hash = hashlib.sha256(raw).hexdigest()
    lf_hash = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    drift = raw_hash != lf_hash
    reason = ""
    if lf_hash != expected:
        reason = f"LF SHA-256 mismatch: expected {expected}, got {lf_hash}"
    elif strict and drift:
        reason = "raw bytes contain CRLF"
    return result(rel, "failed" if reason else "passed", start, manifest=manifest,
                  raw_sha256=raw_hash, lf_sha256=lf_hash, expected_sha256=expected,
                  crlf_drift=drift, reason=reason)


def verify_frozen(root: Path, strict: bool = False) -> list[dict]:
    rows = []
    for manifest, required in MANIFESTS.items():
        try:
            lines = read_frozen(root, manifest).decode("ascii").splitlines()
        except (OSError, ValueError, RuntimeError) as exc:
            rows.append(result(manifest, "failed", reason=str(exc)))
            continue
        seen = set()
        for number, line in enumerate(lines, 1):
            if not line or line.startswith("#"):
                continue
            match = re.fullmatch(r"([0-9a-f]{64})  ([^\s\\:]+)", line)
            if not match:
                rows.append(result(manifest, "failed", reason=f"invalid entry on line {number}"))
                continue
            digest, name = match.groups()
            if name not in required:
                rows.append(result(manifest, "failed", reason=f"unexpected entry: {name}"))
                continue
            if name in seen:
                rows.append(result(manifest, "failed", reason=f"duplicate entry: {name}"))
                continue
            seen.add(name)
            rows.append(verify_file(root, manifest, name, digest, strict))
        for name in sorted(set(required) - seen):
            rows.append(result("eval/" + name, "failed", manifest=manifest,
                               reason=f"missing entry in {manifest}"))
    return rows


def compile_files(root, paths):
    rows = []
    # -B alone does not stop py_compile from writing into the checkout.
    with tempfile.TemporaryDirectory() as scratch:
        for i, path in enumerate(paths):
            start = time.perf_counter()
            try:
                py_compile.compile(str(root / path), cfile=str(Path(scratch) / f"{i}.pyc"),
                                   dfile=path, doraise=True)
            except (py_compile.PyCompileError, OSError, ValueError) as exc:
                rows.append(result(path, "failed", start, reason=str(exc)))
            else:
                rows.append(result(path, "passed", start))
    return rows


def windows_job(proc):
    """Close the job to reap any descendants that outlive the test process."""
    if os.name != "nt":
        return None
    job = kernel32.CreateJobObjectW(None, None)
    if job:
        limits = ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        configured = kernel32.SetInformationJobObject(
            job, JobObjectExtendedLimitInformation, ctypes.byref(limits), ctypes.sizeof(limits))
        # CPython owns the process handle. Only the job handle belongs to us.
        if configured and kernel32.AssignProcessToJobObject(job, int(proc._handle)):
            return job
        kernel32.CloseHandle(job)
    # An enclosing Windows job can disallow nested jobs.
    return None


_PROC_ROOT = "/proc"
_DEAD_PROC_STATES = frozenset({"Z", "X", "x"})


def _proc_stat(path):
    """Parse (state, pgrp, num_threads) from Linux /proc/<pid>/stat, or None."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return None
    end = raw.rfind(b")")
    if end < 0:
        return None
    fields = raw[end + 1:].split()
    if len(fields) < 3:
        return None
    try:
        state = fields[0].decode("ascii")
        pgrp = int(fields[2])
        threads = int(fields[17]) if len(fields) > 17 else 1
    except (UnicodeDecodeError, ValueError):
        return None
    return state, pgrp, threads


def _pid_could_be_in_group(pid, pgid, *, use_getpgid):
    if not use_getpgid:
        return True
    getpgid = getattr(os, "getpgid", None)
    if getpgid is None:
        return True
    try:
        member_pgid = getpgid(pid)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return type(member_pgid) is not int or member_pgid == pgid


def _group_has_live_members(pgid, proc_root=None):
    """Return whether POSIX process group pgid still has a non-zombie member."""
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    root = _PROC_ROOT if proc_root is None else proc_root
    use_getpgid = proc_root is None
    try:
        with os.scandir(root) as entries:
            saw_member = False
            for entry in entries:
                if not (entry.name.isascii() and entry.name.isdigit()):
                    continue
                parsed = _proc_stat(Path(entry.path, "stat"))
                if parsed is None:
                    if _pid_could_be_in_group(int(entry.name), pgid, use_getpgid=use_getpgid):
                        return True
                    continue
                state, member_pgid, threads = parsed
                if member_pgid != pgid:
                    continue
                saw_member = True
                if state not in _DEAD_PROC_STATES or threads > 1:
                    return True
    except OSError:
        return True
    return not saw_member


def _is_darwin_eperm(exc):
    return sys.platform == "darwin" and exc.errno == errno.EPERM


def _recorded_returncode(proc):
    rc = getattr(proc, "returncode", None)
    return rc if type(rc) is int else None


def _proc_exited(proc):
    if _recorded_returncode(proc) is not None:
        return True
    polled = proc.poll()
    return type(polled) is int and _recorded_returncode(proc) is not None


def _wait_for_group_exit(pgid, deadline, *, allow_zombies=False):
    """Return whether POSIX process group pgid exited by deadline."""
    last_eperm = None
    while True:
        try:
            if allow_zombies:
                if not _group_has_live_members(pgid):
                    return True
            else:
                os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        except PermissionError as exc:
            if not _is_darwin_eperm(exc):
                raise
            last_eperm = exc
        else:
            last_eperm = None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if last_eperm is not None:
                raise last_eperm
            return False
        time.sleep(min(0.02, remaining))


def _stop_posix_group(proc):
    deadline = time.monotonic() + 0.5
    sigterm_eperm = None
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        proc.wait(timeout=5)
        return
    except PermissionError as exc:
        if not _is_darwin_eperm(exc):
            raise
        if _recorded_returncode(proc) is None:
            polled = proc.poll()
            if not (type(polled) is int and _recorded_returncode(proc) is not None):
                if getattr(proc, "returncode", None) is not None or polled is not None:
                    raise
                sigterm_eperm = exc

    if sigterm_eperm is None:
        if _recorded_returncode(proc) is None:
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
        if _recorded_returncode(proc) is not None:
            # Descendants can outlive the group leader and ignore SIGTERM.
            try:
                if _wait_for_group_exit(proc.pid, deadline):
                    return
            except PermissionError as exc:
                if not _is_darwin_eperm(exc):
                    raise

    sigkill_eperm = None
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except PermissionError as exc:
        if not _is_darwin_eperm(exc):
            raise
        sigkill_eperm = exc
    if _recorded_returncode(proc) is None:
        if sigkill_eperm is not None:
            if not _proc_exited(proc):
                raise sigterm_eperm or sigkill_eperm
        else:
            proc.wait(timeout=5)
    if not _wait_for_group_exit(proc.pid, time.monotonic() + 5, allow_zombies=True):
        if sigkill_eperm is not None:
            raise sigterm_eperm or sigkill_eperm
        raise TimeoutError(f"process group {proc.pid} still present 5s after SIGKILL")


def _kill_now(proc):
    """End the group at once, without a grace period, when its orderly stop was interrupted."""
    if os.name != "nt":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        proc.kill()
        proc.wait(timeout=5)
    except (OSError, subprocess.SubprocessError):
        pass


def stop_tree(proc, job=None):
    """Stop the group, allowing POSIX tests a short grace period to exit."""
    try:
        if os.name != "nt":
            return _stop_posix_group(proc)
        if not job or not kernel32.TerminateJobObject(job, 1):
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=5, check=True)
        proc.wait(timeout=5)
    except (OSError, subprocess.SubprocessError) as exc:
        if os.name == "nt" or _recorded_returncode(proc) is None:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except (OSError, subprocess.SubprocessError) as fallback_exc:
                orig = str(exc) or type(exc).__name__
                fb = str(fallback_exc) or type(fallback_exc).__name__
                raise RuntimeError(f"{orig}; fallback cleanup failed: {fb}") from exc
        raise
    except BaseException:
        _kill_now(proc)
        raise


def child_args(root, gate, path):
    if gate not in ("eval", "desktop"):
        return [path]
    # Without a script entry point (e.g. tests_run_boundaries.py), use discovery.
    for node in ast.parse((root / path).read_bytes(), filename=path).body:
        match node:
            case ast.If(test=ast.Compare(left=ast.Name(id="__name__"), ops=[ast.Eq()],
                                         comparators=[ast.Constant(value="__main__")])):
                return [path]
    return ["-m", "unittest", "discover", "-s", Path(path).parent.as_posix(), "-p", Path(path).name]


def _read_log_and_scan_collection(log, *, scan_collection: bool) -> tuple[str, bool, bool]:
    """Read bounded display output and stream-scan full log for unittest collection summary."""
    log.seek(0)
    if not scan_collection:
        raw = log.read(MAX_OUTPUT_BYTES + 1)
        truncated = len(raw) > MAX_OUTPUT_BYTES
        output = raw[:MAX_OUTPUT_BYTES].decode("utf-8", errors="replace").replace("\r\n", "\n")
        return output, truncated, False

    retained = bytearray()
    truncated = False
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    pending = ""
    skip_line = False
    saw_positive = saw_zero = False

    def inspect_line(line: str) -> None:
        nonlocal saw_positive, saw_zero
        if line.endswith("\r"):
            line = line[:-1]
        if _RAN_POSITIVE_RE.match(line):
            saw_positive = True
        elif _RAN_ZERO_RE.match(line):
            saw_zero = True

    def feed_text(text: str) -> None:
        nonlocal pending, skip_line
        if not text:
            return
        pos = 0
        while pos < len(text):
            nl = text.find("\n", pos)
            if skip_line:
                if nl < 0:
                    return
                skip_line = False
                pos = nl + 1
                continue
            if nl >= 0:
                inspect_line(pending + text[pos:min(nl, pos + _LINE_SCAN_LIMIT)])
                pending = ""
                pos = nl + 1
                continue
            need = _LINE_SCAN_LIMIT - len(pending)
            if need > 0:
                pending += text[pos:pos + need]
            if len(pending) >= _LINE_SCAN_LIMIT:
                inspect_line(pending)
                pending = ""
                skip_line = True
            return

    while True:
        chunk = log.read(_LOG_CHUNK_BYTES)
        if not chunk:
            break
        if len(retained) < MAX_OUTPUT_BYTES:
            take = MAX_OUTPUT_BYTES - len(retained)
            retained.extend(chunk[:take])
            if len(chunk) > take:
                truncated = True
        else:
            truncated = True
        feed_text(decoder.decode(chunk, final=False))
    feed_text(decoder.decode(b"", final=True))
    if not skip_line and pending:
        inspect_line(pending)
    output = bytes(retained).decode("utf-8", errors="replace").replace("\r\n", "\n")
    return output, truncated, (saw_positive and not saw_zero)


def check_timeout(timeout):
    """Refuse a bound that cannot end a wait: every comparison with NaN is false."""
    if type(timeout) is not int and type(timeout) is not float or not 0 < timeout <= MAX_TIMEOUT_S:
        raise ValueError(f"timeout must be a positive number of at most {MAX_TIMEOUT_S} seconds")


def run_file(root, gate, path, timeout):
    start = time.perf_counter()
    spawn = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if os.name == "nt"
             else {"start_new_session": True})
    proc = None
    reason = cleanup_error = output = ""
    truncated = collected_ok = False
    try:
        check_timeout(timeout)
        argv = python_command() + child_args(root, gate, path)
        # Keep AF_UNIX socket paths short and collect even unremoved mkdtemp
        # directories left by the desktop checks. Never mutate os.environ.
        base = "/tmp" if sys.platform == "darwin" else None
        with tempfile.TemporaryDirectory(prefix="g-", dir=base) as scratch:
            env = dict(os.environ, TMPDIR=scratch, TMP=scratch, TEMP=scratch,
                       PYTHONPATH="core" if gate == "desktop" else ".",
                       PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
            # A grandchild inheriting a pipe must not hold communicate() open.
            with tempfile.TemporaryFile(dir=scratch) as log:
                proc = subprocess.Popen(argv, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                        stdout=log, stderr=subprocess.STDOUT, **spawn)
                job = None
                try:
                    job = windows_job(proc)
                    proc.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    reason = f"timeout after {timeout:g}s"
                finally:
                    try:
                        if proc.returncode is None:
                            stop_tree(proc, job)
                    except Exception as exc:
                        # Preserve the original failure and the child's diagnostics.
                        cleanup_error = str(exc) or type(exc).__name__
                    finally:
                        if job:
                            kernel32.CloseHandle(job)
                need_scan = gate in ("eval", "desktop") and not reason and not proc.returncode
                output, truncated, collected_ok = _read_log_and_scan_collection(log, scan_collection=need_scan)
    except (OSError, subprocess.SubprocessError, SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        # Source nested too deeply to parse raises the last two. It fails its own row only.
        words = str(exc) or type(exc).__name__
        if reason:
            cleanup_error = f"{cleanup_error}; {words}" if cleanup_error else words
        else:
            reason = words
    returncode = proc.returncode if proc is not None else None
    if returncode and not reason:
        reason = f"exit {returncode}"
    if gate in ("eval", "desktop") and not reason and not collected_ok:
        reason = "no tests collected"
    return result(path, "failed" if reason or cleanup_error else "passed", start,
                  returncode=returncode, output=output, truncated=truncated,
                  reason=reason, cleanup_error=cleanup_error)


def eval_skip(path, filters, platform_safe):
    """Determine exclusions before launch. Never reclassify a failed process."""
    name = Path(path).name
    if isinstance(filters, str):  # one filter, not a list of its characters
        filters = [filters]
    if filters and not any(f in name or fnmatch.fnmatchcase(name, f) for f in filters):
        return "excluded by --eval-filter"
    if platform_safe:
        if sys.platform != "linux" and name in {"tests_runner.py", "tests_review_3.py"}:
            return "--platform-safe: requires Linux /proc"
        if os.name == "nt" and name in {
            "tests_answer_431.py", "tests_devset.py", "tests_harvest.py",
            "tests_heldout.py", "tests_review_1.py", "tests_review_2.py", "tests_review_4.py",
            "tests_round_6.py", "tests_round_7.py", "tests_scratch.py", "tests_tracked_ignored.py",
        }:
            return "--platform-safe: requires POSIX scratch directories, links or signals"
    return ""


def run_gate(root, gate, args):
    if gate == "frozen":
        return verify_frozen(root, args.strict_raw_lf)
    paths = discover(root, gate)
    if gate == "compile":
        return compile_files(root, paths)

    def check(path):
        if gate == "eval":
            reason = eval_skip(path, args.eval_filter, args.platform_safe)
            if reason:
                return result(path, "skipped", reason=reason)
        return run_file(root, gate, path, args.timeout)

    if gate == "desktop":
        # Independent fixtures. map preserves sorted discovery order.
        with ThreadPoolExecutor(max_workers=6) as pool:
            return list(pool.map(check, paths))
    return [check(path) for path in paths]


def summarize(rows):
    counts = {status: sum(row["status"] == status for row in rows)
              for status in ("passed", "failed", "skipped")}
    error = ""
    if not rows:
        error = "no files discovered"
    elif counts["skipped"] == len(rows):
        error = "no files selected"
    return dict(total=len(rows), **counts, files=rows, error=error)


def report(root, args):
    gates = {}
    for name in ("frozen", *PATTERNS):
        requested = getattr(args, name.replace("-", "_"))
        if requested or (args.all and (name != "check-c" or args.include_check_c)):
            try:
                gates[name] = summarize(run_gate(root, name, args))
            except OSError as exc:
                gates[name] = summarize([])
                gates[name]["error"] = str(exc)
    drift = sorted(row["path"] for row in gates.get("frozen", {}).get("files", [])
                   if row.get("crlf_drift"))
    passed = all(not (g["failed"] or g["error"]) for g in gates.values())
    return dict(python=platform.python_version(), gil_enabled=gil_enabled(), platform=sys.platform,
                gates=gates, crlf_drift=drift, passed=passed)


def format_report(summary):
    yield f"Python {summary['python']} {summary['platform']} gil_enabled={summary['gil_enabled']}"
    for name, gate in summary["gates"].items():
        yield f"{name}: {gate['passed']} passed, {gate['failed']} failed, {gate['skipped']} skipped"
        if gate["error"]:
            yield gate["error"]
        for row in gate["files"]:
            line = f"  {row['status']} {row['path']} ({row['duration_s']:.3f}s)"
            yield f"{line} {row.get('reason', '')}".rstrip()
            if row.get("cleanup_error"):
                yield f"    cleanup failed: {row['cleanup_error']}"
            if row["status"] == "failed" and row.get("output"):
                yield row["output"].rstrip()
            if row.get("truncated"):
                yield f"    output truncated at {MAX_OUTPUT_BYTES} bytes"
    if "frozen" in summary["gates"]:
        yield "crlf_drift: " + json.dumps(summary["crlf_drift"])
    yield "PASS" if summary["passed"] else "FAIL"


def main(argv=None, *, root=ROOT, stdout=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("frozen", *PATTERNS):
        parser.add_argument("--" + name, action="store_true")
    parser.add_argument("--all", action="store_true", help="frozen, compile, desktop and eval")
    parser.add_argument("--include-check-c", action="store_true", help="add campaigns to --all")
    parser.add_argument("--strict-raw-lf", action="store_true", help="fail frozen checks on CRLF")
    parser.add_argument("--eval-filter", action="append", metavar="PATTERN",
                        help="eval filename substring or shell glob, repeat for alternatives")
    parser.add_argument("--platform-safe", action="store_true",
                        help="list and skip incompatible eval files before launching")
    parser.add_argument("--timeout", type=float, default=180, help="seconds per subprocess (default 180)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    if not (args.all or args.frozen or args.compile or args.desktop or args.eval or args.check_c):
        parser.error("select at least one gate or --all")
    if args.include_check_c and not args.all:
        parser.error("--include-check-c requires --all")
    if (args.eval_filter or args.platform_safe) and not (args.eval or args.all):
        parser.error("eval options require --eval or --all")
    if args.strict_raw_lf and not (args.frozen or args.all):
        parser.error("--strict-raw-lf requires --frozen or --all")
    if not 0 < args.timeout <= MAX_TIMEOUT_S:
        parser.error(f"--timeout must be positive and at most {MAX_TIMEOUT_S} seconds")
    summary = report(root, args)
    output = json.dumps(summary, sort_keys=True) if args.json else "\n".join(format_report(summary))
    print(output, file=stdout)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
