#!/usr/bin/env python3
"""Measure one child host's ready time and idle memory; print three JSON rows.

Live measurement requires Linux (/proc/<pid>/status for the memory and pollable pipes for the
ready line). Off Linux the tool still judges every figure, then returns clean unavailable rows
that name the platform, without looking at /proc or starting a child process.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import queue
import reprlib
import select
import stat
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

READY_TIMEOUT_S = 10.0
STOP_TIMEOUT_S = 5.0
# Named values to settle (a guess each, not a measured budget): the size of one read of the
# host's output, how long the main path waits for the reader to end after the host is
# stopped, and the longest single wait of the reader for the pipe to be readable (the most
# it takes the reader to see the stop mark).
DRAIN_CHUNK_BYTES = 65536
READER_JOIN_S = 0.5
READER_WAIT_S = 0.05
# The least reader_wait_s the check takes (a first value, a guess): a wait of 0 returns at once,
# so the reader would look at the pipe without pause while the host is quiet and keep a
# processor busy; on Linux poll waits at least one millisecond for any wait above 0.
READER_WAIT_FLOOR_S = 0.001
# The most bytes the reader keeps before the ready line is seen, its newline included (a first
# value, a guess, not a measured budget: one default read of the host's output, far above the 6
# bytes the built-in host prints). A host that writes this many bytes with no newline is said to
# have a start line longer than the bound and none of its bytes are kept after that. The floor
# is the one byte of a lone newline, which is a ready line. The ceiling keeps what the reader
# holds before the ready line (the gathered line, its one copy handed to the main path and one
# read) to about 3 MiB.
READY_LINE_MAX_BYTES = 65536
READY_LINE_MAX_FLOOR_BYTES = 1
READY_LINE_MAX_CEILING_BYTES = 1024 * 1024


# The most bytes read of a status file (the kernel's own is a few KiB) and the most digits taken
# for a kB figure of it (first values, guesses, far above any real one).
STATUS_MAX_BYTES = 1024 * 1024
STATUS_MAX_DIGITS = 18


def platform_supported(platform_name: str | None = None) -> bool:
    """True only on Linux, where /proc/<pid>/status and pollable pipes exist."""
    name = sys.platform if platform_name is None else platform_name
    return name.startswith("linux")


def unsupported_platform_reason(platform_name: str | None = None) -> str:
    """One-line reason returned in unavailable rows off Linux."""
    name = sys.platform if platform_name is None else platform_name
    return (
        f"unsupported platform {name!r}: tools/host_measure.py requires Linux "
        "(/proc and pollable pipes)"
    )


def builtin_command() -> list[str]:
    """Return the minimal isolated, idling interpreter command."""
    program = "import time\nprint('ready', flush=True)\nwhile True: time.sleep(3600)"
    return [sys.executable, "-I", "-X", "utf8", "-B", "-c", program]


def parse_status(text: str) -> tuple[int, int]:
    """Extract (VmRSS, VmHWM), converting proc's kB labels to integer KiB."""
    values = {}
    for line in text.splitlines():
        key, separator, raw = line.partition(":")
        fields = raw.split()
        if separator and key in ("VmRSS", "VmHWM") and len(fields) == 2 and fields[1] == "kB":
            # int() alone would also take a sign, "1_0" and digits of other scripts.
            digits = fields[0]
            if digits.isascii() and digits.isdigit() and len(digits) <= STATUS_MAX_DIGITS:
                if key in values:
                    raise ValueError(f"status repeats {key}")
                values[key] = int(digits)
    missing = [key for key in ("VmRSS", "VmHWM") if key not in values]
    if missing:
        raise ValueError("status lacks valid kB lines: " + ", ".join(missing))
    return values["VmRSS"], values["VmHWM"]


def read_memory(pid: int, proc_root: str | Path = "/proc") -> tuple[int, int]:
    """Read resident and peak resident memory for pid beneath proc_root."""
    if type(pid) is not int or pid < 1:
        raise ValueError("pid must be a positive int exactly, so it names one folder of proc_root")
    path = Path(proc_root) / str(pid) / "status"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        # A FIFO or a device in its place would hold the run, and the host with it.
        if not stat.S_ISREG(os.lstat(path).st_mode):
            raise OSError("not a regular file")
        with open(os.open(path, flags), "rb") as handle:
            raw = handle.read(STATUS_MAX_BYTES + 1)
        if len(raw) > STATUS_MAX_BYTES:
            raise OSError(f"longer than {STATUS_MAX_BYTES} bytes")
        return parse_status(raw.decode("utf-8", "replace"))
    except OSError as exc:
        raise ValueError(f"cannot read status file {path}: {exc}") from exc


def start_host(command: list[str]) -> subprocess.Popen[bytes]:
    """Start only the requested child, with a pipe for its ready line."""
    return subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    )


def stop_host(process: subprocess.Popen[bytes]) -> None:
    """End this exact child through its handle, escalating only if necessary."""
    if process.poll() is None:
        try:
            process.terminate()
        except OSError:
            pass
    try:
        process.wait(timeout=STOP_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except OSError:
            pass
        process.wait()
    except BaseException:  # an interrupt of the grace period still ends the host
        try:
            process.kill()
        except OSError:
            pass
        process.wait()
        raise


def drain_output(stream, chunk_bytes: int, should_stop=lambda: False, counted: int = 0) -> int:
    """Read stream to its end in chunks, discard every byte, return how many were read.

    No byte is kept: memory is bounded by one chunk whatever the host writes. An error
    while reading ends the drain quietly; it is never a failed measurement. counted is
    what was already read and dropped after the ready line.
    """
    total = counted
    while not should_stop():
        try:
            chunk = stream.read1(chunk_bytes)
        except Exception:
            break
        if not chunk:
            break
        total += len(chunk)
        del chunk
    return total


class PipeOutput:
    """The read end of the host's output, read only when bytes are there.

    read1 never sits in a read that only the far end can finish: it waits for the pipe to
    be readable for at most wait_s at a time, looks at the stop mark between waits, and
    then reads what is there without blocking. It returns b"" at the end of the output or
    once the stop mark is set. It never closes the pipe, and it holds the pipe's file object,
    so the descriptor cannot be released and its number reused while a reader still uses it.
    It waits with poll only: off Linux, or where select has no poll, it refuses with OSError
    before it touches the stream (select.select takes only sockets on some platforms).
    """

    def __init__(self, stream, wait_s: float, stop: threading.Event) -> None:
        if not platform_supported() or not hasattr(select, "poll"):
            raise OSError(unsupported_platform_reason())
        self.stream = stream
        fd = self.fd = stream.fileno()
        self.wait_s = wait_s
        self.stop = stop
        os.set_blocking(fd, False)
        self.poller = select.poll()
        self.poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)

    def readable(self) -> bool:
        return bool(self.poller.poll(self.wait_s * 1000.0))

    def read1(self, size: int) -> bytes:
        while not self.stop.is_set():
            if not self.readable():
                continue
            try:
                return os.read(self.fd, size)
            except BlockingIOError:
                continue
        return b""


def _type_cause(name: str, value, *, count: bool = False) -> str | None:
    """Why value cannot be taken for the figure name, judged by its exact type alone; or None.

    Only type(value) is read, and it is compared by identity with float and int, so no method
    of the value or of its type runs here: no conversion, comparison, hash, repr, str, format or
    attribute of the type. A bool, a subclass of float or of int, a Decimal, a Fraction and every
    other type are refused, so no code of the caller's runs in the tool for the seven numeric
    figures (runs, idle_s, ready_timeout_s, drain_chunk_bytes, ready_line_max_bytes,
    reader_join_s and reader_wait_s).
    command and proc_root are the caller's own values and are used as given. A count
    (count=True) must be an int exactly.
    """
    kind = type(value)
    if kind is int or (kind is float and not count):
        return None
    if count:
        return (
            f"{name} must be an int exactly, not a bool, not a subclass and not another number "
            "type; turn it into an int before the call."
        )
    return (
        f"{name} must be a float or an int exactly, not a subclass and not another number type; "
        "turn it into a float before the call."
    )


def _said(value, unit: str = "", *, count: bool = False) -> str:
    """A figure's value for the words of a refusal, shown only when its type is one taken.

    That is an exact float or int (an exact int for a count): the interpreter's own types, so
    writing them out runs no code of the caller's; an int too long for the interpreter to write
    out is named so. Any other value is not shown at all, and neither is its type's name.
    """
    kind = type(value)
    if kind is float and not count:
        shown = f"{value:g}"
    elif kind is int:
        try:
            shown = reprlib.repr(value)
        except ValueError:
            shown = "an int too long to be written out"
    elif count:
        return "not shown (it is not an int exactly)"
    else:
        return "not shown (it is not a float or an int exactly)"
    return f"{shown} {unit}" if unit else shown


def _not_finite(value) -> bool:
    """For an exact float or int: whether it is nan or an infinity (an int never is)."""
    return type(value) is float and not math.isfinite(value)


def check_reader_waits(reader_join_s, reader_wait_s) -> tuple[float, float]:
    """Judge the reader's two waits and hand them back as plain floats.

    The reader waits for the pipe at most reader_wait_s at a time and looks at the stop mark
    between waits; the main path waits at most reader_join_s for it to end. Each figure is taken
    only when its type is exactly float or exactly int (_type_cause). That is decided by
    type(value) alone and before anything else, so no method of a given wait or of its type is
    ever called and no code of the caller's runs in the tool for the two waits (check_figures
    does the same for the other five numeric figures: runs, idle_s, ready_timeout_s,
    drain_chunk_bytes and ready_line_max_bytes; command and proc_root are the caller's own
    values and are used as
    given): a bool, a subclass of float or of int, a Decimal, a Fraction and every other type
    are refused, and a caller with another number type turns it into a float before the call.
    The rules then judge the two exact values with
    the interpreter's own comparisons: a pair in which either is not finite, reader_wait_s is
    below 0 (poll would then wait without a bound) or below READER_WAIT_FLOOR_S (the reader would
    look at the pipe without pause), reader_join_s is above threading.TIMEOUT_MAX (the join would
    raise OverflowError and leave the reader and the read end behind) or reader_join_s is not
    greater than reader_wait_s is refused with ValueError, before anything is started. Otherwise
    the two are returned as plain floats (each is at most the limit, so the float is the value
    itself), and measure_once and measure_runs use only those from then on. The words name both
    figures, show a figure's value only when it is an exact float or int (_said), then the cause.
    The limit of the join is the interpreter's own and the floor is READER_WAIT_FLOOR_S, both read
    each time the check runs. That every value of either wait is refused with nothing started or
    accepted and leaves nothing, and that no method of a refused value is called, is held by a
    generated test over a table of values in tools/test_host_measure.py whose counting values
    count their own calls.
    """
    join_limit_s = threading.TIMEOUT_MAX
    floor_s = READER_WAIT_FLOOR_S
    join_cause = _type_cause("reader_join_s", reader_join_s)
    wait_cause = _type_cause("reader_wait_s", reader_wait_s)
    if join_cause or wait_cause:
        cause = " ".join(words for words in (join_cause, wait_cause) if words)
    elif _not_finite(reader_join_s):
        cause = "reader_join_s is not a finite number."
    elif _not_finite(reader_wait_s):
        cause = "reader_wait_s is not a finite number."
    elif reader_wait_s < 0:
        cause = "reader_wait_s is below 0, so the reader's wait for the pipe would have no bound."
    elif reader_wait_s < floor_s:
        cause = (
            f"reader_wait_s is below {floor_s:g} seconds (READER_WAIT_FLOOR_S), so the reader "
            "would look at the pipe without pause while the host is quiet and keep a processor "
            "busy."
        )
    elif reader_join_s > join_limit_s:
        cause = (
            f"reader_join_s is above {join_limit_s:.15g} seconds, the longest wait for a thread "
            "this interpreter allows (threading.TIMEOUT_MAX), so the wait for the reader would "
            "raise OverflowError."
        )
    elif reader_join_s <= reader_wait_s:
        cause = (
            "reader_join_s is not greater than reader_wait_s, so the run could stop waiting for "
            "the reader before the reader's last wait ends."
        )
    else:
        return float(reader_join_s), float(reader_wait_s)
    raise ValueError(
        f"the reader's two waits do not fit: reader_join_s is {_said(reader_join_s, 'seconds')} "
        f"and reader_wait_s is {_said(reader_wait_s, 'seconds')}. {cause} The reader waits up to "
        "reader_wait_s at a time for the host's output and the run waits up to reader_join_s "
        "for the reader to end, so both must be floats or ints exactly (not a bool, not a "
        f"subclass, not another number type), finite, reader_wait_s not below {floor_s:g} "
        "seconds and reader_join_s greater than reader_wait_s and not above "
        f"{join_limit_s:.15g} seconds; with this pair the reader and the read end could be left "
        "behind. Nothing was started. Pass measure_once or measure_runs a reader_join_s above "
        f"reader_wait_s and not above {join_limit_s:.15g} seconds (the defaults are "
        f"{READER_JOIN_S:g} and {READER_WAIT_S:g} seconds)."
    )


def check_figures(
    *, idle_s, ready_timeout_s, drain_chunk_bytes, reader_join_s, reader_wait_s, runs=1,
    ready_line_max_bytes=READY_LINE_MAX_BYTES,
) -> tuple[float, float]:
    """Judge every numeric figure of a measurement before anything is started.

    The figures are runs (measure_runs; measure_once measures once), idle_s, ready_timeout_s,
    drain_chunk_bytes, ready_line_max_bytes, reader_join_s and reader_wait_s. Each is first
    judged by its exact type alone (_type_cause: the three counts, runs, drain_chunk_bytes and
    ready_line_max_bytes, an int exactly; the others a float or an int exactly), so no method of
    a given value or of its type is called; then by the interpreter's own comparisons: runs and
    drain_chunk_bytes not below 1; ready_line_max_bytes not below READY_LINE_MAX_FLOOR_BYTES and
    not above READY_LINE_MAX_CEILING_BYTES (both read each time the check runs); idle_s finite and
    not below 0; ready_timeout_s finite, above 0 and not above threading.TIMEOUT_MAX; the two
    waits as check_reader_waits says. The first figure that does not fit is refused with
    ValueError naming it, its value only when its type is one taken (_said), the cause, that
    nothing was started and what to pass. The accepted figures are used as given (each is an
    exact float or int); the two waits are handed back as plain floats.
    """
    limit_s = threading.TIMEOUT_MAX

    def refuse(name: str, value, unit: str, cause: str, remedy: str, count: bool = False):
        shown = _said(value, unit, count=count)
        raise ValueError(f"{name} is {shown}. {cause} Nothing was started. {remedy}")

    cause = _type_cause("runs", runs, count=True)
    if cause is None and runs < 1:
        cause = "runs is below 1, so nothing would be measured."
    if cause:
        refuse("runs", runs, "", cause, "Pass measure_runs a runs of 1 or more.", True)
    cause = _type_cause("idle_s", idle_s)
    if cause is None and _not_finite(idle_s):
        cause = "idle_s is not a finite number."
    elif cause is None and idle_s < 0:
        cause = "idle_s is below 0, and a run cannot idle for less than no time."
    if cause:
        refuse(
            "idle_s", idle_s, "seconds", cause,
            "Pass measure_once or measure_runs an idle_s that is finite and not below 0.",
        )
    cause = _type_cause("ready_timeout_s", ready_timeout_s)
    if cause is None and _not_finite(ready_timeout_s):
        cause = "ready_timeout_s is not a finite number."
    elif cause is None and ready_timeout_s <= 0:
        cause = "ready_timeout_s is not above 0, so the run would not wait for the ready line."
    elif cause is None and ready_timeout_s > limit_s:
        cause = (
            f"ready_timeout_s is above {limit_s:.15g} seconds, the longest wait this interpreter "
            "allows (threading.TIMEOUT_MAX), so the wait for the ready line would raise "
            "OverflowError."
        )
    if cause:
        refuse(
            "ready_timeout_s", ready_timeout_s, "seconds", cause,
            f"Pass measure_once or measure_runs a ready_timeout_s above 0 and not above "
            f"{limit_s:.15g} seconds (the default is {READY_TIMEOUT_S:g} seconds).",
        )
    cause = _type_cause("drain_chunk_bytes", drain_chunk_bytes, count=True)
    if cause is None and drain_chunk_bytes < 1:
        cause = (
            "drain_chunk_bytes is below 1, so a read of the host's output would bring nothing "
            "and look like its end."
        )
    if cause:
        refuse(
            "drain_chunk_bytes", drain_chunk_bytes, "bytes", cause,
            f"Pass measure_once or measure_runs a drain_chunk_bytes of 1 or more (the default "
            f"is {DRAIN_CHUNK_BYTES}).", True,
        )
    floor_bytes = READY_LINE_MAX_FLOOR_BYTES
    ceiling_bytes = READY_LINE_MAX_CEILING_BYTES
    cause = _type_cause("ready_line_max_bytes", ready_line_max_bytes, count=True)
    if cause is None and ready_line_max_bytes < floor_bytes:
        cause = (
            f"ready_line_max_bytes is below {floor_bytes} (READY_LINE_MAX_FLOOR_BYTES), so not "
            "even a lone newline could be taken as a ready line."
        )
    elif cause is None and ready_line_max_bytes > ceiling_bytes:
        cause = (
            f"ready_line_max_bytes is above {ceiling_bytes} (READY_LINE_MAX_CEILING_BYTES), the "
            "most the reader may keep of the host's output before its ready line."
        )
    if cause:
        refuse(
            "ready_line_max_bytes", ready_line_max_bytes, "bytes", cause,
            f"Pass measure_once or measure_runs a ready_line_max_bytes from {floor_bytes} to "
            f"{ceiling_bytes} (the default is {READY_LINE_MAX_BYTES}).", True,
        )
    return check_reader_waits(reader_join_s, reader_wait_s)


# What the reader hands the main path when ready_line_max_bytes bytes came with no newline.
_LINE_TOO_LONG = object()

_PATH_TYPE = type(Path())  # the concrete path type Path() makes here (PosixPath on Linux)


def check_proc_root(proc_root) -> str | Path:
    """Judge proc_root before anything is started; hand it back as given.

    proc_root is taken only when its type is exactly str or exactly the path type Path() makes
    on this platform, judged by type() and identity alone, so no method of a given value or of
    its type runs here; and only when it names a folder that exists (os.path.isdir, on the
    interpreter's own types). Anything else is refused with ValueError before the host is
    started, where a proc_root of a wrong type used to raise out of measure_once after the host
    had run its idle and a folder that does not exist gave a failed reading after the run.
    The words show the value only when it is an exact str or path.
    """
    kind = type(proc_root)
    if kind is not str and kind is not _PATH_TYPE:
        shown = "not shown (it is not a str or a path exactly)"
        cause = (
            "proc_root must be a str or a pathlib path exactly, not a subclass and not another "
            "type; turn it into a str before the call."
        )
    elif not os.path.isdir(proc_root):
        shown = reprlib.repr(str(proc_root))
        cause = (
            "proc_root names no folder that exists, so the host's memory could not be read "
            "after the run."
        )
    else:
        return proc_root
    raise ValueError(
        f"proc_root is {shown}. {cause} Nothing was started. Pass measure_once or measure_runs "
        "a proc_root that names a folder that exists, as a str (the default is /proc)."
    )


def measure_once(
    command: list[str], *, idle_s: float = 2.0, proc_root: str | Path = "/proc",
    ready_timeout_s: float = READY_TIMEOUT_S, drain_chunk_bytes: int = DRAIN_CHUNK_BYTES,
    reader_join_s: float = READER_JOIN_S, reader_wait_s: float = READER_WAIT_S,
    ready_line_max_bytes: int = READY_LINE_MAX_BYTES,
) -> tuple[float | None, int | None, int | None, str | None]:
    """Return start milliseconds, RSS KiB, peak KiB, and an optional error."""
    # Every numeric figure (idle_s, ready_timeout_s, drain_chunk_bytes, ready_line_max_bytes,
    # reader_join_s and reader_wait_s; measure_runs also judges runs) is judged before anything
    # is started, its exact type first, so no code of the caller's runs here for those seven
    # figures; from here
    # on the two waits are the plain floats the check hands back and the other figures are
    # exact floats or ints as given. command and proc_root are the caller's own values and are
    # used as given; proc_root is first judged by check_proc_root, before anything is started.
    # Off Linux the figures are still judged, then the run is unavailable: /proc is not looked
    # at and no child is started.
    reader_join_s, reader_wait_s = check_figures(
        idle_s=idle_s, ready_timeout_s=ready_timeout_s, drain_chunk_bytes=drain_chunk_bytes,
        reader_join_s=reader_join_s, reader_wait_s=reader_wait_s,
        ready_line_max_bytes=ready_line_max_bytes,
    )
    if not platform_supported():
        return None, None, None, unsupported_platform_reason()
    proc_root = check_proc_root(proc_root)
    started = time.monotonic()
    try:
        process = start_host(command)
    except (OSError, ValueError) as exc:  # ValueError: a NUL in the command
        reason = f"cannot start child: {exc}"
        return None, None, None, reason
    ready_lines: queue.Queue = queue.Queue(maxsize=1)
    # The reader never waits without a bound, so it can always be ended: it waits for the
    # pipe to be readable for at most reader_wait_s at a time, looks at the stop mark between
    # waits and reads only what is there. Only the main path closes the read end: in every
    # outcome it stops the host, sets the stop mark, joins the reader within reader_join_s
    # and then closes the read end itself, once, after the reader has ended, so the close
    # never races a read (on the free-threaded build such a race can raise or block). The
    # reader is started inside the guarded part: a reader that cannot be started ends the
    # run with the host stopped and the read end shut. After a run the tool holds the
    # threads and the descriptors it held before it. check_figures takes only exact floats
    # and ints and refuses at entry a reader_join_s that is not greater than reader_wait_s or
    # is above threading.TIMEOUT_MAX, and hands back the two waits as plain floats; only
    # those are used here, so the join outlasts the reader's last wait and never overflows,
    # and no method of a figure the caller gave is called; should the reader
    # still not have ended (the system did not schedule it, or other threads of the
    # measuring process held the interpreter lock, for the difference between the two
    # figures), the main path does not shut the read end under it; the reader holds the file
    # object, which is released when the reader ends.
    stop = threading.Event()
    try:
        output = PipeOutput(process.stdout, reader_wait_s, stop)
    except Exception as exc:
        stop_host(process)
        process.stdout.close()
        return None, None, None, f"cannot read ready line: {exc}"
    except BaseException:
        stop_host(process)
        process.stdout.close()
        raise

    def read_ready() -> None:
        pending = bytearray()  # the ready line while it is gathered, never a byte after it
        while True:
            # Before the ready line no read asks for more than the room left under
            # ready_line_max_bytes, so pending never holds more than that many bytes.
            room = ready_line_max_bytes - len(pending)
            if room <= 0:  # the bound is full and no newline came
                del pending
                ready_lines.put((_LINE_TOO_LONG, time.monotonic()))
                drain_output(output, drain_chunk_bytes, stop.is_set)
                return
            try:
                chunk = output.read1(min(drain_chunk_bytes, room))
            except Exception as exc:  # surfaced as data, never as a failing measurement
                ready_lines.put((exc, time.monotonic()))
                return
            arrived = time.monotonic()
            if not chunk:
                if not stop.is_set():  # the end of the output before a complete line
                    ready_lines.put((bytes(pending), arrived))
                return
            newline = chunk.find(b"\n")
            if newline < 0:
                pending += chunk
                continue
            pending += chunk[:newline + 1]
            ready_lines.put((bytes(pending), arrived))
            del pending
            # After the ready line every byte is dropped: the rest of this chunk is counted.
            drain_output(output, drain_chunk_bytes, stop.is_set, len(chunk) - newline - 1)
            return

    reader = threading.Thread(target=read_ready, daemon=True)
    try:
        try:
            reader.start()
        except Exception as exc:  # such as "can't start new thread" when threads run out
            return None, None, None, f"cannot start the reader of the host's output: {exc}"
        try:
            remaining = max(0.0, started + ready_timeout_s - time.monotonic())
            line, printed_at = ready_lines.get(timeout=remaining)
        except queue.Empty:
            return None, None, None, f"no ready line within {ready_timeout_s:g} seconds"
        if isinstance(line, Exception):
            return None, None, None, f"cannot read ready line: {line}"
        if line is _LINE_TOO_LONG:
            return None, None, None, (
                f"child wrote {ready_line_max_bytes} bytes with no newline, so its start line is "
                f"longer than the bound of {ready_line_max_bytes} bytes (ready_line_max_bytes); "
                "not a ready line, and no more of it was kept. Pass a larger ready_line_max_bytes, "
                f"up to {READY_LINE_MAX_CEILING_BYTES}, if the host's ready line is that long."
            )
        if not line:
            return None, None, None, "child exited before printing a ready line"
        if not line.endswith(b"\n"):
            return None, None, None, (
                "child ended its output after an unterminated fragment, not a ready line"
            )
        start_ms = (printed_at - started) * 1000.0
        try:
            time.sleep(idle_s)
        except (OverflowError, OSError) as exc:  # an idle longer than the system can sleep
            return start_ms, None, None, f"cannot idle for {_said(idle_s, 'seconds')}: {exc}"
        try:
            rss_kib, peak_kib = read_memory(process.pid, proc_root)
        except (OSError, ValueError) as exc:
            return start_ms, None, None, str(exc)
        return start_ms, rss_kib, peak_kib, None
    finally:
        try:
            stop_host(process)
        finally:  # an interrupted stop still ends the reader and shuts the read end
            stop.set()
            if reader.is_alive():
                reader.join(timeout=reader_join_s)
            if not reader.is_alive():
                try:
                    process.stdout.close()
                except Exception:
                    pass


def measure_runs(
    command: list[str], *, runs: int = 5, idle_s: float = 2.0,
    proc_root: str | Path = "/proc", ready_timeout_s: float = READY_TIMEOUT_S,
    drain_chunk_bytes: int = DRAIN_CHUNK_BYTES, reader_join_s: float = READER_JOIN_S,
    reader_wait_s: float = READER_WAIT_S, ready_line_max_bytes: int = READY_LINE_MAX_BYTES,
) -> list[tuple[float | None, int | None, int | None, str | None]]:
    """Measure sequential child processes (each run is unavailable off Linux)."""
    reader_join_s, reader_wait_s = check_figures(
        runs=runs, idle_s=idle_s, ready_timeout_s=ready_timeout_s,
        drain_chunk_bytes=drain_chunk_bytes, reader_join_s=reader_join_s,
        reader_wait_s=reader_wait_s, ready_line_max_bytes=ready_line_max_bytes,
    )
    if platform_supported():
        proc_root = check_proc_root(proc_root)
    return [
        measure_once(
            command, idle_s=idle_s, proc_root=proc_root, ready_timeout_s=ready_timeout_s,
            drain_chunk_bytes=drain_chunk_bytes, reader_join_s=reader_join_s,
            reader_wait_s=reader_wait_s, ready_line_max_bytes=ready_line_max_bytes,
        )
        for _ in range(runs)
    ]


def _is_sample(value) -> bool:
    """Whether value is a measurement: an exact int or float, finite, not negative, fit for a mean."""
    if type(value) is not int and type(value) is not float:
        return False
    return 0 <= value <= sys.float_info.max / 2


def result_rows(results: list[tuple], command: list[str]) -> list[dict[str, str]]:
    """Summarize measurements without inventing values for missing samples."""
    context = (
        f"command={command!r}; kernel={platform.release()}; "
        "measured, one host, not a budget"
    )

    def row(name: str, index: int) -> dict[str, str]:
        values = [result[index] for result in results if _is_sample(result[index])]
        if values:
            status = "ok"
            if index == 0:
                detail = (
                    f"median_ms={statistics.median(values):.3f}; "
                    f"range_ms={min(values):.3f}..{max(values):.3f}"
                )
            else:
                detail = f"median_kib={statistics.median(values):.3f}"
            detail += f"; successful_runs={len(values)}/{len(results)}"
        else:
            status = "unavailable"
            reasons = "; ".join(dict.fromkeys(
                result[3] or "a sample is not a finite number of at least 0"
                for result in results if result[3] or result[index] is not None
            ))
            detail = "reason=" + (reasons or "no successful measurement")
        return {"name": name, "status": status, "detail": f"{detail}; {context}"}

    return [row("host_start_ms", 0), row("host_idle_rss_kib", 1), row("host_peak_rss_kib", 2)]


def main(argv: list[str] | None = None, *, proc_root: str | Path = "/proc") -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--idle-s", type=float, default=2.0)
    parser.add_argument("--ready-timeout-s", type=float, default=READY_TIMEOUT_S)
    parser.add_argument("--ready-line-max-bytes", type=int, default=READY_LINE_MAX_BYTES)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    if not math.isfinite(args.idle_s) or args.idle_s < 0:
        parser.error("--idle-s must be finite and non-negative")
    if not math.isfinite(args.ready_timeout_s) or args.ready_timeout_s <= 0:
        parser.error("--ready-timeout-s must be finite and positive")
    if args.ready_timeout_s > threading.TIMEOUT_MAX:
        parser.error(f"--ready-timeout-s must be at most {threading.TIMEOUT_MAX:.15g}")
    if not READY_LINE_MAX_FLOOR_BYTES <= args.ready_line_max_bytes <= READY_LINE_MAX_CEILING_BYTES:
        parser.error(
            f"--ready-line-max-bytes must be from {READY_LINE_MAX_FLOOR_BYTES} to "
            f"{READY_LINE_MAX_CEILING_BYTES}: the most bytes kept of the host's output before "
            f"its ready line (the default is {READY_LINE_MAX_BYTES})"
        )
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    command = command or builtin_command()
    results = measure_runs(
        command, runs=args.runs, idle_s=args.idle_s, proc_root=proc_root,
        ready_timeout_s=args.ready_timeout_s, ready_line_max_bytes=args.ready_line_max_bytes,
    )
    for row in result_rows(results, command):
        print(json.dumps(row, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
