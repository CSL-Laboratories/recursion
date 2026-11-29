#!/usr/bin/env python3
"""Measure one child host's ready time and idle memory; print three JSON rows."""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import queue
import reprlib
import select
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
            try:
                values[key] = int(fields[0])
            except ValueError:
                pass
    missing = [key for key in ("VmRSS", "VmHWM") if key not in values]
    if missing:
        raise ValueError("status lacks valid kB lines: " + ", ".join(missing))
    return values["VmRSS"], values["VmHWM"]


def read_memory(pid: int, proc_root: str | Path = "/proc") -> tuple[int, int]:
    """Read resident and peak resident memory for pid beneath proc_root."""
    path = Path(proc_root) / str(pid) / "status"
    try:
        return parse_status(path.read_text(encoding="utf-8"))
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
    """

    def __init__(self, stream, wait_s: float, stop: threading.Event) -> None:
        self.stream = stream
        fd = self.fd = stream.fileno()
        self.wait_s = wait_s
        self.stop = stop
        os.set_blocking(fd, False)
        if hasattr(select, "poll"):
            self.poller = select.poll()
            self.poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR)
        else:
            self.poller = None

    def readable(self) -> bool:
        if self.poller is not None:
            return bool(self.poller.poll(self.wait_s * 1000.0))
        return bool(select.select([self.fd], [], [], self.wait_s)[0])

    def read1(self, size: int) -> bytes:
        while not self.stop.is_set():
            if not self.readable():
                continue
            try:
                return os.read(self.fd, size)
            except BlockingIOError:
                continue
        return b""


def _shown(value) -> str:
    """The value as a caller gave it, for the words of a refusal; never raises."""
    try:
        return reprlib.repr(value)
    except Exception:
        return "a value that cannot be shown"


def _plain_seconds(name: str, value) -> tuple[float | None, str | None]:
    """Turn one of the reader's waits into a plain float, once: (seconds, None) or (None, cause).

    A bool is refused, and so is a value whose type has neither __float__ nor __index__ (text,
    bytes, None: it is not a number). Any other value is passed to float() exactly once; what
    float() raises is a refusal, never an escape. float() hands back a plain float whatever the
    type of the value, so the value's own comparisons, conversion or hash decide nothing later.
    """
    try:
        kind = type(value)
        if issubclass(kind, bool):
            return None, f"{name} is a bool, not a number of seconds."
        if not (hasattr(kind, "__float__") or hasattr(kind, "__index__")):
            return None, f"{name} is not a number of seconds."
        return float(value), None
    except Exception as exc:
        try:
            words = f"{type(exc).__name__}: {exc}"
        except Exception:
            words = "an error that cannot be shown"
        return None, f"{name} cannot be turned into a number of seconds ({words})."


def check_reader_waits(reader_join_s, reader_wait_s) -> tuple[float, float]:
    """Turn the reader's two waits into plain floats once, judge them, and hand them back.

    The reader waits for the pipe at most reader_wait_s at a time and looks at the stop
    mark between waits; the main path waits at most reader_join_s for it to end. Each figure
    is first turned into a plain float exactly once (_plain_seconds: a bool, a value that is
    not a number, or one float() cannot turn into a float is refused). Every rule then judges
    only those two floats: a pair in which either is not a finite number, reader_wait_s is
    below 0 (poll would then wait without a bound), reader_join_s is above
    threading.TIMEOUT_MAX (the join would raise OverflowError and leave the reader and the
    read end behind) or reader_join_s is not greater than reader_wait_s is refused with
    ValueError, before anything is started. Otherwise the two floats are returned, and
    measure_once and measure_runs use only them from then on: the value a caller gave is
    never read again. The words name both figures and their values (the value as given too,
    where it was not a plain float or int), then the cause. The limit of the join is the
    interpreter's own, read each time the check runs; the tool writes no figure of its own
    for it. That every value of either wait is either refused with nothing started or runs
    and leaves nothing is held by one generated test over a table of values in
    tools/test_host_measure.py.
    """
    join_limit_s = threading.TIMEOUT_MAX
    join_s, join_cause = _plain_seconds("reader_join_s", reader_join_s)
    wait_s, wait_cause = _plain_seconds("reader_wait_s", reader_wait_s)
    if join_cause or wait_cause:
        cause = " ".join(words for words in (join_cause, wait_cause) if words)
    elif not math.isfinite(join_s):
        cause = "reader_join_s is not a finite number."
    elif not math.isfinite(wait_s):
        cause = "reader_wait_s is not a finite number."
    elif wait_s < 0:
        cause = "reader_wait_s is below 0, so the reader's wait for the pipe would have no bound."
    elif join_s > join_limit_s:
        cause = (
            f"reader_join_s is above {join_limit_s:.15g} seconds, the longest wait for a thread "
            "this interpreter allows (threading.TIMEOUT_MAX), so the wait for the reader would "
            "raise OverflowError."
        )
    elif join_s <= wait_s:
        cause = (
            "reader_join_s is not greater than reader_wait_s, so the run could stop waiting for "
            "the reader before the reader's last wait ends."
        )
    else:
        return join_s, wait_s

    def said(given, seconds: float | None) -> str:
        if seconds is None:
            return _shown(given)
        if type(given) is float or type(given) is int:
            return f"{seconds:g} seconds"
        return f"{seconds:g} seconds (given as {_shown(given)})"

    raise ValueError(
        f"the reader's two waits do not fit: reader_join_s is {said(reader_join_s, join_s)} and "
        f"reader_wait_s is {said(reader_wait_s, wait_s)}. {cause} The reader waits up to "
        "reader_wait_s at a time for the host's output and the run waits up to reader_join_s "
        "for the reader to end, so both must be numbers of seconds (a bool is not one), "
        "finite, reader_wait_s not below 0 and reader_join_s greater than reader_wait_s and "
        f"not above {join_limit_s:.15g} seconds; with this pair the reader and the read end "
        "could be left behind. Nothing was started. Pass measure_once or measure_runs a "
        f"reader_join_s above reader_wait_s and not above {join_limit_s:.15g} seconds (the "
        f"defaults are {READER_JOIN_S:g} and {READER_WAIT_S:g} seconds)."
    )


def measure_once(
    command: list[str], *, idle_s: float = 2.0, proc_root: str | Path = "/proc",
    ready_timeout_s: float = READY_TIMEOUT_S, drain_chunk_bytes: int = DRAIN_CHUNK_BYTES,
    reader_join_s: float = READER_JOIN_S, reader_wait_s: float = READER_WAIT_S,
) -> tuple[float | None, int | None, int | None, str | None]:
    """Return start milliseconds, RSS KiB, peak KiB, and an optional error."""
    # From here on only the two plain floats the check hands back are used.
    reader_join_s, reader_wait_s = check_reader_waits(reader_join_s, reader_wait_s)
    started = time.monotonic()
    try:
        process = start_host(command)
    except OSError as exc:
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
    # threads and the descriptors it held before it. check_reader_waits turns both waits
    # into plain floats once and refuses at entry a reader_join_s that is not greater than
    # reader_wait_s or is above threading.TIMEOUT_MAX; only those floats are used here, so
    # the join outlasts the reader's last wait and never overflows; should the reader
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

    def read_ready() -> None:
        pending = bytearray()  # the ready line while it is gathered, never a byte after it
        while True:
            try:
                chunk = output.read1(drain_chunk_bytes)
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
        if not line:
            return None, None, None, "child exited before printing a ready line"
        if not line.endswith(b"\n"):
            return None, None, None, (
                "child ended its output after an unterminated fragment, not a ready line"
            )
        start_ms = (printed_at - started) * 1000.0
        time.sleep(idle_s)
        try:
            rss_kib, peak_kib = read_memory(process.pid, proc_root)
        except (OSError, ValueError) as exc:
            return start_ms, None, None, str(exc)
        return start_ms, rss_kib, peak_kib, None
    finally:
        stop_host(process)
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
    reader_wait_s: float = READER_WAIT_S,
) -> list[tuple[float | None, int | None, int | None, str | None]]:
    """Measure sequential child processes."""
    reader_join_s, reader_wait_s = check_reader_waits(reader_join_s, reader_wait_s)
    return [
        measure_once(
            command, idle_s=idle_s, proc_root=proc_root, ready_timeout_s=ready_timeout_s,
            drain_chunk_bytes=drain_chunk_bytes, reader_join_s=reader_join_s,
            reader_wait_s=reader_wait_s,
        )
        for _ in range(runs)
    ]


def result_rows(results: list[tuple], command: list[str]) -> list[dict[str, str]]:
    """Summarize measurements without inventing values for missing samples."""
    context = (
        f"command={command!r}; kernel={platform.release()}; "
        "measured, one host, not a budget"
    )

    def row(name: str, index: int) -> dict[str, str]:
        values = [result[index] for result in results if result[index] is not None]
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
                result[3] for result in results if result[index] is None and result[3]
            ))
            detail = "reason=" + (reasons or "no successful measurement")
        return {"name": name, "status": status, "detail": f"{detail}; {context}"}

    return [row("host_start_ms", 0), row("host_idle_rss_kib", 1), row("host_peak_rss_kib", 2)]


def main(argv: list[str] | None = None, *, proc_root: str | Path = "/proc") -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--idle-s", type=float, default=2.0)
    parser.add_argument("--ready-timeout-s", type=float, default=READY_TIMEOUT_S)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be at least 1")
    if not math.isfinite(args.idle_s) or args.idle_s < 0:
        parser.error("--idle-s must be finite and non-negative")
    if not math.isfinite(args.ready_timeout_s) or args.ready_timeout_s <= 0:
        parser.error("--ready-timeout-s must be finite and positive")
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    command = command or builtin_command()
    results = measure_runs(
        command, runs=args.runs, idle_s=args.idle_s, proc_root=proc_root,
        ready_timeout_s=args.ready_timeout_s,
    )
    for row in result_rows(results, command):
        print(json.dumps(row, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
