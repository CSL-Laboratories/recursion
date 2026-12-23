"""Cross-OS isolated subprocess helper (Win32 Job Object / verified POSIX process group)."""

from __future__ import annotations

import contextlib
import os
import queue
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

_CORE_ROOT = str(Path(__file__).resolve().parents[1] / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.daemon._crossos_proc import (
    close_win32_job,
    spawn_isolated_process,
    terminate_win32_job,
    win32_job_active_processes,
)

_SIGKILL = getattr(signal, "SIGKILL", 9)


class IsolatedSubprocess:
    """Spawn and hard-crash a subprocess tree via Win32 Job Object or verified POSIX process group."""

    def __init__(self, cmd: list[str], *, env: dict[str, str] | None = None) -> None:
        self._job: int | None = None
        self._pgid: int | None = None
        self._pgid_unverified: bool = False
        self.stdout_q: queue.Queue[str | None] = queue.Queue()
        self._stderr_chunks: list[str] = []
        self._err_lock = threading.Lock()
        self._crash_lock = threading.Lock()
        self.out_t = threading.Thread(target=self._drain_stdout, daemon=True)
        self.err_t = threading.Thread(target=self._drain_stderr, daemon=True)
        iso = spawn_isolated_process(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True,
        )
        self.proc, self._job, self._pgid = iso.claim()
        try:
            self.out_t.start()
            self.err_t.start()
        except BaseException:
            with contextlib.suppress(BaseException):
                self.hard_crash(force_close_job=True)
            raise

    def __del__(self) -> None:
        try:
            job = getattr(self, "_job", None)
            if job is not None:
                self._job = None
                close_win32_job(job)
        except Exception:
            pass

    def _drain_stdout(self) -> None:
        try:
            for line in self.proc.stdout:
                self.stdout_q.put(line)
        except OSError:
            pass
        finally:
            self.stdout_q.put(None)

    def _drain_stderr(self) -> None:
        captured = 0
        try:
            while chunk := self.proc.stderr.read(1024):
                with self._err_lock:
                    if captured < 8192:
                        self._stderr_chunks.append(chunk[:8192 - captured])
                        captured += len(self._stderr_chunks[-1])
        except OSError:
            pass

    def stderr_snippet(self) -> str:
        with self._err_lock:
            return "".join(self._stderr_chunks)

    def hard_crash(self, *, force_close_job: bool = False) -> bool:
        with self._crash_lock:
            job = self._job
            pgid = self._pgid
            terminated = False
            drained = False
            already_reaped = False
            try:
                if job is not None:
                    try:
                        terminate_win32_job(job)
                        terminated = True
                    except OSError:
                        terminated = False
                    if terminated:
                        deadline = time.monotonic() + 3.0
                        while True:
                            try:
                                active = win32_job_active_processes(job)
                            except OSError:
                                active = None
                            if active == 0:
                                drained = True
                                break
                            if time.monotonic() >= deadline:
                                break
                            time.sleep(0.01)
                    if self.proc.poll() is None:
                        with contextlib.suppress(OSError):
                            self.proc.kill()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        self.proc.wait(timeout=5.0)
                elif pgid is not None:
                    already_reaped = self.proc.returncode is not None
                    if not already_reaped:
                        # An unreaped leader pins its PGID, even after exit.
                        killpg = getattr(os, "killpg", None)
                        if killpg is not None:
                            try:
                                killpg(pgid, _SIGKILL)
                                terminated = True
                            except ProcessLookupError:
                                terminated = True
                                drained = True
                            except OSError:
                                terminated = False
                        if self.proc.poll() is None:
                            with contextlib.suppress(OSError):
                                self.proc.kill()
                            with contextlib.suppress(subprocess.TimeoutExpired, OSError):
                                self.proc.wait(timeout=5.0)
                        if killpg is not None and terminated and not drained:
                            deadline = time.monotonic() + 3.0
                            while True:
                                try:
                                    killpg(pgid, 0)
                                except ProcessLookupError:
                                    drained = True
                                    break
                                except OSError:
                                    break
                                if time.monotonic() >= deadline:
                                    break
                                time.sleep(0.01)
                else:
                    if not getattr(self, "_pgid_unverified", False):
                        terminated = True
                        drained = True
            finally:
                if job is not None and ((terminated and drained) or force_close_job) and self._job == job:
                    self._job = None
                    with contextlib.suppress(OSError):
                        close_win32_job(job)
                if pgid is not None and self._pgid == pgid:
                    if terminated and drained:
                        self._pgid = None
                        self._pgid_unverified = False
                    elif already_reaped or self.proc.returncode is not None:
                        self._pgid = None
                        self._pgid_unverified = True
                for t in (self.out_t, self.err_t):
                    if t.ident is not None:
                        t.join(timeout=1.0)
                for stream, rdr in (
                    (self.proc.stdin, None),
                    (self.proc.stdout, self.out_t),
                    (self.proc.stderr, self.err_t),
                ):
                    if stream is not None and not stream.closed and (rdr is None or not rdr.is_alive()):
                        with contextlib.suppress(OSError):
                            stream.close()
            return bool(terminated and drained)
