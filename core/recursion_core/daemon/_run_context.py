"""Thread-local run context shared by in-process and external engine launchers."""

from __future__ import annotations

import threading
import time

__all__ = ["RunContext", "_current", "bound_run"]

_current = threading.local()


class RunContext:
    """One control-API run while its route request is in flight. Set by the starter, read by the launcher."""

    def __init__(self, run_id, *, breaker=None, working_directory=None):
        self.run_id, self.working_directory = run_id, working_directory
        self.breaker = breaker
        self.admitted = None
        self.bound = False
        self.cgroup = None
        self.process = None
        self.result = None
        self.cancelled = False
        self.launches = 0
        self.changed = threading.Condition()

    def launched(self, cgroup, process):
        """Publish the launch. False when the start was abandoned first: nothing is published then.

        Publishing and abandoning are decided under one lock, so exactly one of them wins. A launch
        is never both answered as timed out and left running where no Stop can find it.
        """
        with self.changed:
            if self.cancelled:
                return False
            self.cgroup, self.process = cgroup, process
            self.changed.notify_all()
            return True

    def abandon(self):
        """Give the launch up, as a start that ran out of time does. False when the launch was
        published first: the run started and is not abandoned."""
        with self.changed:
            if self.cgroup is not None:
                return False
            self.cancelled = True
            self.changed.notify_all()
            return True

    def finished(self, result):
        with self.changed:
            self.result = result
            self.changed.notify_all()

    def wait_started(self, timeout_s):
        """True when the launch is recorded, False when the request ended or the wait ran out first."""
        deadline = time.monotonic() + timeout_s
        with self.changed:
            while self.cgroup is None and self.result is None and not self.cancelled:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self.changed.wait(left)
            return self.cgroup is not None


class bound_run:
    """``with bound_run(ctx):`` makes ``ctx`` the run every launch on this thread belongs to."""

    def __init__(self, ctx):
        self.ctx = ctx

    def __enter__(self):
        _current.ctx = self.ctx
        return self.ctx

    def __exit__(self, *_):
        _current.ctx = None
