"""Thread-local run context shared by in-process and external engine launchers."""

from __future__ import annotations

import threading
import time

__all__ = ["RunContext", "_current", "bound_run", "bounded_wait_s"]

_current = threading.local()
MAX_WAIT_S = 3600.0  # no start, Stop or flush holds its caller's thread longer


def bounded_wait_s(timeout_s):
    """``timeout_s`` as a wait that ends: 0 for NaN (which no deadline ever reaches) or a negative value, and
    ``MAX_WAIT_S`` for anything longer, infinity (which no lock accepts) included."""
    if type(timeout_s) is not int and type(timeout_s) is not float:
        raise ValueError("timeout_s must be a number")
    return float(min(timeout_s, MAX_WAIT_S)) if timeout_s > 0 else 0.0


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
        self._finished = False
        self.cancelled = False
        self.launches = 0
        self.changed = threading.Condition()

    def launched(self, cgroup, process):
        """Publish the launch. False when the start was abandoned first: nothing is published then.

        Publishing and abandoning are decided under one lock, so exactly one of them wins. A launch
        is never both answered as timed out and left running where no Stop can find it.
        """
        with self.changed:
            if self.cancelled or self._finished or self.cgroup is not None or cgroup is None or process is None:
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
            self._finished = True
            self.changed.notify_all()

    def wait_started(self, timeout_s):
        """True when the launch is recorded, False when the request ended or the wait ran out first."""
        deadline = time.monotonic() + bounded_wait_s(timeout_s)
        with self.changed:
            while self.cgroup is None and not self._finished and not self.cancelled:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                self.changed.wait(left)
            return self.cgroup is not None


class bound_run:
    """``with bound_run(ctx):`` makes ``ctx`` the run every launch on this thread belongs to.

    Leaving gives the thread back the run it had: an outer run is never left unbound, and so launched
    without its breaker, by an inner one that ended."""

    def __init__(self, ctx):
        self.ctx = ctx

    def __enter__(self):
        if not hasattr(_current, "outer"):
            _current.outer = []
        _current.outer.append(getattr(_current, "ctx", None))
        _current.ctx = self.ctx
        return self.ctx

    def __exit__(self, *_):
        _current.ctx = _current.outer.pop()
