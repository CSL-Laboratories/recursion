"""Deterministic tests for masking deliverable signals while apply_wall stands up the wall.

Without masking deliverable signals across apply_wall, a signal (such as SIGALRM) that arrives between the
initial thread count and landlock_restrict_self can start a worker thread that reads an outside file and
exits before threads_after_filter runs, leaving apply_wall reporting success after an unwalled read.
"""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

from recursion_core.plugin_host import wall_linux

CORE = Path(__file__).resolve().parents[3]
CHILD_TIMEOUT_S = 30


def _why_not_here() -> str | None:
    if sys.platform != "linux":
        return f"the Linux wall runs only on Linux (this is {sys.platform})"
    try:
        abi = wall_linux._landlock_abi(wall_linux._libc())
    except wall_linux.WallRefused as exc:
        return exc.detail
    if abi < 1:
        return f"this kernel has no Landlock (ABI {abi})"
    return None


def _interpreter() -> list[str]:
    command = [sys.executable, "-X", "utf8", "-B"]
    gil = getattr(sys, "_is_gil_enabled", None)
    if gil is not None and not gil():
        command.insert(1, "-X")
        command.insert(2, "gil=0")
    return command


RACE_CHILD = r'''
import errno, json, os, signal, sys, threading
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w

prior_mask = sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, set()))
state = {
    "handler_count": 0,
    "handler_ran_during_open": False,
    "pending_during_open": False,
    "thread_read": None,
}
in_open = [False]

def handler(signum, frame):
    state["handler_count"] += 1
    if in_open[0]:
        state["handler_ran_during_open"] = True
    def escape():
        try:
            with open(spec["outside"], "rb") as handle:
                handle.read(1)
            state["thread_read"] = "read"
        except OSError as exc:
            state["thread_read"] = exc.errno
    worker = threading.Thread(target=escape)
    worker.start()
    worker.join()

signal.signal(signal.SIGALRM, handler)

real_open_paths = w._open_paths
def hooked_open_paths(read_only_paths):
    in_open[0] = True
    try:
        os.kill(os.getpid(), signal.SIGALRM)
        state["pending_during_open"] = signal.SIGALRM in signal.sigpending()
        return real_open_paths(read_only_paths)
    finally:
        in_open[0] = False

w._open_paths = hooked_open_paths
try:
    w.apply_wall(spec["paths"])
    state["code"] = "applied"
except w.WallRefused as exc:
    state["code"], state["step"] = exc.code, exc.step
except BaseException as exc:
    state["code"] = "raised " + type(exc).__name__ + ": " + str(exc)[:200]

after_mask = sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, set()))
state["mask_restored"] = (after_mask == prior_mask)
print(json.dumps(state))
'''


RESTORE_ON_REFUSAL_CHILD = r'''
import json, os, signal, sys, threading
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w

signal.pthread_sigmask(signal.SIG_SETMASK, {signal.SIGUSR2})
prior_mask = sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, set()))
delivered = []
def handler(signum, frame):
    delivered.append(int(signum))
signal.signal(signal.SIGALRM, handler)

real_thread_count = w._thread_count
def hooked_thread_count():
    os.kill(os.getpid(), signal.SIGALRM)
    pending_inside = signal.SIGALRM in signal.sigpending()
    delivered_inside = list(delivered)
    state["pending_inside"] = pending_inside
    state["delivered_inside"] = delivered_inside
    return 2  # trigger WallRefused("wall_threads_running")

state = {}
w._thread_count = hooked_thread_count
try:
    w.apply_wall(spec["paths"])
    state["code"] = "applied"
except w.WallRefused as exc:
    state["code"] = exc.code
finally:
    w._thread_count = real_thread_count

after_mask = sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, set()))
state["mask_restored"] = (after_mask == prior_mask)
state["delivered_after"] = delivered
print(json.dumps(state))
'''



RAISE_DURING_BLOCK_CHILD = r"""
import json, signal, sys
spec = json.loads(sys.argv[1])
sys.path.insert(0, spec["core"])
from recursion_core.plugin_host import wall_linux as w

def read_sigblk():
    with open("/proc/self/status", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("SigBlk:"):
                return line.split(":", 1)[1].strip()
    raise AssertionError("SigBlk missing")

signal.pthread_sigmask(signal.SIG_SETMASK, {signal.SIGUSR2})
prior_mask = sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, ()))
prior_sigblk = read_sigblk()

real_signal = w.signal
block_calls = []

class SignalProxy:
    def __getattr__(self, name):
        return getattr(real_signal, name)

    def pthread_sigmask(self, how, mask):
        prev = real_signal.pthread_sigmask(how, mask)
        if how == real_signal.SIG_BLOCK and mask:
            block_calls.append(len(mask))
            # Mirrors CPython applying SIG_BLOCK in C and then raising inside PyErr_CheckSignals().
            raise KeyboardInterrupt("pending signal raised during SIG_BLOCK")
        return prev

w.signal = SignalProxy()
caught = None
try:
    w.apply_wall(spec["paths"])
except BaseException as exc:
    caught = type(exc).__name__
finally:
    w.signal = real_signal

after_mask = sorted(int(s) for s in signal.pthread_sigmask(signal.SIG_BLOCK, ()))
after_sigblk = read_sigblk()
print(json.dumps({
    "caught": caught,
    "block_calls": block_calls,
    "mask_restored": after_mask == prior_mask,
    "sigblk_restored": after_sigblk == prior_sigblk,
    "prior_sigblk": prior_sigblk,
    "after_sigblk": after_sigblk,
}))
"""

@unittest.skipIf(_why_not_here(), _why_not_here() or "")
class WallSignalMaskRaceTests(unittest.TestCase):
    """Signals arriving while apply_wall stands up the wall cannot run a handler before the wall holds."""

    def test_signal_during_apply_wall_cannot_spawn_unwalled_thread_that_escapes(self):
        with tempfile.TemporaryDirectory() as top:
            outside = os.path.join(top, "outside")
            with open(outside, "wb") as handle:
                handle.write(b"outside the wall")
            spec = {"core": str(CORE), "paths": sorted({sys.base_prefix, sys.prefix}), "outside": outside}
            child = subprocess.run(_interpreter() + ["-c", RACE_CHILD, json.dumps(spec)], capture_output=True,
                                   text=True, stdin=subprocess.DEVNULL, timeout=CHILD_TIMEOUT_S, cwd=top,
                                   env={"HOME": top, "TMPDIR": top})
        self.assertEqual(child.returncode, 0, child.stderr[-1500:])
        row = json.loads(child.stdout.strip().splitlines()[-1])
        self.assertEqual(row.get("code"), "applied", row)
        self.assertTrue(row.get("pending_during_open"), f"SIGALRM must stay pending while apply_wall runs: {row}")
        self.assertFalse(row.get("handler_ran_during_open"), f"handler ran before wall stood up: {row}")
        self.assertEqual(row.get("handler_count"), 1, row)
        self.assertEqual(row.get("thread_read"), errno.EACCES,
                         f"raced thread must hit Landlock EACCES, not escape: {row}")
        self.assertTrue(row.get("mask_restored"), row)

    def test_signal_mask_is_restored_when_apply_wall_refuses(self):
        with tempfile.TemporaryDirectory() as top:
            spec = {"core": str(CORE), "paths": sorted({sys.base_prefix, sys.prefix})}
            child = subprocess.run(_interpreter() + ["-c", RESTORE_ON_REFUSAL_CHILD, json.dumps(spec)],
                                   capture_output=True, text=True, stdin=subprocess.DEVNULL,
                                   timeout=CHILD_TIMEOUT_S, cwd=top, env={"HOME": top, "TMPDIR": top})
        self.assertEqual(child.returncode, 0, child.stderr[-1500:])
        row = json.loads(child.stdout.strip().splitlines()[-1])
        self.assertEqual(row.get("code"), "wall_threads_running", row)
        self.assertTrue(row.get("pending_inside"), row)
        self.assertEqual(row.get("delivered_inside"), [], row)
        self.assertEqual(row.get("delivered_after"), [int(signal.SIGALRM)], row)
        self.assertTrue(row.get("mask_restored"), row)

    def test_synchronous_fault_and_uncatchable_signals_stay_unmasked(self):
        blocked = wall_linux._blockable_signals()
        for must_block in (signal.SIGALRM, signal.SIGTERM, signal.SIGUSR1, signal.SIGUSR2):
            self.assertIn(must_block, blocked)
        for name in ("SIGKILL", "SIGSTOP", "SIGSEGV", "SIGBUS", "SIGFPE", "SIGILL", "SIGSYS"):
            sig = getattr(signal, name, None)
            if sig is not None:
                self.assertNotIn(sig, blocked, name)

    def test_signal_mask_is_restored_when_handler_raises_inside_sig_block(self):
        with tempfile.TemporaryDirectory() as top:
            spec = {"core": str(CORE), "paths": sorted({sys.base_prefix, sys.prefix})}
            child = subprocess.run(_interpreter() + ["-c", RAISE_DURING_BLOCK_CHILD, json.dumps(spec)],
                                   capture_output=True, text=True, stdin=subprocess.DEVNULL,
                                   timeout=CHILD_TIMEOUT_S, cwd=top, env={"HOME": top, "TMPDIR": top})
        self.assertEqual(child.returncode, 0, child.stderr[-1500:])
        row = json.loads(child.stdout.strip().splitlines()[-1])
        self.assertEqual(row.get("caught"), "KeyboardInterrupt", row)
        self.assertTrue(row.get("block_calls"), row)
        self.assertTrue(row.get("mask_restored"), f"signal mask leaked blocked after SIG_BLOCK raise: {row}")
        self.assertTrue(row.get("sigblk_restored"), f"/proc/self/status SigBlk leaked: {row}")


if __name__ == "__main__":
    unittest.main()
