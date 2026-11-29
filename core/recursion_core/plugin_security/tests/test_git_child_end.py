"""The end of a git child's group is finished whatever strikes during it, and every figure is judged first.

The child is a stand-in: a short ``python -I`` program given to ``_run`` in place of
git, run inside ``fetch_plugin_source`` with its ``_fetch`` replaced, in temporary
folders of the test's own. No repository, no network. A group is made one whose end
cannot be proven by a seam on the probe ``os.killpg(pgid, 0)``, which then says the
group holds a member this process may not signal. Every test is bounded by an alarm
that ends the whole run, and kills every group it started in its cleanup.
"""
from __future__ import annotations

import errno
import faulthandler
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

LINUX = sys.platform.startswith("linux")
_POPEN = subprocess.Popen  # the class, before any test puts its spy in place
_REAL_KILLPG = getattr(os, "killpg", None)
_REAL_MASK = getattr(signal, "pthread_sigmask", None)
_ALARM_S = 240  # the whole run ends with a traceback if one test takes longer
_REAP_WAIT_S = 1
_DEADLINE_S = 5
_JOIN_S = 10
_CAP = 1000
_FAR_PAST = 1024 * 1024

# The stand-in of every cell: it starts a grandchild in its own group that shuts its pipes
# and sleeps, writes a good answer and exits 0. Nothing is in flight when the end begins,
# and the end has a live member to kill.
_GOOD_WITH_GRANDCHILD = (
    "import os, subprocess, sys\n"
    "subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'], "
    "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
    "os.write(1, b'true\\n')\n")
_WRITES_THEN_SLEEPS = "import os, time\nos.write(1, b'x')\ntime.sleep(60)\n"

# THE TABLE OF k1: each step of the end, and the seam that strikes there.
#   kill        os.killpg(pgid, SIGKILL)
#   reap        Popen.wait, the reap of the leader
#   reap_again  Popen.poll, the reap taken again at each poll of the proof
#   proof       os.killpg(pgid, 0), the proof's read
#   unmask      signal.pthread_sigmask(SIG_SETMASK, ...), the restore of the mask after the proof
_STEPS = ("kill", "reap", "reap_again", "proof", "unmask")
_EXCEPTIONS = (KeyboardInterrupt, SystemExit, MemoryError)
_GROUPS = ("provable", "unprovable")


def _stat(pid: int):
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    return raw[raw.rindex(b")") + 2:].split()


def _alive_in(pgid: int) -> list:
    """The processes of group ``pgid`` that are not zombies, read from /proc."""
    found = []
    for name in os.listdir("/proc"):
        if name.isdigit():
            fields = _stat(int(name))
            if fields is not None and int(fields[2]) == pgid and fields[0] != b"Z":
                found.append(int(name))
    return found


def _zombies_of_ours(pids) -> list:
    """The processes among ``pids`` that are zombies whose parent is this process."""
    found = []
    for pid in pids:
        fields = _stat(pid)
        if fields is not None and fields[0] == b"Z" and int(fields[1]) == os.getpid():
            found.append(pid)
    return found


@unittest.skipUnless(LINUX and _REAL_KILLPG is not None, "the git source runs on Linux; /proc is read")
class EndCase(unittest.TestCase):
    def setUp(self):
        from recursion_core.plugin_security import git_source

        self.gs = git_source
        faulthandler.dump_traceback_later(_ALARM_S, exit=True)
        self.addCleanup(faulthandler.cancel_dump_traceback_later)
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)
        self.parent = self.tmp / "scratch-parent"
        self.parent.mkdir()
        self.started = []
        real = _POPEN

        def spy(*args, **kwargs):
            proc = real(*args, **kwargs)
            self.started.append(proc)
            return proc

        for started in (patch.object(self.gs.subprocess, "Popen", spy),
                        patch.dict(os.environ, {"TMPDIR": str(self.parent)}),
                        patch.object(self.gs, "_require_local", return_value=self.tmp)):
            started.start()
            self.addCleanup(started.stop)
        self.addCleanup(self.end_every_group)

    def end_every_group(self):
        for proc in self.started:
            try:
                _REAL_KILLPG(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=_JOIN_S)
            except subprocess.TimeoutExpired:
                pass
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()
        self.started.clear()

    def fetch(self, program, **figures):
        """``fetch_plugin_source`` whose one git child is the stand-in ``program``."""
        def one_child(scratch, *_rest):
            self.gs._run([sys.executable, "-I", "-c", program], scratch, cwd=scratch)
            return b""

        figures.setdefault("reap_wait_s", _REAP_WAIT_S)
        figures.setdefault("child_deadline_s", _DEADLINE_S)
        with patch.object(self.gs, "_fetch", one_child):
            return self.gs.fetch_plugin_source(str(self.tmp), "a" * 40, "plugin.py",
                                               expected_sha256="0" * 64, **figures)

    def kept(self) -> list:
        return sorted(path.name for path in self.parent.iterdir())

    def ours(self, pgid: int) -> bool:
        return any(proc.pid == pgid for proc in self.started)

    def assert_ended(self):
        """No process of any group started is alive, and no zombie of ours is left."""
        self.assertGreaterEqual(len(self.started), 1)
        for proc in self.started:
            self.assertEqual(_alive_in(proc.pid), [], "a process of the group is alive")
        zombies = _zombies_of_ours(proc.pid for proc in self.started)
        self.assertEqual(len(zombies), 0, f"zombies of ours: {zombies}")

    def assert_kept_when(self, unproven: bool):
        kept = self.kept()
        if unproven:
            self.assertEqual(len(kept), 1, kept)
            self.assertTrue(kept[0].startswith("plugin-fetch-"), kept)
        else:
            self.assertEqual(kept, [])


class EndTableTests(EndCase):
    """k1: each of three exceptions by each step of the end, for a group that can be proven empty and one that cannot."""

    def seams(self, step, error, group, fired):
        """The patches of one cell: ``error`` strikes once at ``step``; an unprovable group's probe says EPERM."""
        def killpg(pgid, sig):
            if self.ours(pgid):
                if sig == signal.SIGKILL and step == "kill" and not fired:
                    fired.append(step)
                    raise error
                if sig == 0:
                    if step == "proof" and not fired:
                        fired.append(step)
                        raise error
                    if group == "unprovable":
                        raise PermissionError(errno.EPERM, "Operation not permitted")
            return _REAL_KILLPG(pgid, sig)

        real_wait, real_poll = _POPEN.wait, _POPEN.poll

        def wait(proc, *args, **kwargs):
            if step == "reap" and not fired:
                fired.append(step)
                raise error
            return real_wait(proc, *args, **kwargs)

        def poll(proc, *args, **kwargs):
            if step == "reap_again" and not fired:
                fired.append(step)
                raise error
            return real_poll(proc, *args, **kwargs)

        def mask(how, signals):
            result = _REAL_MASK(how, signals)
            if how == signal.SIG_SETMASK and step == "unmask" and not fired:
                fired.append(step)
                raise error
            return result

        return (patch.object(os, "killpg", killpg), patch.object(_POPEN, "wait", wait),
                patch.object(_POPEN, "poll", poll), patch.object(signal, "pthread_sigmask", mask))

    def test_each_exception_at_each_step_of_the_end_leaves_as_itself_and_ends_the_group(self):
        for group in _GROUPS:
            for step in _STEPS:
                for kind in _EXCEPTIONS:
                    with self.subTest(group=group, step=step, exception=kind.__name__):
                        self.cell(group, step, kind)

    def cell(self, group, step, kind):
        error = kind()
        fired = []
        seams = self.seams(step, error, group, fired)
        left = None
        try:
            for seam in seams:
                seam.start()
            try:
                self.fetch(_GOOD_WITH_GRANDCHILD)
            except BaseException as exc:  # what leaves is what this cell judges
                left = exc
        finally:
            for seam in reversed(seams):
                seam.stop()
        try:
            self.assertEqual(fired, [step], "the step was not reached")
            self.assertIs(left, error, f"left: {left!r}")
            self.assert_ended()
            self.assert_kept_when(group == "unprovable")
            if group == "unprovable":
                notes = getattr(left, "__notes__", [])
                self.assertTrue(any("then remove the folder" in note for note in notes), notes)
            mask_now = _REAL_MASK(signal.SIG_BLOCK, ())
            self.assertNotIn(signal.SIGINT, mask_now, "SIGINT is left held")
        finally:
            self.end_every_group()
            for name in self.kept():
                self.gs._remove_tree(self.parent / name)


class RealInterruptTests(EndCase):
    """A real SIGINT at the proof of a group that cannot be proven, with one thread and with two."""

    def test_a_real_interrupt_during_the_proof_keeps_the_scratch_and_leaves_no_process(self):
        for second_thread in (False, True):
            with self.subTest(second_thread=second_thread):
                self.interrupted(second_thread)

    def interrupted(self, second_thread):
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        stop = threading.Event()
        helper = threading.Thread(target=stop.wait, args=(_JOIN_S,))
        if second_thread:
            helper.start()
        sent = []

        def killpg(pgid, sig):
            if sig == 0 and self.ours(pgid):
                if not sent:
                    sent.append(sig)
                    os.kill(os.getpid(), signal.SIGINT)
                raise PermissionError(errno.EPERM, "Operation not permitted")
            return _REAL_KILLPG(pgid, sig)

        try:
            with patch.object(os, "killpg", killpg):
                with self.assertRaises(KeyboardInterrupt):
                    self.fetch(_GOOD_WITH_GRANDCHILD)
        finally:
            stop.set()
            if second_thread:
                helper.join(_JOIN_S)
        try:
            self.assertEqual(sent, [0])
            self.assertFalse(helper.is_alive())
            self.assert_ended()
            self.assert_kept_when(True)
            self.assertNotIn(signal.SIGINT, _REAL_MASK(signal.SIG_BLOCK, ()))
        finally:
            self.end_every_group()
            for name in self.kept():
                self.gs._remove_tree(self.parent / name)

    def test_an_interrupt_during_the_end_is_not_lost_behind_a_refusal_in_flight(self):
        for kind in _EXCEPTIONS:
            with self.subTest(exception=kind.__name__):
                error = kind()
                calls = []
                real_wait = _POPEN.wait

                def wait(proc, *args, **kwargs):
                    if not calls:
                        calls.append(1)
                        raise error
                    return real_wait(proc, *args, **kwargs)

                try:
                    with patch.object(_POPEN, "wait", wait):
                        with self.assertRaises(kind) as caught:
                            self.fetch(_WRITES_THEN_SLEEPS, child_deadline_s=1)
                    self.assertIs(caught.exception, error)
                    self.assertEqual(caught.exception.__context__.code, "source_unavailable")
                    self.assert_ended()
                    self.assert_kept_when(False)
                finally:
                    self.end_every_group()


class CutGuardTests(EndCase):
    """k2: the promises that three cuts of the reader took away without a test going red."""

    def test_no_stream_is_read_more_than_one_byte_past_its_cap(self):
        for fd in (1, 2):
            with self.subTest(stream="stdout" if fd == 1 else "stderr"):
                read = {}
                real_chunk = self.gs._read_chunk

                def chunk(handle, size):
                    data = real_chunk(handle, size)
                    read[handle] = read.get(handle, 0) + len(data)
                    return data

                program = (f"import os, time\nblock = b'x' * 65536\nsent = 0\n"
                           f"while sent < {_FAR_PAST}:\n    sent += os.write({fd}, block)\ntime.sleep(60)\n")
                try:
                    with patch.object(self.gs, "_read_chunk", chunk), \
                            patch.object(self.gs, "_MAX_STDERR", _CAP), \
                            self.assertRaises(self.gs.SourceRefused) as caught:
                        self.gs._run([sys.executable, "-I", "-c", program], self.tmp, cwd=self.tmp, limit=_CAP)
                    self.assertEqual(caught.exception.code, "source_unavailable")
                    self.assertTrue(read)
                    self.assertLessEqual(max(read.values()), _CAP + 1, read)
                    self.assert_ended()
                finally:
                    self.end_every_group()

    def test_a_member_that_cannot_be_signalled_is_not_proof_of_an_empty_group(self):
        def killpg(pgid, sig):
            if sig == 0 and self.ours(pgid):
                raise PermissionError(errno.EPERM, "Operation not permitted")
            return _REAL_KILLPG(pgid, sig)

        with patch.object(os, "killpg", killpg):
            with self.assertRaises(self.gs.SourceRefused) as caught:
                self.fetch(_GOOD_WITH_GRANDCHILD)
        refusal = caught.exception
        self.assertEqual(refusal.code, "source_process_unended")
        self.assert_kept_when(True)
        self.assertEqual(refusal.kept, self.parent / self.kept()[0])
        self.assertTrue(refusal.kept.is_dir())
        self.assertIn("then remove the folder", refusal.detail)
        self.assert_ended()

    def test_an_unproven_end_lets_an_interrupt_an_exit_and_a_memory_error_go_on_as_themselves(self):
        for kind in _EXCEPTIONS:
            with self.subTest(exception=kind.__name__):
                error = kind()

                def killpg(pgid, sig):
                    if sig == 0 and self.ours(pgid):
                        raise PermissionError(errno.EPERM, "Operation not permitted")
                    return _REAL_KILLPG(pgid, sig)

                try:
                    with patch.object(os, "killpg", killpg), \
                            patch.object(self.gs, "_read_chunk", side_effect=error):
                        with self.assertRaises(kind) as caught:
                            self.fetch(_WRITES_THEN_SLEEPS)
                    self.assertIs(caught.exception, error)
                    self.assert_kept_when(True)
                    self.assert_ended()
                finally:
                    self.end_every_group()
                    for name in self.kept():
                        self.gs._remove_tree(self.parent / name)


_NAN, _INF = float("nan"), float("inf")
_HUGE_BYTES = 2**63
_HUGE_SECONDS = 1e7
# THE TABLE OF k3: each figure by each value that is not one. Zero stands only where the
# figure must be above zero.
_BAD = {
    "read_chunk_bytes": (True, "1", _NAN, _INF, 0, -1, _HUGE_BYTES, None, 2.0),
    "max_listing_bytes": (True, "1", _NAN, _INF, -1, _HUGE_BYTES, None, 2.0),
    "max_stderr_bytes": (False, "1", _NAN, _INF, -1, _HUGE_BYTES, None, 2.0),
    "max_blob_bytes": (True, "1", _NAN, _INF, -1, _HUGE_BYTES, None, 2.0),
    "child_deadline_s": (True, "1", _NAN, _INF, -_INF, 0, 0.0, -1, -0.5, _HUGE_SECONDS, 1e300, None),
    "reap_wait_s": (True, "1", _NAN, _INF, -1, -0.5, _HUGE_SECONDS, 1e300, None),
    "reap_poll_s": (True, "1", _NAN, _INF, 0, 0.0, -1, _HUGE_SECONDS, 1e300, None),
}


@unittest.skipUnless(LINUX, "the git source runs on Linux")
class FigureCheckTests(unittest.TestCase):
    """k3: every figure is judged by one check before any child starts."""

    def setUp(self):
        from recursion_core.plugin_security import git_source

        self.gs = git_source
        faulthandler.dump_traceback_later(_ALARM_S, exit=True)
        self.addCleanup(faulthandler.cancel_dump_traceback_later)
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.parent = Path(holder.name)

    def test_each_figure_by_each_value_that_is_not_one_is_refused_by_name_and_nothing_starts(self):
        rules = getattr(self.gs, "_FIGURE_RULES", {})
        for name, values in _BAD.items():
            for value in values:
                with self.subTest(name=name, value=value):
                    started = []

                    def spy(*args, **kwargs):
                        started.append(args)
                        raise OSError(errno.EPERM, "the test starts no child")

                    with patch.dict(os.environ, {"TMPDIR": str(self.parent)}), \
                            patch.object(self.gs, "_require_local", return_value=self.parent), \
                            patch.object(self.gs.subprocess, "Popen", spy), \
                            self.assertRaises(ValueError) as caught:
                        self.gs.fetch_plugin_source(str(self.parent), "a" * 40, "plugin.py",
                                                    expected_sha256="0" * 64, **{name: value})
                    self.assertEqual(started, [])
                    self.assertEqual(os.listdir(self.parent), [])
                    words = str(caught.exception)
                    self.assertIn(f"git_source.{name}", words)
                    self.assertIn(name, rules)
                    self.assertIn(f"at most {rules[name][3]}", words)
                    self.assertIn(repr(value), words)
        self.assertEqual(sorted(_BAD), sorted(rules))

    def test_each_ceiling_is_taken_and_the_selector_takes_the_longest_wait(self):
        names = tuple(self.gs._FIGURE_RULES)
        for name in names:
            with self.subTest(name=name):
                ceiling = self.gs._FIGURE_RULES[name][3]
                values = {other: rule[1] if rule[2] else rule[1] + 1
                          for other, rule in self.gs._FIGURE_RULES.items()}
                values[name] = ceiling
                figures = self.gs._Figures(*(values[other] for other in names))
                self.assertEqual(getattr(figures, name), ceiling)
        longest = self.gs._LONGEST_WAIT_S
        with patch.object(self.gs, "_CHILD_DEADLINE_S", longest), \
                patch.object(self.gs, "_REAP_WAIT_S", longest):
            scratch = self.parent / "scratch"
            for part in ("home", "tmp"):
                (scratch / part).mkdir(parents=True)
            begun = time.monotonic()
            self.assertEqual(self.gs._run([sys.executable, "-I", "-c", "pass"], scratch, cwd=self.parent), b"")
            self.assertLess(time.monotonic() - begun, _JOIN_S)

    def test_a_value_that_cannot_be_written_out_is_refused_by_name_in_the_same_form(self):
        """k1: an int too long for Python to write, and a value of a type the check does not take
        (whose own code could write anything or raise), are refused like every other value:
        the setting named, its rule and ceiling, never the interpreter's words or the value's own."""
        limit = sys.get_int_max_str_digits()
        if not limit:
            self.skipTest("this interpreter writes ints of any length")
        rules = self.gs._FIGURE_RULES
        long_int = 10 ** (limit + 700)
        rows = []
        for name in rules:
            rows.append((name, long_int, f"not an int of more than {limit} digits."))
            rows.append((name, -long_int, f"not a negative int of more than {limit} digits."))

        class _Index(int):
            def __index__(self):
                raise RuntimeError("the value's own __index__")

        class _Unwritable:
            def __init__(self, error):
                self.error = error

            def __repr__(self):
                raise self.error("the value's own words")

        rows.append(("max_blob_bytes", _Index(long_int), "not a value of type "))
        rows.append(("child_deadline_s", _Unwritable(ValueError), "not a value of type "))
        rows.append(("reap_wait_s", _Unwritable(RuntimeError), "not a value of type "))
        for name, value, shown in rows:
            with self.subTest(name=name, value=type(value).__name__, sign=shown[:12]):
                started = []

                def spy(*args, **kwargs):
                    started.append(args)
                    raise OSError(errno.EPERM, "the test starts no child")

                with patch.dict(os.environ, {"TMPDIR": str(self.parent)}), \
                        patch.object(self.gs, "_require_local", return_value=self.parent), \
                        patch.object(self.gs.subprocess, "Popen", spy), \
                        self.assertRaises(ValueError) as caught:
                    self.gs.fetch_plugin_source(str(self.parent), "a" * 40, "plugin.py",
                                                expected_sha256="0" * 64, **{name: value})
                self.assertEqual(started, [])
                self.assertEqual(os.listdir(self.parent), [])
                words = str(caught.exception)
                self.assertTrue(words.startswith(f"git_source.{name} must be "), words[:200])
                self.assertIn(f"at most {rules[name][3]} ({rules[name][4]})", words)
                self.assertIn(shown, words)
                self.assertTrue(words.endswith("Set it to such a value, or leave it out for its shipped default."))
                self.assertNotIn("set_int_max_str_digits", words)
                self.assertNotIn("the value's own", words)
                self.assertLess(len(words), 600)


if __name__ == "__main__":
    unittest.main()
