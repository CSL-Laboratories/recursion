"""Every git child is read by one capped reader, and its process group ends on every way out.

The child is a stand-in: a short ``python -I`` program given to ``_run`` in place
of git, in a temporary folder of the test's own. No repository, no network. Each
test counts, from ``/proc``, the processes left in the stand-in's process group
right after the call, and kills that group in its cleanup whatever happened.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import types
import unittest
from unittest.mock import patch

LINUX = sys.platform.startswith("linux")
_POPEN = subprocess.Popen  # the class, before any test puts its spy in place
_CAP = 64 * 1024
_FAR_PAST = 32 * 1024 * 1024
_SHORT_DEADLINE_S = 3
_SLACK_S = 4
_JOIN_S = 10


def _members(pgid: int) -> list:
    """The processes of group ``pgid``, zombies included, read from /proc."""
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as handle:
                raw = handle.read()
        except OSError:
            continue
        fields = raw[raw.rindex(b")") + 2:].split()
        if int(fields[2]) == pgid:
            found.append(int(name))
    return found


@unittest.skipUnless(LINUX, "the git source runs on Linux; /proc is read")
class ChildCase(unittest.TestCase):
    def setUp(self):
        from recursion_core.plugin_security import git_source

        self.gs = git_source
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)
        self.scratch = self.tmp / "scratch"
        for name in ("home", "tmp", "repo"):
            (self.scratch / name).mkdir(parents=True)
        self.started = []
        real = _POPEN

        def spy(*args, **kwargs):
            proc = real(*args, **kwargs)
            self.started.append(proc)
            return proc

        popen = patch.object(self.gs.subprocess, "Popen", spy)
        popen.start()
        self.addCleanup(popen.stop)
        self.addCleanup(self.end_every_group)

    def end_every_group(self):
        for proc in self.started:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=_JOIN_S)
            except subprocess.TimeoutExpired:
                pass
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    stream.close()

    def figure(self, name, value):
        started = patch.object(self.gs, name, value, create=True)
        started.start()
        self.addCleanup(started.stop)

    def run_stand_in(self, program, **kwargs):
        return self.gs._run([sys.executable, "-I", "-c", program], self.scratch, cwd=self.tmp, **kwargs)

    def assert_group_gone(self):
        self.assertGreaterEqual(len(self.started), 1)
        for proc in self.started:
            left = _members(proc.pid)
            self.assertEqual(left, [], f"processes left in the stand-in's group: {left}")

    def refused(self, call):
        with self.assertRaises(self.gs.SourceRefused) as caught:
            call()
        return caught.exception.code


class WriterWithoutEndTests(ChildCase):
    """A child that writes far past its cap is refused with bounded memory, and its group ends."""

    def endless(self, fd):
        return (f"import os, time\nblock = b'x' * 65536\nsent = 0\n"
                f"while sent < {_FAR_PAST}:\n    sent += os.write({fd}, block)\ntime.sleep(60)\n")

    def peak_of(self, call):
        tracemalloc.start()
        try:
            call()
            return tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    def measured(self, call):
        """The refusal, the peak above a control child that writes nothing, and the time taken.

        The control runs first, measured the same way: what one call costs whatever the
        child writes (on the free-threaded build about 300 KiB) is not the reader's.
        """
        self.peak_of(lambda: self.run_stand_in("pass"))
        control = self.peak_of(lambda: self.assertEqual(self.run_stand_in("pass"), b""))
        begun = time.monotonic()
        codes = []
        peak = self.peak_of(lambda: codes.append(self.refused(call)))
        return codes[0], peak - control, time.monotonic() - begun

    def test_a_stdout_writer_without_end_is_refused_under_twice_the_cap(self):
        self.figure("_CHILD_DEADLINE_S", 10)
        code, peak, took = self.measured(lambda: self.run_stand_in(self.endless(1), limit=_CAP))
        self.assertEqual(code, "source_unavailable")
        self.assertLess(peak, 2 * _CAP)
        self.assertLess(took, 10)
        self.assert_group_gone()

    def test_a_stderr_writer_without_end_is_refused_under_twice_the_cap(self):
        self.figure("_CHILD_DEADLINE_S", 10)
        self.figure("_MAX_STDERR", _CAP)
        code, peak, took = self.measured(lambda: self.run_stand_in(self.endless(2)))
        self.assertEqual(code, "source_unavailable")
        self.assertLess(peak, 2 * _CAP)
        self.assertLess(took, 10)
        self.assert_group_gone()

    def test_a_child_that_writes_nothing_and_keeps_its_pipes_is_held_to_the_deadline(self):
        self.figure("_CHILD_DEADLINE_S", _SHORT_DEADLINE_S)
        begun = time.monotonic()
        code = self.refused(lambda: self.run_stand_in("import time\ntime.sleep(60)\n"))
        self.assertEqual(code, "source_unavailable")
        self.assertLess(time.monotonic() - begun, _SHORT_DEADLINE_S + _SLACK_S)
        self.assert_group_gone()


class InterruptTests(ChildCase):
    """An interrupt or an error mid-read goes on as itself, and no process of the group is left."""

    _WRITES_THEN_SLEEPS = "import os, time\nos.write(1, b'x')\ntime.sleep(60)\n"

    def test_a_keyboard_interrupt_mid_read_reaches_the_caller_and_leaves_no_process(self):
        self.figure("_CHILD_DEADLINE_S", 20)
        previous = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        main = threading.main_thread().ident
        timer = threading.Timer(1.0, signal.pthread_kill, (main, signal.SIGINT))
        timer.start()
        try:
            with self.assertRaises(KeyboardInterrupt):
                self.run_stand_in(self._WRITES_THEN_SLEEPS)
        finally:
            timer.cancel()
            timer.join(_JOIN_S)
        self.assertFalse(timer.is_alive())
        self.assert_group_gone()

    def raised_mid_read(self, error):
        self.figure("_CHILD_DEADLINE_S", 20)
        with patch.object(_POPEN, "communicate", side_effect=error), \
                patch.object(self.gs, "_read_chunk", side_effect=error, create=True):
            with self.assertRaises(type(error)) as caught:
                self.run_stand_in(self._WRITES_THEN_SLEEPS)
        self.assertIs(caught.exception, error)
        self.assert_group_gone()

    def test_a_memory_error_mid_read_reaches_the_caller_and_leaves_no_process(self):
        self.raised_mid_read(MemoryError())

    def test_an_error_of_the_reader_itself_reaches_the_caller_and_leaves_no_process(self):
        self.raised_mid_read(RuntimeError("the reader's own error"))

    def test_a_system_exit_mid_read_reaches_the_caller_and_leaves_no_process(self):
        self.raised_mid_read(SystemExit(3))


class GrandchildTests(ChildCase):
    """A member of the session that outlives the child is ended on the normal path too."""

    def grandchild(self, keeps_pipes):
        streams = "" if keeps_pipes else ", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL"
        return ("import os, subprocess, sys\n"
                "subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'], "
                f"stdin=subprocess.DEVNULL{streams})\n"
                "os.write(1, b'true\\n')\n")

    def test_a_grandchild_that_shuts_its_pipes_is_ended_after_a_good_answer(self):
        self.figure("_CHILD_DEADLINE_S", _SHORT_DEADLINE_S)
        self.assertEqual(self.run_stand_in(self.grandchild(keeps_pipes=False)), b"true\n")
        self.assert_group_gone()

    def test_a_grandchild_that_keeps_the_pipes_is_held_to_the_deadline_and_ended(self):
        self.figure("_CHILD_DEADLINE_S", _SHORT_DEADLINE_S)
        begun = time.monotonic()
        try:
            self.run_stand_in(self.grandchild(keeps_pipes=True))
        except self.gs.SourceRefused as refusal:
            self.assertEqual(refusal.code, "source_unavailable")
        self.assertLess(time.monotonic() - begun, _SHORT_DEADLINE_S + _SLACK_S)
        self.assert_group_gone()


@unittest.skipUnless(LINUX, "the git source runs on Linux")
class UnprovenEndTests(unittest.TestCase):
    """A group whose end cannot be proven keeps the scratch and says so."""

    def setUp(self):
        from recursion_core.plugin_security import git_source

        self.gs = git_source
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)
        self.parent = self.tmp / "scratch-parent"
        self.parent.mkdir()
        self.bare = self.tmp / "bare.git"
        self.bare.mkdir()
        for started in (patch.dict(os.environ, {"TMPDIR": str(self.parent)}),
                        patch.object(git_source, "_require_local", return_value=self.bare),
                        patch.object(git_source, "_group_gone", return_value=False, create=True)):
            started.start()
            self.addCleanup(started.stop)

    def test_an_unproven_end_keeps_the_scratch_and_refuses_with_its_own_code(self):
        with self.assertRaises(self.gs.SourceRefused) as caught:
            self.gs.fetch_plugin_source(str(self.bare), "a" * 40, "plugin.py", expected_sha256="0" * 64)
        refusal = caught.exception
        self.assertEqual(refusal.code, "source_process_unended")
        kept = [path for path in self.parent.iterdir() if path.name.startswith("plugin-fetch-")]
        self.assertEqual(len(kept), 1, kept)
        self.assertEqual(refusal.kept, kept[0])
        self.assertIn(str(kept[0]), refusal.detail)
        self.assertIn("may still be running", refusal.detail)
        self.assertIn("then remove the folder", refusal.detail)
        self.assertIn(refusal.detail, str(refusal))

    def test_the_install_passes_the_words_of_an_unended_child_to_the_person(self):
        from recursion_core.plugin_security import install

        manifest = b"manifest"
        chosen = types.SimpleNamespace(
            source_commit="a" * 40, source_path="plugin.py", manifest=manifest,
            artifact_sha256="0" * 64, manifest_sha256=hashlib.sha256(manifest).hexdigest())
        parsed = types.SimpleNamespace(artifact_sha256="0" * 64, install_scripts=())
        refusal = self.gs.SourceRefused("source_process_unended", "the words", kept=self.parent)
        with patch.object(install, "_parsed_manifest", return_value=parsed), \
                patch.object(install, "fetch_plugin_source", side_effect=refusal):
            with self.assertRaises(install.InstallRefused) as caught:
                install._fetch_named(str(self.bare), chosen)
        self.assertEqual(caught.exception.code, "source_process_unended")
        self.assertEqual(caught.exception.detail, "the words")
        self.assertTrue(caught.exception.show_detail)


@unittest.skipUnless(LINUX, "the git source runs on Linux")
class FiguresTests(unittest.TestCase):
    """Every cap and time bound of the git children is a keyword argument with its shipped default."""

    def test_each_figure_is_a_keyword_argument_with_the_named_default(self):
        import inspect

        from recursion_core.plugin_security import git_source as gs

        defaults = {name: value.default for name, value in
                    inspect.signature(gs.fetch_plugin_source).parameters.items()}
        named = {"read_chunk_bytes": 32768, "max_listing_bytes": 2097152, "max_stderr_bytes": 65536,
                 "max_blob_bytes": 8388608, "child_deadline_s": 30, "reap_wait_s": 5, "reap_poll_s": 0.01}
        for name, value in named.items():
            self.assertIn(name, defaults)
            self.assertEqual(defaults[name], value, name)

    def test_the_figures_of_one_fetch_reach_its_reader(self):
        from recursion_core.plugin_security import git_source as gs

        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        parent = Path(holder.name)
        seen = []
        real = getattr(gs, "_read_capped", None)

        def spy(proc, limit, stderr_cap, deadline, chunk):
            seen.append((limit, stderr_cap, chunk))
            return real(proc, limit, stderr_cap, deadline, chunk)

        with patch.dict(os.environ, {"TMPDIR": str(parent)}), \
                patch.object(gs, "_require_local", return_value=parent), \
                patch.object(gs, "_read_capped", spy, create=True):
            with self.assertRaises((gs.SourceRefused, TypeError)):
                gs.fetch_plugin_source(
                    str(parent), "a" * 40, "plugin.py", expected_sha256="0" * 64,
                    read_chunk_bytes=99, max_listing_bytes=12345, max_stderr_bytes=777)
        self.assertGreaterEqual(len(seen), 1)
        self.assertEqual(seen[0], (12345, 777, 99))

    def test_a_figure_that_is_not_a_value_is_refused_by_its_setting_name(self):
        from recursion_core.plugin_security import git_source as gs

        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        parent = Path(holder.name)
        for name, value in (("read_chunk_bytes", 0), ("max_listing_bytes", -1), ("max_blob_bytes", True),
                            ("child_deadline_s", float("nan")), ("reap_wait_s", -1), ("reap_poll_s", "1")):
            with self.subTest(name=name):
                with patch.dict(os.environ, {"TMPDIR": str(parent)}), \
                        patch.object(gs, "_require_local", return_value=parent), \
                        self.assertRaises((ValueError, TypeError)) as caught:
                    gs.fetch_plugin_source(str(parent), "a" * 40, "plugin.py",
                                           expected_sha256="0" * 64, **{name: value})
                self.assertIn(f"git_source.{name}", str(caught.exception))
                self.assertEqual(os.listdir(parent), [])


if __name__ == "__main__":
    unittest.main()
