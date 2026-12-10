"""Exercise the host with a daemon peer over ordinary subprocess pipes."""

from __future__ import annotations

import base64
import importlib.util
import inspect
import json
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
import unittest.mock
import venv
from pathlib import Path

from recursion_core.control_transport.framing import HEADER
from recursion_core.plugin_security import CoreHealth, PluginLoader, ReservedEffects, TrustStore
from recursion_core.plugin_security import host_channel as hc
from recursion_core.plugin_security.limits import ARTIFACT
from recursion_core.plugin_security.tests.support import FakeGilProbe, manifest_bytes

CORE = Path(__file__).resolve().parents[3]
PLUGIN = "demo.plugin"
SECRET_NAME = "CSL_HOST_TEST_SECRET"
SECRET = "stand-in-secret-value"
MARKER = "CSL_PLUGIN_HOST_CLEAN"
CANARY_NAME = "CSL_HOST_TEST_CANARY"
CANARY = "canary-value-7d3f19"
KEPT = b"a person's file, stand-in\n"
RESTARTED = "--restarted-once"
# The named exit statuses of a host that refuses to start (sysexits EX_OSERR and EX_CONFIG).
EXIT_RESTART_FAILED = 71
EXIT_ENVIRONMENT_NOT_CLEAN = 78
HELLO = {"type": "hello", "channel": hc.CHANNEL}
BYE = {"type": "bye", "reason": "done"}
SOURCE = (
    b"# coding: latin-1\n"
    b"def operator(command: dict):\n"
    b"    return {'module': __name__, 'evaluated': operator.__annotations__['command'] is dict,\n"
    b"            'command': command, 'text': 'caf\xe9'}\n"
)


def b64(value):
    return base64.b64encode(value).decode("ascii")


def load(source=SOURCE, *, extras=None, manifest_field=None, plugin_id=PLUGIN):
    manifest = manifest_bytes("01" * 32, plugin_id=plugin_id, source=source)
    if manifest_field is not None:
        manifest = json.dumps(dict(json.loads(manifest), gil_check=manifest_field)).encode()
    files = {ARTIFACT: source}
    files.update(extras or {})
    return {"type": "load", "plugin_id": plugin_id, "manifest_b64": b64(manifest),
            "files": {path: b64(data) for path, data in files.items()}}


def call(id_, name="operator", /, **args):
    return {"type": "call", "id": id_, "name": name, "args": args}


def core(id_, data):
    return {"type": "core", "id": id_, "bytes_b64": b64(data)}


def result(id_, value):
    return {"type": "result", "id": id_, "value": value}


def frames(output):
    while output:
        (length,) = HEADER.unpack_from(output)
        end = HEADER.size + length
        if end > len(output):
            raise AssertionError("truncated frame from host")
        yield hc.check_message(hc.decode(output[HEADER.size:end], sender="host"), receiver="daemon")
        output = output[end:]


ENV_SOURCE = textwrap.dedent("""
    import glob
    import os

    def registry():
        def read(path):
            with open(path, 'rb') as record:
                return record.read().decode('latin-1')
        return {'environ': dict(os.environ), 'cmdline': read('/proc/self/cmdline'),
                'proc': read('/proc/self/environ'),
                'tasks': [read(path) for path in glob.glob('/proc/self/task/*/environ')]}
    """).encode()

FDS_SOURCE = textwrap.dedent("""
    import os

    def registry():
        found = {}
        for entry in os.listdir('/proc/self/fd'):
            try:
                info = os.fstat(int(entry))
            except OSError:
                continue
            found[entry] = [info.st_dev, info.st_ino]
        with open('/proc/self/environ', 'rb') as record:
            return {'fds': found, 'proc': record.read().decode('latin-1')}
    """).encode()


PREFIX_SOURCE = textwrap.dedent("""
    import os
    import sys

    def registry():
        proc = None
        if os.path.exists('/proc/self/environ'):
            with open('/proc/self/environ', 'rb') as record:
                proc = record.read().decode('latin-1')
        return {'prefix': sys.prefix, 'argv': sys.orig_argv, 'executable': sys.executable, 'proc': proc}
    """).encode()


def require_proc(*paths):
    missing = [path for path in paths if not os.path.exists(path)]
    return unittest.skipIf(bool(missing), f"requires {', '.join(missing)}")


def venv_python(env: Path) -> Path:
    windows = env / "Scripts/python.exe"
    return windows if windows.is_file() else env / "bin/python"


def _canonical_parent(path: str | os.PathLike[str]) -> str:
    """Canonicalize symlinks in the parent folder without following the leaf filename."""
    text = os.fspath(path)
    parent, name = os.path.split(text)
    if not parent:
        return text
    return os.path.join(os.path.realpath(parent), name)


def _expected_restarted_argv0(
    python_path: str | os.PathLike[str],
    *,
    platform: str | None = None,
    orig_argv0: str | None = None,
) -> set[str]:
    """Return allowed canonical-parent argv[0] paths for a restarted host."""
    active_platform = sys.platform if platform is None else platform
    allowed = {_canonical_parent(python_path)}
    if active_platform != "darwin":
        return allowed
    # On macOS Framework Python installers, venv/bin/python is a Mach-O launcher stub
    # (__PYVENV_LAUNCHER__) that re-execs the Framework Python.app binary; sys.orig_argv[0]
    # reports that binary while sys.executable and sys.prefix remain inside the venv.
    active_orig = (sys.orig_argv[0] if sys.orig_argv else "") if orig_argv0 is None else orig_argv0
    if active_orig and os.path.isabs(active_orig):
        allowed.add(_canonical_parent(active_orig))
        allowed.add(os.path.realpath(active_orig))
    if os.path.isabs(os.fspath(python_path)):
        allowed.add(os.path.realpath(python_path))
    return allowed


# child_env's simulated-Windows pass (child_env/tests/test_simulated_windows.py) runs this file on a POSIX host
# with os.name "nt" and sys.platform "win32". A host child that HostProgramTests starts is still this host's own
# interpreter there: venv lays out a Windows environment this host cannot run, and the Windows launch options
# (msvcrt, STARTUPINFO) are not present. A real Windows CPython always has msvcrt; the simulation never does.
SIMULATED_WINDOWS = os.name == "nt" and importlib.util.find_spec("msvcrt") is None
REAL_HOST_CHILD = ("starts a host child with the Windows launch options, which a POSIX host cannot make under "
                   "the simulated-Windows pass (child_env/tests/test_simulated_windows.py)")


def host_child_tests(cls) -> set:
    """The names of the tests of ``cls`` whose code, a nested function's included, calls ``exchange``."""
    found = set()
    for name in dir(cls):
        member = getattr(cls, name)
        if not (name.startswith("test_") and callable(member)):
            continue
        while hasattr(member, "__wrapped__"):
            member = member.__wrapped__
        codes = [member.__code__]
        while codes:
            code = codes.pop()
            if "exchange" in code.co_names:
                found.add(name)
                break
            codes.extend(const for const in code.co_consts if inspect.iscode(const))
    return found


def skip_host_children(cls, simulated=SIMULATED_WINDOWS):
    """Skip each test of ``cls`` that starts a host child through ``exchange``, under the simulated pass only."""
    for name in host_child_tests(cls):
        setattr(cls, name, unittest.skipIf(simulated, REAL_HOST_CHILD)(getattr(cls, name)))
    return cls


class HostTestHelperTests(unittest.TestCase):
    def test_require_proc_skips_only_when_a_path_is_missing(self):
        def sample():
            return "ran"

        with unittest.mock.patch.object(os.path, "exists", return_value=False):
            skipped = require_proc("/proc/self/environ", "/proc/self/fd")(sample)
        self.assertTrue(getattr(skipped, "__unittest_skip__", False))
        self.assertIn("/proc/self/environ", getattr(skipped, "__unittest_skip_why__", ""))
        self.assertIn("/proc/self/fd", getattr(skipped, "__unittest_skip_why__", ""))
        with self.assertRaises(unittest.SkipTest) as caught:
            skipped()
        self.assertTrue(str(caught.exception))

        with unittest.mock.patch.object(os.path, "exists", return_value=True):
            kept = require_proc("/proc/self/environ", "/proc/self/fd")(sample)
        self.assertFalse(getattr(kept, "__unittest_skip__", False))
        self.assertEqual(kept(), "ran")

    def test_venv_python_uses_environment_layout_under_nt_name(self):
        with tempfile.TemporaryDirectory() as scratch:
            posix_env = Path(scratch, "posix")
            (posix_env / "bin").mkdir(parents=True)
            posix_python = posix_env / "bin/python"
            posix_python.write_text("", encoding="ascii")
            with unittest.mock.patch.object(os, "name", "nt"):
                chosen = venv_python(posix_env)
            self.assertEqual(chosen, posix_python)
            self.assertTrue(chosen.is_file())

            windows_env = Path(scratch, "windows")
            (windows_env / "Scripts").mkdir(parents=True)
            windows_python = windows_env / "Scripts/python.exe"
            windows_python.write_text("", encoding="ascii")
            with unittest.mock.patch.object(os, "name", "posix"):
                chosen_windows = venv_python(windows_env)
            self.assertEqual(chosen_windows, windows_python)
            self.assertTrue(chosen_windows.is_file())

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    def test_canonical_parent_matches_across_symlinked_parent_folder(self):
        # Stand in for macOS /var -> /private/var where tempfile paths cross a symlinked ancestor
        # folder while the venv interpreter itself remains a symlink to the base interpreter.
        class _NoSubTest:
            def __enter__(self):
                return self
            def __exit__(self, *exc):
                return False

        with tempfile.TemporaryDirectory() as raw_tmp:
            base = Path(os.path.realpath(raw_tmp))
            real_env = base / "real" / "python"
            real_bin = real_env / "bin"
            real_bin.mkdir(parents=True)
            real_python = real_bin / "python"
            base_interpreter = os.path.realpath(sys.executable)
            os.symlink(base_interpreter, real_python)
            alias_root = base / "alias"
            os.symlink(base / "real", alias_root)
            alias_python = alias_root / "python" / "bin" / "python"
            other_bin = base / "other" / "python" / "bin"
            other_bin.mkdir(parents=True)
            other_python = other_bin / "python"
            os.symlink(base_interpreter, other_python)

            # Parent symlink canonicalizes identically without following the venv leaf symlink.
            self.assertEqual(_canonical_parent(alias_python), str(real_python))
            self.assertEqual(_canonical_parent(real_python), str(real_python))
            self.assertNotEqual(_canonical_parent(alias_python), os.path.realpath(alias_python))
            self.assertNotEqual(_canonical_parent(alias_root / "python" / "bin" / "python3"), str(real_python))
            self.assertNotEqual(_canonical_parent(other_python), str(real_python))
            self.assertEqual(_canonical_parent("python"), "python")

            def run_with(reported_exec: str, reported_argv0: str) -> None:
                case = HostProgramTests("test_n1_a_host_started_by_bare_name_restarts_into_the_same_environment")

                def fake_exchange(*messages, **kwargs):
                    case.starts = 2
                    if len(messages) == 2:
                        return [], 0, 0, None
                    value = {
                        "prefix": str(real_env),
                        "executable": reported_exec,
                        "argv": [reported_argv0, "-X", "gil=0", "-I", "-m",
                                 "recursion_core.plugin_host", RESTARTED],
                        "proc": MARKER + "=1\0",
                    }
                    return [result(7, value)], 0, 1, None

                with unittest.mock.patch.object(case, "python", alias_python, create=True), \
                     unittest.mock.patch.object(case, "exchange", fake_exchange), \
                     unittest.mock.patch.object(case, "subTest", lambda **_: _NoSubTest()):
                    case.test_n1_a_host_started_by_bare_name_restarts_into_the_same_environment()

            # Both canonical and alias argv[0] pass when the canonical parent folder and leaf match.
            run_with(str(real_python), str(real_python))
            run_with(str(real_python), str(alias_python))

            # Following the venv leaf symlink to the base interpreter, bare names, another venv,
            # or another basename must still fail the restart contract.
            for label, bad_exec, bad_argv0 in (
                ("system_interpreter", base_interpreter, str(real_python)),
                ("bare_argv0", str(real_python), "python"),
                ("other_venv", str(other_python), str(other_python)),
                ("other_basename", str(real_bin / "python3"), str(real_python)),
            ):
                with self.subTest(rejected=label):
                    with self.assertRaises(AssertionError):
                        run_with(bad_exec, bad_argv0)

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    def test_restarted_argv0_allows_macos_framework_launcher_on_darwin_only(self):
        class _NoSubTest:
            def __enter__(self):
                return self
            def __exit__(self, *exc):
                return False

        with tempfile.TemporaryDirectory() as raw_tmp:
            base = Path(os.path.realpath(raw_tmp))
            real_env = base / "real" / "python"
            real_bin = real_env / "bin"
            real_bin.mkdir(parents=True)
            real_python = real_bin / "python"
            base_interpreter = os.path.realpath(sys.executable)
            os.symlink(base_interpreter, real_python)
            alias_root = base / "alias"
            os.symlink(base / "real", alias_root)
            alias_python = alias_root / "python" / "bin" / "python"
            other_bin = base / "other" / "python" / "bin"
            other_bin.mkdir(parents=True)
            other_python = other_bin / "python"
            os.symlink(base_interpreter, other_python)
            framework_python = (
                "/Library/Frameworks/Python.framework/Versions/3.12"
                "/Resources/Python.app/Contents/MacOS/Python"
            )
            unrelated_python = "/usr/local/bin/unrelated-python"

            # Direct helper contract: non-darwin stays strictly _canonical_parent(python_path).
            non_darwin = _expected_restarted_argv0(
                alias_python, platform="linux", orig_argv0=framework_python,
            )
            self.assertEqual(non_darwin, {str(real_python)})
            self.assertNotIn(framework_python, non_darwin)

            # Direct helper contract: darwin allows both venv python and Framework orig_argv0,
            # while rejecting unrelated paths and bare names.
            darwin_allowed = _expected_restarted_argv0(
                alias_python, platform="darwin", orig_argv0=framework_python,
            )
            self.assertIn(str(real_python), darwin_allowed)
            self.assertIn(framework_python, darwin_allowed)
            self.assertNotIn(unrelated_python, darwin_allowed)
            self.assertNotIn("python", darwin_allowed)
            self.assertNotIn(str(other_python), darwin_allowed)

            # Bare or relative orig_argv0 must never enter the allowed set even on darwin.
            darwin_bare_orig = _expected_restarted_argv0(
                alias_python, platform="darwin", orig_argv0="python",
            )
            self.assertNotIn("python", darwin_bare_orig)

            def run_on(platform_name: str, reported_exec: str, reported_argv0: str) -> None:
                case = HostProgramTests("test_n1_a_host_started_by_bare_name_restarts_into_the_same_environment")

                def fake_exchange(*messages, **kwargs):
                    case.starts = 2
                    if len(messages) == 2:
                        return [], 0, 0, None
                    value = {
                        "prefix": str(real_env),
                        "executable": reported_exec,
                        "argv": [reported_argv0, "-X", "gil=0", "-I", "-m",
                                 "recursion_core.plugin_host", RESTARTED],
                        "proc": MARKER + "=1\0",
                    }
                    return [result(7, value)], 0, 1, None

                with unittest.mock.patch.object(sys, "platform", platform_name), \
                     unittest.mock.patch.object(sys, "orig_argv", [framework_python, "-m", "unittest"]), \
                     unittest.mock.patch.object(case, "python", alias_python, create=True), \
                     unittest.mock.patch.object(case, "exchange", fake_exchange), \
                     unittest.mock.patch.object(case, "subTest", lambda **_: _NoSubTest()):
                    case.test_n1_a_host_started_by_bare_name_restarts_into_the_same_environment()

            # (a) Non-darwin accepts only _canonical_parent(self.python) and rejects Framework Python.app.
            run_on("linux", str(real_python), str(real_python))
            run_on("linux", str(real_python), str(alias_python))
            with self.assertRaises(AssertionError):
                run_on("linux", str(real_python), framework_python)

            # (b) Darwin accepts both venv python and Framework orig_argv0 while keeping executable
            # strict and rejecting unrelated paths or bare names.
            run_on("darwin", str(real_python), str(real_python))
            run_on("darwin", str(real_python), str(alias_python))
            run_on("darwin", str(real_python), framework_python)
            for label, bad_exec, bad_argv0 in (
                ("unrelated_argv0", str(real_python), unrelated_python),
                ("bare_argv0", str(real_python), "python"),
                ("relative_argv0", str(real_python), "bin/python"),
                ("other_venv_argv0", str(real_python), str(other_python)),
                ("framework_exec", framework_python, framework_python),
            ):
                with self.subTest(rejected=label):
                    with self.assertRaises(AssertionError):
                        run_on("darwin", bad_exec, bad_argv0)

    def test_under_the_simulated_pass_exactly_the_tests_that_start_a_host_child_are_skipped(self):
        names = {name for name in dir(HostProgramTests) if name.startswith("test_")}
        children = host_child_tests(HostProgramTests)
        self.assertEqual(names - children, {
            "test_h3_t4_the_schema_and_two_fixtures_say_both_words_and_the_detail_stays_a_string",
            "test_h3_not_run_is_said_of_the_message_and_nothing_refused_is_sent_again",
            "test_h3_the_newest_changes_entry_of_host_v1_names_the_draft_number_the_file_carries",
            "test_schema_names_the_optional_hello_field",
        })
        copy = skip_host_children(type("HostProgramCopy", (HostProgramTests,), {}), simulated=True)
        for name in names:
            with self.subTest(name=name):
                why = getattr(getattr(copy, name), "__unittest_skip_why__", None)
                self.assertEqual(why == REAL_HOST_CHILD, name in children)
                # This run's own class: skipped for that reason under the simulated pass only.
                why = getattr(getattr(HostProgramTests, name), "__unittest_skip_why__", None)
                self.assertEqual(why == REAL_HOST_CHILD, SIMULATED_WINDOWS and name in children)


    @staticmethod
    def proc_skips(present):
        """Load a fresh copy of this module while only the /proc files in `present` exist.

        Returns {test name: skip reason} for the tests of HostProgramTests that come out skipped
        for a missing /proc file, and the names of the tests that load the /proc readers.
        """
        real_exists = os.path.exists

        def exists(path):
            text = os.fspath(path)
            return text in present if text.startswith("/proc") else real_exists(path)

        spec = importlib.util.spec_from_file_location("host_program_proc_probe", __file__)
        probe = importlib.util.module_from_spec(spec)
        with unittest.mock.patch.object(os.path, "exists", exists):
            spec.loader.exec_module(probe)
        skipped, readers = {}, set()
        for name in dir(probe.HostProgramTests):
            member = getattr(probe.HostProgramTests, name)
            if not name.startswith("test_"):
                continue
            inner = member
            while hasattr(inner, "__wrapped__"):
                inner = inner.__wrapped__
            if {"ENV_SOURCE", "FDS_SOURCE"} & set(inner.__code__.co_names):
                readers.add(name)
            reason = getattr(member, "__unittest_skip_why__", "")
            if getattr(member, "__unittest_skip__", False) and reason.startswith("requires "):
                skipped[name] = reason
        return skipped, readers

    @unittest.skipIf(os.name == "nt", "the /proc paths are POSIX only")
    def test_every_proc_reading_test_is_skipped_without_proc_and_no_other(self):
        skipped, readers = self.proc_skips(present=set())
        self.assertEqual(len(readers), 4, readers)
        self.assertEqual(set(skipped), readers)
        for name, reason in skipped.items():
            self.assertIn("/proc/self/environ", reason, name)
        everything, _ = self.proc_skips(present={"/proc/self/environ", "/proc/self/cmdline", "/proc/self/fd"})
        self.assertEqual(everything, {})

    @unittest.skipIf(os.name == "nt", "the /proc paths are POSIX only")
    def test_a_test_is_skipped_when_only_one_of_its_proc_paths_is_missing(self):
        skipped, readers = self.proc_skips(present={"/proc/self/environ", "/proc/self/cmdline"})
        self.assertEqual(len(skipped), 1, skipped)
        self.assertEqual(set(skipped), {n for n in readers if n.endswith("channels_and_nothing_more")})
        self.assertEqual(list(skipped.values()), ["requires /proc/self/fd"])
        only_fd, _ = self.proc_skips(present={"/proc/self/fd", "/proc/self/environ"})
        self.assertEqual(len(only_fd), 3, only_fd)
        for reason in only_fd.values():
            self.assertEqual(reason, "requires /proc/self/cmdline")


@unittest.skipUnless(sys.platform.startswith("linux"), "the canary is made only where the wall can be (Linux)")
class CanarySetupTests(unittest.TestCase):
    """The host's setup before its wall removes only what it made: a name already there or swapped stays whole."""

    _FIXED_HEX = "00" * 8

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(scratch.name)
        self.cwd = Path(scratch.name)
        from recursion_core import plugin_host

        self.host = plugin_host
        self.folder = self.cwd / (f"{plugin_host.CANARY_PREFIX}{os.getpid()}-{self._FIXED_HEX}{plugin_host.WRITE_FOLDER_SUFFIX}")
        self.folder.mkdir()
        (self.folder / "kept.txt").write_bytes(KEPT)

    def assert_left_as_it_was(self):
        self.assertEqual(os.listdir(self.cwd), [self.folder.name], "the canary is gone, the folder is still there")
        self.assertEqual(os.listdir(self.folder), ["kept.txt"])
        self.assertEqual((self.folder / "kept.txt").read_bytes(), KEPT)

    def test_c1_a_folder_already_there_by_the_write_folders_name_stays_whole(self):
        with unittest.mock.patch.object(os, "urandom", lambda n: b"\x00" * n):
            self.assertEqual(self.host._canary(), ("", "", None, None, None))
        self.assert_left_as_it_was()

    def test_c2_when_the_canary_cannot_be_written_a_folder_already_there_stays_whole(self):
        with unittest.mock.patch.object(os, "urandom", lambda n: b"\x00" * n), \
                unittest.mock.patch.object(self.host.os, "write", side_effect=OSError(28, "no space left")):
            self.assertEqual(self.host._canary(), ("", "", None, None, None))
        self.assert_left_as_it_was()

    def test_c3_a_write_folder_this_call_made_is_removed_when_a_later_step_fails(self):
        (self.folder / "kept.txt").unlink()
        self.folder.rmdir()
        with unittest.mock.patch.object(self.host.wall_linux, "prepare_write_folder",
                                        side_effect=ValueError("stand-in")):
            self.assertEqual(self.host._canary(), ("", "", None, None, None))
        self.assertEqual(os.listdir(self.cwd), [], "the canary and the folder this call made are both gone")

    def _run_subprocess(self, body: str) -> dict:
        with tempfile.TemporaryDirectory() as work:
            code = (
                "import json, os, sys\n"
                f"sys.path.insert(0, {str(CORE)!r})\n"
                "from recursion_core import plugin_host\n"
                + body
            )
            done = subprocess.run(
                [sys.executable, "-B", "-I", "-c", code],
                cwd=work,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(done.returncode, 0, (done.stdout, done.stderr))
            return json.loads(done.stdout)

    def test_c4_swapped_write_folder_is_not_removed_and_triggers_canary_left(self):
        out = self._run_subprocess(textwrap.dedent("""
            path, folder, remove, helper, _we = plugin_host._canary()
            aside = folder + ".aside"
            os.rename(folder, aside)
            os.mkdir(folder, 0o700)
            sentinel = os.path.join(folder, "sentinel.txt")
            with open(sentinel, "wb") as f:
                f.write(b"keep-me")
            left = remove()
            print(json.dumps({
                "left": left,
                "folder_name": os.path.basename(folder),
                "sentinel_ok": os.path.isfile(sentinel) and open(sentinel, "rb").read() == b"keep-me",
                "aside_entries": os.listdir(aside),
                "canary_exists": os.path.lexists(path),
            }))
        """))
        self.assertIn(out["folder_name"], out["left"])
        self.assertTrue(out["sentinel_ok"], out)
        self.assertEqual(out["aside_entries"], [], "probe entries in original folder were cleaned via pinned fd")
        self.assertFalse(out["canary_exists"])

    def test_c4b_swapped_empty_write_folder_is_not_removed_and_triggers_canary_left(self):
        out = self._run_subprocess(textwrap.dedent("""
            from recursion_core.plugin_host import wall_linux
            swapped = {}

            def swap_on_apply(paths, **kwargs):
                folders = [name for name in os.listdir(".")
                           if name.startswith(plugin_host.CANARY_PREFIX)
                           and name.endswith(plugin_host.WRITE_FOLDER_SUFFIX)]
                assert len(folders) == 1, folders
                folder = os.path.join(os.getcwd(), folders[0])
                orig_st = os.lstat(folder)
                aside = folder + ".aside"
                os.rename(folder, aside)
                os.mkdir(folder, 0o700)
                new_st = os.lstat(folder)
                swapped["folder"] = folder
                swapped["aside"] = aside
                swapped["orig_id"] = [orig_st.st_dev, orig_st.st_ino]
                swapped["new_id"] = [new_st.st_dev, new_st.st_ino]

            wall_linux.apply_wall = swap_on_apply
            wall_linux.probe_wall = lambda canary, pid, **writes: None
            _record, refused = plugin_host._wall()
            folder = swapped["folder"]
            aside = swapped["aside"]
            folder_exists = os.path.isdir(folder)
            after_st = os.lstat(folder) if folder_exists else None
            canaries = [name for name in os.listdir(".")
                        if name.startswith(plugin_host.CANARY_PREFIX)
                        and not name.endswith(plugin_host.WRITE_FOLDER_SUFFIX)
                        and not name.endswith(".aside")]
            print(json.dumps({
                "refused": refused,
                "orig_id": swapped["orig_id"],
                "new_id": swapped["new_id"],
                "folder_exists": folder_exists,
                "folder_entries": os.listdir(folder) if folder_exists else None,
                "after_id": [after_st.st_dev, after_st.st_ino] if after_st else None,
                "aside_entries": os.listdir(aside),
                "canaries_remaining": canaries,
            }))
        """))
        self.assertNotEqual(out["orig_id"], out["new_id"], out)
        self.assertTrue(out["folder_exists"], "foreign empty replacement folder must not be rmdired")
        self.assertEqual(out["folder_entries"], [], out)
        self.assertEqual(out["after_id"], out["new_id"], out)
        self.assertEqual(out["aside_entries"], [], "probe entries in original folder were cleaned via pinned fd")
        self.assertEqual(out["canaries_remaining"], [], out)
        self.assertIn(self.host.CANARY_LEFT, out["refused"], out)

    def test_c5_unexpected_file_in_write_folder_is_not_removed_and_triggers_canary_left(self):
        out = self._run_subprocess(textwrap.dedent("""
            path, folder, remove, helper, _we = plugin_host._canary()
            planted = os.path.join(folder, "foreign.txt")
            with open(planted, "wb") as f:
                f.write(b"foreign-data")
            left = remove()
            print(json.dumps({
                "left": left,
                "folder_name": os.path.basename(folder),
                "planted_ok": os.path.isfile(planted) and open(planted, "rb").read() == b"foreign-data",
                "folder_entries": os.listdir(folder),
            }))
        """))
        self.assertIn(out["folder_name"], out["left"])
        self.assertTrue(out["planted_ok"], out)
        self.assertEqual(out["folder_entries"], ["foreign.txt"])

    def test_c6_swapped_canary_file_or_symlink_is_not_removed_and_triggers_canary_left(self):
        out = self._run_subprocess(textwrap.dedent("""
            path, folder, remove, helper, _we = plugin_host._canary()
            os.unlink(path)
            target = os.path.join(os.getcwd(), "other.txt")
            with open(target, "wb") as f:
                f.write(b"keep-target")
            os.symlink(target, path)
            left = remove()
            print(json.dumps({
                "left": left,
                "canary_name": os.path.basename(path),
                "link_exists": os.path.islink(path),
                "target_ok": os.path.isfile(target) and open(target, "rb").read() == b"keep-target",
                "folder_exists": os.path.lexists(folder),
            }))
        """))
        self.assertIn(out["canary_name"], out["left"])
        self.assertTrue(out["link_exists"], out)
        self.assertTrue(out["target_ok"], out)
        self.assertFalse(out["folder_exists"])

    def test_c7_parent_holds_no_extra_dir_fds_helper_closes_channel_and_is_reaped(self):
        out = self._run_subprocess(textwrap.dedent("""
            r_chan, w_chan = os.pipe()
            before_fds = sorted(int(n) for n in os.listdir("/proc/self/fd"))
            path, folder, remove, helper, write_end = plugin_host._canary(close_in_helper=(r_chan, w_chan))
            after_fds = sorted(int(n) for n in os.listdir("/proc/self/fd"))
            added = [fd for fd in after_fds if fd not in before_fds]
            import time
            deadline = time.monotonic() + 2.0
            helper_fds = []
            while time.monotonic() < deadline:
                try:
                    helper_fds = sorted(int(n) for n in os.listdir(f"/proc/{helper}/fd"))
                except OSError:
                    break
                if r_chan not in helper_fds and w_chan not in helper_fds:
                    break
                time.sleep(0.01)
            left = remove()
            try:
                os.kill(helper, 0)
                still_alive = True
            except ProcessLookupError:
                still_alive = False
            os.close(r_chan)
            os.close(w_chan)
            print(json.dumps({
                "added": added,
                "write_end": write_end,
                "helper_holds_channel": (r_chan in helper_fds) or (w_chan in helper_fds),
                "left": left,
                "still_alive": still_alive,
            }))
        """))
        self.assertEqual(out["added"], [out["write_end"]], "parent holds only write_end, zero leaked cwd_fd/folder_fd")
        self.assertFalse(out["helper_holds_channel"], out)
        self.assertEqual(out["left"], [])
        self.assertFalse(out["still_alive"], "helper must be reaped before remove() returns")

    def test_c8_real_wall_allows_only_canary_helper_and_refuses_any_other_child(self):
        why = _why_no_wall()
        if why:
            self.skipTest(why)
        pos = self._run_subprocess(textwrap.dedent("""
            r_end, w_end = os.pipe()
            class FakeChan:
                def descriptors(self):
                    return (r_end, w_end)
            record, refused = plugin_host._wall(FakeChan())
            print(json.dumps({"proven": bool(record and record.get("proven")), "refused": refused}))
        """))
        self.assertTrue(pos["proven"], pos)
        self.assertEqual(pos["refused"], "", pos)
        neg = self._run_subprocess(textwrap.dedent("""
            import subprocess
            r_end, w_end = os.pipe()
            class FakeChan:
                def descriptors(self):
                    return (r_end, w_end)
            sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            try:
                record, refused = plugin_host._wall(FakeChan())
            finally:
                sleeper.kill()
                sleeper.wait()
            print(json.dumps({"proven": bool(record and record.get("proven")), "refused": refused}))
        """))
        self.assertFalse(neg["proven"], neg)
        self.assertIn("wall_children_running", neg["refused"], neg)


@skip_host_children
class HostProgramTests(unittest.TestCase):
    counter = __import__("itertools").count()

    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.root = Path(scratch.name)
        if SIMULATED_WINDOWS:
            return  # no environment can be made there, and every test that needs one is skipped there
        env = cls.root / "python"
        venv.EnvBuilder(with_pip=False, symlinks=os.name != "nt").create(env)
        cls.python = venv_python(env)
        cls.site = Path(subprocess.check_output(
            [str(cls.python), "-c", "import sysconfig; print(sysconfig.get_path('purelib'))"], text=True).strip())
        (cls.site / "host_test.pth").write_text(
            "import sys; sys.dont_write_bytecode = True; import _recursion_host_test_startup\n",
            encoding="ascii",
        )

    def exchange(self, *messages, states=(False,), real=False, extra=None, secret=False, environ=None,
                 standin=None, code=0, wall="standin", files=None, bare=False, prelude=""):
        # Isolated Python runs venv .pth files but ignores PYTHONPATH. This shim passes a probe to
        # main and writes its returned status to a file in the host's working folder, because the
        # host points its own stderr at the null device. The host may start itself again once with a
        # clean environment: the venv's own interpreter is the command, so the shim loads both times.
        env = {"PYTHONPATH": str(CORE)} if environ is None else {}
        env.update(environ or {})
        starts = self.root / ("starts-%d" % next(self.counter))
        command = [str(self.python), "-X", "gil=0", "-I", "-m", "recursion_core.plugin_host"]
        if bare:
            # The interpreter is typed by its bare name and found through the PATH the caller gives.
            command[0] = self.python.name
        if secret:
            env[SECRET_NAME] = SECRET
        options = {}
        bootstrap = ""
        if os.name == "nt":
            import msvcrt

            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
            env["__PYVENV_LAUNCHER__"] = str(self.python)
            command[0] = sys.executable
            # Bypass the Windows venv redirector to keep this a single child.
            options["executable"] = sys._base_executable
        if extra is not None:
            env["CSL_HOST_TEST_MARKER"] = "inherited"
            if os.name == "nt":
                handle = msvcrt.get_osfhandle(extra)
                startup = subprocess.STARTUPINFO(lpAttributeList={"handle_list": [handle]})
                options["startupinfo"] = startup
                # Win32 inherits handles; register this one in the child CRT.
                bootstrap = f"import msvcrt\nextra = msvcrt.open_osfhandle({handle}, os.O_RDONLY)\n"
            else:
                options["pass_fds"] = (extra,)
                bootstrap = f"extra = {extra}\n"
            bootstrap += (
                "info = os.fstat(extra)\n"
                "extra_identity = [info.st_dev, info.st_ino]\n"
            )
        else:
            bootstrap = "extra_identity = None\n"
        # standin "dirty": the first restart hands the new image one more variable, so no restart ever
        # comes out clean. standin "fail": the interpreter path the restart uses is a file that is not there.
        # standin "norecord": the kernel's record of the environment cannot be read (os.environ stands in).
        startup_code = (
            f"import json, os, sys\nsys.path.insert(0, {str(CORE)!r})\n"
            f"open({str(starts)!r}, 'a').write('x')\n"
            + ("_real = os.execve\nos.execve = lambda p, a, e: _real(p, a, dict(e, CHECK_STANDIN_DIRTY='x'))\n"
               if "dirty" in (standin or "") else "")
            + ("sys.executable = '/nonexistent/python'\n" if standin == "fail" else "")
            + ("import builtins\n_open = builtins.open\n"
               "def _no_record(name, *a, **k):\n"
               "    if name == '/proc/self/environ':\n        raise OSError('no record')\n"
               "    return _open(name, *a, **k)\n"
               "builtins.open = _no_record\n" if "norecord" in (standin or "") else "")
            +
            "from recursion_core import plugin_host\n"
            "from recursion_core.plugin_security.tests.support import FakeGilProbe\n"
            + WALL_SHIMS[wall]
            + prelude
            + bootstrap
            + textwrap.dedent(f"""
                main = plugin_host.main
                probe = FakeGilProbe({states!r})

                def run():
                    if {real!r}:
                        sys._is_gil_enabled = probe.gil_enabled
                        status = main()
                    else:
                        status = main(gil_probe=probe)
                    try:
                        with open("host-status.json", "w") as out:
                            out.write(json.dumps([status, probe.calls, extra_identity]))
                    except PermissionError:
                        pass  # a real wall refuses every new write; the caller reads no status then

                plugin_host.main = run
                """)
        )
        # site imports a fresh copy for each child, including when launch options change.
        (self.site / "_recursion_host_test_startup.py").write_text(startup_code, encoding="utf-8")
        stdin = b"".join(msg if isinstance(msg, bytes) else hc.encode(msg) for msg in messages)
        with tempfile.TemporaryDirectory(dir=self.root) as cwd:
            for name, text in (files or {}).items():
                Path(cwd, name).parent.mkdir(parents=True, exist_ok=True)
                Path(cwd, name).write_text(text, encoding="utf-8")
            if extra is not None and os.name == "nt":
                os.set_handle_inheritable(handle, True)
            try:
                process = subprocess.Popen(
                    command,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    cwd=cwd, env=env, **options,
                )
            finally:
                if extra is not None and os.name == "nt":
                    os.set_handle_inheritable(handle, False)
            with process:
                try:
                    stdout, stderr = process.communicate(stdin, timeout=30)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
                    raise
            report = Path(cwd, "host-status.json")
            report = report.read_text() if report.exists() else None
            self.canaries_left = sorted(
                name for name in os.listdir(cwd) if name.startswith(".csl-plugin-host-canary"))
            # What each folder among them holds: a file's bytes, or None for anything else.
            self.left_inside = {
                name: {child: Path(cwd, name, child).read_bytes() if Path(cwd, name, child).is_file() else None
                       for child in sorted(os.listdir(Path(cwd, name)))}
                for name in self.canaries_left if Path(cwd, name).is_dir() and not Path(cwd, name).is_symlink()}
        self.stderr = stderr
        self.starts = len(starts.read_text()) if starts.exists() else 0
        self.assertEqual(process.returncode, code, stderr.decode(errors="replace"))
        replies = list(frames(stdout))
        self.assertTrue(replies, stderr.decode(errors="replace"))
        self.hello = replies.pop(0)
        self.assertEqual({key: value for key, value in self.hello.items() if key != "wall"}, HELLO)
        if code != 0 or wall in ("real", "noreadfile", "nowrite", "notruncate", "keepcanary",
                                  "folderthere"):
            return replies, None, None, None
        self.assertIsNotNone(report, "the host wrote no status")
        status, reads, identity = json.loads(report)
        return replies, status, reads, identity

    def assert_refusal(self, reply, id_, code, detail=None):
        self.assertEqual((reply["type"], reply["id"], reply["code"]), ("refusal", id_, code))
        if detail is not None:
            self.assertEqual(reply["detail"], detail)

    def test_t1_operator_matches_the_in_process_loader(self):
        probe = FakeGilProbe()
        loader = PluginLoader(TrustStore({}), {}, ReservedEffects(), CoreHealth(), probe)
        plugin = loader.load(manifest_bytes("01" * 32, source=SOURCE), None, SOURCE)
        command = {"command": "positions", "terms": [1, False, None]}
        replies, _, reads, _ = self.exchange(HELLO, load(), call(7, command=command), BYE)
        self.assertEqual(replies, [result(7, plugin.module.operator(command))])
        self.assertEqual(reads, 3)

    def test_t2_plugin_has_no_file_and_reads_package_bytes(self):
        package = b"\x00\xff{}\r\n"
        source = textwrap.dedent("""
            def operator(command):
                if command == 'present':
                    value = package.read('themes/x.json')
                    assert type(value) is bytes
                    return value.hex()
                try:
                    package.read('themes/missing.json')
                except FileNotFoundError as exc:
                    return str(exc)
                raise AssertionError('missing file was read')
            """).encode()
        replies, _, _, _ = self.exchange(
            HELLO, load(b"open(__file__)\n"), load(source, extras={"themes/x.json": package}),
            call(7, command="present"), call(8, command="missing"), BYE,
        )
        self.assert_refusal(replies[0], None, "call_failed", "NameError")
        self.assertEqual(replies[1:], [result(7, package.hex()), result(8, "themes/missing.json")])

    def test_t3_print_and_descriptor_one_cannot_write_channel_bytes(self):
        source = textwrap.dedent("""
            import os
            import sys
            print('during import', flush=True)
            def operator(command):
                print('during call', flush=True)
                print('original stdout', file=sys.__stdout__, flush=True)
                os.write(1, b'direct descriptor write')
                return command
            """).encode()
        replies, _, _, _ = self.exchange(HELLO, load(source), call(7, command="intact"), BYE)
        self.assertEqual(replies, [result(7, "intact")])

    def test_t4_post_call_gil_refuses_work_and_latches(self):
        daemon_probe = getattr(sys, "_is_gil_enabled", None)
        daemon_gil = daemon_probe() if daemon_probe is not None else None
        replies, status, reads, _ = self.exchange(
            HELLO, load(), call(7, command={}), call(8, command={}), load(), BYE,
            states=(False, False, True),
        )
        self.assertEqual(len(replies), 3)
        for reply, id_ in zip(replies, (7, 8, None)):
            self.assert_refusal(reply, id_, "host_gil_enabled")
        self.assertEqual(status, {"gil_check": "on", "gil": "enabled", "accepting_work": False})
        self.assertEqual(reads, 3)
        self.assertIs(getattr(sys, "_is_gil_enabled", None), daemon_probe)
        if daemon_probe is not None:
            self.assertEqual(daemon_probe(), daemon_gil)

    @unittest.skipUnless(hasattr(sys, "_is_gil_enabled"), "this CPython build has no sys._is_gil_enabled")
    def test_t4_real_probe_uses_the_child_sys_function(self):
        replies, status, reads, _ = self.exchange(
            dict(HELLO, gil_check="on"), load(), call(7, command={}), BYE, states=(False, False, True), real=True,
        )
        self.assertEqual(len(replies), 1)
        self.assert_refusal(replies[0], 7, "host_gil_enabled")
        self.assertEqual((status["gil"], reads), ("enabled", 3))

    def test_t4_probe_follows_failed_loads_and_failed_calls(self):
        failure = b"def operator(command):\n    raise SystemExit('private detail')\n"
        cases = (
            ([load(b"def :\n")], (True,), None),
            ([load(b"raise RuntimeError('private detail')\n")], (True,), None),
            ([load(failure), call(7, command={})], (False, True), 7),
        )
        for work, states, id_ in cases:
            with self.subTest(id=id_, source=work[0]["files"][ARTIFACT]):
                replies, status, reads, _ = self.exchange(HELLO, *work, BYE, states=states)
                self.assertEqual(len(replies), 1)
                self.assert_refusal(replies[0], id_, "host_gil_enabled")
                self.assertFalse(status["accepting_work"])
                self.assertEqual(reads, len(states))

    # A host_gil_enabled refusal says in its detail whether the load or call it answers ran in this host
    # (host.v1.json x-refusal-codes): "ran" or "not_run". This plugin sends one core request each time its
    # load or its operator runs, so the frames it sends count what ran; asked to, its own call turns on the
    # stand-in probe that this test's host reads, in the host's own process.
    FLIP = "sys.modules['_recursion_host_test_startup'].probe.states[:] = [True]"
    COUNTED = textwrap.dedent("""
        import sys

        def bind_core(client):
            global core_call
            core_call = client
            client(b'load ran')

        def operator(command):
            core_call(b'call ran')
            if command == 'turn the lock on':
                %s
            return command
        """ % FLIP).encode()

    def test_h3_t1_a_call_after_which_the_lock_is_on_is_answered_ran(self):
        replies, status, _, _ = self.exchange(
            HELLO, load(self.COUNTED), core(0, b""), call(7, command="turn the lock on"), core(1, b""), BYE,
        )
        self.assertEqual(replies[:2], [core(0, b"load ran"), core(1, b"call ran")])
        self.assertEqual(len(replies), 3)
        self.assert_refusal(replies[2], 7, "host_gil_enabled", "ran")
        self.assertEqual((status["gil"], status["accepting_work"]), ("enabled", False))

    def test_h3_t2_the_next_call_is_answered_not_run_and_does_not_run(self):
        replies, _, _, _ = self.exchange(
            HELLO, load(self.COUNTED), core(0, b""), call(7, command="turn the lock on"), core(1, b""),
            call(8, command={}), core(2, b""), BYE,
        )
        # Had call 8 run, the host would have sent core 2 before its answer; the daemon's core 2 then finds no
        # request waiting and is refused.
        self.assertEqual([reply for reply in replies if reply["type"] == "core"],
                         [core(0, b"load ran"), core(1, b"call ran")])
        self.assertEqual(len(replies), 5)
        self.assert_refusal(replies[2], 7, "host_gil_enabled", "ran")
        self.assert_refusal(replies[3], 8, "host_gil_enabled", "not_run")
        self.assert_refusal(replies[4], 2, "message_invalid")

    def test_h3_t3_a_load_is_answered_ran_and_the_work_after_it_not_run(self):
        replies, _, reads, _ = self.exchange(
            HELLO, load(self.COUNTED), core(0, b""), call(7, command={}), load(self.COUNTED), core(1, b""), BYE,
            states=(True,),
        )
        self.assertEqual([reply for reply in replies if reply["type"] == "core"], [core(0, b"load ran")])
        self.assertEqual(len(replies), 5)
        self.assert_refusal(replies[1], None, "host_gil_enabled", "ran")
        self.assert_refusal(replies[2], 7, "host_gil_enabled", "not_run")
        self.assert_refusal(replies[3], None, "host_gil_enabled", "not_run")
        self.assert_refusal(replies[4], 1, "message_invalid")
        self.assertEqual(reads, 1)

    def test_h3_t4_the_schema_and_two_fixtures_say_both_words_and_the_detail_stays_a_string(self):
        root = CORE.parent / "schemas/plugin/v1"
        schema = json.loads((root / "host.v1.json").read_text(encoding="utf-8"))
        self.assertEqual((hc.GIL_WORK_RAN, hc.GIL_WORK_NOT_RUN), ("ran", "not_run"))
        text = schema["x-refusal-codes"]["host_gil_enabled"]
        for words in ("'ran'", "'not_run'", "never sends such work again by itself"):
            self.assertIn(words, text)
        index = json.loads((root / "fixtures/index.json").read_text(encoding="utf-8"))["fixtures"]
        details = {}
        for row in index:
            if row["file"].startswith("good/host.v1/"):
                message = json.loads((root / "fixtures" / row["file"]).read_text(encoding="utf-8"))
                if message.get("code") == "host_gil_enabled":
                    self.assertEqual(hc.check_message(message, receiver="daemon"), message)
                    details[message["detail"]] = row["file"]
        self.assertEqual(sorted(details), ["not_run", "ran"])
        # The detail's form is not narrowed: a newer peer may say more, and its refusal is still read.
        newer = {"type": "refusal", "id": 7, "code": "host_gil_enabled", "detail": "ran; and words of a newer peer"}
        self.assertEqual(hc.check_message(newer, receiver="daemon"), newer)
        self.assertEqual(schema["$defs"]["refusal"]["properties"]["detail"], {"type": "string", "maxLength": 1000})

    def test_h3_a_lock_turned_on_between_calls_is_charged_to_no_call(self):
        # The stand-in reads off after the load, at call 7's start and at its end, and on at call 8's start: the
        # lock turned on between the two calls. Call 7 keeps its result; call 8 does not run.
        replies, status, reads, _ = self.exchange(
            HELLO, load(self.COUNTED), core(0, b""), call(7, command={}), core(1, b""),
            call(8, command={}), core(2, b""), BYE, states=(False, False, False, True),
        )
        self.assertEqual([reply for reply in replies if reply["type"] == "core"],
                         [core(0, b"load ran"), core(1, b"call ran")])
        self.assertEqual(len(replies), 5)
        self.assertEqual(replies[2], result(7, {}))
        self.assert_refusal(replies[3], 8, "host_gil_enabled", "not_run")
        self.assert_refusal(replies[4], 2, "message_invalid")
        self.assertEqual(status, {"gil_check": "on", "gil": "enabled_between_calls", "accepting_work": False})
        self.assertEqual(reads, 4)

    def test_h3_no_start_read_before_the_first_load(self):
        # Before the first load no plugin code has run: a lock found on is read at the load's end only, and the
        # load, which ran, says so.
        replies, status, reads, _ = self.exchange(HELLO, load(), BYE, states=(True,))
        self.assertEqual(len(replies), 1)
        self.assert_refusal(replies[0], None, "host_gil_enabled", "ran")
        self.assertEqual((status["gil"], reads), ("enabled", 1))

    def test_h3_no_start_read_with_the_check_off(self):
        replies, status, reads, _ = self.exchange(
            dict(HELLO, gil_check="off"), load(), call(7, command="first"), call(8, command="second"), BYE,
            states=(False, True),
        )
        self.assertEqual([reply["type"] for reply in replies], ["result", "result"])
        self.assertEqual((status["gil"], status["accepting_work"], reads), ("enabled", True, 3))

    def test_h3_work_refused_before_any_plugin_code_ran_is_answered_not_run(self):
        # The lock is found on after work that the channel's own checks refused before any plugin code ran:
        # that work did not run. A function that turned the lock on and then failed, or tried to end the host,
        # did run.
        def failing(raised):
            return ("import sys\ndef operator(command):\n    %s\n    raise %s('private detail')\n"
                    % (self.FLIP, raised)).encode()

        source = failing("RuntimeError")
        cases = (
            (source, call(7, "unknown"), 7, "not_run", (False, True)),
            (source, call(7, "net.request"), 7, "not_run", (False, True)),
            (source, call(7), 7, "not_run", (False, True)),
            (source, call(7, "registry"), 7, "not_run", (False, True)),
            (source, load(source, plugin_id="other.plugin"), None, "not_run", (False, True)),
            (source, call(7, command={}), 7, "ran", (False,)),
            (failing("SystemExit"), call(7, command={}), 7, "ran", (False,)),
        )
        for plugin, work, id_, word, states in cases:
            with self.subTest(work=work.get("name", work["type"]), plugin=plugin):
                replies, status, _, _ = self.exchange(HELLO, load(plugin), work, BYE, states=states)
                self.assertEqual(len(replies), 1)
                self.assert_refusal(replies[0], id_, "host_gil_enabled", word)
                self.assertFalse(status["accepting_work"])

    def test_h3_a_load_that_does_not_compile_is_refused_invalid_and_call_failed_means_ran(self):
        # No plugin code runs for an artifact that does not compile: the load is refused as a load that cannot be
        # taken, the host stays up, and a load that compiles is taken after it.
        for artifact in (b"def (", b"x = 1\0\n"):
            with self.subTest(artifact=artifact):
                replies, status, _, _ = self.exchange(HELLO, load(artifact), load(), call(7, command="after"), BYE)
                self.assert_refusal(replies[0], None, "message_invalid", "load: the artifact does not compile")
                self.assertEqual(len(replies), 2)
                self.assertEqual(replies[1]["type"], "result", replies[1])
                self.assertTrue(status["accepting_work"])
        # With the lock found on after it, such a load did not run.
        replies, _, _, _ = self.exchange(HELLO, load(b"def ("), BYE, states=(True,))
        self.assert_refusal(replies[0], None, "host_gil_enabled", "not_run")
        # The control: a module that raises at its top level ran, and stays call_failed.
        replies, _, _, _ = self.exchange(HELLO, load(b"raise RuntimeError('private detail')\n"), BYE)
        self.assert_refusal(replies[0], None, "call_failed", "RuntimeError")
        schema = json.loads((CORE.parent / "schemas/plugin/v1/host.v1.json").read_text(encoding="utf-8"))
        codes = schema["x-refusal-codes"]
        self.assertNotIn("compilation", codes["call_failed"])
        self.assertIn("The work it answers ran", codes["call_failed"])
        self.assertIn("a load whose artifact does not compile", codes["message_invalid"])

    def test_h3_not_run_is_said_of_the_message_and_nothing_refused_is_sent_again(self):
        root = CORE.parent / "schemas/plugin/v1"
        text = json.loads((root / "host.v1.json").read_text(encoding="utf-8"))["x-refusal-codes"]["host_gil_enabled"]
        changes = " ".join((root / "CHANGES.md").read_text(encoding="utf-8").split())
        for words in ("'not_run' is said of that load or call only", "the host did not enter the plugin's code for it",
                      "it does not say that no plugin code ran in the host at that time",
                      "sends again no load or call this host refused, 'not_run' work included",
                      "a new host would load the plugin again"):
            self.assertIn(words, text)
        for words in ("`not_run` is said of that load or call only", "`not_run` work included"):
            self.assertIn(words, changes)

    # Artifacts for which compile itself raises something other than SyntaxError or ValueError, on CPython 3.12 and
    # 3.14t: an expression nested too deep for the compiler (RecursionError) and one too deep for the parser's
    # stack (MemoryError). No plugin code runs for either.
    TOO_DEEP = (b"x = 1" + b"+1" * 300000 + b"\n", b"x = " + b"-" * 200000 + b"1\n")

    def test_h3_whatever_compile_raises_the_load_is_refused_invalid_and_not_answered_as_work_that_ran(self):
        for artifact in self.TOO_DEEP:
            with self.subTest(artifact=artifact[:8], lock="off"):
                replies, status, _, _ = self.exchange(HELLO, load(artifact), load(), call(7, command="after"), BYE)
                self.assert_refusal(replies[0], None, "message_invalid", "load: the artifact does not compile")
                self.assertEqual(len(replies), 2)
                self.assertEqual(replies[1]["type"], "result", replies[1])
                self.assertTrue(status["accepting_work"])
            with self.subTest(artifact=artifact[:8], lock="on"):
                # With the lock found on after it, such a load did not run.
                replies, status, _, _ = self.exchange(HELLO, load(artifact), BYE, states=(True,))
                self.assertEqual(len(replies), 1)
                self.assert_refusal(replies[0], None, "host_gil_enabled", "not_run")
                self.assertFalse(status["accepting_work"])

    # compile raises KeyboardInterrupt or SystemExit at the plugin's own artifact (a stand-in for an interrupt
    # that arrives inside it); every other compile is the interpreter's own.
    INTERRUPTED = textwrap.dedent("""
        import builtins
        def _compile(source, filename, *args, **kwargs):
            if filename.startswith("<plugin "):
                raise %s
            return builtins.compile(source, filename, *args, **kwargs)
        plugin_host.compile = _compile
        """)

    def test_h3_an_interrupt_or_an_exit_inside_compile_ends_the_host_and_answers_nothing_for_the_load(self):
        # No plugin code exists yet at the first load, so such an exception is the host's own end: the host sends
        # nothing for the load (no answer that says it ran) and its process ends with that exception.
        interrupted = 0xC000013A if os.name == "nt" else -signal.SIGINT
        for raised, code in (("KeyboardInterrupt", interrupted), ("SystemExit(3)", 3)):
            for states in ((False,), (True,)):
                with self.subTest(raised=raised, states=states):
                    replies, _, _, _ = self.exchange(
                        HELLO, load(), call(7, command={}), BYE, states=states, code=code,
                        prelude=self.INTERRUPTED % raised)
                    self.assertEqual(replies, [])

    # A first load that leaves plugin code behind in the host (a profile function that raises %s when the host next
    # calls compile) and then raises at its top level: such a load may be retried, so the next load reaches compile
    # after plugin code ran in this host.
    LEFT_BEHIND = textwrap.dedent("""
        import sys

        def _profile(frame, event, arg):
            if event == "c_call" and getattr(arg, "__name__", "") == "compile":
                sys.setprofile(None)
                raise %s

        sys.setprofile(_profile)
        raise RuntimeError("private detail")
        """)

    def test_h4_after_plugin_code_ran_an_error_inside_a_later_compile_is_call_failed(self):
        # The host cannot tell the compiler from plugin code there: the load, whose artifact compiles, is not answered
        # as one that does not compile, and the safer word is that the work may have run.
        first = load((self.LEFT_BEHIND % "RuntimeError('mine')").encode())
        replies, status, _, _ = self.exchange(HELLO, first, load(), call(7, command="after"), BYE)
        self.assertEqual(len(replies), 3, replies)
        self.assert_refusal(replies[0], None, "call_failed", "RuntimeError")
        self.assert_refusal(replies[1], None, "call_failed", "RuntimeError")
        self.assert_refusal(replies[2], 7, "call_not_offered")
        self.assertTrue(status["accepting_work"])
        # With the lock found on after that load, it is answered ran.
        replies, status, _, _ = self.exchange(HELLO, first, load(), BYE, states=(False, False, True))
        self.assertEqual(len(replies), 2, replies)
        self.assert_refusal(replies[0], None, "call_failed", "RuntimeError")
        self.assert_refusal(replies[1], None, "host_gil_enabled", "ran")
        self.assertFalse(status["accepting_work"])

    def test_h4_after_plugin_code_ran_an_interrupt_or_an_exit_inside_a_later_compile_is_call_failed_and_the_host_stays_up(self):
        # As far as the host can tell, plugin code raised it, as from any plugin function: the load is answered
        # call_failed and the host takes the next load and call.
        for raised, name in (("KeyboardInterrupt", "KeyboardInterrupt"), ("SystemExit(5)", "SystemExit")):
            with self.subTest(raised=raised):
                replies, status, _, _ = self.exchange(
                    HELLO, load((self.LEFT_BEHIND % raised).encode()), load(), load(), call(7, command="after"), BYE)
                self.assertEqual(len(replies), 3, replies)
                self.assert_refusal(replies[0], None, "call_failed", "RuntimeError")
                self.assert_refusal(replies[1], None, "call_failed", name)
                self.assertEqual(replies[2]["type"], "result", replies[2])
                self.assertEqual(replies[2]["value"]["command"], "after")
                self.assertTrue(status["accepting_work"])

    def test_h4_before_any_plugin_code_ran_artifacts_too_deep_stay_message_invalid_also_when_retried(self):
        # An artifact that did not compile ran no plugin code, so a load retried after it is still a load before any
        # plugin code ran in this host.
        replies, status, _, _ = self.exchange(
            HELLO, load(self.TOO_DEEP[0]), load(self.TOO_DEEP[1]), load(), call(7, command="after"), BYE)
        self.assertEqual(len(replies), 3, replies)
        for reply in replies[:2]:
            self.assert_refusal(reply, None, "message_invalid", "load: the artifact does not compile")
        self.assertEqual(replies[2]["type"], "result", replies[2])
        self.assertTrue(status["accepting_work"])

    def test_h3_a_profile_function_the_plugin_set_runs_while_the_call_after_the_latch_is_not_run(self):
        # A pin of what 'not_run' may claim (host.v1.json): the host did not enter call 8, yet plugin code (a profile
        # function the plugin set at its load) ran in the host while call 8 was refused. The plugin writes its two
        # counters when the host's handling of call 8 returns.
        seen = self.root / ("profiled-%d.json" % next(self.counter))
        source = textwrap.dedent("""
            import json
            import sys

            seen = {"handler": 0, "profile": 0}
            inside = []

            def save():
                with open(%r, "w") as out:
                    out.write(json.dumps(seen))

            def profile(frame, event, arg):
                if event == "call" and frame.f_code.co_name == "_work":
                    message = frame.f_locals.get("message")
                    if isinstance(message, dict) and message.get("id") == 8:
                        inside.append(frame)
                if inside:
                    seen["profile"] += 1
                    if event == "return" and frame is inside[0]:
                        inside.clear()
                        save()

            def bind_core(client):
                sys.setprofile(profile)

            def operator(command):
                if command == "turn the lock on":
                    %s
                else:
                    seen["handler"] += 1
                    save()
                return command
            """) % (str(seen), self.FLIP)
        replies, status, _, _ = self.exchange(
            HELLO, load(source.encode()), call(7, command="turn the lock on"), call(8, command={}), BYE)
        self.assertEqual(len(replies), 2)
        self.assert_refusal(replies[0], 7, "host_gil_enabled", "ran")
        self.assert_refusal(replies[1], 8, "host_gil_enabled", "not_run")
        self.assertFalse(status["accepting_work"])
        counters = json.loads(seen.read_text(encoding="utf-8"))
        self.assertEqual(counters["handler"], 0)
        self.assertGreater(counters["profile"], 0)

    def test_h3_the_newest_changes_entry_of_host_v1_names_the_draft_number_the_file_carries(self):
        # CHANGES.md: while a schema is 1.0-draft.N, any change bumps N and is listed there with what it breaks.
        root = CORE.parent / "schemas/plugin/v1"
        version = json.loads((root / "host.v1.json").read_text(encoding="utf-8"))["x-version"]
        headings = [line for line in (root / "CHANGES.md").read_text(encoding="utf-8").splitlines()
                    if line.startswith("## `host.v1.json`")]
        self.assertIn("`%s`" % version, headings[0])
        self.assertNotIn("the draft number stays", headings[0])

    def test_t5_daemon_can_disable_enforcement_at_hello_only(self):
        replies, status, reads, _ = self.exchange(
            dict(HELLO, gil_check="off"), load(), call(7, command="first"),
            dict(HELLO, gil_check="on"), call(8, command="second"), BYE, states=(False, True),
        )
        self.assertEqual([r["type"] for r in replies], ["result", "refusal", "result"])
        self.assert_refusal(replies[1], None, "message_invalid")
        self.assertEqual((replies[0]["value"]["command"], replies[2]["value"]["command"]), ("first", "second"))
        self.assertEqual(status, {"gil_check": "off", "gil": "enabled", "accepting_work": True})
        self.assertEqual(reads, 3)

    def test_t6_only_daemon_hello_can_set_the_gate(self):
        with self.assertRaises(hc.ChannelRefusal) as caught:
            hc.check_message(dict(HELLO, gil_check="off"), receiver="daemon")
        self.assertEqual(caught.exception.code, "message_invalid")
        _, baseline, _, _ = self.exchange(HELLO, load(), call(7, command={}), BYE, states=(False, True))
        for spoofed_package in (load(manifest_field="off"), load(extras={"gil_check": b"off"})):
            with self.subTest(package=spoofed_package):
                replies, status, reads, _ = self.exchange(
                    dict(HELLO, gil_check="wrong"), HELLO, dict(load(), gil_check="off"),
                    dict(call(3, command={}), gil_check="off"), dict(core(4, b""), gil_check="off"),
                    spoofed_package, call(7, command={}), BYE,
                    states=(False, True),
                )
                self.assertEqual(len(replies), 5)
                for reply, id_ in zip(replies[:4], (None, None, 3, 4)):
                    self.assert_refusal(reply, id_, "message_invalid")
                self.assert_refusal(replies[4], 7, "host_gil_enabled")
                self.assertEqual(status, baseline)
                self.assertEqual((status["gil_check"], reads), ("on", 2))

    def test_t7_inherited_descriptor_and_environment_are_removed(self):
        source = textwrap.dedent("""
            import os
            import stat
            import sys

            def registry():
                if os.name == 'nt':
                    candidates = range(8192)  # UCRT descriptor table
                elif sys.platform.startswith('linux'):
                    candidates = map(int, os.listdir('/proc/self/fd'))
                else:
                    candidates = range(os.sysconf('SC_OPEN_MAX'))
                descriptors = {}
                for fd in candidates:
                    try:
                        info = os.fstat(fd)
                    except OSError:
                        continue
                    descriptors[str(fd)] = [info.st_dev, info.st_ino]
                standard = {str(fd): [stat.S_ISCHR(os.fstat(fd).st_mode), getattr(os.fstat(fd), 'st_rdev', 0)] for fd in (0, 1, 2)}
                null = [True, os.stat(os.devnull).st_rdev] if os.name != 'nt' else None
                return {'fds': descriptors, 'env': dict(os.environ), 'cwd_empty': not os.listdir('.'),
                        'standard': standard, 'null': null}
            """).encode()
        with tempfile.TemporaryFile() as extra:
            replies, _, _, identity = self.exchange(HELLO, load(source), call(7, "registry"), BYE,
                                                    extra=extra.fileno())
        self.assertEqual(len(replies), 1)
        self.assertEqual(replies[0]["type"], "result", replies[0])
        observed = replies[0]["value"]
        fds = observed["fds"]
        self.assertEqual(len(fds), 5)
        self.assertTrue({"0", "1", "2"} <= fds.keys())
        self.assertNotIn(identity, fds.values())  # The same fd number may now belong to a channel.
        # Descriptors 0, 1 and 2 are the null device: nothing of the channel or the starter is there.
        for fd, (is_device, rdev) in observed["standard"].items():
            self.assertTrue(is_device, fd)
            if observed["null"] is not None:
                self.assertEqual([is_device, rdev], observed["null"], fd)
        expected_env = {"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" else {}
        self.assertEqual(observed["env"], expected_env)
        self.assertTrue(observed["cwd_empty"])

    def test_t8_bye_and_eof_end_cleanly(self):
        for messages in ((), (HELLO,), (HELLO, BYE, call(7, command="after bye"))):
            with self.subTest(messages=messages):
                replies, _, reads, _ = self.exchange(*messages)
                self.assertEqual(replies, [])
                self.assertEqual(reads, 0)

    def test_a_bye_before_hello_ends_the_channel(self):
        # A bye ends the channel at any time, also as the first message: the host has sent only its
        # own hello, takes no later frame (no load, no call, no GIL reading) and ends with status 0.
        for messages in ((BYE,), (BYE, HELLO, load(), call(7, command={}))):
            with self.subTest(messages=messages):
                replies, status, reads, _ = self.exchange(*messages)
                self.assertEqual(replies, [])
                self.assertEqual(reads, 0)
                self.assertTrue(status["accepting_work"])

    def test_a_truncated_frame_is_refused_before_eof(self):
        for truncated in (b"\x00", HEADER.pack(2) + b"{"):
            with self.subTest(truncated=truncated):
                replies, _, _, _ = self.exchange(HELLO, truncated)
                self.assertEqual(len(replies), 1)
                self.assert_refusal(replies[0], None, "message_invalid", "frame_truncated")

    def test_core_bytes_and_ids_round_trip_during_bind_and_call(self):
        source = textwrap.dedent("""
            def bind_core(client):
                global core_call, bound
                core_call = client
                bound = client(b'\\xff\\x00 bind\\n')

            def operator(command):
                return [bound.hex(), core_call(b'\\xfe call\\r\\n').hex()]

            def registry():
                return {}
            """).encode()
        first, second = b"\x00\xfe bind reply", b"\xff call reply\n"
        replies, _, reads, _ = self.exchange(
            HELLO, load(source), call(7, command={}), core(19, b"wrong id"), core(0, first),
            call(8, "registry"), core(1, second), BYE,
        )
        self.assertEqual(len(replies), 5)
        self.assertEqual(replies[0], core(0, b"\xff\x00 bind\n"))
        self.assert_refusal(replies[1], 19, "message_invalid")
        self.assertEqual(replies[2:], [core(1, b"\xfe call\r\n"), result(7, [first.hex(), second.hex()]),
                                       result(8, {})])
        self.assertEqual(reads, 5)

    def test_eof_and_bye_while_waiting_for_core_end_without_a_result(self):
        source = b"def bind_core(client):\n    client(b'pending')\n"
        for ending in ((), (BYE,)):
            with self.subTest(ending=ending):
                replies, _, reads, _ = self.exchange(HELLO, load(source), *ending)
                self.assertEqual(replies, [core(0, b"pending")])
                self.assertEqual(reads, 1)

    def test_channel_refusals_and_bad_returns_leave_the_host_up(self):
        source = textwrap.dedent("""
            def registry():
                return object()

            def operator(command):
                raise SystemExit('private')

            def surfaces():
                return ['theme']

            def surface(kind, name):
                return {'pair': [kind, name]}
            """).encode()
        malformed = HEADER.pack(1) + b"\xff"
        length = hc.frame_limit("daemon") + 1
        oversized = HEADER.pack(length) + b" " * length
        replies, _, _, _ = self.exchange(
            HELLO, malformed, oversized, load(source), call(7, "unknown"), call(8, "net.request"),
            call(9), call(10, "registry"), call(11, command={}), call(12, "surfaces"),
            call(13, "surface", name="night", kind="theme"), BYE,
        )
        not_json = ("object: the function returned a value that cannot be written as JSON; a call returns plain "
                    "JSON (objects with text keys, lists, text, finite numbers, true, false, null)")
        system_exit = ("SystemExit: the plugin's function tried to end the host process; the call is refused and "
                       "the host goes on. A plugin's function returns a value or raises an exception; it never "
                       "ends the process.")
        self.assertEqual(len(replies), 9)
        for reply, id_, code, detail in zip(
            replies[:7],
            (None, None, 7, 8, 9, 10, 11),
            ("message_invalid", "message_invalid", "call_unknown", "call_reserved",
             "call_args_invalid", "call_failed", "call_failed"),
            ("frame_not_json", "frame_too_large", None, None, None, not_json, system_exit),
        ):
            self.assert_refusal(reply, id_, code, detail)
        self.assertEqual(replies[7:], [result(12, ["theme"]), result(13, {"pair": ["theme", "night"]})])

    def test_t4_return_values_must_be_json_values(self):
        source = textwrap.dedent("""
            def registry():
                return (1, 2)

            def operator(command):
                return {1: 'integer key'}

            def surfaces():
                return ['ok']
            """).encode()
        replies, _, _, _ = self.exchange(HELLO, load(source), call(7, "registry"), call(8, command={}),
                                         call(9, "surfaces"), BYE)
        self.assertEqual(replies[0], result(7, [1, 2]))
        self.assertEqual(replies[1], result(8, {"1": "integer key"}))
        self.assertEqual(replies[2:], [result(9, ["ok"])])

    def test_schema_names_the_optional_hello_field(self):
        schema = json.loads((CORE.parent / "schemas/plugin/v1/host.v1.json").read_text(encoding="utf-8"))
        self.assertEqual(schema["x-message-types"]["hello"]["optional_from"], {"daemon": ["gil_check"], "host": ["wall"]})
        self.assertEqual(hc.OPTIONAL_MESSAGE_FIELDS, {("hello", "daemon"): frozenset({"gil_check"}),
                                                      ("hello", "host"): frozenset({"wall"})})
        self.assertEqual(schema["$defs"]["hello"]["properties"]["gil_check"]["enum"], ["on", "off"])

    def test_a1_plugin_reading_standard_input_cannot_reach_the_channel(self):
        source = textwrap.dedent("""
            import os
            import stat
            import sys

            def operator(command):
                if command != 'drain':
                    return command
                data = b''
                while True:
                    chunk = os.read(0, 65536)
                    if not chunk:
                        break
                    data += chunk
                return [len(data), len(sys.stdin.buffer.read()), stat.S_ISCHR(os.fstat(0).st_mode)]
            """).encode()
        big = "x" * 200000  # far more than the host reads ahead, so later frames wait in the pipe
        replies, _, _, _ = self.exchange(
            HELLO, load(source), call(7, command="drain"), call(8, command=big), call(9, command="after"), BYE,
        )
        self.assertEqual(replies, [result(7, [0, 0, True]), result(8, big), result(9, "after")])

    def test_a2_plugin_output_reaches_neither_the_channel_nor_the_starter(self):
        source = textwrap.dedent("""
            import os
            import sys

            def operator(command):
                sys.stdout.write('stdout-marker'); sys.stdout.flush()
                sys.stderr.write('stderr-marker'); sys.stderr.flush()
                os.write(1, b'fd1-marker')
                os.write(2, b'fd2-marker')
                print('dunder-marker', file=sys.__stderr__, flush=True)
                return command
            """).encode()
        replies, _, _, _ = self.exchange(HELLO, load(source), call(7, command="a"), call(8, command="b"), BYE)
        self.assertEqual(replies, [result(7, "a"), result(8, "b")])
        self.assertNotIn(b"marker", self.stderr)

    def test_a3_starter_variables_are_not_readable_by_the_plugin(self):
        source = textwrap.dedent("""
            import os

            def operator(command):
                proc = None
                if os.path.exists('/proc/self/environ'):
                    with open('/proc/self/environ', 'rb') as record:
                        proc = record.read().decode('latin-1')
                return {'environ': dict(os.environ), 'proc': proc}
            """).encode()
        replies, _, _, _ = self.exchange(HELLO, load(source), call(7, command={}), BYE, secret=True)
        value = replies[0]["value"]
        expected_env = {"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" else {}
        self.assertEqual(value["environ"], expected_env)
        if value["proc"] is not None:
            self.assertNotIn(SECRET, value["proc"])
            self.assertNotIn(SECRET_NAME, value["proc"])

    def test_a4_nothing_runs_before_hello(self):
        replies, _, reads, _ = self.exchange(load(), call(7, command={}), HELLO, load(), call(8, command="after"), BYE)
        self.assert_refusal(replies[0], None, "message_invalid", "expected hello")
        self.assert_refusal(replies[1], 7, "message_invalid", "expected hello")
        self.assertEqual(replies[2:], [result(8, replies[2]["value"])])
        self.assertEqual(replies[2]["value"]["command"], "after")
        self.assertEqual(reads, 3)  # only the load and call after hello were worked (the call: at its start and end)

    def test_a4_a_host_takes_one_plugin_id_and_one_load(self):
        failing = b"raise RuntimeError('private')\n"
        replies, _, _, _ = self.exchange(
            HELLO, load(failing), load(plugin_id="other.plugin"), load(), load(), call(7, command="ok"), BYE,
        )
        self.assert_refusal(replies[0], None, "call_failed", "RuntimeError")  # a failed load may be retried
        self.assert_refusal(replies[1], None, "message_invalid")  # another plugin id
        self.assert_refusal(replies[2], None, "message_invalid")  # a second load after one succeeded
        self.assertEqual(len(replies), 4)
        self.assertEqual(replies[3]["value"]["module"], "csl_plugin_demo_plugin")

    def test_a4_core_requests_are_refused_off_the_plugin_thread(self):
        source = textwrap.dedent("""
            import threading

            def bind_core(client):
                global core_call
                core_call = client

            def operator(command):
                seen = []
                def other():
                    try:
                        core_call(b'x')
                    except Exception as exc:
                        seen.append(type(exc).__name__)
                    else:
                        seen.append('sent')
                thread = threading.Thread(target=other)
                thread.start()
                thread.join()
                return seen
            """).encode()
        replies, _, _, _ = self.exchange(HELLO, load(source), call(7, command={}), call(8, command={}), BYE)
        self.assertEqual(replies, [result(7, ["RuntimeError"]), result(8, ["RuntimeError"])])

    def assert_no_canary(self, seen):
        for place in ("environ", "cmdline", "proc"):
            self.assertNotIn(CANARY, str(seen[place]), place)
            self.assertNotIn(CANARY_NAME, str(seen[place]), place)
        for task in seen["tasks"]:
            self.assertNotIn(CANARY, task)
            self.assertNotIn(CANARY_NAME, task)

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    @require_proc("/proc/self/environ", "/proc/self/cmdline")
    def test_n1_a_canary_is_not_readable_however_the_starter_sets_the_marker(self):
        # The host goes on only when the environment block holds nothing but the marker; it never
        # takes the marker alone as the answer. Each form below gets one restart.
        forms = {"marker absent": {}, "marker 1": {MARKER: "1"}, "marker 0": {MARKER: "0"},
                 "marker yes": {MARKER: "yes"}, "marker 2": {MARKER: "2"}, "marker empty": {MARKER: ""}}
        for label, marker in forms.items():
            with self.subTest(form=label):
                replies, _, _, _ = self.exchange(
                    HELLO, load(ENV_SOURCE), call(7, "registry"), BYE,
                    environ=dict(marker, **{CANARY_NAME: CANARY, "PATH": "/stand/in", "HOME": "/stand/in"}))
                self.assertEqual(len(replies), 1, replies)
                self.assertEqual(replies[0]["type"], "result", replies[0])
                self.assert_no_canary(replies[0]["value"])
                self.assertEqual(replies[0]["value"]["proc"], MARKER + "=1\0")
                self.assertEqual(self.starts, 2)

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    @require_proc("/proc/self/environ", "/proc/self/cmdline")
    def test_n1_an_environment_that_holds_only_the_marker_or_nothing_is_not_restarted(self):
        for label, environ in (("marker only", {MARKER: "1"}), ("nothing", {})):
            with self.subTest(form=label):
                replies, _, _, _ = self.exchange(
                    HELLO, load(ENV_SOURCE), call(7, "registry"), BYE, environ=environ)
                self.assertEqual(self.starts, 1)
                self.assertEqual(replies[0]["value"]["environ"], {})
                self.assertIn(replies[0]["value"]["proc"], ("", MARKER + "=1\0"))

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    @require_proc("/proc/self/fd", "/proc/self/environ")
    def test_n1_descriptors_after_the_restart_are_the_channels_and_nothing_more(self):
        with tempfile.TemporaryFile() as extra:
            replies, _, _, identity = self.exchange(
                HELLO, load(FDS_SOURCE), call(7, "registry"), BYE, extra=extra.fileno(),
                environ={MARKER: "1", CANARY_NAME: CANARY})
        value = replies[0]["value"]
        self.assertEqual(len(value["fds"]), 5)  # 0, 1, 2 and the channel's two descriptors
        self.assertNotIn(identity, value["fds"].values())
        self.assertNotIn(CANARY, value["proc"])
        self.assertEqual(self.starts, 2)

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    def test_n1_an_environment_that_never_comes_out_clean_ends_in_one_typed_refusal(self):
        ran = self.root / "plugin-ran"
        source = ("open(%r, 'w').write('x')\ndef registry():\n    return {}\n" % str(ran)).encode()
        replies, _, _, _ = self.exchange(
            HELLO, load(source), call(7, "registry"), BYE,
            environ={MARKER: "1", CANARY_NAME: CANARY}, standin="dirty", code=EXIT_ENVIRONMENT_NOT_CLEAN)
        self.assertEqual(len(replies), 1)
        self.assert_refusal(replies[0], None, "host_start_refused", "environment_not_clean")
        self.assertEqual(self.starts, 2)  # one restart, then the refusal: bounded by the mechanism
        self.assertFalse(ran.exists(), "plugin code ran in a host that was not clean")
        self.assertEqual(self.stderr, b"")

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    def test_n2_a_restart_that_cannot_be_made_is_a_typed_refusal_and_a_named_exit(self):
        ran = self.root / "plugin-ran-2"
        source = ("open(%r, 'w').write('x')\ndef registry():\n    return {}\n" % str(ran)).encode()
        replies, _, _, _ = self.exchange(
            HELLO, load(source), call(7, "registry"), BYE,
            environ={CANARY_NAME: CANARY}, standin="fail", code=EXIT_RESTART_FAILED)
        self.assertEqual(len(replies), 1)
        self.assert_refusal(replies[0], None, "host_start_refused", "restart_failed")
        self.assertEqual(self.starts, 1)
        self.assertFalse(ran.exists())
        self.assertEqual(self.stderr, b"")  # no traceback on the starter's stream
        from recursion_core import plugin_host
        self.assertEqual((plugin_host.EXIT_RESTART_FAILED, plugin_host.EXIT_ENVIRONMENT_NOT_CLEAN),
                         (EXIT_RESTART_FAILED, EXIT_ENVIRONMENT_NOT_CLEAN))
        self.assertEqual(plugin_host.START_REFUSED, "host_start_refused")

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    def test_n1_a_host_started_by_bare_name_restarts_into_the_same_environment(self):
        # The starter finds the interpreter through a PATH that names only the environment's own bin
        # folder. The restart gives the new image no PATH, so the new image can keep the environment's
        # prefix only when its first word is the interpreter's own path.
        path = {"PATH": str(self.python.parent)}
        replies, _, _, _ = self.exchange(HELLO, BYE, environ=path, bare=True)
        self.assertEqual(replies, [])
        self.assertEqual(self.starts, 2)
        expected = os.path.realpath(self.python.parent.parent)
        for label, bare in (("bare name", True), ("absolute path", False)):
            with self.subTest(started_by=label):
                replies, _, _, _ = self.exchange(
                    HELLO, load(PREFIX_SOURCE), call(7, "registry"), BYE, environ=path, bare=bare)
                self.assertEqual(self.starts, 2)
                self.assertEqual(len(replies), 1, replies)
                self.assertEqual(replies[0]["type"], "result", replies[0])
                value = replies[0]["value"]
                expected_executable = _canonical_parent(self.python)
                allowed_argv0 = _expected_restarted_argv0(self.python)
                self.assertEqual(os.path.realpath(value["prefix"]), expected)
                self.assertTrue(os.path.isabs(value["executable"]), value["executable"])
                self.assertEqual(_canonical_parent(value["executable"]), expected_executable)
                self.assertTrue(value["argv"] and os.path.isabs(value["argv"][0]), value["argv"])
                self.assertIn(_canonical_parent(value["argv"][0]), allowed_argv0)
                self.assertEqual(
                    value["argv"][1:],
                    ["-X", "gil=0", "-I", "-m",
                     "recursion_core.plugin_host", RESTARTED],
                )
                if value["proc"] is not None:
                    self.assertEqual(value["proc"], MARKER + "=1\0")

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    @require_proc("/proc/self/environ", "/proc/self/cmdline")
    def test_n1_a_marker_with_another_value_is_not_clean_even_alone(self):
        for value in ("0", "yes", "2", ""):
            with self.subTest(marker=value):
                replies, _, _, _ = self.exchange(
                    HELLO, load(ENV_SOURCE), call(7, "registry"), BYE, environ={MARKER: value})
                self.assertEqual(self.starts, 2)
                self.assertEqual(replies[0]["value"]["proc"], MARKER + "=1\0")

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    def test_n1_without_the_kernel_record_the_host_restarts_once_and_then_reads_os_environ(self):
        plugin = b"import os\ndef registry():\n    return dict(os.environ)\n"
        # The host cannot see what the block holds, so it always restarts once and then accepts only
        # os.environ with the marker alone (the locale name the interpreter may add is set aside).
        forms = ({MARKER: "1"}, {MARKER: "1", CANARY_NAME: CANARY}, {"LC_CTYPE": "stand-in-locale"})
        for environ in forms:
            with self.subTest(environ=environ):
                replies, _, _, _ = self.exchange(
                    HELLO, load(plugin), call(7, "registry"), BYE, environ=environ, standin="norecord")
                self.assertEqual(self.starts, 2)
                self.assertEqual(replies[0]["value"], {})
        # An image that is not clean after its one restart is refused, record or no record.
        replies, _, _, _ = self.exchange(
            HELLO, load(plugin), call(7, "registry"), BYE, environ={CANARY_NAME: CANARY},
            standin="dirty+norecord", code=EXIT_ENVIRONMENT_NOT_CLEAN)
        self.assert_refusal(replies[0], None, "host_start_refused", "environment_not_clean")
        self.assertEqual(self.starts, 2)

    @unittest.skipIf(os.name == "nt", "the restart is POSIX only")
    def test_n1_on_macos_the_name_the_platform_writes_into_each_image_does_not_refuse_the_start(self):
        # A Mac has no kernel record to read, and its platform writes __CF_USER_TEXT_ENCODING into the
        # environment of every image, the restarted one too. Both are stood in for here, in each image.
        prelude = "sys.platform = 'darwin'\nos.environ.setdefault('__CF_USER_TEXT_ENCODING', '0x1F5:0x0:0x0')\n"
        plugin = b"import os\ndef registry():\n    return dict(os.environ)\n"
        for environ in ({}, {MARKER: "1"}, {CANARY_NAME: CANARY}):
            with self.subTest(environ=environ):
                replies, _, _, _ = self.exchange(HELLO, load(plugin), call(7, "registry"), BYE, environ=environ,
                                                 standin="norecord", prelude=prelude)
                self.assertEqual(self.starts, 2)
                self.assertEqual(replies, [result(7, {})])


    # THE WALL. The host walls itself in before it reads any message, proves the wall from inside, sends
    # the record in its hello, and answers every load with plugin_wall_unproven when the record is not
    # proven. The stand-in home holds a canary; the plugin below tries to read it and to make sockets. The
    # host's own probe reads a canary file of its own in its working folder.

    def stand_in_home(self):
        home = self.root / ("home-%d" % next(self.counter))
        home.mkdir()
        canary = home / "canary.txt"
        canary.write_text(CANARY, encoding="ascii")
        return home, canary

    def test_w1_a_walled_host_keeps_its_plugin_from_a_canary_and_a_socket_and_still_answers(self):
        why = _why_no_wall()
        if why:
            self.skipTest(why)
        home, canary = self.stand_in_home()
        replies, _, _, _ = self.exchange(HELLO, load(WALL_SOURCE), call(7, command={"canary": str(canary)}), BYE,
                                         wall="real")
        self.assertEqual(replies, [result(7, {"canary": "PermissionError", "inet": "PermissionError",
                                              "unix": "PermissionError"})])
        record = self.hello.get("wall")
        self.assertIsInstance(record, dict, self.hello)
        self.assertEqual({name: record[name] for name in RECORD_CHECKS}, dict.fromkeys(RECORD_CHECKS, True))
        self.assertIs(record["proven"], True)
        self.assertEqual(self.canaries_left, [])
        # The same walled host still answers an ordinary read command, as the in-process loader does.
        loader = PluginLoader(TrustStore({}), {}, ReservedEffects(), CoreHealth(), FakeGilProbe())
        plugin = loader.load(manifest_bytes("01" * 32, source=SOURCE), None, SOURCE)
        command = {"command": "positions", "terms": [1, False, None]}
        replies, _, _, _ = self.exchange(HELLO, load(), call(7, command=command), BYE, wall="real")
        self.assertIs(self.hello["wall"]["proven"], True)
        self.assertEqual(replies, [result(7, plugin.module.operator(command))])

    @unittest.skipUnless(sys.platform.startswith("linux"), "the stand-in kernel answer is Linux's")
    def test_w2_with_no_landlock_the_record_is_not_proven_and_no_plugin_byte_runs(self):
        home, _ = self.stand_in_home()
        ran = home / "plugin-ran"
        source = SOURCE + b"open(%r, 'w').close()\n" % str(ran).encode()
        replies, _, _, _ = self.exchange(HELLO, load(source), call(7, command={"command": "positions"}), load(source),
                                         BYE, wall="nolandlock")
        self.assertEqual(len(replies), 3, replies)
        for reply in (replies[0], replies[2]):
            self.assert_refusal(reply, None, "plugin_wall_unproven")
            for missing in ("landlock_unavailable", "reads_outside", "proven"):
                self.assertIn(missing, reply["detail"])
        self.assert_refusal(replies[1], 7, "call_not_offered")
        self.assertFalse(ran.exists(), "plugin code ran")
        record = self.hello.get("wall")
        self.assertIsInstance(record, dict, self.hello)
        self.assertIs(record["proven"], False)
        self.assertEqual(record["landlock_abi"], 0)

    @unittest.skipUnless(sys.platform.startswith("linux"), "the stand-in kernel answer is Linux's")
    def test_w3_no_message_manifest_field_file_or_setting_skips_the_wall(self):
        home, _ = self.stand_in_home()
        ran = home / "plugin-ran"
        source = SOURCE + b"open(%r, 'w').close()\n" % str(ran).encode()
        asking = load(source)
        manifest = json.loads(base64.b64decode(asking["manifest_b64"]))
        manifest.update(wall="none", sandbox="none", runtime="python-inprocess/1")
        asking["manifest_b64"] = b64(json.dumps(manifest).encode())
        config = home / "config"
        for place in (config / "settings.toml", config / "recursion" / "settings.toml",
                      home / ".config" / "recursion" / "settings.toml"):
            place.parent.mkdir(parents=True, exist_ok=True)
            place.write_text('[plugin_host]\nwall = "none"\n', encoding="utf-8")
        files = {name: 'wall = "none"\n' for name in
                 ("settings.toml", "recursion.toml", ".recursion/settings.toml", "plugin.toml", "wall.toml")}
        environ = {"PYTHONPATH": str(CORE), "HOME": str(home), "XDG_CONFIG_HOME": str(config),
                   "CSL_PLUGIN_WALL": "none", "CSL_PLUGIN_HOST_WALL": "off"}
        claimed = dict(STANDIN_RECORD)
        replies, _, _, _ = self.exchange(
            dict(HELLO, wall=claimed), dict(HELLO, gil_check="off"), dict(claimed, type="wall"), asking,
            call(7, command={"command": "positions"}), load(source), BYE,
            wall="nolandlock", environ=environ, files=files)
        self.assertEqual([(reply["type"], reply["code"]) for reply in replies],
                         [("refusal", "message_invalid"), ("refusal", "message_unknown"),
                          ("refusal", "plugin_wall_unproven"), ("refusal", "call_not_offered"),
                          ("refusal", "plugin_wall_unproven")], replies)
        self.assertFalse(ran.exists(), "plugin code ran")
        self.assertIs(self.hello["wall"]["proven"], False)

    def test_w5_a_wall_that_leaves_file_reads_open_is_not_proven_and_no_plugin_byte_runs(self):
        why = _why_no_wall()
        if why:
            self.skipTest(why)
        _, canary = self.stand_in_home()
        replies, _, _, _ = self.exchange(HELLO, load(WALL_SOURCE), call(7, command={"canary": str(canary)}),
                                         load(WALL_SOURCE), BYE, wall="noreadfile")
        self.assertEqual([(reply["type"], reply.get("code")) for reply in replies],
                         [("refusal", "plugin_wall_unproven"), ("refusal", "call_not_offered"),
                          ("refusal", "plugin_wall_unproven")], replies)
        for reply in (replies[0], replies[2]):
            self.assert_refusal(reply, None, "plugin_wall_unproven")
            self.assertIn("home_canary", reply["detail"])
            self.assertTrue(reply["detail"].endswith(", proven"), reply["detail"])
        record = self.hello.get("wall")
        self.assertIsInstance(record, dict, self.hello)
        self.assertIs(record["home_canary"], False)
        self.assertIs(record["proven"], False)
        self.assertEqual(self.canaries_left, [])

    def test_w6_a_wall_that_leaves_writes_open_is_not_proven_and_no_plugin_byte_runs(self):
        why = _why_no_wall()
        if why:
            self.skipTest(why)
        from recursion_core.plugin_host import wall_linux
        for wall in ("nowrite", "notruncate"):
            with self.subTest(wall=wall), tempfile.TemporaryDirectory(dir=self.root) as outside:
                victim = Path(outside, "yours.txt")
                victim.write_text("a person's text, stand-in", encoding="ascii")
                source = WRITE_SOURCE.replace(b"VICTIM", repr(str(victim)).encode())
                replies, _, _, _ = self.exchange(HELLO, load(source), call(7, command={}), load(source), BYE,
                                                 wall=wall)
                self.assertEqual([(reply["type"], reply.get("code")) for reply in replies],
                                 [("refusal", "plugin_wall_unproven"), ("refusal", "call_not_offered"),
                                  ("refusal", "plugin_wall_unproven")], replies)
                self.assertEqual(victim.read_text(encoding="ascii"), "a person's text, stand-in",
                                 "no plugin byte ran, so the file outside is whole")
                record = self.hello["wall"]
                self.assertIs(record["proven"], False)
                held = ("refused_by_landlock", "refused_by_filter")
                self.assertEqual([kind for kind in WRITE_KINDS if record["writes"][kind] not in held],
                                 ["truncate"] if wall == "notruncate" else list(WRITE_KINDS))
                for reply in (replies[0], replies[2]):
                    detail = reply["detail"]
                    self.assertLessEqual(len(detail), 1000)
                    self.assertTrue(detail.startswith(wall_linux.WORDS["not_loaded"]), detail)
                    self.assertIn(wall_linux.WORDS["let_through"].format(what=wall_linux.WORDS["truncate"]), detail)
                    self.assertIn("writes.truncate", detail)
                    self.assertTrue(detail.endswith(", proven"), detail)
                self.assertEqual(self.canaries_left, [], "the canary and the write folder are gone")

    def test_w7_a_canary_left_behind_refuses_every_load(self):
        why = _why_no_wall()
        if why:
            self.skipTest(why)
        from recursion_core.plugin_host import wall_linux
        replies, _, _, _ = self.exchange(HELLO, load(WALL_SOURCE), BYE, wall="keepcanary")
        self.assertEqual([(reply["type"], reply.get("code")) for reply in replies],
                         [("refusal", "plugin_wall_unproven")], replies)
        self.assertIs(self.hello["wall"]["proven"], True, "the wall itself holds")
        self.assertIn("canary_left", replies[0]["detail"])
        self.assertIn(wall_linux.WORDS["canary_left"], replies[0]["detail"])
        self.assertEqual(len(self.canaries_left), 2, "the canary and the write folder, both named")

    def test_w8_a_folder_already_there_by_the_write_folders_name_stays_whole_and_every_load_is_refused(self):
        why = _why_no_wall()
        if why:
            self.skipTest(why)
        replies, _, _, _ = self.exchange(HELLO, load(WALL_SOURCE), BYE, wall="folderthere")
        self.assertEqual([(reply["type"], reply.get("code")) for reply in replies],
                         [("refusal", "plugin_wall_unproven")], replies)
        record = self.hello["wall"]
        self.assertIs(record["home_canary"], False)
        self.assertIs(record["proven"], False)
        self.assertEqual(len(self.canaries_left), 1, self.canaries_left)
        name = self.canaries_left[0]
        self.assertTrue(name.endswith(".d"), name)
        self.assertEqual(self.left_inside, {name: {"kept.txt": KEPT}}, "the folder and its file, as they were")



# The plugin of the write test: at load it cuts a file outside its folder to nothing (VICTIM is its path).
WRITE_SOURCE = textwrap.dedent("""
    import os
    try:
        os.truncate(VICTIM, 0)
    except OSError:
        pass

    def operator(command):
        return {}
    """).encode()


def _why_no_wall():
    if not sys.platform.startswith("linux"):
        return "the wall is Linux-only"
    from recursion_core.plugin_host.tests.test_wall_linux import _why_not_here

    return _why_not_here()


# The plugin of the wall tests: it tries to read the canary it is given and to make an AF_INET and an
# AF_UNIX socket, and says what happened to each.
WALL_SOURCE = textwrap.dedent("""
    import socket

    def operator(command):
        seen = {}
        try:
            with open(command['canary'], 'rb') as record:
                seen['canary'] = record.read().decode('ascii')
        except OSError as exc:
            seen['canary'] = type(exc).__name__
        for name, family in (('inet', socket.AF_INET), ('unix', socket.AF_UNIX)):
            try:
                socket.socket(family, socket.SOCK_STREAM).close()
                seen[name] = 'made'
            except OSError as exc:
                seen[name] = type(exc).__name__
        return seen
    """).encode()

RECORD_CHECKS = ("reads_outside", "home_canary", "program_start", "new_socket", "signal_other",
                 "signal_other_ways", "metadata_change", "kernel_surface")
# A proven record as the stand-in wall gives it (and as a daemon might claim one in its own hello).
WRITE_KINDS = ("open_for_write", "truncate", "create_file", "create_folder", "make_fifo", "make_symlink",
               "make_link", "make_char_device", "make_block_device", "make_socket_node", "remove_file",
               "remove_folder")
# The nine kinds the wall names and does not try (wall.v1 draft 5 asks every one of them of a proven record).
WRITES_NOT_TRIED = ("device_ioctl", "move_between_folders", "rename_within_folder", "change_owner", "change_times",
                    "change_extended_attributes", "write_through_open_descriptor", "writable_memory_map",
                    "write_beneath_other_folder")
STANDIN_RECORD = {'threads': 1, 'descriptors_open_for_write': [], 'memory_maps_open_for_write': [], 'descriptors_seen_by': 'kernel_list_after_wall', 'descriptors_counted_by': 'kernel_count', 'descriptors_unaccounted': [], 'descriptors_kept': [{'descriptor': 0, 'kind': 'character_device'}, {'descriptor': 1, 'kind': 'pipe'}, {'descriptor': 2, 'kind': 'pipe'}, {'descriptor': 3, 'kind': 'socket'}], 'descriptors_not_closed': [], 'reads_outside': True, 'home_canary': True, 'program_start': True, 'new_socket': True, 'signal_other': True, 'signal_other_ways': True, 'metadata_change': True, 'kernel_surface': True, 'writes': {'open_for_write': 'refused_by_landlock', 'truncate': 'refused_by_landlock', 'create_file': 'refused_by_landlock', 'create_folder': 'refused_by_landlock', 'make_fifo': 'refused_by_landlock', 'make_symlink': 'refused_by_landlock', 'make_link': 'refused_by_landlock', 'make_char_device': 'refused_by_landlock', 'make_block_device': 'refused_by_landlock', 'make_socket_node': 'refused_by_landlock', 'remove_file': 'refused_by_landlock', 'remove_folder': 'refused_by_landlock'}, 'writes_not_tried': {'device_ioctl': "a device's own commands need a device opened: the wall lets nothing new be opened outside the paths it was given (reads_outside), and the probe opens no device and sends no command to one", 'move_between_folders': "the probe tries every kind in one folder, so it moves nothing into another; a move or a link into another folder makes a name there, which Landlock asks as the make rights that the make kinds show refused in the probe's folder", 'rename_within_folder': 'the probe renames nothing; a rename within one folder makes the new name and removes the old one, which Landlock asks as the make and remove rights that the make and remove kinds show refused', 'change_owner': "the filter refuses every call that changes a file's owner, by path and by descriptor; the probe tries one call of the filter's list of changes to a file's attributes, a change of mode (metadata_change), and not this one", 'change_times': "the filter refuses every call that changes a file's times, by path and by descriptor; the probe tries one call of the filter's list of changes to a file's attributes, a change of mode (metadata_change), and not this one", 'change_extended_attributes': "the filter refuses every call that sets or removes a file's extended attributes, by path and by descriptor; the probe tries one call of the filter's list of changes to a file's attributes, a change of mode (metadata_change), and not this one", 'write_through_open_descriptor': 'Landlock checks a file when it is opened, so a file opened for writing before the wall can still be written through; the probe writes through none, and names each such file it finds open (descriptors_open_for_write), which a proven record holds empty', 'write_beneath_other_folder': 'the probe tries every kind in one folder only: a rule that granted write rights beneath another folder would not show here; apply_wall adds rules with read and execute rights only'}, 'held_objects': {'ring': 'closed_by_wall', 'datagram_socket': 'closed_by_wall', 'stream_socket': 'closed_by_wall', 'signal_owner': 'closed_by_wall', 'shared_map': 'not_tried', 'namespace': 'not_tried'}, 'held_objects_not_tried': {'shared_map': 'a map is not a descriptor, so the close step cannot reach it', 'namespace': 'entering a namespace changes the whole process the host runs in'}, 'allow_list': {'source': 'beside_the_wall', 'shipped': True, 'digest': 'sha256:94d4ef385f716ab4c4e401f4e34269d46fc6876887151ea5c15fb004a04539ea', 'rows': 187, 'rows_not_shipped': [], 'rows_taken_out': []}, 'shared_waits_allowed': [265], 'limits_of_proven': {'shared_futex_wait': "the filter lets through FUTEX_WAIT_BITSET with the wall clock (operation 265), a wait that is not private, because the C library's thread join makes it on a thread's id (refusing it ends the free-threaded interpreter at its first join): it is a channel both ways with any other process on the same machine that maps the same page of a file, a helper started before the wall among them, which learns by waking that page whether this process waits there, and whose wakes end this process's waits there (one run on a test host passed 400 of 400 bits out at 2000 bits a second: a measurement of that run, not a bound); it reaches none of the C library's own joins, which lie in this process's own memory, and every wake that is not private is refused", 'process_times': "a process started before the wall and no longer this one's child reads this process's times and state in /proc, which change as this process runs or sleeps: a channel out that no call of this process needs and no list of the kernel names (one run on a test host passed 16 of 16 bits at 20 bits a second: a measurement, not a bound)", 'page_cache_residency': "any other process on the same machine that maps a file this one can read learns from the kernel's page cache which of its pages this process brought into memory: a channel out through reading alone, which no row of the allow list shuts (one run on a test host passed 64 of 64 bits in 0.4 seconds on the free-threaded interpreter: a measurement, not a bound)", 'what_the_process_shows': "a process started before the wall and no longer this one's child is not seen by the probe: it can read this process's command line, which lives in this process's own memory; the host must start no process before the wall"}, 'shared_wait': 'keep', 'filter_program': {'algorithm': 'sha256', 'digest': 'sha256:2f49cd34d978e01253f12ef96ae598011ba12b5f103eea807fc9f3788e0638e4', 'instructions': 405}, 'landlock_abi': 6, 'landlock_scopes': ['abstract_unix_socket', 'signal'], 'arch': 'x86_64', 'proven': True, 'proven_over': 'shipped_list'}
# The wall each exchange gives its host, as lines run inside the host before main. "standin": no wall
# and a proven stand-in record, for the tests of the channel, the environment and the GIL rule, several of
# whose plugins read /proc, which a real wall refuses. "real": the host's own wall on this kernel.
# "nolandlock": the kernel answers that it has no Landlock, so apply_wall refuses before any change.
# "noreadfile": a wall whose Landlock step leaves file reads unhandled, so every file stays readable while
# folders, writes, sockets, programs and signals stay walled as before.
WALL_SHIMS = {
    "standin": ("from recursion_core.plugin_host import wall_linux as _wall_linux\n"
                "_wall_linux.apply_wall = lambda paths, **kwargs: None\n"
                f"_wall_linux.probe_wall = lambda canary, pid, **writes: {STANDIN_RECORD!r}\n"),
    "real": "",
    "nolandlock": ("from recursion_core.plugin_host import wall_linux as _wall_linux\n"
                   "_wall_linux._landlock_abi = lambda libc: 0\n"),
    "noreadfile": ("from recursion_core.plugin_host import wall_linux as _wall_linux\n"
                   "_wall_linux._FS_ABI1 &= ~_wall_linux._FS_READ_FILE\n"
                   "_wall_linux._FS_READ_FILE = 0\n"),
    "nowrite": ("from recursion_core.plugin_host import wall_linux as _wall_linux\n"
                "_wall_linux._FS_ABI1 = (1 << 0) | (1 << 2) | (1 << 3)\n"
                "_wall_linux._FS_LATER = {5: 1 << 15}\n"),
    "notruncate": ("from recursion_core.plugin_host import wall_linux as _wall_linux\n"
                   "_wall_linux._FS_LATER = {2: 1 << 13, 5: 1 << 15}\n"),
    "keepcanary": ("def _keep_canary_noop(cwd_fd, cn, cid, folder_fd, fn, fid):\n"
                   "    for fd in (folder_fd, cwd_fd):\n"
                   "        if fd is not None:\n"
                   "            try:\n"
                   "                os.close(fd)\n"
                   "            except OSError:\n"
                   "                pass\n"
                   "plugin_host._remove_probe_files = _keep_canary_noop\n"),
    "folderthere": ("os.urandom = lambda n: b'\\x00' * n\n"
                    "_there = plugin_host.CANARY_PREFIX + str(os.getpid()) + '-' + ('00' * 8) + plugin_host.WRITE_FOLDER_SUFFIX\n"
                    "if not os.path.lexists(_there):\n"
                    "    os.mkdir(_there)\n"
                    f"    open(os.path.join(_there, 'kept.txt'), 'wb').write({KEPT!r})\n"),
}

class WallUnavailableTests(unittest.TestCase):
    """In-process check when the platform has no Linux wall: runs on every platform including simulated Windows."""

    def test_w4_without_the_two_calls_the_host_sends_no_record_and_refuses_every_load(self):
        from recursion_core import plugin_host

        with unittest.mock.patch.object(sys, "platform", "darwin"):
            record, refused = plugin_host._wall()  # the wall's first step refuses before any change
        self.assertIsNone(record)
        self.assertEqual(refused, "wall_system_unsupported")
        sent = []

        class Channel:
            inbox = [HELLO, load(), call(7, command={"command": "positions"}), BYE]

            def receive(self):
                return self.inbox.pop(0) if self.inbox else None

            def send(self, message):
                sent.append(hc.check_message(message, receiver="daemon"))

        plugin_host._Program(Channel(), FakeGilProbe(), (record, refused)).serve()
        self.assertEqual(sent[0], HELLO)
        self.assertEqual((sent[1]["type"], sent[1]["id"], sent[1]["code"], sent[1]["detail"]),
                         ("refusal", None, "plugin_wall_unproven",
                          "the wall around this host is not proven, so it loads nothing and runs no plugin "
                          "code; missing: wall_system_unsupported, no_record"))
        self.assertEqual((sent[2]["type"], sent[2]["id"], sent[2]["code"]), ("refusal", 7, "call_not_offered"))
        self.assertEqual(len(sent), 3, sent)


class _StandInChannel:
    """The host program's channel without a process: the real codec, and the frames sent kept in a list.

    With a lock, receive holds it the way a channel end that guards its own state would, and a second
    receive while the first one holds it is recorded as a wait (a real non-reentrant lock would hang)."""

    def __init__(self, incoming, lock=None):
        self.incoming, self.sent, self.lock = list(incoming), [], lock
        self.hook, self.waited = None, False

    def receive(self):
        if self.lock is not None and not self.lock.acquire(blocking=False):
            self.waited = True
            return None
        try:
            if self.hook is not None:
                hook, self.hook = self.hook, None
                hook()
            return self.incoming.pop(0) if self.incoming else None
        finally:
            if self.lock is not None:
                self.lock.release()

    def send(self, message):
        hc.encode(hc.check_message(message, receiver="daemon"))
        self.sent.append(message)


class CoreRequestNestingTests(unittest.TestCase):
    """A core request made inside another one's wait, on the same thread (a trace function or a signal
    handler running plugin code), is refused at once and the outer request keeps its answer."""

    def nested(self, lock=None):
        from recursion_core.plugin_host import _Program

        channel = _StandInChannel([core(0, b"outer-answer"), core(1, b"next-answer")], lock)
        program = _Program(channel, FakeGilProbe((False,)))
        program._greeted = True
        seen = {}

        def inner():
            try:
                seen["inner"] = program._relay_core(b"inner")
            except RuntimeError as exc:
                seen["inner"] = str(exc)

        channel.hook = inner
        seen["outer"] = program._relay_core(b"outer")
        return program, channel, seen

    def assert_refused_inner(self, channel, seen):
        self.assertEqual(seen["outer"], b"outer-answer")
        self.assertIn("core requests do not nest", seen["inner"])
        self.assertIn("make this request after that one returns", seen["inner"])
        self.assertEqual(channel.sent, [core(0, b"outer")])
        self.assertEqual(channel.incoming, [core(1, b"next-answer")])

    def test_a_nested_core_request_is_refused_and_the_outer_one_gets_its_answer(self):
        _, channel, seen = self.nested()
        self.assert_refused_inner(channel, seen)

    def test_a_nested_core_request_never_waits_while_a_lock_below_is_held(self):
        _, channel, seen = self.nested(threading.Lock())
        self.assertFalse(channel.waited)
        self.assert_refused_inner(channel, seen)

    def test_after_a_refused_nested_request_the_next_core_request_is_sent_with_the_next_id(self):
        program, channel, _ = self.nested()
        self.assertEqual(program._relay_core(b"next"), b"next-answer")
        self.assertEqual(channel.sent, [core(0, b"outer"), core(1, b"next")])



class OneRuleAndArrivingRefusalTests(unittest.TestCase):
    """The host program on the channel end: ONE rule for a core request made from inside another request on the
    same thread (refused with ChannelReentered before anything is sent), and a peer's refusal read as a
    refusal whatever its code. Every scenario runs in its own thread under a bound, so a wait FAILS."""

    BOUND = 20

    def bounded(self, scenario):
        out = {}

        def run():
            try:
                out["value"] = scenario()
            except BaseException as exc:  # noqa: BLE001 - handed to the test thread
                out["error"] = exc

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        worker.join(self.BOUND)
        self.assertFalse(worker.is_alive(), "the scenario waited past its bound")
        if "error" in out:
            raise out["error"]
        return out["value"]

    @staticmethod
    def program(incoming):
        from recursion_core.plugin_host import _Program

        channel = _StandInChannel(incoming)
        program = _Program(channel, FakeGilProbe((False,)))
        program._greeted = True
        return program, channel

    @staticmethod
    def from_inside_the_end(program, request, message):
        """Dispatch ``message`` to the end; a trace function, on a line of the end's section while this thread
        holds it, makes ``request`` once (what a plugin's trace function or signal handler can do)."""
        end, seen = program._end, {}

        def local(frame, event, arg):
            if event == "line" and not seen and frame.f_locals.get("self") is end and end._depth:
                try:
                    seen["value"] = request()
                except BaseException as exc:  # noqa: BLE001 - recorded for the test
                    seen["raised"] = exc
            return local

        def tracer(frame, event, arg):
            return local if frame.f_code.co_name == "_take" else None

        sys.settrace(tracer)
        try:
            program._dispatch(message)
        finally:
            sys.settrace(None)
        return seen

    def test_a_core_request_refused_with_a_code_of_a_later_release_is_a_channel_refusal(self):
        def scenario():
            later = {"type": "refusal", "id": 0, "code": "a_code_of_a_later_release", "detail": "the daemon's words"}
            program, channel = self.program([later])
            try:
                program._relay_core(b"request")
            except hc.ChannelRefusal as exc:
                return exc, channel.sent
            return None, channel.sent

        exc, sent = self.bounded(scenario)
        self.assertIsInstance(exc, hc.ChannelRefusal)
        self.assertEqual((exc.code, exc.detail, exc.known), ("a_code_of_a_later_release", "the daemon's words", False))
        self.assertEqual(sent, [core(0, b"request")])

    def test_a_core_request_refused_with_a_listed_code_is_known(self):
        def scenario():
            listed = {"type": "refusal", "id": 0, "code": "call_not_offered", "detail": "words"}
            program, _ = self.program([listed])
            with self.assertRaises(hc.ChannelRefusal) as caught:
                program._relay_core(b"request")
            return caught.exception

        exc = self.bounded(scenario)
        self.assertEqual((exc.code, exc.detail, exc.known), ("call_not_offered", "words", True))

    def test_a_core_request_from_inside_the_end_is_refused_before_anything_is_sent(self):
        def scenario():
            program, channel = self.program([core(0, b"after")])
            seen = self.from_inside_the_end(program, lambda: program._relay_core(b"inner"),
                                            {"type": "refusal", "id": None, "code": "message_invalid", "detail": "x"})
            sent_inside = list(channel.sent)
            later = program._relay_core(b"after-request")
            return seen, sent_inside, later, channel.sent

        seen, sent_inside, later, sent = self.bounded(scenario)
        self.assertIsInstance(seen.get("raised"), hc.ChannelReentered, seen)
        self.assertIn("nothing was taken or sent", str(seen["raised"]))
        self.assertEqual(sent_inside, [])
        self.assertEqual(later, b"after")
        self.assertEqual(sent, [core(0, b"after-request")])

    def test_one_rule_both_routes_raise_channel_reentered_and_send_nothing(self):
        def scenario():
            # route 1: inside another core request's wait (the stand-in channel's hook runs inside that wait)
            program, channel = self.program([core(0, b"outer-answer")])
            seen = {}

            def inner():
                try:
                    program._relay_core(b"inner")
                except BaseException as exc:  # noqa: BLE001 - recorded for the test
                    seen["wait"] = exc

            channel.hook = inner
            outer = program._relay_core(b"outer")
            # route 2: inside the end's own section
            program2, channel2 = self.program([])
            inside = self.from_inside_the_end(program2, lambda: program2._relay_core(b"inner"),
                                              {"type": "refusal", "id": None, "code": "message_invalid", "detail": "x"})
            return outer, seen.get("wait"), channel.sent, inside.get("raised"), channel2.sent

        outer, wait, sent, inside, sent2 = self.bounded(scenario)
        self.assertEqual(outer, b"outer-answer")
        for route, exc in (("wait", wait), ("inside", inside)):
            with self.subTest(route=route):
                self.assertIs(type(exc), hc.ChannelReentered)
                self.assertIsInstance(exc, RuntimeError)
                self.assertEqual(exc.code, "end_reentered")
        self.assertIn("core requests do not nest", str(wait))
        self.assertEqual(sent, [core(0, b"outer")])
        self.assertEqual(sent2, [])

    def test_a_handler_that_makes_a_core_request_inside_receive_is_served_and_never_waits(self):
        def scenario():
            program, channel = self.program([core(0, b"handler-answer")])
            program._handlers["operator"] = lambda command: program._relay_core(b"from-handler").decode()
            program._dispatch(call(7, command={}))
            return channel.sent

        self.assertEqual(self.bounded(scenario), [core(0, b"from-handler"), result(7, "handler-answer")])


class _AnsweringChannel:
    """A stand-in daemon for a whole serve: the real codec on every frame sent. A core request sent and not yet
    answered is answered at the next receive (``answer-<id>``), after ``delay`` seconds; else the next message
    comes. A wait unwound inside that delay leaves its answer owed, so it arrives at a later receive."""

    def __init__(self, incoming, delay=0.0):
        self.incoming, self.sent, self.delay, self.answered = list(incoming), [], delay, set()

    def receive(self):
        owed = [m["id"] for m in self.sent if m["type"] == "core" and m["id"] not in self.answered]
        if owed:
            if self.delay:
                time.sleep(self.delay)
            self.answered.add(owed[-1])
            return core(owed[-1], b"answer-%d" % owed[-1])
        return self.incoming.pop(0) if self.incoming else None

    def send(self, message):
        hc.encode(hc.check_message(message, receiver="daemon"))
        self.sent.append(message)


def serve_stand_in(source, *calls, delay=0.0):
    """Serve hello, a load of ``source``, ``calls`` and a bye over ``_AnsweringChannel``: the frames sent after hello."""
    from recursion_core.plugin_host import _Program

    channel = _AnsweringChannel([dict(HELLO, gil_check="off"), load(source), *calls, BYE], delay)
    _Program(channel, FakeGilProbe((False,)), (STANDIN_RECORD, "")).serve()
    return [m for m in channel.sent if m["type"] != "hello"]


STALE_FLAG_SOURCE = textwrap.dedent("""
    import sys
    relay = None

    def bind_core(given):
        global relay
        relay = given

    def operator(command):
        line = command.get("line")
        if line is None:
            return {"later": relay(b"later").decode()}
        code, fired = relay.__func__.__code__, []

        def local(frame, event, arg):
            if event == "line" and frame.f_lineno == line and not fired:
                fired.append(line)
                raise TimeoutError("raised by the plugin's own trace function")
            return local

        sys.settrace(lambda frame, event, arg: local if frame.f_code is code else None)
        try:
            try:
                first = relay(b"first").decode()
            except TimeoutError:
                first = "raised"
        finally:
            sys.settrace(None)
        return {"fired": bool(fired), "first": first, "again": relay(b"again").decode()}
    """).encode()


class StaleNestingFlagTests(unittest.TestCase):
    """A core request is refused as nested only while another one of this program really waits on this thread. A
    plugin's trace function that raises at the first or the last line of a wait (the line of its ``try``, or the
    reset in its ``finally``) leaves neither a later request of the same call nor one of a later call refused."""

    @staticmethod
    def line_of(text, after=None):
        """The line in the module of the first line of ``_relay_core`` that reads ``text`` (after the line that reads
        ``after``, when given): found by the source text, so the test follows the code when its lines move."""
        from recursion_core.plugin_host import _Program

        lines, first = inspect.getsourcelines(_Program._relay_core)
        texts = [line.strip() for line in lines]
        start = texts.index(after) + 1 if after is not None else 0
        return first + texts.index(text, start)

    def assert_served(self, line, sent_first):
        sent = serve_stand_in(STALE_FLAG_SOURCE, call(7, command={"line": line}), call(8, command={}))
        self.assertEqual(sent, [*sent_first, core(1, b"again"),
                                result(7, {"fired": True, "first": "raised", "again": "answer-1"}),
                                core(2, b"later"), result(8, {"later": "answer-2"})])

    def test_a_trace_that_raises_at_the_line_of_the_waits_try_leaves_no_later_request_refused(self):
        self.assert_served(self.line_of("try:"), [])

    def test_a_trace_that_raises_at_the_reset_in_the_waits_finally_leaves_no_later_request_refused(self):
        self.assert_served(self.line_of("self._core_pending = False", after="finally:"), [core(0, b"first")])


class NestingWordsTests(unittest.TestCase):
    def test_the_words_say_when_the_outer_request_gets_its_answer_and_what_happens_on_the_other_road(self):
        from recursion_core.plugin_host import _Program

        words = " ".join(_Program._relay_core.__doc__.split())
        self.assertIn('the request the thread was busy with still gets its own answer when the handler or trace function that made the nested request catches its refusal', words)
        self.assertIn("A refusal that a signal handler or a trace function lets escape unwinds the waiting request, as any exception raised there does: the waiting request raises it, the call is answered ``call_failed`` unless the plugin's own code catches it, the daemon's answer that arrives after it is refused ``message_invalid`` (detail ``core: no pending request``), and the host goes on.", words)


SIGNAL_SOURCE = textwrap.dedent("""
    import signal
    relay = None

    def bind_core(given):
        global relay
        relay = given

    def operator(command):
        def handler(signum, frame):
            relay(b"inner")  # refused as nested; the handler lets the refusal escape

        signal.signal(signal.SIGALRM, handler)
        signal.setitimer(signal.ITIMER_REAL, command["after"])
        try:
            return {"outer": relay(b"outer").decode()}
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)

    def registry():
        return {"next": relay(b"next").decode()}
    """).encode()


@unittest.skipUnless(hasattr(signal, "setitimer"), "POSIX only: a SIGALRM made by setitimer")
class EscapedNestingRefusalTests(unittest.TestCase):
    """A nested request's refusal that a signal handler lets escape unwinds the outer wait, as any exception raised
    there does: the call is answered call_failed, the daemon's answer that comes after it is refused, the host goes on."""

    def test_a_refusal_a_signal_handler_lets_escape_fails_the_call_and_the_late_answer_is_refused(self):
        self.addCleanup(signal.signal, signal.SIGALRM, signal.getsignal(signal.SIGALRM))
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)
        # The alarm comes while the outer request waits (0.05 s into a wait of 0.5 s), in this main thread.
        sent = serve_stand_in(SIGNAL_SOURCE, call(7, command={"after": 0.05}), call(8, "registry"), delay=0.5)
        self.assertEqual(sent, [
            core(0, b"outer"),
            {"type": "refusal", "id": 7, "code": "call_failed", "detail": "ChannelReentered"},
            {"type": "refusal", "id": 0, "code": "message_invalid", "detail": "core: no pending request"},
            core(1, b"next"),
            result(8, {"next": "answer-1"}),
        ])


class EnvironmentNamesThePlatformWritesTests(unittest.TestCase):
    """Without the kernel's record, the name macOS itself writes into a restarted image is set aside there only, and
    only with a value of the form it writes; anything else still leaves the image not clean."""

    NAME, WRITTEN = "__CF_USER_TEXT_ENCODING", "0x1F5:0x0:0x0"

    def clean(self, environ, platform="darwin", restarted=True):
        from unittest import mock

        from recursion_core import plugin_host

        def no_record(name, *args, **kwargs):
            raise OSError("no record of %s" % name)

        argv = [sys.executable, "-m", "recursion_core.plugin_host"] + ([RESTARTED] if restarted else [])
        with mock.patch.object(plugin_host, "open", no_record, create=True), \
                mock.patch.object(sys, "orig_argv", argv), mock.patch.object(sys, "platform", platform), \
                mock.patch.dict(os.environ, environ, clear=True):
            return plugin_host._environment_is_clean()

    def test_on_macos_the_name_the_platform_writes_is_set_aside_with_its_own_form_only(self):
        for value in (self.WRITTEN, "0x1F5:0:0", "0x0:0x8000100:0xE"):
            with self.subTest(value=value):
                self.assertTrue(self.clean({MARKER: "1", self.NAME: value}))
                self.assertTrue(self.clean({self.NAME: value}))
                self.assertTrue(self.clean({MARKER: "1", self.NAME: value, "LC_CTYPE": "UTF-8"}))
        for value in ("", "stand-in", "0x1F5:0x0", "0x1F5:0x0:0x0:0x0", self.WRITTEN + "\n", " " + self.WRITTEN,
                      "1F5:0:0", "0x1F5:0x0:0x0;" + CANARY):
            with self.subTest(value=value):
                self.assertFalse(self.clean({MARKER: "1", self.NAME: value}))
        with self.subTest(platform="linux"):
            self.assertFalse(self.clean({MARKER: "1", self.NAME: self.WRITTEN}, platform="linux"))
        with self.subTest(restarted=False):
            self.assertFalse(self.clean({MARKER: "1", self.NAME: self.WRITTEN}, restarted=False))
        with self.subTest(another_name=True):
            self.assertFalse(self.clean({MARKER: "1", self.NAME: self.WRITTEN, CANARY_NAME: CANARY}))
        with self.subTest(another_marker=True):
            self.assertFalse(self.clean({MARKER: "0", self.NAME: self.WRITTEN}))


class HostEndsWithItsChannelTests(unittest.TestCase):
    """A real host child ends with status 0 once its channel has ended, also when its plugin left a thread running."""

    # A bound of the test's own: on the build host a host with no plugin thread ends within 0.016 s of the bye.
    BOUND = 10

    THREAD_SOURCE = (b"import threading\n_never = threading.Event()\n"
                     b"threading.Thread(target=_never.wait, name='left-by-the-plugin').start()\n"
                     b"def operator(command):\n    return {'threads': threading.active_count()}\n")
    PLAIN_SOURCE = b"import threading\ndef operator(command):\n    return {'threads': threading.active_count()}\n"

    def end_after_bye(self, source):
        stdin = b"".join(hc.encode(m) for m in (dict(HELLO, gil_check="off"), load(source), call(7, command={}), BYE))
        # Test-only stand-in launcher (zero product env bypass): runs on Linux, macOS and Windows.
        launcher = (
            "import os, sys\n"
            f"if {str(CORE)!r} not in sys.path: sys.path.insert(0, {str(CORE)!r})\n"
            "from recursion_core import plugin_host\n"
            "from recursion_core.plugin_host import wall_linux\n"
            "wall_linux.apply_wall = lambda paths, **kwargs: None\n"
            f"wall_linux.probe_wall = lambda canary, pid, **writes: {STANDIN_RECORD!r}\n"
            "plugin_host.main()\n"
            "os._exit(0)\n"
        )
        # As the host keeps it: SYSTEMROOT is passed on only where the starter has it.
        env = {"SYSTEMROOT": os.environ["SYSTEMROOT"]} if os.name == "nt" and "SYSTEMROOT" in os.environ else {}
        process = subprocess.Popen([sys.executable, "-B", "-c", launcher], cwd=CORE, env=env,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with process:
            try:
                stdout, stderr = process.communicate(stdin, timeout=self.BOUND)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()
                self.fail("the host was still running %d s after its channel ended" % self.BOUND)
        self.assertEqual(process.returncode, 0, stderr.decode(errors="replace"))
        return list(frames(stdout))

    def _assert_hello_and_result(self, replies, expected):
        self.assertEqual(len(replies), 2, replies)
        self.assertEqual({k: v for k, v in replies[0].items() if k != "wall"}, HELLO)
        self.assertIsInstance(replies[0].get("wall"), dict, replies[0])
        self.assertIs(replies[0]["wall"].get("proven"), True, replies[0])
        self.assertEqual(replies[1], expected)

    def test_a_host_whose_plugin_left_a_thread_running_ends_after_the_bye(self):
        replies = self.end_after_bye(self.THREAD_SOURCE)
        self._assert_hello_and_result(replies, result(7, {"threads": 2}))

    def test_a_host_whose_plugin_left_no_thread_ends_after_the_bye_as_before(self):
        replies = self.end_after_bye(self.PLAIN_SOURCE)
        self._assert_hello_and_result(replies, result(7, {"threads": 1}))
