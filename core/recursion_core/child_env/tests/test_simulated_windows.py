"""Load core test files the way a Windows host does, on a POSIX host (CSL-785).

Hosted run 42923670078, job ``windows``, master a70e9e40: test_child_env.py ran 80 tests,
``FAILED (errors=18, skipped=58)``. Every error was ``AttributeError: module 'os' has no attribute
'geteuid'`` from ``policy._owned_chain`` through ``cells.owned_tmpdir`` through ``ProfileTests``.
The windows job runs on master pushes and ``ci:full`` PRs only, and the gate stops at the first
failing file, so this harness lets the Linux gate see the same thing first.

Each simulation is a child interpreter. Before any ``recursion_core`` import it applies:

* ``os.name = "nt"`` and ``sys.platform = "win32"``, which the skips and the platform guards read;
* the ``os`` and ``socket`` names Windows CPython lacks that core/ reads are deleted, and ``socket.socketpair``
  becomes Windows' loopback TCP pair (this host's needs the deleted ``AF_UNIX``);
* POSIX-only modules (``fcntl``, ``termios``, ``pwd``, ``grp``, ``resource``) are hidden through
  ``sys.modules``, so importing one raises ImportError as on Windows;
* ``Path(...)`` keeps making ``PosixPath``. With ``os.name`` set to ``"nt"`` it would make
  ``WindowsPath``, which this host cannot build or parses wrongly: a host artifact.

The stdlib modules that pick an implementation at import time are imported first, as this host has
them. Four things run that way: test_child_env.py, each package's test_windows_refusal.py (whose
``WindowsRefusalTests`` otherwise run only on a real Windows host), an import of every core test
module, and a run of every other core test file (the hosted windows job stops at the first failing
file, so it never reached them). ``HOST_LIMITED`` names the few cases this host cannot run as
Windows would.

The run of every other core test file is split over ``SHARES`` files beside this one,
``test_simulated_windows_share_<k>.py``, so that no one file nears the gate's limit per file. A
suite's share comes from its path alone (``share_of``); this file checks that the shares together
run every other core test file, each once.

Limits: path syntax, file modes, links, sockets, signals and process handling stay POSIX. This
checks what the code decides from ``os.name``, the ``os`` names present and the importable modules;
it is not a Windows run. Every value is fake; no engine, provider or network is used.
"""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import inspect
import json
import os
import re
import select
import selectors
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

_FLAG = "--simulate-windows"
_MARK = "SIMULATED_WINDOWS_RESULT "
_WANTED_ENV = "_SIMULATED_WINDOWS_WANTED"
# Names Windows CPython 3.12 has no ``os`` attribute for, among those core/ and its tests read.
POSIX_ONLY_OS_NAMES = (
    "geteuid", "getuid", "getegid", "getgid", "getgroups", "getresuid", "getresgid", "seteuid", "setuid",
    "setegid", "setgid", "setreuid", "setregid", "setresuid", "setresgid", "setgroups", "initgroups", "chown",
    "lchown", "fchown", "fork", "setsid", "getsid", "killpg", "getpgid", "setpgid", "getpgrp", "mkfifo",
    "statvfs", "sysconf", "uname", "pidfd_open", "pipe2", "O_NOFOLLOW", "O_DIRECTORY", "O_NOCTTY",
)  # O_NONBLOCK and O_CLOEXEC stay: this host's shutil and tempfile read them when called; Windows' never do
POSIX_ONLY_SOCKET_NAMES = ("AF_UNIX", "SO_PEERCRED", "SO_PASSCRED", "SCM_CREDENTIALS", "SCM_RIGHTS")
POSIX_ONLY_MODULES = ("fcntl", "grp", "posix", "pwd", "resource", "termios")
HERE = Path(__file__).resolve().parent
CORE = HERE.parents[2]
TARGET = HERE / "test_child_env.py"
REFUSAL_AREAS = ("cgroup_leaf", "child_env", "control", "control_transport", "daemon", "routes", "subscription_routes",
                 "tui")
# Cases where this host's standard library, not the code under test, decides the outcome under the simulation.
# Excused by exact test name; any other error or failure in those files still fails.
HOST_LIMITED = {
    "recursion_core/plugin_security/tests/test_authority.py": {
        "AuthorityTests.test_process_concurrency_never_overspends":
            "multiprocessing picks its Windows backend (_winapi) from sys.platform, which this host lacks",
    },
}
_FRAME = re.compile(r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+), in (?P<func>\S+)', re.MULTILINE)
# The other core suites run in SHARES files, test_simulated_windows_share_0.py and on, one share each. Not a setting:
# it must equal the share files on disk, which test_the_shares_run_every_other_core_suite_once checks. When one
# share file nears a third of the gate's 180 s, copy a share file to the next number and raise SHARES by one.
SHARES = 6
SHARE_FILE = re.compile(r"test_simulated_windows_share_(\d+)\.py")


_WANTED_LOCK = threading.Lock()
_WANTED_CACHE: tuple[tuple[str, ...], str] | None = None


def _file_imports(path: Path) -> set[str]:
    """Non-relative import targets in ``path``, walking statement blocks only (AST-exact)."""

    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    stack: list[ast.AST] = list(tree.body)
    while stack:
        stmt = stack.pop()
        if isinstance(stmt, ast.Import):
            found.update(alias.name for alias in stmt.names)
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.module and not stmt.level:
                found.add(stmt.module)
        else:
            for attr in ("body", "orelse", "finalbody"):
                sub = getattr(stmt, attr, None)
                if sub:
                    stack.extend(sub)
            handlers = getattr(stmt, "handlers", None)
            if handlers:
                for handler in handlers:
                    stack.extend(handler.body)
            cases = getattr(stmt, "cases", None)
            if cases:
                for case in cases:
                    stack.extend(case.body)
    return found


def _wanted_pair() -> tuple[tuple[str, ...], str]:
    """Compute ``(sorted_modules, json_text)`` once per process, published atomically."""

    global _WANTED_CACHE
    cached = _WANTED_CACHE
    if cached is not None:
        return cached
    with _WANTED_LOCK:
        cached = _WANTED_CACHE
        if cached is None:
            wanted: set[str] = set()
            for path in CORE.glob("recursion_core/**/*.py"):
                wanted.update(_file_imports(path))
            mods = tuple(sorted(name for name in wanted if name.split(".")[0] != "recursion_core"))
            cached = (mods, json.dumps(mods))
            _WANTED_CACHE = cached
        return cached


def _wanted_modules() -> tuple[str, ...]:
    """Every non-core module imported anywhere under ``core/recursion_core/``, computed once per process."""

    return _wanted_pair()[0]


def _wanted_modules_json() -> str:
    return _wanted_pair()[1]


def _loopback_socketpair(family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0):
    """``socket.socketpair`` as Windows CPython has it: a connected TCP pair over loopback, made with no thread.

    Windows' ``_socket`` has no ``socketpair``, so its ``Lib/socket.py`` binds ``socketpair`` to its
    ``_fallback_socketpair``; this does what that function does, step for step. This host's ``socketpair``
    needs ``AF_UNIX``: once the simulation deletes the name, it asks ``_socket`` for an ``AF_INET`` pair and gets
    ``OSError`` (errno 95 on Linux). The host's own copy is not called: some 3.12 releases do not have it.
    No socket outlives a call that raises: the listener is always released, the pair too on any error.
    """

    if family == socket.AF_INET:
        host = "127.0.0.1"
    elif family == socket.AF_INET6:
        host = "::1"
    else:
        raise ValueError("Only AF_INET and AF_INET6 socket address families are supported")
    if type != socket.SOCK_STREAM:
        raise ValueError("Only SOCK_STREAM socket type is supported")
    if proto != 0:
        raise ValueError("Only protocol zero is supported")
    with contextlib.ExitStack() as pair:
        with socket.socket(family, type, proto) as listener:
            listener.bind((host, 0))
            listener.listen()
            addr, port = listener.getsockname()[:2]  # on IPv6, flow info and scope id are left out
            csock = pair.enter_context(socket.socket(family, type, proto))
            csock.setblocking(False)  # connect without a thread: accept below completes it
            try:
                csock.connect((addr, port))
            except (BlockingIOError, InterruptedError):
                pass
            csock.setblocking(True)
            ssock = pair.enter_context(listener.accept()[0])
        # Only our own two ends may be paired: another process could have connected to the port first.
        if ssock.getsockname() != csock.getpeername() or csock.getsockname() != ssock.getpeername():
            raise ConnectionError("Unexpected peer connection")
        pair.pop_all()
    return ssock, csock


def _apply() -> None:
    import argparse, difflib, importlib, pathlib, pprint, shutil, socket, sysconfig, tempfile  # noqa: E401,F401
    import traceback  # noqa: F401

    # Every module core/ imports anywhere is imported now, as this host has it: one that chose its
    # implementation from os.name at import would otherwise look for nt-only modules. The parent
    # computes the module list once and passes it through _WANTED_ENV (popped here so child suites
    # never see it), avoiding re-parsing the full core AST tree in every child subprocess.
    raw_wanted = os.environ.pop(_WANTED_ENV, None)
    wanted = json.loads(raw_wanted) if raw_wanted is not None else _wanted_modules()
    for name in wanted:
        try:
            importlib.import_module(name)
        except Exception:  # noqa: BLE001  an optional or absent module stays absent
            pass
    tempfile.gettempdir()  # cache TMPDIR (the parent's scratch) before os.name changes the candidate list
    sysconfig.get_config_vars()  # likewise cached now: its first call picks the nt reader from os.name
    host_which = shutil.which

    def which(*args, **kwargs):  # this host's shutil.which takes its win32 branch once sys.platform says so
        saved = os.name, sys.platform
        os.name, sys.platform = "posix", "linux"
        try:
            return host_which(*args, **kwargs)
        finally:
            os.name, sys.platform = saved

    shutil.which = which
    posix_path = pathlib.PosixPath

    def _new(cls, *args, **kwargs):
        return object.__new__(posix_path if cls is pathlib.Path else cls)

    pathlib.Path.__new__ = staticmethod(_new)
    os.name = "nt"
    sys.platform = "win32"
    for module, names in ((os, POSIX_ONLY_OS_NAMES), (socket, POSIX_ONLY_SOCKET_NAMES)):
        for name in names:
            if hasattr(module, name):
                delattr(module, name)
    socket.socketpair = _loopback_socketpair  # the host's one would now ask _socket for an AF_INET pair and fail
    for name in POSIX_ONLY_MODULES:
        sys.modules[name] = None


def _probe() -> dict:
    out: dict = {"os.name": os.name, "sys.platform": sys.platform, "geteuid": hasattr(os, "geteuid"),
                 "getuid": hasattr(os, "getuid")}
    for name in ("fcntl", "pwd", "termios"):
        try:
            __import__(name)
            out[name] = "importable"
        except ImportError:
            out[name] = "ImportError"
    out["Path"] = type(Path("/x")).__name__
    left, right = socket.socketpair()
    with left, right, selectors.DefaultSelector() as ready:
        ready.register(right, selectors.EVENT_READ)
        left.sendall(b"ping")
        ready.select(5)
        out["socketpair"] = [left.family.name, right.recv(4).decode("ascii")]
    return out


def _describe(test: unittest.TestCase, text: str) -> dict:
    lines = [line for line in text.strip().splitlines() if line.strip()]
    frames = [f"{os.path.basename(m['file'])}:{m['line']}:{m['func']}" for m in _FRAME.finditer(text)]
    exc = next((line for line in reversed(lines) if not line.startswith(" ")), lines[-1] if lines else "")
    return {"test": ".".join(test.id().split(".")[-2:]), "exception": exc, "frames": frames}


def _load(path: str, name: str):
    import importlib.util

    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _run_file(path: str) -> dict:
    import importlib

    suite = unittest.defaultTestLoader.loadTestsFromModule(_load(path, "simulated_windows_target"))
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    skipped = [(".".join(test.id().split(".")[-2:]), reason) for test, reason in result.skipped]
    return {
        # os.path: Path may be WindowsPath here. import_module: a test may have dropped the package from sys.modules.
        "package": os.path.dirname(importlib.import_module("recursion_core").__file__),
        "run": result.testsRun,
        "errors": [_describe(test, text) for test, text in result.errors],
        "failures": [_describe(test, text) for test, text in result.failures],
        "skipped": len(skipped),
        "skipped_tests": sorted(name for name, _ in skipped),
        "skip_reasons": sorted({reason for _, reason in skipped}),
    }


def _core_test_files(root) -> list:
    """Every ``test_*.py`` directly inside a folder named ``tests`` at any depth under ``<root>/recursion_core/``."""

    return sorted(path for path in Path(root).glob("recursion_core/**/tests/test_*.py") if path.parent.name == "tests")


def share_of(suite: str) -> int:
    """The one share that runs a suite, from its path under core/ alone (CRC-32: the same on every host and run)."""

    return zlib.crc32(suite.encode("utf-8")) % SHARES


def share_suites(index: int) -> list:
    """The other core test files that share ``index`` runs: outside this folder, not a refusal file."""

    return [path for path in _core_test_files(CORE)
            if path.parent != HERE and path.name != "test_windows_refusal.py"
            and share_of(path.relative_to(CORE).as_posix()) == index]


def _windows_refusal_files(root) -> list:
    """Each gated area's ``test_windows_refusal.py`` and every other one the collector finds, at any depth.

    The other-suites run leaves these files out by name, so a refusal file missing here would be imported by the
    import-all run and its tests would never run.
    """

    base = Path(root) / "recursion_core"
    listed = {base / area / "tests" / "test_windows_refusal.py" for area in REFUSAL_AREAS}
    return sorted(listed | {path for path in _core_test_files(root) if path.name == "test_windows_refusal.py"})


def _import_all(root: str) -> dict:
    """Import every core test module, as the gate's runner does before it can run or skip anything."""

    failed: dict = {}
    paths = _core_test_files(root)
    for index, path in enumerate(paths):
        try:
            _load(str(path), f"simulated_windows_import_{index}")
        except BaseException as exc:  # noqa: BLE001  the finding: what a Windows collector would die on
            failed[path.relative_to(root).as_posix()] = f"{type(exc).__name__}: {exc}"
    return {"imported": len(paths), "failed": failed}


def _child_main(argv: list[str]) -> int:
    _apply()
    if argv[0] == "--probe":
        out = _probe()
    elif argv[0] == "--import-all":
        out = _import_all(argv[1])
    else:
        out = _run_file(argv[0])
    sys.stdout.write("\n" + _MARK + json.dumps(out, sort_keys=True) + "\n")
    return 0


def simulate(*args: str) -> dict:
    """Run one child under the simulation (a test file, ``--probe`` or ``--import-all ROOT``); return its JSON."""

    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(part for part in (str(CORE), env.get("PYTHONPATH", "")) if part)
    env[_WANTED_ENV] = _wanted_modules_json()
    scratch = tempfile.mkdtemp(prefix="csl785-simulated-windows-")  # the child's temp files; removed here
    env["TMPDIR"] = scratch
    try:
        proc = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", str(Path(__file__).resolve()), _FLAG, *args],
            capture_output=True, text=True, timeout=150, env=env, cwd=str(CORE.parent), check=False,
        )
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    line = next((line for line in reversed(proc.stdout.splitlines()) if line.startswith(_MARK)), None)
    if line is None:
        raise AssertionError(f"simulated-Windows child gave no result (exit {proc.returncode}):\n{proc.stderr[-4000:]}")
    return json.loads(line[len(_MARK):])


class _SimulatedChecks:
    maxDiff = None

    def _assert_clean(self, result: dict) -> None:
        bad = [f"{kind}: {row['test']}: {row['exception']} via {' <- '.join(reversed(row['frames'][-3:]))}"
               for kind in ("errors", "failures") for row in result[kind]]
        summary = (f"{len(result['errors'])} errors, {len(result['failures'])} failures, "
                   f"{result['skipped']} skipped of {result['run']} run")
        self.assertEqual([], bad, summary)


def _sim_workers() -> int:
    cap = 2 if sys.platform == "darwin" else 4
    return min(cap, os.cpu_count() or 1)


def _load_serial_tests() -> frozenset[str]:
    path = CORE.parent / "tools" / "_ci_parallel.py"
    if not path.is_file():
        return frozenset()
    spec = importlib.util.spec_from_file_location("_recursion_ci_parallel_serial", path)
    if spec is None or spec.loader is None:
        return frozenset()
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    raw = getattr(mod, "SERIAL_TESTS", frozenset())
    return frozenset(str(item) for item in raw)


def _run_share_suites(
    suites: tuple[Path, ...],
    workers: int,
    *,
    runner=simulate,
    serial_tests: frozenset[str] | None = None,
) -> dict[Path, dict]:
    """Run non-serial suites in the bounded pool, then SERIAL_TESTS suites alone one by one."""
    serial_set = _load_serial_tests() if serial_tests is None else serial_tests
    parallel_suites: list[Path] = []
    serial_suites: list[Path] = []
    for path in suites:
        repo_rel = f"core/{path.relative_to(CORE).as_posix()}"
        if repo_rel in serial_set:
            serial_suites.append(path)
        else:
            parallel_suites.append(path)
    results: dict[Path, dict] = {}
    if parallel_suites:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {path: pool.submit(runner, str(path)) for path in parallel_suites}
            for path, fut in futures.items():
                results[path] = fut.result()
    for path in serial_suites:
        results[path] = runner(str(path))
    return results


def _log_sim_diag(label: str, workers: int, suites: int, elapsed_s: float) -> None:
    gil = sys._is_gil_enabled() if hasattr(sys, "_is_gil_enabled") else True
    sys.stderr.write(
        f"SIMWIN_DIAG label={label} platform={sys.platform} "
        f"py={sys.version.split()[0]} gil={gil} "
        f"cpu_count={os.cpu_count()} inner_workers={workers} "
        f"suites={suites} elapsed_s={elapsed_s:.2f}\n"
    )
    sys.stderr.flush()


def share_case(share_file: str) -> type:
    """The test case of one share file; its number comes from the file's name."""

    index = int(SHARE_FILE.fullmatch(Path(share_file).name).group(1))

    @unittest.skipIf(os.name == "nt", "simulation for POSIX hosts; a Windows host runs the suites themselves")
    class SimulatedWindowsShareTests(_SimulatedChecks, unittest.TestCase):
        SHARE = index
        SUITES = share_suites(index)

        def test_the_other_core_suites_have_no_error_or_failure_on_simulated_windows(self) -> None:
            # The gate gives each file 180 s. Each child costs about 0.9 s of interpreter start, so non-serial
            # children run in a bounded pool, then SERIAL_TESTS suites run alone; each keeps its own subTest below.
            workers = _sim_workers()
            t0 = time.monotonic()
            results = _run_share_suites(self.SUITES, workers)
            _log_sim_diag(f"share_{index}", workers, len(self.SUITES), time.monotonic() - t0)
            for path in self.SUITES:
                suite = path.relative_to(CORE).as_posix()
                with self.subTest(suite=suite):
                    result = results[path]
                    for kind in ("errors", "failures"):
                        result[kind] = [row for row in result[kind] if row["test"] not in HOST_LIMITED.get(suite, {})]
                    self._assert_clean(result)

    # A red line names the share file and its number.
    SimulatedWindowsShareTests.__module__ = Path(share_file).stem
    SimulatedWindowsShareTests.__name__ = SimulatedWindowsShareTests.__qualname__ = f"SimulatedWindowsShare{index}Tests"
    return SimulatedWindowsShareTests


@unittest.skipIf(os.name == "nt", "simulation for POSIX hosts; a Windows host runs the suites themselves")
class SimulatedWindowsTests(_SimulatedChecks, unittest.TestCase):
    def test_the_simulation_is_in_force(self) -> None:
        self.assertEqual(
            {"os.name": "nt", "sys.platform": "win32", "geteuid": False, "getuid": False, "fcntl": "ImportError",
             "pwd": "ImportError", "termios": "ImportError", "Path": "PosixPath", "socketpair": ["AF_INET", "ping"]},
            simulate("--probe"),
        )

    def test_child_env_suite_has_no_error_or_failure_on_simulated_windows(self) -> None:
        # Hosted windows job at a70e9e40: errors=18, skipped=58 of 80.
        result = simulate(str(TARGET))
        self.assertEqual(str(CORE / "recursion_core"), result["package"])
        self._assert_clean(result)
        # The POSIX classes skipped at import; the cases that need no owned directory still ran.
        self.assertIn("CellTests.test_no_false_refusal", result["skipped_tests"])
        self.assertIn("LaunchTests.test_real_child_sees_only_the_validated_env", result["skipped_tests"])
        self.assertLess(result["skipped"], result["run"])

    def test_windows_refusal_tests_pass_and_skip_nothing_on_simulated_windows(self) -> None:
        paths = _windows_refusal_files(CORE)
        workers = _sim_workers()
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {path: pool.submit(simulate, str(path)) for path in paths if path.is_file()}
        _log_sim_diag("windows_refusal", workers, len(futures), time.monotonic() - t0)
        for path in paths:
            area = path.parents[1].relative_to(CORE / "recursion_core").as_posix()
            with self.subTest(area=area):
                self.assertTrue(path.is_file(), path)
                result = futures[path].result()
                self._assert_clean(result)
                self.assertGreater(result["run"], 0)
                self.assertEqual([], result["skipped_tests"])

    def test_the_shares_run_every_other_core_suite_once(self) -> None:
        # The other suites run in the share files (share_case); this is the set they ran in one test before.
        others = sorted(path for path in _core_test_files(CORE)
                        if path.parent != HERE and path.name != "test_windows_refusal.py")
        self.assertGreater(len(others), len(REFUSAL_AREAS))
        self.assertLessEqual(set(HOST_LIMITED), {path.relative_to(CORE).as_posix() for path in others})
        files = sorted(path for path in HERE.iterdir() if SHARE_FILE.fullmatch(path.name))
        self.assertEqual(sorted(HERE / f"test_simulated_windows_share_{k}.py" for k in range(SHARES)), files)
        run = []
        for path in files:
            case = _load(str(path), f"simulated_windows_{path.stem}").SimulatedWindowsShareTests
            self.assertEqual(int(SHARE_FILE.fullmatch(path.name).group(1)), case.SHARE)
            run.extend(case.SUITES)
        self.assertEqual(len(run), len(set(run)), "a suite is in two shares")
        self.assertEqual(others, sorted(run))
        self.assertLessEqual(set(HOST_LIMITED), {path.relative_to(CORE).as_posix() for path in run})

    def test_every_gated_area_has_a_windows_refusal_file(self) -> None:
        found = sorted(path.parents[1].name for path in CORE.glob("recursion_core/*/tests/test_windows_refusal.py"))
        self.assertEqual(sorted(REFUSAL_AREAS), found)

    def test_every_core_test_module_imports_on_simulated_windows(self) -> None:
        result = simulate("--import-all", str(CORE))
        self.assertGreater(result["imported"], len(REFUSAL_AREAS))
        self.assertEqual({}, result["failed"])

    def test_every_tests_folder_under_the_core_is_covered(self) -> None:
        # A tests folder deeper than recursion_core/<area>/tests/ (a package's own client/tests, say) is run too.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            made = ("recursion_core/a/tests/test_one.py", "recursion_core/b/client/tests/test_two.py",
                    "recursion_core/c/d/e/tests/test_three.py", "recursion_core/f/test_four.py")
            for name in made:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text("", encoding="utf-8")
            self.assertEqual(sorted(root / name for name in made[:3]), _core_test_files(root))
        walked = sorted(Path(folder) / name for folder, _, names in os.walk(CORE / "recursion_core")
                        if Path(folder).name == "tests" for name in names
                        if name.startswith("test_") and name.endswith(".py"))
        self.assertEqual(walked, _core_test_files(CORE))

    def test_every_windows_refusal_file_the_collector_finds_is_run(self) -> None:
        # The other suites leave test_windows_refusal.py out by name, so the refusal runner takes every one the
        # collector finds, a nested one too; otherwise it would be imported and its tests never run.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            made = ("recursion_core/a/tests/test_windows_refusal.py",
                    "recursion_core/b/client/tests/test_windows_refusal.py",
                    "recursion_core/c/d/e/tests/test_windows_refusal.py",
                    "recursion_core/b/client/tests/test_two.py", "recursion_core/f/test_windows_refusal.py")
            for name in made:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text("", encoding="utf-8")
            listed = {root / "recursion_core" / area / "tests" / "test_windows_refusal.py" for area in REFUSAL_AREAS}
            self.assertEqual(sorted(listed | {root / name for name in made[:3]}), _windows_refusal_files(root))


class LoopbackSocketpairTests(unittest.TestCase):
    """``_loopback_socketpair``, the ``socket.socketpair`` the simulation installs. These run on every host."""

    @staticmethod
    def _recording(**methods):
        """A patch that records every socket made while it is in force; ``methods`` replace socket methods."""

        made = []

        class Recorded(socket.socket):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                made.append(self)

        for name, value in methods.items():
            setattr(Recorded, name, value)
        return made, mock.patch.object(socket, "socket", Recorded)

    def test_the_pair_is_a_connected_blocking_loopback_tcp_pair(self) -> None:
        left, right = _loopback_socketpair()
        with left, right, selectors.DefaultSelector() as ready:
            for end in (left, right):
                self.assertEqual((socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1"),
                                 (end.family, end.type, end.getsockname()[0]))
                self.assertIsNone(end.gettimeout())
            self.assertEqual(left.getsockname(), right.getpeername())
            self.assertEqual(right.getsockname(), left.getpeername())
            ready.register(right, selectors.EVENT_READ)
            self.assertEqual([], ready.select(0))
            left.sendall(b"ping")
            self.assertEqual([right], [key.fileobj for key, _ in ready.select(5)])
            self.assertEqual(([right], [], []), select.select([right], [], [], 5))
            self.assertEqual(b"ping", right.recv(4))
            right.sendall(b"pong")
            self.assertEqual(b"pong", left.recv(4))

    def test_an_ipv6_pair_is_made_on_the_ipv6_loopback(self) -> None:
        try:
            left, right = _loopback_socketpair(socket.AF_INET6)
        except OSError as error:
            self.skipTest(f"this host has no IPv6 loopback: {error}")
        with left, right:
            self.assertEqual(("::1", socket.AF_INET6), (left.getsockname()[0], left.family))
            left.sendall(b"v6")
            self.assertEqual(b"v6", right.recv(2))

    def test_what_windows_refuses_is_refused_in_its_words_and_makes_no_socket(self) -> None:
        families = "Only AF_INET and AF_INET6 socket address families are supported"
        cases = (((getattr(socket, "AF_UNIX", 1),), families), ((None,), families),
                 ((socket.AF_INET, socket.SOCK_DGRAM), "Only SOCK_STREAM socket type is supported"),
                 ((socket.AF_INET, socket.SOCK_STREAM, 6), "Only protocol zero is supported"))
        reference = getattr(socket, "_fallback_socketpair", None)  # CPython's own, where this host has it
        for args, words in cases:
            with self.subTest(args=args):
                made, recording = self._recording()
                with recording, self.assertRaises(ValueError) as ours:
                    _loopback_socketpair(*args)
                self.assertEqual((words, []), (str(ours.exception), made))
                if reference is not None:
                    with self.assertRaises(ValueError) as theirs:
                        reference(*args)
                    self.assertEqual(words, str(theirs.exception))

    def test_it_takes_what_windows_socketpair_takes(self) -> None:
        reference = getattr(socket, "_fallback_socketpair", None)
        if reference is None:
            self.skipTest("this host's socket module has no _fallback_socketpair to compare with")
        self.assertEqual(inspect.signature(reference), inspect.signature(_loopback_socketpair))
        if os.name == "nt":  # the reference is the one Windows hands out as socketpair
            self.assertIs(reference, socket.socketpair)

    def test_only_the_pair_outlives_a_call(self) -> None:
        made, recording = self._recording()
        with recording:
            left, right = _loopback_socketpair()
        with left, right:
            self.assertEqual(3, len(made))
            self.assertEqual([-1], [end.fileno() for end in made if end is not left and end is not right])

    def test_no_socket_outlives_a_call_that_raises(self) -> None:
        def refused(self, address):
            raise ConnectionRefusedError("refused here")

        def stranger(self):
            return ("127.0.0.1", 9)

        for step, method, made_count, words in (("connect", refused, 2, "refused here"),
                                                ("getpeername", stranger, 3, "Unexpected peer connection")):
            with self.subTest(step=step):
                made, recording = self._recording(**{step: method})
                with recording, self.assertRaises(ConnectionError) as caught:
                    _loopback_socketpair()
                self.assertEqual(words, str(caught.exception))
                self.assertEqual([-1] * made_count, [end.fileno() for end in made])


from recursion_core.events.tests.sqlite_wal_stub import setUpModule  # noqa: F401


if __name__ == "__main__":
    if sys.argv[1:2] == [_FLAG]:
        raise SystemExit(_child_main(sys.argv[2:]))
    unittest.main(verbosity=2)
