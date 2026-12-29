#!/usr/bin/env python3
"""Provider-free CI gate for Recursion v3 (lint, byte-compile, contract tests).

Run from the repository root:

    python -X utf8 -B tools/ci_gate.py
    python -X utf8 -B tools/ci_gate.py --paths-only
    python -X utf8 -B tools/ci_gate.py --force
    python -X utf8 -B tools/ci_gate.py --jobs 4

This is the command the GitHub Actions `linux` job runs. It is not v3 release
acceptance, live-provider qualification, or scientific admission.

Test discovery: files matching TEST_GLOBS run unless listed in TEST_EXCLUDE.
assert_tests_accounted fails if a test-like file is neither run nor excluded.

Path filter: every diff runs the contract-test suite (CSL-376). Suite tests
read files the path filter classes as docs (AGENTS.md, CLAUDE.md,
.claude/settings.json, config/*.json), so skipping the suite for a docs-only
diff could pass a check whose tests never ran.
The docs-only classification is still logged. --force is kept for callers.

STRICT areas: STRICT_AREAS names the safety areas whose proofs a green gate
promises ran. Each test file of an area runs through the inline runner, which
writes its counts (collected, run, skipped, expected failures) to a file the
gate names. After the suite, an area whose every test skipped, or that has no
test file, fails the gate on every platform, unless the same table marks it as
expected to skip on that platform with a reason.

Keep-going mode (CSL-923): a red step does not end the run. The gate prints
the same line for it that it printed when it stopped there, and goes on with
the next step. At the end of a run with any red step it prints one count line
and one line per red step, in run order, each starting with CI_GATE_RED, then
ends red with a CI_GATE_FAIL line on stderr and exit status 1. The pass line
is printed only when no step was red; a green run prints what it printed
before. Two settings, read from the environment:

    CI_GATE_KEEP_GOING  default 1. 0 (or false, no, off) stops at the first
                        red step, as the gate did before this mode.
    CI_GATE_MAX_RED     default 20. After this many red steps the gate stops
                        going on, prints the list and ends red.
    RECURSION_CI_JOBS   parallel workers for independent tests (default
                        min(4, cpu_count)); --jobs 1 runs strictly serially.

Any other value of either setting ends the run red before the first step.
These still stop the run at once, because without them the list of steps is
not known: the base comparison, the test inventory (assert_tests_accounted)
and the M1 inventory floor (contract_programs). An exception or interrupt
after a red step also ends the run at once, and red.
"""
from __future__ import annotations

import argparse
import ast
import fnmatch
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path
from typing import NamedTuple


def _load_parallel():
    path = Path(__file__).resolve().with_name("_ci_parallel.py")
    mod = sys.modules.get("_ci_parallel")
    if mod is None or Path(getattr(mod, "__file__", "")).resolve() != path:
        spec = importlib.util.spec_from_file_location("_ci_parallel", path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules["_ci_parallel"] = mod
        spec.loader.exec_module(mod)
    return mod


_PARALLEL = _load_parallel()
JOBS_ENV, DEFAULT_MAX_WORKERS = _PARALLEL.JOBS_ENV, _PARALLEL.DEFAULT_MAX_WORKERS
SERIAL_TESTS, resolve_jobs = _PARALLEL.SERIAL_TESTS, _PARALLEL.resolve_jobs

ROOT = Path(__file__).resolve().parents[1]
ZERO_SHA = "0" * 40
GIT = ["git", "-c", "core.longpaths=true", "-c", "core.quotePath=false"]
RUN_TIMEOUT = 180
# Largest counts file the gate reads back from the inline runner, in bytes. The
# file holds one short JSON line; a longer one is refused, never read whole.
COUNTS_FILE_MAX_BYTES = 65536
# Longest first skip reason the gate repeats per file of a STRICT area, in characters.
SKIP_REASON_MAX_CHARS = 300

# Keep-going mode (CSL-923). Each figure is a setting with a default; see the
# module text. 20 is well above the few files one change usually turns red,
# and a tree broken at its root (where nearly every file is red) stops after
# 20 red files instead of running every file to the job's time limit.
KEEP_GOING_ENV = "CI_GATE_KEEP_GOING"
KEEP_GOING_DEFAULT = True
MAX_RED_ENV = "CI_GATE_MAX_RED"
MAX_RED_DEFAULT = 20
TRUE_WORDS = frozenset({"1", "true", "yes", "on"})
FALSE_WORDS = frozenset({"0", "false", "no", "off"})

# Paths that can break the provider-free gate. Only logged since CSL-376.
GATE_PREFIXES = (
    ".github/",
    "tools/",
    "scripts/",
    "schemas/",
    "experiments/",
)
GATE_NAMES = {
    "requirements-ci.txt",
    ".gitattributes",
}
GATE_SUFFIXES = {".py", ".ps1", ".sh", ".yml", ".yaml"}

# Discover test-like files under these globs. New matches run unless excluded.
TEST_GLOBS = (
    "tools/test_*.py",
    "tests/**/test_*.py",
    "tests/**/*_test.py",
    "tests/**/*_tests.py",
    "tests/**/*.test.py",
    "scripts/tests/**/*.test.py",
    "scripts/tests/**/test_*.py",
    "experiments/**/test_*.py",
    "experiments/**/*_tests.py",
    "experiments/**/*.test.py",
    "core/**/test_*.py",
)

# The rebuilt core (CSL-795, PRODUCT.md A19/A38). Its tests import the package
# ``recursion_core`` from core/, so the gate puts core/ on PYTHONPATH for them.
CORE_ROOT = "core"

# Intentionally skipped/slow/platform tests. Paths are posix, relative to ROOT.
TEST_EXCLUDE = {
    # Claude fixer workflow runs this; not part of the linux runtime budget.
    "tools/test_claude_pr_fixer.py",
}

# Floor against shrinking the suite. Additions are allowed; deletions fail.
# inventory.test.py matches scripts/tests/**/*.test.py and is loaded by path,
# so the dotted filename is collected. Pin it so a discovery miss fails the gate.
REQUIRED_SUITE_TESTS = frozenset(
    {
        "tools/test_ci_gate.py",
        "scripts/tests/v3/x1/inventory.test.py",
    }
)
M1_MIN_PROGRAMS = 23  # 6 materialize checks + 17 *.test.py
M1_AREAS = ("planning", "execution", "integrity")
SKIP_DIR_NAMES = {
    ".git",
    "__pycache__",
    ".ruff_cache",
    "node_modules",
    ".venv",
    "venv",
    ".tox",
    ".nox",
    "site-packages",
}
# Original M1 contract tests. Pinned so a swap cannot hide lost coverage.
M1_REQUIRED_TESTS = frozenset(
    f"scripts/tests/v3/{area}/{name}.test.py"
    for area, names in {
        "planning": (
            "conformance", "adversarial", "red_fixture", "property", "validation",
            "static", "schema",
        ),
        "execution": ("fixture", "static", "conformance", "schema", "adversarial"),
        "integrity": ("fixture", "static", "conformance", "schema", "adversarial"),
    }.items()
    for name in names
)


class StrictArea(NamedTuple):
    """A safety area whose proofs a green gate promises ran, not only collected."""

    name: str
    # Posix paths relative to ROOT: a directory prefix ending in "/", or one test file.
    prefixes: tuple[str, ...]
    # (sys.platform value, reason) pairs: where the whole area may skip, and why.
    expected_skip: tuple[tuple[str, str], ...] = ()


# STRICT areas: after the suite, an area whose every test skipped, or that has no
# test file, fails the gate on every platform the gate runs on. The table lives in
# this frozen file beside the floors, so it shrinks, moves a prefix, or marks an
# area as expected to skip on a platform (with its reason) only by an edit of
# this file.
# A file may belong to more than one area; each area is judged on its own.
STRICT_AREAS: tuple[StrictArea, ...] = (
    StrictArea(
        "plugin signing and install",
        ("core/recursion_core/plugin_security/tests/",),
    ),
    StrictArea(
        "plugin signatures made and checked with the signing backend",
        (
            "core/recursion_core/plugin_security/tests/test_authority.py",
            "core/recursion_core/plugin_security/tests/test_authority_toctou.py",
            "core/recursion_core/plugin_security/tests/test_authority_verify_cache.py",
            "core/recursion_core/plugin_security/tests/test_mutants.py",
            "core/recursion_core/plugin_security/tests/test_r4_harness.py",
            "core/recursion_core/daemon/tests/test_r4_entry.py",
        ),
    ),
    StrictArea(
        "Stop and the run's processes",
        ("core/recursion_core/cgroup_leaf/tests/", "core/recursion_core/control/tests/"),
    ),
    StrictArea(
        "the run's process leaf on Linux",
        ("core/recursion_core/cgroup_leaf/tests/test_cgroup_leaf.py",),
        (
            ("win32", "the process leaf needs Linux (os.pidfd_open and cgroup v2): its tests skip here"),
            ("darwin", "the process leaf needs Linux (os.pidfd_open and cgroup v2): its tests skip here"),
        ),
    ),
    StrictArea(
        "paired devices and the relay",
        ("core/recursion_core/control_transport/tests/",),
    ),
    StrictArea(
        "what a run's child process is given",
        ("core/recursion_core/child_env/tests/",),
    ),
    StrictArea(
        "subscription sign-in and the owner's calls",
        ("core/recursion_core/subscription_routes/tests/",),
    ),
    StrictArea(
        "the person's settings and the secrets they guard",
        ("core/recursion_core/daemon/tests/test_settings.py",),
    ),
    StrictArea(
        "the breaker",
        (
            "core/recursion_core/daemon/tests/test_breaker.py",
            "core/recursion_core/daemon/tests/test_adv2_breaker.py",
            "core/recursion_core/routes/tests/test_breaker.py",
        ),
    ),
    StrictArea(
        "the engine user",
        ("core/recursion_core/daemon/tests/test_engine_user.py",),
    ),
    StrictArea(
        "Stop on the daemon's side",
        (
            "core/recursion_core/daemon/tests/test_stop_crash.py",
            "core/recursion_core/daemon/tests/test_adv1_stop_restart.py",
        ),
        (
            ("win32", "daemon stop and crash proofs need Linux signals and /proc: its tests skip here"),
            ("darwin", "daemon stop and restart proofs need Linux and /proc: whole-area skip is excused off Linux"),
        ),
    ),
    StrictArea(
        "the start path and the launch guards",
        (
            "core/recursion_core/daemon/tests/test_start_path.py",
            "core/recursion_core/routes/tests/test_launch_guards.py",
        ),
    ),
    StrictArea(
        "the developer key install",
        ("core/recursion_core/daemon/tests/test_install_developer_key.py",),
    ),
    StrictArea(
        "the daemon's plugin host",
        (
            "core/recursion_core/daemon/tests/test_plugins.py",
            "core/recursion_core/daemon/tests/test_adv2_plugins.py",
        ),
    ),
    StrictArea(
        "the daemon's control socket, CLI and GUI door",
        ("core/recursion_core/daemon/tests/test_adv1_socket_cli_gui.py",),
    ),
    StrictArea(
        "Stop under a flood of output",
        ("core/recursion_core/tui/tests/test_stop_load.py",),
    ),
    StrictArea(
        "a run's unit under the real service manager",
        ("core/recursion_core/daemon/tests/test_adv1_real_manager.py",),
        (
            ("win32", "a run's unit needs Linux and a running systemd --user manager: its tests skip here"),
            ("darwin", "a run's unit needs Linux and a running systemd --user manager: its tests skip here"),
        ),
    ),
)


def emit_output(key: str, value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"{key}={value}\n")


def git(*args: str) -> str:
    return subprocess.check_output(
        [*GIT, *args], cwd=ROOT, encoding="utf-8", errors="replace"
    ).strip()


def git_nul(*args: str) -> list[str]:
    """Run git and split -z output on NUL. Do not strip: a trailing NUL is a terminator.

    Paths are decoded as UTF-8 with surrogateescape so invalid UTF-8 bytes in
    a Git name do not abort the path filter. os.fsdecode is not used because
    on Windows it decodes with surrogatepass and raises on non-UTF-8 bytes.
    """
    raw = subprocess.check_output([*GIT, *args], cwd=ROOT)
    return [part.decode("utf-8", errors="surrogateescape") for part in raw.split(b"\0") if part]


def is_gate_path(path: str) -> bool:
    posix = path.replace("\\", "/")
    if posix in GATE_NAMES:
        return True
    if posix.startswith(GATE_PREFIXES):
        return True
    suffix = Path(posix).suffix.lower()
    return suffix in GATE_SUFFIXES


def comparison_sha() -> str | None:
    raw = os.environ.get("CI_BASE_SHA", "").strip()
    if not raw or raw == ZERO_SHA:
        return None
    return raw


def changed_paths(base: str) -> list[str]:
    # --no-renames: a source file moved into docs still counts the source path.
    # -z + core.quotePath=false: non-ASCII names are unquoted NUL-terminated paths.
    return git_nul("diff", "-z", "--name-only", "--no-renames", base, "HEAD")


def docs_only(base: str) -> bool:
    paths = changed_paths(base)
    if not paths:
        return False
    return not any(is_gate_path(path) for path in paths)


def decide_run_full(force: bool) -> bool:
    if force:
        return True
    base = comparison_sha()
    if base is None:
        return True
    try:
        git("cat-file", "-e", f"{base}^{{commit}}")
    except subprocess.CalledProcessError:
        print(f"CI_BASE_SHA={base} is not present locally; running the suite", flush=True)
        return True
    if docs_only(base):
        paths = changed_paths(base)
        print(
            f"docs-only diff against {base[:12]} ({len(paths)} paths); "
            "running suite (CSL-376: no docs-only skip)",
            flush=True,
        )
        return True
    print(f"gate paths changed against {base[:12]}; running suite", flush=True)
    return True


def run_program(args: list[str], timeout: int = RUN_TIMEOUT) -> None:
    display = " ".join(args)
    print(f"RUN {display}", flush=True)
    result = subprocess.run(
        _PARALLEL.python_cmd(*args),
        cwd=ROOT,
        timeout=timeout,
        check=False,
    )
    if result.returncode:
        raise SystemExit(f"gate failed: {display} (exit {result.returncode})")


_DEFAULT_RUN_PROGRAM = run_program


def is_test_filename(name: str) -> bool:
    if name.startswith("test_") and name.endswith(".py"):
        return True
    return name.endswith((".test.py", "_test.py", "_tests.py"))


def _is_main_guard(node: ast.stmt) -> bool:
    if not isinstance(node, ast.If):
        return False
    test = node.test
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)):
        return False
    operands = [test.left, *test.comparators]
    names = [o for o in operands if isinstance(o, ast.Name) and o.id == "__name__"]
    consts = [o for o in operands if isinstance(o, ast.Constant) and o.value == "__main__"]
    return len(names) == 1 and len(consts) == 1


def has_script_entry(path: Path) -> bool:
    """True when the file has a top-level ``if __name__ == "__main__":`` guard."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError, ValueError):
        return False
    return any(_is_main_guard(node) for node in tree.body)


# Loads by path (dotted names like ``x.test.py`` are not importable) and fails when no
# unittest tests are collected, so free-standing ``test_*`` functions cannot pass silently.
# Given a second argument (a file of a STRICT area), it writes one JSON line of counts
# there. A file, not stdout: a test's own output can never stand in for the counts.
# A third argument is the file's module name: it is then imported by that name, so the
# processes a test starts itself (a spawn or forkserver start) can import it again.
UNITTEST_FILE_RUNNER = (
    "import importlib.util, sys, unittest\n"
    "counts_path = sys.argv[2] if len(sys.argv) > 2 else None\n"
    "module_name = sys.argv[3] if len(sys.argv) > 3 else ''\n"
    "def write_counts(collected, run=0, skipped=0, skipped_run=0, expected_failures=0, reason=''):\n"
    "    if counts_path:\n"
    "        import json\n"
    "        counts = {'collected': collected, 'run': run, 'skipped': skipped, 'skipped_run': skipped_run,\n"
    "                  'expected_failures': expected_failures, 'first_skip_reason': reason}\n"
    "        with open(counts_path, 'w', encoding='utf-8') as handle:\n"
    "            handle.write(json.dumps(counts) + '\\n')\n"
    "if module_name:\n"
    "    import os\n"
    "    mod = importlib.import_module(module_name)\n"
    "    if os.path.realpath(mod.__file__) != os.path.realpath(sys.argv[1]):\n"
    "        raise SystemExit(f'{module_name} loads {mod.__file__}, not {sys.argv[1]}')\n"
    "else:\n"
    "    spec = importlib.util.spec_from_file_location('gate_test_module', sys.argv[1])\n"
    "    mod = importlib.util.module_from_spec(spec)\n"
    "    if counts_path:\n"
    "        sys.modules[spec.name] = mod  # a script-style file's dataclasses look their module up\n"
    "    spec.loader.exec_module(mod)\n"
    "suite = unittest.defaultTestLoader.loadTestsFromModule(mod)\n"
    "if suite.countTestCases() == 0:\n"
    "    import asyncio, inspect\n"
    "    for name, obj in vars(mod).items():\n"
    "        if name.startswith('test_') and callable(obj):\n"
    "            fn = obj\n"
    "            if inspect.iscoroutinefunction(obj):\n"
    "                def fn(coro=obj):\n"
    "                    asyncio.run(coro())\n"
    "                fn.__name__ = getattr(obj, '__name__', name)\n"
    "            suite.addTest(unittest.FunctionTestCase(fn))\n"
    "if suite.countTestCases() == 0:\n"
    "    write_counts(0)\n"
    "    raise SystemExit('no unittest tests collected')\n"
    "class CountingResult(unittest.TextTestResult):\n"
    "    # Known edge case: a test method that runs plain assertions outside subTest and then\n"
    "    # skips every subTest without any non-skipped subTest is counted as skipped_run=1\n"
    "    # (fail-closed, never cancelling other passing methods in the same file).\n"
    "    def __init__(self, *args, **kwargs):\n"
    "        super().__init__(*args, **kwargs)\n"
    "        self._started = set()\n"
    "        self._whole_skipped = set()\n"
    "        self._subtest_skipped = set()\n"
    "        self._subtest_ran = set()\n"
    "        self._keep = []  # prevent TestSuite._removeTestAtIndex from letting id(test) be reused\n"
    "    def startTest(self, test):\n"
    "        self._keep.append(test)\n"
    "        self._started.add(id(test))\n"
    "        super().startTest(test)\n"
    "    def addSkip(self, test, reason):\n"
    "        super().addSkip(test, reason)\n"
    "        kind = type(test).__name__\n"
    "        if kind == '_ErrorHolder':\n"
    "            return\n"
    "        if kind == '_SubTest':\n"
    "            parent = getattr(test, 'test_case', None)\n"
    "            if parent is not None:\n"
    "                self._subtest_skipped.add(id(parent))\n"
    "        else:\n"
    "            self._whole_skipped.add(id(test))\n"
    "    def addSubTest(self, test, subtest, err):\n"
    "        super().addSubTest(test, subtest, err)\n"
    "        self._subtest_ran.add(id(test))\n"
    "    def skipped_run_count(self):\n"
    "        skipped_only_subtests = self._subtest_skipped - self._subtest_ran\n"
    "        return len(self._started & (self._whole_skipped | skipped_only_subtests))\n"
    "collected = suite.countTestCases()\n"
    "result = unittest.TextTestRunner(verbosity=2, resultclass=CountingResult).run(suite)\n"
    "write_counts(collected, result.testsRun, len(result.skipped), result.skipped_run_count(),\n"
    "             len(result.expectedFailures), str(result.skipped[0][1]) if result.skipped else '')\n"
    "raise SystemExit(0 if result.wasSuccessful() else 1)\n"
)


class FileCounts(NamedTuple):
    """What the inline runner counted for one test file; error says why it could not."""

    collected: int = 0
    run: int = 0
    skipped: int = 0
    # Test methods that started and skipped: skipped whole, or every subtest skipped and none
    # ran. A class or module skip starts none; a method counts once however many subtests skip.
    skipped_run: int = 0
    expected_failures: int = 0
    first_skip_reason: str = ""
    error: str = ""

    @property
    def executed(self) -> int:
        return max(0, self.run - self.skipped_run)


COUNT_FIELDS = ("collected", "run", "skipped", "skipped_run", "expected_failures")


def read_counts(path: Path) -> FileCounts:
    """Read the runner's counts file, never more than COUNTS_FILE_MAX_BYTES of it."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(COUNTS_FILE_MAX_BYTES + 1)
    except FileNotFoundError:
        return FileCounts(error="it wrote no counts: the file ended before the runner's report (does it exit by itself?)")
    except OSError as exc:
        return FileCounts(error=f"its counts file could not be read ({exc.__class__.__name__})")
    if len(raw) > COUNTS_FILE_MAX_BYTES:
        return FileCounts(error=f"its counts file is longer than COUNTS_FILE_MAX_BYTES ({COUNTS_FILE_MAX_BYTES} bytes)")
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        return FileCounts(error="its counts file is not one JSON line")
    if not isinstance(data, dict) or any(
        type(data.get(key)) is not int or data[key] < 0 for key in COUNT_FIELDS
    ):
        return FileCounts(error="its counts file lacks one of the counts")
    reason = str(data.get("first_skip_reason", ""))[:SKIP_REASON_MAX_CHARS]
    return FileCounts(*(data[key] for key in COUNT_FIELDS), first_skip_reason=reason)


def run_test_file(
    rel: str,
    *,
    root: Path | None = None,
    timeout: int = RUN_TIMEOUT,
    count: bool = False,
    counts_out: dict[str, FileCounts] | None = None,
) -> FileCounts | None:
    """Run a discovered test. Script-style files keep their entry point; others use unittest.

    With count=True (a file of a STRICT area) the file always runs through the inline
    runner, which writes its counts to a file the gate names; the counts are returned.
    Given counts_out, the counts are also stored there under rel before a red exit is
    raised, so under keep-going mode the STRICT area check still sees what a red file ran.
    """
    base = root or ROOT
    cmd, display, header = _PARALLEL.test_command(
        rel, base, count=count, has_script_entry=has_script_entry, unittest_runner=UNITTEST_FILE_RUNNER
    )
    env = _PARALLEL.core_pythonpath_env(rel, base, os.environ, core_root=CORE_ROOT)
    if not count:
        print(header, flush=True)
        result = _run_bounded(display, _PARALLEL.python_cmd(*cmd), base, timeout, env)
        if result.returncode:
            raise _PARALLEL.test_exit_error(rel, display, result.returncode, count=False)
        return None
    with tempfile.TemporaryDirectory(prefix="ci-gate-counts-") as scratch:
        counts_path = Path(scratch) / "counts.json"
        print(header, flush=True)
        result = _run_bounded(
            display,
            _PARALLEL.python_cmd(*cmd, str(counts_path), counted_module_name(rel, base)),
            base,
            timeout,
            env,
        )
        counts = read_counts(counts_path)
    if counts_out is not None:
        counts_out[rel] = counts
    if result.returncode:
        raise _PARALLEL.test_exit_error(rel, display, result.returncode, count=True, counts=counts)
    return counts


_DEFAULT_RUN_TEST_FILE = run_test_file


def _run_bounded(
    display: str, args: list[str], cwd: Path, timeout: int, env: dict[str, str] | None
) -> subprocess.CompletedProcess:
    """Run one test file; a file that outlasts its time limit is ended and fails the gate."""
    try:
        return _PARALLEL.run_bounded_tree(display, args, cwd, timeout, env)
    except subprocess.TimeoutExpired:
        raise _PARALLEL.timeout_error(display, timeout) from None


def counted_module_name(rel: str, root: Path | None = None) -> str:
    """The dotted name a core/ test file imports under, or "" when it has none."""
    base = root or ROOT
    parts = rel.split("/")
    if len(parts) < 3 or parts[0] != CORE_ROOT or not parts[-1].endswith(".py"):
        return ""
    package = parts[1:-1]
    for depth in range(1, len(package) + 1):
        if not (base / CORE_ROOT / Path(*package[:depth]) / "__init__.py").is_file():
            return ""
    names = [*package, parts[-1][: -len(".py")]]
    if not all(name.isidentifier() for name in names):
        return ""
    return ".".join(names)


def _under(path: str, prefix: str) -> bool:
    return path.startswith(prefix) if prefix.endswith("/") else path == prefix


def strict_area_files(
    tests: list[str], areas: tuple[StrictArea, ...] | None = None
) -> dict[str, list[str]]:
    """Map each STRICT area's name to the suite test files under its prefixes."""
    areas = STRICT_AREAS if areas is None else areas
    return {
        area.name: [path for path in tests if any(_under(path, prefix) for prefix in area.prefixes)]
        for area in areas
    }


def strict_table_refusals(areas: tuple[StrictArea, ...] | None = None) -> dict[str, str]:
    """Map each area whose skip marks the gate refuses to the words that say why.

    An area marked as expected to skip on a system other than Linux has its proofs run
    on Linux only. A mark that would also excuse it on Linux is refused with the table,
    and none of that area's marks excuses a skip.
    """
    areas = STRICT_AREAS if areas is None else areas
    refused: dict[str, str] = {}
    for area in areas:
        systems = [platform for platform, _ in area.expected_skip]
        linux = [platform for platform in systems if platform.startswith("linux")]
        others = [platform for platform in systems if not platform.startswith("linux")]
        if linux and others:
            refused[area.name] = (
                f"STRICT_AREAS in tools/ci_gate.py is refused: area '{area.name}' is marked as expected "
                f"to skip on {', '.join(others)}, so its proofs run on Linux only, and it is marked to "
                f"skip on {', '.join(linux)} too. Remove the mark for {', '.join(linux)}: a skip on "
                "Linux is never excused for an area that runs only there."
            )
    return refused


def check_strict_areas(
    tests: list[str],
    counts: dict[str, FileCounts],
    *,
    platform: str | None = None,
    areas: tuple[StrictArea, ...] | None = None,
) -> tuple[list[str], list[str]]:
    """Return (failures, report lines) of the STRICT area check after the suite."""
    areas = STRICT_AREAS if areas is None else areas
    platform = sys.platform if platform is None else platform
    refused = strict_table_refusals(areas)
    failures: list[str] = list(refused.values())
    report: list[str] = []
    files_by_area = strict_area_files(tests, areas)
    for area in areas:
        files = files_by_area[area.name]
        empty = [prefix for prefix in area.prefixes if not any(_under(path, prefix) for path in tests)]
        if empty:
            failures.append(
                f"STRICT area '{area.name}' has no test file under {', '.join(empty)}, so the gate "
                "cannot show that its proofs ran. Restore the tests, or correct the area's "
                "prefixes in STRICT_AREAS in tools/ci_gate.py."
            )
        if not files:
            continue
        uncounted = [path for path in files if path not in counts or counts[path].error]
        for path in uncounted:
            why = counts[path].error if path in counts else "the gate did not run it through the counting runner"
            failures.append(
                f"STRICT area '{area.name}': the gate could not count the tests of {path}: {why}. "
                "Every test file of a STRICT area must report how many of its tests ran."
            )
        if uncounted:
            continue
        ran = sum(counts[path].executed for path in files)
        total = sum(counts[path].collected for path in files)
        skipped = sum(counts[path].skipped for path in files)
        if ran:
            report.append(
                f"STRICT area '{area.name}': {ran} of {total} tests ran "
                f"({skipped} skipped) in {len(files)} file(s) on {platform}"
            )
            continue
        details = "\n".join(
            f"  {path}: {counts[path].collected} collected, {counts[path].run} run, "
            f"{counts[path].skipped} skipped; first skip reason: "
            f"{counts[path].first_skip_reason or 'none given'}"
            for path in files
        )
        expected = None if area.name in refused else dict(area.expected_skip).get(platform)
        if expected:
            report.append(
                f"STRICT area '{area.name}' skipped whole on {platform}, as STRICT_AREAS "
                f"expects there: {expected}\n{details}"
            )
            continue
        failures.append(
            f"STRICT area '{area.name}' ran no test on {platform}: every test of its "
            f"{len(files)} file(s) skipped, so a green gate here would not mean its proofs ran.\n"
            f"{details}\n"
            "  What to do next: install what the skip reasons name for this interpreter and run "
            "the gate again, or run this area on a host where it can run. Only an edit of "
            "STRICT_AREAS in tools/ci_gate.py can mark it as expected to skip on this platform."
        )
    return failures, report


def strict_area_check(tests: list[str], counts: dict[str, FileCounts]) -> None:
    """Print each STRICT area's count; fail the gate when one ran no test."""
    failures, report = check_strict_areas(tests, counts)
    for line in report:
        print(line, flush=True)
    if failures:
        raise SystemExit("gate failed: STRICT area check\n" + "\n".join(failures))


def _posix_rel(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def _glob_matches(rel_posix: str, pattern: str) -> bool:
    """Match a posix relative path against a Path.glob-style pattern across Python 3.12+."""
    parts = rel_posix.split("/")
    pat_parts = pattern.split("/")
    seen: set[tuple[int, int]] = set()

    def _match(pi: int, ri: int) -> bool:
        state = (pi, ri)
        if state in seen:
            return False
        seen.add(state)
        while pi < len(pat_parts):
            seg = pat_parts[pi]
            if seg == "**":
                while pi + 1 < len(pat_parts) and pat_parts[pi + 1] == "**":
                    pi += 1
                if pi + 1 == len(pat_parts):
                    return True
                for k in range(ri, len(parts) + 1):
                    if _match(pi + 1, k):
                        return True
                return False
            if ri >= len(parts) or not fnmatch.fnmatchcase(parts[ri], seg):
                return False
            pi += 1
            ri += 1
        return ri == len(parts)

    return _match(0, 0)


def _raise_walk_error(exc: OSError, fallback_path: Path, action: str) -> None:
    where = exc.filename or str(fallback_path)
    detail = f"test inventory cannot {action} {where}: {exc.strerror or exc}"
    exc_type = type(exc) if type(exc) in (PermissionError, FileNotFoundError, NotADirectoryError, OSError) else OSError
    raise exc_type(exc.errno, detail, where) from exc


def _walk_test_entries(base: Path) -> list[tuple[str, bool]]:
    """Iteratively collect ``(posix_rel, is_file)`` for test-like entries under ``base``.

    Any directory read or stat error raises immediately with the affected path so
    unreadable subtrees can never omit tests silently from CI inventory.
    """
    found: list[tuple[str, bool]] = []
    stack: list[tuple[Path, tuple[str, ...]]] = [(base, ())]
    while stack:
        cur_dir, rel_parts = stack.pop()
        try:
            with os.scandir(cur_dir) as entries:
                items = list(entries)
        except OSError as exc:
            _raise_walk_error(exc, cur_dir, "read directory")
        child_dirs: list[tuple[Path, tuple[str, ...]]] = []
        for entry in items:
            name = entry.name
            entry_path = cur_dir / name
            try:
                is_link = entry.is_symlink()
                is_real_dir = entry.is_dir(follow_symlinks=False)
            except OSError as exc:
                _raise_walk_error(exc, entry_path, "inspect")
            if is_real_dir:
                if name not in SKIP_DIR_NAMES:
                    child_dirs.append((entry_path, (*rel_parts, name)))
                continue
            if not is_test_filename(name):
                continue
            try:
                if is_link and entry.is_dir(follow_symlinks=True):
                    continue
                is_file = entry.is_file(follow_symlinks=True)
            except OSError as exc:
                _raise_walk_error(exc, entry_path, "inspect")
            found.append(("/".join((*rel_parts, name)), is_file))
        if child_dirs:
            stack.extend(reversed(child_dirs))
    found.sort()
    return found


def _glob_suite_tests_from(entries: list[tuple[str, bool]]) -> list[str]:
    return sorted(
        rel
        for rel, is_file in entries
        if is_file and any(_glob_matches(rel, pattern) for pattern in TEST_GLOBS)
    )


def glob_suite_tests(root: Path | None = None) -> list[str]:
    """Test files the linux gate will run unless they are in TEST_EXCLUDE."""
    base = Path(root) if root is not None else ROOT
    return _glob_suite_tests_from(_walk_test_entries(base))


def discover_all_test_files(root: Path | None = None) -> list[str]:
    """Every test-like file in the tree. The guard compares this to run | exclude."""
    base = Path(root) if root is not None else ROOT
    return [rel for rel, _ in _walk_test_entries(base)]


_DEFAULT_GLOB_SUITE_TESTS = glob_suite_tests
_DEFAULT_DISCOVER_ALL_TEST_FILES = discover_all_test_files


def classify_tests(
    *,
    discovered: list[str],
    globbed: list[str],
    exclude: set[str],
    required: set[str],
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Return (run, unaccounted, stale_exclude, missing_required)."""
    run = [path for path in globbed if path not in exclude]
    unaccounted = sorted(set(discovered) - set(run) - exclude)
    stale_exclude = sorted(exclude - set(discovered))
    missing_required = sorted(required - set(run))
    return run, unaccounted, stale_exclude, missing_required


def assert_tests_accounted(root: Path | None = None) -> list[str]:
    """Fail if a test file exists that is neither run nor excluded, or if coverage shrank."""
    if (
        discover_all_test_files is _DEFAULT_DISCOVER_ALL_TEST_FILES
        and glob_suite_tests is _DEFAULT_GLOB_SUITE_TESTS
    ):
        entries = _walk_test_entries(Path(root) if root is not None else ROOT)
        discovered = [rel for rel, _ in entries]
        globbed = _glob_suite_tests_from(entries)
    else:
        discovered = discover_all_test_files(root)
        globbed = glob_suite_tests(root)
    run, unaccounted, stale_exclude, missing_required = classify_tests(
        discovered=discovered,
        globbed=globbed,
        exclude=set(TEST_EXCLUDE),
        required=set(REQUIRED_SUITE_TESTS | M1_REQUIRED_TESTS),
    )
    errors: list[str] = []
    if unaccounted:
        errors.append("neither run nor excluded:\n  " + "\n  ".join(unaccounted))
    if stale_exclude:
        errors.append("TEST_EXCLUDE missing from tree:\n  " + "\n  ".join(stale_exclude))
    if missing_required:
        errors.append("required suite tests missing:\n  " + "\n  ".join(missing_required))
    if errors:
        raise SystemExit("test inventory: " + "; ".join(errors))
    return run


def suite_test_files() -> list[str]:
    return assert_tests_accounted()


def contract_programs(tests: list[str] | None = None) -> list[tuple[str, ...]]:
    if tests is None:
        tests = suite_test_files()
    programs: list[tuple[str, ...]] = []
    for area in M1_AREAS:
        programs.append((f"schemas/control-plane/v3/{area}/materialize.py", "--check"))
        programs.append((f"scripts/tests/v3/{area}/materialize_fixtures.py", "--check"))
        prefix = f"scripts/tests/v3/{area}/"
        programs.extend((path,) for path in tests if path.startswith(prefix))
    if len(programs) < M1_MIN_PROGRAMS:
        raise SystemExit(
            f"M1 check inventory shrank: {len(programs)} programs "
            f"(expected at least {M1_MIN_PROGRAMS}); inspect before reducing coverage"
        )
    return programs


def extra_suite_programs(tests: list[str] | None = None) -> list[tuple[str, ...]]:
    """Non-M1 tests, after tools/test_ci_gate.py. Prefer the historical experiment order."""
    if tests is None:
        tests = suite_test_files()
    m1_prefixes = tuple(f"scripts/tests/v3/{area}/" for area in M1_AREAS)
    skip = {"tools/test_ci_gate.py"}
    extras = [
        path
        for path in tests
        if path not in skip and not path.startswith(m1_prefixes)
    ]
    preferred = (
        "experiments/v3/recovery-ledger-20260914/test_ledger.py",
        "experiments/v3/delegated-q-coupling-20260914/test_contract.py",
    )
    ordered = [path for path in preferred if path in extras]
    rest = sorted(path for path in extras if path not in preferred)
    return [(path,) for path in ordered + rest]


def whitespace_check() -> None:
    base = comparison_sha()
    if base is None:
        print("SKIP git diff --check (no CI_BASE_SHA)", flush=True)
        return
    print(f"RUN git diff --check {base[:12]} HEAD", flush=True)
    result = subprocess.run(
        [*GIT, "diff", "--check", base, "HEAD"],
        cwd=ROOT,
        check=False,
    )
    if result.returncode:
        raise SystemExit("whitespace check failed (git diff --check)")


def byte_compile() -> None:
    # Directories emptied by deletions (CSL-597) are skipped, not failed.
    names = ("tools", "scripts", "schemas", "experiments", "docs", "core")
    targets = [name for name in names if (ROOT / name).is_dir()]
    print("RUN python -m compileall " + " ".join(targets), flush=True)
    result = subprocess.run(
        [sys.executable, "-m", "compileall", "-q", *targets],
        cwd=ROOT,
        timeout=120,
        check=False,
    )
    if result.returncode:
        raise SystemExit("byte-compile failed")


def keep_going_setting() -> bool:
    raw = os.environ.get(KEEP_GOING_ENV, "").strip().lower()
    if not raw:
        return KEEP_GOING_DEFAULT
    if raw in TRUE_WORDS:
        return True
    if raw in FALSE_WORDS:
        return False
    raise SystemExit(
        f"gate failed: {KEEP_GOING_ENV}={raw!r} is not one of "
        + ", ".join(sorted(TRUE_WORDS | FALSE_WORDS))
    )


def max_red_setting() -> int:
    raw = os.environ.get(MAX_RED_ENV, "").strip()
    if not raw:
        return MAX_RED_DEFAULT
    try:
        value = int(raw)
    except ValueError:
        value = 0
    if value < 1:
        raise SystemExit(f"gate failed: {MAX_RED_ENV}={raw!r} is not a whole number of at least 1")
    return value


def _say_failure(exc: BaseException) -> str:
    """Print what the gate printed for this failure when it stopped on it; return a one-line text."""
    if isinstance(exc, SystemExit):
        code = exc.code
        if isinstance(code, str) and code:
            print(code, file=sys.stderr, flush=True)
            text = code
        else:
            text = f"step ended with exit code {code!r}"
            print(text, file=sys.stderr, flush=True)
    elif isinstance(exc, (ValueError, OSError, subprocess.SubprocessError)):
        print(f"CI_GATE_FAIL: {exc}", file=sys.stderr, flush=True)
        text = str(exc) or type(exc).__name__
    else:
        traceback.print_exception(type(exc), exc, exc.__traceback__)
        sys.stderr.flush()
        text = f"{type(exc).__name__}: {exc}"
    return " | ".join(text.splitlines()) or type(exc).__name__


class GateRun:
    """Records red steps so that one run lists every red step (CSL-923).

    Every way out of a run that recorded a red step is a SystemExit whose code
    is a text, which Python turns into exit status 1.
    """

    def __init__(self, keep_going: bool, max_red: int) -> None:
        self.keep_going = keep_going
        self.max_red = max_red
        self.red: list[str] = []
        self.reported = False

    @classmethod
    def from_environment(cls) -> GateRun:
        return cls(keep_going_setting(), max_red_setting())

    def step(self, func, *args) -> None:
        if not self.keep_going:
            func(*args)
            return
        try:
            func(*args)
        except (Exception, SystemExit) as exc:  # KeyboardInterrupt goes up to run_suite.
            # Recorded before anything is printed, so a failing print cannot lose it.
            self.red.append(type(exc).__name__)
            self.red[-1] = _say_failure(exc)
        else:
            return
        if len(self.red) >= self.max_red:
            raise SystemExit(
                self.report(
                    f"stopped going on after {len(self.red)} red steps "
                    f"({MAX_RED_ENV}={self.max_red}); later steps did not run"
                )
            )

    def report(self, note: str | None = None) -> str:
        """Print the list of red steps; return the text the run ends with."""
        self.reported = True
        count = len(self.red)
        message = f"CI_GATE_FAIL: {count} red step(s); see the CI_GATE_RED lines"
        try:
            if note:
                print(f"CI_GATE_RED {note}", flush=True)
            print(f"CI_GATE_RED count={count} (red steps in run order)", flush=True)
            for index, text in enumerate(self.red, 1):
                print(f"CI_GATE_RED {index}/{count} {text}", flush=True)
        except (OSError, ValueError):
            pass
        return message

    def stop_on(self, exc: BaseException) -> None:
        """A failure that stops the run at once. After a red step it still ends red."""
        if self.reported or not self.red:
            return
        try:
            self.red.append(_say_failure(exc))
        finally:
            raise SystemExit(self.report("stopped at once by the last step below")) from exc

    def finish(self) -> None:
        if self.red:
            raise SystemExit(self.report())


def _call(func, *args) -> None:
    func(*args)


def run_lightweight(gate: GateRun | None = None) -> None:
    """Repository-wide checks that must run even for docs-only diffs."""
    step = gate.step if gate is not None else _call
    step(whitespace_check)
    step(run_program, ["tools/check_public_scope.py"])


def run_suite(jobs: int | None = None) -> None:
    gate = GateRun.from_environment()
    workers = _PARALLEL.resolve_jobs(jobs)
    try:
        run_lightweight(gate)
        gate.step(byte_compile)
        # The test inventory and the M1 floor stop the run at once: without them the list of steps is not known.
        tests = suite_test_files()
        strict_files = {path for paths in strict_area_files(tests).values() for path in paths}
        counts: dict[str, FileCounts] = {}
        gate.step(_PARALLEL.run_one_test, "tools/test_ci_gate.py", strict_files, counts, run_test_file)
        patched = run_test_file is not _DEFAULT_RUN_TEST_FILE or run_program is not _DEFAULT_RUN_PROGRAM
        _PARALLEL.run_suite_steps(
            contract=contract_programs(tests), extra=extra_suite_programs(tests), strict_files=strict_files,
            jobs=1 if patched else workers, gate=gate, counts_out=counts, root=ROOT, timeout=RUN_TIMEOUT,
            core_root=CORE_ROOT, unittest_runner=UNITTEST_FILE_RUNNER, has_script_entry=has_script_entry,
            counted_module_name=counted_module_name, read_counts=read_counts,
            run_test_file=run_test_file, run_program=run_program,
        )
        gate.step(strict_area_check, tests, counts)
    except BaseException as exc:
        gate.stop_on(exc)
        raise
    gate.finish()
    print("CI_GATE_PASS provider_calls=0 scientific_admission=false", flush=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paths-only", action="store_true", help="emit run_full and exit")
    parser.add_argument("--force", action="store_true", help="run the suite (every diff does since CSL-376)")
    parser.add_argument("--jobs", "-j", default=None, help="parallel workers (default: min(4, cpu_count), env: RECURSION_CI_JOBS)")
    args = parser.parse_args()
    jobs = _PARALLEL.resolve_jobs(args.jobs) if args.jobs is not None else None
    if Path.cwd().resolve() != ROOT.resolve():
        raise SystemExit(f"run from the repository root ({ROOT})")
    run_full = decide_run_full(force=args.force)
    emit_output("run_full", "true" if run_full else "false")
    if args.paths_only:
        print(f"run_full={str(run_full).lower()}", flush=True)
        return 0
    if run_full:
        run_suite() if jobs is None else run_suite(jobs=jobs)
    else:
        run_lightweight()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"CI_GATE_FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
