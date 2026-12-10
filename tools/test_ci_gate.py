#!/usr/bin/env python3
"""Unit tests for tools/ci_gate.py path classification, run_full and the lightweight checks."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def load_ci_gate():
    spec = importlib.util.spec_from_file_location("ci_gate", HERE / "ci_gate.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ci_gate = load_ci_gate()

GIT_IDENTITY = {
    **os.environ,
    "GIT_AUTHOR_NAME": "ci-gate-test",
    "GIT_AUTHOR_EMAIL": "ci-gate-test@example.com",
    "GIT_COMMITTER_NAME": "ci-gate-test",
    "GIT_COMMITTER_EMAIL": "ci-gate-test@example.com",
}


def git(repo: Path, *args: str, extra_config: list[str] | None = None) -> str:
    cmd = ["git", "-c", "core.longpaths=true"]
    if extra_config:
        cmd.extend(extra_config)
    cmd.extend(args)
    return subprocess.check_output(
        cmd, cwd=repo, env=GIT_IDENTITY, encoding="utf-8", errors="replace"
    ).strip()


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def commit(repo: Path, message: str) -> str:
    git(repo, "add", "-A")
    git(repo, "commit", "-m", message)
    return git(repo, "rev-parse", "HEAD")


class TempRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_root = ci_gate.ROOT
        self.repo = Path(tempfile.mkdtemp(prefix="ci-gate-"))
        ci_gate.ROOT = self.repo
        git(self.repo, "init", "-b", "master")
        git(self.repo, "config", "user.email", "ci-gate-test@example.com")
        git(self.repo, "config", "user.name", "ci-gate-test")
        # Force the quoting Git would apply without core.quotePath=false.
        git(self.repo, "config", "core.quotePath", "true")
        write(self.repo / "README.md", "seed\n")
        self.seed = commit(self.repo, "seed")

    def tearDown(self) -> None:
        ci_gate.ROOT = self._orig_root
        shutil.rmtree(self.repo, ignore_errors=True)

    def test_rename_source_into_docs_is_not_docs_only(self) -> None:
        write(self.repo / "tools" / "gate_sample.py", "x = 1\n")
        before = commit(self.repo, "add source")
        (self.repo / "docs").mkdir(parents=True, exist_ok=True)
        git(self.repo, "mv", "tools/gate_sample.py", "docs/gate_sample.md")
        commit(self.repo, "rename source into docs")

        default_names = git(self.repo, "diff", "--name-only", before, "HEAD")
        self.assertEqual(default_names, "docs/gate_sample.md")

        paths = ci_gate.changed_paths(before)
        self.assertIn("tools/gate_sample.py", paths)
        self.assertIn("docs/gate_sample.md", paths)
        self.assertFalse(ci_gate.docs_only(before))

    def test_docs_to_docs_rename_is_docs_only(self) -> None:
        write(self.repo / "docs" / "a.md", "note\n")
        before = commit(self.repo, "add docs")
        git(self.repo, "mv", "docs/a.md", "docs/b.md")
        commit(self.repo, "rename docs")
        paths = ci_gate.changed_paths(before)
        self.assertIn("docs/a.md", paths)
        self.assertIn("docs/b.md", paths)
        self.assertTrue(ci_gate.docs_only(before))

    def test_unicode_source_path_is_not_docs_only(self) -> None:
        unicode_rel = "tools/naïve.py"
        write(self.repo / unicode_rel, "x = 1\n")
        commit(self.repo, "add unicode source")

        quoted = git(self.repo, "-c", "core.quotePath=true", "diff", "--name-only", self.seed, "HEAD")
        self.assertTrue(quoted.startswith('"') or "\\" in quoted)

        paths = ci_gate.changed_paths(self.seed)
        self.assertEqual(paths, [unicode_rel])
        self.assertFalse(any(path.startswith('"') or "\\" in path for path in paths))
        self.assertTrue(ci_gate.is_gate_path(paths[0]))
        self.assertFalse(ci_gate.docs_only(self.seed))


class AlwaysRunSuiteTests(unittest.TestCase):
    """CSL-376: no diff skips the suite, including paths suite tests read."""

    setUp = TempRepoTests.setUp
    tearDown = TempRepoTests.tearDown

    # Classes the path filter calls docs that suite tests read (audited on
    # master 2de3e737), plus plain prose.
    DOCS_READ_BY_TESTS = (
        "AGENTS.md",
        "CLAUDE.md",
        "CONTRIBUTING.md",
        ".claude/settings.json",
        "docs/v3/program-control/program.json",
        "docs/v3/research-lane/followups-20261002/MANIFEST.json",
        "docs/v3/research-lane/shared-contracts-20261002/SHA256SUMS.txt",
        "docs/notes.md",
    )

    def run_full_for(self, base: str | None) -> bool:
        env = {} if base is None else {"CI_BASE_SHA": base}
        with mock.patch.dict(os.environ, env, clear=False):
            if base is None:
                os.environ.pop("CI_BASE_SHA", None)
            return ci_gate.decide_run_full(force=False)

    def test_docs_only_diffs_still_run_the_suite(self) -> None:
        for rel in self.DOCS_READ_BY_TESTS:
            with self.subTest(path=rel):
                before = git(self.repo, "rev-parse", "HEAD")
                write(self.repo / rel, f"change {rel}\n")
                commit(self.repo, f"edit {rel}")
                self.assertFalse(ci_gate.is_gate_path(rel))
                self.assertTrue(ci_gate.docs_only(before))
                self.assertTrue(self.run_full_for(before))

    def test_all_docs_paths_in_one_diff_run_the_suite(self) -> None:
        for rel in self.DOCS_READ_BY_TESTS:
            write(self.repo / rel, "x\n")
        commit(self.repo, "docs batch")
        self.assertTrue(ci_gate.docs_only(self.seed))
        self.assertTrue(self.run_full_for(self.seed))

    def test_empty_missing_zero_and_unknown_bases_run_the_suite(self) -> None:
        self.assertTrue(self.run_full_for(self.seed))  # empty diff
        self.assertTrue(self.run_full_for(None))
        self.assertTrue(self.run_full_for(""))
        self.assertTrue(self.run_full_for(ci_gate.ZERO_SHA))
        self.assertTrue(self.run_full_for("1" * 40))

    def _main_on_docs_diff(self, argv: list[str]):
        write(self.repo / "AGENTS.md", "edited\n")
        commit(self.repo, "docs")
        outputs: list[tuple[str, str]] = []
        cwd = os.getcwd()
        os.chdir(self.repo)
        try:
            with mock.patch.dict(os.environ, {"CI_BASE_SHA": self.seed}), mock.patch.object(
                ci_gate, "emit_output", side_effect=lambda k, v: outputs.append((k, v))
            ), mock.patch.object(ci_gate, "run_suite") as suite, mock.patch.object(
                ci_gate, "run_lightweight"
            ) as lightweight, mock.patch.object(sys, "argv", argv):
                self.assertEqual(ci_gate.main(), 0)
        finally:
            os.chdir(cwd)
        return outputs, suite, lightweight

    def test_paths_only_emits_run_full_true_for_docs_only_diff(self) -> None:
        outputs, suite, lightweight = self._main_on_docs_diff(["ci_gate.py", "--paths-only"])
        self.assertEqual(outputs, [("run_full", "true")])
        suite.assert_not_called()
        lightweight.assert_not_called()

    def test_default_run_on_docs_only_diff_runs_the_suite(self) -> None:
        outputs, suite, lightweight = self._main_on_docs_diff(["ci_gate.py"])
        self.assertEqual(outputs, [("run_full", "true")])
        suite.assert_called_once_with()
        lightweight.assert_not_called()


class LightweightControlTests(unittest.TestCase):
    def test_run_lightweight_invokes_public_scope(self) -> None:
        with mock.patch.object(ci_gate, "whitespace_check") as whitespace, mock.patch.object(
            ci_gate, "run_program"
        ) as run_program:
            ci_gate.run_lightweight()
            whitespace.assert_called_once_with()
            run_program.assert_called_once_with(["tools/check_public_scope.py"])

    # decide_run_full no longer returns False (CSL-376); this pins main()'s
    # handling of run_full=false, which ci.yml still treats fail-closed.
    def test_docs_only_main_runs_public_scope_not_suite(self) -> None:
        with mock.patch.object(ci_gate, "decide_run_full", return_value=False), mock.patch.object(
            ci_gate, "run_lightweight"
        ) as lightweight, mock.patch.object(ci_gate, "run_suite") as suite, mock.patch.object(
            ci_gate, "emit_output"
        ), mock.patch.object(sys, "argv", ["ci_gate.py"]):
            self.assertEqual(ci_gate.main(), 0)
            lightweight.assert_called_once_with()
            suite.assert_not_called()

    def test_paths_only_skips_lightweight_and_suite(self) -> None:
        with mock.patch.object(ci_gate, "decide_run_full", return_value=False), mock.patch.object(
            ci_gate, "run_lightweight"
        ) as lightweight, mock.patch.object(ci_gate, "run_suite") as suite, mock.patch.object(
            ci_gate, "emit_output"
        ), mock.patch.object(sys, "argv", ["ci_gate.py", "--paths-only"]):
            self.assertEqual(ci_gate.main(), 0)
            lightweight.assert_not_called()
            suite.assert_not_called()

    def test_is_gate_path_rejects_quoted_unicode(self) -> None:
        self.assertTrue(ci_gate.is_gate_path("tools/naïve.py"))
        self.assertFalse(ci_gate.is_gate_path('"tools/na\\303\\257ve.py"'))

    def test_git_nul_survives_invalid_utf8_bytes(self) -> None:
        payload = b"docs/note-\xff.md\0tools/ok.py\0"
        with mock.patch.object(ci_gate.subprocess, "check_output", return_value=payload):
            paths = ci_gate.git_nul("diff", "-z", "--name-only")
        self.assertEqual(len(paths), 2)
        self.assertEqual(paths[0], b"docs/note-\xff.md".decode("utf-8", errors="surrogateescape"))
        self.assertEqual(paths[1], "tools/ok.py")
        self.assertFalse(ci_gate.is_gate_path(paths[0]))
        self.assertTrue(ci_gate.is_gate_path(paths[1]))


class CoreGateTests(unittest.TestCase):
    """CSL-795: core/ tests get core/ on PYTHONPATH, and compileall covers core/."""

    def setUp(self) -> None:
        self.repo = Path(tempfile.mkdtemp(prefix="ci-gate-core-"))
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)

    def run_env(self, rel: str, pythonpath: str | None) -> dict[str, str] | None:
        write(self.repo / rel, "x = 1\n")
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        if pythonpath is not None:
            env["PYTHONPATH"] = pythonpath
        done = subprocess.CompletedProcess([], 0)
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(
            ci_gate.subprocess, "run", return_value=done
        ) as run:
            ci_gate.run_test_file(rel, root=self.repo)
        return run.call_args.kwargs["env"]

    def test_core_test_gets_absolute_core_first_on_pythonpath(self) -> None:
        core = str((self.repo / "core").resolve())
        env = self.run_env("core/recursion_core/tests/test_a.py", None)
        self.assertEqual(env["PYTHONPATH"], core)
        env = self.run_env("core/recursion_core/tests/test_a.py", "/opt/extra")
        self.assertEqual(env["PYTHONPATH"], os.pathsep.join((core, "/opt/extra")))

    def test_non_core_tests_keep_the_inherited_environment(self) -> None:
        for rel in ("tools/test_a.py", "core_extras/test_a.py", "scripts/core/test_a.py"):
            with self.subTest(rel=rel):
                self.assertIsNone(self.run_env(rel, "/opt/extra"))

    def test_core_test_imports_its_package_when_run(self) -> None:
        write(self.repo / "core" / "pkg_795" / "__init__.py", "VALUE = 795\n")
        write(
            self.repo / "core" / "pkg_795" / "tests" / "test_import.py",
            "import unittest\n"
            "import pkg_795\n"
            "class T(unittest.TestCase):\n"
            "    def test_value(self):\n"
            "        self.assertEqual(pkg_795.VALUE, 795)\n",
        )
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        with mock.patch.dict(os.environ, env, clear=True):
            ci_gate.run_test_file("core/pkg_795/tests/test_import.py", root=self.repo)

    def test_byte_compile_targets_core(self) -> None:
        (self.repo / "core").mkdir()
        (self.repo / "tools").mkdir()
        done = subprocess.CompletedProcess([], 0)
        with mock.patch.object(ci_gate, "ROOT", self.repo), mock.patch.object(
            ci_gate.subprocess, "run", return_value=done
        ) as run:
            ci_gate.byte_compile()
        self.assertEqual(run.call_args.args[0][-2:], ["tools", "core"])

    def test_byte_compile_fails_on_core_syntax_error(self) -> None:
        write(self.repo / "core" / "recursion_core" / "broken.py", "def broken(:\n")
        with mock.patch.object(ci_gate, "ROOT", self.repo), self.assertRaises(SystemExit) as raised:
            ci_gate.byte_compile()
        self.assertEqual(str(raised.exception), "byte-compile failed")


class TestInventoryTests(unittest.TestCase):
    def test_repo_test_files_are_run_or_excluded(self) -> None:
        run = ci_gate.assert_tests_accounted()
        discovered = set(ci_gate.discover_all_test_files())
        exclude = set(ci_gate.TEST_EXCLUDE)
        self.assertEqual(discovered, set(run) | exclude)
        self.assertFalse(set(run) & exclude)
        for path in ci_gate.REQUIRED_SUITE_TESTS | ci_gate.M1_REQUIRED_TESTS:
            self.assertIn(path, run)
        for path in exclude:
            self.assertTrue((ROOT / path).is_file(), path)
            self.assertNotIn(path, run)

    def test_x1_inventory_floor_is_discovered_and_run(self) -> None:
        run = ci_gate.assert_tests_accounted()
        self.assertIn("scripts/tests/v3/x1/inventory.test.py", run)
        self.assertNotIn("scripts/tests/v3/x1/inventory.test.py", ci_gate.TEST_EXCLUDE)

    def test_unaccounted_test_file_fails_guard(self) -> None:
        run, unaccounted, stale, missing = ci_gate.classify_tests(
            discovered=["tools/test_ci_gate.py", "orphan/test_orphan.py"],
            globbed=["tools/test_ci_gate.py"],
            exclude=set(),
            required=set(),
        )
        self.assertEqual(run, ["tools/test_ci_gate.py"])
        self.assertEqual(unaccounted, ["orphan/test_orphan.py"])
        self.assertEqual(stale, [])
        self.assertEqual(missing, [])

    def test_excluded_test_is_not_run(self) -> None:
        run, unaccounted, stale, missing = ci_gate.classify_tests(
            discovered=["tools/test_ci_gate.py", "tools/test_slow.py"],
            globbed=["tools/test_ci_gate.py", "tools/test_slow.py"],
            exclude={"tools/test_slow.py"},
            required={"tools/test_ci_gate.py"},
        )
        self.assertEqual(run, ["tools/test_ci_gate.py"])
        self.assertEqual(unaccounted, [])
        self.assertEqual(stale, [])
        self.assertEqual(missing, [])

    def test_stale_exclude_and_missing_required(self) -> None:
        run, unaccounted, stale, missing = ci_gate.classify_tests(
            discovered=["tools/test_ci_gate.py"],
            globbed=["tools/test_ci_gate.py"],
            exclude={"gone/test_gone.py"},
            required={"tools/test_ci_gate.py", "tools/test_missing.py"},
        )
        self.assertEqual(run, ["tools/test_ci_gate.py"])
        self.assertEqual(unaccounted, [])
        self.assertEqual(stale, ["gone/test_gone.py"])
        self.assertEqual(missing, ["tools/test_missing.py"])

    def test_new_tools_test_is_globbed(self) -> None:
        repo = Path(tempfile.mkdtemp(prefix="ci-gate-disc-"))
        try:
            write(repo / "tools" / "test_new.py", "x = 1\n")
            globbed = ci_gate.glob_suite_tests(repo)
            discovered = ci_gate.discover_all_test_files(repo)
            self.assertIn("tools/test_new.py", globbed)
            self.assertIn("tools/test_new.py", discovered)
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    def test_core_test_is_globbed_but_venv_tests_are_not(self) -> None:
        repo = Path(tempfile.mkdtemp(prefix="ci-gate-disc-"))
        try:
            write(repo / "core" / "recursion_core" / "tests" / "test_a.py", "x = 1\n")
            venv_test = "core/.venv/lib/python3.13/site-packages/widget/test_widget.py"
            write(repo / venv_test, "x = 1\n")
            globbed = ci_gate.glob_suite_tests(repo)
            discovered = ci_gate.discover_all_test_files(repo)
            self.assertIn("core/recursion_core/tests/test_a.py", globbed)
            self.assertNotIn(venv_test, globbed)
            self.assertNotIn(venv_test, discovered)
            run, unaccounted, _, _ = ci_gate.classify_tests(
                discovered=discovered,
                globbed=globbed,
                exclude=set(),
                required=set(),
            )
            self.assertEqual(run, ["core/recursion_core/tests/test_a.py"])
            self.assertEqual(unaccounted, [])
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    def test_orphan_test_is_discovered_but_not_globbed(self) -> None:
        repo = Path(tempfile.mkdtemp(prefix="ci-gate-disc-"))
        try:
            write(repo / "orphan" / "test_orphan.py", "x = 1\n")
            globbed = ci_gate.glob_suite_tests(repo)
            discovered = ci_gate.discover_all_test_files(repo)
            self.assertNotIn("orphan/test_orphan.py", globbed)
            self.assertIn("orphan/test_orphan.py", discovered)
            _, unaccounted, _, _ = ci_gate.classify_tests(
                discovered=discovered,
                globbed=globbed,
                exclude=set(),
                required=set(),
            )
            self.assertEqual(unaccounted, ["orphan/test_orphan.py"])
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    def test_extra_suite_preserves_experiment_order(self) -> None:
        tests = [
            "tools/test_ci_gate.py",
            "scripts/tests/v3/planning/schema.test.py",
            "experiments/v3/delegated-q-coupling-20260914/test_contract.py",
            "experiments/v3/recovery-ledger-20260914/test_ledger.py",
            "experiments/v3/new/test_added.py",
        ]
        extras = ci_gate.extra_suite_programs(tests)
        self.assertEqual(
            extras,
            [
                ("experiments/v3/recovery-ledger-20260914/test_ledger.py",),
                ("experiments/v3/delegated-q-coupling-20260914/test_contract.py",),
                ("experiments/v3/new/test_added.py",),
            ],
        )

    def test_m1_tests_are_required(self) -> None:
        self.assertEqual(len(ci_gate.M1_REQUIRED_TESTS), 17)
        required = set(ci_gate.REQUIRED_SUITE_TESTS | ci_gate.M1_REQUIRED_TESTS)
        run, _, _, missing = ci_gate.classify_tests(
            discovered=sorted(required | {"scripts/tests/v3/execution/another.test.py"}),
            globbed=sorted(
                (required - {"scripts/tests/v3/planning/schema.test.py"})
                | {"scripts/tests/v3/execution/another.test.py"}
            ),
            exclude=set(),
            required=required,
        )
        self.assertIn("scripts/tests/v3/execution/another.test.py", run)
        self.assertIn("scripts/tests/v3/planning/schema.test.py", missing)

    def test_venv_test_files_are_not_discovered(self) -> None:
        repo = Path(tempfile.mkdtemp(prefix="ci-gate-disc-"))
        try:
            write(repo / "tools" / "test_ok.py", "x = 1\n")
            write(repo / ".venv" / "lib" / "test_widget.py", "x = 1\n")
            write(repo / "venv" / "lib" / "test_other.py", "x = 1\n")
            discovered = ci_gate.discover_all_test_files(repo)
            self.assertEqual(discovered, ["tools/test_ok.py"])
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    def test_unittest_module_without_main_is_executed(self) -> None:
        repo = Path(tempfile.mkdtemp(prefix="ci-gate-disc-"))
        try:
            write(
                repo / "tools" / "test_added.py",
                "import unittest\n"
                "class Added(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n",
            )
            ci_gate.run_test_file("tools/test_added.py", root=repo)
            write(
                repo / "tools" / "test_added.py",
                "import unittest\n"
                "class Added(unittest.TestCase):\n"
                "    def test_fail(self):\n"
                "        self.fail('should run')\n",
            )
            with self.assertRaises(SystemExit) as ctx:
                ci_gate.run_test_file("tools/test_added.py", root=repo)
            self.assertIn("unittest", str(ctx.exception))
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    def test_script_entry_ignores_comment_mentions(self) -> None:
        repo = Path(tempfile.mkdtemp(prefix="ci-gate-disc-"))
        try:
            script = repo / "tools" / "test_script.py"
            write(script, "# if __name__ == \"__main__\":\nx = 1\n")
            self.assertFalse(ci_gate.has_script_entry(script))
            write(script, 'if __name__ == "__main__":\n    raise SystemExit(0)\n')
            self.assertTrue(ci_gate.has_script_entry(script))
            write(script, 'if (__name__ == "__main__"):\n    pass\n')
            self.assertTrue(ci_gate.has_script_entry(script))
            write(script, 'if "__main__" == __name__:\n    pass\n')
            self.assertTrue(ci_gate.has_script_entry(script))
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    def test_dotted_and_function_only_tests(self) -> None:
        repo = Path(tempfile.mkdtemp(prefix="ci-gate-disc-"))
        try:
            case = (
                "import unittest\n"
                "class A(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        pass\n"
            )
            write(repo / "scripts" / "tests" / "new.test.py", case)
            ci_gate.run_test_file("scripts/tests/new.test.py", root=repo)
            write(repo / "experiments" / "v3" / "hyphen-dir" / "test_added.py", case)
            ci_gate.run_test_file("experiments/v3/hyphen-dir/test_added.py", root=repo)
            write(repo / "tools" / "test_empty.py", "x = 1\n")
            with self.assertRaises(SystemExit):
                ci_gate.run_test_file("tools/test_empty.py", root=repo)
            write(repo / "tools" / "test_funcs.py", "def test_failure():\n    assert False\n")
            with self.assertRaises(SystemExit):
                ci_gate.run_test_file("tools/test_funcs.py", root=repo)
            write(
                repo / "tools" / "test_async.py",
                "async def test_failure():\n    assert False\n",
            )
            with self.assertRaises(SystemExit):
                ci_gate.run_test_file("tools/test_async.py", root=repo)
        finally:
            shutil.rmtree(repo, ignore_errors=True)


class StrictAreaTests(unittest.TestCase):
    """A green gate means the proofs of every STRICT area ran, not only that they were collected."""

    PASSING_GATE_TEST = (
        "import unittest\n"
        "class Gate(unittest.TestCase):\n"
        "    def test_ok(self):\n"
        "        pass\n"
    )
    ALL_SKIPPED = (
        "import unittest\n"
        "class Signed(unittest.TestCase):\n"
        "    @unittest.skip('the signing backend is not installed')\n"
        "    def test_signed(self):\n"
        "        pass\n"
        "    @unittest.skip('the signing backend is not installed')\n"
        "    def test_verified(self):\n"
        "        pass\n"
    )
    ONE_RUN_ONE_SKIPPED = (
        "import unittest\n"
        "class Signed(unittest.TestCase):\n"
        "    def test_runs(self):\n"
        "        pass\n"
        "    @unittest.skip('the signing backend is not installed')\n"
        "    def test_skipped(self):\n"
        "        pass\n"
    )
    AREA_FILE = "core/area_892/tests/test_signed.py"

    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory(prefix="ci-gate-strict-")
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name)

    def area(self, *prefixes: str, expected_skip=()):
        return ci_gate_area("area 892", prefixes, expected_skip)

    def run_gate(self, files: dict[str, str], areas, contract=()) -> str:
        """Run run_suite on a temporary repository; return what the gate printed.

        contract: the single-file programs the contract road hands the gate (none by default).
        The gate runs with CI_GATE_KEEP_GOING=0, so the first red step's own words end the
        run; how the STRICT check ends a keep-going run is tested on its own.
        """
        write(self.repo / "tools" / "test_ci_gate.py", self.PASSING_GATE_TEST)
        for rel, text in files.items():
            write(self.repo / rel, text)
        tests = sorted(["tools/test_ci_gate.py", *files])
        out = io.StringIO()
        environ = {k: v for k, v in os.environ.items() if not k.startswith("CI_GATE_")}
        environ["CI_GATE_KEEP_GOING"] = "0"
        with mock.patch.dict(os.environ, environ, clear=True), mock.patch.object(
            ci_gate, "ROOT", self.repo
        ), mock.patch.object(
            ci_gate, "STRICT_AREAS", areas, create=True
        ), mock.patch.object(ci_gate, "run_lightweight"), mock.patch.object(
            ci_gate, "byte_compile"
        ), mock.patch.object(ci_gate, "suite_test_files", return_value=tests), mock.patch.object(
            ci_gate, "contract_programs", return_value=list(contract)
        ), contextlib.redirect_stdout(out):
            try:
                ci_gate.run_suite()
            except SystemExit as exc:
                raise SystemExit(f"{exc}\n--- printed ---\n{out.getvalue()}") from None
        return out.getvalue()

    def test_t1_area_whose_tests_all_skipped_fails_naming_it(self) -> None:
        areas = (self.area("core/area_892/tests/"),)
        with self.assertRaises(SystemExit) as raised:
            self.run_gate({self.AREA_FILE: self.ALL_SKIPPED}, areas)
        words = str(raised.exception)
        self.assertIn("STRICT area 'area 892' ran no test", words)
        self.assertIn(self.AREA_FILE, words)
        self.assertIn("the signing backend is not installed", words)
        self.assertIn("What to do next", words)
        self.assertNotIn("CI_GATE_PASS", words)

    def test_t2_area_with_one_test_run_passes_and_says_how_many_ran(self) -> None:
        areas = (self.area("core/area_892/tests/"),)
        printed = self.run_gate({self.AREA_FILE: self.ONE_RUN_ONE_SKIPPED}, areas)
        self.assertIn("STRICT area 'area 892': 1 of 2 tests ran (1 skipped) in 1 file(s)", printed)
        self.assertIn("CI_GATE_PASS", printed)

    def test_t3_area_with_no_test_file_fails(self) -> None:
        areas = (self.area("core/area_892/tests/", "core/area_gone/tests/"),)
        with self.assertRaises(SystemExit) as raised:
            self.run_gate({self.AREA_FILE: self.ONE_RUN_ONE_SKIPPED}, areas)
        self.assertIn("STRICT area 'area 892' has no test file under core/area_gone/tests/", str(raised.exception))
        empty = (self.area("core/area_gone/tests/"),)
        with self.assertRaises(SystemExit) as raised:
            self.run_gate({"tools/test_other.py": self.PASSING_GATE_TEST}, empty)
        self.assertIn("has no test file under core/area_gone/tests/", str(raised.exception))

    def test_t4_area_file_the_gate_cannot_count_fails_naming_it(self) -> None:
        areas = (self.area("core/area_892/tests/"),)
        script = "core/area_892/tests/test_script.py"
        with self.assertRaises(SystemExit) as raised:
            self.run_gate(
                {
                    self.AREA_FILE: self.ONE_RUN_ONE_SKIPPED,
                    script: 'if __name__ == "__main__":\n    assert 1 + 1 == 2\n',
                },
                areas,
            )
        words = str(raised.exception)
        self.assertIn(script, words)
        self.assertIn("could not count", words)
        silent = "core/area_892/tests/test_exits.py"
        with self.assertRaises(SystemExit) as raised:
            self.run_gate(
                {
                    self.AREA_FILE: self.ONE_RUN_ONE_SKIPPED,
                    silent: "import os\nos._exit(0)\n",
                },
                areas,
            )
        words = str(raised.exception)
        self.assertIn(f"could not count the tests of {silent}", words)
        self.assertIn("wrote no counts", words)

    def counts_of(self, rel: str, text: str):
        write(self.repo / rel, text)
        return ci_gate.run_test_file(rel, root=self.repo, count=True)

    def test_t5_counts_come_from_the_runner_file_on_both_roads(self) -> None:
        counts = self.counts_of(
            "tools/test_cases.py",
            "import atexit, unittest\n"
            "atexit.register(print, '{\"collected\": 9, \"run\": 9, \"skipped\": 0, \"skipped_run\": 0, "
            "\"expected_failures\": 0, \"first_skip_reason\": \"\"}')\n"
            "print('{\"collected\": 7, \"run\": 7, \"skipped\": 0, \"skipped_run\": 0, "
            "\"expected_failures\": 0, \"first_skip_reason\": \"\"}')\n"
            "class Cases(unittest.TestCase):\n"
            "    def test_runs(self):\n"
            "        pass\n"
            "    @unittest.skip('no backend')\n"
            "    def test_skipped(self):\n"
            "        pass\n"
            "    @unittest.expectedFailure\n"
            "    def test_known(self):\n"
            "        self.fail('known')\n",
        )
        self.assertEqual(
            (counts.collected, counts.run, counts.skipped, counts.expected_failures, counts.executed),
            (3, 3, 1, 1, 2),
        )
        self.assertEqual(counts.first_skip_reason, "no backend")
        self.assertEqual(counts.error, "")
        counts = self.counts_of(
            "tools/test_functions.py",
            "import unittest\n"
            "def test_runs():\n"
            "    pass\n"
            "def test_skipped():\n"
            "    raise unittest.SkipTest('no device')\n",
        )
        self.assertEqual((counts.collected, counts.run, counts.skipped, counts.executed), (2, 2, 1, 1))
        self.assertEqual(counts.first_skip_reason, "no device")
        counts = self.counts_of(
            "tools/test_class_skip.py",
            "import unittest\n"
            "class Whole(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls):\n"
            "        raise unittest.SkipTest('no service manager')\n"
            "    def test_a(self):\n"
            "        pass\n"
            "    def test_b(self):\n"
            "        pass\n",
        )
        self.assertEqual((counts.collected, counts.skipped, counts.executed), (2, 1, 0))
        self.assertEqual(counts.first_skip_reason, "no service manager")
        counts = self.counts_of(
            "tools/test_scripted.py",
            "from __future__ import annotations\n"
            "import dataclasses, unittest\n"
            "@dataclasses.dataclass\n"
            "class Row:\n"
            "    name: str\n"
            "class Scripted(unittest.TestCase):\n"
            "    def test_runs(self):\n"
            "        pass\n"
            'if __name__ == "__main__":\n'
            "    raise SystemExit(3)\n",
        )
        self.assertEqual((counts.collected, counts.executed), (1, 1))

    def test_t5_a_core_file_is_counted_under_its_module_name(self) -> None:
        write(self.repo / "core" / "pkg_892" / "__init__.py", "")
        write(self.repo / "core" / "pkg_892" / "tests" / "__init__.py", "")
        rel = "core/pkg_892/tests/test_spawn.py"
        self.assertEqual(ci_gate.counted_module_name(rel, self.repo), "pkg_892.tests.test_spawn")
        self.assertEqual(ci_gate.counted_module_name("tools/test_spawn.py", self.repo), "")
        self.assertEqual(ci_gate.counted_module_name("core/loose/test_spawn.py", self.repo), "")
        counts = self.counts_of(
            rel,
            "import multiprocessing, os, tempfile, unittest\n"
            "def mark(path):\n"
            "    open(path, 'w').close()\n"
            "class Spawned(unittest.TestCase):\n"
            "    def test_a_spawned_child_imports_this_module(self):\n"
            "        with tempfile.TemporaryDirectory() as scratch:\n"
            "            path = os.path.join(scratch, 'mark')\n"
            "            child = multiprocessing.get_context('spawn').Process(target=mark, args=(path,))\n"
            "            child.start()\n"
            "            child.join(120)\n"
            "            if child.exitcode is None:\n"
            "                child.kill()\n"
            "                child.join()\n"
            "            self.assertEqual(child.exitcode, 0)\n"
            "            self.assertTrue(os.path.exists(path))\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n",
        )
        self.assertEqual((counts.collected, counts.executed, counts.error), (1, 1, ""))

    def test_t6_area_expected_to_skip_on_this_platform_passes_and_says_so(self) -> None:
        areas = (self.area("core/area_892/tests/", expected_skip=((sys.platform, "needs a host with the backend"),)),)
        printed = self.run_gate({self.AREA_FILE: self.ALL_SKIPPED}, areas)
        self.assertIn(
            f"STRICT area 'area 892' skipped whole on {sys.platform}, as STRICT_AREAS expects there: "
            "needs a host with the backend",
            printed,
        )
        self.assertIn("CI_GATE_PASS", printed)
        other = "linux" if sys.platform != "linux" else "win32"
        areas = (self.area("core/area_892/tests/", expected_skip=((other, "elsewhere only"),)),)
        with self.assertRaises(SystemExit):
            self.run_gate({self.AREA_FILE: self.ALL_SKIPPED}, areas)

    def test_t7_every_strict_prefix_has_a_test_file_in_the_tree(self) -> None:
        run = ci_gate.assert_tests_accounted()
        names = [area.name for area in ci_gate.STRICT_AREAS]
        self.assertTrue(names)
        self.assertEqual(len(names), len(set(names)))
        platforms = {"linux", "win32", "darwin"}
        for area in ci_gate.STRICT_AREAS:
            self.assertTrue(area.prefixes, area.name)
            for prefix in area.prefixes:
                with self.subTest(area=area.name, prefix=prefix):
                    self.assertFalse(prefix.startswith("/") or "\\" in prefix or ".." in prefix.split("/"))
                    self.assertTrue(prefix.endswith("/") or prefix.endswith(".py"))
                    under = [path for path in run if (path.startswith(prefix) if prefix.endswith("/") else path == prefix)]
                    self.assertTrue(under, f"no test file under {prefix}")
            for platform, reason in area.expected_skip:
                self.assertIn(platform, platforms, area.name)
                self.assertTrue(reason.strip(), area.name)

    FAILING = (
        "import unittest\n"
        "class Signed(unittest.TestCase):\n"
        "    def test_fails(self):\n"
        "        self.fail('the signature did not verify')\n"
    )
    COUNTS_LINE = {
        "collected": 2, "run": 2, "skipped": 1, "skipped_run": 1,
        "expected_failures": 0, "first_skip_reason": "no backend",
    }

    def counts_file(self, data) -> Path:
        path = self.repo / "counts.json"
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            text = data if isinstance(data, str) else json.dumps(data) + "\n"
            path.write_bytes(text.encode("utf-8"))
        return path

    def core_package(self) -> None:
        write(self.repo / "core" / "pkg_892" / "__init__.py", "")
        write(self.repo / "core" / "pkg_892" / "tests" / "__init__.py", "")

    def test_k1_the_runner_refuses_a_module_name_that_loads_another_file(self) -> None:
        self.core_package()
        named = "core/pkg_892/tests/test_named.py"
        write(self.repo / named, self.ONE_RUN_ONE_SKIPPED)
        write(self.repo / "core" / "pkg_892" / "tests" / "test_other.py", self.PASSING_GATE_TEST)
        counts_path = self.repo / "counts.json"
        env = dict(os.environ, PYTHONPATH=str(self.repo / "core"))
        result = subprocess.run(
            [
                sys.executable, "-X", "utf8", "-B", "-c", ci_gate.UNITTEST_FILE_RUNNER,
                named, str(counts_path), "pkg_892.tests.test_other",
            ],
            cwd=self.repo, env=env, capture_output=True, text=True,
            timeout=ci_gate.RUN_TIMEOUT, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pkg_892.tests.test_other loads", result.stderr)
        self.assertFalse(counts_path.exists())
        # Through the gate: a package of the same name at the repository root comes first.
        write(self.repo / "pkg_892" / "__init__.py", "")
        write(self.repo / "pkg_892" / "tests" / "__init__.py", "")
        write(self.repo / "pkg_892" / "tests" / "test_named.py", self.PASSING_GATE_TEST)
        with self.assertRaises(SystemExit) as raised:
            ci_gate.run_test_file(named, root=self.repo, count=True)
        self.assertIn(f"gate failed: unittest {named}", str(raised.exception))

    def test_k1_a_counts_file_longer_than_its_limit_is_refused(self) -> None:
        line = json.dumps(self.COUNTS_LINE)
        self.assertEqual(ci_gate.read_counts(self.counts_file(line + "\n")).error, "")
        padded = line + " " * ci_gate.COUNTS_FILE_MAX_BYTES + "\n"
        counts = ci_gate.read_counts(self.counts_file(padded))
        self.assertIn("longer than COUNTS_FILE_MAX_BYTES", counts.error)
        self.assertEqual((counts.collected, counts.executed), (0, 0))

    def test_k1_a_count_that_is_not_a_non_negative_whole_number_is_refused(self) -> None:
        self.assertEqual(ci_gate.read_counts(self.counts_file(self.COUNTS_LINE)).error, "")
        for key in ci_gate.COUNT_FIELDS:
            for bad in (True, False, -1, 1.0, "1", None):
                with self.subTest(key=key, value=bad):
                    counts = ci_gate.read_counts(self.counts_file({**self.COUNTS_LINE, key: bad}))
                    self.assertIn("lacks one of the counts", counts.error)
            with self.subTest(key=key, value="missing"):
                data = {name: value for name, value in self.COUNTS_LINE.items() if name != key}
                self.assertIn("lacks one of the counts", ci_gate.read_counts(self.counts_file(data)).error)

    def test_k1_a_whole_class_skipped_beside_a_class_that_ran_says_one_ran(self) -> None:
        text = (
            "import unittest\n"
            "class Whole(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls):\n"
            "        raise unittest.SkipTest('no service manager')\n"
            "    def test_a(self):\n"
            "        pass\n"
            "    def test_b(self):\n"
            "        pass\n"
            "class Ran(unittest.TestCase):\n"
            "    def test_runs(self):\n"
            "        pass\n"
        )
        areas = (self.area("core/area_892/tests/"),)
        printed = self.run_gate({self.AREA_FILE: text}, areas)
        self.assertIn("STRICT area 'area 892': 1 of 3 tests ran (1 skipped) in 1 file(s)", printed)
        counts = ci_gate.run_test_file(self.AREA_FILE, root=self.repo, count=True)
        self.assertEqual(
            (counts.collected, counts.run, counts.skipped, counts.skipped_run, counts.executed),
            (3, 1, 1, 0, 1),
        )

    def test_k1_a_counts_file_that_cannot_be_read_or_holds_no_counts_is_refused(self) -> None:
        folder = self.repo / "counts.json"
        folder.mkdir()
        self.assertIn("could not be read", ci_gate.read_counts(folder).error)
        folder.rmdir()
        for raw, words in (
            (b"not json\n", "is not one JSON line"),
            (b"\xff\xfe{}\n", "is not one JSON line"),
            (b"[1, 2]\n", "lacks one of the counts"),
            (b'"counts"\n', "lacks one of the counts"),
        ):
            with self.subTest(raw=raw):
                self.assertIn(words, ci_gate.read_counts(self.counts_file(raw)).error)

    def test_k1_a_long_skip_reason_is_cut_to_its_named_length(self) -> None:
        reason = "r" * (ci_gate.SKIP_REASON_MAX_CHARS * 3)
        counts = ci_gate.read_counts(self.counts_file({**self.COUNTS_LINE, "first_skip_reason": reason}))
        self.assertEqual(counts.first_skip_reason, "r" * ci_gate.SKIP_REASON_MAX_CHARS)

    def test_k1_a_first_skip_reason_that_is_not_text_is_read_as_text(self) -> None:
        for value, text in ((7, "7"), (None, "None"), (["no", "backend"], "['no', 'backend']")):
            with self.subTest(value=value):
                counts = ci_gate.read_counts(self.counts_file({**self.COUNTS_LINE, "first_skip_reason": value}))
                self.assertEqual((counts.error, counts.first_skip_reason), ("", text))

    def test_k1_a_failing_test_of_a_strict_area_fails_the_gate(self) -> None:
        areas = (self.area("core/area_892/tests/"),)
        with self.assertRaises(SystemExit) as raised:
            self.run_gate({self.AREA_FILE: self.FAILING}, areas)
        words = str(raised.exception)
        self.assertIn(f"gate failed: unittest {self.AREA_FILE} (exit 1)", words)
        self.assertNotIn("CI_GATE_PASS", words)

    def test_k1_only_a_file_inside_core_packages_gets_a_module_name(self) -> None:
        self.core_package()
        write(self.repo / "core" / "pkg_892" / "deep" / "test_deep.py", "")
        cases = {
            "core/pkg_892/tests/test_spawn.py": "pkg_892.tests.test_spawn",
            "other/pkg_892/tests/test_spawn.py": "",
            "core/test_top.py": "",
            "core/pkg_892/tests/test-dash.py": "",
            "core/pkg_892/tests/test_spawn_py": "",
            "core/pkg_892/deep/test_deep.py": "",
        }
        for rel, name in cases.items():
            with self.subTest(rel=rel):
                self.assertEqual(ci_gate.counted_module_name(rel, self.repo), name)

    def test_k1_a_strict_file_the_counter_never_saw_fails_with_one_reason(self) -> None:
        areas = (self.area("core/area_892/tests/"),)
        failures, report = ci_gate.check_strict_areas([self.AREA_FILE], {}, platform="linux", areas=areas)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("did not run it through the counting runner", failures[0])
        self.assertEqual(report, [])
        uncounted = {self.AREA_FILE: ci_gate.FileCounts(error="it wrote no counts")}
        failures, report = ci_gate.check_strict_areas([self.AREA_FILE], uncounted, platform="linux", areas=areas)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn(f"could not count the tests of {self.AREA_FILE}: it wrote no counts", failures[0])
        self.assertNotIn("ran no test", failures[0])

    def test_k1_an_area_with_no_test_file_fails_with_one_reason(self) -> None:
        areas = (self.area("core/area_gone/tests/"),)
        failures, report = ci_gate.check_strict_areas(["tools/test_other.py"], {}, platform="linux", areas=areas)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("has no test file under core/area_gone/tests/", failures[0])
        self.assertEqual(report, [])

    def test_k1_each_counted_file_gets_a_counts_file_of_its_own(self) -> None:
        areas = (self.area("core/area_892/tests/"),)
        silent = "core/area_892/tests/test_zz_exits.py"
        with self.assertRaises(SystemExit) as raised:
            self.run_gate({self.AREA_FILE: self.ONE_RUN_ONE_SKIPPED, silent: "import os\nos._exit(0)\n"}, areas)
        self.assertIn(f"could not count the tests of {silent}: it wrote no counts", str(raised.exception))

    def test_k1_skipped_subtests_of_one_file_cannot_cancel_the_tests_another_file_ran(self) -> None:
        two_ran = (
            "import unittest\n"
            "class Ran(unittest.TestCase):\n"
            "    def test_a(self):\n"
            "        pass\n"
            "    def test_b(self):\n"
            "        pass\n"
        )
        three_skipped_subtests = (
            "import unittest\n"
            "class Cases(unittest.TestCase):\n"
            "    def test_three_cases(self):\n"
            "        for case in range(3):\n"
            "            with self.subTest(case=case):\n"
            "                self.skipTest('no service manager')\n"
        )
        ran_file = "core/area_892/tests/test_a_ran.py"
        subtests_file = "core/area_892/tests/test_b_subtests.py"
        areas = (self.area("core/area_892/tests/"),)
        printed = self.run_gate({ran_file: two_ran, subtests_file: three_skipped_subtests}, areas)
        self.assertIn("STRICT area 'area 892': 2 of 3 tests ran (3 skipped) in 2 file(s)", printed)
        counts = ci_gate.run_test_file(subtests_file, root=self.repo, count=True)
        self.assertEqual(
            (counts.collected, counts.run, counts.skipped, counts.skipped_run, counts.executed),
            (1, 1, 3, 1, 0),
        )

    # Seconds the counted road is handed for a file that never ends, in the time-limit test.
    HANG_LIMIT_SECONDS = 2
    # Seconds the time-limit test waits past that limit before it calls the limit lost.
    HANG_GRACE_SECONDS = 20

    def test_k1_a_counted_file_that_never_ends_is_ended_at_its_limit_and_fails_the_gate(self) -> None:
        pid_file = self.repo / "never_ends.pid"
        never_ends = (
            "import os, time, unittest\n"
            "class Hangs(unittest.TestCase):\n"
            "    def test_never_ends(self):\n"
            f"        with open({str(pid_file)!r}, 'w') as handle:\n"
            "            handle.write(str(os.getpid()))\n"
            "        while True:\n"
            "            time.sleep(1)\n"
        )
        write(self.repo / self.AREA_FILE, never_ends)
        for count in (True, False):
            with self.subTest(counted=count):
                pid_file.unlink(missing_ok=True)
                outcome: dict[str, object] = {}

                def gate() -> None:
                    try:
                        ci_gate.run_test_file(
                            self.AREA_FILE, root=self.repo, timeout=self.HANG_LIMIT_SECONDS, count=count
                        )
                    except BaseException as exc:  # the gate's failure is what this test reads
                        outcome["error"] = exc

                thread = threading.Thread(target=gate, daemon=True)
                with contextlib.redirect_stdout(io.StringIO()):
                    thread.start()
                    thread.join(self.HANG_LIMIT_SECONDS + self.HANG_GRACE_SECONDS)
                    if thread.is_alive():
                        if pid_file.exists():
                            os.kill(int(pid_file.read_text()), signal.SIGTERM)
                        thread.join(self.HANG_GRACE_SECONDS)
                        self.fail("the gate did not end a test file that never ends at its time limit")
                error = outcome.get("error")
                self.assertIsInstance(error, SystemExit, repr(error))
                words = str(error)
                self.assertIn(
                    f"gate failed: unittest {self.AREA_FILE} did not end within "
                    f"{self.HANG_LIMIT_SECONDS} seconds and was stopped",
                    words,
                )
                self.assertIn("RUN_TIMEOUT", words)
                self.assertTrue(pid_file.exists(), "the file never started")
                if os.name == "posix":
                    with self.assertRaises(ProcessLookupError):
                        os.kill(int(pid_file.read_text()), 0)

    def test_k1_the_counts_file_is_never_read_past_its_limit(self) -> None:
        # The seam: read_counts opens the file through the name `open` of the gate module.
        asked: list[object] = []
        given: list[int] = []
        real_open = open

        class Watched:
            def __init__(self, handle) -> None:
                self.handle = handle

            def __enter__(self):
                return self

            def __exit__(self, *exc) -> None:
                self.handle.close()

            def read(self, size=-1):
                asked.append(size)
                data = self.handle.read(size)
                given.append(len(data))
                return data

        def watched_open(*args, **kwargs):
            return Watched(real_open(*args, **kwargs))

        limit = ci_gate.COUNTS_FILE_MAX_BYTES
        line = json.dumps(self.COUNTS_LINE)
        huge = self.counts_file(line + " " * (limit * 16) + "\n")
        self.assertGreater(huge.stat().st_size, limit * 16)
        with mock.patch.object(ci_gate, "open", watched_open, create=True):
            counts = ci_gate.read_counts(huge)
        self.assertIn("longer than COUNTS_FILE_MAX_BYTES", counts.error)
        self.assertTrue(asked, "the counts file was not read through the seam")
        self.assertLessEqual(sum(given), limit + 1)
        for size in asked:
            self.assertIsInstance(size, int)
            self.assertTrue(0 <= size <= limit + 1, size)
        asked.clear()
        given.clear()
        with mock.patch.object(ci_gate, "open", watched_open, create=True):
            counts = ci_gate.read_counts(self.counts_file(line + "\n"))
        self.assertEqual((counts.error, counts.collected, counts.executed), ("", 2, 1))
        self.assertLessEqual(sum(given), limit + 1)

    def test_k1_a_file_entry_of_the_table_takes_that_file_only(self) -> None:
        entry = "core/area_892/tests/test_signed.py"
        tests = [entry, "core/area_892/tests/test_signed.py/test_inner.py", "core/area_892/tests/test_signed_more.py"]
        areas = (self.area(entry), self.area_named("folder 892", "core/area_892/tests/"))
        files = ci_gate.strict_area_files(tests, areas)
        self.assertEqual(files["area 892"], [entry])
        self.assertEqual(files["folder 892"], tests)

    def area_named(self, name: str, *prefixes: str):
        return ci_gate_area(name, prefixes, ())

    def test_k1_a_strict_file_on_the_road_of_the_contract_programs_is_counted(self) -> None:
        rel = f"scripts/tests/v3/{ci_gate.M1_AREAS[0]}/test_strict_892.py"
        self.assertNotIn((rel,), ci_gate.extra_suite_programs(["tools/test_ci_gate.py", rel]))
        areas = (self.area(rel),)
        printed = self.run_gate({rel: self.ONE_RUN_ONE_SKIPPED}, areas, contract=[(rel,)])
        self.assertIn(f"RUN unittest {rel} (counted: STRICT area)", printed)
        self.assertIn("STRICT area 'area 892': 1 of 2 tests ran (1 skipped) in 1 file(s)", printed)
        self.assertIn("CI_GATE_PASS", printed)

    def test_k1_a_counts_file_of_exactly_its_limit_is_read_and_one_byte_more_is_refused(self) -> None:
        limit = ci_gate.COUNTS_FILE_MAX_BYTES
        line = json.dumps(self.COUNTS_LINE)
        exact = line + " " * (limit - len(line) - 1) + "\n"
        self.assertEqual(len(exact.encode("utf-8")), limit)
        exact_path = self.counts_file(exact)
        self.assertEqual(len(exact_path.read_bytes()), limit)
        counts = ci_gate.read_counts(exact_path)
        self.assertEqual((counts.error, counts.collected, counts.run, counts.executed), ("", 2, 2, 1))
        one_more = line + " " * (limit - len(line)) + "\n"
        self.assertEqual(len(one_more.encode("utf-8")), limit + 1)
        one_more_path = self.counts_file(one_more)
        self.assertEqual(len(one_more_path.read_bytes()), limit + 1)
        counts = ci_gate.read_counts(one_more_path)
        self.assertIn(f"longer than COUNTS_FILE_MAX_BYTES ({limit} bytes)", counts.error)
        self.assertEqual((counts.collected, counts.executed), (0, 0))

    def test_k1_a_file_entry_whose_file_is_gone_fails_though_a_longer_name_begins_with_it(self) -> None:
        longer = f"{self.AREA_FILE}.orig.py"
        areas = (self.area(self.AREA_FILE),)
        failures, report = ci_gate.check_strict_areas([longer], {}, platform="linux", areas=areas)
        self.assertEqual(len(failures), 1, failures)
        self.assertIn(f"STRICT area 'area 892' has no test file under {self.AREA_FILE}, so", failures[0])
        self.assertEqual(report, [])
        with self.assertRaises(SystemExit) as raised:
            self.run_gate({longer: self.ONE_RUN_ONE_SKIPPED}, areas)
        words = str(raised.exception)
        self.assertIn(f"has no test file under {self.AREA_FILE}, so", words)
        self.assertNotIn("CI_GATE_PASS", words)

    def test_k1_a_counted_file_whose_tests_were_collected_but_none_ran_fails_with_its_exit(self) -> None:
        cases = {
            "setUpModule": (
                "import unittest\n"
                "def setUpModule():\n"
                "    raise RuntimeError('the module could not be set up')\n"
                "class Signed(unittest.TestCase):\n"
                "    def test_a(self):\n"
                "        pass\n"
                "    def test_b(self):\n"
                "        pass\n"
            ),
            "setUpClass": (
                "import unittest\n"
                "class Signed(unittest.TestCase):\n"
                "    @classmethod\n"
                "    def setUpClass(cls):\n"
                "        raise RuntimeError('the class could not be set up')\n"
                "    def test_a(self):\n"
                "        pass\n"
                "    def test_b(self):\n"
                "        pass\n"
            ),
        }
        for name, text in cases.items():
            with self.subTest(failing=name):
                write(self.repo / self.AREA_FILE, text)
                with contextlib.redirect_stdout(io.StringIO()):
                    with self.assertRaises(SystemExit) as raised:
                        ci_gate.run_test_file(self.AREA_FILE, root=self.repo, count=True)
                words = str(raised.exception)
                self.assertEqual(words, f"gate failed: unittest {self.AREA_FILE} (exit 1)")
                self.assertNotIn("could not count", words)

    def test_k1_the_failure_words_repeat_the_first_of_two_skip_reasons(self) -> None:
        two_reasons = (
            "import unittest\n"
            "class Signed(unittest.TestCase):\n"
            "    @unittest.skip('the first reason: no signing backend')\n"
            "    def test_a(self):\n"
            "        pass\n"
            "    @unittest.skip('the second reason: no service manager')\n"
            "    def test_b(self):\n"
            "        pass\n"
        )
        areas = (self.area("core/area_892/tests/"),)
        with self.assertRaises(SystemExit) as raised:
            self.run_gate({self.AREA_FILE: two_reasons}, areas)
        words = str(raised.exception)
        self.assertIn(f"{self.AREA_FILE}: 2 collected, 2 run, 2 skipped; first skip reason: the first reason", words)
        self.assertNotIn("the second reason", words)

    def test_k1_the_details_of_an_area_that_ran_nothing_give_collected_run_and_skipped_each_in_its_place(
        self,
    ) -> None:
        # A class skipped whole (three tests collected, none started) and one test that skips
        # itself: 4 collected, 1 run, 2 skipped, 0 ran; the three numbers differ.
        text = (
            "import unittest\n"
            "class AWhole(unittest.TestCase):\n"
            "    @classmethod\n"
            "    def setUpClass(cls):\n"
            "        raise unittest.SkipTest('no service manager')\n"
            "    def test_a(self):\n"
            "        pass\n"
            "    def test_b(self):\n"
            "        pass\n"
            "    def test_c(self):\n"
            "        pass\n"
            "class BOne(unittest.TestCase):\n"
            "    def test_d(self):\n"
            "        self.skipTest('no device')\n"
        )
        areas = (self.area("core/area_892/tests/"),)
        with self.assertRaises(SystemExit) as raised:
            self.run_gate({self.AREA_FILE: text}, areas)
        words = str(raised.exception)
        self.assertIn("STRICT area 'area 892' ran no test on", words)
        self.assertIn(
            f"\n  {self.AREA_FILE}: 4 collected, 1 run, 2 skipped; first skip reason: no service manager\n",
            words,
        )

    def test_k1_the_shipped_figures_of_the_count_are_the_named_ones(self) -> None:
        self.assertEqual(ci_gate.COUNTS_FILE_MAX_BYTES, 65536)
        self.assertEqual(ci_gate.SKIP_REASON_MAX_CHARS, 300)

    def inline_runner(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-c", ci_gate.UNITTEST_FILE_RUNNER, *args],
            cwd=self.repo, capture_output=True, text=True, timeout=ci_gate.RUN_TIMEOUT, check=False,
        )

    def test_k1_the_runner_given_only_a_counts_path_counts_the_file_by_its_path(self) -> None:
        rel = "tools/test_by_path.py"
        write(self.repo / rel, self.ONE_RUN_ONE_SKIPPED)
        counts_path = self.repo / "counts.json"
        result = self.inline_runner(rel, str(counts_path))
        self.assertEqual(result.returncode, 0, result.stderr)
        counts = ci_gate.read_counts(counts_path)
        self.assertEqual(
            (counts.error, counts.collected, counts.run, counts.skipped, counts.skipped_run,
             counts.expected_failures, counts.first_skip_reason),
            ("", 2, 2, 1, 1, 0, "the signing backend is not installed"),
        )

    def test_k1_the_runner_writes_counts_of_zero_for_a_file_with_no_test(self) -> None:
        rel = "tools/test_nothing.py"
        write(self.repo / rel, "VALUE = 1\n")
        counts_path = self.repo / "counts.json"
        result = self.inline_runner(rel, str(counts_path), "")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no unittest tests collected", result.stderr)
        self.assertEqual(
            json.loads(counts_path.read_text(encoding="utf-8")),
            {"collected": 0, "run": 0, "skipped": 0, "skipped_run": 0, "expected_failures": 0, "first_skip_reason": ""},
        )

    def test_k1_the_runner_refusal_names_the_module_the_file_it_loads_and_the_file_asked_for(self) -> None:
        self.core_package()
        named = "core/pkg_892/tests/test_named.py"
        other = self.repo / "core" / "pkg_892" / "tests" / "test_other.py"
        write(self.repo / named, self.ONE_RUN_ONE_SKIPPED)
        write(other, self.PASSING_GATE_TEST)
        counts_path = self.repo / "counts.json"
        result = subprocess.run(
            [
                sys.executable, "-X", "utf8", "-B", "-c", ci_gate.UNITTEST_FILE_RUNNER,
                named, str(counts_path), "pkg_892.tests.test_other",
            ],
            cwd=self.repo, env=dict(os.environ, PYTHONPATH=str(self.repo / "core")),
            capture_output=True, text=True, timeout=ci_gate.RUN_TIMEOUT, check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        last = result.stderr.strip().splitlines()[-1]
        self.assertEqual(last, f"pkg_892.tests.test_other loads {other}, not {named}")

    def test_k1_a_file_outside_the_areas_is_not_put_in_the_module_table(self) -> None:
        # The plain road loads a file as it did before the count: not registered in sys.modules.
        rel = "tools/test_plain.py"
        write(
            self.repo / rel,
            "import sys, unittest\n"
            "class Plain(unittest.TestCase):\n"
            "    def test_not_registered(self):\n"
            "        self.assertNotIn('gate_test_module', sys.modules)\n",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(ci_gate.run_test_file(rel, root=self.repo))

    def test_k1_a_script_outside_the_areas_still_runs_by_its_own_entry_point(self) -> None:
        rel = "tools/test_own_entry.py"
        write(
            self.repo / rel,
            "import unittest\n"
            "class Passes(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        pass\n"
            'if __name__ == "__main__":\n'
            "    raise SystemExit(3)\n",
        )
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            with self.assertRaises(SystemExit) as raised:
                ci_gate.run_test_file(rel, root=self.repo)
        self.assertEqual(str(raised.exception), f"gate failed: {rel} (exit 3)")
        self.assertEqual(printed.getvalue(), f"RUN {rel}\n")

    def test_k1_the_gate_runs_a_script_outside_every_area_by_its_own_entry_point(self) -> None:
        rel = "tools/test_own_entry.py"
        areas = (self.area("core/area_892/tests/"),)
        files = {
            self.AREA_FILE: self.ONE_RUN_ONE_SKIPPED,
            rel: (
                "import unittest\n"
                "class Passes(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        pass\n"
                'if __name__ == "__main__":\n'
                "    raise SystemExit(3)\n"
            ),
        }
        with self.assertRaises(SystemExit) as raised:
            self.run_gate(files, areas)
        words, _, printed = str(raised.exception).partition("\n--- printed ---\n")
        self.assertEqual(words, f"gate failed: {rel} (exit 3)")
        lines = printed.splitlines()
        self.assertIn(f"RUN unittest {self.AREA_FILE} (counted: STRICT area)", lines)
        self.assertEqual([line for line in lines if rel in line], [f"RUN {rel}"])
        self.assertNotIn("CI_GATE_PASS", printed)

    # A file that ends within its limit: how long its one test runs, and the limit the test
    # hands the gate, in seconds.
    SLOW_FILE_SECONDS = 3
    SLOW_FILE_LIMIT_SECONDS = 60

    def run_driver(self, code: str, *args: str) -> subprocess.CompletedProcess:
        """Run the gate's module in a child whose output and errors share one pipe, as a job's log does."""
        driver = f"import sys\nsys.path.insert(0, {str(HERE)!r})\nimport ci_gate\nfrom pathlib import Path\n{code}"
        return subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-c", driver, *args],
            cwd=self.repo,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=ci_gate.RUN_TIMEOUT,
        )

    def test_k1_the_run_line_of_each_road_reaches_the_log_before_what_the_file_prints(self) -> None:
        rel = "tools/test_says_892.py"
        write(
            self.repo / rel,
            "import unittest\n"
            "print('OUTPUT OF THE FILE 892', flush=True)\n"
            "class Passes(unittest.TestCase):\n"
            "    def test_ok(self):\n"
            "        pass\n",
        )
        code = "ci_gate.run_test_file(sys.argv[1], root=Path(sys.argv[2]), count=sys.argv[3] == 'counted')\n"
        for road, run_line in (
            ("plain", f"RUN unittest {rel}"),
            ("counted", f"RUN unittest {rel} (counted: STRICT area)"),
        ):
            with self.subTest(road=road):
                done = self.run_driver(code, rel, str(self.repo), road)
                self.assertEqual(done.returncode, 0, done.stdout)
                lines = done.stdout.splitlines()
                self.assertIn(run_line, lines, done.stdout)
                self.assertIn("OUTPUT OF THE FILE 892", lines, done.stdout)
                self.assertLess(lines.index(run_line), lines.index("OUTPUT OF THE FILE 892"), done.stdout)

    def test_k1_the_area_report_reaches_the_log_before_the_failure_words(self) -> None:
        code = (
            "ran = ci_gate.StrictArea('area that ran 892', ('core/ran_892/tests/',))\n"
            "skipped = ci_gate.StrictArea('area that skipped 892', ('core/skipped_892/tests/',))\n"
            "ci_gate.STRICT_AREAS = (ran, skipped)\n"
            "tests = ['core/ran_892/tests/test_a.py', 'core/skipped_892/tests/test_b.py']\n"
            "counts = {\n"
            "    tests[0]: ci_gate.FileCounts(collected=1, run=1),\n"
            "    tests[1]: ci_gate.FileCounts(collected=1, run=1, skipped=1, skipped_run=1),\n"
            "}\n"
            "ci_gate.strict_area_check(tests, counts)\n"
        )
        done = self.run_driver(code)
        self.assertEqual(done.returncode, 1, done.stdout)
        lines = done.stdout.splitlines()
        report = [
            index
            for index, line in enumerate(lines)
            if line.startswith("STRICT area 'area that ran 892': 1 of 1 tests ran (0 skipped) in 1 file(s) on ")
        ]
        self.assertEqual(len(report), 1, done.stdout)
        self.assertIn("gate failed: STRICT area check", lines, done.stdout)
        self.assertLess(report[0], lines.index("gate failed: STRICT area check"), done.stdout)

    def test_k1_a_file_that_ends_within_its_limit_passes_on_both_roads(self) -> None:
        rel = "tools/test_slow_892.py"
        write(
            self.repo / rel,
            "import time, unittest\n"
            "class Slow(unittest.TestCase):\n"
            "    def test_slow(self):\n"
            f"        time.sleep({self.SLOW_FILE_SECONDS})\n",
        )
        for count in (False, True):
            with self.subTest(count=count):
                with contextlib.redirect_stdout(io.StringIO()):
                    counted = ci_gate.run_test_file(
                        rel, root=self.repo, timeout=self.SLOW_FILE_LIMIT_SECONDS, count=count
                    )
                if count:
                    self.assertEqual((counted.collected, counted.run, counted.skipped), (1, 1, 0))
                else:
                    self.assertIsNone(counted)

    def test_k1_the_could_not_count_words_name_the_file_and_its_exit_each_in_its_place(self) -> None:
        rel = "core/area_892/tests/test_script.py"
        write(self.repo / rel, 'if __name__ == "__main__":\n    assert 1 + 1 == 2\n')
        with contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                ci_gate.run_test_file(rel, root=self.repo, count=True)
        self.assertTrue(
            str(raised.exception).startswith(
                f"gate failed: {rel} is a test file of a STRICT area and the gate could not count it: "
                "no unittest test was collected from it (exit 1). "
            ),
            str(raised.exception),
        )

    def test_k1_a_file_directly_in_a_core_package_gets_a_module_name(self) -> None:
        self.core_package()
        self.assertEqual(ci_gate.counted_module_name("core/pkg_892/test_direct.py", self.repo), "pkg_892.test_direct")
        # A folder under core/ that is not a package, holding one that is: no module name.
        write(self.repo / "core" / "loose_892" / "tests" / "__init__.py", "")
        self.assertEqual(ci_gate.counted_module_name("core/loose_892/tests/test_x.py", self.repo), "")

    def test_k1_the_area_check_judges_the_platform_it_is_handed(self) -> None:
        other = "win32" if sys.platform != "win32" else "linux"
        areas = (self.area(self.AREA_FILE, expected_skip=((other, "needs another host"),)),)
        skipped = {self.AREA_FILE: ci_gate.FileCounts(collected=2, run=2, skipped=2, skipped_run=2)}
        failures, report = ci_gate.check_strict_areas([self.AREA_FILE], skipped, platform=other, areas=areas)
        self.assertEqual(failures, [])
        self.assertEqual(
            report,
            [
                f"STRICT area 'area 892' skipped whole on {other}, as STRICT_AREAS expects there: needs another host\n"
                f"  {self.AREA_FILE}: 2 collected, 2 run, 2 skipped; first skip reason: none given"
            ],
        )
        ran = {self.AREA_FILE: ci_gate.FileCounts(collected=2, run=2, skipped=1, skipped_run=1)}
        failures, report = ci_gate.check_strict_areas([self.AREA_FILE], ran, platform=other, areas=areas)
        self.assertEqual(report, [f"STRICT area 'area 892': 1 of 2 tests ran (1 skipped) in 1 file(s) on {other}"])

    def test_k1_the_words_for_an_uncounted_file_name_the_area_the_file_and_why_each_in_its_place(self) -> None:
        areas = (self.area("core/area_892/tests/"),)
        uncounted = {self.AREA_FILE: ci_gate.FileCounts(error="it wrote no counts")}
        failures, _ = ci_gate.check_strict_areas([self.AREA_FILE], uncounted, platform="linux", areas=areas)
        self.assertEqual(
            failures,
            [
                f"STRICT area 'area 892': the gate could not count the tests of {self.AREA_FILE}: it wrote no "
                "counts. Every test file of a STRICT area must report how many of its tests ran."
            ],
        )

    def test_k1_the_words_for_an_area_that_ran_nothing_name_the_platform_and_the_number_of_files(self) -> None:
        other = "win32" if sys.platform != "win32" else "linux"
        second = "core/area_892/tests/test_second.py"
        areas = (self.area("core/area_892/tests/"),)
        skipped = ci_gate.FileCounts(collected=2, run=2, skipped=2, skipped_run=2, first_skip_reason="no backend")
        failures, report = ci_gate.check_strict_areas(
            [self.AREA_FILE, second], {self.AREA_FILE: skipped, second: skipped}, platform=other, areas=areas
        )
        self.assertEqual(report, [])
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(
            failures[0].startswith(
                f"STRICT area 'area 892' ran no test on {other}: every test of its 2 file(s) skipped, "
                "so a green gate here would not mean its proofs ran.\n"
                f"  {self.AREA_FILE}: 2 collected, 2 run, 2 skipped; first skip reason: no backend\n"
                f"  {second}: 2 collected, 2 run, 2 skipped; first skip reason: no backend\n"
                "  What to do next: "
            ),
            failures[0],
        )

    def test_k1_a_counts_file_the_gate_refuses_carries_no_count(self) -> None:
        for counts in (
            ci_gate.read_counts(self.repo / "no_counts.json"),
            ci_gate.read_counts(self.counts_file(b"not json\n")),
            ci_gate.FileCounts(),
        ):
            with self.subTest(error=counts.error):
                self.assertEqual(
                    (counts.collected, counts.run, counts.skipped, counts.skipped_run,
                     counts.expected_failures, counts.first_skip_reason, counts.executed),
                    (0, 0, 0, 0, 0, "", 0),
                )

    STRICT_KINDS = {
        "the breaker": (
            "core/recursion_core/daemon/tests/test_adv2_breaker.py",
            "core/recursion_core/daemon/tests/test_breaker.py",
            "core/recursion_core/routes/tests/test_breaker.py",
        ),
        "the engine user": ("core/recursion_core/daemon/tests/test_engine_user.py",),
        "Stop on the daemon's side": (
            "core/recursion_core/daemon/tests/test_adv1_stop_restart.py",
            "core/recursion_core/daemon/tests/test_stop_crash.py",
        ),
        "the start path and the launch guards": (
            "core/recursion_core/daemon/tests/test_start_path.py",
            "core/recursion_core/routes/tests/test_launch_guards.py",
        ),
        "the developer key install": ("core/recursion_core/daemon/tests/test_install_developer_key.py",),
    }

    def test_k3_each_strict_kind_of_the_daemon_and_routes_is_an_area(self) -> None:
        by_area = ci_gate.strict_area_files(ci_gate.assert_tests_accounted())
        for name, paths in self.STRICT_KINDS.items():
            with self.subTest(area=name):
                self.assertIn(name, by_area)
                self.assertEqual(sorted(by_area[name]), list(paths))

    MORE_STRICT_KINDS = {
        "the daemon's plugin host": (
            "core/recursion_core/daemon/tests/test_adv2_plugins.py",
            "core/recursion_core/daemon/tests/test_plugins.py",
        ),
        "the daemon's control socket, CLI and GUI door": (
            "core/recursion_core/daemon/tests/test_adv1_socket_cli_gui.py",
        ),
        "Stop under a flood of output": ("core/recursion_core/tui/tests/test_stop_load.py",),
        "a run's unit under the real service manager": (
            "core/recursion_core/daemon/tests/test_adv1_real_manager.py",
        ),
    }

    # The systems where an area of MORE_STRICT_KINDS may skip whole; an area not named here may skip nowhere.
    MORE_STRICT_SKIPS = {"a run's unit under the real service manager": ("win32", "darwin")}

    def test_k2_the_plugin_host_the_control_door_stop_under_load_and_the_real_manager_are_areas(self) -> None:
        by_area = ci_gate.strict_area_files(ci_gate.assert_tests_accounted())
        for name, paths in self.MORE_STRICT_KINDS.items():
            with self.subTest(area=name):
                self.assertIn(name, by_area)
                self.assertEqual(sorted(by_area[name]), list(paths))
                area = next(area for area in ci_gate.STRICT_AREAS if area.name == name)
                self.assertEqual(
                    tuple(platform for platform, _ in area.expected_skip), self.MORE_STRICT_SKIPS.get(name, ())
                )

    # Every area of the table with its prefixes and the platforms where it may skip whole:
    # an area, a prefix or a mark leaves the table only with an edit of this list too.
    WHOLE_TABLE = {
        "plugin signing and install": (("core/recursion_core/plugin_security/tests/",), ()),
        "plugin signatures made and checked with the signing backend": (
            (
                "core/recursion_core/plugin_security/tests/test_authority.py",
                "core/recursion_core/plugin_security/tests/test_authority_toctou.py",
                "core/recursion_core/plugin_security/tests/test_authority_verify_cache.py",
                "core/recursion_core/plugin_security/tests/test_mutants.py",
                "core/recursion_core/plugin_security/tests/test_r4_harness.py",
                "core/recursion_core/daemon/tests/test_r4_entry.py",
            ),
            (),
        ),
        "Stop and the run's processes": (
            ("core/recursion_core/cgroup_leaf/tests/", "core/recursion_core/control/tests/"),
            (),
        ),
        "the run's process leaf on Linux": (
            ("core/recursion_core/cgroup_leaf/tests/test_cgroup_leaf.py",),
            ("win32", "darwin"),
        ),
        "paired devices and the relay": (("core/recursion_core/control_transport/tests/",), ()),
        "what a run's child process is given": (("core/recursion_core/child_env/tests/",), ()),
        "subscription sign-in and the owner's calls": (("core/recursion_core/subscription_routes/tests/",), ()),
        "the person's settings and the secrets they guard": (
            ("core/recursion_core/daemon/tests/test_settings.py",),
            (),
        ),
        "the breaker": (
            (
                "core/recursion_core/daemon/tests/test_breaker.py",
                "core/recursion_core/daemon/tests/test_adv2_breaker.py",
                "core/recursion_core/routes/tests/test_breaker.py",
            ),
            (),
        ),
        "the engine user": (("core/recursion_core/daemon/tests/test_engine_user.py",), ()),
        "Stop on the daemon's side": (
            (
                "core/recursion_core/daemon/tests/test_stop_crash.py",
                "core/recursion_core/daemon/tests/test_adv1_stop_restart.py",
            ),
            ("win32", "darwin"),
        ),
        "the start path and the launch guards": (
            (
                "core/recursion_core/daemon/tests/test_start_path.py",
                "core/recursion_core/routes/tests/test_launch_guards.py",
            ),
            (),
        ),
        "the developer key install": (("core/recursion_core/daemon/tests/test_install_developer_key.py",), ()),
        "the daemon's plugin host": (
            (
                "core/recursion_core/daemon/tests/test_plugins.py",
                "core/recursion_core/daemon/tests/test_adv2_plugins.py",
            ),
            (),
        ),
        "the daemon's control socket, CLI and GUI door": (
            ("core/recursion_core/daemon/tests/test_adv1_socket_cli_gui.py",),
            (),
        ),
        "Stop under a flood of output": (("core/recursion_core/tui/tests/test_stop_load.py",), ()),
        "a run's unit under the real service manager": (
            ("core/recursion_core/daemon/tests/test_adv1_real_manager.py",),
            ("win32", "darwin"),
        ),
    }

    def test_k2_the_table_is_whole_area_by_area(self) -> None:
        table = {
            area.name: (tuple(area.prefixes), tuple(platform for platform, _ in area.expected_skip))
            for area in ci_gate.STRICT_AREAS
        }
        self.assertEqual(sorted(table), sorted(self.WHOLE_TABLE))
        for name, pinned in self.WHOLE_TABLE.items():
            with self.subTest(area=name):
                self.assertEqual(table[name], pinned)

    REAL_MANAGER = "a run's unit under the real service manager"
    REAL_MANAGER_FILE = "core/recursion_core/daemon/tests/test_adv1_real_manager.py"

    def all_skipped(self, *paths: str) -> dict:
        return {
            path: ci_gate.FileCounts(
                collected=4, run=4, skipped=4, skipped_run=4,
                first_skip_reason="needs a running systemd --user manager",
            )
            for path in paths
        }

    def test_l1_the_real_manager_area_is_excused_on_windows_and_macos_and_judged_on_linux(self) -> None:
        area = next(area for area in ci_gate.STRICT_AREAS if area.name == self.REAL_MANAGER)
        counts = self.all_skipped(self.REAL_MANAGER_FILE)
        for platform in ("win32", "darwin"):
            with self.subTest(platform=platform):
                failures, report = ci_gate.check_strict_areas(
                    [self.REAL_MANAGER_FILE], counts, platform=platform, areas=(area,)
                )
                self.assertEqual(failures, [])
                self.assertEqual(len(report), 1, report)
                self.assertTrue(
                    report[0].startswith(
                        f"STRICT area '{self.REAL_MANAGER}' skipped whole on {platform}, as STRICT_AREAS "
                        "expects there: a run's unit needs Linux and a running systemd --user manager"
                    ),
                    report[0],
                )
        failures, report = ci_gate.check_strict_areas(
            [self.REAL_MANAGER_FILE], counts, platform="linux", areas=(area,)
        )
        self.assertEqual(report, [])
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith(f"STRICT area '{self.REAL_MANAGER}' ran no test on linux"), failures[0])

    def test_l1_a_linux_mark_on_an_area_marked_for_another_system_refuses_the_table(self) -> None:
        areas = (
            ci_gate_area(
                "area 892",
                (self.AREA_FILE,),
                (("win32", "needs Linux"), ("darwin", "needs Linux"), ("linux", "a mark that may never excuse")),
            ),
        )
        counts = self.all_skipped(self.AREA_FILE)
        for platform in ("linux", "win32", "darwin"):
            with self.subTest(platform=platform):
                failures, report = ci_gate.check_strict_areas(
                    [self.AREA_FILE], counts, platform=platform, areas=areas
                )
                self.assertTrue(failures, report)
                self.assertTrue(
                    failures[0].startswith(
                        "STRICT_AREAS in tools/ci_gate.py is refused: area 'area 892' is marked as expected "
                        "to skip on win32, darwin, so its proofs run on Linux only, and it is marked to skip on "
                        "linux too."
                    ),
                    failures[0],
                )
                self.assertFalse([line for line in report if "skipped whole" in line], report)

    def test_l1_the_table_as_shipped_is_not_refused(self) -> None:
        self.assertEqual(ci_gate.strict_table_refusals(), {})
        self.assertEqual(ci_gate.strict_table_refusals(ci_gate.STRICT_AREAS), {})

    def test_l1_an_area_after_an_area_expected_to_skip_is_still_judged(self) -> None:
        second = "core/area_893/tests/test_unmarked.py"
        areas = (
            ci_gate_area("area 892", (self.AREA_FILE,), (("win32", "needs Linux"),)),
            ci_gate_area("area 893", (second,), ()),
        )
        failures, report = ci_gate.check_strict_areas(
            [self.AREA_FILE, second], self.all_skipped(self.AREA_FILE, second), platform="win32", areas=areas
        )
        self.assertEqual(len(report), 1, report)
        self.assertTrue(report[0].startswith("STRICT area 'area 892' skipped whole on win32"), report[0])
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith("STRICT area 'area 893' ran no test on win32"), failures[0])

    # A method that passes and a method whose three subtests each skip, in one file.
    PASSING_AND_SKIPPED_SUBTESTS = (
        "import unittest\n"
        "class Cases(unittest.TestCase):\n"
        "    def test_passes(self):\n"
        "        pass\n"
        "    def test_three_skipped_subtests(self):\n"
        "        for case in range(3):\n"
        "            with self.subTest(case=case):\n"
        "                self.skipTest('no service manager')\n"
    )
    ONLY_SKIPPED_SUBTESTS = (
        "import unittest\n"
        "class Cases(unittest.TestCase):\n"
        "    def test_three_skipped_subtests(self):\n"
        "        for case in range(3):\n"
        "            with self.subTest(case=case):\n"
        "                self.skipTest('no service manager')\n"
    )

    def counts_tuple(self, counts) -> tuple[int, int, int, int, int]:
        self.assertEqual(counts.error, "")
        return (counts.collected, counts.run, counts.skipped, counts.skipped_run, counts.executed)

    def test_skipped_subtests_in_one_method_do_not_cancel_passing_methods_in_the_same_file(self) -> None:
        areas = (self.area("core/area_892/tests/"),)
        files = {self.AREA_FILE: self.PASSING_AND_SKIPPED_SUBTESTS}
        printed = self.run_gate(files, areas)
        self.assertIn("STRICT area 'area 892': 1 of 2 tests ran (3 skipped) in 1 file(s)", printed)
        self.assertIn("CI_GATE_PASS", printed)
        counts = ci_gate.run_test_file(self.AREA_FILE, root=self.repo, count=True)
        self.assertEqual(self.counts_tuple(counts), (2, 2, 3, 1, 1))

    def test_a_method_with_only_skipped_subtests_still_fails_the_strict_area(self) -> None:
        areas = (self.area("core/area_892/tests/"),)
        with self.assertRaises(SystemExit) as raised:
            self.run_gate({self.AREA_FILE: self.ONLY_SKIPPED_SUBTESTS}, areas)
        words = str(raised.exception)
        self.assertIn("STRICT area 'area 892' ran no test", words)
        self.assertNotIn("CI_GATE_PASS", words)
        counts = ci_gate.run_test_file(self.AREA_FILE, root=self.repo, count=True)
        self.assertEqual(self.counts_tuple(counts), (1, 1, 3, 1, 0))

    def test_mixed_passing_and_skipped_subtests_in_one_method_count_as_executed(self) -> None:
        text = (
            "import unittest\n"
            "class Cases(unittest.TestCase):\n"
            "    def test_mixed(self):\n"
            "        for case in range(3):\n"
            "            with self.subTest(case=case):\n"
            "                if case:\n"
            "                    self.skipTest('no device')\n"
        )
        write(self.repo / self.AREA_FILE, text)
        counts = ci_gate.run_test_file(self.AREA_FILE, root=self.repo, count=True)
        self.assertEqual(self.counts_tuple(counts), (1, 1, 2, 0, 1))

    def test_duplicate_same_named_test_instances_are_counted_by_identity(self) -> None:
        # Two instances of one test method compare equal (same class, same method name);
        # the runner keys each by its identity, so each is judged on its own.
        def module(second_skips: str) -> str:
            return (
                "import unittest\n"
                "class Dup(unittest.TestCase):\n"
                "    skip_me = False\n"
                "    def test_same(self):\n"
                "        if self.skip_me:\n"
                "            self.skipTest('this instance skips')\n"
                "def load_tests(loader, tests, pattern):\n"
                "    first, second = Dup('test_same'), Dup('test_same')\n"
                f"    first.skip_me = {second_skips}\n"
                "    second.skip_me = True\n"
                "    assert first == second\n"
                "    return unittest.TestSuite([first, second])\n"
            )

        cases = {"False": (2, 2, 1, 1, 1), "True": (2, 2, 2, 2, 0)}
        for first_skips, expected in cases.items():
            with self.subTest(first_skips=first_skips):
                write(self.repo / self.AREA_FILE, module(first_skips))
                counts = ci_gate.run_test_file(self.AREA_FILE, root=self.repo, count=True)
                self.assertEqual(self.counts_tuple(counts), expected)

    DAEMON_STOP = "Stop on the daemon's side"
    DAEMON_STOP_FILES = (
        "core/recursion_core/daemon/tests/test_stop_crash.py",
        "core/recursion_core/daemon/tests/test_adv1_stop_restart.py",
    )

    def test_stop_on_the_daemons_side_is_excused_off_linux_and_judged_on_linux(self) -> None:
        area = next(area for area in ci_gate.STRICT_AREAS if area.name == self.DAEMON_STOP)
        self.assertEqual(tuple(platform for platform, _ in area.expected_skip), ("win32", "darwin"))
        counts = {
            path: ci_gate.FileCounts(
                collected=3, run=3, skipped=3, skipped_run=3, first_skip_reason="needs Linux and /proc"
            )
            for path in self.DAEMON_STOP_FILES
        }
        tests = list(self.DAEMON_STOP_FILES)
        for platform in ("win32", "darwin"):
            with self.subTest(platform=platform):
                failures, report = ci_gate.check_strict_areas(tests, counts, platform=platform, areas=(area,))
                self.assertEqual(failures, [])
                self.assertEqual(len(report), 1, report)
                self.assertTrue(
                    report[0].startswith(
                        f"STRICT area '{self.DAEMON_STOP}' skipped whole on {platform}, as STRICT_AREAS "
                        "expects there: daemon stop"
                    ),
                    report[0],
                )
        failures, report = ci_gate.check_strict_areas(tests, counts, platform="linux", areas=(area,))
        self.assertEqual(report, [])
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith(f"STRICT area '{self.DAEMON_STOP}' ran no test on linux"), failures[0])

    KEEP_GOING_CHILD = (
        "import importlib.util, sys\n"
        "from pathlib import Path\n"
        "spec = importlib.util.spec_from_file_location('ci_gate', sys.argv[1])\n"
        "g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)\n"
        "tests = sys.argv[3].split(',')\n"
        "g.ROOT = Path(sys.argv[2])\n"
        "g.STRICT_AREAS = (g.StrictArea('area 892', ('core/area_892/tests/',)),)\n"
        "g.run_lightweight = lambda gate=None: None\n"
        "g.byte_compile = lambda: None\n"
        "g.suite_test_files = lambda: tests\n"
        "g.contract_programs = lambda tests: []\n"
        "g.run_suite()\n"
    )

    def test_all_skipped_strict_area_exits_nonzero_under_keep_going_mode(self) -> None:
        red_file = "core/aa_red/tests/test_red.py"
        failing = (
            "import unittest\n"
            "class Red(unittest.TestCase):\n"
            "    def test_fails(self):\n"
            "        self.fail('red on purpose')\n"
        )
        cases = (
            ("only an all-skipped STRICT area", {}, 1),
            ("a red file before an all-skipped STRICT area", {red_file: failing}, 2),
        )
        env = {k: v for k, v in os.environ.items() if not k.startswith("CI_GATE_")}
        env["CI_GATE_KEEP_GOING"] = "1"
        for name, extra, red in cases:
            with self.subTest(case=name):
                scratch = tempfile.TemporaryDirectory(prefix="ci-gate-keep-going-")
                self.addCleanup(scratch.cleanup)
                repo = Path(scratch.name)
                files = {"tools/test_ci_gate.py": self.PASSING_GATE_TEST, self.AREA_FILE: self.ALL_SKIPPED, **extra}
                for rel, text in files.items():
                    write(repo / rel, text)
                result = subprocess.run(
                    [
                        sys.executable, "-X", "utf8", "-B", "-c", self.KEEP_GOING_CHILD,
                        str(HERE / "ci_gate.py"), str(repo), ",".join(sorted(files)),
                    ],
                    capture_output=True, text=True, timeout=300, env=env, check=False,
                )
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertNotIn("CI_GATE_PASS", result.stdout)
                self.assertIn(f"CI_GATE_RED count={red}", result.stdout)
                self.assertIn("STRICT area 'area 892' ran no test", result.stdout + result.stderr)
                if extra:
                    self.assertIn(f"gate failed: unittest {red_file} (exit 1)", result.stderr)
                self.assertTrue(
                    result.stderr.rstrip().splitlines()[-1].startswith("CI_GATE_FAIL:"), result.stderr
                )


def ci_gate_area(name, prefixes, expected_skip):
    area_type = getattr(ci_gate, "StrictArea", None)
    if area_type is None:
        return types.SimpleNamespace(name=name, prefixes=tuple(prefixes), expected_skip=tuple(expected_skip))
    return area_type(name, tuple(prefixes), tuple(expected_skip))
class KeepGoingTests(unittest.TestCase):
    """CSL-923: a red step does not end the run; every red step is listed and the run ends red."""

    PASS_LINE = "CI_GATE_PASS provider_calls=0 scientific_admission=false"
    M1 = [("schemas/control-plane/v3/planning/materialize.py", "--check"), ("m1/a.test.py",)]
    EXTRAS = [("extra/test_b.py",), ("extra/test_c.py",), ("extra/test_d.py",)]

    def run_suite(self, red=(), raises=None, env=None, inventory=None, floor=None):
        """Run ci_gate.run_suite with stand-in steps; return (calls, out, err, both, exit)."""
        raises = dict(raises or {})
        calls: list[str] = []
        out, err, both = io.StringIO(), io.StringIO(), io.StringIO()

        class Tee:
            def __init__(self, own):
                self.own = own

            def write(self, text):
                self.own.write(text)
                both.write(text)
                return len(text)

            def flush(self):
                pass

        def step(name):
            calls.append(name)
            print(f"RUN {name}", flush=True)
            if name in raises:
                raise raises[name]
            if name in red:
                raise SystemExit(f"gate failed: {name} (exit 1)")

        def whitespace():
            step("git diff --check")

        def program(args):
            step(" ".join(args))

        def test_file(rel):
            step(f"unittest {rel}")

        def compile_all():
            step("compileall")

        def suite_files():
            if inventory is not None:
                raise inventory
            return ["tools/test_ci_gate.py"]

        def contract(tests):
            if floor is not None:
                raise floor
            return list(self.M1)

        values = {name: os.environ[name] for name in os.environ if name.startswith("CI_GATE_")}
        environ = {k: v for k, v in os.environ.items() if not k.startswith("CI_GATE_")}
        environ.update(env or {})
        code = "no exit"
        with mock.patch.dict(os.environ, environ, clear=True), mock.patch.object(
            ci_gate, "whitespace_check", whitespace
        ), mock.patch.object(ci_gate, "run_program", program), mock.patch.object(
            ci_gate, "run_test_file", test_file
        ), mock.patch.object(ci_gate, "byte_compile", compile_all), mock.patch.object(
            ci_gate, "suite_test_files", suite_files
        ), mock.patch.object(ci_gate, "contract_programs", contract), mock.patch.object(
            ci_gate, "extra_suite_programs", lambda tests: list(self.EXTRAS)
        ), mock.patch.object(ci_gate, "strict_area_check", lambda tests, counts: None
        ), contextlib.redirect_stdout(Tee(out)), contextlib.redirect_stderr(Tee(err)):
            try:
                ci_gate.run_suite()
            except SystemExit as exc:
                code = exc.code
        self.assertEqual({k: v for k, v in os.environ.items() if k.startswith("CI_GATE_")}, values)
        return calls, out.getvalue(), err.getvalue(), both.getvalue(), code

    ALL = [
        "git diff --check",
        "tools/check_public_scope.py",
        "compileall",
        "unittest tools/test_ci_gate.py",
        "schemas/control-plane/v3/planning/materialize.py --check",
        "unittest m1/a.test.py",
        "unittest extra/test_b.py",
        "unittest extra/test_c.py",
        "unittest extra/test_d.py",
    ]

    def assertEndsRed(self, code, count):
        self.assertIsInstance(code, str)
        self.assertTrue(code.startswith(f"CI_GATE_FAIL: {count} red step(s)"), code)

    def red_lines(self, out):
        return [line for line in out.splitlines() if line.startswith("CI_GATE_RED")]

    def test_two_red_steps_are_both_listed_and_the_run_ends_red(self) -> None:
        red = {"unittest m1/a.test.py", "unittest extra/test_c.py"}
        calls, out, err, both, code = self.run_suite(red=red)
        self.assertEqual(calls, self.ALL)
        self.assertEndsRed(code, 2)
        self.assertNotIn(self.PASS_LINE, out)
        self.assertEqual(
            err.splitlines(),
            ["gate failed: unittest m1/a.test.py (exit 1)", "gate failed: unittest extra/test_c.py (exit 1)"],
        )
        self.assertEqual(
            self.red_lines(out),
            [
                "CI_GATE_RED count=2 (red steps in run order)",
                "CI_GATE_RED 1/2 gate failed: unittest m1/a.test.py (exit 1)",
                "CI_GATE_RED 2/2 gate failed: unittest extra/test_c.py (exit 1)",
            ],
        )
        # Each red step is printed when it happens, before the next step runs.
        self.assertLess(
            both.index("gate failed: unittest m1/a.test.py"), both.index("RUN unittest extra/test_b.py")
        )

    def test_pass_line_is_absent_when_any_step_was_red(self) -> None:
        for name in self.ALL:
            with self.subTest(red=name):
                calls, out, err, both, code = self.run_suite(red={name})
                self.assertEqual(calls, self.ALL)
                self.assertEndsRed(code, 1)
                self.assertNotIn("CI_GATE_PASS", both)

    def test_green_run_prints_what_it_printed_before(self) -> None:
        calls, out, err, both, code = self.run_suite()
        self.assertEqual(code, "no exit")
        self.assertEqual(calls, self.ALL)
        self.assertEqual(out, "".join(f"RUN {name}\n" for name in self.ALL) + self.PASS_LINE + "\n")
        self.assertEqual(err, "")

    def test_bound_stops_going_on_after_the_set_count_and_ends_red(self) -> None:
        red = {"git diff --check", "compileall", "unittest m1/a.test.py", "unittest extra/test_d.py"}
        calls, out, err, both, code = self.run_suite(red=red, env={"CI_GATE_MAX_RED": "2"})
        self.assertEqual(calls, self.ALL[:3])
        self.assertEndsRed(code, 2)
        self.assertNotIn(self.PASS_LINE, out)
        lines = self.red_lines(out)
        self.assertIn("CI_GATE_MAX_RED=2", lines[0])
        self.assertEqual(lines[1:], [
            "CI_GATE_RED count=2 (red steps in run order)",
            "CI_GATE_RED 1/2 gate failed: git diff --check (exit 1)",
            "CI_GATE_RED 2/2 gate failed: compileall (exit 1)",
        ])
        # A long red list stops at the bound too, and the default is a named setting.
        many = set(self.ALL)
        calls, out, err, both, code = self.run_suite(red=many, env={"CI_GATE_MAX_RED": "3"})
        self.assertEqual(calls, self.ALL[:3])
        self.assertEndsRed(code, 3)
        self.assertGreaterEqual(ci_gate.MAX_RED_DEFAULT, 1)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CI_GATE_MAX_RED", None)
            self.assertEqual(ci_gate.max_red_setting(), ci_gate.MAX_RED_DEFAULT)

    def test_switch_gives_back_stop_at_first(self) -> None:
        red = {"unittest tools/test_ci_gate.py", "unittest extra/test_b.py"}
        calls, out, err, both, code = self.run_suite(red=red)
        self.assertEqual(calls, self.ALL)
        self.assertEndsRed(code, 2)
        for word in ("0", "false", "no", "off", " OFF "):
            with self.subTest(word=word):
                calls, out, err, both, code = self.run_suite(red=red, env={"CI_GATE_KEEP_GOING": word})
                self.assertEqual(calls, self.ALL[:4])
                self.assertEqual(code, "gate failed: unittest tools/test_ci_gate.py (exit 1)")
                self.assertEqual(err, "")
                self.assertEqual(self.red_lines(out), [])
                self.assertNotIn("CI_GATE_PASS", both)

    def test_unknown_settings_end_red_before_the_first_step(self) -> None:
        for env in (
            {"CI_GATE_KEEP_GOING": "maybe"},
            {"CI_GATE_MAX_RED": "0"},
            {"CI_GATE_MAX_RED": "-3"},
            {"CI_GATE_MAX_RED": "many"},
        ):
            with self.subTest(env=env):
                calls, out, err, both, code = self.run_suite(env=env)
                self.assertEqual(calls, [])
                self.assertIsInstance(code, str)
                self.assertIn(next(iter(env)), code)
                self.assertNotIn("CI_GATE_PASS", both)

    def test_unexpected_exception_timeout_and_zero_exit_are_red(self) -> None:
        raises = {
            "compileall": RuntimeError("boom"),
            "unittest m1/a.test.py": subprocess.TimeoutExpired(["python", "m1/a.test.py"], 180),
            "unittest extra/test_b.py": SystemExit(0),
            "unittest extra/test_c.py": SystemExit(None),
        }
        calls, out, err, both, code = self.run_suite(raises=raises)
        self.assertEqual(calls, self.ALL)
        self.assertEndsRed(code, 4)
        self.assertNotIn(self.PASS_LINE, out)
        self.assertIn("RuntimeError: boom", err)
        self.assertIn("CI_GATE_FAIL: Command '['python', 'm1/a.test.py']' timed out after 180 seconds", err)
        lines = self.red_lines(out)
        self.assertEqual(lines[0], "CI_GATE_RED count=4 (red steps in run order)")
        self.assertIn("RuntimeError: boom", lines[1])
        self.assertIn("timed out", lines[2])
        self.assertIn("exit code 0", lines[3])
        self.assertIn("exit code None", lines[4])

    def test_interrupt_or_inventory_stop_after_a_red_step_still_ends_red(self) -> None:
        cases = (
            ("interrupt", {"raises": {"unittest m1/a.test.py": KeyboardInterrupt()}}, self.ALL[:6]),
            ("inventory", {"inventory": SystemExit("test inventory: neither run nor excluded")}, self.ALL[:3]),
            ("inventory exit 0", {"inventory": SystemExit(0)}, self.ALL[:3]),
            ("floor", {"floor": SystemExit("M1 check inventory shrank")}, self.ALL[:4]),
            ("floor error", {"floor": OSError("disk")}, self.ALL[:4]),
        )
        for label, kwargs, ran in cases:
            with self.subTest(case=label):
                calls, out, err, both, code = self.run_suite(red={"git diff --check"}, **kwargs)
                self.assertEqual(calls, ran)
                self.assertEndsRed(code, 2)
                self.assertNotIn("CI_GATE_PASS", both)
                lines = self.red_lines(out)
                self.assertEqual(lines[2], "CI_GATE_RED 1/2 gate failed: git diff --check (exit 1)")
                self.assertTrue(lines[3].startswith("CI_GATE_RED 2/2 "), lines[3])

    def test_inventory_stop_with_nothing_red_is_unchanged(self) -> None:
        calls, out, err, both, code = self.run_suite(inventory=SystemExit("test inventory: x"))
        self.assertEqual(calls, self.ALL[:3])
        self.assertEqual(code, "test inventory: x")
        self.assertEqual(self.red_lines(out), [])
        self.assertEqual(err, "")

    def test_a_red_run_exits_nonzero_as_a_process(self) -> None:
        child = (
            "import importlib.util, sys\n"
            "spec = importlib.util.spec_from_file_location('ci_gate', sys.argv[1])\n"
            "g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)\n"
            "red = {'tools/test_ci_gate.py', 'extra/test_c.py'}\n"
            "def tf(rel):\n"
            "    print('RUN unittest ' + rel, flush=True)\n"
            "    if rel in red:\n"
            "        raise SystemExit('gate failed: unittest ' + rel + ' (exit 1)')\n"
            "g.whitespace_check = lambda: None\n"
            "g.run_program = lambda args: None\n"
            "g.byte_compile = lambda: None\n"
            "g.suite_test_files = lambda: []\n"
            "g.contract_programs = lambda tests: [('m1/a.test.py',)]\n"
            "g.extra_suite_programs = lambda tests: [('extra/test_c.py',), ('extra/test_d.py',)]\n"
            "g.strict_area_check = lambda tests, counts: None\n"
            "g.run_test_file = tf\n"
            "g.run_suite()\n"
        )
        env = {k: v for k, v in os.environ.items() if not k.startswith("CI_GATE_")}
        result = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-c", child, str(HERE / "ci_gate.py")],
            capture_output=True, text=True, timeout=120, env=env, check=False,
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("CI_GATE_PASS", result.stdout)
        self.assertIn("RUN unittest extra/test_d.py", result.stdout)
        self.assertIn("CI_GATE_RED count=2", result.stdout)
        self.assertIn("gate failed: unittest tools/test_ci_gate.py (exit 1)", result.stderr)
        self.assertIn("gate failed: unittest extra/test_c.py (exit 1)", result.stderr)
        self.assertTrue(result.stderr.rstrip().splitlines()[-1].startswith("CI_GATE_FAIL: 2 red step(s)"))

    def test_settings_are_named_and_documented(self) -> None:
        self.assertEqual(ci_gate.KEEP_GOING_ENV, "CI_GATE_KEEP_GOING")
        self.assertEqual(ci_gate.MAX_RED_ENV, "CI_GATE_MAX_RED")
        self.assertIs(ci_gate.KEEP_GOING_DEFAULT, True)
        self.assertIsInstance(ci_gate.MAX_RED_DEFAULT, int)
        for name in ("CI_GATE_KEEP_GOING", "CI_GATE_MAX_RED", f"default {ci_gate.MAX_RED_DEFAULT}"):
            self.assertIn(name, ci_gate.__doc__)

    def test_preflight_run_lightweight_stops_at_its_first_red_step(self) -> None:
        text = "whitespace check failed (git diff --check)"
        environ = {k: v for k, v in os.environ.items() if not k.startswith("CI_GATE_")}
        with mock.patch.dict(os.environ, environ, clear=True), mock.patch.object(
            ci_gate, "whitespace_check", side_effect=SystemExit(text)
        ), mock.patch.object(ci_gate, "run_program") as run_program:
            with self.assertRaises(SystemExit) as caught:
                ci_gate.run_lightweight()
        self.assertEqual(caught.exception.code, text)
        run_program.assert_not_called()


if __name__ == "__main__":
    if Path.cwd().resolve() != ROOT.resolve():
        raise SystemExit(f"run from the repository root ({ROOT})")
    result = unittest.main(verbosity=2, exit=False)
    raise SystemExit(0 if result.result.wasSuccessful() else 1)
