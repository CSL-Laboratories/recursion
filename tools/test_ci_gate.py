#!/usr/bin/env python3
"""Unit tests for tools/ci_gate.py path classification, run_full and the lightweight checks."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import shutil
import subprocess
import sys
import tempfile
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
