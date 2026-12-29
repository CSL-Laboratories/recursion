#!/usr/bin/env python3
"""Regression tests for strict CI test-walk error reporting and git batch licence reads."""

from __future__ import annotations

import errno
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).absolute().parents[1]


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ci_gate = _load_module("ci_gate_strict_walk", ROOT / "tools" / "ci_gate.py")
lc = _load_module("licence_checks_strict_batch", ROOT / "tools" / "release" / "licence_checks.py")


class _StubStream:
    """Minimal byte stream tracking teardown state and injecting I/O errors."""

    def __init__(
        self,
        *,
        lines: list[bytes] | None = None,
        reads: list[bytes] | None = None,
        on_write: Exception | None = None,
        on_flush: Exception | None = None,
        on_readline: Exception | None = None,
        on_read: Exception | None = None,
    ) -> None:
        self._lines = iter(lines or [])
        self._reads = iter(reads or [])
        self._on_write = on_write
        self._on_flush = on_flush
        self._on_readline = on_readline
        self._on_read = on_read
        self.closed = False
        self.writes: list[bytes] = []

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        if self._on_write is not None:
            raise self._on_write
        return len(data)

    def flush(self) -> None:
        if self._on_flush is not None:
            raise self._on_flush

    def readline(self) -> bytes:
        if self._on_readline is not None:
            raise self._on_readline
        return next(self._lines, b"")

    def read(self, _size: int = -1) -> bytes:
        if self._on_read is not None:
            raise self._on_read
        return next(self._reads, b"")

    def close(self) -> None:
        self.closed = True


class _StubProc:
    def __init__(self, stdin: _StubStream, stdout: _StubStream, rc: int = 0) -> None:
        self.stdin = stdin
        self.stdout = stdout
        self.stderr = _StubStream()
        self._rc = rc
        self.killed = False
        self.waited = False

    def wait(self, timeout=None) -> int:
        self.waited = True
        return self._rc

    def poll(self):
        return self._rc if self.waited or self.killed else None

    def kill(self) -> None:
        self.killed = True


class CiGateWalkErrorTests(unittest.TestCase):
    def test_unreadable_test_subtree_raises_in_discovery_glob_and_accounting(self) -> None:
        target = (ROOT / "core" / "recursion_core" / "setup" / "tests").absolute()
        self.assertTrue(target.is_dir(), f"expected repo dir {target}")

        baseline = ci_gate.assert_tests_accounted(ROOT)
        self.assertIn("tools/test_ci_gate_and_licence_failclosed.py", baseline)
        self.assertTrue(
            any(p.startswith("core/recursion_core/setup/tests/") for p in baseline),
            "setup tests must exist in baseline inventory",
        )

        orig_scandir = os.scandir

        def deny_target(path="."):
            if Path(path).absolute() == target:
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return orig_scandir(path)

        with mock.patch.object(ci_gate.os, "scandir", side_effect=deny_target):
            for label, fn in (
                ("discover_all_test_files", ci_gate.discover_all_test_files),
                ("glob_suite_tests", ci_gate.glob_suite_tests),
                ("assert_tests_accounted", ci_gate.assert_tests_accounted),
            ):
                with self.subTest(fn=label):
                    with self.assertRaises(PermissionError) as ctx:
                        fn(ROOT)
                    self.assertIn("setup", str(ctx.exception))

    def test_unreadable_error_without_filename_still_reports_directory_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci-gate-walk-") as tmp:
            root = Path(tmp)
            secret_dir = root / "core" / "pkg" / "tests"
            secret_dir.mkdir(parents=True)
            (secret_dir / "test_hidden.py").write_text("x = 1\n", encoding="utf-8")
            (root / "tools").mkdir()
            (root / "tools" / "test_ci_gate.py").write_text("x = 1\n", encoding="utf-8")

            orig_scandir = os.scandir

            def deny_bare(path="."):
                if Path(path).absolute() == secret_dir.absolute():
                    raise PermissionError("access denied")
                return orig_scandir(path)

            with mock.patch.object(ci_gate.os, "scandir", side_effect=deny_bare):
                with self.assertRaises(PermissionError) as ctx:
                    ci_gate.discover_all_test_files(root)
                self.assertIn(str(secret_dir), str(ctx.exception))

    def test_skipped_dirs_are_not_scanned_and_glob_matches_path_glob_semantics(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ci-gate-skip-") as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "tools" / "test_top.py").write_text("x = 1\n", encoding="utf-8")
            (root / "tools" / "nested").mkdir()
            (root / "tools" / "nested" / "test_sub.py").write_text("x = 1\n", encoding="utf-8")
            (root / "tests").mkdir()
            (root / "tests" / "test_root.py").write_text("x = 1\n", encoding="utf-8")
            (root / "tests" / "a" / "b").mkdir(parents=True)
            (root / "tests" / "a" / "b" / "test_deep.py").write_text("x = 1\n", encoding="utf-8")
            (root / "other" / "tools").mkdir(parents=True)
            (root / "other" / "tools" / "test_shadow.py").write_text("x = 1\n", encoding="utf-8")
            skip_dir = root / ".venv"
            skip_dir.mkdir()
            (skip_dir / "test_ignored.py").write_text("x = 1\n", encoding="utf-8")

            orig_scandir = os.scandir

            def forbid_skip_dir(path="."):
                if Path(path).name in ci_gate.SKIP_DIR_NAMES:
                    raise PermissionError(errno.EACCES, "should not scan skipped dir", str(path))
                return orig_scandir(path)

            with mock.patch.object(ci_gate.os, "scandir", side_effect=forbid_skip_dir):
                discovered = ci_gate.discover_all_test_files(root)
                globbed = ci_gate.glob_suite_tests(root)

            self.assertEqual(
                discovered,
                [
                    "other/tools/test_shadow.py",
                    "tests/a/b/test_deep.py",
                    "tests/test_root.py",
                    "tools/nested/test_sub.py",
                    "tools/test_top.py",
                ],
            )
            self.assertEqual(
                globbed,
                [
                    "tests/a/b/test_deep.py",
                    "tests/test_root.py",
                    "tools/test_top.py",
                ],
            )


class LicenceGitBatchIoErrorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="licence-git-io-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / ".git").mkdir()
        canonical_license = (ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
        (self.root / "LICENSE").write_bytes(canonical_license)

    def _run_with_proc(self, proc: _StubProc) -> list[str]:
        with mock.patch.object(lc.subprocess, "Popen", return_value=proc):
            return lc.license_problems(self.root)

    def test_header_read_oserror_reports_problem_and_cleans_streams(self) -> None:
        proc = _StubProc(
            stdin=_StubStream(),
            stdout=_StubStream(on_readline=OSError(errno.EIO, "I/O error")),
        )
        problems = self._run_with_proc(proc)
        self.assertTrue(any("git failed to read LICENSE in the index" in p for p in problems), problems)
        self.assertTrue(proc.stdin.closed)
        self.assertTrue(proc.stdout.closed)
        self.assertTrue(proc.stderr.closed)
        self.assertTrue(proc.waited)

    def test_payload_read_oserror_reports_problem_and_cleans_streams(self) -> None:
        sha = b"a" * 40
        proc = _StubProc(
            stdin=_StubStream(),
            stdout=_StubStream(
                lines=[sha + b" blob 4\n", b"HEAD:LICENSE missing\n", sha + b" blob 4\n"],
                on_read=OSError(errno.EIO, "read error"),
            ),
        )
        problems = self._run_with_proc(proc)
        self.assertTrue(any("git failed to read LICENSE in the index" in p for p in problems), problems)
        self.assertTrue(proc.stdin.closed)
        self.assertTrue(proc.stdout.closed)

    def test_stdin_flush_errors_report_problem_and_clean_streams(self) -> None:
        for label, exc in (
            ("eio", OSError(errno.EIO, "flush failed")),
            ("broken_pipe", BrokenPipeError(errno.EPIPE, "broken pipe")),
        ):
            with self.subTest(err=label):
                proc = _StubProc(
                    stdin=_StubStream(on_flush=exc),
                    stdout=_StubStream(lines=[b":LICENSE missing\n", b"HEAD:LICENSE missing\n"]),
                    rc=0,
                )
                problems = self._run_with_proc(proc)
                self.assertTrue(any("git failed to read LICENSE" in p for p in problems), problems)
                self.assertTrue(proc.stdin.closed)
                self.assertTrue(proc.stdout.closed)

    def test_truncated_eof_and_partial_info_line_report_problem(self) -> None:
        cases = [
            ("empty_eof_info", [b""]),
            ("unterminated_missing_line", [b":LICENSE missing"]),
            ("empty_eof_second_ref", [b":LICENSE missing\n", b""]),
            ("empty_eof_contents_header", [b"a" * 40 + b" blob 4\n", b"HEAD:LICENSE missing\n", b""]),
        ]
        for label, lines in cases:
            with self.subTest(case=label):
                proc = _StubProc(stdin=_StubStream(), stdout=_StubStream(lines=lines), rc=0)
                problems = self._run_with_proc(proc)
                self.assertTrue(any("git failed to read LICENSE" in p for p in problems), problems)
                self.assertTrue(proc.stdin.closed)
                self.assertTrue(proc.stdout.closed)

    def test_initial_popen_oserror_still_falls_back_to_disk(self) -> None:
        with mock.patch.object(lc.subprocess, "Popen", side_effect=FileNotFoundError("git not found")):
            self.assertEqual(lc.license_problems(self.root), [])


if __name__ == "__main__":
    unittest.main()
