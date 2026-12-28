#!/usr/bin/env python3
"""Regression tests for Check-C ANSI color immunity, GIL propagation, cleanup, and parallel ordering."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import py_compile
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
_ADDED_ROOT = str(ROOT) not in sys.path
if _ADDED_ROOT:
    sys.path.insert(0, str(ROOT))
try:
    from tools import _check_c_common as common
    from tools import check_c_w1_2_120hz as w12
    from tools import check_c_w1_5_render_plan as w15
    from tools import check_c_w2_1a_dst as w21a
    from tools import check_c_w2_1b_ports as w21b
    from tools import check_c_w2_2_turnlog as w22
    from tools import check_c_w3_1_vfs as w31
    from tools import check_c_w3_2_broker as w32
finally:
    if _ADDED_ROOT and str(ROOT) in sys.path:
        sys.path.remove(str(ROOT))


def _colorize(report: str) -> str:
    return (
        report.replace("... ok", "... \x1b[32mok\x1b[0m")
        .replace("... FAIL", "... \x1b[31mFAIL\x1b[0m")
        .replace("AssertionError", "\x1b[38:2::200:40:200mAssertionError\x1b[0m")
        .replace("FAILED (failures=1)", "\x1b[1;31mFAILED (failures=1)\x1b[0m")
        .replace("\nOK\n", "\n\x1b[1;32mOK\x1b[0m\n")
    )


class CheckCRunnersHardeningTests(unittest.TestCase):
    def test_child_env_disables_colors_and_bytecode_and_handles_windows_case_insensitivity(self) -> None:
        dirty = {
            "PATH": os.environ.get("PATH", ""),
            "PYTHON_COLORS": "1",
            "FORCE_COLOR": "1",
            "CLICOLOR_FORCE": "1",
            "CLICOLOR": "1",
            "PYTHONWARNINGS": "ignore",
            "PYTHONSTARTUP": "/tmp/bad.py",
            "PYTHON_GIL": "1",
            "PYTHONPATH": "/tmp/stale",
        }
        env = common.child_env(pythonpath="/tmp/copy", base_env=dirty)
        self.assertEqual(env["PYTHON_COLORS"], "0")
        self.assertEqual(env["NO_COLOR"], "1")
        self.assertEqual(env["FORCE_COLOR"], "")
        self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertEqual(env["PYTHONPATH"], "/tmp/copy")
        for key in ("CLICOLOR_FORCE", "CLICOLOR", "PYTHONWARNINGS", "PYTHONSTARTUP", "PYTHON_GIL"):
            self.assertNotIn(key, env)

        # Case-insensitive filtering when explicit mixed-case base_env is passed on Windows.
        mixed = {
            "Clicolor_Force": "1",
            "Python_Gil": "1",
            "PythonPath": "stale",
            "Force_Color": "1",
            "No_Color": "0",
            "Python_Custom": "drop_me",
            "KEEP_ME": "yes",
        }
        with mock.patch.object(os, "name", "nt"):
            clean_nt = common.child_env(pythonpath="/tmp/copy", strip_all_python=True, base_env=mixed)
        self.assertEqual(clean_nt["KEEP_ME"], "yes")
        self.assertEqual(clean_nt["PYTHONPATH"], "/tmp/copy")
        self.assertEqual(clean_nt["NO_COLOR"], "1")
        self.assertEqual(clean_nt["FORCE_COLOR"], "")
        for stale in ("Clicolor_Force", "Python_Gil", "PythonPath", "Force_Color", "No_Color", "Python_Custom"):
            self.assertNotIn(stale, clean_nt)

        # Live child with PYTHON_COLORS=1 and FORCE_COLOR=1 in parent env must disable color and bytecode.
        with common.temp_dir("check-c-env-") as td:
            (td / "dummy_mod.py").write_text("VALUE = 42\n", encoding="ascii")
            parent = dict(os.environ, PYTHON_COLORS="1", FORCE_COLOR="1", CLICOLOR_FORCE="1")
            child_env = common.child_env(pythonpath=td, base_env=parent)
            probe = (
                "import os, sys, dummy_mod\n"
                "assert os.environ['PYTHON_COLORS'] == '0'\n"
                "assert os.environ['NO_COLOR'] == '1'\n"
                "assert os.environ['FORCE_COLOR'] == ''\n"
                "assert os.environ['PYTHONDONTWRITEBYTECODE'] == '1'\n"
                "assert sys.dont_write_bytecode is True\n"
                "try:\n"
                "    import _colorize\n"
                "    assert _colorize.can_colorize() is False\n"
                "except ImportError:\n"
                "    pass\n"
                "print(dummy_mod.VALUE)\n"
            )
            done = subprocess.run(
                [sys.executable, *common.interpreter_flags(), "-c", probe],
                env=child_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
                timeout=30,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(done.stdout.strip(), "42")
            self.assertFalse((td / "__pycache__").exists())

    def test_all_7_runners_pass_colorless_bytecode_free_env_and_pycache_prefix(self) -> None:
        recorded: list[tuple[list[str], dict[str, str]]] = []

        def fake_run(cmd, *args, **kwargs):
            recorded.append((list(cmd), dict(kwargs["env"])))
            out = b"" if not kwargs.get("text") else ""
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr=out)

        with common.temp_dir("check-c-sub-") as td:
            with mock.patch.dict(os.environ, {"PYTHON_COLORS": "1", "FORCE_COLOR": "1", "CLICOLOR_FORCE": "1"}):
                with mock.patch.object(subprocess, "run", side_effect=fake_run):
                    w12.run_tests(td, [w12.MUTANTS[0].test])
                    w15.run_tests(td, (w15.T_STOP,))
                    w21a.run_child(w21a.MODULE, str(td))
                    w21b.run_tests(td, (w21b.MUTANTS[0][4],))
                    w22.run_tests(td, (w22.ALL_MODULES[0],))
                    with self.assertRaises(SystemExit):
                        w31.run_mutant(w31.MUTANTS[0], td)
                    w32.run_tests(td, (w32.EXPIRY,))
        self.assertEqual(len(recorded), 7)
        for cmd, env in recorded:
            self.assertIn("-B", cmd)
            self.assertTrue(any(arg.startswith("pycache_prefix=") for arg in cmd), cmd)
            self.assertEqual(env.get("PYTHON_COLORS"), "0")
            self.assertEqual(env.get("NO_COLOR"), "1")
            self.assertEqual(env.get("FORCE_COLOR"), "")
            self.assertEqual(env.get("PYTHONDONTWRITEBYTECODE"), "1")
            self.assertNotIn("CLICOLOR_FORCE", env)

    def test_overlay_child_with_pycache_prefix_ignores_stale_live_bytecode(self) -> None:
        with common.temp_dir("check-c-stale-pyc-") as td:
            live_root = td / "live"
            live_pkg = live_root / "demo_stale"
            live_tests = live_pkg / "tests"
            live_tests.mkdir(parents=True)
            (live_pkg / "__init__.py").write_text("", encoding="ascii")
            (live_tests / "__init__.py").write_text("", encoding="ascii")
            (live_pkg / "impl.py").write_text("VAL = 1\n", encoding="ascii")
            test_py = live_tests / "tmod.py"
            # Compile timestamp-invalidated stale bytecode claiming EXPECT = 2 inside live __pycache__,
            # then overwrite source with identical size & mtime (immune to SOURCE_DATE_EPOCH and cache prefixes).
            test_py.write_text("EXPECT = 2\n", encoding="ascii")
            cfile = live_tests / "__pycache__" / f"{test_py.stem}.{sys.implementation.cache_tag}.pyc"
            cfile.parent.mkdir(parents=True, exist_ok=True)
            py_compile.compile(
                str(test_py),
                cfile=str(cfile),
                doraise=True,
                invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP,
            )
            stat = test_py.stat()
            test_py.write_text("EXPECT = 1\n", encoding="ascii")
            os.utime(test_py, ns=(stat.st_atime_ns, stat.st_mtime_ns))

            ov_root = td / "ov"
            common.stage_overlay_file(ov_root, live_root, "demo_stale/impl.py")

            probe = "import demo_stale.tests.tmod as t; print(t.EXPECT)"
            # Control: without pycache_prefix (and with PYTHONPYCACHEPREFIX cleared), Python -B reads stale .pyc.
            stale_run = subprocess.run(
                [sys.executable, "-B", "-c", probe],
                env=common.child_env(pythonpath=ov_root, strip_all_python=True),
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(stale_run.returncode, 0, stale_run.stderr)
            self.assertEqual(stale_run.stdout.strip(), "2")

            # With fresh pycache_prefix (both ordinary and -I isolated), stale .pyc is ignored (EXPECT == 1).
            for isolated in (False, True):
                with common.temp_dir("check-c-fresh-cache-") as cache_dir:
                    cmd = [sys.executable, *common.interpreter_flags(isolated=isolated, pycache_prefix=cache_dir)]
                    if isolated:
                        cmd += ["-c", f"import sys; sys.path.insert(0, {str(ov_root)!r}); {probe}"]
                    else:
                        cmd += ["-c", probe]
                    fresh_run = subprocess.run(
                        cmd,
                        env=common.child_env(pythonpath=ov_root, strip_all_python=isolated),
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=30,
                    )
                    self.assertEqual(fresh_run.returncode, 0, fresh_run.stderr)
                    self.assertEqual(fresh_run.stdout.strip(), "1")
                    self.assertEqual(list(cache_dir.iterdir()), [])

    def test_all_7_classifiers_and_colon_sgr_ansi_stripping(self) -> None:
        self.assertEqual(common.strip_ansi("\x1b[38:2::1:2:3mred\x1b[0m"), "red")
        self.assertEqual(common.strip_ansi_bytes(b"\x1b[38:2::1:2:3mred\x1b[0m"), b"red")

        t12 = w12.MUTANTS[0].test
        self.assertEqual(w12.classify(1, _colorize(w12._sample(t12)), t12)[0], "KILLED")
        ok12 = _colorize("x ... ok\n\n" + w12.RULE + "\nRan 1 test in 0.001s\n\nOK\n")
        self.assertEqual(w12.classify(0, ok12, t12)[0], "SURVIVED")

        ident15 = w15.T_STOP
        name15 = ident15.rsplit(".", 1)[-1]
        rep15_fail = _colorize(
            w15._report([f"{name15} ({ident15}) ... FAIL"], [(ident15, "AssertionError: boom")], 1,
                        "FAILED (failures=1)")
        )
        rep15_ok = _colorize(w15._report([f"{name15} ({ident15}) ... ok"], [], 1, "OK"))
        self.assertEqual(w15.classify(1, rep15_fail, (ident15,))[0], "KILLED")
        self.assertEqual(w15.classify(0, rep15_ok, (ident15,))[0], "SURVIVED")

        target21 = w21a.CASE + w21a.MUTANTS[1][4]
        name21 = target21.rsplit(".", 1)[-1]
        rep21_fail = _colorize("\n".join([
            f"{name21} ({target21}) ... FAIL", "", w21a.SEP_EQ, f"FAIL: {name21} ({target21})",
            w21a.SEP_DASH, "Traceback (most recent call last):", f'  File "t.py", line 1, in {name21}',
            "    self.assertTrue(False)", "AssertionError: False is not true", "", w21a.SEP_DASH,
            "Ran 1 test in 0.001s", "", "FAILED (failures=1)", "",
        ]))
        self.assertIsNone(w21a.classify_killed(1, "", rep21_fail, expected=target21))
        ok21_rows = [f"test_n{i} (pkg.Case.test_n{i}) ... ok" for i in range(w21a.EXPECTED_TESTS)]
        rep21_ok = _colorize("\n".join([
            *ok21_rows, w21a.SEP_DASH, f"Ran {w21a.EXPECTED_TESTS} tests in 0.010s", "", "OK", "",
        ]))
        self.assertIsNone(w21a.classify_ok(0, "", rep21_ok))

        ident21b = "pkg.tests.test_x.Case.test_a"
        rep21b_fail = _colorize(
            f"test_a ({ident21b}) ... FAIL\n\n{w21b._SEPARATOR}\nFAIL: test_a ({ident21b})\n{w21b._DASH}\n"
            'Traceback (most recent call last):\n  File "x.py", line 3, in test_a\n'
            f"    self.assertEqual(1, 2)\nAssertionError: 1 != 2\n\n{w21b._DASH}\n"
            "Ran 1 test in 0.001s\n\nFAILED (failures=1)\n"
        )
        self.assertEqual(w21b.classify(1, rep21b_fail, (ident21b,))[0], "KILLED")

        t22 = "example.Case.test_a"
        rep22_fail = _colorize(
            f"F\n{w22.SEPARATOR}\nFAIL: test_a ({t22})\n{w22.RULE}\n"
            'Traceback (most recent call last):\n  File "x.py", line 1, in test_a\n'
            f"    self.fail('bad')\nAssertionError: bad\n\n{w22.RULE}\n"
            "Ran 1 test in 0.001s\n\nFAILED (failures=1)\n"
        ).encode("ascii")
        self.assertEqual(w22.classify_kill(1, b"", rep22_fail, t22), ("KILLED", 1))
        rep22_ok = _colorize(f"...\n{w22.RULE}\nRan 3 tests in 0.001s\n\nOK\n").encode("ascii")
        self.assertEqual(w22.classify_ok(0, b"", rep22_ok), ("OK", 3))

        t31 = "recursion_core.vfs.tests.test_vfs.X.test_a"
        rep31_fail = _colorize(
            f"{w31.SEP1}\nFAIL: test_a ({t31})\n{w31.SEP2}\n"
            'Traceback (most recent call last):\n  File "t.py", line 1, in test_a\n'
            f"    self.fail()\nAssertionError: boom\n\n{w31.SEP2}\nRan 1 test in 0.010s\n\nFAILED (failures=1)\n"
        )
        self.assertEqual(w31.classify_report("", rep31_fail, 1, [t31]), ("KILLED", 1))

        rep32_fail = _colorize(w32._report(*w32._SOUND_KILLED))
        self.assertEqual(w32.classify("", rep32_fail, 1, (w32._T1, w32._T2)).state, "KILLED")
        rep32_ok = _colorize(w32._report(*w32._SOUND_OK))
        self.assertEqual(w32.classify("", rep32_ok, 0, (w32._T1, w32._T2)).state, "SURVIVED")

    def test_broker_custom_mutant_path_and_full_staged_integrity_check(self) -> None:
        # Custom nested mutant path (outside broker.py/hand_frames.py) must stage and mutate cleanly.
        custom = w32.Mutant(
            "CW32-CUSTOM",
            "custom nested test file",
            "recursion_core/remote/tests/test_broker.py",
            "WATCHDOG_S = 60.0",
            "WATCHDOG_S = 61.0",
            (w32.EXPIRY,),
        )
        seen_paths: list[tuple[bool, bool, bool]] = []

        def inspect_run(copy: Path, tests: tuple) -> tuple[str, str, int]:
            mutated = (copy / custom.path).read_text(encoding="ascii")
            seen_paths.append((
                "WATCHDOG_S = 61.0" in mutated,
                (copy / w32.BROKER).is_file(),
                (copy / w32.FRAMES).is_file(),
            ))
            rep = w32._report([(w32.EXPIRY, "FAIL")], [("FAIL", w32.EXPIRY, w32._ASSERT_BODY)], 1,
                              "FAILED (failures=1)")
            return "", rep, 1

        good, _lines = w32.check(run=inspect_run, mutants=(custom,), jobs=1)
        self.assertTrue(good)
        self.assertEqual(seen_paths, [(True, True, True)])

        # Modifying a sibling staged file or adding a stray file must be caught by full staged digest.
        def tamper_sibling(copy: Path, tests: tuple) -> tuple[str, str, int]:
            frames = copy / w32.FRAMES
            frames.write_bytes(frames.read_bytes() + b"\n# tamper\n")
            rep = w32._report([(t, "ok") for t in tests], [], len(tests), "OK")
            return "", rep, 0

        with self.assertRaisesRegex(RuntimeError, "staged copy did not end identical"):
            w32.check(run=tamper_sibling, mutants=(w32.MUTANTS[0],), jobs=1)

        def add_stray(copy: Path, tests: tuple) -> tuple[str, str, int]:
            (copy / "stray_file.py").write_text("X = 1\n", encoding="ascii")
            rep = w32._report([(t, "ok") for t in tests], [], len(tests), "OK")
            return "", rep, 0

        with self.assertRaisesRegex(RuntimeError, "staged copy did not end identical"):
            w32.check(run=add_stray, mutants=(w32.MUTANTS[0],), jobs=1)

        # Rooted, anchored, and escaping paths (including Windows drive-less '\\...' paths) must be rejected.
        with common.temp_dir("check-c-rooted-") as td:
            copy_root = td / "copy"
            live_root = ROOT / "core"
            rooted_live = str((live_root / "recursion_core/remote/tests/test_broker.py").resolve())
            driveless = rooted_live[2:] if len(rooted_live) > 2 and rooted_live[1] == ":" else rooted_live
            for bad_path in ("\\outside.py", "/outside.py", "../outside.py", "foo\\..\\outside.py", "C:outside.py", driveless):
                with self.subTest(bad_path=bad_path):
                    with self.assertRaises(ValueError):
                        common.stage_overlay_file(copy_root, live_root, bad_path)
            bad_mutant = w32.Mutant("CW32-BAD", "rooted escape", "\\outside.py", "a", "b", (w32.EXPIRY,))
            with self.assertRaises(ValueError):
                w32.check(run=inspect_run, mutants=(bad_mutant,), jobs=1)

    def test_invalid_jobs_rejected_consistently_with_cli_precedence_over_env(self) -> None:
        with self.assertRaises(ValueError):
            common.run_parallel_ordered([], lambda i, v: v, jobs=0)
        for bad in (0, -2, True, "nope"):
            with self.assertRaises(ValueError):
                common.resolve_jobs(bad)

        # Every runner exits 2 via parser.error() on invalid --jobs or env before running modes/self-tests.
        for fn, argv in (
            (w12.main, ["--json", "--jobs", "0"]),
            (w21a.main, ["--jobs", "-1"]),
            (w22.main, ["--jobs", "0"]),
            (w31.main, ["--show", "--jobs", "0"]),
            (w32.main, ["--self-test", "--jobs", "-1"]),
        ):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    fn(argv)
            self.assertEqual(caught.exception.code, 2, (fn, argv))

        for fn, argv in (
            (w15.main, ["--self-test", "--jobs", "0"]),
            (w21b.main, ["--self-test", "--jobs", "0"]),
        ):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(fn(argv), 2, (fn, argv))

        # Bad RECURSION_CHECK_C_JOBS fails with exit 2 unless overridden by valid CLI --jobs.
        with mock.patch.dict(os.environ, {common.JOBS_ENV: "bad"}):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    w32.main(["--self-test"])
            self.assertEqual(caught.exception.code, 2)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(w32.main(["--self-test", "--jobs", "1"]), 0)
                self.assertEqual(w15.main(["--self-test", "--jobs", "1"]), 0)
                self.assertEqual(w21b.main(["--self-test", "--jobs", "1"]), 0)

    def test_gil_flag_propagation_and_vfs_runtime_label(self) -> None:
        with mock.patch.object(sysconfig, "get_config_var", return_value=1):
            with mock.patch.object(sys, "_is_gil_enabled", return_value=False, create=True):
                self.assertEqual(common.gil_flags(), ["-X", "gil=0"])
            with mock.patch.object(sys, "_is_gil_enabled", return_value=True, create=True):
                self.assertEqual(common.gil_flags(), ["-X", "gil=1"])
        with mock.patch.object(sysconfig, "get_config_var", return_value=0):
            with mock.patch.object(sys, "_xoptions", {}):
                self.assertEqual(common.gil_flags(), [])
            with mock.patch.object(sys, "_xoptions", {"gil": "0"}):
                self.assertEqual(common.gil_flags(), ["-X", "gil=0"])

        # VFS runtime banner must report "GIL build" when Py_GIL_DISABLED is falsy even if _is_gil_enabled exists.
        buf = io.StringIO()
        with mock.patch.object(sysconfig, "get_config_var", return_value=0):
            with mock.patch.object(sys, "_is_gil_enabled", return_value=True, create=True):
                with mock.patch.object(w31, "_run_mutant_capture", return_value=("KILLED", 1, "rep1\n", None)):
                    with contextlib.redirect_stdout(buf):
                        rc = w31.main(["--only", "CW31-M1", "--jobs", "1"])
        self.assertEqual(rc, 0)
        self.assertIn("(GIL build)", buf.getvalue())

        if sysconfig.get_config_var("Py_GIL_DISABLED"):
            probe = (
                "import sys; sys.path.insert(0, %r); "
                "from tools import _check_c_common as c; "
                "print(' '.join(c.gil_flags()), sys._is_gil_enabled())"
            ) % (str(ROOT),)
            env_gil1 = {k: v for k, v in os.environ.items() if k != "PYTHON_GIL"}
            env_gil1["PYTHON_GIL"] = "1"
            done1 = subprocess.run([sys.executable, "-B", "-c", probe], env=env_gil1, capture_output=True,
                                   text=True, check=False, timeout=30)
            self.assertEqual(done1.returncode, 0, done1.stderr)
            self.assertEqual(done1.stdout.strip(), "-X gil=1 True")

            env_gil0 = {k: v for k, v in os.environ.items() if k != "PYTHON_GIL"}
            done0 = subprocess.run([sys.executable, "-X", "gil=0", "-B", "-c", probe], env=env_gil0,
                                   capture_output=True, text=True, check=False, timeout=30)
            self.assertEqual(done0.returncode, 0, done0.stderr)
            self.assertEqual(done0.stdout.strip(), "-X gil=0 False")

    def test_parallel_ordered_preserves_order_overlaps_work_and_cleans_up_on_error(self) -> None:
        lock = threading.Lock()
        active = 0
        peak = 0

        def worker(idx: int, value: int) -> int:
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                time.sleep(0.015 * (8 - idx))
                return value * 10
            finally:
                with lock:
                    active -= 1

        out = common.run_parallel_ordered(list(range(8)), worker, jobs=4)
        self.assertEqual(out, [i * 10 for i in range(8)])
        self.assertGreaterEqual(peak, 2)
        self.assertEqual(common.run_parallel_ordered([1, 2, 3], lambda i, v: v + i, jobs=1), [1, 3, 5])
        self.assertEqual(common.run_parallel_ordered([], lambda i, v: v, jobs=4), [])

        created: list[Path] = []

        def failing_worker(idx: int, value: int) -> int:
            with common.temp_dir(f"check-c-fail-{idx}-") as td:
                created.append(td)
                (td / "marker.txt").write_text("x", encoding="ascii")
                if idx == 1:
                    raise RuntimeError("injected_worker_boom")
                time.sleep(0.02)
                return value

        with self.assertRaisesRegex(RuntimeError, "injected_worker_boom"):
            common.run_parallel_ordered(list(range(6)), failing_worker, jobs=3)
        self.assertGreaterEqual(len(created), 1)
        for td in created:
            self.assertFalse(td.exists(), f"leaked temp dir: {td}")

    def test_rmtree_safe_retries_transient_locks_and_propagates_persistent_failures_with_chaining(self) -> None:
        td = Path(tempfile.mkdtemp(prefix="check-c-rm-"))
        self.addCleanup(shutil.rmtree, td, True)
        (td / "f.txt").write_text("ok", encoding="ascii")
        real_rmtree = shutil.rmtree
        calls = [0]

        def flaky_rmtree(path, *args, **kwargs):
            calls[0] += 1
            if calls[0] <= 2:
                raise PermissionError("simulated transient lock")
            return real_rmtree(path, *args, **kwargs)

        with mock.patch.object(shutil, "rmtree", side_effect=flaky_rmtree):
            common.rmtree_safe(td, attempts=5, delay_s=0.001)
        self.assertEqual(calls[0], 3)
        self.assertFalse(td.exists())

        # Persistent deletion failure must raise (never silently ignored) and preserve worker exception context.
        stuck = Path(tempfile.mkdtemp(prefix="check-c-stuck-"))
        self.addCleanup(shutil.rmtree, stuck, True)
        (stuck / "locked.txt").write_text("x", encoding="ascii")
        with mock.patch.object(shutil, "rmtree", side_effect=PermissionError("persistent lock")):
            with self.assertRaises(PermissionError):
                common.rmtree_safe(stuck, attempts=3, delay_s=0.001)
        with mock.patch.object(shutil, "rmtree", return_value=None):
            with self.assertRaises(OSError):
                common.rmtree_safe(stuck, attempts=2, delay_s=0.001)

        # Indeterminate existence (os.lstat PermissionError) must retry and raise rather than returning silently.
        lstat_calls = [0]

        def denied_lstat(_path):
            lstat_calls[0] += 1
            raise PermissionError("lstat_denied")

        with mock.patch.object(time, "sleep"):
            with mock.patch.object(os, "lstat", side_effect=denied_lstat):
                with mock.patch.object(shutil, "rmtree", return_value=None) as mock_rm:
                    with self.assertRaisesRegex(PermissionError, "lstat_denied"):
                        common.rmtree_safe(stuck, attempts=3, delay_s=0.001)
        self.assertEqual(mock_rm.call_count, 3)
        self.assertEqual(lstat_calls[0], 4)

        worker_err = RuntimeError("original_worker_failure")
        with mock.patch.object(time, "sleep"):
            with mock.patch.object(shutil, "rmtree", side_effect=PermissionError("cleanup_locked")):
                with self.assertRaises(PermissionError) as caught:
                    with common.temp_dir("check-c-chain-") as p:
                        self.addCleanup(real_rmtree, p, True)
                        raise worker_err
        self.assertIs(caught.exception.__context__, worker_err)

    def test_output_ordering_and_standalone_loader_cleanup(self) -> None:
        # Turnlog prints failure diagnostic tail BEFORE the verdict line.
        buf22 = io.StringIO()
        fake_mutants = (w22.MUTANTS[0], w22.MUTANTS[1])
        with mock.patch.object(w22, "MUTANTS", fake_mutants):
            with mock.patch.object(w22, "run_tests", side_effect=[(0, b"", b"...\n" + w22.RULE.encode() + b"\nRan 3 tests in 0.001s\n\nOK\n"),
                                                                  (1, b"", b"DIAGNOSTIC_TAIL_LINE\n")]):
                with contextlib.redirect_stdout(buf22):
                    rc22 = w22.main(["--jobs", "1"])
        self.assertEqual(rc22, 1)
        out22 = buf22.getvalue()
        self.assertLess(out22.index("DIAGNOSTIC_TAIL_LINE"), out22.index("CW22-M1 NOT KILLED"))

        # VFS --show interleaves each mutant's report before its verdict even under reversed parallel completion.
        m2_done = threading.Event()
        m1_waited_ok = [False]
        completed: list[str] = []
        completed_lock = threading.Lock()
        real_run_parallel = w31._COMMON.run_parallel_ordered

        def instrumented_parallel(items, worker, *, jobs=None):
            def wrapped(idx, mutant):
                res = worker(idx, mutant)
                ident = mutant[0].split("-")[-1]
                with completed_lock:
                    completed.append(ident)
                if ident == "M2":
                    m2_done.set()
                return res

            return real_run_parallel(items, wrapped, jobs=jobs)

        def capture_ordered(mutant, _workdir):
            ident = mutant[0].split("-")[-1]
            if ident == "M1":
                m1_waited_ok[0] = m2_done.wait(2.0)
            return "KILLED", 1, f"REPORT_{ident}\n", None

        buf31 = io.StringIO()
        with mock.patch.object(w31._COMMON, "run_parallel_ordered", side_effect=instrumented_parallel):
            with mock.patch.object(w31, "_run_mutant_capture", side_effect=capture_ordered):
                with contextlib.redirect_stdout(buf31):
                    rc31 = w31.main(["--only", "CW31-M1", "--only", "CW31-M2", "--show", "--jobs", "2"])
        self.assertEqual(rc31, 0)
        self.assertTrue(m1_waited_ok[0])
        self.assertEqual(completed, ["M2", "M1"])
        out31 = buf31.getvalue()
        self.assertLess(out31.index("REPORT_M1"), out31.index("CW31-M1   KILLED"))
        self.assertLess(out31.index("CW31-M1   KILLED"), out31.index("REPORT_M2"))
        self.assertLess(out31.index("REPORT_M2"), out31.index("CW31-M2   KILLED"))

        # VFS --show emits earlier completed reports and the full unclassifiable report (>3000 chars)
        # in input order before raising SystemExit.
        long_report = "HEAD_MARKER_FIRST_LINE\n" + ("z" * 3500) + "\nTAIL_MARKER\n"

        def capture_unclassifiable(mutant, _workdir):
            if mutant[0] == "CW31-M1":
                return "KILLED", 1, "PRIOR_OK_REPORT\n", None
            return None, 0, long_report, "CW31-M2: unclassifiable run (bad)"

        buf31_err = io.StringIO()
        with mock.patch.object(w31, "_run_mutant_capture", side_effect=capture_unclassifiable):
            with contextlib.redirect_stdout(buf31_err):
                with self.assertRaisesRegex(SystemExit, "CW31-M2: unclassifiable run"):
                    w31.main(["--only", "CW31-M1", "--only", "CW31-M2", "--show", "--jobs", "2"])
        out31_err = buf31_err.getvalue()
        self.assertLess(out31_err.index("PRIOR_OK_REPORT"), out31_err.index("CW31-M1   KILLED"))
        self.assertLess(out31_err.index("CW31-M1   KILLED"), out31_err.index("HEAD_MARKER_FIRST_LINE"))
        self.assertLess(out31_err.index("HEAD_MARKER_FIRST_LINE"), out31_err.index("TAIL_MARKER"))

        # Missing sibling helper raises FileNotFoundError without poisoning sys.modules;
        # failing exec_module never publishes an incomplete entry, and paired-copy loading succeeds cleanly.
        with common.temp_dir("check-c-standalone-") as td:
            orphan = td / "orphan" / "check_c_w1_2_120hz.py"
            orphan.parent.mkdir()
            shutil.copy2(ROOT / "tools" / "check_c_w1_2_120hz.py", orphan)
            prev = sys.modules.get("_check_c_common")
            spec = importlib.util.spec_from_file_location("orphan_w12", orphan)
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            with self.assertRaisesRegex(FileNotFoundError, "missing sibling Check-C helper"):
                spec.loader.exec_module(mod)
            self.assertIs(sys.modules.get("_check_c_common"), prev)

            broken_dir = td / "broken"
            broken_dir.mkdir()
            shutil.copy2(ROOT / "tools" / "check_c_w1_2_120hz.py", broken_dir / "check_c_w1_2_120hz.py")
            (broken_dir / "_check_c_common.py").write_text(
                "import sys\nassert sys.modules.get('_check_c_common') is None\nraise RuntimeError('boom')\n",
                encoding="ascii",
            )
            sys.modules.pop("_check_c_common", None)
            try:
                spec_b = importlib.util.spec_from_file_location("broken_w12", broken_dir / "check_c_w1_2_120hz.py")
                assert spec_b and spec_b.loader
                mod_b = importlib.util.module_from_spec(spec_b)
                with self.assertRaisesRegex(RuntimeError, "boom"):
                    spec_b.loader.exec_module(mod_b)
                self.assertNotIn("_check_c_common", sys.modules)
            finally:
                if prev is not None:
                    sys.modules["_check_c_common"] = prev

            paired_dir = td / "paired"
            common.copy_tool_pair(ROOT / "tools" / "check_c_w1_2_120hz.py", paired_dir)
            spec2 = importlib.util.spec_from_file_location("paired_w12", paired_dir / "check_c_w1_2_120hz.py")
            assert spec2 and spec2.loader
            mod2 = importlib.util.module_from_spec(spec2)
            try:
                spec2.loader.exec_module(mod2)
                self.assertEqual(mod2.classifier_faults(), [])
            finally:
                if prev is not None:
                    sys.modules["_check_c_common"] = prev

    def test_vfs_tree_digest_ignores_pycache_and_overlay_isolates_mutant(self) -> None:
        self.assertFalse(hasattr(w31, "_CHAINED"))
        with common.temp_dir("check-c-vfs-dig-") as td:
            (td / "mod.py").write_text("X = 1\n", encoding="ascii")
            before = w31.tree_digest(td)
            cache = td / "__pycache__"
            cache.mkdir()
            (cache / "mod.cpython-314.pyc").write_bytes(b"pyc-bytes")
            self.assertEqual(w31.tree_digest(td), before)

        with common.temp_dir("check-c-ov-") as td:
            live = td / "live" / "demo_pkg"
            live.mkdir(parents=True)
            (live / "__init__.py").write_text("TAG = 'live_init'\n", encoding="ascii")
            (live / "a.py").write_text("VAL = 'live_a'\n", encoding="ascii")
            (live / "b.py").write_text("VAL = 'live_b'\n", encoding="ascii")

            ov_root = td / "ov"
            common.write_pkg_overlay(ov_root / "demo_pkg", live)
            (ov_root / "demo_pkg" / "a.py").write_text("VAL = 'mutated_a'\n", encoding="ascii")

            script = (
                "import demo_pkg, demo_pkg.a as a, demo_pkg.b as b\n"
                "assert demo_pkg.TAG == 'live_init'\n"
                "assert a.VAL == 'mutated_a'\n"
                "assert b.VAL == 'live_b'\n"
                "assert not any(k.startswith('_overlay_') for k in vars(demo_pkg))\n"
                "print('OK')\n"
            )
            done = subprocess.run(
                [sys.executable, *common.interpreter_flags(), "-c", script],
                env=common.child_env(pythonpath=ov_root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
                timeout=30,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertEqual(done.stdout.strip(), "OK")

    def test_all_builtin_self_tests_pass(self) -> None:
        self.assertEqual(w12.classifier_faults(), [])
        self.assertTrue(w15.self_test())
        self.assertEqual(w21b.self_test(), [])
        self.assertEqual(w31._self_check(), 20)
        refused, sound = w32.self_test()
        self.assertGreater(refused, 0)
        self.assertEqual(sound, 3)


if __name__ == "__main__":
    unittest.main()
