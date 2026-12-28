"""Contract and live tests for repo-root `package.json` and `tools/run_root_test_ui.mjs`.

Verifies:
* Repo-root ``package.json`` and ``tools/run_root_test_ui.mjs`` are pure 7-bit ASCII LF
  with zero tabs, ``private: true``, Apache-2.0 license, and ``test:ui`` script.
* ``desktop/tests/e2e/`` retains its exact six contract-pinned files untouched.
* Live ``npm run test:ui -- --ci`` and ``node tools/run_root_test_ui.mjs --ci`` exit 0
  with ``passed: true`` and ``e2e_checked: 4``. The ``js_suites`` count matches the
  discovered ``desktop/tests/js/check_*.mjs`` suites (at least 12).
* Unknown flags exit nonzero; ``--python ...`` without ``desktop/tests/run_test_ui.mjs``
  fails closed with exit 1 and ``browser_runner_evaluator_absent``.
* Delegation path propagates exact args, caller cwd, and nonzero exit status cleanly.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
_CORE_ROOT = str(REPO / "core")
if _CORE_ROOT not in sys.path:
    sys.path.insert(0, _CORE_ROOT)

from recursion_core.events import db as events_db

ROOT_PKG = REPO / "package.json"
ROOT_RUNNER = REPO / "tools" / "run_root_test_ui.mjs"
MEASURE_FPS = REPO / "desktop" / "tests" / "measure_surface_fps.mjs"
E2E_DIR = REPO / "desktop" / "tests" / "e2e"
E2E_PINNED = [
    "check_e2e_a11y.mjs",
    "check_e2e_desktop.mjs",
    "check_e2e_gui.mjs",
    "harness_bridge.py",
    "package.json",
    "run_ui_e2e.mjs",
]


def _expected_js_suites() -> int:
    js_dir = REPO / "desktop" / "tests" / "js"
    return sum(1 for p in js_dir.glob("check_*.mjs") if p.is_file())


def _git_blob(relpath: str) -> bytes | None:
    if not (REPO / ".git").exists():
        return None
    try:
        done = subprocess.run(
            ["git", "-C", str(REPO), "show", f"HEAD:{relpath}"],
            capture_output=True,
            timeout=30,
            check=False,
        )
    except OSError:
        return None
    return done.stdout if done.returncode == 0 else None


def _json_lines(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            out.append(json.loads(stripped))
    return out


def _last_json_line(text: str) -> dict:
    lines = _json_lines(text)
    if lines:
        return lines[-1]
    raise AssertionError(f"no JSON object line found in output:\n{text}")


def _ui_child_env(*, allow_wal_stub: bool = False) -> tuple[dict[str, str], bool]:
    env = dict(os.environ)
    env["PYTHON"] = sys.executable
    env.pop("RECURSION_ALLOW_SQLITE_WAL_STUB", None)
    native_sqlite = ".".join(str(part) for part in sqlite3.sqlite_version_info)
    needs_wal_stub = (
        events_db.sqlite_wal_refusal() is not None
        or events_db.sqlite_wal_affected(native_sqlite)
    )
    if allow_wal_stub and needs_wal_stub:
        env["RECURSION_ALLOW_SQLITE_WAL_STUB"] = "1"
    return env, needs_wal_stub


class RootPackageTestUiContractTest(unittest.TestCase):
    def test_root_package_and_runner_are_ascii_lf_and_valid(self) -> None:
        for rel, path in (("package.json", ROOT_PKG), ("tools/run_root_test_ui.mjs", ROOT_RUNNER)):
            with self.subTest(file=rel):
                self.assertTrue(path.is_file(), f"missing {rel}")
                raw = path.read_bytes()
                self.assertTrue(raw.isascii(), f"{rel} contains non-ASCII bytes")
                self.assertNotIn(b"\t", raw, f"{rel} contains tab bytes")
                self.assertTrue(raw.endswith(b"\n"), f"{rel} must end with LF")
                blob = _git_blob(rel)
                if blob is not None:
                    self.assertNotIn(b"\r", blob, f"committed {rel} contains CR")
                    self.assertTrue(blob.endswith(b"\n"))
                if os.name != "nt" or blob is None:
                    self.assertNotIn(b"\r", raw, f"{rel} contains CR")

        pkg = json.loads(ROOT_PKG.read_text(encoding="utf-8"))
        self.assertIs(True, pkg.get("private"))
        self.assertEqual("Apache-2.0", pkg.get("license"))
        self.assertEqual("node tools/run_root_test_ui.mjs", pkg.get("scripts", {}).get("test:ui"))
        self.assertEqual(">=22", pkg.get("engines", {}).get("node"))

    def test_desktop_e2e_retains_exact_six_contract_pinned_files(self) -> None:
        self.assertTrue(E2E_DIR.is_dir())
        names = sorted(p.name for p in E2E_DIR.iterdir() if p.is_file() and p.name != "package-lock.json")
        self.assertEqual(E2E_PINNED, names)


class RootPackageTestUiLiveExecutionTest(unittest.TestCase):
    def _require_node(self) -> str:
        node = shutil.which("node")
        if not node:
            self.skipTest("node is not on PATH")
        return node

    def _require_npm(self) -> str:
        npm = shutil.which("npm")
        if not npm:
            self.skipTest("npm is not on PATH")
        return npm

    def test_node_runner_and_npm_run_test_ui_ci_succeed(self) -> None:
        node = self._require_node()
        npm = self._require_npm()
        strict_env, needs_wal_stub = _ui_child_env(allow_wal_stub=False)
        run_env, _ = _ui_child_env(allow_wal_stub=True)

        if needs_wal_stub:
            probe_strict = subprocess.run(
                [node, str(MEASURE_FPS)],
                cwd=str(REPO),
                env=strict_env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertNotEqual(0, probe_strict.returncode, probe_strict.stdout + probe_strict.stderr)
            probe_obj = _last_json_line(probe_strict.stdout)
            self.assertIs(False, probe_obj["passed"])
            self.assertIs(False, probe_obj["sqlite_stubbed"])
            self.assertEqual("store_sqlite_wal_bug", probe_obj["reason"])

            direct_strict = subprocess.run(
                [node, str(ROOT_RUNNER), "--ci"],
                cwd=str(REPO),
                env=strict_env,
                capture_output=True,
                text=True,
                timeout=120,
                check=False,
            )
            self.assertNotEqual(0, direct_strict.returncode, direct_strict.stdout + direct_strict.stderr)
            strict_lines = _json_lines(direct_strict.stdout)
            self.assertGreaterEqual(len(strict_lines), 2, direct_strict.stdout)
            self.assertIs(False, strict_lines[-2]["passed"])
            self.assertFalse(strict_lines[-2].get("sqlite_stubbed", False))
            self.assertEqual("store_sqlite_wal_bug", strict_lines[-2]["reason"])
            self.assertIs(False, strict_lines[-1]["passed"])
            self.assertEqual("store_sqlite_wal_bug", strict_lines[-1]["reason"])

        # Direct node invocation with --ci.
        direct = subprocess.run(
            [node, str(ROOT_RUNNER), "--ci"],
            cwd=str(REPO),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(0, direct.returncode, direct.stdout + direct.stderr)
        direct_lines = _json_lines(direct.stdout)
        self.assertGreaterEqual(len(direct_lines), 2, direct.stdout)
        direct_fps, direct_obj = direct_lines[-2], direct_lines[-1]
        self.assertIs(True, direct_fps["passed"])
        self.assertIs(needs_wal_stub, direct_fps["sqlite_stubbed"])
        expected_js = _expected_js_suites()
        self.assertGreaterEqual(expected_js, 12)
        expected_summary = {
            "probe": "interactive_agent_human_surface",
            "mode": "ci",
            "e2e_checked": 4,
            "js_suites": expected_js,
            "passed": True,
        }
        if needs_wal_stub:
            expected_summary["sqlite_stubbed"] = True
        self.assertEqual(expected_summary, direct_obj)

        # Repo-root npm run test:ui -- --ci invocation.
        npm_run = subprocess.run(
            [npm, "run", "test:ui", "--", "--ci"],
            cwd=str(REPO),
            env=run_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(0, npm_run.returncode, npm_run.stdout + npm_run.stderr)
        npm_lines = _json_lines(npm_run.stdout)
        self.assertGreaterEqual(len(npm_lines), 2, npm_run.stdout)
        npm_fps, npm_obj = npm_lines[-2], npm_lines[-1]
        self.assertIs(True, npm_fps["passed"])
        self.assertIs(needs_wal_stub, npm_fps["sqlite_stubbed"])
        self.assertEqual(expected_summary, npm_obj)

    def test_unknown_flag_and_browser_mode_without_evaluator_fail_closed(self) -> None:
        node = self._require_node()
        bad_cases = (
            (["--unknown-flag"], "unknown_argument"),
            (["--unknown", "--python", "py"], "unknown_argument"),
            (["--python", "py", "--unknown"], "unknown_argument"),
            (["--python", "py1", "--python", "py2"], "duplicate_argument"),
            (["--python=py1", "--python=py2"], "duplicate_argument"),
        )
        browser_cases = (["--python", "python3"], ["--python=python3", "--out", "../out"])

        # Always verify standalone fail-closed parsing against a repo root without a delegated runner.
        with tempfile.TemporaryDirectory(prefix="root-ui-standalone-") as tmp_dir:
            for bad_args, want_reason in bad_cases:
                with self.subTest(mode="standalone", bad_args=bad_args):
                    script = (
                        f"import {{ runRootTestUi }} from {json.dumps(ROOT_RUNNER.as_uri())};\n"
                        f"process.exit(runRootTestUi({json.dumps(bad_args)}, "
                        f"{{ repoRoot: {json.dumps(tmp_dir)}, cwd: {json.dumps(tmp_dir)} }}));\n"
                    )
                    unknown = subprocess.run(
                        [node, "--input-type=module", "-e", script],
                        cwd=str(REPO),
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    self.assertEqual(2, unknown.returncode, unknown.stdout + unknown.stderr)
                    err_obj = _last_json_line(unknown.stderr)
                    self.assertFalse(err_obj["passed"])
                    self.assertEqual(want_reason, err_obj["reason"])

            for cli_args in browser_cases:
                with self.subTest(mode="standalone", args=cli_args):
                    script = (
                        f"import {{ runRootTestUi }} from {json.dumps(ROOT_RUNNER.as_uri())};\n"
                        f"process.exit(runRootTestUi({json.dumps(cli_args)}, "
                        f"{{ repoRoot: {json.dumps(tmp_dir)}, cwd: {json.dumps(tmp_dir)} }}));\n"
                    )
                    browser = subprocess.run(
                        [node, "--input-type=module", "-e", script],
                        cwd=str(REPO),
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    self.assertEqual(1, browser.returncode, browser.stdout + browser.stderr)
                    b_obj = _last_json_line(browser.stdout)
                    self.assertFalse(b_obj["passed"])
                    self.assertEqual("browser_runner_evaluator_absent", b_obj["reason"])

        if not (REPO / "desktop" / "tests" / "run_test_ui.mjs").is_file():
            for bad_args, want_reason in bad_cases:
                with self.subTest(mode="live_cli", bad_args=bad_args):
                    unknown = subprocess.run(
                        [node, str(ROOT_RUNNER), *bad_args],
                        cwd=str(REPO),
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    self.assertEqual(2, unknown.returncode, unknown.stdout + unknown.stderr)
                    err_obj = _last_json_line(unknown.stderr)
                    self.assertFalse(err_obj["passed"])
                    self.assertEqual(want_reason, err_obj["reason"])

            for cli_args in browser_cases:
                with self.subTest(mode="live_cli", args=cli_args):
                    browser = subprocess.run(
                        [node, str(ROOT_RUNNER), *cli_args],
                        cwd=str(REPO),
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    self.assertEqual(1, browser.returncode, browser.stdout + browser.stderr)
                    b_obj = _last_json_line(browser.stdout)
                    self.assertFalse(b_obj["passed"])
                    self.assertEqual("browser_runner_evaluator_absent", b_obj["reason"])

    def test_delegation_forwards_exact_args_caller_cwd_and_exit_status(self) -> None:
        node = self._require_node()
        with tempfile.TemporaryDirectory(prefix="root-ui-delegate-") as tmp_dir:
            tmp_path = Path(tmp_dir)
            caller_dir = tmp_path / "caller_subdir"
            caller_dir.mkdir()
            fake_runner = tmp_path / "desktop" / "tests" / "run_test_ui.mjs"
            fake_runner.parent.mkdir(parents=True)
            fake_runner.write_text(
                "import { writeFileSync } from 'node:fs';\n"
                "import { resolve } from 'node:path';\n"
                "const argv = process.argv.slice(2);\n"
                "const code = Number(argv[argv.indexOf('--exit') + 1]);\n"
                "const marker = argv[argv.indexOf('--marker') + 1];\n"
                "writeFileSync(resolve(process.cwd(), marker), JSON.stringify({ argv, cwd: process.cwd() }));\n"
                "process.exit(code);\n",
                encoding="utf-8",
            )
            script = (
                f"import {{ runRootTestUi }} from {json.dumps(ROOT_RUNNER.as_uri())};\n"
                f"const rc = runRootTestUi(['--python', 'py', '--out', '../o', '--marker', 'out.json', '--exit', '7'], "
                f"{{ repoRoot: {json.dumps(str(tmp_path))}, cwd: {json.dumps(str(caller_dir))} }});\n"
                "process.exit(rc);\n"
            )
            done = subprocess.run(
                [node, "--input-type=module", "-e", script],
                cwd=str(REPO),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(7, done.returncode, done.stdout + done.stderr)
            recorded = json.loads((caller_dir / "out.json").read_text(encoding="utf-8"))
            self.assertEqual(["--python", "py", "--out", "../o", "--marker", "out.json", "--exit", "7"], recorded["argv"])
            self.assertEqual(os.path.realpath(str(caller_dir)), os.path.realpath(recorded["cwd"]))

            # Delegated --ci stubbed output must be rejected without explicit opt-in and flagged when opted in.
            stub_runner = tmp_path / "desktop" / "tests" / "run_test_ui.mjs"
            stub_runner.write_text(
                "console.log(JSON.stringify({ probe: 'interactive_agent_human_surface', metric: 'fps', fps: 240, value: 240, passed: true, sqlite_stubbed: true }));\n"
                "console.log(JSON.stringify({ probe: 'interactive_agent_human_surface', mode: 'ci', e2e_checked: 4, js_suites: 12, passed: true }));\n",
                encoding="utf-8",
            )
            ci_script = (
                f"import {{ runRootTestUi }} from {json.dumps(ROOT_RUNNER.as_uri())};\n"
                f"process.exit(runRootTestUi(['--ci'], {{ repoRoot: {json.dumps(str(tmp_path))}, cwd: {json.dumps(str(caller_dir))} }}));\n"
            )
            no_opt = dict(os.environ)
            no_opt.pop("RECURSION_ALLOW_SQLITE_WAL_STUB", None)
            refused = subprocess.run([node, "--input-type=module", "-e", ci_script], cwd=str(REPO), env=no_opt, capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(1, refused.returncode, refused.stdout + refused.stderr)
            refused_sum = _json_lines(refused.stdout)[-1]
            self.assertEqual((False, True, "fps_probe_sqlite_stubbed"), (refused_sum["passed"], refused_sum["sqlite_stubbed"], refused_sum["reason"]))

            opted = dict(no_opt, RECURSION_ALLOW_SQLITE_WAL_STUB="1")
            allowed = subprocess.run([node, "--input-type=module", "-e", ci_script], cwd=str(REPO), env=opted, capture_output=True, text=True, timeout=60, check=False)
            self.assertEqual(0, allowed.returncode, allowed.stdout + allowed.stderr)
            allowed_sum = _json_lines(allowed.stdout)[-1]
            self.assertEqual({
                "probe": "interactive_agent_human_surface", "mode": "ci",
                "e2e_checked": 4, "js_suites": 12, "passed": True, "sqlite_stubbed": True,
            }, allowed_sum)

    def test_init_cwd_honored_only_under_npm_test_ui_lifecycle(self) -> None:
        node = self._require_node()
        with tempfile.TemporaryDirectory(prefix="root-ui-initcwd-") as tmp_dir:
            init_dir = Path(tmp_dir) / "outer_caller"
            init_dir.mkdir()
            script = (
                f"import {{ resolveCallerCwd }} from {json.dumps(ROOT_RUNNER.as_uri())};\n"
                f"const d = {json.dumps(str(init_dir))};\n"
                "process.stdout.write(JSON.stringify({\n"
                "  absent: resolveCallerCwd(null, { INIT_CWD: d }),\n"
                "  other: resolveCallerCwd(null, { INIT_CWD: d, npm_lifecycle_event: 'build' }),\n"
                "  test_ui: resolveCallerCwd(null, { INIT_CWD: d, npm_lifecycle_event: 'test:ui' }),\n"
                "}));\n"
            )
            done = subprocess.run(
                [node, "--input-type=module", "-e", script],
                cwd=str(REPO),
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(0, done.returncode, done.stdout + done.stderr)
            got = json.loads(done.stdout)
            self.assertEqual(os.path.realpath(str(REPO)), os.path.realpath(got["absent"]))
            self.assertEqual(os.path.realpath(str(REPO)), os.path.realpath(got["other"]))
            self.assertEqual(os.path.realpath(str(init_dir)), os.path.realpath(got["test_ui"]))

    def test_symlinked_entrypoint_executes_cli_instead_of_exiting_silently(self) -> None:
        node = self._require_node()
        with tempfile.TemporaryDirectory(prefix="root-ui-symlink-") as tmp_dir:
            link_repo = Path(tmp_dir) / "linked_repo"
            is_junction = False
            try:
                os.symlink(str(REPO), str(link_repo), target_is_directory=True)
            except OSError as exc:
                if os.name == "nt":
                    mk = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(link_repo), str(REPO)],
                        capture_output=True, text=True, timeout=30, check=False,
                    )
                    if mk.returncode == 0 and link_repo.exists():
                        is_junction = True
                if not is_junction:
                    self.skipTest(f"directory symlink unavailable on this host: {exc}")
            try:
                linked_runner = link_repo / "tools" / "run_root_test_ui.mjs"
                if not (REPO / "desktop" / "tests" / "run_test_ui.mjs").is_file():
                    bogus = subprocess.run(
                        [node, str(linked_runner), "--bogus"],
                        cwd=str(link_repo),
                        capture_output=True,
                        text=True,
                        timeout=60,
                        check=False,
                    )
                    self.assertEqual(2, bogus.returncode, bogus.stdout + bogus.stderr)
                    self.assertEqual("unknown_argument", _last_json_line(bogus.stderr)["reason"])

                run_env, needs_wal_stub = _ui_child_env(allow_wal_stub=True)
                ci = subprocess.run(
                    [node, str(linked_runner), "--ci"],
                    cwd=str(link_repo),
                    env=run_env,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                self.assertEqual(0, ci.returncode, ci.stdout + ci.stderr)
                ci_lines = _json_lines(ci.stdout)
                self.assertGreaterEqual(len(ci_lines), 2, ci.stdout)
                self.assertIs(needs_wal_stub, ci_lines[-2]["sqlite_stubbed"])
                expected_js = _expected_js_suites()
                self.assertGreaterEqual(expected_js, 12)
                expected_ci = {
                    "probe": "interactive_agent_human_surface",
                    "mode": "ci",
                    "e2e_checked": 4,
                    "js_suites": expected_js,
                    "passed": True,
                }
                if needs_wal_stub:
                    expected_ci["sqlite_stubbed"] = True
                self.assertEqual(expected_ci, ci_lines[-1])
            finally:
                if is_junction and link_repo.exists():
                    os.rmdir(link_repo)


if __name__ == "__main__":
    unittest.main()
