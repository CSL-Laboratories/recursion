"""Contract and live tests for repo-root `package.json` and `tools/run_root_test_ui.mjs`.

Verifies:
* Repo-root ``package.json`` and ``tools/run_root_test_ui.mjs`` are pure 7-bit ASCII LF
  with zero tabs, ``private: true``, Apache-2.0 license, and ``test:ui`` script.
* ``desktop/tests/e2e/`` retains its exact six contract-pinned files untouched.
* Live ``npm run test:ui -- --ci`` and ``node tools/run_root_test_ui.mjs --ci`` exit 0
  with ``passed: true``, ``e2e_checked: 4``, and ``js_suites: 12``.
* Unknown flags exit nonzero; ``--python ...`` without ``desktop/tests/run_test_ui.mjs``
  fails closed with exit 1 and ``browser_runner_evaluator_absent``.
* Delegation path propagates exact args, caller cwd, and nonzero exit status cleanly.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
ROOT_PKG = REPO / "package.json"
ROOT_RUNNER = REPO / "tools" / "run_root_test_ui.mjs"
E2E_DIR = REPO / "desktop" / "tests" / "e2e"
E2E_PINNED = [
    "check_e2e_a11y.mjs",
    "check_e2e_desktop.mjs",
    "check_e2e_gui.mjs",
    "harness_bridge.py",
    "package.json",
    "run_ui_e2e.mjs",
]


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


def _last_json_line(text: str) -> dict:
    for line in reversed(text.splitlines()):
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            return json.loads(stripped)
    raise AssertionError(f"no JSON object line found in output:\n{text}")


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

        # Direct node invocation with --ci.
        direct = subprocess.run(
            [node, str(ROOT_RUNNER), "--ci"],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(0, direct.returncode, direct.stdout + direct.stderr)
        direct_obj = _last_json_line(direct.stdout)
        self.assertEqual(
            {
                "probe": "interactive_agent_human_surface",
                "mode": "ci",
                "e2e_checked": 4,
                "js_suites": 12,
                "passed": True,
            },
            direct_obj,
        )

        # Repo-root npm run test:ui -- --ci invocation.
        npm_run = subprocess.run(
            [npm, "run", "test:ui", "--", "--ci"],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(0, npm_run.returncode, npm_run.stdout + npm_run.stderr)
        npm_obj = _last_json_line(npm_run.stdout)
        self.assertTrue(npm_obj["passed"])
        self.assertEqual(4, npm_obj["e2e_checked"])
        self.assertEqual(12, npm_obj["js_suites"])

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

                ci = subprocess.run(
                    [node, str(linked_runner), "--ci"],
                    cwd=str(link_repo),
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
                self.assertEqual(0, ci.returncode, ci.stdout + ci.stderr)
                obj = _last_json_line(ci.stdout)
                self.assertTrue(obj["passed"])
                self.assertEqual((4, 12), (obj["e2e_checked"], obj["js_suites"]))
            finally:
                if is_junction and link_repo.exists():
                    os.rmdir(link_repo)


if __name__ == "__main__":
    unittest.main()
