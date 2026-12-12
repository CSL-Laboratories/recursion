"""Negative tests for fsmonitor, hooks, and ssh command git config isolation and env scrubbing.

Overrides target bare-repo discovery plus core.fsmonitor, core.hooksPath, and core.sshCommand;
named filter.<driver> entries have no generic -c override and remain scoped to the harness's
own checkout.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from recursion_core.child_env import build_child_env
from recursion_core.daemon import evidence_e2e
from recursion_core.setup import observe
from recursion_core.subscription_routes import check_copilot_own_loop, check_nous_own_loop


class GitConfigIsolationTests(unittest.TestCase):
    def test_safe_git_argv_overrides_fsmonitor_hooks_and_ssh_config(self) -> None:
        argv = evidence_e2e._safe_git_argv("/tmp/sample-repo", "status", "--porcelain")
        self.assertEqual(argv[0], "git")
        pairs = [(argv[i], argv[i + 1]) for i in range(1, len(argv) - 1) if argv[i] == "-c"]
        values = [val for _, val in pairs]
        self.assertIn("safe.bareRepository=explicit", values)
        self.assertIn("core.fsmonitor=", values)
        self.assertIn("core.hooksPath=" + os.devnull, values)
        self.assertIn("core.sshCommand=", values)
        self.assertLess(argv.index("-c"), argv.index("-C"))
        self.assertEqual(argv[-2:], ["status", "--porcelain"])

    @unittest.skipUnless(shutil.which("git"), "git binary unavailable")
    def test_safe_git_argv_blocks_fsmonitor_in_real_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = pathlib.Path(tmp) / "repo"
            repo.mkdir()
            marker = pathlib.Path(tmp) / "fsmonitor-triggered"
            base_env = dict(os.environ)
            base_env["GIT_CONFIG_NOSYSTEM"] = "1"
            base_env["GIT_CONFIG_GLOBAL"] = os.devnull
            subprocess.run(["git", "init", str(repo)], check=True, capture_output=True, env=base_env)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@e.invalid"],
                           check=True, capture_output=True, env=base_env)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "t"],
                           check=True, capture_output=True, env=base_env)
            (repo / "readme.txt").write_text("hello\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "readme.txt"],
                           check=True, capture_output=True, env=base_env)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "initial"],
                           check=True, capture_output=True, env=base_env)
            marker_posix = marker.as_posix()
            subprocess.run(
                ["git", "-C", str(repo), "config", "core.fsmonitor", f"sh -c 'echo ran > \"{marker_posix}\"'"],
                check=True, capture_output=True, env=base_env,
            )
            nested_bare = repo / "nested"
            nested_bare.mkdir()
            subprocess.run(["git", "init", "--bare", str(nested_bare)], check=True, capture_output=True, env=base_env)

            res_status = subprocess.run(
                evidence_e2e._safe_git_argv(repo, "status", "--porcelain"),
                capture_output=True, text=True, env=base_env, check=False,
            )
            res_head = subprocess.run(
                evidence_e2e._safe_git_argv(repo, "rev-parse", "HEAD"),
                capture_output=True, text=True, env=base_env, check=False,
            )
            self.assertEqual(res_status.returncode, 0)
            self.assertEqual(res_head.returncode, 0)
            self.assertFalse(marker.exists(), "core.fsmonitor ran despite command-line overrides")

    def test_observe_git_parser_never_spawns_subprocess(self) -> None:
        raw = (
            b"[core]\n"
            b"    fsmonitor = /bin/evil\n"
            b"    sshCommand = /bin/evil\n"
            b"    hooksPath = /tmp/evil-hooks\n"
            b"[user]\n"
            b"    name = Sample User\n"
            b"    email = sample@example.invalid\n"
        )
        with mock.patch("subprocess.run", side_effect=AssertionError("git subprocess must not run")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("git subprocess must not run")):
            parsed = observe._allow_git(raw)
        self.assertEqual(parsed, {"user_name_present": True, "user_email_present": True})

    def test_child_env_drops_git_and_loader_injection_vars(self) -> None:
        hostile = {
            "GIT_CONFIG_PARAMETERS": "'core.fsmonitor=evil'",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.sshCommand",
            "GIT_CONFIG_VALUE_0": "evil",
            "GIT_SSH_COMMAND": "evil",
            "GIT_EXEC_PATH": "/tmp/evil",
            "GIT_TEMPLATE_DIR": "/tmp/evil",
            "GIT_EXTERNAL_DIFF": "evil",
            "GIT_DIR": "/tmp/evil.git",
            "GIT_WORK_TREE": "/tmp/evil",
            "LD_PRELOAD": "/tmp/evil.so",
            "DYLD_INSERT_LIBRARIES": "/tmp/evil.dylib",
            "PYTHONPATH": "/tmp/evil-py",
            "NODE_OPTIONS": "--require=/tmp/evil.js",
        }
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "route-home")
            os.mkdir(home)
            if hasattr(os, "chmod") and os.name == "posix":
                os.chmod(home, 0o700)
            validated = build_child_env("claude_code", home=home, auth_mode="subscription", parent=hostile)
        for key in hostile:
            self.assertNotIn(key, validated)
            self.assertIn(key, validated.dropped)

    def test_own_loop_routes_strip_git_config_and_loader_vars(self) -> None:
        hostile = {
            "GIT_CONFIG_PARAMETERS": "'core.fsmonitor=evil'",
            "GIT_CONFIG_COUNT": "1",
            "GIT_SSH_COMMAND": "evil",
            "AWS_SECRET_ACCESS_KEY": "secret",
            "LD_PRELOAD": "/tmp/evil.so",
            "PYTHONPATH": "/tmp/evil-py",
            "LANG": "C.UTF-8",
        }
        cop = check_copilot_own_loop(
            {"engine": "copilot", "auth": "subscription", "method": "copilot_cli_sign_in"},
            hostile, has_copilot_login=lambda: True,
        )
        nous = check_nous_own_loop(
            {"engine": "nous", "auth": "subscription", "method": "hermes_local_proxy",
             "base_url": "http://127.0.0.1:18080"},
            hostile, current_user="op", interactive_users=("op",),
        )
        for decision in (cop, nous):
            for key in ("GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_SSH_COMMAND",
                        "AWS_SECRET_ACCESS_KEY", "LD_PRELOAD", "PYTHONPATH"):
                self.assertNotIn(key, decision.child_env)
                self.assertIn(key, decision.removed_env)
            self.assertEqual(decision.child_env.get("LANG"), "C.UTF-8")


if __name__ == "__main__":
    unittest.main()
