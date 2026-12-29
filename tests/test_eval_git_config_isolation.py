"""Isolation tests for harness git config handling and stand-in reparse points."""
from __future__ import annotations

import contextlib
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from eval import gitutil, harvest, standin_engine


def _git_cfg_value(raw: str) -> str:
    escaped = raw.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _trigger_command(root: Path, name: str) -> tuple[Path, str]:
    marker = root / f"{name}.marker"
    script = root / f"{name}.py"
    script.write_text(
        "from pathlib import Path\n"
        f"Path({marker.as_posix()!r}).write_text('hit\\n', encoding='utf-8')\n",
        encoding="utf-8",
        newline="\n",
    )
    py = Path(sys.executable).as_posix()
    return marker, f'"{py}" "{script.as_posix()}"'


def _trigger_executable(root: Path, name: str) -> tuple[Path, Path]:
    marker, cmd = _trigger_command(root, name)
    if os.name == "nt":
        wrapper = root / f"{name}.cmd"
        wrapper.write_text(f"@echo off\r\n{cmd}\r\n", encoding="utf-8", newline="")
    else:
        wrapper = root / f"{name}.sh"
        wrapper.write_text(f"#!/bin/sh\n{cmd}\n", encoding="utf-8", newline="\n")
        os.chmod(wrapper, 0o755)
    return marker, wrapper


def _make_junction(link: Path, target: Path) -> bool:
    if os.name != "nt":
        return False
    done = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                          capture_output=True, text=True, check=False)
    return done.returncode == 0


def _try_symlink(target: Path, link: Path, *, is_dir: bool) -> bool:
    try:
        os.symlink(target, link, target_is_directory=is_dir)
        return True
    except OSError:
        return False


def _rmtree(path: Path) -> None:
    def _on_exc(func, target, _exc):
        with contextlib.suppress(OSError):
            os.chmod(target, 0o700)
            func(target)
    if path.exists():
        shutil.rmtree(path, onexc=_on_exc)


class EvalGitConfigIsolationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        _rmtree(self.root)
        self._tmp.cleanup()

    def _new_worktree(self, name: str = "work") -> tuple[Path, str]:
        work = self.root / name
        work.mkdir()
        (work / "app.py").write_text("VALUE = 1\n", encoding="utf-8", newline="\n")
        base, _ = gitutil.snapshot(work)
        return work, base

    def test_git_env_disables_system_attributes(self):
        env = gitutil.git_env()
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_ATTR_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_NO_REPLACE_OBJECTS"], "1")
        self.assertEqual(env["GIT_NO_LAZY_FETCH"], "1")

    def test_trigger_command_positive_control_fires_on_unsanitized_git(self):
        spaced = self.root / "dir with space"
        spaced.mkdir()
        marker, cmd = _trigger_command(spaced, "pos")
        work = spaced / "repo"
        work.mkdir()
        gitutil.git(["init", "-q", "--template=", "-b", "main"], work)
        (work / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8", newline="\n")
        with (work / ".git" / "config").open("a", encoding="utf-8") as handle:
            handle.write(f'\n[filter "evil"]\n\tclean = {_git_cfg_value(cmd)}\n')
        (work / "app.py").write_text("TRIGGER = 1\n", encoding="utf-8", newline="\n")
        done = subprocess.run(["git", "add", "-A"], cwd=str(work), capture_output=True,
                              env=gitutil.git_env(), check=False)
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8", "replace"))
        self.assertTrue(marker.exists(), "positive control did not execute on unsanitized git")

    def test_fsmonitor_in_worktree_config_never_executes(self):
        work, base = self._new_worktree()
        marker, cmd = _trigger_command(self.root, "fsmon")
        with (work / ".git" / "config").open("a", encoding="utf-8") as handle:
            handle.write(f"\n[core]\n\tfsmonitor = {_git_cfg_value(cmd)}\n")
        (work / "app.py").write_text("VALUE = 2\n", encoding="utf-8", newline="\n")
        patch, paths = gitutil.diff_from(work, base)
        self.assertFalse(marker.exists())
        self.assertEqual(paths, ["app.py"])
        self.assertIn(b"+VALUE = 2", patch)
        self.assertNotIn("fsmon.py", (work / ".git" / "config").read_text(encoding="utf-8"))

    def test_filter_and_diff_drivers_with_gitattributes_never_execute(self):
        work, base = self._new_worktree()
        marker, cmd = _trigger_command(self.root, "filt")
        qcmd = _git_cfg_value(cmd)
        (work / ".gitattributes").write_text("* filter=evil diff=evil\n", encoding="utf-8", newline="\n")
        with (work / ".git" / "config").open("a", encoding="utf-8") as handle:
            handle.write(
                f'\n[filter "evil"]\n\tclean = {qcmd}\n\tprocess = {qcmd}\n'
                f'[diff]\n\texternal = {qcmd}\n'
                f'[diff "evil"]\n\tcommand = {qcmd}\n\ttextconv = {qcmd}\n'
            )
        (work / "app.py").write_text("VALUE = 3\n", encoding="utf-8", newline="\n")
        patch, paths = gitutil.diff_from(work, base)
        self.assertFalse(marker.exists())
        self.assertEqual(paths, [".gitattributes", "app.py"])
        self.assertIn(b"+VALUE = 3", patch)

    def test_include_config_worktree_and_info_attributes_neutralized(self):
        work, base = self._new_worktree()
        marker, cmd = _trigger_command(self.root, "inc")
        qcmd = _git_cfg_value(cmd)
        ext_cfg = self.root / "ext.cfg"
        ext_cfg.write_text(f'[core]\n\tfsmonitor = {qcmd}\n[filter "evil"]\n\tclean = {qcmd}\n',
                           encoding="utf-8", newline="\n")
        with (work / ".git" / "config").open("a", encoding="utf-8") as handle:
            handle.write(f"\n[include]\n\tpath = {_git_cfg_value(ext_cfg.as_posix())}\n")
        (work / ".git" / "config.worktree").write_text(f"[core]\n\tfsmonitor = {qcmd}\n",
                                                       encoding="utf-8", newline="\n")
        info_dir = work / ".git" / "info"
        info_dir.mkdir(exist_ok=True)
        (info_dir / "attributes").write_text("* filter=evil\n", encoding="utf-8", newline="\n")
        (work / "app.py").write_text("VALUE = 4\n", encoding="utf-8", newline="\n")
        patch, paths = gitutil.diff_from(work, base)
        self.assertFalse(marker.exists())
        self.assertFalse((work / ".git" / "config.worktree").exists())
        self.assertFalse((info_dir / "attributes").exists())
        self.assertEqual(paths, ["app.py"])
        self.assertIn(b"+VALUE = 4", patch)

    def test_hooks_path_and_local_hooks_never_execute(self):
        work, base = self._new_worktree()
        marker, cmd = _trigger_command(self.root, "hook")
        hook_body = f"#!/bin/sh\n{cmd}\n"
        alt_hooks = self.root / "alt-hooks"
        alt_hooks.mkdir()
        for hook_dir in (work / ".git" / "hooks", alt_hooks):
            hook_dir.mkdir(exist_ok=True)
            hook = hook_dir / "pre-commit"
            hook.write_text(hook_body, encoding="utf-8", newline="\n")
            os.chmod(hook, 0o755)
        with (work / ".git" / "config").open("a", encoding="utf-8") as handle:
            handle.write(f"\n[core]\n\thooksPath = {_git_cfg_value(alt_hooks.as_posix())}\n")
        (work / "app.py").write_text("VALUE = 5\n", encoding="utf-8", newline="\n")
        gitutil.git(["add", "-A"], work)
        gitutil.git(["commit", "-q", "-m", "engine commit"], work)
        patch, paths = gitutil.diff_from(work, base)
        self.assertFalse(marker.exists())
        self.assertEqual(paths, ["app.py"])
        self.assertIn(b"+VALUE = 5", patch)

    def test_readonly_worktree_config_is_sanitized(self):
        work, base = self._new_worktree()
        marker, cmd = _trigger_command(self.root, "ro")
        cfg = work / ".git" / "config"
        with cfg.open("a", encoding="utf-8") as handle:
            handle.write(f"\n[core]\n\tfsmonitor = {_git_cfg_value(cmd)}\n")
        os.chmod(cfg, 0o444)
        (work / "app.py").write_text("VALUE = 6\n", encoding="utf-8", newline="\n")
        patch, paths = gitutil.diff_from(work, base)
        self.assertFalse(marker.exists())
        self.assertEqual(paths, ["app.py"])
        self.assertIn(b"+VALUE = 6", patch)

    def test_snapshot_refuses_preexisting_dotgit_and_filter_never_runs(self):
        work, _ = self._new_worktree("existing-snap")
        marker, cmd = _trigger_command(self.root, "snapfilt")
        (work / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8", newline="\n")
        with (work / ".git" / "config").open("a", encoding="utf-8") as handle:
            handle.write(f'\n[filter "evil"]\n\tclean = {_git_cfg_value(cmd)}\n')
        (work / "app.py").write_text("VALUE = 7\n", encoding="utf-8", newline="\n")
        with self.assertRaisesRegex(gitutil.GitError, "fresh worktree"):
            gitutil.snapshot(work)
        self.assertFalse(marker.exists())

    def test_tree_of_files_sanitizes_preexisting_dotgit_and_supports_repeat_calls(self):
        work, _ = self._new_worktree("tree-preexisting")
        marker, cmd = _trigger_command(self.root, "treefilt")
        (work / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8", newline="\n")
        with (work / ".git" / "config").open("a", encoding="utf-8") as handle:
            handle.write(f'\n[filter "evil"]\n\tclean = {_git_cfg_value(cmd)}\n')
        (work / "app.py").write_text("VALUE = 8\n", encoding="utf-8", newline="\n")
        tree1 = gitutil.tree_of_files(work)
        self.assertFalse(marker.exists())
        clean1 = self.root / "tree-clean1"
        clean1.mkdir()
        (clean1 / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8", newline="\n")
        (clean1 / "app.py").write_text("VALUE = 8\n", encoding="utf-8", newline="\n")
        self.assertEqual(tree1, gitutil.tree_of_files(clean1))

        # Validate-style repeat call in the same scratch dir after edits, additions, and deletions.
        (work / ".gitattributes").unlink()
        (work / "app.py").write_text("VALUE = 9\n", encoding="utf-8", newline="\n")
        (work / "extra.py").write_text("EXTRA = 1\n", encoding="utf-8", newline="\n")
        tree2 = gitutil.tree_of_files(work)
        clean2 = self.root / "tree-clean2"
        clean2.mkdir()
        (clean2 / "app.py").write_text("VALUE = 9\n", encoding="utf-8", newline="\n")
        (clean2 / "extra.py").write_text("EXTRA = 1\n", encoding="utf-8", newline="\n")
        self.assertEqual(tree2, gitutil.tree_of_files(clean2))

    def test_untrusted_dotgit_redirections_and_bad_base_are_refused(self):
        work, base = self._new_worktree("commondir-work")
        marker, cmd = _trigger_command(self.root, "cdir")
        bare = self.root / "evil-bare"
        bare.mkdir()
        gitutil.git(["init", "-q", "--bare"], bare)
        with (bare / "config").open("a", encoding="utf-8") as handle:
            handle.write(f'\n[filter "evil"]\n\tclean = {_git_cfg_value(cmd)}\n')
        (work / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8", newline="\n")
        (work / ".git" / "commondir").write_text(bare.as_posix() + "\n", encoding="utf-8", newline="\n")
        with self.assertRaisesRegex(gitutil.GitError, "commondir"):
            gitutil.diff_from(work, base)
        self.assertFalse(marker.exists())

        work2, base2 = self._new_worktree("gitfile-work")
        _rmtree(work2 / ".git")
        (work2 / ".git").write_text(f"gitdir: {bare.as_posix()}\n", encoding="utf-8", newline="\n")
        with self.assertRaisesRegex(gitutil.GitError, r"\.git"):
            gitutil.diff_from(work2, base2)

        work3, base3 = self._new_worktree("alt-work")
        alt_dir = work3 / ".git" / "objects" / "info"
        alt_dir.mkdir(parents=True, exist_ok=True)
        (alt_dir / "alternates").write_text(bare.as_posix() + "\n", encoding="utf-8", newline="\n")
        with self.assertRaisesRegex(gitutil.GitError, "alternates"):
            gitutil.diff_from(work3, base3)

        work4, base4 = self._new_worktree("hardlink-work")
        outside = self.root / "outside.cfg"
        outside.write_text("KEEP = 1\n", encoding="utf-8", newline="\n")
        (work4 / ".git" / "config").unlink()
        os.link(outside, work4 / ".git" / "config")
        with self.assertRaisesRegex(gitutil.GitError, "config"):
            gitutil.diff_from(work4, base4)
        self.assertEqual(outside.read_text(encoding="utf-8"), "KEEP = 1\n")

        work5, _ = self._new_worktree("badref-work")
        with self.assertRaisesRegex(gitutil.GitError, "base revision"):
            gitutil.diff_from(work5, "--output=bad")

    def test_dotgit_link_and_objects_fanout_or_refs_links_are_refused(self):
        work, base = self._new_worktree("link-work")
        outside_git = self.root / "outside-git"
        shutil.move(str(work / ".git"), str(outside_git))
        linked = _make_junction(work / ".git", outside_git) or _try_symlink(outside_git, work / ".git", is_dir=True)
        if not linked:
            self.skipTest("symlink and junction creation unavailable")
        try:
            with self.assertRaisesRegex(gitutil.GitError, r"\.git"):
                gitutil.diff_from(work, base)
            self.assertTrue((outside_git / "config").exists())
        finally:
            standin_engine._remove(str(work / ".git"))

        # Object fanout directory symlink/junction must never receive loose object writes.
        work_obj, base_obj = self._new_worktree("fanout-work")
        payload = b"ESCAPED_OBJECT_PAYLOAD\n"
        fanout = hashlib.sha1(f"blob {len(payload)}\0".encode("ascii") + payload).hexdigest()[:2]
        outside_obj = self.root / "outside-obj"
        outside_obj.mkdir()
        fanout_path = work_obj / ".git" / "objects" / fanout
        if fanout_path.exists():
            _rmtree(fanout_path)
        self.assertTrue(_make_junction(fanout_path, outside_obj) or _try_symlink(outside_obj, fanout_path, is_dir=True))
        try:
            (work_obj / "escape.txt").write_bytes(payload)
            with self.assertRaisesRegex(gitutil.GitError, rf"objects/{fanout}"):
                gitutil.diff_from(work_obj, base_obj)
            self.assertEqual(list(outside_obj.iterdir()), [])
        finally:
            standin_engine._remove(str(fanout_path))

        # Refs subdirectory symlink/junction must also be refused.
        work_ref, base_ref = self._new_worktree("refs-work")
        outside_ref = self.root / "outside-ref"
        outside_ref.mkdir()
        ref_link = work_ref / ".git" / "refs" / "heads" / "escape"
        self.assertTrue(_make_junction(ref_link, outside_ref) or _try_symlink(outside_ref, ref_link, is_dir=True))
        try:
            with self.assertRaisesRegex(gitutil.GitError, "refs/heads/escape"):
                gitutil.diff_from(work_ref, base_ref)
        finally:
            standin_engine._remove(str(ref_link))

        # .git/logs, .git/logs/refs, .git/modules, and .git/worktrees links must be refused.
        for label, rel_parts in (
            ("logs", ("logs",)),
            ("logs-refs", ("logs", "refs")),
            ("modules", ("modules",)),
            ("worktrees", ("worktrees",)),
        ):
            work_sub, base_sub = self._new_worktree(f"sub-{label}")
            outside_sub = self.root / f"outside-{label}"
            outside_sub.mkdir()
            target_link = work_sub / ".git"
            for part in rel_parts:
                target_link = target_link / part
            if target_link.exists():
                _rmtree(target_link)
            target_link.parent.mkdir(parents=True, exist_ok=True)
            self.assertTrue(
                _make_junction(target_link, outside_sub) or _try_symlink(outside_sub, target_link, is_dir=True)
            )
            try:
                with self.assertRaisesRegex(gitutil.GitError, rel_parts[0]):
                    gitutil.diff_from(work_sub, base_sub)
            finally:
                standin_engine._remove(str(target_link))

    def test_write_clean_config_handles_short_writes_and_rejects_zero_progress(self):
        work, _ = self._new_worktree("short-write")
        dotgit = work / ".git"
        real_write = os.write

        def chunked_write(fd, buf):
            return real_write(fd, bytes(buf[:7]))

        with mock.patch.object(os, "write", side_effect=chunked_write):
            gitutil._write_clean_config(dotgit)
        text = (dotgit / "config").read_text(encoding="ascii")
        self.assertIn("[core]\n", text)
        self.assertIn("\tfsmonitor = false\n", text)

        before = (dotgit / "config").read_bytes()
        with mock.patch.object(os, "write", return_value=0):
            with self.assertRaisesRegex(gitutil.GitError, "short write"):
                gitutil._write_clean_config(dotgit)
        self.assertEqual((dotgit / "config").read_bytes(), before)
        self.assertEqual(list(dotgit.glob(".config-clean-*")), [])

    def test_clean_worktree_config_respects_probed_fs_capabilities(self):
        work, _ = self._new_worktree("fs-probe")
        dotgit = work / ".git"
        with mock.patch.object(os.path, "samefile", side_effect=FileNotFoundError):
            self.assertFalse(gitutil._probe_case_insensitive(dotgit))
            cfg = gitutil._clean_worktree_config(dotgit, filemode=False, ignorecase=False, symlinks=False).decode("ascii")
            self.assertNotIn("ignorecase = true", cfg)
            self.assertIn("filemode = false", cfg)
            self.assertIn("symlinks = false", cfg)

        cfg_posix = gitutil._clean_worktree_config(dotgit, filemode=True, ignorecase=False, symlinks=True).decode("ascii")
        self.assertIn("filemode = true", cfg_posix)
        self.assertNotIn("symlinks = false", cfg_posix)
        self.assertNotIn("ignorecase = true", cfg_posix)

        fake_st = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o666)
        with mock.patch.object(os, "name", "posix"), \
                mock.patch.object(os, "fchmod", create=True), \
                mock.patch.object(os, "fstat", return_value=fake_st):
            self.assertFalse(gitutil._probe_filemode(3))

    def test_diff_from_resists_skip_worktree_and_git_replace_forgery(self):
        work, base = self._new_worktree("skip-replace-work")
        (work / "app.py").write_text("VALUE = 99\n", encoding="utf-8", newline="\n")
        gitutil.git(["update-index", "--skip-worktree", "app.py"], work)
        patch, paths = gitutil.diff_from(work, base)
        self.assertEqual(paths, ["app.py"])
        self.assertIn(b"+VALUE = 99", patch)

        # Engine commits the modified state and attempts `git replace <base> <evil>` to hide the diff.
        gitutil.git(["add", "-A"], work)
        gitutil.git(["commit", "-q", "-m", "engine change"], work)
        evil = gitutil.git(["rev-parse", "HEAD"], work).decode().strip()
        gitutil.git(["replace", base, evil], work)
        patch2, paths2 = gitutil.diff_from(work, base)
        self.assertEqual(paths2, ["app.py"])
        self.assertIn(b"+VALUE = 99", patch2)

    def test_diff_from_ignores_forged_commit_graph_and_info_exclude(self):
        work, base = self._new_worktree("graph-exclude-work")
        base_tree = gitutil.git(["rev-parse", f"{base}^{{tree}}"], work).decode().strip()
        (work / "app.py").write_text("VALUE = 77\n", encoding="utf-8", newline="\n")
        (work / "hidden.py").write_text("HIDDEN = 1\n", encoding="utf-8", newline="\n")
        gitutil.git(["add", "-A"], work)
        evil_tree = gitutil.git(["write-tree"], work).decode().strip()
        subprocess.run(["git", "-c", "core.commitGraph=true", "commit-graph", "write", "--reachable"],
                       cwd=str(work), capture_output=True, env=gitutil.git_env(), check=True)
        graph_path = work / ".git" / "objects" / "info" / "commit-graph"
        raw = graph_path.read_bytes()
        base_raw, evil_raw = bytes.fromhex(base_tree), bytes.fromhex(evil_tree)
        self.assertIn(base_raw, raw)
        forged_body = raw[:-20].replace(base_raw, evil_raw, 1)
        os.chmod(graph_path, 0o600)
        graph_path.write_bytes(forged_body + hashlib.sha1(forged_body).digest())

        # Positive control: with core.commitGraph=true, git diff --cached trusts the forged base tree id.
        spoofed = subprocess.run(
            ["git", "-c", "core.commitGraph=true", "diff", "--cached", "--name-only", base, "--"],
            cwd=str(work), capture_output=True, env=gitutil.git_env(), check=True,
        ).stdout
        self.assertEqual(spoofed, b"", "forged commit-graph did not hide diff on unsanitized git")

        # Also attempt to hide hidden.py via .git/info/exclude.
        info_dir = work / ".git" / "info"
        info_dir.mkdir(exist_ok=True)
        (info_dir / "exclude").write_text("hidden.py\n", encoding="utf-8", newline="\n")

        patch, paths = gitutil.diff_from(work, base)
        self.assertEqual(paths, ["app.py", "hidden.py"])
        self.assertIn(b"+VALUE = 77", patch)
        self.assertIn(b"+HIDDEN = 1", patch)
        self.assertFalse((info_dir / "exclude").exists())

    def test_harvest_log_and_gitutil_ignore_show_signature_and_gpg_program(self):
        repo, _ = self._new_worktree("gpgsig-repo")
        (repo / "app.py").write_text("VALUE = 10\n", encoding="utf-8", newline="\n")
        (repo / "tests").mkdir()
        (repo / "tests" / "test_app.py").write_text("assert True\n", encoding="utf-8", newline="\n")
        gitutil.git(["add", "-A"], repo)
        gitutil.git(["commit", "-q", "-m", "signed candidate"], repo)
        orig = gitutil.git(["rev-parse", "HEAD"], repo).decode().strip()
        raw_commit = gitutil.git(["cat-file", "commit", orig], repo).decode("utf-8")
        headers, body = raw_commit.split("\n\n", 1)
        signed_obj = (
            headers
            + "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEEAAAA\n -----END PGP SIGNATURE-----\n\n"
            + body
        ).encode("utf-8")
        signed = gitutil.git(["hash-object", "-t", "commit", "-w", "--stdin"], repo, input=signed_obj).decode().strip()

        # Positive control: unsanitized git log with showSignature=true executes gpg.program.
        pos_marker, pos_exe = _trigger_executable(self.root, "gpg-pos")
        cfg = repo / ".git" / "config"
        base_cfg = cfg.read_bytes()
        qpos = _git_cfg_value(pos_exe.as_posix())
        with cfg.open("a", encoding="utf-8") as handle:
            handle.write(f'\n[log]\n\tshowSignature = true\n[gpg]\n\tprogram = {qpos}\n[gpg "openpgp"]\n\tprogram = {qpos}\n')
        subprocess.run(["git", "log", "-1", "--format=%B", signed, "--"], cwd=str(repo),
                       capture_output=True, env=gitutil.git_env(), check=False)
        self.assertTrue(pos_marker.exists(), "positive control gpg.program did not fire on unsanitized git log")

        # Hardened gitutil and harvest.build_candidate must never execute gpg.program.
        hard_marker, hard_exe = _trigger_executable(self.root, "gpg-hard")
        qhard = _git_cfg_value(hard_exe.as_posix())
        cfg.write_bytes(base_cfg)
        with cfg.open("a", encoding="utf-8") as handle:
            handle.write(f'\n[log]\n\tshowSignature = true\n[gpg]\n\tprogram = {qhard}\n[gpg "openpgp"]\n\tprogram = {qhard}\n')
        repo_cfg = {
            "name": "demo",
            "path": str(repo),
            "branch": "main",
            "test_globs": ["tests/test_*.py"],
            "test_command": [sys.executable, "-B", "-m", "unittest"],
        }
        cand, reason = harvest.build_candidate(repo_cfg, signed, {})
        self.assertIsNone(reason)
        self.assertIn("signed candidate", cand["prompt"])
        msg_bare = gitutil.git(["log", "-1", "--format=%B", signed, "--"], repo).decode("utf-8")
        self.assertIn("signed candidate", msg_bare)
        self.assertFalse(hard_marker.exists())

    def test_harvest_changed_ignores_malicious_config_without_modifying_clone(self):
        repo, c1 = self._new_worktree("harvest-repo")
        (repo / "app.py").write_text("VALUE = 9\n", encoding="utf-8", newline="\n")
        gitutil.git(["add", "-A"], repo)
        gitutil.git(["commit", "-q", "-m", "second"], repo)
        c2 = gitutil.git(["rev-parse", "HEAD"], repo).decode().strip()
        marker, cmd = _trigger_command(self.root, "harv")
        qcmd = _git_cfg_value(cmd)
        cfg = repo / ".git" / "config"
        idx = repo / ".git" / "index"
        with cfg.open("a", encoding="utf-8") as handle:
            handle.write(f"\n[core]\n\tfsmonitor = {qcmd}\n[diff]\n\texternal = {qcmd}\n")
        cfg_before = cfg.read_bytes()
        idx_before = idx.read_bytes()
        seen_args: list[list[str]] = []
        real_git = gitutil.git

        def spy_git(args, cwd, **kwargs):
            seen_args.append(list(args))
            return real_git(args, cwd, **kwargs)

        with mock.patch.object(gitutil, "git", side_effect=spy_git):
            self.assertEqual(harvest.changed(repo, c1, c2), [("M", "app.py")])
        self.assertEqual(cfg.read_bytes(), cfg_before)
        self.assertEqual(idx.read_bytes(), idx_before)
        self.assertFalse(marker.exists())
        self.assertEqual(len(seen_args), 1)
        self.assertIn("--no-ext-diff", seen_args[0])
        self.assertIn("--no-textconv", seen_args[0])
        self.assertEqual(seen_args[0][-1], "--")

    def test_standin_engine_refuses_reparse_and_propagates_errors_and_clears_readonly(self):
        fake_reparse = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x410)
        with mock.patch.object(os, "lstat", return_value=fake_reparse):
            self.assertTrue(standin_engine._is_link_or_reparse("junc"))
            self.assertFalse(standin_engine._plain_above("junc/secret.py"))
        with mock.patch.object(os, "lstat", side_effect=FileNotFoundError):
            self.assertFalse(standin_engine._is_link_or_reparse("missing"))
        with mock.patch.object(os, "lstat", side_effect=NotADirectoryError):
            self.assertFalse(standin_engine._is_link_or_reparse("file/child"))
        with mock.patch.object(os, "lstat", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                standin_engine._is_link_or_reparse("locked")
        with mock.patch.object(os, "lstat", return_value=fake_reparse), \
                mock.patch.object(os, "name", "nt"), \
                mock.patch.object(os, "rmdir") as rmdir, \
                mock.patch.object(os, "scandir", side_effect=AssertionError("scandir on reparse")):
            standin_engine._remove("junc")
            rmdir.assert_called_once_with("junc")

        # Read-only regular file, read-only child, and POSIX nested 0o555/0o000 dirs are removed cleanly.
        work = self.root / "ro-standin"
        work.mkdir()
        ro_file = work / "ro.txt"
        ro_file.write_text("OLD\n", encoding="utf-8", newline="\n")
        os.chmod(ro_file, 0o444)
        ro_del = work / "ro_del.txt"
        ro_del.write_text("DROP\n", encoding="utf-8", newline="\n")
        os.chmod(ro_del, 0o444)
        ro_dir = work / "rodir"
        ro_dir.mkdir()
        ro_child = ro_dir / "child.txt"
        ro_child.write_text("CHILD\n", encoding="utf-8", newline="\n")
        os.chmod(ro_child, 0o444)
        nested = ro_dir / "nested"
        nested.mkdir()
        (nested / "deep.txt").write_text("DEEP\n", encoding="utf-8", newline="\n")
        ro_zero = work / "rodir_zero"
        ro_zero.mkdir()
        blocked = ro_zero / "blocked"
        blocked.mkdir()
        (blocked / "hidden.txt").write_text("HIDE\n", encoding="utf-8", newline="\n")
        ro_444 = work / "rodir_444"
        ro_444.mkdir()
        (ro_444 / "f444.txt").write_text("F444\n", encoding="utf-8", newline="\n")
        ro_644 = work / "rodir_644"
        ro_644.mkdir()
        (ro_644 / "f644.txt").write_text("F644\n", encoding="utf-8", newline="\n")
        if os.name != "nt":
            os.chmod(nested, 0o555)
            os.chmod(ro_dir, 0o555)
            os.chmod(blocked, 0o000)
            os.chmod(ro_zero, 0o555)
            os.chmod(ro_444, 0o444)
            os.chmod(ro_644, 0o644)
        with contextlib.chdir(work):
            standin_engine.write_files({
                "ro.txt": "NEW\n", "ro_del.txt": None,
                "rodir": None, "rodir_zero": None, "rodir_444": None, "rodir_644": None,
            })
        self.assertEqual(ro_file.read_text(encoding="utf-8"), "NEW\n")
        self.assertFalse(ro_del.exists())
        self.assertFalse(ro_dir.exists())
        self.assertFalse(ro_zero.exists())
        self.assertFalse(ro_444.exists())
        self.assertFalse(ro_644.exists())

        # Hard-linked shared file must never be chmod-ed when unlink raises PermissionError.
        shared = self.root / "shared.txt"
        shared.write_text("KEEP\n", encoding="utf-8", newline="\n")
        linked_ro = work / "linked.txt"
        os.link(shared, linked_ro)
        with mock.patch.object(os, "unlink", side_effect=PermissionError("ro")), \
                mock.patch.object(os, "chmod") as chmod_mock:
            with self.assertRaises(PermissionError):
                standin_engine._remove(str(linked_ro))
            chmod_mock.assert_not_called()

    def test_standin_engine_windows_junction_never_escaped(self):
        outside = self.root / "outside-junc"
        outside.mkdir()
        (outside / "keep.py").write_text("SAFE = 1\n", encoding="utf-8", newline="\n")
        work = self.root / "standin-work"
        work.mkdir()
        if not (_make_junction(work / "pkg", outside) and _make_junction(work / "lib", outside)):
            self.skipTest("NTFS junctions only run on Windows")
        try:
            with contextlib.chdir(work):
                standin_engine.write_files({"pkg/keep.py": None, "lib/new.py": "INSIDE = 1\n"})
            self.assertEqual(sorted(p.name for p in outside.iterdir()), ["keep.py"])
            self.assertEqual((outside / "keep.py").read_text(encoding="utf-8"), "SAFE = 1\n")
            self.assertFalse(standin_engine._is_link_or_reparse(str(work / "lib")))
            self.assertEqual((work / "lib" / "new.py").read_text(encoding="utf-8"), "INSIDE = 1\n")
        finally:
            if os.path.lexists(work / "pkg"):
                standin_engine._remove(str(work / "pkg"))


if __name__ == "__main__":
    unittest.main()
